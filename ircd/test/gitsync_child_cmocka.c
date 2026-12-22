/*
 * gitsync_child_cmocka.c - GitSync's sync process, the built binary run
 * as the server runs it
 *
 * Runs the real ../ircd (IRCD_BINARY, the path the Makefile passes) with
 * --gitsync-sync through gitsync_spawn(): a request on its stdin, its
 * records read back with the parser the server uses.  Pinned: a sync of
 * a file:// repository ends in "status 0" with the checkout made; another
 * protocol is answered with a "proto" record and exit status 65; run on a
 * terminal it exits 64 and says so; a malformed or over-long request
 * exits 66 without a record; told a server that is not its parent it
 * exits CHILD_EXIT_ORPHANED before it reads its request, and so does the
 * REHASH check (-k), which run by hand without it ends as before; a
 * binary that cannot be run is one failure (posix_spawn()'s error on
 * glibc, else that or an exit status of 127) and leaves no descriptor;
 * against a server that accepts and never answers the child is still
 * running, holds only its own descriptors, and gitsync_kill() ends it
 * with its group; the kill's guard takes no pid of 0 or less (tested as
 * a predicate: nothing here calls kill() with one); and the spawn's cost
 * does not grow with the server's memory.
 *
 * The server must be built first: the suite fails, not skips, when the
 * binary is missing.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1   /* posix_openpt() and its kin */
#endif
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>
#include <cmocka.h>

#ifdef USE_LIBGIT2

#include <git2.h>

#include "child_spawn.h"
#include "gitsync_child.h"
#include "gitsync_git.h"
#include "gitsync_origin.h"
#include "gitsync_proto.h"
#include "gitsync_spawn.h"

#ifndef IRCD_BINARY
#error "the Makefile passes the built server as -DIRCD_BINARY"
#endif

/* ------------------------------------------------------------------ */
/* The fixture                                                         */
/* ------------------------------------------------------------------ */

static char olddir[1024];
static char top[900];           /* the test's directory, resolved */
static char origin[1000];       /* <top>/origin.git */
static char checkout[1000];     /* <top>/checkout, not made */
static char ircd_exe[1100];     /* IRCD_BINARY, resolved */

static struct gitsync_proc proc;        /* the child running, if any */
static int have_proc;
static int listener = -1;
static int decoy = -1;
static pid_t by_hand_pid;

/** What the records said. */
static struct {
  char phases[16][32];
  int nphases;
  int nnotes;
  int proto;                    /* the other_proto record's number, 0 if none */
  int ended;
  size_t bytes;                 /* everything the child wrote */
} seen;

static void sink_phase(void *ctx, const char *phase, const char *where)
{
  (void)ctx;
  (void)where;
  if (seen.nphases < 16)
    snprintf(seen.phases[seen.nphases], sizeof(seen.phases[0]), "%s", phase);
  seen.nphases++;
}

static void sink_note(void *ctx, enum gitsync_note_level level, int tell,
                      const char *text)
{
  (void)ctx;
  (void)level;
  (void)tell;
  print_message("    child note: %s\n", text);
  seen.nnotes++;
}

static void sink_proto(void *ctx, int proto)
{
  (void)ctx;
  seen.proto = proto;
}

static const struct gitsync_sink sink = { sink_phase, sink_note, sink_proto, NULL };

static long now_ms(void)
{
  struct timespec t;

  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static long now_us(void)
{
  struct timespec t;

  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000L + t.tv_nsec / 1000L;
}

/** The descriptors this process holds. */
static int count_fds(void)
{
  long max = sysconf(_SC_OPEN_MAX);
  int fd, n = 0;

  if (max < 0 || max > 65536)
    max = 65536;
  for (fd = 0; fd < max; fd++)
    if (fcntl(fd, F_GETFD) >= 0)
      n++;
  return n;
}

static void pause_ms(int ms)
{
  struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };

  nanosleep(&t, NULL);
}

/** waitpid() for \a pid for up to \a ms.
 * @return 1 reaped (status in \a *st), 0 still running */
static int reap(pid_t pid, int ms, int *st)
{
  long end = now_ms() + ms;

  for (;;) {
    pid_t r = waitpid(pid, st, WNOHANG);

    if (r == pid)
      return 1;
    if (r < 0 && errno != EINTR)
      return 1;                 /* gone: nothing more to wait for */
    if (now_ms() >= end)
      return 0;
    pause_ms(10);
  }
}

static int group_setup(void **state)
{
  (void)state;
  if (!realpath(IRCD_BINARY, ircd_exe) || access(ircd_exe, X_OK) != 0) {
    print_error("the server is not built: %s is missing.  Build it first "
                "(make in the top directory); this suite runs the real "
                "binary and does not skip without it.\n", IRCD_BINARY);
    return -1;
  }
  return 0;
}

static int setup(void **state)
{
  char p[1024];
  char path[1200];

  (void)state;
  assert_non_null(getcwd(olddir, sizeof(olddir)));
  strcpy(top, "gitsync_child_test.XXXXXX");
  assert_non_null(mkdtemp(top));
  assert_non_null(realpath(top, p));
  strcpy(top, p);
  snprintf(origin, sizeof(origin), "%s/origin.git", top);
  snprintf(checkout, sizeof(checkout), "%s/checkout", top);
  memset(&seen, 0, sizeof(seen));
  have_proc = 0;
  listener = -1;
  by_hand_pid = 0;
  /* A descriptor the server's children must not inherit: open without
   * close-on-exec, on a file the test can tell by its path. */
  snprintf(path, sizeof(path), "%s/decoy", top);
  decoy = open(path, O_RDWR | O_CREAT, 0600);
  assert_true(decoy >= 0);
  return 0;
}

/** Kill and reap whatever is running, also when an assertion failed, and
 * remove the directory. */
static int teardown(void **state)
{
  char cmd[1300];
  int st;

  (void)state;
  if (have_proc) {
    gitsync_kill(&proc);
    reap(proc.pid, 5000, &st);
    close(proc.req_fd);
    close(proc.rec_fd);
    have_proc = 0;
  }
  if (by_hand_pid > 0) {
    kill(by_hand_pid, SIGKILL);
    reap(by_hand_pid, 5000, &st);
    by_hand_pid = 0;
  }
  if (listener >= 0)
    close(listener);
  if (decoy >= 0)
    close(decoy);
  listener = decoy = -1;
  assert_int_equal(0, chdir(olddir));
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", top);
  assert_int_equal(0, system(cmd));
  return 0;
}

/** A request for \a url into the checkout, a sync that goes nowhere
 * near the network when the URL is a file. */
static void fill_req(struct gitsync_req *req, const char *url)
{
  memset(req, 0, sizeof(*req));
  snprintf(req->repo_url, sizeof(req->repo_url), "%s", url);
  strcpy(req->branch, "main");
  snprintf(req->repo_path, sizeof(req->repo_path), "%s", checkout);
  snprintf(req->ssh_key, sizeof(req->ssh_key), "%s/no-such-key", top);
  req->deadline_s = 60;
}

/** Start the child and give it \a len bytes of request, then EOF. */
static void start_raw(const char *bytes, size_t len)
{
  size_t sent = 0;
  long end = now_ms() + 5000;

  assert_int_equal(0, gitsync_spawn(ircd_exe, &proc));
  have_proc = 1;
  while (sent < len && now_ms() < end) {
    ssize_t n = write(proc.req_fd, bytes + sent, len - sent);

    if (n > 0)
      sent += (size_t)n;
    else if (n < 0 && errno != EAGAIN && errno != EINTR)
      break;                    /* the child is gone before it read it all */
    else
      pause_ms(5);
  }
  close(proc.req_fd);
  proc.req_fd = -1;
}

static void start(const struct gitsync_req *req)
{
  char buf[GITSYNC_REQ_MAX];
  int n = gitsync_proto_req_encode(req, buf, sizeof(buf));

  assert_true(n > 0);
  start_raw(buf, (size_t)n);
}

/** Read the child's records to EOF, within \a ms, into the parser.
 * @return the parser's verdict on the last feed (1 over, 0 more wanted,
 * -1 malformed), or -2 when EOF did not come in time */
static int collect(struct gitsync_parser *parser, int ms)
{
  long end = now_ms() + ms;
  int verdict = 0;

  for (;;) {
    char buf[1024];
    ssize_t n;
    struct pollfd pfd = { proc.rec_fd, POLLIN, 0 };
    long left = end - now_ms();

    if (left <= 0)
      return -2;
    if (poll(&pfd, 1, (int)left) < 0 && errno != EINTR)
      return -2;
    while ((n = read(proc.rec_fd, buf, sizeof(buf))) > 0) {
      seen.bytes += (size_t)n;
      verdict = gitsync_parser_feed(parser, buf, (size_t)n, &sink);
    }
    if (n == 0)
      return verdict;
  }
}

static int finish(int *st)
{
  int r = reap(proc.pid, 10000, st);

  if (r) {
    close(proc.rec_fd);
    have_proc = 0;
  }
  return r;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

static void child_syncs_a_file_repo(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  struct gitsync_parser *parser = gitsync_parser_new();
  char url[1200], hex[64], path[1300];
  struct stat sb;
  int st;

  (void)state;
  assert_non_null(parser);
  assert_int_equal(0, origin_make(origin, 0));
  assert_int_equal(0, origin_head(origin, hex, sizeof(hex)));
  origin_url(origin, url, sizeof(url));
  fill_req(&req, url);
  start(&req);
  assert_int_equal(1, collect(parser, 30000));
  assert_true(finish(&st));
  assert_true(WIFEXITED(st));
  assert_int_equal(0, WEXITSTATUS(st));

  memset(&res, 0, sizeof(res));
  assert_int_equal(0, gitsync_parser_result(parser, &res));
  assert_int_equal(GSR_OK, res.status);
  assert_string_equal(hex, res.commit);
  assert_true(seen.nphases > 0);
  snprintf(path, sizeof(path), "%s/linesync.data", checkout);
  assert_int_equal(0, stat(path, &sb));
  gitsync_git_res_free(&res);
  gitsync_parser_free(parser);
}

static void child_refuses_other_protocol(void **state)
{
  static const char req[] = "proto 99\nend\n";
  struct gitsync_parser *parser = gitsync_parser_new();
  struct gitsync_res res;
  int st;

  (void)state;
  start_raw(req, sizeof(req) - 1);
  assert_int_equal(1, collect(parser, 10000));
  assert_true(finish(&st));
  assert_true(WIFEXITED(st));
  assert_int_equal(65, WEXITSTATUS(st));
  assert_int_equal(GITSYNC_PROTO, seen.proto);
  assert_int_equal(0, seen.nphases);
  /* "proto" is terminal: it is no result. */
  assert_int_not_equal(0, gitsync_parser_result(parser, &res));
  gitsync_parser_free(parser);
}

static void child_malformed_request_exits_66(void **state)
{
  static char big[GITSYNC_REQ_MAX + 500];
  struct gitsync_parser *parser = gitsync_parser_new();
  int st;

  (void)state;
  /* Not a request. */
  start_raw("this is not a request\n", 22);
  assert_int_equal(0, collect(parser, 10000));
  assert_true(finish(&st));
  assert_true(WIFEXITED(st));
  assert_int_equal(66, WEXITSTATUS(st));
  assert_int_equal(0, (int)seen.bytes);

  /* A request over GITSYNC_REQ_MAX. */
  memset(big, 'x', sizeof(big));
  memcpy(big, "proto 1\nurl ", 12);
  big[sizeof(big) - 1] = '\n';
  start_raw(big, sizeof(big));
  assert_int_equal(0, collect(parser, 10000));
  assert_true(finish(&st));
  assert_true(WIFEXITED(st));
  assert_int_equal(66, WEXITSTATUS(st));
  assert_int_equal(0, (int)seen.bytes);
  gitsync_parser_free(parser);
}

/* glibc's posix_spawn() reports a binary that cannot be run as its own
 * error since 2.24: there the case wants that, and nothing else.  Another
 * C library may report it as the child's exit status 127 instead. */
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
# if __GLIBC_PREREQ(2, 24)
#  define SPAWN_REPORTS_EXEC_FAILURE 1
# endif
#endif

/* glibc before 2.24 runs posix_spawn() as a fork() (its vfork path is
 * not taken with the attributes and file actions child_spawn() gives):
 * spawn_cost_flat has nothing to measure there. */
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
# if !__GLIBC_PREREQ(2, 24)
#  define SPAWN_IS_A_FORK 1
# endif
#endif

/* One failure: gitsync_spawn() fails with posix_spawn()'s error and no
 * child is left (always on glibc), or, on a C library that reports it as
 * an exit status, the child exits 127 without a record.  Either way the
 * server's ends of both pipes are closed, and no descriptor is left
 * behind. */
static void spawn_missing_binary_is_one_failure(void **state)
{
  struct gitsync_parser *parser = gitsync_parser_new();
  char nope[1200];
  int st, n0, r, err;

  (void)state;
  assert_non_null(parser);
  snprintf(nope, sizeof(nope), "%s/no-such-binary", top);
  n0 = count_fds();
  r = gitsync_spawn(nope, &proc);
  err = errno;
  if (r == 0)
    have_proc = 1;              /* the teardown's, should a check fail */
#ifdef SPAWN_REPORTS_EXEC_FAILURE
  assert_int_equal(-1, r);
#endif
  if (r < 0) {
    print_message("    posix_spawn() refused it: %s\n", strerror(err));
    assert_int_equal(ENOENT, err);
    assert_int_equal(-1, waitpid(-1, &st, WNOHANG));    /* no child */
    assert_int_equal(ECHILD, errno);
  } else {
    print_message("    the C library reports it as an exit status\n");
    assert_int_equal(0, r);
    close(proc.req_fd);
    proc.req_fd = -1;
    assert_int_equal(0, collect(parser, 10000));
    assert_int_equal(0, (int)seen.bytes);
    assert_true(finish(&st));
    assert_true(WIFEXITED(st));
    assert_int_equal(127, WEXITSTATUS(st));
  }
  assert_int_equal(n0, count_fds());
  gitsync_parser_free(parser);
}

/** Run the built server by hand: fork() and execve() of \a argv with
 * \a envp, stdin and stderr /dev/null, stdout a pipe read to its end.
 * @return the bytes it wrote on stdout; its status in \a *st */
static int run_ircd_by_hand(char *const argv[], char *const envp[], int *st)
{
  char buf[512];
  int outp[2], got = 0;
  long end = now_ms() + 10000;

  assert_int_equal(0, pipe(outp));
  by_hand_pid = fork();
  assert_true(by_hand_pid >= 0);
  if (by_hand_pid == 0) {
    int nul = open("/dev/null", O_RDWR);

    if (nul < 0 || dup2(nul, 0) < 0 || dup2(outp[1], 1) < 0
        || dup2(nul, 2) < 0)
      _exit(126);
    close(outp[0]);
    close(outp[1]);
    execve(argv[0], argv, envp);
    _exit(127);
  }
  close(outp[1]);
  while (now_ms() < end) {
    struct pollfd pfd = { outp[0], POLLIN, 0 };
    ssize_t n;

    if (poll(&pfd, 1, 100) <= 0)
      continue;
    if ((n = read(outp[0], buf, sizeof(buf))) <= 0)
      break;
    got += (int)n;
  }
  close(outp[0]);
  assert_true(reap(by_hand_pid, 10000, st));
  by_hand_pid = 0;
  return got;
}

/** \a envp naming a server that is not the child's parent (this
 * process's own parent), the variable in \a entry. */
static void orphan_env(char *entry, size_t len, char *envp[2])
{
  snprintf(entry, len, "%s=%ld", CHILD_SPAWN_ENV, (long)getppid());
  envp[0] = entry;
  envp[1] = NULL;
}

/* Started by a server that is gone (the variable names a process that is
 * not its parent): its first statement ends it, before it reads its
 * request or writes a record.  Started by hand, with the variable set. */
static void child_orphan_exits_at_once(void **state)
{
  char entry[64], *argv[3], *envp[2];
  int st = 0;

  (void)state;
  orphan_env(entry, sizeof(entry), envp);
  argv[0] = ircd_exe;
  argv[1] = (char *)GITSYNC_CHILD_ARG;
  argv[2] = NULL;
  /* An empty request (stdin /dev/null): without the check it is refused
   * (66). */
  assert_int_equal(0, run_ircd_by_hand(argv, envp, &st));     /* no record */
  assert_true(WIFEXITED(st));
  assert_int_equal(CHILD_EXIT_ORPHANED, WEXITSTATUS(st));
}

/* The REHASH check ("ircd -k") started by a server that is gone: its
 * first statement after the command line is read ends it, before it
 * reads anything.  Run by hand without the variable it ends as it always
 * did, here at a configuration file that does not exist: exit 4 (3, the
 * superuser refusal, before that for root).  In this suite, which runs
 * the built server, though it is not GitSync's. */
static void check_orphan_exits_at_once(void **state)
{
  char entry[64], *argv[7], *envp[2], *none[1];
  int st = 0, root;

  (void)state;
  root = getuid() == 0 || geteuid() == 0 || getgid() == 0 || getegid() == 0;
  argv[0] = ircd_exe;
  argv[1] = (char *)"-k";
  argv[2] = (char *)"-d";
  argv[3] = top;
  argv[4] = (char *)"-f";
  argv[5] = (char *)"no-such.conf";
  argv[6] = NULL;
  orphan_env(entry, sizeof(entry), envp);
  run_ircd_by_hand(argv, envp, &st);
  assert_true(WIFEXITED(st));
  assert_int_equal(CHILD_EXIT_ORPHANED, WEXITSTATUS(st));

  none[0] = NULL;
  run_ircd_by_hand(argv, none, &st);
  assert_true(WIFEXITED(st));
  assert_int_equal(root ? 3 : 4, WEXITSTATUS(st));
}

static void child_by_hand_exits_64(void **state)
{
  const char *slave;
  char msg[512];
  int master, sl, errp[2], st = 0, got = 0;
  long end;

  (void)state;
  master = posix_openpt(O_RDWR | O_NOCTTY);
  assert_true(master >= 0);
  assert_int_equal(0, grantpt(master));
  assert_int_equal(0, unlockpt(master));
  slave = ptsname(master);
  assert_non_null(slave);
  sl = open(slave, O_RDWR | O_NOCTTY);
  assert_true(sl >= 0);
  assert_int_equal(0, pipe(errp));

  by_hand_pid = fork();
  assert_true(by_hand_pid >= 0);
  if (by_hand_pid == 0) {
    if (dup2(sl, 0) < 0 || dup2(errp[1], 2) < 0)
      _exit(126);
    close(master);
    close(sl);
    close(errp[0]);
    close(errp[1]);
    execl(ircd_exe, ircd_exe, GITSYNC_CHILD_ARG, (char *)NULL);
    _exit(127);
  }
  close(sl);
  close(errp[1]);
  /* Its message on stderr, then it exits. */
  end = now_ms() + 10000;
  while (got < (int)sizeof(msg) - 1 && now_ms() < end) {
    struct pollfd pfd = { errp[0], POLLIN, 0 };
    ssize_t n;

    if (poll(&pfd, 1, 100) <= 0)
      continue;
    n = read(errp[0], msg + got, sizeof(msg) - 1 - got);
    if (n <= 0)
      break;
    got += (int)n;
  }
  msg[got] = '\0';
  close(errp[0]);
  assert_true(reap(by_hand_pid, 10000, &st));
  by_hand_pid = 0;
  close(master);
  assert_true(WIFEXITED(st));
  assert_int_equal(64, WEXITSTATUS(st));
  assert_non_null(strstr(msg, "not run by hand"));
}

/** The descriptors of \a pid, by number: the target of each. */
struct fdlist {
  int n;
  int fd[64];
  char target[64][256];
};

static int list_fds(pid_t pid, struct fdlist *fl)
{
  char dirpath[64], link[400];
  struct dirent *de;
  DIR *d;

  fl->n = 0;
  snprintf(dirpath, sizeof(dirpath), "/proc/%ld/fd", (long)pid);
  if (!(d = opendir(dirpath)))
    return -1;
  while ((de = readdir(d))) {
    ssize_t n;

    if (de->d_name[0] == '.')
      continue;
    /* The listing is the child's own: this process's opendir() descriptor
     * is not in it, so every entry counts. */
    snprintf(link, sizeof(link), "%s/%s", dirpath, de->d_name);
    n = readlink(link, fl->target[fl->n], sizeof(fl->target[0]) - 1);
    if (n < 0)
      continue;
    fl->target[fl->n][n] = '\0';
    fl->fd[fl->n] = atoi(de->d_name);
    if (++fl->n >= 64)
      break;
  }
  closedir(d);
  return 0;
}

/** The ssh:// request: a listener of the test's that accepts and says
 * nothing.  Returns the accepted connection. */
static int stall_listener(int *port)
{
  struct sockaddr_in sa;
  socklen_t sl = sizeof(sa);

  listener = socket(AF_INET, SOCK_STREAM, 0);
  assert_true(listener >= 0);
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert_int_equal(0, bind(listener, (struct sockaddr *)&sa, sizeof(sa)));
  assert_int_equal(0, listen(listener, 4));
  assert_int_equal(0, getsockname(listener, (struct sockaddr *)&sa, &sl));
  *port = ntohs(sa.sin_port);
  return listener;
}

static void kill_ends_the_group(void **state)
{
  struct gitsync_req req;
  struct fdlist fl;
  struct pollfd pfd;
  char url[256];
  int port, conn, st, i, sockets = 0, have[3] = { 0, 0, 0 };
  char decoy_path[1200];

  (void)state;
  stall_listener(&port);
  snprintf(url, sizeof(url), "ssh://git@127.0.0.1:%d/x", port);
  fill_req(&req, url);
  start(&req);

  /* It connects; the listener never answers. */
  pfd.fd = listener;
  pfd.events = POLLIN;
  assert_true(poll(&pfd, 1, 10000) > 0);
  conn = accept(listener, NULL, NULL);
  assert_true(conn >= 0);

  pause_ms(2000);
  assert_false(reap(proc.pid, 0, &st));     /* still running */

#ifdef __linux__
  assert_int_equal(0, list_fds(proc.pid, &fl));
  for (i = 0; i < fl.n; i++)
    print_message("    child fd %d -> %s\n", fl.fd[i], fl.target[i]);
  snprintf(decoy_path, sizeof(decoy_path), "%s/decoy", top);
  for (i = 0; i < fl.n; i++) {
    if (fl.fd[i] >= 0 && fl.fd[i] <= 2)
      have[fl.fd[i]] = 1;
    else {
      /* The one socket to the listener, and nothing else. */
      assert_true(0 == strncmp(fl.target[i], "socket:", 7));
      sockets++;
    }
    assert_string_not_equal(decoy_path, fl.target[i]);
  }
  assert_true(have[0] && have[1] && have[2]);
  assert_int_equal(1, sockets);
  assert_int_equal(4, fl.n);
#endif

  gitsync_kill(&proc);
  assert_true(reap(proc.pid, 1000, &st));
  have_proc = 0;
  close(proc.rec_fd);
  close(conn);
  assert_true(WIFSIGNALED(st));
  assert_int_equal(SIGKILL, WTERMSIG(st));
}

/** An idle struct (pid 0, or -1 as "no child") must not be killed: kill(0)
 * takes the caller's own process group, kill(-1) everything the user can
 * signal.  gitsync_kill() signals only a pid gitsync_kill_pid_ok() takes;
 * the guard is tested here as that predicate alone, so no test ever calls
 * kill() with 0 or a negative number, whatever the guard does. */
static void kill_refuses_an_idle_proc(void **state)
{
  (void)state;
  assert_false(gitsync_kill_pid_ok(0));
  assert_false(gitsync_kill_pid_ok(-1));
  assert_false(gitsync_kill_pid_ok(-2));
  assert_false(gitsync_kill_pid_ok((pid_t) INT_MIN));
  assert_true(gitsync_kill_pid_ok(1));
  assert_true(gitsync_kill_pid_ok(12345));
  assert_true(gitsync_kill_pid_ok((pid_t) INT_MAX));
}

static int cmp_long(const void *a, const void *b)
{
  long x = *(const long *)a, y = *(const long *)b;

  return x < y ? -1 : x > y;
}

/** Keep \a len bytes at \a mem, not yet touched, to pages of the base
 * size (Linux: no transparent huge pages). */
static void no_huge_pages(char *mem, size_t len)
{
#if defined(__linux__) && defined(MADV_NOHUGEPAGE)
  uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
  uintptr_t start = ((uintptr_t)mem + page - 1) & ~(page - 1);
  uintptr_t end = ((uintptr_t)mem + len) & ~(page - 1);

  if (end > start)
    madvise((void *)start, (size_t)(end - start), MADV_NOHUGEPAGE);
#else
  (void)mem;
  (void)len;
#endif
}

/* fork() copies the page tables: its cost to the server's loop grows with
 * the server's memory (about 10 ms at 512 MB of 4 KB pages on the host
 * this was written on).  The spawn's does not.  The memory is kept to
 * 4 KB pages: with transparent huge pages a fork() copies one entry per
 * 2 MB, under a millisecond at 512 MB, and could not be told from the
 * spawn.  Each child is given no request, refuses it and ends. */
static void spawn_cost_flat(void **state)
{
  const size_t size = (size_t)512 << 20;
  volatile char *mem;
  long us[10], median;
  size_t off;
  int i, st, ok = 1;

  (void)state;
#ifdef SPAWN_IS_A_FORK
  print_message("    glibc before 2.24 runs posix_spawn() as a fork(): its "
                "cost grows with the memory here\n");
  skip();
#endif
  mem = malloc(size);
  assert_non_null(mem);
  no_huge_pages((char *)mem, size);
  for (off = 0; off < size; off += 4096)
    mem[off] = (char)off;
  for (i = 0; i < 10 && ok; i++) {
    long t0 = now_us();
    int r = gitsync_spawn(ircd_exe, &proc);

    us[i] = now_us() - t0;
    if (r < 0) {
      ok = 0;
      break;
    }
    have_proc = 1;
    close(proc.req_fd);
    proc.req_fd = -1;
    if (!finish(&st))
      ok = 0;
  }
  free((void *)mem);
  assert_true(ok);
  qsort(us, 10, sizeof(us[0]), cmp_long);
  median = (us[4] + us[5]) / 2;
  print_message("    gitsync_spawn() with 512 MB held: median %ld us, "
                "max %ld us\n", median, us[9]);
  assert_true(median < 5000);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(kill_refuses_an_idle_proc, setup, teardown),
    cmocka_unit_test_setup_teardown(child_syncs_a_file_repo, setup, teardown),
    cmocka_unit_test_setup_teardown(child_refuses_other_protocol, setup, teardown),
    cmocka_unit_test_setup_teardown(child_malformed_request_exits_66, setup, teardown),
    cmocka_unit_test_setup_teardown(spawn_missing_binary_is_one_failure, setup, teardown),
    cmocka_unit_test_setup_teardown(child_by_hand_exits_64, setup, teardown),
    cmocka_unit_test_setup_teardown(child_orphan_exits_at_once, setup, teardown),
    cmocka_unit_test_setup_teardown(check_orphan_exits_at_once, setup, teardown),
    cmocka_unit_test_setup_teardown(kill_ends_the_group, setup, teardown),
    cmocka_unit_test_setup_teardown(spawn_cost_flat, setup, teardown),
  };
  int ret;

  git_libgit2_init();
  ret = cmocka_run_group_tests(tests, group_setup, NULL);
  git_libgit2_shutdown();
  return ret;
}

#else /* !USE_LIBGIT2 */

int main(void)
{
  printf("gitsync_child_cmocka: GitSync not built (no libgit2), nothing to test\n");
  return 0;
}

#endif /* USE_LIBGIT2 */
