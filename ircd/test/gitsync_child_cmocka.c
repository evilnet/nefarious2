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
 * exits 66 without a record; a failed exec shows as 127; against a
 * server that accepts and never answers the child is still running, holds
 * only its own descriptors, and gitsync_kill() ends it with its group.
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
#include <poll.h>
#include <signal.h>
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

static void spawn_exec_failure_exits_127(void **state)
{
  struct gitsync_parser *parser = gitsync_parser_new();
  char nope[1200];
  int st;

  (void)state;
  snprintf(nope, sizeof(nope), "%s/no-such-binary", top);
  assert_int_equal(0, gitsync_spawn(nope, &proc));
  have_proc = 1;
  close(proc.req_fd);
  assert_int_equal(0, collect(parser, 10000));
  assert_true(finish(&st));
  assert_true(WIFEXITED(st));
  assert_int_equal(127, WEXITSTATUS(st));
  gitsync_parser_free(parser);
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
    /* opendir()'s own descriptor shows in the listing: skip what points
     * at the directory itself. */
    snprintf(link, sizeof(link), "%s/%s", dirpath, de->d_name);
    n = readlink(link, fl->target[fl->n], sizeof(fl->target[0]) - 1);
    if (n < 0)
      continue;
    fl->target[fl->n][n] = '\0';
    if (!strncmp(fl->target[fl->n], "/proc/", 6))
      continue;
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
 * signal.  The pid 0 case runs first and, unguarded, ends the helper before
 * the -1 case is reached.  Run in a helper of its own process group,
 * so without the guard only the helper dies. */
static void kill_refuses_an_idle_proc(void **state)
{
  pid_t helper;
  int st;

  (void)state;
  helper = fork();
  assert_true(helper >= 0);
  if (helper == 0) {
    struct gitsync_proc idle = { 0, -1, -1 };

    setpgid(0, 0);
    gitsync_kill(&idle);                /* unguarded: dies here */
    idle.pid = -1;                      /* only reached with the guard */
    gitsync_kill(&idle);
    _exit(0);
  }
  setpgid(helper, helper);
  by_hand_pid = helper;                 /* teardown reaps it if need be */
  assert_true(reap(helper, 10000, &st));
  by_hand_pid = 0;
  assert_true(WIFEXITED(st));
  assert_int_equal(0, WEXITSTATUS(st));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(kill_refuses_an_idle_proc, setup, teardown),
    cmocka_unit_test_setup_teardown(child_syncs_a_file_repo, setup, teardown),
    cmocka_unit_test_setup_teardown(child_refuses_other_protocol, setup, teardown),
    cmocka_unit_test_setup_teardown(child_malformed_request_exits_66, setup, teardown),
    cmocka_unit_test_setup_teardown(spawn_exec_failure_exits_127, setup, teardown),
    cmocka_unit_test_setup_teardown(child_by_hand_exits_64, setup, teardown),
    cmocka_unit_test_setup_teardown(kill_ends_the_group, setup, teardown),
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
