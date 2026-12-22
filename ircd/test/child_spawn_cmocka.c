/*
 * child_spawn_cmocka.c - a child of the server started with child_spawn()
 *
 * Each case starts child_probe (child_probe.c, a test program built
 * beside this suite and found next to it): it runs child_after_exec()
 * and writes one line per fact it then holds.  Pinned: a spawned child
 * holds descriptors 0, 1 and 2 only, also when one of the three given
 * sits below its number; it leads a process group of its own; every
 * signal is at its default and none is blocked, whatever the server
 * ignored or blocked; it leaves no core file; the variable naming its
 * server is gone once child_after_exec() returns, never set in the
 * server, and a stale one in the server's environment is replaced; run
 * by hand (no variable) nothing changes; told a server that is not its
 * parent it exits CHILD_EXIT_ORPHANED at once; killed with its server
 * (Linux); a missing binary fails without leaking a descriptor; built
 * with CHILD_SPAWN_TEST_NO_CLOSEFROM, child_after_exec() closes what the
 * spawn left; without /proc, where glibc's closefrom action might fail
 * the spawn, the spawn leaves it out, starts the child, and
 * child_after_exec() closes them (Linux); where close_range() fails and
 * /proc is mounted, child_after_exec() closes what /proc/self/fd lists,
 * not every number up to a high descriptor limit, and reads each record
 * of the listing only where it is whole within the read (Linux); a
 * seccomp policy that kills a process at close_range() does not kill the
 * server at a spawn, with /proc mounted or not, and kills the child
 * before the probe's report (Linux); the server is not dumpable while
 * the spawn runs, so a child killed before its exec dumps no core, and
 * the server is as dumpable as before once the spawn returns, also after
 * one that failed in posix_spawn() or before it; where its dumpability
 * cannot be read, is a value prctl() cannot set back, or cannot be set,
 * the spawn leaves it alone and adds no closefrom action, and the child
 * closes the server's descriptors itself (Linux); and the spawn's cost
 * does not grow with the server's memory.
 *
 * The probes must be built first (the suite's make target builds them):
 * the suite fails, not skips, when one is missing.
 */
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
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <cmocka.h>
#ifdef __linux__
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif

#include "child_spawn.h"

/* Seccomp filters stand in for a kernel without close_range(), a system
 * without /proc, and a policy that kills a process at a call it does not
 * allow (spawn_where_closefrom_might_fail and the cases after it). */
#if defined(__linux__) && defined(SECCOMP_MODE_FILTER) \
    && defined(__NR_close_range) && defined(__NR_openat)
# define HAVE_FD_FILTER 1
#endif

/* ../child_spawn.c built with CHILD_SPAWN_TEST_NO_CLOSEFROM, its names
 * suffixed _noclose (the Makefile's child_spawn_noclose_test.o): the spawn
 * closes nothing, child_after_exec() does. */
extern int child_spawn_noclose(pid_t *pid, const char *exe,
                               char *const argv[], int fd0, int fd1, int fd2);
extern int child_spawn_closes_fds_noclose(void);

typedef int (*spawn_fn)(pid_t *, const char *, char *const [], int, int, int);

/* ../child_spawn.c's reader of one getdents64() record of /proc/self/fd,
 * callable in child_spawn_test.o (built with CHILD_SPAWN_TEST_DIRENT). */
#if defined(__linux__) && defined(SYS_getdents64)
# define HAVE_DIRENT_READER 1
extern long child_dirent_fd(const char *rec, long left, int *fd);
#endif

/* glibc's posix_spawn() reports a binary that cannot be run as its own
 * error since 2.24: there missing_binary_fails wants that, and nothing
 * else.  Another C library may report it as the child's exit status 127
 * instead. */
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

extern char **environ;

/* ------------------------------------------------------------------ */
/* The fixture                                                         */
/* ------------------------------------------------------------------ */

static char probe_dir[1024];    /* where the suite and its probes are */
static char probe[1100];        /* child_probe, resolved */
static char probe_noclose[1100];/* child_probe_noclose, resolved */

static int decoy = -1;          /* a descriptor no child may inherit */
static pid_t running;           /* a probe not yet reaped */
static pid_t middle;            /* dies_with_its_server's middle process */
static int saved_stdin = -1;    /* fd 0 while a case has moved it */
static int subreaper;
static struct sigaction old_pipe;
static sigset_t old_mask;
static struct rlimit old_core;

static long now_us(void)
{
  struct timespec t;

  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000L + t.tv_nsec / 1000L;
}

static void pause_ms(int ms)
{
  struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };

  nanosleep(&t, NULL);
}

/** waitpid() for \a pid for up to \a ms.
 * @return 1 reaped (status in \a *st), 0 still running, -1 no such child */
static int reap(pid_t pid, int ms, int *st)
{
  long end = now_us() + ms * 1000L;

  for (;;) {
    pid_t r = waitpid(pid, st, WNOHANG);

    if (r == pid)
      return 1;
    if (r < 0 && errno != EINTR)
      return -1;
    if (now_us() >= end)
      return 0;
    pause_ms(5);
  }
}

/** Read \a fd into \a buf until EOF (\a stop NULL) or until \a buf holds
 * \a stop, within \a ms.  @return bytes read, -1 if neither came in time */
static int read_report(int fd, char *buf, size_t len, const char *stop, int ms)
{
  long end = now_us() + ms * 1000L;
  size_t got = 0;

  buf[0] = '\0';
  for (;;) {
    struct pollfd pfd = { fd, POLLIN, 0 };
    long left = (end - now_us()) / 1000L;
    ssize_t n;

    if (left <= 0)
      return -1;
    if (poll(&pfd, 1, (int)left) <= 0)
      continue;
    n = read(fd, buf + got, len - 1 - got);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return stop ? -1 : (int)got;
    got += (size_t)n;
    buf[got] = '\0';
    if (stop && strstr(buf, stop))
      return (int)got;
    if (got >= len - 1)
      return -1;
  }
}

/** The value of the probe's line \a key ("" for a key alone on its line),
 * or "<missing>".  Each call has a buffer of its own among 8, as long as
 * the probe's longest line. */
static const char *field(const char *report, const char *key)
{
  static char vals[8][2048];
  static int next;
  size_t klen = strlen(key);
  const char *p = report;
  char *out = vals[next++ % 8];

  while (p && *p) {
    if (0 == strncmp(p, key, klen) && (p[klen] == ' ' || p[klen] == '\n')) {
      const char *v = p + klen + (p[klen] == ' ');
      size_t n = strcspn(v, "\n");

      if (n >= sizeof(vals[0]))
        n = sizeof(vals[0]) - 1;
      memcpy(out, v, n);
      out[n] = '\0';
      return out;
    }
    p = strchr(p, '\n');
    if (p)
      p++;
  }
  return "<missing>";
}

/** Whether the space-separated list of numbers \a list holds \a fd. */
static int list_has(const char *list, int fd)
{
  const char *p = list;

  while (*p) {
    char *end;
    long v = strtol(p, &end, 10);

    if (end == p)
      return 0;
    if (v == fd)
      return 1;
    p = end;
    while (*p == ' ')
      p++;
  }
  return 0;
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

/** A core limit as the probe prints it. */
static const char *rlim_text(rlim_t v, char *buf, size_t len)
{
  if (v == RLIM_INFINITY)
    snprintf(buf, len, "inf");
  else
    snprintf(buf, len, "%llu", (unsigned long long)v);
  return buf;
}

/** Raise this process's core limit to its hard one, so a child that keeps
 * it is told from one that sets 0.  @return 0 when the limit is now
 * above 0, -1 when the hard limit is 0 (the case cannot tell) */
static int raise_core(struct rlimit *rl)
{
  assert_int_equal(0, getrlimit(RLIMIT_CORE, rl));
  rl->rlim_cur = rl->rlim_max;
  assert_int_equal(0, setrlimit(RLIMIT_CORE, rl));
  if (rl->rlim_cur == 0) {
    print_message("    the hard core limit is 0 here: a child that sets 0 "
                  "cannot be told from one that keeps it\n");
    return -1;
  }
  return 0;
}

/** Start \a exe (argument \a arg, or none) with \a spawn: stdin
 * /dev/null, stdout a pipe read into \a out to EOF, stderr this
 * process's.  @return 0 with the child reaped (\a *st), or -1 with errno
 * when \a spawn refused it */
static int run_spawned(spawn_fn spawn, const char *exe, const char *arg,
                       char *out, size_t len, int *st)
{
  char *argv[3];
  int p[2], nul, r, err;
  pid_t pid;

  argv[0] = (char *)exe;
  argv[1] = (char *)arg;
  argv[2] = NULL;
  assert_int_equal(0, pipe(p));
  nul = open("/dev/null", O_RDWR);
  assert_true(nul >= 0);
  r = spawn(&pid, exe, argv, nul, p[1], 2);
  err = errno;
  close(nul);
  close(p[1]);
  if (r < 0) {
    close(p[0]);
    errno = err;
    return -1;
  }
  running = pid;
  assert_true(read_report(p[0], out, len, NULL, 10000) >= 0);
  close(p[0]);
  assert_int_equal(1, reap(pid, 10000, st));
  running = 0;
  return 0;
}

/** Run \a exe by hand: fork() and execve() with \a envp (NULL: this
 * process's environment), stdout read into \a out to EOF.  The child
 * inherits everything this process holds. */
static void run_by_hand(const char *exe, char *const envp[], char *out,
                        size_t len, int *st)
{
  char *argv[2];
  int p[2];
  pid_t pid;

  argv[0] = (char *)exe;
  argv[1] = NULL;
  assert_int_equal(0, pipe(p));
  pid = fork();
  assert_true(pid >= 0);
  if (pid == 0) {
    if (dup2(p[1], 1) < 0)
      _exit(126);
    close(p[0]);
    close(p[1]);
    execve(exe, argv, envp ? envp : environ);
    _exit(127);
  }
  running = pid;
  close(p[1]);
  assert_true(read_report(p[0], out, len, NULL, 10000) >= 0);
  close(p[0]);
  assert_int_equal(1, reap(pid, 10000, st));
  running = 0;
}

/** A report that ran to its end, from a probe that exited 0. */
static void expect_report(const char *out, int st)
{
  assert_true(WIFEXITED(st));
  assert_int_equal(0, WEXITSTATUS(st));
  assert_string_equal("", field(out, "end"));
}

static int group_setup(void **state)
{
  char path[1100];

  (void)state;
  snprintf(path, sizeof(path), "%s/child_probe", probe_dir);
  if (!realpath(path, probe) || access(probe, X_OK) != 0) {
    print_error("%s is missing: build it first (make child_spawn_cmocka "
                "in ircd/test builds the probes); this suite does not skip "
                "without it.\n", path);
    return -1;
  }
  snprintf(path, sizeof(path), "%s/child_probe_noclose", probe_dir);
  if (!realpath(path, probe_noclose) || access(probe_noclose, X_OK) != 0) {
    print_error("%s is missing: build it first.\n", path);
    return -1;
  }
  return 0;
}

static int setup(void **state)
{
  (void)state;
  running = middle = 0;
  subreaper = 0;
  assert_int_equal(0, sigaction(SIGPIPE, NULL, &old_pipe));
  assert_int_equal(0, sigprocmask(SIG_BLOCK, NULL, &old_mask));
  assert_int_equal(0, getrlimit(RLIMIT_CORE, &old_core));
  assert_null(getenv(CHILD_SPAWN_ENV));
  /* Open without close-on-exec, as most of the server's are. */
  decoy = open("/dev/null", O_RDONLY);
  assert_true(decoy > 2);
  return 0;
}

/** Kill and reap whatever is left, also when an assertion failed, and
 * put back what a case changed. */
static int teardown(void **state)
{
  int st;

  (void)state;
  if (middle > 0) {
    kill(middle, SIGKILL);
    reap(middle, 5000, &st);
  }
  if (running > 0) {
    kill(running, SIGKILL);
    reap(running, 5000, &st);
  }
  running = middle = 0;
#ifdef __linux__
  if (subreaper)
    prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0);
#endif
  subreaper = 0;
  if (saved_stdin >= 0) {
    dup2(saved_stdin, 0);
    close(saved_stdin);
    saved_stdin = -1;
  }
  sigaction(SIGPIPE, &old_pipe, NULL);
  sigprocmask(SIG_SETMASK, &old_mask, NULL);
  setrlimit(RLIMIT_CORE, &old_core);
  unsetenv(CHILD_SPAWN_ENV);
  if (decoy >= 0)
    close(decoy);
  decoy = -1;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/* The decoy (setup) is open without close-on-exec.  Where the spawn
 * closes descriptors, it is gone before the probe's first statement;
 * everywhere, it is gone once child_after_exec() returns. */
static void only_fds_0_to_2(void **state)
{
  char out[4096];
  int st;

  (void)state;
  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  if (child_spawn_closes_fds())
    assert_string_equal("0 1 2", field(out, "fds_at_start"));
  else
    print_message("    this build's spawn closes no descriptor: "
                  "child_after_exec() closes them (the fallback)\n");
  assert_string_equal("0 1 2", field(out, "fds"));
}

/* A descriptor given for 1 that sits on 0 is not lost to the dup2 for 0. */
static void fds_given_below_their_number(void **state)
{
  char *argv[2];
  char out[4096];
  int p[2], nul, r, st, n0, n1;
  pid_t pid;

  (void)state;
  argv[0] = probe;
  argv[1] = NULL;
  saved_stdin = fcntl(0, F_DUPFD_CLOEXEC, 3);
  assert_true(saved_stdin > 2);
  assert_int_equal(0, pipe(p));
  nul = open("/dev/null", O_RDWR);
  assert_true(nul > 2);
  assert_int_equal(0, dup2(p[1], 0));
  close(p[1]);
  n0 = count_fds();
  r = child_spawn(&pid, probe, argv, nul, 0, 2);
  n1 = count_fds();
  /* This process lets go of the write end: EOF when the child goes. */
  dup2(saved_stdin, 0);
  close(saved_stdin);
  saved_stdin = -1;
  close(nul);
  assert_int_equal(0, r);
  running = pid;
  assert_true(read_report(p[0], out, sizeof(out), NULL, 10000) >= 0);
  close(p[0]);
  assert_int_equal(1, reap(pid, 10000, &st));
  running = 0;
  expect_report(out, st);
  assert_string_equal("0 1 2", field(out, "fds"));
  assert_int_equal(n0, n1);     /* the spawn's own copy is closed */
}

static void own_process_group(void **state)
{
  char out[4096];
  int st;

  (void)state;
  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  assert_string_equal("1", field(out, "pgid_is_pid"));
}

/* An ignored signal survives an exec, a blocked one too: the run by hand
 * shows it, the spawn must undo both. */
static void signals_default_and_unblocked(void **state)
{
  struct sigaction ign;
  sigset_t blk;
  char out[4096];
  int st;

  (void)state;
  memset(&ign, 0, sizeof(ign));
  ign.sa_handler = SIG_IGN;
  assert_int_equal(0, sigaction(SIGPIPE, &ign, NULL));
  sigemptyset(&blk);
  sigaddset(&blk, SIGUSR1);
  assert_int_equal(0, sigprocmask(SIG_BLOCK, &blk, NULL));

  run_by_hand(probe, NULL, out, sizeof(out), &st);
  expect_report(out, st);
  assert_string_equal("ign", field(out, "sigpipe"));
  assert_true(list_has(field(out, "sigmask"), SIGUSR1));

  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  assert_string_equal("dfl", field(out, "sigpipe"));
  assert_string_equal("", field(out, "ignored"));
  assert_string_equal("", field(out, "sigmask"));
}

static void no_core_file(void **state)
{
  struct rlimit rl;
  char out[4096];
  int st;

  (void)state;
  if (raise_core(&rl) < 0)
    skip();
  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  assert_string_equal("0", field(out, "core_soft"));
  /* The hard limit as well: ircd's main() raises the soft one to it. */
  assert_string_equal("0", field(out, "core_hard"));
}

static void variable_removed(void **state)
{
  char out[4096];
  int st;

  (void)state;
  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  assert_string_equal("unset", field(out, "child_of"));
}

static void server_env_untouched(void **state)
{
  char out[4096];
  int st, n0 = 0, n1 = 0;

  (void)state;
  while (environ[n0])
    n0++;
  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  while (environ[n1])
    n1++;
  assert_null(getenv(CHILD_SPAWN_ENV));
  assert_int_equal(n0, n1);
}

/* A server whose own environment names another server (it was started
 * by one): the child is told this server, not that one. */
static void stale_variable_replaced(void **state)
{
  char out[4096];
  int st;

  (void)state;
  assert_int_equal(0, setenv(CHILD_SPAWN_ENV, "1", 1));
  assert_int_equal(0, run_spawned(child_spawn, probe, NULL, out, sizeof(out), &st));
  expect_report(out, st);
  assert_string_equal("unset", field(out, "child_of"));
  assert_string_equal("1", getenv(CHILD_SPAWN_ENV));
}

/* With no variable, child_after_exec() changes nothing (with it, it
 * closes descriptors), the fallback build's neither. */
static void by_hand_changes_nothing(void **state)
{
  const char *exes[2];
  struct rlimit rl;
  char out[4096], soft[32], hard[32];
  int st, i, core_told;

  (void)state;
  exes[0] = probe;
  exes[1] = probe_noclose;
  /* With a hard limit of 0 an unchanged limit cannot be told from a
   * child that set 0: the core lines are not checked then. */
  core_told = raise_core(&rl) == 0;
  rlim_text(rl.rlim_cur, soft, sizeof(soft));
  rlim_text(rl.rlim_max, hard, sizeof(hard));
  for (i = 0; i < 2; i++) {
    run_by_hand(exes[i], NULL, out, sizeof(out), &st);
    expect_report(out, st);
    if (core_told) {
      assert_string_equal(soft, field(out, "core_soft"));
      assert_string_equal(hard, field(out, "core_hard"));
    }
    assert_string_equal(field(out, "fds_at_start"), field(out, "fds"));
    assert_true(list_has(field(out, "fds"), decoy));
#ifdef __linux__
    assert_string_equal("0", field(out, "pdeathsig"));
#endif
    assert_string_equal("unset", field(out, "child_of"));
  }
}

/* Told a server that is not its parent (its server died before the
 * child's first statement), or a value that is no pid, it exits before
 * it reports anything. */
static void orphan_exits_at_start(void **state)
{
  char entry[64], *envp[2];
  char out[4096];
  int st, i;

  (void)state;
  for (i = 0; i < 2; i++) {
    if (i == 0)
      snprintf(entry, sizeof(entry), "%s=%ld", CHILD_SPAWN_ENV, (long)getppid());
    else
      snprintf(entry, sizeof(entry), "%s=not-a-pid", CHILD_SPAWN_ENV);
    envp[0] = entry;
    envp[1] = NULL;
    run_by_hand(probe, envp, out, sizeof(out), &st);
    assert_true(WIFEXITED(st));
    assert_int_equal(CHILD_EXIT_ORPHANED, WEXITSTATUS(st));
    assert_string_equal("", out);
  }
}

/* The test stands in for init: a subreaper, it inherits the probe when
 * the middle process (the server) dies, and reaps it. */
static void dies_with_its_server(void **state)
{
#ifdef __linux__
  char out[4096];
  int pidp[2], outp[2], st;
  pid_t got = 0;
  struct pollfd pfd;

  (void)state;
  assert_int_equal(0, prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0));
  subreaper = 1;
  assert_int_equal(0, pipe(pidp));
  assert_int_equal(0, pipe(outp));
  middle = fork();
  assert_true(middle >= 0);
  if (middle == 0) {
    char *argv[3];
    pid_t pid;
    int nul = open("/dev/null", O_RDWR);

    argv[0] = probe;
    argv[1] = (char *)"sleep";
    argv[2] = NULL;
    close(pidp[0]);
    close(outp[0]);
    if (nul < 0 || child_spawn(&pid, probe, argv, nul, outp[1], 2) < 0)
      _exit(1);
    close(outp[1]);
    close(nul);
    if (write(pidp[1], &pid, sizeof(pid)) != (ssize_t)sizeof(pid))
      _exit(1);
    for (;;)
      pause();
  }
  close(pidp[1]);
  close(outp[1]);
  pfd.fd = pidp[0];
  pfd.events = POLLIN;
  assert_true(poll(&pfd, 1, 10000) > 0);
  assert_int_equal(sizeof(got), read(pidp[0], &got, sizeof(got)));
  close(pidp[0]);
  assert_true(got > 0);
  running = got;
  /* Its report is out: child_after_exec() has run. */
  assert_true(read_report(outp[0], out, sizeof(out), "\nend\n", 10000) > 0);
  assert_string_equal("unset", field(out, "child_of"));

  assert_int_equal(0, kill(middle, SIGKILL));
  assert_int_equal(1, reap(middle, 5000, &st));
  middle = 0;
  assert_int_equal(1, reap(got, 2000, &st));
  running = 0;
  close(outp[0]);
  assert_true(WIFSIGNALED(st));
  assert_int_equal(SIGKILL, WTERMSIG(st));
#else
  (void)state;
  skip();
#endif
}

/* One failure: child_spawn() fails with posix_spawn()'s error (always
 * on glibc), or, on a C library that reports it as an exit status, the
 * child exits 127.  Either way no descriptor is left behind. */
static void missing_binary_fails(void **state)
{
  char *argv[2];
  char nope[1200];
  int p[2], nul, r, err, n0, n1, st;
  pid_t pid;

  (void)state;
  snprintf(nope, sizeof(nope), "%s/no-such-binary", probe_dir);
  argv[0] = nope;
  argv[1] = NULL;
  assert_int_equal(0, pipe(p));
  nul = open("/dev/null", O_RDWR);
  assert_true(nul > 2);
  n0 = count_fds();
  r = child_spawn(&pid, nope, argv, nul, p[1], 2);
  err = errno;
  if (r == 0)
    running = pid;              /* the teardown's, should a check fail */
  n1 = count_fds();
  close(nul);
  close(p[1]);
  close(p[0]);
#ifdef SPAWN_REPORTS_EXEC_FAILURE
  assert_int_equal(-1, r);
#endif
  if (r < 0) {
    print_message("    posix_spawn() refused it: %s\n", strerror(err));
    assert_int_equal(ENOENT, err);
  } else {
    print_message("    the C library reports it as an exit status\n");
    assert_int_equal(1, reap(pid, 10000, &st));
    running = 0;
    assert_true(WIFEXITED(st));
    assert_int_equal(127, WEXITSTATUS(st));
  }
  assert_int_equal(n0, n1);
}

/* What dumpable_kept_across_spawn's process between tells it, per spawn
 * (the probe, a missing binary, a descriptor that is none). */
struct kept {
  int set;                      /* it holds the value the case gave */
  int r[3], err[3];             /* child_spawn() */
  int st[3];                    /* the child's status, where one started */
  int after[3];                 /* PR_GET_DUMPABLE once child_spawn() returned */
};

/* Once child_spawn() returns, the server is as dumpable as it was before
 * (Linux; that it is not during the spawn is
 * killed_before_exec_dumps_no_core's): after a spawn that started its
 * child, after one that posix_spawn() failed, and after one that failed
 * before it, building its file actions (a descriptor -1 for 2: EBADF),
 * from 1 (a server started by hand) and from 0, and each failure is still
 * its own.  A process between (the server here) is given each value
 * first. */
static void dumpable_kept_across_spawn(void **state)
{
#ifdef __linux__
  int from;

  (void)state;
  for (from = 1; from >= 0; from--) {
    struct kept rep;
    struct pollfd pfd;
    int resp[2], st, i;

    assert_int_equal(0, pipe(resp));
    middle = fork();
    assert_true(middle >= 0);
    if (middle == 0) {
      char nope[1200], *argv[2];
      pid_t pid;
      int nul = open("/dev/null", O_RDWR);

      memset(&rep, 0, sizeof(rep));
      close(resp[0]);
      snprintf(nope, sizeof(nope), "%s/no-such-binary", probe_dir);
      rep.set = nul >= 0 && prctl(PR_SET_DUMPABLE, from, 0, 0, 0) == 0
        && prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == from;
      for (i = 0; i < 3 && rep.set; i++) {
        argv[0] = i == 1 ? nope : probe;
        argv[1] = NULL;
        rep.r[i] = child_spawn(&pid, argv[0], argv, nul, nul,
                               i == 2 ? -1 : 2);
        rep.err[i] = errno;
        rep.after[i] = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
        rep.st[i] = -1;
        if (rep.r[i] == 0 && waitpid(pid, &rep.st[i], 0) != pid)
          rep.st[i] = -1;
      }
      if (write(resp[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
        _exit(1);
      _exit(0);
    }
    close(resp[1]);
    assert_int_equal(1, reap(middle, 10000, &st));
    middle = 0;
    assert_true(WIFEXITED(st));
    assert_int_equal(0, WEXITSTATUS(st));
    pfd.fd = resp[0];
    pfd.events = POLLIN;
    assert_true(poll(&pfd, 1, 10000) > 0);
    assert_int_equal(sizeof(rep), read(resp[0], &rep, sizeof(rep)));
    close(resp[0]);
    assert_true(rep.set);
    print_message("    from %d: dumpable %d after a spawn, %d after a failed "
                  "one, %d after one failed before posix_spawn() (%s)\n",
                  from, rep.after[0], rep.after[1], rep.after[2],
                  rep.r[2] < 0 ? strerror(rep.err[2]) : "it started");
    assert_int_equal(0, rep.r[0]);
    assert_true(WIFEXITED(rep.st[0]));
    assert_int_equal(0, WEXITSTATUS(rep.st[0]));
    assert_int_equal(from, rep.after[0]);
#ifdef SPAWN_REPORTS_EXEC_FAILURE
    assert_int_equal(-1, rep.r[1]);
#endif
    if (rep.r[1] < 0)
      assert_int_equal(ENOENT, rep.err[1]);
    else {
      assert_true(WIFEXITED(rep.st[1]));
      assert_int_equal(127, WEXITSTATUS(rep.st[1]));
    }
    assert_int_equal(from, rep.after[1]);
    assert_int_equal(-1, rep.r[2]);
    assert_int_equal(EBADF, rep.err[2]);
    assert_int_equal(from, rep.after[2]);
  }
#else
  (void)state;
  skip();
#endif
}

/* The spawn left the decoy (the fallback is what runs), the child closed
 * it. */
static void fallback_closes_fds(void **state)
{
  char out[4096];
  int st;

  (void)state;
  assert_int_equal(0, child_spawn_closes_fds_noclose());
  assert_int_equal(0, run_spawned(child_spawn_noclose, probe_noclose, NULL,
                                  out, sizeof(out), &st));
  expect_report(out, st);
  assert_true(list_has(field(out, "fds_at_start"), decoy));
  assert_string_equal("0 1 2", field(out, "fds"));
  assert_string_equal("unset", field(out, "child_of"));
}

#ifdef HAVE_FD_FILTER
/* The low 32 bits of the system call's argument \a i, where BPF reads. */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
# define ARG_LO(i) (offsetof(struct seccomp_data, args[i]) + 4)
#else
# define ARG_LO(i) (offsetof(struct seccomp_data, args[i]))
#endif

/** Put one BPF instruction at \a f[*n]. */
static void bpf_put(struct sock_filter *f, unsigned short *n,
                    unsigned short code, unsigned char jt, unsigned char jf,
                    unsigned int k)
{
  f[*n].code = code;
  f[*n].jt = jt;
  f[*n].jf = jf;
  f[*n].k = k;
  (*n)++;
}

/** System call \a nr, whose flags are its argument \a arg, fails with
 * ENOENT when they hold O_DIRECTORY, and is allowed otherwise.  Another
 * call goes on to the next instruction with its number still loaded. */
static void deny_directory_open(struct sock_filter *f, unsigned short *n,
                                unsigned int nr, int arg)
{
  bpf_put(f, n, BPF_JMP | BPF_JEQ | BPF_K, 0, 4, nr);
  bpf_put(f, n, BPF_LD | BPF_W | BPF_ABS, 0, 0, ARG_LO(arg));
  bpf_put(f, n, BPF_JMP | BPF_JSET | BPF_K, 0, 1, O_DIRECTORY);
  bpf_put(f, n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | ENOENT);
  bpf_put(f, n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
}

/* A filter's answer that kills the process (SIGSYS, a core-dumping
 * signal), as under a policy that kills at a call it does not allow. */
#ifdef SECCOMP_RET_KILL_PROCESS
# define FILTER_KILLS SECCOMP_RET_KILL_PROCESS
#else
# define FILTER_KILLS SECCOMP_RET_KILL
#endif

/** A filter's answer to close_range(): it fails with \a err, or, with 0,
 * it is allowed. */
static unsigned int close_range_fails(int err)
{
  return err ? SECCOMP_RET_ERRNO | (unsigned int)err : SECCOMP_RET_ALLOW;
}

/** In this process and whatever it starts: close_range() gets
 * \a close_range_ret (close_range_fails(), FILTER_KILLS), and, with
 * \a no_proc, opening any directory fails with ENOENT, as opening
 * /proc/self/fd does where /proc is not mounted.  Only the process's own
 * system calls are seen, so the architecture is not checked.  @return 0,
 * or -1 when the kernel takes no filter here */
static int filter_fd_aids(unsigned int close_range_ret, int no_proc)
{
  struct sock_filter f[16];
  struct sock_fprog prog;
  unsigned short n = 0;

  bpf_put(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
          offsetof(struct seccomp_data, nr));
  if (close_range_ret != SECCOMP_RET_ALLOW) {
    bpf_put(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, __NR_close_range);
    bpf_put(f, &n, BPF_RET | BPF_K, 0, 0, close_range_ret);
  }
  if (no_proc) {
    deny_directory_open(f, &n, __NR_openat, 2);
#ifdef __NR_open
    deny_directory_open(f, &n, __NR_open, 1);
#endif
  }
  bpf_put(f, &n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  prog.len = n;
  prog.filter = f;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    return -1;
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0 ? 0 : -1;
}

#if defined(__NR_prctl) && defined(__NR_seccomp)
# define HAVE_PRCTL_FILTER 1
# if defined(SECCOMP_FILTER_FLAG_NEW_LISTENER) \
     && defined(SECCOMP_RET_USER_NOTIF) && defined(SECCOMP_IOCTL_NOTIF_RECV) \
     && defined(SECCOMP_GET_NOTIF_SIZES)
#  define HAVE_NOTIF_FILTER 1
# endif
#endif

#ifdef HAVE_PRCTL_FILTER
/** In this process and whatever it starts: prctl(PR_GET_DUMPABLE) gets
 * \a get_ret, and prctl(PR_SET_DUMPABLE) \a set_ret (FILTER_KILLS: it
 * kills the process).  With SECCOMP_RET_USER_NOTIF for \a get_ret the
 * filter has a listener, and whatever holds it answers each
 * PR_GET_DUMPABLE (answer_dumpable()).  @return the listener, 0 without
 * one, or -1 when the kernel takes no such filter */
static int filter_dumpable(unsigned int get_ret, unsigned int set_ret)
{
  struct sock_filter f[8];
  struct sock_fprog prog;
  unsigned short n = 0;
  unsigned long flags = 0;
  long r;

  bpf_put(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0,
          offsetof(struct seccomp_data, nr));
  bpf_put(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, __NR_prctl);
  bpf_put(f, &n, BPF_LD | BPF_W | BPF_ABS, 0, 0, ARG_LO(0));
  bpf_put(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, PR_GET_DUMPABLE);
  bpf_put(f, &n, BPF_RET | BPF_K, 0, 0, get_ret);
  bpf_put(f, &n, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, PR_SET_DUMPABLE);
  bpf_put(f, &n, BPF_RET | BPF_K, 0, 0, set_ret);
  bpf_put(f, &n, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
  prog.len = n;
  prog.filter = f;
#ifdef HAVE_NOTIF_FILTER
  if (get_ret == SECCOMP_RET_USER_NOTIF)
    flags = SECCOMP_FILTER_FLAG_NEW_LISTENER;
#endif
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    return -1;
  r = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
  return r < 0 ? -1 : (int)r;
}
#endif /* HAVE_PRCTL_FILTER */

#ifdef HAVE_NOTIF_FILTER
/** Answer each PR_GET_DUMPABLE that \a listener is told of with 2, the
 * kernel's answer for a process whose credentials changed (a set-user-ID
 * ircd, one with file capabilities) where fs.suid_dumpable is 2, writing
 * a byte to \a tally first: the byte is there before the call returns.
 * Runs until killed, or until its parent goes. */
static void answer_dumpable(int listener, pid_t parent, int tally)
{
  struct seccomp_notif_sizes sz;
  struct seccomp_notif *req;
  struct seccomp_notif_resp *resp;
  size_t rqlen, rslen;

  if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent
      || syscall(__NR_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sz) != 0)
    _exit(1);
  rqlen = sz.seccomp_notif > sizeof(*req) ? sz.seccomp_notif : sizeof(*req);
  rslen = sz.seccomp_notif_resp > sizeof(*resp)
    ? sz.seccomp_notif_resp : sizeof(*resp);
  if (!(req = malloc(rqlen)) || !(resp = malloc(rslen)))
    _exit(1);
  for (;;) {
    memset(req, 0, rqlen);
    if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, req) != 0) {
      if (errno == EINTR || errno == ENOENT)
        continue;
      _exit(1);
    }
    memset(resp, 0, rslen);
    resp->id = req->id;
    resp->val = 2;
    if (write(tally, "r", 1) != 1)
      _exit(1);
    ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, resp);
  }
}

/** The bytes waiting in \a fd (non-blocking), read and counted. */
static int drain_count(int fd)
{
  char buf[64];
  ssize_t n;
  int got = 0;

  while ((n = read(fd, buf, sizeof(buf))) > 0)
    got += (int)n;
  return got;
}
#endif /* HAVE_NOTIF_FILTER */

/* What dumpable_left_where_it_cannot_be_put_back's process between tells
 * it. */
struct untouched {
  int filtered;                 /* the filter is in place */
  int got, got_err;             /* its own PR_GET_DUMPABLE under it */
  int set, set_err;             /* its own PR_SET_DUMPABLE, where that
                                 * fails and does not kill */
  int after;                    /* PR_GET_DUMPABLE once child_spawn()
                                 * returned */
  int closes;                   /* child_spawn_closes_fds() there */
  int reads;                    /* PR_GET_DUMPABLE calls child_spawn()
                                 * made, -1 where no listener counts */
  int r, err;                   /* child_spawn() */
  int st;                       /* the probe's status */
};

/* What killed_before_exec_dumps_no_core's process between tells it. */
struct window {
  char unready[96];             /* what it could not set up, or "" */
  int closes;                   /* child_spawn_closes_fds() there */
  int control;                  /* a fork() of it, killed by the filter */
  int r, err;                   /* child_spawn() */
  int st;                       /* its child's status */
};

/* What the process between (the server) tells the case. */
struct between {
  int filtered;                 /* the filter is in place */
  int closes;                   /* child_spawn_closes_fds() there */
  int r, err;                   /* child_spawn() */
  int st;                       /* the probe's status */
};

/* child_lists_fds_where_close_range_fails: the descriptor limit raised
 * to (the server raises its own to the hard limit), the lowest one the
 * case can tell, the bound on a spawn and its reaping, and the runs. */
#define LISTED_LIMIT 524288
#define LISTED_MIN_LIMIT 262144
#define LISTED_BOUND_US 50000L
#define LISTED_RUNS 5

/* What that case's process between tells it, per spawn (child_spawn(),
 * the fallback build's) and run. */
struct listed {
  int filtered;                 /* the filter is in place */
  int held;                     /* it holds 100 to 299 and high */
  long limit;                   /* its descriptor limit, 0: not raised */
  int high;                     /* a descriptor far above those */
  struct {
    int r, err;                 /* the spawn */
    int st;                     /* the probe's status */
    long us;                    /* from the spawn to the reaping */
    int ended;                  /* the probe's report ran to its end */
    int all_at_start;           /* it held the decoy, 100, 299 and high
                                 * before child_after_exec() */
    char fds[64];               /* what it held after child_after_exec() */
  } run[2][LISTED_RUNS];
};
#endif /* HAVE_FD_FILTER */

/* glibc runs its closefrom action as close_range(), else by listing
 * /proc/self/fd, and fails the whole spawn (ENOENT) when neither works: a
 * kernel before 5.9 or a seccomp filter without close_range(), in a
 * chroot without /proc.  The spawn adds the action only where
 * /proc/self/fd opens, where it is sure to run, and closes there as it
 * does with no filter.  Without /proc it leaves the action out, also
 * where close_range() works (only a close_range() of the server's would
 * tell), and still starts the child, which holds only 0, 1 and 2 once
 * child_after_exec() has run.  A filter in a process between (the server
 * here) stands in for the system.  The descriptor limit is lowered
 * there: where close_range() fails and /proc cannot be opened, the child
 * closes one number at a time up to it. */
static void spawn_where_closefrom_might_fail(void **state)
{
#ifdef HAVE_FD_FILTER
  static const struct {
    int close_range_err, no_proc;
    const char *what;
  } cases[] = {
    { ENOSYS, 1, "close_range() ENOSYS, no /proc" },
    { EPERM, 1, "close_range() EPERM, no /proc" },
    { ENOSYS, 0, "close_range() ENOSYS, /proc" },
    { 0, 1, "close_range() works, no /proc" },
  };
  int closes_here = child_spawn_closes_fds();
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct between rep;
    struct pollfd pfd;
    char out[4096];
    int outp[2], resp[2], st;

    assert_int_equal(0, pipe(outp));
    assert_int_equal(0, pipe(resp));
    middle = fork();
    assert_true(middle >= 0);
    if (middle == 0) {
      struct rlimit rl;
      char *argv[2];
      pid_t pid;
      int nul = open("/dev/null", O_RDWR);

      memset(&rep, 0, sizeof(rep));
      argv[0] = probe;
      argv[1] = NULL;
      close(outp[0]);
      close(resp[0]);
      if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur > 1024) {
        rl.rlim_cur = 1024;
        setrlimit(RLIMIT_NOFILE, &rl);
      }
      if (nul >= 0
          && filter_fd_aids(close_range_fails(cases[i].close_range_err),
                            cases[i].no_proc) == 0) {
        rep.filtered = 1;
        rep.closes = child_spawn_closes_fds();
        rep.r = child_spawn(&pid, probe, argv, nul, outp[1], 2);
        rep.err = errno;
        if (rep.r == 0 && waitpid(pid, &rep.st, 0) != pid)
          rep.st = -1;
      }
      close(outp[1]);
      if (write(resp[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
        _exit(1);
      _exit(0);
    }
    close(outp[1]);
    close(resp[1]);
    assert_true(read_report(outp[0], out, sizeof(out), NULL, 10000) >= 0);
    close(outp[0]);
    pfd.fd = resp[0];
    pfd.events = POLLIN;
    assert_true(poll(&pfd, 1, 10000) > 0);
    assert_int_equal(sizeof(rep), read(resp[0], &rep, sizeof(rep)));
    close(resp[0]);
    assert_int_equal(1, reap(middle, 10000, &st));
    middle = 0;
    if (!rep.filtered) {
      print_message("    the kernel takes no seccomp filter here: "
                    "nothing to stand in for the system\n");
      skip();
    }
    if (rep.r < 0)
      print_message("    %s: child_spawn() failed: %s\n", cases[i].what,
                    strerror(rep.err));
    else
      print_message("    %s: started; the spawn closed %s\n",
                    cases[i].what, rep.closes ? "them" : "nothing");
    assert_int_equal(0, rep.r);
    expect_report(out, rep.st);
    assert_string_equal("0 1 2", field(out, "fds"));
    if (cases[i].no_proc)
      assert_int_equal(0, rep.closes);
    else
      assert_int_equal(closes_here, rep.closes);
    if (rep.closes)
      assert_string_equal("0 1 2", field(out, "fds_at_start"));
    else
      assert_true(list_has(field(out, "fds_at_start"), decoy));
  }
#else
  (void)state;
  print_message("    no seccomp filter on this system: nothing to stand in "
                "for a kernel without close_range() and a system without "
                "/proc\n");
  skip();
#endif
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

/* fork() copies the page tables: about 10 ms at 512 MB of 4 KB pages on
 * the host this was written on, and in proportion to the memory.  The
 * memory is kept to 4 KB pages: with transparent huge pages a fork()
 * copies one entry per 2 MB, under a millisecond at 512 MB, and could not
 * be told from the spawn. */
static void spawn_cost_flat(void **state)
{
  const size_t size = (size_t)512 << 20;
  volatile char *mem;
  char *argv[2];
  long us[10], median;
  size_t off;
  int i, nul, st, ok = 1;
  pid_t pid;

  (void)state;
#ifdef SPAWN_IS_A_FORK
  print_message("    glibc before 2.24 runs posix_spawn() as a fork(): its "
                "cost grows with the memory here\n");
  skip();
#endif
  argv[0] = probe;
  argv[1] = NULL;
  mem = malloc(size);
  assert_non_null(mem);
  no_huge_pages((char *)mem, size);
  for (off = 0; off < size; off += 4096)
    mem[off] = (char)off;
  for (i = 0; i < 10 && ok; i++) {
    long t0;
    int r;

    nul = open("/dev/null", O_RDWR);
    assert_true(nul > 2);
    t0 = now_us();
    r = child_spawn(&pid, probe, argv, nul, nul, nul);
    us[i] = now_us() - t0;
    close(nul);
    if (r < 0)
      ok = 0;
    else if (reap(pid, 10000, &st) != 1)
      ok = 0;
  }
  free((void *)mem);
  assert_true(ok);
  qsort(us, 10, sizeof(us[0]), cmp_long);
  median = (us[4] + us[5]) / 2;
  print_message("    spawn with 512 MB held: median %ld us, max %ld us\n",
                median, us[9]);
  assert_true(median < 5000);
}

#ifdef HAVE_DIRENT_READER
/* A getdents64() record as listing_reads_whole_records lays it out at the
 * end of a read: its first \a size bytes, d_reclen \a reclen, its name
 * (with its NUL where it has one), 'x' in the bytes after. */
static const struct {
  long size;
  unsigned short reclen;
  const char *name;
  size_t name_len;              /* bytes of name written, NUL included */
  long ret;
  int fd;
  const char *what;
} records[] = {
  { 10, 0, "", 0, -1, -1, "a read that ends inside a record's header" },
  { 19, 24, "", 0, -1, -1, "a length past the read" },
  { 24, 19, "", 0, -1, -1, "a length no longer than the header" },
  { 24, 24, "12345", 5, -1, -1, "a name with no NUL in its record" },
  { 24, 24, "123", 4, 24, 123, "descriptor 123" },
  { 24, 24, ".", 2, 24, -1, "\".\"" },
  { 24, 24, "12a", 4, 24, -1, "a name that is no number" },
  { 32, 32, "99999999999", 12, 32, -1, "a number too long for an int" },
};
#endif

/* child_after_exec() lists /proc/self/fd where close_range() fails.  Each
 * record of the listing is read only where it is whole within what
 * getdents64() read: its header, the length that header gives, and the
 * NUL ending its name.  The kernel writes no other record, so the reader
 * is given each one directly, laid at the end of what was read with an
 * inaccessible page after it: a byte read past the read kills the process
 * that reads it, a fork() per record. */
static void listing_reads_whole_records(void **state)
{
#ifdef HAVE_DIRENT_READER
  long page = sysconf(_SC_PAGESIZE);
  char *mem;
  size_t i;

  (void)state;
  mem = mmap(NULL, (size_t)page * 2, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert_true(mem != MAP_FAILED);
  assert_int_equal(0, mprotect(mem + page, (size_t)page, PROT_NONE));
  for (i = 0; i < sizeof(records) / sizeof(records[0]); i++) {
    char *rec = mem + page - records[i].size;
    char full[64];
    long got[2];
    int p[2], st;

    /* The whole record, then as much of it as the read holds. */
    memset(full, 'x', sizeof(full));
    memset(full, 0, 19);
    memcpy(full + 16, &records[i].reclen, sizeof(records[i].reclen));
    memcpy(full + 19, records[i].name, records[i].name_len);
    memcpy(rec, full, (size_t)records[i].size);
    assert_int_equal(0, pipe(p));
    middle = fork();
    assert_true(middle >= 0);
    if (middle == 0) {
      int fd = -2;

      /* The test runner's handler would catch the fault here. */
      signal(SIGSEGV, SIG_DFL);
      signal(SIGBUS, SIG_DFL);
      close(p[0]);
      got[0] = child_dirent_fd(rec, records[i].size, &fd);
      got[1] = fd;
      if (write(p[1], got, sizeof(got)) != (ssize_t)sizeof(got))
        _exit(1);
      _exit(0);
    }
    close(p[1]);
    assert_int_equal(1, reap(middle, 10000, &st));
    middle = 0;
    if (WIFSIGNALED(st))
      print_message("    %s: the reader died of signal %d (%s): it read "
                    "past the read\n", records[i].what, WTERMSIG(st),
                    strsignal(WTERMSIG(st)));
    assert_true(WIFEXITED(st));
    assert_int_equal(0, WEXITSTATUS(st));
    assert_int_equal(sizeof(got), read(p[0], got, sizeof(got)));
    close(p[0]);
    print_message("    %s: %ld, descriptor %ld\n", records[i].what, got[0],
                  got[0] < 0 ? -1L : got[1]);
    assert_int_equal(records[i].ret, got[0]);
    if (records[i].ret >= 0)
      assert_int_equal(records[i].fd, got[1]);
  }
  munmap(mem, (size_t)page * 2);
#else
  (void)state;
  skip();
#endif
}

#ifdef HAVE_FD_FILTER
/** In child_lists_fds_where_close_range_fails's process between: start
 * the probe with spawn \a v (0 child_spawn(), 1 the fallback build's),
 * time it to its reaping, and note it in \a rep's run \a i. */
static void listed_run(struct listed *rep, int v, int i)
{
  static const spawn_fn spawns[2] = { child_spawn, child_spawn_noclose };
  const char *exe = v ? probe_noclose : probe;
  char *argv[2];
  char out[4096];
  int p[2], nul, st = -1;
  long t0;
  pid_t pid;

  argv[0] = (char *)exe;
  argv[1] = NULL;
  rep->run[v][i].r = -1;
  if (pipe(p) != 0)
    return;
  nul = open("/dev/null", O_RDWR);
  t0 = now_us();
  rep->run[v][i].r = spawns[v](&pid, exe, argv, nul, p[1], 2);
  rep->run[v][i].err = errno;
  if (rep->run[v][i].r == 0 && waitpid(pid, &st, 0) != pid)
    st = -1;
  rep->run[v][i].us = now_us() - t0;
  rep->run[v][i].st = st;
  close(nul);
  close(p[1]);
  if (rep->run[v][i].r == 0
      && read_report(p[0], out, sizeof(out), NULL, 10000) >= 0) {
    const char *start = field(out, "fds_at_start");

    rep->run[v][i].ended = 0 == strcmp("", field(out, "end"));
    rep->run[v][i].all_at_start = list_has(start, decoy)
      && list_has(start, 100) && list_has(start, 299)
      && list_has(start, rep->high);
    snprintf(rep->run[v][i].fds, sizeof(rep->run[v][i].fds), "%s",
             field(out, "fds"));
  }
  close(p[0]);
}
#endif /* HAVE_FD_FILTER */

/* Where close_range() fails (a kernel before 5.9, a seccomp filter
 * without it) and /proc is mounted, child_after_exec() closes what
 * /proc/self/fd lists.  One close() per number up to the descriptor
 * limit, which the server raises to its hard limit, costs about 290 ms
 * at 524288 on the host this was written on (0.55 us a number; about
 * 400 ms under this case's filter), every spawn, inside the REHASH
 * check's inline wait.  The spawn with the listing costs 3 to 6 ms
 * there, in proportion to the highest descriptor held, not to the
 * limit (about 20 ms with one at 524287).  Bound: 50 ms, a third of the
 * loop's time at the lowest limit the case runs at (262144: 145 ms
 * there), and eight times the spawn's.  Both spawns: child_spawn(),
 * whose closefrom action (glibc lists /proc itself) leaves the child
 * nothing to close, and the fallback build's, whose child's listing is
 * the only close: the process between holds 200 descriptors from 100
 * up, more than one read of the directory takes, and 65535, far above
 * them. */
static void child_lists_fds_where_close_range_fails(void **state)
{
#ifdef HAVE_FD_FILTER
  static const char *const what[2] = { "child_spawn()",
                                       "the fallback build's spawn" };
  struct listed rep;
  struct pollfd pfd;
  long us[2][LISTED_RUNS], median[2];
  int resp[2], st, v, i;

  (void)state;
  assert_int_equal(0, pipe(resp));
  middle = fork();
  assert_true(middle >= 0);
  if (middle == 0) {
    struct rlimit rl;
    rlim_t want = LISTED_LIMIT;
    int k;

    memset(&rep, 0, sizeof(rep));
    close(resp[0]);
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
      if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < want)
        want = rl.rlim_max;
      rl.rlim_cur = want;
      if (setrlimit(RLIMIT_NOFILE, &rl) == 0)
        rep.limit = (long)want;
    }
    if (rep.limit >= LISTED_MIN_LIMIT
        && filter_fd_aids(close_range_fails(ENOSYS), 0) == 0) {
      rep.filtered = 1;
      rep.high = 65535;
      rep.held = dup2(decoy, rep.high) == rep.high;
      for (k = 0; k < 200 && rep.held; k++)
        rep.held = dup2(decoy, 100 + k) == 100 + k;
      for (v = 0; v < 2 && rep.held; v++)
        for (i = 0; i < LISTED_RUNS; i++)
          listed_run(&rep, v, i);
    }
    if (write(resp[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
      _exit(1);
    _exit(0);
  }
  close(resp[1]);
  /* The loop's runs take seconds: ten of about 400 ms. */
  assert_int_equal(1, reap(middle, 60000, &st));
  middle = 0;
  assert_true(WIFEXITED(st));
  assert_int_equal(0, WEXITSTATUS(st));
  pfd.fd = resp[0];
  pfd.events = POLLIN;
  assert_true(poll(&pfd, 1, 10000) > 0);
  assert_int_equal(sizeof(rep), read(resp[0], &rep, sizeof(rep)));
  close(resp[0]);
  if (rep.limit == 0) {
    print_message("    the descriptor limit cannot be raised here\n");
    skip();
  }
  if (rep.limit < LISTED_MIN_LIMIT) {
    print_message("    the descriptor limit here is at most %ld: a loop to "
                  "it cannot be told from a listing by its time\n",
                  rep.limit);
    skip();
  }
  if (!rep.filtered) {
    print_message("    the kernel takes no seccomp filter here: "
                  "nothing to stand in for the system\n");
    skip();
  }
  assert_true(rep.held);
  for (v = 0; v < 2; v++) {
    for (i = 0; i < LISTED_RUNS; i++) {
      if (rep.run[v][i].r < 0)
        print_message("    %s failed: %s\n", what[v],
                      strerror(rep.run[v][i].err));
      assert_int_equal(0, rep.run[v][i].r);
      assert_true(WIFEXITED(rep.run[v][i].st));
      assert_int_equal(0, WEXITSTATUS(rep.run[v][i].st));
      assert_true(rep.run[v][i].ended);
      assert_string_equal("0 1 2", rep.run[v][i].fds);
      if (v == 1)
        assert_true(rep.run[v][i].all_at_start);
      us[v][i] = rep.run[v][i].us;
    }
    qsort(us[v], LISTED_RUNS, sizeof(us[v][0]), cmp_long);
    median[v] = us[v][LISTED_RUNS / 2];
    print_message("    close_range() ENOSYS, /proc, descriptor limit %ld, "
                  "%s: spawn to reaping median %ld us, max %ld us\n",
                  rep.limit, what[v], median[v], us[v][LISTED_RUNS - 1]);
  }
  for (v = 0; v < 2; v++)
    assert_true(median[v] < LISTED_BOUND_US);
#else
  (void)state;
  print_message("    no seccomp filter on this system: nothing to stand in "
                "for a kernel without close_range()\n");
  skip();
#endif
}

/* Under a seccomp policy that kills a process at a call it does not
 * allow, one without close_range(), a spawn does not kill the server,
 * with /proc mounted or not (the server makes no close_range() of its
 * own), and starts its child.  The child inherits the filter and is
 * killed (SIGSYS) at its first close_range(), before the probe's report:
 * in glibc's closefrom action, before its exec, where the spawn adds that
 * action (/proc mounted), else in child_after_exec(), after the probe's
 * first line (it is run with "started", a line it writes before its
 * report) and before the report.  A filter in a process between
 * (the server here) stands in for the policy.  The process between is
 * dumpable, as a server is, with a core limit of 0 so that a kill leaves
 * no core file.  That limit does not stop the dump itself: before Linux
 * 5.16, a dump of the spawn's child, which shares the server's memory
 * until its exec, killed the server with it.  The spawn makes the server
 * not dumpable for its length (killed_before_exec_dumps_no_core). */
static void spawn_where_close_range_kills(void **state)
{
#ifdef HAVE_FD_FILTER
  static const struct {
    int no_proc;
    const char *what;
  } cases[] = {
    { 0, "/proc" },
    { 1, "no /proc" },
  };
  int closes_here = child_spawn_closes_fds();
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct between rep;
    struct pollfd pfd;
    char out[4096];
    int outp[2], resp[2], st;

    assert_int_equal(0, pipe(outp));
    assert_int_equal(0, pipe(resp));
    middle = fork();
    assert_true(middle >= 0);
    if (middle == 0) {
      static const struct rlimit no_core = { 0, 0 };
      char *argv[3];
      pid_t pid;
      int nul = open("/dev/null", O_RDWR);

      memset(&rep, 0, sizeof(rep));
      argv[0] = probe;
      argv[1] = (char *)"started";
      argv[2] = NULL;
      close(outp[0]);
      close(resp[0]);
      if (nul >= 0 && prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) == 0
          && setrlimit(RLIMIT_CORE, &no_core) == 0
          && filter_fd_aids(FILTER_KILLS, cases[i].no_proc) == 0) {
        rep.filtered = 1;
        rep.closes = child_spawn_closes_fds();
        rep.r = child_spawn(&pid, probe, argv, nul, outp[1], 2);
        rep.err = errno;
        rep.st = -1;
        if (rep.r == 0 && waitpid(pid, &rep.st, 0) != pid)
          rep.st = -1;
      }
      close(outp[1]);
      if (write(resp[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
        _exit(1);
      _exit(0);
    }
    close(outp[1]);
    close(resp[1]);
    assert_true(read_report(outp[0], out, sizeof(out), NULL, 10000) >= 0);
    close(outp[0]);
    assert_int_equal(1, reap(middle, 10000, &st));
    middle = 0;
    if (WIFSIGNALED(st))
      print_message("    %s: the process that spawned died of signal %d "
                    "(%s)\n", cases[i].what, WTERMSIG(st),
                    strsignal(WTERMSIG(st)));
    assert_true(WIFEXITED(st));
    assert_int_equal(0, WEXITSTATUS(st));
    pfd.fd = resp[0];
    pfd.events = POLLIN;
    assert_true(poll(&pfd, 1, 10000) > 0);
    assert_int_equal(sizeof(rep), read(resp[0], &rep, sizeof(rep)));
    close(resp[0]);
    if (!rep.filtered) {
      print_message("    the kernel takes no seccomp filter here: "
                    "nothing to stand in for the policy\n");
      skip();
    }
    if (rep.r < 0)
      print_message("    %s: child_spawn() failed: %s\n", cases[i].what,
                    strerror(rep.err));
    else if (rep.st != -1 && WIFSIGNALED(rep.st))
      print_message("    %s: started; the spawn closed %s; the child died "
                    "of signal %d (%s) %s\n", cases[i].what,
                    rep.closes ? "them" : "nothing", WTERMSIG(rep.st),
                    strsignal(WTERMSIG(rep.st)),
                    out[0] ? "after its exec" : "before its exec");
    else
      print_message("    %s: started; the child's status %d\n",
                    cases[i].what, rep.st);
    assert_int_equal(0, rep.r);
    if (cases[i].no_proc)
      assert_int_equal(0, rep.closes);
    else
      assert_int_equal(closes_here, rep.closes);
    assert_true(rep.st != -1 && WIFSIGNALED(rep.st));
    assert_int_equal(SIGSYS, WTERMSIG(rep.st));
    /* Killed in the spawn's closefrom action it never ran the probe;
     * killed in child_after_exec() it ran it, which wrote its first line
     * and nothing else. */
    assert_string_equal(rep.closes ? "" : "started\n", out);
  }
#else
  (void)state;
  print_message("    no seccomp filter on this system: nothing to stand in "
                "for the policy\n");
  skip();
#endif
}

/* Where the server cannot learn its dumpability (prctl() fails), holds a
 * value prctl() cannot set back (2: a set-user-ID ircd, or one with file
 * capabilities, where fs.suid_dumpable is 2), or cannot set it to 0, the
 * spawn leaves its dumpability as it is, and adds no closefrom action:
 * glibc would run it in a child that shares the server's memory,
 * dumpable, so that a policy killing the child there would dump it.  The
 * child closes the server's descriptors itself after its exec, and holds
 * only 0, 1 and 2 once child_after_exec() has run; the server's
 * dumpability is what it was once the spawn returns.  The spawn reads the
 * value once (counted where another process answers the reads).
 * child_spawn_closes_fds() answers 0 for the first two, from a read of
 * its own, and cannot know of the set that will fail.  A filter in a
 * process between (the server here, dumpable) fails PR_GET_DUMPABLE, or
 * has another process answer it with 2, and kills at PR_SET_DUMPABLE; or
 * it allows PR_GET_DUMPABLE and fails PR_SET_DUMPABLE: the process
 * between lives, and its child runs. */
static void dumpable_left_where_it_cannot_be_put_back(void **state)
{
#if defined(HAVE_FD_FILTER) && defined(HAVE_PRCTL_FILTER)
  static const struct {
    unsigned int get_ret, set_ret;
    int got;                    /* its own PR_GET_DUMPABLE under it */
    int predicts;               /* child_spawn_closes_fds() answers as
                                 * without the filter */
    const char *what;
  } cases[] = {
    { SECCOMP_RET_ERRNO | EPERM, FILTER_KILLS, -1, 0,
      "PR_GET_DUMPABLE fails" },
#ifdef HAVE_NOTIF_FILTER
    { SECCOMP_RET_USER_NOTIF, FILTER_KILLS, 2, 0,
      "PR_GET_DUMPABLE answers 2" },
#endif
    { SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO | EPERM, 1, 1,
      "PR_SET_DUMPABLE fails" },
  };
  int closes_here = child_spawn_closes_fds();
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct untouched rep;
    struct pollfd pfd;
    char out[4096];
    int outp[2], resp[2], st;

    assert_int_equal(0, pipe(outp));
    assert_int_equal(0, pipe(resp));
    middle = fork();
    assert_true(middle >= 0);
    if (middle == 0) {
      static const struct rlimit no_core = { 0, 0 };
      char *argv[2];
      pid_t pid, sup = 0;
      int nul = open("/dev/null", O_RDWR), lfd = -1, tally[2] = { -1, -1 };

      memset(&rep, 0, sizeof(rep));
      argv[0] = probe;
      argv[1] = NULL;
      close(outp[0]);
      close(resp[0]);
      rep.reads = -1;
      /* Dumpable, as a server is; a kill at PR_SET_DUMPABLE leaves no
       * core file. */
      if (nul >= 0 && prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) == 0
          && setrlimit(RLIMIT_CORE, &no_core) == 0
          && pipe(tally) == 0 && fcntl(tally[0], F_SETFL, O_NONBLOCK) == 0)
        lfd = filter_dumpable(cases[i].get_ret, cases[i].set_ret);
#ifdef HAVE_NOTIF_FILTER
      if (lfd > 0) {
        pid_t self = getpid();

        if ((sup = fork()) == 0)
          answer_dumpable(lfd, self, tally[1]);
        if (sup < 0)
          lfd = -1;
      }
#endif
      if (lfd >= 0) {
        rep.filtered = 1;
        errno = 0;
        rep.got = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
        rep.got_err = errno;
        if (cases[i].set_ret != FILTER_KILLS) {
          errno = 0;
          rep.set = prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
          rep.set_err = errno;
        }
        rep.closes = child_spawn_closes_fds();
#ifdef HAVE_NOTIF_FILTER
        drain_count(tally[0]);
#endif
        rep.r = child_spawn(&pid, probe, argv, nul, outp[1], 2);
        rep.err = errno;
#ifdef HAVE_NOTIF_FILTER
        if (sup > 0)
          rep.reads = drain_count(tally[0]);
#endif
        rep.after = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
        rep.st = -1;
        if (rep.r == 0 && waitpid(pid, &rep.st, 0) != pid)
          rep.st = -1;
      }
      if (sup > 0) {
        kill(sup, SIGKILL);
        waitpid(sup, NULL, 0);
      }
      close(outp[1]);
      if (write(resp[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
        _exit(1);
      _exit(0);
    }
    close(outp[1]);
    close(resp[1]);
    assert_true(read_report(outp[0], out, sizeof(out), NULL, 10000) >= 0);
    close(outp[0]);
    assert_int_equal(1, reap(middle, 10000, &st));
    middle = 0;
    if (WIFSIGNALED(st))
      print_message("    %s: the process that spawned died of signal %d "
                    "(%s)\n", cases[i].what, WTERMSIG(st),
                    strsignal(WTERMSIG(st)));
    assert_true(WIFEXITED(st));
    assert_int_equal(0, WEXITSTATUS(st));
    pfd.fd = resp[0];
    pfd.events = POLLIN;
    assert_true(poll(&pfd, 1, 10000) > 0);
    assert_int_equal(sizeof(rep), read(resp[0], &rep, sizeof(rep)));
    close(resp[0]);
    if (!rep.filtered) {
      print_message("    %s: the kernel takes no such seccomp filter here\n",
                    cases[i].what);
      if (i == 0)
        skip();
      continue;
    }
    print_message("    %s: its own PR_GET_DUMPABLE %d; "
                  "child_spawn_closes_fds() %d; the spawn %s",
                  cases[i].what, rep.got, rep.closes,
                  rep.r == 0 ? "started its child" : strerror(rep.err));
    if (rep.reads >= 0)
      print_message(", read the value %d time(s)", rep.reads);
    print_message("; the child held \"%s\" at its start, \"%s\" after "
                  "child_after_exec(); PR_GET_DUMPABLE %d after\n",
                  field(out, "fds_at_start"), field(out, "fds"), rep.after);
    assert_int_equal(cases[i].got, rep.got);
    if (cases[i].got < 0)
      assert_int_equal(EPERM, rep.got_err);
    if (cases[i].set_ret != FILTER_KILLS) {
      assert_int_equal(-1, rep.set);
      assert_int_equal(EPERM, rep.set_err);
    }
    assert_int_equal(0, rep.r);
    expect_report(out, rep.st);
    /* It answers from a read of its own: a set that will fail it cannot
     * know. */
    assert_int_equal(cases[i].predicts ? closes_here : 0, rep.closes);
    assert_true(list_has(field(out, "fds_at_start"), decoy));
    assert_string_equal("0 1 2", field(out, "fds"));
    if (rep.reads >= 0)
      assert_int_equal(1, rep.reads);
    assert_int_equal(cases[i].got, rep.after);
  }
#else
  (void)state;
  print_message("    no seccomp filter on this system: nothing to stand in "
                "for a prctl() that fails\n");
  skip();
#endif
}

#ifdef HAVE_FD_FILTER
/** In a process between: raise its core limit to the hard one.
 * @return 0, or -1 when that is 0 (or the limit cannot be read or set) */
static int raise_core_to_hard(struct rlimit *rl)
{
  if (getrlimit(RLIMIT_CORE, rl) != 0 || rl->rlim_max == 0)
    return -1;
  rl->rlim_cur = rl->rlim_max;
  return setrlimit(RLIMIT_CORE, rl);
}

/** Remove \a dir and the files in it.  @return how many files there were */
static int remove_dir(const char *dir)
{
  DIR *d = opendir(dir);
  struct dirent *de;
  char path[1200];
  int n = 0;

  if (d) {
    while ((de = readdir(d)))
      if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) {
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (unlink(path) == 0)
          n++;
      }
    closedir(d);
  }
  rmdir(dir);
  return n;
}
#endif /* HAVE_FD_FILTER */

/* posix_spawn() on glibc runs its child in the server's memory until the
 * exec.  A child killed there by a seccomp policy (here: in glibc's
 * closefrom action, at close_range()) dumps that memory where the server
 * is dumpable, and before Linux 5.16 the dump killed every process that
 * shared it: the server.  The spawn makes the server not dumpable for its
 * length, so that child dumps nothing and dies alone, on every kernel.
 * Seen in the child's status: no core dump (WCOREDUMP), where a fork() of
 * the process between (the server here), killed by the same filter,
 * dumps one.  The dumps go to the case's own directory: it runs only
 * where kernel.core_pattern names a file there (no program, no other
 * directory), and removes what was written. */
static void killed_before_exec_dumps_no_core(void **state)
{
#ifdef HAVE_FD_FILTER
  struct window rep;
  struct pollfd pfd;
  char dir[64], pattern[256];
  int resp[2], st, fd, files;
  ssize_t n;

  (void)state;
  if ((fd = open("/proc/sys/kernel/core_pattern", O_RDONLY)) < 0) {
    print_message("    kernel.core_pattern cannot be read here: where a dump "
                  "goes is not known\n");
    skip();
  }
  n = read(fd, pattern, sizeof(pattern) - 1);
  close(fd);
  pattern[n > 0 ? n : 0] = '\0';
  pattern[strcspn(pattern, "\n")] = '\0';
  if (n <= 0 || pattern[0] == '|' || strchr(pattern, '/')) {
    print_message("    kernel.core_pattern is \"%s\": a dump would go to a "
                  "program or another directory, not this case's\n",
                  pattern);
    skip();
  }
  snprintf(dir, sizeof(dir), "child_spawn_core.XXXXXX");
  if (!mkdtemp(dir)) {
    print_message("    no directory can be made in the current one (%s): "
                  "nowhere for the dumps to go\n", strerror(errno));
    skip();
  }
  if (pipe(resp) != 0) {
    remove_dir(dir);
    fail();
  }
  middle = fork();
  if (middle == 0) {
    struct rlimit rl;
    char *argv[2];
    pid_t pid, control;
    int nul = open("/dev/null", O_RDWR);

    memset(&rep, 0, sizeof(rep));
    argv[0] = probe;
    argv[1] = NULL;
    close(resp[0]);
    if (nul < 0 || chdir(dir) != 0)
      snprintf(rep.unready, sizeof(rep.unready), "no directory to dump in");
    else if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0)
      snprintf(rep.unready, sizeof(rep.unready), "it cannot be dumpable");
    else if (raise_core_to_hard(&rl) != 0)
      snprintf(rep.unready, sizeof(rep.unready), "the hard core limit is 0");
    else if (filter_fd_aids(FILTER_KILLS, 0) != 0)
      snprintf(rep.unready, sizeof(rep.unready), "the kernel takes no "
               "seccomp filter");
    if (!rep.unready[0]) {
      rep.closes = child_spawn_closes_fds();
      rep.control = -1;
      if ((control = fork()) == 0) {
        syscall(__NR_close_range, ~0U, ~0U, 0U);
        _exit(0);
      }
      if (control > 0 && waitpid(control, &rep.control, 0) != control)
        rep.control = -1;
      rep.r = child_spawn(&pid, probe, argv, nul, nul, 2);
      rep.err = errno;
      rep.st = -1;
      if (rep.r == 0 && waitpid(pid, &rep.st, 0) != pid)
        rep.st = -1;
    }
    if (write(resp[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
      _exit(1);
    _exit(0);
  }
  close(resp[1]);
  st = -1;
  if (middle > 0 && reap(middle, 30000, &st) == 1)
    middle = 0;
  files = remove_dir(dir);
  assert_true(middle >= 0);
  assert_int_equal(0, middle);
  if (WIFSIGNALED(st))
    print_message("    the process that spawned died of signal %d (%s)\n",
                  WTERMSIG(st), strsignal(WTERMSIG(st)));
  assert_true(WIFEXITED(st));
  assert_int_equal(0, WEXITSTATUS(st));
  pfd.fd = resp[0];
  pfd.events = POLLIN;
  assert_true(poll(&pfd, 1, 10000) > 0);
  assert_int_equal(sizeof(rep), read(resp[0], &rep, sizeof(rep)));
  close(resp[0]);
  if (rep.unready[0]) {
    print_message("    %s here: the case cannot be set up\n", rep.unready);
    skip();
  }
  if (!rep.closes) {
    print_message("    the spawn adds no closefrom action here: no child of "
                  "it is killed before its exec\n");
    skip();
  }
  if (rep.control == -1 || !WIFSIGNALED(rep.control)
      || !WCOREDUMP(rep.control)) {
    print_message("    a process the filter kills dumps no core here (status "
                  "%d): what the spawn prevents cannot be seen\n",
                  rep.control);
    skip();
  }
  if (rep.r < 0)
    print_message("    child_spawn() failed: %s\n", strerror(rep.err));
  else if (rep.st != -1 && WIFSIGNALED(rep.st))
    print_message("    the control dumped a core; the spawn's child died of "
                  "signal %d (%s), %s; %d core file(s) written\n",
                  WTERMSIG(rep.st), strsignal(WTERMSIG(rep.st)),
                  WCOREDUMP(rep.st) ? "dumping a core" : "dumping none",
                  files);
  else
    print_message("    the spawn's child's status %d\n", rep.st);
  assert_int_equal(0, rep.r);
  assert_true(rep.st != -1 && WIFSIGNALED(rep.st));
  assert_int_equal(SIGSYS, WTERMSIG(rep.st));
  assert_false(WCOREDUMP(rep.st));
#else
  (void)state;
  print_message("    no seccomp filter on this system: nothing to kill the "
                "spawn's child before its exec\n");
  skip();
#endif
}

int main(int argc, char **argv)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(only_fds_0_to_2, setup, teardown),
    cmocka_unit_test_setup_teardown(fds_given_below_their_number, setup, teardown),
    cmocka_unit_test_setup_teardown(own_process_group, setup, teardown),
    cmocka_unit_test_setup_teardown(signals_default_and_unblocked, setup, teardown),
    cmocka_unit_test_setup_teardown(no_core_file, setup, teardown),
    cmocka_unit_test_setup_teardown(variable_removed, setup, teardown),
    cmocka_unit_test_setup_teardown(server_env_untouched, setup, teardown),
    cmocka_unit_test_setup_teardown(stale_variable_replaced, setup, teardown),
    cmocka_unit_test_setup_teardown(by_hand_changes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(orphan_exits_at_start, setup, teardown),
    cmocka_unit_test_setup_teardown(dies_with_its_server, setup, teardown),
    cmocka_unit_test_setup_teardown(missing_binary_fails, setup, teardown),
    cmocka_unit_test_setup_teardown(dumpable_kept_across_spawn, setup, teardown),
    cmocka_unit_test_setup_teardown(fallback_closes_fds, setup, teardown),
    cmocka_unit_test_setup_teardown(spawn_where_closefrom_might_fail, setup, teardown),
    cmocka_unit_test_setup_teardown(listing_reads_whole_records, setup, teardown),
    cmocka_unit_test_setup_teardown(child_lists_fds_where_close_range_fails, setup, teardown),
    cmocka_unit_test_setup_teardown(spawn_where_close_range_kills, setup, teardown),
    cmocka_unit_test_setup_teardown(dumpable_left_where_it_cannot_be_put_back, setup, teardown),
    cmocka_unit_test_setup_teardown(killed_before_exec_dumps_no_core, setup, teardown),
    cmocka_unit_test_setup_teardown(spawn_cost_flat, setup, teardown),
  };
  const char *slash = argc > 0 ? strrchr(argv[0], '/') : NULL;

  /* The probes are beside the suite, wherever it is run from. */
  if (slash)
    snprintf(probe_dir, sizeof(probe_dir), "%.*s", (int)(slash - argv[0]), argv[0]);
  else
    snprintf(probe_dir, sizeof(probe_dir), ".");
  return cmocka_run_group_tests(tests, group_setup, NULL);
}
