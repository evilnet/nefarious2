/*
 * IRC - Internet Relay Chat, ircd/conf_precheck.c
 *
 * The REHASH precheck (include/conf_precheck.h).  Standalone: no ircd
 * header, so a CMocka suite links it alone.
 */
#include "config.h"

#include "conf_precheck.h"
#include "child_exec.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/** The file the server was started as (conf_precheck_started()), or
 * empty when that is not known. */
static char started_as[PATH_MAX];

void conf_precheck_started(const char *argv0)
{
  char real[PATH_MAX];

  started_as[0] = '\0';
  if (!argv0 || !strchr(argv0, '/') || !realpath(argv0, real))
    return;
  memcpy(started_as, real, strlen(real) + 1);
}

const char *conf_precheck_binary(const char *self, const char *spath)
{
  struct stat image, file;
  int have_image = stat(self, &image) == 0;
  int have_started = started_as[0] && stat(started_as, &file) == 0
      && S_ISREG(file.st_mode) && access(started_as, X_OK) == 0;

  if (have_image) {
    if (have_started && image.st_dev == file.st_dev
        && image.st_ino == file.st_ino)
      return self;
    if (stat(spath, &file) == 0 && image.st_dev == file.st_dev
        && image.st_ino == file.st_ino)
      return self;
  }
  return have_started ? started_as : spath;
}

/** Exit status of "ircd -k" when the configuration has errors
 * (init_conf() failed: main() returns 7). */
#define CHKCONF_ERRORS 7

static long elapsed_ms(const struct timespec *t0)
{
  struct timespec t;

  clock_gettime(CLOCK_MONOTONIC, &t);
  return (t.tv_sec - t0->tv_sec) * 1000L + (t.tv_nsec - t0->tv_nsec) / 1000000L;
}

/* In the child, between fork() and exec: async-signal-safe calls only.
 * Every signal is blocked on entry (conf_precheck_run()). */
static void run_check(const char *exe, const char *dpath, const char *conf,
                      int wfd)
{
  char *argv[7];
  int fd;

  if ((fd = open("/dev/null", O_RDONLY)) < 0
      || dup2(fd, 0) < 0 || dup2(wfd, 1) < 0 || dup2(wfd, 2) < 0)
    _exit(127);
  /* Signals, process group, core limit, the server's descriptors, and
   * death with the server (child_exec.c). */
  child_exec_prepare(2);
  argv[0] = (char *)exe;
  argv[1] = (char *)"-k";
  argv[2] = (char *)"-d";
  argv[3] = (char *)dpath;
  argv[4] = (char *)"-f";
  argv[5] = (char *)conf;
  argv[6] = NULL;
  execv(exe, argv);
  _exit(127);
}

/* End @a out (@a used bytes so far) with a line saying how the check
 * ended, over the tail of its output if there is no room. */
static void note_end(char *out, size_t outlen, size_t used, const char *note)
{
  size_t n = strlen(note);

  if (n >= outlen)
    n = outlen - 1;
  if (used + n > outlen - 1)    /* over the tail, the newline kept */
    used = n + 1 <= outlen - 1 ? outlen - 2 - n : outlen - 1 - n;
  if (used > 0 && out[used - 1] != '\n' && used + n + 1 <= outlen - 1)
    out[used++] = '\n';
  memcpy(out + used, note, n);
  out[used + n] = '\0';
}

static enum conf_precheck_result
precheck_run(const char *exe, const char *dpath, const char *conf,
             int timeout_ms, char *out, size_t outlen);

enum conf_precheck_result
conf_precheck_run(const char *exe, const char *dpath, const char *conf,
                  int timeout_ms, char *out, size_t outlen)
{
  struct sigaction chld, dfl;
  enum conf_precheck_result res;
  int restore = 0;

  /* SIGCHLD ignored (the kqueue engine does so) has the kernel reap the
   * check, and waitpid() could never tell how it ended: default for the
   * check's lifetime.  A handler is left alone: it only queues an event,
   * and the event loop's waitpid(-1) cannot run before this returns. */
  if (sigaction(SIGCHLD, NULL, &chld) == 0
      && (chld.sa_handler == SIG_IGN || (chld.sa_flags & SA_NOCLDWAIT))) {
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    restore = sigaction(SIGCHLD, &dfl, NULL) == 0;
  }
  res = precheck_run(exe, dpath, conf, timeout_ms, out, outlen);
  if (restore)
    sigaction(SIGCHLD, &chld, NULL);
  return res;
}

/** Check whether @a pid has exited. WNOWAIT keeps the pid and its process
 * group from being reused before the group kill and reap.
 * @return 1 if exited, 0 if still running, or -1 on error. */
static int exited(pid_t pid)
{
  siginfo_t si;
  int r;

  do {
    memset(&si, 0, sizeof(si));
    r = waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT);
  } while (r < 0 && errno == EINTR);
  if (r < 0)
    return -1;
  return si.si_pid == pid;
}

static enum conf_precheck_result
precheck_run(const char *exe, const char *dpath, const char *conf,
             int timeout_ms, char *out, size_t outlen)
{
  struct timespec t0, exited_at;
  size_t used = 0;
  char note[160];
  int p[2], status, done = 0, eof = 0, wait_error = 0, i;
  sigset_t all, old;
  pid_t pid, r;

  out[0] = '\0';
  if (pipe(p) < 0) {
    snprintf(note, sizeof(note), "it could not be started: pipe(): %s\n",
             strerror(errno));
    note_end(out, outlen, 0, note);
    return CONF_PRECHECK_FAILED;
  }
  i = fcntl(p[0], F_GETFL);
  if (i < 0 || fcntl(p[0], F_SETFL, i | O_NONBLOCK) < 0) {
    i = errno;
    close(p[0]);
    close(p[1]);
    snprintf(note, sizeof(note), "it could not be started: fcntl(): %s\n",
             strerror(i));
    note_end(out, outlen, 0, note);
    return CONF_PRECHECK_FAILED;
  }
  /* No signal handler of the server's may run in the child before it
   * resets them. */
  sigfillset(&all);
  sigprocmask(SIG_BLOCK, &all, &old);
  pid = fork();
  if (pid == 0)
    run_check(exe, dpath, conf, p[1]);
  i = errno;
  /* Here as well as in the child: the group must exist before a timeout
   * can kill it, whichever of the two runs first. */
  if (pid > 0)
    setpgid(pid, pid);
  sigprocmask(SIG_SETMASK, &old, NULL);
  if (pid < 0) {
    close(p[0]);
    close(p[1]);
    snprintf(note, sizeof(note), "it could not be started: fork(): %s\n",
             strerror(i));
    note_end(out, outlen, 0, note);
    return CONF_PRECHECK_FAILED;
  }
  close(p[1]);

  /* Drain its output while it runs so a full pipe cannot stall it.
   * Check for exit and stop reading by the deadline. */
  clock_gettime(CLOCK_MONOTONIC, &t0);
  while (!done || !eof) {
    long left = timeout_ms - elapsed_ms(&t0);
    char buf[1024];
    ssize_t n;

    if (left <= 0)
      break;
    if (!eof) {
      struct pollfd pfd = { p[0], POLLIN, 0 };

      if (poll(&pfd, 1, left < 50 ? (int)left : 50) < 0
          && errno != EINTR)
        break;
      while ((n = read(p[0], buf, sizeof(buf))) > 0) {
        size_t take = (size_t)n;

        if (take > outlen - 1 - used)
          take = outlen - 1 - used;
        memcpy(out + used, buf, take);
        used += take;
        left = timeout_ms - elapsed_ms(&t0);
        if (left <= 0)
          break;
      }
      if (left <= 0)
        break;
      if (n == 0 || (errno != EAGAIN && errno != EINTR))
        eof = 1;
    } else {
      struct timespec ten = { 0, 10000000 };

      nanosleep(&ten, NULL);
    }
    if (!done) {
      i = exited(pid);
      if (i < 0) {
        wait_error = errno;
        break;
      }
      if (i) {
        done = 1;
        clock_gettime(CLOCK_MONOTONIC, &exited_at);
      }
    }
    /* Exited with the pipe still open: something it started holds it.
     * What the check said is in once it has exited. */
    if (done && !eof && elapsed_ms(&exited_at) >= 200)
      break;
  }
  out[used] = '\0';
  close(p[0]);
  if (wait_error == ECHILD) {
    note_end(out, outlen, used, "it was reaped elsewhere\n");
    return CONF_PRECHECK_FAILED;
  }
  /* Anything it left behind, and the check itself if it is still
   * running: its pid is not reaped yet, so the group is still its. */
  kill(-pid, SIGKILL);
  kill(pid, SIGKILL);

  if (!done) {
    /* Reaped within a second, or left: a check stuck in uninterruptible
     * sleep must not hold the server.  The event loop's SIGCHLD handling
     * reaps it once it goes. */
    for (i = 0; i < 100; i++) {
      struct timespec ten = { 0, 10000000 };

      r = waitpid(pid, &status, WNOHANG);
      if (r == pid || (r < 0 && errno != EINTR))
        break;
      nanosleep(&ten, NULL);
    }
    if (wait_error)
      snprintf(note, sizeof(note), "it could not be waited for: waitid(): %s\n",
               strerror(wait_error));
    else
      snprintf(note, sizeof(note), "it did not finish in %d ms\n", timeout_ms);
    note_end(out, outlen, used, note);
    return CONF_PRECHECK_FAILED;
  }
  do {
    r = waitpid(pid, &status, 0);
  } while (r < 0 && errno == EINTR);
  if (r < 0) {
    snprintf(note, sizeof(note), "it could not be reaped: waitpid(): %s\n",
             strerror(errno));
    note_end(out, outlen, used, note);
    return CONF_PRECHECK_FAILED;
  }
  if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
    return CONF_PRECHECK_OK;
  if (WIFEXITED(status) && WEXITSTATUS(status) == CHKCONF_ERRORS)
    return CONF_PRECHECK_ERRORS;
  if (WIFSIGNALED(status))
    snprintf(note, sizeof(note), "it died of signal %d (%s)\n",
             WTERMSIG(status), strsignal(WTERMSIG(status)));
  else if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
    snprintf(note, sizeof(note), "it could not be run (%s: exit status "
             "127)\n", exe);
  else
    snprintf(note, sizeof(note), "it exited with status %d\n",
             WIFEXITED(status) ? WEXITSTATUS(status) : -1);
  note_end(out, outlen, used, note);
  return CONF_PRECHECK_FAILED;
}
