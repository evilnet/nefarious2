/*
 * IRC - Internet Relay Chat, ircd/child_spawn.c
 *
 * Starting a child of the server's with posix_spawn(), and the child's
 * own setup after the exec (include/child_spawn.h).  Standalone: no ircd
 * header.
 */
#include "config.h"

#include "child_spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#ifdef __FreeBSD__
#include <sys/param.h>          /* __FreeBSD_version */
#endif

extern char **environ;

/* How the spawn keeps the server's other descriptors out of the child,
 * chosen at compile time (no configure check): a closefrom action where
 * the C library has one (glibc 2.34, FreeBSD 13.1), POSIX_SPAWN_CLOEXEC_
 * DEFAULT on macOS (only what the file actions name is inherited).
 * Elsewhere child_after_exec() closes them, a dynamic loader's time after
 * the exec.  CHILD_SPAWN_TEST_NO_CLOSEFROM forces that last case for a
 * test build. */
#if !defined(CHILD_SPAWN_TEST_NO_CLOSEFROM)
# if defined(__APPLE__) && defined(POSIX_SPAWN_CLOEXEC_DEFAULT)
#  define SPAWN_CLOEXEC_DEFAULT 1
# elif defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 34)
#   define SPAWN_CLOSEFROM 1
#  endif
# elif defined(__FreeBSD__) && defined(__FreeBSD_version)
#  if __FreeBSD_version >= 1301000
#   define SPAWN_CLOSEFROM 1
#  endif
# endif
#endif
#if !defined(SPAWN_CLOSEFROM) && !defined(SPAWN_CLOEXEC_DEFAULT)
# define CHILD_CLOSES_FDS 1
const int child_spawn_closes_fds = 0;
#else
const int child_spawn_closes_fds = 1;
#endif

#ifdef CHILD_CLOSES_FDS
/* Close every descriptor from \a from up, where the spawn could not.  One
 * close() per number up to the hard limit costs a blocked loop in
 * proportion to it (300 ms and more at 524288); closefrom() or Linux's
 * close_range() is one call.  The BSDs and Solaris are named here as well
 * as tested for: a configure that was not regenerated does not define
 * HAVE_CLOSEFROM. */
static void child_close_from(int from)
{
#if defined(HAVE_CLOSEFROM) || defined(__FreeBSD__) || defined(__OpenBSD__) \
    || defined(__NetBSD__) || defined(__DragonFly__) || defined(__sun)
  closefrom(from);
#else
  int fd, max;

#if defined(__linux__) && defined(SYS_close_range)
  if (syscall(SYS_close_range, (unsigned)from, ~0U, 0U) == 0)
    return;
#endif
  max = (int)sysconf(_SC_OPEN_MAX);
  if (max < 0 || max > 1048576)
    max = 1048576;
  for (fd = from; fd < max; fd++)
    close(fd);
#endif
}
#endif /* CHILD_CLOSES_FDS */

/** The server's environment without any CHILD_SPAWN_ENV entry (the
 * server may have been started by one), and \a entry at its end.  The
 * strings are the server's own: free only the array. */
static char **child_environ(char *entry)
{
  static const char name[] = CHILD_SPAWN_ENV "=";
  size_t n = 0, i, j = 0;
  char **env;

  while (environ && environ[n])
    n++;
  if (!(env = malloc((n + 2) * sizeof(*env))))
    return NULL;
  for (i = 0; i < n; i++)
    if (strncmp(environ[i], name, sizeof(name) - 1) != 0)
      env[j++] = environ[i];
  env[j++] = entry;
  env[j] = NULL;
  return env;
}

int child_spawn(pid_t *pid, const char *exe, char *const argv[],
                int fd0, int fd1, int fd2)
{
  short flags = POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK
    | POSIX_SPAWN_SETPGROUP;
  posix_spawnattr_t attr;
  posix_spawn_file_actions_t fa;
  sigset_t all, none;
  char entry[sizeof(CHILD_SPAWN_ENV) + 24];
  char **env = NULL;
  int src[3], copy[3] = { -1, -1, -1 };
  int err, i, have_attr = 0, have_fa = 0;

#ifdef SPAWN_CLOEXEC_DEFAULT
  flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
  src[0] = fd0;
  src[1] = fd1;
  src[2] = fd2;

  /* Every signal to its default: one the server ignores (SIGPIPE) would
   * survive the exec.  sigfillset() names SIGKILL and SIGSTOP as well,
   * which posix_spawn() passes over.  No signal blocked, and a process
   * group of its own, so killing the group takes whatever the child
   * starts, and a signal for the server's group does not reach it. */
  if ((err = posix_spawnattr_init(&attr)) != 0)
    goto out;
  have_attr = 1;
  sigfillset(&all);
  sigemptyset(&none);
  if ((err = posix_spawnattr_setflags(&attr, flags)) != 0
      || (err = posix_spawnattr_setsigdefault(&attr, &all)) != 0
      || (err = posix_spawnattr_setsigmask(&attr, &none)) != 0
      || (err = posix_spawnattr_setpgroup(&attr, 0)) != 0)
    goto out;

  if ((err = posix_spawn_file_actions_init(&fa)) != 0)
    goto out;
  have_fa = 1;
  for (i = 0; i < 3; i++) {
    /* The dup2s run in order: a descriptor given for i that is an
     * earlier number would already be overwritten.  It goes through a
     * copy above 2, closed here once the child has it. */
    if (src[i] >= 0 && src[i] < i) {
      if ((copy[i] = fcntl(src[i], F_DUPFD_CLOEXEC, 3)) < 0) {
        err = errno;
        goto out;
      }
      src[i] = copy[i];
    }
    if ((err = posix_spawn_file_actions_adddup2(&fa, src[i], i)) != 0)
      goto out;
  }
#ifdef SPAWN_CLOSEFROM
  /* After the dup2s, which read some of what it closes. */
  if ((err = posix_spawn_file_actions_addclosefrom_np(&fa, 3)) != 0)
    goto out;
#endif

  snprintf(entry, sizeof(entry), "%s=%ld", CHILD_SPAWN_ENV, (long)getpid());
  if (!(env = child_environ(entry))) {
    err = ENOMEM;
    goto out;
  }
  err = posix_spawn(pid, exe, &fa, &attr, argv, env);

out:
  free(env);
  for (i = 0; i < 3; i++)
    if (copy[i] >= 0)
      close(copy[i]);
  if (have_fa)
    posix_spawn_file_actions_destroy(&fa);
  if (have_attr)
    posix_spawnattr_destroy(&attr);
  if (err) {
    errno = err;
    return -1;
  }
  return 0;
}

void child_after_exec(void)
{
  static const struct rlimit no_core = { 0, 0 };
  const char *val = getenv(CHILD_SPAWN_ENV);
  char *end;
  long server;

  /* Run by hand: nothing changes. */
  if (!val)
    return;
  /* A child that crashes leaves no core file: the server's limit
   * (set_core_limit()) is inherited, and a file that crashes the parser
   * would leave one at every try.  The hard limit too, so the child's
   * own set_core_limit() cannot raise it again. */
  setrlimit(RLIMIT_CORE, &no_core);
#ifdef CHILD_CLOSES_FDS
  /* The spawn could not: every descriptor of the server's goes. */
  child_close_from(3);
#endif
#ifdef __linux__
  /* The server gone, the child goes: nothing is left to read its
   * output or to kill it at its deadline.  Set here, after the exec: an
   * exec of a binary with file capabilities clears it. */
  prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif
  /* After the prctl(): a server that died before it is seen here, one
   * that dies after it sends the signal. */
  errno = 0;
  server = strtol(val, &end, 10);
  if (errno || end == val || *end || server != (long)getppid())
    _exit(CHILD_EXIT_ORPHANED);
  unsetenv(CHILD_SPAWN_ENV);
}
