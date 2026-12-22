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
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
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
 * DEFAULT on macOS (only what the file actions name is inherited).  Each
 * child closes them as well, in child_after_exec(): elsewhere, and where
 * glibc's action is left out (no /proc, or a dumpability the spawn cannot
 * set and put back: spawn_closes()), that is the only close, a dynamic
 * loader's time after the exec.  CHILD_SPAWN_TEST_NO_CLOSEFROM forces
 * that case for a test build. */
#if !defined(CHILD_SPAWN_TEST_NO_CLOSEFROM)
# if defined(__APPLE__) && defined(POSIX_SPAWN_CLOEXEC_DEFAULT)
#  define SPAWN_CLOEXEC_DEFAULT 1
# elif defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#  if __GLIBC_PREREQ(2, 34)
#   define SPAWN_CLOSEFROM 1
#   define SPAWN_CLOSEFROM_GLIBC 1
#  endif
# elif defined(__FreeBSD__) && defined(__FreeBSD_version)
#  if __FreeBSD_version >= 1301000
#   define SPAWN_CLOSEFROM 1
#  endif
# endif
#endif

#ifdef SPAWN_CLOSEFROM_GLIBC
/** Whether glibc's closefrom action is sure to run in this process:
 * whether /proc/self/fd opens.  glibc runs the action as close_range();
 * where that fails (a kernel before 5.9, a seccomp filter without it) it
 * lists /proc/self/fd and closes what it finds; and where that cannot be
 * opened either (no /proc, as in a chroot) the whole spawn fails with
 * ENOENT.  The spawned process has this one's kernel, filter, root,
 * mounts and user, so what opens here opens there.  Without /proc the
 * action could still run, by close_range(), but only a close_range()
 * here would tell, and the server never makes one: a seccomp policy that
 * kills a process at a call it does not allow, without close_range(),
 * would kill the server at every spawn.  There the action is left out
 * and the child closes the descriptors itself after its exec.  Asked at
 * each spawn, not once: the server may chroot after it starts.  In
 * child_spawn() it is asked while the server is not dumpable
 * (spawn_not_dumpable()): a process opens its own /proc/self/fd whatever
 * its dumpability. */
static int closefrom_action_runs(void)
{
  int fd;

  if ((fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
    return 0;
  close(fd);
  return 1;
}
#endif

/** The server's dumpability as read now: 0 or 1, the values prctl() can
 * set back, or -1: where prctl() cannot read it, where it is 2 (a
 * set-user-ID ircd, or one with file capabilities, where
 * fs.suid_dumpable is 2), which prctl() cannot set back, and off
 * Linux. */
static int spawn_saved_dumpable(void)
{
#if defined(__linux__) && defined(PR_SET_DUMPABLE)
  int was = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);

  if (was == 0 || was == 1)
    return was;
#endif
  return -1;
}

/** Make the server not dumpable for a spawn (Linux), until
 * spawn_dumpable_again() puts the value back.  posix_spawn() on Linux
 * (glibc, musl) runs its child in this process's memory until the exec
 * (CLONE_VM | CLONE_VFORK).  A child killed there by a signal that dumps
 * core dumps that memory where it is dumpable, and before Linux 5.16 the
 * dump killed every process that shared it: the server.  Such a kill is
 * a seccomp policy's at a call it does not allow (dumping core since
 * Linux 4.11), such as the close_range() of glibc's closefrom action.
 * Memory that is not dumpable is not dumped, on any kernel, so the child
 * ends alone; its exec gives it a dumpability of its own.  The server is
 * not dumpable from before child_spawn() builds the spawn's attributes,
 * file actions and environment copy until posix_spawn() has returned:
 * microseconds, in the server's main thread, one spawn at a time
 * (include/child_spawn.h); not for the child's life.  The value this
 * returns is the one decision: the closefrom action is added only where
 * the set to 0 succeeded (spawn_closes()), so the action never runs in a
 * child of a dumpable server.  Read and set at each spawn: a seccomp
 * policy that kills a process at prctl(), or at these options of it,
 * kills the server at each spawn.
 * @return the value to put back, 0 or 1, or -1 where the dumpability is
 * left as it is and nothing is to be put back: spawn_saved_dumpable()
 * gave -1, or the set to 0 failed */
static int spawn_not_dumpable(void)
{
  int was = spawn_saved_dumpable();

#if defined(__linux__) && defined(PR_SET_DUMPABLE)
  if (was >= 0 && prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
    was = -1;
#endif
  return was;
}

/** Put back the dumpability spawn_not_dumpable() saved in \a was (-1:
 * nothing to put back).  errno is kept. */
static void spawn_dumpable_again(int was)
{
#if defined(__linux__) && defined(PR_SET_DUMPABLE)
  int e = errno;

  if (was >= 0)
    prctl(PR_SET_DUMPABLE, was, 0, 0, 0);
  errno = e;
#else
  (void)was;
#endif
}

/** Whether a spawn whose server is not dumpable where \a was is 0 or 1
 * (spawn_not_dumpable()) has the C library close the server's other
 * descriptors.  With glibc's closefrom action only where it is sure to
 * run (closefrom_action_runs()) and the server is not dumpable while it
 * runs: glibc runs the action in a child that shares the server's memory
 * until the exec, and a child killed there (by a seccomp policy, at its
 * close_range()) dumps that memory where it is dumpable, which before
 * Linux 5.16 killed the server with it.  Elsewhere the spawn's
 * dumpability plays no part. */
static int spawn_closes(int was)
{
#if defined(SPAWN_CLOSEFROM_GLIBC)
  return was >= 0 && closefrom_action_runs();
#else
  (void)was;
# if defined(SPAWN_CLOEXEC_DEFAULT) || defined(SPAWN_CLOSEFROM)
  return 1;
# else
  return 0;
# endif
#endif
}

/* From a read of the dumpability alone: whether a spawn will be able to
 * set it to 0 is known only when it tries. */
int child_spawn_closes_fds(void)
{
  return spawn_closes(spawn_saved_dumpable());
}

#if defined(__linux__) && defined(SYS_getdents64)
/** One record of getdents64(), laid out as the kernel writes it (its
 * struct linux_dirent64): d_reclen counts the record with its padding,
 * d_name ends with a NUL. */
struct child_dirent64 {
  uint64_t d_ino;
  int64_t d_off;
  unsigned short d_reclen;
  unsigned char d_type;
  char d_name[1];
};

/* The test build (CHILD_SPAWN_TEST_DIRENT) calls the record reader. */
#ifdef CHILD_SPAWN_TEST_DIRENT
# define CHILD_DIRENT_LINKAGE
long child_dirent_fd(const char *rec, long left, int *fd);
#else
# define CHILD_DIRENT_LINKAGE static
#endif

/** The getdents64() record at \a rec, \a left bytes of the read from it
 * on.  Nothing is read past the record, nor past \a left: its header
 * (up to its name) must fit there before its length is read, that length
 * must hold the header and a byte of name and fit there too, and a name
 * that is a number must end with its NUL inside it.
 * @return its length, with \a *fd the descriptor its name gives (-1 for
 * none: "." and "..", a number too long for an int), or -1 for a record
 * that is not whole there */
CHILD_DIRENT_LINKAGE long child_dirent_fd(const char *rec, long left, int *fd)
{
  const long head = (long)offsetof(struct child_dirent64, d_name);
  const char *name = rec + head, *end;
  unsigned short len;
  int v;

  if (left < head)
    return -1;
  memcpy(&len, rec + offsetof(struct child_dirent64, d_reclen), sizeof(len));
  if (len <= head || len > left)
    return -1;
  end = rec + len;
  *fd = -1;
  /* "." and "..": no digit.  A number too long for an int is no
   * descriptor's. */
  if (*name < '0' || *name > '9')
    return len;
  for (v = 0; name < end && *name >= '0' && *name <= '9'; name++) {
    if (v > (INT_MAX - 9) / 10)
      return len;
    v = v * 10 + (*name - '0');
  }
  if (name == end)
    return -1;
  if (!*name)
    *fd = v;
  return len;
}

/** Close every descriptor from \a from up that /proc/self/fd lists, but
 * the listing's own.  System calls only (open(), getdents64(), lseek(),
 * close()), no allocation: it runs in whatever state the process is in.
 * A read that closed something starts the listing again from its
 * beginning, so nothing that closing moves is passed over; it ends with
 * a listing from its beginning to its end that closed nothing.
 * @return 0, or -1 when /proc/self/fd cannot be opened or read, or lists
 * a record that is not whole (what is not closed is then left to the
 * caller) */
static int child_close_listed(int from)
{
  union {
    uint64_t align;
    char b[4096];
  } buf;
  long n, at, len;
  int dir, fd, closed;

  if ((dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
    return -1;
  while ((n = syscall(SYS_getdents64, dir, buf.b, sizeof(buf.b))) > 0) {
    closed = 0;
    for (at = 0; at < n; at += len) {
      if ((len = child_dirent_fd(buf.b + at, n - at, &fd)) < 0) {
        n = -1;
        break;
      }
      if (fd < from || fd == dir)
        continue;
      close(fd);
      closed = 1;
    }
    if (n < 0 || (closed && lseek(dir, 0, SEEK_SET) != 0)) {
      n = -1;
      break;
    }
  }
  close(dir);
  return n < 0 ? -1 : 0;
}
#endif

/** Close every descriptor from \a from up.  Linux's close_range(), or
 * closefrom() on the BSDs and Solaris, is one call.  Where close_range()
 * fails (a kernel before 5.9, a seccomp filter without it), the
 * descriptors /proc/self/fd lists are closed.  Only where that cannot be
 * opened or read is every number up to the descriptor limit closed, one
 * close() each: a blocked loop in proportion to the limit, which the
 * server raises to its hard limit (0.3 to 0.4 s at 524288).  Never glibc's
 * closefrom(): where close_range() fails and /proc/self/fd cannot be
 * opened, it aborts the process. */
static void child_close_from(int from)
{
#if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) \
    || defined(__DragonFly__) || defined(__sun)
  closefrom(from);
#else
  int fd, max;

#if defined(__linux__) && defined(SYS_close_range)
  if (syscall(SYS_close_range, (unsigned)from, ~0U, 0U) == 0)
    return;
#endif
#if defined(__linux__) && defined(SYS_getdents64)
  if (child_close_listed(from) == 0)
    return;
#endif
  max = (int)sysconf(_SC_OPEN_MAX);
  if (max < 0 || max > 1048576)
    max = 1048576;
  for (fd = from; fd < max; fd++)
    close(fd);
#endif
}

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
  int err, i, was, have_attr = 0, have_fa = 0;

#ifdef SPAWN_CLOEXEC_DEFAULT
  flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
  src[0] = fd0;
  src[1] = fd1;
  src[2] = fd2;
  /* Not dumpable from here until it is put back below out: (Linux),
   * where its value can be set and put back; the closefrom action goes
   * by whether it was set.  Every way out passes there. */
  was = spawn_not_dumpable();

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
  /* After the dup2s, which read some of what it closes.  Left out where
   * it might fail the spawn, or run in a child sharing the server's
   * memory while that is dumpable: the child closes them itself. */
  if (spawn_closes(was)
      && (err = posix_spawn_file_actions_addclosefrom_np(&fa, 3)) != 0)
    goto out;
#endif

  snprintf(entry, sizeof(entry), "%s=%ld", CHILD_SPAWN_ENV, (long)getpid());
  if (!(env = child_environ(entry))) {
    err = ENOMEM;
    goto out;
  }
  err = posix_spawn(pid, exe, &fa, &attr, argv, env);

out:
  spawn_dumpable_again(was);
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
  /* Every descriptor of the server's goes, in every child: where the
   * spawn closed them this finds none, where it could not this is the
   * only close. */
  child_close_from(3);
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
