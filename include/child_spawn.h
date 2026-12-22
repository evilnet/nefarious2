/*
 * IRC - Internet Relay Chat, include/child_spawn.h
 *
 * Starting a child of the server's (the REHASH check, GitSync's sync
 * process) with posix_spawn(), and what the child does first after the
 * exec.  Standalone: no ircd header.
 */
#ifndef INCLUDED_child_spawn_h
#define INCLUDED_child_spawn_h

#include <sys/types.h>

/** The variable child_spawn() adds to the child's environment: the
 * server's pid, in decimal.  Never set in the server's own. */
#define CHILD_SPAWN_ENV "IRCD_CHILD_OF"

/** The exit status of a child whose server is gone at its first
 * statement (child_after_exec()), in each of the server's child modes. */
#define CHILD_EXIT_ORPHANED 67

/** Start \a exe with \a argv: \a fd0, \a fd1 and \a fd2 become its 0, 1
 * and 2 (one descriptor may be given for several), and nothing else of
 * the server's is inherited (closed by the spawn where the C library can,
 * child_spawn_closes_fds(), and by child_after_exec() in every child).
 * Every signal is at its default and none is blocked; the child leads a
 * process group of its own; its environment is the server's with
 * CHILD_SPAWN_ENV set to the server's pid.  Its cost does not grow with
 * the server's memory, except where posix_spawn() runs as a fork():
 * glibc before 2.24, and under valgrind.  On Linux the server is not
 * dumpable while this builds the spawn's attributes, file actions and
 * environment copy and runs posix_spawn() (microseconds, in the main
 * thread; not for the child's life), so that a child killed before its
 * exec (by a seccomp policy, say) ends alone, on every kernel: glibc runs
 * it in the server's memory until then, and before Linux 5.16 its core
 * dump killed the server with it.  The server's dumpability is as it was
 * once this returns, on every way out.  Where it cannot be read, is 2,
 * which prctl() cannot set back, or cannot be set to 0, it is left alone,
 * and the spawn leaves the closing of the server's descriptors to the
 * child.  The server calls prctl() for this at each spawn: a seccomp
 * policy that kills a process at prctl(), or at some of its options,
 * kills the server at each spawn.  Call it
 * from the server's main thread: on Linux the child is killed when the
 * thread that started it exits (PR_SET_PDEATHSIG is per thread), not only
 * the process.  The child is not reaped here.  A C library that cannot
 * report an exec failure here shows it as exit status 127.
 * @return 0 with \a *pid set, or -1 with errno: posix_spawn()'s error
 * (ENOENT for a missing \a exe on glibc), or a failure building the
 * attributes, the file actions (EBADF for a descriptor that can be none)
 * or the environment.  Nothing is left open either way. */
extern int child_spawn(pid_t *pid, const char *exe, char *const argv[],
                       int fd0, int fd1, int fd2);

/** Whether child_spawn() called now closes the server's descriptors
 * itself, so that the child holds only 0, 1 and 2 from its first
 * statement: 1 where the C library has a way to (a closefrom action,
 * POSIX_SPAWN_CLOEXEC_DEFAULT) and it is sure to run in this process
 * without a risk to the server (on glibc: /proc/self/fd opens, which
 * glibc lists where its close_range() fails, never asked by a
 * close_range() of the server's own; and the server's dumpability is 0
 * or 1, which the spawn sets to 0 while the action runs in a child
 * sharing its memory, and puts back).  0 where child_after_exec() is the
 * first to close them: where the C library has no way to, and on glibc
 * without /proc or where the dumpability is 2 or cannot be read.  This
 * reads the dumpability and does not set it, so it cannot know of a set
 * to 0 that fails: child_spawn() decides at each spawn by its own set,
 * and leaves the action out where that fails, also where this answered
 * 1. */
extern int child_spawn_closes_fds(void);

/** The first statement of each of the server's child modes.  With
 * CHILD_SPAWN_ENV set (a child_spawn() child): no core file (both
 * RLIMIT_CORE limits 0), every descriptor above 2 closed (without /proc
 * and without close_range() as well), killed when its parent dies (Linux,
 * PR_SET_PDEATHSIG), an exit with CHILD_EXIT_ORPHANED at once when its
 * parent is not the pid named (its server died before this ran, or the
 * value is no pid), and the variable removed.  Without it (run by hand)
 * nothing changes. */
extern void child_after_exec(void);

#endif /* INCLUDED_child_spawn_h */
