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
 * by child_after_exec() elsewhere).  Every signal is at its default and
 * none is blocked; the child leads a process group of its own; its
 * environment is the server's with CHILD_SPAWN_ENV set to the server's
 * pid.  The cost does not depend on the server's memory (no fork()).
 * The child is not reaped here.  A C library that cannot report an
 * exec failure here shows it as exit status 127.
 * @return 0 with \a *pid set, or -1 with errno: posix_spawn()'s error
 * (ENOENT for a missing \a exe on glibc), or a failure building the
 * attributes or the environment.  Nothing is left open either way. */
extern int child_spawn(pid_t *pid, const char *exe, char *const argv[],
                       int fd0, int fd1, int fd2);

/** How this build keeps the server's descriptors out of a child: 1 when
 * child_spawn() closes them itself, so the child holds only 0, 1 and 2
 * from its first statement; 0 when the C library cannot and
 * child_after_exec() closes them. */
extern const int child_spawn_closes_fds;

/** The first statement of each of the server's child modes.  With
 * CHILD_SPAWN_ENV set (a child_spawn() child): no core file (both
 * RLIMIT_CORE limits 0), every descriptor above 2 closed where the spawn
 * could not, killed when its parent dies (Linux, PR_SET_PDEATHSIG), an
 * exit with CHILD_EXIT_ORPHANED at once when its parent is not the pid
 * named (its server died before this ran, or the value is no pid), and
 * the variable removed.  Without it (run by hand) nothing changes. */
extern void child_after_exec(void);

/** Close every descriptor from \a from up, in one call where the system
 * has one.  System calls only: usable between fork() and exec. */
extern void child_close_from(int from);

#endif /* INCLUDED_child_spawn_h */
