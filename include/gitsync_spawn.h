/*
 * IRC - Internet Relay Chat, include/gitsync_spawn.h
 *
 * Starting GitSync's sync process (gitsync_child.h) and killing it, as
 * the REHASH check is started (conf_precheck.c).  Standalone: no ircd
 * header.
 */
#ifndef INCLUDED_gitsync_spawn_h
#define INCLUDED_gitsync_spawn_h

#include <sys/types.h>

/** A running sync process and the server's ends of its two pipes. */
struct gitsync_proc {
  pid_t pid;
  int req_fd;   /**< write end of the child's stdin; non-blocking, close-on-exec */
  int rec_fd;   /**< read end of the child's stdout; non-blocking, close-on-exec */
};

/** Start \a exe with GITSYNC_CHILD_ARG: stdin and stdout are pipes, stderr
 * is /dev/null, and nothing else of the server's is open in it.  The
 * child is the leader of a process group of its own.  The child is not
 * reaped here.  The server registers its pid with register_child() at
 * once (the event loop's reaper reports it) and, at the end of the record
 * pipe, waitpid()s it itself with WNOHANG, in case the SIGCHLD was lost;
 * a test waitpid()s it.  Started with posix_spawn() (child_spawn.h): an
 * exec that fails is -1 with its error (ENOENT for a missing \a exe on
 * glibc), or, on a C library that cannot report it, exit status 127.
 * @return 0 ok, -1 with errno set (nothing is left open, no child) */
extern int gitsync_spawn(const char *exe, struct gitsync_proc *proc);

/** Whether gitsync_kill() may signal \a pid: only a pid above 0.  0 and
 * less are an idle struct (zeroed, or -1 for no child): kill(0) and
 * kill(-1) would reach the server's own group and every process it may
 * signal. */
extern int gitsync_kill_pid_ok(pid_t pid);

/** SIGKILL the child's process group.  Call it while the pid is not yet
 * reaped, so the group is still the child's.  A struct whose pid
 * gitsync_kill_pid_ok() refuses is left alone. */
extern void gitsync_kill(const struct gitsync_proc *proc);

#endif /* INCLUDED_gitsync_spawn_h */
