/*
 * IRC - Internet Relay Chat, include/child_exec.h
 *
 * What a child of the server does between fork() and exec, shared by the
 * REHASH precheck (conf_precheck.c) and GitSync's sync process
 * (gitsync_spawn.c).  Standalone: no ircd header.
 */
#ifndef INCLUDED_child_exec_h
#define INCLUDED_child_exec_h

/** In a forked child, before exec: async-signal-safe calls only.
 *
 * Every signal's disposition goes back to the default (the server's
 * handlers write to its signal pipe: none may run in the child) and the
 * signal mask is emptied, so the caller blocks every signal around its
 * fork() and the child never runs a handler of the server's.  The child
 * gets a process group of its own, so killing the group takes whatever it
 * started and a group signal for the server does not reach it.  Its core
 * limit is 0.  On Linux it is sent SIGKILL when the server dies
 * (PR_SET_PDEATHSIG).  Every descriptor above \a keep_upto_fd is closed:
 * the server's sockets, its store and its poll set, few of them marked
 * close-on-exec.
 *
 * The caller has set up descriptors 0..\a keep_upto_fd by then.  It
 * calls this last before execv(), and _exit(127)s when that returns.
 */
extern void child_exec_prepare(int keep_upto_fd);

#endif /* INCLUDED_child_exec_h */
