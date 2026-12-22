/*
 * IRC - Internet Relay Chat, include/gitsync_child.h
 *
 * GitSync's sync process: "ircd --gitsync-sync", started by the server
 * (gitsync_spawn.h) so that a sync that never ends can be killed at its
 * deadline.  It reads a request (gitsync_proto.h) on stdin to EOF, runs
 * the sync (gitsync_git.h) and writes the records on stdout.
 *
 * Exit status:
 *    0  it ran to its end; the records carry the result
 *   64  run by hand (stdin is a terminal)
 *   65  another protocol; it wrote the "proto" record and nothing else
 *   66  a malformed or over-long request; it wrote no records
 *   67  the server that started it was gone at its first statement
 *       (CHILD_EXIT_ORPHANED, child_spawn.h); it wrote no records
 *  127  exec failed, on a C library whose posix_spawn() cannot report
 *       it (elsewhere the spawn itself fails)
 * Anything else, or a signal, is a crash or the deadline's alarm.
 */
#ifndef INCLUDED_gitsync_child_h
#define INCLUDED_gitsync_child_h

/** The one argument that selects the mode. */
#define GITSYNC_CHILD_ARG "--gitsync-sync"

/** The mode itself, main()'s first act when started with
 * GITSYNC_CHILD_ARG.  Includes no server header and touches none of the
 * server's state.
 * @return the process's exit status */
extern int gitsync_child_main(void);

#endif /* INCLUDED_gitsync_child_h */
