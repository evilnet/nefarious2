/*
 * IRC - Internet Relay Chat, include/gitsync_sched.h
 * Copyright (C) 2025 Nefarious Development
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */
/** @file
 * @brief GitSync - when a sync process starts, ends and is applied.
 *
 * Pure: the server (gitsync.c) feeds it the events of the one sync that
 * can run at a time and does what it answers.  A request starts a sync
 * from IDLE (RUNNING: the process is alive).  The end of the process's
 * record pipe and its reap end RUNNING, in either order, the second of
 * them answering APPLY (APPLYING: the server applies the result, inline)
 * or, for a process the deadline or a shutdown killed, DROP (nothing of
 * it is applied).  gss_applied() ends APPLYING, whichever it was, and
 * answers START_QUEUED when a force came in the meantime: the server then
 * starts that one as it starts any forced sync.
 *
 * Beside it, the helpers the server's completion uses: the deadline's
 * bounds, the opers waiting for a result, the check that drops a result
 * whose repository or branch changed while it ran, and the texts that
 * say where a sync was.  Includes no server header: its CMocka suite
 * links it alone.
 */
#ifndef INCLUDED_gitsync_sched_h
#define INCLUDED_gitsync_sched_h

#include <stddef.h>

enum gss_state { GSS_IDLE, GSS_RUNNING, GSS_APPLYING };
enum gss_act { GSA_NONE, GSA_START, GSA_SKIP, GSA_JOIN_QUEUED, GSA_APPLY, GSA_DROP, GSA_KILL, GSA_START_QUEUED };
struct gss {
  enum gss_state state;
  int queued;        /* a forced sync waits for the running one */
  int eof, reaped;   /* the running child's record pipe closed; it was reaped */
  int killed;        /* the deadline or a shutdown killed it */
  int repair_next;   /* the next sync repairs first (Q3) */
  int result_ok;     /* its records held a complete result whose status is OK */
};

/** A process's scheduler: IDLE, nothing queued, and repair_next set --
 * its first sync repairs, since a sync killed before a restart or a
 * crash may have left a lock file or its clone directory behind. */
extern void gss_init(struct gss *s);
/** IDLE: START (RUNNING, eof, reaped, killed and result_ok cleared).
 * RUNNING or APPLYING: a force joins the queued sync (JOIN_QUEUED, queued
 * set, however many force); anything else is SKIP. */
extern enum gss_act gss_request(struct gss *s, int force);
/** The record pipe closed, every record read: \a result_ok when they held
 * a complete result (its "end" arrived) whose status is OK.  APPLY or DROP
 * once both it and the reap are in, else NONE (and NONE again for a
 * second end).
 *
 * When both are in, repair_next is decided (the server asks for a repair
 * exactly while it is set): cleared only when the result was complete
 * and OK and the server did not kill the sync, set in every other case
 * -- a crash, a non-zero exit, a failed status (a repair that could not
 * remove a lock among them), a kill.  The exit status is no input: on the
 * kqueue engine it is always lost, and an "end" is written only after
 * the whole of the git work. */
extern enum gss_act gss_eof(struct gss *s, int result_ok);
/** The child was reaped (with its exit status or without it: the
 * scheduler never needs it).  Answers as gss_eof(); a second reap of the
 * same child is NONE. */
extern enum gss_act gss_reaped(struct gss *s);
/** RUNNING and not yet killed: KILL, killed = repair_next = 1.  Else
 * NONE. */
extern enum gss_act gss_deadline(struct gss *s);
/** APPLYING -> IDLE; START_QUEUED when a force is queued (queued
 * cleared), else NONE.  NONE outside APPLYING. */
extern enum gss_act gss_applied(struct gss *s);
/** The server goes down, or GITSYNC_ENABLE was turned off: the queued
 * sync is dropped (in any state); a running one not yet killed is KILL,
 * killed = repair_next = 1.  Else NONE. */
extern enum gss_act gss_shutdown(struct gss *s);

/** The bounds GITSYNC_DEADLINE is used within, in seconds. */
#define GSS_DEADLINE_MIN 30
#define GSS_DEADLINE_MAX 3600
/** \a secs (GITSYNC_DEADLINE) within GSS_DEADLINE_MIN..GSS_DEADLINE_MAX. */
extern int gss_deadline_clamp(int secs);

/** At most this many opers are told one sync's result by name. */
#define GSS_WAITERS_MAX 8
/** An oper waiting for a sync's result: found again by numeric when it
 * is told (gone by then: skipped), \a remote when the force came from
 * another server. */
struct gss_waiter { char numeric[6]; int remote; };
struct gss_waiters {
  int count;
  struct gss_waiter w[GSS_WAITERS_MAX];
};
/** Add \a numeric to \a l.
 * @return 1 added, 0 already waiting, -1 not kept: the list is full (or
 * the numeric does not fit). */
extern int gss_waiter_add(struct gss_waiters *l, const char *numeric, int remote);
/** Tell every waiter of \a l, in the order they came: \a find returns
 * the one a numeric names now (NULL: gone, skipped), \a tell is called
 * with it.  \a l is empty after. */
extern void gss_waiters_tell(struct gss_waiters *l,
                             void *(*find)(void *ctx, const char *numeric),
                             void (*tell)(void *ctx, void *who, int remote),
                             void *ctx);
/** START_QUEUED: \a from's waiters become \a to's (\a to is replaced),
 * \a from is empty after. */
extern void gss_waiters_take(struct gss_waiters *to, struct gss_waiters *from);

/** Why a result is dropped when what it was fetched under changed while
 * the sync ran. */
#define GSS_CONFIG_CHANGED "the configuration changed during the sync; not applied"
/** What a sync was fetched under, or what the configuration says now:
 * the remote and the branch, and what the remote is trusted by -- the
 * host fingerprint a request carries (GITSYNC_HOST_FINGERPRINT, else the
 * one trusted on first use this run), GITSYNC_CA_FILE and
 * GITSYNC_CERT_TAG.  NULL reads as "". */
struct gss_conf {
  const char *url;
  const char *branch;
  const char *host_fp;
  const char *ca_file;
  const char *cert_tag;
};
/** A result fetched under \a was, the configuration now \a now: NULL
 * when every field is the same, else GSS_CONFIG_CHANGED (nothing of it is
 * applied, and no host key it trusted on first use is kept). */
extern const char *gss_config_changed(const struct gss_conf *was,
                                      const struct gss_conf *now);

/** Text from the sync process -- partly the remote's: libgit2's and the
 * remote's errors, the host name -- made safe for an IRC line and a log
 * line: every byte below 0x20, and 0x7f, replaced by a space, in place.
 * NULL is left alone. */
extern void gss_sanitize(char *s);

/** Where a sync is, from the last phase its process reported (NULL or
 * "" before the first) and the remote's "host:port" (\a where; "" when
 * the URL names none): "connecting to <host:port> (the connection or the
 * SSH handshake)" and so on.  Cut to \a len. */
extern void gss_phase_text(char *buf, size_t len, const char *phase, const char *where);
/** "timed out after <secs> s <phase text>".  Cut to \a len. */
extern void gss_timeout_text(char *buf, size_t len, int secs, const char *phase, const char *where);

#endif /* INCLUDED_gitsync_sched_h */
