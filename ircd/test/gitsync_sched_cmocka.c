/*
 * gitsync_sched_cmocka.c - when GitSync's sync process starts, ends and is
 * applied
 *
 * The server runs every sync in a process of its own (ircd
 * --gitsync-sync) and feeds the pure scheduler of ../gitsync_sched.c the
 * events: a request (the timer's, or an oper's force), the end of the
 * process's record pipe, its reap, the deadline, the end of the apply,
 * a shutdown or GITSYNC_ENABLE turned off.  It does what the scheduler
 * answers.  These tests pin the answers: one sync at a time; a periodic
 * tick while one runs is skipped; a force while one runs queues one more,
 * however many force; the pipe's end and the reap end a sync in either
 * order, the server's own waitpid() at the pipe's end counting as the
 * reap (a SIGCHLD lost while the REHASH check waits inline) and a second
 * reap of the same child doing nothing; nothing of a killed sync is
 * applied; the next sync repairs the checkout first unless the last one's
 * result was complete and OK and it was not killed (a crash, a non-zero
 * exit, a failed status or a kill all leave the repair owed; the exit
 * status is never an input); the queued sync starts once the one before
 * it is done, however it ended.
 *
 * The helpers beside it: the deadline's bounds, the waiters (each oper
 * who forced, found again by numeric when the result is told: one who is
 * gone is skipped), the check that drops a result whose repository or
 * branch changed while it ran, and the texts that say where a sync was.
 *
 * Links only ../gitsync_sched.c (libc).
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "gitsync_sched.h"

/* A sync started from IDLE, as the server starts one. */
static void start(struct gss *s, int force)
{
  assert_int_equal(gss_request(s, force), GSA_START);
  assert_int_equal(s->state, GSS_RUNNING);
}

static void sched_idle_request_starts(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  assert_int_equal(s.state, GSS_IDLE);
  assert_int_equal(gss_request(&s, 0), GSA_START);
  assert_int_equal(s.state, GSS_RUNNING);
  assert_int_equal(s.eof, 0);
  assert_int_equal(s.reaped, 0);
  assert_int_equal(s.killed, 0);
  assert_int_equal(s.queued, 0);

  memset(&s, 0, sizeof(s));
  assert_int_equal(gss_request(&s, 1), GSA_START);   /* forced: the same */
  assert_int_equal(s.queued, 0);
}

static void sched_tick_while_running_skips(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_request(&s, 0), GSA_SKIP);
  assert_int_equal(s.queued, 0);
  assert_int_equal(s.state, GSS_RUNNING);

  /* While the result is applied, too. */
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(gss_request(&s, 0), GSA_SKIP);
  assert_int_equal(s.queued, 0);
  assert_int_equal(gss_applied(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_IDLE);
}

static void sched_force_while_running_queues_once(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_request(&s, 1), GSA_JOIN_QUEUED);
  assert_int_equal(gss_request(&s, 1), GSA_JOIN_QUEUED);
  assert_int_equal(s.queued, 1);
  assert_int_equal(s.state, GSS_RUNNING);

  /* A force while the result is applied queues as well. */
  memset(&s, 0, sizeof(s));
  start(&s, 1);
  gss_eof(&s, 1);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(gss_request(&s, 1), GSA_JOIN_QUEUED);
  assert_int_equal(s.queued, 1);
  assert_int_equal(s.state, GSS_APPLYING);
}

static void sched_eof_then_reap_applies(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(s.state, GSS_RUNNING);
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);      /* a second end: nothing */
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(s.state, GSS_APPLYING);
  assert_int_equal(gss_applied(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_IDLE);
}

static void sched_reap_then_eof_applies(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_reaped(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_RUNNING);
  assert_int_equal(gss_eof(&s, 1), GSA_APPLY);
  assert_int_equal(s.state, GSS_APPLYING);

  /* A child with no result (it exited with an error, or crashed) is
   * applied too: the server reads why from its exit status and its
   * records (nothing is applied from it then). */
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_reaped(&s), GSA_NONE);
  assert_int_equal(gss_eof(&s, 0), GSA_APPLY);
}

static void sched_eof_then_own_reap(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  /* The pipe ends; SIGCHLD was lost (the REHASH check waited inline with
   * it at its default): the server's own waitpid() at the pipe's end is
   * the reap. */
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  /* Should the event loop's reaper report it as well, nothing more
   * happens: the result is applied once. */
  assert_int_equal(gss_reaped(&s), GSA_NONE);
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(s.state, GSS_APPLYING);
}

static void sched_killed_never_applies(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(s.repair_next, 0);
  assert_int_equal(gss_deadline(&s), GSA_KILL);
  assert_int_equal(s.killed, 1);
  assert_int_equal(s.repair_next, 1);
  assert_int_equal(gss_deadline(&s), GSA_NONE);  /* killed once */
  /* Even a child that managed to write its whole OK result before the
   * kill landed. */
  assert_int_equal(gss_reaped(&s), GSA_NONE);
  assert_int_equal(gss_eof(&s, 1), GSA_DROP);
  assert_int_equal(s.state, GSS_APPLYING);
  assert_int_equal(s.repair_next, 1);
  assert_int_equal(gss_applied(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_IDLE);

  /* The deadline does nothing to a sync that is not running. */
  assert_int_equal(gss_deadline(&s), GSA_NONE);
  assert_int_equal(s.killed, 1);       /* untouched until the next start */

  /* The next sync starts clean, still owing the repair. */
  start(&s, 0);
  assert_int_equal(s.killed, 0);
  assert_int_equal(s.repair_next, 1);
}

/* A process's first sync repairs (R20): the last process can have been
 * killed mid-sync by RESTART or have crashed, leaving a lock file or a
 * clone directory, and nothing of it is remembered across the exec.  No
 * writer is left by then: the old child was killed before the exec, or
 * by PR_SET_PDEATHSIG. */
static void sched_init_repairs_first(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0x5a, sizeof(s));
  gss_init(&s);
  assert_int_equal(s.state, GSS_IDLE);
  assert_int_equal(s.queued, 0);
  assert_int_equal(s.killed, 0);
  assert_int_equal(s.repair_next, 1);

  /* Owed until a sync's result is complete and OK. */
  assert_int_equal(gss_request(&s, 0), GSA_START);
  gss_eof(&s, 1);
  gss_reaped(&s);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 0);
}

/* The rule: the next sync repairs unless the last one's result was
 * complete (its "end" arrived) with status OK and the server did not
 * kill it.  Any other end can leave lock files behind (a crash, the OOM
 * killer, the child's own alarm(), an operator's kill), and a repair that
 * could not remove one fails its sync.  The exit status is no input: on
 * the kqueue engine it is always lost. */

/* A sync that ended with an OK result, from a clean scheduler state that
 * owes no repair. */
static void clean_state(struct gss *s)
{
  memset(s, 0, sizeof(*s));
  start(s, 0);
  gss_eof(s, 1);
  assert_int_equal(gss_reaped(s), GSA_APPLY);
  gss_applied(s);
  assert_int_equal(s->repair_next, 0);
  assert_int_equal(s->state, GSS_IDLE);
}

/* A crash: it died of a signal before its "end" (the pipe ends without a
 * complete result). */
static void repair_after_a_crash(void **state)
{
  struct gss s;

  (void)state;
  clean_state(&s);
  start(&s, 0);
  assert_int_equal(gss_eof(&s, 0), GSA_NONE);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(s.repair_next, 1);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 1);

  /* Reaped before the pipe's end, too. */
  clean_state(&s);
  start(&s, 0);
  assert_int_equal(gss_reaped(&s), GSA_NONE);
  assert_int_equal(gss_eof(&s, 0), GSA_APPLY);
  assert_int_equal(s.repair_next, 1);
}

/* A non-zero exit (66 a refused request, 127 a failed exec, 1 a binary
 * without the sync mode): no complete result either. */
static void repair_after_a_nonzero_exit(void **state)
{
  struct gss s;

  (void)state;
  clean_state(&s);
  start(&s, 1);
  gss_eof(&s, 0);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 1);
}

/* An "end" whose status is a failure (a fetch, a checkout, or a repair
 * that could not remove a lock): the next sync repairs again. */
static void repair_after_a_failed_status(void **state)
{
  struct gss s;

  (void)state;
  clean_state(&s);
  start(&s, 0);
  gss_eof(&s, 0);              /* complete, not OK: what the server tells */
  gss_reaped(&s);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 1);

  /* And again, until one ends OK. */
  start(&s, 0);
  gss_eof(&s, 0);
  gss_reaped(&s);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 1);
  start(&s, 0);
  gss_eof(&s, 1);
  gss_reaped(&s);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 0);
}

/* An OK result whose exit status was lost (reaped by another waitpid(),
 * or always on the kqueue engine, where SIGCHLD is ignored and the kernel
 * reaps): the reap carries no status, and the result alone clears. */
static void repair_cleared_by_ok_result_status_lost(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  s.repair_next = 1;
  start(&s, 0);
  gss_eof(&s, 1);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(s.repair_next, 0);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 0);

  /* The reap first, the pipe's end after. */
  s.repair_next = 1;
  start(&s, 0);
  assert_int_equal(gss_reaped(&s), GSA_NONE);
  assert_int_equal(s.repair_next, 1);    /* nothing known yet */
  assert_int_equal(gss_eof(&s, 1), GSA_APPLY);
  assert_int_equal(s.repair_next, 0);
}

/* An OK result clears what the scheduler owed since gss_init(). */
static void repair_cleared_by_ok_result(void **state)
{
  struct gss s;

  (void)state;
  gss_init(&s);
  assert_int_equal(s.repair_next, 1);
  start(&s, 0);
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(s.repair_next, 1);    /* not before the sync is over */
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(s.repair_next, 0);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 0);
}

/* Killed after its OK result was complete (the deadline, a shutdown or
 * GITSYNC_ENABLE turned off, before the pipe's end or the reap): nothing
 * applied, and the next sync repairs. */
static void repair_after_a_kill_of_an_ok_result(void **state)
{
  struct gss s;

  (void)state;
  clean_state(&s);
  start(&s, 0);
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(gss_deadline(&s), GSA_KILL);
  assert_int_equal(gss_reaped(&s), GSA_DROP);
  assert_int_equal(s.repair_next, 1);
  gss_applied(&s);
  assert_int_equal(s.repair_next, 1);

  /* The kill before both. */
  clean_state(&s);
  start(&s, 0);
  assert_int_equal(gss_shutdown(&s), GSA_KILL);
  gss_reaped(&s);
  assert_int_equal(gss_eof(&s, 1), GSA_DROP);
  assert_int_equal(s.repair_next, 1);

  /* A result that was OK is forgotten by the next start: a crash of the
   * next sync still owes the repair. */
  clean_state(&s);
  start(&s, 0);
  gss_eof(&s, 1);
  gss_reaped(&s);
  gss_applied(&s);
  start(&s, 0);
  assert_int_equal(s.result_ok, 0);
  gss_reaped(&s);
  gss_eof(&s, 0);
  assert_int_equal(s.repair_next, 1);
}

static void sched_applied_starts_queued(void **state)
{
  struct gss s;

  (void)state;
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_request(&s, 1), GSA_JOIN_QUEUED);
  gss_eof(&s, 1);
  assert_int_equal(gss_reaped(&s), GSA_APPLY);
  assert_int_equal(gss_applied(&s), GSA_START_QUEUED);
  assert_int_equal(s.queued, 0);
  assert_int_equal(s.state, GSS_IDLE);
  /* The server starts it as a forced sync. */
  start(&s, 1);
  gss_eof(&s, 1);
  gss_reaped(&s);
  assert_int_equal(gss_applied(&s), GSA_NONE);

  /* After a sync that was killed, too: however the one before ended. */
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_request(&s, 1), GSA_JOIN_QUEUED);
  gss_deadline(&s);
  gss_reaped(&s);
  assert_int_equal(gss_eof(&s, 1), GSA_DROP);
  assert_int_equal(gss_applied(&s), GSA_START_QUEUED);
  assert_int_equal(s.state, GSS_IDLE);

  /* gss_applied() outside APPLYING does nothing. */
  memset(&s, 0, sizeof(s));
  assert_int_equal(gss_applied(&s), GSA_NONE);
  start(&s, 0);
  assert_int_equal(gss_applied(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_RUNNING);
}

static void sched_shutdown_kills(void **state)
{
  struct gss s;

  (void)state;
  /* Nothing running: nothing to kill. */
  memset(&s, 0, sizeof(s));
  assert_int_equal(gss_shutdown(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_IDLE);

  /* Running, with a force queued: killed, the queue dropped. */
  start(&s, 0);
  gss_request(&s, 1);
  assert_int_equal(gss_shutdown(&s), GSA_KILL);
  assert_int_equal(s.killed, 1);
  assert_int_equal(s.repair_next, 1);
  assert_int_equal(s.queued, 0);
  assert_int_equal(gss_shutdown(&s), GSA_NONE);   /* killed once */

  /* Already killed at the deadline: nothing more to kill. */
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  gss_deadline(&s);
  assert_int_equal(gss_shutdown(&s), GSA_NONE);

  /* While a result is applied there is no process: nothing to kill, but
   * the queue goes. */
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  gss_request(&s, 1);
  gss_eof(&s, 1);
  gss_reaped(&s);
  assert_int_equal(gss_shutdown(&s), GSA_NONE);
  assert_int_equal(s.queued, 0);
  assert_int_equal(gss_applied(&s), GSA_NONE);
}

static void sched_disable_kills(void **state)
{
  struct gss s;

  (void)state;
  /* GITSYNC_ENABLE turned off while a sync runs (the feature's notify
   * calls gss_shutdown()): killed, nothing applied, no queued sync after
   * it, the next sync repairs first. */
  memset(&s, 0, sizeof(s));
  start(&s, 0);
  assert_int_equal(gss_request(&s, 1), GSA_JOIN_QUEUED);
  assert_int_equal(gss_shutdown(&s), GSA_KILL);
  assert_int_equal(gss_eof(&s, 1), GSA_NONE);
  assert_int_equal(gss_reaped(&s), GSA_DROP);
  assert_int_equal(gss_applied(&s), GSA_NONE);
  assert_int_equal(s.state, GSS_IDLE);
  assert_int_equal(s.repair_next, 1);
  /* Turned on again: a sync starts as before. */
  start(&s, 0);
}

static void sched_deadline_clamped(void **state)
{
  (void)state;
  assert_int_equal(gss_deadline_clamp(120), 120);
  assert_int_equal(gss_deadline_clamp(0), GSS_DEADLINE_MIN);
  assert_int_equal(gss_deadline_clamp(-5), GSS_DEADLINE_MIN);
  assert_int_equal(gss_deadline_clamp(29), GSS_DEADLINE_MIN);
  assert_int_equal(gss_deadline_clamp(30), 30);
  assert_int_equal(gss_deadline_clamp(3600), 3600);
  assert_int_equal(gss_deadline_clamp(3601), GSS_DEADLINE_MAX);
  assert_int_equal(GSS_DEADLINE_MIN, 30);
  assert_int_equal(GSS_DEADLINE_MAX, 3600);
}

/* ---- the waiters ---- */

struct told {
  int n;
  char who[GSS_WAITERS_MAX + 1][8];
  int remote[GSS_WAITERS_MAX + 1];
  const char *gone;          /* the numeric find() does not find */
};

static void *t_find(void *ctx, const char *numeric)
{
  struct told *t = ctx;

  if (t->gone && 0 == strcmp(numeric, t->gone))
    return NULL;
  return (void *)numeric;      /* any non-NULL stands for the client */
}

static void t_tell(void *ctx, void *who, int remote)
{
  struct told *t = ctx;

  assert_true(t->n <= GSS_WAITERS_MAX);
  strcpy(t->who[t->n], (const char *)who);
  t->remote[t->n] = remote;
  t->n++;
}

static void waiter_gone_is_skipped(void **state)
{
  struct gss_waiters l;
  struct told t;

  (void)state;
  memset(&l, 0, sizeof(l));
  memset(&t, 0, sizeof(t));
  assert_int_equal(gss_waiter_add(&l, "ABAAA", 0), 1);
  assert_int_equal(gss_waiter_add(&l, "ACAAB", 1), 1);
  assert_int_equal(gss_waiter_add(&l, "ABAAC", 0), 1);
  t.gone = "ACAAB";             /* quit, or exited by the rehash */
  gss_waiters_tell(&l, t_find, t_tell, &t);
  assert_int_equal(t.n, 2);
  assert_string_equal(t.who[0], "ABAAA");
  assert_int_equal(t.remote[0], 0);
  assert_string_equal(t.who[1], "ABAAC");
  assert_int_equal(l.count, 0);  /* told once: the list is empty after */

  memset(&t, 0, sizeof(t));
  gss_waiters_tell(&l, t_find, t_tell, &t);
  assert_int_equal(t.n, 0);
}

static void waiter_list_holds_eight(void **state)
{
  struct gss_waiters l;
  struct told t;
  char num[6];
  int i;

  (void)state;
  memset(&l, 0, sizeof(l));
  /* A numeric that does not fit is not kept. */
  assert_int_equal(gss_waiter_add(&l, "ABAAAA", 0), -1);
  assert_int_equal(l.count, 0);
  for (i = 0; i < GSS_WAITERS_MAX; i++) {
    snprintf(num, sizeof(num), "ABAA%c", 'A' + i);
    assert_int_equal(gss_waiter_add(&l, num, 0), 1);
  }
  assert_int_equal(GSS_WAITERS_MAX, 8);
  /* The same oper forcing again waits once. */
  assert_int_equal(gss_waiter_add(&l, "ABAAA", 0), 0);
  /* A ninth: not kept (the server tells it its result will not be
   * named to it). */
  assert_int_equal(gss_waiter_add(&l, "ABAAZ", 0), -1);
  assert_int_equal(l.count, GSS_WAITERS_MAX);

  memset(&t, 0, sizeof(t));
  gss_waiters_tell(&l, t_find, t_tell, &t);
  assert_int_equal(t.n, GSS_WAITERS_MAX);
  assert_string_equal(t.who[7], "ABAAH");
}

static void waiters_queued_become_running(void **state)
{
  struct gss_waiters running, queued;
  struct told t;

  (void)state;
  memset(&running, 0, sizeof(running));
  memset(&queued, 0, sizeof(queued));
  gss_waiter_add(&running, "ABAAA", 0);
  gss_waiter_add(&queued, "ABAAB", 0);
  gss_waiter_add(&queued, "ACAAA", 1);

  /* The running sync's waiters are told its result... */
  memset(&t, 0, sizeof(t));
  gss_waiters_tell(&running, t_find, t_tell, &t);
  assert_int_equal(t.n, 1);
  assert_string_equal(t.who[0], "ABAAA");

  /* ...and at START_QUEUED the queued sync's become the running ones. */
  gss_waiters_take(&running, &queued);
  assert_int_equal(queued.count, 0);
  assert_int_equal(running.count, 2);
  memset(&t, 0, sizeof(t));
  gss_waiters_tell(&running, t_find, t_tell, &t);
  assert_int_equal(t.n, 2);
  assert_string_equal(t.who[0], "ABAAB");
  assert_string_equal(t.who[1], "ACAAA");
  assert_int_equal(t.remote[1], 1);
}

/* ---- a result whose configuration changed while it ran ---- */

#define URL "git@git.example:net/lines.git"
#define FP "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"

static void result_dropped_on_config_change(void **state)
{
  const struct gss_conf was = { URL, "main", "", "", "" };
  struct gss_conf now = was;

  (void)state;
  assert_null(gss_config_changed(&was, &now));
  now.url = "git@git.example:net/other.git";
  assert_string_equal(gss_config_changed(&was, &now),
                      "the configuration changed during the sync; not "
                      "applied");
  now = was;
  now.branch = "test";
  assert_string_equal(gss_config_changed(&was, &now), GSS_CONFIG_CHANGED);
  /* Emptied since: changed too. */
  now = was;
  now.url = "";
  assert_string_equal(gss_config_changed(&was, &now), GSS_CONFIG_CHANGED);
  now.url = NULL;
  assert_string_equal(gss_config_changed(&was, &now), GSS_CONFIG_CHANGED);
  /* NULL reads as "". */
  now = was;
  now.host_fp = now.ca_file = now.cert_tag = NULL;
  assert_null(gss_config_changed(&was, &now));
}

/* What the remote is trusted by changed while the sync ran: what it
 * fetched (and the host key it trusted on first use) is not applied. */
static void result_dropped_on_trust_change(void **state)
{
  const struct gss_conf was = { URL, "main", "", "", "" };
  const struct gss_conf pinned = { URL, "main", FP, "", "" };
  struct gss_conf now = was;

  (void)state;
  /* No pin when it started; pinned since (the key it was shown may not
   * be that one). */
  now.host_fp = FP;
  assert_string_equal(gss_config_changed(&was, &now), GSS_CONFIG_CHANGED);
  /* Pinned when it started; another pin, or none, since. */
  now = pinned;
  assert_null(gss_config_changed(&pinned, &now));
  now.host_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  assert_string_equal(gss_config_changed(&pinned, &now), GSS_CONFIG_CHANGED);
  now.host_fp = "";
  assert_string_equal(gss_config_changed(&pinned, &now), GSS_CONFIG_CHANGED);
  /* GITSYNC_CA_FILE set or changed since. */
  now = was;
  now.ca_file = "ssl/ca.pem";
  assert_string_equal(gss_config_changed(&was, &now), GSS_CONFIG_CHANGED);
  /* GITSYNC_CERT_TAG set or changed since. */
  now = was;
  now.cert_tag = "ircd-cert";
  assert_string_equal(gss_config_changed(&was, &now), GSS_CONFIG_CHANGED);
}

/* ---- text from the sync process ---- */

/* Everything the process says is partly the remote's: a CR, a LF or any
 * other control byte in it would end an IRC line and start another. */
static void untrusted_text_is_sanitized(void **state)
{
  char s[64];
  char hi[] = "caf\xc3\xa9 \xe2\x9c\x93";

  (void)state;
  strcpy(s, "bad\r\nPRIVMSG #x :hi");
  gss_sanitize(s);
  assert_string_equal(s, "bad  PRIVMSG #x :hi");
  strcpy(s, "\x01\x02\t\x1b[1m\x1f\x7f!");
  gss_sanitize(s);
  assert_string_equal(s, "    [1m  !");
  /* Bytes of 0x80 and above (UTF-8) and printable ASCII are kept. */
  gss_sanitize(hi);
  assert_string_equal(hi, "caf\xc3\xa9 \xe2\x9c\x93");
  strcpy(s, "");
  gss_sanitize(s);
  assert_string_equal(s, "");
  gss_sanitize(NULL);
}

/* ---- where a sync was ---- */

static void timeout_text_names_the_phase(void **state)
{
  char buf[300];

  (void)state;
  gss_timeout_text(buf, sizeof(buf), 30, "connecting", "172.29.0.1:2222");
  assert_string_equal(buf, "timed out after 30 s connecting to "
                      "172.29.0.1:2222 (the connection or the SSH "
                      "handshake)");
  gss_timeout_text(buf, sizeof(buf), 120, "connecting", "");
  assert_string_equal(buf, "timed out after 120 s connecting to the remote "
                      "(the connection or the SSH handshake)");
  gss_timeout_text(buf, sizeof(buf), 120, "fetching", "git.example:22");
  assert_string_equal(buf, "timed out after 120 s fetching from "
                      "git.example:22");
  gss_timeout_text(buf, sizeof(buf), 120, "authenticating",
                   "git.example:22");
  assert_string_equal(buf, "timed out after 120 s authenticating to "
                      "git.example:22");
  gss_timeout_text(buf, sizeof(buf), 120, "checkout", "git.example:22");
  assert_string_equal(buf, "timed out after 120 s updating the checkout");
  gss_timeout_text(buf, sizeof(buf), 120, "", "");
  assert_string_equal(buf, "timed out after 120 s starting the sync");
  gss_timeout_text(buf, sizeof(buf), 120, NULL, NULL);
  assert_string_equal(buf, "timed out after 120 s starting the sync");

  gss_phase_text(buf, sizeof(buf), "fetching", "");
  assert_string_equal(buf, "fetching from the remote");
  /* A phase this server does not know (a newer sync process). */
  gss_phase_text(buf, sizeof(buf), "pruning", "git.example:22");
  assert_string_equal(buf, "in phase pruning");

  /* Cut, never overrun. */
  gss_timeout_text(buf, 20, 30, "connecting", "172.29.0.1:2222");
  assert_int_equal(strlen(buf), 19);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(sched_idle_request_starts),
    cmocka_unit_test(sched_tick_while_running_skips),
    cmocka_unit_test(sched_force_while_running_queues_once),
    cmocka_unit_test(sched_eof_then_reap_applies),
    cmocka_unit_test(sched_reap_then_eof_applies),
    cmocka_unit_test(sched_eof_then_own_reap),
    cmocka_unit_test(sched_killed_never_applies),
    cmocka_unit_test(sched_init_repairs_first),
    cmocka_unit_test(repair_after_a_crash),
    cmocka_unit_test(repair_after_a_nonzero_exit),
    cmocka_unit_test(repair_after_a_failed_status),
    cmocka_unit_test(repair_cleared_by_ok_result_status_lost),
    cmocka_unit_test(repair_cleared_by_ok_result),
    cmocka_unit_test(repair_after_a_kill_of_an_ok_result),
    cmocka_unit_test(sched_applied_starts_queued),
    cmocka_unit_test(sched_shutdown_kills),
    cmocka_unit_test(sched_disable_kills),
    cmocka_unit_test(sched_deadline_clamped),
    cmocka_unit_test(waiter_gone_is_skipped),
    cmocka_unit_test(waiter_list_holds_eight),
    cmocka_unit_test(waiters_queued_become_running),
    cmocka_unit_test(result_dropped_on_config_change),
    cmocka_unit_test(result_dropped_on_trust_change),
    cmocka_unit_test(untrusted_text_is_sanitized),
    cmocka_unit_test(timeout_text_names_the_phase),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
