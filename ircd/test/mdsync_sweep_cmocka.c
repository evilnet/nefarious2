/*
 * mdsync_sweep_cmocka.c - the end-of-burst sweep's deadline (M6)
 *
 * At a link's end of burst this server re-pulls every attached account
 * from it, 16 to a request, one request out at a time: the next goes
 * when "MD . <seq>" answers the last.  A request never answered stalled
 * the sweep for the life of the link.  These cases hold the deadline to
 * its rules, on the REAL code:
 *
 *  - before the deadline nothing happens, and an answer moves it on;
 *  - a link that answered an earlier request is sent the next batch when
 *    one goes unanswered past the deadline;
 *  - by then every account of the sweep is out of the pull window, so
 *    its next attach pulls it;
 *  - a link that answered none waits, and goes on if the answer still
 *    comes;
 *  - any "MD ." from the link (a stale sequence number, or the 0 that
 *    closes an attach pull) shows it serves pulls, so its first request
 *    is passed over like any other, in the grace too;
 *  - a last batch passed over completes the sweep and frees its queue;
 *  - a new sweep (mdsync_link_eob) starts its counts from zero;
 *  - the periodic check is started once, with the first request.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_absence_cmocka does), so the
 * program keeps only what the sweep reaches; the rest of the ircd it
 * reaches is the test's, below.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../metadata_sync.c"

#define T0    ((time_t)1700000000)

/* ------------------------------------------------------------------ */
/* The ircd around the sweep                                           */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;
int metadata_lmdb_is_available(void) { return 1; }

void debug(int level, const char *form, ...) { (void)level; (void)form; }
void db_casefold_bytes(char *out, const char *in, size_t len)
{
  size_t i;
  for (i = 0; i < len; i++)
    out[i] = (in[i] >= 'A' && in[i] <= 'Z') ? in[i] - 'A' + 'a' : in[i];
}
static int warnings;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)flags; (void)fmt;
  if (severity == L_WARNING)
    warnings++;
}

static int timers_added;
struct Timer *timer_init(struct Timer *timer) { return timer; }
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{
  (void)timer; (void)call; (void)data;
  assert_int_equal(type, TT_PERIODIC);
  assert_true(value > 0 && value < MDSYNC_PULL_DEADLINE);
  timers_added++;
}

/** The requests sent: their first account and sequence number. */
#define MAX_SENT 8
static struct { char first[ACCOUNTLEN + 1]; unsigned long seq; } sent[MAX_SENT];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list ap;
  char scope;
  const char *list;
  (void)from; (void)cmd; (void)tok; (void)to;
  assert_string_equal(pattern, "? %lu %c %s");
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  sent[n_sent].seq = va_arg(ap, unsigned long);
  scope = (char)va_arg(ap, int);
  list = va_arg(ap, const char *);
  va_end(ap);
  (void)scope;
  sscanf(list, "%15[^,]", sent[n_sent].first);
  n_sent++;
}

/* ------------------------------------------------------------------ */
/* One link, a sweep of 40 accounts                                    */
/* ------------------------------------------------------------------ */

static struct Server me_serv;
static struct Client link_cli;
static struct Server link_serv;
static struct Connection link_con;
static struct DLink link_dl;
static struct MdSyncLink *st;

static int setup(void **state)
{
  int i;
  (void)state;
  CurrentTime = T0;
  memset(&me, 0, sizeof(me));
  memset(&me_serv, 0, sizeof(me_serv));
  cli_serv(&me) = &me_serv;
  memset(&link_cli, 0, sizeof(link_cli));
  memset(&link_serv, 0, sizeof(link_serv));
  cli_serv(&link_cli) = &link_serv;
  cli_connect(&link_cli) = &link_con;
  cli_from(&link_cli) = &link_cli;
  SetIRCv3Aware(&link_cli);
  memset(&link_dl, 0, sizeof(link_dl));
  link_dl.value.cptr = &link_cli;
  me_serv.down = &link_dl;
  n_sent = warnings = 0;

  st = mdsync_link_state(&link_cli);
  assert_non_null(st);
  st->eob_queue = (struct MdSyncEobEntry *)MyMalloc(40 * sizeof(*st->eob_queue));
  for (i = 0; i < 40; i++) {
    snprintf(st->eob_queue[i].account, sizeof(st->eob_queue[i].account), "acct%02d", i);
    st->eob_queue[i].scope = 'R';
    mdsync_note_pulled(&link_cli, st->eob_queue[i].account, 'R');   /* as the sweep */
  }
  st->eob_queue_count = 40;
  mdsync_eob_send_next(&link_cli, st);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].first, "acct00");
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  assert_int_equal(timers_added, 1);    /* started once, by any sweep */
  mdsync_link_free(&link_cli);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** Before the deadline the request stays out; an answer starts the next
 * request's own deadline. */
static void before_the_deadline_nothing_happens(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE - 1;
  mdsync_sweep_check();
  assert_int_equal(n_sent, 1);
  assert_int_equal(warnings, 0);
  assert_non_null(st->eob_queue);

  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* answered late on */
  assert_int_equal(n_sent, 2);
  CurrentTime += 2;                                /* past the first's */
  mdsync_sweep_check();
  assert_int_equal(warnings, 0);
  assert_int_equal(n_sent, 2);
}

/** A link that has answered goes on past one unanswered request. */
static void an_unanswered_request_moves_on(void **state)
{
  (void)state;
  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* the first, answered */
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct16");

  CurrentTime += MDSYNC_PULL_DEADLINE;             /* the second is not */
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].first, "acct32");
  /* the sweep's accounts are out of the pull window by now */
  assert_false(mdsync_pull_recent(&link_cli, "acct16", 'R'));
  assert_false(mdsync_pull_recent(&link_cli, "acct39", 'R'));

  mdsync_on_pull_end(&link_cli, sent[1].seq);      /* late: ignored */
  assert_int_equal(n_sent, 3);
  mdsync_on_pull_end(&link_cli, sent[2].seq);      /* the last: drained */
  assert_null(st->eob_queue);
  assert_int_equal(st->eob_deadline, 0);
}

/** A link that answers nothing waits (MDSYNC_PULL_GRACE), and goes on if
 * the answer still comes. */
static void a_link_that_never_answers_waits(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 1);
  assert_false(mdsync_pull_recent(&link_cli, "acct00", 'R'));
  assert_false(mdsync_pull_recent(&link_cli, "acct39", 'R'));

  CurrentTime += MDSYNC_PULL_DEADLINE;             /* nothing more sent */
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 1);

  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* only slow, after all */
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct16");
}

/** M6 fix round: a link that answers nothing within the deadline and the
 * grace after it ends its sweep, the queue given back; an answer after
 * that is ignored. */
static void a_silent_link_s_sweep_ends(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  CurrentTime += MDSYNC_PULL_GRACE - 1;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_non_null(st->eob_queue);
  CurrentTime += 1;
  mdsync_sweep_check();
  assert_int_equal(warnings, 2);
  assert_null(st->eob_queue);
  assert_int_equal(st->eob_deadline, 0);
  assert_int_equal(n_sent, 1);

  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* too late */
  assert_int_equal(n_sent, 1);
  assert_null(st->eob_queue);
}

/** M6 finding 2: an "MD ." with a sequence number that is not the
 * outstanding one -- here 0, as closes an attach pull -- shows the link
 * serves pulls: an unanswered first request is passed over at its
 * deadline, with no grace. */
static void a_link_heard_from_passes_its_first_request_over(void **state)
{
  (void)state;
  mdsync_on_pull_end(&link_cli, 0);                /* an attach pull's */
  assert_int_equal(n_sent, 1);
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct16");
  assert_int_equal(st->eob_unanswered, 1);
  assert_int_equal(st->eob_waiting, 0);
}

/** The same once the first request is in its grace: a stale "MD ."
 * then has it passed over at the next check, not at the grace's end. */
static void a_link_heard_from_in_the_grace_moves_on(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();                            /* the grace starts */
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 1);

  CurrentTime += 10;
  mdsync_on_pull_end(&link_cli, sent[0].seq + 1000); /* stale */
  assert_int_equal(n_sent, 1);
  CurrentTime += MDSYNC_PULL_DEADLINE / 4;         /* the next check */
  mdsync_sweep_check();
  assert_int_equal(warnings, 2);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct16");
  assert_non_null(st->eob_queue);
}

/** A last batch passed over completes the sweep: its queue freed,
 * nothing outstanding, nothing more sent. */
static void a_last_batch_passed_over_completes(void **state)
{
  (void)state;
  mdsync_on_pull_end(&link_cli, sent[0].seq);
  mdsync_on_pull_end(&link_cli, sent[1].seq);
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].first, "acct32");   /* the last, acct32-39 */

  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 3);
  assert_null(st->eob_queue);
  assert_int_equal(st->eob_outstanding_seq, 0);
  assert_int_equal(st->eob_deadline, 0);

  CurrentTime += MDSYNC_PULL_DEADLINE;             /* nothing left out */
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 3);
}

/** mdsync_link_eob starts each sweep's counts from zero, and the proof
 * that the link serves pulls outlives the sweep: a second sweep's
 * unanswered first request is passed over, with no grace. */
static void a_new_sweep_starts_its_counts_afresh(void **state)
{
  static struct Client user;
  static struct User user_u;
  static struct Connection user_con;
  (void)state;

  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* answered */
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();                            /* one passed over */
  assert_int_equal(n_sent, 3);
  assert_int_equal(st->eob_unanswered, 1);

  memset(&user, 0, sizeof(user));
  memset(&user_u, 0, sizeof(user_u));
  cli_status(&user) = STAT_USER;
  SetFlag(&user, FLAG_ACCOUNT);
  cli_user(&user) = &user_u;
  cli_connect(&user) = &user_con;
  cli_from(&user) = &user;
  strcpy(user_u.account, "Fresh");
  GlobalClientList = &user;

  CurrentTime += MDSYNC_PULL_INTERVAL;
  mdsync_link_eob(&link_cli);
  GlobalClientList = NULL;
  assert_int_equal(n_sent, 4);
  assert_string_equal(sent[3].first, "fresh");
  assert_int_equal(st->eob_queue_count, 1);
  assert_int_equal(st->eob_queue_next, 1);
  assert_int_equal(st->eob_requests_sent, 1);
  assert_int_equal(st->eob_unanswered, 0);
  assert_int_equal(st->eob_outstanding_seq, sent[3].seq);

  warnings = 0;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(st->eob_waiting, 0);            /* passed, no grace */
  assert_int_equal(st->eob_unanswered, 1);
  assert_null(st->eob_queue);                      /* and complete */
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(before_the_deadline_nothing_happens, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unanswered_request_moves_on, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_that_never_answers_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(a_silent_link_s_sweep_ends, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_heard_from_passes_its_first_request_over, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_heard_from_in_the_grace_moves_on, setup, teardown),
    cmocka_unit_test_setup_teardown(a_last_batch_passed_over_completes, setup, teardown),
    cmocka_unit_test_setup_teardown(a_new_sweep_starts_its_counts_afresh, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
