/*
 * mdsync_sweep_cmocka.c - the end-of-burst sweep's deadline (M6)
 *
 * At a link's end of burst this server re-pulls every attached account
 * from it, 8 to a request (ship 2: with fingerprints), one request out at a time: the next goes
 * when "MD . <seq>" answers the last.  A request never answered stalled
 * the sweep for the life of the link.  These cases hold the deadline to
 * its rules, on the REAL code:
 *
 *  - before the deadline nothing happens, and an answer moves it on;
 *  - a link that answered an earlier request is sent the next batch when
 *    one goes unanswered past the deadline;
 *  - by then every account of the sweep is out of the pull window, so
 *    its next attach pulls it;
 *  - a link that has answered nothing is sent nothing after its first
 *    request and keeps its queue, however long it stays silent; its
 *    first answer, however late, sends the next batch and the rest of
 *    the queue is asked;
 *  - the link's end frees a waiting sweep's queue;
 *  - a sweep that starts to wait says so once, in the log and to opers,
 *    and once more when it goes on, with how long the link took: at the
 *    same log level, and to opers only if they were told of the wait;
 *  - any "MD ." from the link (a stale sequence number, or the 0 that
 *    closes an attach pull) shows it serves pulls, so its first request
 *    is passed over like any other, also once its sweep waits;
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

/** What metadata_sync.c frees, in order: a case can then tell that a
 * link's end gave a waiting sweep's queue back. */
#define MAX_FREED 8
static uintptr_t freed[MAX_FREED];
static int n_freed;
static void counted_free(void *p)
{
  if (n_freed < MAX_FREED)
    freed[n_freed++] = (uintptr_t)p;
  free(p);
}
#define free(p) counted_free(p)
#include "../metadata_sync.c"
#undef free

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
static int resume_lines;    /* "... goes on", at any level */
static int wait_level, resume_level;   /* the level each was logged at */
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)flags;
  if (severity == L_WARNING)
    warnings++;
  if (strstr(fmt, "waits for it"))
    wait_level = (int)severity;
  if (strstr(fmt, "goes on")) {
    resume_lines++;
    resume_level = (int)severity;
  }
}

/** The oper notices: the sweep has two, both to SNO_NETWORK -- it waits,
 * and it goes on, with the seconds the link took. */
static int wait_notices, resume_notices;
static long resume_waited;
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  assert_null(one);
  assert_int_equal(mask, SNO_NETWORK);
  if (strstr(pattern, "waits for it"))
    wait_notices++;
  else if (strstr(pattern, "goes on")) {
    va_list ap;
    va_start(ap, pattern);
    (void)va_arg(ap, struct Client *);             /* %C: the link */
    resume_waited = va_arg(ap, long);              /* %ld: seconds */
    va_end(ap);
    resume_notices++;
  } else
    fail_msg("an oper notice the sweep does not have: %s", pattern);
}

/* Ship 2: what the asks carry.  Every account here holds nothing: the
 * fingerprint of an empty account, "0.0000000000000000". */
int metadata_account_fingerprint(const char *account, struct md_fp *out)
{
  (void)account;
  md_fp_init(out);
  return 0;
}
void md_fp_init(struct md_fp *fp) { memset(fp, 0, sizeof(*fp)); }
int md_fp_format(char *buf, size_t len, const struct md_fp *fp)
{
  return snprintf(buf, len, "%lu.%016llx", (unsigned long)fp->rows,
                  (unsigned long long)fp->sum);
}
int md_pull_account_wire_ok(const char *name)
{
  return name && name[0] && strlen(name) <= 15 && !strpbrk(name, "=, \r\n")
         && name[0] != ':';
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
  sscanf(list, "%15[^,=]", sent[n_sent].first);
  n_sent++;
}

/* ------------------------------------------------------------------ */
/* One link, a sweep of 20 accounts                                    */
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
  n_sent = warnings = resume_lines = 0;
  wait_level = resume_level = -1;
  wait_notices = resume_notices = 0;
  resume_waited = -1;

  st = mdsync_link_state(&link_cli);
  assert_non_null(st);
  st->eob_queue = (struct MdSyncEobEntry *)MyMalloc(20 * sizeof(*st->eob_queue));
  for (i = 0; i < 20; i++) {
    snprintf(st->eob_queue[i].account, sizeof(st->eob_queue[i].account), "acct%02d", i);
  }
  st->eob_queue_count = 20;
  mdsync_eob_send_next(&link_cli, st);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].first, "acct00");
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  assert_int_equal(timers_added, 1);    /* started once, by any sweep */
  /* opers hear that a sweep goes on only after hearing that it waits,
   * and whenever the log does */
  assert_true(resume_notices <= wait_notices);
  assert_int_equal(resume_notices, resume_lines);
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
  assert_string_equal(sent[1].first, "acct08");

  CurrentTime += MDSYNC_PULL_DEADLINE;             /* the second is not */
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].first, "acct16");
  /* an account is noted as pulled when its batch is sent: the batch
   * passed over is out of the pull window by now, so an attach may pull
   * one of its accounts; the batch asked just now is in it */
  assert_false(mdsync_pull_recent(&link_cli, "acct08"));
  assert_true(mdsync_pull_recent(&link_cli, "acct19"));

  mdsync_on_pull_end(&link_cli, sent[1].seq);      /* late: ignored */
  assert_int_equal(n_sent, 3);
  mdsync_on_pull_end(&link_cli, sent[2].seq);      /* the last: drained */
  assert_null(st->eob_queue);
  assert_int_equal(st->eob_deadline, 0);
}

/** A link that has answered nothing waits: it is sent nothing more, it
 * is said once, and the sweep goes on if the answer still comes. */
static void a_link_that_never_answers_waits(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(wait_notices, 1);
  assert_int_equal(n_sent, 1);
  assert_false(mdsync_pull_recent(&link_cli, "acct00"));
  assert_false(mdsync_pull_recent(&link_cli, "acct19"));

  CurrentTime += MDSYNC_PULL_DEADLINE;             /* nothing more sent */
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(wait_notices, 1);
  assert_int_equal(n_sent, 1);

  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* only slow, after all */
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct08");
  assert_int_equal(resume_lines, 1);
  assert_int_equal(resume_notices, 1);
  assert_int_equal(resume_waited, 2 * MDSYNC_PULL_DEADLINE);
  assert_int_equal(resume_level, wait_level);      /* one log shows both */
  assert_int_equal(st->eob_unanswered, 0);         /* answered, not passed */
}

/** Run the periodic check every quarter deadline for @a seconds. */
static void checks_for(long seconds)
{
  long t;
  for (t = 0; t < seconds; t += MDSYNC_PULL_DEADLINE / 4) {
    CurrentTime += MDSYNC_PULL_DEADLINE / 4;
    mdsync_sweep_check();
  }
}

/** No wait ends a silent link's sweep.  Its first answer, however late,
 * sends the next batch -- with a deadline of its own -- and the rest of
 * the queue is asked. */
static void a_silent_link_s_sweep_goes_on_at_its_first_answer(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);

  checks_for(24 * 3600L);                          /* a day of silence */
  assert_int_equal(n_sent, 1);
  assert_non_null(st->eob_queue);
  assert_int_equal(st->eob_queue_count, 20);
  assert_int_equal(st->eob_queue_next, 8);
  assert_int_equal(st->eob_outstanding_seq, sent[0].seq);

  mdsync_on_pull_end(&link_cli, sent[0].seq);      /* not too late */
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct08");
  assert_int_equal(resume_lines, 1);
  assert_int_equal(resume_notices, 1);
  assert_int_equal(resume_waited, MDSYNC_PULL_DEADLINE + 24 * 3600L);

  CurrentTime += MDSYNC_PULL_DEADLINE - 1;         /* the second's own */
  mdsync_sweep_check();
  assert_int_equal(n_sent, 2);
  mdsync_on_pull_end(&link_cli, sent[1].seq);
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].first, "acct16");
  mdsync_on_pull_end(&link_cli, sent[2].seq);      /* the last: drained */
  assert_null(st->eob_queue);
  assert_int_equal(st->eob_deadline, 0);
  assert_int_equal(st->eob_unanswered, 0);
  assert_int_equal(n_sent, 3);
  assert_int_equal(wait_notices, 1);
  assert_int_equal(resume_lines, 1);               /* said once, not at */
  assert_int_equal(resume_notices, 1);             /* each later answer */
}

/** A link that never answers holds its queue and is sent nothing more,
 * for as long as it is linked; its end frees the queue. */
static void a_link_that_never_answers_holds_its_queue(void **state)
{
  uintptr_t queue, state_block;
  (void)state;
  checks_for(7 * 24 * 3600L);                      /* a week */
  assert_int_equal(n_sent, 1);
  assert_non_null(st->eob_queue);
  assert_int_equal(st->eob_queue_next, 8);
  assert_int_equal(st->eob_outstanding_seq, sent[0].seq);
  assert_int_equal(warnings, 1);
  assert_int_equal(wait_notices, 1);
  assert_int_equal(resume_lines, 0);
  assert_int_equal(resume_notices, 0);

  queue = (uintptr_t)st->eob_queue;
  state_block = (uintptr_t)st;
  n_freed = 0;
  mdsync_link_free(&link_cli);                     /* the link goes */
  assert_null(link_serv.mdsync);
  assert_int_equal(n_freed, 2);                    /* its queue, its state */
  assert_true(freed[0] == queue);
  assert_true(freed[1] == state_block);
  checks_for(2 * MDSYNC_PULL_DEADLINE);            /* nothing left to find */
  assert_int_equal(n_sent, 1);
  assert_int_equal(warnings, 1);
  assert_int_equal(wait_notices, 1);
}

/** One user logged in to "Fresh": what mdsync_link_eob finds to ask. */
static void one_user_attached(void)
{
  static struct Client user;
  static struct User user_u;
  static struct Connection user_con;

  memset(&user, 0, sizeof(user));
  memset(&user_u, 0, sizeof(user_u));
  cli_status(&user) = STAT_USER;
  SetFlag(&user, FLAG_ACCOUNT);
  cli_user(&user) = &user_u;
  cli_connect(&user) = &user_con;
  cli_from(&user) = &user;
  strcpy(user_u.account, "Fresh");
  GlobalClientList = &user;
}

/** The warning and the oper notice belong to a sweep: one when its first
 * request passes its deadline with nothing heard from the link, none
 * while it waits, and a later sweep of the same link has its own. */
static void the_notice_is_sent_once_per_sweep(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE - 1;
  mdsync_sweep_check();
  assert_int_equal(wait_notices, 0);               /* not before it */
  checks_for(3600L);
  assert_int_equal(warnings, 1);
  assert_int_equal(wait_notices, 1);

  one_user_attached();                             /* it ends a burst again */
  mdsync_link_eob(&link_cli);
  GlobalClientList = NULL;
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "fresh");
  CurrentTime += MDSYNC_PULL_DEADLINE - 1;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(wait_notices, 1);
  checks_for(3600L);
  assert_int_equal(warnings, 2);
  assert_int_equal(wait_notices, 2);
  assert_int_equal(n_sent, 2);
}

/** M6 finding 2: an "MD ." with a sequence number that is not the
 * outstanding one -- here 0, as closes an attach pull -- shows the link
 * serves pulls: an unanswered first request is passed over at its
 * deadline, with no wait. */
static void a_link_heard_from_passes_its_first_request_over(void **state)
{
  (void)state;
  mdsync_on_pull_end(&link_cli, 0);                /* an attach pull's */
  assert_int_equal(n_sent, 1);
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct08");
  assert_int_equal(st->eob_unanswered, 1);
  assert_int_equal(st->eob_waiting, 0);
  assert_int_equal(wait_notices, 0);               /* it never waited: */
  assert_int_equal(resume_lines, 0);               /* nothing to pair */
  assert_int_equal(resume_notices, 0);
}

/** The same once the sweep waits, however long it has: a stale "MD ."
 * shows the link serves pulls, and the first request -- long past its
 * deadline -- is passed over at the next check. */
static void a_link_heard_from_while_its_sweep_waits_moves_on(void **state)
{
  (void)state;
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();                            /* the wait starts */
  assert_int_equal(warnings, 1);
  assert_int_equal(n_sent, 1);

  checks_for(2 * 3600L);
  mdsync_on_pull_end(&link_cli, sent[0].seq + 1000); /* stale */
  assert_int_equal(n_sent, 1);
  assert_int_equal(resume_lines, 1);
  assert_int_equal(resume_notices, 1);
  assert_int_equal(resume_waited, MDSYNC_PULL_DEADLINE + 2 * 3600L);
  assert_int_equal(resume_level, wait_level);
  warnings = 0;
  CurrentTime += MDSYNC_PULL_DEADLINE / 4;         /* the next check */
  mdsync_sweep_check();
  assert_int_equal(warnings, 1);                   /* the pass-over's */
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].first, "acct08");
  assert_int_equal(st->eob_unanswered, 1);
  assert_non_null(st->eob_queue);
  assert_int_equal(wait_notices, 1);
}

/** A last batch passed over completes the sweep: its queue freed,
 * nothing outstanding, nothing more sent. */
static void a_last_batch_passed_over_completes(void **state)
{
  (void)state;
  mdsync_on_pull_end(&link_cli, sent[0].seq);
  mdsync_on_pull_end(&link_cli, sent[1].seq);
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].first, "acct16");   /* the last, acct16-19 */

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
 * unanswered first request is passed over, with no wait. */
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
  assert_int_equal(st->eob_waiting, 0);            /* passed, no wait */
  assert_int_equal(st->eob_unanswered, 1);
  assert_null(st->eob_queue);                      /* and complete */
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(before_the_deadline_nothing_happens, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unanswered_request_moves_on, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_that_never_answers_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(a_silent_link_s_sweep_goes_on_at_its_first_answer, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_that_never_answers_holds_its_queue, setup, teardown),
    cmocka_unit_test_setup_teardown(the_notice_is_sent_once_per_sweep, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_heard_from_passes_its_first_request_over, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_heard_from_while_its_sweep_waits_moves_on, setup, teardown),
    cmocka_unit_test_setup_teardown(a_last_batch_passed_over_completes, setup, teardown),
    cmocka_unit_test_setup_teardown(a_new_sweep_starts_its_counts_afresh, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
