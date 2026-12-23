/*
 * mdsync_page_cmocka.c - ship 2 of the paged pull: the asking side
 *
 * Ship 1 answers "MD ? <seq> <A|R> <acct>=<fp>[,...]" a page at a time,
 * with "MD + <seq> <acct> <key>" when more rows remain, and still asks in
 * the form of bare names.  Ship 2 asks with fingerprints and follows the
 * pages.  These cases hold the asking side to its rules, on the REAL code:
 *
 *  - an attach pull, a pull back and the sweep's batches carry what this
 *    server holds of each account (its fingerprint, or an empty account's
 *    when it has none), eight accounts to a batch; an account the form
 *    cannot carry is asked by name, alone;
 *  - a "more remains" mark is taken only when it answers an ask of this
 *    server's own: for the sweep, the request in flight, an account that
 *    request asked, once; for sequence 0, an account asked of that link
 *    within the deadline, while its paging is not deferred;
 *  - it is taken only when its key moves on from the key asked from, so
 *    a peer that names the same key again, or an earlier one, ends the
 *    paging instead of holding it;
 *  - a malformed account or key is dropped;
 *  - the dropped ones are logged at most once per link per 30 s;
 *  - the sweep asks the pages an answer opened one at a time, each under
 *    its own sequence number, before its next batch;
 *  - a paging's turn is MDSYNC_PAGE_BUDGET pages, and one that spends it
 *    is deferred, not ended: the sweep goes on from its key, with a new
 *    turn, once every other account had its first; a sequence-0 paging
 *    goes on from its key at the account's next attach;
 *  - a new sweep, and the sweep's end, forget what was left to page.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as mdsync_sweep_cmocka does), with the real
 * metadata_lww.o (the fingerprint text, the account and key checks, the
 * log throttle); the rest of the ircd it reaches is the test's, below.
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
/* The ircd around the asking side                                     */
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

/** The log lines, by their format: the dropped marks (L_WARNING), the
 * deferred turns and the pagings said (L_INFO). */
static int drops, deferrals_said, goes_on_said, ends_said, differs_said;
static int completions;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)flags;
  if (strstr(fmt, "dropped (")) {
    assert_int_equal(severity, L_WARNING);
    drops++;
  }
  if (strstr(fmt, "spent its turn"))
    deferrals_said++;
  if (strstr(fmt, "goes on paging after"))
    goes_on_said++;
  if (strstr(fmt, "paged to its end"))
    ends_said++;
  if (strstr(fmt, "differs - paging it"))
    differs_said++;
  if (strstr(fmt, "accounts in %u requests"))
    completions++;
}

void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  (void)one; (void)mask; (void)pattern;
}

struct Timer *timer_init(struct Timer *timer) { return timer; }
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{
  (void)timer; (void)call; (void)data; (void)type; (void)value;
}

/** The lines sent, as they would go out (after "MD "). */
#define MAX_SENT 256
static struct { struct Client *to; char line[512]; } sent[MAX_SENT];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list ap;
  (void)from; (void)cmd; (void)tok;
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  vsnprintf(sent[n_sent].line, sizeof(sent[n_sent].line), pattern, ap);
  va_end(ap);
  sent[n_sent++].to = to;
}

/** What this server holds: "ann" three rows, "big" too many rows for a
 * fingerprint, "err" a store that fails; every other account nothing. */
static int fp_walks;   /* how many times an account was fingerprinted */
int metadata_account_fingerprint(const char *account, struct md_fp *out)
{
  fp_walks++;
  md_fp_init(out);
  if (!strcmp(account, "ann") || !strcmp(account, "Ann")) {
    out->rows = 3;
    out->sum = 0xabcULL;
  } else if (!strcmp(account, "big"))
    md_fp_mark_unknown(out);
  else if (!strcmp(account, "err"))
    return -1;
  return 0;
}

/** The sequence number of the request sent last. */
static unsigned long last_seq(void)
{
  unsigned long seq = 0;
  assert_true(n_sent > 0);
  assert_int_equal(sscanf(sent[n_sent - 1].line, "? %lu", &seq), 1);
  return seq;
}

/* ------------------------------------------------------------------ */
/* One link, and a user here                                           */
/* ------------------------------------------------------------------ */

static struct Server me_serv;
static struct Client link_cli, user;
static struct Server link_serv;
static struct Connection link_con, user_con;
static struct DLink link_dl;
static struct MdSyncLink *st;

#define EMPTY "0.0000000000000000"
#define ANN   "3.0000000000000abc"

static int setup(void **state)
{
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
  memset(&user, 0, sizeof(user));
  cli_connect(&user) = &user_con;
  cli_from(&user) = &user;          /* MyConnect */
  memset(mdsync_pull_table, 0, sizeof(mdsync_pull_table));
  mdsync_pull_table_used = 0;
  n_sent = drops = deferrals_said = goes_on_said = ends_said = fp_walks = 0;
  differs_said = completions = 0;
  st = mdsync_link_state(&link_cli);
  assert_non_null(st);
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  mdsync_link_free(&link_cli);
  return 0;
}

/** Start a sweep of @a n accounts "a00".."a<n-1>", then those in
 * @a extra (may be NULL), as mdsync_link_eob() leaves its queue. */
static void sweep_of(int n, const char * const *extra, int n_extra)
{
  int i;

  st->eob_queue = (struct MdSyncEobEntry *)
    MyMalloc((n + n_extra) * sizeof(*st->eob_queue));
  for (i = 0; i < n; i++)
    snprintf(st->eob_queue[i].account, sizeof(st->eob_queue[i].account),
             "a%02d", i);
  for (i = 0; i < n_extra; i++)
    ircd_strncpy(st->eob_queue[n + i].account, extra[i],
                 sizeof(st->eob_queue[n + i].account));
  st->eob_queue_count = n + n_extra;
  st->eob_queue_next = 0;
  st->eob_requests_sent = 0;
  st->eob_outstanding_seq = 0;
  mdsync_eob_paging_reset(st);
  n_sent = 0;
  mdsync_eob_send_next(&link_cli, st);
}

/* ------------------------------------------------------------------ */
/* The asks                                                            */
/* ------------------------------------------------------------------ */

/** An attach pull asks with what this server holds: the account's
 * fingerprint, or an empty account's when it has none. */
static void an_attach_asks_with_a_fingerprint(void **state)
{
  (void)state;
  mdsync_on_attach(&user, "Ann");
  assert_int_equal(n_sent, 1);
  assert_ptr_equal(sent[0].to, &link_cli);
  assert_string_equal(sent[0].line, "? 0 A Ann=" ANN);

  n_sent = 0;
  mdsync_on_attach(&user, "big");               /* past the visit cap */
  mdsync_on_attach(&user, "err");               /* a store error */
  mdsync_on_attach(&user, "zed");               /* nothing held */
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[0].line, "? 0 A big=" EMPTY);
  assert_string_equal(sent[1].line, "? 0 A err=" EMPTY);
  assert_string_equal(sent[2].line, "? 0 A zed=" EMPTY);
}

/** An attach asks every link with the one fingerprint: the account is
 * walked once, not once per link. */
static void an_attach_walks_the_account_once(void **state)
{
  static struct Client other;
  static struct Server other_serv;
  static struct Connection other_con;
  static struct DLink other_dl;
  (void)state;

  memset(&other, 0, sizeof(other));
  memset(&other_serv, 0, sizeof(other_serv));
  memset(&other_dl, 0, sizeof(other_dl));
  cli_serv(&other) = &other_serv;
  cli_connect(&other) = &other_con;
  cli_from(&other) = &other;
  SetIRCv3Aware(&other);
  other_dl.value.cptr = &other;
  link_dl.next = &other_dl;
  mdsync_on_attach(&user, "Ann");
  link_dl.next = NULL;
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[0].line, "? 0 A Ann=" ANN);
  assert_string_equal(sent[1].line, "? 0 A Ann=" ANN);
  assert_ptr_equal(sent[1].to, &other);
  assert_int_equal(fp_walks, 1);
  mdsync_link_free(&other);
}

/** The sweep asks eight accounts to a request, each with its
 * fingerprint; an account the form cannot carry goes alone, by name. */
static void the_sweep_asks_eight_with_fingerprints(void **state)
{
  static const char * const odd[] = { "x=y", "ann" };
  (void)state;

  sweep_of(9, odd, 2);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].line,
    "? 1 A a00=" EMPTY ",a01=" EMPTY ",a02=" EMPTY ",a03=" EMPTY
    ",a04=" EMPTY ",a05=" EMPTY ",a06=" EMPTY ",a07=" EMPTY);
  mdsync_on_pull_end(&link_cli, 1);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].line, "? 2 A a08=" EMPTY);
  mdsync_on_pull_end(&link_cli, 2);
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].line, "? 3 A x=y");   /* by name, alone */
  mdsync_on_pull_end(&link_cli, 3);
  assert_int_equal(n_sent, 4);
  assert_string_equal(sent[3].line, "? 4 A ann=" ANN);
  mdsync_on_pull_end(&link_cli, 4);
  assert_int_equal(completions, 1);
  assert_null(st->eob_queue);
}

/** A pull back asks with a fingerprint too (rows only), and its answer
 * pages like an attach pull's. */
static void a_pull_back_asks_with_a_fingerprint(void **state)
{
  (void)state;
  assert_int_equal(mdsync_ask_one(&link_cli, 'R', "ann", NULL), 1);
  assert_string_equal(sent[0].line, "? 0 R ann=" ANN);
  mdsync_on_pull_more(&link_cli, 0, "ann", "k1");
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].line, "? 0 R ann=+k1");
}

/* ------------------------------------------------------------------ */
/* Sequence 0: an attach pull's pages                                  */
/* ------------------------------------------------------------------ */

/** A mark for the account asked is followed, page after page, each from
 * the key the last named. */
static void an_attach_pull_follows_its_pages(void **state)
{
  (void)state;
  mdsync_on_attach(&user, "Ann");
  mdsync_on_pull_more(&link_cli, 0, "Ann", "k1");
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].line, "? 0 R ann=+k1");
  assert_int_equal(differs_said, 1);
  CurrentTime += MDSYNC_PULL_DEADLINE - 1;       /* within the deadline */
  mdsync_on_pull_more(&link_cli, 0, "ann", "k2");
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].line, "? 0 R ann=+k2");
  assert_int_equal(drops, 0);
  assert_int_equal(differs_said, 1);             /* said once */
}

/** A mark for an account never asked, or asked too long ago, asks
 * nothing. */
static void a_mark_not_asked_for_asks_nothing(void **state)
{
  (void)state;
  mdsync_on_pull_more(&link_cli, 0, "bob", "k1");
  assert_int_equal(n_sent, 0);
  assert_int_equal(drops, 1);

  mdsync_on_attach(&user, "Ann");
  CurrentTime += MDSYNC_PULL_DEADLINE;           /* too late */
  mdsync_on_pull_more(&link_cli, 0, "ann", "k1");
  assert_int_equal(n_sent, 1);                   /* only the ask */
}

/** A mark whose key does not move on (the same key, an earlier one)
 * ends the paging instead of asking the same pages again. */
static void a_key_that_does_not_move_on_ends_the_paging(void **state)
{
  (void)state;
  mdsync_on_attach(&user, "Ann");
  mdsync_on_pull_more(&link_cli, 0, "ann", "k5");
  assert_int_equal(n_sent, 2);
  mdsync_on_pull_more(&link_cli, 0, "ann", "k5");   /* the same */
  mdsync_on_pull_more(&link_cli, 0, "ann", "k4");   /* an earlier one */
  assert_int_equal(n_sent, 2);
  assert_int_equal(drops, 1);                    /* the second is held */
  CurrentTime += MDSYNC_NOTICE_INTERVAL;
  mdsync_on_pull_more(&link_cli, 0, "ann", "k3");
  assert_int_equal(drops, 2);                    /* logged again */
  mdsync_on_pull_more(&link_cli, 0, "ann", "k6");   /* moves on: taken */
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2].line, "? 0 R ann=+k6");
}

/** A malformed account or key is dropped. */
static void a_malformed_mark_asks_nothing(void **state)
{
  (void)state;
  mdsync_on_attach(&user, "Ann");
  mdsync_on_pull_more(&link_cli, 0, "ann", "");          /* no key */
  mdsync_on_pull_more(&link_cli, 0, "ann", "bad key");   /* a space */
  mdsync_on_pull_more(&link_cli, 0, "an=n", "k1");       /* a '=' */
  mdsync_on_pull_more(&link_cli, 0, "averyveryverylongname", "k1");
  assert_int_equal(n_sent, 1);
  assert_int_equal(st->more_drop_log.logged, 1);
}

/** A turn spends MDSYNC_PAGE_BUDGET pages; the paging is deferred, not
 * ended: the account's next attach goes on from the last key named,
 * with a new turn. */
static void an_attach_paging_defers_at_its_budget(void **state)
{
  char key[16], want[64];
  int i;
  (void)state;

  mdsync_on_attach(&user, "Ann");                /* page 1 */
  for (i = 1; i < MDSYNC_PAGE_BUDGET; i++) {     /* pages 2..64 */
    snprintf(key, sizeof(key), "k%03d", i);
    mdsync_on_pull_more(&link_cli, 0, "ann", key);
  }
  assert_int_equal(n_sent, MDSYNC_PAGE_BUDGET);
  snprintf(key, sizeof(key), "k%03d", MDSYNC_PAGE_BUDGET);
  mdsync_on_pull_more(&link_cli, 0, "ann", key); /* the turn is spent */
  assert_int_equal(n_sent, MDSYNC_PAGE_BUDGET);
  assert_int_equal(deferrals_said, 1);
  mdsync_on_pull_more(&link_cli, 0, "ann", "k999");   /* deferred: no */
  assert_int_equal(n_sent, MDSYNC_PAGE_BUDGET);
  assert_int_equal(drops, 1);

  CurrentTime += MDSYNC_PULL_INTERVAL;           /* the next attach */
  n_sent = 0;
  mdsync_on_attach(&user, "Ann");
  assert_int_equal(n_sent, 1);
  snprintf(want, sizeof(want), "? 0 R ann=+k%03d", MDSYNC_PAGE_BUDGET);
  assert_string_equal(sent[0].line, want);       /* from where it stopped */
  assert_int_equal(goes_on_said, 1);
  mdsync_on_pull_more(&link_cli, 0, "ann", "k999");   /* a new turn */
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].line, "? 0 R ann=+k999");

  CurrentTime += MDSYNC_PULL_INTERVAL;           /* paged to the end: */
  n_sent = 0;                                    /* asked as before */
  mdsync_on_attach(&user, "Ann");
  assert_string_equal(sent[0].line, "? 0 A Ann=" ANN);
}

/* ------------------------------------------------------------------ */
/* The sweep's pages                                                   */
/* ------------------------------------------------------------------ */

/** The pages a batch's answer opened are asked one at a time, each under
 * its own sequence number, in the order the marks came, a paging that
 * moves on after the others; then the next batch. */
static void the_sweep_pages_before_its_next_batch(void **state)
{
  unsigned long s;
  (void)state;

  sweep_of(10, NULL, 0);
  mdsync_on_pull_more(&link_cli, 1, "a03", "k1");
  mdsync_on_pull_more(&link_cli, 1, "A05", "k7");   /* folded */
  mdsync_on_pull_end(&link_cli, 1);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].line, "? 2 R a03=+k1");
  assert_int_equal(st->eob_outstanding_seq, 2);
  assert_true(st->eob_deadline > 0);

  mdsync_on_pull_more(&link_cli, 2, "a03", "k2");   /* more of a03 */
  mdsync_on_pull_end(&link_cli, 2);
  assert_string_equal(sent[2].line, "? 3 R a05=+k7");
  mdsync_on_pull_end(&link_cli, 3);                 /* a05 ends */
  assert_int_equal(ends_said, 1);
  assert_string_equal(sent[3].line, "? 4 R a03=+k2");
  mdsync_on_pull_end(&link_cli, 4);                 /* a03 ends */
  assert_int_equal(ends_said, 2);
  s = last_seq();
  assert_int_equal(s, 5);
  assert_string_equal(sent[4].line, "? 5 A a08=" EMPTY ",a09=" EMPTY);
  mdsync_on_pull_end(&link_cli, 5);
  assert_int_equal(completions, 1);
  assert_int_equal(drops, 0);
}

/** A mark the sweep did not ask for asks nothing: another request's, an
 * account its batch did not ask, one named twice; and a continuation's
 * mark only for its account, past its key. */
static void the_sweep_takes_only_marks_it_asked_for(void **state)
{
  (void)state;

  sweep_of(3, NULL, 0);
  mdsync_on_pull_more(&link_cli, 7, "a00", "k1");   /* not in flight */
  mdsync_on_pull_more(&link_cli, 1, "zzz", "k1");   /* not asked */
  mdsync_on_pull_more(&link_cli, 1, "a00", "k1");   /* taken */
  mdsync_on_pull_more(&link_cli, 1, "a00", "k9");   /* named twice */
  assert_int_equal(st->eob_more_count, 1);
  mdsync_on_pull_end(&link_cli, 1);
  assert_string_equal(sent[1].line, "? 2 R a00=+k1");

  mdsync_on_pull_more(&link_cli, 2, "a01", "k5");   /* not its account */
  mdsync_on_pull_more(&link_cli, 2, "a00", "k1");   /* did not move on */
  mdsync_on_pull_more(&link_cli, 2, "a00", "k0");   /* went back */
  assert_int_equal(st->eob_more_count, 0);
  mdsync_on_pull_more(&link_cli, 2, "a00", "k2");   /* taken, once */
  mdsync_on_pull_more(&link_cli, 2, "a00", "k3");
  assert_int_equal(st->eob_more_count, 1);
  mdsync_on_pull_end(&link_cli, 2);
  assert_string_equal(sent[2].line, "? 3 R a00=+k2");
  mdsync_on_pull_end(&link_cli, 3);
  assert_int_equal(completions, 1);
}

/** A sweep's paging that spends its turn is deferred until every other
 * account had its first, then goes on from its key with a new turn. */
static void a_sweep_paging_defers_at_its_budget(void **state)
{
  char key[16], want[64];
  unsigned long s;
  int i;
  (void)state;

  sweep_of(9, NULL, 0);
  mdsync_on_pull_more(&link_cli, 1, "a00", "k000");   /* page 1 */
  mdsync_on_pull_end(&link_cli, 1);
  for (i = 1; i < MDSYNC_PAGE_BUDGET; i++) {          /* pages 2..64 */
    s = last_seq();
    snprintf(key, sizeof(key), "k%03d", i);
    mdsync_on_pull_more(&link_cli, s, "a00", key);
    mdsync_on_pull_end(&link_cli, s);
  }
  assert_int_equal(deferrals_said, 1);
  assert_int_equal(st->eob_deferred_count, 1);
  /* the turn spent, the next batch went */
  assert_string_equal(sent[n_sent - 1].line, "? 65 A a08=" EMPTY);
  assert_int_equal(st->eob_pages_asked, MDSYNC_PAGE_BUDGET - 1);

  mdsync_on_pull_end(&link_cli, 65);                  /* the queue drained */
  assert_int_equal(goes_on_said, 1);
  snprintf(want, sizeof(want), "? 66 R a00=+k%03d", MDSYNC_PAGE_BUDGET - 1);
  assert_string_equal(sent[n_sent - 1].line, want);
  mdsync_on_pull_more(&link_cli, 66, "a00", "k999");  /* a new turn */
  mdsync_on_pull_end(&link_cli, 66);
  assert_string_equal(sent[n_sent - 1].line, "? 67 R a00=+k999");
  mdsync_on_pull_end(&link_cli, 67);
  assert_int_equal(completions, 1);
  assert_null(st->eob_deferred);
  assert_int_equal(st->eob_deferrals, 0);             /* reset at the end */
}

/** A new sweep forgets what an abandoned one left to page, and asks with
 * fingerprints again. */
static void a_new_sweep_forgets_the_old_pagings(void **state)
{
  (void)state;

  sweep_of(3, NULL, 0);
  mdsync_on_pull_more(&link_cli, 1, "a00", "k1");
  mdsync_on_pull_more(&link_cli, 1, "a01", "k1");
  assert_int_equal(st->eob_more_count, 2);
  MyFree(st->eob_queue);
  sweep_of(2, NULL, 0);
  assert_int_equal(st->eob_more_count, 0);
  assert_string_equal(sent[0].line, "? 2 A a00=" EMPTY ",a01=" EMPTY);
  mdsync_on_pull_more(&link_cli, 1, "a00", "k1");     /* the old one's */
  assert_int_equal(st->eob_more_count, 0);
}

/** A continuation passed over at its deadline does not stall the sweep:
 * what waits its turn is asked next. */
static void a_page_passed_over_does_not_stall_the_sweep(void **state)
{
  (void)state;

  sweep_of(3, NULL, 0);
  st->eob_heard = 1;
  mdsync_on_pull_more(&link_cli, 1, "a00", "k1");
  mdsync_on_pull_more(&link_cli, 1, "a02", "k1");
  mdsync_on_pull_end(&link_cli, 1);
  assert_string_equal(sent[1].line, "? 2 R a00=+k1");
  CurrentTime += MDSYNC_PULL_DEADLINE;
  mdsync_sweep_check();
  assert_string_equal(sent[2].line, "? 3 R a02=+k1");
  mdsync_on_pull_more(&link_cli, 2, "a00", "k2");     /* too late */
  assert_int_equal(st->eob_more_count, 0);
  mdsync_on_pull_end(&link_cli, 3);
  assert_int_equal(completions, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_attach_asks_with_a_fingerprint, setup, teardown),
    cmocka_unit_test_setup_teardown(an_attach_walks_the_account_once, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_asks_eight_with_fingerprints, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pull_back_asks_with_a_fingerprint, setup, teardown),
    cmocka_unit_test_setup_teardown(an_attach_pull_follows_its_pages, setup, teardown),
    cmocka_unit_test_setup_teardown(a_mark_not_asked_for_asks_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_key_that_does_not_move_on_ends_the_paging, setup, teardown),
    cmocka_unit_test_setup_teardown(a_malformed_mark_asks_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(an_attach_paging_defers_at_its_budget, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_pages_before_its_next_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_takes_only_marks_it_asked_for, setup, teardown),
    cmocka_unit_test_setup_teardown(a_sweep_paging_defers_at_its_budget, setup, teardown),
    cmocka_unit_test_setup_teardown(a_new_sweep_forgets_the_old_pagings, setup, teardown),
    cmocka_unit_test_setup_teardown(a_page_passed_over_does_not_stall_the_sweep, setup, teardown),
  };
  return cmocka_run_group_tests_name("mdsync_page", tests, NULL, NULL);
}
