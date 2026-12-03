/* batch_meter_cmocka.c - unit tests for ircd/batch_meter.c, the client-batch
 * meter.  The module is compiled into this suite with a 4-slot table probed
 * 2 deep (see test/Makefile.in), so a full table is reachable with
 * arbitrary account names.  ircrandom() is stubbed: the table's hash seed
 * is fixed, so every run lays the table out the same way.
 *
 * Unless a case says otherwise: window 360, clamp 600, now 1000. */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "batch_meter.h"

#define W    360
#define CL   600
#define NOW  1000
#define ML   BATCH_METER_MULTILINE
#define MD   BATCH_METER_METADATA

/* What batch_meter.c calls outside itself (besides ircd_string.o). */
unsigned int ircrandom(void)
{
  return 0x9e3779b9u;
}

static int setup(void **state)
{
  (void)state;
  batch_meter_test_reset();
  return 0;
}

/* The wait a fresh connection (no debt of its own) sees for @a account. */
static int fresh_wait(const char *account, enum BatchMeterKind kind, int cost,
                      time_t now)
{
  struct BatchMeterClocks fresh;

  memset(&fresh, 0, sizeof(fresh));
  return batch_meter_wait(&fresh, account, kind, cost, W, CL, now);
}

static void test_price(void **state)
{
  (void)state;
  assert_int_equal(batch_meter_price(2, 120, 119), 2);
  assert_int_equal(batch_meter_price(2, 120, 120), 3);
  assert_int_equal(batch_meter_price(2, 0, 500), 0);
  assert_int_equal(batch_meter_dead_price(120, 50), 1);
  assert_int_equal(batch_meter_dead_price(120, 600), 5);
  assert_int_equal(batch_meter_dead_price(0, 600), 0);
}

static void test_room(void **state)
{
  (void)state;
  assert_int_equal(batch_meter_room_multiline(100, 16384), 47446);
  assert_int_equal(batch_meter_room_metadata(100, 32768), 40513);
  assert_int_equal(batch_meter_clamp(360, 100, 47446, 2, 120), 695);
  assert_int_equal(batch_meter_clamp(900, 100, 47446, 2, 120), 900);
  assert_int_equal(batch_meter_clamp(360, 100, 47446, 2, 0), 360);
}

/* Admitted while debt + cost stays within the window. */
static void test_admit_and_refuse(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 100, W, CL, NOW), 0);
  batch_meter_charge(&c, "bob", ML, 100, W, CL, NOW);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 260, W, CL, NOW), 0);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 261, W, CL, NOW), 1);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 261, W, CL, NOW + 1), 0);
}

/* A batch costing more than the window fits an empty meter, and its
 * "retry after" is then finite. */
static void test_empty_meter_admits_oversize(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 500, W, CL, NOW), 0);
  batch_meter_charge(&c, "bob", ML, 500, W, CL, NOW);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 10, W, CL, NOW), 150);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 500, W, CL, NOW), 500);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 500, W, CL, NOW + 500), 0);
}

/* A refused wait moves neither clock. */
static void test_refusal_charges_nothing(void **state)
{
  struct BatchMeterClocks c, before;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, "bob", ML, 300, W, CL, NOW);
  before = c;
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 100, W, CL, NOW), 40);
  assert_memory_equal(&c, &before, sizeof(c));
  assert_int_equal(c.since[ML], NOW + 300);
  /* the account's clock: still 300 ahead */
  assert_int_equal(fresh_wait("bob", ML, 100, NOW), 40);
  assert_int_equal(fresh_wait("bob", ML, 60, NOW), 0);
}

/* The larger of the account's clock and the connection's is judged. */
static void test_two_clocks(void **state)
{
  struct BatchMeterClocks a, b, c;
  (void)state;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  memset(&c, 0, sizeof(c));
  batch_meter_charge(&a, "bob", ML, 300, W, CL, NOW);
  assert_int_equal(batch_meter_wait(&b, "bob", ML, 100, W, CL, NOW), 40);
  assert_int_equal(batch_meter_wait(&a, NULL, ML, 100, W, CL, NOW), 40);
  assert_int_equal(batch_meter_wait(&a, "alice", ML, 100, W, CL, NOW), 40);
  assert_int_equal(batch_meter_wait(&c, "alice", ML, 100, W, CL, NOW), 0);
}

/* Names fold as the server compares them (rfc1459: [ ] fold to { }). */
static void test_folding(void **state)
{
  struct BatchMeterClocks a, b;
  (void)state;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  batch_meter_charge(&a, "Bob", ML, 300, W, CL, NOW);
  assert_int_equal(fresh_wait("BOB", ML, 100, NOW), 40);
  assert_int_equal(fresh_wait("bob", ML, 100, NOW), 40);
  assert_int_equal(fresh_wait("Bob", ML, 100, NOW), 40);

  assert_int_equal(fresh_wait("{bob}", ML, 100, NOW), 0);
  batch_meter_charge(&b, "[bob]", ML, 300, W, CL, NOW);
  assert_int_equal(fresh_wait("{bob}", ML, 100, NOW), 40);
  assert_int_equal(fresh_wait("[BOB]", ML, 100, NOW), 40);
}

#define FILL_MAX 64

/* Charge acct0, acct1, ... (cost 100 at @a now, each on its own
 * connection) until one gets no slot: a fresh connection then sees no
 * debt for it.  Returns that account's index; *slotted = how many got one. */
static int fill_table(struct BatchMeterClocks conns[FILL_MAX],
                      char names[FILL_MAX][16], int *slotted, time_t now)
{
  int i;

  *slotted = 0;
  for (i = 0; i < FILL_MAX; i++) {
    snprintf(names[i], 16, "acct%d", i);
    memset(&conns[i], 0, sizeof(conns[i]));
    batch_meter_charge(&conns[i], names[i], ML, 100, W, CL, now);
    if (fresh_wait(names[i], ML, 300, now) == 0)
      return i;
    assert_int_equal(fresh_wait(names[i], ML, 300, now), 40);
    (*slotted)++;
  }
  return -1;
}

/* A full table: the account without a slot is judged and charged on its
 * connection's clock alone, and no live entry is evicted. */
static void test_full_table(void **state)
{
  struct BatchMeterClocks conns[FILL_MAX];
  char names[FILL_MAX][16];
  int slotted, none, j;
  (void)state;

  none = fill_table(conns, names, &slotted, NOW);
  assert_true(none >= 0);
  assert_true(slotted >= 1);
  assert_true(slotted <= 4);
  /* its charge still landed on its connection's clock */
  assert_int_equal(conns[none].since[ML], NOW + 100);
  assert_int_equal(batch_meter_wait(&conns[none], names[none], ML, 300, W, CL,
                                    NOW), 40);
  /* a fresh connection for it sees no debt */
  assert_int_equal(fresh_wait(names[none], ML, 300, NOW), 0);
  /* no live entry was evicted */
  for (j = 0; j < none; j++)
    assert_int_equal(fresh_wait(names[j], ML, 300, NOW), 40);
}

/* An entry whose clocks have passed is dead; its slot is reused. */
static void test_expiry(void **state)
{
  struct BatchMeterClocks conns[FILL_MAX], c;
  char names[FILL_MAX][16];
  int slotted, none;
  time_t later = NOW + 101;
  (void)state;

  none = fill_table(conns, names, &slotted, NOW);
  assert_true(none >= 0);
  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, names[none], ML, 100, W, CL, later);
  assert_int_equal(fresh_wait(names[none], ML, 300, later), 40);
}

/* A wall clock stepped back: a debt is never read as more than the clamp,
 * and a charge starts from the clamped debt. */
static void test_clock_stepped_back(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, "bob", ML, 100, W, CL, 100000);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 10, W, CL, NOW), 250);
  assert_int_equal(fresh_wait("bob", ML, 10, NOW), 250);
  assert_int_equal(batch_meter_wait(&c, NULL, ML, 10, W, CL, NOW), 250);
  batch_meter_charge(&c, "bob", ML, 10, W, CL, NOW);
  assert_int_equal(c.since[ML], NOW + CL + 10);
  /* the account's clock was rebased the same way: 610 ahead, read as 600 */
  assert_int_equal(fresh_wait("bob", ML, 10, NOW + 10), 250);
  assert_int_equal(fresh_wait("bob", ML, 10, NOW + 20), 240);
}

/* A window of 0 turns that kind's meter off. */
static void test_window_zero(void **state)
{
  struct BatchMeterClocks c, before;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, "bob", ML, 300, W, CL, NOW);
  before = c;
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 1, 0, CL, NOW), 0);
  assert_int_equal(batch_meter_wait(&c, "bob", ML, 100000, 0, CL, NOW), 0);
  batch_meter_charge(&c, "bob", ML, 100, 0, CL, NOW);
  assert_memory_equal(&c, &before, sizeof(c));
  assert_int_equal(fresh_wait("bob", ML, 100, NOW), 40);   /* unchanged */
  assert_int_equal(batch_meter_dead(&c, ML, 5, 0, CL, NOW), 0);
  assert_memory_equal(&c, &before, sizeof(c));
}

/* Dead lines fill the connection's clock up to the window, then stop. */
static void test_dead(void **state)
{
  struct BatchMeterClocks c, other, before;
  (void)state;

  memset(&c, 0, sizeof(c));
  memset(&other, 0, sizeof(other));
  batch_meter_charge(&other, "bob", ML, 100, W, CL, NOW);

  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 1);
  assert_int_equal(c.since[ML], NOW + 5);
  c.since[ML] = NOW + 358;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 1);
  assert_int_equal(c.since[ML], NOW + 360);
  before = c;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 0);
  assert_memory_equal(&c, &before, sizeof(c));
  /* never the account's clock: bob's stays 100 ahead */
  assert_int_equal(fresh_wait("bob", ML, 300, NOW), 40);
  assert_int_equal(fresh_wait("bob", ML, 260, NOW), 0);
}

/* A wall clock stepped back: dead re-bases the connection's clock to the
 * clamp, so dead lines are absorbed again within the clamp's seconds. */
static void test_dead_clock_stepped_back(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, NULL, ML, 100, W, CL, 100000);
  assert_int_equal(c.since[ML], 100100);
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 0);   /* 600 >= 360 */
  assert_int_equal(c.since[ML], NOW + CL);
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW + 241), 1);  /* 359 */
  assert_int_equal(c.since[ML], NOW + 241 + W);
  /* a legitimate debt between the window and the clamp stays put */
  c.since[ML] = NOW + 500;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 0);
  assert_int_equal(c.since[ML], NOW + 500);
}

/* A wall clock stepped back: a wait re-bases the account's entry to the
 * clamp, so the entry dies, and its slot is reused, within the clamp. */
static void test_account_slot_freed_after_step_back(void **state)
{
  struct BatchMeterClocks bob, conns[FILL_MAX];
  char names[FILL_MAX][16];
  int i, slotted = 0, reused = -1;
  time_t later = NOW + CL + 1;
  (void)state;

  memset(&bob, 0, sizeof(bob));
  batch_meter_charge(&bob, "bob", ML, 100, W, CL, 100000);
  assert_int_equal(fresh_wait("bob", ML, 10, NOW), 250);   /* re-bases it */

  /* Fill the other three slots with entries live until NOW + 700 (charged
   * at NOW + 300: within the clamp, so no read re-bases them). */
  for (i = 0; i < FILL_MAX && slotted < 3; i++) {
    snprintf(names[i], 16, "fill%d", i);
    memset(&conns[i], 0, sizeof(conns[i]));
    batch_meter_charge(&conns[i], names[i], ML, 400, W, CL, NOW + 300);
    if (fresh_wait(names[i], ML, 300, NOW + 300) != 0)
      slotted++;
  }
  assert_int_equal(slotted, 3);

  /* bob's entry is dead now; the only slot that is not live is its. */
  assert_int_equal(fresh_wait("bob", ML, 300, later), 0);
  for (i = 0; i < FILL_MAX && reused < 0; i++) {
    struct BatchMeterClocks c;

    snprintf(names[i], 16, "new%d", i);
    memset(&c, 0, sizeof(c));
    batch_meter_charge(&c, names[i], ML, 100, W, CL, later);
    if (fresh_wait(names[i], ML, 300, later) == 40)
      reused = i;
  }
  assert_true(reused >= 0);
}

/* Each kind has its own clock. */
static void test_kinds_apart(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, "bob", ML, 300, W, CL, NOW);
  assert_int_equal(c.since[MD], 0);
  assert_int_equal(batch_meter_wait(&c, "bob", MD, 360, W, CL, NOW), 0);
  assert_int_equal(fresh_wait("bob", MD, 360, NOW), 0);
}

/* Over any stretch of T seconds, the admitted cost is at most window + T. */
#define TRIALS 300
#define OFFERS 200
static void test_bound_random(void **state)
{
  static const int gaps[] = { 0, 0, 1, 3, 30, 400 };
  time_t at[OFFERS];
  int cost[OFFERS];
  int trial, o, i, j, n;
  (void)state;

  srand(1);
  for (trial = 0; trial < TRIALS; trial++) {
    struct BatchMeterClocks c;
    time_t now = NOW;

    batch_meter_test_reset();
    memset(&c, 0, sizeof(c));
    n = 0;
    for (o = 0; o < OFFERS; o++) {
      int k;

      now += gaps[rand() % (int)(sizeof(gaps) / sizeof(gaps[0]))];
      k = rand() % (W + 1);
      if (batch_meter_wait(&c, "bob", ML, k, W, CL, now) == 0) {
        batch_meter_charge(&c, "bob", ML, k, W, CL, now);
        at[n] = now;
        cost[n] = k;
        n++;
      }
    }
    for (i = 0; i < n; i++) {
      long sum = 0;

      for (j = i; j < n; j++) {
        sum += cost[j];
        if (sum > W + (long)(at[j] - at[i]))
          fail_msg("trial %d: %ld admitted over %ld s (offers %d..%d)",
                   trial, sum, (long)(at[j] - at[i]), i, j);
      }
    }
  }
}

static int opener(const char *line)
{
  return batch_meter_opener_kind(line, (unsigned int)strlen(line));
}

static void test_opener_kind(void **state)
{
  static const char cut[] = "BATCH +r1 draft/multiline #c";
  (void)state;

  assert_int_equal(opener("BATCH +r1 draft/multiline #c"), 1);
  assert_int_equal(opener("@label=x :n BATCH +r1 DRAFT/MULTILINE #c"), 1);
  assert_int_equal(opener("batch +r evilnet.github.io/metadata-batch *"), 2);
  assert_int_equal(opener("BATCH +r1 draft/multiline"), 0);
  assert_int_equal(opener("BATCH -r1"), 0);
  assert_int_equal(opener("BATCH + draft/multiline #c"), 0);
  assert_int_equal(opener("PRIVMSG #c :BATCH +r draft/multiline #c"), 0);
  assert_int_equal(opener("BATCH +r chathistory #c"), 0);
  /* the length bounds the line: cut before the target, there is none */
  assert_int_equal(batch_meter_opener_kind(cut, sizeof(cut) - 1 - 3), 0);
  assert_int_equal(batch_meter_opener_kind(cut, sizeof(cut) - 1), 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(test_price, setup),
    cmocka_unit_test_setup(test_room, setup),
    cmocka_unit_test_setup(test_admit_and_refuse, setup),
    cmocka_unit_test_setup(test_empty_meter_admits_oversize, setup),
    cmocka_unit_test_setup(test_refusal_charges_nothing, setup),
    cmocka_unit_test_setup(test_two_clocks, setup),
    cmocka_unit_test_setup(test_folding, setup),
    cmocka_unit_test_setup(test_full_table, setup),
    cmocka_unit_test_setup(test_expiry, setup),
    cmocka_unit_test_setup(test_clock_stepped_back, setup),
    cmocka_unit_test_setup(test_window_zero, setup),
    cmocka_unit_test_setup(test_dead, setup),
    cmocka_unit_test_setup(test_dead_clock_stepped_back, setup),
    cmocka_unit_test_setup(test_account_slot_freed_after_step_back, setup),
    cmocka_unit_test_setup(test_kinds_apart, setup),
    cmocka_unit_test_setup(test_bound_random, setup),
    cmocka_unit_test_setup(test_opener_kind, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
