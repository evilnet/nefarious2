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
#include <limits.h>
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
  /* The largest member as the parser hands it over, with its line ending:
   * "@batch=" (7), a 64-byte reference, ";" (1), "draft/multiline-concat"
   * (22) and the space before the command (1) = 95 bytes of tags, a body
   * of BUFSIZE (512, the bound recv_clip() keeps, line ending excluded) and
   * CR LF (2): 609.  An untagged opening line at its longest, "BATCH +" (7)
   * + a 64-byte reference + " draft/multiline " (17) + a CHANNELLEN (200)
   * target + CR LF = 290, and the closing line, "BATCH -" + 64 + CR LF =
   * 73: 363.  The room: 100 x 609 + 363 = 61,263. */
  assert_int_equal(BATCH_METER_ML_MEMBER_MAX, 609);
  assert_int_equal(BATCH_METER_ML_ENDS, 363);
  assert_int_equal(batch_meter_room_multiline(100), 61263);
  assert_int_equal(batch_meter_room_multiline(24), 24 * 609 + 363);
  /* The metadata batch the same way.  Its largest member as the parser
   * hands it over: the one tag a member may carry, "@batch=" (7) + a
   * 64-byte reference + the space before the command (1) = 72, and a body
   * of BUFSIZE (512): 584; with CR LF, 586.  An untagged opening line at
   * its longest, "BATCH +" (7) + 64 + " evilnet.github.io/metadata-batch "
   * (34) + a target of NICKLEN (30: the client's own nick, or "*") + CR LF
   * = 137, and the closing line (73): 210.  The room: 100 x 586 + 210 =
   * 58,810.  max-bytes does not count tags, a source, additional spaces,
   * the colon or the line ending, so it cannot tighten the room: the room
   * takes max-lines only. */
  assert_int_equal(BATCH_METER_MD_MEMBER_LINE, 584);
  assert_int_equal(BATCH_METER_MD_MEMBER_MAX, 586);
  assert_int_equal(BATCH_METER_MD_ENDS, 210);
  assert_int_equal(batch_meter_room_metadata(100), 58810);
  assert_int_equal(batch_meter_room_metadata(24), 24 * 586 + 210);
  /* the clamp at the defaults: 100 x 2 + 61,263 / 120 (510) + 100 = 810 */
  assert_int_equal(batch_meter_clamp(360, 100, 61263, 2, 120), 810);
  assert_int_equal(batch_meter_clamp(900, 100, 61263, 2, 120), 900);
  assert_int_equal(batch_meter_clamp(360, 100, 61263, 2, 0), 360);
}

/* Every setting gives a room, and none wraps: a negative count counts as
 * 0, and the room saturates at BATCH_METER_ROOM_MAX (UINT_MAX / 2), so the
 * receive queue's cap (its normal size + the room) cannot wrap from it. */
static void test_room_total(void **state)
{
  (void)state;
  assert_int_equal(BATCH_METER_ROOM_MAX, UINT_MAX / 2);
  assert_int_equal(batch_meter_room_multiline(-1), 363);
  assert_int_equal(batch_meter_room_multiline(-2000000000), 363);
  assert_int_equal(batch_meter_room_multiline(0), 363);
  assert_int_equal(batch_meter_room_multiline(3000000), 3000000u * 609u + 363u);
  assert_int_equal(batch_meter_room_multiline(7100000), UINT_MAX / 2);
  assert_int_equal(batch_meter_room_multiline(INT_MAX), UINT_MAX / 2);
  assert_int_equal(batch_meter_room_metadata(-1), 210);
  assert_int_equal(batch_meter_room_metadata(-2000000000), 210);
  assert_int_equal(batch_meter_room_metadata(0), 210);
  assert_int_equal(batch_meter_room_metadata(3000000), 3000000u * 586u + 210u);
  assert_int_equal(batch_meter_room_metadata(7400000), UINT_MAX / 2);
  assert_int_equal(batch_meter_room_metadata(INT_MAX), UINT_MAX / 2);
}

/* The room for a batch in flight (s_bsd.c, batch_room()), as a truth
 * table: none with nothing in flight, whatever the client may send; once
 * a batch of either kind is in flight (open, its opening waiting, its
 * tail live), the larger room over every kind the client may send or has
 * in flight -- never the sum.  Each row is run with each kind's room the
 * larger one. */
static void test_room_in_flight(void **state)
{
  static const struct {
    int ml_may, ml_flight, md_may, md_flight;
    unsigned int ml_larger, md_larger;   /* the room when ml's is 900 / md's */
  } rows[] = {
    /* ml may/flight  md may/flight   ml 900   md 900 */
    { 0, 0,           0, 0,           0,       0   },
    { 1, 0,           0, 0,           0,       0   },
    { 0, 0,           1, 0,           0,       0   },
    { 1, 0,           1, 0,           0,       0   },  /* both used, none in flight */
    { 1, 1,           0, 0,           900,     600 },
    { 0, 0,           1, 1,           600,     900 },
    { 1, 1,           1, 0,           900,     900 },  /* ml in flight, md used */
    { 1, 0,           1, 1,           900,     900 },  /* md open, ml used */
    { 1, 1,           1, 1,           900,     900 },
    { 0, 1,           0, 0,           900,     600 },  /* ml tail, ml dropped */
    { 0, 1,           1, 0,           900,     900 },
    { 0, 0,           0, 1,           600,     900 },  /* md tail, md dropped */
    { 1, 0,           0, 1,           900,     900 },
    { 0, 1,           0, 1,           900,     900 },  /* both tails */
    { 0, 1,           1, 1,           900,     900 },
    { 1, 1,           0, 1,           900,     900 },
  };
  size_t i;
  int wrong = 0;
  (void)state;

  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    unsigned int got;

    got = batch_meter_room_in_flight(rows[i].ml_may, rows[i].ml_flight, 900,
                                     rows[i].md_may, rows[i].md_flight, 600);
    if (got != rows[i].ml_larger) {
      print_error("row %zu (ml %d/%d, md %d/%d), multiline's room the "
                  "larger: %u, want %u\n", i, rows[i].ml_may,
                  rows[i].ml_flight, rows[i].md_may, rows[i].md_flight, got,
                  rows[i].ml_larger);
      wrong++;
    }
    got = batch_meter_room_in_flight(rows[i].ml_may, rows[i].ml_flight, 600,
                                     rows[i].md_may, rows[i].md_flight, 900);
    if (got != rows[i].md_larger) {
      print_error("row %zu (ml %d/%d, md %d/%d), the metadata room the "
                  "larger: %u, want %u\n", i, rows[i].ml_may,
                  rows[i].ml_flight, rows[i].md_may, rows[i].md_flight, got,
                  rows[i].md_larger);
      wrong++;
    }
  }
  assert_int_equal(wrong, 0);
  /* At the defaults: a metadata batch open, draft/multiline in use -- the
   * multiline room (61,263), not the metadata one (58,810). */
  assert_int_equal(batch_meter_room_in_flight(1, 0,
                                              batch_meter_room_multiline(100),
                                              1, 1,
                                              batch_meter_room_metadata(100)),
                   61263);
  /* Never the sum, even at the rooms' ceiling. */
  assert_int_equal(batch_meter_room_in_flight(1, 1, BATCH_METER_ROOM_MAX,
                                              1, 1, BATCH_METER_ROOM_MAX),
                   BATCH_METER_ROOM_MAX);
}

/* The room holds one batch, not ordinary lines queued under it: a line
 * taken while a batch is in flight (open, or its tail live) that is
 * ordinary -- not the batch's own line, not a dead line, not a BATCH
 * command -- with more than the queue's normal size still behind it is an
 * excess flood.  Every row of the four facts, each with the queue behind
 * the line one byte under, at and one byte over the normal size (1000). */
static void test_line_floods(void **state)
{
  static const unsigned int behind[] = { 999, 1000, 1001, 0, UINT_MAX };
  int row, wrong = 0;
  size_t i;
  (void)state;

  for (row = 0; row < 16; row++) {
    int in_flight = (row & 8) != 0, own = (row & 4) != 0;
    int dead = (row & 2) != 0, batch_cmd = (row & 1) != 0;

    for (i = 0; i < sizeof(behind) / sizeof(behind[0]); i++) {
      int want = in_flight && !own && !dead && !batch_cmd
                 && behind[i] > 1000;
      int got = batch_meter_line_floods(in_flight, own, dead, batch_cmd,
                                        behind[i], 1000);

      if (got != want) {
        print_error("in flight %d, own %d, dead %d, BATCH %d, %u behind: "
                    "%d, want %d\n", in_flight, own, dead, batch_cmd,
                    behind[i], got, want);
        wrong++;
      }
    }
  }
  assert_int_equal(wrong, 0);
  /* Any non-zero flag counts as set. */
  assert_int_equal(batch_meter_line_floods(2, 0, 0, 0, 1001, 1000), 1);
  assert_int_equal(batch_meter_line_floods(1, 0, 3, 0, 1001, 1000), 0);
  /* A normal size of 0 (no recvq): anything behind is over it. */
  assert_int_equal(batch_meter_line_floods(1, 0, 0, 0, 1, 0), 1);
  assert_int_equal(batch_meter_line_floods(1, 0, 0, 0, 0, 0), 0);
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

/* A refused wait moves neither clock (both within the clamp: the only
 * thing a wait may change is a clock standing beyond it). */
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
  /* off: nothing absorbed, all 5 returned, neither clock moved */
  assert_int_equal(batch_meter_dead(&c, ML, 5, 0, CL, NOW), 5);
  assert_memory_equal(&c, &before, sizeof(c));
  assert_int_equal(c.waste[ML], 0);
}

/* Dead charges move the connection's meter clock up to the window (that
 * only delays its own next batch) and fill the connection's WASTE clock --
 * thrown-away input alone -- up to the window; what does not fit there is
 * returned (the caller charges the ordinary clock). */
static void test_dead(void **state)
{
  struct BatchMeterClocks c, other, before;
  (void)state;

  memset(&c, 0, sizeof(c));
  memset(&other, 0, sizeof(other));
  batch_meter_charge(&other, "bob", ML, 100, W, CL, NOW);

  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 0);
  assert_int_equal(c.since[ML], NOW + 5);
  assert_int_equal(c.waste[ML], NOW + 5);
  c.waste[ML] = NOW + 358;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 3);   /* 2 fit */
  assert_int_equal(c.waste[ML], NOW + 360);
  assert_int_equal(c.since[ML], NOW + 10);
  before = c;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 5);
  assert_int_equal(c.waste[ML], NOW + 360);
  assert_int_equal(c.since[ML], NOW + 15);   /* the meter clock still moves */
  c = before;
  assert_int_equal(batch_meter_dead(&c, ML, 0, W, CL, NOW), 0);   /* nothing */
  assert_int_equal(batch_meter_dead(&c, ML, -3, W, CL, NOW), 0);
  assert_memory_equal(&c, &before, sizeof(c));
  /* never the account's clock: bob's stays 100 ahead */
  assert_int_equal(fresh_wait("bob", ML, 300, NOW), 40);
  assert_int_equal(fresh_wait("bob", ML, 260, NOW), 0);
  /* a clamp below the window is taken as the window: a clamp of 0 neither
   * erases the waste of 358 nor lets the clock past it */
  c.waste[ML] = NOW + 358;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, 0, NOW), 3);
  assert_int_equal(c.waste[ML], NOW + 360);
}

/* The waste clock is the dead charges' own: an admitted batch fills the
 * meter clock, not it, so a refusal at the top of the meter is absorbed
 * whole; only a window's worth of THROWN-AWAY input overflows.  charge()
 * and wait() never read or move it. */
static void test_dead_uses_its_own_clock(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, NULL, ML, 350, W, CL, NOW);
  assert_int_equal(c.waste[ML], 0);                  /* charge: not touched */
  assert_int_equal(batch_meter_dead(&c, ML, 100, W, CL, NOW), 0);
  assert_int_equal(c.since[ML], NOW + 360);
  assert_int_equal(c.waste[ML], NOW + 100);
  assert_int_equal(batch_meter_dead(&c, ML, 300, W, CL, NOW), 40);
  assert_int_equal(c.since[ML], NOW + 360);
  assert_int_equal(c.waste[ML], NOW + 360);
  assert_int_equal(batch_meter_dead(&c, ML, 10, W, CL, NOW + 1), 9);
  assert_int_equal(c.waste[ML], NOW + 1 + 360);
  /* wait() and charge() leave it where it is */
  assert_true(batch_meter_wait(&c, NULL, ML, 10, W, CL, NOW + 1) > 0);
  assert_int_equal(c.waste[ML], NOW + 1 + 360);
  batch_meter_charge(&c, NULL, ML, 10, W, CL, NOW + 1);
  assert_int_equal(c.waste[ML], NOW + 1 + 360);
  /* a meter clock past the window (an oversize batch admitted) is never
   * pulled back by a dead charge */
  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, NULL, ML, 500, W, CL, NOW);
  assert_int_equal(batch_meter_dead(&c, ML, 10, W, CL, NOW), 0);
  assert_int_equal(c.since[ML], NOW + 500);
  assert_int_equal(c.waste[ML], NOW + 10);
}

/* The part of a dead charge that does not fit under the window of the
 * waste clock is returned, never forgiven. */
static void test_dead_overflow_is_returned(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  c.waste[ML] = NOW + 350;
  assert_int_equal(batch_meter_dead(&c, ML, 100, W, CL, NOW), 90);
  assert_int_equal(c.waste[ML], NOW + 360);
  /* a second later: 359 thrown away, one second of room */
  assert_int_equal(batch_meter_dead(&c, ML, 100, W, CL, NOW + 1), 99);
  assert_int_equal(c.waste[ML], NOW + 1 + 360);
  memset(&c, 0, sizeof(c));
  assert_int_equal(batch_meter_dead(&c, ML, 360, W, CL, NOW), 0);
  assert_int_equal(c.waste[ML], NOW + 360);
  memset(&c, 0, sizeof(c));
  assert_int_equal(batch_meter_dead(&c, ML, 361, W, CL, NOW), 1);
  assert_int_equal(c.waste[ML], NOW + 360);
}

/* A wall clock stepped back: the waste clock is re-based to the window
 * (its clamp), so thrown-away input is absorbed again within a window. */
static void test_dead_clock_stepped_back(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  c.waste[ML] = 100100;
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 5);   /* re-based: 360 */
  assert_int_equal(c.waste[ML], NOW + W);
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW + 1), 4);  /* 359: 1 fits */
  assert_int_equal(c.waste[ML], NOW + 1 + W);
  /* the meter clock re-bases to its clamp, as before */
  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, NULL, ML, 100, W, CL, 100000);
  assert_int_equal(batch_meter_dead(&c, ML, 5, W, CL, NOW), 0);
  assert_int_equal(c.since[ML], NOW + CL);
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

/* A wall clock stepped back: wait re-bases the connection's clock too, so
 * a refusal (which charges nothing) cannot keep the clamp's debt forever. */
static void test_wait_rebases_connection_clock(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, NULL, ML, 100, W, CL, 100000);
  assert_int_equal(batch_meter_wait(&c, NULL, ML, 10, W, CL, NOW), 250);
  assert_int_equal(c.since[ML], NOW + CL);
  assert_int_equal(batch_meter_wait(&c, NULL, ML, 10, W, CL, NOW + CL + 1), 0);
}

/* The first probe slot of @a name: a copy of batch_meter.c's hash with the
 * seed the ircrandom() stub gives (names here are lower case, so the fold
 * is the identity). */
static unsigned int first_slot(const char *name)
{
  unsigned int h = 2166136261u ^ (0x9e3779b9u | 1);
  const char *p;

  for (p = name; *p; p++)
    h = (h ^ (unsigned char)*p) * 16777619u;
  h ^= h >> 16;
  h *= 0x85ebca6bu;
  h ^= h >> 13;
  return h & 3;                               /* BATCH_METER_SLOTS 4 */
}

/* An account whose entry died takes its own slot again, not an earlier
 * free slot of its probe: no second, dead entry of it is left behind for a
 * clock stepped back to bring to life. */
static void test_own_dead_slot_reused(void **state)
{
  struct BatchMeterClocks ca, cx, c;
  char a[16], x[16], names[FILL_MAX][16];
  int i, j, others = 0;
  time_t back = NOW + 50;
  (void)state;

  /* a and x share a first slot: x's entry lands in the one after it */
  for (i = 0; ; i++) {
    snprintf(a, sizeof(a), "a%d", i);
    for (j = 0; j < FILL_MAX; j++) {
      snprintf(x, sizeof(x), "x%d", j);
      if (first_slot(x) == first_slot(a))
        break;
    }
    if (j < FILL_MAX)
      break;
  }
  memset(&ca, 0, sizeof(ca));
  memset(&cx, 0, sizeof(cx));
  batch_meter_charge(&ca, a, ML, 10, W, CL, NOW);    /* a: live to 1010 */
  batch_meter_charge(&cx, x, ML, 100, W, CL, NOW);   /* x: live to 1100 */

  /* The copied hash agrees with the module's: a third name of the same
   * first slot finds both slots of its probe (2 deep) live, and gets
   * none -- a fresh connection sees no debt for it. */
  for (j = 0; j < FILL_MAX; j++) {
    snprintf(names[0], 16, "y%d", j);
    if (first_slot(names[0]) == first_slot(a))
      break;
  }
  assert_true(j < FILL_MAX);
  memset(&c, 0, sizeof(c));
  batch_meter_charge(&c, names[0], ML, 100, W, CL, NOW);
  assert_int_equal(fresh_wait(names[0], ML, 300, NOW), 0);
  assert_int_equal(fresh_wait(x, ML, 300, NOW), 40);      /* x has its slot */

  /* both dead; x is charged again and must take back its own slot */
  memset(&cx, 0, sizeof(cx));
  batch_meter_charge(&cx, x, ML, 100, W, CL, 2000);

  /* Step back to 1050: a's entry stays dead, x's old one would be live.
   * x holds one slot, so the other three accounts fit; a duplicate of x
   * would leave room for only two. */
  for (i = 0; i < FILL_MAX && others < 3; i++) {
    snprintf(names[i], 16, "o%d", i);
    memset(&c, 0, sizeof(c));
    batch_meter_charge(&c, names[i], ML, 100, W, CL, back);
    if (fresh_wait(names[i], ML, 300, back) == 40)
      others++;
  }
  assert_int_equal(others, 3);
}

/* A check with nothing to judge (cost <= 0) changes nothing: it returns
 * before any clock is re-based.  An account's debt above the window (an
 * oversize batch admitted on an empty meter, clamp 600) survives a
 * zero-cost check made with a smaller clamp (a connection of the account
 * in a class without fake lag, whose clamp is the window). */
static void test_zero_cost_check_rebases_nothing(void **state)
{
  struct BatchMeterClocks a, b, before;
  (void)state;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  batch_meter_charge(&a, "bob", ML, 500, W, CL, NOW);      /* 500 ahead */
  b.since[ML] = NOW + 500;                                 /* and b's own */
  before = b;
  assert_int_equal(batch_meter_wait(&b, "bob", ML, 0, W, W, NOW), 0);
  assert_int_equal(batch_meter_wait(&b, "bob", ML, -3, W, W, NOW), 0);
  assert_memory_equal(&b, &before, sizeof(b));            /* untouched */
  /* the account's debt is still 500: read with the clamp of 600 */
  assert_int_equal(fresh_wait("bob", ML, 10, NOW), 500 - (W - 10));
}

/* Every function treats a clamp below the window as the window (wait and
 * charge as dead does): a debt is read up to the window, and a charge
 * adds to it from there. */
static void test_clamp_below_window(void **state)
{
  struct BatchMeterClocks c;
  (void)state;

  memset(&c, 0, sizeof(c));
  c.since[ML] = NOW + 500;
  /* clamp 100 acts as 360: the debt read is 360 (not 100), re-based there */
  assert_int_equal(batch_meter_wait(&c, NULL, ML, 10, W, 100, NOW), 10);
  assert_int_equal(c.since[ML], NOW + W);
  /* a negative clamp the same */
  c.since[ML] = NOW + 500;
  assert_int_equal(batch_meter_wait(&c, NULL, ML, 10, W, -5, NOW), 10);
  assert_int_equal(c.since[ML], NOW + W);
  /* charge: re-based to 360 (not 100), then the cost added */
  c.since[ML] = NOW + 500;
  batch_meter_charge(&c, "bob", ML, 10, W, 100, NOW);
  assert_int_equal(c.since[ML], NOW + W + 10);
  /* the account's entry likewise: charged 10 from now */
  assert_int_equal(fresh_wait("bob", ML, 355, NOW), 5);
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

/* Over any stretch of T seconds, the admitted cost is at most window + T:
 * for the account, over every connection it offers from together, and for
 * a connection with no account on its own. */
#define TRIALS 300
#define OFFERS 200
static void check_bound(const time_t *at, const int *cost, int n, int trial,
                        const char *who)
{
  int i, j;

  for (i = 0; i < n; i++) {
    long sum = 0;

    for (j = i; j < n; j++) {
      sum += cost[j];
      if (sum > W + (long)(at[j] - at[i]))
        fail_msg("trial %d, %s: %ld admitted over %ld s (offers %d..%d)",
                 trial, who, sum, (long)(at[j] - at[i]), i, j);
    }
  }
}

static void test_bound_random(void **state)
{
  static const int gaps[] = { 0, 0, 1, 3, 30, 400 };
  time_t at_bob[OFFERS], at_anon[OFFERS];
  int cost_bob[OFFERS], cost_anon[OFFERS];
  int trial, o, n_bob, n_anon;
  (void)state;

  srand(1);
  for (trial = 0; trial < TRIALS; trial++) {
    struct BatchMeterClocks conn[3];          /* 0, 1: "bob"; 2: no account */
    time_t now = NOW;

    batch_meter_test_reset();
    memset(conn, 0, sizeof(conn));
    n_bob = n_anon = 0;
    for (o = 0; o < OFFERS; o++) {
      int k, w = rand() % 3;
      const char *acct = w < 2 ? "bob" : NULL;

      now += gaps[rand() % (int)(sizeof(gaps) / sizeof(gaps[0]))];
      k = rand() % (W + 1);
      if (batch_meter_wait(&conn[w], acct, ML, k, W, CL, now) == 0) {
        batch_meter_charge(&conn[w], acct, ML, k, W, CL, now);
        if (acct) {
          at_bob[n_bob] = now;
          cost_bob[n_bob++] = k;
        } else {
          at_anon[n_anon] = now;
          cost_anon[n_anon++] = k;
        }
      }
    }
    check_bound(at_bob, cost_bob, n_bob, trial, "bob");
    check_bound(at_anon, cost_anon, n_anon, trial, "no account");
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
    cmocka_unit_test_setup(test_room_total, setup),
    cmocka_unit_test_setup(test_room_in_flight, setup),
    cmocka_unit_test_setup(test_line_floods, setup),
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
    cmocka_unit_test_setup(test_dead_overflow_is_returned, setup),
    cmocka_unit_test_setup(test_dead_uses_its_own_clock, setup),
    cmocka_unit_test_setup(test_wait_rebases_connection_clock, setup),
    cmocka_unit_test_setup(test_own_dead_slot_reused, setup),
    cmocka_unit_test_setup(test_account_slot_freed_after_step_back, setup),
    cmocka_unit_test_setup(test_zero_cost_check_rebases_nothing, setup),
    cmocka_unit_test_setup(test_clamp_below_window, setup),
    cmocka_unit_test_setup(test_kinds_apart, setup),
    cmocka_unit_test_setup(test_bound_random, setup),
    cmocka_unit_test_setup(test_opener_kind, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
