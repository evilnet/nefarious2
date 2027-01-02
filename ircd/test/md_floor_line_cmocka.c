/*
 * md_floor_line_cmocka.c - a CLEAR floor row as a peer sends it (M4)
 *
 * md_floor_line() is the part of the stamped receivers (MD =account and
 * MD %channel) a peer reaches with "$cleared": it hands a well-formed
 * floor to mdsync_floor_receive() and drops anything else, the line
 * done with either way.  These cases hold the REAL md_floor_line():
 *
 *  - any other key is not its (0: the receiver goes on to the key check);
 *  - a floor that is not a tombstone ("D"), or whose stamp does not
 *    parse, is dropped;
 *  - an "=" floor naming a channel is dropped: a channel's comes as "%";
 *  - a "%" floor without its creation TS, with a TS that is not a
 *    number, or with text after it, is dropped;
 *  - one too far ahead of this server's clock is dropped (and logged):
 *    past ONE forward bound, where a key's row is taken up to two, and
 *    at the top of the stamp range whatever the bound;
 *  - a channel's floor in the burst of a channel that lost on TS is
 *    dropped with its rows;
 *  - a well-formed one goes to mdsync_floor_receive(), with its TS;
 *  - "$cleared" never passes the key check (md_wire_key_valid()), so a
 *    server one release older drops the row, and this one never merges
 *    it as a key.
 *
 * This includes the real m_metadata.c, compiled with -ffunction-sections
 * and linked with --gc-sections (as md_batch_fail_cmocka does), with the
 * real metadata_lww.o (the stamp parser and the clock check); the ircd
 * around md_floor_line() is stubbed here.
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

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#include "../m_metadata.c"
#pragma GCC diagnostic pop

time_t CurrentTime;
struct Client me;
int log_inassert;

/* The clock: "now" is NOW_MS, the bound one minute (0: unbounded). */
#define NOW_MS 1700000000000ULL
static int max_forward = 60000;
uint64_t hlc_wall_clock_ms(void) { return NOW_MS; }
uint64_t hlc_max_forward_ms(void) { return (uint64_t)max_forward; }

static int n_warned;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)flags; (void)fmt;
  n_warned += severity == L_WARNING;
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }

/* The channel here, if any, and whether its link's burst lost on TS. */
static struct Channel chan_;
static struct Channel *the_channel;
struct Channel *hSeekChannel(const char *name)
{
  (void)name;
  return the_channel;
}
static int burst_lost;
int metadata_burst_lost(struct Client *link, struct Channel *chptr)
{
  (void)link; (void)chptr;
  return burst_lost;
}

/* What reached mdsync_floor_receive(). */
static int n_received;
static struct { char sigil; char target[64]; char key[32]; struct md_stamp st; time_t ts;
                struct Client *cptr, *sptr; } got;
int mdsync_floor_receive(struct Client *cptr, struct Client *sptr,
                         char sigil, const char *target,
                         const char *floor_key,
                         const struct md_stamp *st, time_t ts)
{
  n_received++;
  got.sigil = sigil;
  snprintf(got.target, sizeof(got.target), "%s", target);
  snprintf(got.key, sizeof(got.key), "%s", floor_key);
  got.st = *st;
  got.ts = ts;
  got.cptr = cptr;
  got.sptr = sptr;
  return 1;
}

static struct Client link_, origin;
static char stamp_now[MD_STAMP_BUFSIZE], stamp_far[MD_STAMP_BUFSIZE];

static int setup(void **state)
{
  struct md_stamp now = { NOW_MS, 2, 9 }, far = { NOW_MS + 120000, 0, 9 };
  (void)state;
  memset(&got, 0, sizeof(got));
  n_received = n_warned = 0;
  max_forward = 60000;
  the_channel = NULL;
  burst_lost = 0;
  memset(&chan_, 0, sizeof(chan_));
  assert_true(md_stamp_format(stamp_now, sizeof(stamp_now), &now) > 0);
  assert_true(md_stamp_format(stamp_far, sizeof(stamp_far), &far) > 0);
  return 0;
}

/** md_floor_line() as ms_metadata_stamped() / the channel receiver call
 * it, the flags and TS as they came (NULL: absent). */
static int line(char sigil, const char *target, const char *stamp,
                const char *key, const char *flags, const char *ts)
{
  return md_floor_line(&link_, &origin, sigil, target, stamp, key, flags, ts);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void another_key_is_not_a_floor(void **state)
{
  (void)state;
  assert_int_equal(line('=', "ann", stamp_now, "bio", "D", NULL), 0);
  assert_int_equal(line('%', "#c", stamp_now, "url", "*", "5"), 0);
  assert_int_equal(line('=', "ann", stamp_now, "$cleared.chanop", "D", NULL), 0);
  assert_int_equal(n_received, 0);
}

static void an_account_floor_is_received(void **state)
{
  (void)state;
  assert_int_equal(line('=', "ann", stamp_now, "$cleared", "D", NULL), 1);
  assert_int_equal(n_received, 1);
  assert_int_equal(got.sigil, '=');
  assert_string_equal(got.target, "ann");
  assert_true(got.st.ms == NOW_MS);
  assert_int_equal(got.st.logical, 2);
  assert_int_equal(got.st.node, 9);
  assert_ptr_equal(got.cptr, &link_);
  assert_ptr_equal(got.sptr, &origin);
}

static void a_channel_floor_is_received_with_its_ts(void **state)
{
  (void)state;
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "1234"), 1);
  assert_int_equal(n_received, 1);
  assert_int_equal(got.sigil, '%');
  assert_string_equal(got.target, "#c");
  assert_int_equal(got.ts, 1234);
  /* A channel here whose burst did not lose: received too. */
  the_channel = &chan_;
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "1234"), 1);
  assert_int_equal(n_received, 2);
  assert_string_equal(got.key, MD_KEY_CLEAR_FLOOR);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared.chanop", "D", "1234"), 1);
  assert_int_equal(n_received, 3);
  assert_string_equal(got.key, MD_KEY_CHANOP_FLOOR);
}

static void a_floor_that_is_not_a_tombstone_is_dropped(void **state)
{
  (void)state;
  assert_int_equal(line('=', "ann", stamp_now, "$cleared", "*", NULL), 1);
  assert_int_equal(line('=', "ann", stamp_now, "$cleared", "P", NULL), 1);
  assert_int_equal(line('=', "ann", stamp_now, "$cleared", "D+", NULL), 1);
  assert_int_equal(line('=', "ann", stamp_now, "$cleared", NULL, NULL), 1);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "*", "1234"), 1);
  assert_int_equal(line('=', "ann", "bogus", "$cleared", "D", NULL), 1);
  assert_int_equal(n_received, 0);
}

static void an_account_floor_naming_a_channel_is_dropped(void **state)
{
  (void)state;
  assert_int_equal(line('=', "#c", stamp_now, "$cleared", "D", NULL), 1);
  assert_int_equal(line('=', "&c", stamp_now, "$cleared", "D", NULL), 1);
  assert_int_equal(n_received, 0);
}

static void a_channel_floor_without_a_clean_ts_is_dropped(void **state)
{
  (void)state;
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", NULL), 1);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", ""), 1);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "x12"), 1);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "-12"), 1);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "12 more"), 1);
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "12x"), 1);
  assert_int_equal(n_received, 0);
}

static void a_floor_too_far_ahead_is_dropped(void **state)
{
  (void)state;
  assert_int_equal(line('=', "ann", stamp_far, "$cleared", "D", NULL), 1);
  assert_int_equal(line('%', "#c", stamp_far, "$cleared", "D", "1234"), 1);
  assert_int_equal(n_received, 0);
  assert_int_equal(n_warned, 2);
}

/** A stamp as text. */
static const char *stamp_at(uint64_t ms, uint16_t logical)
{
  static char text[MD_STAMP_BUFSIZE];
  struct md_stamp st = { ms, logical, 9 };

  assert_true(md_stamp_format(text, sizeof(text), &st) > 0);
  return text;
}

/* A floor is judged at ONE forward bound, where a key's row is taken up
 * to two (md_receive_cmocka): it comes from its sender's wall clock, not
 * from an HLC that may lead it, and it is folded into this server's
 * clock, which adopts nothing further ahead.  The floor 65 s ahead that
 * the same clocks' rows are taken at is dropped. */
static void a_floor_is_judged_at_one_bound(void **state)
{
  (void)state;
  assert_int_equal(line('=', "ann", stamp_at(NOW_MS + 60000, 0), "$cleared",
                        "D", NULL), 1);
  assert_int_equal(n_received, 1);
  assert_int_equal(n_warned, 0);
  assert_int_equal(line('=', "ann", stamp_at(NOW_MS + 60001, 0), "$cleared",
                        "D", NULL), 1);
  assert_int_equal(line('=', "ann", stamp_at(NOW_MS + 65000, 0), "$cleared",
                        "D", NULL), 1);
  assert_int_equal(n_received, 1);
  assert_int_equal(n_warned, 2);
}

/* HLC_MAX_FORWARD_MS 0 (unbounded) is read for a floor as for a row: any
 * time is taken, but not a stamp at the top of the range, which a row is
 * refused at too. */
static void an_unbounded_floor_still_stops_at_the_top_of_the_range(void **state)
{
  (void)state;
  max_forward = 0;
  assert_int_equal(line('=', "ann", stamp_at(NOW_MS + 86400000ULL, 0),
                        "$cleared", "D", NULL), 1);
  assert_int_equal(n_received, 1);
  assert_int_equal(line('=', "ann", stamp_at(MD_STAMP_MS_MAX, UINT16_MAX),
                        "$cleared", "D", NULL), 1);
  assert_int_equal(line('=', "ann", stamp_at(MD_STAMP_MS_MAX, UINT16_MAX - 1),
                        "$cleared", "D", NULL), 1);
  assert_int_equal(line('%', "#c", stamp_at(MD_STAMP_MS_MAX + 1, 0),
                        "$cleared", "D", "1234"), 1);
  assert_int_equal(n_received, 1);
  assert_int_equal(n_warned, 3);
}

static void a_floor_in_a_lost_burst_is_dropped(void **state)
{
  (void)state;
  the_channel = &chan_;
  burst_lost = 1;
  assert_int_equal(line('%', "#c", stamp_now, "$cleared", "D", "1234"), 1);
  assert_int_equal(n_received, 0);
}

static void the_floor_never_passes_the_key_check(void **state)
{
  (void)state;
  assert_false(md_wire_key_valid(MD_KEY_CLEAR_FLOOR));
  assert_false(md_wire_key_valid(MD_KEY_CHANOP_FLOOR));
  assert_true(md_wire_key_valid("bio"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(another_key_is_not_a_floor, setup),
    cmocka_unit_test_setup(an_account_floor_is_received, setup),
    cmocka_unit_test_setup(a_channel_floor_is_received_with_its_ts, setup),
    cmocka_unit_test_setup(a_floor_that_is_not_a_tombstone_is_dropped, setup),
    cmocka_unit_test_setup(an_account_floor_naming_a_channel_is_dropped, setup),
    cmocka_unit_test_setup(a_channel_floor_without_a_clean_ts_is_dropped, setup),
    cmocka_unit_test_setup(a_floor_too_far_ahead_is_dropped, setup),
    cmocka_unit_test_setup(a_floor_is_judged_at_one_bound, setup),
    cmocka_unit_test_setup(an_unbounded_floor_still_stops_at_the_top_of_the_range, setup),
    cmocka_unit_test_setup(a_floor_in_a_lost_burst_is_dropped, setup),
    cmocka_unit_test_setup(the_floor_never_passes_the_key_check, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
