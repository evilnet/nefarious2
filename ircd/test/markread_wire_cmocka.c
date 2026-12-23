/*
 * markread_wire_cmocka.c - the MARKREAD parameter forms of
 * draft/read-marker (markread_wire.h).
 *
 * The spec: a client get command has no timestamp; a client set command
 * carries "timestamp=..." and "MUST NOT be a literal `*`" (INVALID_PARAMS
 * otherwise); the server sends a literal `*` when it knows no timestamp,
 * never "timestamp=*".  And the timestamp servers send and store
 * (markread_ts_parse(), markread_ts_usable()): its form, that it is read
 * as a number, and how far past the clock it may be.
 */
#include "config.h"
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>
#include "markread_wire.h"

/** No second parameter, or an empty one: a get. */
static void no_timestamp_is_get(void **state)
{
  (void)state;
  assert_int_equal(markread_arg_kind(2, NULL), MARKREAD_ARG_GET);
  assert_int_equal(markread_arg_kind(3, NULL), MARKREAD_ARG_GET);
  assert_int_equal(markread_arg_kind(3, ""), MARKREAD_ARG_GET);
}

/** "timestamp=...": a set, whatever follows (checked later). */
static void timestamp_is_set(void **state)
{
  (void)state;
  assert_int_equal(markread_arg_kind(3, "timestamp=2025-01-01T00:00:00.000Z"),
                   MARKREAD_ARG_SET);
  assert_int_equal(markread_arg_kind(3, "timestamp=not-a-timestamp"),
                   MARKREAD_ARG_SET);
  assert_int_equal(markread_arg_kind(3, "timestamp=*"), MARKREAD_ARG_SET);
}

/** The literal `*`, or anything not "timestamp=": invalid, not a get
 * (irctest read_marker.py testWildcardTimestampRejected). */
static void wildcard_and_other_are_invalid(void **state)
{
  (void)state;
  assert_int_equal(markread_arg_kind(3, "*"), MARKREAD_ARG_INVALID);
  assert_int_equal(markread_arg_kind(3, "2025-01-01T00:00:00.000Z"),
                   MARKREAD_ARG_INVALID);
  assert_int_equal(markread_arg_kind(3, "time=x"), MARKREAD_ARG_INVALID);
}

/** No stored timestamp: the server sends the literal `*`. */
static void unknown_timestamp(void **state)
{
  (void)state;
  assert_true(markread_ts_unknown(NULL));
  assert_true(markread_ts_unknown(""));
  assert_true(markread_ts_unknown("*"));
  assert_false(markread_ts_unknown("1735689600.000"));
}

/** The FAIL context is the client's parameter when it is one word, else
 * "*" (MARKREAD #c :foo bar, MARKREAD #c ::x). */
static void fail_context(void **state)
{
  (void)state;
  assert_string_equal(markread_fail_context("*"), "*");
  assert_string_equal(markread_fail_context("timestamp=x"), "timestamp=x");
  assert_string_equal(markread_fail_context("foo bar"), "*");
  assert_string_equal(markread_fail_context(":x"), "*");
  assert_string_equal(markread_fail_context(""), "*");
  assert_string_equal(markread_fail_context(NULL), "*");
}

/** seconds.milliseconds, read as a number: 9 seconds past 1970 is less
 * than any time now, though "9.000" sorts after it as text. */
static void a_timestamp_is_a_number(void **state)
{
  int64_t ms = -1, now = -1;
  (void)state;
  assert_true(markread_ts_parse("9.000", &ms));
  assert_true(ms == 9000);
  assert_true(markread_ts_parse("1700000000.123", &now));
  assert_true(now == INT64_C(1700000000123));
  assert_true(ms < now);
  assert_true(markread_ts_parse("0.000", &ms));
  assert_true(ms == 0);
  assert_true(markread_ts_parse("001700000000.123", &ms));
  assert_true(ms == now);
  assert_true(markread_ts_parse("253402300799.999", &ms));
  assert_true(ms == INT64_C(253402300799999));
}

/** Anything else is no timestamp, and leaves the caller's value alone. */
static void other_forms_are_no_timestamp(void **state)
{
  static const char *const bad[] = {
    "", "*", ".", ".000", "9", "9.", "9.0", "9.00", "9.0000", "9,000",
    "-9.000", "+9.000", " 9.000", "9.000 ", "9 .000", "9.-01", "9. 01",
    "0x9.000", "9e9.000", "9.000.000", "9.000x", "x", "zzzzzzzzzz.zzz",
    "2025-01-01T00:00:00.000Z", "1700000000000",
    "1000000000000.000",                      /* 13 digits */
    "18446744073709551607.000",
    "99999999999999999999999999999999999999.000",
  };
  unsigned int i;
  int64_t ms = 42;
  (void)state;
  assert_false(markread_ts_parse(NULL, &ms));
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    if (markread_ts_parse(bad[i], &ms)
        || markread_ts_usable(bad[i], 1700000000, &ms))
      fail_msg("\"%s\" was taken", bad[i]);
  }
  assert_true(ms == 42);
}

/** MARKREAD_FUTURE_SKEW seconds past the clock is the last that can be a
 * marker. */
static void a_marker_is_not_far_past_the_clock(void **state)
{
  const time_t now = 1700000000;
  int64_t ms = 42;
  (void)state;
  assert_int_equal(MARKREAD_FUTURE_SKEW, 120);
  assert_false(markread_ts_usable("1700000121.000", now, &ms));
  assert_false(markread_ts_usable("253402300799.999", now, &ms));
  assert_true(ms == 42);
  assert_true(markread_ts_usable("1700000120.999", now, &ms));
  assert_true(ms == INT64_C(1700000120999));
  assert_true(markread_ts_usable("9.000", now, &ms));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(no_timestamp_is_get),
    cmocka_unit_test(timestamp_is_set),
    cmocka_unit_test(wildcard_and_other_are_invalid),
    cmocka_unit_test(unknown_timestamp),
    cmocka_unit_test(fail_context),
    cmocka_unit_test(a_timestamp_is_a_number),
    cmocka_unit_test(other_forms_are_no_timestamp),
    cmocka_unit_test(a_marker_is_not_far_past_the_clock),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
