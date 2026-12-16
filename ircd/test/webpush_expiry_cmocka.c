/* webpush_expiry_cmocka.c - CMocka tests for the stale-subscription
 * decision helpers (webpush_expiry.c).  The module is pure: no ircd deps,
 * no stubs.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "../../include/webpush_expiry.h"

#define T0 1800000000  /* fixed "now" */
#define DAY 86400LL

static void test_armed_at(void **state)
{
  (void)state;

  /* New-format record carries its arming timestamp. */
  assert_int_equal(webpush_armed_at("https://fcm|x|y|" "1800000000"), T0);

  /* Old-format records and malformed fields never sweep (armed = 0). */
  assert_int_equal(webpush_armed_at("https://fcm|x|y"), 0);
  assert_int_equal(webpush_armed_at("https://fcm|x|y|"), 0);
  assert_int_equal(webpush_armed_at("https://fcm|x|y|soon"), 0);
  assert_int_equal(webpush_armed_at("no pipes"), 0);
  assert_int_equal(webpush_armed_at(NULL), 0);

  /* A stray extra field is tolerated; the timestamp still parses. */
  assert_int_equal(webpush_armed_at("a|b|c|123|extra"), 123);

  /* The key ring's record: a VAPID key id (87 base64url chars) follows
   * the timestamp.  The timestamp is its own field, however long the
   * key id is. */
  assert_int_equal(webpush_armed_at("https://fcm|x|y|1800000000|"
      "BMW2Fxg1DbCNKrulAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
      T0);
  /* An empty key id (no key existed at REGISTER) too. */
  assert_int_equal(webpush_armed_at("https://fcm|x|y|1800000000|"), T0);
  /* An empty timestamp field before a key id is still absent. */
  assert_int_equal(webpush_armed_at("https://fcm|x|y||keyid"), 0);

  /* Digits only, the whole field, at most WEBPUSH_ARMED_MAX. */
  assert_int_equal(webpush_armed_at("a|b|c|123abc"), 0);
  assert_int_equal(webpush_armed_at("a|b|c|+123"), 0);
  assert_int_equal(webpush_armed_at("a|b|c| 123"), 0);
  assert_int_equal(webpush_armed_at("a|b|c|253402300799"), 253402300799LL);
  assert_int_equal(webpush_armed_at("a|b|c|253402300800"), 0);
  assert_int_equal(webpush_armed_at("a|b|c|9223372036854775807"), 0);
  assert_int_equal(webpush_armed_at("a|b|c|99999999999999999999"), 0);

  /* A negative timestamp is garbage: treated as absent. */
  assert_int_equal(webpush_armed_at("a|b|c|-5"), 0);
}

static void test_expired(void **state)
{
  (void)state;

  /* Exactly at the window boundary: expired. */
  assert_int_equal(webpush_expired(T0 - 180 * DAY, T0, 180 * DAY), 1);

  /* One second younger: alive. */
  assert_int_equal(webpush_expired(T0 - 180 * DAY + 1, T0, 180 * DAY), 0);

  /* Timestamp-less (old-format) records are never swept. */
  assert_int_equal(webpush_expired(0, T0, 180 * DAY), 0);

  /* The largest arming time and the largest window do not overflow
   * (run under -fsanitize=undefined to see it). */
  assert_int_equal(webpush_expired(253402300799LL, T0, 9223372036854775807LL), 0);
  assert_int_equal(webpush_expired(1, T0, 9223372036854775807LL), 0);
  assert_int_equal(webpush_expired(9223372036854775807LL, T0, 180 * DAY), 0);

  /* max_age <= 0 disables the sweep entirely. */
  assert_int_equal(webpush_expired(1, T0, 0), 0);
  assert_int_equal(webpush_expired(1, T0, -5), 0);
}

static void test_time_parse(void **state)
{
  (void)state;

  assert_int_equal(webpush_time_parse("1800000000"), T0);
  assert_int_equal(webpush_time_parse("253402300799"), 253402300799LL);
  assert_int_equal(webpush_time_parse("253402300800"), 0);
  assert_int_equal(webpush_time_parse("99999999999999999999"), 0);
  assert_int_equal(webpush_time_parse("0"), 0);
  assert_int_equal(webpush_time_parse(""), 0);
  assert_int_equal(webpush_time_parse(NULL), 0);
  assert_int_equal(webpush_time_parse("-5"), 0);
  assert_int_equal(webpush_time_parse("+5"), 0);
  assert_int_equal(webpush_time_parse(" 5"), 0);
  assert_int_equal(webpush_time_parse("5x"), 0);
  assert_int_equal(webpush_time_parse("-"), 0);
}

/* A removal refuses a record armed at or before it, and one that says no
 * arming time; a record armed after it is a later REGISTER. */
static void test_removal_refuses(void **state)
{
  (void)state;

  assert_int_equal(webpush_removal_refuses(T0, T0 - 1), 1);
  assert_int_equal(webpush_removal_refuses(T0, T0), 1);       /* a tie: removed */
  assert_int_equal(webpush_removal_refuses(T0, T0 + 1), 0);
  assert_int_equal(webpush_removal_refuses(T0, 0), 1);        /* no arming time */
  assert_int_equal(webpush_removal_refuses(T0, -1), 1);
  /* No marker refuses nothing. */
  assert_int_equal(webpush_removal_refuses(0, T0), 0);
  assert_int_equal(webpush_removal_refuses(0, 0), 0);
  assert_int_equal(webpush_removal_refuses(-1, 0), 0);
}

/* A removal is never timed before the record it removes; a REGISTER
 * never at or before the removal it follows. */
static void test_removal_and_rearm_times(void **state)
{
  (void)state;

  assert_int_equal(webpush_removal_time(T0, T0 - 100), T0);
  assert_int_equal(webpush_removal_time(T0, 0), T0);           /* none held */
  assert_int_equal(webpush_removal_time(T0, T0 + 30), T0 + 30); /* armed by a fast clock */
  assert_int_equal(webpush_removal_time(T0, T0 + DAY), T0 + DAY);
  assert_int_equal(webpush_removal_time(T0, T0 + DAY + 1), T0); /* garbage, not carried on */
  /* Whatever it removes, the removal refuses that record. */
  assert_int_equal(webpush_removal_refuses(webpush_removal_time(T0, T0 + 30), T0 + 30), 1);

  assert_int_equal(webpush_rearm_time(T0, 0), T0);             /* no marker */
  assert_int_equal(webpush_rearm_time(T0, T0 - 100), T0);
  assert_int_equal(webpush_rearm_time(T0, T0), T0 + 1);        /* the same second */
  assert_int_equal(webpush_rearm_time(T0, T0 + 30), T0 + 31);
  /* Whatever removal it follows, the registration is taken over it. */
  assert_int_equal(webpush_removal_refuses(T0, webpush_rearm_time(T0, T0)), 0);
  assert_int_equal(webpush_removal_refuses(T0 + 30, webpush_rearm_time(T0, T0 + 30)), 0);
}

/* A marker is spent once every record it could refuse is expired here:
 * its own time plus the lifetime; never with no lifetime. */
static void test_removal_spent(void **state)
{
  (void)state;

  assert_int_equal(webpush_removal_spent(T0 - 180 * DAY, T0, 180 * DAY), 1);
  assert_int_equal(webpush_removal_spent(T0 - 180 * DAY + 1, T0, 180 * DAY), 0);
  assert_int_equal(webpush_removal_spent(1, T0, 0), 0);
  assert_int_equal(webpush_removal_spent(1, T0, -5), 0);
  /* The records it refuses (armed at or before it) are expired by then. */
  assert_int_equal(webpush_expired(T0 - 180 * DAY, T0, 180 * DAY), 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_armed_at),
    cmocka_unit_test(test_expired),
    cmocka_unit_test(test_time_parse),
    cmocka_unit_test(test_removal_refuses),
    cmocka_unit_test(test_removal_and_rearm_times),
    cmocka_unit_test(test_removal_spent),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
