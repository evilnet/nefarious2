/* reply_tag_cmocka.c - CMocka tests for reply_tag_add() (reply_tag.c).
 * The module is pure: no ircd deps.
 *
 * Pins the tag region a LIST row goes out with when it carries the
 * channel's avatar (send_reply_tag(), LIST_AVATAR_TAG).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "../../include/reply_tag.h"

#define URL "https://files.example/a.webp"

/* No tags before it: a region of the one tag. */
static void test_alone(void **state)
{
  char out[128];
  (void)state;
  assert_ptr_equal(reply_tag_add(out, sizeof(out), NULL, LIST_AVATAR_TAG, URL), out);
  assert_string_equal(out, "@evilnet.github.io/avatar=" URL " ");
  /* an empty region is none */
  assert_ptr_equal(reply_tag_add(out, sizeof(out), "", LIST_AVATAR_TAG, URL), out);
  assert_string_equal(out, "@evilnet.github.io/avatar=" URL " ");
}

/* After the reply's own tags, which stay as they were. */
static void test_after_reply_tags(void **state)
{
  char out[160];
  (void)state;
  assert_ptr_equal(reply_tag_add(out, sizeof(out),
                                 "@batch=7;time=2026-11-30T10:20:30.123Z ",
                                 LIST_AVATAR_TAG, URL), out);
  assert_string_equal(out, "@batch=7;time=2026-11-30T10:20:30.123Z;"
                           "evilnet.github.io/avatar=" URL " ");
}

/* The value is a user's: escaped, so it can neither end the region nor
 * start another tag or line. */
static void test_value_is_escaped(void **state)
{
  char out[128];
  (void)state;
  assert_non_null(reply_tag_add(out, sizeof(out), NULL, "a", "x;y z\\w\r\n"));
  assert_string_equal(out, "@a=x\\:y\\sz\\\\w\\r\\n ");
}

/* Nothing to add: the caller sends the reply's tags as they were. */
static void test_nothing_to_add(void **state)
{
  char out[128];
  (void)state;
  assert_null(reply_tag_add(out, sizeof(out), NULL, LIST_AVATAR_TAG, NULL));
  assert_null(reply_tag_add(out, sizeof(out), NULL, LIST_AVATAR_TAG, ""));
  assert_null(reply_tag_add(out, sizeof(out), NULL, NULL, URL));
  assert_null(reply_tag_add(out, sizeof(out), NULL, "", URL));
  assert_null(reply_tag_add(out, sizeof(out), NULL, "a=b", URL));
  assert_null(reply_tag_add(out, sizeof(out), NULL, "a b", URL));
  assert_null(reply_tag_add(out, sizeof(out), NULL, "a;b", URL));
  assert_null(reply_tag_add(NULL, 16, NULL, "a", URL));
  assert_null(reply_tag_add(out, 0, NULL, "a", URL));
  /* a region that is not one */
  assert_null(reply_tag_add(out, sizeof(out), "batch=7 ", "a", URL));
  assert_null(reply_tag_add(out, sizeof(out), "@batch=7", "a", URL));
  assert_null(reply_tag_add(out, sizeof(out), "@ ", "a", URL));
}

/* Whole or not at all, to the byte. */
static void test_does_not_fit(void **state)
{
  char out[32];
  (void)state;
  /* "@a=xy " is 6 bytes and its NUL */
  assert_non_null(reply_tag_add(out, 7, NULL, "a", "xy"));
  assert_string_equal(out, "@a=xy ");
  assert_null(reply_tag_add(out, 6, NULL, "a", "xy"));
  assert_string_equal(out, "");
  /* an escaped byte takes two: "@a=\\s " is 6 and its NUL */
  assert_non_null(reply_tag_add(out, 7, NULL, "a", " "));
  assert_string_equal(out, "@a=\\s ");
  assert_null(reply_tag_add(out, 6, NULL, "a", " "));
  /* "@t=1;a=x " is 9 and its NUL */
  assert_non_null(reply_tag_add(out, 10, "@t=1 ", "a", "x"));
  assert_string_equal(out, "@t=1;a=x ");
  assert_null(reply_tag_add(out, 9, "@t=1 ", "a", "x"));
  assert_null(reply_tag_add(out, 5, "@t=1 ", "a", "x"));
  /* the name alone is too long */
  assert_null(reply_tag_add(out, 4, NULL, "abcdef", "x"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_alone),
    cmocka_unit_test(test_after_reply_tags),
    cmocka_unit_test(test_value_is_escaped),
    cmocka_unit_test(test_nothing_to_add),
    cmocka_unit_test(test_does_not_fit),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
