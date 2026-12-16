/* webpush_list_cmocka.c - CMocka tests for the WEBPUSH LIST / UNREGISTER
 * <id> helpers (webpush_list.c).  The module needs libcrypto only: no
 * ircd deps, no stubs.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>

#include "../../include/webpush_list.h"

static void test_sub_id(void **state)
{
  char id[WEBPUSH_SUB_ID_LEN + 1];
  (void)state;

  /* The first 8 bytes of SHA-256, in lowercase hex: the store's key
   * suffix.  sha256("") = e3b0c44298fc1c14...; sha256("abc") =
   * ba7816bf8f01cfea... (FIPS 180-2 test vectors). */
  assert_int_equal(webpush_sub_id("", id), 0);
  assert_string_equal(id, "e3b0c44298fc1c14");
  assert_int_equal(webpush_sub_id("abc", id), 0);
  assert_string_equal(id, "ba7816bf8f01cfea");

  /* Stable, and different endpoints get different ids. */
  {
    char a[WEBPUSH_SUB_ID_LEN + 1], b[WEBPUSH_SUB_ID_LEN + 1];
    assert_int_equal(webpush_sub_id("https://fcm.googleapis.com/fcm/send/x", a), 0);
    assert_int_equal(webpush_sub_id("https://fcm.googleapis.com/fcm/send/x", b), 0);
    assert_string_equal(a, b);
    assert_int_equal(webpush_sub_id("https://fcm.googleapis.com/fcm/send/y", b), 0);
    assert_string_not_equal(a, b);
    assert_true(webpush_sub_id_syntax(a));
  }

  assert_int_equal(webpush_sub_id(NULL, id), -1);
  assert_string_equal(id, "");
  assert_int_equal(webpush_sub_id("x", NULL), -1);
}

static void test_sub_id_syntax(void **state)
{
  (void)state;
  assert_true(webpush_sub_id_syntax("e3b0c44298fc1c14"));
  assert_true(webpush_sub_id_syntax("E3B0C44298FC1C14"));
  assert_false(webpush_sub_id_syntax("e3b0c44298fc1c1"));    /* 15 */
  assert_false(webpush_sub_id_syntax("e3b0c44298fc1c145"));  /* 17 */
  assert_false(webpush_sub_id_syntax("e3b0c44298fc1c1g"));
  assert_false(webpush_sub_id_syntax("*"));
  assert_false(webpush_sub_id_syntax(""));
  assert_false(webpush_sub_id_syntax(NULL));
  /* An endpoint is never mistaken for an id. */
  assert_false(webpush_sub_id_syntax("https://web.push.apple.com/abc"));
}

static void test_record_field_ok(void **state)
{
  (void)state;
  assert_true(webpush_record_field_ok("BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM"));
  assert_true(webpush_record_field_ok("https://fcm.googleapis.com/fcm/send/x"));
  /* The separator would shift the fields after it: auth=Y|<armed>. */
  assert_false(webpush_record_field_ok("Y|9999999999"));
  assert_false(webpush_record_field_ok("|"));
  assert_false(webpush_record_field_ok(""));
  assert_false(webpush_record_field_ok(NULL));
  /* Each field is also one parameter of the WP R line the peers get: a
   * space would make two of it ("auth=B 1" put 1 where the arming time
   * is read), a leading ':' would take the rest of the line with it. */
  assert_false(webpush_record_field_ok("B 1"));
  assert_false(webpush_record_field_ok("A\tB"));
  assert_false(webpush_record_field_ok("A\rB"));
  assert_false(webpush_record_field_ok("A\001B"));
  assert_false(webpush_record_field_ok(" A"));
  assert_false(webpush_record_field_ok(":A"));
  assert_true(webpush_record_field_ok("A:B"));
}

static void test_record_endpoint(void **state)
{
  char out[64];
  (void)state;

  assert_int_equal(webpush_record_endpoint("https://e/1|p|a|123|k", out, sizeof(out)), 0);
  assert_string_equal(out, "https://e/1");
  /* Old three-field records too. */
  assert_int_equal(webpush_record_endpoint("https://e/2|p|a", out, sizeof(out)), 0);
  assert_string_equal(out, "https://e/2");
  /* A record with no '|' is all endpoint. */
  assert_int_equal(webpush_record_endpoint("https://e/3", out, sizeof(out)), 0);
  assert_string_equal(out, "https://e/3");

  assert_int_equal(webpush_record_endpoint("|p|a", out, sizeof(out)), -1);
  assert_string_equal(out, "");
  assert_int_equal(webpush_record_endpoint(NULL, out, sizeof(out)), -1);
  /* Does not fit: refused, never cut. */
  assert_int_equal(webpush_record_endpoint("https://e/1|p", out, 11), -1);
  assert_string_equal(out, "");
  assert_int_equal(webpush_record_endpoint("https://e/1|p", out, 12), 0);
  assert_string_equal(out, "https://e/1");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_sub_id),
    cmocka_unit_test(test_sub_id_syntax),
    cmocka_unit_test(test_record_field_ok),
    cmocka_unit_test(test_record_endpoint),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
