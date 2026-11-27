/* cmocka suite for the pure metadata-batch decisions: line classification,
 * bytes a line adds, and the cooldown after a batch
 * (include/metadata_batch.h). */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "../../include/metadata_batch.h"

/* parv[0] is the sender prefix, as m_metadata() receives it. */
#define CLASSIFY(arr, self, same) \
  md_batch_classify((int)(sizeof(arr) / sizeof((arr)[0])), (arr), (self), (same))

static void test_classify_set_own(void **state)
{
  char *parv[] = {"x", "*", "SET", "k", ":v"};
  (void)state;
  assert_int_equal(MD_BL_SET, CLASSIFY(parv, 1, 1));
}

static void test_classify_set_channel(void **state)
{
  char *parv[] = {"x", "#c", "SET", "k", "v"};
  (void)state;
  assert_int_equal(MD_BL_SET, CLASSIFY(parv, 0, 1));
}

static void test_classify_set_other_target(void **state)
{
  char *parv[] = {"x", "#d", "SET", "k", "v"};
  (void)state;
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 0, 0));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 1, 0));
}

static void test_classify_sub_unsub_self(void **state)
{
  char *sub[] = {"x", "*", "SUB", "a", "b"};
  char *unsub[] = {"x", "*", "UNSUB", "a", "b"};
  (void)state;
  assert_int_equal(MD_BL_SUB, CLASSIFY(sub, 1, 1));
  assert_int_equal(MD_BL_UNSUB, CLASSIFY(unsub, 1, 1));
}

static void test_classify_sub_own_nick(void **state)
{
  char *parv[] = {"x", "nick", "SUB", "a"};
  (void)state;
  assert_int_equal(MD_BL_SUB, CLASSIFY(parv, 1, 1));
}

static void test_classify_sub_in_channel_batch(void **state)
{
  char *sub[] = {"x", "#c", "SUB", "a"};
  char *unsub[] = {"x", "#c", "UNSUB", "a"};
  (void)state;
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(sub, 0, 1));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(unsub, 0, 1));
}

static void test_classify_sub_other_target(void **state)
{
  char *parv[] = {"x", "other", "SUB", "a"};
  (void)state;
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 1, 0));
}

static void test_classify_other_subcommands(void **state)
{
  static const char *const cmds[] = {"GET", "LIST", "CLEAR", "SUBS", "SYNC"};
  char *lower[] = {"x", "*", "set", "k", "v"};
  char *missing[] = {"x", "*"};
  size_t i;
  (void)state;

  for (i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
    char *parv[] = {"x", "*", (char *)cmds[i], "k"};
    assert_int_equal(MD_BL_INVALID, CLASSIFY(parv, 1, 1));
  }
  assert_int_equal(MD_BL_INVALID, CLASSIFY(missing, 1, 1));
  assert_int_equal(MD_BL_SET, CLASSIFY(lower, 1, 1));
}

static void test_line_bytes(void **state)
{
  char *parv[] = {"x", "*", "SET", "seance/theme", "dark"};
  (void)state;
  assert_int_equal(5, (int)(sizeof(parv) / sizeof(parv[0])));
  assert_int_equal(32, (int)md_batch_line_bytes(5, parv));
}

static void test_cooldown(void **state)
{
  (void)state;
  /* priced as multiline's: (2 + bytes / 128) * discount / 100 */
  assert_int_equal(1, md_batch_cooldown(0, 50));
  assert_int_equal(5, md_batch_cooldown(1024, 50));
  assert_int_equal(40, md_batch_cooldown(10000, 50));
  assert_int_equal(118, md_batch_cooldown(30000, 50));
  assert_int_equal(129, md_batch_cooldown(32768, 50));
  assert_int_equal(258, md_batch_cooldown(32768, 100));
  assert_int_equal(2, md_batch_cooldown(0, 100));
  assert_int_equal(0, md_batch_cooldown(32768, 0));
  assert_int_equal(0, md_batch_cooldown(0, 49));  /* 2 * 49 / 100 */
  assert_int_equal(1, md_batch_cooldown(0, 50));
  assert_int_equal(65, md_batch_cooldown(16384, 50)); /* 130 * 50 / 100 */
  assert_int_equal(258, md_batch_cooldown(32768, 1000)); /* clamped to 100 */
  assert_int_equal(0, md_batch_cooldown(32768, -5));     /* clamped to 0 */
  assert_int_equal(2, MD_BATCH_FLAT_CHARGE);
  assert_int_equal(MULTILINE_COOLDOWN_BASE, MD_BATCH_FLAT_CHARGE);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_classify_set_own),
    cmocka_unit_test(test_classify_set_channel),
    cmocka_unit_test(test_classify_set_other_target),
    cmocka_unit_test(test_classify_sub_unsub_self),
    cmocka_unit_test(test_classify_sub_own_nick),
    cmocka_unit_test(test_classify_sub_in_channel_batch),
    cmocka_unit_test(test_classify_sub_other_target),
    cmocka_unit_test(test_classify_other_subcommands),
    cmocka_unit_test(test_line_bytes),
    cmocka_unit_test(test_cooldown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
