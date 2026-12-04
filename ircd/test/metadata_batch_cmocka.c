/* cmocka suite for the pure metadata-batch decisions: line classification,
 * bytes a line adds and the capability's value (include/metadata_batch.h).
 * What a batch costs is the client-batch meter's (batch_meter_cmocka.c;
 * the metadata batch's admission and charges: md_batch_fail_cmocka.c). */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "../../include/metadata_batch.h"

/* parv[0] is the sender prefix, as m_metadata() receives it.  @a self:
 * parv[1] names the client itself; @a kind: the kind the batch's first
 * member fixed (MD_BL_INVALID: the line is the first). */
#define CLASSIFY(arr, self, kind) \
  md_batch_classify((int)(sizeof(arr) / sizeof((arr)[0])), (arr), (self), (kind), 0)
#define CLASSIFY_SUBS(arr, self, kind) \
  md_batch_classify((int)(sizeof(arr) / sizeof((arr)[0])), (arr), (self), (kind), 1)
/* The line is the batch's first member. */
#define FIRST MD_BL_INVALID

static void test_classify_subs_only_refuses_set(void **state)
{
  char set[] = "SET", sub[] = "SUB", unsub[] = "UNSUB";
  char *pset[] = {"x", "*", set, "k", "v"};
  char *psub[] = {"x", "*", sub, "k"};
  char *punsub[] = {"x", "*", unsub, "k"};
  (void)state;
  assert_int_equal(MD_BL_INVALID, CLASSIFY_SUBS(pset, 1, FIRST));
  assert_int_equal(MD_BL_INVALID, CLASSIFY_SUBS(pset, 1, MD_BL_SUB));
  assert_int_equal(MD_BL_SUB, CLASSIFY_SUBS(psub, 1, FIRST));
  assert_int_equal(MD_BL_UNSUB, CLASSIFY_SUBS(punsub, 1, MD_BL_SUB));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY_SUBS(psub, 0, FIRST));
  assert_int_equal(MD_BL_SET, CLASSIFY(pset, 1, FIRST));
}

static void test_cap_value_token(void **state)
{
  char buf[128], small[16];
  size_t n;
  (void)state;
  n = md_batch_cap_value(buf, sizeof(buf), 100, 32768, 1);
  assert_string_equal(buf, "max-lines=100,max-bytes=32768,before-connect");
  assert_int_equal((int)strlen(buf), (int)n);
  n = md_batch_cap_value(buf, sizeof(buf), 100, 32768, 0);
  assert_string_equal(buf, "max-lines=100,max-bytes=32768");
  assert_int_equal((int)strlen(buf), (int)n);
  md_batch_cap_value(buf, sizeof(buf), -1, -5, 1);
  assert_string_equal(buf, "max-lines=0,max-bytes=0,before-connect");
  memset(small, 'Z', sizeof(small));
  md_batch_cap_value(small, 8, 100, 32768, 1);
  assert_int_equal(7, (int)strlen(small));
  assert_int_equal('Z', small[8]);
}

static void test_classify_set_own(void **state)
{
  char *parv[] = {"x", "*", "SET", "k", ":v"};
  (void)state;
  assert_int_equal(MD_BL_SET, CLASSIFY(parv, 1, FIRST));
  assert_int_equal(MD_BL_SET, CLASSIFY(parv, 1, MD_BL_SET));
}

/* A SET naming anything but the client itself -- a channel, another
 * client -- is the wrong target, whatever the batch's kind. */
static void test_classify_set_other_target(void **state)
{
  char *parv[] = {"x", "#d", "SET", "k", "v"};
  (void)state;
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 0, FIRST));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 0, MD_BL_SET));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 0, MD_BL_SUB));
}

static void test_classify_sub_unsub_self(void **state)
{
  char *sub[] = {"x", "*", "SUB", "a", "b"};
  char *unsub[] = {"x", "*", "UNSUB", "a", "b"};
  (void)state;
  assert_int_equal(MD_BL_SUB, CLASSIFY(sub, 1, FIRST));
  assert_int_equal(MD_BL_UNSUB, CLASSIFY(unsub, 1, FIRST));
}

static void test_classify_sub_own_nick(void **state)
{
  char *parv[] = {"x", "nick", "SUB", "a"};
  (void)state;
  assert_int_equal(MD_BL_SUB, CLASSIFY(parv, 1, FIRST));
}

static void test_classify_sub_other_target(void **state)
{
  char *parv[] = {"x", "other", "SUB", "a"};
  (void)state;
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 0, FIRST));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(parv, 0, MD_BL_SUB));
}

/* The batch's first member fixes its kind: SET, or subscriptions (SUB and
 * UNSUB are one kind).  A member of the other kind is MD_BL_OTHER_KIND
 * (the batch fails at it); one of the same kind is what it is. */
static void test_classify_kind_fixed_by_first_member(void **state)
{
  char *set[] = {"x", "*", "SET", "k", "v"};
  char *sub[] = {"x", "*", "SUB", "k"};
  char *unsub[] = {"x", "*", "UNSUB", "k"};
  char *clear[] = {"x", "*", "CLEAR"};
  char *other_sub[] = {"x", "other", "SUB", "k"};
  (void)state;

  /* a batch of SETs */
  assert_int_equal(MD_BL_SET, CLASSIFY(set, 1, MD_BL_SET));
  assert_int_equal(MD_BL_OTHER_KIND, CLASSIFY(sub, 1, MD_BL_SET));
  assert_int_equal(MD_BL_OTHER_KIND, CLASSIFY(unsub, 1, MD_BL_SET));
  /* a batch of subscriptions, fixed by a SUB or by an UNSUB */
  assert_int_equal(MD_BL_SUB, CLASSIFY(sub, 1, MD_BL_SUB));
  assert_int_equal(MD_BL_UNSUB, CLASSIFY(unsub, 1, MD_BL_SUB));
  assert_int_equal(MD_BL_SUB, CLASSIFY(sub, 1, MD_BL_UNSUB));
  assert_int_equal(MD_BL_UNSUB, CLASSIFY(unsub, 1, MD_BL_UNSUB));
  assert_int_equal(MD_BL_OTHER_KIND, CLASSIFY(set, 1, MD_BL_SUB));
  assert_int_equal(MD_BL_OTHER_KIND, CLASSIFY(set, 1, MD_BL_UNSUB));
  /* what is no member of either kind stays MD_BL_INVALID; the wrong
   * target is told before the kind */
  assert_int_equal(MD_BL_INVALID, CLASSIFY(clear, 1, MD_BL_SET));
  assert_int_equal(MD_BL_INVALID, CLASSIFY(clear, 1, MD_BL_SUB));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY(other_sub, 0, MD_BL_SET));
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
    assert_int_equal(MD_BL_INVALID, CLASSIFY(parv, 1, FIRST));
  }
  assert_int_equal(MD_BL_INVALID, CLASSIFY(missing, 1, FIRST));
  assert_int_equal(MD_BL_SET, CLASSIFY(lower, 1, FIRST));
}

static void test_line_bytes(void **state)
{
  char *parv[] = {"x", "*", "SET", "seance/theme", "dark"};
  (void)state;
  assert_int_equal(5, (int)(sizeof(parv) / sizeof(parv[0])));
  assert_int_equal(32, (int)md_batch_line_bytes(5, parv));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_classify_set_own),
    cmocka_unit_test(test_classify_set_other_target),
    cmocka_unit_test(test_classify_subs_only_refuses_set),
    cmocka_unit_test(test_cap_value_token),
    cmocka_unit_test(test_classify_sub_unsub_self),
    cmocka_unit_test(test_classify_sub_own_nick),
    cmocka_unit_test(test_classify_kind_fixed_by_first_member),
    cmocka_unit_test(test_classify_sub_other_target),
    cmocka_unit_test(test_classify_other_subcommands),
    cmocka_unit_test(test_line_bytes),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
