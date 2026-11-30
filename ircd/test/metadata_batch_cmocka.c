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
  md_batch_classify((int)(sizeof(arr) / sizeof((arr)[0])), (arr), (self), (same), 0)
#define CLASSIFY_SUBS(arr, self, same) \
  md_batch_classify((int)(sizeof(arr) / sizeof((arr)[0])), (arr), (self), (same), 1)

static void test_classify_subs_only_refuses_set(void **state)
{
  char set[] = "SET", sub[] = "SUB", unsub[] = "UNSUB";
  char *pset[] = {"x", "*", set, "k", "v"};
  char *psub[] = {"x", "*", sub, "k"};
  char *punsub[] = {"x", "*", unsub, "k"};
  (void)state;
  assert_int_equal(MD_BL_INVALID, CLASSIFY_SUBS(pset, 1, 1));
  assert_int_equal(MD_BL_SUB, CLASSIFY_SUBS(psub, 1, 1));
  assert_int_equal(MD_BL_UNSUB, CLASSIFY_SUBS(punsub, 1, 1));
  assert_int_equal(MD_BL_BAD_TARGET, CLASSIFY_SUBS(psub, 1, 0));
  assert_int_equal(MD_BL_SET, CLASSIFY(pset, 1, 1));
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

/* The window of a failed batch: up to max-lines more lines and max-bytes
 * more counted bytes after the failure are taken free; what the batch
 * held is not part of the bound. */
static void test_fail_window_lines(void **state)
{
  struct MdFailWindow w;
  int i;

  (void)state;
  md_fail_window_open(&w, 1000, 3, 1000, 900);   /* held 900: not in the bound */
  assert_int_equal(w.open, 1);
  for (i = 0; i < 2; i++)
    assert_int_equal(1, md_fail_window_take(&w, 10));
  assert_int_equal(w.lines, 2);                   /* just under */
  assert_int_equal(1, md_fail_window_take(&w, 10));
  assert_int_equal(w.lines, 3);                   /* at the limit: still free */
  assert_int_equal((int)w.bytes, 30);
  assert_int_equal(0, md_fail_window_take(&w, 10));   /* just over: charged */
  assert_int_equal(w.open, 0);                    /* closed for good */
  assert_int_equal(w.lines, 3);                   /* the charged line is not counted */
  assert_int_equal(0, md_fail_window_take(&w, 1));
  assert_int_equal(0, md_fail_window_end(&w));    /* its BATCH - too */
}

static void test_fail_window_bytes(void **state)
{
  struct MdFailWindow w;

  (void)state;
  md_fail_window_open(&w, 1000, 100, 100, 0);
  assert_int_equal(1, md_fail_window_take(&w, 60));
  assert_int_equal(1, md_fail_window_take(&w, 39));   /* 99: just under */
  assert_int_equal(1, md_fail_window_take(&w, 1));    /* 100: at the limit */
  assert_int_equal((int)w.bytes, 100);
  assert_int_equal(0, md_fail_window_take(&w, 1));    /* 101: over */
  assert_int_equal(w.open, 0);
  assert_int_equal(0, md_fail_window_take(&w, 0));    /* closed: even an empty one */

  /* a large line past the bytes closes it; a small one after is charged too */
  md_fail_window_open(&w, 1000, 100, 100, 0);
  assert_int_equal(0, md_fail_window_take(&w, 101));
  assert_int_equal(0, md_fail_window_take(&w, 10));
  assert_int_equal((int)w.bytes, 0);

  /* limits of 0, or a negative byte limit: nothing is free */
  md_fail_window_open(&w, 1000, 0, 100, 0);
  assert_int_equal(0, md_fail_window_take(&w, 10));
  md_fail_window_open(&w, 1000, 10, -1, 0);
  assert_int_equal(0, md_fail_window_take(&w, 0));
}

/* The failed batch's BATCH -: free once, while open, and it closes the
 * window; a reopened window starts its own count. */
static void test_fail_window_end(void **state)
{
  struct MdFailWindow w;

  (void)state;
  memset(&w, 0, sizeof(w));
  assert_int_equal(0, md_fail_window_end(&w));    /* never opened */
  assert_int_equal(0, md_fail_window_take(&w, 10));
  md_fail_window_open(&w, 1000, 2, 100, 0);
  assert_int_equal(1, md_fail_window_take(&w, 10));
  assert_int_equal(1, md_fail_window_end(&w));
  assert_int_equal(w.open, 0);
  assert_int_equal(0, md_fail_window_end(&w));    /* a second one: charged */
  assert_int_equal(0, md_fail_window_take(&w, 10));   /* a line after it: charged */
  md_fail_window_open(&w, 2000, 2, 100, 0);       /* the next failure: its own count */
  assert_int_equal(w.lines, 0);
  assert_int_equal((int)w.bytes, 0);
  assert_int_equal(1, md_fail_window_take(&w, 10));
  assert_int_equal(1, md_fail_window_take(&w, 10));
  assert_int_equal(0, md_fail_window_take(&w, 10));
}

/* The failure price: the later of the cooldown end and the failure time
 * + batch_cooldown_seconds(held + taken, discount). */
static void test_fail_cooldown(void **state)
{
  struct MdFailWindow w;

  (void)state;
  /* a refused opening with nothing behind it: (2 + 0) * 10 / 100 = 0 */
  md_fail_window_open(&w, 1000, 100, 32768, 0);
  assert_int_equal(0, (int)md_fail_cooldown_until(&w, 0, 10));
  assert_int_equal(1004, (int)md_fail_cooldown_until(&w, 1004, 10));
  /* a full batch behind it: (2 + 256) * 10 / 100 = 25 s from the failure */
  w.bytes = 32768;
  assert_int_equal(1025, (int)md_fail_cooldown_until(&w, 0, 10));
  assert_int_equal(1025, (int)md_fail_cooldown_until(&w, 1003, 10));   /* later than what was left */
  assert_int_equal(1100, (int)md_fail_cooldown_until(&w, 1100, 10));   /* never backwards */
  /* held + taken: a batch that failed holding 1024 bytes, nothing after: (2 + 8) * 10 / 100 = 1 */
  md_fail_window_open(&w, 1000, 100, 32768, 1024);
  assert_int_equal(1001, (int)md_fail_cooldown_until(&w, 0, 10));
  assert_int_equal(1, md_fail_window_take(&w, 1024));     /* 2048 in all: (2 + 16) * 10 / 100 = 1 */
  assert_int_equal(1001, (int)md_fail_cooldown_until(&w, 0, 10));
  assert_int_equal(1, md_fail_window_take(&w, 1280));     /* 3328: (2 + 26) * 10 / 100 = 2 */
  assert_int_equal(1002, (int)md_fail_cooldown_until(&w, 0, 10));
  /* at 100 and at 50 */
  assert_int_equal(1028, (int)md_fail_cooldown_until(&w, 0, 100));
  assert_int_equal(1014, (int)md_fail_cooldown_until(&w, 0, 50));
  /* discount 0: no cooldown from failures; clamped above 100 */
  assert_int_equal(0, (int)md_fail_cooldown_until(&w, 0, 0));
  assert_int_equal(999, (int)md_fail_cooldown_until(&w, 999, 0));
  assert_int_equal(0, (int)md_fail_cooldown_until(&w, 0, -5));
  assert_int_equal(1028, (int)md_fail_cooldown_until(&w, 0, 1000));
  /* the price is read from the failure time, not from now: a closed
   * window still prices what it took */
  w.open = 0;
  assert_int_equal(1002, (int)md_fail_cooldown_until(&w, 0, 10));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_fail_window_lines),
    cmocka_unit_test(test_fail_window_bytes),
    cmocka_unit_test(test_fail_window_end),
    cmocka_unit_test(test_fail_cooldown),
    cmocka_unit_test(test_classify_set_own),
    cmocka_unit_test(test_classify_set_channel),
    cmocka_unit_test(test_classify_set_other_target),
    cmocka_unit_test(test_classify_subs_only_refuses_set),
    cmocka_unit_test(test_cap_value_token),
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
