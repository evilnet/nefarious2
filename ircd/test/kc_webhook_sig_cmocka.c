/* cmocka suite for the webhook signature check and the replay ring
 * (include/kc/kc_webhook_sig.h).  The vector is shared with the SPI's
 * WebhookSignatureTest, so both sides agree on the bytes that are signed. */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdio.h>
#include <cmocka.h>

#include "../../include/kc/kc_webhook_sig.h"

#define SECRET "x3-webhook-secret"
#define T      1790200000LL
#define BODY   "{\"id\":\"e1\",\"resourceType\":\"USER\",\"operationType\":\"DELETE\"," \
               "\"resourcePath\":\"users/0b4a2f0e-1d4c-4c4a-9a1e-000000000001\",\"realmName\":\"testnet\"}"
#define GOOD   "t=1790200000,v1=b8eb25dedf41b9e88b658f97537f5ec2cce9dcbd7c1915edbaf01e1b5e15e4f6"
#define OTHER  "t=1790200000,v1=c527185925ca061a29c6a9fa7c2a8488537f282486af4ccb550cca49a8dacf95"

static void test_good_signature_within_window(void **s)
{
  long long t = 0;
  (void)s;
  assert_int_equal(kc_webhook_sig_verify(SECRET, GOOD, BODY, strlen(BODY), T + 10, 300, &t), KC_SIG_OK);
  assert_true(t == T);
  assert_int_equal(kc_webhook_sig_verify(SECRET, GOOD, BODY, strlen(BODY), T - 299, 300, NULL), KC_SIG_OK);
}

static void test_stale_timestamp_is_refused(void **s)
{
  (void)s;   /* Review focus 1 */
  assert_int_equal(kc_webhook_sig_verify(SECRET, GOOD, BODY, strlen(BODY), T + 301, 300, NULL), KC_SIG_STALE);
  assert_int_equal(kc_webhook_sig_verify(SECRET, GOOD, BODY, strlen(BODY), T - 301, 300, NULL), KC_SIG_STALE);
}

static void test_wrong_secret_body_or_shape(void **s)
{
  (void)s;
  assert_int_equal(kc_webhook_sig_verify("another", GOOD, BODY, strlen(BODY), T, 300, NULL), KC_SIG_MISMATCH);
  assert_int_equal(kc_webhook_sig_verify(SECRET, OTHER, BODY, strlen(BODY), T, 300, NULL), KC_SIG_MISMATCH);
  assert_int_equal(kc_webhook_sig_verify(SECRET, GOOD, BODY "x", strlen(BODY) + 1, T, 300, NULL), KC_SIG_MISMATCH);
  assert_int_equal(kc_webhook_sig_verify(SECRET, NULL, BODY, strlen(BODY), T, 300, NULL), KC_SIG_MISSING);
  assert_int_equal(kc_webhook_sig_verify(SECRET, "", BODY, strlen(BODY), T, 300, NULL), KC_SIG_MISSING);
  assert_int_equal(kc_webhook_sig_verify(SECRET, "v1=b8eb", BODY, strlen(BODY), T, 300, NULL), KC_SIG_MALFORMED);
  assert_int_equal(kc_webhook_sig_verify(SECRET, "t=1790200000,v1=zz", BODY, strlen(BODY), T, 300, NULL), KC_SIG_MALFORMED);
  assert_int_equal(kc_webhook_sig_verify(SECRET, "t=abc,v1=b8eb25dedf41b9e88b658f97537f5ec2cce9dcbd7c1915edbaf01e1b5e15e4f6", BODY, strlen(BODY), T, 300, NULL), KC_SIG_MALFORMED);
  assert_string_equal(kc_sig_result_name(KC_SIG_STALE), "stale");
}

#define W 300   /* the signature window */

/* Review focus 2, refined by the user's decision of 2026-09-24: a copy of an
 * accepted event signed no later than the last accepted copy is a replay; a
 * copy the SPI signed again later (its retry after a lost answer) is a
 * duplicate, answered 200 and never acted on twice. */
static void test_replay_is_refused(void **s)
{
  struct kc_replay_ring r;
  (void)s;
  kc_replay_ring_init(&r);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T + 1, W), KC_RING_REPLAY);   /* the same signed request again */
  assert_int_equal(kc_replay_ring_check(&r, "e2", T + 5, T + 5, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, NULL, T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, "", T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_count(&r), 2);
  kc_replay_ring_clear(&r);
}

/* #300: the ring held 256 ids, so 256 newer events pushed out an id whose
 * signature was still fresh, and its copy was accepted again.  Every id
 * accepted within the window is remembered, however many there are. */
static void test_ids_are_not_pushed_out_by_newer_ones(void **s)
{
  struct kc_replay_ring r;
  char id[40];
  int i;
  (void)s;
  kc_replay_ring_init(&r);
  for (i = 0; i < 300; i++) {
    snprintf(id, sizeof(id), "x%d", i);
    assert_int_equal(kc_replay_ring_check(&r, id, T, T, W), KC_RING_NEW);
  }
  for (i = 0; i < 300; i++) {
    snprintf(id, sizeof(id), "x%d", i);
    assert_int_equal(kc_replay_ring_check(&r, id, T, T + W, W), KC_RING_REPLAY);
  }
  kc_replay_ring_clear(&r);
}

/* An id goes once no copy can pass the signature check, plus a second window
 * for the sender's late retries; not before. */
static void test_ids_expire_by_age(void **s)
{
  struct kc_replay_ring r;
  (void)s;
  kc_replay_ring_init(&r);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T + 2 * W, W), KC_RING_REPLAY);
  assert_int_equal(kc_replay_ring_check(&r, "e2", T + 2 * W + 1, T + 2 * W + 1, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_count(&r), 1);                  /* e1 swept */
  assert_int_equal(kc_replay_ring_check(&r, "e1", T + 2 * W + 1, T + 2 * W + 1, W), KC_RING_NEW);
  /* With no window nothing expires. */
  kc_replay_ring_clear(&r);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T, 0), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T + 100000, 0), KC_RING_REPLAY);
  kc_replay_ring_clear(&r);
}

/* Past KC_REPLAY_MAX live ids a new one is refused, never an old one
 * forgotten early; once they expire there is room again. */
static void test_a_full_ring_refuses_new_ids(void **s)
{
  struct kc_replay_ring r;
  char id[40];
  int i;
  (void)s;
  kc_replay_ring_init(&r);
  for (i = 0; i < KC_REPLAY_MAX; i++) {
    snprintf(id, sizeof(id), "x%d", i);
    assert_int_equal(kc_replay_ring_check(&r, id, T, T, W), KC_RING_NEW);
  }
  assert_int_equal(kc_replay_ring_check(&r, "late", T, T, W), KC_RING_FULL);
  assert_int_equal(kc_replay_ring_check(&r, "x0", T, T, W), KC_RING_REPLAY);
  assert_int_equal(kc_replay_ring_check(&r, "late", T + 2 * W + 1, T + 2 * W + 1, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_count(&r), 1);
  kc_replay_ring_clear(&r);
}

/* Ids are kept whole: two that share their first 39 bytes are two events. */
static void test_long_ids_are_kept_whole(void **s)
{
  struct kc_replay_ring r;
  const char *a = "0123456789012345678901234567890123456789-a";
  const char *b = "0123456789012345678901234567890123456789-b";
  (void)s;
  kc_replay_ring_init(&r);
  assert_int_equal(kc_replay_ring_check(&r, a, T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, b, T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, a, T, T, W), KC_RING_REPLAY);
  kc_replay_ring_clear(&r);
}

static void test_retry_with_a_newer_signature_is_a_duplicate(void **s)
{
  struct kc_replay_ring r;
  (void)s;
  kc_replay_ring_init(&r);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T + 2, T + 2, W), KC_RING_DUPLICATE);     /* the SPI signed it again: its retry */
  assert_int_equal(kc_replay_ring_check(&r, "e1", T + 2, T + 3, W), KC_RING_REPLAY);        /* a copy of that retry */
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T + 3, W), KC_RING_REPLAY);            /* a copy of the original: older than the newest */
  assert_int_equal(kc_replay_ring_check(&r, "e1", T + 400, T + 400, W), KC_RING_DUPLICATE); /* a late retry is still the sender's own */
  kc_replay_ring_clear(&r);
}

/* An event the ircd could not queue (503) was not accepted: forgotten, so the
 * SPI's retry is new, not a duplicate that would be dropped. */
static void test_forget_makes_the_retry_new(void **s)
{
  struct kc_replay_ring r;
  (void)s;
  kc_replay_ring_init(&r);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T, T, W), KC_RING_NEW);
  kc_replay_ring_forget(&r, "e1");
  assert_int_equal(kc_replay_ring_count(&r), 0);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T + 2, T + 2, W), KC_RING_NEW);
  assert_int_equal(kc_replay_ring_check(&r, "e1", T + 2, T + 2, W), KC_RING_REPLAY);
  kc_replay_ring_clear(&r);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_good_signature_within_window),
    cmocka_unit_test(test_stale_timestamp_is_refused),
    cmocka_unit_test(test_wrong_secret_body_or_shape),
    cmocka_unit_test(test_replay_is_refused),
    cmocka_unit_test(test_ids_are_not_pushed_out_by_newer_ones),
    cmocka_unit_test(test_ids_expire_by_age),
    cmocka_unit_test(test_a_full_ring_refuses_new_ids),
    cmocka_unit_test(test_long_ids_are_kept_whole),
    cmocka_unit_test(test_retry_with_a_newer_signature_is_a_duplicate),
    cmocka_unit_test(test_forget_makes_the_retry_new),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
