/*
 * webpush_store_cmocka.c - the web push subscription store, on the REAL
 * ../webpush_store.o over the in-memory storage fake (fake_db.o).
 *
 *  - a subscription is filed under its account and the id of its endpoint
 *    (webpush_sub_id(): what WEBPUSH LIST shows), and found, counted,
 *    walked, removed and cleared by them;
 *  - the account is the name as it was given: another spelling of the
 *    same account is another set of subscriptions (the limit WEBPUSH LIST
 *    and UNREGISTER * inherit until these keys are folded);
 *  - an endpoint of 512 bytes is refused, never cut;
 *  - a store error while an account's subscriptions are walked is an
 *    error (-1), never a shorter list, a smaller count or a partial
 *    clear;
 *  - a removal marker is written with the removal, in one write, under
 *    the FOLDED account and the endpoint's id; the newest time is kept;
 *    an account holds a bounded number of them, the oldest going first;
 *    the purge drops those whose time plus the lifetime has passed.
 *
 * webpush_store_init() opens its environment with db_env_open(), which
 * the fake refuses (it has no on-disk env): the link wraps it
 * (-Wl,--wrap=db_env_open) to hand out a fake environment instead.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "fake_db.h"
#include "ircd_features.h"
#include "webpush_list.h"
#include "webpush_store.h"

/* ------------------------------------------------------------------ */
/* The store                                                           */
/* ------------------------------------------------------------------ */

static struct db_env *env;

int __wrap_db_env_open(const char *path, const struct db_env_opts *opts,
                       unsigned int max_cfs, struct db_env **out)
{
  (void)path; (void)opts; (void)max_cfs;
  env = fake_db_new();
  *out = env;
  return env ? DB_OK : DB_ERR_OTHER;
}

void db_cf_close(struct db_env *e, struct db_cf *cf) { (void)e; (void)cf; }
const char *db_strerror(int rc) { (void)rc; return "fake"; }
int feature_bool(enum Feature feat) { (void)feat; return 1; }

static struct db_cf *cf_named(const char *name)
{
  struct db_cf *cf = NULL;

  assert_int_equal(db_cf_open(env, name, NULL, &cf), DB_OK);
  return cf;
}

/** The @a nth (from 0) key of column family @a cfname, copied to @a out;
 * returns its length, or -1 when there are fewer. */
static int key_at(const char *cfname, int nth, char *out, size_t outsz)
{
  struct db_iter *it = db_iter_open(env, cf_named(cfname), NULL);
  int rc, len = -1;

  assert_non_null(it);
  for (rc = db_iter_seek_first(it); rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen;
    const void *k = db_iter_key(it, &klen);

    if (nth-- == 0) {
      assert_true(klen <= outsz);
      memcpy(out, k, klen);
      len = (int)klen;
      break;
    }
  }
  db_iter_close(it);
  return len;
}

static int setup(void **state)
{
  (void)state;
  env = NULL;
  assert_int_equal(webpush_store_init("webpush"), 0);
  assert_non_null(env);
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  fake_db_fail_step_at(0);
  fake_db_fail_get_at(env, 0);
  webpush_store_shutdown();
  fake_db_free(env);
  env = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

#define EP1 "https://push.example/one"
#define EP2 "https://push.example/two"
#define EP3 "https://push.example/three"

static void add(const char *account, const char *endpoint, long long armed)
{
  char stored[1024];

  snprintf(stored, sizeof(stored), "%s|p256|auth|%lld|keyid", endpoint, armed);
  assert_int_equal(webpush_store_add(account, stored), 0);
}

struct seen {
  int n;
  char rows[8][1024];
};

static int seen_cb(const char *stored, void *data)
{
  struct seen *s = data;

  assert_true(s->n < 8);
  snprintf(s->rows[s->n++], sizeof(s->rows[0]), "%s", stored);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** A subscription is found by its account and endpoint, counted and
 * walked; a second REGISTER of the endpoint replaces the record. */
static void a_subscription_is_kept_and_found(void **state)
{
  char out[1024];
  struct seen s = { 0 };
  (void)state;

  add("alice", EP1, 100);
  add("alice", EP2, 200);
  add("bob", EP1, 300);

  assert_int_equal(webpush_store_get("alice", EP1, out, sizeof(out)), 0);
  assert_string_equal(out, EP1 "|p256|auth|100|keyid");
  assert_int_equal(webpush_store_get("alice", EP3, out, sizeof(out)), 1);
  assert_int_equal(webpush_store_count("alice"), 2);
  assert_int_equal(webpush_store_count("bob"), 1);
  assert_int_equal(webpush_store_count("carol"), 0);

  assert_int_equal(webpush_store_foreach("alice", seen_cb, &s), 2);
  assert_int_equal(s.n, 2);

  add("alice", EP1, 150);
  assert_int_equal(webpush_store_count("alice"), 2);
  assert_int_equal(webpush_store_get("alice", EP1, out, sizeof(out)), 0);
  assert_string_equal(out, EP1 "|p256|auth|150|keyid");
}

/** The key is the account as given, a NUL, and the endpoint's id: the id
 * WEBPUSH LIST shows.  Nothing folds the account, so another spelling of
 * it is another set of subscriptions -- which is why a LIST or an
 * UNREGISTER * made under one spelling says nothing of the other's. */
static void the_key_is_the_account_as_given_and_the_id(void **state)
{
  char key[256], id[WEBPUSH_SUB_ID_LEN + 1], out[1024];
  (void)state;

  add("Rubin", EP1, 100);
  assert_int_equal(webpush_sub_id(EP1, id), 0);
  assert_int_equal(key_at("subscriptions", 0, key, sizeof(key)),
                   5 + 1 + WEBPUSH_SUB_ID_LEN);
  assert_memory_equal(key, "Rubin", 6);   /* with its NUL */
  assert_memory_equal(key + 6, id, WEBPUSH_SUB_ID_LEN);

  assert_int_equal(webpush_store_get("rubin", EP1, out, sizeof(out)), 1);
  assert_int_equal(webpush_store_count("rubin"), 0);
  assert_int_equal(webpush_store_clear("rubin"), 0);
  assert_int_equal(webpush_store_count("Rubin"), 1);
}

/** A removal drops that endpoint only; a clear drops that account only,
 * and an account whose name begins with the cleared one's keeps its own. */
static void remove_and_clear_touch_only_their_own(void **state)
{
  (void)state;

  add("al", EP1, 100);
  add("al", EP2, 100);
  add("alice", EP1, 100);

  assert_int_equal(webpush_store_remove("al", EP1), 0);
  assert_int_equal(webpush_store_count("al"), 1);
  assert_int_equal(webpush_store_remove("al", EP3), 0);   /* not held: no error */
  assert_int_equal(webpush_store_count("al"), 1);

  assert_int_equal(webpush_store_clear("al"), 1);
  assert_int_equal(webpush_store_count("al"), 0);
  assert_int_equal(webpush_store_count("alice"), 1);
}

/** An endpoint of 511 bytes is stored; one of 512 is refused whole. */
static void a_512_byte_endpoint_is_refused(void **state)
{
  char endpoint[513], stored[600];
  (void)state;

  memset(endpoint, 'a', sizeof(endpoint));
  memcpy(endpoint, "https://", 8);
  endpoint[511] = '\0';
  snprintf(stored, sizeof(stored), "%s|p|a|1|k", endpoint);
  assert_int_equal(webpush_store_add("alice", stored), 0);

  endpoint[511] = 'a';
  endpoint[512] = '\0';
  snprintf(stored, sizeof(stored), "%s|p|a|1|k", endpoint);
  assert_int_equal(webpush_store_add("alice", stored), -1);
  assert_int_equal(webpush_store_count("alice"), 1);
}

/** A store error in the middle of a walk is reported: the walk does not
 * end as if the account had no more subscriptions. */
static void a_walk_error_is_not_the_end_of_the_list(void **state)
{
  struct seen s = { 0 };
  (void)state;

  add("alice", EP1, 100);
  add("alice", EP2, 100);
  add("alice", EP3, 100);

  fake_db_fail_step_at(2);
  assert_int_equal(webpush_store_foreach("alice", seen_cb, &s), -1);
  fake_db_fail_step_at(2);
  assert_int_equal(webpush_store_count("alice"), -1);

  /* A clear that could not see every row removes none. */
  fake_db_fail_step_at(2);
  assert_int_equal(webpush_store_clear("alice"), -1);
  assert_int_equal(webpush_store_count("alice"), 3);

  /* Nor is an error at the first row an empty account. */
  fake_db_fail_next_seek();
  assert_int_equal(webpush_store_foreach("alice", seen_cb, &s), -1);
  fake_db_fail_next_seek();
  assert_int_equal(webpush_store_count("alice"), -1);
  fake_db_fail_next_seek();
  assert_int_equal(webpush_store_clear("alice"), -1);

  /* The end of the account's rows, and a callback that stops the walk,
   * are not errors. */
  s.n = 0;
  assert_int_equal(webpush_store_foreach("alice", seen_cb, &s), 3);
  assert_int_equal(webpush_store_count("alice"), 3);
  assert_int_equal(webpush_store_clear("alice"), 3);
  assert_int_equal(webpush_store_count("alice"), 0);
}

/** A removal deletes the subscription and writes its marker in one
 * write; when that write fails, neither happened. */
static void a_removal_and_its_marker_are_one_write(void **state)
{
  char out[1024];
  (void)state;

  add("alice", EP1, 100);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 0);

  fake_db_fail_next_commit(env);
  assert_int_equal(webpush_store_unregister("alice", EP1, 500, 30), -1);
  assert_int_equal(webpush_store_get("alice", EP1, out, sizeof(out)), 0);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 0);

  assert_int_equal(webpush_store_unregister("alice", EP1, 500, 30), 0);
  assert_int_equal(webpush_store_get("alice", EP1, out, sizeof(out)), 1);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 500);
  assert_int_equal(webpush_store_removed_at("alice", EP2), 0);
  assert_int_equal(webpush_store_removed_at("bob", EP1), 0);

  /* With no subscription held, the marker alone. */
  assert_int_equal(webpush_store_unregister("alice", EP2, 600, 30), 0);
  assert_int_equal(webpush_store_removed_at("alice", EP2), 600);
  assert_int_equal(webpush_store_removed_count("alice"), 2);

  /* The newest removal time is the one kept. */
  assert_int_equal(webpush_store_unregister("alice", EP1, 400, 30), 0);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 500);
  assert_int_equal(webpush_store_unregister("alice", EP1, 700, 30), 0);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 700);

  assert_int_equal(webpush_store_removed_del("alice", EP1), 0);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 0);
  assert_int_equal(webpush_store_removed_del("alice", EP1), 0);   /* none: no error */
  assert_int_equal(webpush_store_removed_count("alice"), 1);

  /* A marker it cannot read is an error, not "none". */
  fake_db_fail_get_at(env, 1);
  assert_int_equal(webpush_store_removed_at("alice", EP2), -1);
}

/** The marker's key is the account FOLDED by the ircd casemapping, a NUL
 * and the endpoint's id: written under one spelling, found under every
 * other.  (The subscription beside it is still filed as given.) */
static void a_marker_is_keyed_by_the_folded_account(void **state)
{
  char key[256], id[WEBPUSH_SUB_ID_LEN + 1];
  (void)state;

  assert_int_equal(webpush_store_unregister("Rubin[A]", EP1, 500, 30), 0);
  assert_int_equal(webpush_sub_id(EP1, id), 0);
  assert_int_equal(key_at("removed", 0, key, sizeof(key)),
                   8 + 1 + WEBPUSH_SUB_ID_LEN);
  assert_memory_equal(key, "rubin{a}", 9);   /* with its NUL */
  assert_memory_equal(key + 9, id, WEBPUSH_SUB_ID_LEN);

  assert_int_equal(webpush_store_removed_at("rubin{a}", EP1), 500);
  assert_int_equal(webpush_store_removed_at("RUBIN[a]", EP1), 500);
  assert_int_equal(webpush_store_removed_count("RUBIN{A}"), 1);

  /* A second removal under another spelling is the same marker. */
  assert_int_equal(webpush_store_unregister("RUBIN[A]", EP1, 600, 30), 0);
  assert_int_equal(webpush_store_removed_count("rubin{a}"), 1);
  assert_int_equal(webpush_store_removed_at("Rubin[A]", EP1), 600);
  assert_int_equal(webpush_store_removed_del("rubin{A}", EP1), 0);
  assert_int_equal(webpush_store_removed_count("Rubin[A]"), 0);
}

/** An account holds at most the given number of markers: one more drops
 * its oldest.  Another account's are not counted or touched, nor is one
 * whose name begins with this one's. */
static void an_accounts_markers_are_bounded(void **state)
{
  (void)state;

  assert_int_equal(webpush_store_unregister("al", EP1, 300, 3), 0);
  assert_int_equal(webpush_store_unregister("al", EP2, 100, 3), 0);
  assert_int_equal(webpush_store_unregister("al", EP3, 200, 3), 0);
  assert_int_equal(webpush_store_unregister("alice", EP1, 50, 3), 0);
  assert_int_equal(webpush_store_removed_count("al"), 3);

  assert_int_equal(webpush_store_unregister("al", "https://push.example/four", 400, 3), 0);
  assert_int_equal(webpush_store_removed_count("al"), 3);
  assert_int_equal(webpush_store_removed_at("al", EP2), 0);     /* the oldest went */
  assert_int_equal(webpush_store_removed_at("al", EP3), 200);
  assert_int_equal(webpush_store_removed_at("al", EP1), 300);
  assert_int_equal(webpush_store_removed_at("al", "https://push.example/four"), 400);
  assert_int_equal(webpush_store_removed_at("alice", EP1), 50);

  /* A marker older than all the account holds is the one that goes. */
  assert_int_equal(webpush_store_unregister("al", EP2, 10, 3), 0);
  assert_int_equal(webpush_store_removed_count("al"), 3);
  assert_int_equal(webpush_store_removed_at("al", EP2), 0);

  /* No bound given: none applied. */
  assert_int_equal(webpush_store_unregister("al", EP2, 500, 0), 0);
  assert_int_equal(webpush_store_removed_count("al"), 4);
}

/** The purge drops every marker, of any account, whose time plus the
 * lifetime has passed, and keeps the younger ones; with no lifetime it
 * drops none; a store error drops none. */
static void the_purge_drops_the_spent_markers(void **state)
{
  (void)state;

  assert_int_equal(webpush_store_unregister("alice", EP1, 100, 30), 0);
  assert_int_equal(webpush_store_unregister("alice", EP2, 200, 30), 0);
  assert_int_equal(webpush_store_unregister("bob", EP1, 150, 30), 0);
  assert_int_equal(webpush_store_unregister("bob", EP2, 201, 30), 0);

  assert_int_equal(webpush_store_removed_purge(1000000, 0), 0);
  assert_int_equal(webpush_store_removed_count("alice"), 2);

  fake_db_fail_step_at(2);
  assert_int_equal(webpush_store_removed_purge(1200, 1000), -1);
  assert_int_equal(webpush_store_removed_count("alice"), 2);

  /* At 1200 with a lifetime of 1000: those of 200 and before. */
  assert_int_equal(webpush_store_removed_purge(1200, 1000), 3);
  assert_int_equal(webpush_store_removed_count("alice"), 0);
  assert_int_equal(webpush_store_removed_at("bob", EP1), 0);
  assert_int_equal(webpush_store_removed_at("bob", EP2), 201);
  assert_int_equal(webpush_store_removed_purge(1200, 1000), 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_subscription_is_kept_and_found, setup, teardown),
    cmocka_unit_test_setup_teardown(the_key_is_the_account_as_given_and_the_id, setup, teardown),
    cmocka_unit_test_setup_teardown(remove_and_clear_touch_only_their_own, setup, teardown),
    cmocka_unit_test_setup_teardown(a_512_byte_endpoint_is_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(a_walk_error_is_not_the_end_of_the_list, setup, teardown),
    cmocka_unit_test_setup_teardown(a_removal_and_its_marker_are_one_write, setup, teardown),
    cmocka_unit_test_setup_teardown(a_marker_is_keyed_by_the_folded_account, setup, teardown),
    cmocka_unit_test_setup_teardown(an_accounts_markers_are_bounded, setup, teardown),
    cmocka_unit_test_setup_teardown(the_purge_drops_the_spent_markers, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
