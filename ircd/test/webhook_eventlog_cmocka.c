/* cmocka suite for the applied-events log (include/webhook_eventlog.h):
 * the ring every server keeps of the Keycloak events it applied, keyed by
 * the event id, so a direct delivery, a relay or a catch-up line whose id
 * is already there is dropped instead of applied twice (webhook plan 4). */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdio.h>
#include <cmocka.h>

#include "../../include/webhook_eventlog.h"

#define T 1790300000L

static const char *UUID = "0b4a2f0e-1d4c-4c4a-9a1e-000000000001";

static void test_record_then_seen(void **s)
{
  (void)s;
  webhook_eventlog_init(8);
  assert_int_equal(webhook_eventlog_seen(UUID), 0);
  assert_int_equal(webhook_eventlog_record(UUID, 'D', "abc", "alice", T), 0);   /* recorded now */
  assert_int_equal(webhook_eventlog_seen(UUID), 1);
  assert_int_equal(webhook_eventlog_record(UUID, 'D', "abc", "alice", T + 1), 1); /* already there */
  assert_int_equal(webhook_eventlog_record("other-id", 'X', "", "", T), 0);
  assert_int_equal(webhook_eventlog_record(NULL, 'D', "abc", "alice", T), 0);     /* not stored */
  assert_int_equal(webhook_eventlog_record("", 'D', "abc", "alice", T), 0);
  assert_int_equal(webhook_eventlog_seen(NULL), 0);
  assert_int_equal(webhook_eventlog_seen(""), 0);
  assert_int_equal(webhook_eventlog_count(), 2);
}

/* Review focus 3: the log never grows past its capacity; the oldest goes. */
static void test_log_evicts_oldest_at_capacity(void **s)
{
  char id[16];
  int i;
  (void)s;
  webhook_eventlog_init(4);
  for (i = 0; i < 5; i++) {
    snprintf(id, sizeof(id), "e%d", i);
    assert_int_equal(webhook_eventlog_record(id, 'P', "", "", T + i), 0);
  }
  assert_int_equal(webhook_eventlog_count(), 4);
  assert_int_equal(webhook_eventlog_seen("e0"), 0);       /* evicted */
  for (i = 1; i < 5; i++) {
    snprintf(id, sizeof(id), "e%d", i);
    assert_int_equal(webhook_eventlog_seen(id), 1);
  }
  assert_true(webhook_eventlog_oldest() == T + 1);
}

struct seen_list { char ids[8][WH_EVENT_ID_LEN]; char names[8][WH_EVENTLOG_NAMES_LEN]; unsigned int n; };

static void collect(const struct WebhookEventLogEntry *e, void *data)
{
  struct seen_list *l = (struct seen_list *)data;
  if (l->n < 8) {
    snprintf(l->ids[l->n], WH_EVENT_ID_LEN, "%s", e->id);
    snprintf(l->names[l->n], WH_EVENTLOG_NAMES_LEN, "%s", e->names);
  }
  l->n++;
}

/* Review focus 5: a catch-up sends the window's entries oldest first and
 * nothing older than the window. */
static void test_since_orders_oldest_first_and_stops_at_window(void **s)
{
  struct seen_list l;
  (void)s;
  webhook_eventlog_init(8);
  webhook_eventlog_record("e-new", 'D', "", "", T + 20);      /* recorded out of time order on purpose */
  webhook_eventlog_record("e-old", 'D', "", "", T);
  webhook_eventlog_record("e-mid", 'X', "", "", T + 10);
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T + 5, collect, &l, 8), 2);
  assert_int_equal(l.n, 2);
  assert_string_equal(l.ids[0], "e-mid");
  assert_string_equal(l.ids[1], "e-new");
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T + 21, collect, &l, 8), 0);
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T, collect, &l, 8), 3);
  assert_string_equal(l.ids[0], "e-old");
}

static void test_since_honours_max(void **s)
{
  struct seen_list l;
  (void)s;
  webhook_eventlog_init(8);
  webhook_eventlog_record("a", 'D', "", "", T);
  webhook_eventlog_record("b", 'D', "", "", T + 1);
  webhook_eventlog_record("c", 'D', "", "", T + 2);
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T, collect, &l, 2), 2);
  assert_string_equal(l.ids[0], "a");
  assert_string_equal(l.ids[1], "b");
}

/* Review focus 1: what may travel the wire as an event id or a kind. */
static void test_valid_id_and_kind(void **s)
{
  char longid[WH_EVENT_ID_LEN + 2];
  (void)s;
  assert_int_equal(webhook_eventlog_valid_id(UUID), 1);
  assert_int_equal(webhook_eventlog_valid_id("test-disable-1790300000"), 1);
  assert_int_equal(webhook_eventlog_valid_id("a.b:c_d-e"), 1);
  assert_int_equal(webhook_eventlog_valid_id(NULL), 0);
  assert_int_equal(webhook_eventlog_valid_id(""), 0);
  assert_int_equal(webhook_eventlog_valid_id("has space"), 0);
  assert_int_equal(webhook_eventlog_valid_id("ctl\x01"), 0);
  assert_int_equal(webhook_eventlog_valid_id("*"), 0);
  memset(longid, 'x', sizeof(longid) - 1);
  longid[sizeof(longid) - 1] = '\0';                      /* WH_EVENT_ID_LEN + 1 chars: too long */
  assert_int_equal(webhook_eventlog_valid_id(longid), 0);
  longid[WH_EVENT_ID_LEN - 1] = '\0';                     /* WH_EVENT_ID_LEN - 1 chars: the longest allowed */
  assert_int_equal(webhook_eventlog_valid_id(longid), 1);
  assert_int_equal(webhook_eventlog_valid_kind('D'), 1);
  assert_int_equal(webhook_eventlog_valid_kind('X'), 1);
  assert_int_equal(webhook_eventlog_valid_kind('R'), 1);
  assert_int_equal(webhook_eventlog_valid_kind('C'), 1);
  assert_int_equal(webhook_eventlog_valid_kind('E'), 1);
  assert_int_equal(webhook_eventlog_valid_kind('P'), 1);
  assert_int_equal(webhook_eventlog_valid_kind('Z'), 0);
  assert_int_equal(webhook_eventlog_valid_kind('\0'), 0);
  assert_int_equal(webhook_eventlog_valid_kind('d'), 0);
}

/* The entry keeps what a catch-up line needs: kind, Keycloak id, and the
 * resolved names (comma-joined; "*" on the wire means none). */
static void test_entry_carries_kind_id_and_name(void **s)
{
  struct seen_list l;
  (void)s;
  webhook_eventlog_init(2);
  webhook_eventlog_record(UUID, 'X', "kcid1", "alice,bob", T);
  webhook_eventlog_record("e-none", 'D', "kcid2", "*", T + 1);
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T, collect, &l, 8), 2);
  assert_string_equal(l.ids[0], UUID);
  assert_string_equal(l.names[0], "alice,bob");
  assert_string_equal(l.names[1], "");
}

struct kind_list { char kinds[8]; unsigned int n; };

static void collect_kinds(const struct WebhookEventLogEntry *e, void *data)
{
  struct kind_list *l = (struct kind_list *)data;
  if (l->n < 8)
    l->kinds[l->n] = e->kind;
  l->n++;
}

/* Bouncer pass H5: a catch-up must not replay a disable that a later
 * enable of the same subject superseded (the relinking peer would deauth
 * a re-enabled user); it goes as a purge only.  A delete is never
 * superseded; another subject's enable changes nothing. */
static void test_since_enable_supersedes_disable(void **s)
{
  struct kind_list l;
  (void)s;
  webhook_eventlog_init(8);
  webhook_eventlog_record("x1", 'X', "kc-a", "alice", T);          /* disabled ... */
  webhook_eventlog_record("d1", 'D', "kc-b", "bob", T + 1);        /* deleted: stays */
  webhook_eventlog_record("x2", 'X', "", "carol", T + 2);          /* disabled, by name only ... */
  webhook_eventlog_record("e1", 'E', "kc-a", "alice", T + 3);      /* ... alice enabled again */
  webhook_eventlog_record("e2", 'E', "", "carol", T + 4);          /* ... carol enabled again */
  webhook_eventlog_record("x3", 'X', "kc-d", "dave", T + 5);       /* disabled, never enabled: stays */
  webhook_eventlog_record("e3", 'E', "kc-z", "zed", T + 6);        /* someone else's enable */
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_catchup(T, collect_kinds, &l, 8), 7);
  assert_int_equal(l.n, 7);
  assert_int_equal(l.kinds[0], 'P');   /* x1: superseded by e1 (same id) */
  assert_int_equal(l.kinds[1], 'D');   /* d1 */
  assert_int_equal(l.kinds[2], 'P');   /* x2: superseded by e2 (same name, no id) */
  assert_int_equal(l.kinds[3], 'E');
  assert_int_equal(l.kinds[4], 'E');
  assert_int_equal(l.kinds[5], 'X');   /* x3: no later enable for dave */
  assert_int_equal(l.kinds[6], 'E');
  /* The plain walk is untouched: the disable is still a disable there. */
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T, collect_kinds, &l, 8), 7);
  assert_int_equal(l.kinds[0], 'X');
}

/* Review finding 2: entries applied in the same second, and across a ring
 * wrap, must still compact in insertion order -- an enable recorded after
 * a disable supersedes it whatever the slot order or the sort's stability. */
static void test_compaction_survives_same_second_and_wrap(void **s)
{
  struct kind_list l;
  (void)s;
  webhook_eventlog_init(4);
  webhook_eventlog_record("x1", 'X', "kc-a", "alice", T);
  webhook_eventlog_record("e1", 'E', "kc-a", "alice", T);          /* same second */
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_catchup(T, collect_kinds, &l, 8), 2);
  assert_int_equal(l.kinds[0], 'P');
  assert_int_equal(l.kinds[1], 'E');

  webhook_eventlog_init(2);                                        /* the enable lands on a wrapped slot */
  webhook_eventlog_record("old", 'D', "kc-z", "zed", T);
  webhook_eventlog_record("x2", 'X', "kc-b", "bob", T + 1);
  webhook_eventlog_record("e2", 'E', "kc-b", "bob", T + 1);        /* evicts "old", sits in slot 0 */
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_catchup(T, collect_kinds, &l, 8), 2);
  assert_int_equal(l.kinds[0], 'P');
  assert_int_equal(l.kinds[1], 'E');
  /* And the reverse order in the same second is not compacted: an enable
   * followed by a disable leaves the user disabled. */
  webhook_eventlog_init(4);
  webhook_eventlog_record("e3", 'E', "kc-c", "carol", T);
  webhook_eventlog_record("x3", 'X', "kc-c", "carol", T);
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_catchup(T, collect_kinds, &l, 8), 2);
  assert_int_equal(l.kinds[0], 'E');
  assert_int_equal(l.kinds[1], 'X');
}

/* Review finding 1: the names a server resolves after recording the event
 * (the cache-dropped ones, the clients carrying the id) reach the entry,
 * so a catch-up carries them. */
static void test_set_names_updates_entry(void **s)
{
  struct seen_list l;
  (void)s;
  webhook_eventlog_init(4);
  webhook_eventlog_record(UUID, 'D', "kc-a", "*", T);
  assert_int_equal(webhook_eventlog_set_names(UUID, "alice,bob"), 1);
  assert_int_equal(webhook_eventlog_set_names("unknown-id", "carol"), 0);
  assert_int_equal(webhook_eventlog_set_names(UUID, NULL), 1);      /* NULL / "*" leave the names alone */
  assert_int_equal(webhook_eventlog_set_names(UUID, "*"), 1);
  memset(&l, 0, sizeof(l));
  assert_int_equal(webhook_eventlog_since(T, collect, &l, 8), 1);
  assert_string_equal(l.names[0], "alice,bob");
}

/* Review focus 1: what a relay line must carry to be applied, and what is
 * refused without touching anything.  parv[0] is the command, as the ircd
 * parser hands it over. */
static void test_relay_parse_accepts_the_wire_forms(void **s)
{
  struct WebhookRelay r;
  char *five[] = { "CI", "alice", "kcid22", "0b4a2f0e-1d4c-4c4a-9a1e-000000000001", "D" };
  char *six[]  = { "CI", "*", "*", "evt-2", "X", "B" };
  (void)s;
  memset(&r, 0, sizeof(r));
  assert_int_equal(webhook_relay_parse(5, five, &r), 1);
  assert_string_equal(r.username, "alice");
  assert_string_equal(r.kc_id, "kcid22");
  assert_string_equal(r.event_id, "0b4a2f0e-1d4c-4c4a-9a1e-000000000001");
  assert_int_equal(r.kind, 'D');
  assert_int_equal(r.catchup, 0);
  memset(&r, 0, sizeof(r));
  assert_int_equal(webhook_relay_parse(6, six, &r), 1);
  assert_null(r.username);                 /* "*" = no name */
  assert_null(r.kc_id);                    /* "*" = no id */
  assert_string_equal(r.event_id, "evt-2");
  assert_int_equal(r.kind, 'X');
  assert_int_equal(r.catchup, 1);
}

static void test_relay_parse_rejects_junk(void **s)
{
  struct WebhookRelay r;
  char *four[]     = { "CI", "alice", "kcid22", "evt" };
  char *badkind[]  = { "CI", "alice", "kcid22", "evt", "Z" };
  char *badid[]    = { "CI", "alice", "kcid22", "has space", "D" };
  char *longid[]   = { "CI", "alice", "*", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "D" };
  char *badmark[]  = { "CI", "*", "*", "evt", "D", "Q" };
  char *emptyname[] = { "CI", "", "*", "evt", "D" };
  (void)s;
  assert_int_equal(webhook_relay_parse(4, four, &r), 0);
  assert_int_equal(webhook_relay_parse(5, badkind, &r), 0);
  assert_int_equal(webhook_relay_parse(5, badid, &r), 0);
  assert_int_equal(webhook_relay_parse(5, longid, &r), 0);
  assert_int_equal(webhook_relay_parse(6, badmark, &r), 0);
  assert_int_equal(webhook_relay_parse(5, emptyname, &r), 0);
  assert_int_equal(webhook_relay_parse(5, NULL, &r), 0);
  assert_int_equal(webhook_relay_parse(5, badkind, NULL), 0);
}

/* #302: a name longer than ACCOUNTLEN is no account's. */
static void test_name_is_account(void **state)
{
  char at[ACCOUNTLEN + 1], over[ACCOUNTLEN + 2];

  (void)state;
  memset(at, 'a', ACCOUNTLEN);
  at[ACCOUNTLEN] = '\0';
  memset(over, 'a', ACCOUNTLEN + 1);
  over[ACCOUNTLEN + 1] = '\0';
  assert_true(webhook_name_is_account("alice"));
  assert_true(webhook_name_is_account(at));
  assert_false(webhook_name_is_account(over));
  assert_false(webhook_name_is_account("averyveryverylongkeycloakname"));
  assert_false(webhook_name_is_account(""));
  assert_false(webhook_name_is_account(NULL));
}

/* Second review of the fix-ups to #327: a name that can be an account's
 * and still cannot be one name of a comma list.  An account's name is
 * whatever logged in under it; the relay's name slot is split on commas by
 * every receiver. */
static void test_name_is_listable(void **state)
{
  char at[ACCOUNTLEN + 1], over[ACCOUNTLEN + 2];

  (void)state;
  memset(at, 'a', ACCOUNTLEN);
  at[ACCOUNTLEN] = '\0';
  memset(over, 'a', ACCOUNTLEN + 1);
  over[ACCOUNTLEN + 1] = '\0';
  assert_true(webhook_name_is_listable("alice"));
  assert_true(webhook_name_is_listable("fine_name-1"));
  assert_true(webhook_name_is_listable(at));
  assert_false(webhook_name_is_listable(over));          /* no account's */
  assert_false(webhook_name_is_listable(""));
  assert_false(webhook_name_is_listable(NULL));
  assert_false(webhook_name_is_listable("a,b"));         /* read as a and b */
  assert_false(webhook_name_is_listable(","));
  assert_false(webhook_name_is_listable("alice,"));
  assert_false(webhook_name_is_listable("has space"));   /* two parameters */
  assert_false(webhook_name_is_listable("colon:inside"));
  assert_false(webhook_name_is_listable("ctrl\x01" "char"));
  assert_false(webhook_name_is_listable("del\x7f"));
}

/* The relay's name slot is made of the names that can stand in it: one
 * that cannot is left out whole -- wherever it came from (the positive
 * cache and a logged-in client give the account's name as it is) -- and
 * the others keep their order with one comma between them.  With none
 * left the slot is "*", and the relay names its subject by the id alone. */
static void test_relay_names_leave_out_what_cannot_be_listed(void **state)
{
  char names[WH_RELAY_MAX_NAMES][ACCOUNTLEN + 1];
  char buf[WH_EVENTLOG_NAMES_LEN];
  int left = -1;

  (void)state;
  snprintf(names[0], sizeof(names[0]), "alice");
  snprintf(names[1], sizeof(names[1]), "a,b");
  snprintf(names[2], sizeof(names[2]), "bob");
  assert_string_equal(webhook_relay_names(names, 3, buf, sizeof(buf), &left), "alice,bob");
  assert_int_equal(left, 1);

  /* The first one left out: no comma is left standing in front. */
  snprintf(names[0], sizeof(names[0]), "a,b");
  snprintf(names[1], sizeof(names[1]), "bob");
  snprintf(names[2], sizeof(names[2]), "c:d");
  snprintf(names[3], sizeof(names[3]), "carol");
  assert_string_equal(webhook_relay_names(names, 4, buf, sizeof(buf), &left), "bob,carol");
  assert_int_equal(left, 2);

  /* Nothing that can be listed: the slot says so, it is not empty. */
  assert_string_equal(webhook_relay_names(names, 1, buf, sizeof(buf), &left), "*");
  assert_int_equal(left, 1);
  assert_string_equal(webhook_relay_names(names, 0, buf, sizeof(buf), &left), "*");
  assert_int_equal(left, 0);
  assert_string_equal(webhook_relay_names(names, 1, buf, sizeof(buf), NULL), "*");
}

/* Every name the log can carry fits the slot whole; where the buffer has
 * no room for a name it is left out, never cut: a cut name is another
 * account's. */
static void test_relay_names_are_never_cut(void **state)
{
  char names[WH_RELAY_MAX_NAMES][ACCOUNTLEN + 1];
  char buf[WH_EVENTLOG_NAMES_LEN], small[ACCOUNTLEN + 4];
  int i, left = -1;

  (void)state;
  for (i = 0; i < WH_RELAY_MAX_NAMES; i++) {
    memset(names[i], 'a' + i, ACCOUNTLEN);
    names[i][ACCOUNTLEN] = '\0';
  }
  assert_int_equal(strlen(webhook_relay_names(names, WH_RELAY_MAX_NAMES, buf, sizeof(buf), &left)),
                   WH_RELAY_MAX_NAMES * (ACCOUNTLEN + 1) - 1);
  assert_int_equal(left, 0);
  /* Room for one name and a little of the next. */
  assert_string_equal(webhook_relay_names(names, 2, small, sizeof(small), &left), names[0]);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_since_enable_supersedes_disable),
    cmocka_unit_test(test_compaction_survives_same_second_and_wrap),
    cmocka_unit_test(test_set_names_updates_entry),
    cmocka_unit_test(test_relay_parse_accepts_the_wire_forms),
    cmocka_unit_test(test_relay_parse_rejects_junk),
    cmocka_unit_test(test_record_then_seen),
    cmocka_unit_test(test_log_evicts_oldest_at_capacity),
    cmocka_unit_test(test_since_orders_oldest_first_and_stops_at_window),
    cmocka_unit_test(test_since_honours_max),
    cmocka_unit_test(test_valid_id_and_kind),
    cmocka_unit_test(test_entry_carries_kind_id_and_name),
    cmocka_unit_test(test_name_is_account),
    cmocka_unit_test(test_name_is_listable),
    cmocka_unit_test(test_relay_names_leave_out_what_cannot_be_listed),
    cmocka_unit_test(test_relay_names_are_never_cut),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
