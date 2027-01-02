/*
 * metadata_store_cmocka.c - the metadata store's account reads, on the
 * REAL ../metadata.o over the in-memory storage fake (fake_db.o).
 *
 *  - metadata_account_has_rows(): METADATA GET's test of an offline
 *    target.  For a viewer that may view every row of the account (an
 *    oper, a connection logged in to it) it must say "yes" for exactly
 *    the accounts metadata_account_list() returns a row for -- the cases
 *    that ask assert_has_rows() ask both, as an oper -- while stopping at
 *    the first such row: no walk of the rest.  For anyone else only a
 *    listed row that decodes PUBLIC counts (owner, 2026-12-02: a stranger
 *    is not told that an account holding only private rows exists), in
 *    the same one walk, which then steps past the private rows.
 *  - metadata_readmarker_foreach(): a row it cannot hand over as a
 *    marker (a timestamp or a target too long for one) is handed over
 *    without them, in its place in the walk, so that a caller bounding
 *    the walk counts every row read.
 *  - metadata_account_purge_expired(): each purge it runs is governed by
 *    its own setting -- the tombstones by METADATA_TOMBSTONE_TTL, whatever
 *    METADATA_CACHE_TTL says.
 *  - the tombstones and the CLEAR floor live at least STALE_AFTER (the
 *    stale-data limit, stale_lifetime()) whatever METADATA_TOMBSTONE_TTL
 *    says, so a server back within the limit can still be told of the
 *    deletions it missed; METADATA_TOMBSTONE_TTL 0 still keeps them.
 *  - metadata_clock_seed(): at start-up the clock is moved past every
 *    stamp the store holds (within HLC_MAX_FORWARD_MS), so a write made
 *    right after a restart is never stamped below the row it replaces.
 *    The clock here is the REAL ../crdt_hlc.o.
 *  - metadata_entry_viewable() / metadata_channel_writable(): who may be
 *    sent an entry, and who may write a channel's key (owner,
 *    2026-11-30) -- channel.c's find_member_link() is this file's.
 *  - metadata_sub_move(): a bouncer revive hands the reviving
 *    connection's subscriptions to the held client; the held client's
 *    own go, the reviving one keeps none (no store involved).
 *
 * metadata_lmdb_init() opens its environment with db_env_open(), which
 * the fake refuses (it has no on-disk env): the link wraps it
 * (-Wl,--wrap=db_env_open) to hand out a fake environment instead, and
 * db_iter_next() is wrapped to count the steps a read takes.  The
 * rest of the ircd metadata.o reaches is named at the end of this file;
 * none of it is on the paths under test.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "channel.h"
#include "client.h"
#include "crdt_hlc.h"
#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "fake_db.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_string.h"
#include "metadata.h"
#include "metadata_lww.h"
#include "metadata_sync.h"
#include "stale.h"

/* ------------------------------------------------------------------ */
/* The settings and the clock                                          */
/* ------------------------------------------------------------------ */

time_t CurrentTime = 1700000000;
static int cache_ttl;             /**< METADATA_CACHE_TTL */
static int tombstone_ttl;         /**< METADATA_TOMBSTONE_TTL */
static int stale_after;           /**< STALE_AFTER */
static int max_forward;           /**< HLC_MAX_FORWARD_MS */
static int max_keys = 20;         /**< METADATA_MAX_KEYS */
static int max_keys_unauth = -1;  /**< METADATA_MAX_KEYS_UNAUTH */
static int max_keys_channel = -1; /**< METADATA_MAX_KEYS_CHANNEL */

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_METADATA_CACHE_TTL:     return cache_ttl;
  case FEAT_METADATA_TOMBSTONE_TTL: return tombstone_ttl;
  case FEAT_METADATA_MAX_KEYS:      return max_keys;
  case FEAT_METADATA_MAX_KEYS_UNAUTH: return max_keys_unauth;
  case FEAT_METADATA_MAX_KEYS_CHANNEL: return max_keys_channel;
  case FEAT_METADATA_MAX_SUBS_UNAUTH: return -1;
  case FEAT_HLC_MAX_FORWARD_MS:     return max_forward;
  default:                          return 0;
  }
}

int feature_bool(enum Feature feat) { return 0; }

/* ircd_features.c's accessor: the setting, clamped as it is there. */
time_t stale_limit(void) { return stale_limit_clamp(stale_after); }

/* A CLEAR's floor handed to the wire (metadata_sync.c's): counted, and
 * the last one kept. */
static int floor_sends;
static struct md_stamp floor_sent;
static char floor_sent_to[64];
void mdsync_floor_send(struct Client *one, char sigil, const char *target,
                       const struct md_stamp *st)
{
  (void)one;
  floor_sends++;
  floor_sent = *st;
  snprintf(floor_sent_to, sizeof(floor_sent_to), "%c%s", sigil, target);
}

/* ------------------------------------------------------------------ */
/* The store                                                           */
/* ------------------------------------------------------------------ */

static struct db_env *env;

int __wrap_db_env_open(const char *path, const struct db_env_opts *opts,
                       unsigned int max_cfs, struct db_env **out)
{
  env = fake_db_new();
  *out = env;
  return env ? DB_OK : DB_ERR_OTHER;
}

void db_cf_close(struct db_env *e, struct db_cf *cf) {}

const char *db_strerror(int rc) { return "fake"; }

/* Every step of an iterator metadata.o takes (-Wl,--wrap=db_iter_next). */
static unsigned int steps;
int __real_db_iter_next(struct db_iter *it);
int __wrap_db_iter_next(struct db_iter *it)
{
  steps++;
  return __real_db_iter_next(it);
}

static struct db_cf *cf_named(const char *name)
{
  struct db_cf *cf = NULL;

  assert_int_equal(db_cf_open(env, name, NULL, &cf), DB_OK);
  return cf;
}

/** Put one raw row: @a account \0 @a key -> @a value, in CF @a cfname. */
static void put_raw(const char *cfname, const char *account, const char *key,
                    const void *value, size_t vlen)
{
  struct db_writebatch *wb = db_writebatch_new(env);
  char k[512];
  size_t alen = strlen(account), klen = strlen(key);

  assert_true(alen + 1 + klen <= sizeof(k));
  memcpy(k, account, alen);
  k[alen] = '\0';
  memcpy(k + alen + 1, key, klen);
  assert_non_null(wb);
  assert_int_equal(db_writebatch_put(wb, cf_named(cfname), k, alen + 1 + klen,
                                     value, vlen), DB_OK);
  assert_int_equal(db_writebatch_commit(wb, 0), DB_OK);
  db_writebatch_destroy(wb);
}

static void put_value(const char *account, const char *key, const char *value)
{
  put_raw("metadata", account, key, value, strlen(value));
}

/** A clock row with the whole stamp @a st: live or a tombstone. */
static void put_clock_st(const char *account, const char *key,
                         const struct md_stamp *st, int tombstone)
{
  char buf[MD_STAMP_BUFSIZE + 2];
  int n;

  n = md_clock_encode(buf, sizeof(buf), st, tombstone);
  assert_true(n > 0);
  put_raw("metadata_clock", account, key, buf, (size_t)n);
}

/** A clock row: live (a value row's stamp) or a tombstone. */
static void put_clock(const char *account, const char *key, uint64_t ms,
                      int tombstone)
{
  struct md_stamp st;

  memset(&st, 0, sizeof(st));
  st.ms = ms;
  st.node = 1;
  put_clock_st(account, key, &st, tombstone);
}

static int listed(const char *account)
{
  struct MetadataEntry *list = metadata_account_list(account), *e, *n;
  int any = list != NULL;

  for (e = list; e; e = n) {
    n = e->next;
    metadata_free_entry(e);
  }
  return any;
}

/** A viewer that may view every row of any account: an oper. */
static struct Client lister;

/** has_rows, asked by an oper, answers exactly what list does, and
 * returns @a want. */
static void assert_has_rows(const char *account, int want)
{
  memset(&lister, 0, sizeof(lister));
  SetOper(&lister);
  assert_int_equal(listed(account), want);
  assert_int_equal(metadata_account_has_rows(&lister, account), want);
}

static int setup(void **state)
{
  cache_ttl = 0;
  tombstone_ttl = 0;
  stale_after = 60;   /* the smallest limit; the cases below that need
                       * another set it */
  max_forward = 0;    /* unbounded, as crdt_hlc reads 0 */
  max_keys = 20;
  max_keys_unauth = -1;
  max_keys_channel = -1;
  floor_sends = 0;
  env = NULL;
  assert_int_equal(metadata_lmdb_init("unused"), 0);
  assert_non_null(env);
  return 0;
}

static int teardown(void **state)
{
  metadata_lmdb_shutdown();
  fake_db_free(env);
  env = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* metadata_account_has_rows                                           */
/* ------------------------------------------------------------------ */

/** A permanent row, a TTL row within its life, a legacy bare row. */
static void an_account_with_rows_has_rows(void **state)
{
  put_value("ann", "avatar", "T0|P:http://x/a.png");
  assert_has_rows("ann", 1);
  put_value("bob", "url", "T1699999990|http://x");
  cache_ttl = 100;
  assert_has_rows("bob", 1);
  put_value("cat", "bio", "legacy bare value");
  assert_has_rows("cat", 1);
}

/** Nothing under the name -- the neighbours' rows are not its own: a
 * name that is a prefix of another, or sorts just before or after it. */
static void an_account_without_rows_has_none(void **state)
{
  put_value("ann", "avatar", "T0|P:x");
  put_value("anna", "avatar", "T0|P:x");
  put_value("am", "avatar", "T0|P:x");
  assert_has_rows("an", 0);
  assert_has_rows("annb", 0);
  assert_has_rows("nobody", 0);
  assert_has_rows("ann", 1);
}

/** Tombstones live in the clock CF, never as value rows: an account whose
 * keys were all deleted has none. */
static void an_account_with_only_tombstones_has_none(void **state)
{
  put_clock("dan", "avatar", 1699999000000ULL, 1);
  put_clock("dan", "$cleared", 1699999000000ULL, 1);
  assert_has_rows("dan", 0);
}

/** A server-managed key is a row like any other (list does not filter
 * them), so it counts. */
static void a_server_managed_row_counts(void **state)
{
  put_value("eve", "draft/persistence/profile", "T0|x");
  assert_has_rows("eve", 1);
}

/** The name is folded, as the keys are. */
static void the_name_is_folded(void **state)
{
  put_value("ann", "avatar", "T0|P:x");
  assert_has_rows("ANN", 1);
  assert_has_rows("Ann", 1);
}

/** Rows list skips do not count -- an expired cache row, a value that does
 * not decode, a key too long for an entry -- and a skipped row first does
 * not hide a listed one after it. */
static void rows_list_skips_do_not_count(void **state)
{
  char longkey[METADATA_KEY_LEN + 8];

  memset(longkey, 'k', METADATA_KEY_LEN);
  longkey[METADATA_KEY_LEN] = '\0';

  cache_ttl = 100;
  put_value("fay", "a-old", "T1000|stale");     /* expired */
  put_value("fay", "b-bad", "T12x|value");      /* does not decode */
  put_value("fay", "c-bad", "T12");             /* no separator */
  put_raw("metadata", "fay", longkey, "T0|x", 4); /* key too long */
  assert_has_rows("fay", 0);

  put_value("fay", "z-live", "T0|x");           /* after all of them */
  assert_has_rows("fay", 1);

  /* The same rows with expiry off: the old one counts again. */
  cache_ttl = 0;
  assert_has_rows("fay", 1);
}

/** No store: no rows, and no crash. */
static void without_a_store_there_are_none(void **state)
{
  put_value("ann", "avatar", "T0|P:x");
  metadata_lmdb_shutdown();
  assert_has_rows("ann", 0);
  assert_has_rows(NULL, 0);
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/** No store: a login still drops the keys the client set before it --
 * they are not the account's (M8). */
static void without_a_store_a_login_drops_the_keys_set_before_it(void **state)
{
  struct Client c;
  struct Connection conn;
  struct MetadataEntry *e = calloc(1, sizeof(*e));

  memset(&c, 0, sizeof(c));
  memset(&conn, 0, sizeof(conn));
  cli_connect(&c) = &conn;
  con_client(&conn) = &c;            /* a client of ours */
  strcpy(e->key, "avatar");
  e->value = strdup("pre-login.png");
  cli_metadata(&c) = e;
  metadata_lmdb_shutdown();
  /* A remote client's introduction, or a services rename: memory is all
   * there is of the account here, and stays (M8 fix round). */
  metadata_load_account_ex(&c, "ann", 0);
  assert_ptr_equal(cli_metadata(&c), e);
  /* A client of ours logging in: its keys from before are not the
   * account's. */
  metadata_load_account_ex(&c, "ann", 1);
  assert_null(cli_metadata(&c));
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/** No store: any other account change empties memory, a remote client's
 * too (M8 fix round): metadata_load_account() always scrubs.  A remote
 * user's pre-login key, or the private keys of the account it switched
 * from, are not the new account's.  (Its mode-synced keys' entries are
 * another matter: the next case.) */
static void without_a_store_a_remote_login_drops_its_keys(void **state)
{
  struct Client c, server;
  struct Connection conn;
  struct MetadataEntry *e = calloc(1, sizeof(*e));

  memset(&c, 0, sizeof(c));
  memset(&conn, 0, sizeof(conn));
  cli_connect(&c) = &conn;
  con_client(&conn) = &server;       /* reached through a link: remote */
  strcpy(e->key, "avatar");
  e->value = strdup("pre-login.png");
  e->visibility = METADATA_VIS_PRIVATE;
  cli_metadata(&c) = e;
  metadata_lmdb_shutdown();
  assert_false(MyConnect(&c));
  metadata_load_account(&c, "ann");
  assert_null(cli_metadata(&c));
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/** @a c's memory gains @a key = @a value at @a vis, at its head. */
static void memory_holds(struct Client *c, const char *key, const char *value,
                         int vis)
{
  struct MetadataEntry *e = calloc(1, sizeof(*e));

  assert_non_null(e);
  strcpy(e->key, key);
  e->value = strdup(value);
  e->visibility = vis;
  e->next = cli_metadata(c);
  cli_metadata(c) = e;
}

/** @a c's memory entry of @a key, the list alone. */
static struct MetadataEntry *memory_of(struct Client *c, const char *key)
{
  struct MetadataEntry *e;

  for (e = cli_metadata(c); e; e = e->next)
    if (!strcmp(e->key, key))
      return e;
  return NULL;
}

/** No store: what a remote user's mode letters noted (set_user_mode(),
 * from its N and its M lines) stays across its account change.  Those
 * entries are no account's rows: they say what the user's mode flags say,
 * the flags stay as they are, and its server sends an M line only for a
 * mode that changes, so nothing would put them back.  One is read to
 * decide whether a message with the user is stored here (chathistory.pm,
 * the +y opt-out).  Its other keys go, as before; so does everything a
 * client of ours held. */
static void without_a_store_a_remote_login_keeps_its_mode_keys(void **state)
{
  struct Client c, server;
  struct Connection conn;
  struct MetadataEntry *e;
  int n = 0;

  memset(&c, 0, sizeof(c));
  memset(&conn, 0, sizeof(conn));
  cli_connect(&c) = &conn;
  con_client(&conn) = &server;       /* reached through a link: remote */
  memory_holds(&c, "avatar", "pre-login.png", METADATA_VIS_PRIVATE);
  memory_holds(&c, "chathistory.pm", "0", METADATA_VIS_PUBLIC);
  memory_holds(&c, "color", "blue", METADATA_VIS_PUBLIC);
  memory_holds(&c, "umode.invisible", "1", METADATA_VIS_PRIVATE);
  metadata_lmdb_shutdown();
  assert_false(MyConnect(&c));
  metadata_load_account(&c, "ann");
  for (e = cli_metadata(&c); e; e = e->next)
    n++;
  assert_int_equal(n, 2);
  assert_null(memory_of(&c, "avatar"));
  assert_null(memory_of(&c, "color"));
  e = memory_of(&c, "chathistory.pm");
  assert_non_null(e);
  assert_string_equal(e->value, "0");
  assert_int_equal(e->visibility, METADATA_VIS_PUBLIC);
  e = memory_of(&c, "umode.invisible");
  assert_non_null(e);
  assert_string_equal(e->value, "1");
  assert_int_equal(e->visibility, METADATA_VIS_PRIVATE);

  /* A client of ours: all of it goes, as before. */
  con_client(&conn) = &c;
  assert_true(MyConnect(&c));
  metadata_load_account(&c, "ann");
  assert_null(cli_metadata(&c));
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/** No store: a remote client's introduction keeps what its N gave it.
 * When register_user() runs for one, its memory holds the entries its
 * N's mode letters noted and nothing else (set_nick_name(): make_client,
 * set_user_mode, register_user).  register_user() asks the load for no
 * scrub; this holds the load to keeping them either way, so that what an
 * introduced user's modes say here does not hang on that one argument
 * (register_user() itself is out of a unit suite's reach). */
static void without_a_store_an_introduction_keeps_what_its_n_gave(void **state)
{
  static const struct { const char *key, *value; int vis; } n_gave[] = {
    { "umode.invisible", "1", METADATA_VIS_PRIVATE },
    { "chathistory.pm", "0", METADATA_VIS_PUBLIC },
    { "draft/persistence/hold", "1", METADATA_VIS_PRIVATE },
  };
  int scrub;

  metadata_lmdb_shutdown();
  for (scrub = 0; scrub <= 1; scrub++) {
    struct Client c, server;
    struct Connection conn;
    struct MetadataEntry *e;
    size_t i, n = 0;

    memset(&c, 0, sizeof(c));
    memset(&conn, 0, sizeof(conn));
    cli_connect(&c) = &conn;
    con_client(&conn) = &server;     /* reached through a link: remote */
    for (i = 0; i < sizeof(n_gave) / sizeof(n_gave[0]); i++)
      memory_holds(&c, n_gave[i].key, n_gave[i].value, n_gave[i].vis);

    metadata_load_account_ex(&c, "ann", scrub);

    for (e = cli_metadata(&c); e; e = e->next)
      n++;
    assert_int_equal(n, sizeof(n_gave) / sizeof(n_gave[0]));
    for (i = 0; i < sizeof(n_gave) / sizeof(n_gave[0]); i++) {
      e = memory_of(&c, n_gave[i].key);
      assert_non_null(e);
      assert_string_equal(e->value, n_gave[i].value);
      assert_int_equal(e->visibility, n_gave[i].vis);
    }
    metadata_free_client(&c);
  }
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/** A name longer than any key prefix the store builds has none. */
static void an_overlong_name_has_none(void **state)
{
  char name[CHANNELLEN + 8];

  memset(name, 'n', CHANNELLEN + 1);
  name[CHANNELLEN + 1] = '\0';
  assert_has_rows(name, 0);
}

/** One seek: the first listed row ends it, however many follow (the
 * listing steps over every one of them). */
static void it_stops_at_the_first_row(void **state)
{
  struct db_cf *cf = cf_named("metadata");
  unsigned int opens, firsts;
  char key[16];
  int i;

  for (i = 0; i < 50; i++) {
    snprintf(key, sizeof(key), "key%02d", i);
    put_value("gus", key, "T0|x");
  }
  put_value("guy", "avatar", "T0|x");
  opens = fake_db_iter_opens(cf);
  firsts = fake_db_seek_firsts(cf);
  steps = 0;
  memset(&lister, 0, sizeof(lister));
  SetOper(&lister);
  assert_int_equal(metadata_account_has_rows(&lister, "gus"), 1);
  assert_int_equal(fake_db_iter_opens(cf), opens + 1);
  assert_int_equal(fake_db_seek_firsts(cf), firsts);
  assert_int_equal(steps, 0);
  assert_int_equal(listed("gus"), 1);
  assert_int_equal(steps, 50);
}

/* ------------------------------------------------------------------ */
/* metadata_readmarker_foreach                                         */
/* ------------------------------------------------------------------ */

/** What a walk of an account's read markers was handed, in order: the
 * target and timestamp, or neither for a row that is no marker. */
static struct {
  char target[CHANNELLEN + 1];
  char ts[32];
  int unreadable;
} walked[8];
static int n_walked;
static int walk_stop_at;          /**< the call to stop at, 0 = none */

static int marker_walk_cb(const char *target, const char *ts, void *arg)
{
  assert_true(n_walked < 8);
  memset(&walked[n_walked], 0, sizeof(walked[0]));
  if (!ts) {
    assert_null(target);
    walked[n_walked].unreadable = 1;
  } else {
    ircd_strncpy(walked[n_walked].target, target, sizeof(walked[0].target));
    ircd_strncpy(walked[n_walked].ts, ts, sizeof(walked[0].ts));
  }
  n_walked++;
  return walk_stop_at && n_walked >= walk_stop_at;
}

/** Ann's markers on #a and #c, and between and after them two rows that
 * are no marker: a timestamp of 40 bytes, as a build that did not look at
 * an MR line's could store, and a target longer than any channel or
 * nick. */
static void markers_with_unreadable_rows(void)
{
  char longts[41], longtarget[CHANNELLEN + 2];

  memset(longts, '9', sizeof(longts) - 1);
  longts[sizeof(longts) - 1] = '\0';
  memset(longtarget, 'z', sizeof(longtarget) - 1);
  longtarget[0] = '#';
  longtarget[sizeof(longtarget) - 1] = '\0';

  assert_int_equal(metadata_readmarker_set("ann", "#a", "1700000001.000"), 0);
  put_raw("readmarkers", "ann", "#b", longts, sizeof(longts) - 1);
  assert_int_equal(metadata_readmarker_set("ann", "#c", "1700000003.000"), 0);
  put_raw("readmarkers", "ann", longtarget, "1700000004.000", 14);
  assert_int_equal(metadata_readmarker_set("anna", "#a", "1700000009.000"), 0);
}

/** A row that is no marker is handed over all the same, with no target
 * and no timestamp, where it sorts: the walk's caller bounds the walk by
 * counting what it is handed, and a row passed over in silence was a row
 * read that no bound saw. */
static void the_marker_walk_hands_over_a_row_it_cannot_read(void **state)
{
  markers_with_unreadable_rows();
  n_walked = 0;
  walk_stop_at = 0;
  assert_int_equal(metadata_readmarker_foreach("ann", marker_walk_cb, NULL), 4);
  assert_int_equal(n_walked, 4);
  assert_string_equal(walked[0].target, "#a");
  assert_string_equal(walked[0].ts, "1700000001.000");
  assert_int_equal(walked[1].unreadable, 1);
  assert_string_equal(walked[2].target, "#c");
  assert_string_equal(walked[2].ts, "1700000003.000");
  assert_int_equal(walked[3].unreadable, 1);
}

/** Set @a target's marker and check what is stored after. */
static void set_marker(const char *target, const char *ts, int rc,
                       const char *after)
{
  char got[32] = "";

  assert_int_equal(metadata_readmarker_set("ann", target, ts), rc);
  if (after) {
    assert_int_equal(metadata_readmarker_get("ann", target, got), 0);
    assert_string_equal(got, after);
  } else
    assert_int_equal(metadata_readmarker_get("ann", target, got), 1);
}

/** A marker moves to a later time and no other, by the number: one from
 * 1970 gives way to one from now, and does not displace it. */
static void a_marker_moves_forward_by_number(void **state)
{
  (void)state;
  set_marker("#a", "9.000", 0, "9.000");
  set_marker("#a", "1699999999.500", 0, "1699999999.500");
  set_marker("#a", "9.000", 1, "1699999999.500");
  set_marker("#a", "1699999999.500", 1, "1699999999.500");
  set_marker("#a", "1699999999.501", 0, "1699999999.501");
}

/** What is no marker is not stored, over a marker or where there is
 * none. */
static void a_timestamp_that_is_no_marker_is_not_stored(void **state)
{
  (void)state;
  set_marker("#a", "1699999999.000", 0, "1699999999.000");
  set_marker("#a", "zzz", -1, "1699999999.000");
  set_marker("#a", "1700000121.000", -1, "1699999999.000");
  set_marker("#none", "zzz", -1, NULL);
}

/** A row that is no marker, from a build that stored one, reads as no
 * marker and gives way to the next one set. */
static void a_stored_row_that_is_no_marker_gives_way(void **state)
{
  static const char *const rows[] = {
    "", "zzz", "99999999999999999999999999999999999999.000",
    "9999999999.000",
  };
  char target[8], got[32];
  unsigned int i;

  (void)state;
  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    snprintf(target, sizeof(target), "#r%u", i);
    put_raw("readmarkers", "ann", target, rows[i], strlen(rows[i]));
    assert_int_equal(metadata_readmarker_get("ann", target, got), 1);
    set_marker(target, "1699999999.000", 0, "1699999999.000");
  }
  /* What follows a NUL counts too. */
  put_raw("readmarkers", "ann", "#nul", "1699999999.000\0junk", 19);
  assert_int_equal(metadata_readmarker_get("ann", "#nul", got), 1);
  set_marker("#nul", "9.000", 0, "9.000");
}

/** The walk stops when it is told to at such a row, as at any other. */
static void the_marker_walk_stops_at_a_row_it_cannot_read(void **state)
{
  markers_with_unreadable_rows();
  n_walked = 0;
  walk_stop_at = 2;
  assert_int_equal(metadata_readmarker_foreach("ann", marker_walk_cb, NULL), 2);
  assert_int_equal(n_walked, 2);
  assert_string_equal(walked[0].target, "#a");
  assert_int_equal(walked[1].unreadable, 1);
}

/* ------------------------------------------------------------------ */
/* How many markers an account keeps (METADATA_READMARKER_MAX)         */
/* ------------------------------------------------------------------ */

#define MARKER_T0 1690000000u

/** Set @a account's marker on #<n> to MARKER_T0 + @a age. */
static int numbered_marker(const char *account, unsigned int n, unsigned int age)
{
  char target[16], ts[32];

  snprintf(target, sizeof(target), "#%u", n);
  snprintf(ts, sizeof(ts), "%u.000", MARKER_T0 + age);
  return metadata_readmarker_set(account, target, ts);
}

static int has_marker(const char *account, unsigned int n)
{
  char target[16], got[32];

  snprintf(target, sizeof(target), "#%u", n);
  return metadata_readmarker_get(account, target, got) == 0;
}

static int count_marker_cb(const char *target, const char *ts, void *arg)
{
  (void)target; (void)ts; (void)arg;
  return 0;
}

static int markers_of(const char *account)
{
  return metadata_readmarker_foreach(account, count_marker_cb, NULL);
}

/** A full account keeps the newest, and other accounts lose nothing. */
static void a_full_account_keeps_the_newest_markers(void **state)
{
  unsigned int n;

  (void)state;
  assert_int_equal(numbered_marker("an", 1, 0), 0);
  assert_int_equal(numbered_marker("anna", 1, 0), 0);
  /* Newest first, so that the order they came in is not their age. */
  for (n = METADATA_READMARKER_MAX; n > 0; n--)
    assert_int_equal(numbered_marker("ann", n, n), 0);
  assert_int_equal(markers_of("ann"), METADATA_READMARKER_MAX);

  /* A newer one takes the oldest one's place. */
  assert_int_equal(numbered_marker("Ann", 5000, 5000), 0);
  assert_true(has_marker("ann", 5000));
  assert_false(has_marker("ann", 1));
  assert_true(has_marker("ann", 2));

  /* One older than the oldest is not kept. */
  assert_int_equal(numbered_marker("ann", 5001, 1), 2);
  assert_false(has_marker("ann", 5001));
  assert_true(has_marker("ann", 2));

  /* Moving a marker it has takes no room. */
  assert_int_equal(numbered_marker("ann", 3, 5002), 0);
  assert_true(has_marker("ann", 2));
  assert_int_equal(markers_of("ann"), METADATA_READMARKER_MAX);

  assert_int_equal(markers_of("an"), 1);
  assert_int_equal(markers_of("anna"), 1);
}

/** Of markers with one timestamp the same ones stay whatever order they
 * come in. */
static void markers_of_one_age_have_an_order(void **state)
{
  static const char *const accounts[] = { "ann", "bob" };
  unsigned int n, i;

  (void)state;
  for (i = 0; i < 2; i++)
    for (n = 1; n < METADATA_READMARKER_MAX; n++)
      assert_int_equal(numbered_marker(accounts[i], n, n), 0);
  assert_int_equal(numbered_marker("ann", 5000, 0), 0);
  assert_int_equal(numbered_marker("ann", 5001, 0), 0);
  assert_int_equal(numbered_marker("bob", 5001, 0), 0);
  assert_int_equal(numbered_marker("bob", 5000, 0), 2);
  for (i = 0; i < 2; i++) {
    assert_false(has_marker(accounts[i], 5000));
    assert_true(has_marker(accounts[i], 5001));
    assert_int_equal(markers_of(accounts[i]), METADATA_READMARKER_MAX);
  }
}

/** An account with more, from before the bound, grows no further, and the
 * rows that are no marker go first. */
static void an_account_with_too_many_markers_does_not_grow(void **state)
{
  char key[16], ts[32];
  unsigned int n;

  (void)state;
  for (n = 1; n <= METADATA_READMARKER_MAX + 1; n++) {
    snprintf(key, sizeof(key), "#%u", n);
    snprintf(ts, sizeof(ts), "%u.000", MARKER_T0 + n);
    put_raw("readmarkers", "ann", key, ts, strlen(ts));
  }
  put_raw("readmarkers", "ann", "#text", "zzz", 3);

  assert_int_equal(numbered_marker("ann", 5000, 5000), 0);
  assert_int_equal(metadata_readmarker_get("ann", "#text", ts), 1);
  assert_int_equal(numbered_marker("ann", 5001, 5001), 0);
  assert_false(has_marker("ann", 1));
  assert_int_equal(markers_of("ann"), METADATA_READMARKER_MAX + 2);
}

/* ------------------------------------------------------------------ */
/* metadata_account_purge_expired                                      */
/* ------------------------------------------------------------------ */

/** The tombstones go by METADATA_TOMBSTONE_TTL alone: with the cache
 * expiry off (METADATA_CACHE_TTL 0) an old one -- the CLEAR floor too --
 * is still purged, a young one kept. */
static void tombstones_are_purged_with_the_cache_expiry_off(void **state)
{
  struct db_cf *clock = cf_named("metadata_clock");

  cache_ttl = 0;
  tombstone_ttl = 3600;
  put_clock("hal", "avatar", (uint64_t)(CurrentTime - 7200) * 1000, 1);
  put_clock("hal", "$cleared", (uint64_t)(CurrentTime - 7200) * 1000, 1);
  put_clock("hal", "url", (uint64_t)(CurrentTime - 60) * 1000, 1);
  put_clock("hal", "bio", (uint64_t)(CurrentTime - 7200) * 1000, 0);  /* live */
  assert_int_equal(fake_db_rows(clock), 4);
  assert_int_equal(metadata_account_purge_expired(), 2);
  assert_int_equal(fake_db_rows(clock), 2);
}

/** METADATA_TOMBSTONE_TTL 0 keeps them all, whatever the cache expiry. */
static void tombstone_ttl_0_keeps_them(void **state)
{
  struct db_cf *clock = cf_named("metadata_clock");

  cache_ttl = 100;
  tombstone_ttl = 0;
  put_clock("ida", "avatar", 1000, 1);
  assert_int_equal(metadata_account_purge_expired(), 0);
  assert_int_equal(fake_db_rows(clock), 1);
}

/** The cache rows go by METADATA_CACHE_TTL alone. */
static void cache_rows_go_by_the_cache_ttl(void **state)
{
  struct db_cf *md = cf_named("metadata");

  put_value("jay", "old", "T1000|x");
  put_value("jay", "perm", "T0|x");
  cache_ttl = 0;
  tombstone_ttl = 3600;
  assert_int_equal(metadata_account_purge_expired(), 0);
  assert_int_equal(fake_db_rows(md), 2);
  cache_ttl = 100;
  assert_int_equal(metadata_account_purge_expired(), 1);
  assert_int_equal(fake_db_rows(md), 1);
}

/* ------------------------------------------------------------------ */
/* STALE_AFTER: the tombstones and the floor live at least the limit    */
/* ------------------------------------------------------------------ */

#define DAY 86400

/** A tombstone younger than the limit is kept, though older than a
 * shorter METADATA_TOMBSTONE_TTL; one older than both is purged. */
static void a_tombstone_lives_at_least_the_limit(void **state)
{
  struct db_cf *clock = cf_named("metadata_clock");

  tombstone_ttl = 3600;
  stale_after = 14 * DAY;
  put_clock("kim", "avatar", (uint64_t)(CurrentTime - 7200) * 1000, 1);
  put_clock("kim", "url", (uint64_t)(CurrentTime - 13 * DAY) * 1000, 1);
  put_clock("kim", "$cleared", (uint64_t)(CurrentTime - 13 * DAY) * 1000, 1);
  put_clock("kim", "bio", (uint64_t)(CurrentTime - 15 * DAY) * 1000, 1);
  put_clock("kim", "$x", (uint64_t)(CurrentTime - 15 * DAY) * 1000, 1);
  assert_int_equal(metadata_account_purge_expired(), 2);
  assert_int_equal(fake_db_rows(clock), 3);
}

/** A METADATA_TOMBSTONE_TTL longer than the limit is kept as it is. */
static void a_longer_tombstone_ttl_is_kept(void **state)
{
  struct db_cf *clock = cf_named("metadata_clock");

  tombstone_ttl = 30 * DAY;
  stale_after = 14 * DAY;
  put_clock("lee", "avatar", (uint64_t)(CurrentTime - 20 * DAY) * 1000, 1);
  put_clock("lee", "url", (uint64_t)(CurrentTime - 31 * DAY) * 1000, 1);
  assert_int_equal(metadata_account_purge_expired(), 1);
  assert_int_equal(fake_db_rows(clock), 1);
}

/** METADATA_TOMBSTONE_TTL 0 still keeps them all, whatever the limit. */
static void tombstone_ttl_0_keeps_them_past_the_limit(void **state)
{
  struct db_cf *clock = cf_named("metadata_clock");

  tombstone_ttl = 0;
  stale_after = 60;
  put_clock("max", "avatar", (uint64_t)(CurrentTime - 100 * DAY) * 1000, 1);
  assert_int_equal(metadata_account_purge_expired(), 0);
  assert_int_equal(fake_db_rows(clock), 1);
}

/** A limit set below a minute is read as a minute. */
static void a_limit_below_a_minute_is_a_minute(void **state)
{
  struct db_cf *clock = cf_named("metadata_clock");

  tombstone_ttl = 1;
  stale_after = 1;
  put_clock("ned", "avatar", (uint64_t)(CurrentTime - 30) * 1000, 1);
  put_clock("ned", "url", (uint64_t)(CurrentTime - 61) * 1000, 1);
  assert_int_equal(metadata_account_purge_expired(), 1);
  assert_int_equal(fake_db_rows(clock), 1);
}

/** The CLEAR floor is in force for as long as its tombstone lives: past a
 * shorter METADATA_TOMBSTONE_TTL while younger than the limit, and it
 * still turns an older live write into a deletion; past both, neither. */
static void the_clear_floor_lives_at_least_the_limit(void **state)
{
  struct md_stamp floor;
  struct md_version in;

  tombstone_ttl = 3600;
  stale_after = 14 * DAY;
  put_clock("oz", "$cleared", (uint64_t)(CurrentTime - 13 * DAY) * 1000, 1);
  assert_true(metadata_account_floor_in_force("oz"));
  memset(&in, 0, sizeof(in));
  in.st.ms = (uint64_t)(CurrentTime - 20 * DAY) * 1000;
  in.st.node = 2;
  assert_true(metadata_floor_converts("oz", "avatar", &in, &floor));

  put_clock("pat", "$cleared", (uint64_t)(CurrentTime - 15 * DAY) * 1000, 1);
  assert_false(metadata_account_floor_in_force("pat"));
  assert_false(metadata_floor_converts("pat", "avatar", &in, &floor));

  /* METADATA_TOMBSTONE_TTL 0: for ever. */
  tombstone_ttl = 0;
  assert_true(metadata_account_floor_in_force("pat"));
}

/** A stamped row of @a account through the store's own write. */
static void put_row(const char *account, const char *key, uint64_t ms,
                    const char *value)
{
  struct md_stamp st;

  memset(&st, 0, sizeof(st));
  st.ms = ms;
  st.node = 1;
  assert_int_equal(metadata_account_put_versioned(account, key, value,
                                                  METADATA_VIS_PUBLIC, &st), 0);
}

struct sweep_walk {
  int live, tombstones, live_after_tombstone;
  char seen[8][40];
};

static int sweep_walk_cb(const char *key, const struct md_version *v,
                         void *arg)
{
  struct sweep_walk *w = arg;

  if (v->tombstone) {
    w->tombstones++;
    return 0;
  }
  if (w->tombstones)
    w->live_after_tombstone++;
  if (w->live < 8)
    snprintf(w->seen[w->live], sizeof(w->seen[0]), "%s", key);
  w->live++;
  return 0;
}

/** M4 review: what the floor's sweep (mdsync_floor_sweep()) reads from the
 * real store.  The walk gives every live row before any tombstone, keys
 * interleaved or not, so stopping at the first tombstone misses no live
 * row; of the live rows, one older than the floor by more than the margin
 * is converted, one inside the margin is kept, and a server-managed key
 * is kept whatever its age. */
static void the_sweep_reads_every_live_row_first(void **state)
{
  struct sweep_walk w;
  struct md_version in;
  struct md_stamp floor, fl;
  uint64_t now = (uint64_t)CurrentTime * 1000;

  put_row("sw", "a", now - 120000, "old");
  put_row("sw", "b", now - 200000, NULL);                /* a tombstone */
  put_row("sw", "c", now - 10000, "recent");
  put_row("sw", "d", now - 300000, NULL);
  put_row("sw", "draft/persistence/x", now - 600000, "on");
  memset(&fl, 0, sizeof(fl));
  fl.ms = now;
  fl.node = 2;
  assert_int_equal(metadata_account_floor_raise("sw", &fl), 1);

  memset(&w, 0, sizeof(w));
  assert_true(metadata_account_foreach_version("sw", sweep_walk_cb, &w) > 0);
  assert_int_equal(w.live, 3);
  assert_int_equal(w.live_after_tombstone, 0);
  assert_true(w.tombstones >= 2);                       /* b, d, the floor */

  memset(&in, 0, sizeof(in));
  in.st.node = 1;
  in.st.ms = now - 120000;
  assert_true(metadata_floor_converts("sw", "a", &in, &floor));
  assert_true(floor.ms == now);
  in.st.ms = now - 10000;                               /* inside the margin */
  assert_false(metadata_floor_converts("sw", "c", &in, &floor));
  in.st.ms = now - 600000;
  assert_false(metadata_floor_converts("sw", "draft/persistence/x", &in,
                                       &floor));
}

/** M4 review: a floor past its life here is neither sent nor taken
 * (metadata_floor_alive(), the tombstones' life, at least STALE_AFTER). */
static void a_floor_is_alive_while_its_tombstone_lives(void **state)
{
  struct md_stamp st;

  memset(&st, 0, sizeof(st));
  tombstone_ttl = 3600;
  stale_after = 14 * DAY;
  st.ms = (uint64_t)(CurrentTime - 13 * DAY) * 1000;
  assert_true(metadata_floor_alive(&st));
  st.ms = (uint64_t)(CurrentTime - 15 * DAY) * 1000;
  assert_false(metadata_floor_alive(&st));
  tombstone_ttl = 0;                                    /* for ever */
  assert_true(metadata_floor_alive(&st));
}

/* ------------------------------------------------------------------ */
/* metadata_clock_seed: the clock starts past what the store holds      */
/* ------------------------------------------------------------------ */

/** Rows stamped ahead of the wall clock (a peer's clock this server had
 * adopted before it restarted): a stamp minted after the seed sorts after
 * every one of them -- the newest is a tombstone of another account, and
 * a channel's clock row lives in the same column family. */
static void the_clock_starts_past_every_stored_stamp(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct md_stamp a = { now + 10000, 3, 9 };
  struct md_stamp newest = { now + 30000, 7, 9 };
  struct md_stamp chan = { now + 20000, 0, 9 };
  struct md_stamp st;

  hlc_init(5);
  put_clock_st("ann", "avatar", &a, 0);
  put_clock_st("bob", "url", &newest, 1);
  put_clock_st("#chan", "topicx", &chan, 0);
  st = metadata_stamp_now();
  assert_true(md_stamp_cmp(&st, &newest) < 0);   /* the bug: below it */

  assert_int_equal(metadata_clock_seed(), 0);
  st = metadata_stamp_now();
  assert_true(md_stamp_cmp(&st, &newest) > 0);
  assert_int_equal(st.node, 5);
}

/** A stamp further ahead than HLC_MAX_FORWARD_MS (a store written under
 * a wrong clock) leaves the clock where it is, as a peer's reading of it
 * would (M5 fix round: a write to that row is stamped past it). */
static void the_seed_is_bounded_like_a_peer(void **state)
{
  uint64_t before = hlc_wall_clock_ms(), after;
  struct md_stamp far = { before + 3600000, 0, 9 };
  struct md_stamp st;

  max_forward = 60000;
  hlc_init(5);
  put_clock_st("cat", "bio", &far, 0);
  assert_int_equal(metadata_clock_seed(), 0);
  st = metadata_stamp_now();
  after = hlc_wall_clock_ms();
  assert_true(st.ms >= before);
  assert_true(st.ms <= after);
}

/** A row taken from a peer between one and two bounds ahead
 * (md_row_from_future()) and stored: a restart while it is still past the
 * bound leaves the clock at the wall clock, not a full bound ahead; the
 * newest stamp within the bound still moves it.  A write to the far row
 * is stamped past it. */
static void a_restart_does_not_jump_to_a_far_row(void **state)
{
  uint64_t before = hlc_wall_clock_ms(), after;
  struct md_stamp far = { before + 90000, 2, 9 };
  struct md_stamp near = { before + 20000, 1, 9 };
  struct md_stamp st;

  max_forward = 60000;
  hlc_init(5);
  put_clock_st("cal", "bio", &far, 0);
  assert_int_equal(metadata_clock_seed(), 0);
  st = metadata_stamp_now();
  after = hlc_wall_clock_ms();
  assert_true(st.ms >= before && st.ms <= after);

  put_clock_st("cal", "url", &near, 0);
  assert_int_equal(metadata_clock_seed(), 0);
  st = metadata_stamp_now();
  assert_true(md_stamp_cmp(&st, &near) > 0);
  assert_true(st.ms < far.ms);

  st = metadata_stamp_now();
  assert_int_equal(metadata_account_stamp_past("cal", "bio", &st), 0);
  assert_true(md_stamp_cmp(&st, &far) > 0);
}

/** A clock row that does not decode is passed over; the rest still
 * count. */
static void bad_rows_are_passed_over(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct md_stamp ok = { now + 5000, 1, 9 };
  struct md_stamp st;

  hlc_init(5);
  put_raw("metadata_clock", "dan", "bad", "Lx.y.z", 6);
  put_raw("metadata_clock", "dan", "worse", "", 0);
  put_clock_st("dan", "avatar", &ok, 0);
  assert_int_equal(metadata_clock_seed(), 0);
  st = metadata_stamp_now();
  assert_true(md_stamp_cmp(&st, &ok) > 0);
}

/** A store whose stamps are all behind the wall clock leaves it be. */
static void old_rows_leave_the_clock_be(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct md_stamp old = { now - 5000, 0, 9 };
  struct md_stamp st;

  hlc_init(5);
  put_clock_st("eve", "avatar", &old, 0);
  assert_int_equal(metadata_clock_seed(), 0);
  st = metadata_stamp_now();
  assert_true(st.ms >= now);
  assert_true(st.ms <= hlc_wall_clock_ms());
}

/** No store: nothing to read, the clock is left alone. */
static void without_a_store_the_seed_does_nothing(void **state)
{
  metadata_lmdb_shutdown();
  assert_int_equal(metadata_clock_seed(), -1);
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/* ------------------------------------------------------------------ */
/* The key cap (owner, 2026-11-24): it is for a target's own keys;     */
/* mode keys, IRCv3 registry keys and server-managed keys stand apart  */
/* ------------------------------------------------------------------ */

static void the_key_classes(void **state)
{
  (void)state;
  assert_true(metadata_key_counts("custom", 0));
  assert_true(metadata_key_counts("avatar2", 0));
  assert_false(metadata_key_counts("avatar", 0));
  assert_false(metadata_key_counts("Display-Name", 0));
  assert_false(metadata_key_counts("pronouns", 0));
  assert_false(metadata_key_counts("umode.invisible", 0));
  assert_false(metadata_key_counts("chathistory.pm", 0));
  assert_false(metadata_key_counts("draft/persistence/hold", 0));
  assert_false(metadata_key_counts("draft/persistence/x", 1));
  /* A channel has its own registry list, and no modes in metadata. */
  assert_false(metadata_key_counts("avatar", 1));
  assert_false(metadata_key_counts("display-name", 1));
  assert_true(metadata_key_counts("pronouns", 1));
  assert_true(metadata_key_counts("umode.invisible", 1));
  assert_false(metadata_key_counts(NULL, 0));
}

static void the_cap_counts_an_accounts_own_keys(void **state)
{
  (void)state;
  put_value("gus", "custom1", "a");
  put_value("gus", "custom2", "a");
  put_value("gus", "avatar", "a");
  put_value("gus", "pronouns", "a");
  put_value("gus", "umode.invisible", "1");
  put_value("gus", "chathistory.pm", "0");
  put_value("gus", "draft/persistence/hold", "1");
  assert_int_equal(metadata_account_count_keys("gus", 20), 2);
}

static void a_channel_counts_by_the_channel_list(void **state)
{
  (void)state;
  put_value("#chan", "topicx", "a");
  put_value("#chan", "avatar", "a");
  put_value("#chan", "display-name", "a");
  put_value("#chan", "pronouns", "a");
  put_value("#chan", "umode.invisible", "1");
  assert_int_equal(metadata_account_count_keys("#chan", 20), 3);
}

/* The count stops past the caller's limit, not the cap's: a peer's rows are
 * held to the key ceiling (4x the cap), which a count stopped at the cap
 * could never reach. */
static void the_count_runs_to_the_callers_limit(void **state)
{
  char key[16];
  int i;

  (void)state;
  for (i = 0; i < 30; i++) {
    snprintf(key, sizeof(key), "k%02d", i);
    put_value("gus", key, "a");
  }
  assert_int_equal(metadata_account_count_keys("gus", 80), 30);
  assert_int_equal(metadata_account_count_keys("gus", 20), 21);
  assert_int_equal(metadata_account_count_keys("gus", 29), 30);
  assert_int_equal(metadata_account_count_keys("gus", -1), 1);
}

/* max-keys: "the maximum number of keys a client is allowed to set on its
 * own nickname" -- the cap (20 here) and every key outside it a client may
 * set on itself: 7 registry keys, 7 mode keys (draft/persistence/hold is
 * the server's). */
static void the_advertised_total(void **state)
{
  (void)state;
  assert_int_equal(metadata_max_keys_total(), 34);
}

/* ------------------------------------------------------------------ */
/* Whose cap a registering connection meets (split limits, Task A2):   */
/* an account's once SASL has succeeded, before registration applies   */
/* the login; until then an unauthenticated user's                     */
/* ------------------------------------------------------------------ */

/** A connection of ours still registering, not logged in. */
static struct Client *new_registering(void)
{
  struct Client *c = calloc(1, sizeof(*c));
  struct Connection *con = calloc(1, sizeof(*con));

  assert_non_null(c);
  assert_non_null(con);
  cli_connect(c) = con;
  con_client(con) = c;
  cli_status(c) = STAT_UNKNOWN;
  return c;
}

static void drop_registering(struct Client *c)
{
  metadata_prereg_free(c);
  free(cli_connect(c));
  free(c);
}

static void a_registering_connection_has_an_account_once_sasl_succeeded(void **state)
{
  struct Client *c = new_registering();

  (void)state;
  assert_int_equal(metadata_holder_of(c), MD_HOLDER_UNAUTH);
  strcpy(cli_saslaccount(c), "gus");
  SetSASLComplete(c);
  assert_int_equal(metadata_holder_of(c), MD_HOLDER_ACCOUNT);
  /* Registered, the login is what registration applied (the account it
   * carries), not a name left from the exchange. */
  cli_status(c) = STAT_USER;
  assert_int_equal(metadata_holder_of(c), MD_HOLDER_UNAUTH);
  drop_registering(c);
}

static void a_sasl_identity_without_the_completed_login_is_not_an_account(void **state)
{
  struct Client *c = new_registering();

  (void)state;
  /* The name is set while the exchange runs; registration applies it only
   * once the login is complete (auth_complete_sasl()). */
  strcpy(cli_saslaccount(c), "gus");
  assert_false(IsSASLComplete(c));
  assert_int_equal(metadata_holder_of(c), MD_HOLDER_UNAUTH);
  SetSASLComplete(c);
  assert_int_equal(metadata_holder_of(c), MD_HOLDER_ACCOUNT);
  drop_registering(c);
}

static void the_notes_kept_are_bounded_by_the_connections_cap_now(void **state)
{
  struct Client *c = new_registering();
  struct md_stamp st;
  char key[8];
  int i;

  (void)state;
  memset(&st, 0, sizeof(st));
  st.ms = 1;
  max_keys = 5;
  max_keys_unauth = 1;
  /* Not logged in: one key of its own; a registry key stands outside. */
  assert_int_equal(metadata_prereg_record(c, "k1", "v", 0, &st), 0);
  assert_int_equal(metadata_prereg_record(c, "k2", "v", 0, &st), -2);
  assert_int_equal(metadata_prereg_record(c, "avatar", "v", 0, &st), 0);
  /* SASL succeeded: the account's five. */
  strcpy(cli_saslaccount(c), "gus");
  SetSASLComplete(c);
  for (i = 2; i <= 5; i++) {
    snprintf(key, sizeof(key), "k%d", i);
    assert_int_equal(metadata_prereg_record(c, key, "v", 0, &st), 0);
  }
  assert_int_equal(metadata_prereg_record(c, "k6", "v", 0, &st), -2);
  drop_registering(c);
}

/** A peer's row is held to the ceiling of its target's holder: four
 * times that holder's own cap, never under 80, whatever the other
 * holders' caps are. */
static void each_holders_ceiling_is_four_times_its_cap_never_under_80(void **state)
{
  (void)state;
  max_keys = 500;
  max_keys_channel = 30;
  max_keys_unauth = 21;
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_ACCOUNT), 2000);
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_CHANNEL), 120);
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_UNAUTH), 84);

  /* Caps under 20 (0 among them): the floor, 80. */
  max_keys_channel = 1;
  max_keys_unauth = 0;
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_ACCOUNT), 2000);
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_CHANNEL), 80);
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_UNAUTH), 80);

  max_keys = 19;
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_ACCOUNT), 80);

  /* -1 follows METADATA_MAX_KEYS, the ceiling with it. */
  max_keys = 100;
  max_keys_channel = -1;
  max_keys_unauth = -1;
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_CHANNEL), 400);
  assert_int_equal(metadata_key_ceiling(MD_HOLDER_UNAUTH), 400);
}

/* ------------------------------------------------------------------ */
/* Channel metadata, LWW-stamped (audit 2026-11-23 item 1; owner's     */
/* rulings 2026-11-24): the account rule, in memory for every channel, */
/* in the store too for a +R one                                       */
/* ------------------------------------------------------------------ */

static struct Channel *new_chan(const char *name, int registered)
{
  struct Channel *c = calloc(1, sizeof(*c) + strlen(name));

  assert_non_null(c);
  strcpy(c->chname, name);
  if (registered)
    c->mode.mode |= MODE_REGISTERED;
  return c;
}

static void drop_chan(struct Channel *c)
{
  metadata_free_channel(c);
  free(c);
}

/** @a secs before CurrentTime, in stamp milliseconds. */
static uint64_t ago(int secs)
{
  return ((uint64_t)CurrentTime - secs) * 1000;
}

static struct md_version live_at(uint64_t ms, const char *value)
{
  struct md_version v;

  memset(&v, 0, sizeof(v));
  v.st.ms = ms;
  v.st.node = 7;
  v.vis = METADATA_VIS_PUBLIC;
  v.value = value;
  v.vlen = strlen(value);
  return v;
}

static struct md_version dead_at(uint64_t ms)
{
  struct md_version v;

  memset(&v, 0, sizeof(v));
  v.st.ms = ms;
  v.st.node = 7;
  v.tombstone = 1;
  return v;
}

static const char *chan_value(struct Channel *c, const char *key)
{
  struct MetadataEntry *e;

  for (e = c->metadata; e; e = e->next)
    if (!strcmp(e->key, key))
      return e->value;
  return NULL;
}

static void a_newer_channel_row_wins(void **state)
{
  struct Channel *c = new_chan("#lww", 0);
  struct md_version v;
  int ov;

  (void)state;
  v = live_at(ago(100), "a");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_string_equal(chan_value(c, "k"), "a");
  v = live_at(ago(200), "b");                  /* older: kept */
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);
  assert_string_equal(chan_value(c, "k"), "a");
  v = live_at(ago(50), "c");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_string_equal(chan_value(c, "k"), "c");
  v = live_at(ago(40), "c");                   /* newer, same value */
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 2);
  drop_chan(c);
}

/* M5: a row taken from a peer whose clock runs ahead of ours, beyond what
 * our HLC adopts, does not make a local write lose: the write is stamped
 * past it, on a channel and on an account. */
static void a_local_write_beats_a_row_from_a_fast_peer(void **state)
{
  struct Channel *c = new_chan("#fast", 0);
  struct md_version v, out;
  char buf[METADATA_VALUE_LEN];
  uint64_t ahead = hlc_wall_clock_ms() + 110000;
  struct md_stamp far = { ahead, 4, 9 }, st;
  int ov;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  v = live_at(0, "peer");
  v.st = far;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  /* taken, but past what the HLC adopts: the clock stayed put */
  assert_true(metadata_stamp_now().ms < far.ms);
  assert_int_equal(metadata_channel_write(c, "k", "mine", 0, &out), 1);
  assert_string_equal(chan_value(c, "k"), "mine");
  assert_true(md_stamp_cmp(&out.st, &far) > 0);
  assert_int_equal(out.st.node, 5);
  drop_chan(c);

  assert_int_equal(metadata_account_put_versioned("fay", "bio", "peer", 0,
                                                  &far), 0);
  /* The caller's one stamp, moved past the row; nothing minted. */
  st.ms = 1000;
  st.logical = 0;
  st.node = 5;
  assert_int_equal(metadata_account_stamp_past("fay", "bio", &st), 0);
  assert_true(st.ms == far.ms && st.logical == far.logical + 1
              && st.node == 5);
  assert_int_equal(metadata_account_set("fay", "bio", "mine", 0), 0);
  assert_int_equal(metadata_account_get_version("fay", "bio", &out, buf,
                                                sizeof(buf)), 0);
  assert_true(md_stamp_cmp(&out.st, &far) > 0);
  /* a row we have none of: left as it is */
  st.ms = 1000;
  st.logical = 0;
  assert_int_equal(metadata_account_stamp_past("fay", "other", &st), 0);
  assert_true(st.ms == 1000 && st.logical == 0 && st.node == 5);
}

/* M5 fix round 6: a clock row that does not decode says nothing a write
 * must beat.  It no longer leaves the key unwritable for good: a write
 * replaces it, and so does a wipe.  A failed read still refuses (not
 * reachable here). */
static void an_undecodable_clock_does_not_pin_the_key(void **state)
{
  struct md_version out;
  char buf[METADATA_VALUE_LEN];
  struct md_stamp st = { 1000, 0, 5 };

  (void)state;
  hlc_init(5);
  put_raw("metadata_clock", "gus", "bio", "Lx.y.z", 6);
  assert_int_equal(metadata_account_stamp_past("gus", "bio", &st), 0);
  assert_true(st.ms == 1000 && st.logical == 0);
  assert_int_equal(metadata_account_set("gus", "bio", "mine", 0), 0);
  assert_int_equal(metadata_account_get_version("gus", "bio", &out, buf,
                                                sizeof(buf)), 0);
  assert_string_equal(out.value, "mine");
  assert_int_equal(out.st.node, 5);

  put_raw("metadata_clock", "gus", "url", "Lx.y.z", 6);
  put_value("gus", "url", "T0|*:old");
  assert_int_equal(metadata_account_clear("gus"), 0);
  assert_int_equal(metadata_account_get_version("gus", "url", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
}

/* M5 fix round: the deauth / -R wipe stamps each key's tombstone past
 * that key's own row, not one bare stamp for all: a far row's tombstone
 * beats it, and a near row's is not lent the far one's time. */
static void a_wipe_stamps_each_key_past_its_own_row(void **state)
{
  struct md_version out;
  char buf[METADATA_VALUE_LEN];
  struct md_stamp far = { hlc_wall_clock_ms() + 110000, 4, 9 };
  struct md_stamp near = { hlc_wall_clock_ms() - 1000, 0, 9 };

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  assert_int_equal(metadata_account_put_versioned("ivy", "bio", "far", 0, &far), 0);
  assert_int_equal(metadata_account_put_versioned("ivy", "url", "near", 0, &near), 0);
  assert_int_equal(metadata_account_clear("ivy"), 0);
  assert_int_equal(metadata_account_get_version("ivy", "bio", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
  assert_true(md_stamp_cmp(&out.st, &far) > 0);
  assert_int_equal(metadata_account_get_version("ivy", "url", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
  assert_true(md_stamp_cmp(&out.st, &near) > 0);
  assert_true(out.st.ms < far.ms);
}

/* A write made after the -R wipe of a row from a fast peer survives a
 * later +R: the wipe's tombstone, moved past that row, is ahead of this
 * server's clock and stays in the store, and the write to the channel no
 * longer registered is stamped past it (metadata_channel_write()). */
static void a_write_after_a_wipe_survives_the_next_registration(void **state)
{
  struct Channel *c = new_chan("#rr", 1);
  struct md_version v, out;
  struct md_stamp far = { hlc_wall_clock_ms() + 110000, 4, 9 };
  char buf[METADATA_VALUE_LEN];
  int ov;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  v = live_at(0, "peer");
  v.st = far;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_int_equal(metadata_account_clear("#rr"), 0);    /* -R */
  assert_int_equal(metadata_account_get_version("#rr", "k", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
  assert_true(md_stamp_cmp(&out.st, &far) > 0);   /* beats the fast peer's row */
  assert_int_equal(out.st.node, 5);
  c->mode.mode &= ~MODE_REGISTERED;
  metadata_channel_memory_del(c, "k");
  assert_null(c->metadata_dead);           /* nothing a burst would carry */
  assert_int_equal(metadata_channel_write(c, "k", "mine", 0, &out), 1);
  c->mode.mode |= MODE_REGISTERED;                       /* +R */
  metadata_channel_load(c);
  assert_string_equal(chan_value(c, "k"), "mine");
  drop_chan(c);
}

/* The -R wipe's tombstone is stamped from this server's clock at the -R,
 * under its own node, whatever the row's age: it is not purged at once
 * for an old row, and every version of the key written before the -R
 * loses to it at the next +R -- the stale copy of a server that missed
 * the -R, and one written on a split server seconds before it. */
static void a_row_written_before_the_wipe_loses_at_the_next_registration(void **state)
{
  struct Channel *c = new_chan("#rs", 1);
  struct md_version v, out;
  uint64_t wall = hlc_wall_clock_ms();
  struct md_stamp row = { wall - 60ULL * 86400 * 1000, 3, 9 };
  char buf[METADATA_VALUE_LEN];
  time_t saved = CurrentTime;
  int ov;

  (void)state;
  CurrentTime = (time_t)(wall / 1000);      /* the purge's clock, the HLC's */
  tombstone_ttl = 30 * 86400;
  max_forward = 60000;
  hlc_init(5);
  v = live_at(0, "old");
  v.st = row;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_int_equal(metadata_account_clear("#rs"), 0);    /* -R */
  assert_true(metadata_account_purge_expired() >= 0);
  assert_int_equal(metadata_account_get_version("#rs", "k", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
  assert_int_equal(out.st.node, 5);
  assert_true(out.st.ms >= wall);
  c->mode.mode &= ~MODE_REGISTERED;
  metadata_channel_memory_del(c, "k");
  c->mode.mode |= MODE_REGISTERED;                       /* +R */
  metadata_channel_load(c);
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);  /* stale */
  v = live_at(0, "split");                  /* written 5 s before the -R */
  v.st.ms = wall - 5000;
  v.st.node = 7;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);
  assert_null(chan_value(c, "k"));
  drop_chan(c);
  CurrentTime = saved;
}

/* A row stored before stamps (no clock) gets its tombstone at the wipe
 * too, so a server that missed the -R cannot bring it back at the next
 * +R. */
static void a_row_with_no_clock_is_wiped_with_a_tombstone(void **state)
{
  struct Channel *c = new_chan("#rn", 1);
  struct md_version v, out;
  char buf[METADATA_VALUE_LEN];
  int ov;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  put_value("#rn", "k", "T0|P:old");
  assert_int_equal(metadata_account_clear("#rn"), 0);    /* -R */
  assert_int_equal(metadata_account_get_version("#rn", "k", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
  c->mode.mode &= ~MODE_REGISTERED;
  c->mode.mode |= MODE_REGISTERED;                       /* +R */
  metadata_channel_load(c);
  assert_int_equal(out.st.node, 5);
  assert_true(out.st.ms > 0);
  assert_non_null(c->metadata_dead);        /* loaded, so a burst carries it */
  assert_string_equal(c->metadata_dead->key, "k");
  memset(&v, 0, sizeof(v));                 /* the stale copy, at 0.0.0 */
  v.value = "old";
  v.vlen = 3;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);
  assert_null(chan_value(c, "k"));
  drop_chan(c);
}

/* M5 Codex v5, then fix round 6: a write to a channel no longer
 * registered is stamped past its store clock, and one whose clock cannot
 * be read (a failed read, not reachable here) is refused.  A clock row
 * that does not decode says nothing to beat: refusing would leave the key
 * unwritable for good, so the write goes ahead under its own stamp. */
static void a_write_over_an_undecodable_clock_goes_ahead(void **state)
{
  struct Channel *c = new_chan("#ru", 0);
  struct md_version out;

  (void)state;
  hlc_init(5);
  put_raw("metadata_clock", "#ru", "k", "garbage", 7);
  assert_int_equal(metadata_channel_write(c, "k", "new", 0, &out), 1);
  assert_string_equal(chan_value(c, "k"), "new");
  assert_int_equal(out.st.node, 5);
  assert_int_equal(metadata_channel_write(c, "j", "new", 0, &out), 1);
  drop_chan(c);
}

/* A +R channel's key whose store clock does not decode (a tombstone's:
 * with no value row nothing of it is in memory, so the store is asked):
 * it says nothing to beat and is read as no clock, as a channel no longer
 * registered and an account read it.  A write here and a peer's row both
 * replace it; each used to be refused for good. */
static void a_registered_channels_undecodable_clock_does_not_pin_the_key(void **state)
{
  struct Channel *c = new_chan("#rb", 1);
  struct md_version v, out;
  char buf[METADATA_VALUE_LEN];
  int ov;

  (void)state;
  hlc_init(5);
  put_raw("metadata_clock", "#rb", "k", "Dx.y.z", 6);
  assert_int_equal(metadata_channel_write(c, "k", "new", 0, &out), 1);
  assert_string_equal(chan_value(c, "k"), "new");
  assert_int_equal(out.st.node, 5);
  assert_int_equal(metadata_account_get_version("#rb", "k", &out, buf,
                                                sizeof(buf)), 0);
  assert_string_equal(buf, "new");            /* the store's clock is good again */

  put_raw("metadata_clock", "#rb", "j", "garbage", 7);
  v = live_at(ago(10), "peer");
  assert_int_equal(metadata_channel_merge(c, "j", &v, &ov), 1);
  assert_string_equal(chan_value(c, "j"), "peer");
  assert_int_equal(metadata_account_get_version("#rb", "j", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(md_stamp_cmp(&out.st, &v.st), 0);
  drop_chan(c);
}

/* M5 fix round 2: with the forward bound 0 a row at the edge is taken,
 * but the clock stops short of it, so the next stamp made here is still
 * one every peer takes; a write to that row is stamped past it. */
static void a_row_at_the_edge_does_not_take_the_clock_past_it(void **state)
{
  struct Channel *c = new_chan("#edge", 1);
  struct md_version v, out;
  struct md_stamp edge = { MD_STAMP_MS_MAX, UINT16_MAX - 3, 9 }, now;
  int ov;

  (void)state;
  max_forward = 0;
  hlc_init(5);
  v = live_at(0, "peer");
  v.st = edge;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  now = metadata_stamp_now();
  assert_true(now.ms < MD_STAMP_MS_MAX);
  assert_int_equal(metadata_channel_write(c, "k", "mine", 0, &out), 1);
  assert_int_equal(out.st.ms, MD_STAMP_MS_MAX);
  assert_int_equal(out.st.logical, UINT16_MAX - 2);
  /* That is the last stamp a peer takes: a second write would be one
   * every peer refuses, and is not made. */
  assert_int_equal(metadata_channel_write(c, "k", "again", 0, &out), -1);
  assert_string_equal(chan_value(c, "k"), "mine");
  drop_chan(c);

  assert_int_equal(metadata_account_merge("kim", "bio", &v), 1);
  now = metadata_stamp_now();
  assert_true(now.ms < MD_STAMP_MS_MAX);
}

/* A stamp taken from a peer outside a merge (a CLEAR floor) moves the
 * clock as a taken row's does: past it when it is within the forward
 * bound, not at all when it is further ahead, and with the bound 0 never
 * nearer the top of the stamp range than a day. */
static void a_taken_stamp_moves_the_clock_as_a_rows_does(void **state)
{
  uint64_t wall = hlc_wall_clock_ms();
  struct md_stamp near = { wall + 30000, 2, 9 };
  struct md_stamp far = { wall + 90000, 0, 9 };
  struct md_stamp edge = { MD_STAMP_MS_MAX - 1000, 0, 9 };
  struct md_stamp now;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  metadata_clock_adopt(&far);                 /* past the bound: refused */
  now = metadata_stamp_now();
  assert_true(now.ms < wall + 30000);
  metadata_clock_adopt(&near);
  now = metadata_stamp_now();
  assert_true(md_stamp_cmp(&now, &near) > 0);
  assert_true(now.ms < far.ms);
  assert_int_equal(now.node, 5);

  max_forward = 0;                            /* unbounded */
  hlc_init(5);
  metadata_clock_adopt(&edge);
  now = metadata_stamp_now();
  assert_true(now.ms > wall + 86400000ULL);   /* it moved ... */
  assert_true(now.ms + 86400000ULL <= MD_STAMP_MS_MAX + 1000);  /* ... a day short */
  hlc_init(5);
}

/* M5 fix round 2: a write to a logged-in client the store refuses (its
 * row at the last stamp) leaves its memory as it was.  (Memory itself is
 * not reached: the harness's bounce_get_session() stub fails a test that
 * gets there.) */
static void a_refused_client_write_is_not_applied(void **state)
{
  struct Client cli;
  struct User user;
  struct md_stamp last = { MD_STAMP_MS_MAX, UINT16_MAX, 9 };

  (void)state;
  hlc_init(5);
  memset(&cli, 0, sizeof(cli));
  memset(&user, 0, sizeof(user));
  cli_user(&cli) = &user;
  ircd_strncpy(user.account, "lou", sizeof(user.account));
  SetAccount(&cli);
  assert_int_equal(metadata_account_put_versioned("lou", "bio", "last", 0, &last), 0);
  assert_int_equal(metadata_set_client(&cli, "bio", "new", 0), -1);
  assert_null(cli_metadata(&cli));
}

/* M5 fix round 2: a key no tombstone can beat (its clock at the last
 * stamp) is left by the wipe, not deleted under a tombstone below it. */
static void a_wipe_leaves_a_key_it_cannot_beat(void **state)
{
  struct md_version out;
  char buf[METADATA_VALUE_LEN];
  struct md_stamp last = { MD_STAMP_MS_MAX, UINT16_MAX, 9 };
  struct md_stamp near = { hlc_wall_clock_ms() - 1000, 0, 9 };

  (void)state;
  hlc_init(5);
  assert_int_equal(metadata_account_put_versioned("jo", "bio", "last", 0, &last), 0);
  assert_int_equal(metadata_account_put_versioned("jo", "url", "near", 0, &near), 0);
  assert_int_equal(metadata_account_clear("jo"), -1);    /* not all wiped */
  assert_int_equal(metadata_account_get_version("jo", "bio", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 0);
  assert_string_equal(buf, "last");
  assert_int_equal(md_stamp_cmp(&out.st, &last), 0);
  assert_int_equal(metadata_account_get_version("jo", "url", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
}

/* M5: a delete over a far live row, and a write over a far tombstone,
 * win too. */
static void a_delete_or_rewrite_beats_a_far_row(void **state)
{
  struct Channel *c = new_chan("#far", 0);
  struct md_version v, out;
  char buf[METADATA_VALUE_LEN];
  struct md_stamp far = { hlc_wall_clock_ms() + 110000, 4, 9 };
  int ov;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  v = live_at(0, "peer");
  v.st = far;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_int_equal(metadata_channel_write(c, "k", NULL, 0, &out), 1);
  assert_null(chan_value(c, "k"));
  assert_true(md_stamp_cmp(&out.st, &far) > 0);
  v = dead_at(0);
  v.st = far;
  assert_int_equal(metadata_channel_merge(c, "j", &v, &ov), 2);  /* unseen */
  assert_int_equal(metadata_channel_write(c, "j", "back", 0, &out), 1);
  assert_string_equal(chan_value(c, "j"), "back");
  drop_chan(c);

  assert_int_equal(metadata_account_put_versioned("hal", "bio", "peer", 0,
                                                  &far), 0);
  assert_int_equal(metadata_account_set("hal", "bio", NULL, 0), 0);
  assert_int_equal(metadata_account_get_version("hal", "bio", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 1);
  assert_true(md_stamp_cmp(&out.st, &far) > 0);
  assert_int_equal(metadata_account_put_versioned("hal", "url", NULL, 0,
                                                  &far), 0);
  assert_int_equal(metadata_account_set("hal", "url", "back", 0), 0);
  assert_int_equal(metadata_account_get_version("hal", "url", &out, buf,
                                                sizeof(buf)), 0);
  assert_string_equal(buf, "back");
  assert_true(md_stamp_cmp(&out.st, &far) > 0);
}

/* M4: a channel's floor goes up, never down, and says whether it rose
 * (the relay is decided by it). */
static void a_channel_floor_says_when_it_rose(void **state)
{
  struct Channel *c = new_chan("#floor", 0);
  struct md_stamp a = { ago(100), 0, 7 }, b = { ago(50), 0, 7 }, got;

  (void)state;
  assert_int_equal(metadata_channel_floor_get(c, &got), 0);
  assert_int_equal(metadata_channel_floor_raise(c, &a), 1);
  assert_int_equal(metadata_channel_floor_raise(c, &a), 0);
  assert_int_equal(metadata_channel_floor_raise(c, &b), 1);
  assert_int_equal(metadata_channel_floor_raise(c, &a), 0);   /* never down */
  assert_int_equal(metadata_channel_floor_get(c, &got), 1);
  assert_int_equal(md_stamp_cmp(&got, &b), 0);
  assert_int_equal(metadata_account_floor_raise("ivy", &a), 1);
  assert_int_equal(metadata_account_floor_raise("ivy", &a), 0);
  drop_chan(c);
}

static void a_channel_tombstone_blocks_an_older_row(void **state)
{
  struct Channel *c = new_chan("#tomb", 0);
  struct md_version v;
  int ov;

  (void)state;
  v = live_at(ago(100), "a");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  v = dead_at(ago(90));
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_null(chan_value(c, "k"));
  v = live_at(ago(95), "b");                   /* older than the delete */
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);
  assert_null(chan_value(c, "k"));
  v = live_at(ago(80), "c");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_string_equal(chan_value(c, "k"), "c");
  drop_chan(c);
}

/* Ruling (c): a row with no stamp (the legacy form) is 0.0.0. */
static void an_unstamped_channel_row_loses(void **state)
{
  struct Channel *c = new_chan("#zero", 0);
  struct md_version v;
  int ov;

  (void)state;
  v = live_at(0, "z");
  v.st.node = 0;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);   /* nothing to beat */
  v = live_at(ago(100), "a");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  v = live_at(0, "y");
  v.st.node = 0;
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);
  assert_string_equal(chan_value(c, "k"), "a");
  drop_chan(c);
}

/* A +R channel's store keeps the row's own stamp, and a channel object
 * that has not loaded the store is still held to it. */
static void a_registered_channel_stores_the_rows_stamp(void **state)
{
  struct Channel *c = new_chan("#reg", 1);
  struct md_version v, out;
  char buf[64];
  int ov;

  (void)state;
  v = live_at(ago(100), "a");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_int_equal(metadata_account_get_version("#reg", "k", &out, buf, sizeof(buf)), 0);
  assert_int_equal(out.st.ms, ago(100));
  assert_int_equal(out.st.node, 7);
  v = dead_at(ago(50));
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_int_equal(metadata_account_get_version("#reg", "k", &out, buf, sizeof(buf)), 0);
  assert_true(out.tombstone);
  assert_int_equal(out.st.ms, ago(50));
  drop_chan(c);

  c = new_chan("#reg", 1);                     /* memory empty */
  v = live_at(ago(70), "x");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 0);
  assert_null(chan_value(c, "k"));
  drop_chan(c);
}

static void a_channel_tombstone_expires(void **state)
{
  struct Channel *c = new_chan("#exp", 0);
  struct md_version v;
  int ov;

  (void)state;
  tombstone_ttl = 3600;
  v = dead_at(ago(7200));                      /* past its lifetime */
  /* A delete of a key never held: taken, nothing to tell (2). */
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 2);
  v = live_at(ago(8000), "old");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_string_equal(chan_value(c, "k"), "old");
  v = dead_at(ago(600));                       /* within it */
  assert_int_equal(metadata_channel_merge(c, "j", &v, &ov), 2);
  v = live_at(ago(700), "older");
  assert_int_equal(metadata_channel_merge(c, "j", &v, &ov), 0);
  drop_chan(c);
}

/* Ruling (b): a channel that loses on TS keeps nothing -- memory, its
 * tombstones and a +R channel's stored rows, with no tombstone left
 * behind that could beat the winner's rows. */
static void a_ts_lost_channel_keeps_nothing(void **state)
{
  struct Channel *c = new_chan("#lost", 1);
  struct md_version v, out;
  char buf[64];
  int ov;

  (void)state;
  v = live_at(ago(100), "a");
  assert_int_equal(metadata_channel_merge(c, "k1", &v, &ov), 1);
  v = dead_at(ago(90));
  assert_int_equal(metadata_channel_merge(c, "k2", &v, &ov), 2);
  metadata_channel_forget(c);
  assert_null(c->metadata);
  assert_int_equal(metadata_account_get_version("#lost", "k1", &out, buf, sizeof(buf)), 1);
  assert_int_equal(metadata_account_get_version("#lost", "k2", &out, buf, sizeof(buf)), 1);
  v = live_at(ago(500), "w");                  /* the winner's, older */
  assert_int_equal(metadata_channel_merge(c, "k2", &v, &ov), 1);
  assert_string_equal(chan_value(c, "k2"), "w");
  drop_chan(c);
}

/** @a key's value in the list @a e, or NULL. */
static const char *list_value(struct MetadataEntry *e, const char *key)
{
  for (; e; e = e->next)
    if (!strcmp(e->key, key))
      return e->value;
  return NULL;
}

/* A server MODE that re-dates a channel and sets +R: the interim
 * channel's memory (rows, tombstones, the CLEAR floor) goes off the
 * channel, the old live rows handed back for the caller to tell
 * subscribers what changed, the store is left alone, and the +R load
 * then brings the registration's stored row back instead of being beaten
 * by the newer interim one. */
static void channel_memory_drop_leaves_the_store(void **state)
{
  struct Channel *c = new_chan("#redate", 0);  /* the re-created channel */
  struct MetadataEntry *old, *e;
  struct md_stamp st;
  struct md_version v, out;
  char buf[64];
  int ov, n = 0;

  (void)state;
  memset(&st, 0, sizeof(st));
  st.node = 3;
  st.ms = ago(1000);
  assert_int_equal(metadata_account_put_versioned("#redate", "k1", "reg", 0, &st), 0);

  v = live_at(ago(100), "interim");            /* newer than the stored row */
  assert_int_equal(metadata_channel_merge(c, "k1", &v, &ov), 1);
  v = live_at(ago(90), "interim2");
  assert_int_equal(metadata_channel_merge(c, "k2", &v, &ov), 1);
  v = dead_at(ago(80));
  assert_int_equal(metadata_channel_merge(c, "k3", &v, &ov), 2);
  st.ms = ago(70);
  metadata_channel_floor_raise(c, &st);
  assert_non_null(c->metadata);
  assert_non_null(c->metadata_dead);

  old = metadata_channel_memory_drop(c);
  assert_null(c->metadata);
  assert_null(c->metadata_dead);
  for (e = old; e; e = e->next)                /* the live rows, no tombstone */
    n++;
  assert_int_equal(n, 2);
  assert_string_equal(list_value(old, "k1"), "interim");
  assert_string_equal(list_value(old, "k2"), "interim2");
  assert_int_equal(metadata_account_get_version("#redate", "k1", &out, buf, sizeof(buf)), 0);
  assert_false(out.tombstone);
  assert_int_equal(out.vlen, 3);
  assert_memory_equal(out.value, "reg", 3);
  assert_int_equal(out.st.ms, ago(1000));
  assert_int_equal(metadata_account_get_version("#redate", "k2", &out, buf, sizeof(buf)), 1);
  assert_int_equal(metadata_account_get_version("#redate", "k3", &out, buf, sizeof(buf)), 1);

  c->mode.mode |= MODE_REGISTERED;             /* the +R, then its load */
  metadata_channel_load(c);
  assert_string_equal(chan_value(c, "k1"), "reg");
  assert_null(chan_value(c, "k2"));
  assert_null(c->metadata_dead);
  assert_int_equal(metadata_account_get_version("#redate", "k1", &out, buf, sizeof(buf)), 0);
  assert_int_equal(out.st.ms, ago(1000));

  metadata_free_entry_list(old);
  assert_null(metadata_channel_memory_drop(NULL));   /* NULL-safe */
  metadata_free_entry_list(NULL);
  drop_chan(c);
}

/* +R: loading the store brings each row's stamp, tombstones included. */
static void a_loaded_channel_keeps_the_stored_stamps(void **state)
{
  struct Channel *c = new_chan("#hyd", 1);
  struct md_stamp st;
  struct md_version v;
  int ov;

  (void)state;
  memset(&st, 0, sizeof(st));
  st.node = 3;
  st.ms = ago(100);
  assert_int_equal(metadata_account_put_versioned("#hyd", "k1", "v1", 0, &st), 0);
  st.ms = ago(90);
  assert_int_equal(metadata_account_put_versioned("#hyd", "k2", NULL, 0, &st), 0);
  metadata_channel_load(c);
  assert_string_equal(chan_value(c, "k1"), "v1");
  assert_int_equal(c->metadata->st.ms, ago(100));
  v = live_at(ago(150), "older");
  assert_int_equal(metadata_channel_merge(c, "k1", &v, &ov), 0);
  v = live_at(ago(95), "older");
  assert_int_equal(metadata_channel_merge(c, "k2", &v, &ov), 0);
  drop_chan(c);
}

/* A write made here is stamped after every stamp this server has seen. */
static void a_channel_write_here_is_the_newest(void **state)
{
  struct Channel *c = new_chan("#mine", 0);
  struct md_version v, out;
  int ov;

  (void)state;
  v = live_at((uint64_t)CurrentTime * 1000 + 5000, "theirs");
  assert_int_equal(metadata_channel_merge(c, "k", &v, &ov), 1);
  assert_int_equal(metadata_channel_write(c, "k", "mine", METADATA_VIS_PUBLIC, &out), 1);
  assert_true(md_stamp_cmp(&out.st, &v.st) > 0);
  assert_string_equal(chan_value(c, "k"), "mine");
  assert_int_equal(metadata_channel_write(c, "k", NULL, METADATA_VIS_PUBLIC, &out), 1);
  assert_true(out.tombstone);
  assert_null(chan_value(c, "k"));
  drop_chan(c);
}

/* A CLEAR's floor: a row of a clearable key written before it goes. */
static void a_channel_clear_floor_converts_older_rows(void **state)
{
  struct Channel *c = new_chan("#flr", 0);
  struct md_stamp st, floor;
  struct md_version v;

  (void)state;
  memset(&st, 0, sizeof(st));
  st.ms = ago(100);
  st.node = 7;
  metadata_channel_floor_raise(c, &st);
  v = live_at(ago(300), "before");
  assert_int_equal(metadata_channel_floor_converts(c, "k", &v, &floor), 1);
  assert_int_equal(floor.ms, ago(100));
  v = live_at(ago(50), "after");
  assert_int_equal(metadata_channel_floor_converts(c, "k", &v, &floor), 0);
  v = live_at(ago(300), "server's");
  assert_int_equal(metadata_channel_floor_converts(c, "draft/persistence/x", &v, &floor), 0);
  drop_chan(c);
}

/* The CLEAR floor against a slower server.  P runs 50 s fast and this
 * server, A, adopted it: A's HLC is its wall clock + 50 s.  B's wall
 * clock is 15 s behind A's, and B's HLC is its wall clock (A's time reads
 * 65 s ahead there and is refused for the clock).
 *   t0:       CLEAR of ann on A.
 *   t0 + 3 s: ann sets bio on B, stamped from B's clock: A's wall clock
 *             less 12 s.
 * The floor is A's wall clock at t0 (metadata_floor_now()), so the row is
 * inside the margin wherever that floor is held: not converted, taken.
 * (Not converted is all this holds it to: a tombstone made from an older
 * copy of the key still beats it, metadata_lww.h's margin comment.)
 * Under a floor from A's HLC it was 62 s below the floor and became a
 * tombstone on every server. */
static void a_set_after_a_clear_on_a_slower_server_is_not_converted(void **state)
{
  uint64_t wall = hlc_wall_clock_ms();
  struct md_stamp fast = { wall + 50000, 0, 9 };
  struct md_stamp floor, hlc, f;
  struct md_version v, out;
  char buf[METADATA_VALUE_LEN];

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  v = live_at(0, "p");
  v.st = fast;
  assert_int_equal(metadata_account_merge("pat", "url", &v), 1);  /* A adopts P */
  hlc = metadata_stamp_now();
  assert_true(hlc.ms >= wall + 50000);

  floor = metadata_floor_now();                            /* t0: the CLEAR */
  assert_true(floor.ms >= wall && floor.ms <= hlc_wall_clock_ms());
  assert_int_equal(floor.logical, 0);
  assert_int_equal(floor.node, 5);
  metadata_account_floor_raise("ann", &floor);

  v = live_at(floor.ms + 3000 - 15000, "mine");            /* t0 + 3 s, on B */
  assert_int_equal(metadata_floor_converts("ann", "bio", &v, &f), 0);
  assert_int_equal(metadata_account_merge("ann", "bio", &v), 1);
  assert_int_equal(metadata_account_get_version("ann", "bio", &out, buf,
                                                sizeof(buf)), 0);
  assert_int_equal(out.tombstone, 0);
  assert_string_equal(buf, "mine");
  /* Any other server judges the row by the same floor. */
  assert_int_equal(md_floor_converts(&floor, &v, 1, (uint64_t)CurrentTime, 0), 0);
  /* What a floor from the HLC did to it. */
  assert_int_equal(md_floor_converts(&hlc, &v, 1, (uint64_t)CurrentTime, 0), 1);
  /* The floor read mints nothing: the HLC still leads. */
  assert_true(metadata_stamp_now().ms >= wall + 50000);
}

/* A CLEAR never lowers the floor in force: one taken from a server whose
 * wall clock is ahead of ours stays where it is, and still decides. */
static void a_clear_does_not_lower_the_floor_in_force(void **state)
{
  struct md_stamp higher = { hlc_wall_clock_ms() + 30000, 0, 9 };
  struct md_stamp floor, f;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  metadata_account_floor_raise("bea", &higher);
  floor = metadata_floor_now();
  assert_true(md_stamp_cmp(&floor, &higher) < 0);
  metadata_account_floor_raise("bea", &floor);
  assert_int_equal(metadata_account_floor_get("bea", &f), 1);
  assert_int_equal(md_stamp_cmp(&f, &higher), 0);
}

/* A CLEAR before registration: its floor is the wall clock's when the
 * CLEAR was accepted too, not the stamp its deletes carry (the HLC's,
 * here 50 s ahead), and not the clock at the end of registration. */
static void a_clear_before_registration_raises_its_floor_from_the_wall_clock(void **state)
{
  struct Client *c = new_registering();
  struct User user;
  uint64_t wall = hlc_wall_clock_ms();
  struct md_stamp fast = { wall + 50000, 0, 9 };
  struct md_stamp st, f;
  struct md_version v;

  (void)state;
  max_forward = 60000;
  hlc_init(5);
  v = live_at(0, "p");
  v.st = fast;
  assert_int_equal(metadata_account_merge("pat", "url", &v), 1);

  memset(&user, 0, sizeof(user));
  cli_user(c) = &user;
  cli_from(c) = c;
  st = metadata_stamp_now();
  assert_true(st.ms >= wall + 50000);
  assert_int_equal(metadata_prereg_record_clear(c, &st), 0);

  /* Registration ends, logged in and metadata-aware. */
  ircd_strncpy(user.account, "cy", sizeof(user.account));
  SetAccount(c);
  CapSet(cli_active(c), CAP_DRAFT_METADATA2);
  CapSet(cli_active(c), CAP_BATCH);
  assert_int_equal(metadata_registration_check(c, MD_REG_FRESH), 1);
  assert_int_equal(metadata_account_floor_get("cy", &f), 1);
  assert_true(f.ms >= wall && f.ms <= hlc_wall_clock_ms());
  assert_true(f.ms < st.ms);
  /* ... and that floor is what goes to the peers (M4). */
  assert_int_equal(floor_sends, 1);
  assert_string_equal(floor_sent_to, "=cy");
  assert_int_equal(md_stamp_cmp(&floor_sent, &f), 0);
  cli_user(c) = NULL;
  drop_registering(c);
}

/* The same CLEAR on a server with no store: no floor is kept, and the
 * note's floor is still sent (M4). */
static void a_clear_before_registration_with_no_store_sends_its_floor(void **state)
{
  struct Client *c = new_registering();
  struct User user;
  uint64_t wall = hlc_wall_clock_ms();
  struct md_stamp st;

  (void)state;
  hlc_init(5);
  memset(&user, 0, sizeof(user));
  cli_user(c) = &user;
  cli_from(c) = c;
  st = metadata_stamp_now();
  assert_int_equal(metadata_prereg_record_clear(c, &st), 0);
  ircd_strncpy(user.account, "di", sizeof(user.account));
  SetAccount(c);
  CapSet(cli_active(c), CAP_DRAFT_METADATA2);
  CapSet(cli_active(c), CAP_BATCH);

  metadata_lmdb_shutdown();
  assert_int_equal(metadata_registration_check(c, MD_REG_FRESH), 1);
  assert_int_equal(floor_sends, 1);
  assert_string_equal(floor_sent_to, "=di");
  assert_true(floor_sent.ms >= wall && floor_sent.ms <= hlc_wall_clock_ms());
  assert_int_equal(floor_sent.logical, 0);
  assert_int_equal(floor_sent.node, 5);
  cli_user(c) = NULL;
  drop_registering(c);
  assert_int_equal(metadata_lmdb_init("unused"), 0);   /* teardown's */
}

/* A channel's tombstones are bounded (review, 2026-11-24): past the key
 * ceiling (4x METADATA_MAX_KEYS, at least 80) the oldest goes. */
static void a_channels_tombstones_are_bounded(void **state)
{
  struct Channel *c = new_chan("#many", 0);
  struct MetadataEntry *e;
  struct md_version v;
  char key[16];
  int i, n = 0, oldest_kept = 1;
  int ov;

  (void)state;
  for (i = 0; i < 100; i++) {
    snprintf(key, sizeof(key), "d%03d", i);
    v = dead_at(ago(1000 - i));       /* each newer than the last */
    metadata_channel_merge(c, key, &v, &ov);
  }
  for (e = c->metadata_dead; e; e = e->next) {
    n++;
    if (!strcmp(e->key, "d000") || !strcmp(e->key, "d019"))
      oldest_kept = 0;
  }
  assert_int_equal(n, 80);
  assert_true(oldest_kept);             /* d000..d019 went, oldest first */
  drop_chan(c);
}

/* ------------------------------------------------------------------ */
/* metadata_account_fingerprint / metadata_account_foreach_version_from */
/* ------------------------------------------------------------------ */

static void fp_put(const char *account, const char *key, const char *value,
                   uint64_t ms)
{
  struct md_stamp st;

  memset(&st, 0, sizeof(st));
  st.ms = ms;
  st.node = 2;
  assert_int_equal(metadata_account_put_versioned(account, key, value, 0, &st), 0);
}

static void fp_of(const char *account, struct md_fp *fp)
{
  assert_int_equal(metadata_account_fingerprint(account, fp), 0);
}

static void fingerprint_same_rows_any_write_order(void **state)
{
  struct md_fp a, b;

  (void)state;
  fp_put("fa", "k1", "v1", 100);
  fp_put("fa", "k2", "v2", 200);
  fp_put("fa", "k3", "v3", 300);
  fp_put("fb", "k3", "v3", 300);
  fp_put("fb", "k1", "v1", 100);
  fp_put("fb", "k2", "v2", 200);
  fp_of("fa", &a);
  fp_of("fb", &b);
  assert_int_equal(a.rows, 3);
  assert_int_equal(md_fp_equal(&a, &b), 1);
}

static void fingerprint_sees_a_delete(void **state)
{
  struct md_fp a, b;

  (void)state;
  fp_put("fa", "k1", "v1", 100);
  fp_put("fa", "k2", "v2", 200);
  fp_put("fb", "k1", "v1", 100);
  fp_put("fb", "k2", "v2", 200);
  fp_put("fa", "k2", NULL, 300);
  fp_of("fa", &a);
  fp_of("fb", &b);
  assert_int_equal(md_fp_equal(&a, &b), 0);
  fp_put("fb", "k2", NULL, 300);
  fp_of("fb", &b);
  assert_int_equal(a.rows, 2);        /* the marker is a row */
  assert_int_equal(md_fp_equal(&a, &b), 1);
}

static void fingerprint_skips_internal_keys(void **state)
{
  struct md_fp a, b;

  (void)state;
  fp_put("fa", "k1", "v1", 100);
  fp_put("fb", "k1", "v1", 100);
  fp_put("fa", "last_present", "T1700000000|x", 150);
  fp_of("fa", &a);
  fp_of("fb", &b);
  assert_int_equal(a.rows, 1);
  assert_int_equal(md_fp_equal(&a, &b), 1);
}

static void fingerprint_capped_walk_is_unknown(void **state)
{
  struct md_fp a, b;
  char key[16];
  int i;

  (void)state;
  /* put_versioned sits below the per-account key cap, so no stub is raised. */
  for (i = 0; i < MDSYNC_FP_MAX_VISIT; i++) {
    snprintf(key, sizeof(key), "k%05d", i);
    fp_put("fa", key, "v", 100);
  }
  fp_of("fa", &a);                    /* exactly the bound: still known */
  assert_int_equal(a.unknown, 0);
  assert_int_equal(a.rows, MDSYNC_FP_MAX_VISIT);
  fp_put("fa", "zlast", "v", 100);
  fp_of("fa", &b);
  assert_int_equal(b.unknown, 1);
  assert_int_equal(md_fp_equal(&b, &b), 0);
}

struct walk_seen {
  char keys[16][32];
  int tomb[16];
  int n;
  int stop_at;      /* stop after this many rows; 0 = never */
};

static int walk_cb(const char *key, const struct md_version *v, void *arg)
{
  struct walk_seen *w = arg;

  assert_true(w->n < 16);
  snprintf(w->keys[w->n], sizeof(w->keys[0]), "%s", key);
  w->tomb[w->n] = v->tombstone;
  w->n++;
  return w->stop_at && w->n >= w->stop_at;
}

/* k1..k5 with k2 and k4 deleted: markers sit among the live rows. */
static void walk_seed(void)
{
  fp_put("wa", "k1", "v1", 100);
  fp_put("wa", "k2", "v2", 100);
  fp_put("wa", "k3", "v3", 100);
  fp_put("wa", "k4", "v4", 100);
  fp_put("wa", "k5", "v5", 100);
  fp_put("wa", "k2", NULL, 200);
  fp_put("wa", "k4", NULL, 200);
  fp_put("wb", "k0", "other", 100);   /* another account: never visited */
}

static void walk_from_resumes_after_key(void **state)
{
  struct walk_seen w;

  (void)state;
  walk_seed();
  memset(&w, 0, sizeof(w));
  assert_int_equal(metadata_account_foreach_version_from("wa", "k2", walk_cb, &w), 3);
  assert_int_equal(w.n, 3);
  assert_string_equal(w.keys[0], "k3");
  assert_string_equal(w.keys[1], "k4");
  assert_string_equal(w.keys[2], "k5");
  assert_int_equal(w.tomb[0], 0);
  assert_int_equal(w.tomb[1], 1);     /* a marker, in key order */
  memset(&w, 0, sizeof(w));           /* after a key no row has: strictly after it */
  assert_int_equal(metadata_account_foreach_version_from("wa", "k25", walk_cb, &w), 3);
  assert_string_equal(w.keys[0], "k3");
  memset(&w, 0, sizeof(w));           /* a folded key, as stored */
  assert_int_equal(metadata_account_foreach_version_from("WA", "k5", walk_cb, &w), 0);
  memset(&w, 0, sizeof(w));
  w.stop_at = 2;                      /* the callback's stop is honoured */
  assert_int_equal(metadata_account_foreach_version_from("wa", "k1", walk_cb, &w), 2);
  assert_string_equal(w.keys[1], "k3");
}

static void walk_from_null_is_whole(void **state)
{
  struct walk_seen w;
  int i;
  char want[8];

  (void)state;
  walk_seed();
  memset(&w, 0, sizeof(w));
  assert_int_equal(metadata_account_foreach_version_from("wa", NULL, walk_cb, &w), 5);
  for (i = 0; i < 5; i++) {
    snprintf(want, sizeof(want), "k%d", i + 1);
    assert_string_equal(w.keys[i], want);
  }
  assert_int_equal(w.tomb[1], 1);
  assert_int_equal(w.tomb[3], 1);
  assert_int_equal(w.tomb[0], 0);
}

/* The answer to a pull in the names form (ship 1 keeps it beside the
 * fingerprinted one) selects the newest rows among those its walk visits,
 * and its visit cap and stamp ties make that depend on the visit order: the
 * whole-account walk keeps its two passes, every live row in key order, then
 * every deletion marker in key order. */
static void the_whole_walk_is_live_rows_then_markers(void **state)
{
  static const char *want[] = { "k1", "k3", "k5", "k2", "k4" };
  static const int tomb[] = { 0, 0, 0, 1, 1 };
  struct walk_seen w;
  int i;

  (void)state;
  walk_seed();
  memset(&w, 0, sizeof(w));
  assert_int_equal(metadata_account_foreach_version("wa", walk_cb, &w), 5);
  assert_int_equal(w.n, 5);
  for (i = 0; i < 5; i++) {
    assert_string_equal(w.keys[i], want[i]);
    assert_int_equal(w.tomb[i], tomb[i]);
  }
}

/* A store error is an error, never the end of the rows. */
static void a_store_error_in_a_walk_is_an_error(void **state)
{
  struct walk_seen w;
  struct md_fp fp;

  (void)state;
  walk_seed();

  fake_db_fail_next_seek();           /* the seek itself */
  memset(&w, 0, sizeof(w));
  assert_int_equal(metadata_account_foreach_version_from("wa", NULL, walk_cb, &w), -1);
  assert_int_equal(w.n, 0);
  fake_db_fail_next_seek();
  assert_int_equal(metadata_account_fingerprint("wa", &fp), -1);
  assert_int_equal(fp.unknown, 1);

  fake_db_fail_step_at(2);            /* a step, after rows were handed over */
  memset(&w, 0, sizeof(w));
  assert_int_equal(metadata_account_foreach_version_from("wa", NULL, walk_cb, &w), -1);
  assert_true(w.n >= 1);
  fake_db_fail_step_at(2);
  assert_int_equal(metadata_account_fingerprint("wa", &fp), -1);
  assert_int_equal(fp.unknown, 1);

  /* and it is one-shot: the same walk now runs to its true end */
  memset(&w, 0, sizeof(w));
  assert_int_equal(metadata_account_foreach_version_from("wa", NULL, walk_cb, &w), 5);
  assert_int_equal(metadata_account_fingerprint("wa", &fp), 0);
  assert_int_equal(fp.unknown, 0);
}

/* ------------------------------------------------------------------ */
/* Who may view and who may write an entry (owner, 2026-11-30)         */
/* ------------------------------------------------------------------ */

/* find_member_link(): the memberships a case sets up (channel.c's walks
 * the client's list; the rule only asks "is this client a member, and
 * with which status").  Like channel.c's, it reads the client's User
 * (cli_user(cptr)->channel): a client with none -- a connection on a
 * server port before it authenticates -- must never reach it. */
static struct { struct Channel *ch; const struct Client *cli; struct Membership m; } links[8];
static int nlinks;

struct Membership *find_member_link(struct Channel *chptr, const struct Client *cptr)
{
  int i;

  assert_non_null(cli_user(cptr));
  for (i = 0; i < nlinks; i++)
    if (links[i].ch == chptr && links[i].cli == cptr)
      return &links[i].m;
  return NULL;
}

/* find_channel_member(): channel.c's -- a member, not a zombie. */
struct Membership *find_channel_member(struct Client *cptr, struct Channel *chptr)
{
  struct Membership *m = find_member_link(chptr, cptr);

  return (m && !IsZombie(m)) ? m : NULL;
}

/* find_acting_member(): channel.c's for anyone but a bouncer device --
 * its own membership.  Its rule (a device by its primary's, #305) is
 * reveal_handlers' test; here a case may set one client's answer apart
 * from its own membership (acting_for / acting_member), so it sees which
 * of the two the view and write rules read. */
static const struct Client *acting_for;
static struct Membership *acting_member;

struct Membership *find_acting_member(struct Channel *chptr, struct Client *cptr)
{
  if (acting_for && cptr == acting_for)
    return acting_member;
  return find_member_link(chptr, cptr);
}

static void member_of(struct Channel *ch, const struct Client *cli, unsigned int status)
{
  assert_true(nlinks < (int)(sizeof(links) / sizeof(links[0])));
  memset(&links[nlinks], 0, sizeof(links[nlinks]));
  links[nlinks].ch = ch;
  links[nlinks].cli = cli;
  links[nlinks].m.status = status;
  nlinks++;
}

/* The cast: an owner, a stranger, an oper; a channel's chanop, halfop,
 * voiced and plain members, and an oper member with no status; each with
 * a User.  And a connection with none (a server port's, before it
 * authenticates): no viewer, no writer. */
static struct Client owner, stranger, ircop, chanop, halfop, voiced, plain, opmember, bare;
/* Accounts: the owner's other session (same account), a user logged in
 * to another account, two clients flagged logged in with an EMPTY account
 * (WEBIRC TRUSTACCOUNT can set one), and a chanop that is a zombie. */
static struct Client twin, other, emptya, emptyb, zombie;
static struct User users[13];
static struct Channel chan;

static void logged_in(struct Client *cli, const char *account)
{
  ircd_strncpy(cli_user(cli)->account, account, sizeof(cli_user(cli)->account));
  SetAccount(cli);
}

static void cast(void)
{
  struct Client *withuser[] = { &owner, &stranger, &ircop, &chanop, &halfop, &voiced, &plain, &opmember,
                                &twin, &other, &emptya, &emptyb, &zombie };
  int i;

  memset(&owner, 0, sizeof(owner));
  memset(&stranger, 0, sizeof(stranger));
  memset(&ircop, 0, sizeof(ircop));
  memset(&chanop, 0, sizeof(chanop));
  memset(&halfop, 0, sizeof(halfop));
  memset(&voiced, 0, sizeof(voiced));
  memset(&plain, 0, sizeof(plain));
  memset(&opmember, 0, sizeof(opmember));
  memset(&bare, 0, sizeof(bare));
  memset(&twin, 0, sizeof(twin));
  memset(&other, 0, sizeof(other));
  memset(&emptya, 0, sizeof(emptya));
  memset(&emptyb, 0, sizeof(emptyb));
  memset(&zombie, 0, sizeof(zombie));
  memset(users, 0, sizeof(users));
  for (i = 0; i < 13; i++)
    cli_user(withuser[i]) = &users[i];
  logged_in(&owner, "acctone");
  logged_in(&twin, "AcctOne");     /* account names compare without case */
  logged_in(&other, "accttwo");
  logged_in(&emptya, "");
  logged_in(&emptyb, "");
  memset(&chan, 0, sizeof(chan));
  SetOper(&ircop);
  SetOper(&opmember);
  acting_for = NULL;
  acting_member = NULL;
  nlinks = 0;
  member_of(&chan, &chanop, CHFL_CHANOP);
  member_of(&chan, &halfop, CHFL_HALFOP);
  member_of(&chan, &voiced, CHFL_VOICE);
  member_of(&chan, &plain, 0);
  member_of(&chan, &opmember, 0);
  member_of(&chan, &zombie, CHFL_CHANOP | CHFL_ZOMBIE);
}

/* View: a public entry to everyone; a user's private entry to its owner
 * and opers; a channel's private entry to opers and to members who are
 * chanop or halfop -- not a voiced or plain member, not a non-member. */
static void who_may_view(void **state)
{
  const int pub = METADATA_VIS_PUBLIC, prv = METADATA_VIS_PRIVATE;

  (void)state;
  cast();

  /* A user's entries. */
  assert_true(metadata_entry_viewable(&stranger, &owner, NULL, pub));
  assert_true(metadata_entry_viewable(&owner, &owner, NULL, prv));
  assert_false(metadata_entry_viewable(&stranger, &owner, NULL, prv));
  assert_false(metadata_entry_viewable(&chanop, &owner, NULL, prv));
  assert_true(metadata_entry_viewable(&ircop, &owner, NULL, prv));

  /* A user's private entry is its account's: another session logged in
   * to the same account views it; another account does not; an EMPTY
   * account matches nobody, not even another empty one. */
  assert_true(metadata_entry_viewable(&twin, &owner, NULL, prv));
  assert_true(metadata_entry_viewable(&owner, &twin, NULL, prv));
  assert_false(metadata_entry_viewable(&other, &owner, NULL, prv));
  assert_false(metadata_entry_viewable(&emptyb, &emptya, NULL, prv));
  assert_true(metadata_entry_viewable(&emptya, &emptya, NULL, prv));
  assert_false(metadata_entry_viewable(&stranger, &emptya, NULL, prv));

  /* The account half alone (METADATA GET's store fallback asks it for an
   * account with no client here). */
  assert_true(metadata_account_viewable(&twin, "acctone"));
  assert_false(metadata_account_viewable(&other, "acctone"));
  assert_false(metadata_account_viewable(&stranger, "acctone"));
  assert_false(metadata_account_viewable(&emptya, ""));
  assert_false(metadata_account_viewable(&twin, NULL));
  assert_false(metadata_account_viewable(&bare, "acctone"));
  assert_true(metadata_account_viewable(&ircop, "acctone"));

  /* A channel's entries. */
  assert_true(metadata_entry_viewable(&stranger, NULL, &chan, pub));
  assert_true(metadata_entry_viewable(&plain, NULL, &chan, pub));
  assert_true(metadata_entry_viewable(&chanop, NULL, &chan, prv));
  assert_true(metadata_entry_viewable(&halfop, NULL, &chan, prv));
  assert_false(metadata_entry_viewable(&voiced, NULL, &chan, prv));
  assert_false(metadata_entry_viewable(&plain, NULL, &chan, prv));
  assert_false(metadata_entry_viewable(&stranger, NULL, &chan, prv));
  assert_true(metadata_entry_viewable(&ircop, NULL, &chan, prv));
  assert_true(metadata_entry_viewable(&opmember, NULL, &chan, prv));
  /* A zombie (kicked, not yet acknowledged) is not a chanop. */
  assert_false(metadata_entry_viewable(&zombie, NULL, &chan, prv));
  /* A channel's private entry never goes by account. */
  assert_false(metadata_entry_viewable(&twin, &owner, &chan, prv));

  /* A channel's entry has no owner: a client is not its "owner" by being
   * passed as one alongside the channel. */
  assert_false(metadata_entry_viewable(&plain, &plain, &chan, prv));

  /* A visibility this rule does not know is not public. */
  assert_false(metadata_entry_viewable(&stranger, &owner, NULL, 7));
  assert_false(metadata_entry_viewable(&plain, NULL, &chan, 7));

  /* No viewer views a private entry; nor does a connection with no User
   * (it is not a member of anything: no membership is looked up). */
  assert_false(metadata_entry_viewable(NULL, &owner, NULL, prv));
  assert_false(metadata_entry_viewable(&bare, NULL, &chan, prv));
  assert_false(metadata_entry_viewable(&bare, &owner, NULL, prv));
  assert_true(metadata_entry_viewable(&bare, NULL, &chan, pub));
}

/* Write, on a channel: a public key by a chanop, a halfop, or an oper
 * member (as today); a private key -- new, changed, deleted, or a public
 * one made private -- by a chanop or an oper member only.  Nobody else,
 * and never a non-member (an oper included, as today). */
static void who_may_write(void **state)
{
  (void)state;
  cast();

  assert_true(metadata_channel_writable(&chanop, &chan, 0));
  assert_true(metadata_channel_writable(&halfop, &chan, 0));
  assert_true(metadata_channel_writable(&opmember, &chan, 0));
  assert_false(metadata_channel_writable(&voiced, &chan, 0));
  assert_false(metadata_channel_writable(&plain, &chan, 0));
  assert_false(metadata_channel_writable(&stranger, &chan, 0));
  assert_false(metadata_channel_writable(&ircop, &chan, 0));

  assert_true(metadata_channel_writable(&chanop, &chan, 1));
  assert_false(metadata_channel_writable(&halfop, &chan, 1));
  assert_true(metadata_channel_writable(&opmember, &chan, 1));
  assert_false(metadata_channel_writable(&voiced, &chan, 1));
  assert_false(metadata_channel_writable(&plain, &chan, 1));
  assert_false(metadata_channel_writable(&stranger, &chan, 1));
  assert_false(metadata_channel_writable(&ircop, &chan, 1));

  assert_false(metadata_channel_writable(&zombie, &chan, 0));
  assert_false(metadata_channel_writable(&zombie, &chan, 1));

  assert_false(metadata_channel_writable(NULL, &chan, 0));
  assert_false(metadata_channel_writable(&chanop, NULL, 0));
  /* A connection with no User writes nothing (no membership is looked up). */
  assert_false(metadata_channel_writable(&bare, &chan, 0));
  assert_false(metadata_channel_writable(&bare, &chan, 1));
}

/* A bouncer device views and writes a channel's entries by the
 * membership it acts by -- its primary's (#305) -- not by its own alias
 * membership, which may be stale.  This is what keeps METADATA SET of a
 * channel key (history.quota: HISTORY SET's other door) to the rule the
 * channel's other operator commands follow. */
static void a_device_views_and_writes_by_its_primarys_status(void **state)
{
  const int prv = METADATA_VIS_PRIVATE;
  struct Membership primarys;

  (void)state;
  cast();
  memset(&primarys, 0, sizeof(primarys));

  /* Its own membership still says op, its primary's does not. */
  acting_for = &chanop;
  acting_member = &primarys;
  assert_false(metadata_entry_viewable(&chanop, NULL, &chan, prv));
  assert_false(metadata_channel_writable(&chanop, &chan, 0));
  assert_false(metadata_channel_writable(&chanop, &chan, 1));
  /* ... and its primary is a halfop: a public key only, and the view. */
  primarys.status = CHFL_HALFOP;
  assert_true(metadata_entry_viewable(&chanop, NULL, &chan, prv));
  assert_true(metadata_channel_writable(&chanop, &chan, 0));
  assert_false(metadata_channel_writable(&chanop, &chan, 1));

  /* Its own membership has no status, its primary is op. */
  acting_for = &plain;
  primarys.status = CHFL_CHANOP;
  assert_true(metadata_entry_viewable(&plain, NULL, &chan, prv));
  assert_true(metadata_channel_writable(&plain, &chan, 0));
  assert_true(metadata_channel_writable(&plain, &chan, 1));
  /* ... a zombie: nothing. */
  primarys.status = CHFL_CHANOP | CHFL_ZOMBIE;
  assert_false(metadata_entry_viewable(&plain, NULL, &chan, prv));
  assert_false(metadata_channel_writable(&plain, &chan, 0));

  /* No membership to act by (an orphan, a primary not in the channel):
   * nothing, whatever its own says. */
  acting_for = &chanop;
  acting_member = NULL;
  assert_false(metadata_entry_viewable(&chanop, NULL, &chan, prv));
  assert_false(metadata_channel_writable(&chanop, &chan, 0));
  /* A public entry is everyone's to view. */
  assert_true(metadata_entry_viewable(&chanop, NULL, &chan, METADATA_VIS_PUBLIC));

  acting_for = NULL;
  acting_member = NULL;
}

/* ------------------------------------------------------------------ */
/* Who is told an offline account has rows (owner, 2026-12-02)          */
/* ------------------------------------------------------------------ */

/* An oper and a connection logged in to the account: any listed row.
 * Anyone else: a listed row that decodes PUBLIC only -- a "P:" row and a
 * server-managed row (stored bare, private by rule) do not count, a "*:"
 * row and a legacy bare row do, an expired public row does not. */
static void a_stranger_is_told_only_of_a_public_row(void **state)
{
  (void)state;
  cast();
  put_value("acctone", "avatar", "T0|P:x");
  put_value("acctone", "draft/persistence/hold", "T0|1");
  assert_int_equal(listed("acctone"), 1);
  assert_int_equal(metadata_account_has_rows(&ircop, "acctone"), 1);
  assert_int_equal(metadata_account_has_rows(&owner, "acctone"), 1);
  assert_int_equal(metadata_account_has_rows(&twin, "ACCTONE"), 1);
  assert_int_equal(metadata_account_has_rows(&stranger, "acctone"), 0);
  assert_int_equal(metadata_account_has_rows(&other, "acctone"), 0);
  assert_int_equal(metadata_account_has_rows(&emptya, "acctone"), 0);
  assert_int_equal(metadata_account_has_rows(&bare, "acctone"), 0);
  assert_int_equal(metadata_account_has_rows(NULL, "acctone"), 0);

  put_value("acctone", "url", "T0|*:http://x");     /* public, after them */
  assert_int_equal(metadata_account_has_rows(&stranger, "acctone"), 1);
  assert_int_equal(metadata_account_has_rows(&other, "acctone"), 1);
  assert_int_equal(metadata_account_has_rows(NULL, "acctone"), 1);

  put_value("acctsix", "bio", "legacy bare value"); /* reads public */
  assert_int_equal(metadata_account_has_rows(&stranger, "acctsix"), 1);

  cache_ttl = 100;
  put_value("acctten", "bio", "T1000|*:old");       /* public, expired */
  assert_int_equal(metadata_account_has_rows(&stranger, "acctten"), 0);
  assert_int_equal(metadata_account_has_rows(&ircop, "acctten"), 0);

  /* No rows at all: nobody is told of any. */
  assert_int_equal(metadata_account_has_rows(&ircop, "nobody"), 0);
  assert_int_equal(metadata_account_has_rows(&stranger, "nobody"), 0);
}

/* Still one walk: for a stranger it steps past the private rows to the
 * first public one, and stops there; for an oper it stops at the first. */
static void a_strangers_walk_passes_the_private_rows(void **state)
{
  struct db_cf *cf = cf_named("metadata");
  unsigned int opens;
  char key[16];
  int i;

  (void)state;
  cast();
  for (i = 0; i < 20; i++) {
    snprintf(key, sizeof(key), "a%02d", i);
    put_value("gus", key, "T0|P:x");
  }
  put_value("gus", "m-pub", "T0|*:x");
  put_value("gus", "z-pub", "T0|*:x");
  opens = fake_db_iter_opens(cf);
  steps = 0;
  assert_int_equal(metadata_account_has_rows(&stranger, "gus"), 1);
  assert_int_equal(fake_db_iter_opens(cf), opens + 1);
  assert_int_equal(steps, 20);
  steps = 0;
  assert_int_equal(metadata_account_has_rows(&ircop, "gus"), 1);
  assert_int_equal(steps, 0);
}

/* ------------------------------------------------------------------ */
/* A client's subscriptions: what METADATA SUB / UNSUB / SUBS and the  */
/* notify path see (pinned before the list became a set, Task A4)      */
/* ------------------------------------------------------------------ */

/** The listing as METADATA SUBS walks it, keys joined by spaces. */
static void subs_listed(struct Client *c, char *buf, size_t len)
{
  struct MetadataSub *s;

  buf[0] = '\0';
  for (s = metadata_sub_list(c); s; s = s->next) {
    if (buf[0])
      strncat(buf, " ", len - strlen(buf) - 1);
    strncat(buf, s->key, len - strlen(buf) - 1);
  }
}

/* Adding a key twice (in any case) keeps one entry, spelled as first
 * added; a check matches in any case. */
static void a_subscription_is_kept_once(void **state)
{
  struct Client *c = calloc(1, sizeof(*c));
  char buf[128];

  (void)state;
  assert_non_null(c);
  assert_int_equal(metadata_sub_count(c), 0);
  assert_null(metadata_sub_list(c));
  assert_int_equal(metadata_sub_check(c, "avatar"), 0);
  assert_int_equal(metadata_sub_add(c, "avatar"), 0);
  assert_int_equal(metadata_sub_add(c, "Display-Name"), 0);
  assert_int_equal(metadata_sub_add(c, "AVATAR"), 0);
  assert_int_equal(metadata_sub_add(c, "display-name"), 0);
  assert_int_equal(metadata_sub_count(c), 2);
  assert_int_equal(metadata_sub_check(c, "Avatar"), 1);
  assert_int_equal(metadata_sub_check(c, "DISPLAY-NAME"), 1);
  assert_int_equal(metadata_sub_check(c, "avatars"), 0);
  assert_int_equal(metadata_sub_check(c, "avata"), 0);
  subs_listed(c, buf, sizeof(buf));
  assert_string_equal(buf, "Display-Name avatar");
  /* No client, no key. */
  assert_int_equal(metadata_sub_add(NULL, "x"), -1);
  assert_int_equal(metadata_sub_add(c, NULL), -1);
  assert_int_equal(metadata_sub_check(NULL, "avatar"), 0);
  assert_int_equal(metadata_sub_check(c, NULL), 0);
  assert_int_equal(metadata_sub_del(NULL, "avatar"), -1);
  assert_int_equal(metadata_sub_del(c, NULL), -1);
  assert_int_equal(metadata_sub_count(NULL), 0);
  assert_null(metadata_sub_list(NULL));
  metadata_sub_free(c);
  assert_null(metadata_sub_list(c));
  assert_int_equal(metadata_sub_count(c), 0);
  free(c);
}

/* METADATA SUBS lists newest first; a repeated SUB does not move a key;
 * UNSUB takes it out of the listing and a fresh SUB puts it first. */
static void subs_lists_newest_first(void **state)
{
  struct Client *c = calloc(1, sizeof(*c));
  char buf[128];

  (void)state;
  assert_non_null(c);
  assert_int_equal(metadata_sub_add(c, "k1"), 0);
  assert_int_equal(metadata_sub_add(c, "k2"), 0);
  assert_int_equal(metadata_sub_add(c, "k3"), 0);
  assert_int_equal(metadata_sub_add(c, "k4"), 0);
  assert_int_equal(metadata_sub_add(c, "k5"), 0);
  assert_int_equal(metadata_sub_add(c, "k3"), 0);
  subs_listed(c, buf, sizeof(buf));
  assert_string_equal(buf, "k5 k4 k3 k2 k1");
  assert_int_equal(metadata_sub_del(c, "K3"), 0);
  assert_int_equal(metadata_sub_del(c, "k3"), -1);
  assert_int_equal(metadata_sub_check(c, "k3"), 0);
  assert_int_equal(metadata_sub_count(c), 4);
  subs_listed(c, buf, sizeof(buf));
  assert_string_equal(buf, "k5 k4 k2 k1");
  assert_int_equal(metadata_sub_del(c, "k5"), 0);   /* the newest */
  assert_int_equal(metadata_sub_del(c, "k1"), 0);   /* the oldest */
  subs_listed(c, buf, sizeof(buf));
  assert_string_equal(buf, "k4 k2");
  assert_int_equal(metadata_sub_add(c, "k3"), 0);
  subs_listed(c, buf, sizeof(buf));
  assert_string_equal(buf, "k3 k4 k2");
  assert_int_equal(metadata_sub_del(c, "k4"), 0);
  assert_int_equal(metadata_sub_del(c, "k2"), 0);
  assert_int_equal(metadata_sub_del(c, "k3"), 0);
  assert_int_equal(metadata_sub_count(c), 0);
  assert_null(metadata_sub_list(c));
  assert_int_equal(metadata_sub_del(c, "k3"), -1);
  /* Empty again, it takes keys again. */
  assert_int_equal(metadata_sub_add(c, "k6"), 0);
  assert_int_equal(metadata_sub_check(c, "k6"), 1);
  metadata_sub_free(c);
  free(c);
}

/* Many keys: half taken out (every other one, so removals land all over
 * any table), the rest still found, the listing still newest first. */
static void many_subscriptions_add_and_remove(void **state)
{
  struct Client *c = calloc(1, sizeof(*c));
  struct MetadataSub *s;
  char key[METADATA_KEY_LEN];
  int i, n;

  (void)state;
  assert_non_null(c);
  for (i = 0; i < 1000; i++) {
    snprintf(key, sizeof(key), "seance/s%04d", i);
    assert_int_equal(metadata_sub_add(c, key), 0);
  }
  assert_int_equal(metadata_sub_count(c), 1000);
  for (i = 0; i < 1000; i += 2) {
    snprintf(key, sizeof(key), "seance/s%04d", i);
    assert_int_equal(metadata_sub_del(c, key), 0);
  }
  assert_int_equal(metadata_sub_count(c), 500);
  for (i = 0; i < 1000; i++) {
    snprintf(key, sizeof(key), "SEANCE/S%04d", i);
    assert_int_equal(metadata_sub_check(c, key), i % 2);
  }
  /* Listing: s0999, s0997, ... s0001. */
  for (s = metadata_sub_list(c), i = 999, n = 0; s; s = s->next, i -= 2, n++) {
    snprintf(key, sizeof(key), "seance/s%04d", i);
    assert_string_equal(s->key, key);
  }
  assert_int_equal(n, 500);
  /* Put the removed ones back: now 1000 again, all found. */
  for (i = 0; i < 1000; i += 2) {
    snprintf(key, sizeof(key), "seance/s%04d", i);
    assert_int_equal(metadata_sub_add(c, key), 0);
  }
  assert_int_equal(metadata_sub_count(c), 1000);
  for (i = 0; i < 1000; i++) {
    snprintf(key, sizeof(key), "seance/s%04d", i);
    assert_int_equal(metadata_sub_check(c, key), 1);
  }
  metadata_sub_free(c);
  assert_null(metadata_sub_list(c));
  assert_int_equal(metadata_sub_count(c), 0);
  assert_int_equal(metadata_sub_check(c, "seance/s0001"), 0);
  metadata_sub_free(c);                 /* twice is harmless */
  free(c);
}

/* ------------------------------------------------------------------ */
/* The subscription walk at the intended scale (Task A4): 300 clients   */
/* each subscribed to 550 keys, one key change checked against all of   */
/* them.  The key is subscribed by none: a list is walked whole each   */
/* time.  1000 us per round or more called for a set: the list measured */
/* 2.2-3.7 ms, the set 18-50 us.  The case asserts only answers.        */
/* ------------------------------------------------------------------ */

#define WALK_CLIENTS 300
#define WALK_SUBS    550
#define WALK_ROUNDS  100

static void sub_walk_timing(void **state)
{
  struct Client **cl;
  struct timespec t0, t1;
  char key[METADATA_KEY_LEN];
  double us;
  int i, j, r, hits = 0;

  (void)state;
  cl = calloc(WALK_CLIENTS, sizeof(*cl));
  assert_non_null(cl);
  /* The sub functions touch only the client's own list. */
  for (i = 0; i < WALK_CLIENTS; i++) {
    cl[i] = calloc(1, sizeof(*cl[i]));
    assert_non_null(cl[i]);
    for (j = 0; j < WALK_SUBS; j++) {
      snprintf(key, sizeof(key), "seance/s%03d", j);
      assert_int_equal(metadata_sub_add(cl[i], key), 0);
    }
  }
  assert_int_equal(metadata_sub_count(cl[0]), WALK_SUBS);

  clock_gettime(CLOCK_MONOTONIC, &t0);
  for (r = 0; r < WALK_ROUNDS; r++)
    for (i = 0; i < WALK_CLIENTS; i++)
      hits += metadata_sub_check(cl[i], "avatar");
  clock_gettime(CLOCK_MONOTONIC, &t1);

  us = ((double)(t1.tv_sec - t0.tv_sec) * 1e6
        + (double)(t1.tv_nsec - t0.tv_nsec) / 1e3) / WALK_ROUNDS;
  print_message("sub_walk_timing: %d clients x %d subscriptions, a miss: "
                "%.1f us per round (mean of %d)\n",
                WALK_CLIENTS, WALK_SUBS, us, WALK_ROUNDS);
  assert_int_equal(hits, 0);

  for (i = 0; i < WALK_CLIENTS; i++) {
    metadata_sub_free(cl[i]);
    free(cl[i]);
  }
  free(cl);
}

/* ------------------------------------------------------------------ */
/* metadata_sub_move(): a bouncer revive hands the reviving connection's */
/* subscriptions to the held client (Client records only, no store)    */
/* ------------------------------------------------------------------ */

static struct Client *new_client(void)
{
  struct Client *c = calloc(1, sizeof(*c));

  assert_non_null(c);
  return c;
}

static void drop_client(struct Client *c)
{
  metadata_sub_free(c);
  free(c);
}

/** @a c's subscriptions as "k1,k2,..." in list order. */
static const char *subs_of(struct Client *c)
{
  static char buf[256];
  struct MetadataSub *s;

  buf[0] = '\0';
  for (s = metadata_sub_list(c); s; s = s->next) {
    if (buf[0])
      strcat(buf, ",");
    strcat(buf, s->key);
  }
  return buf;
}

static void sub_move_with_null_does_nothing(void **state)
{
  struct Client *a = new_client();

  (void)state;
  assert_int_equal(metadata_sub_add(a, "k1"), 0);
  metadata_sub_move(NULL, a);
  assert_string_equal(subs_of(a), "k1");
  metadata_sub_move(a, NULL);
  assert_string_equal(subs_of(a), "k1");
  metadata_sub_move(NULL, NULL);
  drop_client(a);
}

static void sub_move_to_itself_keeps_the_list(void **state)
{
  struct Client *a = new_client();

  (void)state;
  assert_int_equal(metadata_sub_add(a, "k1"), 0);
  assert_int_equal(metadata_sub_add(a, "k2"), 0);
  metadata_sub_move(a, a);
  assert_string_equal(subs_of(a), "k2,k1");
  drop_client(a);
}

static void sub_move_of_two_empty_lists(void **state)
{
  struct Client *to = new_client(), *from = new_client();

  (void)state;
  metadata_sub_move(to, from);
  assert_null(metadata_sub_list(to));
  assert_null(metadata_sub_list(from));
  drop_client(to);
  drop_client(from);
}

/* The held client's own list goes (freed: the suite runs clean under
 * valgrind), it takes the reviving connection's, and that one keeps none
 * (its Client is freed next: nothing may be freed twice). */
static void sub_move_replaces_the_list(void **state)
{
  struct Client *to = new_client(), *from = new_client();

  (void)state;
  assert_int_equal(metadata_sub_add(to, "old1"), 0);
  assert_int_equal(metadata_sub_add(to, "old2"), 0);
  assert_int_equal(metadata_sub_add(from, "new1"), 0);
  assert_int_equal(metadata_sub_add(from, "new2"), 0);
  metadata_sub_move(to, from);
  assert_string_equal(subs_of(to), "new2,new1");
  assert_null(metadata_sub_list(from));
  assert_int_equal(metadata_sub_count(from), 0);
  drop_client(from);
  assert_string_equal(subs_of(to), "new2,new1");
  drop_client(to);
}

/* A reviving connection that subscribed to nothing leaves the held client
 * with nothing. */
static void sub_move_from_an_empty_list_empties(void **state)
{
  struct Client *to = new_client(), *from = new_client();

  (void)state;
  assert_int_equal(metadata_sub_add(to, "old1"), 0);
  metadata_sub_move(to, from);
  assert_null(metadata_sub_list(to));
  assert_null(metadata_sub_list(from));
  drop_client(to);
  drop_client(from);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_account_with_rows_has_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_store_a_login_drops_the_keys_set_before_it, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_store_a_remote_login_drops_its_keys, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_store_a_remote_login_keeps_its_mode_keys, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_store_an_introduction_keeps_what_its_n_gave, setup, teardown),
    cmocka_unit_test_setup_teardown(an_account_without_rows_has_none, setup, teardown),
    cmocka_unit_test_setup_teardown(an_account_with_only_tombstones_has_none, setup, teardown),
    cmocka_unit_test_setup_teardown(a_server_managed_row_counts, setup, teardown),
    cmocka_unit_test_setup_teardown(the_name_is_folded, setup, teardown),
    cmocka_unit_test_setup_teardown(rows_list_skips_do_not_count, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_store_there_are_none, setup, teardown),
    cmocka_unit_test_setup_teardown(an_overlong_name_has_none, setup, teardown),
    cmocka_unit_test_setup_teardown(it_stops_at_the_first_row, setup, teardown),
    cmocka_unit_test_setup_teardown(the_marker_walk_hands_over_a_row_it_cannot_read, setup, teardown),
    cmocka_unit_test_setup_teardown(the_marker_walk_stops_at_a_row_it_cannot_read, setup, teardown),
    cmocka_unit_test_setup_teardown(a_full_account_keeps_the_newest_markers, setup, teardown),
    cmocka_unit_test_setup_teardown(markers_of_one_age_have_an_order, setup, teardown),
    cmocka_unit_test_setup_teardown(an_account_with_too_many_markers_does_not_grow, setup, teardown),
    cmocka_unit_test_setup_teardown(a_marker_moves_forward_by_number, setup, teardown),
    cmocka_unit_test_setup_teardown(a_timestamp_that_is_no_marker_is_not_stored, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stored_row_that_is_no_marker_gives_way, setup, teardown),
    cmocka_unit_test_setup_teardown(tombstones_are_purged_with_the_cache_expiry_off, setup, teardown),
    cmocka_unit_test_setup_teardown(tombstone_ttl_0_keeps_them, setup, teardown),
    cmocka_unit_test_setup_teardown(cache_rows_go_by_the_cache_ttl, setup, teardown),
    cmocka_unit_test_setup_teardown(a_tombstone_lives_at_least_the_limit, setup, teardown),
    cmocka_unit_test_setup_teardown(a_longer_tombstone_ttl_is_kept, setup, teardown),
    cmocka_unit_test_setup_teardown(tombstone_ttl_0_keeps_them_past_the_limit, setup, teardown),
    cmocka_unit_test_setup_teardown(a_limit_below_a_minute_is_a_minute, setup, teardown),
    cmocka_unit_test_setup_teardown(the_clear_floor_lives_at_least_the_limit, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_reads_every_live_row_first, setup, teardown),
    cmocka_unit_test_setup_teardown(a_floor_is_alive_while_its_tombstone_lives, setup, teardown),
    cmocka_unit_test_setup_teardown(the_clock_starts_past_every_stored_stamp, setup, teardown),
    cmocka_unit_test_setup_teardown(the_seed_is_bounded_like_a_peer, setup, teardown),
    cmocka_unit_test_setup_teardown(a_restart_does_not_jump_to_a_far_row, setup, teardown),
    cmocka_unit_test_setup_teardown(bad_rows_are_passed_over, setup, teardown),
    cmocka_unit_test_setup_teardown(old_rows_leave_the_clock_be, setup, teardown),
    cmocka_unit_test_setup_teardown(without_a_store_the_seed_does_nothing, setup, teardown),
    cmocka_unit_test(the_key_classes),
    cmocka_unit_test_setup_teardown(the_cap_counts_an_accounts_own_keys, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_counts_by_the_channel_list, setup, teardown),
    cmocka_unit_test(the_advertised_total),
    cmocka_unit_test_setup_teardown(a_registering_connection_has_an_account_once_sasl_succeeded, setup, teardown),
    cmocka_unit_test_setup_teardown(a_sasl_identity_without_the_completed_login_is_not_an_account, setup, teardown),
    cmocka_unit_test_setup_teardown(the_notes_kept_are_bounded_by_the_connections_cap_now, setup, teardown),
    cmocka_unit_test_setup_teardown(each_holders_ceiling_is_four_times_its_cap_never_under_80, setup, teardown),
    cmocka_unit_test_setup_teardown(a_newer_channel_row_wins, setup, teardown),
    cmocka_unit_test_setup_teardown(a_local_write_beats_a_row_from_a_fast_peer, setup, teardown),
    cmocka_unit_test_setup_teardown(a_wipe_stamps_each_key_past_its_own_row, setup, teardown),
    cmocka_unit_test_setup_teardown(an_undecodable_clock_does_not_pin_the_key, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_written_before_the_wipe_loses_at_the_next_registration, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_with_no_clock_is_wiped_with_a_tombstone, setup, teardown),
    cmocka_unit_test_setup_teardown(a_write_over_an_undecodable_clock_goes_ahead, setup, teardown),
    cmocka_unit_test_setup_teardown(a_registered_channels_undecodable_clock_does_not_pin_the_key, setup, teardown),
    cmocka_unit_test_setup_teardown(a_write_after_a_wipe_survives_the_next_registration, setup, teardown),
    cmocka_unit_test_setup_teardown(a_wipe_leaves_a_key_it_cannot_beat, setup, teardown),
    cmocka_unit_test_setup_teardown(a_taken_stamp_moves_the_clock_as_a_rows_does, setup, teardown),
    cmocka_unit_test_setup_teardown(a_refused_client_write_is_not_applied, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_at_the_edge_does_not_take_the_clock_past_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_delete_or_rewrite_beats_a_far_row, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_floor_says_when_it_rose, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_tombstone_blocks_an_older_row, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unstamped_channel_row_loses, setup, teardown),
    cmocka_unit_test_setup_teardown(a_registered_channel_stores_the_rows_stamp, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_tombstone_expires, setup, teardown),
    cmocka_unit_test_setup_teardown(a_ts_lost_channel_keeps_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(channel_memory_drop_leaves_the_store, setup, teardown),
    cmocka_unit_test_setup_teardown(a_loaded_channel_keeps_the_stored_stamps, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_write_here_is_the_newest, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_clear_floor_converts_older_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(a_set_after_a_clear_on_a_slower_server_is_not_converted, setup, teardown),
    cmocka_unit_test_setup_teardown(a_clear_does_not_lower_the_floor_in_force, setup, teardown),
    cmocka_unit_test_setup_teardown(a_clear_before_registration_raises_its_floor_from_the_wall_clock, setup, teardown),
    cmocka_unit_test_setup_teardown(a_clear_before_registration_with_no_store_sends_its_floor, setup, teardown),
    cmocka_unit_test_setup_teardown(a_channels_tombstones_are_bounded, setup, teardown),
    cmocka_unit_test_setup_teardown(the_count_runs_to_the_callers_limit, setup, teardown),
    cmocka_unit_test_setup_teardown(fingerprint_same_rows_any_write_order, setup, teardown),
    cmocka_unit_test_setup_teardown(fingerprint_sees_a_delete, setup, teardown),
    cmocka_unit_test_setup_teardown(fingerprint_skips_internal_keys, setup, teardown),
    cmocka_unit_test_setup_teardown(fingerprint_capped_walk_is_unknown, setup, teardown),
    cmocka_unit_test_setup_teardown(walk_from_resumes_after_key, setup, teardown),
    cmocka_unit_test_setup_teardown(walk_from_null_is_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(the_whole_walk_is_live_rows_then_markers, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_error_in_a_walk_is_an_error, setup, teardown),
    cmocka_unit_test(who_may_view),
    cmocka_unit_test(who_may_write),
    cmocka_unit_test(a_device_views_and_writes_by_its_primarys_status),
    cmocka_unit_test_setup_teardown(a_stranger_is_told_only_of_a_public_row, setup, teardown),
    cmocka_unit_test_setup_teardown(a_strangers_walk_passes_the_private_rows, setup, teardown),
    cmocka_unit_test(a_subscription_is_kept_once),
    cmocka_unit_test(subs_lists_newest_first),
    cmocka_unit_test(many_subscriptions_add_and_remove),
    cmocka_unit_test(sub_walk_timing),
    cmocka_unit_test(sub_move_with_null_does_nothing),
    cmocka_unit_test(sub_move_to_itself_keeps_the_list),
    cmocka_unit_test(sub_move_of_two_empty_lists),
    cmocka_unit_test(sub_move_replaces_the_list),
    cmocka_unit_test(sub_move_from_an_empty_list_empties),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* The rest of the ircd                                                */
/* ------------------------------------------------------------------ */

/* What metadata.o reaches beyond the store: the client side (memory,
 * notifications, replies), bouncer sessions (the clock is the real one).  The paths under
 * test reach none of it. */
static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  print_error("%s() reached: not the store path under test\n", what);
  abort();
}

struct Client *GlobalClientList;
const char *batch_current_id(struct Client *cli) { never("batch_current_id"); }
struct BouncerSession *bounce_get_session(struct Client *cptr) { never("bounce_get_session"); }
int bounce_umode_flag_synced(int flag) { never("bounce_umode_flag_synced"); }
const char *get_visibility_str(struct MetadataEntry *entry) { never("get_visibility_str"); }
void mdsync_on_attach(struct Client *cptr, const char *account) { never("mdsync_on_attach"); }
int metadata_memory_stamp_take(const char *account, const char *key, const struct md_version *v) { never("metadata_memory_stamp_take"); }
void metadata_emit_versioned(struct Client *src, struct Client *one, struct Client *butone, const char *account, const char *key, const struct md_version *v) { never("metadata_emit_versioned"); }
void metadata_notify_subscribers_butone(const char *target, const char *key, const char *value, int visibility, struct Client *butone) { never("metadata_notify_subscribers_butone"); }
void metadata_notify_subscribers_change(const char *target, const char *key, const char *value, int visibility, int old_visibility, struct Client *butone) { never("metadata_notify_subscribers_change"); }
void send_batch_end(struct Client *to) { never("send_batch_end"); }
int send_batch_start(struct Client *to, const char *type) { never("send_batch_start"); }
void send_fail(struct Client *to, const char *command, const char *code, const char *context, const char *description) { never("send_fail"); }
void sendrawto_one(struct Client *to, const char *pattern, ...) { never("sendrawto_one"); }
int send_reply(struct Client *to, int reply, ...) { never("send_reply"); }
int umode_class_default(struct Client *cptr, int flag) { never("umode_class_default"); }
void umode_sync_apply(struct Client *cptr, int flag, int on) { never("umode_sync_apply"); }
void umode_sync_apply_butone(struct Client *cptr, int flag, int on, struct Client *untold) { never("umode_sync_apply_butone"); }
