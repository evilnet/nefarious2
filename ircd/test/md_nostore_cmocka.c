/*
 * md_nostore_cmocka.c - a stamped account row on a server with no
 * metadata store (M8)
 *
 * A server whose store did not open cannot judge a peer's stamped row
 * ("MD =<account> <stamp> <key> <flags> [:value]") against its own, but
 * the servers behind it still need the row.  These cases hold
 * ms_metadata to that, on the REAL code:
 *
 *  - with no store, a live row and a tombstone are applied to memory and
 *    relayed on, unchanged, to every other link; a delete is told as the
 *    entry it removes was visible, and to nobody when none was held;
 *  - with no store, a row is judged against the last one of the key taken
 *    or written here (the stamp table: key spelling folded, an equal
 *    stamp settled by the LWW tie rules, unstamped writes noted), and a
 *    row that changes nothing memory holds is relayed and told to nobody;
 *  - with a store, the merge decides, as before: a row it keeps the local
 *    version over (0) is not relayed, and one it could not store (-1) is
 *    relayed, not applied, and told once per link.
 *
 * m_metadata.c is included, compiled with -ffunction-sections and linked
 * with --gc-sections (as md_batch_fail_cmocka does), with the real
 * metadata_lww.o; what the handler reaches of the rest of the ircd is the
 * test's, below.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#include "../m_metadata.c"
#pragma GCC diagnostic pop

#define NOW_MS 1700000000000ULL

/* ------------------------------------------------------------------ */
/* The ircd around ms_metadata                                         */
/* ------------------------------------------------------------------ */

struct Client me;
struct Client *GlobalClientList;
struct Client *LocalClientArray[MAXCONNECTIONS];
int HighestFd;
int log_inassert;

static void never(const char *what)
{
  fail_msg("not expected: %s", what);
}

static int store_up;              /**< metadata_lmdb_is_available() */
static int merge_answer;          /**< metadata_account_merge() */
static int merges;
static struct md_chunk chunk;

static int applied;
static char applied_value[64];
static int applied_null;
static int applied_vis, applied_tell;
static int emitted;
static struct Client *emitted_src, *emitted_butone;
static int emitted_tombstone;

int metadata_lmdb_is_available(void) { return store_up; }
static int stamps_seen;           /**< metadata_stamp_seen() */
void metadata_stamp_seen(const struct md_stamp *st) { (void)st; stamps_seen++; }
/* As the real one (db_casefold.c, which brings the store with it). */
void db_casefold_bytes(char *dst, const char *src, size_t n)
{
  size_t i;

  for (i = 0; i < n; i++)
    dst[i] = ToLower(src[i]);
}
static int store_errors;          /**< mdsync_store_error_notice() */
void mdsync_store_error_notice(struct Client *l, const char *t, const char *k)
{
  (void)l; (void)t; (void)k;
  store_errors++;
}
static int memory_keys, memory_held;   /**< metadata_account_memory_keys() */
int metadata_account_memory_keys(const char *a, const char *k, int *held)
{
  (void)a; (void)k;
  *held = memory_held;
  return memory_keys;
}
struct md_chunk *mdsync_link_chunk(struct Client *link) { (void)link; return &chunk; }
uint64_t hlc_wall_clock_ms(void) { return NOW_MS; }
uint64_t hlc_max_forward_ms(void) { return 60000; }
static int floor_converts;        /**< the account's CLEAR floor is above the row */
int metadata_floor_converts(const char *account, const char *key,
                            const struct md_version *in, struct md_stamp *floor)
{
  (void)account; (void)key;
  if (!floor_converts || in->tombstone)
    return 0;
  *floor = in->st;
  floor->ms += 1000;
  return 1;
}
int metadata_account_get_version(const char *account, const char *key,
                                 struct md_version *out, char *valbuf, size_t vlen)
{
  (void)account; (void)key; (void)out; (void)valbuf; (void)vlen;
  return -1;
}
int metadata_account_merge(const char *account, const char *key,
                           const struct md_version *in)
{
  (void)account; (void)key; (void)in;
  merges++;
  return merge_answer;
}
void metadata_account_apply_memory_ex(const char *account, const char *key,
                                      const char *value, int vis,
                                      struct Client *quiet,
                                      struct Client *butone, int tell)
{
  (void)account; (void)key; (void)quiet; (void)butone;
  applied++;
  applied_vis = vis;
  applied_tell = tell;
  applied_null = !value;
  ircd_strncpy(applied_value, value ? value : "", sizeof(applied_value));
}
void metadata_emit_versioned(struct Client *src, struct Client *one,
                             struct Client *butone, const char *account,
                             const char *key, const struct md_version *v)
{
  (void)account; (void)key;
  assert_null(one);
  emitted++;
  emitted_src = src;
  emitted_butone = butone;
  emitted_tombstone = v->tombstone;
}

/* What the receive check reaches: the ceiling is 100 keys. */
static int key_counts;             /**< metadata_key_counts() */
int metadata_key_counts(const char *key, int is_channel) { (void)key; (void)is_channel; return key_counts; }
int metadata_key_is_server_managed(const char *key) { (void)key; return 0; }
int metadata_key_ceiling(enum md_holder who) { (void)who; return 100; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/* The rest of what ms_metadata reaches: not these cases' paths. */
size_t client_find_by_session_id(const char *s, struct Client **o, size_t m) { never("client_find_by_session_id"); return 0; }
int feature_int(enum Feature feat) { (void)feat; return 0; }
struct Membership *find_channel_member(struct Client *c, struct Channel *ch) { never("find_channel_member"); return NULL; }
struct Membership *find_member_link(struct Channel *ch, const struct Client *c) { never("find_member_link"); return NULL; }
struct Channel *hSeekChannel(const char *name) { never("hSeekChannel"); return NULL; }
struct Client *hSeekClient(const char *name, int mask) { never("hSeekClient"); return NULL; }
void mdsync_answer_pull(struct Client *l, unsigned long s, char sc, char *a[], int n) { never("mdsync_answer_pull"); }
void mdsync_answer_pull_items(struct Client *l, unsigned long s, char sc, const struct md_pull_item it[], int n) { never("mdsync_answer_pull_items"); }
void mdsync_refused_pull_notice(struct Client *l) { never("mdsync_refused_pull_notice"); }
int mdsync_floor_receive(struct Client *c, struct Client *s, char sigil, const char *t, const struct md_stamp *st, time_t ts) { never("mdsync_floor_receive"); return 0; }
static int limit_notices;
void mdsync_limit_notice(struct Client *l, const char *t, const char *k, const char *w) { limit_notices++; }
void mdsync_on_pull_end(struct Client *l, unsigned long s) { never("mdsync_on_pull_end"); }
void mdsync_on_pull_more(struct Client *l, unsigned long s, const char *a,
                         const char *k) { never("mdsync_on_pull_more"); }
void mdsync_session_miss_notice(struct Client *l, struct Client *s, const char *t,
                                const char *k, size_t a, size_t b) { never("mdsync_session_miss_notice"); }
int metadata_account_count_keys(const char *a, int l) { never("metadata_account_count_keys"); return 0; }
int metadata_account_get(const char *a, const char *k, char *v) { never("metadata_account_get"); return -1; }
static int live_vis = -1;         /**< the held entry's visibility, -1: none */
static const char *live_value = "held.png";   /**< and its value */
int metadata_account_live_vis(const char *a, const char *k, int *v)
{
  (void)a; (void)k;
  if (live_vis < 0)
    return 0;
  *v = live_vis;
  return 1;
}
int metadata_account_memory_row(const char *a, const char *k, struct md_version *out)
{
  (void)a; (void)k;
  if (live_vis < 0)
    return 0;
  memset(out, 0, sizeof(*out));
  out->vis = live_vis;
  out->value = live_value;
  out->vlen = strlen(live_value);
  return 1;
}
/** A second client of the account holds nothing of the key (a login
 * emptied its memory, or it was introduced after the row). */
static int another_lacks;
/* Client by client, as the real one (md_nostore_memory_cmocka holds that
 * one to it): the client holding live_value, when live_vis says there is
 * one, and the client another_lacks adds. */
int metadata_account_memory_unchanged(const char *a, const char *k,
                                      const struct md_version *in)
{
  struct md_version held;

  (void)a; (void)k;
  if (live_vis < 0 || another_lacks)
    if (!md_row_unchanged(NULL, in))
      return 0;
  if (live_vis < 0)
    return 1;
  memset(&held, 0, sizeof(held));
  held.vis = live_vis;
  held.value = live_value;
  held.vlen = strlen(live_value);
  return md_row_unchanged(&held, in);
}
int metadata_account_put_versioned(const char *a, const char *k, const char *v, int vis,
                                   const struct md_stamp *st) { never("metadata_account_put_versioned"); return -1; }
int metadata_account_stamp_past(const char *a, const char *k, struct md_stamp *st) { never("metadata_account_stamp_past"); return -1; }
int metadata_burst_lost(struct Client *l, struct Channel *ch) { never("metadata_burst_lost"); return 0; }
int metadata_channel_floor_converts(struct Channel *ch, const char *k, const struct md_version *in,
                                    struct md_stamp *f) { never("metadata_channel_floor_converts"); return 0; }
int metadata_channel_get_version(struct Channel *ch, const char *k, struct md_version *o,
                                 char *b, size_t l) { never("metadata_channel_get_version"); return -1; }
int metadata_channel_merge(struct Channel *ch, const char *k, const struct md_version *in,
                           int *ov) { never("metadata_channel_merge"); return -1; }
int metadata_count_channel(struct Channel *ch) { never("metadata_count_channel"); return 0; }
int metadata_count_client(struct Client *c) { never("metadata_count_client"); return 0; }
void metadata_emit_channel_versioned(struct Client *s, struct Client *o, struct Client *b,
                                     const char *ch, const char *k,
                                     const struct md_version *v) { never("metadata_emit_channel_versioned"); }
int metadata_entry_viewable(struct Client *v, struct Client *o, struct Channel *ch, int vis) { never("metadata_entry_viewable"); return 0; }
struct MetadataEntry *metadata_get_channel(struct Channel *ch, const char *k) { never("metadata_get_channel"); return NULL; }
struct MetadataEntry *metadata_get_client(struct Client *c, const char *k) { never("metadata_get_client"); return NULL; }
enum md_holder metadata_holder_of(const struct Client *c) { never("metadata_holder_of"); return MD_HOLDER_ACCOUNT; }
int metadata_key_cap(enum md_holder who) { (void)who; return 50; }   /* the notice names it */
int metadata_set_client(struct Client *c, const char *k, const char *v, int vis) { never("metadata_set_client"); return -1; }
static struct md_stamp now_stamp;  /**< metadata_stamp_now() */
struct md_stamp metadata_stamp_now(void) { return now_stamp; }
int metadata_sub_check(struct Client *c, const char *k) { never("metadata_sub_check"); return 0; }
static int relayed_unstamped;     /**< sendcmdto_serv_butone_v3() */
void sendcmdto_serv_butone_v3(struct Client *f, const char *c, const char *t, struct Client *o,
                              const char *p, ...) { relayed_unstamped++; }
void sendrawto_one(struct Client *to, const char *p, ...) { never("sendrawto_one"); }

/* ------------------------------------------------------------------ */
/* A row from a peer                                                   */
/* ------------------------------------------------------------------ */

static struct Client peer;
static unsigned long long next_ms;   /**< each row's stamp, unless at_ms */
static unsigned long long at_ms;     /**< the next row's stamp, once */
static const char *row_key = "avatar";   /**< the rows' key */

/** "MD =ann <ms>.0.7 avatar <flags> [:value]" from the peer: each row
 * later than the one before, unless at_ms says otherwise. */
static void row_from_peer(const char *flags, const char *value)
{
  static char buf[6][64];
  char stamp[40];
  const char *in[6] = { "AB", "=ann", stamp, row_key, flags,
                        value ? value : "" };
  char *parv[7];
  int i, parc = value ? 6 : 5;

  snprintf(stamp, sizeof(stamp), "%llu.0.7", at_ms ? at_ms : next_ms++);
  at_ms = 0;

  for (i = 0; i < parc; i++) {
    snprintf(buf[i], sizeof(buf[i]), "%s", in[i]);
    parv[i] = buf[i];
  }
  parv[parc] = NULL;
  applied = emitted = merges = 0;
  emitted_butone = NULL;
  assert_int_equal(ms_metadata(&peer, &peer, parc, parv), 0);
}

/** metadata_memory_stamp_take() with a live row of value "v" at @a st. */
static int take(const char *account, const char *key, const struct md_stamp *st)
{
  struct md_version v;

  memset(&v, 0, sizeof(v));
  v.st = *st;
  v.value = "v";
  v.vlen = 1;
  return metadata_memory_stamp_take(account, key, &v);
}

/** The table says what it notes (metadata_memory_stamp_noted()): the
 * stamp of the last row taken of the key, whatever the spelling of the
 * account or the key; nothing for a key or an account it holds no note
 * of, or a name too long to be one. */
static void the_table_says_what_it_notes(void **state)
{
  struct md_stamp st, later, out;
  char longkey[METADATA_KEY_LEN + 8];

  (void)state;
  memset(&st, 0, sizeof(st));
  st.ms = 1700000001000ULL;
  st.logical = 3;
  st.node = 5;
  assert_int_equal(metadata_memory_stamp_noted("ann", "avatar", &out), 0);
  assert_int_equal(take("ann", "Avatar", &st), 1);
  memset(&out, 0, sizeof(out));
  assert_int_equal(metadata_memory_stamp_noted("ANN", "avatar", &out), 1);
  assert_int_equal(md_stamp_cmp(&out, &st), 0);

  later = st;
  later.ms += 65000;                            /* a later row is the note */
  assert_int_equal(take("ann", "avatar", &later), 1);
  assert_int_equal(metadata_memory_stamp_noted("ann", "AVATAR", &out), 1);
  assert_int_equal(md_stamp_cmp(&out, &later), 0);

  assert_int_equal(metadata_memory_stamp_noted("ann", "other", &out), 0);
  assert_int_equal(metadata_memory_stamp_noted("bob", "avatar", &out), 0);
  memset(longkey, 'k', sizeof(longkey) - 1);
  longkey[sizeof(longkey) - 1] = '\0';
  assert_int_equal(metadata_memory_stamp_noted("ann", longkey, &out), 0);
  assert_int_equal(metadata_memory_stamp_noted(NULL, "avatar", &out), 0);
}

static int setup(void **state)
{
  int b;

  (void)state;
  for (b = 0; b < MD_MEM_STAMPS_BUCKETS; b++)
    while (md_mem_stamps[b]) {
      struct md_mem_acct *a = md_mem_stamps[b];
      md_mem_stamps[b] = a->next;
      while (a->keys) {
        struct md_mem_key *k = a->keys;
        a->keys = k->next;
        MyFree(k);
      }
      MyFree(a);
    }
  memset(md_mem_by_n, 0, sizeof(md_mem_by_n));
  memset(md_mem_by_n_tail, 0, sizeof(md_mem_by_n_tail));
  md_mem_by_n_top = 0;
  md_mem_stamps_n = 0;
  next_ms = 1700000000000ULL;
  at_ms = 0;
  memset(&chunk, 0, sizeof(chunk));
  store_up = 0;
  merge_answer = -1;
  live_vis = -1;
  live_value = "held.png";
  another_lacks = 0;
  floor_converts = 0;
  row_key = "avatar";
  stamps_seen = key_counts = memory_keys = memory_held = limit_notices = 0;
  store_errors = relayed_unstamped = 0;
  applied = emitted = merges = 0;
  memset(&now_stamp, 0, sizeof(now_stamp));
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** No store: the row is applied to memory and relayed past the sender. */
static void with_no_store_a_row_is_applied_and_relayed(void **state)
{
  (void)state;
  row_from_peer("*", "pic.png");
  assert_int_equal(merges, 0);
  assert_int_equal(applied, 1);
  assert_string_equal(applied_value, "pic.png");
  assert_int_equal(emitted, 1);
  assert_ptr_equal(emitted_butone, &peer);
  assert_int_equal(emitted_tombstone, 0);

  assert_int_equal(applied_tell, 1);

  row_from_peer("D", NULL);                       /* a tombstone */
  assert_int_equal(applied, 1);
  assert_true(applied_null);
  assert_int_equal(emitted, 1);
  assert_int_equal(emitted_tombstone, 1);
}

/** No store: a delete is told as the entry it removes was visible (a
 * private one to the account alone), and to nobody when none was held;
 * relayed either way. */
static void with_no_store_a_delete_keeps_its_visibility(void **state)
{
  (void)state;
  live_vis = METADATA_VIS_PRIVATE;
  row_from_peer("D", NULL);
  assert_int_equal(applied_vis, METADATA_VIS_PRIVATE);
  assert_int_equal(applied_tell, 1);
  assert_int_equal(emitted, 1);

  live_vis = -1;                                  /* nothing held here */
  row_from_peer("D", NULL);
  assert_int_equal(applied_tell, 0);
  assert_int_equal(emitted, 1);
}

/** No store: a row no later than the last one of the key taken or
 * written here is dropped -- not applied, not relayed -- as a merge drops
 * it.  A side that missed a later write relinks and sends its older row;
 * taking it would undo that write here (and for a mode key flip the
 * user's mode network-wide). */
static void with_no_store_an_older_row_is_dropped(void **state)
{
  struct md_stamp st = { 1700000001000ULL, 0, 3 };

  (void)state;
  at_ms = 1700000000500ULL;
  row_from_peer("*", "new.png");
  assert_int_equal(applied, 1);
  assert_int_equal(emitted, 1);

  at_ms = 1700000000100ULL;                       /* the relinked side's */
  row_from_peer("*", "old.png");
  assert_int_equal(applied, 0);
  assert_int_equal(emitted, 0);

  at_ms = 1700000000500ULL;                       /* the same row again */
  row_from_peer("*", "new.png");
  assert_int_equal(applied, 0);
  assert_int_equal(emitted, 0);

  /* A write made here (metadata_account_write notes its stamp) beats a
   * peer's row stamped before it; the account is matched in any case. */
  assert_int_equal(take("ANN", "avatar", &st), 1);
  at_ms = 1700000000900ULL;
  row_from_peer("D", NULL);
  assert_int_equal(applied, 0);
  assert_int_equal(emitted, 0);

  at_ms = 1700000001001ULL;                       /* later: taken */
  row_from_peer("*", "newer.png");
  assert_int_equal(applied, 1);
  assert_int_equal(emitted, 1);
}

/** Fill the stamp table to its bound: @a n keys of @a account, the rest
 * spread over accounts of 64 keys, all stamped @a st. */
static void fill_stamps(const char *account, int n, const struct md_stamp *st)
{
  char acct[32], key[32];
  int i;

  for (i = 0; i < n; i++) {
    snprintf(key, sizeof(key), "k%d", i);
    assert_int_equal(take(account, key, st), 1);
  }
  for (i = 0; md_mem_stamps_n < MD_MEM_STAMPS_MAX; i++) {
    snprintf(acct, sizeof(acct), "crowd%d", i / 64);
    snprintf(key, sizeof(key), "k%d", i % 64);
    assert_int_equal(take(acct, key, st), 1);
  }
}

/** No store, the stamp table full: a new key is always kept, and takes
 * the place of the oldest-stamped key of the account holding the most --
 * never a small account's before its own.  A key that is held is judged
 * as ever. */
static void with_no_store_a_full_table_evicts_from_the_biggest(void **state)
{
  struct md_stamp old = { 1700000000100ULL, 0, 1 }, newer = { 1700000000200ULL, 0, 1 };
  struct md_stamp before = { 1700000000050ULL, 0, 1 }, newest = { 1700000000300ULL, 0, 1 };
  char key[32];
  int i;

  (void)state;
  assert_int_equal(take("Bob", "avatar", &newer), 1);
  assert_int_equal(take("big", "first", &old), 1);
  fill_stamps("big", 200, &newer);
  assert_int_equal(md_mem_stamps_n, MD_MEM_STAMPS_MAX);

  /* A newcomer's key is kept and judged; big pays, oldest first. */
  assert_int_equal(take("cat", "avatar", &newest), 1);
  assert_int_equal(md_mem_stamps_n, MD_MEM_STAMPS_MAX);
  assert_int_equal(take("cat", "avatar", &newer), 0);
  assert_int_equal(take("big", "first", &before), 1);   /* gone */
  assert_int_equal(md_mem_stamps_n, MD_MEM_STAMPS_MAX);   /* big pays again */

  /* Bob, small, an existing account adding a key: kept, and his first
   * still judged.  Churn far past the bound costs Bob nothing. */
  assert_int_equal(take("bob", "mode", &newest), 1);
  for (i = 0; i < 1000; i++) {
    snprintf(key, sizeof(key), "churn%d", i);
    assert_int_equal(take("big", key, &newest), 1);
  }
  assert_int_equal(md_mem_stamps_n, MD_MEM_STAMPS_MAX);
  assert_int_equal(take("bob", "avatar", &old), 0);
  assert_int_equal(take("bob", "mode", &newer), 0);
  assert_int_equal(take("cat", "avatar", &newer), 0);
}

/** No store: an account keeps at most MD_MEM_BY_N keys, a new one past
 * them taking the place of its own oldest-stamped; the table does not
 * grow, and another account's keys are still judged. */
static void with_no_store_an_account_keeps_a_bounded_list(void **state)
{
  struct md_stamp old = { 1700000000100ULL, 0, 1 }, newer = { 1700000000200ULL, 0, 1 };
  struct md_stamp before = { 1700000000050ULL, 0, 1 };
  char key[32];
  int i;

  (void)state;
  assert_int_equal(take("bob", "avatar", &newer), 1);
  assert_int_equal(take("ann", "k0", &old), 1);
  for (i = 1; i < MD_MEM_BY_N; i++) {
    snprintf(key, sizeof(key), "k%d", i);
    assert_int_equal(take("ann", key, &newer), 1);
  }
  assert_int_equal(md_mem_stamps_n, 1 + MD_MEM_BY_N);
  assert_int_equal(take("Ann", "one-more", &newer), 1);
  assert_int_equal(md_mem_stamps_n, 1 + MD_MEM_BY_N);
  assert_int_equal(take("ann", "one-more", &old), 0);
  assert_int_equal(take("ann", "k0", &before), 1);   /* gone */
  assert_int_equal(take("bob", "avatar", &old), 0);
}

/** No store: a delete is noted whether or not anything here holds the
 * key, so an older row of the key that arrives after it -- in flight when
 * the delete was made, or from a side relinking -- does not put the key
 * back (the 2026-11-13 rule: a delete beats an older value). */
static void with_no_store_a_delete_beats_an_older_row(void **state)
{
  (void)state;
  memory_held = 0;
  at_ms = 1700000002000ULL;
  row_from_peer("D", NULL);                       /* a delete, nothing held */
  assert_int_equal(emitted, 1);
  at_ms = 1700000001000ULL;                       /* the older set, late */
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 0);                   /* dropped */
  assert_int_equal(emitted, 0);
}

/** No store (M8 fix round): a taken row's stamp is seen, as a merge sees
 * it, so a write made here after it stamps later. */
static void with_no_store_a_row_s_stamp_is_seen(void **state)
{
  (void)state;
  row_from_peer("*", "pic.png");
  assert_int_equal(stamps_seen, 1);
  row_from_peer("D", NULL);
  assert_int_equal(stamps_seen, 2);
}

/** No store (M8 fix round): the receive ceiling counts the account's keys
 * in memory.  A new key past it is not applied (opers told), but still
 * relayed; one held already is an update, and is. */
static void with_no_store_the_ceiling_counts_memory(void **state)
{
  (void)state;
  key_counts = 1;
  memory_keys = 100;
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 0);
  assert_int_equal(limit_notices, 1);
  assert_int_equal(emitted, 1);

  memory_held = 1;
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 1);
  assert_int_equal(emitted, 1);

  memory_held = 0;
  memory_keys = 99;
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 1);
}

/** No store (M8 fix round): the table folds the key as the store folds it.
 * A row noted under "Avatar" (a live relay carries the writer's
 * spelling) judges a row of "avatar" (a store-backed server's burst
 * carries the folded one): an older one is dropped, not applied over the
 * newer value memory holds. */
static void with_no_store_key_spelling_is_one_row(void **state)
{
  struct md_stamp later = { 1700000001000ULL, 0, 3 };
  struct md_stamp earlier = { 1700000000500ULL, 0, 7 };

  (void)state;
  assert_int_equal(take("ann", "Avatar", &later), 1);
  assert_int_equal(take("ann", "avatar", &earlier), 0);
  assert_int_equal(take("ANN", "AVATAR", &earlier), 0);

  row_key = "Mode";                               /* on the wire, too */
  at_ms = 1700000002000ULL;
  row_from_peer("*", "on");
  assert_int_equal(applied, 1);
  row_key = "mode";
  at_ms = 1700000001500ULL;
  row_from_peer("*", "off");
  assert_int_equal(applied + emitted, 0);
}

/** No store: an equal stamp is settled as md_lww_take settles it (a
 * storeless server bursts 0.0.0 for every key): of two live rows the
 * larger value wins, a live row beats a delete, two deletes keep. */
static void with_no_store_an_equal_stamp_follows_the_tie_rules(void **state)
{
  (void)state;
  at_ms = 1700000000000ULL;
  row_from_peer("*", "b.png");
  assert_int_equal(applied, 1);

  at_ms = 1700000000000ULL;                       /* smaller: kept */
  row_from_peer("*", "a.png");
  assert_int_equal(applied + emitted, 0);

  at_ms = 1700000000000ULL;                       /* larger: taken */
  row_from_peer("*", "c.png");
  assert_int_equal(applied, 1);
  assert_int_equal(emitted, 1);
  assert_string_equal(applied_value, "c.png");

  at_ms = 1700000000000ULL;                       /* a delete loses */
  row_from_peer("D", NULL);
  assert_int_equal(applied + emitted, 0);

  /* A delete first, then a live row of its stamp: the live row wins. */
  row_key = "other";
  at_ms = 1700000000000ULL;
  row_from_peer("D", NULL);
  assert_int_equal(emitted, 1);
  at_ms = 1700000000000ULL;
  row_from_peer("D", NULL);                       /* two deletes: kept */
  assert_int_equal(emitted, 0);
  at_ms = 1700000000000ULL;
  row_from_peer("*", "x");
  assert_int_equal(applied, 1);
  assert_int_equal(emitted, 1);
}

/** No store: past the bytes the table keeps of a value, a tie is still
 * settled where they differ, and kept where they do not. */
static void with_no_store_a_tie_on_a_long_value(void **state)
{
  struct md_version v;
  char a[80], b[80];

  (void)state;
  memset(&v, 0, sizeof(v));
  memset(a, 'm', sizeof(a) - 1);
  a[sizeof(a) - 1] = '\0';
  v.value = a;
  v.vlen = strlen(a);
  assert_int_equal(metadata_memory_stamp_take("ann", "k", &v), 1);
  memcpy(b, a, sizeof(b));
  b[3] = 'z';                                     /* larger, in the head */
  v.value = b;
  assert_int_equal(metadata_memory_stamp_take("ann", "k", &v), 1);
  b[3] = 'a';                                     /* smaller */
  assert_int_equal(metadata_memory_stamp_take("ann", "k", &v), 0);
  b[3] = 'z';
  b[70] = 'z';                                    /* differs past the head */
  assert_int_equal(metadata_memory_stamp_take("ann", "k", &v), 0);
  b[10] = '\0';                                   /* a prefix: shorter loses */
  v.vlen = 10;
  assert_int_equal(metadata_memory_stamp_take("ann", "k", &v), 0);
}

/** No store: a live row of the value and visibility memory holds already,
 * under a newer stamp, is relayed and noted but told to nobody, as a
 * store's merge answers 2 for it. */
static void with_no_store_an_unchanged_value_is_not_told_again(void **state)
{
  (void)state;
  live_vis = METADATA_VIS_PUBLIC;
  live_value = "pic.png";
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 1);
  assert_int_equal(applied_tell, 0);
  assert_int_equal(emitted, 1);

  row_from_peer("P", "pic.png");                  /* made private: told */
  assert_int_equal(applied_tell, 1);
  row_from_peer("*", "new.png");                  /* a new value: told */
  assert_int_equal(applied_tell, 1);
}

/** No store: what is unchanged is judged client by client.  One client of
 * the account holds the value and another holds nothing of the key (a
 * login emptied its memory, or it was introduced later): the row changes
 * that one's memory, so it is told, as a row that changes the stored one
 * is.  Once every client holds it, it is told to nobody. */
static void with_no_store_a_client_lacking_the_value_is_told(void **state)
{
  (void)state;
  live_vis = METADATA_VIS_PUBLIC;
  live_value = "pic.png";
  another_lacks = 1;
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 1);
  assert_int_equal(applied_tell, 1);
  assert_int_equal(emitted, 1);

  another_lacks = 0;
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 1);
  assert_int_equal(applied_tell, 0);
  assert_int_equal(emitted, 1);

  /* A delete: the client holding nothing changes nothing of the verdict
   * (the other's entry goes, and is told as it was visible). */
  another_lacks = 1;
  live_vis = METADATA_VIS_PRIVATE;
  row_from_peer("D", NULL);
  assert_int_equal(applied_tell, 1);
  assert_int_equal(applied_vis, METADATA_VIS_PRIVATE);
}

/** No store: the unstamped "*account" form is noted under a stamp of now,
 * as a store stamps it at receipt, so an older stamped row of the key
 * that arrives after it is dropped. */
static void with_no_store_the_unstamped_form_is_noted(void **state)
{
  char *parv[6];
  char t[] = "AB", acct[] = "*ann", key[] = "avatar", vis[] = "*", val[] = "u.png";

  (void)state;
  now_stamp.ms = 1700000001000ULL;
  now_stamp.node = 1;
  parv[0] = t; parv[1] = acct; parv[2] = key; parv[3] = vis; parv[4] = val;
  parv[5] = NULL;
  assert_int_equal(ms_metadata(&peer, &peer, 5, parv), 0);
  assert_int_equal(applied, 1);
  assert_int_equal(relayed_unstamped, 1);

  at_ms = 1700000000500ULL;                       /* older, stamped */
  row_from_peer("*", "old.png");
  assert_int_equal(applied + emitted, 0);
}

/** No store, the table full of one-key accounts: the account there
 * longest loses its key, not the one added last. */
static void with_no_store_eviction_is_oldest_first(void **state)
{
  struct md_stamp st = { 1700000000100ULL, 0, 1 };
  struct md_stamp before = { 1700000000050ULL, 0, 1 };
  char acct[32];
  int i;

  (void)state;
  for (i = 0; i < MD_MEM_STAMPS_MAX; i++) {
    snprintf(acct, sizeof(acct), "one%d", i);
    assert_int_equal(take(acct, "k", &st), 1);
  }
  assert_int_equal(take("new1", "k", &st), 1);
  assert_int_equal(take("new2", "k", &st), 1);
  /* one0 and one1 went; new1, added before new2, is still judged. */
  assert_int_equal(take("new1", "k", &before), 0);
  assert_int_equal(take("one2", "k", &before), 0);
  assert_int_equal(md_mem_stamps_n, MD_MEM_STAMPS_MAX);
  assert_int_equal(take("one0", "k", &before), 1);   /* gone: taken */
}

/** @a name's entry in the stamp table (the folded name), or NULL. */
static struct md_mem_acct *acct_of(const char *name)
{
  struct md_mem_acct *a;

  for (a = md_mem_stamps[md_mem_chain(name)]; a; a = a->next)
    if (!strcmp(a->name, name))
      return a;
  return NULL;
}

/** Free @a a's keys and leave its count as it was: the count now says
 * keys the list does not hold (no code path does this; a slip in the
 * table's bookkeeping would). */
static void lose_keys(struct md_mem_acct *a)
{
  while (a->keys) {
    struct md_mem_key *k = a->keys;

    a->keys = k->next;
    MyFree(k);
  }
}

/** No store: an account whose count says it is full and whose list holds
 * no key does not crash the server.  The list is what a row is judged by,
 * so the count follows it, and the row is noted as the account's first. */
static void with_no_store_a_full_count_over_an_empty_list_is_put_right(void **state)
{
  struct md_stamp st = { 1700000000100ULL, 0, 1 };
  struct md_stamp before = { 1700000000050ULL, 0, 1 };
  struct md_mem_acct *a;
  char key[32];
  int i;

  (void)state;
  for (i = 0; i < MD_MEM_BY_N; i++) {
    snprintf(key, sizeof(key), "k%d", i);
    assert_int_equal(take("ann", key, &st), 1);
  }
  assert_int_equal(take("bob", "avatar", &st), 1);
  a = acct_of("ann");
  assert_non_null(a);
  assert_int_equal(a->n, MD_MEM_BY_N);
  lose_keys(a);

  assert_int_equal(take("ann", "new", &st), 1);
  assert_ptr_equal(acct_of("ann"), a);
  assert_int_equal(a->n, 1);
  assert_int_equal(md_mem_stamps_n, 2);            /* ann's one and bob's */
  assert_int_equal(take("ann", "new", &before), 0);   /* noted, and judged */
  assert_int_equal(take("bob", "avatar", &before), 0);
}

/** No store, the table full: the account that must lose a key, its list
 * empty under a count that says otherwise, does not crash the server
 * either.  Its count goes in place of a key, which makes the room, and
 * no other account pays. */
static void with_no_store_a_victim_with_an_empty_list_is_put_right(void **state)
{
  struct md_stamp st = { 1700000000100ULL, 0, 1 };
  struct md_stamp before = { 1700000000050ULL, 0, 1 };
  struct md_mem_acct *big;
  char acct[32];
  int i;

  (void)state;
  assert_int_equal(take("big", "k0", &st), 1);
  assert_int_equal(take("big", "k1", &st), 1);
  for (i = 0; md_mem_stamps_n < MD_MEM_STAMPS_MAX; i++) {
    snprintf(acct, sizeof(acct), "one%d", i);
    assert_int_equal(take(acct, "k", &st), 1);
  }
  big = acct_of("big");
  assert_non_null(big);
  assert_int_equal(big->n, 2);                     /* the most: the victim */
  lose_keys(big);

  assert_int_equal(take("new", "k", &st), 1);
  assert_null(acct_of("big"));
  assert_int_equal(md_mem_stamps_n, MD_MEM_STAMPS_MAX - 1);
  assert_int_equal(take("new", "k", &before), 0);
  assert_int_equal(take("one0", "k", &before), 0);    /* nobody else paid */
}

/** With a store the merge decides, as before. */
static void with_a_store_the_merge_decides(void **state)
{
  (void)state;
  store_up = 1;
  merge_answer = 0;                               /* ours is newer */
  row_from_peer("*", "pic.png");
  assert_int_equal(merges, 1);
  assert_int_equal(applied + emitted, 0);

  merge_answer = 1;                               /* taken */
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 1);
  assert_int_equal(emitted, 1);

  /* A store error (M8 fix round): not applied here, but relayed unchanged
   * past the sender, and told (once per link: mdsync_store_error_notice). */
  merge_answer = -1;
  row_from_peer("*", "pic.png");
  assert_int_equal(applied, 0);
  assert_int_equal(emitted, 1);
  assert_ptr_equal(emitted_butone, &peer);
  assert_int_equal(store_errors, 1);
}

/** With a store, a live row older than the account's CLEAR floor is taken
 * as a delete at the floor, which goes to every link, the sender included
 * (it holds the value the CLEAR did not reach).  A store that fails on
 * that delete (the merge's -1) does not end it there: the delete is still
 * sent, not applied here, and the failure told once per link, as for a
 * row the store failed on.  The live row itself is never relayed. */
static void with_a_store_a_floor_delete_survives_a_store_error(void **state)
{
  (void)state;
  store_up = 1;
  floor_converts = 1;
  merge_answer = 1;                               /* the store takes it */
  row_from_peer("*", "old.png");
  assert_int_equal(applied, 1);
  assert_true(applied_null);
  assert_int_equal(emitted, 1);
  assert_int_equal(emitted_tombstone, 1);
  assert_null(emitted_butone);
  assert_int_equal(store_errors, 0);

  merge_answer = -1;                              /* the store fails */
  row_from_peer("*", "old.png");
  assert_int_equal(applied, 0);
  assert_int_equal(emitted, 1);
  assert_int_equal(emitted_tombstone, 1);
  assert_ptr_equal(emitted_src, &me);
  assert_null(emitted_butone);                    /* the sender included */
  assert_int_equal(store_errors, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(with_no_store_a_row_is_applied_and_relayed, setup),
    cmocka_unit_test_setup(with_no_store_a_delete_keeps_its_visibility, setup),
    cmocka_unit_test_setup(with_no_store_a_row_s_stamp_is_seen, setup),
    cmocka_unit_test_setup(with_no_store_an_older_row_is_dropped, setup),
    cmocka_unit_test_setup(with_no_store_a_full_table_evicts_from_the_biggest, setup),
    cmocka_unit_test_setup(with_no_store_an_account_keeps_a_bounded_list, setup),
    cmocka_unit_test_setup(with_no_store_a_delete_beats_an_older_row, setup),
    cmocka_unit_test_setup(with_no_store_the_ceiling_counts_memory, setup),
    cmocka_unit_test_setup(with_no_store_key_spelling_is_one_row, setup),
    cmocka_unit_test_setup(with_no_store_an_equal_stamp_follows_the_tie_rules, setup),
    cmocka_unit_test_setup(with_no_store_a_tie_on_a_long_value, setup),
    cmocka_unit_test_setup(with_no_store_an_unchanged_value_is_not_told_again, setup),
    cmocka_unit_test_setup(with_no_store_a_client_lacking_the_value_is_told, setup),
    cmocka_unit_test_setup(with_no_store_the_unstamped_form_is_noted, setup),
    cmocka_unit_test_setup(with_no_store_eviction_is_oldest_first, setup),
    cmocka_unit_test_setup(with_no_store_a_full_count_over_an_empty_list_is_put_right, setup),
    cmocka_unit_test_setup(with_no_store_a_victim_with_an_empty_list_is_put_right, setup),
    cmocka_unit_test_setup(the_table_says_what_it_notes, setup),
    cmocka_unit_test_setup(with_a_store_the_merge_decides, setup),
    cmocka_unit_test_setup(with_a_store_a_floor_delete_survives_a_store_error, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
