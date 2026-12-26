/*
 * mdsync_floor_cmocka.c - a CLEAR's floor travels (M4)
 *
 * A CLEAR's floor ("$cleared", a stamped tombstone row) now goes on the
 * wire: "=<acct> <stamp> $cleared D", and "%<#chan> ..." for a channel.
 * These cases hold the REAL mdsync_floor_receive / mdsync_floor_send and
 * the pull answer to that:
 *
 *  - a floor that raises ours is relayed to every other link, attributed
 *    to its origin; one already here or higher stops here;
 *  - a server that keeps no floor for it (no store; no such channel)
 *    relays it all the same, as does one whose store refused it;
 *  - a CLEAR's own floor is sent only with METADATA_SEND_CLEAR_FLOOR
 *    (receiving and relaying do not wait for it); then to every link, or
 *    to the one given;
 *  - a pull answer carries the floor row only with the feature on, after
 *    the rows and outside their cap;
 *  - a floor raised from the wire converts the rows held here that are
 *    older than it, told here and sent to every link, the floor's too;
 *  - a floor taken from the wire moves this server's clock (as a taken
 *    row does); one not taken does not;
 *  - a server with no store relays a floor without sweeping (or warning);
 *  - a floor past its life is neither sent, taken nor relayed.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps only what these reach.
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

#include "../metadata_sync.c"

time_t CurrentTime;
int log_inassert;
struct Client me;

static struct md_stamp st_floor(void)
{
  struct md_stamp f = { 1700000000000ULL, 2, 9 };
  return f;
}

void debug(int level, const char *form, ...) { (void)level; (void)form; }
static int n_warned;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)flags; (void)fmt;
  n_warned += severity == L_WARNING;
}

/* The clock: what a floor folded into it, and how often.  Through the
 * store's capped adopt (metadata_clock_adopt()), as a taken row's stamp
 * is, never straight into the HLC: metadata_sync.c calls no HLC function,
 * and none is given here to link against. */
static struct md_stamp hlc_seen;
static int n_hlc;
void metadata_clock_adopt(const struct md_stamp *st)
{
  hlc_seen = *st;
  n_hlc++;
}

/* Whether a floor is still in force here (its life). */
static int floor_alive;
int metadata_floor_alive(const struct md_stamp *st)
{
  (void)st;
  return floor_alive;
}
void db_casefold_bytes(char *out, const char *in, size_t len)
{
  memcpy(out, in, len);
}

static int send_floor;
int feature_bool(enum Feature feat)
{
  return feat == FEAT_METADATA_SEND_CLEAR_FLOOR ? send_floor : 0;
}

static int have_store;
int metadata_lmdb_is_available(void) { return have_store; }

/** What the floors answer: 1 raised, 0 not, -1 refused. */
static int account_raise_rc, channel_raise_rc;
static int n_account_raises, n_channel_raises;
int metadata_account_floor_raise(const char *account, const struct md_stamp *tc)
{
  (void)account; (void)tc;
  n_account_raises++;
  return account_raise_rc;
}
static const char *raised_floor;
int metadata_channel_floor_raise(struct Channel *chptr, const char *floor_key,
                                 const struct md_stamp *st)
{
  (void)chptr; (void)st;
  raised_floor = floor_key;
  n_channel_raises++;
  return channel_raise_rc;
}
#define CHAN_TS 1234
static struct Channel chan_;
static struct Channel *the_channel;
struct Channel *hSeekChannel(const char *name)
{
  (void)name;
  return the_channel;
}

/* The pull answer's reads: one live key and the floor. */
int metadata_account_foreach_version(const char *account,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  struct md_version v;

  if (account && !have_store)
    return -1;   /* as the store's walk answers without a store */
  memset(&v, 0, sizeof(v));
  v.st.ms = 1000;
  v.value = "x";
  v.vlen = 1;
  cb("bio", &v, arg);
  memset(&v, 0, sizeof(v));
  v.st.ms = 2000;
  v.tombstone = 1;
  cb(MD_KEY_CLEAR_FLOOR, &v, arg);
  return 2;
}

/* The fingerprinted pull answer's reads: this server's fingerprint of the
 * account (no rows counted, so an asker with none is in step), and the
 * account's rows from a key on: fp_rows of them, keys k000, k001, ... */
static int fp_rows;
int metadata_account_fingerprint(const char *account, struct md_fp *out)
{
  (void)account;
  md_fp_init(out);
  return 0;
}
int metadata_account_foreach_version_from(const char *account, const char *after,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  struct md_version v;
  char key[16];
  int i, n = 0;

  (void)account;
  for (i = after ? atoi(after + 1) + 1 : 0; i < fp_rows; i++) {
    memset(&v, 0, sizeof(v));
    v.st.ms = 1000 + i;
    v.value = "x";
    v.vlen = 1;
    snprintf(key, sizeof(key), "k%03d", i);
    n++;
    if (cb(key, &v, arg))
      break;
  }
  return n;
}
int metadata_readmarker_foreach(const char *account,
                                int (*cb)(const char *, const char *, void *),
                                void *arg)
{
  (void)account; (void)cb; (void)arg;
  return 0;
}
int metadata_account_floor_in_force(const char *account)
{
  (void)account;
  return 0;
}

/* The floor held here, and what the sweep converts: "bio" (stamp 1000)
 * is older than it, anything else is not. */
static int have_floor;
int metadata_account_floor_get(const char *account, struct md_stamp *out)
{
  (void)account;
  if (have_floor)
    *out = st_floor();
  return have_floor;
}
int metadata_channel_floor_get(struct Channel *chptr, const char *floor_key,
                               struct md_stamp *out)
{
  (void)chptr; (void)floor_key;
  if (have_floor)
    *out = st_floor();
  return have_floor;
}
int metadata_floor_converts(const char *account, const char *key,
                            const struct md_version *in, struct md_stamp *floor)
{
  (void)account;
  if (!have_floor || in->tombstone || strcmp(key, "bio"))
    return 0;
  *floor = st_floor();
  return 1;
}
int metadata_channel_floor_converts(struct Channel *chptr, const char *key,
                                    const struct md_version *in,
                                    struct md_stamp *floor)
{
  return metadata_floor_converts(NULL, key, in, floor);
}
void metadata_channel_foreach_version(struct Channel *chptr,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  (void)chptr;
  metadata_account_foreach_version(NULL, cb, arg);
}
static char merged[64];
static int n_merged, n_told, merge_rc;
int metadata_account_merge(const char *account, const char *key,
                           const struct md_version *in)
{
  (void)account;
  assert_true(in->tombstone);
  assert_true(in->st.ms == st_floor().ms);
  snprintf(merged, sizeof(merged), "%s", key);
  n_merged++;
  return merge_rc;
}
int metadata_channel_merge(struct Channel *chptr, const char *key,
                           const struct md_version *in, int *old_vis)
{
  (void)chptr; (void)old_vis;
  return metadata_account_merge(NULL, key, in);
}
void metadata_account_apply_memory_ex(const char *account, const char *key,
                                      const char *value, int vis,
                                      struct Client *one, struct Client *butone,
                                      int tell)
{
  (void)account; (void)key; (void)value; (void)vis; (void)one; (void)butone;
  n_told += tell;
}
void metadata_notify_subscribers(const char *target, const char *key,
                                 const char *value, int vis)
{
  (void)target; (void)key; (void)value; (void)vis;
  n_told++;
}

/** Lines sent: to whom (NULL: every link but butone), and the line. */
#define MAX_SENT 140   /* a full page of a fingerprinted answer, and its end */
static struct { struct Client *to, *butone, *from; char line[256]; } sent[MAX_SENT];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list ap;
  (void)cmd; (void)tok;
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  vsnprintf(sent[n_sent].line, sizeof(sent[0].line), pattern, ap);
  va_end(ap);
  sent[n_sent].from = from;
  sent[n_sent].butone = NULL;
  sent[n_sent++].to = to;
}

void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  va_list ap;
  (void)cmd; (void)tok;
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  vsnprintf(sent[n_sent].line, sizeof(sent[0].line), pattern, ap);
  va_end(ap);
  sent[n_sent].from = from;
  sent[n_sent].butone = one;
  sent[n_sent++].to = NULL;
}

static struct Client link_, origin;
static const struct md_stamp st = { 1700000000000ULL, 2, 9 };
static char stamp_text[MD_STAMP_BUFSIZE];

static int setup(void **state)
{
  (void)state;
  memset(&link_, 0, sizeof(link_));
  SetIRCv3Aware(&link_);
  send_floor = 0;
  have_store = 1;
  account_raise_rc = channel_raise_rc = 1;
  n_account_raises = n_channel_raises = 0;
  the_channel = NULL;
  memset(&chan_, 0, sizeof(chan_));
  chan_.creationtime = CHAN_TS;
  have_floor = 0;
  n_merged = n_told = 0;
  merge_rc = 1;
  merged[0] = '\0';
  n_sent = 0;
  n_warned = 0;
  n_hlc = 0;
  memset(&hlc_seen, 0, sizeof(hlc_seen));
  floor_alive = 1;
  assert_true(md_stamp_format(stamp_text, sizeof(stamp_text), &st) > 0);
  return 0;
}

/** sent[i] is "<sigil><target> <stamp> $cleared D", and a channel's
 * ends " :<creation TS>". */
static void is_floor_line(int i, const char *target)
{
  char want[256];

  snprintf(want, sizeof(want), "%s %s $cleared D", target, stamp_text);
  if (target[0] == '%')
    snprintf(want + strlen(want), sizeof(want) - strlen(want), " :%d",
             CHAN_TS);
  assert_string_equal(sent[i].line, want);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void a_floor_that_raises_is_relayed_on(void **state)
{
  (void)state;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_account_raises, 1);
  assert_int_equal(n_sent, 1);
  assert_null(sent[0].to);
  assert_ptr_equal(sent[0].butone, &link_);     /* not back where it came */
  assert_ptr_equal(sent[0].from, &origin);
  is_floor_line(0, "=ann");
}

static void a_floor_already_here_stops(void **state)
{
  (void)state;
  account_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 0);
  assert_int_equal(n_sent, 0);
  the_channel = &chan_;
  channel_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &st, CHAN_TS), 0);
  assert_int_equal(n_sent, 0);
}

static void without_a_floor_kept_here_it_is_relayed(void **state)
{
  (void)state;
  have_floor = 1;
  have_store = 0;                                 /* no store */
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_account_raises, 0);
  /* Nothing kept here, so nothing swept: no failed walk, no warning, no
   * retry (review finding 2). */
  assert_int_equal(n_merged, 0);
  assert_int_equal(n_warned, 0);
  assert_int_equal(mdsync_sweep_retry('=', "ann", 0), 0);
  assert_int_equal(n_sent, 1);
  have_store = 1;
  account_raise_rc = -1;                          /* the store refused */
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &st, CHAN_TS), 1);
  assert_int_equal(n_channel_raises, 0);          /* no such channel */
  assert_int_equal(n_sent, 3);
  is_floor_line(2, "%#c");
  assert_int_equal(n_merged, 0);
  assert_int_equal(n_warned, 0);
}

static void sending_waits_for_the_feature(void **state)
{
  (void)state;
  mdsync_floor_send(NULL, '=', "ann", MD_KEY_CLEAR_FLOOR, &st);
  assert_int_equal(n_sent, 0);
  send_floor = 1;
  mdsync_floor_send(NULL, '=', "ann", MD_KEY_CLEAR_FLOOR, &st);
  mdsync_floor_send(&link_, '%', "#c", MD_KEY_CLEAR_FLOOR, &st);      /* no such channel here */
  assert_int_equal(n_sent, 1);
  the_channel = &chan_;
  mdsync_floor_send(&link_, '%', "#c", MD_KEY_CLEAR_FLOOR, &st);
  assert_int_equal(n_sent, 2);
  assert_null(sent[0].to);
  assert_null(sent[0].butone);
  assert_ptr_equal(sent[0].from, &me);
  is_floor_line(0, "=ann");
  assert_ptr_equal(sent[1].to, &link_);
  is_floor_line(1, "%#c");
}

/* A pull answer carries the account's floor after its rows, as a CLEAR
 * sends its floor after its deletes: at a heal the puller holds the stale
 * keys and the answer carries their deletes, so with the floor first the
 * puller would sweep each key, send that tombstone on, and then write and
 * send the delete as well.  Outside the rows' cap either way. */
static void a_pull_answer_carries_the_floor_after_its_rows(void **state)
{
  char *accounts[1] = { "ann" };
  (void)state;
  have_floor = 1;
  mdsync_answer_pull(&link_, 3, 'R', accounts, 1);
  assert_int_equal(n_sent, 2);                    /* bio, MD . */
  assert_null(strstr(sent[0].line, "$cleared"));
  n_sent = 0;
  send_floor = 1;
  mdsync_answer_pull(&link_, 3, 'R', accounts, 1);
  assert_int_equal(n_sent, 3);                    /* bio, the floor, MD . */
  assert_non_null(strstr(sent[0].line, " bio "));
  is_floor_line(1, "=ann");                       /* after the rows */
  assert_ptr_equal(sent[1].to, &link_);
  assert_non_null(strstr(sent[2].line, ". 3"));
}

/* The fingerprinted form of the answer carries the floor too, once the
 * account's rows are through: after a page that is the last, and at once
 * for an asker that is in step -- never after a page that says more
 * follows, which would have the asker sweep before the rows that settle
 * its keys have come. */
static void a_fingerprinted_answer_carries_the_floor_after_its_last_page(void **state)
{
  struct md_pull_item it;
  char last[16];
  (void)state;
  have_floor = 1;
  send_floor = 1;
  memset(&it, 0, sizeof(it));
  it.account = "ann";

  /* in step (both hold no row): no row, the floor, the end */
  md_fp_init(&it.fp);
  fp_rows = 0;
  mdsync_answer_pull_items(&link_, 3, 'R', &it, 1);
  assert_int_equal(n_sent, 2);
  is_floor_line(0, "=ann");
  assert_ptr_equal(sent[0].to, &link_);
  assert_non_null(strstr(sent[1].line, ". 3"));

  /* not in step, one page holds it all: its rows, the floor, the end */
  n_sent = 0;
  md_fp_mark_unknown(&it.fp);
  fp_rows = 2;
  mdsync_answer_pull_items(&link_, 3, 'R', &it, 1);
  assert_int_equal(n_sent, 4);
  assert_non_null(strstr(sent[0].line, " k000 "));
  assert_non_null(strstr(sent[1].line, " k001 "));
  is_floor_line(2, "=ann");
  assert_non_null(strstr(sent[3].line, ". 3"));

  /* more than a page: the page, "MD +", the end -- and no floor yet */
  n_sent = 0;
  fp_rows = MDSYNC_PAGE_ROWS + 1;
  mdsync_answer_pull_items(&link_, 3, 'R', &it, 1);
  assert_int_equal(n_sent, MDSYNC_PAGE_ROWS + 2);
  snprintf(last, sizeof(last), "k%03d", MDSYNC_PAGE_ROWS - 1);
  assert_non_null(strstr(sent[MDSYNC_PAGE_ROWS].line, "+ 3 ann "));
  assert_non_null(strstr(sent[MDSYNC_PAGE_ROWS].line, last));
  assert_null(strstr(sent[MDSYNC_PAGE_ROWS].line, "$cleared"));
  assert_non_null(strstr(sent[MDSYNC_PAGE_ROWS + 1].line, ". 3"));

  /* the page after it, the last: its row, the floor, the end */
  n_sent = 0;
  it.after = last;
  mdsync_answer_pull_items(&link_, 3, 'R', &it, 1);
  assert_int_equal(n_sent, 3);
  assert_non_null(strstr(sent[0].line, " k128 "));
  is_floor_line(1, "=ann");
  assert_non_null(strstr(sent[2].line, ". 3"));
}

/* A floor raised from the wire converts the rows held here that are older
 * than it; they are told here, and each tombstone goes to every link,
 * the one the floor came from included (review finding 1's second
 * face). */
static void a_raised_floor_sweeps_the_rows_held(void **state)
{
  char want[256];
  (void)state;
  have_floor = 1;
  snprintf(want, sizeof(want), "=ann %s bio D", stamp_text);
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_merged, 1);
  assert_string_equal(merged, "bio");
  assert_int_equal(n_told, 1);
  assert_int_equal(n_sent, 2);                    /* the floor, the tombstone */
  is_floor_line(0, "=ann");
  assert_string_equal(sent[1].line, want);
  assert_null(sent[1].to);
  assert_null(sent[1].butone);                    /* the floor's link too */
  assert_ptr_equal(sent[1].from, &me);
  the_channel = &chan_;
  n_merged = n_told = n_sent = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &st, CHAN_TS), 1);
  assert_int_equal(n_merged, 1);
  assert_int_equal(n_told, 1);
  assert_int_equal(n_sent, 2);
  snprintf(want, sizeof(want), "%%#c %s bio D", stamp_text);
  assert_string_equal(sent[1].line, want);
  assert_null(sent[1].butone);
  account_raise_rc = 0;                           /* not raised: no sweep */
  channel_raise_rc = 0;
  n_merged = 0;
  mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0);
  assert_int_equal(n_merged, 0);
}

/* The chain A - B - Y, seen from B (this server).  bio of ann is live on
 * B only: A and Y hold no version of it.  ann sends CLEAR on A, which
 * holds none of her keys, so all that reaches B is the floor.  B raises
 * it, relays it to Y and turns bio into a tombstone at the floor -- and
 * sends that tombstone to every link, A's included.
 *
 * With A's link left out, as it was, A held nothing.  A server X that
 * then links to A with bio stamped inside the floor's margin (set in the
 * minute before the CLEAR, during a split) is not converted on A, has
 * nothing there to lose to, and is taken: A and X show a value B and Y
 * hold deleted, until a pull.  With B's tombstone on A it loses. */
static void a_sweeps_tombstone_goes_toward_the_floor_too(void **state)
{
  struct Client *to_a = &link_;
  struct md_version tomb, row;
  char want[256];

  (void)state;
  have_floor = 1;                                 /* B holds bio, older */
  assert_int_equal(mdsync_floor_receive(to_a, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_merged, 1);
  assert_string_equal(merged, "bio");
  assert_int_equal(n_sent, 2);
  is_floor_line(0, "=ann");                       /* on to Y: A has it */
  assert_null(sent[0].to);
  assert_ptr_equal(sent[0].butone, to_a);
  snprintf(want, sizeof(want), "=ann %s bio D", stamp_text);
  assert_string_equal(sent[1].line, want);        /* to Y and back to A */
  assert_null(sent[1].to);
  assert_null(sent[1].butone);
  assert_ptr_equal(sent[1].from, &me);

  /* On A, X's row: 30 s under the floor, so the floor leaves it. */
  tomb = mdsync_floor_row(&st);
  memset(&row, 0, sizeof(row));
  row.st.ms = st.ms - 30000;
  row.st.node = 4;
  row.value = "x";
  row.vlen = 1;
  assert_int_equal(md_floor_converts(&st, &row, 1, 0, 0), 0);
  assert_int_equal(md_lww_take(NULL, &row), 1);   /* no version held: taken */
  assert_int_equal(md_lww_take(&tomb, &row), 0);  /* B's tombstone held: kept */
}

/* Review finding 1: a floor taken from the wire moves this server's clock,
 * as a taken row does and by the same capped adopt (metadata_clock_adopt()),
 * so a write made here after it is stamped past it.  One that stops
 * here, or belongs to another incarnation, does not. */
static void a_taken_floor_moves_the_clock(void **state)
{
  (void)state;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_hlc, 1);
  assert_int_equal(md_stamp_cmp(&hlc_seen, &st), 0);
  have_store = 0;                                 /* relayed, not kept */
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_hlc, 2);
  the_channel = &chan_;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &st,
                                        CHAN_TS + 1), 0);
  assert_int_equal(n_hlc, 2);
  have_store = 1;
  account_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 0);
  assert_int_equal(n_hlc, 2);
}

/* Review minor: a floor past its life (this server's tombstone lifetime)
 * is neither sent, taken nor relayed, nor carried by a pull answer. */
static void a_dead_floor_goes_nowhere(void **state)
{
  char *accounts[1] = { "ann" };
  (void)state;
  floor_alive = 0;
  send_floor = 1;
  have_floor = 1;
  mdsync_floor_send(NULL, '=', "ann", MD_KEY_CLEAR_FLOOR, &st);
  assert_int_equal(n_sent, 0);
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 0);
  assert_int_equal(n_account_raises, 0);
  assert_int_equal(n_sent, 0);
  assert_int_equal(n_hlc, 0);
  mdsync_answer_pull(&link_, 3, 'R', accounts, 1);
  assert_int_equal(n_sent, 2);                    /* bio, MD . */
  assert_null(strstr(sent[0].line, "$cleared"));
}

/* M4 fix round: a local channel's floor never crosses a link, either way. */
static void a_local_channels_floor_stays_here(void **state)
{
  (void)state;
  send_floor = 1;
  the_channel = &chan_;
  mdsync_floor_send(NULL, '%', "&c", MD_KEY_CLEAR_FLOOR, &st);
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "&c", MD_KEY_CLEAR_FLOOR, &st, CHAN_TS), 0);
  assert_int_equal(n_sent, 0);
  assert_int_equal(n_channel_raises, 0);
}

/* M4 fix round: a lower floor that meets a higher one here sends ours on,
 * to every link; an equal one stops. */
static void a_higher_floor_here_goes_on_instead(void **state)
{
  struct md_stamp lower = st_floor(), same = st_floor();
  char want[256], text[MD_STAMP_BUFSIZE];
  (void)state;
  lower.ms -= 1000;
  have_floor = 1;
  account_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &lower, 0), 0);
  assert_int_equal(n_sent, 1);
  assert_null(sent[0].to);
  assert_null(sent[0].butone);                    /* the sender's too */
  assert_ptr_equal(sent[0].from, &me);
  same = st_floor();
  assert_true(md_stamp_format(text, sizeof(text), &same) > 0);
  snprintf(want, sizeof(want), "=ann %s $cleared D", text);
  assert_string_equal(sent[0].line, want);
  n_sent = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &same, 0), 0);
  assert_int_equal(n_sent, 0);
  /* A channel's too, with this incarnation's TS (round 3). */
  n_sent = 0;
  the_channel = &chan_;
  channel_raise_rc = 0;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &lower,
                                        CHAN_TS), 0);
  assert_int_equal(n_sent, 1);
  assert_null(sent[0].butone);
  snprintf(want, sizeof(want), "%%#c %s $cleared D :%d", text, CHAN_TS);
  assert_string_equal(sent[0].line, want);
}

/* M4 fix round 3: a channel's floor names the incarnation it was raised
 * in; where the channel has another TS (the other side of a TS burst) it
 * is dropped -- not raised, swept or relayed. */
static void another_incarnations_floor_is_dropped(void **state)
{
  (void)state;
  have_floor = 1;
  the_channel = &chan_;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &st,
                                        CHAN_TS + 1), 0);
  assert_int_equal(n_channel_raises, 0);
  assert_int_equal(n_merged, 0);
  assert_int_equal(n_sent, 0);
  channel_raise_rc = 0;                           /* nor sent on unasked */
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c", MD_KEY_CLEAR_FLOOR, &st,
                                        CHAN_TS - 1), 0);
  assert_int_equal(n_sent, 0);
}

/* A chanop's floor goes on, and is sent, under its own key: a server that
 * took it for the whole channel's would delete history.limit. */
static void a_chanops_floor_keeps_its_key(void **state)
{
  char want[128];

  (void)state;
  the_channel = &chan_;
  send_floor = 1;
  snprintf(want, sizeof(want), "%%#c %s $cleared.chanop D", stamp_text);
  mdsync_floor_send(NULL, '%', "#c", MD_KEY_CHANOP_FLOOR, &st);
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '%', "#c",
                                        MD_KEY_CHANOP_FLOOR, &st, CHAN_TS), 1);
  assert_string_equal(raised_floor, MD_KEY_CHANOP_FLOOR);
  assert_int_equal(n_sent, 2);
  assert_int_equal(strncmp(sent[0].line, want, strlen(want)), 0);
  assert_int_equal(strncmp(sent[1].line, want, strlen(want)), 0);
}

/* M4 fix round: a sweep that failed is tried again by the next copy of
 * the floor, once. */
static void a_failed_sweep_is_tried_again(void **state)
{
  struct md_stamp same = st_floor();
  (void)state;
  have_floor = 1;
  merge_rc = -1;
  assert_int_equal(mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &st, 0), 1);
  assert_int_equal(n_merged, 1);
  merge_rc = 1;
  account_raise_rc = 0;
  mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &same, 0);
  assert_int_equal(n_merged, 2);                  /* swept again */
  mdsync_floor_receive(&link_, &origin, '=', "ann", MD_KEY_CLEAR_FLOOR, &same, 0);
  assert_int_equal(n_merged, 2);                  /* done: not again */
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_floor_that_raises_is_relayed_on, setup),
    cmocka_unit_test_setup(a_floor_already_here_stops, setup),
    cmocka_unit_test_setup(without_a_floor_kept_here_it_is_relayed, setup),
    cmocka_unit_test_setup(sending_waits_for_the_feature, setup),
    cmocka_unit_test_setup(a_pull_answer_carries_the_floor_after_its_rows, setup),
    cmocka_unit_test_setup(a_fingerprinted_answer_carries_the_floor_after_its_last_page, setup),
    cmocka_unit_test_setup(a_raised_floor_sweeps_the_rows_held, setup),
    cmocka_unit_test_setup(a_sweeps_tombstone_goes_toward_the_floor_too, setup),
    cmocka_unit_test_setup(a_local_channels_floor_stays_here, setup),
    cmocka_unit_test_setup(a_higher_floor_here_goes_on_instead, setup),
    cmocka_unit_test_setup(a_chanops_floor_keeps_its_key, setup),
    cmocka_unit_test_setup(a_failed_sweep_is_tried_again, setup),
    cmocka_unit_test_setup(another_incarnations_floor_is_dropped, setup),
    cmocka_unit_test_setup(a_taken_floor_moves_the_clock, setup),
    cmocka_unit_test_setup(a_dead_floor_goes_nowhere, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
