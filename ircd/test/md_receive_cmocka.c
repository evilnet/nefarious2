/*
 * md_receive_cmocka.c - the stamped receivers (MD =account,
 * ms_metadata_stamped(); MD %#channel, ms_metadata_channel_stamped())
 * against a peer's clock (M5):
 *
 *  - a row up to twice HLC_MAX_FORWARD_MS ahead of our wall clock (a
 *    writer that adopted a peer the bound fast, seen from a server behind
 *    it) is taken -- merged under its own stamp -- and relayed to every
 *    other link;
 *  - a row further ahead is a clock gone wrong: dropped, not relayed;
 *  - a row at the top of the range (at MD_STAMP_MS_MAX with one of the
 *    last two logical counts: no stamp after it, or only the last one)
 *    is dropped whatever the bound.
 *
 * This includes the real m_metadata.c, compiled with -ffunction-sections
 * and linked with --gc-sections (as md_batch_fail_cmocka does), with the
 * real metadata_lww.c; the store, the clock and the relay are stubbed
 * here and record what the receiver asked of them.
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

/* ------------------------------------------------------------------ */
/* The ircd around ms_metadata_stamped()                               */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
struct Client me;
int log_inassert;

static uint64_t wall_ms = 1700000000000ULL;
static int max_forward = 60000;

uint64_t hlc_wall_clock_ms(void) { return wall_ms; }
uint64_t hlc_max_forward_ms(void) { return (uint64_t)max_forward; }

static struct md_chunk chunk;
struct md_chunk *mdsync_link_chunk(struct Client *link)
{
  (void)link;
  return &chunk;
}

int metadata_floor_converts(const char *account, const char *key,
                            const struct md_version *in,
                            struct md_stamp *floor)
{
  (void)account; (void)key; (void)in; (void)floor;
  return 0;
}

int metadata_key_is_server_managed(const char *key)
{
  (void)key;
  return 0;
}

int metadata_key_counts(const char *key, int is_channel)
{
  (void)key; (void)is_channel;
  return 0;
}

int metadata_key_ceiling(enum md_holder who)
{
  (void)who;
  return 100;
}

int metadata_account_get_version(const char *account, const char *key,
                                 struct md_version *out, char *valbuf,
                                 size_t vlen)
{
  (void)account; (void)key; (void)out; (void)valbuf; (void)vlen;
  return 1;   /* no row */
}

/* The limit check's own reads: never reached with these keys
 * (metadata_key_counts() 0), stubbed for the linker. */
enum md_holder metadata_holder_of(const struct Client *cptr)
{
  (void)cptr;
  return MD_HOLDER_ACCOUNT;
}
struct MetadataEntry *metadata_get_channel(struct Channel *c, const char *k)
{ (void)c; (void)k; return NULL; }
struct MetadataEntry *metadata_get_client(struct Client *c, const char *k)
{ (void)c; (void)k; return NULL; }
int metadata_count_channel(struct Channel *c) { (void)c; return 0; }
int metadata_count_client(struct Client *c) { (void)c; return 0; }
int metadata_account_get(const char *a, const char *k, char *v)
{ (void)a; (void)k; (void)v; return 1; }
int metadata_account_count_keys(const char *a, int limit)
{ (void)a; (void)limit; return 0; }
int metadata_key_cap(enum md_holder who) { (void)who; return 20; }
int feature_int(enum Feature feat) { (void)feat; return 0; }
void mdsync_limit_notice(struct Client *link, const char *target,
                         const char *key, const char *why)
{ (void)link; (void)target; (void)key; (void)why; }

/* What a server with no store asks (its stamp table, its clients'
 * memory): this suite's store is up, so none of it decides anything
 * here. */
int metadata_lmdb_is_available(void) { return 1; }
void metadata_stamp_seen(const struct md_stamp *st) { (void)st; }
void db_casefold_bytes(char *dst, const char *src, size_t n)
{
  size_t i;

  for (i = 0; i < n; i++)
    dst[i] = ToLower(src[i]);
}
void mdsync_store_error_notice(struct Client *l, const char *t, const char *k)
{ (void)l; (void)t; (void)k; }
int metadata_account_memory_keys(const char *a, const char *k, int *held)
{ (void)a; (void)k; *held = 0; return 0; }
int metadata_account_memory_row(const char *a, const char *k,
                                struct md_version *out)
{ (void)a; (void)k; (void)out; return 0; }
int metadata_account_memory_unchanged(const char *a, const char *k,
                                      const struct md_version *in)
{ (void)a; (void)k; (void)in; return 0; }

static int merges;
static struct md_stamp merged;
int metadata_account_merge(const char *account, const char *key,
                           const struct md_version *in)
{
  (void)account; (void)key;
  merges++;
  merged = in->st;
  return 1;
}

void metadata_account_apply_memory_ex(const char *account, const char *key,
                                      const char *value, int vis,
                                      struct Client *one, struct Client *skip,
                                      int tell)
{
  (void)account; (void)key; (void)value; (void)vis; (void)one; (void)skip;
  (void)tell;
}

static int relays;
static struct Client *relay_butone;
static struct md_stamp relayed;
void metadata_emit_versioned(struct Client *src, struct Client *one,
                             struct Client *butone, const char *account,
                             const char *key, const struct md_version *v)
{
  (void)src; (void)account; (void)key;
  if (one)
    return;
  relays++;
  relay_butone = butone;
  relayed = v->st;
}

/* The channel receiver's side: one channel, its merge and its relay
 * recorded as the account's are. */
static struct Channel *chan;
struct Channel *hSeekChannel(const char *name)
{
  return (chan && !strcmp(name, chan->chname)) ? chan : NULL;
}
int metadata_burst_lost(struct Client *cptr, struct Channel *chptr)
{
  (void)cptr; (void)chptr;
  return 0;
}
/* A CLEAR floor row is not a key's row: none is sent here. */
int mdsync_floor_receive(struct Client *cptr, struct Client *sptr,
                         char sigil, const char *target,
                         const struct md_stamp *st, time_t ts)
{
  (void)cptr; (void)sptr; (void)sigil; (void)target; (void)st; (void)ts;
  fail_msg("a floor row was received");
  return 0;
}
int metadata_channel_floor_converts(struct Channel *chptr, const char *key,
                                    const struct md_version *in,
                                    struct md_stamp *floor)
{
  (void)chptr; (void)key; (void)in; (void)floor;
  return 0;
}
int metadata_channel_get_version(struct Channel *chptr, const char *key,
                                 struct md_version *out, char *valbuf,
                                 size_t vlen)
{
  (void)chptr; (void)key; (void)out; (void)valbuf; (void)vlen;
  return 1;   /* no row */
}
int metadata_channel_merge(struct Channel *chptr, const char *key,
                           const struct md_version *in, int *old_vis)
{
  (void)chptr; (void)key;
  merges++;
  merged = in->st;
  if (old_vis)
    *old_vis = in->vis;
  return 1;
}
void metadata_emit_channel_versioned(struct Client *src, struct Client *one,
                                     struct Client *butone, const char *chname,
                                     const char *key,
                                     const struct md_version *v)
{
  (void)src; (void)chname; (void)key;
  if (one)
    return;
  relays++;
  relay_butone = butone;
  relayed = v->st;
}
/* Telling the channel's subscribers (the real
 * metadata_notify_subscribers_change()): nobody is connected here. */
struct Client *GlobalClientList;
struct Client *LocalClientArray[MAXCONNECTIONS];
int HighestFd = -1;
static struct Membership *their_member;   /* the other client's */
struct Membership *find_member_link(struct Channel *chptr,
                                    const struct Client *cptr)
{ (void)chptr; (void)cptr; return their_member; }
struct Membership *find_channel_member(struct Client *cptr,
                                       struct Channel *chptr)
{ (void)cptr; (void)chptr; return NULL; }
struct Client *hSeekClient(const char *name, int TMask)
{ (void)name; (void)TMask; return NULL; }
int metadata_entry_viewable(struct Client *viewer, struct Client *owner,
                            struct Channel *chptr, int visibility)
{ (void)viewer; (void)owner; (void)chptr; (void)visibility; return 0; }
int metadata_sub_check(struct Client *cptr, const char *key)
{ (void)cptr; (void)key; return 0; }
void sendrawto_one(struct Client *to, const char *pattern, ...)
{ (void)to; (void)pattern; }

static int warnings;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
  warnings++;
}

void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
}

/* ------------------------------------------------------------------ */

static struct Client link_cli;
static struct Client origin;

static int setup(void **state)
{
  (void)state;
  memset(&chunk, 0, sizeof(chunk));
  merges = relays = warnings = 0;
  relay_butone = NULL;
  max_forward = 60000;
  return 0;
}

/** Hand the receiver one whole row "MD =acct <stamp> bio * :value". */
static void receive(const struct md_stamp *st)
{
  char stamp[MD_STAMP_BUFSIZE + 1];
  char target[] = "=acct";
  char key[] = "bio";
  char flags[] = "*";
  char value[] = "peer";
  char *parv[7];

  assert_true(md_stamp_format(stamp, sizeof(stamp), st) > 0);
  parv[0] = "MD";
  parv[1] = target;
  parv[2] = stamp;
  parv[3] = key;
  parv[4] = flags;
  parv[5] = value;
  parv[6] = NULL;
  assert_int_equal(ms_metadata_stamped(&link_cli, &origin, 6, parv, target),
                   0);
}

/* The brief's numbers: the writer adopted a peer 50 s fast, our wall
 * clock is 15 s behind its own: its row reads 65 s ahead.  Taken under
 * its own stamp and relayed to every link but the one it came from. */
static void a_row_65s_ahead_is_taken_and_relayed(void **state)
{
  struct md_stamp st = { wall_ms + 65000, 3, 9 };

  (void)state;
  receive(&st);
  assert_int_equal(merges, 1);
  assert_int_equal(md_stamp_cmp(&merged, &st), 0);
  assert_int_equal(relays, 1);
  assert_ptr_equal(relay_butone, &link_cli);
  assert_int_equal(md_stamp_cmp(&relayed, &st), 0);
}

/** Hand the channel receiver one whole row
 * "MD %#chan <stamp> topicx * :value". */
static void receive_channel(const struct md_stamp *st)
{
  char stamp[MD_STAMP_BUFSIZE + 1];
  char target[] = "%#chan";
  char key[] = "topicx";
  char flags[] = "*";
  char value[] = "peer";
  char *parv[7];

  assert_true(md_stamp_format(stamp, sizeof(stamp), st) > 0);
  parv[0] = "MD";
  parv[1] = target;
  parv[2] = stamp;
  parv[3] = key;
  parv[4] = flags;
  parv[5] = value;
  parv[6] = NULL;
  assert_int_equal(ms_metadata_channel_stamped(&link_cli, &origin, 6, parv,
                                               target), 0);
}

/* The same row for a channel: the channel receiver takes it under its
 * own stamp and relays it to every link but the one it came from; one
 * past twice the bound is dropped there too, with a warning. */
static void a_channel_row_65s_ahead_is_taken_and_relayed(void **state)
{
  struct md_stamp st = { wall_ms + 65000, 3, 9 };
  struct md_stamp past = { wall_ms + 120001, 0, 9 };

  (void)state;
  chan = calloc(1, sizeof(*chan) + sizeof("#chan"));
  strcpy(chan->chname, "#chan");
  receive_channel(&st);
  assert_int_equal(merges, 1);
  assert_int_equal(md_stamp_cmp(&merged, &st), 0);
  assert_int_equal(relays, 1);
  assert_ptr_equal(relay_butone, &link_cli);
  assert_int_equal(md_stamp_cmp(&relayed, &st), 0);
  assert_int_equal(warnings, 0);

  receive_channel(&past);
  assert_int_equal(merges, 1);
  assert_int_equal(relays, 1);
  assert_int_equal(warnings, 1);
  free(chan);
  chan = NULL;
}

/* Past twice the bound: a clock gone wrong, dropped and not relayed. */
static void a_row_past_twice_the_bound_is_dropped(void **state)
{
  struct md_stamp edge = { wall_ms + 120000, 0, 9 };
  struct md_stamp past = { wall_ms + 120001, 0, 9 };

  (void)state;
  receive(&past);
  assert_int_equal(merges, 0);
  assert_int_equal(relays, 0);
  assert_int_equal(warnings, 1);
  receive(&edge);
  assert_int_equal(merges, 1);
  assert_int_equal(relays, 1);
}

/* The top of the range, with the bound 0 (unbounded): the last stamp,
 * which no write could beat, and the one before it, whose beat would be
 * that last stamp, are dropped; the one below them is taken. */
static void a_row_with_no_successor_is_dropped(void **state)
{
  struct md_stamp last = { MD_STAMP_MS_MAX, UINT16_MAX, 9 };
  struct md_stamp before = { MD_STAMP_MS_MAX, UINT16_MAX - 1, 9 };
  struct md_stamp taken = { MD_STAMP_MS_MAX, UINT16_MAX - 2, 9 };

  (void)state;
  max_forward = 0;
  receive(&last);
  assert_int_equal(merges, 0);
  assert_int_equal(relays, 0);
  receive(&before);
  assert_int_equal(merges, 0);
  assert_int_equal(relays, 0);
  receive(&taken);
  assert_int_equal(merges, 1);
  assert_int_equal(relays, 1);
}

/** A user's key is told to those who see it in a channel: not of a member
 * whose join is not shown yet (+D), nor from or to one who was kicked. */
static void a_hidden_member_shares_no_channel(void **state)
{
  static struct Client viewer;
  static struct User viewer_user;
  struct Membership mine, theirs;

  (void)state;
  memset(&mine, 0, sizeof(mine));
  memset(&theirs, 0, sizeof(theirs));
  cli_user(&viewer) = &viewer_user;
  viewer_user.channel = &mine;
  assert_false(shares_channel(&viewer, &origin));
  their_member = &theirs;
  assert_true(shares_channel(&viewer, &origin));
  theirs.status = CHFL_DELAYED;
  assert_false(shares_channel(&viewer, &origin));
  theirs.status = CHFL_ZOMBIE;
  assert_false(shares_channel(&viewer, &origin));
  theirs.status = 0;
  mine.status = CHFL_ZOMBIE;
  assert_false(shares_channel(&viewer, &origin));
  their_member = NULL;
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_row_65s_ahead_is_taken_and_relayed, setup),
    cmocka_unit_test_setup(a_channel_row_65s_ahead_is_taken_and_relayed, setup),
    cmocka_unit_test_setup(a_row_past_twice_the_bound_is_dropped, setup),
    cmocka_unit_test_setup(a_row_with_no_successor_is_dropped, setup),
    cmocka_unit_test(a_hidden_member_shares_no_channel),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
