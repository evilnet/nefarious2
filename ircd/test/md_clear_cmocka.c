/*
 * md_clear_cmocka.c - METADATA CLEAR on the server that runs it: the
 * stamps of its floor and of its deletes, and what it sends of the floor.
 *
 *  - The floor is raised from this server's wall clock
 *    (metadata_floor_now()), read once per CLEAR, not from its HLC: the
 *    HLC may run up to HLC_MAX_FORWARD_MS ahead of the wall clock (it
 *    adopts a peer within that bound), and a floor that far ahead turns
 *    a key set just after the CLEAR on a slower server into a tombstone
 *    (the margin, MD_FLOOR_MARGIN_MS, is measured from the wall clock).
 *  - The deletes are not judged by the floor and stay on the HLC: each is
 *    a tombstone stamped now, moved past the row it deletes, so it beats
 *    a row that was itself stamped from an HLC ahead of the wall clock.
 *  - The floor goes to the other servers after the deletes (a peer's
 *    sweep then finds only what the deletes did not reach), whether this
 *    server kept it or not: with no store, and when the store refused
 *    it, a stamp is still all a floor is.  A CLEAR that raised nothing
 *    (a floor as high is already in force) sends none.
 *  - The channel key history.quota is a chanop's to write, not a halfop's.
 *  - The channel key history.limit is an oper's to write, as by HISTORY
 *    SET LIMIT: a chanop's SET of it is refused, and a chanop's CLEAR
 *    leaves it and, not clearing the whole channel, raises no floor.
 *
 * This includes the real m_metadata.c, compiled with -ffunction-sections
 * and linked with --gc-sections (as md_receive_cmocka does), with the
 * real metadata_lww.c; the store, the clocks and the wire are stubbed
 * here and record what the CLEAR asked of them.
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
/* The ircd around metadata_cmd_clear() and metadata_cmd_set()         */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
struct Client me;
int log_inassert;

#define NODE 5

/* The two clocks.  The wall clock, and an HLC that adopted a peer 50 s
 * fast: every stamp it mints is that far ahead. */
static uint64_t wall_ms = 1700000000000ULL;
static uint64_t hlc_lead_ms = 50000;
static unsigned int hlc_minted;
static int floors_read;

struct md_stamp metadata_stamp_now(void)
{
  struct md_stamp st;

  st.ms = wall_ms + hlc_lead_ms;
  st.logical = (uint16_t)hlc_minted++;
  st.node = NODE;
  return st;
}

struct md_stamp metadata_floor_now(void)
{
  struct md_stamp st;

  floors_read++;
  st.ms = wall_ms;
  st.logical = 0;
  st.node = NODE;
  return st;
}

/* What the CLEAR did, in order. */
enum what { W_FLOOR = 1, W_DELETE, W_SEND, W_SET };
struct event {
  enum what what;
  char key[METADATA_KEY_LEN];
  struct md_stamp st;
};
static struct event events[16];
static int nevents;

static void note(enum what what, const char *key, const struct md_stamp *st)
{
  assert_true(nevents < (int)(sizeof(events) / sizeof(events[0])));
  events[nevents].what = what;
  ircd_strncpy(events[nevents].key, key ? key : "", sizeof(events[0].key));
  if (st)
    events[nevents].st = *st;
  else
    memset(&events[nevents].st, 0, sizeof(events[0].st));
  nevents++;
}

static const struct event *event_of(enum what what, const char *key)
{
  int i;

  for (i = 0; i < nevents; i++)
    if (events[i].what == what && (!key || !strcmp(events[i].key, key)))
      return &events[i];
  return NULL;
}

/* The store. */
static int have_store = 1;
int metadata_lmdb_is_available(void) { return have_store; }

/** What the store answers a raise: 1 raised, 0 one as high is there, -1
 * refused. */
static int raise_rc = 1;
int metadata_account_floor_raise(const char *account, const struct md_stamp *tc)
{
  (void)account;
  note(W_FLOOR, NULL, tc);
  return raise_rc;
}

int metadata_channel_floor_raise(struct Channel *chptr, const struct md_stamp *st)
{
  (void)chptr;
  note(W_FLOOR, NULL, st);
  return 1;
}

void mdsync_floor_send(struct Client *one, char sigil, const char *target,
                       const struct md_stamp *st)
{
  char to[METADATA_KEY_LEN];

  assert_null(one);                       /* to every link */
  snprintf(to, sizeof(to), "%c%s", sigil, target);
  note(W_SEND, to, st);
}

int metadata_account_stamp_past(const char *account, const char *key,
                                struct md_stamp *st)
{
  (void)account; (void)key; (void)st;
  return 0;
}

int metadata_client_write(struct Client *src, struct Client *target,
                          const char *key, const char *value, int vis)
{
  (void)src; (void)target; (void)vis;
  assert_null(value);
  note(W_DELETE, key, NULL);
  return 0;
}

/* The store's rows no client here holds in memory: one, "stored". */
void metadata_account_clear_keys(const char *account,
                                 void (*each)(void *arg, const char *key, int vis),
                                 void *arg)
{
  (void)account;
  each(arg, "stored", METADATA_VIS_PUBLIC);
}

int metadata_account_write(struct Client *src, const char *account,
                           const char *key, const char *value, int vis)
{
  (void)src; (void)account; (void)vis;
  assert_null(value);
  note(W_DELETE, key, NULL);
  return 0;
}

int metadata_channel_merge(struct Channel *chptr, const char *key,
                           const struct md_version *in, int *old_vis)
{
  (void)chptr;
  assert_true(in->tombstone);
  if (old_vis)
    *old_vis = METADATA_VIS_PUBLIC;
  note(W_DELETE, key, &in->st);
  return 1;
}

int metadata_channel_write(struct Channel *chptr, const char *key,
                           const char *value, int vis, struct md_version *out)
{
  (void)chptr; (void)value; (void)vis;
  memset(out, 0, sizeof(*out));
  note(W_SET, key, NULL);
  return 1;
}

/* The targets. */
static struct Client user;
static struct Connection user_con;
static struct User user_user;
static struct Channel *chan;

struct MetadataEntry *metadata_list_client(struct Client *cptr)
{
  return cli_metadata(cptr);
}

struct MetadataEntry *metadata_list_channel(struct Channel *chptr)
{
  return chptr->metadata;
}

static int halfop_only;   /* the user is a halfop, not a chanop */
int metadata_channel_writable(struct Client *writer, struct Channel *chptr,
                              int private_key)
{
  (void)writer; (void)chptr;
  return !(private_key && halfop_only);
}

int metadata_key_is_server_managed(const char *key)
{
  (void)key;
  return 0;
}

struct Channel *hSeekChannel(const char *name)
{
  return (chan && !strcmp(name, chan->chname)) ? chan : NULL;
}

struct Client *hSeekClient(const char *name, int TMask)
{
  (void)name; (void)TMask;
  return NULL;
}

struct Membership *find_channel_member(struct Client *cptr, struct Channel *chptr)
{
  (void)cptr; (void)chptr;
  return NULL;
}

/* The replies and the wire: only the code of a FAIL is read. */
static char refused[64];
int send_batch_start(struct Client *to, const char *type)
{ (void)to; (void)type; return 0; }
void send_batch_end(struct Client *to) { (void)to; }
int send_reply(struct Client *to, int reply, ...)
{ (void)to; (void)reply; return 0; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  (void)to; (void)command; (void)context; (void)description;
  ircd_strncpy(refused, code, sizeof(refused));
}
void send_fail_ctx(struct Client *to, const char *command, const char *code,
                   const char *description, const char *ctx_pattern, ...)
{
  (void)to; (void)command; (void)description; (void)ctx_pattern;
  ircd_strncpy(refused, code, sizeof(refused));
}
void metadata_emit_channel_versioned(struct Client *src, struct Client *one,
                                     struct Client *butone, const char *chname,
                                     const char *key, const struct md_version *v)
{ (void)src; (void)one; (void)butone; (void)chname; (void)key; (void)v; }
void metadata_client_memory_set(struct Client *cptr, const char *key,
                                const char *value, int vis)
{ (void)cptr; (void)key; (void)value; (void)vis; }
int metadata_prereg_record_clear(struct Client *cptr, const struct md_stamp *st)
{ (void)cptr; (void)st; return 0; }

/* The subscribers' notification (the real metadata_notify_subscribers()):
 * nobody is connected here. */
struct Client *GlobalClientList;
struct Client *LocalClientArray[MAXCONNECTIONS];
int HighestFd = -1;
struct Membership *find_member_link(struct Channel *chptr,
                                    const struct Client *cptr)
{ (void)chptr; (void)cptr; return NULL; }
int metadata_entry_viewable(struct Client *viewer, struct Client *owner,
                            struct Channel *chptr, int visibility)
{ (void)viewer; (void)owner; (void)chptr; (void)visibility; return 0; }
int metadata_sub_check(struct Client *cptr, const char *key)
{ (void)cptr; (void)key; return 0; }
void sendrawto_one(struct Client *to, const char *pattern, ...)
{ (void)to; (void)pattern; }

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{ (void)subsys; (void)severity; (void)flags; (void)fmt; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }

/* What else a SET of a channel key asks. */
struct MetadataEntry *metadata_get_channel(struct Channel *chptr, const char *key)
{ (void)chptr; (void)key; return NULL; }
int metadata_channel_get_version(struct Channel *chptr, const char *key,
                                 struct md_version *out, char *value, size_t len)
{ (void)chptr; (void)key; (void)out; (void)value; (void)len; return 1; }
int metadata_key_counts(const char *key, int is_channel)
{ (void)key; (void)is_channel; return 0; }
int metadata_key_cap(enum md_holder who) { (void)who; return 20; }
int metadata_count_channel(struct Channel *c) { (void)c; return 0; }
int metadata_count_client(struct Client *c) { (void)c; return 0; }
struct MetadataEntry *metadata_get_client(struct Client *c, const char *key)
{ (void)c; (void)key; return NULL; }
enum md_holder metadata_holder_of(const struct Client *c)
{ (void)c; return MD_HOLDER_ACCOUNT; }
int metadata_account_get(const char *a, const char *k, char *v)
{ (void)a; (void)k; (void)v; return 1; }
int metadata_account_count_keys(const char *a, int limit)
{ (void)a; (void)limit; return 0; }
int feature_int(enum Feature feat) { (void)feat; return 300; }

/* ------------------------------------------------------------------ */

static struct MetadataEntry *row(struct MetadataEntry *next, const char *key,
                                 uint64_t ms, uint16_t logical)
{
  struct MetadataEntry *e = calloc(1, sizeof(*e));

  ircd_strncpy(e->key, key, sizeof(e->key));
  e->st.ms = ms;
  e->st.logical = logical;
  e->st.node = 9;
  e->next = next;
  return e;
}

static void free_rows(struct MetadataEntry *e)
{
  while (e) {
    struct MetadataEntry *next = e->next;

    free(e);
    e = next;
  }
}

static int setup(void **state)
{
  (void)state;
  nevents = 0;
  halfop_only = 0;
  hlc_minted = 0;
  floors_read = 0;
  have_store = 1;
  raise_rc = 1;
  refused[0] = '\0';
  memset(&user, 0, sizeof(user));
  memset(&user_con, 0, sizeof(user_con));
  memset(&user_user, 0, sizeof(user_user));
  cli_connect(&user) = &user_con;
  con_client(&user_con) = &user;
  cli_user(&user) = &user_user;
  cli_status(&user) = STAT_USER;
  cli_from(&user) = &user;
  ircd_strncpy(cli_name(&user), "ann", sizeof(cli_name(&user)));
  ircd_strncpy(user_user.account, "ann", sizeof(user_user.account));
  chan = calloc(1, sizeof(*chan) + sizeof("#chan"));
  strcpy(chan->chname, "#chan");
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  free_rows(cli_metadata(&user));
  cli_metadata(&user) = NULL;
  free_rows(chan->metadata);
  free(chan);
  chan = NULL;
  return 0;
}

static void clear(const char *target)
{
  char t[64], sub[] = "CLEAR", cmd[] = "METADATA";
  char *parv[4];

  ircd_strncpy(t, target, sizeof(t));
  parv[0] = cmd;
  parv[1] = t;
  parv[2] = sub;
  parv[3] = NULL;
  assert_int_equal(metadata_cmd_clear(&user, 3, parv), 0);
  assert_string_equal(refused, "");
}

/* An account's CLEAR on a server whose HLC runs 50 s ahead of its wall
 * clock: the floor is the wall clock's, read once. */
static void an_account_floor_is_raised_from_the_wall_clock(void **state)
{
  const struct event *floor;

  (void)state;
  cli_metadata(&user) = row(NULL, "bio", wall_ms - 1000, 0);
  clear("*");
  floor = event_of(W_FLOOR, NULL);
  assert_non_null(floor);
  assert_true(floor->st.ms == wall_ms);
  assert_int_equal(floor->st.node, NODE);
  assert_int_equal(floors_read, 1);
  assert_non_null(event_of(W_DELETE, "bio"));
}

/* A channel's CLEAR, the same clocks, over one row written a second ago
 * and one taken from a fast peer (110 s ahead of the wall clock): the
 * floor is the wall clock's, and each delete is the HLC's, the second
 * moved past its row -- a tombstone is not judged by the floor, and one
 * at the wall clock would lose to the rows this server itself stamped
 * while its HLC ran ahead. */
static void a_channel_clear_keeps_its_deletes_on_the_hlc(void **state)
{
  const struct event *floor, *near, *far;
  struct md_stamp far_row = { wall_ms + 110000, 4, 9 };

  (void)state;
  /* A channel floor rises only on a whole-channel CLEAR, which a non-oper
   * cannot do (it never clears the oper-only history.limit); this test is
   * about the floor and delete stamps, so the requester is an oper. */
  SetOper(&user);
  chan->metadata = row(row(NULL, "far", far_row.ms, far_row.logical),
                       "near", wall_ms - 1000, 0);
  clear("#chan");
  floor = event_of(W_FLOOR, NULL);
  near = event_of(W_DELETE, "near");
  far = event_of(W_DELETE, "far");
  assert_non_null(floor);
  assert_non_null(near);
  assert_non_null(far);
  assert_true(floor->st.ms == wall_ms);
  assert_int_equal(floors_read, 1);
  assert_true(near->st.ms == wall_ms + hlc_lead_ms);
  assert_int_equal(near->st.node, NODE);
  assert_true(md_stamp_cmp(&far->st, &far_row) > 0);
  assert_true(far->st.ms == far_row.ms);
  assert_int_equal(far->st.node, NODE);
  /* one HLC stamp for the whole CLEAR */
  assert_int_equal(hlc_minted, 1);
  /* What goes to the peers is the floor, not a delete's stamp, and after
   * the deletes. */
  assert_int_equal(events[nevents - 1].what, W_SEND);
  assert_string_equal(events[nevents - 1].key, "%#chan");
  assert_int_equal(md_stamp_cmp(&events[nevents - 1].st, &floor->st), 0);
}

/* An account's CLEAR: the floor is stamped (and raised here) before the
 * deletes and sent after them, the delete of a row only the store holds
 * included. */
static void an_account_floor_is_sent_after_the_deletes(void **state)
{
  (void)state;
  cli_metadata(&user) = row(NULL, "bio", wall_ms - 1000, 0);
  clear("*");
  assert_int_equal(nevents, 4);
  assert_int_equal(events[0].what, W_FLOOR);
  assert_int_equal(events[1].what, W_DELETE);
  assert_string_equal(events[1].key, "bio");
  assert_int_equal(events[2].what, W_DELETE);
  assert_string_equal(events[2].key, "stored");
  assert_int_equal(events[3].what, W_SEND);
  assert_string_equal(events[3].key, "=ann");
  assert_int_equal(md_stamp_cmp(&events[3].st, &events[0].st), 0);
  assert_true(events[3].st.ms == wall_ms);
}

/* A server with no store keeps no floor, but its CLEAR still sends one:
 * the wall clock's stamp, after the deletes. */
static void a_clear_with_no_store_still_sends_its_floor(void **state)
{
  (void)state;
  have_store = 0;
  cli_metadata(&user) = row(NULL, "bio", wall_ms - 1000, 0);
  clear("*");
  assert_null(event_of(W_FLOOR, NULL));          /* nothing raised here */
  assert_int_equal(nevents, 2);
  assert_int_equal(events[0].what, W_DELETE);
  assert_int_equal(events[1].what, W_SEND);
  assert_string_equal(events[1].key, "=ann");
  assert_true(events[1].st.ms == wall_ms);
  assert_int_equal(events[1].st.node, NODE);
}

/* A CLEAR whose floor the store refuses sends it all the same, as a
 * server with no store does; one that raised nothing, a floor as high
 * being in force already (taken from the wire, and relayed then), sends
 * none. */
static void a_refused_floor_is_still_sent_and_one_not_raised_is_not(void **state)
{
  (void)state;
  raise_rc = -1;
  clear("*");
  assert_non_null(event_of(W_FLOOR, NULL));
  assert_non_null(event_of(W_SEND, "=ann"));
  assert_int_equal(events[nevents - 1].what, W_SEND);

  nevents = 0;
  raise_rc = 0;
  clear("*");
  assert_non_null(event_of(W_FLOOR, NULL));
  assert_null(event_of(W_SEND, NULL));
}

/** METADATA #chan SET @a key, with a value, and without one (a delete).
 * Whether both were @a allowed: else both are refused and nothing is
 * written. */
static void set(const char *key, int allowed)
{
  char cmd[] = "METADATA", target[] = "#chan", sub[] = "SET", vis[] = "*";
  char k[METADATA_KEY_LEN], v[] = "50";
  char *parv[7] = { cmd, target, sub, k, vis, v, NULL };
  int parc;

  ircd_strncpy(k, key, sizeof(k));
  for (parc = 6; parc >= 4; parc -= 2) {
    nevents = 0;
    refused[0] = '\0';
    parv[parc] = NULL;
    assert_int_equal(metadata_cmd_set(&user, parc, parv), 0);
    assert_string_equal(refused, allowed ? "" : "KEY_NO_PERMISSION");
    assert_int_equal(event_of(W_SET, key) != NULL, allowed);
  }
}

/* HISTORY SET QUOTA is a chanop's, so a halfop writes the key no other way. */
static void the_history_quota_is_not_a_halfops(void **state)
{
  (void)state;
  halfop_only = 1;
  set("topic.note", 1);
  set("history.quota", 0);
  chan->metadata = row(row(NULL, "topic.note", wall_ms - 1000, 0),
                       "history.quota", wall_ms - 1000, 0);
  nevents = 0;
  refused[0] = '\0';
  clear("#chan");
  assert_non_null(event_of(W_DELETE, "topic.note"));
  assert_null(event_of(W_DELETE, "history.quota"));
}

/* The user is a chanop throughout. */
static void the_history_limit_is_set_by_an_oper(void **state)
{
  (void)state;
  set("history.limit", 0);
  set("HISTORY.Limit", 0);
  set("history.quota", 1);
  SetOper(&user);
  set("history.limit", 1);
  ClearOper(&user);
  SetLocOp(&user);
  set("history.limit", 1);
}

static void a_chanops_clear_leaves_the_history_limit(void **state)
{
  (void)state;
  chan->metadata = row(row(NULL, "history.quota", wall_ms - 1000, 0),
                       "history.limit", wall_ms - 1000, 0);
  clear("#chan");
  assert_non_null(event_of(W_DELETE, "history.quota"));
  assert_null(event_of(W_DELETE, "history.limit"));
  assert_null(event_of(W_FLOOR, NULL));

  nevents = 0;
  SetOper(&user);
  clear("#chan");
  assert_non_null(event_of(W_DELETE, "history.limit"));
  assert_non_null(event_of(W_FLOOR, NULL));
}

/* A non-oper chanop's CLEAR raises no floor even when this server holds no
 * history.limit row: the key may be only on a peer, and a floor raised here
 * would turn an older copy arriving later into a tombstone.  (An oper's
 * whole-channel CLEAR does raise it: a_chanops_clear_leaves_the_history_limit
 * covers that.) */
static void a_non_oper_chanops_clear_raises_no_floor(void **state)
{
  (void)state;
  chan->metadata = row(NULL, "topic.note", wall_ms - 1000, 0);
  clear("#chan");
  assert_non_null(event_of(W_DELETE, "topic.note"));
  assert_null(event_of(W_FLOOR, NULL));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_account_floor_is_raised_from_the_wall_clock,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_channel_clear_keeps_its_deletes_on_the_hlc,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(an_account_floor_is_sent_after_the_deletes,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_clear_with_no_store_still_sends_its_floor,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_refused_floor_is_still_sent_and_one_not_raised_is_not,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(the_history_quota_is_not_a_halfops,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(the_history_limit_is_set_by_an_oper,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_non_oper_chanops_clear_raises_no_floor,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_chanops_clear_leaves_the_history_limit,
                                    setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
