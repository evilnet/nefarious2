/*
 * md_channel_oper_key_cmocka.c - the channel key history.limit is an
 * oper's to write, by METADATA as by HISTORY SET LIMIT.
 *
 *  - METADATA SET of it, with a value or without (a delete), is refused to
 *    a chanop who is no oper (KEY_NO_PERMISSION) and writes nothing; an
 *    oper's goes through.  The name is judged in any case.
 *  - A chanop's CLEAR leaves it and, as it does not clear the whole
 *    channel, raises no floor; an oper's clears it.
 *  - history.quota stays a chanop's, as HISTORY SET QUOTA is.
 *
 * This includes the real m_metadata.c, compiled with -ffunction-sections
 * and linked with --gc-sections (as md_clear_cmocka does), with the real
 * metadata_lww.c; the store and the wire are stubbed here and record what
 * was asked of them.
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
/* The ircd around metadata_cmd_set() and metadata_cmd_clear()         */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
struct Client me;
int log_inassert;
struct Client *GlobalClientList;
struct Client *LocalClientArray[MAXCONNECTIONS];
int HighestFd = -1;

static struct Client user;
static struct Connection user_con;
static struct User user_user;
static struct Channel *chan;
static struct MetadataEntry entry_limit, entry_quota;

/* What was done. */
static int writes;                       /* metadata_channel_write() */
static char written_key[METADATA_KEY_LEN];
static char written_value[METADATA_VALUE_LEN];
static int deletes;                      /* a CLEAR's tombstones */
static char deleted_key[METADATA_KEY_LEN];
static int floors;                       /* floors raised */
static char refused[64];                 /* the FAIL code */

struct md_stamp metadata_stamp_now(void)
{
  struct md_stamp st = { 1700000000000ULL, 0, 5 };
  return st;
}
struct md_stamp metadata_floor_now(void) { return metadata_stamp_now(); }

int metadata_channel_write(struct Channel *chptr, const char *key,
                           const char *value, int vis, struct md_version *out)
{
  (void)chptr; (void)vis;
  memset(out, 0, sizeof(*out));
  ircd_strncpy(written_key, key, sizeof(written_key));
  ircd_strncpy(written_value, value ? value : "(deleted)", sizeof(written_value));
  writes++;
  return 1;
}

int metadata_channel_merge(struct Channel *chptr, const char *key,
                           const struct md_version *in, int *old_vis)
{
  (void)chptr;
  assert_true(in->tombstone);
  if (old_vis)
    *old_vis = METADATA_VIS_PUBLIC;
  ircd_strncpy(deleted_key, key, sizeof(deleted_key));
  deletes++;
  return 1;
}

int metadata_channel_floor_raise(struct Channel *chptr, const struct md_stamp *st)
{
  (void)chptr; (void)st;
  floors++;
  return 1;
}
void mdsync_floor_send(struct Client *one, char sigil, const char *target,
                       const struct md_stamp *st)
{ (void)one; (void)sigil; (void)target; (void)st; }

struct MetadataEntry *metadata_list_channel(struct Channel *chptr)
{
  return chptr->metadata;
}

struct MetadataEntry *metadata_get_channel(struct Channel *chptr, const char *key)
{
  struct MetadataEntry *e;

  for (e = chptr->metadata; e; e = e->next)
    if (!ircd_strcmp(e->key, key))
      return e;
  return NULL;
}

int metadata_channel_get_version(struct Channel *chptr, const char *key,
                                 struct md_version *out, char *value, size_t len)
{
  (void)chptr; (void)key; (void)out; (void)value; (void)len;
  return 1;
}

/* The user is a chanop here, throughout. */
int metadata_channel_writable(struct Client *writer, struct Channel *chptr,
                              int private_key)
{
  (void)writer; (void)chptr; (void)private_key;
  return 1;
}

int metadata_key_is_server_managed(const char *key)
{
  return !strncmp(key, "draft/persistence/", 18);
}
int metadata_key_counts(const char *key, int is_channel)
{ (void)key; (void)is_channel; return 1; }
int metadata_key_cap(enum md_holder who) { (void)who; return 20; }
enum md_holder metadata_holder_of(const struct Client *c)
{ (void)c; return MD_HOLDER_ACCOUNT; }
int metadata_count_channel(struct Channel *c) { (void)c; return 0; }
int metadata_count_client(struct Client *c) { (void)c; return 0; }
struct MetadataEntry *metadata_get_client(struct Client *c, const char *key)
{ (void)c; (void)key; return NULL; }
struct MetadataEntry *metadata_list_client(struct Client *c)
{ (void)c; return NULL; }
int feature_int(enum Feature feat) { (void)feat; return 300; }

struct Channel *hSeekChannel(const char *name)
{
  return (chan && !strcmp(name, chan->chname)) ? chan : NULL;
}
struct Client *hSeekClient(const char *name, int TMask)
{ (void)name; (void)TMask; return NULL; }
struct Membership *find_channel_member(struct Client *cptr, struct Channel *chptr)
{ (void)cptr; (void)chptr; return NULL; }
struct Membership *find_member_link(struct Channel *chptr, const struct Client *cptr)
{ (void)chptr; (void)cptr; return NULL; }

/* The account and user targets: not reached by a channel's write. */
int metadata_lmdb_is_available(void) { return 0; }
int metadata_client_write(struct Client *src, struct Client *target,
                          const char *key, const char *value, int vis)
{ (void)src; (void)target; (void)key; (void)value; (void)vis; fail(); return -1; }
int metadata_account_write(struct Client *src, const char *account,
                           const char *key, const char *value, int vis)
{ (void)src; (void)account; (void)key; (void)value; (void)vis; fail(); return -1; }
int metadata_account_get(const char *a, const char *k, char *v)
{ (void)a; (void)k; (void)v; fail(); return 1; }
int metadata_account_count_keys(const char *a, int limit)
{ (void)a; (void)limit; fail(); return 0; }
void metadata_account_clear_keys(const char *account,
                                 void (*each)(void *arg, const char *key, int vis),
                                 void *arg)
{ (void)account; (void)each; (void)arg; fail(); }
int metadata_account_floor_raise(const char *account, const struct md_stamp *tc)
{ (void)account; (void)tc; fail(); return 0; }
int metadata_account_stamp_past(const char *account, const char *key,
                                struct md_stamp *st)
{ (void)account; (void)key; (void)st; fail(); return 0; }
void metadata_client_memory_set(struct Client *cptr, const char *key,
                                const char *value, int vis)
{ (void)cptr; (void)key; (void)value; (void)vis; fail(); }
int metadata_prereg_record_clear(struct Client *cptr, const struct md_stamp *st)
{ (void)cptr; (void)st; fail(); return 0; }

/* The replies and the wire. */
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

/* ------------------------------------------------------------------ */

static void forget(void)
{
  writes = deletes = floors = 0;
  written_key[0] = written_value[0] = deleted_key[0] = refused[0] = '\0';
}

static int setup(void **state)
{
  (void)state;
  forget();
  memset(&user, 0, sizeof(user));
  memset(&user_con, 0, sizeof(user_con));
  memset(&user_user, 0, sizeof(user_user));
  cli_connect(&user) = &user_con;
  con_client(&user_con) = &user;
  cli_user(&user) = &user_user;
  cli_status(&user) = STAT_USER;
  cli_from(&user) = &user;
  ircd_strncpy(cli_name(&user), "ann", sizeof(cli_name(&user)));
  chan = calloc(1, sizeof(*chan) + sizeof("#chan"));
  assert_non_null(chan);
  strcpy(chan->chname, "#chan");
  memset(&entry_limit, 0, sizeof(entry_limit));
  memset(&entry_quota, 0, sizeof(entry_quota));
  ircd_strncpy(entry_limit.key, "history.limit", sizeof(entry_limit.key));
  ircd_strncpy(entry_quota.key, "history.quota", sizeof(entry_quota.key));
  entry_limit.next = &entry_quota;
  chan->metadata = &entry_limit;
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  free(chan);
  chan = NULL;
  return 0;
}

/** METADATA #chan SET @a key [* :@a value]. */
static void set(const char *key, const char *value)
{
  char cmd[] = "METADATA", target[] = "#chan", sub[] = "SET", vis[] = "*";
  char k[METADATA_KEY_LEN], v[64];
  char *parv[7] = { cmd, target, sub, k, vis, v, NULL };

  ircd_strncpy(k, key, sizeof(k));
  ircd_strncpy(v, value ? value : "", sizeof(v));
  if (!value)
    parv[4] = NULL;
  assert_int_equal(metadata_cmd_set(&user, value ? 6 : 4, parv), 0);
}

static void clear(void)
{
  char cmd[] = "METADATA", target[] = "#chan", sub[] = "CLEAR";
  char *parv[4] = { cmd, target, sub, NULL };

  assert_int_equal(metadata_cmd_clear(&user, 3, parv), 0);
}

static void a_chanop_may_not_set_or_delete_it(void **state)
{
  static const char *const names[] = { "history.limit", "HISTORY.Limit" };
  unsigned int i;

  (void)state;
  for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    forget();
    set(names[i], "50");
    assert_string_equal(refused, "KEY_NO_PERMISSION");
    assert_int_equal(writes, 0);

    forget();
    set(names[i], NULL);
    assert_string_equal(refused, "KEY_NO_PERMISSION");
    assert_int_equal(writes, 0);
  }
}

/** Every kind of oper HISTORY SET LIMIT takes. */
static void an_oper_may(void **state)
{
  (void)state;
  SetOper(&user);
  set("history.limit", "50");
  assert_string_equal(refused, "");
  assert_int_equal(writes, 1);
  assert_string_equal(written_key, "history.limit");
  assert_string_equal(written_value, "50");
  set("history.limit", NULL);
  assert_string_equal(refused, "");
  assert_int_equal(writes, 2);
  assert_string_equal(written_value, "(deleted)");

  ClearOper(&user);
  SetLocOp(&user);
  set("history.limit", "60");
  assert_string_equal(refused, "");
  assert_int_equal(writes, 3);
}

static void the_quota_stays_a_chanops(void **state)
{
  (void)state;
  set("history.quota", "30");
  assert_string_equal(refused, "");
  assert_int_equal(writes, 1);
  assert_string_equal(written_key, "history.quota");
  set("history.quota", NULL);
  assert_string_equal(refused, "");
  assert_int_equal(writes, 2);
}

static void a_chanops_clear_leaves_it(void **state)
{
  (void)state;
  clear();
  assert_int_equal(deletes, 1);
  assert_string_equal(deleted_key, "history.quota");
  assert_int_equal(floors, 0);

  /* A channel that does not hold it is cleared whole. */
  forget();
  chan->metadata = &entry_quota;
  clear();
  assert_int_equal(deletes, 1);
  assert_int_equal(floors, 1);
}

static void an_opers_clear_takes_it(void **state)
{
  (void)state;
  SetOper(&user);
  clear();
  assert_int_equal(deletes, 2);
  assert_int_equal(floors, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_chanop_may_not_set_or_delete_it, setup, teardown),
    cmocka_unit_test_setup_teardown(an_oper_may, setup, teardown),
    cmocka_unit_test_setup_teardown(the_quota_stays_a_chanops, setup, teardown),
    cmocka_unit_test_setup_teardown(a_chanops_clear_leaves_it, setup, teardown),
    cmocka_unit_test_setup_teardown(an_opers_clear_takes_it, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
