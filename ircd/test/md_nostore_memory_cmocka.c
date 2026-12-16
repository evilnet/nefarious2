/*
 * md_nostore_memory_cmocka.c - what memory holds of an account's key, on
 * a server with no metadata store (M8)
 *
 * With a store, a row that leaves the stored row saying what it said is
 * told to nobody (md_row_unchanged()).  A server whose store did not open
 * has only what its clients hold in memory to stand for the stored row,
 * and the clients of one account can differ there: a login empties a
 * client and nothing refills it, a client introduced later starts empty.
 * These cases hold the judgement to that, on the REAL code
 * (metadata_account_memory_unchanged()):
 *
 *  - a row is unchanged only when every client of the account here holds
 *    its value and visibility already; one client that lacks it, or holds
 *    another value, makes it a change, whichever client comes first;
 *  - a delete is a change when any client holds the key, and none when
 *    nobody does;
 *  - with no client of the account here a live row is a change and a
 *    delete is not, whatever another account's clients hold;
 *  - a mode-synced key is not judged by a remote copy's entry, which its
 *    server's M line wrote before the row arrived.
 *
 * and this server's own writer (metadata_account_write()) to the same
 * rule: a SET of the value every client holds already, or an unset of a
 * key nobody holds, is noted and sent and told to nobody; a mode-synced
 * key, whose entry the MODE wrote before the row, is told as ever.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as mdsync_pull_cmocka does), with the real
 * metadata_lww.o; the rest of the ircd these functions reach is the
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

#include "../metadata_sync.c"

/* ------------------------------------------------------------------ */
/* The ircd around the judgement                                       */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;

int metadata_lmdb_is_available(void) { return 0; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/** A client's memory: its own list (the real one adds a bouncer session's
 * presence keys and, with a store, a lazy fill from it). */
struct MetadataEntry *metadata_get_client(struct Client *cptr, const char *key)
{
  struct MetadataEntry *e;

  for (e = cli_metadata(cptr); e; e = e->next)
    if (ircd_strcmp(e->key, key) == 0)
      return e;
  return NULL;
}

/* What the writer reaches. */
static void never(const char *what)
{
  fail_msg("not expected: %s", what);
}

static struct md_stamp now_stamp;     /**< metadata_stamp_now() */
struct md_stamp metadata_stamp_now(void) { return now_stamp; }
int metadata_account_get_version(const char *account, const char *key,
                                 struct md_version *out, char *valbuf, size_t vlen)
{
  (void)account; (void)key; (void)out; (void)valbuf; (void)vlen;
  never("metadata_account_get_version");
  return -1;
}
int metadata_account_put_versioned(const char *a, const char *k, const char *v,
                                   int vis, const struct md_stamp *st)
{
  (void)a; (void)k; (void)v; (void)vis; (void)st;
  never("metadata_account_put_versioned");
  return -1;
}
int metadata_account_stamp_past(const char *a, const char *k, struct md_stamp *st)
{
  (void)a; (void)k; (void)st;
  never("metadata_account_stamp_past");
  return -1;
}

static int noted;                     /**< metadata_memory_stamp_take() calls */
static struct md_stamp noted_stamp;
int metadata_memory_stamp_take(const char *account, const char *key,
                               const struct md_version *v)
{
  (void)account; (void)key;
  noted++;
  noted_stamp = v->st;
  return 1;
}

/** What the stamp table notes for the key (metadata_memory_stamp_noted()). */
static int have_noted;
static struct md_stamp held_stamp;
int metadata_memory_stamp_noted(const char *account, const char *key,
                                struct md_stamp *st)
{
  (void)account; (void)key;
  if (!have_noted)
    return 0;
  *st = held_stamp;
  return 1;
}

static int applied, applied_tell, applied_vis, applied_null;
void metadata_account_apply_memory_ex(const char *account, const char *key,
                                      const char *value, int vis,
                                      struct Client *quiet,
                                      struct Client *butone, int tell)
{
  (void)account; (void)key; (void)quiet; (void)butone;
  applied++;
  applied_tell = tell;
  applied_vis = vis;
  applied_null = !value;
}

static int sent;                      /**< the row's lines, to every link */
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)pattern;
  assert_null(one);
  sent++;
}
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)to; (void)pattern;
  never("sendcmdto_one");
}

/** The one mode-synced key of these cases (the real table is
 * metadata.c's metadata_mode_sync[]). */
#define UMODE_KEY "umode.accountonly"
int metadata_key_mode_synced(const char *key)
{
  return key && ircd_strcmp(key, UMODE_KEY) == 0;
}

/* ------------------------------------------------------------------ */
/* Clients of an account, and what each holds                          */
/* ------------------------------------------------------------------ */

struct who {
  struct Client cli;
  struct Connection con;
  struct User user;
};

/** The link a remote client is reached through. */
static struct Client far_link;

/** A registered user logged in to @a account, put at the head of the
 * client list: @a local for a client of this server, else one behind
 * far_link. */
static void user(struct who *w, const char *account, int local)
{
  memset(w, 0, sizeof(*w));
  cli_connect(&w->cli) = &w->con;
  con_client(&w->con) = local ? &w->cli : &far_link;
  cli_user(&w->cli) = &w->user;
  cli_status(&w->cli) = STAT_USER;
  snprintf(w->user.account, sizeof(w->user.account), "%s", account);
  cli_next(&w->cli) = GlobalClientList;
  GlobalClientList = &w->cli;
}

/** @a w's memory entry of @a key: @a value at @a vis, or none for NULL. */
static void hold(struct who *w, const char *key, const char *value, int vis)
{
  struct MetadataEntry **ep, *e;

  for (ep = &cli_metadata(&w->cli); (e = *ep); ep = &e->next)
    if (ircd_strcmp(e->key, key) == 0)
      break;
  if (e) {
    *ep = e->next;
    free(e->value);
    free(e);
  }
  if (!value)
    return;
  e = calloc(1, sizeof(*e));
  assert_non_null(e);
  snprintf(e->key, sizeof(e->key), "%s", key);
  e->value = strdup(value);
  e->visibility = vis;
  e->next = cli_metadata(&w->cli);
  cli_metadata(&w->cli) = e;
}

/** A row: @a value at @a vis, or a delete for NULL. */
static const struct md_version *row(const char *value, int vis)
{
  static struct md_version v;

  memset(&v, 0, sizeof(v));
  v.st.ms = 1700000000000ULL;
  v.tombstone = !value;
  v.vis = vis;
  v.value = value;
  v.vlen = value ? strlen(value) : 0;
  return &v;
}

static struct who a1, a2, b1;

static int setup(void **state)
{
  struct Client *c;

  (void)state;
  for (c = GlobalClientList; c; c = cli_next(c))
    while (cli_metadata(c)) {
      struct MetadataEntry *e = cli_metadata(c);

      cli_metadata(c) = e->next;
      free(e->value);
      free(e);
    }
  GlobalClientList = NULL;
  memset(&far_link, 0, sizeof(far_link));
  noted = applied = sent = 0;
  have_noted = 0;
  applied_tell = applied_vis = applied_null = -1;
  memset(&now_stamp, 0, sizeof(now_stamp));
  now_stamp.ms = 1700000005000ULL;
  now_stamp.node = 1;
  return 0;
}

/** This server's own write of @a account's @a key (NULL @a value: an
 * unset), as a client's METADATA SET makes it. */
static void write_here(const char *account, const char *key,
                       const char *value, int vis)
{
  noted = applied = sent = 0;
  applied_tell = applied_vis = applied_null = -1;
  assert_int_equal(metadata_account_write(&me, account, key, value, vis), 0);
  /* Whatever is told, the write is noted, applied and sent. */
  assert_int_equal(noted, 1);
  assert_int_equal(applied, 1);
  assert_int_equal(sent, 1);
}

#define PUB  METADATA_VIS_PUBLIC
#define PRIV METADATA_VIS_PRIVATE

/* ------------------------------------------------------------------ */
/* Cases: the judgement                                                */
/* ------------------------------------------------------------------ */

/** Every client of the account holds the row's value and visibility: it
 * changes nothing.  Another value, another visibility or a delete does. */
static void a_row_every_client_holds_is_unchanged(void **state)
{
  (void)state;
  user(&a1, "Ann", 1);
  user(&a2, "ann", 0);
  hold(&a1, "avatar", "pic.png", PUB);
  hold(&a2, "avatar", "pic.png", PUB);

  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 1);
  assert_int_equal(metadata_account_memory_unchanged("ANN", "Avatar", row("pic.png", PUB)), 1);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("new.png", PUB)), 0);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PRIV)), 0);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row(NULL, PUB)), 0);
}

/** One client holds the value and another of the account holds nothing of
 * the key: the row changes that one's memory.  Judging by the first
 * holder alone called it unchanged, and the second client took the entry
 * with nobody told.  Whichever comes first in the client list. */
static void a_client_lacking_the_value_makes_it_a_change(void **state)
{
  (void)state;
  user(&a2, "ann", 0);              /* introduced later: empty */
  user(&a1, "ann", 1);              /* at the head: the first holder */
  hold(&a1, "avatar", "pic.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 0);

  setup(NULL);
  user(&a1, "ann", 1);
  user(&a2, "ann", 0);              /* the empty one at the head */
  hold(&a1, "avatar", "pic.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 0);

  /* Holding another value, or the value at another visibility, is as
   * holding none. */
  hold(&a2, "avatar", "old.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 0);
  hold(&a2, "avatar", "pic.png", PRIV);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 0);
  hold(&a2, "avatar", "pic.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 1);
}

/** A delete changes something when any client holds the key, and nothing
 * when nobody does. */
static void a_delete_is_a_change_where_a_client_holds_the_key(void **state)
{
  (void)state;
  user(&a1, "ann", 1);
  user(&a2, "ann", 0);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row(NULL, PUB)), 1);
  hold(&a1, "avatar", "pic.png", PRIV);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row(NULL, PUB)), 0);
  hold(&a1, "avatar", NULL, 0);
  hold(&a2, "avatar", "pic.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row(NULL, PUB)), 0);
}

/** No client of the account here: there is no row.  A live row changes
 * that and a delete does not -- whatever another account's clients hold. */
static void with_no_client_of_the_account_there_is_no_row(void **state)
{
  (void)state;
  user(&b1, "bob", 1);
  hold(&b1, "avatar", "pic.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 0);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row(NULL, PUB)), 1);
  assert_int_equal(metadata_account_memory_unchanged("bob", "avatar", row("pic.png", PUB)), 1);
}

/** A mode-synced key.  A remote copy's entry is its server's M line's,
 * which arrives before the row and has already written the row's value
 * there: judged by it, every such row would read as unchanged and a
 * subscriber here would never be told the key.  It is passed over.  A
 * client of ours holds what rows gave it, and is judged. */
static void a_mode_key_is_not_judged_by_a_remote_copy(void **state)
{
  (void)state;
  user(&a2, "ann", 0);
  hold(&a2, UMODE_KEY, "1", PUB);    /* its M line's, before the row */
  assert_int_equal(metadata_account_memory_unchanged("ann", UMODE_KEY, row("1", PUB)), 0);
  hold(&a2, UMODE_KEY, NULL, 0);     /* a -R's M line, then its delete */
  assert_int_equal(metadata_account_memory_unchanged("ann", UMODE_KEY, row(NULL, PUB)), 1);

  /* An ordinary key of the same remote copy is judged: rows write it. */
  hold(&a2, "avatar", "pic.png", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", "avatar", row("pic.png", PUB)), 1);

  /* With a client of ours, that one decides. */
  hold(&a2, UMODE_KEY, "1", PUB);
  user(&a1, "ann", 1);
  assert_int_equal(metadata_account_memory_unchanged("ann", UMODE_KEY, row("1", PUB)), 0);
  hold(&a1, UMODE_KEY, "1", PUB);
  assert_int_equal(metadata_account_memory_unchanged("ann", UMODE_KEY, row("1", PUB)), 1);
  assert_int_equal(metadata_account_memory_unchanged("ann", UMODE_KEY, row(NULL, PUB)), 0);
}

/* ------------------------------------------------------------------ */
/* Cases: this server's own writer                                     */
/* ------------------------------------------------------------------ */

/** A SET of the value and visibility every client of the account holds
 * already is told to nobody, as a store's unchanged row is: it is still
 * noted under its own stamp and sent.  A new value, or a new visibility,
 * is told. */
static void our_unchanged_set_is_told_to_nobody(void **state)
{
  (void)state;
  user(&a1, "ann", 1);
  user(&a2, "ann", 0);
  hold(&a1, "avatar", "pic.png", PUB);
  hold(&a2, "avatar", "pic.png", PUB);

  write_here("ann", "avatar", "pic.png", PUB);
  assert_int_equal(applied_tell, 0);
  assert_int_equal(noted_stamp.ms, now_stamp.ms);  /* the write's own stamp */
  assert_int_equal(noted_stamp.node, now_stamp.node);

  write_here("ann", "avatar", "new.png", PUB);
  assert_int_equal(applied_tell, 1);
  write_here("ann", "avatar", "pic.png", PRIV);
  assert_int_equal(applied_tell, 1);
  assert_int_equal(applied_vis, PRIV);
}

/** The same SET while another client of the account holds nothing of the
 * key changes that client's memory: told. */
static void our_set_a_client_lacks_is_told(void **state)
{
  (void)state;
  user(&a1, "ann", 1);
  user(&a2, "ann", 1);
  hold(&a1, "avatar", "pic.png", PUB);
  write_here("ann", "avatar", "pic.png", PUB);
  assert_int_equal(applied_tell, 1);
}

/** An unset of a key nobody holds is told to nobody; of a key a client
 * holds, it is told as that entry was visible. */
static void our_unset_of_a_key_nobody_holds_is_told_to_nobody(void **state)
{
  (void)state;
  user(&a1, "ann", 1);
  write_here("ann", "avatar", NULL, PUB);
  assert_true(applied_null);
  assert_int_equal(applied_tell, 0);

  hold(&a1, "avatar", "pic.png", PRIV);
  write_here("ann", "avatar", NULL, PUB);
  assert_int_equal(applied_tell, 1);
  assert_int_equal(applied_vis, PRIV);
}

/** A mode-synced key is told as ever.  The MODE that writes it has
 * changed its client's entry before the row is written (umode_md_note()),
 * so memory already holds the new value and cannot say what the row was:
 * judged by it, a user's own +R would be told to nobody. */
static void our_mode_key_write_is_told(void **state)
{
  (void)state;
  user(&a1, "ann", 1);
  hold(&a1, UMODE_KEY, "1", PUB);   /* the MODE's, before the row */
  write_here("ann", UMODE_KEY, "1", PUB);
  assert_int_equal(applied_tell, 1);

  hold(&a1, UMODE_KEY, NULL, 0);    /* a -R */
  write_here("ann", UMODE_KEY, NULL, PUB);
  assert_int_equal(applied_tell, 1);
}

/** With no store the stamp table stands for the stored row's stamp too: a
 * row taken from a peer whose clock runs ahead is noted ahead of this
 * server's clock, and our write of the key is stamped past it, as a
 * store's row is beaten -- stamped below it, the write would be applied
 * here and dropped by every peer that holds the row.  A row noted behind
 * the clock leaves the write its own stamp.  Nothing sorts after the last
 * stamp a peer takes: then there is no write. */
static void our_write_is_stamped_past_a_row_noted_ahead(void **state)
{
  (void)state;
  user(&a1, "ann", 1);

  have_noted = 1;
  held_stamp = now_stamp;                       /* 65 s ahead, a peer's */
  held_stamp.ms += 65000;
  held_stamp.logical = 7;
  held_stamp.node = 99;
  write_here("ann", "avatar", "new.png", PUB);
  assert_true(md_stamp_cmp(&noted_stamp, &held_stamp) > 0);
  assert_int_equal(noted_stamp.ms, held_stamp.ms);
  assert_int_equal(noted_stamp.logical, 8);
  assert_int_equal(noted_stamp.node, now_stamp.node);

  held_stamp = now_stamp;                       /* behind our clock */
  held_stamp.ms -= 1000;
  write_here("ann", "avatar", "newer.png", PUB);
  assert_int_equal(noted_stamp.ms, now_stamp.ms);
  assert_int_equal(noted_stamp.logical, now_stamp.logical);
  assert_int_equal(noted_stamp.node, now_stamp.node);

  held_stamp.ms = MD_STAMP_MS_MAX;              /* the last stamp there is */
  held_stamp.logical = 65535;
  noted = applied = sent = 0;
  assert_int_equal(metadata_account_write(&me, "ann", "avatar", "x", PUB), -1);
  assert_int_equal(noted, 0);
  assert_int_equal(applied, 0);
  assert_int_equal(sent, 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_row_every_client_holds_is_unchanged, setup),
    cmocka_unit_test_setup(a_client_lacking_the_value_makes_it_a_change, setup),
    cmocka_unit_test_setup(a_delete_is_a_change_where_a_client_holds_the_key, setup),
    cmocka_unit_test_setup(with_no_client_of_the_account_there_is_no_row, setup),
    cmocka_unit_test_setup(a_mode_key_is_not_judged_by_a_remote_copy, setup),
    cmocka_unit_test_setup(our_unchanged_set_is_told_to_nobody, setup),
    cmocka_unit_test_setup(our_set_a_client_lacks_is_told, setup),
    cmocka_unit_test_setup(our_unset_of_a_key_nobody_holds_is_told_to_nobody, setup),
    cmocka_unit_test_setup(our_mode_key_write_is_told, setup),
    cmocka_unit_test_setup(our_write_is_stamped_past_a_row_noted_ahead, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
