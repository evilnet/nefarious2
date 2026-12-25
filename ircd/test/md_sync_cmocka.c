/*
 * md_sync_cmocka.c - METADATA SYNC: whose entries its answer carries.
 *
 * One "METADATA <channel> SYNC" answers for the channel and for each of
 * its members.  A user's private entry in it goes to that user's own
 * connections only -- the same client, or one logged in to the same
 * account -- and not to an oper, who may still read it by naming the user
 * (GET, LIST).  A client subscribes to private keys to read its own, and
 * one that took each private line for its own adopted another member's.
 *
 * This includes the real m_metadata.c, compiled with -ffunction-sections
 * and linked with --gc-sections (as md_receive_cmocka does); the store,
 * the channel lookups and the wire are stubbed here.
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

time_t CurrentTime;
struct Client me;
int log_inassert;

static struct Client owner, twin, stranger, ircop;
static struct Connection cons[4];
static struct User users[4];
static struct Membership seats[4];
static struct Channel *chan;
static struct MetadataEntry pointer, avatar, topic_note;

/* What the requester was sent. */
static char sent[4096];

void sendrawto_one(struct Client *to, const char *pattern, ...)
{
  size_t used = strlen(sent);
  va_list vl;

  (void)to;
  va_start(vl, pattern);
  vsnprintf(sent + used, sizeof(sent) - used, pattern, vl);
  va_end(vl);
  strncat(sent, "\n", sizeof(sent) - strlen(sent) - 1);
}

int send_batch_start(struct Client *to, const char *type)
{ (void)to; (void)type; return 0; }
void send_batch_end(struct Client *to) { (void)to; }
const char *batch_current_id(struct Client *cptr) { (void)cptr; return "b1"; }
int send_reply(struct Client *to, int reply, ...)
{ (void)to; fail_msg("numeric %d", reply); return 0; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  (void)to; (void)command; (void)context; (void)description;
  fail_msg("the SYNC failed: %s", code);
}

int feature_bool(enum Feature feat) { (void)feat; return 1; }

/* Everyone is subscribed to every key. */
int metadata_sub_check(struct Client *cptr, const char *key)
{ (void)cptr; (void)key; return 1; }
int metadata_sub_count(struct Client *cptr) { (void)cptr; return 1; }

struct MetadataEntry *metadata_list_client(struct Client *cptr)
{ return cli_metadata(cptr); }
struct MetadataEntry *metadata_list_channel(struct Channel *chptr)
{ return chptr->metadata; }

struct Channel *hSeekChannel(const char *name)
{ return strcmp(name, chan->chname) ? NULL : chan; }
struct Client *hSeekClient(const char *name, int TMask)
{ (void)TMask; return strcmp(name, "owner") ? NULL : &owner; }

struct Membership *find_member_link(struct Channel *chptr,
                                    const struct Client *cptr)
{
  struct Membership *m;

  for (m = chptr->members; m; m = m->next_member)
    if (m->user == cptr)
      return m;
  return NULL;
}
struct Membership *find_channel_member(struct Client *cptr, struct Channel *chptr)
{ return find_member_link(chptr, cptr); }

/* Who may view an entry (the real one: metadata_store_cmocka): an oper
 * any, else the owner's connections; a channel's private one, opers. */
int metadata_entry_viewable(struct Client *viewer, struct Client *of,
                            struct Channel *chptr, int visibility)
{
  if (visibility == METADATA_VIS_PUBLIC || IsOper(viewer))
    return 1;
  return !chptr && (viewer == of
                    || (IsAccount(viewer) && IsAccount(of)
                        && cli_user(of)->account[0]
                        && !strcmp(cli_user(viewer)->account,
                                   cli_user(of)->account)));
}

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{ (void)subsys; (void)severity; (void)flags; (void)fmt; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }

static void person(int i, struct Client *cptr, const char *nick,
                   const char *account)
{
  memset(cptr, 0, sizeof(*cptr));
  memset(&cons[i], 0, sizeof(cons[i]));
  memset(&users[i], 0, sizeof(users[i]));
  memset(&seats[i], 0, sizeof(seats[i]));
  cli_connect(cptr) = &cons[i];
  con_client(&cons[i]) = cptr;
  cli_user(cptr) = &users[i];
  strcpy(cli_name(cptr), nick);
  SetUser(cptr);
  CapSet(cli_active(cptr), CAP_BATCH);
  if (account) {
    SetAccount(cptr);
    strcpy(users[i].account, account);
  }
  seats[i].user = cptr;
  seats[i].channel = chan;
  seats[i].next_member = chan->members;
  chan->members = &seats[i];
}

static void entry(struct MetadataEntry *e, const char *key, char *value,
                  int visibility, struct MetadataEntry *next)
{
  memset(e, 0, sizeof(*e));
  strcpy(e->key, key);
  e->value = value;
  e->visibility = visibility;
  e->next = next;
}

static int setup(void **state)
{
  (void)state;
  sent[0] = '\0';
  chan = calloc(1, sizeof(*chan) + 16);
  strcpy(chan->chname, "#chan");
  person(0, &owner, "owner", "acctone");
  person(1, &twin, "twin", "acctone");
  person(2, &stranger, "stranger", "accttwo");
  person(3, &ircop, "ircop", "acctoper");
  SetOper(&ircop);
  entry(&avatar, "avatar", "https://a.example/1", METADATA_VIS_PUBLIC, NULL);
  entry(&pointer, "example/pointer", "secret", METADATA_VIS_PRIVATE, &avatar);
  cli_metadata(&owner) = &pointer;
  entry(&topic_note, "note", "chanops only", METADATA_VIS_PRIVATE, NULL);
  chan->metadata = &topic_note;
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  free(chan);
  return 0;
}

static void sync(struct Client *by, const char *target)
{
  char *parv[] = { cli_name(by), (char *)target, "SYNC", NULL };

  sent[0] = '\0';
  metadata_cmd_sync(by, 3, parv);
}

#define PUBLIC_LINE  "METADATA owner avatar * :https://a.example/1"
#define PRIVATE_LINE "METADATA owner example/pointer private :secret"

static void an_oper_is_not_sent_a_members_private_entry(void **state)
{
  (void)state;
  sync(&ircop, "#chan");
  assert_non_null(strstr(sent, PUBLIC_LINE));
  assert_null(strstr(sent, "secret"));
  sync(&ircop, "owner");
  assert_non_null(strstr(sent, PUBLIC_LINE));
  assert_null(strstr(sent, "secret"));
}

static void the_owners_connections_are_sent_it(void **state)
{
  (void)state;
  sync(&owner, "#chan");
  assert_non_null(strstr(sent, PRIVATE_LINE));
  sync(&twin, "#chan");
  assert_non_null(strstr(sent, PRIVATE_LINE));
  assert_non_null(strstr(sent, PUBLIC_LINE));
}

/* An oper with the owner's account is an owner, like any connection. */
static void an_oper_on_the_same_account_is_sent_it(void **state)
{
  (void)state;
  strcpy(cli_user(&ircop)->account, "AcctOne");
  sync(&ircop, "#chan");
  assert_non_null(strstr(sent, PRIVATE_LINE));
}

/* Another account is sent the public entry only; two empty accounts are
 * not the same account. */
static void another_account_is_not_sent_it(void **state)
{
  (void)state;
  sync(&stranger, "#chan");
  assert_non_null(strstr(sent, PUBLIC_LINE));
  assert_null(strstr(sent, "secret"));
  cli_user(&owner)->account[0] = '\0';
  cli_user(&stranger)->account[0] = '\0';
  sync(&stranger, "#chan");
  assert_null(strstr(sent, "secret"));
}

/* A channel's own private entry still follows who may view it. */
static void a_channels_private_entry_is_unchanged(void **state)
{
  (void)state;
  sync(&ircop, "#chan");
  assert_non_null(strstr(sent, "METADATA #chan note private :chanops only"));
  sync(&stranger, "#chan");
  assert_null(strstr(sent, "chanops only"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_oper_is_not_sent_a_members_private_entry,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(the_owners_connections_are_sent_it,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(an_oper_on_the_same_account_is_sent_it,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(another_account_is_not_sent_it,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_channels_private_entry_is_unchanged,
                                    setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
