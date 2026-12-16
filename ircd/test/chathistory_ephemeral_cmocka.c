/*
 * chathistory_ephemeral_cmocka.c - the in-memory PM ring of a connection,
 * and the sender-only rows it holds.
 *
 * A private message whose recipient silences the sender is answered as if
 * it had been delivered (#227), so the sender's own history has to show
 * it, and nobody else's may.  Its row is kept for the sender's connection
 * alone (chathistory_sender_remember) and read back only by that
 * connection (chathistory_sender_rows, chathistory_sender_targets), cut
 * into a page by the rules a store walk follows.  The ring already held
 * the conversation of two parties without an account; the two kinds of
 * row share its byte cap and never show up as one another.
 *
 * Links the REAL ../chathistory_ephemeral.o and ../chathistory_merge.o
 * (the page cut).  The clients, the feature value and the PM identity are
 * the test's.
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

#include "chathistory_ephemeral.h"
#include "chathistory_merge.h"
#include "client.h"
#include "history.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_relay.h"
#include "ircd_string.h"
#include "struct.h"

/* ------------------------------------------------------------------ */
/* The ircd around the ring                                            */
/* ------------------------------------------------------------------ */

static int ring_bytes;            /**< FEAT_EPHEMERAL_HISTORY_BYTES */
int feature_int(enum Feature feat)
{
  assert_int_equal(feat, FEAT_EPHEMERAL_HISTORY_BYTES);
  return ring_bytes;
}

/* ircd_relay.c's: the account, else the connection's session id. */
void history_pm_identity(struct Client *cli, char *buf, size_t buflen)
{
  if (IsAccount(cli) && cli_user(cli)->account[0])
    ircd_strncpy(buf, cli_user(cli)->account, buflen);
  else
    ircd_strncpy(buf, cli_session_id(cli), buflen);
}

/* "<seconds>.<ms>". */
uint64_t history_parse_ms(const char *ts)
{
  char *dot;
  uint64_t ms = strtoull(ts, &dot, 10) * 1000ULL;

  return *dot == '.' ? ms + strtoull(dot + 1, NULL, 10) : ms;
}

/* history.c's, verbatim. */
void history_free_messages(struct HistoryMessage *list)
{
  struct HistoryMessage *msg, *next;

  for (msg = list; msg; msg = next) {
    next = msg->next;
    if (msg->dyn_content)
      MyFree(msg->dyn_content);
    if (msg->raw_content)
      MyFree(msg->raw_content);
    MyFree(msg);
  }
}

static void free_targets(struct HistoryTarget *t)
{
  while (t) {
    struct HistoryTarget *next = t->next;
    MyFree(t);
    t = next;
  }
}

/* ------------------------------------------------------------------ */
/* Clients                                                             */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

/* We are AB; the link's users are not ours. */
static struct fake_client link_c;
static struct fake_client ann, bob, eve, ann_phone, remote;

/** A user: ours (@a link NULL) or behind @a link; logged in to @a account
 * when it is not NULL. */
static void user_init(struct fake_client *f, const char *nick,
                      const char *account, const char *sessid,
                      struct fake_client *link)
{
  memset(f, 0, sizeof(*f));
  cli_status(&f->cli) = STAT_USER;
  cli_user(&f->cli) = &f->user;
  if (link)
    cli_connect(&f->cli) = &link->con;
  else {
    cli_connect(&f->cli) = &f->con;
    con_client(&f->con) = &f->cli;
  }
  strcpy(cli_name(&f->cli), nick);
  strcpy(f->user.username, "user");
  strcpy(f->user.host, "host.test");
  strcpy(cli_session_id(&f->cli), sessid);
  if (account) {
    strcpy(f->user.account, account);
    SetFlag(&f->cli, FLAG_ACCOUNT);
  }
}

static int setup(void **state)
{
  memset(&link_c, 0, sizeof(link_c));
  cli_status(&link_c.cli) = STAT_SERVER;
  cli_connect(&link_c.cli) = &link_c.con;
  con_client(&link_c.con) = &link_c.cli;

  user_init(&ann, "ann", "ann", "AAAAAAAAAAAAAAAAAAAAA1", NULL);
  user_init(&bob, "bob", "bob", "AAAAAAAAAAAAAAAAAAAAA2", NULL);
  user_init(&eve, "eve", "eve", "AAAAAAAAAAAAAAAAAAAAA3", NULL);
  /* a second connection of ann's account, in her session */
  user_init(&ann_phone, "ann", "ann", "AAAAAAAAAAAAAAAAAAAAA1", NULL);
  user_init(&remote, "far", "far", "AAAAAAAAAAAAAAAAAAAAA4", &link_c);
  ring_bytes = 65536;
  return 0;
}

static int teardown(void **state)
{
  chathistory_ephemeral_purge(&ann.cli);
  chathistory_ephemeral_purge(&bob.cli);
  chathistory_ephemeral_purge(&eve.cli);
  chathistory_ephemeral_purge(&ann_phone.cli);
  chathistory_ephemeral_purge(&remote.cli);
  return 0;
}

/** ann's message to bob that bob's SILENCE kept from him, as the relay
 * hands it over: the row the store would have had. */
static void ann_remembers(const char *msgid, const char *ts, const char *text)
{
  chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                              "ann", HISTORY_PRIVMSG, text,
                              "+evilnet.github.io/ssid=AAAAAAAAAAAAAAAAAAAAA1",
                              msgid, ts);
}

/** @a who's sender-only rows of @a pair, every one (a LATEST page as wide
 * as the ring). */
static int all_rows(struct fake_client *who, const char *pair,
                    struct HistoryMessage **out)
{
  int complete = 0, n;

  n = chathistory_sender_rows(&who->cli, pair, 0, HM_PAGE_LATEST, NULL, NULL,
                              1000, out, &complete);
  assert_int_equal(complete, 1);
  return n;
}

/** The msgids of @a m, space separated. */
static const char *ids(const struct HistoryMessage *m)
{
  static char buf[512];

  buf[0] = '\0';
  for (; m; m = m->next) {
    if (buf[0])
      strcat(buf, " ");
    strcat(buf, m->msgid);
  }
  return buf;
}

/* ------------------------------------------------------------------ */
/* Where a sender-only row is kept                                     */
/* ------------------------------------------------------------------ */

/* The row is on the sender's ring and nowhere else: the recipient's
 * connection has no ring at all. */
static void a_sender_only_row_is_kept_on_the_senders_ring_alone(void **state)
{
  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");

  assert_non_null(cli_ephemeral_pm(&ann.cli));
  assert_int_equal(cli_ephemeral_pm(&ann.cli)->count, 1);
  assert_null(cli_ephemeral_pm(&bob.cli));
  assert_null(cli_ephemeral_pm(&ann_phone.cli));
}

/* It reads back as the row the store would have given: the same pair key,
 * msgid, time, recipient nick, sender mask, account, type, text and tags. */
static void it_reads_back_as_the_stores_row_would(void **state)
{
  struct HistoryMessage *rows = NULL;

  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");

  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 1);
  assert_non_null(rows);
  assert_string_equal(rows->msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(rows->timestamp, "1700000001.000");
  assert_string_equal(rows->target, "ann:bob");
  assert_string_equal(rows->original_target, "bob");
  assert_string_equal(rows->sender, "ann!user@host.test");
  assert_string_equal(rows->account, "ann");
  assert_int_equal(rows->type, HISTORY_PRIVMSG);
  assert_string_equal(rows->content, "hello");
  assert_string_equal(rows->client_tags,
                      "+evilnet.github.io/ssid=AAAAAAAAAAAAAAAAAAAAA1");
  assert_int_equal(rows->is_context, 0);
  assert_null(rows->next);
  history_free_messages(rows);
}

/* A pair key is a name: it is matched as names are. */
static void the_pair_is_matched_as_a_name(void **state)
{
  struct HistoryMessage *rows = NULL;

  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");

  assert_int_equal(all_rows(&ann, "Ann:BOB", &rows), 1);
  history_free_messages(rows);
  assert_int_equal(all_rows(&ann, "ann:eve", &rows), 0);
  assert_null(rows);
}

/* Nobody but the connection that sent it reads it: not the recipient, not
 * a third party, not another connection of the sender's own account and
 * session, each asked about the very pair. */
static void nobody_else_reads_it(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct HistoryTarget *t = NULL;

  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");

  assert_int_equal(all_rows(&bob, "ann:bob", &rows), 0);
  assert_null(rows);
  assert_int_equal(all_rows(&eve, "ann:bob", &rows), 0);
  assert_null(rows);
  assert_int_equal(all_rows(&ann_phone, "ann:bob", &rows), 0);
  assert_null(rows);
  assert_int_equal(chathistory_sender_targets(&bob.cli, 0, &t), 0);
  assert_null(t);
  assert_int_equal(chathistory_sender_targets(&ann_phone.cli, 0, &t), 0);
  assert_null(t);
}

/* A client that is not ours keeps nothing: its own server does. */
static void a_remote_sender_keeps_nothing_here(void **state)
{
  chathistory_sender_remember(&remote.cli, "bob:far", "bob", "far!user@host.test",
                              "far", HISTORY_PRIVMSG, "hello", NULL,
                              "ACAAAAAAAAAAA1", "1700000001.000");

  assert_null(cli_ephemeral_pm(&remote.cli));
  assert_null(cli_ephemeral_pm(&bob.cli));
}

/* A sender with no account: the row carries none. */
static void a_row_without_an_account(void **state)
{
  struct HistoryMessage *rows = NULL;

  chathistory_sender_remember(&ann.cli, "AAAAAAAAAAAAAAAAAAAAA1:bob", "bob",
                              "ann!user@host.test", NULL, HISTORY_NOTICE,
                              "psst", NULL, "ABAAAAAAAAAAA1", "1700000001.000");

  assert_int_equal(all_rows(&ann, "AAAAAAAAAAAAAAAAAAAAA1:bob", &rows), 1);
  assert_string_equal(rows->account, "");
  assert_string_equal(rows->client_tags, "");
  assert_int_equal(rows->type, HISTORY_NOTICE);
  history_free_messages(rows);
}

/* A gap row (the pair opted out of PM history, or the sender is +Y) has
 * no text and no tags. */
static void a_gap_row(void **state)
{
  struct HistoryMessage *rows = NULL;

  chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                              "ann", HISTORY_GAP, "", NULL,
                              "ABAAAAAAAAAAA1", "1700000001.000");

  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 1);
  assert_int_equal(rows->type, HISTORY_GAP);
  assert_string_equal(rows->content, "");
  history_free_messages(rows);
}

/** @a buf filled to its last byte but one with @a c. */
static const char *filled(char *buf, size_t size, char c)
{
  memset(buf, c, size - 1);
  buf[size - 1] = '\0';
  return buf;
}

/* A row whose fields are as long as a stored row's may be reads back
 * whole -- the 511 bytes of tags, the 4095 of text, the full sender mask
 * -- as the store gives its row back, not a byte shorter (the copies out
 * of the ring were handed the buffer's size less one). */
static void a_row_at_its_fields_limits_reads_back_whole(void **state)
{
  struct HistoryMessage *rows = NULL;
  static char text[HISTORY_CONTENT_LEN], tags[sizeof(rows->client_tags)];
  static char mask[HISTORY_SENDER_LEN], msgid[HISTORY_MSGID_LEN];
  static char to[sizeof(rows->original_target)], pair[PM_PAIRKEY_BUFSIZE];
  static char ts[HISTORY_TIMESTAMP_LEN], account[ACCOUNTLEN + 1];

  ring_bytes = 1 << 20;
  filled(text, sizeof(text), 't');
  filled(tags, sizeof(tags), 'g');
  filled(mask, sizeof(mask), 's');
  filled(msgid, sizeof(msgid), 'i');
  filled(to, sizeof(to), 'o');
  filled(pair, sizeof(pair), 'p');
  filled(account, sizeof(account), 'a');
  snprintf(ts, sizeof(ts), "1700000001.00000000");   /* 19 bytes */

  chathistory_sender_remember(&ann.cli, pair, to, mask, account, HISTORY_PRIVMSG,
                              text, tags, msgid, ts);

  assert_int_equal(all_rows(&ann, pair, &rows), 1);
  assert_string_equal(rows->content, text);
  assert_string_equal(rows->client_tags, tags);
  assert_string_equal(rows->sender, mask);
  assert_string_equal(rows->msgid, msgid);
  assert_string_equal(rows->original_target, to);
  assert_string_equal(rows->target, pair);
  assert_string_equal(rows->timestamp, ts);
  assert_string_equal(rows->account, account);
  history_free_messages(rows);
}

/* So does a row of two parties without an account. */
static void a_pairs_row_at_its_fields_limits_reads_back_whole(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct fake_client guest, other;
  static char text[HISTORY_CONTENT_LEN], tags[sizeof(rows->client_tags)];
  static char msgid[HISTORY_MSGID_LEN], ts[HISTORY_TIMESTAMP_LEN];
  const char *pair = "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2";

  ring_bytes = 1 << 20;
  user_init(&guest, "guest", NULL, "GGGGGGGGGGGGGGGGGGGGG1", NULL);
  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);
  filled(text, sizeof(text), 't');
  filled(tags, sizeof(tags), 'g');
  filled(msgid, sizeof(msgid), 'i');
  snprintf(ts, sizeof(ts), "1700000001.00000000");

  chathistory_ephemeral_store_pair(&guest.cli, &other.cli, text, HISTORY_PRIVMSG,
                                   msgid, ts, tags);

  assert_int_equal(chathistory_ephemeral_rows(&other.cli, pair, &rows), 1);
  assert_string_equal(rows->content, text);
  assert_string_equal(rows->client_tags, tags);
  assert_string_equal(rows->msgid, msgid);
  assert_string_equal(rows->timestamp, ts);
  assert_string_equal(rows->sender, "guest!user@host.test");
  assert_string_equal(rows->original_target, "other");
  history_free_messages(rows);
  chathistory_ephemeral_purge(&guest.cli);
  chathistory_ephemeral_purge(&other.cli);
}

/* ------------------------------------------------------------------ */
/* The two kinds of row                                                */
/* ------------------------------------------------------------------ */

/* A sender-only row is not a row of a conversation the ring holds: the
 * readers of those do not see it, and a pair's own rows are not
 * sender-only rows. */
static void the_two_kinds_never_show_as_one_another(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct HistoryTarget *t = NULL;
  struct fake_client guest, other;

  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");

  assert_int_equal(chathistory_ephemeral_has_target(&ann.cli, "ann:bob"), 0);
  assert_int_equal(chathistory_ephemeral_rows(&ann.cli, "ann:bob", &rows), 0);
  assert_null(rows);
  assert_int_equal(chathistory_ephemeral_targets(&ann.cli, 0, &t), 0);
  assert_null(t);

  /* two parties without an account: both rings, as before */
  user_init(&guest, "guest", NULL, "GGGGGGGGGGGGGGGGGGGGG1", NULL);
  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);
  chathistory_ephemeral_store_pair(&guest.cli, &other.cli, "hi", HISTORY_PRIVMSG,
                                   "ABAAAAAAAAAAA2", "1700000002.000", NULL);
  assert_int_equal(chathistory_ephemeral_has_target(
                     &guest.cli, "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2"), 1);
  assert_int_equal(chathistory_ephemeral_has_target(
                     &other.cli, "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2"), 1);
  assert_int_equal(all_rows(&guest, "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2",
                            &rows), 0);
  assert_null(rows);
  assert_int_equal(chathistory_sender_targets(&guest.cli, 0, &t), 0);
  assert_null(t);
  chathistory_ephemeral_purge(&guest.cli);
  chathistory_ephemeral_purge(&other.cli);
}

/* A silenced message between two parties without an account is a row of
 * their conversation, on the sender's ring only. */
static void a_silenced_message_of_a_pair_without_accounts(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct fake_client guest, other;
  const char *pair = "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2";

  user_init(&guest, "guest", NULL, "GGGGGGGGGGGGGGGGGGGGG1", NULL);
  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);

  chathistory_ephemeral_store_silenced(&guest.cli, &other.cli, "hi",
                                       HISTORY_PRIVMSG, "ABAAAAAAAAAAA1",
                                       "1700000001.000", "+reply=x");

  assert_null(cli_ephemeral_pm(&other.cli));
  assert_int_equal(chathistory_ephemeral_has_target(&guest.cli, pair), 1);
  assert_int_equal(chathistory_ephemeral_rows(&guest.cli, pair, &rows), 1);
  assert_string_equal(rows->msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(rows->original_target, "other");
  assert_string_equal(rows->sender, "guest!user@host.test");
  assert_string_equal(rows->content, "hi");
  assert_string_equal(rows->client_tags, "+reply=x");
  history_free_messages(rows);
  chathistory_ephemeral_purge(&guest.cli);
}

/* ------------------------------------------------------------------ */
/* The page                                                            */
/* ------------------------------------------------------------------ */

/** Five rows to bob, a second apart, and one to eve in between. */
static void ann_has_five_rows(void)
{
  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "one");
  ann_remembers("ABAAAAAAAAAAA2", "1700000002.000", "two");
  chathistory_sender_remember(&ann.cli, "ann:eve", "eve", "ann!user@host.test",
                              "ann", HISTORY_PRIVMSG, "to eve", NULL,
                              "ABAAAAAAAAAAAX", "1700000002.500");
  ann_remembers("ABAAAAAAAAAAA3", "1700000003.000", "three");
  ann_remembers("ABAAAAAAAAAAA4", "1700000004.000", "four");
  ann_remembers("ABAAAAAAAAAAA5", "1700000005.000", "five");
}

/* Every subcommand's cut, by the rules a store walk follows: selectors
 * exclusive, LATEST and BEFORE the newest rows, AFTER the oldest, AROUND
 * centred on its row, BETWEEN in the direction of its bounds; ascending;
 * complete only when nothing is left beyond the page. */
static void a_page_is_cut_by_the_stores_rules(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct hm_pos p1, p2;
  int complete;

  ann_has_five_rows();

  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_LATEST,
                                           NULL, NULL, 2, &rows, &complete), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA4 ABAAAAAAAAAAA5");
  assert_int_equal(complete, 0);
  history_free_messages(rows);

  p1.ms = 1700000003000ULL;
  p1.msgid = "ABAAAAAAAAAAA3";
  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_LATEST,
                                           &p1, NULL, 10, &rows, &complete), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA4 ABAAAAAAAAAAA5");
  assert_int_equal(complete, 1);
  history_free_messages(rows);

  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_BEFORE,
                                           &p1, NULL, 10, &rows, &complete), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA1 ABAAAAAAAAAAA2");
  assert_int_equal(complete, 1);
  history_free_messages(rows);

  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_AFTER,
                                           &p1, NULL, 1, &rows, &complete), 1);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA4");
  assert_int_equal(complete, 0);
  history_free_messages(rows);

  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_AROUND,
                                           &p1, NULL, 1, &rows, &complete), 1);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA3");
  assert_int_equal(complete, 0);
  history_free_messages(rows);

  /* a timestamp selector is its whole millisecond */
  p1.ms = 1700000001000ULL;
  p1.msgid = NULL;
  p2.ms = 1700000005000ULL;
  p2.msgid = NULL;
  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_BETWEEN,
                                           &p1, &p2, 2, &rows, &complete), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA2 ABAAAAAAAAAAA3");
  assert_int_equal(complete, 0);
  history_free_messages(rows);
  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_BETWEEN,
                                           &p2, &p1, 2, &rows, &complete), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA3 ABAAAAAAAAAAA4");
  assert_int_equal(complete, 0);
  history_free_messages(rows);

  /* a subcommand asked without the selector it needs reads nothing */
  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_AROUND,
                                           NULL, NULL, 5, &rows, &complete), 0);
  assert_null(rows);
  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_BETWEEN,
                                           &p1, NULL, 5, &rows, &complete), 0);
  assert_null(rows);

  /* the ring still holds every row: a page is a copy */
  assert_int_equal(cli_ephemeral_pm(&ann.cli)->count, 6);
}

/* A row of a type the requester is not sent takes no place on the page:
 * left out before the cut, as inside a store walk. */
static void the_type_mask_is_applied_before_the_cut(void **state)
{
  struct HistoryMessage *rows = NULL;
  unsigned int no_tagmsg = (1u << HISTORY_PRIVMSG) | (1u << HISTORY_NOTICE);
  int complete;

  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "one");
  chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                              "ann", HISTORY_TAGMSG, "", "+draft/react=x",
                              "ABAAAAAAAAAAA2", "1700000002.000");
  chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                              "ann", HISTORY_TAGMSG, "", "+draft/react=y",
                              "ABAAAAAAAAAAA3", "1700000003.000");

  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", no_tagmsg,
                                           HM_PAGE_LATEST, NULL, NULL, 1,
                                           &rows, &complete), 1);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA1");
  assert_int_equal(complete, 1);
  history_free_messages(rows);

  assert_int_equal(chathistory_sender_rows(&ann.cli, "ann:bob", 0, HM_PAGE_LATEST,
                                           NULL, NULL, 1, &rows, &complete), 1);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA3");
  assert_int_equal(complete, 0);
  history_free_messages(rows);
}

/* TARGETS: one row per conversation, at its newest sender-only row, above
 * the lower bound. */
static void targets_are_each_pair_at_its_newest_row(void **state)
{
  struct HistoryTarget *t = NULL, *x;
  int n, bobs = 0, eves = 0;

  ann_has_five_rows();

  n = chathistory_sender_targets(&ann.cli, 0, &t);
  assert_int_equal(n, 2);
  for (x = t; x; x = x->next) {
    if (!strcmp(x->target, "ann:bob")) {
      assert_string_equal(x->last_timestamp, "1700000005.000");
      bobs++;
    } else {
      assert_string_equal(x->target, "ann:eve");
      assert_string_equal(x->last_timestamp, "1700000002.500");
      eves++;
    }
  }
  assert_int_equal(bobs, 1);
  assert_int_equal(eves, 1);
  free_targets(t);

  /* the bound is exclusive */
  n = chathistory_sender_targets(&ann.cli, 1700000002500ULL, &t);
  assert_int_equal(n, 1);
  assert_string_equal(t->target, "ann:bob");
  free_targets(t);
  assert_int_equal(chathistory_sender_targets(&ann.cli, 1700000005000ULL, &t), 0);
  assert_null(t);
}

/* ------------------------------------------------------------------ */
/* The bound                                                           */
/* ------------------------------------------------------------------ */

/** What @a who's ring holds, checked entry by entry: each counts for
 * exactly the bytes it was allocated -- its head and its strings with
 * their NULs --, the ring's total is their sum, and that is within
 * @a cap.  Returns the total. */
static size_t ring_is_exact(struct fake_client *who, size_t cap)
{
  struct EphemeralPmRing *r = cli_ephemeral_pm(&who->cli);
  struct EphemeralPmEntry *e;
  size_t sum = 0;
  unsigned int n = 0;
  int i;

  if (!r)
    return 0;
  for (e = r->head; e; e = e->next, n++) {
    size_t bytes = offsetof(struct EphemeralPmEntry, text);

    for (i = 0; i < EPM_FIELDS; i++) {
      /* the strings lie one after another from the start of text */
      assert_int_equal(e->at[i], bytes - offsetof(struct EphemeralPmEntry, text));
      bytes += strlen(e->text + e->at[i]) + 1;
    }
    assert_int_equal(e->bytes, bytes);
    sum += bytes;
    if (!e->next)
      assert_ptr_equal(r->tail, e);
  }
  assert_int_equal(r->count, n);
  assert_int_equal(r->total_bytes, sum);
  assert_true(sum <= cap);
  return sum;
}

/* However many people silence a sender, its ring stays under the byte
 * cap: the oldest rows go first, sender-only rows and a conversation's
 * own alike. */
static void the_cap_holds_and_the_oldest_go_first(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct fake_client other;
  size_t one;
  char pair[32], msgid[32], ts[32];
  int i;

  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);

  /* a conversation row first: the oldest */
  chathistory_ephemeral_store_silenced(&ann.cli, &other.cli, "hi",
                                       HISTORY_PRIVMSG, "ABAAAAAAAAAAA0",
                                       "1700000000.000", NULL);
  assert_int_equal(chathistory_ephemeral_has_target(
                     &ann.cli, "ann:GGGGGGGGGGGGGGGGGGGGG2"), 1);
  /* fifty rows of one size, to fifty people; the cap is four of them */
  for (i = 10; i < 60; i++) {
    snprintf(pair, sizeof(pair), "ann:silencer%d", i);
    snprintf(msgid, sizeof(msgid), "ABAAAAAAAAAA%02d", i);
    snprintf(ts, sizeof(ts), "17000000%02d.000", i);
    chathistory_sender_remember(&ann.cli, pair, "x", "ann!user@host.test", "ann",
                                HISTORY_PRIVMSG, "0123456789abcdef", NULL,
                                msgid, ts);
    if (i == 10) {
      one = cli_ephemeral_pm(&ann.cli)->tail->bytes;
      ring_bytes = (int)(4 * one);
    }
    ring_is_exact(&ann, (size_t)ring_bytes);
    assert_true(cli_ephemeral_pm(&ann.cli)->count <= 4);
  }
  assert_int_equal(cli_ephemeral_pm(&ann.cli)->count, 4);
  assert_int_equal(cli_ephemeral_pm(&ann.cli)->total_bytes, 4 * one);

  /* the newest four are left */
  assert_int_equal(all_rows(&ann, "ann:silencer59", &rows), 1);
  history_free_messages(rows);
  assert_int_equal(all_rows(&ann, "ann:silencer56", &rows), 1);
  history_free_messages(rows);
  assert_int_equal(all_rows(&ann, "ann:silencer55", &rows), 0);
  assert_int_equal(chathistory_ephemeral_has_target(
                     &ann.cli, "ann:GGGGGGGGGGGGGGGGGGGGG2"), 0);
}

/* The cap is exact whatever a sender puts in a message: tags, a target, a
 * mask or a body longer than a row keeps are cut to what a stored row
 * holds before they are counted, so one entry is a few kilobytes at most
 * and the ring's total is never above its cap, not by a byte: checked
 * after every message, each entry against the bytes it was allocated. */
static void the_cap_is_exact_whatever_the_message(void **state)
{
  struct fake_client guest, other;
  static char huge[20000], lines[20000], word[600];
  char msgid[32], ts[32];
  size_t largest = 0;
  int i;

  user_init(&guest, "guest", NULL, "GGGGGGGGGGGGGGGGGGGGG1", NULL);
  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);
  filled(huge, sizeof(huge), 'h');            /* 19999 bytes, no break */
  filled(word, sizeof(word), 'w');
  for (i = 0; i < (int)sizeof(lines) - 1; i++)
    lines[i] = i % 500 == 499 ? '\x1F' : 'l';
  lines[sizeof(lines) - 1] = '\0';

  ring_bytes = 12000;
  for (i = 0; i < 60; i++) {
    struct EphemeralPmRing *r;

    snprintf(msgid, sizeof(msgid), "ABAAAAAAAAAA%02d", i);
    snprintf(ts, sizeof(ts), "17000000%02d.000", i);
    switch (i % 6) {
    case 0:   /* tags far past a row's */
      chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                                  "ann", HISTORY_TAGMSG, "", huge, msgid, ts);
      break;
    case 1:   /* a pair key, a nick, a mask and an account far past theirs */
      chathistory_sender_remember(&ann.cli, word, word, word, word,
                                  HISTORY_PRIVMSG, "hi", NULL, msgid, ts);
      break;
    case 2:   /* a multiline body of 16 KB and more, in lines */
      chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                                  "ann", HISTORY_MULTILINE, lines, huge, msgid, ts);
      break;
    case 3:   /* one with no line break at all */
      chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                                  "ann", HISTORY_MULTILINE, huge, NULL, msgid, ts);
      break;
    case 4:   /* everything at once, a msgid and a time past theirs too */
      chathistory_sender_remember(&ann.cli, word, word, word, word,
                                  HISTORY_PRIVMSG, huge, huge, word, word);
      break;
    default:  /* a conversation's own row */
      chathistory_ephemeral_store_silenced(&guest.cli, &other.cli, huge,
                                           HISTORY_PRIVMSG, msgid, ts, huge);
      ring_is_exact(&guest, (size_t)ring_bytes);
      break;
    }
    ring_is_exact(&ann, (size_t)ring_bytes);
    r = cli_ephemeral_pm(&ann.cli);
    if (r && r->tail && r->tail->bytes > largest)
      largest = r->tail->bytes;
  }
  /* the largest entry there can be: every string at a stored row's limit */
  assert_int_equal(largest, offsetof(struct EphemeralPmEntry, text)
                            + HISTORY_MSGID_LEN + HISTORY_TIMESTAMP_LEN
                            + PM_PAIRKEY_BUFSIZE + (CHANNELLEN + 1)
                            + HISTORY_SENDER_LEN + (ACCOUNTLEN + 1)
                            + HISTORY_CONTENT_LEN + 512);
  assert_true(largest < 5200);
  assert_true(cli_ephemeral_pm(&ann.cli)->count >= 2);
  chathistory_ephemeral_purge(&guest.cli);
}

/* A cap of a few hundred bytes still holds short rows (an entry was a
 * fixed 5 KB, so such a ring held nothing), and a row that is larger
 * than the cap by itself is not kept and pushes nothing out. */
static void a_small_cap_holds_the_rows_that_fit_it(void **state)
{
  struct HistoryMessage *rows = NULL;
  static char text[HISTORY_CONTENT_LEN];

  ring_bytes = 400;
  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "one");
  ann_remembers("ABAAAAAAAAAAA2", "1700000002.000", "two");
  ring_is_exact(&ann, 400);
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA1 ABAAAAAAAAAAA2");
  history_free_messages(rows);

  ann_remembers("ABAAAAAAAAAAA3", "1700000003.000", filled(text, 1000, 't'));
  ring_is_exact(&ann, 400);
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA1 ABAAAAAAAAAAA2");
  history_free_messages(rows);

  /* a row that fits takes the place of the oldest */
  ann_remembers("ABAAAAAAAAAAA4", "1700000004.000", filled(text, 61, 't'));
  ring_is_exact(&ann, 400);
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 2);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA2 ABAAAAAAAAAAA4");
  history_free_messages(rows);
}

/* The cap is read when a row is added: a ring comes down to a lowered
 * cap at its next row, to nothing when the ring was switched off. */
static void a_lowered_cap_takes_effect_at_the_next_row(void **state)
{
  struct HistoryMessage *rows = NULL;
  size_t one;
  int i;

  for (i = 1; i <= 9; i++) {
    char msgid[32], ts[32];

    snprintf(msgid, sizeof(msgid), "ABAAAAAAAAAAA%d", i);
    snprintf(ts, sizeof(ts), "170000000%d.000", i);
    ann_remembers(msgid, ts, "hello");
  }
  one = cli_ephemeral_pm(&ann.cli)->tail->bytes;
  assert_int_equal(ring_is_exact(&ann, 65536), 9 * one);

  ring_bytes = (int)(3 * one);
  ann_remembers("ABAAAAAAAAAAB0", "1700000010.000", "hello");
  assert_int_equal(ring_is_exact(&ann, 3 * one), 3 * one);
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 3);
  assert_string_equal(ids(rows), "ABAAAAAAAAAAA8 ABAAAAAAAAAAA9 ABAAAAAAAAAAB0");
  history_free_messages(rows);

  ring_bytes = 0;
  ann_remembers("ABAAAAAAAAAAB1", "1700000011.000", "hello");
  assert_int_equal(ring_is_exact(&ann, 0), 0);
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 0);
  assert_null(rows);
}

/** An ordinary message as the relay hands it over: a line of chat between
 * two accounts, with the two session tags a stored row carries. */
static void an_ordinary_row(int i)
{
  char msgid[HISTORY_MSGID_LEN], ts[HISTORY_TIMESTAMP_LEN];

  snprintf(msgid, sizeof(msgid), "ABAAAAAAAA%04d", i);
  snprintf(ts, sizeof(ts), "17654%05d.123", i);
  chathistory_sender_remember(&ann.cli, "alexander:mariak", "mariak",
                              "alexander!~alex@host-203-0-113-7.example.net",
                              "alexander", HISTORY_PRIVMSG,
                              "did you see the game last night? what a finish",
                              "+evilnet.github.io/ssid=AAAAAAAAAAAAAAAAAAAAA1"
                              ";+evilnet.github.io/rsid=AAAAAAAAAAAAAAAAAAAAA2",
                              msgid, ts);
}

/* An entry takes the room its strings need, not a stored row's largest
 * size: the default cap holds a couple of hundred ordinary messages (it
 * held 12, and the 13th silenced message pushed the first out of every
 * page).  Past that the oldest go, and the ring stays under the cap.
 * The same for the conversation of two parties without an account. */
static void the_default_cap_holds_a_couple_of_hundred_ordinary_rows(void **state)
{
  struct HistoryMessage *rows = NULL;
  int i, held;

  for (i = 1; i <= 100; i++)
    an_ordinary_row(i);
  assert_int_equal(cli_ephemeral_pm(&ann.cli)->count, 100);
  assert_int_equal(all_rows(&ann, "alexander:mariak", &rows), 100);
  assert_string_equal(rows->msgid, "ABAAAAAAAA0001");
  history_free_messages(rows);

  for (; i <= 1000; i++) {
    an_ordinary_row(i);
    assert_true(cli_ephemeral_pm(&ann.cli)->total_bytes <= 65536);
  }
  ring_is_exact(&ann, 65536);
  held = (int)cli_ephemeral_pm(&ann.cli)->count;
  print_message("the default cap (65536) holds %d ordinary rows\n", held);
  assert_true(held >= 200);
  assert_true(held < 1000);
  /* the newest are the ones left */
  assert_int_equal(all_rows(&ann, "alexander:mariak", &rows), held);
  {
    char oldest[HISTORY_MSGID_LEN];

    snprintf(oldest, sizeof(oldest), "ABAAAAAAAA%04d", 1000 - held + 1);
    assert_string_equal(rows->msgid, oldest);
  }
  history_free_messages(rows);

  /* two guests: a row of theirs is no larger */
  {
    struct fake_client guest, other;
    const char *pair = "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2";
    char msgid[HISTORY_MSGID_LEN], ts[HISTORY_TIMESTAMP_LEN];

    user_init(&guest, "guest", NULL, "GGGGGGGGGGGGGGGGGGGGG1", NULL);
    user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);
    for (i = 1; i <= 1000; i++) {
      snprintf(msgid, sizeof(msgid), "ABAAAAAAAA%04d", i);
      snprintf(ts, sizeof(ts), "17654%05d.123", i);
      chathistory_ephemeral_store_pair(
          &guest.cli, &other.cli, "did you see the game last night? what a finish",
          HISTORY_PRIVMSG, msgid, ts,
          "+evilnet.github.io/ssid=GGGGGGGGGGGGGGGGGGGGG1"
          ";+evilnet.github.io/rsid=GGGGGGGGGGGGGGGGGGGGG2");
    }
    ring_is_exact(&guest, 65536);
    ring_is_exact(&other, 65536);
    assert_int_equal(cli_ephemeral_pm(&guest.cli)->count,
                     cli_ephemeral_pm(&other.cli)->count);
    print_message("and %u rows of two guests\n", cli_ephemeral_pm(&guest.cli)->count);
    assert_true(cli_ephemeral_pm(&guest.cli)->count >= 200);
    rows = NULL;
    assert_int_equal(chathistory_ephemeral_rows(&other.cli, pair, &rows),
                     (int)cli_ephemeral_pm(&other.cli)->count);
    assert_string_equal(rows->content,
                        "did you see the game last night? what a finish");
    history_free_messages(rows);
    chathistory_ephemeral_purge(&guest.cli);
    chathistory_ephemeral_purge(&other.cli);
  }
}

/* A ring sized to nothing holds nothing: no row is remembered, of either
 * kind, and no ring is made.  Nor under a cap no row fits. */
static void a_ring_sized_to_nothing_remembers_nothing(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct fake_client guest, other;
  const char *pair = "GGGGGGGGGGGGGGGGGGGGG1:GGGGGGGGGGGGGGGGGGGGG2";
  int caps[] = { 0, -1, 1, 40 }, i;

  user_init(&guest, "guest", NULL, "GGGGGGGGGGGGGGGGGGGGG1", NULL);
  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);
  for (i = 0; i < 4; i++) {
    ring_bytes = caps[i];
    ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");
    chathistory_ephemeral_store_pair(&guest.cli, &other.cli, "hi", HISTORY_PRIVMSG,
                                     "ABAAAAAAAAAAA2", "1700000002.000", NULL);

    assert_int_equal(all_rows(&ann, "ann:bob", &rows), 0);
    assert_null(rows);
    assert_null(cli_ephemeral_pm(&ann.cli));
    assert_int_equal(chathistory_ephemeral_has_target(&guest.cli, pair), 0);
    assert_null(cli_ephemeral_pm(&guest.cli));
    assert_null(cli_ephemeral_pm(&other.cli));
  }
}

/* A multiline body that fits is kept whole; a longer one keeps the whole
 * lines that fit, never a cut line. */
static void a_multiline_body_keeps_the_whole_lines_that_fit(void **state)
{
  struct HistoryMessage *rows = NULL;
  static char body[3 * HISTORY_CONTENT_LEN];
  char line[101];
  size_t off = 0, kept;
  int i;

  chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                              "ann", HISTORY_MULTILINE, "one\x1Ftwo\x1Fthree", NULL,
                              "ABAAAAAAAAAAA1", "1700000001.000");
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 1);
  assert_int_equal(rows->type, HISTORY_MULTILINE);
  assert_string_equal(rows->content, "one\x1Ftwo\x1Fthree");
  assert_null(rows->dyn_content);
  history_free_messages(rows);
  chathistory_ephemeral_purge(&ann.cli);

  /* 100 lines of 100 bytes: 10099 bytes with their separators */
  for (i = 0; i < 100; i++) {
    memset(line, 'a' + i % 26, 100);
    line[100] = '\0';
    if (i)
      body[off++] = '\x1F';
    memcpy(body + off, line, 100);
    off += 100;
  }
  body[off] = '\0';
  chathistory_sender_remember(&ann.cli, "ann:bob", "bob", "ann!user@host.test",
                              "ann", HISTORY_MULTILINE, body, NULL,
                              "ABAAAAAAAAAAA2", "1700000002.000");
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 1);
  kept = strlen(rows->content);
  assert_true(kept < HISTORY_CONTENT_LEN);
  assert_true(kept > HISTORY_CONTENT_LEN - 102);       /* as many as fit */
  assert_memory_equal(rows->content, body, kept);      /* a prefix */
  assert_int_equal(body[kept], '\x1F');                /* cut between lines */
  assert_int_equal((kept + 1) % 101, 0);               /* whole lines only */
  history_free_messages(rows);
}

/* ------------------------------------------------------------------ */
/* The end                                                             */
/* ------------------------------------------------------------------ */

/* The purge frees both kinds and leaves no ring; a second one is a no-op. */
static void the_purge_takes_both_kinds(void **state)
{
  struct HistoryMessage *rows = NULL;
  struct HistoryTarget *t = NULL;
  struct fake_client other;

  user_init(&other, "other", NULL, "GGGGGGGGGGGGGGGGGGGGG2", NULL);
  ann_remembers("ABAAAAAAAAAAA1", "1700000001.000", "hello");
  chathistory_ephemeral_store_silenced(&ann.cli, &other.cli, "hi",
                                       HISTORY_PRIVMSG, "ABAAAAAAAAAAA2",
                                       "1700000002.000", NULL);
  assert_int_equal(cli_ephemeral_pm(&ann.cli)->count, 2);

  chathistory_ephemeral_purge(&ann.cli);

  assert_null(cli_ephemeral_pm(&ann.cli));
  assert_int_equal(all_rows(&ann, "ann:bob", &rows), 0);
  assert_null(rows);
  assert_int_equal(chathistory_sender_targets(&ann.cli, 0, &t), 0);
  assert_null(t);
  chathistory_ephemeral_purge(&ann.cli);
  assert_null(cli_ephemeral_pm(&ann.cli));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_sender_only_row_is_kept_on_the_senders_ring_alone, setup, teardown),
    cmocka_unit_test_setup_teardown(it_reads_back_as_the_stores_row_would, setup, teardown),
    cmocka_unit_test_setup_teardown(the_pair_is_matched_as_a_name, setup, teardown),
    cmocka_unit_test_setup_teardown(nobody_else_reads_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_remote_sender_keeps_nothing_here, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_without_an_account, setup, teardown),
    cmocka_unit_test_setup_teardown(a_gap_row, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_at_its_fields_limits_reads_back_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pairs_row_at_its_fields_limits_reads_back_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(the_two_kinds_never_show_as_one_another, setup, teardown),
    cmocka_unit_test_setup_teardown(a_silenced_message_of_a_pair_without_accounts, setup, teardown),
    cmocka_unit_test_setup_teardown(a_page_is_cut_by_the_stores_rules, setup, teardown),
    cmocka_unit_test_setup_teardown(the_type_mask_is_applied_before_the_cut, setup, teardown),
    cmocka_unit_test_setup_teardown(targets_are_each_pair_at_its_newest_row, setup, teardown),
    cmocka_unit_test_setup_teardown(the_cap_holds_and_the_oldest_go_first, setup, teardown),
    cmocka_unit_test_setup_teardown(the_cap_is_exact_whatever_the_message, setup, teardown),
    cmocka_unit_test_setup_teardown(a_small_cap_holds_the_rows_that_fit_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lowered_cap_takes_effect_at_the_next_row, setup, teardown),
    cmocka_unit_test_setup_teardown(the_default_cap_holds_a_couple_of_hundred_ordinary_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(a_ring_sized_to_nothing_remembers_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_multiline_body_keeps_the_whole_lines_that_fit, setup, teardown),
    cmocka_unit_test_setup_teardown(the_purge_takes_both_kinds, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
