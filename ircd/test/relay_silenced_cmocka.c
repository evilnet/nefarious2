/*
 * relay_silenced_cmocka.c - a PRIVMSG or NOTICE to a user who silences
 * the sender is answered as if it had been delivered (#227).
 *
 * SILENCE keeps from a sender that they are silenced, so the answer may
 * not tell: the sender gets the echo with a msgid, RPL_AWAY for a
 * PRIVMSG to an away target and the copy for its session's other
 * devices, exactly as for a delivered message, and whatever else would
 * refuse the message (+R, +D, +q, the target limit) refuses it either
 * way, so SILENCE is asked last.  What differs is what the sender cannot
 * see: no line reaches the target or its devices, nothing crosses to
 * another server, the target is given no free reply, nothing is stored
 * and no push is sent.
 *
 * The sender's own history must not tell either, so the message is
 * remembered where only the sender's connection reads it: on its own
 * in-memory ring, as the row the store would have had for a delivered
 * message -- the same pair key, the echo's msgid and time -- and under
 * the same conditions (a store, PM history on, the pair's consent).  The
 * store, the recipient's ring and the push get nothing.
 *
 * This drives the REAL relay_private_refused(), relay_private_message()
 * and relay_private_notice(): ircd_relay.c is compiled with
 * -ffunction-sections and the program is linked with --gc-sections.  The
 * ring is the real one too (../chathistory_ephemeral.o).  Whether the
 * pair is silenced is the test's answer (is_silenced_private() is ours;
 * its own rule is silence_device_cmocka's); every reply, every line made,
 * every row the store is given and every side effect is kept.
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

#include "bouncer_session.h"
#include "channel.h"
#include "chathistory_ephemeral.h"
#include "chathistory_merge.h"
#include "client.h"
#include "hash.h"
#include "history.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "handlers.h"
#include "ircd_log.h"
#include "ircd_relay.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "metadata.h"
#include "msg.h"
#include "numeric.h"
#include "s_user.h"
#include "send.h"
#include "struct.h"
#include "webpush.h"

/* ------------------------------------------------------------------ */
/* The ircd around the relay                                           */
/* ------------------------------------------------------------------ */

int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

/* The settings a case can turn: the store and PM history (off until a
 * case opens them, so the cases about the answer alone run as before),
 * msgids, and the ring's size. */
static int store_open, feat_store, feat_private, feat_require_auth, feat_msgid;
static int ring_bytes;
int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_CAP_echo_message:
    return 1;
  case FEAT_MSGID:
    return feat_msgid;
  case FEAT_CHATHISTORY_STORE:
    return feat_store;
  case FEAT_CHATHISTORY_PRIVATE:
    return feat_private;
  case FEAT_CHATHISTORY_REQUIRE_AUTH:
    return feat_require_auth;
  default:
    return 0;
  }
}
int feature_int(enum Feature feat)
{
  assert_int_equal(feat, FEAT_EPHEMERAL_HISTORY_BYTES);
  return ring_bytes;
}

/* Who exists, by nick. */
static struct Client *users[8];
static int nusers;
struct Client *hSeekClient(const char *name, int TMask)
{
  int i;

  for (i = 0; i < nusers; i++)
    if (!strcmp(cli_name(users[i]), name))
      return users[i];
  return NULL;
}

/* What each check answers, and how often SILENCE was asked. */
static int target_limited, common_chans, silenced;
static int nlimit_asked, nsilence_asked;
int check_target_limit(struct Client *sptr, void *target, const char *name,
                       int created)
{
  nlimit_asked++;
  return target_limited;
}
int common_chan_count(struct Client *a, struct Client *b, int max) { return common_chans; }
int is_silenced_private(struct Client *sptr, struct Client *acptr)
{
  nsilence_asked++;
  return silenced;
}

/* The numerics the sender is answered. */
static int replies[8], nreplies;
int send_reply(struct Client *to, int reply, ...)
{
  if (nreplies < 8)
    replies[nreplies] = reply;
  nreplies++;
  return 0;
}
static int replied(int numeric)
{
  int i, n = 0;

  for (i = 0; i < nreplies && i < 8; i++)
    if (replies[i] == numeric)
      n++;
  return n;
}
const char *away_text_for(struct Client *viewer, const char *away) { return away; }
int labeled_batch_start(struct Client *sptr) { return 0; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description) { fail(); }
void send_warn_with_label(struct Client *to, const char *command, const char *code,
                          const char *context, const char *description,
                          const char *label) { fail(); }

/* One msgid and one time per message. */
static int nminted;
static char armed_msgid[64];
char *generate_msgid(char *buf, size_t buflen)
{
  snprintf(buf, buflen, "ABAAAAAAAAAAA%d", ++nminted);
  return buf;
}
uint64_t history_event_time_ms(struct Client *link) { return 1700000000123ULL; }
void history_format_ms(char *buf, size_t buflen, uint64_t ms)
{
  snprintf(buf, buflen, "%llu", (unsigned long long)ms);
}
uint64_t history_parse_ms(const char *ts) { return strtoull(ts, NULL, 10); }
/* history.c's (the ring's page is freed with it). */
void history_free_messages(struct HistoryMessage *list)
{
  struct HistoryMessage *next;

  for (; list; list = next) {
    next = list->next;
    MyFree(list);
  }
}
void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms)
{
  snprintf(armed_msgid, sizeof(armed_msgid), "%s", msgid);
}
void sendcmdto_set_client_msgid(const char *msgid)
{
  snprintf(armed_msgid, sizeof(armed_msgid), "%s", msgid ? msgid : "");
}
void sendcmdto_set_s2s_tags(uint64_t time_ms, const char *msgid) {}

/* Each line made, for whom, and the msgid it goes under. */
static struct {
  struct Client *from, *to;
  char msgid[64];
} sent[8];
static int nsent;

static void keep(struct Client *from, struct Client *to, const char *msgid)
{
  if (nsent < 8) {
    sent[nsent].from = from;
    sent[nsent].to = to;
    snprintf(sent[nsent].msgid, sizeof(sent[0].msgid), "%s", msgid ? msgid : "");
  }
  nsent++;
}
/** How many lines were made for @a to. */
static int lines_for(struct Client *to)
{
  int i, n = 0;

  for (i = 0; i < nsent && i < 8; i++)
    if (sent[i].to == to)
      n++;
  return n;
}
void sendcmdto_one_client_tags(struct Client *from, const char *cmd,
                               struct Client *to, const char *client_tags,
                               const char *pattern, ...)
{
  keep(from, to, armed_msgid);
}
void sendcmdto_one_delivery(struct Client *from, const char *cmd,
                            const char *tok, struct Client *to,
                            const char *client_tags, const char *pattern, ...)
{
  keep(from, to, armed_msgid);
}
void sendcmdto_one_tags_ext(struct Client *from, const char *cmd,
                            const char *tok, struct Client *to,
                            const char *ext_msgid, const char *pattern, ...)
{
  keep(from, to, ext_msgid);
}
void sendcmdto_one_tags_with_client(struct Client *from, const char *cmd,
                                    const char *tok, struct Client *to,
                                    const char *ext_msgid,
                                    const char *client_tags,
                                    const char *pattern, ...)
{
  keep(from, to, ext_msgid);
}
/* Nothing here is sent any other way: a line toward a server would be. */
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...) { fail(); }

/* What the sender cannot see: the target's free reply, the copies for
 * the target's devices, the push and the store; and what it can, the
 * copy for its own session's other devices. */
static int nadd_target, nforwarded, npushed, nsession_copies;
static char session_copy_msgid[64];
void add_target(struct Client *sptr, void *target) { nadd_target++; }
void bounce_forward_pm_to_aliases(struct Client *from, struct Client *target,
                                  struct Client *inbound, const char *cmd,
                                  const char *tok, const char *text,
                                  const char *msgid, uint64_t event_ms,
                                  const char *client_tags) { nforwarded++; }
void bounce_echo_pm_to_session(struct Client *sender, struct Client *target,
                               const char *cmd, const char *tok,
                               const char *text, const char *msgid,
                               uint64_t event_ms, const char *client_tags)
{
  nsession_copies++;
  snprintf(session_copy_msgid, sizeof(session_copy_msgid), "%s", msgid);
}
struct BouncerSession *bounce_get_session(struct Client *cptr) { return NULL; }
void webpush_notify_pm(struct Client *sptr, struct Client *acptr,
                       const char *text, int is_notice, const char *msgid,
                       const char *timestamp) { npushed++; }
/* The store: closed unless a case opens it (store_private_history() then
 * gets as far as the push and stops).  Each row it is given is kept. */
int history_is_available(void) { return store_open; }
const char *history_owner_of(char *buf, size_t size, struct Client *sptr)
{
  assert_true(store_open);
  snprintf(buf, size, "owner");
  return buf;
}
static struct stored_row {
  char msgid[64], timestamp[32], target[128], original_target[64];
  char sender[128], account[32], content[64], client_tags[256];
  int type;
} stored[4];
static int nstored;
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type, const char *content,
                          const char *client_tags, const char *owner)
{
  assert_true(store_open);
  if (nstored < 4) {
    struct stored_row *r = &stored[nstored];
    snprintf(r->msgid, sizeof(r->msgid), "%s", msgid);
    snprintf(r->timestamp, sizeof(r->timestamp), "%s", timestamp);
    snprintf(r->target, sizeof(r->target), "%s", target);
    snprintf(r->original_target, sizeof(r->original_target), "%s",
             original_target ? original_target : "");
    snprintf(r->sender, sizeof(r->sender), "%s", sender);
    snprintf(r->account, sizeof(r->account), "%s", account ? account : "");
    snprintf(r->content, sizeof(r->content), "%s", content);
    snprintf(r->client_tags, sizeof(r->client_tags), "%s",
             client_tags ? client_tags : "");
    r->type = type;
  }
  nstored++;
  return 0;
}
/* chathistory.pm: who has opted out of PM history. */
static struct Client *opted_out;
struct MetadataEntry *metadata_get_client(struct Client *cptr, const char *key)
{
  static struct MetadataEntry off;
  static char zero[] = "0";

  assert_true(store_open);
  assert_string_equal(key, "chathistory.pm");
  if (cptr != opted_out)
    return NULL;
  off.value = zero;
  return &off;
}

/* ------------------------------------------------------------------ */
/* Users                                                               */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

static struct fake_client sender, target, link_c;
static char away_text[] = "gone fishing";

#define SENDER_SID "SSSSSSSSSSSSSSSSSSSSS1"
#define TARGET_SID "TTTTTTTTTTTTTTTTTTTTT1"

/** A user of ours. */
static void user_init(struct fake_client *f, const char *nick)
{
  memset(f, 0, sizeof(*f));
  cli_status(&f->cli) = STAT_USER;
  cli_user(&f->cli) = &f->user;
  cli_connect(&f->cli) = &f->con;
  con_client(&f->con) = &f->cli;
  strcpy(cli_name(&f->cli), nick);
  strcpy(f->user.username, "user");
  strcpy(f->user.host, "host.test");
  users[nusers++] = &f->cli;
}

/** @a f is logged in to @a account. */
static void logged_in(struct fake_client *f, const char *account)
{
  strcpy(f->user.account, account);
  SetFlag(&f->cli, FLAG_ACCOUNT);
}

/** @a f is another server's user, behind our link. */
static void behind_the_link(struct fake_client *f)
{
  memset(&link_c, 0, sizeof(link_c));
  cli_status(&link_c.cli) = STAT_SERVER;
  cli_connect(&link_c.cli) = &link_c.con;
  con_client(&link_c.con) = &link_c.cli;
  cli_connect(&f->cli) = &link_c.con;
}

/** A store that keeps PM history, and a sender and a target with an
 * account each: a delivered message of theirs is a row of the store. */
static void pm_history_on(void)
{
  store_open = feat_store = feat_private = 1;
  logged_in(&sender, "sacct");
  logged_in(&target, "tacct");
}

/** The sender's one sender-only row of @a pair (the caller frees it). */
static struct HistoryMessage *remembered(const char *pair)
{
  struct HistoryMessage *rows = NULL;
  int complete;

  assert_int_equal(chathistory_sender_rows(&sender.cli, pair, 0, HM_PAGE_LATEST,
                                           NULL, NULL, 100, &rows, &complete), 1);
  assert_non_null(rows);
  return rows;
}

/** Nothing is remembered for the sender, in either kind of row. */
static void assert_nothing_remembered(void)
{
  struct HistoryTarget *t = NULL;

  assert_int_equal(chathistory_sender_targets(&sender.cli, 0, &t), 0);
  assert_null(t);
  assert_int_equal(chathistory_ephemeral_targets(&sender.cli, 0, &t), 0);
  assert_null(t);
}

/** The world before each case: a sender with echo-message and a target,
 * both ours; nothing refuses. */
static int setup(void **state)
{
  nusers = 0;
  user_init(&sender, "sender");
  CapSet(cli_active(&sender.cli), CAP_ECHOMSG);
  CapSet(cli_active_own(&sender.cli), CAP_ECHOMSG);
  user_init(&target, "target");
  strcpy(cli_session_id(&sender.cli), SENDER_SID);
  strcpy(cli_session_id(&target.cli), TARGET_SID);
  target_limited = silenced = 0;
  common_chans = 1;
  nlimit_asked = nsilence_asked = 0;
  nreplies = nminted = nsent = 0;
  nadd_target = nforwarded = npushed = nsession_copies = 0;
  armed_msgid[0] = session_copy_msgid[0] = '\0';
  memset(replies, 0, sizeof(replies));
  memset(sent, 0, sizeof(sent));
  store_open = feat_store = feat_private = feat_require_auth = 0;
  feat_msgid = 1;
  ring_bytes = 65536;
  nstored = 0;
  memset(stored, 0, sizeof(stored));
  opted_out = NULL;
  return 0;
}

static int teardown(void **state)
{
  chathistory_ephemeral_purge(&sender.cli);
  chathistory_ephemeral_purge(&target.cli);
  return 0;
}

/* ------------------------------------------------------------------ */
/* relay_private_refused(): SILENCE is asked last                      */
/* ------------------------------------------------------------------ */

/* Nothing refuses: the message goes on, and SILENCE was asked. */
static void refused_nothing_refuses(void **state)
{
  assert_int_equal(relay_private_refused(&sender.cli, &target.cli, 0), 0);
  assert_int_equal(nreplies, 0);
  assert_int_equal(nsilence_asked, 1);
}

/* Silenced and nothing else: the one answer that says so to the caller,
 * and no numeric to the sender. */
static void refused_silenced_alone(void **state)
{
  silenced = 1;

  assert_int_equal(relay_private_refused(&sender.cli, &target.cli, 0),
                   RELAY_PRIVATE_SILENCED);
  assert_int_equal(relay_private_refused(&sender.cli, &target.cli, 1),
                   RELAY_PRIVATE_SILENCED);
  assert_int_equal(nreplies, 0);
}

/** The refusal @a numeric is what a silenced sender gets too, and
 * SILENCE is not asked once another rule has refused. */
static void refused_before_silence(int numeric)
{
  int r;

  silenced = 1;
  r = relay_private_refused(&sender.cli, &target.cli, 0);
  assert_true(r != 0 && r != RELAY_PRIVATE_SILENCED);
  if (numeric)
    assert_int_equal(replied(numeric), 1);
  assert_int_equal(nreplies, numeric ? 1 : 0);
  assert_int_equal(nsilence_asked, 0);

  /* and the same answer when it is not silenced */
  silenced = 0;
  nreplies = 0;
  r = relay_private_refused(&sender.cli, &target.cli, 0);
  assert_true(r != 0 && r != RELAY_PRIVATE_SILENCED);
  assert_int_equal(nreplies, numeric ? 1 : 0);
  assert_int_equal(nsilence_asked, 0);
}

/* The target limit (its numeric is check_target_limit()'s own). */
static void refused_target_limit_first(void **state)
{
  target_limited = 1;
  refused_before_silence(0);
}

/* +R: the target takes messages from logged-in users only. */
static void refused_account_only_first(void **state)
{
  SetAccountOnly(&target.cli);
  refused_before_silence(ERR_ACCOUNTONLY);
}

/* +D: the target takes private messages from opers only. */
static void refused_private_deaf_first(void **state)
{
  SetPrivDeaf(&target.cli);
  refused_before_silence(ERR_PRIVDEAF);
}

/* +q: no channel in common. */
static void refused_common_chans_first(void **state)
{
  SetCommonChansOnly(&target.cli);
  common_chans = 0;
  refused_before_silence(ERR_COMMONCHANSONLY);
}

/* ------------------------------------------------------------------ */
/* The answer                                                          */
/* ------------------------------------------------------------------ */

/* A delivered PRIVMSG to an away target: RPL_AWAY, the target's line,
 * the copies for the target's devices and for the sender's session, the
 * echo -- all under one msgid -- the target's free reply, and the push
 * (the store's first step). */
static void delivered_privmsg(void **state)
{
  target.user.away = away_text;

  relay_private_message(&sender.cli, "target", "hello");

  assert_int_equal(nreplies, 1);
  assert_int_equal(replied(RPL_AWAY), 1);
  assert_int_equal(lines_for(&target.cli), 1);
  assert_int_equal(lines_for(&sender.cli), 1);
  assert_int_equal(nsent, 2);
  assert_string_equal(sent[0].msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(sent[1].msgid, "ABAAAAAAAAAAA1");
  assert_int_equal(nminted, 1);
  assert_int_equal(nsession_copies, 1);
  assert_string_equal(session_copy_msgid, "ABAAAAAAAAAAA1");
  assert_int_equal(nforwarded, 1);
  assert_int_equal(nadd_target, 1);
#ifdef USE_ROCKSDB
  assert_int_equal(npushed, 1);
#endif
}

/* The same PRIVMSG silenced: what the sender gets is the same -- the
 * RPL_AWAY, the echo under a msgid minted once, the copy for its own
 * session -- and nothing else happens: no line for the target, no copies
 * for its devices, no free reply, no push, no row. */
static void silenced_privmsg_is_answered_as_delivered(void **state)
{
  target.user.away = away_text;
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  assert_int_equal(nreplies, 1);
  assert_int_equal(replied(RPL_AWAY), 1);
  assert_int_equal(lines_for(&sender.cli), 1);
  assert_ptr_equal(sent[0].from, &sender.cli);
  assert_string_equal(sent[0].msgid, "ABAAAAAAAAAAA1");
  assert_int_equal(nminted, 1);
  assert_int_equal(nsession_copies, 1);
  assert_string_equal(session_copy_msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(armed_msgid, "");

  assert_int_equal(lines_for(&target.cli), 0);
  assert_int_equal(nsent, 1);
  assert_int_equal(nforwarded, 0);
  assert_int_equal(nadd_target, 0);
  assert_int_equal(npushed, 0);
}

/* A silenced NOTICE: the echo and the session's copy, and no RPL_AWAY,
 * as a delivered NOTICE has none. */
static void silenced_notice_is_answered_as_delivered(void **state)
{
  target.user.away = away_text;
  silenced = 1;

  relay_private_notice(&sender.cli, "target", "hello");

  assert_int_equal(nreplies, 0);
  assert_int_equal(lines_for(&sender.cli), 1);
  assert_string_equal(sent[0].msgid, "ABAAAAAAAAAAA1");
  assert_int_equal(nsession_copies, 1);
  assert_int_equal(lines_for(&target.cli), 0);
  assert_int_equal(nsent, 1);
  assert_int_equal(nforwarded, 0);
  assert_int_equal(nadd_target, 0);
  assert_int_equal(npushed, 0);

  /* and delivered: the same answer, and the target's line */
  silenced = 0;
  nsent = nsession_copies = 0;
  relay_private_notice(&sender.cli, "target", "hello");
  assert_int_equal(nreplies, 0);
  assert_int_equal(lines_for(&sender.cli), 1);
  assert_int_equal(nsession_copies, 1);
  assert_int_equal(lines_for(&target.cli), 1);
}

/* Without echo-message a silenced message makes no line at all; the
 * session's other devices still get their copy, as for a delivered one. */
static void silenced_without_echo_message(void **state)
{
  CapClr(cli_active(&sender.cli), CAP_ECHOMSG);
  CapClr(cli_active_own(&sender.cli), CAP_ECHOMSG);
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  assert_int_equal(nreplies, 0);
  assert_int_equal(nsent, 0);
  assert_int_equal(nsession_copies, 1);
  assert_int_equal(nadd_target, 0);
  assert_int_equal(npushed, 0);
}

/* A sender that +D refuses is told so whether or not it is silenced,
 * and gets no echo either way. */
static void refused_message_is_refused_either_way(void **state)
{
  SetPrivDeaf(&target.cli);
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  assert_int_equal(nreplies, 1);
  assert_int_equal(replied(ERR_PRIVDEAF), 1);
  assert_int_equal(nsent, 0);
  assert_int_equal(nsession_copies, 0);
  assert_int_equal(nminted, 0);
}

/* ------------------------------------------------------------------ */
/* Where a silenced message is remembered                              */
/* ------------------------------------------------------------------ */

/* A silenced PRIVMSG is remembered on the sender's ring, as the row the
 * store would have had -- the pair key, the echo's msgid and time, the
 * recipient's nick, the sender's mask and account, the text, the store's
 * own session tags -- and nowhere else: the store is given no row, the
 * recipient's connection has no ring, nothing is pushed. */
static void silenced_privmsg_is_remembered_for_the_sender_alone(void **state)
{
  struct HistoryMessage *row;

  pm_history_on();
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  row = remembered("sacct:tacct");
  assert_string_equal(row->msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(row->msgid, sent[0].msgid);          /* the echo's */
  assert_string_equal(row->timestamp, "1700000000123");    /* its one time */
  assert_string_equal(row->target, "sacct:tacct");
  assert_string_equal(row->original_target, "target");
  assert_string_equal(row->sender, "sender!user@host.test");
  assert_string_equal(row->account, "sacct");
  assert_int_equal(row->type, HISTORY_PRIVMSG);
  assert_string_equal(row->content, "hello");
  assert_string_equal(row->client_tags,
                      "+evilnet.github.io/ssid=" SENDER_SID
                      ";+evilnet.github.io/rsid=" TARGET_SID);
  assert_null(row->next);
  history_free_messages(row);

  assert_int_equal(nstored, 0);
  assert_null(cli_ephemeral_pm(&target.cli));
  assert_int_equal(npushed, 0);
  assert_int_equal(nminted, 1);
  assert_int_equal(lines_for(&target.cli), 0);
  assert_int_equal(nsent, 1);
}

/* The row is the one the store is given for the same message delivered:
 * every field but the place it is kept. */
static void the_remembered_row_is_the_delivered_one(void **state)
{
  struct HistoryMessage *row;

  pm_history_on();
  strcpy(cli_client_tags(&sender.cli), "+reply=ABAAAAAAAAAAA0");

  relay_private_notice(&sender.cli, "target", "hello");
  assert_int_equal(nstored, 1);
  assert_nothing_remembered();
#ifdef USE_ROCKSDB
  assert_int_equal(npushed, 1);
#endif

  silenced = 1;
  nminted = 0;
  relay_private_notice(&sender.cli, "target", "hello");
  assert_int_equal(nstored, 1);                            /* no second row */

  row = remembered(stored[0].target);
  assert_string_equal(row->msgid, stored[0].msgid);        /* minted alike */
  assert_string_equal(row->timestamp, stored[0].timestamp);
  assert_string_equal(row->target, stored[0].target);
  assert_string_equal(row->original_target, stored[0].original_target);
  assert_string_equal(row->sender, stored[0].sender);
  assert_string_equal(row->account, stored[0].account);
  assert_int_equal(row->type, stored[0].type);
  assert_int_equal(row->type, HISTORY_NOTICE);
  assert_string_equal(row->content, stored[0].content);
  assert_string_equal(row->client_tags, stored[0].client_tags);
  assert_non_null(strstr(row->client_tags, "+reply=ABAAAAAAAAAAA0"));
  history_free_messages(row);
#ifdef USE_ROCKSDB
  assert_int_equal(npushed, 1);                            /* no second push */
#endif
}

/* A target on another server whose mask this server knows: no line
 * crosses the link (a send toward a server fails the case), and the
 * message is remembered here all the same. */
static void silenced_to_another_servers_user_is_remembered_here(void **state)
{
  struct HistoryMessage *row;

  pm_history_on();
  behind_the_link(&target);
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  assert_int_equal(lines_for(&target.cli), 0);
  assert_int_equal(nsent, 1);
  row = remembered("sacct:tacct");
  assert_string_equal(row->msgid, "ABAAAAAAAAAAA1");
  history_free_messages(row);
  assert_int_equal(nstored, 0);
}

/* It is remembered whether or not the sender has echo-message, as a
 * delivered message is stored either way. */
static void remembered_without_echo_message(void **state)
{
  struct HistoryMessage *row;

  pm_history_on();
  CapClr(cli_active(&sender.cli), CAP_ECHOMSG);
  CapClr(cli_active_own(&sender.cli), CAP_ECHOMSG);
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  assert_int_equal(nsent, 0);
  row = remembered("sacct:tacct");
  assert_string_equal(row->msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(row->msgid, session_copy_msgid);
  history_free_messages(row);
}

/* Whatever keeps a delivered message out of the store keeps a silenced
 * one off the ring: the sender's history shows the same either way. */
static void nothing_is_remembered_where_nothing_would_be_stored(void **state)
{
  /* no store */
  pm_history_on();
  store_open = 0;
  silenced = 1;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();

  /* this server stores nothing */
  pm_history_on();
  feat_store = 0;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();

  /* PM history is off */
  pm_history_on();
  feat_private = 0;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();

  /* no msgid: a delivered message is not stored either */
  pm_history_on();
  feat_msgid = 0;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();
  feat_msgid = 1;

  /* a service: its traffic is not a conversation */
  pm_history_on();
  SetChannelService(&target.cli);
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();
  ClrFlag(&target.cli, FLAG_CHSERV);

  /* the ring is sized to nothing: as before it could remember */
  pm_history_on();
  ring_bytes = 0;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();

  assert_int_equal(nstored, 0);
  assert_int_equal(npushed, 0);
}

/* A pair that opted out of PM history, or a +Y sender, leaves a gap row
 * in the store for a delivered message; silenced, the same gap row is
 * remembered: no text, no tags. */
static void an_opted_out_pair_is_remembered_as_its_gap(void **state)
{
  struct HistoryMessage *row;

  pm_history_on();
  opted_out = &target.cli;

  relay_private_message(&sender.cli, "target", "hello");
  assert_int_equal(nstored, 1);
  assert_int_equal(stored[0].type, HISTORY_GAP);
  assert_string_equal(stored[0].content, "");

  silenced = 1;
  relay_private_message(&sender.cli, "target", "hello");
  assert_int_equal(nstored, 1);
  row = remembered("sacct:tacct");
  assert_int_equal(row->type, HISTORY_GAP);
  assert_string_equal(row->content, "");
  assert_string_equal(row->client_tags, "");
  assert_string_equal(row->msgid, "ABAAAAAAAAAAA2");
  assert_string_equal(row->original_target, "target");
  history_free_messages(row);
  chathistory_ephemeral_purge(&sender.cli);

  /* +Y on the sender */
  opted_out = NULL;
  SetNoStorage(&sender.cli);
  relay_private_message(&sender.cli, "target", "hello");
  row = remembered("sacct:tacct");
  assert_int_equal(row->type, HISTORY_GAP);
  assert_string_equal(row->content, "");
  history_free_messages(row);
  assert_int_equal(nstored, 1);
}

/* A sender with no account writing to a user with one: the pair's rows
 * are in the store, keyed by the sender's session id, and carry it as
 * the tag its later access is checked by.  The remembered row does too. */
static void a_sender_without_an_account_is_remembered_by_its_session(void **state)
{
  struct HistoryMessage *row;

  store_open = feat_store = feat_private = 1;
  logged_in(&target, "tacct");
  silenced = 1;

  relay_private_message(&sender.cli, "target", "hello");

  row = remembered(SENDER_SID ":tacct");
  assert_string_equal(row->account, "");
  assert_string_equal(row->client_tags,
                      "+evilnet.github.io/sid=" SENDER_SID
                      ";+evilnet.github.io/ssid=" SENDER_SID
                      ";+evilnet.github.io/rsid=" TARGET_SID);
  history_free_messages(row);
  assert_int_equal(nstored, 0);
}

/* Two parties without an account: their conversation is in their rings,
 * never the store.  Delivered, both rings hold the message; silenced,
 * the sender's alone, as a row of that conversation. */
static void a_pair_without_accounts_keeps_it_on_the_senders_ring(void **state)
{
  const char *pair = SENDER_SID ":" TARGET_SID;
  struct HistoryMessage *rows = NULL;

  store_open = feat_store = feat_private = 1;

  relay_private_message(&sender.cli, "target", "hello");
  assert_int_equal(chathistory_ephemeral_has_target(&sender.cli, pair), 1);
  assert_int_equal(chathistory_ephemeral_has_target(&target.cli, pair), 1);
  chathistory_ephemeral_purge(&sender.cli);
  chathistory_ephemeral_purge(&target.cli);

  silenced = 1;
  relay_private_message(&sender.cli, "target", "hello");
  assert_int_equal(chathistory_ephemeral_rows(&sender.cli, pair, &rows), 1);
  assert_string_equal(rows->msgid, "ABAAAAAAAAAAA2");
  assert_string_equal(rows->content, "hello");
  history_free_messages(rows);
  assert_null(cli_ephemeral_pm(&target.cli));
  assert_int_equal(nstored, 0);
  chathistory_ephemeral_purge(&sender.cli);

  /* where a delivered one is kept nowhere, neither is a silenced one:
   * nobody without an account may read history, or the pair opted out */
  feat_require_auth = 1;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();
  feat_require_auth = 0;
  opted_out = &sender.cli;
  relay_private_message(&sender.cli, "target", "hello");
  assert_nothing_remembered();
}

/* WALLCHOPS and its kind: the line the real handlers and the real
 * relay_channel_wall() send. */
static struct Client *wall_from, *wall_alias_source;
static char wall_line[BUFSIZE];
static struct { struct Channel chan; char name[8]; } wall_chan;

struct Channel *hSeekChannel(const char *name) { return &wall_chan.chan; }
int client_can_send_to_channel(struct Client *cptr, struct Channel *chptr,
                               int reveal) { return 1; }
void RevealDelayedJoinIfNeeded(struct Client *sptr, struct Channel *chptr,
                               const char *msgid) {}
void sendcmdto_set_alias_source(struct Client *alias)
{
  wall_alias_source = alias;
}
void sendcmdto_set_s2s_cptr(struct Client *cptr) { (void)cptr; }
void s2s_mint_link_event(struct Client *link) { fail(); }
void sendcmdto_set_statusmsg(const char *text, int notice) { fail(); }
void sendcmdto_channel_butone_with_client_tags(struct Client *from,
     const char *cmd, const char *tok, struct Channel *to, struct Client *one,
     unsigned int skip, unsigned char prefix, const char *client_tags,
     const char *pattern, ...) { fail(); }
void sendcmdto_channel_butone(struct Client *from, const char *cmd,
                              const char *tok, struct Channel *to,
                              struct Client *one, unsigned int skip,
                              unsigned char prefix, const char *pattern, ...)
{
  va_list vl;
  int n;

  (void)to; (void)one; (void)skip; (void)prefix;
  wall_from = from;
  n = ircd_snprintf(0, wall_line, sizeof(wall_line), "%s %s ", cmd, tok);
  va_start(vl, pattern);
  ircd_vsnprintf(0, wall_line + n, sizeof(wall_line) - n, pattern, vl);
  va_end(vl);
}

typedef int (*wall_handler)(struct Client *, struct Client *, int, char *[]);

/** The line a wall command from the sender goes out as. */
static const char *wall(wall_handler handler, char *text)
{
  char chan[] = "#chan", *parv[] = { "sender", chan, text, NULL };

  wall_from = wall_alias_source = NULL;
  wall_line[0] = '\0';
  handler(cli_connect(&sender.cli)->con_client, &sender.cli, 3, parv);
  return wall_line;
}

/** A device's WALLCHOPS, WALLHOPS or WALLVOICES goes out as its
 * primary's, so a server that never learned of the device takes it.  When
 * the primary is another server's, the line toward it is to name the
 * device. */
static void a_devices_wall_command_is_its_primarys(void **state)
{
  static const struct {
    wall_handler ours, servers;
    const char *line;
    char text[8];
  } walls[] = {
    { m_wallchops, ms_wallchops, "WALLCHOPS " TOK_WALLCHOPS " #chan :@ hi", "@ hi" },
    { m_wallhops, ms_wallhops, "WALLHOPS " TOK_WALLHOPS " #chan :% hi", "% hi" },
    { m_wallvoices, ms_wallvoices, "WALLVOICES " TOK_WALLVOICES " #chan :+ hi", "+ hi" },
  };
  char text[8];
  int i;

  strcpy(wall_chan.chan.chname, "#chan");
  for (i = 0; i < 3; i++) {
    setup(state);
    assert_string_equal(wall(walls[i].ours, "hi"), walls[i].line);
    assert_ptr_equal(wall_from, &sender.cli);

    SetBouncerAlias(&sender.cli);
    cli_user(&sender.cli)->alias_primary = &target.cli;
    assert_string_equal(wall(walls[i].ours, "hi"), walls[i].line);
    assert_ptr_equal(wall_from, &target.cli);
    assert_null(wall_alias_source);

    behind_the_link(&target);
    assert_string_equal(wall(walls[i].ours, "hi"), walls[i].line);
    assert_ptr_equal(wall_from, &target.cli);
    assert_ptr_equal(wall_alias_source, &sender.cli);

    behind_the_link(&sender);           /* the device is another server's */
    strcpy(text, walls[i].text);
    assert_string_equal(wall(walls[i].servers, text), walls[i].line);
    assert_ptr_equal(wall_from, &target.cli);
    assert_ptr_equal(wall_alias_source, &sender.cli);
  }
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_devices_wall_command_is_its_primarys, setup),
    cmocka_unit_test_setup(refused_nothing_refuses, setup),
    cmocka_unit_test_setup(refused_silenced_alone, setup),
    cmocka_unit_test_setup(refused_target_limit_first, setup),
    cmocka_unit_test_setup(refused_account_only_first, setup),
    cmocka_unit_test_setup(refused_private_deaf_first, setup),
    cmocka_unit_test_setup(refused_common_chans_first, setup),
    cmocka_unit_test_setup(delivered_privmsg, setup),
    cmocka_unit_test_setup(silenced_privmsg_is_answered_as_delivered, setup),
    cmocka_unit_test_setup(silenced_notice_is_answered_as_delivered, setup),
    cmocka_unit_test_setup(silenced_without_echo_message, setup),
    cmocka_unit_test_setup(refused_message_is_refused_either_way, setup),
    cmocka_unit_test_setup_teardown(silenced_privmsg_is_remembered_for_the_sender_alone, setup, teardown),
    cmocka_unit_test_setup_teardown(the_remembered_row_is_the_delivered_one, setup, teardown),
    cmocka_unit_test_setup_teardown(silenced_to_another_servers_user_is_remembered_here, setup, teardown),
    cmocka_unit_test_setup_teardown(remembered_without_echo_message, setup, teardown),
    cmocka_unit_test_setup_teardown(nothing_is_remembered_where_nothing_would_be_stored, setup, teardown),
    cmocka_unit_test_setup_teardown(an_opted_out_pair_is_remembered_as_its_gap, setup, teardown),
    cmocka_unit_test_setup_teardown(a_sender_without_an_account_is_remembered_by_its_session, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pair_without_accounts_keeps_it_on_the_senders_ring, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
