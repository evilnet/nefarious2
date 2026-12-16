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
 * This drives the REAL relay_private_refused(), relay_private_message()
 * and relay_private_notice(): ircd_relay.c is compiled with
 * -ffunction-sections and the program is linked with --gc-sections.
 * Whether the pair is silenced is the test's answer (is_silenced_private()
 * is ours; its own rule is silence_device_cmocka's); every reply, every
 * line made and every side effect is kept.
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
#include "client.h"
#include "hash.h"
#include "history.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_relay.h"
#include "ircd_reply.h"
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

int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_CAP_echo_message:
  case FEAT_MSGID:
    return 1;
  default:
    return 0;
  }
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
/* The store is closed: store_private_history() gets as far as the push
 * and stops.  Nothing past that point may be reached. */
int history_is_available(void) { return 0; }
const char *history_owner_of(char *buf, size_t size, struct Client *sptr) { fail(); return NULL; }
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type, const char *content,
                          const char *client_tags, const char *owner)
{ fail(); return 0; }
void chathistory_ephemeral_store_pair(struct Client *sender,
                                      struct Client *recipient,
                                      const char *text,
                                      enum HistoryMessageType type,
                                      const char *msgid, const char *timestamp,
                                      const char *client_tags) { fail(); }
struct MetadataEntry *metadata_get_client(struct Client *cptr, const char *key) { fail(); return NULL; }

/* ------------------------------------------------------------------ */
/* Users                                                               */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

static struct fake_client sender, target;
static char away_text[] = "gone fishing";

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

/** The world before each case: a sender with echo-message and a target,
 * both ours; nothing refuses. */
static int setup(void **state)
{
  nusers = 0;
  user_init(&sender, "sender");
  CapSet(cli_active(&sender.cli), CAP_ECHOMSG);
  CapSet(cli_active_own(&sender.cli), CAP_ECHOMSG);
  user_init(&target, "target");
  target_limited = silenced = 0;
  common_chans = 1;
  nlimit_asked = nsilence_asked = 0;
  nreplies = nminted = nsent = 0;
  nadd_target = nforwarded = npushed = nsession_copies = 0;
  armed_msgid[0] = session_copy_msgid[0] = '\0';
  memset(replies, 0, sizeof(replies));
  memset(sent, 0, sizeof(sent));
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

int main(void)
{
  const struct CMUnitTest tests[] = {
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
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
