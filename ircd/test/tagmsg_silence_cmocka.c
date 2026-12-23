/*
 * tagmsg_silence_cmocka.c - a TAGMSG to a user who silences the sender:
 * what the two handlers send, to whom, and what they store.
 *
 * A silenced TAGMSG reaches nobody and is not stored, on the sender's
 * server (m_tagmsg()) and on the target's (ms_tagmsg()); the sender is
 * answered as for a delivered one -- the echo, under a msgid of its own
 * -- so the answer does not tell them they are silenced (#227, #303).
 * Nor may the sender's own history: a silenced TAGMSG that would have
 * been stored is handed over to be remembered for the sender alone
 * (store_silenced_private_history()), under the echo's msgid and time.
 *
 * This drives the REAL m_tagmsg() and ms_tagmsg(): m_tagmsg.c is
 * compiled with -ffunction-sections and the program is linked with
 * --gc-sections.  Whether a pair is silenced is the test's answer
 * (is_silenced_private() is ours and keeps who it was asked about; its
 * own rule is silence_device_cmocka's); every send to a client, every
 * line toward a server and the history row are kept.  The channel arm is
 * never reached: what only it calls fails the case.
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

#include "capab.h"
#include "channel.h"
#include "chathistory.h"
#include "client.h"
#include "handlers.h"
#include "hash.h"
#include "history.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_relay.h"
#include "ircd_reply.h"
#include "msg.h"
#include "numnicks.h"
#include "s_user.h"
#include "send.h"
#include "struct.h"

/* ------------------------------------------------------------------ */
/* The ircd around the handlers                                        */
/* ------------------------------------------------------------------ */

int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}

int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_CAP_echo_message:
  case FEAT_MSGID:
  case FEAT_P10_MESSAGE_TAGS:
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
struct Client *findNUser(const char *yxx) { return NULL; }
/* The one channel, and whether the client asked about may speak there. */
static struct Channel chan;
static int may_speak;
struct Channel *hSeekChannel(const char *name) { return &chan; }

/* The answer for the pair asked about, and who that was. */
static int silenced;
static struct Client *asked_sender, *asked_target;
static int nasked;
int is_silenced_private(struct Client *sptr, struct Client *acptr)
{
  asked_sender = sptr;
  asked_target = acptr;
  nasked++;
  return silenced;
}

/* The event a client-bound line is sent under. */
static char armed_msgid[64];
static uint64_t armed_ms;
static int nminted;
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
void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms)
{
  snprintf(armed_msgid, sizeof(armed_msgid), "%s", msgid);
  armed_ms = event_ms;
}
void sendcmdto_set_client_msgid(const char *msgid)
{
  snprintf(armed_msgid, sizeof(armed_msgid), "%s", msgid ? msgid : "");
}

/* Each line made for a client, and each toward a server. */
static struct {
  struct Client *from, *to;
  char tags[64];
  char msgid[64];
  int s2s;
} sent[8];
static int nsent;

static void keep(struct Client *from, struct Client *to, const char *tags,
                 const char *msgid, int s2s)
{
  if (nsent < 8) {
    sent[nsent].from = from;
    sent[nsent].to = to;
    snprintf(sent[nsent].tags, sizeof(sent[0].tags), "%s", tags ? tags : "");
    snprintf(sent[nsent].msgid, sizeof(sent[0].msgid), "%s", msgid ? msgid : "");
    sent[nsent].s2s = s2s;
  }
  nsent++;
}
void sendcmdto_one_client_tags(struct Client *from, const char *cmd,
                               struct Client *to, const char *client_tags,
                               const char *pattern, ...)
{
  keep(from, to, client_tags, armed_msgid, 0);
}
void sendcmdto_one_delivery(struct Client *from, const char *cmd,
                            const char *tok, struct Client *to,
                            const char *client_tags, const char *pattern, ...)
{
  keep(from, to, client_tags, armed_msgid, 0);
}
void sendcmdto_one_tags_with_client(struct Client *from, const char *cmd,
                                    const char *tok, struct Client *to,
                                    const char *ext_msgid,
                                    const char *client_tags,
                                    const char *pattern, ...)
{
  keep(from, to, client_tags, ext_msgid, 1);
}
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  keep(from, to, NULL, NULL, 1);
}
int send_s2s_tags_on(struct Client *to) { return 1; }
int send_s2s_untagged_fits(struct Client *from, const char *tok,
                           const char *pattern, ...) { return 1; }
void sendcmdto_set_s2s_tags(uint64_t time_ms, const char *msgid) {}
void sendcmdto_set_s2s_cptr(struct Client *cptr) {}
void sendcmdto_want_s2s_tags(int want) {}
void sendcmdto_set_s2s_client_tags(const char *client_tags) {}
void s2s_mint_link_event(struct Client *link)
{
  strcpy(cli_s2s_msgid(link), "ACAAAAAAAAAAA9");
}

/* The history row of a private TAGMSG. */
static struct {
  struct Client *from, *to;
  char msgid[64];
} stored[4];
static int nstored;
void store_private_history(struct Client *sptr, struct Client *acptr,
                           const char *text, enum HistoryMessageType type,
                           const char *msgid, const char *timestamp,
                           const char *client_tags)
{
  assert_int_equal(type, HISTORY_TAGMSG);
  if (nstored < 4) {
    stored[nstored].from = sptr;
    stored[nstored].to = acptr;
    snprintf(stored[nstored].msgid, sizeof(stored[0].msgid), "%s", msgid);
  }
  nstored++;
}

/* The same TAGMSG silenced: what is handed over to be remembered for its
 * sender alone. */
static struct {
  struct Client *from, *to;
  char msgid[64], timestamp[32], tags[64];
} remembered[4];
static int nremembered;
void store_silenced_private_history(struct Client *sptr, struct Client *acptr,
                                    const char *text, enum HistoryMessageType type,
                                    const char *msgid, const char *timestamp,
                                    const char *client_tags)
{
  assert_int_equal(type, HISTORY_TAGMSG);
  assert_string_equal(text, "");
  if (nremembered < 4) {
    remembered[nremembered].from = sptr;
    remembered[nremembered].to = acptr;
    snprintf(remembered[nremembered].msgid, sizeof(remembered[0].msgid), "%s", msgid);
    snprintf(remembered[nremembered].timestamp, sizeof(remembered[0].timestamp),
             "%s", timestamp);
    snprintf(remembered[nremembered].tags, sizeof(remembered[0].tags), "%s",
             client_tags);
  }
  nremembered++;
}

/* Nothing here is refused with a reply. */
int send_reply(struct Client *to, int reply, ...) { fail(); return 0; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description) { fail(); }
int protocol_violation(struct Client *cptr, const char *pattern, ...) { fail(); return 0; }
int client_can_send_to_channel(struct Client *cptr, struct Channel *chptr,
                               int reveal)
{
  assert_ptr_equal(chptr, &chan);
  assert_int_equal(reveal, 0);
  asked_sender = cptr;
  return may_speak;
}
void sendcmdto_channel_client_tags(struct Client *from, const char *cmd,
                                   struct Channel *to, struct Client *one,
                                   unsigned int skip, const char *client_tags,
                                   const char *pattern, ...)
{
  keep(from, NULL, client_tags, armed_msgid, 0);
}
void sendcmdto_channel_serv_butone_v3(struct Client *from, const char *cmd,
                                      const char *tok, struct Channel *to,
                                      struct Client *one, unsigned int skip,
                                      const char *pattern, ...)
{
  keep(from, NULL, NULL, NULL, 1);
}
int channel_store_wanted(const struct Channel *chptr, int ours) { fail(); return 0; }
int channel_forward_wanted(const struct Channel *chptr, int ours) { fail(); return 0; }
void forward_history_write(struct Channel *chptr, struct Client *sptr,
                           const char *msgid, const char *timestamp,
                           enum HistoryMessageType type, const char *content) { fail(); }
char *history_forward_encode(char *dst, size_t dstsize, const char *client_tags,
                             const char *text) { fail(); return dst; }
const char *history_owner_of(char *buf, size_t size, struct Client *sptr) { fail(); return NULL; }
int history_is_available(void) { fail(); return 0; }
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type, const char *content,
                          const char *client_tags, const char *owner)
{ fail(); return 0; }

/* ------------------------------------------------------------------ */
/* Servers and users                                                   */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

/* We are AB; AC is linked to us and takes tags. */
static struct fake_client link_c;
static struct fake_client sender, target, primary, device;

/** A user of ours (@a link NULL) or behind @a link, with message-tags. */
static void user_init(struct fake_client *f, const char *nick,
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
    CapSet(cli_active(&f->cli), CAP_MSGTAGS);
    CapSet(cli_active_own(&f->cli), CAP_MSGTAGS);
  }
  strcpy(cli_name(&f->cli), nick);
  users[nusers++] = &f->cli;
}

static void echo_message(struct fake_client *f)
{
  CapSet(cli_active(&f->cli), CAP_ECHOMSG);
  CapSet(cli_active_own(&f->cli), CAP_ECHOMSG);
}

static int setup(void **state)
{
  memset(&link_c, 0, sizeof(link_c));
  cli_status(&link_c.cli) = STAT_SERVER;
  cli_connect(&link_c.cli) = &link_c.con;
  con_client(&link_c.con) = &link_c.cli;
  strcpy(cli_name(&link_c.cli), "ac.test");
  SetIRCv3Aware(&link_c.cli);
  nusers = nsent = nstored = nasked = nminted = nremembered = 0;
  memset(remembered, 0, sizeof(remembered));
  silenced = 0;
  asked_sender = asked_target = NULL;
  armed_msgid[0] = '\0';
  armed_ms = 0;
  memset(sent, 0, sizeof(sent));
  memset(stored, 0, sizeof(stored));
  return 0;
}

/** @a from, a user of ours, sends "TAGMSG target" with @a tags. */
static void tagmsg(struct fake_client *from, const char *tags)
{
  char nick[] = "target";
  char *parv[] = { "", nick, NULL };

  strcpy(cli_client_tags(&from->cli), tags);
  m_tagmsg(&from->cli, &from->cli, 2, parv);
}

/** @a from, behind the link, sends "TAGMSG target" with @a tags, tagged
 * with a msgid as the link's line carries it. */
static void relayed_tagmsg_to(const char *to, struct fake_client *from,
                              const char *tags)
{
  char *parv[] = { "", (char *)to, NULL };

  strcpy(cli_s2s_client_tags(&link_c.cli), tags);
  strcpy(cli_s2s_msgid(&link_c.cli), "ACAAAAAAAAAAA1");
  ms_tagmsg(&link_c.cli, &from->cli, 2, parv);
}

static void relayed_tagmsg(struct fake_client *from, const char *tags)
{
  relayed_tagmsg_to("target", from, tags);
}

/* ------------------------------------------------------------------ */
/* The sender's server                                                 */
/* ------------------------------------------------------------------ */

/* A reaction to a user of ours who silences the sender: the sender's
 * echo and nothing else -- no line for the target, no row in the store.
 * It is handed over to be remembered for the sender, under the echo's
 * msgid and its one time. */
static void silenced_target_gets_nothing_and_the_sender_its_echo(void **state)
{
  user_init(&sender, "sender", NULL);
  echo_message(&sender);
  user_init(&target, "target", NULL);
  silenced = 1;

  tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_sender, &sender.cli);
  assert_ptr_equal(asked_target, &target.cli);
  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent[0].from, &sender.cli);
  assert_ptr_equal(sent[0].to, &sender.cli);
  assert_string_equal(sent[0].tags, "+draft/react=x");
  assert_string_equal(sent[0].msgid, "ABAAAAAAAAAAA1");   /* one id, minted once */
  assert_int_equal(nminted, 1);
  assert_true(armed_ms == 1700000000123ULL);
  assert_string_equal(armed_msgid, "");                    /* and disarmed after */
  assert_int_equal(nstored, 0);
#ifdef USE_ROCKSDB
  assert_int_equal(nremembered, 1);
  assert_ptr_equal(remembered[0].from, &sender.cli);
  assert_ptr_equal(remembered[0].to, &target.cli);
  assert_string_equal(remembered[0].msgid, sent[0].msgid);
  assert_string_equal(remembered[0].timestamp, "1700000000123");
  assert_string_equal(remembered[0].tags, "+draft/react=x");
#endif
}

/* A typing notice is never stored, delivered or not: silenced, it is not
 * remembered either. */
static void silenced_typing_is_not_remembered(void **state)
{
  user_init(&sender, "sender", NULL);
  echo_message(&sender);
  user_init(&target, "target", NULL);
  silenced = 1;

  tagmsg(&sender, "+typing=active");

  assert_int_equal(nsent, 1);
  assert_int_equal(nstored, 0);
  assert_int_equal(nremembered, 0);

  silenced = 0;
  tagmsg(&sender, "+typing=active");
  assert_int_equal(nstored, 0);
  assert_int_equal(nremembered, 0);
}

/* The same TAGMSG delivered: the target's copy and the same echo, under
 * one msgid, and the row.  What the sender is sent is what it is sent
 * when silenced. */
static void delivered_target_and_echo_share_one_event(void **state)
{
  user_init(&sender, "sender", NULL);
  echo_message(&sender);
  user_init(&target, "target", NULL);

  tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nsent, 2);
  assert_ptr_equal(sent[0].to, &target.cli);
  assert_ptr_equal(sent[1].from, &sender.cli);
  assert_ptr_equal(sent[1].to, &sender.cli);
  assert_string_equal(sent[1].tags, "+draft/react=x");
  assert_string_equal(sent[1].msgid, "ABAAAAAAAAAAA1");
  assert_string_equal(sent[0].msgid, sent[1].msgid);
  assert_int_equal(nminted, 1);
#ifdef USE_ROCKSDB
  assert_int_equal(nstored, 1);
  assert_ptr_equal(stored[0].to, &target.cli);
  assert_string_equal(stored[0].msgid, "ABAAAAAAAAAAA1");
#endif
  assert_int_equal(nremembered, 0);
}

/* Without echo-message a silenced TAGMSG makes no line at all, as a
 * delivered one makes none for the sender.  It is remembered all the
 * same, under a msgid minted once, as a delivered one is stored whatever
 * the sender's capabilities. */
static void silenced_without_echo_message_sends_nothing(void **state)
{
  user_init(&sender, "sender", NULL);
  user_init(&target, "target", NULL);
  silenced = 1;

  tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nasked, 1);
  assert_int_equal(nsent, 0);
  assert_int_equal(nminted, 1);
  assert_int_equal(nstored, 0);
#ifdef USE_ROCKSDB
  assert_int_equal(nremembered, 1);
  assert_string_equal(remembered[0].msgid, "ABAAAAAAAAAAA1");
#endif
}

/* A target on another server whose mask this server knows: nothing
 * crosses the link and nothing is stored here; the sender has its echo.
 * Unsilenced, the line crosses and the row is written. */
static void silenced_remote_target_nothing_crosses_the_link(void **state)
{
  user_init(&sender, "sender", NULL);
  echo_message(&sender);
  user_init(&target, "target", &link_c);
  silenced = 1;

  tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nsent, 1);
  assert_int_equal(sent[0].s2s, 0);
  assert_ptr_equal(sent[0].to, &sender.cli);
  assert_int_equal(nstored, 0);
#ifdef USE_ROCKSDB
  assert_int_equal(nremembered, 1);
  assert_ptr_equal(remembered[0].to, &target.cli);
#endif

  silenced = 0;
  nsent = nremembered = 0;
  tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nsent, 2);
  assert_int_equal(sent[0].s2s, 1);
  assert_ptr_equal(sent[0].to, &target.cli);
  assert_ptr_equal(sent[1].to, &sender.cli);
#ifdef USE_ROCKSDB
  assert_int_equal(nstored, 1);
#endif
  assert_int_equal(nremembered, 0);
}

/* A device of ours is handed in as it is: is_silenced_private() takes a
 * session's own traffic out and matches a device as its primary. */
static void local_device_is_asked_about_as_the_sender(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  SetFlag(&device.cli, FLAG_BOUNCER_ALIAS);
  device.user.alias_primary = &primary.cli;
  nusers--;                       /* the nick is the primary's, not a device's */
  user_init(&target, "target", NULL);
  silenced = 1;

  tagmsg(&device, "+typing=active");

  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_sender, &device.cli);
  assert_ptr_equal(asked_target, &target.cli);
  assert_int_equal(nsent, 0);
}

/* ------------------------------------------------------------------ */
/* The target's server                                                 */
/* ------------------------------------------------------------------ */

/* A TAGMSG arriving for a user of ours who silences its sender is
 * dropped: no line for the target, no row. */
static void relayed_silenced_is_dropped(void **state)
{
  user_init(&sender, "sender", &link_c);
  user_init(&target, "target", NULL);
  silenced = 1;

  relayed_tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_sender, &sender.cli);
  assert_ptr_equal(asked_target, &target.cli);
  assert_int_equal(nsent, 0);
  assert_int_equal(nstored, 0);
  assert_int_equal(nremembered, 0);   /* the sender's own server does that */
}

/* Not silenced: delivered under the line's msgid, and stored. */
static void relayed_unsilenced_is_delivered(void **state)
{
  user_init(&sender, "sender", &link_c);
  user_init(&target, "target", NULL);

  relayed_tagmsg(&sender, "+draft/react=x");

  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent[0].from, &sender.cli);
  assert_ptr_equal(sent[0].to, &target.cli);
  assert_string_equal(sent[0].msgid, "ACAAAAAAAAAAA1");
#ifdef USE_ROCKSDB
  assert_int_equal(nstored, 1);
  assert_string_equal(stored[0].msgid, "ACAAAAAAAAAAA1");
#endif
}

/* A line under another server's device numeric is judged as its
 * session's primary: that is the client asked about. */
static void relayed_from_a_device_is_asked_about_as_its_primary(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", &link_c);
  SetFlag(&device.cli, FLAG_BOUNCER_ALIAS);
  device.user.alias_primary = &primary.cli;
  user_init(&target, "target", NULL);
  silenced = 1;

  relayed_tagmsg(&device, "+draft/react=x");

  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_sender, &primary.cli);
  assert_ptr_equal(asked_target, &target.cli);
  assert_int_equal(nsent, 0);
  assert_int_equal(nstored, 0);
}

/* A channel TAGMSG from another server is held to this server's view of
 * the channel, a device as its primary: refused, nobody here gets it and
 * it is not passed on. */
static void relayed_to_a_channel_needs_leave_to_speak(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", &link_c);
  SetFlag(&device.cli, FLAG_BOUNCER_ALIAS);
  device.user.alias_primary = &primary.cli;

  may_speak = 0;
  relayed_tagmsg_to("#c", &device, "+typing=active");
  assert_ptr_equal(asked_sender, &primary.cli);
  assert_int_equal(nsent, 0);

  may_speak = 1;
  relayed_tagmsg_to("#c", &device, "+typing=active");
  assert_int_equal(nsent, 2);
  assert_int_equal(sent[0].s2s, 0);
  assert_string_equal(sent[0].tags, "+typing=active");
  assert_int_equal(sent[1].s2s, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(silenced_target_gets_nothing_and_the_sender_its_echo, setup),
    cmocka_unit_test_setup(silenced_typing_is_not_remembered, setup),
    cmocka_unit_test_setup(delivered_target_and_echo_share_one_event, setup),
    cmocka_unit_test_setup(silenced_without_echo_message_sends_nothing, setup),
    cmocka_unit_test_setup(silenced_remote_target_nothing_crosses_the_link, setup),
    cmocka_unit_test_setup(local_device_is_asked_about_as_the_sender, setup),
    cmocka_unit_test_setup(relayed_silenced_is_dropped, setup),
    cmocka_unit_test_setup(relayed_unsilenced_is_delivered, setup),
    cmocka_unit_test_setup(relayed_from_a_device_is_asked_about_as_its_primary, setup),
    cmocka_unit_test_setup(relayed_to_a_channel_needs_leave_to_speak, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
