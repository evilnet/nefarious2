/*
 * reveal_handlers_cmocka.c - the JOIN that shows a hidden (+D) member,
 * through the handlers: what a watching client is sent, and what the
 * line to the next server carries.
 *
 * The REAL m_topic.c, m_mode.c, channel.c and send.c
 * (each compiled with -ffunction-sections, the program linked with
 * --gc-sections), the real HLC and the real msgid_derive_join(): the
 * handler reveals, mints and sends as in the ircd, and the end of a line
 * is the ircd's (sendcmdto_reset_s2s_overrides()).  Only msgq_make() is
 * ours: it formats each line (the real ircd_vsnprintf()) and keeps it.
 * The rest of what the kept code reaches is stubbed below.
 *
 * A watcher with message-tags and server-time is in every channel, so
 * each JOIN, MODE and TOPIC is formatted with its msgid and time; a
 * tag-aware server link is below us, so each relayed line is formatted
 * with its compact tag region, @A<time_7><msgid_14>.
 *
 *  - TOPIC #a,#b, the first refused after its reveal: two JOINs, two ids.
 *  - MODE +bbbbbv too long for one line: the JOIN is named after the MODE
 *    that carries the +v, which is also the one the next server gets it
 *    under.
 *  - A TOPIC from another server whose time parse.c replaced: the JOIN is
 *    before the TOPIC, under the derived id, in each channel it names.
 *
 * And, through the same handlers (m_kick.c too), what a bouncer device of
 * ours may do as a channel operator (#305): it acts by its primary's
 * status, not by its own alias membership's (which may be stale), for
 * TOPIC under +t, KICK and MODE; an orphan device, or one whose primary
 * is not in the channel, has none.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <cmocka.h>

#include "channel.h"
#include "client.h"
#include "crdt_hlc.h"
#include "handlers.h"
#include "history.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "msgq.h"
#include "numeric.h"
#include "numnicks.h"
#include "querycmds.h"
#include "s_conf.h"
#include "send.h"
#include "s_bsd.h"
#include "s_user.h"
#include "class.h"
#include "forwarded_label.h"
#include "metadata.h"
#include "metadata_sync.h"
#include "struct.h"

/* ------------------------------------------------------------------ */
/* The lines                                                           */
/* ------------------------------------------------------------------ */

#define MAXLINES 64
static char lines[MAXLINES][1024];
static int nlines;

struct MsgBuf *msgq_make(struct Client *dest, const char *format, ...)
{
  static struct MsgBuf *dummy;
  va_list ap;

  if (nlines < MAXLINES) {
    va_start(ap, format);
    ircd_vsnprintf(dest, lines[nlines], sizeof(lines[0]), format, ap);
    va_end(ap);
    nlines++;
  }
  if (!dummy)
    dummy = calloc(1, 256);
  return dummy;
}

/** The @a nth (from 0) line with a msgid that has @a a and @a b in it:
 * a client's ("@time=..;msgid=.. :nick!user@host JOIN #a") or a server
 * link's ("@A<time><msgid> ABAAB T #a ..."). */
static const char *line_with(const char *a, const char *b, int nth)
{
  int i;

  for (i = 0; i < nlines; i++)
    if ((strstr(lines[i], "msgid=") || !strncmp(lines[i], "@A", 2))
        && strstr(lines[i], a) && strstr(lines[i], b) && nth-- == 0)
      return lines[i];
  return NULL;
}

/** The msgid of a line line_with() found. */
static const char *id_of(const char *line)
{
  static char id[4][32];
  static int turn;
  char *out = id[turn++ & 3];
  const char *p;

  assert_non_null(line);
  if (!strncmp(line, "@A", 2))
    p = line + 2 + 7;
  else {
    p = strstr(line, "msgid=");
    assert_non_null(p);
    p += 6;
  }
  ircd_strncpy(out, p, 14 + 1);
  return out;
}

/** The time (epoch ms) of a client's line. */
static uint64_t ms_of(const char *line)
{
  struct tm tm;
  const char *p;
  int ms = 0;

  assert_non_null(line);
  p = strstr(line, "time=");
  assert_non_null(p);
  memset(&tm, 0, sizeof(tm));
  assert_int_equal(sscanf(p, "time=%d-%d-%dT%d:%d:%d.%dZ", &tm.tm_year,
                          &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min,
                          &tm.tm_sec, &ms), 7);
  tm.tm_year -= 1900;
  tm.tm_mon--;
  return (uint64_t)timegm(&tm) * 1000 + ms;
}

/* ------------------------------------------------------------------ */
/* The ircd around the handlers                                        */
/* ------------------------------------------------------------------ */

struct Client me, his;
time_t CurrentTime, TSoffset;
unsigned long MsgIdCounter;
int log_inassert;

static int join_on_removedelay;
int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_MSGID:
  case FEAT_P10_MESSAGE_TAGS:
  case FEAT_CAP_server_time:
  case FEAT_CONFIG_OPERCMDS:
    return 1;
  case FEAT_JOIN_ON_REMOVEDELAY:
    return join_on_removedelay;
  default:
    return 0;
  }
}
int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_MAXBANS:   return 50;
  case FEAT_AVBANLEN:  return 100;
  case FEAT_NICKLEN:   return 30;
  default:             return 0;
  }
}
const char *feature_str(enum Feature feat) { return ""; }

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

#define MAXREPLIES 8
static int replies[MAXREPLIES], nreplies;
int send_reply(struct Client *to, int reply, ...)
{
  if (nreplies < MAXREPLIES)
    replies[nreplies++] = reply;
  return 0;
}
int need_more_params(struct Client *cptr, const char *cmd) { fail(); return 0; }
int protocol_violation(struct Client *cptr, const char *pattern, ...) { fail(); return 0; }

/* HISTORY SET's write, counted. */
static int metadata_writes;

/* What INVITE and HISTORY reach of the rest. */
int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];
const char *away_text_for(struct Client *viewer, const char *away) { return away; }
int check_target_limit(struct Client *sptr, void *target, const char *name,
                       int created) { return 0; }
int is_silenced(struct Client *sptr, struct Client *acptr, int ischanmsg) { return 0; }
/* (INVITE asks this one once the SILENCE answer fix (#227) is in.) */
int is_silenced_private(struct Client *sptr, struct Client *acptr) { return 0; }
void fwd_label_note_untracked(struct Client *cptr, unsigned int bits) {}
/* ... and ms_mode() (an oper's privileges, never sent here). */
void client_sendtoserv_privs(struct Client *client) { (void)client; }
unsigned int get_client_maxchans(struct Client *acptr) { return 10; }
struct SLink *make_link(void) { return calloc(1, sizeof(struct SLink)); }
const struct Numeric *get_error_numeric(int err)
{
  static struct Numeric n = { 0, "%s %s", "341" };
  return &n;
}
int metadata_channel_write(struct Channel *chptr, const char *key,
                           const char *value, int vis, struct md_version *out)
{
  metadata_writes++;
  return 1;
}
void metadata_emit_channel_versioned(struct Client *src, struct Client *one,
                                     struct Client *butone, const char *chname,
                                     const char *key, const struct md_version *v) {}
struct MetadataEntry *metadata_get_channel(struct Channel *chptr, const char *key) { return NULL; }
int can_view_channel_metadata(struct Client *viewer, struct Channel *chptr,
                              struct MetadataEntry *entry) { return 1; }

/* What exists: looked up by name, as the hash would. */
static struct Channel *channels[8];
static struct Client *users[8];
struct Channel *hSeekChannel(const char *name)
{
  int i;
  for (i = 0; i < 8; i++)
    if (channels[i] && !ircd_strcmp(channels[i]->chname, name))
      return channels[i];
  return NULL;
}
struct Client *hSeekClient(const char *name, int TMask)
{
  int i;
  for (i = 0; i < 8; i++)
    if (users[i] && !ircd_strcmp(cli_name(users[i]), name))
      return users[i];
  return NULL;
}

/* An event's time, as history.c has it: the line's, else the clock's. */
uint64_t history_event_time_ms(struct Client *link)
{
  if (link && cli_s2s_time_ms(link))
    return cli_s2s_time_ms(link);
  return hlc_global()->physical_ms;
}
/* No history store: no row is written. */
int history_is_available(void) { return 0; }
void history_format_ms(char *buf, size_t buflen, uint64_t ms) { buf[0] = '\0'; }
const char *history_owner_of(char *buf, size_t size, struct Client *sptr) { return NULL; }
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type,
                          const char *content, const char *client_tags,
                          const char *owner)
{ fail(); return -1; }
int rcv_store_open(int require_auth, unsigned int authusers,
                   int public_history, int nostorage) { return 0; }
void history_recv_reset(struct Channel *chptr) {}
int history_restamp_incarnation(const char *channel, time_t from, time_t to) { return 0; }
void history_recv_update(struct Channel *chptr) {}

/* Sending: every connection's fd is -1, so nothing is queued. */
void msgq_clean(struct MsgBuf *mb) {}
void msgq_buf_data(struct MsgBuf *mb, const char **data, unsigned int *len) { fail(); }
void msgq_add(struct MsgQ *mq, struct MsgBuf *mb, int prio) { fail(); }
void msgq_delete(struct MsgQ *mq, unsigned int length) {}
void dbuf_delete(struct DBuf *dyn, unsigned int length) {}
void client_drop_sendq(struct Connection *con) {}
void client_add_sendq(struct Connection *con, struct Connection **con_p) {}
unsigned int get_sendq(struct Client *cptr) { return 1u << 30; }
unsigned int deliver_it(struct Client *cptr, struct MsgQ *buf) { return 0; }
int ws_flush_txrem(struct Client *cptr, unsigned int *wrote_out) { return 0; }
void update_write(struct Client *cptr) {}
int exit_client(struct Client *cptr, struct Client *bcptr, struct Client *sptr,
                const char *comment) { fail(); return 0; }
struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{ return NULL; }

/* The rest of what a MODE or a TOPIC reaches. */
int persistence_channel_visible(struct Client *cptr, const char *channel) { return 1; }
int find_mark_match(struct Client *sptr, const char *mask) { return 0; }
const char *find_quarantine(const char *chname) { return NULL; }
void free_link(struct SLink *lp) {}
struct Client *get_history(const char *nick, time_t timelimit) { return NULL; }
int set_user_mode(struct Client *cptr, struct Client *sptr, int parc,
                  char *parv[], int allow_modes) { fail(); return 0; }
void schedule_destruct_event_1m(struct Channel *chptr) {}
void relocate_channel_restamped(struct Channel *chptr, time_t old_ts) {}
void relocate_tombstone_marks_changed(struct Channel *chptr) {}
int bounce_burst_gate_passes(const char *tok) { return 1; }
int bounce_hold_mark_valid(char mark) { return 0; }
void bounce_mark_dirty(struct Client *cptr) {}
void bounce_sync_alias_chanmodes(struct Channel *chptr, struct Client *primary) {}
int metadata_account_clear(const char *account) { return 0; }
int metadata_account_set_permanent(const char *account, const char *key,
                                   const char *value, int visibility) { return 0; }
void metadata_channel_load(struct Channel *chptr) {}
int metadata_channel_memory_del(struct Channel *chptr, const char *key) { return 0; }
struct MetadataEntry *metadata_channel_memory_drop(struct Channel *chptr) { return 0; }
void metadata_free_entry_list(struct MetadataEntry *head) {}
int metadata_lmdb_is_available(void) { return 0; }
void metadata_notify_subscribers(const char *target, const char *key,
                                 const char *value, int visibility) {}
void metadata_notify_subscribers_change(const char *target, const char *key,
                                        const char *value, int visibility,
                                        int old_visibility,
                                        struct Client *butone) {}

/* What a KICK that went through would reach (none of the cases here
 * removes a member). */
struct UserStatistics UserStats;
void schedule_destruct_event_48h(struct Channel *chptr) {}
void relocate_tombstone_channel_gone(struct Channel *chptr) {}
void metadata_free_channel(struct Channel *chptr) {}
int hAddChannel(struct Channel *chptr) { return 0; }
int hRemChannel(struct Channel *chptr) { return 0; }
void bounce_sync_alias_part(struct Channel *chptr, struct Client *who) {}
void presence_on_channel_remove(struct Client *who, struct Channel *chptr) {}
int64_t presence_event_time(const char *msgid, uint64_t event_ms) { return 0; }
void presence_set_event_time(int64_t t) {}

/* ------------------------------------------------------------------ */
/* Servers, users, channels                                            */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

/* We are AB; AC is linked below us and takes tags. */
static struct Connection me_con, peer_con;
static struct Server me_serv, peer_serv;
static struct Client peer;
static struct DLink peer_link;

static struct fake_client watcher, actor, hid1, prim, victim;

static void server_init(struct Client *c, struct Connection *con,
                        struct Server *serv, const char *name, const char *yxx)
{
  memset(c, 0, sizeof(*c));
  memset(con, 0, sizeof(*con));
  memset(serv, 0, sizeof(*serv));
  cli_connect(c) = con;
  con_client(con) = c;
  con_fd(con) = -1;
  cli_serv(c) = serv;
  strcpy(cli_name(c), name);
  strcpy(cli_yxx(c), yxx);
}

/** A user on @a server (ours, or behind the link when it is the peer). */
static void user_init(struct fake_client *f, struct Client *server,
                      const char *nick, const char *yxx)
{
  static int slot;

  memset(f, 0, sizeof(*f));
  cli_user(&f->cli) = &f->user;
  cli_status(&f->cli) = STAT_USER;
  f->user.server = server;
  if (server == &me) {
    cli_connect(&f->cli) = &f->con;
    con_client(&f->con) = &f->cli;
    con_fd(&f->con) = -1;
  } else
    cli_connect(&f->cli) = cli_connect(server);
  strcpy(cli_name(&f->cli), nick);
  strcpy(cli_yxx(&f->cli), yxx);
  strcpy(f->user.username, "user");
  strcpy(f->user.host, "host.test");
  strcpy(f->user.realhost, "host.test");
  users[slot++ & 7] = &f->cli;
}

static struct Channel *chan_new(const char *name, unsigned int mode,
                                unsigned int exmode)
{
  static int slot;
  struct Channel *ch = calloc(1, sizeof(*ch) + strlen(name) + 1);

  strcpy(ch->chname, name);
  ch->mode.mode = mode;
  ch->mode.exmode = exmode;
  ch->creationtime = 1700000000;
  channels[slot++ & 7] = ch;
  return ch;
}

static struct Membership *join(struct Channel *ch, struct fake_client *f,
                               unsigned int status)
{
  struct Membership *m = calloc(1, sizeof(*m));

  m->user = &f->cli;
  m->channel = ch;
  m->status = status;
  m->next_channel = f->user.channel;
  f->user.channel = m;
  m->next_member = ch->members;
  ch->members = m;
  ch->users++;
  return m;
}

/** The world before each case: us, the link, a watcher. */
static int setup(void **state)
{
  memset(channels, 0, sizeof(channels));
  memset(users, 0, sizeof(users));
  server_init(&me, &me_con, &me_serv, "ab.test", "AB");
  cli_status(&me) = STAT_ME;
  server_init(&peer, &peer_con, &peer_serv, "ac.test", "AC");
  cli_status(&peer) = STAT_SERVER;
  SetIRCv3Aware(&peer);
  peer_serv.up = &me;
  memset(&peer_link, 0, sizeof(peer_link));
  peer_link.value.cptr = &peer;
  me_serv.down = &peer_link;
  his = me;

  user_init(&watcher, &me, "watcher", "AAA");
  CapSet(cli_active(&watcher.cli), CAP_MSGTAGS);
  CapSet(cli_active(&watcher.cli), CAP_SERVERTIME);
  CapSet(cli_active_own(&watcher.cli), CAP_MSGTAGS);
  CapSet(cli_active_own(&watcher.cli), CAP_SERVERTIME);

  hlc_init(1);
  CurrentTime = time(NULL);
  join_on_removedelay = 0;
  nlines = nreplies = 0;
  metadata_writes = 0;
  memset(lines, 0, sizeof(lines));
  sendcmdto_set_inbound_link(NULL);
  sendcmdto_reset_s2s_overrides();
  return 0;
}

/** The JOIN's id every server makes for @a f in @a chname from @a event. */
static const char *derived(const char *event, const char *chname,
                           struct fake_client *f)
{
  static char id[4][16];
  static int turn;
  char *out = id[turn++ & 3];

  assert_true(msgid_derive_join(out, 16, event, chname,
                                cli_yxx(f->user.server), cli_yxx(&f->cli)));
  return out;
}

/* ------------------------------------------------------------------ */
/* The cases                                                           */
/* ------------------------------------------------------------------ */

/** TOPIC #a,#b by a user hidden in both; #a is +c and the topic has a
 * colour, so #a shows the user and then refuses the topic, minting
 * nothing.  The two JOINs have two msgids, and #b's is the one every
 * server makes from the TOPIC's. */
static void topic_two_channels_two_join_ids(void **state)
{
  struct Channel *a = chan_new("#a", MODE_DELJOINS, EXMODE_NOCOLOR);
  struct Channel *b = chan_new("#b", MODE_DELJOINS, 0);
  char targets[] = "#a,#b", topic[] = "\0034red";
  char *parv[] = { "", targets, topic, NULL };
  const char *join_a, *join_b, *topic_b;

  user_init(&actor, &me, "setter", "AAB");
  join(a, &watcher, 0);
  join(b, &watcher, 0);
  join(a, &actor, CHFL_DELAYED);
  join(b, &actor, CHFL_DELAYED);

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CANNOTSENDTOCHAN);
  join_a = line_with("setter!", " JOIN #a", 0);
  join_b = line_with("setter!", " JOIN #b", 0);
  topic_b = line_with("setter!", " TOPIC #b", 0);
  assert_null(line_with("setter!", " TOPIC #a", 0));

  assert_string_not_equal(id_of(join_a), id_of(join_b));
  assert_string_equal(id_of(join_b), derived(id_of(topic_b), "#b", &actor));
  assert_true(ms_of(join_b) + 1 == ms_of(topic_b));
  assert_string_not_equal(id_of(join_a), id_of(topic_b));
  /* the next server makes #b's JOIN from the same TOPIC id */
  assert_string_equal(id_of(line_with("ABAAB T #b", "", 0)), id_of(topic_b));
}

/** MODE #c +bbbbbv with five masks and a hidden nick is too long for
 * one MODE.  Two go out, each under its own msgid, and the JOIN is named
 * after the one that carries the +v: here, and (its tag) on the server
 * that gets the +v from us. */
static void mode_split_join_named_after_its_mode(void **state)
{
  struct Channel *c = chan_new("#c", MODE_DELJOINS, 0);
  char chname[] = "#c", modes[] = "+bbbbbv", nick[] = "hiddennick";
  char mask[5][80];
  char *parv[] = { "", chname, modes, mask[0], mask[1], mask[2], mask[3],
                   mask[4], nick, NULL };
  const char *join_c, *mode_v, *mode_other, *s2s_v;
  int i;

  for (i = 0; i < 5; i++) {
    memset(mask[i], 'a' + i, 79);
    memcpy(mask[i], "*!*@", 4);
    mask[i][66] = '\0';       /* a host as long as a mask may have */
  }
  /* The fifth leaves less room than a nick takes: one of the two has
   * to wait for the second MODE. */
  mask[4][38] = '\0';
  user_init(&actor, &me, "op", "AAB");
  user_init(&hid1, &me, "hiddennick", "AAC");
  join(c, &watcher, 0);
  join(c, &actor, CHFL_CHANOP);
  join(c, &hid1, CHFL_DELAYED);

  m_mode(&actor.cli, &actor.cli, 9, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  join_c = line_with("hiddennick!", " JOIN #c", 0);
  mode_v = line_with("op!", "hiddennick", 0);
  assert_non_null(mode_v);
  assert_non_null(strstr(mode_v, " MODE #c "));
  /* two MODEs to the watcher: the one with the +v and one more */
  mode_other = line_with("op!", " MODE #c ", 0);
  if (mode_other == mode_v)
    mode_other = line_with("op!", " MODE #c ", 1);
  assert_non_null(mode_other);
  assert_null(line_with("op!", " MODE #c ", 2));
  assert_string_not_equal(id_of(mode_v), id_of(mode_other));
  for (i = 0; i < 5; i++)
    assert_true(strstr(mode_v, mask[i]) || strstr(mode_other, mask[i]));

  assert_string_equal(id_of(join_c), derived(id_of(mode_v), "#c", &hid1));
  s2s_v = line_with("ABAAB M #c", "ABAAC", 0);
  assert_string_equal(id_of(s2s_v), id_of(mode_v));
}

/** TOPIC #a,#b from another server, set by a user hidden in both, under
 * a msgid whose time is 5 minutes ahead.  parse.c has replaced the
 * line's time with ours (the link's stash is set here as it leaves it).
 * Each channel's JOIN has the id every server derives, they differ, and
 * each is 1 ms before the TOPIC it precedes, not 5 minutes after. */
static void replaced_time_join_before_its_topic(void **state)
{
  struct Channel *a = chan_new("#a", MODE_DELJOINS, 0);
  struct Channel *b = chan_new("#b", MODE_DELJOINS, 0);
  char targets[] = "#a,#b", topic[] = "from afar";
  char *parv[] = { "", targets, topic, NULL };
  uint64_t now = hlc_wall_clock_ms();
  char event[16], t7[8];
  const char *chname[] = { "#a", "#b" };
  const char *join_line[2], *topic_line[2];
  int i;

  user_init(&actor, &peer, "remote", "AAB");
  join(a, &watcher, 0);
  join(b, &watcher, 0);
  join(a, &actor, CHFL_DELAYED);
  join(b, &actor, CHFL_DELAYED);

  inttobase64_64(t7, now + 300000, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  strcpy(cli_s2s_msgid(&peer), event);
  cli_s2s_time_ms(&peer) = now;
  sendcmdto_set_inbound_link(&peer);

  ms_topic(&peer, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();
  sendcmdto_set_inbound_link(NULL);

  for (i = 0; i < 2; i++) {
    char needle[16];

    snprintf(needle, sizeof(needle), " JOIN %s", chname[i]);
    join_line[i] = line_with("remote!", needle, 0);
    snprintf(needle, sizeof(needle), " TOPIC %s", chname[i]);
    topic_line[i] = line_with("remote!", needle, 0);
    assert_string_equal(id_of(topic_line[i]), event);
    assert_true(ms_of(topic_line[i]) == now);
    assert_string_equal(id_of(join_line[i]), derived(event, chname[i], &actor));
    assert_true(ms_of(join_line[i]) == now - 1);
  }
  assert_string_not_equal(id_of(join_line[0]), id_of(join_line[1]));
}

/* ------------------------------------------------------------------ */
/* A device acts by its primary's status (#305)                        */
/* ------------------------------------------------------------------ */

/** A device of ours (@a dev) of another server's primary (@a p, "user"),
 * both members of @a ch: the primary with @a pstatus, the device's alias
 * membership with @a dstatus. */
static void device_in(struct Channel *ch, unsigned int pstatus,
                      unsigned int dstatus)
{
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &me, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(ch, &prim, pstatus);
  join(ch, &actor, CHFL_ALIAS | dstatus);
}

/** The primary was deopped where the device's server could not hear it:
 * the device's alias membership still says op.  TOPIC under +t is
 * refused, as it is for the primary. */
static void device_topic_stale_op_refused(void **state)
{
  struct Channel *t = chan_new("#t", MODE_TOPICLIMIT, 0);
  char chname[] = "#t", topic[] = "new topic";
  char *parv[] = { "", chname, topic, NULL };

  join(t, &watcher, 0);
  device_in(t, 0, CHFL_CHANOP);

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_string_equal(t->topic, "");
}

/** The primary is op and the device's membership is not (yet): the
 * device sets the topic under +t. */
static void device_topic_by_primary_op(void **state)
{
  struct Channel *t = chan_new("#t", MODE_TOPICLIMIT, 0);
  char chname[] = "#t", topic[] = "new topic";
  char *parv[] = { "", chname, topic, NULL };

  join(t, &watcher, 0);
  device_in(t, CHFL_CHANOP, 0);

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_string_equal(t->topic, "new topic");
}

/** An orphan device (no primary) with an op membership has no status. */
static void orphan_device_topic_refused(void **state)
{
  struct Channel *t = chan_new("#t", MODE_TOPICLIMIT, 0);
  char chname[] = "#t", topic[] = "new topic";
  char *parv[] = { "", chname, topic, NULL };

  join(t, &watcher, 0);
  device_in(t, CHFL_CHANOP, CHFL_CHANOP);
  actor.user.alias_primary = NULL;

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_string_equal(t->topic, "");
}

/** KICK from a device whose membership still says op, its primary not:
 * refused, the victim stays. */
static void device_kick_stale_op_refused(void **state)
{
  struct Channel *k = chan_new("#k", 0, 0);
  char chname[] = "#k", nick[] = "victim", reason[] = "bye";
  char *parv[] = { "", chname, nick, reason, NULL };

  join(k, &watcher, 0);
  user_init(&victim, &me, "victim", "AAV");
  join(k, &victim, 0);
  device_in(k, 0, CHFL_CHANOP);

  m_kick(&actor.cli, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_null(line_with("user!", " KICK #k", 0));
}

/** MODE +m from a device whose membership still says op, its primary
 * not: refused as a member that is not an op, the mode unset. */
static void device_mode_stale_op_refused(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };

  join(c, &watcher, 0);
  device_in(c, 0, CHFL_CHANOP);

  m_mode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_false(c->mode.mode & MODE_MODERATED);
}

/** MODE +m from a device whose primary is op: set. */
static void device_mode_by_primary_op(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };

  join(c, &watcher, 0);
  device_in(c, CHFL_CHANOP, 0);

  m_mode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_true(c->mode.mode & MODE_MODERATED);
}

/** INVITE from a device whose membership still says op, its primary
 * not: refused, nothing sent to the invitee. */
static void device_invite_stale_op_refused(void **state)
{
  struct Channel *c = chan_new("#i", MODE_INVITEONLY, 0);
  char nick[] = "victim", chname[] = "#i";
  char *parv[] = { "", nick, chname, NULL };

  join(c, &watcher, 0);
  device_in(c, 0, CHFL_CHANOP);
  user_init(&victim, &me, "victim", "AAV");

  m_invite(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
}

/** INVITE from a device whose primary is op: answered RPL_INVITING. */
static void device_invite_by_primary_op(void **state)
{
  struct Channel *c = chan_new("#i", MODE_INVITEONLY, 0);
  char nick[] = "victim", chname[] = "#i";
  char *parv[] = { "", nick, chname, NULL };

  join(c, &watcher, 0);
  device_in(c, CHFL_CHANOP, 0);
  user_init(&victim, &me, "victim", "AAV");

  m_invite(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_true(nreplies >= 1);
  assert_int_equal(replies[0], RPL_INVITING);
}

/** HISTORY SET from a device whose membership still says op, its
 * primary not: refused, nothing written. */
static void device_history_set_stale_op_refused(void **state)
{
  struct Channel *c = chan_new("#h", 0, 0);
  char set[] = "SET", chname[] = "#h", quota[] = "QUOTA", val[] = "50";
  char *parv[] = { "", set, chname, quota, val, NULL };

  join(c, &watcher, 0);
  device_in(c, 0, CHFL_CHANOP);

  m_history(&actor.cli, &actor.cli, 5, parv);

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_int_equal(metadata_writes, 0);
}

/** HISTORY SET from a device whose primary is op: written. */
static void device_history_set_by_primary_op(void **state)
{
  struct Channel *c = chan_new("#h", 0, 0);
  char set[] = "SET", chname[] = "#h", quota[] = "QUOTA", val[] = "50";
  char *parv[] = { "", set, chname, quota, val, NULL };

  join(c, &watcher, 0);
  device_in(c, CHFL_CHANOP, 0);

  m_history(&actor.cli, &actor.cli, 5, parv);

  assert_int_equal(nreplies, 0);
  assert_int_equal(metadata_writes, 1);
}

/** A device in a global channel whose primary is not a member, the
 * device's own membership op: no status (MODE refused). */
static void device_mode_primary_absent_refused(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };

  join(c, &watcher, 0);
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &me, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(c, &actor, CHFL_ALIAS | CHFL_CHANOP);

  m_mode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_false(c->mode.mode & MODE_MODERATED);
}

/** A device left in a local (&) channel, where its primary -- another
 * server's client -- can never be a member: it is judged by its own
 * membership.  Op: TOPIC under +t and MODE are allowed. */
static void device_local_channel_own_op(void **state)
{
  struct Channel *t = chan_new("&t", MODE_TOPICLIMIT, 0);
  char chname[] = "&t", topic[] = "new topic", modes[] = "+m";
  char *tparv[] = { "", chname, topic, NULL };
  char *mparv[] = { "", chname, modes, NULL };

  join(t, &watcher, 0);
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &me, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(t, &actor, CHFL_ALIAS | CHFL_CHANOP);

  m_topic(&actor.cli, &actor.cli, 3, tparv);
  sendcmdto_reset_s2s_overrides();
  m_mode(&actor.cli, &actor.cli, 3, mparv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_string_equal(t->topic, "new topic");
  assert_true(t->mode.mode & MODE_MODERATED);
}

/** The same device not op in the & channel: refused. */
static void device_local_channel_own_nonop_refused(void **state)
{
  struct Channel *t = chan_new("&t", MODE_TOPICLIMIT, 0);
  char chname[] = "&t", topic[] = "new topic";
  char *parv[] = { "", chname, topic, NULL };

  join(t, &watcher, 0);
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &me, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(t, &actor, CHFL_ALIAS);

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
}

/** A local primary that is in the & channel still decides there: the
 * device's stale op does not count. */
static void device_local_channel_primary_member_decides(void **state)
{
  struct Channel *t = chan_new("&t", MODE_TOPICLIMIT, 0);
  char chname[] = "&t", topic[] = "new topic";
  char *parv[] = { "", chname, topic, NULL };

  join(t, &watcher, 0);
  user_init(&prim, &me, "user", "AAP");
  user_init(&actor, &me, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(t, &prim, 0);
  join(t, &actor, CHFL_ALIAS | CHFL_CHANOP);

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
}

/** Another server's device (@a actor behind the peer) whose own alias
 * membership still says op, its primary not: where its MODE arrives
 * (ms_mode()) it is judged by the primary too, so the mode is bounced,
 * not set (#305). */
static void remote_device_mode_stale_op_bounced(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };

  join(c, &watcher, 0);
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &peer, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(c, &prim, 0);
  join(c, &actor, CHFL_ALIAS | CHFL_CHANOP);

  ms_mode(&peer, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_false(c->mode.mode & MODE_MODERATED);
}

/** The same remote device, its primary op: the MODE is applied. */
static void remote_device_mode_by_primary_op(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };

  join(c, &watcher, 0);
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &peer, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(c, &prim, CHFL_CHANOP);
  join(c, &actor, CHFL_ALIAS);

  ms_mode(&peer, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_true(c->mode.mode & MODE_MODERATED);
}

/** KICK of an orphan device (an alias membership with no primary): the
 * kicker is told the name it asked for, and nothing dereferences the
 * missing primary. */
static void kick_orphan_device_target(void **state)
{
  struct Channel *k = chan_new("#k", 0, 0);
  char chname[] = "#k", nick[] = "victim", reason[] = "bye";
  char *parv[] = { "", chname, nick, reason, NULL };

  user_init(&watcher, &me, "watcher", "AAW");
  join(k, &watcher, CHFL_CHANOP);
  user_init(&victim, &me, "victim", "AAV");
  SetFlag(&victim.cli, FLAG_BOUNCER_ALIAS);
  victim.user.alias_primary = NULL;
  join(k, &victim, CHFL_ALIAS);

  m_kick(&watcher.cli, &watcher.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_USERNOTINCHANNEL);
}

/** A device that deops "itself" -- its session's nick, the primary's --
 * is not refused as a deop of another member of the same level: in
 * mode_parse() the device is its primary (#305). */
static void device_deop_self_by_own_level(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "-o", nick[] = "user";
  char *parv[] = { "", chname, modes, nick, NULL };
  struct Membership *pm;

  join(c, &watcher, 0);
  device_in(c, CHFL_CHANOP, CHFL_CHANOP);
  pm = c->members->next_member;          /* the primary's, joined before the device's */
  SetOpLevel(pm, 5);

  m_mode(&actor.cli, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_false(IsChanOp(pm));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(topic_two_channels_two_join_ids, setup),
    cmocka_unit_test_setup(mode_split_join_named_after_its_mode, setup),
    cmocka_unit_test_setup(replaced_time_join_before_its_topic, setup),
    cmocka_unit_test_setup(device_topic_stale_op_refused, setup),
    cmocka_unit_test_setup(device_topic_by_primary_op, setup),
    cmocka_unit_test_setup(orphan_device_topic_refused, setup),
    cmocka_unit_test_setup(device_kick_stale_op_refused, setup),
    cmocka_unit_test_setup(device_mode_stale_op_refused, setup),
    cmocka_unit_test_setup(device_mode_by_primary_op, setup),
    cmocka_unit_test_setup(device_invite_stale_op_refused, setup),
    cmocka_unit_test_setup(device_invite_by_primary_op, setup),
    cmocka_unit_test_setup(device_history_set_stale_op_refused, setup),
    cmocka_unit_test_setup(device_history_set_by_primary_op, setup),
    cmocka_unit_test_setup(device_mode_primary_absent_refused, setup),
    cmocka_unit_test_setup(device_local_channel_own_op, setup),
    cmocka_unit_test_setup(device_local_channel_own_nonop_refused, setup),
    cmocka_unit_test_setup(device_local_channel_primary_member_decides, setup),
    cmocka_unit_test_setup(remote_device_mode_stale_op_bounced, setup),
    cmocka_unit_test_setup(remote_device_mode_by_primary_op, setup),
    cmocka_unit_test_setup(kick_orphan_device_target, setup),
    cmocka_unit_test_setup(device_deop_self_by_own_level, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
