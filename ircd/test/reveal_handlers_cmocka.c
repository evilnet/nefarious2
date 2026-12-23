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
 * The rest of what the kept code reaches is stubbed below; what it names
 * and never reaches is in reveal_handlers_stubs.c.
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
 *  - CLEARMODE #c D, tagged, untagged, an oper's own and with FEAT_MSGID
 *    off (the REAL m_clearmode.c too): the MODE's and the reveal JOIN's
 *    ids made from the event's, the rows, the membership's JOIN
 *    restamped; and with the line's time replaced, the JOIN before it.
 *    The relay carries a tag only when the line came with one, and then
 *    that one: this release does not tag a CLEARMODE where it starts.
 *  - A hidden member's JOIN stores no row; a QUIT's or a NICK's row is
 *    not stored where the member is hidden or a zombie -- the gate, and
 *    the two loops that store those rows (the REAL s_misc.c and
 *    s_user.c): a row where the channel saw the member, none where it
 *    is hidden.
 *  - A KICK of a hidden member (the REAL m_kick.c): told to the member's
 *    device here and to nobody else in the channel, and not stored.
 *
 * And, through the same handlers (m_kick.c too), what a bouncer device of
 * ours may do as a channel operator (#305): it acts by its primary's
 * status, not by its own alias membership's (which may be stale), for
 * TOPIC under +t, KICK and MODE; an orphan device, or one whose primary
 * is not in the channel, has none.
 *
 * And +Z with a session's plaintext devices in the channel (#165): a
 * MODE +Z takes each plaintext device's alias membership out, on its own
 * server with a PART and a NOTICE, and leaves the primary, its TLS
 * devices and everybody else in.  CHMODE_Z_STRICT refuses +Z for a
 * plaintext member the channel can see, never for a hidden device.
 * A MODE -Z files the devices again through the mirror (stubbed: it files
 * the devices a case names), and each device of ours is told with a JOIN
 * named after the MODE and 1 ms before it, never under its primary's old
 * JOIN.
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
#include "ircd_relay.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "msg.h"
#include "msgq.h"
#include "numeric.h"
#include "numnicks.h"
#include "s_conf.h"
#include "s_misc.h"
#include "s_user.h"
#include "send.h"
#include "s_bsd.h"
#include "class.h"
#include "forwarded_label.h"
#include "metadata.h"
#include "metadata_sync.h"
#include "struct.h"
#include "querycmds.h"
#include "bouncer_session.h"
#include "hash.h"

/* ------------------------------------------------------------------ */
/* The lines                                                           */
/* ------------------------------------------------------------------ */

#define MAXLINES 64
static char lines[MAXLINES][1024];
static struct Client *line_to[MAXLINES];   /* whom a one-client send made it for */
static int nlines;

struct MsgBuf *msgq_make(struct Client *dest, const char *format, ...)
{
  static struct MsgBuf *dummy;
  va_list ap;

  if (nlines < MAXLINES) {
    va_start(ap, format);
    ircd_vsnprintf(dest, lines[nlines], sizeof(lines[0]), format, ap);
    va_end(ap);
    line_to[nlines] = dest;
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

/** The first line, tagged or not, with @a needle in it. */
static const char *any_line(const char *needle)
{
  int i;

  for (i = 0; i < nlines; i++)
    if (strstr(lines[i], needle))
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
static int msgid_off;
static int chmode_z;      /* FEAT_CHMODE_Z: a TLS user may set +Z */
static int z_strict;      /* FEAT_CHMODE_Z_STRICT */
static int oplevels;      /* FEAT_OPLEVELS: we announce 'o', so a link's
                           * BURST carries Apass and Upass */
int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_OPLEVELS:
    return oplevels;
  case FEAT_MSGID:
    return !msgid_off;
  case FEAT_CHMODE_Z:
    return chmode_z;
  case FEAT_CHMODE_Z_STRICT:
    return z_strict;
  case FEAT_CHATHISTORY_STORE:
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

/* The user log's INFO lines: counted, the last one kept. */
static int user_logs;
static char user_log[256];
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list ap;

  if (subsys != LS_USER || severity != L_INFO)
    return;
  va_start(ap, fmt);
  ircd_vsnprintf(NULL, user_log, sizeof(user_log), fmt, ap);
  va_end(ap);
  user_logs++;
}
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
const char *away_text_for(struct Client *viewer, const char *away) { return away; }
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
/* ... and CPRIVMSG (whisper()): the text is short, nothing is cut. */
const char *relay_cut_text(struct Client *sptr, const char *cmd,
                           size_t target_len, size_t lead_len,
                           const char *text, char *buf, size_t bufsize)
{ return text; }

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
/* A session's nick is its primary's: a device is not in the nick hash,
 * so one is found by name here only when nobody else has the name (an
 * orphan a case builds). */
struct Client *hSeekClient(const char *name, int TMask)
{
  int i, devices;
  for (devices = 0; devices < 2; devices++)
    for (i = 0; i < 8; i++)
      if (users[i] && !IsBouncerAlias(users[i]) == !devices
          && !ircd_strcmp(cli_name(users[i]), name))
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
/* No history store, unless a case opens one (store_on): then each row
 * written is kept, by type, msgid and target; else a row is a failure. */
static int store_on;
#define MAXROWS 8
static struct {
  enum HistoryMessageType type;
  char msgid[32];
  char target[32];
} rows[MAXROWS];
static int nrows;
int history_is_available(void) { return store_on; }
void history_format_ms(char *buf, size_t buflen, uint64_t ms) { buf[0] = '\0'; }
const char *history_owner_of(char *buf, size_t size, struct Client *sptr) { return NULL; }
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type,
                          const char *content, const char *client_tags,
                          const char *owner)
{
  if (!store_on)
    fail();
  if (nrows < MAXROWS) {
    rows[nrows].type = type;
    ircd_strncpy(rows[nrows].msgid, msgid ? msgid : "", sizeof(rows[0].msgid));
    ircd_strncpy(rows[nrows].target, target, sizeof(rows[0].target));
    nrows++;
  }
  return 0;
}
int rcv_store_open(int require_auth, unsigned int authusers,
                   int public_history, int nostorage)
{
  return store_on && !nostorage;
}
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
/* Wrapped (--wrap): the real exit_client() is in the program too
 * (s_misc.c), and no case may reach either. */
int __wrap_exit_client(struct Client *cptr, struct Client *bcptr,
                       struct Client *sptr, const char *comment)
{ fail(); return 0; }
struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{ return NULL; }

/* The rest of what a MODE or a TOPIC reaches. */
int persistence_channel_visible(struct Client *cptr, const char *channel) { return 1; }
int find_mark_match(struct Client *sptr, const char *mask) { return 0; }
const char *find_quarantine(const char *chname) { return NULL; }
void free_link(struct SLink *lp) {}
struct Client *get_history(const char *nick, time_t timelimit) { return NULL; }
/* Wrapped, as exit_client is, so a case sees whom a user's MODE names (the
 * test clears umode_target first); a channel MODE never sets a user's. */
static char umode_target[8] = "none";
int __wrap_set_user_mode(struct Client *cptr, struct Client *sptr, int parc,
                         char *parv[], int allow_modes)
{
  assert_string_equal(umode_target, "");
  ircd_strncpy(umode_target, parv[1], sizeof(umode_target));
  return 0;
}
void schedule_destruct_event_1m(struct Channel *chptr) {}
void relocate_channel_restamped(struct Channel *chptr, time_t old_ts) {}
void relocate_tombstone_marks_changed(struct Channel *chptr) {}
int bounce_burst_gate_passes(const char *tok) { return 1; }
int bounce_hold_mark_valid(char mark) { return 0; }
void bounce_mark_dirty(struct Client *cptr) {}
void bounce_shown_host_changed(struct Client *cptr) {}
/* A member's status change is mirrored onto its session's devices:
 * counted, with the member it was for. */
static int alias_syncs;
static struct Client *alias_sync_for;
void bounce_sync_alias_chanmodes(struct Channel *chptr, struct Client *primary)
{
  alias_syncs++;
  alias_sync_for = primary;
}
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

/* What a JOIN through joinbuf_join() reaches: the membership is real,
 * the rest (presence, the session's devices, metadata, the channel's
 * end) does nothing here. */
struct UserStatistics UserStats;
int64_t presence_event_time(const char *msgid, uint64_t event_ms) { return 0; }
void presence_set_event_time(int64_t t) {}
void presence_on_channel_add(struct Client *who, struct Channel *chptr) {}
void presence_on_channel_remove(struct Client *who, struct Channel *chptr) {}
/* The mirror (bounce_sync_alias_join()): files the devices of
 * mirror_primary a case names, as the real one files a primary's devices
 * that are not in the channel yet -- an alias membership with the
 * primary's status and a copy of its JOIN's id and time -- and tells
 * nobody.  Whether its caller had asked it to stay quiet is counted. */
static int echo_quiet;
static struct Client *mirror_primary, *mirror_devs[4];
static int mirror_calls, mirror_quiet_calls;
void bounce_alias_join_echo_quiet(int quiet) { echo_quiet = quiet; }
void bounce_sync_alias_join(struct Channel *chptr, struct Client *who)
{
  struct Membership *pm = find_member_link(chptr, who), *am;
  int i;

  mirror_calls++;
  if (echo_quiet)
    mirror_quiet_calls++;
  if (!pm || who != mirror_primary)
    return;
  for (i = 0; i < 4; i++) {
    if (!mirror_devs[i] || find_member_link(chptr, mirror_devs[i]))
      continue;
    add_user_to_channel(chptr, mirror_devs[i], CHFL_ALIAS
                        | (pm->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE)),
                        OpLevel(pm));
    am = find_member_link(chptr, mirror_devs[i]);
    memcpy(am->join_msgid, pm->join_msgid, sizeof(am->join_msgid));
    am->join_tv = pm->join_tv;
  }
}
/* What a device of ours is told when it is filed (the JOIN, the topic,
 * NAMES): kept, with the JOIN's id and time. */
#define MAXECHOES 4
static struct {
  struct Client *to;
  struct Channel *chan;
  char msgid[32];
  uint64_t ms;
} echoes[MAXECHOES];
static int nechoes;
void bounce_alias_join_echo(struct Client *alias, struct Channel *chptr,
                            const char *msgid, uint64_t ms)
{
  if (nechoes < MAXECHOES) {
    echoes[nechoes].to = alias;
    echoes[nechoes].chan = chptr;
    ircd_strncpy(echoes[nechoes].msgid, msgid ? msgid : "",
                 sizeof(echoes[0].msgid));
    echoes[nechoes].ms = ms;
  }
  nechoes++;
}
void bounce_sync_alias_part(struct Channel *chptr, struct Client *who) {}
void bounce_send_alias_join_replies(struct Channel *chptr, struct Client *who) {}
void metadata_send_join_notifications(struct Client *joiner,
                                      struct Channel *chptr) {}
void metadata_free_channel(struct Channel *chptr) {}
void remove_destruct_event(struct Channel *chptr) {}
void schedule_destruct_event_48h(struct Channel *chptr) {}
void relocate_tombstone_channel_gone(struct Channel *chptr) {}
int hRemChannel(struct Channel *chptr) { return 0; }

/* What a user's NICK change (set_nick_name) and a face's departure
 * (exit_face_departs) reach besides: the nick hash, WATCH and the nick
 * history do nothing here, no connection is in the local table, and
 * nobody is in a bouncer session. */
int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];
void check_status_watch(struct Client *sptr, int raw) {}
void add_history(struct Client *cptr, int still_on) {}
int hAddClient(struct Client *cptr) { return 0; }
int hRemClient(struct Client *cptr) { return 0; }
struct BouncerSession *bounce_session_of_primary(struct Client *c) { return NULL; }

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
  oplevels = 0;
  chmode_z = z_strict = 0;
  echo_quiet = mirror_calls = mirror_quiet_calls = nechoes = 0;
  user_logs = 0;
  user_log[0] = '\0';
  mirror_primary = NULL;
  memset(mirror_devs, 0, sizeof(mirror_devs));
  memset(echoes, 0, sizeof(echoes));
  msgid_off = store_on = nrows = 0;
  memset(rows, 0, sizeof(rows));
  nlines = nreplies = 0;
  metadata_writes = 0;
  alias_syncs = 0;
  alias_sync_for = NULL;
  memset(lines, 0, sizeof(lines));
  memset(line_to, 0, sizeof(line_to));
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
/* CLEARMODE: one event id for a line that came tagged (H9)             */
/* ------------------------------------------------------------------ */

static struct fake_client dev;

/** #c is +D with the watcher in it and hid1, another server's user,
 * hidden; a device of hid1's session here is in it too, filed with a
 * copy of hid1's hidden-time JOIN id.  JOIN_ON_REMOVEDELAY is on, so a
 * -D reveals hid1. */
static struct Channel *clearmode_world(struct Membership **hm,
                                       struct Membership **dm)
{
  struct Channel *c = chan_new("#c", MODE_DELJOINS, 0);

  user_init(&hid1, &peer, "hiddennick", "AAC");
  user_init(&dev, &me, "devnick", "AAD");
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &hid1.cli;
  join(c, &watcher, 0);
  *hm = join(c, &hid1, CHFL_DELAYED);
  *dm = join(c, &dev, CHFL_ALIAS);
  strcpy((*hm)->join_msgid, "hiddentimeid01");
  strcpy((*dm)->join_msgid, "hiddentimeid01");
  join_on_removedelay = 1;
  return c;
}

/** CLEARMODE #c D from another server, its line tagged @a event at
 * @a line_ms (0: untagged). */
static void clearmode_from_peer(const char *event, uint64_t line_ms)
{
  char chname[] = "#c", control[] = "D";
  char *parv[] = { "", chname, control, NULL };

  strcpy(cli_s2s_msgid(&peer), event ? event : "");
  cli_s2s_time_ms(&peer) = line_ms;
  sendcmdto_set_inbound_link(&peer);
  ms_clearmode(&peer, &peer, 3, parv);
  sendcmdto_reset_s2s_overrides();
  sendcmdto_set_inbound_link(NULL);
  cli_s2s_msgid(&peer)[0] = '\0';
  cli_s2s_time_ms(&peer) = 0;
}

/** The relay of a CLEARMODE of #c was built once, as the plain line
 * @a plain, with no tagged form of it beside it: what every link gets,
 * a tag-aware one too. */
static void assert_relay_untagged(const char *plain)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++) {
    if (!strcmp(lines[i], plain))
      n++;
    else
      assert_null(strstr(lines[i], " CM #c "));
  }
  assert_int_equal(n, 1);
}

/** The time (epoch ms) in a server line's tag region, @A<time_7>. */
static uint64_t s2s_ms_of(const char *line)
{
  char t7[8];

  assert_non_null(line);
  assert_int_equal(strncmp(line, "@A", 2), 0);
  ircd_strncpy(t7, line + 2, sizeof(t7));
  return base64toint_64(t7);
}

/** A tagged CLEARMODE: its MODE takes the id made from the line's and
 * the text it shows, the JOIN it reveals the one made from the line's
 * and the member, 1 ms before it; the relay carries the line's id and
 * time on; the store keeps those two rows; and the member and its device
 * here have the reveal's JOIN as theirs from now on. */
static void clearmode_tagged_one_event(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct Membership *hm, *dm;
  char event[16], t7[8], want[16];
  const char *mode_line, *join_line, *relay;

  clearmode_world(&hm, &dm);
  store_on = 1;
  inttobase64_64(t7, now, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  clearmode_from_peer(event, now);

  mode_line = line_with(" MODE #c ", "-D", 0);
  join_line = line_with("hiddennick!", " JOIN #c", 0);
  assert_true(msgid_derive_chunk(want, sizeof(want), event, "#c", "-D"));
  assert_string_equal(id_of(mode_line), want);
  assert_true(ms_of(mode_line) == now);
  assert_string_equal(id_of(join_line), derived(event, "#c", &hid1));
  assert_true(ms_of(join_line) == now - 1);
  relay = line_with("AC CM #c D", "", 0);
  assert_non_null(relay);
  assert_string_equal(id_of(relay), event);
  assert_true(s2s_ms_of(relay) == now);

  assert_int_equal(nrows, 2);
  assert_int_equal(rows[0].type, HISTORY_JOIN);
  assert_string_equal(rows[0].msgid, derived(event, "#c", &hid1));
  assert_int_equal(rows[1].type, HISTORY_MODE);
  assert_string_equal(rows[1].msgid, want);

  assert_false(IsDelayedJoin(hm));
  assert_string_equal(hm->join_msgid, derived(event, "#c", &hid1));
  assert_string_equal(dm->join_msgid, hm->join_msgid);
  assert_true((uint64_t)hm->join_tv.tv_sec * 1000
              + hm->join_tv.tv_usec / 1000 == now - 1);
  assert_true(dm->join_tv.tv_sec == hm->join_tv.tv_sec
              && dm->join_tv.tv_usec == hm->join_tv.tv_usec);
}

/** An untagged CLEARMODE (services, or an older server): the event's id
 * is minted here before anything flushes, and this server's MODE and
 * JOIN are made from it.  It stays here: the relay is the plain line, as
 * it arrived, so each server past us mints its own.  (Receiver first: a
 * fork server one release older puts every MODE line it cuts a tagged
 * CLEARMODE into under the tag's one msgid.) */
static void clearmode_untagged_relayed_untagged(void **state)
{
  struct Membership *hm, *dm;
  char want[16], event[16];
  const char *mode_line, *join_line;

  clearmode_world(&hm, &dm);
  /* the id the event's mint is about to return */
  ircd_strncpy(event, generate_msgid_ahead(), sizeof(event));
  clearmode_from_peer(NULL, 0);

  assert_relay_untagged("AC CM #c D");
  mode_line = line_with(" MODE #c ", "-D", 0);
  join_line = line_with("hiddennick!", " JOIN #c", 0);
  assert_true(msgid_derive_chunk(want, sizeof(want), event, "#c", "-D"));
  assert_string_equal(id_of(mode_line), want);
  assert_string_equal(id_of(join_line), derived(event, "#c", &hid1));
  assert_true(ms_of(join_line) + 1 == ms_of(mode_line));
  assert_true(ms_of(mode_line) == msgid_decode_time_ms(event));
}

/** An oper's CLEARMODE on this server: the same -- the event's id is
 * minted here for this server's MODE and JOIN, and the line leaves
 * untagged. */
static void clearmode_oper_relayed_untagged(void **state)
{
  struct Membership *hm, *dm;
  char chname[] = "#c", control[] = "D";
  char *parv[] = { "", chname, control, NULL };
  char want[16], event[16];
  const char *mode_line, *join_line;

  clearmode_world(&hm, &dm);
  user_init(&actor, &me, "oper", "AAB");
  SetFlag(&actor.cli, FLAG_OPER);
  SetPriv(&actor.cli, PRIV_OPMODE);
  ircd_strncpy(event, generate_msgid_ahead(), sizeof(event));

  mo_clearmode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_relay_untagged("ABAAB CM #c D");
  mode_line = line_with(" MODE #c ", "-D", 0);
  join_line = line_with("hiddennick!", " JOIN #c", 0);
  assert_true(msgid_derive_chunk(want, sizeof(want), event, "#c", "-D"));
  assert_string_equal(id_of(mode_line), want);
  assert_string_equal(id_of(join_line), derived(event, "#c", &hid1));
  assert_false(IsDelayedJoin(hm));
  assert_string_equal(hm->join_msgid, derived(event, "#c", &hid1));
}

/** With FEAT_MSGID off nothing is named here: the lines to clients carry
 * no msgid, and the relay of an untagged line is the plain line alone --
 * no tag of the send layer's own making either. */
static void clearmode_msgid_off_untagged(void **state)
{
  struct Membership *hm, *dm;
  int i, modes = 0;

  clearmode_world(&hm, &dm);
  msgid_off = 1;
  clearmode_from_peer(NULL, 0);

  assert_relay_untagged("AC CM #c D");
  for (i = 0; i < nlines; i++) {
    assert_null(strstr(lines[i], "msgid="));
    if (strstr(lines[i], " MODE #c -D"))
      modes++;
  }
  assert_true(modes > 0);
  assert_false(IsDelayedJoin(hm));
  /* nothing to restamp with: the member keeps its JOIN's */
  assert_string_equal(hm->join_msgid, "hiddentimeid01");
}

/** With FEAT_MSGID off a tagged line is still passed on as it came: the
 * relay carries the line's own id and time, never one minted here. */
static void clearmode_msgid_off_tagged_keeps_its_tag(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct Membership *hm, *dm;
  char event[16], t7[8];
  const char *relay;
  int i;

  clearmode_world(&hm, &dm);
  msgid_off = 1;
  inttobase64_64(t7, now, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  clearmode_from_peer(event, now);

  relay = line_with("AC CM #c D", "", 0);
  assert_non_null(relay);
  assert_string_equal(id_of(relay), event);
  assert_true(s2s_ms_of(relay) == now);
  assert_null(line_with("AC CM #c D", "", 1));
  for (i = 0; i < nlines; i++)
    assert_null(strstr(lines[i], "msgid="));
  assert_false(IsDelayedJoin(hm));
}

/** A tagged CLEARMODE whose time parse.c replaced (its msgid 5 minutes
 * ahead of us): the MODE is shown at the line's time, and the JOIN it
 * reveals 1 ms before that -- not 1 ms before the msgid's time, 5
 * minutes after its MODE. */
static void clearmode_replaced_time_join_before_its_mode(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct Membership *hm, *dm;
  char event[16], t7[8];
  const char *mode_line, *join_line;

  clearmode_world(&hm, &dm);
  inttobase64_64(t7, now + 300000, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  clearmode_from_peer(event, now);

  mode_line = line_with(" MODE #c ", "-D", 0);
  join_line = line_with("hiddennick!", " JOIN #c", 0);
  assert_true(ms_of(mode_line) == now);
  assert_string_equal(id_of(join_line), derived(event, "#c", &hid1));
  assert_true(ms_of(join_line) == now - 1);
  assert_true((uint64_t)hm->join_tv.tv_sec * 1000
              + hm->join_tv.tv_usec / 1000 == now - 1);
}

/* ------------------------------------------------------------------ */
/* A hidden member's rows (H9)                                         */
/* ------------------------------------------------------------------ */

/** A local user joins #h, +D, and #v, not: #v stores its JOIN, #h stores
 * none -- the channel never saw it; the reveal's JOIN is the row. */
static void hidden_join_stores_no_row(void **state)
{
  struct Channel *h = chan_new("#h", MODE_DELJOINS, 0);
  struct Channel *v = chan_new("#v", 0, 0);
  struct JoinBuf jbuf;

  user_init(&actor, &me, "joiner", "AAB");
  join(h, &watcher, 0);
  join(v, &watcher, 0);
  store_on = 1;

  joinbuf_init(&jbuf, &actor.cli, &actor.cli, JOINBUF_TYPE_JOIN, 0, 0);
  joinbuf_join(&jbuf, v, 0);
  assert_int_equal(nrows, 1);
  assert_int_equal(rows[0].type, HISTORY_JOIN);
  joinbuf_join(&jbuf, h, 0);
  assert_int_equal(nrows, 1);
  assert_true(IsDelayedJoin(find_member_link(h, &actor.cli)));
  sendcmdto_reset_s2s_overrides();
}

/** The gate for a QUIT's or a NICK's row in each of the member's
 * channels: none where it is hidden or a zombie (the live lines skip
 * both), none in a +P channel. */
static void member_event_rows_skip_hidden_and_zombie(void **state)
{
  struct Channel *c = chan_new("#q", MODE_DELJOINS, 0);
  struct Membership *m;

  user_init(&actor, &me, "quitter", "AAB");
  join(c, &watcher, 0);
  m = join(c, &actor, 0);
  store_on = 1;

  assert_true(channel_store_member_wanted(m, 1));
  m->status = CHFL_DELAYED;
  assert_false(channel_store_member_wanted(m, 1));
  m->status = CHFL_ZOMBIE;
  assert_false(channel_store_member_wanted(m, 1));
  m->status = 0;
  c->mode.exmode |= EXMODE_NOSTORAGE;
  assert_false(channel_store_member_wanted(m, 1));
}

/* ------------------------------------------------------------------ */
/* The two loops that store a member's QUIT and NICK rows (H9)         */
/* ------------------------------------------------------------------ */

/** How many rows of @a type the store got for @a chname. */
static int rows_in(const char *chname, enum HistoryMessageType type)
{
  int i, n = 0;

  for (i = 0; i < nrows; i++)
    if (rows[i].type == type && !strcmp(rows[i].target, chname))
      n++;
  return n;
}

/** @a f in #v, where the channel saw it join, and in #h, hidden (+D);
 * the watcher, a user of ours, is in both. */
static void seen_in_v_hidden_in_h(struct fake_client *f)
{
  struct Channel *v = chan_new("#v", 0, 0);
  struct Channel *h = chan_new("#h", MODE_DELJOINS, 0);

  join(v, &watcher, 0);
  join(h, &watcher, 0);
  join(v, f, 0);
  join(h, f, CHFL_DELAYED);
  store_on = 1;
}

/** A user of ours leaves under its face (exit_face_departs(), which
 * stores through store_quit_events(), the one loop every QUIT's rows come
 * from): #v gets the QUIT's row, under the id its members were shown;
 * #h, which was not shown the QUIT, gets none. */
static void quit_row_only_where_the_member_was_seen(void **state)
{
  const char *quit_line;

  user_init(&actor, &me, "quitter", "AAB");
  seen_in_v_hidden_in_h(&actor);

  exit_face_departs(&actor.cli, "gone away");
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(rows_in("#v", HISTORY_QUIT), 1);
  assert_int_equal(rows_in("#h", HISTORY_QUIT), 0);
  assert_int_equal(nrows, 1);
  quit_line = line_with("quitter!", " QUIT :gone away", 0);
  assert_string_equal(rows[0].msgid, id_of(quit_line));
}

/** A user of ours changes nick (set_nick_name(), the NICK rows' loop):
 * a row in #v under the id its members were shown, none in #h. */
static void nick_row_only_where_the_member_was_seen(void **state)
{
  char oldnick[] = "before", newnick[] = "after";
  char *parv[] = { oldnick, newnick, NULL };
  const char *nick_line;

  user_init(&actor, &me, "before", "AAB");
  seen_in_v_hidden_in_h(&actor);

  assert_int_equal(set_nick_name(&actor.cli, &actor.cli, newnick, 2, parv, 0), 0);
  sendcmdto_reset_s2s_overrides();

  assert_string_equal(cli_name(&actor.cli), "after");
  assert_int_equal(rows_in("#v", HISTORY_NICK), 1);
  assert_int_equal(rows_in("#h", HISTORY_NICK), 0);
  assert_int_equal(nrows, 1);
  nick_line = line_with("before!", " NICK :after", 0);
  assert_string_equal(rows[0].msgid, id_of(nick_line));
}

/** Another server's user changes nick, its line tagged: the same -- the
 * row in #v, where a member of ours saw it, under the line's id; none in
 * #h, where this server holds it hidden. */
static void remote_nick_row_only_where_the_member_was_seen(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  char oldnick[] = "before", newnick[] = "after", ts[] = "1700000100";
  char *parv[] = { oldnick, newnick, ts, NULL };
  char event[16], t7[8];

  user_init(&actor, &peer, "before", "AAB");
  seen_in_v_hidden_in_h(&actor);
  inttobase64_64(t7, now, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  strcpy(cli_s2s_msgid(&peer), event);
  cli_s2s_time_ms(&peer) = now;
  sendcmdto_set_inbound_link(&peer);

  assert_int_equal(set_nick_name(&peer, &actor.cli, newnick, 3, parv, 0), 0);
  sendcmdto_reset_s2s_overrides();
  sendcmdto_set_inbound_link(NULL);
  cli_s2s_msgid(&peer)[0] = '\0';
  cli_s2s_time_ms(&peer) = 0;

  assert_int_equal(rows_in("#v", HISTORY_NICK), 1);
  assert_int_equal(rows_in("#h", HISTORY_NICK), 0);
  assert_int_equal(nrows, 1);
  assert_string_equal(rows[0].msgid, event);
}

/* ------------------------------------------------------------------ */
/* A KICK of a hidden member: its device here is told (H9)             */
/* ------------------------------------------------------------------ */

/** How many KICK lines were made for @a to alone (a one-client send). */
static int kicks_made_for(struct fake_client *to)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (line_to[i] == &to->cli && strstr(lines[i], " KICK #c "))
      n++;
  return n;
}

/** How many KICK lines for clients were made in all (not the relay's). */
static int kicks_made(void)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (strstr(lines[i], " KICK #c "))
      n++;
  return n;
}

/** An op of ours kicks hid1, another server's user still hidden in #c,
 * whose session has a device here.  The device is told, with the kicker
 * (shown the hidden member's JOIN first); the channel, which never saw
 * the member, is told nothing -- no line is made for the watcher -- and
 * no row is stored. */
static void kick_of_a_hidden_member_tells_its_device(void **state)
{
  struct Membership *hm, *dm, *om;
  struct Channel *c = clearmode_world(&hm, &dm);
  char chname[] = "#c", nick[] = "hiddennick", why[] = "out";
  char *parv[] = { "op", chname, nick, why, NULL };
  int i, joins = 0;

  user_init(&actor, &me, "op", "AAB");
  om = join(c, &actor, CHFL_CHANOP);
  om->oplevel = hm->oplevel = MAXOPLEVEL;
  store_on = 1;

  m_kick(&actor.cli, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_int_equal(kicks_made_for(&dev), 1);
  assert_int_equal(kicks_made_for(&actor), 1);
  assert_int_equal(kicks_made_for(&watcher), 0);
  assert_int_equal(kicks_made(), 2);              /* and no line for the channel */
  for (i = 0; i < nlines; i++)
    if (strstr(lines[i], "hiddennick!") && strstr(lines[i], " JOIN #c")) {
      assert_ptr_equal(line_to[i], &actor.cli);
      joins++;
    }
  assert_int_equal(joins, 1);
  assert_non_null(line_with("ABAAB K #c ACAAC :out", "", 0));   /* the relay */
  assert_int_equal(nrows, 0);
  assert_true(IsZombie(hm));
}

/** The same KICK arriving from the member's server, by an op there: the
 * device here is told, the channel nothing, and no row is stored. */
static void relayed_kick_of_a_hidden_member_tells_its_device(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct Membership *hm, *dm, *om;
  struct Channel *c = clearmode_world(&hm, &dm);
  char chname[] = "#c", numeric[] = "ACAAC", why[] = "out";
  char *parv[] = { "remoteop", chname, numeric, why, NULL };
  char event[16], t7[8];
  int i;

  user_init(&actor, &peer, "remoteop", "AAB");
  om = join(c, &actor, CHFL_CHANOP);
  om->oplevel = hm->oplevel = MAXOPLEVEL;
  /* ms_kick finds its victim by numeric */
  SetServerYXX(&peer, &peer, "AC]]]");
  SetRemoteNumNick(&hid1.cli, numeric);
  /* the device takes tags: its KICK shows the id it was sent under */
  CapSet(cli_active(&dev.cli), CAP_MSGTAGS);
  CapSet(cli_active_own(&dev.cli), CAP_MSGTAGS);
  store_on = 1;
  inttobase64_64(t7, now, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  strcpy(cli_s2s_msgid(&peer), event);
  cli_s2s_time_ms(&peer) = now;
  sendcmdto_set_inbound_link(&peer);

  ms_kick(&peer, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();
  sendcmdto_set_inbound_link(NULL);
  cli_s2s_msgid(&peer)[0] = '\0';
  cli_s2s_time_ms(&peer) = 0;

  assert_int_equal(kicks_made_for(&dev), 1);
  assert_int_equal(kicks_made_for(&watcher), 0);
  assert_int_equal(kicks_made(), 1);              /* and no line for the channel */
  for (i = 0; i < nlines; i++)
    if (line_to[i] == &dev.cli && strstr(lines[i], " KICK #c ")) {
      assert_non_null(strstr(lines[i], "remoteop!"));
      assert_non_null(strstr(lines[i], " KICK #c hiddennick :out"));
      assert_string_equal(id_of(lines[i]), event);
    }
  assert_int_equal(nrows, 0);
  /* its own server's KICK: the member is gone here, not a zombie */
  assert_null(find_member_link(c, &hid1.cli));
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
  const char *bounce;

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
  /* The bounce back to the device's server deops the PRIMARY: that
   * server skips a change aimed at a device's alias membership, and the
   * status it has to lose is the one it judged the device by. */
  bounce = any_line("AB M #m -mo ");
  assert_non_null(bounce);
  assert_non_null(strstr(bounce, " -mo ACAAP "));
  assert_null(any_line("ACAAD"));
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

/** A server's MODE for a user whose nick is another user's numeric is for
 * the holder of the nick: set_user_mode() gets that user's own numeric. */
static void user_mode_names_the_holder_of_the_nick(void **state)
{
  char nick[] = "ACAAB", modes[] = "+i";
  char *parv[] = { "", nick, modes, NULL };

  user_init(&prim, &peer, nick, "AAP");
  user_init(&actor, &peer, "other", "AAB");

  umode_target[0] = '\0';
  ms_mode(&peer, &peer, 3, parv);
  assert_string_equal(umode_target, "ACAAP");
  ircd_strncpy(umode_target, "none", sizeof(umode_target));
}

/** The op-level a server gives with +o is kept when it is one; any other
 * value counts as none given (65537 was kept as 1). */
static void server_op_level_out_of_range_is_none(void **state)
{
  static const struct { const char *arg; int level; } rows[] = {
    { "ACAAB:010", 10 }, { "ACAAB:65537", MAXOPLEVEL },
    { "ACAAB:-1", MAXOPLEVEL }, { "ACAAB:1x", MAXOPLEVEL },
  };
  size_t i;

  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    struct Channel *c = chan_new("#m", 0, 0);
    char chname[] = "#m", modes[] = "+o", arg[16];
    char *parv[] = { "", chname, modes, arg, NULL };
    struct Membership *m;

    strcpy(arg, rows[i].arg);
    user_init(&actor, &peer, "user", "AAB");
    SetServerYXX(&peer, &peer, "AC]]]");
    SetRemoteNumNick(&actor.cli, "ACAAB");
    join(c, &watcher, 0);
    m = join(c, &actor, 0);
    ms_mode(&peer, &peer, 4, parv);
    sendcmdto_reset_s2s_overrides();
    assert_true(IsChanOp(m));
    assert_int_equal(OpLevel(m), rows[i].level);
    setup(state);
  }
}

/** A KICK from another server's device ("user", ACAAD, its primary
 * ACAAP on that server too) of a voiced member of ours in #k, as it
 * arrives (ms_kick()): the primary's membership has @a pstatus, the
 * device's own alias membership @a dstatus. */
static struct Channel *remote_device_kick(unsigned int pstatus,
                                          unsigned int dstatus)
{
  struct Channel *k = chan_new("#k", 0, 0);
  char chname[] = "#k", numeric[] = "ABAAV", reason[] = "bye";
  char *parv[] = { "user", chname, numeric, reason, NULL };

  join(k, &watcher, 0);
  user_init(&victim, &me, "victim", "AAV");
  /* ms_kick finds its victim by numeric */
  SetServerYXX(&me, &me, "AB]]]");
  SetRemoteNumNick(&victim.cli, numeric);
  join(k, &victim, CHFL_VOICE);
  user_init(&prim, &peer, "user", "AAP");
  user_init(&actor, &peer, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(k, &prim, pstatus);
  join(k, &actor, CHFL_ALIAS | dstatus);

  ms_kick(&peer, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();
  return k;
}

/** The device's alias membership still says op, its primary's does not:
 * the KICK is bounced (#305).  The victim stays, its JOIN goes back to
 * the link, nobody here is told of a KICK, and the bounce that gives the
 * victim its voice back deops the PRIMARY, not the device. */
static void remote_device_kick_stale_op_bounced(void **state)
{
  struct Channel *k = remote_device_kick(0, CHFL_CHANOP);
  struct Membership *vm = find_member_link(k, &victim.cli);
  const char *bounce;

  assert_non_null(vm);
  assert_false(IsZombie(vm));
  assert_true(HasVoice(vm));
  assert_non_null(any_line("ABAAV J #k"));
  assert_null(any_line(" KICK #k"));
  bounce = any_line("AB M #k ");
  assert_non_null(bounce);
  assert_non_null(strstr(bounce, " -o+v ACAAP ABAAV "));
  assert_null(any_line("ACAAD"));
}

/** The primary is op, the device's alias membership is not: the KICK is
 * applied -- the channel is told, the victim is gone, nothing is
 * bounced. */
static void remote_device_kick_by_primary_op(void **state)
{
  struct Channel *k = remote_device_kick(CHFL_CHANOP, 0);

  assert_null(find_member_link(k, &victim.cli));
  assert_non_null(any_line(" KICK #k victim :bye"));
  assert_null(any_line("ABAAV J #k"));
  assert_null(any_line("AB M #k "));
}

/** Another server's device that is not a member here -- the mirror left
 * it out (+Z was set here while a plaintext device attached there) --
 * and its primary, ours, an op.  Its MODE is bounced, since it has no
 * status here; but the primary's status is not the reason, so the
 * primary keeps its op: the bounce's deop names the device, which its
 * own server skips, and nothing names the primary. */
static void remote_device_not_a_member_here_bounce_spares_an_op_primary(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };
  struct Membership *pm;
  const char *bounce;

  join(c, &watcher, 0);
  user_init(&prim, &me, "user", "AAP");
  user_init(&actor, &peer, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  pm = join(c, &prim, CHFL_CHANOP);

  ms_mode(&peer, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_false(c->mode.mode & MODE_MODERATED);
  bounce = any_line("AB M #m -mo ");
  assert_non_null(bounce);
  assert_non_null(strstr(bounce, " -mo ACAAD "));
  assert_null(any_line("ABAAP"));
  assert_true(IsChanOp(pm));
}

/** The same device kicks a voiced member of ours: bounced, and the line
 * that gives the victim its voice back deops the device, not the op
 * primary. */
static void remote_device_not_a_member_here_kick_bounce_spares_an_op_primary(void **state)
{
  struct Channel *k = chan_new("#k", 0, 0);
  char chname[] = "#k", numeric[] = "ABAAV", reason[] = "bye";
  char *parv[] = { "user", chname, numeric, reason, NULL };
  struct Membership *pm;
  const char *bounce;

  join(k, &watcher, 0);
  user_init(&victim, &me, "victim", "AAV");
  SetServerYXX(&me, &me, "AB]]]");
  SetRemoteNumNick(&victim.cli, numeric);
  join(k, &victim, CHFL_VOICE);
  user_init(&prim, &me, "user", "AAP");
  user_init(&actor, &peer, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  pm = join(k, &prim, CHFL_CHANOP);

  ms_kick(&peer, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();

  assert_non_null(find_member_link(k, &victim.cli));
  bounce = any_line("AB M #k ");
  assert_non_null(bounce);
  assert_non_null(strstr(bounce, " -o+v ACAAD ABAAV "));
  assert_null(any_line("ABAAP"));
  assert_true(IsChanOp(pm));
}

/** The bounce from end to end, each server's real code in turn.
 *
 * First we are the primary's server (AB): the primary, ours, is not an
 * op here; the device (ACAAD, on AC) still acts by a copy of the
 * primary's op that its server has, and its MODE +m arrives.  The bounce
 * we send back is kept.
 *
 * Then we are the device's server (AC), where the primary's copy is op
 * and the mode is set.  A deop naming the device, as a server one
 * release older sends it, takes the mode back and changes no status: a
 * change aimed at an alias membership is skipped, so this server would go
 * on judging the device by the primary's stale op.  The line the first
 * half made takes that op away, and the primary's devices are brought
 * along. */
static void bounced_deop_of_the_primary_is_applied_here(void **state)
{
  struct Channel *c = chan_new("#m", 0, 0);
  char chname[] = "#m", modes[] = "+m";
  char *parv[] = { "", chname, modes, NULL };
  char old_modes[] = "-mo", old_num[] = "ACAAD", old_ts[] = "1700000000";
  char *old_form[] = { "", chname, old_modes, old_num, old_ts, NULL };
  char line[256], *tok[8];
  const char *bounce;
  struct Membership *pm, *dm;
  int n = 0;

  /* The primary's server. */
  join(c, &watcher, 0);
  user_init(&prim, &me, "user", "AAP");
  user_init(&actor, &peer, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(c, &prim, 0);
  join(c, &actor, CHFL_ALIAS | CHFL_CHANOP);

  ms_mode(&peer, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_false(c->mode.mode & MODE_MODERATED);
  bounce = any_line("AB M #m ");
  assert_non_null(bounce);
  ircd_strncpy(line, bounce, sizeof(line));
  for (tok[n] = strtok(line, " "); tok[n] && n < 7; tok[++n] = strtok(NULL, " "))
    ;
  assert_int_equal(n, 6);           /* AB M #m -mo <numeric> <ts> */

  /* The device's server: the same two servers from the other end, the
   * same users under the same numerics. */
  memset(channels, 0, sizeof(channels));
  memset(users, 0, sizeof(users));
  SetServerYXX(&me, &me, "AC]]]");
  SetServerYXX(&peer, &peer, "AB]]]");
  c = chan_new("#m", MODE_MODERATED, 0);
  user_init(&watcher, &me, "watcher", "AAA");
  join(c, &watcher, 0);
  user_init(&prim, &peer, "user", "AAP");
  SetRemoteNumNick(&prim.cli, "ABAAP");
  user_init(&actor, &me, "user", "AAD");
  SetRemoteNumNick(&actor.cli, "ACAAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  pm = join(c, &prim, CHFL_CHANOP);
  dm = join(c, &actor, CHFL_ALIAS | CHFL_CHANOP);

  ms_mode(&peer, &peer, 5, old_form);
  sendcmdto_reset_s2s_overrides();
  assert_false(c->mode.mode & MODE_MODERATED);
  assert_true(IsChanOp(pm));
  assert_true(IsChanOp(dm));
  assert_int_equal(alias_syncs, 0);

  c->mode.mode |= MODE_MODERATED;
  ms_mode(&peer, &peer, 5, tok + 1);
  sendcmdto_reset_s2s_overrides();
  assert_false(c->mode.mode & MODE_MODERATED);
  assert_false(IsChanOp(pm));
  assert_int_equal(alias_syncs, 1);
  assert_ptr_equal(alias_sync_for, &prim.cli);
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

/** A device kicks its session's own nick, which is a channel service
 * (+k): that is its primary kicking itself, not somebody kicking a
 * service, so it is not refused as one. */
static void device_kick_of_own_service_nick(void **state)
{
  struct Channel *k = chan_new("#k", 0, 0);
  char chname[] = "#k", nick[] = "user", reason[] = "bye";
  char *parv[] = { "user", chname, nick, reason, NULL };
  struct Membership *pm;

  join(k, &watcher, 0);
  device_in(k, CHFL_CHANOP, CHFL_CHANOP);
  SetChannelService(&prim.cli);
  pm = find_member_link(k, &prim.cli);
  pm->oplevel = MAXOPLEVEL;

  m_kick(&actor.cli, &actor.cli, 4, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_non_null(any_line(" KICK #k user :bye"));
  assert_true(IsZombie(pm));
}

/** A device whose "primary" is itself a device (what a refused demote
 * leaves behind): that one's membership is an alias membership with a
 * status nothing keeps current, so it is no status to act by. */
static void device_of_a_device_has_no_status(void **state)
{
  struct Channel *t = chan_new("#t", MODE_TOPICLIMIT, 0);
  char chname[] = "#t", topic[] = "new topic";
  char *parv[] = { "", chname, topic, NULL };

  join(t, &watcher, 0);
  user_init(&prim, &me, "user", "AAP");
  SetFlag(&prim.cli, FLAG_BOUNCER_ALIAS);
  user_init(&actor, &me, "user", "AAD");
  SetFlag(&actor.cli, FLAG_BOUNCER_ALIAS);
  actor.user.alias_primary = &prim.cli;
  join(t, &prim, CHFL_ALIAS | CHFL_CHANOP);
  join(t, &actor, CHFL_ALIAS | CHFL_CHANOP);

  m_topic(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CHANOPRIVSNEEDED);
  assert_string_equal(t->topic, "");
}

/* ------------------------------------------------------------------ */
/* INVITE and CPRIVMSG to a user who silences the sender (#227)        */
/* ------------------------------------------------------------------ */

static char away_text[] = "gone fishing";

/** @a owner silences @a mask: a real entry of its SILENCE list, matched
 * by the real find_ban(). */
static void silences(struct fake_client *owner, const char *mask)
{
  struct Ban *ban = make_ban(mask);

  assert_non_null(ban);
  ban->next = owner->user.silence;
  owner->user.silence = ban;
}

/** How often the sender was answered @a numeric. */
static int replied(int numeric)
{
  int i, n = 0;

  for (i = 0; i < nreplies; i++)
    if (replies[i] == numeric)
      n++;
  return n;
}

/** #i (+i) with the watcher, an op of ours ("op") and, not in it, the
 * user "victim", ours and away. */
static struct Channel *invite_world(void)
{
  struct Channel *c = chan_new("#i", MODE_INVITEONLY, 0);

  join(c, &watcher, 0);
  user_init(&actor, &me, "op", "AAB");
  join(c, &actor, CHFL_CHANOP);
  user_init(&victim, &me, "victim", "AAV");
  victim.user.away = away_text;
  return c;
}

static void invite_victim(void)
{
  char nick[] = "victim", chname[] = "#i";
  char *parv[] = { "", nick, chname, NULL };

  m_invite(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();
}

/* An INVITE that goes out: RPL_INVITING and RPL_AWAY, the invitee's
 * line, and the invite on its list. */
static void invite_delivered(void **state)
{
  invite_world();

  invite_victim();

  assert_int_equal(nreplies, 2);
  assert_int_equal(replies[0], RPL_INVITING);
  assert_int_equal(replies[1], RPL_AWAY);
  assert_non_null(any_line(" INVITE victim #i"));
  assert_non_null(victim.user.invited);
}

/* The same INVITE to a user who silences the inviter: answered the same
 * way, and nothing reaches the invitee -- no line, no invite. */
static void invite_silenced_is_answered_as_one_that_went_out(void **state)
{
  invite_world();
  silences(&victim, "op!*@*");

  invite_victim();

  assert_int_equal(nreplies, 2);
  assert_int_equal(replies[0], RPL_INVITING);
  assert_int_equal(replies[1], RPL_AWAY);
  assert_null(any_line(" INVITE victim"));
  assert_null(victim.user.invited);
}

/* A refusal that does not depend on SILENCE comes first and alone: a
 * silenced inviter that +D refuses is told +D, not answered as invited. */
static void invite_refused_before_silence(void **state)
{
  invite_world();
  silences(&victim, "op!*@*");
  SetPrivDeaf(&victim.cli);

  invite_victim();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_PRIVDEAF);
  assert_null(any_line(" INVITE victim"));
}

/** #i with a device of ours ("user", real host phone.example) whose
 * primary, another server's (real host home.example), is op there; both
 * show the same host.  The user "victim" is ours and not in it. */
static void device_invite_world(void)
{
  struct Channel *c = chan_new("#i", MODE_INVITEONLY, 0);

  join(c, &watcher, 0);
  device_in(c, CHFL_CHANOP, 0);
  strcpy(prim.user.realhost, "home.example");
  strcpy(actor.user.realhost, "phone.example");
  user_init(&victim, &me, "victim", "AAV");
}

/* A device's INVITE is matched against the invitee's SILENCE list as its
 * primary, by the real find_ban(): a mask on the address the primary
 * connects from silences the device too. */
static void invite_from_a_device_is_matched_as_its_primary(void **state)
{
  device_invite_world();
  silences(&victim, "*!*@home.example");

  invite_victim();

  assert_int_equal(replied(RPL_INVITING), 1);
  assert_null(any_line(" INVITE victim"));
  assert_null(victim.user.invited);
}

/* A mask on the device's own address, which nobody else ever sees,
 * silences nobody: the INVITE goes out. */
static void invite_from_a_device_is_not_matched_by_its_own_address(void **state)
{
  device_invite_world();
  silences(&victim, "*!*@phone.example");

  invite_victim();

  assert_int_equal(replied(RPL_INVITING), 1);
  assert_non_null(any_line(" INVITE victim #i"));
  assert_non_null(victim.user.invited);
}

/** #c with a voiced user of ours ("op") and "victim", ours, away. */
static void whisper_world(void)
{
  struct Channel *c = chan_new("#c", 0, 0);

  user_init(&actor, &me, "op", "AAB");
  join(c, &actor, CHFL_VOICE);
  user_init(&victim, &me, "victim", "AAV");
  join(c, &victim, 0);
  victim.user.away = away_text;
}

/* A CPRIVMSG that is delivered: RPL_AWAY and the target's line.  One to
 * a target who silences the sender: RPL_AWAY all the same, and no line.
 * A CNOTICE has no RPL_AWAY either way. */
static void cprivmsg_silenced_is_answered_as_delivered(void **state)
{
  whisper_world();

  whisper(&actor.cli, "victim", "#c", "psst", 0);
  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], RPL_AWAY);
  assert_non_null(any_line(" :psst"));

  nreplies = nlines = 0;
  silences(&victim, "op!*@*");
  whisper(&actor.cli, "victim", "#c", "psst", 0);
  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], RPL_AWAY);
  assert_null(any_line(" :psst"));

  nreplies = nlines = 0;
  whisper(&actor.cli, "victim", "#c", "psst", 1);
  assert_int_equal(nreplies, 0);
  assert_null(any_line(" :psst"));
}

/* +D refuses a CPRIVMSG before SILENCE is asked: the silenced sender
 * is told +D, as an unsilenced one is. */
static void cprivmsg_refused_before_silence(void **state)
{
  whisper_world();
  silences(&victim, "op!*@*");
  SetPrivDeaf(&victim.cli);

  whisper(&actor.cli, "victim", "#c", "psst", 0);

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_PRIVDEAF);
  assert_null(any_line(" :psst"));
}

/* ------------------------------------------------------------------ */
/* A line for the channel's ops reaches a device by its primary's status */
/* ------------------------------------------------------------------ */

/** How many lines were made with @a needle in them. */
static int lines_having(const char *needle)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (strstr(lines[i], needle))
      n++;
  return n;
}

/** #w with the watcher (no status), another server's primary and its
 * device here, which takes server-time: the tagged copy of a channel
 * line is made only when the device is one of its readers.  Returns the
 * device's membership. */
static struct Membership *ops_line_world(struct Channel **w,
                                         unsigned int pstatus,
                                         unsigned int dstatus)
{
  *w = chan_new("#w", 0, 0);
  join(*w, &watcher, 0);
  device_in(*w, pstatus, dstatus);
  CapSet(cli_active(&actor.cli), CAP_SERVERTIME);
  CapSet(cli_active_own(&actor.cli), CAP_SERVERTIME);
  return find_member_link(*w, &actor.cli);
}

/** The device's alias membership still says op (or voice), its
 * primary's does not: a line for the ops, halfops or voices skips the
 * device, in the WALLCHOPS filter and in a local send. */
static void ops_line_skips_a_device_with_a_stale_op(void **state)
{
  struct Channel *w;
  struct Membership *dm = ops_line_world(&w, 0, CHFL_CHANOP | CHFL_VOICE);

  assert_true(channel_member_skipped(&watcher.cli, dm, SKIP_NONOPS));
  assert_true(channel_member_skipped(&watcher.cli, dm, SKIP_NONHOPS));
  assert_true(channel_member_skipped(&watcher.cli, dm, SKIP_NONVOICES));
  assert_false(channel_member_skipped(&watcher.cli, dm, 0));

  sendcmdto_channel_butserv_butone(&watcher.cli, CMD_NOTICE, w, &watcher.cli,
                                   SKIP_NONOPS, "%H :%s", w, "ops only");
  assert_int_equal(lines_having(" NOTICE #w :ops only"), 1);   /* the plain one */
  assert_null(any_line("@time="));
}

/** The primary is op and the device's alias membership is not (yet):
 * the device gets the line; with a voiced primary, the voices' line and
 * not the ops'. */
static void ops_line_reaches_a_device_by_its_primarys_op(void **state)
{
  struct Channel *w;
  struct Membership *dm = ops_line_world(&w, CHFL_CHANOP, 0);
  struct Membership *pm = find_member_link(w, &prim.cli);

  assert_false(channel_member_skipped(&watcher.cli, dm, SKIP_NONOPS));
  assert_false(channel_member_skipped(&watcher.cli, dm, SKIP_NONHOPS));
  assert_false(channel_member_skipped(&watcher.cli, dm, SKIP_NONVOICES));

  sendcmdto_channel_butserv_butone(&watcher.cli, CMD_NOTICE, w, &watcher.cli,
                                   SKIP_NONOPS, "%H :%s", w, "ops only");
  assert_int_equal(lines_having(" NOTICE #w :ops only"), 2);   /* and the device's */
  assert_non_null(any_line("@time="));

  pm->status = CHFL_VOICE;
  assert_true(channel_member_skipped(&watcher.cli, dm, SKIP_NONOPS));
  assert_true(channel_member_skipped(&watcher.cli, dm, SKIP_NONHOPS));
  assert_false(channel_member_skipped(&watcher.cli, dm, SKIP_NONVOICES));
}

/* ------------------------------------------------------------------ */
/* +Z and a session's plaintext devices (#165)                          */
/* ------------------------------------------------------------------ */

static struct fake_client tdev, rdev;

/** A member through the real add_user_to_channel(): the lists are linked
 * both ways and the channel's counts move, as a removal needs. */
static struct Membership *really_join(struct Channel *ch,
                                      struct fake_client *f,
                                      unsigned int status)
{
  add_user_to_channel(ch, &f->cli, status, 0);
  return find_member_link(ch, &f->cli);
}

/** @a f, a device of the session whose primary is prim, on @a server,
 * on TLS or not. */
static void session_device(struct fake_client *f, struct Client *server,
                           const char *yxx, int tls)
{
  user_init(f, server, "user", yxx);
  SetFlag(&f->cli, FLAG_BOUNCER_ALIAS);
  f->user.alias_primary = &prim.cli;
  if (tls)
    SetFlag(&f->cli, FLAG_SSL);
}

/** A session of ours: its primary prim (TLS), a plaintext device dev and
 * a TLS device tdev here, and another server's plaintext device rdev.
 * The watcher is on TLS too. */
static void session_world(void)
{
  SetFlag(&watcher.cli, FLAG_SSL);
  user_init(&prim, &me, "user", "AAP");
  SetFlag(&prim.cli, FLAG_SSL);
  session_device(&dev, &me, "AAD", 0);
  session_device(&tdev, &me, "AAT", 1);
  session_device(&rdev, &peer, "AAR", 0);
}

/** How many lines were made for @a to alone with @a needle in them. */
static int lines_for(struct fake_client *to, const char *needle)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (line_to[i] == &to->cli && strstr(lines[i], needle))
      n++;
  return n;
}

/** MODE #z +Z by the session's primary, an op on TLS, with all of its
 * devices in the channel: the two plaintext devices leave it -- ours is
 * told by a PART under its own face and a NOTICE, the other server's is
 * told nothing here -- and the primary, its TLS device and the watcher
 * stay.  The device that left is not sent the MODE. */
static void plus_z_drops_a_plaintext_device_alone(void **state)
{
  struct Channel *z = chan_new("#z", 0, 0);
  char chname[] = "#z", modes[] = "+Z";
  char *parv[] = { "", chname, modes, NULL };

  session_world();
  really_join(z, &watcher, 0);
  really_join(z, &prim, CHFL_CHANOP);
  really_join(z, &dev, CHFL_ALIAS | CHFL_CHANOP);
  really_join(z, &tdev, CHFL_ALIAS | CHFL_CHANOP);
  really_join(z, &rdev, CHFL_ALIAS | CHFL_CHANOP);
  chmode_z = 1;

  m_mode(&prim.cli, &prim.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_true(z->mode.exmode & EXMODE_SSLONLY);
  assert_null(find_member_link(z, &dev.cli));
  assert_null(find_member_link(z, &rdev.cli));
  assert_non_null(find_member_link(z, &prim.cli));
  assert_non_null(find_member_link(z, &tdev.cli));
  assert_non_null(find_member_link(z, &watcher.cli));
  assert_int_equal(z->users, 2);
  assert_int_equal(z->aliases, 1);

  assert_int_equal(lines_for(&dev, "user!user@host.test PART #z :"), 1);
  assert_int_equal(lines_for(&dev, " NOTICE user :Left #z "), 1);
  assert_int_equal(lines_for(&dev, " MODE #z "), 0);
  /* nothing for the other server's device, and nothing on the wire but
   * the MODE itself */
  assert_int_equal(lines_having(" PART #z"), 1);
  assert_int_equal(lines_having(" P #z"), 0);
  assert_int_equal(lines_having(" L #z"), 0);
  assert_non_null(any_line("ABAAP M #z +Z"));
  /* the channel is told the MODE */
  assert_non_null(any_line("user!user@host.test MODE #z +Z"));
  /* and the log says which connection left which channel, and why: one
   * line, for our device */
  assert_int_equal(user_logs, 1);
  assert_non_null(strstr(user_log, "ABAAD"));
  assert_non_null(strstr(user_log, "#z"));
  assert_non_null(strstr(user_log, "+Z"));
}

/** A device that has just become one (a demoted face, another server's
 * client a BX C made a device) leaves each +Z channel it is in as a
 * plaintext device -- its primary a member there or not -- and no other
 * channel.  It stays only where the channel would not outlive its
 * removal: no member that is neither a device nor a zombie is left to
 * keep it. */
static void new_plaintext_device_leaves_its_plus_z_channels_only(void **state)
{
  struct Channel *z = chan_new("#z", 0, EXMODE_SSLONLY);
  struct Channel *p = chan_new("#p", 0, 0);
  struct Channel *o = chan_new("#o", 0, EXMODE_SSLONLY);
  struct Channel *e = chan_new("#e", 0, EXMODE_SSLONLY);

  session_world();
  really_join(z, &prim, 0);
  really_join(p, &prim, 0);
  really_join(z, &dev, CHFL_ALIAS);
  really_join(p, &dev, CHFL_ALIAS);
  /* +Z, and its primary not in it: it leaves this one too */
  really_join(o, &watcher, 0);
  really_join(o, &dev, CHFL_ALIAS);
  /* +Z, and nobody but a zombie beside it: the channel would go with it */
  really_join(e, &prim, CHFL_ZOMBIE);
  really_join(e, &dev, CHFL_ALIAS);
  really_join(z, &tdev, CHFL_ALIAS);

  sslonly_drop_device_memberships(&dev.cli);
  sslonly_drop_device_memberships(&tdev.cli);

  assert_null(find_member_link(z, &dev.cli));
  assert_non_null(find_member_link(p, &dev.cli));
  assert_null(find_member_link(o, &dev.cli));
  assert_non_null(find_member_link(e, &dev.cli));
  assert_non_null(find_member_link(e, &prim.cli));
  assert_non_null(find_member_link(z, &tdev.cli));
  assert_non_null(find_member_link(z, &prim.cli));
  assert_int_equal(lines_for(&dev, " PART #z :"), 1);
  assert_int_equal(lines_for(&dev, " PART #o :"), 1);
  assert_int_equal(lines_having(" PART #"), 2);
}

/** +Z takes every plaintext device out of the channel, whatever its
 * primary's membership on this server: a device whose primary is not in
 * the channel here (left in a `&` channel when its face moved, or filed
 * by a BX V + that crossed its primary's PART), and one whose primary is
 * a zombie here.  Either would otherwise stay in the +Z channel, reading
 * it. */
static void plus_z_drops_a_plaintext_device_whatever_its_primary(void **state)
{
  struct Channel *z = chan_new("#z", 0, 0);
  struct Channel *y = chan_new("#y", 0, 0);
  char zname[] = "#z", yname[] = "#y", modes[] = "+Z";
  char *zv[] = { "", zname, modes, NULL };
  char *yv[] = { "", yname, modes, NULL };

  session_world();
  /* #z: the device's primary is not a member */
  really_join(z, &watcher, CHFL_CHANOP);
  really_join(z, &dev, CHFL_ALIAS);
  really_join(z, &rdev, CHFL_ALIAS);
  /* #y: the device's primary is a zombie */
  really_join(y, &watcher, CHFL_CHANOP);
  really_join(y, &prim, CHFL_ZOMBIE);
  really_join(y, &dev, CHFL_ALIAS);
  really_join(y, &tdev, CHFL_ALIAS);
  chmode_z = 1;

  m_mode(&watcher.cli, &watcher.cli, 3, zv);
  sendcmdto_reset_s2s_overrides();
  m_mode(&watcher.cli, &watcher.cli, 3, yv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_true(z->mode.exmode & EXMODE_SSLONLY);
  assert_true(y->mode.exmode & EXMODE_SSLONLY);
  assert_null(find_member_link(z, &dev.cli));
  assert_null(find_member_link(z, &rdev.cli));
  assert_non_null(find_member_link(z, &watcher.cli));
  assert_null(find_member_link(y, &dev.cli));
  assert_non_null(find_member_link(y, &tdev.cli));   /* on TLS: stays */
  assert_non_null(find_member_link(y, &prim.cli));
  assert_non_null(find_member_link(y, &watcher.cli));
  assert_int_equal(lines_for(&dev, "user!user@host.test PART #z :"), 1);
  assert_int_equal(lines_for(&dev, "user!user@host.test PART #y :"), 1);
  assert_int_equal(lines_for(&dev, " NOTICE user :Left #"), 2);
}

/** Where no member that is neither a device nor a zombie is left, the
 * devices stay: taking the last of them out would destroy the channel
 * under the code that is setting its mode. */
static void plus_z_leaves_the_devices_of_a_channel_nobody_else_keeps(void **state)
{
  struct Channel *e = chan_new("#e", 0, 0);

  session_world();
  really_join(e, &prim, CHFL_ZOMBIE);
  really_join(e, &dev, CHFL_ALIAS);

  e->mode.exmode |= EXMODE_SSLONLY;
  sslonly_mode_changed(e, 0, NULL, 0);

  assert_non_null(find_member_link(e, &dev.cli));
  assert_non_null(find_member_link(e, &prim.cli));
  assert_int_equal(lines_having(" PART #e"), 0);
}

/** CHMODE_Z_STRICT and a plaintext device nobody can see: +Z is set, and
 * the device leaves as it does without the setting.  (The refusal named
 * "a non-SSL bouncer connection", which the op could do nothing about.) */
static void strict_plus_z_takes_a_hidden_plaintext_device_out(void **state)
{
  struct Channel *z = chan_new("#z", 0, 0);
  char chname[] = "#z", modes[] = "+Z";
  char *parv[] = { "", chname, modes, NULL };

  session_world();
  really_join(z, &watcher, 0);
  really_join(z, &prim, CHFL_CHANOP);
  really_join(z, &dev, CHFL_ALIAS | CHFL_CHANOP);
  chmode_z = z_strict = 1;
  assert_int_equal(z->nonsslusers, 0);

  m_mode(&prim.cli, &prim.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_true(z->mode.exmode & EXMODE_SSLONLY);
  assert_null(find_member_link(z, &dev.cli));
  assert_int_equal(lines_for(&dev, " PART #z :"), 1);
  assert_non_null(find_member_link(z, &prim.cli));
}

/** CHMODE_Z_STRICT and a plaintext member the channel sees: +Z is
 * refused, as before there were devices, and nobody leaves. */
static void strict_plus_z_refused_for_a_plaintext_member(void **state)
{
  struct Channel *z = chan_new("#z", 0, 0);
  char chname[] = "#z", modes[] = "+Z";
  char *parv[] = { "", chname, modes, NULL };

  session_world();
  user_init(&actor, &me, "plain", "AAB");
  really_join(z, &watcher, 0);
  really_join(z, &prim, CHFL_CHANOP);
  really_join(z, &dev, CHFL_ALIAS | CHFL_CHANOP);
  really_join(z, &actor, 0);
  chmode_z = z_strict = 1;
  assert_int_equal(z->nonsslusers, 1);

  m_mode(&prim.cli, &prim.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_CANNOTCHANGECHANMODE);
  assert_false(z->mode.exmode & EXMODE_SSLONLY);
  assert_non_null(find_member_link(z, &dev.cli));
  assert_non_null(find_member_link(z, &actor.cli));
  assert_int_equal(lines_having(" PART #z"), 0);
}

/** #z, +Z, with the watcher and the session's primary (an op, on TLS)
 * in it under a JOIN made long ago; its plaintext devices, ours and the
 * other server's, are out, and the mirror would file both. */
static struct Channel *minus_z_world(struct Membership **pm)
{
  struct Channel *z = chan_new("#z", 0, EXMODE_SSLONLY);

  session_world();
  really_join(z, &watcher, 0);
  *pm = really_join(z, &prim, CHFL_CHANOP);
  strcpy((*pm)->join_msgid, "ABAAAZp6]R57AB");
  (*pm)->join_tv.tv_sec = 1794500000;
  /* from here on (the two JOINs above asked the mirror too) */
  mirror_primary = &prim.cli;
  mirror_devs[0] = &dev.cli;
  mirror_devs[1] = &rdev.cli;
  mirror_calls = mirror_quiet_calls = 0;
  chmode_z = 1;
  return z;
}

/** MODE #z -Z: the devices the +Z kept out are members again, filed by
 * the mirror, which is asked to tell nobody.  Our device is told by a
 * JOIN of its own: its id made from the MODE's, the channel and the
 * device, its time 1 ms before the MODE's -- not the primary's JOIN,
 * which the device was sent once already and has been PARTed since.  The
 * other server's device is told nothing here.  Its membership keeps the
 * copy of the primary's JOIN, for replay. */
static void minus_z_returns_a_device_under_a_join_of_its_own(void **state)
{
  struct Membership *pm, *dm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", modes[] = "-Z";
  char *parv[] = { "", chname, modes, NULL };
  const char *mode_line;

  m_mode(&prim.cli, &prim.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_false(z->mode.exmode & EXMODE_SSLONLY);
  dm = find_member_link(z, &dev.cli);
  assert_non_null(dm);
  assert_true(IsMemberAlias(dm));
  assert_non_null(find_member_link(z, &rdev.cli));
  /* once for each member that is no device, quiet every time */
  assert_int_equal(mirror_calls, 2);
  assert_int_equal(mirror_quiet_calls, 2);
  assert_int_equal(echo_quiet, 0);

  mode_line = line_with(" MODE #z ", "-Z", 0);
  assert_non_null(mode_line);
  assert_int_equal(nechoes, 1);
  assert_ptr_equal(echoes[0].to, &dev.cli);
  assert_ptr_equal(echoes[0].chan, z);
  assert_string_equal(echoes[0].msgid, derived(id_of(mode_line), "#z", &dev));
  assert_string_not_equal(echoes[0].msgid, pm->join_msgid);
  assert_true(echoes[0].ms + 1 == ms_of(mode_line));
  assert_string_equal(dm->join_msgid, pm->join_msgid);
  /* one log line, for our device's return */
  assert_int_equal(user_logs, 1);
  assert_non_null(strstr(user_log, "ABAAD"));
  assert_non_null(strstr(user_log, "#z"));
}

/** With FEAT_MSGID off the JOIN has no id and the clock's time. */
static void minus_z_msgid_off_returns_a_device_unnamed(void **state)
{
  struct Membership *pm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", modes[] = "-Z";
  char *parv[] = { "", chname, modes, NULL };

  msgid_off = 1;
  m_mode(&prim.cli, &prim.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_non_null(find_member_link(z, &dev.cli));
  assert_int_equal(nechoes, 1);
  assert_string_equal(echoes[0].msgid, "");
  assert_true(echoes[0].ms == 0);
}

/** A MODE -Z from another server, its line tagged: the JOIN is named
 * after the line's id and comes 1 ms before the line's time. */
static void minus_z_from_a_server_names_the_join_after_its_line(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct Membership *pm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", modes[] = "-Z";
  char *parv[] = { "", chname, modes, NULL };
  char event[16], t7[8];

  user_init(&actor, &peer, "remoteop", "AAB");
  really_join(z, &actor, CHFL_CHANOP);
  SetFlag(&actor.cli, FLAG_SSL);
  inttobase64_64(t7, now, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  strcpy(cli_s2s_msgid(&peer), event);
  cli_s2s_time_ms(&peer) = now;
  sendcmdto_set_inbound_link(&peer);

  ms_mode(&peer, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();
  sendcmdto_set_inbound_link(NULL);
  cli_s2s_msgid(&peer)[0] = '\0';
  cli_s2s_time_ms(&peer) = 0;

  assert_false(z->mode.exmode & EXMODE_SSLONLY);
  assert_non_null(find_member_link(z, &dev.cli));
  assert_int_equal(nechoes, 1);
  assert_ptr_equal(echoes[0].to, &dev.cli);
  assert_string_equal(echoes[0].msgid, derived(event, "#z", &dev));
  assert_true(echoes[0].ms == now - 1);
}

/** CLEARMODE #z Z does not go through mode_parse(): the devices return
 * all the same, each JOIN named after the CLEARMODE's event -- here an
 * oper's, whose event id is minted for this server's lines -- and 1 ms
 * before it. */
static void clearmode_z_returns_the_devices(void **state)
{
  struct Membership *pm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", control[] = "Z";
  char *parv[] = { "", chname, control, NULL };
  char event[16];

  user_init(&actor, &me, "oper", "AAB");
  SetFlag(&actor.cli, FLAG_OPER);
  SetPriv(&actor.cli, PRIV_OPMODE);
  ircd_strncpy(event, generate_msgid_ahead(), sizeof(event));

  mo_clearmode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_int_equal(nreplies, 0);
  assert_false(z->mode.exmode & EXMODE_SSLONLY);
  assert_non_null(find_member_link(z, &dev.cli));
  assert_non_null(find_member_link(z, &rdev.cli));
  assert_int_equal(mirror_calls, 2);
  assert_int_equal(mirror_quiet_calls, 2);
  assert_int_equal(nechoes, 1);
  assert_ptr_equal(echoes[0].to, &dev.cli);
  assert_string_equal(echoes[0].msgid, derived(event, "#z", &dev));
  assert_true(echoes[0].ms + 1 == msgid_decode_time_ms(event));
  /* the CLEARMODE's own line follows, 1 ms later */
  assert_true(echoes[0].ms + 1 == ms_of(line_with(" MODE #z ", "", 0)));
}

/** A tagged CLEARMODE from another server: the JOIN is named after the
 * line's id and comes 1 ms before the line's time. */
static void clearmode_z_tagged_names_the_join_after_its_line(void **state)
{
  uint64_t now = hlc_wall_clock_ms();
  struct Membership *pm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", control[] = "Z";
  char *parv[] = { "", chname, control, NULL };
  char event[16], t7[8];

  inttobase64_64(t7, now, 7);
  snprintf(event, sizeof(event), "ACAAB%sAB", t7);
  strcpy(cli_s2s_msgid(&peer), event);
  cli_s2s_time_ms(&peer) = now;
  sendcmdto_set_inbound_link(&peer);
  ms_clearmode(&peer, &peer, 3, parv);
  sendcmdto_reset_s2s_overrides();
  sendcmdto_set_inbound_link(NULL);
  cli_s2s_msgid(&peer)[0] = '\0';
  cli_s2s_time_ms(&peer) = 0;

  assert_false(z->mode.exmode & EXMODE_SSLONLY);
  assert_int_equal(nechoes, 1);
  assert_string_equal(echoes[0].msgid, derived(event, "#z", &dev));
  assert_true(echoes[0].ms == now - 1);
}

/** CLEARMODE #z Z tells the channel the letter it took: Z is an extended
 * mode, whose bit is the one +t has among the plain modes, and the line
 * said -t. */
static void clearmode_z_says_the_letter_it_took(void **state)
{
  struct Membership *pm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", control[] = "Z";
  char *parv[] = { "", chname, control, NULL };

  user_init(&actor, &me, "oper", "AAB");
  SetFlag(&actor.cli, FLAG_OPER);
  SetPriv(&actor.cli, PRIV_OPMODE);

  mo_clearmode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_false(z->mode.exmode & EXMODE_SSLONLY);
  assert_non_null(line_with(" MODE #z -Z", "", 0));
  assert_null(any_line(" MODE #z -t"));
}

/** #q, +NQ, with the watcher in it, and an oper who may CLEARMODE. */
static struct Channel *plus_nq_world(void)
{
  struct Channel *q = chan_new("#q", 0,
                               EXMODE_NONOTICES | EXMODE_NOQUITPARTS);

  join(q, &watcher, 0);
  user_init(&actor, &me, "oper", "AAB");
  SetFlag(&actor.cli, FLAG_OPER);
  SetPriv(&actor.cli, PRIV_OPMODE);
  return q;
}

/** CLEARMODE #q Q takes +Q and says so, to the channel and to the other
 * servers.  Its row in the table carried +N's flag: it took +N, said -N,
 * left +Q, which no CLEARMODE could take, and was sent on as "NQ" (the
 * line names every row whose flag went, and two rows had that one). */
static void clearmode_q_takes_q_and_leaves_n(void **state)
{
  struct Channel *q = plus_nq_world();
  char chname[] = "#q", control[] = "Q";
  char *parv[] = { "", chname, control, NULL };

  mo_clearmode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_false(q->mode.exmode & EXMODE_NOQUITPARTS);
  assert_true(q->mode.exmode & EXMODE_NONOTICES);
  assert_non_null(line_with(" MODE #q -Q", "", 0));
  assert_null(any_line(" MODE #q -N"));
  assert_non_null(any_line("ABAAB CM #q Q"));
  assert_null(any_line(" CM #q N"));
}

/** ... and CLEARMODE #q N takes +N alone, and is sent on as "N". */
static void clearmode_n_takes_n_and_leaves_q(void **state)
{
  struct Channel *q = plus_nq_world();
  char chname[] = "#q", control[] = "N";
  char *parv[] = { "", chname, control, NULL };

  mo_clearmode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_false(q->mode.exmode & EXMODE_NONOTICES);
  assert_true(q->mode.exmode & EXMODE_NOQUITPARTS);
  assert_non_null(line_with(" MODE #q -N", "", 0));
  assert_null(any_line(" MODE #q -Q"));
  assert_non_null(any_line("ABAAB CM #q N"));
  assert_null(any_line(" CM #q NQ"));
}

/** A CLEARMODE that does not name Z, in a +Z channel: nobody returns. */
static void clearmode_of_other_modes_returns_nobody(void **state)
{
  struct Membership *pm;
  struct Channel *z = minus_z_world(&pm);
  char chname[] = "#z", control[] = "ntC";
  char *parv[] = { "", chname, control, NULL };

  user_init(&actor, &me, "oper", "AAB");
  SetFlag(&actor.cli, FLAG_OPER);
  SetPriv(&actor.cli, PRIV_OPMODE);

  mo_clearmode(&actor.cli, &actor.cli, 3, parv);
  sendcmdto_reset_s2s_overrides();

  assert_true(z->mode.exmode & EXMODE_SSLONLY);
  assert_int_equal(mirror_calls, 0);
  assert_int_equal(nechoes, 0);
  assert_null(find_member_link(z, &dev.cli));
}

/* ------------------------------------------------------------------ */
/* A registration beside a session (BOUNCER_REQUIRE_TLS)               */
/* ------------------------------------------------------------------ */

/* What register_user() asks on its way to a registration's session, for
 * the one case that registers a connection (registering): no class, no
 * default modes, the bouncer on, nothing to revive, and
 * bounce_auto_resume()'s answer as the case set it.  Any other case that
 * reaches one of these fails. */
static int registering, resume_answer, resume_calls;
static struct BouncerSession *resume_session;
#define ONLY_REGISTERING() \
  do { if (!registering) fail_msg("%s called", __func__); } while (0)
void metadata_load_account_ex(struct Client *cptr, const char *account,
                              int scrub)
{ ONLY_REGISTERING(); }
struct ConnectionClass *get_client_class_conf(struct Client *acptr)
{ ONLY_REGISTERING(); return NULL; }
const char *client_get_default_umode(const struct Client *sptr)
{ ONLY_REGISTERING(); return NULL; }
int bounce_enabled_for(struct Client *cptr)
{ ONLY_REGISTERING(); return 1; }
struct BouncerSession *bounce_find_best_held(const char *account)
{ ONLY_REGISTERING(); return NULL; }
struct BouncerSession *bounce_find_any_session(const char *account)
{ ONLY_REGISTERING(); return NULL; }
int bounce_auto_resume(struct Client *cptr, struct BouncerSession **out_session,
                       time_t *out_since_time)
{
  ONLY_REGISTERING();
  resume_calls++;
  *out_session = resume_session;
  return resume_answer;
}

/** BOUNCER_REQUIRE_TLS: a plaintext login that bounce_auto_resume() puts
 * beside its account's session (BOUNCE_RESUME_PLAINTEXT, with that
 * session), asking for the session's own nick, which the primary holds.
 * It is not refused for being plaintext -- no exit (exit_client() fails
 * this suite) -- and it does not register as a second "dave": 433, its
 * nick cleared, the connection back to the unregistered one it was, to
 * wait for another NICK.  No NOTE on this run (bounce_tls_login_note()
 * fails the case): it is told on the run that registers it.  Nothing of
 * the session is touched or kept (the pointer is never read). */
static void a_login_beside_a_session_asking_for_its_nick_gets_433(void **state)
{
  static struct fake_client login;
  int i, rc;

  user_init(&prim, &me, "dave", "AAB");      /* the session's primary */
  user_init(&login, &me, "dave", "AAC");
  for (i = 0; i < 8; i++)                    /* its nick is held unhashed */
    if (users[i] == &login.cli)
      users[i] = NULL;
  cli_status(&login.cli) = STAT_UNKNOWN;
  SetAccount(&login.cli);
  strcpy(login.user.account, "dave");
  assert_false(IsSSL(&login.cli));
  assert_ptr_equal(FindClient("dave"), &prim.cli);
  memset(&UserStats, 0, sizeof(UserStats));
  UserStats.unknowns = 1;                    /* the connection itself */
  UserStats.local_clients_max = UserStats.clients_max = 100;   /* no record */
  UserStats.local_announced_clients_max = 100;
  UserStats.announced_clients_max = 100;

  registering = 1;
  resume_calls = 0;
  resume_answer = BOUNCE_RESUME_PLAINTEXT;
  /* never read by this route: a pointer nothing may follow */
  resume_session = (struct BouncerSession *)&resume_calls;
  rc = register_user(&login.cli, &login.cli);
  registering = 0;

  assert_int_equal(rc, 0);
  assert_int_equal(resume_calls, 1);
  assert_int_equal(nreplies, 1);
  assert_int_equal(replies[0], ERR_NICKNAMEINUSE);
  assert_string_equal(cli_name(&login.cli), "");
  assert_int_equal(cli_status(&login.cli), STAT_UNKNOWN);
  assert_int_equal(UserStats.unknowns, 1);   /* the counts it took, given back */
  assert_int_equal(UserStats.local_clients, 0);
  assert_int_equal(UserStats.clients, 0);
  assert_false(IsBouncerAlias(&login.cli));
  assert_ptr_equal(FindClient("dave"), &prim.cli);
  assert_int_equal(nlines, 0);               /* nobody else heard a thing */
}

/* ------------------------------------------------------------------ */
/* A KICK that names a same-link successor                             */
/* ------------------------------------------------------------------ */

/* The pair the bouncer noted (bounce_successor_predecessor()): the
 * successor and the client it stands beside. */
static struct Client *succ_of, *succ_beside;
struct Client *bounce_successor_predecessor(struct Client *who)
{
  return who && who == succ_of ? succ_beside : NULL;
}

/* AD, behind the link; AE, another link of ours. */
static struct Client edge, other;
static struct Connection other_con;
static struct Server edge_serv, other_serv;
static struct DLink other_link;

/** A server on AC (the link) merged two primaries of one session: its
 * own dave (ACAAB, `prim`), voiced in #k here, and AD's dave (ADAAB,
 * `actor`), whose N it relayed; AD's is in no channel here yet.  With
 * @a noted the bouncer noted the pair.  Then the merging server's Net
 * Rider KICK arrives: from AD, naming AD's dave. */
static struct Channel *kick_of_a_successor(int noted, int successor_in,
                                           int from_the_other_link)
{
  struct Channel *k = chan_new("#k", 0, 0);
  char chname[] = "#k", numeric[] = "ADAAB", why[] = "Net Rider";
  char *parv[] = { "ad.test", chname, numeric, why, NULL };
  char spam[] = "spam";
  char *parv_op[] = { "olga", chname, numeric, spam, NULL };

  memset(&edge, 0, sizeof(edge));
  memset(&edge_serv, 0, sizeof(edge_serv));
  cli_connect(&edge) = cli_connect(&peer);
  cli_serv(&edge) = &edge_serv;
  cli_status(&edge) = STAT_SERVER;
  strcpy(cli_name(&edge), "ad.test");
  strcpy(cli_yxx(&edge), "AD");
  SetIRCv3Aware(&edge);
  edge_serv.up = &peer;
  server_init(&other, &other_con, &other_serv, "ae.test", "AE");
  cli_status(&other) = STAT_SERVER;
  SetIRCv3Aware(&other);
  other_serv.up = &me;
  memset(&other_link, 0, sizeof(other_link));
  other_link.value.cptr = &other;
  peer_link.next = &other_link;

  join(k, &watcher, 0);
  user_init(&prim, &peer, "dave", "AAB");
  user_init(&actor, &edge, "dave", "AAB");
  /* ms_kick finds its victim by numeric */
  SetServerYXX(&peer, &peer, "AC]]]");
  SetServerYXX(&peer, &edge, "AD]]]");
  SetRemoteNumNick(&prim.cli, "ACAAB");
  SetRemoteNumNick(&actor.cli, "ADAAB");
  join(k, &prim, CHFL_VOICE);
  if (successor_in)
    join(k, &actor, 0);
  succ_of = noted ? &actor.cli : NULL;
  succ_beside = &prim.cli;

  if (from_the_other_link) {
    /* olga, a channel operator on AE (a legacy server holds the
     * successor's face in the other's channels since its BX P). */
    user_init(&hid1, &other, "olga", "AAC");
    SetServerYXX(&other, &other, "AE]]]");
    SetRemoteNumNick(&hid1.cli, "AEAAC");
    join(k, &hid1, CHFL_CHANOP);
    ms_kick(&other, &hid1.cli, 4, parv_op);
  } else
    ms_kick(&peer, &edge, 4, parv);
  sendcmdto_reset_s2s_overrides();
  succ_of = succ_beside = NULL;
  return k;
}

static struct Channel *net_rider_kick_of_a_successor(int noted, int successor_in)
{
  return kick_of_a_successor(noted, successor_in, 0);
}

/** The KICK is about the membership the client beside the successor
 * holds here: that client is out of the channel, as on the server that
 * sent the KICK; the channel sees the nick kicked, once; and the KICK
 * goes on naming the client it named. */
static void a_kick_naming_a_successor_takes_the_one_beside_it_out(void **state)
{
  struct Channel *k = net_rider_kick_of_a_successor(1, 0);

  assert_null(find_member_link(k, &prim.cli));
  assert_null(find_member_link(k, &actor.cli));
  assert_non_null(find_member_link(k, &watcher.cli));
  assert_non_null(any_line(":ab.test KICK #k dave :Net Rider"));
  assert_non_null(any_line("AD K #k ADAAB :Net Rider"));
  assert_null(any_line("ACAAB"));
}

/** With no pair noted the KICK is one of a client that is not in the
 * channel, as before: passed on, and nothing here changes. */
static void a_kick_of_a_client_not_in_the_channel_is_passed_on(void **state)
{
  struct Channel *k = net_rider_kick_of_a_successor(0, 0);
  struct Membership *m = find_member_link(k, &prim.cli);

  assert_non_null(m);
  assert_false(IsZombie(m));
  assert_null(any_line(" KICK #k "));
  assert_non_null(any_line("AD K #k ADAAB :Net Rider"));
}

/** A successor that is in the channel itself is the one kicked: the
 * client beside it keeps its membership. */
static void a_kick_of_a_successor_in_the_channel_is_its_own(void **state)
{
  struct Channel *k = net_rider_kick_of_a_successor(1, 1);

  assert_null(find_member_link(k, &actor.cli));
  assert_non_null(find_member_link(k, &prim.cli));
  assert_non_null(any_line(":ab.test KICK #k dave :Net Rider"));
  assert_non_null(any_line("AD K #k ADAAB :Net Rider"));
}

/** A KICK that names the successor over another link than the pair's --
 * a legacy server renumbered the face it held to the successor, in the
 * other's channels, and one of its operators kicks the nick -- is about
 * the same membership: the channel sees the nick kicked, the client
 * beside the successor is out of the channel for everyone here (a
 * zombie until its side's own word, as any member kicked from the far
 * side), and the KICK goes on as it came. */
static void a_kick_of_a_successor_over_another_link_is_the_same(void **state)
{
  struct Channel *k = kick_of_a_successor(1, 0, 1);
  struct Membership *m = find_member_link(k, &prim.cli);

  assert_non_null(m);
  assert_true(IsZombie(m));
  assert_null(find_member_link(k, &actor.cli));
  assert_non_null(any_line("KICK #k dave :spam"));
  assert_non_null(any_line("AEAAC K #k ADAAB :spam"));
  assert_null(any_line("ACAAB"));
}

/* ------------------------------------------------------------------ */
/* A BURST that wins on its timestamp, with the real modebuf            */
/* ------------------------------------------------------------------ */

/* What ms_burst() reaches besides: no stored history, no relocation
 * tombstone, no metadata sync. */
int history_purge_incarnation(const char *channel, time_t incarnation) { return 0; }
void relocate_tombstone_burst_done(struct Channel *chptr) {}
void relocate_tombstone_ts_lost(struct Channel *chptr) {}
void metadata_channel_forget(struct Channel *chptr) {}
void metadata_burst_mark(struct Client *link, struct Channel *chptr, int lost) {}

static struct fake_client named[6];
static const char *named_num[6] = { "ACAAB", "ACAAC", "ACAAD", "ACAAE", "ACAAF", "ACAAG" };

/** Our "#b", younger than the BURST's, with the watcher and six clients
 * of the BURST's side in it, each an operator by our side's doing. */
static struct Channel *lost_world(void)
{
  static const char *nick[] = { "n1", "n2", "n3", "n4", "n5", "n6" };
  struct Channel *c = chan_new("#b", MODE_NOPRIVMSGS | MODE_TOPICLIMIT, 0);
  int i;

  join(c, &watcher, 0);
  SetServerYXX(&peer, &peer, "AC]]]");
  for (i = 0; i < 6; i++) {
    user_init(&named[i], &peer, nick[i], named_num[i] + 2);
    SetRemoteNumNick(&named[i].cli, named_num[i]);
    join(c, &named[i], CHFL_CHANOP);
  }
  return c;
}

/** The BURST of the older "#b", naming all six as plain members.  (No
 * key: the watcher would be a net rider.) */
static void lost_burst(void)
{
  char chname[] = "#b", ts[] = "1600000000", modes[] = "+mnt";
  char nicks[] = "ACAAB,ACAAC,ACAAD,ACAAE,ACAAF,ACAAG";
  char *parv[] = { "", chname, ts, modes, nicks, NULL };

  ms_burst(&peer, &peer, 5, parv);
  sendcmdto_reset_s2s_overrides();
}

/** The line passed on says the winner's modes, however many statuses of
 * ours the BURST voids: a modebuf that fills up is flushed, and the relay
 * reads the BURST's modes out of the handler's modebuf, so no status
 * change may be in it before the relay has its line. */
static void burst_ts_loss_relays_its_modes_whatever_it_voids(void **state)
{
  struct Channel *c = lost_world();
  const char *relay;
  int i;

  lost_burst();

  assert_int_equal(c->creationtime, 1600000000);
  for (i = 0; i < 6; i++)
    assert_false(IsChanOp(find_member_link(c, &named[i].cli)));
  relay = any_line(" B #b 1600000000");
  assert_non_null(relay);
  assert_non_null(strstr(relay, " +mtn "));
  assert_non_null(strstr(relay, "ACAAB,ACAAC,ACAAD,ACAAE,ACAAF,ACAAG"));
}

/** What the BURST voided is told to our members, and to the servers away
 * from the BURST's side under its timestamp: one that keeps the status of
 * a member a BURST names (a stock server, an older build) would keep it
 * for good. */
static void burst_ts_loss_tells_the_other_servers_what_it_voided(void **state)
{
  const char *to_servers;
  int i;

  lost_world();
  lost_burst();

  /* our members: one line, the winner's modes in it */
  assert_non_null(any_line(" MODE #b -oooooo+mtn n6 n5 n4 n3 n2 n1"));
  to_servers = any_line("AB M #b -oooooo AC");
  assert_non_null(to_servers);
  for (i = 0; i < 6; i++)
    assert_non_null(strstr(to_servers, named_num[i]));
  /* no oplevel on a removal, and the channel's new timestamp last */
  assert_null(strchr(to_servers, ':'));
  assert_string_equal(to_servers + strlen(to_servers) - 11, " 1600000000");
  /* after the BURST it corrects: a MODE under an older timestamp than
   * the receiver's channel would re-date that channel and wipe nothing */
  assert_true(any_line(" B #b 1600000000") < to_servers);
}

/* ------------------------------------------------------------------
 * A channel's key, Upass and Apass at a lost timestamp.  The wipe-out told
 * them away (-k, -U, -A) and kept them, so the losing server went on
 * asking for its own key; and a BURST's key was taken only when it sorted
 * before ours -- the rule for two channels of the SAME timestamp -- so a
 * losing server kept its own and passed the BURST on without the winner's.
 * The real parser and BURST handler.  Our "#k" is at 1700000000; its
 * members are three clients of the BURST's side, none of ours, so the Net
 * Rider pass kicks nobody here and the channel outlives it, as it does
 * where a member behind us keeps it.
 * ------------------------------------------------------------------ */

static struct Channel *key_world(const char *key, const char *apass,
                                 const char *upass)
{
  static const char *nick[] = { "n1", "n2", "n3" };
  struct Channel *c = chan_new("#k", MODE_NOPRIVMSGS | MODE_TOPICLIMIT, 0);
  int i;

  oplevels = 1;   /* the link's BURST carries Apass and Upass */
  if (key) {
    ircd_strncpy(c->mode.key, key, KEYLEN + 1);
    c->mode.mode |= MODE_KEY;
  }
  if (apass) {
    ircd_strncpy(c->mode.apass, apass, KEYLEN + 1);
    c->mode.mode |= MODE_APASS;
  }
  if (upass) {
    ircd_strncpy(c->mode.upass, upass, KEYLEN + 1);
    c->mode.mode |= MODE_UPASS;
  }
  SetServerYXX(&peer, &peer, "AC]]]");
  for (i = 0; i < 3; i++) {
    user_init(&named[i], &peer, nick[i], named_num[i] + 2);
    SetRemoteNumNick(&named[i].cli, named_num[i]);
    join(c, &named[i], 0);
  }
  return c;
}

/** A BURST of "#k" at @a ts, made by @a from (the link itself, or a
 * server behind it that the link passes it on for): @a modes (none when
 * NULL), then the mode parameters @a p (NULL-terminated, may be empty),
 * then the three members. */
static void key_burst_from(struct Client *from, const char *ts,
                           const char *modes, const char *const *p)
{
  static char buf[12][64];
  char *parv[14];
  int n = 0;

  buf[0][0] = '\0';
  parv[n++] = buf[0];
  ircd_strncpy(buf[n], "#k", sizeof(buf[0]));
  parv[n] = buf[n];
  n++;
  ircd_strncpy(buf[n], ts, sizeof(buf[0]));
  parv[n] = buf[n];
  n++;
  if (modes) {
    ircd_strncpy(buf[n], modes, sizeof(buf[0]));
    parv[n] = buf[n];
    n++;
  }
  for (; p && *p; p++, n++) {
    ircd_strncpy(buf[n], *p, sizeof(buf[0]));
    parv[n] = buf[n];
  }
  ircd_strncpy(buf[n], "ACAAB,ACAAC,ACAAD", sizeof(buf[0]));
  parv[n] = buf[n];
  n++;
  parv[n] = NULL;
  ms_burst(&peer, from, n, parv);
  sendcmdto_reset_s2s_overrides();
}

/** A BURST of "#k" made by the link itself. */
static void key_burst(const char *ts, const char *modes, const char *const *p)
{
  key_burst_from(&peer, ts, modes, p);
}

/** AD, a server behind the link, whose BURST the link passes on. */
static struct Client *key_far_server(void)
{
  memset(&edge, 0, sizeof(edge));
  memset(&edge_serv, 0, sizeof(edge_serv));
  cli_connect(&edge) = cli_connect(&peer);
  cli_serv(&edge) = &edge_serv;
  cli_status(&edge) = STAT_SERVER;
  strcpy(cli_name(&edge), "ad.test");
  strcpy(cli_yxx(&edge), "AD");
  edge_serv.up = &peer;
  SetServerYXX(&peer, &edge, "AD]]]");
  return &edge;
}

/** The line that tells the other servers what the lost timestamp took
 * of ours, or NULL. */
static const char *key_told_to_servers(void)
{
  return any_line("AB M #k -");
}

static void burst_ts_loss_takes_the_losers_key(void **state)
{
  struct Channel *c = key_world("sesame", NULL, NULL);
  const char *relay;

  key_burst("1600000000", "+nt", NULL);

  assert_int_equal(c->creationtime, 1600000000);
  assert_string_equal(c->mode.key, "");
  relay = any_line(" B #k 1600000000");
  assert_non_null(relay);
  assert_null(strstr(relay, "sesame"));
}

static void burst_ts_loss_takes_the_winners_key_whatever_it_sorts(void **state)
{
  static const char *const key[] = { "zebra", NULL };
  struct Channel *c = key_world("sesame", NULL, NULL);
  const char *relay;

  key_burst("1600000000", "+ntk", key);

  assert_string_equal(c->mode.key, "zebra");
  /* and the servers behind us are told it, so each judges its own members
   * by it (the Net Rider rule) */
  relay = any_line(" B #k 1600000000");
  assert_non_null(relay);
  assert_non_null(strstr(relay, " zebra "));
}

/* At the same timestamp neither channel is the older: the key that sorts
 * first is kept on both sides, as before. */
static void burst_at_our_ts_keeps_the_key_that_sorts_first(void **state)
{
  static const char *const later[] = { "zebra", NULL };
  static const char *const earlier[] = { "apple", NULL };
  struct Channel *c = key_world("sesame", NULL, NULL);

  key_burst("1700000000", "+ntk", later);
  assert_string_equal(c->mode.key, "sesame");
  key_burst("1700000000", "+ntk", earlier);
  assert_string_equal(c->mode.key, "apple");
}

static void burst_ts_loss_takes_the_losers_apass_and_upass(void **state)
{
  struct Channel *c = key_world(NULL, "adminpw", "userpw");

  key_burst("1600000000", "+nt", NULL);

  assert_string_equal(c->mode.apass, "");
  assert_string_equal(c->mode.upass, "");
}

static void burst_ts_loss_takes_the_winners_apass_and_upass_whatever_they_sort(void **state)
{
  static const char *const pass[] = { "zadmin", "zuser", NULL };
  struct Channel *c = key_world(NULL, "aadmin", "auser");

  key_burst("1600000000", "+ntAU", pass);

  assert_string_equal(c->mode.apass, "zadmin");
  assert_string_equal(c->mode.upass, "zuser");
  /* and the servers behind us are told them */
  assert_non_null(any_line(" B #k 1600000000"));
  assert_non_null(strstr(any_line(" B #k 1600000000"), " zadmin"));
  assert_non_null(strstr(any_line(" B #k 1600000000"), " zuser"));
}

/* A winner that replaces our key, Apass and Upass and sets a limit: the
 * parse told the three away again after setting them, seven changes in a
 * buffer that holds six, so the buffer was flushed before the relay read
 * the winner's modes out of it. */
static void burst_ts_loss_relays_every_mode_of_a_winner_that_replaces_all_three(void **state)
{
  static const char *const p[] = { "akey", "10", "aadmin", "auser", NULL };
  struct Channel *c = key_world("zkey", "zadmin", "zuser");
  const char *relay;

  key_burst("1600000000", "+ntklAU", p);

  assert_string_equal(c->mode.key, "akey");
  assert_string_equal(c->mode.apass, "aadmin");
  assert_string_equal(c->mode.upass, "auser");
  assert_int_equal(c->mode.limit, 10);
  relay = any_line(" B #k 1600000000");
  assert_non_null(relay);
  assert_non_null(strstr(relay, " akey"));
  assert_non_null(strstr(relay, " 10"));
  assert_non_null(strstr(relay, " aadmin"));
  assert_non_null(strstr(relay, " auser"));
  /* every one was replaced: nothing of ours to tell away */
  assert_null(key_told_to_servers());
}

/* A BURST made by the server it comes from carries that server's whole
 * channel: a key or password it does not carry, the winner does not have.
 * Ours stays cleared, and our members and the other servers are told (a
 * server behind us that keeps its own at a lost timestamp, an older build
 * or a stock one, hears it only from us), after the BURST, under its
 * timestamp. */
static void burst_ts_loss_tells_the_other_servers_the_key_it_lost(void **state)
{
  struct Channel *c = key_world("sesame", "adminpw", "userpw");
  const char *to_servers, *to_members;
  int i;

  join(c, &watcher, 0);
  key_burst("1600000000", "+nt", NULL);

  assert_string_equal(c->mode.key, "");
  assert_string_equal(c->mode.apass, "");
  assert_string_equal(c->mode.upass, "");
  /* A server removes whatever key or password a forced MODE names
   * (fork, stock and services alike): the line names none of ours. */
  to_servers = key_told_to_servers();
  assert_non_null(to_servers);
  assert_non_null(strstr(to_servers, "AB M #k -"));
  assert_non_null(strchr(to_servers + 8, 'k'));
  assert_non_null(strchr(to_servers + 8, 'U'));
  assert_non_null(strchr(to_servers + 8, 'A'));
  assert_non_null(strstr(to_servers, " * * * 1600000000"));
  assert_string_equal(to_servers + strlen(to_servers) - 11, " 1600000000");
  assert_true(any_line(" B #k 1600000000") < to_servers);
  /* our members are told */
  to_members = any_line(" MODE #k ");
  assert_non_null(to_members);
  assert_non_null(strchr(to_members, 'k'));
  /* and no line shows any of the three, to members or to servers */
  for (i = 0; i < nlines; i++) {
    assert_null(strstr(lines[i], "sesame"));
    assert_null(strstr(lines[i], "adminpw"));
    assert_null(strstr(lines[i], "userpw"));
  }
}

/* The losing channel's Apass and Upass are never kept: a JOIN with either
 * gives ops in the winning channel.  A server that does not announce
 * op-levels is sent no Apass or Upass in a BURST, so the BURST does not say
 * whether the winner has one; ours go all the same (a password the winner
 * has and we lack refuses a JOIN here, one we kept would let the losing
 * channel's holder in), and our members and the other servers are told. */
static void with_oplevels_off_a_burst_takes_our_apass_and_upass_too(void **state)
{
  struct Channel *c = key_world("sesame", "adminpw", "userpw");
  const char *to_servers;
  int i;

  oplevels = 0;
  key_burst("1600000000", "+nt", NULL);

  assert_string_equal(c->mode.key, "");
  assert_string_equal(c->mode.apass, "");
  assert_string_equal(c->mode.upass, "");
  to_servers = key_told_to_servers();
  assert_non_null(to_servers);
  assert_non_null(strchr(to_servers + 8, 'k'));
  assert_non_null(strchr(to_servers + 8, 'U'));
  assert_non_null(strchr(to_servers + 8, 'A'));
  assert_non_null(strstr(to_servers, " * * * 1600000000"));
  for (i = 0; i < nlines; i++) {
    assert_null(strstr(lines[i], "adminpw"));
    assert_null(strstr(lines[i], "userpw"));
  }
}

/* A BURST passed on by the server between us may have lost the winner's
 * key on the way: a server that keeps its own key at a lost timestamp
 * where it sorts first or is the same (an older build, a stock server)
 * passes the BURST on without one.  So our key stays, as that server has
 * it, and nobody is told of it; a server between that does clear it tells
 * us.  Our Apass and Upass go whoever passed the BURST on: a kept one
 * would let the losing channel's holder take ops here.  Our members are
 * told, naming neither; the other servers are not: the server in front of
 * us, if it clears them too, has told every server already, and one that
 * gets the BURST from us clears its own. */
static void a_burst_passed_on_keeps_our_key_and_takes_our_passwords(void **state)
{
  struct Channel *c = key_world("sesame", "adminpw", "userpw");
  const char *to_members;
  int i;

  join(c, &watcher, 0);
  key_burst_from(key_far_server(), "1600000000", "+nt", NULL);

  assert_int_equal(c->creationtime, 1600000000);
  assert_string_equal(c->mode.key, "sesame");
  assert_string_equal(c->mode.apass, "");
  assert_string_equal(c->mode.upass, "");
  assert_null(key_told_to_servers());
  to_members = any_line(" MODE #k ");
  assert_non_null(to_members);
  assert_null(strchr(strstr(to_members, " MODE #k ") + 9, 'k'));
  assert_non_null(strchr(to_members, 'U'));
  assert_non_null(strchr(to_members, 'A'));
  for (i = 0; i < nlines; i++) {
    assert_null(strstr(lines[i], "sesame"));
    assert_null(strstr(lines[i], "adminpw"));
    assert_null(strstr(lines[i], "userpw"));
  }
}

/* A password the BURST names and that is not clean is refused: the winner
 * has one we cannot hold.  Ours goes all the same (unlike the key, which
 * is kept rather than leave the channel open): a password left out refuses
 * a JOIN, one kept from the losing channel lets its holder take ops. */
static void a_password_the_burst_names_and_we_refuse_takes_ours(void **state)
{
  static const char *const p[] = { "a,b", NULL };
  struct Channel *c = key_world(NULL, "adminpw", "userpw");
  const char *to_servers;

  key_burst("1600000000", "+ntU", p);

  assert_string_equal(c->mode.upass, "");
  assert_string_equal(c->mode.apass, "");
  to_servers = key_told_to_servers();
  assert_non_null(to_servers);
  assert_non_null(strchr(to_servers + 8, 'U'));
  assert_non_null(strchr(to_servers + 8, 'A'));
}

/* ... but one it does carry is the winner's, whatever it sorts. */
static void a_burst_passed_on_with_a_key_sets_it_whatever_it_sorts(void **state)
{
  static const char *const key[] = { "zebra", NULL };
  struct Channel *c = key_world("apple", NULL, NULL);

  key_burst_from(key_far_server(), "1600000000", "+ntk", key);

  assert_string_equal(c->mode.key, "zebra");
  assert_non_null(strstr(any_line(" B #k 1600000000"), " zebra"));
  assert_null(key_told_to_servers());
}

/* A BURST with no mode string at all (a channel with every mode off, a
 * zannel) is a winner with none: the same rule ... */
static void a_burst_with_no_modes_takes_the_losers_key(void **state)
{
  struct Channel *c = key_world("sesame", "adminpw", "userpw");

  key_burst("1600000000", NULL, NULL);

  assert_int_equal(c->creationtime, 1600000000);
  assert_string_equal(c->mode.key, "");
  assert_string_equal(c->mode.apass, "");
  assert_string_equal(c->mode.upass, "");
  assert_non_null(key_told_to_servers());
}

/* ... and the same for one passed on. */
static void a_burst_with_no_modes_passed_on_leaves_ours(void **state)
{
  struct Channel *c = key_world("sesame", NULL, NULL);

  key_burst_from(key_far_server(), "1600000000", NULL, NULL);

  assert_int_equal(c->creationtime, 1600000000);
  assert_string_equal(c->mode.key, "sesame");
  assert_null(key_told_to_servers());
}

/* A key and passwords the same as ours are the winner's too: passed on,
 * so a server behind us that kept its own hears them. */
static void burst_ts_loss_relays_a_key_and_passwords_like_ours(void **state)
{
  static const char *const p[] = { "sesame", "adminpw", "userpw", NULL };
  struct Channel *c = key_world("sesame", "adminpw", "userpw");
  const char *relay;

  key_burst("1600000000", "+ntkAU", p);

  assert_string_equal(c->mode.key, "sesame");
  assert_string_equal(c->mode.apass, "adminpw");
  assert_string_equal(c->mode.upass, "userpw");
  relay = any_line(" B #k 1600000000");
  assert_non_null(relay);
  assert_non_null(strstr(relay, " sesame"));
  assert_non_null(strstr(relay, " adminpw"));
  assert_non_null(strstr(relay, " userpw"));
  assert_null(key_told_to_servers());
}

/* A key the BURST names and that is not clean is refused: the winner has
 * a key we cannot hold, so ours is kept rather than leave the channel
 * with none, and nobody is told. */
static void a_key_the_burst_names_and_we_refuse_leaves_ours(void **state)
{
  static const char *const key[] = { "a,b", NULL };
  struct Channel *c = key_world("sesame", NULL, NULL);

  key_burst("1600000000", "+ntk", key);

  assert_string_equal(c->mode.key, "sesame");
  assert_null(key_told_to_servers());
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(topic_two_channels_two_join_ids, setup),
    cmocka_unit_test_setup(mode_split_join_named_after_its_mode, setup),
    cmocka_unit_test_setup(replaced_time_join_before_its_topic, setup),
    cmocka_unit_test_setup(clearmode_tagged_one_event, setup),
    cmocka_unit_test_setup(clearmode_untagged_relayed_untagged, setup),
    cmocka_unit_test_setup(clearmode_oper_relayed_untagged, setup),
    cmocka_unit_test_setup(clearmode_msgid_off_untagged, setup),
    cmocka_unit_test_setup(clearmode_msgid_off_tagged_keeps_its_tag, setup),
    cmocka_unit_test_setup(clearmode_replaced_time_join_before_its_mode, setup),
    cmocka_unit_test_setup(hidden_join_stores_no_row, setup),
    cmocka_unit_test_setup(member_event_rows_skip_hidden_and_zombie, setup),
    cmocka_unit_test_setup(quit_row_only_where_the_member_was_seen, setup),
    cmocka_unit_test_setup(nick_row_only_where_the_member_was_seen, setup),
    cmocka_unit_test_setup(remote_nick_row_only_where_the_member_was_seen, setup),
    cmocka_unit_test_setup(kick_of_a_hidden_member_tells_its_device, setup),
    cmocka_unit_test_setup(relayed_kick_of_a_hidden_member_tells_its_device, setup),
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
    cmocka_unit_test_setup(user_mode_names_the_holder_of_the_nick, setup),
    cmocka_unit_test_setup(server_op_level_out_of_range_is_none, setup),
    cmocka_unit_test_setup(remote_device_mode_by_primary_op, setup),
    cmocka_unit_test_setup(remote_device_kick_stale_op_bounced, setup),
    cmocka_unit_test_setup(remote_device_kick_by_primary_op, setup),
    cmocka_unit_test_setup(remote_device_not_a_member_here_bounce_spares_an_op_primary, setup),
    cmocka_unit_test_setup(remote_device_not_a_member_here_kick_bounce_spares_an_op_primary, setup),
    cmocka_unit_test_setup(bounced_deop_of_the_primary_is_applied_here, setup),
    cmocka_unit_test_setup(kick_orphan_device_target, setup),
    cmocka_unit_test_setup(device_deop_self_by_own_level, setup),
    cmocka_unit_test_setup(device_kick_of_own_service_nick, setup),
    cmocka_unit_test_setup(device_of_a_device_has_no_status, setup),
    cmocka_unit_test_setup(invite_delivered, setup),
    cmocka_unit_test_setup(invite_silenced_is_answered_as_one_that_went_out, setup),
    cmocka_unit_test_setup(invite_refused_before_silence, setup),
    cmocka_unit_test_setup(invite_from_a_device_is_matched_as_its_primary, setup),
    cmocka_unit_test_setup(invite_from_a_device_is_not_matched_by_its_own_address, setup),
    cmocka_unit_test_setup(cprivmsg_silenced_is_answered_as_delivered, setup),
    cmocka_unit_test_setup(cprivmsg_refused_before_silence, setup),
    cmocka_unit_test_setup(ops_line_skips_a_device_with_a_stale_op, setup),
    cmocka_unit_test_setup(ops_line_reaches_a_device_by_its_primarys_op, setup),
    cmocka_unit_test_setup(plus_z_drops_a_plaintext_device_alone, setup),
    cmocka_unit_test_setup(new_plaintext_device_leaves_its_plus_z_channels_only, setup),
    cmocka_unit_test_setup(plus_z_drops_a_plaintext_device_whatever_its_primary, setup),
    cmocka_unit_test_setup(plus_z_leaves_the_devices_of_a_channel_nobody_else_keeps, setup),
    cmocka_unit_test_setup(strict_plus_z_takes_a_hidden_plaintext_device_out, setup),
    cmocka_unit_test_setup(strict_plus_z_refused_for_a_plaintext_member, setup),
    cmocka_unit_test_setup(minus_z_returns_a_device_under_a_join_of_its_own, setup),
    cmocka_unit_test_setup(minus_z_msgid_off_returns_a_device_unnamed, setup),
    cmocka_unit_test_setup(minus_z_from_a_server_names_the_join_after_its_line, setup),
    cmocka_unit_test_setup(clearmode_z_returns_the_devices, setup),
    cmocka_unit_test_setup(clearmode_z_tagged_names_the_join_after_its_line, setup),
    cmocka_unit_test_setup(clearmode_z_says_the_letter_it_took, setup),
    cmocka_unit_test_setup(clearmode_q_takes_q_and_leaves_n, setup),
    cmocka_unit_test_setup(clearmode_n_takes_n_and_leaves_q, setup),
    cmocka_unit_test_setup(clearmode_of_other_modes_returns_nobody, setup),
    cmocka_unit_test_setup(a_login_beside_a_session_asking_for_its_nick_gets_433, setup),
    cmocka_unit_test_setup(a_kick_naming_a_successor_takes_the_one_beside_it_out, setup),
    cmocka_unit_test_setup(a_kick_of_a_client_not_in_the_channel_is_passed_on, setup),
    cmocka_unit_test_setup(a_kick_of_a_successor_in_the_channel_is_its_own, setup),
    cmocka_unit_test_setup(a_kick_of_a_successor_over_another_link_is_the_same, setup),
    cmocka_unit_test_setup(burst_ts_loss_relays_its_modes_whatever_it_voids, setup),
    cmocka_unit_test_setup(burst_ts_loss_tells_the_other_servers_what_it_voided, setup),
    cmocka_unit_test_setup(burst_ts_loss_takes_the_losers_key, setup),
    cmocka_unit_test_setup(burst_ts_loss_takes_the_winners_key_whatever_it_sorts, setup),
    cmocka_unit_test_setup(burst_at_our_ts_keeps_the_key_that_sorts_first, setup),
    cmocka_unit_test_setup(burst_ts_loss_takes_the_losers_apass_and_upass, setup),
    cmocka_unit_test_setup(burst_ts_loss_takes_the_winners_apass_and_upass_whatever_they_sort, setup),
    cmocka_unit_test_setup(burst_ts_loss_relays_every_mode_of_a_winner_that_replaces_all_three, setup),
    cmocka_unit_test_setup(burst_ts_loss_tells_the_other_servers_the_key_it_lost, setup),
    cmocka_unit_test_setup(a_burst_passed_on_keeps_our_key_and_takes_our_passwords, setup),
    cmocka_unit_test_setup(a_burst_passed_on_with_a_key_sets_it_whatever_it_sorts, setup),
    cmocka_unit_test_setup(a_burst_with_no_modes_takes_the_losers_key, setup),
    cmocka_unit_test_setup(a_burst_with_no_modes_passed_on_leaves_ours, setup),
    cmocka_unit_test_setup(burst_ts_loss_relays_a_key_and_passwords_like_ours, setup),
    cmocka_unit_test_setup(a_key_the_burst_names_and_we_refuse_leaves_ours, setup),
    cmocka_unit_test_setup(with_oplevels_off_a_burst_takes_our_apass_and_upass_too, setup),
    cmocka_unit_test_setup(a_password_the_burst_names_and_we_refuse_takes_ours, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
