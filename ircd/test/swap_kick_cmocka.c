/*
 * swap_kick_cmocka.c - the Net Rider KICK of a bouncer swap
 * (bounce_swap_kick): whom it tells here and whether it stores a row.
 *
 * A same-nick swap whose survivor may not be in a channel by its
 * admission modes makes the face being demoted leave it, as a netjoin's
 * Net Rider KICK does.  A face the channel saw is kicked before the
 * channel and the KICK is stored.  A face still hidden (+D) is kicked
 * before its own connections alone -- the user and its session's devices
 * here -- and nothing is stored: the channel never saw it join (H9).
 * Either way the KICK of the survivor goes toward the other servers and
 * the face leaves the channel.
 *
 * And what a device of ours is sent when it is filed into a channel
 * (bounce_alias_join_echo): the JOIN under the id and time its caller
 * gives -- the primary's own JOIN from the mirror, an event's own for a
 * device a -Z returns -- then the topic, the read marker and NAMES.
 *
 * And a BX V + (bounce_visibility_membership): it files a device into
 * the channel, except a plaintext device into a +Z channel, which is
 * told 469 and stays out (#165).
 *
 * And the rule for a login made on a registered plaintext connection
 * under BOUNCER_REQUIRE_TLS (bounce_tls_login_beside): told once that it
 * is beside its account's session, and nothing where the rule does not
 * apply (#308).
 *
 * This includes the REAL bouncer_session.c, compiled with
 * -ffunction-sections and linked with --gc-sections, so the program keeps
 * bounce_swap_kick() and what it calls; and the real m_burst.c, built the
 * same way, for channel_show_netrider_kick() and channel_kick_hidden().
 * The send layer, the store and the channel's own code are stubbed below:
 * each send is counted, not formatted.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../bouncer_session.c"

/* ------------------------------------------------------------------ */
/* The ircd around the KICK                                            */
/* ------------------------------------------------------------------ */

struct Client me, his;
int log_inassert;

static int msgid_off, require_tls, bouncer_on, max_aliases;
int feature_bool(enum Feature feat)
{
  if (feat == FEAT_BOUNCER_REQUIRE_TLS)
    return require_tls;
  if (feat == FEAT_BOUNCER_ENABLE || feat == FEAT_BOUNCER_AUTO_RESUME)
    return bouncer_on;
  return feat == FEAT_MSGID && !msgid_off;
}
int feature_int(enum Feature feat)
{
  if (feat != FEAT_BOUNCER_MAX_ALIASES)
    fail_msg("feature_int(%d) is not answered here", (int)feat);
  return max_aliases;
}

/* What a registration's session decision reads besides the sessions: the
 * clock, the links (none has unread bytes: there is none), the class (no
 * bouncer class) and the account's stored hold preference. */
time_t CurrentTime;
int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];
struct ConnectionClass *get_client_class_conf(struct Client *acptr)
{
  return NULL;
}
static char hold_pref;   /* '1', '0', or 0 for none stored */
int metadata_account_get(const char *account, const char *key, char *value)
{
  if (strcmp(key, "draft/persistence/hold"))
    fail_msg("metadata_account_get(%s) is not answered here", key);
  if (!hold_pref)
    return -1;
  value[0] = hold_pref;
  value[1] = '\0';
  return 0;
}
/* The last line logged, kept when a case asks (log_kept). */
static int log_kept;
static char last_log[512];
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list vl;

  if (!log_kept)
    return;
  va_start(vl, fmt);
  ircd_vsnprintf(0, last_log, sizeof(last_log), fmt, vl);
  va_end(vl);
}

/* One event: its id and time. */
char *generate_msgid(char *buf, size_t buflen)
{
  ircd_strncpy(buf, "ABAAAZp6]R57AB", buflen);
  return buf;
}
uint64_t history_event_time_ms(struct Client *link) { return 1794500000000ULL; }
int64_t presence_event_time(const char *msgid, uint64_t event_ms) { return 0; }
void presence_set_event_time(int64_t t) {}

static struct Client *inbound;
struct Client *sendcmdto_inbound_link(void) { return inbound; }
void sendcmdto_set_inbound_link(struct Client *link) { inbound = link; }
void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms) {}
void sendcmdto_set_client_msgid(const char *msgid) {}
void sendcmdto_set_s2s_tags(uint64_t time_ms, const char *msgid) {}
void sendcmdto_want_s2s_tags(int want) {}

/* What was sent: the KICK toward the other servers, a line to the whole
 * channel, and each line to one connection. */
#define MAXTOLD 8
static int serv_kicks, chan_kicks, ntold;
static struct Client *serv_kick_from, *serv_kick_butone;
static struct Client *told[MAXTOLD];

void sendcmdto_serv_butone(struct Client *from, const char *cmd,
                           const char *tok, struct Client *one,
                           const char *pattern, ...)
{
  assert_string_equal(cmd, "KICK");
  serv_kicks++;
  serv_kick_from = from;
  serv_kick_butone = one;
}
void sendcmdto_channel_butserv_butone(struct Client *from, const char *cmd,
                                      const char *tok, struct Channel *to,
                                      struct Client *one, unsigned int skip,
                                      const char *pattern, ...)
{
  assert_string_equal(cmd, "KICK");
  assert_ptr_equal(from, &his);
  chan_kicks++;
}
void sendcmdto_one_event(struct Client *from, const char *cmd, const char *tok,
                         struct Client *to, int respond, const char *pattern, ...)
{
  assert_string_equal(cmd, "KICK");
  assert_ptr_equal(from, &his);
  if (ntold < MAXTOLD)
    told[ntold++] = to;
}

static int was_told(struct Client *c)
{
  int i;

  for (i = 0; i < ntold; i++)
    if (told[i] == c)
      return 1;
  return 0;
}

/* The store: the rows asked for. */
static int kick_rows, kick_row_wanted;
static char kick_row_victim[NICKLEN + 1], kick_row_msgid[32];
int channel_store_wanted(const struct Channel *chptr, int ours) { return 1; }
#ifdef USE_ROCKSDB
void channel_store_kick(struct Client *src, struct Channel *chptr,
                        const char *victim, const char *comment,
                        const char *msgid, uint64_t event_ms, int wanted)
{
  assert_ptr_equal(src, &his);
  assert_string_equal(comment, "Net Rider");
  kick_rows++;
  kick_row_wanted = wanted;
  ircd_strncpy(kick_row_victim, victim, sizeof(kick_row_victim));
  ircd_strncpy(kick_row_msgid, msgid ? msgid : "", sizeof(kick_row_msgid));
}
#endif

/* The channel: a member list, and who was taken off it. */
struct Membership *find_member_link(struct Channel *chptr,
                                    const struct Client *cptr)
{
  struct Membership *m;

  for (m = chptr->members; m; m = m->next_member)
    if (m->user == cptr)
      return m;
  return NULL;
}
static int removed;
static struct Client *removed_who;
void remove_user_from_channel(struct Client *cptr, struct Channel *chptr)
{
  removed++;
  removed_who = cptr;
}

/* A device's JOIN echo: the time armed for the JOIN, the JOIN's id and
 * text, and the replies behind it, in the order they went out. */
static char echo_time[40], echo_msgid[32], echo_join[128], echo_order[16];
static int echo_time_sets;
static void echo_note(char what)
{
  size_t n = strlen(echo_order);

  if (n + 1 < sizeof(echo_order))
    echo_order[n] = what;
}
void sendcmdto_set_client_time(const char *timestr)
{
  if (timestr) {
    ircd_strncpy(echo_time, timestr, sizeof(echo_time));
    echo_time_sets++;
  }
}
void sendcmdto_one_tags_ext(struct Client *from, const char *cmd,
                            const char *tok, struct Client *to,
                            const char *ext_msgid, const char *pattern, ...)
{
  assert_string_equal(cmd, "JOIN");
  assert_ptr_equal(from, to);          /* under the device's own face */
  ircd_strncpy(echo_msgid, ext_msgid ? ext_msgid : "", sizeof(echo_msgid));
  ircd_strncpy(echo_join, pattern, sizeof(echo_join));
  echo_note('J');
}
static int last_reply;
static struct Client *last_reply_to;
int send_reply(struct Client *to, int reply, ...)
{
  echo_note(reply == RPL_TOPIC ? 'T' : reply == RPL_TOPICWHOTIME ? 'W' : '?');
  last_reply = reply;
  last_reply_to = to;
  return 0;
}
void send_markread_on_join(struct Client *sptr, const char *target)
{
  echo_note('M');
}
void do_names(struct Client *sptr, struct Channel *chptr, int filter)
{
  echo_note('N');
}

/* A NOTE: to whom, its code and its text. */
static int notes;
static struct Client *note_to;
static char note_code[32], note_text[200];
void send_note(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  assert_string_equal(command, "BOUNCER");
  assert_null(context);
  notes++;
  note_to = to;
  ircd_strncpy(note_code, code, sizeof(note_code));
  ircd_strncpy(note_text, description, sizeof(note_text));
}

/* A BX V: the line toward the other servers, the device and the channel
 * it names, the filing, and the JOIN or PART its own socket is shown. */
static struct Channel *chan;
static struct Client *bxv_device;
static int bxv_lines, filed, shown;
static struct Client *filed_who;
static unsigned int filed_flags;
static char shown_cmd[8];
/* Server lines a case asks to read (lines_wanted): who sent each, its
 * token, the link it went to (NULL: every link, as
 * sendcmdto_serv_butone_v3() sends) and its text.  A case that does not
 * ask gets its BX V counted and no other server line. */
#define MAXLINES 16
struct line {
  struct Client *from;
  const char *tok;
  struct Client *to;
  struct Client *one;       /* a line to every link: the one passed over */
  char text[160];
};
static struct line lines[MAXLINES];
static int nlines, lines_wanted;
static const char *chan_modes = "+";
static void line_note(struct Client *from, const char *tok, struct Client *to,
                      struct Client *one, const char *pattern, va_list vl)
{
  struct line *l;

  if (nlines >= MAXLINES)
    fail_msg("more than %d server lines", MAXLINES);
  l = &lines[nlines++];
  l->from = from;
  l->tok = tok;
  l->to = to;
  l->one = one;
  ircd_vsnprintf(to ? to : &me, l->text, sizeof(l->text), pattern, vl);
}
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  va_list vl;

  if (!lines_wanted) {
    assert_string_equal(tok, TOK_BOUNCER_TRANSFER);
    bxv_lines++;
    return;
  }
  va_start(vl, pattern);
  line_note(from, tok, NULL, one, pattern, vl);
  va_end(vl);
}
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list vl;

  if (!lines_wanted)
    fail_msg("sendcmdto_one called");
  va_start(vl, pattern);
  line_note(from, tok, to, NULL, pattern, vl);
  va_end(vl);
}
/* A channel's modes: what the case set (chan_modes), no parameters. */
void channel_modes(struct Client *cptr, char *mbuf, char *pbuf, int buflen,
                   struct Channel *chptr, struct Membership *member)
{
  strcpy(mbuf, chan_modes);
  *pbuf = '\0';
}
struct Client *findNUser(const char *yxx) { return bxv_device; }
struct Channel *hSeekChannel(const char *name) { return chan; }
/* Every channel: the one channel of these cases. */
struct Channel *GlobalChannelList;
/* A +Z channel's plaintext devices leave it: each one counted, and taken
 * off the member list (the device's own membership only). */
static int sslonly_drops;
void sslonly_drop_plaintext_devices(struct Channel *chptr)
{
  struct Membership **mp;

  for (mp = &chptr->members; *mp; ) {
    struct Membership *m = *mp;
    if (IsMemberAlias(m) && IsBouncerAlias(m->user) && !IsSSL(m->user)) {
      sslonly_drops++;
      *mp = m->next_member;
    } else
      mp = &m->next_member;
  }
}
/* A filing is counted; a case that reads the membership afterwards asks
 * for it to be made too (filing_real). */
static int filing_real, filed_oplevel;
static struct Membership filed_member;
void add_user_to_channel(struct Channel *chptr, struct Client *who,
                         unsigned int flags, int oplevel)
{
  filed++;
  filed_who = who;
  filed_flags = flags;
  filed_oplevel = oplevel;
  if (filing_real) {
    memset(&filed_member, 0, sizeof(filed_member));
    filed_member.user = who;
    filed_member.channel = chptr;
    filed_member.status = flags;
    SetOpLevel(&filed_member, oplevel);
    filed_member.next_member = chptr->members;
    chptr->members = &filed_member;
  }
}
void sendcmdto_one_tags(struct Client *from, const char *cmd,
                        const char *tok, struct Client *to,
                        const char *pattern, ...)
{
  assert_ptr_equal(from, to);
  ircd_strncpy(shown_cmd, cmd, sizeof(shown_cmd));
  shown++;
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

static struct Connection me_con, far_con;
static struct Server me_serv, far_serv;
static struct Client far;                      /* the survivor's server */
static struct fake_client face, phone, tablet, erin, survivor;
static struct Membership members[3];

static void server_init(struct Client *c, struct Connection *con,
                        struct Server *serv, const char *name)
{
  memset(c, 0, sizeof(*c));
  memset(con, 0, sizeof(*con));
  memset(serv, 0, sizeof(*serv));
  cli_connect(c) = con;
  con_client(con) = c;
  cli_serv(c) = serv;
  strcpy(cli_name(c), name);
}

static void user_init(struct fake_client *f, struct Client *server,
                      const char *nick)
{
  memset(f, 0, sizeof(*f));
  cli_user(&f->cli) = &f->user;
  cli_status(&f->cli) = STAT_USER;
  f->user.server = server;
  if (server == &me) {
    cli_connect(&f->cli) = &f->con;
    con_client(&f->con) = &f->cli;
  } else
    cli_connect(&f->cli) = cli_connect(server);
  strcpy(cli_name(&f->cli), nick);
}

static void join(int slot, struct fake_client *f, unsigned int status)
{
  struct Membership *m = &members[slot];

  memset(m, 0, sizeof(*m));
  m->user = &f->cli;
  m->channel = chan;
  m->status = status;
  m->next_member = chan->members;
  chan->members = m;
}

/** #sw with erin, the face (its membership @a face_status) and the
 * face's device here; the survivor is another server's user. */
static void world(unsigned int face_status)
{
  server_init(&me, &me_con, &me_serv, "hub.test");
  cli_status(&me) = STAT_ME;
  server_init(&far, &far_con, &far_serv, "leaf.test");
  cli_status(&far) = STAT_SERVER;
  his = me;

  user_init(&face, &me, "dave");
  user_init(&phone, &me, "dave");
  SetBouncerAlias(&phone.cli);
  phone.user.alias_primary = &face.cli;
  /* a second device of the face, in no channel yet */
  user_init(&tablet, &me, "dave");
  SetBouncerAlias(&tablet.cli);
  tablet.user.alias_primary = &face.cli;
  user_init(&erin, &me, "erin");
  user_init(&survivor, &far, "dave");

  free(chan);
  chan = calloc(1, sizeof(*chan) + sizeof("#sw"));
  assert_non_null(chan);
  strcpy(chan->chname, "#sw");
  join(0, &erin, 0);
  join(1, &phone, CHFL_ALIAS);
  join(2, &face, face_status);

  msgid_off = 0;
  serv_kicks = chan_kicks = ntold = 0;
  serv_kick_from = serv_kick_butone = NULL;
  memset(told, 0, sizeof(told));
  kick_rows = kick_row_wanted = 0;
  kick_row_victim[0] = kick_row_msgid[0] = '\0';
  removed = 0;
  removed_who = NULL;
  inbound = &far;
  echo_time[0] = echo_msgid[0] = echo_join[0] = echo_order[0] = '\0';
  memset(echo_order, 0, sizeof(echo_order));
  echo_time_sets = 0;
  last_reply = 0;
  last_reply_to = NULL;
  require_tls = bouncer_on = 0;
  max_aliases = 4;
  hold_pref = 0;
  CurrentTime = 1700000000;
  notes = 0;
  note_to = NULL;
  note_code[0] = note_text[0] = '\0';
  log_kept = 0;
  last_log[0] = '\0';
  memset(accountHash, 0, sizeof(accountHash));
  bxv_device = &tablet.cli;
  bxv_lines = filed = shown = 0;
  filed_who = NULL;
  filed_flags = 0;
  filing_real = filed_oplevel = 0;
  shown_cmd[0] = '\0';
  nlines = lines_wanted = 0;
  chan_modes = "+";
  HighestFd = -1;
  memset(LocalClientArray, 0, sizeof(LocalClientArray));
  relay_asks = NULL;                    /* each case makes its own */
}

/** What every swap kick does, whoever is told here: the KICK of the
 * survivor, as its own server's, toward every link but the survivor's;
 * the face off the channel; the inbound link put back. */
static void assert_kicked_everywhere_else(void)
{
  assert_int_equal(serv_kicks, 1);
  assert_ptr_equal(serv_kick_from, &far);
  assert_ptr_equal(serv_kick_butone, &survivor.cli);
  assert_int_equal(removed, 1);
  assert_ptr_equal(removed_who, &face.cli);
  assert_ptr_equal(inbound, &far);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** A face the channel saw: the channel is told, nobody one by one, and
 * the KICK is stored under its msgid. */
static void a_seen_face_is_kicked_before_the_channel(void **state)
{
  world(0);
  bounce_swap_kick(chan, &face.cli, &survivor.cli, "its admission modes");

  assert_int_equal(chan_kicks, 1);
  assert_int_equal(ntold, 0);
#ifdef USE_ROCKSDB
  assert_int_equal(kick_rows, 1);
  assert_int_equal(kick_row_wanted, 1);
  assert_string_equal(kick_row_victim, "dave");
  assert_string_equal(kick_row_msgid, "ABAAAZp6]R57AB");
#endif
  assert_kicked_everywhere_else();
}

/** A face still hidden (+D): its own connections here are told -- the
 * user and its device -- the channel is not, erin is not, and no row is
 * stored. */
static void a_hidden_face_is_kicked_before_its_own_connections(void **state)
{
  world(CHFL_DELAYED);
  bounce_swap_kick(chan, &face.cli, &survivor.cli, "its admission modes");

  assert_int_equal(chan_kicks, 0);
  assert_int_equal(ntold, 2);
  assert_true(was_told(&face.cli));
  assert_true(was_told(&phone.cli));
  assert_false(was_told(&erin.cli));
  assert_int_equal(kick_rows, 0);
  assert_kicked_everywhere_else();
}

/** With msgids off there is no row for a seen face either (as before). */
static void no_row_without_a_msgid(void **state)
{
  world(0);
  msgid_off = 1;
  bounce_swap_kick(chan, &face.cli, &survivor.cli, "its admission modes");

  assert_int_equal(chan_kicks, 1);
  assert_int_equal(kick_rows, 0);
  assert_kicked_everywhere_else();
}

/** The JOIN a device is sent carries the id and the time it is handed:
 * the time to the millisecond, as the server-time tag writes it.  Then
 * the topic, the read marker and NAMES, in that order. */
static void a_device_join_echo_carries_the_id_and_time_given(void **state)
{
  world(0);
  strcpy(chan->topic, "a topic");

  /* 2026-11-13T02:00:00.123Z */
  bounce_alias_join_echo(&phone.cli, chan, "ABAAAZp6]R57AB", 1794535200123ULL);

  assert_string_equal(echo_msgid, "ABAAAZp6]R57AB");
  assert_int_equal(echo_time_sets, 1);
  assert_string_equal(echo_time, "2026-11-13T02:00:00.123Z");
  assert_string_equal(echo_join, ":%H");
  assert_string_equal(echo_order, "JTWMN");
}

/** No id and no time given (FEAT_MSGID off): none armed; the extended
 * form for a device that asked for it; no NAMES for one that asked for
 * none; no topic lines without a topic. */
static void a_device_join_echo_without_an_event(void **state)
{
  world(0);
  CapSet(cli_active_own(&phone.cli), CAP_EXTJOIN);
  CapSet(cli_active_own(&phone.cli), CAP_NOIMPLICITNAMES);

  bounce_alias_join_echo(&phone.cli, chan, NULL, 0);

  assert_string_equal(echo_msgid, "");
  assert_int_equal(echo_time_sets, 0);
  assert_string_equal(echo_join, "%H %s :%s");
  assert_string_equal(echo_order, "JM");
}

/** A BX V + for a plaintext device and a +Z channel files nothing: the
 * device is told 469 and is shown no JOIN.  (A +Z that crossed the line,
 * or a line that waited for its BX C, would otherwise put back the
 * device the +Z's drop took out.)  The line still goes on: each server
 * decides for its own copy. */
static void bx_v_plus_keeps_a_plaintext_device_out_of_plus_z(void **state)
{
  world(CHFL_CHANOP);
  chan->mode.exmode |= EXMODE_SSLONLY;

  bounce_visibility_membership("ABAAC", "#sw", 1);

  assert_int_equal(bxv_lines, 1);
  assert_int_equal(filed, 0);
  assert_int_equal(shown, 0);
  assert_int_equal(last_reply, ERR_SSLONLYCHAN);
  assert_ptr_equal(last_reply_to, &tablet.cli);
}

/** The same line for a TLS device of the session files it, under its
 * primary's status, and shows it the JOIN. */
static void bx_v_plus_files_a_tls_device_into_plus_z(void **state)
{
  world(CHFL_CHANOP);
  chan->mode.exmode |= EXMODE_SSLONLY;
  SetSSL(&tablet.cli);

  bounce_visibility_membership("ABAAC", "#sw", 1);

  assert_int_equal(bxv_lines, 1);
  assert_int_equal(filed, 1);
  assert_ptr_equal(filed_who, &tablet.cli);
  assert_int_equal(filed_flags, CHFL_ALIAS | CHFL_CHANOP);
  assert_int_equal(shown, 1);
  assert_string_equal(shown_cmd, "JOIN");
  assert_int_equal(last_reply, 0);
}

/** And a plaintext device goes into a channel that is not +Z. */
static void bx_v_plus_files_a_plaintext_device_without_plus_z(void **state)
{
  world(0);

  bounce_visibility_membership("ABAAC", "#sw", 1);

  assert_int_equal(filed, 1);
  assert_ptr_equal(filed_who, &tablet.cli);
  assert_int_equal(filed_flags, CHFL_ALIAS);
  assert_int_equal(shown, 1);
  assert_int_equal(last_reply, 0);
}

/* The account "dave" has one session, whose primary is the face. */
static struct AccountSessions dave_sessions;
static struct BouncerSession dave_session;
static void a_session_of_dave(void)
{
  memset(&dave_sessions, 0, sizeof(dave_sessions));
  memset(&dave_session, 0, sizeof(dave_session));
  strcpy(dave_sessions.as_account, "dave");
  strcpy(dave_session.hs_account, "dave");
  dave_session.hs_client = &face.cli;
  dave_sessions.as_sessions = &dave_session;
  dave_sessions.as_count = 1;
  accountHash[account_hash("dave")] = &dave_sessions;
}

static void a_live_session_of_dave(void);

/** A login made on a registered plaintext connection under
 * BOUNCER_REQUIRE_TLS, to an account that has a session a TLS login would
 * go into: told it is beside the session, why, and what to do -- once for
 * the connection, whatever logs in on it again. */
static void a_later_plaintext_login_is_told_it_is_beside_once(void **state)
{
  a_live_session_of_dave();
  require_tls = 1;
  /* erin is a registered connection of ours, plaintext, in no session */

  bounce_tls_login_beside(&erin.cli, "dave", NULL);

  assert_int_equal(notes, 1);
  assert_ptr_equal(note_to, &erin.cli);
  assert_string_equal(note_code, "TLS_REQUIRED");
  assert_non_null(strstr(note_text, "beside your bouncer session"));
  assert_non_null(strstr(note_text, "reconnect with TLS"));

  /* a second login on the same connection: nothing more */
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  bounce_tls_login_note(&erin.cli, "dave");
  bounce_tls_login_note(&erin.cli, NULL);
  assert_int_equal(notes, 1);
}

/** The NOTE promises a session only where a TLS login would get it.
 * Beside a session no login can go into -- its primary logged in to
 * another account now; held where nothing here reaches it; no room for
 * another device -- a TLS login registers alone or is refused, so the
 * plaintext one is told it is beside the account's session and why, and
 * is not told to reconnect with TLS "to use it".  The same text on both
 * paths: a later login (bounce_tls_login_beside()) and a registration
 * (register_user() calls bounce_tls_login_note() with the account).
 * With no session of the account there is nothing to be beside. */
static void the_note_promises_a_session_only_where_tls_would_get_it(void **state)
{
  /* the primary is another identity now: passed over */
  a_live_session_of_dave();
  require_tls = 1;
  strcpy(face.user.account, "renamed");
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 1);
  assert_string_equal(note_code, "TLS_REQUIRED");
  assert_non_null(strstr(note_text, "beside your account's bouncer session"));
  assert_non_null(strstr(note_text, "TLS connections only"));
  assert_null(strstr(note_text, "reconnect"));

  /* ... and at registration */
  a_live_session_of_dave();
  require_tls = 1;
  strcpy(face.user.account, "renamed");
  bounce_tls_login_note(&erin.cli, "dave");
  assert_int_equal(notes, 1);
  assert_null(strstr(note_text, "reconnect"));

  /* held, by nothing this server can reach: passed over */
  a_live_session_of_dave();
  require_tls = 1;
  dave_session.hs_state = BOUNCE_HOLDING;
  dave_session.hs_client = NULL;
  strcpy(dave_session.hs_ghost_numeric, "ACAAA");
  bxv_device = NULL;                              /* findNUser(): nobody */
  bounce_tls_login_note(&erin.cli, "dave");
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "beside your account's bouncer session"));
  assert_null(strstr(note_text, "reconnect"));

  /* no room: a TLS login is the duplicate that is refused */
  a_live_session_of_dave();
  require_tls = 1;
  dave_session.hs_alias_count = max_aliases;
  bounce_tls_login_note(&erin.cli, "dave");
  assert_int_equal(notes, 1);
  assert_null(strstr(note_text, "reconnect"));

  /* the control: room again, and the promise is back */
  a_live_session_of_dave();
  require_tls = 1;
  bounce_tls_login_note(&erin.cli, "dave");
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "beside your bouncer session"));
  assert_non_null(strstr(note_text, "reconnect with TLS to use it"));

  /* no session of the account, named or not */
  a_live_session_of_dave();
  require_tls = 1;
  bounce_tls_login_note(&erin.cli, "nobody");
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "without a bouncer session"));
  a_live_session_of_dave();
  require_tls = 1;
  bounce_tls_login_note(&erin.cli, NULL);
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "without a bouncer session"));
}

/** A later login is told by the Keycloak id it brought, not by the one an
 * earlier login left on the connection.  A SASL login on a registered
 * connection is told inside its AUTHENTICATE line's answer, before its
 * account and id are on the client (sasl_login_apply()), so the id is
 * handed over.  A session of another Keycloak user of the same account
 * name is one a TLS login with this id would be refused: nothing is
 * promised.  The login's own session is promised, also while the client
 * still carries the id of the account it is leaving.  A login that
 * brought no id conflicts with nothing, as at a registration. */
static void a_later_login_is_told_by_the_keycloak_id_it_brings(void **state)
{
  static const char own[] = "AAAAAAAAAAAAAAAAAAAAAA";
  static const char other[] = "BBBBBBBBBBBBBBBBBBBBBB";

  /* another Keycloak user's session; the client carries no id yet */
  a_live_session_of_dave();
  require_tls = 1;
  strcpy(dave_session.hs_kc_id, other);
  assert_string_equal(erin.user.kc_id, "");
  bounce_tls_login_beside(&erin.cli, "dave", own);
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "beside your account's bouncer session"));
  assert_null(strstr(note_text, "reconnect"));

  /* this login's session; the client still carries another account's id */
  a_live_session_of_dave();
  require_tls = 1;
  strcpy(dave_session.hs_kc_id, own);
  strcpy(face.user.kc_id, own);
  strcpy(erin.user.kc_id, other);
  bounce_tls_login_beside(&erin.cli, "dave", own);
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "reconnect with TLS to use it"));

  /* no id with the login: the one on the client is not read in its place */
  a_live_session_of_dave();
  require_tls = 1;
  strcpy(dave_session.hs_kc_id, own);
  strcpy(face.user.kc_id, own);
  strcpy(erin.user.kc_id, other);
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 1);
  assert_non_null(strstr(note_text, "reconnect with TLS to use it"));
}

/** Nothing where the rule does not apply: the setting off, the bouncer off
 * for the connection, a TLS connection, an account with no session, a
 * connection not registered yet (register_user() tells that one), another
 * server's user, and a member of the session (its primary; a device). */
static void a_later_login_is_told_nothing_where_the_rule_does_not_apply(void **state)
{
  world(0);
  bouncer_on = 1;
  a_session_of_dave();

  require_tls = 0;
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 0);

  require_tls = 1;
  /* The bouncer off for this connection (BOUNCER_ENABLE is off by default
   * where BOUNCER_REQUIRE_TLS is on): this server still knows the
   * account's session, as every server of the network does, but no login
   * here goes into a session, TLS or not.  The setting kept this one out
   * of nothing: no NOTE, and no line in the log. */
  bouncer_on = 0;
  log_kept = 1;
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 0);
  assert_string_equal(last_log, "");
  assert_false(cli_bnc_tls_noted(&erin.cli));
  log_kept = 0;
  bouncer_on = 1;

  SetSSL(&erin.cli);
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 0);
  ClearSSL(&erin.cli);

  bounce_tls_login_beside(&erin.cli, "nobody", NULL);   /* no session of that account */
  bounce_tls_login_beside(&erin.cli, "", NULL);
  bounce_tls_login_beside(&erin.cli, NULL, NULL);
  assert_int_equal(notes, 0);

  cli_status(&erin.cli) = STAT_UNKNOWN;           /* not registered yet */
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 0);
  cli_status(&erin.cli) = STAT_USER;

  bounce_tls_login_beside(&survivor.cli, "dave", NULL); /* another server's user */
  assert_int_equal(notes, 0);

  /* the session's own primary and its device, plaintext from before the
   * setting was on: in the session, not beside it */
  SetAccount(&face.cli);
  strcpy(face.user.account, "dave");
  bounce_tls_login_beside(&face.cli, "dave", NULL);
  bounce_tls_login_beside(&phone.cli, "dave", NULL);
  assert_int_equal(notes, 0);

  /* and erin, where it does apply, is still told */
  bounce_tls_login_beside(&erin.cli, "dave", NULL);
  assert_int_equal(notes, 1);
}

/* ------------------------------------------------------------------ */
/* A registration's session: the real bounce_auto_resume()             */
/* ------------------------------------------------------------------ */

/** The bouncer on; "dave" has one live session whose primary is the
 * face, a client of ours, logged in to it. */
static void a_live_session_of_dave(void)
{
  world(0);
  bouncer_on = 1;
  a_session_of_dave();
  dave_session.hs_state = BOUNCE_ACTIVE;
  strcpy(dave_session.hs_sessid, "sess1");
  SetAccount(&face.cli);
  strcpy(face.user.account, "dave");
}

/** @a f registers logged in to "dave": bounce_auto_resume()'s answer and
 * the session it names (the call must set it: it starts as rubbish). */
static int registers(struct fake_client *f, struct BouncerSession **out)
{
  time_t since = 0;

  SetAccount(&f->cli);
  strcpy(f->user.account, "dave");
  *out = (struct BouncerSession *)f;
  return bounce_auto_resume(&f->cli, out, &since);
}

/** BOUNCER_REQUIRE_TLS, a plaintext login at registration to an account
 * whose session is live here: beside it -- BOUNCE_RESUME_PLAINTEXT, with
 * the session it is beside -- never a device of it and never refused.
 * The same when the session has no room for another device, where the
 * answer used to be the duplicate's refusal.  The decision itself tells
 * nobody and changes nothing (register_user() sends the NOTE). */
static void a_plaintext_registration_is_beside_its_accounts_session(void **state)
{
  struct BouncerSession *out;

  a_live_session_of_dave();
  require_tls = 1;

  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_PLAINTEXT);
  assert_ptr_equal(out, &dave_session);

  dave_session.hs_alias_count = max_aliases;      /* no room */
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_PLAINTEXT);
  assert_ptr_equal(out, &dave_session);

  assert_int_equal(notes, 0);
  assert_ptr_equal(dave_session.hs_client, &face.cli);
  assert_int_equal(dave_session.hs_state, BOUNCE_ACTIVE);
  assert_false(IsBouncerAlias(&erin.cli));
}

/** The controls: a TLS login under the setting, and a plaintext one with
 * the setting off, become a device of the session; with no room both
 * are the duplicate that is refused.  Only the plaintext login the
 * setting keeps out is beside. */
static void a_login_the_setting_lets_in_is_a_device_or_a_duplicate(void **state)
{
  struct BouncerSession *out;

  a_live_session_of_dave();
  require_tls = 1;
  SetSSL(&erin.cli);
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_ALIAS_LOCAL);
  assert_ptr_equal(out, &dave_session);
  dave_session.hs_alias_count = max_aliases;
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_REJECT_DUPLICATE);
  assert_ptr_equal(out, &dave_session);

  a_live_session_of_dave();
  require_tls = 0;
  assert_false(IsSSL(&erin.cli));
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_ALIAS_LOCAL);
  assert_ptr_equal(out, &dave_session);
  dave_session.hs_alias_count = max_aliases;
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_REJECT_DUPLICATE);
}

/** A session no login can go into -- its primary is logged in to another
 * account now (a services rename under it) -- is passed over.  A TLS
 * login registers alone, with no word.  A plaintext one under the setting
 * is beside it all the same, and is told so: BOUNCE_RESUME_PLAINTEXT with
 * the account's session. */
static void a_plaintext_registration_is_beside_a_session_passed_over(void **state)
{
  struct BouncerSession *out;

  a_live_session_of_dave();
  strcpy(face.user.account, "renamed");
  require_tls = 1;
  log_kept = 1;

  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_PLAINTEXT);
  assert_ptr_equal(out, &dave_session);
  /* the log says what else stood in the way, as a TLS login's does */
  assert_non_null(strstr(last_log, "beside session sess1"));
  assert_non_null(strstr(last_log, "primary dave is not that identity "
                                   "(account renamed)"));
  assert_non_null(strstr(last_log, "plaintext under BOUNCER_REQUIRE_TLS"));

  SetSSL(&erin.cli);
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_NONE);
  assert_null(out);
  assert_non_null(strstr(last_log, "primary dave is not that identity "
                                   "(account renamed)"));

  /* held where nothing here reaches it: passed over too, and said */
  a_live_session_of_dave();
  require_tls = 1;
  log_kept = 1;
  dave_session.hs_state = BOUNCE_HOLDING;
  dave_session.hs_client = NULL;
  strcpy(dave_session.hs_ghost_numeric, "ACAAA");
  bxv_device = NULL;                              /* findNUser(): nobody */
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_PLAINTEXT);
  assert_ptr_equal(out, &dave_session);
  assert_non_null(strstr(last_log, "beside session sess1"));
  assert_non_null(strstr(last_log, "no login can join"));

  /* a session it would have gone into: no other reason to give */
  a_live_session_of_dave();
  require_tls = 1;
  log_kept = 1;
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_PLAINTEXT);
  assert_non_null(strstr(last_log, "beside session sess1: plaintext under "
                                   "BOUNCER_REQUIRE_TLS"));
}

/** A plaintext login under the setting to an account with no session.
 * With hold on for the account it would have made one: it makes none and
 * is told why (BOUNCE_RESUME_PLAINTEXT, no session to name).  With no
 * hold stored (and none by default) no login would have made one, so
 * there is nothing to tell: BOUNCE_RESUME_NONE. */
static void a_plaintext_registration_without_a_session_makes_none(void **state)
{
  struct BouncerSession *out;

  world(0);
  bouncer_on = 1;
  require_tls = 1;

  hold_pref = '1';
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_PLAINTEXT);
  assert_null(out);

  hold_pref = 0;
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_NONE);
  assert_null(out);

  hold_pref = '0';                                /* opted out */
  assert_int_equal(registers(&erin, &out), BOUNCE_RESUME_NONE);
  assert_null(out);
}

/** bounce_tls_kept_out(): the connection BOUNCER_REQUIRE_TLS left outside
 * every session -- ours, registered, logged in, plaintext, the setting on,
 * the bouncer on for it, and a member of no session (whether or not its
 * account has one).  Not a member of a session, plaintext as it may be:
 * its primary and its devices from before the setting was on stay what
 * they were.  And nobody where the bouncer is off (BOUNCER_ENABLE is off
 * by default while BOUNCER_REQUIRE_TLS is on by default): there the
 * setting keeps a plaintext login out of nothing. */
static void the_setting_keeps_out_a_plaintext_login_in_no_session(void **state)
{
  a_live_session_of_dave();
  SetAccount(&erin.cli);
  strcpy(erin.user.account, "dave");

  /* the setting off: nobody is kept out */
  require_tls = 0;
  assert_false(bounce_tls_kept_out(&erin.cli));

  require_tls = 1;
  assert_true(bounce_tls_kept_out(&erin.cli));

  /* the bouncer off for it: no session to be kept out of */
  bouncer_on = 0;
  assert_false(bounce_tls_kept_out(&erin.cli));
  bouncer_on = 1;

  /* an account with no session: kept from making one all the same */
  strcpy(erin.user.account, "nobody");
  assert_true(bounce_tls_kept_out(&erin.cli));
  strcpy(erin.user.account, "dave");

  SetSSL(&erin.cli);                              /* a TLS connection */
  assert_false(bounce_tls_kept_out(&erin.cli));
  ClearSSL(&erin.cli);

  ClrFlag(&erin.cli, FLAG_ACCOUNT);               /* logged out */
  assert_false(bounce_tls_kept_out(&erin.cli));
  SetAccount(&erin.cli);

  cli_status(&erin.cli) = STAT_UNKNOWN;           /* not registered yet */
  assert_false(bounce_tls_kept_out(&erin.cli));
  cli_status(&erin.cli) = STAT_USER;

  /* the session's own plaintext primary and its plaintext device */
  assert_false(IsSSL(&face.cli));
  assert_false(bounce_tls_kept_out(&face.cli));
  assert_false(bounce_tls_kept_out(&phone.cli));

  SetAccount(&survivor.cli);                      /* another server's user */
  strcpy(survivor.user.account, "dave");
  assert_false(bounce_tls_kept_out(&survivor.cli));
  assert_false(bounce_tls_kept_out(NULL));

  assert_true(bounce_tls_kept_out(&erin.cli));    /* and erin still is */
}

/* ------------------------------------------------------------------ */
/* The same-link successor takes over the channels                     */
/* ------------------------------------------------------------------ */

/** The face's one membership, as the list a user's channels are walked
 * by. */
static struct Membership *the_faces_membership(void)
{
  face.user.channel = &members[2];
  members[2].next_channel = NULL;
  return &members[2];
}

/** The successor of a client takes that client's channels here as the
 * server that merged the two gave them to it: the status, the op level
 * and the JOIN's own id and time.  The membership it is taken from is
 * left as it is, for the conversion that follows. */
static void a_successor_takes_the_channels_of_the_client_it_follows(void **state)
{
  struct Membership *m, *nm;

  world(CHFL_CHANOP | CHFL_VOICE);
  m = the_faces_membership();
  SetOpLevel(m, 3);
  strcpy(m->join_msgid, "ABAAAZp6]R57AB");
  m->join_tv.tv_sec = 1794500000;
  m->join_tv.tv_usec = 5;
  filing_real = 1;

  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 1);

  assert_int_equal(filed, 1);
  assert_ptr_equal(filed_who, &survivor.cli);
  assert_int_equal(filed_flags, CHFL_CHANOP | CHFL_VOICE);
  assert_int_equal(filed_oplevel, 3);
  nm = find_member_link(chan, &survivor.cli);
  assert_non_null(nm);
  assert_string_equal(nm->join_msgid, "ABAAAZp6]R57AB");
  assert_int_equal(nm->join_tv.tv_sec, 1794500000);
  assert_int_equal(nm->join_tv.tv_usec, 5);
  assert_int_equal(m->status, CHFL_CHANOP | CHFL_VOICE);
  /* nobody is told: the nick never left */
  assert_int_equal(chan_kicks + ntold + shown + serv_kicks + removed, 0);
}

/** A JOIN the channel was not shown yet (+D) is taken as one. */
static void a_successor_takes_a_hidden_membership_hidden(void **state)
{
  world(CHFL_DELAYED);
  the_faces_membership();

  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 1);
  assert_int_equal(filed_flags, CHFL_DELAYED);
}

/** Nothing is taken that is not a user's own membership in a channel the
 * successor can be in and is not in: a channel it is in already, a
 * membership held as a device, a zombie's, a local channel. */
static void a_successor_takes_only_what_the_other_holds_as_a_user(void **state)
{
  static struct Membership theirs;

  world(CHFL_CHANOP);                       /* the successor is in it */
  the_faces_membership();
  memset(&theirs, 0, sizeof(theirs));
  theirs.user = &survivor.cli;
  theirs.channel = chan;
  theirs.next_member = chan->members;
  chan->members = &theirs;
  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 0);

  world(CHFL_CHANOP | CHFL_ALIAS);          /* held as a device */
  the_faces_membership();
  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 0);

  world(CHFL_CHANOP | CHFL_ZOMBIE);         /* kicked, not yet gone */
  the_faces_membership();
  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 0);

  world(CHFL_CHANOP);                       /* a channel of one server */
  the_faces_membership();
  chan->chname[0] = '&';
  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 0);

  world(CHFL_CHANOP);                       /* in no channel at all */
  face.user.channel = NULL;
  assert_int_equal(successor_take_channels(&face.cli, &survivor.cli), 0);
  assert_int_equal(successor_take_channels(NULL, &survivor.cli), 0);
  assert_int_equal(successor_take_channels(&face.cli, NULL), 0);

  assert_int_equal(filed, 0);
}

/* ------------------------------------------------------------------ */
/* The channels a swap handed over behind a held-back burst           */
/* ------------------------------------------------------------------ */

static struct Client other;                    /* a third server */
static struct Connection other_con;
static struct Server other_serv;
static struct Client beyond;                   /* a server behind far */
static struct Server beyond_serv;
static struct DLink down_far, down_other;
static struct Membership followed[4];

/** A membership that is on its channel's member list and on its user's
 * channel list. */
static void follow(int slot, struct fake_client *f, unsigned int status)
{
  struct Membership *m = &followed[slot];

  memset(m, 0, sizeof(*m));
  m->user = &f->cli;
  m->channel = chan;
  m->status = status;
  m->next_member = chan->members;
  chan->members = m;
  m->next_channel = f->user.channel;
  f->user.channel = m;
}

/** No device of ours in #sw: the survivor alone on the member list
 * (follow() puts the face, slot 1, at its head). */
static void no_device_in_the_channel(void)
{
  chan->members = &followed[0];
  followed[0].next_member = NULL;
}

/** After a swap behind a held-back burst: the face and its phone are
 * devices of the survivor, a user behind the link `far`; #sw has the
 * survivor (its membership @a status, made here and not yet told to its
 * own server) and the face as its device.  Two links, both speaking BX. */
static void followed_world(unsigned int status)
{
  world(0);
  server_init(&other, &other_con, &other_serv, "leaf2.test");
  cli_status(&other) = STAT_SERVER;
  SetFlag(&far, FLAG_IRCV3AWARE);
  SetFlag(&other, FLAG_IRCV3AWARE);
  strcpy(cli_yxx(&me), "AA");
  strcpy(cli_yxx(&far), "AB");
  strcpy(cli_yxx(&other), "AC");
  strcpy(cli_yxx(&face.cli), "AAB");
  strcpy(cli_yxx(&phone.cli), "AAC");
  strcpy(cli_yxx(&survivor.cli), "AAD");
  memset(&down_far, 0, sizeof(down_far));
  memset(&down_other, 0, sizeof(down_other));
  down_far.value.cptr = &far;
  down_far.next = &down_other;
  down_other.value.cptr = &other;
  me_serv.down = &down_far;

  /* A server behind far, linked through it; nobody's server yet. */
  memset(&beyond, 0, sizeof(beyond));
  memset(&beyond_serv, 0, sizeof(beyond_serv));
  cli_connect(&beyond) = cli_connect(&far);
  cli_serv(&beyond) = &beyond_serv;
  beyond_serv.up = &far;
  cli_status(&beyond) = STAT_SERVER;
  strcpy(cli_name(&beyond), "leaf3.test");
  strcpy(cli_yxx(&beyond), "AD");
  far_serv.up = &me;

  SetBouncerAlias(&face.cli);
  face.user.alias_primary = &survivor.cli;
  phone.user.alias_primary = &survivor.cli;
  chan->members = NULL;
  chan->creationtime = 1699990000;
  chan->next = NULL;
  GlobalChannelList = chan;
  follow(0, &survivor, status | CHFL_UNTOLD);
  follow(1, &face, CHFL_ALIAS);
  untold_marks = 1;
  sslonly_drops = 0;
  LocalClientArray[0] = &face.cli;
  LocalClientArray[1] = &phone.cli;
  HighestFd = 1;
  inbound = NULL;
  lines_wanted = 1;
}

static void assert_line(int i, struct Client *from, const char *tok,
                        struct Client *to, const char *text)
{
  assert_true(i < nlines);
  assert_ptr_equal(lines[i].from, from);
  assert_string_equal(lines[i].tok, tok);
  assert_ptr_equal(lines[i].to, to);
  assert_string_equal(lines[i].text, text);
}

/** A burst's word of a channel a swap handed to a primary of the link's
 * side while the burst was held back, to that link alone and in this
 * order: the channel's modes at its timestamp, the device's JOIN (the
 * primary's own server makes it its client's), the modes again, the
 * primary's status there, and the device's own membership.  Said once:
 * the primary's own server knows it from then on. */
static void a_burst_says_the_channel_a_swap_handed_over_behind_it(void **state)
{
  followed_world(CHFL_CHANOP | CHFL_VOICE);
  chan_modes = "+nt";

  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 5);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000 +nt");
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(2, &me, TOK_BURST, &far, "#sw 1699990000 +nt");
  assert_line(3, &me, TOK_MODE, &far, "#sw +ov ABAAD ABAAD 1699990000");
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAB +#sw");
  /* a burst's lines are its own: the line being handled is put back */
  assert_null(inbound);

  assert_false(followed[0].status & CHFL_UNTOLD);
  nlines = 0;
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
}

/** A primary with no status there gets no MODE, and a channel with no
 * modes a BURST that names none. */
static void an_untold_channel_without_status_or_modes(void **state)
{
  followed_world(0);

  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 4);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(2, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAB +#sw");
}

/** Two devices of one primary in one channel: the channel is said once,
 * by the first of them on its member list. */
static void a_channel_two_devices_follow_in_is_said_once(void **state)
{
  followed_world(CHFL_CHANOP);
  follow(2, &phone, CHFL_ALIAS);

  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 5);
  assert_line(1, &phone.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ABAAD 1699990000");
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAC +#sw");
}

/** Only the link the primary is behind is told: every other link learns
 * the primary's membership from the channel's own burst. */
static void a_link_the_primary_is_not_behind_is_told_nothing(void **state)
{
  followed_world(CHFL_CHANOP);

  bounce_settle_untold_channels(&other);

  assert_int_equal(nlines, 0);
  assert_true(followed[0].status & CHFL_UNTOLD);
}

/** Nothing is said or done where there is nothing to settle: the
 * primary's own server knows the membership (it said it itself, or was
 * told at the swap), the primary is not in the channel here, the primary
 * was kicked and is not gone yet, the channel is one server's own, or the
 * link does not speak BX. */
static void nothing_is_said_where_nothing_was_handed_over(void **state)
{
  followed_world(CHFL_CHANOP);              /* its own server knows it */
  followed[0].status &= ~CHFL_UNTOLD;
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);

  followed_world(CHFL_CHANOP);              /* the primary is not in it */
  chan->members = &followed[1];
  followed[1].next_member = NULL;
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);

  followed_world(CHFL_CHANOP | CHFL_ZOMBIE);  /* the primary was kicked */
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);

  followed_world(CHFL_CHANOP);              /* a channel of one server */
  chan->chname[0] = '&';
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);

  followed_world(CHFL_CHANOP);              /* a link without BX */
  ClrFlag(&far, FLAG_IRCV3AWARE);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);

  bounce_settle_untold_channels(NULL);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_int_equal(removed, 0);
}

/** The KICK a settle sends: the primary leaves the channel here and
 * toward every link but its own, as its own server's (that server never
 * had it there); nothing goes to its own server's link. */
static void assert_settled_by_a_kick(void)
{
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 1);
  assert_ptr_equal(serv_kick_from, &far);
  assert_ptr_equal(serv_kick_butone, &survivor.cli);
  assert_int_equal(removed, 1);
  assert_ptr_equal(removed_who, &survivor.cli);
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);
}

/** No device of ours that follows the primary is left in the channel to
 * say it: nothing here can tell the primary's own server, and the
 * primary leaves (call 4 of the note), so that no server keeps it in the
 * channel alone.  The device follows a user of our own, it was kicked and
 * is not gone yet, it is no device at all, or there is none. */
static void an_untold_channel_no_device_follows_into_is_dropped(void **state)
{
  followed_world(CHFL_CHANOP);              /* a device of our own user */
  face.user.alias_primary = &erin.cli;
  phone.user.alias_primary = &erin.cli;
  log_kept = 1;
  bounce_settle_untold_channels(&far);
  assert_settled_by_a_kick();
  assert_non_null(strstr(last_log, "no device"));

  followed_world(CHFL_CHANOP);              /* kicked, not yet gone */
  followed[1].status |= CHFL_ZOMBIE;
  bounce_settle_untold_channels(&far);
  assert_settled_by_a_kick();

  followed_world(CHFL_CHANOP);              /* not a device at all */
  ClearBouncerAlias(&face.cli);
  bounce_settle_untold_channels(&far);
  assert_settled_by_a_kick();

  followed_world(CHFL_CHANOP);              /* none */
  no_device_in_the_channel();
  bounce_settle_untold_channels(&far);
  assert_settled_by_a_kick();
}

/** While what we have of the primary's side is not complete -- a burst
 * from its link, or from a server between, is not over, or ours to its
 * link is held back -- nothing is said or done, and the mark stays. */
static void an_untold_channel_waits_while_the_survivors_side_is_not_complete(void **state)
{
  followed_world(CHFL_CHANOP);
  SetBurst(&far);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_true(followed[0].status & CHFL_UNTOLD);

  followed_world(CHFL_CHANOP);
  survivor.user.server = &beyond;
  SetBurst(&beyond);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
  assert_true(followed[0].status & CHFL_UNTOLD);
  /* ... until that burst is over */
  ClearBurst(&beyond);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 5);
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ADAAD 1699990000");

  followed_world(CHFL_CHANOP);
  SetBurstGated(&far);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
  assert_true(followed[0].status & CHFL_UNTOLD);
}

/** What "not complete" is (untold_held()): a burst on its way from the
 * primary's server or any server between it and us, or ours to the link
 * held back; only for a link that speaks BX. */
static void the_survivors_side_is_held_while_a_burst_on_the_way_is_not_over(void **state)
{
  followed_world(0);
  assert_false(untold_held(&survivor.cli));
  SetBurst(&far);
  assert_true(untold_held(&survivor.cli));
  ClearBurst(&far);
  SetBurstGated(&far);
  assert_true(untold_held(&survivor.cli));
  ClearBurstGated(&far);

  survivor.user.server = &beyond;
  assert_false(untold_held(&survivor.cli));
  SetBurst(&beyond);
  assert_true(untold_held(&survivor.cli));

  ClrFlag(&far, FLAG_IRCV3AWARE);          /* the swap tells it nothing */
  assert_false(untold_held(&survivor.cli));
}

/** A lost timestamp's winning modes shut the primary out: it leaves the
 * channel, and its own server, which never had it there, hears nothing. */
static void a_refused_untold_channel_is_kicked_away_from_the_survivors_side(void **state)
{
  followed_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_REFUSED;
  log_kept = 1;

  bounce_settle_untold_channels(&far);

  assert_settled_by_a_kick();
  assert_non_null(strstr(last_log, "older channel"));
}

/** The winning modes let it in: the channel is said to its own server,
 * at the timestamp the channel has now, whatever our own channel's
 * modes would have said. */
static void an_admitted_untold_channel_is_said_after_a_lost_timestamp(void **state)
{
  followed_world(0);
  followed[0].status |= CHFL_UNTOLD_JUDGED;
  chan->mode.exmode = EXMODE_OPERONLY;      /* the winner's own +O */

  bounce_settle_untold_channels(&far);

  assert_int_equal(serv_kicks, 0);
  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAB +#sw");
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);
}

/** No lost timestamp: our channel stands, and the swap's own rule
 * (+Z, +O, +a) judges it now, as the swap would have. */
static void an_untold_channel_the_swap_rule_refuses_is_kicked(void **state)
{
  followed_world(CHFL_CHANOP);
  chan->mode.exmode = EXMODE_OPERONLY;
  log_kept = 1;

  bounce_settle_untold_channels(&far);

  assert_settled_by_a_kick();
  assert_non_null(strstr(last_log, "admission modes"));
}

/** Its own server named it in a BURST that did not lose: it is in the
 * channel over there.  Never kicked, whatever the modes, and never said
 * by a JOIN, though a device of ours is there to source one: that server
 * holds the membership, or has just taken it back by its own Net Rider
 * KICK, which a JOIN from here would undo with no admission check.  Its
 * status alone is told. */
static void a_named_untold_channel_tells_only_its_status_whatever_the_modes(void **state)
{
  followed_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_NAMED;
  chan->mode.exmode = EXMODE_OPERONLY;

  bounce_settle_untold_channels(&far);

  assert_int_equal(serv_kicks, 0);
  assert_int_equal(removed, 0);
  assert_int_equal(nlines, 1);
  assert_line(0, &me, TOK_MODE, &far, "#sw +o ABAAD 1699990000");
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);
}

/** The primary's side is complete but our burst to its link is still held
 * back: the judgment is made now.  A refused channel is kicked now (the
 * KICK goes away from that link); its own server hears nothing. */
static void a_refused_untold_channel_is_kicked_while_our_burst_is_held_back(void **state)
{
  followed_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_REFUSED;
  SetBurstGated(&far);

  bounce_settle_untold_channels(&far);

  assert_settled_by_a_kick();
}

/** ... an admitted one waits, marked, for that burst, and is said when it
 * goes out. */
static void an_admitted_untold_channel_waits_for_our_held_back_burst(void **state)
{
  followed_world(CHFL_CHANOP);
  SetBurstGated(&far);

  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_int_equal(removed, 0);
  assert_true(followed[0].status & CHFL_UNTOLD);
  assert_true(untold_marks > 0);

  ClearBurstGated(&far);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 5);
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ABAAD 1699990000");
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);
}

/** In a +Z channel the swap's rule refuses a plaintext device that stays
 * in as the primary's device, whichever of its devices is first on the
 * member list (the one a JOIN would come from can be a TLS one). */
static void a_plaintext_device_in_plus_z_refuses_whichever_device_comes_first(void **state)
{
  followed_world(CHFL_CHANOP);
  follow(2, &phone, CHFL_ALIAS);            /* first on the list */
  SetSSL(&phone.cli);
  SetSSL(&survivor.cli);                    /* the face stays plaintext */
  chan->mode.exmode = EXMODE_SSLONLY;

  bounce_settle_untold_channels(&far);

  assert_settled_by_a_kick();
}

/** ... and with no device of ours left there, its status alone. */
static void a_named_untold_channel_with_no_device_tells_the_status_alone(void **state)
{
  followed_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_NAMED;
  no_device_in_the_channel();

  bounce_settle_untold_channels(&far);

  assert_int_equal(serv_kicks, 0);
  assert_int_equal(nlines, 1);
  assert_line(0, &me, TOK_MODE, &far, "#sw +o ABAAD 1699990000");
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);

  /* With no status, nothing at all. */
  followed_world(0);
  followed[0].status |= CHFL_UNTOLD_NAMED;
  no_device_in_the_channel();
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
}

/** In a +Z channel a plaintext device leaves first (#165: +Z is per
 * connection), and the primary, which its own server has there, stays:
 * its status alone is said. */
static void a_named_untold_channel_in_plus_z_drops_a_plaintext_device(void **state)
{
  followed_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_NAMED;
  chan->mode.exmode = EXMODE_SSLONLY;

  bounce_settle_untold_channels(&far);

  assert_int_equal(sslonly_drops, 1);
  assert_int_equal(serv_kicks, 0);
  assert_int_equal(nlines, 1);
  assert_line(0, &me, TOK_MODE, &far, "#sw +o ABAAD 1699990000");
}

/** A swap while the primary's side is not complete says nothing toward
 * that side: every line goes to the other links, passing the primary's
 * link over, and the membership is marked.  When the side is complete,
 * it is said there. */
static void a_swap_tells_an_incomplete_side_nothing_and_says_it_later(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;       /* as the demote made it */
  untold_marks = 0;
  SetBurst(&far);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_int_equal(nlines, 5);
  assert_line(0, &me, TOK_BURST, &other, "#sw 1699990000");
  assert_line(1, &face.cli, TOK_JOIN, NULL, "#sw 1699990000");
  assert_ptr_equal(lines[1].one, &far);
  assert_line(2, &me, TOK_BURST, &other, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, NULL, "#sw +o ABAAD 1699990000");
  assert_ptr_equal(lines[3].one, &far);
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, NULL, "V AAAAB +#sw");
  assert_ptr_equal(lines[4].one, &far);
  assert_true(followed[0].status & CHFL_UNTOLD);
  assert_true(untold_marks > 0);

  nlines = 0;
  bounce_settle_untold_channels(&far);      /* still bursting */
  assert_int_equal(nlines, 0);

  ClearBurst(&far);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 5);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_false(followed[0].status & CHFL_UNTOLD);
}

/** A swap says the same of each channel it hands over to every link
 * that speaks BX and is not held back, the JOIN and the lines after it
 * by the senders that split a device's line by direction. */
static void a_swap_says_the_channel_to_every_link_not_held_back(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;       /* as the demote made it */
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_int_equal(nlines, 7);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_line(1, &me, TOK_BURST, &other, "#sw 1699990000");
  assert_line(2, &face.cli, TOK_JOIN, NULL, "#sw 1699990000");
  assert_line(3, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_line(4, &me, TOK_BURST, &other, "#sw 1699990000");
  assert_line(5, &me, TOK_MODE, NULL, "#sw +o ABAAD 1699990000");
  assert_line(6, &me, TOK_BOUNCER_TRANSFER, NULL, "V AAAAB +#sw");
  /* no link passed over */
  assert_null(lines[2].one);
  assert_null(lines[5].one);
  assert_null(lines[6].one);
  /* the primary's own server was told */
  assert_false(followed[0].status & CHFL_UNTOLD);
}

/** A link whose burst is held back is passed over by the swap.  When it
 * is the link the primary is behind, the membership is marked: that
 * link's burst says the channel when it goes out
 * (bounce_settle_untold_channels()). */
static void a_swap_passes_over_a_link_whose_burst_is_held_back(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;       /* as the demote made it */
  SetBurstGated(&far);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_int_equal(nlines, 5);
  assert_line(0, &me, TOK_BURST, &other, "#sw 1699990000");
  assert_line(1, &face.cli, TOK_JOIN, NULL, "#sw 1699990000");
  assert_line(2, &me, TOK_BURST, &other, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, NULL, "#sw +o ABAAD 1699990000");
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, NULL, "V AAAAB +#sw");
  assert_true(followed[0].status & CHFL_UNTOLD);

  /* ... and the burst, when it goes out, says it to that link */
  ClearBurstGated(&far);
  nlines = 0;
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 5);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(2, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ABAAD 1699990000");
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAB +#sw");
  assert_false(followed[0].status & CHFL_UNTOLD);
}

/** A held-back link the primary is not behind needs no mark: its own
 * burst names the primary in the channel, as it names any user. */
static void a_held_back_link_the_primary_is_not_behind_marks_nothing(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;       /* as the demote made it */
  SetBurstGated(&other);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_int_equal(nlines, 5);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000");
  assert_false(followed[0].status & CHFL_UNTOLD);
}

/* ------------------------------------------------------------------ */
/* The ask (ship 2b, B2): bounce_relay_ask_begin()                     */
/* ------------------------------------------------------------------ */

/* The asks are kept on the heap. */
void *DoMalloc(size_t len, const char *type, const char *file, int line)
{
  return malloc(len);
}

/* A device's user modes in the BX C an answer restates: none here. */
char *umode_str(struct Client *cptr)
{
  (void)cptr;
  return "";
}

/* The count +H and +P read: not judged here. */
void channel_authusers_add(struct Channel *chptr, int delta)
{
  (void)chptr;
  (void)delta;
}

/* A device of the kept client's own copy, on its server (leaf3). */
static struct fake_client laptop;
/* A local (&) channel our face is in as a device. */
static struct Channel *amp;

/** The relay case at the linking server (here): the survivor is a client
 * of leaf3, behind the link `far` (the server between, both ends of the
 * link announcing 'Y'); our face, the live primary that yielded to it, is
 * its device now, with the phone.  The ask is begun as the NICK handler
 * begins it, before the swap, and the swap hands #sw over. */
static void asked_world(unsigned int status)
{
  struct SLink taken;

  followed_world(status);
  followed[0].status &= ~CHFL_UNTOLD;       /* as the demote made it */
  untold_marks = 0;
  relay_asks = NULL;
  survivor.user.server = &beyond;
  user_init(&laptop, &beyond, "dave");
  strcpy(cli_yxx(&laptop.cli), "AAE");
  bounce_relay_ask_begin(&far, &survivor.cli, &face.cli);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;
  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);
  nlines = 0;
}

/** The ask's PING has gone; nothing else was sent. */
static void asked(void)
{
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 1);
  nlines = 0;
}

/** What BX P <survivor> <face> leaves behind here, naming our own face
 * (the receiver's alias path): the face is a primary with the survivor's
 * status and marks on its own membership, the survivor is gone, and the
 * phone follows the face. */
static void the_face_is_the_primary_now(void)
{
  ClearBouncerAlias(&face.cli);
  face.user.alias_primary = NULL;
  phone.user.alias_primary = &face.cli;
  followed[1].status = followed[0].status & ~CHFL_ALIAS;
  chan->members = &followed[1];
  followed[1].next_member = NULL;
}

/** An ask holds every channel the swap hands over back from its link,
 * whatever that link's side: the swap passes the link over, marks the
 * membership, and the settle neither says nor judges it there. */
static void an_ask_holds_the_channels_back_from_its_link(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;
  untold_marks = 0;
  relay_asks = NULL;
  survivor.user.server = &beyond;
  assert_false(untold_held(&survivor.cli));

  bounce_relay_ask_begin(&far, &survivor.cli, &face.cli);
  assert_true(untold_held(&survivor.cli));
  assert_true(untold_side_open(&survivor.cli));   /* the demote takes all */
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;
  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_int_equal(nlines, 5);
  assert_ptr_equal(lines[1].one, &far);
  assert_true(followed[0].status & CHFL_UNTOLD);

  nlines = 0;
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_true(followed[0].status & CHFL_UNTOLD);
}

/** The question: one PING to the survivor's server, over the ask's link,
 * once. */
static void an_ask_pings_the_kept_clients_server_once(void **state)
{
  asked_world(CHFL_CHANOP);
  inbound = &far;                 /* inside the N's own line */

  bounce_relay_ask_go(&far);

  assert_int_equal(nlines, 1);
  assert_line(0, &me, TOK_PING, &far, "hub.test :leaf3.test");
  assert_ptr_equal(inbound, &far);     /* put back */
  bounce_relay_ask_go(&far);
  bounce_relay_ask_go(&other);
  assert_int_equal(nlines, 1);
}

/** Our burst to the link held back: the PING waits for its release. */
static void an_ask_pings_only_when_our_burst_goes_out(void **state)
{
  asked_world(CHFL_CHANOP);
  SetBurstGated(&far);

  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 0);

  ClearBurstGated(&far);
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 1);
  assert_line(0, &me, TOK_PING, &far, "hub.test :leaf3.test");
}

/** Answer B: the PONG, and no BX P before it.  The survivor took our face
 * as its device: the channel is said naming it, through the face. */
static void the_pong_answers_that_the_kept_client_stays(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();

  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);

  assert_int_equal(nlines, 5);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ADAAD 1699990000");
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAB +#sw");
  assert_false(followed[0].status & CHFL_UNTOLD_MARKS);
  assert_false(untold_held(&survivor.cli));
  /* answered: a second PONG is nobody's */
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 0);
}

/** A PONG over another link, or from another server, answers nothing. */
static void a_pong_from_elsewhere_answers_nothing(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();

  assert_int_equal(bounce_relay_ask_pong(&other, &beyond), 0);
  assert_int_equal(bounce_relay_ask_pong(&far, &far), 0);
  assert_int_equal(nlines, 0);
  assert_true(untold_held(&survivor.cli));
}

/** No PING sent, no PONG taken: an ask behind a held-back burst. */
static void a_pong_before_the_ping_answers_nothing(void **state)
{
  asked_world(CHFL_CHANOP);
  SetBurstGated(&far);
  bounce_relay_ask_go(&far);

  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 0);
  assert_true(untold_held(&survivor.cli));
}

/** Two asks to one server over one link: each PONG answers the oldest. */
static void pongs_answer_the_oldest_ask_first(void **state)
{
  asked_world(CHFL_CHANOP);
  bounce_relay_ask_begin(&far, &laptop.cli, &tablet.cli);
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 2);
  nlines = 0;

  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_false(untold_held(&survivor.cli));
  assert_true(untold_held(&laptop.cli));
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_false(untold_held(&laptop.cli));
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 0);
}

/** Answer A naming our own face: the channel is said as our own client's
 * -- the modes, its JOIN, the modes again, its status -- and no BX V (it
 * is no device).  The PONG after it is taken and says nothing more. */
static void answer_a_naming_our_own_client_says_it_as_ours(void **state)
{
  asked_world(CHFL_CHANOP | CHFL_VOICE);
  chan_modes = "+nt";
  asked();
  the_face_is_the_primary_now();

  relay_ask_renumbered("ADAAD", &face.cli);

  assert_int_equal(nlines, 4);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000 +nt");
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(2, &me, TOK_BURST, &far, "#sw 1699990000 +nt");
  assert_line(3, &me, TOK_MODE, &far, "#sw +ov AAAAB AAAAB 1699990000");
  assert_false(followed[1].status & CHFL_UNTOLD_MARKS);

  nlines = 0;
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_int_equal(nlines, 0);
}

/** ... and what it is still a device in -- a local (&) channel the swap
 * passed over -- it is a member of now, counted as one. */
static void answer_a_clears_our_new_primarys_device_flags(void **state)
{
  struct Membership *m = &followed[3];

  asked_world(CHFL_CHANOP);
  asked();
  the_face_is_the_primary_now();
  free(amp);
  amp = calloc(1, sizeof(*amp) + sizeof("&loc"));
  assert_non_null(amp);
  strcpy(amp->chname, "&loc");
  amp->aliases = 1;
  memset(m, 0, sizeof(*m));
  m->user = &face.cli;
  m->channel = amp;
  m->status = CHFL_ALIAS;
  amp->members = m;
  m->next_channel = face.user.channel;
  face.user.channel = m;
  face.user.joined = 0;

  relay_ask_renumbered("ADAAD", &face.cli);

  assert_false(m->status & CHFL_ALIAS);
  assert_int_equal(amp->aliases, 0);
  assert_int_equal(amp->users, 1);
  assert_int_equal(amp->nonsslusers, 1);
  assert_int_equal(face.user.joined, 1);
}

/** A device in more channels than its BX C has room for: each is told, the
 * first ones whole in that line and the others in a line of their own. */
static void a_device_in_many_channels_is_told_in_each(void **state)
{
  static struct { struct Channel c; char room[CHANNELLEN]; } chans[20];
  static struct Membership in[20];
  struct Membership *rest;
  char buf[BUFSIZE], want[BUFSIZE] = "", one[80];
  int i, listed = 0;

  followed_world(0);
  a_session_of_dave();
  strcpy(dave_session.hs_sessid, "sess1");
  memset(in, 0, sizeof(in));
  for (i = 0; i < 20; i++) {
    sprintf(chans[i].c.chname, "#a-channel-of-a-long-name-%02d", i);
    in[i].channel = &chans[i].c;
    strcpy(in[i].join_msgid, "ABCDEFGHIJKLMN");
    in[i].next_channel = i < 19 ? &in[i + 1] : NULL;
  }
  phone.user.channel = in;

  rest = bxc_channels(buf, &dave_session, &phone.cli, "iw", "default", 0);
  assert_non_null(rest);
  for (; &in[listed] != rest; listed++) {
    sprintf(one, "%s%s@ABCDEFGHIJKLMN", listed ? " " : "",
            chans[listed].c.chname);
    strcat(want, one);
  }
  assert_string_equal(buf, want);
  assert_true(listed > 5);
  assert_true(strlen("AB BX C AAAAB AAAAC dave sess1 +iw default :\r\n")
              + strlen(buf) <= BUFSIZE);

  nlines = 0;
  bxc_channels_rest(&far, "AAAAC", rest, 0);
  assert_int_equal(nlines, 20 - listed);
  sprintf(one, "V AAAAC +%s", rest->channel->chname);
  assert_line(0, &me, TOK_BOUNCER_TRANSFER, &far, one);
  phone.user.channel = NULL;
}

/** ... and our other devices are announced again under it, toward the
 * ask's link (a no-op where one is filed already). */
static void answer_a_announces_our_devices_again(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();
  the_face_is_the_primary_now();
  a_session_of_dave();
  dave_session.hs_state = BOUNCE_ACTIVE;
  strcpy(dave_session.hs_sessid, "sess1");
  SetAccount(&face.cli);
  strcpy(face.user.account, "dave");
  dave_session.hs_alias_count = 1;
  strcpy(dave_session.hs_aliases[0].ba_numeric, "AAAAC");
  strcpy(dave_session.hs_aliases[0].ba_server, "AA");
  bxv_device = &phone.cli;

  relay_ask_renumbered("ADAAD", &face.cli);

  assert_true(nlines >= 5);
  assert_line(0, &me, TOK_BOUNCER_TRANSFER, &far,
              "C AAAAB AAAAC dave sess1 + default :");
  assert_line(nlines - 1, &me, TOK_MODE, &far, "#sw +o AAAAB 1699990000");
}

/** Answer A naming a device of the survivor's own copy (its server moved
 * the session to another connection of its own): said naming that one,
 * through our face, which follows it now. */
static void answer_a_naming_another_servers_client_says_it_naming_that_one(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();
  /* BX P <survivor> <laptop>: the survivor's status and marks are the
   * laptop's now, and our devices follow it. */
  follow(2, &laptop, followed[0].status);
  chan->members = &followed[2];
  followed[2].next_member = &followed[1];
  followed[1].next_member = NULL;
  face.user.alias_primary = &laptop.cli;
  phone.user.alias_primary = &laptop.cli;

  relay_ask_renumbered("ADAAD", &laptop.cli);

  assert_int_equal(nlines, 5);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ADAAE 1699990000");
  assert_line(4, &me, TOK_BOUNCER_TRANSFER, &far, "V AAAAB +#sw");
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
}

/** A BX P for a client no ask waits on answers nothing. */
static void a_renumbering_of_another_client_answers_nothing(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();

  relay_ask_renumbered("ADAAX", &face.cli);

  assert_int_equal(nlines, 0);
  assert_true(untold_held(&survivor.cli));
}

/** Our face leaves before the answer: the channel is said naming the
 * survivor first (today's outcome), before its BX X goes; its PONG is
 * still taken when it comes. */
static void the_demoted_client_leaving_says_the_channels_first(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();

  bounce_relay_ask_leaving(&face.cli);

  assert_int_equal(nlines, 5);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ADAAD 1699990000");
  assert_false(untold_held(&survivor.cli));
  nlines = 0;
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_int_equal(nlines, 0);

  /* Another device leaving is no answer. */
  asked_world(CHFL_CHANOP);
  asked();
  bounce_relay_ask_leaving(&phone.cli);
  assert_int_equal(nlines, 0);
  assert_true(untold_held(&survivor.cli));
}

/** A +Z the winning BURST had is judged at the answer, by the TLS of the
 * client the answer leaves as the primary: our TLS face stays in where
 * the plaintext ghost it went under would have been kicked. */
static void a_won_plus_z_is_judged_for_whoever_the_answer_leaves(void **state)
{
  asked_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_WON_SSLONLY;
  SetSSL(&face.cli);                        /* the survivor is plaintext */
  asked();
  the_face_is_the_primary_now();

  relay_ask_renumbered("ADAAD", &face.cli);

  assert_int_equal(serv_kicks, 0);
  assert_int_equal(nlines, 4);
  assert_line(3, &me, TOK_MODE, &far, "#sw +o AAAAB 1699990000");

  /* Answer B: the plaintext survivor is kicked, as its own server's (leaf3)
   * toward every link but its own. */
  asked_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_WON_SSLONLY;
  SetSSL(&face.cli);
  asked();
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 1);
  assert_ptr_equal(serv_kick_from, &beyond);
  assert_ptr_equal(serv_kick_butone, &survivor.cli);
  assert_int_equal(removed, 1);
  assert_ptr_equal(removed_who, &survivor.cli);
}

/** An answer naming our own face while the asked server's burst is still
 * on its way, with no PING sent (our burst to the link held back): the
 * answered ask stays, and what the swap held back is said as our own
 * client's at that side's end of burst, not lost. */
static void an_answer_waits_for_its_sides_end_of_burst(void **state)
{
  asked_world(CHFL_CHANOP | CHFL_VOICE);
  chan_modes = "+nt";
  SetBurstGated(&far);
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 0);              /* no PING behind a held burst */
  SetBurst(&beyond);
  the_face_is_the_primary_now();

  relay_ask_renumbered("ADAAD", &face.cli);
  assert_int_equal(nlines, 0);
  assert_true(followed[1].status & CHFL_UNTOLD);

  ClearBurstGated(&far);                    /* our burst goes out */
  bounce_settle_untold_channels(&far);
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 0);              /* answered: no PING; leaf3 bursts */
  assert_true(followed[1].status & CHFL_UNTOLD);

  ClearBurst(&beyond);                      /* leaf3's END_OF_BURST */
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +ov AAAAB AAAAB 1699990000");
  assert_false(followed[1].status & CHFL_UNTOLD_MARKS);
  assert_null(relay_asks);
}

/** An answer naming our own face while the asked server's burst is on its
 * way, then that server splits before its end of burst: once the split is
 * over, what waited for that burst is said as our own client's. */
static void a_split_before_the_sides_end_of_burst_says_what_waited(void **state)
{
  asked_world(CHFL_CHANOP | CHFL_VOICE);
  chan_modes = "+nt";
  asked();
  SetBurst(&beyond);
  the_face_is_the_primary_now();
  relay_ask_renumbered("ADAAD", &face.cli);
  assert_int_equal(nlines, 0);

  bounce_prepare_squit_promotions(&beyond);
  assert_int_equal(nlines, 0);
  bounce_relay_ask_after_squit();

  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +ov AAAAB AAAAB 1699990000");
  assert_null(relay_asks);
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 0);
}

/** Our own new primary refused by the winning modes leaves the channel
 * here and toward every link but the ask's (that side never had it there),
 * as our own server's. */
static void our_own_refused_primary_is_kicked_toward_every_other_link(void **state)
{
  asked_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_REFUSED;
  asked();
  the_face_is_the_primary_now();

  relay_ask_renumbered("ADAAD", &face.cli);

  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 1);
  assert_ptr_equal(serv_kick_from, &me);
  assert_ptr_equal(serv_kick_butone, &far);
  assert_int_equal(removed, 1);
  assert_ptr_equal(removed_who, &face.cli);
}

/** Without an ask, a membership a later move made ours is left as before:
 * nothing to say it of. */
static void without_an_ask_our_own_client_is_told_nothing(void **state)
{
  asked_world(CHFL_CHANOP);
  relay_asks = NULL;
  the_face_is_the_primary_now();

  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 0);
  assert_false(followed[1].status & CHFL_UNTOLD_MARKS);
}

/** A swap that did not run after all (the demote refused): its ask is
 * dropped before it is asked, and holds nothing back. */
static void a_swap_that_did_not_run_drops_its_ask(void **state)
{
  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;
  untold_marks = 0;
  relay_asks = NULL;
  survivor.user.server = &beyond;
  bounce_relay_ask_begin(&far, &survivor.cli, &face.cli);
  assert_true(untold_held(&survivor.cli));

  bounce_relay_ask_cancel(&face.cli);

  assert_null(relay_asks);
  assert_false(untold_held(&survivor.cli));
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 0);
}

/** The ask's link lost: the ask goes with it (the next burst states
 * everything). */
static void a_lost_link_drops_its_asks(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();

  bounce_prepare_squit_promotions(&far);

  assert_false(untold_held(&survivor.cli));
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 0);
}

/** The asked server split away behind the link: no PONG is due.  The ask
 * still waits for its answer (our own promotion of the face, when the
 * survivor goes with it), and is gone after it. */
static void a_split_away_server_owes_no_pong(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();

  bounce_prepare_squit_promotions(&beyond);
  assert_true(untold_held(&survivor.cli));

  the_face_is_the_primary_now();
  relay_ask_renumbered("ADAAD", &face.cli);
  assert_int_equal(nlines, 4);
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 0);
}

/* A device of the session behind a third link (`other`): the one our own
 * promotion picks when the user was last active there, or the one the
 * kept client's server's answer names. */
static struct fake_client remote_dev;

/** What BX P <survivor> <remote_dev> leaves here, or our own promotion of
 * it: its membership of #sw has the survivor's status and marks, and our
 * face follows it. */
static void the_device_behind_other_is_the_primary_now(void)
{
  user_init(&remote_dev, &other, "dave");
  strcpy(cli_yxx(&remote_dev.cli), "AAF");
  follow(2, &remote_dev, followed[0].status);
  chan->members = &followed[2];
  followed[2].next_member = &followed[1];
  followed[1].next_member = NULL;
  face.user.alias_primary = &remote_dev.cli;
  phone.user.alias_primary = &remote_dev.cli;
}

/** The marks a swap left on the old primary's membership follow a new
 * primary only where they still say which link was not told: one behind
 * the same link, or any new primary while an ask stands for the old one
 * (its answer then records the link).  Behind another link, or ours with
 * no ask, they would name the wrong link: none. */
static void marks_follow_a_new_primary_only_where_they_still_hold(void **state)
{
  unsigned int all = CHFL_CHANOP | CHFL_UNTOLD | CHFL_UNTOLD_JUDGED;
  unsigned int marks = CHFL_UNTOLD | CHFL_UNTOLD_JUDGED;

  followed_world(CHFL_CHANOP);
  relay_asks = NULL;
  survivor.user.server = &beyond;
  user_init(&laptop, &beyond, "dave");
  strcpy(cli_yxx(&laptop.cli), "AAE");
  user_init(&remote_dev, &other, "dave");
  strcpy(cli_yxx(&remote_dev.cli), "AAF");

  assert_int_equal(untold_marks_kept(&survivor.cli, &laptop.cli, all), marks);
  assert_int_equal(untold_marks_kept(&survivor.cli, &remote_dev.cli, all), 0);
  assert_int_equal(untold_marks_kept(&survivor.cli, &face.cli, all), 0);

  bounce_relay_ask_begin(&far, &survivor.cli, &face.cli);
  assert_int_equal(untold_marks_kept(&survivor.cli, &remote_dev.cli, all), marks);
  assert_int_equal(untold_marks_kept(&survivor.cli, &face.cli, all), marks);
  assert_int_equal(untold_marks_kept(&survivor.cli, &laptop.cli, all), marks);
  assert_int_equal(untold_marks_kept(&survivor.cli, &laptop.cli, CHFL_CHANOP), 0);
  bounce_relay_ask_cancel(&face.cli);
  assert_null(relay_asks);
}

/** Answer A naming a client behind another link: that link was told the
 * channel under the swap; the ask's link never was, and is told it naming
 * that client, as the client's own JOIN (no device needed: we pass it on
 * toward a side it is not on).  The other link's settle says nothing. */
static void answer_a_naming_a_client_behind_another_link_says_it_to_the_asks_link(void **state)
{
  asked_world(CHFL_CHANOP);
  chan_modes = "+nt";
  asked();
  the_device_behind_other_is_the_primary_now();

  relay_ask_renumbered("ADAAD", &remote_dev.cli);

  assert_int_equal(nlines, 4);
  assert_line(0, &me, TOK_BURST, &far, "#sw 1699990000 +nt");
  assert_line(1, &remote_dev.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(2, &me, TOK_BURST, &far, "#sw 1699990000 +nt");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ACAAF 1699990000");
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);

  nlines = 0;
  bounce_settle_untold_channels(&other);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_int_equal(removed, 0);
}

/** ... refused by the winning modes: its own side holds it in the channel
 * (told under the swap), so the KICK goes there too, from us, as any
 * server's KICK of another server's user (its own server answers it);
 * everywhere else as its own server's, never toward its own side. */
static void a_refused_client_behind_another_link_is_kicked_on_its_own_side_too(void **state)
{
  asked_world(CHFL_CHANOP);
  followed[0].status |= CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_REFUSED;
  asked();
  the_device_behind_other_is_the_primary_now();

  relay_ask_renumbered("ADAAD", &remote_dev.cli);

  assert_int_equal(nlines, 1);
  assert_line(0, &me, TOK_KICK, &other, "#sw ACAAF :Net Rider");
  assert_int_equal(serv_kicks, 1);
  assert_ptr_equal(serv_kick_from, &other);
  assert_ptr_equal(serv_kick_butone, &remote_dev.cli);
  assert_int_equal(removed, 1);
  assert_ptr_equal(removed_who, &remote_dev.cli);
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
}

/** An answered ask follows a second handover: our face, the primary its
 * answer named, leaves while the asked side is still bursting and our own
 * promotion makes the phone the primary.  What waited is said naming the
 * phone at that side's end of burst, not dropped. */
static void an_answered_ask_follows_our_next_handover(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();
  SetBurst(&beyond);
  the_face_is_the_primary_now();
  relay_ask_renumbered("ADAAD", &face.cli);
  assert_int_equal(nlines, 0);
  assert_true(followed[1].status & CHFL_UNTOLD);

  follow(2, &phone, followed[1].status);
  chan->members = &followed[2];
  followed[2].next_member = NULL;
  ClearBouncerAlias(&phone.cli);
  phone.user.alias_primary = NULL;
  relay_ask_renumbered("AAAAB", &phone.cli);
  assert_int_equal(nlines, 0);

  ClearBurst(&beyond);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 4);
  assert_line(1, &phone.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o AAAAC 1699990000");
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_int_equal(nlines, 4);
  assert_null(relay_asks);
}

/** The ask's link lost after its answer named a client behind another
 * link, while the asked side was still bursting: the ask goes (the next
 * burst states everything), and with it the marks it kept on that client.
 * Its own link, told the channel under the swap, is told and kicked
 * nothing at its next settle. */
static void a_lost_link_takes_the_marks_its_ask_kept(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();
  SetBurst(&beyond);
  the_device_behind_other_is_the_primary_now();
  relay_ask_renumbered("ADAAD", &remote_dev.cli);
  assert_int_equal(nlines, 0);
  assert_true(followed[2].status & CHFL_UNTOLD);

  bxv_device = &remote_dev.cli;                   /* findNUser(): it */
  bounce_prepare_squit_promotions(&far);
  bxv_device = NULL;
  ClearBurst(&beyond);
  bounce_settle_untold_channels(&other);

  assert_null(relay_asks);
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_int_equal(removed, 0);
}

/** Answer B while the asked side is still bursting: what the swap holds
 * waits for that side's end of burst, and the ask waits with it.  Before
 * then the kept client hands over to our face (its server promotes the
 * device it has of ours): the marks follow the face, and the face's own
 * JOIN says the channel at the end of burst. */
static void answer_b_waits_for_its_side_and_follows_a_handover(void **state)
{
  asked_world(CHFL_CHANOP);
  asked();
  SetBurst(&beyond);
  assert_int_equal(bounce_relay_ask_pong(&far, &beyond), 1);
  assert_int_equal(nlines, 0);
  assert_int_equal(untold_marks_kept(&survivor.cli, &face.cli,
                                     followed[0].status),
                   followed[0].status & CHFL_UNTOLD_MARKS);

  the_face_is_the_primary_now();
  relay_ask_renumbered("ADAAD", &face.cli);
  assert_int_equal(nlines, 0);

  ClearBurst(&beyond);
  bounce_settle_untold_channels(&far);
  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o AAAAB 1699990000");
  assert_false(followed[1].status & CHFL_UNTOLD_MARKS);
  assert_null(relay_asks);
}

/* ------------------------------------------------------------------ */
/* A swap with no ask: the record of the link it held back from        */
/* ------------------------------------------------------------------ */

/** A swap with no ask while what we have of the survivor's side is not
 * complete: the survivor is a user of @a home (far, or a server behind
 * it), whose burst is not over; #sw is handed over and held back from far.
 * The other link was told it at once. */
static void swapped_world(unsigned int status, struct Client *home)
{
  struct SLink taken;

  followed_world(status);
  followed[0].status &= ~CHFL_UNTOLD;       /* as the demote made it */
  untold_marks = 0;
  survivor.user.server = home;
  SetBurst(home);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;
  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);
  nlines = 0;
}

/** What a handover from the survivor to @a f leaves here (the BX P
 * receiver, or our own promotion): @a f's membership of #sw in @a slot
 * with the survivor's status and the marks the carry gives it
 * (untold_marks_kept()), at the head of the member list; our face
 * follows @a f, or is @a f. */
static void taken_over_by(int slot, struct fake_client *f)
{
  unsigned int status = (followed[0].status & ~(CHFL_ALIAS | CHFL_UNTOLD_MARKS))
                        | untold_marks_kept(&survivor.cli, &f->cli,
                                            followed[0].status);

  if (f == &face) {
    ClearBouncerAlias(&face.cli);
    face.user.alias_primary = NULL;
    phone.user.alias_primary = &face.cli;
    followed[1].status = status;
    chan->members = &followed[1];
    followed[1].next_member = NULL;
    return;
  }
  follow(slot, f, status);
  chan->members = &followed[slot];
  followed[slot].next_member = &followed[1];
  followed[1].next_member = NULL;
  face.user.alias_primary = &f->cli;
  phone.user.alias_primary = &f->cli;
}

/** A swap held back from a side that is still bursting, with no ask,
 * records the link it held back from, as an answered ask with nothing to
 * ask: no PING, and the swap's own lines as before. */
static void a_swap_held_back_from_a_bursting_side_records_its_link(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;
  untold_marks = 0;
  SetBurst(&far);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_int_equal(nlines, 5);                    /* to the other link */
  assert_true(followed[0].status & CHFL_UNTOLD);
  assert_non_null(relay_asks);
  assert_null(relay_asks->next);
  assert_ptr_equal(relay_asks->link, &far);
  assert_ptr_equal(relay_asks->home, &far);
  assert_string_equal(relay_asks->kept, "ABAAD");
  assert_string_equal(relay_asks->demoted, "AAAAB");
  assert_false(relay_asks->waiting);
  assert_false(relay_asks->asked);
  bounce_relay_ask_go(&far);
  assert_int_equal(nlines, 5);                    /* nothing to ask */
  ClearBurst(&far);
  assert_false(untold_side_open(&survivor.cli));  /* no answer awaited */
}

/** Held back only by our own burst to the link, its side complete: the
 * burst names whoever is the primary when it goes out, and the settle at
 * its release says the rest.  Nothing to record. */
static void a_swap_held_back_only_by_our_gate_records_nothing(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;
  untold_marks = 0;
  SetBurstGated(&far);
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_true(followed[0].status & CHFL_UNTOLD);
  assert_null(relay_asks);
}

/** A swap that tells the survivor's side at once records nothing. */
static void a_swap_told_at_once_records_nothing(void **state)
{
  struct SLink taken;

  followed_world(CHFL_CHANOP);
  followed[0].status &= ~CHFL_UNTOLD;
  untold_marks = 0;
  memset(&taken, 0, sizeof(taken));
  taken.value.chptr = chan;

  bounce_swap_announce_channels(&face.cli, &survivor.cli, &taken);

  assert_null(relay_asks);
}

/** A swap with an ask makes no second record: the ask is the record. */
static void a_swap_with_an_ask_makes_no_second_record(void **state)
{
  asked_world(CHFL_CHANOP);

  assert_non_null(relay_asks);
  assert_null(relay_asks->next);
  assert_true(relay_asks->waiting);
}

/** The survivor hands over to our face while its side is still bursting,
 * with no ask: the record keeps the marks on the face and follows it, and
 * at that side's end of burst the channel is said to far as the face's own
 * JOIN, with its status. */
static void without_an_ask_a_handover_to_ours_is_said_at_the_sides_end_of_burst(void **state)
{
  swapped_world(CHFL_CHANOP, &far);
  taken_over_by(1, &face);
  relay_ask_renumbered("ABAAD", &face.cli);
  assert_int_equal(nlines, 0);
  assert_true(followed[1].status & CHFL_UNTOLD);

  ClearBurst(&far);
  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o AAAAB 1699990000");
  assert_false(followed[1].status & CHFL_UNTOLD_MARKS);
  assert_null(relay_asks);
}

/** ... to a device behind another link: that link was told the channel
 * under the swap; far is told it naming the device, as its own JOIN, and
 * the other link's settle says nothing. */
static void without_an_ask_a_handover_behind_another_link_is_said_to_the_swaps_link(void **state)
{
  swapped_world(CHFL_CHANOP, &far);
  user_init(&remote_dev, &other, "dave");
  strcpy(cli_yxx(&remote_dev.cli), "AAF");
  taken_over_by(2, &remote_dev);
  relay_ask_renumbered("ABAAD", &remote_dev.cli);
  assert_int_equal(nlines, 0);
  assert_true(followed[2].status & CHFL_UNTOLD);

  ClearBurst(&far);
  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 4);
  assert_line(1, &remote_dev.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ACAAF 1699990000");
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
  nlines = 0;
  bounce_settle_untold_channels(&other);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
  assert_int_equal(removed, 0);
  assert_null(relay_asks);
}

/** ... to a device behind the same link: as before the record, far's own
 * settle says it naming that device. */
static void without_an_ask_a_handover_behind_the_same_link_is_as_before(void **state)
{
  swapped_world(CHFL_CHANOP, &far);
  user_init(&laptop, &beyond, "dave");
  strcpy(cli_yxx(&laptop.cli), "AAE");
  taken_over_by(2, &laptop);
  relay_ask_renumbered("ABAAD", &laptop.cli);
  assert_true(followed[2].status & CHFL_UNTOLD);

  ClearBurst(&far);
  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 5);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ADAAE 1699990000");
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
  assert_null(relay_asks);
}

/** The survivor's server splits away while its side is still bursting,
 * with no ask: our own promotion of the face is the handover, and what
 * the swap held back is said to far as the face's own. */
static void without_an_ask_a_split_away_side_is_said_after_the_split(void **state)
{
  swapped_world(CHFL_CHANOP | CHFL_VOICE, &beyond);
  chan_modes = "+nt";

  bounce_prepare_squit_promotions(&beyond);
  assert_non_null(relay_asks);
  taken_over_by(1, &face);
  relay_ask_renumbered("ADAAD", &face.cli);

  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +ov AAAAB AAAAB 1699990000");
  bounce_relay_ask_after_squit();
  assert_int_equal(nlines, 4);
  assert_null(relay_asks);
}

/** The swap's link lost, with no ask, after a handover to a device
 * behind another link: the record goes, and with it the marks it kept. */
static void without_an_ask_a_lost_link_takes_the_record_and_its_marks(void **state)
{
  swapped_world(CHFL_CHANOP, &far);
  user_init(&remote_dev, &other, "dave");
  strcpy(cli_yxx(&remote_dev.cli), "AAF");
  taken_over_by(2, &remote_dev);
  relay_ask_renumbered("ABAAD", &remote_dev.cli);

  bxv_device = &remote_dev.cli;                   /* findNUser(): it */
  bounce_prepare_squit_promotions(&far);
  bxv_device = NULL;
  bounce_settle_untold_channels(&other);

  assert_null(relay_asks);
  assert_false(followed[2].status & CHFL_UNTOLD_MARKS);
  assert_int_equal(nlines, 0);
  assert_int_equal(serv_kicks, 0);
}

/** Two records, of far and of the other link, that have both come to name
 * our face (two swaps' records after their handovers), each side still
 * bursting: the face is the primary and its membership of #sw is marked. */
static void two_records_name_the_face(void)
{
  followed_world(CHFL_CHANOP);
  taken_over_by(1, &face);
  followed[1].status |= CHFL_UNTOLD;
  untold_marks = 1;
  relay_ask_record_swap(&far, &face.cli, &phone.cli);
  relay_ask_record_swap(&other, &face.cli, &phone.cli);
  assert_non_null(relay_asks);
  assert_non_null(relay_asks->next);
  relay_asks->home = &far;                  /* the sides they wait for */
  relay_asks->next->home = &other;
  SetBurst(&far);
  SetBurst(&other);
  nlines = 0;
}

/** A handover moves every record of the client, not only the first. */
static void a_handover_moves_every_record_of_the_client(void **state)
{
  two_records_name_the_face();
  follow(2, &phone, followed[1].status);
  chan->members = &followed[2];
  followed[2].next_member = NULL;
  ClearBouncerAlias(&phone.cli);
  phone.user.alias_primary = NULL;

  relay_ask_renumbered("AAAAB", &phone.cli);

  assert_non_null(relay_asks);
  assert_non_null(relay_asks->next);
  assert_string_equal(relay_asks->kept, "AAAAC");
  assert_string_equal(relay_asks->next->kept, "AAAAC");
  assert_int_equal(nlines, 0);              /* both sides still bursting */
}

/** The other link's settle finds its own record, not far's, and says the
 * channel to it while far's side is still bursting. */
static void a_settle_finds_the_record_of_its_own_link(void **state)
{
  two_records_name_the_face();
  ClearBurst(&other);

  bounce_settle_untold_channels(&other);

  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &other, "#sw 1699990000");
}

/** Two records naming a client behind far (laptop, on a server behind
 * it): far's settle says the channel to far as for any client behind it,
 * naming laptop from our device, and is not put off by the other link's
 * record, which is that link's settle's. */
static void a_settle_of_the_link_a_client_is_behind_is_not_put_off_by_another_record(void **state)
{
  followed_world(CHFL_CHANOP);
  user_init(&laptop, &beyond, "dave");
  strcpy(cli_yxx(&laptop.cli), "AAE");
  taken_over_by(2, &laptop);
  assert_true(followed[2].status & CHFL_UNTOLD);
  untold_marks = 1;
  relay_ask_record_swap(&far, &laptop.cli, &phone.cli);
  relay_ask_record_swap(&other, &laptop.cli, &phone.cli);
  assert_non_null(relay_asks);
  assert_non_null(relay_asks->next);
  nlines = 0;

  bounce_settle_untold_channels(&far);

  assert_int_equal(nlines, 5);
  assert_line(1, &face.cli, TOK_JOIN, &far, "#sw 1699990000");
  assert_line(3, &me, TOK_MODE, &far, "#sw +o ADAAE 1699990000");
}

/** ... and far lost: its record goes, but the marks stay for the record
 * of the other link, whose settle still says the channel. */
static void a_lost_link_keeps_the_marks_another_record_still_needs(void **state)
{
  two_records_name_the_face();
  ClearBurst(&other);
  ClearBurst(&far);

  bxv_device = &face.cli;                         /* findNUser(): it */
  bounce_prepare_squit_promotions(&far);
  bxv_device = NULL;
  assert_true(followed[1].status & CHFL_UNTOLD);
  bounce_settle_untold_channels(&other);

  assert_int_equal(nlines, 4);
  assert_line(1, &face.cli, TOK_JOIN, &other, "#sw 1699990000");
  assert_null(relay_asks);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(a_seen_face_is_kicked_before_the_channel),
    cmocka_unit_test(a_hidden_face_is_kicked_before_its_own_connections),
    cmocka_unit_test(no_row_without_a_msgid),
    cmocka_unit_test(a_device_join_echo_carries_the_id_and_time_given),
    cmocka_unit_test(a_device_join_echo_without_an_event),
    cmocka_unit_test(bx_v_plus_keeps_a_plaintext_device_out_of_plus_z),
    cmocka_unit_test(bx_v_plus_files_a_tls_device_into_plus_z),
    cmocka_unit_test(bx_v_plus_files_a_plaintext_device_without_plus_z),
    cmocka_unit_test(a_later_plaintext_login_is_told_it_is_beside_once),
    cmocka_unit_test(the_note_promises_a_session_only_where_tls_would_get_it),
    cmocka_unit_test(a_later_login_is_told_by_the_keycloak_id_it_brings),
    cmocka_unit_test(a_later_login_is_told_nothing_where_the_rule_does_not_apply),
    cmocka_unit_test(a_plaintext_registration_is_beside_its_accounts_session),
    cmocka_unit_test(a_login_the_setting_lets_in_is_a_device_or_a_duplicate),
    cmocka_unit_test(a_plaintext_registration_is_beside_a_session_passed_over),
    cmocka_unit_test(a_plaintext_registration_without_a_session_makes_none),
    cmocka_unit_test(the_setting_keeps_out_a_plaintext_login_in_no_session),
    cmocka_unit_test(a_successor_takes_the_channels_of_the_client_it_follows),
    cmocka_unit_test(a_successor_takes_a_hidden_membership_hidden),
    cmocka_unit_test(a_successor_takes_only_what_the_other_holds_as_a_user),
    cmocka_unit_test(a_burst_says_the_channel_a_swap_handed_over_behind_it),
    cmocka_unit_test(an_untold_channel_without_status_or_modes),
    cmocka_unit_test(a_channel_two_devices_follow_in_is_said_once),
    cmocka_unit_test(a_link_the_primary_is_not_behind_is_told_nothing),
    cmocka_unit_test(nothing_is_said_where_nothing_was_handed_over),
    cmocka_unit_test(an_untold_channel_no_device_follows_into_is_dropped),
    cmocka_unit_test(an_untold_channel_waits_while_the_survivors_side_is_not_complete),
    cmocka_unit_test(the_survivors_side_is_held_while_a_burst_on_the_way_is_not_over),
    cmocka_unit_test(a_refused_untold_channel_is_kicked_away_from_the_survivors_side),
    cmocka_unit_test(an_admitted_untold_channel_is_said_after_a_lost_timestamp),
    cmocka_unit_test(an_untold_channel_the_swap_rule_refuses_is_kicked),
    cmocka_unit_test(a_named_untold_channel_tells_only_its_status_whatever_the_modes),
    cmocka_unit_test(a_refused_untold_channel_is_kicked_while_our_burst_is_held_back),
    cmocka_unit_test(an_admitted_untold_channel_waits_for_our_held_back_burst),
    cmocka_unit_test(a_plaintext_device_in_plus_z_refuses_whichever_device_comes_first),
    cmocka_unit_test(a_named_untold_channel_with_no_device_tells_the_status_alone),
    cmocka_unit_test(a_named_untold_channel_in_plus_z_drops_a_plaintext_device),
    cmocka_unit_test(a_swap_tells_an_incomplete_side_nothing_and_says_it_later),
    cmocka_unit_test(a_swap_says_the_channel_to_every_link_not_held_back),
    cmocka_unit_test(a_swap_passes_over_a_link_whose_burst_is_held_back),
    cmocka_unit_test(a_held_back_link_the_primary_is_not_behind_marks_nothing),
    cmocka_unit_test(an_ask_holds_the_channels_back_from_its_link),
    cmocka_unit_test(an_ask_pings_the_kept_clients_server_once),
    cmocka_unit_test(an_ask_pings_only_when_our_burst_goes_out),
    cmocka_unit_test(the_pong_answers_that_the_kept_client_stays),
    cmocka_unit_test(a_pong_from_elsewhere_answers_nothing),
    cmocka_unit_test(a_pong_before_the_ping_answers_nothing),
    cmocka_unit_test(pongs_answer_the_oldest_ask_first),
    cmocka_unit_test(answer_a_naming_our_own_client_says_it_as_ours),
    cmocka_unit_test(answer_a_clears_our_new_primarys_device_flags),
    cmocka_unit_test(a_device_in_many_channels_is_told_in_each),
    cmocka_unit_test(answer_a_announces_our_devices_again),
    cmocka_unit_test(answer_a_naming_another_servers_client_says_it_naming_that_one),
    cmocka_unit_test(a_renumbering_of_another_client_answers_nothing),
    cmocka_unit_test(the_demoted_client_leaving_says_the_channels_first),
    cmocka_unit_test(a_won_plus_z_is_judged_for_whoever_the_answer_leaves),
    cmocka_unit_test(our_own_refused_primary_is_kicked_toward_every_other_link),
    cmocka_unit_test(without_an_ask_our_own_client_is_told_nothing),
    cmocka_unit_test(a_lost_link_drops_its_asks),
    cmocka_unit_test(a_split_away_server_owes_no_pong),
    cmocka_unit_test(marks_follow_a_new_primary_only_where_they_still_hold),
    cmocka_unit_test(answer_a_naming_a_client_behind_another_link_says_it_to_the_asks_link),
    cmocka_unit_test(a_refused_client_behind_another_link_is_kicked_on_its_own_side_too),
    cmocka_unit_test(a_lost_link_takes_the_marks_its_ask_kept),
    cmocka_unit_test(answer_b_waits_for_its_side_and_follows_a_handover),
    cmocka_unit_test(an_answered_ask_follows_our_next_handover),
    cmocka_unit_test(an_answer_waits_for_its_sides_end_of_burst),
    cmocka_unit_test(a_swap_that_did_not_run_drops_its_ask),
    cmocka_unit_test(a_split_before_the_sides_end_of_burst_says_what_waited),
    cmocka_unit_test(a_swap_held_back_from_a_bursting_side_records_its_link),
    cmocka_unit_test(a_swap_held_back_only_by_our_gate_records_nothing),
    cmocka_unit_test(a_swap_told_at_once_records_nothing),
    cmocka_unit_test(a_swap_with_an_ask_makes_no_second_record),
    cmocka_unit_test(without_an_ask_a_handover_to_ours_is_said_at_the_sides_end_of_burst),
    cmocka_unit_test(without_an_ask_a_handover_behind_another_link_is_said_to_the_swaps_link),
    cmocka_unit_test(without_an_ask_a_handover_behind_the_same_link_is_as_before),
    cmocka_unit_test(without_an_ask_a_split_away_side_is_said_after_the_split),
    cmocka_unit_test(without_an_ask_a_lost_link_takes_the_record_and_its_marks),
    cmocka_unit_test(a_handover_moves_every_record_of_the_client),
    cmocka_unit_test(a_settle_finds_the_record_of_its_own_link),
    cmocka_unit_test(a_settle_of_the_link_a_client_is_behind_is_not_put_off_by_another_record),
    cmocka_unit_test(a_lost_link_keeps_the_marks_another_record_still_needs),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
