/*
 * channel_speak_cmocka.c - may a bouncer device of ours speak in a channel?
 *
 * A device speaks where, and only where, its primary may: every identity
 * check is judged by the primary's face and membership at the device's own
 * server, and only +Z is the device's own (its connection's TLS).  A device
 * that is not a member -- or whose primary is not -- is held to the
 * non-member rules with the primary's identity; a device with no primary
 * (an orphan) does not speak.  A remote primary's ban cache is never read
 * or written.  A member that is not a device keeps the stock rules.
 *
 * This drives the REAL predicates: channel.c is included, compiled with
 * -ffunction-sections and linked with --gc-sections, so the program keeps
 * client_can_send_to_channel(), member_can_send_to_channel(), find_ban(),
 * make_ban() and what they call, and nothing else of channel.c; only that
 * needs the ircd around it here (match.o and the string/printf objects are
 * the real ones).  Clients, memberships and channels are built by hand.
 *
 * The grid: +Z x device TLS x device a member x primary (ours / another
 * server's / none / a zombie member / not a member) x voiced x +m x banned
 * x excepted, each verdict checked against an oracle written from the rule,
 * for client_can_send_to_channel() and, where the device is a member, for
 * member_can_send_to_channel() on the device's own membership.
 *
 * The ban cache cases: a member's cached verdict follows what its bans
 * match when that changes -- its other channels (~c), another channel's
 * lists (~j), its oper status (the oper form of the hidden host), its
 * realname (~r, by the REAL m_setname(), ms_setname() and ms_svsinfo()),
 * its marks (~m, ~M, by the REAL add_mark()).
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../channel.c"
#include "handlers.h"

/* ------------------------------------------------------------------ */
/* The ircd around the predicates                                      */
/* ------------------------------------------------------------------ */

struct Client me;
struct Client his;
time_t CurrentTime;
int log_inassert;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

static int feat_apass_cansend;
int feature_bool(enum Feature feat)
{
  if (feat == FEAT_APASS_CANSEND)
    return feat_apass_cansend;
  return 1;   /* EXTBANS, EXTBAN_*, EXCEPTS: on */
}
static int feat_host_hiding_style;     /* 0 but in the oper case */
int feature_int(enum Feature feat)
{
  if (feat == FEAT_HOST_HIDING_STYLE)
    return feat_host_hiding_style;
  if (feat == FEAT_EXTBAN_j_MAXDEPTH)
    return 1;
  return 0;
}
const char *feature_str(enum Feature feat)
{
  if (feat == FEAT_HIDDEN_HOST)
    return "users.example";
  if (feat == FEAT_HIDDEN_OPERHOST)
    return "staff.example";
  return "";
}

/* A delayed-join reveal: the device cases never ask for one (the device
 * paths reveal nothing, and their cases with reveal on are not delayed);
 * the reveal cases at the end count its sends and read the msgid and time
 * it arms for them. */
static int reveals;
static char reveal_join_id[64];     /**< the id armed for the last JOIN */
static unsigned int reveal_skip;    /**< and its skip flags */
static char reveal_id[64];
void sendcmdto_channel_capab_butserv_butone(struct Client *from, const char *cmd,
                                            const char *tok, struct Channel *to,
                                            struct Client *one, unsigned int skip,
                                            int withcap, int skipcap,
                                            const char *pattern, ...)
{
  reveals++;
  reveal_skip = skip;
  strcpy(reveal_join_id, reveal_id);
}
void sendcmdto_channel_butserv_butone(struct Client *from, const char *cmd,
                                      const char *tok, struct Channel *to,
                                      struct Client *one, unsigned int skip,
                                      const char *pattern, ...)
{
  reveals++;
}
static uint64_t reveal_ms;
void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms)
{
  ircd_strncpy(reveal_id, msgid ? msgid : "", sizeof(reveal_id));
  reveal_ms = event_ms;
}
void sendcmdto_set_client_msgid(const char *msgid) {}
/* A MODE the modebuf flushes to the channel: the msgid armed for it and
 * its parameters, per line. */
static int mode_lines;
static char mode_line_id[4][64];
static char mode_line_args[4][512];
void sendcmdto_channel_butserv_respond(struct Client *from, const char *cmd,
                                       const char *tok, struct Channel *to,
                                       struct Client *one, unsigned int skip,
                                       const char *pattern, ...)
{
  va_list ap;

  if (mode_lines >= 4)
    return;
  strcpy(mode_line_id[mode_lines], reveal_id);
  va_start(ap, pattern);
  (void)va_arg(ap, struct Channel *);           /* "%H %s": the line's text */
  ircd_strncpy(mode_line_args[mode_lines], va_arg(ap, const char *),
               sizeof(mode_line_args[0]));
  va_end(ap);
  mode_lines++;
}
/* The rest of what a flush reaches: nothing goes to a server here. */
void sendcmdto_flag_serv_butone(struct Client *from, const char *cmd,
                                const char *tok, struct Client *one,
                                int require, int forbid,
                                const char *pattern, ...) {}
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...) {}
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...) {}
void sendcmdto_set_s2s_tags(uint64_t time_ms, const char *msgid) {}
void sendcmdto_want_s2s_tags(int want) {}
/* send.c's minting, as it is there: an id taken ahead is the next one
 * generate_msgid() returns.  Minted ids differ in their counter. */
#define MINT_MS 1763000000123ULL        /* the time in "ABAAAZp6]R57.." */
static struct Client *inbound_link;
static char ahead_id[16];
static int mints;
struct Client *sendcmdto_inbound_link(void) { return inbound_link; }
static void mint(char *buf, size_t buflen)
{
  char id[16];
  snprintf(id, sizeof(id), "ABAAAZp6]R57A%c", 'A' + mints++);
  ircd_strncpy(buf, id, buflen);
}
char *generate_msgid(char *buf, size_t buflen)
{
  if (ahead_id[0]) {
    ircd_strncpy(buf, ahead_id, buflen);
    ahead_id[0] = '\0';
  } else
    mint(buf, buflen);
  return buf;
}
const char *generate_msgid_ahead(void)
{
  if (!ahead_id[0])
    mint(ahead_id, sizeof(ahead_id));
  return ahead_id;
}
uint64_t history_event_time_ms(struct Client *link) { return MINT_MS; }
/* The reveal's history row (store_channel_event(), kept with
 * RevealDelayedJoin()): never reached, the reveal is never asked for. */
int history_is_available(void) { return 0; }
void history_format_ms(char *buf, size_t buflen, uint64_t ms)
{
  if (buflen)
    buf[0] = '\0';
}
const char *history_owner_of(char *buf, size_t size, struct Client *sptr)
{
  return NULL;
}
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type,
                          const char *content, const char *client_tags,
                          const char *owner)
{
  fail_msg("a history row was stored");
  return -1;
}
int rcv_store_open(int require_auth, unsigned int authusers,
                   int public_history, int nostorage)
{
  return 0;
}
/* The channels a ~j ban can name. */
static struct Channel *known_channels[4];
struct Channel *hSeekChannel(const char *name)
{
  int i;

  for (i = 0; i < 4; i++)
    if (known_channels[i] && !ircd_strcmp(known_channels[i]->chname, name))
      return known_channels[i];
  return NULL;
}

/* The rest of what the realname handlers (m_setname.c, m_svsinfo.c, the
 * REAL ones) and add_mark() (s_conf.c, the REAL one) reach: what they
 * send goes nowhere, and the SVSINFO target is the one the case names. */
static struct Client *svsinfo_target;
struct Client *findNUser(const char *yxx) { return svsinfo_target; }
int send_reply(struct Client *to, int reply, ...)
{
  fail_msg("a reply was sent (%d)", reply);
  return 0;
}
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  fail_msg("FAIL %s %s", command, code);
}
int need_more_params(struct Client *cptr, const char *cmd)
{
  fail_msg("too few parameters for %s", cmd);
  return 0;
}
int protocol_violation(struct Client *cptr, const char *pattern, ...)
{
  fail_msg("protocol violation: %s", pattern);
  return 0;
}
void sendcmdto_serv_butone(struct Client *from, const char *cmd,
                           const char *tok, struct Client *one,
                           const char *pattern, ...) {}
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...) {}
void sendcmdto_one_event(struct Client *from, const char *cmd, const char *tok,
                         struct Client *to, int answers,
                         const char *pattern, ...) {}
void sendcmdto_common_channels_capab_butone(struct Client *from,
                                            const char *cmd, const char *tok,
                                            struct Client *one, int require,
                                            int forbid, const char *pattern,
                                            ...) {}
void bounce_emit_alias_update(struct Client *primary, const char *field,
                              const char *value) {}
void bounce_mark_dirty(struct Client *cptr) {}   /* a reveal's restamp */
struct SLink *make_link(void) { return calloc(1, sizeof(struct SLink)); }

/* ------------------------------------------------------------------ */
/* Clients, memberships, channels                                      */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

/* Another server's clients are behind the uplink: they share its
 * Connection, whose client is the uplink (MyConnect() is false). */
static struct Client uplink;
static struct Connection uplink_con;

static void fake_init(struct fake_client *f, const char *nick, const char *host,
                      const char *account, int ours, int tls)
{
  memset(f, 0, sizeof(*f));
  cli_user(&f->cli) = &f->user;
  cli_status(&f->cli) = STAT_USER;
  con_client(&uplink_con) = &uplink;
  if (ours) {
    cli_connect(&f->cli) = &f->con;
    con_client(&f->con) = &f->cli;
  } else
    cli_connect(&f->cli) = &uplink_con;
  ircd_strncpy(cli_name(&f->cli), nick, sizeof(cli_name(&f->cli)));
  ircd_strncpy(f->user.username, nick, sizeof(f->user.username));
  ircd_strncpy(f->user.host, host, sizeof(f->user.host));
  ircd_strncpy(f->user.realhost, host, sizeof(f->user.realhost));
  if (account) {
    ircd_strncpy(f->user.account, account, sizeof(f->user.account));
    SetFlag(&f->cli, FLAG_ACCOUNT);
  }
  if (tls)
    SetFlag(&f->cli, FLAG_SSL);
}

static struct Channel *chan_new(const char *name)
{
  struct Channel *ch = calloc(1, sizeof(*ch) + strlen(name) + 1);
  strcpy(ch->chname, name);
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
  return m;
}

static void add_ban(struct Ban **list, const char *mask, int exception)
{
  struct Ban *b = make_ban(mask);
  assert_non_null(b);
  if (exception)
    b->flags |= BAN_EXCEPTION;
  b->next = *list;
  *list = b;
}

/* The primary of a case. */
enum prim { P_OURS, P_REMOTE, P_NONE, P_ZOMBIE, P_ABSENT };
static const char *prim_name[] = { "ours", "remote", "none", "zombie", "absent" };

/** The rule, written out: what a device may do. */
static int oracle(int z, int dev_tls, int dev_member, enum prim p, int voiced,
                  int moderated, int banned, int excepted)
{
  if (z && !dev_tls)
    return 0;                        /* +Z: the device's own connection */
  if (p == P_NONE)
    return 0;                        /* an orphan does not speak */
  if (dev_member && (p == P_OURS || p == P_REMOTE)) {
    if (voiced)
      return 1;                      /* the primary's voice */
    if (moderated)
      return 0;
    return !(banned && !excepted);
  }
  /* the non-member rules, the primary's identity (-n here) */
  if (moderated)
    return 0;
  return !(banned && !excepted);
}

static void device_grid(void **state)
{
  int z, dev_tls, dev_member, p, voiced, moderated, banned, excepted;
  int cases = 0;

  for (z = 0; z < 2; z++)
  for (dev_tls = 0; dev_tls < 2; dev_tls++)
  for (dev_member = 0; dev_member < 2; dev_member++)
  for (p = P_OURS; p <= P_ABSENT; p++)
  for (voiced = 0; voiced < 2; voiced++)
  for (moderated = 0; moderated < 2; moderated++)
  for (banned = 0; banned < 2; banned++)
  for (excepted = 0; excepted < 2; excepted++) {
    struct fake_client prim, dev;
    struct Channel *ch = chan_new("#grid");
    struct Membership *pm = NULL, *dm = NULL;
    int want, got, got_member;

    /* The primary: its own face (nick, host, account).  The device keeps
     * another nick and host here, so a verdict that matched the device's
     * own identity would show: no ban below matches the device. */
    fake_init(&prim, "prim", "prim.host", "pacct", p != P_REMOTE, 0);
    fake_init(&dev, "devnick", "dev.host", "dacct", 1, dev_tls);
    SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
    if (p != P_NONE)
      dev.user.alias_primary = &prim.cli;
    if (p == P_OURS || p == P_REMOTE || p == P_ZOMBIE)
      pm = join(ch, &prim, (voiced ? CHFL_VOICE : 0)
                | (p == P_ZOMBIE ? CHFL_ZOMBIE : 0));
    if (dev_member)
      dm = join(ch, &dev, CHFL_ALIAS | (voiced ? CHFL_VOICE : 0));
    ch->mode.mode = moderated ? MODE_MODERATED : 0;
    ch->mode.exmode = z ? EXMODE_SSLONLY : 0;
    if (banned)
      add_ban(&ch->banlist, "prim!*@*", 0);
    if (excepted)
      add_ban(&ch->exceptlist, "*!*@prim.host", 0);

    want = oracle(z, dev_tls, dev_member, p, voiced, moderated, banned, excepted);
    reveals = 0;
    got = client_can_send_to_channel(&dev.cli, ch, 1);
    if (got != want)
      fail_msg("client_can_send_to_channel: +Z=%d tls=%d member=%d primary=%s "
               "voiced=%d +m=%d banned=%d excepted=%d: got %d, want %d",
               z, dev_tls, dev_member, prim_name[p], voiced, moderated,
               banned, excepted, got, want);
    if (dm) {
      got_member = member_can_send_to_channel(dm, 1);
      if (got_member != want)
        fail_msg("member_can_send_to_channel: +Z=%d tls=%d primary=%s voiced=%d "
                 "+m=%d banned=%d excepted=%d: got %d, want %d",
                 z, dev_tls, prim_name[p], voiced, moderated, banned, excepted,
                 got_member, want);
    }
    assert_int_equal(reveals, 0);
    /* Another server's primary: its ban cache is neither read nor written. */
    if (pm && p == P_REMOTE)
      assert_int_equal(pm->banflags, 0);
    /* The device's own membership keeps no ban verdict either. */
    if (dm)
      assert_int_equal(dm->banflags, 0);
    cases++;
  }
  assert_int_equal(cases, 2 * 2 * 2 * 5 * 2 * 2 * 2 * 2);
}

/** Our primary's ban cache is the one read: what it says is the verdict, as
 * when the primary speaks itself. */
static void ours_reads_primary_cache(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#cache");
  struct Membership *pm;

  fake_init(&prim, "prim", "prim.host", "pacct", 1, 0);
  fake_init(&dev, "devnick", "dev.host", "dacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  pm = join(ch, &prim, 0);
  join(ch, &dev, CHFL_ALIAS);
  add_ban(&ch->banlist, "prim!*@*", 0);

  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  assert_true(pm->banflags & MBFL_BANVALID_QUIET);
  assert_true(pm->banflags & MBFL_BANNED_QUIET);
  /* The cache, not the list, answers next (a ban's removal invalidates it
   * in the ircd; nothing did here). */
  ch->banlist = NULL;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  pm->banflags = 0;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
}

/** The Apass rule is the primary's membership's. */
static void apass_rule_is_primary(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#apass");

  fake_init(&prim, "prim", "prim.host", "pacct", 1, 0);
  fake_init(&dev, "devnick", "dev.host", "dacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  join(ch, &prim, CHFL_CHANOP | CHFL_CHANNEL_MANAGER);
  join(ch, &dev, CHFL_ALIAS);            /* the device's mirror: no status */
  strcpy(ch->mode.apass, "secret");
  feat_apass_cansend = 0;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  feat_apass_cansend = 1;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
  feat_apass_cansend = 0;
}

/** +a, +O, +M, +r are the primary's: an account-less, non-oper primary is
 * refused even when the device (here) carries an account and +o. */
static void identity_modes_are_primary(void **state)
{
  static const struct { unsigned int mode, exmode; const char *what; } rows[] = {
    { 0, EXMODE_ADMINONLY, "+a" },
    { 0, EXMODE_OPERONLY, "+O" },
    { 0, EXMODE_REGMODERATED, "+M" },
    { MODE_REGONLY, 0, "+r" },
  };
  size_t i;
  int member;

  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
  for (member = 0; member < 2; member++) {
    struct fake_client prim, dev;
    struct Channel *ch = chan_new("#ident");

    fake_init(&prim, "prim", "prim.host", NULL, 1, 0);
    fake_init(&dev, "devnick", "dev.host", "dacct", 1, 0);
    SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
    SetFlag(&dev.cli, FLAG_OPER);
    SetFlag(&dev.cli, FLAG_ADMIN);
    dev.user.alias_primary = &prim.cli;
    join(ch, &prim, 0);
    if (member)
      join(ch, &dev, CHFL_ALIAS);
    ch->mode.mode = rows[i].mode;
    ch->mode.exmode = rows[i].exmode;
    if (client_can_send_to_channel(&dev.cli, ch, 0) != 0)
      fail_msg("%s, device %s: spoke by its own identity", rows[i].what,
               member ? "a member" : "not a member");
    /* the primary qualifies: the device speaks */
    SetFlag(&prim.cli, FLAG_ACCOUNT);
    ircd_strncpy(prim.user.account, "pacct", sizeof(prim.user.account));
    SetFlag(&prim.cli, FLAG_OPER);
    SetFlag(&prim.cli, FLAG_ADMIN);
    if (client_can_send_to_channel(&dev.cli, ch, 0) != 1)
      fail_msg("%s, device %s: refused though its primary qualifies",
               rows[i].what, member ? "a member" : "not a member");
  }
}

/** A device that is not a member is held to +n, as any non-member. */
static void nonmember_device_and_plus_n(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#n");

  fake_init(&prim, "prim", "prim.host", "pacct", 1, 0);
  fake_init(&dev, "devnick", "dev.host", "dacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  join(ch, &prim, CHFL_VOICE);          /* the primary is in, voiced */
  ch->mode.mode = MODE_NOPRIVMSGS;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  ch->mode.mode = 0;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
}

/** A member that is not a device keeps the stock rules: voice speaks under
 * +m and before +Z; a plaintext unvoiced member is refused in +Z; a ban
 * silences; another server's member is not judged here. */
static void stock_member_unchanged(void **state)
{
  struct fake_client u, r;
  struct Channel *ch = chan_new("#stock");
  struct Membership *um, *rm;

  fake_init(&u, "user", "user.host", NULL, 1, 0);
  fake_init(&r, "rem", "rem.host", NULL, 0, 0);
  um = join(ch, &u, 0);
  rm = join(ch, &r, 0);
  ch->mode.exmode = EXMODE_SSLONLY;
  assert_int_equal(member_can_send_to_channel(um, 0), 0);
  um->status |= CHFL_VOICE;
  assert_int_equal(member_can_send_to_channel(um, 0), 1);
  ch->mode.exmode = 0;
  ch->mode.mode = MODE_MODERATED;
  assert_int_equal(member_can_send_to_channel(um, 0), 1);
  um->status &= ~CHFL_VOICE;
  assert_int_equal(member_can_send_to_channel(um, 0), 0);
  ch->mode.mode = 0;
  add_ban(&ch->banlist, "user!*@*", 0);
  assert_int_equal(client_can_send_to_channel(&u.cli, ch, 0), 0);
  assert_int_equal(member_can_send_to_channel(rm, 0), 1);
  /* a non-member, stock: +n refuses, a ban silences, +Z by its own TLS */
  {
    struct fake_client o;
    fake_init(&o, "out", "out.host", NULL, 1, 0);
    ch->mode.mode = MODE_NOPRIVMSGS;
    assert_int_equal(client_can_send_to_channel(&o.cli, ch, 0), 0);
    ch->mode.mode = 0;
    assert_int_equal(client_can_send_to_channel(&o.cli, ch, 0), 1);
    ch->mode.exmode = EXMODE_SSLONLY;
    assert_int_equal(client_can_send_to_channel(&o.cli, ch, 0), 0);
    SetFlag(&o.cli, FLAG_SSL);
    assert_int_equal(client_can_send_to_channel(&o.cli, ch, 0), 1);
    ch->mode.exmode = 0;
    add_ban(&ch->banlist, "out!*@*", 0);
    assert_int_equal(client_can_send_to_channel(&o.cli, ch, 0), 0);
  }
}

/** Another server's device (a replica here) is not judged by this server
 * (the receive side is unchanged): a member speaks as any remote member. */
static void remote_device_unchanged(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#rdev");
  struct Membership *dm;

  fake_init(&prim, "prim", "prim.host", "pacct", 0, 0);
  fake_init(&dev, "devnick", "dev.host", "pacct", 0, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  join(ch, &prim, 0);
  dm = join(ch, &dev, CHFL_ALIAS);
  ch->mode.mode = MODE_MODERATED;
  assert_int_equal(member_can_send_to_channel(dm, 0), 1);
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
}

/** A ban that matches only the device's own identity (its nick and host
 * here; nobody can see them to write one) does not silence it: the
 * primary's identity is the one judged, member or not. */
static void device_only_ban_lets_it_speak(void **state)
{
  int member;

  for (member = 0; member < 2; member++) {
    struct fake_client prim, dev;
    struct Channel *ch = chan_new("#devban");

    fake_init(&prim, "prim", "prim.host", "pacct", 1, 0);
    fake_init(&dev, "devnick", "dev.host", "dacct", 1, 0);
    SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
    dev.user.alias_primary = &prim.cli;
    join(ch, &prim, 0);
    if (member)
      join(ch, &dev, CHFL_ALIAS);
    add_ban(&ch->banlist, "devnick!*@*", 0);
    add_ban(&ch->banlist, "*!*@dev.host", 0);
    add_ban(&ch->banlist, "~a:dacct", 0);
    if (client_can_send_to_channel(&dev.cli, ch, 0) != 1)
      fail_msg("device %s: silenced by a ban on its own identity",
               member ? "a member" : "not a member");
  }
}

/** A held ghost of ours as the primary: ours (MyUser), so its ban cache
 * is read and kept, as when it speaks itself; its voice lets the device
 * speak. */
static void held_ghost_primary(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#ghost");
  struct Membership *pm;

  fake_init(&prim, "prim", "prim.host", "pacct", 1, 0);
  SetFlag(&prim.cli, FLAG_BOUNCER_HOLD);
  fake_init(&dev, "devnick", "dev.host", "dacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  pm = join(ch, &prim, 0);
  join(ch, &dev, CHFL_ALIAS);
  add_ban(&ch->banlist, "prim!*@*", 0);
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  assert_true(pm->banflags & MBFL_BANVALID_QUIET);
  pm->status |= CHFL_VOICE;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
}

/** The state a refused D.2 demote finish leaves: a device whose "primary"
 * is itself an alias (the demoted connection, with no primary of its
 * own).  Pinned: no recursion -- that alias's membership and identity are
 * judged as a primary's would be. */
static void alias_of_alias_primary(void **state)
{
  struct fake_client mid, dev;
  struct Channel *ch = chan_new("#aoa");
  struct Membership *mm;

  fake_init(&mid, "mid", "mid.host", "pacct", 1, 0);
  SetFlag(&mid.cli, FLAG_BOUNCER_ALIAS);          /* no primary of its own */
  fake_init(&dev, "devnick", "dev.host", "pacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &mid.cli;
  mm = join(ch, &mid, CHFL_ALIAS);
  join(ch, &dev, CHFL_ALIAS);
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
  ch->mode.mode = MODE_MODERATED;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  ch->mode.mode = 0;
  add_ban(&ch->banlist, "mid!*@*", 0);
  mm->banflags = 0;          /* a new ban invalidates the cache (mode.c) */
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
}

/** A device's zombie membership is no membership: the non-member rules
 * (+n refuses though the primary is a voiced member). */
static void zombie_device_membership(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#zomb");
  struct Membership *dm;

  fake_init(&prim, "prim", "prim.host", "pacct", 1, 0);
  fake_init(&dev, "devnick", "dev.host", "pacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  join(ch, &prim, CHFL_VOICE);
  dm = join(ch, &dev, CHFL_ALIAS | CHFL_ZOMBIE);
  ch->mode.mode = MODE_NOPRIVMSGS;
  assert_int_equal(member_can_send_to_channel(dm, 0), 0);
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  ch->mode.mode = 0;
  assert_int_equal(member_can_send_to_channel(dm, 0), 1);
}

/** Another server's primary that is the channel's manager (it joined with
 * the Apass there).  CHFL_CHANNEL_MANAGER is set only by the server the
 * join happened on (m_join), so here its membership shows just the op:
 * the device speaks, where the primary itself is refused at its own
 * server (APASS_CANSEND off).  Pinned divergence; were the flag ever
 * carried, the rule would apply. */
static void remote_apass_manager_divergence(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#rapass");
  struct Membership *pm;

  fake_init(&prim, "prim", "prim.host", "pacct", 0, 0);
  fake_init(&dev, "devnick", "dev.host", "pacct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  pm = join(ch, &prim, CHFL_CHANOP);       /* as this server knows it */
  join(ch, &dev, CHFL_ALIAS);
  strcpy(ch->mode.apass, "secret");
  feat_apass_cansend = 0;
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
  pm->status |= CHFL_CHANNEL_MANAGER;      /* not carried today */
  assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 0);
  assert_int_equal(pm->banflags, 0);
}

/** A client promoted from alias to primary: its memberships kept the ban
 * verdicts it cached as a primary before a demote, under its old nick, and
 * its nick changed while it was an alias without a clear.  Read again as a
 * primary, the stale verdict lets it speak under a banned nick until
 * member_ban_cache_clear() (alias_set_primary() calls it at every
 * promote). */
static void promote_forgets_ban_cache(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#promo");
  struct Membership *m;

  fake_init(&u, "oldnick", "u.host", "uacct", 1, 0);
  m = join(ch, &u, 0);
  add_ban(&ch->banlist, "newnick!*@*", 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);   /* cached: not banned */
  assert_true(m->banflags & MBFL_BANVALID_QUIET);
  /* demoted, renamed as an alias (no clear), promoted */
  ircd_strncpy(cli_name(&u.cli), "newnick", sizeof(cli_name(&u.cli)));
  assert_int_equal(member_can_send_to_channel(m, 0), 1);   /* the stale verdict */
  member_ban_cache_clear(&u.cli);
  assert_int_equal(m->banflags & (MBFL_BANVALID | MBFL_BANVALID_NICK
                                  | MBFL_BANVALID_QUIET | MBFL_EXCEPTVALID
                                  | MBFL_EXCEPTVALID_NICK | MBFL_EXCEPTVALID_QUIET), 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 0);
}

/* ------------------------------------------------------------------ */
/* The ban cache: what an extended ban matches changes                 */
/* ------------------------------------------------------------------ */

/** Take @a m off its user's channel list (a PART, as far as the user's
 * memberships go). */
static void part(struct fake_client *f, struct Membership *m)
{
  struct Membership **pp;

  for (pp = &f->user.channel; *pp; pp = &(*pp)->next_channel)
    if (*pp == m) {
      *pp = m->next_channel;
      return;
    }
}

/** A ~c ban matches by the member's other channels (and its status
 * there), which change without anything happening in this channel: the
 * verdict follows them, for speaking and for changing nick. */
static void channel_ban_follows_other_channels(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#home"), *bad = chan_new("#bad");
  struct Membership *m, *bm;

  fake_init(&u, "u", "u.host", NULL, 1, 0);
  m = join(ch, &u, 0);
  add_ban(&ch->banlist, "~c:#bad", 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  assert_null(find_no_nickchange_channel(&u.cli));
  bm = join(bad, &u, 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 0);
  assert_non_null(find_no_nickchange_channel(&u.cli));
  part(&u, bm);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  assert_null(find_no_nickchange_channel(&u.cli));

  /* ~c:@#bad: an op there */
  ch->banlist = NULL;
  add_ban(&ch->banlist, "~c:@#bad", 0);
  bm = join(bad, &u, 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  bm->status |= CHFL_CHANOP;
  assert_int_equal(member_can_send_to_channel(m, 0), 0);
  bm->status &= ~CHFL_CHANOP;
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
}

/** A ~j ban matches by another channel's list, which changes without
 * anything happening in this channel: the verdict follows that list, a
 * ban added there and an exception added there alike. */
static void join_ban_follows_the_other_list(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#home"), *list = chan_new("#list");
  struct Channel *ch2 = chan_new("#home2"), *friends = chan_new("#friends");
  struct Membership *m, *m2;

  known_channels[0] = list;
  known_channels[1] = friends;
  fake_init(&u, "u", "u.host", NULL, 1, 0);

  m = join(ch, &u, 0);
  add_ban(&ch->banlist, "~j:#list", 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  add_ban(&list->banlist, "u!*@*", 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 0);
  list->banlist = NULL;
  assert_int_equal(member_can_send_to_channel(m, 0), 1);

  /* an exception by another channel's exception list */
  m2 = join(ch2, &u, 0);
  add_ban(&ch2->banlist, "u!*@*", 0);
  add_ban(&ch2->exceptlist, "~j:#friends", 0);
  assert_int_equal(member_can_send_to_channel(m2, 0), 0);
  add_ban(&friends->exceptlist, "u!*@*", 0);
  assert_int_equal(member_can_send_to_channel(m2, 0), 1);
  friends->exceptlist = NULL;
  assert_int_equal(member_can_send_to_channel(m2, 0), 0);

  known_channels[0] = known_channels[1] = NULL;
}

/** Under HOST_HIDING_STYLE 1 (and 3), a ban is also matched against
 * "<account>.<hidden host>", whose hidden host is HIDDEN_OPERHOST for an
 * oper.  Becoming an oper, or no longer one, changes what the bans match
 * even when the host the user shows does not change (it is not +x, so
 * hide_hostmask() changes nothing): the verdict follows. */
static void oper_change_rechecks_bans(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#oper"), *ch2 = chan_new("#user");
  struct Membership *m, *m2;

  feat_host_hiding_style = 1;
  fake_init(&u, "u", "u.host", "acct", 1, 0);
  m = join(ch, &u, 0);
  m2 = join(ch2, &u, 0);
  add_ban(&ch->banlist, "*!*@acct.staff.example", 0);
  add_ban(&ch2->banlist, "*!*@acct.users.example", 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  assert_int_equal(member_can_send_to_channel(m2, 0), 0);
  SetFlag(&u.cli, FLAG_OPER);
  assert_int_equal(member_can_send_to_channel(m, 0), 0);
  assert_int_equal(member_can_send_to_channel(m2, 0), 1);
  ClrFlag(&u.cli, FLAG_OPER);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  assert_int_equal(member_can_send_to_channel(m2, 0), 0);
  feat_host_hiding_style = 0;
}

/** A ~r ban matches the realname: SETNAME (from the user, or relayed by a
 * server) and SVSINFO change it, and the verdict follows. */
static void realname_change_rechecks_bans(void **state)
{
  static const char *paths[] = { "SETNAME", "SETNAME from a server", "SVSINFO" };
  int i, failed = 0;

  cli_connect(&uplink) = &uplink_con;
  con_client(&uplink_con) = &uplink;
  cli_status(&uplink) = STAT_SERVER;
  con_s2s_msgid(&uplink_con)[0] = '\0';
  for (i = 0; i < 3; i++) {
    struct fake_client u;
    struct Channel *ch = chan_new("#rn");
    struct Membership *m;
    char name[] = "spam spam spam";
    char *parv[4];

    fake_init(&u, "u", "u.host", NULL, 1, 0);
    ircd_strncpy(cli_info(&u.cli), "a nice person", REALLEN + 1);
    m = join(ch, &u, 0);
    add_ban(&ch->banlist, "~r:*spam*", 0);
    assert_int_equal(member_can_send_to_channel(m, 0), 1);
    switch (i) {
    case 0:
      parv[0] = "u"; parv[1] = name; parv[2] = NULL;
      m_setname(&u.cli, &u.cli, 2, parv);
      break;
    case 1:
      parv[0] = "u"; parv[1] = name; parv[2] = NULL;
      ms_setname(&uplink, &u.cli, 2, parv);
      break;
    case 2:
      svsinfo_target = &u.cli;
      parv[0] = "AB"; parv[1] = "ABAAB"; parv[2] = name; parv[3] = NULL;
      ms_svsinfo(&uplink, &uplink, 3, parv);
      svsinfo_target = NULL;
      break;
    }
    assert_string_equal(cli_info(&u.cli), "spam spam spam");
    if (member_can_send_to_channel(m, 0) != 0) {
      print_message("%s: the realname a ban matches did not silence\n",
                    paths[i]);
      failed++;
    }
  }
  assert_int_equal(failed, 0);
}

/** An extended ban whose mask is nick!user@host (~q, ~n) matches a user
 * only when both parts match, the host part in every form a plain ban's
 * host part matches: the host name, or the address for an address mask.
 * (The host part was ignored: "~q:*!*@some.host" silenced everyone.) */
static void extended_ban_mask_needs_both_parts(void **state)
{
  static const struct { const char *ban; const char *except; int silenced; } cases[] = {
    { "~q:*!*@other.host",      NULL, 0 },   /* another host */
    { "~q:*!*@u.host",          NULL, 1 },
    { "~q:*!*@*.host",          NULL, 1 },
    { "~q:nobody!*@*",          NULL, 0 },   /* another nick */
    { "~q:nobody!*@u.host",     NULL, 0 },
    { "~q:u!*@u.host",          NULL, 1 },
    { "~q:u!*@other.host",      NULL, 0 },
    { "~q:*!*@10.0.0.0/8",      NULL, 1 },   /* the address */
    { "~q:*!*@192.168.0.0/16",  NULL, 0 },
    { "~q:*!*@u.host", "~q:*!*@other.host", 1 },  /* an exception for another host */
    { "~q:*!*@u.host", "~q:*!*@u.host",     0 },
  };
  size_t i;
  int failed = 0;
  (void)state;

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct fake_client u;
    struct Channel *ch = chan_new("#xb");
    struct Membership *m;
    int silenced;

    fake_init(&u, "u", "u.host", NULL, 1, 0);
    assert_true(ircd_aton(&cli_ip(&u.cli), "10.1.2.3"));
    m = join(ch, &u, 0);
    add_ban(&ch->banlist, cases[i].ban, 0);
    if (cases[i].except)
      add_ban(&ch->exceptlist, cases[i].except, 1);
    silenced = !member_can_send_to_channel(m, 0);
    if (silenced != cases[i].silenced) {
      print_message("+b %s%s%s: silenced=%d, expected %d\n", cases[i].ban,
                    cases[i].except ? " +e " : "",
                    cases[i].except ? cases[i].except : "",
                    silenced, cases[i].silenced);
      failed++;
    }
  }
  assert_int_equal(failed, 0);
}

/** ~m (any user's marks) and ~M (an unauthenticated user's marks) bans:
 * a mark given to a registered user (a MARK from another server) changes
 * what they match, and the verdict follows. */
static void mark_change_rechecks_bans(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#mark"), *ch2 = chan_new("#markua");
  struct Membership *m, *m2;

  fake_init(&u, "u", "u.host", NULL, 1, 0);
  m = join(ch, &u, 0);
  m2 = join(ch2, &u, 0);
  add_ban(&ch->banlist, "~m:dnsbl*", 0);
  add_ban(&ch2->banlist, "~M:proxy", 0);
  assert_int_equal(member_can_send_to_channel(m, 0), 1);
  assert_int_equal(member_can_send_to_channel(m2, 0), 1);
  add_mark(&u.cli, "dnsbl-tor");
  assert_int_equal(member_can_send_to_channel(m, 0), 0);
  assert_int_equal(member_can_send_to_channel(m2, 0), 1);
  add_mark(&u.cli, "proxy");
  assert_int_equal(member_can_send_to_channel(m2, 0), 0);
}

/* ------------------------------------------------------------------ */
/* The reveal's msgid (N067)                                           */
/* ------------------------------------------------------------------ */

static struct Client server_b;          /* numeric AC: the hidden members' */

/** A hidden member of @a ch on server AC, client numeric @a yxx. */
static struct Membership *hidden(struct Channel *ch, struct fake_client *f,
                                 const char *nick, const char *yxx)
{
  fake_init(f, nick, "h.host", NULL, 0, 0);
  strcpy(cli_yxx(&server_b), "AC");
  f->user.server = &server_b;
  strcpy(cli_yxx(&f->cli), yxx);
  return join(ch, f, CHFL_DELAYED);
}

static void reveal_reset(struct Client *link, const char *line_msgid)
{
  cli_connect(&uplink) = &uplink_con;
  inbound_link = link;
  ircd_strncpy(con_s2s_msgid(&uplink_con), line_msgid ? line_msgid : "",
               S2S_MSGID_BUFSIZE);
  ahead_id[0] = reveal_id[0] = '\0';
  reveal_ms = 0;
  mints = reveals = 0;
}

/** A line from another server: the JOIN is named after the line's msgid
 * and the member's numeric, 1 ms before it, and nothing is minted.  Each
 * member one line shows (a MODE on two, -D) gets its own id. */
static void reveal_named_after_the_line(void **state)
{
  const char *line = "ADAABZp6]R57Bq";         /* minted at MINT_MS */
  struct fake_client u, v;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu = hidden(ch, &u, "u", "AAB");
  struct Membership *mv = hidden(ch, &v, "v", "AAC");
  char want[16], first[16];

  reveal_reset(&uplink, line);
  assert_int_equal(client_can_send_to_channel(&u.cli, ch, 1), 1);
  assert_false(IsDelayedJoin(mu));
  assert_true(reveals >= 2);                    /* the JOIN's two forms */
  assert_true(msgid_derive_join(want, sizeof(want), line, "#rv", "AC", "AAB"));
  assert_string_equal(reveal_id, want);
  assert_int_equal((unsigned long long)reveal_ms, MINT_MS - 1);
  strcpy(first, reveal_id);

  RevealDelayedJoin(mv, NULL);                  /* the same line's second */
  assert_true(msgid_derive_join(want, sizeof(want), line, "#rv", "AC", "AAC"));
  assert_string_equal(reveal_id, want);
  assert_string_not_equal(reveal_id, first);
  assert_int_equal(mints, 0);
  assert_string_equal(ahead_id, "");
  reveal_reset(NULL, NULL);
}

/** A device speaks as its primary: what shows is the primary's hidden
 * membership, whether the device is ours or another server's, and whether
 * or not the device is in the channel itself.  A device with no primary
 * shows nobody. */
static void device_event_reveals_its_primary(void **state)
{
  const char *line = "ADAABZp6]R57Bq";
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mp = hidden(ch, &prim, "prim", "AAB");
  char want[16];
  int member;

  assert_true(msgid_derive_join(want, sizeof(want), line, "#rv", "AC", "AAB"));

  /* ours, not a member: a multiline batch, named by its msgid */
  fake_init(&dev, "prim", "dev.host", NULL, 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  reveal_reset(NULL, NULL);
  RevealDelayedJoinIfNeeded(&dev.cli, ch, line);
  assert_false(IsDelayedJoin(mp));
  assert_string_equal(reveal_id, want);

  /* another server's, not a member and then one: its line's speak check */
  fake_init(&dev, "prim", "dev.host", NULL, 0, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  for (member = 0; member < 2; member++) {
    if (member)
      join(ch, &dev, CHFL_ALIAS);
    mp->status |= CHFL_DELAYED;
    reveal_reset(&uplink, line);
    assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 0), 1);
    assert_true(IsDelayedJoin(mp));
    assert_int_equal(client_can_send_to_channel(&dev.cli, ch, 1), 1);
    assert_false(IsDelayedJoin(mp));
    assert_string_equal(reveal_id, want);
  }

  mp->status |= CHFL_DELAYED;
  dev.user.alias_primary = NULL;
  RevealDelayedJoinIfNeeded(&dev.cli, ch, NULL);
  assert_true(IsDelayedJoin(mp));
  reveal_reset(NULL, NULL);
}

/** An event that starts here (or came untagged) mints its msgid after
 * the reveal: the JOIN is named after the id that mint then gets, for
 * every member the event shows. */
static void reveal_named_after_the_event_to_come(void **state)
{
  struct fake_client u, v;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu = hidden(ch, &u, "u", "AAB");
  struct Membership *mv = hidden(ch, &v, "v", "AAC");
  char event[16], want[16], id_u[16];

  reveal_reset(NULL, "ADAABZp6]R57Bq");         /* a stale stash: not read */
  RevealDelayedJoin(mu, NULL);
  strcpy(id_u, reveal_id);
  RevealDelayedJoin(mv, NULL);
  assert_int_equal(mints, 1);                   /* one event, one id */
  generate_msgid(event, sizeof(event));         /* the event's own mint */
  assert_int_equal(mints, 1);
  assert_true(msgid_derive_join(want, sizeof(want), event, "#rv", "AC", "AAB"));
  assert_string_equal(id_u, want);
  assert_true(msgid_derive_join(want, sizeof(want), event, "#rv", "AC", "AAC"));
  assert_string_equal(reveal_id, want);

  /* An untagged line from another server: the same. */
  mu->status |= CHFL_DELAYED;
  reveal_reset(&uplink, "");
  RevealDelayedJoin(mu, NULL);
  generate_msgid(event, sizeof(event));
  assert_true(msgid_derive_join(want, sizeof(want), event, "#rv", "AC", "AAB"));
  assert_string_equal(reveal_id, want);
  reveal_reset(NULL, NULL);
}

/** The caller's event id (a multiline batch mints before it reveals) is
 * the one used: nothing is minted or taken ahead.  An event id that is
 * not a minted one gives the JOIN an id minted here. */
static void reveal_named_after_a_given_event(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu = hidden(ch, &u, "u", "AAB");
  char want[16];

  reveal_reset(&uplink, "ADAABZp6]R57Bq");
  RevealDelayedJoin(mu, "AEAAAZp6]R57AB");
  assert_true(msgid_derive_join(want, sizeof(want), "AEAAAZp6]R57AB", "#rv", "AC", "AAB"));
  assert_string_equal(reveal_id, want);
  assert_int_equal(mints, 0);
  assert_string_equal(ahead_id, "");

  mu->status |= CHFL_DELAYED;
  reveal_reset(&uplink, "1763000000-not-ours");
  RevealDelayedJoin(mu, NULL);
  assert_int_equal(mints, 1);
  assert_string_equal(reveal_id, "ABAAAZp6]R57AA");
  assert_int_equal((unsigned long long)reveal_ms, MINT_MS);
  reveal_reset(NULL, NULL);
}

/** A line whose time parse.c replaced (its sender's clock is further
 * ahead than HLC_MAX_FORWARD_MS allows; the msgid still carries that
 * clock's reading): the JOIN's id is the derived one, as on every
 * server, and its time is still before the line's time here. */
static void reveal_before_a_line_whose_time_was_replaced(void **state)
{
  const char *line = "ADAABZq6]R57Bq";         /* minted 64^5 ms after MINT_MS */
  struct fake_client u;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu = hidden(ch, &u, "u", "AAB");
  char want[16];

  reveal_reset(&uplink, line);
  con_s2s_time_ms(&uplink_con) = MINT_MS;       /* the time the line has here */
  RevealDelayedJoin(mu, NULL);
  assert_true(msgid_derive_join(want, sizeof(want), line, "#rv", "AC", "AAB"));
  assert_string_equal(reveal_id, want);
  assert_int_equal((unsigned long long)reveal_ms, MINT_MS - 1);

  /* The usual line, its time its msgid's: 1 ms before it, as untimed. */
  mu->status |= CHFL_DELAYED;
  reveal_reset(&uplink, "ADAABZp6]R57Bq");
  con_s2s_time_ms(&uplink_con) = MINT_MS;
  RevealDelayedJoin(mu, NULL);
  assert_int_equal((unsigned long long)reveal_ms, MINT_MS - 1);
  con_s2s_time_ms(&uplink_con) = 0;
  reveal_reset(NULL, NULL);
}

/** A line whose msgid is not a minted one gives a JOIN minted here, at
 * our time.  When the line's time is behind ours, the JOIN still comes
 * 1 ms before the line. */
static void reveal_before_a_line_with_a_foreign_msgid(void **state)
{
  struct fake_client u;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu = hidden(ch, &u, "u", "AAB");

  reveal_reset(&uplink, "1763000000-not-ours");
  con_s2s_time_ms(&uplink_con) = MINT_MS - 1000;
  RevealDelayedJoin(mu, NULL);
  assert_int_equal(mints, 1);
  assert_int_equal((unsigned long long)reveal_ms, MINT_MS - 1001);
  con_s2s_time_ms(&uplink_con) = 0;
  reveal_reset(NULL, NULL);
}

/** An event at the decoder's lower bound (2020-01-01 00:00:00.000): the
 * JOIN's time is 1 ms before it, not unset. */
static void reveal_before_an_event_at_the_epoch_bound(void **state)
{
  const char *event = "ABAABW9eZugAAB";       /* 1577836800000 ms */
  struct fake_client u;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu = hidden(ch, &u, "u", "AAB");
  char want[16];

  assert_int_equal((unsigned long long)msgid_decode_time_ms(event),
                   1577836800000ULL);
  reveal_reset(NULL, NULL);
  RevealDelayedJoin(mu, event);
  assert_true(msgid_derive_join(want, sizeof(want), event, "#rv", "AC", "AAB"));
  assert_string_equal(reveal_id, want);
  assert_int_equal((unsigned long long)reveal_ms, 1577836799999ULL);
  reveal_reset(NULL, NULL);
}

/** A MODE too long for one line goes out as two, each under its own
 * msgid.  The member a MODE gives a status is named after the MODE that
 * carries its status -- the one another server shows it on -- so a status
 * change is in the first MODE flushed after its reveal, whatever else
 * has to wait for the second. */
static void reveal_named_after_the_mode_that_carries_it(void **state)
{
  static char ban[3][101];
  struct fake_client op, u;
  struct Channel *ch = chan_new("#rv");
  struct Membership *mu;
  struct ModeBuf mbuf;
  char want[16], join_id[16];
  int i, carrier = -1;

  fake_init(&op, "op", "op.host", NULL, 1, 0);
  join(ch, &op, CHFL_CHANOP);
  mu = hidden(ch, &u, "hiddennick", "AAB");
  reveal_reset(NULL, NULL);
  mode_lines = 0;
  memset(mode_line_args, 0, sizeof(mode_line_args));

  /* MODE #rv +bbbv <100 chars> <100 chars> <100 chars> hiddennick */
  modebuf_init(&mbuf, &op.cli, &op.cli, ch, MODEBUF_DEST_CHANNEL);
  for (i = 0; i < 3; i++) {
    memset(ban[i], 'a' + i, 100);
    memcpy(ban[i] + 90, "!*@*", 4);
    ban[i][100] = '\0';
    modebuf_mode_string(&mbuf, MODE_ADD | MODE_BAN, ban[i], 0);
  }
  RevealDelayedJoin(mu, NULL);                  /* mode_process_clients() */
  strcpy(join_id, reveal_id);
  modebuf_mode_client(&mbuf, MODE_ADD | MODE_VOICE, &u.cli, 0);
  modebuf_flush(&mbuf);

  assert_int_equal(mode_lines, 2);
  assert_string_not_equal(mode_line_id[0], mode_line_id[1]);
  for (i = 0; i < mode_lines; i++)
    if (strstr(mode_line_args[i], "hiddennick"))
      carrier = i;
  assert_true(carrier >= 0);
  assert_true(msgid_derive_join(want, sizeof(want), mode_line_id[carrier],
                                "#rv", "AC", "AAB"));
  assert_string_equal(join_id, want);
  /* every ban went out, in one MODE or the other */
  for (i = 0; i < 3; i++)
    assert_true(strstr(mode_line_args[0], ban[i])
                || strstr(mode_line_args[1], ban[i]));
  reveal_reset(NULL, NULL);
}

/** H9: a CLEARMODE that flushes in two chunks.  Each MODE line's id is
 * made from the event's (modebuf_event) and what the line shows, so every
 * server that shows that line agrees on it and a line that shows other
 * modes (cut in another order there) has another; the JOIN its -D reveals
 * is made from the event's id.  A line relayed with a msgid and no event
 * (a plain MODE) names its first chunk alone -- never two MODE lines
 * under one msgid. */
static void a_mode_event_names_each_chunk_by_what_it_shows(void **state)
{
  static const char *event = "AEAAAZp6]R57AB";
  static const char *line = "ADAABZp6]R57Bq";
  struct fake_client op, u, v[7];
  struct Channel *ch = chan_new("#cm");
  struct Membership *mu;
  struct ModeBuf mbuf;
  char want[16], nick[8];
  int i, pass;

  fake_init(&op, "op", "op.host", NULL, 1, 0);
  join(ch, &op, CHFL_CHANOP);
  for (i = 0; i < 7; i++) {
    snprintf(nick, sizeof(nick), "v%d", i);
    fake_init(&v[i], nick, "v.host", NULL, 0, 0);
    join(ch, &v[i], CHFL_VOICE);
  }
  for (pass = 0; pass < 2; pass++) {
    mu = hidden(ch, &u, "hid", "AAB");
    ch->mode.mode &= ~(MODE_DELJOINS | MODE_WASDELJOINS);   /* cleared */
    reveal_reset(pass ? &uplink : NULL, pass ? line : NULL);
    mode_lines = 0;
    memset(mode_line_args, 0, sizeof(mode_line_args));
    reveal_join_id[0] = '\0';

    modebuf_init(&mbuf, &op.cli, pass ? &uplink : &op.cli, ch,
                 MODEBUF_DEST_CHANNEL | MODEBUF_DEST_OPMODE);
    if (!pass)
      modebuf_event(&mbuf, event, MINT_MS);
    modebuf_mode(&mbuf, MODE_DEL | MODE_DELJOINS);
    for (i = 0; i < 7; i++)
      modebuf_mode_client(&mbuf, MODE_DEL | MODE_VOICE, &v[i].cli, 0);
    modebuf_flush(&mbuf);

    assert_int_equal(mode_lines, 2);
    if (!pass) {
      for (i = 0; i < 2; i++) {
        assert_true(msgid_derive_chunk(want, sizeof(want), event, "#cm",
                                       mode_line_args[i]));
        assert_string_equal(mode_line_id[i], want);
      }
    } else
      assert_string_equal(mode_line_id[0], line);
    assert_string_not_equal(mode_line_id[1], mode_line_id[0]);
    assert_true(msgid_derive_join(want, sizeof(want), pass ? line : event,
                                  "#cm", "AC", "AAB"));
    assert_string_equal(reveal_join_id, want);
    /* not to the member's own devices: they had its hidden JOIN */
    assert_true(reveal_skip & SKIP_SESSION);
    (void)mu;
  }
  reveal_reset(NULL, NULL);
}

/** +Z at JOIN is judged per connection (#165, bouncer invariant #17): the
 * client that becomes the member (the primary, for a device's JOIN) and
 * the connection that asked, each by its own TLS.  Another server's
 * primary is judged by its FLAG_SSL, never by the link's socket. */
static void join_plus_z_is_per_connection(void **state)
{
  struct fake_client prim, dev;
  struct Channel *ch = chan_new("#z");
  int ours, prim_tls, dev_tls;

  ch->mode.exmode = EXMODE_SSLONLY;
  for (ours = 0; ours < 2; ours++)
    for (prim_tls = 0; prim_tls < 2; prim_tls++)
      for (dev_tls = 0; dev_tls < 2; dev_tls++) {
        fake_init(&prim, "prim", "prim.host", "acct", ours, prim_tls);
        fake_init(&dev, "prim", "dev.host", "acct", 1, dev_tls);
        SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
        dev.user.alias_primary = &prim.cli;
        /* The primary's own JOIN: its TLS alone, whatever its device. */
        assert_int_equal(join_sslonly_refused(ch, &prim.cli, NULL),
                         !prim_tls);
        /* A device's JOIN: the primary becomes the member, and the
         * device that asked must be on TLS too. */
        assert_int_equal(join_sslonly_refused(ch, &prim.cli, &dev.cli),
                         !prim_tls || !dev_tls);
      }
  /* No +Z: nobody is kept out by it, a plaintext primary and device
   * included. */
  ch->mode.exmode = 0;
  fake_init(&prim, "prim", "prim.host", "acct", 1, 0);
  fake_init(&dev, "prim", "dev.host", "acct", 1, 0);
  SetFlag(&dev.cli, FLAG_BOUNCER_ALIAS);
  dev.user.alias_primary = &prim.cli;
  assert_int_equal(join_sslonly_refused(ch, &prim.cli, NULL), 0);
  assert_int_equal(join_sslonly_refused(ch, &prim.cli, &dev.cli), 0);
}

/** +Z going on (#165): a plaintext device's alias membership leaves, and
 * only that.  A TLS device stays; a primary stays, plaintext or not, as
 * does a client in no session; a zombie membership is already out; a
 * membership that is not an alias one is no device's.  The device leaves
 * whatever its primary's membership here -- a zombie, absent, or none at
 * all -- as long as a member that is neither a device nor a zombie keeps
 * the channel in being; with none, it stays (its removal could destroy
 * the channel under the code changing the mode). */
static void sslonly_drops_plaintext_devices_only(void **state)
{
  struct fake_client prim, tls, plain, sprim, stranger, solo;
  struct Channel *ch = chan_new("#z");
  struct Membership *pm, *tm, *dm, *sm, *xm, *om;
  int ours;

  (void)state;
  ch->mode.exmode = EXMODE_SSLONLY;
  for (ours = 0; ours < 2; ours++) {
    ch->members = NULL;
    fake_init(&prim, "prim", "prim.host", "acct", ours, 0);
    fake_init(&tls, "prim", "tls.host", "acct", 1, 1);
    fake_init(&plain, "prim", "plain.host", "acct", 1, 0);
    fake_init(&sprim, "sprim", "sprim.host", "acct2", 1, 1);
    fake_init(&stranger, "sprim", "stranger.host", "acct2", 0, 0);
    fake_init(&solo, "solo", "solo.host", "acct3", ours, 0);
    SetFlag(&tls.cli, FLAG_BOUNCER_ALIAS);
    SetFlag(&plain.cli, FLAG_BOUNCER_ALIAS);
    SetFlag(&stranger.cli, FLAG_BOUNCER_ALIAS);
    tls.user.alias_primary = plain.user.alias_primary = &prim.cli;
    stranger.user.alias_primary = &sprim.cli;
    pm = join(ch, &prim, CHFL_CHANOP);
    tm = join(ch, &tls, CHFL_ALIAS | CHFL_CHANOP);
    dm = join(ch, &plain, CHFL_ALIAS | CHFL_CHANOP);
    sm = join(ch, &sprim, 0);
    xm = join(ch, &stranger, CHFL_ALIAS);
    om = join(ch, &solo, 0);

    /* The plaintext devices leave, ours and another server's alike. */
    assert_int_equal(sslonly_drops_member(ch, dm), 1);
    assert_int_equal(sslonly_drops_member(ch, xm), 1);
    /* The TLS device, the primaries (one plaintext) and a client in no
     * session stay. */
    assert_int_equal(sslonly_drops_member(ch, tm), 0);
    assert_int_equal(sslonly_drops_member(ch, pm), 0);
    assert_int_equal(sslonly_drops_member(ch, sm), 0);
    assert_int_equal(sslonly_drops_member(ch, om), 0);

    /* A zombie membership is out of the channel already. */
    dm->status |= CHFL_ZOMBIE;
    assert_int_equal(sslonly_drops_member(ch, dm), 0);
    dm->status &= ~CHFL_ZOMBIE;
    /* A membership that is not an alias one is no device's. */
    dm->status &= ~CHFL_ALIAS;
    assert_int_equal(sslonly_drops_member(ch, dm), 0);
    dm->status |= CHFL_ALIAS;
    /* Its primary a zombie: it leaves all the same (it would read the
     * channel until the zombie went), while sprim and solo keep the
     * channel. */
    pm->status |= CHFL_ZOMBIE;
    assert_int_equal(sslonly_drops_member(ch, dm), 1);
    /* ... but not once every member that is no device is a zombie: the
     * channel would go with the last device. */
    sm->status |= CHFL_ZOMBIE;
    om->status |= CHFL_ZOMBIE;
    assert_int_equal(sslonly_drops_member(ch, dm), 0);
    assert_int_equal(sslonly_drops_member(ch, xm), 0);
    pm->status &= ~CHFL_ZOMBIE;
    sm->status &= ~CHFL_ZOMBIE;
    om->status &= ~CHFL_ZOMBIE;
    /* An orphan (no primary) leaves too. */
    plain.user.alias_primary = NULL;
    assert_int_equal(sslonly_drops_member(ch, dm), 1);
    plain.user.alias_primary = &prim.cli;
    /* Its primary not a member here: alone, it stays (nothing keeps the
     * channel); with a member that is no device, it leaves. */
    ch->members = NULL;
    prim.user.channel = plain.user.channel = solo.user.channel = NULL;
    dm = join(ch, &plain, CHFL_ALIAS);
    assert_int_equal(sslonly_drops_member(ch, dm), 0);
    om = join(ch, &solo, 0);
    assert_int_equal(sslonly_drops_member(ch, dm), 1);
  }
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(device_grid),
    cmocka_unit_test(ours_reads_primary_cache),
    cmocka_unit_test(apass_rule_is_primary),
    cmocka_unit_test(identity_modes_are_primary),
    cmocka_unit_test(nonmember_device_and_plus_n),
    cmocka_unit_test(stock_member_unchanged),
    cmocka_unit_test(join_plus_z_is_per_connection),
    cmocka_unit_test(sslonly_drops_plaintext_devices_only),
    cmocka_unit_test(remote_device_unchanged),
    cmocka_unit_test(device_only_ban_lets_it_speak),
    cmocka_unit_test(held_ghost_primary),
    cmocka_unit_test(alias_of_alias_primary),
    cmocka_unit_test(zombie_device_membership),
    cmocka_unit_test(remote_apass_manager_divergence),
    cmocka_unit_test(promote_forgets_ban_cache),
    cmocka_unit_test(channel_ban_follows_other_channels),
    cmocka_unit_test(join_ban_follows_the_other_list),
    cmocka_unit_test(oper_change_rechecks_bans),
    cmocka_unit_test(realname_change_rechecks_bans),
    cmocka_unit_test(mark_change_rechecks_bans),
    cmocka_unit_test(extended_ban_mask_needs_both_parts),
    cmocka_unit_test(reveal_named_after_the_line),
    cmocka_unit_test(device_event_reveals_its_primary),
    cmocka_unit_test(reveal_named_after_the_event_to_come),
    cmocka_unit_test(reveal_named_after_a_given_event),
    cmocka_unit_test(reveal_before_a_line_whose_time_was_replaced),
    cmocka_unit_test(reveal_named_after_the_mode_that_carries_it),
    cmocka_unit_test(a_mode_event_names_each_chunk_by_what_it_shows),
    cmocka_unit_test(reveal_before_a_line_with_a_foreign_msgid),
    cmocka_unit_test(reveal_before_an_event_at_the_epoch_bound),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
