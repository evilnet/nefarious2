/*
 * s2s_handlers_cmocka.c - server-to-server handlers against a fake network.
 *
 * Links the REAL handler objects (m_burst.o, m_destruct.o, m_endburst.o,
 * m_join.o, m_svsnick.o, m_svsquit.o, m_topic.o), with numnicks.o,
 * match.o and the ircd's own printf, so every line asserted below is the
 * line the handler would put on the wire.  What sits underneath the
 * handlers is stubbed: the send layer records instead of sending, the
 * channel table is a list, and mode_parse() / the modebuf only count what
 * a BURST's mode string uses up and apply its extended modes.
 *
 * Lines reach a handler split the way parse_server() splits them: parv[0]
 * is the source, a parameter starting with ':' takes the rest of the line.
 * The fake network is built per test: this server is "hub.test" (AB);
 * linked() makes a server linked to it, remote_user() a user on one, and
 * local_user() one of ours.
 *
 * The same fakes carry a client's own JOIN and PART (m_join(), and
 * m_part() of the REAL m_part.o) as far as the persistence profile
 * reconciler: what it adds to and takes from the account's profile, and
 * whom the suppressed PART tells.
 */
#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "bouncer_session.h"
#include "channel.h"
#include "chathistory.h"
#include "client.h"
#include "destruct_event.h"
#include "handlers.h"
#include "gline.h"
#include "hash.h"
#include "history.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "match.h"
#include "msg.h"
#include "numnicks.h"
#include "s_bsd.h"
#include "s_debug.h"
#include "s_misc.h"
#include "send.h"
#include "struct.h"

/* ====================================================================
 * Globals the linked objects expect
 * ==================================================================== */

struct Client me;
struct Client his;
struct Channel *GlobalChannelList;
time_t CurrentTime = 1000000;
time_t TSoffset;
int log_inassert;

/* ====================================================================
 * What the code under test did
 * ==================================================================== */

#define LINE 2048               /* longer than any wire line: an over-long
                                 * line is seen whole, not cut */
#define MAXREC 256

struct Sent {
  struct Client *to;            /* the connection the line went to */
  char text[LINE];
};

static struct Sent sent[MAXREC];
static int nsent;
static char violations[MAXREC][LINE];
static int nviolations;
static char opnotices[MAXREC][LINE];
static int nopnotices;
static int destructed;                  /* destruct_channel() calls */

static void record_sent(struct Client *to, const char *text)
{
  assert_true(nsent < MAXREC);
  sent[nsent].to = to;
  snprintf(sent[nsent].text, LINE, "%s", text);
  nsent++;
}

/** How many lines went to @a to. */
static int sent_count_to(struct Client *to)
{
  int i, count = 0;
  for (i = 0; i < nsent; i++)
    if (sent[i].to == to)
      count++;
  return count;
}

/** The @a nth (from 0) line that went to @a to, or "" when there are
 * fewer. */
static const char *sent_to(struct Client *to, int nth)
{
  int i;
  for (i = 0; i < nsent; i++)
    if (sent[i].to == to && nth-- == 0)
      return sent[i].text;
  return "";
}

static void forget(void)
{
  nsent = nviolations = nopnotices = destructed = 0;
}

/* ====================================================================
 * The fake network
 * ==================================================================== */

#define MAXOBJ 256
static struct Client *made[MAXOBJ];
static int nmade;
static struct Connection me_con;
static struct Server me_serv;
/* sasl_mechanisms_server_linked() calls, and the server of the last. */
static int nsasl_linked;
static struct Client *sasl_linked_by;
/* chathistory_link_ready() calls (the storage ads), and the link of the last. */
static int nreflood;
static struct Client *reflood_to;
/* The link bounce_release_idle_gates() releases, if any (its gate is
 * cleared, as server_release_burst_gate() does). */
static struct Client *gate_released_at_eb;
static int nlegacy_notices;              /* mdsync_legacy_path_notice */
static int nlink_eob;                    /* mdsync_link_eob */
static struct Client *legacy_notice_for;
/* The settle of what swaps held back (bounce_settle_untold_channels()):
 * how often, for which link, whether the server a case watches was still
 * bursting then, and whether the link a case gates was still gated. */
static int nsettles, settle_saw_burst, settle_saw_gated;
static struct Client *settle_gate_watch;
static struct Client *settle_link, *settle_watch;

static struct Client *fake_client(const char *name, int status)
{
  struct Client *c = calloc(1, sizeof(*c));

  assert_non_null(c);
  assert_true(nmade < MAXOBJ);
  made[nmade++] = c;
  ircd_strncpy(cli_name(c), name, sizeof(c->cli_name));
  cli_status(c) = status;
  return c;
}

/** A server linked directly to this one, numeric @a numeric with room for
 * 4096 users.  @a oplevels: it understands op-levels (FLAG_OPLEVELS). */
static struct Client *linked(const char *name, const char *numeric,
                             int oplevels)
{
  struct Client *c = fake_client(name, STAT_SERVER);
  struct DLink *dl = calloc(1, sizeof(*dl));
  char yxx[6];

  assert_non_null(dl);
  cli_serv(c) = calloc(1, sizeof(struct Server));
  assert_non_null(cli_serv(c));
  snprintf(yxx, sizeof(yxx), "%s]]]", numeric);
  SetServerYXX(c, c, yxx);
  if (oplevels)
    SetFlag(c, FLAG_OPLEVELS);
  cli_connect(c) = calloc(1, sizeof(struct Connection));
  assert_non_null(cli_connect(c));
  con_client(cli_connect(c)) = c;
  cli_serv(c)->up = &me;

  dl->value.cptr = c;
  dl->next = cli_serv(&me)->down;
  cli_serv(&me)->down = dl;
  return c;
}

/** A server behind @a link (introduced by it), numeric @a numeric. */
static struct Client *behind(struct Client *link, const char *name,
                             const char *numeric)
{
  struct Client *c = fake_client(name, STAT_SERVER);
  char yxx[6];

  cli_serv(c) = calloc(1, sizeof(struct Server));
  assert_non_null(cli_serv(c));
  snprintf(yxx, sizeof(yxx), "%s]]]", numeric);
  SetServerYXX(link, c, yxx);
  cli_connect(c) = cli_connect(link);   /* cli_from(c): the link */
  cli_serv(c)->up = link;
  return c;
}

static struct Client *a_user(const char *nick)
{
  struct Client *c = fake_client(nick, STAT_USER);

  cli_user(c) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(c));
  ircd_strncpy(cli_user(c)->username, "user", sizeof(cli_user(c)->username));
  ircd_strncpy(cli_user(c)->host, "host.example", sizeof(cli_user(c)->host));
  ircd_strncpy(cli_info(c), "Real Name", sizeof(c->cli_info));
  return c;
}

/** A user on @a server (made by linked()), full numeric @a numnick. */
static struct Client *remote_user(struct Client *server, const char *nick,
                                  const char *numnick)
{
  struct Client *c = a_user(nick);

  cli_user(c)->server = server;
  cli_connect(c) = cli_connect(server);
  SetRemoteNumNick(c, numnick);
  return c;
}

/** One of this server's users, numeric AB + @a yxx. */
static struct Client *local_user(const char *nick, const char *yxx)
{
  struct Client *c = a_user(nick);

  cli_user(c)->server = &me;
  cli_connect(c) = calloc(1, sizeof(struct Connection));
  assert_non_null(cli_connect(c));
  con_client(cli_connect(c)) = c;
  ircd_strncpy(cli_yxx(c), yxx, sizeof(c->cli_yxx));
  cli_serv(&me)->client_list[base64toint(yxx) & cli_serv(&me)->nn_mask] = c;
  return c;
}

/** A services server: it announced itself with SERVER ... +s. */
static struct Client *services(struct Client *server)
{
  SetService(server);
  return server;
}

/* --- clients by name: a walk instead of the hash --- */

static struct Client *exited[MAXOBJ];   /* what exit_client*() was asked to exit */
static int nexited;
static int forced_exits;                /* bounce_forced_exit() calls */

static int was_exited(struct Client *c)
{
  int i;
  for (i = 0; i < nexited; i++)
    if (exited[i] == c)
      return 1;
  return 0;
}

struct Client *hSeekClient(const char *name, int TMask)
{
  int i;
  for (i = 0; i < nmade; i++)
    if ((cli_status(made[i]) & TMask) && !was_exited(made[i])
        && 0 == ircd_strcmp(cli_name(made[i]), name))
      return made[i];
  return NULL;
}

/* --- channels: a list instead of the hash --- */

static struct Channel *channels[MAXOBJ];
static int nchannels;

static struct Channel *fake_channel(const char *name)
{
  struct Channel *ch = calloc(1, sizeof(*ch) + strlen(name));

  assert_non_null(ch);
  assert_true(nchannels < MAXOBJ);
  strcpy(ch->chname, name);
  channels[nchannels++] = ch;
  return ch;
}

static struct Membership *add_member(struct Channel *ch, struct Client *who,
                                     unsigned int status, int oplevel)
{
  struct Membership *m = calloc(1, sizeof(*m));

  assert_non_null(m);
  m->user = who;
  m->channel = ch;
  m->status = status;
  m->oplevel = oplevel;
  m->next_member = ch->members;
  if (ch->members)
    ch->members->prev_member = m;
  ch->members = m;
  ch->users++;
  return m;
}

static int count_bans(struct Ban *list)
{
  int n = 0;
  for (; list; list = list->next)
    n++;
  return n;
}

/* --- nick changes set_nick_name() was asked for --- */

static char renames[MAXREC][LINE];
static int nrenames;

/* --- the NICK event an SVSNICK arms (N067) --- */

static int feat_msgid;              /* FEAT_MSGID */
static int stash_current;           /* sendcmdto_stash_is_current() */
static char nick_event[64];         /* set_nick_name_event()'s, now */
static char rename_event[MAXREC][64]; /* ... as each rename saw it */
static char s2s_armed[64];          /* sendcmdto_set_s2s_tags()'s last */

/* --- features --- */

static int feat_excepts;

/* --- the modebuf, as far as ms_burst() reads it back --- */

static const char *fake_modes;  /* what modebuf_extract() reports */
static int ban_invalidations, except_invalidations;

/* What the last flushed modebuf held of the extended modes, and where it
 * was going: the channel's local members (MODEBUF_DEST_CHANNEL), the
 * opers (HACK), the servers (MODEBUF_DEST_SERVER). */
static unsigned int flushed_exrem, flushed_exadd, flushed_dest;
static int nflushes;

/* The status changes put in the modebuf, in order. */
struct mode_client_note {
  unsigned int mode;
  struct Client *who;
  int oplevel;
  unsigned int dest;        /**< of the buffer the change was put in */
  struct Client *source;
  struct Client *connect;
};
static struct mode_client_note mode_clients[32];
static int nmode_clients;
static unsigned int flushed_dests[8];

/* channel_store_modes_changed() calls: the extended modes before, and the
 * channel's when it was called. */
static int nstore_changed;
static unsigned int store_changed_old, store_changed_new;

/* sslonly_mode_changed() calls: what the real one would have done -- a
 * drop when +Z had gone on, a return of the devices when it had gone
 * off -- and how many modebufs had been flushed when it was called. */
static int nsslonly_changed, sslonly_drops, sslonly_returns;
static int sslonly_changed_after_flushes;

/* schedule_destruct_event_1m() calls. */
static int destructs_scheduled;

/* The channels a server's JOIN put its user in (joinbuf_join()). */
static struct Channel *joined[MAXREC];
static int njoined;

/* --- the profile reconciler of m_join() and m_part() --- */
static const char *profile_list;    /* the active profile's effective channel
                                     * list; "" is no filter */
static struct Client *kept_out;     /* whom bounce_tls_kept_out() answers for */
static int profile_adds, profile_removes;
static char profile_added[CHANNELLEN + 1], profile_removed[CHANNELLEN + 1];
static int wants_asked, wants_answer;   /* bounce_account_wants_channel() */
static int bxv_minus;               /* bounce_visibility_membership(.., 0) */

/* --- the source of a line, as parse_server() splits it --- */

#define MAXARGS (MAXPARA + 2)

static int split_line(char *line, char **parv)
{
  int parc = 1;

  while (*line && parc < MAXARGS - 1) {
    while (*line == ' ')
      line++;
    if (!*line)
      break;
    if (*line == ':') {
      parv[parc++] = line + 1;
      break;
    }
    parv[parc++] = line;
    while (*line && *line != ' ')
      line++;
    if (*line)
      *line++ = '\0';
  }
  parv[parc] = NULL;
  return parc;
}

/** Hand @a fmt (the line after "<source> <token>") to @a handler as
 * arriving on @a link from @a source. */
static int deliver(int (*handler)(struct Client *, struct Client *, int, char *[]),
                   struct Client *link, struct Client *source,
                   const char *fmt, ...)
{
  static char buf[LINE];
  char *parv[MAXARGS];
  va_list vl;
  int parc;

  va_start(vl, fmt);
  vsnprintf(buf, sizeof(buf), fmt, vl);
  va_end(vl);
  parv[0] = cli_name(source);
  parc = split_line(buf, parv);
  return handler(link, source, parc, parv);
}

/* --- setup / teardown --- */

static int store_wanted;          /**< channel_store_wanted() */
static char kick_rows[MAXREC][NICKLEN + 1];   /**< KICK rows stored */
static int nkick_rows;

static int world_setup(void **state)
{
  (void)state;
  store_wanted = 0;
  nkick_rows = 0;

  forget();
  nmade = nchannels = nexited = 0;
  nrenames = 0;
  feat_msgid = 0;
  stash_current = 0;
  nick_event[0] = '\0';
  s2s_armed[0] = '\0';
  forced_exits = 0;
  ban_invalidations = except_invalidations = 0;
  fake_modes = "";
  feat_excepts = 0;
  nsasl_linked = 0;
  nlegacy_notices = 0;
  nlink_eob = 0;
  nsettles = settle_saw_burst = settle_saw_gated = 0;
  settle_link = settle_watch = settle_gate_watch = NULL;
  legacy_notice_for = NULL;
  sasl_linked_by = NULL;
  nreflood = 0;
  reflood_to = NULL;
  gate_released_at_eb = NULL;
  flushed_exrem = flushed_exadd = flushed_dest = 0;
  nflushes = 0;
  nmode_clients = 0;
  nstore_changed = 0;
  store_changed_old = store_changed_new = 0;
  nsslonly_changed = sslonly_drops = sslonly_returns = 0;
  sslonly_changed_after_flushes = 0;
  njoined = 0;
  destructs_scheduled = 0;
  profile_list = "";
  kept_out = NULL;
  profile_adds = profile_removes = 0;
  profile_added[0] = profile_removed[0] = '\0';
  wants_asked = wants_answer = 0;
  bxv_minus = 0;
  HighestFd = -1;
  memset(LocalClientArray, 0, sizeof(LocalClientArray));

  memset(&me, 0, sizeof(me));
  memset(&me_con, 0, sizeof(me_con));
  memset(&me_serv, 0, sizeof(me_serv));
  ircd_strncpy(cli_name(&me), "hub.test", sizeof(me.cli_name));
  cli_status(&me) = STAT_ME;
  cli_connect(&me) = &me_con;
  con_client(&me_con) = &me;
  cli_serv(&me) = &me_serv;
  SetServerYXX(&me, &me, "AB]]]");

  memset(&his, 0, sizeof(his));
  ircd_strncpy(cli_name(&his), "his.example", sizeof(his.cli_name));
  cli_status(&his) = STAT_SERVER;
  cli_connect(&his) = &me_con;

  CurrentTime = 1000000;
  TSoffset = 0;
  return 0;
}

static int world_teardown(void **state)
{
  int i;
  (void)state;

  for (i = 0; i < nmade; i++)
    if (IsServer(made[i]))
      ClearServerYXX(made[i]);
  ClearServerYXX(&me);
  /* The objects themselves are left to the process: a test binary. */
  return 0;
}

/* ====================================================================
 * Stubs
 * ==================================================================== */

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
}

int exit_client(struct Client *cptr, struct Client *victim,
                struct Client *killer, const char *comment)
{
  (void)killer; (void)comment;
  assert_true(nexited < MAXOBJ);
  exited[nexited++] = victim;
  return (cptr == victim) ? CPTR_KILLED : 0;
}

int exit_client_msg(struct Client *cptr, struct Client *bcptr,
                    struct Client *sptr, const char *pattern, ...)
{
  return exit_client(cptr, bcptr, sptr, pattern);
}

static struct ServerStatistics server_stats;
struct ServerStatistics *ServerStats = &server_stats;

int need_more_params(struct Client *cptr, const char *cmd)
{
  (void)cptr; (void)cmd;
  return 0;
}

int send_reply(struct Client *to, int reply, ...)
{
  char buf[LINE];

  snprintf(buf, sizeof(buf), "numeric %d", reply);
  record_sent(to, buf);
  return 0;
}

/* m_nick.c's, as it is: a nick ends at its first invalid character. */
int do_nick_name(char *nick)
{
  char *ch = nick, *end = ch + NICKLEN;

  if (*ch == '-' || IsDigit(*ch))
    return 0;
  for (; (ch < end) && *ch; ++ch)
    if (!IsNickChar(*ch))
      break;
  *ch = '\0';
  return (ch - nick);
}

int bounce_forced_exit(struct Client *cptr, struct Client *victim,
                       enum bounce_forced_exit why, const char *reason)
{
  (void)cptr; (void)victim; (void)why; (void)reason;
  forced_exits++;
  return 0;
}

int isNickJuped(const char *nick)
{
  (void)nick;
  return 0;
}

int set_nick_name(struct Client *cptr, struct Client *sptr, const char *nick,
                  int parc, char *parv[], int svsnick)
{
  (void)cptr; (void)parc; (void)parv; (void)svsnick;
  assert_true(nrenames < MAXREC);
  snprintf(rename_event[nrenames], sizeof(rename_event[0]), "%s", nick_event);
  snprintf(renames[nrenames++], LINE, "%s -> %s", cli_name(sptr), nick);
  ircd_strncpy(cli_name(sptr), nick, sizeof(sptr->cli_name));
  return 0;
}

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_NICKLEN: return NICKLEN;
  default: return 0;
  }
}

const char *feature_str(enum Feature feat)
{
  switch (feat) {
  case FEAT_HIS_SERVERNAME: return "*.example";
  default: return "";
  }
}

int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_EXCEPTS: return feat_excepts;
  case FEAT_MSGID: return feat_msgid;
  default: return 0;
  }
}

int protocol_violation(struct Client *cptr, const char *pattern, ...)
{
  va_list vl;
  (void)cptr;

  assert_true(nviolations < MAXREC);
  va_start(vl, pattern);
  ircd_vsnprintf(NULL, violations[nviolations++], LINE, pattern, vl);
  va_end(vl);
  return 0;
}

/* The real one goes through msgq_make(&me, "%C %s %v") to every server
 * link with the flags asked for, but not to @a one's. */
void sendcmdto_flag_serv_butone(struct Client *from, const char *cmd,
                                const char *tok, struct Client *one,
                                int require, int forbid,
                                const char *pattern, ...)
{
  struct DLink *lp;
  (void)cmd;

  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct Client *to = lp->value.cptr;
    struct VarData vd;
    char buf[LINE];

    if (one && to == cli_from(one))
      continue;
    if ((require < FLAG_LAST_FLAG && !HasFlag(to, require))
        || (forbid < FLAG_LAST_FLAG && HasFlag(to, forbid)))
      continue;
    vd.vd_format = pattern;
    va_start(vd.vd_args, pattern);
    ircd_snprintf(&me, buf, sizeof(buf), "%C %s %v", from, tok, &vd);
    va_end(vd.vd_args);
    record_sent(to, buf);
  }
}

void sendcmdto_serv_butone(struct Client *from, const char *cmd,
                           const char *tok, struct Client *one,
                           const char *pattern, ...)
{
  struct DLink *lp;
  (void)cmd;

  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct Client *to = lp->value.cptr;
    struct VarData vd;
    char buf[LINE];

    if (one && to == cli_from(one))
      continue;
    vd.vd_format = pattern;
    va_start(vd.vd_args, pattern);
    ircd_snprintf(&me, buf, sizeof(buf), "%C %s %v", from, tok, &vd);
    va_end(vd.vd_args);
    record_sent(to, buf);
  }
}

static void to_local_members(struct Client *from, const char *cmd,
                             struct Channel *to, struct Client *one,
                             const char *pattern, va_list args)
{
  struct Membership *m;

  for (m = to->members; m; m = m->next_member) {
    struct VarData vd;
    char buf[LINE];

    if (!MyConnect(m->user) || !IsUser(m->user) || IsZombie(m)
        || m->user == one)
      continue;
    vd.vd_format = pattern;
    va_copy(vd.vd_args, args);
    ircd_snprintf(m->user, buf, sizeof(buf), "%:#C %s %v", from, cmd, &vd);
    va_end(vd.vd_args);
    record_sent(m->user, buf);
  }
}

void sendcmdto_channel_butserv_butone(struct Client *from, const char *cmd,
                                      const char *tok, struct Channel *to,
                                      struct Client *one, unsigned int skip,
                                      const char *pattern, ...)
{
  va_list vl;
  (void)tok; (void)skip;

  va_start(vl, pattern);
  to_local_members(from, cmd, to, one, pattern, vl);
  va_end(vl);
}

/* m_topic's own setter's copy goes through this (labeled-response); a
 * server-sourced TOPIC has no asker, so every member gets the same line. */
void sendcmdto_channel_butserv_respond(struct Client *from, const char *cmd,
                                       const char *tok, struct Channel *to,
                                       struct Client *asker, unsigned int skip,
                                       const char *pattern, ...)
{
  va_list vl;
  (void)tok; (void)skip; (void)asker;

  va_start(vl, pattern);
  to_local_members(from, cmd, to, NULL, pattern, vl);
  va_end(vl);
}

void sendcmdto_channel_capab_butserv_butone(struct Client *from,
                                            const char *cmd, const char *tok,
                                            struct Channel *to,
                                            struct Client *one,
                                            unsigned int skip, int withcap,
                                            int skipcap,
                                            const char *pattern, ...)
{
  va_list vl;
  (void)tok; (void)skip; (void)skipcap;

  /* Each JOIN goes out twice, with and without extended-join; record the
   * plain form only. */
  if (withcap != CAP_NONE)
    return;
  va_start(vl, pattern);
  to_local_members(from, cmd, to, one, pattern, vl);
  va_end(vl);
}

void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms)
{
  (void)msgid; (void)event_ms;
}

void sendcmdto_set_client_msgid(const char *msgid)
{
  (void)msgid;
}

void sendcmdto_set_extra_withcap(int cap)
{
  (void)cap;
}

const char *away_text_for(struct Client *viewer, const char *away)
{
  (void)viewer;
  return away;
}

void sendcmdto_set_s2s_tags(uint64_t time_ms, const char *msgid)
{
  (void)time_ms;
  snprintf(s2s_armed, sizeof(s2s_armed), "%s", msgid ? msgid : "");
}

int sendcmdto_stash_is_current(struct Client *cptr)
{
  (void)cptr;
  return stash_current;
}

void set_nick_name_event(const char *msgid, uint64_t time_ms)
{
  (void)time_ms;
  snprintf(nick_event, sizeof(nick_event), "%s", msgid ? msgid : "");
}

void sendcmdto_want_s2s_tags(int want)
{
  (void)want;
}

char *generate_msgid(char *buf, size_t buflen)
{
  ircd_strncpy(buf, "ABAAAAAAAAAAAB", buflen);
  return buf;
}

uint64_t history_event_time_ms(struct Client *link)
{
  (void)link;
  return (uint64_t)CurrentTime * 1000;
}

int history_purge_incarnation(const char *channel, time_t incarnation)
{
  (void)channel; (void)incarnation;
  return 0;
}

void history_recv_reset(struct Channel *chptr)
{
  (void)chptr;
}

int history_restamp_incarnation(const char *channel, time_t from, time_t to)
{
  (void)channel; (void)from; (void)to;
  return 0;
}

int64_t presence_event_time(const char *msgid, uint64_t event_ms)
{
  (void)msgid;
  return (int64_t)event_ms;
}

void presence_set_event_time(int64_t t)
{
  (void)t;
}


int channel_store_wanted(const struct Channel *chptr, int ours)
{
  (void)chptr; (void)ours;
  return store_wanted;
}

void channel_store_kick(struct Client *src, struct Channel *chptr,
                        const char *victim, const char *comment,
                        const char *msgid, uint64_t event_ms, int wanted)
{
  (void)src; (void)chptr; (void)comment; (void)msgid; (void)event_ms;
  if (wanted && nkick_rows < MAXREC)
    ircd_strncpy(kick_rows[nkick_rows++], victim, sizeof(kick_rows[0]));
}

void relocate_channel_restamped(struct Channel *chptr, time_t old_ts)
{
  (void)chptr; (void)old_ts;
}

void relocate_tombstone_burst_done(struct Channel *chptr)
{
  (void)chptr;
}

void relocate_tombstone_ts_lost(struct Channel *chptr)
{
  (void)chptr;
}

/* Channel metadata on a TS loss (channel.c) and the burst's mark
 * (metadata_sync.c): not this suite's subject. */
void channel_metadata_ts_lost(struct Channel *chptr)
{
  (void)chptr;
}

void metadata_burst_mark(struct Client *link, struct Channel *chptr, int lost)
{
  (void)link; (void)chptr; (void)lost;
}

void sslonly_drop_plaintext_devices(struct Channel *chptr)
{
  (void)chptr;
}

void sslonly_mode_changed(struct Channel *chptr, unsigned int old_exmode,
                          const char *event_msgid, uint64_t event_ms)
{
  (void)event_msgid; (void)event_ms;
  nsslonly_changed++;
  sslonly_changed_after_flushes = nflushes;
  if (!(old_exmode & EXMODE_SSLONLY) && (chptr->mode.exmode & EXMODE_SSLONLY))
    sslonly_drops++;
  if ((old_exmode & EXMODE_SSLONLY) && !(chptr->mode.exmode & EXMODE_SSLONLY))
    sslonly_returns++;
}

struct Channel *hSeekChannel(const char *name)
{
  int i;
  for (i = 0; i < nchannels; i++)
    if (channels[i] && 0 == ircd_strcmp(channels[i]->chname, name))
      return channels[i];
  return NULL;
}

struct Channel *get_channel(struct Client *cptr, char *chname,
                            ChannelGetType flag)
{
  struct Channel *ch = hSeekChannel(chname);
  (void)cptr;

  if (!ch && flag == CGT_CREATE)
    ch = fake_channel(chname);
  return ch;
}

int sub1_from_channel(struct Channel *chptr)
{
  (void)chptr;
  return 0;
}

struct Membership *find_member_link(struct Channel *chptr,
                                    const struct Client *cptr)
{
  struct Membership *m;
  for (m = chptr->members; m; m = m->next_member)
    if (m->user == cptr)
      return m;
  return NULL;
}

void add_user_to_channel(struct Channel *chptr, struct Client *who,
                         unsigned int flags, int oplevel)
{
  add_member(chptr, who, flags, oplevel);
}

/* What the Net Rider loop needs of the real one: the member is a zombie
 * afterwards, so the walk passes over it. */
void make_zombie(struct Membership *member, struct Client *who,
                 struct Client *cptr, struct Client *sptr,
                 struct Channel *chptr)
{
  (void)who; (void)cptr; (void)sptr; (void)chptr;
  member->status |= CHFL_ZOMBIE;
}

void mode_invite_clear(struct Channel *chan)
{
  (void)chan;
}

void mode_ban_invalidate(struct Channel *chan)
{
  (void)chan;
  ban_invalidations++;
}

void mode_except_invalidate(struct Channel *chan)
{
  (void)chan;
  except_invalidations++;
}

/* The real pretty_extmask() canonifies through pretty_mask(); for the
 * masks these tests use -- a bare nick, or a mask already in n!u@h form --
 * that is "nick!*@*" and the mask itself. */
char *pretty_extmask(char *mask)
{
  static char retmask[NICKLEN + USERLEN + HOSTLEN + 3];

  if (strchr(mask, '!') || strchr(mask, '@') || strchr(mask, '.'))
    ircd_strncpy(retmask, mask, sizeof(retmask));
  else
    ircd_snprintf(0, retmask, sizeof(retmask), "%s!*@*", mask);
  return retmask;
}

struct Ban *make_ban(const char *banstr)
{
  struct Ban *ban = calloc(1, sizeof(*ban));

  assert_non_null(ban);
  ircd_strncpy(ban->banstr, banstr, sizeof(ban->banstr));
  return ban;
}

void free_ban(struct Ban *ban)
{
  free(ban);
}

void modebuf_init(struct ModeBuf *mbuf, struct Client *source,
                  struct Client *connect, struct Channel *chan,
                  unsigned int dest)
{
  memset(mbuf, 0, sizeof(*mbuf));
  mbuf->mb_source = source;
  mbuf->mb_connect = connect;
  mbuf->mb_channel = chan;
  mbuf->mb_dest = dest;
}

void modebuf_mode(struct ModeBuf *mbuf, unsigned int mode)
{
  (void)mbuf; (void)mode;
}

void modebuf_mode_client(struct ModeBuf *mbuf, unsigned int mode,
                         struct Client *client, int oplevel)
{
  if (nmode_clients < 32) {
    mode_clients[nmode_clients].mode = mode;
    mode_clients[nmode_clients].who = client;
    mode_clients[nmode_clients].oplevel = oplevel;
    mode_clients[nmode_clients].dest = mbuf->mb_dest;
    mode_clients[nmode_clients].source = mbuf->mb_source;
    mode_clients[nmode_clients].connect = mbuf->mb_connect;
    nmode_clients++;
  }
}

void modebuf_mode_string(struct ModeBuf *mbuf, unsigned int mode,
                         char *string, int free_it)
{
  (void)mbuf; (void)mode;
  if (free_it)
    MyFree(string);
}

/* The extended modes a modebuf holds, as the real modebuf_exmode() keeps
 * them: an add cancels a pending removal and the other way round. */
void modebuf_exmode(struct ModeBuf *mbuf, unsigned int mode)
{
  unsigned int bits = mode & ~(MODE_ADD | MODE_DEL);

  if (mode & MODE_ADD) {
    mbuf->mb_exrem &= ~bits;
    mbuf->mb_exadd |= bits;
  } else {
    mbuf->mb_exadd &= ~bits;
    mbuf->mb_exrem |= bits;
  }
}

int modebuf_flush(struct ModeBuf *mbuf)
{
  flushed_exrem = mbuf->mb_exrem;
  flushed_exadd = mbuf->mb_exadd;
  flushed_dest = mbuf->mb_dest;
  if (nflushes < 8)
    flushed_dests[nflushes] = mbuf->mb_dest;
  nflushes++;
  return 0;
}

void modebuf_extract(struct ModeBuf *mbuf, char *buf, int oplevels)
{
  (void)mbuf; (void)oplevels;
  strcpy(buf, fake_modes);
}

/* channel.h's extended modes and their letters, as channel.c's tables
 * have them (every one of them goes in a BURST: channel_modes()). */
static const struct { unsigned int flag; char letter; } exmode_letters[] = {
  { EXMODE_ADMINONLY, 'a' }, { EXMODE_OPERONLY, 'O' },
  { EXMODE_REGMODERATED, 'M' }, { EXMODE_NONOTICES, 'N' },
  { EXMODE_PERSIST, 'z' }, { EXMODE_SSLONLY, 'Z' },
  { EXMODE_NOQUITPARTS, 'Q' }, { EXMODE_NOCTCPS, 'C' },
  { EXMODE_NOMULTITARG, 'T' }, { EXMODE_NOCOLOR, 'c' },
  { EXMODE_STRIPCOLOR, 'S' }, { EXMODE_PUBLICHISTORY, 'H' },
  { EXMODE_NOSTORAGE, 'P' },
};

static unsigned int exmode_of(char letter)
{
  size_t i;
  for (i = 0; i < sizeof(exmode_letters) / sizeof(exmode_letters[0]); i++)
    if (exmode_letters[i].letter == letter)
      return exmode_letters[i].flag;
  return 0;
}

/* How many parameters the real mode_parse() takes in a BURST
 * (MODE_PARSE_BURST: one mode string): the string, and one for every
 * letter channel.c's mode_parse() hands a parameter to while adding --
 * the prefixes o h v, the lists b e, the keys k A U, and l L, which
 * take theirs only when added.  Of the modes themselves only the extended
 * ones are applied, as the real one applies them with MODE_PARSE_SET: set
 * on the channel, and the ones it did not have added to the modebuf. */
int mode_parse(struct ModeBuf *mbuf, struct Client *cptr,
               struct Client *sptr, struct Channel *chptr, int parc,
               char *parv[], unsigned int flags, struct Membership *member)
{
  const char *p;
  int used = 1, adding = 1;
  unsigned int exadd = 0;
  (void)cptr; (void)member;

  for (p = parv[0]; *p; p++) {
    switch (*p) {
    case '+': adding = 1; break;
    case '-': adding = 0; break;
    case 'l': case 'L':
      if (!adding)
        break;
      /* fall through */
    case 'o': case 'h': case 'v': case 'b': case 'e':
    case 'k': case 'A': case 'U':
      if (used < parc)
        used++;
      break;
    case 'z':
      /* channel.c takes +z from a server only while it is in its
       * netburst, or from services. */
      if (adding && (IsBurst(sptr) || IsService(sptr)))
        exadd |= EXMODE_PERSIST;
      break;
    default:
      if (adding)
        exadd |= exmode_of(*p);
      break;
    }
  }
  if (mbuf && (flags & MODE_PARSE_SET)) {
    if (exadd & ~chptr->mode.exmode)
      modebuf_exmode(mbuf, MODE_ADD | (exadd & ~chptr->mode.exmode));
    chptr->mode.exmode |= exadd;
  }
  return used;
}

void channel_store_modes_changed(struct Channel *chptr, unsigned int old_exmode)
{
  nstore_changed++;
  store_changed_old = old_exmode;
  store_changed_new = chptr->mode.exmode;
}

/* --- for m_topic.o: no storage, everybody may talk --- */

int history_is_available(void)
{
  return 0;
}

void history_format_ms(char *buf, size_t buflen, uint64_t ms)
{
  ircd_snprintf(0, buf, buflen, "%llu", (unsigned long long)ms);
}

const char *history_owner_of(char *buf, size_t size, struct Client *sptr)
{
  ircd_strncpy(buf, cli_name(sptr), size);
  return buf;
}

int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type, const char *content,
                          const char *client_tags, const char *owner)
{
  (void)msgid; (void)timestamp; (void)target; (void)original_target;
  (void)sender; (void)account; (void)type; (void)content; (void)client_tags;
  (void)owner;
  return 0;
}

struct Membership *find_channel_member(struct Client *cptr,
                                       struct Channel *chptr)
{
  return find_member_link(chptr, cptr);
}

int client_can_send_to_channel(struct Client *cptr, struct Channel *chptr,
                               int reveal)
{
  (void)cptr; (void)chptr; (void)reveal;
  return 1;
}

int join_sslonly_refused(const struct Channel *chptr, struct Client *member,
                         struct Client *asker)
{
  (void)chptr; (void)member; (void)asker;
  return 0;
}

int is_chan_op(struct Client *cptr, struct Channel *chptr)
{
  struct Membership *m = find_member_link(chptr, cptr);
  return m && (m->status & CHFL_CHANOP);
}

/* No bouncer device here: the acting membership is the client's own. */
struct Membership *find_acting_member(struct Channel *chptr,
                                      struct Client *cptr)
{
  return find_member_link(chptr, cptr);
}

int is_half_op(struct Client *cptr, struct Channel *chptr)
{
  (void)cptr; (void)chptr;
  return 0;
}

void RevealDelayedJoin(struct Membership *member, const char *event_msgid)
{
  (void)member;
}

void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  (void)command; (void)code; (void)context; (void)description;
  record_sent(to, "FAIL");
}

void send_warn(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  (void)command; (void)code; (void)context; (void)description;
  record_sent(to, "WARN");
}

/* The real sendcmdto_one() formats "%:#C %s %v" for the link the
 * destination is reached through; so does this. */
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  struct VarData vd;
  char buf[LINE];

  to = cli_from(to);
  vd.vd_format = pattern;
  va_start(vd.vd_args, pattern);
  ircd_snprintf(to, buf, sizeof(buf), "%:#C %s %v", from,
                IsServer(to) || IsMe(to) ? tok : cmd, &vd);
  va_end(vd.vd_args);
  record_sent(to, buf);
}

/* m_topic's unchanged-topic answer to a local setter: not reached by a
 * server's TOPIC, recorded as sendcmdto_one() records. */
void sendcmdto_one_event(struct Client *from, const char *cmd, const char *tok,
                         struct Client *to, int respond, const char *pattern, ...)
{
  struct VarData vd;
  char buf[LINE];
  (void)respond;

  to = cli_from(to);
  vd.vd_format = pattern;
  va_start(vd.vd_args, pattern);
  ircd_snprintf(to, buf, sizeof(buf), "%:#C %s %v", from,
                IsServer(to) || IsMe(to) ? tok : cmd, &vd);
  va_end(vd.vd_args);
  record_sent(to, buf);
}

/* m_topic's labeled batch for a TOPIC of several channels: a local
 * client's only, never a server's. */
int labeled_batch_start(struct Client *sptr) { (void)sptr; return 0; }
int labeled_batch_start_list(struct Client *sptr, const char *list)
{
  (void)sptr; (void)list;
  return 0;
}
void labeled_batch_end(struct Client *sptr) { (void)sptr; }

/* --- for m_endburst.o and m_destruct.o --- */

void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  va_list vl;
  (void)one; (void)mask;

  assert_true(nopnotices < MAXREC);
  va_start(vl, pattern);
  ircd_vsnprintf(NULL, opnotices[nopnotices++], LINE, pattern, vl);
  va_end(vl);
}

void send_netjoin_batch_end(struct Client *server)
{
  (void)server;
}

void chathistory_server_eob(struct Client *server)
{
  (void)server;
}

void chathistory_link_ready(struct Client *newpeer)
{
  nreflood++;
  reflood_to = newpeer;
}

void bounce_release_idle_gates(void)
{
  if (gate_released_at_eb)
    ClearBurstGated(gate_released_at_eb);
}

void bounce_prune_stale_aliases(void)
{
}

void bounce_settle_untold_channels(struct Client *link)
{
  nsettles++;
  settle_link = link;
  settle_saw_burst = settle_watch && IsBurst(settle_watch);
  settle_saw_gated = settle_gate_watch && IsBurstGated(settle_gate_watch);
}

void bounce_post_burst_reconcile(void)
{
}

void bounce_away_restate_to(struct Client *link)
{
  (void)link;
}

void presence_burst_sync(struct Client *cptr)
{
  (void)cptr;
}

/** The metadata re-pull sweep of a link, started as its burst ends. */
void mdsync_link_eob(struct Client *link)
{
  (void)link;
  nlink_eob++;
}

/** The M9 notice is asked at every end of burst that ends a burst,
 * relayed ones too. */
void mdsync_legacy_path_notice(struct Client *link)
{
  legacy_notice_for = link;
  nlegacy_notices++;
}

void sasl_webhook_link_catchup(struct Client *cptr)
{
  (void)cptr;
}

/* What the services server linking tells clients (sasl_mechs.c; tested in
 * sasl_mechs_cmocka): here, which server's end of burst asked, how often. */
void sasl_mechanisms_server_linked(struct Client *sptr)
{
  nsasl_linked++;
  sasl_linked_by = sptr;
}

int destruct_channel(struct Channel *chptr)
{
  (void)chptr;
  destructed++;
  return 0;
}

void remove_destruct_event(struct Channel *chptr)
{
  (void)chptr;
}

void schedule_destruct_event_1m(struct Channel *chptr)
{
  (void)chptr;
  destructs_scheduled++;
}

void modebuf_mode_uint(struct ModeBuf *mbuf, unsigned int mode,
                       unsigned int uint)
{
  (void)mbuf; (void)mode; (void)uint;
}

/* --- for m_join.o: ms_join() as far as a server's JOIN takes it; the
 * joinbuf records the channels, and m_join()'s own needs are inert --- */

void joinbuf_init(struct JoinBuf *jbuf, struct Client *source,
                  struct Client *connect, unsigned int type, char *comment,
                  time_t create)
{
  memset(jbuf, 0, sizeof(*jbuf));
  jbuf->jb_source = source;
  jbuf->jb_connect = connect;
  jbuf->jb_type = type;
  jbuf->jb_comment = comment;
  jbuf->jb_create = create;
}

void joinbuf_join(struct JoinBuf *jbuf, struct Channel *chan,
                  unsigned int flags)
{
  (void)jbuf; (void)flags;
  assert_true(njoined < MAXREC);
  joined[njoined++] = chan;
}

int joinbuf_flush(struct JoinBuf *jbuf)
{
  (void)jbuf;
  return 0;
}

int joinbuf_load_s2s_msgids(struct Client *cptr, char out[][16], int max)
{
  int i;
  (void)cptr;
  for (i = 0; i < max; i++)
    out[i][0] = '\0';
  return 0;
}

void remove_user_from_channel(struct Client *sptr, struct Channel *chptr)
{
  (void)sptr; (void)chptr;
}

void bounce_visibility_membership(const char *alias_full, const char *channel,
                                  int add)
{
  (void)alias_full; (void)channel;
  if (!add)
    bxv_minus++;
}

int check_target_limit(struct Client *sptr, void *target, const char *name,
                       int created)
{
  (void)sptr; (void)target; (void)name; (void)created;
  return 0;
}
static struct Client *target_limit_told;   /* who it would answer */
int check_target_limit_for(struct Client *asker, struct Client *sptr,
                           void *target, const char *name, int created)
{
  (void)sptr; (void)target; (void)name; (void)created;
  target_limit_told = asker;
  return 0;
}

void del_invite(struct Client *cptr, struct Channel *chptr)
{
  (void)cptr; (void)chptr;
}

void do_names(struct Client *sptr, struct Channel *chptr, int filter)
{
  (void)sptr; (void)chptr; (void)filter;
}

struct Ban *find_ban(struct Client *cptr, struct Ban *banlist, int extbantype,
                     int level)
{
  (void)cptr; (void)banlist; (void)extbantype; (void)level;
  return NULL;
}

unsigned int get_client_maxchans(struct Client *acptr)
{
  (void)acptr;
  return 0;
}

static struct Gline badchan;    /* what a channel name finds, if set */
static int badchan_set;
struct Gline *gline_find(char *userhost, unsigned int flags)
{
  (void)userhost; (void)flags;
  return badchan_set ? &badchan : NULL;
}

int IsInvited(struct Client *cptr, const void *chptr)
{
  (void)cptr; (void)chptr;
  return 0;
}

int persistence_profile_channels_add(const char *account, const char *profile,
                                     const char *channel)
{
  (void)account; (void)profile;
  profile_adds++;
  ircd_strncpy(profile_added, channel, sizeof(profile_added));
  return 0;
}

int persistence_profile_channels_effective(const char *account,
                                           const char *profile, char *out,
                                           size_t out_len)
{
  (void)account; (void)profile;
  ircd_strncpy(out, profile_list, out_len);
  return 0;
}

/* --- for m_part.o: m_part() as far as the profile reconciler; the
 * joinbuf above records a PART that went out as one --- */

int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];

int bounce_tls_kept_out(struct Client *cptr)
{
  return cptr && cptr == kept_out;
}

int member_can_send_to_channel(struct Membership *member, int reveal)
{
  (void)member; (void)reveal;
  return 1;
}

int bounce_account_wants_channel(const char *account, const char *channel,
                                 const char *exclude_profile)
{
  (void)account; (void)channel; (void)exclude_profile;
  wants_asked++;
  return wants_answer;
}

/* No device of the account on another server. */
struct AccountSessions *bounce_find_by_account(const char *account)
{
  (void)account;
  return NULL;
}

int persistence_profile_channels_remove(const char *account,
                                        const char *profile,
                                        const char *channel)
{
  (void)account; (void)profile;
  profile_removes++;
  ircd_strncpy(profile_removed, channel, sizeof(profile_removed));
  return 0;
}

/* The suppressed PART's word to one connection: recorded as "PART". */
void sendcmdto_one_tags(struct Client *from, const char *cmd, const char *tok,
                        struct Client *to, const char *pattern, ...)
{
  (void)from; (void)tok; (void)pattern;
  record_sent(to, cmd);
}

void relocate_follow(struct Client *cptr, struct Client *sptr,
                     struct Channel *chptr)
{
  (void)cptr; (void)sptr; (void)chptr;
}

int relocate_join_verdict(struct Channel *chptr)
{
  (void)chptr;
  return 0;
}

void send_markread_on_join(struct Client *cptr, const char *channel)
{
  (void)cptr; (void)channel;
}

/* ====================================================================
 * Reading a relayed BURST back
 * ==================================================================== */

/** The parameters of @a line after "<source> B <channel> <ts>". */
static int burst_params(const char *line, char *copy, size_t size,
                        char **params)
{
  char *parv[MAXARGS];
  int parc, i;

  snprintf(copy, size, "%s", line);
  parc = split_line(copy, parv);
  /* parv[1] = source, [2] = B, [3] = channel, [4] = ts */
  for (i = 5; i < parc; i++)
    params[i - 5] = parv[i];
  params[i - 5] = NULL;
  return parc > 5 ? parc - 5 : 0;
}

/** Whether @a mask is one of the bans (or, with @a excepts, exceptions)
 * the relayed lines to @a to carry. */
static int relayed_ban(struct Client *to, const char *mask, int excepts)
{
  int i;

  for (i = 0; i < sent_count_to(to); i++) {
    char copy[LINE], *params[MAXARGS], *list, *tok, *save = NULL;
    int n = burst_params(sent_to(to, i), copy, sizeof(copy), params);
    int in_excepts = 0;

    if (n == 0 || params[n - 1][0] != '%')
      continue;
    list = params[n - 1] + 1;
    for (tok = strtok_r(list, " ", &save); tok; tok = strtok_r(NULL, " ", &save)) {
      if (!strcmp(tok, "~")) {
        in_excepts = 1;
        continue;
      }
      if (in_excepts == excepts && !strcmp(tok, mask))
        return 1;
    }
  }
  return 0;
}

/* Members as a receiver reads them out of the relayed lines: the mode of
 * every nick, line by line, with each line starting afresh (ms_burst()'s
 * own rules for a ":<mode>" field: v, h, o, and digits -- absolute after
 * a v or h or at the start, an increment otherwise). */
struct ReadMember {
  char numnick[8];
  int voice, halfop, op, oplevel;
};

static int read_members(struct Client *to, struct ReadMember *out, int max)
{
  int i, n = 0;

  for (i = 0; i < sent_count_to(to); i++) {
    char copy[LINE], *params[MAXARGS], *save = NULL, *nick;
    int np = burst_params(sent_to(to, i), copy, sizeof(copy), params), k;
    int voice = 0, halfop = 0, op = 0, oplevel = -1;

    for (k = 0; k < np; k++) {
      if (params[k][0] == '+' || params[k][0] == '%')
        continue;
      for (nick = strtok_r(params[k], ",", &save); nick;
           nick = strtok_r(NULL, ",", &save)) {
        char *spec = strchr(nick, ':');

        if (spec) {
          *spec++ = '\0';
          voice = halfop = op = 0;
          for (; *spec; spec++) {
            if (*spec == 'v') {
              voice = 1;
              oplevel = -1;
            } else if (*spec == 'h') {
              halfop = 1;
              oplevel = -1;
            } else if (*spec == 'o') {
              op = 1;
              oplevel = MAXOPLEVEL;
            } else if (*spec >= '0' && *spec <= '9') {
              unsigned long v = strtoul(spec, &spec, 10);
              spec--;
              op = 1;
              oplevel = (oplevel == -1) ? (int)v : oplevel + (int)v;
            }
          }
        }
        assert_true(n < max);
        snprintf(out[n].numnick, sizeof(out[n].numnick), "%s", nick);
        out[n].voice = voice;
        out[n].halfop = halfop;
        out[n].op = op;
        out[n].oplevel = oplevel;
        n++;
      }
    }
  }
  return n;
}

/** Every line that went to @a to is a BURST of @a chname at @a ts that
 * fits on the wire: at most 510 bytes before CR LF. */
static void assert_burst_lines(struct Client *to, const char *chname,
                               unsigned long ts)
{
  char head[64];
  int i;

  snprintf(head, sizeof(head), "AC B %s %lu", chname, ts);
  assert_true(sent_count_to(to) > 0);
  for (i = 0; i < sent_count_to(to); i++) {
    const char *l = sent_to(to, i);
    if (strlen(l) > BUFSIZE - 2)
      fail_msg("line %d to %s is %zu bytes: %.80s...", i, cli_name(to),
               strlen(l), l);
    assert_memory_equal(l, head, strlen(head));
  }
}

/* ====================================================================
 * BURST: the relay holds whatever the line it got grows to
 * ==================================================================== */

/* 160 two-letter masks: "aa ab ... " as one '%' parameter, 479 bytes. */
static void short_masks(char *buf, size_t size, int count, char first)
{
  int i;
  size_t pos = 0;

  for (i = 0; i < count; i++)
    pos += snprintf(buf + pos, size - pos, "%s%c%c", i ? " " : "",
                    first + i / 13, 'a' + i % 13);
}

/* Each "aa" is relayed as "aa!*@*": one 495-byte line from a peer becomes
 * over a thousand bytes of bans.  They used to be copied into banstr[512]
 * with no bound (a stack overflow); now they go on as many BURST lines as
 * they need, and none is dropped, from the relay or the channel. */
static void test_burst_bans_growing_past_a_line_all_relayed(void **state)
{
  struct Client *ac, *ad, *ae;
  struct Channel *ch;
  char masks[600], expect[16];
  int i;
  (void)state;

  ac = linked("leafa.test", "AC", 1);
  ad = linked("leafb.test", "AD", 0);  /* no op-levels: the other relay */
  ae = linked("leafc.test", "AE", 1);
  short_masks(masks, sizeof(masks), 160, 'a');
  assert_true(strlen(masks) < 480);

  deliver(ms_burst, ac, ac, "#bb 999000 :%%%s", masks);

  ch = hSeekChannel("#bb");
  assert_non_null(ch);
  assert_int_equal(count_bans(ch->banlist), 160);
  assert_int_equal(sent_count_to(ac), 0);
  assert_burst_lines(ad, "#bb", 999000);
  assert_burst_lines(ae, "#bb", 999000);
  assert_true(sent_count_to(ae) > 1);
  for (i = 0; i < 160; i++) {
    snprintf(expect, sizeof(expect), "%c%c!*@*", 'a' + i / 13, 'a' + i % 13);
    assert_true(relayed_ban(ad, expect, 0));
    assert_true(relayed_ban(ae, expect, 0));
  }
  assert_true(ban_invalidations > 0);
}

/* The same for ban exceptions ("~" in the list, relayed with EXCEPTS on). */
static void test_burst_excepts_growing_past_a_line_all_relayed(void **state)
{
  struct Client *ac, *ae;
  struct Channel *ch;
  char bans[300], excepts[300], expect[16];
  int i;
  (void)state;

  feat_excepts = 1;
  ac = linked("leafa.test", "AC", 1);
  ae = linked("leafc.test", "AE", 1);
  short_masks(bans, sizeof(bans), 70, 'a');
  short_masks(excepts, sizeof(excepts), 70, 'n');

  deliver(ms_burst, ac, ac, "#bb 999000 :%%%s ~ %s", bans, excepts);

  ch = hSeekChannel("#bb");
  assert_int_equal(count_bans(ch->banlist), 70);
  assert_int_equal(count_bans(ch->exceptlist), 70);
  assert_burst_lines(ae, "#bb", 999000);
  for (i = 0; i < 70; i++) {
    snprintf(expect, sizeof(expect), "%c%c!*@*", 'a' + i / 13, 'a' + i % 13);
    assert_true(relayed_ban(ae, expect, 0));
    assert_false(relayed_ban(ae, expect, 1));
    snprintf(expect, sizeof(expect), "%c%c!*@*", 'n' + i / 13, 'a' + i % 13);
    assert_true(relayed_ban(ae, expect, 1));
    assert_false(relayed_ban(ae, expect, 0));
  }
  assert_true(except_invalidations > 0);
}

/* The mode string goes on the first relayed line only, as
 * send_channel_modes() puts it on the first line of a channel's BURST. */
static void test_burst_split_relay_modes_on_first_line_only(void **state)
{
  struct Client *ac, *ae;
  char masks[600], copy[LINE], *params[MAXARGS];
  int i;
  (void)state;

  ac = linked("leafa.test", "AC", 1);
  ae = linked("leafc.test", "AE", 1);
  fake_modes = "+nt";
  short_masks(masks, sizeof(masks), 150, 'a');

  deliver(ms_burst, ac, ac, "#bb 999000 +nt :%%%s", masks);

  assert_burst_lines(ae, "#bb", 999000);
  assert_true(sent_count_to(ae) > 1);
  for (i = 0; i < sent_count_to(ae); i++) {
    int n = burst_params(sent_to(ae, i), copy, sizeof(copy), params);
    assert_true(n > 0);
    if (i == 0)
      assert_string_equal(params[0], "+nt");
    else
      assert_int_equal(params[0][0], '%');
  }
}

/** "ACAA" and the @a i-th numnick digit: the i-th user on AC. */
static void nth_numnick(char *buf, int i)
{
  char digit[2];

  inttobase64(digit, i, 1);
  sprintf(buf, "ACAA%s", digit);
}

/* Members whose mode field comes out longer than it went in (":5h" is
 * relayed as ":h" and the op-level -1 that 'h' leaves, ten digits) used to
 * overflow nickstr[512] the same way.  Every member is relayed, and a
 * continued line states the mode of its first member again. */
static void test_burst_members_growing_past_a_line_all_relayed(void **state)
{
  struct Client *ac, *ae, *ad;
  struct ReadMember got[128];
  char list[700], numnick[8];
  size_t pos = 0;
  int i, n;
  (void)state;

  ac = linked("leafa.test", "AC", 1);
  ad = linked("leafb.test", "AD", 0);
  ae = linked("leafc.test", "AE", 1);
  for (i = 0; i < 52; i++) {
    nth_numnick(numnick, i);
    remote_user(ac, numnick, numnick);
    pos += snprintf(list + pos, sizeof(list) - pos, "%s%s:%s", i ? "," : "",
                    numnick, (i & 1) ? "v" : "5h");
  }
  assert_true(pos < 470);

  deliver(ms_burst, ac, ac, "#nn 999000 %s", list);

  assert_int_equal(hSeekChannel("#nn")->users, 52);
  assert_burst_lines(ae, "#nn", 999000);
  assert_burst_lines(ad, "#nn", 999000);
  assert_true(sent_count_to(ae) > 1);

  n = read_members(ae, got, 128);
  assert_int_equal(n, 52);
  for (i = 0; i < 52; i++) {
    nth_numnick(numnick, i);
    assert_string_equal(got[i].numnick, numnick);
    if (i & 1) {
      assert_true(got[i].voice);
      assert_false(got[i].op);
    } else {
      assert_true(got[i].halfop);
      assert_true(got[i].op);
    }
  }
  n = read_members(ad, got, 128);
  assert_int_equal(n, 52);
  for (i = 0; i < 52; i++) {
    assert_int_equal(got[i].voice, i & 1);
    assert_int_equal(got[i].op, !(i & 1));
  }
}

/* A BURST that fits keeps its one relayed line, unchanged. */
static void test_burst_that_fits_relayed_as_one_line(void **state)
{
  struct Client *ac, *ae;
  (void)state;

  ac = linked("leafa.test", "AC", 1);
  ae = linked("leafc.test", "AE", 1);
  remote_user(ac, "alice", "ACAAA");
  remote_user(ac, "amy", "ACAAB");

  deliver(ms_burst, ac, ac, "#c 999000 ACAAA:o,ACAAB :%%a b!c@d");

  assert_int_equal(sent_count_to(ae), 1);
  assert_string_equal(sent_to(ae, 0), "AC B #c 999000 ACAAA:o,ACAAB :%a!*@* b!c@d");
}

/* ====================================================================
 * BURST: the Net Rider check reads the key where mode_parse() does
 * ==================================================================== */

/** Whether a Net Rider KICK of @a victim went anywhere. */
static int kicked(struct Client *victim)
{
  char needle[64];
  int i;

  snprintf(needle, sizeof(needle), " :Net Rider");
  for (i = 0; i < nsent; i++)
    if (strstr(sent[i].text, needle)
        && (strstr(sent[i].text, cli_name(victim))
            || strstr(sent[i].text, cli_yxx(victim))))
      return 1;
  return 0;
}

/** A BURST with an older timestamp than our #nr, which is +k key and has
 * our dave in it: is dave kicked as a Net Rider? */
static int burst_kicks(const char *modes_and_params)
{
  struct Client *ac, *dave;
  struct Channel *ch;

  ac = linked("leafa.test", "AC", 1);
  linked("leafc.test", "AE", 1);
  remote_user(ac, "alice", "ACAAA");
  dave = local_user("dave", "AAB");
  ch = fake_channel("#nr");
  ch->creationtime = 2000000;
  ircd_strncpy(ch->mode.key, "key", sizeof(ch->mode.key));
  add_member(ch, dave, CHFL_CHANOP, MAXOPLEVEL);

  deliver(ms_burst, ac, ac, "#nr 999000 %s ACAAA:o", modes_and_params);
  return kicked(dave);
}

/* H9: a member still hidden (+D) is kicked as a Net Rider where only it
 * sees it, and no row is stored (its JOIN never was); a member the
 * channel saw is kicked before everyone, and stored.  The hidden member's
 * device here sees its KICK (channel_kick_hidden).  Erin joins first so
 * dave, at the list's head, is kicked while erin is still a member: one
 * that saw dave's KICK would see it then. */
static void test_burst_netride_hidden_member_kicked_quietly(void **state)
{
  struct Client *ac, *dave, *erin, *phone;
  struct Channel *ch;
  (void)state;

  ac = linked("leafa.test", "AC", 1);
  remote_user(ac, "alice", "ACAAA");
  dave = local_user("dave", "AAB");
  erin = local_user("erin", "AAC");
  phone = local_user("dave", "AAD");             /* a device of dave's session */
  SetBouncerAlias(phone);
  cli_user(phone)->alias_primary = dave;
  ch = fake_channel("#nr");
  ch->creationtime = 2000000;
  ircd_strncpy(ch->mode.key, "key", sizeof(ch->mode.key));
  add_member(ch, erin, CHFL_CHANOP, MAXOPLEVEL);
  add_member(ch, phone, CHFL_DELAYED | CHFL_ALIAS, 0);
  add_member(ch, dave, CHFL_DELAYED, 0);
  store_wanted = 1;

  deliver(ms_burst, ac, ac, "#nr 999000 +k other ACAAA:o");
  assert_int_equal(sent_count_to(dave), 1);      /* its own; gone after */
  assert_non_null(strstr(sent_to(dave, 0), "KICK #nr dave :Net Rider"));
  /* The device sees dave's KICK too (then, a member, erin's and alice's
   * JOIN, as the channel does). */
  assert_non_null(strstr(sent_to(phone, 0), "KICK #nr dave :Net Rider"));
  assert_null(strstr(sent_to(phone, 1), "KICK #nr dave"));
  assert_int_equal(sent_count_to(erin), 1);      /* its own; never dave's */
  assert_non_null(strstr(sent_to(erin, 0), "KICK #nr erin :Net Rider"));
  assert_int_equal(nkick_rows, 1);
  assert_string_equal(kick_rows[0], "erin");
}

/* The control: a key that matches ours keeps our members; one that does
 * not kicks them. */
static void test_burst_netride_key_alone(void **state)
{
  (void)state;
  assert_false(burst_kicks("+k key"));
}

static void test_burst_netride_other_key_kicks(void **state)
{
  (void)state;
  assert_true(burst_kicks("+k other"));
}

/* +L takes a parameter in a BURST (the redirect), so the key is the one
 * after it.  send_channel_modes() itself orders a channel's parameters
 * l L k A U, so any +L+k channel losing its TS met this. */
static void test_burst_netride_redirect_before_key(void **state)
{
  (void)state;
  assert_false(burst_kicks("+Lk #redir key"));
}

static void test_burst_netride_limit_redirect_key(void **state)
{
  (void)state;
  assert_false(burst_kicks("+lLk 10 #redir key"));
}

static void test_burst_netride_redirect_other_key_kicks(void **state)
{
  (void)state;
  assert_true(burst_kicks("+Lk #redir other"));
}

/* Every other letter mode_parse() gives a parameter to while adding: the
 * op-level passwords A U, the lists b e, the prefixes o h v. */
static void test_burst_netride_every_parameter_letter(void **state)
{
  static const char *forms[] = {
    "+Ak apass key", "+Uk upass key", "+bk *!*@x key", "+ek *!*@x key",
    "+ok ACAAA key", "+hk ACAAA key", "+vk ACAAA key",
    "+lLAUbeohvk 5 #r a u *!*@b *!*@e ACAAA ACAAA ACAAA key",
  };
  size_t i;
  (void)state;

  for (i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
    world_teardown(NULL);
    world_setup(NULL);
    if (burst_kicks(forms[i]))
      fail_msg("\"%s\": our member kicked although the key matches", forms[i]);
  }
}

/* ====================================================================
 * A timestamp loss takes the extended modes too (#168)
 *
 * The network: this server (AB) has #x; the BURST comes from AC with
 * alice in it; AD and AE are our other links.  A link in its netburst
 * (FLAG_BURST: the BURST is the other end's own) makes this server an end
 * of the new link; otherwise the BURST was relayed to us.
 * ==================================================================== */

static struct Client *xa_ac, *xa_ad, *xa_ae;

/** Our #x, created at @a ts with the extended modes @a exmode, and the
 * links; @a bursting: the BURST comes over a link in its netburst. */
static struct Channel *exmode_world(time_t ts, unsigned int exmode,
                                    int bursting)
{
  struct Channel *ch;

  xa_ac = linked("leafa.test", "AC", 1);
  xa_ad = linked("leafb.test", "AD", 0);
  xa_ae = linked("leafc.test", "AE", 1);
  if (bursting)
    SetBurst(xa_ac);
  remote_user(xa_ac, "alice", "ACAAA");
  ch = fake_channel("#x");
  ch->creationtime = ts;
  ch->mode.exmode = exmode;
  return ch;
}

/** How many lines to @a to are server MODEs ("<source> M ..."). */
static int modes_to(struct Client *to)
{
  int i, n = 0;
  for (i = 0; i < sent_count_to(to); i++)
    if (strstr(sent_to(to, i), " M "))
      n++;
  return n;
}

/** Nothing went to the BURST's own link, and the other links got the
 * relayed BURST of #x at @a ts and nothing else. */
static void assert_only_the_relay(unsigned long ts)
{
  assert_int_equal(sent_count_to(xa_ac), 0);
  assert_burst_lines(xa_ae, "#x", ts);
  assert_burst_lines(xa_ad, "#x", ts);
}

/* The loser: every extended mode goes, the winner's come back; the local
 * members are told of the ones that went (the wipe-out's modebuf). */
static void test_burst_ts_loss_wipes_exmodes(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_NOCTCPS | EXMODE_NONOTICES
                    | EXMODE_PUBLICHISTORY, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");

  assert_int_equal(ch->creationtime, 999000);
  assert_int_equal(ch->mode.exmode, 0);
  assert_int_equal(flushed_exrem, EXMODE_NOCTCPS | EXMODE_NONOTICES
                   | EXMODE_PUBLICHISTORY);
  assert_true(flushed_dest & MODEBUF_DEST_CHANNEL);
  assert_false(flushed_dest & MODEBUF_DEST_SERVER);
}

static void test_burst_ts_loss_keeps_the_winners_exmodes(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_NOCTCPS | EXMODE_NONOTICES, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntC ACAAA:o");

  assert_int_equal(ch->mode.exmode, EXMODE_NOCTCPS);
  /* The members see -N, and +C restated with the winner's modes, as the
   * classic modes are at a TS loss (the wipe-out, then the BURST's). */
  assert_int_equal(flushed_exrem, EXMODE_NONOTICES);
  assert_int_equal(flushed_exadd, EXMODE_NOCTCPS);
}

/* Nothing goes to any server but the relayed BURST: every server that
 * gets the BURST, directly or relayed, sees its copy is younger and wipes
 * by itself, as it does the classic modes.  At the end of the new link and
 * on a server the BURST was relayed to alike. */
static void test_burst_ts_loss_sends_nothing_but_the_relay(void **state)
{
  (void)state;

  exmode_world(2000000, EXMODE_NOCTCPS | EXMODE_NONOTICES
               | EXMODE_PUBLICHISTORY, 1);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntC ACAAA:o");
  assert_only_the_relay(999000);

  world_teardown(NULL);
  world_setup(NULL);
  exmode_world(2000000, EXMODE_NOCTCPS | EXMODE_NONOTICES, 0);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntC ACAAA:o");
  assert_only_the_relay(999000);
}

/* The winner (our copy is older): the loser's mode letters, classic and
 * extended, are not applied (mode_parse() without a modebuf sets nothing),
 * and nothing goes to any server but the relay of its members. */
static void test_burst_ts_win_sends_nothing_but_the_relay(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(999000, EXMODE_NOCTCPS, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 2000000 +ntCNH ACAAA:o");

  assert_int_equal(ch->creationtime, 999000);
  assert_int_equal(ch->mode.exmode, EXMODE_NOCTCPS);
  assert_only_the_relay(999000);
}

/* The receive window is decided again for a +P or +H that went (R43):
 * the channel's modes are the winner's by then. */
static void test_burst_ts_loss_redecides_the_receive_window(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_NOSTORAGE, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");

  assert_int_equal(ch->mode.exmode, 0);
  assert_true(nstore_changed > 0);
  assert_int_equal(store_changed_old & EXMODE_NOSTORAGE, EXMODE_NOSTORAGE);
  assert_int_equal(store_changed_new, 0);
}

/* Every extended mode: all of ours go and the members are told of each;
 * a winner that has them all sets them all again. */
static void test_burst_ts_every_exmode_letter(void **state)
{
  struct Channel *ch;
  unsigned int all = 0;
  size_t i;
  (void)state;

  for (i = 0; i < sizeof(exmode_letters) / sizeof(exmode_letters[0]); i++)
    all |= exmode_letters[i].flag;

  ch = exmode_world(2000000, all, 1);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");
  assert_int_equal(ch->mode.exmode, 0);
  assert_int_equal(flushed_exrem, all);

  world_teardown(NULL);
  world_setup(NULL);
  ch = exmode_world(2000000, all, 1);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +aOMNzZQCTcSHP ACAAA:o");
  assert_int_equal(ch->mode.exmode, all);
  assert_int_equal(flushed_exrem, 0);
}

/* +z (persist).  A server takes +z only from a server in its netburst,
 * or from services (channel.c, mode_parse()): every server a netburst's
 * BURST reaches, directly or relayed, has its source in its netburst, so
 * a winner's +z always comes back; a BURST sent outside a netburst (the
 * bouncer's mode BURST) cannot set it.  The wipe-out takes our +z only
 * from a BURST that could set it again. */

/* A +z channel losing to a +z winner keeps +z and is not scheduled for
 * destruction: over the new link, and relayed from two hops away. */
static void test_burst_ts_loss_persist_winner_keeps_it(void **state)
{
  struct Channel *ch;
  struct Client *far;
  (void)state;

  ch = exmode_world(2000000, EXMODE_PERSIST | EXMODE_NOCTCPS, 1);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntz");
  assert_int_equal(ch->mode.exmode, EXMODE_PERSIST);
  assert_int_equal(ch->users, 0);
  assert_int_equal(destructs_scheduled, 0);

  world_teardown(NULL);
  world_setup(NULL);
  ch = exmode_world(2000000, EXMODE_PERSIST | EXMODE_NOCTCPS, 0);
  far = behind(xa_ac, "far.test", "AF");
  SetBurst(far);                /* introduced in its netburst ("J") */
  deliver(ms_burst, xa_ac, far, "#x 999000 +ntz");
  assert_int_equal(ch->mode.exmode, EXMODE_PERSIST);
  assert_int_equal(destructs_scheduled, 0);
}

/* A +z channel losing to a winner without +z ends without it and, empty,
 * is given the destruct event a -z on an empty channel gets. */
static void test_burst_ts_loss_persist_empty_channel_destructs(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_PERSIST | EXMODE_NOCTCPS, 1);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt");

  assert_int_equal(ch->mode.exmode, 0);
  assert_int_equal(ch->users, 0);
  assert_int_equal(destructs_scheduled, 1);
  assert_only_the_relay(999000);
}

/* ... but not with members. */
static void test_burst_ts_loss_persist_occupied_not_scheduled(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_PERSIST, 1);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");
  assert_int_equal(ch->mode.exmode, 0);
  assert_int_equal(ch->users, 1);
  assert_int_equal(destructs_scheduled, 0);
}

/* A BURST outside a netburst, whose source cannot set +z: our +z is left
 * as it is, whether that BURST shows +z or not, and nothing is scheduled.
 * Taken, it could not come back, and an empty channel the winner holds
 * open would be destroyed. */
static void test_burst_ts_loss_persist_kept_when_the_burst_cannot_set_it(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_PERSIST | EXMODE_NOCTCPS, 0);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntz");
  assert_int_equal(ch->mode.exmode, EXMODE_PERSIST);
  assert_int_equal(flushed_exrem, EXMODE_NOCTCPS);
  assert_int_equal(destructs_scheduled, 0);

  world_teardown(NULL);
  world_setup(NULL);
  ch = exmode_world(2000000, EXMODE_PERSIST | EXMODE_NOCTCPS, 0);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt");
  assert_int_equal(ch->mode.exmode, EXMODE_PERSIST);
  assert_int_equal(destructs_scheduled, 0);
}

/* A JOIN with an older timestamp: ms_join()'s wipe-out takes the
 * extended modes as well, tells the local members and the opers (HACK(3))
 * and sends no MODE to any server: each server that gets the JOIN decides
 * alone. */
static void test_join_older_ts_wipes_exmodes(void **state)
{
  struct Channel *ch;
  struct Client *alice;
  (void)state;

  ch = exmode_world(2000000, EXMODE_NOCTCPS | EXMODE_NOSTORAGE, 0);
  alice = hSeekClient("alice", STAT_USER);

  deliver(ms_join, xa_ac, alice, "#x 999000");

  assert_int_equal(njoined, 1);
  assert_ptr_equal(joined[0], ch);
  assert_int_equal(ch->creationtime, 999000);
  assert_int_equal(ch->mode.exmode, 0);
  assert_int_equal(flushed_exrem, EXMODE_NOCTCPS | EXMODE_NOSTORAGE);
  assert_true(flushed_dest & MODEBUF_DEST_CHANNEL);
  assert_true(flushed_dest & MODEBUF_DEST_HACK3);
  assert_false(flushed_dest & MODEBUF_DEST_SERVER);
  assert_true(nstore_changed > 0);
  assert_int_equal(store_changed_new, 0);
  assert_int_equal(modes_to(xa_ae) + modes_to(xa_ad) + modes_to(xa_ac), 0);
}

/* +z stays at a JOIN's wipe-out: nothing in a JOIN can set it again (a
 * BURST's mode string can, which is why ms_burst() takes it), and it is
 * services' to set and to take. */
static void test_join_older_ts_leaves_persist(void **state)
{
  struct Channel *ch;
  struct Client *alice;
  (void)state;

  ch = exmode_world(2000000, EXMODE_NOCTCPS | EXMODE_PERSIST, 0);
  alice = hSeekClient("alice", STAT_USER);

  deliver(ms_join, xa_ac, alice, "#x 999000");

  assert_int_equal(ch->creationtime, 999000);
  assert_int_equal(ch->mode.exmode, EXMODE_PERSIST);
  assert_int_equal(flushed_exrem, EXMODE_NOCTCPS);
}

/* The control: a JOIN at the channel's own timestamp into a channel with
 * members leaves its modes alone. */
static void test_join_same_ts_keeps_exmodes(void **state)
{
  struct Channel *ch;
  struct Client *alice;
  (void)state;

  ch = exmode_world(999000, EXMODE_NOCTCPS, 0);
  add_member(ch, remote_user(xa_ad, "bob", "ADAAA"), 0, 0);
  alice = hSeekClient("alice", STAT_USER);

  deliver(ms_join, xa_ac, alice, "#x 999000");

  assert_int_equal(ch->mode.exmode, EXMODE_NOCTCPS);
  assert_int_equal(nflushes, 0);
}

/* +Z taken off by a lost timestamp returns the devices it kept out
 * (#165): the wipe-out does not go through mode_parse(), so each handler
 * says the modes changed itself (sslonly_mode_changed()), once the
 * winner's modes are in and before the local members are told. */
static void test_burst_ts_loss_of_sslonly_returns_the_devices(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_SSLONLY | EXMODE_NOCTCPS, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntC ACAAA:o");

  assert_int_equal(ch->mode.exmode, EXMODE_NOCTCPS);
  assert_int_equal(sslonly_returns, 1);
  assert_int_equal(sslonly_drops, 0);
  assert_int_equal(sslonly_changed_after_flushes, 0);
  assert_int_equal(nflushes, 1);
}

/* The winner is +Z too: the wipe-out took ours and its BURST set it
 * again, so nobody returns. */
static void test_burst_ts_loss_keeping_sslonly_returns_nobody(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_SSLONLY, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntZ ACAAA:o");

  assert_int_equal(ch->mode.exmode, EXMODE_SSLONLY);
  assert_int_equal(sslonly_returns, 0);
}

/* A BURST that brings no mode string at all still returns them. */
static void test_burst_ts_loss_without_modes_returns_the_devices(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, EXMODE_SSLONLY, 1);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 ACAAA:o");

  assert_int_equal(ch->mode.exmode, 0);
  assert_int_equal(sslonly_returns, 1);
}

/* Our channel won: nothing of ours is wiped, and nobody returns. */
static void test_burst_ts_win_returns_nobody(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(999000, EXMODE_SSLONLY, 1);
  add_member(ch, remote_user(xa_ad, "bob", "ADAAA"), 0, 0);

  deliver(ms_burst, xa_ac, xa_ac, "#x 2000000 +nt ACAAA:o");

  assert_int_equal(ch->mode.exmode, EXMODE_SSLONLY);
  assert_int_equal(sslonly_returns, 0);
}

/* ====================================================================
 * A timestamp loss voids every status our side gave
 *
 * The wipe-out takes the status of each member of ours the BURST does not
 * name.  A member it does name can hold one from our side too: a client
 * of the BURST's side that a swap made a member here, with the status of
 * the device of ours it took the membership from.  It keeps what the
 * BURST itself gives it and nothing else.
 * ==================================================================== */

static struct Membership *held_here(struct Channel *ch, unsigned int status)
{
  return add_member(ch, remote_user(xa_ac, "amy", "ACAAB"), status, 0);
}

/** Was a change of @a mode for @a who put in the modebuf? */
static int mode_client_noted(unsigned int mode, struct Client *who)
{
  int i;

  for (i = 0; i < nmode_clients; i++)
    if (mode_clients[i].mode == mode && mode_clients[i].who == who)
      return 1;
  return 0;
}

/** The change of @a mode for @a who put in a buffer for @a dest, if any. */
static const struct mode_client_note *
mode_client_noted_for(unsigned int dest, unsigned int mode, struct Client *who)
{
  int i;

  for (i = 0; i < nmode_clients; i++)
    if (mode_clients[i].mode == mode && mode_clients[i].who == who
        && (mode_clients[i].dest & dest))
      return &mode_clients[i];
  return NULL;
}

/** Was a buffer for exactly @a dest flushed? */
static int dest_flushed(unsigned int dest)
{
  int i;

  for (i = 0; i < nflushes && i < 8; i++)
    if (flushed_dests[i] == dest)
      return 1;
  return 0;
}

static void test_burst_ts_loss_voids_a_named_members_status_from_our_side(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE | CHFL_CHANNEL_MANAGER);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB,ACAAA:o");

  assert_int_equal(ch->creationtime, 999000);
  assert_false(m->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE
                            | CHFL_CHANNEL_MANAGER));
  assert_true(m->status & CHFL_DEOPPED);
  /* our members are told, as of any member the wipe-out takes it from */
  assert_true(mode_client_noted(MODE_DEL | CHFL_CHANOP, m->user));
  assert_true(mode_client_noted(MODE_DEL | CHFL_HALFOP, m->user));
  assert_true(mode_client_noted(MODE_DEL | CHFL_VOICE, m->user));
  assert_false(mode_client_noted(MODE_ADD | CHFL_CHANOP, m->user));
}

/* The servers on our other links are told too.  One of them that keeps
 * a named member's status at a lost timestamp (a server without this
 * rule) would otherwise show an operator the winning channel never had:
 * the line that used to correct it, the other side's bounce of the
 * status, changes nothing here any more and is passed on by nobody. */
static void test_burst_ts_loss_tells_the_other_links_what_it_voided(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  const struct mode_client_note *op, *voice;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_VOICE);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB,ACAAA:o");

  op = mode_client_noted_for(MODEBUF_DEST_SERVER, MODE_DEL | CHFL_CHANOP,
                             m->user);
  voice = mode_client_noted_for(MODEBUF_DEST_SERVER, MODE_DEL | CHFL_VOICE,
                                m->user);
  assert_non_null(op);
  assert_non_null(voice);
  /* a line of its own: from us, to the servers alone, to every link but
   * the BURST's, and with no op level (a removal carries none) */
  assert_int_equal(op->dest, MODEBUF_DEST_SERVER);
  assert_ptr_equal(op->source, &me);
  assert_ptr_equal(op->connect, xa_ac);
  assert_true(op->oplevel > MAXOPLEVEL);
  assert_true(dest_flushed(MODEBUF_DEST_SERVER));
  /* our members are told in the handler's own buffer, as before */
  assert_non_null(mode_client_noted_for(MODEBUF_DEST_CHANNEL,
                                        MODE_DEL | CHFL_CHANOP, m->user));
}

/* Nothing voided: no line of that kind. */
static void test_burst_ts_loss_that_voids_nothing_tells_the_links_nothing(void **state)
{
  struct Channel *ch;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  held_here(ch, CHFL_CHANOP);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB:o,ACAAA:o");

  assert_false(dest_flushed(MODEBUF_DEST_SERVER));
  assert_int_equal(nflushes, 1);
}

/* What is told is what the member held when this BURST came.  A mark an
 * earlier BURST left on the membership (it had a halfop then, and lost
 * it since) is not a status this one took. */
static void test_burst_ts_loss_tells_no_removal_of_a_status_long_gone(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_BURST_ALREADY_OPPED | CHFL_BURST_ALREADY_HALFOPPED
                    | CHFL_BURST_ALREADY_VOICED);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB,ACAAA:o");

  assert_false(mode_client_noted(MODE_DEL | CHFL_CHANOP, m->user));
  assert_false(mode_client_noted(MODE_DEL | CHFL_HALFOP, m->user));
  assert_false(mode_client_noted(MODE_DEL | CHFL_VOICE, m->user));
  assert_false(dest_flushed(MODEBUF_DEST_SERVER));
}

/* What the BURST itself gives the member stays, said to nobody again. */
static void test_burst_ts_loss_keeps_what_the_burst_gives_a_named_member(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_VOICE);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB:o");

  assert_true(m->status & CHFL_CHANOP);
  assert_false(m->status & CHFL_VOICE);
  assert_false(m->status & CHFL_DEOPPED);
  assert_false(mode_client_noted(MODE_DEL | CHFL_CHANOP, m->user));
  assert_false(mode_client_noted(MODE_ADD | CHFL_CHANOP, m->user));
  assert_true(mode_client_noted(MODE_DEL | CHFL_VOICE, m->user));
}

/* A device's membership is voided the same way and told to nobody, as
 * in the wipe-out: our members see the primary alone. */
static void test_burst_ts_loss_voids_a_named_device_membership_silently(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE | CHFL_ALIAS);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB");

  assert_false(m->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE));
  assert_true(m->status & CHFL_DEOPPED);
  assert_false(mode_client_noted(MODE_DEL | CHFL_CHANOP, m->user));
  assert_false(mode_client_noted(MODE_DEL | CHFL_HALFOP, m->user));
  assert_false(mode_client_noted(MODE_DEL | CHFL_VOICE, m->user));
}

/* At our own timestamp nothing of ours is void... */
static void test_burst_at_our_ts_keeps_a_named_members_status(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(999000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_VOICE);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB");

  assert_true(m->status & CHFL_CHANOP);
  assert_true(m->status & CHFL_VOICE);
  assert_int_equal(nmode_clients, 0);
}

/* ...nor when ours wins. */
static void test_burst_ts_win_keeps_a_named_members_status(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(999000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_VOICE);

  deliver(ms_burst, xa_ac, xa_ac, "#x 2000000 +nt ACAAB");

  assert_true(m->status & CHFL_CHANOP);
  assert_true(m->status & CHFL_VOICE);
  assert_int_equal(nmode_clients, 0);
}

/* A membership a swap made here while the member's side was not complete
 * is marked CHFL_UNTOLD until it is settled with the member's own server
 * (bounce_settle_untold_channels()).  When that server's older channel
 * wins and its BURST names the member, it has said the membership itself
 * and what was earned here is void: nothing is left to tell. */
static void test_burst_ts_loss_leaves_a_named_member_nothing_untold(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB,ACAAA:o");

  assert_false(m->status & CHFL_CHANOP);
  assert_false(m->status & CHFL_UNTOLD_MARKS);
}

/* A member the winning BURST does not name is judged there, by the Net
 * Rider rule on the winning modes against what we had (the key compared
 * before the wipe-out): the swap's word of it waits for that side's end of
 * burst (bounce_settle_untold_channels()). */
static void test_burst_ts_loss_judges_an_untold_member_it_does_not_name(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  /* A key we did not have: refused. */
  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntk sesame ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD);
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_true(m->status & CHFL_UNTOLD_REFUSED);
  assert_false(m->status & CHFL_UNTOLD_NAMED);
}

static void test_burst_ts_loss_judges_by_invite_only(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nti ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_true(m->status & CHFL_UNTOLD_REFUSED);
}

/* A winning +Z is not judged at the BURST: it is marked, and judged at the
 * settle by the TLS of whoever is the primary then (a relay ask's answer
 * can make it another client, bounce_relay_ask_begin()).  The rest of the
 * Net Rider rule is judged here as before. */
static void test_burst_ts_loss_marks_a_won_plus_z_for_the_settle(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);           /* a plaintext member */
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntZ ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_true(m->status & CHFL_UNTOLD_WON_SSLONLY);
  assert_false(m->status & CHFL_UNTOLD_REFUSED);
}

/* ... with +i as well: refused now, by the +i, and the +Z marked. */
static void test_burst_ts_loss_refuses_by_the_rest_beside_a_won_plus_z(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntiZ ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_REFUSED);
  assert_true(m->status & CHFL_UNTOLD_WON_SSLONLY);
}

/* ... and a BURST without +Z marks none. */
static void test_burst_ts_loss_without_plus_z_marks_none(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_false(m->status & CHFL_UNTOLD_WON_SSLONLY);
}

/* A second loss inside the window (an older channel from another link)
 * never readmits a member the first refused: a plain member was kicked at
 * the first loss, and the second BURST is compared with the first
 * winner's modes, which the member never passed (its key, for one). */
static void test_burst_second_ts_loss_never_readmits_a_refused_member(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nti ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_REFUSED);
  /* Modes that would let it in on their own. */
  deliver(ms_burst, xa_ac, xa_ac, "#x 998000 +nt ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_true(m->status & CHFL_UNTOLD_REFUSED);
}

/* A second loss can still refuse a member the first admitted, as it would
 * kick a plain member that survived the first. */
static void test_burst_second_ts_loss_can_refuse_an_admitted_member(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");
  assert_false(m->status & CHFL_UNTOLD_REFUSED);
  deliver(ms_burst, xa_ac, xa_ac, "#x 998000 +nti ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_true(m->status & CHFL_UNTOLD_REFUSED);
}

/* Modes that let it in, the same key we had, or none at all: judged and
 * admitted. */
static void test_burst_ts_loss_admits_an_untold_member_the_modes_let_in(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD);
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_false(m->status & CHFL_UNTOLD_REFUSED);
}

static void test_burst_ts_loss_admits_by_the_key_we_had(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  ircd_strncpy(ch->mode.key, "sesame", sizeof(ch->mode.key));
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntk sesame ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_false(m->status & CHFL_UNTOLD_REFUSED);
}

static void test_burst_ts_loss_admits_with_no_modes(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_JUDGED);
  assert_false(m->status & CHFL_UNTOLD_REFUSED);
}

/* A member nobody marked is not judged. */
static void test_burst_ts_loss_judges_only_an_untold_member(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntk sesame ACAAA:o");
  assert_false(m->status & CHFL_UNTOLD_MARKS);
}

/* A member its own server named (a BURST of that side that did not lose):
 * that server holds the membership and judges it itself at any later loss
 * of the timestamp; a judgment here would be a second one, with our key
 * against its own.  Nothing is judged, and the mark stays named. */
static void test_burst_ts_loss_leaves_a_named_member_to_its_own_server(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD | CHFL_UNTOLD_NAMED);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntk sesame ACAAA:o");

  assert_true(m->status & CHFL_UNTOLD_NAMED);
  assert_true(m->status & CHFL_UNTOLD);
  assert_false(m->status & CHFL_UNTOLD_JUDGED);
  assert_false(m->status & CHFL_UNTOLD_REFUSED);
}

/* A later line of the winning BURST that names the member: its own server
 * said the membership; nothing is left to tell or to judge. */
static void test_burst_later_line_naming_a_judged_member_leaves_nothing_untold(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);
  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +ntk sesame ACAAA:o");
  assert_true(m->status & CHFL_UNTOLD_REFUSED);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 ACAAB");

  assert_false(m->status & CHFL_UNTOLD_MARKS);
}

/* A member the winning BURST does not name is in the channel by our word
 * alone: its status goes with the wipe-out, the membership is still to
 * be told. */
static void test_burst_ts_loss_keeps_untold_for_a_member_it_does_not_name(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(2000000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAA:o");

  assert_false(m->status & CHFL_CHANOP);
  assert_true(m->status & CHFL_UNTOLD);
}

/* At our own timestamp the status earned here stands and the member's
 * own server does not know it: still to be told. */
static void test_burst_at_our_ts_keeps_what_is_untold(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(999000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);

  deliver(ms_burst, xa_ac, xa_ac, "#x 999000 +nt ACAAB");

  assert_true(m->status & CHFL_CHANOP);
  assert_true(m->status & CHFL_UNTOLD);
  /* ... and its own server has the membership: it was named. */
  assert_true(m->status & CHFL_UNTOLD_NAMED);
  assert_false(m->status & (CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_REFUSED));
}

/* When ours wins, a BURST that names the member says the same. */
static void test_burst_ts_win_names_an_untold_member(void **state)
{
  struct Channel *ch;
  struct Membership *m;
  (void)state;

  ch = exmode_world(999000, 0, 1);
  m = held_here(ch, CHFL_CHANOP | CHFL_UNTOLD);

  deliver(ms_burst, xa_ac, xa_ac, "#x 2000000 +ntk sesame ACAAB");

  assert_true(m->status & CHFL_CHANOP);
  assert_true(m->status & CHFL_UNTOLD);
  assert_true(m->status & CHFL_UNTOLD_NAMED);
  assert_false(m->status & (CHFL_UNTOLD_JUDGED | CHFL_UNTOLD_REFUSED));
}

/* A server's JOIN with an older timestamp wipes +Z too. */
static void test_join_older_ts_of_sslonly_returns_the_devices(void **state)
{
  struct Channel *ch;
  struct Client *alice;
  (void)state;

  ch = exmode_world(2000000, EXMODE_SSLONLY | EXMODE_PERSIST, 0);
  alice = hSeekClient("alice", STAT_USER);

  deliver(ms_join, xa_ac, alice, "#x 999000");

  assert_int_equal(ch->mode.exmode, EXMODE_PERSIST);
  assert_int_equal(sslonly_returns, 1);
  assert_int_equal(sslonly_drops, 0);
  assert_int_equal(sslonly_changed_after_flushes, 0);
  assert_int_equal(nflushes, 1);
}

/* ... and one that wipes nothing returns nobody. */
static void test_join_same_ts_returns_nobody(void **state)
{
  struct Channel *ch;
  struct Client *alice;
  (void)state;

  ch = exmode_world(999000, EXMODE_SSLONLY, 0);
  add_member(ch, remote_user(xa_ad, "bob", "ADAAA"), 0, 0);
  alice = hSeekClient("alice", STAT_USER);

  deliver(ms_join, xa_ac, alice, "#x 999000");

  assert_int_equal(ch->mode.exmode, EXMODE_SSLONLY);
  assert_int_equal(sslonly_returns, 0);
}

/* ====================================================================
 * A client's JOIN and PART: the persistence profile reconciler
 * ==================================================================== */

/** One of ours, logged in to "dave", on the default profile, behind
 * descriptor @a fd, with no limit on its channels. */
static struct Client *logged_in(const char *nick, const char *yxx, int fd)
{
  struct Client *c = local_user(nick, yxx);

  SetAccount(c);
  ircd_strncpy(cli_user(c)->account, "dave", sizeof(cli_user(c)->account));
  SetPriv(c, PRIV_CHAN_LIMIT);
  LocalClientArray[fd] = c;
  if (fd > HighestFd)
    HighestFd = fd;
  return c;
}

/** A device of @a primary's session, of ours, behind descriptor @a fd. */
static struct Client *device_of(struct Client *primary, const char *yxx,
                                int fd)
{
  struct Client *c = logged_in(cli_name(primary), yxx, fd);

  SetBouncerAlias(c);
  cli_user(c)->alias_primary = primary;
  return c;
}

/* A JOIN grows the active profile of the connection it came from, when
 * that profile lists channels: the channel is in the list before the
 * JOIN goes out, so the delivery filter passes the joiner its own JOIN.
 * A profile that lists none filters nothing and is left alone. */
static void test_join_grows_the_profile_of_a_logged_in_connection(void **state)
{
  struct Client *dave = logged_in("dave", "AAB", 4);
  (void)state;

  fake_channel("#new");
  profile_list = "#old";
  deliver(m_join, dave, dave, "#new");

  assert_int_equal(profile_adds, 1);
  assert_string_equal(profile_added, "#new");
  assert_int_equal(njoined, 1);

  profile_list = "";
  fake_channel("#more");
  deliver(m_join, dave, dave, "#more");
  assert_int_equal(profile_adds, 1);
  assert_int_equal(njoined, 2);
}

/* A plaintext connection that BOUNCER_REQUIRE_TLS kept out of every
 * session is beside the account's session, in none of its profiles: its
 * JOIN is an ordinary JOIN and adds nothing to the account's profile. */
static void test_join_of_a_connection_kept_out_leaves_the_profile(void **state)
{
  struct Client *beside = logged_in("dave2", "AAC", 5);
  (void)state;

  fake_channel("#new");
  profile_list = "#old";
  kept_out = beside;
  deliver(m_join, beside, beside, "#new");

  assert_int_equal(profile_adds, 0);
  assert_int_equal(njoined, 1);
  assert_ptr_equal(joined[0], hSeekChannel("#new"));
}

/* A device's JOIN is its primary's, and what refuses it is told to the
 * device: a primary on another server never asked. */
static void test_join_refusals_answer_the_device(void **state)
{
  struct Client *ac = linked("leafa.test", "AC", 1);
  struct Client *dave = remote_user(ac, "dave", "ACAAA");
  struct Client *phone = device_of(dave, "AAC", 5);
  struct Channel *ch = fake_channel("#in");
  (void)state;

  add_member(ch, remote_user(ac, "erin", "ACAAB"), 0, 0);
  ch->mode.mode = MODE_INVITEONLY;
  SetPriv(dave, PRIV_CHAN_LIMIT);
  deliver(m_join, phone, phone, "nochannel,#in");
  SetRestrictJoin(dave);
  deliver(m_join, phone, phone, "#in");
  ClearRestrictJoin(dave);
  ClrPriv(dave, PRIV_CHAN_LIMIT);
  deliver(m_join, phone, phone, "#in");

  assert_int_equal(njoined, 0);
  assert_int_equal(sent_count_to(dave), 0);
  assert_int_equal(sent_count_to(phone), 4);
  assert_string_equal(sent_to(phone, 0), "numeric 403");
  assert_string_equal(sent_to(phone, 1), "numeric 473");
  assert_string_equal(sent_to(phone, 2), "numeric 474");
  assert_string_equal(sent_to(phone, 3), "numeric 405");

  /* On the channel already: what the device is shown, and no refusal. */
  add_member(ch, dave, 0, 0);
  SetPriv(dave, PRIV_CHAN_LIMIT);
  badchan.gl_flags = GLINE_ACTIVE;
  badchan_set = 1;
  deliver(m_join, phone, phone, "#in");
  badchan_set = 0;
  assert_int_equal(sent_count_to(phone), 4);
}

/* The target limit counts the primary's targets and answers the device. */
static void test_join_target_limit_answers_the_device(void **state)
{
  struct Client *dave = logged_in("dave", "AAB", 4);
  struct Client *phone = device_of(dave, "AAC", 5);
  struct Channel *ch = fake_channel("#in");
  (void)state;

  add_member(ch, logged_in("erin", "AAD", 6), 0, 0);
  target_limit_told = NULL;
  deliver(m_join, phone, phone, "#in");
  assert_ptr_equal(target_limit_told, phone);
}

/* A PART shrinks the active profile of the connection it came from, when
 * that profile lists channels and no other profile of the account wants
 * the channel: the PART goes out, then the channel leaves the list. */
static void test_part_shrinks_the_profile_of_a_logged_in_connection(void **state)
{
  struct Client *dave = logged_in("dave", "AAB", 4);
  struct Channel *ch = fake_channel("#x");
  (void)state;

  add_member(ch, dave, 0, 0);
  profile_list = "#x";
  deliver(m_part, dave, dave, "#x");

  assert_int_equal(wants_asked, 1);
  assert_int_equal(njoined, 1);
  assert_ptr_equal(joined[0], ch);
  assert_int_equal(profile_removes, 1);
  assert_string_equal(profile_removed, "#x");
  assert_int_equal(bxv_minus, 0);
  assert_int_equal(nsent, 0);
}

/* ... and where another profile of the account still wants the channel,
 * no PART goes out at all: the parting connection is told it parted, so
 * is every other connection of the account on the same profile (a device
 * by BX V -), and the channel leaves the profile. */
static void test_part_another_profile_wants_is_suppressed(void **state)
{
  struct Client *dave = logged_in("dave", "AAB", 4);
  struct Client *phone = device_of(dave, "AAD", 6);
  struct Channel *ch = fake_channel("#x");
  (void)state;

  add_member(ch, dave, 0, 0);
  profile_list = "#x";
  wants_answer = 1;
  deliver(m_part, dave, dave, "#x");

  assert_int_equal(njoined, 0);
  assert_int_equal(sent_count_to(dave), 1);
  assert_string_equal(sent_to(dave, 0), "PART");
  assert_int_equal(bxv_minus, 1);
  assert_int_equal(sent_count_to(phone), 0);
  assert_int_equal(profile_removes, 1);
}

/* The PART of a connection kept out of every session is an ordinary PART
 * of its own membership, whatever the account's profiles want: nothing
 * leaves the profile, no device of the session loses the channel, and no
 * connection is told of a PART that is not its own. */
static void test_part_of_a_connection_kept_out_is_an_ordinary_part(void **state)
{
  struct Client *dave = logged_in("dave", "AAB", 4);
  struct Client *phone = device_of(dave, "AAD", 6);
  struct Client *beside = logged_in("dave2", "AAC", 5);
  struct Channel *ch = fake_channel("#x");
  (void)state;

  add_member(ch, dave, 0, 0);
  add_member(ch, beside, 0, 0);
  profile_list = "#x";
  wants_answer = 1;
  kept_out = beside;
  deliver(m_part, beside, beside, "#x");

  assert_int_equal(njoined, 1);
  assert_ptr_equal(joined[0], ch);
  assert_int_equal(profile_removes, 0);
  assert_int_equal(wants_asked, 0);
  assert_int_equal(bxv_minus, 0);
  assert_int_equal(sent_count_to(beside), 0);
  assert_int_equal(sent_count_to(dave), 0);
  assert_int_equal(sent_count_to(phone), 0);
}

/* The other way round: a suppressed PART of the session tells the
 * session's connections on that profile.  The connection kept out is on
 * no profile of it and is told nothing -- its own membership of the
 * channel, if it has one, has not changed. */
static void test_a_suppressed_part_tells_no_connection_kept_out(void **state)
{
  struct Client *dave = logged_in("dave", "AAB", 4);
  struct Client *phone = device_of(dave, "AAD", 6);
  struct Client *beside = logged_in("dave2", "AAC", 5);
  struct Channel *ch = fake_channel("#x");
  (void)state;

  add_member(ch, dave, 0, 0);
  add_member(ch, beside, 0, 0);
  profile_list = "#x";
  wants_answer = 1;
  kept_out = beside;
  deliver(m_part, phone, phone, "#x");

  assert_int_equal(njoined, 0);
  assert_int_equal(bxv_minus, 1);               /* the parting device */
  assert_int_equal(sent_count_to(dave), 1);     /* the primary, told */
  assert_string_equal(sent_to(dave, 0), "PART");
  assert_int_equal(sent_count_to(beside), 0);
  assert_int_equal(profile_removes, 1);

  /* the control: not kept out (the setting off), it is one more
   * connection of the account on that profile, and is told */
  forget();
  kept_out = NULL;
  deliver(m_part, phone, phone, "#x");
  assert_int_equal(sent_count_to(beside), 1);
}

/* ====================================================================
 * SVSNICK
 * ==================================================================== */

/* The network for the SVSNICK cases: services (AE, +s) with its bot X3,
 * a plain server AC with alice, and our dave, the target. */
static struct Client *svs, *svsbot, *leaf, *alice, *dave;

static void svsnick_world(void)
{
  svs = services(linked("x3.test", "AE", 0));
  svsbot = remote_user(svs, "X3", "AEAAA");
  leaf = linked("leafa.test", "AC", 1);
  alice = remote_user(leaf, "alice", "ACAAA");
  dave = local_user("dave", "AAB");
}

/* What services do with it: rename the target, and tell the network. */
static void test_svsnick_from_services(void **state)
{
  (void)state;
  svsnick_world();

  deliver(ms_svsnick, svs, svs, "%s fresh 1000000", "ABAAB");

  assert_int_equal(nrenames, 1);
  assert_string_equal(renames[0], "dave -> fresh");
  assert_int_equal(sent_count_to(svs), 0);
  assert_int_equal(sent_count_to(leaf), 1);
  assert_string_equal(sent_to(leaf, 0), "AE SN ABAAB fresh");
  assert_int_equal(nviolations, 0);
}

/* N067: with msgids on, the first server to apply an SVSNICK mints the
 * NICK event and sends it on the SVSNICK it relays ... */
static void test_svsnick_mints_one_event(void **state)
{
  (void)state;
  svsnick_world();
  feat_msgid = 1;

  deliver(ms_svsnick, svs, svs, "ABAAB fresh");

  assert_int_equal(nrenames, 1);
  assert_string_equal(rename_event[0], "ABAAAAAAAAAAAB");
  assert_string_equal(s2s_armed, "ABAAAAAAAAAAAB");
  assert_string_equal(nick_event, "");   /* disarmed after the rename */
  assert_int_equal(sent_count_to(leaf), 1);
}

/* ... and a server further on takes it from the line. */
static void test_svsnick_adopts_the_lines_event(void **state)
{
  (void)state;
  svsnick_world();
  feat_msgid = 1;
  stash_current = 1;
  ircd_strncpy(cli_s2s_msgid(svs), "AEAAAAAAAAAAZZ", sizeof(con_s2s_msgid(cli_connect(svs))));

  deliver(ms_svsnick, svs, svs, "ABAAB fresh");

  assert_int_equal(nrenames, 1);
  assert_string_equal(rename_event[0], "AEAAAAAAAAAAZZ");
  assert_string_equal(s2s_armed, "AEAAAAAAAAAAZZ");
  assert_string_equal(nick_event, "");
}

/* (c) A nick another user holds: that user is killed (Nickname
 * Enforcement) and the target renamed. */
static void test_svsnick_nick_of_another_user(void **state)
{
  (void)state;
  svsnick_world();

  deliver(ms_svsnick, svs, svs, "ABAAB alice");

  assert_true(was_exited(alice));
  assert_false(was_exited(dave));
  assert_int_equal(nrenames, 1);
  assert_string_equal(renames[0], "dave -> alice");
  assert_string_equal(sent_to(leaf, 0), "AB D ACAAA :hub.test (Nickname Enforcement)");
  assert_string_equal(sent_to(leaf, 1), "AE SN ABAAB alice");
}

/* (a) The target's own nick: nothing to do. */
static void test_svsnick_own_nick(void **state)
{
  (void)state;
  svsnick_world();

  deliver(ms_svsnick, svs, svs, "ABAAB dave");

  assert_int_equal(nrenames, 0);
  assert_int_equal(nexited, 0);
  assert_int_equal(nsent, 0);
}

/* (b) The nick the source holds.  The handler used to kill the source to
 * free the nick and then relay the SVSNICK from it: a NULL dereference
 * (the source was freed).  It is refused: nobody is killed or renamed,
 * nothing is relayed. */
static void test_svsnick_nick_of_its_source(void **state)
{
  (void)state;
  svsnick_world();

  deliver(ms_svsnick, svs, svsbot, "ABAAB X3");

  assert_false(was_exited(svsbot));
  assert_int_equal(nexited, 0);
  assert_int_equal(nrenames, 0);
  assert_int_equal(nsent, 0);
  assert_int_equal(nviolations, 1);
}

/* SVSNICK is a services command: from a server that did not announce
 * itself as services, or a user on one, it is refused. */
static void test_svsnick_from_non_services(void **state)
{
  (void)state;
  svsnick_world();

  deliver(ms_svsnick, leaf, leaf, "ABAAB fresh");
  deliver(ms_svsnick, leaf, alice, "ABAAB alice");

  assert_int_equal(nrenames, 0);
  assert_int_equal(nexited, 0);
  assert_int_equal(nsent, 0);
  assert_int_equal(nviolations, 2);
}

/* ====================================================================
 * SVSQUIT
 * ==================================================================== */

/* Services quit one of our users.  The handler returned exit_client()'s
 * result for the USER as if it were the link's: CPTR_KILLED told the
 * parser that the services link was gone, and the rest of what it had
 * read from that link was thrown away.  Only the user goes. */
static void test_svsquit_our_user_keeps_the_link(void **state)
{
  int ret;
  (void)state;
  svsnick_world();

  ret = deliver(ms_svsquit, svs, svs, "ABAAB :bye");

  assert_int_equal(ret, 0);
  assert_true(was_exited(dave));
  assert_false(was_exited(svs));
  assert_int_equal(forced_exits, 1);
}

/* A user on another server: relayed toward it, nobody exited here. */
static void test_svsquit_remote_user_relayed(void **state)
{
  int ret;
  (void)state;
  svsnick_world();

  ret = deliver(ms_svsquit, svs, svs, "ACAAA :bye");

  assert_int_equal(ret, 0);
  assert_int_equal(nexited, 0);
  assert_int_equal(sent_count_to(leaf), 1);
  assert_string_equal(sent_to(leaf, 0), "AE SX ACAAA :bye");
}

/* ====================================================================
 * TOPIC from a server
 * ==================================================================== */

/* Our #c with carol in it; leafa (AC) and leafc (AE) linked. */
static struct Client *carol;
static struct Channel *topic_world(struct Client **leafa, struct Client **leafc)
{
  struct Channel *ch;

  *leafa = linked("leafa.test", "AC", 1);
  *leafc = linked("leafc.test", "AE", 1);
  carol = local_user("carol", "AAA");
  ch = fake_channel("#c");
  ch->creationtime = 999000;
  add_member(ch, carol, CHFL_CHANOP, MAXOPLEVEL);
  return ch;
}

/* A setter field: the members see its nick, the topic keeps the field. */
static void test_topic_with_a_setter(void **state)
{
  struct Client *ac, *ae;
  struct Channel *ch;
  (void)state;
  ch = topic_world(&ac, &ae);

  deliver(ms_topic, ac, ac, "#c bob!b@host 999000 1000500 :the topic");

  assert_string_equal(sent_to(carol, 0), ":leafa.test TOPIC #c :the topic (bob)");
  assert_string_equal(ch->topic_nick, "bob!b@host");
  assert_string_equal(sent_to(ae, 0), "AC T #c bob!b@host 999000 1000500 :the topic");
}

/* A setter field with no nick in it ("!") left nick[] unset, and the
 * members were sent whatever the stack held: "(<garbage>)".  It is now
 * no setter field: the topic names its source, as one sent without the
 * field does (the server, not a NULL user -- b5f466aa). */
static void test_topic_setter_with_no_nick(void **state)
{
  struct Client *ac, *ae;
  struct Channel *ch;
  (void)state;
  ch = topic_world(&ac, &ae);

  deliver(ms_topic, ac, ac, "#c ! 999000 1000500 :the topic");

  assert_string_equal(sent_to(carol, 0), ":leafa.test TOPIC #c :the topic");
  assert_string_equal(ch->topic, "the topic");
  assert_string_equal(ch->topic_nick, "leafa.test");
  assert_string_equal(sent_to(ae, 0), "AC T #c 999000 1000500 :the topic");
}

static void test_topic_without_a_setter(void **state)
{
  struct Client *ac, *ae;
  struct Channel *ch;
  (void)state;
  ch = topic_world(&ac, &ae);

  deliver(ms_topic, ac, ac, "#c 999000 1000500 :the topic");

  assert_string_equal(sent_to(carol, 0), ":leafa.test TOPIC #c :the topic");
  assert_string_equal(ch->topic_nick, "leafa.test");
  assert_string_equal(sent_to(ae, 0), "AC T #c 999000 1000500 :the topic");
}

/* ====================================================================
 * Burst state from a user source
 * ==================================================================== */

/* A server ends its burst: relayed, announced, acknowledged. */
static void test_end_of_burst_from_a_server(void **state)
{
  struct Client *ac, *ae;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  ae = linked("leafc.test", "AE", 1);
  SetBurst(ac);

  deliver(ms_end_of_burst, ac, ac, "");

  assert_false(IsBurst(ac));
  assert_string_equal(sent_to(ae, 0), "AC EB ");
  assert_string_equal(sent_to(ac, 0), "AB EA ");
  assert_int_equal(nopnotices, 1);
  assert_int_equal(nviolations, 0);
  /* what clients are told of sasl: asked once, about the sender */
  assert_int_equal(nsasl_linked, 1);
  assert_ptr_equal(sasl_linked_by, ac);
  assert_int_equal(nlegacy_notices, 1);    /* M9: asked about the link */
  assert_ptr_equal(legacy_notice_for, ac);
}

/* "ACAAA EB" was relayed and announced as "Completed net.burst from
 * alice."  END_OF_BURST, its ack, BURST and DESTRUCT are server messages;
 * from a user they are protocol violations, go no further and change
 * nothing.  The link that carried them stays. */
static void test_end_of_burst_from_a_user(void **state)
{
  struct Client *ac, *ae, *alice;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  ae = linked("leafc.test", "AE", 1);
  alice = remote_user(ac, "alice", "ACAAA");

  assert_int_equal(deliver(ms_end_of_burst, ac, alice, ""), 0);

  assert_int_equal(nsent, 0);
  assert_int_equal(nopnotices, 0);
  assert_int_equal(nviolations, 1);
  assert_int_equal(sent_count_to(ae), 0);
  assert_int_equal(nsasl_linked, 0);    /* nothing told of sasl */
}

/* A server behind the link ends its burst (X3 restarting behind the hub
 * that stays linked): relayed, and what clients are told of sasl is asked
 * once, about that server -- the call is outside the block for links of
 * our own. */
static void test_end_of_burst_relayed(void **state)
{
  struct Client *ac, *ae, *ad;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  ae = linked("leafc.test", "AE", 1);
  ad = behind(ac, "x3.test", "AD");
  SetBurst(ad);

  deliver(ms_end_of_burst, ac, ad, "");

  assert_false(IsBurst(ad));
  assert_string_equal(sent_to(ae, 0), "AD EB ");
  assert_int_equal(sent_count_to(ac), 0);   /* no ack: not our link */
  assert_int_equal(nviolations, 0);
  assert_int_equal(nsasl_linked, 1);
  assert_ptr_equal(sasl_linked_by, ad);
  assert_int_equal(nlegacy_notices, 1);    /* M9: relayed ones too */
  assert_ptr_equal(legacy_notice_for, ad);
}

/* A burst that ends settles what swaps held back for the clients behind
 * its link (bounce_settle_untold_channels()): once, for the link, with the
 * ending server's burst already over.  A repeated EB ends nothing and
 * settles nothing. */
static void test_end_of_burst_settles_what_swaps_held_back(void **state)
{
  struct Client *ac, *ad;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  ad = behind(ac, "leafb.test", "AD");
  SetBurst(ad);
  settle_watch = ad;

  deliver(ms_end_of_burst, ac, ad, "");

  assert_int_equal(nsettles, 1);
  assert_ptr_equal(settle_link, ac);
  assert_false(settle_saw_burst);

  deliver(ms_end_of_burst, ac, ad, "");         /* the same line again */
  assert_int_equal(nsettles, 1);
}

/* The settle runs before the end of burst releases other links' held-back
 * bursts: a Net Rider KICK it sends toward such a link is dropped, and the
 * burst that goes out after it no longer names the client there, so that
 * link's users never see it join and leave. */
static void test_end_of_burst_settles_before_it_releases_gates(void **state)
{
  struct Client *ac, *ad, *ae;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  ad = behind(ac, "leafb.test", "AD");
  ae = linked("leafc.test", "AE", 1);
  SetBurst(ad);
  SetBurstGated(ae);
  gate_released_at_eb = ae;
  settle_gate_watch = ae;

  deliver(ms_end_of_burst, ac, ad, "");

  assert_int_equal(nsettles, 1);
  assert_true(settle_saw_gated);
  assert_false(IsBurstGated(ae));
  gate_released_at_eb = NULL;
}

/* The stock-path notice (M9) is asked once per burst that ends.  A
 * repeated EB, from a link of our own or relayed, ends no burst and
 * brings no server: it asks nothing.  (For a server the notice has no
 * room to remember, each such line told opers again.) */
static void test_end_of_burst_repeated_asks_the_stock_path_notice_once(void **state)
{
  struct Client *ac, *ad;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  ad = behind(ac, "leafb.test", "AD");
  SetBurst(ac);
  SetBurst(ad);

  deliver(ms_end_of_burst, ac, ad, "");         /* relayed, ends a burst */
  assert_int_equal(nlegacy_notices, 1);
  assert_ptr_equal(legacy_notice_for, ad);
  deliver(ms_end_of_burst, ac, ad, "");         /* the same line again */
  assert_int_equal(nlegacy_notices, 1);

  deliver(ms_end_of_burst, ac, ac, "");         /* our link's, ends a burst */
  assert_int_equal(nlegacy_notices, 2);
  assert_ptr_equal(legacy_notice_for, ac);
  deliver(ms_end_of_burst, ac, ac, "");         /* and again */
  assert_int_equal(nlegacy_notices, 2);
  assert_int_equal(nviolations, 0);
}

/* A link's metadata sweep starts when its burst ends.  A repeated EB ends
 * no burst and starts no second sweep: each sweep started sends a request
 * at once, and takes the place of one that waits for the link's answer. */
static void test_end_of_burst_repeated_starts_no_second_sweep(void **state)
{
  struct Client *ac;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  SetFlag(ac, FLAG_IRCV3AWARE);
  SetBurst(ac);

  deliver(ms_end_of_burst, ac, ac, "");
  assert_int_equal(nlink_eob, 1);
  deliver(ms_end_of_burst, ac, ac, "");         /* the same line again */
  assert_int_equal(nlink_eob, 1);
  assert_int_equal(nviolations, 0);
}

/* A link ends its burst: the storage ads known here go to it once, at its
 * EB when our burst to it is out (not gated), else at the gate's release
 * (server_release_burst_gate), after the relays the gate dropped. */
static void test_end_of_burst_refloods_the_storage_ads(void **state)
{
  struct Client *ac;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  SetFlag(ac, FLAG_IRCV3AWARE);
  SetBurst(ac);

  deliver(ms_end_of_burst, ac, ac, "");

  assert_int_equal(nreflood, 1);
  assert_ptr_equal(reflood_to, ac);

  /* A repeated EB ends no burst: the ads went once. */
  deliver(ms_end_of_burst, ac, ac, "");
  assert_int_equal(nreflood, 1);
}

static void test_end_of_burst_of_a_gated_link_leaves_the_ads_to_the_release(void **state)
{
  struct Client *ac;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  SetFlag(ac, FLAG_IRCV3AWARE);
  SetBurst(ac);
  SetBurstGated(ac);

  deliver(ms_end_of_burst, ac, ac, "");

  assert_true(IsBurstGated(ac));
  assert_int_equal(nreflood, 0);
}

/* Released by its own EB: the release sent the ads, the EB sends none. */
static void test_end_of_burst_that_releases_the_gate_leaves_the_ads_to_it(void **state)
{
  struct Client *ac;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  SetFlag(ac, FLAG_IRCV3AWARE);
  SetBurst(ac);
  SetBurstGated(ac);
  gate_released_at_eb = ac;

  deliver(ms_end_of_burst, ac, ac, "");

  assert_false(IsBurstGated(ac));
  assert_int_equal(nreflood, 0);
}

static void test_end_of_burst_ack_from_a_user(void **state)
{
  struct Client *ac, *alice;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  linked("leafc.test", "AE", 1);
  alice = remote_user(ac, "alice", "ACAAA");

  assert_int_equal(deliver(ms_end_of_burst_ack, ac, alice, ""), 0);

  assert_int_equal(nsent, 0);
  assert_int_equal(nopnotices, 0);
  assert_int_equal(nviolations, 1);
}

static void test_burst_from_a_user(void **state)
{
  struct Client *ac, *alice;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  linked("leafc.test", "AE", 1);
  alice = remote_user(ac, "alice", "ACAAA");

  assert_int_equal(deliver(ms_burst, ac, alice, "#ub 999000 +i ACAAA:o"), 0);

  assert_null(hSeekChannel("#ub"));
  assert_int_equal(nsent, 0);
  assert_int_equal(nviolations, 1);
}

static void test_destruct_from_a_user(void **state)
{
  struct Client *ac, *alice;
  struct Channel *ch;
  (void)state;
  ac = linked("leafa.test", "AC", 1);
  linked("leafc.test", "AE", 1);
  alice = remote_user(ac, "alice", "ACAAA");
  ch = fake_channel("#empty");
  ch->creationtime = 999000;

  assert_int_equal(deliver(ms_destruct, ac, alice, "#empty 999000"), 0);

  assert_int_equal(destructed, 0);
  assert_int_equal(nsent, 0);
  assert_int_equal(nviolations, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
#define T(f) cmocka_unit_test_setup_teardown(f, world_setup, world_teardown)
    T(test_burst_bans_growing_past_a_line_all_relayed),
    T(test_burst_excepts_growing_past_a_line_all_relayed),
    T(test_burst_split_relay_modes_on_first_line_only),
    T(test_burst_members_growing_past_a_line_all_relayed),
    T(test_burst_that_fits_relayed_as_one_line),
    T(test_burst_netride_key_alone),
    T(test_burst_netride_hidden_member_kicked_quietly),
    T(test_burst_netride_other_key_kicks),
    T(test_burst_netride_redirect_before_key),
    T(test_burst_netride_limit_redirect_key),
    T(test_burst_netride_redirect_other_key_kicks),
    T(test_burst_netride_every_parameter_letter),
    T(test_burst_ts_loss_wipes_exmodes),
    T(test_burst_ts_loss_keeps_the_winners_exmodes),
    T(test_burst_ts_loss_sends_nothing_but_the_relay),
    T(test_burst_ts_win_sends_nothing_but_the_relay),
    T(test_burst_ts_loss_redecides_the_receive_window),
    T(test_burst_ts_every_exmode_letter),
    T(test_burst_ts_loss_persist_winner_keeps_it),
    T(test_burst_ts_loss_persist_empty_channel_destructs),
    T(test_burst_ts_loss_persist_occupied_not_scheduled),
    T(test_burst_ts_loss_persist_kept_when_the_burst_cannot_set_it),
    T(test_join_older_ts_wipes_exmodes),
    T(test_join_older_ts_leaves_persist),
    T(test_join_same_ts_keeps_exmodes),
    T(test_burst_ts_loss_of_sslonly_returns_the_devices),
    T(test_burst_ts_loss_keeping_sslonly_returns_nobody),
    T(test_burst_ts_loss_without_modes_returns_the_devices),
    T(test_burst_ts_win_returns_nobody),
    T(test_burst_ts_loss_voids_a_named_members_status_from_our_side),
    T(test_burst_ts_loss_tells_the_other_links_what_it_voided),
    T(test_burst_ts_loss_that_voids_nothing_tells_the_links_nothing),
    T(test_burst_ts_loss_tells_no_removal_of_a_status_long_gone),
    T(test_burst_ts_loss_keeps_what_the_burst_gives_a_named_member),
    T(test_burst_ts_loss_voids_a_named_device_membership_silently),
    T(test_burst_at_our_ts_keeps_a_named_members_status),
    T(test_burst_ts_win_keeps_a_named_members_status),
    T(test_burst_ts_loss_leaves_a_named_member_nothing_untold),
    T(test_burst_ts_loss_keeps_untold_for_a_member_it_does_not_name),
    T(test_burst_ts_loss_judges_an_untold_member_it_does_not_name),
    T(test_burst_ts_loss_judges_by_invite_only),
    T(test_burst_ts_loss_marks_a_won_plus_z_for_the_settle),
    T(test_burst_ts_loss_refuses_by_the_rest_beside_a_won_plus_z),
    T(test_burst_ts_loss_without_plus_z_marks_none),
    T(test_burst_second_ts_loss_never_readmits_a_refused_member),
    T(test_burst_second_ts_loss_can_refuse_an_admitted_member),
    T(test_burst_ts_loss_admits_an_untold_member_the_modes_let_in),
    T(test_burst_ts_loss_admits_by_the_key_we_had),
    T(test_burst_ts_loss_admits_with_no_modes),
    T(test_burst_ts_loss_judges_only_an_untold_member),
    T(test_burst_ts_loss_leaves_a_named_member_to_its_own_server),
    T(test_burst_later_line_naming_a_judged_member_leaves_nothing_untold),
    T(test_burst_at_our_ts_keeps_what_is_untold),
    T(test_burst_ts_win_names_an_untold_member),
    T(test_join_older_ts_of_sslonly_returns_the_devices),
    T(test_join_same_ts_returns_nobody),
    T(test_join_grows_the_profile_of_a_logged_in_connection),
    T(test_join_of_a_connection_kept_out_leaves_the_profile),
    T(test_join_refusals_answer_the_device),
    T(test_join_target_limit_answers_the_device),
    T(test_part_shrinks_the_profile_of_a_logged_in_connection),
    T(test_part_another_profile_wants_is_suppressed),
    T(test_part_of_a_connection_kept_out_is_an_ordinary_part),
    T(test_a_suppressed_part_tells_no_connection_kept_out),
    T(test_svsnick_from_services),
    T(test_svsnick_mints_one_event),
    T(test_svsnick_adopts_the_lines_event),
    T(test_svsnick_nick_of_another_user),
    T(test_svsnick_own_nick),
    T(test_svsnick_nick_of_its_source),
    T(test_svsnick_from_non_services),
    T(test_svsquit_our_user_keeps_the_link),
    T(test_svsquit_remote_user_relayed),
    T(test_topic_with_a_setter),
    T(test_topic_setter_with_no_nick),
    T(test_topic_without_a_setter),
    T(test_end_of_burst_from_a_server),
    T(test_end_of_burst_from_a_user),
    T(test_end_of_burst_relayed),
    T(test_end_of_burst_settles_what_swaps_held_back),
    T(test_end_of_burst_settles_before_it_releases_gates),
    T(test_end_of_burst_repeated_asks_the_stock_path_notice_once),
    T(test_end_of_burst_repeated_starts_no_second_sweep),
    T(test_end_of_burst_refloods_the_storage_ads),
    T(test_end_of_burst_of_a_gated_link_leaves_the_ads_to_the_release),
    T(test_end_of_burst_that_releases_the_gate_leaves_the_ads_to_it),
    T(test_end_of_burst_ack_from_a_user),
    T(test_burst_from_a_user),
    T(test_destruct_from_a_user),
#undef T
  };

  return cmocka_run_group_tests_name("s2s_handlers", tests, NULL, NULL);
}
