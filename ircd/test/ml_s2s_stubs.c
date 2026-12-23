/*
 * ml_s2s_stubs.c - the ircd around ms_multiline() (m_batch.c), for the
 * suites that run a server's multiline batch through it.  See the header.
 */
#include "config.h"

#include "channel.h"
#include "client.h"
#include "history.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "ml_s2s_stubs.h"
#include "send.h"
#include "struct.h"
#include "webpush.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct Client me;
struct Client *GlobalClientList;
time_t CurrentTime = 1700000000;
int log_inassert;

struct Client peer, legacy, fork_link;
struct Client sender, device, local;
struct Channel *chan;
int relay_notice, relay_refuses;

char sent[64][600];
int n_sent;

static struct Client far_legacy, far_fork;
static struct Connection me_con, peer_con, legacy_con, fork_con, local_con;
static struct Server me_serv, peer_serv, legacy_serv, fork_serv;
static struct User users[5];
static struct Membership members[5];
static struct DLink down[3];

static void a_server(struct Client *c, struct Connection *con,
                     struct Server *serv, const char *name, const char *yxx)
{
  memset(c, 0, sizeof(*c));
  memset(con, 0, sizeof(*con));
  memset(serv, 0, sizeof(*serv));
  cli_magic(c) = CLIENT_MAGIC;
  con_magic(con) = CONNECTION_MAGIC;
  cli_connect(c) = con;
  con_client(con) = c;
  cli_serv(c) = serv;
  cli_status(c) = STAT_SERVER;
  ircd_strncpy(cli_name(c), name, HOSTLEN + 1);
  ircd_strncpy(cli_yxx(c), yxx, sizeof(cli_yxx(c)));
}

static void a_user(struct Client *c, int i, struct Client *server,
                   struct Connection *con, const char *name, const char *yxx)
{
  memset(c, 0, sizeof(*c));
  memset(&users[i], 0, sizeof(users[i]));
  cli_magic(c) = CLIENT_MAGIC;
  cli_connect(c) = con;
  cli_user(c) = &users[i];
  users[i].server = server;
  cli_status(c) = STAT_USER;
  ircd_strncpy(cli_name(c), name, HOSTLEN + 1);
  ircd_strncpy(cli_yxx(c), yxx, sizeof(cli_yxx(c)));
}

static void joins(int i, struct Client *who)
{
  memset(&members[i], 0, sizeof(members[i]));
  members[i].user = who;
  members[i].channel = chan;
  members[i].next_member = chan->members;
  chan->members = &members[i];
}

static void links_down(int i, struct Client *server)
{
  down[i].value.cptr = server;
  down[i].next = me_serv.down;
  me_serv.down = &down[i];
}

void net_setup(void)
{
  if (!chan)
    chan = calloc(1, sizeof(*chan) + CHANNELLEN);
  strcpy(chan->chname, "#c");
  chan->members = NULL;

  a_server(&me, &me_con, &me_serv, "me.test", "AA");
  a_server(&peer, &peer_con, &peer_serv, "peer.test", "AB");
  a_server(&legacy, &legacy_con, &legacy_serv, "legacy.test", "AC");
  a_server(&fork_link, &fork_con, &fork_serv, "fork.test", "AD");
  SetMultiline(&peer);
  SetMultiline(&fork_link);
  links_down(0, &peer);
  links_down(1, &legacy);
  links_down(2, &fork_link);

  a_user(&sender, 0, &peer, &peer_con, "nick", "AAA");
  a_user(&device, 1, &peer, &peer_con, "nick", "AAB");
  a_user(&far_legacy, 2, &legacy, &legacy_con, "old", "AAA");
  a_user(&far_fork, 3, &fork_link, &fork_con, "new", "AAA");
  memset(&local_con, 0, sizeof(local_con));
  con_magic(&local_con) = CONNECTION_MAGIC;
  con_client(&local_con) = &local;
  a_user(&local, 4, &me, &local_con, "local", "AAA");
  joins(0, &sender);
  joins(1, &device);
  joins(2, &far_legacy);
  joins(3, &far_fork);
  joins(4, &local);

  relay_notice = -1;
  relay_refuses = 0;
  n_sent = 0;
}

const char *sent_to(const char *to, const char *what)
{
  const char *found = NULL;
  size_t len = strlen(to);
  int i;

  for (i = 0; i < n_sent; i++)
    if (!strncmp(sent[i], to, len) && sent[i][len] == ' '
        && strstr(sent[i], what)) {
      if (found)
        return NULL;
      found = sent[i];
    }
  return found;
}

/* ---- send.c: each line kept ---- */

static void keep(struct Client *from, const char *cmd, struct Client *to,
                 const char *pattern, va_list vl)
{
  struct VarData vd;
  char src[HOSTLEN + 8] = "";

  if (n_sent == 64)
    abort();
  if (from && IsUser(from))
    snprintf(src, sizeof(src), "%s%s ", cli_yxx(cli_user(from)->server),
             cli_yxx(from));
  else if (from)
    snprintf(src, sizeof(src), "%s ", cli_yxx(from));
  vd.vd_format = pattern;
  va_copy(vd.vd_args, vl);
  ircd_snprintf(0, sent[n_sent++], sizeof(sent[0]), "%s %s%s%s%v",
                cli_name(to), src, cmd ? cmd : "", cmd ? " " : "", &vd);
  va_end(vd.vd_args);
}

#define KEEP(from, cmd, to, last) \
  do { va_list vl; va_start(vl, last); \
       keep((from), (cmd), (to), last, vl); va_end(vl); } while (0)

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{ (void)tok; KEEP(from, cmd, to, pattern); }
void sendrawto_one(struct Client *to, const char *pattern, ...)
{ KEEP(NULL, NULL, to, pattern); }
void sendcmdto_one_tags_ext(struct Client *from, const char *cmd,
                            const char *tok, struct Client *to,
                            const char *ext_msgid, const char *pattern, ...)
{ (void)tok; (void)ext_msgid; KEEP(from, cmd, to, pattern); }
void sendcmdto_one_client_tags(struct Client *from, const char *cmd,
                               struct Client *to, const char *client_tags,
                               const char *pattern, ...)
{ (void)client_tags; KEEP(from, cmd, to, pattern); }
void sendcmdto_one_tags_with_client(struct Client *from, const char *cmd,
                                    const char *tok, struct Client *to,
                                    const char *ext_msgid,
                                    const char *client_tags,
                                    const char *pattern, ...)
{ (void)tok; (void)ext_msgid; (void)client_tags; KEEP(from, cmd, to, pattern); }
int send_reply(struct Client *to, int reply, ...)
{
  snprintf(sent[n_sent++], sizeof(sent[0]), "%s numeric %d", cli_name(to), reply);
  return 0;
}

int send_s2s_tags_on(struct Client *to) { (void)to; return 0; }
int send_s2s_untagged_fits(struct Client *from, const char *tok,
                           const char *pattern, ...)
{ (void)from; (void)tok; (void)pattern; return 1; }
void sendcmdto_set_s2s_tags(uint64_t ms, const char *id) { (void)ms; (void)id; }
void sendcmdto_set_s2s_ml(char flag, const char *ref) { (void)flag; (void)ref; }
void sendcmdto_set_client_time(const char *t) { (void)t; }
void sendcmdto_set_client_msgid(const char *id) { (void)id; }
void sendcmdto_set_client_event(const char *id, uint64_t ms) { (void)id; (void)ms; }
const char *sendcmdto_get_client_time(void) { return ""; }
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{ (void)from; (void)cmd; (void)tok; (void)one; (void)pattern; }

/* ---- the channel, the relay rules ---- */

struct Channel *hSeekChannel(const char *name)
{ return strcmp(name, chan->chname) ? NULL : chan; }
struct Client *hSeekClient(const char *name, int mask)
{ (void)mask; return strcmp(name, cli_name(&local)) ? NULL : &local; }
int server_relay_channel_allowed(struct Client *from, struct Channel *chptr,
                                 int is_notice)
{ (void)from; (void)chptr; relay_notice = is_notice; return !relay_refuses; }
int channel_member_skipped(struct Client *from, struct Membership *member,
                           unsigned int skip)
{ (void)from; (void)member; (void)skip; return 0; }
int channel_store_wanted(const struct Channel *chptr, int ours)
{ (void)chptr; (void)ours; return 0; }
int persistence_channel_visible(struct Client *to, const char *name)
{ (void)to; (void)name; return 1; }
int is_silenced_private(struct Client *from, struct Client *to)
{ (void)from; (void)to; return 0; }
void add_target(struct Client *from, void *target) { (void)from; (void)target; }

/* ---- the rest: nothing stored, pushed or pasted ---- */

int history_is_available(void) { return 0; }
void history_format_ms(char *buf, size_t len, uint64_t ms)
{ (void)ms; snprintf(buf, len, "0"); }
int history_unix_to_iso(const char *ts, char *buf, size_t len)
{ (void)ts; snprintf(buf, len, "0"); return 0; }
void history_pm_identity(struct Client *cli, char *buf, size_t len)
{ (void)cli; if (len) buf[0] = '\0'; }
const char *history_owner_of(char *buf, size_t len, struct Client *cli)
{ (void)cli; if (len) buf[0] = '\0'; return buf; }
int history_store_multiline(const char *a, const char *b, const char *c,
                            const char *d, const char *e, const char *f,
                            const char *g, size_t h, const char *i,
                            const char *j)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h;
  (void)i; (void)j; return 0; }
int history_store_message(const char *a, const char *b, const char *c,
                          const char *d, const char *e, const char *f,
                          enum HistoryMessageType t, const char *g,
                          const char *h, const char *i)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)t; (void)g;
  (void)h; (void)i; return 0; }
int has_pm_optout(struct Client *cli) { (void)cli; return 0; }
int webpush_store_available(void) { return 0; }
void webpush_notify_multiline(struct Client *from, struct Channel *chptr,
                              struct Client *to,
                              const struct webpush_batch_line *lines, int n,
                              const char *msgid, const char *ts, int is_notice)
{ (void)from; (void)chptr; (void)to; (void)lines; (void)n; (void)msgid;
  (void)ts; (void)is_notice; }
int paste_listener_active(void) { return 0; }
const char *paste_url(const char *id) { (void)id; return NULL; }
void paste_generate_secret(char *out, size_t len) { if (len) out[0] = '\0'; }
char *generate_msgid(char *buf, size_t len)
{ snprintf(buf, len, "AAAAAAAAAAAAAA"); return buf; }
const char *batch_current_id(struct Client *cli) { (void)cli; return NULL; }
char *batch_ref_make(char *buf, size_t len, const char *server,
                     const char *client, unsigned int seq)
{ snprintf(buf, len, "%s%s%u", server, client, seq); return buf; }

int feature_int(enum Feature f)
{
  switch (f) {
  case FEAT_MULTILINE_MAX_BYTES: return 16384;
  case FEAT_MULTILINE_MAX_LINES: return 100;
  case FEAT_MULTILINE_LEGACY_MAX_LINES: return 5;
  default: return 0;
  }
}
int feature_bool(enum Feature f) { (void)f; return 0; }
void log_write(enum LogSys sys, enum LogLevel lvl, unsigned int flags,
               const char *fmt, ...)
{ (void)sys; (void)lvl; (void)flags; (void)fmt; }
int protocol_violation(struct Client *cptr, const char *pattern, ...)
{ (void)cptr; (void)pattern; return 0; }
void *DoMalloc(size_t len, const char *type, const char *file, int line)
{ (void)type; (void)file; (void)line; return malloc(len); }
struct SLink *make_link(void) { return calloc(1, sizeof(struct SLink)); }
void free_link(struct SLink *lp) { free(lp); }
