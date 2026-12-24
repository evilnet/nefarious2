/*
 * session_identity_cmocka.c - what a bouncer session does when the
 * identity it is filed under changes: its account name (a services
 * rename) and its Keycloak user (an oper grant that names one, and a
 * session that takes an id it did not have).
 *
 * A services rename (X3's RENAME, "AC <user> M <new>" from a server that
 * is not the user's own) ends the session of the renamed primary on the
 * primary's server: the devices leave, every server is told by the usual
 * "BS X <account> <sessid>" under the name the session was filed under,
 * the record goes, and the primary carries on under the new name outside
 * any session.  A held ghost has no connection to carry on with: its
 * session ends the same way and the caller exits the ghost once it has
 * relayed the change.
 *
 * A session without a Keycloak id takes the id of a login that joins it
 * only when Keycloak itself confirmed that id at the login; a resume by
 * command (BOUNCER RESUME <token>) is no login and gives it none.  The
 * stored row carries the primary's id for the restored ghost: an id the
 * session did not take is marked there as a member's alone, and a restart
 * does not make it the session's.
 *
 * An oper grant (BS O) names the Keycloak user of the session it was made
 * on, and a record of another user's session does not take it; a clear
 * names nobody and reaches every record under the session id.  A session
 * that takes a Keycloak id drops the STORED grant that does not name that
 * id, on every server by itself, and nothing else: no connection loses +o
 * because a session took an id, and no line that would take it is sent.
 * The drop holds against the grant coming back: a grant that names nobody
 * and is not newer than the session's taking its id is not recorded, a
 * grant is sent with the user it was made for, and the row keeps a grant
 * only beside the id it was made for.
 *
 * This includes the REAL bouncer_session.c, compiled with
 * -ffunction-sections and linked with --gc-sections, so the program keeps
 * what the cases reach; the pure rule files, the numeric tables and the
 * ircd's printf are the real objects.  The send layer, the store, the
 * timers and exit_client() are stubbed below and record what they were
 * asked; what is linked but never reached is in session_identity_stubs.c,
 * each entry failing the case if called.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <cmocka.h>

#include "../bouncer_session.c"

/* ------------------------------------------------------------------ */
/* The ircd around the session                                         */
/* ------------------------------------------------------------------ */

struct Client me, his;
struct Client *GlobalClientList;
struct Client *LocalClientArray[MAXCONNECTIONS];
int HighestFd = -1;
struct UserStatistics UserStats;
time_t CurrentTime, TSoffset;
int log_inassert;

static struct Connection me_con;
static struct Server me_serv;

#define MAXOBJ 32
static struct Client *made[MAXOBJ];
static int nmade;

/* --- what the code under test did --- */

#define MAXLINES 32
#define LINELEN 640   /* a recorded line holds a whole 512-byte one */
/** Every server-to-server line, as "<how> <token> <text>": how is "v3"
 * (every IRCv3-aware link), "all" (every link) or "one:<name>". */
static char lines[MAXLINES][LINELEN];
/** The link each line was kept from (the "one" of a butone send), and
 * the source it was sent under. */
static struct Client *line_but[MAXLINES];
static struct Client *line_from[MAXLINES];
static int nlines;

/** Every exit_client(): whom, with what comment, over which link the
 * cause came, in whose name, and whether the client carried a KILL. */
static struct Client *exited[MAXOBJ];
static char exit_comment[MAXOBJ][128];
static struct Client *exit_via[MAXOBJ], *exit_by[MAXOBJ];
static int exit_killed[MAXOBJ];
/** The event (msgid) armed for the exit when it was asked for. */
static char exit_event[MAXOBJ][S2S_MSGID_BUFSIZE];
static int nexits;

/** P10_MESSAGE_TAGS (message tags between servers: an event's msgid and
 * the hold marks ride on them): off, unless a case about either turns it
 * on. */
static int p10_tags_on;
/** The event armed for the next exit (exit_arm_s2s_event()), the link an
 * event was last minted for, and how many were minted. */
static char armed_event[S2S_MSGID_BUFSIZE];
static struct Client *minted_for;
static int nminted;

/** Every log line at INFO or above, formatted. */
static char logged[MAXLINES][LINELEN];
static int logged_level[MAXLINES];
static int nlogged;

/** Every set_user_mode(): the numeric it named and the modes. */
static char mode_target[MAXOBJ][8], mode_text[MAXOBJ][16];
static int mode_changes;

static void record_line(const char *how, const char *tok, const char *pattern,
                        va_list vl)
{
  char text[LINELEN - HOSTLEN - 16];

  assert_true(nlines < MAXLINES);
  line_but[nlines] = line_from[nlines] = NULL;
  ircd_vsnprintf(0, text, sizeof(text), pattern, vl);
  snprintf(lines[nlines++], LINELEN, "%.*s %.4s %s", HOSTLEN + 4, how, tok,
           text);
}

static int line_count(const char *exact)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (0 == strcmp(lines[i], exact))
      n++;
  return n;
}

/** The lines recorded that begin with @a prefix. */
static int line_starts(const char *prefix)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (0 == strncmp(lines[i], prefix, strlen(prefix)))
      n++;
  return n;
}

static int was_exited(struct Client *c)
{
  int i, n = 0;

  for (i = 0; i < nexits; i++)
    if (exited[i] == c)
      n++;
  return n;
}

static const char *exit_comment_of(struct Client *c)
{
  int i;

  for (i = 0; i < nexits; i++)
    if (exited[i] == c)
      return exit_comment[i];
  return "";
}

static int was_logged(const char *part)
{
  int i;

  for (i = 0; i < nlogged; i++)
    if (strstr(logged[i], part))
      return 1;
  return 0;
}

/** How many logged lines contain both @a part and @a also. */
static int logged_count(const char *part, const char *also)
{
  int i, n = 0;

  for (i = 0; i < nlogged; i++)
    if (strstr(logged[i], part) && strstr(logged[i], also))
      n++;
  return n;
}

/** How many lines logged at @a level contain both @a part and @a also. */
static int logged_count_at(int level, const char *part, const char *also)
{
  int i, n = 0;

  for (i = 0; i < nlogged; i++)
    if (logged_level[i] == level && strstr(logged[i], part)
        && strstr(logged[i], also))
      n++;
  return n;
}

/* --- the send layer --- */

void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  va_list vl;

  va_start(vl, pattern);
  record_line("v3", tok, pattern, vl);
  va_end(vl);
  line_but[nlines - 1] = one;
  line_from[nlines - 1] = from;
}

void sendcmdto_serv_butone(struct Client *from, const char *cmd,
                           const char *tok, struct Client *one,
                           const char *pattern, ...)
{
  va_list vl;

  va_start(vl, pattern);
  record_line("all", tok, pattern, vl);
  va_end(vl);
  line_but[nlines - 1] = one;
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  char how[HOSTLEN + 8];
  va_list vl;

  snprintf(how, sizeof(how), "one:%s", cli_name(to));
  va_start(vl, pattern);
  record_line(how, tok, pattern, vl);
  va_end(vl);
}

/** What the local members of @a from's channels are sent, recorded under
 * the nick!user\@host @a from has at this moment: the real one builds its
 * prefix from the same fields at the same moment. */
void sendcmdto_common_channels_capab_butone(struct Client *from,
                                            const char *cmd, const char *tok,
                                            struct Client *one, int withcap,
                                            int skipcap, const char *pattern,
                                            ...)
{
  char how[3 * HOSTLEN + 32];
  va_list vl;

  assert_ptr_equal(one, from);          /* never a copy to the user itself */
  assert_int_equal(withcap, CAP_CHGHOST);
  snprintf(how, sizeof(how), "mates:%s!%s@%s", cli_name(from),
           cli_user(from)->username, cli_user(from)->host);
  va_start(vl, pattern);
  record_line(how, tok, pattern, vl);
  va_end(vl);
}

/** s_user.c's host-hiding rules, as a case scripts them: the host they
 * give a hidden client (NULL: no rule applies, as under a style that
 * hides nothing), and the user a sethost of the form user\@host names. */
static const char *hidden_rule_host;
static const char *hidden_rule_user;
/** The sethost, fake host, cloaked host and cloaked IP the client carried
 * (flag and string) when the rules were last asked; "" for one it did not
 * carry. */
static char rule_saw[4][HOSTLEN + USERLEN + 2];
/** The account the client was logged in to when the rules were last
 * asked; "" when it was not logged in. */
static char rule_saw_account[ACCOUNTLEN + 1];

int hidden_host_now(struct Client *cptr, char *newhost, char *newuser)
{
  struct User *u = cli_user(cptr);

  snprintf(rule_saw[0], sizeof(rule_saw[0]), "%s", IsSetHost(cptr) ? u->sethost : "");
  snprintf(rule_saw[1], sizeof(rule_saw[1]), "%s", IsFakeHost(cptr) ? u->fakehost : "");
  snprintf(rule_saw[2], sizeof(rule_saw[2]), "%s", IsCloakHost(cptr) ? u->cloakhost : "");
  snprintf(rule_saw[3], sizeof(rule_saw[3]), "%s", IsCloakIP(cptr) ? u->cloakip : "");
  snprintf(rule_saw_account, sizeof(rule_saw_account), "%s",
           IsAccount(cptr) ? u->account : "");
  newuser[0] = '\0';
  if (!IsHiddenHost(cptr) || !hidden_rule_host)
    return 0;
  snprintf(newhost, HOSTLEN + 1, "%s", hidden_rule_host);
  if (hidden_rule_user)
    snprintf(newuser, USERLEN + 1, "%s", hidden_rule_user);
  return 1;
}

/** s_user.c's cloak.  It is made from the host the client shows and its
 * connection's own address, so it must be asked for while the client still
 * shows its real host: what the client showed each time it was asked. */
static int cloak_asked;
static char cloak_saw_host[HOSTLEN + 1];
static char cloak_saw_sock_ip[SOCKIPLEN + 1];
static struct irc_in_addr cloak_saw_ip;

void user_setcloaked(struct Client *cptr)
{
  cloak_asked++;
  memcpy(&cloak_saw_ip, &cli_ip(cptr), sizeof(cloak_saw_ip));
  snprintf(cloak_saw_host, sizeof(cloak_saw_host), "%s", cli_user(cptr)->host);
  snprintf(cloak_saw_sock_ip, sizeof(cloak_saw_sock_ip), "%s", cli_sock_ip(cptr));
}

static struct Client *inbound;
struct Client *sendcmdto_inbound_link(void) { return inbound; }

int exit_client(struct Client *cptr, struct Client *victim,
                struct Client *killer, const char *comment)
{
  assert_true(nexits < MAXOBJ);
  exited[nexits] = victim;
  ircd_strncpy(exit_comment[nexits], comment ? comment : "",
               sizeof(exit_comment[0]));
  exit_via[nexits] = cptr;
  exit_by[nexits] = killer;
  exit_killed[nexits] = victim && HasFlag(victim, FLAG_KILLED);
  ircd_strncpy(exit_event[nexits], armed_event, sizeof(exit_event[0]));
  nexits++;
  return 0;
}

/** The link's stash takes a fresh event, as send.c gives it one. */
void s2s_mint_link_event(struct Client *link)
{
  minted_for = link;
  snprintf(cli_s2s_msgid(link), S2S_MSGID_BUFSIZE, "MINTED%d", ++nminted);
  cli_s2s_time_ms(link) = 1794500000000ULL + nminted;
}

void exit_arm_s2s_event(const char *msgid, uint64_t ms)
{
  (void)ms;
  ircd_strncpy(armed_event, msgid ? msgid : "", sizeof(armed_event));
}

/** A device of a primary of ours takes the session's notice mask (the
 * alias attach); the mask itself is no case's subject here. */
void set_snomask(struct Client *cptr, unsigned int newmask, int what)
{
  if (cli_connect(cptr))
    con_snomask(cli_connect(cptr)) = newmask;
}

int set_user_mode(struct Client *cptr, struct Client *sptr, int parc,
                  char *parv[], int allow_modes)
{
  assert_true(mode_changes < MAXOBJ);
  ircd_strncpy(mode_target[mode_changes], parc > 1 ? parv[1] : "",
               sizeof(mode_target[0]));
  ircd_strncpy(mode_text[mode_changes], parc > 2 ? parv[2] : "",
               sizeof(mode_text[0]));
  mode_changes++;
  return 0;
}

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list vl;

  if (severity > L_INFO || nlogged >= MAXLINES)
    return;
  logged_level[nlogged] = severity;
  va_start(vl, fmt);
  ircd_vsnprintf(0, logged[nlogged++], LINELEN, fmt, vl);
  va_end(vl);
}

void debug(int level, const char *form, ...) {}

void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...) {}

/* --- features: the bouncer on, persistence on --- */

/** BOUNCER_MAX_HOLD: the base, so every hold is the base, unless a case
 * about the earned hold raises it. */
static int max_hold;

/** The chghost capability: off, unless a case about a changed face turns
 * it on. */
static int chghost_on;

/** send.c: what was staged for the tag region of the next line to a
 * server -- the session id (,S) and the hold mark (,H). */
static char staged_sessid[BOUNCER_SESSID_LEN + 1];
static char staged_held;

void sendcmdto_set_s2s_sessid(const char *sessid)
{
  ircd_strncpy(staged_sessid, sessid ? sessid : "", sizeof(staged_sessid));
}

void sendcmdto_set_s2s_held(char mark)
{
  staged_held = mark;
}

int feature_bool(enum Feature feat)
{
  if (feat == FEAT_CAP_chghost)
    return chghost_on;
  if (feat == FEAT_P10_MESSAGE_TAGS)
    return p10_tags_on;
  return feat == FEAT_BOUNCER_ENABLE || feat == FEAT_BOUNCER_PERSIST
         || feat == FEAT_EXTENDED_ACCOUNTS;
}

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_BOUNCER_MAX_SESSIONS:
    return 5;
  case FEAT_BOUNCER_MAX_ALIASES:
    return 8;
  case FEAT_BOUNCER_SESSION_HOLD:
    return 3600;
  case FEAT_BOUNCER_MAX_HOLD:
    return max_hold;
  default:
    return 0;
  }
}

const char *feature_str(enum Feature feat) { return ""; }

/* --- the store: one record per session id, as last written --- */

struct db_writebatch {
  int is_del;
  char key[BOUNCER_SESSID_LEN + 1];
  struct BounceSessionRecord rec;
  int staged;
};

#define MAXROWS 8
static struct stored_row {
  char key[BOUNCER_SESSID_LEN + 1];
  struct BounceSessionRecord rec;
  int durable;                  /* its last write was synced */
  int writes;
} rows[MAXROWS];
static int nrows;
static int store_dels;

static struct stored_row *row_of(const char *key)
{
  int i;

  for (i = 0; i < nrows; i++)
    if (0 == strcmp(rows[i].key, key))
      return &rows[i];
  return NULL;
}

int metadata_lmdb_is_available(void) { return 1; }
/* No account has a hold preference row: the class and feature defaults
 * decide. */
int metadata_account_get(const char *account, const char *key, char *value)
{
  return 1;
}
int db_exists(struct db_env *env, struct db_cf *cf, const void *key,
              size_t klen, struct db_snapshot *snap)
{
  char k[BOUNCER_SESSID_LEN + 1];

  if (klen > BOUNCER_SESSID_LEN)
    return DB_NOTFOUND;
  memcpy(k, key, klen);
  k[klen] = '\0';
  return row_of(k) ? DB_OK : DB_NOTFOUND;
}
struct db_env *metadata_get_env(void) { return (struct db_env *)rows; }
struct db_cf *metadata_get_bouncer_cf(void) { return (struct db_cf *)&nrows; }
const char *db_strerror(int rc) { return "store error"; }

struct db_writebatch *db_writebatch_new(struct db_env *env)
{
  return calloc(1, sizeof(struct db_writebatch));
}

void db_writebatch_destroy(struct db_writebatch *wb) { free(wb); }

int db_writebatch_put(struct db_writebatch *wb, struct db_cf *cf,
                      const void *key, size_t klen,
                      const void *val, size_t vlen)
{
  assert_true(klen <= BOUNCER_SESSID_LEN);
  assert_int_equal(vlen, sizeof(wb->rec));
  memcpy(wb->key, key, klen);
  wb->key[klen] = '\0';
  memcpy(&wb->rec, val, vlen);
  wb->is_del = 0;
  wb->staged = 1;
  return DB_OK;
}

int db_writebatch_del(struct db_writebatch *wb, struct db_cf *cf,
                      const void *key, size_t klen)
{
  assert_true(klen <= BOUNCER_SESSID_LEN);
  memcpy(wb->key, key, klen);
  wb->key[klen] = '\0';
  wb->is_del = 1;
  wb->staged = 1;
  return DB_OK;
}

int db_writebatch_commit(struct db_writebatch *wb, int sync_durably)
{
  struct stored_row *r;

  if (!wb->staged)
    return DB_OK;
  r = row_of(wb->key);
  if (wb->is_del) {
    store_dels++;
    if (r)
      *r = rows[--nrows];
    return DB_OK;
  }
  if (!r) {
    assert_true(nrows < MAXROWS);
    r = &rows[nrows++];
    memset(r, 0, sizeof(*r));
    ircd_strncpy(r->key, wb->key, sizeof(r->key));
  }
  r->rec = wb->rec;
  r->durable = sync_durably;
  r->writes++;
  return DB_OK;
}

/* --- timers: none runs --- */

struct Timer *timer_init(struct Timer *timer) { return timer; }
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value) {}
void timer_del(struct Timer *timer) { timer->t_header.gh_flags &= ~GEN_ACTIVE; }
void timer_chg(struct Timer *timer, enum TimerType type, time_t value) {}

/* --- a client's own state --- */

void client_set_session_id(struct Client *cptr, const char *sessid)
{
  ircd_strncpy(cli_session_id(cptr), sessid ? sessid : "",
               S2S_SESSID_BUFSIZE);
}

/** The users that carry @a sessid, counted over the clients a case made
 * (list.c keeps an index). */
size_t client_find_by_session_id(const char *sessid, struct Client **out,
                                 size_t max)
{
  size_t n = 0;
  int i;

  for (i = 0; i < nmade; i++)
    if (IsUser(made[i]) && sessid && sessid[0]
        && 0 == strcmp(cli_session_id(made[i]), sessid)) {
      if (out && n < max)
        out[n] = made[i];
      n++;
    }
  return n;
}

void presence_purge_session(const char *session_id) {}
/* What a hold drops with the socket (bounce_hold_session()): no case's
 * subject here. */
void sasl_session_free(struct Client *sptr) {}
int abort_sasl(struct Client *cptr, int timeout) { return 0; }
void metadata_sub_free(struct Client *cptr) {}
struct ConnectionClass *get_client_class_conf(struct Client *acptr) { return NULL; }
void userstats_count_sync(struct Client *cptr) {}

static unsigned int random_state;
unsigned int ircrandom(void) { return ++random_state * 2654435761u; }

/* ------------------------------------------------------------------ */
/* The fake network                                                    */
/* ------------------------------------------------------------------ */

static struct Client *fake_client(const char *name, int status,
                                  struct Client *link)
{
  struct Client *c = calloc(1, sizeof(*c));

  assert_non_null(c);
  assert_true(nmade < MAXOBJ);
  made[nmade++] = c;
  ircd_strncpy(cli_name(c), name, sizeof(c->cli_name));
  cli_status(c) = status;
  if (link)
    cli_connect(c) = cli_connect(link);     /* behind that link */
  else {
    cli_connect(c) = calloc(1, sizeof(struct Connection));
    assert_non_null(cli_connect(c));
    con_client(cli_connect(c)) = c;
    cli_fd(c) = -1;
  }
  return c;
}

/** list.c and s_user.c, for the one path that makes a client of its own:
 * the ghost a restore builds from a record.  Refused anywhere else. */
static int ghosts_allowed;

struct Client *make_client(struct Client *from, int status)
{
  if (!ghosts_allowed)
    fail_msg("make_client called");
  return fake_client("", status, from);
}

struct User *make_user(struct Client *cptr)
{
  if (!ghosts_allowed)
    fail_msg("make_user called");
  cli_user(cptr) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(cptr));
  return cli_user(cptr);
}

void add_client_to_list(struct Client *cptr)
{
  (void)cptr;
  if (!ghosts_allowed)
    fail_msg("add_client_to_list called");
}

void metadata_load_account(struct Client *cptr, const char *account)
{
  (void)cptr;
  (void)account;
}

/** Another fork server, linked to this one. */
static struct Client *server_link(const char *name, const char *yxx)
{
  struct Client *c = fake_client(name, STAT_SERVER, NULL);

  cli_serv(c) = calloc(1, sizeof(struct Server));
  assert_non_null(cli_serv(c));
  SetServerYXX(c, c, yxx);
  cli_serv(c)->up = &me;
  return c;
}

static void log_in(struct Client *c, const char *account)
{
  ircd_strncpy(cli_user(c)->account, account, ACCOUNTLEN + 1);
  SetAccount(c);
}

/** A registered user of ours on @a fd, logged in to @a account. */
static struct Client *local_user(const char *nick, int fd, const char *account)
{
  struct Client *c = fake_client(nick, STAT_USER, NULL);

  cli_user(c) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(c));
  cli_user(c)->server = &me;
  cli_fd(c) = fd;
  LocalClientArray[fd] = c;
  if (fd > HighestFd)
    HighestFd = fd;
  assert_true(SetLocalNumNick(c));
  log_in(c, account);
  return c;
}

/** A user of ours on @a fd that is still registering: logged in to
 * @a account, no numeric yet (register_user() gives it one with its N). */
static struct Client *unnumbered_user(const char *nick, int fd,
                                      const char *account)
{
  struct Client *c = fake_client(nick, STAT_USER, NULL);

  cli_user(c) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(c));
  cli_user(c)->server = &me;
  cli_fd(c) = fd;
  LocalClientArray[fd] = c;
  if (fd > HighestFd)
    HighestFd = fd;
  log_in(c, account);
  return c;
}

/** A user on @a server, numeric @a yxx, logged in to @a account. */
static struct Client *remote_user(const char *nick, struct Client *server,
                                  const char *yxx, const char *account)
{
  struct Client *c = fake_client(nick, STAT_USER, server);

  cli_user(c) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(c));
  cli_user(c)->server = server;
  SetRemoteNumNick(c, yxx);
  log_in(c, account);
  return c;
}

/** @a c's full numeric, in a static buffer. */
static const char *numeric_of(struct Client *c)
{
  static char full[8];

  ircd_snprintf(0, full, sizeof(full), "%s%s",
                cli_yxx(cli_user(c)->server), cli_yxx(c));
  return full;
}

/** Make @a c a device of @a primary's session @a s: an alias that follows
 * the primary, carries the session's id and is on its roster. */
static void make_device(struct BouncerSession *s, struct Client *c,
                        struct Client *primary)
{
  SetBouncerAlias(c);
  cli_user(c)->alias_primary = primary;
  client_set_session_id(c, s->hs_sessid);
  session_roster_add(s, numeric_of(c), NULL, 0);
}

/** A live session of @a primary, made the way a login makes one. */
static struct BouncerSession *session_of(struct Client *primary)
{
  struct BouncerSession *s = NULL;

  assert_int_equal(bounce_create(primary, &s), 0);
  assert_non_null(s);
  assert_string_equal(cli_session_id(primary), s->hs_sessid);
  return s;
}

/** Our record of a session whose primary @a primary is another server's
 * user: what that server's BS C and BS A leave here. */
static struct BouncerSession *replica_of(struct Client *primary,
                                         const char *sessid)
{
  struct BouncerSession *s = MyCalloc(1, sizeof(*s));

  ircd_strncpy(s->hs_account, cli_account(primary), ACCOUNTLEN + 1);
  ircd_strncpy(s->hs_sessid, sessid, BOUNCER_SESSID_LEN);
  generate_token(s->hs_token);
  s->hs_state = BOUNCE_ACTIVE;
  s->hs_client = primary;
  ircd_strncpy(s->hs_origin, cli_yxx(cli_user(primary)->server),
               sizeof(s->hs_origin));
  s->hs_hold_override = -1;
  s->hs_created = s->hs_last_active = CurrentTime;
  client_set_session_id(primary, sessid);
  token_hash_add(s);
  account_add_session(account_sessions_get(s->hs_account, 1), s);
  return s;
}

/** The sessions filed under @a account here. */
static int sessions_under(const char *account)
{
  struct AccountSessions *as = bounce_find_by_account(account);

  return as ? as->as_count : 0;
}

static struct Channel *chan;
static struct Membership chan_member;

/** Put @a c in #room: the one membership it has. */
static void join_room(struct Client *c)
{
  memset(&chan_member, 0, sizeof(chan_member));
  chan_member.user = c;
  chan_member.channel = chan;
  cli_user(c)->channel = &chan_member;
  cli_user(c)->joined = 1;
}

/** Deliver a server line from @a link to @a handler, split as
 * parse_server() splits it. */
static int deliver(int (*handler)(struct Client *, struct Client *, int, char *[]),
                   struct Client *link, const char *fmt, va_list vl)
{
  static char buf[LINELEN];
  char *parv[MAXPARA + 2], *line = buf;
  int parc = 1;

  vsnprintf(buf, sizeof(buf), fmt, vl);
  parv[0] = cli_name(link);
  while (*line && parc < MAXPARA) {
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
  inbound = link;
  return handler(link, link, parc, parv);
}

/** A BS line (the session's). */
static int deliver_bs(struct Client *link, const char *fmt, ...)
{
  va_list vl;
  int rc;

  va_start(vl, fmt);
  rc = deliver(bounce_handle_bs, link, fmt, vl);
  va_end(vl);
  return rc;
}

/** A BX line (a connection's). */
static int deliver_bx(struct Client *link, const char *fmt, ...)
{
  va_list vl;
  int rc;

  va_start(vl, fmt);
  rc = deliver(bounce_handle_bt, link, fmt, vl);
  va_end(vl);
  return rc;
}

static struct Client *far;        /* the other fork server, "AC" */

/** Set by a case that drives a hold, a promotion or a yield: what those
 * call beyond an attach does nothing then (session_identity_stubs.c). */
extern int session_stubs_allow;
extern int stub_channels_given;
/** The one membership find_member_link() finds, and whose. */
extern void *stub_member_of;
extern void *stub_member_found;

static int world_setup(void **state)
{
  relay_asks = NULL;               /* (a case that failed leaves its own) */
  stub_member_of = stub_member_found = NULL;
  nmade = nlines = nexits = nlogged = mode_changes = 0;
  p10_tags_on = nminted = 0;
  minted_for = NULL;
  armed_event[0] = '\0';
  session_stubs_allow = 0;
  nrows = store_dels = 0;
  random_state = 0;
  inbound = NULL;
  HighestFd = -1;
  GlobalClientList = NULL;
  memset(LocalClientArray, 0, sizeof(LocalClientArray));
  memset(accountHash, 0, sizeof(accountHash));
  memset(tokenHash, 0, sizeof(tokenHash));
  unmirrored_list = NULL;

  memset(&me, 0, sizeof(me));
  memset(&me_con, 0, sizeof(me_con));
  memset(&me_serv, 0, sizeof(me_serv));
  ircd_strncpy(cli_name(&me), "hub.test", sizeof(me.cli_name));
  cli_status(&me) = STAT_ME;
  cli_connect(&me) = &me_con;
  con_client(&me_con) = &me;
  cli_serv(&me) = &me_serv;
  SetServerYXX(&me, &me, "AB]]]");
  his = me;
  CurrentTime = 1794500000;
  max_hold = 3600;
  chghost_on = 0;
  staged_sessid[0] = '\0';
  staged_held = 0;
  hidden_rule_host = hidden_rule_user = NULL;
  cloak_asked = 0;
  cloak_saw_host[0] = '\0';
  cloak_saw_sock_ip[0] = '\0';
  memset(&cloak_saw_ip, 0, sizeof(cloak_saw_ip));
  rule_saw_account[0] = '\0';
  ghosts_allowed = 0;
  memset(rule_saw, 0, sizeof(rule_saw));

  far = server_link("leaf.test", "AC]]]");

  chan = calloc(1, sizeof(*chan) + sizeof("#room"));
  assert_non_null(chan);
  strcpy(chan->chname, "#room");
  return 0;
}

static int world_teardown(void **state)
{
  int i;

  for (i = 0; i < nmade; i++)
    if (cli_serv(made[i]))
      ClearServerYXX(made[i]);
  ClearServerYXX(&me);
  free(chan);
  chan = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* A services rename ends the session                                  */
/* ------------------------------------------------------------------ */

/** What ms_account() has done to @a c before it asks the bouncer: the
 * client carries the new name. */
static int services_rename(struct Client *c, const char *to)
{
  char from[ACCOUNTLEN + 1];

  ircd_strncpy(from, cli_user(c)->account, sizeof(from));
  ircd_strncpy(cli_user(c)->account, to, ACCOUNTLEN + 1);
  return bounce_account_renamed(c, from);
}

/** The primary's server ends the session: its device here leaves, every
 * server is told by the BS X a server one release older reads as any
 * session end -- under the name the session was filed under, and nothing
 * else on the wire -- the record goes from memory and from the store, and
 * the primary carries on: its connection, its nick, its channels, the new
 * name, in no session. */
static void a_rename_ends_the_session_and_the_primary_carries_on(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct Client *phone = local_user("dave", 5, "xavier");
  struct Client *tablet = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = session_of(dave);
  char ended[BOUNCER_SESSID_LEN + 1], bsx[LINELEN];

  make_device(s, phone, dave);
  make_device(s, tablet, dave);
  join_room(dave);
  ircd_strncpy(ended, s->hs_sessid, sizeof(ended));
  assert_non_null(row_of(ended));               /* the holder's record */
  nlines = 0;

  assert_int_equal(services_rename(dave, "yvonne"), 0);

  /* The session is gone, under either name. */
  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(sessions_under("yvonne"), 0);
  assert_null(bounce_get_session(dave));
  assert_null(row_of(ended));
  assert_true(store_dels >= 1);

  /* Told the usual way, and only that way. */
  snprintf(bsx, sizeof(bsx), "v3 BS X xavier %s", ended);
  assert_int_equal(line_count(bsx), 1);
  assert_int_equal(nlines, 1);

  /* The device of ours leaves as at any session end; the one on the other
   * server is that server's to end, at the BS X. */
  assert_int_equal(was_exited(phone), 1);
  assert_string_equal(exit_comment_of(phone), "Bouncer session ended");
  assert_int_equal(was_exited(tablet), 0);

  /* The primary carries on. */
  assert_int_equal(was_exited(dave), 0);
  assert_int_equal(nexits, 1);
  assert_ptr_equal(LocalClientArray[4], dave);
  assert_string_equal(cli_name(dave), "dave");
  assert_ptr_equal(cli_user(dave)->channel, &chan_member);
  assert_int_equal(cli_user(dave)->joined, 1);
  assert_string_equal(cli_account(dave), "yvonne");
  assert_false(IsBouncerAlias(dave));
  /* Its own session id from now on, not the ended one. */
  assert_true(cli_session_id(dave)[0] != '\0');
  assert_string_not_equal(cli_session_id(dave), ended);

  /* Said once, without debug logs. */
  assert_true(was_logged("services renamed xavier to yvonne"));
}

/** After the end nothing is left to resume or attach to: a login under
 * the new name makes a session of its own, with its own id, and the
 * renamed connection stays outside it. */
static void a_later_login_under_the_new_name_starts_a_fresh_session(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave), *fresh;
  struct Client *again;
  char ended[BOUNCER_SESSID_LEN + 1];

  ircd_strncpy(ended, s->hs_sessid, sizeof(ended));
  assert_int_equal(services_rename(dave, "yvonne"), 0);

  assert_null(bounce_find_any_session("yvonne"));
  assert_null(bounce_find_any_session("xavier"));
  assert_null(bounce_find_best_held("yvonne"));

  again = local_user("dave2", 6, "yvonne");
  fresh = session_of(again);
  assert_string_equal(fresh->hs_account, "yvonne");
  assert_string_not_equal(fresh->hs_sessid, ended);
  assert_ptr_equal(fresh->hs_client, again);
  assert_int_equal(sessions_under("yvonne"), 1);
  assert_ptr_equal(bounce_get_session(again), fresh);
  /* The renamed connection is no connection of it. */
  assert_null(bounce_get_session(dave));
  assert_false(session_roster_has(fresh, dave));
}

/** A held ghost has no connection to carry on with.  Its session ends the
 * same way; the ghost is the caller's to exit, after it has relayed the
 * change that names it (the return value says so). */
static void a_renamed_held_ghost_leaves_with_its_session(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  char ended[BOUNCER_SESSID_LEN + 1], bsx[LINELEN];

  /* Held: no socket, the session HOLDING. */
  LocalClientArray[4] = NULL;
  cli_fd(ghost) = -1;
  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime - 60;
  ircd_strncpy(ended, s->hs_sessid, sizeof(ended));
  nlines = 0;

  assert_int_equal(services_rename(ghost, "yvonne"), 1);

  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(sessions_under("yvonne"), 0);
  assert_null(row_of(ended));
  snprintf(bsx, sizeof(bsx), "v3 BS X xavier %s", ended);
  assert_int_equal(line_count(bsx), 1);
  assert_int_equal(nlines, 1);
  /* Not exited here: the caller still reads it. */
  assert_int_equal(was_exited(ghost), 0);
  assert_true(IsBouncerHold(ghost));
}

/** Only the primary's server ends a session.  A server that holds a copy
 * of another server's session does nothing at the rename, whichever name
 * the primary carries when the holder's BS X arrives: that line names the
 * account the session was filed under, finds the copy and ends it, and
 * the device here leaves. */
static void another_servers_session_ends_at_its_holders_word(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *phone = local_user("dave", 5, "xavier");
  struct BouncerSession *s = replica_of(dave, "0193a5b7c2d17e4f8a6b3c");

  make_device(s, phone, dave);
  nlines = 0;

  assert_int_equal(services_rename(dave, "yvonne"), 0);
  assert_int_equal(sessions_under("xavier"), 1);
  assert_int_equal(sessions_under("yvonne"), 0);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);

  /* The holder ended it: the line a server one release older sends and
   * reads. */
  deliver_bs(far, "X xavier 0193a5b7c2d17e4f8a6b3c");
  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(sessions_under("yvonne"), 0);
  assert_int_equal(was_exited(phone), 1);
  assert_string_equal(exit_comment_of(phone), "Bouncer session ended");
  assert_int_equal(was_exited(dave), 0);
}

/** Services send one line per logged-in user: each ends the session of
 * the primary it names, and no other session of the account. */
static void only_the_renamed_primarys_session_ends(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct Client *work = local_user("dwork", 6, "xavier");
  struct BouncerSession *s1 = session_of(dave);
  struct BouncerSession *s2 = session_of(work);
  char second[BOUNCER_SESSID_LEN + 1];

  assert_ptr_not_equal(s1, s2);
  ircd_strncpy(second, s2->hs_sessid, sizeof(second));

  assert_int_equal(services_rename(dave, "yvonne"), 0);
  assert_int_equal(sessions_under("xavier"), 1);
  assert_ptr_equal(bounce_get_session(work), s2);
  assert_non_null(row_of(second));

  assert_int_equal(services_rename(work, "yvonne"), 0);
  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(sessions_under("yvonne"), 0);
  assert_int_equal(nexits, 0);
}

/** A client that is no session's primary ends nothing: a device (services
 * never name one), and a user in no session. */
static void a_rename_of_no_primary_ends_nothing(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct Client *phone = local_user("dave", 5, "xavier");
  struct Client *erin = local_user("erin", 7, "xavier");
  struct BouncerSession *s = session_of(dave);

  make_device(s, phone, dave);
  nlines = 0;

  assert_int_equal(services_rename(phone, "yvonne"), 0);
  assert_int_equal(services_rename(erin, "yvonne"), 0);
  assert_int_equal(sessions_under("xavier"), 1);
  assert_ptr_equal(s->hs_client, dave);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);
}

/* ------------------------------------------------------------------ */
/* An oper grant names its Keycloak user (BS O)                        */
/* ------------------------------------------------------------------ */

#define KC_X "AZOlt8LRfk-KazwBAgMEBQ"
#define KC_Y "AZOlt8LRfk-KazwBAgMEBg"
#define SID  "0193a5b7c2d17e4f8a6b3c"

/** Our copy of the session of dave, another server's user, whose record
 * is bound to Keycloak user @a kc ("" for none known). */
static struct BouncerSession *copy_of_daves_session(struct Client **dave,
                                                    const char *kc)
{
  struct BouncerSession *s;

  *dave = remote_user("dave", far, "ACAAB", "xavier");
  s = replica_of(*dave, SID);
  ircd_strncpy(s->hs_kc_id, kc, sizeof(s->hs_kc_id));
  ircd_strncpy(cli_user(*dave)->kc_id, kc, sizeof(cli_user(*dave)->kc_id));
  nlines = 0;
  return s;
}

/** A grant that names the record's own Keycloak user is recorded, and
 * passed on with the id. */
static void a_grant_naming_the_records_user_is_recorded(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, KC_X);

  deliver_bs(far, "O xavier " SID " 1794400000 Admin kcid=" KC_X);

  assert_string_equal(s->hs_oper_name, "Admin");
  assert_int_equal(s->hs_oper_granted_at, 1794400000);
  assert_int_equal(line_count("v3 BS O xavier " SID " 1794400000 Admin kcid=" KC_X), 1);
  assert_int_equal(nlines, 1);
  /* A grant is the record only: it opers nobody. */
  assert_int_equal(mode_changes, 0);
}

/** A grant that names another Keycloak user than the record's is passed
 * on and not recorded: two users' sessions under one id (#309). */
static void a_grant_naming_another_user_is_not_recorded(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, KC_Y);

  deliver_bs(far, "O xavier " SID " 1794400000 Admin kcid=" KC_X);

  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(line_count("v3 BS O xavier " SID " 1794400000 Admin kcid=" KC_X), 1);
  assert_true(was_logged("not applied"));
}

/** A missing id never vetoes: a grant that names nobody is recorded on a
 * record that has an id, and a grant that names somebody on a record
 * that has none. */
static void a_missing_id_never_vetoes_a_grant(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, KC_X);

  deliver_bs(far, "O xavier " SID " 1794400000 Admin");
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_int_equal(line_count("v3 BS O xavier " SID " 1794400000 Admin"), 1);

  s->hs_oper_name[0] = '\0';
  s->hs_kc_id[0] = '\0';
  cli_user(dave)->kc_id[0] = '\0';
  deliver_bs(far, "O xavier " SID " 1794400001 Admin kcid=" KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");
}

/** A grant whose extra word is not a well-formed id is malformed: neither
 * recorded nor passed on. */
static void a_grant_with_a_malformed_id_word_is_dropped(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, KC_X);

  deliver_bs(far, "O xavier " SID " 1794400000 Admin kcid=tooshort");
  deliver_bs(far, "O xavier " SID " 1794400000 Admin something");
  deliver_bs(far, "O xavier " SID " 1794400000 Admin kcid=");

  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(nlines, 0);
}

/** Record on @a s the grant an /OPER on a connection of it makes here
 * (m_oper.c): the opername, the time and the Keycloak user the session
 * has then. */
static void opered_here(struct BouncerSession *s, struct Client *c,
                        const char *opername)
{
  SetOper(c);
  ircd_strncpy(s->hs_oper_name, opername, sizeof(s->hs_oper_name));
  s->hs_oper_granted_at = CurrentTime;
  ircd_strncpy(s->hs_oper_kc_id, bounce_session_kc_id(s),
               sizeof(s->hs_oper_kc_id));
  bounce_session_persist_now(s, 0);
}

/** A clear names nobody and reaches every record under the session id
 * (it fails closed): each is cleared and written durably, the line is
 * passed on bare, and our own users are de-opered as by a server's -o. */
static void a_clear_reaches_every_record_under_the_session_id(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct Client *eve = local_user("eve", 6, "xavier");
  struct BouncerSession *s1 = session_of(dave);
  struct BouncerSession *s2 = session_of(eve);
  struct stored_row *row;
  char one[8], two[8];
  int writes;

  /* Two Keycloak users' records under one session id (#309). */
  ircd_strncpy(s1->hs_kc_id, KC_X, sizeof(s1->hs_kc_id));
  ircd_strncpy(s2->hs_kc_id, KC_Y, sizeof(s2->hs_kc_id));
  bounce_db_del(s2->hs_sessid);
  ircd_strncpy(s2->hs_sessid, s1->hs_sessid, sizeof(s2->hs_sessid));
  client_set_session_id(eve, s1->hs_sessid);
  opered_here(s1, dave, "Admin");
  opered_here(s2, eve, "Helper");
  row = row_of(s1->hs_sessid);
  assert_non_null(row);
  writes = row->writes;
  ircd_strncpy(one, numeric_of(dave), sizeof(one));
  ircd_strncpy(two, numeric_of(eve), sizeof(two));
  nlines = 0;

  deliver_bs(far, "O xavier %s", s1->hs_sessid);

  assert_string_equal(s1->hs_oper_name, "");
  assert_string_equal(s2->hs_oper_name, "");
  assert_int_equal(row->writes, writes + 2);
  assert_int_equal(row->durable, 1);
  assert_string_equal(row->rec.bsr_oper_name, "");
  assert_int_equal(nlines, 1);
  assert_true(0 == strncmp(lines[0], "v3 BS O xavier ", 15));
  assert_null(strstr(lines[0], "kcid="));
  assert_int_equal(mode_changes, 2);
  assert_string_equal(mode_text[0], "-oO");
  assert_string_equal(mode_text[1], "-oO");
  assert_true((0 == strcmp(mode_target[0], one) && 0 == strcmp(mode_target[1], two))
              || (0 == strcmp(mode_target[0], two) && 0 == strcmp(mode_target[1], one)));
}

/* ------------------------------------------------------------------ */
/* A session takes a Keycloak id: the stored grant, and nothing else   */
/* ------------------------------------------------------------------ */

/** The lines sent that begin with @a start. */
static int lines_starting(const char *start)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (0 == strncmp(lines[i], start, strlen(start)))
      n++;
  return n;
}

/** The lines sent that contain @a part. */
static int lines_with(const char *part)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (strstr(lines[i], part))
      n++;
  return n;
}

/** The same server.  A session begun by a services login (no Keycloak
 * id) whose user is an oper takes the id of a login that joins it (an
 * attach, a revive, a re-login): the grant recorded before the id was
 * known goes from the record, durably, so a restart of this server does
 * not give it to the user the session now belongs to.  The connection
 * that is an oper stays one: nothing changes its modes, and no clear
 * goes out (it would de-oper the user on every server). */
static void an_adoption_drops_the_stored_grant_not_the_live_oper(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct stored_row *row;
  char kcid[LINELEN];

  opered_here(s, dave, "Admin");
  row = row_of(s->hs_sessid);
  assert_non_null(row);
  assert_string_equal(row->rec.bsr_oper_name, "Admin");
  nlines = 0;

  bounce_session_adopt_kc_id(s, KC_X);

  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(s->hs_oper_granted_at, 0);
  assert_string_equal(row->rec.bsr_oper_name, "");
  assert_string_equal(row->rec.bsr_kc_id, KC_X);
  assert_int_equal(row->durable, 1);
  /* The live oper is untouched. */
  assert_true(IsOper(dave));
  assert_int_equal(mode_changes, 0);
  assert_int_equal(nexits, 0);
  /* The other servers hear the id, and no clear. */
  snprintf(kcid, sizeof(kcid), "v3 BX U %s :kcid=" KC_X, numeric_of(dave));
  assert_int_equal(line_count(kcid), 1);
  assert_int_equal(lines_starting("v3 BS O"), 0);
  assert_int_equal(nlines, 1);
  assert_true(was_logged("stored oper grant"));
}

/** Across servers, where the device attaches.  The session's primary is
 * an oper on another server; a device of ours brings the id.  Our copy of
 * the record drops the grant it kept; the only line sent is the id --
 * never a clear, which the primary's server would act on by de-opering
 * its user. */
static void an_adoption_elsewhere_sends_no_clear(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("dave", 5, "xavier");

  SetOper(dave);
  make_device(s, phone, dave);
  deliver_bs(far, "O xavier " SID " 1794400000 Admin");
  assert_string_equal(s->hs_oper_name, "Admin");
  nlines = 0;

  bounce_session_adopt_kc_id(s, KC_X);

  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(line_count("v3 BX U ACAAB :kcid=" KC_X), 1);
  assert_int_equal(lines_starting("v3 BS O"), 0);
  assert_int_equal(nlines, 1);
  assert_true(IsOper(dave));
  assert_int_equal(mode_changes, 0);
}

/** Across servers, where the primary is.  An oper whose session began
 * with a services login; a device attaches by SASL on the other server
 * and that server tells us the id.  Our record takes it and drops the
 * stored grant, durably -- its own copy, by itself -- and the oper keeps
 * +o: no mode change, no clear sent on. */
static void learning_of_an_adoption_drops_the_stored_grant_not_the_live_oper(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct stored_row *row;
  char numeric[8];

  opered_here(s, dave, "Admin");
  row = row_of(s->hs_sessid);
  assert_non_null(row);
  ircd_strncpy(numeric, numeric_of(dave), sizeof(numeric));
  nlines = 0;

  deliver_bx(far, "U %s :kcid=" KC_X, numeric);

  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "");
  assert_string_equal(row->rec.bsr_oper_name, "");
  assert_string_equal(row->rec.bsr_kc_id, KC_X);
  assert_int_equal(row->durable, 1);
  assert_true(IsOper(dave));
  assert_int_equal(mode_changes, 0);
  assert_int_equal(nexits, 0);
  assert_int_equal(lines_starting("v3 BS O"), 0);
  assert_true(was_logged("stored oper grant"));
}

/** A new copy of a session hears the grant before the id (the burst
 * sends BS C, BS O, BS A, then the id).  That is no adoption: the grant
 * named the user the record then takes, and stays. */
static void a_copy_that_hears_the_id_after_the_grant_keeps_the_grant(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");

  deliver_bs(far, "O xavier " SID " 1794400000 Admin kcid=" KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");

  deliver_bx(far, "U ACAAB :kcid=" KC_X);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");

  /* And an adoption here of the very id the grant named drops nothing. */
  s->hs_kc_id[0] = '\0';
  cli_user(dave)->kc_id[0] = '\0';
  bounce_session_adopt_kc_id(s, KC_X);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_int_equal(lines_starting("v3 BS O xavier " SID " 1794400000 Admin"), 1);
  assert_int_equal(lines_starting("v3 BS O"), 1);       /* no clear */
}

/** A grant that named one user does not stay on a record that then
 * takes another's id. */
static void a_grant_of_another_user_goes_when_the_record_takes_an_id(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");

  deliver_bs(far, "O xavier " SID " 1794400000 Admin kcid=" KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");

  deliver_bx(far, "U ACAAB :kcid=" KC_Y);
  assert_string_equal(s->hs_kc_id, KC_Y);
  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(mode_changes, 0);
}

/* ------------------------------------------------------------------ */
/* A session takes its joining login's id: only a confirmed one        */
/* ------------------------------------------------------------------ */

/** A record of dave's session that names no primary (its primary went;
 * the registration's orphan reclaim attaches to it), with no id. */
static struct BouncerSession *unnamed_record(void)
{
  struct BouncerSession *s = MyCalloc(1, sizeof(*s));

  ircd_strncpy(s->hs_account, "xavier", ACCOUNTLEN + 1);
  ircd_strncpy(s->hs_sessid, SID, BOUNCER_SESSID_LEN);
  generate_token(s->hs_token);
  s->hs_state = BOUNCE_ACTIVE;
  ircd_strncpy(s->hs_origin, cli_yxx(&me), sizeof(s->hs_origin));
  s->hs_hold_override = -1;
  s->hs_created = s->hs_last_active = CurrentTime - 600;
  token_hash_add(s);
  account_add_session(account_sessions_get(s->hs_account, 1), s);
  return s;
}

/** An attach gives a session without a Keycloak id the id of the login
 * that joins it only when Keycloak itself confirmed that id at the login
 * (the mark on the connection): a login answered from the cache, or by a
 * token checked locally, attaches and adopts nothing -- the record keeps
 * no id of its own and the network is not told one.  (The attaching
 * client is the session's primary from then on, and its own id still
 * answers for the session on this server while it is there,
 * bounce_session_kc_id(): the gate withholds the record's id and the
 * announcement, and a restart does not turn the one into the other --
 * an_unconfirmed_primarys_id_is_not_the_records_after_a_restart.) */
static void an_attach_adopts_only_a_confirmed_id(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_record();

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 0;                   /* the cache answered */
  nlines = 0;
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  assert_ptr_equal(s->hs_client, dave);
  assert_string_equal(s->hs_kc_id, "");
  assert_int_equal(lines_with("kcid="), 0);
}

static void an_attach_adopts_a_confirmed_id(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_record();

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 1;                   /* Keycloak confirmed it */
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  assert_ptr_equal(s->hs_client, dave);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_int_equal(lines_with(":kcid=" KC_X), 1);
}

/** The same at an attach as a device (an alias): the session's primary
 * is on another server, a login of ours joins it.  The id is read before
 * the device takes the primary's face, and is adopted only when Keycloak
 * confirmed it at this login. */
static void a_device_attach_adopts_only_a_confirmed_id(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("phone", 5, "xavier");

  ircd_strncpy(cli_user(phone)->kc_id, KC_X, sizeof(cli_user(phone)->kc_id));
  cli_saslkcidlive(phone) = 0;                  /* the cache answered */
  nlines = 0;
  assert_int_equal(bounce_setup_local_alias(phone, s), 0);
  assert_true(IsBouncerAlias(phone));
  assert_string_equal(s->hs_kc_id, "");
  assert_int_equal(lines_with("kcid="), 0);
}

/** An oper whose session began with a services login (no Keycloak id); a
 * device of theirs attaches by SASL on this, the other, server.  The
 * session takes the device's confirmed id and the network hears the id
 * alone: no clear goes out, so the primary's server de-opers nobody, and
 * the oper stays one here too.  (What the primary's server does with the
 * id: learning_of_an_adoption_drops_the_stored_grant_not_the_live_oper.) */
static void a_device_attach_elsewhere_leaves_the_oper_an_oper(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("phone", 5, "xavier");

  SetOper(dave);
  deliver_bs(far, "O xavier " SID " 1794400000 Admin");
  assert_string_equal(s->hs_oper_name, "Admin");
  ircd_strncpy(cli_user(phone)->kc_id, KC_X, sizeof(cli_user(phone)->kc_id));
  cli_saslkcidlive(phone) = 1;                  /* Keycloak confirmed it */
  nlines = 0;

  assert_int_equal(bounce_setup_local_alias(phone, s), 0);

  assert_true(IsBouncerAlias(phone));
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "");     /* our stored copy only */
  assert_int_equal(line_count("v3 BX U ACAAB :kcid=" KC_X), 1);
  assert_int_equal(lines_starting("v3 BS O"), 0);
  assert_true(IsOper(dave));
  assert_int_equal(mode_changes, 0);
  assert_int_equal(nexits, 0);
}

/** The same at a revive: a login that takes over the session's held
 * ghost gives the session its id only when Keycloak confirmed it at this
 * login.  Without that nothing answers for the session: the ghost keeps
 * its own user record, which has no id.  (A confirmed id goes out at the
 * adoption and again after the revive's BS A.) */
static void revive_with(int confirmed, const char *expect)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  struct Client *temp;

  LocalClientArray[4] = NULL;
  cli_fd(ghost) = -1;
  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime - 60;

  temp = local_user("dave2", 5, "xavier");
  ircd_strncpy(cli_user(temp)->kc_id, KC_X, sizeof(cli_user(temp)->kc_id));
  cli_saslkcidlive(temp) = confirmed;
  nlines = 0;

  assert_int_equal(bounce_revive(s, temp), 0);
  assert_ptr_equal(s->hs_client, ghost);
  assert_false(IsBouncerHold(ghost));
  assert_string_equal(s->hs_kc_id, expect);
  assert_string_equal(bounce_session_kc_id(s), expect);
  if (expect[0])
    assert_true(lines_with(":kcid=" KC_X) >= 1);
  else
    assert_int_equal(lines_with("kcid="), 0);
}

static void a_revive_adopts_only_a_confirmed_id(void **state)
{
  revive_with(0, "");
}

static void a_revive_adopts_a_confirmed_id(void **state)
{
  revive_with(1, KC_X);
}

/* ------------------------------------------------------------------ */
/* A resume by command is no login                                     */
/* ------------------------------------------------------------------ */

/** BOUNCER RESUME <token> attaches a connection that registered some time
 * ago.  No login is part of it, and the mark on the connection can be
 * older than the deletion of its Keycloak user: the session takes no id
 * from it, confirmed mark or not.  It stays without one until a login
 * that proves an id joins it. */
static void a_resume_by_command_adopts_nothing(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_record();

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 1;                   /* confirmed, once */
  nlines = 0;
  assert_int_equal(bounce_attach(s, dave, 1), 0);
  assert_ptr_equal(s->hs_client, dave);
  assert_string_equal(s->hs_kc_id, "");
  assert_int_equal(lines_with("kcid="), 0);
}

/* ------------------------------------------------------------------ */
/* The dropped grant stays dropped                                     */
/* ------------------------------------------------------------------ */

/** A new process reads @a s from its stored row: everything the record
 * knew in memory about whose the session is, is forgotten first. */
static void restarted(struct BouncerSession *s)
{
  struct stored_row *row = row_of(s->hs_sessid);

  assert_non_null(row);
  s->hs_kc_id[0] = '\0';
  s->hs_oper_name[0] = '\0';
  s->hs_oper_granted_at = 0;
  s->hs_oper_kc_id[0] = '\0';
  s->hs_oper_idless_after = 0;
  s->hs_oper_unstored = 0;
  bounce_restore_identity(s, &row->rec);
}

/** A session of ours whose user became an oper before any Keycloak id was
 * known, and which then took one: the stored grant is gone. */
static struct BouncerSession *adopted_after_an_oper(struct Client **dave)
{
  struct BouncerSession *s;

  *dave = local_user("dave", 4, "xavier");
  s = session_of(*dave);
  opered_here(s, *dave, "Admin");
  bounce_session_adopt_kc_id(s, KC_X);
  assert_string_equal(s->hs_oper_name, "");
  nlines = nlogged = 0;
  return s;
}

/** A server that was split away while the session took its id still has
 * the grant, and no id for the session: at the relink its burst states
 * the grant again, naming no user.  That is the grant this record
 * dropped (it is not newer than the taking): it is passed on and not
 * recorded again, here or in the store. */
static void a_grant_that_names_nobody_does_not_undo_the_drop(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = adopted_after_an_oper(&dave);
  struct stored_row *row = row_of(s->hs_sessid);
  char line[LINELEN];

  deliver_bs(far, "O xavier %s %lu Admin", s->hs_sessid,
             (unsigned long)CurrentTime);
  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(s->hs_oper_granted_at, 0);
  snprintf(line, sizeof(line), "v3 BS O xavier %s %lu Admin", s->hs_sessid,
           (unsigned long)CurrentTime);
  assert_int_equal(line_count(line), 1);                /* passed on */
  assert_true(was_logged("not recorded"));

  deliver_bs(far, "O xavier %s %lu Admin", s->hs_sessid,
             (unsigned long)CurrentTime - 3600);        /* older still */
  assert_string_equal(s->hs_oper_name, "");

  bounce_session_persist_now(s, 0);
  assert_string_equal(row->rec.bsr_oper_name, "");
  assert_string_equal(row->rec.bsr_kc_id, KC_X);
  assert_true(IsOper(dave));                            /* and still one */
  assert_int_equal(mode_changes, 0);
}

/** A grant that names nobody and IS newer than the taking is a new /OPER
 * on a server that sends no id (one release older): a missing id never
 * vetoes, so it is recorded, for the user the record has. */
static void a_newer_grant_that_names_nobody_is_taken(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = adopted_after_an_oper(&dave);
  struct stored_row *row = row_of(s->hs_sessid);

  CurrentTime += 90;
  deliver_bs(far, "O xavier %s %lu Admin", s->hs_sessid,
             (unsigned long)CurrentTime - 30);
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_string_equal(s->hs_oper_kc_id, KC_X);
  bounce_session_persist_now(s, 0);
  assert_string_equal(row->rec.bsr_oper_name, "Admin");
}

/** The same where nothing was there to drop: an /OPER on the session's
 * own server crosses the adoption made here.  Its line left without an
 * id (that server had none yet) and that server drops its grant when it
 * hears the id; this one does not record it either. */
static void a_grant_that_crossed_the_adoption_is_not_recorded(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("dave", 5, "xavier");

  make_device(s, phone, dave);
  bounce_session_adopt_kc_id(s, KC_X);
  assert_string_equal(s->hs_kc_id, KC_X);

  deliver_bs(far, "O xavier " SID " %lu Admin", (unsigned long)CurrentTime);
  assert_string_equal(s->hs_oper_name, "");
  assert_true(was_logged("not recorded"));
}

/** The time of the taking is not stored.  A restart reads a record that
 * has an id of its own and no grant, and takes the restart as that time:
 * the old grant, stated again without a user, is still not recorded. */
static void a_restart_does_not_let_the_dropped_grant_back(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = adopted_after_an_oper(&dave);
  time_t granted = CurrentTime;

  CurrentTime += 3600;
  restarted(s);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "");

  deliver_bs(far, "O xavier %s %lu Admin", s->hs_sessid,
             (unsigned long)granted);
  assert_string_equal(s->hs_oper_name, "");
  assert_true(was_logged("not recorded"));
}

/** A record with an id of its own and a grant made for that user comes
 * back from a restart with both, the grant still naming its user. */
static void a_restart_keeps_a_grant_made_for_the_records_user(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s;
  struct stored_row *row;

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  s = session_of(dave);
  assert_string_equal(s->hs_kc_id, KC_X);
  opered_here(s, dave, "Admin");
  row = row_of(s->hs_sessid);
  assert_string_equal(row->rec.bsr_oper_name, "Admin");
  assert_int_equal(row->rec.bsr_kc_id_member, 0);

  restarted(s);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_string_equal(s->hs_oper_kc_id, KC_X);
}

/* ------------------------------------------------------------------ */
/* The store: a member's id is not the record's, nor a grant's label   */
/* ------------------------------------------------------------------ */

/** A record of dave's session with no primary, no id, and the oper
 * grant its previous user left in it (a record that names no primary is
 * written again once it has one). */
static struct BouncerSession *unnamed_oper_record(void)
{
  struct BouncerSession *s = unnamed_record();

  ircd_strncpy(s->hs_oper_name, "Admin", sizeof(s->hs_oper_name));
  s->hs_oper_granted_at = CurrentTime - 600;
  return s;
}

/** A login Keycloak did not confirm becomes the primary of a session
 * that has no id (the registration's reclaim of a record with no
 * primary).  The session adopts nothing.  The row still names the
 * primary's id -- a restored ghost is introduced with the id its user
 * had -- but as the primary's alone: after a restart the record has no
 * id of its own, as before it.  And the grant, made for a user nobody
 * named, is not in a row that names one: the restart does not give +o
 * to a login that proved less than one whose adoption would have
 * dropped it.  Nothing changes for the connections that are there. */
static void an_unconfirmed_primarys_id_is_not_the_records_after_a_restart(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_oper_record();
  struct stored_row *row;

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 0;                   /* the cache answered */
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  assert_string_equal(s->hs_kc_id, "");
  bounce_session_persist_now(s, 0);
  row = row_of(SID);
  assert_non_null(row);

  assert_string_equal(s->hs_oper_name, "Admin");        /* in memory: as it was */
  assert_string_equal(row->rec.bsr_kc_id, KC_X);        /* the ghost's id */
  assert_int_equal(row->rec.bsr_kc_id_member, 1);
  assert_string_equal(row->rec.bsr_oper_name, "");
  assert_int_equal(row->rec.bsr_oper_granted_at, 0);

  restarted(s);
  assert_string_equal(s->hs_kc_id, "");
  assert_string_equal(s->hs_oper_name, "");
}

/** A session with no id of its own whose primary has one (a resume by
 * command) and whose user becomes an oper: the grant is made for that
 * user, the row keeps it beside the primary's id, and a restart brings
 * both back as they were -- the record still without an id of its own,
 * the grant still naming its user, so a later adoption of that id keeps
 * it. */
static void a_restart_keeps_a_members_id_a_members(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_record();
  struct stored_row *row;

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 1;
  assert_int_equal(bounce_attach(s, dave, 1), 0);
  assert_string_equal(s->hs_kc_id, "");
  opered_here(s, dave, "Admin");
  assert_string_equal(s->hs_oper_kc_id, KC_X);
  row = row_of(SID);
  assert_string_equal(row->rec.bsr_kc_id, KC_X);
  assert_int_equal(row->rec.bsr_kc_id_member, 1);
  assert_string_equal(row->rec.bsr_oper_name, "Admin");

  restarted(s);
  assert_string_equal(s->hs_kc_id, "");
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_string_equal(s->hs_oper_kc_id, KC_X);

  bounce_session_adopt_kc_id(s, KC_X);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");
}

/** A row an earlier build wrote says nothing about whose its id is: it
 * is read as the record's own, as that build read it. */
static void a_row_of_an_earlier_build_is_read_as_before(void **state)
{
  struct BouncerSession *s = unnamed_record();
  struct BounceSessionRecord rec;

  memset(&rec, 0, sizeof(rec));
  ircd_strncpy(rec.bsr_kc_id, KC_X, sizeof(rec.bsr_kc_id));
  ircd_strncpy(rec.bsr_oper_name, "Admin", sizeof(rec.bsr_oper_name));
  rec.bsr_oper_granted_at = CurrentTime - 600;
  bounce_restore_identity(s, &rec);
  assert_string_equal(s->hs_kc_id, KC_X);
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_string_equal(s->hs_oper_kc_id, KC_X);
}

/** A grant travels with the user it was made for, not with whoever the
 * session answers for now.  The grant a previous user left (made for
 * nobody named) is stated without an id although the session's primary
 * has one: the receiver must not read it as made for that id. */
static void a_grant_is_sent_with_its_own_user(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_oper_record();
  char line[LINELEN];

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 0;
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  assert_string_equal(bounce_session_kc_id(s), KC_X);   /* the primary's */
  nlines = 0;

  bounce_broadcast(s, 'O', "Admin");
  snprintf(line, sizeof(line), "v3 BS O xavier " SID " %lu Admin",
           (unsigned long)s->hs_oper_granted_at);
  assert_int_equal(line_count(line), 1);
  assert_int_equal(lines_with("kcid="), 0);

  /* The same in the burst to a server that links. */
  nlines = 0;
  bounce_announce_session_to(s, far, 1);
  assert_int_equal(lines_with(" Admin"), 1);
  assert_int_equal(lines_with("kcid="), 0);

  /* One made for a named user says so, both ways. */
  ircd_strncpy(s->hs_oper_kc_id, KC_X, sizeof(s->hs_oper_kc_id));
  nlines = 0;
  bounce_broadcast(s, 'O', "Admin");
  assert_int_equal(lines_with("Admin kcid=" KC_X), 1);
  nlines = 0;
  bounce_announce_session_to(s, far, 1);
  assert_int_equal(lines_with("Admin kcid=" KC_X), 1);
}

/** The receiving side of the same, on the session's holder: a peer
 * states the previous user's grant again, naming nobody.  It is recorded
 * (a missing id never vetoes) as made for nobody named -- not for the id
 * the session's primary happens to carry, which no line of this session
 * has stated.  So the row, which names that id for the ghost, still does
 * not keep the grant. */
static void a_grant_that_names_nobody_is_not_labelled_by_a_members_id(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_oper_record();
  struct stored_row *row;

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 0;
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  assert_string_equal(bounce_session_kc_id(s), KC_X);   /* the primary's */

  deliver_bs(far, "O xavier " SID " %lu Admin",
             (unsigned long)CurrentTime - 600);
  assert_string_equal(s->hs_oper_name, "Admin");
  assert_string_equal(s->hs_oper_kc_id, "");

  bounce_session_persist_now(s, 0);
  row = row_of(SID);
  assert_non_null(row);
  assert_string_equal(row->rec.bsr_kc_id, KC_X);
  assert_int_equal(row->rec.bsr_kc_id_member, 1);
  assert_string_equal(row->rec.bsr_oper_name, "");
}

/** A grant the row leaves out goes with nothing else to show for it: the
 * record in memory keeps it and nobody loses +o, until a restart brings
 * the session back without it.  So the server says it: once per
 * decision, naming the account, the grant, whom it was made for and what
 * the row names -- not at every write of the row, and not for a row that
 * keeps its grant. */
static void a_grant_left_out_of_the_row_is_said_once(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = unnamed_oper_record();
  const char *said = "left out of the stored record";

  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  cli_saslkcidlive(dave) = 0;                   /* the cache answered */
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  bounce_session_persist_now(s, 0);
  bounce_session_persist_now(s, 0);
  bounce_session_persist_now(s, 0);
  assert_int_equal(logged_count(said, ""), 1);
  assert_int_equal(logged_count(said, "session " SID " of xavier"), 1);
  assert_int_equal(logged_count(said, "grant Admin, made for no Keycloak user"), 1);
  assert_int_equal(logged_count(said, "names Keycloak id " KC_X), 1);
  assert_int_equal(logged_count(said, "without +o"), 1);

  /* The user who is there opers: a grant made for the id the row names
   * is kept, and nothing is said. */
  nlogged = 0;
  opered_here(s, dave, "Admin");
  bounce_session_persist_now(s, 0);
  assert_string_equal(row_of(SID)->rec.bsr_oper_name, "Admin");
  assert_int_equal(logged_count(said, ""), 0);

  /* A peer states a grant that names nobody: left out again, a new
   * decision, said once more. */
  deliver_bs(far, "O xavier " SID " %lu Other", (unsigned long)CurrentTime);
  bounce_session_persist_now(s, 0);
  bounce_session_persist_now(s, 0);
  assert_string_equal(row_of(SID)->rec.bsr_oper_name, "");
  assert_int_equal(logged_count(said, "grant Other"), 1);
  assert_int_equal(logged_count(said, ""), 1);
}

/** The dropped grant's own time can be later than this server's clock
 * (the /OPER's server runs ahead).  The taking is remembered as that
 * time then, so the same grant stated again -- it carries the same time
 * -- is still not recorded, whatever the clocks. */
static void a_dropped_grant_dated_after_the_taking_stays_dropped(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);

  opered_here(s, dave, "Admin");
  s->hs_oper_granted_at = CurrentTime + 90;     /* stamped by a faster clock */
  bounce_session_adopt_kc_id(s, KC_X);
  assert_string_equal(s->hs_oper_name, "");
  assert_int_equal(s->hs_oper_idless_after, CurrentTime + 90);

  deliver_bs(far, "O xavier %s %lu Admin", s->hs_sessid,
             (unsigned long)CurrentTime + 90);
  assert_string_equal(s->hs_oper_name, "");
  assert_true(was_logged("not recorded"));
}

/* ------------------------------------------------------------------ */
/* The earned hold: what counts, and what is shown                     */
/* ------------------------------------------------------------------ */

/** A login that joins its account's session as a device is a connection
 * of that session, as a resume from a hold is: it adds its quarter of the
 * base to the earned hold, and the other servers are told the count. */
static void a_device_attach_counts_toward_the_hold(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *phone = local_user("phone", 5, "xavier");
  time_t before;
  char line[64];

  max_hold = 14 * 86400;
  assert_int_equal(s->hs_connect_count, 1);
  before = bounce_compute_hold_time_ext(s);
  nlines = 0;

  assert_int_equal(bounce_setup_local_alias(phone, s), 0);

  assert_true(IsBouncerAlias(phone));
  assert_int_equal(s->hs_connect_count, 2);
  assert_int_equal(bounce_compute_hold_time_ext(s) - before, 3600 / 4);
  ircd_snprintf(0, line, sizeof(line), "v3 BX U %s :cc=2", numeric_of(dave));
  assert_int_equal(line_count(line), 1);
  assert_int_equal(s->hs_dirty, 1);             /* the record follows */
}

/** A device's attach states its clock (la=), and that is not its activity
 * being told: its first message, however soon after, is told to the other
 * servers once -- a promotion decided elsewhere ranks devices by who
 * spoke last, not by who attached last.  From then on the quiet period
 * holds further messages back, as for any connection. */
static void a_devices_first_message_after_its_attach_is_told(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *phone = local_user("phone", 5, "xavier");
  char la[96];

  assert_int_equal(bounce_setup_local_alias(phone, s), 0);
  CurrentTime += 10;                            /* well inside the quiet period */
  ircd_snprintf(0, la, sizeof(la), "v3 BX U %s :la=%lu", numeric_of(phone),
                (unsigned long)CurrentTime);
  nlines = 0;

  bounce_record_activity(phone);

  assert_int_equal(line_count(la), 1);
  assert_int_equal(nlines, 1);

  CurrentTime += 10;                            /* told 10 s ago: quiet */
  nlines = 0;

  bounce_record_activity(phone);

  assert_int_equal(nlines, 0);
}

/** The same where the session's primary is another server's user: the
 * device's own server counts the connection on its copy and says so, and
 * it says so before the BX C -- the primary's server may hand the device
 * the session inside that line, and the count names the primary of
 * before. */
static void a_device_attach_elsewhere_counts_and_tells_the_holder(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("phone", 5, "xavier");
  int i, cc = -1, bxc = -1;

  s->hs_connect_count = 3;                      /* as the holder's cc= left it */
  nlines = 0;

  assert_int_equal(bounce_setup_local_alias(phone, s), 0);

  assert_int_equal(s->hs_connect_count, 4);
  assert_int_equal(line_count("v3 BX U ACAAB :cc=4"), 1);
  for (i = 0; i < nlines; i++) {
    if (0 == strcmp(lines[i], "v3 BX U ACAAB :cc=4"))
      cc = i;
    else if (0 == strncmp(lines[i], "v3 BX C ", 8))
      bxc = i;
  }
  assert_true(cc >= 0);
  assert_true(bxc > cc);
}

/** The count is told by every server a connection lands on, so it only
 * grows: a lower figure (a copy that missed a connection) changes
 * nothing, a higher one is taken and kept in the record. */
static void the_connection_count_only_grows(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");

  s->hs_connect_count = 5;
  s->hs_dirty = 0;
  deliver_bx(far, "U ACAAB :cc=3");
  assert_int_equal(s->hs_connect_count, 5);
  assert_int_equal(s->hs_dirty, 0);
  deliver_bx(far, "U ACAAB :cc=5");
  assert_int_equal(s->hs_dirty, 0);
  deliver_bx(far, "U ACAAB :cc=7");
  assert_int_equal(s->hs_connect_count, 7);
  assert_int_equal(s->hs_dirty, 1);
}

/** A copy made from another server's BS C starts with the connection
 * that made the session, as the session itself does (bounce_create()):
 * the count is not on that line, and a copy at 0 would tell the holder
 * "1" for the first device that attaches here -- no more than the holder
 * has, so that device would never count. */
static void a_fresh_copy_counts_the_connection_that_made_the_session(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *phone = local_user("phone", 5, "xavier");
  struct AccountSessions *as;
  struct BouncerSession *s;

  deliver_bs(far, "C xavier " SID " AC%062d active %lu 0 0 :", 0,
             (unsigned long)CurrentTime);
  as = bounce_find_by_account("xavier");
  assert_non_null(as);
  s = as->as_sessions;
  assert_non_null(s);
  assert_string_equal(s->hs_sessid, SID);
  assert_int_equal(s->hs_connect_count, 1);

  /* The primary's BS A, then a device of ours: two connections. */
  deliver_bs(far, "A xavier " SID " AAB %lu 0", (unsigned long)CurrentTime);
  assert_ptr_equal(s->hs_client, dave);
  nlines = 0;
  assert_int_equal(bounce_setup_local_alias(phone, s), 0);
  assert_int_equal(s->hs_connect_count, 2);
  assert_int_equal(line_count("v3 BX U ACAAB :cc=2"), 1);
}

/** Where the first line that starts with @a start is in what was sent,
 * -1 if there is none. */
static int line_at(const char *start)
{
  int i;

  for (i = 0; i < nlines; i++)
    if (0 == strncmp(lines[i], start, strlen(start)))
      return i;
  return -1;
}

/** A link's burst says the count of each session it announces.  The line
 * names the session's primary, and a copy made by that very burst does
 * not know its primary yet when an older build's line arrives (BS C, the
 * count, then BS A).  The count is then filed by the session id the
 * primary carries (its N's): a copy must not start again at 1 after every
 * relink -- a device that attaches here would say "2" to a holder that
 * has 12, and never count. */
static void a_bursts_count_reaches_a_copy_made_by_that_burst(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *phone = local_user("phone", 5, "xavier");
  struct AccountSessions *as;
  struct BouncerSession *s;

  client_set_session_id(dave, SID);             /* as its N said */
  deliver_bs(far, "C xavier " SID " AC%062d active %lu 0 0 :", 0,
             (unsigned long)CurrentTime);
  as = bounce_find_by_account("xavier");
  assert_non_null(as);
  s = as->as_sessions;
  assert_non_null(s);
  assert_null(s->hs_client);

  deliver_bx(far, "U ACAAB :cc=12");
  assert_int_equal(s->hs_connect_count, 12);

  deliver_bs(far, "A xavier " SID " AAB %lu 0", (unsigned long)CurrentTime);
  assert_ptr_equal(s->hs_client, dave);
  nlines = 0;
  assert_int_equal(bounce_setup_local_alias(phone, s), 0);
  assert_int_equal(s->hs_connect_count, 13);
  assert_int_equal(line_count("v3 BX U ACAAB :cc=13"), 1);
}

/** Only the copy the named user's own session id points at, and only
 * while that copy names no primary: a user of another session, a user
 * with no session id, a copy bound to another Keycloak user and a copy
 * whose primary is somebody else are all left alone. */
static void a_count_for_an_unknown_primary_goes_by_its_session_id_alone(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *erin = remote_user("erin", far, "ACAAC", "xavier");
  struct AccountSessions *as;
  struct BouncerSession *s;

  deliver_bs(far, "C xavier " SID " AC%062d active %lu 0 0 :", 0,
             (unsigned long)CurrentTime);
  as = bounce_find_by_account("xavier");
  assert_non_null(as);
  s = as->as_sessions;
  assert_non_null(s);

  client_set_session_id(dave, "");              /* in no session */
  deliver_bx(far, "U ACAAB :cc=12");
  assert_int_equal(s->hs_connect_count, 1);

  client_set_session_id(dave, "0193a5b7c2d17e4f8a6b3d");   /* another one */
  deliver_bx(far, "U ACAAB :cc=12");
  assert_int_equal(s->hs_connect_count, 1);

  /* The same id under another Keycloak user: a session kept apart. */
  client_set_session_id(dave, SID);
  ircd_strncpy(s->hs_kc_id, KC_X, sizeof(s->hs_kc_id));
  ircd_strncpy(cli_user(dave)->kc_id, KC_Y, sizeof(cli_user(dave)->kc_id));
  deliver_bx(far, "U ACAAB :cc=12");
  assert_int_equal(s->hs_connect_count, 1);

  /* The copy has a primary, and it is not the user the line names. */
  ircd_strncpy(cli_user(dave)->kc_id, KC_X, sizeof(cli_user(dave)->kc_id));
  s->hs_client = erin;
  deliver_bx(far, "U ACAAB :cc=12");
  assert_int_equal(s->hs_connect_count, 1);
  deliver_bx(far, "U ACAAC :cc=5");             /* through its primary: taken */
  assert_int_equal(s->hs_connect_count, 5);

  /* The primary unknown again, the user its session's: taken. */
  s->hs_client = NULL;
  deliver_bx(far, "U ACAAB :cc=12");
  assert_int_equal(s->hs_connect_count, 12);
}

/** Our own announcement of a session says the count and the active time
 * after the BS A that names its primary, as it says the Keycloak id: the
 * receiver's copy has just learned its primary from that line. */
static void an_announcement_says_the_count_after_the_primary(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  char cc[64], ta[64];

  s->hs_connect_count = 7;
  s->hs_total_active = 86400;
  nlines = 0;

  bounce_announce_session_to(s, far, 1);

  ircd_snprintf(0, cc, sizeof(cc), "one:leaf.test BX U %s :cc=7", numeric_of(dave));
  /* ... with the start of the stretch its primary is attached for: only
   * this server knows it. */
  ircd_snprintf(0, ta, sizeof(ta), "one:leaf.test BX U %s :ta=86400 %lu",
                numeric_of(dave), (unsigned long)s->hs_attach_time);
  assert_true(s->hs_attach_time > 0);
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
  assert_true(line_at("one:leaf.test BS A xavier ") >= 0);
  assert_true(line_at(cc) > line_at("one:leaf.test BS A xavier "));
  assert_true(line_at(ta) > line_at("one:leaf.test BS A xavier "));
}

/** The same order when the session is announced again outside a burst
 * while it is held: BS C, the BS D that names the ghost, then the count
 * and the active time. */
static void a_held_sessions_announcement_says_the_count_after_its_bs_d(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  char cc[64], ta[64];

  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_connect_count = 7;
  s->hs_total_active = 86400;
  nlines = 0;

  bounce_announce_session_to(s, far, 0);

  ircd_snprintf(0, cc, sizeof(cc), "one:leaf.test BX U %s :cc=7", numeric_of(ghost));
  /* A held session has no stretch open, and its server says so. */
  ircd_snprintf(0, ta, sizeof(ta), "one:leaf.test BX U %s :ta=86400 0", numeric_of(ghost));
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
  assert_true(line_at("one:leaf.test BS D xavier ") >= 0);
  assert_true(line_at("one:leaf.test BS A xavier ") < 0);
  assert_true(line_at(cc) > line_at("one:leaf.test BS D xavier "));
  assert_true(line_at(ta) > line_at("one:leaf.test BS D xavier "));
}

/** The count stops at its ceiling: one more connection never wraps it to
 * a session that looks as if nobody had ever connected. */
static void the_connection_count_stops_at_its_ceiling(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("phone", 5, "xavier");
  char cc[64];

  s->hs_connect_count = UINT_MAX;               /* as a peer stated it */
  nlines = 0;

  assert_int_equal(bounce_setup_local_alias(phone, s), 0);

  assert_true(s->hs_connect_count == UINT_MAX);
  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U ACAAB :cc=%u", UINT_MAX);
  assert_int_equal(line_count(cc), 1);
}

/** A login that takes over a session of its account while it registers
 * (bounce_attach() from registration) has no numeric yet: nothing can be
 * said about it then.  Its count goes out with the BS A registration
 * sends once the user is introduced -- as every BS A of a primary of ours
 * is followed by the session's count -- and exactly once. */
static void a_registering_attach_says_the_count_with_its_bs_a(void **state)
{
  struct BouncerSession *s = unnamed_record();
  struct Client *dave = unnumbered_user("dave", 4, "xavier");
  char cc[64];

  s->hs_connect_count = 1;                      /* the one that made it */
  nlines = 0;
  assert_int_equal(bounce_attach(s, dave, 0), 0);
  assert_int_equal(s->hs_connect_count, 2);
  assert_int_equal(lines_with(":cc="), 0);      /* no numeric to name */

  assert_true(SetLocalNumNick(dave));           /* register_user(): the N */
  nlines = 0;
  bounce_broadcast(s, 'A', cli_yxx(dave));
  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=2", numeric_of(dave));
  assert_int_equal(line_count(cc), 1);
  assert_true(line_at(cc) > line_at("v3 BS A xavier "));
}

/** A resume by a client that is on the network already says the count
 * once, behind its BS A. */
static void a_resume_says_the_count_once(void **state)
{
  struct BouncerSession *s = unnamed_record();
  struct Client *dave = local_user("dave", 4, "xavier");
  char cc[64];

  s->hs_connect_count = 1;                      /* the one that made it */
  nlines = 0;
  assert_int_equal(bounce_attach(s, dave, 1), 0);
  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=2", numeric_of(dave));
  assert_int_equal(lines_with(":cc="), 1);
  assert_int_equal(line_count(cc), 1);
  assert_true(line_at(cc) > line_at("v3 BS A xavier "));
}

/** What BOUNCER INFO shows for an attached session is the hold it would
 * get if its primary dropped now: the time attached so far counts (an
 * hour per full day), not only the stretches a hold has closed.  And the
 * hold it then gets is that figure. */
static void the_hold_shown_counts_the_time_attached_so_far(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  time_t at_start, shown;

  max_hold = 14 * 86400;
  at_start = bounce_compute_hold_time_ext(s);
  assert_int_equal(at_start, 3600 + 3600 / 4);

  CurrentTime += 3 * 86400 + 100;               /* attached all the while */
  shown = bounce_compute_hold_time_ext(s);
  assert_int_equal(shown - at_start, 3 * 3600);

  /* The primary drops: the hold armed is the one that was shown. */
  bounce_accrue_active(s);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  assert_int_equal(bounce_hold_remaining(s), shown);
  assert_int_equal(bounce_compute_hold_time_ext(s), shown);
}

/** Another server's copy has no stretch of its own to add: it shows the
 * active time it was told. */
static void a_copy_shows_the_active_time_it_was_told(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  time_t at_start;

  max_hold = 14 * 86400;
  s->hs_connect_count = 1;
  at_start = bounce_compute_hold_time_ext(s);
  CurrentTime += 3 * 86400 + 100;
  assert_int_equal(bounce_compute_hold_time_ext(s), at_start);
  deliver_bx(far, "U ACAAB :ta=%lu", (unsigned long)(2 * 86400));
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 2 * 3600);
}

/* ------------------------------------------------------------------ */
/* The hold's inputs, restated where a copy starts following a primary */
/* ------------------------------------------------------------------ */

/** The position of the first line that is exactly @a exact, or -1. */
static int line_is_at(const char *exact)
{
  int i;

  for (i = 0; i < nlines; i++)
    if (0 == strcmp(lines[i], exact))
      return i;
  return -1;
}

/** The primary's own server states when its primary's socket attached
 * (the second word of ta=): another server's copy then shows the hold
 * the primary's server shows, and the figure grows with the days
 * attached.  The start is only shown: it is never added to the closed
 * total, and this server opens no stretch of its own from it. */
static void a_copy_shows_the_stretch_the_primarys_server_stated(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  time_t at_start;
  char line[96];

  max_hold = 14 * 86400;
  s->hs_connect_count = 1;
  at_start = bounce_compute_hold_time_ext(s);
  ircd_snprintf(0, line, sizeof(line), "v3 BX U ACAAB :ta=172800 %lu",
                (unsigned long)(CurrentTime - 3 * 86400 - 100));

  deliver_bx(far, "U ACAAB :ta=172800 %lu",
             (unsigned long)(CurrentTime - 3 * 86400 - 100));

  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 5 * 3600);
  /* /CHECK's "Active time" is the same figure, to the second. */
  assert_int_equal(bounce_active_time_shown(s), 5 * 86400 + 100);
  CurrentTime += 86400;
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 6 * 3600);
  assert_int_equal(bounce_active_time_shown(s), 6 * 86400 + 100);
  /* Both words go on to the servers behind us. */
  assert_int_equal(line_count(line), 1);

  /* Shown only. */
  assert_int_equal(s->hs_total_active, 2 * 86400);
  assert_int_equal(s->hs_attach_time, 0);
  bounce_accrue_active(s);                      /* should this server hold it */
  assert_int_equal(s->hs_total_active, 2 * 86400);

  /* A held session has no stretch open, whatever was stated. */
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 2 * 3600);
  assert_int_equal(bounce_active_time_shown(s), 2 * 86400);
}

/** Only the primary's own server knows when its socket attached: the
 * second word from any other server is not taken (its first word is, as
 * before), and what the primary's server says replaces what was kept --
 * a 0 (the session is held) and an older build's one-word line alike
 * leave no stretch open. */
static void a_start_is_taken_only_from_the_primarys_own_server(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *third = server_link("third.test", "AD]]]");
  unsigned long since = (unsigned long)(CurrentTime - 5 * 86400);
  time_t at_start;

  max_hold = 14 * 86400;
  s->hs_connect_count = 1;
  at_start = bounce_compute_hold_time_ext(s);

  deliver_bx(third, "U ACAAB :ta=86400 %lu", since);
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 3600);   /* the total alone */

  deliver_bx(far, "U ACAAB :ta=86400 %lu", since);
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 6 * 3600);
  deliver_bx(third, "U ACAAB :ta=86400 0");     /* nor its to take back */
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 6 * 3600);
  deliver_bx(third, "U ACAAB :ta=86400");
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 6 * 3600);

  deliver_bx(far, "U ACAAB :ta=86400 0");
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 3600);
  deliver_bx(far, "U ACAAB :ta=86400 %lu", since);
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 6 * 3600);
  deliver_bx(far, "U ACAAB :ta=86400");         /* an older build's line */
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 3600);
}

/** A start is about the primary it was stated for: once the record's
 * primary is another client the old start counts for nothing, until the
 * new primary's server states its own. */
static void a_start_stated_for_an_earlier_primary_is_not_shown(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *erin = remote_user("erin", far, "ACAAC", "xavier");
  time_t at_start;

  max_hold = 14 * 86400;
  s->hs_connect_count = 1;
  at_start = bounce_compute_hold_time_ext(s);
  deliver_bx(far, "U ACAAB :ta=0 %lu", (unsigned long)(CurrentTime - 2 * 86400));
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 2 * 3600);

  client_set_session_id(erin, s->hs_sessid);
  assert_true(bounce_hs_client_assign_checked(s, erin, "a promotion"));
  assert_int_equal(bounce_compute_hold_time_ext(s), at_start);

  deliver_bx(far, "U ACAAC :ta=0 %lu", (unsigned long)(CurrentTime - 86400));
  assert_int_equal(bounce_compute_hold_time_ext(s) - at_start, 3600);
}

/** A session announced by a server that is not its primary's carries no
 * start: that server does not know one. */
static void an_announcement_of_another_servers_primary_states_no_start(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *third = server_link("third.test", "AD]]]");

  s->hs_connect_count = 7;
  s->hs_total_active = 86400;
  deliver_bx(far, "U ACAAB :ta=86400 %lu", (unsigned long)(CurrentTime - 86400));
  nlines = 0;

  bounce_announce_session_to(s, third, 1);

  assert_int_equal(line_count("one:third.test BX U ACAAB :cc=7"), 1);
  assert_int_equal(line_count("one:third.test BX U ACAAB :ta=86400"), 1);
}

/** Every BS A of a primary of ours (a create, an attach, a revive) opens
 * a stretch: the count and the attached time with its start follow the
 * BS A, so every copy shows the hold this server shows from then on. */
static void a_bs_a_of_our_primary_states_the_holds_inputs(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  char cc[64], ta[96];

  s->hs_connect_count = 3;
  s->hs_total_active = 86400;
  CurrentTime += 50;
  s->hs_attach_time = CurrentTime;              /* as an attach leaves it */
  nlines = 0;

  bounce_broadcast(s, 'A', cli_yxx(dave));

  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=3", numeric_of(dave));
  ircd_snprintf(0, ta, sizeof(ta), "v3 BX U %s :ta=86400 %lu",
                numeric_of(dave), (unsigned long)CurrentTime);
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
  assert_true(line_at("v3 BS A xavier ") >= 0);
  assert_true(line_is_at(cc) > line_at("v3 BS A xavier "));
  assert_true(line_is_at(ta) > line_is_at(cc));
}

/** The BS A this server sends one link outside a burst (our live primary
 * against that server's held copy, which yields to it) is a BS A of a
 * primary of ours like any other: the figures follow it, so the copy
 * that yields takes ours while it states its own. */
static void a_bs_a_to_one_link_is_followed_by_the_figures_too(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  char cc[64], ta[96];

  s->hs_connect_count = 3;
  s->hs_total_active = 86400;
  nlines = 0;

  bounce_send_primary_bsa(s, far);

  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=3", numeric_of(dave));
  ircd_snprintf(0, ta, sizeof(ta), "v3 BX U %s :ta=86400 %lu",
                numeric_of(dave), (unsigned long)s->hs_attach_time);
  assert_true(line_at("one:leaf.test BS A xavier ") >= 0);
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
  assert_true(line_is_at(cc) > line_at("one:leaf.test BS A xavier "));
}

/** A hold closes the stretch its primary was attached and says both
 * figures, the attached time with no stretch open: the server that holds
 * the session next arms its hold from them. */
static void a_hold_says_the_count_and_the_closed_total(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  char cc[64], ta[96];

  s->hs_connect_count = 3;
  CurrentTime += 2 * 86400 + 7;
  session_stubs_allow = 1;
  nlines = 0;

  assert_int_equal(bounce_hold_session(dave, s, "Ping timeout", 0), 0);

  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=3", numeric_of(dave));
  ircd_snprintf(0, ta, sizeof(ta), "v3 BX U %s :ta=172807 0", numeric_of(dave));
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
  /* Behind the BS D: a copy that names no primary, or another client,
   * takes the ghost from that line, and only then finds it for these. */
  assert_true(line_at("v3 BS D xavier ") >= 0);
  assert_true(line_is_at(cc) > line_at("v3 BS D xavier "));
  assert_true(line_is_at(ta) > line_at("v3 BS D xavier "));
}

/** A promotion to a device on another server: the promoting server closes
 * its primary's stretch and says the count and the closed total under
 * the new primary, behind the BX P that makes the copies name it -- one
 * word, since the stretch that opens is the new primary's server's to
 * state. */
static void a_promotion_says_both_figures_under_the_new_primary(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *phone = remote_user("phone", far, "ACAAC", "xavier");

  make_device(s, phone, dave);
  s->hs_connect_count = 4;
  CurrentTime += 86400 + 5;
  session_stubs_allow = 1;
  nlines = 0;

  assert_int_equal(bounce_promote_alias(s, 0), 0);

  assert_ptr_equal(s->hs_client, phone);
  assert_int_equal(line_count("v3 BX U ACAAC :cc=4"), 1);
  assert_int_equal(line_count("v3 BX U ACAAC :ta=86405"), 1);
  assert_true(line_at("all BX P ") >= 0);
  assert_true(line_is_at("v3 BX U ACAAC :cc=4") > line_at("all BX P "));
  assert_true(line_is_at("v3 BX U ACAAC :ta=86405") > line_at("all BX P "));
}

/** A promotion in place of another server's primary (that primary left,
 * its server split away): dave, on far, holds #chan with what a swap held
 * back from far's side; @a dev, a device of his session, is an alias
 * member of it and is promoted.  What its membership took of the marks. */
static unsigned int marks_after_promoting(struct Client *dave,
                                          struct BouncerSession *s,
                                          struct Client *dev)
{
  static struct Membership held, device;

  make_device(s, dev, dave);
  memset(&held, 0, sizeof(held));
  held.user = dave;
  held.channel = chan;
  held.status = CHFL_CHANOP | CHFL_UNTOLD | CHFL_UNTOLD_JUDGED;
  memset(&device, 0, sizeof(device));
  device.user = dev;
  device.channel = chan;
  device.status = CHFL_ALIAS;
  cli_user(dev)->channel = &device;
  stub_member_of = dave;
  stub_member_found = &held;
  session_stubs_allow = 1;

  assert_int_equal(bounce_promote_alias(s, 0), 0);

  assert_ptr_equal(s->hs_client, dev);
  assert_false(device.status & CHFL_ALIAS);
  cli_user(dev)->channel = NULL;
  return device.status & CHFL_UNTOLD_MARKS;
}

/** The marks say which link was not told the channel: far, the link the
 * old primary is behind.  A device of ours takes them only while a relay
 * ask or a swap's record stands for the old primary (it records the link;
 * its settle says it as our own client's, swap_kick_cmocka); with neither
 * (a swap held back by our own burst alone, which names the new primary
 * when it goes out) nothing could say it, and none are taken. */
static void our_promoted_device_takes_the_marks_only_for_an_ask(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *phone = local_user("phone", 5, "xavier");

  assert_int_equal(marks_after_promoting(dave, s, phone), 0);
}

static void our_promoted_device_takes_the_marks_of_an_ask(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *phone = local_user("phone", 5, "xavier");

  bounce_relay_ask_begin(far, dave, phone);
  assert_int_equal(marks_after_promoting(dave, s, phone),
                   CHFL_UNTOLD | CHFL_UNTOLD_JUDGED);
}

/** A device behind the same link: far's side is still the one not told. */
static void a_promoted_device_behind_the_same_link_takes_the_marks(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *laptop = remote_user("laptop", far, "ACAAC", "xavier");

  assert_int_equal(marks_after_promoting(dave, s, laptop),
                   CHFL_UNTOLD | CHFL_UNTOLD_JUDGED);
}

/** A device behind another link, with no ask or record: its side was told
 * under the swap, and the marks would make its own link's settle take it
 * for the one not told (and kick it everywhere but there).  None are
 * taken. */
static void a_promoted_device_behind_another_link_takes_no_marks(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *third = server_link("third.test", "AE]]]");
  struct Client *tablet = remote_user("tablet", third, "AEAAB", "xavier");

  assert_int_equal(marks_after_promoting(dave, s, tablet), 0);
}

/** A swap with no ask that held #chan back from far's side, still
 * bursting, recorded the link (relay_ask_record_swap()): our promoted
 * device takes the marks, and the record, now naming it, says the channel
 * to far as its own at that side's end of burst (swap_kick_cmocka). */
static void our_promoted_device_takes_the_marks_of_a_swap_record(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *phone = local_user("phone", 5, "xavier");

  relay_ask_record_swap(far, dave, phone);
  assert_int_equal(marks_after_promoting(dave, s, phone),
                   CHFL_UNTOLD | CHFL_UNTOLD_JUDGED);
}

/** ... and a device behind another link: the record names far, not the
 * device's own link, so the marks say what they said. */
static void a_promoted_device_behind_another_link_takes_the_marks_of_a_swap_record(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *phone = local_user("phone", 5, "xavier");
  struct Client *third = server_link("third.test", "AE]]]");
  struct Client *tablet = remote_user("tablet", third, "AEAAB", "xavier");

  relay_ask_record_swap(far, dave, phone);
  assert_int_equal(marks_after_promoting(dave, s, tablet),
                   CHFL_UNTOLD | CHFL_UNTOLD_JUDGED);
}

/** A stored snapshot that holds marks (a record written by an earlier
 * build) gives a promoted device none: the promotion restores the
 * snapshot's modes, never its marks. */
static void a_stored_snapshot_gives_no_marks(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  struct Client *phone = local_user("phone", 5, "xavier");

  ircd_strncpy(s->hs_channels[0].name, chan->chname, CHANNELLEN + 1);
  s->hs_channels[0].modes = CHFL_CHANOP | CHFL_UNTOLD | CHFL_UNTOLD_JUDGED;
  s->hs_chancount = 1;
  assert_int_equal(marks_after_promoting(dave, s, phone), 0);
}

/** A snapshot of our primary's channels (a hold's, a persist's) keeps no
 * swap marks: they say which link was not told, which only the live
 * membership and its ask can say; a later promotion restores the snapshot
 * into a device's membership, and they would outlive the ask there. */
static void a_snapshot_keeps_no_marks(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  static struct Membership held;

  memset(&held, 0, sizeof(held));
  held.user = dave;
  held.channel = chan;
  held.status = CHFL_CHANOP | CHFL_UNTOLD | CHFL_UNTOLD_JUDGED;
  cli_user(dave)->channel = &held;

  bounce_snapshot_channels(s, dave);

  cli_user(dave)->channel = NULL;
  assert_int_equal(s->hs_chancount, 1);
  assert_int_equal(s->hs_channels[0].modes, CHFL_CHANOP);
}

/** A promotion to a device of ours opens the new stretch here, and this
 * server states it. */
static void a_promotion_to_our_own_device_states_the_new_stretch(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *phone = local_user("phone", 5, "xavier");
  char cc[64], ta[96];

  make_device(s, phone, dave);
  s->hs_connect_count = 4;
  CurrentTime += 86400 + 5;
  session_stubs_allow = 1;
  nlines = 0;

  assert_int_equal(bounce_promote_alias(s, 0), 0);

  assert_ptr_equal(s->hs_client, phone);
  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=4", numeric_of(phone));
  ircd_snprintf(0, ta, sizeof(ta), "v3 BX U %s :ta=86405 %lu",
                numeric_of(phone), (unsigned long)CurrentTime);
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
}

/** A BX P that makes a connection of ours the primary: the stretch opens
 * here, and only this server can say so.  Behind the forwarded BX P, as
 * the primary's clock is. */
static void a_bx_p_to_our_device_states_the_stretch_it_opens(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("phone", 5, "xavier");
  char cc[64], ta[96];

  make_device(s, phone, dave);
  s->hs_connect_count = 4;
  s->hs_total_active = 86400;
  session_stubs_allow = 1;
  nlines = 0;

  deliver_bx(far, "P ACAAB %s " SID " dave", numeric_of(phone));

  assert_ptr_equal(s->hs_client, phone);
  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=4", numeric_of(phone));
  ircd_snprintf(0, ta, sizeof(ta), "v3 BX U %s :ta=86400 %lu",
                numeric_of(phone), (unsigned long)CurrentTime);
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
  assert_true(line_at("all BX P ACAAB ") >= 0);
  assert_true(line_is_at(cc) > line_at("all BX P ACAAB "));
  assert_true(line_is_at(ta) > line_at("all BX P ACAAB "));
}

/** A device of another server is filed under our primary (an attach, a
 * re-file, a face a split-merge demoted): this server says the session's
 * figures once more, with the start of the stretch its primary has been
 * attached -- the device's server, whose copy heard nothing since the
 * last hold or burst, shows the hold this one shows -- beside the
 * primary's clock, which it said there already. */
static void a_device_filed_from_elsewhere_is_answered_with_the_figures(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *phone = remote_user("phone", far, "ACAAC", "xavier");
  char cc[64], ta[96], la[96];

  make_device(s, phone, dave);
  s->hs_connect_count = 7;
  s->hs_total_active = 86400;
  ircd_snprintf(0, cc, sizeof(cc), "v3 BX U %s :cc=7", numeric_of(dave));
  ircd_snprintf(0, ta, sizeof(ta), "v3 BX U %s :ta=86400 %lu",
                numeric_of(dave), (unsigned long)s->hs_attach_time);
  ircd_snprintf(0, la, sizeof(la), "v3 BX U %s :la=%lu", numeric_of(dave),
                (unsigned long)s->hs_last_active);
  CurrentTime += 500;
  nlines = 0;

  bounce_device_filed_restate(s, dave);

  assert_int_equal(line_count(la), 1);
  assert_int_equal(line_count(cc), 1);
  assert_int_equal(line_count(ta), 1);
}

/** The same filing on a server that is not the primary's says nothing:
 * the figures and the clock are the primary's server's to restate. */
static void a_device_filed_under_another_servers_primary_says_nothing(void **state)
{
  struct Client *dave;
  struct BouncerSession *s = copy_of_daves_session(&dave, "");
  struct Client *phone = local_user("phone", 5, "xavier");

  make_device(s, phone, dave);
  s->hs_connect_count = 7;
  nlines = 0;

  bounce_device_filed_restate(s, dave);

  assert_int_equal(nlines, 0);
}

/** After a split in which both sides kept a primary, the side whose
 * primary becomes a device of the other's says its own figures under
 * the primary that stays: each side counted on its own meanwhile, and
 * the larger of each survives.  One word of attached time: the stretch
 * that is open is that primary's server's to state. */
static void a_demote_says_this_sides_figures_under_the_new_primary(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *peer = remote_user("dave", far, "ACAAB", "xavier");

  SetIRCv3Aware(far);                           /* a fork server */
  client_set_session_id(peer, s->hs_sessid);
  s->hs_connect_count = 6;
  CurrentTime += 86400 + 3;
  session_stubs_allow = 1;
  nlines = 0;

  assert_int_equal(bounce_demote_live_primary_to_alias(dave, peer, s, NULL), 0);
  assert_int_equal(bounce_finish_live_primary_demote(dave, peer, s, 0, NULL), 0);

  assert_ptr_equal(s->hs_client, peer);
  assert_true(IsBouncerAlias(dave));
  assert_int_equal(line_count("v3 BX U ACAAB :cc=6"), 1);
  assert_int_equal(line_count("v3 BX U ACAAB :ta=86403"), 1);
}

/** Our primary, which a swap's record names (a handover gave it what an
 * earlier swap held back from far's side), is demoted in its turn: it is
 * no primary any more, so its own memberships keep no marks and no record
 * names it.  What its channels still need is the new demote's to say (a
 * swap tells every other link at once, and records its own); left as
 * they were, a settle of far would say a device's membership as a
 * primary's. */
static void a_demote_drops_the_marks_and_the_record_that_name_our_primary(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *peer = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *phone = local_user("phone", 5, "xavier");
  static struct Membership ours, theirs;

  SetIRCv3Aware(far);
  client_set_session_id(peer, s->hs_sessid);
  memset(&ours, 0, sizeof(ours));
  ours.user = dave;
  ours.channel = chan;
  ours.status = CHFL_CHANOP | CHFL_UNTOLD | CHFL_UNTOLD_JUDGED;
  cli_user(dave)->channel = &ours;
  memset(&theirs, 0, sizeof(theirs));
  theirs.user = peer;
  theirs.channel = chan;
  stub_member_of = peer;                  /* the new primary is a member */
  stub_member_found = &theirs;
  relay_ask_record_swap(far, dave, phone);
  assert_non_null(relay_asks);
  session_stubs_allow = 1;

  assert_int_equal(bounce_demote_live_primary_to_alias(dave, peer, s, NULL), 0);

  assert_true(ours.status & CHFL_ALIAS);
  assert_int_equal(ours.status & CHFL_UNTOLD_MARKS, 0);
  assert_null(relay_asks);
  cli_user(dave)->channel = NULL;
}

/** ... but an ask whose PING is out keeps its place for the PONG (PONGs
 * are matched oldest first): it names nobody from then on. */
static void a_demote_leaves_an_asked_record_naming_nobody(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *peer = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *phone = local_user("phone", 5, "xavier");

  SetIRCv3Aware(far);
  client_set_session_id(peer, s->hs_sessid);
  relay_ask_record_swap(far, dave, phone);
  assert_non_null(relay_asks);
  relay_asks->asked = 1;
  session_stubs_allow = 1;

  assert_int_equal(bounce_demote_live_primary_to_alias(dave, peer, s, NULL), 0);

  assert_non_null(relay_asks);
  assert_true(relay_asks->asked);
  assert_null(relay_ask_kept_by(dave));
}

/** Our held copy of a session yields to another server's live primary:
 * this server states its own figures under that primary, so the larger
 * of each survives on every server -- but only once the line that made
 * the other servers' copies name that primary has gone on to them, which
 * the handler does after the yield.  One word: the stretch is that
 * server's to state. */
static void a_held_copy_that_yields_states_its_own_figures(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  struct Client *peer = remote_user("dave", far, "ACAAB", "xavier");

  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_attach_time = 0;
  s->hs_connect_count = 9;
  s->hs_total_active = 3 * 86400;
  client_set_session_id(peer, s->hs_sessid);
  session_stubs_allow = 1;
  nlines = 0;

  assert_int_equal(bounce_held_copy_yields(s, peer, far, far, "BS A"), 1);

  assert_ptr_equal(s->hs_client, peer);
  assert_int_equal(lines_with(":cc="), 0);      /* not before the forward */
  assert_int_equal(lines_with(":ta="), 0);
  bounce_say_owed_hold_inputs();
  assert_int_equal(line_count("v3 BX U ACAAB :cc=9"), 1);
  assert_int_equal(line_count("v3 BX U ACAAB :ta=259200"), 1);

  nlines = 0;                                   /* said once */
  bounce_say_owed_hold_inputs();
  assert_int_equal(lines_with(":cc="), 0);
  assert_int_equal(lines_with(":ta="), 0);
}

/** Two records of one account become one at a yield (our held session
 * joins the record of the incoming primary's id): the record that stays
 * keeps the larger count and the larger attached time of the two, and
 * says them. */
static void merged_records_keep_the_larger_figures(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  struct Client *peer = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *other;

  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_attach_time = 0;
  s->hs_connect_count = 9;
  s->hs_total_active = 86400;
  other = replica_of(peer, "peers-session-id");
  other->hs_client = NULL;                      /* its BS A is still to come */
  other->hs_connect_count = 2;
  other->hs_total_active = 3 * 86400;
  session_stubs_allow = 1;
  nlines = 0;

  assert_int_equal(bounce_yield_held_ghost(s, ghost, peer, far,
                                           "peers-session-id"), 0);

  assert_ptr_equal(other->hs_client, peer);
  assert_int_equal(other->hs_connect_count, 9);
  assert_int_equal(other->hs_total_active, 3 * 86400);
  bounce_say_owed_hold_inputs();
  assert_int_equal(line_count("v3 BX U ACAAB :cc=9"), 1);
  assert_int_equal(line_count("v3 BX U ACAAB :ta=259200"), 1);
}

/** An N whose modes say nothing of the host its client shows. */
static const struct bounce_n_hiding no_hiding;

/** The N a rebind is caused by, as its handler gets it: n_parv[1] the
 * nick .. n_parv[n_parc - 1] the realname. */
static char n_text[LINELEN];
static char *n_parv[MAXPARA + 2];
static int n_parc;

/** Make that N from what follows its token. */
static void an_n(const char *fmt, ...)
{
  char *line = n_text;
  va_list vl;

  va_start(vl, fmt);
  vsnprintf(n_text, sizeof(n_text), fmt, vl);
  va_end(vl);
  n_parc = 1;
  n_parv[0] = "AC";
  while (*line && n_parc <= MAXPARA) {
    while (*line == ' ')
      line++;
    if (!*line)
      break;
    if (*line == ':') {
      n_parv[n_parc++] = line + 1;
      break;
    }
    n_parv[n_parc++] = line;
    while (*line && *line != ' ')
      line++;
    if (*line)
      *line++ = '\0';
  }
  n_parv[n_parc] = NULL;
}

/** Our held ghost becomes the client another server introduced in its
 * session (the same session under the same nick: a rebind).  Our copy
 * follows that server's primary from here on, as after a yield, so this
 * server states its own figures under it, once the handler is done: the
 * stretch our primary closed when it was held is known only here. */
static void a_rebound_ghost_states_its_own_figures(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  struct irc_in_addr ip;

  memset(&ip, 0, sizeof ip);
  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_attach_time = 0;
  s->hs_connect_count = 9;
  s->hs_total_active = 3 * 86400;
  session_stubs_allow = 1;
  nlines = 0;

  an_n("dave 1 1794500000 dave host.test AAAAAA ACAAB :Dave");
  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), 0);

  assert_ptr_equal(s->hs_client, ghost);
  assert_int_equal(s->hs_state, BOUNCE_ACTIVE);
  assert_int_equal(lines_with(":cc="), 0);      /* not inside the handler */
  assert_int_equal(lines_with(":ta="), 0);
  bounce_say_owed_hold_inputs();
  assert_int_equal(line_count("v3 BX U ACAAB :cc=9"), 1);
  assert_int_equal(line_count("v3 BX U ACAAB :ta=259200"), 1);
}

/** The same when the introduced client is that server's held ghost of
 * the session: our record becomes a copy of a session held there, and
 * that server arms its hold from the larger figures. */
static void a_ghost_rebound_to_a_held_one_states_its_figures_too(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  struct irc_in_addr ip;

  memset(&ip, 0, sizeof ip);
  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_attach_time = 0;
  s->hs_connect_count = 9;
  s->hs_total_active = 3 * 86400;
  session_stubs_allow = 1;
  nlines = 0;

  an_n("dave 1 1794500000 dave host.test AAAAAA ACAAB :Dave");
  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 1, n_parc, n_parv), 0);

  assert_ptr_equal(s->hs_client, ghost);
  assert_int_equal(s->hs_state, BOUNCE_HOLDING);
  bounce_say_owed_hold_inputs();
  assert_int_equal(line_count("v3 BX U ACAAB :cc=9"), 1);
  assert_int_equal(line_count("v3 BX U ACAAB :ta=259200"), 1);
}

/** The lines that name @a part, the rebind's own line to the fork
 * servers set aside: that one carries the N as it arrived, real host and
 * all, as an N between servers does, and no user is sent it. */
static int shown_to_users(const char *part)
{
  int i, n = 0;

  for (i = 0; i < nlines; i++)
    if (strstr(lines[i], part)
        && 0 != strncmp(lines[i], "v3 BX B ", strlen("v3 BX B ")))
      n++;
  return n;
}

/** A held ghost of ours in #room, showing @a user\@@a shown, its real
 * host @a real, about to meet the client another server introduced in its
 * session.  The room's ban and exception verdicts for it are cached. */
static struct Client *ghost_with_face(const char *user, const char *shown,
                                      const char *real)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);

  ircd_strncpy(cli_username(ghost), user, USERLEN + 1);
  ircd_strncpy(cli_user(ghost)->username, user, USERLEN + 1);
  ircd_strncpy(cli_user(ghost)->host, shown, HOSTLEN + 1);
  ircd_strncpy(cli_user(ghost)->realhost, real, HOSTLEN + 1);
  join_room(ghost);
  SetBanValid(&chan_member);
  SetBanValidNick(&chan_member);
  SetBanValidQuiet(&chan_member);
  SetExceptValid(&chan_member);
  SetExceptValidNick(&chan_member);
  SetExceptValidQuiet(&chan_member);
  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  session_stubs_allow = 1;
  chghost_on = 1;
  nlines = 0;
  return ghost;
}

/** The rebind: our ghost becomes the client an N of @a user\@@a host
 * introduced in its session, the N's modes saying @a hiding of the host
 * it shows. */
static void rebind_with(struct Client *ghost, const char *user,
                        const char *host,
                        const struct bounce_n_hiding *hiding)
{
  struct irc_in_addr ip;

  char modes[8] = "+", args[4 * (HOSTLEN + 2)] = "";
  size_t m = 1;

  /* The N's mode string and its arguments, as the client's server would
   * have written them for what @a hiding says. */
  if (hiding->hidden)
    modes[m++] = 'x';
  if (hiding->sethost) {
    modes[m++] = 'h';
    snprintf(args + strlen(args), sizeof(args) - strlen(args), " %s",
             hiding->sethost);
  }
  if (hiding->fakehost) {
    modes[m++] = 'f';
    snprintf(args + strlen(args), sizeof(args) - strlen(args), " %s",
             hiding->fakehost);
  }
  if (hiding->cloakhost) {
    modes[m++] = 'C';
    snprintf(args + strlen(args), sizeof(args) - strlen(args), " %s",
             hiding->cloakhost);
  }
  if (hiding->cloakip) {
    modes[m++] = 'c';
    snprintf(args + strlen(args), sizeof(args) - strlen(args), " %s",
             hiding->cloakip);
  }
  modes[m] = '\0';
  if (m > 1)
    an_n("dave 1 1794500000 %s %s %s%s AAAAAA ACAAB :Dave", user, host,
         modes, args);
  else
    an_n("dave 1 1794500000 %s %s AAAAAA ACAAB :Dave", user, host);
  assert_int_equal(bounce_drop_held_ghost(session_of(ghost), ghost, far,
                                          "", 0, n_parc, n_parv), 0);
}

/** The same, the N's modes naming +x when @a hidden and nothing else. */
static void rebind_to(struct Client *ghost, const char *user,
                      const char *host, int hidden)
{
  struct bounce_n_hiding hiding = { 0 };

  hiding.hidden = hidden;
  rebind_with(ghost, user, host, &hiding);
}

/** An N carries the real host of the client it introduces; the host
 * everyone is shown is derived from the client's modes.  A rebound ghost
 * that is hidden keeps the host the hiding rules give it and takes the
 * N's host as its real host only: stored as the shown host too, every
 * user of this server saw the real host of a user every other server
 * hides.  Nobody is told anything: nothing they see changed.  The cached
 * ban verdicts go, since a ban is matched against the real host and the
 * IP too, and both are new. */
static void a_rebound_ghost_keeps_its_hidden_host(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "xavier.users.test",
                                         "old.real.test");

  SetHiddenHost(ghost);
  hidden_rule_host = "xavier.users.test";

  rebind_to(ghost, "~dave", "new.real.test", 1);

  assert_string_equal(cli_user(ghost)->host, "xavier.users.test");
  assert_string_equal(cli_user(ghost)->realhost, "new.real.test");
  assert_true(IsHiddenHost(ghost));
  assert_int_equal(line_starts("mates:"), 0);
  assert_int_equal(shown_to_users("new.real.test"), 0);
  assert_false(IsBanValid(&chan_member));
  assert_false(IsBanValidNick(&chan_member));
  assert_false(IsBanValidQuiet(&chan_member));
  assert_false(IsExceptValid(&chan_member));
  assert_false(IsExceptValidNick(&chan_member));
  assert_false(IsExceptValidQuiet(&chan_member));
}

/** A ghost that showed its real host shows the real host of the client it
 * became, and the users here who see it are told, once, under the
 * user\@host they knew: before, their copy of it stayed stale until
 * their next WHO. */
static void a_rebound_ghost_that_hid_nothing_shows_its_new_host_and_says_so(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "old.real.test",
                                         "old.real.test");

  rebind_to(ghost, "~dave", "new.real.test", 0);

  assert_string_equal(cli_user(ghost)->host, "new.real.test");
  assert_string_equal(cli_user(ghost)->realhost, "new.real.test");
  assert_false(IsHiddenHost(ghost));
  assert_int_equal(line_starts("mates:"), 1);
  assert_int_equal(line_count("mates:dave!~dave@old.real.test CHGH "
                              "~dave new.real.test"), 1);
  assert_false(IsBanValid(&chan_member));
}

/** The client the ghost becomes is hidden on its own server (+x in its
 * N) and the ghost was not: the user hid on the other side while the two
 * were apart.  The ghost is hidden with it, and the one line the users
 * here get goes from the host they knew to the hidden one: the new real
 * host is in no line. */
static void a_hidden_incoming_client_hides_the_rebound_ghost(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "old.real.test",
                                         "old.real.test");

  hidden_rule_host = "xavier.users.test";

  rebind_to(ghost, "~dave", "new.real.test", 1);

  assert_true(IsHiddenHost(ghost));
  assert_string_equal(cli_user(ghost)->host, "xavier.users.test");
  assert_string_equal(cli_user(ghost)->realhost, "new.real.test");
  assert_int_equal(line_starts("mates:"), 1);
  assert_int_equal(line_count("mates:dave!~dave@old.real.test CHGH "
                              "~dave xavier.users.test"), 1);
  assert_int_equal(shown_to_users("new.real.test"), 0);
}

/** A hidden ghost stays hidden when the N names no +x: this server never
 * shows more of a user than it showed before the rebind. */
static void a_hidden_ghost_stays_hidden_when_the_n_is_not(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "xavier.users.test",
                                         "old.real.test");

  SetHiddenHost(ghost);
  hidden_rule_host = "xavier.users.test";

  rebind_to(ghost, "~dave", "new.real.test", 0);

  assert_true(IsHiddenHost(ghost));
  assert_string_equal(cli_user(ghost)->host, "xavier.users.test");
  assert_string_equal(cli_user(ghost)->realhost, "new.real.test");
  assert_int_equal(shown_to_users("new.real.test"), 0);
}

/** The client the ghost becomes has another ident: the users here are
 * told of the new user\@host, under the old one. */
static void a_rebound_ghosts_new_ident_is_told_under_the_old_one(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "xavier.users.test",
                                         "old.real.test");

  SetHiddenHost(ghost);
  hidden_rule_host = "xavier.users.test";

  rebind_to(ghost, "~phone", "new.real.test", 1);

  assert_string_equal(cli_username(ghost), "~phone");
  assert_string_equal(cli_user(ghost)->username, "~phone");
  assert_string_equal(cli_user(ghost)->host, "xavier.users.test");
  assert_int_equal(line_starts("mates:"), 1);
  assert_int_equal(line_count("mates:dave!~dave@xavier.users.test CHGH "
                              "~phone xavier.users.test"), 1);
}

/** A sethost of the form user\@host names the user everyone is shown: the
 * ghost keeps it, whatever ident the N names, and nothing changed for
 * anyone. */
static void a_rebound_ghost_keeps_the_user_its_sethost_names(void **state)
{
  struct Client *ghost = ghost_with_face("staff", "afternet.test",
                                         "old.real.test");

  SetHiddenHost(ghost);
  hidden_rule_host = "afternet.test";
  hidden_rule_user = "staff";

  rebind_to(ghost, "~phone", "new.real.test", 1);

  assert_string_equal(cli_user(ghost)->username, "staff");
  assert_string_equal(cli_user(ghost)->host, "afternet.test");
  assert_string_equal(cli_user(ghost)->realhost, "new.real.test");
  assert_int_equal(line_starts("mates:"), 0);
}

/** A hidden ghost no rule gives a host (a style that hides nothing) shows
 * its real host, as it did: the new one after the rebind. */
static void a_hidden_ghost_no_rule_hides_shows_its_real_host(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "old.real.test",
                                         "old.real.test");

  SetHiddenHost(ghost);

  rebind_to(ghost, "~dave", "new.real.test", 1);

  assert_string_equal(cli_user(ghost)->host, "new.real.test");
  assert_string_equal(cli_user(ghost)->realhost, "new.real.test");
  assert_int_equal(line_count("mates:dave!~dave@old.real.test CHGH "
                              "~dave new.real.test"), 1);
}

/** The N names its client's cloak (+C, +c): the ghost takes it before the
 * rules are asked, as a client the N introduced afresh would have it.  A
 * ghost restored from the store has no cloak of its own, and the rules
 * would compute one from the connection of a client that has none of its
 * own any more: its server's link. */
static void a_rebound_ghost_takes_the_cloak_the_n_names(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "xavier.users.test",
                                         "old.real.test");
  struct bounce_n_hiding n = { 0 };

  SetHiddenHost(ghost);
  hidden_rule_host = "xavier.users.test";
  n.hidden = 1;
  n.cloakhost = "cloak-1A2B.real.test";
  n.cloakip = "1A.2B.3C.IP";

  rebind_with(ghost, "~dave", "new.real.test", &n);

  assert_true(IsCloakHost(ghost));
  assert_true(IsCloakIP(ghost));
  assert_string_equal(cli_user(ghost)->cloakhost, "cloak-1A2B.real.test");
  assert_string_equal(cli_user(ghost)->cloakip, "1A.2B.3C.IP");
  assert_string_equal(rule_saw[2], "cloak-1A2B.real.test");
  assert_string_equal(rule_saw[3], "1A.2B.3C.IP");
}

/** The same for the sethost and the fake host the N names: where the
 * hiding rules name no other host, they are what hides the client. */
static void a_rebound_ghost_takes_the_sethost_and_fake_host_the_n_names(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "old.real.test",
                                         "old.real.test");
  struct bounce_n_hiding n = { 0 };

  hidden_rule_host = "afternet.test";
  hidden_rule_user = "staff";
  n.hidden = 1;
  n.sethost = "staff@afternet.test";
  n.fakehost = "fake.test";

  rebind_with(ghost, "~dave", "new.real.test", &n);

  assert_true(IsSetHost(ghost));
  assert_true(IsFakeHost(ghost));
  assert_string_equal(cli_user(ghost)->sethost, "staff@afternet.test");
  assert_string_equal(cli_user(ghost)->fakehost, "fake.test");
  assert_string_equal(rule_saw[0], "staff@afternet.test");
  assert_string_equal(rule_saw[1], "fake.test");
  assert_string_equal(cli_user(ghost)->host, "afternet.test");
  assert_int_equal(shown_to_users("new.real.test"), 0);
}

/** What the N does not name stays as the ghost had it: an N adds to what
 * hides a client here, or replaces it, and never takes it away. */
static void a_rebound_ghost_keeps_what_the_n_does_not_name(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "vhost.test",
                                         "old.real.test");
  struct User *u = cli_user(ghost);

  SetHiddenHost(ghost);
  ircd_strncpy(u->sethost, "vhost.test", HOSTLEN + 1);
  SetSetHost(ghost);
  ircd_strncpy(u->fakehost, "fake.test", HOSTLEN + 1);
  SetFakeHost(ghost);
  ircd_strncpy(u->cloakhost, "cloak-9F.old.test", HOSTLEN + 1);
  SetCloakHost(ghost);
  ircd_strncpy(u->cloakip, "9F.8E.7D.IP", HOSTLEN + 1);
  SetCloakIP(ghost);
  hidden_rule_host = "vhost.test";

  rebind_to(ghost, "~dave", "new.real.test", 0);

  assert_true(IsHiddenHost(ghost));
  assert_string_equal(rule_saw[0], "vhost.test");
  assert_string_equal(rule_saw[1], "fake.test");
  assert_string_equal(rule_saw[2], "cloak-9F.old.test");
  assert_string_equal(rule_saw[3], "9F.8E.7D.IP");
  assert_string_equal(u->host, "vhost.test");
}

/** With the chghost capability off no line is sent; the face is stored
 * all the same. */
static void without_chghost_a_rebound_ghosts_new_face_is_not_told(void **state)
{
  struct Client *ghost = ghost_with_face("~dave", "old.real.test",
                                         "old.real.test");

  chghost_on = 0;

  rebind_to(ghost, "~phone", "new.real.test", 0);

  assert_string_equal(cli_user(ghost)->username, "~phone");
  assert_string_equal(cli_user(ghost)->host, "new.real.test");
  assert_int_equal(line_starts("mates:"), 0);
  assert_false(IsBanValid(&chan_member));
}

/** A ghost as bounce_create_ghost() has it when it gives it its face: the
 * record's real host, hidden, with a record that kept @a shown as the
 * host the user showed at its last write. */
static struct BounceSessionRecord restored_rec;

static struct Client *restored_ghost(const char *shown, const char *real)
{
  struct Client *ghost = ghost_with_face("dave", real, real);

  memset(&restored_rec, 0, sizeof(restored_rec));
  ircd_strncpy(restored_rec.bsr_host, shown, HOSTLEN + 1);
  ircd_strncpy(restored_rec.bsr_realhost, real, HOSTLEN + 1);
  ircd_strncpy(restored_rec.bsr_sock_ip, real, SOCKIPLEN + 1);
  SetHiddenHost(ghost);
  cloak_asked = 0;
  nlines = 0;
  return ghost;
}

/** The record keeps the host the user showed at its last write; a user
 * who hid after that write left the real host there.  The restored ghost
 * is hidden (+x) and shows what the hiding rules give it, never that
 * host; nobody is told: it is a start. */
static void a_restored_ghost_never_shows_the_real_host_its_record_kept(void **state)
{
  struct Client *ghost = restored_ghost("192.0.2.7", "192.0.2.7");

  (void)state;
  hidden_rule_host = "dave.users.example";
  nlogged = 0;
  restored_face(ghost, &restored_rec);
  assert_string_equal(cli_user(ghost)->host, "dave.users.example");
  assert_string_equal(cli_user(ghost)->realhost, "192.0.2.7");
  assert_true(IsHiddenHost(ghost));
  assert_int_equal(nlines, 0);
  /* said once, and as what happened */
  assert_int_equal(logged_count("kept no hidden host",
                                "the host the hiding rules give it"), 1);
  assert_false(was_logged("nothing hides a host here"));
}

/** A hidden host on record (an account's, a fake host, a sethost, a
 * cloak) is what the user showed: the ghost shows it again, whatever the
 * rules would give a client that carries none of those. */
static void a_restored_ghost_shows_the_hidden_host_its_record_kept(void **state)
{
  struct Client *ghost = restored_ghost("vanity.example", "192.0.2.7");

  (void)state;
  hidden_rule_host = "dave.users.example";
  nlogged = 0;
  restored_face(ghost, &restored_rec);
  assert_string_equal(cli_user(ghost)->host, "vanity.example");
  assert_string_equal(cli_user(ghost)->realhost, "192.0.2.7");
  assert_false(was_logged("kept no hidden host"));   /* nothing to say */
}

/** Under a style that hides nothing the ghost shows its real host, as
 * every hidden user does there. */
static void a_restored_ghost_no_rule_hides_shows_its_real_host(void **state)
{
  struct Client *ghost = restored_ghost("192.0.2.7", "192.0.2.7");

  (void)state;
  hidden_rule_host = NULL;
  restored_face(ghost, &restored_rec);
  assert_string_equal(cli_user(ghost)->host, "192.0.2.7");
}

/** The ghost's cloak is made as a registration makes it, from its real
 * host and its own connection's address -- asked for once, before the
 * ghost shows anything else: a cloak made later, from a hidden host,
 * keeps part of an address the user's real host is. */
static void a_restored_ghosts_cloak_is_made_from_its_real_host(void **state)
{
  struct Client *ghost = restored_ghost("vanity.example", "192.0.2.7");

  (void)state;
  hidden_rule_host = "dave.users.example";
  restored_face(ghost, &restored_rec);
  assert_int_equal(cloak_asked, 1);
  assert_string_equal(cloak_saw_host, "192.0.2.7");
}

/** A style that hides nothing still answers for a hidden client: with
 * its real host.  The ghost shows it, as every hidden user does there. */
static void a_restored_ghost_under_a_style_that_hides_nothing_shows_its_real_host(void **state)
{
  struct Client *ghost = restored_ghost("192.0.2.7", "192.0.2.7");

  (void)state;
  hidden_rule_host = "192.0.2.7";
  nlogged = 0;
  restored_face(ghost, &restored_rec);
  assert_string_equal(cli_user(ghost)->host, "192.0.2.7");
  /* the log does not claim a hidden host the ghost was not given */
  assert_int_equal(logged_count("kept no hidden host",
                                "nothing hides a host here"), 1);
  assert_false(was_logged("the host the hiding rules give it"));
}

/** The restore of one ghost, whole (bounce_create_ghost()): by the time
 * the cloak is made and the hiding rules are asked, the ghost has its
 * record's real host, last address and account and is hidden -- and what
 * it shows when it is done is the rules' host, not the real one its
 * record kept. */
static void a_ghost_built_from_its_record_is_hidden_from_the_start(void **state)
{
  struct Client *ghost;

  (void)state;
  memset(&restored_rec, 0, sizeof(restored_rec));
  restored_rec.bsr_version = BOUNCER_DB_VERSION;
  ircd_strncpy(restored_rec.bsr_account, "xavier", ACCOUNTLEN + 1);
  ircd_strncpy(restored_rec.bsr_account_name, "xavier", ACCOUNTLEN + 1);
  ircd_strncpy(restored_rec.bsr_nick, "dave", NICKLEN + 1);
  ircd_strncpy(restored_rec.bsr_username, "dave", USERLEN + 1);
  ircd_strncpy(restored_rec.bsr_realhost, "host.isp.test", HOSTLEN + 1);
  ircd_strncpy(restored_rec.bsr_host, "host.isp.test", HOSTLEN + 1);
  ircd_strncpy(restored_rec.bsr_sock_ip, "192.0.2.7", SOCKIPLEN + 1);
  ircd_strncpy(restored_rec.bsr_sockhost, "host.isp.test", HOSTLEN + 1);
  restored_rec.bsr_ip.in6_16[5] = 0xffff;      /* an address of its own */
  restored_rec.bsr_ip.in6_16[6] = 0xc000;
  restored_rec.bsr_ip.in6_16[7] = 0x0207;
  restored_rec.bsr_created = CurrentTime - 600;
  hidden_rule_host = "xavier.users.test";
  ghosts_allowed = 1;
  session_stubs_allow = 1;

  ghost = bounce_create_ghost(&restored_rec);

  assert_non_null(ghost);
  assert_string_equal(cli_name(ghost), "dave");
  assert_true(IsHiddenHost(ghost));
  assert_string_equal(cli_user(ghost)->realhost, "host.isp.test");
  assert_string_equal(cli_user(ghost)->host, "xavier.users.test");
  assert_int_equal(cloak_asked, 1);
  assert_string_equal(cloak_saw_host, "host.isp.test");
  assert_string_equal(cloak_saw_sock_ip, "192.0.2.7");
  assert_memory_equal(&cloak_saw_ip, &restored_rec.bsr_ip,
                      sizeof(cloak_saw_ip));
  assert_string_equal(rule_saw_account, "xavier");
}

/** What @a s's record keeps after a write now. */
static const struct BounceSessionRecord *row_written(struct BouncerSession *s)
{
  struct stored_row *row;

  assert_int_equal(bounce_session_persist_now(s, 0), 0);
  row = row_of(s->hs_sessid);
  assert_non_null(row);
  return &row->rec;
}

/** A user of ours in a session, showing @a shown with the real host
 * @a real, hidden (+x) or not. */
static struct BouncerSession *session_showing(const char *shown,
                                              const char *real, int hidden)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);

  ircd_strncpy(cli_user(dave)->host, shown, HOSTLEN + 1);
  ircd_strncpy(cli_user(dave)->realhost, real, HOSTLEN + 1);
  if (hidden)
    SetHiddenHost(dave);
  return s;
}

/** The record keeps the host a hidden user shows: an account's host, a
 * fake host, a sethost or a cloak, which a restore shows again. */
static void a_record_keeps_the_host_a_hidden_user_shows(void **state)
{
  const struct BounceSessionRecord *rec =
    row_written(session_showing("vanity.example", "host.isp.test", 1));

  (void)state;
  assert_string_equal(rec->bsr_host, "vanity.example");
  assert_string_equal(rec->bsr_realhost, "host.isp.test");
  assert_int_equal(bounce_record_shown_host_kept(rec), 1);
}

/** What a user shows unhidden is a real host by definition, and not
 * always the record's own: a device promoted here shows the host of the
 * connection it took its face from, on another server; a revive keeps
 * the name the address had before.  No restore can tell such a host from
 * a hidden one, so the write never keeps it: the record's shown host is
 * then its real host, which no restore shows. */
static void a_record_keeps_no_host_an_unhidden_user_shows(void **state)
{
  const struct BounceSessionRecord *rec =
    row_written(session_showing("other.isp.test", "host.isp.test", 0));

  (void)state;
  assert_string_equal(rec->bsr_host, "host.isp.test");
  assert_string_equal(rec->bsr_realhost, "host.isp.test");
  assert_int_equal(bounce_record_shown_host_kept(rec), 0);
}

/** The limit of that rule: the write goes by the flag, not by the host.
 * A device that kept +x over the real host its primary showed (the
 * primary went -x while the device was attached; the flag does not follow
 * the face) is written with that host once it is the primary here, and a
 * restore shows it -- as the user showed it live.  What closes that is
 * the flag following the face; the record only follows the user. */
static void a_record_keeps_what_a_user_shows_under_the_hidden_flag(void **state)
{
  const struct BounceSessionRecord *rec =
    row_written(session_showing("other.isp.test", "host.isp.test", 1));

  (void)state;
  assert_string_equal(rec->bsr_host, "other.isp.test");
  assert_int_equal(bounce_record_shown_host_kept(rec), 1);
}

/* ------------------------------------------------------------------ */
/* A rebind is told to the other fork servers (BX B)                   */
/* ------------------------------------------------------------------ */

static struct Client *server_behind(struct Client *link, const char *name,
                                    const char *yxx);
static struct Client *legacy_link(const char *name, const char *yxx);
static struct Client *our_device(struct BouncerSession *s, int fd,
                                 struct Client *primary);

/** The one record of ghost_to_rebind()'s ghost: held here, as the hold
 * left it.  (session_of() makes a record each time it is called: a case
 * that asked it again got a second, live one, which no server has.) */
static struct BouncerSession *ghosts_record;

/** A held ghost of ours, about to meet the client another server
 * introduced in its session.  @a old gets its full numeric. */
static struct Client *ghost_to_rebind(char old[8])
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = ghosts_record = session_of(ghost);

  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  session_stubs_allow = 1;
  ircd_snprintf(0, old, 8, "%s%s", cli_yxx(&me), cli_yxx(ghost));
  nlines = nlogged = 0;
  return ghost;
}

/** The N that caused a rebind is relayed to nobody, so no other fork
 * server on our side hears of the client's new numeric: it keeps our
 * ghost's old one as the user and drops every line that names the new.
 * The rebinding server says it, once: the ghost's old numeric, the
 * session, L for a client that is live on its server, and the N as it
 * arrived -- to every fork link but the one the N came from, which never
 * had our ghost, and before any other line names the new numeric. */
static void a_rebind_is_told_to_the_other_fork_servers(void **state)
{
  char old[8], want[LINELEN];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;
  int at, i;

  an_n("dave 1 1794500000 ~dave real.test +rx xavier:1794000000 AKHQAB "
       "ACAAB :Dave of Test");

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), 0);

  ircd_snprintf(0, want, sizeof(want),
                "v3 BX B %s %s L :dave 1 1794500000 ~dave real.test +rx "
                "xavier:1794000000 AKHQAB ACAAB :Dave of Test",
                old, s->hs_sessid);
  assert_int_equal(line_count(want), 1);
  assert_int_equal(line_starts("v3 BX B "), 1);
  at = line_at("v3 BX B ");
  assert_ptr_equal(line_but[at], far);
  /* Nothing named the new numeric before it. */
  bounce_say_owed_hold_inputs();
  for (i = 0; i < at; i++)
    assert_null(strstr(lines[i], "ACAAB"));
}

/** The N of a server behind the link is kept from that link, not from
 * the server: the link is where it came from. */
static void a_rebind_is_kept_from_the_link_its_n_came_over(void **state)
{
  char old[8];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;
  struct Client *behind = fake_client("deep.test", STAT_SERVER, far);
  struct irc_in_addr ip;

  cli_serv(behind) = calloc(1, sizeof(struct Server));
  assert_non_null(cli_serv(behind));
  SetServerYXX(far, behind, "AD]]]");
  cli_serv(behind)->up = far;
  memset(&ip, 0, sizeof ip);
  an_n("dave 2 1794500000 dave host.test AAAAAA ADAAB :Dave");

  assert_int_equal(bounce_drop_held_ghost(s, ghost, behind,
                                          "", 0, n_parc, n_parv), 0);

  assert_int_equal(line_starts("v3 BX B "), 1);
  assert_ptr_equal(line_but[line_at("v3 BX B ")], far);
}

/** When the client the N introduced is itself held on its server, the
 * line says H: the receiver's record stays a held one, held there. */
static void a_rebind_to_a_held_client_is_told_as_held(void **state)
{
  char old[8], want[LINELEN];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;

  an_n("dave 1 1794500000 dave host.test AAAAAA ACAAB :Dave");

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 1, n_parc, n_parv), 0);

  ircd_snprintf(0, want, sizeof(want),
                "v3 BX B %s %s H :dave 1 1794500000 dave host.test AAAAAA "
                "ACAAB :Dave", old, s->hs_sessid);
  assert_int_equal(line_count(want), 1);
}

/** The rebind taken when the incoming client's state is not known (a
 * server on the way does not vouch for hold marks) treats it as live,
 * and says L. */
static void a_rebind_of_unknown_state_is_told_as_live(void **state)
{
  char old[8], want[LINELEN];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;

  ircd_strncpy(cli_s2s_sessid(far), s->hs_sessid,
               sizeof(cli_s2s_sessid(far)));
  an_n("dave 1 1794500000 dave host.test AAAAAA ACAAB :Dave");

  assert_int_equal(bounce_rebind_ghost_to_remote_primary(
                     ghost, far, 0, "", n_parc, n_parv), 0);

  ircd_snprintf(0, want, sizeof(want),
                "v3 BX B %s %s L :dave 1 1794500000 dave host.test AAAAAA "
                "ACAAB :Dave", old, s->hs_sessid);
  assert_int_equal(line_count(want), 1);
  assert_ptr_equal(line_but[line_at("v3 BX B ")], far);
}

/** A legacy link of the rebinding server got no N either: it is told to
 * renumber the face in place (BX P) while the ghost still carries the
 * numeric that link knows, so before the fork links are told. */
static void a_rebind_renumbers_our_legacy_links_first(void **state)
{
  char old[8], want[LINELEN];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;
  int legacy, fork;

  legacy_link("stock.test", "AS]]]");
  an_n("dave 1 1794500000 dave host.test AAAAAA ACAAB :Dave");

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), 0);

  ircd_snprintf(0, want, sizeof(want), "one:stock.test BX P %s ACAAB %s dave",
                old, s->hs_sessid);
  assert_int_equal(line_count(want), 1);
  legacy = line_at("one:stock.test BX P ");
  fork = line_at("v3 BX B ");
  assert_true(legacy >= 0);
  assert_true(fork > legacy);
}

/** A device of ours in the ghost's session was announced under the
 * ghost's old numeric, which the client's own side never had: it is
 * announced again under the new one, behind the line, as a server told
 * of the rebind announces its own. */
static void a_rebind_announces_our_devices_again(void **state)
{
  char old[8], want[64];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;
  struct Client *phone = our_device(s, 5, ghost);
  int told, device;

  nlines = 0;
  an_n("dave 1 1794500000 ~dave real.test +rx xavier:1794000000 AKHQAB "
       "ACAAB :Dave of Test");

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), 0);

  assert_ptr_equal(cli_user(phone)->alias_primary, ghost);
  ircd_snprintf(0, want, sizeof(want), "v3 BX C ACAAB %s%s xavier %s",
                cli_yxx(&me), cli_yxx(phone), s->hs_sessid);
  told = line_at("v3 BX B ");
  device = line_at(want);
  assert_true(told >= 0);
  assert_true(device > told);
  ircd_snprintf(0, want, sizeof(want), "v3 BX U %s%s :caps=",
                cli_yxx(&me), cli_yxx(phone));
  assert_true(line_at(want) > device);
  ircd_snprintf(0, want, sizeof(want), "v3 BX C %s ", old);
  assert_int_equal(line_starts(want), 0);
}

/** A rebind that is refused tells nothing. */
static void a_refused_rebind_tells_nothing(void **state)
{
  char old[8];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;

  ircd_strncpy(cli_user(ghost)->kc_id, "kc0001", ACCOUNT_ID_LEN + 1);
  an_n("dave 1 1794500000 dave host.test AAAAAA ACAAB :Dave");

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "kc0002", 0, n_parc, n_parv), -1);

  assert_int_equal(line_starts("v3 BX B "), 0);
}

/** An N short of its fixed parameters is no N: its last words are not
 * read as an IP, a numeric and a realname.  Here every word a reader
 * counting from the end would take does decode. */
static void a_rebind_with_a_short_n_changes_nothing(void **state)
{
  char old[8];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;

  an_n("dave 1 1794500000 dave AAAAAA ACAAB :Dave");
  assert_int_equal(n_parc, 8);

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), -1);
  assert_int_equal(bounce_rebind_ghost_to_remote_primary(ghost, far, 0, "",
                                                         n_parc, n_parv), -1);

  assert_true(IsBouncerHold(ghost));
  assert_ptr_equal(cli_user(ghost)->server, &me);
  assert_int_equal(line_starts("v3 BX B "), 0);
}

/** An N too long to be told with even an empty realname is not told (a
 * line cut inside its numeric would name another client): the rebind
 * happens all the same, the other fork servers stay as they were before
 * this line existed, and the log says so. */
static void a_rebind_whose_n_cannot_be_told_is_logged(void **state)
{
  char old[8], arg[100];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;

  memset(arg, 'h', sizeof(arg) - 1);
  arg[sizeof(arg) - 1] = '\0';
  an_n("dave 1 1794500000 dave host.test +rhfCc xavier:1794000000 u@%s %s "
       "%s %s AAAAAA ACAAB :D", arg, arg, arg, arg);

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), 0);

  assert_int_equal(line_starts("v3 BX B "), 0);
  assert_int_equal(s->hs_state, BOUNCE_ACTIVE);
  assert_int_equal(logged_count("not told", old), 1);
}

/** The realname the line that told a rebind carried: what follows the
 * " :" inside its N. */
static const char *told_realname(void)
{
  int at = line_at("v3 BX B ");
  const char *n, *name;

  assert_true(at >= 0);
  n = strstr(lines[at], " :");
  assert_non_null(n);
  name = strstr(n + 2, " :");
  assert_non_null(name);
  return name + 2;
}

/** Rebind our ghost by an N that fits one line only with part of its
 * realname, @a lead and then two-byte characters, and give what was
 * told of it.  The log says how much was left out. */
static const char *a_rebind_told_with_a_cut_realname(const char *lead)
{
  static char realname[160];
  char old[8], arg[100], left[64];
  struct Client *ghost = ghost_to_rebind(old);
  struct BouncerSession *s = ghosts_record;
  const char *told;
  size_t at;

  memset(arg, 'h', sizeof(arg) - 1);
  arg[sizeof(arg) - 1] = '\0';
  at = (size_t)snprintf(realname, sizeof(realname), "%s", lead);
  while (at + 2 < 120) {
    realname[at++] = (char)0xC3;      /* e acute, two bytes */
    realname[at++] = (char)0xA9;
  }
  realname[at] = '\0';
  an_n("dave 1 1794500000 dave host.test +rhfC xavier:1794000000 u@%s %s "
       "%s AAAAAA ACAAB :%s", arg, arg, arg, realname);
  assert_string_equal(n_parv[n_parc - 1], realname);

  assert_int_equal(bounce_drop_held_ghost(s, ghost, far,
                                          "", 0, n_parc, n_parv), 0);

  told = told_realname();
  assert_true(strlen(told) > 0 && strlen(told) < strlen(realname));
  assert_memory_equal(told, realname, strlen(told));
  snprintf(left, sizeof(left), "with %d bytes of the realname left out",
           (int)(strlen(realname) - strlen(told)));
  assert_int_equal(logged_count("told", left), 1);
  /* The rebinding server itself keeps the N's realname as it reads any
   * N's. */
  assert_memory_equal(cli_info(ghost), realname, REALLEN);
  return told;
}

/** A realname that has to be cut is cut between characters, never inside
 * one: a server told of the rebind would show a broken last character.
 * Whichever byte the line's room ends on -- here an even count of
 * two-byte characters is whole ... */
static void a_rebind_cuts_a_long_realname_between_characters(void **state)
{
  const char *told = a_rebind_told_with_a_cut_realname("");

  assert_int_equal(strlen(told) % 2, 0);
}

/** ... and behind one ASCII letter an odd count is. */
static void a_rebind_cuts_a_long_realname_between_characters_too(void **state)
{
  const char *told = a_rebind_told_with_a_cut_realname("x");

  assert_int_equal(strlen(told) % 2, 1);
}

/* ------------------------------------------------------------------ */
/* A rebind on another server, heard here (BX B)                       */
/* ------------------------------------------------------------------ */

/** What this server knows when `far` held dave's session and rebinds its
 * ghost: dave (ACAAB) is `far`'s user here, in #room, hidden, the primary
 * of our copy of the session; edge.test, behind `far`, hosts the client
 * the ghost is rebound to. */
struct told_rebind {
  struct Client *edge, *dave;
  struct BouncerSession *record;
};

/** The N `far` rebound its ghost by: the client's on edge.test. */
#define TOLD_N "dave 2 1794500123 ~phone new.real.test +rx " \
               "xavier:1794000000 AKHQAB ADAAC :Dave of Test"

static void a_rebind_elsewhere(struct told_rebind *w)
{
  memset(w, 0, sizeof(*w));
  w->record = copy_of_daves_session(&w->dave, KC_X);
  SetIRCv3Aware(far);
  w->edge = server_behind(far, "edge.test", "AD]]]");
  SetIRCv3Aware(w->edge);
  ircd_strncpy(cli_username(w->dave), "~dave", USERLEN + 1);
  ircd_strncpy(cli_user(w->dave)->username, "~dave", USERLEN + 1);
  ircd_strncpy(cli_user(w->dave)->host, "xavier.users.test", HOSTLEN + 1);
  ircd_strncpy(cli_user(w->dave)->realhost, "old.real.test", HOSTLEN + 1);
  SetHiddenHost(w->dave);
  hidden_rule_host = "xavier.users.test";
  join_room(w->dave);
  cli_serv(far)->clients = 1;
  cli_serv(w->edge)->clients = 0;
  session_stubs_allow = 1;
  chghost_on = 1;
  nlines = nlogged = 0;
}

/** Deliver a BX line that @a source, a server behind @a link, sent. */
static int deliver_bx_from(struct Client *link, struct Client *source,
                           char *line)
{
  char *parv[MAXPARA + 2];
  int parc = 1;

  parv[0] = cli_name(source);
  while (*line && parc <= MAXPARA) {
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
  inbound = link;
  return bounce_handle_bt(link, source, parc, parv);
}

/** A server that hosts neither client keeps the ghost's numeric as the
 * user unless it is told: the line renumbers its copy in place.  The same
 * Client, under the new server and numeric, with what the N says of it;
 * its memberships untouched, the host it shows derived as the rebinding
 * server derives it (hidden stays hidden: the N's host is the real one),
 * the per-server counts moved.  The users here see what the rebinding
 * server's see: one CHGHOST when the user\@host they know changes, and
 * nothing else. */
static void a_rebind_told_renumbers_our_copy_in_place(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), w.dave);
  assert_null(findNUser("ACAAB"));
  assert_ptr_equal(cli_user(w.dave)->server, w.edge);
  assert_string_equal(cli_yxx(w.dave), "AAC");
  assert_ptr_equal(cli_user(w.dave)->channel, &chan_member);
  assert_string_equal(cli_user(w.dave)->username, "~phone");
  assert_string_equal(cli_user(w.dave)->realhost, "new.real.test");
  assert_string_equal(cli_user(w.dave)->host, "xavier.users.test");
  assert_string_equal(cli_info(w.dave), "Dave of Test");
  assert_int_equal(cli_lastnick(w.dave), 1794500123);
  assert_int_equal(cli_serv(far)->clients, 0);
  assert_int_equal(cli_serv(w.edge)->clients, 1);
  assert_int_equal(shown_to_users("new.real.test"), 0);
  assert_int_equal(line_count("mates:dave!~dave@xavier.users.test CHGH "
                              "~phone xavier.users.test"), 1);
  assert_int_equal(line_starts("mates:"), 1);
  assert_int_equal(nexits, 0);
}

/** The copy renumbered in place stands for another client now.  What our
 * burst to a link introduced was the ghost, under its own numeric: the
 * server on that link met the ghost by our burst, and hears of the
 * client it became by this line, passed on.  So the note the relay rule
 * asks (bounce_relay_meets()) goes with the old numeric. */
static void a_rebind_told_drops_the_note_of_our_burst(void **state)
{
  struct told_rebind w;
  struct Client *third;

  a_rebind_elsewhere(&w);
  third = server_link("third.test", "AE]]]");
  SetIRCv3Aware(third);
  cli_serv(third)->link_serial = 7;
  bounce_set_burst_n_hint(w.dave, third);
  assert_int_equal(cli_user(w.dave)->burst_intro_serial, 7);

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), w.dave);
  assert_int_equal(cli_user(w.dave)->burst_intro_serial, 0);
  (void)state;
}

/** L: the client is live on its server.  Our copy of the session, whose
 * primary the renumbered client is, is live and held nowhere, under the
 * new server and numeric -- the pair a member's end resolves the primary
 * from -- as the install of any other server's primary leaves it. */
static void a_rebind_told_live_makes_our_record_live(void **state)
{
  static char fishing[] = "gone fishing";
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  w.record->hs_state = BOUNCE_HOLDING;
  w.record->hs_disconnect_time = CurrentTime - 5;
  ircd_strncpy(w.record->hs_ghost_numeric, "AAB",
               sizeof(w.record->hs_ghost_numeric));
  ircd_strncpy(w.record->hs_peer_holding, "AC",
               sizeof(w.record->hs_peer_holding));
  /* A timer that was running here, a hand-off noted, a clock ahead of
   * ours, and an away the face shows that the record does not know. */
  w.record->hs_hold_timer.t_header.gh_flags |= GEN_ACTIVE;
  ircd_strncpy(w.record->hs_handoff, "ABAAZ", sizeof(w.record->hs_handoff));
  w.record->hs_last_active = CurrentTime + 500;
  cli_user(w.dave)->away = fishing;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(w.record->hs_client, w.dave);
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_int_equal(w.record->hs_disconnect_time, 0);
  assert_string_equal(w.record->hs_origin, "AD");
  assert_string_equal(w.record->hs_ghost_numeric, "AAC");
  assert_string_equal(w.record->hs_peer_holding, "");
  assert_false(t_active(&w.record->hs_hold_timer));
  assert_string_equal(w.record->hs_handoff, "");
  /* A rebind is no activity: the clock is never raised, only kept
   * inside our own. */
  assert_int_equal(w.record->hs_last_active, CurrentTime);
  assert_int_equal(w.record->hs_effective_away, BOUNCE_AWAY_AWAY);
  assert_string_equal(w.record->hs_effective_away_msg, "gone fishing");
  assert_string_equal(cli_user(w.dave)->away, "gone fishing");
  cli_user(w.dave)->away = NULL;   /* not the teardown's to free */
}

/** H: the client is held on its server too.  Our copy stays a held one,
 * held there now: the new server and numeric, and the note that that
 * server holds it over this link -- no BS C of that server says so here,
 * since the rebinding server passes none on. */
static void a_rebind_told_held_keeps_our_record_held_there(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  w.record->hs_state = BOUNCE_ACTIVE;
  cli_serv(far)->link_serial = 7;
  w.record->hs_hold_timer.t_header.gh_flags |= GEN_ACTIVE;
  ircd_strncpy(w.record->hs_handoff, "ABAAZ", sizeof(w.record->hs_handoff));
  w.record->hs_last_active = CurrentTime - 900;

  deliver_bx(far, "B ACAAB " SID " H :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), w.dave);
  assert_ptr_equal(w.record->hs_client, w.dave);
  assert_int_equal(w.record->hs_state, BOUNCE_HOLDING);
  assert_string_equal(w.record->hs_origin, "AD");
  assert_string_equal(w.record->hs_ghost_numeric, "AAC");
  assert_string_equal(w.record->hs_peer_holding, "AD");
  assert_int_equal(w.record->hs_peer_holding_serial, 7);
  assert_false(t_active(&w.record->hs_hold_timer));
  assert_string_equal(w.record->hs_handoff, "");
  assert_int_equal(w.record->hs_last_active, CurrentTime - 900);
}

/** The line goes on to our other fork links as it came, under the server
 * that sent it: a receiver further on checks the ghost against that
 * server. */
static void a_rebind_told_is_passed_on_as_it_came(void **state)
{
  struct told_rebind w;
  int at;

  a_rebind_elsewhere(&w);

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_int_equal(line_count("v3 BX B ACAAB " SID " L :" TOLD_N), 1);
  assert_int_equal(line_starts("v3 BX B "), 1);
  at = line_at("v3 BX B ");
  assert_ptr_equal(line_but[at], far);
  assert_ptr_equal(line_from[at], far);
}

/** The rebinding server can be behind the link: the line is kept from
 * the link, and still goes on under the server that sent it. */
static void a_rebind_told_by_a_server_behind_the_link(void **state)
{
  struct Client *deep = server_behind(far, "deep.test", "AF]]]");
  struct Client *edge = server_behind(far, "edge.test", "AD]]]");
  struct Client *dave = remote_user("dave", deep, "AFAAB", "xavier");
  struct BouncerSession *s = replica_of(dave, SID);
  char line[LINELEN];
  int at;

  session_stubs_allow = 1;
  nlines = 0;
  snprintf(line, sizeof(line), "B AFAAB " SID " L :" TOLD_N);

  deliver_bx_from(far, deep, line);

  assert_ptr_equal(findNUser("ADAAC"), dave);
  assert_ptr_equal(cli_user(dave)->server, edge);
  assert_ptr_equal(s->hs_client, dave);
  at = line_at("v3 BX B ");
  assert_true(at >= 0);
  assert_ptr_equal(line_but[at], far);
  assert_ptr_equal(line_from[at], deep);
}

/** Our legacy links knew the ghost by its old numeric and get no N for
 * the new one: each is told to renumber it in place (BX P), while our
 * copy still carries the numeric they know. */
static void a_rebind_told_renumbers_our_legacy_links(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_int_equal(line_count("one:stock.test BX P ACAAB ADAAC " SID " dave"),
                   1);
}

/** A device of ours in the session was announced under the ghost's old
 * numeric, which the client's own server never had: it is announced
 * again under the new one, behind the line. */
static void a_rebind_told_announces_our_devices_again(void **state)
{
  struct told_rebind w;
  struct Client *phone;
  char want[64];
  int told, device;

  a_rebind_elsewhere(&w);
  phone = our_device(w.record, 5, w.dave);
  nlines = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(cli_user(phone)->alias_primary, w.dave);
  ircd_snprintf(0, want, sizeof(want), "v3 BX C ADAAC %s%s xavier " SID,
                cli_yxx(&me), cli_yxx(phone));
  told = line_at("v3 BX B ");
  device = line_at(want);
  assert_true(told >= 0);
  assert_true(device > told);
  ircd_snprintf(0, want, sizeof(want), "v3 BX U %s%s :caps=",
                cli_yxx(&me), cli_yxx(phone));
  assert_true(line_at(want) > device);
  assert_int_equal(line_starts("v3 BX C ACAAB "), 0);
}

/** Only our own: a device another server hosts is that server's to
 * announce, under its own numeric. */
static void a_rebind_told_announces_no_device_of_another_server(void **state)
{
  struct told_rebind w;
  struct Client *tablet;

  a_rebind_elsewhere(&w);
  tablet = remote_user("dave", far, "ACAAC", "xavier");
  make_device(w.record, tablet, w.dave);
  cli_next(tablet) = GlobalClientList;
  GlobalClientList = tablet;
  nlines = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_string_equal(numeric_of(w.dave), "ADAAC");
  assert_ptr_equal(cli_user(tablet)->alias_primary, w.dave);
  assert_int_equal(line_starts("v3 BX C "), 0);
  assert_int_equal(line_starts("v3 BX U "), 0);
}

/** Held there or live, the client's numeric changed: behind an H line
 * too our devices are announced again, and the line goes on as it came,
 * H. */
static void a_rebind_told_held_goes_on_and_announces_our_devices(void **state)
{
  struct told_rebind w;
  struct Client *phone;
  char want[64];
  int told;

  a_rebind_elsewhere(&w);
  phone = our_device(w.record, 5, w.dave);
  nlines = 0;

  deliver_bx(far, "B ACAAB " SID " H :" TOLD_N);

  assert_int_equal(line_count("v3 BX B ACAAB " SID " H :" TOLD_N), 1);
  told = line_at("v3 BX B ");
  assert_ptr_equal(line_but[told], far);
  ircd_snprintf(0, want, sizeof(want), "v3 BX C ADAAC %s%s xavier " SID,
                cli_yxx(&me), cli_yxx(phone));
  assert_true(line_at(want) > told);
}

/** Our legacy links hold the face whatever our records say: with no
 * record of ours they are told to renumber it under no session. */
static void a_rebind_told_renumbers_legacy_links_without_a_record(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");

  SetIRCv3Aware(far);
  server_behind(far, "edge.test", "AD]]]");
  legacy_link("stock.test", "AS]]]");
  session_stubs_allow = 1;
  nlines = nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), dave);
  assert_int_equal(line_count("one:stock.test BX P ACAAB ADAAC * dave"), 1);
  assert_int_equal(line_starts("one:"), 1);
}

/** A copy that is logged in to nothing here is in no record of ours: it
 * is renumbered all the same, and that no record follows it is said. */
static void a_rebind_told_of_a_copy_not_logged_in_renumbers_it(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *edge = server_behind(far, "edge.test", "AD]]]");
  struct BouncerSession *other = replica_of(
    remote_user("xena", far, "ACAAD", "xavier"), SID);

  /* The flag says it; a name left behind in the field says nothing. */
  ClearAccount(dave);
  session_stubs_allow = 1;
  nlines = nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :dave 2 1794500123 ~phone "
             "new.real.test AKHQAB ADAAC :Dave of Test");

  assert_ptr_equal(findNUser("ADAAC"), dave);
  assert_ptr_equal(cli_user(dave)->server, edge);
  assert_string_equal(other->hs_origin, "AC");
  assert_false(was_logged("left as it is"));
  assert_int_equal(logged_count("BX B: no single record here has ACAAB "
                                "as its primary", "0 of our devices"), 1);
}

/** The copy is renumbered whether or not a record of ours names it: the
 * rebinding server gave the old numeric up, and a copy left under it
 * would be nobody's.  With no record there is nothing else to set, and
 * that is said. */
static void a_rebind_told_renumbers_a_copy_no_record_names(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *edge = server_behind(far, "edge.test", "AD]]]");

  session_stubs_allow = 1;
  nlines = nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), dave);
  assert_ptr_equal(cli_user(dave)->server, edge);
  assert_int_equal(line_starts("v3 BX B "), 1);
  assert_int_equal(logged_count("BX B: no single record here has ACAAB "
                                "as its primary", "0 of our devices"), 1);
}

/** Our copy is the primary of a record under another id than the line's
 * (the two servers disagree on the session's id): that record is the one
 * set, it keeps its own id, and the difference is said. */
static void a_rebind_told_sets_the_record_its_copy_is_primary_of(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  w.record->hs_state = BOUNCE_HOLDING;
  nlogged = 0;

  deliver_bx(far, "B ACAAB 0193a5b7c2d17e4f8a6bff L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), w.dave);
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_string_equal(w.record->hs_origin, "AD");
  assert_string_equal(w.record->hs_sessid, SID);
  assert_int_equal(logged_count("BX B: ACAAB is the primary of session " SID
                                " here", "0193a5b7c2d17e4f8a6bff"), 1);
  assert_false(was_logged("BX B: no single record here"));
}

/** The record of the line's id, in the ordinary case, says nothing about
 * itself: no line of these. */
static void a_rebind_told_of_the_record_it_names_says_nothing_more(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  w.record->hs_state = BOUNCE_HOLDING;
  nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_false(was_logged("BX B: no single record here"));
  assert_false(was_logged("is the primary of session"));
  assert_false(was_logged("left as it is"));
}

/** A record of the line's id that names another client as its primary is
 * not our copy's: it is left as it is, and that is said. */
static void a_rebind_told_leaves_a_record_of_its_id_with_another_primary(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *other = remote_user("davina", far, "ACAAD", "xavier");
  struct Client *edge = server_behind(far, "edge.test", "AD]]]");
  struct BouncerSession *record = replica_of(other, SID);

  record->hs_state = BOUNCE_HOLDING;
  session_stubs_allow = 1;
  nlines = nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), dave);
  assert_ptr_equal(cli_user(dave)->server, edge);
  assert_ptr_equal(record->hs_client, other);
  assert_int_equal(record->hs_state, BOUNCE_HOLDING);
  assert_string_equal(record->hs_origin, "AC");
  assert_int_equal(logged_count("BX B: the record of session " SID
                                " here names ACAAD", "left as it is"), 1);
  assert_int_equal(logged_count("BX B: no single record here has ACAAB "
                                "as its primary", "0 of our devices"), 1);
}

/** A record that only lists our copy among its devices (an entry left
 * behind: the copy is no device) is not the record it is the primary of,
 * and is left as it is. */
static void a_rebind_told_leaves_a_record_that_only_lists_its_copy(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  struct Client *other = remote_user("davina", far, "ACAAD", "xavier");
  struct BouncerSession *record = replica_of(other, "0193a5b7c2d17e4f8a6bee");

  server_behind(far, "edge.test", "AD]]]");
  make_device(record, dave, other);
  ClearBouncerAlias(dave);
  cli_user(dave)->alias_primary = NULL;
  record->hs_state = BOUNCE_HOLDING;
  session_stubs_allow = 1;
  nlines = nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), dave);
  assert_ptr_equal(record->hs_client, other);
  assert_int_equal(record->hs_state, BOUNCE_HOLDING);
  assert_string_equal(record->hs_origin, "AC");
  assert_int_equal(logged_count("BX B: no single record here has ACAAB "
                                "as its primary", "0 of our devices"), 1);
}

/** A record of the line's id that names nobody is not set either.  A
 * device of ours that follows the copy is then not announced again under
 * the new numeric, and that is said as what it is (another server's
 * device is that server's to announce: not counted). */
static void a_rebind_told_leaves_a_record_of_its_id_with_no_primary(void **state)
{
  struct told_rebind w;
  struct Client *phone, *tablet;

  a_rebind_elsewhere(&w);
  phone = our_device(w.record, 5, w.dave);
  tablet = remote_user("dave", far, "ACAAC", "xavier");
  make_device(w.record, tablet, w.dave);
  cli_next(tablet) = GlobalClientList;
  GlobalClientList = tablet;
  w.record->hs_client = NULL;
  w.record->hs_state = BOUNCE_HOLDING;
  nlines = nlogged = 0;

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), w.dave);
  assert_null(w.record->hs_client);
  assert_int_equal(w.record->hs_state, BOUNCE_HOLDING);
  assert_ptr_equal(cli_user(phone)->alias_primary, w.dave);
  assert_int_equal(line_starts("v3 BX B "), 1);
  assert_int_equal(line_starts("v3 BX C "), 0);
  assert_int_equal(logged_count("BX B: the record of session " SID
                                " here names nobody", "left as it is"), 1);
  assert_int_equal(logged_count("BX B: no single record here has ACAAB "
                                "as its primary", "1 of our devices"), 1);
}

/** What a rebound client is, as its users and its server see it. */
struct rebound {
  char username[USERLEN + 1], ident[USERLEN + 1];
  char host[HOSTLEN + 1], realhost[HOSTLEN + 1];
  char sethost[HOSTLEN + 1], fakehost[HOSTLEN + 1];
  char cloakhost[HOSTLEN + 1], cloakip[HOSTLEN + 1];
  char info[REALLEN + 1], yxx[8], server[HOSTLEN + 1];
  struct irc_in_addr ip;
  time_t lastnick;
  int hidden, set, fake, cloak_host, cloak_ip;
};

static void rebound_read(struct rebound *out, struct Client *c)
{
  memset(out, 0, sizeof(*out));
  ircd_strncpy(out->username, cli_user(c)->username, USERLEN + 1);
  ircd_strncpy(out->ident, cli_username(c), USERLEN + 1);
  ircd_strncpy(out->host, cli_user(c)->host, HOSTLEN + 1);
  ircd_strncpy(out->realhost, cli_user(c)->realhost, HOSTLEN + 1);
  ircd_strncpy(out->sethost, cli_user(c)->sethost, HOSTLEN + 1);
  ircd_strncpy(out->fakehost, cli_user(c)->fakehost, HOSTLEN + 1);
  ircd_strncpy(out->cloakhost, cli_user(c)->cloakhost, HOSTLEN + 1);
  ircd_strncpy(out->cloakip, cli_user(c)->cloakip, HOSTLEN + 1);
  ircd_strncpy(out->info, cli_info(c), REALLEN + 1);
  ircd_strncpy(out->yxx, cli_yxx(c), sizeof(out->yxx));
  ircd_strncpy(out->server, cli_name(cli_user(c)->server), HOSTLEN + 1);
  out->ip = cli_ip(c);
  out->lastnick = cli_lastnick(c);
  out->hidden = IsHiddenHost(c) ? 1 : 0;
  out->set = IsSetHost(c) ? 1 : 0;
  out->fake = IsFakeHost(c) ? 1 : 0;
  out->cloak_host = IsCloakHost(c) ? 1 : 0;
  out->cloak_ip = IsCloakIP(c) ? 1 : 0;
}

/** The server that rebinds its ghost and a server told of it end with
 * the same client: one N, the one the line carries as it arrived, read
 * by one reader and applied by one function.  A sethost, a fake host and
 * a cloak included, which decide the host the client shows: a line with
 * hand-picked fields would have left the two showing different hosts. */
static void the_rebinding_server_and_a_server_told_end_with_the_same_client(void **state)
{
  static const char n[] = "dave 3 1794500777 ~phone new.real.test +rxhfCc "
                          "xavier:1794000000 u@set.example fake.example "
                          "AB12.CD34.IP 9F.3E.IP AKHQAB ADAAC :Dave of Test";
  struct rebound there, here;
  struct told_rebind w;
  struct Client *ghost, *edge;
  struct irc_in_addr named;
  char line[LINELEN];

  /* The rebinding server: its held ghost meets the N. */
  ghost = ghost_with_face("~dave", "xavier.users.test", "old.real.test");
  SetHiddenHost(ghost);
  hidden_rule_host = "rule.users.test";
  edge = server_behind(far, "edge.test", "AD]]]");
  an_n("%s", n);
  assert_int_equal(bounce_drop_held_ghost(session_of(ghost), ghost,
                                          edge, "", 0, n_parc, n_parv), 0);
  rebound_read(&there, ghost);

  /* Another server, told by the line that server sent. */
  world_teardown(NULL);
  world_setup(NULL);
  a_rebind_elsewhere(&w);
  hidden_rule_host = "rule.users.test";
  snprintf(line, sizeof(line), "B ACAAB " SID " L :%s", n);
  deliver_bx_from(far, far, line);
  rebound_read(&here, w.dave);

  assert_string_equal(here.server, "edge.test");
  assert_string_equal(here.yxx, "AAC");
  assert_string_equal(here.realhost, "new.real.test");
  assert_string_equal(here.host, "rule.users.test");
  assert_string_equal(here.fakehost, "fake.example");
  assert_string_equal(here.cloakip, "9F.3E.IP");
  assert_int_equal(base64toip("AKHQAB", &named), 0);
  assert_true(irc_in_addr_valid(&named));
  assert_memory_equal(&here.ip, &named, sizeof(named));
  assert_memory_equal(&here, &there, sizeof(here));
}

/** A line from @a from that a told rebind refuses changes nothing here
 * and says so in the log; it is passed on @a passed_on times. */
static void expect_refused(struct told_rebind *w, struct Client *from,
                           const char *line, int passed_on)
{
  char buf[LINELEN];

  nlines = nlogged = 0;
  snprintf(buf, sizeof(buf), "%s", line);
  deliver_bx_from(far, from, buf);

  assert_ptr_equal(findNUser("ACAAB"), w->dave);
  assert_ptr_equal(cli_user(w->dave)->server, far);
  assert_string_equal(cli_user(w->dave)->realhost, "old.real.test");
  assert_ptr_equal(w->record->hs_client, w->dave);
  assert_string_equal(w->record->hs_origin, "AC");
  assert_int_equal(line_starts("one:"), 0);
  assert_int_equal(line_starts("mates:"), 0);
  assert_int_equal(nexits, 0);
  assert_int_equal(line_starts("v3 BX B "), passed_on);
  /* One line says so: a warning for a line that stops, a note for one
   * that goes on. */
  assert_int_equal(nlogged, 1);
  if (passed_on) {
    assert_int_equal(logged_count_at(L_INFO, "BX B", "nothing changed here"),
                     1);
    assert_false(was_logged("goes no further"));
  } else {
    assert_int_equal(logged_count_at(L_WARNING, "BX B", "nothing changed here "
                                     "and the line goes no further"), 1);
  }
}

/** What our own copy lacks: the line is whole and may be true -- another
 * server may know more -- so it goes on. */
static void expect_untold(struct told_rebind *w, const char *line)
{
  expect_refused(w, far, line, 1);
}

/** What the server that rebound a ghost does not say: a ghost under
 * another server's numeric, a new client on a server the line did not
 * come from or on the rebinding server itself, an N nobody can read.  It
 * stops here -- passed on, a server that knows less would act on it --
 * and the warning gives @a why.  (One true line stops too: its new
 * client's server left here while the line was on its way.  That client
 * is gone here and behind us either way.) */
static void expect_stopped(struct told_rebind *w, struct Client *from,
                           const char *line, const char *why)
{
  expect_refused(w, from, line, 0);
  assert_int_equal(logged_count_at(L_WARNING, "BX B", why), 1);
}

static void a_rebind_told_of_a_client_we_do_not_have_changes_nothing(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");

  expect_untold(&w, "B ACAAZ " SID " L :" TOLD_N);
}

/** The ghost must be a user of the server that says it rebound it: only
 * that server can say so.  Such a line goes no further. */
static void a_rebind_told_by_another_server_than_the_ghosts_stops_here(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  server_link("third.test", "AE]]]");

  expect_stopped(&w, w.edge, "B ACAAB " SID " L :" TOLD_N,
                 "not a client of the server that says so");
}

/** ... whether or not we have a client under that numeric: the ghost's
 * numeric is the rebinding server's own, so a line that names another
 * server's, or one of a server nobody knows, is not that server's line
 * anywhere.  (Passed on by a server that has no such client, it stopped
 * only where one happened to be.) */
static void a_rebind_told_of_a_numeric_not_the_tellers_stops_here(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  server_link("third.test", "AE]]]");

  /* edge.test's numeric, said by far.test; nobody has ADAAZ. */
  expect_stopped(&w, far, "B ADAAZ " SID " L :" TOLD_N,
                 "not a client of the server that says so");
  /* A server nobody knows. */
  expect_stopped(&w, far, "B AZAAB " SID " L :" TOLD_N,
                 "not a client of the server that says so");
  /* far.test's numeric, said by edge.test; nobody has ACAAZ. */
  expect_stopped(&w, w.edge, "B ACAAZ " SID " L :" TOLD_N,
                 "not a client of the server that says so");
}

/** The client a ghost is rebound to is another server's, never the
 * rebinding server's own: its N came over a link.  A line that renumbers
 * a client inside the server that says so is no rebind. */
static void a_rebind_told_onto_the_tellers_own_numeric_stops_here(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  server_link("third.test", "AE]]]");

  expect_stopped(&w, far, "B ACAAB " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test AKHQAB ACAAZ :Dave",
                 "its new numeric is its own server's");
  /* Whether or not we have the client it names. */
  expect_stopped(&w, far, "B ACAAY " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test AKHQAB ACAAZ :Dave",
                 "its new numeric is its own server's");
}

/** And a server says it, never a user. */
static void a_rebind_told_by_a_user_stops_here(void **state)
{
  struct told_rebind w;
  struct Client *erin;

  a_rebind_elsewhere(&w);
  server_link("third.test", "AE]]]");
  erin = remote_user("erin", far, "ACAAD", "erin");

  expect_stopped(&w, erin, "B ACAAB " SID " L :" TOLD_N,
                 "not said by a server");
  /* Whether or not we have the client it names. */
  expect_stopped(&w, erin, "B ACAAZ " SID " L :" TOLD_N,
                 "not said by a server");
}

/** A device is never a ghost: the line names a primary. */
static void a_rebind_told_of_a_device_changes_nothing(void **state)
{
  struct told_rebind w;
  struct Client *primary;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  primary = remote_user("dave", far, "ACAAD", "xavier");
  SetBouncerAlias(w.dave);
  cli_user(w.dave)->alias_primary = primary;

  expect_untold(&w, "B ACAAB " SID " L :" TOLD_N);
}

/** The new numeric must be free: filing ours over it would exit the
 * client that has it. */
static void a_rebind_told_onto_a_numeric_in_use_changes_nothing(void **state)
{
  struct told_rebind w;
  struct Client *erin;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  erin = remote_user("erin", w.edge, "ADAAC", "erin");

  expect_untold(&w, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), erin);
}

/** The new numeric's server must be one we know behind the link the line
 * came over: not unknown, not behind another link, never this server.
 * The rebinding server tells every link but the one its client's N came
 * over, so that server is behind the line's link wherever it is still
 * known; a line that says otherwise goes no further (a server on the far
 * side of the one named would see it behind the line's link, and act).
 * (A server not known here is the one way a true line fails, and has
 * cases of its own below.) */
static void a_rebind_told_onto_a_server_not_behind_the_link_stops_here(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  server_link("third.test", "AE]]]");

  expect_stopped(&w, far, "B ACAAB " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test AKHQAB AEAAC :Dave",
                 "its new server is not behind the link the line came over");
  expect_stopped(&w, far, "B ACAAB " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test AKHQAB ABAAC :Dave",
                 "its new server is not behind the link the line came over");
  /* Whether or not we have the client it names. */
  expect_stopped(&w, far, "B ACAAZ " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test AKHQAB AEAAC :Dave",
                 "its new server is not behind the link the line came over");
}

/** The N of a rebind onto a server nobody here knows ("AZ"). */
#define GONE_N "dave 2 1794500123 ~phone new.real.test AKHQAB AZAAC :Dave"

/** The one true line that names a server we do not know: that server
 * left here (a SQUIT from our side of the rebinding server) while the
 * line was on its way.  The rebinding server gave the old numeric up, and
 * the client it became left with its server: our copy is nobody's, and
 * nothing else would ever end it.  It leaves as a user of a split server
 * does -- a plain exit, never a KILL (a KILL of a session's member ends
 * the session everywhere), and in the name of the server that said so,
 * so that nothing goes back over the link the line came over (that
 * server may have reused the numeric by then).  The line still goes no
 * further: the servers behind us hear the exit. */
static void a_rebind_told_onto_a_server_that_left_ends_our_copy(void **state)
{
  struct told_rebind w;
  char line[LINELEN];

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  server_link("third.test", "AE]]]");
  nlines = nlogged = 0;
  snprintf(line, sizeof(line), "B ACAAB " SID " L :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 1);
  assert_ptr_equal(exited[0], w.dave);
  assert_string_equal(exit_comment[0], "*.net *.split");
  assert_ptr_equal(exit_via[0], far);
  assert_ptr_equal(exit_by[0], far);
  assert_false(exit_killed[0]);
  /* Nothing of its own goes out: not the line, no renumbering of a
   * legacy face, no line to a user here.  The exit says what there is to
   * say. */
  assert_int_equal(nlines, 0);
  /* The copy was not renumbered on its way out. */
  assert_ptr_equal(findNUser("ACAAB"), w.dave);
  assert_ptr_equal(cli_user(w.dave)->server, far);
  assert_string_equal(cli_user(w.dave)->realhost, "old.real.test");
  /* Said once, and once what became of our record of its session. */
  assert_int_equal(nlogged, 2);
  assert_int_equal(logged_count_at(L_WARNING, "BX B", "its new server is not "
                                   "known here (a SQUIT of it crossed the "
                                   "line)"), 1);
  assert_int_equal(logged_count_at(L_WARNING, "BX B", "our copy of ACAAB "
                                   "leaves as a split server's user does, "
                                   "and the line goes no further"), 1);
  assert_int_equal(logged_count_at(L_INFO, "BX B", "our record of session "
                                   SID " of xavier goes with our copy of its "
                                   "primary"), 1);
  assert_int_equal(sessions_under("xavier"), 0);
}

/** Held or live on the server that left makes no difference: it left. */
static void a_rebind_told_held_onto_a_server_that_left_ends_our_copy(void **state)
{
  struct told_rebind w;
  char line[LINELEN];

  a_rebind_elsewhere(&w);
  snprintf(line, sizeof(line), "B ACAAB " SID " H :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 1);
  assert_ptr_equal(exited[0], w.dave);
  assert_false(exit_killed[0]);
  assert_int_equal(line_starts("v3 BX B "), 0);
}

/** The rebinding server is behind the link, not on it: the exit is in
 * its name, and the link it is behind is the one nothing goes back
 * over. */
static void a_rebind_told_onto_a_server_that_left_by_a_server_behind_the_link(void **state)
{
  struct Client *deep = server_behind(far, "deep.test", "AF]]]");
  struct Client *dave = remote_user("dave", deep, "AFAAB", "xavier");
  char line[LINELEN];

  replica_of(dave, SID);
  session_stubs_allow = 1;
  nlines = 0;
  snprintf(line, sizeof(line), "B AFAAB " SID " L :" GONE_N);

  deliver_bx_from(far, deep, line);

  assert_int_equal(nexits, 1);
  assert_ptr_equal(exited[0], dave);
  assert_ptr_equal(exit_via[0], far);
  assert_ptr_equal(exit_by[0], deep);
  assert_int_equal(line_starts("v3 BX B "), 0);
}

/** A copy no record names leaves the same way: it is the client that is
 * nobody's, whatever the records say. */
static void a_rebind_told_onto_a_server_that_left_ends_a_copy_no_record_names(void **state)
{
  struct Client *dave = remote_user("dave", far, "ACAAB", "xavier");
  char line[LINELEN];

  SetIRCv3Aware(far);
  session_stubs_allow = 1;
  nlines = 0;
  snprintf(line, sizeof(line), "B ACAAB " SID " L :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 1);
  assert_ptr_equal(exited[0], dave);
}

/** Our record of its session is settled before the copy leaves, as when
 * a primary's server leaves us (bounce_prepare_squit_promotions()): a
 * replica nothing of ours holds is dropped, and nobody is told -- the
 * session did not end, its primary is on the far side of a split, and a
 * BS X from here would end the copies of servers that can still reach
 * it.  Left to the exit, the record named the copy and the exit ended
 * the session everywhere it could reach. */
static void a_copy_that_leaves_for_a_server_that_left_takes_our_replica(void **state)
{
  struct told_rebind w;
  char line[LINELEN];

  a_rebind_elsewhere(&w);
  server_link("third.test", "AE]]]");
  w.record->hs_state = BOUNCE_HOLDING;
  nlines = 0;
  snprintf(line, sizeof(line), "B ACAAB " SID " H :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 1);
  assert_ptr_equal(exited[0], w.dave);
  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(line_starts("v3 BS X "), 0);
  assert_int_equal(nlines, 0);
}

/** A device of ours on that record is not promoted in the copy's place.
 * A promotion renumbers the old primary where it stands (BX P), and the
 * side the line came from gave that numeric up: it could never be told
 * the new face, and the device would be a user half the network cannot
 * see.  (The exit used to promote it, after the copy's QUIT had gone
 * out: the legacy links had lost the user by then.)  The device leaves,
 * as a device whose session has no primary does, before the copy: its
 * own exit is silent to every user, and its next login starts or joins a
 * session every server knows. */
static void a_copy_that_leaves_for_a_server_that_left_ends_our_devices(void **state)
{
  struct told_rebind w;
  struct Client *phone;
  char line[LINELEN];

  a_rebind_elsewhere(&w);
  server_link("third.test", "AE]]]");
  legacy_link("stock.test", "AS]]]");
  w.record->hs_state = BOUNCE_HOLDING;
  phone = our_device(w.record, 5, w.dave);
  nlines = 0;
  snprintf(line, sizeof(line), "B ACAAB " SID " H :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 2);
  assert_ptr_equal(exited[0], phone);
  assert_string_equal(exit_comment[0], "Bouncer session ended");
  assert_ptr_equal(exit_by[0], &me);
  assert_false(exit_killed[0]);
  assert_ptr_equal(exited[1], w.dave);
  assert_string_equal(exit_comment[1], "*.net *.split");
  assert_false(exit_killed[1]);
  /* Nobody was promoted, and the session was not ended for anyone else. */
  assert_int_equal(line_starts("v3 BX P "), 0);
  assert_int_equal(line_starts("BX P "), 0);
  assert_int_equal(line_starts("v3 BS T "), 0);
  assert_int_equal(line_starts("v3 BS X "), 0);
  assert_int_equal(sessions_under("xavier"), 0);
}

/** Only our own devices: one another server hosts is that server's, and
 * hears the copy's exit. */
static void a_copy_that_leaves_for_a_server_that_left_ends_no_device_of_another_server(void **state)
{
  struct told_rebind w;
  struct Client *third, *tablet;
  char line[LINELEN];

  a_rebind_elsewhere(&w);
  third = server_link("third.test", "AE]]]");
  SetIRCv3Aware(third);
  w.record->hs_state = BOUNCE_HOLDING;
  tablet = remote_user("dave", third, "AEAAC", "xavier");
  make_device(w.record, tablet, w.dave);
  nlines = 0;
  snprintf(line, sizeof(line), "B ACAAB " SID " H :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 1);
  assert_ptr_equal(exited[0], w.dave);
}

/** The copy's QUIT is one event: one msgid and time for every link and
 * for the users here, minted once into the stash of the link the line
 * came over (the line itself carries none) and armed for the exit, as a
 * relayed QUIT is. */
static void a_copy_that_leaves_for_a_server_that_left_leaves_as_one_event(void **state)
{
  struct told_rebind w;
  char line[LINELEN];

  a_rebind_elsewhere(&w);
  server_link("third.test", "AE]]]");
  p10_tags_on = 1;
  cli_s2s_msgid(far)[0] = '\0';
  snprintf(line, sizeof(line), "B ACAAB " SID " L :" GONE_N);

  deliver_bx_from(far, far, line);

  assert_int_equal(nexits, 1);
  assert_int_equal(nminted, 1);
  assert_ptr_equal(minted_for, far);
  assert_string_equal(exit_event[0], "MINTED1");
  assert_string_equal(cli_s2s_msgid(far), "MINTED1");
  /* Armed for this exit alone. */
  assert_string_equal(armed_event, "");
}

/** What a server that left does not change: only a user under the old
 * numeric leaves.  A device is never a ghost, and a client we do not
 * have cannot leave; the line stops all the same, and says that nothing
 * changed. */
static void a_rebind_told_onto_a_server_that_left_ends_no_device(void **state)
{
  struct told_rebind w;
  struct Client *primary;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  primary = remote_user("dave", far, "ACAAD", "xavier");
  SetBouncerAlias(w.dave);
  cli_user(w.dave)->alias_primary = primary;

  expect_stopped(&w, far, "B ACAAB " SID " L :" GONE_N,
                 "its new server is not known here (a SQUIT of it crossed "
                 "the line)");
  expect_stopped(&w, far, "B ACAAZ " SID " L :" GONE_N,
                 "its new server is not known here (a SQUIT of it crossed "
                 "the line)");
}

/** Only the ghost's own server can say its new client's server left: a
 * line from a user, or one that names a numeric that is not its
 * source's, stops for that reason first and ends nothing. */
static void only_the_ghosts_own_server_ends_our_copy(void **state)
{
  struct told_rebind w;
  struct Client *erin;

  a_rebind_elsewhere(&w);
  server_link("third.test", "AE]]]");
  erin = remote_user("erin", far, "ACAAD", "erin");

  expect_stopped(&w, erin, "B ACAAB " SID " L :" GONE_N,
                 "not said by a server");
  expect_stopped(&w, w.edge, "B ACAAB " SID " L :" GONE_N,
                 "not a client of the server that says so");
}

/** An IP that does not decode is refused, as an N's is: the server that
 * rebound read the same N, so it sent no such line, and nobody behind us
 * could read this one either. */
static void a_rebind_told_with_a_broken_ip_stops_here(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);
  legacy_link("stock.test", "AS]]]");
  server_link("third.test", "AE]]]");

  expect_stopped(&w, far, "B ACAAB " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test A!!!!B ADAAC :Dave", "its IP does not decode");
  /* Whether or not we have the client it names. */
  expect_stopped(&w, far, "B ACAAZ " SID " L :dave 2 1794500123 ~phone "
                 "new.real.test A!!!!B ADAAC :Dave", "its IP does not decode");
}

/** A line that is not whole -- the bare letter a server without the
 * handler passes on -- names nothing to change, to pass on or to warn
 * of: it is dropped. */
static void a_rebind_told_without_its_parameters_is_dropped(void **state)
{
  struct told_rebind w;

  a_rebind_elsewhere(&w);

  deliver_bx(far, "B");
  deliver_bx(far, "B ACAAB " SID " L");

  assert_ptr_equal(findNUser("ACAAB"), w.dave);
  assert_int_equal(nlines, 0);
  assert_int_equal(nlogged, 0);
}

/** A larger attached time heard from another server is part of the
 * record that is saved: the server that holds the session would
 * otherwise come back from a crash with the smaller figure.  A figure
 * that is not larger changes nothing and saves nothing. */
static void a_larger_total_heard_is_saved(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  char line[64];

  s->hs_total_active = 86400;
  s->hs_dirty = 0;

  ircd_snprintf(0, line, sizeof(line), "U %s :ta=86400", numeric_of(dave));
  deliver_bx(far, "%s", line);
  assert_int_equal(s->hs_total_active, 86400);
  assert_int_equal(s->hs_dirty, 0);

  ircd_snprintf(0, line, sizeof(line), "U %s :ta=259200", numeric_of(dave));
  deliver_bx(far, "%s", line);
  assert_int_equal(s->hs_total_active, 3 * 86400);
  assert_int_equal(s->hs_dirty, 1);
}

/** The record that stays after two became one is saved with the larger
 * attached time it took, also when its count did not change. */
static void a_merged_records_larger_total_is_saved(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(ghost);
  struct Client *peer = remote_user("dave", far, "ACAAB", "xavier");
  struct BouncerSession *other;

  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_attach_time = 0;
  s->hs_connect_count = 2;
  s->hs_total_active = 3 * 86400;
  other = replica_of(peer, "peers-session-id");
  other->hs_client = NULL;
  other->hs_connect_count = 2;
  other->hs_total_active = 86400;
  other->hs_dirty = 0;
  session_stubs_allow = 1;

  assert_int_equal(bounce_yield_held_ghost(s, ghost, peer, far,
                                           "peers-session-id"), 0);

  assert_int_equal(other->hs_connect_count, 2);
  assert_int_equal(other->hs_total_active, 3 * 86400);
  assert_int_equal(other->hs_dirty, 1);
}

/* ------------------------------------------------------------------ */
/* The same-link successor: a server that hosts neither client         */
/* ------------------------------------------------------------------ */

/** A server behind @a link. */
static struct Client *server_behind(struct Client *link, const char *name,
                                    const char *yxx)
{
  struct Client *c = fake_client(name, STAT_SERVER, link);

  cli_serv(c) = calloc(1, sizeof(struct Server));
  assert_non_null(cli_serv(c));
  SetServerYXX(link, c, yxx);
  cli_serv(c)->up = link;
  return c;
}

/** A legacy server linked to this one, on the list of our links. */
static struct DLink stock_dl;
static struct Client *legacy_link(const char *name, const char *yxx)
{
  struct Client *c = server_link(name, yxx);

  memset(&stock_dl, 0, sizeof(stock_dl));
  stock_dl.value.cptr = c;
  cli_serv(&me)->down = &stock_dl;
  return c;
}

/** A device of ours on @a fd that follows @a primary in @a s, on the
 * list of clients a re-point walks. */
static struct Client *our_device(struct BouncerSession *s, int fd,
                                 struct Client *primary)
{
  struct Client *c = local_user(cli_name(primary), fd, s->hs_account);

  make_device(s, c, primary);
  cli_next(c) = GlobalClientList;
  GlobalClientList = c;
  return c;
}

/** Two records can name one primary (left by a split): a KILL ends both,
 * so neither row brings the killed session back at a restart. */
static void a_kill_ends_every_record_of_its_primary(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *first = session_of(dave);
  struct BouncerSession *second = replica_of(dave, "AZOTHERRECORD");
  struct Client *device = local_user("dave", 5, "xavier");
  struct Client *other = local_user("dave_", 6, "xavier");

  (void)state;
  session_of(other);                     /* the account's other session */
  make_device(first, device, dave);
  assert_int_equal(sessions_under("xavier"), 3);

  bounce_kill_session(second, "bad");

  assert_int_equal(sessions_under("xavier"), 1);
  assert_ptr_equal(bounce_get_session(other)->hs_client, other);
  assert_int_equal(was_exited(device), 1);
  assert_int_equal(was_exited(dave), 0);   /* its caller's to exit */
}

/** The device that asks for the end is its command's to exit, also when it
 * is on another record of the primary than the one it names, and follows
 * another primary, whose session goes on with it. */
static void a_reset_spares_its_caller_on_every_record(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *first = session_of(dave);
  struct BouncerSession *second = replica_of(dave, "AZOTHERRECORD");
  struct Client *caller = local_user("dave", 5, "xavier");
  struct Client *other;
  struct BouncerSession *goes_on;

  (void)state;
  make_device(second, caller, dave);
  other = local_user("dave_", 6, "xavier");
  goes_on = session_of(other);
  make_device(goes_on, caller, other);
  assert_true(bounce_ends_with(first, caller));

  bounce_member_end(first, caller, caller, BOUNCE_MEMBER_END_RESET, "reset");

  assert_int_equal(sessions_under("xavier"), 1);
  assert_true(session_roster_has(goes_on, caller));
  assert_int_equal(was_exited(caller), 0);
  assert_int_equal(was_exited(dave), 1);
}

/** A held session whose Keycloak account was replaced ends alone: another
 * record that names its ghost can have a device in use. */
static void a_replaced_session_ends_alone(void **state)
{
  struct Client *ghost = local_user("dave", 4, "xavier");
  struct BouncerSession *stale = session_of(ghost);
  struct BouncerSession *used = replica_of(ghost, "AZOTHERRECORD");
  struct Client *device = local_user("dave", 5, "xavier");

  (void)state;
  make_device(used, device, ghost);
  SetBouncerHold(ghost);

  bounce_end_replaced_session(stale);

  assert_int_equal(sessions_under("xavier"), 1);
  assert_int_equal(was_exited(device), 0);
  assert_int_equal(was_exited(ghost), 1);
  assert_false(IsBouncerHold(ghost));
}

/** The same for a device the ircd forces off while another is handled. */
static void a_forced_exit_spares_both_devices_on_every_record(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *first = session_of(dave);
  struct BouncerSession *second = replica_of(dave, "AZOTHERRECORD");
  struct Client *handled = local_user("dave", 5, "xavier");
  struct Client *victim = local_user("dave", 6, "xavier");

  (void)state;
  make_device(first, handled, dave);
  make_device(second, victim, dave);

  bounce_forced_exit(handled, victim, BOUNCE_FORCED_BAN, "banned");

  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(was_exited(handled), 0);
  assert_int_equal(was_exited(victim), 0);
  assert_int_equal(was_exited(dave), 1);
}

/** A KILL of a device ends the session it is in, by whichever record of
 * the primary lists it. */
static void a_killed_device_ends_its_session(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *first = session_of(dave);
  struct Client *device = local_user("dave", 5, "xavier");

  (void)state;
  replica_of(dave, "AZOTHERRECORD");
  make_device(first, device, dave);

  bounce_device_killed(device, "bad");

  assert_int_equal(sessions_under("xavier"), 0);
  assert_int_equal(was_exited(dave), 1);
}

/** A device left from a session that ended still points at the primary:
 * a KILL of it does not end the session the primary has now, and that
 * session's end does not take it. */
static void a_killed_stale_device_leaves_the_primary_alone(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *old = session_of(dave), *now;
  struct Client *device = local_user("dave", 5, "xavier");

  (void)state;
  make_device(old, device, dave);
  old->hs_client = NULL;
  bounce_destroy(old);
  client_set_session_id(dave, "");
  now = session_of(dave);

  assert_true(bounce_ends_with(now, dave));
  assert_false(bounce_ends_with(now, device));   /* ORESET's caller */
  bounce_device_killed(device, "bad");

  assert_int_equal(sessions_under("xavier"), 1);
  assert_int_equal(nexits, 0);
}

/** The record keeps the host its primary shows, so a primary of ours
 * that shows another one (a hide, an unhide, a fake host, a sethost) has
 * its record written again.  Nothing else marks it: without this a crash
 * before the next join or part restores the host shown at the last
 * write, although the user had changed it since. */
static void a_primary_that_shows_another_host_has_its_record_written_again(void **state)
{
  struct BouncerSession *s =
    session_showing("xavier.users.test", "host.isp.test", 1);
  struct Client *dave = s->hs_client;

  (void)state;
  assert_string_equal(row_written(s)->bsr_host, "xavier.users.test");
  s->hs_dirty = 0;

  ircd_strncpy(cli_user(dave)->host, "vanity.example", HOSTLEN + 1);
  bounce_shown_host_changed(dave);

  assert_int_equal(s->hs_dirty, 1);
  assert_string_equal(row_written(s)->bsr_host, "vanity.example");
}

/** A held ghost's too: a fake host set while nobody is connected is what
 * the next restore must show. */
static void a_held_ghost_that_shows_another_host_has_its_record_written_again(void **state)
{
  struct BouncerSession *s =
    session_showing("xavier.users.test", "host.isp.test", 1);
  struct Client *ghost = s->hs_client;

  (void)state;
  SetBouncerHold(ghost);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime;
  s->hs_dirty = 0;

  ircd_strncpy(cli_user(ghost)->host, "vanity.example", HOSTLEN + 1);
  bounce_shown_host_changed(ghost);

  assert_int_equal(s->hs_dirty, 1);
  /* written as the held session it is */
  assert_string_equal(row_written(s)->bsr_host, "vanity.example");
  assert_int_equal(row_written(s)->bsr_disconnect_time, CurrentTime);
}

/** Every record that names the client as its primary is written, not the
 * one a lookup by client prefers: after a split two records of one
 * account can name one primary, and either can be the one this server
 * restores. */
static void every_record_of_a_primary_that_shows_another_host_is_written_again(void **state)
{
  struct BouncerSession *s =
    session_showing("xavier.users.test", "host.isp.test", 1);
  struct Client *dave = s->hs_client;
  struct BouncerSession *other = replica_of(dave, "the-other-record");

  (void)state;
  s->hs_dirty = other->hs_dirty = 0;

  bounce_shown_host_changed(dave);

  assert_int_equal(s->hs_dirty, 1);
  assert_int_equal(other->hs_dirty, 1);
}

/** Nor is its own record missed because another record of the account
 * lists the client as a device: a lookup by client answers with that
 * one when it comes first. */
static void a_record_that_lists_the_primary_as_a_device_does_not_hide_its_own(void **state)
{
  struct BouncerSession *s =
    session_showing("xavier.users.test", "host.isp.test", 1);
  struct Client *dave = s->hs_client;
  struct Client *peer = remote_user("erin", far, "ACAAB", "xavier");
  struct BouncerSession *other = replica_of(peer, "the-other-record");

  (void)state;
  /* replica_of() files the newer record first */
  ircd_strncpy(other->hs_aliases[0].ba_numeric, numeric_of(dave),
               sizeof(other->hs_aliases[0].ba_numeric));
  other->hs_alias_count = 1;
  client_set_session_id(dave, s->hs_sessid);
  s->hs_dirty = other->hs_dirty = 0;

  bounce_shown_host_changed(dave);

  assert_int_equal(s->hs_dirty, 1);
  assert_int_equal(other->hs_dirty, 0);
}

/** The record holds the primary's face alone: a device that shows another
 * host, and a user in no session, write nothing. */
static void a_device_that_shows_another_host_writes_nothing(void **state)
{
  struct BouncerSession *s =
    session_showing("xavier.users.test", "host.isp.test", 1);
  struct Client *phone = our_device(s, 5, s->hs_client);
  struct Client *erin = local_user("erin", 6, "erin");

  (void)state;
  s->hs_dirty = 0;

  ircd_strncpy(cli_user(phone)->host, "vanity.example", HOSTLEN + 1);
  bounce_shown_host_changed(phone);
  bounce_shown_host_changed(erin);

  assert_int_equal(s->hs_dirty, 0);
}

/** What this server knows when a server behind `far` has merged two
 * primaries of one session: `far` hosts dave (ACAAB), the primary on our
 * record; edge.test, behind `far`, hosts the session's other primary
 * (ADAAB), whose N `far` relays with the session's id and the mark of a
 * live primary. */
struct upstream_merge {
  struct Client *edge, *old;
  struct BouncerSession *record;
  struct bounce_nick_side theirs;
};

static void an_upstream_merge(struct upstream_merge *w, const char *kc)
{
  memset(w, 0, sizeof(*w));
  w->record = copy_of_daves_session(&w->old, kc);
  SetIRCv3Aware(far);
  w->edge = server_behind(far, "edge.test", "AD]]]");
  SetIRCv3Aware(w->edge);
  w->theirs.state_known = 1;
  w->theirs.sessid = SID;
  w->theirs.numeric = "ADAAB";
}

/** The client the N introduced, as set_nick_name() leaves it. */
static struct Client *the_successor(struct upstream_merge *w)
{
  struct Client *c = remote_user("dave", w->edge, "ADAAB", "xavier");

  client_set_session_id(c, SID);
  return c;
}

/** The N of a live primary of the session on record, from the link its
 * recorded primary is behind, under that primary's nick: a server on
 * that link merged the two.  With any fact missing it is a collision as
 * before. */
static void an_upstream_merge_is_met_as_a_successor(void **state)
{
  struct upstream_merge w;
  struct Client *third = server_link("third.test", "AE]]]");
  struct Client *plain = server_behind(far, "plain.test", "AF]]]");
  struct Client *mine;

  an_upstream_merge(&w, KC_X);

  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 1);
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", ""), 1);
  /* Nothing changed: the record, the client. */
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_null(w.record->hs_succ_old);
  assert_null(w.record->hs_succ_new);
  assert_int_equal(nlines, 0);

  /* over another link than the one its holder is behind */
  assert_int_equal(bounce_successor_meets(third, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  /* from a server that does not run the merge */
  assert_int_equal(bounce_successor_meets(far, plain, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  /* another account, or none */
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "yolanda", KC_X), 0);
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          NULL, ""), 0);
  /* another Keycloak user under the name */
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_Y), 0);
  /* no session id on the line, or another session's */
  w.theirs.sessid = NULL;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.sessid = "0193a5b7c2d17e4f8a6b3d";
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.sessid = SID;
  /* a held ghost, a login in no session, a state nobody vouches for */
  w.theirs.held = 1;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.held = 0;
  w.theirs.non_member = 1;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.non_member = 0;
  /* a state nobody vouches for, under another nick timestamp: the
   * classic collision for the deciding server too */
  w.theirs.state_known = 0;
  w.theirs.lastnick = cli_lastnick(w.old) + 5;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.lastnick = cli_lastnick(w.old);
  w.theirs.state_known = 1;
  /* the record names another primary, or none */
  w.record->hs_client = NULL;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.record->hs_client = w.old;
  /* the holder is a device, not a primary */
  SetBouncerAlias(w.old);
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  ClearBouncerAlias(w.old);
  /* the holder is ours: this server decides that meeting itself */
  mine = local_user("dave", 4, "xavier");
  client_set_session_id(mine, SID);
  w.record->hs_client = mine;
  assert_int_equal(bounce_successor_meets(far, w.edge, mine, &w.theirs,
                                          "xavier", KC_X), 0);
  w.record->hs_client = w.old;

  /* and with every fact back, it is one again */
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 1);
}

/** The N is installed beside the client that held the nick: the pair is
 * noted for the lines from that link, the legacy links renumber the face
 * they hold, and nothing else is said or changed -- the client that held
 * the nick is another server's, and stays the record's primary until its
 * server's line. */
static void a_successor_stands_beside_the_client_it_follows(void **state)
{
  struct upstream_merge w;
  struct Client *stock = legacy_link("stock.test", "AG]]]");
  struct Client *succ;

  an_upstream_merge(&w, "");
  succ = the_successor(&w);
  assert_null(bounce_successor_predecessor(succ));

  bounce_successor_installed(far, w.old, succ);

  /* Whatever link a line about the successor comes over: a legacy link
   * holds the successor's face in the other's channels since its BX P. */
  assert_ptr_equal(bounce_successor_predecessor(succ), w.old);
  assert_null(bounce_successor_predecessor(w.old));
  assert_null(bounce_successor_predecessor(NULL));
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_false(IsBouncerAlias(w.old));
  assert_int_equal(nexits, 0);
  assert_int_equal(line_count("one:stock.test BX P ACAAB ADAAB " SID " dave"), 1);
  assert_int_equal(nlines, 1);
  (void)stock;
}

/** The pair is two clients: when either goes -- a KILL, a split, the
 * line that settles them -- there is none. */
static void a_successor_pair_ends_with_either_client(void **state)
{
  struct upstream_merge w;
  struct Client *succ;

  an_upstream_merge(&w, "");
  succ = the_successor(&w);

  bounce_successor_installed(far, w.old, succ);
  bounce_null_hs_client_pointing_at(succ);          /* the successor goes */
  assert_null(w.record->hs_succ_old);
  assert_null(w.record->hs_succ_new);
  assert_ptr_equal(w.record->hs_client, w.old);

  bounce_successor_installed(far, w.old, succ);
  assert_ptr_equal(bounce_successor_predecessor(succ), w.old);
  bounce_null_hs_client_pointing_at(w.old);         /* the one it follows goes */
  assert_null(w.record->hs_succ_old);
  assert_null(w.record->hs_succ_new);
  assert_null(bounce_successor_predecessor(succ));
}

/** What every install of a primary on a copy leaves (the BX P receiver's,
 * the yield's): the session live, held where the successor is and known
 * by its numeric, and the successor showing the away the face showed --
 * the legacy links renumbered that face in place and kept it. */
static void assert_installed_whole(struct upstream_merge *w,
                                   struct Client *succ)
{
  assert_ptr_equal(w->record->hs_client, succ);
  assert_null(w->record->hs_succ_old);
  assert_null(w->record->hs_succ_new);
  assert_int_equal(w->record->hs_state, BOUNCE_ACTIVE);
  assert_int_equal(w->record->hs_disconnect_time, 0);
  assert_string_equal(w->record->hs_origin, "AD");
  assert_string_equal(w->record->hs_ghost_numeric, "AAB");
  assert_int_equal(w->record->hs_effective_away, BOUNCE_AWAY_AWAY);
  assert_string_equal(w->record->hs_effective_away_msg, "lunch");
}

/** The face the successor stands beside shows an away. */
static void the_face_is_at_lunch(struct upstream_merge *w)
{
  static char lunch[] = "lunch";

  cli_user(w->old)->away = lunch;
}

/** A BX C that names the client the successor stands beside as its
 * alias settles the pair: the record's primary is the successor --
 * installed whole -- our device of the session follows it and is
 * announced under it, and the legacy links, which hold the successor's
 * face since the N, hear no QUIT. */
static void the_merging_servers_bx_c_settles_the_pair(void **state)
{
  struct upstream_merge w;
  struct Client *stock = legacy_link("stock.test", "AG]]]");
  struct Client *succ, *phone;
  char bxc[128];

  an_upstream_merge(&w, "");
  the_face_is_at_lunch(&w);
  phone = our_device(w.record, 4, w.old);
  succ = the_successor(&w);
  bounce_successor_installed(far, w.old, succ);
  nlines = 0;
  session_stubs_allow = 1;

  deliver_bx(far, "C ADAAB ACAAB xavier " SID " + :");

  assert_true(IsBouncerAlias(w.old));
  assert_ptr_equal(cli_user(w.old)->alias_primary, succ);
  assert_installed_whole(&w, succ);
  assert_ptr_equal(cli_user(phone)->alias_primary, succ);
  ircd_snprintf(0, bxc, sizeof(bxc), "v3 BX C ADAAB %s xavier " SID,
                numeric_of(phone));
  assert_int_equal(line_starts(bxc), 1);
  assert_int_equal(line_starts("one:stock.test"), 0);
  assert_int_equal(nexits, 0);
  (void)stock;
}

/** The same BX C for a client no successor stands beside is as before,
 * under one nick too: the legacy links hear the demoted face quit.  The
 * pair decides, never the nick. */
static void a_bx_c_convert_with_no_pair_retracts_the_face(void **state)
{
  struct upstream_merge w;
  struct Client *stock = legacy_link("stock.test", "AG]]]");
  struct Client *other;

  an_upstream_merge(&w, "");
  other = remote_user("dave", w.edge, "ADAAB", "xavier");
  client_set_session_id(other, SID);
  nlines = 0;
  session_stubs_allow = 1;

  deliver_bx(far, "C ADAAB ACAAB xavier " SID " + :");

  assert_true(IsBouncerAlias(w.old));
  assert_ptr_equal(cli_user(w.old)->alias_primary, other);
  assert_int_equal(line_count("one:stock.test Q :Promoted to alias of dave"), 1);
  (void)stock;
}

/** A BX X of the client the successor stands beside (a held ghost that
 * yielded) settles the pair too: our device follows the successor before
 * the ghost goes, the record's primary is the successor -- installed
 * whole: the session was held and is live again -- and the legacy links
 * hear no QUIT of a face they no longer hold.  The ghost's channels are
 * not handed over: it left with them where it yielded. */
static void the_yielding_servers_bx_x_settles_the_pair(void **state)
{
  struct upstream_merge w;
  struct Client *stock = legacy_link("stock.test", "AG]]]");
  struct Client *succ, *phone;
  char bxc[128];

  an_upstream_merge(&w, "");
  the_face_is_at_lunch(&w);
  w.record->hs_state = BOUNCE_HOLDING;
  w.record->hs_disconnect_time = CurrentTime - 30;
  join_room(w.old);
  phone = our_device(w.record, 4, w.old);
  succ = the_successor(&w);
  bounce_successor_installed(far, w.old, succ);
  nlines = 0;
  session_stubs_allow = 1;
  stub_channels_given = 0;

  deliver_bx(far, "X ACAAB");

  assert_installed_whole(&w, succ);
  assert_int_equal(stub_channels_given, 0);
  assert_ptr_equal(cli_user(phone)->alias_primary, succ);
  ircd_snprintf(0, bxc, sizeof(bxc), "v3 BX C ADAAB %s xavier " SID,
                numeric_of(phone));
  assert_int_equal(line_starts(bxc), 1);
  assert_int_equal(line_starts("one:stock.test"), 0);
  (void)stock;
}

/** A BX X of a client that was no ghost: its server made it the
 * successor's alias, gave the successor its channels, and could not
 * finish (the demoted connection was already going), so the alias's exit
 * is the only line.  The successor takes the channels here too, before
 * the other goes: it holds them there. */
static void a_bx_x_of_a_live_client_hands_its_channels_over(void **state)
{
  struct upstream_merge w;
  struct Client *succ;

  an_upstream_merge(&w, "");
  join_room(w.old);
  succ = the_successor(&w);
  bounce_successor_installed(far, w.old, succ);
  session_stubs_allow = 1;
  stub_channels_given = 0;

  deliver_bx(far, "X ACAAB");

  assert_ptr_equal(w.record->hs_client, succ);
  assert_int_equal(stub_channels_given, 1);
}

/** The merging server states the session's figures under the successor
 * right behind its N, before the line that settles the pair: they are
 * this record's, which notes the successor, though its primary is still
 * the other client. */
static void figures_named_by_a_successor_are_its_records(void **state)
{
  struct upstream_merge w;
  struct Client *succ;

  an_upstream_merge(&w, "");
  w.record->hs_connect_count = 3;
  w.record->hs_total_active = 100;
  succ = the_successor(&w);

  /* No pair: a client the record does not name counts for nothing. */
  deliver_bx(far, "U ADAAB :cc=5");
  deliver_bx(far, "U ADAAB :ta=500");
  assert_int_equal(w.record->hs_connect_count, 3);
  assert_int_equal(w.record->hs_total_active, 100);

  bounce_successor_installed(far, w.old, succ);
  deliver_bx(far, "U ADAAB :cc=5");
  deliver_bx(far, "U ADAAB :ta=500");
  assert_int_equal(w.record->hs_connect_count, 5);
  assert_int_equal(w.record->hs_total_active, 500);
  /* The start of an open stretch is its own server's to say. */
  assert_int_equal(w.record->hs_stated_attach_time, 0);
}

/** An N with no hold mark we trust, at the nick timestamp the client we
 * have carries, is a merge the deciding server may make without a mark
 * (it reads the client it hosts as live and the other as unknown, and at
 * equal timestamps merges): followed as a marked one is.  A server one
 * release older between us and the deciding one passes no mark on. */
static void an_unmarked_merge_at_equal_nick_times_is_met_as_a_successor(void **state)
{
  struct upstream_merge w;
  struct Client *third = server_link("third.test", "AE]]]");

  an_upstream_merge(&w, KC_X);
  cli_lastnick(w.old) = 1794400000;
  w.theirs.state_known = 0;
  w.theirs.lastnick = 1794400000;

  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 1);
  /* Nothing changed. */
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_int_equal(nlines, 0);

  /* another nick timestamp */
  w.theirs.lastnick = 1794400001;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.lastnick = 1794400000;
  /* every other fact as for a marked one: the link, the session id, the
   * record, the account, the Keycloak user */
  assert_int_equal(bounce_successor_meets(third, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.sessid = "0193a5b7c2d17e4f8a6b3d";
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.theirs.sessid = SID;
  w.record->hs_client = NULL;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 0);
  w.record->hs_client = w.old;
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "yolanda", KC_X), 0);
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_Y), 0);
  assert_int_equal(bounce_successor_meets(far, w.edge, w.old, &w.theirs,
                                          "xavier", KC_X), 1);
}

/* ------------------------------------------------------------------ */
/* The server between two copies of a session                          */
/* ------------------------------------------------------------------ */

/** A link whose server stamps hold marks and trusts ours. */
static void marks_trusted_on(struct Client *link)
{
  SetIRCv3Aware(link);
  SetHoldMark(link);
  SetHoldMarkSent(link);
}

/** This server between two copies of dave's session: `far` hosts dave
 * (ACAAB), the primary on our record; third.test, another link, hosts
 * the session's other primary (AEAAB), whose N it sends in its burst
 * with the session's id and the mark of a live primary.  Every server
 * stamps hold marks and trusts them.  Our own burst to third.test
 * introduced the client we have, and said nothing of it but its N and
 * its session id: a burst states no hold mark for a client of another
 * server. */
struct two_copies {
  struct Client *third, *old;
  struct BouncerSession *record;
  struct bounce_nick_side theirs;
};

/** The scene before our burst to third.test: that server has not met
 * the client we have. */
static void between_two_copies_unburst(struct two_copies *w, const char *kc)
{
  memset(w, 0, sizeof(*w));
  w->record = copy_of_daves_session(&w->old, kc);
  ircd_strncpy(w->record->hs_ghost_numeric, "AAB",
               sizeof(w->record->hs_ghost_numeric));
  cli_lastnick(w->old) = 1794400000;
  p10_tags_on = 1;
  marks_trusted_on(far);
  cli_serv(far)->link_serial = 3;
  w->third = server_link("third.test", "AE]]]");
  marks_trusted_on(w->third);
  cli_serv(w->third)->link_serial = 7;
  SetBurst(w->third);
  /* registered, as server_estab() leaves it: its barrier PONG, which
   * follows every line it makes reading our burst, is still to come */
  bounce_away_merge_link_up(w->third);
  w->theirs.state_known = 1;
  w->theirs.lastnick = 1794400000;
  w->theirs.sessid = SID;
  w->theirs.numeric = "AEAAB";
  staged_sessid[0] = '\0';
  staged_held = 0;
}

static void between_two_copies(struct two_copies *w, const char *kc)
{
  between_two_copies_unburst(w, kc);
  bounce_set_burst_n_hint(w->old, w->third);
  staged_sessid[0] = '\0';
  staged_held = 0;
}

/** A link burst's N for a client of another server carries the session
 * id that client carries and no hold mark: only its own server knows its
 * state, and what that server stamped at its N is not known now.  The
 * server on the link reads it as a client nobody vouches for, as it
 * always has. */
static void a_burst_states_the_session_id_and_no_mark_for_another_servers_client(void **state)
{
  struct two_copies w;

  between_two_copies_unburst(&w, KC_X);

  assert_int_equal(bounce_set_burst_n_hint(w.old, w.third), 0);
  assert_string_equal(staged_sessid, SID);
  assert_int_equal(staged_held, 0);

  /* a held ghost on our record: no mark either */
  w.record->hs_state = BOUNCE_HOLDING;
  staged_sessid[0] = '\0';
  assert_int_equal(bounce_set_burst_n_hint(w.old, w.third), 0);
  assert_string_equal(staged_sessid, SID);
  assert_int_equal(staged_held, 0);
  (void)state;
}

/** A link our burst to is held back (gated), marks trusted both ways,
 * and frank: a live primary of ours with a session. */
static struct Client *a_gated_link_and_frank(struct Client **frank,
                                             struct BouncerSession **s)
{
  struct Client *link;

  p10_tags_on = 1;
  link = server_link("third.test", "AE]]]");
  marks_trusted_on(link);
  cli_serv(link)->link_serial = 7;
  SetBurst(link);
  SetBurstGated(link);
  *frank = local_user("frank", 4, "frank");
  *s = session_of(*frank);
  staged_sessid[0] = '\0';
  staged_held = 0;
  return link;
}

/** The socket of @a c drops: its session holds it as a ghost. */
static void its_socket_drops(struct Client *c, struct BouncerSession *s)
{
  LocalClientArray[4] = NULL;
  cli_fd(c) = -1;
  SetBouncerHold(c);
  s->hs_state = BOUNCE_HOLDING;
  s->hs_disconnect_time = CurrentTime - 60;
}

/** A server that keeps its client against an N while its own burst to
 * that link is held back has decided from the client as it was then, and
 * its burst has said nothing yet.  Where it decided as a live primary,
 * that is what the burst states although the client's socket has dropped
 * since: the other end reads that mark and decides the same meeting from
 * the same state.  (Stated as it is by then -- a held ghost -- the other
 * end's live client would keep too, and each side would have a client
 * the other does not.) */
static void a_refusal_behind_a_gate_is_what_the_burst_states(void **state)
{
  struct Client *frank, *link;
  struct BouncerSession *s;

  link = a_gated_link_and_frank(&frank, &s);
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_PRIMARY);

  its_socket_drops(frank, s);
  ClearBurstGated(link);             /* the gate opens: our burst goes out */
  assert_int_equal(bounce_set_burst_n_hint(frank, link),
                   BOUNCE_HOLD_MARK_PRIMARY);
  assert_int_equal(staged_held, BOUNCE_HOLD_MARK_PRIMARY);
  assert_string_equal(staged_sessid, s->hs_sessid);
}

/** The other way round is not kept: refused as a held ghost, revived
 * before the burst, the client is stated as the live primary it is.  A
 * ghost keeps only against another held ghost, and that one yields to a
 * live primary as well, so nothing is contradicted -- while a mark that
 * still said "held" would leave the other server holding, as a held
 * session, one whose user is back. */
static void a_refusal_as_a_held_ghost_is_not_kept(void **state)
{
  struct Client *frank, *link;
  struct BouncerSession *s;

  link = a_gated_link_and_frank(&frank, &s);
  its_socket_drops(frank, s);
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_HELD);
  assert_int_equal(bounce_burst_stamp_for(frank, link), 0);

  ClearBouncerHold(frank);           /* the user is back */
  s->hs_state = BOUNCE_ACTIVE;
  ClearBurstGated(link);
  assert_int_equal(bounce_set_burst_n_hint(frank, link),
                   BOUNCE_HOLD_MARK_PRIMARY);
  assert_int_equal(staged_held, BOUNCE_HOLD_MARK_PRIMARY);
}

/** With nothing refused the burst states the client as it is when the
 * burst goes out, as before. */
static void without_a_refusal_a_gated_burst_states_the_client_as_it_is(void **state)
{
  struct Client *frank, *link;
  struct BouncerSession *s;

  link = a_gated_link_and_frank(&frank, &s);
  assert_int_equal(bounce_burst_stamp_for(frank, link), 0);
  its_socket_drops(frank, s);
  assert_int_equal(bounce_burst_stamp_for(frank, link), 0);
  ClearBurstGated(link);
  assert_int_equal(bounce_set_burst_n_hint(frank, link),
                   BOUNCE_HOLD_MARK_HELD);
  assert_int_equal(staged_held, BOUNCE_HOLD_MARK_HELD);
}

/** While the gate holds, the refusal is what this server decides from
 * for any other N of that link too -- and the first refusal stands. */
static void a_refusal_behind_a_gate_decides_the_gates_other_ns_too(void **state)
{
  struct Client *frank, *link;
  struct BouncerSession *s;

  link = a_gated_link_and_frank(&frank, &s);
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_PRIMARY);
  its_socket_drops(frank, s);
  assert_int_equal(bounce_burst_stamp_for(frank, link),
                   BOUNCE_HOLD_MARK_PRIMARY);

  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_HELD);
  assert_int_equal(bounce_burst_stamp_for(frank, link),
                   BOUNCE_HOLD_MARK_PRIMARY);

  /* once the burst went out it is the burst's own mark that is read,
   * and that is the same one */
  ClearBurstGated(link);
  bounce_note_burst_stamp(frank, link, bounce_set_burst_n_hint(frank, link));
  assert_int_equal(bounce_burst_stamp_for(frank, link),
                   BOUNCE_HOLD_MARK_PRIMARY);
}

/** A refusal is one link's, and one establishment of it. */
static void a_refusal_behind_a_gate_is_one_links_and_one_establishments(void **state)
{
  struct Client *frank, *link, *fourth;
  struct BouncerSession *s;

  link = a_gated_link_and_frank(&frank, &s);
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_PRIMARY);
  its_socket_drops(frank, s);

  /* another link, gated too */
  fourth = server_link("fourth.test", "AF]]]");
  marks_trusted_on(fourth);
  cli_serv(fourth)->link_serial = 9;
  SetBurst(fourth);
  SetBurstGated(fourth);
  assert_int_equal(bounce_burst_stamp_for(frank, fourth), 0);
  ClearBurstGated(fourth);
  assert_int_equal(bounce_set_burst_n_hint(frank, fourth),
                   BOUNCE_HOLD_MARK_HELD);

  /* the same link, linked again */
  cli_serv(link)->link_serial = 8;
  assert_int_equal(bounce_burst_stamp_for(frank, link), 0);
  ClearBurstGated(link);
  assert_int_equal(bounce_set_burst_n_hint(frank, link),
                   BOUNCE_HOLD_MARK_HELD);
}

/** Only a refusal behind a gate, of a client of ours, decided as a live
 * primary, is kept: nothing else has a burst still to come that could
 * contradict it. */
static void only_a_gated_refusal_of_our_own_member_is_kept(void **state)
{
  struct Client *frank, *link, *theirs;
  struct BouncerSession *s;

  link = a_gated_link_and_frank(&frank, &s);

  /* no mark, a mark that is none, a login in no session, a held ghost */
  bounce_pin_burst_stamp(frank, link, 0);
  bounce_pin_burst_stamp(frank, link, 'x');
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_OUTSIDER);
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_HELD);
  assert_int_equal(bounce_burst_stamp_for(frank, link), 0);

  /* a client of another server: its own server's to state */
  theirs = remote_user("gina", far, "ACAAC", "gina");
  bounce_pin_burst_stamp(theirs, link, BOUNCE_HOLD_MARK_PRIMARY);
  assert_int_equal(bounce_burst_stamp_for(theirs, link), 0);

  /* a link that is not gated has had our burst: nothing to pin */
  ClearBurstGated(link);
  bounce_pin_burst_stamp(frank, link, BOUNCE_HOLD_MARK_PRIMARY);
  its_socket_drops(frank, s);
  assert_int_equal(bounce_set_burst_n_hint(frank, link),
                   BOUNCE_HOLD_MARK_HELD);
}

/** The decline is only for a client our burst to that link introduced:
 * then the link's server met it during its own burst, and decided from
 * the hold mark its burst stated for its client -- the mark we read on
 * the N.  A client that reached us after our burst went out was relayed
 * to that server later, and it decided from its client as it was by
 * then: the classic rules here, as before. */
static void the_server_between_declines_only_for_a_client_its_burst_introduced(void **state)
{
  struct two_copies w;
  struct Client *fourth;

  between_two_copies_unburst(&w, KC_X);
  /* our burst to the link went out before the client reached us */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* our burst introduced it */
  bounce_set_burst_n_hint(w.old, w.third);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  /* an earlier establishment of that link: this one has not met it by
   * our burst */
  cli_serv(w.third)->link_serial = 8;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  cli_serv(w.third)->link_serial = 7;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  /* a later burst of ours, to another link: one link at a time */
  fourth = server_link("fourth.test", "AH]]]");
  marks_trusted_on(fourth);
  cli_serv(fourth)->link_serial = 9;
  bounce_set_burst_n_hint(w.old, fourth);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  assert_int_equal(nexits, 0);
  (void)state;
}

/** The N of the session's other primary, over another link than the one
 * our record's primary is behind, at the nick time ours carries: the
 * classic rules would end both, and with them the session everywhere.
 * We decide as the server of the client we have would, from our record
 * of it and the mark on the N.  It keeps (two live primaries, ours the
 * lower numeric): the N is declined.  Nothing is changed and nothing is
 * said -- the other server, which read our N with no mark at the same
 * nick time, merges by the same order and yields. */
static void the_server_between_declines_the_n_its_client_keeps_against(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);
  nlines = 0;

  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", ""), 1);
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_null(w.record->hs_succ_old);
  assert_null(w.record->hs_succ_new);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);

  /* a held ghost on the other side: our live one keeps */
  w.theirs.held = 1;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  w.theirs.held = 0;
}

/** Only an N that the incoming client's own server sent us itself.  One
 * that a server between relayed is that server's to decide first, and it
 * hosts neither client: the classic rules, here as there. */
static void the_server_between_leaves_a_relayed_n_to_the_classic_rules(void **state)
{
  struct two_copies w;
  struct Client *edge;

  between_two_copies(&w, KC_X);
  edge = server_behind(w.third, "edge.test", "AH]]]");
  SetIRCv3Aware(edge);
  w.theirs.numeric = "AHAAB";

  assert_int_equal(bounce_relay_meets(w.third, edge, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.held = 1;
  assert_int_equal(bounce_relay_meets(w.third, edge, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* the same N from its own server is declined */
  w.theirs.held = 0;
  w.theirs.numeric = "AEAAB";
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
}

/** Only at one nick time, and never against an N with no mark we trust.
 * At differing nick times the classic rules end one of the two and keep
 * the older, here and on the incoming client's server alike: each
 * reaches that by itself. */
static void the_server_between_declines_only_at_one_nick_time(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);

  /* a held ghost that holds the nick longer than our live client, or
   * for a shorter time */
  w.theirs.held = 1;
  w.theirs.lastnick = cli_lastnick(w.old) - 60;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.lastnick = cli_lastnick(w.old) + 60;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* as long: declined */
  w.theirs.lastnick = cli_lastnick(w.old);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  /* a live primary, later or earlier than ours */
  w.theirs.held = 0;
  w.theirs.lastnick = cli_lastnick(w.old) + 60;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.lastnick = cli_lastnick(w.old) - 60;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.lastnick = cli_lastnick(w.old);
  /* no mark on the N */
  w.theirs.state_known = 0;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);
}

/** Where the client we have does not keep, the incoming one should win:
 * that is its server's and our client's server's to carry out, not ours.
 * The classic rules decide here, as before. */
static void the_server_between_leaves_what_its_client_loses_to_the_classic_rules(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);

  /* the incoming one is the lower numeric */
  w.theirs.numeric = "AAAAB";
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.numeric = "AEAAB";
  /* a login in no session */
  w.theirs.non_member = 1;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.non_member = 0;

  /* our copy is a held ghost, the incoming one live */
  w.record->hs_state = BOUNCE_HOLDING;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);
}

/** The client we have is read from our record of its session as it is
 * when the N arrives: a live primary, or a held ghost when the record is
 * held and no device of the session is connected -- as its own server
 * reads it.  Nothing was stated to the other server, and nothing that
 * server does depends on what our record says. */
static void the_server_between_decides_from_its_record_as_it_is(void **state)
{
  struct two_copies w;
  struct Client *phone;

  between_two_copies(&w, KC_X);

  /* a live primary against a live primary: the lower numeric, ours */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);

  /* held, nobody connected: a ghost never keeps against a live client */
  w.record->hs_state = BOUNCE_HOLDING;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* two held ghosts of the session: the lower numeric keeps */
  w.theirs.held = 1;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  w.theirs.numeric = "AAAAB";
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.numeric = "AEAAB";
  w.theirs.held = 0;

  /* held, with a device connected somewhere: live, as at its home */
  phone = remote_user("dave", far, "ACAAC", "xavier");
  make_device(w.record, phone, w.old);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);
}

/** Only with the lower numeric.  The incoming client's server may have
 * read its own client in another state than the mark its N carries (a
 * burst held back by a gate on a build one release older, a stamp a
 * second link's burst replaced): read as a live primary with the lower
 * numeric, it kept it and refused our N.  A live client of ours keeps
 * against a held ghost whichever numeric by the order the clients' own
 * servers use, but is declined for here only with the lower one. */
static void the_server_between_declines_only_with_the_lower_numeric(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);
  nlines = 0;

  /* ours ACAAB, live, against a held ghost AEAAB: declined */
  w.theirs.held = 1;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  /* the same ghost under a lower numeric than ours: the classic rules */
  w.theirs.numeric = "AAAAB";
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* a live primary there with the lower numeric: the classic rules too */
  w.theirs.held = 0;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);
}

/** With any fact missing the meeting is a collision as before. */
static void the_server_between_needs_every_fact(void **state)
{
  struct two_copies w;
  struct Client *plain, *mine;

  between_two_copies(&w, KC_X);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);

  /* over the link its holder is behind: a server there decided
   * (bounce_successor_meets()) */
  assert_int_equal(bounce_relay_meets(far, far, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* the link's burst is over: its server has met the client we have by
   * more than our burst's N */
  ClearBurst(w.third);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetBurst(w.third);
  /* from a server that does not run the merge */
  plain = server_behind(w.third, "plain.test", "AF]]]");
  assert_int_equal(bounce_relay_meets(w.third, plain, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  /* another account, or none */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "yolanda", KC_X), 0);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      NULL, ""), 0);
  /* another Keycloak user under the name */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_Y), 0);
  /* no session id on the line, or another session's */
  w.theirs.sessid = NULL;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.sessid = "0193a5b7c2d17e4f8a6b3d";
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.theirs.sessid = SID;
  /* the record names another primary, or none */
  w.record->hs_client = NULL;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  w.record->hs_client = w.old;
  /* the holder is a device, not a primary */
  SetBouncerAlias(w.old);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  ClearBouncerAlias(w.old);
  /* the holder is ours: this server decides that meeting itself */
  mine = local_user("dave", 4, "xavier");
  client_set_session_id(mine, SID);
  w.record->hs_client = mine;
  assert_int_equal(bounce_relay_meets(w.third, w.third, mine, &w.theirs,
                                      "xavier", KC_X), 0);
  w.record->hs_client = w.old;
  assert_int_equal(bounce_relay_meets(NULL, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, NULL,
                                      "xavier", KC_X), 0);

  /* and with every fact back, it is declined again */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  assert_int_equal(nlines, 0);
}

/** A server on the tree of servers, under @a up: the list the code walks
 * to ask every server it knows. */
static struct DLink tree_dl[6];
static int ntree;
static void on_the_tree(struct Client *up, struct Client *server)
{
  struct DLink *dl;

  assert_true(ntree < 6);
  dl = &tree_dl[ntree++];
  memset(dl, 0, sizeof(*dl));
  dl->value.cptr = server;
  dl->next = cli_serv(up)->down;
  cli_serv(up)->down = dl;
}

/** Only while every fork server follows.  The server that yields relays
 * the N of the client we kept to the servers behind it, with no hold
 * mark; one that runs the rules before these answers it with a KILL of
 * that client, and where that KILL crosses the client's handover to a
 * device the user is left on one side only.  So with one server that
 * speaks the bouncer lines ('F') and does not announce these rules
 * ('K'), anywhere we know of, the classic rules decide here as they did.
 * A legacy server announces neither letter and is never sent that N. */
static void the_server_between_declines_only_while_every_fork_server_follows(void **state)
{
  struct two_copies w;
  struct Client *deep, *stock;

  between_two_copies(&w, KC_X);
  ntree = 0;
  on_the_tree(&me, far);
  on_the_tree(&me, w.third);
  SetBxfAware(far);
  SetRelayRules(far);
  SetBxfAware(w.third);
  SetRelayRules(w.third);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);

  /* a fork server behind the N's link, on the rules before these */
  deep = server_behind(w.third, "deep.test", "AF]]]");
  on_the_tree(w.third, deep);
  SetBxfAware(deep);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetRelayRules(deep);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);

  /* the N's own server */
  ClrFlag(w.third, FLAG_RELAY_RULES);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetRelayRules(w.third);

  /* the server of the client we have */
  ClrFlag(far, FLAG_RELAY_RULES);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetRelayRules(far);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);

  /* a legacy server announces neither letter */
  stock = server_behind(far, "stock.test", "AG]]]");
  on_the_tree(far, stock);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  (void)state;
}

/** Over a link both of whose ends announce the yield rule ('Y', ship 2b)
 * the N of a session member at one nick time is declined where the
 * shipped order leaves it to the classic rules: the incoming client with
 * the lower numeric, a held ghost of ours against a live one.  Only with
 * the letter at both ends of that link; a login in no session never. */
static void the_server_between_declines_whatever_the_order_over_a_yield_link(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);
  w.theirs.numeric = "AAAAB";   /* the incoming client the lower */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetRelayYield(w.third);       /* its letter, not ours */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetRelayYieldSent(w.third);   /* both ends */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  ClrFlag(w.third, FLAG_RELAY_YIELD);   /* ours, not its */
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  SetRelayYield(w.third);
  /* our copy a held ghost, the incoming one live */
  w.record->hs_state = BOUNCE_HOLDING;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  /* a login in no session */
  w.theirs.non_member = 1;
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 0);
  assert_int_equal(nlines, 0);
  assert_int_equal(nexits, 0);
  (void)state;
}

/** The linking server's side (ship 2b): an N its own link's server
 * relays -- its client's server is another -- over a link both of whose
 * ends announce 'Y' is one its live session primary yields to; one the
 * link's own server sends is not relayed.  And it yields to a relayed N
 * only while every fork server at or behind its OTHER links announces
 * the relay rules ('K'): those meet the kept client by the N it relays.
 * The N's own side is the server between's to judge. */
static void the_linking_server_reads_a_relayed_n_and_its_own_side(void **state)
{
  struct Client *between, *edge, *other, *behind, *far_side;
  struct bounce_nick_side t;

  ntree = 0;
  between = server_link("between.test", "AE]]]");
  on_the_tree(&me, between);
  SetIRCv3Aware(between);
  SetBxfAware(between);
  SetRelayRules(between);
  edge = server_behind(between, "edge.test", "AH]]]");
  on_the_tree(between, edge);
  SetIRCv3Aware(edge);

  /* the link's own server: not relayed */
  SetRelayYield(between);
  SetRelayYieldSent(between);
  memset(&t, 0, sizeof t);
  bounce_relay_incoming_side(between, between, &t);
  assert_int_equal(t.relayed_yield, 0);
  assert_int_equal(t.relayed_unfollowed, 0);
  /* relayed, both letters */
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_yield, 1);
  assert_int_equal(t.relayed_unfollowed, 0);
  /* one end's letter only */
  ClrFlag(between, FLAG_RELAY_YIELD_SENT);
  memset(&t, 0, sizeof t);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_yield, 0);
  SetRelayYieldSent(between);
  ClrFlag(between, FLAG_RELAY_YIELD);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_yield, 0);
  SetRelayYield(between);

  /* a fork server on our other side without the relay rules */
  other = server_link("other.test", "AK]]]");
  on_the_tree(&me, other);
  SetBxfAware(other);
  memset(&t, 0, sizeof t);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_unfollowed, 1);
  SetRelayRules(other);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_unfollowed, 0);
  /* ... or behind it */
  behind = server_behind(other, "behind.test", "AL]]]");
  on_the_tree(other, behind);
  SetBxfAware(behind);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_unfollowed, 1);
  SetRelayRules(behind);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_unfollowed, 0);
  /* a fork server behind the N's own link is not ours to ask */
  far_side = server_behind(between, "farside.test", "AM]]]");
  on_the_tree(between, far_side);
  SetBxfAware(far_side);
  bounce_relay_incoming_side(between, edge, &t);
  assert_int_equal(t.relayed_unfollowed, 0);
  /* an N the link's own server sent reads nothing of either */
  memset(&t, 0, sizeof t);
  ClrFlag(behind, FLAG_RELAY_RULES);
  bounce_relay_incoming_side(between, between, &t);
  assert_int_equal(t.relayed_yield, 0);
  assert_int_equal(t.relayed_unfollowed, 0);
  (void)state;
}

/** The declined copy's server still announces its copy of the session in
 * its burst.  Its BS A names the client whose N we declined: our record
 * keeps the primary we can see and that primary's numeric -- the
 * declined copy's would be read with the record's origin once the slot
 * empties, and name some other client of that server -- and the line's
 * time is not our primary's activity.  It is passed on as it came. */
static void the_declined_copys_attach_leaves_our_record_whole(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);
  w.record->hs_last_active = CurrentTime - 900;
  nlines = 0;

  deliver_bs(w.third, "A xavier " SID " AAB %lu 0",
             (unsigned long)(CurrentTime - 5));

  assert_ptr_equal(w.record->hs_client, w.old);
  assert_string_equal(w.record->hs_ghost_numeric, "AAB");
  assert_string_equal(w.record->hs_origin, "AC");
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_int_equal(w.record->hs_last_active, CurrentTime - 900);
  assert_int_equal(nlines, 1);
  assert_int_equal(line_starts("v3 BS A xavier " SID " AAB "), 1);
}

/** The declined client's socket drops before its server read our N for
 * the client we kept: its server holds its copy and says so (BS D),
 * naming the client whose N we declined.  Our record keeps the primary
 * we can see -- live, with its numeric, time and channels -- and the line
 * is passed on as it came.  Outside the link's burst too.  With nobody
 * in the slot, as before. */
static void the_declined_copys_hold_leaves_our_record_whole(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);
  ircd_strncpy(w.record->hs_channels[0].name, "#kept",
               sizeof(w.record->hs_channels[0].name));
  w.record->hs_disconnect_time = 0;
  nlines = 0;

  deliver_bs(w.third, "D xavier " SID " AAQ %lu :#elsewhere",
             (unsigned long)(CurrentTime - 5));
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_string_equal(w.record->hs_ghost_numeric, "AAB");
  assert_int_equal(w.record->hs_disconnect_time, 0);
  assert_string_equal(w.record->hs_channels[0].name, "#kept");
  assert_int_equal(line_starts("v3 BS D xavier " SID " AAQ "), 1);

  /* outside the burst */
  ClearBurst(w.third);
  deliver_bs(w.third, "D xavier " SID " AAQ %lu :#elsewhere",
             (unsigned long)(CurrentTime - 5));
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_string_equal(w.record->hs_ghost_numeric, "AAB");

  /* nobody in the slot: the line is all we know, as before */
  w.record->hs_client = NULL;
  deliver_bs(w.third, "D xavier " SID " AAQ %lu :#elsewhere",
             (unsigned long)(CurrentTime - 5));
  assert_int_equal(w.record->hs_state, BOUNCE_HOLDING);
  assert_string_equal(w.record->hs_ghost_numeric, "AAQ");
  (void)state;
}

/** The same line while the declined copy's numeric differs from the one
 * our record keeps: the kept one stays. */
static void the_declined_copys_attach_never_renumbers_a_primary_we_can_see(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);
  w.record->hs_state = BOUNCE_HOLDING;
  nlines = 0;

  deliver_bs(w.third, "A xavier " SID " AAQ %lu 0",
             (unsigned long)CurrentTime);

  assert_ptr_equal(w.record->hs_client, w.old);
  assert_string_equal(w.record->hs_ghost_numeric, "AAB");
  assert_int_equal(w.record->hs_state, BOUNCE_HOLDING);
  assert_int_equal(line_starts("v3 BS A xavier " SID " AAQ "), 1);
}

/** As before where the rule does not reach: with nobody in the slot the
 * numeric is all we know of the primary, and outside a burst the line
 * says a connection attached there. */
static void an_attach_naming_an_unknown_client_is_otherwise_as_before(void **state)
{
  struct two_copies w;

  between_two_copies(&w, KC_X);

  /* nobody in the slot */
  w.record->hs_client = NULL;
  deliver_bs(w.third, "A xavier " SID " AAQ %lu 0",
             (unsigned long)CurrentTime);
  assert_string_equal(w.record->hs_ghost_numeric, "AAQ");
  assert_null(w.record->hs_client);

  /* outside a burst */
  w.record->hs_client = w.old;
  ircd_strncpy(w.record->hs_ghost_numeric, "AAB",
               sizeof(w.record->hs_ghost_numeric));
  w.record->hs_state = BOUNCE_HOLDING;
  ClearBurst(w.third);
  deliver_bs(w.third, "A xavier " SID " AAQ %lu 0",
             (unsigned long)CurrentTime);
  assert_string_equal(w.record->hs_ghost_numeric, "AAQ");
  assert_int_equal(w.record->hs_state, BOUNCE_ACTIVE);
  assert_ptr_equal(w.record->hs_client, w.old);
}

/** After the decline the other server reads our N, yields, and
 * introduces its client as a device of the one we kept (BX C).  It is
 * filed here as any device of another server's primary is: on the
 * record's roster, following the primary our record names, and the line
 * goes on.  Nobody leaves. */
static void the_yielding_servers_bx_c_files_its_client_as_a_device(void **state)
{
  struct two_copies w;
  struct Client *dev;

  between_two_copies(&w, KC_X);
  assert_int_equal(bounce_relay_meets(w.third, w.third, w.old, &w.theirs,
                                      "xavier", KC_X), 1);
  nlines = 0;
  ghosts_allowed = 1;
  session_stubs_allow = 1;

  deliver_bx(w.third, "C ACAAB AEAAB xavier " SID " + default :");
  ghosts_allowed = 0;

  dev = findNUser("AEAAB");
  assert_non_null(dev);
  assert_true(IsBouncerAlias(dev));
  assert_ptr_equal(cli_user(dev)->alias_primary, w.old);
  assert_ptr_equal(w.record->hs_client, w.old);
  assert_string_equal(w.record->hs_ghost_numeric, "AAB");
  assert_int_equal(w.record->hs_alias_count, 1);
  assert_string_equal(w.record->hs_aliases[0].ba_numeric, "AEAAB");
  assert_int_equal(line_starts("v3 BX C ACAAB AEAAB xavier " SID), 1);
  assert_int_equal(nexits, 0);
}

/** The KILL that ends a declined client toward its own server. */
#define DECLINED_KILL \
  "one:third.test D AEAAB :hub.test (" BOUNCE_DECLINED_END_REASON ")"

/** The server between declined third.test's N because the client it has
 * keeps.  third.test answers our burst's N for that client: its own
 * becomes the kept one's device (BX C).  When the kept client leaves us
 * before that line is read -- its server split away, it quit, it was
 * killed -- the BX C names a primary we no longer have and creates
 * nothing, and third.test, losing the primary too, promotes its client
 * back: a live user we are never told of again, whose lines we drop.
 * So the declined client is ended toward its own server, as the classic
 * rules would have ended it at the N.  Once, and nothing else is sent. */
static void a_declined_client_is_ended_when_the_kept_one_leaves_first(void **state)
{
  struct two_copies w;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  before = nlines;
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(nlines, before);

  assert_int_equal(bounce_relay_kept_left(w.old), 1);
  assert_int_equal(line_count(DECLINED_KILL), 1);
  assert_int_equal(nlines, before + 1);
  assert_int_equal(logged_count_at(L_INFO, "AEAAB", "left before"), 1);
  assert_int_equal(nexits, 0);

  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before + 1);
}

/** Only until its server has answered our burst: until its PONG to the
 * PING we send behind our burst (bounce_away_restate_to()), which that
 * server queues behind every line it made reading the burst.  Once the
 * PONG is read either the BX C has made the declined client known or
 * its server did not swap (a ghost rebound away, the classic rules).
 * Nothing of it is left to end, and its numeric may be another client's
 * by then.
 *
 * Not its acknowledgement of the end of our burst: a server sends one
 * right behind its own END_OF_BURST (server_finish_burst()), before it
 * has read a line of ours, and both are read here in the same moment as
 * its N. */
static void a_declined_client_is_ended_only_until_its_server_answered_our_burst(void **state)
{
  struct two_copies w;
  char token[BOUNCE_AWAY_BARRIER_TOKENLEN];
  int before;

  (void)state;
  between_two_copies(&w, KC_X);

  /* its own burst is done and it has acknowledged, behind its own
   * END_OF_BURST; our PING is out and its PONG not read */
  bounce_relay_declined(w.old, w.third, "AEAAB");
  ClearBurst(w.third);
  ClearBurstAck(w.third);
  bounce_away_restate_to(w.third);
  assert_int_equal(bounce_relay_kept_left(w.old), 1);
  assert_int_equal(line_count(DECLINED_KILL), 1);

  /* a PONG that is not the barrier's answers nothing */
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(bounce_away_barrier_pong(w.third, "third.test"), 0);
  assert_int_equal(bounce_relay_kept_left(w.old), 1);
  assert_int_equal(line_count(DECLINED_KILL), 2);

  /* answered */
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_true(bounce_away_barrier_token(token, sizeof(token), 7));
  assert_int_equal(bounce_away_barrier_pong(w.third, token), 1);
  before = nlines;
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before);
}

/** Not when the declined client is known here: its server's BX C made it
 * the kept client's device, which is the line that settles the decline.
 * The BX C marks the note answered, so a device that leaves again is not
 * ended under a numeric that may be another client's by then. */
static void a_declined_client_its_server_made_a_device_is_not_ended(void **state)
{
  struct two_copies w;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_string_equal(cli_user(w.old)->relay_declined, "AEAAB");
  ghosts_allowed = 1;
  session_stubs_allow = 1;
  deliver_bx(w.third, "C ACAAB AEAAB xavier " SID " + default :");
  ghosts_allowed = 0;
  assert_non_null(findNUser("AEAAB"));
  assert_int_equal(cli_user(w.old)->relay_declined_answered, 1);

  before = nlines;
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before);
  assert_string_equal(cli_user(w.old)->relay_declined, "");
  assert_int_equal(cli_user(w.old)->relay_declined_answered, 0);

  /* answered, and the device gone again: not ended under its numeric */
  bounce_relay_declined(w.old, w.third, "AEAAB");
  cli_user(w.old)->relay_declined_answered = 1;
  RemoveYXXClient(w.third, "AAB");
  assert_null(findNUser("AEAAB"));
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before);
  ghosts_allowed = 1;
  deliver_bx(w.third, "C ACAAB AEAAB xavier " SID " + default :");
  ghosts_allowed = 0;
  assert_non_null(findNUser("AEAAB"));
  before = nlines;

  /* known here, the note still standing: not ended either */
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before);
}

/** Only over the establishment of the link the N came over.  A link that
 * went and came back has had another burst of ours, and its server has
 * introduced its clients again. */
static void a_declined_client_is_ended_only_over_the_link_that_sent_it(void **state)
{
  struct two_copies w;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  cli_serv(w.third)->link_serial = 8;
  before = nlines;
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before);
}

/** What is noted: a user of another server, a numeric of the link's own
 * server.  Anything else notes nothing, and a client nothing is noted
 * for ends nobody. */
static void a_decline_is_noted_only_for_another_servers_user_and_the_links_own_numeric(void **state)
{
  struct two_copies w;
  struct Client *ours;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  before = nlines;
  /* nothing noted */
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  /* a numeric of another server than the link's */
  bounce_relay_declined(w.old, w.third, "ACAAQ");
  assert_string_equal(cli_user(w.old)->relay_declined, "");
  /* not a user numeric */
  bounce_relay_declined(w.old, w.third, "AE");
  assert_string_equal(cli_user(w.old)->relay_declined, "");
  bounce_relay_declined(w.old, w.third, NULL);
  assert_string_equal(cli_user(w.old)->relay_declined, "");
  /* a client of ours never has an N declined for it here */
  ours = local_user("erin", 9, "erin");
  bounce_relay_declined(ours, w.third, "AEAAB");
  assert_string_equal(cli_user(ours)->relay_declined, "");
  assert_int_equal(bounce_relay_kept_left(ours), 0);
  assert_int_equal(bounce_relay_kept_left(w.old), 0);
  assert_int_equal(nlines, before);
}

/** A rebind told for the kept client (BX B) renumbers our copy in place.
 * The BX C that answers our burst names the old numeric and creates
 * nothing, but the declined client's server is told of the rebind too
 * (we pass the line on) and announces its device again under the new
 * numeric (rebind_tell_our_devices()).  So the rebind ends nothing, and
 * the note stays with the client: should it leave before that second
 * announcement, the declined client is ended as for any other leaving. */
static void a_rebind_told_for_the_kept_client_ends_nothing_and_keeps_the_note(void **state)
{
  struct told_rebind w;
  struct Client *third;

  (void)state;
  a_rebind_elsewhere(&w);
  third = server_link("third.test", "AE]]]");
  SetIRCv3Aware(third);
  cli_serv(third)->link_serial = 7;
  SetBurst(third);
  bounce_away_merge_link_up(third);
  /* its acknowledgement came behind its own END_OF_BURST, as always */
  ClearBurst(third);
  ClearBurstAck(third);
  bounce_relay_declined(w.dave, third, "AEAAB");

  deliver_bx(far, "B ACAAB " SID " L :" TOLD_N);

  assert_ptr_equal(findNUser("ADAAC"), w.dave);
  assert_int_equal(line_count(DECLINED_KILL), 0);
  assert_string_equal(cli_user(w.dave)->relay_declined, "AEAAB");
  assert_int_equal((int)cli_user(w.dave)->relay_declined_serial, 7);

  /* the renumbered client leaves before the device is announced again */
  assert_int_equal(bounce_relay_kept_left(w.dave), 1);
  assert_int_equal(line_count(DECLINED_KILL), 1);
  assert_string_equal(cli_user(w.dave)->relay_declined, "");
}

/** The KILL that ends another device of the declined copy. */
#define DEVICE_KILL \
  "one:third.test D AEAAC :hub.test (" BOUNCE_DECLINED_END_REASON ")"

/** As exit_one_client() ends a user: the hook, then its numeric is free. */
static int leaves_us(struct Client *c)
{
  int ended = bounce_relay_kept_left(c);

  RemoveYXXClient(cli_user(c)->server, cli_yxx(c));
  return ended;
}

/** The declined client's server answers our burst's N with one BX C for
 * each client of its copy: the declined one, then every other device it
 * has, which follow the kept client too.  When the kept client left us
 * first, each of those lines names a primary we no longer have and files
 * nothing.  The declined client was ended when the kept one left; but
 * when a device was promoted into the kept client's place, or its
 * session ended, the copy's other devices stay live on their server,
 * following a primary we have or nobody, and are never named to us
 * again.  Each is ended toward its server as its line is read, and the
 * line goes no further: no server behind us could file it either.  The
 * declined client is not ended a second time, under a numeric that may
 * be another client's by then. */
static void a_device_announced_under_a_kept_client_that_left_is_ended_too(void **state)
{
  struct two_copies w;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(leaves_us(w.old), 1);
  assert_int_equal(line_count(DECLINED_KILL), 1);
  before = nlines;

  /* the declined client's own line: ended already */
  deliver_bx(w.third, "C ACAAB AEAAB xavier " SID " + default :");
  assert_int_equal(nlines, before);
  /* the copy's other device */
  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 1);
  assert_int_equal(nlines, before + 1);
  assert_int_equal(logged_count_at(L_INFO, "AEAAC", "left before"), 1);
  /* said again: not ended again, its numeric may be another client's */
  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 1);
  assert_int_equal(nlines, before + 1);
  assert_null(findNUser("AEAAB"));
  assert_null(findNUser("AEAAC"));
  assert_int_equal(nexits, 0);
}

/** The same when the declined client's own line was read in time and
 * made it a device here.  The kept client's leaving ends nobody then,
 * but the lines for the copy's other devices can still be on their way
 * until the link's PONG. */
static void a_device_announced_after_the_declined_one_was_filed_is_ended_too(void **state)
{
  struct two_copies w;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  ghosts_allowed = 1;
  session_stubs_allow = 1;
  deliver_bx(w.third, "C ACAAB AEAAB xavier " SID " + default :");
  ghosts_allowed = 0;
  assert_non_null(findNUser("AEAAB"));

  assert_int_equal(leaves_us(w.old), 0);
  assert_int_equal(line_count(DECLINED_KILL), 0);
  before = nlines;
  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 1);
  assert_int_equal(nlines, before + 1);
  assert_null(findNUser("AEAAC"));
}

/** Not when the session went to the declined copy's side meanwhile.  The
 * declined client's line was read in time and made it the kept client's
 * device; then the kept client handed the session to that device (it was
 * held by then and its server moved the session, it had no other
 * device, or its server split away and we promoted it ourselves).  The session lives on behind the link, known here and
 * agreed on.  A KILL of one of its devices ends the whole session at the
 * server of its primary (a device's KILL is its session's there), so the
 * line for a late device of that copy ends nobody.  It names the numeric
 * the session's primary had before the handover: it is read as naming
 * the primary the session has now, the device is filed under it, and
 * the line is passed on naming it -- every server it goes to has read
 * the handover before it. */
static void a_late_device_of_a_session_that_went_to_its_side_is_filed_under_its_new_primary(void **state)
{
  struct two_copies w;
  struct Client *dev, *late;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  ghosts_allowed = 1;
  session_stubs_allow = 1;
  deliver_bx(w.third, "C ACAAB AEAAB xavier " SID " + default :");
  dev = findNUser("AEAAB");
  assert_non_null(dev);

  /* the kept client hands the session to the device third.test has */
  deliver_bx(far, "P ACAAB AEAAB " SID " dave");
  assert_ptr_equal(w.record->hs_client, dev);
  assert_int_equal(leaves_us(w.old), 0);
  before = nlines;

  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_starts("one:third.test D "), 0);
  late = findNUser("AEAAC");
  assert_non_null(late);
  assert_true(IsBouncerAlias(late));
  assert_ptr_equal(cli_user(late)->alias_primary, dev);
  assert_ptr_equal(w.record->hs_client, dev);
  /* passed on naming the primary the session has now, and only so */
  assert_int_equal(line_starts("v3 BX C AEAAB AEAAC xavier " SID), 1);
  assert_int_equal(line_starts("v3 BX C ACAAB AEAAC"), 0);
  assert_true(nlines > before);

  /* Only the numeric the handover renumbered: another one we do not
   * have is what it always was, passed on as it came, and files
   * nothing. */
  deliver_bx(w.third, "C ACAAZ AEAAD xavier " SID " + default :");
  assert_null(findNUser("AEAAD"));
  assert_int_equal(line_starts("v3 BX C ACAAZ AEAAD xavier " SID), 1);
  ghosts_allowed = 0;
}

/** The same on the server that made the handover itself: a device of
 * another server is promoted here in our primary's place (a session
 * move at a held ghost, a primary that left), and that server's line
 * for the copy's next device, sent before it read the promotion, still
 * names our old primary.  It is filed under the promoted device. */
static void a_device_line_naming_the_primary_we_promoted_from_is_filed_under_the_promoted_one(void **state)
{
  struct Client *dave = local_user("dave", 4, "xavier");
  struct BouncerSession *s = session_of(dave);
  struct Client *phone = remote_user("phone", far, "ACAAC", "xavier");
  struct Client *late;
  char was[8], line[160], sent[160];

  (void)state;
  make_device(s, phone, dave);
  ircd_strncpy(was, numeric_of(dave), sizeof(was));
  session_stubs_allow = 1;
  assert_int_equal(bounce_promote_alias(s, 0), 0);
  assert_ptr_equal(s->hs_client, phone);
  /* the old primary has left */
  RemoveYXXClient(&me, cli_yxx(dave));
  nlines = 0;
  ghosts_allowed = 1;

  ircd_snprintf(0, line, sizeof(line), "C %s ACAAD xavier %s + default :",
                was, s->hs_sessid);
  deliver_bx(far, "%s", line);
  ghosts_allowed = 0;

  late = findNUser("ACAAD");
  assert_non_null(late);
  assert_true(IsBouncerAlias(late));
  assert_ptr_equal(cli_user(late)->alias_primary, phone);
  ircd_snprintf(0, sent, sizeof(sent), "v3 BX C ACAAC ACAAD xavier %s",
                s->hs_sessid);
  assert_int_equal(line_starts(sent), 1);
  ircd_snprintf(0, sent, sizeof(sent), "v3 BX C %s ACAAD", was);
  assert_int_equal(line_starts(sent), 0);

  /* Only for the session the line names: the same numeric under another
   * session id files nothing, and is passed on as it came. */
  ghosts_allowed = 1;
  ircd_snprintf(0, line, sizeof(line),
                "C %s ACAAE xavier 0193a5b7c2d17e4f8a6b3d + default :", was);
  deliver_bx(far, "%s", line);
  ghosts_allowed = 0;
  assert_null(findNUser("ACAAE"));
  ircd_snprintf(0, sent, sizeof(sent),
                "v3 BX C %s ACAAE xavier 0193a5b7c2d17e4f8a6b3d", was);
  assert_int_equal(line_starts(sent), 1);
}

/** The same when the session's primary is on a server behind the link's:
 * the KILL would pass that server on its way and end the session there. */
static void a_late_device_does_not_end_a_session_whose_primary_is_behind_the_link(void **state)
{
  struct two_copies w;
  struct Client *deep, *far_primary;

  (void)state;
  between_two_copies(&w, KC_X);
  deep = server_behind(w.third, "deep.test", "AG]]]");
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(leaves_us(w.old), 1);
  far_primary = remote_user("dave", deep, "AGAAB", "xavier");
  w.record->hs_client = far_primary;

  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 0);
  assert_int_equal(line_starts("v3 BX C ACAAB AEAAC xavier " SID), 1);

  /* a primary that is not behind the link: the device is ended, alone */
  w.record->hs_client = remote_user("dave2", far, "ACAAD", "xavier");
  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 1);
}

/** Only until the link's PONG to the PING behind our burst, as for the
 * declined client itself: every line its server made reading our burst
 * has been read by then.  A later BX C that names a primary we do not
 * have is what it always was, and is passed on. */
static void a_device_announced_after_its_servers_pong_is_not_ended(void **state)
{
  struct two_copies w;
  char token[BOUNCE_AWAY_BARRIER_TOKENLEN];

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  ClearBurst(w.third);
  ClearBurstAck(w.third);
  bounce_away_restate_to(w.third);
  assert_int_equal(leaves_us(w.old), 1);
  assert_true(bounce_away_barrier_token(token, sizeof(token), 7));
  assert_int_equal(bounce_away_barrier_pong(w.third, token), 1);

  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 0);
  assert_int_equal(line_starts("v3 BX C ACAAB AEAAC xavier " SID), 1);
}

/** Only a line that names the client that left, read over the link whose
 * N was declined for it, for a device behind that link that we do not
 * know.  Anything else is what it always was: passed on, nobody ended.
 * A device on a server behind the link is ended over the link. */
static void only_the_declined_copys_own_announcements_are_answered(void **state)
{
  struct two_copies w;
  struct Client *other, *deep;
  char from_deep[] = "C ACAAB AGAAC xavier " SID " + default :";

  (void)state;
  between_two_copies(&w, KC_X);
  other = server_link("other.test", "AF]]]");
  deep = server_behind(w.third, "deep.test", "AG]]]");
  remote_user("erin", w.third, "AEAAD", "erin");
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(leaves_us(w.old), 1);

  /* another primary we do not have */
  deliver_bx(w.third, "C ACAAQ AEAAC xavier " SID " + default :");
  /* the line came over another link */
  deliver_bx(other, "C ACAAB AFAAC xavier " SID " + default :");
  /* a device that is not behind the link */
  deliver_bx(w.third, "C ACAAB AFAAD xavier " SID " + default :");
  /* a client we know under the device's numeric */
  deliver_bx(w.third, "C ACAAB AEAAD xavier " SID " + default :");
  assert_int_equal(line_starts("one:third.test D "), 1);
  assert_int_equal(line_starts("one:other.test D "), 0);
  assert_int_equal(line_starts("v3 BX C "), 4);
  assert_non_null(findNUser("AEAAD"));

  deliver_bx_from(w.third, deep, from_deep);
  assert_int_equal(line_count("one:third.test D AGAAC :hub.test ("
                              BOUNCE_DECLINED_END_REASON ")"), 1);
  assert_int_equal(line_starts("v3 BX C "), 4);
  assert_int_equal(nexits, 0);
}

/** A link that went takes what was noted for it along: its server's
 * clients left with it, and a new establishment has a burst and a PONG
 * of its own. */
static void a_link_that_went_answers_no_late_announcement(void **state)
{
  struct two_copies w;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  assert_int_equal(leaves_us(w.old), 1);

  bounce_away_merge_link_gone(w.third);
  cli_serv(w.third)->link_serial = 8;
  bounce_away_merge_link_up(w.third);
  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 0);
  assert_int_equal(line_starts("v3 BX C ACAAB AEAAC xavier " SID), 1);
}

/** A link whose socket is dead takes no line: nothing is sent, and
 * nothing is said to have been ended there.  Its server is about to
 * leave with every client it has. */
static void nothing_is_ended_over_a_dead_link(void **state)
{
  struct two_copies w;
  int before;

  (void)state;
  between_two_copies(&w, KC_X);
  bounce_relay_declined(w.old, w.third, "AEAAB");
  SetFlag(w.third, FLAG_DEADSOCKET);
  before = nlines;
  assert_int_equal(leaves_us(w.old), 0);
  assert_int_equal(nlines, before);
  assert_int_equal(logged_count_at(L_INFO, "AEAAB", "left before"), 0);

  deliver_bx(w.third, "C ACAAB AEAAC xavier " SID " + default :");
  assert_int_equal(line_count(DEVICE_KILL), 0);
}

int main(void)
{
#define T(f) cmocka_unit_test_setup_teardown(f, world_setup, world_teardown)
  const struct CMUnitTest tests[] = {
    T(a_rename_ends_the_session_and_the_primary_carries_on),
    T(a_later_login_under_the_new_name_starts_a_fresh_session),
    T(a_renamed_held_ghost_leaves_with_its_session),
    T(another_servers_session_ends_at_its_holders_word),
    T(only_the_renamed_primarys_session_ends),
    T(a_rename_of_no_primary_ends_nothing),
    T(a_grant_naming_the_records_user_is_recorded),
    T(a_grant_naming_another_user_is_not_recorded),
    T(a_missing_id_never_vetoes_a_grant),
    T(a_grant_with_a_malformed_id_word_is_dropped),
    T(a_clear_reaches_every_record_under_the_session_id),
    T(an_adoption_drops_the_stored_grant_not_the_live_oper),
    T(an_adoption_elsewhere_sends_no_clear),
    T(learning_of_an_adoption_drops_the_stored_grant_not_the_live_oper),
    T(a_copy_that_hears_the_id_after_the_grant_keeps_the_grant),
    T(a_grant_of_another_user_goes_when_the_record_takes_an_id),
    T(an_attach_adopts_only_a_confirmed_id),
    T(an_attach_adopts_a_confirmed_id),
    T(a_device_attach_adopts_only_a_confirmed_id),
    T(a_device_attach_elsewhere_leaves_the_oper_an_oper),
    T(a_revive_adopts_only_a_confirmed_id),
    T(a_revive_adopts_a_confirmed_id),
    T(a_resume_by_command_adopts_nothing),
    T(a_grant_that_names_nobody_does_not_undo_the_drop),
    T(a_newer_grant_that_names_nobody_is_taken),
    T(a_grant_that_crossed_the_adoption_is_not_recorded),
    T(a_restart_does_not_let_the_dropped_grant_back),
    T(a_restart_keeps_a_grant_made_for_the_records_user),
    T(an_unconfirmed_primarys_id_is_not_the_records_after_a_restart),
    T(a_restart_keeps_a_members_id_a_members),
    T(a_row_of_an_earlier_build_is_read_as_before),
    T(a_grant_is_sent_with_its_own_user),
    T(a_grant_that_names_nobody_is_not_labelled_by_a_members_id),
    T(a_grant_left_out_of_the_row_is_said_once),
    T(a_dropped_grant_dated_after_the_taking_stays_dropped),
    T(a_device_attach_counts_toward_the_hold),
    T(a_devices_first_message_after_its_attach_is_told),
    T(a_device_attach_elsewhere_counts_and_tells_the_holder),
    T(the_connection_count_only_grows),
    T(a_fresh_copy_counts_the_connection_that_made_the_session),
    T(a_bursts_count_reaches_a_copy_made_by_that_burst),
    T(a_count_for_an_unknown_primary_goes_by_its_session_id_alone),
    T(an_announcement_says_the_count_after_the_primary),
    T(a_held_sessions_announcement_says_the_count_after_its_bs_d),
    T(the_connection_count_stops_at_its_ceiling),
    T(a_registering_attach_says_the_count_with_its_bs_a),
    T(a_resume_says_the_count_once),
    T(the_hold_shown_counts_the_time_attached_so_far),
    T(a_copy_shows_the_active_time_it_was_told),
    T(a_copy_shows_the_stretch_the_primarys_server_stated),
    T(a_start_is_taken_only_from_the_primarys_own_server),
    T(a_start_stated_for_an_earlier_primary_is_not_shown),
    T(an_announcement_of_another_servers_primary_states_no_start),
    T(a_bs_a_of_our_primary_states_the_holds_inputs),
    T(a_bs_a_to_one_link_is_followed_by_the_figures_too),
    T(a_hold_says_the_count_and_the_closed_total),
    T(a_promotion_says_both_figures_under_the_new_primary),
    T(a_promotion_to_our_own_device_states_the_new_stretch),
    T(our_promoted_device_takes_the_marks_only_for_an_ask),
    T(our_promoted_device_takes_the_marks_of_an_ask),
    T(a_promoted_device_behind_the_same_link_takes_the_marks),
    T(a_promoted_device_behind_another_link_takes_no_marks),
    T(our_promoted_device_takes_the_marks_of_a_swap_record),
    T(a_demote_drops_the_marks_and_the_record_that_name_our_primary),
    T(a_demote_leaves_an_asked_record_naming_nobody),
    T(a_promoted_device_behind_another_link_takes_the_marks_of_a_swap_record),
    T(a_snapshot_keeps_no_marks),
    T(a_stored_snapshot_gives_no_marks),
    T(a_bx_p_to_our_device_states_the_stretch_it_opens),
    T(a_device_filed_from_elsewhere_is_answered_with_the_figures),
    T(a_device_filed_under_another_servers_primary_says_nothing),
    T(a_demote_says_this_sides_figures_under_the_new_primary),
    T(a_held_copy_that_yields_states_its_own_figures),
    T(merged_records_keep_the_larger_figures),
    T(a_rebound_ghost_states_its_own_figures),
    T(a_ghost_rebound_to_a_held_one_states_its_figures_too),
    T(a_rebound_ghost_keeps_its_hidden_host),
    T(a_rebound_ghost_that_hid_nothing_shows_its_new_host_and_says_so),
    T(a_hidden_incoming_client_hides_the_rebound_ghost),
    T(a_hidden_ghost_stays_hidden_when_the_n_is_not),
    T(a_rebound_ghosts_new_ident_is_told_under_the_old_one),
    T(a_rebound_ghost_keeps_the_user_its_sethost_names),
    T(a_hidden_ghost_no_rule_hides_shows_its_real_host),
    T(a_rebound_ghost_takes_the_cloak_the_n_names),
    T(a_rebound_ghost_takes_the_sethost_and_fake_host_the_n_names),
    T(a_rebound_ghost_keeps_what_the_n_does_not_name),
    T(without_chghost_a_rebound_ghosts_new_face_is_not_told),
    T(a_restored_ghost_never_shows_the_real_host_its_record_kept),
    T(a_restored_ghost_shows_the_hidden_host_its_record_kept),
    T(a_restored_ghost_no_rule_hides_shows_its_real_host),
    T(a_restored_ghosts_cloak_is_made_from_its_real_host),
    T(a_restored_ghost_under_a_style_that_hides_nothing_shows_its_real_host),
    T(a_ghost_built_from_its_record_is_hidden_from_the_start),
    T(a_record_keeps_the_host_a_hidden_user_shows),
    T(a_record_keeps_no_host_an_unhidden_user_shows),
    T(a_record_keeps_what_a_user_shows_under_the_hidden_flag),
    T(a_kill_ends_every_record_of_its_primary),
    T(a_reset_spares_its_caller_on_every_record),
    T(a_replaced_session_ends_alone),
    T(a_forced_exit_spares_both_devices_on_every_record),
    T(a_killed_device_ends_its_session),
    T(a_killed_stale_device_leaves_the_primary_alone),
    T(a_primary_that_shows_another_host_has_its_record_written_again),
    T(a_held_ghost_that_shows_another_host_has_its_record_written_again),
    T(every_record_of_a_primary_that_shows_another_host_is_written_again),
    T(a_record_that_lists_the_primary_as_a_device_does_not_hide_its_own),
    T(a_device_that_shows_another_host_writes_nothing),
    T(a_rebind_is_told_to_the_other_fork_servers),
    T(a_rebind_is_kept_from_the_link_its_n_came_over),
    T(a_rebind_to_a_held_client_is_told_as_held),
    T(a_rebind_of_unknown_state_is_told_as_live),
    T(a_rebind_renumbers_our_legacy_links_first),
    T(a_rebind_announces_our_devices_again),
    T(a_refused_rebind_tells_nothing),
    T(a_rebind_with_a_short_n_changes_nothing),
    T(a_rebind_whose_n_cannot_be_told_is_logged),
    T(a_rebind_cuts_a_long_realname_between_characters),
    T(a_rebind_cuts_a_long_realname_between_characters_too),
    T(a_rebind_told_renumbers_our_copy_in_place),
    T(a_rebind_told_drops_the_note_of_our_burst),
    T(a_rebind_told_live_makes_our_record_live),
    T(a_rebind_told_held_keeps_our_record_held_there),
    T(a_rebind_told_is_passed_on_as_it_came),
    T(a_rebind_told_by_a_server_behind_the_link),
    T(a_rebind_told_renumbers_our_legacy_links),
    T(a_rebind_told_announces_our_devices_again),
    T(a_rebind_told_announces_no_device_of_another_server),
    T(a_rebind_told_held_goes_on_and_announces_our_devices),
    T(a_rebind_told_renumbers_legacy_links_without_a_record),
    T(a_rebind_told_of_a_copy_not_logged_in_renumbers_it),
    T(a_rebind_told_renumbers_a_copy_no_record_names),
    T(a_rebind_told_sets_the_record_its_copy_is_primary_of),
    T(a_rebind_told_of_the_record_it_names_says_nothing_more),
    T(a_rebind_told_leaves_a_record_of_its_id_with_another_primary),
    T(a_rebind_told_leaves_a_record_that_only_lists_its_copy),
    T(a_rebind_told_leaves_a_record_of_its_id_with_no_primary),
    T(a_rebind_told_of_a_client_we_do_not_have_changes_nothing),
    T(a_rebind_told_by_another_server_than_the_ghosts_stops_here),
    T(a_rebind_told_of_a_numeric_not_the_tellers_stops_here),
    T(a_rebind_told_onto_the_tellers_own_numeric_stops_here),
    T(a_rebind_told_by_a_user_stops_here),
    T(a_rebind_told_of_a_device_changes_nothing),
    T(a_rebind_told_onto_a_numeric_in_use_changes_nothing),
    T(a_rebind_told_onto_a_server_not_behind_the_link_stops_here),
    T(a_rebind_told_onto_a_server_that_left_ends_our_copy),
    T(a_rebind_told_held_onto_a_server_that_left_ends_our_copy),
    T(a_rebind_told_onto_a_server_that_left_by_a_server_behind_the_link),
    T(a_rebind_told_onto_a_server_that_left_ends_a_copy_no_record_names),
    T(a_copy_that_leaves_for_a_server_that_left_takes_our_replica),
    T(a_copy_that_leaves_for_a_server_that_left_ends_our_devices),
    T(a_copy_that_leaves_for_a_server_that_left_ends_no_device_of_another_server),
    T(a_copy_that_leaves_for_a_server_that_left_leaves_as_one_event),
    T(a_rebind_told_onto_a_server_that_left_ends_no_device),
    T(only_the_ghosts_own_server_ends_our_copy),
    T(a_rebind_told_with_a_broken_ip_stops_here),
    T(a_rebind_told_without_its_parameters_is_dropped),
    T(the_rebinding_server_and_a_server_told_end_with_the_same_client),
    T(a_larger_total_heard_is_saved),
    T(a_merged_records_larger_total_is_saved),
    T(an_upstream_merge_is_met_as_a_successor),
    T(an_unmarked_merge_at_equal_nick_times_is_met_as_a_successor),
    T(a_refusal_behind_a_gate_is_what_the_burst_states),
    T(a_refusal_as_a_held_ghost_is_not_kept),
    T(without_a_refusal_a_gated_burst_states_the_client_as_it_is),
    T(a_refusal_behind_a_gate_decides_the_gates_other_ns_too),
    T(a_refusal_behind_a_gate_is_one_links_and_one_establishments),
    T(only_a_gated_refusal_of_our_own_member_is_kept),
    T(the_server_between_declines_the_n_its_client_keeps_against),
    T(the_server_between_leaves_a_relayed_n_to_the_classic_rules),
    T(the_server_between_declines_only_at_one_nick_time),
    T(the_server_between_leaves_what_its_client_loses_to_the_classic_rules),
    T(the_server_between_decides_from_its_record_as_it_is),
    T(the_server_between_declines_only_with_the_lower_numeric),
    T(the_server_between_needs_every_fact),
    T(the_server_between_declines_only_while_every_fork_server_follows),
    T(the_server_between_declines_whatever_the_order_over_a_yield_link),
    T(the_linking_server_reads_a_relayed_n_and_its_own_side),
    T(a_burst_states_the_session_id_and_no_mark_for_another_servers_client),
    T(the_server_between_declines_only_for_a_client_its_burst_introduced),
    T(the_declined_copys_attach_leaves_our_record_whole),
    T(the_declined_copys_hold_leaves_our_record_whole),
    T(the_declined_copys_attach_never_renumbers_a_primary_we_can_see),
    T(an_attach_naming_an_unknown_client_is_otherwise_as_before),
    T(the_yielding_servers_bx_c_files_its_client_as_a_device),
    T(a_declined_client_is_ended_when_the_kept_one_leaves_first),
    T(a_declined_client_is_ended_only_until_its_server_answered_our_burst),
    T(a_declined_client_its_server_made_a_device_is_not_ended),
    T(a_declined_client_is_ended_only_over_the_link_that_sent_it),
    T(a_decline_is_noted_only_for_another_servers_user_and_the_links_own_numeric),
    T(a_rebind_told_for_the_kept_client_ends_nothing_and_keeps_the_note),
    T(a_device_announced_under_a_kept_client_that_left_is_ended_too),
    T(a_device_announced_after_the_declined_one_was_filed_is_ended_too),
    T(a_late_device_of_a_session_that_went_to_its_side_is_filed_under_its_new_primary),
    T(a_device_line_naming_the_primary_we_promoted_from_is_filed_under_the_promoted_one),
    T(a_late_device_does_not_end_a_session_whose_primary_is_behind_the_link),
    T(a_device_announced_after_its_servers_pong_is_not_ended),
    T(only_the_declined_copys_own_announcements_are_answered),
    T(a_link_that_went_answers_no_late_announcement),
    T(nothing_is_ended_over_a_dead_link),
    T(a_successor_stands_beside_the_client_it_follows),
    T(a_successor_pair_ends_with_either_client),
    T(a_bx_x_of_a_live_client_hands_its_channels_over),
    T(figures_named_by_a_successor_are_its_records),
    T(the_merging_servers_bx_c_settles_the_pair),
    T(a_bx_c_convert_with_no_pair_retracts_the_face),
    T(the_yielding_servers_bx_x_settles_the_pair),
  };
#undef T

  return cmocka_run_group_tests(tests, NULL, NULL);
}
