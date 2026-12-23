/*
 * webpush_handlers_cmocka.c - the WEBPUSH command, the WP server token
 * and the hourly maintenance pass, against a fake network.
 *
 * This includes the REAL m_webpush.c (so its static parts -- the receive
 * side, the maintenance pass, the key ring -- can be driven directly),
 * compiled with -ffunction-sections and linked with --gc-sections, over
 * the REAL ../webpush_store.o on the in-memory storage fake (fake_db.o;
 * db_env_open is wrapped to hand out a fake env), with the real record,
 * expiry, key ring and endpoint helpers and the ircd's own printf.  The
 * send layer records instead of sending; the features, the clock and the
 * crypto table are the test's.
 *
 * The fake network: this server "irc.test", two fork servers linked to it
 * (peer1, peer2: IRCv3-aware) and one that is not (legacy), and local
 * users made per test.
 *
 *  - WEBPUSH REGISTER / UNREGISTER / LIST: who may call, what is stored,
 *    what the client and the peers are told, the FAIL codes;
 *  - WP R / WP B / WP U from a peer: what is stored, dropped and relayed;
 *  - the maintenance pass: which records it removes;
 *  - webpush_forget_account();
 *  - removal markers: every removal leaves one and sends its time, a
 *    record no newer than it is refused and its sender told, a REGISTER
 *    after it is newer than it, and the markers are bounded and age out.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "fake_db.h"

#include "../m_webpush.c"

#include "list.h"
#include "struct.h"

/* ====================================================================
 * Globals the code under test expects
 * ==================================================================== */

struct Client me;
time_t CurrentTime;
int kc_transport_ready = 1;
int log_inassert;

#define NOW 1800000000LL
#define DAY 86400LL

/* ====================================================================
 * The settings
 * ==================================================================== */

static int feat_expire;             /**< WEBPUSH_EXPIRE */
static int feat_max_registrations;  /**< WEBPUSH_MAX_REGISTRATIONS */

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_WEBPUSH_EXPIRE:            return feat_expire;
  case FEAT_WEBPUSH_MAX_REGISTRATIONS: return feat_max_registrations;
  default:                             return 0;
  }
}

static int feat_manage;             /**< CAP_evilnet_webpush_manage */
static int feat_webpush;            /**< CAP_draft_webpush */

int feature_bool(enum Feature feat)
{
  if (feat == FEAT_CAP_evilnet_webpush_manage)
    return feat_manage;
  if (feat == FEAT_CAP_draft_webpush)
    return feat_webpush;
  return 1;
}
const char *feature_str(enum Feature feat) { (void)feat; return ""; }

/* ====================================================================
 * What the code under test did
 * ==================================================================== */

#define LINE 1200
#define MAXREC 96

struct Sent {
  struct Client *to;            /* the local connection the line went to */
  int answer;                   /* sent as part of a labelled answer */
  char text[LINE];
};

static struct Sent sent[MAXREC];
static int nsent;
static int nwarnings;           /* log lines at L_WARNING or worse */
static const char *last_warning = "";   /* the format of the last of them */
static int ndefers;             /* labeled_batch_defer() calls */
static int defer_at;            /* lines sent when the last one was made */

/** Record a line.  @a answer: it went out through a helper that puts it
 * in the labelled answer of the command being handled (send_fail(),
 * sendrawto_one_answer()), not through sendrawto_one(), which sends it
 * bare and leaves the label to be ACKed after it. */
static void record_sent(struct Client *to, int answer, const char *text)
{
  assert_true(nsent < MAXREC);
  sent[nsent].to = to;
  sent[nsent].answer = answer;
  snprintf(sent[nsent].text, LINE, "%s", text);
  nsent++;
}

/** How many of the lines that went to @a to were sent outside the
 * labelled answer. */
static int bare_count_to(struct Client *to)
{
  int i, count = 0;
  for (i = 0; i < nsent; i++)
    if (sent[i].to == to && !sent[i].answer)
      count++;
  return count;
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
  nsent = 0;
  nwarnings = 0;
  last_warning = "";
  ndefers = 0;
  defer_at = -1;
}

/* ====================================================================
 * The send layer and the rest of the ircd m_webpush.c reaches
 * ==================================================================== */

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)flags;
  if (severity <= L_WARNING) {
    nwarnings++;
    last_warning = fmt;
  }
}

void sendrawto_one(struct Client *to, const char *pattern, ...)
{
  char buf[LINE];
  va_list vl;

  va_start(vl, pattern);
  ircd_vsnprintf(NULL, buf, sizeof(buf), pattern, vl);
  va_end(vl);
  record_sent(to, 0, buf);
}

/* The real one puts the answer's @batch or @label in front; the line is
 * the same. */
void sendrawto_one_answer(struct Client *to, const char *pattern, ...)
{
  char buf[LINE];
  va_list vl;

  va_start(vl, pattern);
  ircd_vsnprintf(NULL, buf, sizeof(buf), pattern, vl);
  va_end(vl);
  record_sent(to, 1, buf);
}

/* The real ones format ":<server> FAIL <command> <code> [<context>]
 * :<description>" behind the answer's tags. */
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  char buf[LINE];

  if (context && *context)
    snprintf(buf, sizeof(buf), ":%s FAIL %s %s %s :%s", cli_name(&me), command,
             code, context, description);
  else
    snprintf(buf, sizeof(buf), ":%s FAIL %s %s :%s", cli_name(&me), command,
             code, description);
  record_sent(to, 1, buf);
}

void send_fail_ctx(struct Client *to, const char *command, const char *code,
                   const char *description, const char *context_fmt, ...)
{
  char ctx[LINE];
  va_list vl;

  va_start(vl, context_fmt);
  ircd_vsnprintf(NULL, ctx, sizeof(ctx), context_fmt, vl);
  va_end(vl);
  send_fail(to, command, code, ctx, description);
}

int labeled_batch_defer(struct Client *sptr)
{
  (void)sptr;
  ndefers++;
  defer_at = nsent;
  return 0;
}

/* As the real one: every IRCv3-aware link except the one @a one is
 * reached through, and none that is still burst-gated.  The line is
 * recorded from its token on ("WP R ..."). */
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  struct DLink *lp;
  (void)from; (void)cmd;

  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct VarData vd;
    char buf[LINE];

    if (one && lp->value.cptr == cli_from(one))
      continue;
    if (!IsIRCv3Aware(lp->value.cptr) || IsBurstGated(lp->value.cptr))
      continue;
    vd.vd_format = pattern;
    va_start(vd.vd_args, pattern);
    ircd_snprintf(NULL, buf, sizeof(buf), "%s %v", tok, &vd);
    va_end(vd.vd_args);
    record_sent(lp->value.cptr, 0, buf);
  }
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  struct VarData vd;
  char buf[LINE];
  (void)from; (void)cmd;

  vd.vd_format = pattern;
  va_start(vd.vd_args, pattern);
  ircd_snprintf(NULL, buf, sizeof(buf), "%s %v", tok, &vd);
  va_end(vd.vd_args);
  record_sent(cli_from(to), 0, buf);
}

int send_reply(struct Client *to, int reply, ...)
{
  (void)to; (void)reply;
  return 0;
}

void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  (void)one; (void)mask; (void)pattern;
}

struct Client *hSeekClient(const char *name, int TMask)
{
  (void)name; (void)TMask;
  return NULL;
}

struct Timer *timer_init(struct Timer *timer) { return timer; }
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{
  (void)timer; (void)call; (void)data; (void)type; (void)value;
}

void add_isupport_s(const char *name, const char *value) { (void)name; (void)value; }
void del_isupport(const char *name) { (void)name; }
void send_isupport_update(void) {}
void set_vapid_pubkey(const char *key) { (void)key; }

/* The crypto table (webpush.c): one key, always loaded. */
#define KEYID "BTestKeyId"
const char *webpush_get_vapid_pubkey(void) { return KEYID; }
int webpush_set_current_key(const char *id) { (void)id; return 0; }
int webpush_key_load(const unsigned char *privkey, size_t privkey_len,
                     const char *expect_id, char *id_out, size_t id_size)
{
  (void)privkey; (void)privkey_len; (void)expect_id; (void)id_out; (void)id_size;
  return 0;
}
void webpush_key_unload(const char *id) { (void)id; }
int webpush_key_loaded(const char *id) { (void)id; return 1; }
int webpush_key_generate(unsigned char *priv_out, size_t *priv_len,
                         char *id_out, size_t id_size)
{
  (void)priv_out; (void)priv_len; (void)id_out; (void)id_size;
  return -1;
}

/* ====================================================================
 * The store
 * ==================================================================== */

static struct db_env *env;

int __wrap_db_env_open(const char *path, const struct db_env_opts *opts,
                       unsigned int max_cfs, struct db_env **out)
{
  (void)path; (void)opts; (void)max_cfs;
  env = fake_db_new();
  *out = env;
  return env ? DB_OK : DB_ERR_OTHER;
}

void db_cf_close(struct db_env *e, struct db_cf *cf) { (void)e; (void)cf; }
const char *db_strerror(int rc) { (void)rc; return "fake"; }

/** Put a record straight into the store. */
static void have(const char *account, const char *endpoint, long long armed)
{
  char stored[1024];

  if (armed > 0)
    snprintf(stored, sizeof(stored), "%s|P256|AUTH|%lld|" KEYID, endpoint, armed);
  else
    snprintf(stored, sizeof(stored), "%s|P256|AUTH", endpoint);
  assert_int_equal(webpush_store_add(account, stored), 0);
}

/** The stored record of @a account's @a endpoint, or "" when it has none. */
static const char *record_of(const char *account, const char *endpoint)
{
  static char out[1024];

  if (webpush_store_get(account, endpoint, out, sizeof(out)) != 0)
    out[0] = '\0';
  return out;
}

static int holds(const char *account, const char *endpoint)
{
  return record_of(account, endpoint)[0] != '\0';
}

/** When @a account's subscription for @a endpoint was removed (0: no
 * removal marker). */
static long long removed_at(const char *account, const char *endpoint)
{
  return webpush_store_removed_at(account, endpoint);
}

/** The id WEBPUSH LIST shows for @a endpoint. */
static const char *id_of(const char *endpoint)
{
  static char id[WEBPUSH_SUB_ID_LEN + 1];

  assert_int_equal(webpush_sub_id(endpoint, id), 0);
  return id;
}

/* ====================================================================
 * The fake network
 * ==================================================================== */

#define MAXOBJ 16
static struct Client *made[MAXOBJ];
static int nmade;
static struct Connection me_con;
static struct Server me_serv;
static struct Client *peer1, *peer2, *legacy;

static struct Client *fake_client(const char *name, int status)
{
  struct Client *c = calloc(1, sizeof(*c));

  assert_non_null(c);
  assert_true(nmade < MAXOBJ);
  made[nmade++] = c;
  cli_connect(c) = calloc(1, sizeof(struct Connection));
  assert_non_null(cli_connect(c));
  con_client(cli_connect(c)) = c;
  ircd_strncpy(cli_name(c), name, sizeof(c->cli_name));
  cli_status(c) = status;
  return c;
}

/** A server linked directly to this one; @a v3 for a fork server. */
static struct Client *linked(const char *name, int v3)
{
  struct Client *c = fake_client(name, STAT_SERVER);
  struct DLink *dl = calloc(1, sizeof(*dl));

  assert_non_null(dl);
  cli_serv(c) = calloc(1, sizeof(struct Server));
  assert_non_null(cli_serv(c));
  cli_serv(c)->up = &me;
  if (v3)
    SetIRCv3Aware(c);
  dl->value.cptr = c;
  dl->next = cli_serv(&me)->down;
  cli_serv(&me)->down = dl;
  return c;
}

/** A local user holding draft/webpush and evilnet.github.io/webpush-manage,
 * logged in to @a account (NULL: not logged in). */
static struct Client *user(const char *nick, const char *account)
{
  struct Client *c = fake_client(nick, STAT_USER);

  cli_user(c) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(c));
  cli_user(c)->server = &me;
  ircd_strncpy(cli_user(c)->username, "user", sizeof(cli_user(c)->username));
  ircd_strncpy(cli_user(c)->host, "host.example", sizeof(cli_user(c)->host));
  if (account) {
    ircd_strncpy(cli_user(c)->account, account, sizeof(cli_user(c)->account));
    SetAccount(c);
  }
  CapSet(cli_active(c), CAP_DRAFT_WEBPUSH);
  CapSet(cli_active_own(c), CAP_DRAFT_WEBPUSH);
  CapSet(cli_active(c), CAP_EVILNET_WEBPUSH_MANAGE);
  CapSet(cli_active_own(c), CAP_EVILNET_WEBPUSH_MANAGE);
  return c;
}

/** Take evilnet.github.io/webpush-manage from @a c: a client that asked
 * for draft/webpush alone. */
static void without_manage(struct Client *c)
{
  CapClr(cli_active(c), CAP_EVILNET_WEBPUSH_MANAGE);
  CapClr(cli_active_own(c), CAP_EVILNET_WEBPUSH_MANAGE);
}

/** WEBPUSH <sub> [a [b]] from local client @a c. */
static void webpush(struct Client *c, const char *sub, const char *a,
                    const char *b)
{
  char p0[8] = "WEBPUSH", p1[32], p2[LINE], p3[LINE];
  char *parv[5] = { p0, p1, p2, p3, NULL };
  int parc = 1;

  if (sub) { snprintf(p1, sizeof(p1), "%s", sub); parc = 2; }
  if (a)   { snprintf(p2, sizeof(p2), "%s", a);   parc = 3; }
  if (b)   { snprintf(p3, sizeof(p3), "%s", b);   parc = 4; }
  forget();
  m_webpush(c, c, parc, parv);
}

/** A WP line from fork server @a from: @a line is its parameters, split
 * at spaces ("R alice https://e P A 123 KEY"); one that starts with ':'
 * is the last and takes the rest of the line. */
static void wp(struct Client *from, const char *line)
{
  char buf[LINE], name[8] = "AB";
  char *parv[16];
  int parc = 1;
  char *p = buf;

  snprintf(buf, sizeof(buf), "%s", line);
  parv[0] = name;
  while (*p && parc < 15) {
    if (*p == ':') {
      parv[parc++] = p + 1;
      break;
    }
    parv[parc++] = p;
    p += strcspn(p, " ");
    if (*p)
      *p++ = '\0';
  }
  parv[parc] = NULL;
  forget();
  ms_webpush(from, from, parc, parv);
}

/** The hourly maintenance pass. */
static void maintenance(void)
{
  forget();
  webpush_maintenance(NULL);
}

static int setup(void **state)
{
  struct webpush_key key;
  (void)state;

  memset(&me, 0, sizeof(me));
  memset(&me_con, 0, sizeof(me_con));
  memset(&me_serv, 0, sizeof(me_serv));
  cli_connect(&me) = &me_con;
  con_client(&me_con) = &me;
  cli_serv(&me) = &me_serv;
  cli_status(&me) = STAT_ME;
  ircd_strncpy(cli_name(&me), "irc.test", sizeof(me.cli_name));
  CurrentTime = NOW;
  feat_expire = 0;
  feat_max_registrations = 30;
  feat_manage = 1;
  feat_webpush = 1;

  legacy = linked("legacy.test", 0);
  peer2 = linked("peer2.test", 1);
  peer1 = linked("peer1.test", 1);

  env = NULL;
  assert_int_equal(webpush_store_init("webpush"), 0);
  assert_non_null(env);

  /* A loaded ring with one current key: the maintenance pass sweeps
   * instead of setting up. */
  memset(&key, 0, sizeof(key));
  ircd_strncpy(key.id, KEYID, sizeof(key.id));
  key.created = NOW - 1000;
  ircd_strncpy(key.origin, "irc.test", sizeof(key.origin));
  webpush_keyring_init(&wp_ring);
  assert_int_equal(webpush_keyring_add(&wp_ring, &key), 1);
  wp_ring_loaded = 1;

  memset(wp_subs_cache, 0, sizeof(wp_subs_cache));
  memset(wp_forbidden, 0, sizeof(wp_forbidden));
  memset(&wp_refused, 0, sizeof(wp_refused));
  forget();
  return 0;
}

static int teardown(void **state)
{
  struct DLink *lp, *next;
  (void)state;

  fake_db_fail_step_at(0);
  fake_db_fail_get_at(env, 0);
  webpush_store_shutdown();
  fake_db_free(env);
  env = NULL;
  for (lp = me_serv.down; lp; lp = next) {
    next = lp->next;
    free(lp);
  }
  while (nmade > 0) {
    struct Client *c = made[--nmade];
    free(cli_user(c));
    free(cli_serv(c));
    free(cli_connect(c));
    free(c);
  }
  return 0;
}

#define EP1 "https://push.example/one"
#define EP2 "https://push.example/two"
#define KEYS "p256dh=PPPP;auth=AAAA"

/* ====================================================================
 * WEBPUSH from a client
 * ==================================================================== */

/** Without draft/webpush, without a subcommand, with one it does not
 * know: one FAIL each, nothing stored, nothing to the peers. */
static void needs_the_capability_and_a_subcommand(void **state)
{
  struct Client *a = user("a", "alice");
  (void)state;

  CapClr(cli_active(a), CAP_DRAFT_WEBPUSH);
  webpush(a, "REGISTER", EP1, KEYS);
  assert_int_equal(nsent, 1);
  assert_string_equal(sent_to(a, 0),
                      ":irc.test FAIL WEBPUSH INVALID_PARAMS * "
                      ":You must enable the draft/webpush capability");
  assert_false(holds("alice", EP1));

  CapSet(cli_active(a), CAP_DRAFT_WEBPUSH);
  webpush(a, NULL, NULL, NULL);
  assert_int_equal(nsent, 1);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INVALID_PARAMS * :Usage"));

  webpush(a, "FROB", NULL, NULL);
  assert_int_equal(nsent, 1);
  assert_non_null(strstr(sent_to(a, 0),
                         "FAIL WEBPUSH INVALID_PARAMS FROB :Unknown subcommand"));
}

/** REGISTER stores "endpoint|p256dh|auth|<now>|<key>", tells every fork
 * link (and no other), and echoes the endpoint. */
static void register_stores_tells_the_peers_and_echoes(void **state)
{
  struct Client *a = user("a", "alice");
  char want[LINE];
  (void)state;

  webpush(a, "REGISTER", EP1, KEYS);

  snprintf(want, sizeof(want), EP1 "|PPPP|AAAA|%lld|" KEYID, NOW);
  assert_string_equal(record_of("alice", EP1), want);

  snprintf(want, sizeof(want), "WP R alice " EP1 " PPPP AAAA %lld " KEYID, NOW);
  assert_int_equal(sent_count_to(peer1), 1);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_string_equal(sent_to(peer2, 0), want);
  assert_int_equal(sent_count_to(legacy), 0);

  assert_int_equal(sent_count_to(a), 1);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH REGISTER " EP1);
}

/** What REGISTER refuses: no login, an endpoint that is not an HTTPS
 * URL, keys it cannot read or that hold the record's separator, and a
 * registration past the account's cap (never a held endpoint's). */
static void register_refusals(void **state)
{
  struct Client *a = user("a", "alice"), *n = user("n", NULL);
  (void)state;

  webpush(n, "REGISTER", EP1, KEYS);
  assert_non_null(strstr(sent_to(n, 0), "FAIL WEBPUSH ACCOUNT_REQUIRED REGISTER :"));

  webpush(a, "REGISTER", "http://push.example/one", KEYS);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INVALID_PARAMS REGISTER :"));

  webpush(a, "REGISTER", EP1, "p256dh=PPPP");
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INVALID_PARAMS REGISTER :"));

  webpush(a, "REGISTER", EP1, "p256dh=PPPP;auth=AAAA|9999999999");
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INVALID_PARAMS REGISTER :"));
  assert_false(holds("alice", EP1));
  assert_int_equal(sent_count_to(peer1), 0);

  /* A space in a key would be two parameters of the peers' WP R line:
   * they would read 1 as the arming time. */
  webpush(a, "REGISTER", EP1, "p256dh=PPPP;auth=AAAA 1");
  assert_non_null(strstr(sent_to(a, 0),
                         "FAIL WEBPUSH INVALID_PARAMS REGISTER :Invalid keys"));
  assert_false(holds("alice", EP1));
  assert_int_equal(sent_count_to(peer1), 0);

  /* The endpoint's own refusals: a separator in its path, and a length
   * the store would not take (511 bytes is the longest it files). */
  webpush(a, "REGISTER", "https://push.example/a|b", KEYS);
  assert_non_null(strstr(sent_to(a, 0),
                         "FAIL WEBPUSH INVALID_PARAMS REGISTER :Invalid push endpoint"));
  assert_int_equal(sent_count_to(peer1), 0);
  {
    char ep[513];

    memset(ep, 'x', sizeof(ep));
    memcpy(ep, "https://push.example/", 21);
    ep[512] = '\0';
    webpush(a, "REGISTER", ep, KEYS);
    assert_non_null(strstr(sent_to(a, 0),
                           "FAIL WEBPUSH INVALID_PARAMS REGISTER :Invalid push endpoint"));
    assert_int_equal(sent_count_to(peer1), 0);
    ep[511] = '\0';
    webpush(a, "REGISTER", ep, KEYS);
    assert_true(holds("alice", ep));
    webpush(a, "UNREGISTER", ep, NULL);
  }

  feat_max_registrations = 1;
  webpush(a, "REGISTER", EP1, KEYS);
  assert_true(holds("alice", EP1));
  webpush(a, "REGISTER", EP2, KEYS);
  assert_string_equal(sent_to(a, 0),
                      ":irc.test FAIL WEBPUSH MAX_REGISTRATIONS REGISTER " EP2
                      " :This account already has 1 push registrations");
  assert_false(holds("alice", EP2));
  webpush(a, "REGISTER", EP1, KEYS);              /* re-arming is not a new one */
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH REGISTER " EP1);
}

/** UNREGISTER <endpoint>: removed here, the peers told, the endpoint
 * echoed -- also when it was not registered (draft/webpush). */
static void unregister_by_endpoint(void **state)
{
  struct Client *a = user("a", "alice"), *n = user("n", NULL);
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);

  webpush(a, "UNREGISTER", EP1, NULL);
  assert_false(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_non_null(strstr(sent_to(peer1, 0), "WP U alice " EP1));
  assert_int_equal(sent_count_to(legacy), 0);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER " EP1);

  webpush(a, "UNREGISTER", EP1, NULL);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER " EP1);

  webpush(a, "UNREGISTER", NULL, NULL);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INVALID_PARAMS UNREGISTER :"));

  webpush(n, "UNREGISTER", EP2, NULL);
  assert_non_null(strstr(sent_to(n, 0), "FAIL WEBPUSH ACCOUNT_REQUIRED UNREGISTER :"));
  assert_true(holds("alice", EP2));
}

/** LIST: one line per subscription of the caller's account -- id, arming
 * time, endpoint -- then the end line; nothing of another account's; an
 * endpoint the line cannot hold whole is shown as "*". */
static void list_shows_the_callers_subscriptions(void **state)
{
  struct Client *a = user("a", "alice"), *b = user("b", "bob"),
                *n = user("n", NULL);
  char want[LINE], longep[600];
  int i, seen1 = 0, seen2 = 0;
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, 0);            /* a record from before arming times */

  webpush(a, "LIST", NULL, NULL);
  assert_int_equal(sent_count_to(a), 3);
  for (i = 0; i < 2; i++) {
    snprintf(want, sizeof(want), ":irc.test WEBPUSH LIST %s %lld " EP1,
             id_of(EP1), NOW - 10);
    if (0 == strcmp(sent_to(a, i), want))
      seen1++;
    snprintf(want, sizeof(want), ":irc.test WEBPUSH LIST %s 0 " EP2, id_of(EP2));
    if (0 == strcmp(sent_to(a, i), want))
      seen2++;
  }
  assert_int_equal(seen1, 1);
  assert_int_equal(seen2, 1);
  assert_string_equal(sent_to(a, 2), ":irc.test WEBPUSH LIST *");
  assert_int_equal(sent_count_to(peer1), 0);

  webpush(b, "LIST", NULL, NULL);
  assert_int_equal(sent_count_to(b), 1);
  assert_string_equal(sent_to(b, 0), ":irc.test WEBPUSH LIST *");

  webpush(n, "LIST", NULL, NULL);
  assert_int_equal(sent_count_to(n), 1);
  assert_non_null(strstr(sent_to(n, 0), "FAIL WEBPUSH ACCOUNT_REQUIRED LIST :"));

  /* ":irc.test WEBPUSH LIST <id> <armed> " leaves 457 bytes of the line. */
  memset(longep, 'x', sizeof(longep));
  memcpy(longep, "https://push.example/", 21);
  longep[458] = '\0';
  have("bob", longep, NOW - 10);
  webpush(b, "LIST", NULL, NULL);
  snprintf(want, sizeof(want), ":irc.test WEBPUSH LIST %s %lld *", id_of(longep),
           NOW - 10);
  assert_string_equal(sent_to(b, 0), want);
}

/** UNREGISTER <id> (either case) drops the subscription LIST showed
 * under it and echoes its endpoint; an id that names nothing is refused;
 * UNREGISTER * drops every one and is echoed as such. */
static void unregister_by_id_and_all(void **state)
{
  struct Client *a = user("a", "alice");
  char id[WEBPUSH_SUB_ID_LEN + 1], want[LINE];
  int i;
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);
  have("bob", EP1, NOW - 10);

  ircd_strncpy(id, id_of(EP1), sizeof(id));
  for (i = 0; id[i]; i++)
    if (id[i] >= 'a' && id[i] <= 'f')
      id[i] = (char)(id[i] - 'a' + 'A');
  webpush(a, "UNREGISTER", id, NULL);
  assert_false(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_true(holds("bob", EP1));
  assert_non_null(strstr(sent_to(peer1, 0), "WP U alice " EP1));
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER " EP1);

  webpush(a, "UNREGISTER", id, NULL);
  snprintf(want, sizeof(want),
           ":irc.test FAIL WEBPUSH INVALID_PARAMS UNREGISTER %s "
           ":No push subscription with that id (see WEBPUSH LIST)", id);
  assert_string_equal(sent_to(a, 0), want);
  assert_int_equal(sent_count_to(peer1), 0);

  have("alice", EP1, NOW - 10);
  webpush(a, "UNREGISTER", "*", NULL);
  assert_false(holds("alice", EP1));
  assert_false(holds("alice", EP2));
  assert_true(holds("bob", EP1));
  assert_int_equal(sent_count_to(peer1), 2);
  assert_int_equal(sent_count_to(peer2), 2);
  assert_int_equal(sent_count_to(a), 1);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER *");
}

/** LIST, UNREGISTER <id> and UNREGISTER * are not draft/webpush's: they
 * are this server's own, for a client that holds
 * evilnet.github.io/webpush-manage while CAP_evilnet_webpush_manage is
 * on and CAP_draft_webpush, whose sub-flag it is, is on too.  Any other
 * client gets what draft/webpush says: LIST is an unknown
 * subcommand, and UNREGISTER's parameter is an endpoint whatever it looks
 * like -- echoed, as the draft has it for an endpoint that is not
 * registered, and nothing is removed. */
static void the_extensions_need_their_capability(void **state)
{
  struct Client *a = user("a", "alice");
  char want[LINE];
  int pass;
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);

  for (pass = 0; pass < 3; pass++) {
    if (pass == 0)
      without_manage(a);              /* the client did not ask for it */
    else if (pass == 1) {
      CapSet(cli_active(a), CAP_EVILNET_WEBPUSH_MANAGE);
      CapSet(cli_active_own(a), CAP_EVILNET_WEBPUSH_MANAGE);
      feat_manage = 0;                /* or the server switched it off */
    } else {
      feat_manage = 1;                /* or switched draft/webpush off */
      feat_webpush = 0;
    }

    webpush(a, "LIST", NULL, NULL);
    assert_int_equal(sent_count_to(a), 1);
    assert_string_equal(sent_to(a, 0),
                        ":irc.test FAIL WEBPUSH INVALID_PARAMS LIST "
                        ":Unknown subcommand (expected REGISTER or UNREGISTER)");

    webpush(a, "UNREGISTER", "*", NULL);
    assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER *");
    assert_true(holds("alice", EP1));
    assert_true(holds("alice", EP2));

    snprintf(want, sizeof(want), ":irc.test WEBPUSH UNREGISTER %s", id_of(EP1));
    webpush(a, "UNREGISTER", id_of(EP1), NULL);
    assert_string_equal(sent_to(a, 0), want);
    assert_true(holds("alice", EP1));

    webpush(a, "FROB", NULL, NULL);
    assert_non_null(strstr(sent_to(a, 0), "(expected REGISTER or UNREGISTER)"));
    webpush(a, NULL, NULL, NULL);
    assert_non_null(strstr(sent_to(a, 0), "<REGISTER|UNREGISTER> ..."));
    webpush(a, "UNREGISTER", NULL, NULL);
    assert_non_null(strstr(sent_to(a, 0), "UNREGISTER <endpoint>"));
    assert_null(strstr(sent_to(a, 0), "id"));

    /* The draft's own commands are untouched. */
    webpush(a, "UNREGISTER", EP2, NULL);
    assert_false(holds("alice", EP2));
    have("alice", EP2, NOW - 10);
  }

  /* With the capability and both switches, they answer. */
  feat_webpush = 1;
  webpush(a, "LIST", NULL, NULL);
  assert_int_equal(sent_count_to(a), 3);
  webpush(a, "FROB", NULL, NULL);
  assert_non_null(strstr(sent_to(a, 0), "(expected REGISTER, UNREGISTER or LIST)"));
  webpush(a, "UNREGISTER", "*", NULL);
  assert_false(holds("alice", EP1));
  assert_false(holds("alice", EP2));
}

/** A store error while the account's subscriptions are read is told as
 * one: LIST does not end its list as if it were whole, UNREGISTER <id>
 * does not answer "no such id", UNREGISTER * does not echo success, and
 * REGISTER does not take a count it could not finish for room under the
 * cap. */
static void a_store_error_is_not_a_short_list(void **state)
{
  struct Client *a = user("a", "alice");
  int i;
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);
  have("alice", "https://push.example/three", NOW - 10);

  fake_db_fail_step_at(2);
  webpush(a, "LIST", NULL, NULL);
  assert_non_null(strstr(sent_to(a, sent_count_to(a) - 1),
                         "FAIL WEBPUSH INTERNAL_ERROR LIST :"));
  for (i = 0; i < sent_count_to(a); i++)
    assert_null(strstr(sent_to(a, i), "WEBPUSH LIST *"));

  fake_db_fail_step_at(1);
  webpush(a, "UNREGISTER", "0123456789abcdef", NULL);
  assert_int_equal(sent_count_to(a), 1);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));

  fake_db_fail_step_at(2);
  webpush(a, "UNREGISTER", "*", NULL);
  assert_int_equal(sent_count_to(a), 1);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);
  have("alice", "https://push.example/three", NOW - 10);
  feat_max_registrations = 3;
  fake_db_fail_step_at(2);
  webpush(a, "REGISTER", "https://push.example/four", KEYS);
  assert_int_equal(sent_count_to(a), 1);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR REGISTER :"));
  assert_false(holds("alice", "https://push.example/four"));
  fake_db_fail_step_at(0);
}

/** UNREGISTER * tells the peers of a removal only once it is written
 * here: a list it could not read removes and sends nothing, and a
 * removal the store refuses stops it there -- what was removed before it
 * has been sent, nothing else has, and the client is told it failed. */
static void unregister_all_sends_only_what_it_removed(void **state)
{
  struct Client *a = user("a", "alice");
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);

  fake_db_fail_step_at(1);
  webpush(a, "UNREGISTER", "*", NULL);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));
  assert_true(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_int_equal(sent_count_to(peer1), 0);

  fake_db_fail_next_commit(env);
  webpush(a, "UNREGISTER", "*", NULL);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));
  assert_true(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_int_equal(sent_count_to(peer1), 0);

  fake_db_fail_commit_at(env, 2);
  webpush(a, "UNREGISTER", "*", NULL);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));
  assert_int_equal(holds("alice", EP1) + holds("alice", EP2), 1);
  assert_int_equal(sent_count_to(peer1), 1);
  assert_non_null(strstr(sent_to(peer1, 0),
                         holds("alice", EP1) ? "WP U alice " EP2 : "WP U alice " EP1));

  webpush(a, "UNREGISTER", "*", NULL);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER *");
  assert_int_equal(webpush_store_count("alice"), 0);
  assert_int_equal(sent_count_to(peer1), 1);
}

/** Every line WEBPUSH sends its caller is part of the command's answer
 * (so a labelled command gets it under its label, several lines as one
 * labelled batch, and no ACK behind them), and the answer is opened
 * before the first of them. */
static void every_line_is_part_of_the_answer(void **state)
{
  struct Client *a = user("a", "alice"), *n = user("n", NULL);
  static const char *const forms[][3] = {
    { "REGISTER", EP1, KEYS },                          /* the echo */
    { "REGISTER", "http://not.https/x", KEYS },         /* a FAIL */
    { "REGISTER", EP2, KEYS },                          /* over the cap */
    { "LIST", NULL, NULL },                             /* two lines */
    { "UNREGISTER", "0123456789abcdef", NULL },         /* no such id */
    { "UNREGISTER", EP1, NULL },                        /* the echo */
    { "UNREGISTER", "*", NULL },
    { "FROB", NULL, NULL },                             /* unknown */
  };
  size_t i;
  (void)state;

  feat_max_registrations = 1;
  for (i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
    webpush(a, forms[i][0], forms[i][1], forms[i][2]);
    if (sent_count_to(a) < 1 || bare_count_to(a) != 0)
      fail_msg("WEBPUSH %s %s: %d line(s), %d outside the answer",
               forms[i][0], forms[i][1] ? forms[i][1] : "",
               sent_count_to(a), bare_count_to(a));
    if (ndefers != 1 || defer_at != 0)
      fail_msg("WEBPUSH %s: answer opened %d time(s), after %d line(s)",
               forms[i][0], ndefers, defer_at);
  }

  /* The refusals made before a subcommand is looked at carry the label
   * themselves. */
  webpush(n, "LIST", NULL, NULL);
  assert_int_equal(sent_count_to(n), 1);
  assert_int_equal(bare_count_to(n), 0);
  webpush(a, NULL, NULL, NULL);
  assert_int_equal(sent_count_to(a), 1);
  assert_int_equal(bare_count_to(a), 0);
  CapClr(cli_active(a), CAP_DRAFT_WEBPUSH);
  webpush(a, "LIST", NULL, NULL);
  assert_int_equal(sent_count_to(a), 1);
  assert_int_equal(bare_count_to(a), 0);
}

/* ====================================================================
 * WP from a fork server
 * ==================================================================== */

/** A peer's registration (WP R) or burst row (WP B) is stored with its
 * arming time and key, and relayed to every other fork link. */
static void a_peers_registration_is_stored_and_relayed(void **state)
{
  (void)state;

  wp(peer1, "R alice " EP1 " PPPP AAAA 1799999000 " KEYID);
  assert_string_equal(record_of("alice", EP1),
                      EP1 "|PPPP|AAAA|1799999000|" KEYID);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(sent_count_to(legacy), 0);
  assert_string_equal(sent_to(peer2, 0),
                      "WP R alice " EP1 " PPPP AAAA 1799999000 " KEYID);

  wp(peer2, "B alice " EP2 " PPPP AAAA 1799999001 -");
  assert_string_equal(record_of("alice", EP2), EP2 "|PPPP|AAAA|1799999001|");
  assert_string_equal(sent_to(peer1, 0),
                      "WP B alice " EP2 " PPPP AAAA 1799999001 -");
}

/** A peer's record with the separator in a field is not stored (it would
 * shift the fields after it), is logged, and is still relayed. */
static void a_peers_record_with_a_separator_is_dropped(void **state)
{
  (void)state;

  wp(peer1, "R alice " EP1 " PPPP AAAA|9999999999 1799999000 " KEYID);
  assert_false(holds("alice", EP1));
  assert_int_equal(nwarnings, 1);
  assert_int_equal(sent_count_to(peer2), 1);

  /* So is one with a space in its last parameter, the key id. */
  wp(peer1, "R alice " EP1 " PPPP AAAA 1799999000 :KEY ID");
  assert_false(holds("alice", EP1));
  assert_int_equal(nwarnings, 1);
}

/** A peer's endpoint has to be one REGISTER takes: a public https URL
 * that is not too long.  Any other is not stored, by a registration or a
 * burst, and is relayed as before; a peer that sends many gets one log
 * line a minute. */
static void a_peers_endpoint_is_checked_like_a_clients(void **state)
{
  static const char *const bad[] = {
    "http://push.example/one", "ftp://push.example/one", "push.example",
    "https://", "https:///one", "https://127.0.0.1/one",
    "https://10.0.0.1/one", "https://[::1]/one", "https://localhost/one",
    "https://user@push.example/one", "https://push.example:0/one",
  };
  char line[1024], ep[WEBPUSH_MAX_ENDPOINT + 1];
  unsigned int i, n = 0;
  (void)state;

  CurrentTime += 3600;      /* past any line an earlier case logged */
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    snprintf(line, sizeof(line), "R alice %s PPPP AAAA 1799999000 " KEYID, bad[i]);
    wp(peer1, line);
    n += nwarnings;
    assert_false(holds("alice", bad[i]));
    assert_int_equal(sent_count_to(peer2), 1);
    line[0] = 'B';
    wp(peer1, line);
    n += nwarnings;
    assert_false(holds("alice", bad[i]));
    assert_int_equal(sent_count_to(peer2), 1);
  }
  assert_int_equal(n, 1);

  CurrentTime += 60;
  wp(peer1, "R alice https://127.0.0.1/one PPPP AAAA 1799999000 " KEYID);
  assert_int_equal(nwarnings, 1);

  /* WEBPUSH_MAX_ENDPOINT with its NUL: one byte shorter is taken. */
  memset(ep, 'x', sizeof(ep));
  memcpy(ep, "https://push.example/", 21);
  ep[WEBPUSH_MAX_ENDPOINT] = '\0';
  snprintf(line, sizeof(line), "R alice %s PPPP AAAA 1799999000 " KEYID, ep);
  wp(peer1, line);
  assert_false(holds("alice", ep));
  ep[WEBPUSH_MAX_ENDPOINT - 1] = '\0';
  snprintf(line, sizeof(line), "R alice %s PPPP AAAA 1799999000 " KEYID, ep);
  wp(peer1, line);
  assert_true(holds("alice", ep));
  CurrentTime -= 3660;
}

/** A peer's arming time more than a day ahead of this server's clock is
 * taken as now.  A live registration (WP R) that says none is happening
 * now: its time is the time it arrives, and it is relayed as it came.  A
 * burst row (WP B) that says none is a copy whose age is unknown: it is
 * stored as that (0), never stamped, and never replaces a copy held. */
static void a_peers_arming_time_is_bounded(void **state)
{
  char want[LINE];
  (void)state;

  snprintf(want, sizeof(want), "R alice " EP1 " PPPP AAAA %lld " KEYID,
           NOW + DAY + 1);
  wp(peer1, want);
  snprintf(want, sizeof(want), EP1 "|PPPP|AAAA|%lld|" KEYID, NOW);
  assert_string_equal(record_of("alice", EP1), want);

  snprintf(want, sizeof(want), "R alice " EP2 " PPPP AAAA %lld " KEYID, NOW + DAY);
  wp(peer1, want);
  snprintf(want, sizeof(want), EP2 "|PPPP|AAAA|%lld|" KEYID, NOW + DAY);
  assert_string_equal(record_of("alice", EP2), want);

  wp(peer1, "R carol " EP1 " PPPP AAAA");
  snprintf(want, sizeof(want), EP1 "|PPPP|AAAA|%lld|", NOW);
  assert_string_equal(record_of("carol", EP1), want);
  assert_string_equal(sent_to(peer2, 0), "WP R carol " EP1 " PPPP AAAA 0 -");
  wp(peer1, "R carol " EP2 " PPPP AAAA 0 " KEYID);
  snprintf(want, sizeof(want), EP2 "|PPPP|AAAA|%lld|" KEYID, NOW);
  assert_string_equal(record_of("carol", EP2), want);

  wp(peer1, "B bob " EP1 " PPPP AAAA 0 " KEYID);
  assert_string_equal(record_of("bob", EP1), EP1 "|PPPP|AAAA|0|" KEYID);
  assert_string_equal(sent_to(peer2, 0), "WP B bob " EP1 " PPPP AAAA 0 " KEYID);

  /* Over a copy held, timed or not, it changes nothing. */
  wp(peer1, "B bob " EP1 " NEWP NEWA 0 " KEYID);
  assert_string_equal(record_of("bob", EP1), EP1 "|PPPP|AAAA|0|" KEYID);
  have("bob", EP2, NOW - 500);
  wp(peer1, "B bob " EP2 " NEWP NEWA 0 " KEYID);
  snprintf(want, sizeof(want), EP2 "|P256|AUTH|%lld|" KEYID, NOW - 500);
  assert_string_equal(record_of("bob", EP2), want);
}

/** A peer's copy never replaces one armed at the same time or later. */
static void a_peers_copy_never_re_arms_backwards(void **state)
{
  (void)state;

  have("alice", EP1, 1799999500);
  wp(peer1, "B alice " EP1 " OLDP OLDA 1799999400 " KEYID);
  assert_string_equal(record_of("alice", EP1), EP1 "|P256|AUTH|1799999500|" KEYID);
  wp(peer1, "B alice " EP1 " SAMEP SAMEA 1799999500 " KEYID);
  assert_string_equal(record_of("alice", EP1), EP1 "|P256|AUTH|1799999500|" KEYID);
  wp(peer1, "R alice " EP1 " NEWP NEWA 1799999600 " KEYID);
  assert_string_equal(record_of("alice", EP1), EP1 "|NEWP|NEWA|1799999600|" KEYID);
}

/** A peer's removal (WP U) drops the record here and is relayed. */
static void a_peers_removal_is_applied_and_relayed(void **state)
{
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);
  wp(peer1, "U alice " EP1);
  assert_false(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_int_equal(sent_count_to(peer1), 0);
  assert_non_null(strstr(sent_to(peer2, 0), "WP U alice " EP1));
}

/* ====================================================================
 * Removal markers
 * ==================================================================== */

/** Every UNREGISTER leaves a removal marker and sends the peers its time:
 * now, or the record's arming time when a faster clock armed it, so that
 * no server sees the removal as older than the record.  A removal the
 * store refuses leaves no marker and is not sent. */
static void an_unregister_leaves_a_marker_and_sends_its_time(void **state)
{
  struct Client *a = user("a", "alice");
  char want[LINE];
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW + 30);          /* armed by a clock 30 s ahead */

  fake_db_fail_next_commit(env);
  webpush(a, "UNREGISTER", EP1, NULL);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));
  assert_true(holds("alice", EP1));
  assert_int_equal(removed_at("alice", EP1), 0);
  assert_int_equal(sent_count_to(peer1), 0);

  webpush(a, "UNREGISTER", EP1, NULL);
  assert_false(holds("alice", EP1));
  assert_int_equal(removed_at("alice", EP1), NOW);
  snprintf(want, sizeof(want), "WP U alice " EP1 " %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_string_equal(sent_to(peer2, 0), want);

  webpush(a, "UNREGISTER", id_of(EP2), NULL);
  assert_false(holds("alice", EP2));
  assert_int_equal(removed_at("alice", EP2), NOW + 30);
  snprintf(want, sizeof(want), "WP U alice " EP2 " %lld", NOW + 30);
  assert_string_equal(sent_to(peer1, 0), want);

  /* One the server does not hold is marked all the same: a server that
   * is split may hold it. */
  webpush(a, "UNREGISTER", "https://push.example/elsewhere", NULL);
  assert_int_equal(removed_at("alice", "https://push.example/elsewhere"), NOW);

  have("bob", EP1, NOW - 10);
  have("bob", EP2, NOW - 20);
  webpush(user("b", "bob"), "UNREGISTER", "*", NULL);
  assert_int_equal(removed_at("bob", EP1), NOW);
  assert_int_equal(removed_at("bob", EP2), NOW);
  assert_int_equal(sent_count_to(peer1), 2);
  snprintf(want, sizeof(want), " %lld", NOW);
  assert_non_null(strstr(sent_to(peer1, 0), want));
  assert_non_null(strstr(sent_to(peer1, 1), want));
}

/** An UNREGISTER of what REGISTER could not have stored -- a space, a
 * control character, a '|' or a leading ':' in it -- names no
 * subscription on any server.  It is echoed, as the draft's UNREGISTER of
 * an endpoint that is not registered is, and nothing else happens: no
 * marker, and no WP U, whose parameters it would shift (a space and a
 * number after the endpoint would be read by the peers as the removal's
 * time). */
static void an_unregister_of_what_cannot_be_stored_is_not_sent(void **state)
{
  static const char *const bad[] = {
    ":" EP1, "https://push.example/a|b", "https://push.example/a\tb",
  };
  struct Client *a = user("a", "alice");
  int i;
  (void)state;

  have("alice", EP1, NOW - 10);

  webpush(a, "UNREGISTER", EP1 " 1999999999", NULL);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(sent_count_to(peer2), 0);
  assert_true(holds("alice", EP1));
  assert_int_equal(webpush_store_removed_count("alice"), 0);
  assert_int_equal(sent_count_to(a), 1);
  assert_string_equal(sent_to(a, 0),
                      ":irc.test WEBPUSH UNREGISTER " EP1 " 1999999999");

  for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) {
    webpush(a, "UNREGISTER", bad[i], NULL);
    assert_int_equal(sent_count_to(peer1), 0);
    assert_int_equal(sent_count_to(a), 1);
    assert_int_equal(webpush_store_removed_count("alice"), 0);
    assert_true(holds("alice", EP1));
  }

  /* The same without the extensions' capability, where every parameter
   * is an endpoint. */
  without_manage(a);
  webpush(a, "UNREGISTER", "* 1999999999", NULL);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(webpush_store_removed_count("alice"), 0);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER * 1999999999");
}

/** A long https URL of @a len bytes, in @a buf. */
static const char *long_endpoint(char *buf, size_t len)
{
  static const char head[] = "https://push.example/";

  memset(buf, 'x', len);
  memcpy(buf, head, sizeof(head) - 1);
  buf[len] = '\0';
  return buf;
}

/** An UNREGISTER of what REGISTER would refuse, and this server does not
 * hold, names no subscription anywhere: echoed, as ever, and nothing
 * else.  It leaves no marker, so such lines cannot push an account's
 * real markers out, here or on the peers; and it is not sent, so an
 * endpoint too long for the line cannot cut the peers' WP U.  What
 * REGISTER would take is marked and sent although this server does not
 * hold it: a server that is split may. */
static void an_unregister_of_what_register_refuses_leaves_no_marker(void **state)
{
  static const char *const bad[] = {
    "x1", "x2", "x3", "http://push.example/plain", "https://127.0.0.1/x",
    "https://", "0123456789abcdef",
  };
  struct Client *a = user("a", "alice");
  char big[600], want[LINE + 64];
  int i;
  (void)state;

  feat_max_registrations = 2;       /* two markers per account */
  have("alice", EP1, NOW - 10);
  webpush(a, "UNREGISTER", EP1, NULL);
  assert_int_equal(removed_at("alice", EP1), NOW);
  without_manage(a);                /* every parameter is an endpoint */

  for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) {
    webpush(a, "UNREGISTER", bad[i], NULL);
    snprintf(want, sizeof(want), ":irc.test WEBPUSH UNREGISTER %s", bad[i]);
    assert_int_equal(sent_count_to(a), 1);
    assert_string_equal(sent_to(a, 0), want);
    assert_int_equal(sent_count_to(peer1), 0);
    assert_int_equal(webpush_store_removed_count("alice"), 1);
  }
  webpush(a, "UNREGISTER", "*", NULL);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH UNREGISTER *");
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(webpush_store_removed_count("alice"), 1);

  /* Longer than REGISTER takes, and one REGISTER takes whose WP U would
   * not fit a server line with its time. */
  webpush(a, "UNREGISTER", long_endpoint(big, 512), NULL);
  assert_int_equal(sent_count_to(a), 1);
  assert_int_equal(sent_count_to(peer1), 0);
  webpush(a, "UNREGISTER", long_endpoint(big, 490), NULL);
  assert_int_equal(sent_count_to(a), 1);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(webpush_store_removed_count("alice"), 1);
  assert_int_equal(removed_at("alice", EP1), NOW);

  /* What REGISTER would take. */
  webpush(a, "UNREGISTER", EP2, NULL);
  assert_int_equal(removed_at("alice", EP2), NOW);
  snprintf(want, sizeof(want), "WP U alice " EP2 " %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), want);
}

/** A record this server holds can be removed by its endpoint and by its
 * id whatever its bytes: one that REGISTER would refuse today (stored by
 * an earlier build, or taken from a peer) is removed, marked and sent
 * like any other.  One whose removal cannot be sent as a WP U line -- a
 * space in the endpoint, or a line too long to carry its time -- is
 * removed here all the same; no line is sent, no marker is left, and one
 * log line says so. */
static void a_stored_record_is_removable_whatever_its_bytes(void **state)
{
  struct Client *a = user("a", "alice");
  char big[600], want[LINE + 64];
  (void)state;

  /* A control character, and a '|' apart, by endpoint and by id. */
  have("alice", "https://push.example/a\tb", NOW - 10);
  webpush(a, "UNREGISTER", "https://push.example/a\tb", NULL);
  assert_false(holds("alice", "https://push.example/a\tb"));
  assert_int_equal(removed_at("alice", "https://push.example/a\tb"), NOW);
  snprintf(want, sizeof(want), "WP U alice https://push.example/a\tb %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_string_equal(sent_to(a, 0),
                      ":irc.test WEBPUSH UNREGISTER https://push.example/a\tb");

  have("alice", "https://push.example/c\001d", NOW - 10);
  webpush(a, "UNREGISTER", id_of("https://push.example/c\001d"), NULL);
  assert_false(holds("alice", "https://push.example/c\001d"));
  assert_int_equal(sent_count_to(peer1), 1);

  /* Not an endpoint REGISTER takes today. */
  have("alice", "http://legacy.example/x", NOW - 10);
  webpush(a, "UNREGISTER", "http://legacy.example/x", NULL);
  assert_false(holds("alice", "http://legacy.example/x"));
  assert_int_equal(removed_at("alice", "http://legacy.example/x"), NOW);
  assert_int_equal(sent_count_to(peer1), 1);

  /* Cannot be one parameter of a line. */
  have("alice", "https://push.example/a b", NOW - 10);
  webpush(a, "UNREGISTER", "https://push.example/a b", NULL);
  assert_false(holds("alice", "https://push.example/a b"));
  assert_int_equal(removed_at("alice", "https://push.example/a b"), 0);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(nwarnings, 1);
  assert_string_equal(sent_to(a, 0),
                      ":irc.test WEBPUSH UNREGISTER https://push.example/a b");

  /* Too long for the line with its time, by id. */
  have("alice", long_endpoint(big, 490), NOW - 10);
  webpush(a, "UNREGISTER", id_of(big), NULL);
  assert_false(holds("alice", big));
  assert_int_equal(removed_at("alice", big), 0);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(nwarnings, 1);

  /* A write that fails is still an error, and the record stays. */
  have("alice", "https://push.example/c d", NOW - 10);
  fake_db_fail_next_commit(env);
  webpush(a, "UNREGISTER", "https://push.example/c d", NULL);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR UNREGISTER :"));
  assert_true(holds("alice", "https://push.example/c d"));
}

/** A removed subscription does not come back: a peer's record no newer
 * than the removal -- a burst row of a server that was split, down or
 * behind a burst gate when the removal was sent, or a registration that
 * crossed it -- is not stored and not relayed, and the link it came from
 * is told the removal, with its time, so that it drops its copy.  A
 * burst row that says no arming time is a copy of unknown age, which is
 * never newer than a removal: refused and answered the same way.  A
 * record armed after the removal is a later REGISTER: stored, and the
 * marker goes. */
static void a_removed_subscription_does_not_come_back(void **state)
{
  struct Client *a = user("a", "alice");
  char line[LINE], want[LINE];
  (void)state;

  have("alice", EP1, NOW - 10);
  webpush(a, "UNREGISTER", EP1, NULL);
  snprintf(want, sizeof(want), "WP U alice " EP1 " %lld", NOW);
  CurrentTime = NOW + 100;

  snprintf(line, sizeof(line), "B alice " EP1 " PPPP AAAA %lld " KEYID, NOW - 10);
  wp(peer1, line);
  assert_false(holds("alice", EP1));
  assert_int_equal(sent_count_to(peer2), 0);
  assert_int_equal(sent_count_to(peer1), 1);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_int_equal(wp_refused.removed, 1);

  /* Armed in the very second of the removal: the removal wins. */
  snprintf(line, sizeof(line), "R alice " EP1 " PPPP AAAA %lld " KEYID, NOW);
  wp(peer1, line);
  assert_false(holds("alice", EP1));
  assert_int_equal(sent_count_to(peer2), 0);
  assert_string_equal(sent_to(peer1, 0), want);

  wp(peer1, "B alice " EP1 " PPPP AAAA 0 " KEYID);
  assert_false(holds("alice", EP1));
  assert_int_equal(sent_count_to(peer2), 0);
  assert_int_equal(sent_count_to(peer1), 1);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_int_equal(removed_at("alice", EP1), NOW);

  /* The marker is the account's under any spelling of its name. */
  snprintf(line, sizeof(line), "B ALICE " EP1 " PPPP AAAA %lld " KEYID, NOW - 10);
  wp(peer1, line);
  assert_false(holds("ALICE", EP1));
  snprintf(line, sizeof(line), "WP U ALICE " EP1 " %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), line);
  assert_int_equal(wp_refused.removed, 4);

  /* Another endpoint of the account, and this endpoint on another
   * account, are not marked. */
  snprintf(line, sizeof(line), "B alice " EP2 " PPPP AAAA %lld " KEYID, NOW - 10);
  wp(peer1, line);
  assert_true(holds("alice", EP2));
  snprintf(line, sizeof(line), "B bob " EP1 " PPPP AAAA %lld " KEYID, NOW - 10);
  wp(peer1, line);
  assert_true(holds("bob", EP1));

  snprintf(line, sizeof(line), "R alice " EP1 " PPPP AAAA %lld " KEYID, NOW + 1);
  wp(peer1, line);
  assert_true(holds("alice", EP1));
  assert_int_equal(removed_at("alice", EP1), 0);
  assert_int_equal(sent_count_to(peer2), 1);
  assert_int_equal(sent_count_to(peer1), 0);
}

/** Whether @a text is among the lines that went to @a to. */
static int was_sent(struct Client *to, const char *text)
{
  int i;
  for (i = 0; i < nsent; i++)
    if (sent[i].to == to && 0 == strcmp(sent[i].text, text))
      return 1;
  return 0;
}

/** A copy whose age is unknown is never newer than a removal, on this
 * server or on the next.  A burst row with no arming time (every row of a
 * server one release older that has a key id) taken by a server that
 * holds no marker is stored as unknown, goes out in that server's own
 * burst as unknown, and is refused there by a server that holds the
 * marker, which keeps its marker and answers; the answer removes the
 * copy here.  (Stamped with the time it arrived it would have been newer
 * than the removal, been taken everywhere, and deleted the markers.) */
static void a_copy_of_unknown_age_is_never_newer_than_a_removal(void **state)
{
  char line[LINE], want[LINE];
  (void)state;

  /* This server as the one without the marker. */
  wp(peer1, "B bob " EP1 " PPPP AAAA 0 " KEYID);
  assert_string_equal(record_of("bob", EP1), EP1 "|PPPP|AAAA|0|" KEYID);
  have("bob", EP2, NOW - 10);

  forget();
  webpush_burst(peer2);
  assert_int_equal(sent_count_to(peer2), 3);   /* the ring's key, two rows */
  assert_true(was_sent(peer2, "WP B bob " EP1 " PPPP AAAA 0 " KEYID));
  snprintf(want, sizeof(want), "WP B bob " EP2 " P256 AUTH %lld " KEYID, NOW - 10);
  assert_true(was_sent(peer2, want));

  /* The marker holder's answer to that row arrives: the copy goes, with
   * the removal's marker, and the removal is passed on. */
  snprintf(line, sizeof(line), "U bob " EP1 " %lld", NOW - 100);
  wp(peer2, line);
  assert_false(holds("bob", EP1));
  assert_int_equal(removed_at("bob", EP1), NOW - 100);
  snprintf(want, sizeof(want), "WP U bob " EP1 " %lld", NOW - 100);
  assert_string_equal(sent_to(peer1, 0), want);

  /* This server as the one that holds the marker: the row of the burst
   * above is refused, not relayed, and answered. */
  wp(peer2, "B bob " EP1 " PPPP AAAA 0 " KEYID);
  assert_false(holds("bob", EP1));
  assert_int_equal(removed_at("bob", EP1), NOW - 100);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(sent_count_to(peer2), 1);
  assert_string_equal(sent_to(peer2, 0), want);

  /* A live registration with no time is happening now, after that
   * removal: taken, and the marker has done its work. */
  wp(peer2, "R bob " EP1 " PPPP AAAA 0 " KEYID);
  snprintf(want, sizeof(want), EP1 "|PPPP|AAAA|%lld|" KEYID, NOW);
  assert_string_equal(record_of("bob", EP1), want);
  assert_int_equal(removed_at("bob", EP1), 0);
  assert_int_equal(sent_count_to(peer2), 0);
  assert_string_equal(sent_to(peer1, 0), "WP R bob " EP1 " PPPP AAAA 0 " KEYID);

  /* In the removal's own second the removal wins, as for a timed one. */
  snprintf(line, sizeof(line), "U carol " EP1 " %lld", NOW);
  wp(peer2, line);
  wp(peer1, "R carol " EP1 " PPPP AAAA 0 " KEYID);
  assert_false(holds("carol", EP1));
  snprintf(want, sizeof(want), "WP U carol " EP1 " %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_int_equal(sent_count_to(peer2), 0);
}

/** A peer's removal carries its time (WP U <account> <endpoint> <time>).
 * It removes a copy armed at or before it and leaves its marker; a copy
 * armed after it is a REGISTER the removal did not see, and stays.
 * Either way it is relayed with its time.  A time more than a day ahead
 * is taken as now.  The older form, with no time, does what it always
 * did: it removes whatever is held, leaves no marker (its sender's
 * REGISTER is not timed against removals), and is relayed as it came. */
static void a_peers_removal_carries_its_time(void **state)
{
  char line[LINE], want[LINE];
  (void)state;

  have("alice", EP1, NOW - 10);
  snprintf(line, sizeof(line), "U alice " EP1 " %lld", NOW - 5);
  wp(peer1, line);
  assert_false(holds("alice", EP1));
  assert_int_equal(removed_at("alice", EP1), NOW - 5);
  assert_int_equal(sent_count_to(peer1), 0);
  snprintf(want, sizeof(want), "WP U alice " EP1 " %lld", NOW - 5);
  assert_string_equal(sent_to(peer2, 0), want);

  have("alice", EP2, NOW - 10);
  snprintf(line, sizeof(line), "U alice " EP2 " %lld", NOW - 20);
  wp(peer1, line);
  assert_true(holds("alice", EP2));
  assert_int_equal(removed_at("alice", EP2), 0);
  snprintf(want, sizeof(want), "WP U alice " EP2 " %lld", NOW - 20);
  assert_string_equal(sent_to(peer2, 0), want);
  assert_int_equal(wp_refused.removal_older, 1);

  /* A copy armed in the removal's own second goes. */
  snprintf(line, sizeof(line), "U alice " EP2 " %lld", NOW - 10);
  wp(peer1, line);
  assert_false(holds("alice", EP2));

  /* So does one that says no arming time. */
  have("bob", EP1, 0);
  snprintf(line, sizeof(line), "U bob " EP1 " %lld", NOW - 5);
  wp(peer1, line);
  assert_false(holds("bob", EP1));

  snprintf(line, sizeof(line), "U dave " EP1 " %lld", NOW + DAY + 1);
  wp(peer1, line);
  assert_int_equal(removed_at("dave", EP1), NOW);
  snprintf(want, sizeof(want), "WP U dave " EP1 " %lld", NOW);
  assert_string_equal(sent_to(peer2, 0), want);

  /* The form a server one release older sends, and what is not a time. */
  have("carol", EP1, NOW + 30);
  wp(peer1, "U carol " EP1);
  assert_false(holds("carol", EP1));
  assert_int_equal(removed_at("carol", EP1), 0);
  assert_string_equal(sent_to(peer2, 0), "WP U carol " EP1);

  have("carol", EP2, NOW - 10);
  wp(peer1, "U carol " EP2 " soon");
  assert_false(holds("carol", EP2));
  assert_int_equal(removed_at("carol", EP2), 0);
  assert_string_equal(sent_to(peer2, 0), "WP U carol " EP2);
}

/** A server one release older sends its removals without a time and arms
 * its registrations by its own clock alone: the UNREGISTER and REGISTER
 * of one endpoint it sends within a second are both applied, in order, as
 * they always were. */
static void an_older_servers_removal_and_registration(void **state)
{
  char line[LINE], want[LINE];
  (void)state;

  have("alice", EP1, NOW - 10);
  wp(peer1, "U alice " EP1);
  assert_false(holds("alice", EP1));
  snprintf(line, sizeof(line), "R alice " EP1 " PPPP AAAA %lld " KEYID, NOW - 1);
  wp(peer1, line);
  snprintf(want, sizeof(want), EP1 "|PPPP|AAAA|%lld|" KEYID, NOW - 1);
  assert_string_equal(record_of("alice", EP1), want);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(sent_count_to(peer2), 1);
}

/** A REGISTER of a removed subscription is newer than the removal on
 * every server, also in the same second and when the removal was timed
 * by a faster clock: it is armed one second after it, the peers are sent
 * that time, and the marker goes. */
static void a_register_after_a_removal_is_newer_than_it(void **state)
{
  struct Client *a = user("a", "alice");
  char line[LINE], want[LINE];
  (void)state;

  have("alice", EP1, NOW - 10);
  webpush(a, "UNREGISTER", EP1, NULL);
  assert_int_equal(removed_at("alice", EP1), NOW);

  webpush(a, "REGISTER", EP1, KEYS);
  snprintf(want, sizeof(want), EP1 "|PPPP|AAAA|%lld|" KEYID, NOW + 1);
  assert_string_equal(record_of("alice", EP1), want);
  snprintf(want, sizeof(want), "WP R alice " EP1 " PPPP AAAA %lld " KEYID, NOW + 1);
  assert_string_equal(sent_to(peer1, 0), want);
  assert_int_equal(removed_at("alice", EP1), 0);
  assert_string_equal(sent_to(a, 0), ":irc.test WEBPUSH REGISTER " EP1);

  /* A removal a peer timed 40 s ahead of this clock. */
  snprintf(line, sizeof(line), "U alice " EP2 " %lld", NOW + 40);
  wp(peer1, line);
  webpush(a, "REGISTER", EP2, KEYS);
  snprintf(want, sizeof(want), EP2 "|PPPP|AAAA|%lld|" KEYID, NOW + 41);
  assert_string_equal(record_of("alice", EP2), want);

  /* With no marker in the way, the clock's time as ever. */
  webpush(a, "REGISTER", "https://push.example/three", KEYS);
  snprintf(want, sizeof(want), "https://push.example/three|PPPP|AAAA|%lld|" KEYID, NOW);
  assert_string_equal(record_of("alice", "https://push.example/three"), want);

  /* A marker it cannot read is not "no marker" (the first read is the
   * cap check's, the second the marker's). */
  fake_db_fail_get_at(env, 2);
  webpush(a, "REGISTER", "https://push.example/four", KEYS);
  assert_non_null(strstr(sent_to(a, 0), "FAIL WEBPUSH INTERNAL_ERROR REGISTER :"));
  assert_false(holds("alice", "https://push.example/four"));
  fake_db_fail_get_at(env, 0);
}

/** A subscription the push service says is gone (HTTP 410), and one it
 * refused three times running (403), are removals like any other: a
 * marker here, and the time to the peers. */
static void the_push_services_gone_is_a_removal_too(void **state)
{
  struct notify_ctx *ctx;
  char want[LINE];
  int i;
  (void)state;

  have("alice", EP1, NOW - 10);
  ctx = malloc(sizeof(*ctx));
  assert_non_null(ctx);
  snprintf(ctx->account, sizeof(ctx->account), "alice");
  snprintf(ctx->endpoint, sizeof(ctx->endpoint), "%s", EP1);
  forget();
  notify_send_cb(WEBPUSH_ERR_EXPIRED, 410, ctx);
  assert_false(holds("alice", EP1));
  assert_int_equal(removed_at("alice", EP1), NOW);
  snprintf(want, sizeof(want), "WP U alice " EP1 " %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), want);

  have("alice", EP2, NOW - 10);
  forget();
  for (i = 0; i < WEBPUSH_FORBIDDEN_REAP; i++)
    webpush_forbidden("alice", EP2);
  assert_false(holds("alice", EP2));
  assert_int_equal(removed_at("alice", EP2), NOW);
  snprintf(want, sizeof(want), "WP U alice " EP2 " %lld", NOW);
  assert_string_equal(sent_to(peer1, 0), want);
}

/** A removal that could not be written leaves a log line on every path,
 * also on those that have nobody to tell: a peer's WP U (with a time, and
 * in the older form), the push service's "gone", and an account's
 * removal (PERSISTENCE DETACH).  The record stays. */
static void a_removal_that_is_not_written_is_logged(void **state)
{
  struct notify_ctx *ctx;
  char line[LINE];
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);

  snprintf(line, sizeof(line), "U alice " EP1 " %lld", NOW - 5);
  fake_db_fail_next_commit(env);
  wp(peer1, line);
  assert_true(holds("alice", EP1));
  assert_int_equal(removed_at("alice", EP1), 0);
  assert_int_equal(nwarnings, 1);
  assert_non_null(strstr(last_warning, "was not written"));

  fake_db_fail_next_commit(env);
  wp(peer1, "U alice " EP1);
  assert_true(holds("alice", EP1));
  assert_int_equal(nwarnings, 1);
  assert_non_null(strstr(last_warning, "was not written"));

  ctx = malloc(sizeof(*ctx));
  assert_non_null(ctx);
  snprintf(ctx->account, sizeof(ctx->account), "alice");
  snprintf(ctx->endpoint, sizeof(ctx->endpoint), "%s", EP1);
  forget();
  fake_db_fail_next_commit(env);
  notify_send_cb(WEBPUSH_ERR_EXPIRED, 410, ctx);
  assert_true(holds("alice", EP1));
  assert_int_equal(nwarnings, 1);
  assert_non_null(strstr(last_warning, "was not written"));

  forget();
  fake_db_fail_next_commit(env);
  assert_int_equal(webpush_forget_account("alice"), -1);
  assert_true(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_int_equal(nwarnings, 1);
  assert_non_null(strstr(last_warning, "was not written"));
}

/** An account holds as many removal markers as it may hold subscriptions
 * (64 when those are not capped), the oldest going first.  With a
 * lifetime set, the maintenance pass drops a marker once every record it
 * could refuse is expired here anyway: its own time plus the lifetime.
 * With none, no time bound applies and the pass drops nothing. */
static void markers_are_bounded_and_age_out(void **state)
{
  struct Client *a = user("a", "alice");
  char ep[64];
  int i;
  (void)state;

  feat_max_registrations = 2;
  webpush(a, "UNREGISTER", EP1, NULL);
  CurrentTime = NOW + 1;
  webpush(a, "UNREGISTER", EP2, NULL);
  CurrentTime = NOW + 2;
  webpush(a, "UNREGISTER", "https://push.example/three", NULL);
  assert_int_equal(webpush_store_removed_count("alice"), 2);
  assert_int_equal(removed_at("alice", EP1), 0);
  assert_int_equal(removed_at("alice", EP2), NOW + 1);

  feat_max_registrations = 0;           /* subscriptions not capped */
  for (i = 0; i < 70; i++) {
    snprintf(ep, sizeof(ep), "https://push.example/n%d", i);
    webpush(a, "UNREGISTER", ep, NULL);
  }
  assert_int_equal(webpush_store_removed_count("alice"), 64);

  /* No lifetime: nothing ages out, however old. */
  CurrentTime = NOW + 400 * DAY;
  feat_expire = 0;
  maintenance();
  assert_int_equal(webpush_store_removed_count("alice"), 64);

  /* A lifetime: the marker of NOW + 2 goes at NOW + 2 + lifetime. */
  feat_expire = 1000;
  CurrentTime = NOW + 2 + 999;
  maintenance();
  assert_int_equal(webpush_store_removed_count("alice"), 64);
  CurrentTime = NOW + 2 + 1000;
  maintenance();
  assert_int_equal(webpush_store_removed_count("alice"), 0);
  assert_int_equal(nsent, 0);
}

/* ====================================================================
 * The maintenance pass
 * ==================================================================== */

/** With a lifetime set, the pass removes each record not re-armed within
 * it; a younger one and one that carries no arming time stay.  It removes
 * this server's copy and tells no peer: each server ages its own copy by
 * its own clock, so one server's clock stepping forward costs that server
 * its copies and nobody else theirs. */
static void the_sweep_removes_what_was_not_re_armed(void **state)
{
  (void)state;

  feat_expire = 1000;
  have("alice", EP1, NOW - 1000);
  have("alice", EP2, NOW - 999);
  have("bob", EP1, 0);

  maintenance();
  assert_false(holds("alice", EP1));
  assert_true(holds("alice", EP2));
  assert_true(holds("bob", EP1));
  assert_int_equal(nsent, 0);
}

/** A peer's record that is already expired by this server's clock and
 * lifetime is not taken, so a burst cannot bring back what the sweep
 * removed; it is still relayed, for a server behind this one judges it by
 * its own.  One second younger, or with no lifetime set here, it is
 * taken. */
static void an_expired_record_from_a_peer_is_not_taken(void **state)
{
  char line[LINE];
  (void)state;

  feat_expire = 1000;
  have("alice", EP1, NOW - 1000);
  maintenance();
  assert_false(holds("alice", EP1));

  snprintf(line, sizeof(line), "B alice " EP1 " PPPP AAAA %lld " KEYID, NOW - 1000);
  wp(peer1, line);
  assert_false(holds("alice", EP1));
  assert_int_equal(sent_count_to(peer2), 1);
  assert_int_equal(sent_count_to(peer1), 0);
  assert_int_equal(wp_refused.expired, 1);

  snprintf(line, sizeof(line), "R alice " EP1 " PPPP AAAA %lld " KEYID, NOW - 1000);
  wp(peer1, line);
  assert_false(holds("alice", EP1));
  assert_int_equal(wp_refused.expired, 2);

  snprintf(line, sizeof(line), "B alice " EP1 " PPPP AAAA %lld " KEYID, NOW - 999);
  wp(peer1, line);
  assert_true(holds("alice", EP1));

  /* A row that carries no arming time is of unknown age, not expired:
   * taken, and kept as unknown. */
  wp(peer1, "B alice " EP2 " PPPP AAAA 0 " KEYID);
  assert_string_equal(record_of("alice", EP2), EP2 "|PPPP|AAAA|0|" KEYID);

  feat_expire = 0;
  wp(peer1, "B bob " EP1 " PPPP AAAA 1000 " KEYID);
  assert_true(holds("bob", EP1));
  assert_int_equal(wp_refused.expired, 2);
}

/** With no lifetime (0) the pass removes nothing, however old. */
static void no_lifetime_no_sweep(void **state)
{
  (void)state;

  feat_expire = 0;
  have("alice", EP1, 1000);
  maintenance();
  assert_true(holds("alice", EP1));
  assert_int_equal(nsent, 0);
}

/* ====================================================================
 * webpush_forget_account()
 * ==================================================================== */

/** Every subscription of the account goes, here and (one WP U each) on
 * the peers; another account's stay. */
static void forgetting_an_account(void **state)
{
  (void)state;

  have("alice", EP1, NOW - 10);
  have("alice", EP2, NOW - 10);
  have("bob", EP1, NOW - 10);

  forget();
  assert_int_equal(webpush_forget_account("alice"), 0);
  assert_false(holds("alice", EP1));
  assert_false(holds("alice", EP2));
  assert_true(holds("bob", EP1));
  assert_int_equal(webpush_store_count("alice"), 0);
  assert_int_equal(sent_count_to(peer1), 2);
  assert_int_equal(sent_count_to(legacy), 0);

  assert_int_equal(webpush_forget_account(""), -1);
  assert_int_equal(webpush_forget_account(NULL), -1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(needs_the_capability_and_a_subcommand, setup, teardown),
    cmocka_unit_test_setup_teardown(register_stores_tells_the_peers_and_echoes, setup, teardown),
    cmocka_unit_test_setup_teardown(register_refusals, setup, teardown),
    cmocka_unit_test_setup_teardown(unregister_by_endpoint, setup, teardown),
    cmocka_unit_test_setup_teardown(list_shows_the_callers_subscriptions, setup, teardown),
    cmocka_unit_test_setup_teardown(unregister_by_id_and_all, setup, teardown),
    cmocka_unit_test_setup_teardown(the_extensions_need_their_capability, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_error_is_not_a_short_list, setup, teardown),
    cmocka_unit_test_setup_teardown(unregister_all_sends_only_what_it_removed, setup, teardown),
    cmocka_unit_test_setup_teardown(every_line_is_part_of_the_answer, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_registration_is_stored_and_relayed, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_record_with_a_separator_is_dropped, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_endpoint_is_checked_like_a_clients, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_arming_time_is_bounded, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_copy_never_re_arms_backwards, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_removal_is_applied_and_relayed, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unregister_leaves_a_marker_and_sends_its_time, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unregister_of_what_cannot_be_stored_is_not_sent, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unregister_of_what_register_refuses_leaves_no_marker, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stored_record_is_removable_whatever_its_bytes, setup, teardown),
    cmocka_unit_test_setup_teardown(a_removed_subscription_does_not_come_back, setup, teardown),
    cmocka_unit_test_setup_teardown(a_copy_of_unknown_age_is_never_newer_than_a_removal, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peers_removal_carries_its_time, setup, teardown),
    cmocka_unit_test_setup_teardown(an_older_servers_removal_and_registration, setup, teardown),
    cmocka_unit_test_setup_teardown(a_register_after_a_removal_is_newer_than_it, setup, teardown),
    cmocka_unit_test_setup_teardown(the_push_services_gone_is_a_removal_too, setup, teardown),
    cmocka_unit_test_setup_teardown(a_removal_that_is_not_written_is_logged, setup, teardown),
    cmocka_unit_test_setup_teardown(markers_are_bounded_and_age_out, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_removes_what_was_not_re_armed, setup, teardown),
    cmocka_unit_test_setup_teardown(an_expired_record_from_a_peer_is_not_taken, setup, teardown),
    cmocka_unit_test_setup_teardown(no_lifetime_no_sweep, setup, teardown),
    cmocka_unit_test_setup_teardown(forgetting_an_account, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
