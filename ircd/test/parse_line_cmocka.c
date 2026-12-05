/*
 * parse_line_cmocka.c - a line that ends after its tags or its source
 * prefix is parsed from its own bytes only, never from what is left in
 * the buffer after its terminator
 *
 * A connection's input buffer is reused line after line: a line is copied
 * in from offset 0 and NUL-terminated, and whatever a longer earlier line
 * left after that NUL is still there.  parse_server() stepped over the NUL
 * in three places:
 *
 *  - a line of tags, a space and nothing else ("@x ", which also covers
 *    the S2S compact form "@A<time><msgid> ") reached the numeric-prefix
 *    code with the cursor on the NUL; that reported "Missing Prefix" and
 *    then advanced past the NUL, so the earlier line's tail was parsed as
 *    this line's command -- and run, with the link as its source;
 *  - an unknown source prefix with nothing after it read ch[1] (the "SQ"
 *    test) when ch[0] was the NUL, and ch[2] (the "KILL" test) when ch[1]
 *    was;
 *  - a one-character numeric prefix at the end of the line read ch[2].
 *
 * parse_client() is checked for the same edge cases: its tag and prefix
 * skips stop at the NUL.
 *
 * This includes the real parse.c, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps parse_server(),
 * parse_client() and what they call, and nothing else of parse.c (not the
 * message table and its handlers): only those need the ircd around them
 * here.  Each case runs the line twice over: alone in a zeroed buffer
 * (the reference), and after a previous line laid out so that a parser
 * reading past the terminator would run it, plus single-byte fillers that
 * steer the ch[1]/ch[2] tests.  The outcome must be the reference one
 * every time -- and the reference outcome is checked against the expected
 * one.  Each line is also parsed from an exact-size heap block, so a read
 * past the terminator is an out-of-bounds read under valgrind or ASan.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

/* parse.c's own comments name a vendor tag namespace with a trailing
 * slash-star, which -Wall's -Wcomment reports; it is parse.c's, not ours. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#include "../parse.c"
#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* The ircd around parse_server() and parse_client()                   */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;
static struct ServerStatistics server_stats;
struct ServerStatistics *ServerStats = &server_stats;

static struct Connection me_con, leaf_con, user_con;
static struct Client leaf;       /* leafa.test, numeric AC, our link */
static struct Client user;       /* a registered local client */
static struct User user_user;

/** What one parse did, beyond its return value. */
static struct {
  int handler_calls;       /* a command handler ran */
  char handler_cmd[16];    /* which (token) */
  char handler_par1[64];   /* its first parameter */
  int violations;          /* protocol_violation() */
  int numerics;            /* send_reply() */
  int last_numeric;
  int do_numeric;          /* do_numeric() */
  int kills;               /* sendcmdto_one() (the unknown-numeric KILL) */
  char label[64];          /* the label the PING handler saw */
  char batch_tag[128];     /* the batch= tag the PING handler saw */
  int concat;              /* and draft/multiline-concat */
  int ml_fails;            /* multiline_fail_batch() */
  int md_fails;            /* metadata_batch_fail() of the open batch */
  char md_code[48];        /* and its code */
  int auth_too_long;       /* authenticate_too_long() */
  char reply_label[64];    /* the label the last send_reply() went under */
  int charges;             /* fakelag_charge_client() calls */
  int charged_lag;         /* the lag the last of them was asked for */
  int acks;                /* send_labeled_ack() calls that sent an ACK */
  char ack_label[64];      /* the label the last ACK went under */
  int dead_asks;           /* multiline_dead_line() calls */
  char dead_cmd[16];       /* its command */
  char dead_params[64];    /* its parameters */
  char dead_tag[64];       /* the batch= tag read from the line by then */
  int ml_foreign;          /* multiline_foreign_line() with a batch open */
  int handler_ends;        /* a BATCH or CAP handler ended the batch itself */
  int handler_saw_open;    /* the open batch was still open when the handler ran */
} seen;

static void record_handler(const char *cmd, int parc, char *parv[])
{
  if (cli_ml_batch_id(&user)[0] || metadata_batch_ref(&user)[0])
    seen.handler_saw_open++;
  seen.handler_calls++;
  snprintf(seen.handler_cmd, sizeof(seen.handler_cmd), "%s", cmd);
  snprintf(seen.handler_par1, sizeof(seen.handler_par1), "%s",
           parc > 1 && parv[1] ? parv[1] : "");
}

static int h_ping(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)sptr;
  snprintf(seen.label, sizeof(seen.label), "%s",
           IsServer(cptr) ? "" : cli_label(cptr));
  snprintf(seen.batch_tag, sizeof(seen.batch_tag), "%s",
           IsServer(cptr) ? "" : cli_msg_batch_tag(cptr));
  seen.concat = IsServer(cptr) ? 0 : cli_msg_concat(cptr);
  record_handler("PING", parc, parv);
  return 0;
}

static int h_kick(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr;
  record_handler("KICK", parc, parv);
  return 0;
}

static int h_squit(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr;
  record_handler("SQUIT", parc, parv);
  return 0;
}

static int h_kill(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr;
  record_handler("KILL", parc, parv);
  return 0;
}

static int h_nick(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr;
  record_handler("NICK", parc, parv);
  return 0;
}

static int h_privmsg(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr;
  record_handler("PRIVMSG", parc, parv);
  return 0;
}

static int h_metadata(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr;
  record_handler("METADATA", parc, parv);
  return 0;
}

/* What the BATCH and CAP handlers do to an open client batch, as m_batch()
 * and m_cap() may: nothing (a refused opening, CAP LIST), end it themselves
 * (a "replaced" FAIL, a capability dropped: test_handler_ends), or end it
 * and open another (test_handler_opens: a replacing opening, given this
 * reference -- the same one, perhaps). */
static int test_handler_ends;
static char test_handler_opens[65];
static char test_md_ref[65];

static int h_batch_or_cap(struct Client *cptr, const char *cmd, int parc,
                          char *parv[])
{
  record_handler(cmd, parc, parv);
  if (test_handler_ends || test_handler_opens[0]) {
    seen.handler_ends++;
    cli_ml_batch_id(cptr)[0] = '\0';
    test_md_ref[0] = '\0';
  }
  if (test_handler_opens[0]) {
    strcpy(cli_ml_batch_id(cptr), test_handler_opens);
    cli_batch_opened(cptr)++;
  }
  return 0;
}

static int h_batch(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)sptr;
  return h_batch_or_cap(cptr, "BATCH", parc, parv);
}

static int h_cap(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)sptr;
  return h_batch_or_cap(cptr, "CAP", parc, parv);
}

#define ALL_HANDLERS(h) { h, h, h, h, h }   /* LAST_HANDLER_TYPE */
static struct Message test_msgs[] = {
  { "PING", "G", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_ping), NULL },
  { "KICK", "K", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_kick), NULL },
  { "SQUIT", "SQ", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_squit), NULL },
  { "KILL", "D", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_kill), NULL },
  { "NICK", "N", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_nick), NULL },
  { "PRIVMSG", "P", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_privmsg), NULL },
  { "BATCH", "BT", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_batch), NULL },
  { "CAP", "CAP", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_cap), NULL },
  { "BOUNCER_TRANSFER", "BX", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_privmsg), NULL },
  { "METADATA", "MD", 0, MAXPARA, 0, 0, NULL, ALL_HANDLERS(h_metadata), NULL },
};

/* parse_client() compares the handler with these two. */
int m_ping(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr; (void)parc; (void)parv;
  return 0;
}

int m_ignore(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  (void)cptr; (void)sptr; (void)parc; (void)parv;
  return 0;
}

/* Quiet: parse_*() log every line they parse. */
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
}

void *DoMalloc(size_t len, const char *type, const char *file, int line)
{
  void *p = malloc(len);

  (void)type; (void)file; (void)line;
  assert_non_null(p);
  return p;
}

void *DoMallocZero(size_t len, const char *type, const char *file, int line)
{
  void *p = calloc(1, len);

  (void)type; (void)file; (void)line;
  assert_non_null(p);
  return p;
}

const char *get_client_name(const struct Client *sptr, int showip)
{
  (void)showip;
  return cli_name(sptr);
}

/* FindClient() is a macro over this. */
struct Client *hSeekClient(const char *name, int TMask)
{
  (void)TMask;
  if (!strcmp(name, "leafa.test"))
    return &leaf;
  if (!strcmp(name, "hub.test"))
    return &me;
  return NULL;
}

/* A server numeric, or a user numnick's server part (its first two). */
struct Client *FindNServer(const char *numeric)
{
  return strncmp(numeric, "AC", 2) ? NULL : &leaf;
}

struct Client *findNUser(const char *yxx)
{
  (void)yxx;
  return NULL;
}

int protocol_violation(struct Client *cptr, const char *pattern, ...)
{
  (void)cptr; (void)pattern;
  seen.violations++;
  return 0;
}

int send_reply(struct Client *to, int reply, ...)
{
  seen.numerics++;
  seen.last_numeric = reply;
  snprintf(seen.reply_label, sizeof(seen.reply_label), "%s",
           IsServer(to) ? "" : cli_label(to));
  return 0;
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)to; (void)pattern;
  seen.kills++;
}

int do_numeric(int numeric, int nnn, struct Client *cptr, struct Client *sptr,
               int parc, char *parv[])
{
  (void)numeric; (void)nnn; (void)cptr; (void)sptr; (void)parc; (void)parv;
  seen.do_numeric++;
  return 0;
}

int feature_bool(enum Feature feat)
{
  return feat == FEAT_CAP_labeled_response;
}

int feature_int(enum Feature feat)
{
  return feat == FEAT_MULTILINE_MAX_LINES ? 100
       : feat == FEAT_METADATA_BATCH_MAX_LINES ? 50 : 0;
}

/* S2S compact tags: the HLC receive. */
uint64_t base64toint_64(const char *str)
{
  (void)str;
  return 0;
}

unsigned int base64toint(const char *str)
{
  (void)str;
  return 0;
}

uint64_t hlc_max_forward_ms(void)
{
  return 0;
}

int hlc_global_receive(const struct HLC *remote, uint64_t max_forward_ms,
                       uint64_t *ahead)
{
  (void)remote; (void)max_forward_ms; (void)ahead;
  return 0;
}

const struct HLC *hlc_global(void)
{
  static struct HLC h;
  return &h;
}

void sendto_opmask_butone_ratelimited(struct Client *one, unsigned int mask,
                                      time_t *rate, const char *pattern, ...)
{
  (void)one; (void)mask; (void)rate; (void)pattern;
}

int bounce_hold_mark_valid(char mark)
{
  return mark == 'h' || mark == 'p' || mark == 'n';
}

/* parse_client() */
void fwd_label_close_draining(struct Client *cptr)
{
  (void)cptr;
}

int is_client_tag_denied(const char *tag, size_t len)
{
  (void)tag; (void)len;
  return 0;
}

int is_reserved_vendor_tag(const char *tag, size_t len)
{
  (void)tag; (void)len;
  return 0;
}

struct Shun *shun_lookup(struct Client *cptr, unsigned int flags)
{
  (void)cptr; (void)flags;
  return NULL;
}

int get_lag_min(struct Client *cptr)
{
  (void)cptr;
  return -1;
}

static int test_lagfactor;         /* 0: no fake lag (the default) */

int get_lag_factor(struct Client *cptr)
{
  (void)cptr;
  return test_lagfactor;
}

/* The fake-lag pool (fakelag.c) is not linked: its charge is the credit's
 * alone, as with FAKELAG_POOL off. */
int fakelag_charge_client(struct Client *cptr, const char *cmd, int lag)
{
  (void)cmd;
  seen.charges++;
  seen.charged_lag = lag;
  return fakelag_charge(&cli_lagcredit(cptr), lag);
}

int authenticate_too_long(struct Client *cptr)
{
  (void)cptr;
  seen.auth_too_long++;
  return 0;
}

void multiline_fail_batch(struct Client *cptr)
{
  (void)cptr;
  seen.ml_fails++;
}

/* m_batch.c's: the open multiline batch fails for a line that is not part
 * of it (its FAIL, label and charge: ml_discard_cmocka); here it ends. */
void multiline_foreign_line(struct Client *cptr)
{
  if (!cli_ml_batch_id(cptr)[0])
    return;
  seen.ml_foreign++;
  cli_ml_batch_id(cptr)[0] = '\0';
}

/* m_metadata.c's open metadata batch: its reference is the test's
 * (test_md_ref, above). */
const char *metadata_batch_ref(struct Client *cptr)
{
  (void)cptr;
  return test_md_ref;
}

void metadata_batch_fail(struct Client *sptr, const char *ref,
                         const char *code, const char *context,
                         const char *description)
{
  (void)sptr; (void)context; (void)description;
  assert_null(ref);       /* parse.c fails only an open batch */
  seen.md_fails++;
  snprintf(seen.md_code, sizeof(seen.md_code), "%s", code);
  test_md_ref[0] = '\0';  /* the batch is gone */
}

void batch_end_line(struct Client *cptr)
{
  (void)cptr;
}

void labeled_batch_end(struct Client *cptr)
{
  (void)cptr;
}

/* send.c's: an ACK goes out for a label not yet answered (labeled-response
 * in use is the parser's test, client_take_label()). */
void send_labeled_ack(struct Client *cptr)
{
  if (cli_label(cptr)[0] && !cli_label_responded(cptr)) {
    seen.acks++;
    snprintf(seen.ack_label, sizeof(seen.ack_label), "%s", cli_label(cptr));
    cli_label_responded(cptr) = 1;
  }
}

/* m_batch.c's dead-line rule and the meter's settings: the rule itself is
 * ml_discard_cmocka's; here the parser's handling of its answer. */
static int test_dead;              /* what multiline_dead_line() answers */
static int test_tail;              /* what multiline_tail_live() answers */
static int test_window;            /* MULTILINE_METER_WINDOW */
static int test_md_dead;           /* what metadata_dead_line() answers */
static int test_md_tail;           /* what metadata_tail_live() answers */
static int test_md_window;         /* METADATA_BATCH_METER_WINDOW */

int multiline_dead_line(struct Client *cptr, const char *cmd,
                        const char *params)
{
  seen.dead_asks++;
  snprintf(seen.dead_cmd, sizeof(seen.dead_cmd), "%s", cmd);
  snprintf(seen.dead_params, sizeof(seen.dead_params), "%s",
           params ? params : "");
  snprintf(seen.dead_tag, sizeof(seen.dead_tag), "%.*s",
           (int)sizeof(seen.dead_tag) - 1, cli_msg_batch_tag(cptr));
  return test_dead;
}

int multiline_tail_live(struct Client *cptr)
{
  (void)cptr;
  return test_tail;
}

/* m_metadata.c's dead-line rule (its own cases: md_batch_fail_cmocka):
 * here the parser's handling of its answer, asked only when multiline's
 * rule said no. */
static struct {
  int asks;
  char cmd[16];
  char params[64];
  char tag[64];
} md_dead_seen;

int metadata_dead_line(struct Client *cptr, const char *cmd,
                       const char *params)
{
  md_dead_seen.asks++;
  snprintf(md_dead_seen.cmd, sizeof(md_dead_seen.cmd), "%s", cmd);
  snprintf(md_dead_seen.params, sizeof(md_dead_seen.params), "%s",
           params ? params : "");
  snprintf(md_dead_seen.tag, sizeof(md_dead_seen.tag), "%.*s",
           (int)sizeof(md_dead_seen.tag) - 1, cli_msg_batch_tag(cptr));
  return test_md_dead;
}

int metadata_tail_live(struct Client *cptr)
{
  (void)cptr;
  return test_md_tail;
}

/* m_batch.c's before-connect window: a metadata batch open before
 * registration counts only inside it. */
static int test_prereg_window;

int md_batch_prereg_window(struct Client *sptr)
{
  (void)sptr;
  return test_prereg_window;
}

int batch_meter_window(enum BatchMeterKind kind)
{
  return kind == BATCH_METER_MULTILINE ? test_window
       : kind == BATCH_METER_METADATA ? test_md_window : 0;
}

int batch_meter_clamp_for(struct Client *cptr, enum BatchMeterKind kind)
{
  (void)cptr; (void)kind;
  return 1000;
}

void bounce_record_activity(struct Client *cptr)
{
  (void)cptr;
}

/* ------------------------------------------------------------------ */
/* Fixture                                                             */
/* ------------------------------------------------------------------ */

static int group_setup(void **state)
{
  size_t i;

  (void)state;
  memset(&msg_tree, 0, sizeof(msg_tree));
  memset(&tok_tree, 0, sizeof(tok_tree));
  for (i = 0; i < sizeof(test_msgs) / sizeof(test_msgs[0]); i++) {
    add_msg_element(&msg_tree, &test_msgs[i], test_msgs[i].cmd);
    add_msg_element(&tok_tree, &test_msgs[i], test_msgs[i].tok);
  }

  cli_connect(&me) = &me_con;    /* cli_from() is the Connection's */
  ircd_strncpy(cli_name(&me), "hub.test", sizeof(cli_name(&me)));
  cli_from(&me) = &me;
  cli_status(&me) = STAT_ME;

  cli_connect(&leaf) = &leaf_con;
  ircd_strncpy(cli_name(&leaf), "leafa.test", sizeof(cli_name(&leaf)));
  cli_from(&leaf) = &leaf;
  cli_status(&leaf) = STAT_SERVER;
  con_handler(&leaf_con) = SERVER_HANDLER;

  cli_connect(&user) = &user_con;
  ircd_strncpy(cli_name(&user), "tagger", sizeof(cli_name(&user)));
  cli_from(&user) = &user;
  cli_status(&user) = STAT_USER;
  cli_user(&user) = &user_user;
  con_handler(&user_con) = CLIENT_HANDLER;
  CapSet(cli_active(&user), CAP_MSGTAGS);
  return 0;
}

/** Everything a parse is judged by. */
struct outcome {
  int ret;
  int handler_calls;
  char handler_cmd[16];
  char handler_par1[64];
  int violations;
  int numerics, last_numeric;
  int do_numeric;
  int kills;
  unsigned int empt, unpf, unco, wrdi, ref;
};

typedef int (*parse_fn)(struct Client *, char *, char *);

static void run(parse_fn fn, struct Client *cptr, char *buf, size_t len,
                struct outcome *o)
{
  struct ServerStatistics before = server_stats;

  memset(&seen, 0, sizeof(seen));
  o->ret = fn(cptr, buf, buf + len);
  o->handler_calls = seen.handler_calls;
  memcpy(o->handler_cmd, seen.handler_cmd, sizeof(o->handler_cmd));
  memcpy(o->handler_par1, seen.handler_par1, sizeof(o->handler_par1));
  o->violations = seen.violations;
  o->numerics = seen.numerics;
  o->last_numeric = seen.last_numeric;
  o->do_numeric = seen.do_numeric;
  o->kills = seen.kills;
  o->empt = server_stats.is_empt - before.is_empt;
  o->unpf = server_stats.is_unpf - before.is_unpf;
  o->unco = server_stats.is_unco - before.is_unco;
  o->wrdi = server_stats.is_wrdi - before.is_wrdi;
  o->ref = server_stats.is_ref - before.is_ref;
}

static void assert_same(const char *line, const char *how,
                        const struct outcome *want, const struct outcome *got)
{
  if (want->ret != got->ret || want->handler_calls != got->handler_calls
      || strcmp(want->handler_cmd, got->handler_cmd)
      || strcmp(want->handler_par1, got->handler_par1)
      || want->violations != got->violations || want->numerics != got->numerics
      || want->last_numeric != got->last_numeric
      || want->do_numeric != got->do_numeric || want->kills != got->kills
      || want->empt != got->empt || want->unpf != got->unpf
      || want->unco != got->unco || want->wrdi != got->wrdi
      || want->ref != got->ref)
    fail_msg("\"%s\" %s: ret %d/%d, handler %d %s(%s)/%d %s(%s), violations %d/%d, "
             "numerics %d/%d, kills %d/%d, empty %u/%u, unknown prefix %u/%u, "
             "unknown command %u/%u, wrong direction %u/%u (reference/this run)",
             line, how, want->ret, got->ret,
             want->handler_calls, want->handler_cmd, want->handler_par1,
             got->handler_calls, got->handler_cmd, got->handler_par1,
             want->violations, got->violations, want->numerics, got->numerics,
             want->kills, got->kills, want->empt, got->empt, want->unpf, got->unpf,
             want->unco, got->unco, want->wrdi, got->wrdi);
}

#define BUFLEN 256

/** Parse \a line every way: alone (the reference), after previous lines
 * and fillers that a parser reading past the terminator would act on, and
 * from an exact-size heap block.  Every run must match the reference.
 * @return The reference outcome, for the case to check. */
static struct outcome parse_every_way(parse_fn fn, struct Client *cptr,
                                      const char *line)
{
  static const char fillers[] = { ' ', 'Q', 'L', 'N', 'I', ':', '@', 'G' };
  struct outcome ref, o;
  char buf[BUFLEN], prev[BUFLEN];
  size_t len = strlen(line), i;
  char *exact;

  assert_true(len + 40 < BUFLEN);

  /* the reference: nothing after the terminator */
  memset(buf, 0, sizeof(buf));
  memcpy(buf, line, len);
  run(fn, cptr, buf, len, &ref);

  /* an exact-size block: a read past the NUL is out of bounds */
  exact = malloc(len + 1);
  assert_non_null(exact);
  memcpy(exact, line, len + 1);
  run(fn, cptr, exact, len, &o);
  free(exact);
  assert_same(line, "from an exact-size block", &ref, &o);

  /* a previous line whose tail is a command: an unknown word long enough
   * to cover this line and its NUL, then the command (a PING from the
   * link, or from the client) */
  snprintf(prev, sizeof(prev), "%.*s G :stale PING :stale", (int)(len + 3),
           "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
           "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
           "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
  memset(buf, 0, sizeof(buf));
  memcpy(buf, prev, strlen(prev));
  memcpy(buf, line, len);
  buf[len] = '\0';
  run(fn, cptr, buf, len, &o);
  assert_same(line, "after a previous line", &ref, &o);

  /* the same, with the command right after the terminator */
  memset(buf, 0, sizeof(buf));
  snprintf(buf + len + 1, sizeof(buf) - len - 1, "G :stale");
  memcpy(buf, line, len);
  run(fn, cptr, buf, len, &o);
  assert_same(line, "with G after the terminator", &ref, &o);

  /* single bytes the SQUIT / KILL / nick-change tests look at */
  for (i = 0; i < sizeof(fillers); i++) {
    char how[40];

    memset(buf, fillers[i], sizeof(buf));
    memcpy(buf, line, len);
    buf[len] = '\0';
    run(fn, cptr, buf, len, &o);
    snprintf(how, sizeof(how), "with '%c' after the terminator", fillers[i]);
    assert_same(line, how, &ref, &o);
  }

  return ref;
}

static void expect_empty(const char *line, const struct outcome *o)
{
  if (o->ret != -1 || o->handler_calls || o->empt != 1 || o->violations
      || o->numerics || o->kills || o->unpf || o->unco)
    fail_msg("\"%s\": want an empty line (-1, empty 1, nothing run or sent); "
             "got ret %d, handler %d %s, empty %u, unknown prefix %u, "
             "unknown command %u, violations %d, numerics %d, kills %d",
             line, o->ret, o->handler_calls, o->handler_cmd, o->empt, o->unpf,
             o->unco, o->violations, o->numerics, o->kills);
}

static void expect_unknown_prefix(const char *line, const struct outcome *o)
{
  if (o->ret != 0 || o->handler_calls || o->empt || o->unpf != 1
      || o->violations || o->numerics || o->kills)
    fail_msg("\"%s\": want a dropped unknown prefix (0, unknown prefix 1, "
             "nothing run or sent); got ret %d, handler %d %s, empty %u, "
             "unknown prefix %u, violations %d, numerics %d, kills %d",
             line, o->ret, o->handler_calls, o->handler_cmd, o->empt, o->unpf,
             o->violations, o->numerics, o->kills);
}

static void expect_handler(const char *line, const struct outcome *o,
                           const char *cmd, const char *par1)
{
  if (o->handler_calls != 1 || strcmp(o->handler_cmd, cmd)
      || strcmp(o->handler_par1, par1) || o->violations || o->empt)
    fail_msg("\"%s\": want %s(%s); got handler %d %s(%s), ret %d, empty %u, "
             "violations %d", line, cmd, par1, o->handler_calls,
             o->handler_cmd, o->handler_par1, o->ret, o->empt, o->violations);
}

/* ------------------------------------------------------------------ */
/* parse_server()                                                      */
/* ------------------------------------------------------------------ */

#define COMPACT "@A" "BBBBBBB" "AAAAAAAAAAAAAA"   /* version A, 1+7+14 */

/* Tags, then nothing: an empty line.  It used to report "Missing Prefix"
 * and run the previous line's tail. */
static void server_tags_then_nothing_is_an_empty_line(void **state)
{
  static const char *const lines[] = {
    "@x ", "@x   ", "@ ", "@+tag=value ", "@label=a;+b=c ",
    COMPACT " ", COMPACT "   ", COMPACT ",Sabc,Hh ", COMPACT ",Cfoo=bar ",
    "@A ",
  };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
    struct outcome o = parse_every_way(parse_server, &leaf, lines[i]);
    expect_empty(lines[i], &o);
  }
}

/* A source prefix and nothing after it. */
static void server_prefix_then_nothing(void **state)
{
  static const char *const empty[] = {
    "AC ", "AC   ", ":leafa.test ", "@x :leafa.test ", "@x AC ",
    COMPACT " AC ", COMPACT " :leafa.test ",
  };
  static const char *const unknown[] = {
    /* the prefix names nobody: dropped, whatever the bytes after it */
    ":nosuch.test ", "@x :nosuch.test ", "ZZZZZ ", "ZZZZZ", "AC", "A",
    "ZZZ", "@x", "@", COMPACT, "@x ZZZZZ ",
  };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(empty) / sizeof(empty[0]); i++) {
    struct outcome o = parse_every_way(parse_server, &leaf, empty[i]);
    expect_empty(empty[i], &o);
  }
  for (i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
    struct outcome o = parse_every_way(parse_server, &leaf, unknown[i]);
    expect_unknown_prefix(unknown[i], &o);
  }
}

/* A P9 prefix with no space after it, and a P9 prefix of another
 * direction. */
static void server_p9_prefix_edges(void **state)
{
  static const char *const lines[] = {
    ":leafa.test", "@x :leafa.test", ":nosuch.test", "@x :nosuch.test", ":",
  };
  struct outcome o;
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
    o = parse_every_way(parse_server, &leaf, lines[i]);
    if (o.ret != -1 || o.handler_calls || o.empt || o.unpf || o.violations)
      fail_msg("\"%s\": want -1 and nothing else; got ret %d, handler %d, "
               "empty %u, unknown prefix %u", lines[i], o.ret,
               o.handler_calls, o.empt, o.unpf);
  }
  o = parse_every_way(parse_server, &leaf, ":hub.test ");
  assert_int_equal(o.ret, 0);
  assert_int_equal(o.wrdi, 1);
  assert_int_equal(o.handler_calls, 0);
}

/* An unknown prefix lets SQUIT and KILL through (they travel against a
 * split), and asks for a KILL of an unknown nick-change source -- but only
 * for a command that is on the line. */
static void server_unknown_prefix_exceptions_read_only_the_line(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf, "ZZZZZ K");
  expect_unknown_prefix("ZZZZZ K", &o);
  o = parse_every_way(parse_server, &leaf, "ZZZZZ KI");
  expect_unknown_prefix("ZZZZZ KI", &o);
  o = parse_every_way(parse_server, &leaf, "ZZZZZ S");
  expect_unknown_prefix("ZZZZZ S", &o);
  o = parse_every_way(parse_server, &leaf, ":nosuch.test S");
  expect_unknown_prefix(":nosuch.test S", &o);

  o = parse_every_way(parse_server, &leaf, "ZZZZZ SQ x 0 :gone");
  expect_handler("ZZZZZ SQ x 0 :gone", &o, "SQUIT", "x");
  o = parse_every_way(parse_server, &leaf, ":nosuch.test SQ x 0 :gone");
  expect_handler(":nosuch.test SQ x 0 :gone", &o, "SQUIT", "x");
  o = parse_every_way(parse_server, &leaf, "ZZZZZ D ABAAA :bye");
  expect_handler("ZZZZZ D ABAAA :bye", &o, "KILL", "ABAAA");
  o = parse_every_way(parse_server, &leaf, "ACZZZ N newnick 1");
  assert_int_equal(o.kills, 1);
  assert_int_equal(o.handler_calls, 0);
}

/* Lines with a command still parse as they did. */
static void server_ordinary_lines(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf, "AC G :hello");
  expect_handler("AC G :hello", &o, "PING", "hello");
  o = parse_every_way(parse_server, &leaf, "@x AC G :hello");
  expect_handler("@x AC G :hello", &o, "PING", "hello");
  o = parse_every_way(parse_server, &leaf, COMPACT ",Sabc AC G :hello");
  expect_handler(COMPACT ",Sabc AC G :hello", &o, "PING", "hello");
  o = parse_every_way(parse_server, &leaf, "@x   :leafa.test   PING   x");
  expect_handler("@x   :leafa.test   PING   x", &o, "PING", "x");
  o = parse_every_way(parse_server, &leaf, "AC G");
  expect_handler("AC G", &o, "PING", "");
  /* no prefix: reported, and the line is the link's own */
  o = parse_every_way(parse_server, &leaf, " G :x");
  assert_int_equal(o.violations, 1);
  /* a numeric reply */
  o = parse_every_way(parse_server, &leaf, "AC 401 ABAAA x :No such nick");
  assert_int_equal(o.do_numeric, 1);
}

/* A compact tag segment the parser does not know is skipped, and the
 * line and the segments after it are read as usual.  A new segment is
 * rolled out on exactly this: an older server ignores it.  (The same
 * lines -- ,F included -- were run against e81d12aa's parse.c, which
 * does not know ,F, with the same result for the line and its ,C.) */
static void server_unknown_segment_is_skipped(void **state)
{
  static const char *const lines[] = {
    COMPACT ",Qzz,Cfoo=bar AC G :hello",
    COMPACT ",Sabc,Qzz,Cfoo=bar AC G :hello",
    COMPACT ",FAAAAAAAAAAAAAB,Cfoo=bar AC G :hello",
    COMPACT ",Q,FAAAAAAAAAAAAAB,Cfoo=bar AC G :hello",
  };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
    struct outcome o = parse_every_way(parse_server, &leaf, lines[i]);
    expect_handler(lines[i], &o, "PING", "hello");
    assert_string_equal(cli_s2s_client_tags(&leaf), "foo=bar");
  }
}

/* The multiline fallback mark ,F<msgid>: kept for the line it came on,
 * gone with the next line; present but empty still marks the line. */
static void server_fallback_segment(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf, COMPACT ",FAAAAAAAAAAAAAB,Cfoo=bar AC G :hello");
  expect_handler("fallback mark", &o, "PING", "hello");
  assert_string_equal(cli_s2s_fallback(&leaf), "AAAAAAAAAAAAAB");
  o = parse_every_way(parse_server, &leaf, COMPACT ",Sabc,Hh,F,Cfoo=bar AC G :hello");
  assert_string_equal(cli_s2s_fallback(&leaf), "?");
  o = parse_every_way(parse_server, &leaf, COMPACT " AC G :hello");
  assert_string_equal(cli_s2s_fallback(&leaf), "");
  /* Too long for the buffer (>= 64 bytes): still a mark, "?". */
  o = parse_every_way(parse_server, &leaf, COMPACT
      ",F0123456789012345678901234567890123456789012345678901234567890123,Cfoo=bar AC G :hello");
  expect_handler("long fallback mark", &o, "PING", "hello");
  assert_string_equal(cli_s2s_fallback(&leaf), "?");
  assert_string_equal(cli_s2s_client_tags(&leaf), "foo=bar");
  /* Repeated: the last one counts. */
  o = parse_every_way(parse_server, &leaf, COMPACT ",FAAAAAAAAAAAAAB,FBBBBBBBBBBBBBC AC G :hello");
  assert_string_equal(cli_s2s_fallback(&leaf), "BBBBBBBBBBBBBC");
  /* Only a tag region's own segment sets it: inside ,C it is text. */
  o = parse_every_way(parse_server, &leaf, COMPACT ",C+x=a,FAAAAAAAAAAAAAB AC G :hello");
  assert_string_equal(cli_s2s_fallback(&leaf), "");
  assert_string_equal(cli_s2s_client_tags(&leaf), "+x=a,FAAAAAAAAAAAAAB");
}

/* The status-message PRIVMSG mark ,P (#226): no data; kept for the line
 * it came on, gone with the next; read in any position before ,C, with
 * every other segment intact; inside ,C it is text; with data it is not
 * this version's mark (a later extension) and is ignored. */
static void server_statusmsg_segment(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf, COMPACT ",P AC G :hello");
  expect_handler("mark", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 1);
  o = parse_every_way(parse_server, &leaf, COMPACT " AC G :hello");
  expect_handler("no mark", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);

  /* every segment, documented order */
  o = parse_every_way(parse_server, &leaf,
      COMPACT ",Sabc,Hp,M+ref1,FAAAAAAAAAAAAAB,P,Cfoo=bar AC G :hello");
  expect_handler("all segments", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 1);
  assert_string_equal(cli_s2s_sessid(&leaf), "abc");
  assert_int_equal(cli_s2s_held(&leaf), 'p');
  assert_string_equal(cli_s2s_ml(&leaf), "+ref1");
  assert_string_equal(cli_s2s_fallback(&leaf), "AAAAAAAAAAAAAB");
  assert_string_equal(cli_s2s_client_tags(&leaf), "foo=bar");

  /* first segment, and among unknown ones */
  o = parse_every_way(parse_server, &leaf, COMPACT ",P,Sabc,Cfoo=bar AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 1);
  assert_string_equal(cli_s2s_sessid(&leaf), "abc");
  assert_string_equal(cli_s2s_client_tags(&leaf), "foo=bar");
  o = parse_every_way(parse_server, &leaf, COMPACT ",Qzz,P,Q AC G :hello");
  expect_handler("among unknown", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 1);

  /* with data: not this version's mark */
  o = parse_every_way(parse_server, &leaf, COMPACT ",Pzz,Cfoo=bar AC G :hello");
  expect_handler("mark with data", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);
  assert_string_equal(cli_s2s_client_tags(&leaf), "foo=bar");

  /* inside ,C it is text */
  o = parse_every_way(parse_server, &leaf, COMPACT ",C+x=a,P AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);
  assert_string_equal(cli_s2s_client_tags(&leaf), "+x=a,P");
}

/* ,P<status>: one of @ % + names the status a PRIVMSG/NOTICE to a channel
 * is addressed to (a server that announced 'S'); kept for its line, gone
 * with the next; any other data, or more than one byte, is ignored. */
static void server_statusmsg_target_segment(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf, COMPACT ",P@ AC G :hello");
  expect_handler("@", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), '@');
  o = parse_every_way(parse_server, &leaf, COMPACT ",P%,C+x=a AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), '%');
  assert_string_equal(cli_s2s_client_tags(&leaf), "+x=a");
  o = parse_every_way(parse_server, &leaf,
      COMPACT ",Sabc,FAAAAAAAAAAAAAB,P+,Cfoo=bar AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), '+');
  assert_string_equal(cli_s2s_sessid(&leaf), "abc");
  assert_string_equal(cli_s2s_client_tags(&leaf), "foo=bar");
  o = parse_every_way(parse_server, &leaf, COMPACT " AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);

  /* not a status: ignored, never the bare mark */
  o = parse_every_way(parse_server, &leaf, COMPACT ",P# AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);
  o = parse_every_way(parse_server, &leaf, COMPACT ",P@@ AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);
  o = parse_every_way(parse_server, &leaf, COMPACT ",P@+ AC G :hello");
  assert_int_equal(cli_s2s_statusmsg(&leaf), 0);
}


/* A session echo line (BX E, #229) with a tag region: the region fills
 * the link's stash -- msgid and client tags (the time decode is stubbed
 * here) -- as for any token, and
 * the line is handled with its own parameters; the next line clears it. */
static void server_bx_line_fills_the_stash(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf,
      COMPACT ",C+draft/reply=x;+e=a,b AC BX E ABAAB ACAAA P bob AAAAAAAAAAAAAA :hi");
  expect_handler("BX E with a region", &o, "PRIVMSG", "E");
  assert_string_equal(cli_s2s_msgid(&leaf), "AAAAAAAAAAAAAA");
  assert_string_equal(cli_s2s_client_tags(&leaf), "+draft/reply=x;+e=a,b");
  o = parse_every_way(parse_server, &leaf, "AC BX E ABAAB ACAAA P bob AAAAAAAAAAAAAA :hi");
  expect_handler("BX E bare", &o, "PRIVMSG", "E");
  assert_string_equal(cli_s2s_msgid(&leaf), "");
  assert_string_equal(cli_s2s_client_tags(&leaf), "");
}

/* A client cannot set the status mark either. */
static void client_cannot_set_statusmsg_mark(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_client, &user, "@,P;+x=a,P PING :hello");
  expect_handler("client status mark", &o, "PING", "hello");
  assert_int_equal(cli_s2s_statusmsg(&user), 0);
}

/* A client cannot set the mark: client lines never fill the S2S stash. */
static void client_cannot_set_fallback_mark(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_client, &user, "@,FAAAAAAAAAAAAAB;+x=a,FAAAAAAAAAAAAAB PING :hello");
  expect_handler("client mark", &o, "PING", "hello");
  assert_string_equal(cli_s2s_fallback(&user), "");
}

/* Spaces only: no prefix (reported, as before), then an empty line. */
static void server_spaces_only(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_server, &leaf, "   ");
  assert_int_equal(o.ret, -1);
  assert_int_equal(o.violations, 1);
  assert_int_equal(o.empt, 1);
  assert_int_equal(o.handler_calls, 0);
  o = parse_every_way(parse_server, &leaf, " ");
  assert_int_equal(o.ret, -1);
  assert_int_equal(o.empt, 1);
  assert_int_equal(o.handler_calls, 0);
}

/* ------------------------------------------------------------------ */
/* parse_client()                                                      */
/* ------------------------------------------------------------------ */

static void client_tags_or_prefix_then_nothing_is_an_empty_line(void **state)
{
  static const char *const lines[] = {
    "@x ", "@x   ", "@ ", "@+typing=active ", "@label=abc ",
    "@x :pfx", "@x :pfx ", ":pfx", ":pfx ", ":", "   ", " ",
    "  @x ",
  };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
    struct outcome o = parse_every_way(parse_client, &user, lines[i]);
    expect_empty(lines[i], &o);
  }
}

/* "@x" with no space is a command word, not a tag section: unknown
 * command, 421 (as for any unknown command). */
static void client_tags_without_space_is_an_unknown_command(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_client, &user, "@x");
  assert_int_equal(o.ret, -1);
  assert_int_equal(o.handler_calls, 0);
  assert_int_equal(o.numerics, 1);
  assert_int_equal(o.last_numeric, ERR_UNKNOWNCOMMAND);
}

static void client_ordinary_lines(void **state)
{
  struct outcome o;

  (void)state;
  o = parse_every_way(parse_client, &user, "PING :hello");
  expect_handler("PING :hello", &o, "PING", "hello");
  o = parse_every_way(parse_client, &user, "@x PING :hello");
  expect_handler("@x PING :hello", &o, "PING", "hello");
  o = parse_every_way(parse_client, &user, "@x :pfx PING :hello");
  expect_handler("@x :pfx PING :hello", &o, "PING", "hello");
}

/* A line recv_clip() cut down (one byte past a cap) is answered with
 * ERR_INPUTTOOLONG and never reaches a handler; one at the cap runs. */
static void client_overlong_line_gets_417(void **state)
{
  static char buf[5000];

  (void)state;
  memcpy(buf, "PING :", 6);
  memset(buf + 6, 'x', 507);
  buf[513] = '\0';                      /* 513-byte body: over */
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + 513), -1);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);

  memcpy(buf, "PING :", 6);             /* 512: at the cap, runs */
  memset(buf + 6, 'x', 506);
  buf[512] = '\0';
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + 512), 0);
  assert_int_equal(seen.handler_calls, 1);

  buf[0] = '@';                         /* 4095-byte tag region: runs */
  memset(buf + 1, 'a', 4094);
  strcpy(buf + 4095, " PING :x");
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_int_equal(seen.handler_calls, 1);

  memcpy(buf, "@x PING :", 9);          /* tagged, 513-byte body: over */
  memset(buf + 9, 'y', 507);
  buf[516] = '\0';
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + 516), -1);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);

  buf[0] = '@';                         /* 4096-byte tag region: over */
  memset(buf + 1, 'a', 4095);
  strcpy(buf + 4096, " PING :x");
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_int_equal(seen.ml_fails, 0);   /* no batch open */
}

/* A cut line is charged fake lag like any line of its length, and fails
 * an open multiline batch. */
/* An overlong AUTHENTICATE is SASL's to answer (905, and the exchange
 * ends): no 417, whatever its case or tags.  A command that only starts
 * the same way is not one. */
static void client_overlong_authenticate_goes_to_sasl(void **state)
{
  static const char *const lead[] = {
    "AUTHENTICATE ", "authenticate ", "@label=a  AUTHENTICATE ",
  };
  static char buf[5000];
  size_t i, n;

  (void)state;
  for (i = 0; i < sizeof(lead) / sizeof(lead[0]); i++) {
    n = strlen(lead[i]);
    memcpy(buf, lead[i], n);
    memset(buf + n, 'x', 600);
    buf[n + 600] = '\0';
    memset(&seen, 0, sizeof(seen));
    assert_int_equal(parse_client(&user, buf, buf + n + 600), -1);
    assert_int_equal(seen.handler_calls, 0);
    assert_int_equal(seen.auth_too_long, 1);
    assert_int_equal(seen.numerics, 0);
  }

  memcpy(buf, "AUTHENTICATEX ", 14);
  memset(buf + 14, 'x', 600);
  buf[614] = '\0';
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + 614), -1);
  assert_int_equal(seen.auth_too_long, 0);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
}

static void client_overlong_line_is_charged_and_fails_batch(void **state)
{
  static char buf[600];
  time_t before;

  (void)state;
  memcpy(buf, "PING :", 6);
  memset(buf + 6, 'x', 507);
  buf[513] = '\0';
  test_lagfactor = 120;
  before = cli_since(&user);
  strcpy(cli_ml_batch_id(&user), "ref1");
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + 513), -1);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_int_equal(seen.ml_fails, 1);
  /* lagmin 2 (the stub's -1) + BUFSIZE / 120 = 6 seconds, the cost of a
   * full-body line: not more for the cut bytes. */
  assert_int_equal(cli_since(&user) - before, 2 + BUFSIZE / 120);
  cli_ml_batch_id(&user)[0] = '\0';
  cli_since(&user) = before;
  test_lagfactor = 0;
}

/* labeled-response: the label belongs to its line.  The handler sees it;
 * once parse_client() returns -- the line handled, or refused before a
 * handler -- it is gone, so nothing sent to the client afterwards (a
 * numeric relayed from a server, another client's event) can carry it. */
/** Give or take a capability the way CAP REQ does: the connection's own
 * set, then the active set the bouncer recomputes from it. */
static void user_cap(int cap, int on)
{
  if (on) {
    CapSet(cli_active_own(&user), cap);
    CapSet(cli_active(&user), cap);
  } else {
    CapClr(cli_active_own(&user), cap);
    CapClr(cli_active(&user), cap);
  }
}

/* A line cut in its body has its tag region whole: its 417 answers its
 * label (labeled-response in use).  One cut in its tags has no label read
 * -- the label may be the part cut -- and gets an unlabeled 417. */
static void client_overlong_line_417_label(void **state)
{
  static char buf[5000];
  size_t n;

  (void)state;
  user_cap(CAP_LABELEDRESP, 1);
  user_cap(CAP_BATCH, 1);

  strcpy(buf, "@a=1;label=Q1;b PING :");   /* body cut: labeled */
  n = strlen(buf);
  memset(buf + n, 'x', 507);
  buf[n + 507] = '\0';
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_string_equal(seen.reply_label, "Q1");
  assert_string_equal(cli_label(&user), "");   /* gone with its line */

  /* Two label= tags: the last wins, as on a line of legal length. */
  strcpy(buf, "@label=a;label=b PING :");
  n = strlen(buf);
  memset(buf + n, 'x', 507);
  buf[n + 507] = '\0';
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_string_equal(seen.reply_label, "b");
  strcpy(buf, "@label=a;label=b PING :x");
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.label, "b");

  strcpy(buf, "@label=Q2 PING :");         /* 4096-byte tags: unlabeled */
  n = strlen("@label=Q2");
  buf[n] = ';';
  memset(buf + n + 1, 'a', 4095 - n);
  strcpy(buf + 4096, " PING :x");
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_string_equal(seen.reply_label, "");

  user_cap(CAP_BATCH, 0);                  /* not in use: unlabeled */
  strcpy(buf, "@label=Q3 PING :");
  n = strlen(buf);
  memset(buf + n, 'x', 507);
  buf[n + 507] = '\0';
  memset(&seen, 0, sizeof(seen));
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_string_equal(seen.reply_label, "");

  user_cap(CAP_LABELEDRESP, 0);
}

static void client_label_ends_with_its_line(void **state)
{
  char buf[64];

  (void)state;
  user_cap(CAP_LABELEDRESP, 1);
  user_cap(CAP_BATCH, 1);

  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@label=L1 PING :hello");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.label, "L1");
  assert_string_equal(cli_label(&user), "");
  assert_int_equal(cli_label_responded(&user), 0);

  /* Refused before any handler (unknown command): gone too. */
  strcpy(buf, "@label=L2 NOSUCHCMD x");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_string_equal(cli_label(&user), "");

  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_BATCH, 0);
}

/* labeled-response depends on batch, which "MUST be negotiated to use"
 * it; the order of negotiation is not enforced.  Until batch is active
 * too the capability is a no-op: the label is not accepted, so nothing
 * is labelled.  It goes live when batch is added, in either order, and
 * inert again when batch is dropped. */
static void client_label_needs_batch(void **state)
{
  char buf[64];
  struct outcome o;

  (void)state;
  /* labeled-response + message-tags, no batch: the line runs, unlabelled */
  user_cap(CAP_LABELEDRESP, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@label=N1 PING :hello");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_int_equal(seen.handler_calls, 1);
  assert_string_equal(seen.label, "");

  /* batch added after labeled-response: live */
  user_cap(CAP_BATCH, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@label=N2 PING :hello");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.label, "N2");

  /* batch dropped: inert again */
  user_cap(CAP_BATCH, 0);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@label=N3 PING :hello");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.label, "");

  /* labeled-response alone (no message-tags, no batch, no server-time):
   * the client has shown tag-awareness, so its tagged line is parsed and
   * the command runs -- with the label ignored, as for a client with
   * message-tags and without labeled-response. */
  user_cap(CAP_MSGTAGS, 0);
  o = parse_every_way(parse_client, &user, "@label=N4 PING :hello");
  assert_int_equal(o.ret, 0);
  assert_int_equal(o.handler_calls, 1);
  assert_int_equal(o.ref, 0);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@label=N4 PING :hello");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.label, "");
  /* No tag capability at all: refused before any handler (the gate). */
  user_cap(CAP_LABELEDRESP, 0);
  o = parse_every_way(parse_client, &user, "@label=N4 PING :hello");
  assert_int_equal(o.ret, -1);
  assert_int_equal(o.handler_calls, 0);
  assert_int_equal(o.ref, 1);

  /* batch first, labeled-response second: live */
  user_cap(CAP_MSGTAGS, 1);
  user_cap(CAP_BATCH, 1);
  user_cap(CAP_LABELEDRESP, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@label=N5 PING :hello");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.label, "N5");

  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_BATCH, 0);
}

/* draft/multiline depends on batch the same way: until batch is active
 * too, a client's batch= and draft/multiline-concat tags are not read --
 * the line is the plain message a client without draft/multiline sends.
 * Live once both are active, in either order; inert again without batch. */
static void client_multiline_tags_need_batch(void **state)
{
  char buf[96];
  const char *line = "@batch=r1;draft/multiline-concat PING :hello";

  (void)state;
  user_cap(CAP_DRAFT_MULTILINE, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, line);
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_int_equal(seen.handler_calls, 1);
  assert_string_equal(seen.batch_tag, "");
  assert_int_equal(seen.concat, 0);

  user_cap(CAP_BATCH, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, line);
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.batch_tag, "r1");
  assert_int_equal(seen.concat, 1);

  user_cap(CAP_BATCH, 0);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, line);
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.batch_tag, "");
  assert_int_equal(seen.concat, 0);

  /* batch first, draft/multiline second: live */
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, line);
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.batch_tag, "");
  user_cap(CAP_DRAFT_MULTILINE, 1);
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, line);
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_string_equal(seen.batch_tag, "r1");
  assert_int_equal(seen.concat, 1);

  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
}

/* Inside an open multiline batch only the batch's own lines -- a PRIVMSG
 * or NOTICE tagged with its reference, and its untagged "BATCH -<ref>",
 * while draft/multiline is in use -- skip the per-line fake lag (the batch
 * is judged and charged by the meter at its close).  Any other line sent
 * meanwhile is charged as usual: an open batch is not a licence to flood;
 * and it is not part of the batch, which it fails (multiline_foreign_line();
 * the dead-line rule is answered "no" here, test_dead 0). */
static void client_batch_fakelag_only_its_own_lines(void **state)
{
  static const struct { const char *line; int charged, fails; } cases[] = {
    { "@batch=B1 PRIVMSG #c :in the batch", 0, 0 },
    { "@batch=B1;draft/multiline-concat PRIVMSG #c :more", 0, 0 },
    { "PRIVMSG #c :untagged, during the batch", 1, 1 },
    { "PRIVMSG elsewhere :untagged, another target", 1, 1 },
    { "@batch=B2 PRIVMSG #c :another reference", 1, 1 },
    { "@batch=B1 PING :tagged, but not a batch line", 1, 1 },
    { "PING :plain", 1, 1 },
    { "BATCH -B1", 0, 0 },         /* the batch's own end */
    { "@batch=B1 BATCH -B1", 1, 1 },  /* nested: a BATCH with a batch tag */
    { "BATCH -B2", 1, 1 },         /* another reference */
    { "BATCH +B3 draft/multiline #c", 1, 1 },
  };
  char buf[128];
  size_t i;

  (void)state;
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  test_lagfactor = 120;

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    strcpy(cli_ml_batch_id(&user), "B1");
    cli_since(&user) = 1000;
    cli_lagcredit(&user) = 0;
    memset(&seen, 0, sizeof(seen));
    strcpy(buf, cases[i].line);
    assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
    if (cases[i].charged)
      assert_true(cli_since(&user) > 1000);
    else
      assert_int_equal(cli_since(&user), 1000);
    if (seen.ml_foreign != cases[i].fails)
      fail_msg("\"%s\": the batch failed %d times, want %d", cases[i].line,
               seen.ml_foreign, cases[i].fails);
    assert_int_equal(seen.handler_calls, 1);     /* the line itself runs */
  }

  /* batch dropped with the batch still open: nothing is exempt */
  strcpy(cli_ml_batch_id(&user), "B1");
  user_cap(CAP_BATCH, 0);
  cli_since(&user) = 1000;
  strcpy(buf, "@batch=B1 PRIVMSG #c :inert now");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_true(cli_since(&user) > 1000);

  /* no batch open: nothing is exempt */
  user_cap(CAP_BATCH, 1);
  cli_ml_batch_id(&user)[0] = '\0';
  cli_since(&user) = 1000;
  strcpy(buf, "@batch=B1 PRIVMSG #c :no batch open");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_true(cli_since(&user) > 1000);

  test_lagfactor = 0;
  cli_since(&user) = 0;
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
}

/* The client-batch meter's figures (batch_meter.h): for every client line
 * the parser keeps the line's size as sent (tags, command and all, without
 * the line ending) and its price, lagmin + bytes/lagfactor -- the class's
 * figures as the ordinary charge site resolves them, or 2 and 120 before
 * registration -- whatever the ordinary fake-lag charge then makes of the
 * line, which these figures do not change. */

/** Parse @a line (copied, so the parser may write into it) as @a cptr's. */
static int parse_client_copy(struct Client *cptr, const char *line)
{
  static char buf[1024];
  size_t len = strlen(line);

  assert_true(len < sizeof(buf));
  memcpy(buf, line, len + 1);
  memset(&seen, 0, sizeof(seen));
  return parse_client(cptr, buf, buf + len);
}

/** "@a=<300 bytes> PRIVMSG #c :hi" in @a buf. */
static const char *line_with_big_tag(char *buf, size_t size)
{
  assert_true(size > 3 + 300 + 16);
  memcpy(buf, "@a=", 3);
  memset(buf + 3, 'v', 300);
  strcpy(buf + 303, " PRIVMSG #c :hi");
  return buf;
}

static void client_line_figures_count_tags(void **state)
{
  char line[400];
  size_t len;

  (void)state;
  line_with_big_tag(line, sizeof(line));
  len = strlen(line);
  test_lagfactor = 120;
  cli_since(&user) = 1000;
  cli_lagcredit(&user) = 0;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(cli_line_bytes(&user), len);
  assert_int_equal(cli_line_cost(&user), 2 + len / 120);
  assert_true(cli_line_cost(&user) > 2);   /* the tag region counted */
  /* The ordinary charge is unchanged: parameters only. */
  assert_int_equal(seen.charges, 1);
  assert_int_equal(seen.charged_lag, 2 + strlen("#c :hi") / 120);
  assert_int_equal(cli_since(&user), 1000 + 2 + strlen("#c :hi") / 120);

  test_lagfactor = 0;
  cli_since(&user) = 0;
}

static void client_line_figures_before_registration(void **state)
{
  char line[400];
  size_t len;

  (void)state;
  /* Unregistered: the class's lag factor is the cached 0 of a zeroed
   * connection, so the ordinary charge makes nothing of the line. */
  cli_status(&user) = STAT_UNKNOWN_USER;
  con_handler(&user_con) = UNREGISTERED_HANDLER;
  test_lagfactor = 0;
  cli_since(&user) = 1000;
  cli_lagcredit(&user) = 0;

  memcpy(line, "PING :", 6);
  memset(line + 6, 'x', 250);
  line[256] = '\0';
  len = strlen(line);
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.handler_calls, 1);
  assert_int_equal(cli_line_bytes(&user), len);
  assert_int_equal(cli_line_cost(&user), 2 + len / 120);
  assert_int_equal(seen.charges, 0);
  assert_int_equal(cli_since(&user), 1000);

  cli_status(&user) = STAT_USER;
  con_handler(&user_con) = CLIENT_HANDLER;
  cli_since(&user) = 0;
}

static void client_line_figures_lagfactor_zero(void **state)
{
  const char *line = "PRIVMSG #c :hi";

  (void)state;
  test_lagfactor = 0;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(cli_line_bytes(&user), strlen(line));
  assert_int_equal(cli_line_cost(&user), 0);
}

static void client_line_figures_cut_line(void **state)
{
  char line[600];

  (void)state;
  test_lagfactor = 120;
  cli_since(&user) = 1000;
  cli_lagcredit(&user) = 0;
  /* figures from an earlier line first, so 0 below is a reset */
  assert_int_equal(parse_client_copy(&user, "PING :x"), 0);
  assert_int_not_equal(cli_line_bytes(&user), 0);
  assert_int_not_equal(cli_line_cost(&user), 0);

  memcpy(line, "PING :", 6);
  memset(line + 6, 'x', 507);
  line[513] = '\0';
  assert_int_equal(parse_client_copy(&user, line), -1);
  assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
  assert_int_equal(cli_line_bytes(&user), 0);
  assert_int_equal(cli_line_cost(&user), 0);
  /* still charged on the ordinary clock, as a full-body line */
  assert_int_equal(seen.charges, 1);
  assert_int_equal(seen.charged_lag, 2 + BUFSIZE / 120);

  test_lagfactor = 0;
  cli_since(&user) = 0;
}

static void client_line_figures_reset_each_line(void **state)
{
  char line[400];
  const char *second = "PRIVMSG #c :hi";

  (void)state;
  test_lagfactor = 120;
  cli_since(&user) = 1000;
  cli_lagcredit(&user) = 0;
  line_with_big_tag(line, sizeof(line));
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(cli_line_bytes(&user), strlen(line));
  assert_int_equal(cli_line_cost(&user), 2 + strlen(line) / 120);

  assert_int_equal(parse_client_copy(&user, second), 0);
  assert_int_equal(cli_line_bytes(&user), strlen(second));
  assert_int_equal(cli_line_cost(&user), 2 + strlen(second) / 120);

  test_lagfactor = 0;
  cli_since(&user) = 0;
}

/* The flag for tags a batch member may not carry: any tag but batch and
 * draft/multiline-concat, whether or not the parser acts on it, and
 * whatever capabilities are negotiated. */
static void client_line_other_tags_flag(void **state)
{
  static const struct { const char *line; int other; } cases[] = {
    { "PING :none", 0 },
    { "@batch=r PING :x", 0 },
    { "@batch=r;draft/multiline-concat PING :x", 0 },
    { "@batch=r;label=x PING :x", 1 },
    { "@+a=b;batch=r PING :x", 1 },
    { "@zzz;batch=r PING :x", 1 },
    { "@label=x PING :x", 1 },
    /* keys close to an allowed one: the key is compared whole, case and
     * all; an empty tag between semicolons is no tag */
    { "@+batch=r;batch=r PING :x", 1 },
    { "@x/batch=r;batch=r PING :x", 1 },
    { "@BATCH=r PING :x", 1 },
    { "@=x;batch=r PING :x", 1 },
    { "@;batch=r PING :x", 0 },
    { "@batchX=r PING :x", 1 },
    { "PING :none again", 0 },
  };
  size_t i;
  int pass;

  (void)state;
  for (pass = 0; pass < 2; pass++) {
    /* pass 0: message-tags only; pass 1: multiline, batch and
     * labeled-response in use too */
    if (pass == 1) {
      user_cap(CAP_DRAFT_MULTILINE, 1);
      user_cap(CAP_BATCH, 1);
      user_cap(CAP_LABELEDRESP, 1);
    }
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      assert_int_equal(parse_client_copy(&user, cases[i].line), 0);
      assert_int_equal(seen.handler_calls, 1);
      if (cli_line_other_tags(&user) != cases[i].other)
        fail_msg("pass %d, \"%s\": other tags %d, want %d", pass,
                 cases[i].line, cli_line_other_tags(&user), cases[i].other);
    }
  }
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  user_cap(CAP_LABELEDRESP, 0);
}

/* The member tag rule (client_tag_member_ok()) checks keys only, as it
 * does today: "batch" repeated, and draft/multiline-concat with a value,
 * leave cli_line_other_tags at 0 however long the tag section -- the size
 * of such a member is what bounds it (m_batch.c, multiline_add_message():
 * BATCH_METER_ML_MEMBER_LINE).  cli_line_bytes is the whole line. */
static void client_member_tag_rule_checks_keys_only(void **state)
{
  char longline[1024];
  const char *lines[3];
  size_t n = 0, i;
  int k;

  (void)state;
  n += snprintf(longline + n, sizeof(longline) - n, "@batch=r");
  for (k = 0; k < 100; k++)
    n += snprintf(longline + n, sizeof(longline) - n, ";batch=r");
  n += snprintf(longline + n, sizeof(longline) - n, " PING :x");
  lines[0] = "@batch=r;batch=r;batch=r PING :x";
  lines[1] = "@batch=r;draft/multiline-concat=x PING :x";
  lines[2] = longline;
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  for (i = 0; i < 3; i++) {
    assert_int_equal(parse_client_copy(&user, lines[i]), 0);
    assert_int_equal(seen.handler_calls, 1);
    if (cli_line_other_tags(&user) != 0)
      fail_msg("\"%.40s...\": other tags %d, want 0", lines[i],
               cli_line_other_tags(&user));
    assert_int_equal(cli_line_bytes(&user), strlen(lines[i]));
  }
  assert_true(strlen(longline) > 607);
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
}

/* Dead lines (multiline_dead_line(): a PRIVMSG/NOTICE tagged with a
 * reference that is not the open batch's, a BATCH - of a batch that is not
 * open): dropped before the handler, charged by SIZE -- max(1,
 * bytes/lagfactor) -- to the connection's multiline meter clock, never the
 * ordinary clock, until that clock is a full window ahead; then charged on
 * the ordinary clock as a line of its command is.  A label on one is
 * answered ACK. */

/** Lagged (factor 120), the meter's window 40, the connection's multiline
 * clock empty, now 1000. */
static void dead_setup(void)
{
  test_lagfactor = 120;
  test_window = 40;
  CurrentTime = 1000;
  cli_since(&user) = 1000;
  cli_lagcredit(&user) = 0;
  memset(&cli_batch_meter(&user), 0, sizeof(cli_batch_meter(&user)));
}

static void dead_teardown(void)
{
  test_dead = 0;
  test_tail = 0;
  test_window = 0;
  test_lagfactor = 0;
  cli_since(&user) = 0;
  cli_batch_tail(&user) = 0;
  cli_ml_batch_id(&user)[0] = '\0';
  memset(&cli_batch_meter(&user), 0, sizeof(cli_batch_meter(&user)));
  CurrentTime = 0;
}

static void client_dead_line_is_not_dispatched(void **state)
{
  char line[400];
  size_t len;

  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  /* 303 + 15 = 318 bytes: a dead price of 318 / 120 = 2 seconds */
  memcpy(line, "@batch=", 7);
  memset(line + 7, 'g', 296);
  strcpy(line + 303, " PRIVMSG #c :hi");
  len = strlen(line);
  test_dead = 1;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.dead_asks, 1);
  assert_string_equal(seen.dead_cmd, "PRIVMSG");
  assert_string_equal(seen.dead_params, "#c :hi");
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(cli_line_dead(&user), 1);
  assert_int_equal(seen.charges, 0);                    /* not the ordinary clock */
  assert_int_equal(cli_since(&user), 1000);
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE],
                   1000 + (time_t)(len / 120));
  assert_int_equal(seen.numerics, 0);
  assert_int_equal(seen.acks, 0);

  /* the next line, not dead, is an ordinary one again */
  test_dead = 0;
  assert_int_equal(parse_client_copy(&user, "PING :x"), 0);
  assert_int_equal(cli_line_dead(&user), 0);
  assert_int_equal(seen.handler_calls, 1);

  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

static void client_dead_line_label_is_acked(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  user_cap(CAP_LABELEDRESP, 1);
  test_dead = 1;
  assert_int_equal(parse_client_copy(&user,
                   "@label=D1;batch=gone PRIVMSG #c :hi"), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.acks, 1);
  assert_string_equal(seen.ack_label, "D1");
  assert_int_equal(seen.numerics, 0);
  assert_string_equal(cli_label(&user), "");            /* gone with its line */

  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

static void client_dead_lines_past_the_window_pay_ordinary_lag(void **state)
{
  const char *line = "@batch=gone PRIVMSG #c :hi";

  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  test_dead = 1;
  /* the meter clock a full window ahead from DELIVERED batches, nothing
   * thrown away yet: absorbed (the waste clock), no ordinary charge */
  cli_batch_meter(&user).since[BATCH_METER_MULTILINE] = 1000 + 40;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.charges, 0);
  assert_int_equal(cli_since(&user), 1000);
  assert_int_equal(cli_batch_meter(&user).waste[BATCH_METER_MULTILINE],
                   1000 + 1);
  /* a full window of thrown-away input: nothing more is absorbed */
  cli_batch_meter(&user).waste[BATCH_METER_MULTILINE] = 1000 + 40;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(cli_line_dead(&user), 1);
  assert_int_equal(seen.charges, 1);
  /* the command's usual lag: lagmin + parameters / lagfactor */
  assert_int_equal(seen.charged_lag, 2 + strlen("#c :hi") / 120);
  assert_int_equal(cli_since(&user), 1000 + 2 + strlen("#c :hi") / 120);
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE],
                   1000 + 40);

  /* below the window again (a second later): absorbed, capped at the
   * window */
  CurrentTime = 1001;
  cli_since(&user) = 1001;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.charges, 0);
  assert_int_equal(cli_batch_meter(&user).waste[BATCH_METER_MULTILINE],
                   1001 + 40);

  /* the meter off (window 0): ordinary lag, as before the meter */
  test_window = 0;
  memset(&cli_batch_meter(&user), 0, sizeof(cli_batch_meter(&user)));
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.charges, 1);

  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* A dead line that only partly fits under the window: the part that does
 * not fit is never forgiven -- the line is charged on the ordinary clock,
 * whole, as a line of its command is (a line is not split); the meter's
 * clock ends one window ahead. */
static void client_dead_line_partly_fitting_pays_ordinary_lag(void **state)
{
  char line[400];
  size_t len;

  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  /* 303 + 15 = 318 bytes: a dead price of 2; one second of room */
  memcpy(line, "@batch=", 7);
  memset(line + 7, 'g', 296);
  strcpy(line + 303, " PRIVMSG #c :hi");
  len = strlen(line);
  assert_int_equal(len / 120, 2);
  test_dead = 1;
  cli_batch_meter(&user).since[BATCH_METER_MULTILINE] = 1000 + 39;
  cli_batch_meter(&user).waste[BATCH_METER_MULTILINE] = 1000 + 39;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.charges, 1);
  assert_int_equal(seen.charged_lag, 2 + strlen("#c :hi") / 120);
  assert_int_equal(cli_since(&user), 1000 + 2 + strlen("#c :hi") / 120);
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE],
                   1000 + 40);

  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

static void client_dead_batch_end_is_dropped(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  user_cap(CAP_LABELEDRESP, 1);
  test_dead = 1;
  cli_batch_tail(&user) = 1 + BATCH_METER_MULTILINE;
  cli_batch_tail_lines(&user) = 0;
  assert_int_equal(parse_client_copy(&user, "@label=E1 BATCH -gone"), 0);
  assert_string_equal(seen.dead_cmd, "BATCH");
  assert_string_equal(seen.dead_params, "-gone");
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.numerics, 0);
  assert_int_equal(seen.acks, 1);                       /* its label: ACK */
  assert_string_equal(seen.ack_label, "E1");
  assert_int_equal(seen.charges, 0);
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE],
                   1000 + 1);                           /* at least 1 s */
  assert_int_equal(cli_batch_tail(&user), 0);           /* the tail ends */

  /* a dead PRIVMSG counts in the tail; MULTILINE_MAX_LINES (100 here)
   * of them end it */
  cli_batch_tail(&user) = 1 + BATCH_METER_MULTILINE;
  cli_batch_tail_lines(&user) = 98;
  assert_int_equal(parse_client_copy(&user, "@batch=gone PRIVMSG #c :a"), 0);
  assert_int_equal(cli_batch_tail(&user), 1 + BATCH_METER_MULTILINE);
  assert_int_equal(cli_batch_tail_lines(&user), 99);
  assert_int_equal(parse_client_copy(&user, "@batch=gone PRIVMSG #c :b"), 0);
  assert_int_equal(cli_batch_tail(&user), 0);

  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

static void client_open_batch_own_line_is_not_dead(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  strcpy(cli_ml_batch_id(&user), "B1");
  test_dead = 0;
  assert_int_equal(parse_client_copy(&user, "@batch=B1 PRIVMSG #c :in it"), 0);
  assert_int_equal(seen.dead_asks, 1);
  assert_string_equal(seen.dead_tag, "B1");           /* the rule saw the tag */
  assert_int_equal(cli_line_dead(&user), 0);
  assert_int_equal(seen.handler_calls, 1);             /* to the batch */
  assert_int_equal(seen.charges, 0);                   /* a member: exempt */
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE], 0);

  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* The dead rule outlives the capability while the multiline tail is live:
 * the batch= tag is read then too, so the rule can see it; once the tail
 * has ended, a client without draft/multiline is an ordinary client. */
static void client_tail_reads_the_batch_tag(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_BATCH, 1);                 /* draft/multiline dropped */
  test_tail = 1;
  assert_int_equal(parse_client_copy(&user, "@batch=r9 PRIVMSG #c :x"), 0);
  assert_string_equal(seen.dead_tag, "r9");
  test_tail = 0;
  assert_int_equal(parse_client_copy(&user, "@batch=r9 PRIVMSG #c :x"), 0);
  assert_string_equal(seen.dead_tag, "");
  assert_int_equal(seen.handler_calls, 1);

  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* An open metadata batch (evilnet.github.io/metadata-batch), the same:
 * only its own lines -- a METADATA line tagged with its reference and its
 * "BATCH -<ref>", while the capability is in use -- skip the per-line
 * fake lag (the batch is judged and charged at its close).  Its
 * "BATCH +", untagged lines and anything once the capability is out of
 * use are charged.  The dead-line rule (metadata_dead_line()) is answered
 * "no" here throughout (test_md_dead 0): a line with another reference is
 * a dead line in the server, dropped and charged by size
 * (client_md_dead_line_is_not_dispatched); here it stands for a line the
 * rule does not take, charged as any.  A line tagged with its reference
 * that is not METADATA -- a PRIVMSG, a command no one knows -- fails the
 * batch (METADATA_BATCH_INVALID), is charged and is not run; so does a
 * line too long to read.  Every other line that is not the batch's own
 * fails it too, and is then run as the command it is. */
static void client_md_batch_fakelag_only_its_own_lines(void **state)
{
  static const struct { const char *line; int charged, fails; } cases[] = {
    { "@batch=M1 METADATA * SET k :v", 0, 0 },
    { "@batch=M1 METADATA #c SUB k", 0, 0 },  /* the batch judges it, not the parser */
    { "METADATA * SET k :untagged", 1, 1 },
    { "@batch=M2 METADATA * SET k :another reference", 1, 1 },
    { "PING :plain", 1, 1 },
    { "BATCH -M1", 0, 0 },                   /* the batch's own end */
    { "@batch=M2 BATCH -M1", 1, 1 },         /* nested: a BATCH with a batch tag */
    { "BATCH -M2", 1, 1 },
    { "BATCH +M3 evilnet.github.io/metadata-batch *", 1, 1 },
    { "CAP LIST", 1, 1 },
  };
  char buf[128];
  size_t i;

  (void)state;
  user_cap(CAP_EVILNET_METADATA_BATCH, 1);
  user_cap(CAP_DRAFT_METADATA2, 1);
  user_cap(CAP_BATCH, 1);
  test_lagfactor = 120;

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    strcpy(test_md_ref, "M1");
    cli_since(&user) = 1000;
    cli_lagcredit(&user) = 0;
    memset(&seen, 0, sizeof(seen));
    strcpy(buf, cases[i].line);
    assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
    if (seen.md_fails != cases[i].fails)
      fail_msg("\"%s\": the batch failed %d times, want %d", cases[i].line,
               seen.md_fails, cases[i].fails);
    if (cases[i].fails)
      assert_string_equal(seen.md_code, "METADATA_BATCH_INVALID");
    assert_int_equal(seen.handler_calls, 1);
    if (cases[i].charged)
      assert_true(cli_since(&user) > 1000);
    else
      assert_int_equal(cli_since(&user), 1000);
  }

  /* A PRIVMSG with the batch's reference: the batch fails, the line is
   * charged and not run. */
  strcpy(test_md_ref, "M1");
  cli_since(&user) = 1000;
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@batch=M1 PRIVMSG #c :not a batch line");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_int_equal(seen.md_fails, 1);
  assert_string_equal(seen.md_code, "METADATA_BATCH_INVALID");
  assert_int_equal(seen.handler_calls, 0);
  assert_true(cli_since(&user) > 1000);

  /* Then the reference is no batch's: the next one with it is charged. */
  cli_since(&user) = 1000;
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@batch=M1 METADATA * SET k :after the failure");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_int_equal(seen.md_fails, 0);
  assert_true(cli_since(&user) > 1000);

  /* A command no one knows, with the reference: the batch fails, and no
   * 421 is sent. */
  strcpy(test_md_ref, "M1");
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@batch=M1 NOSUCHCMD x");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), -1);
  assert_int_equal(seen.md_fails, 1);
  assert_int_equal(seen.numerics, 0);

  /* A line too long to read: the open batch fails. */
  {
    static char big[600];

    strcpy(test_md_ref, "M1");
    memcpy(big, "@batch=M1 METADATA * SET k :", 28);
    memset(big + 28, 'x', 520);
    big[548] = '\0';
    memset(&seen, 0, sizeof(seen));
    assert_int_equal(parse_client(&user, big, big + 548), -1);
    assert_int_equal(seen.last_numeric, ERR_INPUTTOOLONG);
    assert_int_equal(seen.md_fails, 1);
  }

  /* The capability out of use, a batch still open: nothing is exempt and
   * nothing fails it here. */
  strcpy(test_md_ref, "M1");
  user_cap(CAP_EVILNET_METADATA_BATCH, 0);
  cli_since(&user) = 1000;
  memset(&seen, 0, sizeof(seen));
  strcpy(buf, "@batch=M1 METADATA * SET k :inert now");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_true(cli_since(&user) > 1000);
  strcpy(buf, "@batch=M1 PRIVMSG #c :inert now");
  assert_int_equal(parse_client(&user, buf, buf + strlen(buf)), 0);
  assert_int_equal(seen.md_fails, 0);

  test_md_ref[0] = '\0';
  test_lagfactor = 0;
  cli_since(&user) = 0;
  user_cap(CAP_DRAFT_METADATA2, 0);
  user_cap(CAP_BATCH, 0);
}

/* A dead line of the metadata batch (metadata_dead_line(), asked when
 * multiline's rule says no): dropped before the handler, charged by SIZE
 * -- max(1, bytes/lagfactor) -- to the connection's METADATA meter clock,
 * never the ordinary clock, until a window's worth of thrown-away input is
 * behind it; then charged on the ordinary clock as a METADATA line is; the
 * meter off (window 0), on the ordinary clock at once.  Its label gets the
 * ACK.  It counts in the metadata tail (METADATA_BATCH_MAX_LINES, 50
 * here), a dead BATCH - ends it.  Before registration (no fake lag) it is
 * dropped and charged to the meter at the default lag factor, 120. */
static void client_md_dead_line_is_not_dispatched(void **state)
{
  char line[400];
  size_t len;

  (void)state;
  dead_setup();
  test_md_window = 40;
  user_cap(CAP_EVILNET_METADATA_BATCH, 1);
  user_cap(CAP_DRAFT_METADATA2, 1);
  user_cap(CAP_BATCH, 1);
  user_cap(CAP_LABELEDRESP, 1);
  /* 302 + 18 = 320 bytes: a dead price of 320 / 120 = 2 seconds */
  memcpy(line, "@label=L1;batch=", 16);
  memset(line + 16, 'g', 286);
  strcpy(line + 302, " METADATA * SET k v");
  len = strlen(line);
  test_md_dead = 1;
  memset(&md_dead_seen, 0, sizeof(md_dead_seen));
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.dead_asks, 1);                  /* multiline's first */
  assert_int_equal(md_dead_seen.asks, 1);
  assert_string_equal(md_dead_seen.cmd, "METADATA");
  assert_string_equal(md_dead_seen.params, "* SET k v");
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(cli_line_dead(&user), 1 + BATCH_METER_METADATA);
  assert_int_equal(seen.charges, 0);                    /* not the ordinary clock */
  assert_int_equal(cli_since(&user), 1000);
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_METADATA],
                   1000 + (time_t)(len / 120));
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE], 0);
  assert_int_equal(seen.acks, 1);                       /* its label */
  assert_string_equal(seen.ack_label, "L1");
  assert_int_equal(seen.numerics, 0);

  /* multiline's rule takes a line first: the metadata rule is not asked */
  test_dead = 1;
  memset(&md_dead_seen, 0, sizeof(md_dead_seen));
  assert_int_equal(parse_client_copy(&user, "@batch=x PRIVMSG #c :hi"), 0);
  assert_int_equal(md_dead_seen.asks, 0);
  assert_int_equal(cli_line_dead(&user), 1 + BATCH_METER_MULTILINE);
  test_dead = 0;

  /* a full window of thrown-away input: the ordinary clock, as METADATA */
  cli_batch_meter(&user).waste[BATCH_METER_METADATA] = 1000 + 40;
  assert_int_equal(parse_client_copy(&user, "@batch=x METADATA * SET k v"), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.charges, 1);
  assert_int_equal(seen.charged_lag, 2 + strlen("* SET k v") / 120);

  /* the meter off (window 0): ordinary lag at once */
  test_md_window = 0;
  memset(&cli_batch_meter(&user), 0, sizeof(cli_batch_meter(&user)));
  cli_since(&user) = 1000;
  assert_int_equal(parse_client_copy(&user, "@batch=x METADATA * SET k v"), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.charges, 1);
  test_md_window = 40;

  /* the metadata tail: a dead line counts in it, a dead BATCH - ends it */
  memset(&cli_batch_meter(&user), 0, sizeof(cli_batch_meter(&user)));
  cli_batch_tail(&user) = 1 + BATCH_METER_METADATA;
  cli_batch_tail_lines(&user) = 48;
  assert_int_equal(parse_client_copy(&user, "@batch=x METADATA * SET k v"), 0);
  assert_int_equal(cli_batch_tail_lines(&user), 49);
  assert_int_equal(cli_batch_tail(&user), 1 + BATCH_METER_METADATA);
  assert_int_equal(parse_client_copy(&user, "@label=E2 BATCH -x"), 0);
  assert_string_equal(md_dead_seen.cmd, "BATCH");
  assert_string_equal(md_dead_seen.params, "-x");
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.acks, 1);
  assert_int_equal(cli_batch_tail(&user), 0);           /* ended */
  /* a multiline tail is not counted by a metadata dead line */
  cli_batch_tail(&user) = 1 + BATCH_METER_MULTILINE;
  cli_batch_tail_lines(&user) = 0;
  assert_int_equal(parse_client_copy(&user, "@batch=x METADATA * SET k v"), 0);
  assert_int_equal(cli_batch_tail_lines(&user), 0);
  cli_batch_tail(&user) = 0;

  /* the tail keeps the batch= tag read without the capability */
  user_cap(CAP_EVILNET_METADATA_BATCH, 0);
  test_md_tail = 1;
  assert_int_equal(parse_client_copy(&user, "@batch=y METADATA * SET k v"), 0);
  assert_string_equal(md_dead_seen.tag, "y");
  test_md_tail = 0;

  /* not dead: dispatched */
  test_md_dead = 0;
  assert_int_equal(parse_client_copy(&user, "METADATA * SET k v"), 0);
  assert_int_equal(cli_line_dead(&user), 0);
  assert_int_equal(seen.handler_calls, 1);

  /* before registration: dropped, the meter charged at 120, no ordinary
   * charge (no fake lag yet) */
  user_cap(CAP_EVILNET_METADATA_BATCH, 1);
  memset(&cli_batch_meter(&user), 0, sizeof(cli_batch_meter(&user)));
  cli_status(&user) = STAT_UNKNOWN_USER;
  test_lagfactor = 0;
  test_md_dead = 1;
  assert_int_equal(parse_client_copy(&user, line), 0);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.charges, 0);
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_METADATA],
                   1000 + (time_t)(len / 120));
  cli_status(&user) = STAT_USER;

  test_md_dead = 0;
  test_md_window = 0;
  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_EVILNET_METADATA_BATCH, 0);
  user_cap(CAP_DRAFT_METADATA2, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* The client-batch draft: "Once a client has opened a batch, it MUST NOT
 * send any messages that are not part of the batch, until it is closed".
 * Such a line fails the open batch -- once, before the line is run -- and
 * is then handled as it would be with no batch open: run, charged its
 * ordinary fake lag, its label its own. */
static void client_line_outside_open_ml_batch_fails_it(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  user_cap(CAP_LABELEDRESP, 1);

  /* an untagged line */
  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "@label=P1 PING :x"), 0);
  assert_int_equal(seen.ml_foreign, 1);
  assert_int_equal(seen.handler_calls, 1);
  assert_int_equal(seen.handler_saw_open, 0);       /* failed before it ran */
  assert_string_equal(seen.label, "P1");            /* its own label */
  assert_int_equal(seen.charges, 1);                /* ordinary fake lag */
  assert_string_equal(cli_ml_batch_id(&user), "");
  /* once: the next line meets no batch */
  assert_int_equal(parse_client_copy(&user, "PING :y"), 0);
  assert_int_equal(seen.ml_foreign, 0);

  /* a line tagged with the open batch's reference that cannot be a member */
  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "@batch=B1 PING :x"), 0);
  assert_int_equal(seen.ml_foreign, 1);
  assert_int_equal(seen.handler_calls, 1);

  /* a command no one knows: the batch fails, the 421 is sent */
  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "NOSUCHCMD x"), -1);
  assert_int_equal(seen.ml_foreign, 1);
  assert_int_equal(seen.last_numeric, ERR_UNKNOWNCOMMAND);

  /* the batch's own lines do not */
  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "@batch=B1 PRIVMSG #c :in it"), 0);
  assert_int_equal(parse_client_copy(&user, "BATCH -B1"), 0);
  assert_int_equal(seen.ml_foreign, 0);
  assert_string_equal(cli_ml_batch_id(&user), "B1");

  /* draft/multiline out of use: no multiline batch is open for the rule
   * (dropping it ends the batch, multiline_cap_dropped()) */
  user_cap(CAP_DRAFT_MULTILINE, 0);
  assert_int_equal(parse_client_copy(&user, "PING :x"), 0);
  assert_int_equal(seen.ml_foreign, 0);

  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* A dead line -- tagged with a reference that is not the open batch's, a
 * BATCH - of a batch that is not open -- fails the open batch too, and
 * stays dead: dropped, charged by size, its label answered with ACK. */
static void client_dead_line_inside_open_batch_fails_it(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  user_cap(CAP_LABELEDRESP, 1);
  test_dead = 1;

  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "@label=E3 BATCH -other"), 0);
  assert_int_equal(seen.ml_foreign, 1);
  assert_int_equal(seen.handler_calls, 0);
  assert_int_equal(seen.acks, 1);
  assert_string_equal(seen.ack_label, "E3");
  assert_int_equal(seen.charges, 0);                /* by size, the meter */
  assert_int_equal(cli_batch_meter(&user).since[BATCH_METER_MULTILINE],
                   1000 + 1);

  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "@batch=gone PRIVMSG #c :x"), 0);
  assert_int_equal(seen.ml_foreign, 1);
  assert_int_equal(seen.handler_calls, 0);

  user_cap(CAP_LABELEDRESP, 0);
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* A BATCH line without a batch tag and a CAP line are judged after their
 * handler: one that ended the batch itself (a replacing opening -- its
 * "replaced" FAIL --, a capability dropped, CAP END) keeps that answer, and
 * the batch a replacing opening opened is a new one, whatever its
 * reference; one that left the same batch open (a refused opening, CAP
 * LIST) fails it then.  One FAIL a batch, every way. */
static void client_batch_and_cap_lines_judged_after_their_handler(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);

  strcpy(cli_ml_batch_id(&user), "B1");
  strcpy(test_handler_opens, "B2");
  assert_int_equal(parse_client_copy(&user, "BATCH +B2 draft/multiline #c"), 0);
  assert_int_equal(seen.handler_ends, 1);
  assert_int_equal(seen.ml_foreign, 0);
  assert_string_equal(cli_ml_batch_id(&user), "B2");

  strcpy(cli_ml_batch_id(&user), "B1");
  strcpy(test_handler_opens, "B1");                 /* the same reference */
  assert_int_equal(parse_client_copy(&user, "BATCH +B1 draft/multiline #c"), 0);
  assert_int_equal(seen.handler_ends, 1);
  assert_int_equal(seen.ml_foreign, 0);
  assert_string_equal(cli_ml_batch_id(&user), "B1");
  test_handler_opens[0] = '\0';

  test_handler_ends = 1;
  assert_int_equal(parse_client_copy(&user, "CAP REQ :-draft/multiline"), 0);
  assert_int_equal(seen.handler_ends, 1);
  assert_int_equal(seen.ml_foreign, 0);
  test_handler_ends = 0;

  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "CAP LIST"), 0);
  assert_int_equal(seen.handler_saw_open, 1);
  assert_int_equal(seen.ml_foreign, 1);

  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "BATCH +B2 draft/multiline #c"), 0);
  assert_int_equal(seen.handler_saw_open, 1);
  assert_int_equal(seen.ml_foreign, 1);

  /* a BATCH carrying a batch tag is judged before its handler (nested) */
  strcpy(cli_ml_batch_id(&user), "B1");
  assert_int_equal(parse_client_copy(&user, "@batch=B1 BATCH +B2 draft/multiline #c"), 0);
  assert_int_equal(seen.handler_saw_open, 0);
  assert_int_equal(seen.ml_foreign, 1);

  /* the metadata batch: CAP END fails it itself (cap_end()) */
  cli_ml_batch_id(&user)[0] = '\0';
  user_cap(CAP_EVILNET_METADATA_BATCH, 1);
  user_cap(CAP_DRAFT_METADATA2, 1);
  strcpy(test_md_ref, "M1");
  test_handler_ends = 1;
  assert_int_equal(parse_client_copy(&user, "CAP END"), 0);
  assert_int_equal(seen.handler_ends, 1);
  assert_int_equal(seen.md_fails, 0);
  test_handler_ends = 0;

  /* nothing open: nothing fails */
  assert_int_equal(parse_client_copy(&user, "CAP LIST"), 0);
  assert_int_equal(parse_client_copy(&user, "PING :x"), 0);
  assert_int_equal(seen.md_fails + seen.ml_foreign, 0);

  user_cap(CAP_EVILNET_METADATA_BATCH, 0);
  user_cap(CAP_DRAFT_METADATA2, 0);
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* Before registration a metadata batch is open for the rule inside the
 * before-connect window, where mr_batch() takes it: NICK, USER,
 * AUTHENTICATE, PING, PONG sent inside it fail it, and still run. */
static void client_md_batch_before_registration(void **state)
{
  (void)state;
  dead_setup();
  user_cap(CAP_EVILNET_METADATA_BATCH, 1);
  user_cap(CAP_DRAFT_METADATA2, 1);
  user_cap(CAP_BATCH, 1);
  cli_status(&user) = STAT_UNKNOWN_USER;
  test_lagfactor = 0;
  test_prereg_window = 1;

  strcpy(test_md_ref, "M1");
  assert_int_equal(parse_client_copy(&user, "@batch=M1 METADATA * SUB k"), 0);
  assert_int_equal(seen.md_fails, 0);
  assert_int_equal(parse_client_copy(&user, "PING :x"), 0);
  assert_int_equal(seen.md_fails, 1);
  assert_string_equal(seen.md_code, "METADATA_BATCH_INVALID");
  assert_int_equal(seen.handler_calls, 1);
  strcpy(test_md_ref, "M1");
  assert_int_equal(parse_client_copy(&user, "NICK someone"), 0);
  assert_int_equal(seen.md_fails, 1);
  assert_int_equal(seen.handler_calls, 1);

  /* outside the window: none open for the rule */
  test_prereg_window = 0;
  strcpy(test_md_ref, "M1");
  assert_int_equal(parse_client_copy(&user, "PING :x"), 0);
  assert_int_equal(seen.md_fails, 0);

  test_md_ref[0] = '\0';
  cli_status(&user) = STAT_USER;
  user_cap(CAP_EVILNET_METADATA_BATCH, 0);
  user_cap(CAP_DRAFT_METADATA2, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

/* What the read loop judges an ordinary line by (s_bsd.c, read_packet():
 * batch_meter_line_floods()): the parser leaves, for every line, whether it
 * was the open batch's own (con_line_own: taken before the line could end
 * the batch) and whether its command is BATCH (con_line_batch_cmd), with
 * con_line_dead; a line the parser did not get that far with has neither
 * -- an ordinary line. */
static void client_line_class_for_the_flood_check(void **state)
{
  static const struct { const char *line; int dead, own, batch_cmd; } cases[] = {
    { "@batch=B1 PRIVMSG #c :in it", 0, 1, 0 },
    { "BATCH -B1", 0, 1, 1 },                      /* its close: own */
    { "@batch=B1 BATCH -B1", 0, 0, 1 },            /* nested */
    { "BATCH +B2 draft/multiline #c", 0, 0, 1 },
    { "PING :x", 0, 0, 0 },
    { "@batch=B1 PING :x", 0, 0, 0 },
    { "NOSUCHCMD x", 0, 0, 0 },
    { "   ", 0, 0, 0 },                             /* empty */
    { "@batch=gone PRIVMSG #c :x", 1, 0, 0 },
    { "BATCH -gone", 1, 0, 1 },
  };
  size_t i;

  (void)state;
  dead_setup();
  user_cap(CAP_DRAFT_MULTILINE, 1);
  user_cap(CAP_BATCH, 1);
  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    strcpy(cli_ml_batch_id(&user), "B1");
    test_dead = cases[i].dead;
    /* what the line before left */
    cli_line_own(&user) = 1;
    cli_line_batch_cmd(&user) = 1;
    (void)parse_client_copy(&user, cases[i].line);
    if (!!cli_line_dead(&user) != cases[i].dead
        || cli_line_own(&user) != cases[i].own
        || cli_line_batch_cmd(&user) != cases[i].batch_cmd)
      fail_msg("\"%s\": dead %d own %d BATCH %d, want %d %d %d",
               cases[i].line, cli_line_dead(&user), cli_line_own(&user),
               cli_line_batch_cmd(&user), cases[i].dead, cases[i].own,
               cases[i].batch_cmd);
  }
  /* the metadata batch's own */
  cli_ml_batch_id(&user)[0] = '\0';
  test_dead = 0;
  user_cap(CAP_EVILNET_METADATA_BATCH, 1);
  user_cap(CAP_DRAFT_METADATA2, 1);
  strcpy(test_md_ref, "M1");
  (void)parse_client_copy(&user, "@batch=M1 METADATA * SET k v");
  assert_int_equal(cli_line_own(&user), 1);
  (void)parse_client_copy(&user, "BATCH -M1");
  assert_int_equal(cli_line_own(&user), 1);
  assert_int_equal(cli_line_batch_cmd(&user), 1);
  strcpy(test_md_ref, "M1");
  (void)parse_client_copy(&user, "@batch=M1 PRIVMSG #c :x");  /* md_batch_foreign_line()'s */
  assert_int_equal(cli_line_own(&user), 0);
  assert_int_equal(cli_line_batch_cmd(&user), 0);

  test_md_ref[0] = '\0';
  user_cap(CAP_EVILNET_METADATA_BATCH, 0);
  user_cap(CAP_DRAFT_METADATA2, 0);
  user_cap(CAP_DRAFT_MULTILINE, 0);
  user_cap(CAP_BATCH, 0);
  dead_teardown();
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(client_md_dead_line_is_not_dispatched),
    cmocka_unit_test(server_tags_then_nothing_is_an_empty_line),
    cmocka_unit_test(server_prefix_then_nothing),
    cmocka_unit_test(server_p9_prefix_edges),
    cmocka_unit_test(server_unknown_prefix_exceptions_read_only_the_line),
    cmocka_unit_test(server_ordinary_lines),
    cmocka_unit_test(server_spaces_only),
    cmocka_unit_test(server_unknown_segment_is_skipped),
    cmocka_unit_test(server_fallback_segment),
    cmocka_unit_test(server_statusmsg_segment),
    cmocka_unit_test(server_statusmsg_target_segment),
    cmocka_unit_test(client_cannot_set_statusmsg_mark),
    cmocka_unit_test(client_tags_or_prefix_then_nothing_is_an_empty_line),
    cmocka_unit_test(client_label_ends_with_its_line),
    cmocka_unit_test(client_label_needs_batch),
    cmocka_unit_test(client_multiline_tags_need_batch),
    cmocka_unit_test(client_batch_fakelag_only_its_own_lines),
    cmocka_unit_test(client_md_batch_fakelag_only_its_own_lines),
    cmocka_unit_test(client_tags_without_space_is_an_unknown_command),
    cmocka_unit_test(client_ordinary_lines),
    cmocka_unit_test(client_overlong_line_gets_417),
    cmocka_unit_test(client_overlong_authenticate_goes_to_sasl),
    cmocka_unit_test(client_overlong_line_is_charged_and_fails_batch),
    cmocka_unit_test(client_overlong_line_417_label),
    cmocka_unit_test(client_cannot_set_fallback_mark),
    cmocka_unit_test(server_bx_line_fills_the_stash),
    cmocka_unit_test(client_line_figures_count_tags),
    cmocka_unit_test(client_line_figures_before_registration),
    cmocka_unit_test(client_line_figures_lagfactor_zero),
    cmocka_unit_test(client_line_figures_cut_line),
    cmocka_unit_test(client_line_figures_reset_each_line),
    cmocka_unit_test(client_line_other_tags_flag),
    cmocka_unit_test(client_member_tag_rule_checks_keys_only),
    cmocka_unit_test(client_dead_line_is_not_dispatched),
    cmocka_unit_test(client_dead_line_label_is_acked),
    cmocka_unit_test(client_dead_lines_past_the_window_pay_ordinary_lag),
    cmocka_unit_test(client_dead_line_partly_fitting_pays_ordinary_lag),
    cmocka_unit_test(client_dead_batch_end_is_dropped),
    cmocka_unit_test(client_open_batch_own_line_is_not_dead),
    cmocka_unit_test(client_tail_reads_the_batch_tag),
    cmocka_unit_test(client_line_outside_open_ml_batch_fails_it),
    cmocka_unit_test(client_dead_line_inside_open_batch_fails_it),
    cmocka_unit_test(client_batch_and_cap_lines_judged_after_their_handler),
    cmocka_unit_test(client_md_batch_before_registration),
    cmocka_unit_test(client_line_class_for_the_flood_check),
  };

  return cmocka_run_group_tests(tests, group_setup, NULL);
}
