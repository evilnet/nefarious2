/*
 * markread_limit_cmocka.c - how many read markers a session keeps.
 *
 * Links the REAL m_markread.o (with the ircd's own printf and string
 * helpers); what is underneath it is stubbed, and the send layer records
 * the last line instead of sending.
 *
 * - A client without an account keeps the newest 256 of its markers,
 *   whatever order they are set in, and is told `*` for one not kept.
 * - A marker the account store has no room for is relayed when a server
 *   sent it, and told to no client; a client that sets one is told `*`.
 * - What one session sets takes nothing from another's.
 * - The purge at a session's end drops its markers, all of them and no
 *   others.
 */
#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "capab.h"
#include "channel.h"
#include "client.h"
#include "handlers.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "metadata.h"
#include "send.h"
#include "session_markread.h"
#include "struct.h"

#define KEPT 256        /* SESSION_MR_MAX in m_markread.c */
#define T0 1700000000   /* the first marker's time */

struct Client me;
struct Client *GlobalClientList;
time_t CurrentTime = 2000000000;
int log_inassert;

static char event[512];                 /* the last line to a client */
static char relay[512];                 /* the last line to servers */

void sendcmdto_one_event(struct Client *from, const char *cmd,
                         const char *tok, struct Client *to, int respond,
                         const char *pattern, ...)
{
  struct VarData vd;

  (void)from; (void)cmd; (void)tok; (void)to; (void)respond;
  vd.vd_format = pattern;
  va_start(vd.vd_args, pattern);
  ircd_snprintf(0, event, sizeof(event), "%v", &vd);
  va_end(vd.vd_args);
}

void send_reply_line(struct Client *to, const char *pattern, ...)
{ (void)to; (void)pattern; }
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  struct VarData vd;

  (void)from; (void)cmd; (void)tok; (void)one;
  vd.vd_format = pattern;
  va_start(vd.vd_args, pattern);
  ircd_snprintf(0, relay, sizeof(relay), "%v", &vd);
  va_end(vd.vd_args);
}
int send_reply(struct Client *to, int reply, ...)
{ (void)to; (void)reply; return 0; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{ (void)to; (void)command; (void)code; (void)context; (void)description; fail(); }
int protocol_violation(struct Client *cptr, const char *pattern, ...)
{ (void)cptr; (void)pattern; return 0; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{ (void)subsys; (void)severity; (void)flags; (void)fmt; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void webpush_notify_read(const char *account, const char *target,
                         const char *timestamp)
{ (void)account; (void)target; (void)timestamp; }
void presence_apply_close(const char *anchor, int anchor_is_session,
                          const char *channel, int64_t start, int64_t end)
{ (void)anchor; (void)anchor_is_session; (void)channel; (void)start; (void)end; }
int64_t presence_norm_time(int64_t v) { return v; }

/* The account store: full of newer markers. */
int metadata_lmdb_is_available(void) { return 1; }
int metadata_readmarker_get(const char *account, const char *target,
                            char *timestamp)
{ (void)account; (void)target; (void)timestamp; return 1; }
int metadata_readmarker_set(const char *account, const char *target,
                            const char *timestamp)
{ (void)account; (void)target; (void)timestamp; return 2; }

/* "0000-00-00T<seconds>" stands for "<seconds>.000". */
int history_unix_to_iso(const char *unix_ts, char *iso_buf, size_t iso_buflen)
{
  snprintf(iso_buf, iso_buflen, "%s", unix_ts);
  return 0;
}
int history_iso_to_unix(const char *iso_ts, char *unix_buf, size_t unix_buflen)
{
  snprintf(unix_buf, unix_buflen, "%lu.000", strtoul(iso_ts + 11, NULL, 10));
  return 0;
}

/** A local user with draft/read-marker, no account and @a sessid. */
static struct Client *local_user(const char *nick, const char *sessid)
{
  struct Client *c = calloc(1, sizeof(*c));

  assert_non_null(c);
  cli_connect(c) = calloc(1, sizeof(struct Connection));
  assert_non_null(cli_connect(c));
  con_client(cli_connect(c)) = c;
  cli_user(c) = calloc(1, sizeof(struct User));
  assert_non_null(cli_user(c));
  cli_status(c) = STAT_USER;
  ircd_strncpy(cli_name(c), nick, sizeof(c->cli_name));
  ircd_strncpy(cli_session_id(c), sessid, sizeof(c->cli_session_id));
  CapSet(cli_active(c), CAP_DRAFT_READMARKER);
  cli_next(c) = GlobalClientList;
  GlobalClientList = c;
  return c;
}

static struct Client *ann, *bob;

static int setup(void **state)
{
  (void)state;
  GlobalClientList = NULL;
  ann = local_user("ann", "sess-ann");
  bob = local_user("bob", "sess-bob");
  return 0;
}

static int teardown(void **state)
{
  struct Client *c, *next;

  (void)state;
  for (c = GlobalClientList; c; c = next) {
    next = cli_next(c);
    readmarker_ephemeral_purge(cli_session_id(c));
    free(cli_user(c));
    free(cli_connect(c));
    free(c);
  }
  return 0;
}

/** MARKREAD #<n> timestamp=<secs> from @a c, or with @a secs 0 the get. */
static void markread(struct Client *c, unsigned int n, unsigned long secs)
{
  char t[32], ts[64];
  char *parv[4] = { cli_name(c), t, NULL, NULL };

  snprintf(t, sizeof(t), "#%u", n);
  if (secs) {
    snprintf(ts, sizeof(ts), "timestamp=0000-00-00T%010lu", secs);
    parv[2] = ts;
  }
  event[0] = '\0';
  m_markread(c, c, secs ? 3 : 2, parv);
}

/** Whether @a c's marker on #<n> is @a secs, or with 0 that it has none. */
static void has(struct Client *c, unsigned int n, unsigned long secs)
{
  char want[64];

  markread(c, n, 0);
  if (secs)
    snprintf(want, sizeof(want), "#%u timestamp=%lu.000", n, secs);
  else
    snprintf(want, sizeof(want), "#%u *", n);
  assert_string_equal(event, want);
}

static void a_full_session_keeps_the_newest(void **state)
{
  unsigned int n;

  (void)state;
  has(bob, 0, 0);
  markread(bob, 0, T0);
  /* Newest first, so that the order they came in is not their age. */
  for (n = KEPT; n > 0; n--)
    markread(ann, n, T0 + n);
  for (n = 1; n <= KEPT; n++)
    has(ann, n, T0 + n);

  /* A newer one takes the oldest one's place. */
  markread(ann, 1000, T0 + 1000);
  assert_string_equal(event, "#1000 timestamp=1700001000.000");
  has(ann, 1000, T0 + 1000);
  has(ann, 1, 0);
  has(ann, 2, T0 + 2);

  /* One older than all is not kept, and the client is told so. */
  markread(ann, 1001, T0 + 1);
  assert_string_equal(event, "#1001 *");
  has(ann, 1001, 0);
  has(ann, 2, T0 + 2);

  /* Moving a marker it has takes no room. */
  markread(ann, 3, T0 + 2000);
  has(ann, 3, T0 + 2000);
  has(ann, 2, T0 + 2);

  has(bob, 0, T0);
}

static void the_age_is_a_number(void **state)
{
  unsigned int n;

  (void)state;
  markread(ann, 0, 9);      /* as text, newer than any other */
  for (n = 1; n <= KEPT; n++)
    markread(ann, n, T0 + n);
  has(ann, 0, 0);
  has(ann, 1, T0 + 1);
}

static void a_purge_takes_one_sessions_markers(void **state)
{
  unsigned int n;

  (void)state;
  for (n = 0; n < KEPT; n++) {
    markread(ann, n, T0 + n);
    markread(bob, n, T0 + n);
  }
  readmarker_ephemeral_purge("sess-ann");
  for (n = 0; n < KEPT; n++) {
    has(ann, n, 0);
    has(bob, n, T0 + n);
  }
}

static void a_marker_a_full_account_does_not_keep(void **state)
{
  char cmd[] = "MR", account[] = "ann", target[] = "#c", ts[] = "1700000000.000";
  char *parv[5] = { cmd, account, target, ts, NULL };
  static struct Client peer;

  (void)state;
  ircd_strncpy(cli_user(ann)->account, "ann", sizeof(cli_user(ann)->account));
  relay[0] = event[0] = '\0';
  ms_markread(&peer, &peer, 4, parv);
  assert_string_equal(relay, "ann #c 1700000000.000");
  assert_string_equal(event, "");

  relay[0] = '\0';
  markread(ann, 7, T0);
  assert_string_equal(event, "#7 *");
  assert_string_equal(relay, "");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_full_session_keeps_the_newest, setup, teardown),
    cmocka_unit_test_setup_teardown(the_age_is_a_number, setup, teardown),
    cmocka_unit_test_setup_teardown(a_purge_takes_one_sessions_markers, setup, teardown),
    cmocka_unit_test_setup_teardown(a_marker_a_full_account_does_not_keep, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
