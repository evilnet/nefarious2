/*
 * bouncer_info_cmocka.c - BOUNCER INFO shows the session the asking
 * connection is in, also when the account has another record before it.
 *
 * Drives the REAL m_bouncer.c (included), with the session lookups and
 * the reply stubbed.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../m_bouncer.c"

struct Client me;
int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}   /* ircd_alloc.o, --enable-debug */

int feature_bool(enum Feature feat) { return 0; }
int metadata_account_get(const char *account, const char *key, char *value)
{ return -1; }
struct ConnectionClass *get_client_class_conf(struct Client *cptr)
{ return NULL; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description) {}

static struct AccountSessions account;
static struct BouncerSession other, own;
static struct BouncerSession *in_session;     /* the asking connection's */
static char reply[512];

struct AccountSessions *bounce_find_by_account(const char *name)
{ return account.as_count ? &account : NULL; }
struct BouncerSession *bounce_get_session(struct Client *cptr)
{ return in_session; }
int bounce_connection_count(struct BouncerSession *session) { return 1; }
time_t bounce_compute_hold_time_ext(struct BouncerSession *session)
{ return 3600; }
time_t bounce_hold_remaining(struct BouncerSession *session) { return 3600; }

void sendrawto_one_answer(struct Client *to, const char *pattern, ...)
{
  va_list vl;

  va_start(vl, pattern);
  ircd_vsnprintf(0, reply, sizeof(reply), pattern, vl);
  va_end(vl);
}

static struct Client who;
static struct User user;

static int setup(void **state)
{
  memset(&who, 0, sizeof(who));
  memset(&user, 0, sizeof(user));
  cli_user(&who) = &user;
  strcpy(user.account, "xavier");
  SetAccount(&who);

  memset(&other, 0, sizeof(other));
  memset(&own, 0, sizeof(own));
  strcpy(other.hs_sessid, "OTHER");
  other.hs_state = BOUNCE_HOLDING;
  other.hs_disconnect_time = 1;
  other.hs_anext = &own;
  strcpy(own.hs_sessid, "OWN");
  own.hs_state = BOUNCE_ACTIVE;
  account.as_sessions = &other;
  account.as_count = 2;
  in_session = NULL;
  reply[0] = '\0';
  return 0;
}

static void info_shows_the_connections_own_session(void **state)
{
  in_session = &own;
  bouncer_info(&who);
  assert_non_null(strstr(reply, "state=active"));
  assert_non_null(strstr(reply, "session=OWN"));
}

/** A connection that is in no session is shown the account's. */
static void info_without_a_session_shows_the_accounts(void **state)
{
  bouncer_info(&who);
  assert_non_null(strstr(reply, "state=holding"));
  assert_non_null(strstr(reply, "session=OTHER"));
}

static void info_with_no_session_at_all_says_none(void **state)
{
  account.as_count = 0;
  bouncer_info(&who);
  assert_non_null(strstr(reply, "state=none"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(info_shows_the_connections_own_session, setup),
    cmocka_unit_test_setup(info_without_a_session_shows_the_accounts, setup),
    cmocka_unit_test_setup(info_with_no_session_at_all_says_none, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
