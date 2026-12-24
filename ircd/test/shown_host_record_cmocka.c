/*
 * shown_host_record_cmocka.c - a user whose shown host changes tells the
 * bouncer, so a session's record follows its primary's face.
 *
 * A bouncer session's stored record keeps the host its primary shows,
 * and a restore after an unclean restart shows that host again.  Every
 * change of a user's shown host goes through hide_hostmask() (a hide, a
 * fake host, a sethost, an account's host) or unhide_hostmask(); neither
 * marked the record, so a host changed after the record's last write was
 * not in it until a join, a part or a status change wrote it.
 *
 * This drives the REAL hide_hostmask() and unhide_hostmask(): s_user.c
 * is compiled with -ffunction-sections and the program is linked with
 * --gc-sections, so it keeps those two and what they call.  The bouncer's
 * side, bounce_shown_host_changed(), is ours: it keeps who it was told
 * of and the host that client showed at that moment, which must be the
 * new one -- the record is written from what the client shows.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "bouncer_session.h"
#include "channel.h"
#include "client.h"
#include "ircd_log.h"
#include "history.h"
#include "ircd_cloaking.h"
#include "ircd_features.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "s_user.h"
#include "send.h"
#include "struct.h"

/* ------------------------------------------------------------------ */
/* The ircd around the two functions                                   */
/* ------------------------------------------------------------------ */

int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}

/* Style 1: an account's hidden host, and no cloak is asked for; the
 * cloak's own tests set 2. */
static int style;
int feature_int(enum Feature feat)
{
  return feat == FEAT_HOST_HIDING_STYLE ? style : 0;
}

int feature_bool(enum Feature feat) { return 0; }

const char *feature_str(enum Feature feat)
{
  return feat == FEAT_HIDDEN_HOST ? "users.test" : "";
}

/* Whom the bouncer was told of, and what that client showed then. */
static struct Client *told[4];
static char told_host[4][HOSTLEN + 1];
static char told_user[4][USERLEN + 1];
static int ntold;

void bounce_shown_host_changed(struct Client *cptr)
{
  if (ntold < 4) {
    told[ntold] = cptr;
    snprintf(told_host[ntold], sizeof(told_host[0]), "%s",
             cli_user(cptr)->host);
    snprintf(told_user[ntold], sizeof(told_user[0]), "%s",
             cli_user(cptr)->username);
  }
  ntold++;
}

/* What the two functions send: nobody is listening. */
struct Client his;

int ircd_snprintf(struct Client *dest, char *buf, size_t buf_len,
                  const char *format, ...)
{
  va_list vl;
  int n;

  va_start(vl, format);
  n = vsnprintf(buf, buf_len, format, vl);
  va_end(vl);
  return n;
}

char *generate_msgid(char *buf, size_t buflen) { return buf; }
uint64_t history_event_time_ms(struct Client *link) { return 0; }
void sendcmdto_set_client_msgid(const char *msgid) {}
void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms) {}
void sendcmdto_one_event(struct Client *from, const char *cmd,
                         const char *tok, struct Client *to, int respond,
                         const char *pattern, ...) {}
void sendcmdto_common_channels_capab_but_session(struct Client *from,
       const char *cmd, const char *tok, int withcap, int skipcap,
       const char *pattern, ...) {}
void sendcmdto_common_channels_capab_butone(struct Client *from,
       const char *cmd, const char *tok, struct Client *one, int withcap,
       int skipcap, const char *pattern, ...) {}
void sendcmdto_channel_butserv_butone(struct Client *from, const char *cmd,
       const char *tok, struct Channel *to, struct Client *one,
       unsigned int skip, const char *pattern, ...) {}
void sendcmdto_channel_capab_butserv_butone(struct Client *from,
       const char *cmd, const char *tok, struct Channel *to,
       struct Client *one, unsigned int skip, int withcap, int skipcap,
       const char *pattern, ...) {}
void away_notify_channel(struct Client *sptr, struct Channel *chptr,
                         const char *text) {}

/* A cloak says which of the makers it came from. */
char *hidehost_ipv4(struct irc_in_addr *ip) { return "cloak.of.ipv4"; }
char *hidehost_ipv6(struct irc_in_addr *ip) { return "cloak:of:ipv6"; }
char *hidehost_normalhost(char *host, int components) { return "cloak.of.a.name"; }
int client_get_hidehostcomponents(const struct Client *sptr) { return 1; }

/* The 396 a local user gets: counted, so "silently" can be checked. */
static int replies;

int send_reply(struct Client *to, int reply, ...)
{
  replies++;
  return 0;
}

/* ------------------------------------------------------------------ */
/* A user of ours                                                      */
/* ------------------------------------------------------------------ */

static struct {
  struct Client cli;
  struct Connection con;
  struct User user;
} dave;

static int setup(void **state)
{
  (void)state;
  memset(&dave, 0, sizeof(dave));
  cli_status(&dave.cli) = STAT_USER;
  cli_user(&dave.cli) = &dave.user;
  cli_connect(&dave.cli) = &dave.con;
  con_client(&dave.con) = &dave.cli;
  cli_from(&dave.cli) = &dave.cli;
  strcpy(cli_name(&dave.cli), "dave");
  strcpy(dave.user.username, "dave");
  strcpy(dave.user.realhost, "host.isp.test");
  strcpy(dave.user.host, "host.isp.test");
  strcpy(dave.user.account, "xavier");
  SetAccount(&dave.cli);
  ntold = replies = 0;
  style = 1;
  memset(told, 0, sizeof(told));
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** A user who hides tells the bouncer, once it shows the new host. */
static void hiding_tells_the_bouncer_once_the_new_host_is_shown(void **state)
{
  (void)state;
  SetHiddenHost(&dave.cli);

  hide_hostmask(&dave.cli);

  assert_string_equal(dave.user.host, "xavier.users.test");
  assert_int_equal(ntold, 1);
  assert_ptr_equal(told[0], &dave.cli);
  assert_string_equal(told_host[0], "xavier.users.test");
}

/** A fake host given to a user already hidden is another shown host. */
static void a_fake_host_over_a_hidden_one_tells_the_bouncer(void **state)
{
  (void)state;
  SetHiddenHost(&dave.cli);
  strcpy(dave.user.host, "xavier.users.test");
  strcpy(dave.user.fakehost, "vanity.example");
  SetFakeHost(&dave.cli);

  hide_hostmask(&dave.cli);

  assert_string_equal(dave.user.host, "vanity.example");
  assert_int_equal(ntold, 1);
  assert_string_equal(told_host[0], "vanity.example");
}

/** A sethost of the form user\@host changes both: the bouncer is told
 * once, when the client shows both. */
static void a_sethost_with_a_user_tells_the_bouncer_once(void **state)
{
  (void)state;
  SetHiddenHost(&dave.cli);
  strcpy(dave.user.host, "xavier.users.test");
  strcpy(dave.user.sethost, "staff@vanity.example");
  SetSetHost(&dave.cli);

  hide_hostmask(&dave.cli);

  assert_string_equal(dave.user.host, "vanity.example");
  assert_string_equal(dave.user.username, "staff");
  assert_int_equal(ntold, 1);
  assert_string_equal(told_host[0], "vanity.example");
  assert_string_equal(told_user[0], "staff");
}

/** A hide that changes nothing tells nobody: the host the rules give is
 * the one shown already. */
static void hiding_to_the_host_already_shown_tells_nothing(void **state)
{
  (void)state;
  SetHiddenHost(&dave.cli);
  strcpy(dave.user.host, "xavier.users.test");

  hide_hostmask(&dave.cli);

  assert_int_equal(ntold, 0);
  assert_int_equal(replies, 0);
}

/** Nor one that does not apply: the user is not hidden. */
static void a_user_who_is_not_hidden_tells_nothing(void **state)
{
  (void)state;

  hide_hostmask(&dave.cli);

  assert_string_equal(dave.user.host, "host.isp.test");
  assert_int_equal(ntold, 0);
}

/** A user who unhides tells the bouncer, once it shows its real host. */
static void unhiding_tells_the_bouncer_once_the_real_host_is_shown(void **state)
{
  (void)state;
  strcpy(dave.user.host, "xavier.users.test");   /* -x: the flag is gone */

  unhide_hostmask(&dave.cli);

  assert_string_equal(dave.user.host, "host.isp.test");
  assert_int_equal(ntold, 1);
  assert_ptr_equal(told[0], &dave.cli);
  assert_string_equal(told_host[0], "host.isp.test");
}

/** An unhide that changes nothing tells nobody: the flag is still set,
 * or the real host is the one shown already. */
static void unhiding_that_changes_nothing_tells_nothing(void **state)
{
  (void)state;

  unhide_hostmask(&dave.cli);                    /* shows its real host */
  assert_int_equal(ntold, 0);

  SetHiddenHost(&dave.cli);
  strcpy(dave.user.host, "xavier.users.test");
  unhide_hostmask(&dave.cli);                    /* still +x */
  assert_string_equal(dave.user.host, "xavier.users.test");
  assert_int_equal(ntold, 0);
}

/** What a cloaking server makes of a +x user with this address and real
 * host, whose connection (its server's link, for another server's user)
 * is from somewhere else. */
static const char *cloaked(const char *ip, const char *realhost)
{
  style = 2;
  ircd_strncpy(cli_sock_ip(&dave.cli), "192.0.2.1", SOCKIPLEN + 1);
  assert_true(ircd_aton(&cli_ip(&dave.cli), ip));
  ircd_strncpy(dave.user.realhost, realhost, HOSTLEN + 1);
  ircd_strncpy(dave.user.host, realhost, HOSTLEN + 1);
  SetHiddenHost(&dave.cli);
  hide_hostmask(&dave.cli);
  return dave.user.host;
}

/** An address is cloaked as an address, whole. */
static void another_servers_user_with_no_name_is_cloaked_by_address(void **state)
{
  (void)state;
  assert_string_equal(cloaked("198.51.100.7", "198.51.100.7"), "cloak.of.ipv4");
}

static void another_servers_ipv6_user_with_no_name_is_cloaked_by_address(void **state)
{
  (void)state;
  assert_string_equal(cloaked("2001:db8::7", "2001:db8::7"), "cloak:of:ipv6");
}

/** IAuth gave the user another address and no host: still no name. */
static void a_user_given_another_address_is_cloaked_by_address(void **state)
{
  (void)state;
  assert_string_equal(cloaked("198.51.100.7", "203.0.113.9"), "cloak.of.ipv4");
}

/** Its server gave no address for it: the host is still not a name. */
static void a_user_without_an_address_is_cloaked_by_its_host(void **state)
{
  (void)state;
  assert_string_equal(cloaked("::", "203.0.113.9"), "cloak.of.ipv4");
}

static void another_servers_user_with_a_name_is_cloaked_by_name(void **state)
{
  (void)state;
  assert_string_equal(cloaked("198.51.100.7", "host.isp.test"), "cloak.of.a.name");
}

int main(void)
{
#define T(f) cmocka_unit_test_setup(f, setup)
  const struct CMUnitTest tests[] = {
    T(hiding_tells_the_bouncer_once_the_new_host_is_shown),
    T(a_fake_host_over_a_hidden_one_tells_the_bouncer),
    T(a_sethost_with_a_user_tells_the_bouncer_once),
    T(hiding_to_the_host_already_shown_tells_nothing),
    T(a_user_who_is_not_hidden_tells_nothing),
    T(unhiding_tells_the_bouncer_once_the_real_host_is_shown),
    T(unhiding_that_changes_nothing_tells_nothing),
    T(another_servers_user_with_no_name_is_cloaked_by_address),
    T(another_servers_ipv6_user_with_no_name_is_cloaked_by_address),
    T(a_user_given_another_address_is_cloaked_by_address),
    T(a_user_without_an_address_is_cloaked_by_its_host),
    T(another_servers_user_with_a_name_is_cloaked_by_name),
  };
#undef T
  return cmocka_run_group_tests(tests, NULL, NULL);
}
