/*
 * ban_reason_cmocka.c - the REAL gline_modify(), shun_modify() and
 * zline_modify(): a new reason that differs from the old one only in case
 * is a change, kept here and sent on; the same reason is not.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "bouncer_session.h"
#include "client.h"
#include "gline.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "s_bsd.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "send.h"
#include "shun.h"
#include "zline.h"

/* ------------------------------------------------------------------ */
/* The ircd around them                                                */
/* ------------------------------------------------------------------ */

struct Client me;
time_t CurrentTime = 1700000000;
time_t TSoffset;
int log_inassert;
int HighestFd = -1;
struct Client *LocalClientArray[MAXCONNECTIONS];

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}
int feature_bool(enum Feature feat) { return 1; }
int send_reply(struct Client *to, int reply, ...) { return 0; }
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...) {}
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...) {}
void sendto_opmask_butone_global(struct Client *one, unsigned int mask,
                                 const char *pattern, ...) {}
int find_except_conf(struct Client *cptr, int flags) { return 0; }
const char *get_client_name(const struct Client *sptr, int showip) { return ""; }
int exit_client(struct Client *cptr, struct Client *bcptr,
                struct Client *sptr, const char *comment) { return 0; }
int bounce_forced_exit(struct Client *cptr, struct Client *victim,
                       enum bounce_forced_exit kind,
                       const char *comment) { return 0; }
/* The clients a ban is asked about: none here. */
int bounce_ban_slots(void) { return 0; }
struct Client *bounce_ban_slot(int i) { return NULL; }

static int sent;                /* changes sent to the other servers */
void sendcmdto_serv_butone(struct Client *from, const char *cmd,
                           const char *tok, struct Client *one,
                           const char *pattern, ...)
{
  sent++;
}

/* ------------------------------------------------------------------ */

static struct Client peer;

static int setup(void **state)
{
  cli_status(&peer) = STAT_SERVER;
  sent = 0;
  return 0;
}

static void gline_reason(void **state)
{
  struct Gline g = { 0 };

  g.gl_user = "*";
  g.gl_host = "host.example";
  g.gl_reason = strdup("no SPAM here");
  g.gl_expire = g.gl_lifetime = CurrentTime + 100;

  gline_modify(&peer, &peer, &g, GLINE_MODIFY, "no SPAM here", 0, 1, 0,
               GLINE_REASON);
  assert_int_equal(sent, 0);
  gline_modify(&peer, &peer, &g, GLINE_MODIFY, "No spam here", 0, 2, 0,
               GLINE_REASON);
  assert_string_equal(g.gl_reason, "No spam here");
  assert_int_equal(sent, 1);
  free(g.gl_reason);
}

static void shun_reason(void **state)
{
  struct Shun s = { 0 };

  s.sh_user = "*";
  s.sh_host = "host.example";
  s.sh_reason = strdup("no SPAM here");
  s.sh_expire = s.sh_lifetime = CurrentTime + 100;

  shun_modify(&peer, &peer, &s, SHUN_MODIFY, "no SPAM here", 0, 1, 0,
              SHUN_REASON);
  assert_int_equal(sent, 0);
  shun_modify(&peer, &peer, &s, SHUN_MODIFY, "No spam here", 0, 2, 0,
              SHUN_REASON);
  assert_string_equal(s.sh_reason, "No spam here");
  assert_int_equal(sent, 1);
  free(s.sh_reason);
}

static void zline_reason(void **state)
{
  struct Zline z = { 0 };

  z.zl_mask = "192.0.2.1";
  z.zl_reason = strdup("no SPAM here");
  z.zl_expire = z.zl_lifetime = CurrentTime + 100;

  zline_modify(&peer, &peer, &z, ZLINE_MODIFY, "no SPAM here", 0, 1, 0,
               ZLINE_REASON);
  assert_int_equal(sent, 0);
  zline_modify(&peer, &peer, &z, ZLINE_MODIFY, "No spam here", 0, 2, 0,
               ZLINE_REASON);
  assert_string_equal(z.zl_reason, "No spam here");
  assert_int_equal(sent, 1);
  free(z.zl_reason);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(gline_reason, setup),
    cmocka_unit_test_setup(shun_reason, setup),
    cmocka_unit_test_setup(zline_reason, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
