/*
 * chathistory_ops_cmocka.c - the chathistory ops override's channel
 * operator
 *
 * With CHATHISTORY_OPS_OVERRIDE a channel operator may read what the
 * history otherwise hides from a member (has_ops_override()).  A bouncer
 * device of ours is a channel operator by its primary's status (#305),
 * not by its own alias membership's, which may be stale: the override
 * reads the membership channel.c's find_acting_member() gives.  That
 * rule is reveal_handlers' test; here it is set apart from the client's
 * own membership, so a case sees which one the override reads.
 *
 * m_chathistory.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_absence_cmocka does), so the
 * program keeps only what has_ops_override() reaches; the rest of the
 * ircd it reaches is the test's, below.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../m_chathistory.c"

/* ------------------------------------------------------------------ */
/* The ircd around the override                                        */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;

static struct Channel *the_chan;
static struct Membership own_member;     /* the client's own */
static struct Membership acting;         /* what it acts by */

int feature_bool(enum Feature feat)
{
  return feat == FEAT_CHATHISTORY_OPS_OVERRIDE;
}
int feature_int(enum Feature feat) { (void)feat; return 0; }

struct Membership *find_member_link(struct Channel *chptr,
                                    const struct Client *cptr)
{
  (void)cptr;
  return chptr == the_chan ? &own_member : NULL;
}

struct Membership *find_acting_member(struct Channel *chptr,
                                      struct Client *cptr)
{
  (void)cptr;
  return chptr == the_chan ? &acting : NULL;
}

void debug(int level, const char *form, ...) { (void)level; (void)form; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static struct Client client;
static struct Connection con;
static struct User user;

static int setup(void **state)
{
  (void)state;
  memset(&client, 0, sizeof(client));
  memset(&con, 0, sizeof(con));
  memset(&user, 0, sizeof(user));
  cli_connect(&client) = &con;      /* IsLocOp() reads the connection */
  cli_user(&client) = &user;
  cli_status(&client) = STAT_USER;
  the_chan = calloc(1, sizeof(*the_chan) + 8);
  strcpy(the_chan->chname, "#c");
  memset(&own_member, 0, sizeof(own_member));
  memset(&acting, 0, sizeof(acting));
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  free(the_chan);
  the_chan = NULL;
  return 0;
}

/** Its own membership says op, the one it acts by does not: no
 * override. */
static void a_stale_own_op_has_no_override(void **state)
{
  (void)state;
  own_member.status = CHFL_CHANOP;
  acting.status = 0;
  assert_int_equal(has_ops_override(&client, the_chan), 0);
}

/** The membership it acts by is op (its primary's), its own not yet:
 * the override. */
static void the_acting_op_has_the_override(void **state)
{
  (void)state;
  own_member.status = 0;
  acting.status = CHFL_CHANOP;
  assert_int_equal(has_ops_override(&client, the_chan), 1);
}

/** A zombie membership is no operator. */
static void a_zombie_op_has_no_override(void **state)
{
  (void)state;
  acting.status = CHFL_CHANOP | CHFL_ZOMBIE;
  assert_int_equal(has_ops_override(&client, the_chan), 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_stale_own_op_has_no_override, setup, teardown),
    cmocka_unit_test_setup_teardown(the_acting_op_has_the_override, setup, teardown),
    cmocka_unit_test_setup_teardown(a_zombie_op_has_no_override, setup, teardown),
  };
  return cmocka_run_group_tests_name("chathistory_ops", tests, NULL, NULL);
}
