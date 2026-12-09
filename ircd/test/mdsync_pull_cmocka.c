/*
 * mdsync_pull_cmocka.c - the attach pull's de-duplication window (M7)
 *
 * An account that attaches is pulled ("MD ? 0 <scope> <acct>") from every
 * direct IRCv3-aware link, at most once per MDSYNC_PULL_INTERVAL.  The
 * window is per link: a link that was split off at the last pull, and is
 * back within the interval, still has rows only it holds (written during
 * the split, for an account offline at the relink, so no end-of-burst
 * sweep covers it).  These cases hold mdsync_on_attach to that, on the
 * REAL code:
 *
 *  - a second attach within the window asks no link already asked;
 *  - a link that came up after the first pull is asked at the second;
 *  - a link that dropped and came back is a new link, and is asked;
 *  - once the window has passed every link is asked again;
 *  - the CLEAR pull back (mdsync_pullback_due) keeps a window of its own:
 *    an attach pull of the link does not stand in for it (it may have come
 *    before the floor), and it is made once per link per window.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_absence_cmocka does), so the
 * program keeps only what the attach pull reaches; the rest of the ircd
 * it reaches is the test's, below.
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

#include "../metadata_sync.c"

#define T0    ((time_t)1700000000)

/* ------------------------------------------------------------------ */
/* The ircd around the attach pull                                     */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;

int metadata_lmdb_is_available(void) { return 1; }
void db_casefold_bytes(char *out, const char *in, size_t len)
{
  size_t i;
  for (i = 0; i < len; i++)
    out[i] = (in[i] >= 'A' && in[i] <= 'Z') ? in[i] - 'A' + 'a' : in[i];
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/** The pulls sent: which link, and the line. */
#define MAX_SENT 16
static struct { struct Client *to; char line[128]; } sent[MAX_SENT];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list ap;
  (void)from; (void)cmd; (void)tok;
  assert_true(n_sent < MAX_SENT);
  va_start(ap, pattern);
  vsnprintf(sent[n_sent].line, sizeof(sent[n_sent].line), pattern, ap);
  va_end(ap);
  sent[n_sent++].to = to;
}

/* ------------------------------------------------------------------ */
/* A server with links, and a local user                               */
/* ------------------------------------------------------------------ */

static struct Server me_serv;
static struct Connection me_con, user_con;
static struct Client user;

/** One direct link: its Client, Server and place in me's down list. */
struct link {
  struct Client cli;
  struct Server serv;
  struct Connection con;
  struct DLink dl;
};
static struct link b, c;

static void link_up(struct link *l)
{
  memset(l, 0, sizeof(*l));
  cli_serv(&l->cli) = &l->serv;
  cli_connect(&l->cli) = &l->con;
  cli_from(&l->cli) = &l->cli;
  SetIRCv3Aware(&l->cli);
  l->dl.value.cptr = &l->cli;
  l->dl.next = me_serv.down;
  if (me_serv.down)
    me_serv.down->prev = &l->dl;
  me_serv.down = &l->dl;
}

static void link_down(struct link *l)
{
  if (l->dl.prev)
    l->dl.prev->next = l->dl.next;
  else
    me_serv.down = l->dl.next;
  if (l->dl.next)
    l->dl.next->prev = l->dl.prev;
  mdsync_link_free(&l->cli);
}

/** How many pulls went to @a l since the last reset. */
static int pulls_to(struct link *l)
{
  int i, n = 0;
  for (i = 0; i < n_sent; i++)
    if (sent[i].to == &l->cli) {
      assert_string_equal(sent[i].line, "? 0 A Ann");
      n++;
    }
  return n;
}

static void attach(void)
{
  n_sent = 0;
  mdsync_on_attach(&user, "Ann");
}

static int setup(void **state)
{
  (void)state;
  CurrentTime = T0;
  memset(&me, 0, sizeof(me));
  memset(&me_serv, 0, sizeof(me_serv));
  cli_serv(&me) = &me_serv;
  memset(&user, 0, sizeof(user));
  cli_connect(&user) = &user_con;
  cli_from(&user) = &user;          /* MyConnect: scope A */
  memset(mdsync_pull_table, 0, sizeof(mdsync_pull_table));
  mdsync_pull_table_used = 0;
  n_sent = 0;
  return 0;
}

static int teardown(void **state)
{
  struct DLink *lp;
  (void)state;
  for (lp = me_serv.down; lp; lp = lp->next)
    mdsync_link_free(lp->value.cptr);
  me_serv.down = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** Within the window a link already asked is not asked again. */
static void an_attach_within_the_window_asks_no_link_twice(void **state)
{
  (void)state;
  link_up(&b);
  attach();
  assert_int_equal(pulls_to(&b), 1);
  CurrentTime += 10;
  attach();
  assert_int_equal(n_sent, 0);
}

/** C, split off at the first pull, is asked once it is back. */
static void a_link_up_since_the_last_pull_is_asked(void **state)
{
  (void)state;
  link_up(&b);
  attach();
  assert_int_equal(pulls_to(&b), 1);

  link_up(&c);
  CurrentTime += 10;
  attach();
  assert_int_equal(pulls_to(&c), 1);
  assert_int_equal(pulls_to(&b), 0);
}

/** A link that drops and comes back is a new link to the window. */
static void a_link_that_came_back_is_asked_again(void **state)
{
  (void)state;
  link_up(&b);
  link_up(&c);
  attach();
  assert_int_equal(pulls_to(&b), 1);
  assert_int_equal(pulls_to(&c), 1);

  link_down(&c);
  link_up(&c);                      /* C again: a new connection, at the
                                     * same address -- told apart by its id */
  CurrentTime += 10;
  attach();
  assert_int_equal(pulls_to(&c), 1);
  assert_int_equal(pulls_to(&b), 0);
}

/** Past the window every link is asked again. */
static void past_the_window_every_link_is_asked(void **state)
{
  (void)state;
  link_up(&b);
  link_up(&c);
  attach();
  CurrentTime += MDSYNC_PULL_INTERVAL;
  attach();
  assert_int_equal(pulls_to(&b), 1);
  assert_int_equal(pulls_to(&c), 1);
}

/** The pull back keeps its own per-link window (M7 fix round): the attach
 * pull that asked B does not stand in for it, and a pull back is made
 * once per link per window. */
static void a_pull_back_keeps_its_own_window(void **state)
{
  (void)state;
  link_up(&b);
  attach();                                     /* asks B */
  link_up(&c);
  assert_int_equal(mdsync_pullback_due(&b.cli, "ann"), 1);
  assert_int_equal(mdsync_pullback_due(&b.cli, "ANN"), 0);
  assert_int_equal(mdsync_pullback_due(&c.cli, "ann"), 1);
  assert_int_equal(mdsync_pullback_due(&c.cli, "ann"), 0);
  CurrentTime += MDSYNC_PULL_INTERVAL;
  assert_int_equal(mdsync_pullback_due(&b.cli, "ann"), 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_attach_within_the_window_asks_no_link_twice, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_up_since_the_last_pull_is_asked, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_that_came_back_is_asked_again, setup, teardown),
    cmocka_unit_test_setup_teardown(past_the_window_every_link_is_asked, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pull_back_keeps_its_own_window, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
