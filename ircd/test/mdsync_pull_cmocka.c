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
 *    before the floor), and it is made once per link per window;
 *  - (M2) an attach, local or remote, and the end-of-burst sweep ask for
 *    rows and read markers;
 *  - (M2) the answer's read-marker walk sends the newest markers and
 *    stops after MDSYNC_MAX_MARKER_VISIT of them, however many the
 *    account has;
 *  - an answer that leaves markers out logs one line that says what it
 *    left out: the rows read and the markers sent, and for a walk that
 *    stopped at its bound that it goes in target-name order;
 *  - a row the store holds that is no marker (a timestamp too long for
 *    one: a server's MR line is stored as it came) counts against the
 *    walk's bound like any other, and the line says how many there were;
 *  - each of the two lines is written once per link per
 *    MDSYNC_LIMIT_NOTICE_INTERVAL_S, with the count of the answers that
 *    went unlogged since the last.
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

#include "ircd_snprintf.h"

#define T0    ((time_t)1700000000)

/* ------------------------------------------------------------------ */
/* The ircd around the attach pull                                     */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;

int metadata_lmdb_is_available(void) { return 1; }
void db_casefold_bytes(char *out, const char *in, size_t len)
{
  size_t i;
  for (i = 0; i < len; i++)
    out[i] = (in[i] >= 'A' && in[i] <= 'Z') ? in[i] - 'A' + 'a' : in[i];
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }

/** The warnings logged: how many, and the text of the last. */
static int n_warned;
static char warned[512];

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list vl;
  (void)subsys; (void)flags;
  if (severity != L_WARNING)
    return;
  n_warned++;
  va_start(vl, fmt);
  ircd_vsnprintf(0, warned, sizeof(warned), fmt, vl);
  va_end(vl);
}

/* The end-of-burst sweep lives in the same file, and an answer's walk
 * pulls its timer and its oper notices into the link.  Nothing these
 * cases do starts a sweep, so nothing here is reached with one waiting. */
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  (void)one; (void)mask; (void)pattern;
}
struct Timer *timer_init(struct Timer *timer) { return timer; }
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{
  (void)timer; (void)call; (void)data; (void)type; (void)value;
}

/** The pulls sent: which link, and the line.  Room for a pull answer:
 * MDSYNC_MAX_MARKERS MR lines and its closing line. */
#define MAX_SENT (MDSYNC_MAX_MARKERS + 16)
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

/* The store an answer reads: no rows, no CLEAR floor, and the read
 * markers the case sets -- n_markers of them, target "#t<i>", at the
 * timestamp marker_ts(i).  Walked in target order, as the store does,
 * until the callback asks it to stop.  Ahead of them sort n_unreadable
 * rows that are no marker (a timestamp too long for one), handed over
 * with no target and no timestamp, as the store does. */
static int n_markers;
static int n_unreadable;
/** The walk ends in a store error (-1), after the rows it handed over. */
static int walk_fails;
static int marker_ts_of(int i);
static int markers_visited;       /* the rows the walk read */

int metadata_account_foreach_version(const char *account,
    int (*cb)(const char *key, const struct md_version *v, void *arg),
    void *arg)
{
  (void)account; (void)cb; (void)arg;
  return 0;
}

int metadata_readmarker_foreach(const char *account,
    int (*cb)(const char *target, const char *ts, void *arg), void *arg)
{
  char target[16], ts[32];
  int i;
  (void)account;
  markers_visited = 0;
  for (i = 0; i < n_unreadable; i++) {
    markers_visited++;
    if (cb(NULL, NULL, arg) != 0)
      return markers_visited;
  }
  for (i = 0; i < n_markers; i++) {
    snprintf(target, sizeof(target), "#t%05d", i);
    snprintf(ts, sizeof(ts), "%010d.000", marker_ts_of(i));
    markers_visited++;
    if (cb(target, ts, arg) != 0)
      break;
  }
  return walk_fails ? -1 : markers_visited;
}

int metadata_account_floor_in_force(const char *account)
{
  (void)account;
  return 0;
}

/* The CLEAR floor an answer sends after its rows (M4): none here, and
 * the switch that sends one is off. */
int metadata_account_floor_get(const char *account, struct md_stamp *out)
{
  (void)account; (void)out;
  return 0;
}
int metadata_floor_alive(const struct md_stamp *st) { (void)st; return 0; }
int feature_bool(enum Feature feat) { (void)feat; return 0; }

struct Channel *hSeekChannel(const char *name)
{
  (void)name;
  return NULL;
}

/* Reached only through a row, and the store above has none. */
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)one; (void)pattern;
  fail();
}
int md_stamp_format(char *buf, size_t len, const struct md_stamp *st)
{
  (void)buf; (void)len; (void)st;
  fail();
  return 0;
}
int md_key_replicable(const char *key)
{
  (void)key;
  fail();
  return 0;
}
int md_topn_insert(struct md_stamp *kept, int *slot, int *count, int cap,
                   const struct md_stamp *st)
{
  (void)kept; (void)slot; (void)count; (void)cap; (void)st;
  fail();
  return -1;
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
  n_warned = 0;
  warned[0] = '\0';
  n_unreadable = 0;
  walk_fails = 0;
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

/** M2: a remote attach asks for rows and read markers too ('A'): this
 * server stores and relays the markers, and in a chain that is how a
 * split-era marker on the far side reaches the account's own server. */
static void a_remote_attach_asks_for_markers_too(void **state)
{
  static struct Client remote;
  (void)state;
  link_up(&b);
  link_up(&c);
  memset(&remote, 0, sizeof(remote));
  cli_connect(&remote) = &c.con;               /* a user behind C */
  n_sent = 0;
  mdsync_on_attach(&remote, "Ann");
  assert_int_equal(pulls_to(&b), 1);            /* "? 0 A Ann" */
  assert_int_equal(pulls_to(&c), 1);
}

/** M2: the end-of-burst sweep asks for every account's rows and read
 * markers ('A'), whether or not a client of it is here.  Ann is on C's
 * side, with no client here: before M2 the sweep asked her at 'R'. */
static void the_sweep_asks_for_markers_too(void **state)
{
  static struct User u;
  static struct Client remote;
  (void)state;
  link_up(&b);
  link_up(&c);
  memset(&u, 0, sizeof(u));
  memset(&remote, 0, sizeof(remote));
  strcpy(u.account, "Ann");
  cli_user(&remote) = &u;
  cli_status(&remote) = STAT_USER;
  cli_connect(&remote) = &c.con;                /* a user behind C */
  SetAccount(&remote);
  GlobalClientList = &remote;
  n_sent = 0;
  mdsync_link_eob(&b.cli);
  GlobalClientList = NULL;
  assert_int_equal(n_sent, 1);
  assert_ptr_equal(sent[0].to, &b.cli);
  assert_string_equal(sent[0].line, "? 1 A ann");
  n_sent = 0;
  mdsync_on_attach(&remote, "Ann");             /* the sweep noted it */
  assert_int_equal(pulls_to(&b), 0);
  assert_int_equal(pulls_to(&c), 1);
}

/** M2 fix round: the sweep asks the accounts with a client here first,
 * and notes an account as its batch goes.  One still queued behind the
 * first batch has not been asked: an attach of it asks the link itself;
 * one in the batch out is not asked twice. */
static void the_sweep_notes_a_batch_as_it_goes(void **state)
{
  static struct User uu[21];
  static struct Client rc[20];
  char name[8];
  const char *queued = NULL;
  int i;
  (void)state;

  link_up(&b);
  memset(uu, 0, sizeof(uu));
  memset(rc, 0, sizeof(rc));
  GlobalClientList = NULL;
  for (i = 0; i < 20; i++) {                    /* remote: on b's side */
    snprintf(uu[i].account, sizeof(uu[i].account), "r%02d", i);
    cli_user(&rc[i]) = &uu[i];
    cli_status(&rc[i]) = STAT_USER;
    cli_connect(&rc[i]) = &b.con;               /* from b */
    SetAccount(&rc[i]);
    cli_next(&rc[i]) = i < 19 ? &rc[i + 1] : &user;
  }
  strcpy(uu[20].account, "Ann");                /* ours, listed last */
  cli_user(&user) = &uu[20];
  cli_status(&user) = STAT_USER;
  SetAccount(&user);
  cli_next(&user) = NULL;
  GlobalClientList = &rc[0];

  n_sent = 0;
  mdsync_link_eob(&b.cli);
  GlobalClientList = NULL;
  assert_int_equal(n_sent, 1);
  assert_ptr_equal(sent[0].to, &b.cli);
  assert_int_equal(strncmp(sent[0].line, "? 1 A ann,", 10), 0);   /* ours first */

  for (i = 0; i < 20 && !queued; i++) {
    snprintf(name, sizeof(name), ",r%02d", i);
    if (!strstr(sent[0].line, name))
      queued = uu[i].account;
  }
  assert_non_null(queued);                      /* 21 accounts: 5 wait */

  n_sent = 0;
  mdsync_on_attach(&user, "Ann");               /* in the batch out */
  assert_int_equal(n_sent, 0);
  for (i = 0; i < 20; i++)
    if (uu[i].account == queued)
      break;
  mdsync_on_attach(&rc[i], queued);             /* queued: not asked yet */
  assert_int_equal(n_sent, 1);
  assert_ptr_equal(sent[0].to, &b.cli);
}

/* ------------------------------------------------------------------ */
/* The answer's read-marker walk                                       */
/* ------------------------------------------------------------------ */

static int marker_order;   /* 0: rising with the target, 1: shuffled */

static int marker_ts_of(int i)
{
  if (marker_order == 0)
    return 1000000 + i;
  return 1000000 + (int)(((unsigned int)i * 7919u) % (unsigned int)n_markers);
}

/** M2 fix round: with every pull asking 'A', an account with very many
 * markers must not stall each answer.  The walk stops after
 * MDSYNC_MAX_MARKER_VISIT markers and sends the newest it saw. */
static void the_marker_walk_stops_at_its_visit_cap(void **state)
{
  (void)state;
  link_up(&b);
  marker_order = 0;
  n_markers = MDSYNC_MAX_MARKER_VISIT + 5000;
  n_sent = 0;
  mdsync_answer_pull(&b.cli, 7, 'A', (char *[]){ "Ann" }, 1);
  assert_int_equal(markers_visited, MDSYNC_MAX_MARKER_VISIT + 1);
  assert_int_equal(n_sent, MDSYNC_MAX_MARKERS + 1);
  assert_string_equal(sent[0].line, "Ann #t07936 0001007936.000");
  assert_string_equal(sent[MDSYNC_MAX_MARKERS - 1].line,
                      "Ann #t08191 0001008191.000");
  assert_string_equal(sent[MDSYNC_MAX_MARKERS].line, ". 7");
}

/** The walk keeps the newest MDSYNC_MAX_MARKERS whatever order their
 * timestamps come in, and sends them oldest first.  Marker i's timestamp
 * is 1000000 + (i * 7919 % 1000), a permutation of 0..999, so the newest
 * are those whose permuted value is 744..999. */
static void the_answer_sends_the_newest_markers(void **state)
{
  char line[64];
  int i, k;
  (void)state;
  link_up(&b);
  marker_order = 1;
  n_markers = 1000;
  n_sent = 0;
  mdsync_answer_pull(&b.cli, 7, 'A', (char *[]){ "Ann" }, 1);
  assert_int_equal(markers_visited, n_markers);
  assert_int_equal(n_sent, MDSYNC_MAX_MARKERS + 1);
  for (i = 0; i < MDSYNC_MAX_MARKERS; i++) {
    for (k = 0; k < n_markers; k++)
      if (marker_ts_of(k) == 1000000 + 744 + i)
        break;
    snprintf(line, sizeof(line), "Ann #t%05d %010d.000", k,
             marker_ts_of(k));
    assert_ptr_equal(sent[i].to, &b.cli);
    assert_string_equal(sent[i].line, line);
  }
  assert_string_equal(sent[MDSYNC_MAX_MARKERS].line, ". 7");
}

/* ------------------------------------------------------------------ */
/* What an answer that leaves markers out logs                         */
/* ------------------------------------------------------------------ */

/** Answer @a l's pull of @a account from a store of @a n markers. */
static void answer_to(struct link *l, const char *account, int n, int order)
{
  char name[ACCOUNTLEN + 1];
  char *names[1];

  ircd_strncpy(name, account, sizeof(name));
  names[0] = name;
  marker_order = order;
  n_markers = n;
  n_sent = 0;
  mdsync_answer_pull(&l->cli, 7, 'A', names, 1);
}

/** Answer B's. */
static void answer(const char *account, int n, int order)
{
  answer_to(&b, account, n, order);
}

/** A walk that stopped at its bound says so in ONE line: the rows it
 * read, the markers it sent, and that it goes in target-name order, so
 * the reader knows the targets sorting later were not looked at. */
static void a_stopped_walk_says_what_it_left_out(void **state)
{
  char want[64];
  (void)state;
  link_up(&b);
  strcpy(cli_name(&b.cli), "b.test");
  answer("Ann", MDSYNC_MAX_MARKER_VISIT + 5000, 0);
  assert_int_equal(n_warned, 1);
  assert_non_null(strstr(warned, "account Ann"));
  assert_non_null(strstr(warned, "b.test"));
  snprintf(want, sizeof(want), "bound of %d rows", MDSYNC_MAX_MARKER_VISIT);
  assert_non_null(strstr(warned, want));
  snprintf(want, sizeof(want), " %d sent (the newest", MDSYNC_MAX_MARKERS);
  assert_non_null(strstr(warned, want));
  assert_non_null(strstr(warned, "target-name order"));
  assert_non_null(strstr(warned, "not looked at"));
}

/** An answer cut to the newest markers, every one of them read, says how
 * many rows it read and how many markers it sent -- and nothing of
 * targets not looked at: it looked at them all. */
static void a_cut_answer_says_how_many_it_read_and_sent(void **state)
{
  char want[64];
  (void)state;
  link_up(&b);
  strcpy(cli_name(&b.cli), "b.test");
  answer("Ann", 1000, 1);
  assert_int_equal(n_warned, 1);
  assert_non_null(strstr(warned, "account Ann"));
  assert_non_null(strstr(warned, "b.test"));
  assert_non_null(strstr(warned, "1000 rows read"));
  snprintf(want, sizeof(want), " %d sent (the newest", MDSYNC_MAX_MARKERS);
  assert_non_null(strstr(warned, want));
  assert_null(strstr(warned, "not looked at"));
}

/** A store error in the marker walk is not "every marker sent": the
 * answer still sends the markers the walk handed over, and the log says
 * the walk failed and the rest was not read. */
static void a_failed_marker_walk_is_said(void **state)
{
  (void)state;
  link_up(&b);
  strcpy(cli_name(&b.cli), "b.test");
  walk_fails = 1;
  answer("Ann", 10, 0);
  assert_int_equal(n_warned, 1);
  assert_non_null(strstr(warned, "account Ann"));
  assert_non_null(strstr(warned, "b.test"));
  assert_non_null(strstr(warned, "walk failed"));
  assert_non_null(strstr(warned, "10 rows read"));
}

/** An answer that sends every marker the account has logs nothing: one
 * marker more than it carries is the first that does. */
static void a_whole_answer_logs_nothing(void **state)
{
  (void)state;
  link_up(&b);
  answer("Ann", MDSYNC_MAX_MARKERS, 1);
  assert_int_equal(n_sent, MDSYNC_MAX_MARKERS + 1);
  assert_int_equal(n_warned, 0);
  answer("Ann", MDSYNC_MAX_MARKERS + 1, 1);
  assert_int_equal(n_sent, MDSYNC_MAX_MARKERS + 1);
  assert_int_equal(n_warned, 1);
}

/** A row that is no marker counts against the walk's bound like any
 * other row read.  6000 of them sort ahead of 5000 markers: the walk
 * ends at its bound all the same -- the 6000 and the first 2192 markers,
 * the newest 256 of which are sent -- and the line says how many rows
 * could not be sent.  (Uncounted, the walk read all 11000.) */
static void a_row_that_is_no_marker_counts_against_the_bound(void **state)
{
  (void)state;
  link_up(&b);
  n_unreadable = 6000;
  answer("Ann", 5000, 0);
  assert_int_equal(markers_visited, MDSYNC_MAX_MARKER_VISIT + 1);
  assert_int_equal(n_sent, MDSYNC_MAX_MARKERS + 1);
  assert_string_equal(sent[0].line, "Ann #t01936 0001001936.000");
  assert_string_equal(sent[MDSYNC_MAX_MARKERS - 1].line,
                      "Ann #t02191 0001002191.000");
  assert_string_equal(sent[MDSYNC_MAX_MARKERS].line, ". 7");
  assert_int_equal(n_warned, 1);
  assert_non_null(strstr(warned, "stopped at its bound"));
  assert_non_null(strstr(warned, " 256 sent"));
  assert_non_null(strstr(warned, " 6000 could not be sent"));
}

/** Under both bounds too, an answer that holds back a row that is no
 * marker says so: every marker went, and three rows did not. */
static void rows_that_are_no_marker_are_logged(void **state)
{
  (void)state;
  link_up(&b);
  n_unreadable = 3;
  answer("Ann", 10, 0);
  assert_int_equal(markers_visited, 13);
  assert_int_equal(n_sent, 10 + 1);
  assert_int_equal(n_warned, 1);
  assert_non_null(strstr(warned, "13 rows read"));
  assert_non_null(strstr(warned, " 10 sent"));
  assert_non_null(strstr(warned, " 3 could not be sent"));
}

/* ------------------------------------------------------------------ */
/* How often those lines are written                                   */
/* ------------------------------------------------------------------ */

/** With every attach and every sweep asking for markers, an account that
 * holds more than an answer carries is answered so at each of its logins,
 * on every server, for every link.  The line is written once per link per
 * MDSYNC_LIMIT_NOTICE_INTERVAL_S, whichever account the answer is for;
 * the answers between are counted, and the next line carries the count.
 * Another link has its own interval; an answer that leaves nothing out
 * is not counted. */
static void a_cut_answer_is_logged_once_per_link_per_interval(void **state)
{
  (void)state;
  link_up(&b);
  link_up(&c);
  strcpy(cli_name(&b.cli), "b.test");
  strcpy(cli_name(&c.cli), "c.test");

  answer_to(&b, "Ann", 1000, 1);
  assert_int_equal(n_warned, 1);
  assert_non_null(strstr(warned, "account Ann"));
  assert_non_null(strstr(warned, "b.test"));
  assert_non_null(strstr(warned, "(0 more "));

  CurrentTime += 10;
  answer_to(&b, "Ann", 1000, 1);                /* her next login */
  assert_int_equal(n_warned, 1);
  assert_int_equal(n_sent, MDSYNC_MAX_MARKERS + 1);   /* answered all the same */
  answer_to(&b, "Bob", 1000, 1);                /* another account */
  assert_int_equal(n_warned, 1);
  answer_to(&b, "Dee", 10, 0);                  /* nothing left out */
  assert_int_equal(n_warned, 1);

  answer_to(&c, "Ann", 1000, 1);                /* another link */
  assert_int_equal(n_warned, 2);
  assert_non_null(strstr(warned, "c.test"));
  assert_non_null(strstr(warned, "(0 more "));

  CurrentTime = T0 + MDSYNC_LIMIT_NOTICE_INTERVAL_S - 1;
  answer_to(&b, "Ann", 1000, 1);
  assert_int_equal(n_warned, 2);

  CurrentTime = T0 + MDSYNC_LIMIT_NOTICE_INTERVAL_S;
  answer_to(&b, "Bob", 1000, 1);
  assert_int_equal(n_warned, 3);
  assert_non_null(strstr(warned, "account Bob"));
  assert_non_null(strstr(warned, "b.test"));
  assert_non_null(strstr(warned, "(3 more "));  /* Ann, Bob, Ann */

  CurrentTime += 1;
  answer_to(&b, "Ann", 1000, 1);                /* a new interval */
  assert_int_equal(n_warned, 3);
}

/** The rows a link sends that this server refuses, and the "!sessid"
 * rows it can place on no client, are logged the same way, each kind
 * with its own interval and count. */
static void refused_rows_are_logged_once_per_link_per_interval(void **state)
{
  int i;

  (void)state;
  link_up(&b);
  for (i = 0; i < 50; i++) {
    mdsync_limit_notice(&b.cli, "=Ann", "key", "value is not UTF-8");
    if (i < 30)
      mdsync_session_miss_notice(&b.cli, &b.cli, "!sid", "key", 0, 0);
  }
  assert_int_equal(n_warned, 2);

  CurrentTime += MDSYNC_LIMIT_NOTICE_INTERVAL_S;
  mdsync_limit_notice(&b.cli, "=Bob", "color", "value is not UTF-8");
  assert_int_equal(n_warned, 3);
  assert_non_null(strstr(warned, "=Bob/color"));
  assert_non_null(strstr(warned, "(49 more "));
  mdsync_session_miss_notice(&b.cli, &b.cli, "!sid2", "key", 0, 0);
  assert_int_equal(n_warned, 4);
  assert_non_null(strstr(warned, "!sid2/key"));
  assert_non_null(strstr(warned, "(29 more "));
}

/** The line of a walk that stopped at its bound keeps an interval of its
 * own: a cut answer just logged does not hold it back (it is the one that
 * says targets were not looked at), and it is itself written once per
 * link per interval, with its own count. */
static void a_stopped_walk_keeps_its_own_interval(void **state)
{
  (void)state;
  link_up(&b);
  answer_to(&b, "Ann", 1000, 1);
  assert_int_equal(n_warned, 1);
  assert_null(strstr(warned, "stopped at its bound"));

  answer_to(&b, "Bob", MDSYNC_MAX_MARKER_VISIT + 1, 0);
  assert_int_equal(n_warned, 2);
  assert_non_null(strstr(warned, "stopped at its bound"));
  assert_non_null(strstr(warned, "(0 more "));
  answer_to(&b, "Cid", MDSYNC_MAX_MARKER_VISIT + 1, 0);
  assert_int_equal(n_warned, 2);

  CurrentTime += MDSYNC_LIMIT_NOTICE_INTERVAL_S;
  answer_to(&b, "Cid", MDSYNC_MAX_MARKER_VISIT + 1, 0);
  assert_int_equal(n_warned, 3);
  assert_non_null(strstr(warned, "account Cid"));
  assert_non_null(strstr(warned, "stopped at its bound"));
  assert_non_null(strstr(warned, "(1 more "));
}

/** A clock set back past the last line does not silence the next one
 * until the clock has caught up. */
static void a_clock_set_back_does_not_silence_the_line(void **state)
{
  (void)state;
  link_up(&b);
  answer_to(&b, "Ann", 1000, 1);
  assert_int_equal(n_warned, 1);
  CurrentTime = T0 - 3600;
  answer_to(&b, "Ann", 1000, 1);
  assert_int_equal(n_warned, 2);
  CurrentTime += 10;                            /* from there, as before */
  answer_to(&b, "Ann", 1000, 1);
  assert_int_equal(n_warned, 2);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_attach_within_the_window_asks_no_link_twice, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_up_since_the_last_pull_is_asked, setup, teardown),
    cmocka_unit_test_setup_teardown(a_link_that_came_back_is_asked_again, setup, teardown),
    cmocka_unit_test_setup_teardown(past_the_window_every_link_is_asked, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pull_back_keeps_its_own_window, setup, teardown),
    cmocka_unit_test_setup_teardown(a_remote_attach_asks_for_markers_too, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_asks_for_markers_too, setup, teardown),
    cmocka_unit_test_setup_teardown(the_sweep_notes_a_batch_as_it_goes, setup, teardown),
    cmocka_unit_test_setup_teardown(the_marker_walk_stops_at_its_visit_cap, setup, teardown),
    cmocka_unit_test_setup_teardown(the_answer_sends_the_newest_markers, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stopped_walk_says_what_it_left_out, setup, teardown),
    cmocka_unit_test_setup_teardown(a_cut_answer_says_how_many_it_read_and_sent, setup, teardown),
    cmocka_unit_test_setup_teardown(a_failed_marker_walk_is_said, setup, teardown),
    cmocka_unit_test_setup_teardown(a_whole_answer_logs_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_that_is_no_marker_counts_against_the_bound, setup, teardown),
    cmocka_unit_test_setup_teardown(rows_that_are_no_marker_are_logged, setup, teardown),
    cmocka_unit_test_setup_teardown(a_cut_answer_is_logged_once_per_link_per_interval, setup, teardown),
    cmocka_unit_test_setup_teardown(refused_rows_are_logged_once_per_link_per_interval, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stopped_walk_keeps_its_own_interval, setup, teardown),
    cmocka_unit_test_setup_teardown(a_clock_set_back_does_not_silence_the_line, setup, teardown),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
