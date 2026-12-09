/*
 * history_view_cmocka.c - a history walk on a thread pool worker
 *
 * The federated SEARCH responder scans the store on a worker (m_chathistory.c
 * struct SearchJob, store_job.h).  This runs the REAL history.c on a real
 * RocksDB store, with the real store_job.o and thread_pool.o, and checks
 * what the worker walk rests on:
 *
 *  - a walk through a view (history_view_open) returns the store as it
 *    was when the view was opened, whatever was stored since;
 *  - a match stays hidden when it was redacted in the view or is redacted
 *    now: a REDACT stored after the view hides it, and so does a
 *    redaction a trim has since deleted with its message;
 *  - a walk on a worker returns exactly the rows the same walk returned on
 *    the main thread at that moment, while the main thread keeps storing
 *    rows, redacting and moving its clock;
 *  - the worker walk reads no main-thread state: every stub below that
 *    stands for it (the channel table, features, the log, the notices)
 *    fails the test when a thread other than the main one calls it;
 *  - history_shutdown() with walks under way and jobs waiting: returns
 *    only once the running walks are out of the store, the others never
 *    run, and every view is given back before the store closes.
 *
 * And, on the same real store, the on-disk mark that this server has had a
 * storage peer (history_recv_peer_missing): it says one is missing for as
 * long as the stale-data limit (STALE_AFTER) runs from the last time one
 * was linked, after a restart too, and no longer.
 *
 * And the re-stamp a server MODE's re-date runs (history_restamp_incarnation):
 * the channel's rows of the previous timestamp move to the new one, and
 * rows of another era of the name, unstamped rows and the rows of channels
 * whose names share a prefix stay as they were; plus its cost for N rows.
 *
 * Built with -fsanitize=thread it is also the data-race check of that
 * path (the Makefile's plain build runs it as an ordinary suite).  The
 * search's own row hook is static in m_chathistory.c; the hook here does
 * what it does to the store: match on the text, then look the match's
 * redaction up.
 */
#include "config.h"

#include <dirent.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <cmocka.h>

#include "channel.h"
#include "chathistory_recv.h"
#include "client.h"
#include "crdt_hlc.h"
#include "db_env.h"
#include "db_txn.h"
#include "hash.h"
#include "history.h"
#include "ircd.h"
#include "ircd_events.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "send.h"
#include "stale.h"
#include "store_job.h"
#include "thread_pool.h"

/* ------------------------------------------------------------------ */
/* The ircd around history.c: main-thread state, every piece of it     */
/* ------------------------------------------------------------------ */

static pthread_t main_thread;
/** Calls into main-thread state from another thread (must stay 0). */
static int off_main_calls;

static void main_only(void)
{
  if (!pthread_equal(pthread_self(), main_thread))
    __atomic_add_fetch(&off_main_calls, 1, __ATOMIC_SEQ_CST);
}

int log_inassert;
static __thread int thread_muted;

void log_thread_mute(int on) { thread_muted = on ? 1 : 0; }
int log_thread_muted(void) { return thread_muted; }

/* As log_vwrite(): a muted thread's line is dropped before anything
 * shared is touched; an unmuted one is the main thread's business. */
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
  if (log_thread_muted())
    return;
  main_only();
}

void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
  if (log_thread_muted())
    return;
  main_only();
}

/* The main thread's clock: the main thread writes it while the workers
 * walk, so a worker that read it would be a data race under TSan. */
time_t CurrentTime;
time_t TSoffset;
struct Channel *GlobalChannelList;

/** CHATHISTORY_RETENTION, in days; 0 keeps everything (the rows here are
 * stamped 2023, so 1 puts all of them past retention). */
static int retention_days;

/** STALE_AFTER, in seconds. */
static int stale_after = 1209600;

time_t stale_limit(void) { main_only(); return stale_limit_clamp(stale_after); }

int feature_int(enum Feature feat)
{
  main_only();
  switch (feat) {
  case FEAT_HISTORY_MAP_SIZE_MB: return 64;
  case FEAT_CHATHISTORY_RETENTION: return retention_days;
  default: return 0;
  }
}

int feature_bool(enum Feature feat)
{
  (void)feat;
  main_only();
  return 0;
}

/** The channel the restamp cases stamp their rows with (NULL: none, the
 * rows are stored unstamped, as in every other case). */
static struct Channel *stamp_chan;

struct Channel *hSeekChannel(const char *name)
{
  main_only();
  if (stamp_chan && name && !ircd_strcmp(name, stamp_chan->chname))
    return stamp_chan;
  return NULL;
}

int channel_has_local_member(const struct Channel *chptr)
{
  (void)chptr;
  main_only();
  return 0;
}

int channel_store_open(const struct Channel *chptr)
{
  (void)chptr;
  main_only();
  return 0;
}

void chathistory_fed_report(struct Client *to) { (void)to; main_only(); }
void presence_shutdown(void) { main_only(); }

int send_reply(struct Client *to, int reply, ...)
{
  (void)to; (void)reply;
  main_only();
  return 0;
}

void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  (void)one; (void)mask; (void)pattern;
  main_only();
}

struct Timer *timer_init(struct Timer *timer)
{
  main_only();
  memset(timer, 0, sizeof(*timer));
  return timer;
}

void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{
  (void)timer; (void)call; (void)data; (void)type; (void)value;
  main_only();
}

void timer_del(struct Timer *timer) { (void)timer; main_only(); }

static struct HLC test_hlc = { 1700000000000ULL, 0, 1 };

const struct HLC *hlc_global(void) { main_only(); return &test_hlc; }
uint64_t hlc_wall_clock_ms(void) { main_only(); return test_hlc.physical_ms; }
uint64_t hlc_max_forward_ms(void) { main_only(); return 60000; }
uint64_t hlc_reference_now_ms(const struct HLC *local, uint64_t wall_ms)
{
  (void)local;
  main_only();
  return wall_ms;
}

/* ------------------------------------------------------------------ */
/* The store                                                           */
/* ------------------------------------------------------------------ */

#define TARGET "#walk"
#define BASE_SEC 1700000000UL

static char store_dir[512];
static int next_row;

static void rm_rf(const char *path)
{
  DIR *d = opendir(path);
  struct dirent *e;
  char buf[1024];

  if (!d) {
    unlink(path);
    return;
  }
  while ((e = readdir(d)) != NULL) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
      continue;
    snprintf(buf, sizeof buf, "%s/%s", path, e->d_name);
    rm_rf(buf);
  }
  closedir(d);
  rmdir(path);
}

static void row_stamp(int i, char *ts, size_t n)
{
  snprintf(ts, n, "%lu.%03d", BASE_SEC + (unsigned long)(i / 1000), i % 1000);
}

/** Store row @a i: every third one carries the needle. */
static void store_row(int i)
{
  char msgid[32], ts[HISTORY_TIMESTAMP_LEN], text[64];

  snprintf(msgid, sizeof msgid, "row%07d", i);
  row_stamp(i, ts, sizeof ts);
  snprintf(text, sizeof text, i % 3 == 0 ? "a needle in row %d" : "hay %d", i);
  assert_int_equal(history_store_message(msgid, ts, TARGET, NULL,
                                         "nick!user@host", "acct",
                                         i % 7 == 0 ? HISTORY_NOTICE : HISTORY_PRIVMSG,
                                         text, NULL, NULL), 0);
}

static void store_rows(int n)
{
  while (n-- > 0)
    store_row(next_row++);
}

/** Redact row @a i: a REDACT row whose content names it. */
static void redact_row(int i)
{
  char msgid[32], ts[HISTORY_TIMESTAMP_LEN], content[64];

  snprintf(msgid, sizeof msgid, "red%07d", i);
  row_stamp(next_row++, ts, sizeof ts);
  snprintf(content, sizeof content, "row%07d :gone", i);
  assert_int_equal(history_store_message(msgid, ts, TARGET, NULL,
                                         "op!user@host", "opacct",
                                         HISTORY_REDACT, content, NULL, NULL), 0);
}

/* ------------------------------------------------------------------ */
/* The walk, as the search does it                                     */
/* ------------------------------------------------------------------ */

/** Where a worker's walk and the main thread meet: the walk stops at its
 * first row, its iterator open, until the main thread has written. */
struct Meet {
  pthread_mutex_t mutex;
  pthread_cond_t cond;
  int inside;               /**< the walk is at its first row, waiting */
  int go;                   /**< the main thread has written: walk on */
};

struct Match {
  const char *text;
  struct HistoryView *view; /**< the walk's view, or NULL */
  int slow_us;              /**< sleep per row examined (the shutdown case) */
  struct Meet *meet;        /**< stop at the first row for this, or NULL */
  int rows_seen;
};

static int started_walks;   /**< walks that have examined a row (atomic) */

static int match_hook(const struct HistoryMessage *msg, int reverse, void *ctx,
                      int64_t *skip_to)
{
  struct Match *m = (struct Match *)ctx;

  (void)reverse; (void)skip_to;
  if (m->rows_seen++ == 0) {
    __atomic_add_fetch(&started_walks, 1, __ATOMIC_SEQ_CST);
    if (m->meet) {
      pthread_mutex_lock(&m->meet->mutex);
      m->meet->inside = 1;
      pthread_cond_broadcast(&m->meet->cond);
      while (!m->meet->go)
        pthread_cond_wait(&m->meet->cond, &m->meet->mutex);
      pthread_mutex_unlock(&m->meet->mutex);
    }
  }
  if (m->slow_us)
    usleep(m->slow_us);
  if (msg->type != HISTORY_PRIVMSG && msg->type != HISTORY_NOTICE)
    return 0;
  if (!strstr(msg->content, m->text))
    return 0;
  if (history_message_is_redacted_view(m->view, TARGET, msg->msgid) != 0)
    return 0;
  return 1;
}

struct Walk {
  struct Match match;
  struct HistoryRowFilter filter;
  int count;
  struct HistoryMessage *rows;
};

static void walk_init(struct Walk *w, struct HistoryView *view, int scan_max)
{
  memset(w, 0, sizeof(*w));
  w->match.text = "needle";
  w->match.view = view;
  w->filter.fn = match_hook;
  w->filter.ctx = &w->match;
  w->filter.scan_max = scan_max;
  w->filter.view = view;
  w->filter.live_inc_set = 1;   /* the caller read it: no channel lookup */
  w->filter.live_inc = 0;
}

/** BEFORE from past every row, newest @a limit matches. */
static void walk_run(struct Walk *w, int limit)
{
  w->count = history_query_before(TARGET, HISTORY_REF_TIMESTAMP, "1800000000.000",
                                  limit, &w->rows, &w->filter);
}

static void assert_same_rows(const struct Walk *a, const struct Walk *b)
{
  const struct HistoryMessage *x = a->rows, *y = b->rows;

  assert_int_equal(a->count, b->count);
  assert_int_equal(a->filter.scanned, b->filter.scanned);
  assert_int_equal(a->filter.truncated, b->filter.truncated);
  for (; x && y; x = x->next, y = y->next) {
    assert_string_equal(x->msgid, y->msgid);
    assert_string_equal(x->timestamp, y->timestamp);
    assert_string_equal(x->content, y->content);
    assert_string_equal(x->sender, y->sender);
    assert_int_equal(x->type, y->type);
  }
  assert_null(x);
  assert_null(y);
}

/* ------------------------------------------------------------------ */
/* The walk as a store job                                             */
/* ------------------------------------------------------------------ */

static int open_views;      /**< views opened and not yet closed (atomic) */

static struct HistoryView *view_open(void)
{
  struct HistoryView *v = history_view_open();

  assert_non_null(v);
  __atomic_add_fetch(&open_views, 1, __ATOMIC_SEQ_CST);
  return v;
}

static void view_close(struct HistoryView *v)
{
  history_view_close(v);
  __atomic_sub_fetch(&open_views, 1, __ATOMIC_SEQ_CST);
}

struct WalkJob {
  struct StoreJob job;      /* first */
  struct Walk walk;
  struct HistoryView *view;
  int limit;
  int ran_on_main;          /**< written by run(), read after done() */
  int done, ran;
};

static void wj_run(struct StoreJob *j)
{
  struct WalkJob *wj = (struct WalkJob *)j;

  wj->ran_on_main = pthread_equal(pthread_self(), main_thread);
  walk_run(&wj->walk, wj->limit);
  view_close(wj->view);
  wj->view = NULL;
}

static void wj_abandon(struct StoreJob *j)
{
  struct WalkJob *wj = (struct WalkJob *)j;

  view_close(wj->view);
  wj->view = NULL;
}

static void wj_done(struct StoreJob *j, int ran)
{
  struct WalkJob *wj = (struct WalkJob *)j;

  wj->done++;
  wj->ran = ran;
}

static const struct StoreJobOps wj_ops = { wj_run, wj_abandon, wj_done };

static void wj_init(struct WalkJob *wj, struct HistoryView *view, int limit,
                    int scan_max)
{
  static int link;

  memset(wj, 0, sizeof(*wj));
  wj->job.ops = &wj_ops;
  wj->job.link = &link;
  wj->view = view;
  wj->limit = limit;
  walk_init(&wj->walk, view, scan_max);
}

static void poll_until(const int *flag)
{
  int spins = 0;

  while (!*flag) {
    thread_pool_poll();
    usleep(500);
    assert_true(++spins < 120000);
  }
}

static int case_setup(void **state)
{
  const char *tmp = getenv("TMPDIR");

  (void)state;
  main_thread = pthread_self();
  off_main_calls = 0;
  started_walks = 0;
  open_views = 0;
  next_row = 0;
  retention_days = 0;
  stamp_chan = NULL;
  snprintf(store_dir, sizeof store_dir, "%s/histviewXXXXXX",
           tmp && *tmp ? tmp : "/tmp");
  assert_non_null(mkdtemp(store_dir));
  assert_int_equal(history_init(store_dir), 0);
  assert_int_equal(history_is_available(), 1);
  return 0;
}

static int case_teardown(void **state)
{
  (void)state;
  history_shutdown();
  thread_pool_shutdown();
  rm_rf(store_dir);
  assert_int_equal(__atomic_load_n(&off_main_calls, __ATOMIC_SEQ_CST), 0);
  assert_int_equal(__atomic_load_n(&open_views, __ATOMIC_SEQ_CST), 0);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** A view is the store at the moment it was opened: rows stored later are
 * not in a walk through it, and are in a walk that takes its own
 * snapshot.  A redaction is the exception, on the safe side: it is looked
 * up when the walk reaches the match, so one stored later still hides. */
static void a_view_walk_reads_the_store_as_it_was(void **state)
{
  struct HistoryView *view;
  struct Walk at_view, later, now;
  const struct HistoryMessage *m;

  (void)state;
  store_rows(300);                         /* rows 0..299, needles 0,3,..,297 */
  view = view_open();
  walk_init(&at_view, view, 0);
  walk_run(&at_view, 5);
  assert_int_equal(at_view.count, 5);
  assert_string_equal(at_view.rows->msgid, "row0000285");

  store_rows(30);                          /* rows 300..329: four more needles */
  walk_init(&later, view, 0);
  walk_run(&later, 5);
  assert_same_rows(&later, &at_view);      /* the view has not moved */

  walk_init(&now, NULL, 0);
  walk_run(&now, 5);
  assert_int_equal(now.count, 5);
  for (m = now.rows; m->next; m = m->next)
    ;
  assert_string_equal(m->msgid, "row0000327");

  redact_row(297);                         /* after the view was opened */
  history_free_messages(later.rows);
  walk_init(&later, view, 0);
  walk_run(&later, 5);
  assert_int_equal(later.count, 5);        /* the next match takes its place */
  assert_string_equal(later.rows->msgid, "row0000282");
  for (m = later.rows; m; m = m->next)
    assert_string_not_equal(m->msgid, "row0000297");

  view_close(view);
  history_free_messages(at_view.rows);
  history_free_messages(later.rows);
  history_free_messages(now.rows);
}

/** A trim that runs after the view was opened deletes a redacted message
 * together with its REDACT row and the reply-index entry that links them
 * (history_trim.c, delete_redacted_parent).  The view still holds the
 * message; the store as it is now no longer says it was redacted.  A walk
 * that asked only the store as it is now returned the message.  The
 * lookup a view walk uses (history_message_is_redacted_view) asks the
 * view too, and the message stays hidden. */
static void a_trimmed_redaction_still_hides_in_the_view(void **state)
{
  struct HistoryView *view;
  struct Walk before, after;
  const struct HistoryMessage *m;
  int i;

  (void)state;
  store_rows(30);                          /* needles 0,3,..,27 */
  redact_row(27);
  view = view_open();
  walk_init(&before, view, 0);
  walk_run(&before, 50);
  assert_int_equal(before.count, 9);
  for (m = before.rows; m; m = m->next)
    assert_string_not_equal(m->msgid, "row0000027");

  retention_days = 1;
  history_trim_start();
  for (i = 0; i < 10; i++)
    history_trim_tick(i == 0);
  retention_days = 0;
  /* The trim took the redaction with the row: the store as it is now
   * does not know row 27, redacted or not. */
  assert_int_equal(history_message_is_redacted(TARGET, "row0000027"), 0);
  assert_int_equal(history_message_is_redacted_view(view, TARGET, "row0000027"), 1);
  assert_int_equal(history_message_is_redacted_view(view, TARGET, "row0000024"), 0);

  walk_init(&after, view, 0);
  walk_run(&after, 50);
  assert_same_rows(&after, &before);       /* row 27 still hidden */

  view_close(view);
  history_free_messages(before.rows);
  history_free_messages(after.rows);
}

/** The trimmed floor (history_trimmed_floor_ms) moves only when an
 * age-out pass finishes: a slice of any other phase, or an idle one,
 * deleted nothing by age, and a gap over rows still readable must be
 * remembered then. */
static void the_trimmed_floor_waits_for_an_age_out_pass(void **state)
{
  uint64_t now_ms = (uint64_t)time(NULL) * 1000ULL;
  int i;

  (void)state;
  store_rows(5);
  retention_days = 1;
  history_trim_start();
  for (i = 0; i < 10; i++)
    history_trim_tick(0);                  /* the accounting scan, then idle */
  assert_int_equal(history_trimmed_floor_ms(), 0);

  for (i = 0; i < 10; i++)
    history_trim_tick(i == 0);             /* a pass, run to its end */
  retention_days = 0;
  assert_true(history_trimmed_floor_ms() >= now_ms - 86400000ULL - 1000ULL);
  assert_true(history_trimmed_floor_ms() <= now_ms);

  /* A row stored below it after all (a late one): the floor goes down to
   * it (H1 fix round 5). */
  {
    char ts[HISTORY_TIMESTAMP_LEN];
    uint64_t late = now_ms - 2 * 86400000ULL;

    snprintf(ts, sizeof ts, "%llu.%03llu",
             (unsigned long long)(late / 1000), (unsigned long long)(late % 1000));
    assert_int_equal(history_store_message("late0000001", ts, TARGET, NULL,
                                           "nick!user@host", "acct",
                                           HISTORY_PRIVMSG, "late", NULL, NULL), 0);
    assert_true(history_trimmed_floor_ms() <= late);
  }
}

/** Is the walk at its first row?  (And, while it is, nothing else.) */
static int meet_inside(struct Meet *meet)
{
  int inside;

  pthread_mutex_lock(&meet->mutex);
  inside = meet->inside;
  pthread_mutex_unlock(&meet->mutex);
  return inside;
}

static void meet_go(struct Meet *meet)
{
  pthread_mutex_lock(&meet->mutex);
  meet->go = 1;
  pthread_cond_broadcast(&meet->cond);
  pthread_mutex_unlock(&meet->mutex);
}

/** The walk a worker runs returns what the main thread's walk returned
 * through the same view, while the main thread goes on storing rows
 * (needles among them), redacting old rows no walk here reaches, and
 * moving its clock.  The overlap is forced, not hoped for: every walk
 * stops at its first row, its iterator open, until the main thread has
 * made that round's writes, and scans the rest after them (and beside
 * the next round's).  Some walks hit their scan budget: the truncation
 * and the rows examined match too. */
#define ROUNDS 40
static void a_worker_walk_returns_what_the_main_thread_walk_did(void **state)
{
  static struct WalkJob jobs[ROUNDS];
  static struct Walk expect[ROUNDS];
  static struct Meet meets[ROUNDS];
  int i, on_workers = 0, spins;

  (void)state;
  assert_int_equal(thread_pool_init(4), 0);
  store_rows(3000);

  for (i = 0; i < ROUNDS; i++) {
    struct HistoryView *view = view_open();
    int limit = 10 + i, scan_max = (i % 4 == 0) ? 20 : 2500;

    walk_init(&expect[i], view, scan_max);
    walk_run(&expect[i], limit);
    assert_true(expect[i].count > 0);

    wj_init(&jobs[i], view, limit, scan_max);
    pthread_mutex_init(&meets[i].mutex, NULL);
    pthread_cond_init(&meets[i].cond, NULL);
    meets[i].inside = meets[i].go = 0;
    jobs[i].walk.match.meet = &meets[i];
    store_job_start(&jobs[i].job);

    /* Wait for the worker to be inside the walk.  The poll lets a job
     * over the cap into the pool as the earlier walks finish. */
    for (spins = 0; !meet_inside(&meets[i]); spins++) {
      thread_pool_poll();
      usleep(200);
      assert_true(spins < 100000);
    }
    assert_int_equal(jobs[i].done, 0);

    /* The main loop goes on, and the walk is in the middle of its scan:
     * these writes land under its open iterator. */
    store_rows(25);
    redact_row(i * 3);
    CurrentTime++;
    TSoffset = i;
    test_hlc.physical_ms += 25;
    assert_int_equal(jobs[i].done, 0);
    meet_go(&meets[i]);
    thread_pool_poll();
  }

  for (i = 0; i < ROUNDS; i++)
    poll_until(&jobs[i].done);
  for (i = 0; i < ROUNDS; i++) {
    assert_int_equal(jobs[i].done, 1);
    assert_int_equal(jobs[i].ran, 1);
    assert_same_rows(&jobs[i].walk, &expect[i]);
    if (!jobs[i].ran_on_main)
      on_workers++;
    history_free_messages(jobs[i].walk.rows);
    history_free_messages(expect[i].rows);
  }
  /* Every one of them left the main thread (40 is under the waiting
   * room); otherwise this proved nothing. */
  assert_int_equal(on_workers, ROUNDS);
  assert_int_equal(expect[0].filter.truncated, 1);
  assert_int_equal(expect[1].filter.truncated, 0);
}

/** DIE with walks under way: history_shutdown() waits for the walks the
 * workers are in, the jobs that had not started never run, and every view
 * is back before the store closes. */
static void the_store_closes_after_the_walks_under_way(void **state)
{
  static struct WalkJob jobs[6];
  int i, ran = 0, dropped = 0;

  (void)state;
  assert_int_equal(thread_pool_init(3), 0);      /* two walks at once */
  store_rows(600);
  for (i = 0; i < 6; i++) {
    wj_init(&jobs[i], view_open(), 50, 0);
    jobs[i].walk.match.slow_us = 500;            /* 600 rows: ~0.3 s a walk */
    store_job_start(&jobs[i].job);
  }
  while (__atomic_load_n(&started_walks, __ATOMIC_SEQ_CST) < 2)
    usleep(200);

  history_shutdown();

  /* Nothing holds a view, and nothing is in the store. */
  assert_int_equal(history_is_available(), 0);
  assert_int_equal(__atomic_load_n(&open_views, __ATOMIC_SEQ_CST), 0);
  assert_int_equal(__atomic_load_n(&started_walks, __ATOMIC_SEQ_CST), 2);

  thread_pool_shutdown();
  for (i = 0; i < 6; i++) {
    assert_int_equal(jobs[i].done, 1);
    assert_null(jobs[i].view);
    if (jobs[i].ran) {
      ran++;
      assert_int_equal(jobs[i].walk.count, 50);  /* the walk was not cut */
      assert_false(jobs[i].ran_on_main);
    } else {
      dropped++;
      assert_int_equal(jobs[i].walk.match.rows_seen, 0);
    }
    history_free_messages(jobs[i].walk.rows);
  }
  assert_int_equal(ran, 2);
  assert_int_equal(dropped, 4);
  assert_int_equal(__atomic_load_n(&started_walks, __ATOMIC_SEQ_CST), 2);
}

/** The storage-peer mark: missing while a storage peer it has had is not
 * back, up to the stale-data limit from the last time one was linked
 * (equal included), not after; read back from the store after a restart,
 * the same. */
static void the_storage_peer_mark_is_forgotten_after_the_limit(void **state)
{
  const uint64_t t0 = 1700000000000ULL;
  const time_t limit = 14 * 86400;

  (void)state;
  stale_after = (int)limit;
  test_hlc.physical_ms = t0;
  CurrentTime = (time_t)(t0 / 1000);
  history_recv_peers_linked(1);    /* the mark: now */
  history_recv_peers_linked(0);    /* it left */
  assert_true(history_recv_peer_missing());

  test_hlc.physical_ms = t0 + (uint64_t)limit * 1000ULL;
  CurrentTime = (time_t)(t0 / 1000) + limit;
  assert_true(history_recv_peer_missing());
  test_hlc.physical_ms += 1000;
  CurrentTime++;
  assert_false(history_recv_peer_missing());

  /* A restart: the mark is read back from the store. */
  history_shutdown();
  test_hlc.physical_ms = t0 + 86400000ULL;
  CurrentTime = (time_t)(t0 / 1000) + 86400;
  assert_int_equal(history_init(store_dir), 0);
  assert_true(history_recv_peer_missing());
  test_hlc.physical_ms = t0 + (uint64_t)(limit + 1) * 1000ULL;
  CurrentTime = (time_t)(t0 / 1000) + limit + 1;
  assert_false(history_recv_peer_missing());

  /* The smallest limit is a minute. */
  stale_after = 1;
  test_hlc.physical_ms = t0 + 60000ULL;
  CurrentTime = (time_t)(t0 / 1000) + 60;
  assert_true(history_recv_peer_missing());
  test_hlc.physical_ms += 1000;
  CurrentTime++;
  assert_false(history_recv_peer_missing());
  stale_after = 1209600;
}

/** H1: each storage peer's absences outlive a restart, read back by name
 * as they were put -- whether it was linked, and its intervals -- with the
 * last time the run was up; none at all deletes the row. */
static int seen_n, seen_ivn[8];
static time_t seen_linked[8];
static char seen_name[8][HOSTLEN + 1];
static int64_t seen_iv[8][3 * HISTORY_ABSENCES_MAX];
static time_t seen_alive;

static void seen_store(const char *name, time_t linked, const int64_t *iv, int n, time_t alive)
{
  if (seen_n < 8) {
    ircd_strncpy(seen_name[seen_n], name, sizeof(seen_name[0]));
    seen_linked[seen_n] = linked;
    seen_ivn[seen_n] = n;
    memcpy(seen_iv[seen_n], iv, sizeof(int64_t) * 3 * (size_t)n);
    seen_n++;
  }
  seen_alive = alive;
}

static int seen_of(const char *name)
{
  int i;
  for (i = 0; i < seen_n; i++)
    if (!strcmp(seen_name[i], name))
      return i;
  return -1;
}

static void each_storage_peers_absences_outlive_a_restart(void **state)
{
  const int64_t c_iv[6] = { 1700000000, 1700003600, 1700000000,
                            1700007000, 0, 1700007100 };
  int i;

  (void)state;
  test_hlc.physical_ms = 1700009000000ULL;
  CurrentTime = 1700009000;
  assert_int_equal(history_recv_absences_put("Store.C", 0, c_iv, 2), 0);
  assert_int_equal(history_recv_absences_put("b.net", 1700008000, NULL, 0), 0);
  assert_int_equal(history_recv_absences_put("d.net", 1700008500, c_iv, 1), 0);
  assert_int_equal(history_recv_absences_put("gone.net", 1700008000, NULL, 0), 0);
  assert_int_equal(history_recv_absences_put("gone.net", 0, NULL, 0), 0);  /* deleted */
  history_recv_alive_tick();
  /* Held (an absence not stored), the heartbeat stays put. */
  history_recv_alive_hold(1);
  test_hlc.physical_ms = 1700009500000ULL;
  CurrentTime = 1700009500;
  history_recv_alive_tick();

  history_shutdown();                      /* still held: its last one too */
  history_recv_alive_hold(0);
  assert_int_equal(history_init(store_dir), 0);
  seen_n = 0;
  assert_int_equal(history_recv_absences_each(seen_store), 3);
  assert_int_equal(seen_n, 3);
  assert_int_equal(seen_alive, 1700009000);
  i = seen_of("store.c");
  assert_true(i >= 0);
  assert_false(seen_linked[i]);
  assert_int_equal(seen_ivn[i], 2);
  assert_memory_equal(seen_iv[i], c_iv, sizeof c_iv);
  i = seen_of("b.net");
  assert_true(i >= 0);
  assert_int_equal(seen_linked[i], 1700008000);   /* since when, kept */
  assert_int_equal(seen_ivn[i], 0);
  i = seen_of("d.net");
  assert_true(i >= 0);
  assert_int_equal(seen_linked[i], 1700008500);
  assert_int_equal(seen_ivn[i], 1);
  assert_memory_equal(seen_iv[i], c_iv, 3 * sizeof c_iv[0]);

  /* The boot walk of the windows (history_recv_boot) leaves the rows. */
  history_recv_boot();
  seen_n = 0;
  assert_int_equal(history_recv_absences_each(seen_store), 3);
  assert_int_equal(seen_n, 3);
  i = seen_of("store.c");
  assert_true(i >= 0);
  assert_int_equal(seen_ivn[i], 2);
  assert_memory_equal(seen_iv[i], c_iv, sizeof c_iv);
  i = seen_of("b.net");
  assert_true(i >= 0);
  assert_int_equal(seen_linked[i], 1700008000);

  /* A row that does not decode -- a later build's format, a length no
   * interval makes -- is handed over as linked, since when unknown, with
   * no interval: away from the last heartbeat (review finding 3). */
  {
    static const char key_v[] = "\0recv_absence:later.net";
    static const char key_l[] = "\0recv_absence:short.net";
    struct db_env_opts eo;
    struct db_cf_opts co;
    struct db_env *env = NULL;
    struct db_cf *cf = NULL;
    struct db_writebatch *wb;
    unsigned char v[1 + 24];

    history_shutdown();
    memset(&eo, 0, sizeof eo);
    memset(&co, 0, sizeof co);
    assert_int_equal(db_env_open(store_dir, &eo, 16, &env), DB_OK);
    assert_int_equal(db_cf_open(env, "recv_windows", &co, &cf), DB_OK);
    memset(v, 0, sizeof v);
    v[0] = 2;                              /* a format this build lacks */
    rcv_ms_pack(1700000100, v + 1);
    wb = db_writebatch_new(env);
    assert_int_equal(db_writebatch_put(wb, cf, key_v, sizeof key_v - 1, v, sizeof v), DB_OK);
    v[0] = 1;                              /* this one's, cut short */
    assert_int_equal(db_writebatch_put(wb, cf, key_l, sizeof key_l - 1, v, 1 + 16), DB_OK);
    assert_int_equal(db_writebatch_commit(wb, 1), DB_OK);
    db_writebatch_destroy(wb);
    db_env_close(env);
    assert_int_equal(history_init(store_dir), 0);
    seen_n = 0;
    assert_int_equal(history_recv_absences_each(seen_store), 5);
    i = seen_of("later.net");
    assert_true(i >= 0);
    assert_int_equal(seen_linked[i], 1);
    assert_int_equal(seen_ivn[i], 0);
    i = seen_of("short.net");
    assert_true(i >= 0);
    assert_int_equal(seen_linked[i], 1);
    assert_int_equal(seen_ivn[i], 0);
  }
}

/* ------------------------------------------------------------------ */
/* A server MODE re-dates a channel: its rows follow                   */
/* ------------------------------------------------------------------ */

#define RS_T0 ((time_t)1699000000)   /* an earlier era of the name */
#define RS_T1 ((time_t)1699500000)   /* the re-dated timestamp */
#define RS_T2 ((time_t)1700000000)   /* the re-created channel's */

/** The channel the next rows are stamped with: @a name at @a ts, or none
 * (@a name NULL: the rows go unstamped). */
static void stamp_as(const char *name, time_t ts)
{
  static union {
    struct Channel ch;
    char room[sizeof(struct Channel) + CHANNELLEN + 1];
  } chan;

  if (!name) {
    stamp_chan = NULL;
    return;
  }
  memset(&chan, 0, sizeof chan);
  ircd_strncpy(chan.ch.chname, name, CHANNELLEN + 1);
  chan.ch.creationtime = ts;
  stamp_chan = &chan.ch;
}

static void store_at(const char *target, const char *msgid, const char *ts)
{
  assert_int_equal(history_store_message(msgid, ts, target, NULL,
                                         "nick!user@host", "acct",
                                         HISTORY_PRIVMSG, msgid, NULL, NULL), 0);
}

/** Every row of @a target, oldest first, whatever its incarnation. */
static int all_rows(const char *target, struct HistoryMessage **rows)
{
  struct HistoryRowFilter f;

  memset(&f, 0, sizeof f);
  f.live_inc_set = 1;          /* no channel lookup: every incarnation */
  f.live_inc = 0;
  return history_query_after(target, HISTORY_REF_TIMESTAMP, "1.000", 1000,
                             rows, &f);
}

/** The incarnation of @a target's row @a msgid, or -1 when it has none. */
static long inc_of(const struct HistoryMessage *rows, const char *msgid)
{
  for (; rows; rows = rows->next)
    if (!strcmp(rows->msgid, msgid)) {
      assert_string_equal(rows->content, msgid);   /* the text is intact */
      return (long)rows->incarnation;
    }
  return -1;
}

/** history_restamp_incarnation() rewrites the channel's rows stamped with
 * the previous timestamp and nothing else: rows of an earlier era of the
 * name, unstamped rows, and the rows of channels whose names share a
 * prefix with it (stamped with the same number) are left as they were;
 * the channel is matched under the casemapping; a second run finds
 * nothing. */
static void a_restamp_moves_only_that_incarnations_rows(void **state)
{
  struct HistoryMessage *rows = NULL;
  int n;

  (void)state;
  stamp_as(NULL, 0);                              /* unstamped */
  store_at("#walk", "u1", "1698000000.000");
  stamp_as("#walk", RS_T0);                       /* an earlier era */
  store_at("#walk", "e1", "1699000010.000");
  store_at("#walk", "e2", "1699000020.000");
  stamp_as("#walk", RS_T2);                       /* the re-created channel */
  store_at("#walk", "i1", "1700000010.000");
  store_at("#walk", "i2", "1700000011.000");
  store_at("#walk", "i3", "1700000012.000");
  stamp_as("#walkabout", RS_T2);                  /* names sharing a prefix */
  store_at("#walkabout", "w1", "1700000010.500");
  stamp_as("#wal", RS_T2);
  store_at("#wal", "v1", "1700000010.600");
  stamp_as("#walk", RS_T0);                       /* another era, keyed later */
  store_at("#walk", "e3", "1700000013.000");
  stamp_as(NULL, 0);
  store_at("#walk", "u2", "1700000014.000");

  assert_int_equal(history_restamp_incarnation("#WALK", RS_T2, RS_T1), 3);

  n = all_rows("#walk", &rows);
  assert_int_equal(n, 8);
  assert_int_equal(inc_of(rows, "i1"), (long)RS_T1);
  assert_int_equal(inc_of(rows, "i2"), (long)RS_T1);
  assert_int_equal(inc_of(rows, "i3"), (long)RS_T1);
  assert_int_equal(inc_of(rows, "e1"), (long)RS_T0);
  assert_int_equal(inc_of(rows, "e2"), (long)RS_T0);
  assert_int_equal(inc_of(rows, "e3"), (long)RS_T0);
  assert_int_equal(inc_of(rows, "u1"), 0);
  assert_int_equal(inc_of(rows, "u2"), 0);
  history_free_messages(rows);
  rows = NULL;
  assert_int_equal(all_rows("#walkabout", &rows), 1);
  assert_int_equal(inc_of(rows, "w1"), (long)RS_T2);
  history_free_messages(rows);
  rows = NULL;
  assert_int_equal(all_rows("#wal", &rows), 1);
  assert_int_equal(inc_of(rows, "v1"), (long)RS_T2);
  history_free_messages(rows);

  /* Done: nothing is left stamped with the previous timestamp. */
  assert_int_equal(history_restamp_incarnation("#walk", RS_T2, RS_T1), 0);
  /* Nothing to do for a channel with no rows, or no change. */
  assert_int_equal(history_restamp_incarnation("#none", RS_T2, RS_T1), 0);
  assert_int_equal(history_restamp_incarnation("#walk", RS_T1, RS_T1), 0);
}

/** The cost: one unbudgeted walk on the main loop from the previous
 * incarnation's creation second, one batch.  Times it for N rows. */
static void a_restamp_of_many_rows(void **state)
{
  enum { N = 10000 };
  struct HistoryMessage *rows = NULL, *m;
  struct timespec a, b;
  char msgid[32], ts[HISTORY_TIMESTAMP_LEN];
  int i, n;

  (void)state;
  stamp_as("#walk", RS_T2);
  for (i = 0; i < N; i++) {
    snprintf(msgid, sizeof msgid, "row%07d", i);
    snprintf(ts, sizeof ts, "%lu.%03d", (unsigned long)RS_T2 + 1 + i / 1000, i % 1000);
    store_at("#walk", msgid, ts);
  }
  clock_gettime(CLOCK_MONOTONIC, &a);
  n = history_restamp_incarnation("#walk", RS_T2, RS_T1);
  clock_gettime(CLOCK_MONOTONIC, &b);
  assert_int_equal(n, N);
  print_message("history_restamp_incarnation: %d rows in %.1f ms\n", n,
                (b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6);

  assert_int_equal(all_rows("#walk", &rows), 1000);
  for (m = rows; m; m = m->next)
    assert_int_equal((long)m->incarnation, (long)RS_T1);
  history_free_messages(rows);
  assert_int_equal(history_restamp_incarnation("#walk", RS_T2, RS_T1), 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_view_walk_reads_the_store_as_it_was,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(a_trimmed_redaction_still_hides_in_the_view,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(the_trimmed_floor_waits_for_an_age_out_pass,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(a_worker_walk_returns_what_the_main_thread_walk_did,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(the_store_closes_after_the_walks_under_way,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(the_storage_peer_mark_is_forgotten_after_the_limit,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(each_storage_peers_absences_outlive_a_restart,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(a_restamp_moves_only_that_incarnations_rows,
                                    case_setup, case_teardown),
    cmocka_unit_test_setup_teardown(a_restamp_of_many_rows,
                                    case_setup, case_teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
