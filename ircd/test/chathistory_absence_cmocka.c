/*
 * chathistory_absence_cmocka.c - the storage-server absence table
 *
 * Each storage server that leaves gets an absence in m_chathistory.c's
 * table (absence_open at its SQUIT, absence_close when its burst has
 * ended after it is back).  A page whose span meets an absence fans out;
 * one that meets an OPEN absence (that store is away now) is answered
 * partial, and so is a page over a span never received here while any
 * store is away (store_away_now).  These cases hold the table to its
 * rules, on the REAL code:
 *
 *  - an absence younger than the stale-data limit (STALE_AFTER) is kept,
 *    open or closed, and an open one makes the pages over it partial;
 *  - an absent server not back within the limit is forgotten: its open
 *    absence goes, so it no longer makes a page partial or counts as
 *    away; whether or not a page asked in between, so its return finds
 *    nothing to close (a later SQUIT opens a new absence from then);
 *  - a closed absence is left to its own age-out (the store's floor),
 *    however old.
 *
 * m_chathistory.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_search_job_cmocka does), so
 * the program keeps only what the table and the partial decision reach;
 * the rest of the ircd they reach is the test's, below.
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

#include "stale.h"

#define DAY   86400
#define T0    ((time_t)1700000000)

/* ------------------------------------------------------------------ */
/* The ircd around the table                                           */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;

static int stale_after;           /**< STALE_AFTER */
static int peer_missing;          /**< history_recv_peer_missing() */
static int received;              /**< history_recv_covers() */
static uint64_t live_floor_ms;    /**< history_live_floor_ms() */
static uint64_t trimmed_ms;       /**< history_trimmed_floor_ms() */
static uint64_t forward_ms;       /**< HLC_MAX_FORWARD_MS (0: no bound) */

time_t stale_limit(void) { return stale_limit_clamp(stale_after); }
uint64_t hlc_max_forward_ms(void) { return forward_ms; }

/* The disk (history_recv_absences_put): each store's last row. */
#define ROWS 4
static struct {
  char name[HOSTLEN + 1];
  int present, n;
  int undecoded;                  /**< not a row this build decodes: a put
                                   * writes over it, and clears this */
  time_t linked;
  int64_t iv[3 * HISTORY_ABSENCES_MAX];
} rows[ROWS];
static int put_fails;             /**< the next put_count fail */
static int put_count;                  /**< put_count that stored */

int history_recv_absences_put(const char *name, time_t linked, const int64_t *iv, int n)
{
  int i;

  if (put_fails)
    return -1;
  for (i = 0; i < ROWS; i++)
    if (!rows[i].name[0] || !strcasecmp(rows[i].name, name))
      break;
  assert_true(i < ROWS);
  snprintf(rows[i].name, sizeof rows[i].name, "%s", name);
  rows[i].present = linked || n;
  rows[i].undecoded = 0;
  rows[i].linked = linked;
  rows[i].n = n;
  memcpy(rows[i].iv, iv, sizeof(int64_t) * 3 * (size_t)n);
  put_count++;
  return 0;
}

static int each_partial;          /**< history_recv_absences_each() fails:
                                   * 1 before any row, 2 after the last */
static time_t each_alive;         /**< ... the heartbeat it reads */

int history_recv_absences_each(void (*cb)(const char *, time_t, const int64_t *, int, time_t))
{
  int i, n = 0;

  if (each_partial == 1)
    return -1;
  for (i = 0; i < ROWS; i++)
    if (rows[i].present) {
      cb(rows[i].name, rows[i].undecoded ? 1 : rows[i].linked, rows[i].iv,
         rows[i].undecoded ? -1 : rows[i].n, each_alive);
      n++;
    }
  return each_partial ? -1 : n;
}

struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{
  (void)lp; (void)statmask;
  return !strcmp(host, "services.test") ? (struct ConfItem *)&me : NULL;
}
int history_recv_peer_missing(void) { return peer_missing; }
uint64_t history_live_floor_ms(void) { return live_floor_ms; }
uint64_t history_trimmed_floor_ms(void) { return trimmed_ms; }
uint64_t history_recv_now_ms(void) { return (uint64_t)CurrentTime * 1000ULL; }
int history_recv_covers(const char *chname, uint64_t lo_ms, uint64_t hi_ms)
{
  (void)chname; (void)lo_ms; (void)hi_ms;
  return received;
}
struct Channel *hSeekChannel(const char *name) { (void)name; return NULL; }
int feature_int(enum Feature feat) { (void)feat; return 0; }
int feature_bool(enum Feature feat) { (void)feat; return 0; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }

/* The log: each line as written (the table's lines use plain formats). */
#define LOG_LINES 32
static char log_lines[LOG_LINES][320];
static int log_n;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list vl;

  (void)subsys; (void)severity; (void)flags;
  assert_true(log_n < LOG_LINES);
  va_start(vl, fmt);
  vsnprintf(log_lines[log_n++], sizeof log_lines[0], fmt, vl);
  va_end(vl);
}

/** How many lines logged so far hold @a part. */
static int logged(const char *part)
{
  int i, n = 0;

  for (i = 0; i < log_n; i++)
    if (strstr(log_lines[i], part))
      n++;
  return n;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static void free_absences(void)
{
  while (store_absences) {
    struct StoreAbsences *sa = store_absences;

    store_absences = sa->next;
    MyFree(sa);
  }
}

/** Stores: c and d, and services (U-lined). */
static struct Client srv_c, srv_d, srv_u;
static struct Server serv_c, serv_d, serv_u;
static struct Connection conn;   /* their link: confs are looked up there */

static void fake_server(struct Client *c, struct Server *sv, const char *name)
{
  memset(c, 0, sizeof *c);
  memset(sv, 0, sizeof *sv);
  cli_status(c) = STAT_SERVER;
  cli_serv(c) = sv;
  cli_connect(c) = &conn;
  snprintf(cli_name(c), sizeof cli_name(c), "%s", name);
}

/** A restart: the table is gone, and the boot reads back what is on the
 * disk, @a alive being the last time the run before was up. */
static void restart(time_t alive)
{
  int i;

  free_absences();
  for (i = 0; i < ROWS; i++)
    if (rows[i].present)
      chathistory_boot_absence(rows[i].name,
                               rows[i].undecoded ? 1 : rows[i].linked,
                               rows[i].iv, rows[i].undecoded ? -1 : rows[i].n,
                               alive);
}

/** The disk holds one row: store @a name, linked since @a linked, with no
 * absence. */
static void linked_row(const char *name, time_t linked)
{
  memset(rows, 0, sizeof rows);
  snprintf(rows[0].name, sizeof rows[0].name, "%s", name);
  rows[0].present = 1;
  rows[0].linked = linked;
}

/** The disk holds one row: store @a name's, which this build cannot
 * decode (a later build's format, or damaged). */
static void undecoded_row(const char *name)
{
  memset(rows, 0, sizeof rows);
  snprintf(rows[0].name, sizeof rows[0].name, "%s", name);
  rows[0].present = rows[0].undecoded = 1;
}

static int row_of(const char *name)
{
  int i;
  for (i = 0; i < ROWS; i++)
    if (!strcasecmp(rows[i].name, name))
      return i;
  return -1;
}

/** Is a channel page over [lo, hi] (0: open) partial? */
static int page_partial(time_t lo, time_t hi)
{
  int partial = 0;

  channel_range_check("#chan", lo, hi, &partial);
  return partial;
}

/** Does a span meet any absence, and is the one it meets open? */
static int overlaps(time_t lo, time_t hi, int *open_hit)
{
  return absence_overlap(lo, hi, open_hit);
}

static int setup(void **state)
{
  (void)state;
  CurrentTime = T0;
  stale_after = 14 * DAY;
  peer_missing = 0;
  received = 1;
  live_floor_ms = 0;
  trimmed_ms = 0;
  forward_ms = 60000;
  put_fails = 0;
  put_count = 0;
  each_partial = 0;
  each_alive = 0;
  log_n = 0;
  absences_unread = 0;
  absences_unread_since = 0;
  memset(rows, 0, sizeof rows);
  fake_server(&srv_c, &serv_c, "c.test");
  fake_server(&srv_d, &serv_d, "d.test");
  fake_server(&srv_u, &serv_u, "services.test");
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  free_absences();
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** Within the limit an open absence stays: the store is away, a page over
 * its time is partial and fans out -- at exactly the limit too. */
static void an_open_absence_within_the_limit_stays(void **state)
{
  int open_hit;

  absence_open(&srv_c);
  CurrentTime = T0 + 60;
  assert_true(store_away_now());
  assert_true(page_partial(0, 0));
  CurrentTime = T0 + 14 * DAY;
  assert_true(store_away_now());
  assert_true(page_partial(0, 0));
  assert_int_equal(channel_range_check("#chan", 0, 0, &(int){0}),
                   FED_WHY_ABSENCE);
  assert_true(overlaps(T0 - 10, T0 + 10, &open_hit));
  assert_true(open_hit);
}

/** Past the limit the absent store is forgotten: it no longer makes a page
 * partial, is no longer away, and no page fans out for it. */
static void an_open_absence_past_the_limit_is_forgotten(void **state)
{
  int open_hit;

  absence_open(&srv_c);
  CurrentTime = T0 + 14 * DAY + 1;
  assert_false(store_away_now());
  assert_false(page_partial(0, 0));
  assert_int_equal(channel_range_check("#chan", 0, 0, &(int){0}),
                   FED_WHY_NONE);
  assert_false(overlaps(T0 - 10, T0 + 10, &open_hit));
  assert_false(open_hit);
}

/** The limit as set, the smallest one included. */
static void the_smallest_limit_is_a_minute(void **state)
{
  stale_after = 1;                 /* read as 60 */
  absence_open(&srv_c);
  CurrentTime = T0 + 60;
  assert_true(store_away_now());
  CurrentTime = T0 + 61;
  assert_false(store_away_now());
  assert_false(page_partial(0, 0));
}

/** A page over a span never received here is partial while a store is
 * away -- and no longer once that store is forgotten (unless the on-disk
 * mark still says one is missing). */
static void an_unreceived_span_follows_the_absence(void **state)
{
  received = 0;
  absence_open(&srv_c);
  CurrentTime = T0 + DAY;
  assert_true(page_partial(T0 + 10, T0 + 20));
  CurrentTime = T0 + 15 * DAY;
  assert_false(page_partial(T0 + 10, T0 + 20));
  peer_missing = 1;
  assert_true(page_partial(T0 + 10, T0 + 20));
}

/** Its return finds nothing to close when it was forgotten, whether or not
 * a page asked about it in between: no absence covers the time it was
 * away. */
static void a_store_back_past_the_limit_has_no_absence(void **state)
{
  int open_hit;

  absence_open(&srv_c);
  CurrentTime = T0 + 20 * DAY;
  absence_close(&srv_c);           /* back; no page asked since it left */
  assert_false(overlaps(T0, T0 + 20 * DAY, &open_hit));
  assert_false(store_away_now());
}

/** A store back within the limit keeps its closed absence: pages over it
 * fan out and are not partial; it stays however old, until the floor. */
static void a_closed_absence_keeps_its_own_rule(void **state)
{
  int open_hit;

  absence_open(&srv_c);
  CurrentTime = T0 + 10 * DAY;
  absence_close(&srv_c);
  CurrentTime = T0 + 100 * DAY;
  assert_true(overlaps(T0 + DAY, T0 + 2 * DAY, &open_hit));
  assert_false(open_hit);
  assert_false(store_away_now());
  /* The floor passes its end: no page meets it, but it is kept until the
   * trim has deleted under it -- a retention raised again before then
   * leaves its rows readable, and the gap with them. */
  live_floor_ms = (uint64_t)(T0 + 10 * DAY + 1) * 1000ULL;
  assert_false(overlaps(T0 + DAY, T0 + 2 * DAY, &open_hit));
  assert_int_equal(rows[row_of("c.test")].n, 1);
  live_floor_ms = 0;
  assert_true(overlaps(T0 + DAY, T0 + 2 * DAY, &open_hit));
  live_floor_ms = trimmed_ms = (uint64_t)(T0 + 10 * DAY + 1) * 1000ULL;
  assert_false(overlaps(T0 + DAY, T0 + 2 * DAY, &open_hit));
  assert_int_equal(rows[row_of("c.test")].n, 0);   /* gone for good */
}

/** Leaving again after it was forgotten opens a new absence from then. */
static void a_new_absence_after_a_forgotten_one_starts_now(void **state)
{
  int open_hit;

  absence_open(&srv_c);
  CurrentTime = T0 + 20 * DAY;
  absence_open(&srv_c);            /* left again (its last EB never came) */
  CurrentTime = T0 + 20 * DAY + 60;
  assert_true(store_away_now());
  assert_false(overlaps(T0 + DAY, T0 + 2 * DAY, &open_hit));
  assert_true(overlaps(T0 + 20 * DAY, 0, &open_hit));
  assert_true(open_hit);
}

/** The forgotten open absence goes alone: an older closed one of the same
 * store, and another store's open one, stay. */
static void only_the_forgotten_absence_goes(void **state)
{
  int open_hit;

  absence_open(&srv_c);
  CurrentTime = T0 + DAY;
  absence_close(&srv_c);
  CurrentTime = T0 + 2 * DAY;
  absence_open(&srv_c);
  CurrentTime = T0 + 10 * DAY;
  absence_open(&srv_d);
  CurrentTime = T0 + 17 * DAY;     /* SERVER's open one: 15 days */
  assert_true(store_away_now());   /* SERVER + 1: 7 days */
  assert_true(overlaps(T0 + 100, T0 + 200, &open_hit));   /* the closed one */
  assert_false(open_hit);
  assert_true(overlaps(T0 + 3 * DAY, T0 + 4 * DAY, &open_hit) == 0);
  CurrentTime = T0 + 25 * DAY;
  assert_false(store_away_now());
}

/* ---- absences across a restart (H1) ---- */

/** A store away when this server restarts is away after it, until it is
 * back; the split, closed, still makes the pages over it fan out after a
 * second restart -- the record keeps the interval, not one time. */
static void a_split_outlives_two_restarts(void **state)
{
  int open_hit;

  absence_open(&srv_c);                           /* c leaves at T0 */
  CurrentTime = T0 + 600;
  restart(T0 + 590);
  assert_true(store_away_now());
  assert_true(overlaps(T0 + 100, T0 + 200, &open_hit));
  assert_true(open_hit);
  CurrentTime = T0 + 3600;
  absence_close(&srv_c);                          /* back */
  assert_false(store_away_now());
  CurrentTime = T0 + 7200;
  restart(T0 + 7190);                             /* c linked then */
  assert_true(overlaps(T0 + 100, T0 + 200, &open_hit));   /* the old split */
  assert_false(open_hit);
  assert_true(overlaps(T0 + 7195, T0 + 7199, &open_hit)); /* since the last run */
  assert_true(open_hit);
  absence_close(&srv_c);
  assert_false(store_away_now());
  assert_true(overlaps(T0 + 100, T0 + 200, &open_hit));
  assert_false(overlaps(T0 + 3700, T0 + 7100, &open_hit));
}

/** A store linked when this server went down is away from the last time it
 * was up; one never recorded brings none; another store's return closes
 * nothing of it. */
static void a_store_linked_at_the_restart_is_away_from_then(void **state)
{
  int open_hit;

  absence_close(&srv_c);                          /* c linked: recorded */
  CurrentTime = T0 + 600;
  restart(T0 + 300);
  assert_true(store_away_now());
  assert_false(overlaps(T0 + 100, T0 + 299, &open_hit));
  assert_true(overlaps(T0 + 300, T0 + 310, &open_hit));
  absence_close(&srv_d);                          /* d, unknown, back */
  assert_true(store_away_now());                  /* c still away */
  absence_close(&srv_c);
  assert_false(store_away_now());
}

/** A time past now on the disk (the clock went back) is taken as now. */
static void a_time_from_the_future_is_now(void **state)
{
  int open_hit;

  CurrentTime = T0 + 1000;
  absence_open(&srv_c);
  CurrentTime = T0;
  restart(T0 + 2000);
  assert_true(overlaps(T0 - 10, T0, &open_hit));
  assert_true(open_hit);
}

/** A store forgotten past the stale-data limit goes from the disk too: it
 * does not come back at the next restart. */
static void a_forgotten_store_goes_from_the_disk(void **state)
{
  absence_open(&srv_c);
  assert_true(rows[row_of("c.test")].present);
  CurrentTime = T0 + 15 * DAY;
  assert_false(store_away_now());
  assert_false(rows[row_of("c.test")].present);
  stale_after = 30 * DAY;                         /* raised: nothing to restore */
  restart(T0 + 15 * DAY - 10);
  assert_false(store_away_now());
}

/** A write that failed is tried again each minute. */
static void a_failed_write_is_tried_again(void **state)
{
  put_fails = 1;
  absence_open(&srv_c);
  assert_int_equal(row_of("c.test"), -1);
  chathistory_absences_flush();
  assert_int_equal(row_of("c.test"), -1);
  put_fails = 0;
  chathistory_absences_flush();
  assert_true(rows[row_of("c.test")].present);
  assert_int_equal(rows[row_of("c.test")].n, 1);
  put_count = 0;
  chathistory_absences_flush();                   /* nothing left to write */
  assert_int_equal(put_count, 0);
}

/** A U-lined server is no store of the federation: no absence. */
static void a_ulined_server_has_no_absence(void **state)
{
  absence_open(&srv_u);
  assert_false(store_away_now());
  assert_int_equal(row_of("services.test"), -1);
}

/** A closed split from the future (the clock went back) keeps its end:
 * its start is now, and a page over the rest of it still fans out. */
static void a_closed_split_from_the_future_keeps_its_end(void **state)
{
  int open_hit;

  CurrentTime = T0 + 1000;
  absence_open(&srv_c);
  CurrentTime = T0 + 1100;
  absence_close(&srv_c);
  CurrentTime = T0;
  restart(T0 + 1200);
  absence_close(&srv_c);                          /* c linked at the restart: back */
  assert_true(overlaps(T0 + 1050, T0 + 1060, &open_hit));
  assert_false(open_hit);
}

/** A linked store's every CH A S closes nothing: nothing is written. */
static void a_store_still_linked_writes_nothing(void **state)
{
  absence_close(&srv_c);
  assert_int_equal(put_count, 1);
  absence_close(&srv_c);
  absence_close(&srv_c);
  assert_int_equal(put_count, 1);
}

/** A store away at the restart that comes back U-lined is no store: its
 * record goes, and it is not away. */
static void a_store_back_ulined_is_forgotten(void **state)
{
  snprintf(rows[0].name, sizeof rows[0].name, "services.test");
  rows[0].present = rows[0].linked = 1;
  CurrentTime = T0 + 600;
  restart(T0 + 300);
  assert_true(store_away_now());
  absence_close(&srv_u);
  assert_false(store_away_now());
  assert_false(rows[row_of("services.test")].present);
  assert_null(absences_of("services.test", 0));
}

/** An emptied record whose write failed is kept dirty; the flush that
 * finally writes it frees it, and counts nothing for it after. */
static void a_flushed_empty_record_goes(void **state)
{
  snprintf(rows[0].name, sizeof rows[0].name, "services.test");
  rows[0].present = rows[0].linked = 1;
  CurrentTime = T0 + 600;
  restart(T0 + 300);
  put_fails = 1;
  absence_close(&srv_u);                          /* emptied, not written */
  assert_non_null(absences_of("services.test", 0));
  put_fails = 0;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_null(absences_of("services.test", 0));
  assert_false(rows[row_of("services.test")].present);
}

/** A store linked when this server crashed before its first heartbeat
 * (none on the disk, or one older than the link) is away from when it
 * linked, not from the restart. */
static void a_crash_before_the_heartbeat_opens_at_the_link(void **state)
{
  int open_hit;

  CurrentTime = T0 + 100;
  absence_close(&srv_c);                          /* c links at T0 + 100 */
  assert_int_equal(rows[row_of("c.test")].linked, T0 + 100);
  CurrentTime = T0 + 600;                         /* crashed at T0 + 130 */
  restart(0);                                     /* no heartbeat */
  assert_true(overlaps(T0 + 120, T0 + 130, &open_hit));
  assert_true(open_hit);
  assert_false(overlaps(T0 + 50, T0 + 99, &open_hit));
  CurrentTime = T0 + 1200;
  restart(T0 + 50);                               /* one from before the link */
  assert_true(overlaps(T0 + 100, T0 + 110, &open_hit));
  assert_false(overlaps(T0 + 50, T0 + 99, &open_hit));
}

/** While a store's absence is not stored, the flush says so: the heartbeat
 * is held then (ircd.c), so a restart opens it no later than it left. */
static void a_flush_counts_what_is_still_not_stored(void **state)
{
  absence_close(&srv_c);
  put_fails = 1;
  CurrentTime = T0 + 60;
  absence_open(&srv_c);                           /* the SQUIT's write fails */
  assert_int_equal(chathistory_absences_flush(), 1);
  assert_true(rows[row_of("c.test")].linked);     /* the disk: still linked */
  put_fails = 0;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_false(rows[row_of("c.test")].linked);
}

/** A boot that read the absences only in part takes every store as away,
 * until the stale-data limit. */
static void a_partial_boot_read_is_away(void **state)
{
  each_partial = 1;
  chathistory_boot_absences();
  assert_true(store_away_now());
  CurrentTime = T0 + 14 * DAY;
  assert_true(store_away_now());
  CurrentTime = T0 + 14 * DAY + 1;
  assert_false(store_away_now());
}

/** A full table folds its oldest interval into the next oldest, keeping
 * the later end of the two (the clock went back between them). */
static void the_fold_keeps_the_later_end(void **state)
{
  int open_hit, i;

  CurrentTime = T0 + 1000;                        /* the oldest: 1000-1500 */
  absence_open(&srv_c);
  CurrentTime = T0 + 1500;
  absence_close(&srv_c);
  CurrentTime = T0 + 1100;                        /* back: 1100-1200 */
  absence_open(&srv_c);
  CurrentTime = T0 + 1200;
  absence_close(&srv_c);
  for (i = 0; i < HISTORY_ABSENCES_MAX - 1; i++) {   /* fills, then folds */
    CurrentTime = T0 + 2000 + 100 * i;
    absence_open(&srv_c);
    CurrentTime += 10;
    absence_close(&srv_c);
  }
  assert_true(overlaps(T0 + 1400, T0 + 1450, &open_hit));
}

/** The fold goes by start, not by slot: intervals opened in any order
 * (the clock went back between them) lose none when the table is full. */
static void the_fold_goes_by_start(void **state)
{
  static const time_t iv[][2] = { { 200, 220 }, { 100, 110 }, { 120, 130 },
                                  { 140, 150 }, { 300, 310 } };
  int open_hit, i;

  for (i = 0; i < 5; i++) {
    CurrentTime = T0 + iv[i][0];
    absence_open(&srv_c);
    CurrentTime = T0 + iv[i][1];
    absence_close(&srv_c);
  }
  assert_true(overlaps(T0 + 205, T0 + 215, &open_hit));
  assert_true(overlaps(T0 + 302, T0 + 305, &open_hit));
  assert_true(overlaps(T0 + 102, T0 + 105, &open_hit));
  assert_true(overlaps(T0 + 122, T0 + 125, &open_hit));
  assert_true(overlaps(T0 + 142, T0 + 145, &open_hit));
}

/** A boot that read the absences only in part writes no row over and holds
 * the heartbeat until a read is whole; that read brings every row back,
 * merged with what changed since: a store back meanwhile keeps the gaps
 * its row held, and one linked when the last run went down is away from
 * that run's heartbeat. */
static void a_partial_boot_read_is_read_again(void **state)
{
  int open_hit;

  CurrentTime = T0 + 100;                         /* d away 100-200 */
  absence_open(&srv_d);
  CurrentTime = T0 + 200;
  absence_close(&srv_d);
  absence_close(&srv_c);                          /* c linked */
  CurrentTime = T0 + 1000;
  each_partial = 1;
  each_alive = T0 + 900;
  free_absences();
  chathistory_boot_absences();
  assert_true(store_away_now());
  assert_int_equal(chathistory_absences_flush(), 1);   /* the heartbeat held */
  CurrentTime = T0 + 1100;
  absence_close(&srv_d);                          /* d back: no write */
  assert_int_equal(rows[row_of("d.test")].n, 1);
  assert_int_equal(chathistory_absences_flush(), 1);

  each_partial = 0;
  CurrentTime = T0 + 1200;
  assert_int_equal(chathistory_absences_flush(), 0);   /* read whole, stored */
  assert_true(overlaps(T0 + 120, T0 + 150, &open_hit));   /* d's gap kept */
  assert_false(open_hit);
  assert_true(overlaps(T0 + 950, T0 + 960, &open_hit));   /* c away since 900 */
  assert_true(open_hit);
  assert_true(store_away_now());                  /* c still away */
  absence_close(&srv_c);
  assert_false(store_away_now());
  assert_int_equal(rows[row_of("d.test")].n, 2);  /* and on the disk */
}

/** The stale-data limit runs from when this server, up, knew a store away:
 * one linked when it went down is not forgotten for the time it was down
 * (a minute's limit, a heartbeat 65 s old at the boot). */
static void a_short_outage_is_not_forgotten(void **state)
{
  int open_hit;

  stale_after = 60;
  absence_close(&srv_c);                          /* c linked */
  CurrentTime = T0 + 65;
  restart(T0);
  CurrentTime = T0 + 70;
  assert_true(overlaps(T0 + 10, T0 + 20, &open_hit));
  absence_close(&srv_c);                          /* back after 5 s */
  assert_true(overlaps(T0 + 10, T0 + 20, &open_hit));
  assert_false(open_hit);
  CurrentTime = T0 + 65 + 61;                     /* away that long: forgotten */
  absence_open(&srv_d);
  CurrentTime += 61;
  assert_false(overlaps(CurrentTime - 1, CurrentTime, &open_hit));
}

/** A store back and away again before a whole read: the read brings its
 * row's downtime back as closed (from the last run's heartbeat to its
 * return), and the new split stays open. */
static void a_return_before_the_read_again_is_kept(void **state)
{
  int open_hit;

  absence_close(&srv_c);                          /* c linked */
  CurrentTime = T0 + 1000;
  each_partial = 1;
  each_alive = T0 + 900;
  free_absences();
  chathistory_boot_absences();
  CurrentTime = T0 + 1100;
  absence_close(&srv_c);                          /* back */
  CurrentTime = T0 + 1200;
  absence_open(&srv_c);                           /* away again */
  each_partial = 0;
  CurrentTime = T0 + 1300;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_true(overlaps(T0 + 950, T0 + 960, &open_hit));
  assert_false(open_hit);                         /* 900-1100, closed */
  assert_false(overlaps(T0 + 1120, T0 + 1150, &open_hit));
  assert_true(overlaps(T0 + 1250, T0 + 1260, &open_hit));
  assert_true(open_hit);
}

/** A read again meeting an interval with the same start keeps the longer
 * of the two. */
static void the_same_start_keeps_the_longer(void **state)
{
  const int64_t iv[3] = { T0 + 100, T0 + 160, T0 + 100 };
  struct StoreAbsences *sa = absences_of("c.test", 1);
  int open_hit;

  sa->a[0].start = sa->a[0].end = sa->a[0].known = T0 + 100;
  CurrentTime = T0 + 1000;
  absence_read("c.test", 0, iv, 1, 0, T0 + 500);
  assert_true(overlaps(T0 + 150, T0 + 155, &open_hit));
}

/** A store back before the read again, away from a time a saved closed
 * interval starts at: the one interval runs to when it came back, not
 * the saved one's shorter end (H1 fix round 5). */
static void a_return_at_a_saved_start_is_kept(void **state)
{
  struct StoreAbsences *sa = absences_of("c.test", 1);
  int open_hit;

  sa->a[0].start = sa->a[0].end = sa->a[0].known = T0 + 100;
  sa->back_unread = T0 + 120;
  CurrentTime = T0 + 1000;
  absence_read("c.test", T0 + 50, NULL, 0, T0 + 100, T0 + 500);
  assert_true(overlaps(T0 + 110, T0 + 115, &open_hit));
  assert_false(open_hit);
}

/** A full table folds closed intervals, never one into the open one: the
 * open one goes when the store is forgotten, and a closed gap folded into
 * it would go too. */
static void the_fold_spares_the_open_one(void **state)
{
  struct StorageAbsence a[HISTORY_ABSENCES_MAX];
  int i, open = 0, closed = 0;

  memset(a, 0, sizeof a);
  a[0].start = T0 + 10;                           /* open */
  a[0].known = T0 + 10;
  for (i = 1; i < HISTORY_ABSENCES_MAX; i++) {
    a[i].start = a[i].known = T0 + 20 * i;
    a[i].end = T0 + 20 * i + 5;
  }
  assert_true(absence_add(a, T0 + 200, T0 + 205, T0 + 200));
  for (i = 0; i < HISTORY_ABSENCES_MAX; i++) {
    if (a[i].start == T0 + 10 && a[i].end == 0)
      open++;
    if (a[i].end && a[i].start <= T0 + 22 && a[i].end >= T0 + 22)
      closed++;                                   /* the oldest gap, still closed */
  }
  assert_int_equal(open, 1);
  assert_int_equal(closed, 1);
}

/** A boot that read only in part: a PM page over any span is partial too
 * (absence_overlap, which PM pages consult). */
static void a_partial_boot_read_makes_pm_pages_partial(void **state)
{
  int open_hit;

  each_partial = 1;
  chathistory_boot_absences();
  assert_true(overlaps(T0 - 100, T0 - 50, &open_hit));
  assert_true(open_hit);
}

/** The clock back while a store is away: its absence ends no sooner than
 * it started. */
static void a_close_before_the_open_ends_at_the_open(void **state)
{
  int open_hit;

  CurrentTime = T0 + 1000;
  absence_open(&srv_c);
  CurrentTime = T0 + 500;
  absence_close(&srv_c);
  assert_true(overlaps(T0 + 1000, T0 + 1000, &open_hit));
  assert_false(open_hit);
  assert_false(overlaps(T0 + 600, T0 + 900, &open_hit));
}

/** A store split away before the restart, back while the boot's read was
 * still in part: the read again closes the open interval its row held at
 * the return, so the store is not away, and the span it was gone is still
 * covered (review finding 1). */
static void a_split_back_before_the_read_again_closes(void **state)
{
  int open_hit, r;

  absence_open(&srv_c);                           /* c leaves at T0 */
  CurrentTime = T0 + 1000;
  each_partial = 1;
  each_alive = T0 + 900;
  free_absences();
  chathistory_boot_absences();
  CurrentTime = T0 + 1100;
  absence_close(&srv_c);                          /* back: no write */
  each_partial = 0;
  CurrentTime = T0 + 1200;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_false(store_away_now());
  assert_true(overlaps(T0 + 500, T0 + 600, &open_hit));
  assert_false(open_hit);
  assert_false(overlaps(T0 + 1150, T0 + 1190, &open_hit));
  r = row_of("c.test");
  assert_true(rows[r].linked);
  assert_int_equal(rows[r].n, 1);
  assert_int_equal(rows[r].iv[0], T0);
  assert_int_equal(rows[r].iv[1], T0 + 1100);
}

/** A row holding a closed and an open interval with the same start (a
 * split, a return and a split again within one second): the boot keeps
 * both, and the store is away. */
static void the_boot_keeps_an_open_one_at_a_closed_start(void **state)
{
  int r;

  r = 0;
  snprintf(rows[r].name, sizeof rows[r].name, "c.test");
  rows[r].present = 1;
  rows[r].n = 2;
  rows[r].iv[0] = T0; rows[r].iv[1] = T0; rows[r].iv[2] = T0;
  rows[r].iv[3] = T0; rows[r].iv[4] = 0;  rows[r].iv[5] = T0;
  CurrentTime = T0 + 600;
  restart(T0 + 590);
  assert_true(store_away_now());
  assert_int_equal(rows[row_of("c.test")].n, 2);
}

/** The disk holds one row: store @a name, not linked, away [T0, T0] and
 * again from T0, still (a split, a return and a split within one second). */
static void same_start_row(const char *name)
{
  memset(rows, 0, sizeof rows);
  snprintf(rows[0].name, sizeof rows[0].name, "%s", name);
  rows[0].present = 1;
  rows[0].n = 2;
  rows[0].iv[0] = T0; rows[0].iv[1] = T0; rows[0].iv[2] = T0;
  rows[0].iv[3] = T0; rows[0].iv[4] = 0;  rows[0].iv[5] = T0;
}

/** The same row, not reached by the boot's read and read whole a minute
 * later, the store still away: the read again keeps both too.  Nothing
 * but a return closes an interval, so the open one is not the closed one
 * just read. */
static void the_read_again_keeps_an_open_one_at_a_closed_start(void **state)
{
  int open_hit, r;

  same_start_row("c.test");
  CurrentTime = T0 + 600;
  each_partial = 1;
  each_alive = T0 + 590;
  chathistory_boot_absences();                    /* in part: this row not read */
  each_partial = 0;
  CurrentTime = T0 + 660;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_true(store_away_now());
  assert_true(overlaps(T0 + 100, T0 + 200, &open_hit));
  assert_true(open_hit);
  r = row_of("c.test");
  assert_int_equal(rows[r].n, 2);                 /* and on the disk */
  assert_true(rows[r].iv[1] == 0 || rows[r].iv[4] == 0);
}

/** That row read at the boot, before the read failed: the read again
 * meets both intervals held, each its own, and adds none. */
static void the_read_again_meets_each_of_a_same_start_pair(void **state)
{
  struct StoreAbsences *sa;
  int i, held = 0;

  same_start_row("c.test");
  CurrentTime = T0 + 600;
  restart(T0 + 590);                              /* the boot read this row */
  absences_unread = 1;                            /* and failed after it */
  absences_unread_since = CurrentTime;
  CurrentTime = T0 + 660;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_true(store_away_now());
  sa = absences_of("c.test", 0);
  assert_non_null(sa);
  for (i = 0; i < HISTORY_ABSENCES_MAX; i++)
    if (sa->a[i].start)
      held++;
  assert_int_equal(held, 2);
}

/** That row not reached by the boot's read, and the store back before the
 * read again: its open interval ended at the return, the store is not
 * away, and the time it was gone is still covered. */
static void a_same_start_pair_back_before_the_read_again_closes(void **state)
{
  int open_hit;

  same_start_row("c.test");
  CurrentTime = T0 + 600;
  each_partial = 1;
  each_alive = T0 + 590;
  chathistory_boot_absences();
  CurrentTime = T0 + 700;
  absence_close(&srv_c);                          /* back */
  each_partial = 0;
  CurrentTime = T0 + 760;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_false(store_away_now());
  assert_true(overlaps(T0 + 300, T0 + 400, &open_hit));
  assert_false(open_hit);
  assert_false(overlaps(T0 + 701, T0 + 750, &open_hit));
}

/** A row this build cannot decode is left as it is, whatever the store
 * does while this build runs: the store is away from the last heartbeat
 * until it is back, its absences are kept in memory, and nothing is
 * written over the row or waits to be (the heartbeat is not held).  What a
 * later build wrote there is still there after a step back to this one. */
static void a_row_that_does_not_decode_is_left(void **state)
{
  int open_hit;

  undecoded_row("c.test");
  CurrentTime = T0 + 600;
  restart(T0 + 300);
  assert_true(store_away_now());                  /* from the heartbeat */
  assert_false(overlaps(T0 + 100, T0 + 299, &open_hit));
  assert_true(overlaps(T0 + 300, T0 + 310, &open_hit));
  assert_true(open_hit);
  assert_int_equal(put_count, 0);
  CurrentTime = T0 + 700;
  absence_close(&srv_c);                          /* back */
  assert_false(store_away_now());
  assert_true(overlaps(T0 + 300, T0 + 310, &open_hit));   /* kept, in memory */
  assert_false(open_hit);
  CurrentTime = T0 + 800;
  absence_open(&srv_c);                           /* away again */
  assert_true(store_away_now());
  assert_int_equal(chathistory_absences_flush(), 0);   /* nothing waits */
  CurrentTime = T0 + 800 + 15 * DAY;              /* and forgotten */
  assert_false(store_away_now());
  assert_int_equal(put_count, 0);
  assert_true(rows[0].present);
  assert_true(rows[0].undecoded);
}

/** Such a row of a store that is back U-lined: its record goes from
 * memory, the row stays, and its next CH A S writes nothing either. */
static void a_row_that_does_not_decode_outlives_a_uline(void **state)
{
  undecoded_row("services.test");
  CurrentTime = T0 + 600;
  restart(T0 + 300);
  assert_true(store_away_now());
  absence_close(&srv_u);
  assert_false(store_away_now());
  absence_close(&srv_u);
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_int_equal(put_count, 0);
  assert_true(rows[0].present);
  assert_true(rows[0].undecoded);
}

/** Such a row first read by the read again after a partial boot read: the
 * flush that stores what that read brought leaves it too. */
static void a_row_that_does_not_decode_is_left_by_the_read_again(void **state)
{
  undecoded_row("c.test");
  CurrentTime = T0 + 600;
  each_partial = 1;
  each_alive = T0 + 300;
  chathistory_boot_absences();
  each_partial = 0;
  CurrentTime = T0 + 660;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_true(store_away_now());
  absences_unread_since = 0;
  assert_true(store_away_now());                  /* its own absence, not the read's */
  CurrentTime = T0 + 700;
  absence_close(&srv_c);
  assert_false(store_away_now());
  assert_int_equal(put_count, 0);
  assert_true(rows[0].undecoded);
}

/** The disk holds one more row: store @a name, not linked, away since
 * @a since. */
static void away_row(const char *name, time_t since)
{
  int i;

  for (i = 0; rows[i].name[0]; i++)
    ;
  assert_true(i < ROWS);
  snprintf(rows[i].name, sizeof rows[i].name, "%s", name);
  rows[i].present = 1;
  rows[i].n = 1;
  rows[i].iv[0] = rows[i].iv[2] = since;
}

/** Forgetting a store at the stale-data limit says so in the log, once,
 * by name -- whoever meets its absence first: a page, */
static void a_forgotten_absence_is_logged_once(void **state)
{
  absence_open(&srv_c);
  CurrentTime = T0 + 14 * DAY;
  assert_true(store_away_now());
  assert_int_equal(logged("is forgotten"), 0);
  CurrentTime = T0 + 14 * DAY + 1;
  assert_false(store_away_now());
  assert_false(page_partial(0, 0));
  assert_int_equal(logged("is forgotten"), 1);
  assert_int_equal(logged("storage peer c.test, away since 1700000000, is forgotten"), 1);
}

/** ... its own return, */
static void a_return_past_the_limit_is_logged(void **state)
{
  absence_open(&srv_c);
  CurrentTime = T0 + 20 * DAY;
  absence_close(&srv_c);
  assert_int_equal(logged("storage peer c.test, away since 1700000000, is forgotten"), 1);
  absence_close(&srv_c);
  assert_false(store_away_now());
  assert_int_equal(logged("is forgotten"), 1);
}

/** ... or its leaving again.  A closed absence that ages out under the
 * floor is not a store forgotten: nothing is said. */
static void a_split_after_a_forgotten_one_is_logged(void **state)
{
  int open_hit;

  absence_open(&srv_d);                           /* d: away T0 to T0 + 60 */
  CurrentTime = T0 + 60;
  absence_close(&srv_d);
  absence_open(&srv_c);
  CurrentTime = T0 + 20 * DAY;
  absence_open(&srv_c);                           /* left again, never back */
  assert_int_equal(logged("storage peer c.test, away since 1700000060, is forgotten"), 1);
  live_floor_ms = trimmed_ms = (uint64_t)(T0 + DAY) * 1000ULL;
  assert_false(overlaps(T0, T0 + 60, &open_hit)); /* d's, aged out */
  assert_int_equal(logged("is forgotten"), 1);
}

/** The boot forgets an absence already past the limit (this server was
 * down for longer than what was left of it), says so, and neither counts
 * nor lists that store as away; its row goes from the disk. */
static void the_boot_counts_only_stores_still_away(void **state)
{
  away_row("c.test", T0);
  away_row("d.test", T0 + 15 * DAY - 100);
  CurrentTime = T0 + 15 * DAY;
  chathistory_boot_absences();
  assert_int_equal(logged("absences read: 2 row(s), 1 store(s) away"), 1);
  assert_int_equal(logged("is away since"), 1);
  assert_int_equal(logged("storage peer d.test is away since"), 1);
  assert_int_equal(logged("storage peer c.test, away since 1700000000, is forgotten"), 1);
  assert_false(rows[row_of("c.test")].present);
  assert_true(rows[row_of("d.test")].present);
  assert_true(store_away_now());                  /* d */
  assert_int_equal(logged("is forgotten"), 1);
}

/** While a boot read stays partial, each minute's read again brings the
 * row's interval back, and -- once the read's own "every store is away"
 * has passed the limit too -- a page forgets it again: said once all the
 * same. */
static void a_forgotten_absence_read_again_is_not_logged_again(void **state)
{
  int minute, open_hit;

  away_row("c.test", T0);
  CurrentTime = T0 + 10 * DAY;
  each_partial = 2;                               /* every row, then an error */
  chathistory_boot_absences();
  CurrentTime += 14 * DAY;
  for (minute = 0; minute < 5; minute++) {
    CurrentTime += 60;
    assert_int_equal(chathistory_absences_flush(), 1);
    assert_non_null(absences_of("c.test", 0));
    assert_int_equal(absences_of("c.test", 0)->a[0].start, T0);   /* back */
    assert_false(overlaps(T0, 0, &open_hit));
    assert_int_equal(absences_of("c.test", 0)->a[0].start, 0);    /* and gone */
  }
  assert_int_equal(logged("is forgotten"), 1);
}

/** A store split away before the restart and back past the stale-data
 * limit while the boot's read was still in part: the read again forgets
 * the open interval its row held, as its return forgets it after a whole
 * read (a_store_back_past_the_limit_has_no_absence), and says so. */
static void a_return_past_the_limit_before_the_read_again_is_forgotten(void **state)
{
  int open_hit, r;

  absence_open(&srv_c);                           /* c leaves at T0 */
  CurrentTime = T0 + 15 * DAY;
  each_partial = 1;
  each_alive = CurrentTime - 10;
  free_absences();
  chathistory_boot_absences();                    /* in part: its row not read */
  CurrentTime += 30;
  absence_close(&srv_c);                          /* back, past the limit */
  each_partial = 0;
  CurrentTime += 30;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_false(store_away_now());
  assert_false(overlaps(T0, CurrentTime, &open_hit));
  r = row_of("c.test");
  assert_true(rows[r].linked);
  assert_int_equal(rows[r].n, 0);
  assert_int_equal(logged("storage peer c.test, away since 1700000000, is forgotten"), 1);
}

/** The same with its row read at the boot, before the read failed: its
 * return dropped the interval, and the read again does not bring it
 * back. */
static void a_forgotten_return_is_not_read_back(void **state)
{
  int open_hit, r;

  absence_open(&srv_c);                           /* c leaves at T0 */
  CurrentTime = T0 + 15 * DAY;
  each_partial = 2;                               /* every row, then an error */
  each_alive = CurrentTime - 10;
  free_absences();
  chathistory_boot_absences();
  CurrentTime += 30;
  absence_close(&srv_c);                          /* back: forgotten */
  each_partial = 0;
  CurrentTime += 30;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_false(store_away_now());
  assert_false(overlaps(T0, CurrentTime, &open_hit));
  r = row_of("c.test");
  assert_true(rows[r].linked);
  assert_int_equal(rows[r].n, 0);
  assert_int_equal(logged("is forgotten"), 1);
}

/** A store linked when the last run went down, back only after this run
 * had known it away for longer than the limit, the boot's read still in
 * part: the read again gives it no interval, as its return leaves none of
 * the one a whole boot read opens. */
static void a_linked_store_back_past_the_limit_before_the_read_again(void **state)
{
  int open_hit, r;

  absence_close(&srv_c);                          /* c linked at T0 */
  CurrentTime = T0 + 1000;
  each_partial = 1;
  each_alive = T0 + 900;
  free_absences();
  chathistory_boot_absences();
  CurrentTime = T0 + 1000 + 15 * DAY;
  absence_close(&srv_c);                          /* back */
  each_partial = 0;
  CurrentTime += 60;
  assert_int_equal(chathistory_absences_flush(), 0);
  assert_false(overlaps(T0 + 900, T0 + 2000, &open_hit));
  r = row_of("c.test");
  assert_true(rows[r].linked);
  assert_int_equal(rows[r].n, 0);
  assert_int_equal(logged("is forgotten"), 1);

  /* The whole read it agrees with. */
  CurrentTime = T0 + 1000;
  linked_row("c.test", T0);
  restart(T0 + 900);
  CurrentTime = T0 + 1000 + 15 * DAY;
  absence_close(&srv_c);
  assert_false(overlaps(T0 + 900, T0 + 2000, &open_hit));
  assert_int_equal(rows[row_of("c.test")].n, 0);
}

/** A heartbeat later than the boot by more than the HLC may lead the wall
 * clock (the clock stepped back across the restart): a store linked then
 * is away from its link time, not from the boot, so the downtime is
 * covered. */
static void a_heartbeat_past_the_boot_falls_back_to_the_link(void **state)
{
  int open_hit;

  absence_close(&srv_c);                          /* c linked at T0 */
  CurrentTime = T0 + 500;                         /* boot: the clock went back */
  restart(T0 + 900);
  assert_true(store_away_now());
  assert_true(overlaps(T0 + 100, T0 + 200, &open_hit));
  assert_true(open_hit);
}

/** A heartbeat a little later than the boot is the HLC's lead over the
 * wall clock (a peer's clock runs ahead, and the restart was quicker than
 * that lead): the run was up no earlier than the heartbeat less the most
 * the HLC may lead (HLC_MAX_FORWARD_MS), and a store linked for a day is
 * away from then -- not for the day it was linked. */
static void a_heartbeat_just_past_the_boot_opens_near_the_boot(void **state)
{
  int open_hit, r;

  absence_close(&srv_c);                          /* c linked at T0 */
  CurrentTime = T0 + DAY;                         /* the boot, a day later */
  restart(T0 + DAY + 30);                         /* the heartbeat: 30 s past it */
  assert_true(store_away_now());
  r = row_of("c.test");
  assert_int_equal(rows[r].n, 1);
  assert_int_equal(rows[r].iv[0], T0 + DAY - 30); /* the heartbeat less 60 s */
  assert_int_equal(rows[r].iv[1], 0);
  assert_int_equal(rows[r].iv[2], T0 + DAY);      /* known so since the boot */
  assert_false(overlaps(T0 + 3600, T0 + DAY - 31, &open_hit));
  assert_true(overlaps(T0 + DAY - 5, T0 + DAY, &open_hit));   /* the downtime */
  assert_true(open_hit);
  CurrentTime = T0 + DAY + 3;
  absence_close(&srv_c);                          /* back */
  assert_false(overlaps(T0 + 3600, T0 + DAY - 31, &open_hit));
}

/** The same lead at its limit, and one second past it: the heartbeat less
 * the bound is the boot itself, then the link time. */
static void the_lead_is_bounded_by_the_forward_bound(void **state)
{
  absence_close(&srv_c);                          /* c linked at T0 */
  CurrentTime = T0 + DAY;
  restart(T0 + DAY + 60);
  assert_int_equal(rows[row_of("c.test")].iv[0], T0 + DAY);
  absence_close(&srv_c);
  assert_int_equal(rows[row_of("c.test")].linked, T0 + DAY);
  CurrentTime = T0 + 2 * DAY;
  restart(T0 + 2 * DAY + 61);
  assert_int_equal(rows[row_of("c.test")].n, 2);
  assert_int_equal(rows[row_of("c.test")].iv[3], T0 + DAY);   /* its link time */
  assert_int_equal(rows[row_of("c.test")].iv[4], 0);
}

/** The bound is the setting's: with a shorter one a heartbeat 30 s past
 * the boot is no HLC lead, and with none (0) the HLC may lead by any time,
 * so no heartbeat past the boot says when the run went down: the link time
 * does. */
static void a_lead_past_the_setting_falls_back_to_the_link(void **state)
{
  CurrentTime = T0 + DAY;
  forward_ms = 10000;
  linked_row("c.test", T0);                       /* c linked at T0 */
  restart(T0 + DAY + 30);
  assert_int_equal(rows[row_of("c.test")].iv[0], T0);
  forward_ms = 0;
  linked_row("c.test", T0);
  restart(T0 + DAY + 5);
  assert_int_equal(rows[row_of("c.test")].iv[0], T0);
  forward_ms = 10500;                             /* read as whole seconds, up */
  linked_row("c.test", T0);
  restart(T0 + DAY + 11);
  assert_int_equal(rows[row_of("c.test")].iv[0], T0 + DAY);
}

/** A store that linked later than the heartbeat less the bound is away
 * from when it linked: never from before. */
static void a_lead_never_reaches_before_the_link(void **state)
{
  CurrentTime = T0 + DAY - 10;
  absence_close(&srv_c);                          /* c linked 10 s before the boot */
  CurrentTime = T0 + DAY;
  restart(T0 + DAY + 30);
  assert_int_equal(rows[row_of("c.test")].iv[0], T0 + DAY - 10);
}

/** The clock really went back across the restart, by less than the bound:
 * the heartbeat (in the old clock) is 30 s past the boot (in the new one),
 * 10 s after the run went down.  The absence starts before the run went
 * down, in the new clock's time too: the downtime is covered. */
static void a_small_step_back_still_covers_the_downtime(void **state)
{
  int open_hit;

  absence_close(&srv_c);                          /* c linked at T0 */
  CurrentTime = T0 + 970;                         /* the boot: 40 s were taken back */
  restart(T0 + 1000);                             /* T0 + 960 by the clock as it is now */
  assert_true(overlaps(T0 + 960, T0 + 965, &open_hit));
  assert_true(open_hit);
}

/** A linked store whose link time is not known (a row that says only that
 * it was linked) is away from the heartbeat less the bound too, not from
 * the beginning of time. */
static void a_lead_bounds_an_unknown_link_time_too(void **state)
{
  int open_hit;

  linked_row("c.test", 1);
  CurrentTime = T0 + DAY;
  restart(T0 + DAY + 30);
  assert_int_equal(rows[row_of("c.test")].iv[0], T0 + DAY - 30);
  assert_false(overlaps(T0, T0 + 3600, &open_hit));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(an_open_absence_within_the_limit_stays, setup, teardown),
    cmocka_unit_test_setup_teardown(an_open_absence_past_the_limit_is_forgotten, setup, teardown),
    cmocka_unit_test_setup_teardown(the_smallest_limit_is_a_minute, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unreceived_span_follows_the_absence, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_back_past_the_limit_has_no_absence, setup, teardown),
    cmocka_unit_test_setup_teardown(a_closed_absence_keeps_its_own_rule, setup, teardown),
    cmocka_unit_test_setup_teardown(a_new_absence_after_a_forgotten_one_starts_now, setup, teardown),
    cmocka_unit_test_setup_teardown(only_the_forgotten_absence_goes, setup, teardown),
    cmocka_unit_test_setup_teardown(a_split_outlives_two_restarts, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_linked_at_the_restart_is_away_from_then, setup, teardown),
    cmocka_unit_test_setup_teardown(a_time_from_the_future_is_now, setup, teardown),
    cmocka_unit_test_setup_teardown(a_forgotten_store_goes_from_the_disk, setup, teardown),
    cmocka_unit_test_setup_teardown(a_failed_write_is_tried_again, setup, teardown),
    cmocka_unit_test_setup_teardown(a_ulined_server_has_no_absence, setup, teardown),
    cmocka_unit_test_setup_teardown(a_closed_split_from_the_future_keeps_its_end, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_still_linked_writes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_back_ulined_is_forgotten, setup, teardown),
    cmocka_unit_test_setup_teardown(a_flushed_empty_record_goes, setup, teardown),
    cmocka_unit_test_setup_teardown(a_crash_before_the_heartbeat_opens_at_the_link, setup, teardown),
    cmocka_unit_test_setup_teardown(a_flush_counts_what_is_still_not_stored, setup, teardown),
    cmocka_unit_test_setup_teardown(a_partial_boot_read_is_away, setup, teardown),
    cmocka_unit_test_setup_teardown(a_partial_boot_read_is_read_again, setup, teardown),
    cmocka_unit_test_setup_teardown(a_short_outage_is_not_forgotten, setup, teardown),
    cmocka_unit_test_setup_teardown(the_fold_goes_by_start, setup, teardown),
    cmocka_unit_test_setup_teardown(a_return_before_the_read_again_is_kept, setup, teardown),
    cmocka_unit_test_setup_teardown(the_same_start_keeps_the_longer, setup, teardown),
    cmocka_unit_test_setup_teardown(a_return_at_a_saved_start_is_kept, setup, teardown),
    cmocka_unit_test_setup_teardown(the_fold_spares_the_open_one, setup, teardown),
    cmocka_unit_test_setup_teardown(a_partial_boot_read_makes_pm_pages_partial, setup, teardown),
    cmocka_unit_test_setup_teardown(the_fold_keeps_the_later_end, setup, teardown),
    cmocka_unit_test_setup_teardown(a_close_before_the_open_ends_at_the_open, setup, teardown),
    cmocka_unit_test_setup_teardown(a_split_back_before_the_read_again_closes, setup, teardown),
    cmocka_unit_test_setup_teardown(the_boot_keeps_an_open_one_at_a_closed_start, setup, teardown),
    cmocka_unit_test_setup_teardown(the_read_again_keeps_an_open_one_at_a_closed_start, setup, teardown),
    cmocka_unit_test_setup_teardown(the_read_again_meets_each_of_a_same_start_pair, setup, teardown),
    cmocka_unit_test_setup_teardown(a_same_start_pair_back_before_the_read_again_closes, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_that_does_not_decode_is_left, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_that_does_not_decode_outlives_a_uline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_that_does_not_decode_is_left_by_the_read_again, setup, teardown),
    cmocka_unit_test_setup_teardown(a_forgotten_absence_is_logged_once, setup, teardown),
    cmocka_unit_test_setup_teardown(a_return_past_the_limit_is_logged, setup, teardown),
    cmocka_unit_test_setup_teardown(a_split_after_a_forgotten_one_is_logged, setup, teardown),
    cmocka_unit_test_setup_teardown(the_boot_counts_only_stores_still_away, setup, teardown),
    cmocka_unit_test_setup_teardown(a_forgotten_absence_read_again_is_not_logged_again, setup, teardown),
    cmocka_unit_test_setup_teardown(a_return_past_the_limit_before_the_read_again_is_forgotten, setup, teardown),
    cmocka_unit_test_setup_teardown(a_forgotten_return_is_not_read_back, setup, teardown),
    cmocka_unit_test_setup_teardown(a_linked_store_back_past_the_limit_before_the_read_again, setup, teardown),
    cmocka_unit_test_setup_teardown(a_heartbeat_past_the_boot_falls_back_to_the_link, setup, teardown),
    cmocka_unit_test_setup_teardown(a_heartbeat_just_past_the_boot_opens_near_the_boot, setup, teardown),
    cmocka_unit_test_setup_teardown(the_lead_is_bounded_by_the_forward_bound, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lead_past_the_setting_falls_back_to_the_link, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lead_never_reaches_before_the_link, setup, teardown),
    cmocka_unit_test_setup_teardown(a_small_step_back_still_covers_the_downtime, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lead_bounds_an_unknown_link_time_too, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
