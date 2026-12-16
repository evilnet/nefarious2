/*
 * chathistory_leg_reserve_cmocka.c - a bouncer catch-up leg leaves the
 * reserve request slots to on-demand pages (H7)
 *
 * The real chathistory_replay_leg and start_fed_query_ex, over a table
 * of request slots this test fills: with FED_SLOTS_RESERVE (16) slots or
 * fewer free a leg that a store would answer is DEFERRED and takes no
 * slot; with one more free it is asked (PENDING) and takes one; an
 * on-demand page (start_fed_query) still gets one of the 16; a leg that
 * only wants its rows' children asked is never held; and a leg at or past
 * its wait's deadline is tried once more -- asked when a slot past the
 * reserve is open, its local rows, partial, when it is still held.  A
 * leg told that another waits ahead of it takes no slot at all, however
 * many are free.  The STATS counters of legs that waited, of legs that
 * went unasked for want of a slot and of legs whose rows' children alone
 * went unasked are checked on the way, and the STATS line that reports
 * them.  replay.c's queue and its timer are replay_slot_cmocka's, and the
 * two together catchup_slots_cmocka's.
 *
 * m_chathistory.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_search_job_cmocka does), so
 * the program keeps the leg and what it reaches.  The store is a table of
 * made-up rows, the network one storage server (numeric index STORE_IDX)
 * and the timer queue the test's: a request is never answered here.  What
 * the leg is not meant to reach is named at the end of this file and
 * fails the case if it is reached.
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
/* The ircd around the leg                                             */
/* ------------------------------------------------------------------ */

#define T0 ((time_t)1700000000)

time_t CurrentTime = T0;
int log_inassert;
struct Client me;

#define STORE_IDX 7

static struct Client store;       /**< the storage server */
static struct Connection store_con;
static struct Client requester;   /**< the catch-up's client, ABAAB */
static struct User requester_user;
static struct Connection requester_con;
static int children_on;           /**< FEAT_CHATHISTORY_FED_CHILDREN */
static int lines_sent;            /**< CH Q lines to the store */

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

int feature_int(enum Feature feat)
{
  return feat == FEAT_CHATHISTORY_TIMEOUT ? 5 : 100;
}

int feature_bool(enum Feature feat)
{
  if (feat == FEAT_CHATHISTORY_FEDERATION)
    return 1;
  if (feat == FEAT_CHATHISTORY_FED_CHILDREN)
    return children_on;
  return 0;
}

/* A numeric is its index in three hex digits here: only this file's
 * functions read or write one. */
const char *inttobase64(char *buf, unsigned int v, unsigned int count)
{
  sprintf(buf, "%03x", v & 0xfff);
  return buf;
}

unsigned int base64toint(const char *s)
{
  return (unsigned int)strtoul(s, NULL, 16);
}

struct Client *FindNServer(const char *numeric)
{
  return base64toint(numeric) == STORE_IDX ? &store : NULL;
}

struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{
  return NULL;   /* no U-lines */
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  assert_ptr_equal(to, &store);
  lines_sent++;
}

/* ---- the timer queue: a request is never answered here ---- */

struct Timer *timer_init(struct Timer *t) { return t; }
void timer_add(struct Timer *t, EventCallBack cb, void *data,
               enum TimerType type, time_t value) {}
void timer_del(struct Timer *t) {}
void timer_chg(struct Timer *t, enum TimerType type, time_t value) {}

static int slots_freed;   /**< replay_fed_slot_freed() calls */
void replay_fed_slot_freed(void) { slots_freed++; }

/* ---- STATS chathistory: the lines chathistory_fed_report sends ---- */

static char report[4][256];
static int nreport;

int send_reply(struct Client *to, int reply, ...)
{
  const char *fmt;
  va_list vl;

  assert_true(nreport < 4);
  va_start(vl, reply);
  fmt = va_arg(vl, const char *);   /* SND_EXPLICIT: the pattern follows */
  vsnprintf(report[nreport++], sizeof(report[0]), fmt, vl);
  va_end(vl);
  return 0;
}

/* ---- the store: rows a day old, never received here ---- */

static int nrows = 3;

int history_is_available(void) { return 1; }
uint64_t history_live_floor_ms(void) { return 0; }
uint64_t history_recv_now_ms(void) { return (uint64_t)CurrentTime * 1000ULL; }
int history_recv_covers(const char *target, uint64_t lo, uint64_t hi) { return 0; }
int history_recv_peer_missing(void) { return 0; }
int history_recv_absences_put(const char *name, time_t linked, const int64_t *iv, int n) { return 0; }
uint64_t history_trimmed_floor_ms(void) { return 0; }
time_t stale_limit(void) { return 0; }
struct Channel *hSeekChannel(const char *name) { return NULL; }
int history_attach_context(const char *target, struct HistoryMessage *rows) { return 0; }
int presence_filter_messages(struct Client *sptr, const char *target,
                             struct HistoryMessage **head, int count, int ovr)
{
  return count;
}

struct PresenceQueryFilter *presence_query_filter_open(struct Client *sptr,
                                                       const char *target,
                                                       int ovr, int *rc)
{
  *rc = 0;
  return NULL;
}
struct HistoryRowFilter *presence_query_filter_hook(struct PresenceQueryFilter *pf)
{
  return NULL;
}
void presence_query_filter_close(struct PresenceQueryFilter *pf) {}

int history_query_latest_after(const char *target, int limit,
                               const char *since_ts, const char *since_msgid,
                               struct HistoryMessage **result,
                               struct HistoryRowFilter *hook)
{
  struct HistoryMessage *head = NULL, **tail = &head;
  int i;

  for (i = 0; i < nrows && i < limit; i++) {
    struct HistoryMessage *m = (struct HistoryMessage *)calloc(1, sizeof(*m));
    assert_non_null(m);
    snprintf(m->msgid, sizeof(m->msgid), "AB-%d", i + 1);
    snprintf(m->timestamp, sizeof(m->timestamp), "%lu.000",
             (unsigned long)(T0 - 86400 + i));
    m->type = HISTORY_PRIVMSG;
    snprintf(m->sender, sizeof(m->sender), "ann!a@h");
    snprintf(m->content, sizeof(m->content), "row %d", i + 1);
    *tail = m;
    tail = &m->next;
  }
  *result = head;
  return i;
}

void history_free_messages(struct HistoryMessage *list)
{
  while (list) {
    struct HistoryMessage *n = list->next;
    free(list);
    list = n;
  }
}

/* "sec.mmm" <-> "Y<sec>.mmm": only each other's inverse matters here. */
int history_unix_to_iso(const char *unix_ts, char *iso, size_t n)
{
  snprintf(iso, n, "Y%s", unix_ts);
  return 0;
}

int history_iso_to_unix(const char *iso, char *unix_buf, size_t n)
{
  if (iso[0] != 'Y')
    return -1;
  snprintf(unix_buf, n, "%s", iso + 1);
  return 0;
}

uint64_t history_parse_ms(const char *ts)
{
  return (uint64_t)strtoull(ts, NULL, 10) * 1000ULL;
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

static struct ChathistoryAd store_ad;
static struct FedRequest busy;    /**< what fills a slot taken before */

/** Fill the request table so that @a n slots are free. */
static void free_slots(int n)
{
  int i;

  for (i = 0; i < MAX_FED_REQUESTS; i++)
    fed_requests[i] = i < MAX_FED_REQUESTS - n ? &busy : NULL;
}

/** The leg of a catch-up of @a sptr for #a, rows since a day and a
 * minute ago, waiting until @a deadline (0: it has not waited), with
 * another leg waiting ahead of it or not (@a queued). */
static int leg_behind(int queued, time_t deadline, struct HistoryMessage **out,
                      int *flags)
{
  char since[32];

  snprintf(since, sizeof(since), "%lu.000", (unsigned long)(T0 - 86400 - 60));
  return chathistory_replay_leg(&requester, "#a", 50, since, NULL, 1, 1,
                                deadline, queued, out, flags);
}

/** The same with nobody waiting ahead. */
static int leg(time_t deadline, struct HistoryMessage **out, int *flags)
{
  return leg_behind(0, deadline, out, flags);
}

static int setup(void **state)
{
  memset(&store, 0, sizeof(store));
  memset(&requester, 0, sizeof(requester));
  memset(&requester_user, 0, sizeof(requester_user));
  memset(&requester_con, 0, sizeof(requester_con));
  cli_connect(&requester) = &requester_con;
  con_client(&requester_con) = &requester;
  memset(&store_ad, 0, sizeof(store_ad));
  memset(&store_con, 0, sizeof(store_con));
  cli_connect(&store) = &store_con;
  con_client(&store_con) = &store;
  cli_status(&store) = STAT_SERVER;
  inttobase64(cli_yxx(&store), STORE_IDX, 2);
  strcpy(cli_yxx(&me), "AB");
  cli_user(&requester) = &requester_user;
  requester_user.server = &me;
  strcpy(cli_yxx(&requester), "AAB");
  store_ad.has_advertisement = 1;
  store_ad.is_storage_server = 1;
  store_ad.retention_days = 0;   /* unlimited: it covers every page */
  server_ads[STORE_IDX] = &store_ad;
  CurrentTime = T0;
  children_on = 0;
  nrows = 3;
  lines_sent = 0;
  slots_freed = 0;
  fed_legs_deferred = fed_legs_unasked = fed_slot_misses = 0;
  fed_legs_kids_unasked = 0;
  nreport = 0;
  memset(fed_started_why, 0, sizeof(fed_started_why));
  return 0;
}

static int teardown(void **state)
{
  int i;

  for (i = 0; i < MAX_FED_REQUESTS; i++)
    if (fed_requests[i] && fed_requests[i] != &busy)
      free_fed_request(fed_requests[i]);
  memset(fed_requests, 0, sizeof(fed_requests));
  server_ads[STORE_IDX] = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** 48 slots busy, 16 free: the leg waits, takes no slot, asks nothing. */
static void with_only_the_reserve_free_a_leg_waits(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(FED_SLOTS_RESERVE);
  assert_int_equal(leg(0, &out, &flags), REPLAY_LEG_DEFERRED);
  assert_null(out);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_deferred, 1);
  assert_int_equal(fed_legs_unasked, 0);
  assert_int_equal(fed_slot_misses, 0);
}

/** A leg that waits again (a slot freed and was taken first) is one leg
 * that waited, not two. */
static void a_leg_that_waits_again_is_counted_once(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(FED_SLOTS_RESERVE);
  assert_int_equal(leg(0, &out, &flags), REPLAY_LEG_DEFERRED);
  CurrentTime = T0 + 1;
  assert_int_equal(leg(T0 + 5, &out, &flags), REPLAY_LEG_DEFERRED);
  assert_int_equal(fed_legs_deferred, 1);
}

/** 17 free: the leg is asked and takes a slot past the reserve. */
static void with_one_past_the_reserve_a_leg_is_asked(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(FED_SLOTS_RESERVE + 1);
  assert_int_equal(leg(0, &out, &flags), REPLAY_LEG_PENDING);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 1);
  assert_int_equal(fed_legs_deferred, 0);
}

/** A leg that waited and finds a slot within its wait is asked. */
static void a_leg_within_its_wait_is_asked(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(FED_SLOTS_RESERVE + 1);
  CurrentTime = T0 + 4;
  assert_int_equal(leg(T0 + 5, &out, &flags), REPLAY_LEG_PENDING);
  assert_int_equal(lines_sent, 1);
}

/** First come, first served: a leg told that another waits ahead of it
 * waits too, with every slot free, and takes none; the page that comes
 * next is not held by that. */
static void behind_the_queue_a_leg_waits(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(MAX_FED_REQUESTS);
  assert_int_equal(leg_behind(1, 0, &out, &flags), REPLAY_LEG_DEFERRED);
  assert_null(out);
  assert_int_equal(fed_free_slots(), MAX_FED_REQUESTS);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_deferred, 1);
  assert_int_equal(fed_legs_unasked, 0);

  assert_non_null(start_fed_query(&requester, "#a", "#a", "LATEST", "*", 50,
                                  NULL, 0, 0, NULL, 1));
  assert_int_equal(lines_sent, 1);
}

/** Behind the queue at its deadline, or when it may not wait: its local
 * rows, partial, unasked -- the open slots are the queue's. */
static void behind_the_queue_past_its_wait_a_leg_goes_local(void **state)
{
  struct HistoryMessage *out;
  int flags, n;

  free_slots(MAX_FED_REQUESTS);
  CurrentTime = T0 + 5;
  n = leg_behind(1, T0 + 5, &out, &flags);
  assert_int_equal(n, 3);
  assert_true(flags & REPLAY_PARTIAL);
  assert_true(flags & REPLAY_UNASKED);
  history_free_messages(out);
  n = leg_behind(1, -1, &out, &flags);
  assert_int_equal(n, 3);
  assert_true(flags & REPLAY_UNASKED);
  history_free_messages(out);
  assert_int_equal(fed_free_slots(), MAX_FED_REQUESTS);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_unasked, 2);
}

/** An on-demand page still gets one of the 16. */
static void a_page_takes_a_reserve_slot(void **state)
{
  struct FedRequest *req;

  free_slots(FED_SLOTS_RESERVE);
  req = start_fed_query(&requester, "#a", "#a", "LATEST", "*", 50,
                        NULL, 0, 0, NULL, 1);
  assert_non_null(req);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE - 1);
  assert_int_equal(lines_sent, 1);
  assert_int_equal(fed_start_held, 0);
}

/** A leg no store covers, that would only ask a store for its rows'
 * children, is not held: it is its local rows, not partial.  It is
 * counted, on its own: it is neither a leg that waited nor one sent
 * partial, and before the reserve it was asked. */
static void a_children_only_leg_is_not_held(void **state)
{
  struct HistoryMessage *out;
  int flags, n;

  children_on = 1;
  store_ad.features = CH_AD_CHILDREN;
  store_ad.retention_days = 1;   /* the page, a day old, is past it */
  free_slots(FED_SLOTS_RESERVE);
  n = leg(0, &out, &flags);
  assert_int_equal(n, 3);
  assert_non_null(out);
  assert_false(flags & REPLAY_PARTIAL);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_deferred, 0);
  assert_int_equal(fed_legs_unasked, 0);
  assert_int_equal(fed_legs_kids_unasked, 1);
  assert_false(flags & REPLAY_UNASKED);   /* its page is whole */
  history_free_messages(out);

  /* Behind the queue it takes no slot either, and does not wait. */
  free_slots(MAX_FED_REQUESTS);
  n = leg_behind(1, 0, &out, &flags);
  assert_int_equal(n, 3);
  assert_false(flags & REPLAY_PARTIAL);
  assert_int_equal(fed_free_slots(), MAX_FED_REQUESTS);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_deferred, 0);
  assert_int_equal(fed_legs_kids_unasked, 2);
  history_free_messages(out);

  /* The same leg with a slot past the reserve: its children are asked. */
  free_slots(FED_SLOTS_RESERVE + 1);
  assert_int_equal(leg(0, &out, &flags), REPLAY_LEG_PENDING);
  assert_int_equal(lines_sent, 1);
  assert_int_equal(fed_legs_kids_unasked, 2);

  /* STATS chathistory shows all three, each under its own name. */
  fed_legs_deferred = 7;
  fed_legs_unasked = 5;
  chathistory_fed_report(&requester);
  assert_int_equal(nreport, 3);
  assert_string_equal(report[1],
                      "H :  Federation catch-up legs: waited for a slot 7, "
                      "unasked for want of one 5, "
                      "children unasked for want of one 2");
}

/** At its deadline a leg is tried once more: with a slot past the reserve
 * open (the timeout that ended its wait freed it) it is asked and takes
 * it, as it would have a second earlier. */
static void at_the_deadline_a_leg_asks_once(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(FED_SLOTS_RESERVE + 1);
  CurrentTime = T0 + 5;
  assert_int_equal(leg(T0 + 5, &out, &flags), REPLAY_LEG_PENDING);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 1);
  assert_int_equal(fed_legs_unasked, 0);
}

/** So is one past it (a catch-up kept behind the user's own page meanwhile). */
static void past_the_deadline_a_leg_asks_once(void **state)
{
  struct HistoryMessage *out;
  int flags;

  free_slots(MAX_FED_REQUESTS);
  CurrentTime = T0 + 60;
  assert_int_equal(leg(T0 + 5, &out, &flags), REPLAY_LEG_PENDING);
  assert_int_equal(lines_sent, 1);
  assert_int_equal(fed_legs_unasked, 0);
}

/** At its deadline and still held: its local rows, partial, counted as
 * unasked, and the caller is told it went unasked. */
static void at_the_deadline_a_leg_still_held_goes_local(void **state)
{
  struct HistoryMessage *out;
  int flags, n;

  free_slots(FED_SLOTS_RESERVE);
  CurrentTime = T0 + 5;
  n = leg(T0 + 5, &out, &flags);
  assert_int_equal(n, 3);
  assert_true(flags & REPLAY_PARTIAL);
  assert_true(flags & REPLAY_UNASKED);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_deferred, 0);
  assert_int_equal(fed_legs_unasked, 1);
  history_free_messages(out);
}

/** A leg that may not wait (an earlier wait ran out) and finds only the
 * reserve free: its local rows, partial, counted as unasked. */
static void a_leg_that_may_not_wait_goes_local(void **state)
{
  struct HistoryMessage *out;
  int flags, n;

  free_slots(FED_SLOTS_RESERVE);
  n = leg(-1, &out, &flags);
  assert_int_equal(n, 3);
  assert_true(flags & REPLAY_PARTIAL);
  assert_true(flags & REPLAY_UNASKED);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 0);
  assert_int_equal(fed_legs_deferred, 0);
  assert_int_equal(fed_legs_unasked, 1);
  history_free_messages(out);
}

/** A leg that goes unasked for want of a slot with no row here returns
 * nothing, and still tells its caller: the client is shown an empty
 * partial batch for it (replay.c). */
static void an_unasked_leg_with_no_rows_still_says_so(void **state)
{
  struct HistoryMessage *out;
  int flags;

  nrows = 0;
  free_slots(FED_SLOTS_RESERVE);
  assert_int_equal(leg(-1, &out, &flags), 0);
  assert_null(out);
  assert_true(flags & REPLAY_UNASKED);
  assert_true(flags & REPLAY_PARTIAL);
  assert_int_equal(fed_legs_unasked, 1);

  /* Asked, it says nothing of the kind. */
  free_slots(FED_SLOTS_RESERVE + 1);
  assert_int_equal(leg(-1, &out, &flags), REPLAY_LEG_PENDING);
  assert_int_equal(flags, 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(with_only_the_reserve_free_a_leg_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(a_leg_that_waits_again_is_counted_once, setup, teardown),
    cmocka_unit_test_setup_teardown(with_one_past_the_reserve_a_leg_is_asked, setup, teardown),
    cmocka_unit_test_setup_teardown(a_leg_within_its_wait_is_asked, setup, teardown),
    cmocka_unit_test_setup_teardown(behind_the_queue_a_leg_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(behind_the_queue_past_its_wait_a_leg_goes_local, setup, teardown),
    cmocka_unit_test_setup_teardown(a_page_takes_a_reserve_slot, setup, teardown),
    cmocka_unit_test_setup_teardown(a_children_only_leg_is_not_held, setup, teardown),
    cmocka_unit_test_setup_teardown(at_the_deadline_a_leg_asks_once, setup, teardown),
    cmocka_unit_test_setup_teardown(past_the_deadline_a_leg_asks_once, setup, teardown),
    cmocka_unit_test_setup_teardown(at_the_deadline_a_leg_still_held_goes_local, setup, teardown),
    cmocka_unit_test_setup_teardown(a_leg_that_may_not_wait_goes_local, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unasked_leg_with_no_rows_still_says_so, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* What the leg is not meant to reach                                  */
/* ------------------------------------------------------------------ */

static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  fail_msg("%s reached", what);
  abort();
}

struct Client *findNUser(const char *p0) { never("findNUser"); }
int chathistory_sender_rows(struct Client *p0, const char *p1, unsigned int p2, enum hm_page_op p3, const struct hm_pos *p4, const struct hm_pos *p5, int p6, struct HistoryMessage **p7, int *p8) { never("chathistory_sender_rows"); }
struct Membership *find_member_link(struct Channel *p0, const struct Client *p1) { never("find_member_link"); }
struct Membership *find_acting_member(struct Channel *p0, struct Client *p1) { never("find_acting_member"); }
int history_between_descending(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4) { never("history_between_descending"); }
int history_msgid_ref_timestamp(const char *p0, const char *p1, char *p2) { never("history_msgid_ref_timestamp"); }
int history_redact_lookup(struct HistoryRedactLookup *p0, const char *p1, const char *p2, int p3) { never("history_redact_lookup"); }
void history_redact_lookup_close(struct HistoryRedactLookup *p0) { never("history_redact_lookup_close"); }
struct HistoryRedactLookup *history_redact_lookup_open(void) { never("history_redact_lookup_open"); }
void replay_leg_done(struct Client *p0, unsigned long p1, const char *p2, struct HistoryMessage *p3, int p4, int p5, unsigned int p6) { never("replay_leg_done"); }
void replay_start_batch(struct Client *p0, const char *p1, struct HistoryMessage *p2, int p3, int p4, const char *p5, int p6, const char *p7, unsigned int p8) { never("replay_start_batch"); }
