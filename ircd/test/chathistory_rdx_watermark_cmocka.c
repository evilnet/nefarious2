/*
 * chathistory_rdx_watermark_cmocka.c - whose REDACT watermark a catch-up
 * reads and moves (H4)
 *
 * Every store keeps its own REDACT catch-up watermark (history.c, under
 * the store's name; history_view_cmocka holds the storage to its rules).
 * These cases hold m_chathistory.c's call sites to it, on the REAL code,
 * with two stores linked here, B and C:
 *
 *  - a kick (ad_store_back, or the retry) asks a store with CH Q * D from
 *    that store's own watermark less 60 s, or from 0 when it has none;
 *  - a round that completes sets the watermark of the store it asked, and
 *    a continuing round asks the same store from its newest row;
 *  - a store that leaves after it came back on this link has its mark
 *    restamped (touch), judged as of when it came back; one that leaves
 *    before its burst ended is not touched, on any link;
 *  - so C, split before B's round completes, is asked on its return from
 *    C's mark, not from where B's round left B's;
 *  - a round goes out under an id of its store's own, and that store owes
 *    its E (H6); a store that leaves with its round out is counted off at
 *    once: the round ends from its timer, moved to now, cut and not timed
 *    out, moves no mark and arms no retry -- not even for a store back
 *    under the same numeric before the old round ends, by either of the
 *    two marks the departure leaves (the request's store_left, the
 *    catch-up's own left);
 *  - a catch-up takes no request slot out of the reserve on-demand pages
 *    keep (H7): with only the reserve free it asks nothing and its retry
 *    is armed, at the kick and at a continuing round;
 *  - a slot miss is no failure of the store: its retry comes at the first
 *    interval every time, and the backed-off interval a failing store has
 *    reached is neither grown nor reset by it.
 *
 * m_chathistory.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_absence_cmocka does), so the
 * program keeps only what the catch-up reaches; the watermark store, the
 * wire and the rest of the ircd are the test's, below.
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

#define T0    ((time_t)1700000000)
#define MS(t) ((uint64_t)(t) * 1000ULL)

/* ------------------------------------------------------------------ */
/* The ircd around the catch-up                                        */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;

static struct Client store_b;     /**< numeric BB */
static struct Client store_c;     /**< numeric CC */
static struct Connection conn_b, conn_c;
static int c_linked;              /**< FindNServer("CC") finds it */

struct Client *FindNServer(const char *numeric)
{
  if (!strcmp(numeric, "AA"))
    return &me;
  if (!strcmp(numeric, "BB"))
    return &store_b;
  if (!strcmp(numeric, "CC"))
    return c_linked ? &store_c : NULL;
  return NULL;
}

/* P10 numerics: two base64 characters are all these cases use. */
static const char b64[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]";

unsigned int base64toint(const char *s)
{
  unsigned int n = 0;

  for (; *s; s++)
    n = (n << 6) | (unsigned int)(strchr(b64, *s) - b64);
  return n;
}

const char *inttobase64(char *buf, unsigned int v, unsigned int count)
{
  buf[count] = '\0';
  while (count > 0) {
    buf[--count] = b64[v & 63];
    v >>= 6;
  }
  return buf;
}

time_t stale_limit(void) { return stale_limit_clamp(14 * 86400); }
int feature_bool(enum Feature feat) { return feat == FEAT_CHATHISTORY_FEDERATION; }
int feature_int(enum Feature feat) { (void)feat; return 30; }
int history_is_available(void) { return 1; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
/** Lines logged above L_DEBUG, and the last line of either kind. */
static int told;
static char last_log[512];
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list vl;

  (void)subsys; (void)flags;
  va_start(vl, fmt);
  vsnprintf(last_log, sizeof last_log, fmt, vl);
  va_end(vl);
  told += severity != L_DEBUG;
}

/* The timers are never run: a case drives the round it wants by hand.
 * What a store's retry was armed with is kept -- the interval, and the
 * timer's data, so a case can run the retry's own expiry (retry_expires). */
static int retry_arms;            /**< retry timers armed */
static time_t retry_armed_for;    /**< the last one's interval, seconds */
struct Timer *timer_init(struct Timer *t) { return t; }
void timer_add(struct Timer *t, EventCallBack cb, void *data, enum TimerType type,
               time_t value)
{
  if (cb != rdx_retry_cb)
    return;
  assert_int_equal(type, TT_RELATIVE);
  t->t_header.gh_data = data;
  retry_arms++;
  retry_armed_for = value;
}
void timer_del(struct Timer *t) { (void)t; }
/* A round whose store left is ended from its timer, moved to now. */
static int timer_chgs;
static struct Timer *timer_chg_timer;
static enum TimerType timer_chg_type;
static time_t timer_chg_to;

void timer_chg(struct Timer *t, enum TimerType type, time_t value)
{
  timer_chgs++;
  timer_chg_timer = t;
  timer_chg_type = type;
  timer_chg_to = value;
}

/* What the receive windows and ISUPPORT are told is not these cases'. */
void history_recv_link_up(void) { }
void history_recv_peers_linked(int n) { (void)n; }
/* Nor is the absence table's disk: every write of a store's row succeeds. */
int history_recv_absences_put(const char *name, time_t linked, const int64_t *iv, int n)
{
  (void)name; (void)linked; (void)iv; (void)n;
  return 0;
}
/* Nothing was trimmed: no floor under the receive windows. */
uint64_t history_trimmed_floor_ms(void) { return 0; }
void add_isupport_i(const char *name, int value) { (void)name; (void)value; }
void del_isupport(const char *name) { (void)name; }
void send_isupport_update(void) { }
uint64_t history_recv_now_ms(void) { return MS(CurrentTime); }

/* No row in these rounds reaches a channel. */
struct Channel *hSeekChannel(const char *name) { (void)name; return NULL; }

/* Not a U-line. */
struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{
  (void)lp; (void)host; (void)statmask;
  return NULL;
}

/* No row in these rounds holds a message list. */
void history_free_messages(struct HistoryMessage *list) { assert_null(list); }

/* The rest of the ircd that the federation code around the catch-up names:
 * a case that gets here has left the path under test. */
static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  print_error("%s() reached: not the REDACT catch-up's path\n", what);
  abort();
}
struct Client *findNUser(const char *p0) { never("findNUser"); }
int chathistory_sender_rows(struct Client *p0, const char *p1, unsigned int p2, enum hm_page_op p3, const struct hm_pos *p4, const struct hm_pos *p5, int p6, struct HistoryMessage **p7, int *p8) { never("chathistory_sender_rows"); }
struct Membership *find_member_link(struct Channel *p0, const struct Client *p1) { never("find_member_link"); }
struct Membership *find_acting_member(struct Channel *p0, struct Client *p1) { never("find_acting_member"); }
int history_attach_context(const char *p0, struct HistoryMessage *p1) { never("history_attach_context"); }
int history_attach_context_max(const char *p0, struct HistoryMessage *p1, int p2, int p3) { never("history_attach_context_max"); }
uint64_t history_parse_ms(const char *p0) { never("history_parse_ms"); }
uint64_t history_live_floor_ms(void) { never("history_live_floor_ms"); }
int history_recv_covers(const char *p0, uint64_t p1, uint64_t p2) { never("history_recv_covers"); }
int history_recv_peer_missing(void) { never("history_recv_peer_missing"); }
int history_redact_lookup(struct HistoryRedactLookup *p0, const char *p1, const char *p2, int p3) { never("history_redact_lookup"); }
void history_redact_lookup_close(struct HistoryRedactLookup *p0) { never("history_redact_lookup_close"); }
struct HistoryRedactLookup *history_redact_lookup_open(void) { never("history_redact_lookup_open"); }
int presence_filter_messages(struct Client *p0, const char *p1, struct HistoryMessage **p2, int p3, int p4) { never("presence_filter_messages"); }
int redact_apply_row(struct Client *p0, struct Channel *p1, const char *p2, const char *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, int p8) { never("redact_apply_row"); }
/* A request freed: no catch-up waits for a slot here. */
void replay_fed_slot_freed(void) {}
void replay_start_batch(struct Client *p0, const char *p1, struct HistoryMessage *p2, int p3, int p4, const char *p5, int p6, const char *p7, unsigned int p8) { never("replay_start_batch"); }

/* ---- the wire: every CH Q * D asked ------------------------------- */

#define MAX_ASKS 16
static struct {
  struct Client *to;
  uint64_t since;
  char reqid[32];           /**< the id on the wire */
  char dest[8];             /**< the destination numeric on the wire */
} asks[MAX_ASKS];
static int nasks;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  char line[512];
  unsigned long long since;
  int limit;
  va_list vl;

  (void)from; (void)cmd; (void)tok;
  va_start(vl, pattern);
  vsnprintf(line, sizeof line, pattern, vl);
  va_end(vl);
  assert_true(nasks < MAX_ASKS);
  assert_int_equal(sscanf(line, "Q * D %llu %d %31s %7s", &since, &limit,
                          asks[nasks].reqid, asks[nasks].dest), 4);
  asks[nasks].to = to;
  asks[nasks].since = since;
  nasks++;
}

/* ---- the watermark store: a table, and every set and touch -------- */

#define MAX_MARKS 8
static struct { char name[HOSTLEN + 1]; uint64_t wm; } marks[MAX_MARKS];
static int nmarks;
static char sets[MAX_MARKS][HOSTLEN + 1];
static uint64_t set_wm[MAX_MARKS];
static int nsets;
static char touches[MAX_MARKS][HOSTLEN + 1];
static time_t touch_back[MAX_MARKS];
static int ntouches;

uint64_t history_redact_watermark_get(const char *store)
{
  int i;

  for (i = 0; i < nmarks; i++)
    if (!strcmp(marks[i].name, store))
      return marks[i].wm;
  return 0;
}

int history_redact_watermark_set(const char *store, uint64_t ms)
{
  int i;

  assert_true(nsets < MAX_MARKS);
  strcpy(sets[nsets], store);
  set_wm[nsets++] = ms;
  for (i = 0; i < nmarks; i++)
    if (!strcmp(marks[i].name, store))
      break;
  if (i == nmarks) {
    assert_true(nmarks < MAX_MARKS);
    strcpy(marks[nmarks++].name, store);
  }
  marks[i].wm = ms;
  return 0;
}

void history_redact_watermark_touch(const char *store, time_t back)
{
  assert_true(ntouches < MAX_MARKS);
  strcpy(touches[ntouches], store);
  touch_back[ntouches++] = back;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

/** @a server advertises storage here (CH A S); its burst has ended when
 * @a back, and it is back (ad_store_back), else its EB is still pending. */
static void advertise(struct Client *server, int back)
{
  struct ChathistoryAd *ad = get_server_ad(server);

  assert_non_null(ad);
  ad->has_advertisement = 1;
  ad->is_storage_server = 1;
  ad->eob_pending = !back;
  if (back)
    ad_store_back(server);
}

/** What fills a request slot somebody else holds. */
static struct FedRequest busy;

/** The outstanding catch-up asked by ask @a n: the id on the wire is the
 * request's and, after a '.', the numeric of the store asked (fed_wire_id). */
static struct FedRequest *request_of(int n)
{
  struct FedRequest *req;
  char reqid[32], *dot;

  strcpy(reqid, asks[n].reqid);
  dot = strrchr(reqid, '.');
  assert_non_null(dot);
  assert_string_equal(dot + 1, cli_yxx(asks[n].to));
  *dot = '\0';
  req = find_fed_request(reqid);
  assert_non_null(req);
  return req;
}

/** Store @a idx's retry comes round: the timer's real expiry, which kicks
 * the catch-up from inside it. */
static void retry_expires(int idx)
{
  struct Event ev;

  assert_non_null(rdx_retry[idx]);
  assert_true(rdx_retry[idx]->armed);
  memset(&ev, 0, sizeof ev);
  ev.ev_type = ET_EXPIRE;
  ev.ev_gen.gen_timer = &rdx_retry[idx]->timer;
  rdx_retry_cb(&ev);
}

/** Its store answers ask @a n with no row: complete (E <reqid> 0), or with
 * more to come (truncated, its newest row at @a last_ms). */
static void answer(int n, int truncated, uint64_t last_ms)
{
  struct FedRequest *req = request_of(n);

  req->fed_truncated = truncated;
  if (truncated)
    ((struct RdxCatchup *)req->cb_data)->last_ms = last_ms;
  complete_redact_catchup(req);
  req->timer_active = 0;
  free_fed_request(req);
}

static int setup(void **state)
{
  int i;

  (void)state;
  CurrentTime = T0;
  cli_status(&me) = STAT_ME;
  strcpy(cli_yxx(&me), "AA");
  strcpy(cli_name(&me), "a.test");
  cli_status(&store_b) = STAT_SERVER;
  strcpy(cli_yxx(&store_b), "BB");
  strcpy(cli_name(&store_b), "b.test");
  cli_connect(&store_b) = &conn_b;
  cli_status(&store_c) = STAT_SERVER;
  strcpy(cli_yxx(&store_c), "CC");
  strcpy(cli_name(&store_c), "C.Test");   /* a name in any case: passed on as it is */
  cli_connect(&store_c) = &conn_c;
  c_linked = 1;
  nasks = nmarks = nsets = ntouches = 0;
  retry_arms = 0;
  retry_armed_for = 0;
  timer_chgs = 0;
  for (i = 0; i < MAX_FED_REQUESTS; i++)
    assert_null(fed_requests[i]);
  return 0;
}

static int teardown(void **state)
{
  int i;

  (void)state;
  c_linked = 1;
  for (i = 0; i < MAX_FED_REQUESTS; i++)
    if (fed_requests[i] == &busy) {
      fed_requests[i] = NULL;
    } else if (fed_requests[i]) {
      fed_requests[i]->timer_active = 0;
      free_fed_request(fed_requests[i]);
    }
  clear_server_ad(&store_b);
  clear_server_ad(&store_c);
  while (store_absences) {
    struct StoreAbsences *sa = store_absences;

    store_absences = sa->next;
    MyFree(sa);
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** H4: B's round completes after C has split, and moves B's mark only; C,
 * back later, is asked from C's own mark (less the 60 s slack), not from
 * B's. */
static void each_store_is_asked_from_its_own_mark(void **state)
{
  (void)state;
  history_redact_watermark_set("C.Test", MS(T0 - 3600));
  nsets = 0;

  advertise(&store_b, 1);                       /* none yet: from 0 */
  advertise(&store_c, 1);
  assert_int_equal(nasks, 2);
  assert_ptr_equal(asks[0].to, &store_b);
  assert_int_equal(asks[0].since, 0);
  assert_ptr_equal(asks[1].to, &store_c);
  assert_int_equal(asks[1].since, MS(T0 - 3600) - 60000);

  /* C splits at T0 + 10, before either round has answered: its mark is
   * restamped as judged when it came back, at T0, and its round ends (a
   * cut: C is counted off as it leaves) without moving any mark. */
  CurrentTime = T0 + 10;
  clear_server_ad(&store_c);
  c_linked = 0;
  assert_int_equal(ntouches, 1);
  assert_string_equal(touches[0], "C.Test");
  assert_int_equal(touch_back[0], T0);
  CurrentTime = T0 + 40;
  request_of(1)->cut = 1;
  answer(1, 0, 0);
  assert_int_equal(nsets, 0);

  /* B's round completes: B's mark is set, to when B's round was asked. */
  CurrentTime = T0 + 20;
  answer(0, 0, 0);
  assert_int_equal(nsets, 1);
  assert_string_equal(sets[0], "b.test");
  assert_int_equal(set_wm[0], MS(T0));

  /* C is back: asked from its own mark, which B's round did not move. */
  CurrentTime = T0 + 3600;
  c_linked = 1;
  advertise(&store_c, 1);
  assert_int_equal(nasks, 3);
  assert_ptr_equal(asks[2].to, &store_c);
  assert_int_equal(asks[2].since, MS(T0 - 3600) - 60000);

  /* ... and its round, complete, sets C's mark, not B's. */
  CurrentTime = T0 + 3605;
  answer(2, 0, 0);
  assert_int_equal(nsets, 2);
  assert_string_equal(sets[1], "C.Test");
  assert_int_equal(set_wm[1], MS(T0 + 3600));
  assert_int_equal(history_redact_watermark_get("b.test"), MS(T0));
}

/** A truncated round sets the mark of the store it asked at its newest row
 * and asks the same store on from there; the retry asks from that store's
 * mark too. */
static void a_continuing_round_and_the_retry_stay_with_their_store(void **state)
{
  (void)state;
  history_redact_watermark_set("b.test", MS(T0 - 600));
  history_redact_watermark_set("C.Test", MS(T0 - 7200));
  nsets = 0;

  advertise(&store_b, 1);
  advertise(&store_c, 1);
  assert_int_equal(nasks, 2);

  answer(1, 1, MS(T0 - 5000));                  /* C: more after T0 - 5000 */
  assert_int_equal(nsets, 1);
  assert_string_equal(sets[0], "C.Test");
  assert_int_equal(set_wm[0], MS(T0 - 5000));
  assert_int_equal(nasks, 3);
  assert_ptr_equal(asks[2].to, &store_c);
  assert_int_equal(asks[2].since, MS(T0 - 5000));

  /* While B's round is out a kick asks nothing: one catch-up per store
   * at a time (redact_catchup_kick). */
  redact_catchup_kick((unsigned int)base64toint("BB"));
  assert_int_equal(nasks, 3);

  /* B's round times out (a cut: no mark moves), and its retry comes
   * round: asked from B's own mark. */
  request_of(0)->cut = 1;
  answer(0, 0, 0);
  assert_int_equal(nsets, 1);
  redact_catchup_kick((unsigned int)base64toint("BB"));
  assert_int_equal(nasks, 4);
  assert_ptr_equal(asks[3].to, &store_b);
  assert_int_equal(asks[3].since, MS(T0 - 600) - 60000);
}

/** A store that leaves before its burst ended on this link is not touched,
 * even when it had come back on an earlier link: back_at goes with that
 * link's entry.  Its absence, and its mark's age, go on. */
static void a_store_that_left_before_its_burst_ended_is_not_touched(void **state)
{
  (void)state;

  advertise(&store_c, 0);                       /* EB pending: not back */
  assert_int_equal(nasks, 0);                   /* its catch-up waits */
  clear_server_ad(&store_c);
  assert_int_equal(ntouches, 0);

  /* Back on a link, then left: touched, as of when it came back. */
  CurrentTime = T0 + 100;
  advertise(&store_c, 1);
  CurrentTime = T0 + 200;
  clear_server_ad(&store_c);
  assert_int_equal(ntouches, 1);
  assert_string_equal(touches[0], "C.Test");
  assert_int_equal(touch_back[0], T0 + 100);

  /* Relinked, and left again before its burst ended: no touch. */
  CurrentTime = T0 + 300;
  advertise(&store_c, 0);
  clear_server_ad(&store_c);
  assert_int_equal(ntouches, 1);

  /* back_at is the first time on a link: a second CH A S on the same link
   * does not move it. */
  CurrentTime = T0 + 400;
  advertise(&store_c, 1);
  CurrentTime = T0 + 500;
  advertise(&store_c, 1);
  clear_server_ad(&store_c);
  assert_int_equal(ntouches, 2);
  assert_int_equal(touch_back[1], T0 + 400);
}

/* ------------------------------------------------------------------ */
/* A round and the store it asked (H6)                                 */
/* ------------------------------------------------------------------ */

/** A round goes to its store under an id of that store's own -- the
 * request's, '.', the store's numeric -- and addressed to it; the store is
 * the one that owes the round its E, and nobody else. */
static void a_round_is_asked_under_its_store_s_own_id(void **state)
{
  struct FedRequest *req;
  char want[48];
  int i;

  (void)state;
  advertise(&store_b, 1);
  assert_int_equal(nasks, 1);
  req = request_of(0);
  snprintf(want, sizeof want, "%s.BB", req->reqid);
  assert_string_equal(asks[0].reqid, want);
  assert_string_equal(asks[0].dest, "BB");
  for (i = 0; i < MAX_AD_SERVERS; i++) {
    assert_int_equal(FlagHas(&req->owed, i) != 0, i == server_ad_index(&store_b));
    assert_false(FlagHas(&req->k_owed, i) != 0);
  }
  assert_int_equal(req->servers_pending, 1);
  assert_int_equal(req->k_pending, 0);
}

/** The round's timer runs, as timer_run runs one: its expiry. */
static void timer_expires(struct FedRequest *req)
{
  struct Event ev;

  memset(&ev, 0, sizeof ev);
  ev.ev_type = ET_EXPIRE;
  ev.ev_gen.gen_timer = &req->timer;
  t_data(&req->timer) = req;
  fed_timeout_callback(&ev);
}

/** A store leaves with its round out.  The round is counted off at once:
 * cut, with nothing left to wait for, its timer moved to now.  When that
 * runs the round is not timed out (nobody waited for the store), moves no
 * mark and arms no retry; the store's return asks from its own mark. */
static void a_round_whose_store_left_ends_at_once(void **state)
{
  struct FedRequest *req;
  unsigned long off = fed_stores_counted_off;
  int idx = server_ad_index(&store_b);

  (void)state;
  history_redact_watermark_set("b.test", MS(T0 - 600));
  nsets = 0;
  advertise(&store_b, 1);
  assert_int_equal(nasks, 1);
  req = request_of(0);
  assert_false(req->store_left);
  assert_int_equal(timer_chgs, 0);

  CurrentTime = T0 + 2;
  clear_server_ad(&store_b);
  assert_true(req->store_left);
  assert_true(req->cut);
  assert_int_equal(req->servers_pending, 0);
  assert_int_equal(fed_stores_counted_off, off + 1);
  assert_int_equal(timer_chgs, 1);
  assert_ptr_equal(timer_chg_timer, &req->timer);
  assert_int_equal(timer_chg_type, TT_ABSOLUTE);
  assert_int_equal(timer_chg_to, T0 + 2);

  timer_expires(req);
  assert_false(req->timed_out);
  assert_int_equal(nsets, 0);
  assert_null(rdx_retry[idx]);
  free_fed_request(req);                        /* the timer's ET_DESTROY */

  CurrentTime = T0 + 60;
  advertise(&store_b, 1);
  assert_int_equal(nasks, 2);
  assert_ptr_equal(asks[1].to, &store_b);
  assert_int_equal(asks[1].since, MS(T0 - 600) - 60000);
}

/** B leaves with its round out and is back under its numeric, its return
 * asking again, before the old round ends (cut).  Does the old round's
 * end arm a retry for the store now there?  The departure set two marks,
 * the request's (store_left) and the catch-up's own (left): each is kept
 * as set, or cleared by hand. */
static int the_old_round_arms_a_retry(int store_left, int rc_left)
{
  struct FedRequest *old;
  struct RdxCatchup *rc;
  int idx = server_ad_index(&store_b), armed;

  nasks = 0;
  advertise(&store_b, 1);
  old = request_of(0);
  rc = (struct RdxCatchup *)old->cb_data;
  clear_server_ad(&store_b);
  assert_true(old->store_left);
  assert_true(rc->left);
  advertise(&store_b, 1);                       /* back: its own round */
  assert_int_equal(nasks, 2);
  assert_null(rdx_retry[idx]);

  if (!store_left)
    old->store_left = 0;
  if (!rc_left)
    rc->left = 0;
  timer_expires(old);
  armed = rdx_retry[idx] && rdx_retry[idx]->armed;
  free_fed_request(old);

  answer(1, 0, 0);                              /* the return's own round */
  clear_server_ad(&store_b);
  return armed;
}

/** The old round of a store that left and came back arms no retry for the
 * store now there -- that store's own return owns the next round and any
 * retry -- by either mark alone.  With neither, a cut round of a linked
 * store asks again, as any cut round does. */
static void an_old_round_leaves_the_retry_to_the_store_s_return(void **state)
{
  (void)state;
  assert_false(the_old_round_arms_a_retry(1, 1));   /* as the departure leaves them */
  assert_false(the_old_round_arms_a_retry(1, 0));   /* the request's mark alone */
  assert_false(the_old_round_arms_a_retry(0, 1));   /* the catch-up's alone */
  assert_true(the_old_round_arms_a_retry(0, 0));    /* what they prevent */
}

/** H7: a returning store's catch-up leaves the reserve to pages.  With
 * only the FED_SLOTS_RESERVE slots free the kick asks nothing, takes no
 * slot and arms the store's retry; with one more free the retry asks; and
 * a round that would continue while only the reserve is free (its own slot
 * is given back after it) arms the retry in place of the next round. */
static void a_catchup_takes_no_slot_out_of_the_reserve(void **state)
{
  int idx = (int)base64toint("BB"), i;

  (void)state;
  for (i = 0; i < MAX_FED_REQUESTS - FED_SLOTS_RESERVE; i++)
    fed_requests[i] = &busy;

  advertise(&store_b, 1);                       /* the kick */
  assert_int_equal(nasks, 0);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_non_null(rdx_retry[idx]);
  assert_true(rdx_retry[idx]->armed);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);

  fed_requests[0] = NULL;                       /* one past the reserve */
  retry_expires(idx);                           /* its retry comes round */
  assert_int_equal(nasks, 1);
  assert_ptr_equal(asks[0].to, &store_b);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);

  answer(0, 1, MS(T0 - 5000));                  /* more: the next round */
  assert_int_equal(nasks, 1);                   /* not out of the reserve */
  assert_true(rdx_retry[idx]->armed);
  assert_int_equal(retry_arms, 2);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE + 1);
}

/** A slot miss is not a failing store.  While catch-up legs are queued
 * every slot freed past the reserve goes to them, so every look the
 * retry takes during a storm misses: each miss arms the retry at the
 * first interval again, also from inside the retry's own expiry.  It used
 * to double each time, to ten minutes, and the catch-up then waited that
 * long after the storm with redacted rows still served here. */
static void slot_misses_keep_the_retry_at_the_first_interval(void **state)
{
  int idx = (int)base64toint("BB"), i;

  (void)state;
  for (i = 0; i < MAX_FED_REQUESTS - FED_SLOTS_RESERVE; i++)
    fed_requests[i] = &busy;

  advertise(&store_b, 1);                       /* the kick: a miss */
  assert_int_equal(retry_arms, 1);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);
  retry_expires(idx);                           /* a second */
  assert_int_equal(retry_arms, 2);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);
  retry_expires(idx);                           /* a third */
  assert_int_equal(retry_arms, 3);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);
  assert_true(rdx_retry[idx]->armed);
  assert_int_equal(nasks, 0);

  fed_requests[0] = NULL;                       /* the storm is over */
  retry_expires(idx);
  assert_int_equal(nasks, 1);                   /* asked 30 s later, not 600 */
}

/** A failure still backs off: a round that is cut (a timeout) doubles the
 * store's retry each time.  A slot miss between two failures is retried
 * at the first interval and leaves the store's backed-off interval where
 * it was: the next failure goes on doubling from there. */
static void a_failing_store_still_backs_off_across_a_slot_miss(void **state)
{
  int idx = (int)base64toint("BB"), i;

  (void)state;
  advertise(&store_b, 1);
  assert_int_equal(nasks, 1);
  request_of(0)->cut = 1;                       /* it timed out */
  answer(0, 0, 0);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);

  retry_expires(idx);
  assert_int_equal(nasks, 2);
  request_of(1)->cut = 1;                       /* and again */
  answer(1, 0, 0);
  assert_int_equal(retry_armed_for, 2 * RDX_RETRY_FIRST_S);

  for (i = 0; i < MAX_FED_REQUESTS - FED_SLOTS_RESERVE; i++)
    fed_requests[i] = &busy;
  retry_expires(idx);                           /* no slot this time */
  assert_int_equal(nasks, 2);
  assert_int_equal(retry_armed_for, RDX_RETRY_FIRST_S);

  fed_requests[0] = NULL;
  retry_expires(idx);
  assert_int_equal(nasks, 3);
  request_of(2)->cut = 1;                       /* a third failure */
  answer(2, 0, 0);
  assert_int_equal(retry_armed_for, 4 * RDX_RETRY_FIRST_S);
}

/** A store whose round fails every time is reported up to the first wait of
 * the longest interval, then no more while it goes on failing the same way;
 * a round that completes is reported again. */
static void a_store_that_keeps_failing_is_reported_until_the_longest_wait(void **state)
{
  int idx = (int)base64toint("BB"), n = 0, before;

  (void)state;
  advertise(&store_b, 1);
  while (retry_armed_for != RDX_RETRY_MAX_S) {
    assert_true(n < MAX_ASKS - 3);
    before = told;
    request_of(n)->cut = 1;
    answer(n++, 0, 0);
    assert_int_equal(told, before + 2);         /* the round, the retry */
    retry_expires(idx);
  }

  before = told;
  request_of(n)->cut = 1;                       /* and again, 10 min on */
  answer(n++, 0, 0);
  assert_int_equal(retry_armed_for, RDX_RETRY_MAX_S);
  retry_expires(idx);
  assert_int_equal(told, before);

  answer(n, 0, 0);                              /* it completes */
  assert_int_equal(told, before + 1);
}

/** A row that names no message is not applied; the round's line says so. */
static void a_malformed_row_is_counted(void **state)
{
  static struct HistoryMessage row;             /* no parent msgid */
  struct FedRequest *req;

  (void)state;
  strcpy(row.target, "#c");
  advertise(&store_b, 1);
  req = request_of(0);
  req->leg.msgs = &row;
  complete_redact_catchup(req);
  req->leg.msgs = NULL;
  assert_non_null(strstr(last_log, ", 1 malformed; "));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_store_that_keeps_failing_is_reported_until_the_longest_wait,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_malformed_row_is_counted, setup, teardown),
    cmocka_unit_test_setup_teardown(each_store_is_asked_from_its_own_mark,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_continuing_round_and_the_retry_stay_with_their_store,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_that_left_before_its_burst_ended_is_not_touched,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_round_is_asked_under_its_store_s_own_id,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_round_whose_store_left_ends_at_once,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(an_old_round_leaves_the_retry_to_the_store_s_return,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_catchup_takes_no_slot_out_of_the_reserve,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(slot_misses_keep_the_retry_at_the_first_interval,
                                    setup, teardown),
    cmocka_unit_test_setup_teardown(a_failing_store_still_backs_off_across_a_slot_miss,
                                    setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
