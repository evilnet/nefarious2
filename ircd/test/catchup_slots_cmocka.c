/*
 * catchup_slots_cmocka.c - bouncer catch-ups sharing the federation
 * request slots, end to end (H7)
 *
 * The reserve rule (m_chathistory.c: chathistory_replay_leg,
 * start_fed_query_ex), the queue of legs waiting for a slot with its timer
 * (replay.c) and the timer queue (ircd_events.c) are all the real ones
 * here, so a case can follow a slot from the request that holds it to the
 * leg that waits for it: a wait whose deadline is the very second the
 * requests ahead of it time out is met by the slots they free; and the
 * slots go to the legs in the order they came -- a catch-up's next leg, or
 * a new catch-up's first, takes none while another waits, and an entry
 * left by a catch-up that is gone holds nobody back.  What the client is
 * sent for legs that went unasked is checked on the real lines.  And the
 * queue's timer pass runs no catch-up itself: it tries the head's waiting
 * leg, and every other catch-up it lets go continues from that client's
 * own writable event (writable_events below stands for the event loop).
 *
 * The three files are included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_leg_reserve_cmocka and
 * replay_slot_cmocka do with theirs).  The store is a table of made-up
 * rows, the network one storage server (numeric index STORE_IDX) that
 * never answers unless the case answers for it, and the clients are
 * NCLIENTS local ones, each in one zeroed channel.  What a client is sent
 * is kept (sent[]), formatted by the real ircd_snprintf.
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

#include "../ircd_events.c"
#include "../replay.c"
#include "../m_chathistory.c"

/* ------------------------------------------------------------------ */
/* The ircd around the catch-ups                                       */
/* ------------------------------------------------------------------ */

#define T0 ((time_t)1700000000)

time_t CurrentTime = T0;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;

#define STORE_IDX 7
#define NCLIENTS 56

static struct Client store;       /**< the storage server */
static struct Connection store_con;
static struct Client cl[NCLIENTS];
static struct Connection con[NCLIENTS];
static struct User usr[NCLIENTS];
static struct Channel chan;
static struct Membership memb;
static int nrows;                 /**< local rows a leg's walk finds */
static int lines_sent;            /**< CH Q lines to the store */
static int page_reads;            /**< legs' walks of the store */
static int wants_write[NCLIENTS]; /**< the writable interest of each client */

/** What the clients were sent, in order. */
#define MAX_SENT 2048
static struct { struct Client *to; char text[384]; } sent[MAX_SENT];
static int nsent;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

int feature_int(enum Feature feat)
{
  if (feat == FEAT_CHATHISTORY_TIMEOUT)
    return 5;
  if (feat == FEAT_REPLAY_SENDQ_THRESHOLD)
    return 0;   /* no sendQ pause */
  return 100;
}

int feature_bool(enum Feature feat)
{
  return feat == FEAT_CHATHISTORY_FEDERATION
      || feat == FEAT_BOUNCER_AUTO_REPLAY;
}

/* A server numeric is its index in three hex digits here: only this
 * file's functions read or write one. */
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

struct Client *findNUser(const char *yxx)
{
  int i;

  if (strncmp(yxx, "AB", 2))
    return NULL;
  for (i = 0; i < NCLIENTS; i++)
    if (!strcmp(yxx + 2, cli_yxx(&cl[i])))
      return &cl[i];
  return NULL;
}

struct Client *hSeekClient(const char *name, int mask) { return NULL; }
struct Channel *hSeekChannel(const char *name) { return &chan; }
struct Membership *find_member_link(struct Channel *c, const struct Client *p)
{
  return &memb;
}
struct Membership *find_acting_member(struct Channel *c, struct Client *p)
{
  return &memb;
}
/* Writable interest as s_bsd.c's update_write sets it for a replay (no
 * sendQ here): on while the client has one that is not waiting. */
void update_write(struct Client *c)
{
  if (c >= cl && c < cl + NCLIENTS)
    wants_write[c - cl] = replay_wants_write(c);
}
unsigned int get_sendq(struct Client *c) { return 0; }
const char *bounce_last_hold_reason(struct Client *c) { return NULL; }

static void keep_line(struct Client *to, const char *head, const char *pattern,
                      va_list vl)
{
  int n;

  assert_true(nsent < MAX_SENT);
  sent[nsent].to = to;
  n = snprintf(sent[nsent].text, sizeof(sent[0].text), "%s", head);
  ircd_vsnprintf(0, sent[nsent].text + n, sizeof(sent[0].text) - (size_t)n,
                 pattern, vl);
  nsent++;
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  char head[32];
  va_list vl;

  if (to == &store) {
    lines_sent++;
    return;
  }
  snprintf(head, sizeof(head), "%s ", cmd);
  va_start(vl, pattern);
  keep_line(to, head, pattern, vl);
  va_end(vl);
}

void sendrawto_one(struct Client *to, const char *pattern, ...)
{
  va_list vl;

  va_start(vl, pattern);
  keep_line(to, "", pattern, vl);
  va_end(vl);
}

/* ---- the store: rows a day old, never received here ---- */

int history_is_available(void) { return 1; }
uint64_t history_live_floor_ms(void) { return 0; }
uint64_t history_recv_now_ms(void) { return (uint64_t)CurrentTime * 1000ULL; }
int history_recv_covers(const char *target, uint64_t lo, uint64_t hi) { return 0; }
int history_recv_peer_missing(void) { return 0; }
int history_recv_absences_put(const char *name, time_t linked, const int64_t *iv, int n) { return 0; }
uint64_t history_trimmed_floor_ms(void) { return 0; }
time_t stale_limit(void) { return 0; }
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

  page_reads++;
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
    if (list->dyn_content)
      free(list->dyn_content);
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

/** A channel catch-up of client @a i over @a names (NULL-terminated),
 * rows since a day and a minute ago, installed and started. */
static struct ReplayState *catchup(int i, const char *const *names)
{
  struct ReplayState *rs = (struct ReplayState *)MyCalloc(1, sizeof(*rs));
  int n = 0;

  while (names[n])
    n++;
  rs->phase = REPLAY_PHASE_CHANNELS;
  rs->chan_names = (char **)MyCalloc((size_t)n, sizeof(char *));
  for (rs->num_channels = 0; rs->num_channels < n; rs->num_channels++)
    DupString(rs->chan_names[rs->num_channels], names[rs->num_channels]);
  rs->replay_limit = 50;
  rs->framed = 1;   /* the client holds batch */
  snprintf(rs->since_timestamp, sizeof(rs->since_timestamp), "%lu.000",
           (unsigned long)(T0 - 86400 - 60));
  cli_replay(&cl[i]) = rs;
  replay_continue(&cl[i]);
  return cli_replay(&cl[i]);
}

/** The request out for client @a i, or NULL. */
static struct FedRequest *request_of(int i)
{
  char yxx[8];
  int j;

  snprintf(yxx, sizeof(yxx), "AB%s", cli_yxx(&cl[i]));
  for (j = 0; j < MAX_FED_REQUESTS; j++)
    if (fed_requests[j] && fed_requests[j] != &busy
        && !strcmp(fed_requests[j]->client_yxx, yxx))
      return fed_requests[j];
  return NULL;
}

/** The store answers client @a i's request, with nothing: the request
 * completes as on its last reply -- the completion first, then the slot
 * is given back. */
static void store_answers(int i)
{
  struct FedRequest *req = request_of(i);

  assert_non_null(req);
  req->servers_pending = 0;
  complete_fed_request(req);
}

/** The event loop's turn: every client with writable interest gets its
 * writable event, as s_bsd.c's handler serves a replay (replay_continue).
 * @return how many events there were. */
static int writable_events(void)
{
  int i, n = 0;

  for (i = 0; i < NCLIENTS; i++)
    if (wants_write[i]) {
      n++;
      if (cli_replay(&cl[i]))
        replay_continue(&cl[i]);
      update_write(&cl[i]);   /* as send_queued leaves it */
    }
  return n;
}

/** Take (@a take) or give back the first free or busy slot, as a page of
 * somebody else would. */
static void page_slot(int take)
{
  int j;

  for (j = 0; j < MAX_FED_REQUESTS; j++)
    if (take ? !fed_requests[j] : fed_requests[j] == &busy) {
      fed_requests[j] = take ? &busy : NULL;
      return;
    }
  fail_msg("no slot to %s", take ? "take" : "give back");
}

/** How many lines holding @a text client @a i was sent since the case
 * began. */
static int count_sent(int i, const char *text)
{
  int j, n = 0;

  for (j = 0; j < nsent; j++)
    if (sent[j].to == &cl[i] && strstr(sent[j].text, text))
      n++;
  return n;
}

/** Was client @a i sent a line holding @a text since the case began? */
static int was_sent(int i, const char *text)
{
  return count_sent(i, text) > 0;
}

static int setup(void **state)
{
  int i;

  memset(&store, 0, sizeof(store));
  memset(&store_con, 0, sizeof(store_con));
  memset(&store_ad, 0, sizeof(store_ad));
  memset(&chan, 0, sizeof(chan));
  memset(&memb, 0, sizeof(memb));
  cli_connect(&store) = &store_con;
  con_client(&store_con) = &store;
  cli_status(&store) = STAT_SERVER;
  inttobase64(cli_yxx(&store), STORE_IDX, 2);
  strcpy(cli_yxx(&me), "AB");
  for (i = 0; i < NCLIENTS; i++) {
    memset(&cl[i], 0, sizeof(cl[i]));
    memset(&con[i], 0, sizeof(con[i]));
    memset(&usr[i], 0, sizeof(usr[i]));
    cli_connect(&cl[i]) = &con[i];
    con_client(&con[i]) = &cl[i];
    cli_user(&cl[i]) = &usr[i];
    usr[i].server = &me;
    usr[i].channel = &memb;   /* in one channel: the summary is sent */
    snprintf(cli_yxx(&cl[i]), sizeof(cli_yxx(&cl[i])), "A%c%c",
             'A' + i / 26, 'A' + i % 26);
  }
  store_ad.has_advertisement = 1;
  store_ad.is_storage_server = 1;
  store_ad.retention_days = 0;   /* unlimited: it covers every page */
  server_ads[STORE_IDX] = &store_ad;
  CurrentTime = T0;
  nrows = 3;
  lines_sent = 0;
  page_reads = 0;
  memset(wants_write, 0, sizeof(wants_write));
  nsent = 0;
  fed_legs_deferred = fed_legs_unasked = fed_slot_misses = 0;
  memset(fed_started_why, 0, sizeof(fed_started_why));
  return 0;
}

static int teardown(void **state)
{
  int i;

  for (i = 0; i < NCLIENTS; i++)
    replay_forget(&cl[i]);
  for (i = 0; i < MAX_FED_REQUESTS; i++) {
    struct FedRequest *req = fed_requests[i];

    if (req && req != &busy && req->timer_active) {
      req->timer_active = 0;
      timer_del(&req->timer);   /* its ET_DESTROY frees the request */
    }
    fed_requests[i] = NULL;
  }
  while (slot_waiters) {   /* what a case left queued */
    struct SlotWaiter *w = slot_waiters;
    slot_waiters = w->next;
    MyFree(w);
  }
  slot_waiters_tail = &slot_waiters;
  if (t_active(&slot_timer))
    timer_del(&slot_timer);
  server_ads[STORE_IDX] = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** A wait is met by a slot that the timeout ending it frees.  Second
 * 1000: 48 catch-up legs take the 48 slots past the reserve, and the
 * store never answers; a 49th leg waits, its deadline 1005.  Second 1005:
 * the 48 requests time out and free their slots, and the 49th, looked at
 * in the same timer run, is asked -- it used to go out as its local rows,
 * unasked, with 48 slots free. */
static void a_timeout_at_the_deadline_serves_the_waiter(void **state)
{
  static const char *const names[] = { "#a", NULL };
  struct ReplayState *rs;
  int i;

  for (i = 0; i < 48; i++) {
    rs = catchup(i, names);
    assert_non_null(rs);
    assert_true(rs->leg_pending);
    assert_non_null(request_of(i));
  }
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 48);

  rs = catchup(48, names);                 /* the 49th */
  assert_non_null(rs);
  assert_true(rs->leg_pending);
  assert_null(request_of(48));
  assert_int_equal(rs->slot_deadline, T0 + 5);
  assert_int_equal(fed_legs_deferred, 1);
  assert_int_equal(lines_sent, 48);

  CurrentTime = T0 + 5;
  timer_run();
  for (i = 0; i < 48; i++) {
    assert_null(request_of(i));            /* timed out, slot given back */
    assert_null(cli_replay(&cl[i]));       /* its catch-up is done */
    assert_true(was_sent(i, "evilnet.github.io/chathistory-partial"));
  }
  assert_non_null(request_of(48));         /* asked at 1005 */
  assert_int_equal(lines_sent, 49);
  assert_int_equal(fed_legs_unasked, 0);
  assert_ptr_equal(cli_replay(&cl[48]), rs);
  assert_true(rs->leg_pending);
  assert_false(was_sent(48, "BATCH"));     /* nothing sent yet */
  assert_int_equal(fed_free_slots(), MAX_FED_REQUESTS - 1);

  CurrentTime = T0 + 10;                   /* its own request times out */
  timer_run();
  assert_null(cli_replay(&cl[48]));
  assert_true(was_sent(48, "evilnet.github.io/chathistory-partial"));
  assert_int_equal(fed_free_slots(), MAX_FED_REQUESTS);
}

/** First come, first served.  48 catch-ups of two channels hold the 48
 * slots past the reserve.  Holder 0's store answers: its next leg finds
 * only the reserve free (its own slot is given back after the completion)
 * and queues.  Holder 1's answer comes in the same read: its next leg
 * finds the slot holder 0 gave back and must not take it ahead of the
 * queue -- it used to, and so did every holder after it, channel after
 * channel, while the queue ran out its wait.  The timer pass then serves
 * the head. */
static void a_next_leg_takes_no_slot_ahead_of_the_queue(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs0, *rs1;
  int i;

  for (i = 0; i < 48; i++)
    assert_non_null(request_of((catchup(i, names), i)));
  rs0 = cli_replay(&cl[0]);
  rs1 = cli_replay(&cl[1]);

  store_answers(0);
  assert_null(request_of(0));
  assert_true(rs0->leg_pending);           /* #b waits */
  assert_int_equal(rs0->slot_deadline, T0 + 5);
  assert_int_equal(fed_legs_deferred, 1);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE + 1);

  store_answers(1);
  assert_null(request_of(1));              /* not ahead of holder 0 */
  assert_true(rs1->leg_pending);
  assert_int_equal(fed_legs_deferred, 2);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE + 2);
  assert_int_equal(lines_sent, 48);

  page_slot(1);                            /* a page takes one of the two */
  timer_run();                             /* the same second */
  assert_non_null(request_of(0));          /* the head is served */
  assert_null(request_of(1));              /* the next still waits */
  assert_true(rs1->leg_pending);
  assert_int_equal(lines_sent, 49);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);

  page_slot(0);                            /* the page is done */
  replay_fed_slot_freed();
  timer_run();
  assert_non_null(request_of(1));
  assert_int_equal(lines_sent, 50);
  assert_int_equal(fed_legs_unasked, 0);
}

/** A whole storm in order.  48 catch-ups of two channels take the 48
 * slots at second 1000 and a 49th waits; the store is silent.  At 1005
 * the 48 time out: each holder's next leg queues behind the 49th, and the
 * pass serves the 49th, then the holders in the order they queued, until
 * the slots past the reserve are gone -- the last to queue is the one
 * left waiting, and at its own deadline (1010) it is served by the slots
 * the second round's timeouts free. */
static void a_storm_is_served_in_the_order_it_queued(void **state)
{
  static const char *const two[] = { "#a", "#b", NULL };
  static const char *const one[] = { "#a", NULL };
  int i;

  for (i = 0; i < 48; i++)
    catchup(i, two);
  catchup(48, one);
  assert_int_equal(lines_sent, 48);
  assert_int_equal(fed_legs_deferred, 1);

  CurrentTime = T0 + 5;
  timer_run();
  assert_non_null(request_of(48));         /* the first to wait */
  for (i = 0; i < 47; i++)
    assert_non_null(request_of(i));        /* then as they queued */
  assert_null(request_of(47));             /* the last: no slot left */
  assert_true(cli_replay(&cl[47])->leg_pending);
  assert_int_equal(cli_replay(&cl[47])->slot_deadline, T0 + 10);
  assert_int_equal(fed_free_slots(), FED_SLOTS_RESERVE);
  assert_int_equal(lines_sent, 96);
  assert_int_equal(fed_legs_deferred, 49);
  assert_int_equal(fed_legs_unasked, 0);

  CurrentTime = T0 + 10;
  timer_run();
  assert_non_null(request_of(47));         /* asked at its deadline */
  assert_int_equal(lines_sent, 97);
  assert_int_equal(fed_legs_unasked, 0);
  for (i = 0; i < 47; i++)
    assert_null(cli_replay(&cl[i]));       /* both channels done */
  assert_null(cli_replay(&cl[48]));
}

/** An entry left in the queue by a catch-up that is gone (its device was
 * held, or left) is nobody: a first-try leg that finds a slot open takes
 * it at once, and does not wait behind the entry for a pass to drop it. */
static void a_gone_catchups_entry_holds_nobody_back(void **state)
{
  static const char *const names[] = { "#a", NULL };
  int i;

  for (i = 0; i < 48; i++)
    page_slot(1);
  assert_true(catchup(0, names)->leg_pending);   /* waits */
  assert_non_null(slot_waiters);
  replay_forget(&cl[0]);                         /* gone; its entry stays */
  assert_non_null(slot_waiters);

  page_slot(0);                                  /* a slot opens */
  assert_true(catchup(1, names)->leg_pending);
  assert_non_null(request_of(1));                /* asked at once */
  assert_int_equal(fed_legs_deferred, 1);        /* only the first waited */
}

/** What the client sees of legs that went unasked.  Every slot past the
 * reserve is held by pages for the whole case.  With nothing stored here
 * for either channel -- a device attaching on a server that received
 * nothing of them -- the catch-up waits out its one wait, and each leg is
 * an empty batch tagged partial; the summary does not say "No missed
 * messages".  It used to send no line at all and say just that. */
static void unasked_legs_with_nothing_here_are_told_to_the_client(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  int i;

  nrows = 0;
  for (i = 0; i < 48; i++)
    page_slot(1);
  assert_true(catchup(0, names)->leg_pending);     /* #a waits */
  assert_int_equal(nsent, 0);

  CurrentTime = T0 + 5;
  timer_run();                                     /* let go, still held */
  assert_int_equal(nsent, 0);
  assert_int_equal(writable_events(), 1);          /* and goes local */
  assert_null(cli_replay(&cl[0]));
  assert_int_equal(fed_legs_unasked, 2);           /* #a ran out, #b may not wait */
  assert_int_equal(lines_sent, 0);
  assert_int_equal(count_sent(0, "evilnet.github.io/chathistory-partial"), 2);
  assert_int_equal(count_sent(0, " chathistory #a"), 1);
  assert_int_equal(count_sent(0, " chathistory #b"), 1);
  assert_int_equal(count_sent(0, "BATCH -"), 2);
  assert_int_equal(count_sent(0, "draft/chathistory-end"), 0);
  assert_true(was_sent(0, "Session resumed"));
  assert_false(was_sent(0, "No missed messages"));
}

/** The same legs with rows here go out as before: the rows, in a batch
 * tagged partial, and a summary that counts them. */
static void unasked_legs_with_rows_here_are_their_rows(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  int i;

  for (i = 0; i < 48; i++)
    page_slot(1);
  catchup(0, names);
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(writable_events(), 1);
  assert_null(cli_replay(&cl[0]));
  assert_int_equal(fed_legs_unasked, 2);
  assert_int_equal(count_sent(0, "evilnet.github.io/chathistory-partial"), 2);
  assert_int_equal(count_sent(0, "row 1"), 2);
  assert_true(was_sent(0, "Replayed 6 message(s) from 2 channel(s)"));
  assert_false(was_sent(0, "No missed messages"));
}

/** The timer pass runs no catch-up that got no slot.  40 catch-ups of
 * three channels wait behind pages that hold every slot past the reserve,
 * and one slot frees in the second their wait ends.  The pass tries the
 * head, which gets it: one page read, one request.  The other 39 are let
 * go and nothing of them runs inside the timer run -- it used to run each
 * to its end there, 39 x 3 page reads with no return to the event loop.
 * Each then goes on from its own writable event, and finishes. */
static void a_pass_runs_no_catchup_that_got_no_slot(void **state)
{
  static const char *const names[] = { "#a", "#b", "#c", NULL };
  int i;

  for (i = 0; i < 48; i++)
    page_slot(1);
  for (i = 0; i < 40; i++)
    assert_true(catchup(i, names)->leg_pending);
  assert_int_equal(fed_legs_deferred, 40);
  page_reads = 0;

  CurrentTime = T0 + 5;
  page_slot(0);                              /* one slot, at the deadline */
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(page_reads, 1);           /* the head's leg, no other */
  assert_int_equal(lines_sent, 1);
  assert_non_null(request_of(0));
  assert_null(slot_waiters);                 /* nobody is left queued */
  for (i = 1; i < 40; i++) {
    assert_non_null(cli_replay(&cl[i]));     /* not run, not dropped */
    assert_false(cli_replay(&cl[i])->leg_pending);
    assert_int_equal(cli_replay(&cl[i])->chan_index, 0);
    assert_true(wants_write[i]);             /* its own event will come */
    assert_int_equal(count_sent(i, ""), 0);
  }
  assert_int_equal(fed_legs_unasked, 0);

  /* The event loop's turn: the 39, and the head, whose event finds its
   * request out and does nothing. */
  assert_int_equal(writable_events(), 40);
  assert_int_equal(page_reads, 1 + 39 * 3);
  for (i = 1; i < 40; i++) {
    assert_null(cli_replay(&cl[i]));         /* finished: local, partial */
    assert_null(request_of(i));
    assert_int_equal(count_sent(i, "evilnet.github.io/chathistory-partial"), 3);
    assert_true(was_sent(i, "Replayed 9 message(s) from 3 channel(s)"));
    assert_false(wants_write[i]);
  }
  assert_int_equal(fed_legs_unasked, 39 * 3);
  assert_int_equal(lines_sent, 1);
  assert_true(cli_replay(&cl[0])->leg_pending);   /* the head's request is out */
}

/** A head the pass tries with a slot open is run for its one waiting leg
 * and no further, whatever that leg comes to.  Here the store is gone by
 * the time the slots free, so no leg has anyone to ask and no slot is
 * taken: each of the 10 waiters is tried in turn, one page read each, and
 * the two channels each has left are read from its own writable event --
 * the pass used to run all 30 legs. */
static void a_head_is_run_for_its_waiting_leg_alone(void **state)
{
  static const char *const names[] = { "#a", "#b", "#c", NULL };
  int i;

  for (i = 0; i < 48; i++)
    page_slot(1);
  for (i = 0; i < 10; i++)
    assert_true(catchup(i, names)->leg_pending);
  page_reads = 0;

  CurrentTime = T0 + 2;
  server_ads[STORE_IDX] = NULL;              /* the store left */
  for (i = 0; i < 48; i++)
    page_slot(0);                            /* and the pages ended */
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(page_reads, 10);          /* one leg each */
  assert_int_equal(lines_sent, 0);
  assert_null(slot_waiters);
  for (i = 0; i < 10; i++) {
    assert_non_null(cli_replay(&cl[i]));
    assert_int_equal(cli_replay(&cl[i])->chan_index, 1);
    assert_int_equal(count_sent(i, " chathistory #a"), 1);
    assert_int_equal(count_sent(i, " chathistory #b"), 0);
    assert_true(wants_write[i]);
  }

  assert_int_equal(writable_events(), 10);
  assert_int_equal(page_reads, 30);
  for (i = 0; i < 10; i++) {
    assert_null(cli_replay(&cl[i]));
    assert_true(was_sent(i, "Replayed 9 message(s) from 3 channel(s)"));
  }
  assert_int_equal(fed_legs_unasked, 0);     /* nobody to ask: not for want of a slot */
}

static struct HistoryTarget *targets_freed;   /**< the last list freed */
void history_free_targets(struct HistoryTarget *list) { targets_freed = list; }

/** A new catch-up ends the one a page had suspended too, not the page
 * alone (that puts the suspended one back in the slot). */
static void a_new_catchup_frees_a_suspended_one(void **state)
{
  static struct HistoryTarget list;
  struct ReplayState *page = MyCalloc(1, sizeof(*page));

  page->resume = MyCalloc(1, sizeof(*page));
  page->resume->phase = REPLAY_PHASE_PMS;
  page->resume->pm_targets = &list;
  cli_replay(&cl[0]) = page;
  usr[0].channel = NULL;                     /* nothing new to catch up */
  replay_start_bouncer_at(&cl[0], "1699990000.000", NULL, 0);
  assert_ptr_equal(targets_freed, &list);
  assert_null(cli_replay(&cl[0]));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_timeout_at_the_deadline_serves_the_waiter, setup, teardown),
    cmocka_unit_test_setup_teardown(a_next_leg_takes_no_slot_ahead_of_the_queue, setup, teardown),
    cmocka_unit_test_setup_teardown(a_storm_is_served_in_the_order_it_queued, setup, teardown),
    cmocka_unit_test_setup_teardown(a_gone_catchups_entry_holds_nobody_back, setup, teardown),
    cmocka_unit_test_setup_teardown(unasked_legs_with_nothing_here_are_told_to_the_client, setup, teardown),
    cmocka_unit_test_setup_teardown(unasked_legs_with_rows_here_are_their_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pass_runs_no_catchup_that_got_no_slot, setup, teardown),
    cmocka_unit_test_setup_teardown(a_head_is_run_for_its_waiting_leg_alone, setup, teardown),
    cmocka_unit_test_setup_teardown(a_new_catchup_frees_a_suspended_one, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* What a catch-up is not meant to reach                               */
/* ------------------------------------------------------------------ */

static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  fail_msg("%s reached", what);
  abort();
}

int chathistory_ephemeral_has_target(struct Client *p0, const char *p1) { never("chathistory_ephemeral_has_target"); }
int chathistory_sender_rows(struct Client *p0, const char *p1, unsigned int p2, enum hm_page_op p3, const struct hm_pos *p4, const struct hm_pos *p5, int p6, struct HistoryMessage **p7, int *p8) { never("chathistory_sender_rows"); }
size_t client_find_by_session_id(const char *p0, struct Client **p1, size_t p2) { never("client_find_by_session_id"); }
int history_query_latest(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_latest"); }
void history_pm_identity(struct Client *p0, char *p1, size_t p2) { never("history_pm_identity"); }
int history_pm_identity_matches(struct Client *p0, const char *p1, size_t p2) { never("history_pm_identity_matches"); }
int history_identity_pm_targets(const char *p0, uint64_t p1, uint64_t p2, int p3, int p4, struct HistoryTarget **p5, history_target_filter_fn p6, void *p7) { never("history_identity_pm_targets"); }
int history_between_descending(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4) { never("history_between_descending"); }
int history_msgid_ref_timestamp(const char *p0, const char *p1, char *p2) { never("history_msgid_ref_timestamp"); }
int history_redact_lookup(struct HistoryRedactLookup *p0, const char *p1, const char *p2, int p3) { never("history_redact_lookup"); }
void history_redact_lookup_close(struct HistoryRedactLookup *p0) { never("history_redact_lookup_close"); }
struct HistoryRedactLookup *history_redact_lookup_open(void) { never("history_redact_lookup_open"); }
