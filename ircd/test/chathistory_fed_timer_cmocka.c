/*
 * chathistory_fed_timer_cmocka.c - a federated request ends once, from its
 * timer, on the real timer queue
 *
 * A request waits for one CH E from each store it asked and ends one of
 * three ways:
 *
 *  - its last E: complete_fed_request deletes the timer, and the timer's
 *    ET_DESTROY frees the request;
 *  - its deadline: the timer's expiry completes it, timed out, and the
 *    destroy that follows frees it;
 *  - a store leaving with nothing left to wait for (H6):
 *    chathistory_fed_store_gone moves the timer to now, so completion
 *    runs from timer_run, not inside the server's exit, and is not a
 *    timeout.
 *
 * With the second children request (H2) the expiry that follows such a
 * departure may ask again instead of completing, and moves the timer
 * back to the request's deadline from inside its own callback; the
 * request then ends at that ask's last E, or at the deadline.
 *
 * chathistory_chunk_cmocka holds these paths to their counts with timer
 * stubs, calling the callback by hand.  Here the timer is the real one
 * (ircd_events.c: timer_add, timer_chg, timer_del and timer_run, with
 * their GEN_MARKED / GEN_READD handling), and each path is held to: one
 * completion, one free, and no timer left queued.
 *
 * ../ircd_events.c and ../m_chathistory.c are included, compiled with
 * -ffunction-sections and linked with --gc-sections (as gitsync_timer_cmocka
 * does the one and chathistory_chunk_cmocka the other).  The stores, the
 * wire and the rest of the ircd are the test's.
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
#include "../m_chathistory.c"

#define T0 ((time_t)1700009999)

/* ------------------------------------------------------------------ */
/* The ircd around a request                                           */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;

static struct Client hub;         /**< the link both stores are behind */
static struct Connection hub_con, me_con;
static struct Client store_x;     /**< a storage server, numeric CD */
static struct Client store_y;     /**< another, numeric EF */
static struct Client requester;   /**< a user here, ABAAC */
static struct User requester_user;

struct Client *FindNServer(const char *numeric)
{
  if (!strcmp(numeric, "AB"))
    return &me;
  if (!strcmp(numeric, "CD"))
    return &store_x;
  if (!strcmp(numeric, "EF"))
    return &store_y;
  return NULL;
}

struct Client *findNUser(const char *yxx)
{
  return !strcmp(yxx, "ABAAC") ? &requester : NULL;
}

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
}

void debug(int level, const char *form, ...) {}
int feature_int(enum Feature feat) { return feat == FEAT_CHATHISTORY_TIMEOUT ? 5 : 0; }
int feature_bool(enum Feature feat)
{
  return feat == FEAT_CHATHISTORY_STORE || feat == FEAT_CHATHISTORY_FED_CHILDREN;
}

void history_free_messages(struct HistoryMessage *list)
{
  struct HistoryMessage *next;

  for (; list; list = next) {
    next = list->next;
    MyFree(list);
  }
}

/* What was sent: the second children request's lines. */
static int nsends;
static char last_send[512];
static struct Client *last_send_to;

void sendcmdto_one(struct Client *p0, const char *p1, const char *p2, struct Client *p3,
                   const char *p4, ...)
{
  va_list ap;

  (void)p0; (void)p1; (void)p2;
  va_start(ap, p4);
  vsnprintf(last_send, sizeof(last_send), p4, ap);
  va_end(ap);
  last_send_to = p3;
  nsends++;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

#define REQID "ABq1"

static struct FedRequest *req;   /**< the request, until it is freed */
static int completions;          /**< its completion ran */
static int frees;                /**< it was freed */
static int done_cut, done_timed_out;   /**< as its completion saw it */
static int received;             /**< history_recv_covers() */

static void completed(struct FedRequest *r)
{
  completions++;
  done_cut = r->cut;
  done_timed_out = r->timed_out;
}

/** free_fed_request ran (the request's cb_data cleanup): the request is
 * gone when it returns. */
static void freed(void *data)
{
  (void)data;
  frees++;
  req = NULL;
}

static void server_is(struct Client *c, const char *name, const char *yxx,
                      struct Connection *con)
{
  memset(c, 0, sizeof(*c));
  cli_status(c) = STAT_SERVER;
  strcpy(cli_name(c), name);
  strcpy(cli_yxx(c), yxx);
  cli_connect(c) = con;
}

/** Is a timer queued? */
static int timer_queued(void)
{
  return evInfo.gens.g_timer != NULL;
}

static int setup(void **state)
{
  static int marker;

  (void)state;
  CurrentTime = T0;
  memset(&me_con, 0, sizeof(me_con));
  memset(&hub_con, 0, sizeof(hub_con));
  server_is(&me, "a.test", "AB", &me_con);
  con_client(&me_con) = &me;
  server_is(&hub, "hub.test", "GH", &hub_con);
  con_client(&hub_con) = &hub;
  server_is(&store_x, "x.test", "CD", &hub_con);
  server_is(&store_y, "y.test", "EF", &hub_con);
  memset(&requester, 0, sizeof(requester));
  memset(&requester_user, 0, sizeof(requester_user));
  cli_status(&requester) = STAT_USER;
  strcpy(cli_yxx(&requester), "AAC");
  cli_user(&requester) = &requester_user;
  requester_user.server = &me;
  completions = frees = nsends = 0;
  done_cut = done_timed_out = -1;
  received = 0;
  assert_false(timer_queued());

  /* A request as a start function leaves it: its timer running (the
   * real fed_timer_start, CHATHISTORY_TIMEOUT 5), X and Y asked for their
   * page. */
  req = MyCalloc(1, sizeof(*req));
  strcpy(req->reqid, REQID);
  strcpy(req->target, "#chan");
  strcpy(req->client_yxx, "ABAAC");
  req->completion_cb = completed;
  req->cb_data = &marker;
  req->cleanup_cb = freed;
  fed_requests[0] = req;
  fed_timer_start(req);
  fed_note_asked(req, &store_x, 0);
  fed_note_asked(req, &store_y, 0);
  assert_true(timer_queued());
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  if (req) {                      /* a case that failed midway */
    if (req->timer_active) {
      req->timer_active = 0;      /* as complete_fed_request deletes it */
      timer_del(&req->timer);     /* its ET_DESTROY frees the request */
    } else
      free_fed_request(req);
  }
  clear_server_ad(&store_x);
  clear_server_ad(&store_y);
  return 0;
}

/** One CH E line from @a store: its last line on the page leg, or with
 * @a k on the children leg, under the id the request went to it with. */
static void e_line(struct Client *store, int k)
{
  char wid[48];
  char *parv[] = { cli_name(store), "E", wid, "0", NULL };

  snprintf(wid, sizeof(wid), REQID "%s.%s", k ? "K" : "", cli_yxx(store));
  ms_chathistory(&hub, store, 4, parv);
}

/** The request ended, once: completed once, freed once, its slot empty
 * and no timer left queued -- now, and when timers run again later. */
static void assert_ended_once(void)
{
  assert_int_equal(completions, 1);
  assert_int_equal(frees, 1);
  assert_null(fed_requests[0]);
  assert_false(timer_queued());
  CurrentTime += 60;
  timer_run();
  assert_int_equal(completions, 1);
  assert_int_equal(frees, 1);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** The last E completes the request at once and takes its timer with it:
 * the timer's destroy frees the request. */
static void the_last_e_ends_the_request(void **state)
{
  (void)state;
  e_line(&store_x, 0);
  assert_int_equal(completions, 0);
  e_line(&store_y, 0);
  assert_false(done_cut);
  assert_false(done_timed_out);
  assert_ended_once();
}

/** No E from Y: at the deadline, and not a second before, the timer
 * completes the request, timed out, and frees it. */
static void the_deadline_ends_a_request_still_waiting(void **state)
{
  (void)state;
  e_line(&store_x, 0);
  CurrentTime = T0 + 4;
  timer_run();
  assert_int_equal(completions, 0);
  CurrentTime = T0 + 5;
  timer_run();
  assert_true(done_cut);
  assert_true(done_timed_out);
  assert_ended_once();
}

/** H6: Y leaves owing the last E.  Nothing completes inside its exit; the
 * timer, moved to now, completes the request at the next timer_run -- in
 * the same second, cut but not timed out -- and frees it. */
static void a_departure_ends_the_request_at_the_next_timer_run(void **state)
{
  (void)state;
  e_line(&store_x, 0);
  clear_server_ad(&store_y);
  assert_int_equal(completions, 0);
  assert_int_equal(frees, 0);
  assert_true(timer_queued());
  timer_run();
  assert_true(done_cut);
  assert_false(done_timed_out);
  assert_ended_once();
}

/** Between the move and the run a late E from the store counted off, and
 * a second one from the store that answered, change nothing: the request
 * still ends once, from its timer. */
static void an_e_between_the_move_and_the_run_changes_nothing(void **state)
{
  (void)state;
  e_line(&store_x, 0);
  clear_server_ad(&store_y);
  e_line(&store_y, 0);
  e_line(&store_x, 0);
  assert_int_equal(completions, 0);
  assert_int_equal(frees, 0);
  timer_run();
  assert_false(done_timed_out);
  assert_ended_once();
}

/** A store that leaves while another still owes its E moves no timer: the
 * request waits on, and the other's E ends it. */
static void a_departure_with_a_store_still_owing_waits_on(void **state)
{
  (void)state;
  clear_server_ad(&store_y);
  timer_run();
  assert_int_equal(completions, 0);
  assert_true(timer_queued());
  e_line(&store_x, 0);
  assert_true(done_cut);
  assert_false(done_timed_out);
  assert_ended_once();
}

/** A channel page that asked X and Y, and X for the children of its own
 * row L; Y's page brought P, a row this server never had, whose context
 * range was not received here.  X and Y answer children requests. */
static struct HistoryMessage *a_row(const char *msgid, const char *ts)
{
  struct HistoryMessage *m = MyCalloc(1, sizeof(*m));

  strcpy(m->msgid, msgid);
  strcpy(m->timestamp, ts);
  strcpy(m->target, "#chan");
  m->type = HISTORY_PRIVMSG;
  return m;
}

static void a_page_with_a_peer_only_row(void)
{
  struct Client *s[] = { &store_x, &store_y };
  int i;

  for (i = 0; i < 2; i++) {
    struct ChathistoryAd *ad = get_server_ad(s[i]);

    ad->has_advertisement = 1;
    ad->is_storage_server = 1;
    ad->features |= CH_AD_CHILDREN;
  }
  req->leg.derive = 1;
  req->limit = 10;
  req->local_msgs = a_row("L", "1700000002.000");
  req->leg.msgs = a_row("P", "1700000001.000");
  req->leg.rows = 1;
  req->k_ids = MyMalloc(sizeof(req->k_ids[0]));
  strcpy(req->k_ids[0], "L");
  req->k_id_count = 1;
  fed_note_asked(req, &store_x, 1);
}

/** H2 after H6: Y leaves owing its page, round one's last E.  The timer,
 * moved to now, does not complete the page when it runs: it asks X about
 * P's children and goes back to the deadline the request started with,
 * from inside its own expiry -- the request and its timer live on. */
static void round_one_ended_by_a_departure_asks_again(void)
{
  a_page_with_a_peer_only_row();
  e_line(&store_x, 0);
  e_line(&store_x, 1);
  CurrentTime = T0 + 2;
  clear_server_ad(&store_y);
  assert_int_equal(nsends, 0);
  timer_run();
  assert_int_equal(nsends, 1);
  assert_ptr_equal(last_send_to, &store_x);
  assert_string_equal(last_send, "Q #chan K * 500 ABq1K.CD CD * PABAAC 0 :P");
  assert_int_equal(completions, 0);
  assert_int_equal(frees, 0);
  assert_ptr_equal(fed_requests[0], req);
  assert_true(timer_queued());
  assert_int_equal(timer_next(&evInfo.gens), T0 + 5);
  timer_run();                    /* not due again before the deadline */
  CurrentTime = T0 + 4;
  timer_run();
  assert_int_equal(completions, 0);
}

/** ... and X's answer to that ask ends it: the page is cut for Y, not
 * timed out. */
static void the_second_ask_s_last_e_ends_the_request(void **state)
{
  (void)state;
  round_one_ended_by_a_departure_asks_again();
  e_line(&store_x, 1);
  assert_true(done_cut);
  assert_false(done_timed_out);
  assert_int_equal(nsends, 1);
  assert_ended_once();
}

/** ... or X never answers it: the deadline ends the request, with nothing
 * asked a third time.  Not timed out: nobody waited for a page row. */
static void the_deadline_ends_a_second_ask_unanswered(void **state)
{
  (void)state;
  round_one_ended_by_a_departure_asks_again();
  CurrentTime = T0 + 5;
  timer_run();
  assert_false(done_timed_out);
  assert_int_equal(nsends, 1);
  assert_ended_once();
}

/** ... or X leaves too: the timer is moved to now once more and ends the
 * request at the next timer_run. */
static void a_departure_during_the_second_ask_ends_the_request(void **state)
{
  (void)state;
  round_one_ended_by_a_departure_asks_again();
  clear_server_ad(&store_x);
  assert_int_equal(completions, 0);
  timer_run();
  assert_false(done_timed_out);
  assert_int_equal(nsends, 1);
  assert_ended_once();
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(the_last_e_ends_the_request, setup, teardown),
    cmocka_unit_test_setup_teardown(the_deadline_ends_a_request_still_waiting, setup, teardown),
    cmocka_unit_test_setup_teardown(a_departure_ends_the_request_at_the_next_timer_run, setup, teardown),
    cmocka_unit_test_setup_teardown(an_e_between_the_move_and_the_run_changes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_departure_with_a_store_still_owing_waits_on, setup, teardown),
    cmocka_unit_test_setup_teardown(the_second_ask_s_last_e_ends_the_request, setup, teardown),
    cmocka_unit_test_setup_teardown(the_deadline_ends_a_second_ask_unanswered, setup, teardown),
    cmocka_unit_test_setup_teardown(a_departure_during_the_second_ask_ends_the_request, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* The rest of the ircd                                                */
/* ------------------------------------------------------------------ */

/* What ms_chathistory()'s other subcommands and the page's completion
 * call: a case that gets here has left the path under test. */
static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  fail_msg("reached %s", what);
  abort();
}

/* The stores' table indexes (server_ad_index): any distinct numbers. */
static const char *const known_yxx[] = { "AB", "CD", "EF", "GH" };
#define KNOWN_YXX (sizeof(known_yxx) / sizeof(known_yxx[0]))

unsigned int base64toint(const char *p0)
{
  unsigned int i;

  for (i = 0; i < KNOWN_YXX; i++)
    if (!strcmp(p0, known_yxx[i]))
      return i + 1;
  never("base64toint");
}
const char *inttobase64(char *p0, unsigned int p1, unsigned int p2)
{
  if (p2 != 2 || p1 < 1 || p1 > KNOWN_YXX)
    never("inttobase64");
  return strcpy(p0, known_yxx[p1 - 1]);
}
unsigned int ch_e_flags(const char *p0)
{
  return !p0 ? 0 : (strchr(p0, 'T') ? CH_E_TRUNCATED : 0)
                   | (strchr(p0, 'U') ? CH_E_UNANSWERED : 0);
}
/* A peer row's context range (fed_ctx_received): received or not. */
int history_recv_covers(const char *p0, uint64_t p1, uint64_t p2) { return received; }
int history_recv_peer_missing(void) { return 0; }
uint64_t history_live_floor_ms(void) { return 0; }
uint64_t history_recv_now_ms(void) { return (uint64_t)CurrentTime * 1000ULL; }
time_t stale_limit(void) { return 14 * 86400; }
/* A store leaving (clear_server_ad) re-reads the retention ISUPPORT. */
void add_isupport_i(const char *p0, int p1) { }
void del_isupport(const char *p0) { }
void history_recv_peers_linked(int p0) { }
/* A request freed: no catch-up waits for a slot here. */
void replay_fed_slot_freed(void) { }
/* A store leaving writes its absence (clear_server_ad): taken, not kept;
 * nothing was trimmed. */
int history_recv_absences_put(const char *p0, time_t p1, const int64_t *p2, int p3) { return 0; }
uint64_t history_trimmed_floor_ms(void) { return 0; }
void send_isupport_update(void) { }
struct Channel *hSeekChannel(const char *p0) { return NULL; }
struct ConfItem *find_conf_byhost(struct SLink *p0, const char *p1, int p2) { return NULL; }
/* "<seconds>.<ms>". */
uint64_t history_parse_ms(const char *p0)
{
  char *dot;
  uint64_t ms = strtoull(p0, &dot, 10) * 1000ULL;

  return *dot == '.' ? ms + strtoull(dot + 1, NULL, 10) : ms;
}
char *history_forward_split(char *p0, char **p1) { never("history_forward_split"); }
int history_attach_context(const char *p0, struct HistoryMessage *p1) { never("history_attach_context"); }
int history_has_channel(const char *p0) { never("history_has_channel"); }
int history_has_msgid(const char *p0) { never("history_has_msgid"); }
int history_store_message(const char *p0, const char *p1, const char *p2, const char *p3, const char *p4, const char *p5, enum HistoryMessageType p6, const char *p7, const char *p8, const char *p9) { never("history_store_message"); }
int htc_owner_key(char *p0, size_t p1, const char *p2, const struct irc_in_addr *p3, const char *p4) { never("htc_owner_key"); }
const char *presence_anchor_for(const struct Client *p0, int *p1) { never("presence_anchor_for"); }
enum rdx_retry rdx_retry_decide(enum rdx_wm p0, int p1) { never("rdx_retry_decide"); }
enum rdx_wm rdx_watermark_decide(int p0, int p1, int p2, int p3, uint64_t p4, uint64_t p5, uint64_t *p6) { never("rdx_watermark_decide"); }
int chathistory_ephemeral_has_target(struct Client *p0, const char *p1) { never("chathistory_ephemeral_has_target"); }
int chathistory_ephemeral_targets(struct Client *p0, uint64_t p1, struct HistoryTarget **p2) { never("chathistory_ephemeral_targets"); }
int chathistory_sender_rows(struct Client *p0, const char *p1, unsigned int p2, enum hm_page_op p3, const struct hm_pos *p4, const struct hm_pos *p5, int p6, struct HistoryMessage **p7, int *p8) { never("chathistory_sender_rows"); }
int chathistory_sender_targets(struct Client *p0, uint64_t p1, struct HistoryTarget **p2) { never("chathistory_sender_targets"); }
int history_attach_context_max(const char *p0, struct HistoryMessage *p1, int p2, int p3) { never("history_attach_context_max"); }
int history_between_descending(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4) { never("history_between_descending"); }
int history_deserialize_record(const void *p0, size_t p1, struct HistoryMessage *p2) { never("history_deserialize_record"); }
int history_identity_pm_targets(const char *p0, uint64_t p1, uint64_t p2, int p3, int p4, struct HistoryTarget **p5, history_target_filter_fn p6, void *p7) { never("history_identity_pm_targets"); }
int history_is_available(void) { never("history_is_available"); }
int history_iso_to_unix(const char *p0, char *p1, size_t p2) { never("history_iso_to_unix"); }
int history_lookup_live_message(const char *p0, const char *p1, struct HistoryMessage **p2) { never("history_lookup_live_message"); }
int history_message_is_redacted_view(struct HistoryView *p0, const char *p1, const char *p2) { never("history_message_is_redacted_view"); }
int history_msgid_ref_timestamp(const char *p0, const char *p1, char *p2) { never("history_msgid_ref_timestamp"); }
int history_pm_identity_matches(struct Client *p0, const char *p1, size_t p2) { never("history_pm_identity_matches"); }
int history_pm_index_whole(void) { never("history_pm_index_whole"); }
int history_pm_target_has_sessid(const char *p0, const char *p1) { never("history_pm_target_has_sessid"); }
int history_query_after(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_after"); }
int history_query_around(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5, int *p6) { never("history_query_around"); }
int history_query_before(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_before"); }
int history_query_between(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4, int p5, struct HistoryMessage **p6, struct HistoryRowFilter *p7) { never("history_query_between"); }
int history_query_latest(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_latest"); }
int history_redact_index_scan(uint64_t p0, int p1, history_rdx_cb p2, void *p3, int *p4) { never("history_redact_index_scan"); }
int history_redact_lookup(struct HistoryRedactLookup *p0, const char *p1, const char *p2, int p3) { never("history_redact_lookup"); }
int history_redact_message(const char *p0, const char *p1) { never("history_redact_message"); }
int history_redact_watermark_set(const char *p, uint64_t p0) { never("history_redact_watermark_set"); }
void history_redact_watermark_touch(const char *p, time_t b) { (void)b; never("history_redact_watermark_touch"); }
int history_ref_to_unix(const char *p0, char *p1, size_t p2) { never("history_ref_to_unix"); }
int history_target_latest(const char *p0, char *p1, size_t p2) { never("history_target_latest"); }
int history_unix_to_iso(const char *p0, char *p1, size_t p2) { never("history_unix_to_iso"); }
int presence_filter_messages(struct Client *p0, const char *p1, struct HistoryMessage **p2, int p3, int p4) { never("presence_filter_messages"); }
int presence_was_present(const char *p0, int p1, const char *p2, int64_t p3) { never("presence_was_present"); }
int rdx_reply_parse(int p0, char **p1, struct rdx_reply *p2) { never("rdx_reply_parse"); }
int rdx_retry_next_delay(int p0) { never("rdx_retry_next_delay"); }
int redact_apply_row(struct Client *p0, struct Channel *p1, const char *p2, const char *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, int p8) { never("redact_apply_row"); }
int redact_row_judge(const char *p0, const char *p1) { never("redact_row_judge"); }
int replay_pm_display_nick(struct Client *p0, const char *p1, char *p2, size_t p3) { never("replay_pm_display_nick"); }
int replay_pm_nick_map_find(const struct PmNickMap *p0, const char *p1, char *p2, size_t p3) { never("replay_pm_nick_map_find"); }
int replay_pm_pair_for_nick(struct Client *p0, const char *p1, char *p2, size_t p3) { never("replay_pm_pair_for_nick"); }
size_t ch_ad_letters(const char *p0, char *p1, size_t p2) { never("ch_ad_letters"); }
size_t client_find_by_session_id(const char *p0, struct Client **p1, size_t p2) { never("client_find_by_session_id"); }
struct Client *hSeekClient(const char *p0, int p1) { never("hSeekClient"); }
int sendq_replay_ok(struct Client *p0) { never("sendq_replay_ok"); }
struct HistoryRedactLookup *history_redact_lookup_open(void) { never("history_redact_lookup_open"); }
struct HistoryRowFilter *presence_query_filter_hook(struct PresenceQueryFilter *p0) { never("presence_query_filter_hook"); }
struct HistoryView *history_view_open(void) { never("history_view_open"); }
struct Membership *find_member_link(struct Channel *p0, const struct Client *p1) { never("find_member_link"); }
struct Membership *find_acting_member(struct Channel *p0, struct Client *p1) { never("find_acting_member"); }
struct PmNickMap *replay_pm_nick_map(struct Client *p0) { never("replay_pm_nick_map"); }
struct PresenceQueryFilter *presence_query_filter_open(struct Client *p0, const char *p1, int p2, int *p3) { never("presence_query_filter_open"); }
time_t history_live_incarnation(const char *p0) { never("history_live_incarnation"); }
uint64_t history_redact_watermark_get(const char *p0) { never("history_redact_watermark_get"); }
unsigned int ch_ad_features(const char *p0) { never("ch_ad_features"); }
void history_format_ms(char *p0, size_t p1, uint64_t p2) { never("history_format_ms"); }
void history_free_targets(struct HistoryTarget *p0) { never("history_free_targets"); }
void history_pm_identity(struct Client *p0, char *p1, size_t p2) { never("history_pm_identity"); }
void history_recv_link_up(void) { never("history_recv_link_up"); }
void history_redact_lookup_close(struct HistoryRedactLookup *p0) { never("history_redact_lookup_close"); }
void history_view_close(struct HistoryView *p0) { never("history_view_close"); }
void presence_query_filter_close(struct PresenceQueryFilter *p0) { never("presence_query_filter_close"); }
void replay_pm_nick_map_free(struct PmNickMap *p0) { never("replay_pm_nick_map_free"); }
void replay_start_batch(struct Client *p0, const char *p1, struct HistoryMessage *p2, int p3, int p4, const char *p5, int p6, const char *p7, unsigned int p8) { never("replay_start_batch"); }
void sendcmdto_one_ctags(struct Client *p0, const char *p1, const char *p2, struct Client *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, ...) { never("sendcmdto_one_ctags"); }
void sendcmdto_serv_butone_v3(struct Client *p0, const char *p1, const char *p2, struct Client *p3, const char *p4, ...) { never("sendcmdto_serv_butone_v3"); }
void sendrawto_one(struct Client *p0, const char *p1, ...) { never("sendrawto_one"); }
void store_job_start(struct StoreJob *p0) { never("store_job_start"); }
