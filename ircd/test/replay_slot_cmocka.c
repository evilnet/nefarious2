/*
 * replay_slot_cmocka.c - a bouncer catch-up leg waiting for a federation
 * request slot (REPLAY_LEG_DEFERRED; Codex round 2 on H7)
 *
 * A leg the reserve holds out waits, at most until ONE absolute deadline
 * set at its first wait: a CHATHISTORY_TIMEOUT changed meanwhile moves
 * nothing, and the queue's timer never re-arms at a time already past (it
 * used to spin there inside timer_run).  A wait is keyed by its own number:
 * an entry left by a catch-up that is gone never matches a new wait of the
 * same client.  A freed slot lets the first waiter go at once.  At its
 * deadline a leg is tried once more, under that deadline: a wait that ran
 * out with the leg still unasked stops every later leg of that catch-up
 * from waiting, one met at its deadline does not, and a wait for a target
 * skipped on its retry does not pass to the next one.  Two
 * waiters and one slot go in the order they came, one that waits again
 * behind the one still waiting; a catch-up suspended behind an on-demand
 * page goes on when the page is done; a PM leg waits for its own pair; a
 * wait that got its slot ends, and the next has its own deadline.  First
 * come, first served: a leg is told when another waits ahead of it -- a
 * first try behind every live waiter, the one the pass serves behind
 * none -- and an entry whose client or catch-up is gone is nobody.  All
 * the waits of one catch-up together last at most twice the timeout it
 * had at its first wait: a later wait is cut to what is left, and with
 * nothing left no leg waits.  A leg that went unasked for want of a slot
 * and has no row here is an empty batch tagged partial, and the summary
 * then never says "No missed messages".  The queue's timer pass runs no
 * catch-up itself: it tries the waiting leg of a head that has a slot open
 * and stops there, and a catch-up let go with no slot goes on from its
 * client's own writable event (a case calls replay_continue for it, as
 * s_bsd.c's handler does).
 *
 * This includes the real ircd_events.c (the timer queue) and replay.c,
 * compiled with -ffunction-sections and linked with --gc-sections.
 * chathistory_replay_leg -- the leg itself -- is a stub that records the
 * deadline it is given and answers as the test says (the real one, and
 * the reserve rule, are chathistory_leg_reserve_cmocka's).
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../ircd_events.c"
#include "../replay.c"

/* ------------------------------------------------------------------ */
/* The ircd around the queue                                           */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;
const char *msg_type_cmd[] = { "PRIVMSG" };

static int timeout = 5;          /**< CHATHISTORY_TIMEOUT */
static int slot_open;            /**< slots past the reserve free: a leg
                                      answered PENDING takes one, one
                                      answered DEFERRED found none */

#define MAX_LEGS 16
static int legs;                 /**< chathistory_replay_leg calls */
static char leg_target[MAX_LEGS][32];
static struct Client *leg_client[MAX_LEGS];
static time_t leg_deadline[MAX_LEGS];
static int leg_queued[MAX_LEGS];  /**< it was told a leg waits ahead of it */
static int answer[MAX_LEGS];     /**< what call n answers (0: nothing to replay) */
static int answer_flags[MAX_LEGS];   /**< and the flags it gives */
static const char *gone;         /**< a channel that is no longer there */
static struct Client *left;      /**< a client that is no longer there */

static void never(const char *what)
{
  fail_msg("%s called", what);
}

void log_write(enum LogSys a, enum LogLevel b, unsigned int c, const char *f, ...)
{ (void)a; (void)b; (void)c; (void)f; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void *DoMalloc(size_t len, const char *t, const char *f, int l)
{ void *p = malloc(len); (void)t; (void)f; (void)l; assert_non_null(p); return p; }
void *DoMallocZero(size_t len, const char *t, const char *f, int l)
{ void *p = calloc(1, len); (void)t; (void)f; (void)l; assert_non_null(p); return p; }
int ircd_snprintf(struct Client *to, char *buf, size_t len, const char *fmt, ...)
{
  va_list ap;
  int n;
  (void)to;
  va_start(ap, fmt);
  n = vsnprintf(buf, len, fmt, ap);
  va_end(ap);
  return n;
}
char *ircd_strncpy(char *d, const char *s, size_t n)
{ if (n) { strncpy(d, s, n - 1); d[n - 1] = '\0'; } return d; }
int ircd_strcmp(const char *a, const char *b) { return strcasecmp(a, b); }

int feature_int(enum Feature f) { return f == FEAT_CHATHISTORY_TIMEOUT ? timeout : 0; }
int feature_bool(enum Feature f) { (void)f; return 0; }
int chathistory_catchup_slot_open(void) { return slot_open; }

static struct Client cl, cl2, srv;
static struct Connection con, con2;
static struct User usr;
static struct Channel chan;
static struct Membership memb;

struct Client *findNUser(const char *yxx)
{
  struct Client *c = !strcmp(yxx, "ABAAA") ? &cl
                    : !strcmp(yxx, "ABAAB") ? &cl2 : NULL;

  return c == left ? NULL : c;
}
struct Channel *hSeekChannel(const char *name)
{ return gone && !strcmp(name, gone) ? NULL : &chan; }
struct Membership *find_member_link(struct Channel *c, const struct Client *p)
{ (void)c; (void)p; return &memb; }
/** Writable interest asked for cl / cl2 (s_bsd.c sets it from
 * replay_wants_write; here the calls are counted). */
static int write_asked, write_asked2;
void update_write(struct Client *c)
{
  if (c == &cl)
    write_asked++;
  else if (c == &cl2)
    write_asked2++;
}
unsigned int get_sendq(struct Client *c) { (void)c; return 0; }

int chathistory_replay_leg(struct Client *sptr, const char *target, int limit,
                           const char *since_timestamp, const char *since_msgid,
                           unsigned long seq, int may_federate, time_t slot_deadline,
                           int slot_queued, struct HistoryMessage **out, int *flags)
{
  (void)sptr; (void)limit; (void)since_timestamp; (void)since_msgid; (void)seq;
  (void)may_federate;
  assert_true(legs < MAX_LEGS);   /* a spin would run past this */
  snprintf(leg_target[legs], sizeof leg_target[0], "%s", target);
  leg_deadline[legs] = slot_deadline;
  leg_queued[legs] = slot_queued;
  leg_client[legs] = sptr;
  *out = NULL;
  *flags = answer_flags[legs];
  /* One deferred behind the queue says nothing of the slots. */
  if (answer[legs] == REPLAY_LEG_PENDING && slot_open > 0)
    slot_open--;
  else if (answer[legs] == REPLAY_LEG_DEFERRED && !slot_queued)
    slot_open = 0;
  return answer[legs++];
}

unsigned int chathistory_type_mask(struct Client *s) { (void)s; return 0; }
const char *bounce_last_hold_reason(struct Client *c) { (void)c; return NULL; }
void history_free_messages(struct HistoryMessage *l) { (void)l; }
void history_free_targets(struct HistoryTarget *l) { (void)l; }
uint64_t history_parse_ms(const char *ts) { (void)ts; return 0; }
void history_pm_identity(struct Client *c, char *b, size_t n) { (void)c; (void)b; (void)n; never("history_pm_identity"); }
int history_identity_pm_targets(const char *i, uint64_t lo, uint64_t hi, int inc, int max,
                                struct HistoryTarget **r, history_target_filter_fn f, void *a)
{ (void)i; (void)lo; (void)hi; (void)inc; (void)max; (void)r; (void)f; (void)a; never("history_identity_pm_targets"); return -1; }
int history_pm_identity_matches(struct Client *c, const char *h, size_t n) { (void)c; (void)h; (void)n; return 1; }
int history_unix_to_iso(const char *u, char *b, size_t n) { (void)u; if (n) b[0] = '\0'; return -1; }
int rcv_pm_leg_may_federate(int a, int b, int c) { (void)a; (void)b; (void)c; return 0; }
void generate_batch_id(char *b, size_t n, struct Client *s) { (void)s; snprintf(b, n, "b"); }
void send_gap_marker(struct Client *s, const char *t, const char *b, const char *ts,
                     const char *m, const char *se, int c)
{ (void)s; (void)t; (void)b; (void)ts; (void)m; (void)se; (void)c; }
void send_history_message(struct Client *s, struct HistoryMessage *m, const char *t,
                          const char *ob, const char *ts, const char *c)
{ (void)s; (void)m; (void)t; (void)ob; (void)ts; (void)c; }
/* What the client is sent: the raw lines as formatted (replay.c's take
 * strings alone), and the patterns of the rest. */
#define MAX_OUT 32
static char raw_line[MAX_OUT][256];
static int nraw;
static const char *cmd_pattern[MAX_OUT];
static int ncmd;

void sendcmdto_one(struct Client *f, const char *c, const char *t, struct Client *to,
                   const char *p, ...)
{
  (void)f; (void)c; (void)t; (void)to;
  if (ncmd < MAX_OUT)
    cmd_pattern[ncmd++] = p;
}
void sendrawto_one(struct Client *to, const char *p, ...)
{
  va_list ap;

  (void)to;
  if (nraw >= MAX_OUT)
    return;
  va_start(ap, p);
  vsnprintf(raw_line[nraw++], sizeof raw_line[0], p, ap);
  va_end(ap);
}

/** How many raw lines hold @a text. */
static int raw_with(const char *text)
{
  int i, n = 0;

  for (i = 0; i < nraw; i++)
    if (strstr(raw_line[i], text))
      n++;
  return n;
}

/** How many of the other lines' patterns hold @a text. */
static int cmd_with(const char *text)
{
  int i, n = 0;

  for (i = 0; i < ncmd; i++)
    if (strstr(cmd_pattern[i], text))
      n++;
  return n;
}

/* No stored row names a PM pair's other party here, nobody is in the
 * caller's ring and it holds no sender-only row: a pair is named by its
 * other half when that is a name. */
int history_query_latest(const char *target, enum HistoryRefType ref_type,
                         const char *reference, int limit,
                         struct HistoryMessage **result, struct HistoryRowFilter *hook)
{ (void)target; (void)ref_type; (void)reference; (void)limit; (void)hook; *result = NULL; return 0; }
int chathistory_ephemeral_has_target(struct Client *c, const char *t) { (void)c; (void)t; return 0; }
int chathistory_sender_rows(struct Client *c, const char *pair, unsigned int mask,
                            enum hm_page_op op, const struct hm_pos *p1,
                            const struct hm_pos *p2, int limit,
                            struct HistoryMessage **out, int *complete)
{ (void)c; (void)pair; (void)mask; (void)op; (void)p1; (void)p2; (void)limit; *out = NULL; *complete = 1; return 0; }
size_t client_find_by_session_id(const char *s, struct Client **out, size_t max)
{ (void)s; (void)out; (void)max; return 0; }
struct Client *hSeekClient(const char *n, int m) { (void)n; (void)m; return NULL; }

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

#define T0 ((time_t)1700000000)

/** A channel catch-up over @a names (NULL-terminated), installed on @a c. */
static struct ReplayState *catchup_of(struct Client *c, const char *const *names)
{
  struct ReplayState *rs = (struct ReplayState *)calloc(1, sizeof(*rs));
  int n = 0;

  while (names[n])
    n++;
  rs->phase = REPLAY_PHASE_CHANNELS;
  rs->chan_names = (char **)calloc((size_t)n, sizeof(char *));
  for (rs->num_channels = 0; rs->num_channels < n; rs->num_channels++)
    rs->chan_names[rs->num_channels] = strdup(names[rs->num_channels]);
  rs->replay_limit = 50;
  cli_replay(c) = rs;
  return rs;
}

/** A channel catch-up over @a names, installed on cl. */
static struct ReplayState *catchup(const char *const *names)
{
  return catchup_of(&cl, names);
}

/** A client @a c, numeric AB@a yxx, its connection @a co. */
static void client_init(struct Client *c, struct Connection *co, const char *yxx)
{
  memset(c, 0, sizeof *c);
  memset(co, 0, sizeof *co);
  cli_connect(c) = co;
  con_client(co) = c;
  cli_user(c) = &usr;
  strcpy(cli_yxx(c), yxx);
}

static int setup(void **state)
{
  (void)state;
  memset(&srv, 0, sizeof srv);
  memset(&usr, 0, sizeof usr);
  client_init(&cl, &con, "AAA");
  client_init(&cl2, &con2, "AAB");
  usr.server = &srv;
  strcpy(cli_yxx(&srv), "AB");
  CurrentTime = T0;
  timeout = 5;
  slot_open = 0;
  legs = 0;
  memset(answer, 0, sizeof answer);
  memset(answer_flags, 0, sizeof answer_flags);
  memset(leg_queued, 0, sizeof leg_queued);
  gone = NULL;
  left = NULL;
  nraw = ncmd = 0;
  write_asked = write_asked2 = 0;
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  replay_forget(&cl);
  replay_forget(&cl2);
  while (slot_waiters) {   /* what a test left queued */
    struct SlotWaiter *w = slot_waiters;
    slot_waiters = w->next;
    free(w);
  }
  slot_waiters_tail = &slot_waiters;
  if (t_active(&slot_timer))
    timer_del(&slot_timer);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** The deadline is set once: raising the timeout while a leg waits moves
 * nothing, and at the deadline the leg goes on once -- no spin. */
static void a_raised_timeout_moves_no_deadline(void **state)
{
  static const char *const names[] = { "#a", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  rs = catchup(names);
  replay_continue(&cl);
  assert_int_equal(legs, 1);
  assert_int_equal(leg_deadline[0], 0);          /* its first try */
  assert_int_equal(rs->slot_deadline, T0 + 5);

  timeout = 60;
  CurrentTime = T0 + 5;
  timer_run();
  timer_run();
  assert_int_equal(legs, 1);                     /* let go once: no spin */
  assert_null(slot_waiters);
  replay_continue(&cl);                          /* its writable event */
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#a");
  assert_int_equal(leg_deadline[1], T0 + 5);     /* the same deadline */
}

/** A lowered timeout does not cut the wait short either: the leg waits to
 * the deadline its first wait set. */
static void a_lowered_timeout_moves_no_deadline(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  timeout = 60;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  timeout = 5;
  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 1);                     /* still waiting */
  assert_non_null(slot_waiters);
  replay_continue(&cl);                          /* an event meanwhile: nothing */
  assert_int_equal(legs, 1);
  CurrentTime = T0 + 60;
  timer_run();
  assert_null(slot_waiters);
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 60);
}

/** No timeout any more while a leg waits: the wait it has keeps its
 * deadline, and at it the leg is tried under that deadline -- not as one
 * that never waited (0), nor as one that may not wait (-1). */
static void a_timeout_turned_off_keeps_the_deadline(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  timeout = 0;
  CurrentTime = T0 + 5;
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 5);     /* neither 0 nor -1 */
}

/** An entry left by a catch-up that is gone never matches the new wait of
 * the same client (a revived device keeps its numeric): the new wait keeps
 * its own deadline, and the old one's time passes without a spin. */
static void a_stale_wait_never_matches_a_new_one(void **state)
{
  static const char *const names[] = { "#a", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  answer[1] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);                          /* waits to T0+5 */
  replay_forget(&cl);                            /* the catch-up is gone */

  CurrentTime = T0 + 3;
  rs = catchup(names);                           /* a new one, same client */
  replay_continue(&cl);                          /* waits to T0+8 */
  assert_int_equal(legs, 2);
  assert_int_equal(rs->slot_deadline, T0 + 8);

  CurrentTime = T0 + 5;
  timer_run();                                   /* the stale entry goes */
  assert_int_equal(legs, 2);
  assert_true(rs->leg_pending);
  CurrentTime = T0 + 8;
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 3);
  assert_int_equal(leg_deadline[2], T0 + 8);
}

/** A freed slot lets the waiter go at once, within its wait. */
static void a_freed_slot_lets_the_waiter_go(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  CurrentTime = T0 + 1;
  replay_fed_slot_freed();                       /* but none past the reserve */
  timer_run();
  assert_int_equal(legs, 1);
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 5);
}

/** A wait that ran out -- the leg tried at its deadline and still found no
 * slot, so it went unasked: the next leg of the catch-up may not wait
 * (-1). */
static void after_a_wait_runs_out_no_leg_waits(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  answer_flags[1] = REPLAY_PARTIAL | REPLAY_UNASKED;   /* #a at its deadline */
  rs = catchup(names);
  replay_continue(&cl);
  CurrentTime = T0 + 5;
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 3);
  assert_string_equal(leg_target[2], "#b");
  assert_int_equal(leg_deadline[2], -1);
  (void)rs;
}

/** A wait met at its very deadline -- the leg tried then got its slot (the
 * timeout that ended the wait freed one) -- did not run out: the next leg
 * of the catch-up may wait again, with a deadline of its own. */
static void a_wait_met_at_its_deadline_is_no_give_up(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* #a waits */
  answer[1] = REPLAY_LEG_PENDING;      /* #a at its deadline: asked */
  answer[2] = REPLAY_LEG_DEFERRED;     /* #b waits */
  rs = catchup(names);
  replay_continue(&cl);
  CurrentTime = T0 + 5;
  slot_open = 1;                       /* the timeout freed one */
  timer_run();
  assert_int_equal(legs, 2);
  assert_int_equal(leg_deadline[1], T0 + 5);
  assert_true(rs->leg_pending);        /* its request is out */
  assert_false(rs->slot_gave_up);

  CurrentTime = T0 + 6;
  replay_leg_done(&cl, rs->leg_seq, "#a", NULL, 0, 0, 0);
  assert_int_equal(legs, 3);
  assert_string_equal(leg_target[2], "#b");
  assert_int_equal(leg_deadline[2], 0);    /* it may wait: not -1 */
  assert_true(rs->slot_deadline > T0 + 6);
}

/** No timeout: a leg may not wait at all. */
static void with_no_timeout_no_leg_waits(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  timeout = 0;
  catchup(names);
  replay_continue(&cl);
  assert_int_equal(legs, 1);
  assert_int_equal(leg_deadline[0], -1);
}

/** A target skipped on its retry takes its wait with it: the next one
 * starts with none. */
static void a_skipped_target_takes_its_wait(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  gone = "#a";                                   /* gone before the retry */
  CurrentTime = T0 + 2;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 1);                     /* #b is not the pass's */
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#b");
  assert_int_equal(leg_deadline[1], 0);
}

/** A target skipped after its wait ran out, with still no slot open, ran
 * out: the next leg may not wait. */
static void a_target_skipped_past_its_wait_still_ran_out(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  gone = "#a";
  CurrentTime = T0 + 5;
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#b");
  assert_int_equal(leg_deadline[1], -1);
}

/** A target skipped at its deadline when a slot is open did not run out
 * (its leg would have been asked): the next leg is a first try. */
static void a_target_skipped_at_its_deadline_with_a_slot_open(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  catchup(names);
  replay_continue(&cl);
  gone = "#a";
  CurrentTime = T0 + 5;
  slot_open = 1;
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#b");
  assert_int_equal(leg_deadline[1], 0);
}

/** Two waiters, one slot: the first queued goes first.  Its leg finds no
 * slot after all and waits again; the one still waiting keeps its place
 * ahead of it, and the next slot is the second waiter's. */
static void two_waiters_one_slot_go_in_order(void **state)
{
  static const char *const a[] = { "#a", NULL };
  static const char *const b[] = { "#b", NULL };
  struct ReplayState *rs1, *rs2;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* cl, #a */
  answer[1] = REPLAY_LEG_DEFERRED;     /* cl2, #b */
  answer[2] = REPLAY_LEG_DEFERRED;     /* cl again: the slot went elsewhere */
  answer[3] = REPLAY_LEG_PENDING;      /* cl2 */
  rs1 = catchup_of(&cl, a);
  replay_continue(&cl);
  rs2 = catchup_of(&cl2, b);
  replay_continue(&cl2);
  assert_int_equal(legs, 2);

  CurrentTime = T0 + 1;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 3);
  assert_ptr_equal(leg_client[2], &cl);  /* first come */
  assert_int_equal(leg_queued[2], 0);    /* the head: nobody ahead */
  assert_int_equal(leg_deadline[2], T0 + 5);
  assert_true(rs1->leg_pending);         /* waits again */
  assert_true(rs2->leg_pending);         /* still waiting */
  assert_non_null(slot_waiters);
  assert_ptr_equal(findNUser(slot_waiters->yxx), &cl2);   /* kept ahead */
  assert_non_null(slot_waiters->next);
  assert_ptr_equal(findNUser(slot_waiters->next->yxx), &cl);
  assert_null(slot_waiters->next->next);
  assert_ptr_equal(slot_waiters_tail, &slot_waiters->next->next);

  CurrentTime = T0 + 2;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 4);
  assert_ptr_equal(leg_client[3], &cl2);
  assert_int_equal(leg_queued[3], 0);    /* the head now, cl behind it */
  assert_int_equal(slot_open, 0);        /* it took the slot */
  assert_ptr_equal(findNUser(slot_waiters->yxx), &cl);
  assert_null(slot_waiters->next);
}

/** First come, first served: a first-try leg is told that another leg
 * waits ahead of it, whatever slots are open; with nobody waiting it is
 * told so too. */
static void a_first_try_is_told_of_the_queue(void **state)
{
  static const char *const a[] = { "#a", NULL };
  static const char *const b[] = { "#b", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* cl, #a */
  answer[1] = REPLAY_LEG_DEFERRED;     /* cl2, #b: behind cl */
  catchup_of(&cl, a);
  replay_continue(&cl);
  assert_int_equal(leg_queued[0], 0);    /* nobody waits yet */
  slot_open = 1;                         /* a slot frees, the pass not run yet */
  catchup_of(&cl2, b);
  replay_continue(&cl2);
  assert_int_equal(legs, 2);
  assert_int_equal(leg_queued[1], 1);    /* cl waits ahead */
  assert_ptr_equal(findNUser(slot_waiters->yxx), &cl);
  assert_ptr_equal(findNUser(slot_waiters->next->yxx), &cl2);
}

/** An entry in the queue is nobody once its catch-up is gone, its client
 * is gone, or its catch-up goes on under another number: a first-try leg
 * is not told to wait behind it.  The pass drops such entries when it
 * reaches them, and keeps the queue's end right. */
static void a_stale_entry_is_nobody_ahead(void **state)
{
  static const char *const a[] = { "#a", NULL };
  static const char *const b[] = { "#b", NULL };
  struct ReplayState *rs2;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* cl, #a */
  answer[1] = REPLAY_LEG_DEFERRED;     /* cl2, #b: no slot */
  answer[2] = REPLAY_LEG_PENDING;      /* cl, a new catch-up: asked */
  catchup_of(&cl, a);
  replay_continue(&cl);
  replay_forget(&cl);                    /* the catch-up is gone */
  rs2 = catchup_of(&cl2, b);
  replay_continue(&cl2);
  assert_int_equal(leg_queued[1], 0);    /* cl's entry is nobody */
  assert_true(rs2->leg_pending);         /* queue: cl (stale), cl2 */

  slot_open = 1;
  catchup_of(&cl, a);                    /* a new one, same client */
  left = &cl2;                           /* cl2's client is gone */
  replay_continue(&cl);
  assert_int_equal(legs, 3);
  assert_int_equal(leg_queued[2], 0);    /* neither entry is anybody */
  left = NULL;

  /* cl's catch-up goes on under its request's number, so its old entry
   * matches nothing; cl2's catch-up goes too. */
  assert_true(cli_replay(&cl)->leg_pending);
  replay_forget(&cl2);
  CurrentTime = T0 + 1;
  replay_fed_slot_freed();
  timer_run();                           /* both entries dropped */
  assert_int_equal(legs, 3);
  assert_null(slot_waiters);
  assert_ptr_equal(slot_waiters_tail, &slot_waiters);
}

/** A head the pass lets go with a slot open is tried for its waiting leg
 * and no further.  Here that leg finds nothing to ask after all: the slot
 * stays open and is the next entry's, and the catch-up's own next leg is
 * not the pass's to run -- it is tried from the client's writable event,
 * a first try like any other. */
static void a_head_is_tried_for_its_waiting_leg_alone(void **state)
{
  static const char *const a[] = { "#a", "#b", NULL };
  static const char *const c[] = { "#c", NULL };

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* cl, #a */
  answer[1] = REPLAY_LEG_DEFERRED;     /* cl2, #c */
  answer[2] = 0;                       /* cl, #a at its turn: nothing to ask */
  answer[3] = REPLAY_LEG_PENDING;      /* cl2, #c: the slot cl left */
  answer[4] = REPLAY_LEG_DEFERRED;     /* cl, #b from its own event: no slot */
  catchup_of(&cl, a);
  replay_continue(&cl);
  catchup_of(&cl2, c);
  replay_continue(&cl2);
  assert_int_equal(leg_queued[1], 1);

  CurrentTime = T0 + 1;
  slot_open = 1;
  write_asked = 0;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 4);             /* #b was not read in the pass */
  assert_string_equal(leg_target[2], "#a");
  assert_int_equal(leg_queued[2], 0);    /* the head */
  assert_ptr_equal(leg_client[3], &cl2);
  assert_int_equal(leg_queued[3], 0);    /* the head now */
  assert_int_equal(slot_open, 0);        /* cl2 took the slot */
  assert_null(slot_waiters);
  assert_false(cli_replay(&cl)->leg_pending);
  assert_true(write_asked > 0);          /* cl's own event is asked for */

  replay_continue(&cl);                  /* cl's writable event */
  assert_int_equal(legs, 5);
  assert_string_equal(leg_target[4], "#b");
  assert_int_equal(leg_deadline[4], 0);  /* a first try */
  assert_int_equal(leg_queued[4], 0);    /* nobody waits now */
  assert_ptr_equal(findNUser(slot_waiters->yxx), &cl);   /* it waits */
  assert_null(slot_waiters->next);
  assert_ptr_equal(slot_waiters_tail, &slot_waiters->next);
}

/** A waiter let go at its deadline with no slot open is not run inside the
 * timer pass: the pass takes its entry off, asks for its writable event and
 * returns.  The catch-up goes on from that event, as one that a full sendQ
 * paused does: its leg is tried under the deadline it had, is still held,
 * and the catch-up gives up and runs to its end there. */
static void a_waiter_with_no_slot_goes_on_from_its_own_event(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  answer_flags[1] = REPLAY_PARTIAL | REPLAY_UNASKED;   /* #a, still held */
  rs = catchup(names);
  replay_continue(&cl);
  write_asked = 0;

  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 1);             /* no leg inside the pass */
  assert_null(slot_waiters);
  assert_ptr_equal(cli_replay(&cl), rs); /* not run, not dropped */
  assert_false(rs->leg_pending);
  assert_int_equal(rs->slot_deadline, T0 + 5);
  assert_int_equal(write_asked, 1);
  timer_run();                           /* nothing queued: nothing more */
  assert_int_equal(legs, 1);

  replay_continue(&cl);                  /* its writable event */
  assert_int_equal(legs, 3);
  assert_string_equal(leg_target[1], "#a");
  assert_int_equal(leg_deadline[1], T0 + 5);
  assert_string_equal(leg_target[2], "#b");
  assert_int_equal(leg_deadline[2], -1); /* it gave up */
  assert_null(cli_replay(&cl));
}

/** Two waiters whose wait ends in the same second, one slot open: only the
 * head, which gets the slot, is continued inside the pass.  The other is
 * let go to its own writable event, and finishes there. */
static void only_the_head_with_a_slot_goes_on_inside_the_pass(void **state)
{
  static const char *const a[] = { "#a", NULL };
  static const char *const b[] = { "#b", NULL };
  struct ReplayState *rs1, *rs2;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* cl, #a */
  answer[1] = REPLAY_LEG_DEFERRED;     /* cl2, #b */
  answer[2] = REPLAY_LEG_PENDING;      /* cl at the deadline: the slot */
  answer_flags[3] = REPLAY_PARTIAL | REPLAY_UNASKED;   /* cl2 from its event */
  rs1 = catchup_of(&cl, a);
  replay_continue(&cl);
  rs2 = catchup_of(&cl2, b);
  replay_continue(&cl2);
  write_asked2 = 0;

  CurrentTime = T0 + 5;
  slot_open = 1;
  timer_run();
  assert_int_equal(legs, 3);             /* one continuation in the pass */
  assert_ptr_equal(leg_client[2], &cl);
  assert_int_equal(leg_queued[2], 0);
  assert_true(rs1->leg_pending);         /* its request is out */
  assert_null(slot_waiters);
  assert_ptr_equal(cli_replay(&cl2), rs2);
  assert_false(rs2->leg_pending);
  assert_int_equal(write_asked2, 1);

  replay_continue(&cl2);                 /* its writable event */
  assert_int_equal(legs, 4);
  assert_ptr_equal(leg_client[3], &cl2);
  assert_int_equal(leg_deadline[3], T0 + 5);
  assert_null(cli_replay(&cl2));         /* finished */
}

/** A leg let go at its deadline while a leg ahead of it still waits (a
 * longer wait, no slot) is not the head: it is told so, and so takes no
 * slot ahead of that one. */
static void at_its_deadline_behind_a_waiter_a_leg_is_told_so(void **state)
{
  static const char *const a[] = { "#a", NULL };
  static const char *const b[] = { "#b", NULL };

  (void)state;
  timeout = 60;
  answer[0] = REPLAY_LEG_DEFERRED;     /* cl, #a: waits to T0+60 */
  answer[1] = REPLAY_LEG_DEFERRED;     /* cl2, #b: waits to T0+5 */
  answer_flags[2] = REPLAY_PARTIAL | REPLAY_UNASKED;
  catchup_of(&cl, a);
  replay_continue(&cl);
  timeout = 5;
  catchup_of(&cl2, b);
  replay_continue(&cl2);

  CurrentTime = T0 + 5;
  timer_run();
  assert_int_equal(legs, 2);             /* let go, not run in the pass */
  replay_continue(&cl2);                 /* its writable event */
  assert_int_equal(legs, 3);
  assert_ptr_equal(leg_client[2], &cl2);
  assert_int_equal(leg_deadline[2], T0 + 5);
  assert_int_equal(leg_queued[2], 1);    /* cl waits ahead */
  assert_ptr_equal(findNUser(slot_waiters->yxx), &cl);
  assert_null(slot_waiters->next);
}

/** A catch-up suspended behind an on-demand page is let go when a slot
 * frees but does not go on behind the page: its leg is asked again when
 * the page is done, within the wait it had. */
static void a_suspended_catchup_goes_on_after_the_page(void **state)
{
  static const char *const names[] = { "#a", NULL };
  struct ReplayState *rs, *page;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;
  rs = catchup(names);
  replay_continue(&cl);
  page = (struct ReplayState *)calloc(1, sizeof(*page));
  page->phase = REPLAY_PHASE_SINGLE;
  page->resume = rs;
  cli_replay(&cl) = page;              /* the user's own page, in front */

  CurrentTime = T0 + 1;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 1);             /* not behind the page */
  assert_false(rs->leg_pending);
  assert_null(slot_waiters);

  CurrentTime = T0 + 2;
  replay_cancel(&cl);                    /* the page is done */
  assert_ptr_equal(cli_replay(&cl), rs);
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#a");
  assert_int_equal(leg_deadline[1], T0 + 5);
}

/** A catch-up suspended behind an on-demand page that ends after the
 * wait's deadline: the leg is tried once under that deadline, and a slot
 * open then is its own -- the catch-up has not given up. */
static void a_suspended_catchup_past_its_deadline_asks_once(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs, *page;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* #a waits */
  answer[1] = REPLAY_LEG_PENDING;      /* #a after the page: asked */
  rs = catchup(names);
  replay_continue(&cl);
  page = (struct ReplayState *)calloc(1, sizeof(*page));
  page->phase = REPLAY_PHASE_SINGLE;
  page->resume = rs;
  cli_replay(&cl) = page;              /* the user's own page, in front */

  CurrentTime = T0 + 5;
  timer_run();                         /* the deadline: not behind the page */
  assert_int_equal(legs, 1);
  assert_false(rs->leg_pending);

  CurrentTime = T0 + 7;
  slot_open = 1;
  replay_cancel(&cl);                  /* the page is done, past the deadline */
  assert_ptr_equal(cli_replay(&cl), rs);
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_string_equal(leg_target[1], "#a");
  assert_int_equal(leg_deadline[1], T0 + 5);
  assert_true(rs->leg_pending);        /* asked */
  assert_false(rs->slot_gave_up);
  replay_leg_done(&cl, rs->leg_seq, "#a", NULL, 0, 0, 0);
  assert_int_equal(legs, 3);
  assert_int_equal(leg_deadline[2], 0);    /* #b may wait */
}

/** A PM leg that waits is the same pair again when it goes on, not the
 * next one. */
static void a_pm_leg_waits_for_its_own_pair(void **state)
{
  static const char *const names[] = { NULL };
  static struct HistoryTarget t1, t2;
  struct ReplayState *rs;

  (void)state;
  memset(&t1, 0, sizeof t1);
  memset(&t2, 0, sizeof t2);
  strcpy(t1.target, "ann:bob");
  strcpy(t2.target, "ann:cat");
  t1.next = &t2;
  answer[0] = REPLAY_LEG_DEFERRED;
  rs = catchup(names);
  rs->phase = REPLAY_PHASE_PMS;
  rs->pm_cursor = &t1;
  replay_continue(&cl);
  assert_int_equal(legs, 1);
  assert_string_equal(leg_target[0], "ann:bob");

  CurrentTime = T0 + 1;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 2);               /* the pair that waited, alone */
  assert_string_equal(leg_target[1], "ann:bob");
  assert_int_equal(leg_deadline[1], T0 + 5);
  replay_continue(&cl);                    /* the next from its own event */
  assert_int_equal(legs, 3);
  assert_string_equal(leg_target[2], "ann:cat");
  assert_int_equal(leg_deadline[2], 0);    /* a wait of its own */
}

/** A wait that got its slot ends there: the next leg that waits has a
 * deadline of its own, from its own first wait. */
static void a_wait_after_a_granted_one_has_its_own_deadline(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* #a waits */
  answer[1] = REPLAY_LEG_PENDING;      /* #a is asked */
  answer[2] = REPLAY_LEG_DEFERRED;     /* #b waits */
  rs = catchup(names);
  replay_continue(&cl);

  CurrentTime = T0 + 2;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 2);
  assert_true(rs->leg_pending);
  assert_int_equal(rs->slot_deadline, 0);

  CurrentTime = T0 + 4;
  replay_leg_done(&cl, rs->leg_seq, "#a", NULL, 0, 0, 0);
  assert_int_equal(legs, 3);
  assert_string_equal(leg_target[2], "#b");
  assert_int_equal(leg_deadline[2], 0);    /* not -1, not T0+5 */
  assert_int_equal(rs->slot_deadline, T0 + 9);
  assert_false(rs->slot_gave_up);

  CurrentTime = T0 + 5;                   /* #a's old deadline: nothing */
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 3);
  CurrentTime = T0 + 9;
  timer_run();
  replay_continue(&cl);
  assert_int_equal(legs, 4);
  assert_int_equal(leg_deadline[3], T0 + 9);
}

/** A catch-up whose waits are met still waits at most two timeouts in
 * all: here 4 s, then 4 s, so the third wait is cut to the 2 s left, and
 * once that is spent -- met at its deadline -- no later leg may wait. */
static void a_catchup_waits_two_timeouts_in_all(void **state)
{
  static const char *const names[] = { "#a", "#b", "#c", "#d", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* #a waits */
  answer[1] = REPLAY_LEG_PENDING;      /* #a asked after 4 s */
  answer[2] = REPLAY_LEG_DEFERRED;     /* #b waits */
  answer[3] = REPLAY_LEG_PENDING;      /* #b asked after 4 s */
  answer[4] = REPLAY_LEG_DEFERRED;     /* #c waits: 2 s left */
  answer[5] = REPLAY_LEG_PENDING;      /* #c asked at its deadline */
  rs = catchup(names);
  replay_continue(&cl);
  assert_int_equal(rs->slot_deadline, T0 + 5);

  CurrentTime = T0 + 4;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 2);
  replay_leg_done(&cl, rs->leg_seq, "#a", NULL, 0, 0, 0);
  assert_int_equal(legs, 3);
  assert_int_equal(leg_deadline[2], 0);
  assert_int_equal(rs->slot_deadline, T0 + 9);     /* a whole timeout */

  CurrentTime = T0 + 8;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 4);
  replay_leg_done(&cl, rs->leg_seq, "#b", NULL, 0, 0, 0);
  assert_int_equal(legs, 5);
  assert_int_equal(leg_deadline[4], 0);
  assert_int_equal(rs->slot_deadline, T0 + 10);    /* the 2 s left */

  CurrentTime = T0 + 10;
  slot_open = 1;
  timer_run();
  assert_int_equal(legs, 6);
  assert_int_equal(leg_deadline[5], T0 + 10);
  assert_false(rs->slot_gave_up);                  /* met, not run out */
  replay_leg_done(&cl, rs->leg_seq, "#c", NULL, 0, 0, 0);
  assert_int_equal(legs, 7);
  assert_string_equal(leg_target[6], "#d");
  assert_int_equal(leg_deadline[6], -1);           /* nothing left */
}

/** The budget is twice the timeout at the catch-up's first wait, and a
 * timeout changed later moves it no more than it moves a deadline: raised,
 * the next wait is what is left; lowered, the next wait is the new
 * timeout, never more. */
static void the_budget_is_set_at_the_first_wait(void **state)
{
  static const char *const names[] = { "#a", "#b", "#c", NULL };
  struct ReplayState *rs;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* #a waits: the budget is 10 s */
  answer[1] = REPLAY_LEG_PENDING;      /* #a asked after 1 s */
  answer[2] = REPLAY_LEG_DEFERRED;     /* #b waits */
  answer[3] = REPLAY_LEG_PENDING;      /* #b asked after 3 s */
  answer[4] = REPLAY_LEG_DEFERRED;     /* #c waits */
  rs = catchup(names);
  replay_continue(&cl);

  CurrentTime = T0 + 1;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  timeout = 60;                          /* a rehash */
  replay_leg_done(&cl, rs->leg_seq, "#a", NULL, 0, 0, 0);
  assert_int_equal(legs, 3);
  assert_int_equal(rs->slot_deadline, T0 + 1 + 9); /* what is left, not 60 */

  CurrentTime = T0 + 4;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  timeout = 2;                           /* another */
  replay_leg_done(&cl, rs->leg_seq, "#b", NULL, 0, 0, 0);
  assert_int_equal(legs, 5);
  assert_int_equal(rs->slot_deadline, T0 + 4 + 2); /* the timeout, of 6 left */
}

/** A wait is charged for as long as it lasted and no longer: one whose
 * catch-up was kept behind the user's own page long past the deadline has
 * spent its own length; one that ends with its target skipped has spent
 * what it lasted. */
static void a_wait_is_charged_what_it_lasted(void **state)
{
  static const char *const names[] = { "#a", "#b", "#c", NULL };
  struct ReplayState *rs, *page;

  (void)state;
  answer[0] = REPLAY_LEG_DEFERRED;     /* #a waits */
  answer[1] = REPLAY_LEG_PENDING;      /* #a after the page: asked */
  answer[2] = REPLAY_LEG_DEFERRED;     /* #b waits */
  answer[3] = REPLAY_LEG_DEFERRED;     /* #c waits */
  rs = catchup(names);
  replay_continue(&cl);
  page = (struct ReplayState *)calloc(1, sizeof(*page));
  page->phase = REPLAY_PHASE_SINGLE;
  page->resume = rs;
  cli_replay(&cl) = page;

  CurrentTime = T0 + 5;
  timer_run();                           /* let go at its deadline */
  CurrentTime = T0 + 60;
  slot_open = 1;
  replay_cancel(&cl);                    /* the page ends a minute later */
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  replay_leg_done(&cl, rs->leg_seq, "#a", NULL, 0, 0, 0);
  assert_int_equal(legs, 3);
  assert_int_equal(leg_deadline[2], 0);            /* 5 s spent, not 60 */
  assert_int_equal(rs->slot_deadline, T0 + 65);

  gone = "#b";                           /* skipped after 3 s of its wait */
  CurrentTime = T0 + 63;
  slot_open = 1;
  replay_fed_slot_freed();
  timer_run();
  assert_int_equal(legs, 3);             /* #c is not the pass's to read */
  replay_continue(&cl);
  assert_int_equal(legs, 4);
  assert_string_equal(leg_target[3], "#c");
  assert_int_equal(rs->slot_deadline, T0 + 63 + 2);   /* 10 - 5 - 3 */
}

/** A leg that went unasked for want of a slot and has no row here is told
 * to the client: an empty chathistory batch tagged partial, as an
 * on-demand page with no rows gets, and a summary that does not say "No
 * missed messages".  A leg that was not held and has nothing sends
 * nothing, as before. */
static void an_unasked_leg_with_no_rows_is_an_empty_partial_batch(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  timeout = 0;                         /* no leg may wait */
  answer_flags[0] = REPLAY_PARTIAL | REPLAY_UNASKED;   /* #a: held, nothing here */
  usr.channel = &memb;                 /* in a channel: a summary is sent */
  rs = catchup(names);
  rs->framed = 1;                      /* the client holds batch */
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_int_equal(nraw, 1);           /* one opener: #a's, none for #b */
  assert_int_equal(raw_with("evilnet.github.io/chathistory-partial"), 1);
  assert_int_equal(raw_with(" chathistory #a"), 1);
  assert_int_equal(raw_with("draft/chathistory-end"), 0);
  assert_int_equal(cmd_with("-%s"), 1);              /* and its end */
  assert_int_equal(cmd_with("Session resumed"), 1);
  assert_int_equal(cmd_with("No missed messages"), 0);
  assert_int_equal(cmd_with("could not be asked"), 1);
  assert_null(cli_replay(&cl));
}

/** With every leg asked, or not wanting the other stores, and nothing to
 * replay, the summary is "No missed messages" and no batch is sent. */
static void no_missed_messages_when_no_leg_went_unasked(void **state)
{
  static const char *const names[] = { "#a", "#b", NULL };
  struct ReplayState *rs;

  (void)state;
  usr.channel = &memb;
  rs = catchup(names);
  rs->framed = 1;
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_int_equal(nraw, 0);
  assert_int_equal(cmd_with("-%s"), 0);
  assert_int_equal(cmd_with("No missed messages"), 1);
}

/** A client without batch cannot be sent an empty batch; its summary still
 * does not say "No missed messages". */
static void an_unasked_leg_of_an_unframed_client_shows_in_the_summary(void **state)
{
  static const char *const names[] = { "#a", NULL };

  (void)state;
  timeout = 0;
  answer_flags[0] = REPLAY_PARTIAL | REPLAY_UNASKED;
  usr.channel = &memb;
  catchup(names);
  replay_continue(&cl);
  assert_int_equal(nraw, 0);
  assert_int_equal(cmd_with("-%s"), 0);
  assert_int_equal(cmd_with("No missed messages"), 0);
  assert_int_equal(cmd_with("could not be asked"), 1);
}

/** A PM pair's leg that went unasked with no row here: its empty batch is
 * named as TARGETS names the pair, not by the storage key; a pair nobody
 * can be named for (the other half a session id) gets no batch, and still
 * counts for the summary. */
static void an_unasked_pm_leg_with_no_rows_is_named_like_its_target(void **state)
{
  static const char *const names[] = { NULL };
  static struct HistoryTarget t1, t2;
  struct ReplayState *rs;

  (void)state;
  memset(&t1, 0, sizeof t1);
  memset(&t2, 0, sizeof t2);
  strcpy(t1.target, "ann:bob");
  strcpy(t2.target, "ann:0123456789abcdefghijkl");   /* a session id */
  t1.next = &t2;
  timeout = 0;
  answer_flags[0] = REPLAY_PARTIAL | REPLAY_UNASKED;
  answer_flags[1] = REPLAY_PARTIAL | REPLAY_UNASKED;
  usr.channel = &memb;
  rs = catchup(names);
  rs->framed = 1;
  rs->phase = REPLAY_PHASE_PMS;
  rs->pm_cursor = &t1;
  replay_continue(&cl);
  assert_int_equal(legs, 2);
  assert_int_equal(nraw, 1);
  assert_int_equal(raw_with("evilnet.github.io/chathistory-partial"), 1);
  assert_int_equal(raw_with(" chathistory bob"), 1);
  assert_int_equal(raw_with("ann:"), 0);             /* never the key */
  assert_int_equal(cmd_with("No missed messages"), 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(a_raised_timeout_moves_no_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lowered_timeout_moves_no_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_timeout_turned_off_keeps_the_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stale_wait_never_matches_a_new_one, setup, teardown),
    cmocka_unit_test_setup_teardown(a_freed_slot_lets_the_waiter_go, setup, teardown),
    cmocka_unit_test_setup_teardown(after_a_wait_runs_out_no_leg_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(a_wait_met_at_its_deadline_is_no_give_up, setup, teardown),
    cmocka_unit_test_setup_teardown(with_no_timeout_no_leg_waits, setup, teardown),
    cmocka_unit_test_setup_teardown(a_skipped_target_takes_its_wait, setup, teardown),
    cmocka_unit_test_setup_teardown(a_target_skipped_past_its_wait_still_ran_out, setup, teardown),
    cmocka_unit_test_setup_teardown(a_target_skipped_at_its_deadline_with_a_slot_open, setup, teardown),
    cmocka_unit_test_setup_teardown(two_waiters_one_slot_go_in_order, setup, teardown),
    cmocka_unit_test_setup_teardown(a_first_try_is_told_of_the_queue, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stale_entry_is_nobody_ahead, setup, teardown),
    cmocka_unit_test_setup_teardown(a_head_is_tried_for_its_waiting_leg_alone, setup, teardown),
    cmocka_unit_test_setup_teardown(a_waiter_with_no_slot_goes_on_from_its_own_event, setup, teardown),
    cmocka_unit_test_setup_teardown(only_the_head_with_a_slot_goes_on_inside_the_pass, setup, teardown),
    cmocka_unit_test_setup_teardown(at_its_deadline_behind_a_waiter_a_leg_is_told_so, setup, teardown),
    cmocka_unit_test_setup_teardown(a_suspended_catchup_goes_on_after_the_page, setup, teardown),
    cmocka_unit_test_setup_teardown(a_suspended_catchup_past_its_deadline_asks_once, setup, teardown),
    cmocka_unit_test_setup_teardown(a_pm_leg_waits_for_its_own_pair, setup, teardown),
    cmocka_unit_test_setup_teardown(a_wait_after_a_granted_one_has_its_own_deadline, setup, teardown),
    cmocka_unit_test_setup_teardown(a_catchup_waits_two_timeouts_in_all, setup, teardown),
    cmocka_unit_test_setup_teardown(the_budget_is_set_at_the_first_wait, setup, teardown),
    cmocka_unit_test_setup_teardown(a_wait_is_charged_what_it_lasted, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unasked_leg_with_no_rows_is_an_empty_partial_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(no_missed_messages_when_no_leg_went_unasked, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unasked_leg_of_an_unframed_client_shows_in_the_summary, setup, teardown),
    cmocka_unit_test_setup_teardown(an_unasked_pm_leg_with_no_rows_is_named_like_its_target, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
