/*
 * ml_discard_cmocka.c - what becomes of a client multiline batch that
 * ends without being delivered, and of the lines sent behind it
 *
 *  - every such end goes through ml_batch_stopped(): its FAIL under the
 *    batch's label (the line being handled keeps its own), what was read
 *    for it charged once -- by size to the connection's multiline meter
 *    clock, or its ordinary price to the ordinary clock once that clock is
 *    a full window ahead -- and its tail begun;
 *  - draft/multiline goes inert at a CAP change (cap_dependents_drop() ->
 *    multiline_cap_dropped()): FAIL BATCH MULTILINE_INVALID (no context;
 *    the description names the reference), labeled while labeled-response
 *    stays in use;
 *  - a ghost's batch at its revive (multiline_discard_batch()): no socket,
 *    nothing sent, still charged;
 *  - the client's Connection is freed with the batch open
 *    (dealloc_connection() -> multiline_free_connection()): its lines are
 *    freed with it, nothing charged;
 *  - a line of the batch was too long (parse_client() ->
 *    multiline_fail_batch()): FAIL BATCH MULTILINE_INVALID (no context)
 *    under the batch's label, not the cut line's; the metadata batch's dead
 *    reference (con_dead_batch_id) is not multiline's and is left as it
 *    is;
 *  - the timeout, a member carrying a tag a member may not carry, a member
 *    longer than the largest legal member (FAIL BATCH MULTILINE_INVALID);
 *  - the dead-line rule (multiline_dead_line()) and the tail that keeps it
 *    after the capability is dropped;
 *  - a batch that ends at its BATCH - without being delivered starts no
 *    tail (ml_batch_close_empty(), ml_batch_closed_unsent()); an opening
 *    with no target is counted against BATCH_RATE_LIMIT
 *    (batch_open_no_target()); a metadata opening refused for its
 *    reference starts the metadata tail (batch_reftag_refused(),
 *    mr_batch()); before registration an opening refused for its target
 *    fails the open metadata batch first (mr_batch());
 *  - a PRIVMSG or NOTICE tagged with the dead batch reference is dropped
 *    (MsgInDeadBatch());
 *  - what a client batch reference may be (is_valid_batch_reftag(): not
 *    starting with ':', at most 64 characters), and what a FAIL BATCH reply
 *    echoes for a reference or type the client sent (batch_echo_param():
 *    the parameter whole, or "*" when it cannot be a whole middle one).
 *
 * This includes the real m_batch.c, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps the functions under test
 * and what they call; the ircd around them is stubbed here.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "../m_batch.c"
#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* The ircd around m_batch.c                                           */
/* ------------------------------------------------------------------ */

struct Client me;
int log_inassert;

/* send.c's send_labeled_ack(): the answer is noted with the label it went
 * out under -- what the client would see is send.c's (send_label_cmocka). */
static char acked[8][64];
static int n_acked;
void send_labeled_ack(struct Client *to)
{
  assert_true(n_acked < 8);
  if (cli_label(to)[0] && !cli_label_responded(to)) {
    snprintf(acked[n_acked++], sizeof(acked[0]), "%s", cli_label(to));
    cli_label_responded(to) = 1;
  }
}

/* send.c's send_fail(): what went out, and the label it went under (the
 * tagging itself is send.c's, send_label_cmocka). */
static struct {
  int n;
  char code[64];
  char context[64];
  char desc[160];
  char label[64];
} failed;
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  (void)command;
  failed.n++;
  snprintf(failed.desc, sizeof(failed.desc), "%s",
           description ? description : "");
  snprintf(failed.code, sizeof(failed.code), "%s", code);
  snprintf(failed.context, sizeof(failed.context), "%s",
           context ? context : "");
  snprintf(failed.label, sizeof(failed.label), "%s",
           cli_label(to)[0] && !cli_label_responded(to) ? cli_label(to) : "");
}

/* The mid-batch failures multiline_add_message() sends with a context
 * (none reached here: their checks pass). */
void send_fail_ctx(struct Client *to, const char *command, const char *code,
                   const char *description, const char *ctx_fmt, ...)
{
  (void)ctx_fmt; (void)description;
  send_fail(to, command, code, "?", "");
}

/* A member is kept (multiline_add_message()). */
void *DoMalloc(size_t len, const char *type, const char *file, int line)
{
  void *p = malloc(len);

  (void)type; (void)file; (void)line;
  assert_non_null(p);
  return p;
}

struct SLink *make_link(void)
{
  struct SLink *lp = calloc(1, sizeof(*lp));

  assert_non_null(lp);
  return lp;
}

/* list.c's free_link(): the links are this test's own. */
static int links_freed;
void free_link(struct SLink *lp)
{
  links_freed++;
  free(lp);
}

void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
}

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/* The settings: the meter's window 40, a batch times out after
 * test_timeout seconds (30), at most 100 lines and 4096 bytes. */
static int test_timeout = 30;
static int test_rate_limit = 5;
int feature_int(enum Feature feat)
{
  switch (feat) {
    case FEAT_MULTILINE_METER_WINDOW: return 40;
    case FEAT_CLIENT_BATCH_TIMEOUT:   return test_timeout;
    case FEAT_MULTILINE_MAX_LINES:    return 100;
    case FEAT_MULTILINE_MAX_BYTES:    return 4096;
    case FEAT_BATCH_RATE_LIMIT:       return test_rate_limit;
    case FEAT_METADATA_BATCH_MAX_LINES: return 100;
    default:                          return 0;
  }
}

/* The metadata batch offered and taken before registration: its switch,
 * the before-connect token, a metadata capability offered. */
int feature_bool(enum Feature feat)
{
  switch (feat) {
    case FEAT_CAP_evilnet_metadata_batch:  return 1;
    case FEAT_METADATA_BATCH_BEFORE_CONNECT: return 1;
    case FEAT_CAP_draft_metadata_2:        return 1;
    default:                               return 0;
  }
}

/* s_auth.c: CAP END not sent yet (the before-connect window is open). */
int auth_cap_end_received(const struct Client *cptr)
{
  (void)cptr;
  return 0;
}

/* ircd_reply.c: the numeric noted. */
static int replied, replied_num;
int send_reply(struct Client *to, int reply, ...)
{
  (void)to;
  replied++;
  replied_num = reply;
  return 0;
}

/* m_metadata.c's batch entry points (mr_batch(), batch_open_no_target()):
 * the calls noted, in order ("replaced", "fail <code> <ref>", "open"). */
static char md_calls[256];
static void md_call(const char *what)
{
  size_t n = strlen(md_calls);

  snprintf(md_calls + n, sizeof(md_calls) - n, "%s%s", n ? "," : "", what);
}
void metadata_batch_fail(struct Client *sptr, const char *ref,
                         const char *code, const char *context,
                         const char *description)
{
  char what[128];

  (void)sptr; (void)context; (void)description;
  snprintf(what, sizeof(what), "fail %s %s", code, ref ? ref : "(open)");
  md_call(what);
}
void metadata_batch_replaced(struct Client *cptr)
{
  (void)cptr;
  md_call("replaced");
}
int metadata_batch_open(struct Client *sptr, const char *ref,
                        const char *target, int prereg)
{
  (void)sptr; (void)ref; (void)target; (void)prereg;
  md_call("open");
  return 1;
}
int metadata_batch_close(struct Client *sptr)
{
  (void)sptr;
  md_call("close");
  return 0;
}

/* class.c: the default fake lag, 2 and 120. */
int get_lag_min(struct Client *cptr)
{
  (void)cptr;
  return 2;
}

int get_lag_factor(struct Client *cptr)
{
  (void)cptr;
  return 120;
}

time_t CurrentTime;

/* fakelag.c: a batch's overflow goes through the same charge as a single
 * line's (its credit and borrow); noted, then charged whole. */
static int lag_charges;
static char lag_cmd[16];
int fakelag_charge_client(struct Client *cptr, const char *cmd, int lag)
{
  (void)cptr;
  lag_charges++;
  snprintf(lag_cmd, sizeof(lag_cmd), "%s", cmd);
  return lag;
}

/* m_metadata.c: the client's open metadata batch (none here unless a case
 * names one), and its timeout (never, here). */
static char test_md_ref[65];
const char *metadata_batch_ref(struct Client *cptr)
{
  (void)cptr;
  return test_md_ref;
}

int metadata_batch_check_timeout(struct Client *cptr)
{
  (void)cptr;
  return 0;
}

/* ------------------------------------------------------------------ */

static struct Client cli;
static struct Connection con;

static int setup(void **state)
{
  (void)state;
  memset(&cli, 0, sizeof(cli));
  memset(&con, 0, sizeof(con));
  cli.cli_connect = &con;
  con.con_client = &cli;
  cli_status(&cli) = STAT_USER;
  CapSet(cli_active_own(&cli), CAP_DRAFT_MULTILINE);
  CapSet(cli_active_own(&cli), CAP_BATCH);
  CurrentTime = 1000;
  cli_since(&cli) = 1000;
  test_timeout = 30;
  test_rate_limit = 5;
  replied = replied_num = 0;
  md_calls[0] = '\0';
  test_md_ref[0] = '\0';
  lag_charges = 0;
  lag_cmd[0] = '\0';
  n_acked = 0;
  links_freed = 0;
  memset(&failed, 0, sizeof(failed));
  return 0;
}

/** An open multiline batch of @a n lines, labeled @a label ("" none),
 * whose members' dead price is @a dead and ordinary price @a cost. */
static void open_batch_priced(const char *ref, const char *label, int n,
                              int dead, int cost)
{
  int i;

  ircd_strncpy(con_ml_batch_id(&con), ref, sizeof(con.con_ml_batch_id));
  ircd_strncpy(con_ml_target(&con), "#c", sizeof(con.con_ml_target));
  ircd_strncpy(con_ml_label(&con), label, sizeof(con.con_ml_label));
  con_ml_is_notice(&con) = -1;
  for (i = 0; i < n; i++) {
    struct SLink *lp = calloc(1, sizeof(*lp));
    assert_non_null(lp);
    lp->value.cp = malloc(16);
    assert_non_null(lp->value.cp);
    snprintf(lp->value.cp, 16, "%cline%d", 0, i);
    lp->next = con_ml_messages(&con);
    con_ml_messages(&con) = lp;
    con_ml_msg_count(&con)++;
  }
  con_ml_dead_cost(&con) = dead;
  con_ml_cost(&con) = cost;
}

static void open_batch(const char *ref, const char *label, int n)
{
  open_batch_priced(ref, label, n, n, 2 * n);
}

static time_t ml_clock(void)
{
  return con_batch_meter(&con).since[BATCH_METER_MULTILINE];
}

static void assert_tail_live(void)
{
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_MULTILINE);
  assert_int_equal(con_batch_tail_lines(&con), 0);
  assert_int_equal(con_batch_tail_at(&con), CurrentTime);
}

/* draft/multiline dropped while labels stay in use: the batch's FAIL, with
 * its reference, under its label; the CAP line's own label left as it was
 * (still to be answered by its CAP ACK).  Charged by size; its tail. */
static void test_cap_dropped_fails_under_the_batch_label(void **state)
{
  (void)state;
  open_batch("r1", "m1", 2);
  ircd_strncpy(cli_label(&cli), "c1", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  multiline_cap_dropped(&cli, 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "MULTILINE_INVALID");
  assert_string_equal(failed.context, "");          /* the draft's form */
  assert_non_null(strstr(failed.desc, "r1"));       /* named in the text */
  assert_string_equal(failed.label, "m1");
  assert_int_equal(n_acked, 0);
  assert_string_equal(cli_label(&cli), "c1");
  assert_int_equal(cli_label_responded(&cli), 0);
  assert_int_equal(links_freed, 2);
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_null(con_ml_messages(&con));
  assert_int_equal(ml_clock(), 1000 + 2);
  assert_int_equal(cli_since(&cli), 1000);
  assert_tail_live();
}

/* Labels going inert with it: an unlabeled FAIL.  None open: nothing. */
static void test_cap_dropped_labels_inert(void **state)
{
  (void)state;
  multiline_cap_dropped(&cli, 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(con_batch_tail(&con), 0);
  open_batch("r2", "m2", 1);
  multiline_cap_dropped(&cli, 0);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.context, "");
  assert_non_null(strstr(failed.desc, "r2"));
  assert_string_equal(failed.label, "");
  assert_int_equal(links_freed, 1);
}

/* A ghost's batch at its revive: no socket, nothing sent; the Connection
 * lives on, so it is charged by size; no tail, and a tail live before is
 * ended (the next socket on that Connection sends none of the old batch's
 * lines). */
static void test_discard_batch_charges_without_a_word(void **state)
{
  (void)state;
  multiline_discard_batch(&cli);                   /* none open: nothing */
  assert_int_equal(ml_clock(), 0);
  con_fd(&con) = -1;
  open_batch_priced("r3", "m3", 3, 5, 6);
  multiline_discard_batch(&cli);
  assert_int_equal(failed.n, 0);
  assert_int_equal(n_acked, 0);
  assert_int_equal(links_freed, 3);
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_int_equal(ml_clock(), 1000 + 5);
  assert_int_equal(con_batch_tail(&con), 0);
  /* and no dead reference is kept for the next socket (a revive relies on
   * it): neither the stopped batch's, nor one held before */
  assert_string_equal(con_dead_batch_id(&con), "");
  con_dead_batch_set(&con, "md9");
  multiline_discard_batch(&cli);                   /* none open */
  assert_string_equal(con_dead_batch_id(&con), "");
  /* nor a tail live when the socket went (either kind's), with its
   * companions: the next socket sends none of its lines */
  ml_tail_start(&con);
  con_batch_tail_lines(&con) = 4;
  multiline_discard_batch(&cli);
  assert_int_equal(con_batch_tail(&con), 0);
  assert_int_equal(con_batch_tail_lines(&con), 0);
  assert_int_equal((int)con_batch_tail_at(&con), 0);
  batch_tail_start(&con, BATCH_METER_METADATA);
  open_batch("r4", "", 1);
  multiline_discard_batch(&cli);
  assert_int_equal(con_batch_tail(&con), 0);
}

/* The Connection freed with a batch open: its lines go with it; nothing
 * sent, nothing charged (there is no one left to charge). */
static void test_free_connection_frees_the_lines(void **state)
{
  (void)state;
  multiline_free_connection(&con);                 /* none open: nothing */
  assert_int_equal(links_freed, 0);
  open_batch("r3", "m3", 3);
  multiline_free_connection(&con);
  assert_int_equal(links_freed, 3);
  assert_null(con_ml_messages(&con));
  assert_int_equal(con_ml_msg_count(&con), 0);
  assert_int_equal(n_acked, 0);                    /* nothing sent */
  assert_int_equal(failed.n, 0);
  assert_int_equal(ml_clock(), 0);
  multiline_free_connection(NULL);
}

/* A labeled batch, one of its lines too long: the FAIL (no context, as
 * the multiline spec defines it) answers the batch's label -- not the cut
 * line's own, which its 417 answered and which is left as it was.  The
 * batch stops: charged by size, its tail.  The dead reference slot is the
 * metadata batch's: a multiline batch that stops writes nothing there. */
static void test_fail_batch_answers_the_batch_label(void **state)
{
  (void)state;
  open_batch("r4", "m4", 2);
  con_dead_batch_set(&con, "md0");   /* an earlier metadata batch's */
  ircd_strncpy(cli_label(&cli), "c4", sizeof(con.con_label));
  cli_label_responded(&cli) = 1;               /* the 417 answered it */
  multiline_fail_batch(&cli);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "MULTILINE_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "m4");
  assert_string_equal(cli_label(&cli), "c4");
  assert_int_equal(cli_label_responded(&cli), 1);
  assert_int_equal(links_freed, 2);
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_string_equal(con_ml_label(&con), "");
  assert_int_equal(ml_clock(), 1000 + 2);
  assert_tail_live();
  assert_string_equal(con_dead_batch_id(&con), "md0");  /* not multiline's */
}

/* A line that is not part of the open batch (the client-batch draft: none
 * may be sent until it is closed; parse_client() decides which): the batch
 * fails, FAIL BATCH MULTILINE_INVALID with no context parameter and its
 * reference named in the text, under the batch's label -- the line's own
 * label left as it was, still to be answered by the line itself -- and
 * stops as any batch stopped before its end: charged by size, its tail
 * begun.  Once: with none open, nothing. */
static void test_foreign_line_fails_the_batch(void **state)
{
  (void)state;
  multiline_foreign_line(&cli);                    /* none open: nothing */
  assert_int_equal(failed.n, 0);
  assert_int_equal(con_batch_tail(&con), 0);
  open_batch("r7", "m7", 2);
  ircd_strncpy(cli_label(&cli), "p7", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  multiline_foreign_line(&cli);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "MULTILINE_INVALID");
  assert_string_equal(failed.context, "");
  assert_non_null(strstr(failed.desc, "r7"));
  assert_non_null(strstr(failed.desc, "not part of"));
  assert_string_equal(failed.label, "m7");
  assert_string_equal(cli_label(&cli), "p7");
  assert_int_equal(cli_label_responded(&cli), 0);
  assert_int_equal(n_acked, 0);
  assert_int_equal(links_freed, 2);
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_int_equal(ml_clock(), 1000 + 2);
  assert_int_equal(cli_since(&cli), 1000);
  assert_tail_live();
  multiline_foreign_line(&cli);
  assert_int_equal(failed.n, 1);
}

/* Every opening of a batch counts on the connection (con_batch_opened):
 * the parser tells the batch open after a BATCH line's handler from the
 * one open before it by this, whatever the references. */
static void test_open_counts_on_the_connection(void **state)
{
  (void)state;
  assert_int_equal(con_batch_opened(&con), 0);
  ml_batch_begin(&cli, "r8", "#c");
  assert_int_equal(con_batch_opened(&con), 1);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  ml_batch_begin(&cli, "r8", "#c");
  assert_int_equal(con_batch_opened(&con), 2);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
}

/* An opening's client-only tags are kept whole, up to the parser's limit:
 * cut inside a tag, the recipients' opening line could not be read. */
static void test_open_keeps_the_tags_whole(void **state)
{
  (void)state;
  memset(cli_client_tags(&cli), 'v', 4094);
  memcpy(cli_client_tags(&cli), "+x=", 3);
  cli_client_tags(&cli)[4094] = '\0';
  ml_batch_begin(&cli, "r8", "#c");
  assert_string_equal(con_ml_client_tags(&con), cli_client_tags(&cli));
  ml_batch_stopped(&cli, NULL, NULL, NULL);
}

/* An unlabeled batch: the FAIL is unlabeled, whatever the cut line's own
 * label; none open: nothing. */
static void test_fail_batch_unlabeled(void **state)
{
  (void)state;
  multiline_fail_batch(&cli);
  assert_int_equal(failed.n, 0);
  open_batch("r5", "", 1);
  ircd_strncpy(cli_label(&cli), "c5", sizeof(con.con_label));
  cli_label_responded(&cli) = 1;
  multiline_fail_batch(&cli);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "");
  assert_string_equal(cli_label(&cli), "c5");
  assert_int_equal(links_freed, 1);
}

/* What was read is charged once: the dead price on the connection's
 * meter clock (never past one window ahead); a second stop charges
 * nothing.  The ordinary clock is not touched. */
static void test_stopped_charges_once(void **state)
{
  (void)state;
  open_batch_priced("r6", "", 4, 7, 20);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  assert_int_equal(ml_clock(), 1000 + 7);
  assert_int_equal(cli_since(&cli), 1000);
  assert_int_equal(failed.n, 0);                   /* no code: no FAIL */
  ml_batch_stopped(&cli, NULL, NULL, NULL);        /* nothing open now */
  assert_int_equal(ml_clock(), 1000 + 7);
  assert_int_equal(cli_since(&cli), 1000);

  /* 7 + 40 is past the window: the clock stops at one window ahead; 33
   * of the 40 fit, and the unabsorbed share of its ordinary price, 80 x
   * 7 / 40 = 14, lands on the ordinary clock */
  open_batch_priced("r6b", "", 40, 40, 80);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  assert_int_equal(ml_clock(), 1000 + 40);
  assert_int_equal(cli_since(&cli), 1000 + 14);
}

/* Once the connection's clock is a full window ahead, a batch thrown away
 * puts its ordinary price on the ordinary clock: lagged like any
 * flooder.  The meter's clock stays where it is. */
static void test_stopped_past_the_window_charges_the_ordinary_clock(void **state)
{
  (void)state;
  /* one window of thrown-away input already: the batch's whole ordinary
   * price, through the ordinary charge of its command */
  con_batch_meter(&con).waste[BATCH_METER_MULTILINE] = 1000 + 40;
  con_batch_meter(&con).since[BATCH_METER_MULTILINE] = 1000 + 40;
  open_batch_priced("r7", "", 10, 10, 20);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  assert_int_equal(ml_clock(), 1000 + 40);
  assert_int_equal(cli_since(&cli), 1000 + 20);
  assert_int_equal(lag_charges, 1);
  assert_string_equal(lag_cmd, "PRIVMSG");
}

/* The meter at its top from DELIVERED batches, nothing thrown away: a
 * refused batch's size is absorbed whole (waste clock) -- an honest
 * client's refusal lands nothing on the ordinary clock. */
static void test_stopped_at_the_top_of_the_meter_is_not_lagged(void **state)
{
  (void)state;
  con_batch_meter(&con).since[BATCH_METER_MULTILINE] = 1000 + 40;
  open_batch_priced("r7h", "", 20, 20, 40);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  assert_int_equal(cli_since(&cli), 1000);
  assert_int_equal(lag_charges, 0);
  assert_int_equal(con_batch_meter(&con).waste[BATCH_METER_MULTILINE], 1000 + 20);
}

/* A batch that only partly fits under the window: the unabsorbed share of
 * its ordinary price, rounded up, lands on the ordinary clock -- one
 * second under the window does not let a whole batch through for free. */
static void test_stopped_partly_fitting_charges_its_share(void **state)
{
  (void)state;
  /* 39 of 40 thrown away: of a dead cost of 10, 1 fits, 9 do not: 20 x 9 / 10 =
   * 18 on the ordinary clock */
  con_batch_meter(&con).waste[BATCH_METER_MULTILINE] = 1000 + 39;
  con_batch_meter(&con).since[BATCH_METER_MULTILINE] = 1000 + 39;
  open_batch_priced("r7p", "", 10, 10, 20);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  assert_int_equal(ml_clock(), 1000 + 40);
  assert_int_equal(cli_since(&cli), 1000 + 18);
  /* rounded up: 38 thrown away, dead 3, cost 7 -- 1 of 3 unabsorbed: 7/3 -> 3 */
  cli_since(&cli) = 1000;
  con_batch_meter(&con).waste[BATCH_METER_MULTILINE] = 1000 + 38;
  open_batch_priced("r7q", "", 3, 3, 7);
  ml_batch_stopped(&cli, NULL, NULL, NULL);
  assert_int_equal(cli_since(&cli), 1000 + 3);
}

/* The timeout: FAIL BATCH TIMEOUT <ref> under the batch's label; it
 * stops (charged, its tail). */
static void test_timeout_stops_the_batch(void **state)
{
  (void)state;
  open_batch("r8", "m8", 2);
  con_ml_batch_start(&con) = 1000;
  CurrentTime = 1029;
  assert_int_equal(check_client_batch_timeout(&cli), 0);
  CurrentTime = 1030;
  assert_int_equal(check_client_batch_timeout(&cli), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "TIMEOUT");
  assert_string_equal(failed.context, "r8");
  assert_string_equal(failed.label, "m8");
  assert_string_equal(cli_label(&cli), "");
  assert_int_equal(ml_clock(), 1030 + 2);
  assert_tail_live();
}

/* draft/multiline: a member may carry only batch and
 * draft/multiline-concat.  One with another tag fails the batch: FAIL BATCH
 * MULTILINE_INVALID (no context; the description names the reference)
 * under the batch's label; the member's own label
 * is left unanswered (the parser ACKs it); the member is counted in what
 * is charged. */
static void test_member_with_another_tag_fails_the_batch(void **state)
{
  (void)state;
  open_batch_priced("r9", "m9", 0, 0, 0);
  cli_line_bytes(&cli) = 250;          /* dead price 250 / 120 = 2 */
  cli_line_cost(&cli) = 4;
  cli_line_other_tags(&cli) = 0;
  assert_int_equal(multiline_add_message(&cli, "#c", "one", 0, 0), 0);
  assert_int_equal(con_ml_msg_count(&con), 1);
  cli_line_other_tags(&cli) = 1;
  ircd_strncpy(cli_label(&cli), "x9", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  assert_int_equal(multiline_add_message(&cli, "#c", "two", 0, 0), -1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "MULTILINE_INVALID");
  assert_string_equal(failed.context, "");
  assert_non_null(strstr(failed.desc, "r9"));
  assert_string_equal(failed.label, "m9");
  assert_string_equal(cli_label(&cli), "x9");      /* the member's own */
  assert_int_equal(cli_label_responded(&cli), 0);  /* left to the ACK */
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_int_equal(links_freed, 1);
  assert_int_equal(ml_clock(), 1000 + 2 + 2);      /* both members, once */
  assert_tail_live();
  cli_line_other_tags(&cli) = 0;
  cli_label(&cli)[0] = '\0';
}

/* A member as sent (con_line_bytes, without its line ending) may be as
 * long as the largest member the parser hands over:
 * BATCH_METER_ML_MEMBER_MAX (609) less the 2 of CR LF -- a body of 512
 * bytes (what recv_clip() keeps; a PRIVMSG that long is accepted outside a
 * batch) with "@batch=<64-byte reference>;draft/multiline-concat " in
 * front: 607.  Such a member is collected; one
 * byte more fails the batch: FAIL BATCH MULTILINE_INVALID, no context
 * parameter (the description names the reference), under the batch's
 * label, nothing kept, its tail begun.  The tag rule checks keys only, so
 * this is what stops a member that repeats "batch" (or gives the concat
 * tag a long value) to carry kilobytes past the room
 * batch_meter_room_multiline() keeps for a batch. */
static void open_member_batch(void)
{
  cli_label(&cli)[0] = '\0';
  cli_line_bytes(&cli) = 40;
  ml_batch_begin(&cli, "rM", "#c");
  ircd_strncpy(con_ml_label(&con), "mM", sizeof(con.con_ml_label));
  cli_line_cost(&cli) = 0;
  cli_line_other_tags(&cli) = 0;
}

static void assert_member_too_long(void)
{
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "MULTILINE_INVALID");
  assert_string_equal(failed.context, "");          /* the draft's form */
  assert_non_null(strstr(failed.desc, "rM"));       /* named in the text */
  assert_non_null(strstr(failed.desc, "longer than a batch line can be"));
  assert_string_equal(failed.label, "mM");
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_null(con_ml_messages(&con));
  assert_tail_live();
}

static void client_ml_member_largest_legal_size(void **state)
{
  (void)state;
  open_member_batch();
  cli_line_bytes(&cli) = 607;   /* full tags + a 512-byte body: collected */
  assert_int_equal(multiline_add_message(&cli, "#c", "x", 1, 0), 0);
  assert_int_equal(con_ml_msg_count(&con), 1);
  assert_int_equal(failed.n, 0);
  cli_line_bytes(&cli) = 608;   /* one more */
  assert_int_equal(multiline_add_message(&cli, "#c", "x", 1, 0), -1);
  assert_member_too_long();
  assert_int_equal(links_freed, 1);
  assert_int_equal(BATCH_METER_ML_MEMBER_MAX, 609);
}

/* The parser passes a member repeating "batch" with cli_line_other_tags
 * 0, whatever its length up to the 4,095 bytes of tags, and counts the
 * whole line in cli_line_bytes: parse_line_cmocka,
 * client_member_tag_rule_checks_keys_only, pins both (this suite does not
 * run the parser).  Given those figures for a 923-byte line, the size
 * fails the batch here. */
static void client_ml_member_repeated_batch_tag(void **state)
{
  char line[4200];
  int n = 0, i;

  (void)state;
  n += snprintf(line + n, sizeof(line) - n, "@batch=rM");
  for (i = 0; i < 100; i++)                /* 923 bytes in all */
    n += snprintf(line + n, sizeof(line) - n, ";batch=rM");
  n += snprintf(line + n, sizeof(line) - n, " PRIVMSG #c :x");
  assert_true(n > BATCH_METER_ML_MEMBER_MAX - 2);
  open_member_batch();
  cli_line_bytes(&cli) = (unsigned int)n;
  assert_int_equal(multiline_add_message(&cli, "#c", "x", 0, 0), -1);
  assert_member_too_long();
  assert_int_equal(links_freed, 0);
}

static int dead(const char *tag, const char *cmd, const char *params);

/* An opening (ml_batch_begin()) with the longest reference
 * is_valid_batch_reftag() accepts (64 bytes), a target of CHANNELLEN bytes
 * and the longest label the parser keeps (63): all kept whole, so a member
 * tagged with that reference is the open batch's, collected -- not a dead
 * line -- and its target matches. */
static void client_ml_batch_longest_ref_and_target(void **state)
{
  char ref[65], target[CHANNELLEN + 1], label[64];

  (void)state;
  memset(ref, 'r', 64);
  ref[64] = '\0';
  target[0] = '#';
  memset(target + 1, 'c', CHANNELLEN - 1);
  target[CHANNELLEN] = '\0';
  memset(label, 'l', 63);                  /* the longest label kept */
  label[63] = '\0';
  ircd_strncpy(cli_label(&cli), label, sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  ml_batch_begin(&cli, ref, target);
  assert_string_equal(con_ml_batch_id(&con), ref);
  assert_string_equal(con_ml_target(&con), target);
  assert_string_equal(con_ml_label(&con), label);
  /* a member naming it: the open batch's own line, collected */
  cli_label(&cli)[0] = '\0';
  assert_int_equal(dead(ref, "PRIVMSG", "#c :a"), 0);
  cli_line_bytes(&cli) = 100;
  cli_line_cost(&cli) = 0;
  cli_line_other_tags(&cli) = 0;
  assert_int_equal(multiline_add_message(&cli, target, "a", 0, 0), 0);
  assert_int_equal(failed.n, 0);
  assert_int_equal(con_ml_msg_count(&con), 1);
  multiline_free_connection(&con);
}

/** multiline_dead_line() for @a line ("@batch=<tag> <CMD> <params>" or
 * "<CMD> <params>"), split the way the parser hands it over. */
static int dead(const char *tag, const char *cmd, const char *params)
{
  ircd_strncpy(cli_msg_batch_tag(&cli), tag, sizeof(con.con_msg_batch_tag));
  return multiline_dead_line(&cli, cmd, params);
}

static void test_dead_line_rule(void **state)
{
  (void)state;
  /* no batch open: any tagged PRIVMSG/NOTICE is dead, untagged is not */
  assert_int_equal(dead("x", "PRIVMSG", "#c :a"), 1);
  assert_int_equal(dead("x", "NOTICE", "#c :a"), 1);
  assert_int_equal(dead("", "PRIVMSG", "#c :a"), 0);
  assert_int_equal(dead("x", "PING", ":a"), 0);       /* not the kind's */
  assert_int_equal(dead("", "BATCH", "-x"), 1);       /* nothing open */
  assert_int_equal(dead("", "BATCH", "+x draft/multiline #c"), 0);

  /* B1 open: its own lines and its own end are not dead */
  strcpy(con_ml_batch_id(&con), "B1");
  assert_int_equal(dead("B1", "PRIVMSG", "#c :a"), 0);
  assert_int_equal(dead("B2", "PRIVMSG", "#c :a"), 1);
  assert_int_equal(dead("b1", "PRIVMSG", "#c :a"), 1);  /* exact */
  assert_int_equal(dead("", "PRIVMSG", "#c :a"), 0);
  assert_int_equal(dead("", "BATCH", "-B1"), 0);
  assert_int_equal(dead("", "BATCH", "  -B1"), 0);
  assert_int_equal(dead("", "BATCH", ":-B1"), 0);
  assert_int_equal(dead("", "BATCH", "-B1 more"), 0);
  assert_int_equal(dead("", "BATCH", "-B12"), 1);
  assert_int_equal(dead("", "BATCH", "-B"), 1);
  assert_int_equal(dead("", "BATCH", "-B2"), 1);
  assert_int_equal(dead("", "BATCH", "-"), 1);
  assert_int_equal(dead("", "BATCH", NULL), 0);
  con_ml_batch_id(&con)[0] = '\0';

  /* not registered: not the rule's */
  cli_status(&cli) = STAT_UNKNOWN_USER;
  assert_int_equal(dead("x", "PRIVMSG", "#c :a"), 0);
  cli_status(&cli) = STAT_USER;
}

/* The metadata batch's references are its own (batch_end_of_other_kind()):
 * a PRIVMSG/NOTICE tagged with the open metadata batch's reference and that
 * batch's BATCH - are never multiline's dead lines.  The end of a metadata
 * batch that is no longer open is a dead BATCH - like any: multiline's
 * when there is no tail, the metadata batch's while its tail is live
 * (metadata_dead_line()); a PRIVMSG tagged with a dead metadata reference
 * is multiline's dead line. */
static void test_dead_line_rule_leaves_the_metadata_batch_its_lines(void **state)
{
  (void)state;
  strcpy(test_md_ref, "M1");
  assert_int_equal(dead("M1", "PRIVMSG", "#c :a"), 0);
  assert_int_equal(dead("M1", "NOTICE", "#c :a"), 0);
  assert_int_equal(dead("", "BATCH", "-M1"), 0);
  assert_int_equal(dead("", "BATCH", ":-M1"), 0);
  assert_int_equal(dead("M2", "PRIVMSG", "#c :a"), 1);
  assert_int_equal(dead("", "BATCH", "-M12"), 1);
  test_md_ref[0] = '\0';
  assert_int_equal(dead("M1", "PRIVMSG", "#c :a"), 1);
  assert_int_equal(dead("", "BATCH", "-M1"), 1);     /* no tail: multiline's */

  /* the metadata batch's tail is live: a dead BATCH - is its */
  con_dead_batch_set(&con, "D1");
  batch_tail_start(&con, BATCH_METER_METADATA);
  assert_int_equal(dead("", "BATCH", "-D1"), 0);
  assert_int_equal(dead("", "BATCH", "-D12"), 0);
  assert_int_equal(dead("D1", "PRIVMSG", "#c :a"), 1);
  strcpy(con_ml_batch_id(&con), "B1");
  assert_int_equal(dead("", "BATCH", "-B1"), 0);     /* the open one's end */
  con_ml_batch_id(&con)[0] = '\0';
  /* the tail ends with the timeout: multiline's again */
  CurrentTime += 30;
  assert_int_equal(dead("", "BATCH", "-D1"), 1);
  assert_int_equal(con_batch_tail(&con), 0);
  con_dead_batch_clear(&con);
}

/* Without draft/multiline (dropped): an ordinary client -- unless a tail
 * is live, which keeps the rule until CLIENT_BATCH_TIMEOUT (at least 1,
 * client_batch_timeout()) has passed. */
static void test_dead_rule_outlives_the_capability_while_the_tail_lives(void **state)
{
  (void)state;
  open_batch("rA", "", 1);
  multiline_cap_dropped(&cli, 0);
  CapClr(cli_active_own(&cli), CAP_DRAFT_MULTILINE);
  assert_int_equal(multiline_tail_live(&cli), 1);
  assert_int_equal(dead("rA", "PRIVMSG", "#c :a"), 1);
  assert_int_equal(dead("", "BATCH", "-rA"), 1);
  assert_int_equal(dead("", "PRIVMSG", "#c :a"), 0);
  CurrentTime = 1000 + 29;
  assert_int_equal(dead("rA", "PRIVMSG", "#c :a"), 1);
  CurrentTime = 1000 + 30;
  assert_int_equal(dead("rA", "PRIVMSG", "#c :a"), 0);
  assert_int_equal(con_batch_tail(&con), 0);          /* ended */
  assert_int_equal(multiline_tail_live(&cli), 0);
}

/* CLIENT_BATCH_TIMEOUT below 1 (0 and negatives) acts as 1
 * (client_batch_timeout(), CLIENT_BATCH_TIMEOUT_MIN): no setting means
 * "never".  With 0 an open batch is failed TIMEOUT once 1 s has passed and
 * not before, and a tail is live at 0 s and over at 1 s; 2 is 2, 30 is 30. */
static void test_batch_timeout_floor(void **state)
{
  static const int setting[] = { 0, -5, 1, 2, 30 };
  static const int acts[] =    { 1,  1, 1, 2, 30 };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(setting) / sizeof(setting[0]); i++) {
    time_t t0 = 1000 + 100 * (time_t)i, stop;

    test_timeout = setting[i];
    memset(&failed, 0, sizeof(failed));
    open_batch("rT", "", 1);
    con_ml_batch_start(&con) = t0;
    CurrentTime = t0 + acts[i] - 1;
    assert_int_equal(check_client_batch_timeout(&cli), 0);
    assert_int_equal(failed.n, 0);
    stop = CurrentTime = t0 + acts[i];
    assert_int_equal(check_client_batch_timeout(&cli), 1);
    assert_string_equal(failed.code, "TIMEOUT");
    assert_string_equal(con_ml_batch_id(&con), "");
    /* its tail: live for the same seconds */
    assert_int_equal(con_batch_tail_at(&con), stop);
    CurrentTime = stop + acts[i] - 1;
    assert_int_equal(multiline_tail_live(&cli), 1);
    CurrentTime = stop + acts[i];
    assert_int_equal(multiline_tail_live(&cli), 0);
    assert_int_equal(con_batch_tail(&con), 0);
    assert_int_equal(client_batch_timeout(), acts[i]);
  }
}

/* Arming the batch's label for its answer when the BATCH - line carries a
 * label of its own: that label is ACKed first (it has no other answer),
 * then the batch's is armed.  No label of its own: armed directly. */
static void test_label_arm_acks_the_end_line_label_first(void **state)
{
  int armed;

  (void)state;
  open_batch("rL", "A1", 1);
  ircd_strncpy(cli_label(&cli), "B1", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  armed = ml_label_arm(&cli);
  assert_int_equal(armed, 1);
  assert_int_equal(n_acked, 1);
  assert_string_equal(acked[0], "B1");
  assert_string_equal(cli_label(&cli), "A1");
  assert_int_equal(cli_label_responded(&cli), 0);
  ml_label_disarm(&cli, armed);

  /* no label of its own */
  armed = ml_label_arm(&cli);
  assert_int_equal(armed, 1);
  assert_int_equal(n_acked, 1);
  assert_string_equal(cli_label(&cli), "A1");
  ml_label_disarm(&cli, armed);

  /* no batch label: nothing armed, the line's own label left alone */
  con_ml_label(&con)[0] = '\0';
  ircd_strncpy(cli_label(&cli), "B2", sizeof(con.con_label));
  assert_int_equal(ml_label_arm(&cli), 0);
  assert_int_equal(n_acked, 1);
  assert_string_equal(cli_label(&cli), "B2");
  multiline_free_connection(&con);
}

/* A reference of @a n characters 'a' (n < 128). */
static const char *ref_of(int n)
{
  static char buf[128];

  memset(buf, 'a', n);
  buf[n] = '\0';
  return buf;
}

/* A reference matches [a-zA-Z0-9_:-]{1,64} and does not start with ':'. */
static void test_reftag_valid(void **state)
{
  (void)state;
  assert_false(is_valid_batch_reftag(NULL));
  assert_false(is_valid_batch_reftag(""));
  assert_false(is_valid_batch_reftag(":x"));
  assert_false(is_valid_batch_reftag(":"));
  assert_true(is_valid_batch_reftag("x:y"));
  assert_true(is_valid_batch_reftag("x:"));
  assert_true(is_valid_batch_reftag("A-z_09"));
  assert_false(is_valid_batch_reftag("a b"));
  assert_false(is_valid_batch_reftag("a.b"));
  assert_true(is_valid_batch_reftag(ref_of(64)));
  assert_false(is_valid_batch_reftag(ref_of(65)));
}

/* Echoed whole when it can be one middle parameter, else "*". */
static void test_echo_param(void **state)
{
  char ref64[65], ref65[66];

  (void)state;
  strcpy(ref64, ref_of(64));
  strcpy(ref65, ref_of(65));
  assert_string_equal(batch_echo_param(NULL, BATCH_REFTAG_MAX), "*");
  assert_string_equal(batch_echo_param("", BATCH_REFTAG_MAX), "*");
  assert_string_equal(batch_echo_param(":x", BATCH_REFTAG_MAX), "*");
  assert_string_equal(batch_echo_param("x:y", BATCH_REFTAG_MAX), "x:y");
  assert_string_equal(batch_echo_param("bad!ref", BATCH_REFTAG_MAX), "bad!ref");
  assert_string_equal(batch_echo_param(ref64, BATCH_REFTAG_MAX), ref64);
  assert_string_equal(batch_echo_param(ref65, BATCH_REFTAG_MAX), "*");
  /* a type */
  assert_string_equal(batch_echo_param("draft/authtoken", BATCH_TYPE_ECHO_MAX),
                      "draft/authtoken");
  assert_string_equal(batch_echo_param("a b", BATCH_TYPE_ECHO_MAX), "*");
  assert_string_equal(batch_echo_param(":t", BATCH_TYPE_ECHO_MAX), "*");
  assert_string_equal(batch_echo_param(ref64, BATCH_TYPE_ECHO_MAX), ref64);
  assert_string_equal(batch_echo_param(ref65, BATCH_TYPE_ECHO_MAX), "*");
  /* every valid reference is echoed whole */
  assert_true(is_valid_batch_reftag(ref64));
  assert_string_equal(batch_echo_param(ref64, BATCH_REFTAG_MAX), ref64);
}

/* Only printable ASCII (0x21-0x7e) is echoed: a control byte, DEL, or any
 * byte from 0x80 (valid UTF-8 included) gives "*"; the two ends of the
 * range are echoed. */
static void test_echo_param_printable_ascii(void **state)
{
  (void)state;
  assert_string_equal(batch_echo_param("a\x01" "b", BATCH_REFTAG_MAX), "*");
  assert_string_equal(batch_echo_param("a\x7f", BATCH_REFTAG_MAX), "*");
  assert_string_equal(batch_echo_param("caf\xc3\xa9", BATCH_TYPE_ECHO_MAX), "*");
  assert_string_equal(batch_echo_param("\xff", BATCH_REFTAG_MAX), "*");
  assert_string_equal(batch_echo_param("a\tb", BATCH_TYPE_ECHO_MAX), "*");
  assert_string_equal(batch_echo_param("!", BATCH_REFTAG_MAX), "!");
  assert_string_equal(batch_echo_param("~", BATCH_REFTAG_MAX), "~");
}

/* is_valid_batch_reftag()'s class is inside printable ASCII: no byte
 * outside 0x21-0x7e makes a one-character reference valid, so every valid
 * reference is echoed whole. */
static void test_reftag_class_is_printable_ascii(void **state)
{
  int c;
  char one[3] = { 'a', 0, 0 };

  (void)state;
  for (c = 1; c < 256; c++) {
    if (c >= 0x21 && c <= 0x7e)
      continue;
    one[1] = (char)c;
    assert_false(is_valid_batch_reftag(one));
  }
  assert_false(is_valid_batch_reftag("r\xc3\xa9"));
}


/* A batch that ends at its BATCH - without being delivered starts no tail:
 * its BATCH - has been read, so no line of it can still arrive.  An empty
 * batch (its label ACKed) and one of blank lines only (FAIL BATCH
 * MULTILINE_INVALID under its label, charged by size) end in
 * ml_batch_close_empty(); a refusal by a send check or by the meter, and a
 * batch over max-lines once split, end the same way
 * (ml_batch_closed_unsent()). */
static void test_close_time_end_starts_no_tail(void **state)
{
  int armed = -1;

  (void)state;
  /* empty */
  open_batch_priced("rE", "mE", 0, 0, 0);
  assert_int_equal(ml_batch_close_empty(&cli, &armed), 1);
  assert_int_equal(n_acked, 1);
  assert_string_equal(acked[0], "mE");
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_int_equal(con_batch_tail(&con), 0);

  /* blank lines only */
  ml_batch_begin(&cli, "rB", "#c");
  ircd_strncpy(con_ml_label(&con), "mB", sizeof(con.con_ml_label));
  {
    int i;

    for (i = 0; i < 2; i++) {
      struct SLink *lp = calloc(1, sizeof(*lp));

      assert_non_null(lp);
      lp->value.cp = calloc(1, 2);           /* no concat flag, no text */
      assert_non_null(lp->value.cp);
      lp->next = con_ml_messages(&con);
      con_ml_messages(&con) = lp;
      con_ml_msg_count(&con)++;
    }
  }
  con_ml_dead_cost(&con) = 2;
  con_ml_cost(&con) = 4;
  assert_int_equal(ml_batch_close_empty(&cli, &armed), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "MULTILINE_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "mB");
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_int_equal(links_freed, 2);
  assert_int_equal(ml_clock(), 1000 + 2);          /* by size */
  assert_int_equal(con_batch_tail(&con), 0);
  cli_label(&cli)[0] = '\0';
  cli_label_responded(&cli) = 0;

  /* a batch with text goes on, its label armed for its answer */
  open_batch("rC", "mC", 1);
  assert_int_equal(ml_batch_close_empty(&cli, &armed), 0);
  assert_int_equal(armed, 1);
  assert_string_equal(cli_label(&cli), "mC");
  assert_string_equal(con_ml_batch_id(&con), "rC");
  ml_label_disarm(&cli, armed);

  /* the other ends at the close */
  ml_batch_closed_unsent(&cli);
  assert_string_equal(con_ml_batch_id(&con), "");
  assert_int_equal(con_batch_tail(&con), 0);
}

/* A multiline opening with no target ("BATCH +<ref> draft/multiline") is
 * answered 461 and counted against BATCH_RATE_LIMIT when its reference is
 * valid (its type is known), as every opening is; its tail begins, as at
 * every refused opening: its members may still arrive.  A metadata opening
 * with no target: counted, FAIL BATCH METADATA_BATCH_INVALID. */
static void test_opening_without_target_is_counted(void **state)
{
  (void)state;
  batch_open_no_target(&cli, "r1", "draft/multiline", 0);
  assert_int_equal(replied, 1);
  assert_int_equal(replied_num, ERR_NEEDMOREPARAMS);
  assert_int_equal(con_batch_count(&con), 1);
  assert_tail_live();
  /* no reference, or an invalid one: not counted, still a tail */
  con_batch_tail(&con) = 0;
  batch_open_no_target(&cli, "", "draft/multiline", 0);
  batch_open_no_target(&cli, "bad!", "draft/multiline", 0);
  assert_int_equal(con_batch_count(&con), 1);
  assert_int_equal(replied, 3);
  assert_tail_live();
  /* the limit reached: still answered 461, the count stays at the limit */
  test_rate_limit = 1;
  batch_open_no_target(&cli, "r2", "draft/multiline", 0);
  assert_int_equal(con_batch_count(&con), 1);
  assert_int_equal(replied, 4);
  /* another type: 461, not counted, no tail */
  test_rate_limit = 5;
  con_batch_tail(&con) = 0;
  batch_open_no_target(&cli, "r3", "chathistory", 0);
  assert_int_equal(con_batch_count(&con), 1);
  assert_int_equal(con_batch_tail(&con), 0);
  /* a metadata batch: counted, refused as a batch */
  batch_open_no_target(&cli, "m1", METADATA_BATCH_TYPE, 1);
  assert_int_equal(con_batch_count(&con), 2);
  assert_string_equal(md_calls, "fail METADATA_BATCH_INVALID m1");
  assert_int_equal(replied, 5);
}

/** A connection that may open a metadata batch: the capability, a
 * metadata capability and batch in use.  @a prereg: inside the
 * before-connect window (a SASL login, before CAP END). */
static void md_in_use(int prereg)
{
  CapSet(cli_active_own(&cli), CAP_EVILNET_METADATA_BATCH);
  CapSet(cli_active_own(&cli), CAP_DRAFT_METADATA2);
  CapSet(cli_active_own(&cli), CAP_BATCH);
  *cli_active(&cli) = *cli_active_own(&cli);
  if (prereg) {
    cli_status(&cli) = STAT_UNKNOWN_USER;
    SetFlag(&cli, FLAG_SASLCOMPLETE);
    ircd_strncpy(cli_saslaccount(&cli), "acct", sizeof(cli_saslaccount(&cli)));
  }
}

/* The opening of a metadata batch refused for an invalid reference starts
 * the metadata tail, as every other refused opening of one does: the
 * lines behind it are dead lines and keep the room.  Its reference is the
 * dead one.  A client that may not open one now (the capability out of
 * use) gets the dead reference only. */
static void test_md_opening_bad_reference_starts_the_tail(void **state)
{
  static char *parv[] = { "", "+bad!", "evilnet.github.io/metadata-batch",
                          "*", NULL };

  (void)state;
  assert_int_equal(batch_reftag_refused(&cli, "bad!", 1), 1);
  assert_string_equal(failed.code, "INVALID_REFTAG");
  assert_string_equal(con_dead_batch_id(&con), "bad!");
  assert_int_equal(con_batch_tail(&con), 0);         /* may not open one */

  md_in_use(0);
  con_dead_batch_clear(&con);
  assert_int_equal(batch_reftag_refused(&cli, "bad?", 1), 1);
  assert_string_equal(con_dead_batch_id(&con), "bad?");
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  /* not a metadata opening: neither */
  con_batch_tail(&con) = 0;
  con_dead_batch_clear(&con);
  assert_int_equal(batch_reftag_refused(&cli, "bad.", 0), 1);
  assert_string_equal(con_dead_batch_id(&con), "");
  assert_int_equal(con_batch_tail(&con), 0);

  /* before registration, inside the window (mr_batch()) */
  md_in_use(1);
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(mr_batch(&cli, &cli, 4, parv), 0);
  assert_string_equal(failed.code, "INVALID_REFTAG");
  assert_string_equal(con_dead_batch_id(&con), "bad!");
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  assert_string_equal(md_calls, "");
}

/* Before registration, an opening refused for its target (anything but
 * "*") fails the open metadata batch first, as it does after registration
 * (metadata_batch_open()): one client batch per connection, and the new
 * opening is the client's next step.  A target of "*" opens the batch
 * (metadata_batch_open() replaces an open one itself). */
static void test_prereg_target_refusal_fails_the_open_batch(void **state)
{
  static char *bad[] = { "", "+r2", "evilnet.github.io/metadata-batch",
                         "nick", NULL };
  static char *good[] = { "", "+r3", "evilnet.github.io/metadata-batch",
                          "*", NULL };

  (void)state;
  md_in_use(1);
  assert_int_equal(mr_batch(&cli, &cli, 4, bad), 0);
  assert_string_equal(md_calls, "replaced,fail METADATA_BATCH_INVALID r2");
  assert_int_equal(con_batch_count(&con), 1);      /* counted */
  md_calls[0] = '\0';
  assert_int_equal(mr_batch(&cli, &cli, 4, good), 0);
  assert_string_equal(md_calls, "open");
}


/* A PRIVMSG or NOTICE tagged with the connection's dead client batch
 * reference is dropped (MsgInDeadBatch(): m_privmsg(), mo_privmsg(),
 * m_notice(), mo_notice()) -- unless it names the open multiline batch,
 * whose member it is. */
static void test_msg_in_dead_batch(void **state)
{
  (void)state;
  ircd_strncpy(cli_msg_batch_tag(&cli), "d1", sizeof(con.con_msg_batch_tag));
  assert_false(MsgInDeadBatch(&cli));              /* no dead reference */
  con_dead_batch_set(&con, "d1");
  assert_true(MsgInDeadBatch(&cli));
  strcpy(con_ml_batch_id(&con), "d1");             /* the open batch's */
  assert_false(MsgInDeadBatch(&cli));
  con_ml_batch_id(&con)[0] = '\0';
  ircd_strncpy(cli_msg_batch_tag(&cli), "d2", sizeof(con.con_msg_batch_tag));
  assert_false(MsgInDeadBatch(&cli));              /* another reference */
  cli_msg_batch_tag(&cli)[0] = '\0';
  assert_false(MsgInDeadBatch(&cli));              /* untagged */
  con_dead_batch_clear(&con);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(test_cap_dropped_fails_under_the_batch_label, setup),
    cmocka_unit_test_setup(test_cap_dropped_labels_inert, setup),
    cmocka_unit_test_setup(test_discard_batch_charges_without_a_word, setup),
    cmocka_unit_test_setup(test_free_connection_frees_the_lines, setup),
    cmocka_unit_test_setup(test_fail_batch_answers_the_batch_label, setup),
    cmocka_unit_test_setup(test_fail_batch_unlabeled, setup),
    cmocka_unit_test_setup(test_foreign_line_fails_the_batch, setup),
    cmocka_unit_test_setup(test_open_counts_on_the_connection, setup),
    cmocka_unit_test_setup(test_open_keeps_the_tags_whole, setup),
    cmocka_unit_test_setup(test_stopped_charges_once, setup),
    cmocka_unit_test_setup(test_stopped_past_the_window_charges_the_ordinary_clock, setup),
    cmocka_unit_test_setup(test_stopped_partly_fitting_charges_its_share, setup),
    cmocka_unit_test_setup(test_stopped_at_the_top_of_the_meter_is_not_lagged, setup),
    cmocka_unit_test_setup(test_batch_timeout_floor, setup),
    cmocka_unit_test_setup(test_label_arm_acks_the_end_line_label_first, setup),
    cmocka_unit_test_setup(test_timeout_stops_the_batch, setup),
    cmocka_unit_test_setup(test_member_with_another_tag_fails_the_batch, setup),
    cmocka_unit_test_setup(client_ml_member_largest_legal_size, setup),
    cmocka_unit_test_setup(client_ml_member_repeated_batch_tag, setup),
    cmocka_unit_test_setup(client_ml_batch_longest_ref_and_target, setup),
    cmocka_unit_test_setup(test_dead_line_rule, setup),
    cmocka_unit_test_setup(test_dead_line_rule_leaves_the_metadata_batch_its_lines, setup),
    cmocka_unit_test_setup(test_dead_rule_outlives_the_capability_while_the_tail_lives, setup),
    cmocka_unit_test_setup(test_close_time_end_starts_no_tail, setup),
    cmocka_unit_test_setup(test_opening_without_target_is_counted, setup),
    cmocka_unit_test_setup(test_md_opening_bad_reference_starts_the_tail, setup),
    cmocka_unit_test_setup(test_prereg_target_refusal_fails_the_open_batch, setup),
    cmocka_unit_test_setup(test_msg_in_dead_batch, setup),
    cmocka_unit_test(test_reftag_valid),
    cmocka_unit_test(test_echo_param),
    cmocka_unit_test(test_echo_param_printable_ascii),
    cmocka_unit_test(test_reftag_class_is_printable_ascii),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
