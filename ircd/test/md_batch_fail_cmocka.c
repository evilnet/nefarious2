/*
 * md_batch_fail_cmocka.c - what becomes of a client metadata batch
 * (evilnet.github.io/metadata-batch, docs/specs/metadata-batch.md) that
 * is not applied: the failures as a whole, the limits, the timeout and a
 * discard.
 *
 *  - a line over max-lines or max-bytes fails the batch before anything
 *    of the line is copied: FAIL BATCH METADATA_BATCH_MAX_LINES <limit> /
 *    METADATA_BATCH_MAX_BYTES <limit>, under the label of the batch's
 *    BATCH + line, the held lines freed, the reference dead;
 *  - a member naming anything but the client itself ("*", its nick now,
 *    or the nick the batch was opened on: not a channel, another client,
 *    or a former nick the batch was not opened on), a member
 *    of the other kind than the batch's first (SETs, or SUBs and UNSUBs)
 *    and a line that is not SET/SUB/UNSUB fail it the same way
 *    (INVALID_TARGET, INVALID); so does a member carrying a tag other than
 *    batch (a label, a +tag, any other, draft/multiline-concat too), its
 *    own label left for the parser's ACK, and a member longer than one
 *    can be (BATCH_METER_MD_MEMBER_LINE);
 *  - an opening on a target that is not "*" or the own nick -- a channel
 *    included -- is refused, its reference dead, the metadata tail begun;
 *    the meter never refuses an opening (it judges the batch at its
 *    close);
 *  - every member given to the batch adds its price alone (con_line_cost)
 *    and its dead price to the batch's before it is judged;
 *  - the meter at the close (md_batch_admit()), before the batch is
 *    detached: admitted -> charged to the connection's clock and the
 *    account's, the batch still open for the replay; refused -> FAIL BATCH
 *    METADATA_BATCH_COOLDOWN <wait> under the BATCH + label, none of it
 *    run, the account's clock untouched, the connection's charged by size
 *    first and the wait naming that charge; the window 0 admits all;
 *  - a batch that stops (md_batch_stopped()) is charged its dead price
 *    once, on the connection's metadata meter; past a window's worth of
 *    thrown-away input its ordinary price goes on the ordinary clock;
 *  - the batch timeout (CLIENT_BATCH_TIMEOUT, read through
 *    client_batch_timeout(): below 1 it acts as 1, never "no timeout")
 *    fails it with TIMEOUT <ref>;
 *  - a discard where there is no socket (a hold, a revived ghost) frees
 *    it, sends nothing, charges it by size, begins no tail and keeps no
 *    dead reference; a replacement and a dropped capability stop it with
 *    FAIL BATCH METADATA_BATCH_INVALID; the Connection freed with a batch
 *    open frees it;
 *  - the dead-line rule (metadata_dead_line());
 *  - a batch taken before registration (metadata_batch_open()'s prereg)
 *    holds SUB and UNSUB; a SET in it fails it METADATA_BATCH_INVALID with
 *    nothing held; its answer is named by the nick once NICK set one,
 *    registered or not, "*" before;
 *  - a bouncer revive's move of the batch state
 *    (metadata_batch_state_move()): the dead reference, the opening
 *    count and minute and the tail only; nothing for one client given
 *    twice or a client that is not local;
 *  - before registration nothing of a stopped batch goes on the ordinary
 *    fake-lag clock, as for a dead line (parse_client()).
 *
 * This includes the real m_metadata.c, compiled with -ffunction-sections
 * and linked with --gc-sections, so the program keeps the batch functions
 * under test and what they call (with the pure metadata_batch.c); the
 * ircd around them is stubbed here.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

/* Frees counted: ircd_alloc.h's DoFree() is a macro over free(), so it
 * is replaced before m_metadata.c is read (the header's guard keeps it). */
#include "ircd_alloc.h"
static int allocs, frees;
static void counted_free(void *p)
{
  frees++;
  free(p);
}
#undef DoFree
#define DoFree(x, file, line) do { counted_free(x); (x) = 0; } while (0)

/* client_batch_timeout() and CLIENT_BATCH_TIMEOUT_MIN, stubbed below. */
#include "m_batch.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#include "../m_metadata.c"
#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* The ircd around m_metadata.c's batch functions                      */
/* ------------------------------------------------------------------ */

time_t CurrentTime;
struct Client me;
int log_inassert;

static int test_max_lines = 3;
static int test_max_bytes = 200;
static int timeout_setting = 30;

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_METADATA_BATCH_MAX_LINES: return test_max_lines;
  case FEAT_METADATA_BATCH_MAX_BYTES: return test_max_bytes;
  default:                            return 0;
  }
}

/* m_batch.c's meter settings and account (batch_meter.h, m_batch.h): the
 * window and clamp the test sets, the account it names ("" none). */
static int test_window = 40;
static char test_account[ACCOUNTLEN + 1];
int batch_meter_window(enum BatchMeterKind kind)
{
  return kind == BATCH_METER_METADATA ? test_window : 0;
}
int batch_meter_clamp_for(struct Client *cptr, enum BatchMeterKind kind)
{
  (void)cptr; (void)kind;
  return test_window;
}
const char *batch_meter_account(struct Client *cptr)
{
  (void)cptr;
  return test_account[0] ? test_account : NULL;
}
/* random.c: the meter's table seed. */
unsigned int ircrandom(void)
{
  return 12345;
}

/* m_batch.c's tails, as it keeps them (con_batch_tail). */
void batch_tail_start(struct Connection *c, enum BatchMeterKind kind)
{
  con_batch_tail(c) = 1 + kind;
  con_batch_tail_lines(c) = 0;
  con_batch_tail_at(c) = CurrentTime;
}
int metadata_tail_live(struct Client *cptr)
{
  return con_batch_tail(cli_connect(cptr)) == 1 + BATCH_METER_METADATA;
}
int multiline_tail_live(struct Client *cptr)
{
  return con_batch_tail(cli_connect(cptr)) == 1 + BATCH_METER_MULTILINE;
}

/* class.c: the default fake lag factor. */
int get_lag_factor(struct Client *cptr)
{
  (void)cptr;
  return 120;
}

/* fakelag.c: what reaches the ordinary clock, noted and charged whole. */
static int lag_charges, lag_charged;
static char lag_cmd[16];
int fakelag_charge_client(struct Client *cptr, const char *cmd, int lag)
{
  (void)cptr;
  lag_charges++;
  lag_charged += lag;
  snprintf(lag_cmd, sizeof(lag_cmd), "%s", cmd);
  return lag;
}

/* m_batch.c's client_batch_timeout(): CLIENT_BATCH_TIMEOUT, a setting
 * below CLIENT_BATCH_TIMEOUT_MIN acting as it (the floor itself is
 * ml_discard_cmocka's, on the real function).  m_metadata.c reads the
 * setting only through it: the feature_int() above answers 0 for
 * FEAT_CLIENT_BATCH_TIMEOUT, so a direct read would not see the setting
 * test_timeout() sets. */
int client_batch_timeout(void)
{
  return timeout_setting < CLIENT_BATCH_TIMEOUT_MIN ? CLIENT_BATCH_TIMEOUT_MIN
                                                    : timeout_setting;
}

/* ircd_alloc.c: counted, so a case sees whether a line was copied. */
void *DoMalloc(size_t len, const char *type, const char *file, int line)
{
  (void)type; (void)file; (void)line;
  allocs++;
  return malloc(len);
}
void *DoMallocZero(size_t len, const char *type, const char *file, int line)
{
  (void)type; (void)file; (void)line;
  allocs++;
  return calloc(1, len);
}
/* send.c's send_fail(): what went out, and the label it went under. */
static struct {
  int n;
  char code[64];
  char context[256];
  char label[64];
} failed;
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  (void)description;
  assert_string_equal(command, "BATCH");
  failed.n++;
  snprintf(failed.code, sizeof(failed.code), "%s", code);
  snprintf(failed.context, sizeof(failed.context), "%s", context ? context : "");
  snprintf(failed.label, sizeof(failed.label), "%s",
           cli_label(to)[0] && !cli_label_responded(to) ? cli_label(to) : "");
}

static int acked;
void send_labeled_ack(struct Client *to)
{
  if (cli_label(to)[0] && !cli_label_responded(to)) {
    acked++;
    cli_label_responded(to) = 1;
  }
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

/* ------------------------------------------------------------------ */

static struct Client cli;
static struct Connection con;
/* What the parser leaves for the member a take() hands over: its size as
 * received and its price alone (con_line_bytes, con_line_cost). */
static unsigned int test_line_bytes;
static int test_line_cost;

static int setup(void **state)
{
  (void)state;
  memset(&cli, 0, sizeof(cli));
  memset(&con, 0, sizeof(con));
  cli.cli_connect = &con;
  con.con_client = &cli;
  cli_status(&cli) = STAT_USER;
  ircd_strncpy(cli_name(&cli), "nick", sizeof(cli_name(&cli)));
  CurrentTime = 1000;
  test_max_lines = 3;
  test_max_bytes = 200;
  timeout_setting = 30;
  test_window = 40;
  test_account[0] = '\0';
  test_line_bytes = 24;           /* a dead price of 1 a member */
  test_line_cost = 2;             /* and an ordinary price of 2 */
  batch_meter_test_reset();
  allocs = frees = acked = 0;
  lag_charges = lag_charged = 0;
  lag_cmd[0] = '\0';
  memset(&failed, 0, sizeof(failed));
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  metadata_batch_free_connection(&con);
  return 0;
}

/** Open batch @a ref on @a target, under @a label ("" none). */
static int open_batch(const char *ref, const char *target, const char *label)
{
  int r;

  ircd_strncpy(cli_label(&cli), label, sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  r = metadata_batch_open(&cli, ref, target, 0);
  cli_label(&cli)[0] = '\0';
  cli_label_responded(&cli) = 0;
  return r;
}

/** Open batch @a ref on "*" before registration (mr_batch(): marked
 * subscriptions only), from a connection still registering. */
static int open_prereg(const char *ref)
{
  cli_status(&cli) = STAT_UNKNOWN_USER;
  return metadata_batch_open(&cli, ref, "*", 1);
}

/** One line "METADATA <a1> <a2> ..." tagged with @a ref, as m_metadata()
 * hands it to metadata_batch_take(). */
static int take(const char *ref, int parc, ...)
{
  char *parv[8];
  va_list ap;
  int i;

  assert_true(parc < 8);
  parv[0] = (char *)"nick";
  va_start(ap, parc);
  for (i = 1; i < parc; i++)
    parv[i] = va_arg(ap, char *);
  va_end(ap);
  parv[parc] = NULL;
  ircd_strncpy(cli_msg_batch_tag(&cli), ref, sizeof(con.con_msg_batch_tag));
  cli_line_bytes(&cli) = test_line_bytes;
  cli_line_cost(&cli) = test_line_cost;
  return metadata_batch_take(&cli, parc, parv);
}

/** The connection's metadata meter clock and its waste clock. */
static time_t md_clock(void)
{
  return con_batch_meter(&con).since[BATCH_METER_METADATA];
}
static time_t md_waste(void)
{
  return con_batch_meter(&con).waste[BATCH_METER_METADATA];
}

/* Over max-lines: refused before the line is copied, under the batch's
 * label; held lines freed; the reference dead; no cooldown, no lag. */
static void test_max_lines_before_copy(void **state)
{
  int a;

  (void)state;
  assert_int_equal(open_batch("r1", "*", "L1"), 1);
  assert_int_equal(take("r1", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(take("r1", 5, "*", "SET", "k2", "v"), 1);
  assert_int_equal(take("r1", 5, "*", "SET", "k3", "v"), 1);
  assert_int_equal(failed.n, 0);
  a = allocs;
  ircd_strncpy(cli_label(&cli), "", sizeof(con.con_label));
  assert_int_equal(take("r1", 5, "*", "SET", "k4", "v"), 1);
  assert_int_equal(allocs, a);                      /* nothing copied */
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_MAX_LINES");
  assert_string_equal(failed.context, "3");
  assert_string_equal(failed.label, "L1");          /* the batch's label */
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);                  /* all of it freed */
  assert_string_equal(cli_dead_batch_id(&cli), "r1");
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  assert_int_equal(md_clock(), 1000 + 4);           /* 4 members, 1 s each */
  assert_int_equal(cli_since(&cli), 0);
  assert_int_equal(lag_charges, 0);
  /* a line after: not the batch's (no open one) -- the parser drops it
   * as a dead line */
  assert_int_equal(take("r1", 5, "*", "SET", "k5", "v"), 0);
  assert_int_equal(metadata_dead_line(&cli, "METADATA", "* SET k5 v"), 1);
}

/* Over max-bytes: refused before the line is copied. */
static void test_max_bytes_before_copy(void **state)
{
  char big[200];
  int a;

  (void)state;
  memset(big, 'x', sizeof(big) - 1);
  big[sizeof(big) - 1] = '\0';
  test_max_lines = 100;
  assert_int_equal(open_batch("r2", "*", ""), 1);
  assert_int_equal(take("r2", 5, "*", "SET", "k1", "v"), 1);
  a = allocs;
  assert_int_equal(take("r2", 5, "*", "SET", "k2", big), 1);
  assert_int_equal(allocs, a);
  assert_string_equal(failed.code, "METADATA_BATCH_MAX_BYTES");
  assert_string_equal(failed.context, "200");
  assert_string_equal(failed.label, "");
  assert_int_equal(allocs, frees);
  assert_string_equal(cli_dead_batch_id(&cli), "r2");
}

/* Lines the batch may not hold fail it. */
static void test_lines_that_do_not_belong(void **state)
{
  (void)state;
  assert_int_equal(open_batch("r3", "*", ""), 1);
  assert_int_equal(take("r3", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(take("r3", 5, "#c", "SET", "k2", "v"), 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID_TARGET");
  assert_string_equal(failed.context, "* #c");
  assert_int_equal(allocs, frees);

  /* another client's nick: not the client itself either */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("r4", "*", ""), 1);
  assert_string_equal(cli_dead_batch_id(&cli), "");   /* a fresh open clears it */
  assert_int_equal(con_batch_tail(&con), 0);          /* and the tail */
  assert_int_equal(take("r4", 4, "other", "SUB", "k"), 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID_TARGET");
  assert_string_equal(failed.context, "* other");

  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("r5", "nick", ""), 1);
  assert_int_equal(take("r5", 3, "*", "CLEAR"), 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.context, "");
  assert_int_equal(allocs, frees);

  /* a line with another reference is not the batch's */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("r6", "*", ""), 1);
  assert_int_equal(take("r7", 3, "*", "CLEAR"), 0);
  assert_int_equal(failed.n, 0);
  assert_non_null(cli_md_batch(&cli));
}

/* An opening refused for its target: the FAIL under the BATCH + line's
 * own label, its reference dead, the metadata tail begun.  No refusal for
 * rate: a meter in debt does not refuse an opening. */
static void test_open_refused(void **state)
{
  (void)state;
  assert_int_equal(open_batch("o1", "other", "L2"), 0);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.label, "L2");          /* the BATCH + line's own */
  assert_string_equal(cli_dead_batch_id(&cli), "o1");
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  assert_null(cli_md_batch(&cli));

  /* a full meter: the opening is taken all the same */
  con_batch_meter(&con).since[BATCH_METER_METADATA] = CurrentTime + 40;
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("o0", "*", ""), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(con_batch_tail(&con), 0);        /* an opening ends the tail */
  metadata_batch_discard(&cli);                     /* o0 goes, quietly */
  memset(&con_batch_meter(&con), 0, sizeof(con_batch_meter(&con)));

  {
    static const char *bad[] = { "other", "bad,target", "#a b", "*bob",
                                 "#chan", "&local", NULL };
    char chan[CHANNELLEN + 1];
    int i;

    for (i = 0; bad[i]; i++) {
      memset(&failed, 0, sizeof(failed));
      assert_int_equal(open_batch("o2", bad[i], ""), 0);
      assert_int_equal(failed.n, 1);
      assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
      assert_null(cli_md_batch(&cli));
    }
    /* a channel name of any length, the longest valid one included: a
     * metadata batch holds the client's own metadata only */
    chan[0] = '#';
    memset(chan + 1, 'a', CHANNELLEN - 1);
    chan[CHANNELLEN] = '\0';
    memset(&failed, 0, sizeof(failed));
    assert_int_equal(open_batch("o4", chan, "L4"), 0);
    assert_int_equal(failed.n, 1);
    assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
    assert_string_equal(failed.label, "L4");        /* the BATCH + line's own */
    assert_string_equal(cli_dead_batch_id(&cli), "o4");
    assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
    assert_null(cli_md_batch(&cli));
    /* its members are dead lines: not the batch's, the parser drops them */
    assert_int_equal(take("o4", 5, chan, "SET", "k1", "v"), 0);
    assert_int_equal(metadata_dead_line(&cli, "METADATA", "#aaa SET k1 v"), 1);
  }
  /* each opening below replaces the one before it: FAIL BATCH
   * METADATA_BATCH_INVALID for the replaced batch */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("o5", "*", ""), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(open_batch("o6", "NICK", ""), 1);   /* the own nick, any case */
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_int_equal(open_batch("o7", "nick", ""), 1);
  assert_int_equal(failed.n, 2);
  assert_int_equal(allocs - frees, 2);               /* the open one: itself and its target */
}

/* The batch timeout: FAIL BATCH TIMEOUT <ref> under the batch's label,
 * with the label of whatever line went last put back. */
static void test_timeout(void **state)
{
  (void)state;
  assert_int_equal(open_batch("t1", "*", "L3"), 1);
  assert_int_equal(take("t1", 5, "*", "SET", "k", "v"), 1);
  CurrentTime += 29;
  assert_int_equal(metadata_batch_check_timeout(&cli), 0);
  ircd_strncpy(cli_label(&cli), "old", sizeof(con.con_label));
  cli_label_responded(&cli) = 1;
  CurrentTime += 1;
  assert_int_equal(metadata_batch_check_timeout(&cli), 1);
  assert_string_equal(failed.code, "TIMEOUT");
  assert_string_equal(failed.context, "t1");
  assert_string_equal(failed.label, "L3");
  assert_string_equal(cli_label(&cli), "old");
  assert_int_equal(cli_label_responded(&cli), 1);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_string_equal(cli_dead_batch_id(&cli), "t1");
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  assert_int_equal(md_clock(), 1030 + 1);           /* its one member, by size */
  assert_int_equal(metadata_batch_check_timeout(&cli), 0);   /* none open */

  /* CLIENT_BATCH_TIMEOUT 0 is not "no timeout": it acts as 1 second
   * (client_batch_timeout()) -- open at 0 s, failed TIMEOUT at 1 s. */
  timeout_setting = 0;
  assert_int_equal(open_batch("t2", "*", ""), 1);
  assert_int_equal(metadata_batch_check_timeout(&cli), 0);
  assert_non_null(cli_md_batch(&cli));
  CurrentTime += 1;
  assert_int_equal(metadata_batch_check_timeout(&cli), 1);
  assert_string_equal(failed.code, "TIMEOUT");
  assert_string_equal(failed.context, "t2");
  assert_null(cli_md_batch(&cli));
}

/* A discard where there is no socket to tell (a hold, a revived ghost):
 * freed, nothing sent, charged by size (the Connection lives on), no tail,
 * no dead reference kept -- whatever one was held before. */
static void test_discard(void **state)
{
  (void)state;
  assert_int_equal(open_batch("d1", "*", "L4"), 1);
  assert_int_equal(take("d1", 5, "*", "SET", "k", "v"), 1);
  assert_int_equal(take("d1", 5, "*", "SET", "k", "v"), 1);
  con_dead_batch_set(&con, "old");
  metadata_batch_discard(&cli);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_int_equal(failed.n, 0);
  assert_int_equal(acked, 0);
  assert_string_equal(cli_dead_batch_id(&cli), "");
  assert_int_equal(md_clock(), 1000 + 2);
  assert_int_equal(con_batch_tail(&con), 0);
  con_dead_batch_set(&con, "old2");
  metadata_batch_discard(&cli);                     /* none open: the slot */
  assert_string_equal(cli_dead_batch_id(&cli), "");
  assert_int_equal(md_clock(), 1000 + 2);           /* nothing more */
  /* a tail live when the socket went: ended, with its companions, for the
   * next socket on that Connection (either kind's) */
  batch_tail_start(&con, BATCH_METER_METADATA);
  con_batch_tail_lines(&con) = 3;
  metadata_batch_discard(&cli);
  assert_int_equal(con_batch_tail(&con), 0);
  assert_int_equal(con_batch_tail_lines(&con), 0);
  assert_int_equal((int)con_batch_tail_at(&con), 0);
  batch_tail_start(&con, BATCH_METER_MULTILINE);
  metadata_batch_discard(&cli);
  assert_int_equal(con_batch_tail(&con), 0);

  /* the Connection freed with a batch open: nothing charged */
  assert_int_equal(open_batch("d2", "*", ""), 1);
  assert_int_equal(take("d2", 5, "*", "SET", "k", "v"), 1);
  metadata_batch_free_connection(&con);
  assert_null(con_md_batch(&con));
  assert_int_equal(allocs, frees);
  assert_int_equal(failed.n, 0);
  assert_int_equal(md_clock(), 1000 + 2);
}

/* The capability dropped with a batch open (metadata_cap_dropped()):
 * FAIL BATCH METADATA_BATCH_INVALID, no context, the reference in the
 * description, under the batch's label while labels stay in use (else
 * unlabeled); the CAP line's own label put back; charged by size; its
 * tail begun.  None open: nothing. */
static void test_cap_dropped(void **state)
{
  (void)state;
  metadata_cap_dropped(&cli, 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(open_batch("c1", "*", "L5"), 1);
  assert_int_equal(take("c1", 5, "*", "SET", "k", "v"), 1);
  ircd_strncpy(cli_label(&cli), "cap", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  metadata_cap_dropped(&cli, 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "L5");
  assert_string_equal(cli_label(&cli), "cap");
  assert_int_equal(cli_label_responded(&cli), 0);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(md_clock(), 1000 + 1);
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  assert_string_equal(cli_dead_batch_id(&cli), "c1");

  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("c2", "*", "L6"), 1);
  metadata_cap_dropped(&cli, 0);                    /* labels inert too */
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.label, "");
}

/* A line that is not part of the open batch (parse_client() decides which)
 * fails it as parse.c asks: FAIL BATCH METADATA_BATCH_INVALID, no context
 * parameter, under the BATCH + line's label, the line's own label left for
 * the line; nothing of it applied, charged by size, its tail begun.  Once:
 * with none open, nothing. */
static void test_foreign_line_fails_once(void **state)
{
  (void)state;
  assert_int_equal(open_batch("f1", "*", "L7"), 1);
  assert_int_equal(take("f1", 5, "*", "SET", "k", "v"), 1);
  ircd_strncpy(cli_label(&cli), "ping", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  metadata_batch_fail(&cli, NULL, "METADATA_BATCH_INVALID", NULL,
                      "Invalid metadata batch");
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "L7");
  assert_string_equal(cli_label(&cli), "ping");
  assert_int_equal(cli_label_responded(&cli), 0);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_int_equal(md_clock(), 1000 + 1);
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  metadata_batch_fail(&cli, NULL, "METADATA_BATCH_INVALID", NULL,
                      "Invalid metadata batch");
  assert_int_equal(failed.n, 1);
}

/* Every opening of a batch counts on the connection (con_batch_opened); a
 * refused one does not.  The parser tells the batch open after a BATCH
 * line's handler from the one open before it by this. */
static void test_open_counts_on_the_connection(void **state)
{
  (void)state;
  assert_int_equal(con_batch_opened(&con), 0);
  assert_int_equal(open_batch("n1", "*", ""), 1);
  assert_int_equal(con_batch_opened(&con), 1);
  assert_int_equal(open_batch("n1", "*", ""), 1);   /* replaced, same reference */
  assert_int_equal(con_batch_opened(&con), 2);
  assert_int_equal(open_batch("n2", "other", ""), 0);
  assert_int_equal(con_batch_opened(&con), 2);
}

/* A batch keeps the limits in effect when it was opened: lowering
 * METADATA_BATCH_MAX_LINES / MAX_BYTES while it is open does not refuse
 * its later lines; the next batch opened is held to the new ones. */
static void test_limits_kept_from_open(void **state)
{
  (void)state;
  test_max_lines = 100;
  test_max_bytes = 32768;
  assert_int_equal(open_batch("l1", "*", ""), 1);
  assert_int_equal(take("l1", 5, "*", "SET", "k1", "v"), 1);
  test_max_lines = 2;
  test_max_bytes = 20;
  assert_int_equal(take("l1", 5, "*", "SET", "k2", "v"), 1);
  assert_int_equal(take("l1", 5, "*", "SET", "k3", "v"), 1);
  assert_int_equal(take("l1", 5, "*", "SET", "k4", "v"), 1);
  assert_int_equal(failed.n, 0);
  assert_non_null(cli_md_batch(&cli));
  assert_int_equal(cli_md_batch(&cli)->line_count, 4);

  /* the next batch (it replaces l1: FAIL BATCH METADATA_BATCH_INVALID):
   * the limits now in effect */
  test_max_bytes = 100;
  assert_int_equal(open_batch("l2", "*", ""), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(take("l2", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(take("l2", 5, "*", "SET", "k2", "v"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(take("l2", 5, "*", "SET", "k3", "v"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_MAX_LINES");
  assert_string_equal(failed.context, "2");
  assert_null(cli_md_batch(&cli));
}

/* A batch on the client's own nickname names the connection: every line
 * it holds names "*", whatever spelling of the client it was written with
 * -- "*", its nick now, or the nick the batch was opened on, even after a
 * rename -- so no replay can reach whoever holds an old nickname at the
 * close.  Anyone else still fails the batch. */
static void test_self_target_held_as_star(void **state)
{
  struct MdBatchLine *l;
  int n = 0;

  (void)state;
  test_max_lines = 100;
  assert_int_equal(open_batch("n1", "nick", ""), 1);
  assert_int_equal(take("n1", 5, "nick", "SET", "k1", "v"), 1);
  assert_int_equal(take("n1", 5, "*", "SET", "k2", "v"), 1);
  ircd_strncpy(cli_name(&cli), "newnick", sizeof(cli_name(&cli)));
  assert_int_equal(take("n1", 5, "nick", "SET", "k3", "v"), 1);     /* the batch's target */
  assert_int_equal(take("n1", 5, "NEWNICK", "SET", "k4", "v"), 1);  /* the client now */
  assert_int_equal(take("n1", 5, "*", "SET", "k5", "v"), 1);
  assert_int_equal(failed.n, 0);
  for (l = cli_md_batch(&cli)->lines; l; l = l->next, n++)
    assert_string_equal(l->parv[1], "*");
  assert_int_equal(n, 5);

  /* another client's nick is not the client: the batch fails */
  assert_int_equal(take("n1", 5, "other", "SET", "k6", "v"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID_TARGET");
  assert_string_equal(failed.context, "nick other");
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  memset(&failed, 0, sizeof(failed));

  /* a batch opened on "*": a former nick is not its target -- the batch
   * fails (it names neither "*", the batch's target, nor the client now) */
  assert_int_equal(open_batch("n3", "*", ""), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(take("n3", 5, "newnick", "SET", "k1", "v"), 1);
  ircd_strncpy(cli_name(&cli), "third", sizeof(cli_name(&cli)));
  assert_int_equal(take("n3", 5, "newnick", "SET", "k2", "v"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID_TARGET");
  assert_string_equal(failed.context, "* newnick");
  assert_null(cli_md_batch(&cli));
}

/* The first member fixes the batch's kind: SETs, or subscriptions (SUB
 * and UNSUB, one kind).  A member of the other kind fails the batch at
 * that member, FAIL BATCH METADATA_BATCH_INVALID with no context, under
 * the batch's label; nothing of it is held or applied (members run only
 * at the close), everything read for it is charged by size, its
 * reference is dead and its tail begun. */
static void test_member_of_other_kind_fails_batch(void **state)
{
  int a;

  (void)state;
  test_max_lines = 100;
  /* a SUB in a batch of SETs */
  assert_int_equal(open_batch("k1", "*", "LK"), 1);
  assert_int_equal(take("k1", 5, "*", "SET", "a", "1"), 1);
  assert_int_equal(take("k1", 5, "*", "SET", "b", "2"), 1);
  assert_int_equal(failed.n, 0);
  a = allocs;
  assert_int_equal(take("k1", 4, "*", "SUB", "c"), 1);
  assert_int_equal(allocs, a);                      /* nothing copied */
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "LK");          /* the batch's label */
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);                  /* the SETs went with it */
  assert_string_equal(cli_dead_batch_id(&cli), "k1");
  assert_int_equal(con_batch_tail(&con), 1 + BATCH_METER_METADATA);
  assert_int_equal(md_clock(), 1000 + 3);           /* 3 members, by size */
  assert_int_equal(lag_charges, 0);

  /* an UNSUB in a batch of SETs */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("k2", "nick", ""), 1);
  assert_int_equal(take("k2", 5, "nick", "SET", "a", "1"), 1);
  assert_int_equal(take("k2", 4, "*", "UNSUB", "a"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_null(cli_md_batch(&cli));

  /* a SET in a batch of subscriptions: SUB and UNSUB are one kind */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("k3", "*", ""), 1);
  assert_int_equal(take("k3", 4, "*", "UNSUB", "a"), 1);
  assert_int_equal(take("k3", 5, "*", "SUB", "a", "b"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(cli_md_batch(&cli)->line_count, 2);
  assert_int_equal(take("k3", 5, "*", "SET", "a", "1"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);

  /* the next batch fixes its own kind */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("k4", "*", ""), 1);
  assert_int_equal(take("k4", 4, "*", "SUB", "a"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(cli_md_batch(&cli)->lines->kind, MD_BL_SUB);
}

/* The capabilities that put evilnet.github.io/metadata-batch in use
 * (MetadataBatchInUse()). */
static void caps_in_use(void)
{
  FlagSet(cli_active_own(&cli), CAP_EVILNET_METADATA_BATCH);
  FlagSet(cli_active_own(&cli), CAP_DRAFT_METADATA2);
  FlagSet(cli_active_own(&cli), CAP_BATCH);
  *cli_active(&cli) = *cli_active_own(&cli);
}

/* Every member given to the batch adds its price alone and its dead price
 * before it is judged -- the member that fails the batch included. */
static void test_members_priced_before_validation(void **state)
{
  (void)state;
  test_max_lines = 2;
  assert_int_equal(open_batch("m1", "*", ""), 1);
  test_line_bytes = 250;                            /* dead price 2 */
  test_line_cost = 4;
  assert_int_equal(take("m1", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(cli_md_batch(&cli)->cost, 4);
  assert_int_equal(cli_md_batch(&cli)->dead_cost, 2);
  test_line_bytes = 10;                             /* dead price at least 1 */
  test_line_cost = 2;
  assert_int_equal(take("m1", 3, "*", "CLEAR"), 1); /* fails it: counted first */
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_int_equal(md_clock(), 1000 + 3);           /* 2 + 1, by size */
  assert_int_equal(lag_charges, 0);
}

/* A member carrying a tag other than batch fails the batch at that
 * member, METADATA_BATCH_INVALID under the batch's label: the parser's
 * flag (a label, a +tag, an unknown tag), and draft/multiline-concat
 * (which the flag leaves out).  The member's own label is not marked
 * answered: the parser's ACK answers it.  Nothing is held. */
static void test_member_with_other_tag_fails_batch(void **state)
{
  (void)state;
  test_max_lines = 100;
  assert_int_equal(open_batch("g1", "*", "LB"), 1);
  assert_int_equal(take("g1", 5, "*", "SET", "k1", "v"), 1);
  ircd_strncpy(cli_label(&cli), "member", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  cli_line_other_tags(&cli) = 1;
  assert_int_equal(take("g1", 5, "*", "SET", "k2", "v"), 1);
  cli_line_other_tags(&cli) = 0;
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "LB");          /* the batch's */
  assert_string_equal(cli_label(&cli), "member");   /* put back */
  assert_int_equal(cli_label_responded(&cli), 0);   /* for the ACK */
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_int_equal(md_clock(), 1000 + 2);           /* both members, by size */

  /* draft/multiline-concat on a metadata member */
  memset(&failed, 0, sizeof(failed));
  cli_label(&cli)[0] = '\0';
  assert_int_equal(open_batch("g2", "*", ""), 1);
  cli_line_concat_tag(&cli) = 1;
  assert_int_equal(take("g2", 5, "*", "SET", "k1", "v"), 1);
  cli_line_concat_tag(&cli) = 0;
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_null(cli_md_batch(&cli));

  /* a member with batch alone is held */
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("g3", "*", ""), 1);
  assert_int_equal(take("g3", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(cli_md_batch(&cli)->line_count, 1);
}

/* No member is longer than one can be (BATCH_METER_MD_MEMBER_LINE, 584
 * bytes as the parser counts them: "@batch=<64-byte reference> " and a
 * 512-byte body): one byte more fails the batch at that member,
 * METADATA_BATCH_INVALID with no context parameter, under the batch's
 * label, after the member is priced (both members charged by size); a
 * member of exactly that size is held.  The tag rule checks keys only, so
 * a member repeating "batch" passes it at any size: this is what bounds
 * it. */
static void test_member_longer_than_a_member_fails_batch(void **state)
{
  (void)state;
  test_max_lines = 100;
  test_max_bytes = 32768;
  assert_int_equal(open_batch("w1", "*", "LB"), 1);
  test_line_bytes = 584;                            /* dead price 4 */
  assert_int_equal(take("w1", 4, "*", "SUB", "k1"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(cli_md_batch(&cli)->line_count, 1);
  test_line_bytes = 585;                            /* dead price 4 */
  assert_int_equal(take("w1", 4, "*", "SUB", "k2"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_string_equal(failed.context, "");
  assert_string_equal(failed.label, "LB");          /* the batch's */
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_int_equal(md_clock(), 1000 + 8);           /* both members, by size */
  assert_int_equal(lag_charges, 0);
}

/* The meter at the close, before the batch is detached: admitted, the
 * batch stays open (the replay comes next) and its price is charged to the
 * connection's clock and the account's. */
static void test_admission_before_detach(void **state)
{
  (void)state;
  test_max_lines = 100;
  strcpy(test_account, "acct");
  assert_int_equal(open_batch("a1", "*", ""), 1);
  assert_int_equal(take("a1", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(take("a1", 5, "*", "SET", "k2", "v"), 1);   /* cost 4 */
  assert_int_equal(md_batch_admit(&cli, cli_md_batch(&cli)), 0);
  assert_non_null(cli_md_batch(&cli));              /* not detached */
  assert_int_equal(failed.n, 0);
  assert_int_equal(md_clock(), 1000 + 4);
  /* the account's clock too: a second connection of the account, with a
   * clock of its own that is empty, is judged against it */
  {
    struct BatchMeterClocks other;

    memset(&other, 0, sizeof(other));
    assert_int_equal(batch_meter_wait(&other, "acct", BATCH_METER_METADATA,
                                      37, 40, 40, CurrentTime), 1);
  }
  assert_int_equal(lag_charges, 0);
  assert_int_equal(cli_since(&cli), 0);
}

/* Refused at the close: FAIL BATCH METADATA_BATCH_COOLDOWN <wait> under
 * the BATCH + label (the closing line's own put back), none of its members
 * run, the batch freed and its reference dead, no tail begun (its BATCH -
 * has been read).  The
 * account's clock is not charged; the connection's is charged by size
 * first, and the wait names the debt as it stands after that charge.  No
 * ordinary fake lag. */
static void test_refused_at_close(void **state)
{
  int wait;

  (void)state;
  test_max_lines = 100;
  strcpy(test_account, "acct");
  /* the account owes 30 of its 40 (another device's batch) */
  {
    struct BatchMeterClocks other;

    memset(&other, 0, sizeof(other));
    batch_meter_charge(&other, "acct", BATCH_METER_METADATA, 30, 40, 40,
                       CurrentTime);
  }
  assert_int_equal(open_batch("x1", "*", "LX"), 1);
  test_line_cost = 6;
  test_line_bytes = 250;                            /* dead price 2 */
  assert_int_equal(take("x1", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(take("x1", 5, "*", "SET", "k2", "v"), 1);   /* cost 12 */
  ircd_strncpy(cli_label(&cli), "close", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;
  wait = md_batch_admit(&cli, cli_md_batch(&cli));
  /* debt 30 (the account's; the connection's is 4 after its dead charge),
   * cost 12 within 40: 30 + 12 - 40 = 2 */
  assert_int_equal(wait, 2);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_COOLDOWN");
  assert_string_equal(failed.context, "2");
  assert_string_equal(failed.label, "LX");
  assert_string_equal(cli_label(&cli), "close");    /* the parser ACKs it */
  assert_int_equal(cli_label_responded(&cli), 0);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_string_equal(cli_dead_batch_id(&cli), "x1");
  /* no tail: its BATCH - has been read, no line of it can still arrive */
  assert_int_equal(con_batch_tail(&con), 0);
  assert_int_equal(md_clock(), 1000 + 4);           /* by size, once */
  assert_int_equal(lag_charges, 0);
  assert_int_equal(cli_since(&cli), 0);
  /* the account's clock was not charged: 30 still */
  {
    struct BatchMeterClocks other;

    memset(&other, 0, sizeof(other));
    assert_int_equal(batch_meter_wait(&other, "acct", BATCH_METER_METADATA,
                                      10, 40, 40, CurrentTime), 0);
    assert_int_equal(batch_meter_wait(&other, "acct", BATCH_METER_METADATA,
                                      11, 40, 40, CurrentTime), 1);
  }
  /* the same batch after the wait fits */
  CurrentTime += wait;
  assert_int_equal(batch_meter_wait(&cli_batch_meter(&cli), "acct",
                                    BATCH_METER_METADATA, 12, 40, 40,
                                    CurrentTime), 0);

  /* the connection's own debt counts as well, with no account */
  test_account[0] = '\0';
  memset(&failed, 0, sizeof(failed));
  con_batch_meter(&con).since[BATCH_METER_METADATA] = CurrentTime + 35;
  assert_int_equal(open_batch("x2", "*", ""), 1);
  test_line_bytes = 24;
  assert_int_equal(take("x2", 5, "*", "SET", "k1", "v"), 1);   /* cost 6 */
  assert_int_equal(md_batch_admit(&cli, cli_md_batch(&cli)), 2);  /* 36 + 6 - 40 */
  assert_string_equal(failed.context, "2");
}

/* The window 0: the meter off -- every batch admitted, nothing charged;
 * a batch that stops puts its ordinary price on the ordinary clock. */
static void test_window_zero(void **state)
{
  (void)state;
  test_max_lines = 100;
  test_window = 0;
  con_batch_meter(&con).since[BATCH_METER_METADATA] = CurrentTime + 1000;
  assert_int_equal(open_batch("z1", "*", ""), 1);
  assert_int_equal(take("z1", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(md_batch_admit(&cli, cli_md_batch(&cli)), 0);
  assert_non_null(cli_md_batch(&cli));
  assert_int_equal(md_clock(), CurrentTime + 1000);   /* untouched */
  metadata_batch_fail(&cli, NULL, "METADATA_BATCH_INVALID", NULL, "x");
  assert_int_equal(lag_charges, 1);
  assert_int_equal(lag_charged, 2);
  assert_string_equal(lag_cmd, "METADATA");
}

/* A stopped batch is charged its dead price once, on the connection's
 * metadata meter (its clock and its waste clock); a second stop charges
 * nothing.  Once a window's worth of thrown-away input is behind the
 * connection, the share not absorbed goes on the ordinary clock at the
 * ordinary price: cost x unabsorbed / dead, rounded up. */
static void test_stopped_charges_dead_cost_once(void **state)
{
  int i;

  (void)state;
  test_max_lines = 100;
  assert_int_equal(open_batch("s1", "*", ""), 1);
  for (i = 0; i < 3; i++)
    assert_int_equal(take("s1", 5, "*", "SET", "k", "v"), 1);
  md_batch_stopped(&cli, NULL, "METADATA_BATCH_INVALID", "x");
  assert_int_equal(md_clock(), 1000 + 3);
  assert_int_equal(md_waste(), 1000 + 3);
  assert_int_equal(lag_charges, 0);
  md_batch_stopped(&cli, NULL, "METADATA_BATCH_INVALID", "x");   /* none open */
  assert_int_equal(md_clock(), 1000 + 3);
  assert_int_equal(failed.n, 1);

  /* the waste clock a full window ahead: nothing absorbed, the whole
   * ordinary price on the ordinary clock */
  con_batch_meter(&con).waste[BATCH_METER_METADATA] = CurrentTime + 40;
  assert_int_equal(open_batch("s2", "*", ""), 1);
  for (i = 0; i < 3; i++)
    assert_int_equal(take("s2", 5, "*", "SET", "k", "v"), 1);   /* cost 6, dead 3 */
  md_batch_stopped(&cli, NULL, "METADATA_BATCH_INVALID", "x");
  assert_int_equal(lag_charges, 1);
  assert_int_equal(lag_charged, 6);
  assert_string_equal(lag_cmd, "METADATA");
  assert_int_equal(cli_since(&cli), 6);

  /* one second of room: 2 of 3 not absorbed, 6 x 2 / 3 = 4 */
  lag_charges = lag_charged = 0;
  con_batch_meter(&con).waste[BATCH_METER_METADATA] = CurrentTime + 39;
  assert_int_equal(open_batch("s3", "*", ""), 1);
  for (i = 0; i < 3; i++)
    assert_int_equal(take("s3", 5, "*", "SET", "k", "v"), 1);
  md_batch_stopped(&cli, NULL, "METADATA_BATCH_INVALID", "x");
  assert_int_equal(lag_charged, 4);
}

/* The dead-line rule (metadata_dead_line()): for a client using the
 * metadata batch, a METADATA line tagged with anything but the open
 * batch's reference, and a BATCH - naming neither open batch (when
 * multiline's rule does not hold for it, or its metadata tail is live).
 * Registered or not.  Without the capability, only while its tail is live. */
static void test_dead_line_rule(void **state)
{
  (void)state;
  caps_in_use();
  test_max_lines = 100;
#define DEAD(tag, cmd, params) \
  (ircd_strncpy(cli_msg_batch_tag(&cli), (tag), sizeof(con.con_msg_batch_tag)), \
   metadata_dead_line(&cli, (cmd), (params)))
  assert_int_equal(DEAD("r1", "METADATA", "* SET k v"), 1);   /* none open */
  assert_int_equal(DEAD("", "METADATA", "* SET k v"), 0);     /* untagged */
  assert_int_equal(DEAD("r1", "PRIVMSG", "#c :x"), 0);        /* not METADATA */
  assert_int_equal(DEAD("", "BATCH", "-r1"), 1);
  assert_int_equal(DEAD("", "BATCH", ":-r1"), 1);
  assert_int_equal(DEAD("", "BATCH", "+r1 x *"), 0);
  assert_int_equal(DEAD("", "BATCH", NULL), 0);
  assert_int_equal(open_batch("B1", "*", ""), 1);
  assert_int_equal(DEAD("B1", "METADATA", "* SET k v"), 0);   /* its own */
  assert_int_equal(DEAD("b1", "METADATA", "* SET k v"), 1);   /* exact */
  assert_int_equal(DEAD("B2", "METADATA", "* SET k v"), 1);
  assert_int_equal(DEAD("", "BATCH", "-B1"), 0);              /* its own end */
  assert_int_equal(DEAD("", "BATCH", "-B1 more"), 0);
  assert_int_equal(DEAD("", "BATCH", "-B12"), 1);
  /* an open multiline batch's end is not a dead line */
  strcpy(cli_ml_batch_id(&cli), "ML1");
  assert_int_equal(DEAD("", "BATCH", "-ML1"), 0);
  cli_ml_batch_id(&cli)[0] = '\0';
  /* draft/multiline in use, no tail: a dead BATCH - is multiline's */
  FlagSet(cli_active_own(&cli), CAP_DRAFT_MULTILINE);
  assert_int_equal(DEAD("", "BATCH", "-B12"), 0);
  assert_int_equal(DEAD("B2", "METADATA", "* SET k v"), 1);   /* still ours */
  /* ... unless the metadata tail is live */
  batch_tail_start(&con, BATCH_METER_METADATA);
  assert_int_equal(DEAD("", "BATCH", "-B12"), 1);
  FlagClr(cli_active_own(&cli), CAP_DRAFT_MULTILINE);
  /* the capability dropped: the rule holds while the tail is live */
  FlagClr(cli_active_own(&cli), CAP_EVILNET_METADATA_BATCH);
  *cli_active(&cli) = *cli_active_own(&cli);
  assert_int_equal(DEAD("B2", "METADATA", "* SET k v"), 1);
  con_batch_tail(&con) = 0;
  assert_int_equal(DEAD("B2", "METADATA", "* SET k v"), 0);
  assert_int_equal(DEAD("", "BATCH", "-B12"), 0);
  /* before registration too */
  caps_in_use();
  cli_status(&cli) = STAT_UNKNOWN_USER;
  assert_int_equal(DEAD("B2", "METADATA", "* SUB k"), 1);
  cli_status(&cli) = STAT_USER;
  cli_msg_batch_tag(&cli)[0] = '\0';
#undef DEAD
}

/* metadata_batch_state_move() (a bouncer revive gives the held client the
 * reviving connection's batch state): the destination gets the source's
 * dead reference, the opening count with its minute and its tail (the
 * kind, the dead lines seen, when it began) -- and nothing of the meter (its clocks are the account's and each connection's own).
 * Its guards make it a no-op for one client given twice and for a client
 * that is not local (another server's client, or a second Client on a
 * Connection that is not its own). */
static void test_state_move(void **state)
{
  static struct Client to, alias, link, remote;
  static struct Connection tcon, lcon;

  (void)state;
  memset(&to, 0, sizeof(to));
  memset(&tcon, 0, sizeof(tcon));
  memset(&alias, 0, sizeof(alias));
  memset(&link, 0, sizeof(link));
  memset(&remote, 0, sizeof(remote));
  memset(&lcon, 0, sizeof(lcon));

  /* The source (the reviving connection): a dead reference, an opening
   * count, a meter debt, a live tail. */
  con_dead_batch_set(&con, "mv1");
  con_batch_minute(&con) = 960;
  con_batch_count(&con) = 4;
  con_batch_meter(&con).since[BATCH_METER_METADATA] = 1030;
  CurrentTime = 990;
  batch_tail_start(&con, BATCH_METER_METADATA);
  con_batch_tail_lines(&con) = 2;
  CurrentTime = 1000;

  /* The destination (the held client): state of its own. */
  to.cli_connect = &tcon;
  tcon.con_client = &to;
  cli_status(&to) = STAT_USER;
  con_dead_batch_set(&tcon, "old");
  con_batch_minute(&tcon) = 500;
  con_batch_count(&tcon) = 9;
  con_batch_meter(&tcon).since[BATCH_METER_METADATA] = 1007;

  /* One client given twice, and not local: nothing changes. */
  metadata_batch_state_move(&cli, &cli);
  assert_string_equal(cli_dead_batch_id(&cli), "mv1");
  alias.cli_connect = &con;
  link.cli_connect = &lcon;
  lcon.con_client = &link;
  remote.cli_connect = &lcon;
  metadata_batch_state_move(&to, &alias);
  metadata_batch_state_move(&alias, &cli);
  metadata_batch_state_move(&to, &remote);
  metadata_batch_state_move(&remote, &cli);
  metadata_batch_state_move(&to, NULL);
  metadata_batch_state_move(NULL, &cli);
  assert_string_equal(tcon.con_dead_batch_id, "old");
  assert_int_equal((int)con_batch_minute(&tcon), 500);
  assert_int_equal(con_batch_count(&tcon), 9);
  assert_string_equal(lcon.con_dead_batch_id, "");
  assert_int_equal(con_batch_count(&lcon), 0);

  assert_int_equal(con_batch_tail(&tcon), 0);

  /* The move. */
  con_batch_tail(&tcon) = 1 + BATCH_METER_MULTILINE;   /* the ghost's own */
  metadata_batch_state_move(&to, &cli);
  assert_string_equal(tcon.con_dead_batch_id, "mv1");
  assert_int_equal((int)con_batch_minute(&tcon), 960);
  assert_int_equal(con_batch_count(&tcon), 4);
  /* the tail is the device's: the reviving connection's, its three fields */
  assert_int_equal(con_batch_tail(&tcon), 1 + BATCH_METER_METADATA);
  assert_int_equal(con_batch_tail_lines(&tcon), 2);
  assert_int_equal((int)con_batch_tail_at(&tcon), 990);
  /* the meter's clocks stay where they are */
  assert_int_equal((int)con_batch_meter(&tcon).since[BATCH_METER_METADATA], 1007);
  assert_int_equal((int)con_batch_meter(&con).since[BATCH_METER_METADATA], 1030);

  /* a 64-byte reference is moved whole */
  {
    char ref64[65];

    memset(ref64, 'r', 64);
    ref64[64] = '\0';
    con_dead_batch_set(&con, ref64);
    assert_string_equal(con_dead_batch_id(&con), ref64);
    metadata_batch_state_move(&to, &cli);
    assert_string_equal(tcon.con_dead_batch_id, ref64);
  }
}

/* A batch taken before registration holds SUB and UNSUB only: a SET in
 * it fails the whole batch METADATA_BATCH_INVALID, the SUB held before it
 * freed with it -- nothing held, the reference dead. */
static void test_prereg_batch_fails_on_set(void **state)
{
  (void)state;
  test_max_lines = 100;
  assert_int_equal(open_prereg("q1"), 1);
  assert_non_null(cli_md_batch(&cli));
  assert_int_equal(cli_md_batch(&cli)->prereg, 1);
  assert_int_equal(take("q1", 4, "*", "SUB", "k1"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(cli_md_batch(&cli)->line_count, 1);
  assert_int_equal(take("q1", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);                  /* the SUB went with it */
  assert_string_equal(cli_dead_batch_id(&cli), "q1");
  /* before registration: priced at the default lag factor, 120 */
  assert_int_equal(md_clock(), 1000 + 2);

  /* the same SET in a batch opened after registration is held */
  memset(&failed, 0, sizeof(failed));
  cli_status(&cli) = STAT_USER;
  assert_int_equal(open_batch("q2", "*", ""), 1);
  assert_int_equal(cli_md_batch(&cli)->prereg, 0);
  assert_int_equal(take("q2", 5, "*", "SET", "k1", "v"), 1);
  assert_int_equal(failed.n, 0);
  assert_int_equal(cli_md_batch(&cli)->line_count, 1);
}

/* A batch taken before registration holds its SUB and UNSUB lines, in the
 * order sent, as one after registration does. */
static void test_prereg_batch_holds_sub_and_unsub(void **state)
{
  struct MdBatchLine *l;

  (void)state;
  test_max_lines = 100;
  assert_int_equal(open_prereg("q3"), 1);
  assert_int_equal(take("q3", 6, "*", "SUB", "k1", "k2", "k3"), 1);
  assert_int_equal(take("q3", 4, "*", "UNSUB", "k2"), 1);
  assert_int_equal(take("q3", 4, "*", "SUB", "k4"), 1);
  assert_int_equal(failed.n, 0);
  assert_non_null(cli_md_batch(&cli));
  assert_int_equal(cli_md_batch(&cli)->line_count, 3);
  l = cli_md_batch(&cli)->lines;
  assert_int_equal(l->kind, MD_BL_SUB);
  assert_int_equal(l->parc, 6);
  assert_string_equal(l->parv[5], "k3");
  assert_int_equal(l->next->kind, MD_BL_UNSUB);
  assert_int_equal(l->next->next->kind, MD_BL_SUB);
  /* still a batch: a line that is no subcommand at all fails it too */
  assert_int_equal(take("q3", 3, "*", "LIST"), 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
}

/* The parameter of the answer's batches for a self target is what the
 * replies inside name the client by (%C): its nick once NICK has set it,
 * registered or not, "*" before. */
static void test_prereg_reply_target(void **state)
{
  (void)state;
  assert_int_equal(open_prereg("q4"), 1);
  cli_name(&cli)[0] = '\0';
  assert_string_equal(md_batch_reply_target(&cli), "*");
  ircd_strncpy(cli_name(&cli), "early", sizeof(cli_name(&cli)));
  assert_string_equal(md_batch_reply_target(&cli), "early");
  cli_status(&cli) = STAT_USER;
  assert_string_equal(md_batch_reply_target(&cli), "early");
}


/* Before registration a stopped batch puts nothing on the ordinary clock,
 * even past a window's worth of thrown-away input: no line is fake-lagged
 * before registration, and a dead line there puts nothing on it either
 * (parse_client()).  Its dead price still goes to the meter clocks. */
static void test_prereg_stop_spares_the_ordinary_clock(void **state)
{
  int i;

  (void)state;
  test_max_lines = 100;
  con_batch_meter(&con).waste[BATCH_METER_METADATA] = CurrentTime + 40;
  assert_int_equal(open_prereg("p1"), 1);
  for (i = 0; i < 3; i++)
    assert_int_equal(take("p1", 4, "*", "SUB", "k"), 1);   /* cost 6, dead 3 */
  md_batch_stopped(&cli, NULL, "METADATA_BATCH_INVALID", "x");
  assert_int_equal(lag_charges, 0);
  assert_int_equal(cli_since(&cli), 0);
  assert_int_equal(md_clock(), 1000 + 3);
  /* registered, the same: the whole ordinary price (test_stopped_...) */
  cli_status(&cli) = STAT_USER;
  assert_int_equal(open_batch("p2", "*", ""), 1);
  for (i = 0; i < 3; i++)
    assert_int_equal(take("p2", 5, "*", "SET", "k", "v"), 1);
  md_batch_stopped(&cli, NULL, "METADATA_BATCH_INVALID", "x");
  assert_int_equal(lag_charges, 1);
  assert_int_equal(cli_since(&cli), 6);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(test_prereg_batch_fails_on_set, setup, teardown),
    cmocka_unit_test_setup_teardown(test_prereg_batch_holds_sub_and_unsub, setup, teardown),
    cmocka_unit_test_setup_teardown(test_prereg_reply_target, setup, teardown),
    cmocka_unit_test_setup_teardown(test_limits_kept_from_open, setup, teardown),
    cmocka_unit_test_setup_teardown(test_self_target_held_as_star, setup, teardown),
    cmocka_unit_test_setup_teardown(test_member_of_other_kind_fails_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_max_lines_before_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_max_bytes_before_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_lines_that_do_not_belong, setup, teardown),
    cmocka_unit_test_setup_teardown(test_open_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(test_timeout, setup, teardown),
    cmocka_unit_test_setup_teardown(test_discard, setup, teardown),
    cmocka_unit_test_setup_teardown(test_cap_dropped, setup, teardown),
    cmocka_unit_test_setup_teardown(test_foreign_line_fails_once, setup, teardown),
    cmocka_unit_test_setup_teardown(test_open_counts_on_the_connection, setup, teardown),
    cmocka_unit_test_setup_teardown(test_members_priced_before_validation, setup, teardown),
    cmocka_unit_test_setup_teardown(test_member_with_other_tag_fails_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_member_longer_than_a_member_fails_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_admission_before_detach, setup, teardown),
    cmocka_unit_test_setup_teardown(test_refused_at_close, setup, teardown),
    cmocka_unit_test_setup_teardown(test_window_zero, setup, teardown),
    cmocka_unit_test_setup_teardown(test_stopped_charges_dead_cost_once, setup, teardown),
    cmocka_unit_test_setup_teardown(test_dead_line_rule, setup, teardown),
    cmocka_unit_test_setup_teardown(test_state_move, setup, teardown),
    cmocka_unit_test_setup_teardown(test_prereg_stop_spares_the_ordinary_clock, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
