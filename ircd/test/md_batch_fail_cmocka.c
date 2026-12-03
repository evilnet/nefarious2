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
 *  - a line for another target, a SUB in a channel batch and a line that
 *    is not SET/SUB/UNSUB fail it the same way (INVALID_TARGET, INVALID);
 *  - an opening during the cooldown, or on a target that is not "*", the
 *    own nick or a valid channel name, is refused and its reference dead;
 *  - a failure adds no fake lag; at METADATA_BATCH_FAIL_COOLDOWN_DISCOUNT
 *    0 (this suite's default) it starts no cooldown;
 *  - a failure of an opening past the BATCH_RATE_LIMIT block opens the
 *    free window for the lines behind it (max-lines / max-bytes more,
 *    the BATCH - once) and prices the failure as a cooldown; a refusal
 *    before it, an ended or discarded batch, a multiline reference, a new
 *    opening and a dropped capability have none;
 *  - the batch timeout (CLIENT_BATCH_TIMEOUT, read through
 *    client_batch_timeout(): below 1 it acts as 1, never "no timeout")
 *    fails it with TIMEOUT <ref>;
 *  - a discard (CAP change, a revived ghost, a replacement) frees it,
 *    sends nothing and keeps no dead reference; the Connection freed with
 *    a batch open frees it;
 *  - a batch taken before registration (metadata_batch_open()'s prereg)
 *    holds SUB and UNSUB; a SET in it fails it METADATA_BATCH_INVALID with
 *    nothing held; its answer is named by the nick once NICK set one,
 *    registered or not, "*" before;
 *  - a bouncer revive's move of the batch state
 *    (metadata_batch_state_move()): the dead reference, then the fail
 *    window as it is (open), the opening count and minute, the cooldown;
 *    nothing for one client given twice or a client that is not local.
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
static int fail_discount = 0;

int feature_int(enum Feature feat)
{
  switch (feat) {
  case FEAT_METADATA_BATCH_MAX_LINES: return test_max_lines;
  case FEAT_METADATA_BATCH_MAX_BYTES: return test_max_bytes;
  case FEAT_METADATA_BATCH_FAIL_COOLDOWN_DISCOUNT: return fail_discount;
  default:                            return 0;
  }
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
  fail_discount = 0;
  allocs = frees = acked = 0;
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
  return metadata_batch_take(&cli, parc, parv);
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
  assert_int_equal(con.con_md_dead, 1);              /* a metadata batch's: its BATCH - is silent */
  assert_int_equal(cli_md_cooldown_until(&cli), 0);
  assert_int_equal(cli_since(&cli), 0);
  /* a line after: not the batch's (no open one), ignored as dead */
  assert_int_equal(take("r1", 5, "*", "SET", "k5", "v"), 0);
  assert_int_equal(metadata_batch_dead_line(&cli), 1);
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

  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("r4", "#c", ""), 1);
  assert_string_equal(cli_dead_batch_id(&cli), "");   /* a fresh open clears it */
  assert_int_equal(con.con_md_dead, 0);                  /* and whose it was */
  assert_int_equal(take("r4", 4, "#c", "SUB", "k"), 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID_TARGET");
  assert_string_equal(failed.context, "#c #c");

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

/* An opening refused: the cooldown, an invalid target. */
static void test_open_refused(void **state)
{
  (void)state;
  cli_md_cooldown_until(&cli) = CurrentTime + 4;
  assert_int_equal(open_batch("o1", "*", "L2"), 0);
  assert_string_equal(failed.code, "METADATA_BATCH_COOLDOWN");
  assert_string_equal(failed.context, "4");
  assert_string_equal(failed.label, "L2");          /* the BATCH + line's own */
  assert_string_equal(cli_dead_batch_id(&cli), "o1");
  assert_int_equal(con.con_md_dead, 1);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(cli_md_cooldown_until(&cli), CurrentTime + 4);   /* unchanged */
  cli_md_cooldown_until(&cli) = 0;

  {
    static const char *bad[] = { "other", "bad,target", "#a b", NULL };
    char longchan[CHANNELLEN + 3];
    int i;

    for (i = 0; bad[i]; i++) {
      memset(&failed, 0, sizeof(failed));
      assert_int_equal(open_batch("o2", bad[i], ""), 0);
      assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
    }
    longchan[0] = '#';
    memset(longchan + 1, 'a', CHANNELLEN + 1);
    longchan[CHANNELLEN + 2] = '\0';
    memset(&failed, 0, sizeof(failed));
    assert_int_equal(open_batch("o3", longchan, ""), 0);
    assert_string_equal(failed.code, "METADATA_BATCH_INVALID");
    longchan[CHANNELLEN] = '\0';                    /* CHANNELLEN: fine */
    memset(&failed, 0, sizeof(failed));
    assert_int_equal(open_batch("o4", longchan, ""), 1);
    assert_int_equal(failed.n, 0);
  }
  memset(&failed, 0, sizeof(failed));
  assert_int_equal(open_batch("o5", "*", ""), 1);
  assert_int_equal(open_batch("o6", "NICK", ""), 1);
  assert_int_equal(open_batch("o7", "#chan", ""), 1);
  assert_int_equal(failed.n, 0);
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

/* A discard: freed, nothing sent, no dead reference kept; a labeled
 * batch's ACK when asked for. */
static void test_discard(void **state)
{
  (void)state;
  assert_int_equal(open_batch("d1", "*", "L4"), 1);
  assert_int_equal(take("d1", 5, "*", "SET", "k", "v"), 1);
  ircd_strncpy(cli_dead_batch_id(&cli), "old", sizeof(con.con_dead_batch_id));
  con.con_md_dead = 1;
  ircd_strncpy(cli_label(&cli), "cap", sizeof(con.con_label));
  cli_label_responded(&cli) = 0;                    /* the CAP line's, unanswered */
  metadata_batch_discard_answer(&cli);
  assert_int_equal(acked, 1);
  assert_string_equal(cli_label(&cli), "cap");      /* the CAP line's, put back */
  assert_int_equal(cli_label_responded(&cli), 0);
  metadata_batch_discard(&cli);
  assert_null(cli_md_batch(&cli));
  assert_int_equal(allocs, frees);
  assert_int_equal(failed.n, 0);
  assert_string_equal(cli_dead_batch_id(&cli), "");
  assert_int_equal(con.con_md_dead, 0);
  metadata_batch_discard(&cli);                     /* none open: nothing */

  /* the Connection freed with a batch open */
  assert_int_equal(open_batch("d2", "*", ""), 1);
  assert_int_equal(take("d2", 5, "*", "SET", "k", "v"), 1);
  metadata_batch_free_connection(&con);
  assert_null(con_md_batch(&con));
  assert_int_equal(allocs, frees);
  assert_int_equal(failed.n, 0);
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

  /* the next batch: the limits now in effect */
  test_max_bytes = 100;
  assert_int_equal(open_batch("l2", "*", ""), 1);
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
 * it holds names "*", whatever nickname the line was written with, so no
 * replay can reach whoever holds an old nickname at the close. */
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
  assert_int_equal(take("n1", 5, "newnick", "SET", "k4", "v"), 1);  /* the client now */
  assert_int_equal(take("n1", 4, "nick", "SUB", "k5"), 1);
  assert_int_equal(failed.n, 0);
  for (l = cli_md_batch(&cli)->lines; l; l = l->next, n++)
    assert_string_equal(l->parv[1], "*");
  assert_int_equal(n, 5);

  /* a batch opened on "*": a former nick is not its target -- the batch
   * fails (it names neither "*", the batch's target, nor the client now) */
  assert_int_equal(open_batch("n3", "*", ""), 1);
  assert_int_equal(take("n3", 5, "newnick", "SET", "k1", "v"), 1);
  ircd_strncpy(cli_name(&cli), "third", sizeof(cli_name(&cli)));
  assert_int_equal(take("n3", 5, "newnick", "SET", "k2", "v"), 1);
  assert_int_equal(failed.n, 1);
  assert_string_equal(failed.code, "METADATA_BATCH_INVALID_TARGET");
  assert_string_equal(failed.context, "* newnick");
  assert_null(cli_md_batch(&cli));
  memset(&failed, 0, sizeof(failed));

  /* a channel batch's lines keep their target */
  assert_int_equal(open_batch("n2", "#chan", ""), 1);
  assert_int_equal(take("n2", 5, "#CHAN", "SET", "k1", "v"), 1);
  assert_string_equal(cli_md_batch(&cli)->lines->parv[1], "#CHAN");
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

/** A METADATA line tagged @a ref offered to the failed batch's window, as
 * parse_client() does once its parameters are split. */
static int failed_line(const char *ref, int parc, ...)
{
  char *parv[8];
  va_list ap;
  int i;

  parv[0] = (char *)"nick";
  va_start(ap, parc);
  for (i = 1; i < parc; i++)
    parv[i] = va_arg(ap, char *);
  va_end(ap);
  parv[parc] = NULL;
  ircd_strncpy(cli_msg_batch_tag(&cli), ref, sizeof(con.con_msg_batch_tag));
  return metadata_batch_failed_line(&cli, parc, parv);
}

/* An accepted batch that fails: a window under the limits it was opened
 * with, the bytes it held kept for the price; the lines after the failure
 * free up to max-lines more; past it charged, and closed for good. */
static void test_window_after_failure(void **state)
{
  int i;

  (void)state;
  caps_in_use();
  fail_discount = 10;
  test_max_lines = 3;
  test_max_bytes = 2000;
  assert_int_equal(open_batch("w1", "*", ""), 1);
  for (i = 0; i < 3; i++)
    assert_int_equal(take("w1", 5, "*", "SET", "k", "v"), 1);   /* 3 x 18 bytes */
  test_max_lines = 1;                               /* changed after the open: not the batch's */
  assert_int_equal(take("w1", 5, "*", "SET", "k4", "v"), 1);    /* the 4th: MAX_LINES */
  assert_string_equal(failed.code, "METADATA_BATCH_MAX_LINES");
  assert_int_equal(con.con_md_fail.open, 1);
  assert_int_equal(con.con_md_fail.max_lines, 3);
  assert_int_equal(con.con_md_fail.max_bytes, 2000);
  assert_int_equal((int)con.con_md_fail.held, 54);
  assert_int_equal((int)con.con_md_fail.at, 1000);
  assert_int_equal(cli_md_cooldown_until(&cli), 0);     /* (2 + 0) x 10 / 100 = 0 */
  assert_int_equal(metadata_batch_failed_ref(&cli), 1);
  /* another reference, or an untagged line: not the window's */
  assert_int_equal(failed_line("w2", 5, "*", "SET", "k", "v"), 0);
  assert_int_equal(failed_line("", 5, "*", "SET", "k", "v"), 0);
  assert_int_equal(con.con_md_fail.lines, 0);
  /* up to max-lines (3) more lines free, whatever the batch held */
  for (i = 0; i < 3; i++)
    assert_int_equal(failed_line("w1", 5, "*", "SET", "k", "v"), 1);
  assert_int_equal((int)con.con_md_fail.bytes, 54);
  assert_int_equal(failed_line("w1", 5, "*", "SET", "k", "v"), 0);   /* the 4th: charged */
  assert_int_equal(con.con_md_fail.open, 0);
  assert_int_equal(metadata_batch_failed_ref(&cli), 0);
  assert_int_equal(failed_line("w1", 5, "*", "SET", "k", "v"), 0);   /* closed for good */
  assert_int_equal(metadata_batch_failed_end(&cli), 0);              /* its BATCH - too */
  assert_string_equal(cli_dead_batch_id(&cli), "w1");             /* still ignored */
  assert_int_equal(metadata_batch_dead_line(&cli), 1);
  assert_int_equal(cli_since(&cli), 0);                              /* no flat charge */
}

/* The price: the later of the cooldown and the failure time + the price
 * of the bytes held and taken since, moved as each free line is counted;
 * never backwards.  The BATCH - is free once and closes the window. */
static void test_window_price_and_end(void **state)
{
  char v[1001];
  int i;

  (void)state;
  caps_in_use();
  fail_discount = 10;
  test_max_lines = 100;
  test_max_bytes = 32768;
  memset(v, 'x', sizeof(v) - 1);
  v[sizeof(v) - 1] = '\0';
  cli_md_cooldown_until(&cli) = CurrentTime + 3;
  assert_int_equal(open_batch("p1", "*", ""), 0);   /* refused for the cooldown */
  assert_string_equal(failed.code, "METADATA_BATCH_COOLDOWN");
  assert_int_equal(con.con_md_fail.open, 1);
  assert_int_equal(con.con_md_fail.max_lines, 100); /* the limits in effect now */
  assert_int_equal(con.con_md_fail.max_bytes, 32768);
  assert_int_equal((int)con.con_md_fail.held, 0);
  assert_int_equal(cli_md_cooldown_until(&cli), CurrentTime + 3);   /* nothing behind it yet */
  CurrentTime += 1;
  /* 1017 bytes a line ("METADATA" 8 + 2 + 4 + 2 + 1001) */
  for (i = 0; i < 2; i++)
    assert_int_equal(failed_line("p1", 5, "*", "SET", "k", v), 1);
  /* 2034 bytes: (2 + 15) x 10 / 100 = 1: 1001, earlier than 1003 */
  assert_int_equal(cli_md_cooldown_until(&cli), 1003);
  for (i = 0; i < 30; i++)
    assert_int_equal(failed_line("p1", 5, "*", "SET", "k", v), 1);
  /* 32544 bytes: (2 + 254) x 10 / 100 = 25 from the failure time 1000 */
  assert_int_equal((int)con.con_md_fail.bytes, 32544);
  assert_int_equal(cli_md_cooldown_until(&cli), 1025);
  assert_int_equal(failed_line("p1", 5, "*", "SET", "k", v), 0);   /* past max-bytes: charged */
  assert_int_equal(cli_md_cooldown_until(&cli), 1025);             /* and not priced */
  assert_int_equal(metadata_batch_failed_end(&cli), 0);            /* closed */

  /* the BATCH -: free once, it closes the window */
  CurrentTime = 2000;
  assert_int_equal(open_batch("p2", "#bad chan", ""), 0);          /* refused for the target */
  assert_int_equal(con.con_md_fail.open, 1);
  assert_int_equal(failed_line("p2", 5, "*", "SET", "k", "v"), 1);
  assert_int_equal(metadata_batch_failed_end(&cli), 1);
  assert_int_equal(metadata_batch_failed_end(&cli), 0);
  assert_int_equal(failed_line("p2", 5, "*", "SET", "k", "v"), 0);

  /* discount 0: no cooldown from failures; the window as before */
  fail_discount = 0;
  cli_md_cooldown_until(&cli) = 0;
  assert_int_equal(open_batch("p3", "*", ""), 1);
  for (i = 0; i < 30; i++)
    assert_int_equal(take("p3", 5, "*", "SET", "k", v), 1);
  assert_int_equal(take("p3", 3, "*", "LIST"), 1);                 /* INVALID */
  assert_int_equal(con.con_md_fail.open, 1);
  assert_int_equal((int)con.con_md_fail.held, 30510);
  for (i = 0; i < 30; i++)
    assert_int_equal(failed_line("p3", 5, "*", "SET", "k", v), 1);
  assert_int_equal(cli_md_cooldown_until(&cli), 0);
}

/* No window: a refusal before the count (the caller says so), an ended
 * batch's reference, a discard, a multiline reference, a new opening, the
 * capability not in use. */
static void test_no_window(void **state)
{
  (void)state;
  caps_in_use();
  fail_discount = 10;
  test_max_lines = 100;
  /* a refusal made before the BATCH_RATE_LIMIT block */
  metadata_batch_fail(&cli, "n1", "RATE_LIMIT_EXCEEDED", "n1", "x", 0);
  assert_string_equal(cli_dead_batch_id(&cli), "n1");
  assert_int_equal(con.con_md_dead, 1);
  assert_int_equal(con.con_md_fail.open, 0);
  assert_int_equal(failed_line("n1", 5, "*", "SET", "k", "v"), 0);
  assert_int_equal(metadata_batch_failed_end(&cli), 0);

  /* a window, then the slot written for something else: closed */
  metadata_batch_fail(&cli, "n2", "METADATA_BATCH_COOLDOWN", "1", "x", 1);
  assert_int_equal(con.con_md_fail.open, 1);
  con_dead_batch_set(&con, "n2", 1);                /* the same reference, an ended batch's */
  assert_int_equal(con.con_md_fail.open, 0);
  assert_int_equal(failed_line("n2", 5, "*", "SET", "k", "v"), 0);
  metadata_batch_fail(&cli, "n3", "METADATA_BATCH_COOLDOWN", "1", "x", 1);
  con_dead_batch_set(&con, "n3", 0);                /* a multiline batch's, same reference */
  assert_int_equal(con.con_md_fail.open, 0);
  assert_int_equal(failed_line("n3", 5, "*", "SET", "k", "v"), 0);
  metadata_batch_fail(&cli, "n4", "METADATA_BATCH_COOLDOWN", "1", "x", 1);
  metadata_batch_discard(&cli);                     /* a discard (CAP change, ...) */
  assert_int_equal(con.con_md_fail.open, 0);
  assert_int_equal(failed_line("n4", 5, "*", "SET", "k", "v"), 0);
  metadata_batch_fail(&cli, "n5", "METADATA_BATCH_COOLDOWN", "1", "x", 1);
  assert_int_equal(open_batch("n6", "*", ""), 1);   /* a new opening */
  assert_int_equal(con.con_md_fail.open, 0);
  assert_int_equal(failed_line("n5", 5, "*", "SET", "k", "v"), 0);
  metadata_batch_discard(&cli);

  /* the capability dropped (without the discard): nothing is free */
  metadata_batch_fail(&cli, "n7", "METADATA_BATCH_COOLDOWN", "1", "x", 1);
  assert_int_equal(con.con_md_fail.open, 1);
  FlagClr(cli_active_own(&cli), CAP_EVILNET_METADATA_BATCH);
  *cli_active(&cli) = *cli_active_own(&cli);
  assert_int_equal(metadata_batch_failed_ref(&cli), 0);
  assert_int_equal(failed_line("n7", 5, "*", "SET", "k", "v"), 0);
  assert_int_equal(metadata_batch_failed_end(&cli), 0);
  assert_int_equal(con.con_md_fail.lines, 0);
}

/* metadata_batch_state_move() (a bouncer revive gives the held client the
 * reviving connection's batch state): the destination gets the source's
 * dead reference, then the source's fail window as it is -- OPEN, with
 * what it has taken -- and the opening count with its minute, and the
 * cooldown.  The order is the point: con_dead_batch_set() closes the
 * window of the Connection it writes, so a move that copied the window
 * before the reference would leave the destination's window closed and
 * the lines behind the failed batch charged one by one after the revive.
 * Its guards make it a no-op for one client given twice and for a client
 * that is not local (another server's client, or a second Client on a
 * Connection that is not its own). */
static void test_state_move(void **state)
{
  static struct Client to, alias, link, remote;
  static struct Connection tcon, lcon;

  (void)state;
  caps_in_use();
  fail_discount = 10;
  test_max_lines = 100;
  test_max_bytes = 32768;
  memset(&to, 0, sizeof(to));
  memset(&tcon, 0, sizeof(tcon));
  memset(&alias, 0, sizeof(alias));
  memset(&link, 0, sizeof(link));
  memset(&remote, 0, sizeof(remote));
  memset(&lcon, 0, sizeof(lcon));

  /* The source (the reviving connection): a failed batch whose window is
   * open and has taken one line; an opening count and a cooldown. */
  metadata_batch_fail(&cli, "mv1", "METADATA_BATCH_COOLDOWN", "1", "x", 1);
  assert_int_equal(con.con_md_fail.open, 1);
  CurrentTime += 2;
  assert_int_equal(failed_line("mv1", 5, "*", "SET", "k", "v"), 1);
  assert_int_equal(con.con_md_fail.lines, 1);
  con_batch_minute(&con) = 960;
  con_batch_count(&con) = 4;
  con_md_cooldown_until(&con) = 1042;

  /* The destination (the held client): state of its own -- another dead
   * reference, a multiline one, no window -- that the move replaces. */
  to.cli_connect = &tcon;
  tcon.con_client = &to;
  cli_status(&to) = STAT_USER;
  con_dead_batch_set(&tcon, "old", 0);
  con_batch_minute(&tcon) = 500;
  con_batch_count(&tcon) = 9;
  con_md_cooldown_until(&tcon) = 5000;

  /* One client given twice: nothing changes (unguarded, the slot written
   * over itself would close the window). */
  metadata_batch_state_move(&cli, &cli);
  assert_string_equal(cli_dead_batch_id(&cli), "mv1");
  assert_int_equal(con.con_md_fail.open, 1);
  assert_int_equal(con.con_md_fail.lines, 1);

  /* Not local: a second Client on the source's Connection (not that
   * Connection's client), and another server's client behind a link. */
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
  assert_int_equal(tcon.con_md_dead, 0);
  assert_int_equal(tcon.con_md_fail.open, 0);
  assert_int_equal((int)con_batch_minute(&tcon), 500);
  assert_int_equal(con_batch_count(&tcon), 9);
  assert_int_equal((int)con_md_cooldown_until(&tcon), 5000);
  assert_string_equal(lcon.con_dead_batch_id, "");
  assert_int_equal(lcon.con_md_fail.open, 0);
  assert_int_equal(con_batch_count(&lcon), 0);
  assert_int_equal(con.con_md_fail.open, 1);       /* the source untouched */

  /* The move. */
  metadata_batch_state_move(&to, &cli);
  assert_string_equal(tcon.con_dead_batch_id, "mv1");
  assert_int_equal(tcon.con_md_dead, 1);
  assert_int_equal(tcon.con_md_fail.open, 1);       /* open: copied after the reference */
  assert_int_equal((int)tcon.con_md_fail.at, (int)con.con_md_fail.at);
  assert_int_equal(tcon.con_md_fail.max_lines, con.con_md_fail.max_lines);
  assert_int_equal(tcon.con_md_fail.max_bytes, con.con_md_fail.max_bytes);
  assert_int_equal(tcon.con_md_fail.lines, 1);
  assert_int_equal((int)tcon.con_md_fail.bytes, (int)con.con_md_fail.bytes);
  assert_int_equal((int)tcon.con_md_fail.held, (int)con.con_md_fail.held);
  assert_int_equal((int)con_batch_minute(&tcon), 960);
  assert_int_equal(con_batch_count(&tcon), 4);
  assert_int_equal((int)con_md_cooldown_until(&tcon), 1042);

  /* The window works on the destination: the next line behind the failed
   * batch is taken free there, counted on from the source's one. */
  ircd_strncpy(cli_msg_batch_tag(&to), "mv1", sizeof(tcon.con_msg_batch_tag));
  *cli_active_own(&to) = *cli_active_own(&cli);
  *cli_active(&to) = *cli_active(&cli);
  {
    char *parv[] = { (char *)"nick", (char *)"*", (char *)"SET", (char *)"k",
                     (char *)"v", NULL };
    assert_int_equal(metadata_batch_failed_line(&to, 5, parv), 1);
  }
  assert_int_equal(tcon.con_md_fail.lines, 2);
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
  assert_int_equal(con.con_md_dead, 1);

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
  assert_string_equal(md_batch_reply_target(&cli, cli_md_batch(&cli)), "*");
  ircd_strncpy(cli_name(&cli), "early", sizeof(cli_name(&cli)));
  assert_string_equal(md_batch_reply_target(&cli, cli_md_batch(&cli)), "early");
  cli_status(&cli) = STAT_USER;
  assert_string_equal(md_batch_reply_target(&cli, cli_md_batch(&cli)), "early");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(test_prereg_batch_fails_on_set, setup, teardown),
    cmocka_unit_test_setup_teardown(test_prereg_batch_holds_sub_and_unsub, setup, teardown),
    cmocka_unit_test_setup_teardown(test_prereg_reply_target, setup, teardown),
    cmocka_unit_test_setup_teardown(test_limits_kept_from_open, setup, teardown),
    cmocka_unit_test_setup_teardown(test_self_target_held_as_star, setup, teardown),
    cmocka_unit_test_setup_teardown(test_max_lines_before_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_max_bytes_before_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_lines_that_do_not_belong, setup, teardown),
    cmocka_unit_test_setup_teardown(test_open_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(test_timeout, setup, teardown),
    cmocka_unit_test_setup_teardown(test_discard, setup, teardown),
    cmocka_unit_test_setup_teardown(test_window_after_failure, setup, teardown),
    cmocka_unit_test_setup_teardown(test_window_price_and_end, setup, teardown),
    cmocka_unit_test_setup_teardown(test_no_window, setup, teardown),
    cmocka_unit_test_setup_teardown(test_state_move, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
