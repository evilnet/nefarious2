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
 *  - a failure starts no cooldown and adds no fake lag;
 *  - the batch timeout (CLIENT_BATCH_TIMEOUT) fails it with TIMEOUT <ref>;
 *  - a discard (CAP change, a revived ghost, a replacement) frees it,
 *    sends nothing and keeps no dead reference; the Connection freed with
 *    a batch open frees it.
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
  case FEAT_CLIENT_BATCH_TIMEOUT:     return timeout_setting;
  default:                            return 0;
  }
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
  r = metadata_batch_open(&cli, ref, target);
  cli_label(&cli)[0] = '\0';
  cli_label_responded(&cli) = 0;
  return r;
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

  /* the timeout off */
  timeout_setting = 0;
  assert_int_equal(open_batch("t2", "*", ""), 1);
  CurrentTime += 1000;
  assert_int_equal(metadata_batch_check_timeout(&cli), 0);
  assert_non_null(cli_md_batch(&cli));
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

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(test_limits_kept_from_open, setup, teardown),
    cmocka_unit_test_setup_teardown(test_self_target_held_as_star, setup, teardown),
    cmocka_unit_test_setup_teardown(test_max_lines_before_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_max_bytes_before_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_lines_that_do_not_belong, setup, teardown),
    cmocka_unit_test_setup_teardown(test_open_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(test_timeout, setup, teardown),
    cmocka_unit_test_setup_teardown(test_discard, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
