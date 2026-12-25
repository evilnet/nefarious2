/*
 * ml_notice_relay_cmocka.c - a multiline NOTICE stays one on the next
 * servers: the batch's name between servers says so (ml_s2s_ref()).
 *
 * The real m_batch.c, included; the network around it is ml_s2s_stubs.c.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "../m_batch.c"
#pragma GCC diagnostic pop

#include "ml_s2s_stubs.h"

static void line(char flag, const char *ref, const char *target,
                 const char *text)
{
  char r[32], t[32], x[64];
  char *parv[] = { "x", r, t, x, NULL };

  snprintf(r, sizeof(r), "%c%s", flag, ref);
  snprintf(t, sizeof(t), "%s", target);
  snprintf(x, sizeof(x), "%s", text);
  ms_multiline(&peer, &sender, 4, parv);
}

/* A batch as the server it starts on names it. */
static const char *a_batch(const char *target, int is_notice)
{
  static char ref[16];

  ml_s2s_ref(ref, sizeof(ref), &sender, is_notice);
  line('+', ref, target, "one");
  line('-', ref, target, "");
  return ref;
}

static void a_notice_stays_a_notice(void **state)
{
  char relayed[64];
  (void)state;

  net_setup();
  snprintf(relayed, sizeof(relayed), "MULTILINE +%s #c :one",
           a_batch("#c", 1));
  assert_non_null(sent_to("local", "NOTICE #c :one"));
  assert_non_null(sent_to("legacy.test", "NOTICE #c :one"));
  assert_non_null(sent_to("fork.test", relayed));
  assert_int_equal(relay_notice, 1);
}

static void a_private_notice_stays_a_notice(void **state)
{
  (void)state;
  net_setup();
  a_batch("local", 1);
  assert_non_null(sent_to("local", "NOTICE"));
  assert_null(sent_to("local", "PRIVMSG"));
}

static void a_message_stays_a_message(void **state)
{
  (void)state;
  net_setup();
  a_batch("#c", 0);
  assert_non_null(sent_to("local", "PRIVMSG #c :one"));
  assert_non_null(sent_to("legacy.test", "PRIVMSG #c :one"));
  assert_int_equal(relay_notice, 0);
}

/* A plain line has no flag before its reference, whose first byte must then
 * not be one, whatever the sender's numeric. */
static void a_reference_begins_like_no_flag(void **state)
{
  char yxx[4];
  const char *ref;
  (void)state;

  net_setup();
  strcpy(yxx, cli_yxx(&sender));
  strcpy(cli_yxx(&sender), "cAB");
  ref = a_batch("#c", 0);
  strcpy(cli_yxx(&sender), yxx);
  assert_true(ref[0] >= '0' && ref[0] <= '9');
}

/* As for a single line: only a refused message is answered. */
static void a_refused_notice_is_not_answered(void **state)
{
  (void)state;
  net_setup();
  relay_refuses = 1;
  a_batch("#c", 1);
  assert_int_equal(n_sent, 0);
  a_batch("#c", 0);
  assert_int_equal(n_sent, 1);
  assert_non_null(sent_to("nick", "numeric 404"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(a_notice_stays_a_notice),
    cmocka_unit_test(a_private_notice_stays_a_notice),
    cmocka_unit_test(a_message_stays_a_message),
    cmocka_unit_test(a_reference_begins_like_no_flag),
    cmocka_unit_test(a_refused_notice_is_not_answered),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
