/*
 * ml_same_ref_cmocka.c - multiline batches of two users, open at once
 * under one reference: a reference names a user by the part of their
 * numeric that only their own server keeps unique.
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

static void line(struct Client *from, const char *ref, const char *text)
{
  char r[32], t[] = "#c", x[64];
  char *parv[] = { "x", r, t, x, NULL };

  snprintf(r, sizeof(r), "%s", ref);
  snprintf(x, sizeof(x), "%s", text);
  ms_multiline(&peer, from, 4, parv);
}

static void each_user_keeps_their_own_lines(void **state)
{
  struct Client *a = &sender, *b = &device;   /* here a user of their own */

  (void)state;
  net_setup();
  cli_user(b)->server = &fork_link;
  strcpy(cli_yxx(b), cli_yxx(a));

  line(a, "+AAA1700000000", "a one");
  line(b, "+AAA1700000000", "b one");
  line(a, "AAA1700000000", "a two");
  line(b, "AAA1700000000", "b two");
  line(a, "-AAA1700000000", "");
  line(b, "-AAA1700000000", "");

  assert_string_equal(sent_to("legacy.test", "a one"),
                      "legacy.test ABAAA PRIVMSG #c :a one");
  assert_string_equal(sent_to("legacy.test", "a two"),
                      "legacy.test ABAAA PRIVMSG #c :a two");
  assert_string_equal(sent_to("legacy.test", "b one"),
                      "legacy.test ADAAA PRIVMSG #c :b one");
  assert_string_equal(sent_to("legacy.test", "b two"),
                      "legacy.test ADAAA PRIVMSG #c :b two");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(each_user_keeps_their_own_lines),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
