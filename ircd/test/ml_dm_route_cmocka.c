/*
 * ml_dm_route_cmocka.c - a private multiline batch from another server is
 * passed on toward its target alone.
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

/* Three multiline links; the one nick the network knows is behind @a link. */
static void target_behind(struct Client *link)
{
  net_setup();
  SetMultiline(&legacy);
  cli_connect(&local) = cli_connect(link);
}

static void line(const char *ref, const char *text)
{
  char r[32], t[] = "local", x[64];
  char *parv[] = { "x", r, t, x, NULL };

  snprintf(r, sizeof(r), "%s", ref);
  snprintf(x, sizeof(x), "%s", text);
  ms_multiline(&peer, &sender, 4, parv);
}

static void only_the_link_toward_the_target_gets_it(void **state)
{
  (void)state;
  target_behind(&fork_link);

  line("+r1", "one");
  line("r1", "two");
  line("-r1", "");

  assert_int_equal(n_sent, 3);
  assert_non_null(sent_to("fork.test", ":one"));
  assert_non_null(sent_to("fork.test", ":two"));
  assert_non_null(sent_to("fork.test", "-r1"));
}

/* The route is the start line's: a target that leaves or moves meanwhile
 * leaves no link with a start and no end. */
static void the_whole_batch_goes_where_its_start_went(void **state)
{
  (void)state;
  target_behind(&fork_link);

  line("+r2", "one");
  strcpy(cli_name(&local), "renamed");
  line("-r2", "");

  assert_int_equal(n_sent, 2);
  assert_non_null(sent_to("fork.test", "-r2"));
}

static void it_never_goes_back(void **state)
{
  (void)state;
  target_behind(&peer);

  line("+r3", "one");
  line("-r3", "");

  assert_int_equal(n_sent, 0);
}

/* A line of a batch there is no record of here goes where one would. */
static void a_line_of_an_unknown_batch_goes_toward_the_target(void **state)
{
  (void)state;
  target_behind(&fork_link);

  line("r4", "two");

  assert_int_equal(n_sent, 1);
  assert_non_null(sent_to("fork.test", ":two"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(only_the_link_toward_the_target_gets_it),
    cmocka_unit_test(the_whole_batch_goes_where_its_start_went),
    cmocka_unit_test(it_never_goes_back),
    cmocka_unit_test(a_line_of_an_unknown_batch_goes_toward_the_target),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
