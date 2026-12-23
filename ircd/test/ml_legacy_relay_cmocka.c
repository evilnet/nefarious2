/*
 * ml_legacy_relay_cmocka.c - a multiline channel batch from another server,
 * passed on to a link without multiline: the lines are from the sender as
 * that link knows it, a bouncer device's primary.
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

static void a_batch(struct Client *from)
{
  line(from, "+ABAAB1", "one");
  line(from, "ABAAB1", "two");
  line(from, "-ABAAB1", "");
}

static void a_device_of(struct Client *primary)
{
  SetBouncerAlias(&device);
  cli_user(&device)->alias_primary = primary;
}

static void a_users_batch_is_the_users(void **state)
{
  (void)state;
  net_setup();
  a_batch(&sender);
  assert_string_equal(sent_to("legacy.test", "one"),
                      "legacy.test ABAAA PRIVMSG #c :one");
  assert_string_equal(sent_to("legacy.test", "two"),
                      "legacy.test ABAAA PRIVMSG #c :two");
}

/* A link without multiline never learned the device's numeric.  One with it
 * gets the batch as it came. */
static void a_devices_batch_is_its_primarys(void **state)
{
  (void)state;
  net_setup();
  a_device_of(&sender);
  a_batch(&device);
  assert_string_equal(sent_to("legacy.test", "one"),
                      "legacy.test ABAAA PRIVMSG #c :one");
  assert_string_equal(sent_to("legacy.test", "two"),
                      "legacy.test ABAAA PRIVMSG #c :two");
  assert_non_null(sent_to("fork.test", "ABAAB MULTILINE +ABAAB1 #c :one"));
}

/* Never the primary toward its own server: that is a fake direction. */
static void a_primary_is_not_named_toward_itself(void **state)
{
  (void)state;
  net_setup();
  a_device_of(&sender);
  cli_connect(&sender) = cli_connect(&legacy);
  a_batch(&device);
  assert_string_equal(sent_to("legacy.test", "one"),
                      "legacy.test ABAAB PRIVMSG #c :one");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(a_users_batch_is_the_users),
    cmocka_unit_test(a_devices_batch_is_its_primarys),
    cmocka_unit_test(a_primary_is_not_named_toward_itself),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
