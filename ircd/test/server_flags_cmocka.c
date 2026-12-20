/*
 * server_flags_cmocka.c - the flag letters of our own SERVER line
 * (ircd/server_flags.c): one writer for both ends of a link's handshake,
 * and which letters depend on a feature.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <cmocka.h>

#include "server_flags.h"

/** Everything on: the letters, in the order a link has always read them. */
static void every_letter_with_every_feature_on(void **state)
{
  char buf[SERVER_OWN_FLAGS_LEN];

  (void)state;
  assert_string_equal(server_own_flags(buf, sizeof(buf), 1, 1, 1),
                      "+h6ovFHNSKY");
}

/** A leaf without oplevels announces neither letter; the rest stays. */
static void hub_and_oplevels_follow_their_features(void **state)
{
  char buf[SERVER_OWN_FLAGS_LEN];

  (void)state;
  assert_string_equal(server_own_flags(buf, sizeof(buf), 0, 0, 1),
                      "+6vFHNSKY");
  assert_string_equal(server_own_flags(buf, sizeof(buf), 1, 0, 1),
                      "+h6vFHNSKY");
  assert_string_equal(server_own_flags(buf, sizeof(buf), 0, 1, 1),
                      "+6ovFHNSKY");
}

/** With the compact tags off this server stamps and relays no hold mark
 * (H) -- and it does not announce the relay rules (K) either: a relayed
 * N is followed by the session id it carries, which rides the same tags,
 * and this server sends none, so the servers behind it could not follow
 * the N it passes on.  It still announces F: a server between then finds
 * a fork server without K, and declines nothing. */
static void tags_off_announces_neither_the_mark_nor_the_relay_rules(void **state)
{
  char buf[SERVER_OWN_FLAGS_LEN];

  (void)state;
  server_own_flags(buf, sizeof(buf), 1, 1, 0);
  assert_string_equal(buf, "+h6ovFNS");
  assert_null(strchr(buf, 'H'));
  assert_null(strchr(buf, 'K'));
  assert_non_null(strchr(buf, 'F'));
}

/** The linking side's yield rule (Y) is announced exactly when the relay
 * rules are: a server between declines for it, and the linking server
 * yields to a relayed N, only over a link both of whose ends announced
 * it, and the relayed N it yields to is one the servers behind it follow
 * by the session id the tags carry. */
static void the_yield_letter_follows_the_tags_like_the_relay_rules(void **state)
{
  char buf[SERVER_OWN_FLAGS_LEN];

  (void)state;
  server_own_flags(buf, sizeof(buf), 0, 0, 1);
  assert_non_null(strchr(buf, 'Y'));
  assert_non_null(strchr(buf, 'K'));
  server_own_flags(buf, sizeof(buf), 1, 1, 0);
  assert_null(strchr(buf, 'Y'));
  assert_null(strchr(buf, 'K'));
}

/** The declared length holds every letter; a shorter buffer is cut, and
 * always terminated. */
static void the_buffer_is_never_overrun(void **state)
{
  char buf[SERVER_OWN_FLAGS_LEN + 2];
  char small[4];

  (void)state;
  memset(buf, 'x', sizeof(buf));
  server_own_flags(buf, SERVER_OWN_FLAGS_LEN, 1, 1, 1);
  assert_true(strlen(buf) < SERVER_OWN_FLAGS_LEN);
  assert_int_equal(buf[SERVER_OWN_FLAGS_LEN], 'x');

  server_own_flags(small, sizeof(small), 1, 1, 1);
  assert_string_equal(small, "+h6");
  assert_null(server_own_flags(NULL, 8, 1, 1, 1));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(every_letter_with_every_feature_on),
    cmocka_unit_test(hub_and_oplevels_follow_their_features),
    cmocka_unit_test(tags_off_announces_neither_the_mark_nor_the_relay_rules),
    cmocka_unit_test(the_yield_letter_follows_the_tags_like_the_relay_rules),
    cmocka_unit_test(the_buffer_is_never_overrun),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
