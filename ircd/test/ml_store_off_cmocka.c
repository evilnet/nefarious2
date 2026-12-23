/*
 * ml_store_off_cmocka.c - with CHATHISTORY_STORE turned off while the
 * history store is open, a multiline batch is not stored, nor given a
 * paste link that would have nothing behind it.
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

#include "channel.h"
#include "history.h"
#include "ircd_features.h"
#include "paste_listener.h"

static int store_on, n_stored;

/* A store that is open, a channel that is wanted, a listener that runs. */
#define history_is_available() 1
#define channel_store_wanted(chptr, ours) 1
#define feature_bool(f) ((f) == FEAT_CHATHISTORY_STORE && store_on)
#define history_store_multiline(...) (n_stored++, 0)
#define paste_listener_active() 1
#define paste_url(id) "https://paste.test/x"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "../m_batch.c"
#pragma GCC diagnostic pop

#include "ml_s2s_stubs.h"

static void line(const char *ref, const char *text)
{
  char r[32], t[] = "#c", x[64];
  char *parv[] = { "x", r, t, x, NULL };

  snprintf(r, sizeof(r), "%s", ref);
  snprintf(x, sizeof(x), "%s", text);
  ms_multiline(&peer, &sender, 4, parv);
}

/** A batch longer than a client without multiline is shown whole. */
static void batch(void)
{
  int i;

  net_setup();
  n_stored = 0;
  line("+r", "one");
  for (i = 0; i < 9; i++)
    line("r", "more");
  line("-r", "");
}

static void a_batch_is_stored_only_with_the_store_on(void **state)
{
  int i;

  (void)state;

  store_on = 1;
  batch();
  assert_int_equal(n_stored, 1);
  assert_non_null(sent_to("local", "https://paste.test/x"));

  store_on = 0;
  batch();
  assert_int_equal(n_stored, 0);
  assert_non_null(sent_to("local", ":one"));
  for (i = 0; i < n_sent; i++)
    assert_null(strstr(sent[i], "https://paste.test/x"));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(a_batch_is_stored_only_with_the_store_on),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
