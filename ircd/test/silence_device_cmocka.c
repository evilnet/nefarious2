/*
 * silence_device_cmocka.c - a private message for a bouncer device is
 * judged by its session's SILENCE list.
 *
 * A device's copy of a private message reaches the device's server
 * addressed to the device's own numeric (the single-line forward and the
 * multiline ,F fallback), and is_silenced() is asked about the device.
 * Everyone else sees only the primary's face, and SILENCE is set where
 * the face is, so the primary's list decides; the device's own list (a
 * SILENCE typed on the device) still counts too.  A channel message keeps
 * the member's own list.  A mask learned this way is sent back toward
 * the sender under the primary, only where that is not a fake direction.
 *
 * This drives the REAL is_silenced(): s_user.c is compiled with
 * -ffunction-sections and the program is linked with --gc-sections, so it
 * keeps is_silenced() and nothing else of s_user.c.  find_ban() is ours:
 * a positive mask matches a sender whose nick is the mask.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "channel.h"
#include "client.h"
#include "ircd_log.h"
#include "ircd_features.h"
#include "msg.h"
#include "s_user.h"
#include "send.h"
#include "struct.h"

/* ------------------------------------------------------------------ */
/* The ircd around is_silenced()                                       */
/* ------------------------------------------------------------------ */

int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
static int silence_chanmsgs;

int feature_bool(enum Feature feat)
{
  if (feat == FEAT_SILENCE_CHANMSGS)
    return silence_chanmsgs;
  return 0;
}

/** A positive mask matches the sender whose nick it is. */
struct Ban *find_ban(struct Client *cptr, struct Ban *banlist,
                     int extbantype, int level)
{
  struct Ban *b;

  for (b = banlist; b; b = b->next)
    if (!(b->flags & BAN_EXCEPTION) && !strcmp(b->banstr, cli_name(cptr)))
      return b;
  return NULL;
}

/* The SILENCE lines sent back: their source and the link. */
static struct Client *sent_from[4];
static struct Client *sent_to[4];
static int nsent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  if (nsent < 4) {
    sent_from[nsent] = from;
    sent_to[nsent] = to;
  }
  nsent++;
}

/* ------------------------------------------------------------------ */
/* Servers and users                                                   */
/* ------------------------------------------------------------------ */

struct fake_client {
  struct Client cli;
  struct Connection con;
  struct User user;
};

/* We are B.  A and C are linked to us. */
static struct fake_client me_b, link_a, link_c;
static struct fake_client sender, primary, device, other;
static struct Ban mask_sender, mask_other;

static void server_init(struct fake_client *f, const char *name)
{
  memset(f, 0, sizeof(*f));
  cli_status(&f->cli) = STAT_SERVER;
  cli_connect(&f->cli) = &f->con;
  con_client(&f->con) = &f->cli;
  cli_from(&f->cli) = &f->cli;
  strcpy(cli_name(&f->cli), name);
}

/** A user on our server (@a link NULL) or behind @a link. */
static void user_init(struct fake_client *f, const char *nick,
                      struct fake_client *link)
{
  memset(f, 0, sizeof(*f));
  cli_status(&f->cli) = STAT_USER;
  cli_user(&f->cli) = &f->user;
  if (link) {
    cli_connect(&f->cli) = &link->con;
    cli_from(&f->cli) = &link->cli;
    f->user.server = &link->cli;
  } else {
    cli_connect(&f->cli) = &f->con;
    con_client(&f->con) = &f->cli;
    cli_from(&f->cli) = &f->cli;
    f->user.server = &me_b.cli;
  }
  strcpy(cli_name(&f->cli), nick);
}

/** @a dev is a device of @a prim's session. */
static void make_device(struct fake_client *dev, struct fake_client *prim)
{
  SetFlag(&dev->cli, FLAG_BOUNCER_ALIAS);
  dev->user.alias_primary = &prim->cli;
  strcpy(cli_name(&dev->cli), cli_name(&prim->cli));
}

static int setup(void **state)
{
  server_init(&me_b, "b.test");
  server_init(&link_a, "a.test");
  server_init(&link_c, "c.test");
  memset(&mask_sender, 0, sizeof(mask_sender));
  strcpy(mask_sender.banstr, "spammer");
  memset(&mask_other, 0, sizeof(mask_other));
  strcpy(mask_other.banstr, "other");
  user_init(&sender, "spammer", &link_a);
  user_init(&other, "other", &link_a);
  silence_chanmsgs = 0;
  nsent = 0;
  memset(sent_from, 0, sizeof(sent_from));
  memset(sent_to, 0, sizeof(sent_to));
  return 0;
}

/* ------------------------------------------------------------------ */
/* The cases                                                           */
/* ------------------------------------------------------------------ */

/* A device here, its primary behind C, the primary SILENCEs the sender
 * (behind A): the device's copy is refused, and the mask goes back toward
 * A under the primary's numeric (A reaches the primary through us). */
static void dm_to_device_judged_by_primary_list(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  primary.user.silence = &mask_sender;

  assert_true(is_silenced(&sender.cli, &device.cli, 0));
  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent_from[0], &primary.cli);
  assert_ptr_equal(sent_to[0], &link_a.cli);
}

/* The primary behind the sender's own link: refused, and nothing is sent
 * back -- a line under the primary's numeric from us would reach A over a
 * link that is not the primary's direction there. */
static void primary_in_senders_direction_refused_quietly(void **state)
{
  user_init(&primary, "user", &link_a);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  primary.user.silence = &mask_sender;

  assert_true(is_silenced(&sender.cli, &device.cli, 0));
  assert_int_equal(nsent, 0);
}

/* The device's own list still counts, and its mask goes back under the
 * device, as before. */
static void device_own_list_still_counts(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  device.user.silence = &mask_sender;

  assert_true(is_silenced(&sender.cli, &device.cli, 0));
  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent_from[0], &device.cli);
}

/* Neither list matches: delivered. */
static void no_match_delivered(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  primary.user.silence = &mask_other;

  assert_false(is_silenced(&sender.cli, &device.cli, 0));
  assert_int_equal(nsent, 0);
}

/* An orphan device (no primary) is judged by its own list alone. */
static void orphan_device_own_list(void **state)
{
  user_init(&device, "user", NULL);
  SetFlag(&device.cli, FLAG_BOUNCER_ALIAS);

  assert_false(is_silenced(&sender.cli, &device.cli, 0));
  device.user.silence = &mask_sender;
  assert_true(is_silenced(&sender.cli, &device.cli, 0));
}

/* A channel message keeps the member's own list (SILENCE_CHANMSGS). */
static void channel_message_keeps_member_list(void **state)
{
  silence_chanmsgs = 1;
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  primary.user.silence = &mask_sender;

  assert_false(is_silenced(&sender.cli, &device.cli, 1));
  assert_true(is_silenced(&sender.cli, &primary.cli, 1));
}

/* A user outside a session: its own list, the mask sent back under it. */
static void plain_user_unchanged(void **state)
{
  user_init(&primary, "user", NULL);
  primary.user.silence = &mask_sender;

  assert_true(is_silenced(&sender.cli, &primary.cli, 0));
  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent_from[0], &primary.cli);
  assert_false(is_silenced(&other.cli, &primary.cli, 0));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(dm_to_device_judged_by_primary_list, setup),
    cmocka_unit_test_setup(primary_in_senders_direction_refused_quietly, setup),
    cmocka_unit_test_setup(device_own_list_still_counts, setup),
    cmocka_unit_test_setup(no_match_delivered, setup),
    cmocka_unit_test_setup(orphan_device_own_list, setup),
    cmocka_unit_test_setup(channel_message_keeps_member_list, setup),
    cmocka_unit_test_setup(plain_user_unchanged, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
