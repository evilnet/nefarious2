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
 * And the other way round: a device that SENDS is matched against a
 * SILENCE list as its session's primary.  It carries the primary's nick,
 * user and shown host but its own socket's IP and real host, which a
 * mask can match and nobody else ever sees.
 *
 * And what every private-message path asks, is_silenced_private(): one
 * user never silences itself, so a message to oneself or between a
 * session's own connections is not judged at all -- the list is not even
 * asked -- and anyone else's goes to is_silenced() as it stands.
 *
 * This drives the REAL is_silenced() and is_silenced_private(): s_user.c
 * is compiled with -ffunction-sections and the program is linked with
 * --gc-sections, so it keeps those and nothing else of s_user.c.
 * find_ban() is ours:
 * a positive mask matches a sender whose nick is the mask, or, written
 * "@host", one whose real host it names; it keeps which client it was
 * asked about, and for which list.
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

/* Whom find_ban() was asked about, and for which list (an empty list is
 * not kept: nothing is matched against it). */
static struct Client *asked_about[8];
static struct Ban *asked_list[8];
static int nasked;

/** A positive mask matches the sender whose nick it is, or, as "@host",
 * the sender whose real host that is. */
struct Ban *find_ban(struct Client *cptr, struct Ban *banlist,
                     int extbantype, int level)
{
  struct Ban *b;

  if (banlist && nasked < 8) {
    asked_about[nasked] = cptr;
    asked_list[nasked] = banlist;
    nasked++;
  }
  for (b = banlist; b; b = b->next) {
    if (b->flags & BAN_EXCEPTION)
      continue;
    if (b->banstr[0] == '@'
        ? !strcmp(b->banstr + 1, cli_user(cptr)->realhost)
        : !strcmp(b->banstr, cli_name(cptr)))
      return b;
  }
  return NULL;
}

/* The SILENCE lines sent back: their source, the link, and the client
 * each names (the pattern's first argument, %C). */
static struct Client *sent_from[4];
static struct Client *sent_to[4];
static struct Client *sent_naming[4];
static int nsent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  va_list ap;

  if (nsent < 4) {
    sent_from[nsent] = from;
    sent_to[nsent] = to;
    va_start(ap, pattern);
    sent_naming[nsent] = va_arg(ap, struct Client *);
    va_end(ap);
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
static struct fake_client sender, primary, device, device2, other, target;
static struct Ban mask_sender, mask_other, mask_home, mask_phone, mask_user;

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
  memset(&mask_user, 0, sizeof(mask_user));
  strcpy(mask_user.banstr, "user");
  memset(&mask_home, 0, sizeof(mask_home));
  strcpy(mask_home.banstr, "@home.example");
  memset(&mask_phone, 0, sizeof(mask_phone));
  strcpy(mask_phone.banstr, "@phone.example");
  user_init(&sender, "spammer", &link_a);
  user_init(&other, "other", &link_a);
  silence_chanmsgs = 0;
  nsent = nasked = 0;
  memset(sent_from, 0, sizeof(sent_from));
  memset(sent_to, 0, sizeof(sent_to));
  memset(sent_naming, 0, sizeof(sent_naming));
  memset(asked_about, 0, sizeof(asked_about));
  memset(asked_list, 0, sizeof(asked_list));
  return 0;
}

/** A session that sends: its primary ("user", real host home.example)
 * behind @a plink or ours, a device of it (real host phone.example)
 * behind @a dlink or ours, and a user of ours ("target") to write to. */
static void sending_session(struct fake_client *plink, struct fake_client *dlink)
{
  user_init(&primary, "user", plink);
  strcpy(primary.user.realhost, "home.example");
  user_init(&device, "user", dlink);
  make_device(&device, &primary);
  strcpy(device.user.realhost, "phone.example");
  user_init(&target, "target", NULL);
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

/** How often find_ban() was asked for @a list. */
static int asked_for(struct Ban *list)
{
  int i, n = 0;

  for (i = 0; i < nasked && i < 8; i++)
    if (asked_list[i] == list)
      n++;
  return n;
}

/* The session's own traffic is not judged by the primary's list.  The
 * primary (behind C) silences its own nick -- a mask as broad as *!*@*
 * does the same -- and a stranger; a device of the session is ours.  A
 * line for the device from the primary, or from another device of the
 * session, is not silenced and the primary's list is not asked; the
 * stranger's is. */
static void own_session_not_judged_by_primarys_list(void **state)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  user_init(&device2, "user", &link_a);
  make_device(&device2, &primary);
  mask_user.next = &mask_sender;
  primary.user.silence = &mask_user;

  assert_false(is_silenced(&primary.cli, &device.cli, 0));
  assert_false(is_silenced(&device2.cli, &device.cli, 0));
  assert_int_equal(asked_for(&mask_user), 0);
  assert_int_equal(nsent, 0);

  assert_true(is_silenced(&sender.cli, &device.cli, 0));
  assert_int_equal(asked_for(&mask_user), 1);
}

/* A device of ours writes to a user who silences the address its
 * primary connects from: the list is asked about the primary, so the
 * device is silenced as the primary is.  Nothing is sent back -- the
 * device is ours, and a line under the target toward the primary's
 * server would be for a client that sent nothing. */
static void device_sender_matched_as_its_primary(void **state)
{
  sending_session(&link_c, NULL);
  target.user.silence = &mask_home;

  assert_true(is_silenced(&device.cli, &target.cli, 0));
  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_about[0], &primary.cli);
  assert_int_equal(nsent, 0);
  /* as the primary itself is, from where it is */
  assert_true(is_silenced(&primary.cli, &target.cli, 0));
}

/* A mask on the device's own address silences nobody: no one but the
 * server ever sees that address. */
static void device_own_address_is_not_matched(void **state)
{
  sending_session(&link_c, NULL);
  target.user.silence = &mask_phone;

  assert_false(is_silenced(&device.cli, &target.cli, 0));
  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_about[0], &primary.cli);
  assert_int_equal(nsent, 0);
}

/* Another server's device, its line arriving under its own numeric: it
 * is matched as its primary, and the mask goes back the way the line
 * came, naming the line's source, as for any remote sender. */
static void remote_device_sender_matched_as_its_primary(void **state)
{
  sending_session(&link_c, &link_a);
  target.user.silence = &mask_home;

  assert_true(is_silenced(&device.cli, &target.cli, 0));
  assert_ptr_equal(asked_about[0], &primary.cli);
  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent_from[0], &target.cli);
  assert_ptr_equal(sent_to[0], &link_a.cli);
  assert_ptr_equal(sent_naming[0], &device.cli);
}

/* A channel message from a device is matched the same way. */
static void device_sender_channel_message_matched_as_its_primary(void **state)
{
  silence_chanmsgs = 1;
  sending_session(NULL, NULL);
  target.user.silence = &mask_home;

  assert_true(is_silenced(&device.cli, &target.cli, 1));
  assert_ptr_equal(asked_about[0], &primary.cli);
  target.user.silence = &mask_phone;
  assert_false(is_silenced(&device.cli, &target.cli, 1));
}

/* An orphan device (no primary) that sends is matched as itself. */
static void orphan_device_sender_matched_as_itself(void **state)
{
  sending_session(&link_c, NULL);
  device.user.alias_primary = NULL;
  target.user.silence = &mask_phone;

  assert_true(is_silenced(&device.cli, &target.cli, 0));
  assert_ptr_equal(asked_about[0], &device.cli);
}

/* ------------------------------------------------------------------ */
/* is_silenced_private()                                               */
/* ------------------------------------------------------------------ */

/** A session whose every list silences its own nick and the stranger:
 * the primary behind C, a device of ours, a second device behind A. */
static void silencing_session(void)
{
  user_init(&primary, "user", &link_c);
  user_init(&device, "user", NULL);
  make_device(&device, &primary);
  user_init(&device2, "user", &link_a);
  make_device(&device2, &primary);
  mask_user.next = &mask_sender;
  primary.user.silence = &mask_user;
  device.user.silence = &mask_user;
  device2.user.silence = &mask_user;
}

/* A message to oneself is never silenced, and no list is asked. */
static void private_to_oneself_is_never_judged(void **state)
{
  silencing_session();

  assert_false(is_silenced_private(&primary.cli, &primary.cli));
  assert_false(is_silenced_private(&device.cli, &device.cli));
  assert_int_equal(nasked, 0);
  assert_int_equal(nsent, 0);
}

/* Nor is one between a session's own connections: a device to its
 * primary (a device writing to its own nick), the primary to a device, a
 * device to another device.  No list is asked, the primary's or a
 * device's own, and no mask is sent back. */
static void private_within_a_session_is_never_judged(void **state)
{
  silencing_session();

  assert_false(is_silenced_private(&device.cli, &primary.cli));
  assert_false(is_silenced_private(&device2.cli, &primary.cli));
  assert_false(is_silenced_private(&primary.cli, &device.cli));
  assert_false(is_silenced_private(&device2.cli, &device.cli));
  assert_false(is_silenced_private(&device.cli, &device2.cli));
  assert_int_equal(nasked, 0);
  assert_int_equal(nsent, 0);
}

/* A stranger is judged: by the primary's list when the primary is
 * addressed, and by it again when a device is. */
static void private_from_a_stranger_is_judged(void **state)
{
  silencing_session();

  assert_true(is_silenced_private(&sender.cli, &primary.cli));
  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_about[0], &sender.cli);
  assert_true(is_silenced_private(&sender.cli, &device.cli));
  assert_int_equal(asked_for(&mask_user), 2);
  assert_false(is_silenced_private(&other.cli, &primary.cli));
}

/* A device that sends is asked about as its primary here too, on the
 * sender's server: a mask on the primary's address silences the device,
 * one on the device's own address silences nobody, and nothing is sent
 * back for a device of ours whose primary is another server's. */
static void private_device_sender_matched_as_its_primary(void **state)
{
  sending_session(&link_c, NULL);
  target.user.silence = &mask_home;

  assert_true(is_silenced_private(&device.cli, &target.cli));
  assert_int_equal(nasked, 1);
  assert_ptr_equal(asked_about[0], &primary.cli);
  assert_int_equal(nsent, 0);

  target.user.silence = &mask_phone;
  assert_false(is_silenced_private(&device.cli, &target.cli));
  assert_ptr_equal(asked_about[1], &primary.cli);
  assert_int_equal(nsent, 0);
}

/* The receiving server hands in the primary for another server's device
 * (ms_tagmsg(), the relay's receive side): the same client is asked
 * about, and the mask goes back toward the primary, as before. */
static void private_receive_side_judges_the_primary(void **state)
{
  sending_session(&link_c, &link_a);
  target.user.silence = &mask_home;

  assert_true(is_silenced_private(&primary.cli, &target.cli));
  assert_ptr_equal(asked_about[0], &primary.cli);
  assert_int_equal(nsent, 1);
  assert_ptr_equal(sent_from[0], &target.cli);
  assert_ptr_equal(sent_to[0], &link_c.cli);
  assert_ptr_equal(sent_naming[0], &primary.cli);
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
    cmocka_unit_test_setup(own_session_not_judged_by_primarys_list, setup),
    cmocka_unit_test_setup(device_sender_matched_as_its_primary, setup),
    cmocka_unit_test_setup(device_own_address_is_not_matched, setup),
    cmocka_unit_test_setup(remote_device_sender_matched_as_its_primary, setup),
    cmocka_unit_test_setup(device_sender_channel_message_matched_as_its_primary, setup),
    cmocka_unit_test_setup(orphan_device_sender_matched_as_itself, setup),
    cmocka_unit_test_setup(private_to_oneself_is_never_judged, setup),
    cmocka_unit_test_setup(private_within_a_session_is_never_judged, setup),
    cmocka_unit_test_setup(private_from_a_stranger_is_judged, setup),
    cmocka_unit_test_setup(private_device_sender_matched_as_its_primary, setup),
    cmocka_unit_test_setup(private_receive_side_judges_the_primary, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
