/*
 * IRC - Internet Relay Chat, ircd/m_account.c
 * Copyright (C) 2002 Kevin L. Mitchell <klmitch@mit.edu>
 *
 * See file AUTHORS in IRC package for additional names of
 * the programmers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 1, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 *
 * $Id: m_account.c 1271 2004-12-11 05:14:07Z klmitch $
 */

/*
 * m_functions execute protocol messages on this server:
 *
 *    cptr    is always NON-NULL, pointing to a *LOCAL* client
 *            structure (with an open socket connected!). This
 *            identifies the physical socket where the message
 *            originated (or which caused the m_function to be
 *            executed--some m_functions may call others...).
 *
 *    sptr    is the source of the message, defined by the
 *            prefix part of the message if present. If not
 *            or prefix not found, then sptr==cptr.
 *
 *            (!IsServer(cptr)) => (cptr == sptr), because
 *            prefixes are taken *only* from servers...
 *
 *            (IsServer(cptr))
 *                    (sptr == cptr) => the message didn't
 *                    have the prefix.
 *
 *                    (sptr != cptr && IsServer(sptr) means
 *                    the prefix specified servername. (?)
 *
 *                    (sptr != cptr && !IsServer(sptr) means
 *                    that message originated from a remote
 *                    user (not local).
 *
 *            combining
 *
 *            (!IsServer(sptr)) means that, sptr can safely
 *            taken as defining the target structure of the
 *            message in this server.
 *
 *    *Always* true (if 'parse' and others are working correct):
 *
 *    1)      sptr->from == cptr  (note: cptr->from == cptr)
 *
 *    2)      MyConnect(sptr) <=> sptr == cptr (e.g. sptr
 *            *cannot* be a local connection, unless it's
 *            actually cptr!). [MyConnect(x) should probably
 *            be defined as (x == x->from) --msa ]
 *
 *    parc    number of variable parameter strings (if zero,
 *            parv is allowed to be NULL)
 *
 *    parv    a NULL terminated list of parameter pointers,
 *
 *                    parv[0], sender (prefix string), if not present
 *                            this points to an empty string.
 *                    parv[1]...parv[parc-1]
 *                            pointers to additional parameters
 *                    parv[parc] == NULL, *always*
 *
 *            note:   it is guaranteed that parv[0]..parv[parc-1] are all
 *                    non-NULL pointers.
 */
#include "config.h"

#include "account_id.h"
#include "bouncer_session.h"
#include "client.h"
#include "history.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "msg.h"
#include "numnicks.h"
#include "s_misc.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "s_debug.h"
#include "s_user.h"
#include "send.h"
#include "metadata.h"
#include "channel.h"
#include "chathistory_presence.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <stdlib.h>
#include <string.h>

/*
 * decode the request id, as encoded in s_user.c (register_user):
 * request-id ::= <period> <fd> <period> <cookie>
 */
static struct Client *decode_auth_id(const char *id)
{
  const char *cookiestr;
  unsigned int fd, cookie;
  struct Client *cptr;

  if (!id)
    return NULL;
  if (id[0] != '.')
    return NULL;
  if (!(cookiestr = strchr(id + 1, '.')))
    return NULL;
  fd = atoi(id + 1);
  cookie = atoi(cookiestr + 1);
  Debug((DEBUG_DEBUG, "ACCOUNT auth id fd=%u cookie=%u", fd, cookie));

  /* Bounds-check the wire-supplied fd before indexing LocalClientArray
   * [MAXCONNECTIONS] (fd is unsigned, so >= also catches a negative-wrapped
   * value); MAXCONNECTIONS is the array bound, not HighestFd.  A cookie is
   * never 0 (auth_do_loc()); 0 is what a client has between PASS and its
   * request going out -- for good on a server port, where it has no User
   * either -- so it names nobody. */
  if (!cookie || fd >= MAXCONNECTIONS || !(cptr = LocalClientArray[fd])
      || !cli_loc(cptr) || cli_loc(cptr)->cookie != cookie)
    return NULL;
  return cptr;
}

/*
 * ms_account - server message handler
 *
 * parv[0] = sender prefix
 * parv[1] = numeric of client to act on
 * parv[2] = account name (12 characters or less)
 */
int ms_account(struct Client* cptr, struct Client* sptr, int parc,
	       char* parv[])
{
  struct Client *acptr;
  char type;
  int exit_ghost = 0;
  int services_rename = 0;      /* an M that renames the account (below) */

  if (parc < 3)
    return need_more_params(sptr, "ACCOUNT");

  if (!IsServer(sptr))
    return protocol_violation(cptr, "ACCOUNT from non-server %s",
			      cli_name(sptr));

  /* Channel-rename arbitration borrows this command for two lines that
   * are not account messages at all:
   *
   *   AC <user> R <cookie> <#chan> RENAME <new>   a server asks services
   *   AC <cookie> A|D RENAME [:<reason>]          services answer
   *
   * They are taken out here, before anything below can read the first as
   * an account stamp for <user> (the cookie as the account name, or the
   * letter R without EXTENDED_ACCOUNTS) or look the second's cookie up as
   * a numeric: this server relays the query toward services and the reply
   * toward the server named in the cookie, or completes its own request
   * (m_rename.c, "Services arbitration across servers").  This handler is
   * the SERVER slot of the ACCOUNT message only (parse.c: every other
   * slot is m_ignore) and the source was just checked to be a server, so
   * no user can inject either line. */
  if (rename_services_ac(cptr, sptr, parc, parv))
    return 0;

  if (feature_bool(FEAT_EXTENDED_ACCOUNTS)) {
    if (strlen(parv[2]) != 1)
      return protocol_violation(cptr, "ACCOUNT detected invalid subcommand token "
                                "'%s'. Old syntax maybe? See EXTENDED_ACCOUNTS F:line",
                                parv[2] ? parv[2] : "");

    type = parv[2][0];

    if (type == 'U' || type == 'M' || type == 'R') {
      /* General account changes (U=unregister, R=register, M=change account) */
      if (!(acptr = findNUser(parv[1])))
        return 0; /* Ignore ACCOUNT for a user that QUIT; probably crossed */

      if (type =='U') {
        if (!IsAccount(acptr))
          return protocol_violation(cptr, "User %s does not have an account set "
                                    "(ACCOUNT Removal)", cli_name(acptr));
        assert(0 != cli_user(acptr)->account[0]);

        exit_ghost = bounce_account_deauth_apply(acptr);
        /* Account bans (~a:) no longer match: the verdicts cached for the
         * removed account go (a member of ours; a remote one caches none
         * here). */
        if (MyConnect(acptr))
          member_ban_cache_clear(acptr);

        {
          char ac_msgid[64] = "";
          uint64_t ac_time = 0;
          if (feature_bool(FEAT_MSGID)) {
            if (cli_s2s_msgid(cptr)[0])
              ircd_strncpy(ac_msgid, cli_s2s_msgid(cptr), sizeof(ac_msgid));
            else
              generate_msgid(ac_msgid, sizeof(ac_msgid));
            /* The event's one time: the link's with its msgid, else the
             * minted msgid's. */
            ac_time = history_event_time_ms(cli_s2s_msgid(cptr)[0] ? cptr : NULL);
            sendcmdto_set_client_event(ac_msgid, ac_time);
          }
          /* account-notify: the observers, and the user's own
           * connections ("including themselves"). */
          sendcmdto_common_channels_capab_session(acptr, CMD_ACCOUNT, CAP_ACCNOTIFY,
                                                  "*");
          sendcmdto_set_client_msgid(NULL);

          /* Set S2S tags before relay so downstream servers reuse this msgid */
          if (ac_msgid[0]) {
            sendcmdto_set_s2s_tags(ac_time, ac_msgid);
            sendcmdto_want_s2s_tags(1);
          }
        }

        sendcmdto_serv_butone(sptr, CMD_ACCOUNT, cptr, "%C U", acptr);
        sendcmdto_set_client_msgid(NULL);   /* the time set_s2s_tags() armed */

        /* A local held ghost has nothing left to revive into once its
         * account is gone; it leaves now that the clear has been relayed
         * (exit first and the relay would name a client that no longer
         * exists). */
        if (exit_ghost) {
          ClearBouncerHold(acptr);
          exit_client(acptr, acptr, &me, "Account deauthorized");
          return 0;
        }
      } else if (type == 'R' || type == 'M') {
        if (parc < 4)
          return need_more_params(sptr, "ACCOUNT");

        if (type == 'R') {
          if (IsAccount(acptr))
            return protocol_violation(cptr, "ACCOUNT for already registered user %s "
                                      "(%s -> %s)", cli_name(acptr),
                                      cli_user(acptr)->account, parv[3]);
          assert(0 == cli_user(acptr)->account[0]);
        }

        if (strlen(parv[3]) > ACCOUNTLEN)
          return protocol_violation(cptr,
                                    "Received account (%s) longer than %d for %s; "
                                    "ignoring.",
                                    parv[3], ACCOUNTLEN, cli_name(acptr));

        if (ircd_strncmp(cli_user(acptr)->account, parv[3], ACCOUNTLEN) == 0)
          return 0;

        /* An M for a user that has an account is one of two things, told
         * apart by the line's SOURCE, which every relay keeps (this
         * function's and stock master's both relay with sptr): services
         * RENAMING the account (X3's RENAME, irc_rename(), from its own
         * server) -- the same owner under a new name -- or the user's OWN
         * server announcing that the user re-authenticated to a DIFFERENT
         * account (sasl_broadcast_account()).  Only the user's server can
         * announce its re-authentication, and a services server is never a
         * user's server (but its own clients').  This is the one rule:
         * everything below that treats the two differently reads it. */
        services_rename = type == 'M' && IsAccount(acptr)
                          && sptr != cli_user(acptr)->server;

        /* Load account-linked metadata BEFORE setting account flag.  A
         * login or a switch, of a client of ours or a remote one, empties
         * a storeless server's memory of the client (a remote one keeps
         * what its mode letters noted, metadata_load_account_ex()); a
         * services rename is the same account under a new name, and keeps
         * it (M8 fix round). */
        metadata_load_account_ex(acptr, parv[3], !services_rename);

        {
          int was_account = IsAccount(acptr) ? 1 : 0;   /* flag beyond bit 31: never store the mask in an int */
          char presence_old_acct[ACCOUNTLEN + 1];
          ircd_strncpy(presence_old_acct, cli_user(acptr)->account,
                       sizeof(presence_old_acct));

          ircd_strncpy(cli_user(acptr)->account, parv[3], ACCOUNTLEN + 1);
          SetAccount(acptr);
          /* Account bans (~a:) match by account: a member of ours forgets
           * the verdicts cached for its previous account.  (A remote
           * user's memberships cache nothing here.) */
          if (MyConnect(acptr))
            member_ban_cache_clear(acptr);

          /* Count this member's channels only on a false->true account
           * transition.  An account CHANGE ('M') arrives with the user
           * already counted -- the old unconditional loop double-counted
           * every re-login on every receiving server, leaking authusers
           * upward and desyncing the storage gate across the network. */
          if (!was_account)
            channel_account_adjust(acptr, +1);

          /* Strict-presence anchor transfer: R = session->account, with
           * the open interval's start.  An M: a services rename is the
           * same owner, so the start carries over; a switch is to an
           * account that was not there before, so it is present from now
           * on, never earlier. */
          if (!was_account)
            presence_anchor_transfer(acptr, cli_session_id(acptr), 1,
                                     cli_user(acptr)->account, 0);
          else
            presence_anchor_move(acptr, presence_old_acct, 0,
                                 cli_user(acptr)->account, 0,
                                 services_rename);

          /* A services rename ends the bouncer session of a primary of
           * ours.  A session is filed under the account it was made with
           * and found through its members' current account: left alone,
           * this server no longer found the session of the primary it
           * holds, its devices kept the old name, and after a split the
           * two halves burst the session under different accounts and the
           * nick collision killed both (#280).  Account names are not
           * reused and renames are not offered to users, so the session
           * does not follow the name: it ends here, under the name it was
           * filed under -- its devices leave, every server hears the usual
           * BS X -- and the primary carries on under the new name outside
           * any session.  (No device is renamed, here or elsewhere: the
           * alias update below finds a session through the primary's
           * current name, and there is none under the new one.)
           * A held ghost has no connection to carry on with: it leaves
           * below, once the change is relayed. */
          if (services_rename)
            exit_ghost = bounce_account_renamed(acptr, presence_old_acct);

          /* A switch announced for a client this server holds as a
           * connection of a bouncer session: the user's own server refuses
           * those (sasl_reauth_refused()), so only an older build, a race
           * or a bug sends it.  Applied all the same -- ignored, the
           * account would differ here from everywhere else -- and told:
           * the session and its devices stay on the old account.  No
           * repair is attempted. */
          if (was_account && !services_rename
              && (bounce_client_in_session(acptr) || IsBouncerHold(acptr))) {
            static time_t member_switch_rate;

            log_write(LS_USER, L_WARNING, 0, "ACCOUNT: %s changed the account "
                      "of %C, a connection of a bouncer session (%s), from %s "
                      "to %s: the session keeps the old account",
                      cli_name(sptr), acptr, cli_session_id(acptr),
                      presence_old_acct, cli_user(acptr)->account);
            sendto_opmask_butone_ratelimited(0, SNO_NETWORK, &member_switch_rate,
                                             "ACCOUNT: %s changed the account of "
                                             "%C, a connection of a bouncer "
                                             "session (%s), from %s to %s: the "
                                             "session keeps the old account",
                                             cli_name(sptr), acptr,
                                             cli_session_id(acptr),
                                             presence_old_acct,
                                             cli_user(acptr)->account);
          }
        }

        if (parc > 4) {
          cli_user(acptr)->acc_create = atoi(parv[4]);
          Debug((DEBUG_DEBUG, "Received timestamped account: account \"%s\", "
                 "timestamp %Tu", parv[3], cli_user(acptr)->acc_create));
        } else
          cli_user(acptr)->acc_create = 0;

        /* Fifth parameter: the Keycloak user id, compact.  Anything else
         * in that slot -- RENAME's marker, a value an older hop cut
         * short -- is not an id and leaves it unknown. */
        if (parc > 5 && account_id_valid(parv[5])) {
          ircd_strncpy(cli_user(acptr)->kc_id, parv[5], sizeof(cli_user(acptr)->kc_id));
          Debug((DEBUG_DEBUG, "Received account id %s for account \"%s\"",
                 cli_user(acptr)->kc_id, parv[3]));
        } else
          cli_user(acptr)->kc_id[0] = '\0';

        /* The aliases follow, once the primary carries the account's ts
         * and id (they take both with the name).  The primary's own server
         * tells the network (BX U account=); elsewhere that update may
         * have come first and left the aliases with the primary's previous
         * ts and id, so they catch up from it here -- either order ends
         * the same, and only one server broadcasts. */
        if (MyConnect(acptr))
          bounce_emit_alias_update(acptr, "account", cli_user(acptr)->account);
        else
          bounce_sync_alias_identity(acptr);

        {
          char ac_msgid[64] = "";
          uint64_t ac_time = 0;
          if (feature_bool(FEAT_MSGID)) {
            if (cli_s2s_msgid(cptr)[0])
              ircd_strncpy(ac_msgid, cli_s2s_msgid(cptr), sizeof(ac_msgid));
            else
              generate_msgid(ac_msgid, sizeof(ac_msgid));
            /* The event's one time: the link's with its msgid, else the
             * minted msgid's. */
            ac_time = history_event_time_ms(cli_s2s_msgid(cptr)[0] ? cptr : NULL);
            sendcmdto_set_client_event(ac_msgid, ac_time);
          }
          /* account-notify: the observers, and the user's own
           * connections ("including themselves"), before the host
           * changes below -- the line every one of them gets is the
           * same. */
          sendcmdto_common_channels_capab_session(acptr, CMD_ACCOUNT, CAP_ACCNOTIFY,
                                                  "%s", cli_user(acptr)->account);
          sendcmdto_set_client_msgid(NULL);

          if (ac_msgid[0]) {
            sendcmdto_set_s2s_tags(ac_time, ac_msgid);
            sendcmdto_want_s2s_tags(1);
          }
        }

        if (cli_user(acptr)->kc_id[0])
          sendcmdto_serv_butone(sptr, CMD_ACCOUNT, cptr, "%C %c %s %Tu %s",
                                acptr, type, parv[3], cli_user(acptr)->acc_create,
                                cli_user(acptr)->kc_id);
        else if (parc > 4)
          sendcmdto_serv_butone(sptr, CMD_ACCOUNT, cptr, "%C %c %s %s",
                                acptr, type, parv[3], parv[4]);
        else
          sendcmdto_serv_butone(sptr, CMD_ACCOUNT, cptr, "%C %c %s",
                                acptr, type, parv[3]);
        sendcmdto_set_client_msgid(NULL);   /* the time set_s2s_tags() armed */

        /* A held ghost whose session the rename ended has nothing left to
         * revive into, and no timer to end it: it leaves as a user does,
         * now that the change has been relayed (exit first and the relay
         * would name a client that no longer exists). */
        if (exit_ghost) {
          ClearBouncerHold(acptr);
          exit_client(acptr, acptr, &me, BOUNCE_RENAME_END_REASON);
          return 0;
        }
      }

      if (((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
           (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) &&
          IsHiddenHost(acptr))
        hide_hostmask(acptr);
      /* A login of our connection (services' AUTH, after registration):
       * it takes the account's modes, each change echoed with its M
       * line, after the AC above (push-2 final fix wave, I-1).  A no-op
       * for a remote user and after a logout (no account). */
      metadata_mode_sync_restore(acptr, 1);
      /* ... and joins no session.  A plaintext one under
       * BOUNCER_REQUIRE_TLS is told it is beside its account's, as a
       * registration is (once for the connection). */
      if (IsAccount(acptr))
        bounce_tls_login_beside(acptr, cli_account(acptr),
                                cli_user(acptr)->kc_id);
      return 0;
    } else if (type == 'C' || type == 'H' || type == 'S') {
      /* LOC requests, forward them and ignore them */
      if (((type == 'C') && (parc < 6)) || ((type == 'H') && (parc < 7)) ||
          ((type == 'S') && (parc < 8)))
        return need_more_params(sptr, "ACCOUNT");

      if (!(acptr = FindNServer(parv[1])) && !(acptr = findNUser(parv[1])))
        return 0; /* target not online, ignore */

      if (IsMe(acptr))
        return protocol_violation(cptr, "ACCOUNT check (%s %s %s%s%s)", parv[3],
                                  parv[4], parv[5], (parc>6 ? " ": ""),
                                  (parc>6 ? parv[6]: ""));
      if (parc>7)
        sendcmdto_one(sptr, CMD_ACCOUNT, acptr, "%s %s %s %s %s %s :%s",
                      parv[1], parv[2], parv[3], parv[4], parv[5], parv[6], parv[7]);
      else if (parc>6)
        sendcmdto_one(sptr, CMD_ACCOUNT, acptr, "%s %s %s %s %s :%s",
                      parv[1], parv[2], parv[3], parv[4], parv[5], parv[6]);
      else
        sendcmdto_one(sptr, CMD_ACCOUNT, acptr, "%s %s %s %s :%s",
                      parv[1], parv[2], parv[3], parv[4], parv[5]);
      return 0;
    } else if (type == 'A' || type == 'D') {
      /* LOC Replies (A=accept, D=deny).  A rename permission reply has
       * the same two letters, and carries the explicit RENAME
       * discriminator (parv[3]) so that its cookie is never looked up as
       * a server numeric here (F2); rename_services_ac() above has
       * already taken it. */
      if (parc < 3)
        return need_more_params(sptr, "ACCOUNT");

      /* First check if this is a server numeric (LOC reply) */
      acptr = FindNServer(parv[1]);

      if (!acptr)
        return 0; /* unknown numeric - ignore */

      /* LOC reply - need at least 4 params */
      if (parc < 4)
        return need_more_params(sptr, "ACCOUNT");

      if (!IsMe(acptr)) {
        /* in-transit message, forward it */
        sendcmdto_one(sptr, CMD_ACCOUNT, acptr, "%s %s %s%s%s", parv[1], parv[2],
                      parv[3], (parc > 4 ? " " : ""), (parc > 4 ? parv[4] : ""));
        return 0;
      }

      if (!(acptr = decode_auth_id(parv[3])))
        return 0; /* most probably, user disconnected */

      if (type == 'A') {
        /* Load account-linked metadata BEFORE setting account flag */
        metadata_load_account(acptr, cli_loc(acptr)->account);

        SetAccount(acptr);
        ircd_strncpy(cli_user(acptr)->account, cli_loc(acptr)->account,
                        ACCOUNTLEN + 1);

        /* No timestamp in the reply: none, not whatever an earlier login
         * of this connection left (as the R/M path above does). */
        cli_user(acptr)->acc_create = (parc > 4) ? atoi(parv[4]) : 0;
        cli_user(acptr)->kc_id[0] = '\0';   /* the reply from services carries no id */

        if ((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
            (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) {
          SetHiddenHost(acptr);
        }
      }

      sendcmdto_one(&me, CMD_NOTICE, acptr, "%C :AUTHENTICATION %s as %s", acptr,
                    type == 'A' ? "SUCCESSFUL" : "FAILED", cli_loc(acptr)->account);

      if (cli_auth(acptr))
        auth_end_loc(cli_auth(acptr));

      if (type == 'D') {
        sendcmdto_one(&me, CMD_NOTICE, acptr, "%C :Type \002/QUOTE PASS\002 "
                      "to connect anyway", acptr);
        return 0;
      }

      MyFree(cli_loc(acptr));

      /* Let registration go on.  Its result says whether acptr survived
       * it (CPTR_KILLED when registration exited the client, or a
       * bouncer revive freed it); cptr is the server link, so it must
       * not be returned from here. */
      if (cli_auth(acptr))
        auth_set_account(cli_auth(acptr), cli_user(acptr)->account);
      return 0;
    } else {
      return protocol_violation(cptr, "ACCOUNT sub-type '%s' not implemented",
                                parv[2]);
    }

    return 0;
  } else {
    if (!(acptr = findNUser(parv[1])))
      return 0; /* Ignore ACCOUNT for a user that QUIT; probably crossed */

    if (IsAccount(acptr))
      return protocol_violation(cptr, "ACCOUNT for already registered user %s "
                                "(%s -> %s)", cli_name(acptr),
                                cli_user(acptr)->account, parv[2]);

    assert(0 == cli_user(acptr)->account[0]);

    if (strlen(parv[2]) > ACCOUNTLEN)
      return protocol_violation(cptr,
                                "Received account (%s) longer than %d for %s; "
                                "ignoring.",
                                parv[2], ACCOUNTLEN, cli_name(acptr));

    if (parc > 3) {
      cli_user(acptr)->acc_create = atoi(parv[3]);
      Debug((DEBUG_DEBUG, "Received timestamped account: account \"%s\", "
             "timestamp %Tu", parv[2], cli_user(acptr)->acc_create));
    }

    /* Load account-linked metadata BEFORE setting account flag */
    metadata_load_account(acptr, parv[2]);

    ircd_strncpy(cli_user(acptr)->account, parv[2], ACCOUNTLEN + 1);
    SetAccount(acptr);
    if (MyConnect(acptr))
      member_ban_cache_clear(acptr);   /* account bans match it now */
    /* Chathistory-gate parity with the EXTENDED_ACCOUNTS branch: count
     * the member's channels (the !IsAccount bail above guarantees this
     * is a false->true transition). */
    channel_account_adjust(acptr, +1);
    /* Strict-presence anchor transfer: session -> account. */
    presence_anchor_transfer(acptr, cli_session_id(acptr), 1,
                             cli_user(acptr)->account, 0);

    {
      char ac_msgid[64] = "";
      uint64_t ac_time = 0;
      if (feature_bool(FEAT_MSGID)) {
        if (cli_s2s_msgid(cptr)[0])
          ircd_strncpy(ac_msgid, cli_s2s_msgid(cptr), sizeof(ac_msgid));
        else
          generate_msgid(ac_msgid, sizeof(ac_msgid));
        /* The event's one time: the link's with its msgid, else the
         * minted msgid's. */
        ac_time = history_event_time_ms(cli_s2s_msgid(cptr)[0] ? cptr : NULL);
        sendcmdto_set_client_event(ac_msgid, ac_time);
      }
      sendcmdto_common_channels_capab_session(acptr, CMD_ACCOUNT, CAP_ACCNOTIFY,
                                              "%s", cli_user(acptr)->account);
      sendcmdto_set_client_msgid(NULL);

      if (ac_msgid[0]) {
        sendcmdto_set_s2s_tags(ac_time, ac_msgid);
        sendcmdto_want_s2s_tags(1);
      }
    }

    if (((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
         (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) &&
        IsHiddenHost(acptr))
      hide_hostmask(acptr);

    sendcmdto_serv_butone(sptr, CMD_ACCOUNT, cptr,
                          cli_user(acptr)->acc_create ? "%C %s %Tu" : "%C %s",
                          acptr, cli_user(acptr)->account,
                          cli_user(acptr)->acc_create);
    sendcmdto_set_client_msgid(NULL);   /* the time set_s2s_tags() armed */
    /* Our connection's login: the account's modes (push-2 final fix
     * wave, I-1), as the extended form above. */
    metadata_mode_sync_restore(acptr, 1);
    /* ... and the plaintext login's NOTE, as there. */
    if (IsAccount(acptr))
      bounce_tls_login_beside(acptr, cli_account(acptr),
                              cli_user(acptr)->kc_id);
  }

  return 0;
}
