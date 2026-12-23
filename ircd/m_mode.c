/*
 * IRC - Internet Relay Chat, ircd/m_mode.c
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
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
 * $Id: m_mode.c 1818 2007-07-14 02:40:01Z isomer $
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

#include "handlers.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "match.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_user.h"
#include "send.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <stdlib.h>
#include <string.h>

int
m_mode(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  struct Channel *chptr = 0;
  struct ModeBuf mbuf;
  struct Membership *member;
  struct Membership *own_member;
  int hoflags = 0;
  int lb;

  if (parc < 2)
    return need_more_params(sptr, "MODE");

  if (!IsChannelName(parv[1]) || !(chptr = FindChannel(parv[1])))
  {
    struct Client *acptr;

    acptr = FindUser(parv[1]);
    if (!acptr)
    {
      send_reply(sptr, ERR_NOSUCHCHANNEL, parv[1]);
      return 0;
    }
    else if (sptr != acptr)
    {
      /* Aliases share their primary's session identity.  An alias
       * sending MODE for the primary's nick (which is the alias's
       * effective post-attach nick) is acting on its own user state.
       * set_user_mode has the matching carve-out at the parc < 3 and
       * parc >= 3 paths — but this earlier gate in m_mode also has to
       * let the alias through.  Pre-fix, MODE from an alias for the
       * primary's nick got ERR_USERSDONTMATCH here before ever
       * reaching set_user_mode. */
      if (!(cli_user(sptr) && cli_user(sptr)->alias_primary == acptr)) {
        send_reply(sptr, ERR_USERSDONTMATCH);
        return 0;
      }
    }

    if (!IsAnOper(sptr) && IsRestrictUMode(sptr))
      return 0;

    return set_user_mode(cptr, sptr, parc, parv, ALLOWMODES_ANY);
  }

  ClrFlag(sptr, FLAG_TS8);

  /* The setter's status: a device of ours acts by its primary's
   * (find_acting_member(), #305); whether it is on the channel at all is
   * its own membership. */
  own_member = find_member_link(chptr, sptr);
  member = find_acting_member(chptr, sptr);

  if (parc < 3) {
    char modebuf[MODEBUFLEN];
    char parabuf[MODEBUFLEN];

    lb = labeled_batch_start(sptr);
    *modebuf = *parabuf = '\0';
    modebuf[1] = '\0';
    channel_modes(sptr, modebuf, parabuf, sizeof(parabuf), chptr, own_member);
    send_reply(sptr, RPL_CHANNELMODEIS, chptr->chname, modebuf, parabuf);
    send_reply(sptr, RPL_CREATIONTIME, chptr->chname, chptr->creationtime);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (!member || (!IsChanOp(member) && !IsHalfOp(member))) {
    if (IsLocalChannel(chptr->chname) && HasPriv(sptr, PRIV_MODE_LCHAN)) {
      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_CHANNEL | /* Send mode to channel */
		    MODEBUF_DEST_HACK4));  /* Send HACK(4) notice */
      mode_parse(&mbuf, cptr, sptr, chptr, parc - 2, parv + 2,
		 (MODE_PARSE_SET |    /* Set the mode */
		  MODE_PARSE_FORCE),  /* Force it to take */
		  member);
      return modebuf_flush(&mbuf);
    } else
      mode_parse(0, cptr, sptr, chptr, parc - 2, parv + 2,
		 (own_member ? MODE_PARSE_NOTOPER : MODE_PARSE_NOTMEMBER), member);
    return 0;
  }

  hoflags = MODE_PARSE_SET;
  if (member && !IsChanOp(member) && IsHalfOp(member))
    hoflags |= MODE_PARSE_ISHALFOP|MODE_PARSE_NOTOPER;

  modebuf_init(&mbuf, sptr, cptr, chptr,
	       (MODEBUF_DEST_CHANNEL | /* Send mode to channel */
		MODEBUF_DEST_SERVER)); /* Send mode to servers */
  mode_parse(&mbuf, cptr, sptr, chptr, parc - 2, parv + 2, hoflags, member);
  return modebuf_flush(&mbuf);
}

int
ms_mode(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  struct Channel *chptr = 0;
  struct ModeBuf mbuf;
  struct Membership *member;

  if (parc < 3)
    return need_more_params(sptr, "MODE");

  if (IsLocalChannel(parv[1]))
    return 0;

  if (!(chptr = FindChannel(parv[1])))
  {
    struct Client *acptr;
    char numeric[8];

    /* A device's (alias's) user mode line is for its session's primary,
     * whatever the nick it names resolves to here: a rename of the primary
     * that crosses the line would otherwise drop it, or land it on the new
     * holder of that nick. */
    if (IsBouncerAlias(sptr) && cli_user(sptr)
        && cli_user(sptr)->alias_primary && !IsChannelName(parv[1]))
      acptr = cli_user(sptr)->alias_primary;
    else
      acptr = FindUser(parv[1]);
    if (!acptr)
    {
      return 0;
    }

    /* Alias→primary mode sync: when the alias's mode changes (e.g. from
     * OPER on the leaf, or a MODE the device typed), apply it to the
     * primary, our user, as a server's mode change: the device's server
     * applied the user rules. */
    if (IsBouncerAlias(sptr) && cli_user(sptr)
        && cli_user(sptr)->alias_primary == acptr) {
      /* The line names the primary by nick, and set_user_mode() looks a
       * server's target up as a NUMERIC first: a session whose nick is
       * another user's numeric would have its device's modes forced onto
       * that user.  The client found here is the one that is changed: it
       * is handed on by its own numeric. */
      char *nparv[MAXPARA + 2];
      int ni;
      int setting_oper = 0;
      char *mm;
      int mwhat = MODE_ADD;

      if (!MyUser(acptr)) {
        /* Not our user: the device's line goes on toward the primary's
         * server as it came, under the device's numeric.  Passed on as a
         * server's mode change (what this did), the primary's server took
         * no list for it and the session ended +o with no privileges; and
         * setting it on our copy first made us swallow the change when
         * that server announced it.  Our copy follows the announcement. */
        struct Client *toward = cli_from(acptr);

        if (toward != cptr && IsIRCv3Aware(toward)) {
          char rest[BUFSIZE] = "";

          for (ni = 2; ni < parc; ni++) {
            if (strlen(rest) + strlen(parv[ni]) + 2 > sizeof(rest))
              break;
            strcat(rest, " ");
            strcat(rest, parv[ni]);
          }
          sendcmdto_one(sptr, CMD_MODE, toward, "%s%s", parv[1], rest);
        }
        return 0;
      }

      ircd_snprintf(0, numeric, sizeof(numeric), "%s%s", NumNick(acptr));
      for (ni = 0; ni < parc && ni <= MAXPARA; ni++)
        nparv[ni] = parv[ni];
      nparv[1] = numeric;
      nparv[ni] = NULL;

      /* Check if +o is being set: the mode letters only (parv[2]), never
       * a mode's argument -- a host or an account is not a string of
       * mode letters. */
      for (mm = parc > 2 ? parv[2] : ""; *mm; mm++) {
        if (*mm == '+') mwhat = MODE_ADD;
        else if (*mm == '-') mwhat = MODE_DEL;
        else if (*mm == 'o' && mwhat == MODE_ADD) setting_oper = 1;
      }

      if (setting_oper && !IsOper(acptr)) {
        /* A device of our user opered on its own server.  That server
         * checked the name and the password against ITS Operator block
         * and sent the block's privileges for the device (PRIVS lines,
         * before this line): the session takes that list.
         *
         * Never a block of this server's config: the user did not
         * authenticate to one, most opers have an O:line on one server
         * only, and the first block here whose host mask matched (what
         * this did before) could grant privileges the user's own block
         * withholds (user, 2026-11-23).
         *
         * The primary gets the list first, so the mode change below
         * sees PRIV_PROPAGATE and the session sync hands the list to
         * our own devices; then the network is told the list under the
         * primary's numeric, the one the legacy servers and X3 know. */
        int rc;

        memcpy(&cli_privs(acptr), &cli_privs(sptr), sizeof(cli_privs(acptr)));
        /* The list before the mode line, as an /OPER sends them: a server
         * that mirrors the mode line onto its own devices has the list by
         * then. */
        client_sendtoserv_privs(acptr);
        rc = set_user_mode(cptr, cptr, parc, nparv,
                           ALLOWMODES_ANY | ALLOWMODES_ALIAS_SYNC);
        if (!IsAnOper(acptr)) {
          /* The mode change made no oper of it: no list either. */
          memset(&cli_privs(acptr), 0, sizeof(cli_privs(acptr)));
          sendcmdto_serv_butone(&me, CMD_PRIVS, NULL, "%C PRIV_NONE", acptr);
        }
        return rc;
      }

      /* Every other mode change of a device: applied as its server sent it. */
      return set_user_mode(cptr, cptr, parc, nparv,
                           ALLOWMODES_ANY | ALLOWMODES_ALIAS_SYNC);
    }

    if ((sptr != acptr) && !IsServer(sptr))
    {
      sendwallto_group_butone(&me, WALL_WALLOPS, 0,
                              "MODE for User %s from %s!%s", parv[1],
                              cli_name(cptr), cli_name(sptr));
      return 0;
    }
    /* By its numeric, as above. */
    ircd_snprintf(0, numeric, sizeof(numeric), "%s%s", NumNick(acptr));
    parv[1] = numeric;
    return set_user_mode(cptr, sptr, parc, parv, ALLOWMODES_ANY);
  }

  ClrFlag(sptr, FLAG_TS8);

  if (IsServer(sptr)) {
    if (find_conf_byhost(cli_confs(cptr), cli_name(sptr), CONF_UWORLD))
      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_CHANNEL | /* Send mode to clients */
		    MODEBUF_DEST_SERVER  | /* Send mode to servers */
		    MODEBUF_DEST_HACK4));  /* Send a HACK(4) message */
    else if (!feature_bool(FEAT_OPLEVELS))
      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_CHANNEL | /* Send mode to clients */
		    MODEBUF_DEST_SERVER  | /* Send mode to servers */
		    MODEBUF_DEST_HACK3));  /* Send a HACK(3) message */
    else
      /* Servers need to be able to op people who join using the Apass
       * or upass, as well as people joining a zannel, therefore we do
       * not generate HACK3 when oplevels are on. */
      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_CHANNEL | /* Send mode to clients */
		    MODEBUF_DEST_SERVER));   /* Send mode to servers */

    mode_parse(&mbuf, cptr, sptr, chptr, parc - 2, parv + 2,
	       (MODE_PARSE_SET    | /* Set the mode */
		MODE_PARSE_STRICT | /* Interpret it strictly */
		MODE_PARSE_FORCE),  /* And force it to be accepted */
	        NULL);
  } else {
    if (find_conf_byhost(cli_confs(cptr), cli_name(cli_user(sptr)->server), CONF_UWORLD) ||
        IsChannelService(sptr)) {
      modebuf_init(&mbuf, sptr, cptr, chptr,
                   (MODEBUF_DEST_CHANNEL | /* Send mode to clients */
                    MODEBUF_DEST_SERVER  | /* Send mode to servers */
                    MODEBUF_DEST_HACK4));  /* Send a HACK(4) message */
      mode_parse(&mbuf, cptr, sptr, chptr, parc - 2, parv + 2,
                 (MODE_PARSE_SET    | /* Set the mode */
                  MODE_PARSE_STRICT | /* Interpret it strictly */
                  MODE_PARSE_FORCE),  /* And force it to be accepted */
                  NULL);
    } else if (!(member = find_acting_member(chptr, sptr))   /* a device by its primary's status (#305) */
               || (!IsChanOp(member) && !IsHalfOp(member))) {
      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_SERVER |  /* Send mode to server */
		    MODEBUF_DEST_HACK2  |  /* Send a HACK(2) message */
		    MODEBUF_DEST_DEOP   |  /* Deop the source */
		    MODEBUF_DEST_BOUNCE)); /* And bounce the MODE */
      mode_parse(&mbuf, cptr, sptr, chptr, parc - 2, parv + 2,
		 (MODE_PARSE_STRICT |  /* Interpret it strictly */
		  MODE_PARSE_BOUNCE),  /* And bounce the MODE */
		  member);
    } else {
      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_CHANNEL | /* Send mode to clients */
		    MODEBUF_DEST_SERVER)); /* Send mode to servers */
      mode_parse(&mbuf, cptr, sptr, chptr, parc - 2, parv + 2,
		 (MODE_PARSE_SET    | /* Set the mode */
		  MODE_PARSE_STRICT | /* Interpret it strictly */
		  MODE_PARSE_FORCE),  /* And force it to be accepted */
		  member);
    }
  }

  return modebuf_flush(&mbuf);
}
