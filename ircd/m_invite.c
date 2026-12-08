/*
 * IRC - Internet Relay Chat, ircd/m_invite.c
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
 * $Id: m_invite.c 1485 2005-09-13 15:17:46Z entrope $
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

#include "capab.h"
#include "channel.h"
#include "client.h"
#include "history.h"
#include "forwarded_label.h"
#include "fwd_match.h"
#include "hash.h"
#include "history.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "list.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "s_user.h"
#include "send.h"
#include "struct.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */

/** The invite's one msgid and time, for every copy of it: the
 * invitee's INVITE, the invite-notify lines and the S2S INVITE lines.
 * A relayed invite (\a cptr a server link with the origin's tags
 * stashed) keeps the origin's; a local one mints.  Armed as the client
 * event (sendcmdto_set_client_event) until the handler clears it
 * (sendcmdto_set_client_msgid(NULL)). */
static void invite_event_start(struct Client *cptr, struct Client *sptr,
                               char *msgid, size_t len, uint64_t *ms)
{
  int relayed = cptr && !MyUser(sptr);

  msgid[0] = '\0';
  *ms = 0;
  if (!feature_bool(FEAT_MSGID))
    return;
  if (relayed && cli_s2s_msgid(cptr)[0])
    ircd_strncpy(msgid, cli_s2s_msgid(cptr), len);
  else
    generate_msgid(msgid, len);
  *ms = history_event_time_ms(relayed ? cptr : NULL);
  sendcmdto_set_client_event(msgid, *ms);
}

/** Arm the next server-bound INVITE with the invite's tags.  Each send
 * consumes them, so this precedes every one. */
static void invite_s2s_tags(const char *msgid, uint64_t ms)
{
  if (msgid[0])
    sendcmdto_set_s2s_tags(ms, msgid);
  sendcmdto_want_s2s_tags(1);
}

/*
 * m_invite - generic message handler
 *
 *   parv[0] - sender prefix
 *   parv[1] - user to invite
 *   parv[2] - channel name
 *
 * - INVITE now is accepted only if who does it is chanop (this of course
 *   implies that channel must exist and he must be on it).
 *
 * - On the other side it IS processed even if channel is NOT invite only
 *   leaving room for other enhancements like inviting banned ppl.  -- Nemesi
 *
 * - Invite with no parameters now lists the channels you are invited to.
 *                                                         - Isomer 23 Oct 99
 */
int m_invite(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Client *acptr;
  struct Channel *chptr;
  struct Membership *amember;
  int lb = labeled_batch_start(sptr);

  if (parc < 2 ) {
    /*
     * list the channels you have an invite to.
     */
    struct SLink *lp;
    for (lp = cli_user(sptr)->invited; lp; lp = lp->next)
      send_reply(cptr, RPL_INVITELIST, lp->value.chptr->chname);
    send_reply(cptr, RPL_ENDOFINVITELIST);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (parc < 3 || EmptyString(parv[2])) {
    if (lb) labeled_batch_end(sptr);
    return need_more_params(sptr, "INVITE");
  }

  if (!(acptr = FindUser(parv[1]))) {
    send_reply(sptr, ERR_NOSUCHNICK, parv[1]);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (!IsChannelName(parv[2])
      || !strIsIrcCh(parv[2])
      || !(chptr = FindChannel(parv[2]))) {
    send_reply(sptr, ERR_NOSUCHCHANNEL, parv[2]);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (!find_channel_member(sptr, chptr)) {
    send_reply(sptr, ERR_NOTONCHANNEL, chptr->chname);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (find_channel_member(acptr, chptr)) {
    send_reply(sptr, ERR_USERONCHANNEL, cli_name(acptr), chptr->chname);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  /* Op or halfop by the acting membership: a device of ours by its
   * primary's (find_acting_member(), #305). */
  if (!((amember = find_acting_member(chptr, sptr)) && !IsZombie(amember)
        && (IsChanOp(amember) || IsHalfOp(amember)))) {
    send_reply(sptr, ERR_CHANOPRIVSNEEDED, chptr->chname);
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  /* If we get here, it was a VALID and meaningful INVITE */

  if (IsAccountOnly(acptr) && !IsAccount(sptr) && !IsOper(sptr)) {
    send_reply(sptr, ERR_ACCOUNTONLY, cli_name(acptr), "INVITE", cli_name(acptr));
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (IsPrivDeaf(acptr) && !IsOper(sptr)) {
    send_reply(sptr, ERR_PRIVDEAF, cli_name(acptr), "INVITE", cli_name(acptr));
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (IsCommonChansOnly(acptr) && !IsAnOper(sptr) && !common_chan_count(acptr, sptr, 1)) {
    send_reply(sptr, ERR_COMMONCHANSONLY, cli_name(acptr), "INVITE");
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (check_target_limit(sptr, acptr, cli_name(acptr), 0)) {
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  send_reply(sptr, RPL_INVITING, cli_name(acptr), chptr->chname);

  if (cli_user(acptr)->away)
    send_reply(sptr, RPL_AWAY, cli_name(acptr), away_text_for(sptr, cli_user(acptr)->away));

  /* SILENCE last, answered as an invite that went out (#227): a silenced
   * INVITE that got no answer, or got one before the +R/+D/+q refusals,
   * would tell the sender.  Nothing reaches the target, its devices or
   * the channel (no invite-notify, no announce). */
  if (is_silenced_private(sptr, acptr)) {
    if (lb) labeled_batch_end(sptr);
    return 0;
  }

  if (!IsLocalChannel(chptr->chname) || MyConnect(acptr)) {
    char inv_msgid[64];
    uint64_t inv_ms;

    /* One msgid and time for every copy, the S2S lines included, so the
     * invitee's server and every member's server tell the same event. */
    invite_event_start(cptr, sptr, inv_msgid, sizeof(inv_msgid), &inv_ms);

    if (MyConnect(acptr)) {
      add_invite(acptr, chptr);   /* told below */
    } else {
      /* The user's server answers ERR_NOSUCHNICK if the user is gone: no
       * labeled WHOIS reply naming the nick is told from that meanwhile. */
      fwd_label_note_untracked(sptr, FWD_UNTRACKED_NOSUCHNICK);
      if (inv_msgid[0])
        sendcmdto_set_s2s_tags(inv_ms, inv_msgid);
      sendcmdto_one(sptr, CMD_INVITE, acptr, "%s %H %Tu", cli_name(acptr), chptr,
                    chptr->creationtime);
    }

    /* The invitee's copy is an event from the inviter, tagged as one
     * (sendcmdto_one_event(): @time, the invite's msgid, and @account
     * under account-tag -- "the account tag MUST be added to all
     * messages sent by the user"), never the invitee's own label or
     * open batch.  Sent once the msgid is armed, so it carries the one
     * the invite-notify copies carry. */
    if (MyConnect(acptr))
      sendcmdto_one_event(sptr, CMD_INVITE, acptr, 0, "%s %H",
                          cli_name(acptr), chptr);

    /* Send invite-notify to LOCAL channel members with the capability */
    if (feature_bool(FEAT_CAP_invite_notify))
      sendcmdto_channel_capab_butserv_butone(sptr, CMD_INVITE, chptr, sptr, 0,
                                             CAP_INVITENOTIFY, CAP_NONE,
                                             "%C %H", acptr, chptr);

    /* Propagate INVITE to remote servers that have channel members so
     * they can fan out invite-notify to their own locals via ms_invite.
     * Without this, remote CAP_INVITENOTIFY subscribers never see the
     * invite — the "butserv" local fanout above stays server-local and
     * the SKIP_NONOPS path below is intentionally narrower (ops only).
     * We broadcast to all member-servers here when invite_notify is on
     * and skip the narrower SKIP_NONOPS variant in that case since this
     * broadcast already carries the INVITE that each remote server's
     * ms_invite will use to emit its own RPL_ISSUEDINVITE if
     * FEAT_ANNOUNCE_INVITES is enabled. */
    if (feature_bool(FEAT_CAP_invite_notify)) {
      invite_s2s_tags(inv_msgid, inv_ms);
      sendcmdto_channel_servers_butone(sptr, NULL, TOK_INVITE, chptr, acptr, 0,
                                       "%s %H %Tu", cli_name(acptr),
                                       chptr, chptr->creationtime);
    }

    if (feature_bool(FEAT_ANNOUNCE_INVITES)) {
      /* Announce to channel operators on this server. */
      sendcmdto_channel_butserv_butone(&his, get_error_numeric(RPL_ISSUEDINVITE)->str,
                                       NULL, chptr, sptr, SKIP_NONOPS,
                                       "%H %C %C :%C has been invited by %C",
                                       chptr, acptr, sptr, acptr, sptr);
      /* Only propagate the S2S INVITE here if the invite_notify path
       * above didn't already do a full fanout. */
      if (!feature_bool(FEAT_CAP_invite_notify)) {
        invite_s2s_tags(inv_msgid, inv_ms);
        sendcmdto_channel_servers_butone(sptr, NULL, TOK_INVITE, chptr, acptr, SKIP_NONOPS,
                                         "%s %H %Tu", cli_name(acptr),
                                         chptr, chptr->creationtime);
      }
    }

    sendcmdto_set_client_msgid(NULL);
  }

  if (lb) labeled_batch_end(sptr);
  return 0;
}

/*
 * ms_invite - server message handler
 *
 *   parv[0] - sender prefix
 *   parv[1] - user to invite
 *   parv[2] - channel name
 *   parv[3] - (optional) channel timestamp
 *
 * - INVITE now is accepted only if who does it is chanop (this of course
 *   implies that channel must exist and he must be on it).
 *
 * - On the other side it IS processed even if channel is NOT invite only
 *   leaving room for other enhancements like inviting banned ppl.  -- Nemesi
 *
 * - Invite with no parameters now lists the channels you are invited to.
 *                                                         - Isomer 23 Oct 99
 *
 * - Invite with too-late timestamp, or with no timestamp from a bursting
 *   server, is silently discarded.                   - Entrope 19 Jan 05
 */
int ms_invite(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Client *acptr;
  struct Channel *chptr;
  time_t invite_ts;
  
  if (IsServer(sptr)) {
    /*
     * this will blow up if we get an invite from a server
     * we look for channel membership in sptr below. 
     */
    return protocol_violation(sptr,"Server attempting to invite");
  }
  if (parc < 3 || EmptyString(parv[2])) {
    /*
     * should have been handled upstream, ignore it.
     */
    protocol_violation(sptr,"Too few arguments to invite");
    return need_more_params(sptr,"INVITE");
  }
  if (!IsGlobalChannel(parv[2])) {
    /*
     * should not be sent
     */
    return protocol_violation(sptr, "Invite to a non-standard channel %s",parv[2]);
  }
  if (!(acptr = FindUser(parv[1]))) {
    send_reply(sptr, ERR_NOSUCHNICK, parv[1]);
    return 0;
  }

  if (!(chptr = FindChannel(parv[2]))) {
    /*
     * allow invites to non existent channels, bleah
     * avoid JOIN, INVITE, PART abuse
     */
    if (MyConnect(acptr))   /* an event for the invitee, as below */
      sendcmdto_one_event(sptr, CMD_INVITE, acptr, 0, "%C :%s", acptr, parv[2]);
    else
      sendcmdto_one(sptr, CMD_INVITE, acptr, "%C :%s", acptr, parv[2]);
    return 0;
  }

  if (parc > 3) {
    invite_ts = atoi(parv[3]);
    if (invite_ts > chptr->creationtime)
      return 0;
  } else if (IsBurstOrBurstAck(cptr))
    return 0;

  if (!IsChannelService(sptr) && !find_channel_member(sptr, chptr)) {
    send_reply(sptr, ERR_NOTONCHANNEL, chptr->chname);
    return 0;
  }

  if (find_channel_member(acptr, chptr)) {
    send_reply(sptr, ERR_USERONCHANNEL, cli_name(acptr), chptr->chname);
    return 0;
  }

  if (is_silenced_private(sptr, acptr))
    return 0;

  {
    char inv_msgid[64];
    uint64_t inv_ms;

    /* The origin's msgid and time (stashed from the S2S tags), for every
     * copy and for the onward S2S lines. */
    invite_event_start(cptr, sptr, inv_msgid, sizeof(inv_msgid), &inv_ms);

    if (MyConnect(acptr)) {
      add_invite(acptr, chptr);   /* told below */
    } else {
      if (inv_msgid[0])
        sendcmdto_set_s2s_tags(inv_ms, inv_msgid);
      sendcmdto_one(sptr, CMD_INVITE, acptr, "%s %H %Tu", cli_name(acptr), chptr,
                    chptr->creationtime);
    }

    /* The invitee's copy is an event from the inviter, tagged as one
     * (sendcmdto_one_event(): @time, the invite's msgid, and @account
     * under account-tag -- "the account tag MUST be added to all
     * messages sent by the user"), never the invitee's own label or
     * open batch.  Sent once the msgid is armed, so it carries the one
     * the invite-notify copies carry. */
    if (MyConnect(acptr))
      sendcmdto_one_event(sptr, CMD_INVITE, acptr, 0, "%s %H",
                          cli_name(acptr), chptr);

    /* Send invite-notify to LOCAL channel members with the capability */
    if (feature_bool(FEAT_CAP_invite_notify))
      sendcmdto_channel_capab_butserv_butone(sptr, CMD_INVITE, chptr, sptr, 0,
                                             CAP_INVITENOTIFY, CAP_NONE,
                                             "%C %H", acptr, chptr);

    /* Propagate INVITE to downstream servers with channel members so they
     * can fan out invite-notify locally. Mirrors the same fix in m_invite;
     * SKIP_NONOPS would drop servers whose only channel members are
     * non-ops with CAP_INVITENOTIFY. */
    if (feature_bool(FEAT_CAP_invite_notify)) {
      invite_s2s_tags(inv_msgid, inv_ms);
      sendcmdto_channel_servers_butone(sptr, NULL, TOK_INVITE, chptr, acptr, 0,
                                       "%s %H %Tu", cli_name(acptr), chptr,
                                       chptr->creationtime);
    }

    if (feature_bool(FEAT_ANNOUNCE_INVITES)) {
      /* Announce to channel operators on this server. */
      sendcmdto_channel_butserv_butone(&his, get_error_numeric(RPL_ISSUEDINVITE)->str,
                                       NULL, chptr, sptr, SKIP_NONOPS,
                                       "%H %C %C :%C has been invited by %C",
                                       chptr, acptr, sptr, acptr, sptr);
      /* Only propagate the SKIP_NONOPS variant if invite_notify isn't
       * already doing a full-servers broadcast above. */
      if (!feature_bool(FEAT_CAP_invite_notify)) {
        invite_s2s_tags(inv_msgid, inv_ms);
        sendcmdto_channel_servers_butone(sptr, NULL, TOK_INVITE, chptr, acptr, SKIP_NONOPS,
                                         "%s %H %Tu", cli_name(acptr), chptr,
                                         chptr->creationtime);
      }
    }

    sendcmdto_set_client_msgid(NULL);
  }

  return 0;
}
