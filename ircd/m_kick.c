/*
 * IRC - Internet Relay Chat, ircd/m_kick.c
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
 * $Id: m_kick.c 1893 2008-11-18 03:18:46Z entrope $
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

#include "bouncer_session.h"
#include "channel.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "send.h"
#include "ircd_features.h"
#include "history.h"
#include "history_trim_codec.h"
#include "chathistory_presence.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <sys/time.h>
#include <time.h>

#ifdef USE_ROCKSDB
/** Store one KICK row in the history database, its content
 * "victim :reason" per the event-playback spec.
 *
 * Every server that delivers a KICK to its members stores it, each into
 * its own store: the kicker's server (m_kick), every server the KICK is
 * relayed to that holds the victim (ms_kick), and a server that kicks on
 * its own (the burst's Net Rider pass, the D.2 swap).  All of them store
 * under the one msgid and time minted at the origin, so a federated merge
 * -- which deduplicates by msgid -- shows the event once.  The row is what
 * this server's members saw live: the source they saw (&his for a server)
 * and the victim as resolved here.  A KICK the channel was not shown (of a
 * +D member not yet shown: m_kick, ms_kick) is not stored at all.
 *
 * Every store passes the one gate every channel row passes
 * (channel_store_wanted, W5 Task 13), judged by the caller while the victim
 * is still a member (\a wanted): the kicker's server, the Net Rider pass
 * and the swap kick made the KICK here (ours), so they need no member of
 * their own; a relayed KICK (ms_kick) needs a member of ours, and, checked
 * before make_zombie(), a KICK of this server's only member still has one.
 * The channel's own storage rule (channel_store_open: +P,
 * CHATHISTORY_REQUIRE_AUTH) is judged then too, with the victim still
 * counted -- the Net Rider rows are stored after the riders left, under the
 * decision made at each KICK (fix round 1, m1).  +P is checked again here,
 * at store time: a BURST's +P lands between a Net Rider KICK and its row.
 *
 * @param[in] src Who kicked, as the members saw it (&his for a server).
 * @param[in] chptr Channel; its live incarnation is stamped on the row.
 * @param[in] victim The kicked member's nick.
 * @param[in] comment Kick reason.
 * @param[in] msgid The event's msgid, or NULL to mint one here.
 * @param[in] event_ms The event's time, or 0 for the mint time.
 * @param[in] wanted The caller's channel_store_wanted() for this KICK.
 */
void channel_store_kick(struct Client *src, struct Channel *chptr,
                        const char *victim, const char *comment,
                        const char *msgid, uint64_t event_ms, int wanted)
{
  char timestamp[32];
  char fallback_msgid[64];
  const char *use_msgid;
  char sender[HISTORY_SENDER_LEN];
  char kick_text[512];
  char owner[HTC_OWNER_MAX];
  const char *account;

  if (!history_is_available())
    return;

  /* Check if chathistory storage is enabled */
  if (!feature_bool(FEAT_CHATHISTORY_STORE))
    return;

  /* Check if channel has +P (no storage) mode */
  if (chptr->mode.exmode & EXMODE_NOSTORAGE)
    return;

  /* The storage gate, as the caller judged it (see above) */
  if (!wanted)
    return;

  /* The event's msgid, so clients and federated merges deduplicate */
  if (msgid && msgid[0])
    use_msgid = msgid;
  else
    use_msgid = generate_msgid(fallback_msgid, sizeof(fallback_msgid));

  /* Row time: the event's one time (the S2S tag time the caller already
   * put on the wire), else the mint time of the msgid chosen above. */
  history_format_ms(timestamp, sizeof(timestamp),
                    event_ms ? event_ms : history_event_time_ms(NULL));

  /* Build sender string: nick!user@host */
  if (cli_user(src))
    ircd_snprintf(0, sender, sizeof(sender), "%s!%s@%s",
                  cli_name(src),
                  cli_user(src)->username,
                  cli_user(src)->host);
  else
    ircd_strncpy(sender, cli_name(src), sizeof(sender) - 1);

  /* Get account name if logged in */
  account = (cli_user(src) && cli_user(src)->account[0])
            ? cli_user(src)->account : NULL;
  /* The row's trim owner: the client whose account it carries. */
  history_owner_of(owner, sizeof(owner), src);

  /* Build kick text: "kicked_nick :reason" */
  ircd_snprintf(0, kick_text, sizeof(kick_text), "%s :%s",
                victim, comment ? comment : "");

  /* Store in database */
  history_store_message(use_msgid, timestamp, chptr->chname, NULL, sender,
                        account, HISTORY_KICK, kick_text, NULL, owner);
}
#endif /* USE_ROCKSDB */

/*
 * m_kick - generic message handler
 *
 * parv[0] = sender prefix
 * parv[1] = channel
 * parv[2] = client to kick
 * parv[parc-1] = kick comment
 */
int m_kick(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  struct Client *who;
  struct Channel *chptr;
  struct Membership *member = 0;
  struct Membership* member2;
  char *name, *comment;

  ClrFlag(sptr, FLAG_TS8);

  if (parc < 3 || *parv[1] == '\0')
    return need_more_params(sptr, "KICK");

  name = parv[1];

  /* simple checks */
  if (!(chptr = get_channel(sptr, name, CGT_NO_CREATE)))
    return send_reply(sptr, ERR_NOSUCHCHANNEL, name);

  /* The kicker's status: a device of ours acts by its primary's
   * (find_acting_member(), #305). */
  if (!(member2 = find_acting_member(chptr, sptr)) || IsZombie(member2)
      || !(IsChanOp(member2) || IsHalfOp(member2)))
    return send_reply(sptr, ERR_CHANOPRIVSNEEDED, name);

  if (!(who = find_chasing(sptr, parv[2], 0)))
    return 0; /* find_chasing sends the reply for us */

  /* Don't allow the channel service to be kicked */
  if (IsChannelService(who) && IsService(cli_user(who)->server))
    return send_reply(sptr, ERR_ISCHANSERVICE, cli_name(who), chptr->chname, "a network service");
  /* A device's own nick is its primary's: kicking it is the session
   * kicking itself (#305), as mode_parse() takes a device's MODE on it. */
  if (IsChannelService(who) && !IsXtraOp(sptr) && (who!=sptr)
      && !(IsBouncerAlias(sptr) && cli_alias_primary(sptr) == who))
    return send_reply(sptr, ERR_ISCHANSERVICE, cli_name(who), chptr->chname, "a IRC operator");

  /* Prevent kicking opers from local channels -DM- */
  if (IsLocalChannel(chptr->chname) && HasPriv(who, PRIV_DEOP_LCHAN))
    return send_reply(sptr, ERR_ISOPERLCHAN, cli_name(who), chptr->chname);

  /* check if kicked user is actually on the channel */
  if (!(member = find_member_link(chptr, who)) || IsZombie(member))
    return send_reply(sptr, ERR_USERNOTINCHANNEL, cli_name(who), chptr->chname);

  /* Redirect alias KICK to primary — kicking an alias alone would desync */
  if (IsMemberAlias(member)) {
    struct Client *primary = cli_alias_primary(who);

    /* An orphan device (no primary): answered by the name asked for, not
     * the missing primary's. */
    if (!primary || !(member = find_member_link(chptr, primary)) || IsZombie(member))
      return send_reply(sptr, ERR_USERNOTINCHANNEL, cli_name(who), chptr->chname);
    who = primary;
  }

  /* Prevent halfops from kicking ops */
  if (IsChanOp(member) && IsHalfOp(member2) && !IsChanOp(member2))
    return send_reply(sptr, ERR_HALFCANTKICKOP, name);

  /* Don't allow to kick member with a higher op-level,
   * or members with the same op-level unless both are MAXOPLEVEL.
   */
  if (OpLevel(member) < OpLevel(member2)
      || (OpLevel(member) == OpLevel(member2)
          && OpLevel(member) < MAXOPLEVEL))
    return send_reply(sptr, ERR_NOTLOWEROPLEVEL, cli_name(who), chptr->chname,
	OpLevel(member2), OpLevel(member), "kick",
	OpLevel(member) == OpLevel(member2) ? "the same" : "a higher");

  if (parc > 3)
    /* We rely on ircd_snprintf to truncate the comment */
    comment = EmptyString(parv[parc - 1]) ? parv[0] : parv[parc - 1];
  else
    comment = parv[0];

  /* UTF8ONLY enforcement on kick reason (only if custom comment provided) */
  if (parc > 3 && comment != parv[0] &&
      feature_bool(FEAT_UTF8ONLY) && !string_is_valid_utf8(comment)) {
    if (feature_bool(FEAT_UTF8ONLY_STRICT)) {
      send_fail(sptr, "KICK", "INVALID_UTF8", NULL,
                "Kick reason contains invalid UTF-8 and was rejected");
      return 0;
    }
    /* Warn mode: sanitize the kick reason */
    string_sanitize_utf8(parv[parc - 1]);
    comment = parv[parc - 1];  /* Re-assign after sanitization */
    send_warn(sptr, "KICK", "INVALID_UTF8", NULL,
              "Kick reason contained invalid UTF-8 and was sanitized");
  }

  /* Unified msgid: reuse the incoming S2S msgid (remote kicks), else
   * mint -- so every server's delivery, storage and onward relay share
   * one id instead of a per-hop re-mint. */
  {
    char kick_msgid[64] = "";
    uint64_t kick_ms = 0;
    if (feature_bool(FEAT_MSGID)) {
      if (cptr && !MyUser(sptr) && cli_s2s_msgid(cptr)[0])
        ircd_strncpy(kick_msgid, cli_s2s_msgid(cptr), sizeof(kick_msgid));
      else
        generate_msgid(kick_msgid, sizeof(kick_msgid));
      /* The event's ONE time: the origin's tag time for a relayed kick,
       * else the mint time.  Row, live @time, S2S @time and the presence
       * close all use it (audit 2026-09-06 #16). */
      kick_ms = history_event_time_ms(cptr && !MyUser(sptr) ? cptr : NULL);
      sendcmdto_set_client_event(kick_msgid, kick_ms);
    }

  if (!IsLocalChannel(name)) {
    if (kick_msgid[0])
      sendcmdto_set_s2s_tags(kick_ms, kick_msgid);
    sendcmdto_want_s2s_tags(1);
    sendcmdto_serv_butone(sptr, CMD_KICK, cptr, "%H %C :%s", chptr, who,
			  comment);
  }

    if (IsDelayedJoin(member)) {
      /* If it's a delayed join, only send the KICK to the person doing
       * the kicking and the victim's own connections here (the user and
       * its session's devices: channel_kick_hidden).  Tagged as the channel's copies of a
       * KICK are (the kick's msgid and @time); the kicker is shown the
       * hidden member's JOIN first, under that JOIN's own msgid and
       * time, and a labeled KICK gets both lines in one batch. */
      int lb = labeled_batch_start(cptr);

      channel_kick_hidden(chptr, sptr, who, comment);
      if (member->join_msgid[0])
        sendcmdto_set_client_event(member->join_msgid,
                                   (uint64_t)member->join_tv.tv_sec * 1000
                                   + member->join_tv.tv_usec / 1000);
      else
        sendcmdto_set_client_msgid(NULL);
      if (CapRecipientHas(sptr, CAP_EXTJOIN))
        sendcmdto_one_event(who, CMD_JOIN, sptr, 1, "%H %s :%s", chptr,
                            IsAccount(who) ? cli_account(who) : "*", cli_info(who));
      else
        sendcmdto_one_event(who, CMD_JOIN, sptr, 1, "%H", chptr);
      if (kick_msgid[0])
        sendcmdto_set_client_event(kick_msgid, kick_ms);
      else
        sendcmdto_set_client_msgid(NULL);
      sendcmdto_one_event(sptr, CMD_KICK, sptr, 1, "%H %C :%s", chptr, who, comment);
      if (lb)
        labeled_batch_end(cptr);
      CheckDelayedJoins(chptr);
    } else
      /* The kicker's own copy answers its KICK (its label). */
      sendcmdto_channel_butserv_respond(sptr, CMD_KICK, chptr, cptr, 0,
                                        "%H %C :%s", chptr, who, comment);

    sendcmdto_set_client_msgid(NULL);

#ifdef USE_ROCKSDB
    /* Store KICK event in history — same msgid as broadcast.  History is
     * what the channel saw live: a +D member it never showed was kicked
     * in front of the kicker and the victim only, so no row. */
    if (!IsDelayedJoin(member))
      channel_store_kick(sptr, chptr, cli_name(who), comment,
                         kick_msgid[0] ? kick_msgid : NULL, kick_ms,
                         channel_store_wanted(chptr, 1));   /* ours */
#endif
    /* The victim's presence interval closes at the kick's time, not at
     * whenever make_zombie's removal happens to run (P2). */
    presence_set_event_time(kick_msgid[0] ? presence_event_time(kick_msgid, kick_ms) : 0);
  }

  make_zombie(member, who, cptr, sptr, chptr);
  presence_set_event_time(0);

  return 0;
}

/*
 * ms_kick - server message handler
 *
 * parv[0] = sender prefix
 * parv[1] = channel
 * parv[2] = client to kick
 * parv[parc-1] = kick comment
 */
int ms_kick(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  struct Client *who;
  struct Client *victim;
  struct Channel *chptr;
  struct Membership *member = 0, *sptr_link = 0;
  char *name, *comment;

  ClrFlag(sptr, FLAG_TS8);

  if (parc < 3 || *parv[1] == '\0')
    return need_more_params(sptr, "KICK");

  name = parv[1];
  comment = parv[parc - 1];

  /* figure out who gets kicked from what */
  if (IsLocalChannel(name) ||
      !(chptr = get_channel(sptr, name, CGT_NO_CREATE)) ||
      !(who = findNUser(parv[2])))
    return 0;

  /* Redirect alias KICK to primary */
  if (IsBouncerAlias(who) && cli_alias_primary(who))
    who = cli_alias_primary(who);

  /* We go ahead and pass on the KICK for users not on the channel */
  member = find_member_link(chptr, who);
  if (member && IsZombie(member))
  {
    /* We might get a KICK from a zombie's own server because the user
     * net-rode during a burst (which always generates a KICK) *and*
     * was kicked via another server.  In that case, we must remove
     * the user from the channel.
     */
    if (sptr == cli_user(who)->server)
    {
      /* Presence closes at the KICK's own HLC stamp (the origin's). */
      presence_set_event_time(presence_event_time(cli_s2s_msgid(cptr),
                                                  history_event_time_ms(cptr)));
      remove_user_from_channel(who, chptr);
      presence_set_event_time(0);
    }
    /* Otherwise, we treat zombies like they are not channel members. */
    member = 0;
  }

  /* The client whose membership the KICK is about: the one it names --
   * except a same-link successor that is not in the channel while the
   * client it stands beside is (bounce_successor_predecessor()).  Every
   * server that names the successor in a channel holds the two as one
   * user: the server that merged them, which kept the successor out of
   * the channel (Net Rider) and names the only one of the two it still
   * has as a user, and a legacy server, which renumbered the face it
   * held (BX P) and whose operator kicks the nick.  What leaves the
   * channel here is the membership the other still holds; from another
   * link than its own it is a zombie until its side's word, as any
   * member kicked from the far side, and the line that settles the pair
   * does not hand a zombie's channel over.  The KICK is passed on, and
   * judged for the HACK notices, as it came: naming the successor. */
  victim = who;
  if (!member) {
    struct Client *beside = bounce_successor_predecessor(who);
    struct Membership *bm = beside ? find_member_link(chptr, beside) : 0;

    if (bm && !IsZombie(bm) && !IsMemberAlias(bm)) {
      member = bm;
      victim = beside;
    }
  }

  /* Send HACK notice, but not for servers in BURST */
  /* 2002-10-17: Don't send HACK if the users local server is kicking them */
  if (IsServer(sptr) &&
      !IsBurstOrBurstAck(sptr) &&
      sptr!=cli_user(who)->server)
    sendto_opmask_butone(0, SNO_HACK4, "HACK: %C KICK %H %C %s", sptr, chptr,
			 who, comment);

  /* Unless someone accepted it downstream (or the user isn't on the channel
   * here), if kicker is not on channel, or if kicker is not a channel
   * operator, bounce the kick
   */
  if (!IsServer(sptr) && !IsChannelService(sptr) && member && cli_from(who) != cptr &&
      /* A device by its primary's status (find_acting_member(), #305),
       * as its own server judged it. */
      (!(sptr_link = find_acting_member(chptr, sptr)) ||
        (!IsChanOp(sptr_link) && !IsHalfOp(sptr_link)))) {
    sendto_opmask_butone(0, SNO_HACK2, "HACK: %C KICK %H %C %s", sptr, chptr,
			 who, comment);

    sendcmdto_one(who, CMD_JOIN, cptr, "%H", chptr);

    /* Reop/revoice member */
    if (IsChanOp(member) || IsHalfOp(member) ||HasVoice(member)) {
      struct ModeBuf mbuf;

      modebuf_init(&mbuf, sptr, cptr, chptr,
		   (MODEBUF_DEST_SERVER |  /* Send mode to a server */
		    MODEBUF_DEST_DEOP   |  /* Deop the source */
		    MODEBUF_DEST_BOUNCE)); /* And bounce the MODE */

      if (IsChanOp(member))
	modebuf_mode_client(&mbuf, MODE_DEL | MODE_CHANOP, who, OpLevel(member));
      if (IsHalfOp(member))
        modebuf_mode_client(&mbuf, MODE_DEL | MODE_HALFOP, who, MAXOPLEVEL + 1);
      if (HasVoice(member))
	modebuf_mode_client(&mbuf, MODE_DEL | MODE_VOICE, who, MAXOPLEVEL + 1);

      modebuf_flush(&mbuf);
    }
  } else {
    /* Reuse incoming S2S msgid or generate new */
    char kick_msgid[64] = "";
    uint64_t kick_time_ms = 0;
    if (feature_bool(FEAT_MSGID)) {
      if (cli_s2s_msgid(cptr)[0]) {
        ircd_strncpy(kick_msgid, cli_s2s_msgid(cptr), sizeof(kick_msgid));
        kick_time_ms = cli_s2s_time_ms(cptr);
      } else
        generate_msgid(kick_msgid, sizeof(kick_msgid));
    }

    /* Propagate kick with consistent S2S msgid... */
    if (kick_msgid[0]) {
      if (!kick_time_ms)
        kick_time_ms = history_event_time_ms(NULL);  /* mint time */
      sendcmdto_set_s2s_tags(kick_time_ms, kick_msgid);
    }
    sendcmdto_want_s2s_tags(1);
    sendcmdto_serv_butone(sptr, CMD_KICK, cptr, "%H %C :%s", chptr, who,
			  comment);

    if (member) { /* and tell the channel about it */
      if (kick_msgid[0])
        sendcmdto_set_client_event(kick_msgid, kick_time_ms);

      if (IsDelayedJoin(member)) {
        /* Only the victim's own connections here knew it was a member:
         * the user if it is ours, its session's devices whether it is or
         * not (H9 fix round: a device here of a remote member kept the
         * channel). */
        channel_kick_hidden(chptr, IsServer(sptr) ? &his : sptr, victim,
                            comment);
      } else {
        sendcmdto_channel_butserv_butone(IsServer(sptr) ? &his : sptr, CMD_KICK,
                                         chptr, NULL, 0, "%H %C :%s", chptr,
                                         victim, comment);
      }

      sendcmdto_set_client_msgid(NULL);

#ifdef USE_ROCKSDB
      /* Our members saw it: the row, under the origin's msgid and time,
       * as they saw it (a server's KICK from the hidden server).  Not for
       * a +D member the channel never showed: only the victim was told.
       * Relayed (ours = 0): stored only while a member of ours is in the
       * channel -- here, before make_zombie() below, so a local victim
       * still counts (W5 Task 13). */
      if (!IsDelayedJoin(member))
        channel_store_kick(IsServer(sptr) ? &his : sptr, chptr,
                           cli_name(victim), comment,
                           kick_msgid[0] ? kick_msgid : NULL,
                           kick_time_ms, channel_store_wanted(chptr, 0));
#endif
      presence_set_event_time(kick_msgid[0] ? presence_event_time(kick_msgid, kick_time_ms) : 0);
      make_zombie(member, victim, cptr, sptr, chptr);
      presence_set_event_time(0);
    }
  }

  return 0;
}
