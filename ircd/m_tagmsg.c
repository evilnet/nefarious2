/*
 * IRC - Internet Relay Chat, ircd/m_tagmsg.c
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
#include "chathistory.h"
#include "client.h"
#include "hash.h"
#include "history.h"
#include "history_trim_codec.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "send.h"
#include "handlers.h"
#include "s_user.h"
#include "ircd_relay.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <string.h>
#include <sys/time.h>

/** Check if client_tags contains only ephemeral tags (+typing).
 * Returns 1 if ALL tags are ephemeral (should skip storage), 0 otherwise.
 * A TAGMSG with both +typing and +draft/react should still be stored.
 */
static int has_only_ephemeral_tags(const char *tags)
{
  const char *p = tags;

  if (!tags || !*tags)
    return 1;

  while (p && *p) {
    const char *sep = strchr(p, ';');
    size_t taglen = sep ? (size_t)(sep - p) : strlen(p);

    /* Check if this tag is +typing or +typing=* */
    if (taglen < 7 || strncmp(p, "+typing", 7) != 0 ||
        (taglen > 7 && p[7] != '=')) {
      return 0;  /* Found a non-ephemeral tag */
    }
    p = sep ? sep + 1 : NULL;
  }
  return 1;
}

/**
 * Store a TAGMSG in channel history for event-playback.
 * TAGMSG content is stored as the client-only tags.
 * @param[in] ours 1 for a local client's TAGMSG (m_tagmsg), 0 for a
 *            relayed one (ms_tagmsg): the storage gate's "made here".
 */
static void store_tagmsg_history(struct Client *sptr, struct Channel *chptr,
                                  const char *client_tags,
                                  const char *broadcast_msgid, uint64_t event_ms,
                                  int ours)
{
  char timestamp[32];
  char fallback_msgid[64];
  const char *msgid;
  char sender[HISTORY_SENDER_LEN];
  char owner[HTC_OWNER_MAX];
  const char *account;

  /* A store needs its backend; a storeless server (CHATHISTORY_STORE
   * off, so started with no backend at all) forwards below instead and
   * must not stop here (issue 315). */
  if (feature_bool(FEAT_CHATHISTORY_STORE) ? !history_is_available()
      : !feature_bool(FEAT_CHATHISTORY_WRITE_FORWARD))
    return;

  /* No event-playback gate: TAGMSG is always SENT in history replies
   * (should_send_message_type) and its msgid must always be anchorable. */

  /* Filter ephemeral tags — typing indicators are not meaningful in history.
   * Only skip if ALL tags are ephemeral; a TAGMSG with both +typing and
   * +draft/react should still be stored for the reaction. */
  if (has_only_ephemeral_tags(client_tags))
    return;

  /* Check if channel has +P (no storage) mode */
  if (chptr->mode.exmode & EXMODE_NOSTORAGE)
    return;

  /* Check if sender has +Y (no storage) user mode */
  if (IsNoStorage(sptr))
    return;

  /* A store keeps the row only past the one gate every channel row
   * passes (channel_store_wanted, W5 Task 13): a local client's TAGMSG,
   * or a member of ours in the channel now; and the
   * CHATHISTORY_REQUIRE_AUTH rule.  The write-forward below passes the
   * interest half only (channel_forward_wanted): the store it reaches
   * keeps a storeless server's channels, but a TAGMSG this server only
   * relays toward others is theirs to store or forward. */
  if (feature_bool(FEAT_CHATHISTORY_STORE) ? !channel_store_wanted(chptr, ours)
      : !channel_forward_wanted(chptr, ours))
    return;

  /* Use broadcast msgid so clients can deduplicate */
  if (broadcast_msgid && broadcast_msgid[0])
    msgid = broadcast_msgid;
  else
    msgid = generate_msgid(fallback_msgid, sizeof(fallback_msgid));

  /* Row time: the origin's S2S tag time for a relayed TAGMSG, else the
   * mint time of the msgid chosen above. */
  history_format_ms(timestamp, sizeof(timestamp),
                    event_ms ? event_ms : history_event_time_ms(NULL));

  /* Build sender string: nick!user@host */
  if (cli_user(sptr))
    ircd_snprintf(0, sender, sizeof(sender), "%s!%s@%s",
                  cli_name(sptr),
                  cli_user(sptr)->username,
                  cli_user(sptr)->host);
  else
    ircd_strncpy(sender, cli_name(sptr), sizeof(sender) - 1);

  /* Get account name if logged in */
  account = (cli_user(sptr) && cli_user(sptr)->account[0])
            ? cli_user(sptr)->account : NULL;
  /* The row's trim owner: the client whose account it carries. */
  history_owner_of(owner, sizeof(owner), sptr);

  /* Store locally or forward to STORE server */
  if (feature_bool(FEAT_CHATHISTORY_STORE)) {
    history_store_message(msgid, timestamp, chptr->chname, NULL, sender,
                          account, HISTORY_TAGMSG, "", client_tags, owner);
  } else if (feature_bool(FEAT_CHATHISTORY_WRITE_FORWARD)
             && !IsLocalChannel(chptr->chname)) {
    /* Bracket + sentinel-escape the tags for transparent forwarding
     * (split back out in process_write_forward). */
    char tagged_content[512 * 2 + 3];
    history_forward_encode(tagged_content, sizeof(tagged_content),
                           client_tags, "");
    forward_history_write(chptr, sptr, msgid, timestamp, HISTORY_TAGMSG,
                          tagged_content);
  }
}

/*
 * m_tagmsg - local client message handler
 *
 * parv[0] = sender prefix
 * parv[1] = target (channel or user)
 *
 * TAGMSG sends a message with only tags (no content).
 * Used for client-only tags like +typing.
 * IRCv3 specification: https://ircv3.net/specs/extensions/message-tags
 *
 * Client-only tags (prefixed with +) are extracted by parse.c
 * and stored in cli_client_tags(). This handler relays them to recipients.
 */
int m_tagmsg(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel* chptr;
  struct Client* acptr;
  char* target;
  const char* client_tags;

  assert(0 != cptr);
  assert(cptr == sptr);

  if (parc < 2 || EmptyString(parv[1])) {
    if (CapActive(sptr, CAP_STANDARDREPLIES))
      send_fail(sptr, "TAGMSG", "NEED_MORE_PARAMS", NULL, "Missing target");
    return send_reply(sptr, ERR_NEEDMOREPARAMS, "TAGMSG");
  }

  /* TAGMSG is message-tags' command: a client without it has no
   * client-only tags to send (parse_client() drops them) and could not
   * receive the echo. */
  if (!CapOwnHas(sptr, CAP_MSGTAGS))
    return 0;

  /* Get the client-only tags extracted from the message */
  client_tags = cli_client_tags(sptr);

  /* TAGMSG without client-only tags is meaningless */
  if (!client_tags || !*client_tags)
    return 0;

  target = parv[1];

  /* Check if target is a channel */
  if (IsChannelName(target)) {
    chptr = FindChannel(target);
    if (!chptr) {
      if (CapActive(sptr, CAP_STANDARDREPLIES))
        send_fail(sptr, "TAGMSG", "INVALID_TARGET", target, "No such channel");
      return send_reply(sptr, ERR_NOSUCHCHANNEL, target);
    }

    /* Check if user can send to channel */
    if (!client_can_send_to_channel(sptr, chptr, 0)) {
      if (CapActive(sptr, CAP_STANDARDREPLIES))
        send_fail(sptr, "TAGMSG", "CANNOT_SEND", chptr->chname, "Cannot send to channel");
      return send_reply(sptr, ERR_CANNOTSENDTOCHAN, chptr->chname);
    }

    /* Generate msgid for this TAGMSG (used in relay and history) */
    {
      char tagmsg_msgid[64];
      uint64_t tagmsg_ms;
      generate_msgid(tagmsg_msgid, sizeof(tagmsg_msgid));
      tagmsg_ms = history_event_time_ms(NULL);   /* the msgid's mint time */

      /* Set msgid + event time so channel/client tag sends carry them */
      sendcmdto_set_client_event(tagmsg_msgid, tagmsg_ms);

      /* Relay TAGMSG with client-only tags to local channel members */
      sendcmdto_channel_client_tags(sptr, MSG_TAGMSG, chptr, sptr,
                                    SKIP_DEAF | SKIP_BURST, client_tags,
                                    "%H", chptr);

      /* Echo TAGMSG back to sender if they have echo-message */
      {
        int need_echo = feature_bool(FEAT_CAP_echo_message) && CapOwnHas(sptr, CAP_ECHOMSG);
        if (need_echo) {
          sendcmdto_one_client_tags(sptr, MSG_TAGMSG, sptr, client_tags,
                                    "%H", chptr);
        }
      }

      sendcmdto_set_client_msgid(NULL);

      /* Store for chathistory event-playback — same msgid as broadcast.
       * Ahead of the S2S propagation below, as every write-forward is
       * (forward_channel_history, ircd_relay.c). */
      store_tagmsg_history(sptr, chptr, client_tags, tagmsg_msgid, tagmsg_ms, 1);

      /* Propagate to other servers (S2S). Use the same msgid and time
       * we generated for local delivery; client tags ride the ,C
       * compact-tag segment instead of the body (audit 0.1) -- a
       * large client tag used to push the body past a peer's 512-byte
       * cap and drop the whole link.
       *
       * Member-routed, like a channel PRIVMSG (W5 Task 13):
       * sendcmdto_channel_serv_butone_v3() sends once per IRCv3-aware
       * link with a member of the channel behind it, skipping deaf
       * members as this line's local delivery does, so a server with no
       * member (and every legacy peer) gets nothing.  Toward those links
       * it builds the tag region exactly when P10_MESSAGE_TAGS is on
       * (send_s2s_tags_on()).  With the feature off there is no ,C to
       * carry the tags, so keep the body form "@<tags> #chan" that every
       * receiver still reads (ms_tagmsg's parv[1][0] == '@' branch) -- a
       * bare "TM #chan" would be dropped -- but only when the whole line
       * fits: the line is cut at 510 bytes, and a cut ending inside the
       * channel name lands the tags in another channel
       * (send_s2s_untagged_fits). */
      if (!IsLocalChannel(chptr->chname)) {
        if (feature_bool(FEAT_P10_MESSAGE_TAGS)) {
          sendcmdto_set_s2s_tags(tagmsg_ms, tagmsg_msgid);
          sendcmdto_want_s2s_tags(1);
          sendcmdto_set_s2s_client_tags(client_tags);
          sendcmdto_channel_serv_butone_v3(sptr, CMD_TAGMSG, chptr, cptr,
                                           SKIP_DEAF, "%s", chptr->chname);
        } else if (send_s2s_untagged_fits(sptr, TOK_TAGMSG, "@%s %s",
                                          client_tags, chptr->chname))
          sendcmdto_channel_serv_butone_v3(sptr, CMD_TAGMSG, chptr, cptr,
                                           SKIP_DEAF, "@%s %s",
                                           client_tags, chptr->chname);
      }
    }
  }
  else {
    /* Target is a user */
    acptr = FindUser(target);
    if (!acptr) {
      if (CapActive(sptr, CAP_STANDARDREPLIES))
        send_fail(sptr, "TAGMSG", "INVALID_TARGET", target, "No such nick");
      return send_reply(sptr, ERR_NOSUCHNICK, target);
    }

    /* A recipient who silences the sender gets nothing from them, as for
     * PRIVMSG and NOTICE (relay_private_refused()): no delivery, nothing
     * in the store.  The sender is answered as for a delivered TAGMSG --
     * the echo, with a msgid of its own -- so that a bare ACK does not
     * tell them they are silenced (#227).  For a remote target this is
     * the part of its list this server knows; the target's server checks
     * the rest.  A TAGMSG to oneself, or between a bouncer session's own
     * connections, is never silenced (is_silenced_private()), and a
     * device that sends is matched as its primary (is_silenced()).
     *
     * The sender's own history must not tell either: a TAGMSG that would
     * have been stored (below: not a typing notice) is remembered for the
     * sending connection alone, under the msgid and the one time the echo
     * carries (store_silenced_private_history()), whether or not the
     * sender has echo-message -- a delivered one is stored either way. */
    if (is_silenced_private(sptr, acptr)) {
      char dm_msgid[64];
      uint64_t dm_ms;

      generate_msgid(dm_msgid, sizeof(dm_msgid));
      dm_ms = history_event_time_ms(NULL);   /* the msgid's mint time */
      if (feature_bool(FEAT_CAP_echo_message) && CapOwnHas(sptr, CAP_ECHOMSG)) {
        sendcmdto_set_client_event(dm_msgid, dm_ms);
        sendcmdto_one_client_tags(sptr, MSG_TAGMSG, sptr, client_tags,
                                  "%C", acptr);
        sendcmdto_set_client_msgid(NULL);
      }
#ifdef USE_ROCKSDB
      if (!has_only_ephemeral_tags(client_tags)) {
        char ts_buf[HISTORY_TIMESTAMP_LEN];
        history_format_ms(ts_buf, sizeof(ts_buf), dm_ms);
        store_silenced_private_history(sptr, acptr, "", HISTORY_TAGMSG,
                                       dm_msgid, ts_buf, client_tags);
      }
#endif
      return 0;
    }

    {
      char dm_msgid[64];
      uint64_t dm_ms;
      generate_msgid(dm_msgid, sizeof(dm_msgid));
      dm_ms = history_event_time_ms(NULL);   /* the msgid's mint time */
      sendcmdto_set_client_event(dm_msgid, dm_ms);

      if (MyConnect(acptr)) {
        /* Local user - deliver with client-only tags if they support message-tags */
        if (CapActive(acptr, CAP_MSGTAGS)) {
          /* To yourself without echo-message: the delivered TAGMSG, not
           * the answer -- no label, and ACK answers (labeled-response;
           * see relay_private_message). */
          if (acptr == sptr && !(feature_bool(FEAT_CAP_echo_message)
                                 && CapOwnHas(sptr, CAP_ECHOMSG)))
            sendcmdto_one_delivery(sptr, CMD_TAGMSG, acptr, client_tags,
                                   "%C", acptr);
          else
            sendcmdto_one_client_tags(sptr, MSG_TAGMSG, acptr, client_tags,
                                      "%C", acptr);
        }
        /* Note: If client doesn't support message-tags, TAGMSG is silently dropped
         * per the IRCv3 spec - there's no message body to send as fallback */

        /* Echo TAGMSG back to sender if they have echo-message */
        {
          int need_echo = feature_bool(FEAT_CAP_echo_message) && CapOwnHas(sptr, CAP_ECHOMSG);
          if (need_echo) {
            sendcmdto_one_client_tags(sptr, MSG_TAGMSG, sptr, client_tags,
                                      "%C", acptr);
          }
        }
      }
      else {
        /* Remote user: only toward an IRCv3-aware next hop (audit
         * 0.1) -- a legacy next hop has no TAGMSG handler at all, so
         * it gets nothing rather than a bare/body-tagged command.
         * Client tags ride ,C via sendcmdto_one_tags_with_client when
         * that link gets the tag region; otherwise (P10_MESSAGE_TAGS
         * off) the body form "@<tags> <numeric>", as ml_send_line()
         * does for multiline -- a bare "TM <numeric>" would be dropped
         * -- when the whole line fits (send_s2s_untagged_fits): a cut
         * one ends inside the target numeric, which the receiver also
         * tries as a nick. */
        if (IsIRCv3Aware(cli_from(acptr))) {
          if (send_s2s_tags_on(acptr)) {
            sendcmdto_set_s2s_tags(dm_ms, dm_msgid);
            sendcmdto_one_tags_with_client(sptr, CMD_TAGMSG, acptr, dm_msgid,
                                           client_tags, "%C", acptr);
          } else if (send_s2s_untagged_fits(sptr, TOK_TAGMSG, "@%s %C",
                                            client_tags, acptr))
            sendcmdto_one(sptr, CMD_TAGMSG, acptr, "@%s %C",
                          client_tags, acptr);
        }

        /* Echo TAGMSG back to sender if they have echo-message */
        {
          int need_echo = feature_bool(FEAT_CAP_echo_message) && CapOwnHas(sptr, CAP_ECHOMSG);
          if (need_echo) {
            sendcmdto_one_client_tags(sptr, MSG_TAGMSG, sptr, client_tags,
                                      "%C", acptr);
          }
        }
      }

      /* Store DM TAGMSG for event-playback (reactions/replies).  Same
       * feature + ephemeral-only gates as the channel side; then the
       * standard PM consent path -- store_private_history keys by
       * identity pair and honors PRIVATE/opt-out/ephemeral, and skips
       * webpush for HISTORY_TAGMSG.  Without this, every reaction
       * delivered a msgid the msgid index never learned (unresolvable
       * ATTACH cursors, unknowable anchors). */
#ifdef USE_ROCKSDB
      if (!has_only_ephemeral_tags(client_tags)) {
        char ts_buf[HISTORY_TIMESTAMP_LEN];
        history_format_ms(ts_buf, sizeof(ts_buf), dm_ms);
        store_private_history(sptr, acptr, "", HISTORY_TAGMSG, dm_msgid,
                              ts_buf, client_tags);
      }
#endif
      sendcmdto_set_client_msgid(NULL);
    }
  }

  return 0;
}

/*
 * ms_tagmsg - server message handler
 *
 * parv[0] = sender prefix
 * parv[1] = @client-tags or target
 * parv[2] = target (if parv[1] is tags)
 *
 * Handle TAGMSG from other servers (P10: TM token).
 * Format: NUMERIC TM @+typing=active #channel
 *         or: NUMERIC TM #channel (legacy, no tags - ignored)
 */
int ms_tagmsg(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel* chptr;
  struct Client* acptr;
  struct Client* face;   /* a device is judged as its session's primary */
  char* target;
  char* client_tags = NULL;

  assert(0 != cptr);
  assert(0 != sptr);

  /* Servers can't send TAGMSG */
  if (IsServer(sptr))
    return protocol_violation(sptr, "Server trying to send TAGMSG");

  if (parc < 2 || EmptyString(parv[1]))
    return 0;

  /* Two ways tags arrive on incoming S2S TAGMSG:
   *
   * 1. parv[1] @<tags> — pre-CAPAB ad-hoc convention. Still used by
   *    fork peers running older code that hasn't adopted the
   *    compact-tag ,C<client_tags> segment yet. parv[2] is the target.
   *
   * 2. cli_s2s_client_tags(cptr) — set by parse_server() from the
   *    compact-tag ,C segment of the incoming line. parv[1] is the
   *    target directly.
   *
   * Try the parv[1] form first for backward compat with peers still
   * emitting the ad-hoc form, then fall back to the compact-tag form.
   */
  if (parv[1][0] == '@') {
    client_tags = parv[1] + 1;  /* Skip the @ prefix */
    if (parc < 3 || EmptyString(parv[2]))
      return 0;
    target = parv[2];
  }
  else if (cli_s2s_client_tags(cptr)[0]) {
    client_tags = cli_s2s_client_tags(cptr);
    target = parv[1];
  }
  else {
    /* No tags via either form - meaningless TAGMSG, drop */
    return 0;
  }

  /* TAGMSG without client-only tags is meaningless */
  if (!client_tags || !*client_tags)
    return 0;

  face = (IsBouncerAlias(sptr) && cli_alias_primary(sptr))
         ? cli_alias_primary(sptr) : sptr;

  /* Check if target is a channel */
  if (IsChannelName(target)) {
    chptr = FindChannel(target);
    if (!chptr)
      return 0;

    /* The far side's check, as for a message from another server (its
     * member is taken at that server's word).  Refused, it goes nowhere
     * from here, without a reply; as at the origin, no delayed join is
     * revealed. */
    if (!client_can_send_to_channel(face, chptr, 0))
      return 0;

    /* Unified msgid: reuse the S2S msgid, else mint into the link
     * buffer (parse_server clears it per message) so delivery, storage
     * and onward relay share ONE id.  Legacy peers send no S2S tags;
     * the old code delivered no msgid while the store minted one
     * nobody ever saw. */
    if (feature_bool(FEAT_MSGID) && !cli_s2s_msgid(cptr)[0])
      s2s_mint_link_event(cptr);
    if (cli_s2s_msgid(cptr)[0])
      sendcmdto_set_client_event(cli_s2s_msgid(cptr), history_event_time_ms(cptr));

    /* Relay to local channel members with message-tags capability */
    sendcmdto_channel_client_tags(sptr, MSG_TAGMSG, chptr, cptr,
                                  SKIP_DEAF | SKIP_BURST, client_tags,
                                  "%H", chptr);

    sendcmdto_set_client_msgid(NULL);

    /* Store in history (or write-forward to STORE server) AHEAD of the
     * relay to other servers, as forward_channel_history (ircd_relay.c)
     * does: a best effort at a store holding the row before a REDACT of
     * it arrives (a late one is caught by the store's tombstone).
     * Use S2S msgid if available so clients can deduplicate. */
    store_tagmsg_history(sptr, chptr, client_tags,
                         cli_s2s_msgid(cptr)[0] ? cli_s2s_msgid(cptr) : NULL,
                         history_event_time_ms(cptr), 0);

    /* Propagate to other servers: client tags ride ,C instead of the
     * body (audit 0.1), and the origin's msgid/time are restated via
     * cptr rather than left for a fresh mint -- this relay used to go
     * out untagged, losing the msgid.  Member-routed as at the origin
     * (W5 Task 13): only toward IRCv3-aware links with a member behind
     * them, never back toward cptr.  With P10_MESSAGE_TAGS off no peer
     * gets a tag region, so the body form, as in m_tagmsg(), when the
     * whole line fits. */
    if (feature_bool(FEAT_P10_MESSAGE_TAGS)) {
      sendcmdto_set_s2s_cptr(cptr);
      sendcmdto_want_s2s_tags(1);
      sendcmdto_set_s2s_client_tags(client_tags);
      sendcmdto_channel_serv_butone_v3(sptr, CMD_TAGMSG, chptr, cptr,
                                       SKIP_DEAF, "%s", target);
    } else if (send_s2s_untagged_fits(sptr, TOK_TAGMSG, "@%s %s",
                                      client_tags, target))
      sendcmdto_channel_serv_butone_v3(sptr, CMD_TAGMSG, chptr, cptr,
                                       SKIP_DEAF, "@%s %s",
                                       client_tags, target);
  }
  else {
    /* Target is a user */
    acptr = findNUser(target);
    if (!acptr)
      acptr = FindUser(target);
    if (!acptr)
      return 0;

    /* The recipient's SILENCE list, as server_relay_private_message()
     * applies it: another server's device is handed in as its session's
     * primary.  Its own server matches it as the primary too
     * (is_silenced()), so both servers judge one face; a mask this
     * server sends back goes toward the primary.  A session's own
     * traffic is never judged (is_silenced_private()). */
    if (is_silenced_private(face, acptr))
      return 0;

    /* Unified msgid (see the channel arm above): reuse or mint into
     * the link buffer so delivery and storage share one id. */
    if (feature_bool(FEAT_MSGID) && !cli_s2s_msgid(cptr)[0])
      s2s_mint_link_event(cptr);
    if (cli_s2s_msgid(cptr)[0])
      sendcmdto_set_client_event(cli_s2s_msgid(cptr), history_event_time_ms(cptr));

    if (MyConnect(acptr)) {
      /* Local user - deliver with client-only tags if they support message-tags */
      if (CapActive(acptr, CAP_MSGTAGS)) {
        sendcmdto_one_client_tags(sptr, MSG_TAGMSG, acptr, client_tags,
                                  "%C", acptr);
      }
      /* Note: If client doesn't support message-tags, TAGMSG is silently dropped */
    }
    else {
      /* Remote user: only toward an IRCv3-aware next hop (audit 0.1)
       * -- a legacy next hop has no TAGMSG and gets nothing. Client
       * tags ride ,C; restate the origin's msgid/time via cptr.  With
       * no tag region toward that link, the body form, as in
       * m_tagmsg(), when the whole line fits. */
      if (IsIRCv3Aware(cli_from(acptr))) {
        if (send_s2s_tags_on(acptr)) {
          sendcmdto_set_s2s_cptr(cptr);
          sendcmdto_one_tags_with_client(sptr, CMD_TAGMSG, acptr,
                                         cli_s2s_msgid(cptr), client_tags,
                                         "%C", acptr);
        } else if (send_s2s_untagged_fits(sptr, TOK_TAGMSG, "@%s %C",
                                          client_tags, acptr))
          sendcmdto_one(sptr, CMD_TAGMSG, acptr, "@%s %C",
                        client_tags, acptr);
      }
    }

    /* Store DM TAGMSG for event-playback -- mirrors the local-client
     * path (m_tagmsg); pair-keyed + consent-gated inside. */
#ifdef USE_ROCKSDB
    if (cli_s2s_msgid(cptr)[0]
        && !has_only_ephemeral_tags(client_tags)) {
      char ts_buf[HISTORY_TIMESTAMP_LEN];
      /* Origin's time from the same tag as the msgid */
      history_format_ms(ts_buf, sizeof(ts_buf), history_event_time_ms(cptr));
      store_private_history(sptr, acptr, "", HISTORY_TAGMSG,
                            cli_s2s_msgid(cptr), ts_buf, client_tags);
    }
#endif
    sendcmdto_set_client_msgid(NULL);
  }

  return 0;
}
