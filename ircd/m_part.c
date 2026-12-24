/*
 * IRC - Internet Relay Chat, ircd/m_part.c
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
 * $Id: m_part.c 1344 2005-03-30 04:01:17Z entrope $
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

#include "channel.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_log.h"
#include "ircd_features.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "metadata.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "persistence_profile.h"
#include "s_bsd.h"
#include "send.h"
#include "bouncer_session.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <string.h>

/*
 * m_part - generic message handler
 *
 * parv[0] = sender prefix
 * parv[1] = channel
 * parv[parc - 1] = comment
 */
int m_part(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel *chptr;
  struct Membership *member;
  struct JoinBuf parts;
  unsigned int flags = 0;
  char *p = 0;
  char *name;
  char *part_comment;   /* the PART's comment, as the client sent it */
  char *comment;        /* the one a channel's PART carries */
  struct Client *alias_source = NULL;
  int lb = 0;
  int ret;

  /* Alias PART means the user is leaving — rewrite to primary so
   * joinbuf removes the primary (triggering bounce_sync_alias_part to
   * clean up all aliases), and the L token carries the primary numeric.
   * For remote primaries, jb_alias_source enables split S2S delivery:
   * alias numeric to the primary's server, primary numeric to others. */
  if (IsBouncerAlias(sptr) && cli_alias_primary(sptr)) {
    alias_source = sptr;
    sptr = cli_alias_primary(sptr);
  }

  ClrFlag(sptr, FLAG_TS8);

  /* Every answer goes to cptr, the connection that sent the PART: for a
   * bouncer device that is not sptr (now its session primary), and the
   * PART's label is cptr's.  The PART lines themselves reach it through
   * joinbuf_join(), as jb_connect. */

  /* check number of arguments */
  if (parc < 2 || parv[1][0] == '\0')
    return need_more_params(cptr, "PART");

  /* UTF8ONLY enforcement on part message */
  if (parc > 2 && !EmptyString(parv[parc - 1]) &&
      feature_bool(FEAT_UTF8ONLY) && !string_is_valid_utf8(parv[parc - 1])) {
    if (feature_bool(FEAT_UTF8ONLY_STRICT)) {
      send_fail(cptr, "PART", "INVALID_UTF8", NULL,
                "Part message contains invalid UTF-8 and was rejected");
      return 0;
    }
    /* Warn mode: sanitize the part message */
    string_sanitize_utf8(parv[parc - 1]);
    send_warn(cptr, "PART", "INVALID_UTF8", NULL,
              "Part message contained invalid UTF-8 and was sanitized");
  }

  /* A PART of two or more channels answers with a line per channel (its
   * PART, or the error for it): a labeled one gets them in a
   * labeled-response batch.  A PART of one channel is answered by one
   * line, which carries the label itself; of none ("PART ,"), by ACK. */
  lb = labeled_batch_start_list(cptr, parv[1]);

  /* init join/part buffer */
  part_comment = (parc > 2 && !EmptyString(parv[parc - 1])) ? parv[parc - 1] : 0;
  joinbuf_init(&parts, sptr, cptr, JOINBUF_TYPE_PART, part_comment, 0);
  if (alias_source && !MyConnect(sptr))
    parts.jb_alias_source = alias_source;

  /* scan through channel list */
  for (name = ircd_strtok(&p, parv[1], ","); name;
       name = ircd_strtok(&p, 0, ",")) {

    chptr = get_channel(sptr, name, CGT_NO_CREATE); /* look up channel */

    if (!chptr) { /* complain if there isn't such a channel */
      send_reply(cptr, ERR_NOSUCHCHANNEL, name);
      continue;
    }

    /* Complain if not on.  A device's primary on another server, once
     * kicked, is a zombie until that server answers with its PART. */
    if (!(member = find_member_link(chptr, sptr)) || IsZombie(member)) {
      send_reply(cptr, ERR_NOTONCHANNEL, chptr->chname);
      continue;
    }

    /* What this channel's PART carries is this channel's alone: its flags
     * and its comment start afresh for each channel of the list, as in
     * ms_part().  Carried over, one channel's +D made every later one's
     * PART hidden from its local members, one channel's ban or +Q took
     * the comment off every later one. */
    flags = 0;
    comment = part_comment;

    /* The comment is speech: a device's is judged as the device's speech
     * (client_can_send_to_channel(): by its primary's face and
     * membership, a remote primary's included, and +Z by the device's
     * own connection), not as the primary's -- member here is the
     * primary's, and a remote primary is never judged by this server. */
    if (!(alias_source ? client_can_send_to_channel(alias_source, chptr, 0)
                       : member_can_send_to_channel(member, 0)))
    {
      flags |= CHFL_BANNED;
      /* Remote clients don't want to see a comment either. */
      comment = 0;
    }

    /* Strip PART message if required */
    if (chptr->mode.exmode & EXMODE_NOQUITPARTS)
      comment = 0;

    /* Strip PART message if color blocked and has color */
    if ((chptr->mode.exmode & EXMODE_NOCOLOR) && comment && HasColor(comment))
      comment = 0;

    /* Strip color from PART message */
    if ((chptr->mode.exmode & EXMODE_STRIPCOLOR) && (comment != 0)) {
      comment = (char*)StripColor(comment);
      if (EmptyString(comment))
        comment = 0;
    }

    /* The channels queued for the servers share one PART line and its
     * comment: send them before this channel's comment differs. */
    if (!(comment == parts.jb_comment
          || (comment && parts.jb_comment && !strcmp(comment, parts.jb_comment)))) {
      if (parts.jb_count)
        joinbuf_flush(&parts);
      parts.jb_comment = comment;
      parts.jb_strlen = STARTJOINLEN + (comment ? strlen(comment) + 2 : 0);
    }

    if (IsDelayedJoin(member))
      flags |= CHFL_DELAYED;

    /* draft/persistence reconciler.  Decision order:
     *   1. Compute pre-shrink state: is filtering active for the
     *      parting connection's profile?  ("filtering active" means
     *      the profile's effective channel list is non-empty.)
     *   2. M4b held-account suppression check: if held AND any other
     *      profile (excluding the parter's) still wants the channel,
     *      take the suppression path: BX V fan-out + skip joinbuf_join.
     *      Otherwise fall through to the cascade path.
     *   3. Cascade path: joinbuf_join (broadcasts PART, parter's M3
     *      filter delivers their own echo because the profile hasn't
     *      been shrunk yet — order matters here).
     *   4. M4a auto-shrink runs LAST so the parter's PART echo lands
     *      while the profile still has the channel.
     * None of it for a plaintext login that BOUNCER_REQUIRE_TLS left
     * outside every session (bounce_tls_kept_out()): it is in none of
     * the account's profiles, so its PART is an ordinary PART of its own
     * membership -- nothing leaves a profile, nothing is suppressed, no
     * device of the session loses the channel -- and a session's
     * suppressed PART is not told to it. */
    {
      struct Client *src = (alias_source ? alias_source : sptr);
      const char *prof = NULL;
      char effective[METADATA_VALUE_LEN];
      int filtering_active = 0;

      if (MyConnect(src) && IsAccount(src) && !bounce_tls_kept_out(src)) {
        prof = cli_active_profile(src);
        if (!prof || !prof[0])
          prof = PERSISTENCE_PROFILE_DEFAULT;
        if (persistence_profile_channels_effective(cli_account(src), prof,
                                                    effective,
                                                    sizeof(effective)) == 0
            && effective[0])
          filtering_active = 1;
      }

      if (filtering_active && prof
          && bounce_account_wants_channel(cli_account(src), chptr->chname,
                                           prof)) {
        /* Suppression path.  Per-connection treatment:
         *   - Primary (the account's network identity): keep network
         *     membership intact; emit synthetic PART to the user's
         *     connection only for UX feedback.  The primary stays a
         *     channel member at network level — that's what keeps the
         *     account in the channel for the other profile(s) that
         *     still want it.
         *   - Alias: emit BX V -<chan> which removes CHFL_ALIAS
         *     locally + on every peer.  Alias's user-facing PART
         *     echo lands via bounce_visibility_apply_local.
         */
        const char *account = cli_account(src);
        struct AccountSessions *as;
        int fd;

        if (IsBouncerAlias(src)) {
          char src_full[6];
          ircd_snprintf(0, src_full, sizeof(src_full), "%s%s",
                        cli_yxx(&me), cli_yxx(src));
          bounce_visibility_membership(src_full, chptr->chname, 0);
        } else if (MyConnect(src) && IsUser(src)) {
          sendcmdto_one_tags(src, CMD_PART, src, ":%H", chptr);
        }

        for (fd = HighestFd; fd >= 0; --fd) {
          struct Client *other = LocalClientArray[fd];
          const char *other_prof;
          if (!other || other == src) continue;
          if (!IsAccount(other)
              || ircd_strcmp(cli_account(other), account) != 0)
            continue;
          if (bounce_tls_kept_out(other))
            continue;   /* beside the session: on no profile of it */
          other_prof = cli_active_profile(other);
          if (!other_prof || !other_prof[0])
            other_prof = PERSISTENCE_PROFILE_DEFAULT;
          if (ircd_strcmp(other_prof, prof) != 0) continue;

          if (IsBouncerAlias(other)) {
            char other_full[6];
            ircd_snprintf(0, other_full, sizeof(other_full), "%s%s",
                          cli_yxx(&me), cli_yxx(other));
            bounce_visibility_membership(other_full, chptr->chname, 0);
          } else if (IsUser(other)) {
            sendcmdto_one_tags(other, CMD_PART, other, ":%H", chptr);
          }
        }

        as = bounce_find_by_account(account);
        if (as) {
          struct BouncerSession *s;
          int i;
          for (s = as->as_sessions; s; s = s->hs_anext) {
            for (i = 0; i < s->hs_alias_count; i++) {
              struct BounceAlias *ba = &s->hs_aliases[i];
              const char *ba_prof = ba->ba_active_profile[0]
                                      ? ba->ba_active_profile
                                      : PERSISTENCE_PROFILE_DEFAULT;
              if (0 == strncmp(ba->ba_numeric, cli_yxx(&me), 2)) continue;
              if (ircd_strcmp(ba_prof, prof) != 0) continue;
              bounce_visibility_membership(ba->ba_numeric, chptr->chname, 0);
            }
          }
        }

        /* Shrink the parting profile now (no network PART, so order
         * relative to broadcast is moot).  Future reconnects/state
         * bursts honour the new list. */
        persistence_profile_channels_remove(cli_account(src), prof,
                                             chptr->chname);
        continue; /* skip joinbuf_join */
      }

      /* Cascade path.  joinbuf_join FIRST so the parter's PART echo
       * makes it through the M3 filter while the profile still has
       * the channel.  Auto-shrink LAST. */
      joinbuf_join(&parts, chptr, flags);

      if (filtering_active && prof)
        persistence_profile_channels_remove(cli_account(src), prof,
                                             chptr->chname);
    }
  }

  ret = joinbuf_flush(&parts); /* flush channel parts */
  if (lb)
    labeled_batch_end(cptr);
  return ret;
}

/*
 * ms_part - server message handler
 *
 * parv[0] = sender prefix
 * parv[1] = channel
 * parv[parc - 1] = comment
 */
int ms_part(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel *chptr;
  struct Membership *member;
  struct JoinBuf parts;
  unsigned int flags;
  char *p = 0;
  char *name;
  struct Client *alias_source = NULL;

  /* Alias PART — rewrite to primary unconditionally.  On the primary's
   * server, this triggers normal PART + bounce_sync_alias_part cascade.
   * On other servers, the primary was already the jb_source (from the
   * split delivery's primary-numeric buffer). */
  if (IsBouncerAlias(sptr) && cli_alias_primary(sptr)) {
    alias_source = sptr;
    sptr = cli_alias_primary(sptr);
  }

  ClrFlag(sptr, FLAG_TS8);

  /* check number of arguments */
  if (parc < 2 || parv[1][0] == '\0')
    return need_more_params(sptr, "PART");

  /* init join/part buffer */
  joinbuf_init(&parts, sptr, cptr, JOINBUF_TYPE_PART,
	       (parc > 2 && !EmptyString(parv[parc - 1])) ? parv[parc - 1] : 0,
	       0);
  if (alias_source && !MyConnect(sptr))
    parts.jb_alias_source = alias_source;

  /* Parse per-channel msgids from incoming S2S multi-msgid tag.
   * Format: "msgid1+msgid2+msgid3" — positional match to channel list. */
  {
    char incoming_msgids[MAXJOINARGS][16];
    int chan_idx = 0;
    /* Single- and multi-channel forms alike (the multi buffer is only
     * filled for 2+ channels; see joinbuf_load_s2s_msgids). */
    (void)joinbuf_load_s2s_msgids(cptr, incoming_msgids, MAXJOINARGS);
    if (cli_s2s_time_ms(cptr))
      parts.jb_msgid_time_ms = cli_s2s_time_ms(cptr);

  /* scan through channel list */
  for (name = ircd_strtok(&p, parv[1], ","); name;
       name = ircd_strtok(&p, 0, ","), chan_idx++) {

    flags = 0;

    chptr = get_channel(sptr, name, CGT_NO_CREATE); /* look up channel */

    if (!chptr || IsLocalChannel(name) ||
	!(member = find_member_link(chptr, sptr)))
      continue; /* ignore from remote clients */

    if (IsZombie(member)) /* figure out special flags... */
      flags |= CHFL_ZOMBIE;

    if (IsDelayedJoin(member))
      flags |= CHFL_DELAYED;

    /* Pre-populate per-channel msgid from incoming S2S tag (positional).
     * The tag has MAXJOINARGS slots: a channel past them, or one whose
     * slot is empty, mints its own -- clear the joinbuf slot so it does
     * not reuse what an earlier channel left there. */
    if (chan_idx < MAXJOINARGS && incoming_msgids[chan_idx][0])
      ircd_strncpy(parts.jb_msgids[parts.jb_count],
                    incoming_msgids[chan_idx],
                    sizeof(parts.jb_msgids[0]));
    else
      parts.jb_msgids[parts.jb_count][0] = '\0';

    /* part user from channel */
    joinbuf_join(&parts, chptr, flags);
  }

  } /* end incoming_msgids/chan_idx scope */

  return joinbuf_flush(&parts); /* flush channel parts */
}
