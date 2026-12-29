/*
 * IRC - Internet Relay Chat, ircd/s_misc.c (formerly ircd/date.c)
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
/** @file
 * @brief Miscellaneous support functions.
 * @version $Id: s_misc.c 1818 2007-07-14 02:40:01Z isomer $
 */
#include "config.h"

#include "s_misc.h"
#include "chathistory.h"
#include "bouncer_session.h"
#include "m_batch.h"
#include "IPcheck.h"
#include "channel.h"
#include "client.h"
#include "crule.h"
#include "crdt_hlc.h"
#include "forwarded_label.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "match.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "parse.h"
#include "querycmds.h"
#include "replay.h"
#include "res.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_stats.h"
#include "s_user.h"
#include "handlers.h"
#include "send.h"
#include "struct.h"
#include "sys.h"
#include "websocket.h"
#include "uping.h"
#include "userload.h"
#include "watch.h"
#include "history.h"
#include "history_trim_codec.h"
#include "chathistory_presence.h"
#include "sasl_auth.h"
#include "session_markread.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/** Array of English month names (0 = January). */
static char *months[] = {
  "January", "February", "March", "April",
  "May", "June", "July", "August",
  "September", "October", "November", "December"
};

/** Array of English day names (0 = Sunday). */
static char *weekdays[] = {
  "Sunday", "Monday", "Tuesday", "Wednesday",
  "Thursday", "Friday", "Saturday"
};

/*
 * stats stuff
 */
/** Global statistics structure. */
static struct ServerStatistics ircst;
/** Public pointer to global statistics structure. */
struct ServerStatistics* ServerStats = &ircst;

/** Formats a Unix time as a readable string.
 * @param clock Unix time to format (0 means #CurrentTime).
 * @return Pointer to a static buffer containing something like
 * "Sunday January 1 2000 -- 09:30 +01:00"
 */
char *date(time_t clock)
{
  static char buf[80], plus;
  struct tm *lt, *gm;
  struct tm gmbuf;
  int minswest;

  if (!clock)
    clock = CurrentTime;
  gm = gmtime(&clock);
  memcpy(&gmbuf, gm, sizeof(gmbuf));
  gm = &gmbuf;
  lt = localtime(&clock);

  /* There is unfortunately no clean portable way to extract time zone
   * offset information, so do ugly things.
   */
  minswest = (gm->tm_hour - lt->tm_hour) * 60 + (gm->tm_min - lt->tm_min);
  if (lt->tm_yday != gm->tm_yday)
  {
    if ((lt->tm_yday > gm->tm_yday && lt->tm_year == gm->tm_year) ||
        (lt->tm_yday < gm->tm_yday && lt->tm_year != gm->tm_year))
      minswest -= 24 * 60;
    else
      minswest += 24 * 60;
  }

  plus = (minswest > 0) ? '-' : '+';
  if (minswest < 0)
    minswest = -minswest;

  sprintf(buf, "%s %s %d %d -- %02d:%02d %c%02d:%02d",
      weekdays[lt->tm_wday], months[lt->tm_mon], lt->tm_mday,
      1900 + lt->tm_year, lt->tm_hour, lt->tm_min,
      plus, minswest / 60, minswest % 60);

  return buf;
}

/** Like ctime() but with no trailing newline. Also, it takes
 * the time value as parameter, instead of pointer to it.
 * @param value Unix time to format.
 * @return Pointer to a static buffer containing formatted time.
 */
char *myctime(time_t value)
{
  /* Use a secondary buffer in case ctime() would not replace an
   * overwritten newline.
   */
  static char buf[28];
  char *p;

  strcpy(buf, ctime(&value));
  if ((p = strchr(buf, '\n')) != NULL)
    *p = '\0';

  return buf;
}

/** Return the name of the client for various tracking and admin
 * purposes. The main purpose of this function is to return the
 * "socket host" name of the client, if that differs from the
 * advertised name (other than case).  But, this can be used on any
 * client structure.
 * @param sptr Client to operate on.
 * @param showip If non-zero, append [username\@text-ip] to name.
 * @return Either cli_name(\a sptr) or a static buffer.
 */
const char* get_client_name(const struct Client* sptr, int showip)
{
  static char nbuf[HOSTLEN * 2 + USERLEN + 5];

  if (!MyConnect(sptr) || !showip)
    return cli_name(sptr);
  ircd_snprintf(0, nbuf, sizeof(nbuf), "%s[%s@%s]", cli_name(sptr),
                IsIdented(sptr) ? cli_username(sptr) : "",
                cli_sock_ip(sptr));
  return nbuf;
}

#ifdef USE_ROCKSDB
/* derive_channel_msgid removed: the multi-target msgid index in
 * history.c makes one shared msgid per multi-channel event correct in
 * storage; per-channel derived msgids (which would have broken the
 * one-msgid-per-event invariant) were the rejected alternative. */

/** Store QUIT events in history for all channels the user is on.
 * Uses the same msgid that was broadcast to clients so they can deduplicate.
 * @param[in] sptr Client that is quitting.
 * @param[in] comment The quit message.
 * @param[in] msgid The msgid used in the live broadcast.
 */
/* A remote user's own QUIT line: ms_quit arms the line's msgid/time here
 * before calling exit_client, which is the only way exit_client can tell
 * that exit apart from a KILL, collision or SQUIT of the same user. */
static char exit_armed_msgid[S2S_MSGID_BUFSIZE];
static uint64_t exit_armed_ms;

void exit_arm_s2s_event(const char *msgid, uint64_t ms)
{
  if (msgid && *msgid) {
    ircd_strncpy(exit_armed_msgid, msgid, sizeof(exit_armed_msgid) - 1);
    exit_armed_ms = ms;
  } else {
    exit_armed_msgid[0] = '\0';
    exit_armed_ms = 0;
  }
}

static void store_quit_events(struct Client *sptr, const char *comment,
                              const char *broadcast_msgid, uint64_t event_ms)
{
  struct Membership *member;
  char timestamp[32];
  char fallback_msgid[64];
  const char *msgid;
  char sender[HISTORY_SENDER_LEN];
  char owner[HTC_OWNER_MAX];
  const char *account;

  if (!history_is_available())
    return;

  /* Check if chathistory storage is enabled */
  if (!feature_bool(FEAT_CHATHISTORY_STORE))
    return;

  /* Receiver-side storage (see store_kick_event): every server with
   * channels in common stores its own copy under the unified msgid. */

  /* Note: +Y user mode only blocks message storage (PRIVMSG/NOTICE),
   * not channel events (JOIN/PART/QUIT) which are metadata */

  /* Suppress netsplit QUITs from chathistory — they're state events,
   * not user actions. Burst JOINs are already not stored.
   * Detection: comment is "server1 server2" or "*.net *.split" format —
   * exactly one space, no colon, both halves contain a dot. */
  if (comment) {
    const char *sp = strchr(comment, ' ');
    if (sp && !strchr(comment, ':') && !strchr(sp + 1, ' ')) {
      /* Exactly one space, no colon, two words */
      if (memchr(comment, '.', sp - comment) && strchr(sp + 1, '.'))
        return;  /* Netsplit QUIT — don't store */
    }
  }

  /* Use broadcast msgid if available, otherwise generate a fallback */
  if (broadcast_msgid && broadcast_msgid[0])
    msgid = broadcast_msgid;
  else
    msgid = generate_msgid(fallback_msgid, sizeof(fallback_msgid));

  /* Row time (same for all channels): a local quitter's stamp is the
   * mint time of the msgid chosen above (a KILL victim carries it in
   * cli_s2s_time_ms); a remote quitter's QUIT reaches exit_client from
   * several contexts (SQUIT, ping-out, KILL) where the link's tag stash
   * may belong to an unrelated earlier message, so it is NOT consulted:
   * remote QUIT rows keep a local mint time (documented residue). */
  /* The exit's ONE event time (exit_client computed it alongside the
   * msgid: own stash for a local quitter, the armed QUIT line's tags for a
   * remote one) -- remote QUIT rows used to keep a local mint time. */
  history_format_ms(timestamp, sizeof(timestamp),
                    event_ms ? event_ms
                             : history_event_time_ms(MyConnect(sptr) ? sptr : NULL));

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

  /* Store QUIT event for each channel the user is on.
   * Same msgid is used across all channels — it's a single event.
   * DB keys are unique because channel name is part of the key. */
  for (member = cli_user(sptr)->channel; member; member = member->next_channel) {
    /* The storage gate every channel row passes (channel_store_wanted, W5
     * Task 13), per channel: our own user's QUIT is ours; a remote one is
     * stored only where a member of ours is in the channel; and the
     * CHATHISTORY_REQUIRE_AUTH rule.  The quitter is still a member here,
     * so it still counts toward the channel's authenticated members.  No
     * row in a +P channel, nor where the quitter is hidden (+D) or a
     * zombie: the channel was not shown this QUIT (H9 fix round). */
    if (!channel_store_member_wanted(member, MyUser(sptr)))
      continue;

    history_store_message(msgid, timestamp, member->channel->chname, NULL,
                          sender, account, HISTORY_QUIT,
                          comment ? comment : "", NULL, owner);
  }
}
#endif /* USE_ROCKSDB */

/** See include/s_misc.h.
 *
 * Factored from exit_client() and exit_one_client() for a client that
 * stays connected (W3 12c-2b, design D.1): a live user of ours joining a
 * bouncer session leaves the network under the face it had, once, before
 * it becomes a device of the session's primary.  One msgid and one event
 * time cover every part of it:
 *  - the QUIT to the members of its channels (not to @a c itself, which
 *    stays: its own socket is told by its caller);
 *  - the HISTORY_QUIT rows of those channels;
 *  - the WATCH/MONITOR logoff of its nick;
 *  - a Q from it toward every server link -- the IRCv3-aware links carry
 *    the tags, a legacy link gets the plain line -- except a link whose
 *    burst is still gated: we have sent it no N for @a c, and the burst it
 *    gets at the release carries what @a c is then.
 * It is still a plain user here: a line toward a server link from one of
 * our aliases is rewritten to its primary for a legacy link (ruling
 * W3-P2), and the Q must leave as @a c's own.
 *
 * Nothing else of exit_one_client's runs: no channel removal (the caller
 * does it, with the presence time this returns), no count, no flag.  The
 * face's ephemeral read markers go with its session id (the connection
 * takes the session's id next).
 *
 * Kept in step with exit_one_client()'s QUIT emission (its "if
 * (!IsBouncerInternalDestroy(bcptr))" block) and exit_client()'s Q loop:
 * a change to what a QUIT carries there belongs here too.
 */
int64_t exit_face_departs(struct Client *c, const char *comment)
{
  struct DLink *dlp;
  char msgid[64] = "";
  uint64_t ms = 0;
  int64_t quit_time = 0;

  if (!c || !MyUser(c) || !cli_user(c) || !cli_serv(&me))
    return 0;
  if (!comment)
    comment = "";

  if (feature_bool(FEAT_MSGID) || feature_bool(FEAT_P10_MESSAGE_TAGS)) {
    generate_msgid(msgid, sizeof(msgid));
    ms = history_event_time_ms(NULL);
    quit_time = presence_event_time(msgid, ms);
  }

  if (msgid[0] && feature_bool(FEAT_MSGID))
    sendcmdto_set_client_event(msgid, ms);
  sendcmdto_common_channels_butone(c, CMD_QUIT, c, ":%s", comment);
  sendcmdto_set_client_msgid(NULL);

#ifdef USE_ROCKSDB
  store_quit_events(c, comment, msgid[0] ? msgid : NULL, ms);
#endif

  check_status_watch(c, RPL_LOGOFF);
  if (cli_session_id(c)[0])
    readmarker_ephemeral_purge(cli_session_id(c));

  for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
    struct Client *link = dlp->value.cptr;

    if (!link || !IsServer(link) || IsBurstGated(link))
      continue;
    /* Armed per link: a send toward a legacy link consumes the override
     * without a tag region (as exit_client() arms its QUIT). */
    if (msgid[0])
      sendcmdto_set_s2s_tags(ms, msgid);
    sendcmdto_one(c, CMD_QUIT, link, ":%s", comment);
  }
  if (msgid[0])
    sendcmdto_set_s2s_tags(0, NULL);
  return quit_time;
}

/**
 * Exit one client, local or remote. Assuming for local client that
 * all dependents already have been removed, and socket is closed.
 * @param bcptr Client being (s)quitted.
 * @param comment The QUIT comment to send.
 */
/* Rewritten by Run - 24 sept 94 */
static void exit_one_client(struct Client* bcptr, const char* comment)
{
  struct SLink *lp;
  struct Ban *bp;

  /* Its numeric is free for the next client once this returns: a
   * federated page or SEARCH still out for it must not be answered to,
   * or counted against, whoever takes the numeric. */
  if (MyUser(bcptr))
    chathistory_forget_client(bcptr);

  /* Forwarded commands sent to it, or out over the link it was, will
   * not be answered: their labels are answered now (forwarded_label.c). */
  if (IsServer(bcptr))
    fwd_label_server_gone(bcptr);
  if (cli_serv(bcptr) && cli_serv(bcptr)->client_list) {  /* Was SetServerYXX called ? */
    ClearServerYXX(bcptr);      /* Removes server from server_list[] */
    clear_server_ad(bcptr);     /* Clear chathistory advertisement */
  }
  /* If this is a directly-connected server, free any S2S multiline /
   * BX M batches buffered against the dying link, plus any deferred
   * BX subcommands pinned to it.  Without this, partial state leaks
   * (the matching '-' end token will never arrive; deferred entries
   * referencing a dead source can never replay correctly). */
  if (IsServer(bcptr)) {
    s2s_multiline_cleanup_link(bcptr);
    s2s_bxm_cleanup_link(bcptr);
    pending_bx_cleanup_link(bcptr);
    /* A record whose away decision waited on its merge window is decided
     * now, the clients behind it gone (W3 Task 16 fix round 5). */
    bounce_away_merge_link_gone(bcptr);
    chathistory_fed_cleanup_link(bcptr);
    /* The paced link-time presence sync to it, if one runs (W5 Task 7). */
    presence_burst_sync_link_gone(bcptr);
    /* Renames waiting on its answer, if it is the services server they
     * asked: it will not come. */
    pending_rename_server_exit(bcptr);
    /* When it left, for the absent() connect rule.  Every server that
     * leaves passes here: the SQUIT one and each behind it
     * (exit_downlinks()). */
    crule_server_left(cli_name(bcptr), CurrentTime);
  }
  if (IsUser(bcptr)) {
    /* (A client whose registration was deferred leaves the pending queue
     * in remove_client_from_list(), where every exit ends.) */
    /* Purge per-Client ephemeral session-scoped state before the rest
     * of the teardown sequence — cli_session_id is still valid here,
     * which lets future subsystems (chathistory PM ring, read-marker
     * session table) look up state keyed on it.  No-op skeleton in
     * Phase A; consumers wire in during Phases C / E. */
    ephemeral_purge_session(bcptr);
    /* F-MB2: drop any S2S multiline batch this user was the sender of,
     * before teardown frees the Client (deliver reads batch->sender). */
    s2s_multiline_cleanup_sender(bcptr);
    /* An N we declined because this client kept its nick: when its
     * server has not answered for the declined client yet, that client
     * is ended there, or we would never hear of it again
     * (bounce_relay_kept_left()).  Whatever way this client leaves: a
     * QUIT, a KILL, its server's SQUIT. */
    bounce_relay_kept_left(bcptr);

    /* Bouncer aliases: minimal silent teardown.
     * No QUIT to channels, no chathistory.
     * Just remove from channels, numeric space, and client list.
     * Local aliases do need IPcheck_disconnect for their real socket IP, and
     * also need Count_clientdisconnects: a local alias went through
     * Count_unknownbecomesclient during register_user (before
     * bounce_setup_local_alias re-purposed it), so its slot in
     * UserStats.local_clients/clients must be released here.  Remote aliases
     * (created via BX C in bounce_alias_create) bypass Count_newremoteclient
     * entirely, and a client converted into one in place gave its counts up
     * then, so they have nothing to decrement. */
    if (IsBouncerAlias(bcptr)) {
      /* Network KILL on an alias ends the entire session per design
       * intent invariant #12.  If the primary is ours, the session ends
       * here and the primary leaves with its QUIT toward every link
       * (bounce_device_killed(): the device off every roster first,
       * F-CN2; never FLAG_KILLED on the primary, whose KILL no server
       * received -- each would keep it, race survey #8 section 3).  The
       * alias's exit comment goes on to the primary, so its connection
       * sees the actual KILL reason.  If the primary is remote, the KILL
       * token has already been broadcast network-wide by m_kill and will
       * reach the primary's home server, where session-end fires
       * locally there.  The bounce_alias_untrack() call further down
       * stays as a safe idempotent no-op. */
      if (HasFlag(bcptr, FLAG_KILLED))
        bounce_device_killed(bcptr, comment);
      if (MyConnect(bcptr)) {
        if (IsIPChecked(bcptr))
          IPcheck_disconnect(bcptr);
        Count_clientdisconnects(bcptr, UserStats);
      }
      /* Release this alias's oper/inv count.  Flag-keyed (FLAG_COUNTED_*):
       * decrements iff this client was actually counted — a no-op for a remote
       * alias that was never counted, the right decrement for a local one.  No
       * MyConnect gate needed (the flag carries that information). */
      userstats_count_clear(bcptr);
      if (MyUser(bcptr)) {
        del_list_watch(bcptr);
        replay_forget(bcptr);   /* its catch-up goes with it, silently */
      }
      bounce_alias_untrack(bcptr);
      remove_user_from_all_channels(bcptr);
      /* What a user holds besides its channels, freed as the normal branch
       * below frees it: a client that became an alias while it held an
       * INVITE (a live client joining a session, a demoted primary, a
       * client converted in place) still has it, and free_user() asserts
       * none is left (W3 12c-2b fix round 1, C1). */
      while ((lp = cli_user(bcptr)->invited))
        del_invite(bcptr, lp->value.chptr);
      while ((bp = cli_user(bcptr)->silence)) {
        cli_user(bcptr)->silence = bp->next;
        free_ban(bp);
      }
      RemoveYXXClient(cli_user(bcptr)->server, cli_yxx(bcptr));
      remove_client_from_list(bcptr);
      return;
    }

    /* Bouncer held ghost: same minimal silent teardown as aliases.
     * Held ghosts that get reconciled (BX R yield, BS C reconcile) are
     * bouncer-internal cleanup events, not user activity — no QUIT to
     * channels, no chathistory store.  Just channel + nick-hash + numeric
     * + client-list removal.  S2S broadcast is via BX H (instead of Q),
     * dispatched from exit_client below — see the IsBouncerHold check
     * there mirroring the IsBouncerAlias one. */
    if (IsBouncerHold(bcptr)) {
      /* Invariant #12 (extended for held ghosts): a network KILL that
       * lands on a held ghost must destroy the entire bouncer session
       * record, not just the Client.  Without this, S2S-relayed /KILLs
       * (where do_kill's local hook at m_kill.c:168 was skipped because
       * !IsServer(cptr) was false) leave the session orphaned in
       * HOLDING state with hs_client=NULL — every subsequent reconnect
       * fires bounce_auto_resume's "HELD remote alias unavailable" log
       * and falls through, with the held session unrescuable until
       * hold-expiry.  Drive the destroy at the universal exit point so
       * future KILL paths can't miss it.  The local-cptr-local-victim
       * hook at m_kill.c:168 is subsumed by this (kept harmless — its
       * pre-emptive bounce_kill_session leaves hs_client=NULL and the
       * FLAG_KILLED gate below sees the session already gone via
       * bounce_get_session returning NULL).
       *
       * Gating on FLAG_KILLED keeps clean-exit paths (hold expiry
       * timer, BX H teardown, BX R yield) on their existing session
       * lifecycle — only NETWORK KILL of a held ghost destroys the
       * record. */
      if (HasFlag(bcptr, FLAG_KILLED)) {
        struct BouncerSession *bsess = bounce_get_session(bcptr);
        if (bsess && bsess->hs_client == bcptr)
          bounce_kill_session(bsess, comment);
      }
      /* Its counts, as the normal branch releases them: a held ghost is a
       * client of ours (the hold flag is ours alone, and a rebind to
       * another server's client clears it), but another server's client
       * that ever carried the flag holds what its N counted. */
      if (MyConnect(bcptr)) {
        if (IsIPChecked(bcptr))
          IPcheck_disconnect(bcptr);
        Count_clientdisconnects(bcptr, UserStats);
      } else if (!IsBouncerAlias(bcptr)) {
        Count_remoteclientquits(UserStats, bcptr);
      }
      /* Release the held ghost's oper/inv count (flag-keyed). */
      userstats_count_clear(bcptr);
      if (MyUser(bcptr)) {
        del_list_watch(bcptr);
        replay_forget(bcptr);   /* one the hold did not drop */
      }
      remove_user_from_all_channels(bcptr);
      hRemClient(bcptr);
      RemoveYXXClient(cli_user(bcptr)->server, cli_yxx(bcptr));
      /* Defensive: if any session still holds a back-pointer to this
       * ghost, null it before remove_client_from_list dealloc's the
       * Client.  Without this, bounce_dirty_persist_cb (and any other
       * iterator that touches session->hs_client) faults later when
       * cli_connect on the freed Client reads as NULL and MyConnect()
       * NULL-derefs.  The m_kill path now routes IsBouncerHold victims
       * through bounce_kill_session (which already destroys the session
       * and nulls hs_client), but other paths that exit a held ghost
       * may not — keep this defensive null so a single missed null in
       * any caller doesn't UAF the persist timer. */
      {
        struct BouncerSession *bsess = bounce_get_session(bcptr);
        if (bsess && bsess->hs_client == bcptr)
          bsess->hs_client = NULL;
      }
      remove_client_from_list(bcptr);
      return;
    }
    /*
     * clear out uping requests
     */
    if (IsUPing(bcptr))
      uping_cancel(bcptr, 0);
    /*
     * Stop a running /LIST clean
     */
    if (MyUser(bcptr) && cli_listing(bcptr)) {
      MyFree(cli_listing(bcptr));
      cli_listing(bcptr) = NULL;
    }
    /*
     * Stop a running chathistory replay clean
     */
    while (MyUser(bcptr) && cli_replay(bcptr))
      replay_cancel(bcptr);   /* a cancel may reinstall a suspended catch-up */
    /*
     * Clean up any pending forwarded label batches (no BATCH close sent)
     */
    if (MyUser(bcptr))
      fwd_label_cleanup(bcptr);
    /*
     * If a person is on a channel, send a QUIT notice
     * to every client (person) on the same channel (so
     * that the client can show the "**signoff" message).
     * (Note: The notice is to the local clients *only*)
     */
    /* Generate one msgid for both the live broadcast and chathistory storage
     * so clients can deduplicate cached messages against history queries.
     *
     * IsBouncerInternalDestroy gates BOTH the live channel broadcast and
     * the history store: this exit is bouncer-internal cleanup tied to a
     * successful BX P (numeric transfer) — channel members already saw
     * the BX P swap (or for legacy peers, will see it natively via their
     * BX handler), the user remains present under the new numeric, and
     * a "user has quit (Session transferred)" notice is exactly the
     * cross-server desync we're trying to avoid.  s_misc.c:910's S2S
     * loop also skips when this flag is set; without the same skip on
     * the common-channel broadcast at this point, the QUIT routed via
     * channel members reaches legacy peers anyway. */
    int64_t quit_time = 0;   /* presence stamp for the removals below */
    uint64_t quit_ms_for_rows = 0;
    /* The QUIT of a face that leaves while its connection stays (a live
     * client joining a bouncer session) is exit_face_departs() above: the
     * same parts (channel QUIT, HISTORY_QUIT rows, presence time, WATCH
     * logoff, the Q toward the links) under one msgid.  A change to what a
     * QUIT carries here belongs there too. */
    if (!IsBouncerInternalDestroy(bcptr)) {
      char quit_msgid[64] = "";
      if (feature_bool(FEAT_MSGID)) {
        uint64_t quit_ms;
        if (MyConnect(bcptr) && cli_s2s_msgid(bcptr)[0]) {
          /* Local user: its own connection's stash -- its own QUIT line,
           * or the KILL pre-stamp. */
          ircd_strncpy(quit_msgid, cli_s2s_msgid(bcptr), sizeof(quit_msgid));
          quit_ms = history_event_time_ms(bcptr);
        } else if (!MyConnect(bcptr) && exit_armed_msgid[0]) {
          /* Remote user leaving on its OWN QUIT line: ms_quit armed that
           * line's tags.  cli_s2s_msgid() of a remote user is the server
           * LINK's stash -- the last line parsed on that link -- so reading
           * it for a KILL / collision / SQUIT exit stamped some unrelated
           * message's id on N QUIT rows and overwrote that message's index
           * entry (audit 2026-09-06 #13). */
          ircd_strncpy(quit_msgid, exit_armed_msgid, sizeof(quit_msgid));
          quit_ms = exit_armed_ms ? exit_armed_ms : history_event_time_ms(NULL);
        } else {
          generate_msgid(quit_msgid, sizeof(quit_msgid));
          quit_ms = history_event_time_ms(NULL);
        }
        quit_ms_for_rows = quit_ms;
        sendcmdto_set_client_event(quit_msgid, quit_ms);
        quit_time = presence_event_time(quit_msgid, quit_ms);
      }
      sendcmdto_common_channels_butone(bcptr, CMD_QUIT, NULL, ":%s", comment);
      sendcmdto_set_client_msgid(NULL);

#ifdef USE_ROCKSDB
      /* Store QUIT events in history before removing from channels */
      store_quit_events(bcptr, comment, quit_msgid[0] ? quit_msgid : NULL,
                        quit_ms_for_rows);
#endif
    }

    /* Presence closes at the QUIT's own HLC stamp (the rows' time). */
    presence_set_event_time(quit_time);
    remove_user_from_all_channels(bcptr);
    presence_set_event_time(0);

    /* Clean up invitefield */
    while ((lp = cli_user(bcptr)->invited))
      del_invite(bcptr, lp->value.chptr);

    /* Clean up silencefield */
    while ((bp = cli_user(bcptr)->silence)) {
      cli_user(bcptr)->silence = bp->next;
      free_ban(bp);
    }

    /* Clean up smarks field */
    del_marks(bcptr);

    /* Clean up watch lists */
    if (MyUser(bcptr))
      del_list_watch(bcptr);
    /* Notify Logout — for local users, already done in exit_client()
     * before close_connection(). Only fire here for remote users.
     * Skip aliases — they share the primary's nick. */
    if (!IsDead(bcptr) && !IsBouncerAlias(bcptr))
      check_status_watch(bcptr, RPL_LOGOFF);

    /* Clean up snotice lists */
    if (MyUser(bcptr))
      set_snomask(bcptr, ~0, SNO_DEL);

    /* Release this user's oper/inv count (flag-keyed source of truth — every
     * ++ via userstats_count_sync has exactly one matching -- here). */
    userstats_count_clear(bcptr);
    if (MyConnect(bcptr))
      Count_clientdisconnects(bcptr, UserStats);
    else
      Count_remoteclientquits(UserStats, bcptr);
  }
  else if (IsServer(bcptr))
  {
    /* Remove downlink list node of uplink */
    remove_dlink(&(cli_serv(cli_serv(bcptr)->up))->down, cli_serv(bcptr)->updown);
    cli_serv(bcptr)->updown = 0;

    if (MyConnect(bcptr))
      Count_serverdisconnects(UserStats);
    else
      Count_remoteserverquits(UserStats);
  }
  else if (IsMe(bcptr))
  {
    sendto_opmask_butone(0, SNO_OLDSNO, "ERROR: tried to exit me! : %s",
			 comment);
    return;                     /* ...must *never* exit self! */
  }
  else if (IsUnknown(bcptr) || IsConnecting(bcptr) || IsHandshake(bcptr)) {
    Count_unknowndisconnects(UserStats);
    /* (A client deferred awaiting the EOB drain leaves the pending queue
     * in remove_client_from_list().) */
  }
  /* Legacy-face cleanup: if this Client was recorded as a session's
   * legacy face on any peer, clear that entry so the next emit re-
   * introduces a live face.  Walk all sessions for the account; for
   * each, drop entries whose bli_face matches this client's full
   * YYXXX.  Account is the only stable key — the session pointer may
   * not match (for an alias being torn down, bounce_get_session returns
   * the canonical primary's session, not necessarily the one that
   * recorded this face). */
  if (IsUser(bcptr) && IsAccount(bcptr) && cli_user(bcptr) &&
      cli_user(bcptr)->server) {
    struct AccountSessions *as_face =
        bounce_find_by_account(cli_account(bcptr));
    if (as_face) {
      char face_buf[6];
      struct BouncerSession *s_iter;
      ircd_snprintf(0, face_buf, sizeof(face_buf), "%s%s",
                    cli_yxx(cli_user(bcptr)->server), cli_yxx(bcptr));
      for (s_iter = as_face->as_sessions; s_iter; s_iter = s_iter->hs_anext)
        bounce_session_clear_legacy_face(s_iter, face_buf);
    }
  }

  /* Clean up bouncer session if this client is the primary.
   * If the session is ACTIVE and hs_client points to this client,
   * either destroy the session (no aliases) or null hs_client to
   * prevent a dangling pointer.  This handles the case where
   * bounce_should_hold() returned NULL (hold disabled) but the
   * session still exists from a previous BOUNCER SET HOLD on.
   *
   * No MyUser gate — remote clients exiting via SQUIT also need
   * cleanup to prevent dangling hs_client pointers.  For local clients
   * we also check bounce_enabled_for() and may broadcast 'X' to destroy
   * orphaned sessions.  For remote clients we just clear the pointer
   * (the managing server handles session lifecycle). */
  if (IsUser(bcptr) && IsAccount(bcptr)) {
    struct BouncerSession *bsess = bounce_get_session(bcptr);
    if (bsess && bsess->hs_client == bcptr) {
      if (bsess->hs_state == BOUNCE_HOLDING) {
        if (t_active(&bsess->hs_hold_timer))
          timer_del(&bsess->hs_hold_timer);
        if (HasFlag(bcptr, FLAG_KILLED)) {
          /* KILL of held ghost: per design intent invariant #12, network
           * KILL ends the entire session.  Aliases on other servers do
           * not survive a KILL of the held ghost — KILL is an oper
           * assertion of "off the network" and applies to the whole
           * session, not just the connection that received the KILL.
           * Mirrors the ACTIVE-killed branch below. */
          Debug((DEBUG_INFO, "Bouncer: destroy@exit-holding-killed sess=%s "
                 "client=%s aliases=%d",
                 bsess->hs_sessid, cli_name(bcptr), bsess->hs_alias_count));
          bsess->hs_client = NULL;
          if (bsess->hs_alias_count > 0) {
            int i;
            for (i = bsess->hs_alias_count - 1; i >= 0; i--) {
              struct Client *alias = findNUser(bsess->hs_aliases[i].ba_numeric);
              /* Only aliases, and never the client being exited here: a
               * roster entry that names it would exit it twice. */
              if (alias && alias != bcptr && IsBouncerAlias(alias))
                exit_client(alias, alias, &me,
                            comment && *comment ? comment : "Session killed");
            }
          }
          bounce_broadcast(bsess, 'X', NULL);
          bounce_destroy(bsess);
        } else if (bounce_session_has_live_alias(bsess)
                   && bounce_promote_alias(bsess, 0) == 0) {
          /* Ghost exited via a clean path while a live device of its own
           * copy remains: promoted before we lose the ghost reference --
           * promote needs hs_client to remove the ghost from channels
           * silently.  hs_client now points to the promoted alias, not
           * the ghost; exit_one_client continues: the ghost has no
           * channels, so no QUIT. */
        } else {
          /* Nothing of its own copy took over -- no alias, or only
           * another copy's devices, which follow their own primary (the
           * hold expiry ends such a copy the same way).  The ghost was
           * the only thing keeping the session: end it everywhere, or the
           * record would stay HOLDING with no primary and no timer. */
          Debug((DEBUG_INFO, "Bouncer: destroy@exit-holding-no-aliases sess=%s "
                 "client=%s aliases=%d",
                 bsess->hs_sessid, cli_name(bcptr), bsess->hs_alias_count));
          bsess->hs_client = NULL;
          bounce_broadcast(bsess, 'X', NULL);
          bounce_destroy(bsess);
        }
      } else if (bsess->hs_state == BOUNCE_ACTIVE) {
        bsess->hs_client = NULL;
        if (HasFlag(bcptr, FLAG_KILLED)) {
          /* KILL: force-destroy session regardless of aliases */
          Debug((DEBUG_INFO, "Bouncer: destroy@exit-active-killed sess=%s "
                 "client=%s aliases=%d",
                 bsess->hs_sessid, cli_name(bcptr), bsess->hs_alias_count));
          if (bsess->hs_alias_count > 0) {
            int i;
            for (i = bsess->hs_alias_count - 1; i >= 0; i--) {
              struct Client *alias = findNUser(bsess->hs_aliases[i].ba_numeric);
              /* Only aliases, and never the client being exited here: a
               * roster entry that names it would exit it twice. */
              if (alias && alias != bcptr && IsBouncerAlias(alias))
                exit_client(alias, alias, &me,
                            comment && *comment ? comment : "Session killed");
            }
          }
          bounce_broadcast(bsess, 'X', NULL);
          bounce_destroy(bsess);
        } else if (MyUser(bcptr) && bounce_enabled_for(bcptr)
            && bsess->hs_alias_count == 0) {
          /* Local client, no aliases — session is orphaned, destroy it */
          Debug((DEBUG_INFO, "Bouncer: destroy@exit-active-orphan sess=%s "
                 "client=%s",
                 bsess->hs_sessid, cli_name(bcptr)));
          bounce_broadcast(bsess, 'X', NULL);
          bounce_destroy(bsess);
        }
        /* Remote clients or clients with aliases: managing server or
         * alias promotion handles the session lifecycle. */
      }
    }
  }

  /* Defense-in-depth: the cleanup above only fires when this client's
   * own bouncer session has hs_client == bcptr.  Stale sessions on
   * other accounts (or a session whose view of its primary is desynced
   * from the pre-existing burst-desync bug) can leave hs_client pointing
   * at bcptr from elsewhere.  Walk every session and null any hs_client
   * pointing at the dying Client so subsequent recompute/lookup paths
   * don't UAF-deref. */
  bounce_null_hs_client_pointing_at(bcptr);
  bounce_null_alias_primary_pointing_at(bcptr);

  /*
   * Update IPregistry
   */
  if (IsIPChecked(bcptr))
    IPcheck_disconnect(bcptr);

  /*
   * Remove from serv->client_list
   * NOTE: user is *always* NULL if this is a server
   */
  if (cli_user(bcptr)) {
    assert(!IsServer(bcptr));
    /* bcptr->user->server->serv->client_list[IndexYXX(bcptr)] = NULL; */
    RemoveYXXClient(cli_user(bcptr)->server, cli_yxx(bcptr));
  }

  /* Remove bcptr from the client list */
#ifdef DEBUGMODE
  if (hRemClient(bcptr) != 0)
    Debug((DEBUG_ERROR, "%p !in tab %s[%s] %p %p %p %d %d %p",
          bcptr, cli_name(bcptr), cli_from(bcptr) ? cli_sockhost(cli_from(bcptr)) : "??host",
          cli_from(bcptr), cli_next(bcptr), cli_prev(bcptr), cli_fd(bcptr),
          cli_status(bcptr), cli_user(bcptr)));
#else
  hRemClient(bcptr);
#endif
  remove_client_from_list(bcptr);
}

/* exit_downlinks - added by Run 25-9-94 */
/**
 * Removes all clients and downlinks (+clients) of any server
 * QUITs are generated and sent to local users.
 * @param cptr server that must have all dependents removed
 * @param sptr source who thought that this was a good idea
 * @param comment comment sent as sign off message to local clients
 */
static void exit_downlinks(struct Client *cptr, struct Client *sptr, char *comment)
{
  struct Client *acptr;
  struct DLink *next;
  struct DLink *lp;
  struct Client **acptrp;
  int i;

  /* Run over all its downlinks */
  for (lp = cli_serv(cptr)->down; lp; lp = next)
  {
    next = lp->next;
    acptr = lp->value.cptr;
    /* Remove the downlinks and client of the downlink */
    exit_downlinks(acptr, sptr, comment);
    /* Remove the downlink itself */
    exit_one_client(acptr, cli_name(&me));
  }
  /* Remove all clients of this server */
  acptrp = cli_serv(cptr)->client_list;
  for (i = 0; i <= cli_serv(cptr)->nn_mask; ++acptrp, ++i) {
    if (*acptrp)
      exit_one_client(*acptrp, comment);
  }
}

/* exit_client, rewritten 25-9-94 by Run */
/**
 * Exits a client of *any* type (user, server, etc)
 * from this server. Also, this generates all necessary prototol
 * messages that this exit may cause.
 *
 * This function implicitly exits all other clients depending on
 * this connection.
 *
 * For convenience, this function returns a suitable value for
 * m_function return value:
 *
 *   CPTR_KILLED     if (cptr == bcptr)
 *   0                if (cptr != bcptr)
 *
 * This function can be called in two ways:
 * 1) From before or in parse(), exiting the 'cptr', in which case it was
 *    invoked as exit_client(cptr, cptr, &me,...), causing it to always
 *    return CPTR_KILLED.
 * 2) Via parse from a m_function call, in which case it was invoked as
 *    exit_client(cptr, acptr, sptr, ...). Here 'sptr' is known; the client
 *    that generated the message in a way that we can assume he already
 *    did remove acptr from memory himself (or in other cases we don't mind
 *    because he will be delinked.) Or invoked as:
 *    exit_client(cptr, acptr/sptr, &me, ...) when WE decide this one should
 *    be removed.
 * In general: No generated SQUIT or QUIT should be sent to source link
 * sptr->from. And CPTR_KILLED should be returned if cptr got removed (too).
 *
 * --Run
 * @param cptr Connection currently being handled by read_message.
 * @param victim Client being killed.
 * @param killer Client that made the decision to remove \a victim.
 * @param comment Reason for the exit.
 * @return CPTR_KILLED if cptr == bcptr, else 0.
 */
int exit_client(struct Client *cptr,
    struct Client* victim,
    struct Client* killer,
    const char* comment)
{
  struct Client* acptr = 0;
  struct DLink *dlp;
  time_t on_for;
  int quit_armed = 0;   /* this exit armed the QUIT's S2S msgid/time */

  char comment1[HOSTLEN + HOSTLEN + 2];
  assert(killer);
  if (MyConnect(victim))
  {
    SetFlag(victim, FLAG_CLOSING);

    /* WebSocket farewell (best effort): label the close with the exit
     * reason so browser clients can distinguish a server-side close
     * from a network cut (otherwise every death is a bare 1006), unless
     * a refusal or the client's own Close already set the status.
     * close_connection() below sends it, after the ERROR line queued
     * here.  Dead sockets can't be written to -- skip. */
    if (IsWebSocket(victim) && !IsDead(victim) && cli_fd(victim) >= 0)
      websocket_set_close(victim, 1000, comment);

    if (feature_bool(FEAT_CONNEXIT_NOTICES) && IsUser(victim))
      sendto_opmask_butone_global(&me, SNO_CONNEXIT,
                           "Client exiting: %s (%s@%s) [%s] [%s] <%s%s>",
                           cli_name(victim), cli_user(victim)->username,
                           cli_user(victim)->realhost, comment,
                           ircd_ntoa(&cli_ip(victim)),
                           NumNick(victim) /* two %s's */);
    update_load();

    on_for = CurrentTime - cli_firsttime(victim);

    /* iauth's "<fd> D" goes from close_connection() below, which every
     * close of a user socket runs through (a bouncer hold and BX X's
     * close do not come here; a hold ends a SASL exchange itself,
     * bounce_hold_session()). */
    if (IsUser(victim) || IsUserPort(victim)) {
      sasl_session_free(victim);  /* Clean up local SASL session if present */
      if (cli_saslcookie(victim) && !IsSASLExchangeDone(victim))
        log_write(LS_USER, L_INFO, 0, "SASL: fd %d (%s) exits with exchange "
                  "%u in flight", cli_fd(victim),
                  cli_name(victim)[0] ? cli_name(victim) : "*",
                  cli_saslcookie(victim));
      abort_sasl(victim, 0);
      pending_rename_client_exit(victim);
    }

    if (IsUser(victim))
      log_write(LS_USER, L_TRACE, 0, "%Tu %i %s@%s %s %s %s%s %s :%s",
		cli_firsttime(victim), on_for,
		cli_user(victim)->username, cli_sockhost(victim),
                ircd_ntoa(&cli_ip(victim)),
                cli_account(victim),
                NumNick(victim), /* two %s's */
                cli_name(victim), cli_info(victim));

    /* Always send ERROR to local user clients before closing, even on
     * voluntary QUIT (where victim == cli_from(killer)).  Modern IRC
     * clients and test frameworks expect ERROR as the close indicator.
     * Include IsUserPort to cover pre-registration rejections (e.g.,
     * SASL required) where SetUser has not been called yet. */
    if ((IsUser(victim) || IsUserPort(victim)) && !IsConnecting(victim) && !IsDead(victim)) {
      /* The batches open on the answer being sent end before the ERROR
       * ("For every started batch, server MUST end that batch"), and the
       * lines a deferred labeled batch holds go out with them
       * (labeled_batch_defer()), rather than with the connection. */
      if (MyConnect(victim))
        batch_end_all(victim, 1);
      sendrawto_one(victim, MSG_ERROR " :Closing Link: %s by %s (%s)",
                    cli_name(victim) && *cli_name(victim) ? cli_name(victim) : "*",
                    cli_name(IsServer(killer) ? &his : killer),
                    comment);
    }
    if (victim != cli_from(killer)  /* The source knows already */
        && IsClient(victim))    /* Not a Ping struct or Log file */
    {
      if (IsServer(victim) || IsHandshake(victim))
	sendcmdto_one(killer, CMD_SQUIT, victim, "%s 0 :%s", cli_name(&me), comment);
      if ((IsServer(victim) || IsHandshake(victim) || IsConnecting(victim)) &&
          (killer == &me || (IsServer(killer) &&
          (strncmp(comment, "Leaf-only link", 14) ||
          strncmp(comment, "Non-Hub link", 12)))))
      {
        /*
         * Note: check user == user needed to make sure we have the same
         * client
         */
        if (cli_serv(victim)->user && *(cli_serv(victim))->by &&
            (acptr = findNUser(cli_serv(victim)->by))) {
          if (cli_user(acptr) == cli_serv(victim)->user) {
	    sendcmdto_one(&me, CMD_NOTICE, acptr,
			  "%C :Link with %s canceled: %s", acptr,
			  cli_name(victim), comment);
          }
          else {
            /*
             * not right client, set by to empty string
             */
            acptr = 0;
            *(cli_serv(victim))->by = '\0';
          }
        }
        if (killer == &me)
	  sendto_opmask_butone(acptr, SNO_OLDSNO, "Link with %s canceled: %s",
			       cli_name(victim), comment);
      }
    }
    /* Send MONITOR/WATCH offline notifications BEFORE closing the socket.
     * This ensures watchers receive 731/RPL_LOGOFF while the victim's
     * connection is still open (preventing ConnectionClosed vs RST issues).
     * For local users, we do this here; exit_one_client skips the duplicate.
     *
     * Skip aliases — an alias shares the primary's nick. Firing LOGOFF for
     * an alias exit produces a phantom "user offline" notification while the
     * primary remains connected. */
    if (IsUser(victim) && !IsBouncerAlias(victim))
      check_status_watch(victim, RPL_LOGOFF);
    /*
     *  Close the Client connection first.
     */
    close_connection(victim);
  }

  if (IsServer(victim))
  {
    if (feature_bool(FEAT_HIS_NETSPLIT))
      strcpy(comment1, "*.net *.split");
    else
    {
      strcpy(comment1, cli_name(cli_serv(victim)->up));
      strcat(comment1, " ");
      strcat(comment1, cli_name(victim));
    }

    if (IsUser(killer))
      sendto_opmask_butone(killer, SNO_OLDSNO, "%s SQUIT by %s [%s]:",
			   (cli_user(killer)->server == victim ||
			    cli_user(killer)->server == cli_serv(victim)->up) ?
			   "Local" : "Remote",
			   get_client_name(killer, HIDE_IP),
			   cli_name(cli_user(killer)->server));
    else if (killer != &me && cli_serv(victim)->up != killer)
      sendto_opmask_butone(0, SNO_OLDSNO, "Received SQUIT %s from %s :",
			   cli_name(victim), IsServer(killer) ? cli_name(killer) :
			   get_client_name(killer, HIDE_IP));
    sendto_opmask_butone(0, SNO_NETWORK, "Net break: %C %C (%s)",
			 cli_serv(victim)->up, victim, comment);

    /* Clear legacy_face records keyed by the departing peer's YXX: they
     * name faces of the link that left (CHECK shows them; no emit reads
     * them). */
    bounce_clear_legacy_faces_for_peer(cli_yxx(victim));
    /* And the session ids BS C left unmirrored that the departing
     * servers announced: their next burst announces them again.  Nor do
     * their clients carry, any more, the id a session of ours beat. */
    bounce_unmirrored_clear_for_server(victim);
    bounce_peer_sessid_clear_for_server(victim);

    /* Prepare alias promotions: mark sessions whose primary leaves with
     * the departing server and that have surviving aliases. Sets
     * hs_promoting to suppress bounce_sync_alias_part() during
     * exit_downlinks(). */
    bounce_prepare_squit_promotions(victim);

    /* Execute promotions BEFORE the SQUIT broadcast loop below.
     *
     * BX P emitted by promote MUST arrive at peers (especially the
     * uplink that's about to receive SQUIT) ahead of the SQUIT itself,
     * because peers' BX P handler silently removes the old primary
     * via FLAG_KILLED — without that, the SQUIT arrives first, peers
     * cascade-exit the old primary normally, and channel-common QUIT
     * fires for the (about-to-be-promoted-elsewhere) primary, which
     * other clients on those peers see as the user quitting the
     * network when really they're just being promoted on this side.
     *
     * The BX P handler comment explicitly says it relies on this
     * ordering: "The originating server's S2S QUIT arrives later
     * (TCP ordering) and is harmlessly ignored (numeric already
     * freed)."  That assumption only holds if BX P is sent first. */
    bounce_execute_squit_promotions(victim);
  }

  /*
   * First generate the needed protocol for the other server links
   * except the source:
   */

  /* Bouncer alias OR held ghost: send BX X instead of QUIT.
   *
   * Both are bouncer-managed clients whose destroy is internal cleanup,
   * not user activity — channel scrollback shouldn't surface "ghost X
   * has quit" or "alias X has quit" (especially jarring when ghost or
   * alias.nick == the user's own active connection nick).  BX X carries
   * the destroy semantics: peers do silent channel/list cleanup without
   * firing a user-visible QUIT.  The IsBouncerAlias-vs-IsBouncerHold
   * distinction is local-only state; over the wire it's just "destroy
   * this numeric silently".  Q broadcast for both is suppressed below
   * in the S2S loop. */
  /* Our device that went under a relayed client whose server has not
   * answered our ask yet (ship 2b): what the swap held back is said now,
   * naming that client, while the device is still in the channels to say
   * it from; its BX X follows (bounce_relay_ask_leaving()). */
  if (IsUser(victim) && IsBouncerAlias(victim) && MyConnect(victim))
    bounce_relay_ask_leaving(victim);
  if (IsUser(victim) && (IsBouncerAlias(victim) || IsBouncerHold(victim))) {
    char client_full[6];
    ircd_snprintf(0, client_full, sizeof(client_full), "%s%s",
                  cli_yxx(cli_user(victim)->server), cli_yxx(victim));
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, cli_from(killer),
                          "X %s", client_full);
  }

  /* Pre-populate base msgid and time on local user QUITs for S2S tags.
   * All servers in the loop receive the same base msgid. store_quit_events()
   * (called later from exit_one_client) derives per-channel msgids from it. */
  if (feature_bool(FEAT_P10_MESSAGE_TAGS) && IsUser(victim)
      && !IsBouncerAlias(victim) && MyConnect(victim)) {
    generate_msgid(cli_s2s_msgid(victim), S2S_MSGID_BUFSIZE);
    cli_s2s_time_ms(victim) = hlc_global()->physical_ms;
  }

  for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
    if (dlp->value.cptr != cli_from(killer) && dlp->value.cptr != victim)
    {
      if (IsServer(victim))
	sendcmdto_one(killer, CMD_SQUIT, dlp->value.cptr, "%s %Tu :%s",
		      cli_name(victim), cli_serv(victim)->timestamp, comment);
      else if (IsUser(victim) && !HasFlag(victim, FLAG_KILLED)
               && !IsBouncerInternalDestroy(victim)
               && !IsBouncerAlias(victim)
               && !(IsBouncerHold(victim) && IsIRCv3Aware(dlp->value.cptr))) {
	/* Held ghosts: BX X already handled the silent destroy on
	 * IRCv3-aware peers; non-IRCv3-aware peers don't process BX X
	 * and need a regular Q to clean up the phantom Client struct
	 * they created from the burst N (held ghosts are now bursted
	 * to all peers — see server_finish_burst).  Aliases skip Q
	 * unconditionally — they were never bursted to legacy, and
	 * IRCv3-aware peers already got BX X.
	 *
	 * FLAG_BOUNCER_INTERNAL_DESTROY also suppresses Q here — same
	 * effect as FLAG_KILLED for Q-suppression purposes, but without
	 * the network-KILL session-destroy semantics (invariant #12).
	 *
	 * The QUIT carries its own msgid and time to every downlink.  A
	 * local victim's are its exit pre-stamp above, armed per downlink
	 * as the event's override (each send consumes it): a local
	 * client's stash is no link's, so the tag source's inbound-link
	 * gate would never admit it.  A remote victim's are its own QUIT
	 * line's tags: its link is the inbound one while that line is
	 * handled. */
	if (MyConnect(victim)) {
	  sendcmdto_set_s2s_tags(cli_s2s_time_ms(victim), cli_s2s_msgid(victim));
	  quit_armed = 1;
	} else
	  sendcmdto_set_s2s_cptr(victim);
	sendcmdto_one(victim, CMD_QUIT, dlp->value.cptr, ":%s", comment);
      }
    }
  }
  /* sendcmdto_one consumes the armed msgid/time on its fast path, but
   * not when a session-id hint sends it down the general path, and an
   * exit from a timer (a ping-out, a hold expiry) has no per-line reset
   * after it: clear the QUIT's arm here so it cannot stamp a later,
   * unrelated server-bound line. */
  if (quit_armed)
    sendcmdto_set_s2s_tags(0, NULL);
  /* Then remove the client structures */
  if (IsServer(victim)) {
    char netsplit_batch_id[32] = "";

    /* (Alias promotions already executed before the SQUIT broadcast
     * loop above.  bounce_promote_alias() removed the old primary
     * from channels and updated session pointers — by the time
     * exit_downlinks runs here, those clients have no channels and
     * common-channel QUIT is a no-op for them.) */

    /* Start IRCv3 netsplit batch for local clients */
    send_netsplit_batch_start(victim, cli_serv(victim)->up,
                               netsplit_batch_id, sizeof(netsplit_batch_id));
    /* Set active batch so QUIT messages include @batch tag */
    set_active_network_batch(netsplit_batch_id);
    exit_downlinks(victim, killer, comment1);
    /* Clear active batch and end IRCv3 netsplit batch */
    set_active_network_batch(NULL);
    send_netsplit_batch_end(netsplit_batch_id);
    /* Every client behind the lost server is gone: a relay ask whose asked
     * server went with it settles its link again, so what waited for that
     * server's burst is said now (ship 2b). */
    bounce_relay_ask_after_squit();
  }
  exit_one_client(victim, comment);

  /*
   *  cptr can only have been killed if it was cptr itself that got killed here,
   *  because cptr can never have been a dependent of victim    --Run
   */
  return (cptr == victim) ? CPTR_KILLED : 0;
}

/**
 * Exit client with formatted va_list message.
 * Thin wrapper around exit_client().
 * @param cptr Connection being processed.
 * @param bcptr Connection being closed.
 * @param sptr Connection who asked to close the victim.
 * @param pattern Format string for message.
 * @param vl Stdargs argument list.
 * @return Has a tail call to exit_client().
 */
/* added 25-9-94 by Run */
int vexit_client_msg(struct Client *cptr, struct Client *bcptr, struct Client *sptr,
    const char *pattern, va_list vl)
{
  char msgbuf[1024];
  ircd_vsnprintf(0, msgbuf, sizeof(msgbuf), pattern, vl);
  return exit_client(cptr, bcptr, sptr, msgbuf);
}

/**
 * Exit client with formatted message using a variable-length argument list.
 * Thin wrapper around exit_client().
 * @param cptr Connection being processed.
 * @param bcptr Connection being closed.
 * @param sptr Connection who asked to close the victim.
 * @param pattern Format string for message.
 * @return Has a tail call to exit_client().
 */
int exit_client_msg(struct Client *cptr, struct Client *bcptr,
    struct Client *sptr, const char *pattern, ...)
{
  va_list vl;
  char msgbuf[1024];

  va_start(vl, pattern);
  ircd_vsnprintf(0, msgbuf, sizeof(msgbuf), pattern, vl);
  va_end(vl);

  return exit_client(cptr, bcptr, sptr, msgbuf);
}

/** Initialize global server statistics. */
/* (Kind of pointless since C guarantees it's already zero'ed, but... */
void initstats(void)
{
  memset(&ircst, 0, sizeof(ircst));
}

/** Report server statistics to a client.
 * @param cptr Client who wants statistics.
 * @param sd StatDesc structure being looked up (unused).
 * @param param Extra parameter passed by user (unused).
 */
void tstats(struct Client *cptr, const struct StatDesc *sd, char *param)
{
  struct Client *acptr;
  int i;
  struct ServerStatistics *sp;
  struct ServerStatistics tmp;

  sp = &tmp;
  memcpy(sp, ServerStats, sizeof(struct ServerStatistics));
  for (i = 0; i < MAXCONNECTIONS; i++)
  {
    if (!(acptr = LocalClientArray[i]))
      continue;
    if (IsServer(acptr))
    {
      sp->is_sbs += cli_sendB(acptr);
      sp->is_sbr += cli_receiveB(acptr);
      sp->is_sti += CurrentTime - cli_firsttime(acptr);
      sp->is_sv++;
    }
    else if (IsUser(acptr))
    {
      sp->is_cbs += cli_sendB(acptr);
      sp->is_cbr += cli_receiveB(acptr);
      sp->is_cti += CurrentTime - cli_firsttime(acptr);
      sp->is_cl++;
    }
    else if (IsUnknown(acptr))
      sp->is_ni++;
  }

  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":accepts %u refused %u",
	     sp->is_ac, sp->is_ref);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG,
	     ":unknown commands %u prefixes %u", sp->is_unco, sp->is_unpf);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG,
	     ":nick collisions %u unknown closes %u", sp->is_kill, sp->is_ni);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG,
	     ":wrong direction %u empty %u", sp->is_wrdi, sp->is_empt);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG,
	     ":numerics seen %u mode fakes %u", sp->is_num, sp->is_fake);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG,
	     ":auth successes %u fails %u", sp->is_asuc, sp->is_abad);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":local connections %u",
	     sp->is_loc);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":Client server");
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":connected %u %u",
	     sp->is_cl, sp->is_sv);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":bytes sent %Lu %Lu",
	     sp->is_cbs, sp->is_sbs);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":bytes recv %Lu %Lu",
	     sp->is_cbr, sp->is_sbr);
  send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":time connected %Lu %Lu",
	     sp->is_cti, sp->is_sti);
}
