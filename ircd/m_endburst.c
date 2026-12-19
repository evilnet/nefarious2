/*
 * IRC - Internet Relay Chat, ircd/m_end_of_burst.c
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
 * $Id: m_endburst.c 1411 2005-05-30 13:14:54Z entrope $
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
#include "capab.h"
#include "channel.h"
#include "chathistory.h"
#include "chathistory_presence.h"
#include "sasl_webhook.h"
#include "client.h"
#include "handlers.h"
#include "hash.h"
#include "history.h"
#include "ircd.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "match.h"
#include "metadata_sync.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "send.h"
#include "ircd_features.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */

/*
 * ms_end_of_burst - server message handler
 * - Added Xorath 6-14-96, rewritten by Run 24-7-96
 * - and fixed by record and Kev 8/1/96
 * - and really fixed by Run 15/8/96 :p
 * This the last message in a net.burst.
 * It clears a flag for the server sending the burst.
 *
 * As of 10.11, to fix a bug in the way BURST is processed, it also
 * makes sure empty channels are deleted
 *
 * parv[0] - sender prefix
 */
int ms_end_of_burst(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel *chan, *next_chan;
  int was_gated, was_burst;

  assert(0 != cptr);
  assert(0 != sptr);

  /* A server's burst ends: from anything else this is nothing to act on
   * or relay, and nothing to announce. */
  if (!IsServer(sptr))
    return protocol_violation(sptr, "END_OF_BURST from non-server %s",
                              cli_name(sptr));

  /* A direct link still gated now has our burst's tail outstanding: the
   * release sends it the away barrier PING (server_release_burst_gate),
   * whether that release happens below or later. */
  was_gated = MyConnect(sptr) && IsBurstGated(sptr);
  /* A repeated EB (the burst already ended) ends nothing: the storage ads
   * went once at the first, and it brings no server to tell opers of.
   * The flag is set where a burst starts, for a link of our own
   * (server_estab) and for a server introduced as bursting behind one
   * (ms_server), and cleared only below, so it tells the first EB of a
   * relayed burst from a repeat as well. */
  was_burst = IsBurst(sptr);

  sendto_opmask_butone(0, SNO_NETWORK, "Completed net.burst from %C.",
  	sptr);
  sendcmdto_serv_butone(sptr, CMD_END_OF_BURST, cptr, "");

  /* End IRCv3 netjoin batch for local clients */
  send_netjoin_batch_end(sptr);

  ClearBurst(sptr);
  SetBurstAck(sptr);

  /* W5 Task 12: every store whose CH A S came while the burst that carries
   * its state here was still open (its own, or that of any server on the
   * path to it) and that this EB ends is back now -- its absence closes and
   * its REDACT catch-up starts.  For every EB, relayed ones included, so
   * outside the MyConnect block; after ClearBurst, which it reads.  First of
   * the EOB hooks: it only reads what this EB ends and sends one CH Q * D per
   * store it settles (a server's EB can settle the stores behind it too),
   * which each store answers from its redaction index alone -- nothing below
   * depends on it, nor it on them (the presence sync, the MD re-pull, the
   * away barrier PING, our own CH A S) -- so the catch-up is on the wire
   * ahead of their traffic. */
  chathistory_server_eob(sptr);

  /* What we have of the clients behind this link may be complete now:
   * the channels a swap handed them while it was not, held back from
   * their own servers, are judged and said or left
   * (bounce_settle_untold_channels()).  After ClearBurst, which it reads;
   * a repeated EB ends nothing and settles nothing.  Before the gates
   * below open: a Net Rider KICK it sends toward a gated link is dropped,
   * and that link's burst then no longer names the client in the
   * channel, so its users never see it join and leave. */
  if (was_burst)
    bounce_settle_untold_channels(cptr);

  /* Convergence-completion event: a gated peer waiting only because
   * this one was IsBurst can release its gate now (subject to the
   * other condition, hs_restore_pending, also being clear). */
  bounce_release_idle_gates();

  /* (BX R retired in Phase 5; convergence is at-N-time per redesign
   * D.1 + D.3 — no EOB demote-retry pass.) */

  /* Deferred local-user registrations (queued by check_auth_finished when
   * SASL completed mid-burst) are drained at the end of this read of the
   * link (bounce_link_input_read()), once no peer is still bursting, not
   * inside this line: lines after the EB in the same read are part of
   * what the registration must see (W3 12c-2b fix round 3, I-1). */

  /* Prune stale alias entries from all sessions.  A peer's burst is
   * the authoritative source of which numerics it currently holds;
   * any alias entry pointing at an unknown numeric on this peer is
   * stale (peer restarted with a new numeric pool, BX X for the old
   * numeric was never received, or restore-from-DB seeded entries
   * that don't match post-restart state).  Without this prune /CHECK
   * shows "not found" entries forever and session state keeps
   * desyncing across reboot cycles. */
  bounce_prune_stale_aliases();

  /* Post-burst session reconcile: a peer's burst can introduce a
   * primary for the same bouncer session as one of our locals (e.g.,
   * post-crash MDBX desync where each side restored a primary, or
   * any post-split rejoin where both sides held a primary).  The N
   * + BS C burst preserves both as primaries because nicks differ
   * (so m_nick's at-N-time D.2 split-merge doesn't fire) and cross-
   * sessid convergence only renames the session ID without
   * restructuring clients.  Merge same-session multi-primary into
   * one primary + alias here; older lastnick wins the primary slot. */
  bounce_post_burst_reconcile();

  /* M9: a fork server this burst brings in behind a stock one gets no
   * metadata, read markers, presence or history store ads from this side;
   * say so.  For every EB that ends a burst, relayed ones included: a
   * fork server joining behind a stock server already linked is told
   * here at its own EB.  Not for a repeated EB: it brings no server, and
   * for a server the notice has no room to remember it would tell opers
   * again at every such line.  Each server is told once per link of its
   * own, so a hub that links again with the same servers behind it is
   * quiet about them. */
  if (was_burst)
    mdsync_legacy_path_notice(sptr);

  if (MyConnect(sptr)) {
    sendcmdto_one(&me, CMD_END_OF_BURST_ACK, sptr, "");

    /* (BX R reconcile moved to pre-burst — see server_estab.  Post-
     * EOB is too late: by then peer's N for hold ghosts has already
     * been processed and any colliding ghosts have already been
     * killed by m_nick.) */

    /* Strict-presence #6 step 2: catch the newly-linked peer up on
     * account windows it could not have observed (netsplit windows,
     * downtime, brand-new servers) -- their PN broadcasts were lost
     * while the link was down.  This only starts the sync: a timer
     * sends the whole store in slices of CHATHISTORY_PRESENCE_SYNC_SLICE
     * lines a second, held while this link's sendq is over half full,
     * with no line ceiling (W5 Task 7); a relink restarts it.  Self-gated
     * on the feature and storage availability; union application on the
     * receiver makes repeat syncs across relinks harmless. */
    /* Legacy peers (X3, vanilla ircu) do not speak PN and logged every
     * line as a parse error, one per stored window (audit P4); each
     * slice re-checks IsIRCv3Aware too. */
    if (IsIRCv3Aware(sptr))
      presence_burst_sync(sptr);

    /* W4 Task 10: re-pull every attached account (not only the ones
     * this link introduced) now that this direct peer has finished
     * telling us everything it has -- a relink can follow a split
     * during which THIS link's view went stale regardless of which
     * side an account is nominally on.  Self-gated on IsIRCv3Aware and
     * storage availability inside; the stock slot (legacy, no MD at
     * all) never gets this call to begin with here, same as
     * presence_burst_sync just above.  Once per burst: a repeated EB
     * ends none, and each sweep started sends a request at once and
     * takes the place of one that waits for this link's answer. */
    if (IsIRCv3Aware(sptr) && was_burst)
      mdsync_link_eob(sptr);
    /* Its burst is over: no channel row of it is a TS loser's now. */
    metadata_burst_mark(cptr, NULL, 0);

    /* W3 Task 16 (fix rounds 2 and 4): the holder's away barrier -- a
     * PING behind our burst, now that the link's end of burst has come and
     * our own burst to it is fully out (a gated link: at its release).  At
     * its PONG, after every line the link made reading our burst, the
     * holder restates its sessions' away decisions to it. */
    if (!was_gated)
      bounce_away_restate_to(sptr);

    /* Webhook plan 4: catch the peer up on the Keycloak events applied
     * here while it was away (netsplit, downtime, a new server); it
     * drops what it has and forwards what it lacks.  Self-gated on
     * IsIRCv3Aware inside. */
    sasl_webhook_link_catchup(sptr);

    /* The storage ads, ours and every one known here, go once both bursts
     * are done (chathistory_link_ready): now when our burst to the link
     * was not gated, else at the gate's release (server_release_burst_gate)
     * -- the CH A S and CH A R relayed to it meanwhile were dropped. */
    if (IsIRCv3Aware(sptr) && !was_gated && was_burst)
      chathistory_link_ready(sptr);
  }

  /* The services server linking can change what CAP LS says of sasl
   * (sasl_mechs.c). */
  sasl_mechanisms_server_linked(sptr);

  /* Count through channels... */
  for (chan = GlobalChannelList; chan; chan = next_chan) {
    next_chan = chan->next;
    if (!chan->members && (chan->mode.mode & MODE_BURSTADDED)) {
      /* Newly empty channel, schedule it for removal. */
      chan->mode.mode &= ~MODE_BURSTADDED;
      sub1_from_channel(chan);
   } else
      chan->mode.mode &= ~MODE_BURSTADDED;
  }

  return 0;
}

/*
 * ms_end_of_burst_ack - server message handler
 *
 * This the acknowledge message of the `END_OF_BURST' message.
 * It clears a flag for the server receiving the burst.
 *
 * parv[0] - sender prefix
 */
int ms_end_of_burst_ack(struct Client *cptr, struct Client *sptr, int parc, char **parv)
{
  if (!IsServer(sptr))
    return protocol_violation(sptr, "END_OF_BURST_ACK from non-server %s",
                              cli_name(sptr));

  sendto_opmask_butone(0, SNO_NETWORK, "%C acknowledged end of net.burst.",
		       sptr);
  sendcmdto_serv_butone(sptr, CMD_END_OF_BURST_ACK, cptr, "");
  ClearBurstAck(sptr);

  return 0;
}
