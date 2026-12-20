/*
 * IRC - Internet Relay Chat, include/bouncer_converge.h
 *
 * Cross-server bouncer session convergence: which of two session records
 * for ONE account survives when both sides announce a different session
 * id, and what happens when two clients of one account meet on one nick.
 * Pure (no ircd dependencies) so it can be unit tested; both peers
 * run the same function on the same wire-visible inputs and reach the
 * same answer without a coordination protocol (redesign D.3).
 */
#ifndef INCLUDED_bouncer_converge_h
#define INCLUDED_bouncer_converge_h

#include <time.h>   /* time_t */
#ifndef INCLUDED_bouncer_wire_h
#include "bouncer_wire.h"  /* enum bounce_demote_bar */
#endif

/** Does the peer's session win over ours?
 *
 * A session with a live primary (active) beats one that is merely held
 * or is a clientless replica (holding), whatever their ages: "an account
 * has one bouncer identity" and the live one is it.  Between equals the
 * lexicographically lower session id wins, the historical tie-break: the
 * strcmp of the base64 form, which both ends compute alike (it is not
 * always the older UUID v7: base64 digits sort before letters in ASCII).
 *
 * @param[in] local_holding  1 if our record is HOLDING, 0 if ACTIVE.
 * @param[in] local_sessid   Our session id.
 * @param[in] peer_holding   1 if the peer announced "holding", 0 "active".
 * @param[in] peer_sessid    The peer's session id.
 * @return 1 when the peer's session should survive and ours be retired,
 *         0 when ours survives and the peer's replica is skipped.
 */
extern int bounce_converge_peer_wins(int local_holding, const char *local_sessid,
                                     int peer_holding, const char *peer_sessid);

/** What BS C's convergence does with our session when a peer announces
 * another session of the same account (session ids differ). */
enum bounce_session_outcome {
  BSO_KEEP,          /**< ours stays under its id; the peer's copy is not
                      *   mirrored here (the peer takes our id, or keeps
                      *   its own and skips ours) */
  BSO_RENAME,        /**< ours stays, every connection with it, and takes
                      *   the peer's session id */
  BSO_RETIRE,        /**< ours ends (bounce_kill_session, its held ghost
                      *   leaves with a Q); the peer's copy is mirrored */
  BSO_DROP_REPLICA   /**< our clientless replica is dropped (nothing here
                      *   exits); the peer's copy is mirrored */
};

/** BS C's convergence of two sessions of one account.
 *
 * The states are the announced ones ("holding" or "active", which is
 * hs_state on both ends), so both servers compute from the same facts:
 * a live session beats a holding one; between equal states the lower
 * id (strcmp) wins (bounce_converge_peer_wins).  The
 * session that loses takes the winner's id, except a holding one beaten
 * by a live one, which ends: retired when it is held here, dropped when
 * it is a replica of another server's session.
 *
 * A holding session still with a live connection here (a live alias, or
 * a live primary under a holding record) is never retired: ending it
 * would exit that device.  Nor is it merged: it keeps its id and the
 * peer's copy is not mirrored here, while the peer, reading our
 * announced "holding", keeps its own id and skips ours.  The two stay
 * apart, each server holding only its own, as sessions of different
 * Keycloak users are kept apart, and an alias of either is never filed
 * into the other (bounce_alias_filing, bouncer_wire.h).  Nothing here
 * merges them while both stay as they are.  They meet again at a later
 * link burst, where the rules above may rename one into the other's id,
 * with whatever a rename of a session held here brings; and a session
 * made fresh on either server after one of them ends meets the other
 * when its BS C arrives, which does not merge them either (registered).
 *
 * @param[in] local_holding  1 if our record is HOLDING (we announce
 *                           "holding"), 0 if ACTIVE.
 * @param[in] local_holder   1 if a connection of our session is on this
 *                           server (its primary or held ghost, or an
 *                           alias), 0 for a replica.
 * @param[in] local_live     1 if a connection of our session is live (a
 *                           held ghost with no live alias is not).
 * @param[in] local_sessid   Our session id.
 * @param[in] peer_holding   1 if the peer announced "holding".
 * @param[in] peer_sessid    The peer's session id.
 * @return What to do with ours.
 */
extern enum bounce_session_outcome
bounce_session_converge(int local_holding, int local_holder, int local_live,
                        const char *local_sessid, int peer_holding,
                        const char *peer_sessid);

/** Which of our account's records a peer's BS C for another session id
 * is compared with (the record the outcome acts on). */
enum bounce_bsc_compare {
  BOUNCE_BSC_SAME_ID,    /**< a record of ours already carries the id (it
                          *   took it before): nothing to converge */
  BOUNCE_BSC_FOLLOWED,   /**< the record whose primary is the announced
                          *   session's primary: a merge at N time made our
                          *   connections that session's
                          *   (bounce_follow_keeps_id) */
  BOUNCE_BSC_HELD_HERE,  /**< the first record whose session is held here
                          *   (a primary, held ghost or alias of ours) */
  BOUNCE_BSC_FIRST       /**< else the account's first record (a replica) */
};

/** The record a BS C is compared with, in order: a record that already
 * carries the announced id; the one that follows the announced session's
 * primary; the first one held here; the first.
 *
 * Comparing with the account's first record, whatever it is, compared a
 * peer's session with another one of ours once an account had two (a
 * session kept apart, a replica beside our own).
 *
 * @param[in] same_id   A record of the account carries the announced id.
 * @param[in] followed  A record's primary is the announced session's
 *                      primary (introduced from the announcing side under
 *                      that id).
 * @param[in] held_here A record is held here.
 */
extern enum bounce_bsc_compare bounce_bsc_compare_with(int same_id, int followed,
                                                       int held_here);

/** Our record follows the primary of the session a peer just announced
 * under another id: a merge at N time made our connections that
 * session's (our live primary lost a same-nick merge and is its alias, or
 * our held ghost yielded to it).  One session, so one id: the one the
 * peer ends with.  The peer compares what we announced on its link with
 * its own record (bounce_session_converge(), its record live: its primary
 * is the one we follow) and renames into our id only for equal states
 * with ours the lower; in every other case it keeps its id, and ours
 * takes it.  When we have not announced the record on this link (our
 * burst is still gated), the peer has not seen our id: ours takes the
 * peer's, and our announcement, when it goes, carries the one id.
 *
 * @param[in] announced    We announced this record on the peer's link, in
 *                         its current establishment, under the id it has.
 * @param[in] ours_holding The state we announced: 1 "holding".
 * @param[in] our_id       The id we announced.
 * @param[in] peer_holding The state the peer announced: 1 "holding".
 * @param[in] peer_id      The id the peer announced.
 * @return 1 when our record keeps its id (the peer takes it), 0 when our
 *         record takes @a peer_id.
 */
extern int bounce_follow_keeps_id(int announced, int ours_holding,
                                  const char *our_id, int peer_holding,
                                  const char *peer_id);

/** Does a peer's BS C outside a burst stay apart from our session?
 *
 * In a link burst each side reads the other's announcement after the
 * other's users, renames by the same rule, and the post-burst reconcile
 * then merges two live primaries under the one id.  Outside a burst the
 * BS C is a session the peer just made (a login there that found none of
 * ours, or a connection in no session turning +b) while ours is live:
 * renaming either into the other's id would put two live primaries under
 * one id with no reconcile to merge them, and the keyed lines (BX P, a
 * promote) would then move one server's record onto the other's primary.
 * So the two stay apart (unmirrored) until the next link burst, which
 * merges them by the rules above.
 *
 * @param[in] in_burst      The BS C is part of the sender's link burst.
 * @param[in] local_holding Our record is HOLDING.
 * @param[in] peer_holding  The peer announced "holding".
 * @return 1 when the two stay apart: outside a burst, both live.
 */
extern int bounce_bsc_fresh_apart(int in_burst, int local_holding,
                                  int peer_holding);

/** After a BS X for a session id we kept apart from ours, do we announce
 * ours to that link again?
 *
 * The peer's session that was kept apart from ours has ended.  The peer
 * has no copy of ours (it skipped our announcement while its own stood),
 * so the next login there would make a session of its own beside ours.
 * Announced again, ours is mirrored there and a login attaches to it as
 * an alias: one session, one primary.  Only toward a link that announces
 * the hold mark (the build that reads such an announcement as this one
 * does).
 *
 * @param[in] was_apart       The id was marked unmirrored here.
 * @param[in] ours_held_here  We hold a session of the account here.
 * @param[in] link_hold_mark  The link announced the hold mark (H).
 */
extern int bounce_bsx_reannounces(int was_apart, int ours_held_here,
                                  int link_hold_mark);

/** What the id of our held session does when its held ghost yields to an
 * incoming live primary of another session id (the N-time merge). */
enum bounce_yield_id {
  BOUNCE_YIELD_KEEP_ID,  /**< ours keeps its id for now */
  BOUNCE_YIELD_TAKE_ID,  /**< ours takes the incoming session's id */
  BOUNCE_YIELD_MERGE     /**< a record of the incoming session's id is here
                          *   already: ours joins it and ends */
};

/** The yield's id rule.
 *
 *  - The same id: nothing to do.
 *  - A record of the incoming id here already: ours joins it -- unless it
 *    belongs to another Keycloak user than ours (sessions of different
 *    users are never merged), then ours keeps its id.
 *  - The incoming primary came in its server's link burst: ours keeps its
 *    id for now.  That burst announces the incoming session (BS C) after
 *    its users, and then our record, which follows the incoming primary,
 *    ends with the id the peer ends with (bounce_follow_keeps_id()).
 *    Taking the incoming id here could swap the ids: our own burst
 *    announced ours, and the peer may rename into it.
 *  - Otherwise no announcement follows: ours takes the incoming id.
 *
 * @param[in] same_id           The ids are equal.
 * @param[in] in_burst          The incoming primary's server is bursting.
 * @param[in] other_exists      A record of the incoming id is here.
 * @param[in] other_kc_conflict That record's Keycloak id is not ours.
 */
extern enum bounce_yield_id bounce_yield_id(int same_id, int in_burst,
                                            int other_exists,
                                            int other_kc_conflict);

/** One side of a same-nick meeting of two clients of one account: ours,
 * or the one an incoming N introduces. */
struct bounce_nick_side {
  int held;              /**< a held ghost whose session has no live
                          *   connection left; a held ghost with a live
                          *   alias counts as live, since ending its
                          *   session would exit that device */
  int state_known;       /**< incoming side: its hold state is known
                          *   (every server on its path announces it);
                          *   ours always is */
  int non_member;        /**< incoming side: known to be live and not
                          *   the primary of one session of the account
                          *   (its home server stamped the outsider mark:
                          *   in no session, only on a session's alias
                          *   roster, or named as primary by two
                          *   sessions); for ours, local_is_session_primary
                          *   says it.  0 when it is a session's primary
                          *   or held ghost, or nobody knows */
  time_t lastnick;       /**< its nick timestamp */
  const char *sessid;    /**< its session id; NULL reads as "" */
  const char *numeric;   /**< its full YYXXX numeric; NULL reads as "" */
  int relayed_yield;     /**< incoming side: its N is relayed (its
                          *   client's server is not the link's) over a
                          *   link both of whose ends announce 'Y'
                          *   (IsRelayYieldLink()): with no trusted mark,
                          *   at one nick time, a live session primary of
                          *   ours yields to it whatever the two numerics
                          *   (ship 2b) */
  int relayed_unfollowed; /**< incoming side: its N is relayed, and a
                          *   fork server at or behind one of our other
                          *   links does not announce the relay rules
                          *   ('K'): a demote of ours becomes the classic
                          *   rules (2026-12-20, call 4) */
};

/** What a same-nick meeting does on the side that receives the N. */
enum bounce_nick_verdict {
  BNV_CLASSIC,           /**< not a bouncer case: classic P10 collision */
  BNV_KEEP_LOCAL,        /**< ours stays; refuse the incoming N silently */
  BNV_RETIRE_LOCAL,      /**< our held session ends (BS X + Q); accept the
                          *   incoming N */
  BNV_DROP_LOCAL_GHOST,  /**< our ghost leaves, the shared session record
                          *   stays; accept */
  BNV_DEMOTE_LOCAL       /**< our live primary becomes the incoming one's
                          *   alias */
};

/** Does a live login meet a held ghost of its account by the live login
 * winning (the held session ending)?  Decided 2026-10-27 (user, D-LH):
 * (b), the classic rules, "which should favor the ghost in most cases" --
 * 0, as they have always decided it.  This constant and the one branch of
 * bounce_nick_verdict_ex() that reads it are the whole switch; 1 would
 * answer as if that branch were deleted. */
#define BOUNCE_LIVE_LOGIN_WINS 0

/** What happens when an incoming N names the nick one of our clients
 * holds, both clients of one account.
 *
 * Both servers compute it from the same facts (each side's hold state,
 * nick timestamp, session id and full numeric), so for every pair one
 * side keeps exactly when the other yields, and both fall back to the
 * classic collision together.  Rules, in order:
 *
 *  1. Different Keycloak users: classic (sessions of different ids are
 *     never merged).
 *  2. The D-LH case (BOUNCE_LIVE_LOGIN_WINS), the one switch: classic,
 *     as it has always been, when
 *     - a live login known to be in no session meets a held ghost,
 *       either way round; or
 *     - our held ghost meets a client whose state is unknown while our
 *       burst to its link is still gated: it may be a login in no
 *       session as well.
 *     Whether the live login should win instead (the held session
 *     ending) was decided 2026-10-27 (user): no, (b) classic; with the
 *     switch on, the rules below would answer both cases that way.
 *  3. Ours held:
 *     - the incoming one known to be in no session: ours ends, as
 *       BNV_RETIRE_LOCAL whatever session id it carries (a login in no
 *       session carries its own id, or a stale one; never ours);
 *     - known live otherwise: ours ends;
 *     - known held: the lower session id keeps (strcmp); equal ids, the
 *       lower numeric keeps; the other ends;
 *     - state unknown: ours ends when our burst to the link is still
 *       gated (the peer never saw our ghost), else classic.
 *     Ending (other than for a login in no session) is BNV_RETIRE_LOCAL
 *     when the session ids differ and BNV_DROP_LOCAL_GHOST when they are
 *     equal: the incoming client is in our session, so only the ghost
 *     goes.
 *  4. Ours live:
 *     - the incoming one known held: ours keeps;
 *     - ours not its session's primary, or the incoming one known to be
 *       in no session: classic;
 *     - the incoming one's state unknown at a differing nick timestamp
 *       (no trusted mark: it may be a login in no session or a held
 *       ghost, and its server reads ours as unknown too): classic.  At an
 *       equal one -- one nick claim split in two -- it merges as below
 *       (user, 2026-11-06: "Classic, but equal TS merges"); the equal
 *       timestamp does not prove it a live primary, so against a held
 *       ghost or a login in no session ours keeps or demotes while the
 *       other side runs the classic rules (the residue);
 *     - else the older nick timestamp keeps; equal, the lower numeric;
 *       the newer is demoted to the other's alias.  Except an N with no
 *       trusted mark relayed over a link both of whose ends announce
 *       'Y' (@a incoming->relayed_yield, ship 2b): at an equal timestamp
 *       ours is demoted whatever the numerics, since the server between
 *       declined our own N;
 *     - a demote against a relayed N (@a incoming->relayed_unfollowed)
 *       is classic while a fork server at or behind one of our other
 *       links does not announce 'K' (2026-12-20, call 4): it would
 *       answer with a KILL the N we relay of the client we yield to.
 *
 * Held against live and held against held agree with BS C's session
 * convergence (bounce_converge_peer_wins): live beats held, and between
 * two held sessions the lower id wins.
 *
 * @param[in] local    Our client; NULL gives BNV_CLASSIC.
 * @param[in] incoming The client the N introduces; NULL gives BNV_CLASSIC.
 * @param[in] local_is_session_primary Nonzero if ours is the live primary
 *                     of its session (read only while ours is live).
 * @param[in] kc_conflict Nonzero if the two carry different Keycloak ids.
 * @param[in] link_gated  Nonzero if our burst to the link the N came on
 *                     is still gated.
 * @return The verdict for our side.
 */
extern enum bounce_nick_verdict
bounce_nick_verdict(const struct bounce_nick_side *local,
                    const struct bounce_nick_side *incoming,
                    int local_is_session_primary, int kc_conflict,
                    int link_gated);

/** bounce_nick_verdict() with the D-LH case answered by @a
 * live_login_wins instead of BOUNCE_LIVE_LOGIN_WINS.  The server calls
 * bounce_nick_verdict(); this form lets the unit tests check both
 * answers against the one implementation.
 *
 * @param[in] live_login_wins Nonzero answers rule 2's cases by the rules
 *                     below it (the live login wins), 0 by the classic
 *                     rules.
 */
extern enum bounce_nick_verdict
bounce_nick_verdict_ex(const struct bounce_nick_side *local,
                       const struct bounce_nick_side *incoming,
                       int local_is_session_primary, int kc_conflict,
                       int link_gated, int live_login_wins);

/** Set the incoming side's hold state from the hold mark its N carried
 * (bouncer_wire.h: BOUNCE_HOLD_MARK_*).
 *
 * The state is known only when the mark can be trusted -- every server
 * on the path from the client's home server to us, both ends included,
 * announces SERVER flag H (bounce_hold_marks_trusted; two servers then
 * trust each other's marks or neither does, exact for a direct link;
 * multi-hop and runtime-toggle residuals are registered) -- AND the N
 * carries a valid mark.  Then:
 * held mark -> held; primary mark -> a live session member; outsider
 * mark -> live, in no session (non_member).  Otherwise the state is
 * unknown (state_known, held and non_member all 0), as for an N from a
 * server that stamps no mark.  Only those three fields are written.
 *
 * @param[out] side    The incoming side; NULL is ignored.
 * @param[in] trusted  Nonzero if every server on the path announces H.
 * @param[in] mark     The N's mark, or 0 when it carried none.
 */
extern void bounce_nick_side_from_mark(struct bounce_nick_side *side,
                                       int trusted, char mark);

/** Set our side of a meeting from the hold mark we stamped on our own
 * client's N toward the link the incoming N came on: the facts the peer
 * read about our client, so both verdicts are computed from the same
 * snapshot even when our client changed since (a socket that died, a
 * live alias that left).  Held mark -> held; primary mark -> a live
 * session primary; outsider mark -> live and not its session's primary.
 * A held ghost is its session's primary slot too, as the stamp has it.
 * Writes held, state_known (1) and non_member (0) only, and only for a
 * valid mark.
 *
 * @param[out] side    Our side; NULL is ignored.
 * @param[out] primary Set to local_is_session_primary for the verdict;
 *                     may be NULL.
 * @param[in]  stamp   The mark we stamped (bouncer_wire.h), or 0.
 * @return 1 when @a stamp is a valid mark and was applied, else 0
 *         (the caller then reads its client as it is now).
 */
extern int bounce_nick_side_from_stamp(struct bounce_nick_side *side,
                                       int *primary, char stamp);

/** What our side does about a same-nick verdict, given what our client
 * is when the verdict is acted on.  The verdict may come from the
 * snapshot our N carried (bounce_nick_side_from_stamp); this maps it onto
 * the client as it is now, so the action never ends a device the verdict
 * did not know about and never demotes a client with no socket. */
enum bounce_nick_action {
  BNA_CLASSIC,        /**< the classic collision rules decide */
  BNA_REFUSE,         /**< ours stays: the incoming N is refused silently */
  BNA_RETIRE,         /**< our held session ends (a ghost no session names
                       *   just exits), then the incoming N is accepted */
  BNA_REBIND_LIVE,    /**< our held ghost becomes the incoming live
                       *   primary of our own session (its Client is
                       *   reused; the session goes active) */
  BNA_REBIND_HELD,    /**< our held ghost becomes our record of the
                       *   incoming held ghost of our own session (the
                       *   session stays held, a replica here) */
  BNA_SWAP,           /**< our live primary becomes the incoming
                       *   primary's alias; legacy links swap the face */
  BNA_YIELD           /**< our held ghost leaves; its session's live
                       *   connections follow the incoming primary, whose
                       *   session id the session takes */
};

/** Our client as it is now (each 0 or 1, except the bar). */
struct bounce_nick_now {
  int held_ghost;      /**< a held ghost (it has no socket) */
  int has_session;     /**< the decision's one lookup found a session */
  int is_primary;      /**< that session's primary slot is our client */
  int live_alias;      /**< that session has a live alias */
  int yield_ok;        /**< a held ghost may hand its session to the
                        *   incoming primary: ours is not being killed.
                        *   (That primary's home is IRCv3-aware already:
                        *   a known state comes only over a trusted path,
                        *   and the decision runs only for an aware
                        *   introducer.) */
  enum bounce_demote_bar demote_bar; /**< a live primary's demote
                        *   eligibility (BOUNCE_DEMOTE_PLAN) */
};

/** Map a verdict onto our client as it is now.
 *
 *  - CLASSIC: classic.
 *  - KEEP: refuse the N (a live primary goes through
 *    bounce_merge_choose(), which answers classic for a Keycloak-id
 *    conflict).
 *  - RETIRE: retire a held ghost that is its session's primary, or one
 *    no session names.  If its session has a live alias now, ending it
 *    would exit that device: yield to an incoming live session primary
 *    instead, else classic.  A client that is not a held ghost now:
 *    classic.
 *  - DROP: only for our session's own held ghost and an incoming client
 *    whose state is known: held -> rebind as held, live member -> rebind
 *    as live.  Never without a session, never for an unknown state or a
 *    login in no session: classic.
 *  - DEMOTE: a live primary swaps when its demote can run
 *    (bounce_merge_choose()), else classic.  A held ghost is never
 *    demoted (it has no socket to keep): it yields to an incoming live
 *    session primary when it is its session's primary and may yield,
 *    else classic.
 *
 * KEEP is the only verdict that refuses; every other action but classic
 * makes our side yield, so two servers acting on complementary verdicts
 * take complementary actions.
 *
 * @param[in] verdict  The verdict for our side.
 * @param[in] incoming The incoming side the verdict read; NULL is classic.
 * @param[in] now      Our client now; NULL is classic.
 * @return The action.
 */
extern enum bounce_nick_action
bounce_nick_action(enum bounce_nick_verdict verdict,
                   const struct bounce_nick_side *incoming,
                   const struct bounce_nick_now *now);

/** What a server that hosts neither client knows when an N names the
 * nick of a client it already has (bounce_same_link_successor()). */
struct bounce_successor_facts {
  int from_server;       /**< the N introduces a user (a server's line) */
  int aware;             /**< that user's server is IRCv3-aware */
  int sessid_current;    /**< the N carried a session id of its own (the
                          *   link's ,S is this line's) */
  int existing_remote_user; /**< the client we have: a registered user of
                          *   another server with an account, not an alias */
  int same_account;      /**< both under one account name */
  int same_link;         /**< the client we have is behind the link the N
                          *   came over */
  int same_sessid;       /**< the N's session id is the one the client we
                          *   have carries */
  int record_names_existing; /**< our record of that session names the
                          *   client we have as its primary */
  int kc_conflict;       /**< the two carry different Keycloak ids */
  int incoming_live_primary; /**< the N's hold mark, trusted, says a live
                          *   primary of a session (not held, not a login
                          *   in no session, not unknown) */
  int incoming_unknown;  /**< the N carries no hold mark we trust: its
                          *   client's state is not known */
  int same_lastnick;     /**< the N's nick timestamp is the one the client
                          *   we have carries */
};

/** The same-link successor rule: does an incoming N introduce the
 * successor of a client we already have under its nick?
 *
 * A server that hosts neither of two same-nick clients of one session
 * is not the one that decides between them.  When both are behind one
 * link, a server on that link already decided: it hosts the client we
 * have, met the incoming one first, merged the two itself (a swap, or a
 * held ghost's yield) and relayed the N without ending either -- no
 * other path relays an N for a nick whose holder it leaves in place.
 * The line that settles the pair (BX C naming the client we have as an
 * alias of the incoming one, or BX X of the client we have) is behind
 * the N on the same link.  So no collision: the N is installed beside
 * the client we have, and the settling line is followed.
 *
 * The N says a live primary by its hold mark -- or carries no mark we
 * trust at all (a server between us and the deciding one passes none
 * on, tags are off on the path) and the nick timestamp the client we
 * have carries: with a differing timestamp the deciding server runs the
 * classic rules itself, with an equal one it merges without a mark, so a
 * merge it may make is one we can follow.  An equal timestamp does not
 * prove a merge happened: should some path relay such an N with no
 * settling line behind it, the two stay under one nick here until either
 * leaves (registered).
 *
 * Every fact must hold; with any missing the classic collision rules
 * decide, as before.  Equal session ids only: two logins of one account
 * racing on two servers carry different ids, and the deciding server
 * takes the other id without a line a third server could follow.
 * @param[in] f The facts; NULL gives 0.
 * @return 1 when the N introduces the successor, else 0.
 */
extern int bounce_same_link_successor(const struct bounce_successor_facts *f);

/** What a server that stands between two same-nick clients of one
 * session knows when an N names the nick of a client it has behind
 * another link (bounce_relay_keeps()). */
struct bounce_relay_facts {
  int from_server;       /**< the N introduces a user (a server's line) */
  int aware;             /**< that user's server is IRCv3-aware */
  int sessid_current;    /**< the N carried a session id of its own */
  int existing_remote_user; /**< the client we have: a registered user of
                          *   another server with an account, not an alias */
  int same_account;      /**< both under one account name */
  int other_link;        /**< the client we have is behind another link
                          *   than the one the N came over */
  int same_sessid;       /**< the N's session id is the one the client we
                          *   have carries */
  int record_names_existing; /**< our record of that session names the
                          *   client we have as its primary */
  int kc_conflict;       /**< the two carry different Keycloak ids */
  int adjacent;          /**< the N comes from the incoming client's own
                          *   server over that server's own link to us:
                          *   the server that read our burst itself */
  int introduced;        /**< our burst to the N's link (this
                          *   establishment of it) introduced the client
                          *   we have: its server meets it by that
                          *   burst's N, as a client nobody vouches for */
  int in_burst;          /**< the N's link is still bursting to us: the N
                          *   is of that burst */
  int all_follow;        /**< every server known here that speaks the
                          *   bouncer lines ('F') announces these rules
                          *   ('K'): none of them answers the N a
                          *   yielding server relays with the classic
                          *   rules */
  int yield_link;        /**< both ends of the N's link announce 'Y'
                          *   (IsRelayYieldLink()): the linking server
                          *   yields whatever the order, and asks before
                          *   it says what follows (ship 2b) */
};

/** The relay rule: does the client we have keep its nick against an
 * incoming N, where its own server would keep it and the incoming
 * client's server cannot?
 *
 * A server between two same-nick clients of one session hosts neither,
 * and neither home has met the other's client yet: the N has to pass
 * here first.  The classic rules here end both at one nick time, and
 * with them the session on every server.
 *
 * The incoming client's server meets the client we have by the N our
 * burst sent it.  That N states no hold mark -- a burst never does for
 * another server's client -- so that server decides as it always has
 * against a client nobody vouches for: at differing nick times the
 * classic rules (or, for a held ghost of its own, the rebind, which asks
 * no nick time); at one nick time it merges by itself -- a live primary
 * of its own keeps only with the lower numeric and yields otherwise, a
 * held ghost of its own never keeps.  While our link still bursts to it
 * and its own burst has gone out, it reads its own client from the hold
 * mark that burst stated, the mark @a incoming carries; otherwise as the
 * client is at that moment.
 *
 * We read the client we have from our own record of its session
 * (@a existing: a held ghost or a live primary) and decide as its server
 * would, had the two met there: bounce_nick_verdict().  The N is
 * declined only where that keeps, the two nick times are one, AND the
 * client we have has the lower numeric: a live primary against a live
 * primary or a held ghost, a held ghost against a held ghost of the
 * session.
 *
 * The lower numeric is what makes the decline safe on every reading.
 * Read as a live primary, the incoming client keeps at its own server
 * only with the lower numeric (and our N is refused there); read as a
 * held ghost it never keeps.  The mark @a incoming carries is what that
 * server's burst stated, and not always what it decided from: a server
 * one release older whose burst is held back by a gate reads its client
 * as it is when it meets ours and states it as it is when the gate
 * opens, and a second link's burst replaces the mark a server kept.  So
 * a live primary of ours with the HIGHER numeric is left to the classic
 * rules against a held ghost, although the clients' own servers would
 * keep it.  Nor does it depend on our record: a wrong reading of the
 * client we have can lose the merge, never leave each side with a
 * client the other does not have.  At differing nick times both servers
 * run the classic rules, which agree.
 *
 * Only for an N of the incoming client's server's own burst, sent over
 * its own link (a server between reads our burst in its place and
 * decides for itself), about a client our burst to that link introduced
 * (one that reached us later it met by a relayed N, and read its own
 * client as it was by then), with a hold mark we trust on it.
 *
 * Over a link both of whose ends announce the yield rule ('Y', ship 2b;
 * @a f->yield_link) neither the numeric order nor either client's state
 * is read: a session member's N at one nick time is declined, and the
 * linking server yields to our N whatever it is -- its live primary goes
 * under the client we have (bounce_nick_verdict(), relayed_yield) and
 * asks that client's server before it says what the swap handed over,
 * its held ghost is rebound to it.  Every other condition above holds
 * as without the letter, and a login in no session is never declined.
 *
 * On keep the incoming N is declined here and goes no further: the
 * incoming client's server yields on reading our N, and the line it
 * sends then (BX C) introduces its client as a device, or it rebinds its
 * held ghost in place.  On anything else -- the incoming client should
 * win, the classic verdict, a fact missing -- the classic collision
 * rules decide, as before: this server never demotes, finishes or
 * announces a client it does not host.
 *
 * @param[in] f        The facts; NULL gives 0.
 * @param[in] existing The client we have: its state by our record, its
 *                     nick timestamp, session id and full numeric.
 * @param[in] incoming The incoming N's side.
 * @return 1 when the incoming N is declined, else 0.
 */
extern int bounce_relay_keeps(const struct bounce_relay_facts *f,
                              const struct bounce_nick_side *existing,
                              const struct bounce_nick_side *incoming);

/** What a server that declined an N for a client of another server
 * (bounce_relay_keeps()) knows when that client leaves it before the
 * declined client's server answered. */
struct bounce_declined_facts {
  int noted;          /**< an N was declined for the client that leaves */
  int same_link;      /**< the link that N came over is up, and is the
                       *   establishment it came over */
  int unanswered;     /**< that link has not answered the PING we queue
                       *   behind our burst (its merge window is open):
                       *   its server's answer to our N for the kept
                       *   client can still be on its way */
  int declined_known; /**< a client under the declined numeric is known
                       *   here: its server's BX C made it a device */
};

/** Is the declined client ended toward its own server?
 *
 * A declined N is neither installed nor passed on: its server is trusted
 * to read our burst's N for the client we kept and to answer it, by
 * making its own client that one's device (BX C) or by rebinding a held
 * ghost.  That answer is sent before the server's PONG to the PING we
 * queue behind our burst (bounce_away_restate_to()): it queues the PONG
 * behind every line it made reading the burst.  (Not before its
 * END_OF_BURST_ACK: a server sends one right behind its own
 * END_OF_BURST, before it has read a line of ours.)
 * When the kept client leaves us first -- its server splits away, it
 * quits, it is killed, a device is promoted into its place -- the BX C
 * names a primary we do not have and creates nothing, and the declined
 * client's server promotes its client back when it hears the kept one
 * left: a live user we were told of once, declined, and are never told
 * of again.  Its lines are dropped here and on every server behind us.
 *
 * So the declined client is ended toward its server, which is what the
 * classic rules did at the N: only while a decline is noted, over the
 * same establishment of the link, while the answer can still be on its
 * way, and while no client under the declined numeric is known here.
 * After the PONG nothing is ended: the numeric may be another client's
 * by then.
 *
 * @return non-zero when the declined client is to be ended. */
extern int bounce_declined_ends(const struct bounce_declined_facts *f);

/** Is the leaving of a client we kept remembered for the link its
 * declined N came over?
 *
 * The declined client's server answers our burst's N for the kept
 * client with one line for each client of its copy: the BX C that makes
 * the declined client a device, then one for every other device it
 * has.  Any of them can still be on its way until the link's PONG,
 * whether or not the declined client's own line was read in time.  So
 * the leaving is remembered under the conditions of
 * bounce_declined_ends() except the last: while a decline is noted,
 * over the same establishment of the link, until its PONG.
 *
 * @return non-zero when the leaving is to be remembered for the link. */
extern int bounce_declined_watches(const struct bounce_declined_facts *f);

/** What a server knows of a BX C whose primary it does not have. */
struct bounce_left_announce_facts {
  int kept_left;      /**< the primary the line names kept its nick here
                       *   against an N the line's link sent, and its
                       *   leaving is remembered for that link
                       *   (bounce_declined_watches()) */
  int ended_before;   /**< the line's device is the declined client that
                       *   was ended when the kept one left */
  int device_known;   /**< a client under the device's numeric is known
                       *   here */
  int device_behind;  /**< the device's server is known and is reached
                       *   over the link the line came over */
  int session_behind; /**< the session the line names is known here and
                       *   its primary is reached over the link the line
                       *   came over */
};

/** What becomes of such a line. */
enum bounce_left_announce {
  BOUNCE_LEFT_PASS,   /**< nothing of this: the line is treated as any BX C
                       *   whose primary is not known, and passed on */
  BOUNCE_LEFT_STOP,   /**< the line stops here, nothing is sent: its
                       *   device was ended already */
  BOUNCE_LEFT_END     /**< its device is ended toward its server, and the
                       *   line stops here */
};

/** A BX C names a primary we do not have: is its device ended toward its
 * own server?
 *
 * Any server drops a BX C whose primary it does not know, and the device
 * stays live on its server, unknown here and on every server behind us:
 * its lines are dropped with no error.  When the primary is a client we
 * kept against a declined N and that left before the link answered
 * (bounce_declined_watches()), the line is one of the declined copy's
 * answers to our burst, and its device is in that state by our doing:
 * we declined the copy's N, so nothing else will name its clients to
 * us.  It is ended toward its server, as the declined client itself is
 * (bounce_declined_ends()), and the line goes no further, since no
 * server behind us has the primary either.
 *
 * Never a client we know, never over another link than the line's, and
 * never the declined client a second time: its numeric may be another
 * client's by now.  And never a device of a session whose primary is
 * behind that link: the declined client was filed here in time and the
 * session went to its side when the kept client left, so it is a session
 * we have and agree on, and at the server of its primary the KILL of one
 * device ends all of it.  That line is passed on as any other whose
 * primary is not known.
 *
 * @param[in] f The facts; NULL gives BOUNCE_LEFT_PASS. */
extern enum bounce_left_announce
bounce_left_announce_action(const struct bounce_left_announce_facts *f);

/** Short names for logs: "classic", "keep", ... */
extern const char *bounce_nick_verdict_name(enum bounce_nick_verdict v);
extern const char *bounce_nick_action_name(enum bounce_nick_action a);

#endif /* INCLUDED_bouncer_converge_h */
