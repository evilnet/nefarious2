/*
 * IRC - Internet Relay Chat, include/bouncer_wire.h
 *
 * Pure wire decisions for the bouncer: which direct server link may hold
 * a given client "face", whether a live primary may be demoted into an
 * alias of a new primary, which way a same-nick merge goes, and the hold
 * mark a home server stamps on its client's N.  No ircd
 * dependencies, so the cmocka suite
 * (ircd/test/bouncer_wire_cmocka.c) compiles it standalone; the callers
 * in bouncer_session.c read the link and client state and pass it in.
 */
#ifndef INCLUDED_bouncer_wire_h
#define INCLUDED_bouncer_wire_h

#include "bouncer_rebind_auth.h"   /* enum BounceKcJoin (pure) */

#include <stddef.h>                /* size_t */
#include <stdint.h>                /* uint64_t */

/** May a direct server link know a face as a user it learned by N from
 * us?
 *
 * A legacy (non-IRCv3-aware) server knows a bouncer session only by the
 * faces it was introduced to by N.  When a face is retired or renumbered
 * on our side, every legacy link that may know it must be told (a Q, or
 * a BX P swap).  A link does NOT know the face when:
 *  - it is IRCv3-aware: it follows the session through BX/BS itself;
 *  - it is still burst-gated: we have sent it no N yet, and the burst it
 *    gets at release carries the final state once;
 *  - the face lives behind it: it introduced the face to us, so it is
 *    that link's own news, never ours to retract.
 * Any other link may know it, whatever face the session's burst records
 * name: a face also reaches a legacy link by the ordinary N relay, which
 * records nothing, and a record can be stale.  Telling a link that never
 * knew the face costs nothing: a stock server drops a Q from an unknown
 * numeric, and leaves a BX P whose old numeric it does not know alone.
 *
 * @param[in] link_aware       Nonzero if the link is IRCv3-aware.
 * @param[in] link_gated       Nonzero if the link's burst is still gated.
 * @param[in] face_behind_link Nonzero if the face is a remote client whose
 *                             direction is this link.
 * @return 1 if the link may know the face, else 0.
 */
extern int bounce_legacy_link_knows(int link_aware, int link_gated,
                                    int face_behind_link);

/** May a line go out to a link whose burst is still gated?
 *
 * While a link's burst is gated (bouncer convergence in flight,
 * server_estab), the two plain serv_butone senders
 * (sendcmdto_serv_butone, sendcmdto_flag_serv_butone) hold back every
 * line toward it but these: the burst at release carries the state the
 * others change, and the link cannot attribute a line from a client it
 * has not been introduced to.  (The IRCv3-only and legacy-only senders
 * send a gated link nothing.)
 *
 * What passes acts on what the gated link already has, and the burst
 * never re-sends it:
 *  - KILL (D): the link's own users; a KILL of one of our users is
 *    nothing to it (it has never heard of the user).  A stock server
 *    takes a KILL even from a prefix it does not know yet (an oper of
 *    ours).
 *  - SQUIT (SQ): our servers, which went out before the gate.
 *  - END_OF_BURST (EB), its ACK (EA): another server's, relayed.  No
 *    SERVER line is ever gated, so the link knows the server; the burst
 *    tail carries only our own EB and EA.  Held, the server stayed
 *    "bursting" on the link and on everything behind it until it split
 *    (X3 skips its users' automode, DNSBL, sockcheck and OpServ checks);
 *    and the EB of the burst that held the gate is relayed just before
 *    that gate releases (ms_end_of_burst), so it was always lost.
 *
 * Ban changes (GL, ZL, SU, JU) stay held: an oper's carries the oper's
 * numeric, which a stock server drops while it does not know it.  The
 * ban bursts are sent again when the gate releases instead
 * (server_release_burst_gate()); one the link already has is a no-op
 * there (same lastmod).
 *
 * @param[in] tok The P10 token of the line (TOK_*), as the sender has it.
 * @return 1 if the line goes to a gated link, else 0.
 */
extern int bounce_burst_gate_passes(const char *tok);

/** Where a live primary's demote into an alias of a new primary stands.
 *
 * The demote runs in two steps on one session: the demote proper (the
 * face, still the session's live primary, becomes an alias and the
 * primary slot is emptied), then the finish once the new primary's
 * Client exists (the slot takes the new primary).  Every caller asks the
 * same question at the stage it stands at, so a "yes" before the demote
 * means both steps succeed.
 */
enum bounce_demote_stage {
  BOUNCE_DEMOTE_PLAN,   /**< before the demote: the face is the live primary */
  BOUNCE_DEMOTE_FINISH  /**< after it: the face is an alias, the slot empty */
};

/** What the slot of the face's session holds. */
enum bounce_demote_slot {
  BOUNCE_SLOT_FACE,     /**< the face itself */
  BOUNCE_SLOT_EMPTY,    /**< nothing (between the demote and its finish) */
  BOUNCE_SLOT_OTHER     /**< another client */
};

/** The facts a demote rests on, read by the caller (each 0 or 1). */
struct bounce_demote_facts {
  /* The face: our client that becomes (or became) the alias. */
  int face_account_user;   /**< a registered user with an account */
  int face_alias;          /**< flagged as an alias */
  int face_held;           /**< a held ghost */
  int face_dying;          /**< its socket is dead, or it was killed */
  /* Its session. */
  int session_found;       /**< there is a session */
  int session_account;     /**< the session's account is the face's */
  enum bounce_demote_slot session_slot; /**< what its primary slot holds */
  /* The new primary. */
  int new_home_known;      /**< its home server is known */
  int new_home_aware;      /**< that home server is IRCv3-aware */
  int new_account;         /**< it carries the face's account */
  int kc_id_conflict;      /**< it and the session carry different Keycloak
                            *   ids (a missing id is no conflict) */
};

/** Why a demote cannot run (BOUNCE_DEMOTE_OK: it can). */
enum bounce_demote_bar {
  BOUNCE_DEMOTE_OK = 0,
  BOUNCE_DEMOTE_NO_NEW_HOME,      /**< the new primary or its home is unknown */
  BOUNCE_DEMOTE_LEGACY_HOME,      /**< the new primary is homed on a legacy server */
  BOUNCE_DEMOTE_NOT_ACCOUNT_USER, /**< the face is not a user with an account */
  BOUNCE_DEMOTE_FACE_ALIAS,       /**< plan: already an alias; finish: not demoted */
  BOUNCE_DEMOTE_FACE_HELD,        /**< the face is a held ghost */
  BOUNCE_DEMOTE_FACE_DYING,       /**< the face is on its way out */
  BOUNCE_DEMOTE_NO_SESSION,       /**< no session */
  BOUNCE_DEMOTE_SESSION_SLOT,     /**< plan: face not the primary; finish: slot taken */
  BOUNCE_DEMOTE_NEW_ACCOUNT,      /**< the new primary has no account, or another */
  BOUNCE_DEMOTE_SESSION_ACCOUNT,  /**< the session is another account's */
  BOUNCE_DEMOTE_KC_CONFLICT       /**< another Keycloak user (never merged) */
};

/** May a live primary be demoted into an alias of a new primary?
 *
 * A different Keycloak user under the same account name (the account was
 * recreated) is refused before anything else: sessions of different ids
 * are never merged, and both sides of a merge read the same two ids.  A
 * legacy home is refused: a legacy server has no sessions (the new
 * primary is not a session member) and BX C never reaches it, so it
 * could not carry the session's aliases.  A dying face is refused: an
 * alias exit broadcasts BX X and would end the session everywhere,
 * while the primary's own exit holds it.  At PLAN the face must be the
 * session's live primary; at FINISH it must be the alias the demote made
 * and the slot empty.  The account rules are the finish's, checked at
 * PLAN too, so a PLAN "yes" carries through the finish.
 *
 * @param[in] stage The step the caller stands at.
 * @param[in] f     The facts; NULL is refused.
 * @return BOUNCE_DEMOTE_OK, or the first bar that applies.
 */
extern enum bounce_demote_bar
bounce_demote_check(enum bounce_demote_stage stage,
                    const struct bounce_demote_facts *f);

/** A short name for a bar, for logs ("ok", "legacy home", ...). */
extern const char *bounce_demote_bar_name(enum bounce_demote_bar bar);

/** What a same-nick merge of two live primaries of one account does on
 * the side that receives the other primary's N. */
enum bounce_merge_choice {
  BOUNCE_MERGE_REFUSE,  /**< ours wins: refuse the N, the peer demotes */
  BOUNCE_MERGE_SWAP,    /**< ours loses and can be demoted: install the
                         *   incoming primary for IRCv3-aware links only,
                         *   swap the legacy face to it (BX P), demote */
  BOUNCE_MERGE_CLASSIC  /**< no merge: the classic nick-collision rules */
};

/** The merge's branch, from who wins and the demote's eligibility.
 *
 * Different Keycloak users are never merged, whichever side would win:
 * classic collision on both sides.  Otherwise the winner refuses the N.
 * The loser merges only when its demote can run (BOUNCE_DEMOTE_PLAN
 * said OK); a demote that cannot run leaves its primary live under the
 * nick the incoming N claims, so the classic rules decide (for one
 * account, the older nick wins).
 *
 * @param[in] we_lose Nonzero if our primary is the newer one.
 * @param[in] bar     bounce_demote_check(BOUNCE_DEMOTE_PLAN, ...) for our
 *                    primary and the incoming one.
 */
extern enum bounce_merge_choice bounce_merge_choose(int we_lose,
                                                    enum bounce_demote_bar bar);

/* The hold mark: the compact-tag ,H<x> segment a client's home server
 * puts on the client's N, after its ,S session id.  It tells the server
 * receiving the N what a same-nick verdict (bouncer_converge.h) needs to
 * know about the client and cannot learn any other way before the burst
 * ends: is it a held ghost, a live session primary, or a live login that
 * is not its session's primary.  Only servers that announce SERVER flag
 * H stamp and relay it; a server relaying someone else's N copies the
 * mark it received or sends none. */
#define BOUNCE_HOLD_MARK_HELD     'h'  /**< a held ghost with no live alias */
#define BOUNCE_HOLD_MARK_PRIMARY  'p'  /**< live, its session's primary */
#define BOUNCE_HOLD_MARK_OUTSIDER 'n'  /**< live, and not the primary of
                                        *   one session: in no session,
                                        *   only on a session's alias
                                        *   roster, or named as primary
                                        *   by two sessions */

/** The mark a home server stamps on its own client's N.
 *
 * The inputs are the predicates the same-nick verdict reads for the
 * client on its own server, so the server receiving the N decides from
 * the facts the home server would decide from:
 *  - held:    bounce_nick_side_held() -- a held ghost whose session has
 *             no live alias (a held ghost with one counts as live; one
 *             two sessions name is not held);
 *  - primary: the client is the hs_client of the session the session-id
 *             hint names (the verdict's local_is_session_primary); 0 for
 *             a client only on a roster or named by two sessions.
 * Both come from one bounce_nick_side_lookup() call.  A held ghost is
 * its session's hs_client too: held wins.
 *
 * @param[in] held    Nonzero if the client is held (see above).
 * @param[in] primary Nonzero if it is its session's primary.
 * @return BOUNCE_HOLD_MARK_HELD, _PRIMARY or _OUTSIDER.
 */
extern char bounce_hold_stamp(int held, int primary);

/** What our own record of a session says of a client of ANOTHER server
 * it names as its primary, as a hold mark.
 *
 * Only a client's own server knows all of its state, and stamps the mark
 * its N carries (bounce_hold_stamp()).  What another server knows is
 * what its record of the session says, kept up by that server's own
 * lines: the record's primary is a held ghost (the record is held and no
 * device of the session is connected: bounce_hold_stamp()'s held) or a
 * live primary.  Without a record that names the client it knows
 * nothing: no mark, never the outsider mark.
 *
 * This is never sent: a burst states no hold mark for another server's
 * client.  The server between two copies of a session reads the client
 * it has this way (bounce_relay_meets()).
 *
 * @param[in] record_names_client Our record of a session names the client
 *                                as its primary (one record, not two).
 * @param[in] record_holding      That record is held.
 * @param[in] live_aliases        Devices of that session we can see.
 * @return BOUNCE_HOLD_MARK_HELD or BOUNCE_HOLD_MARK_PRIMARY, or 0 for
 *         nothing known.
 */
extern char bounce_record_hold_mark(int record_names_client,
                                    int record_holding, int live_aliases);

/** Is @a mark one of the three hold marks?  A receiver keeps only these;
 * anything else on the wire reads as no mark. */
extern int bounce_hold_mark_valid(char mark);

/** May the hold marks of a client's N be trusted, given what the walk
 * from the client's home server toward us found?
 *
 * Trusted when we send marks ourselves (P10_MESSAGE_TAGS on), the walk
 * reached our own link, every server on it (home and our direct link
 * included) announced SERVER flag H, and our SERVER line to that link
 * announced H: the far end judges our marks by that announcement, so we
 * trust its marks only if it trusts ours.  For a direct link this is the
 * same fact on both ends; through more hops, and across a runtime switch
 * of the tags, the two ends can differ (registered).
 *
 * @param[in] hops        Servers on the path, home to our link inclusive.
 * @param[in] hops_with_h How many of them announced SERVER flag H.
 * @param[in] reached_us  Nonzero if the walk ended at our link.
 * @param[in] sent_h      Nonzero if our SERVER line to that link
 *                        announced H.
 * @param[in] tags_on     Nonzero if P10_MESSAGE_TAGS is on.
 * @return 1 if trusted, else 0.
 */
extern int bounce_hold_marks_trusted_path(int hops, int hops_with_h,
                                          int reached_us, int sent_h,
                                          int tags_on);

/** Which of our sessions a BX C files its alias into. */
enum bounce_alias_filing {
  BOUNCE_FILE_EXACT,    /**< the session of the id the BX C names */
  BOUNCE_FILE_PRIMARY,  /**< the session whose primary (hs_client) is the
                         *   primary the BX C names */
  BOUNCE_FILE_ACCOUNT,  /**< our session of the account: the BX C was sent
                         *   before its server took our id in a rename */
  BOUNCE_FILE_NONE      /**< none: the alias is tracked in no session */
};

/** Where a BX C's alias is filed, from what the lookups found.
 *
 * The id the BX C names first; else the session whose primary is the
 * BX C's primary (it follows a merge that left the ids apart); else our
 * session of the account, which covers a BX C sent before its server
 * took our id -- but never for an id BS C left unmirrored here: that
 * session was kept apart from ours (or loses to ours and is about to
 * end), and an alias of it is not one of ours.  A session of another
 * Keycloak user is refused by the caller, whichever is chosen.
 *
 * @param[in] exact      Nonzero if a session of the named id exists here.
 * @param[in] by_primary Nonzero if a session here has the named primary
 *                       as its hs_client.
 * @param[in] by_account Nonzero if the account has a session here that
 *                       the fallback may use (same Keycloak user).
 * @param[in] unmirrored Nonzero if BS C left the named id unmirrored here.
 */
extern enum bounce_alias_filing bounce_alias_filing(int exact, int by_primary,
                                                    int by_account,
                                                    int unmirrored);

/** What a BX C does with an alias this server knows already. */
enum bounce_bxc_known {
  BOUNCE_BXC_KNOWN_IGNORE,  /**< not the line's to change: a connection of
                             *   ours, or one behind another link */
  BOUNCE_BXC_KNOWN_KEEP,    /**< already as the line says: nothing changes */
  BOUNCE_BXC_KNOWN_REFILE   /**< it follows the line: its primary, its
                             *   record, its nick and its session id */
};

/** A BX C for an alias we know already: its server announces it again (a
 * link burst after an announcement we had, a session announced again), or
 * under another primary or session (its held copy yielded to another
 * server's live one, its session took another id).  Only the alias's own
 * server speaks for it, over the link it is behind.  The line then says
 * what the alias is now, as a BX C for a new one does: whose alias, filed
 * in which record (bounce_alias_filing()), under which nick (its
 * primary's: the line carries none) and which session id.
 *
 * @param[in] behind_link    The alias is behind the link the line came
 *                           over.
 * @param[in] same_primary   Its primary here is the one the line names.
 * @param[in] filed_as_named Our rosters list it where the filing order
 *                           puts it: in the record chosen and in no other,
 *                           or in none when the order chooses none.
 * @param[in] same_nick      It carries the named primary's nick.
 * @param[in] same_sessid    It carries the line's session id.
 */
extern enum bounce_bxc_known bounce_bxc_known_alias(int behind_link,
                                                    int same_primary,
                                                    int filed_as_named,
                                                    int same_nick,
                                                    int same_sessid);

/** Which of our sessions a BX P (a promote: <old primary> <new primary>
 * <session id>) updates. */
enum bounce_promote_session {
  BOUNCE_PROMOTE_EXACT,    /**< the session of the id the BX P names */
  BOUNCE_PROMOTE_PRIMARY,  /**< the session whose primary is the old one
                            *   and which lists the new one as its alias */
  BOUNCE_PROMOTE_NONE      /**< none: no session here is updated */
};

/** Where a BX P's promote lands, from what the lookups found.
 *
 * The id the BX P names first.  Else -- a merge left the two servers'
 * records of one session under two ids -- our session whose primary
 * (hs_client) is the BX P's old primary, but only when exactly one
 * session claims that primary and it lists the new primary on its alias
 * roster: the promote is then of our record's own alias.  A BX P whose
 * new primary is on no roster here (a swap of a face) updates nothing.
 *
 * @param[in] exact          Nonzero if a session of the named id exists.
 * @param[in] by_old_primary Nonzero if a session here has the old primary
 *                           as its hs_client.
 * @param[in] ambiguous      Nonzero if two or more sessions do.
 * @param[in] new_on_roster  Nonzero if that session lists the new primary
 *                           on its alias roster.
 */
extern enum bounce_promote_session
bounce_promote_session(int exact, int by_old_primary, int ambiguous,
                       int new_on_roster);

/** Deepest server tree a walk toward the root follows (P10 numbers at
 * most 4096 servers); a longer walk is a broken tree and answers "no". */
#define BOUNCE_MAX_SERVER_DEPTH 4096

/** Is @a srv the server @a departing, or a server behind it?
 *
 * Walks from @a srv toward the root of our server tree, one uplink at a
 * time (@a up), until it meets @a departing (yes) or the root, whose
 * uplink is itself or NULL (no).  The callers pass server Clients and
 * their cli_serv()->up; the walk only compares the pointers.
 *
 * @param[in] srv       Where to start (a client's server).
 * @param[in] departing The server leaving the network.
 * @param[in] up        The uplink of a server.
 * @return 1 when @a srv is at or behind @a departing, else 0.
 */
extern int bounce_server_at_or_behind(const void *srv, const void *departing,
                                      const void *(*up)(const void *));

/** Does a split ready a session for promotion, by where its primary is?
 *
 * A session whose primary is a client of another server is readied when
 * that server is the departing one or behind it: its primary leaves with
 * the split, and a surviving alias takes its place.  A session whose
 * primary is ours (live, or a held ghost) is never readied: the split
 * took nothing of it but aliases, and those leave by their own exits.  A
 * session with no primary at all (a replica BS C made whose primary
 * never resolved) has only the origin it recorded to go by.
 *
 * @param[in] has_primary    Nonzero if the session has a primary (hs_client).
 * @param[in] primary_local  Nonzero if that primary is our client.
 * @param[in] primary_behind Nonzero if its server is at or behind the
 *                           departing server.
 * @param[in] origin_behind  Nonzero if the server the session recorded
 *                           as its origin is at or behind the departing
 *                           server (read only when there is no primary).
 * @return 1 to ready the session, else 0.
 */
extern int bounce_squit_prepares(int has_primary, int primary_local,
                                 int primary_behind, int origin_behind);

/** What a session's hold timer does when the hold has run out. */
enum bounce_hold_expiry {
  BOUNCE_HOLD_END,      /**< our held ghost, no alias: the session ends
                         *   everywhere (BS X), the ghost leaves */
  BOUNCE_HOLD_PROMOTE,  /**< a live alias takes the primary's place */
  BOUNCE_HOLD_KEEP,     /**< the primary is not a ghost we hold (a client
                         *   of another server, or live): its holder
                         *   decides, nothing ends here */
  BOUNCE_HOLD_DROP      /**< no primary and no alias: our record goes,
                         *   nothing is sent */
};

/** The hold timer's action, from what the session is when it fires.
 *
 * Only the holder ends a session: a server ends one (BS X) only when the
 * primary is a ghost it holds.  A session whose primary is a client of
 * another server, or a live one, has moved since the timer was armed:
 * ending it from here would end it under that primary (a peer destroys
 * its record on BS X), and promoting an alias here would make a second
 * primary.
 *
 * Only the session's own live devices count (bounce_alias_is_own()): a
 * ghost whose roster lists only another copy's devices ends its own copy.
 *
 * @param[in] has_primary       Nonzero if the session has a primary.
 * @param[in] primary_ours_held Nonzero if it is a held ghost of ours.
 * @param[in] alias_count       The session's own live aliases on its
 *                              roster.
 */
extern enum bounce_hold_expiry bounce_hold_expiry_action(int has_primary,
                                                         int primary_ours_held,
                                                         int alias_count);

/** Is an alias on a record's roster a device of that record's own copy of
 * the session -- one a promote may make its primary, and one that keeps
 * its held ghost from reading as held?
 *
 * Two servers can each hold a copy of one session (both held after a
 * split, under two nicks), and a burst files the other copy's live device
 * on our record's roster by the session id.  That device follows the
 * other copy's primary: a user, not an alias, that is not our record's
 * primary.  Promoting it would make our server decide for the other copy
 * (its holder does), and move the session onto that device under our
 * nick.  Every other alias is the record's own: one that follows our
 * primary, one whose primary is unknown or itself an alias, and every
 * alias of a record with no primary (a promote at a split).
 *
 * @param[in] has_slot             The record has a primary (hs_client).
 * @param[in] primary_set          The alias has a primary (alias_primary).
 * @param[in] primary_is_slot      That primary is the record's.
 * @param[in] primary_is_user      That primary is a user that is not an
 *                                 alias.
 * @return 1 if the alias is the record's own, else 0.
 */
extern int bounce_alias_is_own(int has_slot, int primary_set,
                               int primary_is_slot, int primary_is_user);

/** Does our held copy of a session yield to a peer's live copy of it?
 *
 * One session (one id) can be held here while the peer has it live: a
 * restart restored our ghost, or our primary's socket dropped during a
 * split while the peer promoted an alias.  The live copy wins (user,
 * 2026-10-24), whichever server either record names as the session's
 * origin: our ghost leaves and our record follows the peer's primary.
 * It yields only to a primary we can see -- one the peer introduced to us
 * under the session's id -- so a primary refused at N time (a same-nick
 * meeting this server kept) never takes the session from our ghost
 * afterwards; and never across Keycloak users.
 *
 * @param[in] ours_holding     Nonzero if our record is HOLDING and we hold
 *                             something of it here (its ghost, or an alias).
 * @param[in] ours_live        Nonzero if its primary is a live client of
 *                             ours (a record that only says HOLDING).
 * @param[in] theirs_active    Nonzero if the peer announces it active.
 * @param[in] their_primary    Nonzero if the peer's primary of it is known
 *                             here.
 * @param[in] kc_conflict      Nonzero if the Keycloak ids differ.
 * @return 1 when ours yields, else 0.
 */
extern int bounce_same_session_yields(int ours_holding, int ours_live,
                                      int theirs_active, int their_primary,
                                      int kc_conflict);

/** Does a BS X naming one of our records leave it in place?
 *
 * Only the server holding a session ends it.  A record whose primary is a
 * client of ours -- live, or a held ghost -- is held here: the BS X ends
 * the sender's own copy (its held copy's hold ran out, a client of a
 * session sharing the id lost a collision, a member there ended it) and
 * nothing of ours.  Our KILL path, our hold timer and our own users' commands
 * end it.  A primary being killed is on its way out: its exit ends the
 * session anyway.
 *
 * @param[in] has_primary    Nonzero if the record has a primary (hs_client).
 * @param[in] primary_ours   Nonzero if it is a user of ours (a live client
 *                           or a held ghost, not an alias).
 * @param[in] primary_killed Nonzero if it carries FLAG_KILLED.
 * @return 1 to keep the record (and not relay the BS X), else 0.
 */
extern int bounce_bsx_keeps(int has_primary, int primary_ours,
                            int primary_killed);

/** What a BS A line does to our record of the session it names. */
enum bounce_bsa_action {
  BOUNCE_BSA_INSTALL,  /**< the client it names is the session's primary:
                        *   it takes the primary slot, its numeric is kept */
  BOUNCE_BSA_NUMERIC,  /**< the client it names is not known here and the
                        *   slot is not ours: only its numeric is kept (a
                        *   holder that restarted renumbered its ghost) --
                        *   unless bounce_bsa_keeps_seen_primary() */
  BOUNCE_BSA_IGNORE    /**< the slot and the kept numeric stay as they are */
};

/** What a BS A does to the primary slot (hs_client) of our record.
 *
 * A BS A names one connection of the session by its sender's numeric:
 * the sender's primary or held ghost, or -- in a link burst -- each of
 * the sender's own aliases, for their activity.  It never puts in the
 * slot:
 *  - an alias, or a client our record lists on its alias roster: the
 *    line is that connection's own, and updates only its roster entry;
 *  - a client of ours: the sender cannot speak for it;
 *  - anything at all while the slot holds a client of ours, our live
 *    primary or our held ghost: only we decide what our own client is
 *    (the yield at BS C, the same-nick decisions, the post-burst
 *    reconcile), and a peer's burst announces its copy of the session,
 *    not ours.
 * When it puts nothing in, it also leaves the numeric our record keeps
 * alone.
 *
 * @param[in] resolved       Nonzero if the named numeric is a user here.
 * @param[in] cand_alias     Nonzero if that user is a bouncer alias.
 * @param[in] cand_on_roster Nonzero if our record lists it as an alias.
 * @param[in] cand_ours      Nonzero if it is a client of ours.
 * @param[in] slot_ours      Nonzero if our record's primary is a user of
 *                           ours (live, or a held ghost), not an alias.
 */
extern enum bounce_bsa_action bounce_bsa_action(int resolved, int cand_alias,
                                                int cand_on_roster,
                                                int cand_ours, int slot_ours);

/** Does a BS A that names a client not known here leave the numeric our
 * record keeps alone, although bounce_bsa_action() would take it?
 *
 * A link burst sends its users' N before its sessions' BS A, so a BS A of
 * a burst names a client we have -- unless its N was declined here (the
 * same-nick rules kept the client we have: bounce_relay_keeps(), or a
 * classic collision).  The numeric it carries is then the declined
 * copy's.  While another server's primary we can see holds the slot,
 * the numeric our record keeps is that primary's, and stays: it is read
 * with the record's origin when the slot empties, and the declined
 * copy's would name some other client of that origin, or none.  The
 * line's time is not our primary's activity either.
 *
 * Outside a burst the line says a connection attached at the sender, and
 * is taken as before; with nobody in the slot the numeric is all we know
 * of the primary, as before.
 *
 * @param[in] resolved  Nonzero if the named numeric is a user here.
 * @param[in] in_burst  Nonzero if the sender is bursting.
 * @param[in] slot_seen Nonzero if our record's primary is a user we have
 *                      (another server's; ours is bounce_bsa_action()'s).
 * @return 1 to change nothing of our record, else 0.
 */
extern int bounce_bsa_keeps_seen_primary(int resolved, int in_burst,
                                         int slot_seen);

/** Does a BS D leave our record of its session as it is, because the
 * ghost it names is no client of ours to see and another server's
 * primary we can see holds the slot?  (The twin of
 * bounce_bsa_keeps_seen_primary(), ship 2b.)
 *
 * A server between declined the N of a client (bounce_relay_keeps()), and
 * that client's socket dropped before its server read our N for the
 * client we kept: its server holds its copy and says so, naming the
 * client whose N we declined.  Applied, the line would hold our record
 * over a primary every server can see, empty the slot and replace the
 * channel list.  The line is passed on all the same: every server
 * decides for its own copy.  In a burst or not -- a hold is never a
 * connection attaching.
 *
 * @param[in] resolved  Nonzero if the named ghost is a user here.
 * @param[in] slot_seen Nonzero if our record's primary is a user we have
 *                      of another server (ours: bounce_bsd_action()).
 * @return 1 to change nothing of our record, else 0.
 */
extern int bounce_bsd_keeps_seen_primary(int resolved, int slot_seen);

/** Does a BS A our held copy of a session ignored make that copy yield?
 *
 * Outside a burst a BS A announces that a connection attached to the
 * sender's copy of the session: a revive of its held ghost, or a login
 * reclaiming it.  When our own held ghost holds the slot, the line
 * changes nothing (bounce_bsa_action), yet the session is now live
 * there and only held here: the live copy wins, as at BS C
 * (bounce_same_session_yields), and our copy yields to the client the
 * line names -- only to a live member of the session we can see.
 *
 * @param[in] in_burst        Nonzero if the sender is still bursting.
 * @param[in] slot_ours_held  Nonzero if the slot holds our held ghost.
 * @param[in] cand_member     Nonzero if the named client resolves, is
 *                            neither an alias nor on our roster nor ours,
 *                            is behind the link the line came over, and
 *                            carries this session's id.
 * @param[in] ours_holding    Nonzero if our record is HOLDING and we hold
 *                            something of it here.
 * @param[in] kc_conflict     Nonzero if the Keycloak ids differ.
 * @return 1 when our copy yields, else 0.
 */
extern int bounce_bsa_yields(int in_burst, int slot_ours_held,
                             int cand_member, int ours_holding,
                             int kc_conflict);

/** What a BS D (the sender's primary of a session went held) does to our
 * record of that session. */
enum bounce_bsd_action {
  BOUNCE_BSD_APPLY,    /**< our record follows: HOLDING, the sender's ghost
                        *   in the slot, its numeric, time and channels */
  BOUNCE_BSD_NOTE,     /**< our own client holds the slot: nothing of our
                        *   record changes; the sender holds its copy */
  BOUNCE_BSD_FORWARD   /**< a session of another Keycloak user: nothing
                        *   here, the line is only passed on */
};

/** What a BS D does, from the same facts BS A reads.
 *
 * A session of another Keycloak user that shares the id is kept apart:
 * nothing of ours changes.  A slot our own live primary or held ghost
 * holds is ours to decide: the line announces the sender's copy only,
 * and our record, its state, numeric, disconnect time and channels stay.
 *
 * @param[in] kc_conflict Nonzero if the named ghost's Keycloak id is not
 *                        the session's.
 * @param[in] slot_ours   Nonzero if our record's primary is a user of
 *                        ours (live, or a held ghost), not an alias.
 */
extern enum bounce_bsd_action bounce_bsd_action(int kc_conflict, int slot_ours);

/** After a BS D that left our record as it was (BOUNCE_BSD_NOTE), do we
 * announce our primary to the sender's link again?
 *
 * Only over our own LIVE primary: the sender's copy of the session just
 * went held while ours is live, and the live copy wins -- but a BS D says
 * nothing of ours, so the sender's held ghost would keep the nick until
 * its hold ran out.  Our primary's BS A, sent outside a burst, is what
 * makes a held copy yield (bounce_bsa_yields()).  Over our own held ghost
 * neither copy is live: nothing.  Only toward a link that announces the
 * hold mark: a build without the BS A install guard would install our
 * primary over its held ghost instead of yielding it.
 *
 * @param[in] action         What the BS D did (bounce_bsd_action()).
 * @param[in] slot_live      Our record's primary is our own live client
 *                           (not a held ghost, not an alias).
 * @param[in] link_hold_mark The link announced the hold mark (H).
 */
extern int bounce_bsd_reannounces(enum bounce_bsd_action action, int slot_live,
                                  int link_hold_mark);

/** What a BX P (a promote, or a face swap, on another server) does to our
 * record of the session it names. */
enum bounce_bxp_session_action {
  BOUNCE_BXP_APPLY,   /**< the record follows: the new client is its primary */
  BOUNCE_BXP_KEEP,    /**< our own live primary holds the slot: unchanged */
  BOUNCE_BXP_YIELD    /**< our own held ghost holds the slot: our held copy
                       *   yields to the sender's live one */
};

/** The BX P receiver's rule for our record, as at BS A and BS D: a record
 * whose primary slot holds our own client (live or a held ghost) is ours
 * to decide.  A BX P whose old client IS that slot renumbers it (a swap of
 * our face): applied.  A BX P whose new client is that slot names our own
 * client as the face: the record holds it already, and a held ghost stays
 * held (never a yield, which would exit the very client the line names).
 * Any other BX P names another server's copy of the session: over our live
 * primary nothing changes; over our held ghost the live copy wins
 * (bounce_same_session_yields()), as at BS A.
 *
 * @param[in] slot_ours      Our record's primary is a user of ours (live
 *                           or a held ghost), not an alias.
 * @param[in] slot_held      That user is a held ghost.
 * @param[in] old_is_slot    The BX P's old client is that user.
 * @param[in] new_is_slot    The BX P's new client is that user.
 * @param[in] ours_holding   Our record is HOLDING and held here.
 * @param[in] kc_conflict    The new client's Keycloak id is not the
 *                           session's.
 */
extern enum bounce_bxp_session_action
bounce_bxp_session_action(int slot_ours, int slot_held, int old_is_slot,
                          int new_is_slot, int ours_holding, int kc_conflict);

/** What a session primary's disconnect does.  One rule for every way a
 * primary goes: a QUIT, a socket that died (EOF, a read or write error, a
 * sendQ overflow) and a WebSocket close. */
enum bounce_disconnect {
  BOUNCE_DISCONNECT_EXIT,          /**< nothing of the session to keep: the
                                    *   client exits as it would in none */
  BOUNCE_DISCONNECT_PROMOTE_LOCAL, /**< try a live device of the session on
                                    *   this server: it takes the primary's
                                    *   place now, and the client exits */
  BOUNCE_DISCONNECT_HOLD_PROMOTE,  /**< held, and a live device on another
                                    *   server is promoted at the next tick;
                                    *   with none left then, still held */
  BOUNCE_DISCONNECT_BRIEF_PROMOTE, /**< held only until a live device on
                                    *   another server is promoted at the
                                    *   next tick; with none left then, the
                                    *   session ends */
  BOUNCE_DISCONNECT_HOLD           /**< held for the session's hold */
};

/** What bounce_disconnect_action() decides from. */
struct bounce_disconnect_facts {
  int killed;          /**< the client was KILLed: the KILL ends the whole
                        *   session, devices included */
  int logged_in;       /**< the client is still logged in: a session
                        *   outlives no logout */
  int bouncer_on;      /**< the bouncer is on for the client's class or for
                        *   the network */
  int local_user;      /**< the client is a registered user of ours */
  int active_primary;  /**< it is the primary of an ACTIVE session */
  int wants_hold;      /**< that session's hold preference */
  int own_aliases;     /**< live devices of the session's own copy on its
                        *   roster (bounce_alias_is_own()) */
  int local_tried;     /**< a promote of one of them on this server was
                        *   tried and found none */
};

/** The disconnect rule.  A live device of the session takes over before
 * anything is held: one on this server at once (its state here is the
 * truth, so the promote cannot cross that device's own exit), one on
 * another server after a hold, at the next tick.  The tick only lets a
 * BX X for that device that this server has already read land first; one
 * still on the wire can cross the BX P (the cross is narrowed, not
 * closed).  The hold preference
 * decides only when no device is left: hold, or exit.  So a session with
 * hold off still moves to a live device rather than leaving it without a
 * primary; its hold lasts until the next tick.  Every other guard is the
 * hold's own and stands for a promote too: a KILLed client, a client no
 * longer logged in, a bouncer that is off, a client not ours or not the
 * primary of an ACTIVE session keep nothing.
 *
 * @param[in] f The facts (NULL: EXIT).
 * @return The action.  After a PROMOTE_LOCAL that found no device here,
 *         ask again with local_tried set and own_aliases counted again.
 */
extern enum bounce_disconnect
bounce_disconnect_action(const struct bounce_disconnect_facts *f);

/** What the orphan sweep does with an alias that has lost its primary. */
enum bounce_orphan_action {
  BOUNCE_ORPHAN_KEEP,     /**< not ours to act on, or not an orphan */
  BOUNCE_ORPHAN_REPOINT,  /**< it follows its session's primary again */
  BOUNCE_ORPHAN_EXIT      /**< its session has no primary: it leaves
                           *   ("Bouncer session ended") */
};

/** The orphan sweep's rule: a backstop for an alias whose primary went
 * with no session end reaching it (an exit that took no device with it,
 * a split whose promote found none).  An alias has no nick of its own on
 * the network: left without a primary it is connected but invisible.
 *
 * Only an alias of ours is acted on: another server's alias is that
 * server's (exiting a remote client here splits the network).  An alias
 * that still follows a primary is no orphan, whether or not a record
 * files it.  An orphan its session's record still has a primary for
 * follows that primary again; any other orphan leaves.
 *
 * @param[in] local         The alias is a client of ours.
 * @param[in] has_primary   It still follows a primary.
 * @param[in] filed         A record of its session was found (the one
 *                          that lists it, else the one of its id).
 * @param[in] primary_live  That record has a primary: a user, not an
 *                          alias, not being killed.
 * @param[in] kc_conflict   That record is another Keycloak user's.
 */
extern enum bounce_orphan_action
bounce_orphan_alias_action(int local, int has_primary, int filed,
                           int primary_live, int kc_conflict);

/** Does a BS X that ends our record of a session end a device of ours
 * with it?
 *
 * The session's holder decided: every device of the session ends with it
 * (a device has no nick of its own; left behind it would be connected
 * but invisible).  Only a device of the session the holder ended: one of
 * our record's own copy, under the BS X's session id, of the session's
 * Keycloak user, following the sender's face (or no face), on a record
 * whose primary is the sender's (or that has none).
 *
 * @param[in] sender_holds   Our record's primary is a client of the
 *                           BS X's sender, or the record has none.
 * @param[in] own            The device is our record's own copy's
 *                           (bounce_alias_is_own()).
 * @param[in] follows_sender The device follows no primary, or a client
 *                           of the sender.
 * @param[in] same_id        The device carries the BS X's session id.
 * @param[in] kc_conflict    The device's Keycloak id is not the
 *                           session's.
 */
extern int bounce_bsx_ends_device(int sender_holds, int own,
                                  int follows_sender, int same_id,
                                  int kc_conflict);

/** How a session is ended for the devices on its roster. */
enum bounce_session_end {
  BOUNCE_END_KILL,    /**< a KILL or other enforcement: the whole session */
  BOUNCE_END_RETIRE   /**< our held copy gives way to another copy */
};

/** Does ending a session exit a device on its roster?  A KILL ends the
 * whole session: every device, another copy's included (#12).  A retire
 * ends our own copy only: another copy's device follows that copy's
 * primary, which carries on.
 *
 * @param[in] how The kind of end.
 * @param[in] own The device is the record's own copy's
 *                (bounce_alias_is_own()).
 */
extern int bounce_session_end_exits(enum bounce_session_end how, int own);

/** Why a connection is forced off. */
enum bounce_forced_exit {
  BOUNCE_FORCED_FLOOD,      /**< Excess Flood, in any of its forms */
  BOUNCE_FORCED_WEBSOCKET,  /**< a WebSocket frame, size, fragment or
                             *   UTF-8 error */
  BOUNCE_FORCED_BUFFER,     /**< the receive buffer took no more data */
  BOUNCE_FORCED_BAN,        /**< a G-, K- or Z-line, a banned client
                             *   version */
  BOUNCE_FORCED_SERVICES    /**< a quit services forced (SVSQUIT) */
};

/** Is a forced exit punitive (an oper's or services' enforcement) rather
 * than a fault of the connection? */
extern int bounce_forced_exit_punitive(enum bounce_forced_exit why);

/** What a forced exit does to the session its victim carries. */
enum bounce_forced_action {
  BOUNCE_FORCED_PLAIN,       /**< nothing of a session to act on: the
                              *   victim exits as it would in none */
  BOUNCE_FORCED_DISCONNECT,  /**< a fault: the disconnect rule
                              *   (bounce_disconnect_action()) -- another
                              *   device takes over, else hold or exit */
  BOUNCE_FORCED_END_SESSION, /**< enforcement on the session's primary:
                              *   the whole session ends first (every
                              *   device, everywhere), then its exit
                              *   sends the usual QUIT */
  BOUNCE_FORCED_END_BY_PRIMARY, /**< enforcement on a device whose primary
                              *   is ours: the session ends first and its
                              *   primary exits with the same reason */
  BOUNCE_FORCED_END_BY_HOLDER /**< enforcement on a device whose primary is
                              *   another server's: the device exits here,
                              *   and the end goes to that server, which
                              *   ends the whole session
                              *   (bounce_end_route()) */
};

/** Bans end the session; faults promote (user, 2026-10-27).  Enforcement
 * on any connection of a session ends the whole session like a KILL
 * (#12).  A primary on another server is that server's to exit: a ban on
 * a device here whose primary is elsewhere exits the device, and the end
 * goes to the primary's server (user, 2026-10-27: a ban on a device ends
 * the whole session).  A fault on a primary goes through the disconnect
 * rule; a device's exit is always its own.
 *
 * @param[in] why             Why the victim is forced off.
 * @param[in] is_alias        The victim is an alias.
 * @param[in] session_primary The victim is the primary of a session.
 * @param[in] primary_ours    The victim is an alias whose session primary
 *                            is a user of ours.
 * @param[in] primary_remote  The victim is an alias whose session primary
 *                            is a user of another server.
 */
extern enum bounce_forced_action
bounce_forced_exit_action(enum bounce_forced_exit why, int is_alias,
                          int session_primary, int primary_ours,
                          int primary_remote);

/** Does a KILL take its KILLer along with the session it ends?  An opered
 * device of a session (OPER on any device opers the session, #14) that
 * KILLs its own nick KILLs its session's primary, and the session's end
 * exits every device on the roster (#12): bounce_kill_session() under the
 * KILL of a primary of ours, exit_one_client()'s KILLED cascade under the
 * relayed KILL of another server's.  That would free the connection whose
 * KILL is being handled while do_kill() and parse_client() still read it
 * (race survey #8, 2026-11-06: SIGSEGV at parse.c:1744 or s_misc.c:998).
 * Such a KILLer leaves the roster before the end and exits last, after
 * the victim, as BOUNCER RESET's caller does.  Only a device of ours: a
 * KILL from another server's device arrives on a server link, and that
 * device's own server spares it.
 *
 * @param[in] killer_device_here The KILLer is a device (alias) of ours.
 * @param[in] killer_is_victim   The KILLer KILLs itself.
 * @param[in] killer_in_session  The KILLer is on the roster of the
 *                               victim's session, or follows the victim as
 *                               its primary.
 * @param[in] victim_is_primary  The victim is its session's primary (live
 *                               or held): its exit ends the session.
 */
extern int bounce_kill_takes_killer(int killer_device_here,
                                    int killer_is_victim,
                                    int killer_in_session,
                                    int victim_is_primary);

/** What a KILL of a session's device does, here, to the session's
 * primary.  The KILL of any device ends the whole session (#6, #12); the
 * KILL on the wire names the device only (a server KILL by numeric). */
enum bounce_device_kill {
  BOUNCE_DEVICE_KILL_ELSEWHERE, /**< no primary of ours: another server's
                                 *   (the KILL, relayed everywhere, reaches
                                 *   that server, which ends the session
                                 *   there; nothing of another server's is
                                 *   exited here, B-2), or none */
  BOUNCE_DEVICE_KILL_UNDER_WAY, /**< ours, and already leaving: KILLed
                                 *   itself (its own KILL is on the wire and
                                 *   its exit ends the session) or mid-exit;
                                 *   a second exit would free it twice */
  BOUNCE_DEVICE_KILL_END_HERE   /**< ours: the session ends here (every
                                 *   other device, everywhere; BS X; the
                                 *   record), then the primary leaves with
                                 *   its QUIT toward every link.  Never
                                 *   under FLAG_KILLED, which suppresses the
                                 *   QUIT: no KILL named the primary, so
                                 *   every other server would keep it (race
                                 *   survey #8, section 3, 2026-11-06) */
};

/** What a KILL of a device does to its session's primary here.
 *
 * @param[in] primary_ours    The device's primary is a user of ours (live
 *                            or a held ghost).
 * @param[in] primary_leaving That primary is already leaving: FLAG_KILLED,
 *                            or mid-exit (FLAG_CLOSING).
 */
extern enum bounce_device_kill bounce_device_kill_action(int primary_ours,
                                                         int primary_leaving);

/** How a member's end of a session ends it.  On the wire (BS E) a letter:
 * bounce_member_end_letter(), bounce_member_end_parse().  The kinds differ
 * in what the end does besides ending the session (its side effects,
 * bounce_end_side_effects()) and in whether the holder may refuse it. */
enum bounce_member_end {
  BOUNCE_MEMBER_END_DISCONNECT, /**< BOUNCER DISCONNECT (a member's or an
                                 *   oper's): the session and every device
                                 *   of it end; a live primary carries on
                                 *   outside it; no preference is written
                                 *   ('D') */
  BOUNCE_MEMBER_END_HOLD_OFF,   /**< BOUNCER SET HOLD off, PERSISTENCE SET
                                 *   OFF, MODE -b: as a DISCONNECT, and the
                                 *   account's hold preference goes to 0
                                 *   ('O') */
  BOUNCE_MEMBER_END_DETACH,     /**< PERSISTENCE DETACH: as a HOLD_OFF, and
                                 *   the account's webpush subscriptions are
                                 *   forgotten; refused while a connection
                                 *   on a class that enforces persistence
                                 *   holds the session (bounce_end_refused();
                                 *   'T') */
  BOUNCE_MEMBER_END_RESET       /**< BOUNCER RESET, ORESET, a ban: the
                                 *   session and every connection of it
                                 *   end, the primary too; no preference is
                                 *   written ('R') */
};

/** The wire letter of @a how ('D', 'O', 'T' or 'R'). */
extern char bounce_member_end_letter(enum bounce_member_end how);

/** What an end does besides ending the session (bounce_end_side_effects()). */
#define BOUNCE_END_FX_HOLD_OFF        0x1 /**< the hold preference goes to 0 */
#define BOUNCE_END_FX_WEBPUSH_FORGET  0x2 /**< the account's webpush
                                           *   subscriptions are forgotten */

/** The side effects of @a how, as the local command applies them.  The
 * server that ends the session applies them; a server that carries the end
 * to the holder applies none (bounce_end_asker_applies()), so a refused or
 * lost end leaves the preference as it was.
 *
 * @param[in] how The kind of end.
 * @return A mask of BOUNCE_END_FX_*.
 */
extern unsigned int bounce_end_side_effects(enum bounce_member_end how);

/** May a member's end install, as the primary of a record that knows it
 * only by an announced ghost numeric, the client that numeric resolves to?
 * Never an alias or a client the record lists as one (the facts a BS A
 * install checks, bounce_bsa_action()); a client of ours only when it is
 * this session's own held ghost.  Decided from the client itself, not from
 * the numeric's server prefix: the prefix is what resolved it.
 *
 * @param[in] alias      The candidate is an alias.
 * @param[in] on_roster  The record's roster lists the candidate.
 * @param[in] ours       The candidate is a client of ours.
 * @param[in] held_ghost The candidate is a held ghost of ours in this
 *                       session (by its session id).
 */
extern int bounce_member_end_resolve_admits(int alias, int on_roster, int ours,
                                            int held_ghost);

/** Does the server that ends a session refuse @a how, as the local
 * command would?  PERSISTENCE DETACH is refused while the session is held
 * open by a connection on a class that enforces persistence (hs_enforced,
 * which each server knows of its own connections only); no other end is.
 *
 * @param[in] how      The kind of end.
 * @param[in] enforced The record here is enforced (hs_enforced).
 */
extern int bounce_end_refused(enum bounce_member_end how, int enforced);

/** Does a session's end on this server take a device of ours that follows
 * the session's primary?  Only one of this session: filed on its roster,
 * or carrying its id, and of its Keycloak user (as a BS X's receiver
 * judges a device, bounce_bsx_ends_device()).
 *
 * @param[in] filed       The record's roster lists the device.
 * @param[in] same_id     The device carries the session's id.
 * @param[in] kc_conflict The device's Keycloak id is not the session's.
 */
extern int bounce_end_takes_device(int filed, int same_id, int kc_conflict);

/** The member end a wire letter names, or -1 for one this server does not
 * know (a newer peer's: the line is dropped, never guessed at). */
extern int bounce_member_end_parse(const char *letter);

/** Where a member's end of a session is decided. */
enum bounce_end_route {
  BOUNCE_ROUTE_HERE,     /**< we hold the session (its primary is ours, live
                          *   or held), or nobody does (no primary): it ends
                          *   here */
  BOUNCE_ROUTE_CARRY,    /**< its primary is another server's, reached
                          *   through servers that read the carry: the end
                          *   goes there (BS E), and that server decides */
  BOUNCE_ROUTE_OWN_COPY  /**< its primary is another server's, behind one
                          *   that does not read the carry (an older fork
                          *   server): our copy ends, and our BS X tells
                          *   the holder, as before */
};

/** Only the holder ends a session (design intent #11).  A member's end
 * issued where the session's primary is not -- on a device's server, or
 * by an oper there -- is the holder's to carry out: it goes to the
 * primary's server, which ends the session there and tells every server
 * (BS X).  Toward a server that would drop the carry the end stays what
 * it was: our own copy ends.
 *
 * @param[in] has_primary       The record has a primary (a user).
 * @param[in] primary_ours      That primary is a client of ours (live, or
 *                              a held ghost).
 * @param[in] route_reads_carry Every server from the primary's up to us
 *                              announced the hold mark (flag H): it reads
 *                              BS E.
 */
extern enum bounce_end_route bounce_end_route(int has_primary,
                                              int primary_ours,
                                              int route_reads_carry);

/** Does the server a member's end was issued on apply its side effects
 * itself?  Not when the end is carried to the holder, which applies them
 * when it accepts the end.
 *
 * @param[in] route Where the end is decided (bounce_end_route()).
 */
extern int bounce_end_asker_applies(enum bounce_end_route route);

/** What a member's end does here with a BS E, a member's end carried. */
enum bounce_bse_action {
  BOUNCE_BSE_END,      /**< we hold the session (or nobody does): it ends
                        *   here */
  BOUNCE_BSE_FORWARD,  /**< its primary is further on, behind servers that
                        *   read the line: passed on toward it */
  BOUNCE_BSE_DROP,     /**< no record of it here, a kind this server does
                        *   not know, or its primary is back toward the
                        *   sender (and no promote of ours handed it there)
                        *   or behind a server that would drop the line */
  BOUNCE_BSE_RETURN    /**< our own promote just handed the session to a
                        *   device behind the sender, which now holds it:
                        *   the line goes back there once (W3 12c-4) */
};

/** The holder's side of bounce_end_route(): a BS E that reaches the
 * server holding the session ends it there; one that reaches a server on
 * the way is passed on toward the primary, never back -- except once, by
 * the server whose own promote moved the session while the line was on
 * its way: that promote handed it to a device behind the sender (the BX P
 * is queued on that link ahead of this line), so the line goes back to
 * the device's server, the holder now, which decides (12b M2, W3 12c-4).
 * The bound needs no hop count, only that a stale hand-off never stands:
 * every path by which another server's promote or hold supersedes ours
 * drops our hand-off -- its BX P installs through the checked install, its
 * BS D (it holds the session) and a BX P whose new face already left here
 * (HOLD_OLD) clear it, as does every local install (W3 12c-4 fix 1) -- so
 * a return needs a promote of ours toward the sender that is still the
 * session's last move, and a second return a real promote back across the
 * link in between.
 *
 * @param[in] known_kind        The line's end letter is one we know.
 * @param[in] found             We have a record of the session.
 * @param[in] has_primary       The record has a primary (a user).
 * @param[in] primary_ours      That primary is a client of ours.
 * @param[in] toward_sender     That primary is behind the link the line
 *                              came from.
 * @param[in] route_reads_carry Every server from the primary's up to us
 *                              reads BS E.
 * @param[in] active            The record is ACTIVE.
 * @param[in] handed_to_primary The primary is the device a promote of ours
 *                              handed the session to (hs_handoff names it).
 * @param[in] link_gated        The link the line came from is burst-gated
 *                              (our BX P to it may not have gone yet).
 */
extern enum bounce_bse_action bounce_bse_action(int known_kind, int found,
                                                int has_primary,
                                                int primary_ours,
                                                int toward_sender,
                                                int route_reads_carry,
                                                int active,
                                                int handed_to_primary,
                                                int link_gated);

/** A member's end this server returned to the device its promote handed
 * the session to is noted (memory only) for the crossed path: if that
 * device's own exit crosses the promote, the noted end is what this
 * server applies (BOUNCE_CROSSED_END_NOTED).  Is @a incoming noted over
 * what is noted already?  A RESET-kind end (a reset, a ban) overrides a
 * noted end of any other kind; otherwise the first end noted is kept, as
 * on the success path, where the first end to arrive ends the session
 * and the next finds no record (W3 12c-4 fix 1).
 *
 * @param[in] noted    The kind noted (enum bounce_member_end), -1 if none.
 * @param[in] incoming The kind of the end being returned.
 */
extern int bounce_end_note_replaces(int noted, int incoming);

/** What a member's end does to the session's primary on the server that
 * ends it. */
enum bounce_end_primary {
  BOUNCE_END_PRIMARY_STAYS,   /**< it carries on, outside the session */
  BOUNCE_END_PRIMARY_EXITS,   /**< it leaves with the session */
  BOUNCE_END_PRIMARY_ASKED,   /**< it is the connection being handled: not
                               *   exited under its own command (a RESET
                               *   exits its caller last) */
  BOUNCE_END_PRIMARY_REMOTE   /**< another server's (or none): never exited
                               *   here -- an exit of a remote client
                               *   splits the network */
};

/** A DISCONNECT leaves the live primary connected, outside the session; a
 * RESET takes it.  A held ghost has no connection to carry on with: it
 * leaves either way (left, it would hold the nick with no session and no
 * timer to end it) -- even when it is the connection a command is
 * handled for (services' SVSMODE -b names the ghost itself), so such a
 * caller runs the end after it is done with the ghost.
 *
 * @param[in] how          The kind of end.
 * @param[in] primary_ours The record's primary is a client of ours.
 * @param[in] held         It is a held ghost.
 * @param[in] handled      It is the connection whose command this is.
 */
extern enum bounce_end_primary bounce_end_primary(enum bounce_member_end how,
                                                  int primary_ours, int held,
                                                  int handled);

/** Does a BS X we keep (bounce_bsx_keeps()) announce our copy to the link
 * it came from?  The sender's copy has ended: a login there before the
 * next link burst would otherwise start a session of its own beside ours.
 * Only toward a link that announces the hold mark.
 *
 * @param[in] kept           We keep our record (we hold the session).
 * @param[in] link_hold_mark The link announced flag H.
 */
extern int bounce_bsx_keep_reannounces(int kept, int link_hold_mark);

/** What a server does with a BX X that removes its record's primary. */
enum bounce_crossed_action {
  BOUNCE_CROSSED_LEAVE,    /**< not a promote of ours: the record is left
                            *   with no primary, for its holder */
  BOUNCE_CROSSED_KEEP,     /**< another server's promote, crossed here: the
                            *   primary stays until that server decides */
  BOUNCE_CROSSED_PROMOTE,  /**< another device of the session takes over */
  BOUNCE_CROSSED_END,      /**< the session ends (BS X); the user loses it,
                            *   and every server's users see it quit */
  BOUNCE_CROSSED_END_NOTED /**< the session ends by the end this server
                            *   returned to that device (W3 12c-4): its
                            *   kind, its reason, its side effects */
};

/** A BX X can remove the primary of our record: the device a promote of
 * ours made the primary, whose own exit (sent while it was an alias
 * there) crossed our BX P.  Clean up and accept the loss (user,
 * 2026-10-27): another device of the session's own copy takes over, else
 * the session ends.  Only the server whose promote handed the session to
 * that device decides, and only while the record is still the live
 * session that promote made.
 *
 * A server between the two sees the same crossing: it applied the BX P and
 * then reads the BX X from the device's side.  The promoter answers with a
 * BX P naming the removed device as the old face, or with a BS X, so this
 * server keeps the device's client and its legacy links' face until then
 * (hs_crossed_face, with its backstop).  Any other server leaves its record
 * to the promoter.
 *
 * A member's end that this server returned to that device (the device's
 * server asked for it just before the exit) and noted takes precedence,
 * whether or not devices are left: a ban on a device ends the whole
 * session (user, 2026-10-27), and so does an end followed by a quit.
 *
 * @param[in] handed_to_it  Our own promote made the removed client the
 *                          session's primary.
 * @param[in] installed     A BX P from another server made it the primary,
 *                          and the BX X came from the device's own link.
 * @param[in] active        The record is ACTIVE (a held record is not the
 *                          promote's any more).
 * @param[in] own_devices   Live devices of the session's own copy left.
 * @param[in] noted         An end returned to that device is noted, and
 *                          this server does not refuse it
 *                          (bounce_end_refused()).
 */
extern enum bounce_crossed_action bounce_crossed_bxx_action(int handed_to_it,
                                                            int installed,
                                                            int active,
                                                            int own_devices,
                                                            int noted);

/** What a BX P naming a client this server does not know does here. */
enum bounce_bxp_unknown {
  BOUNCE_BXP_FORWARD,          /**< nothing here: the line is only passed on */
  BOUNCE_BXP_HOLD_OLD,         /**< the new face already left here (its exit
                                *   crossed the promote): the old face is
                                *   kept until the session's holder decides,
                                *   and the face our legacy links now hold
                                *   (the line renumbers them) is noted */
  BOUNCE_BXP_FOLLOW_CROSSED,   /**< the old face is the one noted for a
                                *   record of ours: it stands for that
                                *   record's kept primary, and the line is
                                *   applied to it as any BX P is */
  BOUNCE_BXP_RENUMBER_CROSSED  /**< the old face is a noted one and the new
                                *   face left too: the note follows the
                                *   legacy links' renumbering */
};

/** The device's server's side of a promote that crossed its device's
 * exit.  The promote's BX P names a new face that already left here; its
 * old face is the sender's former primary, which the sender exits
 * silently.  It stays here until the holder decides: a later BX P from
 * the face the legacy links now hold moves it to the device that takes
 * over, as any BX P does; the session's end (BS X) takes it.
 *
 * @param[in] old_known            The old client resolves here.
 * @param[in] new_known            The new client resolves here.
 * @param[in] old_is_lines_primary The old client is a user, not an alias,
 *                                 not ours, introduced by the line's
 *                                 direction, and the primary of a record
 *                                 of ours.
 * @param[in] new_numeric_ok       The new numeric is a full YYXXX
 *                                 (bounce_bx_numeric_ok()).
 * @param[in] old_is_crossed_face  The old numeric is the face noted for a
 *                                 record of ours.
 */
extern enum bounce_bxp_unknown bounce_bxp_unknown_action(int old_known,
                                                         int new_known,
                                                         int old_is_lines_primary,
                                                         int new_numeric_ok,
                                                         int old_is_crossed_face);

/** Is @a numeric a full user numeric as a BX line must carry it: exactly
 * five characters (YYXXX), every one of the numnick alphabet (A-Z a-z 0-9
 * [ ])?  findNUser() checks only the length, and reads a character
 * outside the alphabet as 'A': "AB_AA" would name ABAAA.  Every numeric
 * a server assigns or accepts (SetLocalNumNick(), an N or BX C checked by
 * ValidUserNumNick()) passes, so only a malformed line is refused.
 *
 * @param[in] numeric A numeric from the line (NULL: not one).
 * @return 1 when well formed, else 0.
 */
extern int bounce_bx_numeric_ok(const char *numeric);

/** May a BX P that names a client this server does not know be passed
 * on?  Only when both numerics are full YYXXX ones (bounce_bx_numeric_ok()).
 * A stock server reads a shorter one as a one-character server and a
 * two-character client, and a character outside the alphabet as 'A': an
 * older fork peer's oper RESUME sent a BX P of three-character numerics,
 * and a stock receiver could renumber an unrelated user.  Such a line is
 * dropped here, never forwarded (W3 final fix wave, lens-1 M2).
 *
 * @param[in] old_numeric The line's old numeric (NULL: not forwardable).
 * @param[in] new_numeric The line's new numeric (NULL: not forwardable).
 * @return 1 when both are well formed, else 0.
 */
extern int bounce_bxp_forwardable(const char *old_numeric,
                                  const char *new_numeric);

/** Where a record's crossed-promote note stands (hs_crossed_face, with
 * the kept primary's numeric). */
enum bounce_crossed_note {
  BOUNCE_NOTE_NONE,   /**< no note */
  BOUNCE_NOTE_KEPT,   /**< noted, and the record's primary is still the
                       *   primary it kept for the holder */
  BOUNCE_NOTE_STALE   /**< noted, but something else holds the primary
                       *   slot now: the note is dropped, nothing acted on */
};

/** A crossed-promote note acts only on the primary it was taken for: the
 * holder's end, the backstop and the kept primary's exit never touch a
 * client another path installed meanwhile (a split's promote, a relink's
 * BS A), which may be the session's own live primary.
 *
 * @param[in] noted        The record carries a note.
 * @param[in] slot_is_kept Its primary is the client the note kept.
 */
extern enum bounce_crossed_note bounce_crossed_note_state(int noted,
                                                          int slot_is_kept);

/** What the crossed-promote backstop does with a record. */
enum bounce_crossed_backstop {
  BOUNCE_BACKSTOP_NONE,  /**< no note */
  BOUNCE_BACKSTOP_WAIT,  /**< the holder may still decide */
  BOUNCE_BACKSTOP_END,   /**< the holder never decided: the copy ends here */
  BOUNCE_BACKSTOP_DROP   /**< the slot holds another client now: drop the
                          *   note, end nothing */
};

/** The backstop's rule, on top of bounce_crossed_note_state(): a note on
 * the kept primary waits @a wait_max for the holder, then the copy ends
 * here; a stale note is dropped at once, whatever its age.
 *
 * @param[in] noted        The record carries a note.
 * @param[in] slot_is_kept Its primary is the client the note kept.
 * @param[in] age          Seconds since the note was taken.
 * @param[in] wait_max     How long the holder gets.
 */
extern enum bounce_crossed_backstop
bounce_crossed_backstop_action(int noted, int slot_is_kept, long age,
                               long wait_max);

/** Does installing a primary in a record's slot retract its noted face
 * first?  Our legacy links hold the noted face for the kept primary; a
 * different client in the slot (not by a promote of ours, which
 * renumbers that face) leaves them a face nothing stands behind.
 *
 * @param[in] noted       The record carries a note.
 * @param[in] new_is_kept The client being installed is the kept primary.
 */
extern int bounce_crossed_replace_retracts(int noted, int new_is_kept);

/** What a re-point of the outgoing client's devices does with a client
 * (bounce_repoint_aliases()). */
enum bounce_repoint_take {
  BOUNCE_REPOINT_SKIP,    /**< not a device of the outgoing client */
  BOUNCE_REPOINT_OWN,     /**< an alias of ours: it follows the new primary,
                           *   takes its nick (its socket told first), the
                           *   record's id and filing, and is announced */
  BOUNCE_REPOINT_REMOTE   /**< another server's alias: it follows the new
                           *   primary in our view only (its own server
                           *   speaks for it) */
};

/** Which clients follow a new primary when the client they followed stops
 * being the session's primary (a demote, a held copy's yield, a held
 * ghost's yield, a BX P): every device of the outgoing client moves with
 * it (T12-2).  Left behind, a device would be an alias of an alias: its
 * lines toward a legacy link go out under a numeric the link no longer
 * knows, its nick goes stale, and the other servers never learn it.
 *
 * Taken: an alias that follows the outgoing client, filed on any record
 * or none; and an alias filed in the record the new primary takes that
 * follows nobody -- filed by its numeric on the roster AND in the record
 * by its session id (a roster numeric can be stale, and reused by another
 * session's client).  Not taken: anything that is not an alias, the new
 * primary itself, an alias that follows another client (another copy's
 * device, filed here by the session id, follows its own copy's primary),
 * and, however it was found, a client of another account or of another
 * Keycloak user than the record's (#16; a missing id is no conflict).
 *
 * @param[in] alias        The client is a bouncer alias.
 * @param[in] is_new       It is the new primary.
 * @param[in] follows_old  Its primary is the outgoing client (never true
 *                         for an outgoing client the caller does not
 *                         know).
 * @param[in] follows_none It has no primary.
 * @param[in] on_roster    The record the new primary takes lists its
 *                         numeric.
 * @param[in] same_id      It carries that record's session id
 *                         (bounce_in_session_by_id()).
 * @param[in] same_account It is logged in to the record's account (the new
 *                         primary's, when there is no record).
 * @param[in] kc_conflict  It carries another Keycloak id than the record
 *                         (the new primary, when there is no record).
 * @param[in] ours         It is a connection of this server.
 */
extern enum bounce_repoint_take bounce_repoint_take(int alias, int is_new,
                                                    int follows_old,
                                                    int follows_none,
                                                    int on_roster, int same_id,
                                                    int same_account,
                                                    int kc_conflict, int ours);

/** What a D.2 swap does with one membership of the face it demoted
 * (W3 12c-2a). */
enum bounce_swap_member {
  BOUNCE_SWAP_SKIP,  /**< nothing: the face's membership stays as it is
                      *   (an alias member of it, as every device is of
                      *   its primary's channels) */
  BOUNCE_SWAP_TAKE,  /**< the survivor takes it, with the face's status */
  BOUNCE_SWAP_KICK   /**< the survivor may not be in the channel: the face
                      *   leaves it everywhere (the netjoin's Net Rider
                      *   KICK) */
};

/** The facts a swap reads about one membership of the face (each 0 or 1). */
struct bounce_swap_facts {
  int swap;              /**< the demote is a D.2 swap: the legacy links
                          *   renumbered the face to the survivor (BX P) */
  int face_alias;        /**< the face holds it as an alias member */
  int zombie;            /**< it is a zombie membership (a kick under way) */
  int local_channel;     /**< the channel is a local (&) one */
  int survivor_member;   /**< the survivor is in the channel already */
  int ssl_only;          /**< the channel is +Z */
  int survivor_plaintext; /**< the survivor is not on TLS (m_join's +Z
                           *   rule, per connection: #165) */
  int face_plaintext;    /**< the face, whose membership stays in place as
                          *   its device's, is not on TLS */
  int oper_only;         /**< the channel is +O */
  int survivor_oper;     /**< the survivor is an IRC operator */
  int admin_only;        /**< the channel is +a */
  int survivor_admin;    /**< the survivor is an IRC administrator */
  int held;              /**< what we have of the survivor's side is not
                          *   complete: a burst on its way from there is
                          *   not over, or ours to it is held back
                          *   (bounce_untold_settle()) */
};

/** What a D.2 swap does with one membership of the face it demoted
 * (W3 12c-2a, fix round 1).
 *
 * A swap renumbers the face the legacy links hold to the survivor (BX P),
 * so they hold the survivor as a member of every channel the face was in,
 * with the face's status, and the channel's members on the face's server
 * saw the same nick before and after.  The face's server converts each
 * such membership into the survivor's (TAKE) and the face stays an alias
 * member of it.
 *
 * Unless the survivor may not be in the channel by the channel's
 * admission modes -- +Z while the survivor is plaintext, +O for a
 * non-oper, +a for a non-admin, m_join's rules -- or the face may not stay
 * in it as a device (+Z while the face is plaintext).  Taking it and
 * dropping only the face's alias membership (as a +Z going on does,
 * sslonly_drop_plaintext_devices()) would need every fork server to make
 * that choice at the swap, where a KICK is one event every server sees
 * alike; so a plaintext face still takes its TLS survivor out of a +Z
 * channel here (#165).  The session's other devices do not
 * count: a plaintext one is kept out of a +Z channel by the mirror
 * (bouncer invariant #17; per connection, #165).  Then
 * the face leaves the channel (KICK), on its server and on the legacy
 * links that hold it there, the one outcome every server agrees on.
 *
 * Nothing (SKIP) for: a demote that is no swap (the reconcile's, whose
 * face leaves the legacy links by a Q: nobody holds the survivor in its
 * channels); a membership the face held only as an alias member (no
 * server has it as the session's); a zombie (a kick in progress); a local
 * channel (a client of another server is never in one); and a channel the
 * survivor is in already (its own membership stands).
 *
 * While the survivor's side is held (@a f->held) a membership is taken
 * whatever the modes: the channel may yet lose to an older one of the
 * survivor's side, whose modes are the ones that count.  It is judged
 * when that side is complete (bounce_untold_settle()).
 *
 * @param[in] f The facts; NULL is SKIP.
 */
extern enum bounce_swap_member
bounce_swap_membership(const struct bounce_swap_facts *f);

/** What becomes of a membership a D.2 swap made for a client of another
 * server whose own server was not told it (CHFL_UNTOLD). */
enum bounce_untold_verdict {
  BOUNCE_UNTOLD_WAIT,    /**< not yet: the client's side is not complete */
  BOUNCE_UNTOLD_SAY,     /**< tell the client's own server, in the swap's
                          *   lines, from a device of ours there */
  BOUNCE_UNTOLD_KICK,    /**< the client leaves the channel here and
                          *   toward every server but its own (Net Rider) */
  BOUNCE_UNTOLD_STATUS   /**< tell the client's own server only the status
                          *   the client has here (op, halfop, voice): it
                          *   has the membership */
};

/** The facts bounce_untold_settle() reads; each is 0 or 1. */
struct bounce_untold_facts {
  int held;              /**< a burst on its way from the client's side is
                          *   not over, or ours to it is held back */
  int judged;            /**< the channel lost its timestamp to a BURST of
                          *   the client's side, which did not name it
                          *   (CHFL_UNTOLD_JUDGED) */
  int refused;           /**< ... and that BURST's modes shut the client
                          *   out by the Net Rider rule
                          *   (CHFL_UNTOLD_REFUSED) */
  int swap_refused;      /**< the swap's own rule refuses the client by
                          *   the channel's modes now
                          *   (bounce_swap_membership()) */
  int device_here;       /**< a device of ours that follows the client is
                          *   in the channel */
  int named;             /**< a BURST of the client's side that did not
                          *   lose named it: its own server has it in the
                          *   channel (CHFL_UNTOLD_NAMED) */
  int gated;             /**< the client's side is complete, but our burst
                          *   to its link is still held back: nothing can
                          *   be said to its own server yet */
};

/** The judgment of a membership a swap made behind a burst that was not
 * over (W3 12c-2a; the ride fix, 2026-12-19).
 *
 * The swap tells the client's own server nothing of the channels it hands
 * the client while what we have of that side is incomplete: the client's
 * side can hold an older channel of the same name that would not let it
 * in.  When it is complete:
 *
 * - The channel lost its timestamp to that side (@a judged): the winning
 *   modes decide, by the Net Rider rule a netjoin applies to a plain user
 *   (a different key, +i, +r, +a, +O, +Z).
 * - Else the swap's own rule decides, on the modes the channel has now.
 * - Refused: KICK.  Allowed: SAY, through a device of ours in the
 *   channel; with none left nothing here can say it, and the client
 *   leaves (KICK), so that no server keeps it in the channel alone.
 * - Its own server named it in a BURST that did not lose (@a named; a
 *   channel both sides held at one timestamp, or ours won): it is in the
 *   channel over there by that server's own word, and a KICK from here
 *   would leave it in on that side alone.  Never KICK, and never a JOIN:
 *   that server holds the membership, or has just taken it back by its
 *   own Net Rider KICK, which a JOIN from here would undo with no
 *   admission check.  STATUS: what it earned here, alone.
 * - Our burst to the client's link still held back (@a gated): a KICK
 *   goes now (away from that server); SAY and STATUS wait for that
 *   burst.
 *
 * @param[in] f The facts; NULL is WAIT.
 */
extern enum bounce_untold_verdict
bounce_untold_settle(const struct bounce_untold_facts *f);

/* ---------------------------------------------------------------- */
/* Which session a client of the account goes into (W3 12c-2b)      */
/* ---------------------------------------------------------------- */

/** One session of the account, as the chooser reads it
 * (bounce_choose()).  Each flag is 0 or 1; the caller fills a row per
 * session of the account, in the account's list order, after it has
 * resolved the primary of every session whose slot is empty from the
 * ghost numeric it records. */
struct bounce_choose_row {
  enum BounceKcJoin kc;  /**< bounce_kc_join() for this login and session */
  int held;              /**< the session is HOLDING (else ACTIVE) */
  int primary;           /**< its primary slot holds a client */
  int primary_ours;      /**< that client is a connection of this server
                          *   (a live primary, or a held ghost) */
  int primary_server;    /**< that client is a user whose server is known
                          *   (bounce_primary_server()) */
  int ghost_numeric;     /**< the record keeps a ghost numeric */
  int local_holder;      /**< this server holds it (a client of ours is in
                          *   it: session_has_local_holder()) */
  int devices;           /**< it lists devices (an alias roster) */
  int full;              /**< its roster is at the alias limit */
  long disconnect_time;  /**< when its primary last dropped (held) */
  int primary_other;     /**< that primary is not the session's identity
                          *   for this login: not a user of the session's
                          *   account, or another Keycloak id than the
                          *   login's (its account changed under the
                          *   session, e.g. a services rename, AC M --
                          *   SASL no longer can, #223; ruling
                          *   W3-T12c-2b-f1b) */
  int announced;         /**< a peer's BS C made this live record a moment
                          *   ago and no BS A has named its primary yet:
                          *   the primary's N and BS A are on their way
                          *   (W3 12c-2b fix round 3, I-1) */
  int crossed;           /**< its primary is kept here for a promote that
                          *   crossed its device's exit (hs_crossed_face, on
                          *   the kept primary): that primary's own server
                          *   has let it go, and the session's holder
                          *   decides who takes over (a BX P, or BS X; the
                          *   backstop otherwise) within ORPHAN_WAIT_MAX
                          *   (W3 final fix wave, M-2) */
};

/** What the chooser found for a login of the account (bounce_choose()). */
enum bounce_choose_kind {
  BOUNCE_CHOOSE_NONE,          /**< the account has no session left */
  BOUNCE_CHOOSE_KC_REFUSE,     /**< a session of another Keycloak user is
                                *   in use (index) */
  BOUNCE_CHOOSE_HELD_LOCAL,    /**< our own held ghost's session (index) */
  BOUNCE_CHOOSE_HELD_REMOTE,   /**< a session held on another server, with
                                *   room for a device (index) */
  BOUNCE_CHOOSE_ACTIVE_REMOTE, /**< a live session whose primary is on
                                *   another server, with room (index) */
  BOUNCE_CHOOSE_ACTIVE_ALIAS,  /**< a live session with a primary and room:
                                *   attach as its alias (index) */
  BOUNCE_CHOOSE_ORPHAN,        /**< a live session with no primary to be
                                *   found (index) */
  BOUNCE_CHOOSE_FULL,          /**< a live session with a primary and no
                                *   room (index).  Never the answer for a
                                *   plaintext login under
                                *   BOUNCER_REQUIRE_TLS: TLS is read
                                *   first */
  BOUNCE_CHOOSE_TLS,           /**< a session the login would go into --
                                *   held here or elsewhere, live with its
                                *   primary here or elsewhere, with room
                                *   for a device or without, or live with
                                *   no primary to reclaim -- for a
                                *   plaintext login while
                                *   BOUNCER_REQUIRE_TLS is set (index,
                                *   #308): it goes into none, and
                                *   registers beside this one.  It takes
                                *   no device slot, so a full session is
                                *   no refusal for it */
  BOUNCE_CHOOSE_UNREACHABLE,   /**< sessions are left, none can be joined
                                *   by these rules */
  BOUNCE_CHOOSE_FOREIGN,       /**< the session it would go into has a
                                *   primary of another identity
                                *   (primary_other): never joined (index) */
  BOUNCE_CHOOSE_WAIT           /**< a live session a peer has just announced
                                *   (announced) whose primary is not named
                                *   yet: wait for it, never reclaim it as an
                                *   orphan; or one whose primary is kept
                                *   for a crossed promote (crossed): wait
                                *   for the holder's decision, never an
                                *   alias of it (index) */
};

/** The most sessions of one account the chooser reads (one bit each in
 * struct bounce_choice's masks). */
#define BOUNCE_CHOOSE_MAX_ROWS 32

/** The chooser's answer (bounce_choose()). */
struct bounce_choice {
  enum bounce_choose_kind kind;  /**< what was found */
  int index;                     /**< its row, or -1 */
  unsigned long end_stale;       /**< rows to end first: the previous
                                  *   Keycloak user's leftovers (a bit
                                  *   each) */
  unsigned long discard;         /**< rows to drop first: replicas nothing
                                  *   reachable holds (a bit each) */
  int held_full;                 /**< a held session on another server was
                                  *   passed over for want of room */
  enum bounce_choose_kind active_kind; /**< the live-session verdict alone:
                                        *   what a held revive that fails
                                        *   falls back to */
  int active_index;              /**< its row, or -1 */
  int tls_refused;               /**< the login was plaintext under
                                  *   BOUNCER_REQUIRE_TLS: NONE makes no
                                  *   session (#308) */
};

/** Which session a login of the account goes into, in the order a fresh
 * registration has always used (bounce_auto_resume()): the one rule the
 * registration and a hold turned on (+b) share, so the two always agree
 * (W3 12c-2b, design B).
 *
 *  1. The Keycloak gate over every session, in order (#16): a session of
 *     another Keycloak user still in use refuses the login (KC_REFUSE);
 *     the previous user's leftover held here with nothing connected is
 *     ended first (end_stale) and is no candidate.
 *  2. The best held session (bounce_find_best_held()'s order: ours
 *     first, then the latest disconnect): our own held ghost's
 *     (HELD_LOCAL); another server's with a primary found and room for a
 *     device (HELD_REMOTE); either is TLS for a plaintext login under
 *     BOUNCER_REQUIRE_TLS (#308).  One nothing reachable holds -- no holder
 *     here, no primary, no ghost numeric, no devices -- is garbage: it is
 *     dropped (discard) and the next best one is taken.  Any other is
 *     passed over (held_full when it had no room).
 *  3. Otherwise the first live session left in list order: a primary
 *     kept for a crossed promote (WAIT, M-2); a primary on another server
 *     with room (ACTIVE_REMOTE); no primary (ORPHAN, or WAIT while a
 *     peer's announcement of it is fresh); a primary and room
 *     (ACTIVE_ALIAS); a primary and no room (FULL).  ACTIVE_REMOTE,
 *     ORPHAN and ACTIVE_ALIAS are TLS for a plaintext login under
 *     BOUNCER_REQUIRE_TLS (#308); FULL, WAIT and FOREIGN stay.  So a
 *     plaintext login is answered TLS exactly where a TLS login would be
 *     attached, and gets a TLS login's answer everywhere else.
 *  4. No session left: NONE.  Sessions left, none of the above:
 *     UNREACHABLE.
 * Wherever the session taken (2. or 3.) has a primary of another identity
 * than the session and the login (primary_other), the answer is FOREIGN on
 * it instead: a registration then goes on in no session, a hold-on is
 * refused -- never a revive, an alias or a join into another identity
 * (ruling W3-T12c-2b-f1b).
 *
 * @param[in]  rows        The account's sessions, in list order.
 * @param[in]  n           How many (at most BOUNCE_CHOOSE_MAX_ROWS are
 *                         read).
 * @param[in]  tls_refused The login is plaintext while
 *                         BOUNCER_REQUIRE_TLS is set.
 * @param[out] out         The answer.
 */
extern void bounce_choose(const struct bounce_choose_row *rows, int n,
                          int tls_refused, struct bounce_choice *out);

/** The best held session among @a rows (bounce_find_best_held(), which
 * calls this): the first held row not in @a skip, replaced by a later one
 * whose primary is ours while the best one's is not, else by a later one
 * that dropped more recently.  The order of the rows matters (a later
 * remote row that dropped more recently replaces an earlier ours), as it
 * always has.
 *
 * @param[in] rows The account's sessions, in list order.
 * @param[in] n    How many (at most BOUNCE_CHOOSE_MAX_ROWS are read).
 * @param[in] skip Rows not to consider, a bit each.
 * @return The row, or -1 when no held row is left. */
extern int bounce_choose_best_held(const struct bounce_choose_row *rows, int n,
                                   unsigned long skip);

/** What a fresh registration does with the chooser's answer
 * (bounce_auto_resume()). */
enum bounce_resume_route {
  BOUNCE_ROUTE_CREATE,           /**< no session: make one (not for a
                                  *   plaintext login under
                                  *   BOUNCER_REQUIRE_TLS: PLAIN, #308) */
  BOUNCE_ROUTE_PLAIN,            /**< register as a client in no session */
  BOUNCE_ROUTE_REVIVE,           /**< our own held ghost: take it over */
  BOUNCE_ROUTE_ALIAS_REMOTE,     /**< attach as a device of a primary on
                                  *   another server */
  BOUNCE_ROUTE_ALIAS_LOCAL,      /**< attach as a device */
  BOUNCE_ROUTE_RECLAIM,          /**< a live session with no primary:
                                  *   become its primary */
  BOUNCE_ROUTE_REJECT_KC,        /**< refuse: another Keycloak user's */
  BOUNCE_ROUTE_REJECT_DUPLICATE, /**< refuse: no room */
  BOUNCE_ROUTE_BESIDE,           /**< a plaintext login under
                                  *   BOUNCER_REQUIRE_TLS (#308) whose
                                  *   account has a session -- one a TLS
                                  *   login would go into, with room or
                                  *   without, or one no login can join
                                  *   (passed over, another identity's):
                                  *   register in no session, beside it,
                                  *   and be told why.  Never a
                                  *   refusal: a login that services make
                                  *   on a connected client (an AUTH, SASL
                                  *   after registration) cannot be
                                  *   refused, so "beside" is the one
                                  *   answer every path can give */
  BOUNCE_ROUTE_DEFER             /**< wait: the session's primary is on its
                                  *   way (the login is deferred again) */
};

/** The registration's route for a chooser answer (NULL is PLAIN).
 *
 * This is the registration's own decision: bounce_auto_resume() asks the
 * chooser, then this, and does what the route says -- it has no second
 * reading of the chooser's kinds to drift from this one (it reads the
 * kind only to word a log line, and for the unread-link guard of a login
 * whose account has no session).  So a case in bouncer_wire_cmocka that
 * expects a route expects what the server does. */
extern enum bounce_resume_route
bounce_resume_route(const struct bounce_choice *c);

/** The route once BOUNCE_ROUTE_REVIVE has failed (the ghost could not be
 * taken over): the live-session check's own answer, which the chooser
 * worked out beside the held one (bounce_choice.active_kind).  Never a
 * revive again: the live-session check answers no held session. */
extern enum bounce_resume_route
bounce_resume_route_fallback(const struct bounce_choice *c);

/** What turning hold on does for a client of ours (W3 12c-2b, design A):
 * MODE +b, BOUNCER SET HOLD on and PERSISTENCE SET ON alike. */
enum bounce_hold_on_plan {
  BOUNCE_HOLD_NOOP,             /**< already a member of a session */
  BOUNCE_HOLD_JOIN,             /**< join the account's session as a
                                 *   device of its primary */
  BOUNCE_HOLD_JOIN_PROMOTE,     /**< join, then take the slot of our own
                                 *   held ghost (the promote) */
  BOUNCE_HOLD_CREATE,           /**< the account has no session: make one */
  BOUNCE_HOLD_REFUSE_KC,        /**< a session of the account belongs to
                                 *   another Keycloak user, in use or held
                                 *   with nothing connected (never ended
                                 *   by a hold-on: ruling W3-T12c-2b-a) */
  BOUNCE_HOLD_REFUSE_FULL,      /**< the session has no room */
  BOUNCE_HOLD_REFUSE_TLS,       /**< BOUNCER_REQUIRE_TLS and the client is
                                 *   plaintext: it neither joins the
                                 *   account's session nor makes one
                                 *   (#308) */
  BOUNCE_HOLD_DEFER,            /**< not now: a server link is mid-burst
                                 *   (R14(g)), or the session's primary is
                                 *   dying; try again */
  BOUNCE_HOLD_REFUSE_UNREACHABLE /**< the session cannot be joined from here
                                 *   while it stays as it is: no primary to
                                 *   be found, a primary homed on a legacy
                                 *   server or that is an alias, a held
                                 *   session passed over (fix round 1) */
};

/** The facts the hold-on planner reads (bounce_hold_on_plan()). */
struct bounce_hold_on_facts {
  int member;                /**< the client is in a session already */
  int foreign_member;        /**< it is some session's primary or device by
                              *   itself -- the record holds it -- but that
                              *   session is not its account's (its account
                              *   changed under it: a services rename, AC M;
                              *   SASL no longer can, #223) */
  int burst;                 /**< a server link of ours is mid-burst */
  struct bounce_choice choice; /**< the chooser's answer for the client */
  int primary_user;          /**< the chosen session's primary is a user,
                              *   not an alias */
  int primary_dying;         /**< it is being killed or torn down */
  int primary_home_aware;    /**< it is ours, or homed on an IRCv3-aware
                              *   server (a legacy home never hears BX C) */
  int full;                  /**< the chosen session has no room */
  int tls_refused;           /**< BOUNCER_REQUIRE_TLS and a plaintext
                              *   client */
};

/** What turning hold on does for a client of ours that is in no session
 * (W3 12c-2b): it joins the account's one session -- the chooser's, the
 * same one a fresh login would attach to -- and makes one only when the
 * account has none (user decision 2026-10-27: "they're only supposed to
 * get the one").
 *
 * A client the record holds as some session's primary or device by itself
 * while that session is not its account's (its account changed under it):
 * REFUSE_KC, before anything else -- never a joiner, never a second session
 * (fix round 2, N4).  A member: NOOP.  Mid-burst: DEFER (no hold or
 * membership transition between a client's burst N and the end of that
 * link's burst, R14(g)).
 * Then by the chooser: KC_REFUSE is REFUSE_KC, and so is any answer that
 * would end the previous Keycloak user's leftover first (end_stale): a
 * hold turned on after registration never ends another Keycloak user's
 * session -- the only authority for it is the registration's Keycloak
 * check, which may be stale by now (ruling W3-T12c-2b-a); its callers read
 * the sessions with no session ending (bounce_kc_join()'s session_unused
 * 0), so the chooser refuses there itself.  FOREIGN (a primary of
 * another identity, W3-T12c-2b-f1b) refuses REFUSE_KC too, or
 * REFUSE_UNREACHABLE for an alias in the slot.  NONE is CREATE, or
 * REFUSE_TLS for a plaintext client under REQUIRE_TLS (#308); FULL and
 * TLS refuse; ORPHAN, and UNREACHABLE unless the held session it passed
 * over had no room (REFUSE_FULL), are REFUSE_UNREACHABLE: the session
 * cannot be joined from here while it stays so -- not a "try again" (fix
 * round 1, item 4).  A session to join: REFUSE_UNREACHABLE when its
 * primary is no user or is homed on a legacy server; DEFER when it is
 * dying; REFUSE_FULL with no room; REFUSE_TLS for a plaintext client under
 * REQUIRE_TLS; else JOIN, or JOIN_PROMOTE when the primary is our own held
 * ghost.
 *
 * A refusal changes nothing: the hold stays off and nothing goes on the
 * wire (user decision U2).
 *
 * @param[in] f The facts; NULL is DEFER.
 */
extern enum bounce_hold_on_plan
bounce_hold_on_plan(const struct bounce_hold_on_facts *f);

/** Is @a plan a refusal (the hold is not turned on)? */
extern int bounce_hold_on_refused(enum bounce_hold_on_plan plan);

/** Does @a plan change the client's session (a join or a create)? */
extern int bounce_hold_on_acts(enum bounce_hold_on_plan plan);

/** Stable name for logs and tests. Never NULL. */
extern const char *bounce_hold_on_plan_name(enum bounce_hold_on_plan plan);

/** What a MODE command's hold letters leave for its tail to do, once the
 * mode loop is done: the final state wins, as for any mode string
 * (ruling W3-T12b-f4b, carry M1). */
enum bounce_hold_tail {
  BOUNCE_HOLD_TAIL_NONE,  /**< nothing */
  BOUNCE_HOLD_TAIL_END,   /**< end the session the -b named */
  BOUNCE_HOLD_TAIL_ON     /**< run the +b's join or create */
};

/** The tail's pending action after one more hold letter.  A later letter
 * cancels an earlier one: a +b cancels a pending end, a -b a pending join
 * or create, so the tail runs at most one of the two.
 *
 * @param[in] now       The pending action so far.
 * @param[in] on        The letter is +b (else -b).
 * @param[in] acts      For +b: its plan joins or creates
 *                      (bounce_hold_on_acts()); for -b: it names a
 *                      session to end.
 * @param[in] refused   For +b: its plan refuses (the +b is not set, so it
 *                      cancels nothing).
 * @return The pending action now. */
extern enum bounce_hold_tail bounce_hold_tail_step(enum bounce_hold_tail now,
                                                   int on, int acts,
                                                   int refused);

/** Does the server of a device tell the other servers the hold
 * preference its +b turned on?  Only the asking device's server, only for
 * a primary on another server (whose own server drops the mode line as a
 * fake direction), only for a registered user, and only when a +b stands
 * at the end of the command (a later -b cancels it): the gate of a -b's
 * hold 0 (ruling W3-T12b-f4a), for hold 1.  The replica's +b here is not
 * read: the holder's preference can change without it (an account-wide
 * METADATA write).
 *
 * @param[in] asker_device The command came from a device of ours whose
 *                         primary is the target.
 * @param[in] target_ours  The target is a user of ours.
 * @param[in] target_user  The target is a registered user.
 * @param[in] stands       The command's last hold letter is +b. */
extern int bounce_hold_on_tells(int asker_device, int target_ours,
                                int target_user, int stands);

/** A login the chooser's WAIT deferred (BOUNCE_CHOOSE_WAIT), met on the
 * queue by a drain: does its entry stay queued?  While its wait has not
 * ended and the record it waits on is still announced with no primary
 * named, a run of register_user() would only meet the same WAIT (W3 12c-2b
 * carry, Minor 5).  It then needs a drain of its own when its wait ends:
 * nothing else may come to set one off (its BS A may never come), and the
 * drain that met it may be the wait timer's own, for an earlier wait (W3
 * 12c-3 fix 1, I-1).
 *
 * @param[in]  wait_until When its wait ends (0: not a WAIT deferral).
 * @param[in]  now        The time now.
 * @param[in]  waiting    The record it waits on is still there, announced,
 *                        with no primary named.
 * @param[out] rearm_in   When it stays: the seconds until its wait ends.
 * @return 1 when it stays queued.
 */
extern int bounce_wait_entry_stays(long wait_until, long now, int waiting,
                                   int *rearm_in);

/** A session member's own away state, as the away aggregation reads it
 * (W3 Task 16): a connection of the deciding server from its own
 * connection, another server's from what that server replicated
 * (BX U aw=). */
enum bounce_away_state {
  BOUNCE_AWAY_UNKNOWN = -1, /**< never reported: an older server's device,
                             *   or its aw= is not here yet */
  BOUNCE_AWAY_PRESENT = 0,  /**< looking */
  BOUNCE_AWAY_AWAY = 1,     /**< away, with its own text when known */
  BOUNCE_AWAY_STAR = 2      /**< AWAY * (draft/pre-away): "treated as
                             *   though the connection did not exist" */
};

/** The away text for an away with no text known when the configured word
 * (FEAT_AWAY_STAR_MSG) is empty: the feature's own default, the word
 * away_send_to_servers() gives a legacy link for a star.  Never "*": a fork
 * server takes that for a star (W3 Task 16 fix round 1, M-3). */
#define BOUNCE_AWAY_WORD "Away"

/** The form of a report of a connection's own away state. */
enum bounce_away_form {
  BOUNCE_AWAY_FORM_REPORT, /**< a BX U aw= value: "<0|1|2>[ <text>]" */
  BOUNCE_AWAY_FORM_LINE    /**< an AWAY line's text: none present, "*" a
                            *   star, anything else away with that text */
};

/** A connection's own away state, as bounce_away_parse() reads it. */
struct bounce_away_report {
  int state;         /**< enum bounce_away_state; BOUNCE_AWAY_UNKNOWN when
                      *   the value is no report */
  const char *text;  /**< its own text (BOUNCE_AWAY_AWAY), pointing into the
                      *   value; NULL when it has none */
  size_t len;        /**< the text's length, capped at the limit given */
};

/** Read a report of a connection's own away state: the value of a BX U aw=
 * (`<0|1|2>[ <text>]`: one digit, alone or followed by a space; for 1,
 * everything after that space is the text, a leading space or colon
 * included; text on 0 or 2 means nothing) or an AWAY line's text (none
 * present, `*` alone a star, else away with it).  The one parse of both
 * (W3 Task 16 fix round 1).
 *
 * @param[in]  value  The value (NULL is no report, or present for a line).
 * @param[in]  form   Which of the two it is.
 * @param[in]  maxlen The text's limit (AWAYLEN).
 * @param[out] out    The state, and the text when it has one.
 * @return out->state. */
extern int bounce_away_parse(const char *value, enum bounce_away_form form,
                             size_t maxlen, struct bounce_away_report *out);

/** One member of a session for bounce_away_aggregate(). */
struct bounce_away_member {
  int state;         /**< enum bounce_away_state; any other value is unknown */
  const char *text;  /**< its own away text (BOUNCE_AWAY_AWAY); NULL or ""
                      *   when none is known */
  uint64_t ms;       /**< the time of the event that set it (epoch ms, the
                      *   HLC's); 0 when none is known (ranks below every
                      *   timed one) */
};

/** A session's away state over its members' own states (draft/pre-away;
 * W3 Task 16, user decisions 2026-11-07; fix round 2: the newest explicit
 * event wins):
 *  - a star does not count; an unknown member counts as looking (an error
 *    toward present, never a presence the user did not give);
 *  - any member looking: present (*msg "");
 *  - else any member away: away, with the text of the newest event among
 *    the away members that have text (time order, ties to the lower index;
 *    an untimed member ranks below every timed one); among untimed ones
 *    only, @a prev while a member still has it, else the last in order;
 *    with no text anywhere, @a fallback (the configured word; "*" counts as
 *    none), else BOUNCE_AWAY_WORD.  Never "" (an empty away text on the
 *    wire is "back", defect (a)) and never "*" (a star);
 *  - else (every member a star, or none): BOUNCE_AWAY_STAR, *msg "*".
 * The member the outcome comes from goes to @a winner (the text's, else
 * the newest of the state's members; -1 for none): its event's msgid and
 * time go on the decision's line on its first showing
 * (bounce_away_first_showing()).
 *
 * @param[in]  members  The session's members, the primary first.
 * @param[in]  n        How many.
 * @param[in]  prev     The text the session shows now, or NULL.
 * @param[in]  fallback The text for away with none known (FEAT_AWAY_STAR_MSG).
 * @param[out] msg      The session's away text (points into the members,
 *                      @a prev, @a fallback or a literal).
 * @param[out] winner   The member the outcome comes from, or -1.
 * @return BOUNCE_AWAY_PRESENT, BOUNCE_AWAY_AWAY or BOUNCE_AWAY_STAR. */
extern int bounce_away_aggregate(const struct bounce_away_member *members,
                                 int n, const char *prev,
                                 const char *fallback, const char **msg,
                                 int *winner);

/** Is a registering connection's connect activity -- does it move the
 * session's idle clocks (WHOIS and WHO idle, the public last_present
 * metadata)?  Not when the connection declared itself
 * away before registration (draft/pre-away: its own state AWAY or STAR):
 * that is nobody looking -- a device on Away, a push worker's throwaway
 * login -- and stamping it showed every reconnect as fresh activity.  A
 * connection that declared nothing, or itself present, is a person opening
 * a client.  The stamp is withheld, not dropped: the connection's first
 * AWAY to present applies it (away_apply(), con_connect_unstamped), so
 * webpush attention -- which never counts an away connection -- counts it
 * from its return as it would have from the connect.  A withheld device
 * takes the session's latest activity, so in the promotion order it still
 * ranks above devices last active earlier, as before.
 * @param[in] own_away The connection's own state (enum bounce_away_state,
 *                     con_pre_away()).
 * @return 1 when the connect counts as activity. */
extern int bounce_connect_is_activity(int own_away);

/** The session's last activity a non-burst BS A leaves on a receiving
 * server for the session's primary.  The line carries the holder's own
 * time (\a carried with \a la > 0): the holder stamped a connect that was
 * activity before it sent the line, and kept the old time for one that
 * declared itself away (bounce_connect_is_activity()) -- which "now" here
 * showed as fresh activity, in the public last_present, on every server
 * but the holder's.  Kept, never past \a now (a peer's clock may run
 * ahead).  An older peer's 3-arg line carries none: \a now, as before.
 * @param[in] carried 1 when the line's la was applied to the primary.
 * @param[in] la      That time (epoch seconds).
 * @param[in] now     This server's clock. */
extern long bounce_bsa_last_active(int carried, long la, long now);

/* The activity clocks (hs_last_active, a roster entry's ba_last_active)
 * are grow-only registers: only real activity on a connection's own
 * server makes a new value (bounce_record_activity(), a connect that is
 * activity); every other path merges by max and clamps to our clock, and
 * nothing else writes "now".  A promotion is never activity.  The holder
 * restates its time with BX U <numeric> :la=<ts> after a promotion, the
 * device's server right behind its BX C, and a withheld connect at its
 * comeback; BX P itself is unchanged (the one bouncer line a legacy server
 * and X3 parse). */

/** Another server's activity time as we store it: as told, never past our
 * clock (a peer's clock may run ahead, and a future value in a grow-only
 * register would stick).  0 or less (none known) is returned as is.
 * @param[in] la  The time told (epoch seconds).
 * @param[in] now This server's clock. */
extern long bounce_la_clamp(long la, long now);

/** Merge an activity time into a grow-only clock (BX U la=, the BX P
 * install): the later of the two, the incoming value clamped to our clock
 * (bounce_la_clamp()); an incoming value of 0 or less changes nothing.
 * @param[in] cur The clock as kept.
 * @param[in] la  The time told.
 * @param[in] now This server's clock.
 * @return The clock's new value (never below \a cur). */
extern long bounce_la_merge(long cur, long la, long now);

/** The session's clock after a promotion (bounce_promote_alias() and the
 * BX P install): a promotion is never activity, so the later of the
 * session's own clock and the promoted device's -- never the device's
 * alone, which would step the clock back when the old primary was active
 * later -- clamped to our clock; now only when neither is known (0 or
 * less: a face's clock is never 0).  Controller's ruling D1, 2026-12-05.
 * @param[in] session_la The session's clock before the promotion.
 * @param[in] winner_la  The promoted device's last activity.
 * @param[in] now        This server's clock. */
extern long bounce_promote_last_active(long session_la, long winner_la,
                                       long now);

/** The session's clock where a BX P is received.  On the new holder (the
 * promoted connection is ours, \a ours) the promoter's rule
 * (bounce_promote_last_active(): a face's clock is never 0).  On any other
 * receiver only a merge -- \a session_la clamped to our clock, raised to
 * \a device_la (bounce_la_merge()) -- and never "now": a copy that knows
 * nothing stays unknown, and the promoter's la= behind the line supplies
 * the value (a "now" here could never be lowered by it).
 * @param[in] ours       1 when the new primary is our connection.
 * @param[in] session_la Our copy of the session's clock.
 * @param[in] device_la  The promoted device's clock as we know it.
 * @param[in] now        This server's clock. */
extern long bounce_install_last_active(int ours, long session_la,
                                       long device_la, long now);

/** The roster clock a BX C receiver files another server's device at: the
 * session's last activity, clamped to our clock, and 0 (unknown) when that
 * is unknown -- never "now", which nothing here knows (the device's server
 * says its time right behind the BX C, BX U la=, and the merge raises it).
 * Every reader of a roster clock takes 0 as unknown.
 * @param[in] session_la The session's last activity here.
 * @param[in] now        This server's clock. */
extern long bounce_peer_device_first_active(long session_la, long now);

/** Does the BX C receiver restate the session's primary's clock (BX U
 * <primary> :la=<hs_last_active>) when a device of another server is
 * filed?  When the record's primary is our connection (\a ours, and
 * \a is_slot: it is the record's hs_client) and its clock is known --
 * live or held (\a held does not matter): a held ghost's session move
 * promotes and restates behind BX P, but not always (no eligible device,
 * or the record not HOLDING), and the restatement names the ghost, so
 * the receivers only raise the same clock a line earlier.
 * @param[in] ours    1 when the primary is our connection.
 * @param[in] held    1 when it is a held ghost.
 * @param[in] is_slot 1 when it is the record's primary (hs_client).
 * @param[in] la      The session's clock (hs_last_active). */
extern int bounce_attach_restates_primary(int ours, int held, int is_slot,
                                          long la);

/** Read the value of BX U <primary> :ta=<closed total>[ <open since>]
 * (the hold's attached time).  The first word is the session's closed
 * attached time, in seconds: it only grows, and every server keeps the
 * larger figure.  The second word is the clock time at which the
 * primary's socket attached -- the start of the stretch that is still
 * open, 0 when none is (a held session).  Only the primary's own server
 * writes it, and a receiver takes it from that server alone: it is a
 * statement, not a figure that grows.  A server from before the second
 * word reads the first number and stops, and sends one word.
 * @param[in]  value The text behind "ta=".
 * @param[out] total The closed total (0 for no number).
 * @param[out] since The start of the open stretch; 0 when the second
 *                   word is absent, 0, or no time.
 * @return 1 when the value has a second word, else 0. */
extern int bounce_ta_read(const char *value, unsigned long *total,
                          long *since);

/** The seconds of the open attached stretch a server counts into the
 * hold it shows for a live session (BOUNCER INFO and LIST, /CHECK).  The
 * stretch of its own primary's socket comes first; else the start the
 * primary's server stated (bounce_ta_read()), while that statement is
 * about the primary the record has now.  A start ahead of our clock
 * counts as now.  For showing only: a server adds a stretch to the
 * closed total when its OWN primary is held or replaced, never a stated
 * one.
 * @param[in] own_since        When our primary's socket attached; 0 when
 *                             the primary is not ours.
 * @param[in] heard_since      The start its server stated; 0 for none.
 * @param[in] heard_is_current 1 when that statement named the record's
 *                             present primary.
 * @param[in] now              This server's clock. */
extern long bounce_open_stretch_shown(long own_since, long heard_since,
                                      int heard_is_current, long now);

/** The clock one of OUR devices starts with (its own idle clock, which
 * is never 0: a promoted device is the face): now when its connect is
 * activity (bounce_connect_is_activity()); else \a session_la clamped to
 * our clock, and now only when that is unknown.  Used where a device of
 * ours registers (bounce_setup_local_alias(): \a session_la is the
 * session's last activity) and where one is re-filed (bounce_repoint_file(),
 * orphan_follow(): \a session_la is the device's own clock, \a is_activity
 * 0).  Another server's device is filed by the BX C receiver with
 * bounce_peer_device_first_active() instead (0 when unknown).
 * @param[in] is_activity 1 when the connect counts as activity.
 * @param[in] session_la  The clock to start from (see above).
 * @param[in] now         This server's clock. */
extern long bounce_device_first_active(int is_activity, long session_la,
                                       long now);

/** Is a connection's activity sent to the other servers (BX U la=)?
 * Forced -- a promotion's restatement, a device's attach, a withheld
 * connect's comeback -- always.  Otherwise once per quiet period
 * (bounce_activity_quiet()) and only when another server reads it
 * (\a readers: always for a device; for a primary, while the session has
 * a device).
 * @param[in] forced  1 to send whatever the rest.
 * @param[in] readers 1 when another server reads this clock.
 * @param[in] now     This server's clock.
 * @param[in] emitted The value the other servers were last told of this
 *                    clock (the last la= sent; 0 never).  At a forced
 *                    restatement it is the value sent, not the time of
 *                    sending, so the next real activity goes out once
 *                    that value is a quiet period old.
 * @param[in] quiet   The quiet period (seconds). */
extern int bounce_activity_emit_due(int forced, int readers, long now,
                                    long emitted, long quiet);

/** Does a decision's line carry its winner's event (msgid and time)?  Only
 * the first time that event is shown: when its time is newer than the
 * session's shown-event mark (hs_effective_away_ms).  A leave, a merge, an
 * older winner surfacing again and a restatement mint their own: a later,
 * different line under an old msgid could be dropped as a duplicate.
 * @param[in] winner_ms The winner's event time (0: none).
 * @param[in] shown_ms  The session's shown-event mark. */
extern int bounce_away_first_showing(uint64_t winner_ms, uint64_t shown_ms);

/** The event time a report of a member's own away state stands for: its
 * S2S time tag; with none, now while its server is live (a report as it
 * happens), 0 while its server bursts (an older server's re-report of an
 * event whose time it never had; ranks below every timed one).
 * @param[in] tag_ms   The report's time tag, or 0.
 * @param[in] bursting Its server is bursting.
 * @param[in] now_ms   The HLC's time now. */
extern uint64_t bounce_away_report_ms(uint64_t tag_ms, int bursting,
                                      uint64_t now_ms);

/** The holder's away barrier toward a link (W3 Task 16 fix round 4).
 *
 * At a relink the holder restates its sessions' away decisions to the link,
 * since AWAY is not in the P10 burst.  The far side's merge lines (its D.2
 * demote or swap, the BX C convert, its re-filed devices and their aw=
 * reports, a retired held ghost's Q) are made while it reads OUR burst, so
 * they reach us after its end of burst: restated then, the decision would
 * be the one from before the merge, and the far side would see the user's
 * away flap.  So once our burst to the link is out and its end of burst
 * has come, the holder sends the link a PING on the normal queue (a
 * priority one could overtake our burst) whose origin is this token; the
 * far side reads it after our whole burst and answers PONG on its normal
 * queue, behind every line it made reading our burst.  At that PONG the
 * holder restates each decision it has -- it never decides again there.
 *
 * The token names the link's establishment (struct Server link_serial):
 * "bxaway.<serial>".  It never starts with '!' (m_pong.c's AsLL reply) and
 * is never a server's name (check_pings' PING carries ours). */
#define BOUNCE_AWAY_BARRIER_PREFIX "bxaway."
/** Room for a barrier token: the prefix, an unsigned long, the NUL. */
#define BOUNCE_AWAY_BARRIER_TOKENLEN 32

/** Write the barrier token for a link's establishment @a serial.
 * @param[out] buf  Where it goes.
 * @param[in]  size Its size (BOUNCE_AWAY_BARRIER_TOKENLEN is enough).
 * @param[in]  serial The link's link_serial.
 * @return 1, or 0 when it did not fit (@a buf is then "" when it has room). */
extern int bounce_away_barrier_token(char *buf, size_t size,
                                     unsigned long serial);

/** Does a PONG's destination end the holder's away barrier toward a link?
 * Only while the barrier is armed (@a pending), and only for the barrier
 * token it was armed with (@a expected): an AsLL reply ('!'), check_pings'
 * reply (our name), another establishment's token or none never does.
 * @param[in] pending  The barrier toward the link is armed.
 * @param[in] token    The PONG's destination (the PING's origin echoed).
 * @param[in] expected The token the barrier was armed with.
 * @return 1 on a match (the caller clears the barrier and restates). */
extern int bounce_away_barrier_match(int pending, const char *token,
                                     const char *expected);

/** A relink's merge is decided once, at the barrier (W3 Task 16 fix round
 * 5).  The holder decides a session's away on each member change; during a
 * relink the far side's merge lines (the demoted face's report, then each
 * re-filed device's BX C and report) arrive one at a time, and deciding on
 * each showed every server an away and back (B-5c).  So each direct link
 * has a merge window, from its registration until its barrier PONG: a
 * decision due on a line from that link is deferred (the record is marked
 * pending on the link), and at the PONG -- after every line the link made
 * reading our burst -- each pending record is decided once, from the whole
 * merged membership, before the restatement.  That is the relink
 * reconciliation the user allowed, not a recompute. */
enum bounce_away_merge_event {
  BOUNCE_AWAY_MERGE_LINK_UP,   /**< a direct link registered (server_estab) */
  BOUNCE_AWAY_MERGE_LINE,      /**< a decision due on a line from a direct
                                *   link in its merge window */
  BOUNCE_AWAY_MERGE_LOCAL,     /**< a decision due on anything else: our own
                                *   client (explicit actions show), a timer,
                                *   a link out of its window */
  BOUNCE_AWAY_MERGE_PROMOTE,   /**< a promote or install that recomputes
                                *   nothing (no recompute at a promote) */
  BOUNCE_AWAY_MERGE_PONG,      /**< the link's barrier PONG */
  BOUNCE_AWAY_MERGE_LINK_GONE  /**< the link went before its PONG */
};

/** What happens to a record's away decision. */
enum bounce_away_merge_action {
  BOUNCE_AWAY_MERGE_NOTHING,       /**< nothing for this record */
  BOUNCE_AWAY_MERGE_DEFER,         /**< mark it pending on the link; do not
                                    *   decide */
  BOUNCE_AWAY_MERGE_DECIDE_NOW,    /**< decide now (the whole current
                                    *   state): any pending mark goes */
  BOUNCE_AWAY_MERGE_FLUSH_THEN_PROMOTE, /**< decide the pending merge with the
                                    *   membership before the promote, clear
                                    *   the mark, then promote */
  BOUNCE_AWAY_MERGE_DECIDE_PENDING /**< decide the record once, clear the
                                    *   mark */
};

/** Which event a decision due now is: a line from a direct link whose
 * merge window is open defers; anything else decides at once (nothing to
 * defer before a link registers).
 * @param[in] from_link   The line being handled came from a direct server
 *                        link (the current inbound link).
 * @param[in] window_open That link's merge window is open. */
extern enum bounce_away_merge_event bounce_away_merge_decide_event(int from_link,
                                                                   int window_open);

/** A direct link's merge window after an event on that link: open at its
 * registration when it is IRCv3-aware (a legacy link -- a stock server,
 * services -- sends no merge line, and one that never echoes the barrier
 * PING would keep it open for good); closed at its PONG and when it goes.
 * @param[in] ev         The event (LINK_UP, PONG, LINK_GONE; any other
 *                       leaves it).
 * @param[in] open       The window is open now.
 * @param[in] link_aware The link is IRCv3-aware. */
extern int bounce_away_merge_window(enum bounce_away_merge_event ev, int open,
                                    int link_aware);

/** One record's step for an event.
 * - LINE: defer (mark pending on the link; a record pending on another
 *   link moves to this one -- with 3+ fork links it decides at that
 *   link's PONG).
 * - LOCAL: decide now; that computed the whole current state, so any
 *   pending mark goes.
 * - PROMOTE: a pending record is decided first, with the membership before
 *   the promote, then promoted (nothing recomputed because of the promote,
 *   the merge's effect not lost) -- unless the promote is itself a step of
 *   that merge (it came on a line from the link the record is pending on):
 *   the PONG then decides the merged whole.
 * - PONG / LINK_GONE of a link: a record pending on that link is decided
 *   once.
 * - LINK_UP: nothing for any record (the window opens).
 *
 * @param[in] ev           The event.
 * @param[in] pending      The record's merge decision is pending.
 * @param[in] pending_here It is pending on the event's link (PONG,
 *                         LINK_GONE: that link; PROMOTE: the link whose line
 *                         is being handled).
 * @return The action. */
extern enum bounce_away_merge_action bounce_away_merge_step(enum bounce_away_merge_event ev,
                                                            int pending,
                                                            int pending_here);

/** What a server does with a member's away change (W3 Task 16, design B:
 * one writer per session). */
enum bounce_away_role {
  BOUNCE_AWAY_REPORTS, /**< not the holder: it sets the member's own state,
                        *   answers it (305/306) and tells the network
                        *   (BX U aw=) -- nothing else */
  BOUNCE_AWAY_DECIDES  /**< the holder: it aggregates the session and, on a
                        *   change, broadcasts AWAY from the primary and
                        *   tells its channels */
};

/** The role of a server in a session's away: the holder is the server of
 * the session's primary, a held ghost included.
 *
 * @param[in] primary_is_ours The session's primary is a client of ours. */
extern enum bounce_away_role bounce_away_role(int primary_is_ours);

/* ---- One writer of a session user's nick (BX W, SERVER flag N) ---- */

/** Whether a route carries a device's nick request (BX W) to the
 * primary's server: every server from the primary's (included) to our
 * own link announced flag N, and the walk reached us.
 * @param[in] hops       Servers walked, the primary's included.
 * @param[in] hops_ok    Of those, IRCv3-aware ones that announced N.
 * @param[in] reached_us The walk ended at our own link (no broken tree).
 * @return 1 when BX W may be sent, else 0 (the device's server then
 *   renames at once and sends the alias-numeric N, the fallback). */
extern int nick_writer_route_path(int hops, int hops_ok, int reached_us);

/** What a server knows about a BX W it is handed (nick_request_action()). */
struct nick_request_facts {
  int found;          /**< the device numeric names a user here */
  int is_return;      /**< the line carries the return mark (R) */
  int device_ours;    /**< that user is ours */
  int is_alias;       /**< it is a bouncer device with a primary */
  int primary_ours;   /**< (a device) its primary is ours */
  int primary_dir_is_link; /**< (a device) its primary is behind the link
                            *   the line came over */
  int device_dir_is_link;  /**< the user is behind the link the line came
                            *   over */
  int source_is_device_server; /**< the line's source is the server the user
                                *   is on */
  int session_primary_ours;    /**< (ours) a session record names it as
                                *   the session's primary */
  int asked_here;     /**< (ours) its own last request, not yet answered
                       *   and still recent, names the same nick and TS */
  int return_link_ok; /**< (ours) the line came over the link that request
                       *   went out on */
};

/** What a server does with a device's nick request (BX W). */
enum nick_request_action {
  NICK_REQUEST_DROP,         /**< a race (the device is gone, the primary is
                              *   back the way it came): drop and log */
  NICK_REQUEST_REJECT,       /**< not a request this link can make: a
                              *   protocol violation, dropped, opers told */
  NICK_REQUEST_WRITE_DEVICE, /**< the device's primary is ours: judge it */
  NICK_REQUEST_WRITE_OWN,    /**< our own device's request came back: it was
                              *   promoted meanwhile and is ours; its own
                              *   NICK */
  NICK_REQUEST_FORWARD,      /**< pass it on toward the writer (or, a
                              *   returned one, toward the device) */
  NICK_REQUEST_RETURN        /**< send it back over the link it came by,
                              *   marked R: the device was promoted and is
                              *   now the primary on that side */
};

/** Decide a BX W.  A request (no R) must come from the device's own
 * server, over the device's direction, and names another server's
 * device; a returned one (R) travels toward the device and is applied
 * only by the device's own server, for a session primary of ours that
 * itself asked for that very nick at that TS.  A return naming a session
 * primary of ours that does not match its last request (superseded, or
 * past the window) is a race: dropped quietly.  A return naming a client
 * of ours that no session names as its primary is a violation. */
extern enum nick_request_action
nick_request_action(const struct nick_request_facts *f);

/** The event a session echo line (BX E, or the start line of a BX M
 * batch) delivers to a device: its time and the sender's client-only
 * tags (#229). */
struct bounce_bx_event {
  uint64_t time_ms;          /**< the message's time, epoch ms; 0 = none
                              *   known (the receiver's clock then) */
  const char *client_tags;   /**< the sender's client-only tags, or NULL */
};

/** Pick the event of a session echo line from the line's own msgid
 * parameter and the compact tag region it may have come with.
 *
 * The region (the link's S2S stash, or the copy a deferred line kept) is
 * used only when it is the region of THIS line: current (the link's line
 * being handled, or the deferred line's own copy) and naming the same
 * msgid as the line's msgid parameter.  A deferred BX E replays while
 * another line (the BX C) is being handled, so a current stash can belong
 * to another line; the msgid match is what tells.  Otherwise the time is
 * the one the msgid itself carries and there are no client tags: the
 * message's exact time from any sender, old or new.
 *
 * @param[in] region_current Nonzero when the region is the current one.
 * @param[in] region_msgid   The region's msgid (NULL/"" = none).
 * @param[in] region_time_ms The region's time (0 = none).
 * @param[in] region_ctags   The region's ,C client tags (NULL/"" = none).
 * @param[in] line_msgid     The line's msgid parameter ("*" = none).
 * @param[in] line_msgid_ms  The time \a line_msgid carries (its decode;
 *                           0 for "*" or an id of another shape).
 * @param[out] ev            The event. */
extern void bounce_bx_event_pick(int region_current, const char *region_msgid,
                                 uint64_t region_time_ms,
                                 const char *region_ctags,
                                 const char *line_msgid,
                                 uint64_t line_msgid_ms,
                                 struct bounce_bx_event *ev);

/** The client tags a BX M batch keeps from its start line: the region's
 * (picked by bounce_bx_event_pick()) ahead of the start line's body
 * "@<ctags>" parameter, which an older sender sends and a newer one sends
 * beside the region only for older receivers.  NULL when neither has any.
 * @param[in] ev         The start line's event.
 * @param[in] body_ctags The body parameter without its '@', or NULL. */
extern const char *bounce_bxm_start_ctags(const struct bounce_bx_event *ev,
                                          const char *body_ctags);

/** The most client-tag bytes a BX M start line's body "@<ctags>"
 * parameter may carry: an older receiver copies it into a 512-byte
 * buffer (511 bytes and the NUL), so a longer one would reach its
 * devices cut mid-tag. */
#define BX_M_BODY_CTAGS_MAX 511

/** Whether a sender puts its client tags in a BX M start line's body
 * "@<ctags>" parameter as well as in the tag region (#229 transition, for
 * receivers that do not read the region): only whole -- at most
 * BX_M_BODY_CTAGS_MAX bytes, and the untagged line with them fits the
 * 510-byte cut, so the text parameter is not lost.  Otherwise the
 * parameter is left out and an older receiver delivers the batch
 * untagged.
 * @param[in] ctags_len  strlen of the client tags (0 = none).
 * @param[in] line_fits  The untagged start line with the parameter fits. */
extern int bounce_bxm_body_ctags_sendable(size_t ctags_len, int line_fits);

/** What the mode string of an N says of the host its client shows: the
 * modes the host-hiding rules read.  The pointers are into the N's own
 * parameters. */
struct bounce_n_hiding {
  int hidden;             /**< +x: the client is hidden on its own server. */
  const char *sethost;    /**< +h's argument; NULL when the N names none. */
  const char *fakehost;   /**< +f's argument; NULL when the N names none. */
  const char *cloakhost;  /**< +C's argument; NULL when the N names none. */
  const char *cloakip;    /**< +c's argument; NULL when the N names none. */
};

/** Read those modes from an N as the parser split it:
 * "N <nick> <hops> <ts> <user> <host> [+<modes> [<args>]] <ip> <numeric>
 * :<realname>".  The mode string is parv[6] when it begins with '+'; r, h,
 * f, C and c each take the next argument, in the order they stand in the
 * string, and the last three parameters are never an argument.  An N with
 * no mode string, or a letter whose argument is missing, names nothing.
 * @param[out] out  Filled; all zero when the N has no mode string.
 * @param[in]  parc Parameter count, the source at parv[0].
 * @param[in]  parv The parameters. */
extern void bounce_n_hiding_read(struct bounce_n_hiding *out, int parc,
                                 char *const parv[]);

/** The most parameters the N inside a BX B line may have: what the parser
 * gives a handler of N at most. */
#define BX_B_N_PARAMS 15

/** The most bytes a BX B line's text may take, from its subcommand letter
 * on: the 510-byte cut of a line less the "<YY> BX " before it. */
#define BX_B_TEXT_MAX 504

/** A ghost rebind told to the fork servers (BX B).  A server that held a
 * session's ghost and reused its Client for the client another server
 * introduced in that session (the rebind) says so to every other fork
 * link, which never sees the N that caused it:
 *
 *   <server> BX B <old> <sessid> <L|H> :<nick> <hops> <ts> <user> <host>
 *                 [+<modes> [<args>]] <ip> <new> :<realname>
 *
 * <old> is the ghost's numeric on the rebinding server, and the last
 * parameter is the N as it arrived, <new> being its own numeric: the
 * rebinding server and every receiver apply the same parameters, so they
 * end with the same client (its shown host too, which the modes decide).
 * L: the client is live on its server; H: it is that server's held ghost.
 *
 * The N is ONE parameter, split again by the reader: with its mode
 * arguments an N has up to fourteen parameters, the parser splits a line
 * into fifteen, and the fifteenth takes the rest of the line. */
struct bounce_bxb {
  const char *old_numeric;  /**< The ghost's numeric on the rebinding server. */
  const char *new_numeric;  /**< The N's numeric: the client's from now on. */
  const char *sessid;       /**< The session both were of. */
  int held;                 /**< H: held on its server; 0 (L): live there. */
  const char *n_text;       /**< The N as the line carried it: for passing
                             *   the line on. */
  int n_parc;               /**< The N, shaped as a handler of N gets it: */
  char *n_parv[BX_B_N_PARAMS + 2];
                            /**< n_parv[1] the nick .. n_parv[n_parc - 1]
                             *   the realname, then NULL (n_parv[0] is not
                             *   a source). */
  char n_buf[BX_B_TEXT_MAX + 1];  /**< What n_parv points into. */
};

/** Write a BX B line's text, from its subcommand letter on, for the N in
 * @a parc / @a parv (as a handler of N gets it: the source at parv[0]).
 * A text longer than BX_B_TEXT_MAX gives up bytes of the realname, the
 * one parameter a cut cannot turn into another.  The cut is by bytes
 * (this file knows no encoding): a caller that wants it between two
 * characters shortens the text further itself, by @a cut
 * (rebind_announce()).
 * @param[out] buf         The text; empty when it is not made.
 * @param[in]  len         Its size: more than BX_B_TEXT_MAX.
 * @param[in]  old_numeric The ghost's numeric, a full YYXXX.
 * @param[in]  sessid      The session's id.
 * @param[in]  held        The N's client is held on its server.
 * @param[out] cut         Bytes of the realname left out (NULL: not wanted).
 * @return The text's length; 0 when it is not made: an N short of its
 *   eight fixed parameters, a numeric that is not a full YYXXX or both
 *   the same, no session id or one with a blank in it, no buffer or one
 *   too small, more parameters than BX_B_N_PARAMS, a parameter other
 *   than the realname that is empty or has a blank in it (the reader
 *   would split the text differently), or an N that does not fit even
 *   with an empty realname. */
extern size_t bounce_bxb_text(char *buf, size_t len, const char *old_numeric,
                              const char *sessid, int held, int parc,
                              char *const parv[], int *cut);

/** Read a BX B line as the parser split it (parv[1] the subcommand,
 * parv[5] the N), and split the N as the parser would have.
 * @param[out] out  Whole when 1 is returned; to be ignored otherwise.  It
 *   points into @a parv and into itself: it lives as long as both.
 * @param[in]  parc Parameter count, the source at parv[0].
 * @param[in]  parv The parameters; none is changed.
 * @return 1 when the line is whole: both numerics full YYXXX ones and not
 *   the same, a session id, a state of exactly "L" or "H", and an N of
 *   its eight fixed parameters at least and BX_B_N_PARAMS at most.  0
 *   otherwise -- the bare letter a server without the handler passes on,
 *   a line cut short, an N that is not one parameter. */
extern int bounce_bxb_read(struct bounce_bxb *out, int parc,
                           char *const parv[]);

#endif /* INCLUDED_bouncer_wire_h */
