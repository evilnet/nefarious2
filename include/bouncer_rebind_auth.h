#ifndef INCLUDED_bouncer_rebind_auth_h
#define INCLUDED_bouncer_rebind_auth_h
/*
 * Rebind authorization decision, isolated from the ircd so it can be
 * unit-tested. Real rebinds are rare (about four per five months in
 * production), so this decision is pinned by tests rather than observed.
 */

/** Which signal authorized a ghost rebind, in descending strength. */
enum BounceRebindAuth {
  BRA_NONE = 0,   /**< no signal; the rebind must be refused */
  BRA_ORIGIN,     /**< retired 2026-10; never returned.  The introducing
                       server matched the session's recorded origin, which
                       goes stale (a ghost rebind keeps it, a merge or a
                       BS C yield moves it) and so let a client of another
                       session, or of none, take our held ghost's place. */
  BRA_SESSID,     /**< introducing message carried a matching ,S sessid tag */
  BRA_ACC_TS      /**< retired 2026-09; never returned. Kept so log lines
                       written before the retirement remain interpretable. */
};

/** Decide which signal authorizes this rebind: the incoming line's session
 * id matching our session's (BRA_SESSID), else nothing (BRA_NONE).
 * @a origin_match and @a acc_ts_match are read by no one (both arms are
 * retired); they are kept for the callers' log lines. */
extern enum BounceRebindAuth bounce_rebind_auth(int origin_match,
                                                int sessid_match,
                                                int acc_ts_match);

/** Do the held ghost and the incoming introduction carry Keycloak ids that
 * differ?  Then they are different users and the rebind is refused,
 * whatever authorized it: a VETO only -- the id is account-level, it
 * cannot say which session, so it never authorizes; and a missing id
 * (a legacy hop strips it, a restored ghost may lack it) never vetoes. */
extern int bounce_rebind_kc_conflict(const char *ghost_id,
                                     const char *incoming_id);

/** Do our client and an incoming introduction of its account carry
 * Keycloak ids that differ, for a same-nick verdict?  Our id is our
 * client's session's (@a session_id) when it has one, else the client's
 * own (@a client_id): a client in no session is checked as a held ghost
 * is (bounce_rebind_kc_conflict), so both sides of a meeting read the
 * same two ids whether or not ours has a session.  A missing id never
 * conflicts.
 *
 * @param[in] session_id Our client's session's id; NULL or "" if it has
 *                       no session or the session knows none.
 * @param[in] client_id  Our client's own id; NULL or "" if none.
 * @param[in] incoming_id The incoming introduction's id.
 */
extern int bounce_side_kc_conflict(const char *session_id,
                                   const char *client_id,
                                   const char *incoming_id);

/** What a login does with an existing session of its account, by their
 * Keycloak ids (user, 2026-10-23: a new id never attaches to an old
 * session, and an old session is never tied to a new id). */
enum BounceKcJoin {
  BKJ_JOIN,       /**< Same id, or one side has none (the transition). */
  BKJ_END_STALE,  /**< Different ids, and the session is the previous user's
                   *   leftover with nothing connected, or Keycloak has
                   *   no such user any more: end it. */
  BKJ_REFUSE      /**< Different ids, and the session is in use: refuse the
                   *   login (registering beside it collides). */
};

/** Decide whether a login with @a login_id may join a session that belongs
 * to @a session_id.
 * @param[in] session_unused Non-zero when the session may be ended: held
 *            here with nothing connected anywhere (no aliases), and the
 *            login's id confirmed by Keycloak itself during this login
 *            (user, 2026-10-23).
 * @param[in] user_gone Non-zero when Keycloak, asked during this login,
 *            answered that the session's user does not exist (deleted, the
 *            name since given to the login's user): the session ends even
 *            while in use, as an oper's BOUNCER ORESET would end it.  A
 *            lookup that failed or found the user never sets it.
 */
extern enum BounceKcJoin bounce_kc_join(const char *session_id,
                                        const char *login_id,
                                        int session_unused, int user_gone);

/** Stable name for logging. Never NULL. */
extern const char *bounce_rebind_auth_name(enum BounceRebindAuth auth);

#endif /* INCLUDED_bouncer_rebind_auth_h */
