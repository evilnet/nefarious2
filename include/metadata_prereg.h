/*
 * IRC - Internet Relay Chat, include/metadata_prereg.h
 *
 * What a client's before-connect METADATA writes do to its account when it
 * logs in during registration (draft/metadata-2: the registration burst
 * carries "any metadata stored by the server or by services, plus any
 * metadata set by the client during connection registration").
 *
 * The rule (owner, 2026-11-13): a key the client set before registration
 * wins over the account's stored value for that key, applied as if the
 * client had sent the same METADATA SET right after logging in -- stored on
 * the account, sent to the network, announced to subscribers, in the
 * registration burst.  Keys it did not touch come from the account.  It is
 * applied once, when registration ends, only for a client that ends it
 * metadata-aware (the metadata capability and batch) and logged in.
 *
 * Each write carries the stamp it was given when its SET was accepted
 * (one event, one time): the account's row for the key wins instead when
 * it is newer by the cross-server LWW rule (md_lww_take) -- another write
 * made after the client's SET.  A write the account here already reads
 * (the same value, or a delete of a key it does not hold) still goes into
 * the store and to every fork peer under the SET's stamp, as the SET after
 * login would: a peer may hold an older write this server missed, and the
 * login's own pull of the account's rows would otherwise bring it back.
 * Nobody on this server is told of such a row (nothing changed here); a
 * fork peer that takes it announces it only where it changes what that
 * peer held (ms_metadata_stamped(): a row saying what the replaced one
 * said only moves the stamp, as for any server's row).
 *
 * No ircd dependencies, so the cmocka suite
 * (ircd/test/metadata_prereg_cmocka.c) compiles it standalone, the merge
 * loop included (md_prereg_merge(), its outward calls through ops).
 */
#ifndef INCLUDED_metadata_prereg_h
#define INCLUDED_metadata_prereg_h

#ifndef INCLUDED_metadata_lww_h
#include "metadata_lww.h"
#endif

/** Key buffer size of a note (metadata.h's METADATA_KEY_LEN). */
#define MD_PREREG_KEY_LEN 64
/** Largest stored value read back (metadata.h's METADATA_VALUE_LEN). */
#define MD_PREREG_VALUE_LEN 1024

/** One METADATA write a client of ours made to itself before registration
 * (before-connect): the last write per key, in the order of those last
 * writes (cli_metadata_prereg).  Kept beside its in-memory list (which a
 * login during registration replaces with the account's rows) until
 * registration ends. */
struct MetadataPrereg {
  char key[MD_PREREG_KEY_LEN];          /**< Key name ("" for a CLEAR) */
  char *value;                          /**< Value, or NULL: a delete */
  int visibility;                       /**< Visibility level of a set */
  int clear;                            /**< A CLEAR (owner, 2026-11-13: a
                                         *   CLEAR before registration
                                         *   clears it all): every note
                                         *   before it is void; at the merge
                                         *   it deletes every live user key
                                         *   of the account, under its own
                                         *   stamp, before the notes after
                                         *   it apply */
  struct md_stamp st;                   /**< When its SET (CLEAR) was accepted */
  struct md_stamp floor;                /**< A CLEAR: the floor it raises, the
                                         *   wall clock when it was accepted
                                         *   (the ircd's, metadata_floor_now();
                                         *   the merge here does not read it) */
  struct MetadataPrereg *next;          /**< Next write */
};

/** What happens to one before-connect write at the merge. */
enum md_prereg_verdict {
  MD_PREREG_APPLY = 0,    /**< written to the account, as a SET after login:
                           *   stored, the account's connections and
                           *   subscribers told, sent to every fork peer */
  MD_PREREG_STAMP,        /**< the account here already reads this (the same
                           *   value; a delete of a key it does not hold) under
                           *   an older stamp or none: stored and sent under
                           *   the SET's stamp; nobody on this server is told
                           *   (nothing changed here), a peer only where it
                           *   changes what the peer held */
  MD_PREREG_SAME,         /**< the account holds exactly this under a stamp
                           *   no older than the SET's: nothing */
  MD_PREREG_ABSENT,       /**< a delete of a key already deleted here, no
                           *   earlier than the SET: nothing */
  MD_PREREG_SUPERSEDED,   /**< the account's row is newer than the SET (a
                           *   write made after it): the row stands */
  MD_PREREG_LIMIT_KEYS,   /**< a new key the account has no room for
                           *   (the @a max_keys passed): refused, reported */
  MD_PREREG_LIMIT_VALUE,  /**< the value is over METADATA_MAX_VALUE_BYTES
                           *   (lowered by a rehash since the SET): refused,
                           *   reported */
  MD_PREREG_ERROR         /**< the store failed, or kept its own row:
                           *   reported */
};

/** Whether a client's before-connect writes are merged into its account
 * when registration ends: only when it is logged in then AND ends
 * registration metadata-aware.  A client that is not metadata-aware never
 * was (its writes are discarded); one with no account keeps them as its
 * own, as before.
 * @return non-zero to merge. */
extern int md_prereg_should_merge(int logged_in, int metadata_aware);

/** One before-connect write @a w (a tombstone is a delete) against the
 * account's row for the same key, @a stored (NULL: no row; a tombstone:
 * deleted).  Applied in the order the client sent them (the last write
 * per key), so @a user_keys -- the account's user-managed key count,
 * updated here for each APPLY that adds or removes a live key -- carries
 * from one to the next, as a SET after another would see it.
 * Order of the checks: for a set, the value limit (as a SET checks it
 * first); then what the account here already reads (STAMP when the SET is
 * the newer, else nothing); then the LWW rule; then the key cap.
 * @param[in] stored The account's row, or NULL.
 * @param[in] w The write, its stamp the time its SET was accepted.
 * @param[in] no_row_is_state Non-zero for a key whose having no row is a
 *   state of its own (a mode-synced key: no row leaves a connection's
 *   default mode, a tombstone turns the mode off), so a delete of it with
 *   no row changes what the account's connections are: APPLY.
 * @param[in,out] user_keys The account's user-managed key count.
 * @param[in] max_keys The account's key cap (metadata_key_cap() of the
 *   holder the client registered as; negative: 0).
 * @param[in] max_value_bytes METADATA_MAX_VALUE_BYTES.
 * @return the verdict (never MD_PREREG_ERROR). */
extern enum md_prereg_verdict md_prereg_decide(const struct md_version *stored,
                                               const struct md_version *w,
                                               int no_row_is_state,
                                               int *user_keys, int max_keys,
                                               size_t max_value_bytes);

/** The merge's outward calls, made for each write in order. */
struct md_prereg_ops {
  /** The account's row for @a key into @a out (value in @a valbuf of
   * @a vlen bytes): 0 a row (live or tombstone), 1 none, -1 error.  With
   * none, @a out->st can still be given: a stamp to be beaten.  NULL:
   * no store (every key reads as no row). */
  int (*row)(void *ctx, const char *key, struct md_version *out,
             char *valbuf, size_t vlen);
  /** Store @a w under its own stamp by the LWW rule: 1 written, 0 the
   * stored row kept, -1 error; with no store, 2 when a row it does not
   * replace by the LWW rule was taken here already (the stamp table, M8):
   * superseded, nothing sent.
   * NULL: nothing to store. */
  int (*store)(void *ctx, const char *key, const struct md_version *w);
  /** The account's connections here and the subscribers who may see the
   * key: it changed (APPLY only). */
  void (*apply)(void *ctx, const char *key, const struct md_version *w);
  /** Every fork peer: the row (APPLY and STAMP). */
  void (*send)(void *ctx, const char *key, const struct md_version *w);
  /** The client: the write was refused (LIMIT_KEYS, LIMIT_VALUE) or the
   * store failed or kept its own row (ERROR). */
  void (*refuse)(void *ctx, const char *key, enum md_prereg_verdict why);
  /** Non-zero when @a key's having no row is a state of its own
   * (md_prereg_decide()'s no_row_is_state).  NULL: never. */
  int (*no_row_is_state)(void *ctx, const char *key);
  /** A CLEAR at @a st: call @a each with every live user key of the
   * account in the store (and its visibility) -- the keys a CLEAR after
   * login deletes from the store -- once the walk is over, so @a each may
   * write the store.  The ircd also records the account's CLEAR floor
   * here, at the stamp the note kept for it (MetadataPrereg.floor, the
   * wall clock when the CLEAR was accepted; @a st is the deletes').
   * NULL: no store (a CLEAR deletes nothing of the account's). */
  void (*clear_keys)(void *ctx, const struct md_stamp *st,
                     void (*each)(void *arg, const char *key, int vis),
                     void *arg);
  /** Non-zero when @a key counts toward the cap (metadata_key_counts()):
   * a key outside it is never refused for the cap, and adding or deleting
   * one leaves the count be.  NULL: every key counts. */
  int (*counts)(void *ctx, const char *key);
};

/** Merge the before-connect writes @a list into the account: each write
 * in order, md_prereg_decide() against ops->row, then for APPLY
 * store + apply + send, for STAMP store + send, for a refusal refuse.  A
 * store that fails, or keeps its own row (it read otherwise than the
 * decision did), is refused as MD_PREREG_ERROR; nothing is told or sent.
 * A CLEAR voids every note before it (only the last CLEAR counts) and
 * becomes a delete, under its own stamp, of each key ops->clear_keys
 * names -- each through the same decision.  A row written after the CLEAR
 * or the write stands, unless its stamp is later than @a now: a peer with
 * a fast clock gave it, and the write is stamped past it, and wins.
 * @param[in] list The writes.
 * @param[in] user_keys The account's user-managed key count.
 * @param[in] max_keys The key cap of the holder the client registered as
 *   (metadata_key_cap(); INT_MAX: no cap to apply).
 * @param[in] max_value_bytes METADATA_MAX_VALUE_BYTES.
 * @param[in] now A stamp this server gives now.
 * @param[in] ops The outward calls.
 * @param[in] ctx Passed to every call.
 * @return the number of writes applied (APPLY). */
extern int md_prereg_merge(const struct MetadataPrereg *list, int user_keys,
                           int max_keys, size_t max_value_bytes,
                           const struct md_stamp *now,
                           const struct md_prereg_ops *ops, void *ctx);

/** Whether one more note fits: a new note for @a key (one not noted yet;
 * a key already noted is replaced, which may move it from sets to deletes)
 * is refused when the notes of its kind -- sets, or deletes -- already
 * number @a max_keys.  The connection never holds more user keys than its
 * cap, so no more sets or deletes than that can matter; the bound on
 * what a registering client can make us keep.  A CLEAR is not counted:
 * there is never more than one (md_prereg_note_clear()).
 * @param[in] list The notes.
 * @param[in] key The key written.
 * @param[in] is_delete Non-zero for a delete.
 * A key outside the cap (@a counts says so) always fits, and its notes are
 * not counted: those keys are a fixed few, each noted once.
 * @param[in] max_keys The key cap of what the connection is now
 *   (metadata_key_cap() of metadata_holder_of(); negative: 0).
 * @param[in] counts Whether a key counts toward the cap; NULL: every key.
 * @return non-zero if it fits. */
extern int md_prereg_fits(const struct MetadataPrereg *list, const char *key,
                          int is_delete, int max_keys,
                          int (*counts)(const char *key));

/** Note a CLEAR: every note in @a *list goes (@a release frees each; it
 * may be NULL when the caller owns none), and @a marker -- the caller's,
 * its clear flag and stamp set -- becomes the list's only note.  A second
 * CLEAR replaces the first the same way.
 * @param[in,out] list The notes.
 * @param[in] marker The CLEAR note.
 * @param[in] release Frees a note, or NULL. */
extern void md_prereg_note_clear(struct MetadataPrereg **list,
                                 struct MetadataPrereg *marker,
                                 void (*release)(struct MetadataPrereg *));

#endif /* INCLUDED_metadata_prereg_h */
