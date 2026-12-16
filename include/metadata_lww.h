/*
 * IRC - Internet Relay Chat, include/metadata_lww.h
 *
 * The pure last-writer-wins rule for cross-server account metadata, the
 * HLC stamp text it orders by, and the MD wire codec built on top of it.
 * No ircd dependencies, so the cmocka suite
 * (ircd/test/metadata_lww_cmocka.c) compiles it standalone.
 *
 * Wire shape this module encodes/decodes (see the W4 plan): a stamped
 * account metadata row travels as
 *
 *   MD =<account> <stamp> <key> <flags> [:piece]
 *
 * where <stamp> is "L<clock>" or "D<clock>" (md_clock_encode /
 * md_clock_decode), <clock> is the HLC stamp text "<ms>.<logical>.<node>"
 * (md_stamp_format / md_stamp_parse), and <flags> is one of `*` (public),
 * `P` (private) or `D` (tombstone, no value, no `+`), each optionally
 * suffixed `+` to say more chunk pieces follow on later lines
 * (md_flags_parse / md_chunk_feed).  A row with no clock entry at all
 * (never stamped) compares as stamp "0.0.0" -- callers that need that
 * default construct a zeroed struct md_stamp rather than calling
 * md_stamp_parse on anything.
 *
 * None of this module decides whether a given key or target is
 * STAMPED-targeted account metadata at all -- m_metadata.c's existing
 * dispatch does that.  It only answers, given two candidate versions of
 * one row, which one a receiver keeps (md_lww_take), and how the pieces
 * of the row move on the wire.
 */
#ifndef INCLUDED_metadata_lww_h
#define INCLUDED_metadata_lww_h

#ifndef INCLUDED_stdint_h
#include <stdint.h>
#define INCLUDED_stdint_h
#endif
#ifndef INCLUDED_stddef_h
#include <stddef.h>
#define INCLUDED_stddef_h
#endif
#ifndef INCLUDED_time_h
#include <time.h>
#define INCLUDED_time_h
#endif

/** A hybrid-logical-clock stamp: millisecond wall time, a logical tick
 * that breaks ties within the same millisecond, and the originating
 * node's id that breaks ties within the same (ms, logical) pair.  Field
 * order here is also comparison order (see md_stamp_cmp). */
struct md_stamp {
  uint64_t ms;
  uint16_t logical;
  uint16_t node;
};

/** Buffer big enough for the longest stamp text md_stamp_parse()
 * accepts (MD_STAMP_BUFSIZE - 1 = 31 characters) plus the NUL, and so
 * for md_stamp_format() of any stamp it returned.  The theoretical worst
 * case -- a 20-digit ms and two 5-digit fields, 32 characters -- is
 * refused by md_stamp_parse() rather than truncated downstream (chunk
 * identity, clock row); a stamp anywhere near UINT64_MAX milliseconds
 * is not a real scenario this wire format serves. */
#define MD_STAMP_BUFSIZE 32

/** Parse the decimal stamp text "<ms>.<logical>.<node>" in @a text into
 * @a out. Rejects anything that is not exactly three all-digit fields
 * (no sign, no leading '+', no trailing garbage) separated by exactly
 * two '.' characters, where the second or third field does not fit
 * in a uint16_t, or whose text is MD_STAMP_BUFSIZE characters or longer
 * (it would not fit the buffers sized from MD_STAMP_BUFSIZE).
 * @return 0 on success, -1 if malformed.
 */
extern int md_stamp_parse(const char *text, struct md_stamp *out);

/** Format @a s as decimal "<ms>.<logical>.<node>" into @a buf (capacity
 * @a len, NUL-terminated on success).
 * @return the number of characters written (excluding the NUL), or -1
 * if @a buf is too small or an argument is NULL.
 */
extern int md_stamp_format(char *buf, size_t len, const struct md_stamp *s);

/** Order two stamps by (ms, logical, node), in that field order.
 * @return <0 if @a a sorts before @a b, >0 if after, 0 if equal.
 */
extern int md_stamp_cmp(const struct md_stamp *a, const struct md_stamp *b);

/** The latest time a stamp may carry (ms; 2100-01-01, the msgid decoder's
 * own bound).  A row past it, or at it with one of the last two logical
 * counts, is refused whatever the forward bound (md_row_from_future()),
 * and no local write is stamped there (md_stamp_beat()): the last stamp
 * has no successor, and the one before it only that one.  The HLC never
 * adopts a time it cannot step past. */
#define MD_STAMP_MS_MAX 4102444800000ULL

/** Is a peer's stamped row too far ahead to take (M5)?  Judged against
 * this server's wall clock @a wall_ms with twice the bound
 * @a max_forward_ms (0: unbounded): the writer's HLC may sit the bound
 * ahead of its own wall clock, and its wall clock up to the bound ahead
 * of ours.  A row past that is a clock gone wrong.  A row taken here may
 * be ahead of what our HLC adopts (wall + bound); a local write to it is
 * stamped past it (md_stamp_beat()), so it still wins.  @a max_forward_ms
 * is hlc_max_forward_ms(), an int feature, so doubling it cannot wrap.
 * A row at the top of the range -- past MD_STAMP_MS_MAX, or at it with
 * one of the last two logical counts -- is dropped whatever the bound
 * (reachable only with the bound 0).  That leaves one stamp, the last
 * one taken, that nothing can beat: md_stamp_beat() refuses the write on
 * every server alike, rather than stamp it where each peer drops it.
 * Any cut-off has such a last stamp.  At the forward edge:
 * a beat of a row at logical 65535 carries into the next millisecond, so
 * it can land 1 ms past what a replica that took that row would take now;
 * that replica drops it (and does not relay it) until its clock has moved
 * on, and takes it at a later delivery -- a beat is not promised to reach
 * every replica that took its predecessor at once.
 * @return 1 to drop it, 0 to take it. */
extern int md_row_from_future(const struct md_stamp *s, uint64_t wall_ms,
                              uint64_t max_forward_ms);

/** Is a peer's CLEAR floor too far ahead to take?  md_row_from_future()'s
 * sibling, and the two bounds differ on purpose:
 *  - a key's row is taken up to TWICE the bound ahead of our wall clock:
 *    its stamp is the writer's HLC, which may lead the writer's wall
 *    clock by the bound, and that wall clock may lead ours by the bound;
 *  - a floor is taken up to ONE bound ahead.  A CLEAR raises its floor
 *    from its own wall clock (metadata_floor_now()), never from its HLC,
 *    so only the second term applies and a floor is not ahead of a
 *    healthy receiver by more than the clocks' skew.  And a floor taken
 *    is folded into this server's clock, so a write made here afterwards
 *    is stamped past it; the clock adopts nothing more than one bound
 *    ahead, so a floor taken further out would leave this server's own
 *    writes under it, for the other servers to convert.
 * A row past the first bound is stored and beaten by the next local
 * write (md_stamp_beat()); a floor has no row to beat, which is why it
 * may not be ahead of the clock.  @a max_forward_ms 0 is unbounded for
 * both, and the top of the stamp range is refused by both.
 * @return 1 to drop it, 0 to take it. */
extern int md_floor_from_future(const struct md_stamp *s, uint64_t wall_ms,
                                uint64_t max_forward_ms);

/** Move a local write's stamp @a st past @a prev, the stamp of the row it
 * replaces, when it is not already later: @a prev's time with the next
 * logical count, keeping @a st's node.  A row taken from a peer whose
 * clock runs ahead of ours stays ahead of our HLC; a write here, made
 * after it, must still win.  @a prev NULL: left as it is.
 * @return 0; -1 when @a prev's successor would be at the top of the
 * range, where md_row_from_future() refuses it on every peer (@a prev is
 * the last stamp taken, or one stored before the top was refused),
 * @a st left as it was -- the caller does not write. */
extern int md_stamp_beat(struct md_stamp *st, const struct md_stamp *prev);

/** Whether @a s claims to be more than @a max_forward_ms ahead of
 * @a now_ms (0: no bound, never ahead). Compares by subtraction (never by adding @a max_forward_ms
 * to @a s, which could overflow); a stamp at or behind @a now_ms is
 * never "ahead". @a max_forward_ms is the already-normalised allowed
 * clock-skew forward slack -- computing or clamping that normalised
 * value is not this function's job (see hlc_max_forward_ms(), owned
 * elsewhere).
 * @return 1 if @a s is more than @a max_forward_ms ahead of @a now_ms,
 * 0 otherwise.
 */
extern int md_stamp_ahead(const struct md_stamp *s, uint64_t now_ms,
                           uint64_t max_forward_ms);

/** One candidate version of a metadata row, as the LWW rule compares it:
 * its stamp, whether it is a tombstone (deleted, no value), its
 * visibility, and -- for a live (non-tombstone) row -- its value bytes.
 * @a value/@a vlen are unused (and may be NULL/0) when @a tombstone is
 * set. */
struct md_version {
  struct md_stamp st;
  int tombstone;
  int vis;
  const char *value;
  size_t vlen;
};

/** The pure last-writer-wins rule: does @a incoming replace @a local?
 *
 * @a local may be NULL to mean "no row here yet", in which case
 * @a incoming is always taken. Otherwise the newer stamp wins outright.
 * On equal stamps: two tombstones keep the existing row (no-op either
 * way); one tombstone against one live row, the live row wins
 * regardless of which side it is on; two live rows compare their value
 * bytes (memcmp over the shorter length, then the longer value wins a
 * common-prefix tie) and the larger value wins; two identical live rows
 * (or the trivial self-compare) keep the existing row.
 *
 * @return 1 if @a incoming should replace @a local, 0 if @a local should
 * be kept.
 */
extern int md_lww_take(const struct md_version *local,
                        const struct md_version *incoming);

/** Whether two versions of one row say the same thing, stamps aside: both
 * tombstones, or both live with the same visibility and value bytes.  A
 * taken row that says the same as the one it replaces changes nothing
 * anyone sees: its stamp is stored and relayed, nobody is told
 * (ms_metadata_stamped(), owner 2026-11-13).
 * @return 1 if they say the same, 0 if not (or either is NULL). */
extern int md_version_same_content(const struct md_version *a,
                                   const struct md_version *b);

/** Whether a row @a in taken over @a local (NULL: no row) changes nothing a
 * subscriber has seen: the same content (md_version_same_content()), or a
 * tombstone where there was no row -- nobody ever saw a value to lose.
 * Only the METADATA notification depends on it: memory and mode flags are
 * applied whatever it says (for a mode-synced key a tombstone over no row
 * turns a default mode off, and that change is applied and echoed).
 * @return 1 if nothing changed for a subscriber, else 0. */
extern int md_row_unchanged(const struct md_version *local,
                            const struct md_version *in);

/** The visibility a delete is announced with: the row it replaces (@a old,
 * NULL: no row), not the tombstone's -- a tombstone carries no visibility
 * on the wire ("D"), and a client's unset need not name it.  A private
 * key's delete is told only to the account's own sessions, a public one's
 * as its value was.  For a live write, or a delete with no live row
 * before it (which nobody is told of anyway), @a vis.
 * @return the visibility to scope the notification by. */
extern int md_notify_vis(const struct md_version *old,
                         const struct md_version *in, int vis);

/** The CLEAR floor (owner, 2026-11-13): an account cleared at Tc keeps
 * "cleared at Tc" in its store, and an incoming live row older than Tc is
 * taken as a tombstone at Tc instead -- a value written before the CLEAR,
 * held by a server this one did not reach, does not come back.
 *
 * Is @a floor (NULL: none) in force at @a now_s?  It expires with the
 * tombstones (@a ttl_s: METADATA_TOMBSTONE_TTL, never less than
 * STALE_AFTER; 0: never), measured from
 * its own time, as the tombstone purge measures them.
 * @return 1 if in force. */
extern int md_floor_in_force(const struct md_stamp *floor, uint64_t now_s,
                             uint64_t ttl_s);

/** How much older than the floor a row must be before the floor converts
 * it (review c1).  A CLEAR raises its floor from the clearing server's
 * wall clock (metadata_floor_now()), never from its HLC or from a row it
 * replaces, and no server stamps a write below its own wall clock (its
 * HLC is the wall clock or ahead of it).  So a write made just AFTER the
 * CLEAR on a server whose wall clock lags the clearing server's by up to
 * this margin is stamped inside it, and the floor does not convert it.
 * (That is all the margin gives.  An OLDER copy of the same key that
 * reaches a server holding the floor is converted to a tombstone at the
 * floor, and that tombstone sorts after such a write and deletes it.
 * Only a writer the floor itself has reached is safe from that -- its
 * clock has taken the floor, so its writes are stamped past it -- and
 * the floor reaches other servers only when it is sent,
 * METADATA_SEND_CLEAR_FLOOR.)  The margin covers the lag the
 * tree admits by default: FEAT_HLC_MAX_FORWARD_MS (default 60000) is how
 * far ahead of its own wall clock a server lets a peer's wall clock be
 * (rows are taken up to twice that, md_row_from_future(), because the
 * writer's HLC may lead its wall clock by the bound as well; that lead is
 * no longer in the floor).  Rows from a split -- what the floor is for --
 * are far older.
 *
 * What it does not cover: a forward bound set wider than this margin (or
 * 0, unbounded) admits wall clocks further apart, and a write made after
 * the CLEAR on a server lagging by more than the margin is turned into a
 * tombstone at the floor.
 *
 * What the margin gives up: a key this server never held, written on
 * another server within this margin BEFORE the CLEAR, survives the CLEAR
 * -- and for longer when the writer's HLC led its wall clock: by that
 * lead, so up to the margin plus one forward bound.  (A key this server
 * held is deleted by the CLEAR's own tombstone, stamped from the HLC and
 * past the row, which any older row loses to; a tombstone is not judged
 * by the floor.)  A constant, not the feature: the floor's decision must
 * not move with a REHASH. */
#define MD_FLOOR_MARGIN_MS 60000

/** Does the floor turn @a in into a tombstone at the floor's stamp?  Only
 * a live row (a tombstone is never converted), only a key a CLEAR deletes
 * (@a clearable: not a server-managed or internal key), only one older
 * than the floor by more than MD_FLOOR_MARGIN_MS (a row written after the
 * CLEAR stands, even from a server whose clock lags), only a floor in
 * force (md_floor_in_force()).
 * @return 1 to convert. */
extern int md_floor_converts(const struct md_stamp *floor,
                             const struct md_version *in, int clearable,
                             uint64_t now_s, uint64_t ttl_s);

/** Does a CLEAR at @a tc raise the floor @a floor (NULL: none)?  It only
 * ever goes up.
 * @return 1 to write @a tc. */
extern int md_floor_raises(const struct md_stamp *floor,
                           const struct md_stamp *tc);

/** Encode @a s/@a tombstone as the wire clock token "L<stamp>" (live) or
 * "D<stamp>" (tombstone) into @a buf (capacity @a len, NUL-terminated on
 * success).
 * @return the number of characters written (excluding the NUL), or -1
 * if @a buf is too small or an argument is NULL.
 */
extern int md_clock_encode(char *buf, size_t len, const struct md_stamp *s,
                            int tombstone);

/** Decode a wire clock token of exactly @a len bytes at @a buf (need not
 * be NUL-terminated beyond @a len) back into @a s/@a tombstone. Requires
 * the first byte to be 'L' or 'D' and the remainder to be a valid
 * md_stamp_parse() stamp.
 * @return 0 on success, -1 if malformed.
 */
extern int md_clock_decode(const char *buf, size_t len, struct md_stamp *s,
                            int *tombstone);

/** Validate a metadata key for the wire, per m_metadata.c's existing
 * is_valid_key() rule for an ordinary key (1-63 bytes, [A-Za-z0-9_./-],
 * no leading digit) and a separate, looser rule for a key under the
 * case-insensitive prefix "draft/persistence/" (1-127 bytes total, any
 * byte 0x21-0x7e, but may not start with ':').
 * @return 1 if @a key is valid, 0 otherwise.
 */
extern int md_wire_key_valid(const char *key);

/** What kind of target an MD command's first parameter names. */
enum md_target_kind {
  MD_T_NICK,             /**< An ordinary nick/client target. */
  MD_T_CHANNEL,          /**< "#..." or "&..." -- a channel. */
  MD_T_ACCOUNT,          /**< "*<account>" -- an account, unstamped. */
  MD_T_ACCOUNT_STAMPED,  /**< "=<account>" -- an account, LWW-stamped. */
  MD_T_CHANNEL_STAMPED,  /**< "%#..." / "%&..." -- a channel, LWW-stamped. */
  MD_T_SESSION,          /**< "!<session-id>" -- a bouncer session. */
  MD_T_PULL,             /**< Exactly "?" -- a pull request. */
  MD_T_PULL_END,         /**< Exactly "." -- a pull end marker. */
  MD_T_PULL_MORE,        /**< Exactly "+" -- more rows remain (ship 2). */
  MD_T_INVALID           /**< Empty, or a bare sigil with nothing after
                           *   it, or "?"/"." with trailing bytes. */
};

/** Classify an MD command's first parameter (parv[1]) by its leading
 * sigil. See enum md_target_kind for the rules.
 */
extern enum md_target_kind md_target_classify(const char *parv1);

/** Parse a stamped-account MD row's flags token: `*` (public, live),
 * `P` (private, live), `D` (tombstone -- no value, no continuation), or
 * `*`/`P` suffixed `+` to say more chunk pieces follow (`D+` is not
 * valid: a tombstone carries no value to chunk).
 * @param[out] vis       0 (public) or 1 (private); meaningless (but
 *                        still written, deterministically) when the
 *                        token is `D`.
 * @param[out] tombstone 1 if the token is `D`, 0 otherwise.
 * @param[out] more      1 if the token ends `+` (more pieces follow).
 * @return 0 on success, -1 if @a tok is not one of the five valid forms.
 */
extern int md_flags_parse(const char *tok, int *vis, int *tombstone,
                           int *more);

/** How many interrupted rows one link's chunk state remembers to
 * discard at once (struct md_chunk's poison slots).  A compliant sender
 * never interleaves two rows' pieces on one link, so only a
 * non-compliant one ever fills more than one; past this many live
 * poisons a slot is reused in turn and that row's poison is forgotten. */
#define MD_CHUNK_POISON_SLOTS 4

/** One row whose remaining pieces are being discarded (see struct
 * md_chunk). */
/** A chunk's target buffer: an account, or a channel's name (CHANNELLEN,
 * 200), and the NUL. */
#define MD_CHUNK_TARGET_SIZE 201

struct md_chunk_poison {
  int used;
  char account[MD_CHUNK_TARGET_SIZE];   /**< account or channel name */
  char key[128];
  char stamp[MD_STAMP_BUFSIZE];
};

/** Chunk-reassembly state for one stamped row's value (an account's or a
 * channel's), across
 * one or more wire lines joined by the `+` continuation flag. Each
 * field here except @a value/@a len/@a active/@a dropped identifies
 * which (account, stamp, key, vis) the pending accumulation belongs to,
 * so a line that does not match restarts cleanly instead of silently
 * concatenating two different rows' pieces. */
struct md_chunk {
  char account[MD_CHUNK_TARGET_SIZE];   /**< account or channel name */
  char key[128];
  char stamp[MD_STAMP_BUFSIZE];
  int vis;
  int active;    /**< 1 while a `+`-continued accumulation is pending. */
  int dropped;   /**< 1 if THIS feed call discarded a mismatched pending
                  *   accumulation before starting fresh. Reset to 0 at
                  *   the start of every feed call. */
  size_t len;    /**< Bytes accumulated in @a value so far. */
  char value[1024];
  /** Rows whose rest is being discarded (an overflow, an abandoned
   * accumulation, an inconsistent or refused piece): every further piece
   * of a row named in a used slot is swallowed, up to and including its
   * more=0 piece (which frees the slot), so no tail of it is ever handed
   * back as the whole value.  One slot per row, so a row interrupted
   * while another row's poison is live keeps its own (W4 push-1 fix-wave
   * N3(a)); when every slot is in use they are reused in turn (@a
   * poison_next). */
  struct md_chunk_poison poison[MD_CHUNK_POISON_SLOTS];
  int poison_next;   /**< slot reused when every slot is in use */
};

enum { MD_CHUNK_ERROR = -1, MD_CHUNK_PENDING = 0, MD_CHUNK_DONE = 1 };

/** Feed one wire line's piece into @a c's reassembly state.
 *
 * A row is identified by (account, stamp, key); every piece of it must
 * also agree on @a vis.  Rules, in order:
 *  - An identity field that does not fit its buffer (@a account -- an
 *    account or a channel's name -- over 200 bytes, i.e. CHANNELLEN; an
 *    account's own ACCOUNTLEN bound is the caller's; @a stamp of
 *    MD_STAMP_BUFSIZE bytes or more;
 *    @a key of 128 or more) is refused: MD_CHUNK_ERROR, state untouched.
 *    It is never truncated into a name that could match another row.
 *  - A piece of a poisoned row (see struct md_chunk) is swallowed:
 *    MD_CHUNK_ERROR, and the pending row (if another) is left alone;
 *    its more=0 piece also ends that row's poison.
 *  - A piece of the pending row that disagrees on @a vis: the pending
 *    value and the rest of the row are discarded (poisoned, unless this
 *    piece is the row's more=0 one), MD_CHUNK_ERROR.
 *  - A piece of a different row while one is pending: the pending value
 *    is discarded (@a c->dropped is set to 1) and the rest of THAT row
 *    poisoned; accumulation restarts fresh from @a piece.
 *  - Otherwise @a piece starts or extends the pending value.
 *    Accumulating past 1023 bytes total discards the value and returns
 *    MD_CHUNK_ERROR; when @a more is set the rest of the row is
 *    poisoned too, so its remaining pieces never assemble a tail.
 *
 * @return MD_CHUNK_PENDING if @a more is set (wait for the next line),
 * MD_CHUNK_DONE if this completes the value (@a c->value/@a c->len hold
 * it), or MD_CHUNK_ERROR when nothing is to be merged from this piece.
 */
extern int md_chunk_feed(struct md_chunk *c, const char *account,
                          const char *stamp, const char *key, int vis,
                          int more, const char *piece);

/** A caller refused one piece of row (@a account, @a stamp, @a key)
 * without feeding it (e.g. a malformed or missing flags token):
 * discard that row's pending value if it is the one pending and, when
 * @a more says pieces of the row follow the refused one, poison the
 * rest of the row, so they are never merged as the whole value.  When
 * @a more is 0 the refused piece was the row's last (or only) one:
 * nothing follows to discard, and poisoning would swallow the next
 * delivery of the same row instead (W4 push-1 fix-wave N3(b)).  The
 * caller decides @a more from what it can read of the line (see
 * ms_metadata_stamped).  A different row's pending value is left alone.
 * An identity that does not fit (see md_chunk_feed) is ignored:
 * md_chunk_feed refuses every piece of such a row anyway.
 */
extern void md_chunk_abandon(struct md_chunk *c, const char *account,
                              const char *stamp, const char *key, int more);

/** Parse an MD PULL request's trailing parameters: parv[2] a decimal
 * sequence number, parv[3] exactly "A" or "R" (the pull scope), and
 * parv[4] a comma-separated list of 1-16 non-empty account names, each
 * at most 15 bytes. @a parv[4] is split in place (commas overwritten
 * with NUL bytes) and @a accounts is filled with pointers into it, up
 * to @a max entries.
 *
 * @param[in]  parc     Must be at least 5 (parv[0..4] all present).
 * @param[out] seq      The parsed sequence number.
 * @param[out] scope    'A' or 'R'.
 * @param[out] accounts Filled with up to @a max pointers into parv[4].
 * @param[in]  max      Capacity of @a accounts.
 * @return the number of names (1-16) on success, or -1 if any field is
 * malformed.
 */
extern int md_pull_parse(int parc, char *parv[], unsigned long *seq,
                          char *scope, char *accounts[], int max);

/** Bounded top-N-by-stamp selection (fix round 1, 2026-11-02): where a
 * new row's stamp belongs among the up to @a cap rows a caller is
 * keeping, newest first out of however many a full account walk visits
 * -- the same "keep the newest, evict the oldest" shape
 * mdsync_marker_cb (ircd/metadata_sync.c) already uses for read
 * markers, generalized to compare by struct md_stamp (md_stamp_cmp)
 * instead of a timestamp string, and factored out here, pure, so it is
 * cmocka-testable on its own.
 *
 * This function touches no memory of its own: @a kept is read-only,
 * ascending by stamp (index 0 = oldest), length @a count. It decides
 * only WHERE @a incoming's stamp would land; the caller -- which alone
 * knows the shape of the payload (key, value, visibility, tombstone
 * flag) riding alongside each stamp -- performs the identical shift on
 * ITS OWN parallel array using the returned index, then writes the new
 * payload there (and, when @a count < @a cap, increments it):
 *
 *   - @a count < @a cap (room to spare): returns the insertion index
 *     in [0, count] among the ascending kept stamps; the caller shifts
 *     kept[idx..count-1] up by one to open the slot.
 *   - @a count == @a cap and @a incoming is not newer than kept[0] (the
 *     current oldest/smallest, ties included): returns -1 -- discard,
 *     the caller's array is left untouched.
 *   - @a count == @a cap and @a incoming IS newer than kept[0]: returns
 *     the index in [0, cap) incoming's payload belongs at once the
 *     caller has shifted kept[0..idx-1] down by one (evicting the old
 *     kept[0]).
 *
 * @param[in] kept Ascending-by-stamp array of the rows currently held.
 * @param[in] count Number of entries in @a kept (0 <= count <= cap).
 * @param[in] cap Capacity of the caller's array (> 0).
 * @param[in] incoming The candidate row's stamp.
 * @return an insertion index as described above, or -1 to discard.
 */
extern int md_topn_place(const struct md_stamp *kept, int count, int cap,
                         const struct md_stamp *incoming);

/** md_topn_place plus the bookkeeping, over an index array instead of
 * the payloads (push-2 final fix wave, M-4): the caller keeps its
 * payloads (key, value, visibility, tombstone) in a pool of @a cap
 * slots that never move, and @a slot[i] names the pool slot of the row
 * at ordered position i.  This shifts only @a kept (the stamps) and
 * @a slot, never a payload, and returns the pool slot the caller writes
 * @a incoming's payload into:
 *
 *   - below the cap, the next unused slot (*@a count before the call;
 *     the slots in use are always 0..count-1), and *@a count grows;
 *   - at the cap, the slot of the row it evicts (the oldest, kept[0]);
 *   - -1 when @a incoming is not newer than the oldest kept row (ties
 *     included), or on a bad argument: nothing changes.
 *
 * @param[in,out] kept Ascending-by-stamp stamps of the rows held.
 * @param[in,out] slot Pool slot of each held row, by ordered position.
 * @param[in,out] count Number of rows held (0 <= *count <= cap).
 * @param[in] cap Capacity of @a kept, @a slot and the caller's pool.
 * @param[in] incoming The candidate row's stamp.
 * @return the pool slot to fill, or -1 to discard.
 */
extern int md_topn_insert(struct md_stamp *kept, int *slot, int *count,
                          int cap, const struct md_stamp *incoming);

/** Does an account-store row with key @a key travel between servers
 * (pull replies, burst rows) and belong to a user's METADATA CLEAR?
 * (push-2 final fix wave, M-2.)  Not the internal keys:
 *   - "last_present" (any case): each server's own observation of when
 *     the account was last present, a TTL row account_conn.c writes and
 *     reads locally;
 *   - any key the wire validator refuses (md_wire_key_valid).
 * @return 1 if @a key is replicated, 0 if it stays on this server.
 */
extern int md_key_replicable(const char *key);

/** The limit a holder gets: its own setting, or the setting it is split
 * from when its own is unset.
 * @param[in] own The holder's own setting (negative: unset, follows).
 * @param[in] base The setting it follows (negative reads as 0).
 * @return @a base when @a own is negative, else @a own.
 */
extern int md_limit_resolve(int own, int base);

/** An order-free fingerprint of one account's metadata rows: how many rows
 * and the sum (mod 2^64) of a 64-bit hash of each.  Two servers holding the
 * same rows get the same fingerprint whatever order they walk them in, so a
 * pull can say "this is what I have" and be answered with nothing when that
 * is already everything.  @a unknown is set for a walk that was capped: a
 * partial sum says nothing, and such a fingerprint never equals another. */
struct md_fp {
  uint32_t rows;
  uint64_t sum;
  int unknown;
};

/** Buffer big enough for md_fp_format() of any fingerprint. */
#define MD_FP_BUFSIZE 32

/** Start @a fp empty (no rows, sum 0, known). */
extern void md_fp_init(struct md_fp *fp);

/** Add one row to @a fp.  The row hash is FNV-1a 64 over @a key, a 0 byte,
 * the stamp text (md_stamp_format), a 0 byte, one letter (`*` public, `P`
 * private, `D` a deletion marker), a 0 byte, then the value bytes (none for
 * a marker).  @a key is the key bytes the store keys the row by (folded). */
extern void md_fp_add(struct md_fp *fp, const char *key,
                      const struct md_version *v);

/** Mark @a fp unknown: the walk that fed it was capped. */
extern void md_fp_mark_unknown(struct md_fp *fp);

/** @return 1 if both are known and have the same row count and sum, else
 * 0 (so 0 whenever either is unknown). */
extern int md_fp_equal(const struct md_fp *a, const struct md_fp *b);

/** Format @a fp as "<rows>.<16 lowercase hex digits of sum>" into @a buf
 * (capacity @a len).  @return characters written, or -1 if @a buf is too
 * small, an argument is NULL, or @a fp is unknown (it has no wire text). */
extern int md_fp_format(char *buf, size_t len, const struct md_fp *fp);

/** Parse the text md_fp_format() writes: decimal rows (digits only, fits
 * uint32_t), '.', exactly 16 lowercase hex digits, nothing after.
 * @return 0 on success, -1 if malformed. */
extern int md_fp_parse(const char *text, struct md_fp *out);

/** At most this many accounts in one pull request of the fingerprinted
 * form (md_pull_parse_items()). */
#define MD_PULL_MAX_ACCOUNTS 8
/** Longest account name a pull request of the fingerprinted form carries. */
#define MD_PULL_ACCOUNT_MAX 15

/** One account asked for in an "MD ?" request. */
struct md_pull_item {
  const char *account;   /**< Into parv[4]. */
  struct md_fp fp;       /**< What the asker holds; meaningful when @a after is NULL. */
  const char *after;     /**< NULL, or the key to continue after (into parv[4]). */
};

/** Parse an MD PULL request's trailing parameters in the fingerprinted
 * form: parv[2] a decimal sequence number, parv[3] exactly "A" or "R" (the
 * pull scope), and parv[4] a comma-separated list of 1..@a max (at most
 * MD_PULL_MAX_ACCOUNTS) items, each "<account>=<fp>" (an md_fp_parse text)
 * or "<account>=+<key>" (a continuation: rows after <key>).  An account is
 * a name md_pull_account_wire_ok() accepts; an item without '=' is
 * malformed.  A continuation must be
 * the only item and needs scope "R"; its key runs to the end of parv[4]
 * (commas included) and must pass md_wire_key_valid.  The form of bare
 * names is md_pull_parse()'s.
 *
 * @a parv[4] is cut in place: the commas and the '=' of each item are
 * overwritten with NUL, and the items point into it.  @a seq and
 * @a scope are written only when the whole request parses.  On a
 * failure @a items and @a parv[4] may already have been written: both
 * are undefined after it, and the caller must ignore them.
 *
 * @param[in]  parc   Must be at least 5.
 * @param[out] seq    The parsed sequence number.
 * @param[out] scope  'A' or 'R'.
 * @param[out] items  Filled with the parsed items.
 * @param[in]  max    Capacity of @a items.
 * @return the number of items on success, or -1 if anything is malformed.
 */
extern int md_pull_parse_items(int parc, char *parv[], unsigned long *seq,
                               char *scope, struct md_pull_item items[],
                               int max);

/** The two forms of an "MD ?" request's account list (parv[4]). */
enum md_pull_form {
  MD_PULL_NAMES,   /**< bare account names: md_pull_parse() */
  MD_PULL_ITEMS    /**< "<acct>=<fp>" items or one "<acct>=+<key>":
                     *   md_pull_parse_items() */
};

/** Which form an "MD ?" request at scope @a scope with account list
 * @a list is in.  The first item is the bytes of @a list up to the first
 * ',' or the end:
 *  - no '=' in it: the form of bare names;
 *  - '=' in it and longer than 15 bytes: the fingerprinted form;
 *  - '=' in it, 15 bytes or shorter, @a scope exactly "R", '+' right after
 *    the first '=', everything after that "=+" to the end of @a list a key
 *    md_wire_key_valid() accepts, and before the '=' an account name
 *    md_pull_account_wire_ok() accepts: the fingerprinted form (a
 *    continuation);
 *  - anything else: the form of bare names, parsed by md_pull_parse() and
 *    answered as a server without the fingerprinted form answers it.
 *
 * Why this is sound: a fingerprint item is at least 20 bytes ("a=0." and
 * 16 hex digits), and md_pull_parse() takes no name over 15 bytes, so the
 * length rule never takes a request the names parser would have answered.
 * A continuation cannot be told from a name by its length, so a first item
 * of 15 bytes or fewer is the fingerprinted form only if
 * md_pull_parse_items() then takes the request (a bad sequence number is
 * refused by both parsers alike); any other goes to md_pull_parse() and
 * gets the answer of a server without the fingerprinted form.  That leaves
 * one request read otherwise than such a server reads it: a scope-R
 * request for a single account whose name looks like "x=+key" (15 bytes or
 * fewer, a valid key after "=+", an account name the items parser takes
 * before it) is read as a continuation for account "x".  It is answered
 * with x's rows after "key" (none without a store), "MD + <seq> x <last
 * key>" when more remain, and "MD ."; if x's CLEAR floor is in force, a
 * pull of x back follows.  A b51f53a8 asker takes x's rows as it
 * takes any, drops the "MD +" without a word (its nick form refuses the
 * key, a sequence number, which starts with a digit), and its pull ends
 * at the "MD ."; the account it named gets no rows.  X3 handles are valid
 * nicks and cannot have that shape.
 *
 * Each form's parser then holds the request to its form: md_pull_parse_items()
 * refuses a bare name among its items, and a fingerprint item among bare
 * names is over 15 bytes, which md_pull_parse() refuses.  A short item
 * holding '=' after the first is a name, as it always was.
 *
 * Nothing is written to @a list.
 * @param[in] scope parv[3] (NULL or empty: not "R").
 * @param[in] list parv[4], before either parser cuts it (NULL: the form of
 *   bare names).
 * @return MD_PULL_ITEMS or MD_PULL_NAMES.
 */
extern enum md_pull_form md_pull_form(const char *scope, const char *list);

/* ------------------------------------------------------------------ */
/* Rate-limited log lines                                              */
/* ------------------------------------------------------------------ */

/** One kind of log line limited to one line per interval (per link, in
 * the ircd), with a count of the ones held back.  Zeroed = nothing logged
 * yet. */
struct md_log_throttle {
  time_t last;           /**< when the last line was logged */
  unsigned int quiet;    /**< lines held back since then */
  unsigned char logged;  /**< a line has been logged */
};

/** Whether a line of @a th may be logged at @a now: the first one always,
 * then one each @a interval seconds (also when the clock went back past
 * the last line).  On 1, @a *held gets how many were held back since the
 * last line logged, and the count starts again; on 0 this one is counted.
 * @return 1 to log the line now, 0 to hold it back. */
extern int md_log_due(struct md_log_throttle *th, time_t now, time_t interval,
                      unsigned int *held);

/* ------------------------------------------------------------------ */
/* Account names in a pull request                                     */
/* ------------------------------------------------------------------ */

/** Whether @a name can be one account item of an "MD ?" request in the
 * fingerprinted form, as md_pull_parse_items() reads it: 1 to 15 bytes, no
 * '=' or ',' (the request's separators), no space, CR or LF (they end a P10
 * parameter or the line), and not starting with ':' (a parameter so
 * started is read as the line's last).  The parser refuses an item whose
 * name this refuses.
 * @return 1 if @a name can be carried, 0 if not (NULL included). */
extern int md_pull_account_wire_ok(const char *name);

#endif /* INCLUDED_metadata_lww_h */
