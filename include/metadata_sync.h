/*
 * IRC - Internet Relay Chat, include/metadata_sync.h
 *
 * Per-link state and wire emission for the W4 stamped account-metadata
 * sync protocol (MD =account / !sessid / ? / .).  See the W4 plan
 * (.claude/para/projects/2026-10-24-s2s-w4-account-state.md) for the
 * full wire reference.
 */
#ifndef INCLUDED_metadata_sync_h
#define INCLUDED_metadata_sync_h

#ifndef INCLUDED_metadata_lww_h
#include "metadata_lww.h"
#endif
#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"          /* ACCOUNTLEN */
#endif

struct Client;

/** One account queued in a link's EOB re-pull sweep (Task 10): its
 * folded name (the same casefold every store key and the attach-pull
 * dedup table use).  Every one is asked at scope 'A' (M2).
 */
struct MdSyncEobEntry {
  char account[ACCOUNTLEN + 1];
};

/** Per-link state for the stamped account-metadata sync protocol,
 * hung off cli_serv(link)->mdsync.  Task 3 only needed the
 * chunk-reassembly state for a `+`-continued "=account" row; Task 10
 * adds this link's EOB re-pull queue to the SAME struct -- kept a real
 * struct, not an opaque buffer, so that addition is a field, not a
 * redesign.
 */
/** Size of a link's pull-back ring (MdSyncLink.pullback). */
#define MDSYNC_PULLBACK_RING 64

/** Ship 2: the longest key a requester takes back from "MD +", NUL
 * included (the answerer's walk keeps its keys in a buffer this size, so
 * a key it names always fits). */
#define MDSYNC_CURSOR_LEN 160

/** Ship 2: the pages one turn of an account's paging asks of a link, the
 * first page (the answer to its fingerprint) included: 64 pages of
 * MDSYNC_PAGE_ROWS, 8192 rows.  A turn that spends it is deferred, not
 * ended: its paging goes on from the last key named at the account's next
 * turn (mdsync_on_pull_more()). */
#define MDSYNC_PAGE_BUDGET 64

/** Ship 2: size of a link's ring of pagings that began with an attach pull
 * or a pull back, sequence 0 (MdSyncLink.attach_ask). */
#define MDSYNC_ATTACH_RING 64

/** Ship 2: one account's paging from one link: where it stands and how
 * much of its turn it has spent. */
struct MdSyncCursor {
  char account[ACCOUNTLEN + 1];   /**< folded */
  char key[MDSYNC_CURSOR_LEN];    /**< the last key the link named in
                                   *   "MD +", "" before any: its next
                                   *   page is the rows after it */
  unsigned int pages;             /**< pages of this turn asked so far */
};

struct MdSyncLink {
  unsigned long id;       /**< never reused: the pull table's link key */
  struct md_chunk chunk;  /**< reassembly state for a `+`-continued row */
  /** The channel this link is bursting that lost on TS to ours (its
   * creation time with it, so a later channel at the same address is
   * never taken for it), or NULL: the channel rows that follow its BURST
   * lines are the loser's and are dropped (metadata_burst_lost()).  Set
   * and cleared by every BURST line from the link, cleared at its
   * END_OF_BURST. */
  struct Channel *burst_lost;
  time_t burst_lost_ts;
  time_t limit_notice_last;  /**< CurrentTime of the last SNO_NETWORK
                               *   over-limit notice sent for this link
                               *   (0 = none yet); Task 5, W4 plan 1.8. */
  time_t sessid_notice_last; /**< CurrentTime of the last SNO_NETWORK
                               *   notice for a "!sessid" row from this
                               *   link that named no one client here
                               *   (mdsync_session_miss_notice()). */
  time_t store_notice_last;  /**< CurrentTime of the last warning that
                               *   a row from this link was relayed and
                               *   not stored, the store failing
                               *   (mdsync_store_error_notice()). */
  unsigned long store_errors; /**< such rows since that warning */

  /** Task 10: this link's end-of-burst re-pull queue.  Built once by
   * mdsync_link_eob() (every attached account on the whole network,
   * at scope 'A'), drained in <=8-account (ship 2)
   * batches by mdsync_eob_send_next(), one batch in flight at a time.
   * NULL when no sweep is in progress (also its state right after
   * mdsync_link_free() -- the queue dies with the link).  Kept until the
   * sweep is complete or the link goes, however long a sweep waits on a
   * link that has answered nothing: at most 4096 entries. */
  struct MdSyncEobEntry *eob_queue;
  unsigned int eob_queue_count;    /**< total entries in eob_queue */
  unsigned int eob_queue_next;     /**< index of the next entry to send */
  unsigned long eob_seq_next;      /**< next sequence number to hand out,
                                      *   incremented before use; never 0
                                      *   (0 means "unqueued", mdsync_on_attach) */
  unsigned long eob_outstanding_seq; /**< the one in-flight request's
                                        *   sequence number, 0 = none */
  unsigned int eob_requests_sent;  /**< "MD ?" batches sent so far this
                                      *   sweep, for the completion log line */
  unsigned int eob_unanswered;     /**< of those, passed over:
                                      *   unanswered at their deadline
                                      *   (a late answer may still come;
                                      *   the first of a sweep that
                                      *   waited is passed over later
                                      *   than its deadline) */
  int eob_heard;                   /**< the link has sent some "MD ."
                                      *   (any sequence number, late,
                                      *   stale or 0): it serves pulls,
                                      *   so its first request is passed
                                      *   over like any other.  Kept for
                                      *   the life of the link. */
  int eob_waiting;                 /**< this sweep's first request is
                                      *   past its deadline and the link
                                      *   has sent no "MD ." at all: the
                                      *   sweep waits for one, and that
                                      *   has been said (log, opers) --
                                      *   set once per sweep, cleared
                                      *   when it goes on (said the
                                      *   same way, once) */
  time_t eob_deadline;             /**< when the outstanding one is
                                      *   passed over if the link has
                                      *   been heard from, or its sweep
                                      *   starts to wait if not (M6); it
                                      *   stays as it was through a
                                      *   wait.  0 = no sweep */

  /** Ship 2: the accounts the sweep's batch in flight asked with their
   * fingerprints (folded; "" once its "MD +" was taken), so a "more
   * remains" mark is taken only for one of them, once. */
  char eob_asked[MD_PULL_MAX_ACCOUNTS][ACCOUNTLEN + 1];
  /** Ship 2: the request in flight is a continuation, eob_cont: its
   * answer's mark is taken only for that account, only past its key, and
   * once (cleared when taken). */
  int eob_asked_cont;
  struct MdSyncCursor eob_cont;
  /** Ship 2: the pagings the last answer opened or moved on, asked one at
   * a time, first in first out, each under the sweep's next sequence
   * number and before its next batch: one request stays in flight however
   * many accounts page.  A batch opens at most MD_PULL_MAX_ACCOUNTS and a
   * continuation, taken from the front, puts back at most one. */
  struct MdSyncCursor eob_more[MD_PULL_MAX_ACCOUNTS];
  unsigned int eob_more_count;
  /** Ship 2: pagings that spent their turn's MDSYNC_PAGE_BUDGET; each
   * goes on from its key, with a new turn, once the queue has drained.
   * Grown on demand, at most one entry per account of the sweep at a
   * time; freed with the sweep. */
  struct MdSyncCursor *eob_deferred;
  unsigned int eob_deferred_count;  /**< entries in eob_deferred */
  unsigned int eob_deferred_next;   /**< the next one to take up */
  unsigned int eob_deferred_cap;    /**< entries allocated */
  unsigned int eob_pages_asked;     /**< continuations sent this sweep,
                                       *   for the completion log line */
  unsigned int eob_deferrals;       /**< turns deferred this sweep, ditto */

  /** Ship 2: the pagings from this link that began with a sequence-0 ask
   * (an attach pull, a pull back).  A sequence-0 answer carries no
   * request identity, so its "more remains" mark is taken for an account
   * only while an entry here says it was asked within
   * MDSYNC_PULL_DEADLINE, only past the entry's key, and not once its
   * turn is deferred.  A deferred entry keeps its key: the account's
   * next sequence-0 ask of this link goes on from there instead of asking
   * with a fingerprint.  A ring; account[0] == '\0' marks a free slot. */
  struct {
    struct MdSyncCursor c;
    time_t at;                      /**< when it was last asked */
    int deferred;                   /**< its turn's budget is spent */
  } attach_ask[MDSYNC_ATTACH_RING];
  unsigned int attach_ask_next;     /**< the ring's next slot to reuse */

  /** Ship 2: a "more remains" mark from this link that was dropped (not
   * asked, did not move on, malformed): logged at most once per
   * MDSYNC_NOTICE_INTERVAL, with a count of the ones held back. */
  struct md_log_throttle more_drop_log;

  /** A pull request from this link refused as malformed: logged at most
   * once per MDSYNC_NOTICE_INTERVAL (md_log_due()), with a count of the
   * ones held back (mdsync_refused_pull_notice()). */
  struct md_log_throttle refused_log;

  /** Review b4: the accounts this server pulled back from this link after
   * answering its pull of an account we hold a CLEAR floor for, with when
   * -- one pull back per account per link per MDSYNC_PULL_INTERVAL, so two
   * servers that both hold floors stop after one pull each way.  A ring;
   * the casefolded account name ("" = free).  Its own, not the attach
   * pull's table (M7 fix round): a pull made before the floor was raised,
   * or one queued for an end-of-burst batch not sent yet, brought or
   * brings nothing for the floor to convert. */
  struct {
    char account[ACCOUNTLEN + 1];
    time_t at;
  } pullback[MDSYNC_PULLBACK_RING];
  unsigned int pullback_next;      /**< the ring's next slot to reuse */

  /** The two log lines about an answer to this link's pull that left
   * read markers out (mdsync_marker_log()): each is written at most once
   * per MDSYNC_LIMIT_NOTICE_INTERVAL_S, whichever account the answer is
   * for.  Every attach and every sweep asks for markers, so an account
   * holding more than an answer carries is answered so at each of its
   * logins, by every server, for every link.  CurrentTime of the last
   * line of the kind (0 = none yet), and the answers of the kind not
   * logged since: the next line carries that count. */
  time_t marker_cut_logged;        /**< "not every read marker was sent" */
  unsigned long marker_cut_held;
  time_t marker_stop_logged;       /**< "walk stopped at its bound" */
  unsigned long marker_stop_held;
};

/** Return this link's chunk-reassembly state, lazily allocating
 * cli_serv(link)->mdsync on first use.
 * @param[in] link The directly-connected server whose line is being fed.
 * @return The link's struct md_chunk, or NULL if @a link has no Server
 *         block (cli_serv(link) is NULL) or allocation failed.
 */
extern struct md_chunk *mdsync_link_chunk(struct Client *link);

/** Free a link's struct MdSyncLink (and anything it holds), called as
 * the server's Client is torn down.  Safe to call on a server with no
 * struct MdSyncLink allocated (no-op).
 * @param[in] server The server Client being freed.
 */
extern void mdsync_link_free(struct Client *server);

/** Emit a stamped account-metadata row (MD =account form).  Splits a
 * live value into <=300-byte `+`-continued pieces; a tombstone is a
 * single line with flags token "D" and no value.
 * @param[in] src Client to attribute the emission to (the P10 prefix).
 * @param[in] one If non-NULL, send only to this one link -- nothing at
 *            all when it is not IRCv3-aware.
 * @param[in] butone If @a one is NULL, send to every IRCv3-aware server
 *            except this one (NULL sends to all of them).
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] v Version to emit (stamp, tombstone/vis/value).
 */
extern void metadata_emit_versioned(struct Client *src, struct Client *one,
                                    struct Client *butone,
                                    const char *account, const char *key,
                                    const struct md_version *v);

/** As metadata_emit_versioned(), for channel @a chname's row: the form
 * "MD %<channel> <stamp> <key> <flags> [:piece]" (metadata audit
 * 2026-11-23 item 1). */
/** A BURST line from @a link for @a chptr: @a lost is non-zero when the
 * channel lost on TS to ours (its incoming creation time newer), and the
 * link's channel rows for it that follow are dropped until its next BURST
 * line or its END_OF_BURST (owner, 2026-11-24: a TS-losing channel keeps
 * no metadata).  @a chptr NULL clears the mark. */
extern void metadata_burst_mark(struct Client *link, struct Channel *chptr,
                                int lost);

/** Whether a channel row from @a link for @a chptr belongs to that link's
 * burst of a channel that lost on TS (metadata_burst_mark()). */
extern int metadata_burst_lost(struct Client *link, struct Channel *chptr);

extern void metadata_emit_channel_versioned(struct Client *src,
                                            struct Client *one,
                                            struct Client *butone,
                                            const char *chname,
                                            const char *key,
                                            const struct md_version *v);

/** Write one account-store row as this server's own event: mint a stamp,
 * store the row (or its tombstone), apply it to every client logged
 * into @a account (local or remote, metadata_account_apply_memory:
 * memory, mode-sync flags, subscriber notifications), and send it as a
 * stamped "MD =account" row to every IRCv3-aware server.  When the
 * store refuses the write nothing is applied or sent.  With no store
 * configured, memory and peers still get it.
 * @param[in] src Client to attribute the emission to (&me, or the user
 *            that asked).
 * @param[in] account Account name (non-empty).
 * @param[in] key Metadata key (a draft/persistence/... key of any length
 *            up to 127 bytes; memory skips one of METADATA_KEY_LEN or
 *            longer).
 * @param[in] value New value, or NULL to delete (tombstone).
 * @param[in] vis METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return 0 on success, -1 when nothing was applied.
 */
extern int metadata_account_write(struct Client *src, const char *account,
                                  const char *key, const char *value, int vis);

/** Fold a peer's row stamp @a st, once the row is taken, into this
 * server's HLC (as metadata_account_merge does), so a write made here
 * after it gets a later stamp. */
extern void metadata_stamp_seen(const struct md_stamp *st);

/** With no store, the account's keys as memory holds them: the most
 * counted keys (metadata_count_client) any client of @a account here
 * holds, and in *@a held whether any holds @a key.  The storeless receive
 * ceiling (M8). */
extern int metadata_account_memory_keys(const char *account, const char *key,
                                        int *held);

/** With no store, the last row of @a account's @a key this server took
 * or wrote (the account and the key folded, as the store folds them): does
 * @a v replace it, by md_lww_take's rule?  Then it is noted as that row
 * and 1 is returned; 0 for a row that does not (a peer's stale row, from
 * a side that missed a later write, is dropped as a merge drops it).  An
 * equal stamp is settled by the tie rules, on the noted row's first
 * bytes (m_metadata.c).  A key with nothing noted takes any row.  A
 * delete is noted as any row is: it beats an older row of the key.  The
 * table is bounded (m_metadata.c): an account past its bound, or the
 * account holding the most when the table is full, loses its
 * oldest-stamped key. */
extern int metadata_memory_stamp_take(const char *account, const char *key,
                                      const struct md_version *v);

/** No store: the stamp the table notes for @a account's @a key
 * (metadata_memory_stamp_take), the account and the key folded as there.
 * A local write of the key is stamped past it (metadata_account_write),
 * as a store's row is: a row taken from a peer whose clock runs ahead of
 * ours is noted ahead of our clock.
 * @return 1 with @a *st set; 0 when nothing is noted for the key. */
extern int metadata_memory_stamp_noted(const char *account, const char *key,
                                       struct md_stamp *st);

/** The entry of @a key that a delete for @a account would remove: the
 * stored row when there is a store, else the memory of a client of the
 * account here.  A delete line carries no visibility of its own: it is
 * told as the entry it removes was visible, and to nobody when there was
 * none (the visibility rule, 2026-11-30).
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] vis The entry's visibility, when there is one.
 * @return 1 when there is a live entry, 0 when there is none.
 */
extern int metadata_account_live_vis(const char *account, const char *key,
                                     int *vis);

/** With no store, the account's live entry of @a key as memory holds it:
 * the first client of @a account here holding it.  @a out's value points
 * into that entry; its stamp is zero (memory keeps none).
 * @return 1 when one is held, 0 when none is. */
extern int metadata_account_memory_row(const char *account, const char *key,
                                       struct md_version *out);

/** With no store, does row @a in of @a account's @a key leave memory as
 * it is?  Judged client by client, by md_row_unchanged(): what each
 * client of the account here holds of the key stands for the stored row,
 * and a client that holds nothing of it for no row.  The clients of one
 * account can differ without a store (a login empties a client and
 * nothing refills it; one introduced later starts empty), so one client
 * holding the value says nothing of the next.  With no client of the
 * account here there is no row: a live row changes that, a delete does
 * not.
 *
 * A mode-synced key's entry on a remote copy is passed over: its server's
 * M line wrote it, before the row (set_user_mode() sends the M line
 * first) and whatever the row says (metadata_account_apply_memory_ex()
 * never writes it), so it cannot say what the row was.
 * @return 1 when the row changes no client's entry (a merge's 2: told to
 * nobody), 0 when it changes any (a merge's 1). */
extern int metadata_account_memory_unchanged(const char *account,
                                             const char *key,
                                             const struct md_version *in);

/** Whether a user's metadata goes to other servers by its session id
 * ("MD !<sessid>"): it has no account, it has a session id, and
 * P10_MESSAGE_TAGS is on -- the only way every peer holds the same
 * session id for it (its N's ,S compact tag).  Otherwise, with no
 * account, the nick form.
 * @param[in] target The user.
 * @return Nonzero when "!sessid" addresses @a target.
 */
extern int metadata_session_addressable(struct Client *target);

/** Write one key of a user's metadata, addressed the W4 way: by account
 * (metadata_account_write) when @a target is logged in; otherwise
 * @a target's own memory, its subscribers, and "MD !<sessid>" to every
 * IRCv3-aware server -- or, with P10_MESSAGE_TAGS off (no session id
 * crosses then), the nick form, which receivers accept only from the
 * target's own server, the target, an alias of it or an oper.
 * @param[in] src Client to attribute the emission to.
 * @param[in] target The user whose metadata changes.
 * @param[in] key Metadata key.
 * @param[in] value New value, or NULL to delete.
 * A client of ours still registering writes its own memory and a note
 * of the write only (metadata_prereg_record()), whatever account it
 * carries: what becomes of it is decided when registration ends.
 * @param[in] vis METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return 0 on success, -1 when nothing was applied, -2 when a
 *   registering client's write is over the bound on what it may make us
 *   keep (metadata_prereg_record(); refused: LIMIT_REACHED).
 */
extern int metadata_client_write(struct Client *src, struct Client *target,
                                 const char *key, const char *value, int vis);

/** Send a CLEAR's floor (M4): "=<acct> <stamp> $cleared D" for an account,
 * "%<#chan> <stamp> $cleared D :<creation TS>" for a channel (only while
 * it exists here), to @a one alone or (NULL)
 * to every IRCv3-aware link.  Only with METADATA_SEND_CLEAR_FLOOR: a
 * release that receives it comes first, as an older receiver drops the
 * row (md_wire_key_valid() refuses '$') without relaying it.  Never one
 * past its life here (metadata_floor_alive()).
 * @param[in] sigil '=' for an account, '%' for a channel.
 */
extern void mdsync_floor_send(struct Client *one, char sigil,
                              const char *target, const struct md_stamp *st);

/** A CLEAR floor row from @a cptr, attributed to @a sptr (M4): one past
 * its life here (metadata_floor_alive()) is dropped, and a channel's
 * (@a ts, its creation TS) when the channel here has another TS, for it
 * belongs to another incarnation; otherwise raise this server's floor
 * for @a target to @a st, fold @a st into this server's clock
 * (metadata_clock_adopt(), so a write made here after it is stamped past
 * it), and relay it to every other IRCv3-aware link when it raised (or
 * when this server keeps no floor for it: no store, no such channel, the
 * store refused it), whatever METADATA_SEND_CLEAR_FLOOR says; then, only
 * when it was raised and kept here, sweep the rows it converts
 * (mdsync_floor_sweep()).  A floor already there or higher stops here.
 * @return 1 relayed, 0 stopped here.
 */
extern int mdsync_floor_receive(struct Client *cptr, struct Client *sptr,
                                char sigil, const char *target,
                                const struct md_stamp *st, time_t ts);

/** A floor raised from the wire (M4): the rows of @a target this server
 * already holds that it converts (live clearable keys written before the
 * CLEAR, md_floor_converts()) become tombstones at it, as such a row
 * arriving later would; this server's clients are told, and each
 * tombstone is sent to every IRCv3-aware link, the one the floor came
 * from included: a server on either side that held no version of the
 * key, or a write inside the margin, then agrees with this one without
 * waiting for a pull (one that held nothing would otherwise take a stale
 * row inside the margin later, with nothing to lose to).  An equal
 * tombstone stops where it is already held, so this does not cascade.
 * @param[in] sigil '=' for an account, '%' for a channel.
 */
extern void mdsync_floor_sweep(char sigil, const char *target);

/** Answer a hop-local "MD ?" pull request from @a link: for each of the
 * @a n account names in @a accounts, send every stored version (live row
 * or tombstone, up to 128) via metadata_emit_versioned(&me, link, NULL,
 * ...); when @a scope is 'A', also send that account's read markers as
 * "MR account target ts" (the channel's canonical spelling when the
 * target names a live channel), oldest first: at most 256, the newest by
 * timestamp among the first 8192 rows of a walk in target-name order.
 * So a marker on a target that sorts after those rows is not sent,
 * however new it is, and of more than 256 read the older are not sent.
 * @a link is not told of either: the answer ends the same, and this
 * server's log says what was left out (at most one line of each kind
 * per link per 600 s).
 * Finishes with "MD . seq" regardless of scope or whether anything else
 * was sent. A no-op when @a link is not IRCv3-aware.
 * @param[in] link The server that asked (every line goes only to it).
 * @param[in] seq The request's sequence number, echoed back in "MD .".
 * @param[in] scope 'A' (rows + markers) or 'R' (rows only).
 * @param[in] accounts Account names to answer for.
 * @param[in] n Number of entries in @a accounts.
 */
extern void mdsync_answer_pull(struct Client *link, unsigned long seq,
                               char scope, char *accounts[], int n);

/** Most rows (live rows and deletion markers) one page of a pull answer
 * in the fingerprinted form sends for one account. */
#define MDSYNC_PAGE_ROWS 128

/** Answer a hop-local "MD ?" pull request in the fingerprinted form from
 * @a link, item by item (ship 1 answers it beside the form of bare names,
 * mdsync_answer_pull()).  A
 * fingerprint item: when this server's fingerprint of the account
 * (metadata_account_fingerprint()) equals the asker's, no rows; otherwise
 * the account's first page.  A continuation item: the page after its key.
 * A page is up to MDSYNC_PAGE_ROWS replicable rows in store key order, each
 * sent via metadata_emit_versioned(&me, link, NULL, ...); a page that did
 * not reach the end is followed by "MD + seq account last-key-sent".  When
 * @a scope is 'A', a fingerprint item is followed by up to 256 of the
 * account's newest-by-timestamp read markers as "MR account target ts"
 * (the channel's canonical spelling when the target names a live channel).
 * Finishes with "MD . seq" whatever else was sent; then pulls back, rows
 * only and with a fingerprint (ship 2), each account whose CLEAR floor is in
 * force.  A no-op when @a link is not IRCv3-aware.
 * @param[in] link The server that asked (every line goes only to it).
 * @param[in] seq The request's sequence number, echoed back in "MD +" and
 *            "MD .".
 * @param[in] scope 'A' (rows + markers) or 'R' (rows only).
 * @param[in] items The request's items (md_pull_parse_items()).
 * @param[in] n Number of entries in @a items.
 */
extern void mdsync_answer_pull_items(struct Client *link, unsigned long seq,
                                     char scope,
                                     const struct md_pull_item items[],
                                     int n);

/** Log a pull request from @a link refused as malformed (the parser of
 * the form md_pull_form() chose refused it; it gets no answer): at L_WARNING,
 * once per link per 30 s, with a count of the refusals not logged since.
 * @param[in] link The direct link the request came on.
 */
extern void mdsync_refused_pull_notice(struct Client *link);

/** Notice an MD write that exceeded this server's METADATA limits for a
 * peer's row (m_metadata.c metadata_check_received(): a UTF-8 value that
 * fits our buffer, and a key count under the target holder's ceiling,
 * metadata_key_ceiling()) on receipt
 * from a server link -- relayed unapplied rather than enforced
 * sender-side (W4 plan 1.8: "every form" of the MD wire table obeys
 * this same rule).  Always logs L_WARNING; throttles the oper-visible
 * SNO_NETWORK notice to once per @a link per
 * MDSYNC_LIMIT_NOTICE_INTERVAL_S (600) seconds, via state hung off the
 * same per-link struct mdsync_link_chunk() lazily allocates.
 * @param[in] link The server link the offending MD line arrived on
 *            (the direct connection, i.e. cptr at the call site).
 * @param[in] target The MD target token as it appeared on the wire
 *            (a nick, #channel, *account, !sessid or =account).
 * @param[in] key The metadata key.
 * @param[in] why The reason, formatted with the live figures by the
 *            caller (m_metadata.c metadata_limit_why()): "value is not
 *            UTF-8", "value over <n> bytes", or "key count at the ceiling
 *            <n> (4 x <setting> <cap>, never under 80)", the setting being
 *            the target holder's METADATA_MAX_KEYS, _CHANNEL or _UNAUTH.
 */
/** Log a "!sessid" row from @a link that this server could not apply:
 * the id names @a qualified clients with no account here (out of @a
 * total with that id), where exactly one is needed.  The usual cause is
 * a session id this server never learned -- P10_MESSAGE_TAGS FALSE on a
 * server between the client and here, or changed at runtime without a
 * relink -- so opers on SNO_NETWORK are told too, at most once per link
 * per 600 s.  The ircd log gets every hit.
 */
extern void mdsync_session_miss_notice(struct Client *link,
                                       struct Client *sptr,
                                       const char *target, const char *key,
                                       size_t total, size_t qualified);
extern void mdsync_limit_notice(struct Client *link, const char *target,
                                const char *key, const char *why);
/** A row from @a link that this server's store failed to take (the
 * merge's -1: a clock read or a write failed) is relayed unchanged, not
 * applied here: the servers behind this one judge it by their own
 * stores.  (A row older than the account's CLEAR floor goes on as the
 * delete it is taken as, to every link.)  Logged and told to opers on
 * SNO_NETWORK at most once per link per MDSYNC_LIMIT_NOTICE_INTERVAL_S,
 * with the count since the last warning, so a failing store is seen
 * without flooding the log it may share a disk with. */
extern void mdsync_store_error_notice(struct Client *link, const char *target,
                                      const char *key);

/** Pull an account's rows and read markers from every other direct
 * fork peer, called at the end of
 * metadata_load_account() -- i.e. at every point an account attaches to
 * a client, local or remote (register_user, SVSMODE/server MODE +r,
 * post-reg REGISTER, S2S ACCOUNT R/M/legacy-AC, the pre-reg LOC reply,
 * SASL reauth, and bouncer ghost restore at startup).
 *
 * A no-op when storage is unavailable.  Scope is 'A' (rows + markers),
 * for a remote @a cptr too (M2): this server stores the markers and
 * relays them on, and in a chain that is the only way a split-era marker
 * on the far side reaches the account's own server.  Skips a
 * remote @a cptr still mid-burst from this server's point of view
 * (Task 10's EOB queue re-pulls it once the burst ends instead).
 * Otherwise sends "MD ? 0 A <account>=<fingerprint>" (ship 2; seq 0:
 * unqueued, Task 10's EOB queue numbers its own requests), or, when the
 * account's last paging from that link spent its turn,
 * "MD ? 0 R <account>=+<key>" to go on from where it stopped
 * (mdsync_on_pull_more()), to every directly-connected
 * IRCv3-aware server link not itself mid-burst, except a link that
 * account was already pulled from within MDSYNC_PULL_INTERVAL (every
 * pull the window records asked 'A').  The window is per link: one split
 * off at the last pull is asked again once it is back.  Replies come back
 * through the existing "=account" row receiver and ms_markread.
 * @param[in] cptr The client that just attached @a account.
 * @param[in] account Account name.
 */
extern void mdsync_on_attach(struct Client *cptr, const char *account);

/** Re-pull every attached account from @a link at the end of its
 * burst to us (ms_end_of_burst's MyConnect(sptr) branch): a relink can
 * follow a split during which THIS link, not the account's own side,
 * missed writes, so every account attached anywhere on the network is
 * asked of it, not just the ones it introduced.  Walks GlobalClientList
 * for IsUser && IsAccount clients, dedupes by folded account name, and
 * asks each at scope 'A' (rows + markers, as mdsync_on_attach).
 * Queues every one of them regardless of mdsync_on_attach's 60s window
 * (another peer's pull may have already satisfied it; this relinking
 * link still needs asking), the accounts with a client here first,
 * and notes each pulled from @a link as its batch goes, so an attach
 * pull while that batch is out does not ask it again (one still queued
 * is asked by the attach: the sweep has not asked it yet).
 * Sends the first batch itself, up to MD_PULL_MAX_ACCOUNTS (8) accounts
 * with their fingerprints, "MD ? <seq> A <acct>=<fp>,..." (ship 2);
 * mdsync_on_pull_end sends the rest, one request in flight at a time,
 * the pages an answer opened (mdsync_on_pull_more()) before the next
 * batch and the deferred ones after the last.  A
 * no-op when @a link is not IRCv3-aware, storage is unavailable, or no
 * account is attached anywhere.  A request unanswered past
 * MDSYNC_PULL_DEADLINE is passed over once the link has sent any
 * "MD .", and is not asked again by the sweep.  A link that has sent
 * none is sent nothing after its first request: its sweep waits, said
 * once in the log and to opers (SNO_NETWORK), and goes on from where it
 * stood when an "MD ." comes from the link, however late, said once the
 * same way (M6, metadata_sync.c).  No wait ends a sweep: the queue is
 * freed when it has drained, or with the link (mdsync_link_free).
 * @param[in] link The directly-connected server that just finished its
 *            burst to us.
 */
extern void mdsync_link_eob(struct Client *link);

/** At the end of burst of @a sptr, a direct link or a relayed one (M9):
 * tell opers of every server it brings (itself and those behind it) that
 * reaches this one only through a stock server, one without the 'v'
 * flag.  A stock server relays a SERVER line without the flags it does
 * not know, so a fork server behind one cannot be told from a stock one,
 * and gets nothing that goes only to IRCv3-aware links from this side:
 * metadata, read markers, presence, history store ads.  Each server is
 * told once per link of its own: when its name is new since boot, and
 * once more each time it comes with another link time, so a server
 * converted in place is told again, and so is one that only relinked;
 * the servers behind a hub that links again are not (up to
 * MDSYNC_LEGACY_TOLD_MAX remembered names, one entry per name).
 * One SNO_NETWORK notice naming the first few, with the stock server
 * nearest this one on each path, and log lines naming every one;
 * services are left out.  Nothing when none is new.
 */
extern void mdsync_legacy_path_notice(struct Client *sptr);

/** Handle "MD . <seq>" from @a link: if @a seq matches @a link's one
 * outstanding EOB re-pull request (mdsync_link_eob /
 * mdsync_on_pull_end's own previous call), clear it and send the
 * queue's next batch, if any remain, logging the L_INFO completion
 * line once the queue is empty.  A @a seq that does not match the
 * outstanding one (including when @a link has no queue at all, e.g.
 * it never ran Task 9/10 or has nothing to ask) is a stray or stale
 * reply and is ignored, logged at L_DEBUG only -- never a sign of a
 * real desync, since this link's own queue is unaffected either way.
 * Any "MD ." from a link that has state, matching or not, marks it as
 * one that serves pulls (eob_heard), so its sweep passes an unanswered
 * first request over rather than waiting on it (M6); a sweep already
 * waiting goes on, which is said once as the wait was: one L_WARNING
 * and one SNO_NETWORK notice, with the seconds the link took.
 * @param[in] link The link whose pull-end this is.
 * @param[in] seq The sequence number it echoed back.
 */
extern void mdsync_on_pull_end(struct Client *link, unsigned long seq);

/** Handle "MD + <seq> <account> <key>" from @a link (ship 2): its answer
 * to this server's fingerprinted ask held more rows of @a account than one
 * page, and the rows after @a key remain.  Taken only when it answers an
 * ask of this server's own and moves on, else dropped (logged at most
 * once per link per 30 s, with a count): for a sweep's request (@a seq
 * not 0), only the request in flight, only for an account that request
 * asked, once, and for a continuation only past the key it asked from;
 * for sequence 0 (an attach pull, a pull back), only for an account asked
 * of @a link within MDSYNC_PULL_DEADLINE (MdSyncLink.attach_ask), only
 * past the key it last asked from.  A key, or an account, the request
 * forms could not carry back is dropped too.  A taken mark asks for the
 * next page, "MD ? <seq> R <account>=+<key>": at once for sequence 0;
 * for the sweep through its queue (MdSyncLink.eob_more), each under its
 * own sequence number, before its next batch.  A paging's turn is
 * MDSYNC_PAGE_BUDGET pages; one that spends it is deferred, not ended:
 * the sweep goes on from its key once every other account had its first
 * turn, and a sequence-0 paging at the account's next sequence-0 ask of
 * @a link.
 * @param[in] link The direct link the mark came on.
 * @param[in] seq The sequence number of the request it answers.
 * @param[in] account The account with rows remaining.
 * @param[in] key The last key the page sent.
 */
extern void mdsync_on_pull_more(struct Client *link, unsigned long seq,
                                const char *account, const char *key);

/** Seconds an end-of-burst re-pull request may go unanswered (M6)
 * before it is passed over, or -- the first request to a link that has
 * answered nothing -- before its sweep starts to wait: no shorter than
 * the pull window (MDSYNC_PULL_INTERVAL, 60), so a sweep's accounts are
 * out of it by then.  The only duration the sweep has: a waiting sweep
 * has none. */
#define MDSYNC_PULL_DEADLINE 60

#endif /* INCLUDED_metadata_sync_h */
