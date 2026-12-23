/*
 * IRC - Internet Relay Chat, include/history.h
 * Copyright (C) 2024 Nefarious Development Team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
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
 * @brief Message history storage declarations (LMDB backend).
 *
 * Implements IRCv3 draft/chathistory extension storage using LMDB for
 * fast, zero-copy reads with minimal memory footprint.
 *
 * Specification: https://ircv3.net/specs/extensions/chathistory
 * Capability: draft/chathistory
 */
#ifndef INCLUDED_history_h
#define INCLUDED_history_h

#include "ircd_defs.h"
#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct HistoryMessage;

/** Query-time row filter (presence-aware paging, 2026-09-02).
 *
 * Handed to history_query_*(); NULL means an unfiltered walk.  The walk
 * calls @a fn for every row it builds; rows the hook rejects are freed
 * and do NOT count toward the limit, so a page is @a limit VISIBLE rows
 * and "fewer than limit" means the walk was exhausted (unless
 * @a truncated is set).  The hook may name the nearest time in the walk
 * direction at which rows can become visible again; the walk then seeks
 * there instead of stepping through an invisible run. */
struct HistoryRowFilter {
  /** Return 1 to keep @a msg; 0 to skip it (optionally setting
   * *@a skip_to, epoch milliseconds, to seek to); -1 to skip it and stop the
   * walk because nothing further is visible in this direction. */
  int (*fn)(const struct HistoryMessage *msg, int reverse, void *ctx,
            int64_t *skip_to);
  void *ctx;
  /** Bit per HistoryMessageType the requester can receive; 0 = every
   * type.  Rows of other types are skipped INSIDE the walk (like hook
   * rejects, uncounted) instead of at send time, so a run of JOIN/PART
   * rows longer than the limit can no longer hand a client without
   * draft/event-playback an empty page while messages sit behind it
   * (2026-09-06). */
  unsigned int type_mask;
  /** Optional per-row veto applied after the type mask: return 1 to skip
   * the row (uncounted, no seek).  For content-level rejects such as
   * typing-only TAGMSG rows that should never consume a page slot. */
  int (*veto)(const struct HistoryMessage *msg, void *veto_ctx);
  void *veto_ctx;
  int scan_max;    /**< raw rows examined before giving up; 0 = default */
  int scanned;     /**< out: raw rows examined (kept + skipped) */
  int truncated;   /**< out: scan_max hit -- page may be incomplete */
  /** A walk that runs later than it was asked for (a store job on a
   * thread pool worker, store_job.h) reads the store as it was when it
   * was asked: its caller opens a view (history_view_open) on the main
   * thread and sets it here, and the walk reads the message rows and
   * their multiline content through it.  NULL: the walk takes its own
   * snapshot, as every walk on the main thread does. */
  struct HistoryView *view;
  /** Such a walk cannot read the channel table either: its caller reads
   * the target's live incarnation (history_live_incarnation) on the main
   * thread and sets it here with @a live_inc_set.  Unset (0), the walk
   * reads it itself. */
  int live_inc_set;
  time_t live_inc;  /**< the live incarnation, when @a live_inc_set */
};

/** Default raw-row scan cap for a filtered walk.  Boundary seeks keep
 * real walks far below this; it is the safety net against a hook that
 * never names a boundary. */
#define HISTORY_FILTER_SCAN_MAX 20000

struct Channel;
struct Client;

/** Maximum size of a message ID */
#define HISTORY_MSGID_LEN 64

/** Maximum size of a timestamp string (Unix timestamp with milliseconds) */
#define HISTORY_TIMESTAMP_LEN 20

/** Maximum size of sender string (nick!user@host) */
#define HISTORY_SENDER_LEN (NICKLEN + USERLEN + HOSTLEN + 3)

/** Maximum size of message content in HistoryMessage struct.
 * Matches default FEAT_MULTILINE_MAX_BYTES; content exceeding this
 * is truncated on deserialization (not dropped).
 */
#define HISTORY_CONTENT_LEN 4096

/** Stack buffer size for serialized history values.
 * Used as fast-path for common single-line messages.
 * Larger content (multiline) uses dynamic allocation.
 */
#define HISTORY_VALUE_BUFSIZE 1024

/** Message types for history storage */
enum HistoryMessageType {
  HISTORY_PRIVMSG = 0,
  HISTORY_NOTICE  = 1,
  HISTORY_JOIN    = 2,
  HISTORY_PART    = 3,
  HISTORY_QUIT    = 4,
  HISTORY_KICK    = 5,
  HISTORY_MODE    = 6,
  HISTORY_TOPIC   = 7,
  HISTORY_TAGMSG  = 8,
  HISTORY_GAP     = 9,  /**< Message not stored (sender opted out via +Y/+y) */
  HISTORY_NICK    = 10, /**< Nick change event */
  HISTORY_REDACT  = 11, /**< Message redaction event */
  HISTORY_MULTILINE = 12 /**< Multiline placeholder: real content lives in
                          *   the ml_content store keyed by msgid.  The
                          *   record type (not in-band content bytes) is
                          *   what marks a record as multiline, so client
                          *   message bytes can never forge one. */
  ,HISTORY_TYPE_COUNT       /**< one past the last type (for masks) */
};

/** Is @a type a row type this server knows?  A row's type can come from
 * another server (CH R / B) or from stored data: it is checked where a
 * row comes in (hm_leg_add(), add_fed_child(), the record decoder) and
 * before it is ever used as a shift count or an index. */
static inline int history_type_valid(int type)
{
  return (unsigned int)type < (unsigned int)HISTORY_TYPE_COUNT;
}

/** The letter a row type goes by in a write-forward (CH W / CH WB): the
 * one table for the sender (forward_history_write) and for both receiving
 * forms (process_write_forward; the CH WB reassembly).
 * @return The letter, or 0 for a type the write-forward does not carry. */
static inline char history_wf_type_char(int type)
{
  switch (type) {
    case HISTORY_PRIVMSG: return 'P';
    case HISTORY_NOTICE:  return 'N';
    case HISTORY_JOIN:    return 'J';
    case HISTORY_PART:    return 'L';
    case HISTORY_QUIT:    return 'Q';
    case HISTORY_KICK:    return 'I';
    case HISTORY_MODE:    return 'M';
    case HISTORY_TOPIC:   return 'O';
    case HISTORY_TAGMSG:  return 'T';
    case HISTORY_NICK:    return 'K';
    case HISTORY_REDACT:  return 'R';
    case HISTORY_GAP:     return 'G';
    default:              return 0;
  }
}

/** The row type a write-forward's type letter names (history_wf_type_char).
 * @return The type, or -1 for a letter this build does not know: the line
 *   is dropped, whichever form it came in. */
static inline int history_wf_type_from_char(char c)
{
  static const int types[] = {
    HISTORY_PRIVMSG, HISTORY_NOTICE, HISTORY_JOIN, HISTORY_PART,
    HISTORY_QUIT, HISTORY_KICK, HISTORY_MODE, HISTORY_TOPIC,
    HISTORY_TAGMSG, HISTORY_NICK, HISTORY_REDACT, HISTORY_GAP
  };
  unsigned int i;

  if (!c)
    return -1;
  for (i = 0; i < sizeof(types) / sizeof(types[0]); i++)
    if (history_wf_type_char(types[i]) == c)
      return types[i];
  return -1;
}

/** Does a row of @a type pass the type mask @a mask (0 = every type)?  A
 * type out of range never does -- shifting by it is undefined. */
static inline int history_type_wanted(unsigned int mask, int type)
{
  return history_type_valid(type) && (!mask || (mask & (1u << type)));
}

/** Stored message for chathistory retrieval.
 * This structure is used both for storage and for returning
 * query results to the caller.
 */
struct HistoryMessage {
  char msgid[HISTORY_MSGID_LEN];       /**< Unique message ID */
  char timestamp[HISTORY_TIMESTAMP_LEN]; /**< Unix timestamp (seconds.milliseconds) */
  char target[CHANNELLEN + 1];         /**< Storage key: channel name or PM pair "nick1:nick2" */
  /** For PMs: the actual recipient nick at send time (one of the two
   * parties in `target`). Empty for channel messages (target IS the
   * recipient).  Also empty when reading legacy entries stored before
   * this field was added — callers must derive from sender direction
   * in that case. */
  char original_target[CHANNELLEN + 1];
  char sender[HISTORY_SENDER_LEN];     /**< nick!user@host of sender */
  char account[ACCOUNTLEN + 1];        /**< Sender's account name (or empty) */
  enum HistoryMessageType type;        /**< Message type */
  char content[HISTORY_CONTENT_LEN];   /**< Message content (inline, single-line) */
  char client_tags[512];               /**< Client-only tags (+reply=msgid, +draft/react, etc.) */
  char *dyn_content;                   /**< Resolved multiline content (MyMalloc'd, caller frees) */
  size_t dyn_content_len;              /**< Length of dyn_content */
  unsigned char *raw_content;          /**< Raw compressed content (for federation passthrough) */
  size_t raw_content_len;              /**< Length of raw_content */
  struct HistoryMessage *next;         /**< Next in linked list (for results) */
  int is_context;                      /**< Non-zero if draft/chathistory-context message */
  char ctx_parent[HISTORY_MSGID_LEN];  /**< Federated context child: parent msgid (else empty) */
  /** history_attach_context could not read one of this row's children (a
   * read error, an undecodable record, a walk cut short): it may be
   * redacted, so the page's redaction filter hides it (fail closed; W5
   * Task 15 fix round 1).  In memory only, never stored. */
  int ctx_unread;
  /** Channel incarnation the row belongs to: the channel's creationtime
   * at store time (0 = stamped before 2026-09-08, counts as current).
   * A channel recreated on the losing side of a split is a different
   * incarnation and its rows are not the surviving channel's history. */
  time_t incarnation;
  /** Non-zero when the stored header was found shifted by a '|' an older
   * binary left raw in the nick or username (history_split_header):
   * the sender was re-split, or kept as read, and the account is empty
   * because none could be trusted.  An empty account here is NOT proof
   * the sender was unauthenticated, so nothing may stand the sender
   * mask in for it (m_redact's mask fallback skips such rows). */
  int header_repaired;
};

/** Target info for CHATHISTORY TARGETS query. */
struct HistoryTarget {
  char target[CHANNELLEN + 1];         /**< Channel name or nick */
  char last_timestamp[HISTORY_TIMESTAMP_LEN]; /**< Time of last message */
  struct HistoryTarget *next;          /**< Next in linked list */
};

/** Query direction for history lookups. */
enum HistoryDirection {
  HISTORY_DIR_BEFORE = 0,  /**< Messages before reference */
  HISTORY_DIR_AFTER  = 1,  /**< Messages after reference */
  HISTORY_DIR_AROUND = 2,  /**< Messages around reference */
  HISTORY_DIR_LATEST = 3   /**< Most recent messages */
};

/** Reference type for history queries. */
enum HistoryRefType {
  HISTORY_REF_TIMESTAMP = 0,  /**< Reference by timestamp */
  HISTORY_REF_MSGID     = 1,  /**< Reference by message ID */
  HISTORY_REF_NONE      = 2   /**< No reference (for LATEST *) */
};

/** Initialize the history subsystem.
 * Opens or creates the LMDB database at the specified path.
 * @param[in] dbpath Path to the database directory.
 * @return 0 on success, -1 on error.
 */
extern int history_init(const char *dbpath);

/** Shutdown the history subsystem.
 * Closes the LMDB environment and frees resources.
 */
extern void history_shutdown(void);

/** Store a message in the history database.
 * @param[in] msgid Unique message ID.
 * @param[in] timestamp Unix timestamp (seconds.milliseconds as string).
 * @param[in] target Storage key (channel name or PM pair "nick1:nick2").
 * @param[in] original_target For PMs: actual recipient nick at send time.
 *   Pass NULL for channel messages (target IS the recipient).
 * @param[in] sender Full sender mask (nick!user@host).
 * @param[in] account Sender's account name (may be NULL).
 * @param[in] type Message type.
 * @param[in] content Message content (may be NULL for some types).
 * @param[in] client_tags Client-only tags to keep with the row (may be NULL).
 * @param[in] owner The row's trim owner key (history_owner_of, or
 *   htc_owner_key for a sender known only off the wire); NULL = "-".
 * @return 0 on success, -1 on error (including a row the trim index
 *   cannot hold).
 */
extern int history_store_message(const char *msgid, const char *timestamp,
                                  const char *target, const char *original_target,
                                  const char *sender, const char *account,
                                  enum HistoryMessageType type,
                                  const char *content, const char *client_tags,
                                  const char *owner);

/** The client_tags of a multiline NOTICE's row, whose type says only that it
 * is multiline.  In the namespace every build keeps from clients, both ways
 * (ircd_reserved_vendor_tag()). */
#define HISTORY_ML_NOTICE_TAG "+afternet.org/notice"

/** Store a multiline message with content in the unified content store.
 * Content is stored separately in ml_content, and the history entry stores
 * a compact reference (\x1Eml sentinel). Both are written atomically.
 * @param[in] msgid        Base message ID.
 * @param[in] timestamp    Unix timestamp string.
 * @param[in] target       Channel or nick.
 * @param[in] sender       Full sender mask (nick!user@host).
 * @param[in] account      Sender's account name (may be NULL).
 * @param[in] content      Multiline content (\x1F-separated lines).
 * @param[in] content_len  Length of content.
 * @param[in] is_notice    The batch was of NOTICEs.
 * @param[in] paste_secret Paste secret for URL access (NULL to skip).
 * @param[in] owner The row's trim owner key (as history_store_message).
 * @return 0 on success, -1 on error.
 */
extern int history_store_multiline(const char *msgid, const char *timestamp,
                                   const char *target, const char *original_target,
                                   const char *sender, const char *account,
                                   const char *content,
                                   size_t content_len, int is_notice,
                                   const char *paste_secret,
                                   const char *owner);

/** The trim owner key of a row @a sptr sends: "-" for NULL; a server
 * (or this server) -> "s:<server name>"; a user -> htc_owner_key(its
 * account, its IP, its server's name): "a:<account>", else "i:<IP
 * bucket>", else "s:<its server>".  Never a nick or a session id.
 * @return @a buf (always NUL-terminated; "-" if the key does not fit). */
extern const char *history_owner_of(char *buf, size_t size, struct Client *sptr);

/** Start the trimmer (main thread, after history_init, before the event
 * loop): the index-gap check (htrim_check_index_gap, with rows stamped up
 * to two maintenance intervals ahead counted), then the slice timer.
 * @return the newest last-activity stamp across every stored target, in
 * epoch ms (0 when the store is empty or unavailable) -- proof of life
 * for the presence boot-close: the server was alive when it stored that
 * row.  The gap check's walk of the targets CF reads it. */
extern uint64_t history_trim_start(void);

/** One trim slice under the live features; re-arms the 1 s slice timer
 * while work remains (and after a failed slice, up to 5 in a row).
 * @a pass_start marks the start of a pass: age-out opens a pass where its
 * walk stopped, or back at the oldest row indexed behind that point since
 * (htrim_pass_start).  A slice that finished the backfill with the logical
 * total over the cap's high watermark also warns the operators
 * (SNO_OLDSNO): eviction inside retention starts next. */
extern void history_trim_tick(int pass_start);

/** Make the next 1 s tick a pass start (a retention change: age-out
 * walks on under the new cutoff). */
extern void history_trim_kick(void);

/** CHATHISTORY_TRIM_SLICE_MS changed: the longest slice so far was
 * measured under the old budget (STATS max goes back to 0). */
extern void history_trim_slice_budget_changed(void);

/** The retention this store really covers, in days -- what CH A S / CH A
 * R tell peers: CHATHISTORY_RETENTION, but never further back than the
 * coverage floor oldest-overall eviction left inside it (rows older than
 * the floor may be gone), and then at least 1
 * (htc_effective_days(CHATHISTORY_RETENTION, htrim_coverage_floor_ms(),
 * now)).  Without a floor it is the configured value itself (0 =
 * unlimited, as peers read it).  Client ISUPPORT keeps the configured
 * value. */
extern int history_coverage_days(void);

/** Called on the main thread, outside any store, when
 * history_coverage_days() may have changed: a trim slice moved or cleared
 * the coverage floor, and every trim pass start (the floor ages a day).
 * It may send to peers. */
typedef void (*history_coverage_cb)(void);

/** Register the coverage callback (NULL = none). */
extern void history_set_coverage_callback(history_coverage_cb cb);

/* ---------------------------------------------------------------- */
/* Receive windows (W5 Task 9, D2 = B)                                */
/*                                                                    */
/* P10 relays a channel's messages only toward links with members     */
/* behind them, so this server holds a channel's messages only for    */
/* the time it had a local member there.  Per channel, the recv_windows */
/* CF (key: the folded name, as the targets CF) holds those windows   */
/* (chathistory_recv.h's rcv_* record), and a channel page federates  */
/* when the span it claims is not inside one of them.                 */
/* ---------------------------------------------------------------- */

struct Channel;

/** "Now" for the receive windows, epoch ms: the HLC's physical time, never
 * behind the wall clock (the time every stored row is stamped against). */
extern uint64_t history_recv_now_ms(void);

/** A local member joined or left @a chptr, or changed what it is relayed
 * (+d, its first or last positive SILENCE mask) (channel.c's hooks, called
 * only for a member with MyConnect: a remote member, a remote alias
 * membership included, never changes what this server receives), or an
 * input of the storage rule's channel half changed (W5 Task 13, R43: the
 * authenticated-member count crossing 0, ±H, ±P, the
 * CHATHISTORY_REQUIRE_AUTH feature).  Opens or closes the channel's window
 * when channel_has_local_member() AND channel_store_open() changed against
 * chptr->recv_open -- a read-modify-write of its record, clipped at the
 * local floor; nothing else is written.  An open starts at the channel's
 * creation when this very join created it, only the joiner's session is
 * there (nobody could have spoken there before) and the store has kept the
 * channel's rows since (chptr->recv_shut clear), else RCV_CLOSE_SLACK_MS
 * after now (a relay in flight before the JOIN reached its sender is not
 * routed here); a close ends RCV_CLOSE_SLACK_MS before now.  Does nothing
 * before history_recv_link_up() but note a refusing store (recv_shut). */
extern void history_recv_update(struct Channel *chptr);

/** history_recv_update() over every channel, every changed record in one
 * write batch: CHATHISTORY_REQUIRE_AUTH was set or reset (its feature
 * notify; R43). */
extern void history_recv_recheck_all(void);

/** The first storage peer's burst after boot has ended (m_chathistory.c's
 * ad_store_back): open, RCV_CLOSE_SLACK_MS after now, the window of every
 * channel with a local member.  Until then this server has not received
 * that peer's side and no window opens.  Later calls do nothing. */
extern void history_recv_link_up(void);

/** How many storage peers are linked and caught up here right now
 * (m_chathistory.c, at every change: a store back after its burst, a store
 * gone).  While one is, the receive windows' meta row recv_peer (W5 Push F,
 * I-1) holds now: written at once when the count turns non-zero, then with
 * every heartbeat. */
extern void history_recv_peers_linked(int n);

/** W5 Push F, I-1: a storage peer this server has had is not back yet since
 * it started.  1 before the first storage peer's burst after boot has ended
 * (history_recv_link_up) when the recv_peer meta row says this server had
 * one linked at some time, and that time is still within this store's
 * floor as it is now (history_live_floor_ms(); none: always) -- after a
 * restart, the sign that a page over a span never received here may be
 * missing the rows of a peer with no absence row (H1 keeps the others).  0
 * for a server that never had a storage peer, once one is back, and once
 * that time is older than the stale-data limit (STALE_AFTER: the peer is
 * forgotten, as an open absence is). */
extern int history_recv_peer_missing(void);

/** The most absence intervals kept per storage peer (m_chathistory.c). */
#define HISTORY_ABSENCES_MAX 4

/** H1: store storage peer @a name's absences as they are now -- whether it
 * is linked and caught up here (@a linked), and @a n intervals in @a iv,
 * start, end and known in turn (unix seconds; end 0: still away; known:
 * since when this server, up, knew it away) -- in a meta row
 * of recv_windows; none at all (not linked, no interval) deletes the row.
 * @return 0, or -1 when not stored (the caller tries again). */
extern int history_recv_absences_put(const char *name, time_t linked,
                                     const int64_t *iv, int n);

/** H1, boot: @a cb for every storage peer's absence row (@a linked: since
 * when it was linked, 0: it was not), with the last time the last run was
 * up (@a alive, unix seconds; 0: unknown).  A row that does not decode (a
 * later build's format, or damaged) is logged and handed over as linked,
 * since when unknown, and as one that did not decode (@a linked 1, @a n
 * -1): away from @a alive, and not to be written over -- the caller puts
 * nothing for that store while the row is there.
 * @return The rows handed over, or -1 when not every row could be read
 * (logged once until a read is whole). */
extern int history_recv_absences_each(void (*cb)(const char *name, time_t linked,
                                                 const int64_t *iv, int n,
                                                 time_t alive));

/** @a chptr took another incarnation's TS -- it lost its TS in a burst
 * (m_burst.c's incarnation prune), arrived new in a burst, or a CREATE,
 * JOIN or MODE moved it: the history of that incarnation was never received
 * here.  Delete the record; reopen it RCV_CLOSE_SLACK_MS after now when a
 * window was open (local members stay). */
extern void history_recv_reset(struct Channel *chptr);

/** @a chptr was renamed in place from @a oldname (channel.c's
 * rename_channel; rows stay under the old name): close the old name's
 * window and open the new name's. */
extern void history_recv_rename(struct Channel *chptr, const char *oldname);

/** Did this server receive channel @a chname's traffic over the whole of
 * [@a lo_ms, @a hi_ms] (epoch ms)?  1 when one window holds it (a closed
 * interval of the record, or this run's open window as memory has it:
 * chptr->recv_open from chptr->recv_open_since -- never the record's own
 * open_since, which a failed write can leave stale); 0 when not,
 * when nothing is recorded or the record cannot be read, and when @a lo_ms
 * is at or below history_local_floor_ms() (rows there may be gone,
 * whatever the record says). */
extern int history_recv_covers(const char *chname, uint64_t lo_ms, uint64_t hi_ms);

/** The newest time whose rows this store may no longer hold, epoch ms
 * (rcv_clip's "at or before"): the later of the trim's coverage floor
 * (htrim_coverage_floor_ms(): the newest ms oldest-overall and emergency
 * eviction deleted) and, when CHATHISTORY_RETENTION is set, one ms before
 * now minus that many days (age-out deletes what is strictly older;
 * CurrentTime-based) -- never lower than the highest such floor this store
 * has applied (its high-water mark, kept across restarts: R40), so a
 * raised retention, retention 0 or a clock stepped back never lowers it
 * below rows already deleted.  A run never raises it past now (R41/R42: a
 * floor past now raises it only to now, logged once per episode), and a
 * stored mark beyond the last run's heartbeat (plus slack) and this run's
 * now is cut at boot as corrupt; one above a clock that is behind is kept;
 * 0 = no floor yet. */
extern uint64_t history_local_floor_ms(void);

/** The floor as it is now, without the high-water mark: the later of the
 * trim's coverage floor and the live retention's horizon (the pre-R40
 * history_local_floor_ms()).  Only for the absence age-out
 * (m_chathistory.c): the mark can sit above what was really deleted, and
 * an absence kept longer only adds fan-out (R41). */
extern uint64_t history_live_floor_ms(void);

/** Boot (ircd.c, before any client or link): every window the last run left
 * open -- a crash, or a clean DIE/RESTART, which closes the stores before
 * clients leave -- is closed at the windows' heartbeat (the last time a
 * build that keeps them was running) less RCV_CLOSE_SLACK_MS, or dropped
 * when there is no heartbeat; every record is clipped at the local floor,
 * and one left with no interval is deleted. */
extern void history_recv_boot(void);

/** The receive windows' heartbeat (a meta row in recv_windows): ircd.c's
 * minute timer, and history_shutdown. */
extern void history_recv_alive_tick(void);

/** The floor the last finished age-out pass of this run deleted under
 * (epoch ms; 0: none finished yet).  Unlike history_live_floor_ms(), which
 * follows the retention setting at once, nothing below it can be read
 * again: a record of a span may be dropped for good only under it (H1). */
extern uint64_t history_trimmed_floor_ms(void);

/** H1: hold the heartbeat where it is (@a held) or let it move again.
 * Held while a store's absence is not stored as it is: a restart then
 * opens a store the disk still has linked at the heartbeat, which must not
 * have moved past the time it left. */
extern void history_recv_alive_hold(int held);

/** STATS chathistory: "Federation: started N (unreceived N, short N,
 * absence N, context N), slot misses N, window misses N, stores counted
 * off N, replies refused N" (m_chathistory.c; window misses: pages
 * federated for their context only whose peers held a row inside the
 * page's own received span that this store lacks -- a sign, not proof, of
 * a wrong window; not counted when the peers' walks were wider: strict
 * presence with a requester that has no account; stores counted off:
 * stores asked for a page that left before their last line; replies
 * refused: reply lines for a request of ours from a server other than the
 * store the id names, or from one that no longer owed them);
 * then "Federation catch-up legs: waited for a slot N, unasked for want
 * of one N, children unasked for want of one N" (bouncer catch-up legs
 * the reserve or the queue of waiting legs held out, each once; legs sent
 * as their local rows, partial -- an empty partial batch when there are
 * none -- because they were still held out when their wait had run out,
 * or could not wait; and legs no store covered whose rows' children alone
 * were to be asked and were not: those do not wait and are not
 * partial). */
extern void chathistory_fed_report(struct Client *to);

#ifdef USE_ROCKSDB
struct db_env;
/** Get the history storage environment (for subsystems that share it). */
extern struct db_env *history_get_env(void);
#endif

/** Check if a message ID already exists in the history database.
 * Used for deduplication in CH W (write forwarding).
 * @param[in] msgid Message ID to check.
 * @return 1 if msgid exists, 0 if not found, -1 on error.
 */
extern int history_has_msgid(const char *msgid);

/** Query messages before a reference point.
 * @param[in] target Channel or nick to query.
 * @param[in] ref_type Type of reference.
 * @param[in] reference Timestamp or msgid string.
 * @param[in] limit Maximum messages to return.
 * @param[out] result Pointer to result list head (caller must free).
 * @return Number of messages returned, or -1 on error.
 */
extern int history_query_before(const char *target, enum HistoryRefType ref_type,
                                 const char *reference, int limit,
                                 struct HistoryMessage **result,
                                 struct HistoryRowFilter *filter);

/** Query messages after a reference point.
 * @param[in] target Channel or nick to query.
 * @param[in] ref_type Type of reference.
 * @param[in] reference Timestamp or msgid string.
 * @param[in] limit Maximum messages to return.
 * @param[out] result Pointer to result list head (caller must free).
 * @return Number of messages returned, or -1 on error.
 */
extern int history_query_after(const char *target, enum HistoryRefType ref_type,
                                const char *reference, int limit,
                                struct HistoryMessage **result,
                                struct HistoryRowFilter *filter);

/** Query the most recent messages.
 * @param[in] target Channel or nick to query.
 * @param[in] ref_type Type of reference (use HISTORY_REF_NONE for *).
 * @param[in] reference Timestamp or msgid string (ignored if ref_type is NONE).
 * @param[in] limit Maximum messages to return.
 * @param[out] result Pointer to result list head (caller must free).
 * @return Number of messages returned, or -1 on error.
 */
extern int history_query_latest(const char *target, enum HistoryRefType ref_type,
                                 const char *reference, int limit,
                                 struct HistoryMessage **result,
                                 struct HistoryRowFilter *filter);

/** Query the most recent messages, but no older than a floor timestamp.
 * Walks backward from the end of the target's history, collecting up to
 * \a limit messages, stopping if it reaches \a after_timestamp.
 * Returns results in chronological order (oldest first).
 * @param[in] target Channel or nick to query.
 * @param[in] limit Maximum messages to return.
 * @param[in] after_timestamp Floor timestamp (Unix or ISO 8601); messages
 *            at or before this time are excluded.
 * @param[in] after_msgid Optional msgid of the row AT the floor
 *            timestamp: the floor becomes that full row key, so rows in
 *            the same millisecond that sort after it are included and
 *            the row itself (and its earlier same-ms siblings) is not.
 *            NULL/empty = exclude the whole floor millisecond.
 * @param[out] result Pointer to result list head (caller must free).
 * @return Number of messages returned, or -1 on error.
 */
extern int history_query_latest_after(const char *target, int limit,
                                       const char *after_timestamp,
                                       const char *after_msgid,
                                       struct HistoryMessage **result,
                                       struct HistoryRowFilter *filter);

/** Query messages around a reference point: up to limit/2 rows before
 * it, the reference row itself when it is a msgid this target holds (and
 * the filter keeps), and the rest of the limit after it.
 * @param[in] target Channel or nick to query.
 * @param[in] ref_type Type of reference.
 * @param[in] reference Timestamp or msgid string.
 * @param[in] limit Maximum messages to return.
 * @param[out] result Pointer to result list head (caller must free).
 * @param[out] exhausted If non-NULL: 1 when both walks ran out before
 *             their limits -- nothing more lies on either side, the page
 *             is the last one -- else 0 (a full side may have more).  The
 *             filter's scan cap is not included.
 * @return Number of messages returned, or -1 on error.
 */
extern int history_query_around(const char *target, enum HistoryRefType ref_type,
                                 const char *reference, int limit,
                                 struct HistoryMessage **result,
                                 struct HistoryRowFilter *filter,
                                 int *exhausted);

/** Direction BETWEEN would walk for these selectors: 1 = descending
 * (first selector newer), 0 = ascending, -1 = a msgid selector could not
 * be resolved.  Shared by the walk, the federation origin's merge trim
 * and the responder's overflow trim so all three agree. */
extern time_t history_live_incarnation(const char *target);
extern int history_purge_incarnation(const char *channel, time_t incarnation);
/** A server MODE re-dated @a channel: its rows stamped @a from are
 * re-stamped @a to (one batch).  Rows re-stamped, 0 when history is
 * unavailable, -1 on a store error (nothing changed). */
extern int history_restamp_incarnation(const char *channel, time_t from, time_t to);
extern int history_between_descending(const char *target,
                                      enum HistoryRefType ref_type1, const char *reference1,
                                      enum HistoryRefType ref_type2, const char *reference2);

/** Query messages between two reference points.
 * @param[in] target Channel or nick to query.
 * @param[in] ref_type1 Type of first reference.
 * @param[in] reference1 First timestamp or msgid.
 * @param[in] ref_type2 Type of second reference.
 * @param[in] reference2 Second timestamp or msgid.
 * @param[in] limit Maximum messages to return.
 * @param[out] result Pointer to result list head (caller must free).
 * @return Number of messages returned, or -1 on error.
 */
extern int history_query_between(const char *target,
                                  enum HistoryRefType ref_type1, const char *reference1,
                                  enum HistoryRefType ref_type2, const char *reference2,
                                  int limit, struct HistoryMessage **result,
                                  struct HistoryRowFilter *filter);

/** Per-target keep/skip hook for history_identity_pm_targets: 1 keeps
 * the target, 0 skips it (it then never counts toward the limit). */
typedef int (*history_target_filter_fn)(const char *target, const char *last_ts,
                                        void *ctx);

/** The latest stamp held for one target (the targets index; W5 Task 11:
 * TARGETS reads the requester's own targets one by one instead of walking
 * every target on the server).
 * @param[in] target Channel name or PM pair key (any case).
 * @param[out] ts Its stamp, "sec.mmm".
 * @return 0 found, 1 none, -1 on a storage error. */
extern int history_target_latest(const char *target, char *ts, size_t tslen);

/** Did this start's PM pair index rebuild complete (pm_pair_index.h)?
 * When not, the index may lack pairs until a later start's rebuild does,
 * and TARGETS answers partial wherever it lists PM conversations.
 * @return 1 whole, 0 not (or no store). */
extern int history_pm_index_whole(void);

/** The PM pairs @a identity (an account, or a session id) is a half of,
 * through the pair index (pm_pair_index.h), with their stamps: those whose
 * stamp is above @a lo_ms (exclusive) and -- unless @a include_newer --
 * below @a hi_ms (exclusive), compared as integers; @a filter applied;
 * newest first; at most @a max (<= 0: all).  A pair whose targets row is
 * gone (an orphan index row) is skipped.
 * @return The count, or -1 on a storage error (nothing returned). */
extern int history_identity_pm_targets(const char *identity, uint64_t lo_ms,
                                       uint64_t hi_ms, int include_newer, int max,
                                       struct HistoryTarget **result,
                                       history_target_filter_fn filter,
                                       void *filter_ctx);

/** Find the most recent JOIN event for a nick in a channel.
 * Scans backward through the channel's history looking for a JOIN
 * whose sender matches "nick!*".  Used by bouncer replay to recover
 * the original JOIN's msgid and timestamp.
 * @param[in] channel Channel name to search.
 * @param[in] nick Nick to match (compared case-insensitively against sender prefix).
 * @param[out] out_msgid Buffer for the JOIN's message ID.
 * @param[in] msgid_len Size of out_msgid buffer.
 * @param[out] out_timestamp Buffer for the JOIN's Unix timestamp (seconds.milliseconds).
 * @param[in] timestamp_len Size of out_timestamp buffer.
 * @return 1 if found, 0 if not found or error.
 */
extern int history_find_last_join(const char *channel, const char *nick,
                                  char *out_msgid, size_t msgid_len,
                                  char *out_timestamp, size_t timestamp_len);

/** Free a list of history messages.
 * @param[in] list Head of the message list to free.
 */
extern void history_free_messages(struct HistoryMessage *list);

/** Free a list of history targets.
 * @param[in] list Head of the target list to free.
 */
extern void history_free_targets(struct HistoryTarget *list);

/** Get timestamp for a given message ID, in whatever target the store
 * holds it, else the time the id itself carries (decoded without the
 * forward bound selectors get: an id this server minted while its clock
 * ran ahead is still that message's time).  For this server's own reads
 * that are not about one target (a bouncer ATTACH cursor, a stored
 * REDACT's target); a CHATHISTORY selector
 * is resolved against its target with history_msgid_ref_timestamp().
 * @param[in] msgid Message ID to look up.
 * @param[out] timestamp Buffer for timestamp (at least HISTORY_TIMESTAMP_LEN).
 * @return 0 on success, -1 if not found.
 */
extern int history_msgid_to_timestamp(const char *msgid, char *timestamp);

/** Resolve a msgid REFERENCE on @a target (a CHATHISTORY selector) to the
 * key timestamp a walk is positioned at -- the one rule every subcommand
 * and both BETWEEN bounds follow (#214):
 *   - a row of @a target's history: that row's stamp (the walk then
 *     positions on the row itself, the msgid breaking same-ms ties);
 *   - not a row of @a target's, but an id of exactly the form this server
 *     family mints (msgid_decode_ref_time_ms): the time the id carries --
 *     it reveals no more than the id itself says, whichever conversation
 *     it came from;
 *   - anything else (a legacy id this target does not hold, garbage): no
 *     timestamp -- the caller answers FAIL ... Unknown message id.
 * @param[in] target Store key (channel, or PM pair key).
 * @param[in] msgid The reference's msgid.
 * @param[out] timestamp Buffer of HISTORY_TIMESTAMP_LEN.
 * @return 0 a row of @a target, 1 the id's own time, -1 unknown. */
extern int history_msgid_ref_timestamp(const char *target, const char *msgid,
                                       char *timestamp);

/** Check whether any PM record under @a target carries
 * `+evilnet.github.io/sid=<sessid>` in its client_tags (legacy
 * records: `+afternet.org/sid=`).  Used by the
 * chathistory PM access-check path to authorize an ephemeral
 * (unauthed) requester whose only durable identity is the session_id —
 * if the sessid appears in a stored record's tags, the requester was a
 * participant when the record was written (the tag is server-injected
 * at store time; see ircd_relay.c store_private_history).
 *
 * Scans the most recent records under @a target up to a small bounded
 * window; sufficient because PM records always carry the ephemeral
 * participant's sessid when one is present, so the very latest record
 * under a target involving an ephemeral participant carries that
 * participant's sessid.  Returns 1 on match, 0 on no match or no
 * history.
 *
 * @param target  Canonical nick-pair "nick1:nick2" (sorted).
 * @param sessid  Caller's cli_session_id to match against record tags.
 */
extern int history_pm_target_has_sessid(const char *target, const char *sessid);
extern char *history_forward_encode(char *dst, size_t dstsize,
                                    const char *client_tags, const char *text);
extern char *history_forward_split(char *content, char **tags_out);
extern int history_deserialize_record(const void *data, size_t datalen,
                                      struct HistoryMessage *msg);

/** Redact a message: strip content/tags but keep the entry in the database.
 * A redaction keeps the row (REDACT-as-context) rather than deleting it.
 * The original message remains with empty content so it can serve as the
 * parent for a REDACT context message during chathistory replay.
 * @param[in] target Channel or nick where message was sent.
 * @param[in] msgid Message ID to redact.
 * @return 0 on success, 1 if not found, -1 on error.
 */
extern int history_redact_message(const char *target, const char *msgid);

/** Has @a msgid under @a target already been redacted, i.e. does a
 * REDACT context row reference it?
 * @return 1 if redacted, 0 if not, -1 on error. */
extern int history_message_is_redacted(const char *target, const char *msgid);

struct HistoryView;
/** history_message_is_redacted() for a walk through @a view
 * (history_view_open): redacted when the view says so OR the store as it
 * is now does.  Both are needed.  The store as it is now knows a REDACT
 * that arrived after the view was opened.  The view knows a redaction the
 * store has since forgotten: a trim deletes a redacted message together
 * with its REDACT row and the index entry that links them, and the view
 * still holds the message.  A NULL @a view is history_message_is_redacted().
 * @return 1 if redacted in either, else -1 if either could not be read,
 * else 0. */
extern int history_message_is_redacted_view(struct HistoryView *view,
                                            const char *target,
                                            const char *msgid);

/** One page's redaction lookups in one snapshot (W5 Task 15 fix round 1:
 * a page checks each context reaction it shows).  NULL with no store, or
 * when no snapshot could be taken. */
struct HistoryRedactLookup;
extern struct HistoryRedactLookup *history_redact_lookup_open(void);
/** history_message_is_redacted, read in @a h's snapshot.  A child whose
 * index entry carries its link type (ri_link_kind) is read off the index,
 * never fetched or counted; at most @a max_children legacy (untyped)
 * children are fetched (0 = all): past them, with no REDACT found, the
 * answer is unknown (-1).  -1 for a NULL @a h. */
extern int history_redact_lookup(struct HistoryRedactLookup *h, const char *target,
                                 const char *msgid, int max_children);
extern void history_redact_lookup_close(struct HistoryRedactLookup *h);
/* Redaction catch-up index (design B; redact_index.h): rows since @a since_ms
 * in time order, at most @a limit (0 = all); *truncated set when cut short. */
struct rdx_val;
typedef void (*history_rdx_cb)(uint64_t time_ms, const char *redact_msgid,
                               const struct rdx_val *v, void *ctx);
extern int history_redact_index_scan(uint64_t since_ms, int limit,
                                     history_rdx_cb cb, void *ctx, int *truncated);
/** Store @a store's REDACT catch-up watermark (epoch ms; H4: one per store,
 * kept by name in any case, with the time it was set).  0 for a store with
 * none yet, one that cannot be read, or one set longer ago than the
 * stale-data limit: the name may be another store's now, and its next
 * catch-up reads the whole index.  The single watermark an older build
 * kept for every store is not used. */
extern uint64_t history_redact_watermark_get(const char *store);
extern int history_redact_watermark_set(const char *store, uint64_t ms);
/** @a store is leaving: restamp its watermark as set now, so its age is
 * how long the name has been away, if the mark was trusted when the store
 * came back at @a back (unix seconds). */
extern void history_redact_watermark_touch(const char *store, time_t back);

/** Query context messages (reactions, redacts) for a set of parent msgids.
 * Looks up the reply index to find TAGMSG(+draft/react) and REDACT events
 * that reference any of the given parent msgids, then splices them into
 * the message list immediately after their parents.
 * @param[in] target Channel or nick to scope the query.
 * @param[in,out] messages Message list to augment with context.
 *                Context messages are spliced in with is_context=1.
 * Bounded (H10): HISTORY_CTX_BUDGET fetches in all of children other
 * than REDACTs, and a row's children are read until HISTORY_CTX_PER_PARENT
 * of them are attached or HISTORY_CTX_ROW_READ_FACTOR times that many are
 * fetched (a row's reactions past them, its newest, are not shown; the
 * cuts are counted, history_ctx_cuts).  A reply and a redacted reaction
 * are never fetched: the index marks them (RI_LINK_UNSHOWN).  A reply
 * indexed before that mark is fetched: it spends the budget and the row's
 * read bound, not its attach bound.  Every REDACT is fetched, and so is
 * every child an older build indexed untyped, for a REDACT alone past
 * any bound.  The reply index is still walked whole for each row: a
 * REDACT may follow any number of other links.
 * @return Number of context messages added.
 */
extern int history_attach_context(const char *target,
                                  struct HistoryMessage *messages);

/** The most children other than REDACTs history_attach_context attaches
 * to one row, and fetches in all for one list. */
#define HISTORY_CTX_PER_PARENT 100
#define HISTORY_CTX_BUDGET     2000
/** A row's children other than REDACTs are fetched no more than this many
 * times its attach bound: replies an older build indexed as children are
 * fetched and never attached, and must not spend the whole budget. */
#define HISTORY_CTX_ROW_READ_FACTOR 4

/** history_attach_context with its own bounds: @a per_parent children of a
 * row other than REDACTs attached, HISTORY_CTX_ROW_READ_FACTOR times that
 * fetched for one row, and @a budget such fetches in all.  A children
 * request (CH Q K) passes the page bounds, not its own cap: the fetches
 * include replies, which are never sent, so a budget of its cap would
 * answer short while more children exist; the cap applies to what is
 * sent. */
extern int history_attach_context_max(const char *target,
                                      struct HistoryMessage *messages,
                                      int per_parent, int budget);

/** The context attach's cuts since this server started (STATS chathistory
 * "Context attach:"): rows that had children other than REDACTs left
 * unread past their attach bound, their read bound or the list's budget
 * (each row counted once per bound and attach), and those children.  A
 * child is a link typed as one the attach may show ('C'), or an untyped
 * link read and found to be a TAGMSG; a 'C' link an older build wrote
 * for a reply counts too. */
struct HistoryCtxCuts {
  unsigned long rows_at_bound;
  unsigned long rows_at_read_bound;
  unsigned long rows_by_budget;
  unsigned long children;
};
extern void history_ctx_cuts(struct HistoryCtxCuts *out);

/** Check if history subsystem is initialized and available.
 * @return 1 if available, 0 if not.
 */
extern int history_is_available(void);

/** The store as it is now, for a walk that runs later, off the main
 * thread (HistoryRowFilter.view).  Main thread.
 *
 * What a thread pool worker may do with the store is this and no more:
 * history_query_before() with a filter that carries a view and the live
 * incarnation, history_message_is_redacted() and its _view form, and
 * history_view_close().
 * Those read the store's handles and nothing else of history.c's state,
 * RocksDB serves reads from any thread, and the thread's logging is muted
 * (log_thread_mute) so the walk's log lines and the backend's last-error
 * text are dropped, not raced for.  The handles stay valid because
 * history_shutdown() first waits for every store job (store_jobs_quiesce).
 * Every other entry point reads or writes main-thread state (the channel
 * table, features, the trim and receive-window bookkeeping) and stays on
 * the main thread.
 * @return the view, or NULL when the store is not open or the snapshot
 * failed. */
extern struct HistoryView *history_view_open(void);
/** Give a view back (NULL-safe).  The main thread, or the worker that
 * walked through it; the store must still be open. */
extern void history_view_close(struct HistoryView *view);

/*
 * Timestamp Conversion API
 *
 * Internal storage and S2S use Unix timestamps (seconds.milliseconds).
 * Client-facing @time= tags use ISO 8601 per IRCv3 spec.
 */

/** Format current time as Unix timestamp string.
 * @param[out] buf Buffer for timestamp (at least HISTORY_TIMESTAMP_LEN).
 * @param[in] buflen Size of buffer.
 * @return Pointer to buf.
 */
extern char *history_format_timestamp(char *buf, size_t buflen);

/** A stored row's time.  One rule for every store site (2026-09-02): the
 * S2S tag time when the event arrived over @a link (the origin's stamp,
 * which is also the live @time this server delivered), else the local
 * HLC's current physical time -- which, read right after
 * generate_msgid(), is exactly the mint time embedded in that msgid and
 * the time send.c stamps on the live tag.  Before this every server
 * stamped rows with its own clock at observation time, so the same
 * msgid replayed with a different @time than it was delivered with on
 * every non-origin server.  @a link may be NULL (local event). */
struct Client;
extern uint64_t history_event_time_ms(struct Client *link);

/** Format an epoch-millisecond time as the storage stamp "sec.mmm". */
extern void history_format_ms(char *buf, size_t buflen, uint64_t ms);

/** Parse a storage stamp "sec[.mmm]" back to epoch milliseconds; 0 when
 * unparseable. */
extern uint64_t history_parse_ms(const char *ts);

/** Format an epoch-millisecond time as the client @time value
 * ("YYYY-MM-DDThh:mm:ss.mmmZ"). */
extern void history_format_iso_ms(char *buf, size_t buflen, uint64_t ms);

/** Convert Unix timestamp to ISO 8601 for client display.
 * @param[in] unix_ts Unix timestamp string (seconds.milliseconds).
 * @param[out] iso_buf Buffer for ISO 8601 output (at least 32 bytes).
 * @param[in] iso_buflen Size of ISO buffer.
 * @return 0 on success, -1 on error.
 */
extern int history_unix_to_iso(const char *unix_ts, char *iso_buf, size_t iso_buflen);

/** Convert ISO 8601 timestamp to Unix timestamp.
 * @param[in] iso_ts ISO 8601 timestamp string.
 * @param[out] unix_buf Buffer for Unix timestamp (at least HISTORY_TIMESTAMP_LEN).
 * @param[in] unix_buflen Size of Unix buffer.
 * @return 0 on success, -1 on error.
 */
extern int history_iso_to_unix(const char *iso_ts, char *unix_buf, size_t unix_buflen);

/** Convert a TIMESTAMP reference to the store's "sec.mmm" form: an ISO
 * 8601 UTC time (read more leniently than history_iso_to_unix(), for an
 * older server passing a client's text on: the fraction may be missing
 * or of any length, the Z may be missing), or a value already in that
 * form (digits, optionally a dot and more digits), copied.
 * @param[in] ref Reference value.
 * @param[out] unix_buf Buffer for the result.
 * @param[in] unix_buflen Size of the buffer.
 * @return 0 on success, -1 for anything else (an ISO time with an
 * offset or before 1970, junk), which no walk may be keyed from.
 */
extern int history_ref_to_unix(const char *ref, char *unix_buf, size_t unix_buflen);

/* Read Marker API moved to metadata.h (metadata_readmarker_get/set) */

/** Lookup a message by ID and verify sender.
 * Used by message-redaction to validate authorization.
 * @param[in] target Channel or nick where message was sent.
 * @param[in] msgid Message ID to look up.
 * @param[out] msg Pointer to result (caller must free with history_free_messages).
 * @return 0 on success, -1 on error, 1 if not found.
 */
extern int history_lookup_message(const char *target, const char *msgid,
                                   struct HistoryMessage **msg);

/** history_lookup_message() for a row a client may act on: a row of the
 * channel's previous incarnation (destroyed and created again) is hidden
 * from every history walk, and is "not found" here too.  For CHATHISTORY
 * AROUND's centre row, the federated exact lookup (CH Q X), REDACT's
 * lookup, and the judging of a redaction that reached this server from
 * elsewhere (redact_row_judge, m_redact.c).
 * @return 0 on success, -1 on error, 1 if not found (or not live).
 */
extern int history_lookup_live_message(const char *target, const char *msgid,
                                       struct HistoryMessage **msg);

/** Callback type for channel enumeration.
 * @param[in] channel Channel name.
 * @param[in] data User data pointer.
 * @return 0 to continue, non-zero to stop enumeration.
 */
typedef int (*history_channel_callback)(const char *channel, void *data);

/** Callback type for channel removal notification (batch).
 * Called when channels' last messages are evicted/purged.
 * @param[in] channels Array of channel names that were removed.
 * @param[in] count Number of channels in array.
 */
typedef void (*history_channels_removed_cb)(const char **channels, int count);

/** Set callback for channel removal notifications.
 * Used by chathistory federation to broadcast CH A - when channels are emptied.
 * @param[in] cb Callback function (or NULL to disable).
 */
extern void history_set_channel_removed_callback(history_channels_removed_cb cb);

/** Enumerate all channels that have stored history.
 * Calls callback for each channel in the targets database.
 * @param[in] callback Function to call for each channel.
 * @param[in] data User data to pass to callback.
 * @return Number of channels enumerated, or -1 on error.
 */
extern int history_enumerate_channels(history_channel_callback callback, void *data);

/** Check if a channel exists in history (has stored messages).
 * Note: This checks targets_dbi which may be stale after eviction.
 * @param[in] target Channel name.
 * @return 1 if channel has history, 0 if not, -1 on error.
 */
extern int history_has_channel(const char *target);

struct StatDesc;

/** Report CHATHISTORY statistics for /STATS.
 * @param[in] to Client requesting stats.
 * @param[in] sd Stats descriptor.
 * @param[in] param Extra parameter (unused).
 */
extern void history_report_stats(struct Client *to, const struct StatDesc *sd, char *param);

/** Defragment the history database environment.
 * @param[in] time_limit_seconds Maximum wall-clock time to spend (0 = no limit).
 * @return 0 on success, negative on error.
 */
extern int history_defrag(unsigned int time_limit_seconds);

/** Report defrag results for the history database.
 * @param[in] to Client to send results to.
 */
extern void history_report_defrag(struct Client *to);

/** Force sync/flush the history database to disk.
 * @return 0 on success, -1 on error.
 */
extern int history_sync(void);

/** Report detailed GC info for the history database.
 * @param[in] to Client to send results to.
 */
extern void history_report_gc(struct Client *to);

/** Report detailed MDBX environment info for the history database.
 * @param[in] to Client to send results to.
 */
extern void history_report_store_info(struct Client *to);

/*
 * Auto-replay API (for bouncer resume)
 *
 * Used to automatically replay missed messages to clients that don't
 * support draft/chathistory (legacy clients).
 */

/** The bouncer catch-up's page for @a target, a channel or a PM pair key
 * (replay.c), built as the on-demand handlers build a page: the local
 * LATEST walk from the floor, then federation_wanted's on-demand rule.  A
 * page that wants the eligible stores asks them (unless @a may_federate
 * is 0) and arrives later through replay_leg_done(@a sptr, @a seq, ...);
 * one that wants them and cannot ask is the local rows, REPLAY_PARTIAL
 * while a storage peer that may hold the rest is linked or away.  One that
 * would take a request slot from the reserve, or any slot while another
 * leg waits for one ahead of it (@a slot_queued: first come, first
 * served), waits for a slot (REPLAY_LEG_DEFERRED, nothing kept): the
 * caller asks again when one frees (replay_fed_slot_freed) or at
 * @a slot_deadline, the leg's one absolute end of waiting (0: it has not
 * waited yet; < 0: it may not wait).  At or past it the leg is tried once
 * more: asked when a slot is open for it, else its local rows, partial,
 * unasked (rcv_catchup_leg_slot).
 * @param[out] out Page rows (oldest first), NULL when empty; caller owns.
 * @param[out] flags REPLAY_COMPLETE / REPLAY_PARTIAL for the batch opener;
 *   REPLAY_UNASKED (with REPLAY_PARTIAL) when the leg went unasked for
 *   want of a slot, with no rows too: the caller then sends an empty
 *   batch tagged partial.
 * @return Row count (0 = nothing to replay), -1 on error,
 *   REPLAY_LEG_PENDING or REPLAY_LEG_DEFERRED. */
extern int chathistory_replay_leg(struct Client *sptr, const char *target,
                                  int limit, const char *since_timestamp,
                                  const char *since_msgid, unsigned long seq,
                                  int may_federate, time_t slot_deadline,
                                  int slot_queued,
                                  struct HistoryMessage **out, int *flags);

/** A request slot past the reserve on-demand pages keep is free: a
 * catch-up leg waiting for one may go on. */
extern int chathistory_catchup_slot_open(void);

/** Free partial federation chunk reassembly buffers (CH B read responses and
 *  CH WB writes) that arrived from a server link that is now exiting, so they
 *  don't leak when a peer squits mid-stream. Call from exit_one_client. */
extern void chathistory_fed_cleanup_link(struct Client *link);

/** Start a federated REDACT query (exact message lookup via CH Q X).
 * Used by m_redact when this server does not hold the message (no store,
 * or a local miss) to look up its metadata on the storage servers for
 * authorization before showing and propagating the REDACT.
 * @param[in] sptr Client requesting the redaction.
 * @param[in] chptr Channel containing the message.
 * @param[in] target Channel name.
 * @param[in] msgid Message ID to look up.
 * @param[in] reason Redaction reason (may be NULL).
 * @param[in] is_chanop Whether requester is chanop.
 * @param[in] is_oper Whether requester is oper.
 * @return 0 on success (query started), -1 when there is nobody to ask,
 *   -2 when the client has its share of lookups in flight or the shared
 *   federation slots are down to their reserve (busy: try again).
 */
extern int start_redact_fed_query(struct Client *sptr, struct Channel *chptr,
                                  const char *target, const char *msgid,
                                  const char *reason, int is_chanop, int is_oper);

/** Start federated auto-replay for a bouncer alias.
 * Issues CHATHISTORY LATEST * queries to storage servers for each channel
 * the alias is in.  Results are delivered as chathistory batches.
 * @param[in] sptr The alias client.
 * @param[in] since_time Baseline timestamp (for read marker optimization, may be 0).
 * @param[in] limit Per-channel message limit.
 * @return 0 on success (replay started), -1 if federation unavailable.
 */
extern int chathistory_auto_replay_fed(struct Client *sptr, time_t since_time,
                                       int limit);

/** A bouncer revive replaces @a sptr's socket: its federated requests in
 * flight (keyed by its numeric) go with the old one -- the queries and the
 * catch-up legs dropped, a REDACT's label dropped (m_chathistory.c). */
extern void chathistory_forget_client(struct Client *sptr);

#endif /* INCLUDED_history_h */
