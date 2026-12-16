/*
 * IRC - Internet Relay Chat, include/chathistory_recv.h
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
 * @brief Receive windows for chathistory federation (W5 Task 8): what a
 *   peer relationship has already received of one channel's history, so
 *   a later request only pulls what is missing.
 *
 * "Coverage" is reserved for the trim's retention floor
 * (history_trim.c); this is a separate record and is never called that.
 *
 * A record is a small set of disjoint, closed [start, end] intervals
 * (epoch ms, inclusive) plus, while a relay is actively streaming, the
 * time the current window was opened (open_since).  open_since == 0
 * means no window is currently open.  Intervals are kept in the order
 * they closed (oldest first); by construction (rcv_close's slack) any
 * two of them are separated by at least RCV_CLOSE_SLACK_MS, so a span
 * is covered only when it lies wholly inside ONE interval (or inside
 * the currently open window) -- never by splicing two together.
 *
 * No ircd dependencies: this module is pure and is linked directly into
 * its cmocka suite (ircd/test/chathistory_recv_cmocka.c links the real
 * ../chathistory_recv.o, nothing else).
 */
#ifndef INCLUDED_chathistory_recv_h
#define INCLUDED_chathistory_recv_h

#ifndef INCLUDED_stdint_h
#include <stdint.h>
#define INCLUDED_stdint_h
#endif
#ifndef INCLUDED_stddef_h
#include <stddef.h>
#define INCLUDED_stddef_h
#endif

/** Intervals kept per record.  Oldest dropped first (FIFO) past this. */
#define RCV_MAX 64

/** Backed off from "now" when closing a window: an in-flight relay can
 * still carry origin times stamped before the last PART reached us, so
 * the window's reported end sits this far behind the close event.
 * history.c also opens a window (one that is not a channel's creation) this
 * far AFTER the JOIN: a line stamped after our JOIN but sent before the
 * JOIN reached its sender's server is not routed here.
 * Assumption: an event's propagation and processing between servers takes
 * less than this.  A sender whose main loop stalls for longer (a line
 * stamped, then relayed more than 30 s later) can put a line this server
 * never received inside a window, or one it did receive outside. */
#define RCV_CLOSE_SLACK_MS 30000

/** One closed, completed span.  Epoch ms, inclusive both ends. */
struct rcv_interval {
  int64_t start;
  int64_t end;
};

/** What one peer relationship has received of one channel's history.
 * @a open_since is 0 when no window is currently open. */
struct rcv_record {
  uint8_t count;                  /**< entries used in @a iv */
  int64_t open_since;             /**< 0 = closed */
  struct rcv_interval iv[RCV_MAX];
};

/** The pack format version rcv_pack writes and rcv_unpack accepts. */
#define RCV_PACK_VERSION 1

/** Open a new receive window at @a start_ms.  No-op when a window is
 * already open (does not move its open_since). */
extern void rcv_open(struct rcv_record *r, int64_t start_ms);

/** Close the open window (no-op when none is open).  Its end is
 * @a now_ms minus RCV_CLOSE_SLACK_MS; if that end is before the
 * window's start, the window is dropped (discarded, not recorded) --
 * it was never open long enough to outlive the slack.  Otherwise the
 * completed [start, end] interval is appended, FIFO-dropping iv[0]
 * first if the record is already at RCV_MAX.  Either way, the window
 * is closed (open_since becomes 0). */
extern void rcv_close(struct rcv_record *r, int64_t now_ms);

/** 1 iff [@a lo_ms, @a hi_ms] lies wholly inside exactly one of the
 * closed intervals, or inside [open_since, @a now_ms] while a window is
 * open; 0 otherwise (including a gap straddling two intervals, a span
 * straddling an interval and the open window, or an inverted range --
 * @a lo_ms > @a hi_ms -- which is never "received", whatever bounds it
 * falls between). */
extern int rcv_covers(const struct rcv_record *r, int64_t lo_ms,
                       int64_t hi_ms, int64_t now_ms);

/** Nothing at or before @a upto_ms counts as received any more -- the
 * retention horizon moved (the trim's owner clip, Q1).  A closed
 * interval that ends at or before @a upto_ms is dropped outright; one
 * that straddles it has its start raised to @a upto_ms + 1; one that
 * starts after it is untouched.  If a window is currently open and its
 * open_since is at or before @a upto_ms, open_since is raised to
 * @a upto_ms + 1 as well. */
extern void rcv_clip(struct rcv_record *r, int64_t upto_ms);

/** A record left open across a restart: close it as of @a alive_ms (the
 * last time this server is known to have been running), the same way
 * rcv_close closes against "now". */
extern void rcv_boot_close(struct rcv_record *r, int64_t alive_ms);

/** Serialize @a r into @a buf (capacity @a size): version byte
 * (RCV_PACK_VERSION), count byte, open_since, then @a r->count
 * intervals (start, end) -- every int64 field little-endian, 8 bytes.
 * @return bytes written, or -1 if @a buf is too small for the record. */
extern int rcv_pack(const struct rcv_record *r, unsigned char *buf,
                     size_t size);

/** Parse @a len bytes at @a buf (rcv_pack's format) into @a r.
 * @return 0 on success, -1 if the version is not RCV_PACK_VERSION, the
 * buffer is too short for its own declared count, or the declared count
 * exceeds RCV_MAX. */
extern int rcv_unpack(const unsigned char *buf, size_t len,
                       struct rcv_record *r);

/** The received floor's high-water mark (Push D R40): a store's "rows at or
 * before this may be gone" floor only rises.  Rows deleted under a higher
 * floor stay deleted when retention is raised or set to 0, when the clock
 * steps back, or when the eviction floor is dropped once retention passes
 * it -- so a lower floor never lowers the mark.  The mark becomes
 * max(*@a hw, min(@a floor_ms, @a ceil_ms)) (R41, R42): a raise never goes
 * past @a ceil_ms (now) -- a floor past now (rows stamped ahead of this
 * clock were deleted) raises it only to now -- and never lowers the mark,
 * one already past now (loaded while this clock is behind) included.
 * *@a capped (when not NULL) says whether the ceiling cut the floor.
 * @return The effective floor: *@a hw after the raise (min(@a floor_ms,
 * @a ceil_ms) when @a hw is NULL). */
extern int64_t rcv_floor_raise(int64_t *hw, int64_t floor_ms, int64_t ceil_ms,
                               int *capped);

/** The stored mark a restart keeps (R42): at most the later of the last
 * run's heartbeat @a alive_ms plus @a slack_ms -- the mark is written in
 * the heartbeat's batch, or by a raise at most about a heartbeat period
 * after it -- and this run's @a now_ms (a mark at or before now cannot put
 * the floor in the future).  With no heartbeat (@a alive_ms 0) only
 * @a now_ms bounds it.  A stored mark beyond the bound is corrupt or
 * forged: it is cut to the bound and *@a cut (when not NULL) set.
 * @return The mark to keep. */
extern int64_t rcv_floor_boot_bound(int64_t stored, int64_t alive_ms,
                                    int64_t slack_ms, int64_t now_ms, int *cut);

/** A meta row's value (the windows' heartbeat, the high-water floor):
 * @a ms as 8 little-endian bytes into @a out. */
extern void rcv_ms_pack(int64_t ms, unsigned char out[8]);

/** Parse a meta row's value: exactly 8 little-endian bytes.
 * @return 0 with *@a ms set, or -1 (NULL, or not 8 bytes; *@a ms
 * untouched). */
extern int rcv_ms_unpack(const unsigned char *buf, size_t len, int64_t *ms);

/** The channel half of the storage rule (W5 Task 13, R43): does a store
 * keep a channel's rows at all?  Not with +P (@a nostorage); and with
 * CHATHISTORY_REQUIRE_AUTH on (@a require_auth), only while the channel
 * has an authenticated member (@a authusers) or is +H (@a public_history).
 * The storage gate reads it, and so does the receive window: a window is
 * open only while it holds, so storage covers whatever a window claims.
 * @return 1 when rows are kept, 0 when every row is refused. */
extern int rcv_store_open(int require_auth, unsigned int authusers,
                          int public_history, int nostorage);

/** The write-forward's interest rule: does a server with no store forward
 * a channel row to a store (CH W)?  Only a row it made (@a ours: a local
 * client's line) or one for a channel a member of its own is in
 * (@a local_interest) -- the same two cases a store keeps a row for.  A row
 * it only relays toward other servers is not forwarded: their own servers
 * store or forward it (owner, 2026-12-06).
 * @return 1 to forward, 0 not to. */
extern int rcv_forward_wanted(int ours, int local_interest);

/** May the bouncer catch-up's next PM leg ask the other stores?  A PM leg
 * that asks waits for them before the next pair is read, so at most
 * @a max legs of one catch-up do (@a fed_legs have), and none after a leg
 * that waited out CHATHISTORY_TIMEOUT for a store that never answered
 * (@a timed_out): each later one would wait as long again.  A store that
 * is away is never asked and costs no wait, so a leg that is partial for
 * that reason alone is no input here and stops nothing.
 * @return 1 to ask, 0 for the local rows only. */
extern int rcv_pm_leg_may_federate(int fed_legs, int max, int timed_out);

/** What a bouncer catch-up leg that wants the other stores does about a
 * request slot.  It leaves the reserve free for on-demand pages, as
 * SEARCH's parts and REDACT lookups do: @a held says the request was kept
 * out, by the reserve or by the legs that wait ahead of it (0: not tried
 * yet, or it got a slot).  @a deadline is
 * the leg's absolute end of waiting (unix seconds; 0: it has not waited;
 * < 0: it may not wait at all), @a now the time.  A leg not held asks,
 * whatever its deadline: at or past it the leg is tried once more, and a
 * slot open then is its own -- the timeout that ends a wait is often the
 * one that frees the slot.  One held waits for a slot, unless it may not
 * wait or its wait has run out: then it goes with its local rows, partial,
 * unasked.
 * @return RCV_LEG_ASK, RCV_LEG_WAIT or RCV_LEG_LOCAL. */
enum { RCV_LEG_LOCAL = -1, RCV_LEG_WAIT = 0, RCV_LEG_ASK = 1 };
extern int rcv_catchup_leg_slot(int held, int64_t deadline, int64_t now);

/** May a receive window opening now start at the channel's creation?  Only
 * when this very join created it (@a creation_s, unix seconds, is set and
 * not before @a now_s), its one member's session is all that is there
 * (@a sole_session: nobody else could have spoken), and the storage rule has
 * held since the creation (@a store_shut 0, R43: rows refused while it did
 * not are not this store's to claim).  Otherwise a window opens
 * RCV_CLOSE_SLACK_MS after now. */
extern int rcv_creation_start_ok(int64_t creation_s, int64_t now_s,
                                 int sole_session, int store_shut);

#endif /* INCLUDED_chathistory_recv_h */
