/*
 * IRC - Internet Relay Chat, include/metadata_batch.h
 *
 * The pure decisions of the client batch type
 * evilnet.github.io/metadata-batch: which kind of line a held
 * METADATA line is, how many bytes it adds to the batch, how long
 * the client waits before it may open another batch, and which lines
 * sent behind a failed batch are taken free (struct MdFailWindow) and
 * what the failure costs.  No ircd
 * dependencies, so the cmocka suite (ircd/test/metadata_batch_cmocka.c)
 * compiles it standalone.
 *
 * The caller (m_metadata) does the parts that need ircd state: it works
 * out whether the batch is the client's own and whether a line names
 * the batch's target, and it applies the lines when the batch closes.
 */
#ifndef INCLUDED_metadata_batch_h
#define INCLUDED_metadata_batch_h

#ifndef INCLUDED_stddef_h
#include <stddef.h>
#define INCLUDED_stddef_h
#endif
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>          /* time_t */
#define INCLUDED_sys_types_h
#endif

#include "batch_cooldown.h"

enum md_batch_line {
  MD_BL_SET, MD_BL_SUB, MD_BL_UNSUB,
  MD_BL_BAD_TARGET,   /* a SET for another target; SUB/UNSUB in a batch that is not the client's own */
  MD_BL_INVALID       /* anything else */
};

/** Seconds added to the client's fakelag per applied batch. */
#define MD_BATCH_FLAT_CHARGE MULTILINE_COOLDOWN_BASE

/** Classify one METADATA line held in a batch.
 * @param[in] parc Count of parv entries, as m_metadata() receives it.
 * @param[in] parv parv[1] is the target, parv[2] the subcommand
 *   (compared case-insensitively); parv[0] is the sender prefix.
 * @param[in] batch_is_self The batch's target is "*" or the client's nick.
 * @param[in] same_target parv[1] names the batch's target (the caller compares).
 * @param[in] subs_only The batch takes SUB and UNSUB only (one opened
 *   before registration): a SET is MD_BL_INVALID.
 * @return What the line is; MD_BL_INVALID when parc is too small to hold
 *   a subcommand or the subcommand is not SET, SUB or UNSUB (SET too
 *   when @a subs_only).
 */
enum md_batch_line md_batch_classify(int parc, char *const parv[],
                                     int batch_is_self, int same_target,
                                     int subs_only);

/** The value of the evilnet.github.io/metadata-batch capability:
 * "max-lines=<n>,max-bytes=<n>" and, when @a before_connect,
 * ",before-connect".  Negative numbers print as 0.
 * @param[out] buf Where to write; always terminated when buflen > 0.
 * @param[in] buflen Size of @a buf.
 * @param[in] max_lines METADATA_BATCH_MAX_LINES.
 * @param[in] max_bytes METADATA_BATCH_MAX_BYTES.
 * @param[in] before_connect Add the before-connect token.
 * @return The length written (what fits, not counting the terminator). */
int md_batch_cap_value(char *buf, size_t buflen, int max_lines,
                       int max_bytes, int before_connect);

/** Bytes a line adds to the batch: 8 for "METADATA" plus 1 + strlen for
 * each of parv[1..parc-1].  Never more than the specification's count.
 * @param[in] parc Count of parv entries.
 * @param[in] parv The line's parameters, parv[0] is not counted.
 * @return The byte count.
 */
size_t md_batch_line_bytes(int parc, char *const parv[]);

/** Seconds before the next metadata batch may open: priced as
 * multiline's (batch_cooldown_seconds()).
 * @param[in] total_bytes Bytes the batch added in all.
 * @param[in] discount METADATA_BATCH_COOLDOWN_DISCOUNT (clamped to 0..100).
 * @return (2 + total_bytes / 128) * discount / 100; 0 at discount 0.
 */
int md_batch_cooldown(size_t total_bytes, int discount);

/** What a failed metadata batch keeps, with its dead reference, so the
 * lines a client sent behind it are not charged one by one: the window.
 * Opened only by the failure of an opening that got past the
 * BATCH_RATE_LIMIT block (an accepted batch that failed, an opening
 * refused for the cooldown or for its target); closed when the dead
 * reference is written or cleared (con_dead_batch_set() /
 * con_dead_batch_clear()), by the batch's BATCH -, and by a line that
 * goes past either limit.  The fields other than @a open mean nothing
 * while it is closed. */
struct MdFailWindow {
  time_t at;          /**< When the batch failed */
  int max_lines;      /**< The max-lines the batch was under (for a refused opening, the one in effect then) */
  int max_bytes;      /**< Its max-bytes, likewise */
  int lines;          /**< Lines taken free since the failure */
  size_t bytes;       /**< Their counted bytes (md_batch_line_bytes()) */
  size_t held;        /**< Counted bytes the batch held when it failed (0 for a refused opening) */
  unsigned char open; /**< Lines tagged with the reference are taken free */
};

/** Open @a w for a batch that failed at @a at, under @a max_lines and
 * @a max_bytes, holding @a held counted bytes; nothing taken yet. */
void md_fail_window_open(struct MdFailWindow *w, time_t at, int max_lines,
                         int max_bytes, size_t held);

/** A METADATA line of @a line_bytes counted bytes tagged with the failed
 * batch's reference.  Taken free while @a w is open and, with it, no more
 * than max_lines lines and max_bytes counted bytes have arrived since the
 * failure; a line past either limit is not, and closes @a w for good.
 * @return 1 taken free (counted in @a w), 0 charged as any command. */
int md_fail_window_take(struct MdFailWindow *w, size_t line_bytes);

/** The failed batch's BATCH -<ref>: free once, while @a w is open; it
 * closes @a w.
 * @return 1 free, 0 charged as any command. */
int md_fail_window_end(struct MdFailWindow *w);

/** The metadata batch cooldown end after a failure: the later of
 * @a until and the failure time + batch_cooldown_seconds(held + bytes
 * taken since, @a discount).  0 seconds (discount 0, or a small total)
 * leaves @a until as it is; it never moves backwards.
 * @param[in] w The failed batch's window (read whether open or not).
 * @param[in] until The connection's cooldown end now.
 * @param[in] discount METADATA_BATCH_FAIL_COOLDOWN_DISCOUNT (clamped to 0..100).
 * @return The new cooldown end. */
time_t md_fail_cooldown_until(const struct MdFailWindow *w, time_t until,
                              int discount);

#endif /* INCLUDED_metadata_batch_h */
