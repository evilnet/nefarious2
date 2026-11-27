/*
 * IRC - Internet Relay Chat, include/metadata_batch.h
 *
 * The pure decisions of the client batch type
 * evilnet.github.io/metadata-batch: which kind of line a held
 * METADATA line is, how many bytes it adds to the batch, and how long
 * the client waits before it may open another batch.  No ircd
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
 * @return What the line is; MD_BL_INVALID when parc is too small to hold
 *   a subcommand or the subcommand is not SET, SUB or UNSUB.
 */
enum md_batch_line md_batch_classify(int parc, char *const parv[],
                                     int batch_is_self, int same_target);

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

#endif /* INCLUDED_metadata_batch_h */
