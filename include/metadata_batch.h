/*
 * IRC - Internet Relay Chat, include/metadata_batch.h
 *
 * The pure decisions of the client batch type
 * evilnet.github.io/metadata-batch: which kind of line a held
 * METADATA line is, how many bytes it adds to the batch, and the
 * capability's value.  What a batch costs is the client-batch meter's
 * (batch_meter.h).  No ircd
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

enum md_batch_line {
  MD_BL_SET, MD_BL_SUB, MD_BL_UNSUB,
  MD_BL_BAD_TARGET,   /* a SET for another target; SUB/UNSUB in a batch that is not the client's own */
  MD_BL_INVALID       /* anything else */
};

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

#endif /* INCLUDED_metadata_batch_h */
