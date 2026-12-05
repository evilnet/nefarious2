/*
 * IRC - Internet Relay Chat, include/m_batch.h
 *
 * Public API for multiline batch helpers exposed across translation
 * units.  Most of m_batch.c is private; this header surfaces only the
 * pieces other modules need to call.
 */
#ifndef INCLUDED_m_batch_h
#define INCLUDED_m_batch_h

#include <stddef.h>   /* size_t */
#include <stdint.h>   /* uint64_t */
#ifndef INCLUDED_batch_meter_h
#include "batch_meter.h"   /* enum BatchMeterKind */
#endif

struct Client;
struct Connection;
struct Channel;
struct SLink;

/** The account a client batch of @a cptr is judged and charged under:
 * cli_account once registered with one (IsAccount), else cli_saslaccount
 * after a completed SASL login before registration (IsSASLComplete, not
 * empty), else NULL (the connection's clock alone). */
extern const char *batch_meter_account(struct Client *cptr);

/** The meter's window for @a kind, in seconds (its setting:
 * MULTILINE_METER_WINDOW, METADATA_BATCH_METER_WINDOW); 0 = that kind's
 * meter is off. */
extern int batch_meter_window(enum BatchMeterKind kind);

/** batch_meter_clamp() for @a kind: its window, its batch limits and
 * @a cptr's class lag values as the fake-lag charge resolves them (2 and
 * 120 when unset, and before registration). */
extern int batch_meter_clamp_for(struct Client *cptr, enum BatchMeterKind kind);

/** Send a truncated-preview + paste-URL fallback for a multiline batch
 * to a single recipient.  See send_multiline_fallback's docblock in
 * ircd/m_batch.c for full parameter semantics.  Used by both m_batch.c
 * itself and the BX M (multiline alias echo) receive handler in
 * bouncer_session.c when a remote alias lacks draft/multiline cap.
 */
extern void send_multiline_fallback(struct Client *sptr, struct Client *to,
                                     struct Client *acptr, const char *msgid,
                                     struct SLink *messages, int total_lines,
                                     int is_channel, struct Channel *chptr,
                                     const char *paste_url_str,
                                     const char *client_tags, int is_notice,
                                     uint64_t time_ms);

/** The BATCH + opener tags of a multiline batch delivered to \a to that
 * answers none of its commands (a BX M session echo): time, msgid,
 * account, client-only tags, on \a to's caps; never nested in a batch it
 * has open, never labeled.  \a time_ms 0 = now.  Returns the bytes
 * written, 0 for none (m_batch.c). */
extern int format_batch_open_tags_delivered(char *buf, size_t buflen,
                                            struct Client *to,
                                            struct Client *from,
                                            uint64_t time_ms,
                                            const char *msgid,
                                            const char *ctags);

/** The BX M start line with the body "@<ctags>" parameter: batch id,
 * destination, the primary's numeric (two %s), P|O, target nick, msgid,
 * client tags, first line.  One literal for the fit check and the send
 * (emit_bxm_to_remote_member, m_batch.c); send_s2s_tags_cmocka checks it
 * measures the text. */
#define BXM_START_CTAGS_FMT "M +%s %s %s%s %s %s %s @%s :%s"

/** Add a PRIVMSG/NOTICE line to @a sptr's open client multiline batch
 * (m_batch.c). */
extern int multiline_add_message(struct Client *sptr, const char *target,
                                 const char *text, int concat, int is_notice);

/** Free any S2S multiline batches buffered against \a link.
 * Called from exit_one_client when a directly-connected server exits,
 * so partially-accumulated batches whose terminating ML "-" token will
 * never arrive don't leak their slots in the per-link batch array.
 */
extern void s2s_multiline_cleanup_link(struct Client *link);

/** Fail @a cptr's open client multiline batch with FAIL BATCH
 * MULTILINE_INVALID (a line of it was cut); it stops (ml_batch_stopped()). */
extern void multiline_fail_batch(struct Client *cptr);

/** Fail @a cptr's open client multiline batch: a line that is not part of
 * it was taken while it was open (parse_client() decides which; the
 * client-batch draft: none may be sent until the batch is closed).  FAIL
 * BATCH MULTILINE_INVALID, no context parameter, the reference named in
 * the description, under the batch's label; it stops (ml_batch_stopped():
 * charged by size, its tail begun).  No-op without an open batch. */
extern void multiline_foreign_line(struct Client *cptr);

/** Stop @a cptr's open client multiline batch where there is no socket to
 * tell (a ghost at its revive): nothing sent, charged by size, no tail
 * begun; no dead reference nor live tail (either kind's) kept. */
extern void multiline_discard_batch(struct Client *cptr);

/** How a client multiline batch that stops before its end -- its lines may
 * still be arriving -- ends without being delivered (a batch that ends at
 * its BATCH - without being delivered ends in m_batch.c's
 * ml_batch_closed_unsent(), one with no socket in
 * multiline_discard_batch(): neither begins a tail).
 * Sends FAIL BATCH <code> [<ref>] :<text> under the batch's label when
 * @a code is non-NULL and there is a socket: @a ref is the FAIL's context
 * parameter (a reference, a limit), NULL for none; charges what was read
 * for it once -- its members' dead price through batch_meter_dead() (the
 * connection's multiline meter clock, and its clock for thrown-away input,
 * which absorbs one window's worth), and the share of their ordinary
 * price that clock did not absorb to the ordinary fake-lag clock;
 * begins its tail (con_batch_tail); clears it. */
extern void ml_batch_stopped(struct Client *cptr, const char *ref,
                             const char *code, const char *text);

/** Is the line being parsed (command @a cmd, unsplit parameters
 * @a params) a dead line of draft/multiline for @a cptr?  1 when the
 * client uses draft/multiline (or its multiline tail is live) and either
 * a PRIVMSG/NOTICE carries a batch tag naming anything but the open
 * multiline batch, or a BATCH -<ref> does not name the open multiline
 * batch -- in both cases unless the reference is an open batch of another
 * kind (the metadata batch), whose line it is.  Pure: changes nothing but
 * an expired tail. */
extern int multiline_dead_line(struct Client *cptr, const char *cmd,
                               const char *params);

/** Is @a cptr's multiline tail live (con_batch_tail; it is ended here once
 * client_batch_timeout() seconds have passed)? */
extern int multiline_tail_live(struct Client *cptr);

/** Is @a cptr's metadata batch tail live (as multiline_tail_live())? */
extern int metadata_tail_live(struct Client *cptr);

/** Is @a sptr, a connection not yet registered, inside the window of the
 * metadata batch's before-connect token, where mr_batch() takes a batch:
 * METADATA_BATCH_BEFORE_CONNECT on, the capability usable, a login
 * completed by SASL on this connection (not by REGISTER), and no CAP END
 * yet? */
extern int md_batch_prereg_window(struct Client *sptr);

/** Is @a cptr's tail of @a kind live (con_batch_tail == 1 + @a kind; an
 * expired one is ended here)? */
extern int batch_tail_live(struct Client *cptr, enum BatchMeterKind kind);

/** Begin @a con's tail of @a kind (con_batch_tail): the lines a client
 * sends behind a batch that stopped stay dead lines of that kind, with or
 * without its capability, until the tail ends. */
extern void batch_tail_start(struct Connection *con, enum BatchMeterKind kind);

/** The least CLIENT_BATCH_TIMEOUT acts as: a setting below it (0 and
 * negatives included) acts as it, so no setting means "never". */
#define CLIENT_BATCH_TIMEOUT_MIN 1

/** Seconds an open client batch may stay open, and a dead-line tail may
 * last: CLIENT_BATCH_TIMEOUT, or CLIENT_BATCH_TIMEOUT_MIN when that is
 * below it.  The setting itself is not rewritten. */
extern int client_batch_timeout(void);

/** draft/multiline goes inert for @a cptr (cap_dependents_drop(), before
 * the CAP ACK) with a batch open: FAIL BATCH MULTILINE_INVALID (no context
 * parameter; the description names the reference), under the batch's
 * label when @a labels_stay, and the batch stops. */
extern void multiline_cap_dropped(struct Client *cptr, int labels_stay);

/** Free the lines of a multiline batch a freed Connection still had open
 * (list.c, dealloc_connection()). */
struct Connection;
extern void multiline_free_connection(struct Connection *con);

/** Free any S2S multiline batches whose original sender is exiting.
 * Called from exit_one_client for every exiting user, so a batch whose
 * sender QUITs mid-stream doesn't leave batch->sender dangling for
 * deliver_s2s_multiline_batch to read (UAF).
 */
extern void s2s_multiline_cleanup_sender(struct Client *sender);

#endif /* INCLUDED_m_batch_h */
