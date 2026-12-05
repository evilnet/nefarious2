/* include/batch_meter.h
 * The client-batch meter: a debt clock per account and per connection
 * for each kind of client batch (draft/multiline, the metadata batch).
 *
 * A clock ahead of now is a debt, draining one second per second.  A
 * batch is judged once, at its close, against the LARGER of its
 * account's debt and its connection's debt, and an admitted batch is
 * charged to both, so a debt cannot be shed by logging out, by a second
 * login, by a renamed account or by a full table.  A batch always fits
 * an empty meter; otherwise it is admitted while debt plus cost stays
 * within the window.  The check charges nothing: a refused batch, like
 * any batch that is not carried out, is charged by size by its caller
 * (batch_meter_dead()) before the wait is named.
 *
 * Pure: the caller supplies the clock (`now`), the window, the clamp and
 * the price; the module owns only the per-account table.  No struct
 * Client, no feature reads, no timers, no logging.  The account table is
 * modelled on fakelag.c's budgets[]: a fixed array, names folded with
 * ToLower and compared with ircd_strncmp() over their first ACCOUNTLEN
 * bytes (all a slot keeps), an entry live only while one of its clocks is
 * ahead of now, a dead slot reused (the account's own dead entry first),
 * never a live one evicted.
 *
 * Every function taking a clamp uses max(clamp, window).  A clock read
 * more than the clamp ahead of now (a wall clock stepped back) is re-based
 * to now + clamp where it is read, so that effect ends within the clamp's
 * seconds.  An account with no slot is judged on its connection's clock
 * alone.  Per server; nothing is sent between servers.
 */
#ifndef INCLUDED_batch_meter_h
#define INCLUDED_batch_meter_h
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>      /* time_t */
#define INCLUDED_sys_types_h
#endif
#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"      /* BUFSIZE */
#endif

/** The kinds of client batch the meter keeps a clock for. */
enum BatchMeterKind {
  BATCH_METER_MULTILINE = 0,   /**< draft/multiline */
  BATCH_METER_METADATA  = 1,   /**< evilnet.github.io/metadata-batch */
  BATCH_METER_KINDS     = 2
};

/** A connection's clocks, one pair per kind (zeroed = no debt).  A clock
 * ahead of now is a debt. */
struct BatchMeterClocks {
  time_t since[BATCH_METER_KINDS];  /**< the meter's: batches judged and
                                     * charged, dead charges too (they delay
                                     * the connection's own next batch) */
  time_t waste[BATCH_METER_KINDS];  /**< thrown-away input alone (dead
                                     * charges): bounds what is absorbed
                                     * without the ordinary clock to one
                                     * window's worth; never read or moved
                                     * by wait() or charge() */
};

/** What a line costs alone: lagmin + bytes/lagfactor whole seconds, 0
 * when lagfactor <= 0 (a class without fake lag pays nothing). */
extern int batch_meter_price(int lagmin, int lagfactor, unsigned int bytes);

/** What a dead line costs: max(1, bytes/lagfactor), 0 when
 * lagfactor <= 0. */
extern int batch_meter_dead_price(int lagfactor, unsigned int bytes);

/** The longest batch reference a client may use (m_batch.c,
 * is_valid_batch_reftag()). */
#define BATCH_METER_REF_MAX 64

/** The largest member of a draft/multiline batch as the parser hands it
 * to the handler, without its line ending (con_line_bytes): the largest
 * tag section a member may carry, "@batch=<reference>;"
 * "draft/multiline-concat " (a reference of BATCH_METER_REF_MAX bytes and
 * the space before the command: 95), and a body of BUFSIZE bytes -- the
 * bound recv_clip() and recv_line_overlong() (recv_classify.c) keep on a
 * client line's body, line ending excluded, so a PRIVMSG the server
 * accepts outside a batch fits in one: 95 + 512 = 607.  A member longer
 * than this fails its batch (m_batch.c, multiline_add_message()). */
#define BATCH_METER_ML_MEMBER_LINE \
  ((sizeof("@batch=") - 1) + BATCH_METER_REF_MAX \
   + (sizeof(";draft/multiline-concat ") - 1) + BUFSIZE)

/** The same member as sent, its line ending (CR LF) included: 609. */
#define BATCH_METER_ML_MEMBER_MAX (BATCH_METER_ML_MEMBER_LINE + 2)

/** An untagged opening line at its longest and the closing line, line
 * endings included: "BATCH +<reference> draft/multiline <target>" with a
 * reference of BATCH_METER_REF_MAX and a target of CHANNELLEN bytes (290),
 * and "BATCH -<reference>" (73): 363.  Tags on either line (the draft puts
 * client-only tags and a label on the opening) are not counted: they fall
 * into the receive queue's normal size. */
#define BATCH_METER_ML_ENDS \
  ((sizeof("BATCH +") - 1) + BATCH_METER_REF_MAX \
   + (sizeof(" draft/multiline ") - 1) + CHANNELLEN + 2 \
   + (sizeof("BATCH -") - 1) + BATCH_METER_REF_MAX + 2)

/** The largest member of a metadata batch
 * (evilnet.github.io/metadata-batch) as the parser hands it to the
 * handler, without its line ending (con_line_bytes): the one tag a member
 * may carry, "@batch=<reference> " (a reference of BATCH_METER_REF_MAX
 * bytes and the space before the command: 72), and a body of BUFSIZE
 * bytes, as for multiline (BATCH_METER_ML_MEMBER_LINE): 72 + 512 = 584.
 * A member longer than this fails its batch (m_metadata.c,
 * metadata_batch_take()). */
#define BATCH_METER_MD_MEMBER_LINE \
  ((sizeof("@batch=") - 1) + BATCH_METER_REF_MAX + (sizeof(" ") - 1) \
   + BUFSIZE)

/** The same member as sent, its line ending (CR LF) included: 586. */
#define BATCH_METER_MD_MEMBER_MAX (BATCH_METER_MD_MEMBER_LINE + 2)

/** An untagged opening line at its longest and the closing line, line
 * endings included: "BATCH +<reference> evilnet.github.io/metadata-batch
 * <target>" with a reference of BATCH_METER_REF_MAX and a target of
 * NICKLEN bytes -- an opening names the client itself, "*" or its own
 * nick, and is refused on anything else (m_metadata.c,
 * metadata_batch_open(); before registration "*" only, mr_batch()) --
 * (137), and "BATCH -<reference>" (73): 210.  Tags on either line are not
 * counted: they fall into the receive queue's normal size. */
#define BATCH_METER_MD_ENDS \
  ((sizeof("BATCH +") - 1) + BATCH_METER_REF_MAX \
   + (sizeof(" evilnet.github.io/metadata-batch ") - 1) + NICKLEN + 2 \
   + (sizeof("BATCH -") - 1) + BATCH_METER_REF_MAX + 2)

/** The most a room is ever taken to be (UINT_MAX / 2): the functions
 * below saturate there rather than wrap, whatever the settings. */
#define BATCH_METER_ROOM_MAX (~0u / 2)

/** The most wire bytes one maximum batch of each kind may carry: the
 * receive queue's room for one batch in flight (s_bsd.c, batch_room())
 * and batch_meter_clamp()'s price of one: max_lines of the kind's largest
 * member + its untagged opening line and its closing line.  Multiline:
 * BATCH_METER_ML_MEMBER_MAX and BATCH_METER_ML_ENDS -- 61,263 at 100
 * lines.  Metadata batch: BATCH_METER_MD_MEMBER_MAX and
 * BATCH_METER_MD_ENDS -- 58,810 at 100 lines.  It covers the members at
 * their largest, whatever they say: each kind's max-bytes leaves bytes
 * of a line uncounted (multiline counts only the text; the metadata batch
 * not the tags, a source, additional spaces, the colon or the line
 * ending), so it cannot tighten this, and neither function takes it.
 * Tags on the opening or closing line count against the queue's normal
 * size.  A negative setting counts as 0, and either result saturates at
 * BATCH_METER_ROOM_MAX instead of wrapping. */
extern unsigned int batch_meter_room_multiline(int max_lines);
extern unsigned int batch_meter_room_metadata(int max_lines);

/** The room one client batch in flight adds to a connection's receive
 * queue (s_bsd.c, batch_room()), from what the caller knows of each kind:
 * whether the client may send a batch of it (@a ml_may, @a md_may:
 * s_bsd.c, batch_kind_in_use()), whether a batch of it is in flight
 * (@a ml_flight, @a md_flight: one open, its opening waiting in the
 * queue, or its tail live), and its room (@a ml_room, @a md_room:
 * batch_meter_room_multiline() / _metadata()).
 * @return 0 when no batch of either kind is in flight; else the LARGER
 *   room over every kind the client may send or has in flight -- room for
 *   one batch, never the sum, whichever kind is in flight, so a client
 *   that keeps what it has sent within one batch of the largest size it
 *   may send stays within it. */
extern unsigned int batch_meter_room_in_flight(int ml_may, int ml_flight,
                                               unsigned int ml_room,
                                               int md_may, int md_flight,
                                               unsigned int md_room);

/** Is a line just taken from a user connection's receive queue an excess
 * flood (s_bsd.c, read_packet())?  The room of a batch in flight
 * (batch_meter_room_in_flight()) holds that batch, not ordinary lines
 * queued under it: yes when ALL of these hold --
 *  - @a in_flight: a client batch was in flight when the line was taken
 *    (one of either kind open, or either kind's tail live; an opening
 *    still waiting in the queue does not count);
 *  - the line is ordinary: not the open batch's own line (@a own), not a
 *    dead line (@a dead), not a BATCH command (@a batch_cmd);
 *  - the queue still holds more than its normal size (@a queued bytes
 *    left behind the line, @a normal its normal size).
 * A client that sends nothing but its batch while one is in flight is
 * never one. */
extern int batch_meter_line_floods(int in_flight, int own, int dead,
                                   int batch_cmd, unsigned int queued,
                                   unsigned int normal);

/** The largest a debt is ever taken to be: max(window, the price of one
 * maximum batch = max_lines*lagmin + room/lagfactor + max_lines), or
 * window when lagfactor <= 0.  A wall clock stepped back cannot lock an
 * account out for longer than this. */
extern int batch_meter_clamp(int window, int max_lines, unsigned int room,
                             int lagmin, int lagfactor);

/** Would a batch of @a kind costing @a cost be admitted now?
 * The debt judged is the larger of @a account's and @a conn's, each read
 * as min(since - now, clamp), never below 0.  Admitted when window <= 0,
 * cost <= 0, the debt is 0, or debt + cost <= window.  Charges nothing,
 * admitted or refused.  The one change it makes, and only with window > 0
 * and cost > 0: the connection's clock of @a kind and the account's, when
 * found more than @a clamp ahead (a wall clock stepped back), are re-based
 * to now + clamp, so a refusal cannot keep such a debt and a stepped-back
 * entry dies within @a clamp seconds.  A check with cost <= 0 touches no
 * clock.
 * @param[in,out] conn The connection's clocks (NULL: none).
 * @param[in] account The account name, or NULL / "" for none.
 * @return 0 when admitted, else the seconds until this same batch would
 *   be admitted as things stand: the debt when cost > window, else
 *   debt + cost - window. */
extern int batch_meter_wait(struct BatchMeterClocks *conn,
                            const char *account, enum BatchMeterKind kind,
                            int cost, int window, int clamp, time_t now);

/** Charge an admitted batch.  When window > 0 and cost > 0, the
 * connection's clock and the account's each become
 * max(since, now) + cost, a debt above @a clamp first taken as the clamp.
 * An account with no room in the table is charged on the connection's
 * clock only. */
extern void batch_meter_charge(struct BatchMeterClocks *conn,
                               const char *account, enum BatchMeterKind kind,
                               int cost, int window, int clamp, time_t now);

/** Charge a dead charge of @a cost (input read and thrown away) to the
 * connection only (never the account).  When window > 0 and cost > 0:
 * (1) the meter clock (since[kind], re-based to @a clamp) moves to
 * min(debt + cost, window) ahead of now when it stands below the window
 * (never pulled back from beyond it) -- this delays only the connection's
 * own next batch and has no bearing on the return; (2) the waste clock
 * (waste[kind], re-based to the window, its clamp) absorbs
 * min(cost, window - its debt) and moves by that much.
 * @return The part of @a cost the waste clock did NOT absorb -- what
 *   exceeds one window's worth of thrown-away input, never forgiven (the
 *   caller charges the ordinary fake-lag clock for it): 0 when all fit;
 *   cost when the window is <= 0 (nothing changes then).  0 for
 *   cost <= 0. */
extern int batch_meter_dead(struct BatchMeterClocks *conn,
                            enum BatchMeterKind kind, int cost, int window,
                            int clamp, time_t now);

/** Is @a line (of @a len bytes, not necessarily NUL-terminated) the
 * opening of a client batch the meter covers?
 * "[@tags ][:prefix ]BATCH +<ref> <type> <target>..." with a non-empty
 * ref, a target present, and type (case-insensitive) "draft/multiline"
 * or "evilnet.github.io/metadata-batch".
 * @return 1 + the batch's BatchMeterKind, or 0. */
extern int batch_meter_opener_kind(const char *line, unsigned int len);

/** Forget every account (tests). */
extern void batch_meter_test_reset(void);

#endif /* INCLUDED_batch_meter_h */
