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
 * within the window.  A refusal charges nothing.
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

/** The kinds of client batch the meter keeps a clock for. */
enum BatchMeterKind {
  BATCH_METER_MULTILINE = 0,   /**< draft/multiline */
  BATCH_METER_METADATA  = 1,   /**< evilnet.github.io/metadata-batch */
  BATCH_METER_KINDS     = 2
};

/** A connection's clocks, one per kind (zeroed = no debt).  A clock
 * ahead of now is a debt. */
struct BatchMeterClocks {
  time_t since[BATCH_METER_KINDS];
};

/** What a line costs alone: lagmin + bytes/lagfactor whole seconds, 0
 * when lagfactor <= 0 (a class without fake lag pays nothing). */
extern int batch_meter_price(int lagmin, int lagfactor, unsigned int bytes);

/** What a dead line costs: max(1, bytes/lagfactor), 0 when
 * lagfactor <= 0. */
extern int batch_meter_dead_price(int lagfactor, unsigned int bytes);

/** The most wire bytes one maximum batch of each kind may carry, for
 * batch_meter_clamp(): max_lines*307 + max_bytes + 362 (multiline), and
 * max_lines*75 + max_bytes + 245 (metadata batch). */
extern unsigned int batch_meter_room_multiline(int max_lines, int max_bytes);
extern unsigned int batch_meter_room_metadata(int max_lines, int max_bytes);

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
 * admitted or refused.  The one change it makes: the connection's clock
 * of @a kind and the account's, when found more than @a clamp ahead (a
 * wall clock stepped back), are re-based to now + clamp, so a refusal
 * cannot keep such a debt and a stepped-back entry dies within @a clamp
 * seconds.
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

/** Absorb a dead charge of @a cost on the connection's clock only (never
 * the account's), as far as it fits under the window.  When window > 0,
 * the clock is first re-based to now + clamp if it stands further out (a
 * wall clock stepped back); then, when the debt is below the window, it
 * moves to min(debt + cost, window) ahead of now.
 * @return The part of @a cost NOT absorbed, never forgiven (the caller
 *   charges the ordinary fake-lag clock for it): 0 when all of it fit;
 *   cost - (window - debt) when only part fit (the clock ends exactly one
 *   window ahead); cost when the clock was already a full window ahead or
 *   the window is <= 0 (nothing changes then).  0 for cost <= 0.  A debt
 *   between the window and the clamp (after an oversize batch) is
 *   legitimate: nothing fits under it. */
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
