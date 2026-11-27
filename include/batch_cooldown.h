/** @file
 * @brief The price of a batch for the metadata batch's cooldown: the
 * price multiline's cooldown had (multiline's batches are judged by the
 * client-batch meter now, batch_meter.h, and have no cooldown).  Pure; no
 * ircd headers.
 *
 * A batch of total_bytes costs raw = BASE + total_bytes / BYTES_PER_SEC
 * seconds, applied = raw * discount / 100 (integer division; the
 * discount is an operator setting clamped to 0..100).  A discount of 0
 * is the operator override: no cooldown and no flat charge.  An applied
 * value of 0 (a small batch under a small discount) starts no cooldown.
 */
#ifndef INCLUDED_batch_cooldown_h
#define INCLUDED_batch_cooldown_h

#define MULTILINE_COOLDOWN_BASE          2       /* seconds, flat per-batch component */
#define MULTILINE_COOLDOWN_BYTES_PER_SEC 128     /* roughly 1 sec per 128 bytes of batch */

/** Clamp an operator discount to 0..100. */
static inline int batch_cooldown_discount(int discount)
{
  return discount < 0 ? 0 : (discount > 100 ? 100 : discount);
}

/** Seconds of cooldown an applied batch of total_bytes starts.
 * @param[in] total_bytes Counted bytes of the batch.
 * @param[in] discount Operator discount (clamped to 0..100).
 * @return (BASE + total_bytes / BYTES_PER_SEC) * discount / 100.
 */
static inline int batch_cooldown_seconds(int total_bytes, int discount)
{
  return ((MULTILINE_COOLDOWN_BASE
           + (total_bytes / MULTILINE_COOLDOWN_BYTES_PER_SEC))
          * batch_cooldown_discount(discount)) / 100;
}

#endif /* INCLUDED_batch_cooldown_h */
