/*
 * webpush_expiry.c - pure decision logic for stale webpush subscriptions.
 *
 * See webpush_expiry.h for the record format and the re-arming contract.
 *
 * Kept free of ircd dependencies so ircd/test can link it directly.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "webpush_expiry.h"

long long webpush_armed_at(const char *stored)
{
  const char *p1, *p2, *p3;
  char buf[24];
  size_t len;
  unsigned long long val;

  if (!stored)
    return 0;

  p1 = strchr(stored, '|');
  if (!p1)
    return 0;
  p2 = strchr(p1 + 1, '|');
  if (!p2)
    return 0;
  p3 = strchr(p2 + 1, '|');
  if (!p3)
    return 0;  /* old-format record: no arming timestamp */

  /* The field ends at the next '|': records since the key ring carry the
   * VAPID key id after it ("endpoint|p256dh|auth|armed|keyid"), and an
   * 87-character key id made the whole tail too long to parse, so every
   * such record read as timestamp-less and was never swept. */
  len = strcspn(p3 + 1, "|");
  if (len == 0 || len >= sizeof(buf))
    return 0;

  memcpy(buf, p3 + 1, len);
  buf[len] = '\0';

  /* Digits only, the whole field: a sign, a prefix ("123abc") or a
   * value past what a time_t comparison can take is garbage, not a time
   * (and an absent time is never swept). */
  if (strspn(buf, "0123456789") != len)
    return 0;
  errno = 0;
  val = strtoull(buf, NULL, 10);
  if (errno != 0 || val > WEBPUSH_ARMED_MAX)
    return 0;

  return (long long)val;
}

int webpush_expired(long long armed, time_t now, long long max_age)
{
  if (armed <= 0 || max_age <= 0)
    return 0;

  /* now - max_age cannot overflow (max_age > 0); armed + max_age can. */
  return armed <= (long long)now - max_age;
}

long long webpush_time_parse(const char *text)
{
  size_t len;
  unsigned long long val;

  if (!text)
    return 0;
  len = strlen(text);
  if (len == 0 || len > 20 || strspn(text, "0123456789") != len)
    return 0;
  errno = 0;
  val = strtoull(text, NULL, 10);
  if (errno != 0 || val > WEBPUSH_ARMED_MAX)
    return 0;
  return (long long)val;
}

int webpush_removal_refuses(long long removed, long long armed)
{
  if (removed <= 0)
    return 0;
  return armed <= removed;   /* an absent arming time (<= 0) too */
}

/** The furthest ahead of this server's clock a peer's time is believed
 * (m_webpush.c takes a later arming time as now). */
#define WEBPUSH_CLOCK_AHEAD 86400

long long webpush_removal_time(long long now, long long armed)
{
  if (armed > now && armed - now <= WEBPUSH_CLOCK_AHEAD)
    return armed;
  return now;
}

long long webpush_rearm_time(long long now, long long removed)
{
  if (removed >= now)
    return removed + 1;
  return now;
}

int webpush_removal_spent(long long removed, time_t now, long long max_age)
{
  return webpush_expired(removed, now, max_age);
}
