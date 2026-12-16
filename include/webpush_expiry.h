/*
 * webpush_expiry.h - pure decision logic for stale webpush subscriptions.
 *
 * Subscription records persist as "endpoint|p256dh|auth|armed", where
 * `armed` is the unix second of the last WEBPUSH REGISTER.  Where clients
 * re-arm on every login, a record not re-armed within the expiry window
 * (FEAT_WEBPUSH_EXPIRE) belongs to a device that has not run the client
 * since before the window began and is presumed gone.  The window is 0,
 * never, unless it is configured: expiry rests on that re-arming, and a
 * client that registers once and never again would lose a working
 * subscription.
 *
 * Both functions are pure (no ircd dependencies) and unit-tested in
 * ircd/test/webpush_expiry_cmocka.c.
 */
#ifndef INCLUDED_webpush_expiry_h
#define INCLUDED_webpush_expiry_h

#include <time.h>

/** Extract the arming timestamp (unix seconds) from a stored subscription
 * record ("endpoint|p256dh|auth|armed").  Returns 0 for old-format records
 * without a timestamp — they are never swept; the client stamps them on
 * its next REGISTER — and for malformed timestamp fields. */
long long webpush_armed_at(const char *stored);

/** The largest arming time webpush_armed_at() accepts (the end of the
 * year 9999); anything larger reads as absent. */
#define WEBPUSH_ARMED_MAX 253402300799ULL

/** 1 when a record armed at `armed` was not re-armed within `max_age`
 * seconds by `now` and should be removed.  Timestamp-less records
 * (armed <= 0) and disabled windows (max_age <= 0) never expire. */
int webpush_expired(long long armed, time_t now, long long max_age);

/*
 * Removals.  An UNREGISTER (or a push service's "gone") leaves a removal
 * marker for the subscription: the unix second it was removed at.  A copy
 * of the record that another server still holds -- it was split, down or
 * behind a burst gate when the removal was sent -- is then refused when
 * that server sends it, instead of bringing the subscription back.  The
 * marker and the record are ordered by their two times, the same on every
 * server, so every server reaches the same answer:
 *
 *  - a record armed at or before the removal is refused (the removal
 *    wins a tie);
 *  - a copy whose age is unknown (no arming time) is never newer than a
 *    removal: refused where a marker is held, and kept as unknown where
 *    none is, so that it is refused by the next server that holds one;
 *  - a record armed after it is a REGISTER the removal did not see: it is
 *    taken, and the marker has done its work.
 *
 * So that the order holds when two servers' clocks disagree, or when both
 * happen within one second, a removal is never timed before the record it
 * removes (webpush_removal_time()) and a REGISTER never at or before the
 * removal it follows (webpush_rearm_time()).
 */

/** A unix time written as decimal digits, the whole string, at most
 * WEBPUSH_ARMED_MAX: a marker's stored value, a WP U line's removal
 * time.  Returns 0 for NULL, an empty string and anything else. */
long long webpush_time_parse(const char *text);

/** 1 when a removal made at `removed` refuses a record whose arming time
 * is `armed`: the record is no newer than the removal.  A record that
 * says no arming time (armed <= 0) cannot show that it is newer and is
 * refused.  No removal (removed <= 0) refuses nothing. */
int webpush_removal_refuses(long long removed, long long armed);

/** The time to record for a removal made at `now` of a record armed at
 * `armed` (0 or less: none held, or one with no arming time): `now`, or
 * `armed` when that is ahead of the clock (the record was armed on a
 * server whose clock is ahead of this one's), so that every server sees
 * the removal as no older than the record.  An arming time more than a
 * day ahead is not a time to carry on: `now`. */
long long webpush_removal_time(long long now, long long armed);

/** The arming time of a REGISTER made at `now` of a subscription removed
 * at `removed` (0 or less: no marker): `now`, or one second after the
 * removal when the clock has not passed it, so that the registration is
 * newer than the removal it follows on every server. */
long long webpush_rearm_time(long long now, long long removed);

/** 1 when a removal marker made at `removed` has no more work to do at
 * `now`: every record it could refuse is expired here anyway.  A record
 * it refuses was armed at or before `removed`, so with a lifetime
 * (`max_age` > 0) that is once `removed` itself is `max_age` old.  With
 * no lifetime a record never expires and the marker is never spent: no
 * time bound applies, only the number an account may hold. */
int webpush_removal_spent(long long removed, time_t now, long long max_age);

#endif /* INCLUDED_webpush_expiry_h */
