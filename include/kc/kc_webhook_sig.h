/*
 * kc_webhook_sig.h - signature check and replay ring for the webhook listener.
 *
 * The SPI signs every delivery: X-Webhook-Signature: t=<unix>,v1=<hex
 * HMAC-SHA256(secret, "<t>." + body)>.  Verify in constant time, within a
 * window, and remember event ids for as long as the window lets a captured
 * request pass, so it cannot be played back.  Pure: OpenSSL only, no ircd or libkc transport headers.
 */
#ifndef KC_WEBHOOK_SIG_H
#define KC_WEBHOOK_SIG_H

#include <stddef.h>

enum kc_sig_result {
    KC_SIG_OK = 0,
    KC_SIG_MISSING,     /* no X-Webhook-Signature header */
    KC_SIG_MALFORMED,   /* not t=<digits>,v1=<64 hex> */
    KC_SIG_STALE,       /* t outside now +/- window_s */
    KC_SIG_MISMATCH     /* digest differs, or no secret to verify against */
};

/* Verify header against body with secret.  window_s <= 0 disables the
 * time check.  On KC_SIG_OK, *t_out (if given) receives the header's t. */
enum kc_sig_result kc_webhook_sig_verify(const char *secret, const char *header,
                                         const char *body, size_t body_len,
                                         long long now, int window_s, long long *t_out);

/* "ok", "missing", "malformed", "stale", "mismatch". */
const char *kc_sig_result_name(enum kc_sig_result r);

/* The replay ring remembers every event id it accepted, with the newest
 * signature time accepted for it, until no copy of that delivery can still
 * pass the signature check: an entry is kept for twice the signature window
 * after its newest time (the second window also catches the sender's late
 * retries, which are answered and not acted on again).  It is not bounded by
 * a count of events, which would let a burst of newer events push out an id
 * whose signature is still fresh; it is bounded by KC_REPLAY_MAX live ids,
 * and past that a new id is refused (KC_RING_FULL: the sender retries)
 * rather than an id forgotten early.  The name is historic: it is a hash
 * table now. */
#define KC_REPLAY_BUCKETS 1024
#define KC_REPLAY_MAX     65536

struct kc_replay_entry;
struct kc_replay_ring {
    struct kc_replay_entry *bucket[KC_REPLAY_BUCKETS];
    size_t    count;           /* live ids */
    long long swept;           /* when expired ids were last dropped */
};

enum kc_ring_verdict {
    KC_RING_NEW = 0,     /* first sighting of the id: remembered */
    KC_RING_DUPLICATE,   /* same id, a newer signature: the sender signed it again (its retry); remembered */
    KC_RING_REPLAY,      /* same id, a signature no newer than the last accepted one: a copy played back */
    KC_RING_FULL         /* a new id, and KC_REPLAY_MAX ids are still live: not remembered, refuse it */
};

/* An empty ring.  Call once: on a ring in use it would leak and forget. */
void kc_replay_ring_init(struct kc_replay_ring *r);

/* Forget every id and free the memory; the ring is empty again. */
void kc_replay_ring_clear(struct kc_replay_ring *r);

/* Classify a request whose signature already verified, by its event id and
 * the signature's time t, at time now, with the signature window window_s
 * (<= 0: no window, so nothing expires).  Only a holder of the secret can
 * make a newer valid signature, so a known id with a newer t is the
 * sender's own retry (answer it, do not act again); anything not newer is a
 * replay.  NULL or empty ids are always new and are not remembered: the
 * caller decides whether to accept an event that names none. */
enum kc_ring_verdict kc_replay_ring_check(struct kc_replay_ring *r, const char *id, long long t,
                                          long long now, int window_s);

/* Drop an id the caller could not act on after all (the queue was full), so
 * the sender's retry is new rather than a duplicate that would be dropped. */
void kc_replay_ring_forget(struct kc_replay_ring *r, const char *id);

/* How many ids are remembered (expired ones not yet dropped included). */
size_t kc_replay_ring_count(const struct kc_replay_ring *r);

#endif /* KC_WEBHOOK_SIG_H */
