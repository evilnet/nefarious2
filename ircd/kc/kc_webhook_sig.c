/*
 * kc_webhook_sig.c - signature check and replay ring for the webhook listener.
 * See kc/kc_webhook_sig.h.  Pure: OpenSSL and libc only.
 */
#include <kc/kc_webhook_sig.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

enum kc_sig_result kc_webhook_sig_verify(const char *secret, const char *header,
                                         const char *body, size_t body_len,
                                         long long now, int window_s, long long *t_out)
{
    const char *p, *v;
    char tbuf[24];
    size_t i, tl;
    long long t;
    unsigned char given[32], mac[32];
    size_t mac_len = 0;
    EVP_MAC *hmac;
    EVP_MAC_CTX *ctx;
    OSSL_PARAM params[2];
    int ok;

    if (!secret || !secret[0])
        return KC_SIG_MISMATCH;
    if (!header || !header[0])
        return KC_SIG_MISSING;

    /* t=<digits>,v1=<64 hex>: the shape is checked before anything touches
     * the key, and the window before the HMAC (a stale request is cheap to
     * refuse). */
    if (strncmp(header, "t=", 2) != 0)
        return KC_SIG_MALFORMED;
    p = header + 2;
    for (tl = 0; p[tl] && p[tl] != ','; tl++) {
        if (!isdigit((unsigned char)p[tl]) || tl >= sizeof(tbuf) - 1)
            return KC_SIG_MALFORMED;
    }
    if (tl == 0 || p[tl] != ',')
        return KC_SIG_MALFORMED;
    memcpy(tbuf, p, tl);
    tbuf[tl] = '\0';
    t = strtoll(tbuf, NULL, 10);
    v = p + tl + 1;
    if (strncmp(v, "v1=", 3) != 0)
        return KC_SIG_MALFORMED;
    v += 3;
    if (strlen(v) != 64)
        return KC_SIG_MALFORMED;
    for (i = 0; i < 32; i++) {
        int hi = hexval(v[2 * i]), lo = hexval(v[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return KC_SIG_MALFORMED;
        given[i] = (unsigned char)(hi * 16 + lo);
    }
    if (window_s > 0 && (now - t > window_s || t - now > window_s))
        return KC_SIG_STALE;

    /* HMAC-SHA256 through EVP_MAC (OpenSSL 3): the HMAC_CTX calls are
     * deprecated since 3.0.  Streaming, so the body is not copied. */
    hmac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    ctx = hmac ? EVP_MAC_CTX_new(hmac) : NULL;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                 (char *)"SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();
    ok = ctx
        && EVP_MAC_init(ctx, (const unsigned char *)secret, strlen(secret), params) == 1
        && EVP_MAC_update(ctx, (const unsigned char *)tbuf, tl) == 1
        && EVP_MAC_update(ctx, (const unsigned char *)".", 1) == 1
        && EVP_MAC_update(ctx, (const unsigned char *)body, body_len) == 1
        && EVP_MAC_final(ctx, mac, &mac_len, sizeof(mac)) == 1;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(hmac);
    if (!ok)
        return KC_SIG_MISMATCH;
    if (mac_len != 32 || CRYPTO_memcmp(mac, given, 32) != 0)
        return KC_SIG_MISMATCH;
    if (t_out)
        *t_out = t;
    return KC_SIG_OK;
}

const char *kc_sig_result_name(enum kc_sig_result r)
{
    switch (r) {
    case KC_SIG_OK:        return "ok";
    case KC_SIG_MISSING:   return "missing";
    case KC_SIG_MALFORMED: return "malformed";
    case KC_SIG_STALE:     return "stale";
    case KC_SIG_MISMATCH:
    default:               return "mismatch";
    }
}

struct kc_replay_entry {
    struct kc_replay_entry *next;
    long long t;               /* newest signature time accepted for the id */
    char      id[];            /* the whole id: a cut one could match another event's */
};

static unsigned int replay_hash(const char *id)
{
    unsigned int h = 2166136261u;      /* FNV-1a */
    while (*id) {
        h ^= (unsigned char)*id++;
        h *= 16777619u;
    }
    return h % KC_REPLAY_BUCKETS;
}

/* An entry may go once no copy of its delivery can pass the signature
 * check: a copy carries a signature time no newer than e->t, and that is
 * refused as stale after e->t + window_s.  Kept a second window longer for
 * the sender's late retries. */
static int replay_expired(const struct kc_replay_entry *e, long long now, int window_s)
{
    return window_s > 0 && now - e->t > 2LL * window_s;
}

static void replay_sweep(struct kc_replay_ring *r, long long now, int window_s)
{
    struct kc_replay_entry **pp, *e;
    int b;

    if (window_s <= 0 || now == r->swept)
        return;                         /* at most once a second */
    r->swept = now;
    for (b = 0; b < KC_REPLAY_BUCKETS; b++) {
        pp = &r->bucket[b];
        while ((e = *pp) != NULL) {
            if (replay_expired(e, now, window_s)) {
                *pp = e->next;
                free(e);
                r->count--;
            } else {
                pp = &e->next;
            }
        }
    }
}

void kc_replay_ring_init(struct kc_replay_ring *r)
{
    memset(r, 0, sizeof(*r));
}

void kc_replay_ring_clear(struct kc_replay_ring *r)
{
    struct kc_replay_entry *e, *next;
    int b;

    if (!r)
        return;
    for (b = 0; b < KC_REPLAY_BUCKETS; b++)
        for (e = r->bucket[b]; e; e = next) {
            next = e->next;
            free(e);
        }
    kc_replay_ring_init(r);
}

enum kc_ring_verdict kc_replay_ring_check(struct kc_replay_ring *r, const char *id, long long t,
                                          long long now, int window_s)
{
    struct kc_replay_entry *e;
    unsigned int h;
    size_t len;

    if (!r || !id || !id[0])
        return KC_RING_NEW;
    replay_sweep(r, now, window_s);
    h = replay_hash(id);
    for (e = r->bucket[h]; e; e = e->next) {
        if (strcmp(e->id, id) != 0)
            continue;
        if (replay_expired(e, now, window_s))
            break;                      /* not swept yet this second: as good as gone */
        if (t > e->t) {
            e->t = t;                   /* the sender signed it again: its retry */
            return KC_RING_DUPLICATE;
        }
        return KC_RING_REPLAY;          /* no newer than the last accepted copy */
    }
    if (e) {                            /* an expired entry for this id: reuse it */
        e->t = t;
        return KC_RING_NEW;
    }
    if (r->count >= KC_REPLAY_MAX)
        return KC_RING_FULL;
    len = strlen(id);
    e = malloc(sizeof(*e) + len + 1);
    if (!e)
        return KC_RING_FULL;
    memcpy(e->id, id, len + 1);
    e->t = t;
    e->next = r->bucket[h];
    r->bucket[h] = e;
    r->count++;
    return KC_RING_NEW;
}

void kc_replay_ring_forget(struct kc_replay_ring *r, const char *id)
{
    struct kc_replay_entry **pp, *e;

    if (!r || !id || !id[0])
        return;
    for (pp = &r->bucket[replay_hash(id)]; (e = *pp) != NULL; pp = &e->next) {
        if (strcmp(e->id, id) == 0) {
            *pp = e->next;
            free(e);
            r->count--;
            return;
        }
    }
}

size_t kc_replay_ring_count(const struct kc_replay_ring *r)
{
    return r ? r->count : 0;
}
