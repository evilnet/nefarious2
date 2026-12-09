/*
 * IRC - Internet Relay Chat, ircd/sasl_auth.c
 * Copyright (C) 2026 Afternet Development
 *
 * Local SASL authentication via Keycloak (libkc).
 * Handles SASL PLAIN directly in the IRCd without relaying through X3 services.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 1, or (at your option)
 * any later version.
 */
#include "config.h"

#include "sasl_auth.h"
#include "capab.h"
#include "channel.h"
#include "chathistory_presence.h"
#include "client.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "random.h"
#include "send.h"
#include "history.h"
#include "account_id.h"
#include "bouncer_session.h"
#include "bouncer_rebind_auth.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_user.h"
#include "metadata.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <string.h>
#include <stdlib.h>

#ifdef USE_LIBKC
#include <kc/kc_keycloak.h>
#include <kc/kc_jwt.h>
#endif

/* Forward declarations */
static void sasl_local_timeout_cb(struct Event *ev);
#ifdef USE_LIBKC
static void sasl_health_cb(int result, const struct kc_access_token *token, void *data);
static void sasl_abort_from_kc(struct Client *acptr);
#endif

/* ==================================================================
 * Login identity resolution — SASL authzid allowlist gate (F-A1)
 * ================================================================== */

/** Resolve the identity to authenticate as, enforcing the authzid allowlist.
 * Honors a client-asserted authzid only when it differs from the KC-verified
 * id AND that verified id is on FEAT_SASL_TRUSTED_AUTHZID; otherwise ignores
 * the authzid and authenticates as the verified id (closes F-A1). */
static const char *sasl_resolve_login_identity(struct SASLSession *session,
                                               const char *verified_id)
{
  if (session->authzid[0]
      && 0 != ircd_strcmp(session->authzid, verified_id)
      && csv_contains_token(feature_str(FEAT_SASL_TRUSTED_AUTHZID), verified_id))
    return session->authzid;
  return verified_id;
}

/* ==================================================================
 * The end of an exchange: registration goes on
 * ================================================================== */

/** The exchange no longer holds registration: let it go on, here.
 * Registration waits while an exchange is in flight (AR_SASL_PENDING), so
 * a client that sent CAP END before its last AUTHENTICATE line registers
 * when the exchange ends, and registration can exit it (a K-line, a
 * SASL-required class, a full class) or free it (a bouncer revive moves
 * its socket onto the held session's ghost; register_user() answers
 * CPTR_KILLED for both).  An exchange that ends inside the client's own
 * AUTHENTICATE line -- a cached credential, OAUTHBEARER's local token
 * check, the last step of SCRAM or ECDSA, an abort -- must hand that
 * result to the parser, or parse_client() and read_packet() go on reading
 * the freed client.
 * @param[in] sptr Local client whose exchange ended.
 * @return CPTR_KILLED when registration exited or freed \a sptr, else 0.
 * A caller handling \a sptr's own line returns it to the parser; any other
 * caller ignores it.  Either way nothing may touch \a sptr after a
 * non-zero result.
 */
static int sasl_hold_release(struct Client *sptr)
{
  if (!cli_auth(sptr))
    return 0;
  return auth_sasl_done(cli_auth(sptr));
}

#ifdef USE_LIBKC
/** The same for an exchange a Keycloak answer (a libkc completion) ended:
 * the hold goes now, and the registration check runs from the event loop
 * (auth_recheck_later()), never in the callback's stack.  libkc can
 * deliver an answer inside any request call -- the client's own
 * AUTHENTICATE or REGISTER, another client's line -- whose handler goes
 * on using the clients it holds once the call returns.  The hold goes at
 * once so that an exchange begun before the check runs takes its own.
 * @param[in] acptr Local client whose exchange ended.
 */
static void sasl_hold_release_from_kc(struct Client *acptr)
{
  if (!cli_auth(acptr))
    return;
  auth_sasl_clear(cli_auth(acptr));
  auth_recheck_later(cli_auth(acptr));
}
#endif

/* ---- Health tracking ---- */

/** Whether the Keycloak SASL backend is currently healthy. */
static int kc_sasl_healthy = 0;

/** Whether sasl_local_init() succeeded. */
static int sasl_local_initialized = 0;

/** Timer for periodic health retry when Keycloak is unhealthy. */
static struct Timer sasl_health_retry_timer;
static int sasl_health_retry_timer_active = 0;

#ifdef USE_LIBKC
/** How many password grants in a row Keycloak may answer by refusing the
 * ircd's own client (KC_CLIENT_REFUSED: a wrong client secret, or Direct
 * Access Grants off for it) before sasl is withdrawn as for an unusable
 * Keycloak.  One refusal does not withdraw it: any unregistered client can
 * cause one, and the client-credentials health check would restore sasl
 * at once, only for the next attempt to withdraw it again. */
#define SASL_CLIENT_REFUSED_LIMIT 5

/** Password grants answered KC_CLIENT_REFUSED since the last answer that
 * showed Keycloak accepts the ircd's client (sasl_plain_answer()). */
static int sasl_client_refusals = 0;

static void sasl_health_retry_timer_cb(struct Event *ev);
static void sasl_start_health_retry(void);
static void sasl_stop_health_retry(void);
static void sasl_mark_unhealthy(int result);
static void sasl_mark_unhealthy_why(int result, const char *reason);
static void sasl_mark_healthy(void);
#endif

/* ==================================================================
 * Auth cache — negative (failed) and positive (successful) PLAIN
 * results, keyed by SipHash-2-4 of lowercase(username)+NUL+password.
 * The negative cache's key adds NUL+the client's address: Keycloak's
 * brute-force lock answers exactly like a wrong password, so a refusal
 * earned at one address must not refuse the same credentials at another.
 * ================================================================== */

#define AUTHCACHE_BUCKETS 1024

/** SipHash-2-4 reference implementation (public domain, J-P Aumasson / D.J. Bernstein). */
static inline uint64_t rotl64(uint64_t x, int b) { return (x << b) | (x >> (64 - b)); }

#define SIPROUND do { \
  v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
  v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
  v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
  v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while(0)

static uint64_t siphash24(const void *src, size_t len, const uint8_t key[16])
{
  const uint8_t *m = (const uint8_t *)src;
  uint64_t k0, k1;
  uint64_t v0, v1, v2, v3;
  uint64_t mi;
  int i, blocks;

  memcpy(&k0, key, 8);
  memcpy(&k1, key + 8, 8);

  v0 = k0 ^ UINT64_C(0x736f6d6570736575);
  v1 = k1 ^ UINT64_C(0x646f72616e646f6d);
  v2 = k0 ^ UINT64_C(0x6c7967656e657261);
  v3 = k1 ^ UINT64_C(0x7465646279746573);

  blocks = (int)(len / 8);
  for (i = 0; i < blocks; i++) {
    memcpy(&mi, m + i * 8, 8);
    v3 ^= mi;
    SIPROUND; SIPROUND;
    v0 ^= mi;
  }

  mi = ((uint64_t)len) << 56;
  switch (len & 7) {
    case 7: mi |= (uint64_t)m[blocks * 8 + 6] << 48; /* fall through */
    case 6: mi |= (uint64_t)m[blocks * 8 + 5] << 40; /* fall through */
    case 5: mi |= (uint64_t)m[blocks * 8 + 4] << 32; /* fall through */
    case 4: mi |= (uint64_t)m[blocks * 8 + 3] << 24; /* fall through */
    case 3: mi |= (uint64_t)m[blocks * 8 + 2] << 16; /* fall through */
    case 2: mi |= (uint64_t)m[blocks * 8 + 1] << 8;  /* fall through */
    case 1: mi |= (uint64_t)m[blocks * 8 + 0];
  }

  v3 ^= mi;
  SIPROUND; SIPROUND;
  v0 ^= mi;
  v2 ^= 0xff;
  SIPROUND; SIPROUND; SIPROUND; SIPROUND;
  return v0 ^ v1 ^ v2 ^ v3;
}

/** Random SipHash key, set once at init. */
static uint8_t authcache_siphash_key[16];
static int     authcache_initialized = 0;

/** Compute SipHash of lowercase(username) + NUL + password, and with
 * \a addr (the negative cache's key) + NUL + addr. */
static uint64_t authcache_hash(const char *username, const char *password,
                               const char *addr)
{
  /* username + NUL + password [+ NUL + address] */
  char buf[ACCOUNTLEN + 1 + 512 + 1 + SOCKIPLEN + 1];
  size_t ulen = strlen(username);
  size_t plen = strlen(password);
  size_t alen = addr ? strlen(addr) : 0;
  size_t total, i;

  if (ulen > ACCOUNTLEN)
    ulen = ACCOUNTLEN;
  if (plen > 512)
    plen = 512;
  if (alen > SOCKIPLEN)
    alen = SOCKIPLEN;
  total = ulen + 1 + plen;

  /* Lowercase username into buffer */
  for (i = 0; i < ulen; i++)
    buf[i] = ToLower(username[i]);
  buf[ulen] = '\0';
  memcpy(buf + ulen + 1, password, plen);
  if (addr) {
    buf[total] = '\0';
    memcpy(buf + total + 1, addr, alen);
    total += 1 + alen;
  }

  return siphash24(buf, total, authcache_siphash_key);
}

/* ---- Negative auth cache ---- */

struct negcache_entry {
  struct negcache_entry *next;
  uint64_t              hash;
  char                  username[ACCOUNTLEN + 1];
  time_t                timestamp;
};

static struct negcache_entry *negcache_table[AUTHCACHE_BUCKETS];

static struct sasl_cache_stats cache_stats;

/** Insert or update a negative cache entry. */
static void negcache_insert(const char *username, uint64_t hash)
{
  unsigned int bucket = (unsigned int)(hash % AUTHCACHE_BUCKETS);
  struct negcache_entry *e;

  /* Check for existing entry with same hash */
  for (e = negcache_table[bucket]; e; e = e->next) {
    if (e->hash == hash) {
      e->timestamp = CurrentTime;
      return;
    }
  }

  /* Allocate new entry */
  e = (struct negcache_entry *)MyMalloc(sizeof(struct negcache_entry));
  e->hash = hash;
  ircd_strncpy(e->username, username, sizeof(e->username));
  e->timestamp = CurrentTime;
  e->next = negcache_table[bucket];
  negcache_table[bucket] = e;
  cache_stats.neg_inserts++;
}

/** Check if credentials are in the negative cache.
 *  @return 1 if cached (recent failure), 0 if not.
 */
static int negcache_check(uint64_t hash)
{
  unsigned int bucket = (unsigned int)(hash % AUTHCACHE_BUCKETS);
  struct negcache_entry *e;
  int ttl = feature_int(FEAT_SASL_NEGCACHE_TTL);

  if (ttl <= 0)
    return 0;

  for (e = negcache_table[bucket]; e; e = e->next) {
    if (e->hash == hash) {
      if (CurrentTime - e->timestamp <= ttl) {
        cache_stats.neg_hits++;
        return 1;
      }
      /* Expired — will be cleaned up by sweep */
      cache_stats.neg_misses++;
      return 0;
    }
  }
  cache_stats.neg_misses++;
  return 0;
}

/** Remove a specific hash from the negative cache. */
static void negcache_remove(uint64_t hash)
{
  unsigned int bucket = (unsigned int)(hash % AUTHCACHE_BUCKETS);
  struct negcache_entry **pp = &negcache_table[bucket];
  struct negcache_entry *e;

  while ((e = *pp) != NULL) {
    if (e->hash == hash) {
      *pp = e->next;
      MyFree(e);
      return;
    }
    pp = &e->next;
  }
}

/** Invalidate all negative cache entries for a username (webhook use). */
static void negcache_invalidate_user(const char *username)
{
  unsigned int i;

  for (i = 0; i < AUTHCACHE_BUCKETS; i++) {
    struct negcache_entry **pp = &negcache_table[i];
    struct negcache_entry *e;

    while ((e = *pp) != NULL) {
      if (0 == ircd_strcmp(e->username, username)) {
        *pp = e->next;
        MyFree(e);
        cache_stats.neg_invalidations++;
      } else {
        pp = &e->next;
      }
    }
  }
}

/* ---- Positive auth cache ---- */

struct poscache_entry {
  struct poscache_entry *next;
  uint64_t              hash;
  char                  username[ACCOUNTLEN + 1];
  char                  account[ACCOUNTLEN + 1];
  time_t                timestamp;
  char                  kc_id[ACCOUNT_ID_LEN + 1]; /**< Keycloak user id, compact; "" = unknown */
};

static struct poscache_entry *poscache_table[AUTHCACHE_BUCKETS];

/** Insert or update a positive cache entry. */
static void poscache_insert(const char *username, const char *account,
                            uint64_t hash, const char *kc_id)
{
  unsigned int bucket = (unsigned int)(hash % AUTHCACHE_BUCKETS);
  struct poscache_entry *e;

  /* Check for existing entry with same hash */
  for (e = poscache_table[bucket]; e; e = e->next) {
    if (e->hash == hash) {
      e->timestamp = CurrentTime;
      ircd_strncpy(e->kc_id, kc_id ? kc_id : "", sizeof(e->kc_id));
      ircd_strncpy(e->account, account, sizeof(e->account));
      return;
    }
  }

  /* Allocate new entry */
  e = (struct poscache_entry *)MyMalloc(sizeof(struct poscache_entry));
  e->hash = hash;
  ircd_strncpy(e->username, username, sizeof(e->username));
  ircd_strncpy(e->account, account, sizeof(e->account));
  e->timestamp = CurrentTime;
  ircd_strncpy(e->kc_id, kc_id ? kc_id : "", sizeof(e->kc_id));
  e->next = poscache_table[bucket];
  poscache_table[bucket] = e;
  cache_stats.pos_inserts++;
}

/** Check if credentials are in the positive cache.
 *  @param[out] account     Filled with cached account name on hit.
 *  @param[out] kc_id       Filled with the cached Keycloak id on hit.
 *  @return 1 if cached (recent success), 0 if not.
 */
static int poscache_check(uint64_t hash, char *account, size_t account_size,
                          char *kc_id, size_t kc_id_size)
{
  unsigned int bucket = (unsigned int)(hash % AUTHCACHE_BUCKETS);
  struct poscache_entry *e;
  int ttl = feature_int(FEAT_SASL_POSCACHE_TTL);

  if (ttl <= 0)
    return 0;

  for (e = poscache_table[bucket]; e; e = e->next) {
    if (e->hash == hash) {
      if (CurrentTime - e->timestamp <= ttl) {
        ircd_strncpy(account, e->account, account_size);
        if (kc_id)
          ircd_strncpy(kc_id, e->kc_id, kc_id_size);
        cache_stats.pos_hits++;
        return 1;
      }
      cache_stats.pos_misses++;
      return 0;
    }
  }
  cache_stats.pos_misses++;
  return 0;
}

/** Remove a specific hash from the positive cache. */
static void poscache_remove(uint64_t hash)
{
  unsigned int bucket = (unsigned int)(hash % AUTHCACHE_BUCKETS);
  struct poscache_entry **pp = &poscache_table[bucket];
  struct poscache_entry *e;

  while ((e = *pp) != NULL) {
    if (e->hash == hash) {
      *pp = e->next;
      MyFree(e);
      return;
    }
    pp = &e->next;
  }
}

/** Invalidate all positive cache entries for a username (webhook use). */
static void poscache_invalidate_user(const char *username)
{
  unsigned int i;

  for (i = 0; i < AUTHCACHE_BUCKETS; i++) {
    struct poscache_entry **pp = &poscache_table[i];
    struct poscache_entry *e;

    while ((e = *pp) != NULL) {
      if (0 == ircd_strcmp(e->username, username)) {
        *pp = e->next;
        MyFree(e);
        cache_stats.pos_invalidations++;
      } else {
        pp = &e->next;
      }
    }
  }
}

/** Drop every positive entry carrying this Keycloak id (compact form).
 * The entry for a user who logged out minutes ago still answers their
 * password; a delete or reset names that user only by id. */
static int poscache_invalidate_id(const char *kc_id,
                                  char names[][ACCOUNTLEN + 1], int max)
{
  unsigned int i;
  int n = 0, j;

  for (i = 0; i < AUTHCACHE_BUCKETS; i++) {
    struct poscache_entry **pp = &poscache_table[i];
    struct poscache_entry *e;

    while ((e = *pp) != NULL) {
      if (e->kc_id[0] && 0 == strcmp(e->kc_id, kc_id)) {
        /* The account name the entry answered for: the one handle a
         * session without an id can still be reached by. */
        if (names && e->account[0]) {
          for (j = 0; j < n; j++)
            if (0 == ircd_strcmp(names[j], e->account))
              break;
          if (j == n && n < max)
            ircd_strncpy(names[n++], e->account, ACCOUNTLEN + 1);
        }
        *pp = e->next;
        MyFree(e);
        cache_stats.pos_invalidations++;
      } else {
        pp = &e->next;
      }
    }
  }
  return n;
}

/** Sweep expired entries from both caches. Called periodically. */
static void authcache_expire_sweep(void)
{
  unsigned int i;
  int neg_ttl = feature_int(FEAT_SASL_NEGCACHE_TTL);
  int pos_ttl = feature_int(FEAT_SASL_POSCACHE_TTL);

  for (i = 0; i < AUTHCACHE_BUCKETS; i++) {
    /* Negative cache */
    if (neg_ttl > 0) {
      struct negcache_entry **pp = &negcache_table[i];
      struct negcache_entry *e;
      while ((e = *pp) != NULL) {
        if (CurrentTime - e->timestamp > neg_ttl) {
          *pp = e->next;
          MyFree(e);
          cache_stats.neg_expirations++;
        } else {
          pp = &e->next;
        }
      }
    }

    /* Positive cache */
    if (pos_ttl > 0) {
      struct poscache_entry **pp = &poscache_table[i];
      struct poscache_entry *e;
      while ((e = *pp) != NULL) {
        if (CurrentTime - e->timestamp > pos_ttl) {
          *pp = e->next;
          MyFree(e);
          cache_stats.pos_expirations++;
        } else {
          pp = &e->next;
        }
      }
    }
  }
}

/** Timer for periodic cache sweep. */
static struct Timer authcache_sweep_timer;

static void authcache_sweep_timer_cb(struct Event *ev)
{
  if (ev_type(ev) == ET_EXPIRE)
    authcache_expire_sweep();
}

/** Initialize auth caches. Called from sasl_local_init(). */
static void authcache_init(void)
{
  if (authcache_initialized)
    return;

  /* Generate random SipHash key via OpenSSL */
  RAND_bytes(authcache_siphash_key, sizeof(authcache_siphash_key));

  memset(negcache_table, 0, sizeof(negcache_table));
  memset(poscache_table, 0, sizeof(poscache_table));
  memset(&cache_stats, 0, sizeof(cache_stats));

  /* Periodic sweep every 60 seconds */
  timer_add(timer_init(&authcache_sweep_timer), authcache_sweep_timer_cb,
            NULL, TT_PERIODIC, 60);

  authcache_initialized = 1;
  log_write(LS_SYSTEM, L_NOTICE, 0,
            "SASL AUTH CACHE: Initialized (neg_ttl=%d, pos_ttl=%d)",
            feature_int(FEAT_SASL_NEGCACHE_TTL),
            feature_int(FEAT_SASL_POSCACHE_TTL));
}

/* ---- Public cache API for webhook invalidation ---- */

/** Invalidate all auth cache entries for a user (called from webhook handler). */
void sasl_cache_invalidate_user(const char *username)
{
  if (!authcache_initialized)
    return;
  negcache_invalidate_user(username);
  poscache_invalidate_user(username);
  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL AUTH CACHE: Invalidated caches for user %s", username);
}

/** Invalidate the positive cache by Keycloak id.  The negative cache is
 * keyed by name, password and client address (a failed login has no id)
 * and is left alone. */
int sasl_cache_invalidate_id(const char *kc_id,
                             char names[][ACCOUNTLEN + 1], int max)
{
  int n;

  if (!authcache_initialized || !kc_id || !kc_id[0])
    return 0;
  n = poscache_invalidate_id(kc_id, names, max);
  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL AUTH CACHE: Invalidated positive entries for id %s (%d name%s)",
            kc_id, n, n == 1 ? "" : "s");
  return n;
}

/** Get auth cache statistics. */
void sasl_cache_stats_get(struct sasl_cache_stats *out)
{
  if (out)
    memcpy(out, &cache_stats, sizeof(cache_stats));
}

/* ---- Base64 helpers ---- */

/** Decode standard base64 into output buffer.
 *  @return 1 on success, 0 on failure.
 */
static int sasl_base64_decode(const char *input, unsigned char *output,
                              size_t output_size, size_t *decoded_len)
{
  int inlen = strlen(input);
  int outlen;

  if (inlen == 0) {
    *decoded_len = 0;
    return 1;
  }

  /* EVP_DecodeBlock writes (inlen/4)*3 bytes before padding adjustment.
   * Use a temporary buffer to avoid overflowing output when the raw
   * decode is larger than the final padded result. */
  {
    size_t raw_len = ((size_t)inlen / 4) * 3;
    unsigned char tmp[SASL_DATA_MAX];

    if (raw_len > sizeof(tmp))
      return 0;

    outlen = EVP_DecodeBlock(tmp, (const unsigned char *)input, inlen);
    if (outlen < 0)
      return 0;

    /* EVP_DecodeBlock doesn't account for padding, adjust for = characters */
    if (inlen > 0 && input[inlen - 1] == '=') {
      outlen--;
      if (inlen > 1 && input[inlen - 2] == '=')
        outlen--;
    }

    if ((size_t)outlen > output_size)
      return 0;

    memcpy(output, tmp, outlen);
  }

  *decoded_len = outlen;
  return 1;
}

/* ---- Session management ---- */

/** Allocate and initialize a new SASL session. */
static struct SASLSession *sasl_session_alloc(enum SASLMechanism mech)
{
  struct SASLSession *s = (struct SASLSession *)MyCalloc(1, sizeof(struct SASLSession));
  s->mech = mech;
  s->state = SASL_STATE_INIT;
  return s;
}

/** Free a SASL session and all its resources. */
void sasl_session_free(struct Client *sptr)
{
  struct SASLSession *s = cli_saslsession(sptr);
  if (!s)
    return;

  if (s->accumulated_data) {
    MyFree(s->accumulated_data);
    s->accumulated_data = NULL;
  }
  if (s->scram_client_first_bare)
    MyFree(s->scram_client_first_bare);
  if (s->scram_server_first)
    MyFree(s->scram_server_first);
  if (s->scram_combined_nonce)
    MyFree(s->scram_combined_nonce);
  if (s->scram_salt_b64)
    MyFree(s->scram_salt_b64);
  MyFree(s);
  cli_saslsession(sptr) = NULL;
}

#ifdef USE_LIBKC
/** A Keycloak login that yields no id (no ID token in the grant reply --
 * the client lacks the openid scope -- or a sub that is not a UUID) logs
 * in fail-open: the account works, but the webhook and X3 can reach it by
 * name only.  Said at WARNING, at most once a minute with the count of the
 * ones in between, since a misconfigured client does it for every login. */
static void sasl_warn_no_id(const char *authcid, int had_id_token)
{
  static time_t last;
  static unsigned int quiet;

  if (last && CurrentTime - last < 60) {
    quiet++;
    return;
  }
  log_write(LS_SYSTEM, L_WARNING, 0,
            "SASL PLAIN: no Keycloak id for %s (%s); logged in without one "
            "(%u more since the last notice)", authcid,
            had_id_token ? "the ID token's sub is not a UUID"
                         : "no ID token in the grant reply: client scope openid?",
            quiet);
  last = CurrentTime;
  quiet = 0;
}

/** The id to announce: the verified user's own, and only when the login
 * identity IS the verified user.  An impersonated login (authzid granted
 * by FEAT_SASL_TRUSTED_AUTHZID) carries none: the id in hand belongs to
 * the verifier, not to the account being logged into.  Keycloak logins
 * only (every caller is in the USE_LIBKC block below). */
static const char *sasl_id_for(const char *login_as, const char *verified,
                               const char *verified_id)
{
  return (verified_id && verified_id[0] && 0 == ircd_strcmp(login_as, verified))
         ? verified_id : NULL;
}
#endif /* USE_LIBKC */

/** Broadcast an ACCOUNT (AC) message to other servers for a client whose
 * account just changed.  Holds the four FEAT_EXTENDED_ACCOUNTS x ts/id
 * variants, unchanged from SASL step 7 (which a REGISTER's success reaches
 * too: sasl_register_login()).
 *
 * An account change ('M') always carries the timestamp slot, "0" when the
 * login brings none (a local Keycloak login stamps none: step 1): a stock
 * server keeps the PREVIOUS account's timestamp on an M without one, where
 * this server sets 0, and the two would then disagree about the user.  With
 * the slot, every server holds what was sent: master and the fork store
 * atoi() of it, and X3 binds "account:0" without comparing a timestamp
 * (handle_account(): only a non-zero one is checked).  A first login ('R')
 * has no previous value and keeps its short form.
 *
 * @param[in] cptr Client whose account just changed.
 * @param[in] type 'R' (register/first login) or 'M' (modify).
 */
void sasl_broadcast_account(struct Client *cptr, char type)
{
  if (feature_bool(FEAT_EXTENDED_ACCOUNTS)) {
    if (cli_user(cptr)->kc_id[0]) {
      /* Fifth parameter: the Keycloak user id.  The timestamp keeps its
       * place (0 when unknown) so the id is always the fifth. */
      sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %c %s %Tu %s",
                            cptr, type, cli_user(cptr)->account,
                            cli_user(cptr)->acc_create, cli_user(cptr)->kc_id);
    } else if (cli_user(cptr)->acc_create || type == 'M') {
      sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %c %s %Tu",
                            cptr, type, cli_user(cptr)->account,
                            cli_user(cptr)->acc_create);
    } else {
      sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %c %s",
                            cptr, type, cli_user(cptr)->account);
    }
  } else {
    if (cli_user(cptr)->acc_create) {
      sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %s %Tu",
                            cptr, cli_user(cptr)->account,
                            cli_user(cptr)->acc_create);
    } else {
      sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %s",
                            cptr, cli_user(cptr)->account);
    }
  }
}

/* ---- The identity a login leaves for registration ---- */

/** Set, as a whole, the identity a login gives a connection: the account
 * name, its timestamp, its Keycloak id and whether Keycloak confirmed the
 * id in this login.  Before registration these are what registration
 * applies (auth_complete_sasl(), with the SASL-complete flag); they are
 * never set one at a time, so a later login, a REGISTER or an undone login
 * cannot leave one account's name beside another's id or timestamp.  An
 * empty or NULL \a account clears them all.
 * @param[in] cptr Local client.
 * @param[in] account Account name, or NULL/"" for none.
 * @param[in] acc_create Account timestamp (X3's), 0 for none.
 * @param[in] kc_id Compact Keycloak id, NULL or invalid for none.
 * @param[in] id_live Non-zero when Keycloak confirmed the id in this login.
 */
void sasl_identity_set(struct Client *cptr, const char *account,
                       time_t acc_create, const char *kc_id, int id_live)
{
  if (EmptyString(account)) {
    cli_saslaccount(cptr)[0] = '\0';
    acc_create = 0;
    kc_id = NULL;
  } else if (account != cli_saslaccount(cptr))
    ircd_strncpy(cli_saslaccount(cptr), account, ACCOUNTLEN + 1);
  cli_saslacccreate(cptr) = acc_create;
  ircd_strncpy(cli_saslkcid(cptr),
               (kc_id && account_id_valid(kc_id)) ? kc_id : "",
               sizeof(cli_saslkcid(cptr)));
  cli_saslkcidlive(cptr) = (cli_saslkcid(cptr)[0] && id_live) ? 1 : 0;
}

/* ---- sasl_complete_login: shared between local and P10 paths ---- */

/** The Keycloak id a logged-in connection belongs to: its bouncer
 * session's when it has one (a primary or an alias), else its own. */
static const char *sasl_conn_kc_id(struct Client *sptr)
{
  struct BouncerSession *session = bounce_get_session(sptr);
  const char *id = session ? bounce_session_kc_id(session) : "";

  return id[0] ? id : cli_user(sptr)->kc_id;
}

/* ---- A logged-in client's re-authentication never changes its account ---- */

/** Are \a a and \a b the same account name, letter case aside?  ASCII
 * letters only: names the ircd's casemapping folds together otherwise
 * (rfc1459: [\]^ with {|}~; ToLower() beyond ASCII) are different names
 * to Keycloak, whose usernames fold letter case only, so to the rule they
 * are different accounts whatever their ids say. */
static int sasl_same_name(const char *a, const char *b)
{
  for (; *a && *b; a++, b++) {
    unsigned char x = (unsigned char)*a, y = (unsigned char)*b;

    if (x >= 'A' && x <= 'Z')
      x += 'a' - 'A';
    if (y >= 'A' && y <= 'Z')
      y += 'a' - 'A';
    if (x != y)
      return 0;
  }
  return *a == *b;
}

void sasl_failure_count(struct Client *cptr)
{
  int limit;

  if (!cptr || !MyConnect(cptr))
    return;
  /* Once per exchange: a refusal known early (an error challenge) and the
   * end that follows it, or an abort and a late failure answer, are one
   * failure. */
  if (con_sasl_xflags(cli_connect(cptr)) & SASLX_COUNTED)
    return;
  con_sasl_xflags(cli_connect(cptr)) |= SASLX_COUNTED;
  if (cli_sasl_failures(cptr) < 65535)
    cli_sasl_failures(cptr)++;
  /* SASL_MAX_FAILURES as it is now: a SET or REHASH applies from the next
   * failure (and from the next new exchange, m_authenticate()).  Before
   * registration the limit closes the connection -- at registration's
   * next check, which every end of an exchange runs or owes the event
   * loop (check_auth_finished()): the failure's own numeric goes first,
   * and every caller already returns that check's CPTR_KILLED.  A client
   * with no auth request any more (registered, or a login past
   * registration's auth stage) is only refused new exchanges. */
  limit = feature_int(FEAT_SASL_MAX_FAILURES);
  if (limit > 0 && cli_sasl_failures(cptr) >= limit
      && !con_sasl_limited(cli_connect(cptr))) {
    /* Final for the connection: a later SET or REHASH that raises the
     * limit never revives it (m_authenticate()). */
    con_sasl_limited(cli_connect(cptr)) = 1;
    log_write(LS_USER, L_INFO, 0, "SASL: %C: %d failed exchanges "
              "(SASL_MAX_FAILURES %d): %s", cptr, cli_sasl_failures(cptr),
              limit, (!IsRegistered(cptr) && cli_auth(cptr))
                     ? "closing the connection" : "no further exchanges");
  }
}

void sasl_exchange_abandoned(struct Client *cptr, int timeout)
{
  struct SASLSession *session;

  if (!cptr || !MyConnect(cptr) || !cli_saslcookie(cptr)
      || IsSASLExchangeDone(cptr)
      || !(con_sasl_xflags(cli_connect(cptr)) & SASLX_SENT))
    return;                    /* nothing went out to a backend */
  /* Keycloak could not be asked (an error challenge for an unanswered
   * introspection): the server's own unavailability, never counted --
   * not when the client then lets the exchange time out either.  (Services
   * and IAuth end an unavailable exchange at once -- D F/D A, IAuth
   * unreachable -- so nothing of theirs is left to time out.) */
  session = cli_saslsession(cptr);
  if (session && session->fail_unavailable)
    return;
  if (timeout) {
    /* A timeout counts only when it was the client's turn: a request
     * still with the backend -- Keycloak not answered yet, services or
     * IAuth not answered the credentials -- is the backend's, and a slow
     * backend must not count against the client. */
    if (session ? session->state == SASL_STATE_WAITING_KC
                : !(con_sasl_xflags(cli_connect(cptr)) & SASLX_CLIENTTURN))
      return;
  }
  sasl_failure_count(cptr);
}

/** A failure the client caused, answered with 904 (\a reason): counted
 * (sasl_failure_count()), then answered. */
static void sasl_fail_reply(struct Client *cptr, const char *reason)
{
  sasl_failure_count(cptr);
  send_reply(cptr, ERR_SASLFAIL, reason);
}

int sasl_logged_in(struct Client *cptr)
{
  /* The account is applied once registration has passed its auth stage
   * (auth_complete_sasl(), then the request goes: cli_auth() is NULL from
   * there on) or a login after registration applied it; a services login,
   * a bouncer revive or an alias attach leaves the same state.  Before
   * that, a login is only what registration will apply (cli_saslaccount()
   * with the SASL-complete flag) and a later one replaces it, as SASL 3.1
   * allows; an account given before registration by WEBIRC or a services
   * login-on-connect is replaced the same way, as it always was. */
  return cli_user(cptr) && IsAccount(cptr) && cli_user(cptr)->account[0]
         && (IsRegistered(cptr) || !cli_auth(cptr));
}

enum sasl_reauth_mode sasl_reauth_mode(void)
{
  const char *v = feature_str(FEAT_SASL_REAUTH);

  /* The feature takes only these three (F_SC, ircd_features.c); anything
   * else -- none, in a test world -- is the default. */
  if (v && !ircd_strcmp(v, "refresh"))
    return SASL_REAUTH_REFRESH;
  if (v && !ircd_strcmp(v, "same"))
    return SASL_REAUTH_SAME;
  return SASL_REAUTH_ANY;
}

int sasl_reauth_mechanism_allowed(int token)
{
  /* refresh: a logged-in client re-authenticates only to refresh a token;
   * same and any: with any mechanism (what it proves is judged when the
   * exchange completes, sasl_reauth_refused()). */
  return token || sasl_reauth_mode() != SASL_REAUTH_REFRESH;
}

int sasl_restart_mechanism_allowed(int token)
{
  /* A SASL 3.2 client BEFORE registration that has a login on this
   * connection (nothing of it is on the network yet).  refresh: as before,
   * only OAUTHBEARER may go again; same and any: any mechanism -- and,
   * either way, it may log in as anyone.  The login it holds stands until
   * that exchange succeeds (owner's ruling, 2026-11-15; m_authenticate()).
   * Who may start again is the orchestrator's choice, not an owner ruling:
   * kept to this one function so a different decision is one change
   * here. */
  return token || sasl_reauth_mode() != SASL_REAUTH_REFRESH;
}

/** Is \a sptr a connection of a bouncer session: an alias, the primary
 * slot or a roster entry of ANY session (bounce_client_in_session(), the
 * check BOUNCER RESUME makes), or a held ghost.  Not bounce_get_session():
 * it looks a session up through the client's CURRENT account, and a
 * primary whose account services renamed (AC M) stays in a session filed
 * under the old name -- read as no member, its switch would leave that
 * session's primary on another account than its devices (#219's shape). */
static int sasl_session_member(struct Client *sptr)
{
  return bounce_client_in_session(sptr) || IsBouncerHold(sptr);
}

/** May logged-in \a sptr's re-authentication CHANGE its account to \a
 * account (SASL_REAUTH any, already checked)?  Only a registered client
 * that is not part of a bouncer session (sasl_session_member()) -- for a
 * name the ircd
 * tells apart from its own (a name only the casemapping folds together
 * with it is the same key to sessions, history and metadata, and an
 * "AC M" naming it is dropped by every server as no change), and only
 * where the change can be carried: an account change is "AC <user> M",
 * which needs EXTENDED_ACCOUNTS (the old form names a first login only;
 * a stock server refuses it for a user who has an account).  A client
 * registration has not yet applied stays as it is (a bouncer login held
 * for burst convergence: not on the network as a user yet). */
static int sasl_switch_allowed(struct Client *sptr, const char *account)
{
  return IsRegistered(sptr) && !EmptyString(account)
         && !sasl_session_member(sptr)
         && 0 != ircd_strcmp(cli_user(sptr)->account, account)
         && feature_bool(FEAT_EXTENDED_ACCOUNTS);
}

/** Is \a account the account logged-in \a sptr holds: the same name as
 * the ircd compares account names (ircd_strcmp(), its casemapping:
 * sessions, history and metadata are keyed the same way) AND equal but for
 * ASCII letter case, the only folding Keycloak's usernames share
 * (sasl_same_name()).  a[b and a{b are one name to the ircd and two users
 * to Keycloak: not the same account. */
static int sasl_same_account(struct Client *sptr, const char *account)
{
  return !EmptyString(account)
         && 0 == ircd_strcmp(cli_user(sptr)->account, account)
         && sasl_same_name(cli_user(sptr)->account, account);
}

int sasl_reauth_refused(struct Client *sptr, const char *account,
                        const char *kc_id)
{
  /* One rate per kind of notice: the "previous Keycloak user" one is the
   * name-reuse signal, and a client repeating the other kind with a token
   * of its own must not keep it from the opers. */
  static time_t notice_rate_other, notice_rate_id;
  enum sasl_reauth_mode mode;
  const char *current;
  const char *conn_id;

  if (!sasl_logged_in(sptr))
    return 0;
  /* SASL_REAUTH as it is now: a REHASH between the start and the end of
   * the exchange is decided by this reading. */
  mode = sasl_reauth_mode();
  current = cli_user(sptr)->account;
  conn_id = sasl_conn_kc_id(sptr);

  /* The same account -- and, when both sides carry a Keycloak id, the same
   * id: the connection's session's when it is in one (a primary or an
   * alias), else its own.  A side without an id leaves the name to decide
   * (a token minted without the basic scope has no sub; a login through
   * services carries none): the name still has to be the same, so a
   * missing id never reaches another account. */
  if (sasl_same_account(sptr, account)) {
    if (kc_id && account_id_valid(kc_id)
        && bounce_rebind_kc_conflict(conn_id, kc_id)) {
      /* The account was deleted and made again under the same name: this
       * connection -- with the bouncer session it belongs to -- is the
       * previous user's, and is never tied to the new id (user,
       * 2026-10-23), whatever SASL_REAUTH says.  904: the proof is not
       * this account's. */
      log_write(LS_USER, L_NOTICE, 0,
                "SASL: %C, logged in as %s with Keycloak id %s, proved %s with "
                "Keycloak id %s: re-authentication refused", sptr, current,
                conn_id, account, kc_id);
      sendto_opmask_butone_ratelimited(0, SNO_UNAUTH, &notice_rate_id,
                                       "SASL: %C (logged in as %s) proved the "
                                       "account under another Keycloak id: "
                                       "re-authentication refused", sptr, current);
      if (CapActive(sptr, CAP_STANDARDREPLIES))
        send_fail(sptr, "AUTHENTICATE", "ALREADY_AUTHENTICATED", NULL,
                  "This connection belongs to the account's previous Keycloak user");
      send_reply(sptr, ERR_SASLFAIL,
                 ": this connection belongs to the account's previous Keycloak user");
      sasl_failure_count(sptr);   /* refused at the end: counted */
      return 1;
    }
    /* A refresh.  Under refresh only a token mechanism may refresh: an
     * exchange begun with another while the setting allowed it, and
     * completing after a REHASH to refresh, is refused as its start would
     * be now (907). */
    if (mode == SASL_REAUTH_REFRESH && !HasFlag(sptr, FLAG_SASLREAUTHTOKEN)) {
      if (CapActive(sptr, CAP_STANDARDREPLIES))
        send_fail(sptr, "AUTHENTICATE", "ALREADY_AUTHENTICATED", NULL,
                  "You have already completed SASL authentication");
      send_reply(sptr, ERR_SASLALREADY);
      sasl_failure_count(sptr);   /* refused at the end: counted */
      return 1;
    }
    return 0;
  }

  /* Another account: SASL_REAUTH any changes the account of a client that
   * may change it (sasl_switch_allowed()); everything else is refused. */
  if (mode == SASL_REAUTH_ANY && sasl_switch_allowed(sptr, account))
    return 0;

  {
    char reason[ACCOUNTLEN + 96];
    int member = sasl_session_member(sptr);

    log_write(LS_USER, L_NOTICE, 0,
              "SASL: %C, logged in as %s, re-authenticated as %s: refused, a "
              "re-authentication cannot change the account", sptr, current,
              EmptyString(account) ? "(no account)" : account);
    sendto_opmask_butone_ratelimited(0, SNO_UNAUTH, &notice_rate_other,
                                     "SASL: %C (logged in as %s) re-authenticated "
                                     "as %s: refused", sptr, current,
                                     EmptyString(account) ? "(no account)" : account);
    if (mode == SASL_REAUTH_ANY && member)
      ircd_snprintf(0, reason, sizeof(reason),
                    "you are logged in as %s; a connection of a bouncer "
                    "session cannot change the account", current);
    else
      ircd_snprintf(0, reason, sizeof(reason),
                    "you are logged in as %s; a re-authentication cannot "
                    "change the account", current);
    /* 907: the client is already authenticated -- SASL's answer to an
     * authentication after a successful one.  The FAIL before it, for
     * standard-replies clients, is the fork's addition, the same code and
     * form (no context) m_authenticate() sends with its 907. */
    if (CapActive(sptr, CAP_STANDARDREPLIES))
      send_fail(sptr, "AUTHENTICATE", "ALREADY_AUTHENTICATED", NULL, reason);
    send_reply(sptr, ERR_SASLALREADY);
  }
  sasl_failure_count(sptr);       /* refused at the end: counted */
  return 1;
}

/** What proved a login.  draft/account-registration: after REGISTER
 * SUCCESS the client "is assumed to be authenticated to the <account> as
 * if it used SASL", so a REGISTER's success is a login like any other
 * (the owner's ruling, 2026-11-11: "real login as the spec shows"). */
enum sasl_login_proof {
  LOGIN_BY_SASL,        /**< a SASL exchange: 903 */
  LOGIN_BY_REGISTER     /**< REGISTER created the account: REGISTER SUCCESS */
};

/** Complete a successful login.
 *
 *  This is the shared function called by the local Keycloak SASL path, the
 *  P10 relay path (ms_sasl D/S handler) and a REGISTER's success
 *  (sasl_register_login()).  It performs (the step numbers are the
 *  comments' below):
 *   0. Refuse a logged-in client's re-authentication that names another
 *      account, or its account under another Keycloak id
 *      (sasl_reauth_refused(); nothing else happens then)
 *   1. The login's identity as a whole: account, timestamp, Keycloak id
 *      (sasl_identity_set())
 *   2. Send RPL_LOGGEDIN to client (a REGISTER: REGISTER SUCCESS first)
 *   3. auth_set_account (pre-registration: tells IAuth)
 *   5. SetHiddenHost (pre-registration, if configured)
 *   6. SetSASLComplete + RPL_SASLSUCCESS (not for a REGISTER)
 *   7. For registered users: metadata_load_account, account update,
 *      bounce_emit_alias_update, account-notify, AC broadcast, hide_hostmask
 *   8. Clean up SASL session state and timer (not for a REGISTER)
 *   9. Release the exchange's hold on registration (auth_sasl_done)
 *
 *  Registration is held until step 9 (it reads the account and the SASL
 *  flag set here, and it may free sptr).  sasl_login_apply() does steps
 *  0-8; step 9 is its callers': sasl_complete_login() releases the hold
 *  and says whether sptr survived registration, CPTR_KILLED when
 *  registration exited or freed it, else 0 -- the AUTHENTICATE handler
 *  returns that to its parser, ms_sasl (a services line) ignores it, and
 *  nothing may touch sptr after CPTR_KILLED; sasl_complete_login_from_kc(),
 *  for a Keycloak answer, leaves the check to the event loop.
 *  sasl_login_apply() itself returns CPTR_KILLED should step 3's check
 *  have closed sptr (it cannot under the hold step 3 runs in; honoured
 *  all the same), else 0.
 *
 *  A REGISTER (\a by LOGIN_BY_REGISTER) is the same login with three
 *  differences, all because no SASL exchange proved it: REGISTER SUCCESS
 *  where a SASL login sends 903 (ahead of the 900, where the spec's
 *  before-connect example puts VERIFY SUCCESS); the hold on registration
 *  is not touched -- it belongs to a SASL exchange, and one may be in
 *  flight on the same connection (the overlaps are allowed; releasing its
 *  hold would let registration run mid-exchange and end it), so step 3
 *  owes the check to the event loop instead (auth_set_account_later(): a
 *  Keycloak answer never runs registration in its own stack) and there is
 *  no step 9; and step 8 leaves that exchange alone.  Step 0 never applies
 *  to a REGISTER: it only logs in a client holding no account
 *  (register_complete_success(), m_register.c).
 */
static int sasl_login_apply(struct Client *sptr, const char *account,
                             time_t acc_create, const char *kc_id, int id_live,
                             enum sasl_login_proof by)
{
  int refresh, switching;
  int lb = 0;   /* a labeled batch opened for 900 + 903 */

  /* 0. A client already logged in (sasl_logged_in()) re-authenticates to
   * refresh its login, never to change it (owner's ruling, #223): a login
   * that names another account, or this account under another Keycloak id
   * (deleted and made again: the connection, with the bouncer session it
   * belongs to, is the previous user's; user, 2026-10-23), is refused here
   * for every tier -- each local mechanism, a services answer (D S) --
   * before anything is applied or announced.  The client keeps its login
   * exactly as it was: the re-authentication touched neither its record
   * nor its SASL-complete flag (m_authenticate()), and nothing below runs.
   * The exchange ends; registration (step 9, the caller's) has nothing to
   * wait for: a logged-in client has no auth request.  A REGISTER never
   * gets here for a client holding an account: it is answered before
   * (register_complete_success(), m_register.c), and an exchange in flight
   * beside it is not this login's to end. */
  if (by == LOGIN_BY_SASL && sasl_reauth_refused(sptr, account, kc_id)) {
    if ((cli_saslagent(sptr) != NULL) && cli_saslagentref(cli_saslagent(sptr)))
      cli_saslagentref(cli_saslagent(sptr))--;
    cli_saslagent(sptr) = NULL;
    EndSASLExchange(sptr);
    if (t_active(&cli_sasltimeout(sptr)))
      timer_del(&cli_sasltimeout(sptr));
    sasl_session_free(sptr);
    return 0;
  }

  /* A REGISTER replacing a completed login (before registration, its answer
   * after a completed exchange): a cookie left with no local session is that
   * exchange's, not one in flight (every completion drops its cookie now,
   * an IAuth success included; kept as a guard) -- clear it,
   * or the REGISTER login (which completes no exchange, IsSASLExchangeDone())
   * would leave it looking like one, aborted at registration. */
  if (by == LOGIN_BY_REGISTER && IsSASLExchangeDone(sptr)
      && !cli_saslsession(sptr) && cli_saslcookie(sptr)) {
    if ((cli_saslagent(sptr) != NULL) && cli_saslagentref(cli_saslagent(sptr)))
      cli_saslagentref(cli_saslagent(sptr))--;
    cli_saslagent(sptr) = NULL;
    EndSASLExchange(sptr);
    if (t_active(&cli_sasltimeout(sptr)))
      timer_del(&cli_sasltimeout(sptr));
  }

  /* Registration waits for step 9.  Step 3 checks it too
   * (auth_set_account()), and it must not run before the steps below have
   * set what it reads, nor free sptr under them.  The hold is normally on
   * already (auth_sasl_start() when the exchange began), but an exchange
   * begun while an earlier one's cookie was still set never took it (a
   * local exchange started over another tier's still in flight).  A
   * REGISTER takes no hold:
   * its step 3 checks nothing here (see above). */
  if (by == LOGIN_BY_SASL && cli_auth(sptr))
    auth_sasl_start(cli_auth(sptr));

  /* A logged-in client that passed step 0 refreshes its own login, or --
   * SASL_REAUTH any, a client that may change it -- changes to another
   * account: a switch, a new login in every way but the hidden-host step
   * (step 5) and the announcement (step 7, 'M'). */
  switching = by == LOGIN_BY_SASL && sasl_logged_in(sptr)
              && !sasl_same_account(sptr, account);
  refresh = by == LOGIN_BY_SASL && sasl_logged_in(sptr) && !switching;

  /* 1. The login's identity, as a whole (sasl_identity_set()): the account
   * name; the account timestamp, which is X3's registration date when the
   * SASL exchange was relayed through X3 (m_sasl.c hands back what X3 sent)
   * and 0 for a local Keycloak login -- Keycloak's creation time is the
   * directory's date, not X3's, and X3 refuses a stamp that differs from
   * the date it knows, so the ircd stamps nothing of its own; and the
   * Keycloak user id (an invalid value counts as none) with whether
   * Keycloak confirmed it in this login rather than a cache or a locally
   * checked token: only such a login may end the previous user's leftover
   * bouncer session (user, 2026-10-23).  Set on every login, never
   * inherited from a previous one on the same connection.
   *
   * A refresh (step 0 let it through: the client's own account) proves
   * the login the client holds, and its record is that login's: the
   * client's account name as the client has it (not the token's
   * spelling), its timestamp unless this login brings one (X3's stamp on
   * the relay path), its Keycloak id -- the token's only when the login
   * had none (the transition; step 7 adopts it) -- and the id-live mark
   * kept: a later token checked locally never clears a confirmation
   * Keycloak gave for that id, and Keycloak confirming it now (a grant,
   * introspection) sets it.  Nothing a refresh does downgrades the record
   * (a known id to none, a known timestamp to 0). */
  if (refresh) {
    const char *have = cli_user(sptr)->kc_id[0] ? cli_user(sptr)->kc_id
                                                : cli_saslkcid(sptr);
    const char *id = have[0] ? have
                     : ((kc_id && account_id_valid(kc_id)) ? kc_id : "");
    int live = (cli_saslkcidlive(sptr) && id[0]
                && 0 == strcmp(cli_saslkcid(sptr), id))
               || (id_live && id[0] && kc_id && 0 == strcmp(kc_id, id));
    char name[ACCOUNTLEN + 1];

    ircd_strncpy(name, cli_user(sptr)->account, sizeof(name));
    sasl_identity_set(sptr, name,
                      acc_create ? acc_create : cli_user(sptr)->acc_create,
                      id, live);
  } else
    sasl_identity_set(sptr, account, acc_create, kc_id, id_live);
  Debug((DEBUG_DEBUG, "SASL: login as %s with id \"%s\" (%s)", account,
         kc_id ? kc_id : "", cli_saslkcid(sptr)[0] ? "kept" : "none"));

  /* labeled-response: a login completed inside its labeled AUTHENTICATE
   * line (a cached answer, a token checked locally, EXTERNAL) is answered
   * by 900 and 903, two lines: one labeled batch around them, opened only
   * then (no label is pending when a services or Keycloak answer completes
   * it later) and ended after the 903.  A REGISTER's answer has its own
   * batch (m_register.c). */
  if (by == LOGIN_BY_SASL)
    lb = labeled_batch_start(sptr);

  /* 2. Send RPL_LOGGEDIN; a REGISTER's own reply comes first, as the spec's
   * example has it ("VERIFY SUCCESS ...", then "900 ..."). */
  if (by == LOGIN_BY_REGISTER)
    sendrawto_one_tags(sptr, ":%s REGISTER SUCCESS %s :Account registered",
                       cli_name(&me), cli_saslaccount(sptr));
  send_reply(sptr, RPL_LOGGEDIN,
             BadPtr(cli_name(sptr)) ? "*" : cli_name(sptr),
             (!cli_user(sptr) || BadPtr(cli_user(sptr)->username)) ? "*" : cli_user(sptr)->username,
             (!cli_user(sptr) || BadPtr(cli_user(sptr)->host)) ? "*" : cli_user(sptr)->host,
             cli_saslaccount(sptr), cli_saslaccount(sptr));

  /* 3. Set account in auth request (pre-registration); held, see above.
   * A REGISTER's comes from a Keycloak answer and holds nothing: the check
   * is owed to the event loop. */
  if (cli_auth(sptr)) {
    /* Under the exchange's hold the check registers and closes nothing;
     * its result is honoured all the same: nothing touches sptr after a
     * CPTR_KILLED. */
    if (by != LOGIN_BY_SASL)
      auth_set_account_later(cli_auth(sptr), cli_saslaccount(sptr));
    else if (auth_set_account(cli_auth(sptr), cli_saslaccount(sptr))
             == CPTR_KILLED)
      return CPTR_KILLED;
  }

  /* 5. Pre-registration hidden host setup (not on a refresh or a switch:
   * the client's host is as it chose it -- a -x stays; a hidden host is
   * recomputed for the new account in step 7, as an AC M does) */
  if (!refresh && !switching && ((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
       (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) &&
      feature_bool(FEAT_SASL_AUTOHIDEHOST)) {
    SetHiddenHost(sptr);
  }

  /* 6. SetSASLComplete + RPL_SASLSUCCESS.  The flag for a REGISTER too:
   * before registration it is what registration applies the identity by,
   * and what makes a later AUTHENTICATE or REGISTER see a completed login
   * (907, ALREADY_AUTHENTICATED), as after 903.  FLAG_REGLOGIN says which
   * set it: a REGISTER login completes no SASL exchange, and one still in
   * flight stays abortable (IsSASLExchangeDone()). */
  SetSASLComplete(sptr);
  if (by == LOGIN_BY_SASL) {
    cli_sasl_failures(sptr) = 0;       /* a login (or refresh): SASL_MAX_FAILURES */
    ClrFlag(sptr, FLAG_REGLOGIN);
    send_reply(sptr, RPL_SASLSUCCESS);
  } else
    SetFlag(sptr, FLAG_REGLOGIN);
  if (lb)
    labeled_batch_end(sptr);   /* the answer is 900 + 903 */

  /* 7. Post-registration account update: a registered client's first
   * login ('R'), or a re-authentication of a logged-in client, which step 0
   * let through for its own account (the same name: nothing is announced)
   * or -- SASL_REAUTH any -- for another: an account change, 'M'. */
  if (IsRegistered(sptr) && cli_user(sptr) && cli_saslaccount(sptr)[0]) {
    char type = IsAccount(sptr) ? 'M' : 'R';

    if (ircd_strcmp(cli_user(sptr)->account, cli_saslaccount(sptr)) != 0) {
      char presence_old_acct[ACCOUNTLEN + 1];
      ircd_strncpy(presence_old_acct, cli_user(sptr)->account,
                   sizeof(presence_old_acct));

      if (type == 'M')
        log_write(LS_USER, L_NOTICE, 0,
                  "SASL: %C, logged in as %s, re-authenticated as %s: account "
                  "changed (SASL_REAUTH any)", sptr, presence_old_acct,
                  cli_saslaccount(sptr));

      /* Load account-linked metadata BEFORE setting account flag */
      metadata_load_account(sptr, cli_saslaccount(sptr));

      ircd_strncpy(cli_user(sptr)->account, cli_saslaccount(sptr), ACCOUNTLEN + 1);
      SetAccount(sptr);
      /* Account bans (~a:) match by account: the verdicts cached on this
       * member's channels are for the previous account (or none). */
      member_ban_cache_clear(sptr);

      /* Chathistory gate: this is the post-registration attach the
       * authusers counter never saw (drift class: FLAG_ACCOUNT flip
       * mid-membership).  Count only the false->true transition ('R');
       * an account change ('M') is already counted. */
      if (type == 'R')
        channel_account_adjust(sptr, +1);

      /* Strict-presence anchor transfer (self-gated on the feature):
       * 'R' moves session->account carrying the open-interval start;
       * 'M' here is a re-authentication to a DIFFERENT account, never a
       * rename (services rename through AC M, m_account.c): the new
       * account opens at now and is not shown present before it logged
       * in.  Every other server tells the M it receives for a switch by
       * its source, this server (ms_account()). */
      if (type == 'R')
        presence_anchor_transfer(sptr, cli_session_id(sptr), 1,
                                 cli_user(sptr)->account, 0);
      else
        presence_anchor_move(sptr, presence_old_acct, 0,
                             cli_user(sptr)->account, 0, 0);

      /* X3's stamp on the relay path, 0 for a local login (step 4 above);
       * a re-authentication drops whatever the previous account carried.
       * Before the aliases are told: they take the primary's ts and id
       * with the name (bounce_apply_alias_field). */
      cli_user(sptr)->acc_create = cli_saslacccreate(sptr);
      ircd_strncpy(cli_user(sptr)->kc_id, cli_saslkcid(sptr), sizeof(cli_user(sptr)->kc_id));

      bounce_emit_alias_update(sptr, "account", cli_user(sptr)->account);

      /* account-notify: channel members, and this user's own
       * connections ("including themselves").  One event on every server
       * (N067): its msgid and time are minted here, carried on the AC
       * below, and every receiver (ms_account()) shows and relays the
       * change under them. */
      {
        char ac_msgid[64] = "";
        uint64_t ac_ms = 0;

        if (feature_bool(FEAT_MSGID)) {
          generate_msgid(ac_msgid, sizeof(ac_msgid));
          ac_ms = history_event_time_ms(NULL);
          sendcmdto_set_client_event(ac_msgid, ac_ms);
        }
        sendcmdto_common_channels_capab_session(sptr, CMD_ACCOUNT, CAP_ACCNOTIFY,
                                                "%s", cli_user(sptr)->account);
        sendcmdto_set_client_msgid(NULL);

        /* Propagate to other servers */
        if (ac_msgid[0]) {
          sendcmdto_set_s2s_tags(ac_ms, ac_msgid);
          sendcmdto_want_s2s_tags(1);
        }
        sasl_broadcast_account(sptr, type);
        /* sendcmdto_set_s2s_tags() also armed the client-facing time; no
         * client line of this event follows. */
        if (ac_msgid[0])
          sendcmdto_set_client_msgid(NULL);
      }

      /* Apply hidden host if applicable */
      if (((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
           (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) &&
          IsHiddenHost(sptr))
        hide_hostmask(sptr);

      /* The account's modes: each one this connection lacks is set and
       * echoed, with its M line, after the AC above (push-2 final fix
       * wave, I-1).  After an account change ('M'), every mode-synced
       * flag is derived for the new account as for a connection that had
       * no account -- the new account's rows, else the class default, no
       * flag kept from the old account's (its +b: a later -b would write
       * hold=0 into the new account) -- and the persistence profile the
       * connection attached under the old account (PERSISTENCE ATTACH,
       * at registration) is dropped: a connection that registered without
       * an account has none.  No session is joined or made. */
      if (type == 'M') {
        cli_active_profile(sptr)[0] = '\0';
        metadata_mode_sync_rederive(sptr);
      } else
        metadata_mode_sync_restore(sptr, 1);
    } else if (!sasl_conn_kc_id(sptr)[0]
               && account_id_valid(cli_saslkcid(sptr))) {
      /* The same account name proved again, with a Keycloak id this
       * connection did not carry (it logged in through X3, or its session
       * was restored from a record older than the id): it adopts it, and
       * its aliases here with it -- the transition, as a revive adopts.  A
       * DIFFERENT id never gets here (step 0).  The network learns it from
       * the next burst -- an unmodified hop drops a same-name AC, so an
       * announcement waits for the hops (deferred-items). */
      ircd_strncpy(cli_user(sptr)->kc_id, cli_saslkcid(sptr),
                   sizeof(cli_user(sptr)->kc_id));
      if (bounce_get_session(sptr))   /* the session, its members, the network */
        bounce_session_adopt_kc_id(bounce_get_session(sptr), cli_saslkcid(sptr));
      else
        bounce_sync_alias_identity(sptr);
    }
  }

  /* 8. Clean up SASL session state.  Not for a REGISTER: an exchange
   * still in flight is the client's own, and ends as it would have. */
  if (by == LOGIN_BY_REGISTER)
    return 0;
  if ((cli_saslagent(sptr) != NULL) && cli_saslagentref(cli_saslagent(sptr)))
    cli_saslagentref(cli_saslagent(sptr))--;
  cli_saslagent(sptr) = NULL;
  EndSASLExchange(sptr);
  if (t_active(&cli_sasltimeout(sptr)))
    timer_del(&cli_sasltimeout(sptr));

  /* Free local SASL session if present */
  sasl_session_free(sptr);

  /* 9 (registration) is the caller's: sasl_complete_login() releases the
   * hold here and now, sasl_complete_login_from_kc() for the event loop. */
  return 0;
}

int sasl_complete_login(struct Client *sptr, const char *account,
                        time_t acc_create, const char *kc_id, int id_live)
{
  if (sasl_login_apply(sptr, account, acc_create, kc_id, id_live,
                       LOGIN_BY_SASL) == CPTR_KILLED)
    return CPTR_KILLED;
  /* 9. Unblock registration.  It may exit or free sptr; the result says
   * so, and nothing here touches sptr after it. */
  return sasl_hold_release(sptr);
}

#ifdef USE_LIBKC
/** sasl_complete_login() for a Keycloak answer: the same login, and the
 * registration check left to the event loop (sasl_hold_release_from_kc()).
 */
static void sasl_complete_login_now(struct Client *acptr,
                                    const char *account,
                                    time_t acc_create, const char *kc_id,
                                    int id_live)
{
  if (sasl_login_apply(acptr, account, acc_create, kc_id, id_live,
                       LOGIN_BY_SASL) == CPTR_KILLED)
    return;
  sasl_hold_release_from_kc(acptr);
}

#endif

/** A REGISTER created \a account (e-mail verification off): log \a acptr
 * in to it as a SASL login would (sasl_login_apply()), with REGISTER
 * SUCCESS in place of 903.  Called from REGISTER's Keycloak answer; the
 * registration check is left to the event loop.  The caller makes sure
 * the client holds no account (a registered client logged in meanwhile
 * gets another reply).
 * @param[in] acptr Local client that sent the REGISTER.
 * @param[in] account The account created.
 * @param[in] kc_id Its compact Keycloak id, as Keycloak answered it in this
 *   registration, or NULL when there is none to be had.
 */
void sasl_register_login(struct Client *acptr, const char *account,
                         const char *kc_id)
{
  /* No timestamp, as for every local Keycloak login (step 1). */
  (void)sasl_login_apply(acptr, account, 0, kc_id, kc_id != NULL,
                         LOGIN_BY_REGISTER);   /* closes nothing: no check */
}

/* ---- PLAIN mechanism handler ---- */

#ifdef USE_LIBKC

/** A Keycloak request for \a sptr's exchange could not be started: libkc
 * then never calls back, so the callback context is the caller's and the
 * exchange would wait for the SASL timeout.  Free the context and fail the
 * exchange now; the -1 has sasl_continue() abort it (and let registration
 * go on, with the result to the parser).
 * @return -1. */
static int sasl_kc_not_started(struct Client *sptr, struct sasl_cb_ctx *ctx,
                               const char *mech)
{
  MyFree(ctx);
  log_write(LS_SYSTEM, L_WARNING, 0,
            "SASL %s: could not start the Keycloak request for %C",
            mech, sptr);
  send_reply(sptr, ERR_SASLFAIL, ": authentication service unavailable");
  return -1;
}

/* Is this deployment's REGISTER policy "account is unusable until the
 * e-mailed verification link is clicked"?  When it is, a Keycloak
 * pending-required-action grant failure is a genuine "not verified yet"
 * rather than an unrelated setup problem. */
static int register_verify_email_policy(void)
{
  return feature_bool(FEAT_REGISTER_VERIFY_EMAIL);
}

/* ---- A Keycloak answer inside another line ---- */

/* libkc delivers an answer inside whatever request call reaps it
 * (kc_http_request() drives every transfer and reaps the finished ones;
 * s_auth.c, "Registration checks owed from the event loop"): inside the
 * AUTHENTICATE line that made the request, or the event loop, or a LATER
 * line -- this client's own labeled PRIVMSG sending a web push, say.  An
 * answer is the answer to the line that made its request: in that line it
 * goes under that line's label as any reply does; inside a later line it
 * must not take that line's label, nor go in its batches (a deferred one
 * would count it).  There it is sent as between lines -- no label (the
 * asking line was answered when it ended), no batch -- with the later
 * line's label and batches set aside around it (batch_save()), as the
 * asynchronous REGISTER and OPER answers set them aside. */
struct sasl_kc_answer {
  struct Client *cptr;           /**< the client set aside, or NULL */
  char label[64];
  unsigned char responded;
  struct BatchSave batches;
};

static void sasl_kc_answer_begin(const void *data, struct sasl_kc_answer *st)
{
  const struct sasl_cb_ctx *ctx = (const struct sasl_cb_ctx *)data;
  struct Client *acptr;

  st->cptr = NULL;
  if (!ctx || ctx->fd >= MAXCONNECTIONS)
    return;
  acptr = LocalClientArray[ctx->fd];
  if (!acptr || !MyConnect(acptr) || cli_saslcookie(acptr) != ctx->cookie)
    return;                       /* the callback drops it */
  if (cli_line_seq(acptr) == ctx->line)
    return;                       /* the asking line, or no line since */
  st->cptr = acptr;
  memcpy(st->label, cli_label(acptr), sizeof(st->label));
  st->responded = cli_label_responded(acptr);
  batch_save(acptr, &st->batches);
  cli_label(acptr)[0] = '\0';
  cli_label_responded(acptr) = 0;
}

static void sasl_kc_answer_end(struct sasl_kc_answer *st)
{
  if (!st->cptr)
    return;
  /* The answer never frees its client (registration is owed to the event
   * loop: sasl_hold_release_from_kc()). */
  batch_restore(st->cptr, &st->batches);
  memcpy(cli_label(st->cptr), st->label, sizeof(st->label));
  cli_label_responded(st->cptr) = st->responded;
}

/** A registering login's question to Keycloak about the user of a bouncer
 * session of its account that is not the login's user.  It asks twice:
 * first about the login's own user, which must be found (the admin lookup
 * works and names users as this server writes them), then about the
 * session's user, whose "no such user" then means the user was deleted. */
struct sasl_gone_ctx {
  struct sasl_cb_ctx cb;   /**< first: sasl_kc_answer_begin() reads it */
  int stage;               /**< 0: the login's own user; 1: the session's */
  char account[ACCOUNTLEN + 1];
  time_t acc_create;
  char kc_id[ACCOUNT_ID_LEN + 1];
  int id_live;
  char own_uuid[ACCOUNT_ID_UUID_LEN + 1];
  char old_id[ACCOUNT_ID_LEN + 1];
  char old_uuid[ACCOUNT_ID_UUID_LEN + 1];
};

static void sasl_gone_cb(int result, const struct kc_user *user, void *data);

/** Keycloak's answers about the two users.  Only when the login's own user
 * is found under its id, and then the session's user is not found, is the
 * session's id marked gone for the chooser (cli_saslkcidgone,
 * bounce_kc_user_gone()).  Any other answer, a failure included, marks
 * nothing: the chooser then refuses the login while the session is in use,
 * as before.  The login completes either way. */
static void sasl_gone_answer(int result, const struct kc_user *user,
                             void *data)
{
  struct sasl_gone_ctx *ctx = (struct sasl_gone_ctx *)data;
  struct Client *acptr = ctx->cb.fd < MAXCONNECTIONS
                         ? LocalClientArray[ctx->cb.fd] : NULL;

  if (!acptr || !MyConnect(acptr) || cli_saslcookie(acptr) != ctx->cb.cookie) {
    MyFree(ctx);
    return;   /* the client left, or the exchange ended meanwhile */
  }
  if (ctx->stage == 0) {
    if (result == KC_SUCCESS && user && user->id
        && 0 == ircd_strcmp(user->id, ctx->own_uuid)) {
      ctx->stage = 1;
      if (kc_user_get_by_id(ctx->old_uuid, sasl_gone_cb, ctx) == 0)
        return;   /* the second answer completes the login */
      result = KC_ERROR;
    }
    log_write(LS_SYSTEM, L_WARNING, 0, "SASL: could not ask Keycloak whether "
              "user %s of %s's bouncer session still exists: the lookup of "
              "the login's own user %s answered %d", ctx->old_id,
              ctx->account, ctx->kc_id, result);
  } else if (result == KC_NOT_FOUND) {
    ircd_strncpy(cli_saslkcidgone(acptr), ctx->old_id,
                 sizeof(cli_saslkcidgone(acptr)));
    log_write(LS_USER, L_INFO, 0, "SASL: %s's bouncer session belongs to "
              "Keycloak user %s, which no longer exists (login of %s)",
              ctx->account, ctx->old_id, ctx->kc_id);
  } else if (result != KC_SUCCESS)
    log_write(LS_SYSTEM, L_WARNING, 0, "SASL: could not ask Keycloak whether "
              "user %s of %s's bouncer session still exists (result %d)",
              ctx->old_id, ctx->account, result);
  sasl_complete_login_now(acptr, ctx->account, ctx->acc_create,
                          ctx->kc_id, ctx->id_live);
  MyFree(ctx);
}

/** sasl_gone_answer(), set apart from a later line it may come inside
 * (sasl_kc_answer_begin()). */
static void sasl_gone_cb(int result, const struct kc_user *user, void *data)
{
  struct sasl_kc_answer st;

  sasl_kc_answer_begin(data, &st);
  sasl_gone_answer(result, user, data);
  sasl_kc_answer_end(&st);
}

/** A login Keycloak confirmed, before registration: when a bouncer session
 * of the account belongs to another Keycloak user (the account was deleted
 * and its name given to this user), ask Keycloak first whether that user
 * still exists, so the chooser can end a session whose user is gone even
 * while it is in use (#309; an oper's BOUNCER ORESET did that until now).
 * Otherwise, or when the question cannot be asked, the login completes
 * now.  @a line is the line that made the login's request
 * (sasl_cb_ctx). */
static void sasl_complete_login_from_kc(struct Client *acptr,
                                        const char *account,
                                        time_t acc_create, const char *kc_id,
                                        int id_live, unsigned int line)
{
  const char *old_id;
  struct sasl_gone_ctx *ctx;

  cli_saslkcidgone(acptr)[0] = '\0';
  if (!id_live || IsRegistered(acptr) || !kc_id || !account_id_valid(kc_id)
      || !(old_id = bounce_account_other_kc_id(account, kc_id))) {
    sasl_complete_login_now(acptr, account, acc_create, kc_id, id_live);
    return;
  }
  ctx = (struct sasl_gone_ctx *)MyCalloc(1, sizeof(*ctx));
  if (!account_id_to_uuid(kc_id, ctx->own_uuid)
      || !account_id_to_uuid(old_id, ctx->old_uuid)) {
    MyFree(ctx);
    sasl_complete_login_now(acptr, account, acc_create, kc_id, id_live);
    return;
  }
  ctx->cb.fd = cli_fd(acptr);
  ctx->cb.cookie = cli_saslcookie(acptr);
  ctx->cb.line = line;
  ircd_strncpy(ctx->account, account, sizeof(ctx->account));
  ctx->acc_create = acc_create;
  ircd_strncpy(ctx->kc_id, kc_id, sizeof(ctx->kc_id));
  ctx->id_live = id_live;
  ircd_strncpy(ctx->old_id, old_id, sizeof(ctx->old_id));
  if (kc_user_get_by_id(ctx->own_uuid, sasl_gone_cb, ctx) != 0) {
    MyFree(ctx);
    sasl_complete_login_now(acptr, account, acc_create, kc_id, id_live);
  }
}

/** Copy text that came from the network into \a out (size \a outsz,
 * at least 4) for a log line: control characters and DEL become '?', and
 * text too long for \a out is cut and ends in "...".
 * @return \a out. */
static const char *sasl_log_safe(const char *in, char *out, size_t outsz)
{
  size_t i = 0;

  for (; *in && i + 1 < outsz; in++)
    out[i++] = ((unsigned char)*in < 0x20 || *in == 0x7f) ? '?' : *in;
  out[i] = '\0';
  if (*in)
    memcpy(out + outsz - 4, "...", 4);
  return out;
}

/** A password grant answered KC_CLIENT_REFUSED (Keycloak refused the
 * ircd's own client; \a reason is Keycloak's text, or NULL): withdraw sasl
 * only once SASL_CLIENT_REFUSED_LIMIT such answers came in a row.  Logged
 * when a run starts and when it reaches the limit, not for each refusal
 * between (any client can cause one: no log flood). */
static void sasl_client_refused(const char *reason)
{
  char shown[200];

  if (++sasl_client_refusals == 1)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL LOCAL: Keycloak refused the ircd's own client (%s): check "
              "the client secret and that Direct Access Grants is enabled",
              reason ? sasl_log_safe(reason, shown, sizeof(shown))
                     : "no reason given");
  if (sasl_client_refusals >= SASL_CLIENT_REFUSED_LIMIT) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL LOCAL: Keycloak refused the ircd's own client %d times in "
              "a row -- withdrawing sasl", sasl_client_refusals);
    sasl_client_refusals = 0;
    sasl_mark_unhealthy(KC_CLIENT_REFUSED);
  }
}

/** Callback from kc_user_verify_password_from(). */
static void sasl_plain_answer(int result, const struct kc_access_token *token,
                              const char *reason, void *data)
{
  struct sasl_cb_ctx *ctx = (struct sasl_cb_ctx *)data;
  unsigned int line;
  struct Client *acptr;
  struct SASLSession *session;

  /* Re-resolve client via FD + cookie (use-after-free protection) */
  acptr = LocalClientArray[ctx->fd];
  if (!acptr || cli_saslcookie(acptr) != ctx->cookie) {
    MyFree(ctx);
    return;  /* Client disconnected or FD reused */
  }
  line = ctx->line;   /* for the answer about another session's user */
  MyFree(ctx);

  session = cli_saslsession(acptr);
  if (!session || session->state != SASL_STATE_WAITING_KC) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL PLAIN: Callback for %C but session state is wrong", acptr);
    return;
  }

  /* An answer about the user's credentials shows Keycloak accepted the
   * ircd's client: a run of client refusals is over. */
  if (result == KC_SUCCESS || result == KC_FORBIDDEN || result == KC_DISABLED
      || result == KC_UNVERIFIED)
    sasl_client_refusals = 0;

  if (result == KC_SUCCESS) {
    const char *login_as = sasl_resolve_login_identity(session, session->authcid);

    /* Successful auth confirms Keycloak is reachable */
    if (!kc_sasl_healthy)
      sasl_mark_healthy();

    /* Update auth caches.  Store the verified authcid (never the asserted
     * authzid) so a cache hit can never resolve to an impersonated account. */
    /* The user's Keycloak id, from the ID token the password grant asked
     * for (the access token's "sub" depends on a client scope; the ID
     * token's does not).  Absent -> no id, and everything else as before. */
    char kcid[ACCOUNT_ID_LEN + 1] = "";
    char sub[64] = "";
    if (token && token->id_token && kc_jwt_extract_sub(token->id_token, sub, sizeof(sub)))
      account_id_from_uuid(sub, kcid);
    Debug((DEBUG_DEBUG, "SASL PLAIN: ID token %s, sub \"%s\", compact id \"%s\" for %s",
           token && token->id_token ? "present" : "absent", sub, kcid, session->authcid));
    if (!kcid[0])
      sasl_warn_no_id(session->authcid, token && token->id_token);

    if (session->cred_hash_valid) {
      poscache_insert(session->authcid, session->authcid, session->cred_hash,
                      kcid);
      negcache_remove(session->neg_hash);
    }

    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL PLAIN: Successful authentication for %s (client %C)",
              login_as, acptr);
    sasl_complete_login_from_kc(acptr, login_as,
                                0,
                                sasl_id_for(login_as, session->authcid, kcid), 1,  /* the grant */
                                line);
  } else {
    if (result == KC_UNVERIFIED) {
      /* Account exists and Keycloak is healthy — the account has a pending
       * required action (email verification). Do NOT negcache (the password
       * may be correct) and do NOT mark unhealthy. */
      log_write(LS_SYSTEM, L_INFO, 0,
                "SASL PLAIN: unverified account %s (client %C)",
                session->authcid, acptr);
      send_fail(acptr, "AUTHENTICATE", "VERIFICATION_REQUIRED", NULL,
                "Your account email is not verified - check your email for "
                "the verification link, then try again");
      /* fall into the shared cleanup below (state/cookie/timers/session) */
    } else {
      /* Distinguish auth failures from connectivity errors.
       * KC_FORBIDDEN = wrong password (HTTP 401/400) — Keycloak is working fine.
       * KC_DISABLED = the account is disabled — Keycloak is working fine.
       * KC_NOT_FOUND = user doesn't exist — Keycloak is working fine.
       * KC_CLIENT_REFUSED = Keycloak refused the ircd's own client (its
       * secret, or the password grant not enabled for it) — no answer
       * about the user's credentials, but sasl is withdrawn only after
       * SASL_CLIENT_REFUSED_LIMIT in a row (sasl_client_refused()).
       * Everything else (KC_ERROR, KC_UNAVAILABLE, KC_TIMEOUT, KC_TOKEN_ERROR,
       * KC_INVALID_RESPONSE) indicates a connectivity or service problem --
       * and so does a 400/401 whose body is no Keycloak error object
       * (KC_ERROR).
       */
      if (result == KC_CLIENT_REFUSED)
        sasl_client_refused(reason);
      else if (result != KC_FORBIDDEN && result != KC_DISABLED && result != KC_NOT_FOUND)
        sasl_mark_unhealthy_why(result, reason);

      /* Update auth caches — only for actual auth failures, not connectivity errors */
      if ((result == KC_FORBIDDEN || result == KC_DISABLED || result == KC_NOT_FOUND)
          && session->cred_hash_valid) {
        negcache_insert(session->authcid, session->neg_hash);
        poscache_remove(session->cred_hash);
      }

      log_write(LS_SYSTEM, L_INFO, 0,
                "SASL PLAIN: Failed authentication for %s (client %C, result %d)",
                session->authcid, acptr, result);
    }
    /* Send failure and clean up.  Counted when the credentials failed
     * (or policy refused the account), not when Keycloak could not be
     * asked (SASL_MAX_FAILURES). */
    if (result == KC_FORBIDDEN || result == KC_DISABLED || result == KC_NOT_FOUND
        || result == KC_UNVERIFIED)
      sasl_failure_count(acptr);
    send_reply(acptr, ERR_SASLFAIL, "");
    session->state = SASL_STATE_FAILED;
    EndSASLExchange(acptr);
    if (t_active(&cli_sasltimeout(acptr)))
      timer_del(&cli_sasltimeout(acptr));
    sasl_session_free(acptr);
    sasl_hold_release_from_kc(acptr);
  }
}

/** sasl_plain_answer()'s answer, set apart from a later line it may come inside
 * (sasl_kc_answer_begin()). */
static void sasl_plain_cb(int result, const struct kc_access_token *token,
                          const char *reason, void *data)
{
  struct sasl_kc_answer st;

  sasl_kc_answer_begin(data, &st);
  sasl_plain_answer(result, token, reason, data);
  sasl_kc_answer_end(&st);
}

/** Handle decoded PLAIN data: authzid\0authcid\0password */
static int sasl_handle_plain(struct Client *sptr, const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *authzid_str;
  const char *authcid_str;
  const char *password_str;
  const char *p;
  const char *end = (const char *)decoded + len;
  struct sasl_cb_ctx *ctx;
  char client_addr[SOCKIPLEN + 1];

  /* Parse PLAIN: authzid\0authcid\0password
   * authzid may be empty (starts with \0).
   */
  authzid_str = (const char *)decoded;

  /* Find first NUL — boundary between authzid and authcid */
  p = memchr(decoded, '\0', len);
  if (!p || p >= end - 1) {
    sasl_fail_reply(sptr, ": malformed PLAIN data");
    return -1;
  }
  authcid_str = p + 1;

  /* Find second NUL — boundary between authcid and password */
  p = memchr(authcid_str, '\0', end - authcid_str);
  if (!p || p >= end - 1) {
    sasl_fail_reply(sptr, ": malformed PLAIN data");
    return -1;
  }
  password_str = p + 1;

  /* Validate authcid and password are non-empty */
  if (!*authcid_str || !*password_str) {
    sasl_fail_reply(sptr, ": empty username or password");
    return -1;
  }

  /* Validate lengths */
  if (strlen(authcid_str) > ACCOUNTLEN) {
    sasl_fail_reply(sptr, ": username too long");
    return -1;
  }

  /* Save authcid and authzid in session */
  ircd_strncpy(session->authcid, authcid_str, sizeof(session->authcid));
  if (*authzid_str && ircd_strcmp(authzid_str, authcid_str) != 0) {
    if (strlen(authzid_str) > ACCOUNTLEN) {
      sasl_fail_reply(sptr, ": authzid too long");
      return -1;
    }
    ircd_strncpy(session->authzid, authzid_str, sizeof(session->authzid));
    /* An asserted authzid is honored only when authcid is on
     * FEAT_SASL_TRUSTED_AUTHZID (see sasl_resolve_login_identity); otherwise
     * it is ignored and the client authenticates as authcid. */
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL PLAIN: authcid %s asserted authzid %s (honored only if "
              "trusted; client %C)",
              authcid_str, authzid_str, sptr);
  }

  /* The client's address: Keycloak's brute-force detector counts failures
   * by it, and the negative cache is kept per address. */
  ircd_strncpy(client_addr, ircd_ntoa(&cli_ip(sptr)), sizeof(client_addr));

  /* Auth cache check — avoids Keycloak round-trip for repeated attempts */
  if (authcache_initialized) {
    uint64_t cred_hash = authcache_hash(authcid_str, password_str, NULL);
    uint64_t neg_hash = authcache_hash(authcid_str, password_str, client_addr);

    /* 1. Negative cache — reject credentials refused at this address */
    if (negcache_check(neg_hash)) {
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "SASL PLAIN: Negative cache hit for %s (client %C)",
                authcid_str, sptr);
      sasl_fail_reply(sptr, "");
      session->state = SASL_STATE_FAILED;
      EndSASLExchange(sptr);
      if (t_active(&cli_sasltimeout(sptr)))
        timer_del(&cli_sasltimeout(sptr));
      sasl_session_free(sptr);
      return sasl_hold_release(sptr);   /* CPTR_KILLED: sptr is gone */
    }

    /* 2. Positive cache — accept known-good credentials immediately */
    {
      char cached_account[ACCOUNTLEN + 1];
      char cached_kcid[ACCOUNT_ID_LEN + 1] = "";
      if (poscache_check(cred_hash, cached_account, sizeof(cached_account),
                         cached_kcid, sizeof(cached_kcid))
          && !bounce_account_kc_conflict(cached_account, cached_kcid)) {
        /* (A session of this account belonging to another Keycloak id:
         * no cached answer -- the grant below asks Keycloak, and only a
         * login it confirms may end that session; user, 2026-10-23.) */
        const char *login_as = sasl_resolve_login_identity(session, cached_account);
        log_write(LS_SYSTEM, L_DEBUG, 0,
                  "SASL PLAIN: Positive cache hit for %s (client %C)",
                  authcid_str, sptr);
        return sasl_complete_login(sptr, login_as, 0,
                                   sasl_id_for(login_as, cached_account, cached_kcid),
                                   0);  /* a cached answer */
      }
    }

    /* Save hashes in session for callback to update caches */
    session->cred_hash = cred_hash;
    session->neg_hash = neg_hash;
    session->cred_hash_valid = 1;
  }

  /* Set state to waiting for Keycloak response */
  session->state = SASL_STATE_WAITING_KC;

  /* Allocate callback context — NEVER pass raw Client pointer */
  ctx = (struct sasl_cb_ctx *)MyMalloc(sizeof(struct sasl_cb_ctx));
  ctx->fd = cli_fd(sptr);
  ctx->cookie = cli_saslcookie(sptr);
  ctx->line = cli_line_seq(sptr);

  /* Fire async Keycloak password verification */
  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL PLAIN: Verifying credentials for %s via Keycloak (client %C)",
            authcid_str, sptr);
  /* The unspecified address (0.0.0.0, ::) is no one's: send none, as X3
   * does for an invalid address.  Loopback and every other address go as
   * they are (an admin lists a local gateway's as shared). */
  if (kc_user_verify_password_from(authcid_str, password_str,
                                   irc_in_addr_unspec(&cli_ip(sptr))
                                   ? NULL : client_addr,
                                   sasl_plain_cb, ctx) != 0)
    return sasl_kc_not_started(sptr, ctx, "PLAIN");

  return 0;
}

/* ---- EXTERNAL mechanism handler ---- */

/** Callback from kc_user_search() for fingerprint lookup. */
static void sasl_external_answer(int result, const struct kc_user *users, int count, void *data)
{
  struct sasl_cb_ctx *ctx = (struct sasl_cb_ctx *)data;
  unsigned int line;
  struct Client *acptr;
  struct SASLSession *session;

  /* Re-resolve client via FD + cookie (use-after-free protection) */
  acptr = LocalClientArray[ctx->fd];
  if (!acptr || cli_saslcookie(acptr) != ctx->cookie) {
    MyFree(ctx);
    return;
  }
  line = ctx->line;   /* for the answer about another session's user */
  MyFree(ctx);

  session = cli_saslsession(acptr);
  if (!session || session->state != SASL_STATE_WAITING_KC) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL EXTERNAL: Callback for %C but session state is wrong", acptr);
    return;
  }

  if (result == KC_SUCCESS && count == 1) {
    /* Successful lookup confirms Keycloak is reachable */
    if (!kc_sasl_healthy)
      sasl_mark_healthy();
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL EXTERNAL: Fingerprint matched user %s (client %C)",
              users[0].username, acptr);
    {
      char kcid[ACCOUNT_ID_LEN + 1] = "";
      if (users[0].id)
        account_id_from_uuid(users[0].id, kcid);
      sasl_complete_login_from_kc(acptr, users[0].username,
                                  0,
                                  kcid[0] ? kcid : NULL,    /* no authzid on this path */
                                  1,                        /* the user search */
                                  line);
    }
  } else if (count > 1) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL EXTERNAL: Fingerprint collision — %d users matched (client %C)",
              count, acptr);
    send_reply(acptr, ERR_SASLFAIL, "");
    session->state = SASL_STATE_FAILED;
    EndSASLExchange(acptr);
    if (t_active(&cli_sasltimeout(acptr)))
      timer_del(&cli_sasltimeout(acptr));
    sasl_session_free(acptr);
    sasl_hold_release_from_kc(acptr);
  } else {
    /* Distinguish connectivity errors from "user not found" */
    if (result != KC_SUCCESS && result != KC_NOT_FOUND)
      sasl_mark_unhealthy(result);
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL EXTERNAL: No user found for fingerprint (client %C, result %d)",
              acptr, result);
    if (result == KC_SUCCESS || result == KC_NOT_FOUND)
      sasl_failure_count(acptr);              /* no such certificate: counted */
    send_reply(acptr, ERR_SASLFAIL, "");
    session->state = SASL_STATE_FAILED;
    EndSASLExchange(acptr);
    if (t_active(&cli_sasltimeout(acptr)))
      timer_del(&cli_sasltimeout(acptr));
    sasl_session_free(acptr);
    sasl_hold_release_from_kc(acptr);
  }
}

/** sasl_external_answer()'s answer, set apart from a later line it may come inside
 * (sasl_kc_answer_begin()). */
static void sasl_external_cb(int result, const struct kc_user *users, int count, void *data)
{
  struct sasl_kc_answer st;

  sasl_kc_answer_begin(data, &st);
  sasl_external_answer(result, users, count, data);
  sasl_kc_answer_end(&st);
}

/** Handle EXTERNAL mechanism — lookup client certificate fingerprint in Keycloak. */
static int sasl_handle_external(struct Client *sptr, const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *fingerprint = cli_sslclifp(sptr);
  char query[256];
  struct sasl_cb_ctx *ctx;

  /* Client must have a TLS client certificate */
  if (!fingerprint || !*fingerprint) {
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL EXTERNAL: No client certificate for %C", sptr);
    sasl_fail_reply(sptr, ": no client certificate");
    return -1;
  }

  /* If client sent an authzid, save it (for authorization identity assertion) */
  if (decoded && len > 0) {
    size_t zlen = len < ACCOUNTLEN ? len : ACCOUNTLEN;
    memcpy(session->authzid, decoded, zlen);
    session->authzid[zlen] = '\0';
  }

  session->state = SASL_STATE_WAITING_KC;

  /* Allocate callback context */
  ctx = (struct sasl_cb_ctx *)MyMalloc(sizeof(struct sasl_cb_ctx));
  ctx->fd = cli_fd(sptr);
  ctx->cookie = cli_saslcookie(sptr);
  ctx->line = cli_line_seq(sptr);

  /* Search Keycloak for user with matching x509_fingerprints attribute */
  snprintf(query, sizeof(query), "x509_fingerprints:%s", fingerprint);
  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL EXTERNAL: Searching for fingerprint %s (client %C)",
            fingerprint, sptr);
  if (kc_user_search(query, true, sasl_external_cb, ctx) != 0)
    return sasl_kc_not_started(sptr, ctx, "EXTERNAL");

  return 0;
}

/* ---- OAUTHBEARER mechanism handler ---- */

/** Parse RFC 7628 OAUTHBEARER initial client response.
 *  Format: gs2-header kvsep *kvpair kvsep
 *  gs2-header = "n" / "y" / "p=..." "," [authzid] ","
 *  kvpair = key "=" value (separated by \x01)
 *
 *  Example: n,a=user,\x01auth=Bearer <token>\x01\x01
 *  Example: n,,\x01auth=Bearer <token>\x01\x01
 *
 *  @return 0 on success (token extracted), -1 on parse error.
 */
static int oauthbearer_parse(const unsigned char *data, size_t len,
                             char *authzid_out, size_t authzid_size,
                             const char **token_out, size_t *token_len_out)
{
  const char *p = (const char *)data;
  const char *end = p + len;
  const char *comma;

  /* Must start with gs2-cb-flag: 'n' (no channel binding), 'y', or 'p=' */
  if (p >= end || (*p != 'n' && *p != 'y' && *p != 'p'))
    return -1;

  /* Skip gs2-cb-flag to first comma */
  comma = memchr(p, ',', end - p);
  if (!comma)
    return -1;
  p = comma + 1;

  /* Optional authzid: "a=<value>" or empty */
  comma = memchr(p, ',', end - p);
  if (!comma)
    return -1;

  if (comma > p && p[0] == 'a' && p[1] == '=') {
    size_t azlen = comma - p - 2;
    if (azlen > 0 && azlen < authzid_size) {
      memcpy(authzid_out, p + 2, azlen);
      authzid_out[azlen] = '\0';
    }
  }
  p = comma + 1;

  /* Now at key-value pairs separated by \x01.
   * Must start with \x01, then key=value pairs. */
  if (p >= end || *p != '\x01')
    return -1;
  p++;

  /* Search for "auth=Bearer " key-value pair */
  while (p < end && *p != '\x01') {
    const char *kvsep = memchr(p, '\x01', end - p);
    if (!kvsep)
      kvsep = end;

    if (kvsep - p > 12 && strncmp(p, "auth=Bearer ", 12) == 0) {
      *token_out = p + 12;
      *token_len_out = kvsep - p - 12;
      return 0;
    }

    p = kvsep;
    if (p < end && *p == '\x01')
      p++;
  }

  return -1;  /* No bearer token found */
}

static int oauth_token_policy_ok(const struct kc_token_info *info,
                                 struct Client *sptr);

/** Callback from kc_token_introspect() for OAUTHBEARER fallback. */
static void sasl_oauth_introspect_answer(int result, const struct kc_token_info *info, void *data)
{
  struct sasl_cb_ctx *ctx = (struct sasl_cb_ctx *)data;
  unsigned int line;
  struct Client *acptr;
  struct SASLSession *session;

  acptr = LocalClientArray[ctx->fd];
  if (!acptr || cli_saslcookie(acptr) != ctx->cookie) {
    MyFree(ctx);
    return;
  }
  line = ctx->line;   /* for the answer about another session's user */
  MyFree(ctx);

  session = cli_saslsession(acptr);
  if (!session || session->state != SASL_STATE_WAITING_KC) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL OAUTHBEARER: Introspect callback for %C but session state is wrong", acptr);
    return;
  }

  if (result == KC_SUCCESS && info && info->active && info->username) {
    const char *login_as;

    /* Successful introspect confirms Keycloak is reachable */
    if (!kc_sasl_healthy)
      sasl_mark_healthy();

    /* F-K3: apply the SAME issuer/allowed-client policy as the local JWKS
     * path -- the introspection response carries iss/azp too, so a token from
     * the wrong issuer/client must not slip through the fallback.  Hard fail
     * (like the local path), skipped only in insecure mode. */
    if (!feature_bool(FEAT_KEYCLOAK_INSECURE_TOKEN_VALIDATION) &&
        !oauth_token_policy_ok(info, acptr)) {
      sasl_failure_count(acptr);       /* refused by policy: counted now */
      sendrawto_one(acptr, MSG_AUTHENTICATE " "
                    "eyJzdGF0dXMiOiJpbnZhbGlkX3Rva2VuIn0=");  /* {"status":"invalid_token"} */
      session->state = SASL_STATE_FAILED;
      return;
    }

    /* Resolve authzid vs the KC-verified username per the allowlist gate (F-A1) */
    login_as = sasl_resolve_login_identity(session, info->username);
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL OAUTHBEARER: Introspect success for %s (client %C)",
              login_as, acptr);
    {
      /* info->sub is whatever the client's own token carries; a token
       * minted without the basic scope has none, so no id is announced. */
      char kcid[ACCOUNT_ID_LEN + 1] = "";
      if (info->sub)
        account_id_from_uuid(info->sub, kcid);
      Debug((DEBUG_DEBUG, "SASL OAUTHBEARER: introspected sub \"%s\", compact id \"%s\"",
             info->sub ? info->sub : "", kcid));
      sasl_complete_login_from_kc(acptr, login_as,
                                  0,
                                  sasl_id_for(login_as, info->username, kcid),
                                  1,   /* introspection */
                                  line);
    }
  } else {
    /* Connectivity errors should degrade health; invalid/inactive tokens should not */
    if (result != KC_SUCCESS && result != KC_FORBIDDEN) {
      sasl_mark_unhealthy(result);
      session->fail_unavailable = 1;   /* not the client's: not counted */
    } else
      sasl_failure_count(acptr);       /* refused: counted now, whatever
                                        * the client does next */
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL OAUTHBEARER: Introspect failed for %C (result %d, active=%d)",
              acptr, result, info ? info->active : 0);
    /* RFC 7628 §3.2.3: Send error challenge, then wait for client to send
     * "*" (abort).  The abort triggers sasl_abort_local → ERR_SASLFAIL. */
    sendrawto_one(acptr, MSG_AUTHENTICATE " "
                  "eyJzdGF0dXMiOiJpbnZhbGlkX3Rva2VuIn0=");  /* {"status":"invalid_token"} */
    session->state = SASL_STATE_FAILED;
  }
}

/** sasl_oauth_introspect_answer()'s answer, set apart from a later line it may come inside
 * (sasl_kc_answer_begin()). */
static void sasl_oauth_introspect_cb(int result, const struct kc_token_info *info, void *data)
{
  struct sasl_kc_answer st;

  sasl_kc_answer_begin(data, &st);
  sasl_oauth_introspect_answer(result, info, data);
  sasl_kc_answer_end(&st);
}

/** F-K3: enforce the deployment-specific OAUTHBEARER token policy after a
 * token's signature has been verified locally.  The JWKS signature proves the
 * token was issued by the realm, but not that it came from the expected issuer
 * URL or an allowed client (Keycloak sets aud="account" for every client, so
 * azp is the only claim that identifies the issuing client).  Enforces:
 *   - iss == FEAT_KEYCLOAK_ISSUER
 *   - azp in FEAT_KEYCLOAK_ALLOWED_CLIENTS (case-insensitive CSV membership)
 * Fails closed: if either feature is unconfigured the corresponding check
 * rejects, so an operator must configure them (Keycloak {} block) or set
 * FEAT_KEYCLOAK_INSECURE_TOKEN_VALIDATION (dev/testnet only).  Returns 1 if the
 * token satisfies policy, 0 otherwise (logging the reason). */
static int oauth_token_policy_ok(const struct kc_token_info *info,
                                 struct Client *sptr)
{
  const char *want_iss = feature_str(FEAT_KEYCLOAK_ISSUER);
  const char *allowed  = feature_str(FEAT_KEYCLOAK_ALLOWED_CLIENTS);

  if (EmptyString(want_iss) || !info->iss || 0 != strcmp(info->iss, want_iss)) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL OAUTHBEARER: token issuer %s rejected for %C (expected %s; "
              "configure Keycloak issuer or insecure-token-validation)",
              info->iss ? info->iss : "(none)", sptr,
              EmptyString(want_iss) ? "(unconfigured)" : want_iss);
    return 0;
  }
  if (EmptyString(allowed) || !info->azp ||
      !csv_contains_token(allowed, info->azp)) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL OAUTHBEARER: token azp %s rejected for %C (not in "
              "allowed-clients; configure Keycloak allowed-clients or "
              "insecure-token-validation)",
              info->azp ? info->azp : "(none)", sptr);
    return 0;
  }
  return 1;
}

/** Handle decoded OAUTHBEARER data. */
static int sasl_handle_oauthbearer(struct Client *sptr, const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  char authzid[ACCOUNTLEN + 1] = {0};
  const char *token_str = NULL;
  size_t token_len = 0;
  char *token_nul = NULL;
  struct kc_realm realm;
  struct kc_token_info *info = NULL;
  int rc;
  int res;

  /* Parse OAUTHBEARER format */
  if (oauthbearer_parse(decoded, len, authzid, sizeof(authzid),
                        &token_str, &token_len) != 0 || !token_str || token_len == 0) {
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL OAUTHBEARER: Malformed data from %C", sptr);
    sasl_fail_reply(sptr, ": malformed OAUTHBEARER data");
    return -1;
  }

  /* Save authzid if present */
  if (authzid[0])
    ircd_strncpy(session->authzid, authzid, sizeof(session->authzid));

  /* NUL-terminate token for libkc (which expects C strings) */
  token_nul = (char *)MyMalloc(token_len + 1);
  memcpy(token_nul, token_str, token_len);
  token_nul[token_len] = '\0';

  /* Strategy 1: Try local JWKS validation (synchronous, fast if cached) */
  realm.base_url = feature_str(FEAT_KEYCLOAK_URL);
  realm.realm = feature_str(FEAT_KEYCLOAK_REALM);

  rc = kc_jwt_validate_local(realm, token_nul, &info);
  if (rc == KC_SUCCESS && info && info->username) {
    const char *login_as;

    /* F-K3: enforce deployment token policy (issuer + allowed client) unless
     * the operator opted into insecure validation.  A policy violation is a
     * hard failure, NOT a fall-through to introspection (Strategy 2 would
     * re-accept a cryptographically-valid token from the wrong issuer/client). */
    if (!feature_bool(FEAT_KEYCLOAK_INSECURE_TOKEN_VALIDATION) &&
        !oauth_token_policy_ok(info, sptr)) {
      MyFree(token_nul);
      kc_jwt_token_info_free(info);
      sasl_fail_reply(sptr, ": token rejected by server policy");
      return -1;
    }

    login_as = sasl_resolve_login_identity(session, info->username);
    {
      char kcid[ACCOUNT_ID_LEN + 1] = "";
      if (info->sub)
        account_id_from_uuid(info->sub, kcid);   /* the client's own token; none without "sub" */
      Debug((DEBUG_DEBUG, "SASL OAUTHBEARER: local sub \"%s\", compact id \"%s\"",
             info->sub ? info->sub : "", kcid));
      /* A session of this account belonging to another Keycloak id: the
       * local check is not enough -- a deleted user's token still passes
       * it.  Keycloak decides by introspection below, and only a login it
       * confirms may end that session (user, 2026-10-23). */
      if (bounce_account_kc_conflict(login_as,
                                     sasl_id_for(login_as, info->username, kcid))) {
        log_write(LS_SYSTEM, L_INFO, 0,
                  "SASL OAUTHBEARER: %s has a session of another Keycloak id; "
                  "introspecting %C's token", login_as, sptr);
        kc_jwt_token_info_free(info);
        info = NULL;
        goto oauth_introspect;
      }
      log_write(LS_SYSTEM, L_INFO, 0,
                "SASL OAUTHBEARER: JWT validated locally for %s (client %C)",
                login_as, sptr);
      MyFree(token_nul);
      res = sasl_complete_login(sptr, login_as, 0,
                                sasl_id_for(login_as, info->username, kcid),
                                0);  /* a token checked locally */
      kc_jwt_token_info_free(info);
      return res;   /* CPTR_KILLED: sptr is gone */
    }
  }

  if (info) {
    kc_jwt_token_info_free(info);
    info = NULL;
  }

 oauth_introspect:
  /* A verdict the local check is sure of -- not a JWT at all, a bad
   * signature, expired -- is final: asking Keycloak to introspect the
   * same bytes can only say the same, at the cost of a round trip per
   * attempt from whoever is sending them.  Only what local validation
   * could not decide (no key, no username, a fetch failure) goes on to
   * introspection. */
  if (rc == KC_FORBIDDEN) {
    MyFree(token_nul);
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL OAUTHBEARER: token rejected by local validation for %C", sptr);
    sasl_fail_reply(sptr, ": invalid token");
    return -1;
  }

  /* Strategy 2: Fall back to async token introspection */
  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL OAUTHBEARER: JWT local validation failed (rc=%d), "
            "falling back to introspection for %C", rc, sptr);

  session->state = SASL_STATE_WAITING_KC;

  {
    struct sasl_cb_ctx *ctx = (struct sasl_cb_ctx *)MyMalloc(sizeof(struct sasl_cb_ctx));
    ctx->fd = cli_fd(sptr);
    ctx->cookie = cli_saslcookie(sptr);
    ctx->line = cli_line_seq(sptr);
  ctx->line = cli_line_seq(sptr);

    if (kc_token_introspect(token_nul, sasl_oauth_introspect_cb, ctx) != 0) {
      MyFree(ctx);
      MyFree(token_nul);
      log_write(LS_SYSTEM, L_WARNING, 0,
                "SASL OAUTHBEARER: Failed to submit introspection for %C", sptr);
      send_reply(sptr, ERR_SASLFAIL, ": introspection unavailable");
      return -1;
    }
  }

  MyFree(token_nul);
  return 0;
}

/* ---- SCRAM-SHA-256 mechanism handler ---- */

/** Base64 encode helper (returns MyMalloc'd string, caller must MyFree). */
static char *sasl_base64_encode(const unsigned char *input, size_t len)
{
  int outlen = ((len + 2) / 3) * 4;
  char *output = (char *)MyMalloc(outlen + 1);
  EVP_EncodeBlock((unsigned char *)output, input, len);
  return output;
}

/** XOR two byte arrays of equal length. */
static void xor_bytes(unsigned char *out, const unsigned char *a,
                      const unsigned char *b, size_t len)
{
  size_t i;
  for (i = 0; i < len; i++)
    out[i] = a[i] ^ b[i];
}

/** Compute HMAC-SHA-256.  Output must be 32 bytes. */
static int hmac_sha256(const unsigned char *key, size_t key_len,
                       const unsigned char *data, size_t data_len,
                       unsigned char *out)
{
  unsigned int out_len = 32;
  if (!HMAC(EVP_sha256(), key, key_len, data, data_len, out, &out_len))
    return -1;
  return 0;
}

/** Compute SHA-256 hash. Output must be 32 bytes. */
static int sha256_hash(const unsigned char *data, size_t len, unsigned char *out)
{
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx)
    return -1;
  if (!EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) ||
      !EVP_DigestUpdate(ctx, data, len) ||
      !EVP_DigestFinal_ex(ctx, out, NULL)) {
    EVP_MD_CTX_free(ctx);
    return -1;
  }
  EVP_MD_CTX_free(ctx);
  return 0;
}

/** Callback from kc_user_get() — received SCRAM credentials. */
static void sasl_scram_creds_answer(int result, const struct kc_user *user, void *data)
{
  struct sasl_cb_ctx *ctx = (struct sasl_cb_ctx *)data;
  struct Client *acptr;
  struct SASLSession *session;
  unsigned char nonce_bytes[18];
  char *nonce_b64;
  char combined_nonce[128];
  char server_first[512];
  char *server_first_b64;
  size_t decoded_len;

  acptr = LocalClientArray[ctx->fd];
  if (!acptr || cli_saslcookie(acptr) != ctx->cookie) {
    MyFree(ctx);
    return;
  }
  MyFree(ctx);

  session = cli_saslsession(acptr);
  if (!session || session->state != SASL_STATE_WAITING_KC) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL SCRAM: Creds callback for %C but session state is wrong", acptr);
    return;
  }

  /* Check that SCRAM credentials exist for this user */
  if (result != KC_SUCCESS || !user || !user->scram_salt ||
      !user->scram_stored_key || !user->scram_server_key ||
      user->scram_iterations < 1) {
    /* Distinguish connectivity errors from missing credentials */
    if (result != KC_SUCCESS && result != KC_NOT_FOUND)
      sasl_mark_unhealthy(result);
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL SCRAM: No SCRAM credentials for %s (client %C)",
              session->authcid, acptr);
    if (result == KC_SUCCESS || result == KC_NOT_FOUND)
      sasl_failure_count(acptr);              /* no such user or no creds */
    send_reply(acptr, ERR_SASLFAIL, "");
    session->state = SASL_STATE_FAILED;
    EndSASLExchange(acptr);
    if (t_active(&cli_sasltimeout(acptr)))
      timer_del(&cli_sasltimeout(acptr));
    sasl_session_free(acptr);
    sasl_hold_release_from_kc(acptr);
    return;
  }

  /* Spec: SCRAM verifies locally and bypasses the ROPC required-action
   * gate, so enforce the verification policy here.  Parity with PLAIN:
   * key on the pending VERIFY_EMAIL required action (what the ROPC
   * "Account is not fully set up" error keys on), NOT the bare
   * emailVerified flag -- legacy accounts all have emailVerified=false
   * but no pending action, and must not be locked out when the policy
   * is enabled. */
  if (register_verify_email_policy() && user->verify_email_pending) {
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL SCRAM: unverified account %s (client %C)",
              session->authcid, acptr);
    sasl_failure_count(acptr);                /* refused by policy */
    send_fail(acptr, "AUTHENTICATE", "VERIFICATION_REQUIRED", NULL,
              "Your account email is not verified - check your email for "
              "the verification link, then try again");
    send_reply(acptr, ERR_SASLFAIL, "");
    session->state = SASL_STATE_FAILED;
    EndSASLExchange(acptr);
    if (t_active(&cli_sasltimeout(acptr)))
      timer_del(&cli_sasltimeout(acptr));
    sasl_session_free(acptr);
    sasl_hold_release_from_kc(acptr);
    return;
  }

  /* Successful credential lookup confirms Keycloak is reachable */
  if (!kc_sasl_healthy)
    sasl_mark_healthy();

  /* Decode stored key and server key from base64 */
  if (!sasl_base64_decode(user->scram_stored_key, session->scram_stored_key,
                          sizeof(session->scram_stored_key), &decoded_len) ||
      decoded_len != 32) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL SCRAM: Invalid StoredKey for %s", session->authcid);
    send_reply(acptr, ERR_SASLFAIL, "");
    sasl_abort_from_kc(acptr);
    return;
  }
  if (!sasl_base64_decode(user->scram_server_key, session->scram_server_key,
                          sizeof(session->scram_server_key), &decoded_len) ||
      decoded_len != 32) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL SCRAM: Invalid ServerKey for %s", session->authcid);
    send_reply(acptr, ERR_SASLFAIL, "");
    sasl_abort_from_kc(acptr);
    return;
  }

  MyFree(session->scram_salt_b64);          /* free prior before re-dup (F-SW3) */
  DupString(session->scram_salt_b64, user->scram_salt);
  session->scram_iterations = user->scram_iterations;
  session->kc_id[0] = '\0';
  if (user->id)
    account_id_from_uuid(user->id, session->kc_id);

  /* Generate server nonce (18 random bytes → 24 base64 chars) */
  {
    int i;
    for (i = 0; i < 18; i++)
      nonce_bytes[i] = (unsigned char)(ircrandom() & 0xFF);
  }
  nonce_b64 = sasl_base64_encode(nonce_bytes, 18);

  /* Combined nonce = client_nonce + server_nonce */
  {
    /* Extract client nonce from client-first-bare: "n=user,r=<nonce>" */
    const char *r = strstr(session->scram_client_first_bare, ",r=");
    if (!r) {
      MyFree(nonce_b64);
      sasl_fail_reply(acptr, "");             /* the client's first message */
      sasl_abort_from_kc(acptr);
      return;
    }
    snprintf(combined_nonce, sizeof(combined_nonce), "%s%s", r + 3, nonce_b64);
  }
  MyFree(nonce_b64);

  MyFree(session->scram_combined_nonce);    /* free prior before re-dup (F-SW3) */
  DupString(session->scram_combined_nonce, combined_nonce);

  /* Build server-first message: r=<combined>,s=<salt>,i=<iterations> */
  snprintf(server_first, sizeof(server_first), "r=%s,s=%s,i=%d",
           combined_nonce, session->scram_salt_b64, session->scram_iterations);

  MyFree(session->scram_server_first);      /* free prior before re-dup (F-SW3) */
  DupString(session->scram_server_first, server_first);

  /* Base64 encode and send as AUTHENTICATE challenge */
  server_first_b64 = sasl_base64_encode((const unsigned char *)server_first,
                                         strlen(server_first));

  {
    char sendbuf[600];
    snprintf(sendbuf, sizeof(sendbuf), "%s %s", MSG_AUTHENTICATE, server_first_b64);
    sendrawto_one(acptr, sendbuf);
  }
  MyFree(server_first_b64);

  /* Reset chunk accumulation for the next client message (client-final) */
  if (session->accumulated_data) {
    MyFree(session->accumulated_data);
    session->accumulated_data = NULL;
    session->data_len = 0;
    session->data_alloc = 0;
    session->chunks_received = 0;
  }

  /* Now waiting for client-final message */
  session->state = SASL_STATE_SCRAM_SENT;

  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL SCRAM: Sent server-first for %s (client %C)",
            session->authcid, acptr);
}

/** sasl_scram_creds_answer()'s answer, set apart from a later line it may come inside
 * (sasl_kc_answer_begin()). */
static void sasl_scram_creds_cb(int result, const struct kc_user *user, void *data)
{
  struct sasl_kc_answer st;

  sasl_kc_answer_begin(data, &st);
  sasl_scram_creds_answer(result, user, data);
  sasl_kc_answer_end(&st);
}

/** Handle SCRAM client-first message: n,,n=<user>,r=<nonce>
 *  Parses username and client nonce, then async-fetches SCRAM creds from KC.
 */
static int sasl_scram_client_first(struct Client *sptr,
                                    const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *msg = (const char *)decoded;
  const char *bare;
  const char *n_field;
  const char *r_field;
  char username[ACCOUNTLEN + 1];
  struct sasl_cb_ctx *ctx;

  /* Must start with "n,," (no channel binding, no authzid) or "n,a=..," */
  if (len < 5 || msg[0] != 'n' || msg[1] != ',')
    return -1;

  /* Find the start of client-first-message-bare (after "n,,") */
  {
    const char *second_comma = memchr(msg + 2, ',', len - 2);
    if (!second_comma)
      return -1;
    bare = second_comma + 1;
  }

  /* Extract authzid if present */
  if (msg[2] == 'a' && msg[3] == '=') {
    const char *comma = memchr(msg + 4, ',', len - 4);
    if (comma) {
      size_t azlen = comma - msg - 4;
      if (azlen > 0 && azlen < ACCOUNTLEN)  {
        memcpy(session->authzid, msg + 4, azlen);
        session->authzid[azlen] = '\0';
      }
    }
  }

  /* Parse n=<username> */
  n_field = bare;
  if (strncmp(n_field, "n=", 2) != 0)
    return -1;

  r_field = strstr(n_field, ",r=");
  if (!r_field)
    return -1;

  {
    size_t ulen = r_field - n_field - 2;
    if (ulen == 0 || ulen > ACCOUNTLEN) {
      sasl_fail_reply(sptr, ": invalid SCRAM username");
      return -1;
    }
    memcpy(username, n_field + 2, ulen);
    username[ulen] = '\0';
  }

  /* Save authcid and client-first-message-bare for later verification */
  ircd_strncpy(session->authcid, username, sizeof(session->authcid));
  MyFree(session->scram_client_first_bare); /* free prior before re-dup (F-SW3) */
  DupString(session->scram_client_first_bare, bare);

  /* Async fetch user from Keycloak to get SCRAM credentials */
  session->state = SASL_STATE_WAITING_KC;

  ctx = (struct sasl_cb_ctx *)MyMalloc(sizeof(struct sasl_cb_ctx));
  ctx->fd = cli_fd(sptr);
  ctx->cookie = cli_saslcookie(sptr);
  ctx->line = cli_line_seq(sptr);

  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL SCRAM: Fetching credentials for %s (client %C)",
            username, sptr);
  if (kc_user_get(username, sasl_scram_creds_cb, ctx) != 0)
    return sasl_kc_not_started(sptr, ctx, "SCRAM");

  return 0;
}

/** Handle SCRAM client-final message: c=<binding>,r=<nonce>,p=<proof>
 *  Verifies the client proof using stored credentials.
 */
static int sasl_scram_client_final(struct Client *sptr,
                                    const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *msg = (const char *)decoded;
  const char *msg_end = msg + len;
  const char *p_field;
  const char *proof_b64;
  unsigned char client_proof[32];
  unsigned char client_key[32];
  unsigned char stored_key_check[32];
  unsigned char client_sig[32];
  unsigned char server_sig[32];
  char *server_sig_b64;
  char auth_message[2048];
  const char *client_final_without_proof;
  size_t cfwp_len;
  size_t decoded_len;

  /* Find p=<proof> at end of message */
  p_field = strstr(msg, ",p=");
  if (!p_field) {
    sasl_fail_reply(sptr, ": malformed SCRAM client-final");
    return -1;
  }
  proof_b64 = p_field + 3;

  /* Verify the nonce matches */
  {
    const char *r_field = strstr(msg, ",r=");
    if (!r_field || r_field > p_field) {
      sasl_fail_reply(sptr, ": missing nonce in client-final");
      return -1;
    }
    {
      size_t nonce_len = p_field - r_field - 3;
      if (nonce_len != strlen(session->scram_combined_nonce) ||
          strncmp(r_field + 3, session->scram_combined_nonce, nonce_len) != 0) {
        sasl_fail_reply(sptr, ": nonce mismatch");
        return -1;
      }
    }
  }

  /* Decode client proof from base64 */
  if (!sasl_base64_decode(proof_b64, client_proof, sizeof(client_proof), &decoded_len) ||
      decoded_len != 32) {
    sasl_fail_reply(sptr, ": invalid client proof");
    return -1;
  }

  /* Build AuthMessage = client-first-bare + "," + server-first + "," + client-final-without-proof */
  client_final_without_proof = msg;
  cfwp_len = p_field - msg;
  snprintf(auth_message, sizeof(auth_message), "%s,%s,%.*s",
           session->scram_client_first_bare,
           session->scram_server_first,
           (int)cfwp_len, client_final_without_proof);

  /* ClientSignature = HMAC(StoredKey, AuthMessage) */
  if (hmac_sha256(session->scram_stored_key, 32,
                  (const unsigned char *)auth_message, strlen(auth_message),
                  client_sig) != 0) {
    send_reply(sptr, ERR_SASLFAIL, ": HMAC computation failed");
    return -1;
  }

  /* ClientKey = ClientProof XOR ClientSignature */
  xor_bytes(client_key, client_proof, client_sig, 32);

  /* StoredKey' = H(ClientKey) — should match stored StoredKey */
  if (sha256_hash(client_key, 32, stored_key_check) != 0) {
    send_reply(sptr, ERR_SASLFAIL, ": hash computation failed");
    return -1;
  }

  if (memcmp(stored_key_check, session->scram_stored_key, 32) != 0) {
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL SCRAM: Proof verification failed for %s (client %C)",
              session->authcid, sptr);
    sasl_fail_reply(sptr, "");
    return -1;
  }

  /* Verification passed! Compute ServerSignature for mutual auth */
  /* ServerSignature = HMAC(ServerKey, AuthMessage) */
  if (hmac_sha256(session->scram_server_key, 32,
                  (const unsigned char *)auth_message, strlen(auth_message),
                  server_sig) != 0) {
    send_reply(sptr, ERR_SASLFAIL, ": HMAC computation failed");
    return -1;
  }

  /* Send server-final: v=<server_signature> */
  {
    char server_final[128];
    char *sf_b64;

    server_sig_b64 = sasl_base64_encode(server_sig, 32);
    snprintf(server_final, sizeof(server_final), "v=%s", server_sig_b64);
    MyFree(server_sig_b64);

    sf_b64 = sasl_base64_encode((const unsigned char *)server_final,
                                 strlen(server_final));

    {
      char sendbuf[600];
      snprintf(sendbuf, sizeof(sendbuf), "%s %s", MSG_AUTHENTICATE, sf_b64);
      sendrawto_one(sptr, sendbuf);
    }
    MyFree(sf_b64);
  }

  /* Proof verified — wait for client's final ack before completing login */
  session->state = SASL_STATE_SCRAM_VERIFY;

  /* Reset chunk accumulation for the ack */
  if (session->accumulated_data) {
    MyFree(session->accumulated_data);
    session->accumulated_data = NULL;
    session->data_len = 0;
    session->data_alloc = 0;
    session->chunks_received = 0;
  }

  return 0;
}

/** Handle SCRAM client ack after server-final — complete login. */
static int sasl_scram_complete(struct Client *sptr)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *login_as = sasl_resolve_login_identity(session, session->authcid);

  log_write(LS_SYSTEM, L_INFO, 0,
            "SASL SCRAM: Successful authentication for %s (client %C)",
            login_as, sptr);
  return sasl_complete_login(sptr, login_as,
                             0,
                             sasl_id_for(login_as, session->authcid, session->kc_id),
                             1);  /* the credentials were read from Keycloak */
}

/* ---- ECDSA-NIST256P-CHALLENGE mechanism handler ---- */

/** Callback from kc_user_get() — received ECDSA public key. */
static void sasl_ecdsa_key_answer(int result, const struct kc_user *user, void *data)
{
  struct sasl_cb_ctx *ctx = (struct sasl_cb_ctx *)data;
  struct Client *acptr;
  struct SASLSession *session;
  unsigned char challenge[32];
  char *challenge_b64;
  int i;

  acptr = LocalClientArray[ctx->fd];
  if (!acptr || cli_saslcookie(acptr) != ctx->cookie) {
    MyFree(ctx);
    return;
  }
  MyFree(ctx);

  session = cli_saslsession(acptr);
  if (!session || session->state != SASL_STATE_WAITING_KC) {
    return;
  }

  if (result != KC_SUCCESS || !user || !user->ecdsa_pubkey) {
    /* Distinguish connectivity errors from missing credentials */
    if (result != KC_SUCCESS && result != KC_NOT_FOUND)
      sasl_mark_unhealthy(result);
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL ECDSA: No ECDSA key for %s (client %C)",
              session->authcid, acptr);
    if (result == KC_SUCCESS || result == KC_NOT_FOUND)
      sasl_failure_count(acptr);              /* no such user or no key */
    send_reply(acptr, ERR_SASLFAIL, "");
    sasl_abort_from_kc(acptr);
    return;
  }

  /* Successful key lookup confirms Keycloak is reachable */
  if (!kc_sasl_healthy)
    sasl_mark_healthy();

  /* Save the public key PEM for later verification */
  MyFree(session->scram_client_first_bare); /* free prior before re-dup (F-SW3) */
  DupString(session->scram_client_first_bare, user->ecdsa_pubkey);
  /* (Reusing scram_client_first_bare to store ecdsa_pubkey — it's just a string slot) */
  session->kc_id[0] = '\0';
  if (user->id)
    account_id_from_uuid(user->id, session->kc_id);

  /* Generate 32-byte random challenge */
  for (i = 0; i < 32; i++)
    challenge[i] = (unsigned char)(ircrandom() & 0xFF);

  /* Save challenge for verification (reusing scram_stored_key — 32 bytes) */
  memcpy(session->scram_stored_key, challenge, 32);

  /* Send challenge as AUTHENTICATE <base64(challenge)> */
  challenge_b64 = sasl_base64_encode(challenge, 32);
  {
    char sendbuf[600];
    snprintf(sendbuf, sizeof(sendbuf), "%s %s", MSG_AUTHENTICATE, challenge_b64);
    sendrawto_one(acptr, sendbuf);
  }
  MyFree(challenge_b64);

  /* Waiting for signed response */
  session->state = SASL_STATE_SCRAM_SENT;  /* Reuse this state for "challenge sent" */

  /* Reset chunk accumulation for the response */
  if (session->accumulated_data) {
    MyFree(session->accumulated_data);
    session->accumulated_data = NULL;
    session->data_len = 0;
    session->data_alloc = 0;
    session->chunks_received = 0;
  }
}

/** sasl_ecdsa_key_answer()'s answer, set apart from a later line it may come inside
 * (sasl_kc_answer_begin()). */
static void sasl_ecdsa_key_cb(int result, const struct kc_user *user, void *data)
{
  struct sasl_kc_answer st;

  sasl_kc_answer_begin(data, &st);
  sasl_ecdsa_key_answer(result, user, data);
  sasl_kc_answer_end(&st);
}

/** Handle ECDSA client-first: just the authcid (username). */
static int sasl_ecdsa_client_first(struct Client *sptr,
                                    const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *username = (const char *)decoded;
  struct sasl_cb_ctx *ctx;

  if (len == 0 || len > ACCOUNTLEN) {
    sasl_fail_reply(sptr, ": invalid ECDSA username");
    return -1;
  }

  ircd_strncpy(session->authcid, username, sizeof(session->authcid));

  session->state = SASL_STATE_WAITING_KC;

  ctx = (struct sasl_cb_ctx *)MyMalloc(sizeof(struct sasl_cb_ctx));
  ctx->fd = cli_fd(sptr);
  ctx->cookie = cli_saslcookie(sptr);
  ctx->line = cli_line_seq(sptr);

  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL ECDSA: Fetching public key for %s (client %C)",
            session->authcid, sptr);
  if (kc_user_get(session->authcid, sasl_ecdsa_key_cb, ctx) != 0)
    return sasl_kc_not_started(sptr, ctx, "ECDSA");

  return 0;
}

/** Verify ECDSA signature over the challenge. */
static int sasl_ecdsa_verify(struct Client *sptr,
                              const unsigned char *signature, size_t sig_len)
{
  struct SASLSession *session = cli_saslsession(sptr);
  const char *pubkey_pem = session->scram_client_first_bare;  /* Stored earlier */
  BIO *bio = NULL;
  EVP_PKEY *pkey = NULL;
  EVP_MD_CTX *md_ctx = NULL;
  int rc = -1;

  if (!pubkey_pem || !*pubkey_pem) {
    send_reply(sptr, ERR_SASLFAIL, ": no public key");
    return -1;
  }

  /* Load PEM public key */
  bio = BIO_new_mem_buf(pubkey_pem, -1);
  if (!bio)
    goto cleanup;

  pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
  if (!pkey) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL ECDSA: Failed to parse public key for %s", session->authcid);
    goto cleanup;
  }

  /* Verify signature over the challenge */
  md_ctx = EVP_MD_CTX_new();
  if (!md_ctx)
    goto cleanup;

  if (EVP_DigestVerifyInit(md_ctx, NULL, EVP_sha256(), NULL, pkey) != 1)
    goto cleanup;

  if (EVP_DigestVerifyUpdate(md_ctx, session->scram_stored_key, 32) != 1)
    goto cleanup;

  if (EVP_DigestVerifyFinal(md_ctx, signature, sig_len) == 1) {
    rc = 0;  /* Signature valid */
  }

cleanup:
  if (md_ctx)
    EVP_MD_CTX_free(md_ctx);
  if (pkey)
    EVP_PKEY_free(pkey);
  if (bio)
    BIO_free(bio);
  /* A bad key or signature (the client's) leaves its reasons on the
   * thread's OpenSSL error queue, where a TLS connection's next
   * SSL_get_error() would read them as its own (ssl_clear_errors()). */
  ERR_clear_error();

  return rc;
}

/** Handle ECDSA client response: the signed challenge. */
static int sasl_ecdsa_client_response(struct Client *sptr,
                                       const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);

  if (sasl_ecdsa_verify(sptr, decoded, len) == 0) {
    const char *login_as = sasl_resolve_login_identity(session, session->authcid);
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL ECDSA: Successful authentication for %s (client %C)",
              login_as, sptr);
    return sasl_complete_login(sptr, login_as,
                               0,
                               sasl_id_for(login_as, session->authcid, session->kc_id),
                               1);  /* the key was read from Keycloak */
  }

  log_write(LS_SYSTEM, L_INFO, 0,
            "SASL ECDSA: Signature verification failed for %s (client %C)",
            session->authcid, sptr);
  sasl_fail_reply(sptr, "");
  return -1;
}

/** Top-level ECDSA handler — dispatches based on progress. */
static int sasl_handle_ecdsa(struct Client *sptr, const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);

  if (!session->scram_client_first_bare) {
    /* First message: username */
    return sasl_ecdsa_client_first(sptr, decoded, len);
  } else {
    /* Second message: signed challenge */
    return sasl_ecdsa_client_response(sptr, decoded, len);
  }
}

/** Top-level SCRAM-SHA-256 handler — dispatches based on SCRAM progress.
 *  Uses presence of scram_server_first to distinguish client-first from client-final,
 *  since sasl_continue's chunk accumulation overwrites session->state to WAITING_DATA.
 */
static int sasl_handle_scram(struct Client *sptr, const unsigned char *decoded, size_t len)
{
  struct SASLSession *session = cli_saslsession(sptr);

  if (session->state == SASL_STATE_SCRAM_VERIFY) {
    /* Client ack after server-final v= message — complete login */
    return sasl_scram_complete(sptr);
  } else if (!session->scram_server_first) {
    /* Haven't sent server-first yet — this is client-first */
    return sasl_scram_client_first(sptr, decoded, len);
  } else {
    /* Already sent server-first — this is client-final */
    return sasl_scram_client_final(sptr, decoded, len);
  }
}

#endif /* USE_LIBKC */

/* ---- Framework functions ---- */

int sasl_local_available(void)
{
#ifdef USE_LIBKC
  return sasl_local_initialized && feature_bool(FEAT_SASL_LOCAL) && kc_sasl_healthy;
#else
  return 0;
#endif
}

const char *sasl_local_mechanisms(void)
{
  const char *mechs;
  if (!sasl_local_available())
    return NULL;
  mechs = feature_str(FEAT_SASL_LOCAL_MECHANISMS);
  return (mechs && *mechs) ? mechs : "PLAIN,OAUTHBEARER";
}

/** Check if a mechanism name appears in a comma-separated list. */
static int sasl_mech_enabled(const char *mechanism)
{
  const char *list = feature_str(FEAT_SASL_LOCAL_MECHANISMS);
  const char *p;
  size_t len;

  if (!list || !*list)
    return 0;

  len = strlen(mechanism);
  for (p = list; *p; ) {
    if (ircd_strncmp(p, mechanism, len) == 0
        && (p[len] == ',' || p[len] == '\0'))
      return 1;
    p = strchr(p, ',');
    if (!p)
      break;
    p++;  /* skip comma */
  }
  return 0;
}

int sasl_start(struct Client *sptr, const char *mechanism)
{
  enum SASLMechanism mech;

  if (!sasl_local_available())
    return -1;

  /* Parse mechanism name */
  if (ircd_strcmp(mechanism, "PLAIN") == 0)
    mech = SASL_MECH_PLAIN;
  else if (ircd_strcmp(mechanism, "EXTERNAL") == 0)
    mech = SASL_MECH_EXTERNAL;
  else if (ircd_strcmp(mechanism, "OAUTHBEARER") == 0)
    mech = SASL_MECH_OAUTHBEARER;
  else if (ircd_strcmp(mechanism, "SCRAM-SHA-256") == 0)
    mech = SASL_MECH_SCRAM_SHA256;
  else if (ircd_strcmp(mechanism, "ECDSA-NIST256P-CHALLENGE") == 0)
    mech = SASL_MECH_ECDSA;
  else
    return -1;  /* Unknown mechanism — fall through to P10 */

  /* Check if this mechanism is enabled in SASL_LOCAL_MECHANISMS */
  if (!sasl_mech_enabled(mechanism))
    return -1;  /* Disabled — fall through to P10 */

#ifdef USE_LIBKC
  {
    struct SASLSession *session;

    /* Allocate session */
    session = sasl_session_alloc(mech);
    cli_saslsession(sptr) = session;

    /* Generate SASL cookie if needed */
    if (!cli_saslcookie(sptr)) {
      do {
        cli_saslcookie(sptr) = ircrandom() & 0x7fffffff;
      } while (!cli_saslcookie(sptr));
      cli_saslstart(sptr) = CurrentTime;
      if (cli_auth(sptr))
        auth_sasl_start(cli_auth(sptr));
    }

    /* Send AUTHENTICATE + to request client data */
    sendrawto_one(sptr, MSG_AUTHENTICATE " +");

    /* Start timeout timer */
    if (!t_active(&cli_sasltimeout(sptr))) {
      cli_freeflag(sptr) |= FREEFLAG_SASLTIMER;
      timer_add(&cli_sasltimeout(sptr), sasl_local_timeout_cb, cli_connect(sptr),
                TT_RELATIVE, feature_int(FEAT_SASL_TIMEOUT));
    }

    return 0;
  }
#else
  return -1;
#endif
}

int sasl_continue(struct Client *sptr, const char *data)
{
  struct SASLSession *session = cli_saslsession(sptr);

  if (!session)
    return -1;

  /* OAUTHBEARER §3.2.3: After server sends error challenge, client responds
   * with dummy data or "*".  Either way, we send ERR_SASLFAIL and clean up. */
  if (session->state == SASL_STATE_FAILED) {
    if (!session->fail_unavailable)
      sasl_failure_count(sptr);        /* a refused token: counted */
    send_reply(sptr, ERR_SASLFAIL, "");
    return sasl_abort_local(sptr);
  }

  /* Only accept data in states that expect client messages.
   * SCRAM_SENT also accepts data (client-final after server-first).
   * SCRAM_VERIFY accepts the final client ack after server-final. */
  if (session->state != SASL_STATE_INIT &&
      session->state != SASL_STATE_WAITING_DATA &&
      session->state != SASL_STATE_SCRAM_SENT &&
      session->state != SASL_STATE_SCRAM_VERIFY)
    return -1;

  /* Handle chunk accumulation per IRCv3 SASL spec:
   * - Exactly 400 bytes = more data follows
   * - "+" alone after a 400-byte chunk = previous chunk was final
   * - < 400 bytes = final chunk
   */
  if (data[0] == '+' && data[1] == '\0') {
    /* Empty continuation or final marker after 400-byte chunk */
    if (!session->accumulated_data || session->data_len == 0) {
      /* No accumulated data — this is an empty response (valid for some mechs) */
      goto dispatch;
    }
    /* Previous 400-byte chunk was the last one — dispatch accumulated data */
    goto dispatch;
  }

  {
    size_t chunk_len = strlen(data);

    /* Accumulate data */
    if (!session->accumulated_data) {
      session->data_alloc = (chunk_len < 400) ? chunk_len + 1 : SASL_DATA_MAX;
      session->accumulated_data = (char *)MyMalloc(session->data_alloc);
      session->data_len = 0;
    }

    /* Check for overflow */
    if (session->data_len + chunk_len >= session->data_alloc) {
      size_t new_alloc = session->data_len + chunk_len + 1;
      if (new_alloc > SASL_DATA_MAX) {
        sasl_failure_count(sptr);
        send_reply(sptr, ERR_SASLTOOLONG);
        return sasl_abort_local(sptr);
      }
      session->accumulated_data = (char *)MyRealloc(session->accumulated_data, new_alloc);
      session->data_alloc = new_alloc;
    }

    memcpy(session->accumulated_data + session->data_len, data, chunk_len);
    session->data_len += chunk_len;
    session->accumulated_data[session->data_len] = '\0';
    session->chunks_received++;
    session->state = SASL_STATE_WAITING_DATA;

    /* If exactly 400 bytes, more data expected */
    if (chunk_len == 400)
      return 0;
  }

dispatch:
  /* The client's message goes to the mechanism, and through it to the
   * backend (Keycloak, or the caches that stand for it): from here an end
   * without a login the client brings about counts (SASL_MAX_FAILURES,
   * sasl_exchange_abandoned()). */
  con_sasl_xflags(cli_connect(sptr)) |= SASLX_SENT;
  con_sasl_xflags(cli_connect(sptr)) &= ~SASLX_CLIENTTURN;

  /* We have all the data — decode base64 and dispatch to mechanism handler.
   * A handler answers 0 to go on, -1 to have the exchange aborted here, or
   * CPTR_KILLED when the exchange ended inside it and the registration it
   * resumed exited or freed sptr: that goes to the parser, and nothing
   * here touches sptr (no abort: the exchange is over). */
  {
    unsigned char decoded[SASL_DATA_MAX];
    size_t decoded_len = 0;
    int rc = 0;

    if (session->accumulated_data && session->data_len > 0) {
      if (!sasl_base64_decode(session->accumulated_data, decoded,
                              sizeof(decoded) - 1, &decoded_len)) {
        sasl_fail_reply(sptr, ": base64 decode failed");
        return sasl_abort_local(sptr);
      }
    }
    /* Null-terminate — SCRAM handlers use strstr/strlen on decoded text */
    decoded[decoded_len] = '\0';

    switch (session->mech) {
#ifdef USE_LIBKC
      case SASL_MECH_PLAIN:
        rc = sasl_handle_plain(sptr, decoded, decoded_len);
        break;
      case SASL_MECH_EXTERNAL:
        rc = sasl_handle_external(sptr, decoded, decoded_len);
        break;
      case SASL_MECH_OAUTHBEARER:
        rc = sasl_handle_oauthbearer(sptr, decoded, decoded_len);
        break;
      case SASL_MECH_SCRAM_SHA256:
        rc = sasl_handle_scram(sptr, decoded, decoded_len);
        break;
      case SASL_MECH_ECDSA:
        rc = sasl_handle_ecdsa(sptr, decoded, decoded_len);
        break;
#endif
      default:
        send_reply(sptr, ERR_SASLFAIL, ": unsupported mechanism");
        return sasl_abort_local(sptr);
    }
    if (rc == CPTR_KILLED)
      return CPTR_KILLED;
    if (rc < 0)
      return sasl_abort_local(sptr);
  }

  return 0;
}

/** End a local exchange: its timer, cookie and session.
 * @return 0 when there was no local exchange, else 1. */
static int sasl_abort_cleanup(struct Client *sptr)
{
  if (!cli_saslsession(sptr))
    return 0;

  /* Clean up timer */
  if (t_active(&cli_sasltimeout(sptr)))
    timer_del(&cli_sasltimeout(sptr));

  /* Clean up session state */
  EndSASLExchange(sptr);
  sasl_session_free(sptr);
  return 1;
}

int sasl_abort_local(struct Client *sptr)
{
  if (!sasl_abort_cleanup(sptr))
    return 0;

  /* Unblock registration.  The result is whether sptr survived it
   * (CPTR_KILLED when registration exits or frees the client); a handler
   * that returns this to the parser must not touch sptr afterwards. */
  return sasl_hold_release(sptr);
}

#ifdef USE_LIBKC
/** sasl_abort_local() for a Keycloak answer: the registration check is
 * left to the event loop (sasl_hold_release_from_kc()). */
static void sasl_abort_from_kc(struct Client *acptr)
{
  if (sasl_abort_cleanup(acptr))
    sasl_hold_release_from_kc(acptr);
}
#endif

/* ---- Timeout callback for local SASL ---- */

/* The timer lives in the client's Connection and keeps it allocated
 * (FREEFLAG_SASLTIMER) until ET_DESTROY, like con_proc: the abort
 * below resumes registration, which may exit the client, and
 * timer_run() still touches the timer after the callback returns. */
static void sasl_local_timeout_cb(struct Event *ev)
{
  struct Client *cptr;
  struct Connection *con;

  assert(0 != ev_timer(ev));
  assert(0 != t_data(ev_timer(ev)));
  assert(ET_DESTROY == ev_type(ev) || ET_EXPIRE == ev_type(ev));

  con = (struct Connection *)t_data(ev_timer(ev));
  cptr = con_client(con);

  assert(0 == cptr || con == cli_connect(cptr));

  if (ev_type(ev) == ET_DESTROY) {
    con_freeflag(con) &= ~FREEFLAG_SASLTIMER;

    if (!con_freeflag(con) && !cptr)
      free_connection(con); /* client is being destroyed */
  } else if (cptr) {
    if (cli_saslsession(cptr)) {
      /* Local SASL timeout */
      log_write(LS_SYSTEM, L_INFO, 0,
                "SASL: Local session timeout for %C", cptr);
      sasl_exchange_abandoned(cptr, 1);
      send_reply(cptr, ERR_SASLFAIL, ": request timed out");
      sasl_abort_local(cptr);
    }
  }
}

/* ---- Initialization and health tracking ---- */

int sasl_local_init(void)
{
#ifdef USE_LIBKC
  if (!feature_bool(FEAT_SASL_LOCAL))
    return 0;  /* Not an error — just not configured */

  /* Verify Keycloak config is present */
  if (EmptyString(feature_str(FEAT_KEYCLOAK_URL)) ||
      EmptyString(feature_str(FEAT_KEYCLOAK_CLIENT_ID)) ||
      EmptyString(feature_str(FEAT_KEYCLOAK_CLIENT_SECRET))) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "SASL LOCAL: Missing Keycloak configuration (URL/CLIENT_ID/CLIENT_SECRET)");
    return -1;
  }

  sasl_local_initialized = 1;
  kc_sasl_healthy = 1;  /* Optimistic — kc_keycloak_init() already succeeded */

  /* Initialize auth caches */
  authcache_init();

  log_write(LS_SYSTEM, L_NOTICE, 0,
            "SASL LOCAL: Initialized — will validate credentials via Keycloak");

  /* Prime the Keycloak client credentials token (async — fires callback
   * when complete, which also validates Keycloak availability) */
  kc_token_ensure(sasl_health_cb, NULL);

  /* Prime the JWKS cache for offline JWT validation (sync HTTP — blocks
   * briefly on first fetch, then cached for 1 hour) */
  {
    struct kc_realm realm;
    realm.base_url = feature_str(FEAT_KEYCLOAK_URL);
    realm.realm = feature_str(FEAT_KEYCLOAK_REALM);
    if (kc_jwt_prime_cache(realm) == KC_SUCCESS) {
      log_write(LS_SYSTEM, L_NOTICE, 0,
                "SASL LOCAL: JWKS cache primed for OAUTHBEARER");
    } else {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "SASL LOCAL: Failed to prime JWKS cache — OAUTHBEARER will fetch on first use");
    }
  }

  return 0;
#else
  return -1;
#endif
}

/** Start periodic health retry timer (called when Keycloak becomes unhealthy). */
#ifdef USE_LIBKC
static void sasl_start_health_retry(void)
{
  int interval;

  if (sasl_health_retry_timer_active)
    return;

  interval = feature_int(FEAT_SASL_HEALTH_INTERVAL);
  if (interval <= 0)
    interval = 30;

  timer_add(timer_init(&sasl_health_retry_timer), sasl_health_retry_timer_cb,
            NULL, TT_PERIODIC, interval);
  sasl_health_retry_timer_active = 1;

  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL LOCAL: Health retry timer started (interval %d seconds)", interval);
}

/** Stop periodic health retry timer (called when Keycloak recovers). */
static void sasl_stop_health_retry(void)
{
  if (!sasl_health_retry_timer_active)
    return;

  timer_del(&sasl_health_retry_timer);
  sasl_health_retry_timer_active = 0;

  log_write(LS_SYSTEM, L_DEBUG, 0,
            "SASL LOCAL: Health retry timer stopped — Keycloak is healthy");
}

/** Restart the health retry timer with the current FEAT_SASL_HEALTH_INTERVAL.
 * No-op if the timer is not currently running — the timer is only armed
 * while Keycloak is unhealthy, so the new interval naturally takes effect
 * on the next failure when start_health_retry re-reads the feature. */
void sasl_health_restart_timer(void)
{
  if (!sasl_health_retry_timer_active)
    return;

  timer_del(&sasl_health_retry_timer);
  sasl_health_retry_timer_active = 0;
  sasl_start_health_retry();
}

/** Periodic health retry timer callback — probes Keycloak when unhealthy. */
static void sasl_health_retry_timer_cb(struct Event *ev)
{
  if (ev_type(ev) == ET_EXPIRE) {
    if (kc_sasl_healthy) {
      /* Already recovered (e.g. via sasl_plain_cb path) — stop retrying */
      sasl_stop_health_retry();
      return;
    }
    log_write(LS_SYSTEM, L_DEBUG, 0,
              "SASL LOCAL: Health retry — probing Keycloak availability");
    kc_token_ensure(sasl_health_cb, NULL);
  } else if (ev_type(ev) == ET_DESTROY) {
    sasl_health_retry_timer_active = 0;
  }
}

/** Mark Keycloak as unhealthy and start retry timer.
 *  Tells clients what that changes in CAP LS if transitioning from healthy.
 */
static void sasl_mark_unhealthy(int result)
{
  sasl_mark_unhealthy_why(result, NULL);
}

/** sasl_mark_unhealthy(), with Keycloak's own text for the cause (network
 *  bytes, logged through sasl_log_safe()), or NULL when there is none. */
static void sasl_mark_unhealthy_why(int result, const char *reason)
{
  int was_healthy = kc_sasl_healthy;
  char shown[200];

  kc_sasl_healthy = 0;
  if (was_healthy && sasl_local_initialized) {
    if (reason)
      log_write(LS_SYSTEM, L_WARNING, 0,
                "SASL LOCAL: Keycloak became unreachable (result %d: %s) — removing SASL",
                result, sasl_log_safe(reason, shown, sizeof(shown)));
    else
      log_write(LS_SYSTEM, L_WARNING, 0,
                "SASL LOCAL: Keycloak became unreachable (result %d) — removing SASL", result);
    sasl_tell_now("Keycloak unreachable");
  }
  sasl_start_health_retry();
}

/** Mark Keycloak as healthy and stop retry timer.
 *  Tells clients what that changes in CAP LS if transitioning from unhealthy.
 */
static void sasl_mark_healthy(void)
{
  int was_healthy = kc_sasl_healthy;

  kc_sasl_healthy = 1;
  if (!was_healthy && sasl_local_initialized) {
    log_write(LS_SYSTEM, L_NOTICE, 0,
              "SASL LOCAL: Keycloak is now reachable — advertising SASL");
    sasl_tell_now("Keycloak reachable");
  }
  sasl_stop_health_retry();
}

/** Health check callback — called from kc_token_ensure() result. */
static void sasl_health_cb(int result, const struct kc_access_token *token, void *data)
{
  if (result == KC_SUCCESS) {
    sasl_mark_healthy();
  } else {
    sasl_mark_unhealthy(result);
  }
}
#endif

void sasl_health_check(void)
{
#ifdef USE_LIBKC
  if (!sasl_local_initialized || !feature_bool(FEAT_SASL_LOCAL))
    return;
  kc_token_ensure(sasl_health_cb, NULL);
#endif
}
