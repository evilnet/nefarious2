/*
 * IRC - Internet Relay Chat, ircd/bouncer_session.c
 * Copyright (C) 2025 Nefarious Development
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */
/** @file
 * @brief Built-in bouncer session registry implementation.
 *
 * Sessions are distributed across all servers via P10 BS tokens,
 * following the same BURST model as nicks and channels.
 */
#include "config.h"

#include "bouncer_session.h"
#include "recv_classify.h"
#include "bouncer_record.h"
#include "bouncer_converge.h"
#include "bouncer_wire.h"
#include "bouncer_count.h"
#include "bouncer_rebind_auth.h"
#include "bouncer_transplant.h"
#include "account_id.h"
#include "exit_reason.h"
#include "websocket.h"
#include "chathistory_ephemeral.h"
#include "chathistory_presence.h"
#include "session_markread.h"
#include "webpush.h"
#include "IPcheck.h"
#include "capab.h"
#include "channel.h"
#include "class.h"
#include "fakelag.h"
#include "authtoken.h"
#include "client.h"
#include "history.h"
#include "ircd.h"
#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "ircd_alloc.h"
#include "ircd_osdep.h"
#include "ircd_features.h"
#include "ircd_geoip.h"
#include "ircd_log.h"
#include "listener.h"
#include "list.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "random.h"
#include "ircd_string.h"
#include "forwarded_label.h"
#include "m_batch.h"
#include "match.h"
#include "metadata.h"
#include "metadata_sync.h"
#include "msg.h"
#include "persistence_profile.h"
#include "numeric.h"
#include "numnicks.h"
#include "send.h"
#include "hash.h"
#include "querycmds.h"
#include "userload.h"
#include "replay.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "parse.h"
#include "s_conf.h"
#include "s_debug.h"
#include "handlers.h"
#include "s_misc.h"
#include "s_serv.h"
#include "s_user.h"
#include "sasl_auth.h"
#include "msgq.h"
#include "struct.h"
#include "motd.h"
#include "version.h"
#include "watch.h"

#include <assert.h>
#include <errno.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef USE_SSL
#include "ssl.h"
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#endif

/* ---------------------------------------------------------------- */
/* Hash tables                                                       */
/* ---------------------------------------------------------------- */

/** Token hash table - for O(1) RESUME lookups. */
static struct BouncerSession *tokenHash[BOUNCE_TOKEN_HASHSIZE];
static struct Client *link_with_unread(int aware);

/** Account hash table - for per-account enumeration. */
static struct AccountSessions *accountHash[BOUNCE_ACCOUNT_HASHSIZE];

/* Forward declarations for MDBX persistence (defined after bounce_snapshot_channels) */
static int bounce_db_put(struct BouncerSession *session);
static int bounce_db_del(const char *sessid);

static void orphan_arm(void);

/** Set the primary an alias follows.  Every write of a LOCAL alias's
 * alias_primary goes through here (the BX C filings of another server's
 * alias set theirs directly: no socket, no sweep), so the two things that
 * hang on that pointer cannot be missed:
 * - a pointer made non-NULL, or a client that is no longer an alias (a
 *   promote), ends any hold of its input (s_bsd.c client_input_wake());
 *   a promote also forgets its memberships' cached ban verdicts;
 * - a local alias left with none is an orphan: the orphan sweep is armed,
 *   which re-points or exits it within its window.  Before, only two of
 *   the five NULL writes armed it, and a device the D.2 demote left
 *   without a primary (its finish refused) waited for an unrelated orphan.
 * @param[in] a The client (an alias, or one just promoted from one).
 * @param[in] p Its primary, or NULL. */
static void alias_set_primary(struct Client *a, struct Client *p)
{
  cli_user(a)->alias_primary = p;   /* alias-primary-write: allowed (the setter) */
  /* A promote (the client is no longer an alias): the ban verdicts its
   * memberships cached were made under another face -- a primary that
   * the D.2 demote or the reconcile made an alias kept them, and its nick
   * was rewritten since without a clear (the alias face, orphan_follow(),
   * the session rename) -- and are read again from now on. */
  if (!p && !IsBouncerAlias(a))
    member_ban_cache_clear(a);
  if (p || !IsBouncerAlias(a))
    client_input_wake(a);
  else if (MyConnect(a))
    orphan_arm();
}

/* ---------------------------------------------------------------- */
/* Connection stats accumulation helpers                              */
/* ---------------------------------------------------------------- */

/** Aggregate ghost's Connection counters into session totals and zero them.
 * Called when the primary connection is truly gone (hold, dying primary). */
static void bounce_accumulate_and_reset_primary(struct BouncerSession *session,
                                                 struct Client *ghost)
{
  struct Connection *con = cli_connect(ghost);
  session->hs_agg_sendB    += con_sendB(con);
  session->hs_agg_receiveB += con_receiveB(con);
  session->hs_agg_sendM    += con_sendM(con);
  session->hs_agg_receiveM += con_receiveM(con);
  con_sendB(con) = con_receiveB(con) = 0;
  con_sendM(con) = con_receiveM(con) = 0;
}

/* ---------------------------------------------------------------- */
/* Connection history helpers                                        */
/* ---------------------------------------------------------------- */

/** Record a connect event in the session's connection history.
 * Deduplicates by IP — if the IP already exists, updates its last_connect
 * time and increments the count. Otherwise adds a new entry (evicting
 * the oldest if the history is full).
 * @param[in] session Bouncer session.
 * @param[in] ip Remote IP string.
 * @param[in] host Resolved hostname (may be same as ip).
 */
static void bounce_history_connect(struct BouncerSession *session,
                                    const char *ip, const char *host)
{
  struct BounceConnHistory *h;
  int i;

  /* Look for existing entry with same IP */
  for (i = 0; i < session->hs_histcount; i++) {
    h = &session->hs_history[i];
    if (0 == strcmp(h->bch_ip, ip)) {
      h->bch_last_connect = (int64_t)CurrentTime;
      h->bch_last_disconnect = 0;
      h->bch_count++;
      /* Update hostname in case it changed */
      ircd_strncpy(h->bch_host, host, HOSTLEN + 1);
      /* Move to front (most recent first) */
      if (i > 0) {
        struct BounceConnHistory tmp = *h;
        memmove(&session->hs_history[1], &session->hs_history[0],
                i * sizeof(struct BounceConnHistory));
        session->hs_history[0] = tmp;
      }
      return;
    }
  }

  /* New IP — make room at front */
  if (session->hs_histcount < BOUNCER_MAX_CONN_HISTORY)
    session->hs_histcount++;
  /* Shift existing entries down (drop oldest if full) */
  if (session->hs_histcount > 1)
    memmove(&session->hs_history[1], &session->hs_history[0],
            (session->hs_histcount - 1) * sizeof(struct BounceConnHistory));

  /* Fill in new entry at front */
  h = &session->hs_history[0];
  memset(h, 0, sizeof(*h));
  ircd_strncpy(h->bch_ip, ip, SOCKIPLEN + 1);
  ircd_strncpy(h->bch_host, host, HOSTLEN + 1);
  h->bch_last_connect = (int64_t)CurrentTime;
  h->bch_last_disconnect = 0;
  h->bch_count = 1;
}

/** Record a disconnect event for the given IP in connection history.
 * Sets last_disconnect timestamp on the matching entry.
 * @param[in] session Bouncer session.
 * @param[in] ip Remote IP string.
 */
static void bounce_history_disconnect(struct BouncerSession *session,
                                       const char *ip)
{
  int i;
  for (i = 0; i < session->hs_histcount; i++) {
    if (0 == strcmp(session->hs_history[i].bch_ip, ip)) {
      session->hs_history[i].bch_last_disconnect = (int64_t)CurrentTime;
      return;
    }
  }
}

/* ---------------------------------------------------------------- */
/* Periodic dirty session persistence                                 */
/* ---------------------------------------------------------------- */

static struct Timer dirty_persist_timer;
static int dirty_persist_timer_active;

/* Forward declarations for persistence functions */
static int bounce_db_put(struct BouncerSession *session);

/** Timer callback: write every dirty session we hold
 * (bounce_session_persist_now(): a live one with its channels snapshotted
 * and its stamp recomputed, a held one as it is -- a change marked on our
 * held ghost (BS O, BX K, BOUNCER SET SESSION) would otherwise wait for
 * the next hold or shutdown), then reschedule.
 *
 * IMPORTANT: Use timer_chg() to reschedule, NOT timer_init() + timer_add().
 * timer_init() clears GEN_MARKED which corrupts the event system state.
 * timer_chg() properly handles reschedule during callback by setting
 * GEN_READD and letting timer_run() re-enqueue after callback returns.
 */
static void bounce_dirty_persist_cb(struct Event *ev)
{
  int i;
  struct BouncerSession *s;
  int count = 0;
  int interval;

  /* ET_DESTROY is sent when the timer is being shut down (e.g., during
   * server shutdown or feature disable). Just mark inactive and return. */
  if (ev_type(ev) == ET_DESTROY) {
    dirty_persist_timer_active = 0;
    return;
  }

  if (!feature_bool(FEAT_BOUNCER_PERSIST) || !metadata_lmdb_is_available()) {
    dirty_persist_timer_active = 0;
    return;
  }

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (s = tokenHash[i]; s; s = s->hs_tnext) {
      /* Per redesign C.2: persistence is keyed on actual local holding,
       * not historical hs_origin. */
      if (!session_has_local_holder(s))
        continue;

      if (!s->hs_dirty || !s->hs_client)
        continue;

      /* On failure the session stays dirty: retried next interval. */
      if (bounce_session_persist_now(s, 0) == 0)
        count++;
    }
  }

  if (count > 0) {
    Debug((DEBUG_INFO, "bouncer_persist: periodic — persisted %d dirty sessions", count));
  }

  /* Reschedule timer using timer_chg() which properly handles
   * reschedule during callback (sets GEN_READD flag). */
  interval = feature_int(FEAT_BOUNCER_PERSIST_INTERVAL);
  if (interval > 0) {
    timer_chg(&dirty_persist_timer, TT_RELATIVE, interval);
  } else {
    dirty_persist_timer_active = 0;
  }
}

/** Start the periodic dirty persist timer if not already running. */
static void bounce_start_dirty_persist_timer(void)
{
  int interval;

  if (dirty_persist_timer_active)
    return;

  if (!feature_bool(FEAT_BOUNCER_PERSIST))
    return;

  interval = feature_int(FEAT_BOUNCER_PERSIST_INTERVAL);
  if (interval <= 0)
    return;

  timer_add(timer_init(&dirty_persist_timer), bounce_dirty_persist_cb,
            NULL, TT_RELATIVE, interval);
  dirty_persist_timer_active = 1;
}

/** Apply a runtime change to FEAT_BOUNCER_PERSIST_INTERVAL to the live timer.
 * If the timer is armed, re-arm it for the new interval so the next fire
 * happens at the updated cadence rather than waiting for the previously
 * scheduled tick.  No-op when the timer isn't running (no dirty sessions). */
void bounce_dirty_persist_restart_timer(void)
{
  int interval;

  if (!dirty_persist_timer_active)
    return;

  interval = feature_int(FEAT_BOUNCER_PERSIST_INTERVAL);
  if (interval <= 0) {
    timer_del(&dirty_persist_timer);
    dirty_persist_timer_active = 0;
    return;
  }

  /* TT_RELATIVE accepts timer_chg (only TT_PERIODIC is asserted against). */
  timer_chg(&dirty_persist_timer, TT_RELATIVE, interval);
}

/** See include/bouncer_session.h. */
void bounce_hold_pref_changed(struct Client *cptr, int on)
{
  struct BouncerSession *s = bounce_get_session(cptr);

  if (!s)
    return;
  if (on)
    bounce_session_mark_dirty(s);
  else
    bounce_session_persist_now(s, 0);
}

/** See include/bouncer_session.h. */
void bounce_restamp_sessions(void)
{
  struct BouncerSession *s;
  int i;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      if (s->hs_state == BOUNCE_ACTIVE && s->hs_client
          && MyUser(s->hs_client) && !IsBouncerAlias(s->hs_client))
        bounce_session_mark_dirty(s);
}

/** See include/bouncer_session.h. */
void bounce_session_mark_dirty(struct BouncerSession *session)
{
  if (!session)
    return;

  session->hs_dirty = 1;

  /* Ensure the persist timer is running */
  bounce_start_dirty_persist_timer();
}

/** @a session is live again: the hold reason is the last hold's, and
 * /CHECK shows it only while held.  A revive or attach (@a resumed) gives
 * it to the resume summary's "Previous disconnect"; another way out of
 * the hold (a device taking over, the KEEP repair, our held copy yielding
 * to another server's live one) drops it (review m4). */
static void bounce_hold_reason_done(struct BouncerSession *session,
                                    int resumed)
{
  if (resumed)
    ircd_strncpy(session->hs_resume_reason, session->hs_hold_reason,
                 sizeof(session->hs_resume_reason));
  session->hs_hold_reason[0] = '\0';
}

/** Mark a bouncer session as dirty (needs periodic persist).
 * Called from channel.c on JOIN/PART/KICK and MODE changes.
 * @param[in] cptr Client whose session to mark dirty.
 */
void bounce_mark_dirty(struct Client *cptr)
{
  struct BouncerSession *session;

  if (!cptr)
    return;

  session = bounce_get_session(cptr);
  if (!session || session->hs_state != BOUNCE_ACTIVE)
    return;

  bounce_session_mark_dirty(session);
}

/** See include/bouncer_session.h. */
void bounce_shown_host_changed(struct Client *cptr)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!cptr || !cli_user(cptr) || !IsAccount(cptr))
    return;
  as = bounce_find_by_account(cli_account(cptr));
  if (!as)
    return;

  /* Every record that names it as its primary, never the one
   * bounce_get_session() prefers: that answers with a record which only
   * lists the client as a device when it comes first, and with one of
   * two that name it.  Only a primary's own face is in a record.  A held
   * session is marked too (bounce_mark_dirty() skips it): the tick
   * writes a held one as it is. */
  for (s = as->as_sessions; s; s = s->hs_anext)
    if (s->hs_client == cptr)
      bounce_session_mark_dirty(s);
}

/* ---------------------------------------------------------------- */
/* Hash functions                                                    */
/* ---------------------------------------------------------------- */

/** Compute hash for a token string. */
static unsigned int token_hash(const char *token)
{
  unsigned int h = 0;
  while (*token)
    h = h * 31 + (unsigned char)*token++;
  return h % BOUNCE_TOKEN_HASHSIZE;
}

/** Compute hash for an account name (case-insensitive). */
static unsigned int account_hash(const char *account)
{
  unsigned int h = 0;
  while (*account)
    h = h * 31 + (unsigned char)ToLower(*account++);
  return h % BOUNCE_ACCOUNT_HASHSIZE;
}

/* ---------------------------------------------------------------- */
/* Token generation                                                  */
/* ---------------------------------------------------------------- */

/** Base64 alphabet for token encoding. */
static const char b64chars[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Generate a cryptographically random session token.
 * Format: <2-char server numeric><62 random base64 chars>
 * @param[out] buf Buffer of at least BOUNCER_TOKEN_LEN+1 bytes.
 */
static void generate_token(char *buf)
{
  const char *yxx = cli_yxx(&me);
  unsigned char raw[48]; /* 48 bytes = 64 base64 chars, we use 62 */
  int i;

  /* Prefix with server numeric (2 chars) */
  buf[0] = yxx[0];
  buf[1] = yxx[1];

#ifdef USE_SSL
  if (RAND_bytes(raw, sizeof(raw)) != 1) {
    /* Fallback: use ircrandom if RAND_bytes fails */
    for (i = 0; i < (int)sizeof(raw); i++)
      raw[i] = (unsigned char)(ircrandom() & 0xFF);
  }
#else
  for (i = 0; i < (int)sizeof(raw); i++)
    raw[i] = (unsigned char)(ircrandom() & 0xFF);
#endif

  /* Encode 62 chars of base64 */
  for (i = 0; i < 62; i++)
    buf[2 + i] = b64chars[raw[i % sizeof(raw)] % 64];

  buf[BOUNCER_TOKEN_LEN] = '\0';
}

/** Test whether @a sessid is already in use locally — i.e. assigned to
 * any active Client or persisted bouncer session record this server
 * knows about.  Returns 1 on collision (don't mint this value), 0 if
 * safe to use.  Called from generate_sessid()'s retry loop; cheap
 * because session minting is rare.  See "UUID collision defense"
 * comment on generate_sessid() for the threat model. */
static int sessid_in_use_locally(const char *sessid)
{
  /* Active clients on this server's view of the network -- indexed by
   * session id (sessid_index.h) instead of a GlobalClientList walk.
   * A plain count (not sessid_index_find with max 0, which would count
   * every owner regardless of kind) via client_find_by_session_id,
   * which filters to IsUser the same way the walk it replaces did. */
  if (client_find_by_session_id(sessid, NULL, 0) > 0)
    return 1;

  /* Persisted bouncer sessions (HOLDING records keyed by sessid).
   * Catches the rare case of minting a value that collides with an
   * existing offline session record. */
  if (feature_bool(FEAT_BOUNCER_PERSIST) && metadata_lmdb_is_available()) {
    struct db_env *env = metadata_get_env();
    struct db_cf  *cf  = metadata_get_bouncer_cf();
    if (env && cf
        && db_exists(env, cf, sessid, strlen(sessid), NULL) == DB_OK)
      return 1;
  }

  return 0;
}

/** Generate a UUID v7 (RFC 9562 §5.7) and write a compact 22-char
 * base64 encoding of its 16 raw bytes to @a buf.
 *
 * Wire format: 22 base64 chars + nul.  16 bytes × 8 bits / 6 bits/char
 * = 21.33, rounded up to 22; the top 4 bits of the last char are zero
 * (the 8-bit input doesn't align with the 6-bit chars at the tail).
 * No padding.  Alphabet: A-Z a-z 0-9 + / (standard base64, matches
 * generate_token() in this file).
 *
 * UUID v7 raw byte layout (per RFC 9562):
 *   - Bits   0..47: Unix timestamp in milliseconds (big-endian).
 *   - Bits  48..51: version = 0111 (7).
 *   - Bits  52..63: server numeric (12 bits — see "UUID collision
 *                   defense" below).  RFC defines this as random;
 *                   we substitute deterministic data without breaking
 *                   uniqueness because the random space at bits 66+
 *                   still dominates same-server collision probability.
 *   - Bits  64..65: variant = 10 (RFC 4122).
 *   - Bits  66..127: random.
 *
 * ## UUID collision defense
 *
 * "A UUID collision may be extremely unlikely, but it's never 0."  Two
 * layers of defense:
 *
 *   1. **Cross-server determinism via embedded P10 server numeric.**
 *      Bits 52..63 carry `cli_yxx(&me)` (the local server's 12-bit
 *      P10 numeric, which is unique on the network by P10 design).
 *      Two different servers can therefore *never* produce the same
 *      UUID — their numerics differ, so the bit patterns differ.
 *      This eliminates the entire cross-server collision vector,
 *      not just makes it improbable.
 *
 *   2. **Same-server retry against an active+persisted collision
 *      check.**  After encoding, sessid_in_use_locally() walks active
 *      Clients and the bouncer-persist CF; on collision we regenerate.
 *      The retry is bounded (8 attempts); a sustained collision implies
 *      a broken RNG and we log loudly.  Same-server statistical
 *      collision in 62 random bits is already astronomical (birthday
 *      floor ≈ 2^31 same-ms mints) but this closes the residual gap.
 *
 * The "ephemeral sessid in chathistory record collides with future
 * ephemeral mint" leak vector is *not* addressed here — it's
 * structurally prevented by the policy invariant that ephemeral sessid
 * is display-only and never an authorization key.  See
 * project_chathistory_design_intent.md and the ephemeral plan.
 *
 * Per redesign A.1: globally unique session identity.  Sortable by
 * creation time via the timestamp prefix (the leading bytes encode
 * first in big-endian-emitted base64), useful for debugging and audit.
 *
 * @param[out] buf Buffer of at least 23 bytes (22 chars + nul).
 */
void generate_sessid(char *buf)
{
  unsigned char b[16];
  uint64_t ms;
  struct timeval tv;
  int i, j;
  unsigned int triplet;
  unsigned int retries = 0;

  do {
    /* Get current time in milliseconds since the Unix epoch. */
    gettimeofday(&tv, NULL);
    ms = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);

    /* Random fill — overwritten in the timestamp / version / numeric /
     * variant positions below.  Bytes 8-15 retain 62 random bits after
     * the 2-bit variant marker. */
#ifdef USE_SSL
    if (RAND_bytes(b, sizeof(b)) != 1) {
      for (i = 0; i < (int)sizeof(b); i++)
        b[i] = (unsigned char)(ircrandom() & 0xFF);
    }
#else
    for (i = 0; i < (int)sizeof(b); i++)
      b[i] = (unsigned char)(ircrandom() & 0xFF);
#endif

    /* Timestamp: 48 bits big-endian into bytes 0-5. */
    b[0] = (unsigned char)((ms >> 40) & 0xFF);
    b[1] = (unsigned char)((ms >> 32) & 0xFF);
    b[2] = (unsigned char)((ms >> 24) & 0xFF);
    b[3] = (unsigned char)((ms >> 16) & 0xFF);
    b[4] = (unsigned char)((ms >> 8) & 0xFF);
    b[5] = (unsigned char)(ms & 0xFF);

    /* Version 7 in high nibble of byte 6 + 12-bit server numeric in
     * low nibble of byte 6 (top 4 bits of numeric) + byte 7 (bottom
     * 8 bits of numeric).  This is what guarantees deterministic
     * cross-server uniqueness — see function comment. */
    {
      const char *yxx = cli_yxx(&me);
      unsigned int numeric =
          (yxx && yxx[0] && yxx[1]) ? base64toint(yxx) : 0;
      b[6] = (unsigned char)(0x70 | ((numeric >> 8) & 0x0F));
      b[7] = (unsigned char)(numeric & 0xFF);
    }

    /* RFC 4122 variant: high two bits of byte 8 are 10. */
    b[8] = (unsigned char)(0x80 | (b[8] & 0x3F));

    /* Encode 16 bytes as 22 base64 chars: 5 full triplets (15 bytes →
     * 20 chars) followed by the trailing byte (8 bits → 2 chars, with
     * 4 zero bits of slack in the second char). */
    for (i = 0, j = 0; i < 15; i += 3) {
      triplet = ((unsigned int)b[i]     << 16)
              | ((unsigned int)b[i + 1] <<  8)
              |  (unsigned int)b[i + 2];
      buf[j++] = b64chars[(triplet >> 18) & 0x3F];
      buf[j++] = b64chars[(triplet >> 12) & 0x3F];
      buf[j++] = b64chars[(triplet >>  6) & 0x3F];
      buf[j++] = b64chars[ triplet        & 0x3F];
    }
    buf[j++] = b64chars[(b[15] >> 2) & 0x3F];
    buf[j++] = b64chars[(b[15] << 4) & 0x3F];
    buf[j]   = '\0';

    if (!sessid_in_use_locally(buf))
      return;
  } while (++retries < 8);

  log_write(LS_SYSTEM, L_WARNING, 0,
            "generate_sessid: %u same-server collisions in a row — RNG suspect",
            retries);
  /* Returning with the last-generated sessid; cross-server uniqueness
   * still holds via the numeric encoding, so this is at worst a local-
   * server identity confusion (the cross-sessid convergence path in
   * bounce_handle_bsc can still reconcile). */
}

/* ---------------------------------------------------------------- */
/* Account sessions management                                       */
/* ---------------------------------------------------------------- */

/** Find or create an AccountSessions entry. */
static struct AccountSessions *account_sessions_get(const char *account,
                                                    int create)
{
  unsigned int h = account_hash(account);
  struct AccountSessions *as;

  for (as = accountHash[h]; as; as = as->as_hnext) {
    if (0 == ircd_strcmp(as->as_account, account))
      return as;
  }

  if (!create)
    return NULL;

  as = (struct AccountSessions *)MyCalloc(1, sizeof(*as));
  ircd_strncpy(as->as_account, account, ACCOUNTLEN + 1);
  as->as_sessions = NULL;
  as->as_count = 0;
  as->as_hnext = accountHash[h];
  accountHash[h] = as;
  return as;
}

/** Remove an AccountSessions entry if empty. */
static void account_sessions_cleanup(struct AccountSessions *as)
{
  unsigned int h;
  struct AccountSessions **pp;

  if (!as || as->as_count > 0)
    return;

  h = account_hash(as->as_account);
  for (pp = &accountHash[h]; *pp; pp = &(*pp)->as_hnext) {
    if (*pp == as) {
      *pp = as->as_hnext;
      MyFree(as);
      return;
    }
  }
}

/** Add a session to the account list. */
static void account_add_session(struct AccountSessions *as,
                                struct BouncerSession *session)
{
  session->hs_anext = as->as_sessions;
  session->hs_aprev_p = &as->as_sessions;
  if (as->as_sessions)
    as->as_sessions->hs_aprev_p = &session->hs_anext;
  as->as_sessions = session;
  as->as_count++;
}

/** Remove a session from its account list. */
static void account_remove_session(struct BouncerSession *session)
{
  struct AccountSessions *as;

  /* Unlink from doubly-linked account chain */
  if (session->hs_anext)
    session->hs_anext->hs_aprev_p = session->hs_aprev_p;
  *(session->hs_aprev_p) = session->hs_anext;

  /* Decrement count and clean up if empty */
  as = bounce_find_by_account(session->hs_account);
  if (as) {
    as->as_count--;
    account_sessions_cleanup(as);
  }
}

/* ---------------------------------------------------------------- */
/* Token hash management                                             */
/* ---------------------------------------------------------------- */

/** Add a session to the token hash. */
static void token_hash_add(struct BouncerSession *session)
{
  unsigned int h = token_hash(session->hs_token);
  session->hs_tnext = tokenHash[h];
  tokenHash[h] = session;
}

/** Remove a session from the token hash. */
static void token_hash_remove(struct BouncerSession *session)
{
  unsigned int h = token_hash(session->hs_token);
  struct BouncerSession **pp;

  for (pp = &tokenHash[h]; *pp; pp = &(*pp)->hs_tnext) {
    if (*pp == session) {
      *pp = session->hs_tnext;
      session->hs_tnext = NULL;
      return;
    }
  }
}

/* Forward declaration */
static struct BouncerSession *bounce_find_by_token_sessid(const char *account,
                                                          const char *sessid);

/* ---------------------------------------------------------------- */
/* Hold timer callback                                               */
/* ---------------------------------------------------------------- */

/** Timer callback: session hold has expired. */
static void bounce_arm_hold_timer(struct BouncerSession *session, time_t min_delay);
static void bounce_emit_connect_count(struct BouncerSession *session);
static void bounce_count_device_connect(struct BouncerSession *session);
static void bounce_count_one(struct BouncerSession *session);
static void bounce_emit_total_active(struct BouncerSession *session);
static void bounce_emit_hold_inputs(struct BouncerSession *session);
static void bounce_owe_hold_inputs(struct BouncerSession *session);
static void bounce_device_filed_restate(struct BouncerSession *session,
                                        struct Client *primary);
static const char *bounce_ta_value(struct BouncerSession *session, char *buf,
                                   size_t len);
static int bounce_stated_start_is_current(struct BouncerSession *session);
static void bounce_emit_last_active(const char *full_numeric, time_t la);
static void bounce_repair_realname(struct Client *ghost, const char *realname);
static enum bounce_demote_bar demote_eligibility_for(enum bounce_demote_stage stage,
                                                     struct Client *face,
                                                     struct BouncerSession *session,
                                                     struct Client *new_primary);
static void bounce_announce_alias(struct BouncerSession *session,
                                  struct Client *alias, struct Client *primary);
static void unmirrored_clear(const char *account, const char *sessid);
static void bounce_end_here(struct BouncerSession *s, struct Client *caller,
                            struct Client *cptr, enum bounce_member_end how,
                            const char *reason);
static void bounce_send_bsc(struct BouncerSession *s, struct Client *link);
static void bounce_send_primary_bsa(struct BouncerSession *s, struct Client *link);
static int session_own_alias_count(struct BouncerSession *s);
static int session_own_remote_alias_count(struct BouncerSession *s);
static void bounce_boot_clean_exit(void);
/** This start's first pass rewrote the last run's restart markers (and
 * committed): from then on the heartbeat on disk is this run's. */
static int bounce_markers_rewritten;
static int session_hold_wanted(struct BouncerSession *s, struct Client *cptr);
static void session_roster_add(struct BouncerSession *session,
                               const char *alias_numeric,
                               const char *alias_profile,
                               time_t last_active);
static void member_own_away_set(struct Client *c,
                                const struct bounce_away_report *r,
                                uint64_t ms, const char *msgid);
static void own_away_send(struct Client *who, struct Client *link);
static int member_away_changed(struct Client *c);
static void session_away_decide(struct BouncerSession *s, struct Client *told);
static void session_away_decide_as(struct BouncerSession *s,
                                   struct Client *told, int force);
static void away_merge_promote(struct BouncerSession *s);
static void face_keeps_shown_away(struct BouncerSession *s, struct Client *from,
                                  struct Client *face);
static void bounce_retract_crossed_face(struct BouncerSession *s,
                                        const char *reason);
static void bounce_bsx_end_devices(struct BouncerSession *s,
                                   struct Client *sender, const char *sessid);
static void bounce_note_registration_wait(struct BouncerSession *s);
static time_t session_wait_until(struct BouncerSession *s);
static int session_still_waits(struct BouncerSession *s);
static void relay_ask_renumbered(const char *old_full,
                                 struct Client *new_primary);
static void relay_ask_squit(struct Client *server);
static void relay_ask_record_swap(struct Client *link, struct Client *kept,
                                  struct Client *demoted);
static unsigned int untold_marks_kept(struct Client *from, struct Client *to,
                                      unsigned int status);

/** Is @a c the primary @a s's crossed-promote note kept (hs_crossed_kept)? */
static int crossed_is_kept(struct BouncerSession *s, struct Client *c)
{
  char full[6];

  if (!s || !s->hs_crossed_kept[0] || !c || !IsUser(c) || !cli_user(c)
      || !cli_user(c)->server)
    return 0;
  ircd_snprintf(0, full, sizeof(full), "%s%s", cli_yxx(cli_user(c)->server),
                cli_yxx(c));
  return 0 == strcmp(full, s->hs_crossed_kept);
}

/** Where @a s's crossed-promote note stands: none, on the kept primary,
 * or stale (another client holds the slot now). */
static enum bounce_crossed_note crossed_state(struct BouncerSession *s)
{
  return bounce_crossed_note_state(s && s->hs_crossed_face[0],
                                   crossed_is_kept(s, s ? s->hs_client : NULL));
}

/** Drop @a s's crossed-promote note (nothing is sent). */
static void crossed_note_clear(struct BouncerSession *s)
{
  s->hs_crossed_face[0] = '\0';
  s->hs_crossed_kept[0] = '\0';
  s->hs_crossed_at = 0;
}

/** Drop the end @a s noted for the crossed path (hs_end_noted). */
static void end_note_clear(struct BouncerSession *s)
{
  s->hs_end_noted = 0;
  s->hs_end_note_how = BOUNCE_MEMBER_END_DISCONNECT;
  s->hs_end_note_reason[0] = '\0';
}

/** Write @a s's hand-off: the device (full YYXXX) a promote of ours handed
 * it to, or NULL for none.  The end noted for the crossed path belongs to
 * the hand-off it was noted under, so every write drops it. */
static void handoff_set(struct BouncerSession *s, const char *numeric)
{
  if (numeric)
    ircd_strncpy(s->hs_handoff, numeric, sizeof(s->hs_handoff));
  else
    s->hs_handoff[0] = '\0';
  end_note_clear(s);
}

/** Note @a how (with @a reason) as the end we returned to the device our
 * promote handed @a s to, unless what is noted already stays
 * (bounce_end_note_replaces(): a RESET-kind end overrides any other). */
static void end_note_record(struct BouncerSession *s, enum bounce_member_end how,
                            const char *reason)
{
  if (!bounce_end_note_replaces(s->hs_end_noted ? (int)s->hs_end_note_how : -1,
                                (int)how))
    return;
  s->hs_end_noted = 1;
  s->hs_end_note_how = how;
  ircd_strncpy(s->hs_end_note_reason, reason ? reason : "",
               sizeof(s->hs_end_note_reason));
}

/** Does any record name @a c as its primary?  Checked before a FLAG_KILLED
 * exit of a client no session may still anchor (see its callers). */
static int record_names_primary(struct Client *c)
{
  struct BouncerSession *s;
  int i;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      if (s->hs_client == c)
        return 1;
  return 0;
}

static void bounce_hold_expire(struct Event *ev)
{
  struct BouncerSession *session;
  struct Client *ghost;
  enum bounce_hold_expiry action;

  assert(0 != ev_timer(ev));
  assert(0 != t_data(ev_timer(ev)));

  /* ET_DESTROY is sent by timer_run() after ET_EXPIRE, or by timer_del()
   * when the timer is cancelled (e.g., during bounce_attach).
   *
   * If the session was marked BOUNCE_DESTROYING by the ET_EXPIRE handler,
   * this is where we actually free it.  The timer struct is embedded in the
   * session, so we CANNOT free the session during ET_EXPIRE — timer_run()
   * still accesses the timer struct after the ET_EXPIRE callback returns.
   *
   * For timer_del() cancellations (bounce_attach), the session is still
   * BOUNCE_HOLDING, so we just return. */
  if (ev_type(ev) == ET_DESTROY) {
    session = (struct BouncerSession *)t_data(ev_timer(ev));
    if (session && session->hs_state == BOUNCE_DESTROYING) {
      /* Timer is already dead — clean up without calling timer_del. */
      token_hash_remove(session);
      account_remove_session(session);
      bounce_db_del(session->hs_sessid);
      Debug((DEBUG_INFO, "Bouncer: destroyed session %s for %s (deferred)",
             session->hs_sessid, session->hs_account));
      MyFree(session);
    }
    return;
  }

  session = (struct BouncerSession *)t_data(ev_timer(ev));

  if (session->hs_state != BOUNCE_HOLDING)
    return; /* Already resumed or destroyed */

  /* The timer fires at the points the decayed hold can change, not only
   * at the deadline: while time remains, re-arm and wait. */
  if (bounce_hold_remaining(session) > 0) {
    bounce_arm_hold_timer(session, 1);
    return;
  }

  Debug((DEBUG_INFO, "Bouncer: hold expired for %s session %s",
         session->hs_account, session->hs_sessid));

  /* Get the ghost client before any session changes.
   * Note: hs_client stores the ghost during HOLDING state.
   */
  ghost = session->hs_client;

  /* Only the holder ends a session.  A primary that is not a ghost we
   * hold -- a client of another server (a peer's announcement installed
   * it over ours while the timer still ran), or a live one -- means the
   * session moved since this timer was armed: a BS X from here would make
   * every peer destroy its record under that primary, and a promote would
   * make a second primary.  Its holder runs the session's lifetime. */
  switch ((action = bounce_hold_expiry_action(ghost != NULL,
                                              ghost && MyConnect(ghost) && IsBouncerHold(ghost),
                                              session_own_alias_count(session)))) {
  case BOUNCE_HOLD_KEEP:
    log_write(LS_USER, L_INFO, 0,
              "Bouncer: hold of %s's session %s ran out, but its primary %s "
              "is %s%s: not ending it here", session->hs_account,
              session->hs_sessid, cli_name(ghost),
              MyConnect(ghost) ? "live here" : "on ",
              MyConnect(ghost) ? ""
                : (bounce_primary_server(session)
                     ? cli_name(bounce_primary_server(session)) : "?"));
    /* A live primary of ours under a record that says HOLDING: the record
     * is what is wrong.  It is active again, so the primary's next
     * disconnect holds it (only an active session's primary is held). */
    if (MyConnect(ghost) && IsUser(ghost) && !IsBouncerAlias(ghost)) {
      session->hs_state = BOUNCE_ACTIVE;
      session->hs_disconnect_time = 0;
      session->hs_last_active = CurrentTime;
      /* Its attached stretch runs from now: its next hold accrues it
       * (bounce_accrue_active). */
      if (!session->hs_attach_time)
        session->hs_attach_time = CurrentTime;
      /* The record on disk says held: re-written live at the next tick
       * (bounce_record_stamp()). */
      bounce_session_mark_dirty(session);
      bounce_hold_reason_done(session, 0);
    }
    return;
  case BOUNCE_HOLD_DROP:
    /* No primary anywhere we know of and nothing to promote: our record
     * goes.  No BS X -- a primary we do not know of may still hold the
     * session elsewhere; a peer's record of a ghost we held went with the
     * ghost's own exit. */
    Debug((DEBUG_INFO, "Bouncer: hold of session %s ran out with no "
           "primary and no alias; dropping our record", session->hs_sessid));
    session->hs_state = BOUNCE_DESTROYING;
    return;
  case BOUNCE_HOLD_PROMOTE:
  case BOUNCE_HOLD_END:
    break;
  }

  if (action == BOUNCE_HOLD_PROMOTE) {
    /* Aliases of our own copy exist — promote instead of destroy.
     * Promote removes ghost from channels (silent), sends BX P + BS T.
     * Session continues under the promoted alias's server.  Another
     * copy's devices on the roster are not ours to promote
     * (bounce_promote_alias): with only those, our copy ends below. */
    Debug((DEBUG_INFO, "Bouncer: hold expired with %d aliases, promoting for %s",
           session->hs_alias_count, session->hs_account));
    if (bounce_promote_alias(session, 0) == 0) {
      /* Exit the ghost.  FLAG_BOUNCER_INTERNAL_DESTROY: the BX P that
       * went out is the wire event legacy uses (numeric swap) and
       * IRCv3-aware peers use (membership transfer) to retire the old
       * numeric.  Not FLAG_KILLED: this is internal cleanup, not a
       * network KILL, which would end the entire session (#12). */
      if (ghost && IsBouncerHold(ghost)) {
        ClearBouncerHold(ghost);
        SetBouncerInternalDestroy(ghost);
        exit_client(ghost, ghost, &me, "Session transferred");
      }
      return;
    }
    /* No device could take over after all: as with none -- our copy ends
     * (END), or with no primary our record goes (DROP).  A bare exit of
     * the ghost would leave the record HOLDING with no primary and no
     * timer, and every peer's record of it with it. */
    if (bounce_hold_expiry_action(ghost != NULL,
                                  ghost && MyConnect(ghost) && IsBouncerHold(ghost),
                                  0) == BOUNCE_HOLD_DROP) {
      session->hs_state = BOUNCE_DESTROYING;
      return;
    }
  }

  /* No alias of our own copy — session truly expired here.  A peer
   * holding another copy keeps its record (it holds its own primary;
   * the BS X guard), and another copy's device stays connected.
   * Mark DESTROYING and null hs_client so exit_client's cleanup path
   * in exit_one_client (s_misc.c) won't try to destroy it again.
   * The actual free is deferred to the ET_DESTROY handler above. */
  bounce_broadcast(session, 'X', NULL);
  session->hs_state = BOUNCE_DESTROYING;
  session->hs_client = NULL;
  if (ghost && IsBouncerHold(ghost)) {
    ClearBouncerHold(ghost);
    /* A brief hold (hold off; no device was left to take over) is the
     * disconnect itself: its reason is the quit's. */
    exit_client(ghost, ghost, &me,
                session->hs_hold_brief && session->hs_hold_reason[0]
                  ? session->hs_hold_reason : "Session expired");
  }
}

/* ---------------------------------------------------------------- */
/* Public API                                                        */
/* ---------------------------------------------------------------- */

/** Initialize the bouncer session subsystem. */
void bounce_init(void)
{
  memset(tokenHash, 0, sizeof(tokenHash));
  memset(accountHash, 0, sizeof(accountHash));
}

/** Check if bouncer feature is enabled. */
int bounce_enabled(void)
{
  return feature_bool(FEAT_BOUNCER_ENABLE);
}

/** Check if bouncer is enabled for a specific client.
 * Returns 1 if the client's connection class has CRFLAG_BOUNCER set,
 * or if the global bouncer feature is enabled.
 */
int bounce_enabled_for(struct Client *cptr)
{
  if (cptr) {
    struct ConnectionClass *cls = get_client_class_conf(cptr);
    if (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
      return 1;
  }
  return bounce_enabled();
}

/** See include/bouncer_session.h. */
int bounce_tls_refused(struct Client *cptr)
{
#ifdef USE_SSL
  /* FLAG_SSL (+z), as +Z reads it: a WEBIRC gateway's "secure" sets it on
   * a connection whose own socket is not TLS, and clears it otherwise. */
  return feature_bool(FEAT_BOUNCER_REQUIRE_TLS) && !IsSSL(cptr);
#else
  return 0;
#endif
}

/** See include/bouncer_session.h. */
int bounce_tls_kept_out(struct Client *cptr)
{
  if (!cptr || !MyUser(cptr) || !IsAccount(cptr) || !bounce_tls_refused(cptr))
    return 0;
  /* The bouncer off for it: the setting (on by default, where the bouncer
   * is off by default) keeps it out of nothing -- a TLS login has no
   * session here either, and turning hold on joins and makes none
   * (hold_on_read()). */
  if (!bounce_enabled_for(cptr))
    return 0;
  /* In a session all the same -- its primary, or a device of it, from
   * before the setting was on: not kept out. */
  return !IsBouncerAlias(cptr) && !bounce_get_session(cptr);
}

static int bounce_choose_read(struct Client *cptr, const char *account,
                              const char *kc_id,
                              struct BouncerSession **sessions,
                              struct bounce_choose_row *rows,
                              const char *site, int may_end);

/** What a TLS login to @a account from @a cptr would find, for the wording
 * of the NOTE a plaintext one gets (bounce_tls_login_note()).
 *
 * Asked of the chooser and the route rule a registration uses
 * (bounce_choose(), bounce_resume_route()), with TLS allowed, so the NOTE
 * promises what the server would do.  Nothing is ended or dropped (may_end
 * 0, as a hold turned on reads); like that read, it may fill a session's
 * empty primary slot from the ghost numeric the session records
 * (bounce_resolve_hs_client_from_ghost()).
 *
 * @a kc_id is the Keycloak id of the login being told, NULL or "" when it
 * brought none.  It is a parameter because the client does not always
 * carry it yet: a SASL login on a registered connection is told inside
 * the AUTHENTICATE line's answer, before its account and id are put on
 * the client (sasl_login_apply(), step 6 before step 7).
 *
 * @return 0 when the account has no session; 1 when it has one that login
 * would go into (a revive, a device of it, a reclaim, or the wait for
 * one); 2 when it has sessions and that login would go into none (passed
 * over, its primary another identity, no room for a device, another
 * Keycloak user's).  Asked only of a connection the bouncer is on for:
 * a registration is BESIDE only there (bounce_auto_resume()), and a later
 * login where it is off is told nothing (bounce_tls_login_beside()). */
static int tls_login_would_find(struct Client *cptr, const char *account,
                                const char *kc_id)
{
  struct BouncerSession *sessions[BOUNCE_CHOOSE_MAX_ROWS];
  struct bounce_choose_row rows[BOUNCE_CHOOSE_MAX_ROWS];
  struct bounce_choice ch;
  int n;

  if (BadPtr(account))
    return 0;
  n = bounce_choose_read(cptr, account, kc_id, sessions, rows, "TLS note", 0);
  if (n <= 0)
    return 0;
  bounce_choose(rows, n, 0, &ch);
  switch (bounce_resume_route(&ch)) {
  case BOUNCE_ROUTE_REVIVE:
  case BOUNCE_ROUTE_ALIAS_REMOTE:
  case BOUNCE_ROUTE_ALIAS_LOCAL:
  case BOUNCE_ROUTE_RECLAIM:
  case BOUNCE_ROUTE_DEFER:
    return 1;
  default:
    return 2;
  }
}

/** The NOTE of bounce_tls_login_note(), worded for a login that brought
 * the Keycloak id @a kc_id (NULL or "": none). */
static void tls_login_note(struct Client *cptr, const char *account,
                           const char *kc_id)
{
  /* Once for the connection: a second login on it (a services AUTH after
   * a SASL login, a re-authentication) changes nothing it was told. */
  if (!cptr || !MyConnect(cptr) || cli_bnc_tls_noted(cptr))
    return;
  cli_bnc_tls_noted(cptr) = 1;
  switch (tls_login_would_find(cptr, account, kc_id)) {
  case 1:
    send_note(cptr, "BOUNCER", "TLS_REQUIRED", NULL,
              "Connected beside your bouncer session, not in it: the "
              "session takes TLS connections only; reconnect with TLS to "
              "use it");
    break;
  case 2:
    /* No promise: a TLS login here would not get that session either
     * (it registers alone, or is refused), as bounce_hold_on_fail()
     * promises nothing for a session that cannot be joined. */
    send_note(cptr, "BOUNCER", "TLS_REQUIRED", NULL,
              "Connected beside your account's bouncer session, not in "
              "it: bouncer sessions take TLS connections only");
    break;
  default:
    send_note(cptr, "BOUNCER", "TLS_REQUIRED", NULL,
              "Connected without a bouncer session: bouncer sessions "
              "require a TLS connection");
    break;
  }
}

/** See include/bouncer_session.h. */
void bounce_tls_login_note(struct Client *cptr, const char *account)
{
  /* A registration: the login's Keycloak id is on the client already (the
   * session decision that left it beside, bounce_auto_resume(), read it
   * there). */
  tls_login_note(cptr, account,
                 cptr && cli_user(cptr) ? cli_user(cptr)->kc_id : NULL);
}

/** See include/bouncer_session.h. */
void bounce_tls_login_beside(struct Client *cptr, const char *account,
                             const char *kc_id)
{
  /* A registered connection of ours only: a login that completes before
   * registration is told by register_user(), which knows what the
   * registration made of it. */
  if (!cptr || !MyUser(cptr) || BadPtr(account))
    return;
  if (!bounce_tls_refused(cptr))
    return;
  /* The bouncer off for it: no login of this connection goes into a
   * session, TLS or not, so the setting keeps it out of nothing
   * (bounce_tls_kept_out() says the same).  This server may know the
   * account's session all the same -- sessions are announced to every
   * server, whether it runs the bouncer or not. */
  if (!bounce_enabled_for(cptr))
    return;
  /* In a session all the same (its primary or a device from before the
   * setting was on): not beside one. */
  if (IsBouncerAlias(cptr) || bounce_get_session(cptr))
    return;
  if (!bounce_has_sessions(account))
    return;   /* nothing to be beside: a later login makes no session */
  log_write(LS_USER, L_INFO, 0,
            "Bouncer: %s logged in to %s on a registered connection, beside "
            "its session: plaintext under BOUNCER_REQUIRE_TLS",
            cli_name(cptr), account);
  tls_login_note(cptr, account, kc_id);
}

/* ---------------------------------------------------------------- */
/* M4b reconciler helpers                                            */
/* ---------------------------------------------------------------- */

/** Cookie + callback for the persistence_profile_list walk used by
 * bounce_account_wants_channel.  Stops walking at the first match. */
struct wants_channel_ctx {
  const char *account;
  const char *channel;
  const char *exclude_profile;
  int found;
};

static void wants_channel_cb(const char *name, const char *parent, void *cookie)
{
  struct wants_channel_ctx *ctx = cookie;
  (void)parent;
  if (ctx->found)
    return; /* already matched; remaining iterations are no-ops */
  if (ctx->exclude_profile
      && ircd_strcmp(name, ctx->exclude_profile) == 0)
    return;
  if (persistence_profile_channels_effective_has(ctx->account, name,
                                                  ctx->channel) == 1)
    ctx->found = 1;
}

int bounce_account_wants_channel(const char *account, const char *channel,
                                  const char *exclude_profile)
{
  struct wants_channel_ctx ctx;
  char hold[METADATA_VALUE_LEN];
  int account_held;

  if (!account || !channel || !*account || !*channel)
    return 0;

  /* Non-held accounts aren't bouncer sessions — profiles are
   * irrelevant.  Return 0 so the caller falls back to normal IRC
   * semantics (no PART suppression, no /JOIN-already-member dance). */
  if (metadata_account_get(account, "draft/persistence/hold", hold) == 0)
    account_held = (hold[0] != '0');
  else
    account_held = feature_bool(FEAT_BOUNCER_DEFAULT_HOLD);
  if (!account_held)
    return 0;

  ctx.account = account;
  ctx.channel = channel;
  ctx.exclude_profile = exclude_profile;
  ctx.found = 0;
  persistence_profile_list(account, wants_channel_cb, &ctx);
  return ctx.found;
}

/** Apply a CHFL_ALIAS visibility-membership change locally for one
 * alias on one channel.  Caller is responsible for broadcasting
 * BX V to peers separately (so the same code path handles both the
 * originator and the BX V receiver).
 *
 * @param[in] alias An alias client (IsBouncerAlias).
 * @param[in] chptr Channel.
 * @param[in] add Non-zero to add CHFL_ALIAS membership; zero to remove.
 */
static void bounce_visibility_apply_local(struct Client *alias,
                                           struct Channel *chptr,
                                           int add)
{
  struct Membership *primary_mem;
  struct Client *primary;

  if (!alias || !chptr)
    return;
  if (!IsBouncerAlias(alias))
    return;

  if (add) {
    if (find_member_link(chptr, alias))
      return; /* already a member */
    /* A plaintext device stays out of a +Z channel, as the mirror keeps it
     * out (bounce_sync_alias_join()): a BX V + that crossed a MODE +Z, or
     * that waited for its BX C, would otherwise file it after the +Z's
     * drop (sslonly_drop_plaintext_devices(), #165).  Its own server tells
     * its socket. */
    if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(alias)) {
      if (MyConnect(alias) && IsUser(alias))
        send_reply(alias, ERR_SSLONLYCHAN, chptr->chname);
      return;
    }
    primary = cli_alias_primary(alias);
    primary_mem = primary ? find_member_link(chptr, primary) : NULL;
    {
      unsigned int aflags = CHFL_ALIAS;
      unsigned short aoplevel = MAXOPLEVEL;
      if (primary_mem) {
        aflags |= (primary_mem->status
                   & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE));
        aoplevel = OpLevel(primary_mem);
      }
      add_user_to_channel(chptr, alias, aflags, aoplevel);
    }
  } else {
    if (!find_member_link(chptr, alias))
      return; /* not a member; nothing to remove */
    remove_user_from_channel(alias, chptr);
  }

  /* User-facing echo on the alias's home server only — synthetic
   * JOIN or PART so the local client gets UI feedback. */
  if (MyConnect(alias) && IsUser(alias)) {
    if (add)
      sendcmdto_one_tags(alias, CMD_JOIN, alias, ":%H", chptr);
    else
      sendcmdto_one_tags(alias, CMD_PART, alias, ":%H", chptr);
  }
}

void bounce_visibility_membership(const char *alias_full,
                                   const char *channel, int add)
{
  struct Client *alias;
  struct Channel *chptr;

  if (!alias_full || !channel || !*alias_full || !*channel)
    return;

  /* Broadcast to peers first so they apply concurrently.  Not for a local
   * (&) channel: it is ours alone, and a peer's channel of that name is
   * another channel (W3 12c-3 fix 2, I-1). */
  if (!IsLocalChannel(channel))
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                          "V %s %c%s", alias_full, add ? '+' : '-', channel);

  alias = findNUser(alias_full);
  chptr = FindChannel(channel);
  if (alias && chptr)
    bounce_visibility_apply_local(alias, chptr, add);
}

/** Get number of sessions for an account. */
int bounce_count(const char *account)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  return as ? as->as_count : 0;
}

/** Check if an account has any bouncer sessions. */
int bounce_has_sessions(const char *account)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  return (as && as->as_count > 0) ? 1 : 0;
}

/** Find the best HOLDING session for an account.
 * Selection priority (bounce_choose_best_held(), the chooser's own step):
 *   1. HOLDING sessions only
 *   2. Same-server preference (local ghost avoids cross-server transfer)
 *   3. Most recent disconnect_time as tiebreaker
 */
struct BouncerSession *bounce_find_best_held(const char *account)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  struct BouncerSession *sessions[BOUNCE_CHOOSE_MAX_ROWS];
  struct bounce_choose_row rows[BOUNCE_CHOOSE_MAX_ROWS];
  struct BouncerSession *sess;
  int n = 0, best;

  for (sess = as ? as->as_sessions : NULL; sess && n < BOUNCE_CHOOSE_MAX_ROWS;
       sess = sess->hs_anext) {
    memset(&rows[n], 0, sizeof(rows[n]));
    rows[n].held = sess->hs_state == BOUNCE_HOLDING;
    rows[n].primary_ours = sess->hs_client && MyUser(sess->hs_client);
    rows[n].disconnect_time = (long)sess->hs_disconnect_time;
    sessions[n++] = sess;
  }
  best = bounce_choose_best_held(rows, n, 0);
  return best >= 0 ? sessions[best] : NULL;
}

/** Recover a session's hs_client from its recorded ghost numeric.
 *
 * A replica's hs_client can legitimately be NULL while hs_ghost_numeric is
 * still valid: BS C deliberately leaves the pointer NULL, and both
 * bounce_null_hs_client_pointing_at() (Client free — the primary's server
 * SQUITs and relinks, or a collision kill) and a refused
 * bounce_hs_client_assign_checked() install leave it NULL while the numeric
 * was written unconditionally.  Without this recovery the caller cannot tell
 * "primary lives elsewhere" from "no primary at all" and manufactures a
 * PARALLEL PRIMARY for a session that already has one.
 *
 * Composition risk (audit site): the numeric is built from hs_origin +
 * hs_ghost_numeric, and hs_origin can diverge from where the ghost actually
 * lives after a cross-server rebind — the hazard hard-invariant 3 warns about
 * for BS-token handlers.  Its callers are auto-resume's (registration, no
 * live sender), never a BS-token handler: a member's end, which is also
 * decided in the BS E handler, resolves through member_end_resolve(), which
 * prefers the server that announced the hold and admits only a client that
 * can be the primary (bounce_member_end_resolve_admits()): never an alias
 * or a roster member, and a client of ours only as the session's own held
 * ghost.  This resolve admits any client of the account and Keycloak id
 * the numeric names (registered: auto-resume's ghost resolve exposure).
 * The two fields stay aligned for the cases that reach here:
 * HOLDING-on-this-server has hs_origin == cli_yxx(&me) by
 * construction, HOLDING/ACTIVE-as-replica is created with hs_origin == the
 * BS C sender's prefix, matching its hs_ghost_numeric source.  A mis-composed
 * numeric therefore either fails to resolve (safe) or resolves to a client of
 * ANOTHER account, which bounce_hs_client_assign_checked refuses.  The
 * residual case — resolving a different connection of the SAME account —
 * still yields an ALIAS outcome, which is strictly better than the
 * parallel-primary this prevents.
 *
 * If you change how BS A / BS D / BS C store ghost_numeric, or add a path
 * that mutates hs_origin without updating hs_ghost_numeric, audit this
 * function, its three callers, member_end_resolve() and
 * bounce_held_elsewhere() (W3 Task 11: it reads the pair to name the
 * holder of a record whose ghost is not resolved here, and refuses a
 * RESUME by it.  Its split edge: after the holder's link goes, a replica
 * not yet dropped keeps the pair; FindNServer() then finds no server and
 * the RESUME is refused naming "another server" -- still a refusal, never
 * a takeover).
 *
 * @param[in,out] session Session whose hs_client may be recovered.
 * @param[in] site_label Short tag for the refusal log line.
 */
static void bounce_resolve_hs_client_from_ghost(struct BouncerSession *session,
                                                const char *site_label)
{
  char full_numeric[6];
  struct Client *candidate;

  if (!session || session->hs_client || !session->hs_ghost_numeric[0])
    return;

  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                session->hs_origin, session->hs_ghost_numeric);
  candidate = findNUser(full_numeric);
  bounce_hs_client_assign_checked(session, candidate, site_label);
}

/** Effective alias-admission limit: FEAT_BOUNCER_MAX_ALIASES clamped to
 * the compiled array size.  Applies ONLY to local admission decisions in
 * bounce_auto_resume — array-write guards that RECORD aliases admitted
 * elsewhere (setup_local_alias, alias_create, demote) stay on the macro,
 * because refusing to track a peer-created alias would diverge session
 * state, and the cap (<= array size) can never overflow them anyway. */
static int bounce_max_aliases(void)
{
  int v = feature_int(FEAT_BOUNCER_MAX_ALIASES);
  if (v < 0)
    v = 0;
  return (v > BOUNCER_MAX_ALIASES) ? BOUNCER_MAX_ALIASES : v;
}

/** Whether @a c is a member of @a session here that speaks for its
 * account: the primary under the session's account, or one of its aliases
 * (an alias numeric is checked against the session, as
 * bounce_sync_alias_identity checks it). */
static int bounce_member_of_account(struct BouncerSession *session,
                                    struct Client *c, int alias)
{
  if (!c || !cli_user(c) || !IsAccount(c)
      || 0 != ircd_strcmp(cli_user(c)->account, session->hs_account))
    return 0;
  if (!alias)
    return !IsBouncerAlias(c);
  return IsBouncerAlias(c) && cli_user(c)->alias_primary
         && cli_user(c)->alias_primary == session->hs_client;
}

/** See include/bouncer_session.h. */
int bounce_session_primary_is_identity(struct BouncerSession *session,
                                       const char *kc_id)
{
  struct Client *p = session ? session->hs_client : NULL;

  return p && bounce_member_of_account(session, p, 0)
         && !bounce_rebind_kc_conflict(cli_user(p)->kc_id, kc_id);
}

const char *bounce_session_kc_id(struct BouncerSession *session)
{
  int i;

  if (!session)
    return "";
  if (account_id_valid(session->hs_kc_id))
    return session->hs_kc_id;
  /* A replica that has not heard BX U kcid= (an older peer): the members
   * this server knows, as their introductions carried the id. */
  if (bounce_member_of_account(session, session->hs_client, 0)
      && account_id_valid(cli_user(session->hs_client)->kc_id))
    return cli_user(session->hs_client)->kc_id;
  for (i = 0; i < session->hs_alias_count; i++) {
    struct Client *a = findNUser(session->hs_aliases[i].ba_numeric);
    if (bounce_member_of_account(session, a, 1)
        && account_id_valid(cli_user(a)->kc_id))
      return cli_user(a)->kc_id;
  }
  return "";
}

/** Tell the peers the Keycloak id a session belongs to (BX U kcid=), keyed
 * by its primary like cc= and ta=. */
static void bounce_emit_session_kc_id(struct BouncerSession *session)
{
  char full_numeric[16];
  struct Client *primary = session->hs_client;

  if (!account_id_valid(session->hs_kc_id) || !primary || !cli_user(primary)
      || !cli_user(primary)->server || !cli_yxx(primary)[0])
    return;   /* before SetLocalNumNick: the BS A after it carries it */
  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(primary)->server), cli_yxx(primary));
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                        "U %s :kcid=%s", full_numeric, session->hs_kc_id);
}

/** Give the session's members here that carry no id the session's. */
static void bounce_session_fill_member_ids(struct BouncerSession *session)
{
  int i;

  if (!account_id_valid(session->hs_kc_id))
    return;
  if (bounce_member_of_account(session, session->hs_client, 0)
      && !cli_user(session->hs_client)->kc_id[0])
    ircd_strncpy(cli_user(session->hs_client)->kc_id, session->hs_kc_id,
                 sizeof(cli_user(session->hs_client)->kc_id));
  for (i = 0; i < session->hs_alias_count; i++) {
    struct Client *a = findNUser(session->hs_aliases[i].ba_numeric);
    if (bounce_member_of_account(session, a, 1) && !cli_user(a)->kc_id[0])
      ircd_strncpy(cli_user(a)->kc_id, session->hs_kc_id,
                   sizeof(cli_user(a)->kc_id));
  }
}

int bounce_account_kc_conflict(const char *account, const char *kc_id)
{
  struct AccountSessions *as = account ? bounce_find_by_account(account) : NULL;
  struct BouncerSession *s;

  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (bounce_rebind_kc_conflict(bounce_session_kc_id(s), kc_id))
      return 1;
  return 0;
}

/** The primary of a peer's session @a sessid of @a account, introduced
 * from the direction of @a cptr (the burst sends users before sessions):
 * BS C carries no Keycloak id, its primary does.  NULL if not seen. */
static struct Client *bounce_peer_session_primary(struct Client *cptr,
                                                  const char *account,
                                                  const char *sessid)
{
  struct Client *peer;

  for (peer = GlobalClientList; peer; peer = cli_next(peer)) {
    if (IsUser(peer) && !IsBouncerAlias(peer) && IsAccount(peer)
        && cli_from(peer) == cptr
        && 0 == ircd_strcmp(cli_user(peer)->account, account)
        && 0 == strcmp(cli_session_id(peer), sessid))
      return peer;
  }
  return NULL;
}

/** @a session has just taken the Keycloak id it is bound to from now on
 * (hs_kc_id): by an adoption here (bounce_session_adopt_kc_id()), or
 * because another server told a record that had none (BX U kcid=).
 *
 * An oper grant the record holds that does not name that id was made
 * before the session's user was known -- for a user nobody can name now,
 * the previous owner of a deleted and recreated account perhaps (#309) --
 * or for another user.  It is not carried over to the id taken: the
 * STORED grant goes, written durably where the record is ours to write,
 * so a restart of the session's holder does not give it to the user the
 * session now belongs to.
 *
 * Nothing else (owner, 2026-12-16): no connection loses +o, a privilege
 * or its oper handler because its session took an id, on any server.  So
 * nothing is sent either.  The one line that could tell the other
 * servers, a BS O clear, de-opers the session's user on its own server
 * (bounce_apply_remote_oper_grant()); instead every server drops its own
 * copy, here, when it takes the id itself.
 *
 * A grant that names the id taken stays: a new copy of a session hears
 * BS O before BX U kcid= (the burst's order), and that is no adoption.
 *
 * The drop has to hold against the grant coming back.  A server that was
 * split away while the session took its id still holds the grant and no
 * id, and states it again at the relink; an /OPER on the session's own
 * server can cross the adoption.  Either line names no user, and "a
 * missing id never vetoes" would record it again, as made for the id.
 * So the record remembers the taking (hs_oper_idless_after: now, or the
 * dropped grant's own time when a faster clock made that later), and a
 * grant that names nobody and is not newer than that is not recorded
 * (bounce_apply_remote_oper_grant()).  Where nothing was there to drop
 * the time is kept all the same: the crossing /OPER finds it.
 *
 * A fork server one release older sends its grants without the id, so a
 * copy of ITS opered session here loses the stored grant when it hears
 * that session's id, and gets one back only from a grant made after
 * that (a new /OPER there): the cost of one release of skew.
 *
 * @return 1 if a stored grant was dropped (and the record written). */
static int bounce_session_id_taken(struct BouncerSession *session)
{
  int drop = session->hs_oper_name[0]
             && 0 != strcmp(session->hs_oper_kc_id, session->hs_kc_id);

  session->hs_oper_idless_after = CurrentTime;
  if (drop && session->hs_oper_granted_at > session->hs_oper_idless_after)
    session->hs_oper_idless_after = session->hs_oper_granted_at;
  if (!drop)
    return 0;
  log_write(LS_USER, L_INFO, 0, "Bouncer: session %s of %s takes Keycloak id "
            "%s: the stored oper grant %s, made for %s, is dropped (no "
            "connection is de-opered)", session->hs_sessid,
            session->hs_account, session->hs_kc_id, session->hs_oper_name,
            session->hs_oper_kc_id[0] ? session->hs_oper_kc_id
                                      : "a user not known then");
  session->hs_oper_name[0] = '\0';
  session->hs_oper_granted_at = 0;
  session->hs_oper_kc_id[0] = '\0';
  bounce_session_persist_now(session, 1);
  return 1;
}

void bounce_session_adopt_kc_id(struct BouncerSession *session, const char *id)
{
  const char *members;

  if (!session || !account_id_valid(id) || session->hs_kc_id[0])
    return;
  /* A member that already speaks for another id: never re-tied. */
  members = bounce_session_kc_id(session);
  if (members[0] && strcmp(members, id))
    return;
  log_write(LS_USER, L_INFO, 0, "Bouncer: session %s of %s adopts Keycloak id %s",
            session->hs_sessid, session->hs_account, id);
  ircd_strncpy(session->hs_kc_id, id, sizeof(session->hs_kc_id));
  bounce_session_fill_member_ids(session);
  /* The stored grant of before the id, if any, goes with one durable
   * write; else the record is written with its id. */
  if (!bounce_session_id_taken(session))
    bounce_db_put(session);
  /* The id, and only the id: the other servers drop their own stored
   * copy of such a grant when they take it. */
  bounce_emit_session_kc_id(session);
}

/** How long a live record a peer's BS C just made waits for the BS A that
 * names its primary before it reads as an orphan (seconds).  The peer
 * sends BS C, N and BS A back to back from one registration; this only
 * bounds a BS A that never comes (W3 12c-2b fix round 3, I-1). */
#define BOUNCE_ANNOUNCED_WAIT 5

/** Read every session of @a account as the chooser reads it
 * (bounce_choose(), bouncer_wire.h) for a login of @a cptr, in the
 * account's list order.  The primary of a session whose slot is not ours
 * is resolved first from the ghost numeric it records -- the slot is read
 * first, the (origin, ghost numeric) pair only when it is empty -- and the
 * Keycloak gate (bounce_kc_join()) reads the session's id after that step.
 * A session of another Keycloak user may end only for a registering login
 * Keycloak itself confirmed (cli_saslkcidlive), held here with nothing
 * connected: never for a hold turned on later, whose Keycloak check is the
 * registration's and may be stale (ruling W3-T12c-2b-a, @a may_end 0).
 *
 * @param[in]  cptr     The login (a registering client, or a live one).
 * @param[in]  account  Its account.
 * @param[in]  kc_id    The login's Keycloak id, NULL or "" for none: the
 *                      client's own (cli_user(cptr)->kc_id) wherever the
 *                      login is on the client already.
 * @param[out] sessions The sessions, row for row.
 * @param[out] rows     The rows.
 * @param[in]  site     Label for a refused resolve's log line.
 * @param[in]  may_end  A registration (1): the previous user's leftover
 *                      may end; a hold-on (0): it is refused instead.
 * @return How many rows were filled (at most BOUNCE_CHOOSE_MAX_ROWS). */
static int bounce_choose_read(struct Client *cptr, const char *account,
                              const char *kc_id,
                              struct BouncerSession **sessions,
                              struct bounce_choose_row *rows,
                              const char *site, int may_end)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  struct BouncerSession *s;
  int n = 0;

  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext) {
    struct bounce_choose_row *r;
    struct Client *p;
    int unused;

    if (n >= BOUNCE_CHOOSE_MAX_ROWS) {
      log_write(LS_USER, L_WARNING, 0, "Bouncer: %s has more than %d sessions "
                "here; the rest are not read", account, BOUNCE_CHOOSE_MAX_ROWS);
      break;
    }
    if (!s->hs_client || !MyConnect(s->hs_client))
      bounce_resolve_hs_client_from_ghost(s, site);
    p = s->hs_client;
    unused = may_end && s->hs_state == BOUNCE_HOLDING && s->hs_alias_count == 0
             && p && MyConnect(p) && IsBouncerHold(p) && cli_saslkcidlive(cptr);
    r = &rows[n];
    memset(r, 0, sizeof(*r));
    r->kc = bounce_kc_join(bounce_session_kc_id(s), kc_id, unused);
    r->held = s->hs_state == BOUNCE_HOLDING;
    r->primary = p != NULL;
    r->primary_ours = p && MyUser(p);
    r->primary_server = bounce_primary_server(s) != NULL;
    r->ghost_numeric = s->hs_ghost_numeric[0] != '\0';
    r->local_holder = session_has_local_holder(s);
    r->devices = s->hs_alias_count > 0;
    r->full = s->hs_alias_count >= bounce_max_aliases();
    r->disconnect_time = (long)s->hs_disconnect_time;
    /* The primary is the session's identity for this login (ruling
     * W3-T12c-2b-f1b): a user of the session's account, not an alias, and
     * of the login's Keycloak id (a missing id never conflicts).  An
     * account change under the session (a services rename of its primary,
     * AC M; a SASL re-authentication can no longer change an account,
     * #223) leaves it listed here with a primary of another identity:
     * never joined, revived or aliased into. */
    r->primary_other = p && !bounce_session_primary_is_identity(s, kc_id);
    /* A peer's BS C made it a moment ago and its BS A, naming the
     * primary, has not come yet (I-1): the chooser waits for it. */
    r->announced = !p && s->hs_state == BOUNCE_ACTIVE && s->hs_announced
                   && CurrentTime >= s->hs_announced
                   && CurrentTime - s->hs_announced < BOUNCE_ANNOUNCED_WAIT;
    /* Its primary is kept for a promote that crossed its device's exit
     * (HOLD_OLD): its own server let it go, and the holder decides who
     * takes over.  The chooser waits for that (M-2). */
    r->crossed = crossed_state(s) == BOUNCE_NOTE_KEPT;
    sessions[n++] = s;
  }
  return n;
}

/** See include/bouncer_session.h. */
int bounce_login_nick_held_elsewhere(struct Client *cptr)
{
  struct Client *owner;

  if (!cptr || !cli_name(cptr)[0])
    return 0;
  owner = FindClient(cli_name(cptr));
  if (!owner || owner == cptr)
    return 0;
  log_write(LS_USER, L_INFO, 0,
            "Bouncer: %s (%s) holds its nick unhashed: %s has it, and this "
            "registration does not attach to it as its alias",
            cli_name(cptr), IsAccount(cptr) ? cli_account(cptr) : "*",
            cli_name(owner));
  return 1;
}

/** SASL-triggered automatic resume.
 * Called from register_user() after SASL auth sets the account
 * but before the client is introduced to the network.
 *
 * Three outcomes:
 *   1. Held session found → resume it (return 1)
 *   2. Active session found → attach as alias (return 2)
 *   3. No session → auto-create one (return 0)
 *
 * @param[in] cptr Newly authenticated client.
 * @param[out] out_session Set to the session if resumed or created.
 * @return 1 if resumed a held session, 2 if attached as alias, 0 otherwise.
 */
int bounce_auto_resume(struct Client *cptr, struct BouncerSession **out_session,
                       time_t *out_since_time)
{
  struct BouncerSession *session;
  const char *account;
  char hold_val[64];
  int max_sessions;
  int class_bouncer = 0;
  struct ConnectionClass *cls;

  if (out_since_time)
    *out_since_time = 0;

  *out_session = NULL;
  /* Only this run's WAIT is filed with the defer that follows it. */
  bounce_note_registration_wait(NULL);

  /* Check if client's connection class forces bouncer behavior */
  cls = get_client_class_conf(cptr);
  if (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
    class_bouncer = 1;

  if (!class_bouncer && (!bounce_enabled() || !feature_bool(FEAT_BOUNCER_AUTO_RESUME)))
    return 0;

  if (!IsAccount(cptr))
    return 0;

  account = cli_account(cptr);

  /* Check per-account hold preference via metadata.
   * Explicit opt-out (draft/persistence/hold=0) is always respected, even on
   * bouncer-class ports — no session will be created or resumed.
   *
   * `draft/persistence/hold` is METADATA_VIS_PRIVATE — it doesn't propagate S2S,
   * so peer servers don't see the preference set elsewhere on the
   * network.  But the *existence* of a session for this account on
   * the local server is itself a sufficient signal: an active or held
   * session means hold was enabled by SOME server and broadcast via
   * BS C, and the design intent is "any peer holding the session can
   * route alias attaches into it."  So when we see no local metadata
   * preference, we still bypass the early-return if an account-side
   * session exists — that path then routes through the alias-attach
   * branches below. */
  if (metadata_account_get(account, "draft/persistence/hold", hold_val) == 0) {
    if (hold_val[0] == '0')
      return 0; /* User opted out */
  } else if (!class_bouncer && !feature_bool(FEAT_BOUNCER_DEFAULT_HOLD)
             && !bounce_has_sessions(account)) {
    return 0; /* No preference set, network default is no-hold,
                 and no session exists for this account. */
  }

  /* Which session this login goes into: the shared chooser
   * (bounce_choose(), W3 12c-2b design B), which a hold turned on (+b,
   * BOUNCER SET HOLD on, PERSISTENCE SET ON) reads too, so the two always
   * agree.  Its order: the Keycloak gate over every session (a session
   * belongs to one Keycloak user, user 2026-10-23: the previous user's
   * leftover held here with nothing connected ends; one still in use
   * refuses the login -- registering beside it would collide, as
   * REJECT_DUPLICATE notes); the best held session; else the first live
   * session; a replica nothing reachable holds is dropped.  Each end and
   * drop changes the list: the sessions are read again after it. */
  {
    struct BouncerSession *sessions[BOUNCE_CHOOSE_MAX_ROWS];
    struct bounce_choose_row rows[BOUNCE_CHOOSE_MAX_ROWS];
    struct bounce_choice ch;
    enum bounce_choose_kind kind;
    enum bounce_resume_route route;
    int n, i, idx, tls_refused = bounce_tls_refused(cptr);

  rechoose:
    n = bounce_choose_read(cptr, account,
                           cli_user(cptr) ? cli_user(cptr)->kc_id : NULL,
                           sessions, rows, "Keycloak-id check", 1);
    bounce_choose(rows, n, tls_refused, &ch);

    /* Ended only by a login Keycloak itself just confirmed (the row's
     * BKJ_END_STALE): a deleted user's cached login or still-valid token
     * never ends the current owner's session (user, 2026-10-23). */
    for (i = 0; i < n && ch.end_stale; i++) {
      struct BouncerSession *s = sessions[i];
      struct Client *stale = s->hs_client;

      if (!(ch.end_stale & (1UL << i)))
        continue;
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: ending %s's session %s: it carries Keycloak id %s, "
                "the login %s", account, s->hs_sessid, bounce_session_kc_id(s),
                cli_user(cptr)->kc_id);
      bounce_kill_session(s, "Session ended: its Keycloak account was replaced");
      ClearBouncerHold(stale);
      exit_client(stale, stale, &me,
                  "Session ended: its Keycloak account was replaced");
      goto rechoose;   /* the session list changed */
    }
    /* Nothing anywhere we can reach holds this record: no local holder,
     * no client, no ghost numeric to resolve.  It is garbage (a replica
     * that outlived its holder), and leaving it would block this login
     * twice over -- no alias path, and the create gate below counts it as
     * the account's session.  Drop it and look again; a peer that really
     * holds the session re-announces it and convergence sorts the two out
     * by state. */
    for (i = 0; i < n && ch.discard; i++) {
      if (!(ch.discard & (1UL << i)))
        continue;
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: discarding unattachable replica %s for %s",
                sessions[i]->hs_sessid, account);
      bounce_destroy(sessions[i]);
      goto rechoose;
    }

    kind = ch.kind;
    idx = ch.index;
    session = idx >= 0 ? sessions[idx] : NULL;
    /* What this login does with that answer is one rule,
     * bounce_resume_route(): everything below does what the route says.
     * The kind is read again only to word a log line and for the
     * unread-link guard of a login whose account has no session. */
    route = bounce_resume_route(&ch);
    switch (route) {
    case BOUNCE_ROUTE_REJECT_KC:
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: refusing %s for %s: session %s carries Keycloak id "
                "%s, the login %s", cli_name(cptr), account, session->hs_sessid,
                bounce_session_kc_id(session), cli_user(cptr)->kc_id);
      *out_session = session;
      return BOUNCE_RESUME_REJECT_KC_CONFLICT;

    case BOUNCE_ROUTE_REVIVE: {
      /* Local session — proceed with normal resume */
      char original_nick[NICKLEN + 1];

      /* Save original nick in case we need to swap */
      ircd_strncpy(original_nick, cli_name(cptr), NICKLEN + 1);

      /* If the ghost has a different nick, swap to it before network introduction */
      if (session->hs_client &&
          ircd_strcmp(cli_name(cptr), cli_name(session->hs_client)) != 0) {
        /* Adopt ghost's nick — must update hash table BEFORE changing cli_name,
         * since hChangeClient uses the current cli_name to remove from the
         * old hash bucket.  Without this, the client stays in the hash table
         * under its original nick while cli_name holds the ghost's nick,
         * causing hRemClient to fail when the ghost is later exit'd. */
        hChangeClient(cptr, cli_name(session->hs_client));
        ircd_strncpy(cli_name(cptr), cli_name(session->hs_client), NICKLEN + 1);
      }

      /* Adopt ghost's nick timestamp so we win nick collisions.
       *
       * Note: This code path is only used for cross-server resume (ghost on
       * remote server) or when socket transplant fails. For local ghosts,
       * register_user() uses bounce_revive() for seamless socket transplant.
       *
       * With same user@host, older timestamp wins — without this, the ghost
       * (with original session timestamp) beats the new client (with fresh
       * connection timestamp), causing the new client to be killed and
       * channel memberships to be lost.
       *
       * Use ghost's timestamp if available, otherwise use session creation time
       * (for cross-server resume where ghost is on a remote server). */
      if (session->hs_client) {
        cli_lastnick(cptr) = cli_lastnick(session->hs_client);
      } else {
        cli_lastnick(cptr) = session->hs_created;
      }

      /* Compute the replay "since" time from the ghost's idle time.
       * Messages arriving after the user's last activity may not have been
       * read, even if they were delivered to the connected client.
       * Fall back to disconnect time if idle time is unavailable. */
      if (out_since_time) {
        time_t idle = 0;
        if (session->hs_client && cli_user(session->hs_client))
          idle = cli_user(session->hs_client)->last;
        *out_since_time = (idle > 0) ? idle : session->hs_disconnect_time;
      }

      /* Attach to the session — transfers channels, exits ghost */
      if (bounce_attach(session, cptr, 0) == 0) {
        /* Notify client of nick change if it happened */
        if (ircd_strcmp(original_nick, cli_name(cptr)) != 0) {
          sendcmdto_one(cptr, CMD_NICK, cptr, "%s", cli_name(cptr));
        }

        bounce_broadcast(session, 'A', cli_yxx(cptr));
        *out_session = session;
        return 1;
      }
      /* The revive failed: the live-session check decides
       * (bounce_resume_route_fallback(): never a revive again). */
      kind = ch.active_kind;
      idx = ch.active_index;
      session = idx >= 0 ? sessions[idx] : NULL;
      route = bounce_resume_route_fallback(&ch);
      break;
    }
    default:
      break;
    }

    /* The live-session check: the first session of the account.  Per
     * redesign C.2 hs_origin is historical-only: the primary is "remote"
     * iff hs_client lives on another server (or is NULL); the chooser read
     * the slot first, and resolved an empty one from its ghost numeric. */
    if (session && session->hs_state == BOUNCE_ACTIVE)
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: ACTIVE session %s found for %s "
                "(origin=%s me=%s hs_client=%p alias_count=%u)",
                session->hs_sessid, account, session->hs_origin,
                cli_yxx(&me), (void*)session->hs_client,
                session->hs_alias_count);
    switch (route) {
    case BOUNCE_ROUTE_ALIAS_REMOTE:
      /* Held or live, its primary is another server's.  For a held one:
       * the server holding the session is its primary's, and the origin
       * the record noted goes stale (a rebind keeps it, a merge moves
       * it). */
      *out_session = session;
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: %s alias_remote path for %s session %s (primary on %s)",
                kind == BOUNCE_CHOOSE_HELD_REMOTE ? "HELD" : "ACTIVE",
                account, session->hs_sessid,
                cli_name(bounce_primary_server(session)));
      return BOUNCE_RESUME_ALIAS_REMOTE;

    case BOUNCE_ROUTE_DEFER:
      /* A peer announced this session a moment ago and has not named its
       * primary yet: its N and BS A are on their way (a read that ended
       * between them).  Reclaiming it now would put a second live primary
       * under its id; the login waits for the BS A, at most
       * BOUNCE_ANNOUNCED_WAIT seconds (W3 12c-2b fix round 3, I-1).
       * Or its primary is kept here for a promote that crossed its
       * device's exit: that primary's own server let it go, and an alias
       * of it would follow a client nobody holds.  The login waits for
       * the holder's decision (its BX P or BS X, read off a link, drains
       * it), at most until the backstop has run (W3 final fix wave,
       * M-2). */
      if (crossed_state(session) == BOUNCE_NOTE_KEPT)
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: deferring the registration of %s (%s): session %s "
                  "keeps its primary %s for a promote that crossed its "
                  "device's exit; its holder decides", cli_name(cptr),
                  account, session->hs_sessid, session->hs_crossed_kept);
      else
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: deferring the registration of %s (%s): session %s "
                  "was announced by %s a moment ago and its primary is not "
                  "named yet", cli_name(cptr), account, session->hs_sessid,
                  session->hs_origin);
      bounce_schedule_registration_drain_in(
        (int)(session_wait_until(session) - CurrentTime));
      /* The queue entry the defer makes waits on this record (Minor 5). */
      bounce_note_registration_wait(session);
      return BOUNCE_RESUME_DEFER_PEER_INBOUND;

    case BOUNCE_ROUTE_RECLAIM:
      /* Orphaned ACTIVE session -- reclaim as primary.  An orphaned
       * session is ACTIVE but has no primary (hs_client == NULL): after a
       * server restart, or when the primary exits before its aliases and
       * the session persists.  It counts toward the per-account limit, so
       * it is reclaimed rather than a new one made. */
      if (bounce_login_nick_held_elsewhere(cptr))
        return BOUNCE_RESUME_NICK_HELD;
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: reclaiming orphaned ACTIVE session %s for %s",
                session->hs_sessid, cli_name(cptr));
      if (bounce_attach(session, cptr, 0) == 0) {
        bounce_broadcast(session, 'A', cli_yxx(cptr));
        *out_session = session;
        return 1;
      }
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: orphan reclaim (bounce_attach) FAILED for %s session %s",
                account, session->hs_sessid);
      return 0;

    case BOUNCE_ROUTE_ALIAS_LOCAL:
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: ACTIVE alias_local path for %s session %s",
                account, session->hs_sessid);
      *out_session = session;
      return BOUNCE_RESUME_ALIAS_LOCAL;

    case BOUNCE_ROUTE_BESIDE:
      /* A plaintext login under BOUNCER_REQUIRE_TLS, where the account has
       * a session a TLS login would go into: held or live, its primary
       * here or on another server, or none to reclaim (#308).  It goes
       * into none.  It is not refused either (owner, 2026-12-16): a login
       * that services make on a connected client -- an AUTH, SASL after
       * registration -- cannot be refused by any server and leaves that
       * client beside the session, so this login registers beside it too
       * and every path gives one answer.  It registers on its own, as a
       * login of an account with no session does.  What "would collide
       * with its primary" is the nick alone: register_user() answers 433
       * when this login asked for the session's own nick, and tells it why
       * it has no session once it registers (bounce_tls_login_note()).
       * The same for sessions no login can go into (one passed over, one
       * whose primary is another identity): the rule keeps this
       * connection out of every session whatever else stands in the way,
       * so it is beside them and told it is (without the promise that
       * TLS would get it that session: bounce_tls_login_note() asks what
       * a TLS login would find).  A passed-over answer names no session:
       * the account's first stands for it.  The log line keeps what else
       * stood in the way, as the PLAIN route's does for a TLS login. */
      if (!session && n > 0)
        session = sessions[0];
      if (!session)
        return 0;   /* (never: BESIDE is answered only with a session left) */
      if (kind == BOUNCE_CHOOSE_FOREIGN)
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: %s for %s registers in no session, beside session "
                  "%s, whose primary %s is not that identity (account %s): "
                  "plaintext under BOUNCER_REQUIRE_TLS", cli_name(cptr),
                  account, session->hs_sessid, cli_name(session->hs_client),
                  IsAccount(session->hs_client) ? cli_account(session->hs_client) : "*");
      else if (kind == BOUNCE_CHOOSE_UNREACHABLE)
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: %s for %s registers in no session, beside session "
                  "%s, which no login can join from here: plaintext under "
                  "BOUNCER_REQUIRE_TLS", cli_name(cptr), account,
                  session->hs_sessid);
      else
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: %s for %s registers in no session, beside session "
                  "%s: plaintext under BOUNCER_REQUIRE_TLS", cli_name(cptr),
                  account, session->hs_sessid);
      *out_session = session;
      return BOUNCE_RESUME_PLAINTEXT;

    case BOUNCE_ROUTE_REJECT_DUPLICATE:
      /* ACTIVE session with live primary but no alias slot available
       * (max reached).  Never a plaintext login under BOUNCER_REQUIRE_TLS:
       * that one is BESIDE above, room or no room.  Letting this
       * connection proceed to register_user's NICK N broadcast would
       * collide with the primary (same user@host) on any upstream hub
       * that already has the primary.  Reject instead. */
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: REJECT_DUPLICATE for %s session %s "
                "(alias_count=%u)",
                account, session->hs_sessid,
                session->hs_alias_count);
      *out_session = session;
      return BOUNCE_RESUME_REJECT_DUPLICATE;

    case BOUNCE_ROUTE_CREATE:
      break;   /* no session left: one is made below */

    case BOUNCE_ROUTE_PLAIN:
      /* BOUNCER_REQUIRE_TLS: a plaintext login makes no session either
       * (#308).  Its session's revive and every attach would refuse that
       * same login once it disconnected, for as long as the hold lasts:
       * it registers on its own, in no session, as an ordinary client.
       * (PLAIN for an account with no session is that login alone: any
       * other makes one, CREATE.) */
      if (kind == BOUNCE_CHOOSE_NONE) {
        /* The same race guard as a session's creation below: a BS C for
         * this account may be in the unread bytes.  Registered at once,
         * this login would meet the new primary as an outsider of the
         * same nick (a collision between servers); the drain's retry
         * finds the session, registers the login beside it, and answers
         * 433 when its nick is the primary's. */
        struct Client *link = bounce_peer_has_inbound_data();

        if (link) {
          log_write(LS_USER, L_INFO, 0,
                    "Bouncer: deferring the plaintext registration of %s "
                    "(%s): the link to %s has unread bytes that may carry "
                    "its session's BS C", cli_name(cptr), account,
                    cli_name(link));
          return BOUNCE_RESUME_DEFER_PEER_INBOUND;
        }
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: %s for %s registers in no session: plaintext "
                  "under BOUNCER_REQUIRE_TLS", cli_name(cptr), account);
        /* Told, as a refused attach is (TLS_REQUIRED), so a client that
         * expected its session knows why it has none: by register_user(),
         * on the run that registers it and inside that line's labeled
         * batch (bounce_tls_login_note()). */
        return BOUNCE_RESUME_PLAINTEXT;
      }
      /* The session's primary is not the session's identity (its account
       * changed under it, or another Keycloak id): never an alias of
       * another identity (ruling W3-T12c-2b-f1b).  The login registers
       * on its own, in no session. */
      if (kind == BOUNCE_CHOOSE_FOREIGN)
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: %s for %s registers in no session: session %s's "
                  "primary %s is not that identity (account %s)",
                  cli_name(cptr), account, session->hs_sessid,
                  cli_name(session->hs_client),
                  IsAccount(session->hs_client) ? cli_account(session->hs_client) : "*");
      /* Else sessions are left and none of them can take this login: it
       * registers on its own. */
      return 0;

    default:
      /* No other route is left here: a refusal for Keycloak returned
       * above, and a failed revive's fallback is never a revive. */
      return 0;
    }
  }

  /* No session left: auto-create one. */
  {
    /* Steady-state BS C race guard: if a link that can carry a BS C (an
     * IRCv3-aware one; see bounce_peer_has_inbound_data) has unread
     * inbound bytes, the in-flight data might carry a BS C announcing the
     * very session for this account.  Creating a fresh local session
     * now would race ahead and produce a parallel primary, which
     * downstream resolves via classic-collision kills.  Defer the
     * decision; bounce_drain_pending_registrations re-runs us once
     * the peer data has been processed (the BS C handler triggers
     * the drain). */
    {
      struct Client *link = bounce_peer_has_inbound_data();
      if (link) {
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: deferring the registration of %s (%s): the account "
                  "has no session yet, and the link to %s has unread bytes "
                  "that may carry its BS C",
                  cli_name(cptr), account, cli_name(link));
        return BOUNCE_RESUME_DEFER_PEER_INBOUND;
      }
      /* Said when it matters (fix round 2, hotfix review Minor 3): the
       * one decision the legacy links' unread bytes no longer change. */
      if ((link = link_with_unread(0)))
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: registering %s (%s) at once: the link to %s has "
                  "unread bytes, but no BS C comes over a legacy link",
                  cli_name(cptr), account, cli_name(link));
    }
    max_sessions = feature_int(FEAT_BOUNCER_MAX_SESSIONS);
    /* Not under a nick another client holds: the create would anchor a
     * session on a registration that is answered 433 instead. */
    if (max_sessions > 0 && bounce_login_nick_held_elsewhere(cptr))
      return BOUNCE_RESUME_NICK_HELD;
    if (max_sessions > 0) {
      if (bounce_create(cptr, &session) == 0) {
        bounce_broadcast(session, 'C', NULL);
        /* BS A is sent later from register_user() after SetLocalNumNick()
         * allocates the primary's P10 numeric.  At this point cli_yxx(cptr)
         * is still empty because the numeric hasn't been assigned yet. */
        *out_session = session;
      }
    }
  }

  return 0;
}

/** Create a new session for an authenticated client. */
int bounce_create(struct Client *cptr, struct BouncerSession **out)
{
  struct BouncerSession *session;
  struct AccountSessions *as;
  int max_sessions;

  assert(0 != cptr);
  assert(0 != out);
  *out = NULL;

  if (!bounce_enabled_for(cptr))
    return -1;

  if (!IsAccount(cptr))
    return -1;

  /* Enforce per-account limit */
  max_sessions = feature_int(FEAT_BOUNCER_MAX_SESSIONS);
  if (bounce_count(cli_account(cptr)) >= max_sessions)
    return -1;

  /* Allocate and initialize */
  session = (struct BouncerSession *)MyCalloc(1, sizeof(*session));
  ircd_strncpy(session->hs_account, cli_account(cptr), ACCOUNTLEN + 1);
  if (cli_user(cptr) && account_id_valid(cli_user(cptr)->kc_id))
    ircd_strncpy(session->hs_kc_id, cli_user(cptr)->kc_id, sizeof(session->hs_kc_id));
  /* Adopt the Client's pre-existing sessid (minted at make_client) so
   * cli_session_id and hs_sessid agree.  Defensive mint if the Client
   * came via a path that didn't populate cli_session_id. */
  if (cli_session_id(cptr)[0])
    ircd_strncpy(session->hs_sessid, cli_session_id(cptr), BOUNCER_SESSID_LEN);
  else {
    generate_sessid(session->hs_sessid);
    presence_purge_session(cli_session_id(cptr));
    client_set_session_id(cptr, session->hs_sessid);
  }
  generate_token(session->hs_token);
  session->hs_name[0] = '\0';
  session->hs_state = BOUNCE_ACTIVE;
  session->hs_client = cptr;
  ircd_strncpy(session->hs_origin, cli_yxx(&me), sizeof(session->hs_origin));
  session->hs_hold_override = -1; /* Use default */
  session->hs_effective_away = 0;
  session->hs_effective_away_msg[0] = '\0';
  session->hs_effective_away_ms = 0;
  session->hs_chancount = 0;
  session->hs_created = CurrentTime;
  session->hs_last_active = CurrentTime;
  session->hs_disconnect_time = 0;
  session->hs_attach_count = 0;
  session->hs_connect_count = 1; /* Initial connection counts */
  session->hs_total_active = 0;
  session->hs_attach_time = CurrentTime;

  /* Add to hash tables */
  token_hash_add(session);
  as = account_sessions_get(session->hs_account, 1);
  account_add_session(as, session);

  /* Record initial connect event in connection history */
  bounce_history_connect(session, cli_sock_ip(cptr), cli_sockhost(cptr));

  /* Phase 3 hs_enforced: when a CRFLAG_BOUNCER class creates this
   * session, mark it enforced — the user can't DETACH it while a
   * class-enforced connection holds it open. */
  {
    struct ConnectionClass *cls = get_client_class_conf(cptr);
    if (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
      session->hs_enforced = 1;
  }

  /* Persist to MDBX (session created but no channels yet) */
  bounce_db_put(session);

  *out = session;
  return 0;
}

/** Look up a session by token. */
struct BouncerSession *bounce_find_by_token(const char *token)
{
  unsigned int h;
  struct BouncerSession *s;

  if (!token || !*token)
    return NULL;

  h = token_hash(token);
  for (s = tokenHash[h]; s; s = s->hs_tnext) {
    if (0 == strcmp(s->hs_token, token))
      return s;
  }
  return NULL;
}

/** Look up sessions for an account. */
struct AccountSessions *bounce_find_by_account(const char *account)
{
  unsigned int h;
  struct AccountSessions *as;

  if (!account || !*account)
    return NULL;

  h = account_hash(account);
  for (as = accountHash[h]; as; as = as->as_hnext) {
    if (0 == ircd_strcmp(as->as_account, account))
      return as;
  }
  return NULL;
}

/** See include/bouncer_session.h. */
struct BouncerSession *bounce_session_listed(const char *account,
                                             const struct BouncerSession *saved,
                                             const char *sessid)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!saved || !sessid || !*sessid)
    return NULL;
  as = bounce_find_by_account(account);
  /* Compared, never read through: the record may be gone. */
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s == saved && 0 == strcmp(s->hs_sessid, sessid))
      return s;
  return NULL;
}

/** Walk every session known to this server and invoke a callback.
 *
 * Iteration order: account hash bucket, then per-account list.  The
 * callback must not free, destroy, or rehash the session — modifying
 * the iteration target invalidates the walk.
 *
 * @param[in] cb   Callback invoked once per session.
 * @param[in] data Opaque pointer passed through to callback.
 */
void bounce_walk_sessions(void (*cb)(struct BouncerSession *, void *),
                          void *data)
{
  int i;
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!cb)
    return;

  for (i = 0; i < BOUNCE_ACCOUNT_HASHSIZE; i++) {
    for (as = accountHash[i]; as; as = as->as_hnext) {
      for (s = as->as_sessions; s; s = s->hs_anext) {
        cb(s, data);
      }
    }
  }
}

/** Prune alias entries whose ba_numeric no longer resolves to a Client.
 *
 * Stale alias entries accumulate when:
 *   - A peer restarts and rejoins with new numeric pool: the OLD numeric
 *     tracked in hs_aliases never gets a BX X (peer doesn't know the old
 *     numeric anymore) so the entry persists.
 *   - SQUIT cleanup misses an entry (rare but possible).
 *   - Restored from DB and the recorded numeric isn't valid post-restart.
 *
 * Called from end-of-burst to validate the alias list against the
 * post-burst nick hash.  After the peer's burst completes any aliases
 * the peer claims are in the hash; any entry we hold whose numeric
 * isn't there is stale and gets dropped.
 */
void bounce_prune_stale_aliases(void)
{
  int h;
  struct AccountSessions *as;
  struct BouncerSession *s;

  for (h = 0; h < BOUNCE_ACCOUNT_HASHSIZE; h++) {
    for (as = accountHash[h]; as; as = as->as_hnext) {
      for (s = as->as_sessions; s; s = s->hs_anext) {
        int i = 0;
        while (i < s->hs_alias_count) {
          struct Client *cli =
              findNUser(s->hs_aliases[i].ba_numeric);
          if (!cli || !IsUser(cli) || !IsBouncerAlias(cli)
              || !cli_user(cli)
              || 0 != ircd_strcmp(cli_user(cli)->account, s->hs_account)) {
            Debug((DEBUG_INFO,
                   "Bouncer: pruning stale alias %s on %s (account %s, "
                   "session %s) — no matching live alias Client",
                   s->hs_aliases[i].ba_numeric,
                   s->hs_aliases[i].ba_server,
                   s->hs_account, s->hs_sessid));
            if (i < s->hs_alias_count - 1)
              memmove(&s->hs_aliases[i], &s->hs_aliases[i + 1],
                      (s->hs_alias_count - 1 - i)
                      * sizeof(struct BounceAlias));
            s->hs_alias_count--;
            /* don't advance i — shifted entry now at i */
          } else {
            i++;
          }
        }
      }
    }
  }
}

/** The session @a c is the primary of, as bounce_session_of_primary()
 * finds it, and whether more than one session claims @a c as its primary.
 * Without an hs_client match it returns the FIRST session listing @a c on
 * its alias roster: a caller acts on the result as @a c's own session
 * only when its hs_client is @a c.
 *
 * @param[in]  c          The client.
 * @param[out] ambiguous  Set to 1 when two or more sessions name @a c as
 *                        their hs_client (the result is then NULL), else 0.
 * @return The session, or NULL.
 */
static struct BouncerSession *session_of_primary(struct Client *c,
                                                 int *ambiguous)
{
  struct AccountSessions *as;
  struct BouncerSession *s, *primary_of = NULL, *roster_of = NULL;
  int claims = 0;
  char full[6];

  *ambiguous = 0;
  if (!c || !IsAccount(c) || !cli_user(c))
    return NULL;
  as = bounce_find_by_account(cli_account(c));
  if (!as)
    return NULL;
  full[0] = '\0';
  if (cli_user(c)->server)
    ircd_snprintf(0, full, sizeof(full), "%s%s",
                  cli_yxx(cli_user(c)->server), cli_yxx(c));

  for (s = as->as_sessions; s; s = s->hs_anext) {
    int i;
    if (s->hs_client == c) {
      if (!primary_of)
        primary_of = s;
      claims++;
      continue;
    }
    if (roster_of || !full[0])
      continue;
    for (i = 0; i < s->hs_alias_count; i++)
      if (0 == strcmp(s->hs_aliases[i].ba_numeric, full)) {
        roster_of = s;
        break;
      }
  }

  if (claims > 1) {
    Debug((DEBUG_INFO, "bounce_session_of_primary: %d sessions of %s name "
           "%s (%s) as their primary; none chosen", claims, cli_account(c),
           cli_name(c), full));
    *ambiguous = 1;
    return NULL;
  }
  return primary_of ? primary_of : roster_of;
}

/** Does @a s list @a c on its alias roster (by its full numeric)? */
static int session_roster_has(struct BouncerSession *s, struct Client *c)
{
  char full[6];
  int i;

  if (!s || !c || !cli_user(c) || !cli_user(c)->server)
    return 0;
  ircd_snprintf(0, full, sizeof(full), "%s%s",
                cli_yxx(cli_user(c)->server), cli_yxx(c));
  for (i = 0; i < s->hs_alias_count; i++)
    if (0 == strcmp(s->hs_aliases[i].ba_numeric, full))
      return 1;
  return 0;
}

/** See include/bouncer_session.h. */
int bounce_client_in_session(struct Client *c)
{
  struct BouncerSession *s;
  int i;

  if (!c)
    return 0;
  if (IsBouncerAlias(c))
    return 1;
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      if (s->hs_client == c || session_roster_has(s, c))
        return 1;
  return 0;
}

/** See include/bouncer_session.h. */
int bounce_account_renamed(struct Client *c, const char *old_account)
{
  int ghost = 0;

  /* Only the primary's server ends a session, and services name a primary
   * (they never learn of a device): a client of ours, live or a held
   * ghost, that is no alias. */
  if (!c || !cli_user(c) || !IsUser(c) || !MyConnect(c) || IsBouncerAlias(c)
      || EmptyString(old_account)
      || 0 == ircd_strcmp(old_account, cli_user(c)->account))
    return 0;

  /* Every session filed under the former name that names it as its
   * primary.  Each end frees its record, and the former name's list with
   * the last one: looked up again each time. */
  for (;;) {
    struct AccountSessions *as = bounce_find_by_account(old_account);
    struct BouncerSession *s;

    for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
      if (s->hs_client == c)
        break;
    if (!s)
      break;
    log_write(LS_USER, L_INFO, 0, "Bouncer: services renamed %s to %s: "
              "session %s of %s%s ends", old_account, cli_user(c)->account,
              s->hs_sessid, IsBouncerHold(c) ? "the held " : "", cli_name(c));
    if (IsBouncerHold(c)) {
      /* A held ghost has no connection to carry on with, and the caller is
       * still using it (it has not relayed the line that names it): the
       * session ends the way a KILL of the ghost ends it -- its devices,
       * BS X, the record -- and the ghost is the caller's to exit. */
      bounce_kill_session(s, BOUNCE_RENAME_END_REASON);
      ghost = 1;
    } else
      /* As BOUNCER DISCONNECT ends it: the devices here leave, BS X ends
       * every other server's copy and its devices there, the record goes,
       * and the primary carries on with a session id of its own. */
      bounce_end_here(s, NULL, NULL, BOUNCE_MEMBER_END_DISCONNECT,
                      BOUNCE_RENAME_END_REASON);
  }
  return ghost;
}

/** Drop every entry of @a s's alias roster that names @a c.
 *
 * A roster that shrank is persisted again (a record we hold; the store
 * keeps the roster a restart expects), as an alias's exit does
 * (bounce_alias_untrack()).  Its away is aggregated again without @a c,
 * unless @a c stays a member of @a s as its primary (@a into_slot): then
 * the session's members are the same connections, and nothing changed.
 *
 * @return 1 if an entry was dropped, else 0. */
static int session_roster_drop(struct BouncerSession *s, struct Client *c,
                               int into_slot)
{
  int k;
  int dropped = 0;

  if (!s || !c)
    return 0;
  for (k = 0; k < s->hs_alias_count; ) {
    if (findNUser(s->hs_aliases[k].ba_numeric) == c) {
      if (k < s->hs_alias_count - 1)
        memmove(&s->hs_aliases[k], &s->hs_aliases[k + 1],
                (s->hs_alias_count - 1 - k) * sizeof(struct BounceAlias));
      s->hs_alias_count--;
      dropped = 1;
    } else {
      k++;
    }
  }
  if (dropped) {
    bounce_db_put(s);
    if (!into_slot)
      bounce_recompute_session_away(s);
  }
  return dropped;
}

/** Drop @a c from the alias roster of every session of its account (see
 * session_roster_drop()); @a into is the record whose primary @a c
 * becomes, if any. */
static void session_roster_drop_account(struct Client *c,
                                        struct BouncerSession *into)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!c || !IsAccount(c) || !cli_user(c))
    return;
  as = bounce_find_by_account(cli_user(c)->account);
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    session_roster_drop(s, c, s == into);
}

/** The latest activity any record of @a c's account keeps for @a c on its
 * alias roster (ba_last_active), 0 when none lists it.  Read before a
 * promotion drops the entries (session_roster_drop_account()). */
static time_t session_roster_clock(struct Client *c)
{
  struct AccountSessions *as;
  struct BouncerSession *s;
  time_t best = 0;
  int k;

  if (!c || !IsAccount(c) || !cli_user(c))
    return 0;
  as = bounce_find_by_account(cli_user(c)->account);
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    for (k = 0; k < s->hs_alias_count; k++)
      if (findNUser(s->hs_aliases[k].ba_numeric) == c
          && s->hs_aliases[k].ba_last_active > best)
        best = s->hs_aliases[k].ba_last_active;
  return best;
}

/** Take @a c off every roster before an end of @a s that must not exit
 * it -- the connection being handled, left to its command or the orphan
 * sweep, or a device its caller exits: every record of its account, and
 * @a s itself (the record the end walks).  bounce_alias_untrack() stops
 * at the first record that lists the client; a device on two records of
 * one primary (split-brain residue) stayed on the other, and if that was
 * @a s, bounce_kill_session(s) exited it -- freed mid-command, or exited
 * a second time by its caller (review I-3, 2026-11-06). */
static void session_roster_leave(struct BouncerSession *s, struct Client *c)
{
  session_roster_drop_account(c, NULL);
  session_roster_drop(s, c, 0);
}

static int bounce_in_session_by_id(struct BouncerSession *s, struct Client *c);

/** How bounce_repoint_aliases() tells the network of a re-point. */
enum bounce_repoint_mode {
  BOUNCE_REPOINT_ONLY,     /**< our view only: every server applies the
                            *   line that made the change itself (BX P) */
  BOUNCE_REPOINT_ANNOUNCE  /**< a decision only this server makes (a
                            *   demote, a held copy's or a held ghost's
                            *   yield): our own aliases are renamed,
                            *   re-filed and announced */
};

/** Whom the alias core tells of the face it gives (bounce_alias_take_face()). */
enum bounce_face_how {
  BOUNCE_FACE_REGISTERING, /**< a client being set up as an alias at its
                            *   registration: it learns its nick and modes
                            *   from the welcome that follows */
  BOUNCE_FACE_LIVE         /**< a live connection of ours (a demote, a
                            *   re-point): its socket is told each change */
};

/** The alias core (W3 12c-2a): @a x, a connection of ours, takes the face
 * of @a p, its new primary -- every alias carries its primary's face, so
 * the network sees one user whichever connection speaks.  Used by the
 * alias setup at registration, the demote and a re-point; the join of a
 * live client (W3 12c-2b) will use it too.
 *
 * In order: the nick (a live socket is told first, by the nick it has:
 * #2); P's user@host (a live socket with chghost told first, under the
 * user@host it has); P's realname (a live socket with setname told by
 * SETNAME, W3 12c-2b), account, Keycloak id and account timestamp, cloak
 * and fake host; P's +x (a live X takes it either way: the face it shows
 * is P's, hidden or not; a registering X only gains it, its own cloaking
 * follows); P's nick timestamp; P as its primary; then P's user modes,
 * privileges and server notice mask, through the session sync (#9 counts,
 * #13 snomask, #14 privileges), a live socket told its own mode change
 * (the +x with it).  X keeps its own real host and IP: they are its
 * connection's, for oper WHOIS, G-line matching and a later promote.
 *
 * Not here: the session id, the filing, the channels and the BX C -- each
 * caller has its own (the setup joins P's channels, the demote keeps X's
 * and a swap hands them to P, the join's channels are U1's).  No count
 * moves here but the session sync's own (#9).
 *
 * @param[in] x   The connection that takes the face (ours, not hashed).
 * @param[in] p   Its new primary.
 * @param[in] how Whether @a x is still registering or live. */
static void bounce_alias_take_face(struct Client *x, struct Client *p,
                                   enum bounce_face_how how)
{
  struct User *user = cli_user(x);
  struct User *puser = cli_user(p);
  int live = how == BOUNCE_FACE_LIVE && MyConnect(x) && IsUser(x);
  int face_changed;
  struct Flags before;
  unsigned int before_mask;

  if (!user || !puser)
    return;
  before = cli_flags(x);
  before_mask = cli_snomask(x);

  /* The nick: its socket hears the rename first, from the prefix it knows
   * (":old!user@host NICK new"). */
  if (0 != strcmp(cli_name(x), cli_name(p))) {
    if (live)
      sendcmdto_one(x, CMD_NICK, x, "%s", cli_name(p));
    ircd_strncpy(cli_name(x), cli_name(p), NICKLEN + 1);
  }

  /* The user@host others see: a socket with chghost hears the change
   * first, under the user@host it has; bans are matched afresh. */
  face_changed = 0 != strcmp(user->username, puser->username)
                 || 0 != strcmp(user->host, puser->host);
  if (live && face_changed) {
    struct Membership *m;

    if (feature_bool(FEAT_CAP_chghost) && CapActive(x, CAP_CHGHOST))
      sendcmdto_one(x, CMD_CHGHOST, x, "%s %s", puser->username, puser->host);
    for (m = user->channel; m; m = m->next_channel) {
      ClearBanValid(m);
      ClearBanValidNick(m);
      ClearBanValidQuiet(m);
      ClearExceptValid(m);
      ClearExceptValidNick(m);
      ClearExceptValidQuiet(m);
    }
  }
  /* The shown user@host; not the real host, which is X's own
   * connection's. */
  ircd_strncpy(user->username, puser->username, USERLEN + 1);
  ircd_strncpy(user->host, puser->host, HOSTLEN + 1);
  /* The realname: a socket with setname hears the change, under the face
   * it has now (W3 12c-2b; row 379(2)). */
  if (live && 0 != strcmp(cli_info(x), cli_info(p))
      && CapOwnHas(x, CAP_SETNAME))
    sendcmdto_one(x, CMD_SETNAME, x, ":%s", cli_info(p));
  ircd_strncpy(cli_info(x), cli_info(p), REALLEN + 1);
  ircd_strncpy(user->account, puser->account, ACCOUNTLEN + 1);
  user->acc_create = puser->acc_create;
  ircd_strncpy(user->kc_id, puser->kc_id, sizeof(user->kc_id));
  /* The cloaked and fake hosts (what others are shown); not the IP, which
   * is X's own socket's (IPcheck, ban matching, logging). */
  ircd_strncpy(user->cloakip, puser->cloakip, HOSTLEN + 1);
  ircd_strncpy(user->cloakhost, puser->cloakhost, HOSTLEN + 1);
  ircd_strncpy(user->fakehost, puser->fakehost, HOSTLEN + 1);
  if (IsHiddenHost(p))
    SetHiddenHost(x);
  else if (live)
    ClearHiddenHost(x);
  cli_lastnick(x) = cli_lastnick(p);
  alias_set_primary(x, p);

  if (!live)
    return;
  /* P's modes, privileges and mask (#9, #13, #14), through the session
   * sync, which tells every other member its own change; X is told here,
   * once, with the +x above in the same line. */
  bounce_sync_session_umodes(p, NULL, x);
  if (!IsDead(x)) {
    send_umode(x, x, &before, ALL_UMODES);
    if (cli_snomask(x) && cli_snomask(x) != before_mask)
      send_reply(x, RPL_SNOMASK, cli_snomask(x), cli_snomask(x));
  }
}

/** File our alias @a c in @a record and in no other record of the
 * account.  An entry another record kept for it moves (its profile,
 * activity and caps with it); else it gets a new one. */
static void bounce_repoint_file(struct BouncerSession *record, struct Client *c)
{
  struct AccountSessions *as = bounce_find_by_account(record->hs_account);
  struct BouncerSession *s;
  int i;

  if (!session_roster_has(record, c)) {
    struct BounceAlias *from = NULL;
    char full[6];

    ircd_snprintf(0, full, sizeof(full), "%s%s", cli_yxx(&me), cli_yxx(c));
    for (s = as ? as->as_sessions : NULL; s && !from; s = s->hs_anext)
      for (i = 0; s != record && i < s->hs_alias_count; i++)
        if (0 == strcmp(s->hs_aliases[i].ba_numeric, full)) {
          from = &s->hs_aliases[i];
          break;
        }
    if (record->hs_alias_count >= BOUNCER_MAX_ALIASES)
      log_write(LS_USER, L_WARNING, 0, "Bouncer: session %s of %s is full; "
                "its alias %s (%s) is not filed", record->hs_sessid,
                record->hs_account, full, cli_name(c));
    else if (from) {
      record->hs_aliases[record->hs_alias_count++] = *from;
      bounce_db_put(record);
    } else
      /* A re-file is no activity: our device's own clock (now only when
       * it has none), as its la= behind the BX C tells the receivers
       * (bounce_announce_alias()). */
      session_roster_add(record, full, NULL,
                         (time_t)bounce_device_first_active(
                           0, cli_user(c) ? (long)cli_user(c)->last : 0,
                           (long)CurrentTime));
  }
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s != record)
      session_roster_drop(s, c, 0);
}

/** Our alias @a c takes its primary @a p's channels: an alias member of
 * every channel @a p is in, with @a p's status and the JOIN's msgid and
 * time, as a device attaching at registration is (bounce_setup_local_alias
 * Step 7).  A +Z channel is skipped for a plaintext @a c, which is told why
 * (m_join's rule; 12c-2a carry 5).  Nothing is shown to the channels: an
 * alias membership is not in NAMES; the BX C that follows lists them. */
static void bounce_alias_take_channels(struct Client *c, struct Client *p)
{
  struct Membership *member;

  for (member = cli_user(p)->channel; member; member = member->next_channel) {
    struct Channel *chptr = member->channel;
    struct Membership *amemb;

    if (IsZombie(member) || IsDelayedJoin(member) || find_member_link(chptr, c))
      continue;
    if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(c)) {
      sendcmdto_one(&me, CMD_NOTICE, c,
        "%C :Not joining %s \xe2\x80\x94 channel requires TLS (+Z) "
        "but your connection is plaintext. Reconnect with TLS to join.",
        c, chptr->chname);
      continue;
    }
    add_user_to_channel(chptr, c, CHFL_ALIAS
                        | (member->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE)),
                        OpLevel(member));
    amemb = find_member_link(chptr, c);
    if (amemb && member->join_msgid[0]) {
      memcpy(amemb->join_msgid, member->join_msgid, sizeof(amemb->join_msgid));
      amemb->join_tv = member->join_tv;
    }
  }
}

/** Our live connection @a c enters @a record as a device of @a p, its
 * primary, in the one order the re-point (bounce_repoint_aliases()) and the
 * join of a live client (W3 12c-2b) share (12c-2a carry 1):
 *  1. the record's session id;
 *  2. its filing in @a record, and in no other record of the account --
 *     before the core, whose session sync finds the members through the
 *     record's roster (an opered joiner is stripped there, #14);
 *  3. the alias core (bounce_alias_take_face(), live): P's face, its
 *     socket told first (#2), the session's modes;
 *  4. with @a take_channels, P's channels (a joiner has none of its own
 *     left; a re-pointed alias keeps the ones it has);
 *  5. the BX C (its channel list) and its own away state (BX U, both from
 *     bounce_announce_alias()), then its caps. */
static void bounce_alias_enter_record(struct BouncerSession *record,
                                      struct Client *c, struct Client *p,
                                      int take_channels)
{
  if (0 != strcmp(cli_session_id(c), record->hs_sessid)) {
    presence_purge_session(cli_session_id(c));
    client_set_session_id(c, record->hs_sessid);
  }
  bounce_repoint_file(record, c);
  bounce_alias_take_face(c, p, BOUNCE_FACE_LIVE);
  if (take_channels)
    bounce_alias_take_channels(c, p);
  bounce_announce_alias(record, c, p);
  bounce_emit_alias_caps(c);
}

/** Every device of @a old follows @a new_primary when @a old stops being
 * the primary of @a record's session (T12-2): a demote, a held copy's or a
 * held ghost's yield, a BX P.  Which aliases: bounce_repoint_take() -- one
 * that follows @a old, filed anywhere or nowhere, and one filed in
 * @a record (on its roster and by its session id) that follows nobody;
 * never a client of another account or Keycloak user than @a record's
 * (the new primary's, with no record).  Left behind, a device is an alias
 * of an alias: its lines toward a legacy link go out under a numeric the
 * link no longer knows, its nick goes stale, and the other servers never
 * learn of it; or, when @a old leaves, it has no primary at all.
 *
 * Every alias taken follows @a new_primary.  With BOUNCE_REPOINT_ANNOUNCE
 * (@a record required) our own aliases also take @a record's id and
 * filing (in it, in no other record); take its face through the alias
 * core (bounce_alias_take_face(): its nick, their socket told first by
 * the nick they had (#2), user@host, realname, nick timestamp, the
 * session's modes); and are announced -- BX C, then their caps and their
 * own away state (BX U), which a receiver's re-file starts afresh.
 * Another server's alias takes the nick in our view only; its server
 * speaks for it.  No count moves but the mode sync's own (#9): an alias
 * stays an alias. */
static void bounce_repoint_aliases(struct Client *old, struct Client *new_primary,
                                   struct BouncerSession *record,
                                   enum bounce_repoint_mode mode)
{
  struct Client *c;
  const char *account;
  const char *kc_id;

  if (!new_primary || old == new_primary || !IsUser(new_primary)
      || !cli_user(new_primary))
    return;
  if (mode == BOUNCE_REPOINT_ANNOUNCE && !record)
    mode = BOUNCE_REPOINT_ONLY;
  /* Whose devices these are (#16): the record's account and Keycloak
   * user; with no record, the new primary's. */
  account = record ? record->hs_account
                   : (IsAccount(new_primary) ? cli_account(new_primary) : NULL);
  kc_id = record ? bounce_session_kc_id(record) : cli_user(new_primary)->kc_id;
  for (c = GlobalClientList; c; c = cli_next(c)) {
    struct Client *p;
    int alias = IsBouncerAlias(c) && IsUser(c) && cli_user(c);
    enum bounce_repoint_take take;

    p = alias ? cli_user(c)->alias_primary : NULL;
    take = bounce_repoint_take(alias, c == new_primary, old && p == old,
                               alias && !p,
                               alias && record && session_roster_has(record, c),
                               alias && record && bounce_in_session_by_id(record, c),
                               alias && account && IsAccount(c)
                                 && 0 == ircd_strcmp(cli_account(c), account),
                               alias && bounce_rebind_kc_conflict(kc_id,
                                                                  cli_user(c)->kc_id),
                               MyConnect(c));
    if (take == BOUNCE_REPOINT_SKIP)
      continue;
    alias_set_primary(c, new_primary);
    if (mode != BOUNCE_REPOINT_ANNOUNCE)
      continue;
    if (take == BOUNCE_REPOINT_REMOTE) {
      if (0 != ircd_strcmp(cli_name(c), cli_name(new_primary)))
        ircd_strncpy(cli_name(c), cli_name(new_primary), NICKLEN + 1);
      continue;
    }
    /* It takes the record's id and filing and the new primary's face (the
     * alias core: its nick, the socket told first (#2), user@host
     * (CHGHOST), realname, nick timestamp and the session's modes -- what
     * the BX C receivers copy from the new primary), and is announced: the
     * order the join shares (bounce_alias_enter_record()). */
    Debug((DEBUG_INFO, "Bouncer: alias %s follows %s, takes its face",
           cli_name(c), cli_name(new_primary)));
    bounce_alias_enter_record(record, c, new_primary, 0);
  }
}

/** Note that @a server announced @a s "holding" in a BS C that came over
 * @a link (struct BouncerSession hs_peer_holding). */
static void bounce_peer_holding_note(struct BouncerSession *s,
                                     struct Client *server, struct Client *link)
{
  if (!s || !server || !link || !cli_serv(link))
    return;
  ircd_strncpy(s->hs_peer_holding, cli_yxx(server), sizeof(s->hs_peer_holding));
  s->hs_peer_holding_serial = cli_serv(link)->link_serial;
}

/** @a server announced @a s otherwise than holding: forget its "holding". */
static void bounce_peer_holding_clear(struct BouncerSession *s,
                                      struct Client *server)
{
  if (s && server && s->hs_peer_holding[0]
      && 0 == strcmp(s->hs_peer_holding, cli_yxx(server)))
    s->hs_peer_holding[0] = '\0';
}

/** Is @a c, a client of another server, that server's held copy of @a s:
 * did its server announce the session "holding", over the link @a c is
 * behind as it is established now? */
static int bounce_peer_holds(struct BouncerSession *s, struct Client *c)
{
  struct Client *link;

  if (!s || !c || !s->hs_peer_holding[0] || MyConnect(c) || !cli_user(c)
      || !cli_user(c)->server)
    return 0;
  link = cli_from(c);
  return 0 == strcmp(s->hs_peer_holding, cli_yxx(cli_user(c)->server))
         && link && cli_serv(link)
         && cli_serv(link)->link_serial == s->hs_peer_holding_serial;
}

/** Note that @a server announced @a s under @a sessid, which ours beat
 * (struct BouncerSession hs_peer_sessid): it takes our id, and its
 * clients keep @a sessid on our side. */
static void bounce_peer_sessid_note(struct BouncerSession *s, const char *sessid,
                                    struct Client *server)
{
  if (!s || !sessid || !*sessid || !server || 0 == strcmp(sessid, s->hs_sessid))
    return;
  ircd_strncpy(s->hs_peer_sessid, sessid, sizeof(s->hs_peer_sessid));
  ircd_strncpy(s->hs_peer_sessid_server, cli_yxx(server),
               sizeof(s->hs_peer_sessid_server));
}

/** Is @a c in session @a s by its session id: the record's own, or, for a
 * client of the server that announced the session under another id
 * before taking ours, that id (hs_peer_sessid)? */
static int bounce_in_session_by_id(struct BouncerSession *s, struct Client *c)
{
  if (!s || !c || !cli_session_id(c)[0])
    return 0;
  if (0 == strcmp(cli_session_id(c), s->hs_sessid))
    return 1;
  return s->hs_peer_sessid[0]
         && 0 == strcmp(cli_session_id(c), s->hs_peer_sessid)
         && cli_user(c) && cli_user(c)->server
         && 0 == strcmp(cli_yxx(cli_user(c)->server), s->hs_peer_sessid_server);
}

/** Is the server @a yy announced is @a victim or behind it, or no longer
 * known at all? */
static int server_leaves_with(const char *yy, struct Client *victim)
{
  struct Client *s = (yy && *yy) ? FindNServer(yy) : NULL;

  if (!s)
    return 1;
  for (; s && IsServer(s); s = cli_serv(s)->up)
    if (s == victim)
      return 1;
  return 0;
}

/** See include/bouncer_session.h. */
void bounce_peer_sessid_clear_for_server(struct Client *victim)
{
  int i;
  struct BouncerSession *s;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      if (s->hs_peer_sessid[0]
          && server_leaves_with(s->hs_peer_sessid_server, victim))
        s->hs_peer_sessid[0] = '\0';
}

/** The server @a server ended its session under @a sessid (BS X): a
 * record of @a account's that noted @a sessid as the id @a server
 * announced it under (hs_peer_sessid) drops the note, so a client of
 * that server carrying the ended id is no member of it any more. */
static void bounce_peer_sessid_clear_for_id(const char *account,
                                            const char *sessid,
                                            struct Client *server)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  struct BouncerSession *s;

  if (!sessid || !*sessid || !server)
    return;
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s->hs_peer_sessid[0] && 0 == strcmp(s->hs_peer_sessid, sessid)
        && 0 == strcmp(s->hs_peer_sessid_server, cli_yxx(server))) {
      Debug((DEBUG_INFO, "Bouncer: %s ended %s's session %s, noted for our "
             "%s: the note is dropped", cli_name(server), account, sessid,
             s->hs_sessid));
      s->hs_peer_sessid[0] = '\0';
    }
}

/** @a account's session @a sessid has ended (BS X) and we keep no record
 * of it: a client of another server that still carries the id -- an
 * ex-member carrying on outside the session, which its own server gave
 * an id of its own (bounce_give_own_sessid()) -- carries none here
 * either, so nothing here takes it for a member of that id (a later
 * record's reconcile, the session-id hint of a relayed N).  Its next N
 * brings whatever it carries then. */
static void bounce_forget_ended_id(const char *account, const char *sessid)
{
  struct Client *c;

  if (!account || !sessid || !*sessid
      || bounce_find_by_token_sessid(account, sessid))
    return;
  for (c = GlobalClientList; c; c = cli_next(c)) {
    if (MyConnect(c) || !IsUser(c) || IsBouncerAlias(c) || !IsAccount(c)
        || 0 != strcmp(cli_session_id(c), sessid)
        || 0 != ircd_strcmp(cli_account(c), account))
      continue;
    Debug((DEBUG_INFO, "Bouncer: %s's session %s ended; %s no longer "
           "carries its id here", account, sessid, cli_name(c)));
    client_set_session_id(c, "");
  }
}

/** Our record @a s takes the session id @a sessid: the id it is persisted
 * under, the mark that left @a sessid unmirrored, and the id every
 * connection the record names carries (its primary and its aliases). */
static void bounce_session_take_id(struct BouncerSession *s, const char *sessid)
{
  struct Client *c;
  int ai;

  if (!s || !sessid || !*sessid || 0 == strcmp(s->hs_sessid, sessid))
    return;
  bounce_db_del(s->hs_sessid);
  ircd_strncpy(s->hs_sessid, sessid, sizeof(s->hs_sessid));
  unmirrored_clear(s->hs_account, sessid);
  if (s->hs_peer_sessid[0] && 0 == strcmp(s->hs_peer_sessid, sessid))
    s->hs_peer_sessid[0] = '\0';
  c = s->hs_client;
  if (c && IsUser(c) && 0 != strcmp(cli_session_id(c), sessid)) {
    presence_purge_session(cli_session_id(c));
    client_set_session_id(c, sessid);
  }
  for (ai = 0; ai < s->hs_alias_count; ai++) {
    c = findNUser(s->hs_aliases[ai].ba_numeric);
    if (c && IsUser(c) && 0 != strcmp(cli_session_id(c), sessid)) {
      presence_purge_session(cli_session_id(c));
      client_set_session_id(c, sessid);
    }
  }
  /* Re-persisted under the new id if we still hold it here. */
  if (session_has_local_holder(s))
    bounce_db_put(s);
}

/** See include/bouncer_session.h. */
struct BouncerSession *bounce_session_of_primary(struct Client *c)
{
  int ambiguous;
  return session_of_primary(c, &ambiguous);
}

/** Is @a alias, an alias on @a s's roster, a device of @a s's own copy of
 * the session (bounce_alias_is_own())?  Another copy's device -- one that
 * follows a user other than our primary, filed here by the session id --
 * is not: it follows its own copy's primary and holder. */
static int session_alias_is_own(struct BouncerSession *s, struct Client *alias)
{
  struct Client *p = cli_user(alias) ? cli_user(alias)->alias_primary : NULL;

  return bounce_alias_is_own(s->hs_client != NULL, p != NULL,
                             p == s->hs_client,
                             p && IsUser(p) && !IsBouncerAlias(p));
}

/** The live aliases on @a s's roster that are its own copy's
 * (session_alias_is_own()); 0 for NULL. */
static int session_own_alias_count(struct BouncerSession *s)
{
  int i, n = 0;

  if (!s)
    return 0;
  for (i = 0; i < s->hs_alias_count; i++) {
    struct Client *a = findNUser(s->hs_aliases[i].ba_numeric);
    if (a && IsBouncerAlias(a) && session_alias_is_own(s, a))
      n++;
  }
  return n;
}

/** The live aliases on @a s's roster that are its own copy's and live on
 * another server: the devices that server's split promote would carry the
 * session to if this server went (bounce_record_stamp()). */
static int session_own_remote_alias_count(struct BouncerSession *s)
{
  int i, n = 0;

  if (!s)
    return 0;
  for (i = 0; i < s->hs_alias_count; i++) {
    struct Client *a = findNUser(s->hs_aliases[i].ba_numeric);
    if (a && IsBouncerAlias(a) && !MyConnect(a) && session_alias_is_own(s, a))
      n++;
  }
  return n;
}

/** See include/bouncer_session.h. */
int bounce_session_has_live_alias(struct BouncerSession *s)
{
  return session_own_alias_count(s) > 0;
}

/** See include/bouncer_session.h. */
int bounce_session_held(struct BouncerSession *s, struct Client *c)
{
  return c && IsBouncerHold(c) && !bounce_session_has_live_alias(s);
}

/** Held as the verdict and the hold mark read it, from the object @a s
 * a lookup returned and whether that lookup was ambiguous. */
static int nick_side_held_in(struct BouncerSession *s, int ambiguous,
                             struct Client *c)
{
  /* Two sessions name the client as their primary: no one session to
   * end, so it is not read as held (nor, having no one session, as a
   * primary): every verdict then leaves it to the classic rules or
   * keeps it, and never ends or demotes a session for it. */
  if (ambiguous)
    return 0;
  return bounce_session_held(s, c);
}

/** See include/bouncer_session.h. */
struct BouncerSession *bounce_nick_side_lookup(struct Client *c, int *held,
                                               int *primary)
{
  int ambiguous;
  struct BouncerSession *s = session_of_primary(c, &ambiguous);

  if (held)
    *held = nick_side_held_in(s, ambiguous, c);
  if (primary)
    *primary = s && s->hs_client == c;
  return s;
}

/** See include/bouncer_session.h. */
int bounce_nick_side_held(struct Client *cptr)
{
  int held;
  bounce_nick_side_lookup(cptr, &held, NULL);
  return held;
}

/** Post-burst reconcile: detect multi-primary-same-session states and
 * merge them by demoting the newer primary to an alias of the older.
 *
 * Triggered after a peer's EB so all of the peer's N tokens are in the
 * client hash and cli_session_id values from ,S compact tags have been
 * adopted.  Both sides run the same algorithm on the same inputs →
 * deterministic convergence; no coordination protocol needed.
 *
 * Scope: only acts on local primaries (hs_client where MyConnect is
 * true).  Cross-side demote is handled by the peer's own symmetric run.
 *
 * Same-session test: a candidate co-primary's cli_session_id must
 * match the local session's hs_sessid.  This is set on remote clients
 * from the N message's ,S compact tag (bouncer-aware peer's emit-side
 * runs bounce_set_n_sessid_hint), so a remote primary belonging to
 * the same bouncer session has the same sessid; a non-bouncer
 * account-bearing client minted its own sessid and won't match —
 * legitimately independent presences are left alone.  Two sessions of
 * one account made on either side of a split converge on the lower id at
 * BS C, after their primaries' N: the side whose id won still sees the
 * other side's primary under the id that side had, which it noted
 * (hs_peer_sessid), and that matches too -- else only the side that took
 * the other's id could find the merge, and the two live primaries would
 * stay when the merge is its peer's to make.  Only a candidate
 * the demote would accept counts (bounce_demote_eligibility): above all,
 * its home server must be IRCv3-aware, as a legacy home has no sessions
 * and never runs this pass.
 *
 * Who keeps the primary slot: bounce_nick_verdict(), the verdict the
 * same-nick merge in m_nick.c reaches at N time (for two live session
 * primaries, the older cli_lastnick, then the lower full numeric).
 */
void bounce_post_burst_reconcile(void)
{
  int h;
  struct AccountSessions *as;
  struct BouncerSession *s, *next_s;
  struct Client *acptr, *peer_primary;
  struct Client *local_primary;
  int multiple_candidates;

  /* Burst-settle for restored holds: this is where BX R's clear used
   * to live before its Phase 5 retirement.  Once no burst is in
   * flight, a restored session no live peer claimed during the burst
   * is firm -- it must stop counting as convergence-pending, or the
   * NEXT link's burst gets gated the full 30s fallback too. */
  if (!bounce_burst_in_progress()) {
    int cleared = 0;
    for (h = 0; h < BOUNCE_ACCOUNT_HASHSIZE; h++)
      for (as = accountHash[h]; as; as = as->as_hnext)
        for (s = as->as_sessions; s; s = s->hs_anext)
          if (s->hs_restore_pending) {
            s->hs_restore_pending = 0;
            cleared++;
          }
    if (cleared)
      bounce_release_idle_gates();
  }

  for (h = 0; h < BOUNCE_ACCOUNT_HASHSIZE; h++) {
    for (as = accountHash[h]; as; as = as->as_hnext) {
      for (s = as->as_sessions; s; s = next_s) {
        next_s = s->hs_anext;

        if (!s->hs_client || !MyConnect(s->hs_client)
            || IsBouncerAlias(s->hs_client) || !IsUser(s->hs_client))
          continue;
        local_primary = s->hs_client;

        /* Walk the client list for a co-session primary candidate.
         * Match rule: same account, in our session by its session id
         * (bounce_in_session_by_id: ours, or the id its server announced
         * the session under before taking ours), IsUser, !IsBouncerAlias,
         * !IsBouncerHold, not ourselves. */
        peer_primary = NULL;
        multiple_candidates = 0;
        for (acptr = GlobalClientList; acptr; acptr = cli_next(acptr)) {
          if (acptr == local_primary) continue;
          if (!IsUser(acptr) || !IsAccount(acptr)) continue;
          if (IsBouncerAlias(acptr) || IsBouncerHold(acptr)) continue;
          if (0 != ircd_strcmp(cli_account(acptr), s->hs_account)) continue;
          if (!bounce_in_session_by_id(s, acptr)) continue;
          /* Only a candidate our primary could be demoted into counts:
           * the demote's own decision.  A different Keycloak user is
           * never merged in (user, 2026-10-23: sessions of different ids
           * stay apart after a split; the peer reads our ids the same
           * way).  And a candidate homed on a legacy server is never
           * merged in, as D.2 skips a legacy introducer (m_nick.c): a
           * legacy home never runs the symmetric pass, so the "we win"
           * side would wait for a demote that never comes, and "we lose"
           * would hand the session to a client that is not in it.  Its
           * session id proves nothing either: a legacy server sends
           * none, and the one it carries was stamped by whichever fork
           * server relayed its N. */
          if (demote_eligibility_for(BOUNCE_DEMOTE_PLAN, local_primary, s,
                                     acptr) != BOUNCE_DEMOTE_OK)
            continue;
          if (peer_primary) {
            multiple_candidates = 1;
            break;
          }
          peer_primary = acptr;
        }

        if (multiple_candidates) {
          Debug((DEBUG_INFO,
                 "bounce_post_burst_reconcile: multiple co-session "
                 "primaries for session %s account %s — ambiguous, "
                 "skipping merge",
                 s->hs_sessid, s->hs_account));
          continue;
        }
        if (!peer_primary)
          continue;

        /* Who keeps the primary slot: the verdict both ends compute from
         * the same facts.  The candidate carries our session id, so it is
         * no outsider; a different Keycloak user never passed the
         * candidate test above; and this pass runs after a burst, never
         * for a gated link.  A held ghost of ours never gets here (the
         * candidate test refuses a held face), and the verdict never
         * demotes one anyway: only a demote acts here.  Ours is read held
         * from s, the session the demote acts on.
         *
         * The candidate's state is known: the candidate test proved it a
         * member of our session by its id, which no hold mark carries
         * (the same-nick verdict reads a live client of unknown state at a
         * differing nick timestamp as a meeting with no trusted mark,
         * classic: user, 2026-11-06).
         * It is held when its server announced this session "holding"
         * (BS C): its copy of the session yields to ours there, our live
         * primary taking its place, so ours is never demoted into it --
         * live beats held.  That is what a held ghost with a live alias
         * is too: it carries a "p" hold mark (read live at a same-nick
         * meeting), yet the yield ends it.  A hold flag is our own and a
         * remote client never shows one.  Otherwise it is a live member:
         * the older nick keeps the slot. */
        {
          struct bounce_nick_side ours, theirs;
          char our_full[6], their_full[6];
          int peer_holds = bounce_peer_holds(s, peer_primary);
          enum bounce_nick_verdict verdict;

          ircd_snprintf(0, our_full, sizeof(our_full), "%s%s",
                        cli_yxx(cli_user(local_primary)->server),
                        cli_yxx(local_primary));
          ircd_snprintf(0, their_full, sizeof(their_full), "%s%s",
                        cli_yxx(cli_user(peer_primary)->server),
                        cli_yxx(peer_primary));
          memset(&ours, 0, sizeof ours);
          ours.held        = bounce_session_held(s, local_primary);
          ours.state_known = 1;
          ours.lastnick    = cli_lastnick(local_primary);
          ours.sessid      = s->hs_sessid;
          ours.numeric     = our_full;
          memset(&theirs, 0, sizeof theirs);
          theirs.state_known = 1;
          theirs.held        = peer_holds;
          theirs.non_member  = 0;
          theirs.lastnick    = cli_lastnick(peer_primary);
          theirs.sessid      = cli_session_id(peer_primary);
          theirs.numeric     = their_full;

          verdict = bounce_nick_verdict(&ours, &theirs,
                                        s->hs_client == local_primary,
                                        0 /* kc_conflict */,
                                        0 /* link_gated */);
          if (peer_holds)
            log_write(LS_USER, L_INFO, 0,
                      "Bouncer post-burst reconcile: %s (ours, %s) and %s "
                      "of %s, which holds %s's session %s: %s",
                      our_full, ours.held ? "held" : "live", their_full,
                      cli_name(cli_user(peer_primary)->server), s->hs_account,
                      s->hs_sessid, bounce_nick_verdict_name(verdict));
          if (verdict == BNV_DEMOTE_LOCAL) {
            struct bounce_transition_params p;
            memset(&p, 0, sizeof p);
            p.demoted_alias = local_primary;
            p.peer_primary  = peer_primary;
            if (0 == bounce_session_transition(s, BST_DEMOTE_TO_ALIAS, &p)) {
              sendto_opmask_butone(0, SNO_OLDSNO,
                "Bouncer post-burst reconcile: demoted local primary "
                "%C to alias of %C (account %s, session %s)",
                local_primary, peer_primary,
                s->hs_account, s->hs_sessid);
            }
            /* local_primary is now an alias; session struct may have
             * moved or its hs_client changed.  Refresh next_s defensively. */
            next_s = s->hs_anext;
          }
          /* Otherwise we keep (the peer reaches the symmetric verdict and
           * demotes on its end, or its held copy yields at BS C) or
           * nothing merges.  No local action. */
        }
      }
    }
  }
}

/** See include/bouncer_session.h. */
const char *bounce_held_elsewhere(struct BouncerSession *session)
{
  struct Client *ghost;
  struct Client *server;

  if (!session || session->hs_state != BOUNCE_HOLDING)
    return NULL;
  ghost = session->hs_client;
  if (ghost) {
    if (MyConnect(ghost))
      return NULL;    /* our own held ghost */
    server = (IsUser(ghost) && cli_user(ghost)) ? cli_user(ghost)->server : NULL;
    return server ? cli_name(server) : "another server";
  }
  /* Not resolved here: the numeric the holder announced (BS D, BS A) is
   * composed with the record's origin (bounce_resolve_hs_client_from_ghost()),
   * so the origin names the holder.  A numeric of our own with no ghost
   * behind it is no other server's hold. */
  if (!session->hs_ghost_numeric[0]
      || 0 == strcmp(session->hs_origin, cli_yxx(&me)))
    return NULL;
  server = FindNServer(session->hs_origin);
  return server ? cli_name(server) : "another server";
}

/** Attach a client to an existing session (resume).  See
 * include/bouncer_session.h.
 *
 * Every refusal comes before anything changes.  A session held on another
 * server is refused (-2, W3 Task 11): only its holder can hand it over, and
 * a login there is how a client attaches to it.  The broadcast this used to
 * send instead (bounce_initiate_transfer(): a BX P with 3-character
 * numerics, the record taken over here as ACTIVE while the holder kept its
 * held ghost -- two primaries under one id) is gone.
 *
 * Same-server resume: our held ghost gives the client its channel
 * memberships and leaves -- after the record names the client (register
 * row 346): an exit that found the record still naming the ghost ended it
 * (an empty roster, or one of another copy's devices only) and freed it,
 * and the attach and its caller then wrote to freed memory.  The record
 * moves through bounce_hs_client_assign_checked() (the hs_client-write
 * rule), which drops the hand-off as every install does (W3 12c-4 fix 1).
 */
int bounce_attach(struct BouncerSession *session, struct Client *cptr,
                  int announce)
{
  struct Client *ghost;
  struct Membership *member;
  struct Membership *next_member;
  int local_ghost;
  int active;
  time_t prior;

  assert(0 != session);
  assert(0 != cptr);

  if (session->hs_state == BOUNCE_ACTIVE && session->hs_client)
    return -1; /* Already attached */

  /* Held on another server (R9: the only -2; an ACTIVE record -- the
   * registration's orphan reclaim -- and our own held ghost -- the
   * registration's revive fallback -- never reach it).  Nothing changes:
   * no client exits (#6, #12), no line goes out, the holder's hold runs
   * on there. */
  if (bounce_held_elsewhere(session))
    return -2;

  ghost = session->hs_client;
  local_ghost = ghost && ghost != cptr && IsBouncerHold(ghost) && MyUser(ghost);

#ifdef USE_SSL
  /* Gate: Refuse attach if ghost is in +Z channels and new client is plaintext.
   * Transferring +Z channel membership to a non-TLS client would violate +Z. */
  if (ghost && cli_user(ghost) && !IsSSL(cptr)) {
    for (member = cli_user(ghost)->channel; member; member = member->next_channel) {
      if (member->channel->mode.exmode & EXMODE_SSLONLY) {
        Debug((DEBUG_INFO,
               "Bouncer: refusing attach for %s - plaintext client, ghost in +Z channel %s",
               cli_name(cptr), member->channel->chname));
        return -1;  /* Caller handles fallback to normal registration */
      }
    }
  }
#endif

  /* A registering client (no announce) that declared itself away before
   * registration is no activity (bounce_connect_is_activity()): the
   * session keeps its clock, and the client's own -- register_user() set
   * it to now -- takes the session's last activity, read here while the
   * record still names the old face. */
  active = announce || !cli_connect(cptr)
           || bounce_connect_is_activity(con_pre_away(cli_connect(cptr)));
  prior = bounce_session_last_active(session);
  if (prior > CurrentTime)      /* another server's clock may run ahead */
    prior = CurrentTime;

  /* The record names the client first (register row 346).  A refused
   * install (another account or Keycloak user) changes nothing. */
  if (!bounce_hs_client_assign_checked(session, cptr, "attach"))
    return -1;
  session->hs_state = BOUNCE_ACTIVE;

  /* Active client attach — clear restore-pending so any incoming
   * BX R sees us as firm. */
  session->hs_restore_pending = 0;

  /* Cancel hold timer if running (its destroy event sees an ACTIVE
   * record and leaves it). */
  if (t_active(&session->hs_hold_timer))
    timer_del(&session->hs_hold_timer);

  /* Same-server resume: our held ghost's channel memberships go to the
   * client. */
  if (local_ghost) {
    for (member = cli_user(ghost)->channel; member; member = next_member) {
      next_member = member->next_channel;

      /* Add new client to channel with ghost's modes (op, voice, etc.)
       * but without the HOLDING flag */
      unsigned int modes = member->status & ~CHFL_HOLDING;
      add_user_to_channel(member->channel, cptr, modes, OpLevel(member));

      /* Remove ghost from channel (silently - no PART message) */
      remove_user_from_channel(ghost, member->channel);
    }
  }

  session->hs_disconnect_time = 0;
  /* Session-identity continuity follows the bouncer session, not the
   * underlying socket: the freshly-minted cli_session_id from
   * make_client is superseded by the bouncer's durable sessid. */
  presence_purge_session(cli_session_id(cptr));
  client_set_session_id(cptr, session->hs_sessid);
  session->hs_attach_count++;
  bounce_count_one(session);
  if (active)
    session->hs_last_active = CurrentTime;
  else if (prior > 0 && cli_user(cptr))
    cli_user(cptr)->last = prior;  /* never 0: it is the face's idle clock */
  if (cli_connect(cptr))           /* stamped at its first AWAY to present */
    con_connect_unstamped(cli_connect(cptr)) = !active;
  session->hs_attach_time = CurrentTime;
  /* The session's Keycloak id: adopted from this login when it had none
   * (the transition), else given to this connection when it carries none.
   * A different one never attaches (bounce_auto_resume's gate).  Adopted
   * only from a login Keycloak itself confirmed (cli_saslkcidlive), as an
   * alias attach does -- and only from a login: a client that is on the
   * network already (@a announce, BOUNCER RESUME <token>) registered some
   * time ago, no exchange proves its id now and its mark can be older
   * than the deletion of its Keycloak user, so a resume by command
   * adopts nothing.  The session stays without an id of its own until a
   * login that proves one joins it. */
  if (!announce && cli_user(cptr) && account_id_valid(cli_user(cptr)->kc_id)
      && MyConnect(cptr) && cli_saslkcidlive(cptr))
    bounce_session_adopt_kc_id(session, cli_user(cptr)->kc_id);
  bounce_session_fill_member_ids(session);

  /* Record connect event in connection history */
  bounce_history_connect(session, cli_sock_ip(cptr), cli_sockhost(cptr));

  /* Session is live again: its record is re-written at the next persist
   * tick, stamped for an unclean exit (bounce_record_stamp()).  Until
   * then it is the hold's (or none), as before the attach (or already the
   * live one, when the id adopt above wrote it). */
  bounce_session_mark_dirty(session);
  /* The hold is over: its reason goes to the resume summary, not /CHECK. */
  bounce_hold_reason_done(session, 1);

  /* Recompute session union caps for the new primary + existing aliases */
  bounce_recompute_session_caps(cptr);

  /* Not a renumber in place: the ghost QUITs everywhere and the network
   * sees the attaching client's own face -- its new N at registration, or
   * the face it has (BOUNCER RESUME).  It keeps its own away, never the
   * ghost's, and the record follows it (fix round 2, Part C). */
  face_keeps_shown_away(session, cptr, cptr);

  /* A client already on the network (a BOUNCER RESUME): every server
   * re-points its copy to it now, before our ghost's QUIT -- a copy still
   * naming the ghost would end itself on that QUIT (and send BS X back).
   * Then the session's away is decided, the face being on the network.
   * A registering client's caller announces it once its N is due, and
   * registration decides after its N (a pre-registration AWAY,
   * register_user()); deciding here, with no numeric yet, would send an
   * AWAY from the server and move the record past the real line. */
  if (announce) {
    bounce_broadcast(session, 'A', cli_yxx(cptr));
    bounce_recompute_session_away(session);
  }
  /* The connection counted above is said with the BS A
   * (bounce_broadcast()): here for a client on the network, after its N
   * for a registering one. */

  /* The ghost leaves.  The record names the client, so its exit ends
   * nothing.  Let QUIT propagate to remote servers: a registering client
   * is about to be introduced by register_user() with a new numeric (and,
   * on the revive fallback, the ghost's nick); if we suppress the ghost's
   * QUIT here, remote servers retain the ghost under its old numeric and
   * the incoming NICK N collides with it on same nick/user@host. */
  if (local_ghost) {
    ClearBouncerHold(ghost);
    exit_client(ghost, ghost, &me, "Session resumed");
  }

  /* Convergence-completion event: any peer that was waiting on a
   * pending-restore session can release its gate now, with the session's
   * final state in its burst. */
  bounce_release_idle_gates();

  return 0;
}

/** Compute adaptive hold time for a session based on usage history.
 * Sessions with more connections (resumes + alias attaches) earn longer
 * hold times.  This rewards active use — a mobile device connecting as an
 * alias counts the same as a full resume from HOLDING.
 */
/** The hold a session has earned, before idle decay: base, plus a
 * quarter of base per connection, plus an hour per 24 h attached, capped
 * at BOUNCER_MAX_HOLD.  A session that never connected gets base. */
/** The adaptive hold's figures, from the features. */
static struct bounce_hold_rule bounce_hold_rule_now(void)
{
  struct bounce_hold_rule r;

  r.base = feature_int(FEAT_BOUNCER_SESSION_HOLD);   /* default 4h */
  r.max = feature_int(FEAT_BOUNCER_MAX_HOLD);        /* default 14d */
  r.decay_pct = feature_int(FEAT_BOUNCER_HOLD_DECAY_PERCENT);
  return r;
}

static time_t bounce_hold_earned(struct BouncerSession *session)
{
  struct bounce_hold_rule r = bounce_hold_rule_now();

  r.decay_pct = 0;   /* the earned hold, before any decay */
  return (time_t)bounce_hold_length(&r, session->hs_connect_count,
                                    (int64_t)session->hs_total_active, 0);
}

/** Is the start another server stated for @a session's open stretch
 * (hs_stated_attach_time) about the primary the record has now?  It is
 * kept with the numeric it named, so a promotion, a yield or any other
 * change of the primary leaves it behind without having to clear it. */
static int bounce_stated_start_is_current(struct BouncerSession *session)
{
  struct Client *primary = session->hs_client;
  char full_numeric[8];

  if (!session->hs_stated_attach_for[0] || !primary || !cli_user(primary)
      || !cli_user(primary)->server)
    return 0;
  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(primary)->server), cli_yxx(primary));
  return 0 == strcmp(full_numeric, session->hs_stated_attach_for);
}

/** See include/bouncer_session.h. */
time_t bounce_active_time_shown(struct BouncerSession *session)
{
  time_t active = session->hs_total_active;

  if (session->hs_state == BOUNCE_ACTIVE)
    active += (time_t)bounce_open_stretch_shown(
                (long)session->hs_attach_time,
                (long)session->hs_stated_attach_time,
                bounce_stated_start_is_current(session), (long)CurrentTime);
  return active;
}

/** The hold a holding session gets, after idle decay (spec: the
 * adaptive hold, "Idle decay").  After BOUNCER_HOLD_DECAY_PERCENT of the
 * earned hold has passed idle, the part that remained at that point
 * halves for every further quarter of the earned hold spent idle; the
 * total never drops below base.  Before the grace point, or with decay
 * off, this is the earned hold.  For an active session it is what the
 * session would get if it were held now. */
static time_t bounce_compute_hold_time(struct BouncerSession *session)
{
  struct bounce_hold_rule r = bounce_hold_rule_now();
  time_t idle = 0;
  time_t active = session->hs_total_active;

  /* bounce_hold_length() (bouncer_record.c, cmocka): the one rule the
   * restore reads too. */
  if (session->hs_state == BOUNCE_HOLDING && session->hs_disconnect_time > 0)
    idle = CurrentTime - session->hs_disconnect_time;
  /* "If it were held now": the hold would first close the stretch its
   * primary has been attached here (bounce_accrue_active()), so that
   * stretch counts in what is shown.  A held session has none open, and
   * a copy of another server's session shows the one that server stated
   * (the second word of ta=), which it never accrues. */
  else
    active = bounce_active_time_shown(session);
  return (time_t)bounce_hold_length(&r, session->hs_connect_count,
                                    (int64_t)active, (int64_t)idle);
}

/** Seconds until a holding session expires, by the decayed hold; 0 when
 * it is not holding or is overdue.  The single source for the timer,
 * BOUNCER LIST/INFO and /CHECK, so they cannot disagree. */
time_t bounce_hold_remaining(struct BouncerSession *session)
{
  time_t deadline;

  if (session->hs_state != BOUNCE_HOLDING || session->hs_disconnect_time <= 0)
    return 0;
  /* A hold taken only for a device elsewhere to take over (the hold
   * preference is off) lasts no longer than that takes. */
  if (session->hs_hold_brief)
    return 0;
  deadline = session->hs_disconnect_time + bounce_compute_hold_time(session);
  return deadline > CurrentTime ? deadline - CurrentTime : 0;
}

/** Add the stretch since the primary got its socket to the session's
 * active time.  Called at hold; the DB save adds the open stretch
 * without closing it. */
static void bounce_accrue_active(struct BouncerSession *session)
{
  if (session->hs_attach_time > 0 && CurrentTime > session->hs_attach_time)
    session->hs_total_active += CurrentTime - session->hs_attach_time;
  session->hs_attach_time = 0;
}

/** Arm (or re-arm, from inside bounce_hold_expire) the hold timer.  With
 * decay on, the hold shrinks while the session sits idle, so the timer
 * fires at the next point the decayed hold can change -- the grace
 * point, then each decay-unit boundary -- and bounce_hold_expire()
 * re-evaluates; without decay it fires at the deadline.  min_delay
 * bounds how soon (restore gives a settling period). */
static void bounce_arm_hold_timer(struct BouncerSession *session, time_t min_delay)
{
  time_t remaining = bounce_hold_remaining(session);
  time_t delay = remaining;
  int decay_pct = feature_int(FEAT_BOUNCER_HOLD_DECAY_PERCENT);

  if (decay_pct > 0 && remaining > 0 && session->hs_disconnect_time > 0) {
    time_t earned = bounce_hold_earned(session);
    time_t idle = CurrentTime - session->hs_disconnect_time;
    time_t decay_start = earned * decay_pct / 100;
    time_t decay_unit = earned / 4;
    time_t next;
    if (idle < decay_start)
      next = decay_start - idle;
    else if (decay_unit > 0)
      next = decay_unit - ((idle - decay_start) % decay_unit);
    else
      next = remaining;
    if (next < delay)
      delay = next;
  }
  if (delay < min_delay)
    delay = min_delay;
  if (delay < 1)
    delay = 1;

  if (!t_active(&session->hs_hold_timer))
    timer_init(&session->hs_hold_timer);
  timer_add(&session->hs_hold_timer, bounce_hold_expire,
            (void *)session, TT_RELATIVE, delay);
}

/** Public wrapper for adaptive hold time computation. */
time_t bounce_compute_hold_time_ext(struct BouncerSession *session)
{
  return bounce_compute_hold_time(session);
}


/** Destroy a session entirely. */
void bounce_destroy(struct BouncerSession *session)
{
  assert(0 != session);

  /* Whatever ends the record: a face our legacy links were renumbered to
   * by a crossed promote leaves them with it. */
  bounce_retract_crossed_face(session, "Bouncer session ended");
  /* An end noted for the crossed path goes with the record. */
  end_note_clear(session);

  /* Cancel timers if active */
  if (t_active(&session->hs_hold_timer))
    timer_del(&session->hs_hold_timer);
  if (t_active(&session->hs_promote_timer))
    timer_del(&session->hs_promote_timer);

  /* Remove from hash tables */
  token_hash_remove(session);
  account_remove_session(session);

  /* Remove persisted state */
  bounce_db_del(session->hs_sessid);

  Debug((DEBUG_INFO, "Bouncer: destroyed session %s for %s",
         session->hs_sessid, session->hs_account));

  MyFree(session);
}

/** A local connection of an ended session that is still connected (a
 * primary or a caller that carries on, a device left for the orphan
 * sweep): its own session id from now on, unless it already has one.
 * Kept, the ended id is stamped on the next N of a client in no session
 * (the hint's fallback is the client's own id), which a peer reads as
 * membership, and it files a device by id into any record of it.  PM
 * history keyed by the old id still names the account's holder of the
 * nick; presence of a logged-in client is kept by account. */
static void bounce_give_own_sessid(struct Client *c, const char *ended)
{
  if (!c || !MyUser(c) || !ended[0]
      || 0 != strcmp(cli_session_id(c), ended))
    return;
  presence_purge_session(cli_session_id(c));
  {
    char sessid_buf[S2S_SESSID_BUFSIZE];
    generate_sessid(sessid_buf);
    client_set_session_id(c, sessid_buf);
  }
  Debug((DEBUG_INFO, "Bouncer: %s left session %s; its own id is %s",
         cli_name(c), ended, cli_session_id(c)));
}

/** Force-destroy a session due to a network KILL (invariant #12).
 *
 * Terminates every alias of the session, broadcasts BX X to clear
 * peer state, and destroys the BouncerSession.  The primary's own
 * exit is handled by the caller (m_kill → exit_client_msg); this
 * helper just cleans up the rest of the session's connections and
 * state so the caller's subsequent exit_one_client lookup misses
 * cleanly (hs_client cleared, session freed).
 *
 * Used by m_kill.c::do_kill() in the local-cptr-local-victim case
 * where FLAG_KILLED isn't set on the victim (no S2S relay), so the
 * usual FLAG_KILLED-gated cleanup in exit_one_client can't tell the
 * exit is a KILL.  In every other KILL path (S2S-relayed KILL, or
 * local oper killing a remote user) FLAG_KILLED IS set and the
 * existing cleanup handles destroy — this helper is the gap-fill.
 *
 * @param session The session being killed.  Caller's primary
 *                Client must be `session->hs_client` (asserted).
 * @param comment KILL reason to propagate as the exit message for
 *                aliases; defaults to "Session killed" when NULL.
 */
static void bounce_end_session(struct BouncerSession *session,
                               enum bounce_session_end how,
                               const char *comment)
{
  int i;

  assert(0 != session);

  Debug((DEBUG_INFO, "Bouncer: %s-destroy session %s for %s (aliases=%d)",
         how == BOUNCE_END_KILL ? "kill" : "retire",
         session->hs_sessid, session->hs_account, session->hs_alias_count));

  /* Exit the devices the end takes (bounce_session_end_exits(): a KILL,
   * every one; a retire, our own copy's).  Iterate top-down so the
   * array compaction inside bounce_remove_alias (driven by exit_client →
   * exit_one_client → bouncer cleanup) doesn't shift entries we haven't
   * visited yet. */
  if (session->hs_alias_count > 0) {
    for (i = session->hs_alias_count - 1; i >= 0; i--) {
      struct Client *alias = findNUser(session->hs_aliases[i].ba_numeric);
      /* Only aliases, and never the primary: the caller exits it, and a
       * roster entry naming it would exit it twice. */
      if (alias && alias != session->hs_client && IsBouncerAlias(alias)
          && bounce_session_end_exits(how, session_alias_is_own(session, alias)))
        exit_client(alias, alias, &me,
                    comment && *comment ? (char *)comment : "Session killed");
    }
  }

  /* Clear hs_client so the primary's subsequent exit_one_client pass
   * (in m_kill's exit_client_msg) sees the session as already
   * unanchored and skips its own cleanup branch. */
  session->hs_client = NULL;

  /* Broadcast 'X' so IRCv3-aware peers tear down their session view. */
  bounce_broadcast(session, 'X', NULL);

  bounce_destroy(session);
}

void bounce_kill_session(struct BouncerSession *session, const char *comment)
{
  bounce_end_session(session, BOUNCE_END_KILL, comment);
}

/** See include/bouncer_session.h. */
int bounce_kill_spare_killer(struct Client *killer, struct Client *victim)
{
  struct BouncerSession *s = NULL;
  int device, in_session = 0;

  if (!killer || !victim || !IsUser(killer) || !cli_user(killer))
    return 0;
  device = MyConnect(killer) && IsBouncerAlias(killer);
  if (device && killer != victim) {
    s = bounce_get_session(victim);
    in_session = s && (session_roster_has(s, killer)
                       || cli_alias_primary(killer) == victim);
  }
  if (!bounce_kill_takes_killer(device, killer == victim, in_session,
                                s && s->hs_client == victim))
    return 0;
  /* Off the roster: neither bounce_kill_session() nor exit_one_client()'s
   * KILLED cascade (the two ends a KILL of the primary runs) can exit it.
   * Off every record that lists it, not only @a s: the end walks the
   * record bounce_get_session() picks for the victim, which prefers one
   * with a device of ours on its roster -- with the KILLer gone from @a s,
   * that can be another record naming the same primary.  It leaves the
   * session anyway (its own exit would untrack it). */
  session_roster_leave(s, killer);
  log_write(LS_USER, L_INFO, 0, "Bouncer: %s%s (%s), a device of %s's "
            "session %s, KILLs its primary %s: it leaves the session's "
            "roster and exits after it", cli_yxx(&me), cli_yxx(killer),
            cli_name(killer), s->hs_account, s->hs_sessid, cli_name(victim));
  return 1;
}

/** See include/bouncer_session.h. */
void bounce_device_killed(struct Client *device, const char *comment)
{
  struct Client *primary = cli_alias_primary(device);
  struct BouncerSession *s;
  const char *why = (comment && *comment) ? comment : "Session killed";
  int ours = primary && MyConnect(primary) && IsUser(primary);

  switch (bounce_device_kill_action(ours, ours
                                    && (HasFlag(primary, FLAG_KILLED)
                                        || HasFlag(primary, FLAG_CLOSING)))) {
  case BOUNCE_DEVICE_KILL_ELSEWHERE:
  case BOUNCE_DEVICE_KILL_UNDER_WAY:
    return;
  case BOUNCE_DEVICE_KILL_END_HERE:
    break;
  }
  /* F-CN2: the device leaves every roster first.  The session's end below
   * exits each device on the roster, and the device is still in the
   * numeric table, mid-exit: found there, it would be exited (freed)
   * again under the exit_one_client() frame unwinding it. */
  session_roster_drop_account(device, NULL);
  s = bounce_get_session(primary);
  log_write(LS_USER, L_INFO, 0, "Bouncer: a KILL of %s%s, a device of %s's "
            "session %s, ends the session; its primary %s leaves with a QUIT",
            cli_yxx(cli_user(device)->server), cli_yxx(device),
            cli_account(device), s ? s->hs_sessid : "-", cli_name(primary));
  /* Every other device, everywhere (their BX X), BS X, the record -- so
   * the primary's exit below finds no record naming it. */
  if (s && s->hs_client == primary)
    bounce_kill_session(s, why);
  /* Then the primary, with its QUIT toward every link, as a KILL decided
   * on its own server leaves (do_kill() relays no KILL of a client of
   * ours that a client of ours KILLs).  No FLAG_KILLED: the KILL on the
   * wire named the device, so no server would remove the primary for it
   * -- not the other fork server (its BS X ends the record, never another
   * server's client), not a legacy one.  A held ghost leaves as a user
   * does, with its QUIT, not a ghost's silent BX X. */
  if (IsBouncerHold(primary))
    ClearBouncerHold(primary);
  exit_client(primary, primary, &me, why);
}

/** @a c when it is a held ghost of ours (a socket we may exit), else
 * NULL: a retire exits nothing of another server's (B-2). */
static struct Client *retire_ghost_ours(struct Client *c)
{
  return (c && MyConnect(c) && IsBouncerHold(c)) ? c : NULL;
}

/** See include/bouncer_session.h. */
void bounce_retire_held_session(struct BouncerSession *s, struct Client *ghost,
                                struct Client *link, const char *reason)
{
  const char *why = (reason && *reason) ? reason : "Bouncer session moved";

  if (!ghost && s)
    ghost = s->hs_client;
  /* Only a held ghost of ours leaves here.  A record we hold by a device
   * entry of ours (session_has_local_holder()) can name another server's
   * held ghost in its slot: exit_client() of that remote client here
   * would split the network (B-2).  Its holder ends it; our BS X below
   * ends nothing of its copy (W3 final fix wave, M-1). */
  ghost = retire_ghost_ours(ghost);
  /* The session first: its own copy's devices (none live, or the caller
   * would not retire it), then BS X toward the aware links.  Another
   * copy's device on the roster stays: it follows that copy's primary,
   * which carries on (a KILL would take it; a retire is no KILL).  The
   * ghost leaves after, with BX X toward the aware links and a Q toward
   * the legacy ones (exit_client), so a caller that then accepts an
   * incoming N relays it to a legacy link only after that link heard
   * the Q. */
  if (s)
    bounce_end_session(s, BOUNCE_END_RETIRE, why);
  if (ghost)
    exit_client(link, ghost, &me, why);
}

/** Set a session's user-assigned name. */
void bounce_setname(struct BouncerSession *session, const char *name)
{
  assert(0 != session);
  if (name)
    ircd_strncpy(session->hs_name, name, BOUNCER_NAME_LEN);
  else
    session->hs_name[0] = '\0';
}

/** Snapshot current channel memberships into a session. */
void bounce_snapshot_channels(struct BouncerSession *session,
                              struct Client *cptr)
{
  struct Membership *member;
  int i = 0;

  assert(0 != session);
  assert(0 != cptr);

  for (member = cli_user(cptr)->channel;
       member && i < BOUNCER_MAX_CHANNELS;
       member = member->next_channel) {
    ircd_strncpy(session->hs_channels[i].name,
                 member->channel->chname, CHANNELLEN + 1);
    /* Never a swap's marks: only the live membership and its ask say
     * which link was not told (untold_marks_kept()); a promotion restores
     * these into a device's membership. */
    session->hs_channels[i].modes = member->status & ~CHFL_UNTOLD_MARKS;
    session->hs_channels[i].join_tv_sec = member->join_tv.tv_sec;
    session->hs_channels[i].join_tv_usec = member->join_tv.tv_usec;
    memcpy(session->hs_channels[i].join_msgid, member->join_msgid, 16);
    i++;
  }
  session->hs_chancount = i;
}

/* ---------------------------------------------------------------- */
/* MDBX persistence (FEAT_BOUNCER_PERSIST)                            */
/* ---------------------------------------------------------------- */

/** See include/bouncer_session.h. */
struct Client *bounce_primary_server(struct BouncerSession *session)
{
  struct Client *primary = session ? session->hs_client : NULL;

  if (!primary || !IsUser(primary) || !cli_user(primary))
    return NULL;
  return cli_user(primary)->server;
}

/* is_local_session / bounce_session_is_local retired in Phase 5.  Per
 * redesign C.2 hs_origin is historical-only metadata; behavior gates
 * use session_has_local_holder() instead. */

/** Per redesign C.2: runtime "do we hold this session?" check.
 *
 * A session is held locally when this server has any Client* for it —
 * the primary (live or held ghost), or any alias on the local server. */
int session_has_local_holder(struct BouncerSession *session)
{
  int i;
  const char *me_yxx;

  if (!session)
    return 0;

  /* Primary lives on this server (live or held ghost — both have a
   * local Connection so MyConnect() is true). */
  if (session->hs_client && MyConnect(session->hs_client))
    return 1;

  /* Any persisted alias hosted here. */
  me_yxx = cli_yxx(&me);
  for (i = 0; i < session->hs_alias_count; i++) {
    if (0 == strcmp(session->hs_aliases[i].ba_server, me_yxx))
      return 1;
  }

  return 0;
}

/** Per redesign C.2 + design intent #135 + #254: do we have any
 * locally-held bouncer sessions on this server?
 *
 * Returns non-zero iff at least one session has a local holder
 * (primary or alias).  Used by server_estab to decide whether a
 * legacy peer's burst needs to be gated for convergence — when no
 * held sessions exist, there's no risk of two faces colliding on
 * the legacy peer's wire, and the burst can run normally.
 */
int bounce_have_local_sessions(void)
{
  unsigned int i;
  struct BouncerSession *s;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (s = tokenHash[i]; s; s = s->hs_tnext) {
      if (session_has_local_holder(s))
        return 1;
    }
  }
  return 0;
}

/* ---------------------------------------------------------------- */
/* Session state transition funnel — invariant + dispatch            */
/* ---------------------------------------------------------------- */

/** Verify the session invariant.  Non-fatal: logs drift to LS_USER
 * and returns negative.  Returns 0 if invariant holds.
 *
 * Takes a non-const session because the heap-aliasing check below
 * defensively nulls hs_client on detected mismatch — see the -6 branch. */
int bounce_session_assert_invariant(struct BouncerSession *session,
                                    const char *site)
{
  struct Client *p;
  int i;

  if (!session) {
    log_write(LS_USER, L_WARNING, 0,
              "session_invariant[%s]: NULL session", site ? site : "?");
    return -1;
  }

  p = session->hs_client;

  /* hs_client must be NULL only mid-transition or just-destroyed.  At
   * rest, sessions in ACTIVE / HOLDING should have a Client. */
  if (!p) {
    /* Tolerated — funnel callers may pass through NULL during a
     * two-step transition.  Aliases must still be self-consistent. */
  } else {
    /* If hs_client is set, it must be a User in one of the expected
     * states for the session state. */
    if (!IsUser(p)) {
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s hs_client %s is not a User",
                site ? site : "?", session->hs_sessid,
                cli_name(p) ? cli_name(p) : "?");
      return -2;
    }
    /* The canonical primary must NOT be flagged as alias.  An alias as
     * hs_client means a prior demote/promote left the wrong pointer. */
    if (IsBouncerAlias(p)) {
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s hs_client %s is "
                "IsBouncerAlias (should be primary or held ghost)",
                site ? site : "?", session->hs_sessid, cli_name(p));
      return -3;
    }
    /* The pointed-to Client's account must match the session's account.
     * Mismatch indicates a heap-aliased dangling pointer: the original
     * primary was freed without sweeping hs_client, and the slot got
     * reused for a different account.  This was the observed prod-test
     * failure mode (foreign remote NICK landing in a held-ghost's heap
     * slot after burst-time yield). */
    if (!IsAccount(p)
        || 0 != ircd_strcmp(cli_account(p), session->hs_account)) {
      /* A deauthed-but-live client is NOT a recycled heap slot: the
       * account was cleared under it on purpose (webhook / AC U) while
       * hs_client still points at a perfectly valid Client.  Nulling
       * defensively in that case can leave bounce_hold_expire with a
       * NULL ghost and an immortal accountless client holding a nick.
       * Tag the two cases apart so the field can tell us which occurs.
       * See B-5 in
       * .claude/para/projects/keycloak-webhook-audit-2026-09.md */
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s (account=%s) hs_client "
                "%s has account=%s — %s; nulling defensively",
                site ? site : "?", session->hs_sessid, session->hs_account,
                cli_name(p),
                IsAccount(p) ? cli_account(p) : "<none>",
                IsUser(p) && !IsAccount(p)
                  ? "LIVE-DEAUTHED live client"
                  : "heap-aliased dangling pointer");
      /* Defensive null — can't recover the right primary from here, but
       * we can at least stop pointing at the wrong Client.  Next
       * resume_check will hit the orphan-reclaim branch. */
      session->hs_client = NULL;
      return -6;
    }
    /* HOLDING state implies hs_client is a held ghost (this server). */
    if (session->hs_state == BOUNCE_HOLDING && !IsBouncerHold(p)) {
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s state=HOLDING but "
                "hs_client %s !IsBouncerHold",
                site ? site : "?", session->hs_sessid, cli_name(p));
      return -4;
    }
    /* ACTIVE state implies hs_client is a live (non-held) primary. */
    if (session->hs_state == BOUNCE_ACTIVE && IsBouncerHold(p)) {
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s state=ACTIVE but "
                "hs_client %s IsBouncerHold (still ghost)",
                site ? site : "?", session->hs_sessid, cli_name(p));
      return -5;
    }
  }

  /* Every alias entry must resolve to an IsBouncerAlias Client whose
   * alias_primary points at hs_client (or NULL during transition). */
  for (i = 0; i < session->hs_alias_count; i++) {
    const struct BounceAlias *ba = &session->hs_aliases[i];
    struct Client *a = findNUser(ba->ba_numeric);
    if (!a)
      continue; /* Alias is on a remote/disconnected server; can't validate locally. */
    if (!IsBouncerAlias(a)) {
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s alias %s is not "
                "IsBouncerAlias (it's %s)",
                site ? site : "?", session->hs_sessid, ba->ba_numeric,
                cli_name(a));
      return -6;
    }
    if (p && cli_alias_primary(a) != p) {
      log_write(LS_USER, L_WARNING, 0,
                "session_invariant[%s]: session %s alias %s "
                "alias_primary != hs_client",
                site ? site : "?", session->hs_sessid, ba->ba_numeric);
      return -7;
    }
  }

  return 0;
}

/** State transition funnel.  Phase-7 work-in-progress: the kinds and
 * the invariant assertion are in place; per-kind implementations
 * delegate to the existing entry-point functions while we convert
 * call sites to go through this dispatch.  Eventually the existing
 * entry points become static and only the funnel is the public API. */
int bounce_session_transition(struct BouncerSession *session,
                              enum bounce_transition_kind kind,
                              const struct bounce_transition_params *params)
{
  int rc = -1;

  if (!session || !params)
    return -1;

  bounce_session_assert_invariant(session, "transition.entry");

  switch (kind) {
  case BST_REVIVE:
    /* Caller still uses bounce_revive() directly; will be migrated
     * here in step 2 of the funnel rollout. */
    rc = -2;
    break;
  case BST_ATTACH_LOCAL_ALIAS:
    /* Caller still uses bounce_setup_local_alias(). */
    rc = -2;
    break;
  case BST_DEMOTE_TO_ALIAS:
    if (params->demoted_alias && params->peer_primary) {
      /* legacy_done: a D.2 swap, whose legacy links renumbered the face
       * (BX P) and hold the new primary in its channels.  The demote
       * records the channels it hands over; the finish announces them. */
      struct SLink *taken = NULL;

      if (0 == bounce_demote_live_primary_to_alias(params->demoted_alias,
                                                    params->peer_primary,
                                                    session,
                                                    params->legacy_done
                                                      ? &taken : NULL))
        rc = bounce_finish_live_primary_demote(params->demoted_alias,
                                                params->peer_primary,
                                                session,
                                                params->legacy_done,
                                                taken);
      while (taken) {
        struct SLink *next = taken->next;
        free_link(taken);
        taken = next;
      }
    }
    break;
  case BST_REBIND_TO_REMOTE:
    /* bounce_rebind() handles this today. */
    rc = -2;
    break;
  case BST_PROMOTE_ALIAS:
    rc = bounce_promote_alias(session, 0);
    break;
  case BST_RECEIVE_REMOTE_PRIMARY:
    if (params->new_primary) {
      session->hs_client = params->new_primary;
      session->hs_state = BOUNCE_ACTIVE;
      rc = 0;
    }
    break;
  case BST_DESTROY:
    bounce_broadcast(session, 'X', NULL);
    bounce_destroy(session);
    rc = 0;
    /* session is freed; can't run exit invariant. */
    return rc;
  }

  bounce_session_assert_invariant(session, "transition.exit");
  return rc;
}

/** Is any bouncer-relevant convergence work in flight that should defer
 * a newly-linked peer's burst-emit?
 *
 * Two signals:
 *   1. Any session with hs_restore_pending — restored from MDBX,
 *      awaiting first BX R / attach / yield to settle.
 *   2. Any other peer currently IsBurst — that peer's N's may still
 *      flip our local primary/alias state before we emit to the new
 *      linker.
 *
 * exclude_peer (typically the newly-linking peer being evaluated) is
 * skipped on the IsBurst check so a self-reference doesn't count.
 *
 * Both signals are observed at server_estab gate-set time and at every
 * subsequent convergence-completion event (attach, revive, EB), so the
 * gate releases as soon as the wait is over rather than running the
 * timer fallback.
 */
int bounce_convergence_pending(struct Client *exclude_peer)
{
  int h;
  struct AccountSessions *as;
  struct BouncerSession *s;
  struct DLink *dlp;

  for (h = 0; h < BOUNCE_ACCOUNT_HASHSIZE; h++)
    for (as = accountHash[h]; as; as = as->as_hnext)
      for (s = as->as_sessions; s; s = s->hs_anext)
        if (s->hs_restore_pending) {
          /* Defensive ceiling: an unclaimed restored hold must not
           * gate bursts forever.  Lazily expire it here -- this is
           * the one place every gate decision flows through. */
          if (s->hs_restore_deadline && CurrentTime >= s->hs_restore_deadline) {
            s->hs_restore_pending = 0;
            continue;
          }
          return 1;
        }

  if (cli_serv(&me)) {
    for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
      struct Client *peer = dlp->value.cptr;
      if (!peer || peer == exclude_peer || !IsServer(peer))
        continue;
      if (IsBurst(peer))
        return 1;
    }
  }

  return 0;
}

/** Walk gated peers; release any whose convergence wait is complete.
 *
 * Called event-driven from convergence-completion sites (hs_restore_
 * pending cleared, ClearBurst on a peer).  The 1-second timer remains
 * as a fallback for stalled-convergence cases.
 *
 * For each gated peer, re-check bounce_convergence_pending — if it
 * now returns 0, release it (server_release_burst_gate: the ban bursts
 * again, then server_finish_burst).  Safe iteration via cached `next`;
 * the release doesn't add/remove down-list entries.
 */
void bounce_release_idle_gates(void)
{
  struct DLink *dlp;
  struct DLink *next;

  if (!cli_serv(&me))
    return;

  for (dlp = cli_serv(&me)->down; dlp; dlp = next) {
    struct Client *peer;
    next = dlp->next;
    peer = dlp->value.cptr;
    if (!peer || !IsServer(peer))
      continue;
    if (!IsBurstGated(peer))
      continue;
    if (bounce_convergence_pending(peer))
      continue;

    Debug((DEBUG_INFO,
           "Bouncer: convergence settled, releasing gate on %s "
           "(deadline was %lds away)",
           cli_name(peer),
           (long)(cli_burst_gate_deadline(peer) - CurrentTime)));
    server_release_burst_gate(peer);
  }
}

/** The deferred gate release: bounce_release_idle_gates() at the next
 * timer run, after the line being handled now. */
static struct Timer gate_release_timer;

static void bounce_gate_release_cb(struct Event *ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;
  bounce_release_idle_gates();
}

/** See include/bouncer_session.h. */
void bounce_schedule_gate_release(void)
{
  if (t_active(&gate_release_timer))
    return;
  timer_add(timer_init(&gate_release_timer), bounce_gate_release_cb, NULL,
            TT_RELATIVE, 0);
}

/** Force-release legacy-peer burst gates whose grace deadline has
 * passed.  Called once per second from a periodic timer.
 *
 * Per design intent #135 + #254: legacy peers must see exactly one
 * face per bouncer session.  When two BX-aware servers each restore
 * a held ghost for the same account during a partition, both want to
 * burst their primary as N to a shared legacy peer — that's the
 * cascade-kill scenario.  server_estab gates the legacy-peer burst
 * to give BX R convergence time to settle (loser's primary becomes
 * IsBouncerAlias, which the N-burst filter at server_finish_burst
 * skips, so only the winner's face propagates).  This tick is the
 * fallback timer that releases the gate if BX R never settles
 * (e.g., no BX-aware peer ever links).
 */
void bounce_legacy_burst_gate_tick(void)
{
  struct DLink *dlp;
  struct DLink *next;

  if (!cli_serv(&me))
    return;

  for (dlp = cli_serv(&me)->down; dlp; dlp = next) {
    struct Client *peer;
    next = dlp->next;
    peer = dlp->value.cptr;
    if (!peer || !IsServer(peer))
      continue;
    if (!IsBurstGated(peer))
      continue;
    if (cli_burst_gate_deadline(peer) == 0)
      continue; /* gate set without deadline (shouldn't happen) */
    if (cli_burst_gate_deadline(peer) > CurrentTime)
      continue; /* not yet expired */

    Debug((DEBUG_INFO,
           "Bouncer: burst gate expired for %s — releasing",
           cli_name(peer)));
    server_release_burst_gate(peer);
  }
}

/** Event-callback wrapper for the periodic 1-second tick.  Registered
 * from ircd.c as a TT_PERIODIC timer. */
void bounce_legacy_burst_gate_callback(struct Event *ev)
{
  (void)ev;
  bounce_legacy_burst_gate_tick();
}


/* ---------------------------------------------------------------- */
/* Legacy-face records                                               */
/* ---------------------------------------------------------------- */

const char *bounce_session_legacy_face_for(struct BouncerSession *session,
                                            const char *peer_yxx)
{
  int i;
  if (!session || !peer_yxx || !*peer_yxx)
    return NULL;
  for (i = 0; i < session->hs_legacy_intro_count; i++) {
    if (0 == strcmp(session->hs_legacy_intros[i].bli_peer, peer_yxx))
      return session->hs_legacy_intros[i].bli_face;
  }
  return NULL;
}

const char *bounce_account_legacy_face_for(const char *account,
                                            const char *peer_yxx)
{
  struct AccountSessions *as;
  struct BouncerSession  *s;
  const char             *face;

  if (!account || !*account || !peer_yxx || !*peer_yxx)
    return NULL;
  as = bounce_find_by_account(account);
  if (!as)
    return NULL;
  for (s = as->as_sessions; s; s = s->hs_anext) {
    face = bounce_session_legacy_face_for(s, peer_yxx);
    if (face)
      return face;
  }
  return NULL;
}

void bounce_session_record_legacy_intro(struct BouncerSession *session,
                                         const char *peer_yxx,
                                         const char *face_yxx)
{
  int i;
  if (!session || !peer_yxx || !*peer_yxx || !face_yxx || !*face_yxx)
    return;
  for (i = 0; i < session->hs_legacy_intro_count; i++) {
    if (0 == strcmp(session->hs_legacy_intros[i].bli_peer, peer_yxx))
      return;  /* already recorded */
  }
  if (session->hs_legacy_intro_count >= BOUNCER_LEGACY_INTRO_MAX)
    return;
  ircd_strncpy(session->hs_legacy_intros[session->hs_legacy_intro_count].bli_peer,
               peer_yxx, NICKLEN + 1);
  ircd_strncpy(session->hs_legacy_intros[session->hs_legacy_intro_count].bli_face,
               face_yxx, 6);    /* bli_face is char[6]; full 5-char YYXXX + NUL */
  session->hs_legacy_intro_count++;
}

void bounce_session_clear_legacy_face(struct BouncerSession *session,
                                       const char *face_yxx)
{
  int i, j;
  if (!session || !face_yxx || !*face_yxx)
    return;
  for (i = 0; i < session->hs_legacy_intro_count; ) {
    if (0 == strcmp(session->hs_legacy_intros[i].bli_face, face_yxx)) {
      for (j = i; j < session->hs_legacy_intro_count - 1; j++)
        session->hs_legacy_intros[j] = session->hs_legacy_intros[j + 1];
      session->hs_legacy_intro_count--;
    } else {
      i++;
    }
  }
}

void bounce_clear_legacy_faces_for_peer(const char *peer_yxx)
{
  int i, j, k;
  struct BouncerSession *s;
  if (!peer_yxx || !*peer_yxx)
    return;
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (s = tokenHash[i]; s; s = s->hs_tnext) {
      for (j = 0; j < s->hs_legacy_intro_count; ) {
        if (0 == strcmp(s->hs_legacy_intros[j].bli_peer, peer_yxx)) {
          for (k = j; k < s->hs_legacy_intro_count - 1; k++)
            s->hs_legacy_intros[k] = s->hs_legacy_intros[k + 1];
          s->hs_legacy_intro_count--;
        } else {
          j++;
        }
      }
    }
  }
}

/* ---------------------------------------------------------------- */
/* Session ids BS C left unmirrored                                   */
/* ---------------------------------------------------------------- */

/** Another server's session that BS C saw and did not mirror here: kept
 * apart from ours (ours is held with a live connection), or a holding
 * one that loses to our live one and is about to end on its server.
 * Memory only.  BX C's account fallback never files an alias of such a
 * session into ours (bounce_alias_filing): it is not one of ours.  A
 * rename of ours into it (BS C at a later link burst, or a held ghost of
 * ours yielding to its primary at N time) clears the mark; a session made
 * fresh after one of the two ends does not (registered). */
struct BounceUnmirrored {
  struct BounceUnmirrored *bu_next;
  char bu_account[ACCOUNTLEN + 1];
  char bu_sessid[BOUNCER_SESSID_LEN];
  char bu_origin[3];             /**< YY of the server that announced it */
};
static struct BounceUnmirrored *unmirrored_list;

static struct BounceUnmirrored **unmirrored_find(const char *account,
                                                 const char *sessid)
{
  struct BounceUnmirrored **pp;

  if (!account || !sessid)
    return NULL;
  for (pp = &unmirrored_list; *pp; pp = &(*pp)->bu_next)
    if (0 == strcmp((*pp)->bu_sessid, sessid)
        && 0 == ircd_strcmp((*pp)->bu_account, account))
      return pp;
  return NULL;
}

/** Record that BS C left @a sessid of @a account (announced by @a origin)
 * unmirrored here. */
static void unmirrored_mark(const char *account, const char *sessid,
                            struct Client *origin)
{
  struct BounceUnmirrored *bu;

  if (!account || !sessid || !*sessid || unmirrored_find(account, sessid))
    return;
  bu = (struct BounceUnmirrored *)MyCalloc(1, sizeof(*bu));
  ircd_strncpy(bu->bu_account, account, sizeof(bu->bu_account));
  ircd_strncpy(bu->bu_sessid, sessid, sizeof(bu->bu_sessid));
  ircd_strncpy(bu->bu_origin, origin ? cli_yxx(origin) : "",
               sizeof(bu->bu_origin));
  bu->bu_next = unmirrored_list;
  unmirrored_list = bu;
}

/** Forget the mark for @a sessid of @a account: the session ended (BS X),
 * or it is now mirrored or ours. */
static void unmirrored_clear(const char *account, const char *sessid)
{
  struct BounceUnmirrored **pp = unmirrored_find(account, sessid);

  if (pp) {
    struct BounceUnmirrored *bu = *pp;
    *pp = bu->bu_next;
    MyFree(bu);
  }
}

static int unmirrored_marked(const char *account, const char *sessid)
{
  return unmirrored_find(account, sessid) != NULL;
}

/** See include/bouncer_session.h. */
void bounce_unmirrored_clear_for_server(struct Client *victim)
{
  struct BounceUnmirrored **pp = &unmirrored_list;

  while (*pp) {
    struct BounceUnmirrored *bu = *pp;
    struct Client *s = bu->bu_origin[0] ? FindNServer(bu->bu_origin) : NULL;
    int gone = (s == NULL);

    /* The announcing server is the departing one, or behind it. */
    for (; s && !gone && IsServer(s); s = cli_serv(s)->up)
      if (s == victim)
        gone = 1;
    if (gone) {
      *pp = bu->bu_next;
      MyFree(bu);
    } else {
      pp = &bu->bu_next;
    }
  }
}

/** Where the session recorded `old_face` toward `peer_yxx`, record
 * `new_face` in its place; no-op otherwise.
 * bounce_session_record_legacy_intro keeps an existing entry (the burst
 * records only a first introduction); a BX P swap changes the face the
 * peer holds, so the entry must change with it.  A missing entry stays
 * missing (it already means "the peer may hold any face"), and an entry
 * naming another face is not this swap's. */
static void bounce_session_swap_legacy_face(struct BouncerSession *session,
                                            const char *peer_yxx,
                                            const char *old_face,
                                            const char *new_face)
{
  int i;
  if (!session || !peer_yxx || !*peer_yxx || !old_face || !*old_face
      || !new_face || !*new_face)
    return;
  for (i = 0; i < session->hs_legacy_intro_count; i++) {
    if (0 == strcmp(session->hs_legacy_intros[i].bli_peer, peer_yxx)
        && 0 == strcmp(session->hs_legacy_intros[i].bli_face, old_face)) {
      ircd_strncpy(session->hs_legacy_intros[i].bli_face, new_face,
                   sizeof(session->hs_legacy_intros[i].bli_face));
      return;
    }
  }
}

/** See include/bouncer_session.h. */
void bounce_legacy_face_change(struct Client *face, struct BouncerSession *sess,
                               struct Client *except_link,
                               const char *new_numeric, const char *reason)
{
  struct DLink *dlp;
  char face_full[6];

  if (!face || !IsUser(face) || !cli_user(face) || !cli_user(face)->server
      || !cli_serv(&me))
    return;
  if (new_numeric && strlen(new_numeric) != 5)
    return;
  ircd_snprintf(0, face_full, sizeof(face_full), "%s%s",
                cli_yxx(cli_user(face)->server), cli_yxx(face));
  if (new_numeric && 0 == strcmp(new_numeric, face_full))
    return;                     /* nothing changes for any link */

  /* One line per link, never a serv_butone sender: those rewrite an
   * alias source to its primary for a legacy next hop, and a caller may
   * already have made the face an alias (finish-demote), so the Q would
   * leave the link as a QUIT of the surviving user.  sendcmdto_one adds
   * no tag region toward a legacy link, but its untagged branch clears
   * the S2S overrides (cptr, msgid, sessid, time): a caller that needs
   * one for a later send must arm it after this call.
   *
   * Every legacy link that may know the face is told, whatever the
   * session's burst records say: a face also reaches a link by the
   * plain N relay, which records nothing, and a record can be stale.  A
   * stock server drops a Q from a numeric it does not know and leaves a
   * BX P for an unknown old numeric alone, so telling a link that never
   * knew the face costs nothing. */
  for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
    struct Client *peer = dlp->value.cptr;

    if (!peer || !IsServer(peer) || peer == except_link)
      continue;
    if (!bounce_legacy_link_knows(IsIRCv3Aware(peer), IsBurstGated(peer),
                                  !MyConnect(face) && cli_from(face) == peer))
      continue;

    if (new_numeric) {
      /* The link renumbers its user in place (the stock BX P handler's
       * numeric swap); a record of the old face for it now names the
       * new numeric. */
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, peer, "P %s %s %s %s",
                    face_full, new_numeric,
                    (sess && sess->hs_sessid[0]) ? sess->hs_sessid : "*",
                    cli_name(face));
      bounce_session_swap_legacy_face(sess, cli_yxx(peer), face_full,
                                      new_numeric);
      Debug((DEBUG_INFO, "Bouncer: legacy face %s swapped to %s toward %s "
             "(BX P)", face_full, new_numeric, cli_name(peer)));
    } else {
      sendcmdto_one(face, CMD_QUIT, peer, ":%s",
                    (reason && *reason) ? reason : "Bouncer session moved");
      Debug((DEBUG_INFO, "Bouncer: legacy face %s retracted toward %s (%s)",
             face_full, cli_name(peer),
             (reason && *reason) ? reason : "Bouncer session moved"));
    }
  }

  /* No link holds the old face any more: drop every record of it, in
   * this session and in any other of the account (a record names the
   * session the burst found at the time).  A swap's replaced entries
   * carry new_numeric and stay. */
  if (sess)
    bounce_session_clear_legacy_face(sess, face_full);
  if (IsAccount(face)) {
    struct AccountSessions *as = bounce_find_by_account(cli_account(face));
    struct BouncerSession *s;
    for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
      if (s != sess)
        bounce_session_clear_legacy_face(s, face_full);
  }
}

/* ---------------------------------------------------------------- */
/* The same-link successor: a server that hosts neither client       */
/* ---------------------------------------------------------------- */

/* An N can name the nick of a client this server already has when both
 * are behind one link and both are of one bouncer session: a server on
 * that link hosts the one we have, met the other first and merged the
 * two itself (a swap of two live primaries, or a held ghost's yield),
 * and relayed the N without ending either.  This server decides nothing
 * about them.  It installs the N beside the client it has (the pair,
 * noted on the session's record) and follows the line the merging server
 * sends behind the N:
 *  - BX C <new> <old> (a swap): <new> takes <old>'s channels here, as it
 *    took them there, before <old> becomes its device;
 *  - BX X <old>: a held ghost that yielded leaves silently, as there;
 *    a live client whose demote could not finish there hands its
 *    channels to <new> first, as there;
 * either way <new> is installed as the record's primary (the session
 * live, held where <new> is, showing the away <old> showed), our own
 * devices of the session follow it, and the legacy links, renumbered to
 * <new> at the N, are told nothing more.  Until then the session's
 * figures stated under <new> (BX U cc=, ta=) are this record's, and a
 * KICK that names <new> for a channel only <old> is in here is about
 * <old>'s membership -- the merging server's Net Rider KICK, or one from
 * a legacy link (ms_kick(), bounce_successor_predecessor()).
 * The classic rules ended both clients here -- by KILL, which ended the
 * session on every server. */

/** The record under @a sessid, of @a existing's account, that names
 * @a existing as its primary; NULL if none. */
static struct BouncerSession *successor_record_naming(struct Client *existing,
                                                      const char *sessid)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!existing || !cli_user(existing) || !IsAccount(existing)
      || !sessid || !*sessid)
    return NULL;
  as = bounce_find_by_account(cli_account(existing));
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s->hs_client == existing && 0 == strcmp(s->hs_sessid, sessid))
      return s;
  return NULL;
}

/** See include/bouncer_session.h. */
int bounce_successor_meets(struct Client *cptr, struct Client *sptr,
                           struct Client *acptr,
                           const struct bounce_nick_side *theirs,
                           const char *incoming_acct,
                           const char *incoming_kc_id)
{
  struct bounce_successor_facts f;
  struct BouncerSession *record;

  if (!cptr || !sptr || !acptr || !theirs)
    return 0;
  memset(&f, 0, sizeof f);
  f.from_server = IsServer(sptr) ? 1 : 0;
  f.aware = IsIRCv3Aware(sptr) ? 1 : 0;
  f.sessid_current = theirs->sessid && theirs->sessid[0];
  f.existing_remote_user = !MyConnect(acptr) && IsUser(acptr)
                           && cli_user(acptr) && !IsBouncerAlias(acptr)
                           && IsAccount(acptr);
  /* Nothing below can be read without both. */
  if (!f.existing_remote_user || !f.sessid_current)
    return 0;
  f.same_account = incoming_acct
                   && 0 == ircd_strcmp(incoming_acct, cli_account(acptr));
  f.same_link = cli_from(acptr) == cptr;
  f.same_sessid = 0 == strcmp(theirs->sessid, cli_session_id(acptr));
  record = successor_record_naming(acptr, theirs->sessid);
  f.record_names_existing = record != NULL;
  f.kc_conflict =
    bounce_side_kc_conflict(record ? bounce_session_kc_id(record) : NULL,
                            cli_user(acptr)->kc_id, incoming_kc_id);
  f.incoming_live_primary = theirs->state_known && !theirs->held
                            && !theirs->non_member;
  f.incoming_unknown = !theirs->state_known;
  f.same_lastnick = theirs->lastnick == cli_lastnick(acptr);
  return bounce_same_link_successor(&f);
}

/** Did our burst to this establishment of @a link introduce @a c, a
 * user of another server (bounce_set_burst_n_hint())? */
static int burst_introduced(struct Client *c, struct Client *link)
{
  return c && link && IsUser(c) && cli_user(c) && !MyConnect(c)
         && cli_serv(link) && cli_user(c)->burst_intro_serial
         && cli_user(c)->burst_intro_serial == cli_serv(link)->link_serial;
}

/** Does every fork server at or behind @a s ('F', the BX F handshake)
 * announce the relay rules ('K')?  A server relays only the flag letters
 * it knows itself, so a fork server on the rules before these hides the
 * 'K' of every server behind it: those count as not following, which is
 * the safe answer.  A stock server passes on neither letter: a fork
 * server behind one is not seen as such, and is not asked. */
static int relay_rules_at_and_behind(struct Client *s)
{
  struct DLink *dl;

  if (!s || !cli_serv(s))
    return 1;
  if (IsBxfAware(s) && !IsRelayRules(s))
    return 0;
  for (dl = cli_serv(s)->down; dl; dl = dl->next)
    if (!relay_rules_at_and_behind(dl->value.cptr))
      return 0;
  return 1;
}

/** Does every fork server we know of ('F') follow the relay rules ('K')?
 * The tree as it is now: a server whose SERVER line has not been read
 * yet is not in it.  A legacy server announces neither letter: a
 * yielding server sends it no N of the kept client, only the
 * renumbering. */
static int relay_rules_everywhere(void)
{
  struct DLink *dl;

  for (dl = cli_serv(&me)->down; dl; dl = dl->next)
    if (!relay_rules_at_and_behind(dl->value.cptr))
      return 0;
  return 1;
}

/** See include/bouncer_session.h. */
void bounce_relay_incoming_side(struct Client *cptr, struct Client *sptr,
                                struct bounce_nick_side *theirs)
{
  struct DLink *dl;

  if (!cptr || !sptr || !theirs || sptr == cptr || !IsServer(sptr)
      || !IsServer(cptr))
    return;
  /* The server between declined our own N, if both ends of this link
   * announce the yield rule. */
  theirs->relayed_yield = IsRelayYieldLink(cptr) ? 1 : 0;
  /* Every fork server at or behind our other links meets the kept client
   * by the N we relay if we yield: one on older rules answers it with a
   * KILL (call 4).  The N's own side is the server between's to judge
   * (bounce_relay_meets()). */
  theirs->relayed_unfollowed = 0;
  for (dl = cli_serv(&me)->down; dl; dl = dl->next)
    if (dl->value.cptr != cptr && !relay_rules_at_and_behind(dl->value.cptr)) {
      theirs->relayed_unfollowed = 1;
      break;
    }
}

/** See include/bouncer_session.h. */
int bounce_relay_meets(struct Client *cptr, struct Client *sptr,
                       struct Client *acptr,
                       const struct bounce_nick_side *theirs,
                       const char *incoming_acct,
                       const char *incoming_kc_id)
{
  struct bounce_relay_facts f;
  struct bounce_nick_side existing;
  struct BouncerSession *record;
  char full[6];

  if (!cptr || !sptr || !acptr || !theirs)
    return 0;
  memset(&f, 0, sizeof f);
  f.from_server = IsServer(sptr) ? 1 : 0;
  f.aware = IsIRCv3Aware(sptr) ? 1 : 0;
  f.sessid_current = theirs->sessid && theirs->sessid[0];
  f.existing_remote_user = !MyConnect(acptr) && IsUser(acptr)
                           && cli_user(acptr) && !IsBouncerAlias(acptr)
                           && IsAccount(acptr) && cli_user(acptr)->server;
  /* Nothing below can be read without both. */
  if (!f.existing_remote_user || !f.sessid_current)
    return 0;
  f.same_account = incoming_acct
                   && 0 == ircd_strcmp(incoming_acct, cli_account(acptr));
  f.other_link = cli_from(acptr) != cptr;
  /* The incoming client's own server said so itself: the one that read
   * our burst. */
  f.adjacent = sptr == cptr;
  f.same_sessid = 0 == strcmp(theirs->sessid, cli_session_id(acptr));
  record = successor_record_naming(acptr, theirs->sessid);
  f.record_names_existing = record != NULL;
  f.kc_conflict =
    bounce_side_kc_conflict(record ? bounce_session_kc_id(record) : NULL,
                            cli_user(acptr)->kc_id, incoming_kc_id);
  /* That server meets the client we have by our burst's N, and this N
   * is of its own burst. */
  f.introduced = burst_introduced(acptr, cptr);
  f.in_burst = IsBurst(cptr) ? 1 : 0;
  /* No fork server we know of answers a relayed N of the kept client
   * with the classic rules. */
  f.all_follow = relay_rules_everywhere();
  /* Both ends of the N's link announce the yield rule: its server yields
   * whatever the order, and asks before it says what follows (ship 2b). */
  f.yield_link = IsRelayYieldLink(cptr) ? 1 : 0;
  /* The client we have, from our record of its session as it is now: a
   * held ghost, or a live primary.  Its server's own lines keep the
   * record up; the incoming client's server reads nothing of it (our
   * burst states no hold mark for another server's client). */
  memset(&existing, 0, sizeof existing);
  bounce_nick_side_from_stamp(&existing, NULL,
    bounce_record_hold_mark(record != NULL,
                           record && record->hs_state == BOUNCE_HOLDING,
                           record ? session_own_alias_count(record) : 0));
  ircd_snprintf(0, full, sizeof(full), "%s%s",
                cli_yxx(cli_user(acptr)->server), cli_yxx(acptr));
  existing.lastnick = cli_lastnick(acptr);
  existing.sessid = cli_session_id(acptr);
  existing.numeric = full;
  return bounce_relay_keeps(&f, &existing, theirs);
}

/** See include/bouncer_session.h. */
void bounce_relay_declined(struct Client *kept, struct Client *link,
                           const char *declined)
{
  struct User *u;

  if (!kept || !link || !declined || !IsUser(kept) || MyConnect(kept)
      || !(u = cli_user(kept)))
    return;
  if (!IsServer(link) || !MyConnect(link) || !cli_serv(link))
    return;
  /* A user numeric of the link's own server: the N came from the
   * incoming client's server itself (bounce_relay_keeps()), and the
   * KILL that may follow goes over this link, to that server. */
  if (strlen(declined) != 5 || FindNServer(declined) != link)
    return;
  ircd_strncpy(u->relay_declined, declined, sizeof(u->relay_declined));
  u->relay_declined_serial = cli_serv(link)->link_serial;
  u->relay_declined_answered = 0;
}

/** The BX C that makes @a alias_numeric a device of @a primary answers a
 * decline noted for it (bounce_relay_declined()): the declined client
 * is known here from now on, and is not ended when @a primary leaves.
 * The note stays: the lines for the copy's other devices follow this
 * one (bounce_relay_kept_left()). */
static void relay_declined_settled(struct Client *primary,
                                   const char *alias_numeric)
{
  struct User *u = primary && IsUser(primary) ? cli_user(primary) : NULL;

  if (!u || !u->relay_declined[0] || !alias_numeric
      || 0 != strcmp(u->relay_declined, alias_numeric))
    return;
  u->relay_declined_answered = 1;
}

/** A client that kept its nick here against an N a direct link sent, and
 * left before that link's server had answered our burst (struct Server
 * relay_left; bounce_relay_kept_left()).  One entry when it leaves, and
 * one more for each device ended in its name since
 * (relay_left_announced()). */
struct RelayLeft {
  struct RelayLeft *next;
  char kept[6];     /**< the client that left, by its full numeric */
  char ended[6];    /**< a client ended toward the link for it; "" none */
};

/** Remember on @a link that @a kept left, and @a ended ("" or NULL:
 * nobody) was ended toward it then. */
static void relay_left_note(struct Client *link, const char *kept,
                            const char *ended)
{
  struct RelayLeft *n = (struct RelayLeft *)MyCalloc(1, sizeof(*n));

  ircd_strncpy(n->kept, kept, sizeof(n->kept));
  ircd_strncpy(n->ended, ended ? ended : "", sizeof(n->ended));
  n->next = cli_serv(link)->relay_left;
  cli_serv(link)->relay_left = n;
}

/** Is @a kept remembered on @a link as a kept client that left; with
 * @a ended, was that client ended toward it in @a kept's name? */
static int relay_left_has(struct Client *link, const char *kept,
                          const char *ended)
{
  const struct RelayLeft *n;

  for (n = cli_serv(link)->relay_left; n; n = n->next)
    if (0 == strcmp(n->kept, kept)
        && (!ended || 0 == strcmp(n->ended, ended)))
      return 1;
  return 0;
}

/** @a link has answered our burst, or is gone: nothing is remembered for
 * it any more. */
static void relay_left_forget(struct Client *link)
{
  struct RelayLeft *n, *next;

  if (!link || !cli_serv(link))
    return;
  for (n = cli_serv(link)->relay_left; n; n = next) {
    next = n->next;
    MyFree(n);
  }
  cli_serv(link)->relay_left = NULL;
}

/** A BX C read over @a cptr names @a primary_numeric, which we do not
 * have, as the primary of @a alias_numeric (both well-formed user
 * numerics).  When that primary is a client we kept against an N
 * @a cptr sent and that left before @a cptr answered, the line is one
 * of the declined copy's answers to our burst: its device is ended
 * toward its server and the line stops here
 * (bounce_left_announce_action()).  One KILL over @a cptr, once for a
 * device; nothing else is sent, and no client of ours is touched.  Not
 * when the session the line names (@a account, @a sessid) has its
 * primary behind @a cptr by now: the KILL would end that session.
 * @return non-zero when the line stops here. */
static int relay_left_announced(struct Client *cptr,
                                const char *primary_numeric,
                                const char *alias_numeric,
                                const char *account, const char *sessid)
{
  struct bounce_left_announce_facts f;
  struct BouncerSession *session;
  struct Client *server;
  char yy[3];

  if (!cptr || !IsServer(cptr) || !MyConnect(cptr) || !cli_serv(cptr)
      || !cli_serv(cptr)->relay_left)
    return 0;
  memset(&f, 0, sizeof f);
  f.kept_left = relay_left_has(cptr, primary_numeric, NULL);
  f.ended_before = relay_left_has(cptr, primary_numeric, alias_numeric);
  f.device_known = findNUser(alias_numeric) != NULL;
  yy[0] = alias_numeric[0];
  yy[1] = alias_numeric[1];
  yy[2] = '\0';
  server = FindNServer(yy);
  f.device_behind = server && IsServer(server) && cli_from(server) == cptr;
  /* The session went to that side meanwhile (the declined client was
   * filed in time and took the kept one's place, or a client behind it
   * did): the device's KILL would end it at its primary's server. */
  session = bounce_find_by_token_sessid(account, sessid);
  f.session_behind = session && session->hs_client
                     && cli_from(session->hs_client) == cptr;
  switch (bounce_left_announce_action(&f)) {
  case BOUNCE_LEFT_PASS:
    return 0;
  case BOUNCE_LEFT_STOP:
    return 1;
  case BOUNCE_LEFT_END:
    break;
  }
  sendto_opmask_butone(0, SNO_OLDSNO,
                       "Bouncer same-nick: %s is announced as a device of "
                       "%s, which left before %C answered our N for it; "
                       "it is ended there",
                       alias_numeric, primary_numeric, cptr);
  log_write(LS_USER, L_INFO, 0,
            "Bouncer same-nick: %s is announced as a device of %s, which "
            "left before %s answered our N for it; it is ended there",
            alias_numeric, primary_numeric, cli_name(cptr));
  relay_left_note(cptr, primary_numeric, alias_numeric);
  sendcmdto_one(&me, CMD_KILL, cptr, "%s :%s (%s)", alias_numeric,
                cli_name(&me), BOUNCE_DECLINED_END_REASON);
  return 1;
}

/** See include/bouncer_session.h. */
int bounce_relay_kept_left(struct Client *kept)
{
  struct bounce_declined_facts f;
  struct Client *link;
  struct User *u;
  char declined[6];
  char full[6];
  unsigned long serial;
  int answered;
  int ends;

  if (!kept || !IsUser(kept) || !(u = cli_user(kept))
      || !u->relay_declined[0])
    return 0;
  ircd_strncpy(declined, u->relay_declined, sizeof(declined));
  serial = u->relay_declined_serial;
  answered = u->relay_declined_answered;
  u->relay_declined[0] = '\0';
  u->relay_declined_serial = 0;
  u->relay_declined_answered = 0;

  /* The declined client's server, by its numeric: never a pointer kept
   * across the link's life. */
  link = FindNServer(declined);
  memset(&f, 0, sizeof f);
  f.noted = 1;
  /* A link whose socket is dead takes no line: its server is about to
   * leave with every client it has. */
  f.same_link = link && IsServer(link) && MyConnect(link) && !IsDead(link)
                && cli_serv(link)
                && cli_serv(link)->link_serial == serial;
  /* Its BX C for the declined client, if it sends one, comes before its
   * PONG to the PING we send behind our burst
   * (bounce_away_restate_to()): the BX C answers our N, the PONG a line
   * behind the whole burst, and until that PONG is read the link's merge
   * window is open (bounce_away_barrier_pong()).  Not its END_OF_BURST_ACK:
   * a server sends one right behind its own END_OF_BURST
   * (server_finish_burst()), before it has read a line of ours. */
  f.unanswered = f.same_link && cli_serv(link)->away_merge;
  /* Answered: its server's BX C made it a device here.  Should that
   * device have left again since, its numeric may be another client's. */
  f.declined_known = answered || findNUser(declined) != NULL;
  ends = bounce_declined_ends(&f);
  /* The lines for the declined copy's other devices follow the declined
   * client's own, and name this client: until the link's PONG each of
   * them is answered as it is read (relay_left_announced()). */
  if (bounce_declined_watches(&f) && u->server) {
    ircd_snprintf(0, full, sizeof(full), "%s%s", cli_yxx(u->server),
                  cli_yxx(kept));
    relay_left_note(link, full, ends ? declined : NULL);
  }
  if (!ends)
    return 0;

  sendto_opmask_butone(0, SNO_OLDSNO,
                       "Bouncer same-nick: %s left before %C answered our N "
                       "for it; %s, declined for it, is ended there",
                       cli_name(kept), link, declined);
  log_write(LS_USER, L_INFO, 0,
            "Bouncer same-nick: %s (account %s, session %s) left before %s "
            "answered our N for it; %s, declined for it, is ended there",
            cli_name(kept), cli_account(kept), cli_session_id(kept),
            cli_name(link), declined);
  /* As the classic rules end an incoming client: by its numeric, to the
   * link it came over.  We have no client under it. */
  sendcmdto_one(&me, CMD_KILL, link, "%s :%s (%s)", declined, cli_name(&me),
                BOUNCE_DECLINED_END_REASON);
  return 1;
}

/** See include/bouncer_session.h. */
void bounce_successor_installed(struct Client *cptr, struct Client *old,
                                struct Client *new_primary)
{
  struct BouncerSession *record;
  char new_full[6];

  if (!cptr || !old || !new_primary || old == new_primary
      || !cli_user(new_primary) || !cli_user(new_primary)->server)
    return;
  record = successor_record_naming(old, cli_session_id(old));
  if (!record)
    return;
  record->hs_succ_old = old;
  record->hs_succ_new = new_primary;
  /* While `old` is still the face the legacy links know: they were not
   * sent the N (two users under one nick is a collision to them), and
   * renumber that face in place. */
  ircd_snprintf(0, new_full, sizeof(new_full), "%s%s",
                cli_yxx(cli_user(new_primary)->server), cli_yxx(new_primary));
  bounce_legacy_face_change(old, record, cptr, new_full, NULL);
}

/** See include/bouncer_session.h. */
struct Client *bounce_successor_predecessor(struct Client *who)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!who || !IsUser(who) || !cli_user(who) || !IsAccount(who))
    return NULL;
  as = bounce_find_by_account(cli_account(who));
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s->hs_succ_new == who && s->hs_succ_old)
      return s->hs_succ_old;
  return NULL;
}

/** Is @a who the client @a s's figures are stated under: its primary,
 * or the successor noted beside its primary -- the merging server states
 * the session's count and attached time under the successor right behind
 * its N, before the line that moves the primary here. */
static int session_figures_named_by(const struct BouncerSession *s,
                                    const struct Client *who)
{
  return who && (s->hs_client == who
                 || (s->hs_succ_new == who && s->hs_succ_old));
}

/** The record that notes @a old as the client a successor stands beside
 * -- @a new_primary, or any when that is NULL; NULL if none. */
static struct BouncerSession *successor_pair(struct Client *old,
                                             struct Client *new_primary)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!old || !cli_user(old) || !IsAccount(old))
    return NULL;
  as = bounce_find_by_account(cli_account(old));
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s->hs_succ_old == old && s->hs_succ_new
        && (!new_primary || s->hs_succ_new == new_primary))
      return s;
  return NULL;
}

/** The successor takes the channels the client it stands beside holds
 * here, as the merging server's swap gave them to it there
 * (bounce_session_transition(), BOUNCE_SWAP_TAKE): every membership
 * @a old holds as a user -- not as a device, not as a zombie -- in a
 * channel @a new_primary is not in, with its op, halfop and voice, its
 * op level, a JOIN nobody was shown yet (+D) and the JOIN's own msgid
 * and time.  Nobody is told: the nick never left.  A channel the merging
 * server kept the successor out of (Net Rider) is not among them: its
 * KICK came first and took @a old out of it here (ms_kick()).  @a old's
 * own memberships are left for the conversion that follows, which makes
 * them a device's (bxc_apply_channel_list()).
 * @return The memberships taken. */
static int successor_take_channels(struct Client *old,
                                   struct Client *new_primary)
{
  struct Membership *m;
  int taken = 0;

  if (!old || !new_primary || !cli_user(old))
    return 0;
  for (m = cli_user(old)->channel; m; m = m->next_channel) {
    struct Channel *chptr = m->channel;
    struct Membership *nm;

    if (IsMemberAlias(m) || IsZombie(m) || IsLocalChannel(chptr->chname)
        || find_member_link(chptr, new_primary))
      continue;
    add_user_to_channel(chptr, new_primary,
                        m->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE
                                     | CHFL_DELAYED),
                        OpLevel(m));
    nm = find_member_link(chptr, new_primary);
    if (nm) {
      memcpy(nm->join_msgid, m->join_msgid, sizeof(nm->join_msgid));
      nm->join_tv = m->join_tv;
    }
    taken++;
  }
  return taken;
}

/** The line that settles the pair noted on @a record has come: the
 * record's primary is the successor, installed as every primary of
 * another server is installed on a copy (the BX P receiver's install,
 * the merging server's own yield): the session is live -- the client the
 * successor stood beside may have been a held ghost -- and held where
 * the successor is, under the numeric it has there; the successor shows
 * the away the other showed, as the legacy links, which renumbered that
 * face in place at the N, keep it.  Then our own devices of the session
 * follow it and are announced under it (BX C), as the merging server's
 * own were -- no other server speaks for ours.  Before the client they
 * followed is converted or removed.  The pair is over. */
static void successor_settle(struct BouncerSession *record)
{
  struct Client *old = record->hs_succ_old;
  struct Client *new_primary = record->hs_succ_new;

  record->hs_succ_old = record->hs_succ_new = NULL;
  if (record->hs_client == old
      && bounce_hs_client_assign_checked(record, new_primary, "successor")) {
    face_keeps_shown_away(record, old, new_primary);
    if (t_active(&record->hs_hold_timer))
      timer_del(&record->hs_hold_timer);
    record->hs_state = BOUNCE_ACTIVE;
    record->hs_disconnect_time = 0;
    ircd_strncpy(record->hs_origin, cli_yxx(cli_user(new_primary)->server),
                 sizeof(record->hs_origin));
    ircd_strncpy(record->hs_ghost_numeric, cli_yxx(new_primary),
                 sizeof(record->hs_ghost_numeric));
    bounce_peer_holding_clear(record, cli_user(new_primary)->server);
  }
  bounce_repoint_aliases(old, new_primary, record, BOUNCE_REPOINT_ANNOUNCE);
}

/* ---------------------------------------------------------------- */
/* Orphan sweep: an alias of ours left without a primary             */
/* ---------------------------------------------------------------- */

/** The orphan sweep's timer (bounce_orphan_alias_sweep()).  An alias of
 * ours that lost its primary with no session end reaching it gets at
 * least ORPHAN_GRACE seconds -- the time for a session end or a promote
 * already on its way (a BS X, a BX P) to reach it -- and the sweep waits
 * for the latest orphan's grace, but never more than ORPHAN_WAIT_MAX
 * seconds past the first one.  Timers have one-second granularity: a
 * grace of 2 is at least one full second. */
static struct Timer orphan_sweep_timer;
static time_t orphan_first;   /**< when the oldest unswept orphan was made */
static time_t orphan_due;     /**< the latest orphan's grace ends */
static unsigned int orphan_sweeps;  /**< sweeps run (bounce_orphan_sweep_count()) */
#define ORPHAN_GRACE     BOUNCE_ORPHAN_GRACE
#define ORPHAN_WAIT_MAX  BOUNCE_ORPHAN_WAIT_MAX

/** The record of @a alias's session: the one that lists it, else the one
 * of its session id; NULL when none. */
static struct BouncerSession *orphan_record(struct Client *alias)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  if (!IsAccount(alias) || !cli_user(alias))
    return NULL;
  as = bounce_find_by_account(cli_account(alias));
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (session_roster_has(s, alias))
      return s;
  if (cli_session_id(alias)[0])
    return bounce_find_by_token_sessid(cli_account(alias),
                                       cli_session_id(alias));
  return NULL;
}

/** A primary @a s's devices can follow: a user, not an alias, not being
 * killed or torn down.  A held ghost counts: its session holds, and a
 * live device of it is the one its holder promotes. */
static int session_primary_followable(struct BouncerSession *s)
{
  struct Client *p = s ? s->hs_client : NULL;

  return p && IsUser(p) && cli_user(p) && cli_user(p)->server
         && !IsBouncerAlias(p) && !HasFlag(p, FLAG_KILLED)
         && !(MyConnect(p) && HasFlag(p, FLAG_CLOSING));
}

/** An alias of ours with no primary follows @a s's primary again: it
 * takes the primary's nick (with the NICK echo its socket needs), is
 * back in the primary's channels (an exit of the old primary parted it
 * silently; its socket was never told, so it was never told it left
 * them), is filed on the record, and is announced again (BX C), so the
 * other servers file it under that primary.  Our own held ghost with a
 * live device of its own copy is promoted at the next tick, as a
 * disconnect would have done. */
static void orphan_follow(struct BouncerSession *s, struct Client *alias)
{
  struct Client *p = s->hs_client;
  struct Membership *member;
  char full[6];

  alias_set_primary(alias, p);
  if (0 != ircd_strcmp(cli_name(alias), cli_name(p))) {
    sendcmdto_one(alias, CMD_NICK, alias, "%s", cli_name(p));
    ircd_strncpy(cli_name(alias), cli_name(p), NICKLEN + 1);
  }
  for (member = cli_user(p)->channel; member; member = member->next_channel) {
    struct Channel *chptr = member->channel;
    struct Membership *amemb;

    if (IsZombie(member) || IsDelayedJoin(member)
        || find_member_link(chptr, alias))
      continue;
    if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(alias))
      continue;
    add_user_to_channel(chptr, alias, CHFL_ALIAS
                        | (member->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE)),
                        OpLevel(member));
    amemb = find_member_link(chptr, alias);
    if (amemb && member->join_msgid[0]) {
      memcpy(amemb->join_msgid, member->join_msgid, sizeof(amemb->join_msgid));
      amemb->join_tv = member->join_tv;
    }
  }
  if (!session_roster_has(s, alias)) {
    ircd_snprintf(0, full, sizeof(full), "%s%s", cli_yxx(&me), cli_yxx(alias));
    /* A re-file is no activity: the device's own clock (now only when it
     * has none), as its la= behind the BX C tells the receivers. */
    session_roster_add(s, full, NULL,
                       (time_t)bounce_device_first_active(
                         0, cli_user(alias) ? (long)cli_user(alias)->last : 0,
                         (long)CurrentTime));
  }
  bounce_announce_alias(s, alias, p);
  if (s->hs_state == BOUNCE_HOLDING && MyConnect(p) && IsBouncerHold(p))
    bounce_schedule_cross_server_promote(s);
}

/** The orphan sweep (the backstop): every alias of ours whose primary
 * went without a session end reaching it either follows its session's
 * primary again or leaves -- never stays connected with no primary,
 * where no WHOIS, channel or KILL of its nick could see it. */
static void bounce_orphan_alias_sweep(struct Event *ev)
{
  int i;

  if (ev_type(ev) != ET_EXPIRE)
    return;
  if (CurrentTime < orphan_due && CurrentTime - orphan_first < ORPHAN_WAIT_MAX) {
    /* Inside the callback: timer_chg() re-queues it once we return. */
    timer_chg(&orphan_sweep_timer, TT_RELATIVE, orphan_due - CurrentTime);
    return;
  }
  orphan_first = 0;
  /* By slot: an alias's exit frees only its own slot (its exit is its
   * own; nothing cascades from it). */
  for (i = 0; i <= HighestFd; i++) {
    struct Client *a = LocalClientArray[i];
    struct BouncerSession *s;

    if (!a || !IsUser(a) || !IsBouncerAlias(a) || !cli_user(a)
        || cli_user(a)->alias_primary || HasFlag(a, FLAG_CLOSING))
      continue;
    s = orphan_record(a);
    switch (bounce_orphan_alias_action(MyConnect(a), 0, s != NULL,
                                       session_primary_followable(s),
                                       s && bounce_rebind_kc_conflict(
                                              bounce_session_kc_id(s),
                                              cli_user(a)->kc_id))) {
    case BOUNCE_ORPHAN_REPOINT:
      log_write(LS_USER, L_INFO, 0, "Bouncer: alias %s%s (%s) had no "
                "primary; it follows %s, the primary of %s's session %s",
                cli_yxx(&me), cli_yxx(a), cli_name(a),
                cli_name(s->hs_client), s->hs_account, s->hs_sessid);
      orphan_follow(s, a);
      break;
    case BOUNCE_ORPHAN_EXIT:
      log_write(LS_USER, L_INFO, 0, "Bouncer: alias %s%s (%s) of %s had no "
                "primary and its session %s none: it leaves",
                cli_yxx(&me), cli_yxx(a), cli_name(a),
                IsAccount(a) ? cli_account(a) : "*",
                s ? s->hs_sessid : (cli_session_id(a)[0] ? cli_session_id(a) : "-"));
      exit_client(a, a, &me, "Bouncer session ended");
      break;
    case BOUNCE_ORPHAN_KEEP:
      break;
    }
  }
  orphan_sweeps++;
  /* An orphan made inside this pass (an exit above left the devices that
   * followed the exited one with no primary) armed nothing: the timer is
   * the one running.  It comes back for them after their grace. */
  if (orphan_first)
    timer_chg(&orphan_sweep_timer, TT_RELATIVE, ORPHAN_GRACE);
}

/** See include/bouncer_session.h. */
unsigned int bounce_orphan_sweep_count(void)
{
  return orphan_sweeps;
}

/** See include/bouncer_session.h. */
void bounce_orphan_sweep_now(void)
{
  if (!orphan_first)
    orphan_first = CurrentTime;
  orphan_due = CurrentTime;     /* the pass runs, grace or not */
  if (!t_active(&orphan_sweep_timer))
    timer_add(timer_init(&orphan_sweep_timer), bounce_orphan_alias_sweep,
              NULL, TT_RELATIVE, 0);
  else if (t_onqueue(&orphan_sweep_timer))
    timer_chg(&orphan_sweep_timer, TT_ABSOLUTE, CurrentTime);
}

/** A device of ours was left without a primary: the sweep decides for it
 * after its grace, once any session end or promote now on its way (a
 * BS X, a BX P) has had the time to reach it. */
static void orphan_arm(void)
{
  if (!orphan_first)
    orphan_first = CurrentTime;
  orphan_due = CurrentTime + ORPHAN_GRACE;
  if (!t_active(&orphan_sweep_timer))
    timer_add(timer_init(&orphan_sweep_timer), bounce_orphan_alias_sweep,
              NULL, TT_RELATIVE, ORPHAN_GRACE);
}

/** See include/bouncer_session.h. */
void bounce_null_alias_primary_pointing_at(struct Client *gone)
{
  struct Client *cptr;

  if (!gone)
    return;

  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!IsBouncerAlias(cptr) || !cli_user(cptr))
      continue;
    if (cli_user(cptr)->alias_primary == gone)
      alias_set_primary(cptr, NULL);   /* ours: arms the sweep */
  }
}

void bounce_null_hs_client_pointing_at(struct Client *cli)
{
  int i;
  struct BouncerSession *s;
  const char *home = NULL;

  if (!cli)
    return;
  /* A client of another server under a session id: when its server
   * announced that session holding, this is that server's held copy
   * going (its yield, its expiry, a KILL) -- the server no longer holds
   * the session, and the reconcile must not read it so
   * (bounce_peer_holds). */
  if (!MyConnect(cli) && IsUser(cli) && !IsBouncerAlias(cli) && cli_user(cli)
      && cli_user(cli)->server && cli_session_id(cli)[0])
    home = cli_yxx(cli_user(cli)->server);
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (s = tokenHash[i]; s; s = s->hs_tnext) {
      if (s->hs_client == cli) {
        /* A primary kept for a crossed promote that leaves by another way
         * (a split): the face our legacy links hold for it goes too. */
        bounce_retract_crossed_face(s, "Bouncer session ended");
        s->hs_client = NULL;
      }
      /* A successor pair is two clients: with either gone there is none. */
      if (s->hs_succ_old == cli || s->hs_succ_new == cli)
        s->hs_succ_old = s->hs_succ_new = NULL;
      if (home && s->hs_peer_holding[0]
          && 0 == strcmp(s->hs_peer_holding, home)
          && bounce_in_session_by_id(s, cli))
        s->hs_peer_holding[0] = '\0';
    }
  }
}

/** Guarded `session->hs_client = candidate` for assignment paths that
 * resolve a Client via numeric lookup (findNUser, BS A/H/D handlers,
 * the HELD-resume composed-numeric site at bounce_resume_check).
 *
 * Refuses the install if candidate's account does not match the session's
 * account.  Numeric reuse across the network (or a stale persisted
 * ghost_numeric after restart) can cause a lookup to return a perfectly
 * valid Client that simply belongs to someone else; that misassignment
 * was the M2/M3 class in the audit.
 *
 * Returns 1 if the install was accepted, 0 if refused.  When refused the
 * session's hs_client is left at its prior value (typically NULL); the
 * caller can treat that as "no primary resolvable yet" and fall through
 * to the orphan-reclaim branch on the next reconnect.
 *
 * @param[in,out] session The session being modified.
 * @param[in]     candidate Client about to be installed as hs_client.
 * @param[in]     site_label Short tag for the log line on mismatch
 *                ("BS A", "BS H", "HELD resume", "BS D" ...).
 */
int bounce_hs_client_assign_checked(struct BouncerSession *session,
                                    struct Client *candidate,
                                    const char *site_label)
{
  if (!session)
    return 0;
  if (!candidate) {
    session->hs_client = NULL;
    return 1;
  }
  if (!IsAccount(candidate)
      || 0 != ircd_strcmp(cli_account(candidate), session->hs_account)) {
    log_write(LS_USER, L_WARNING, 0,
              "Bouncer: refusing %s hs_client install for session %s "
              "(account=%s) — candidate %s has account=%s",
              site_label ? site_label : "?",
              session->hs_sessid, session->hs_account,
              cli_name(candidate),
              IsAccount(candidate) ? cli_account(candidate) : "<none>");
    return 0;
  }
  /* Never a primary of another Keycloak user (user, 2026-10-23): a peer's
   * BS A for a session kept apart after a split would otherwise point ours
   * at it. */
  if (cli_user(candidate)
      && bounce_rebind_kc_conflict(session->hs_kc_id, cli_user(candidate)->kc_id)) {
    log_write(LS_USER, L_INFO, 0,
              "Bouncer: refusing %s hs_client install for session %s: it "
              "belongs to Keycloak id %s, %s carries %s",
              site_label ? site_label : "?", session->hs_sessid,
              session->hs_kc_id, cli_name(candidate), cli_user(candidate)->kc_id);
    return 0;
  }
  /* Our legacy links hold a crossed promote's noted face for the kept
   * primary: another client in the slot leaves them a face nothing stands
   * behind -- retracted first. */
  if (bounce_crossed_replace_retracts(session->hs_crossed_face[0] != '\0',
                                      crossed_is_kept(session, candidate)))
    bounce_retract_crossed_face(session, "Bouncer session ended");
  session->hs_client = candidate;
  /* A primary installed by another path is not the device a promote of
   * ours handed the session to. */
  handoff_set(session, NULL);
  return 1;
}

/** The facts @a session's record stamp is decided from
 * (bounce_record_stamp()). */
static void bounce_stamp_facts_of(struct BouncerSession *session,
                                  struct bounce_stamp_facts *f)
{
  struct Client *p = session->hs_client;

  memset(f, 0, sizeof(*f));
  if (session->hs_state == BOUNCE_ACTIVE) {
    f->active = 1;
    f->primary_live = p && MyUser(p) && !IsBouncerHold(p) && !IsBouncerAlias(p);
    if (f->primary_live) {
      f->logged_in = IsAccount(p) ? 1 : 0;
      f->bouncer_on = bounce_enabled_for(p);
      f->wants_hold = f->logged_in ? session_hold_wanted(session, p) : 0;
      f->remote_devices = session_own_remote_alias_count(session);
    }
  } else if (session->hs_state == BOUNCE_HOLDING) {
    f->held_here = p && MyConnect(p) && IsBouncerHold(p);
    f->brief_hold = session->hs_hold_brief ? 1 : 0;
  }
}

/** The bsr_disconnect_time @a session's record carries now
 * (bounce_record_stamp()): a hold's time while our own ghost holds it for
 * its full hold; for a live session, the restart marker when an unclean
 * exit of this server now should bring it back held; else 0.  Every write
 * recomputes it.  What it reads changes at a write, a dirty mark or a
 * write at once (the bouncer-architecture skill, invariant #20). */
static int64_t bounce_record_stamp_of(struct BouncerSession *session)
{
  struct bounce_stamp_facts f;

  bounce_stamp_facts_of(session, &f);
  return bounce_record_stamp(&f, (int64_t)session->hs_disconnect_time);
}

static int bounce_db_write(struct BouncerSession *session, int64_t stamp,
                           int durable);

/** Persist a bouncer session to MDBX, stamped by its own facts.
 * Only persists local sessions. Guarded by FEAT_BOUNCER_PERSIST.
 * @param[in] session Session to persist.
 * @return 0 on success, -1 on error.
 */
static int bounce_db_put(struct BouncerSession *session)
{
  return bounce_db_write(session, bounce_record_stamp_of(session), 0);
}

/** See include/bouncer_session.h. */
int bounce_session_persist_now(struct BouncerSession *s, int durable)
{
  struct Client *p;
  int rc;

  if (!s || !s->hs_client || s->hs_state == BOUNCE_DESTROYING)
    return 0;
  if (!feature_bool(FEAT_BOUNCER_PERSIST) || !metadata_lmdb_is_available()
      || !session_has_local_holder(s)) {
    s->hs_dirty = 0;   /* nothing of ours to write */
    return 0;
  }
  /* A live primary of ours: its channels now.  A held ghost's are the
   * hold's snapshot; another server's primary's are not ours to keep. */
  p = s->hs_client;
  if (s->hs_state == BOUNCE_ACTIVE && MyUser(p) && !IsBouncerHold(p)
      && !IsBouncerAlias(p))
    bounce_snapshot_channels(s, p);
  rc = bounce_db_write(s, bounce_record_stamp_of(s), durable);
  if (rc == 0)
    s->hs_dirty = 0;
  else
    bounce_session_mark_dirty(s);   /* the timer retries */
  return rc;
}

/** Write @a session's record with @a stamp as its bsr_disconnect_time
 * (bounce_record_stamp(), or the clean shutdown's rule), committed
 * durably (fsync) when @a durable.
 * Only persists local sessions. Guarded by FEAT_BOUNCER_PERSIST.
 * @return 0 on success, -1 on error.
 */
static int bounce_db_write(struct BouncerSession *session, int64_t stamp,
                           int durable)
{
  struct db_env *env;
  struct db_cf  *cf;
  struct db_writebatch *wb;
  struct BounceSessionRecord rec;
  struct Client *ghost = session->hs_client;
  int rc;

  if (!feature_bool(FEAT_BOUNCER_PERSIST) || !metadata_lmdb_is_available())
    return 0;

  /* Per redesign C.2: persist iff we hold a Client locally; hs_origin
   * is historical-only and not authoritative here. */
  if (!session_has_local_holder(session))
    return 0;

  env = metadata_get_env();
  cf  = metadata_get_bouncer_cf();
  if (!env || !cf)
    return -1;

  /* Build record */
  memset(&rec, 0, sizeof(rec));
  rec.bsr_version = BOUNCER_DB_VERSION;
  ircd_strncpy(rec.bsr_account, session->hs_account, ACCOUNTLEN + 1);
  ircd_strncpy(rec.bsr_sessid, session->hs_sessid, BOUNCER_SESSID_LEN);
  ircd_strncpy(rec.bsr_token, session->hs_token, BOUNCER_TOKEN_LEN + 1);
  ircd_strncpy(rec.bsr_name, session->hs_name, BOUNCER_NAME_LEN);
  ircd_strncpy(rec.bsr_origin, session->hs_origin, NICKLEN + 1);
  rec.bsr_hold_override = session->hs_hold_override;
  rec.bsr_created = (int64_t)session->hs_created;
  rec.bsr_disconnect_time = stamp;
  rec.bsr_last_active = (int64_t)session->hs_last_active;
  /* Persist the user's idle time (last PRIVMSG).  Prefer the live client's
   * value; fall back to the session-level copy for HOLDING ghosts. */
  if (ghost && cli_user(ghost) && cli_user(ghost)->last > 0)
    rec.bsr_last_msg_time = (int64_t)cli_user(ghost)->last;
  else
    rec.bsr_last_msg_time = (int64_t)session->hs_last_msg_time;
  rec.bsr_total_active = (int64_t)session->hs_total_active;
  if (session->hs_state == BOUNCE_ACTIVE && session->hs_attach_time > 0
      && CurrentTime > session->hs_attach_time)
    rec.bsr_total_active += (int64_t)(CurrentTime - session->hs_attach_time);
  rec.bsr_attach_count = session->hs_attach_count;
  rec.bsr_connect_count = session->hs_connect_count;
  if (ghost) {
    ircd_strncpy(rec.bsr_nick, cli_name(ghost), NICKLEN + 1);
    if (cli_user(ghost)) {
      ircd_strncpy(rec.bsr_username, cli_user(ghost)->username, USERLEN + 1);
      ircd_strncpy(rec.bsr_realhost, cli_user(ghost)->realhost, HOSTLEN + 1);
      /* The shown host is kept only while it hides.  What a user shows
       * unhidden is a real host, and not always this record's own (a
       * promoted device shows the host of the connection it took its
       * face from; a revive keeps the name the address had before): no
       * restore can tell such a host from a hidden one, and a restore
       * builds the ghost +x.  The record's real host stands in, which no
       * restore shows (bounce_record_shown_host_kept()). */
      ircd_strncpy(rec.bsr_host,
                   IsHiddenHost(ghost) ? cli_user(ghost)->host
                                       : cli_user(ghost)->realhost,
                   HOSTLEN + 1);
      ircd_strncpy(rec.bsr_realname, cli_info(ghost), REALLEN + 1);
    }
    if (IsAccount(ghost)) {
      ircd_strncpy(rec.bsr_account_name, cli_account(ghost), ACCOUNTLEN + 1);
      rec.bsr_acc_create = (int64_t)cli_user(ghost)->acc_create;
    }

    /* Last connection metadata (for historical display on restored ghosts) */
    memcpy(&rec.bsr_ip, &cli_ip(ghost), sizeof(rec.bsr_ip));
    ircd_strncpy(rec.bsr_sock_ip, cli_sock_ip(ghost), SOCKIPLEN + 1);
    ircd_strncpy(rec.bsr_sockhost, cli_sockhost(ghost), HOSTLEN + 1);
    if (cli_listener(ghost))
      rec.bsr_listener_port = cli_listener(ghost)->addr.port;
  }

  /* Channel memberships (from session snapshot) */
  rec.bsr_chancount = (uint16_t)session->hs_chancount;
  {
    int i;
    for (i = 0; i < session->hs_chancount && i < BOUNCER_MAX_CHANNELS; i++) {
      ircd_strncpy(rec.bsr_channels[i].name,
                   session->hs_channels[i].name, CHANNELLEN + 1);
      rec.bsr_channels[i].modes = session->hs_channels[i].modes;
      rec.bsr_channels[i].join_tv_sec = session->hs_channels[i].join_tv_sec;
      rec.bsr_channels[i].join_tv_usec = session->hs_channels[i].join_tv_usec;
      memcpy(rec.bsr_channels[i].join_msgid,
             session->hs_channels[i].join_msgid, 16);
    }
  }

  /* Session-level aggregate counters */
  rec.bsr_agg_sendB    = session->hs_agg_sendB;
  rec.bsr_agg_receiveB = session->hs_agg_receiveB;
  rec.bsr_agg_sendM    = session->hs_agg_sendM;
  rec.bsr_agg_receiveM = session->hs_agg_receiveM;

  /* Connection history */
  rec.bsr_histcount = (uint16_t)session->hs_histcount;
  memcpy(rec.bsr_history, session->hs_history,
         session->hs_histcount * sizeof(struct BounceConnHistory));

  /* Alias roster (per redesign B.2 + B.6).  Persisted as expectations
   * to verify on next link establishment, not authoritative live
   * state — peers' BS A bursts confirm or repudiate. */
  rec.bsr_aliascount = (uint16_t)session->hs_alias_count;
  if (rec.bsr_aliascount > BOUNCER_MAX_ALIASES)
    rec.bsr_aliascount = BOUNCER_MAX_ALIASES;
  {
    int i;
    for (i = 0; i < rec.bsr_aliascount; i++) {
      ircd_strncpy(rec.bsr_aliases[i].bsar_numeric,
                   session->hs_aliases[i].ba_numeric,
                   sizeof(rec.bsr_aliases[i].bsar_numeric));
      ircd_strncpy(rec.bsr_aliases[i].bsar_server,
                   session->hs_aliases[i].ba_server,
                   sizeof(rec.bsr_aliases[i].bsar_server));
      rec.bsr_aliases[i].bsar_caps = session->hs_aliases[i].ba_caps;
      rec.bsr_aliases[i].bsar_last_active =
        (int64_t)session->hs_aliases[i].ba_last_active;
    }
  }

  /* The Keycloak id (v12+).  The field is the primary's: a restored ghost
   * is introduced to the network with the id its user had, and through
   * it the session still refuses another user's revive.  So it is the
   * session's own id when it has one, else the id a member carries
   * (bounce_session_kc_id()) -- and then it is marked as a member's
   * alone (bsr_kc_id_member), so that a restore does not make it the
   * record's own: a session that adopted nothing (a login Keycloak did
   * not confirm, a resume by command) has no id of its own after a
   * restart either. */
  if (account_id_valid(bounce_session_kc_id(session))) {
    ircd_strncpy(rec.bsr_kc_id, bounce_session_kc_id(session), sizeof(rec.bsr_kc_id));
    rec.bsr_kc_id_member = session->hs_kc_id[0] ? 0 : 1;
  }

  /* Oper grant (v9+).  Empty hs_oper_name means not opered — the
   * record fields stay zero by default; on revive bounce_apply_oper_grant
   * is a no-op when bsr_oper_name is empty.
   *
   * The row keeps a grant only beside the id it was made for
   * (hs_oper_kc_id against the id written above, both empty included):
   * a restore reads the grant as made for the row's id, so a grant of
   * before any id must not sit in a row that names one -- the id of a
   * login Keycloak did not confirm, which adopted nothing and so dropped
   * nothing, would otherwise turn it into its own at a restart.  Left
   * out, it fails closed at the restart; in memory, and for the
   * connections that are there, nothing changes.
   *
   * Which is why it is said here: this is the one way a stored grant
   * goes with nothing else to show for it (an adoption's drop and a
   * refused BS O each log), and the oper finds out at a restart that
   * brings the session back without +o.  Once per decision
   * (hs_oper_unstored), not at every write of the row: the state comes
   * from a login or a line (an attach that adopts nothing, a resume by
   * command, a grant that names nobody), and so does the next one. */
  if (session->hs_oper_name[0]
      && 0 == strcmp(session->hs_oper_kc_id, rec.bsr_kc_id)) {
    ircd_strncpy(rec.bsr_oper_name, session->hs_oper_name,
                 sizeof(rec.bsr_oper_name));
    rec.bsr_oper_granted_at = (int64_t)session->hs_oper_granted_at;
    session->hs_oper_unstored = 0;
  } else if (!session->hs_oper_name[0])
    session->hs_oper_unstored = 0;
  else if (!session->hs_oper_unstored) {
    session->hs_oper_unstored = 1;
    log_write(LS_USER, L_INFO, 0, "Bouncer: session %s of %s: the oper "
              "grant %s, made for %s%s, is left out of the stored record, "
              "which names %s%s (a grant is kept only beside the Keycloak "
              "id it was made for): a restart of this server brings the "
              "session back without +o",
              session->hs_sessid, session->hs_account, session->hs_oper_name,
              session->hs_oper_kc_id[0] ? "Keycloak id " : "no Keycloak user",
              session->hs_oper_kc_id,
              rec.bsr_kc_id[0] ? "Keycloak id " : "no Keycloak id",
              rec.bsr_kc_id);
  }

  /* Server notice mask (v11+): the live one while a socket holds the
   * session, otherwise the one bounce_hold_client() kept (the held
   * socket's own was zeroed by close_connection()). */
  if (ghost && MyConnect(ghost) && !IsBouncerHold(ghost)) {
    rec.bsr_snomask = HasFlag(ghost, FLAG_SERVNOTICE) ? cli_snomask(ghost) : 0;
    rec.bsr_snomask_known = 1;
  } else {
    rec.bsr_snomask = session->hs_snomask;
    rec.bsr_snomask_known = session->hs_snomask_known ? 1 : 0;
  }

  /* Write through the abstraction */
  wb = db_writebatch_new(env);
  if (!wb)
    return -1;
  rc = db_writebatch_put(wb, cf,
                         session->hs_sessid, strlen(session->hs_sessid),
                         &rec, sizeof rec);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: put(%s) failed: %s",
              session->hs_sessid, db_strerror(rc));
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, durable);
  db_writebatch_destroy(wb);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: commit failed: %s",
              db_strerror(rc));
    return -1;
  }

  Debug((DEBUG_INFO, "Bouncer: persisted session %s for %s",
         session->hs_sessid, session->hs_account));
  return 0;
}

/** Delete a bouncer session from MDBX.
 * @param[in] sessid Session ID to delete.
 * @return 0 on success, -1 on error.
 */
static int bounce_db_del(const char *sessid)
{
  struct db_env *env;
  struct db_cf  *cf;
  struct db_writebatch *wb;
  int rc;

  if (!feature_bool(FEAT_BOUNCER_PERSIST) || !metadata_lmdb_is_available())
    return 0;

  env = metadata_get_env();
  cf  = metadata_get_bouncer_cf();
  if (!env || !cf)
    return -1;

  wb = db_writebatch_new(env);
  if (!wb)
    return -1;
  rc = db_writebatch_del(wb, cf, sessid, strlen(sessid));
  if (rc != DB_OK && rc != DB_NOTFOUND) {
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: del(%s) failed: %s",
              sessid, db_strerror(rc));
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: commit failed: %s",
              db_strerror(rc));
    return -1;
  }

  Debug((DEBUG_INFO, "Bouncer: deleted persisted session %s", sessid));
  return 0;
}

/** Delete every record still carrying the restart marker: at a clean
 * shutdown, after every session we hold was written, such a record names
 * a session this server no longer holds. */
static int bounce_db_sweep_markers(struct db_env *env, struct db_cf *cf)
{
  struct db_iter *it = db_iter_open(env, cf, /*snap=*/NULL);
  struct db_writebatch *wb = db_writebatch_new(env);
  int rc, swept = 0;

  if (it && wb) {
    for (rc = db_iter_seek_first(it);
         rc == DB_OK && db_iter_valid(it);
         rc = db_iter_next(it)) {
      size_t klen, vlen;
      const void *kbuf = db_iter_key(it, &klen);
      const void *vbuf = db_iter_value(it, &vlen);
      struct BounceSessionRecord rec;
      uint32_t version;

      if (bounce_record_decode(vbuf, vlen, &rec, &version) == BOUNCE_REC_CURRENT
          && bounce_record_marked(&rec)
          && db_writebatch_del(wb, cf, kbuf, klen) == DB_OK)
        swept++;
    }
  }
  if (it)
    db_iter_close(it);
  if (wb) {
    if (swept)
      (void)db_writebatch_commit(wb, /*sync_durably=*/0);
    db_writebatch_destroy(wb);
  }
  return swept;
}

/** Persist the local bouncer sessions to MDBX before shutdown, by the
 * crash rule (bounce_record_shutdown_stamp(); user decision 2026-11-06):
 * what a disconnect would hold here -- hold on, the primary ours, no
 * device of the session on another server -- is written held from now,
 * a session held here for its full hold keeps its time, and the record of
 * anything else is deleted: it ends cleanly (a hold-off session; one
 * with a device on another server, which that server's split promote
 * carries; a brief hold; another server's hold; a device of ours whose
 * primary is elsewhere).  A live primary's channels are snapshotted
 * first.  Then no restart marker is left on disk.
 * Called from server_die()/server_restart() before flush_connections().
 */
void bounce_db_shutdown(void)
{
  int i;
  struct BouncerSession *s;
  int count = 0, ended = 0, swept;
  struct db_env *env;
  struct db_cf *cf;

  if (!feature_bool(FEAT_BOUNCER_PERSIST) || !metadata_lmdb_is_available())
    return;
  env = metadata_get_env();
  cf = metadata_get_bouncer_cf();
  if (!env || !cf)
    return;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (s = tokenHash[i]; s; s = s->hs_tnext) {
      struct bounce_stamp_facts f;
      struct Client *p = s->hs_client;
      int64_t stamp;

      /* Per redesign C.2: shutdown-persist sessions we hold locally. */
      if (!session_has_local_holder(s))
        continue;

      if (s->hs_state == BOUNCE_ACTIVE && p && MyUser(p)
          && !IsBouncerHold(p) && !IsBouncerAlias(p))
        bounce_snapshot_channels(s, p);
      bounce_stamp_facts_of(s, &f);
      stamp = bounce_record_shutdown_stamp(&f, (int64_t)s->hs_disconnect_time,
                                           (int64_t)CurrentTime);
      if (stamp == 0) {
        bounce_db_del(s->hs_sessid);
        ended++;
      } else {
        bounce_db_write(s, stamp, 0);
        count++;
      }
    }
  }

  /* Only a start whose own first pass rewrote the last run's markers:
   * otherwise a marker left on disk may be that run's, which a start that
   * could not rewrite it must leave for the next. */
  swept = bounce_markers_rewritten ? bounce_db_sweep_markers(env, cf) : 0;

  /* No crash loop to break at the next start, and the heartbeat says
   * when this server went. */
  bounce_boot_clean_exit();

  log_write(LS_SYSTEM, L_INFO, 0, "bouncer_persist: shutdown — persisted %d "
            "sessions; %d not kept (a disconnect would not hold them here); "
            "%d stale restart markers removed", count, ended, swept);
}

/* ---------------------------------------------------------------- */
/* Client counters across a conversion                               */
/* ---------------------------------------------------------------- */

/* A user holds a fixed set of the core client counters -- UserStats.clients,
 * local_clients, local_announced_clients, announced_clients and its
 * server's count -- and its exit releases exactly that set, by the facts it
 * reads then: Count_clientdisconnects for a client of ours,
 * Count_remoteclientquits for another server's non-alias, nothing for
 * another server's alias (bouncer_count.h).  The bouncer changes those
 * facts in place: a primary's socket drops and it is held, a login revives
 * the ghost, a live primary is demoted to an alias, an alias is promoted, a
 * client another server introduced is converted into an alias, a held ghost
 * becomes another server's client.  Every such conversion snapshots what
 * the client held before (count_held) and moves the difference once the
 * client is what it is now (bounce_count_converted): each count is taken
 * once, moved with the client, and released once, by whichever path ends
 * it. */

/** What @a c holds in the core client counters now: what its exit would
 * release. */
static void count_held(struct Client *c, struct bounce_counts *out)
{
  bounce_count_held(MyConnect(c), IsBouncerAlias(c), !IsNoLcDecrement(c),
                    out);
}

static void count_dec(unsigned int *ctr, const char *what, struct Client *c,
                      const char *site)
{
  if (*ctr > 0)
    --*ctr;
  else
    log_write(LS_USER, L_WARNING, 0, "Bouncer counters: %s is already 0 "
              "when %s gives a count up (%s)", what, cli_name(c), site);
}

static void count_move(unsigned int *ctr, unsigned int *max, int delta,
                       const char *what, struct Client *c, const char *site)
{
  if (delta < 0) {
    count_dec(ctr, what, c, site);
  } else if (delta > 0) {
    ++*ctr;
    if (*ctr > *max) {
      *max = *ctr;
      save_tunefile();
    }
  }
}

/** A conversion changed @a c in place: before it, @a c held @a was, with
 * @a was_server its server then; it holds what its state says now, with
 * its server now.  Moves the difference.  The server's own count (&me's)
 * is never kept: MAP, STATS and CHECK read local_clients for it.
 * @param[in] c          The converted client.
 * @param[in] was        count_held(c) before the conversion.
 * @param[in] was_server Its server before the conversion.
 * @param[in] site       Short label for the log line of a count already 0.
 */
static void bounce_count_converted(struct Client *c,
                                   const struct bounce_counts *was,
                                   struct Client *was_server,
                                   const char *site)
{
  struct bounce_counts now, d;
  struct Client *server = cli_user(c) ? cli_user(c)->server : NULL;

  count_held(c, &now);
  bounce_count_delta(was, &now, &d);
  count_move(&UserStats.clients, &UserStats.clients_max, d.clients,
             "clients", c, site);
  count_move(&UserStats.local_clients, &UserStats.local_clients_max,
             d.local_clients, "local_clients", c, site);
  count_move(&UserStats.local_announced_clients,
             &UserStats.local_announced_clients_max, d.local_announced,
             "local_announced_clients", c, site);
  count_move(&UserStats.announced_clients, &UserStats.announced_clients_max,
             d.announced, "announced_clients", c, site);
  if (d.local_aliases < 0)        /* no maximum kept for this one */
    count_dec(&UserStats.local_aliases, "local_aliases", c, site);
  else if (d.local_aliases > 0)
    ++UserStats.local_aliases;
  /* Its server's count: given up on the server it had, taken on the one it
   * has (the same server unless it moved). */
  if (was->server_clients && was_server && was_server != &me
      && cli_serv(was_server))
    count_dec(&cli_serv(was_server)->clients, "its server's count", c, site);
  if (now.server_clients && server && server != &me && cli_serv(server))
    ++cli_serv(server)->clients;
}

/** Create a ghost client from a persisted session record.
 * The ghost has no socket (fd=-1), is registered in global structures,
 * and is flagged as BOUNCER_HOLD.
 * @param[in] rec Persisted session record.
 * @return Ghost client, or NULL on failure.
 */
/* Forward decl — definition is further down, alongside the umode-sync
 * helpers it groups with logically.  Used by both bounce_db_restore
 * (revive) and bounce_promote_alias (in-server promote) to re-grant
 * oper to the new primary from the session's stored grant. */
static void bounce_apply_oper_grant(struct Client *cptr,
                                     struct BouncerSession *sess);
/* Forward decl — defined alongside its siblings further down.  Used
 * by bounce_handle_bs's case 'O' to apply (or clear) a session's
 * oper grant on every locally-attached member when the change
 * arrives over BS O from another server. */
static void bounce_apply_remote_oper_grant(struct Client *cptr,
                                            struct BouncerSession *sess,
                                            const char *opername,
                                            time_t granted_at,
                                            const char *kc);

/** Give a ghost restored from @a rec the host it shows.  The caller has
 * set its real host, account, address and +x.
 *
 * The record keeps the host the user showed at its last write, and
 * nothing writes it when that host changes: a user who hid after the
 * write left a real host there, and the ghost, restored +x, showed it to
 * every user of this server, held and after its revive.  A write keeps
 * the shown host only of a hidden user (bounce_db_write()), and stores
 * the real host in its place otherwise; the stored host is shown again
 * only when it is not a real one (bounce_record_shown_host_kept(): then
 * it is an account's host, a fake host, a sethost or a cloak).  Else the
 * ghost shows what the hiding rules give it now -- its real host under a
 * style that hides nothing.  Nobody is told: this is a start.
 *
 * A record an earlier build wrote can hold a real host that is not its
 * own (see bounce_db_write()); the compare catches those it can (the
 * record's last address and its connection history), not all of them.
 *
 * The cloak is made first, as a registration makes it (user_setcloaked()
 * before the hide): from the real host and the ghost's own restored
 * address.  The record keeps none, and one made later, while the ghost
 * shows a hidden host, takes an address for a name and keeps part of it.
 * The ghost has no connection class: the cloak keeps as many parts of a
 * host name as HOST_HIDING_COMPONENTS says, whatever its class said. */
static void restored_face(struct Client *ghost,
                          const struct BounceSessionRecord *rec)
{
  struct User *user = cli_user(ghost);
  char newhost[HOSTLEN + 1];
  char newuser[USERLEN + 1];

  ircd_strncpy(user->host, user->realhost, HOSTLEN + 1);
  user_setcloaked(ghost);
  if (bounce_record_shown_host_kept(rec)) {
    ircd_strncpy(user->host, rec->bsr_host, HOSTLEN + 1);
    return;
  }
  /* No sethost on a ghost: the rules name no user. */
  if (hidden_host_now(ghost, newhost, newuser))
    ircd_strncpy(user->host, newhost, HOSTLEN + 1);
  log_write(LS_SYSTEM, L_INFO, 0,
            "bouncer_persist: the record of %s (session %s) kept no "
            "hidden host: %s",
            cli_name(ghost), rec->bsr_sessid,
            0 != ircd_strcmp(user->host, user->realhost)
              ? "restored with the host the hiding rules give it"
              : "nothing hides a host here, restored with its real host");
}

static struct Client *bounce_create_ghost(struct BounceSessionRecord *rec)
{
  struct Client *ghost;
  struct User *user;

  /* Allocate local client (NULL from = local, gets its own Connection with fd=-1) */
  ghost = make_client(NULL, STAT_UNKNOWN);
  if (!ghost)
    return NULL;
  /* Never registered: the zeroed fake-lag cache would read as "off". */
  cli_lag_min(ghost) = -2;
  cli_lag_factor(ghost) = -2;

  /* Create User struct */
  user = make_user(ghost);
  if (!user) {
    /* make_user shouldn't fail, but guard anyway */
    return NULL;
  }

  /* Set identity from record */
  ircd_strncpy(cli_name(ghost), rec->bsr_nick, NICKLEN + 1);
  ircd_strncpy(user->username, rec->bsr_username, USERLEN + 1);
  ircd_strncpy(user->realhost, rec->bsr_realhost, HOSTLEN + 1);
  ircd_strncpy(cli_info(ghost), rec->bsr_realname, REALLEN + 1);

  /* Set account */
  ircd_strncpy(user->account, rec->bsr_account_name, ACCOUNTLEN + 1);
  user->acc_create = (time_t)rec->bsr_acc_create;
  /* The Keycloak id (v12+): the restore burst introduces the ghost with
   * it, as the live client was. */
  if (account_id_valid(rec->bsr_kc_id))
    ircd_strncpy(user->kc_id, rec->bsr_kc_id, sizeof(user->kc_id));
  user->server = &me;

  /* Restore last connection metadata (historical, reconciled on revive) */
  memcpy(&cli_ip(ghost), &rec->bsr_ip, sizeof(cli_ip(ghost)));
  ircd_strncpy(cli_sock_ip(ghost), rec->bsr_sock_ip, SOCKIPLEN + 1);
  ircd_strncpy(cli_sockhost(ghost), rec->bsr_sockhost, HOSTLEN + 1);

  /* Assign local numeric */
  if (!SetLocalNumNick(ghost)) {
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: no numerics for ghost %s",
              rec->bsr_nick);
    /* Can't properly free a half-initialized client here — just return NULL.
     * The Connection and User will leak but this is a startup-only edge case
     * that indicates the server is at capacity anyway. */
    return NULL;
  }

  /* Set as registered user.
   * Must set both cli_status (via SetUser) AND cli_handler (via con_handler).
   * cli_status determines IsUser/IsRegistered checks.
   * cli_handler determines which message handler is used (UNREG vs CLIENT). */
  SetUser(ghost);
  cli_handler(ghost) = CLIENT_HANDLER;
  SetAccount(ghost);
  /* P1 A3 residue: ghost restore from the bouncer DB at startup.  Init
   * order is contractual (metadata_lmdb_init precedes bounce_db_restore —
   * see ircd.c) so the store is up here.  This load is required because
   * ghost REVIVE does NOT transfer cli_metadata from the reviving temp
   * client onto the ghost that survives — without it, a restored ghost
   * has empty cli_metadata until a lazy GET finds it (or forever, if one
   * never comes before the next restart). */
  if (user->account[0])
    metadata_load_account(ghost, user->account);
  SetHiddenHost(ghost);
  restored_face(ghost, rec);
  SetBouncerHold(ghost);
  /* No socket: its local_clients count is settled (never taken).  Cleared
   * by bounce_revive when a socket attaches. */
  SetNoLcDecrement(ghost);

  /* Set creation timestamp to original time (wins nick collisions: older wins) */
  cli_lastnick(ghost) = (time_t)rec->bsr_created;

  /* The ghost is a held ghost of ours from here on: a registered user the
   * network knows by N (its hold kept it announced), with no live socket.
   * unknowns is not touched: it was never a connection here. */
  {
    static const struct bounce_counts none = { 0, 0, 0, 0, 0 };
    bounce_count_converted(ghost, &none, &me, "restore");
  }

  /* Register in global structures */
  add_client_to_list(ghost);
  hAddClient(ghost);

  return ghost;
}

/** Restore channel memberships for a ghost client from a persisted record.
 * @param[in] ghost Ghost client.
 * @param[in] rec Session record with channel data.
 */
static void bounce_restore_channels(struct Client *ghost,
                                    struct BounceSessionRecord *rec)
{
  int i;

  for (i = 0; i < rec->bsr_chancount && i < BOUNCER_MAX_CHANNELS; i++) {
    struct Channel *chptr;
    unsigned int modes;

    if (rec->bsr_channels[i].name[0] == '\0')
      continue;

    chptr = get_channel(ghost, rec->bsr_channels[i].name, CGT_CREATE);
    if (!chptr)
      continue;

    /* A record of an earlier build can hold a swap's marks: never
     * restored (bounce_snapshot_channels() writes none). */
    modes = (rec->bsr_channels[i].modes & ~CHFL_UNTOLD_MARKS) | CHFL_HOLDING;
    add_user_to_channel(chptr, ghost, modes, 0);

    /* Restore persisted join metadata (add_user_to_channel zeroes these) */
    if (rec->bsr_channels[i].join_tv_sec) {
      struct Membership *memb = find_member_link(chptr, ghost);
      if (memb) {
        memb->join_tv.tv_sec  = (time_t)rec->bsr_channels[i].join_tv_sec;
        memb->join_tv.tv_usec = (suseconds_t)rec->bsr_channels[i].join_tv_usec;
        memcpy(memb->join_msgid, rec->bsr_channels[i].join_msgid, 16);
      }
    }
  }
}

/* ---------------------------------------------------------------- */
/* Restart bookkeeping outside the bouncer column family              */
/* ---------------------------------------------------------------- */

/* Two keys in the metadata env's default column family (an old binary's
 * restore iterates only the bouncer CF and would read anything else there
 * as a bad record): the heartbeat, when this server was last known alive
 * -- a session live at an unclean exit is held from it, so its hold runs
 * from the crash and a long outage expires it -- and the boot record of
 * the last start that restored sessions from the restart marker, which
 * the crash-loop breaker reads (bounce_restore_breaker()).
 *
 * Every start with the store open rewrites the restart markers on disk
 * first, whatever BOUNCER_ENABLE and BOUNCER_PERSIST say
 * (bounce_boot_steps()), and only then keeps the heartbeat (while
 * persistence is on): every marker on disk was written by the run whose
 * heartbeat is on disk, and the records a start that does not restore
 * leaves keep their real age.  The boot record is kept only by a start
 * that restored something from the marker. */

/** Seconds between heartbeats: a crash is read as the last one, so a
 * session live at it is held up to this much early. */
#define BOUNCE_ALIVE_TICK 30

static struct db_env *bounce_meta_env;
static struct db_cf *bounce_meta_cf_handle;
static struct Timer bounce_alive_timer;
static struct Timer bounce_settle_timer;
static int bounce_boot_restored;    /* this start ran the restore */
static int bounce_boot_settled;     /* ... and outlived its crash window
                                     * (or listed nothing to break) */
static time_t bounce_boot_start;

/** The metadata env's default column family, or NULL. */
static struct db_cf *bounce_meta_cf(void)
{
  struct db_env *env = metadata_get_env();

  if (!env)
    return NULL;
  if (env != bounce_meta_env) {
    bounce_meta_env = env;
    bounce_meta_cf_handle = NULL;
    if (db_cf_open(env, "default", NULL, &bounce_meta_cf_handle) != DB_OK)
      bounce_meta_cf_handle = NULL;
  }
  return bounce_meta_cf_handle;
}

/** Put (@a val non-NULL) or delete @a key in the default CF, in @a wb when
 * given, else in a batch of its own committed now (fsync with
 * @a durable).  @return 0, or -1 on a storage error. */
static int bounce_meta_write(struct db_writebatch *wb, const char *key,
                             const void *val, size_t len, int durable)
{
  struct db_env *env = metadata_get_env();
  struct db_cf *mcf = bounce_meta_cf();
  struct db_writebatch *own = NULL;
  int rc;

  if (!env || !mcf)
    return -1;
  if (!wb) {
    wb = own = db_writebatch_new(env);
    if (!wb)
      return -1;
  }
  rc = val ? db_writebatch_put(wb, mcf, key, strlen(key), val, len)
           : db_writebatch_del(wb, mcf, key, strlen(key));
  if (own) {
    if (rc == DB_OK)
      rc = db_writebatch_commit(own, durable);
    db_writebatch_destroy(own);
  }
  if (rc != DB_OK && rc != DB_NOTFOUND) {
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: %s %s failed: %s",
              val ? "put" : "del", key, db_strerror(rc));
    return -1;
  }
  return 0;
}

/** The previous run's last heartbeat, or 0 when none is known.
 * @param[out] writer The BOUNCER_DB_VERSION of the build that wrote it
 *                    (0 with no heartbeat). */
static int64_t bounce_alive_read(uint32_t *writer)
{
  struct db_env *env = metadata_get_env();
  struct db_cf *mcf = bounce_meta_cf();
  struct db_val v = { NULL, 0 };
  int64_t t = 0;
  uint32_t w = 0;

  *writer = 0;
  if (!env || !mcf
      || db_get(env, mcf, BOUNCE_ALIVE_KEY, sizeof(BOUNCE_ALIVE_KEY) - 1,
                NULL, &v) != DB_OK)
    return 0;
  if (bounce_alive_rec_decode(v.base, v.len, &t, &w) != 0 || t < 0)
    t = 0;
  db_val_free(&v);
  if (t > 0)
    *writer = w;
  return t;
}

/** Write the heartbeat: now. */
static void bounce_alive_write(void)
{
  unsigned char buf[BOUNCE_ALIVE_REC_SIZE];

  if (!bounce_markers_rewritten || !feature_bool(FEAT_BOUNCER_PERSIST)
      || !metadata_lmdb_is_available())
    return;
  bounce_alive_rec_encode(buf, (int64_t)CurrentTime);
  (void)bounce_meta_write(NULL, BOUNCE_ALIVE_KEY, buf, sizeof(buf), 0);
}

static void bounce_alive_cb(struct Event *ev)
{
  if (ev_type(ev) == ET_DESTROY)
    return;
  bounce_alive_write();
}

/** This start outlived its crash window: what it restored is no longer
 * one the breaker skips at the next start. */
static void bounce_boot_settle(void)
{
  unsigned char buf[64];

  if (!bounce_boot_restored || bounce_boot_settled
      || !feature_bool(FEAT_BOUNCER_PERSIST) || !metadata_lmdb_is_available())
    return;
  bounce_boot_rec_put_header(buf, BOUNCE_BOOT_SETTLED,
                             (int64_t)bounce_boot_start, 0);
  if (bounce_meta_write(NULL, BOUNCE_BOOT_KEY, buf, bounce_boot_rec_size(0), 0) == 0) {
    bounce_boot_settled = 1;
    bounce_alive_write();
    log_write(LS_SYSTEM, L_INFO, 0, "bouncer_persist: this start outlived its "
              "crash window (BOUNCER_RESTORE_CRASH_WINDOW): an unclean exit "
              "from now on restores what it restored");
  }
}

static void bounce_settle_cb(struct Event *ev)
{
  if (ev_type(ev) == ET_DESTROY)
    return;
  bounce_boot_settle();
}

/** Arm the settle mark at this start plus the crash window (now, when
 * that has passed or the window is 0). */
static void bounce_settle_arm(void)
{
  int window = feature_int(FEAT_BOUNCER_RESTORE_CRASH_WINDOW);
  time_t due;

  if (!bounce_boot_restored || bounce_boot_settled)
    return;
  if (window <= 0 || CurrentTime >= bounce_boot_start + window) {
    if (t_active(&bounce_settle_timer))
      timer_del(&bounce_settle_timer);
    bounce_boot_settle();
    return;
  }
  due = bounce_boot_start + window - CurrentTime;
  if (t_active(&bounce_settle_timer))
    timer_chg(&bounce_settle_timer, TT_RELATIVE, due);
  else
    timer_add(timer_init(&bounce_settle_timer), bounce_settle_cb, NULL,
              TT_RELATIVE, due);
}

/** See include/bouncer_session.h. */
void bounce_restore_crash_window_changed(void)
{
  bounce_settle_arm();
}

/** After the first pass: the heartbeat starts (it writes while persistence
 * is on), and a start that listed sessions arms its settle mark. */
static void bounce_boot_timers_start(void)
{
  if (!bounce_markers_rewritten)
    return;
  bounce_alive_write();
  if (!t_active(&bounce_alive_timer))
    timer_add(timer_init(&bounce_alive_timer), bounce_alive_cb, NULL,
              TT_PERIODIC, BOUNCE_ALIVE_TICK);
  bounce_settle_arm();
}

/** A clean shutdown: no crash loop to break (the boot record goes), and
 * the heartbeat says when this server went. */
static void bounce_boot_clean_exit(void)
{
  if (bounce_boot_restored)
    (void)bounce_meta_write(NULL, BOUNCE_BOOT_KEY, NULL, 0, 0);
  bounce_alive_write();
}

/* What the restore's first pass decided for each session id. */
#define RM_RESTORE 1   /* restored by this start */
#define RM_CRASH   2   /* live at an unclean exit (the restart marker) */
#define RM_SKIP    4   /* the breaker: the last start restored it from the
                        * marker and died */
#define RM_LISTED  8   /* on this start's boot record (bounce_boot_lists()) */

struct restore_mark {
  char id[BOUNCER_SESSID_LEN];
  unsigned char flags;
};

struct restore_marks {
  struct restore_mark *v;
  size_t n, cap;
};

static int restore_mark_cmp(const void *a, const void *b)
{
  return strcmp(((const struct restore_mark *)a)->id,
                ((const struct restore_mark *)b)->id);
}

static void restore_marks_add(struct restore_marks *m, const char *id,
                              unsigned char flags)
{
  if (m->n == m->cap) {
    m->cap = m->cap ? m->cap * 2 : 64;
    m->v = (struct restore_mark *)MyRealloc(m->v, m->cap * sizeof(*m->v));
  }
  ircd_strncpy(m->v[m->n].id, id, sizeof(m->v[m->n].id));
  m->v[m->n].flags = flags;
  m->n++;
}

/** Sort @a m for restore_marks_find(). */
static void restore_marks_sort(struct restore_marks *m)
{
  if (m->n > 1)
    qsort(m->v, m->n, sizeof(*m->v), restore_mark_cmp);
}

static struct restore_mark *restore_marks_find(struct restore_marks *m,
                                               const char *id)
{
  struct restore_mark key;

  if (!m->n)
    return NULL;
  ircd_strncpy(key.id, id, sizeof(key.id));
  return (struct restore_mark *)bsearch(&key, m->v, m->n, sizeof(*m->v),
                                        restore_mark_cmp);
}

static void restore_marks_free(struct restore_marks *m)
{
  MyFree(m->v);
  m->v = NULL;
  m->n = m->cap = 0;
}

/** The first pass, before anything else, run by every start with the
 * store open (bounce_boot_steps()), the bouncer and persistence on or not.
 *  - Every restart marker on disk -- the last run's: its heartbeat is the
 *    one on disk -- is rewritten with its real time (held from the
 *    crash), or its record deleted when the outage outlived its hold.  A
 *    crash while the ghosts are built, or any later unclean exit, then
 *    does not restart its hold, and a start that does not restore leaves
 *    the records with their real age.
 * With @a plan (a start that restores):
 *  - The crash-loop breaker: when the last start that restored sessions
 *    from the marker ended uncleanly inside its crash window, the sessions
 *    its boot record names are not restored again, and their records go
 *    (logged at L_CRIT).  A session held before that crash restores as it
 *    always did.
 *  - This start's boot record, RUNNING, names every session it restores
 *    because it was live at the crash (bounce_boot_lists()); with none,
 *    the key is deleted: nothing to break (review m1).
 * Without it the breaker still decides on a RUNNING boot record, and
 * the record is consumed (bounce_boot_next()): its stand-in is never
 * read against a later run's heartbeat.  Everything is written in one
 * batch, durably; the decisions are left in @a plan (sorted).
 * @return Records the breaker dropped. */
static int bounce_restore_prepare(struct db_env *env, struct db_cf *cf,
                                  const struct bounce_restore_clock *clock,
                                  struct restore_marks *plan)
{
  struct db_cf *mcf = bounce_meta_cf();
  struct db_val boot = { NULL, 0 };
  enum bounce_boot_state prev = BOUNCE_BOOT_NONE;
  int64_t prev_start = 0;
  uint32_t prev_n = 0, i, nlisted = 0;
  struct restore_marks skip = { NULL, 0, 0 };
  struct db_writebatch *wb;
  struct db_iter *it;
  int window = feature_int(FEAT_BOUNCER_RESTORE_CRASH_WINDOW);
  int breaker = 0, rc, skipped = 0, rewritten = 0, outlived = 0;

  if (mcf
      && db_get(env, mcf, BOUNCE_BOOT_KEY, sizeof(BOUNCE_BOOT_KEY) - 1,
                NULL, &boot) == DB_OK
      && bounce_boot_rec_decode(boot.base, boot.len, &prev, &prev_start,
                                &prev_n) != 0) {
    log_write(LS_SYSTEM, L_WARNING, 0, "bouncer_persist: the boot record "
              "(%zu bytes) is not one this build reads: no crash-loop check "
              "this start", boot.len);
    prev = BOUNCE_BOOT_NONE;
    prev_n = 0;
  }
  breaker = bounce_restore_breaker(prev, prev_n, prev_start,
                                   clock->last_alive, window);
  if (breaker) {
    log_write(LS_SYSTEM, L_CRIT, 0, "bouncer_persist: the last start (at %Tu, "
              "last alive %Tu) ended uncleanly within its crash window "
              "(BOUNCER_RESTORE_CRASH_WINDOW %d s): a crash loop is possible, "
              "so the %u sessions it restored because they were live at the "
              "crash are not restored now",
              (time_t)prev_start, (time_t)clock->last_alive, window, prev_n);
    for (i = 0; i < prev_n; i++)
      restore_marks_add(&skip, bounce_boot_rec_id(boot.base, i), RM_SKIP);
    restore_marks_sort(&skip);
  }

  wb = db_writebatch_new(env);
  it = db_iter_open(env, cf, /*snap=*/NULL);
  if (!wb || !it) {
    if (it)
      db_iter_close(it);
    if (wb)
      db_writebatch_destroy(wb);
    restore_marks_free(&skip);
    db_val_free(&boot);
    return 0;
  }
  for (rc = db_iter_seek_first(it);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, vlen;
    const void *kbuf = db_iter_key(it, &klen);
    const void *vbuf = db_iter_value(it, &vlen);
    struct BounceSessionRecord rec;
    enum BounceRecordStatus st;
    enum BounceRestoreVerdict v;
    char id[BOUNCER_SESSID_LEN];
    unsigned char flags;
    uint32_t version;
    int64_t since;

    st = bounce_record_decode(vbuf, vlen, &rec, &version);
    /* A newer build's record is kept for a roll-forward, unless that
     * build's last start restored it and died within its crash window:
     * it is skipped as that build would skip it.  Its key is its id. */
    if (st == BOUNCE_REC_NEWER && breaker && klen < sizeof(id)) {
      memcpy(id, kbuf, klen);
      id[klen] = '\0';
      if (restore_marks_find(&skip, id)) {
        log_write(LS_SYSTEM, L_CRIT, 0, "bouncer_persist: deleting session "
                  "%s (a v%u record, of a newer build): the last start "
                  "restored it, live at the crash, and died within its "
                  "crash window", id, version);
        db_writebatch_del(wb, cf, kbuf, klen);
        skipped++;
      }
      continue;
    }
    /* v7 records get their id at the second pass; bad ones are not
     * restored (the eviction pass deletes them). */
    if (st != BOUNCE_REC_CURRENT && st != BOUNCE_REC_MIGRATED)
      continue;
    ircd_strncpy(id, rec.bsr_sessid, sizeof(id));
    if (breaker && restore_marks_find(&skip, id)) {
      log_write(LS_SYSTEM, L_CRIT, 0, "bouncer_persist: not restoring session "
                "%s (%s, %s): the last start restored it, live at the crash, "
                "and died within its crash window", id, rec.bsr_account,
                rec.bsr_nick);
      db_writebatch_del(wb, cf, kbuf, klen);
      if (plan)
        restore_marks_add(plan, id, RM_SKIP);
      skipped++;
      continue;
    }
    v = bounce_record_restore(&rec, version, clock, &since);
    if (v == BOUNCE_RESTORE_EXPIRED) {
      /* A marker whose outage outlived its hold goes now: rewritten as a
       * real time, a later restore would hold it again until its hold
       * timer. */
      if (bounce_record_marked(&rec)) {
        if (clock->last_alive > 0 && clock->last_alive_writer != version)
          log_write(LS_SYSTEM, L_INFO, 0, "bouncer_persist: session %s (%s) "
                    "was live at an unclean exit of a v%u build, and the "
                    "heartbeat since is another build's (v%u): the outage "
                    "is unknown, not restored", id, rec.bsr_account,
                    version, clock->last_alive_writer);
        else
          log_write(LS_SYSTEM, L_INFO, 0, "bouncer_persist: session %s (%s) was "
                    "live at an unclean exit (last alive %Tu), and the outage "
                    "outlived its hold: not restored", id, rec.bsr_account,
                    (time_t)clock->last_alive);
        if (db_writebatch_del(wb, cf, kbuf, klen) == DB_OK)
          outlived++;
      }
      continue;
    }
    flags = RM_RESTORE;
    if (v == BOUNCE_RESTORE_HELD_AT_CRASH) {
      /* Its real time, before any ghost is built. */
      rec.bsr_disconnect_time = since;
      if (st == BOUNCE_REC_CURRENT
          && db_writebatch_put(wb, cf, kbuf, klen, &rec, sizeof(rec)) == DB_OK)
        rewritten++;
      flags |= RM_CRASH;
    }
    if (!plan)
      continue;
    if (bounce_boot_lists(v)) {
      flags |= RM_LISTED;
      nlisted++;
    }
    restore_marks_add(plan, id, flags);
  }
  db_iter_close(it);

  /* This start's boot record: RUNNING, the sessions it restores because
   * they were live at the crash; none, no record.  A start that does not
   * restore consumes a RUNNING one (bounce_boot_next()). */
  if (mcf) {
    enum bounce_boot_next next = bounce_boot_next(plan != NULL, prev, nlisted);

    if (next == BOUNCE_BOOT_WRITE) {
      size_t blen = bounce_boot_rec_size(nlisted);
      unsigned char *bbuf = (unsigned char *)MyMalloc(blen);
      uint32_t k = 0;
      size_t j;

      bounce_boot_rec_put_header(bbuf, BOUNCE_BOOT_RUNNING, clock->now, nlisted);
      for (j = 0; j < plan->n; j++)
        if (plan->v[j].flags & RM_LISTED)
          bounce_boot_rec_put_id(bbuf, k++, plan->v[j].id);
      (void)bounce_meta_write(wb, BOUNCE_BOOT_KEY, bbuf, blen, 0);
      MyFree(bbuf);
    } else if (next == BOUNCE_BOOT_DELETE)
      (void)bounce_meta_write(wb, BOUNCE_BOOT_KEY, NULL, 0, 0);
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/1);
  db_writebatch_destroy(wb);
  if (rc != DB_OK)
    log_write(LS_SYSTEM, L_ERROR, 0, "bouncer_persist: the first pass did not "
              "commit (%s): %d records live at an unclean exit keep the "
              "marker until written again, and this start keeps no heartbeat",
              db_strerror(rc), rewritten);
  else if (rewritten || outlived)
    log_write(LS_SYSTEM, L_INFO, 0, "bouncer_persist: %d sessions live at an "
              "unclean exit held from the crash, %d past their hold removed "
              "(last alive %Tu)%s", rewritten, outlived,
              (time_t)clock->last_alive, plan ? "" : "; not restored this start");

  /* The heartbeat is this run's once every marker of the last run is gone
   * (bounce_alive_write()). */
  bounce_markers_rewritten = (rc == DB_OK);
  if (!mcf)
    log_write(LS_SYSTEM, L_WARNING, 0, "bouncer_persist: the metadata store's "
              "default column family did not open: no heartbeat (a session "
              "live at an unclean exit is held from the restart) and no "
              "crash-loop check");
  if (plan) {
    /* With no default CF there is no boot record to keep. */
    bounce_boot_restored = mcf ? 1 : 0;
    /* Nothing listed: nothing to settle. */
    bounce_boot_settled = (nlisted == 0);
    bounce_boot_start = (time_t)clock->now;
    restore_marks_sort(plan);
  }
  restore_marks_free(&skip);
  db_val_free(&boot);
  return skipped;
}

/** What a restore reads from its row about whose the session is: the
 * session's Keycloak id and its oper grant.  (The ghost takes the row's
 * id whoever it belonged to: bounce_create_ghost().) */
static void bounce_restore_identity(struct BouncerSession *session,
                                    const struct BounceSessionRecord *rec)
{
  int has_id = account_id_valid(rec->bsr_kc_id);

  /* The session's own id -- not one the row carries as a member's alone
   * (bsr_kc_id_member): the session had adopted none, and a restart is
   * no adoption.  A row of a build before that byte reads as the
   * session's own, as that build read it. */
  if (has_id && !rec->bsr_kc_id_member) {
    ircd_strncpy(session->hs_kc_id, rec->bsr_kc_id, sizeof(session->hs_kc_id));
    /* The time the id was taken is not stored.  The restart stands in
     * for it: a grant that names no user and is older than this start
     * is not recorded (hs_oper_idless_after), so the grant this record
     * dropped before the restart does not come back with a relink. */
    session->hs_oper_idless_after = CurrentTime;
  }

  /* Restore the session-anchored oper grant (v9+).  bsr_oper_name is
   * empty for v8-and-earlier records (migration leaves it zero) and
   * for sessions that weren't opered when persisted — in both cases
   * bounce_apply_oper_grant in the caller short-circuits cleanly. */
  ircd_strncpy(session->hs_oper_name, rec->bsr_oper_name,
               sizeof(session->hs_oper_name));
  session->hs_oper_granted_at = (time_t)rec->bsr_oper_granted_at;
  /* The grant's user is the id in its row: bounce_db_write() keeps a
   * grant only beside the id it was made for (a row of a build before
   * that rule may hold an older grant beside a later id; it is read as
   * that build read it). */
  ircd_strncpy(session->hs_oper_kc_id, has_id ? rec->bsr_kc_id : "",
               sizeof(session->hs_oper_kc_id));
}

/** Restore bouncer sessions from MDBX after restart.
 * Creates ghost clients, joins them to channels, registers sessions
 * in hash tables. Runs before listeners open, so no collision possible.
 * @return Number of sessions restored, or -1 on error.
 */
int bounce_db_restore(void)
{
  struct db_env *env;
  struct db_cf  *cf;
  struct db_iter *it;
  int rc;
  int restored = 0;
  int expired = 0;
  int migrated_v7 = 0;
  int migrated = 0;   /* v8..v11 records read through a frozen layout */
  int rejected = 0;   /* wrong size for their version, or unknown version */
  int newer = 0;      /* written by a newer build: kept, not restored */
  uint32_t newer_version = 0;   /* the newest of them */
  int restarted = 0;  /* live when an unclean exit took this server down */
  int skipped = 0;    /* the crash-loop breaker's */
  unsigned int steps;
  struct bounce_restore_clock clock;
  struct restore_marks plan = { NULL, 0, 0 };

  if (!metadata_lmdb_is_available())
    return 0;

  env = metadata_get_env();
  cf  = metadata_get_bouncer_cf();
  if (!env || !cf)
    return feature_bool(FEAT_BOUNCER_PERSIST) ? -1 : 0;

  steps = bounce_boot_steps(1, feature_bool(FEAT_BOUNCER_PERSIST),
                            bounce_enabled());

  memset(&clock, 0, sizeof(clock));
  clock.now = (int64_t)CurrentTime;
  clock.max_hold = feature_int(FEAT_BOUNCER_MAX_HOLD);
  clock.last_alive = bounce_alive_read(&clock.last_alive_writer);
  clock.hold = bounce_hold_rule_now();

  /* Don't restore persisted sessions when the bouncer feature is globally
   * disabled.  Restoring would create ghost clients with no enabled
   * subsystem to manage their lifecycle — they'd sit in HOLDING forever,
   * collide with peer N introductions on the same account, and require
   * /bouncer reset (or a full session destroy) to clean up.  The records
   * stay on disk; if the feature is re-enabled later, restore picks them
   * up at next boot -- with their real age: the restart markers are
   * rewritten anyway, and this start keeps the heartbeat (review I-A). */
  if (!(steps & BOUNCE_BOOT_STEP_RESTORE)) {
    (void)bounce_restore_prepare(env, cf, &clock, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "bouncer_persist: skipping restore — %s is off (restart markers "
              "rewritten with their real time)",
              !feature_bool(FEAT_BOUNCER_PERSIST) ? "BOUNCER_PERSIST"
                                                  : "FEAT_BOUNCER_ENABLE");
    bounce_boot_timers_start();
    return 0;
  }

  /* The first pass: the restart markers rewritten with their real time,
   * the crash-loop breaker, this start's boot record -- all before any
   * ghost is built. */
  skipped = bounce_restore_prepare(env, cf, &clock, &plan);

  /* Iterate through all persisted records */
  it = db_iter_open(env, cf, /*snap=*/NULL);
  if (!it) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "bouncer_persist: db_iter_open failed: %s",
              db_env_last_error(env) ? db_env_last_error(env) : "unknown");
    restore_marks_free(&plan);
    bounce_boot_timers_start();   /* the first pass wrote a boot record */
    return -1;
  }

  for (rc = db_iter_seek_first(it);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t vlen;
    const void *vbuf = db_iter_value(it, &vlen);
    struct BounceSessionRecord rec_buf;
    struct BounceSessionRecord *rec;
    struct BouncerSession *session;
    struct Client *ghost;
    struct AccountSessions *as;
    struct restore_mark *mark;
    enum BounceRestoreVerdict verdict;
    enum BounceRecordStatus status;
    int64_t held_since;
    time_t remaining;
    uint32_t version;

    switch ((status = bounce_record_decode(vbuf, vlen, &rec_buf, &version))) {
    case BOUNCE_REC_CURRENT:
      break;
    case BOUNCE_REC_MIGRATED:
      migrated++;
      log_write(LS_SYSTEM, L_INFO, 0,
                "bouncer_persist: migrated v%u record (account=%s) → v%d",
                version, rec_buf.bsr_account, BOUNCER_DB_VERSION);
      break;
    case BOUNCE_REC_MIGRATED_V7:
      /* Mint a fresh UUID v7 for the v7→v8 sessid migration (per G.1). */
      generate_sessid(rec_buf.bsr_sessid);
      migrated_v7++;
      log_write(LS_SYSTEM, L_INFO, 0,
                "bouncer_persist: migrated v7 record (account=%s) → "
                "v%d sessid=%s",
                rec_buf.bsr_account, BOUNCER_DB_VERSION, rec_buf.bsr_sessid);
      break;
    case BOUNCE_REC_BAD_SIZE:
      /* A known version whose length is not that version's size: the
       * frozen layout and what the version's build wrote disagree, or the
       * record is torn.  Not restored, and the eviction pass below deletes
       * it whenever that pass runs, so say so. */
      rejected++;
      log_write(LS_SYSTEM, L_WARNING, 0,
                "bouncer_persist: skipping v%u record of %zu bytes "
                "(v%u records are %zu)", version, vlen, version,
                bounce_record_size(version));
      continue;
    case BOUNCE_REC_UNKNOWN:
      rejected++;
      log_write(LS_SYSTEM, L_WARNING, 0,
                "bouncer_persist: skipping record of %zu bytes with "
                "unknown version %u", vlen, version);
      continue;
    case BOUNCE_REC_NEWER:
      /* A newer build wrote it (this one was rolled back, or the store
       * moved): not restored, and left on disk for a roll-forward. */
      if (!newer_version || version > newer_version)
        newer_version = version;
      newer++;
      continue;
    }
    rec = &rec_buf;

    /* What the first pass decided: the breaker's skip, or a session live
     * at an unclean exit (its record now carries its real time). */
    mark = (status == BOUNCE_REC_MIGRATED_V7) ? NULL
           : restore_marks_find(&plan, rec->bsr_sessid);
    if (mark && (mark->flags & RM_SKIP))
      continue;

    /* Check expiry (the eviction pass below reads the same rule): a live
     * session's record is expired unless it carries the restart marker,
     * which brings it back held from the crash (bounce_record_stamp(),
     * bounce_record_restore()). */
    verdict = bounce_record_restore(rec, version, &clock, &held_since);
    if (verdict == BOUNCE_RESTORE_EXPIRED) {
      expired++;
      continue;
    }

    /* While this build kept a newer build's records unread, their users
     * reconnected, often under the same nick, and a roll-forward reads
     * both sessions.  Not built: two clients under one nick.  The first
     * record read holds the nick; the other stays on disk until its hold
     * ends. */
    if (FindClient(rec->bsr_nick)) {
      log_write(LS_SYSTEM, L_WARNING, 0, "bouncer_persist: not restoring "
                "session %s (%s): its nick %s is already held",
                rec->bsr_sessid, rec->bsr_account, rec->bsr_nick);
      continue;
    }

    /* Create ghost client */
    ghost = bounce_create_ghost(rec);
    if (!ghost) {
      log_write(LS_SYSTEM, L_WARNING, 0, "bouncer_persist: failed to create ghost for %s",
                rec->bsr_sessid);
      continue;
    }

    /* Restore channel memberships */
    bounce_restore_channels(ghost, rec);

    /* Allocate and populate BouncerSession */
    session = (struct BouncerSession *)MyCalloc(1, sizeof(*session));
    ircd_strncpy(session->hs_account, rec->bsr_account, ACCOUNTLEN + 1);
    ircd_strncpy(session->hs_sessid, rec->bsr_sessid, BOUNCER_SESSID_LEN);
    ircd_strncpy(session->hs_token, rec->bsr_token, BOUNCER_TOKEN_LEN + 1);
    ircd_strncpy(session->hs_name, rec->bsr_name, BOUNCER_NAME_LEN);
    ircd_strncpy(session->hs_origin, rec->bsr_origin, NICKLEN + 1);
    session->hs_hold_override = rec->bsr_hold_override;
    session->hs_state = BOUNCE_HOLDING;
    /* Cleared by attach/revive, by the post-burst settle in
     * bounce_post_burst_reconcile, or by the deadline below.  (The
     * original burst-time BX R clear went away with BX R's Phase 5
     * retirement -- leaving a session nothing ever claimed gating
     * EVERY subsequent server link's burst the full 30s fallback,
     * which broke anything cross-server within 30s of a link.) */
    session->hs_restore_pending = 1;
    session->hs_restore_deadline = CurrentTime + BOUNCE_LEGACY_GATE_SECS;
    session->hs_client = ghost;
    /* Sync ghost's cli_session_id to the bouncer's durable hs_sessid
     * NOW — at make_client time bounce_create_ghost minted a fresh
     * cli_session_id, which is the value bounce_set_n_sessid_hint
     * propagates to peers via the ,S compact tag on any subsequent
     * N introduction.  We do bursts BEFORE the ghost reaches
     * bounce_revive (which has its own sync), so if we delay the sync
     * to revive, peers receive the ghost's N during burst with the
     * fresh-minted sessid and never observe the persisted one — every
     * downstream code path keyed on cli_session_id <=> hs_sessid
     * agreement (post-burst reconcile, alias attribution, etc.) then
     * silently misses.  A freshly made_client ghost has nothing
     * anchored on its just-minted id yet, so no purge here. */
    client_set_session_id(ghost, session->hs_sessid);
    ircd_strncpy(session->hs_ghost_numeric, cli_yxx(ghost),
                 sizeof(session->hs_ghost_numeric));
    session->hs_ghost_numeric[sizeof(session->hs_ghost_numeric) - 1] = '\0';  /* redundant: strlcpy already terminates */
    session->hs_effective_away = 0;
    session->hs_effective_away_msg[0] = '\0';
    session->hs_effective_away_ms = 0;
    session->hs_created = (time_t)rec->bsr_created;
    session->hs_last_active = (time_t)rec->bsr_last_active;
    session->hs_last_msg_time = (time_t)rec->bsr_last_msg_time;
    session->hs_disconnect_time = (time_t)held_since;
    /* Live when this server went down: held from the crash.  The first
     * pass wrote its record with that real time before any ghost was
     * built; written again at the end of the restore (should that pass
     * not have committed), so another unclean exit does not restart its
     * hold. */
    if (verdict == BOUNCE_RESTORE_HELD_AT_CRASH
        || (mark && (mark->flags & RM_CRASH))) {
      ircd_strncpy(session->hs_hold_reason, "Server restarted",
                   sizeof(session->hs_hold_reason));
      session->hs_dirty = 1;
      restarted++;
    }
    /* Restore ghost's idle time so auto-replay works after restart */
    if (ghost && cli_user(ghost) && session->hs_last_msg_time > 0)
      cli_user(ghost)->last = session->hs_last_msg_time;
    session->hs_attach_count = rec->bsr_attach_count;
    session->hs_connect_count = rec->bsr_connect_count;
    session->hs_total_active = (time_t)rec->bsr_total_active;
    bounce_restore_identity(session, rec);
    /* The session's own server notice mask (v11+), which the grant below
     * restores in place of the O:line default. */
    session->hs_snomask = rec->bsr_snomask;
    session->hs_snomask_known = rec->bsr_snomask_known ? 1 : 0;

    /* If the session had an oper grant when persisted, re-apply it to
     * the just-created ghost so the held identity carries oper rights
     * across restart.  No-op when the grant is empty or no local
     * O:line matches hs_oper_name. */
    if (session->hs_oper_name[0])
      bounce_apply_oper_grant(ghost, session);

    /* Session-level aggregate counters */
    session->hs_agg_sendB    = rec->bsr_agg_sendB;
    session->hs_agg_receiveB = rec->bsr_agg_receiveB;
    session->hs_agg_sendM    = rec->bsr_agg_sendM;
    session->hs_agg_receiveM = rec->bsr_agg_receiveM;

    /* Connection history */
    session->hs_histcount = rec->bsr_histcount;
    if (session->hs_histcount > BOUNCER_MAX_CONN_HISTORY)
      session->hs_histcount = BOUNCER_MAX_CONN_HISTORY;
    memcpy(session->hs_history, rec->bsr_history,
           session->hs_histcount * sizeof(struct BounceConnHistory));

    /* Copy channel snapshot for consistency: whole, since a held
     * session's record is written back from it (the end of this restore,
     * the dirty timer, a roster change) -- the join time and msgid too. */
    session->hs_chancount = rec->bsr_chancount;
    if (session->hs_chancount > BOUNCER_MAX_CHANNELS)
      session->hs_chancount = BOUNCER_MAX_CHANNELS;
    {
      int i;
      for (i = 0; i < session->hs_chancount; i++) {
        ircd_strncpy(session->hs_channels[i].name,
                     rec->bsr_channels[i].name,
                     sizeof(session->hs_channels[i].name));
        session->hs_channels[i].modes = rec->bsr_channels[i].modes
                                        & ~CHFL_UNTOLD_MARKS;
        session->hs_channels[i].join_tv_sec = rec->bsr_channels[i].join_tv_sec;
        session->hs_channels[i].join_tv_usec = rec->bsr_channels[i].join_tv_usec;
        memcpy(session->hs_channels[i].join_msgid,
               rec->bsr_channels[i].join_msgid,
               sizeof(session->hs_channels[i].join_msgid));
      }
    }

    /* Restore persisted alias roster (per redesign B.2 + B.6).
     *
     * Local aliases (ba_server == our numeric) reference Client structs
     * that are GONE after restart — their sockets closed, the numerics
     * are released back to the pool.  Restoring them produces stale
     * entries (findNUser returns NULL) that accumulate across cycles
     * because shutdown order persists with hs_aliases populated, then
     * close_connections empties them locally — but the persisted record
     * keeps the pre-cleanup snapshot.  Skip those.
     *
     * Remote aliases (ba_server != us) reference Client structs that
     * peer servers will re-introduce via burst N's.  Keep them — peer
     * BS A bursts confirm liveness, missing aliases are pruned at
     * convergence time. */
    session->hs_alias_count = 0;
    {
      int i;
      const char *me_yxx = cli_yxx(&me);
      for (i = 0; i < rec->bsr_aliascount && i < BOUNCER_MAX_ALIASES; i++) {
        if (0 == strcmp(rec->bsr_aliases[i].bsar_server, me_yxx))
          continue;  /* local alias — Client is gone, skip */
        ircd_strncpy(session->hs_aliases[session->hs_alias_count].ba_numeric,
                     rec->bsr_aliases[i].bsar_numeric,
                     sizeof(session->hs_aliases[0].ba_numeric));
        ircd_strncpy(session->hs_aliases[session->hs_alias_count].ba_server,
                     rec->bsr_aliases[i].bsar_server,
                     sizeof(session->hs_aliases[0].ba_server));
        session->hs_aliases[session->hs_alias_count].ba_caps =
          rec->bsr_aliases[i].bsar_caps;
        session->hs_aliases[session->hs_alias_count].ba_caps_known =
          (rec->bsr_aliases[i].bsar_caps != 0);
        session->hs_aliases[session->hs_alias_count].ba_last_active =
          (time_t)rec->bsr_aliases[i].bsar_last_active;
        session->hs_alias_count++;
      }
    }

    /* Register in hash tables */
    token_hash_add(session);
    as = account_sessions_get(session->hs_account, 1);
    account_add_session(as, session);

    /* Start hold timer with remaining time.
     * Use adaptive hold (based on attach_count/total_active), not MAX_HOLD.
     * MAX_HOLD is the absolute ceiling for the expiry check above;
     * the actual timer should match what bounce_hold_client() would use.
     */
    bounce_arm_hold_timer(session, 10); /* minimum 10s settling period */
    remaining = bounce_hold_remaining(session);

    restored++;
    log_write(LS_SYSTEM, L_INFO, 0, "bouncer_persist: restored session %s (%s) ghost=%s remaining=%Tu%s",
              session->hs_sessid, session->hs_account, cli_name(ghost), remaining,
              (verdict == BOUNCE_RESTORE_HELD_AT_CRASH
               || (mark && (mark->flags & RM_CRASH)))
                ? " (live at an unclean exit: held from the crash)" : "");
  }

  db_iter_close(it);

  /* Clean up expired and unknown-version records: collect their sessids
   * during a read pass, then delete via a writebatch.  Two passes
   * (read-collect, write-batch) because the abstraction doesn't expose
   * delete-during-iteration.  v7 records are NOT deleted here even if
   * successfully migrated — the next bounce_db_put for the session
   * (e.g., on next persist sweep) overwrites them with the v8 form
   * keyed by the new UUID sessid; the old v7 key remains until cleaned
   * up explicitly.  Below loop also evicts those stale v7 keys, and the
   * records the restore loop rejected (unknown version, wrong size, a
   * version past BOUNCER_DB_NEWER_SPAN): without this pass they would
   * stay, logged at every start. */
  if (expired > 0 || migrated_v7 > 0 || rejected > 0) {
    struct db_iter *eit = db_iter_open(env, cf, /*snap=*/NULL);
    struct db_writebatch *ewb = db_writebatch_new(env);
    int evicted = 0;
    if (eit && ewb) {
      int erc;
      for (erc = db_iter_seek_first(eit);
           erc == DB_OK && db_iter_valid(eit);
           erc = db_iter_next(eit)) {
        size_t klen, vlen;
        const void *kbuf = db_iter_key(eit, &klen);
        const void *vbuf = db_iter_value(eit, &vlen);
        uint32_t version;
        int should_delete = 0;
        if (vlen < sizeof(uint32_t)) {
          should_delete = 1;
        } else if (bounce_record_from_newer_build(vbuf, vlen)) {
          /* A newer build's record: kept for a roll-forward. */
          should_delete = 0;
        } else {
          memcpy(&version, vbuf, sizeof(version));
          if (version == 7 && vlen == sizeof(struct BounceSessionRecord_v7)) {
            const struct BounceSessionRecord_v7 *v7 = vbuf;
            /* Evict v7 records — successfully-migrated ones live under
             * new UUID keys now; expired/unmigrated ones aren't worth
             * keeping. */
            (void)v7;
            should_delete = 1;
          } else {
            struct BounceSessionRecord erec;
            uint32_t ever;
            enum BounceRecordStatus est;
            /* The restore's own rule, on an aligned copy, for every
             * version it reads: a migrated record restored here is re-put
             * below under the same key, and one the restore loop left
             * out because its nick was held stays until its hold ends.
             * Unknown versions and wrong sizes go; the restore loop
             * counted each one. */
            est = bounce_record_decode(vbuf, vlen, &erec, &ever);
            if ((est != BOUNCE_REC_CURRENT && est != BOUNCE_REC_MIGRATED)
                || bounce_record_restore(&erec, ever, &clock, NULL)
                   == BOUNCE_RESTORE_EXPIRED)
              should_delete = 1;
          }
        }
        if (should_delete
            && db_writebatch_del(ewb, cf, kbuf, klen) == DB_OK)
          evicted++;
      }
      db_iter_close(eit);
      db_writebatch_commit(ewb, /*sync_durably=*/0);
    } else {
      if (eit) db_iter_close(eit);
    }
    if (ewb) db_writebatch_destroy(ewb);
    log_write(LS_SYSTEM, L_INFO, 0,
              "bouncer_persist: cleaned up %d records (this start found %d "
              "expired, %d migrated from v7, %d unreadable)",
              evicted, expired, migrated_v7, rejected);
  }

  /* If we migrated any records, persist them in the current form now (v7
   * under the new UUID keys, later versions over their old ones).
   * Otherwise the migrated state is in-memory only: a held session is
   * marked dirty only by a change to it, and the eviction pass above
   * deletes every record that is not the current version whenever
   * anything expired -- one
   * more restart before a revive would then lose the session.  A
   * session the restart marker brought back (marked dirty above) is
   * written now too, as the held session it is, with its real time. */
  if (migrated_v7 > 0 || migrated > 0 || restarted > 0) {
    struct AccountSessions *as_iter;
    struct BouncerSession *s;
    unsigned int b;
    int all = (migrated_v7 > 0 || migrated > 0);
    for (b = 0; b < BOUNCE_ACCOUNT_HASHSIZE; b++) {
      for (as_iter = accountHash[b]; as_iter; as_iter = as_iter->as_hnext) {
        for (s = as_iter->as_sessions; s; s = s->hs_anext) {
          if (!all && !s->hs_dirty)
            continue;
          if (bounce_db_put(s) == 0)
            s->hs_dirty = 0;
          else if (s->hs_dirty)
            bounce_session_mark_dirty(s);  /* the dirty timer retries */
        }
      }
    }
  }

  log_write(LS_SYSTEM, L_INFO, 0,
            "bouncer_persist: restored %d sessions (%d migrated from v7, "
            "%d from v8-v11, %d unreadable, %d from a newer build kept, "
            "%d live at an unclean exit, %d dropped by the crash-loop "
            "breaker)",
            restored, migrated_v7, migrated, rejected, newer, restarted,
            skipped);
  /* One line for them, not one per record at every start. */
  if (newer > 0)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "bouncer_persist: %d session records of a newer build (up to "
              "v%u; this build reads up to v%d) are not restored and stay on "
              "disk for that build", newer, newer_version, BOUNCER_DB_VERSION);
  restore_marks_free(&plan);
  /* The heartbeat and this start's settle mark (the breaker). */
  bounce_boot_timers_start();
  return restored;
}

/* ---------------------------------------------------------------- */
/* P10 BURST / sync                                                  */
/* ---------------------------------------------------------------- */

/** Build BURST-style mode suffix for a channel membership.
 * Appends mode characters after a ':' delimiter (e.g., ":ov" for op+voice).
 * Channels with no modes get no suffix.
 * @param[in] modes Channel membership flags (CHFL_CHANOP, CHFL_VOICE, etc.)
 * @param[out] buf Output buffer (must hold at least 5 bytes: ":ovh\0").
 */
static void build_mode_suffix(unsigned int modes, char *buf)
{
  char *p = buf;

  /* Strip internal-only flags that aren't channel privilege modes */
  modes &= (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE);
  if (!modes) {
    *p = '\0';
    return;
  }
  *p++ = ':';
  if (modes & CHFL_CHANOP)
    *p++ = 'o';
  if (modes & CHFL_HALFOP)
    *p++ = 'h';
  if (modes & CHFL_VOICE)
    *p++ = 'v';
  *p = '\0';
}

/** Parse BURST-style mode suffix from a channel token.
 * Splits on the LAST ':' in the token (handles channels with ':' in name).
 * @param[in] token Channel token (e.g., "#test:room:ov" or "#test").
 * @param[out] name_out Buffer for channel name (CHANNELLEN+1).
 * @param[out] modes_out Parsed CHFL_* mode flags.
 */
static void parse_channel_modes(const char *token, char *name_out,
                                unsigned int *modes_out)
{
  const char *last_colon;
  const char *p;
  unsigned int modes = 0;
  int has_modes = 0;

  last_colon = strrchr(token, ':');
  if (last_colon && last_colon > token) {
    /* Verify everything after ':' is a valid mode char */
    for (p = last_colon + 1; *p; p++) {
      switch (*p) {
        case 'o': modes |= CHFL_CHANOP; break;
        case 'h': modes |= CHFL_HALFOP; break;
        case 'v': modes |= CHFL_VOICE; break;
        default:
          /* Not a valid mode suffix — the ':' is part of the channel name */
          goto no_modes;
      }
    }
    /* Valid mode suffix found */
    has_modes = 1;
  }

no_modes:
  if (has_modes) {
    size_t namelen = last_colon - token;
    if (namelen > CHANNELLEN)
      namelen = CHANNELLEN;
    memcpy(name_out, token, namelen);
    name_out[namelen] = '\0';
    *modes_out = modes;
  } else {
    ircd_strncpy(name_out, token, CHANNELLEN + 1);
    *modes_out = 0;
  }
}

/** Build channel list string for BS protocol messages.
 * Uses BURST-style mode format: #chan1:ov,#chan2:o,#chan3
 * @param[in] session Session to serialize channels from.
 * @param[out] buf Output buffer.
 * @param[in] buflen Buffer size.
 */
static void build_channel_string(struct BouncerSession *session,
                                 char *buf, size_t buflen)
{
  int i;
  size_t pos = 0;
  char modesuf[5]; /* ":ovh\0" */

  buf[0] = '\0';
  for (i = 0; i < session->hs_chancount && pos < buflen - 1; i++) {
    if (i > 0 && pos < buflen - 1)
      buf[pos++] = ',';
    build_mode_suffix(session->hs_channels[i].modes, modesuf);
    pos += ircd_snprintf(0, buf + pos, buflen - pos, "%s%s",
                         session->hs_channels[i].name, modesuf);
  }
}

/** Announce our session @a s on the link @a link: one BS C, its state as
 * it is now, and note what was announced there (hs_announced_*). */
static void bounce_send_bsc(struct BouncerSession *s, struct Client *link)
{
  char chanbuf[512];

  build_channel_string(s, chanbuf, sizeof(chanbuf));
  if (s->hs_state == BOUNCE_HOLDING) {
    sendcmdto_one(&me, CMD_BOUNCER_SESSION, link,
                  "C %s %s %s holding %Tu %Tu %u %Tu :%s",
                  s->hs_account, s->hs_sessid, s->hs_token,
                  s->hs_created, s->hs_disconnect_time,
                  s->hs_attach_count, s->hs_total_active,
                  chanbuf);
  } else {
    sendcmdto_one(&me, CMD_BOUNCER_SESSION, link,
                  "C %s %s %s active %Tu %u %Tu :%s",
                  s->hs_account, s->hs_sessid, s->hs_token,
                  s->hs_created,
                  s->hs_attach_count, s->hs_total_active,
                  chanbuf);
  }
  s->hs_announced_serial = cli_serv(link) ? cli_serv(link)->link_serial : 0;
  s->hs_announced_holding = (s->hs_state == BOUNCE_HOLDING);
  ircd_strncpy(s->hs_announced_sessid, s->hs_sessid,
               sizeof(s->hs_announced_sessid));
}

/** Announce our live primary of session @a s on the link @a link, outside
 * a burst: its BS A, as an attach sends it.  A held copy the peer has of
 * the session yields to it (bounce_bsa_yields()). */
static void bounce_send_primary_bsa(struct BouncerSession *s, struct Client *link)
{
  struct Client *p = s->hs_client;

  if (p && MyConnect(p) && IsUser(p) && !IsBouncerAlias(p) && !IsBouncerHold(p)) {
    sendcmdto_one(&me, CMD_BOUNCER_SESSION, link, "A %s %s %s %lu 0",
                  s->hs_account, s->hs_sessid, cli_yxx(p),
                  (unsigned long)s->hs_last_active);
    /* Its own away state, as every BS A of a primary of ours. */
    own_away_send(p, link);
    /* And the figures of its hold, as behind every BS A of a primary of
     * ours: the copy that yields to this line takes them while it states
     * its own. */
    bounce_emit_hold_inputs(s);
  }
}

/** Announce the live aliases of session @a s on the link @a link: a BX C
 * per alias, naming the session's primary -- a live one, or a held ghost:
 * a held session's live devices are as real as an active one's, and a
 * server that never hears of them drops their lines and, once the ghost's
 * hold ends and one of them is promoted, KILLs it at its first NICK as an
 * unknown numeric (which ends the session).  The primary is introduced
 * already (a burst sends every N first; outside a burst it is a user the
 * link knows).  Each BX C comes before anything else naming the alias:
 * the receiver reads its BS A as an alias's only once it knows the alias.
 *
 * In a burst a locally hosted alias's BS A follows (its activity and caps
 * for the receiver's roster), only toward a link that announces the hold
 * mark: a fork server without the BS A install guard takes the alias
 * named there as the record's primary, and keeps that pointer after the
 * alias leaves.  Outside a burst none does: a BS A there says a client
 * attached to the sender's copy, which the receiver reads as that copy
 * going live.  An alias behind @a link is the link's own, and not
 * announced back to it. */
static void bounce_announce_aliases_to(struct BouncerSession *s,
                                       struct Client *link, int burst)
{
  char primary_full[6];
  int a;

  /* Requires s->hs_client so we can compose the full primary YYXXX
   * numeric for the BX C.  A session being destroyed has none to
   * announce. */
  if ((s->hs_state != BOUNCE_ACTIVE && s->hs_state != BOUNCE_HOLDING)
      || !s->hs_client || !IsUser(s->hs_client) || !cli_user(s->hs_client)
      || !cli_user(s->hs_client)->server || s->hs_alias_count <= 0)
    return;
  ircd_snprintf(0, primary_full, sizeof(primary_full), "%s%s",
                cli_yxx(cli_user(s->hs_client)->server),
                cli_yxx(s->hs_client));
  for (a = 0; a < s->hs_alias_count; a++) {
    struct Client *alias;
    struct Membership *memb;
    char alias_chans[512];
    size_t chans_len = 0;
    const char *alias_modes;

    alias = findNUser(s->hs_aliases[a].ba_numeric);
    if (!alias || !IsBouncerAlias(alias) || cli_from(alias) == link)
      continue;
    /* Only an alias of our own copy: another copy's device on our roster
     * is its own holder's to announce, under its primary.  One whose
     * primary is gone or is itself an alias is still ours (a promote
     * takes it), and goes under the primary the line names. */
    if (!session_alias_is_own(s, alias))
      continue;

    /* Build the alias's joined-channel list so the receiver
     * can re-add the alias to the same channels with
     * CHFL_ALIAS.  Walk cli_user(alias)->channel directly
     * (not the primary's channels) — aliases can diverge
     * from the primary over time via KICK or PART. */
    alias_chans[0] = '\0';
    for (memb = cli_user(alias)->channel; memb;
         memb = memb->next_channel) {
      if (IsZombie(memb) || IsDelayedJoin(memb))
        continue;
      if (chans_len > 0)
        str_appendf(alias_chans, sizeof(alias_chans), &chans_len, " ");
      /* Per redesign F.2: ride-along JOIN msgid as
       * "<chan>@<msgid>" so receivers replicate single-msgid
       * invariant on alias rejoin during burst. */
      if (memb->join_msgid[0])
        str_appendf(alias_chans, sizeof(alias_chans), &chans_len,
                    "%s@%s", memb->channel->chname, memb->join_msgid);
      else
        str_appendf(alias_chans, sizeof(alias_chans), &chans_len,
                    "%s", memb->channel->chname);
    }

    alias_modes = umode_str(alias);
    {
      const char *alias_profile =
        s->hs_aliases[a].ba_active_profile[0]
          ? s->hs_aliases[a].ba_active_profile
          : PERSISTENCE_PROFILE_DEFAULT;
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link,
                    "C %s %s %s %s %s%s %s :%s",
                    primary_full,
                    s->hs_aliases[a].ba_numeric,
                    s->hs_account,
                    s->hs_sessid,
                    *alias_modes ? "+" : "+",
                    alias_modes,
                    alias_profile,
                    alias_chans);
    }

    /* Emit current caps for aliases hosted locally — peers
     * receive BX C without caps via the standard burst path,
     * so without this they fall back to IsMultiline proxy and
     * may pick the wrong dispatch (BX M vs BX E) for routing.
     * Only authoritative for locally-hosted aliases; ba_caps
     * for remote-hosted aliases is replicated state and could
     * be stale. */
    if (0 == strcmp(s->hs_aliases[a].ba_server, cli_yxx(&me))
        && s->hs_aliases[a].ba_caps_known) {
      char hex[12];
      ircd_snprintf(0, hex, sizeof(hex), "%x",
                    s->hs_aliases[a].ba_caps);
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link,
                    "U %s :caps=%s",
                    s->hs_aliases[a].ba_numeric, hex);
    }
    /* And its own away state and text, which the server of the primary
     * aggregates the session from and the peer's attention rule reads
     * (W3 Task 16); never the session's state, which a present sibling
     * hides. */
    if (0 == strcmp(s->hs_aliases[a].ba_server, cli_yxx(&me))
        && MyConnect(alias))
      own_away_send(alias, link);

    /* Per redesign C.3 + B.1 + B.6: emit BS A per alias to carry
     * per-alias last_active + caps so the receiver can populate
     * its alias-roster ba_last_active + ba_caps for D.2
     * tiebreaking and BX M dispatch.  Only emit for locally-
     * hosted aliases — remote-hosted aliases will be bursted by
     * their home server's BS A.  Only in a burst, toward a link with the
     * install guard (above). */
    if (burst && IsHoldMark(link)
        && 0 == strcmp(s->hs_aliases[a].ba_server, cli_yxx(&me))) {
      /* ba_numeric is YYXXX; BS A carries the XXX suffix.  The
       * receiver constructs full = sptr's YY + XXX which is
       * correct since sender == alias's home. */
      sendcmdto_one(&me, CMD_BOUNCER_SESSION, link,
                    "A %s %s %s %lu %x",
                    s->hs_account, s->hs_sessid,
                    s->hs_aliases[a].ba_numeric + 2,
                    (unsigned long)s->hs_aliases[a].ba_last_active,
                    s->hs_aliases[a].ba_caps);
    }
  }
}

/** Announce our session @a s on the link @a link as a link burst does: its
 * BS C, the counts and the oper grant replicas keep, its primary's BS A
 * when the primary (live or a held ghost) is ours, its Keycloak id, and
 * its live aliases (bounce_announce_aliases_to()), held session or
 * active.
 *
 * Outside a burst (@a burst 0) a BS A says a client attached, and its
 * receiver makes its record active: for a held ghost of ours the line is
 * the BS D a hold sends instead. */
static void bounce_announce_session_to(struct BouncerSession *s,
                                       struct Client *link, int burst)
{
  char ta_value[48];

  bounce_send_bsc(s, link);
  /* Follow with BS O if this session carries an oper grant, so
   * the newly-linked peer records it on its session.  Without
   * the burst replay, a grant set before the link existed would
   * never reach the new peer, and the peer would silently demote
   * the session if it later took over as primary or restarted.
   * Empty grant: nothing to send (default state). */
  if (s->hs_oper_name[0]) {
    /* With the user the grant was made for (hs_oper_kc_id), not whoever
     * the session answers for now: the receiver must not take a grant
     * of before the id as made for it. */
    const char *kc = s->hs_oper_kc_id;

    sendcmdto_one(&me, CMD_BOUNCER_SESSION,
                  link,
                  "O %s %s %Tu %s%s%s",
                  s->hs_account, s->hs_sessid,
                  s->hs_oper_granted_at, s->hs_oper_name,
                  kc[0] ? " kcid=" : "", kc);
  }

  /* Follow with BS A so the receiver can resolve hs_client
   * for alias support.  Applies to both HOLDING (ghost) and
   * ACTIVE (live primary) sessions — without this, leaves
   * can't activate the alias path for held sessions and get
   * nick collisions instead.
   *
   * Extended format (per redesign C.3 + B.1): carries the primary's
   * last_active and caps so the receiver can populate per-connection
   * activity for D.2 tiebreaking.  Primary doesn't track per-conn
   * caps separately (caps live on session-level umode flags); pass
   * 0.  Receiver parses last_active into hs_last_active when the
   * numeric matches the primary (not in hs_aliases roster).
   *
   * Only for a primary of ours.  The line carries the 3-character
   * numeric, which the receiver reads as one of ours (we are the
   * sender): a primary of another server -- our record follows a
   * peer's live primary after our held copy yielded to it, or mirrors
   * a third server's session -- would be read as whichever client of
   * ours has that numeric.  Its own server announces it to its links. */
  if (s->hs_client && MyConnect(s->hs_client) && !burst
      && IsBouncerHold(s->hs_client)) {
    char chanbuf[512];
    build_channel_string(s, chanbuf, sizeof(chanbuf));
    sendcmdto_one(&me, CMD_BOUNCER_SESSION, link, "D %s %s %s %Tu :%s",
                  s->hs_account, s->hs_sessid, cli_yxx(s->hs_client),
                  s->hs_disconnect_time, chanbuf);
  } else if (s->hs_client && MyConnect(s->hs_client))
    sendcmdto_one(&me, CMD_BOUNCER_SESSION,
                  link,
                  "A %s %s %s %lu 0",
                  s->hs_account, s->hs_sessid,
                  cli_yxx(s->hs_client),
                  (unsigned long)s->hs_last_active);
  /* Our primary's own away state and text (W3 Task 16): the peer keeps
   * it for webpush, and decides from it should the session's primary
   * come to be one of its own while ours stays a member. */
  if (s->hs_client && MyConnect(s->hs_client))
    own_away_send(s->hs_client, link);

  /* The connection count is not on the BS C line (positional, kept as is
   * for older peers); it rides on BX U like la= and aw=.  After the BS A:
   * both lines name the session by its primary, which a copy this very
   * announcement made learns from the BS A (sent before it, the count
   * found no copy and was dropped: every relink started the copy's count
   * again). */
  if (s->hs_client && cli_user(s->hs_client) && cli_user(s->hs_client)->server)
  {
    sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link, "U %s%s :cc=%u",
                  cli_yxx(cli_user(s->hs_client)->server),
                  cli_yxx(s->hs_client), s->hs_connect_count);
    /* BS C does not update a replica that already exists: ta= does,
     * by the larger figure.  With the start of the open stretch when
     * the primary is ours (bounce_ta_value()). */
    sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link, "U %s%s :ta=%s",
                  cli_yxx(cli_user(s->hs_client)->server),
                  cli_yxx(s->hs_client),
                  bounce_ta_value(s, ta_value, sizeof(ta_value)));
  }

  /* The Keycloak user the session belongs to (a new peer's attach
   * gate and merges read it).  After BS A: the receiver files it under
   * the session whose primary BS A just resolved. */
  if (account_id_valid(s->hs_kc_id) && s->hs_client
      && cli_user(s->hs_client) && cli_user(s->hs_client)->server)
    sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link, "U %s%s :kcid=%s",
                  cli_yxx(cli_user(s->hs_client)->server),
                  cli_yxx(s->hs_client), s->hs_kc_id);

  /* Burst existing aliases via BX C so the new server learns about
   * alias Client identities before the channel BURST references
   * them as members.  Aliases are filtered out of the NICK burst
   * in s_serv.c (see `!IsBouncerAlias(acptr)` check) because
   * aliases are introduced via BX C, not N token.  Without this
   * pass, a server connecting after aliases were auto-created
   * receives channel BURST entries referring to numerics it was
   * never introduced to — the receiver logs the alias as
   * unresolvable and drops JOIN/MODE events for it. */
  bounce_announce_aliases_to(s, link, burst);
}

/** Send all local sessions as BS C messages during server BURST. */
void bounce_burst(struct Client *cptr)
{
  int i;
  struct BouncerSession *s;

  /* BS / BX are IRCv3-aware extensions — legacy peers (X3, vanilla ircu)
   * log PARSE ERROR on receipt.  No-op burst for non-aware peers. */
  if (!IsIRCv3Aware(cptr))
    return;

  /* No gate check — sessions may exist via CRFLAG_BOUNCER class even when
   * the global bouncer feature is off.  Empty hash = no-op loop. */

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      bounce_announce_session_to(s, cptr, 1);
}

/** The record a BS O grant for @a account's session @a sessid, for
 * Keycloak user @a kc ("" when the line names none), is about: a record
 * under that id whose user is not another one.  Every record under the
 * id is read, not the first only.  *@a refused is set when a record under
 * the id belongs to another Keycloak user (#309).  A clear is never
 * judged this way: it applies to every record under the id. */
static struct BouncerSession *bso_target(const char *account,
                                         const char *sessid, const char *kc,
                                         int *refused)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  struct BouncerSession *s;

  *refused = 0;
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext) {
    if (0 != strcmp(s->hs_sessid, sessid))
      continue;
    if (!bounce_rebind_kc_conflict(bounce_session_kc_id(s), kc))
      return s;
    *refused = 1;
  }
  return NULL;
}

/** Broadcast a session state change to all other servers. */
void bounce_broadcast(struct BouncerSession *session, char subcmd,
                      const char *extra)
{
  char chanbuf[512];

  switch (subcmd) {
  case 'C': /* Create */
    build_channel_string(session, chanbuf, sizeof(chanbuf));
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION,
                          NULL,
                          "C %s %s %s active %Tu %u %Tu :%s",
                          session->hs_account, session->hs_sessid,
                          session->hs_token, session->hs_created,
                          session->hs_attach_count,
                          session->hs_total_active,
                          chanbuf);
    break;

  case 'A': /* Attach */
  {
    /* Per redesign C.3 + B.1: extended BS A carries the attaching
     * connection's per-conn last_active + caps.  Look up the matching
     * alias entry in hs_aliases by full numeric (our YY + extra XXX);
     * if found, use ba_last_active + ba_caps.  Otherwise treat as a
     * primary attach — use session-level hs_last_active, caps=0. */
    time_t la = session->hs_last_active;
    unsigned int caps = 0;
    if (extra && *extra) {
      char full_numeric[6];
      int i;
      ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                    cli_yxx(&me), extra);
      for (i = 0; i < session->hs_alias_count; i++) {
        if (0 == strcmp(session->hs_aliases[i].ba_numeric, full_numeric)) {
          la = session->hs_aliases[i].ba_last_active;
          caps = session->hs_aliases[i].ba_caps;
          break;
        }
      }
    }
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION,
                          NULL,
                          "A %s %s %s %lu %x",
                          session->hs_account, session->hs_sessid,
                          extra ? extra : "",
                          (unsigned long)la, caps);
    bounce_emit_session_kc_id(session);
    /* The figures the session's hold is earned from, behind every BS A
     * of a primary of ours: a copy that learned its primary from that
     * line files the count under it, and a login that took the session
     * over while it registered (bounce_attach() from registration) has
     * had no numeric to be named by until its N, which this BS A
     * follows.  A BS A of ours is also where a stretch opens (a create,
     * an attach, a revive): the attached time goes with its start, so
     * the other servers show the hold this one shows. */
    if (extra && extra[0] && session->hs_client && MyConnect(session->hs_client)
        && 0 == strcmp(cli_yxx(session->hs_client), extra))
      bounce_emit_hold_inputs(session);
    /* The primary's own away state and text (W3 Task 16), after the BS A
     * that names it: a state set before the session existed was never
     * reported (bounce_note_away_state() skips an account with no
     * session), and the other servers keep it for webpush and for the
     * day the session's primary is one of theirs while ours stays. */
    if (extra && session->hs_client && MyConnect(session->hs_client)
        && 0 == strcmp(cli_yxx(session->hs_client), extra))
      own_away_send(session->hs_client, NULL);
    break;
  }

  case 'D': /* Detach */
    build_channel_string(session, chanbuf, sizeof(chanbuf));
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION,
                          NULL,
                          "D %s %s %s %Tu :%s",
                          session->hs_account, session->hs_sessid,
                          session->hs_ghost_numeric,
                          session->hs_disconnect_time,
                          chanbuf);
    break;

  case 'X': /* Destroy */
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION,
                          NULL,
                          "X %s %s",
                          session->hs_account, session->hs_sessid);
    break;

  case 'U': /* Update */
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION,
                          NULL,
                          "U %s %s %s",
                          session->hs_account, session->hs_sessid,
                          extra ? extra : "");
    break;

  case 'O': /* Oper grant set/clear.  @a extra is the opername; pass
             * NULL or empty to clear.  Receivers apply the grant to
             * any local session members and persist it on the local
             * session record so server-restart restores it. */
    if (extra && *extra) {
      /* The grant names the Keycloak user it is for (#309): a server whose
       * record under this id belongs to another user leaves it alone.
       * That is the user the grant was made for (hs_oper_kc_id, which
       * every writer of the grant sets), not whoever the session answers
       * for now. */
      const char *kc = session->hs_oper_kc_id;

      sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION,
                            NULL,
                            "O %s %s %Tu %s%s%s",
                            session->hs_account, session->hs_sessid,
                            session->hs_oper_granted_at, extra,
                            kc[0] ? " kcid=" : "", kc);
    } else
      /* A clear names nobody: it is applied to every record under the id
       * (failing closed; a user it did not concern opers again). */
      sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION, NULL, "O %s %s",
                               session->hs_account, session->hs_sessid);
    break;
  }
}

/** Our held copy of @a s yields to @a peer, the live primary of the same
 * session on the server @a sptr, behind our link @a cptr (the live copy
 * wins, user 2026-10-24).  The caller has decided that it yields
 * (bounce_same_session_yields(), bounce_bsa_yields()): at the peer's BS C
 * when its copy is live there, or at its BS A when its copy goes live.
 *
 * The primary slot takes the peer's primary first (account and Keycloak
 * checked): a refused install yields nothing.  Then our record is
 * active, follows the peer's primary (origin, numeric), and is no longer
 * persisted; our session's live connections follow the peer's primary,
 * and the aware links learn ours as its aliases (a link that knew them as
 * the ghost's re-files them).  An alias carries its primary's nick, and the
 * peer's primary may have another one: a local alias takes it, its own
 * socket told first (":old!user@host NICK new").  Last our ghost leaves
 * as a held ghost does: BX X toward the aware links, a Q toward the
 * legacy ones, which know the peer's primary by its own N.
 *
 * Burst-order invariant (see project_bx_r_yield_burst_order): by the
 * time we process the peer's BS C or BS A, our own N for the ghost has
 * already shipped over the same link, so the peer has it as a Client; the
 * exit's normal Q/BX X cleans that up (suppressing it, formerly via
 * FLAG_KILLED, left a stale ghost in NAMES).
 *
 * @param[in,out] s    Our record of the session.
 * @param[in]     peer The peer's live primary of it.
 * @param[in]     cptr The link the announcement came over.
 * @param[in]     sptr The server that announced it.
 * @param[in]     site "BS C" or "BS A", for the log.
 * @return 1 if our copy yielded, 0 if nothing changed.
 */
static int bounce_held_copy_yields(struct BouncerSession *s,
                                   struct Client *peer, struct Client *cptr,
                                   struct Client *sptr, const char *site)
{
  struct Client *ours = s->hs_client;
  struct Client *ghost = (ours && MyConnect(ours) && IsBouncerHold(ours))
                         ? ours : NULL;

  if (!bounce_hs_client_assign_checked(s, peer, site)) {
    log_write(LS_USER, L_INFO, 0,
              "Bouncer reconcile: not yielding held session %s to %s: "
              "its primary %s could not be installed", s->hs_sessid,
              cli_name(sptr), cli_name(peer));
    return 0;
  }
  log_write(LS_USER, L_INFO, 0,
            "Bouncer reconcile: held session %s of %s yields to %s's "
            "live primary %s%s%s (%s)", s->hs_sessid, s->hs_account,
            cli_name(sptr), cli_name(peer), ghost ? "; ghost " : "",
            ghost ? cli_name(ghost) : "", site);
  /* The peer's primary is the session's face here now, a face our legacy
   * links know by its own N (our ghost leaves them by Q): it keeps its own
   * away, as they show it, and the record follows it (fix round 2, A-1).
   * The holder's restatement at its away barrier's PONG reconciles. */
  face_keeps_shown_away(s, peer, peer);
  if (t_active(&s->hs_hold_timer))
    timer_del(&s->hs_hold_timer);
  s->hs_state = BOUNCE_ACTIVE;
  s->hs_disconnect_time = 0;
  /* A merge is never activity: our copy's clock is a real observation
   * and stays (never past our clock; unknown stays unknown, never
   * "now", which an la= could not lower).  The holder's next la=
   * or BS A raises it (a promoter's la= follows its BX P); until then
   * the two copies can differ (registered: split-merge agreement). */
  s->hs_last_active =
    (time_t)bounce_la_clamp((long)s->hs_last_active, (long)CurrentTime);
  s->hs_restore_pending = 0;
  bounce_hold_reason_done(s, 0);
  ircd_strncpy(s->hs_origin, cli_yxx(cli_user(peer)->server),
               sizeof(s->hs_origin));
  ircd_strncpy(s->hs_ghost_numeric, cli_yxx(peer),
               sizeof(s->hs_ghost_numeric));
  /* The peer's copy is live. */
  bounce_peer_holding_clear(s, sptr);
  /* The persisted record was of our ghost. */
  bounce_db_del(s->hs_sessid);
  /* Our figures, under the peer's primary, once this line has gone on. */
  bounce_owe_hold_inputs(s);

  /* Every device of our copy follows the peer's primary (T12-2): renamed
   * with it, filed and announced; before the ghost's exit, so its BX X
   * follows their BX C. */
  bounce_repoint_aliases(ours, peer, s, BOUNCE_REPOINT_ANNOUNCE);

  if (ghost)
    exit_client(cptr, ghost, &me, "Bouncer session moved");
  /* A restored ghost held burst gates; the release runs after this line. */
  bounce_schedule_gate_release();
  return 1;
}

/** Our legacy links' face of @a s that no client here stands behind any
 * more (hs_crossed_face): retracted toward them, as a QUIT from it, when
 * the session ends.  Raw, since the face has no Client here; a stock
 * server drops a QUIT from a numeric it does not know, so a link that
 * never held it loses nothing. */
static void bounce_retract_crossed_face(struct BouncerSession *s,
                                        const char *reason)
{
  struct DLink *dlp;

  if (!s || !s->hs_crossed_face[0])
    return;
  for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
    struct Client *peer = dlp->value.cptr;

    if (!peer || !IsServer(peer)
        || !bounce_legacy_link_knows(IsIRCv3Aware(peer), IsBurstGated(peer), 0))
      continue;
    sendrawto_one(peer, "%s %s :%s", s->hs_crossed_face, TOK_QUIT, reason);
    Debug((DEBUG_INFO, "Bouncer: legacy face %s of %s's session %s retracted "
           "toward %s at its end", s->hs_crossed_face, s->hs_account,
           s->hs_sessid, cli_name(peer)));
  }
  crossed_note_clear(s);
}

/** The primary a record of ours kept for a crossed promote leaves
 * (hs_crossed_face): the holder ended the session (BS X), or never
 * decided (the backstop).  Its own server let it go already, silently,
 * so it leaves here as a session end does -- our users see it quit (one
 * msgid for the QUIT and its history row), WATCH and MONITOR see it go
 * -- with no QUIT toward the network (FLAG_KILLED, as for a client a KILL
 * from elsewhere removes); our legacy links lose the face they hold for
 * it (bounce_retract_crossed_face()). */
static void crossed_primary_leaves(struct BouncerSession *s, struct Client *link,
                                   struct Client *killer, const char *reason)
{
  struct Client *p = s->hs_client;

  /* Only the primary the note kept: a client another path put in the slot
   * since (a split's promote, a relink's install) is not this exit's. */
  switch (crossed_state(s)) {
  case BOUNCE_NOTE_NONE:
    return;
  case BOUNCE_NOTE_STALE:
    /* No path that replaces the slot leaves the note behind (a promote
     * renumbers the face, an install retracts it): nothing stands behind
     * the face our legacy links hold.  Retracted, then dropped. */
    bounce_retract_crossed_face(s, reason);
    return;
  case BOUNCE_NOTE_KEPT:
    break;
  }
  bounce_retract_crossed_face(s, reason);
  if (!p || !IsUser(p) || MyConnect(p) || IsBouncerAlias(p))
    return;
  log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session %s ended; its primary "
            "%s%s (%s), kept here since its promote crossed its device's "
            "exit, leaves", s->hs_account, s->hs_sessid,
            cli_yxx(cli_user(p)->server), cli_yxx(p), cli_name(p));
  /* The order is load-bearing: no record may name p as its primary when
   * its FLAG_KILLED exit runs, or exit_one_client() takes the exit for a
   * KILL of that session and tears the whole session down (every device,
   * everywhere).  Every record that names it lets go of it first -- this
   * one, and any other (two records can name one client). */
  s->hs_client = NULL;
  bounce_null_hs_client_pointing_at(p);
  assert(!record_names_primary(p));
  SetFlag(p, FLAG_KILLED);
  exit_client(link, p, killer, reason);
}

/** The record of ours whose noted crossed face is @a face; NULL if none. */
static struct BouncerSession *crossed_record_for(const char *face)
{
  struct BouncerSession *s;
  int i;

  if (!face || strlen(face) != 5)
    return NULL;
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      if (s->hs_crossed_face[0] && 0 == strcmp(s->hs_crossed_face, face))
        return s;
  return NULL;
}

/** The backstop for a crossed promote whose holder never decides (an
 * older build, or a lost line): after ORPHAN_WAIT_MAX the record ends
 * here -- its devices here, its kept primary, its noted face -- as the
 * holder's BS X would have ended it.  No BS X: this server does not hold
 * the session. */
static struct Timer crossed_timer;

static void bounce_crossed_backstop(struct Event *ev)
{
  struct BouncerSession *s, *next;
  time_t wait = 0;
  int i;

  if (ev_type(ev) != ET_EXPIRE)
    return;
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (s = tokenHash[i]; s; s = next) {
      next = s->hs_tnext;
      switch (bounce_crossed_backstop_action(s->hs_crossed_face[0] != '\0',
                                             crossed_is_kept(s, s->hs_client),
                                             (long)(CurrentTime - s->hs_crossed_at),
                                             ORPHAN_WAIT_MAX)) {
      case BOUNCE_BACKSTOP_NONE:
        continue;
      case BOUNCE_BACKSTOP_DROP:
        /* Another client holds the slot now (a split's promote, a
         * relink): the note is not about it; nothing ends.  The face our
         * legacy links hold for the kept primary has nothing behind it
         * (every path that replaces the slot handles a note it finds):
         * retracted, then dropped. */
        Debug((DEBUG_INFO, "Bouncer: crossed-promote note of %s's session "
               "%s dropped: its primary is no longer the kept one",
               s->hs_account, s->hs_sessid));
        bounce_retract_crossed_face(s, "Bouncer session ended");
        continue;
      case BOUNCE_BACKSTOP_WAIT:
      {
        time_t left = ORPHAN_WAIT_MAX - (CurrentTime - s->hs_crossed_at);
        if (!wait || left < wait)
          wait = left;
        continue;
      }
      case BOUNCE_BACKSTOP_END:
        break;
      }
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session %s: its holder "
                "did not decide within %d s of a crossed promote; it ends "
                "here", s->hs_account, s->hs_sessid, ORPHAN_WAIT_MAX);
      if (s->hs_client && cli_user(s->hs_client)) {
        struct Client *p = s->hs_client;
        bounce_bsx_end_devices(s, cli_user(p)->server, s->hs_sessid);
        crossed_primary_leaves(s, cli_from(p), &me, "Bouncer session ended");
      }
      bounce_destroy(s);
    }
  }
  /* Inside the callback: timer_chg() re-queues it once we return. */
  if (wait)
    timer_chg(&crossed_timer, TT_RELATIVE, wait);
}

/** Note the face @a face our legacy links now hold for @a s's kept
 * primary, and arm the backstop. */
static void crossed_note(struct BouncerSession *s, const char *face,
                         const char *kept)
{
  ircd_strncpy(s->hs_crossed_face, face, sizeof(s->hs_crossed_face));
  ircd_strncpy(s->hs_crossed_kept, kept, sizeof(s->hs_crossed_kept));
  s->hs_crossed_at = CurrentTime;
  if (!t_active(&crossed_timer))
    timer_add(timer_init(&crossed_timer), bounce_crossed_backstop, NULL,
              TT_RELATIVE, ORPHAN_WAIT_MAX);
}

/** When a login the chooser told to wait on @a s (BOUNCE_CHOOSE_WAIT)
 * stops waiting: for a primary kept for a crossed promote, once the
 * backstop has run (the holder decides before it: M-2); else at the end
 * of a fresh announcement's wait for its BS A (I-1). */
static time_t session_wait_until(struct BouncerSession *s)
{
  if (crossed_state(s) == BOUNCE_NOTE_KEPT)
    return s->hs_crossed_at + ORPHAN_WAIT_MAX + 1;
  return s->hs_announced + BOUNCE_ANNOUNCED_WAIT;
}

/** Does a login still wait on @a s?  Its announced primary is not named
 * yet, or its primary is still the one kept for a crossed promote. */
static int session_still_waits(struct BouncerSession *s)
{
  return s && ((!s->hs_client && s->hs_announced)
               || crossed_state(s) == BOUNCE_NOTE_KEPT);
}

/** A BS X from @a sender ends our record @a s of the session @a sessid
 * (its destroy branch: no primary of ours holds it).  The holder decided,
 * and the session's devices here end with it: a device has no nick of
 * its own, and left behind it would be connected but invisible.  Only
 * the session the holder ended (bounce_bsx_ends_device()): a device of
 * our record's own copy -- on its roster, or following its primary --
 * under that id, of its Keycloak user, following the sender's face. */
static void bounce_bsx_end_devices(struct BouncerSession *s,
                                   struct Client *sender, const char *sessid)
{
  struct Client *primary = s->hs_client;
  int sender_holds = !primary
                     || (cli_user(primary) && cli_user(primary)->server == sender);
  int i;

  for (i = 0; i <= HighestFd; i++) {
    struct Client *a = LocalClientArray[i];
    struct Client *ap;

    if (!a || !IsUser(a) || !IsBouncerAlias(a) || !cli_user(a)
        || HasFlag(a, FLAG_CLOSING))
      continue;
    ap = cli_user(a)->alias_primary;
    if (!session_roster_has(s, a) && !(primary && ap == primary))
      continue;
    if (!bounce_bsx_ends_device(sender_holds, session_alias_is_own(s, a),
                                !ap || (cli_user(ap) && cli_user(ap)->server == sender),
                                0 == strcmp(cli_session_id(a), sessid),
                                bounce_rebind_kc_conflict(bounce_session_kc_id(s),
                                                          cli_user(a)->kc_id)))
      continue;
    log_write(LS_USER, L_INFO, 0, "Bouncer: %s ended %s's session %s; its "
              "device %s%s (%s) here ends with it", cli_name(sender),
              s->hs_account, sessid, cli_yxx(&me), cli_yxx(a), cli_name(a));
    exit_client(a, a, &me, "Bouncer session ended");
  }
}

/** Does every server from @a home up to our own link read a carried
 * member end (BS E)?  Each must have announced the hold mark (flag H). */
static int bounce_route_reads_carry(struct Client *home)
{
  struct Client *s;
  int hops = 0;

  for (s = home; s && IsServer(s) && !IsMe(s); s = cli_serv(s)->up) {
    if (!IsHoldMark(s) || ++hops > BOUNCE_MAX_SERVER_DEPTH)
      return 0;
    if (cli_serv(s)->up && IsMe(cli_serv(s)->up))
      return 1;
  }
  return 0;
}

/** The name of a member end, for log lines. */
static const char *member_end_name(enum bounce_member_end how)
{
  switch (how) {
  case BOUNCE_MEMBER_END_HOLD_OFF:
    return "hold off";
  case BOUNCE_MEMBER_END_DETACH:
    return "detach";
  case BOUNCE_MEMBER_END_RESET:
    return "reset";
  case BOUNCE_MEMBER_END_DISCONNECT:
    break;
  }
  return "disconnect";
}

/** A record of @a s that knows its primary only by the ghost numeric its
 * holder announced (BS D before the ghost resolved here) has it resolved,
 * so a member's end goes to that holder rather than reading the record as
 * held by nobody.  The numeric is the announcing server's: the server
 * that announced the session holding (hs_peer_holding), else the recorded
 * origin; a full YYXXX is taken as it is.  Only a client that can be the
 * primary is installed (bounce_member_end_resolve_admits(): no alias, no
 * roster member, nothing of ours but this session's own held ghost),
 * through the account- and Keycloak-checked install. */
static void member_end_resolve(struct BouncerSession *s)
{
  const char *yy;
  char full[6];
  struct Client *c;

  if (!s || s->hs_client || !s->hs_ghost_numeric[0])
    return;
  if (strlen(s->hs_ghost_numeric) == 5)
    ircd_strncpy(full, s->hs_ghost_numeric, sizeof(full));
  else {
    yy = (s->hs_peer_holding[0] && FindNServer(s->hs_peer_holding))
         ? s->hs_peer_holding : s->hs_origin;
    ircd_snprintf(0, full, sizeof(full), "%s%s", yy, s->hs_ghost_numeric);
  }
  c = findNUser(full);
  if (!c || !IsUser(c) || !cli_user(c))
    return;
  if (!bounce_member_end_resolve_admits(IsBouncerAlias(c),
                                        session_roster_has(s, c),
                                        MyConnect(c) ? 1 : 0,
                                        MyConnect(c) && IsBouncerHold(c)
                                          && bounce_in_session_by_id(s, c))) {
    Debug((DEBUG_INFO, "Bouncer: %s's session %s: the announced ghost %s is "
           "no primary to install", s->hs_account, s->hs_sessid, full));
    return;
  }
  bounce_hs_client_assign_checked(s, c, "member end");
}

/** Facts about @a s's primary for a member's end: there is one (a user on
 * a server we know), and whether it is ours (live or a held ghost).  A
 * mirror whose primary is known only by its ghost numeric (an announced
 * held copy whose ghost was not resolved yet) has it resolved first, as
 * an attach does: unresolved, the record would read as held by nobody
 * and end here. */
static void member_end_primary(struct BouncerSession *s, int *has, int *ours)
{
  struct Client *p;

  member_end_resolve(s);
  p = s ? s->hs_client : NULL;
  *has = p && IsUser(p) && cli_user(p) && cli_user(p)->server;
  *ours = *has && MyConnect(p) && !IsBouncerAlias(p);
}

/** A member's end of @a s, decided here (bounce_end_route(): we hold the
 * session, nobody does, or its holder would drop the carry and our copy
 * ends).  The record and every copy of it go (BS X: their servers end
 * the session's devices there), every device of ours that follows its
 * primary goes with it, and the primary as bounce_end_primary() says.
 * A live @a cptr is never exited here; a held ghost named as @a cptr
 * leaves with the session, so its caller runs the end once it is done
 * with it (see bounce_member_end()). */
static void bounce_end_here(struct BouncerSession *s, struct Client *caller,
                            struct Client *cptr, enum bounce_member_end how,
                            const char *reason)
{
  const char *why = (reason && *reason) ? reason : "Bouncer session ended";
  const char *device_why = how == BOUNCE_MEMBER_END_RESET
                           ? why : "Bouncer session ended";
  const char *ghost_why = why;
  char ended[BOUNCER_SESSID_LEN];
  char account[ACCOUNTLEN + 1];
  char hold_reason[sizeof(s->hs_hold_reason)];
  struct Client *primary;
  int has, ours, held, i;

  member_end_primary(s, &has, &ours);
  primary = s->hs_client;
  held = ours && IsBouncerHold(primary);
  ircd_strncpy(ended, s->hs_sessid, sizeof(ended));
  ircd_strncpy(account, s->hs_account, sizeof(account));
  /* A primary held only for the moment a device takes over (a brief hold,
   * or a promote already scheduled) is the user's disconnect itself: if
   * the session ends meanwhile, its quit is that disconnect's, as at the
   * hold's own end.  A RESET-kind end keeps its own reason. */
  if (held && how != BOUNCE_MEMBER_END_RESET && s->hs_hold_reason[0]
      && (s->hs_hold_brief || t_active(&s->hs_promote_timer))) {
    ircd_strncpy(hold_reason, s->hs_hold_reason, sizeof(hold_reason));
    ghost_why = hold_reason;
  }

  /* The connection being handled is its own command's to exit (a RESET
   * exits its caller last) or the orphan sweep's: off the roster, a
   * KILL-class end of the session does not exit it. */
  if (how == BOUNCE_MEMBER_END_RESET && cptr && cptr != primary
      && MyConnect(cptr) && IsBouncerAlias(cptr) && session_roster_has(s, cptr))
    session_roster_leave(s, cptr);

  /* Every device of ours that follows the primary, filed on the roster or
   * not: a device has no nick of its own and cannot carry on outside a
   * session.  Each exit takes it off the record. */
  for (i = 0; primary && i <= HighestFd; i++) {
    struct Client *a = LocalClientArray[i];

    if (!a || a == primary || !IsUser(a) || !IsBouncerAlias(a) || !cli_user(a)
        || HasFlag(a, FLAG_CLOSING) || cli_user(a)->alias_primary != primary)
      continue;
    /* Only a device of this session (bounce_end_takes_device()): filed on
     * its roster or carrying its id, and of its Keycloak user. */
    if (!bounce_end_takes_device(session_roster_has(s, a),
                                 0 == strcmp(cli_session_id(a), ended),
                                 bounce_rebind_kc_conflict(bounce_session_kc_id(s),
                                                           cli_user(a)->kc_id)))
      continue;
    if (a == cptr) {
      /* The connection being handled is never exited under its own
       * command: with no primary, the orphan sweep ends it once the
       * command is done (unless the command exits it first). */
      session_roster_leave(s, a);
      alias_set_primary(a, NULL);   /* arms the sweep */
      bounce_give_own_sessid(a, ended);
      continue;
    }
    log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session %s ends here (%s); "
              "its device %s%s (%s) ends with it", account, ended, why,
              cli_yxx(&me), cli_yxx(a), cli_name(a));
    exit_client(a, a, &me, device_why);
  }

  /* A primary kept here for a crossed promote leaves with the session (its
   * own server let it go already); a stale note's face is retracted. */
  if (s->hs_crossed_face[0]) {
    crossed_primary_leaves(s, primary ? cli_from(primary) : NULL, &me, why);
    if (s->hs_client != primary)
      primary = NULL, has = ours = held = 0;
  }

  if (how == BOUNCE_MEMBER_END_RESET)
    /* Every device left on the roster, everywhere; BS X; the record. */
    bounce_kill_session(s, why);
  else {
    /* The primary is let go first so no exit below operates on the
     * record; BS X; the record (bounce_destroy() retracts a noted face). */
    s->hs_client = NULL;
    bounce_broadcast(s, 'X', NULL);
    bounce_destroy(s);
  }
  s = NULL;

  switch (bounce_end_primary(how, ours, held, primary && primary == cptr)) {
  case BOUNCE_END_PRIMARY_STAYS:
  case BOUNCE_END_PRIMARY_ASKED:
    bounce_give_own_sessid(primary, ended);
    break;
  case BOUNCE_END_PRIMARY_EXITS:
    log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session %s ends here (%s); "
              "its %sprimary %s leaves with it", account, ended, why,
              held ? "held " : "", cli_name(primary));
    /* A held ghost leaves as a user does, with its QUIT. */
    if (held)
      ClearBouncerHold(primary);
    exit_client(primary, primary, &me, held ? ghost_why : why);
    break;
  case BOUNCE_END_PRIMARY_REMOTE:
    if (has && how == BOUNCE_MEMBER_END_RESET)
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session %s ends here "
                "(%s); its primary %s is %s's to exit", account, ended, why,
                cli_name(primary), cli_name(cli_user(primary)->server));
    break;
  }
  /* The connection that asked, carrying on outside the session (a device
   * of it was left for the sweep above). */
  if (caller && caller == cptr && caller != primary && !IsBouncerAlias(caller))
    bounce_give_own_sessid(caller, ended);
}

/** The side effects of a member's end @a how of @a s that this server, its
 * holder, has accepted from the server the end was issued on (which
 * applied none, bounce_end_asker_applies()): the hold preference to 0 the
 * way BOUNCER SET HOLD off writes it -- the account's stamped row, every
 * client of the account, and every server by "MD =account" (the primary's
 * account, or the record's when it has no primary, or with @a by_account:
 * a primary that is leaving) -- and, for a DETACH, the account's webpush
 * subscriptions forgotten.  Before the session ends. */
static void bounce_end_apply_side_effects(struct BouncerSession *s,
                                          enum bounce_member_end how,
                                          int by_account)
{
  unsigned int fx = bounce_end_side_effects(how);
  struct Client *p = by_account ? NULL : s->hs_client;

  if (fx & BOUNCE_END_FX_HOLD_OFF) {
    /* One stamped account write (metadata_account_write): the store,
     * every client of the account here (local or remote, the primary
     * among them), and every fork peer by "MD =account", which applies
     * it to every client of the account there -- the primary wherever it
     * actually lives.  p (s->hs_client) may be a REMOTE primary -- this
     * function is the holder's side, and the holder is not necessarily
     * the primary's home server -- so never p's nick: the nick-target
     * origin guard in ms_metadata drops a nick-form MD at every peer
     * unless it comes from that nick's own server.  The account is the
     * primary's when it has one, else the record's (no primary, or one
     * that is leaving: @a by_account). */
    const char *account = (p && IsUser(p) && IsAccount(p) && cli_account(p)[0])
                          ? cli_account(p) : s->hs_account;

    metadata_account_write(&me, account, "draft/persistence/hold", "0",
                           METADATA_VIS_PRIVATE);
  }
  if (fx & BOUNCE_END_FX_WEBPUSH_FORGET)
    webpush_forget_account(s->hs_account);
}

/** A member's end of @a s goes to its holder, the server of its primary
 * @a primary (bounce_end_route()): nothing changes here until the holder
 * ends the session (its BS X ends the session's devices here). */
static void bounce_end_carry(struct BouncerSession *s, struct Client *primary,
                             struct Client *caller, enum bounce_member_end how,
                             const char *reason)
{
  const char *why = (reason && *reason) ? reason : "Bouncer session ended";

  log_write(LS_USER, L_INFO, 0, "Bouncer: %s ends %s's session %s (%s); its "
            "holder %s decides", caller ? cli_name(caller) : cli_name(&me),
            s->hs_account, s->hs_sessid, member_end_name(how),
            cli_name(cli_user(primary)->server));
  sendcmdto_one(&me, CMD_BOUNCER_SESSION, primary, "E %s %s %c :%s",
                s->hs_account, s->hs_sessid, bounce_member_end_letter(how),
                why);
}

/** See include/bouncer_session.h. */
enum bounce_end_route bounce_member_end_route(struct BouncerSession *s)
{
  int has, ours;

  if (!s)
    return BOUNCE_ROUTE_HERE;
  member_end_primary(s, &has, &ours);
  return bounce_end_route(has, ours, has && !ours
                          && bounce_route_reads_carry(cli_user(s->hs_client)->server));
}

/** See include/bouncer_session.h. */
enum bounce_end_route bounce_member_end(struct BouncerSession *s,
                                        struct Client *caller,
                                        struct Client *cptr,
                                        enum bounce_member_end how,
                                        const char *reason)
{
  enum bounce_end_route route;
  int has, ours;

  if (!s)
    return BOUNCE_ROUTE_HERE;
  member_end_primary(s, &has, &ours);
  route = bounce_end_route(has, ours, has && !ours
                           && bounce_route_reads_carry(cli_user(s->hs_client)->server));
  if (route == BOUNCE_ROUTE_CARRY)
    bounce_end_carry(s, s->hs_client, caller, how, reason);
  else
    bounce_end_here(s, caller, cptr, how, reason);
  return route;
}

/** Handle incoming BS P10 message from another server.
 *
 * Subcommands:
 *   BS C <account> <sessid> <token> <state> <created> [<disconnect-time>] :<channels>
 *   BS A <account> <sessid> <client-numeric>
 *   BS D <account> <sessid> <disconnect-time> :<channels>
 *   BS X <account> <sessid>
 *   BS E <account> <sessid> <D|O|T|R> :<reason>  (a member's end, carried to
 *        the session's holder; fork-only, toward links with flag H)
 *   BS U <account> <sessid> <field>=<value>
 *   BS O <account> <sessid> [<granted_at> <opername>]  (oper grant set/clear)
 *   BS T <account> <sessid> <new-origin>  (session ownership transfer)
 */
int bounce_handle_bs(struct Client *cptr, struct Client *sptr,
                     int parc, char *parv[])
{
  const char *subcmd;
  const char *account;
  const char *sessid;
  struct BouncerSession *session;
  struct AccountSessions *as;

  if (parc < 4)
    return 0;

  subcmd = parv[1];
  account = parv[2];
  sessid = parv[3];

  switch (subcmd[0]) {
  case 'C': /* Create */
  {
    const char *token;
    const char *state_str;
    const char *channels;
    time_t created;
    time_t disconnect_time = 0;
    unsigned int attach_count = 0;
    time_t total_active = 0;
    time_t hold_time;
    int is_holding;
    int reannounced = 0;

    if (parc < 7)
      return 0;

    token = parv[4];
    state_str = parv[5];
    created = (time_t)atol(parv[6]);
    is_holding = (0 == ircd_strcmp(state_str, "holding"));

    /* Parse variable-position params depending on state.
     * Trailing param (parv[parc-1]) is always channels.
     * Holding: created disconnect_time [attach_count total_active] :channels
     * Active:  created [attach_count total_active] :channels
     */
    if (is_holding) {
      if (parc >= 8)
        disconnect_time = (time_t)atol(parv[7]);
      if (parc >= 10) {
        attach_count = (unsigned int)atol(parv[8]);
        total_active = (time_t)atol(parv[9]);
      }
    } else {
      if (parc >= 9) {
        attach_count = (unsigned int)atol(parv[7]);
        total_active = (time_t)atol(parv[8]);
      }
    }

    /* Channel list is the trailing parameter */
    channels = parv[parc - 1];

    /* Reconcile against an existing local session for the same token.
     *
     * One session, held here and live on the peer: a restart restored
     * our ghost from MDBX while the peer had the session live, or our
     * primary's socket dropped during a split while the peer promoted an
     * alias of it, and the user's nick there moved on (a same-nick
     * meeting is decided at N time).  The live copy wins (user,
     * 2026-10-24), whichever server either record names as the session's
     * origin -- that only says where it was created or last moved.  Our
     * ghost leaves, and our record follows the peer's primary, which the
     * burst introduced before this BS C: our aliases become its aliases.
     * Without the yield both faces stay up, and our hold expiry ends the
     * session under the live user.
     *
     * It yields only to a primary we can see under this session's id, so
     * a primary this server refused at N time (a same-nick meeting it
     * kept) never takes the session from our ghost afterwards; never to a
     * different Keycloak user (kept apart, user 2026-10-23); and never
     * with a live primary of ours (bounce_same_session_yields()).
     *
     * Same-state replicas (both holding or both active) are simple
     * dedup: keep what we have.
     *
     * A record of ours with the same id under another token is the same
     * session too: two copies that met with two ids converged on one at
     * an earlier burst (the rename keeps each record's own token), and
     * every later burst announces each under the one id.  It goes through
     * the same rules -- else a held copy of ours never yields to the
     * peer's live one there, and the post-burst reconcile, not told the
     * peer's copy is held, demotes our live primary into it. */
    {
      struct BouncerSession *existing = bounce_find_by_token(token);
      int same_id = 0;
      if (!existing) {
        existing = bounce_find_by_token_sessid(account, sessid);
        same_id = existing != NULL;
      }
      if (existing) {
        struct Client *ours = existing->hs_client;
        struct Client *peer = bounce_peer_session_primary(cptr, account, sessid);
        int ours_live = ours && MyConnect(ours) && !IsBouncerHold(ours);
        int kc_conflict = peer && bounce_rebind_kc_conflict(
                                    bounce_session_kc_id(existing),
                                    cli_user(peer)->kc_id);

        /* The peer's copy, as the post-burst reconcile reads it: held
         * there, or not (bounce_peer_holds). */
        if (is_holding)
          bounce_peer_holding_note(existing, sptr, cptr);
        else
          bounce_peer_holding_clear(existing, sptr);

        if (existing->hs_state == BOUNCE_HOLDING && !is_holding
            && session_has_local_holder(existing)
            && !bounce_same_session_yields(1, ours_live, 1, peer != NULL,
                                           kc_conflict)) {
          log_write(LS_USER, L_INFO, 0,
                    "Bouncer reconcile: not yielding held session %s to %s: %s",
                    sessid, cli_name(sptr),
                    ours_live ? "its primary is live here"
                    : kc_conflict ? "Keycloak ids differ"
                    : "its live primary is not known here");
        }
        if (bounce_same_session_yields(existing->hs_state == BOUNCE_HOLDING
                                         && session_has_local_holder(existing),
                                       ours_live, !is_holding, peer != NULL,
                                       kc_conflict))
          bounce_held_copy_yields(existing, peer, cptr, sptr, "BS C");
        /* A copy announced under its own token goes on, as it always has
         * (a server behind us may not have it). */
        if (same_id)
          goto bsc_forward;
        return 0;
      }
    }

    /* Cross-sessid convergence: if we have an existing local session
     * for this account with a DIFFERENT sessid, don't create a
     * duplicate.  Instead, deterministically pick a winning sessid
     * (the lower by strcmp -- on the base64 form, so not always the older
     * UUID v7; both ends compare the same strings) and rename our local
     * session to that sessid if peer's wins.
     * Both sides see the same sessids, both compute the same winner,
     * both end up agreeing on a single sessid for the logical session.
     *
     * Per redesign D.3: convergence is deterministic — same inputs +
     * same algorithm → same answer on both sides.  No coordination
     * protocol needed. */
    {
      struct AccountSessions *as_existing =
          bounce_find_by_account(account);
      if (as_existing && as_existing->as_sessions) {
        struct BouncerSession *local, *s2;
        struct BouncerSession *followed = NULL, *held_here = NULL;
        /* The announced session's primary, introduced earlier from the
         * announcing side under this id (the burst sends users before
         * sessions); NULL outside a burst, where a fresh session's BS C
         * goes out before its primary's N. */
        struct Client *peer = bounce_peer_session_primary(cptr, account, sessid);
        enum bounce_session_outcome outcome;

        /* The record the announcement is compared with
         * (bounce_bsc_compare_with): one that carries the id already
         * (it took it before: nothing to converge); else the one whose
         * primary is the announced session's primary (a merge at N time
         * made ours its connections); else the first one we hold here;
         * else the first.  The account's first record, whatever it was,
         * compared the peer's session with another of ours once an
         * account had two. */
        if (peer) {
          followed = bounce_session_of_primary(peer);
          if (followed && followed->hs_client != peer)
            followed = NULL;
        }
        for (s2 = as_existing->as_sessions; s2 && !held_here; s2 = s2->hs_anext)
          if (session_has_local_holder(s2))
            held_here = s2;
        switch (bounce_bsc_compare_with(
                  bounce_find_by_token_sessid(account, sessid) != NULL,
                  followed != NULL, held_here != NULL)) {
        case BOUNCE_BSC_SAME_ID:
          goto bsc_forward;
        case BOUNCE_BSC_FOLLOWED:
          local = followed;
          break;
        case BOUNCE_BSC_HELD_HERE:
          local = held_here;
          break;
        case BOUNCE_BSC_FIRST:
        default:
          local = as_existing->as_sessions;
          break;
        }

        /* A session of a different Keycloak user (the account was
         * recreated while the network was split) is neither merged into
         * ours nor retires it, and is not mirrored here (user,
         * 2026-10-23).  BS C carries no id: the peer session's primary,
         * introduced earlier in the burst, does.  The peer does the same
         * with ours.  Outside a burst a fresh session's BS C goes out
         * before its primary's N, so this finds nothing; what follows
         * then retires a held session of ours (ending it, not tying it)
         * or renames by age -- neither re-ties an id. */
        if (peer && bounce_rebind_kc_conflict(bounce_session_kc_id(local),
                                              cli_user(peer)->kc_id)) {
          log_write(LS_USER, L_INFO, 0,
                    "BS C: %s's session %s from %s belongs to Keycloak id "
                    "%s, ours (%s) to %s: kept apart", account, sessid,
                    cli_name(sptr), cli_user(peer)->kc_id, local->hs_sessid,
                    bounce_session_kc_id(local));
          goto bsc_forward;
        }

        /* The peer's copy, as the post-burst reconcile reads it: held
         * there, or not (bounce_peer_holds), for a client of the peer
         * admitted under either id (bounce_in_session_by_id). */
        if (is_holding)
          bounce_peer_holding_note(local, sptr, cptr);
        else
          bounce_peer_holding_clear(local, sptr);

        /* Our record follows the announced session's primary: a merge at
         * N time made our connections that session's (our live primary
         * lost a same-nick merge and is its alias, or our held ghost
         * yielded to it), and our record still carries its own id.  One
         * session, one id: the one the peer ends with when it reads what
         * we announced on its link (bounce_follow_keeps_id).  Ours stays
         * only when the peer takes it; then the peer's clients keep this
         * id on our side, and we note it.  Else ours takes the peer's id,
         * every connection with it, and the later BS A, BS D, BX P and
         * BS X of either server name a record the other has. */
        if (local == followed) {
          int announced = cli_serv(cptr)
                          && local->hs_announced_serial == cli_serv(cptr)->link_serial
                          && 0 == strcmp(local->hs_announced_sessid, local->hs_sessid);
          if (bounce_follow_keeps_id(announced, local->hs_announced_holding,
                                     local->hs_announced_sessid, is_holding,
                                     sessid)) {
            log_write(LS_USER, L_INFO, 0,
                      "BS C: our record %s of %s follows %s's primary %s, "
                      "announced under %s: %s takes our id", local->hs_sessid,
                      account, cli_name(sptr), cli_name(peer), sessid,
                      cli_name(sptr));
            bounce_peer_sessid_note(local, sessid, sptr);
          } else {
            log_write(LS_USER, L_INFO, 0,
                      "BS C: our record %s of %s follows %s's primary %s: it "
                      "takes the session's id %s", local->hs_sessid, account,
                      cli_name(sptr), cli_name(peer), sessid);
            bounce_session_take_id(local, sessid);
          }
          goto bsc_forward;
        }

        /* Outside a burst the announcement is a session the peer just
         * made (a login there that found none of ours, or a connection in
         * no session turning +b) while ours is live
         * (bounce_bsc_fresh_apart): the two stay apart until the next
         * link burst.  Renaming either into the other's id here would put
         * two live primaries under one id with no reconcile to merge
         * them, and the lines keyed by that id (a promote's BX P) would
         * move one server's record onto the other's primary.  Not
         * mirrored, so BX C never files the peer's aliases into ours. */
        if (bounce_bsc_fresh_apart(IsBurstOrBurstAck(sptr),
                                   local->hs_state == BOUNCE_HOLDING,
                                   is_holding)) {
          log_write(LS_USER, L_INFO, 0,
                    "BS C: %s's new session %s of %s stays apart from ours %s "
                    "until the next link burst", cli_name(sptr), sessid,
                    account, local->hs_sessid);
          unmirrored_mark(account, sessid, sptr);
          goto bsc_forward;
        }

        /* State outranks age: the record with a live primary is the
         * account's one identity.  When ours is HOLDING (a held ghost or
         * a clientless replica) and the peer's is active, ours is
         * retired here -- a held ghost leaves with a normal Q and a BS X
         * (invariant 7), a bare replica is just dropped -- and the peer's
         * session is built below.  When the peer's is the holding one
         * and ours is active, ours simply wins; the peer applies the
         * same rule to our BS C and retires its own.  Only equal states
         * fall through to the sessid-age rename/skip below.
         *
         * Ours is retired only when nothing of it is live: a held ghost
         * whose session still has a live alias (or a live primary under
         * a holding record) is held only in name, and retiring it would
         * exit those devices (bounce_kill_session exits every alias).
         * It is read with the predicate the same-nick verdict reads, on
         * this session, the one the retire would end.  Such a session is
         * kept apart: it keeps its id and the peer's is not mirrored
         * here, as the peer, reading our announced "holding", keeps its
         * own and skips ours (bounce_session_converge).  Taking the
         * peer's id instead would make our record the one the peer's
         * BS A and BS D for its own primary resolve to here.  The peer's
         * id is marked unmirrored, so BX C never files its aliases into
         * ours.  Nothing here merges the two while they stay as they
         * are: they meet again at a later link burst, by these rules.
         * When the peer's ends first, its BS X names the id marked here,
         * and we announce ours to it again (bounce_bsx_reannounces): it
         * mirrors ours, and a login there attaches to it. */
        {
          int local_live =
            (local->hs_client && MyConnect(local->hs_client))
              ? !bounce_session_held(local, local->hs_client)
              : bounce_session_has_live_alias(local);
          outcome = bounce_session_converge(local->hs_state == BOUNCE_HOLDING,
                                            session_has_local_holder(local),
                                            local_live, local->hs_sessid,
                                            is_holding, sessid);

          if (outcome == BSO_RETIRE) {
            log_write(LS_USER, L_INFO, 0,
                      "Bouncer reconcile: retiring held session %s for %s "
                      "-- %s announces live session %s",
                      local->hs_sessid, account, cli_name(sptr), sessid);
            /* Its ghost only when it is a held ghost of ours (M-1, B-2). */
            bounce_retire_held_session(local, retire_ghost_ours(local->hs_client),
                                       cptr, "Bouncer session moved");
            goto bsc_create;
          }
          if (outcome == BSO_DROP_REPLICA) {
            Debug((DEBUG_INFO, "BS C: dropping clientless holding replica "
                   "%s for %s -- %s announces live session %s",
                   local->hs_sessid, account, cli_name(sptr), sessid));
            bounce_destroy(local);
            goto bsc_create;
          }
          if (local->hs_state == BOUNCE_HOLDING && !is_holding) {
            log_write(LS_USER, L_INFO, 0,
                      "Bouncer reconcile: not retiring held session %s for "
                      "%s -- it still has a live connection here; kept apart "
                      "from %s's live session %s", local->hs_sessid, account,
                      cli_name(sptr), sessid);
            unmirrored_mark(account, sessid, sptr);
            goto bsc_forward;
          }
          if (local->hs_state == BOUNCE_ACTIVE && is_holding) {
            Debug((DEBUG_INFO, "BS C: local live session %s for %s wins over "
                   "peer's holding %s; skipping replica",
                   local->hs_sessid, account, sessid));
            /* Not mirrored, and never renamed into: an alias of it is
             * not ours (its server ends it, or keeps it apart). */
            unmirrored_mark(account, sessid, sptr);
            goto bsc_forward;
          }
        }

        if (outcome == BSO_RENAME) {
          /* Peer's sessid is the lower (strcmp) — peer wins.
           * Rename our local session to peer's sessid so future BX C
           * / BS A by-sessid lookups resolve to our state; every
           * connection the record names takes it too (they must agree
           * post-convergence). */
          Debug((DEBUG_INFO,
                 "BS C: cross-sessid convergence — renaming local "
                 "session %s → %s for account %s (peer wins)",
                 local->hs_sessid, sessid, account));
          bounce_session_take_id(local, sessid);
        } else {
          /* We win — the peer renames when it processes our BS C (in the
           * same burst: it reads ours after its own users, by the same
           * rule), and its clients keep the id they were introduced
           * under on our side: noted, so the post-burst reconcile still
           * finds them.  Skip creating duplicate; forward peer's BS C
           * downstream. */
          Debug((DEBUG_INFO,
                 "BS C: cross-sessid convergence — local session %s "
                 "wins over peer's %s (account %s); skipping replica",
                 local->hs_sessid, sessid, account));
          if (IsBurstOrBurstAck(sptr))
            bounce_peer_sessid_note(local, sessid, sptr);
        }
        goto bsc_forward;
      }
    }

    /* Create session from remote data */
  bsc_create:
    /* An id we kept apart: this BS C is its holder announcing it to us
     * again now that ours ended (the BS X re-announce), not a fresh
     * session (W3 12c-2b carry, Minor 3). */
    reannounced = unmirrored_marked(account, sessid);
    unmirrored_clear(account, sessid);
    session = (struct BouncerSession *)MyCalloc(1, sizeof(*session));
    ircd_strncpy(session->hs_account, account, ACCOUNTLEN + 1);
    ircd_strncpy(session->hs_sessid, sessid, BOUNCER_SESSID_LEN);
    ircd_strncpy(session->hs_token, token, BOUNCER_TOKEN_LEN + 1);
    session->hs_name[0] = '\0';
    session->hs_client = NULL; /* Remote session */
    ircd_strncpy(session->hs_origin, cli_yxx(sptr),
                 sizeof(session->hs_origin));
    session->hs_hold_override = -1;
    session->hs_effective_away = 0;
    session->hs_effective_away_msg[0] = '\0';
    session->hs_effective_away_ms = 0;
    session->hs_created = created;
    session->hs_last_active = created;
    session->hs_attach_count = attach_count;
    /* The connection that made the session (bounce_create() counts it
     * too).  The count is not on this line: an announcement's cc= comes
     * behind its BS A (before it from an older build; the cc= receiver
     * files that one by the session id), and the larger figure wins.  A
     * copy left at 0 would say "1" for the first device that attaches
     * here, which the holder already has: that device would never
     * count. */
    session->hs_connect_count = 1;
    session->hs_total_active = total_active;

    /* A fresh session a peer made just now, outside a burst: its primary's
     * BS A follows (I-1: the chooser waits for it).  Not a burst's BS C
     * (a link's burst announces its records with their BS A, and a login
     * here waits for the end of that burst anyway), nor the BS X
     * re-announce of an id we kept apart, whose BS A (or, held, BS D)
     * follows in the same send (bounce_announce_session_to()).  The BS X
     * keep branch's re-announce of a copy whose id we shared reads like a
     * fresh BS C on the wire; its BS A follows in the same send too, and
     * clears the mark in the same read.  (W3 12c-2b carry, Minor 3.) */
    session->hs_announced = (!is_holding && !IsBurstOrBurstAck(sptr)
                             && !reannounced) ? CurrentTime : 0;
    if (is_holding) {
      session->hs_state = BOUNCE_HOLDING;
      session->hs_enforced = 0; /* Phase 3: cleared on transition to HOLDING */
      session->hs_disconnect_time = disconnect_time;
      /* No hold timer on remote replicas — the managing server owns the
       * timer and sends BS X when it expires.  Running a local timer risks
       * premature replica destruction (race with managing server). */
    } else {
      session->hs_state = BOUNCE_ACTIVE;
      session->hs_disconnect_time = 0;
    }

    /* Parse channel list (BURST-style: #chan1:ov,#chan2:o,#chan3) */
    if (channels && *channels) {
      char chanlist[512];
      char *tok, *saveptr;
      int i = 0;

      ircd_strncpy(chanlist, channels, sizeof(chanlist));
      for (tok = strtok_r(chanlist, ",", &saveptr);
           tok && i < BOUNCER_MAX_CHANNELS;
           tok = strtok_r(NULL, ",", &saveptr)) {
        parse_channel_modes(tok, session->hs_channels[i].name,
                           &session->hs_channels[i].modes);
        i++;
      }
      session->hs_chancount = i;
    }

    /* Add to local registry */
    token_hash_add(session);
    as = account_sessions_get(session->hs_account, 1);
    account_add_session(as, session);

bsc_forward:
    /* Forward to other servers — preserve all parameters verbatim so
     * downstream servers get full metadata (attach_count, total_active). */
    if (is_holding) {
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                            cptr,
                            "C %s %s %s holding %Tu %Tu %u %Tu :%s",
                            account, sessid, token,
                            created, disconnect_time,
                            attach_count, total_active,
                            channels ? channels : "");
    } else {
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                            cptr,
                            "C %s %s %s active %Tu %u %Tu :%s",
                            account, sessid, token,
                            created,
                            attach_count, total_active,
                            channels ? channels : "");
    }
    /* A new session just landed (or an existing one was renamed via
     * cross-sessid).  Registrations deferred waiting for exactly this
     * (the steady-state BS C race guard, DEFER_PEER_INBOUND) are retried
     * at the end of this read of the link (bounce_link_input_read()), not
     * here: this read may still hold the session's N and BS A, and a
     * drain inside this line would find the fresh replica with no primary
     * yet -- ORPHAN, reclaimed by the login, two live primaries under one
     * id (W3 12c-2b fix round 3, I-1). */
    break;
  }

  case 'A': /* Attach */
  {
    enum bounce_bsa_action bsa;
    struct Client *slot;
    int slot_ours;
    int slot_seen_kept = 0;   /* a primary we can see kept its numeric */
    int bsa_la_carried = 0;   /* the line's la became our primary's time */

    session = bounce_find_by_token_sessid(account, sessid);
    if (!session)
      return 0;
    /* The announcing peer has named the primary: no longer "on its way"
     * (I-1).  Logins waiting for it are drained at the end of this read. */
    session->hs_announced = 0;
    slot = session->hs_client;
    slot_ours = slot && MyConnect(slot) && IsUser(slot) && !IsBouncerAlias(slot);
    /* What the line does to our record.  An old form names no client: a
     * primary attached there, which changes nothing while our own client
     * holds the slot either. */
    bsa = slot_ours ? BOUNCE_BSA_IGNORE : BOUNCE_BSA_NUMERIC;

    /* Resolve primary client from numeric so remote servers can use
     * session->hs_client for alias creation.
     * BS A sends the 3-char client numeric (XXX) relative to the
     * *sender's* server prefix (sptr's YY).  Combine with sptr's YY
     * for findNUser().
     *
     * The earlier version of this code prepended session->hs_origin
     * which is the *recorded historical* origin and may be stale
     * after a cross-server rebind (bounce_rebind_ghost_to_remote_primary
     * explicitly preserves hs_origin "as-is" per its comment).  When
     * stale, the resolution targets the wrong server's local numeric
     * space.  If a leftover ghost happens to occupy that numeric
     * (e.g. another session restored at startup from MDBX with a
     * different account), session->hs_client gets pointed at it, and
     * a subsequent register_user drain for the rebound primary's
     * account revives the wrong ghost — silently hijacking the
     * connecting user's socket onto an unrelated account's ghost.
     *
     * Same handler at the alias-roster lookup below already uses
     * cli_yxx(sptr); this site should match.
     *
     * Update hs_ghost_numeric to the new XXX too (unless the line
     * changes nothing of ours, below) — after a
     * managing-server restart the ghost gets a freshly-assigned
     * numeric, and the persisted hs_ghost_numeric on this side is
     * stale.  bounce_auto_resume's fallback path (when hs_client
     * happens to be NULL) reads hs_ghost_numeric to do its own
     * findNUser; without this refresh, that lookup would resolve to
     * the old (now-recycled or non-existent) numeric and reattach
     * fails, forcing /bouncer reset.
     *
     * What the line may change is bounce_bsa_action()'s: never an alias
     * or a client our record lists as one in the slot (a burst sends a
     * BS A per alias of the sender, for its activity: those update only
     * their roster entry below), never a client of ours, and nothing at
     * all while our own live primary or held ghost holds the slot -- a
     * peer's burst announces its copy of the session, and only we decide
     * what our client is (BS C's yield, the same-nick decisions, the
     * post-burst reconcile).  Then the numeric we keep stays too. */
    if (parc >= 5 && parv[4][0]) {
      char full_numeric[6];
      struct Client *primary;
      int resolved, cand_alias, cand_roster, cand_ours;
      ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                    cli_yxx(sptr), parv[4]);
      primary = findNUser(full_numeric);
      resolved = primary && IsUser(primary);
      /* A primary of another Keycloak user is a session kept apart after
       * a split that shares this sessid: none of its BS A applies here
       * (user, 2026-10-23). */
      if (resolved && cli_user(primary)
          && bounce_rebind_kc_conflict(session->hs_kc_id, cli_user(primary)->kc_id)) {
        log_write(LS_USER, L_INFO, 0, "BS A: session %s of %s belongs to Keycloak "
                  "id %s, %s's attach carries %s: not applied", session->hs_sessid,
                  session->hs_account, session->hs_kc_id, cli_name(sptr),
                  cli_user(primary)->kc_id);
        goto bsa_forward;
      }
      cand_alias = resolved && IsBouncerAlias(primary);
      cand_roster = resolved && session_roster_has(session, primary);
      cand_ours = resolved && MyConnect(primary);
      bsa = bounce_bsa_action(resolved, cand_alias, cand_roster, cand_ours,
                              slot_ours);
      /* A burst's line for a client we do not have -- its N was declined
       * here -- while another server's primary we can see holds the
       * slot: the numeric we keep is that primary's, and stays
       * (bounce_bsa_keeps_seen_primary()). */
      if (bsa == BOUNCE_BSA_NUMERIC
          && bounce_bsa_keeps_seen_primary(resolved, IsBurstOrBurstAck(sptr),
                                           slot && IsUser(slot)
                                           && !IsBouncerAlias(slot))) {
        bsa = BOUNCE_BSA_IGNORE;
        slot_seen_kept = 1;
      }
      /* An install the account or Keycloak check refuses changes nothing
       * either. */
      if (bsa == BOUNCE_BSA_INSTALL
          && !bounce_hs_client_assign_checked(session, primary, "BS A"))
        bsa = BOUNCE_BSA_IGNORE;
      /* A face the network knows by its own N (an attach's, a held copy's
       * yield): it keeps its own away, and the record follows it (fix
       * round 2, A-3). */
      if (bsa == BOUNCE_BSA_INSTALL)
        face_keeps_shown_away(session, primary, primary);
      if (bsa != BOUNCE_BSA_IGNORE)
        ircd_strncpy(session->hs_ghost_numeric, parv[4],
                     sizeof(session->hs_ghost_numeric));

      /* Outside a burst the line says a member attached to the sender's
       * copy: it is live there.  While ours is only held here -- our held
       * ghost in the slot -- the live copy wins, as at BS C: our copy
       * yields to the client the line names, a live member of the session
       * we can see behind that link (in it by its session id, or by the
       * id its server announced it under before taking ours). */
      if (bsa == BOUNCE_BSA_IGNORE && slot_ours && IsBouncerHold(slot)) {
        int member = resolved && !cand_alias && !cand_roster && !cand_ours
                     && cli_from(primary) == cptr
                     && bounce_in_session_by_id(session, primary);
        int kc_conflict = resolved && cli_user(primary)
                          && bounce_rebind_kc_conflict(bounce_session_kc_id(session),
                                                       cli_user(primary)->kc_id);
        if (bounce_bsa_yields(IsBurstOrBurstAck(sptr), 1, member,
                              session->hs_state == BOUNCE_HOLDING
                                && session_has_local_holder(session),
                              kc_conflict)
            && bounce_held_copy_yields(session, primary, cptr, sptr, "BS A"))
          bsa = BOUNCE_BSA_INSTALL;
      }

      /* A line that changed nothing of ours says why (a yield above logs
       * its own line instead). */
      if (bsa == BOUNCE_BSA_IGNORE && cand_alias)
        /* A burst's per-alias line: its roster entry only, below. */
        Debug((DEBUG_INFO, "BS A: %s names alias %s for session %s: its "
               "roster entry only", cli_name(sptr), full_numeric,
               session->hs_sessid));
      else if (bsa == BOUNCE_BSA_IGNORE)
        log_write(LS_USER, L_INFO, 0, "BS A: %s names %s for %s's session %s: "
                  "not installed, %s%s", cli_name(sptr),
                  resolved ? cli_name(primary) : full_numeric,
                  session->hs_account, session->hs_sessid,
                  cand_roster ? "it is on our alias roster"
                  : cand_ours ? "it is a client of ours"
                  : slot_ours ? (IsBouncerHold(slot)
                                 ? "our held ghost holds the primary slot: "
                                 : "our live primary holds the primary slot: ")
                  : slot_seen_kept ? "it is not known here, and the primary "
                                     "we have holds the slot: "
                  : "the account or Keycloak check refused it",
                  (!cand_roster && !cand_ours && (slot_ours || slot_seen_kept))
                    ? cli_name(slot) : "");
    }

    /* Outside a burst the sender announces that a client attached: its
     * copy of the session is live there now, whatever ours is. */
    if (!IsBurstOrBurstAck(sptr))
      bounce_peer_holding_clear(session, sptr);

    /* Per redesign C.3 + B.1 + B.6: extended BS A carries per-conn
     * last_active + caps after the numeric.  Find the matching alias
     * entry in hs_aliases by full numeric (sptr's YY + parv[4] XXX);
     * if found, update ba_last_active + ba_caps.  If not found, the
     * attaching client is the primary — update session-level
     * hs_last_active.  Older 3-arg form (parc < 7) doesn't carry the
     * new fields; receiver leaves existing values intact. */
    if (parc >= 7 && parv[4][0]) {
      time_t la = (time_t)strtoul(parv[5], NULL, 10);
      unsigned int caps = (unsigned int)strtoul(parv[6], NULL, 16);
      char full_numeric[6];
      int i;
      int matched_alias = 0;
      ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                    cli_yxx(sptr), parv[4]);
      for (i = 0; i < session->hs_alias_count; i++) {
        if (0 == strcmp(session->hs_aliases[i].ba_numeric, full_numeric)) {
          /* The holder's figure, never past our clock. */
          session->hs_aliases[i].ba_last_active =
            (time_t)bounce_la_clamp((long)la, (long)CurrentTime);
          session->hs_aliases[i].ba_caps = caps;
          session->hs_aliases[i].ba_caps_known = (caps != 0);
          matched_alias = 1;
          break;
        }
      }
      if (!matched_alias && bsa != BOUNCE_BSA_IGNORE) {
        /* Not in alias roster — primary attach.  Caps for primary not
         * separately tracked (they're on the Client's umode flags).  A
         * line that changed nothing of ours (an alias's, or one naming
         * the peer's copy while our client holds the slot) is not our
         * primary's activity. */
        session->hs_last_active =
          (time_t)bounce_la_clamp((long)la, (long)CurrentTime);
        bsa_la_carried = 1;
      }
    }

    /* During burst, BS A just associates the session with its ghost
     * numeric — the session keeps its burst state (HOLDING stays
     * HOLDING).  Outside burst, BS A means a real client attached —
     * transition to ACTIVE and cancel the hold timer.  Not while our own
     * client holds the slot: a held ghost of ours keeps its timer (its
     * hold ends our copy), a live one is active already. */
    if (!IsBurstOrBurstAck(sptr) && bsa != BOUNCE_BSA_IGNORE) {
      /* Cancel hold timer */
      if (t_active(&session->hs_hold_timer))
        timer_del(&session->hs_hold_timer);

      session->hs_state = BOUNCE_ACTIVE;
      /* The holder's own time when the line carries one, never ahead of
       * our clock: a connect that declared itself away kept the old time
       * there (bounce_bsa_last_active()); an older peer's line, now. */
      session->hs_last_active =
        (time_t)bounce_bsa_last_active(bsa_la_carried,
                                       (long)session->hs_last_active,
                                       (long)CurrentTime);
      session->hs_disconnect_time = 0;
    }

  bsa_forward:
    /* Forward — preserve extended fields when present (per C.3) */
    if (parc >= 7) {
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                            cptr,
                            "A %s %s %s %s %s",
                            account, sessid, parv[4], parv[5], parv[6]);
    } else {
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                            cptr,
                            "A %s %s %s",
                            account, sessid,
                            (parc >= 5) ? parv[4] : "");
    }
    break;
  }

  case 'D': /* Detach */
  {
    const char *ghost_numeric;
    time_t disc_time;
    const char *channels;
    int hold_time;

    /* BS D <account> <sessid> <ghost-numeric> <disc-time> :<channels> */
    if (parc < 6)
      return 0;

    session = bounce_find_by_token_sessid(account, sessid);
    if (!session)
      return 0;

    ghost_numeric = parv[4];
    disc_time = (time_t)atol(parv[5]);
    channels = parv[parc - 1];

    /* Resolve ghost client from numeric so that bounce_auto_resume()
     * can check hs_client for the alias path.  Without this, a new
     * client connecting to a different server can't take the alias path
     * because hs_client would be NULL.
     *
     * Use cli_yxx(sptr) as the prefix — the wire ghost_numeric is the
     * 3-char numeric on the *sending* server.  session->hs_origin is
     * historical metadata and may be stale after a cross-server rebind
     * (see BS A handler above for the full discussion).
     *
     * What the line may change is bounce_bsd_action()'s, decided before
     * anything is written: a ghost of another Keycloak user (a session
     * kept apart that shares the id) changes nothing here; and while our
     * own live primary or held ghost holds the slot, the line announces
     * only that the sender holds its copy -- our record's slot, state,
     * numeric, disconnect time and channels stay ours. */
    {
      char full_numeric[6];
      struct Client *ghost;
      struct Client *slot = session->hs_client;
      int resolved;

      ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                    cli_yxx(sptr), ghost_numeric);
      ghost = findNUser(full_numeric);
      resolved = ghost && IsUser(ghost);
      /* A ghost we never had -- its N was declined here, its socket
       * dropped before its server read our N for the client we kept --
       * while another server's primary we can see holds the slot: our
       * record stays as it is (bounce_bsd_keeps_seen_primary()). */
      if (bounce_bsd_keeps_seen_primary(resolved,
                                        slot && IsUser(slot)
                                        && !MyConnect(slot)
                                        && !IsBouncerAlias(slot))) {
        log_write(LS_USER, L_INFO, 0, "BS D: %s holds %s's session %s as %s, "
                  "a client not known here; %s holds the primary slot: not "
                  "changed", cli_name(sptr), session->hs_account,
                  session->hs_sessid, full_numeric, cli_name(slot));
        goto bsd_forward;
      }
      switch (bounce_bsd_action(resolved && cli_user(ghost)
                                  && bounce_rebind_kc_conflict(session->hs_kc_id,
                                                               cli_user(ghost)->kc_id),
                                slot && MyConnect(slot) && IsUser(slot)
                                  && !IsBouncerAlias(slot))) {
      case BOUNCE_BSD_FORWARD:
        log_write(LS_USER, L_INFO, 0, "BS D: session %s of %s belongs to "
                  "Keycloak id %s, %s's held ghost carries %s: not applied",
                  session->hs_sessid, session->hs_account, session->hs_kc_id,
                  cli_name(sptr), cli_user(ghost)->kc_id);
        goto bsd_forward;
      case BOUNCE_BSD_NOTE:
        bounce_peer_holding_note(session, sptr, cptr);
        log_write(LS_USER, L_INFO, 0, "BS D: %s holds its copy of %s's session "
                  "%s (%s); our %s %s holds the primary slot: not changed",
                  cli_name(sptr), session->hs_account, session->hs_sessid,
                  resolved ? cli_name(ghost) : full_numeric,
                  IsBouncerHold(slot) ? "held ghost" : "live primary",
                  cli_name(slot));
        /* Our copy is live and the sender's just went held: the live copy
         * wins, but this line says nothing of ours, so the sender's held
         * ghost would keep its nick until its hold ran out.  Our
         * primary's BS A, outside a burst, makes that held copy yield to
         * it (bounce_bsa_yields).  Only toward a link with the hold mark:
         * a build without the BS A install guard would install our
         * primary over its held ghost instead. */
        if (bounce_bsd_reannounces(BOUNCE_BSD_NOTE, !IsBouncerHold(slot),
                                   IsHoldMark(cptr))) {
          log_write(LS_USER, L_INFO, 0, "BS D: our live primary %s of %s's "
                    "session %s: announcing it to %s", cli_name(slot),
                    session->hs_account, session->hs_sessid, cli_name(cptr));
          bounce_send_primary_bsa(session, cptr);
        }
        goto bsd_forward;
      case BOUNCE_BSD_APPLY:
        break;
      }
      /* The sender holds its copy now (bounce_peer_holds). */
      bounce_peer_holding_note(session, sptr, cptr);

      session->hs_state = BOUNCE_HOLDING;
      session->hs_hold_brief = 0;
      handoff_set(session, NULL);
      session->hs_enforced = 0; /* Phase 3: cleared on transition to HOLDING */
      session->hs_disconnect_time = disc_time;
      ircd_strncpy(session->hs_ghost_numeric, ghost_numeric,
                   sizeof(session->hs_ghost_numeric));
      if (resolved)
        bounce_hs_client_assign_checked(session, ghost, "BS H");
      else
        session->hs_client = NULL;
    }

    /* Update channels if provided (BURST-style: #chan1:ov,#chan2:o,#chan3) */
    if (channels && *channels) {
      char chanlist[512];
      char *tok, *saveptr;
      int i = 0;

      ircd_strncpy(chanlist, channels, sizeof(chanlist));
      for (tok = strtok_r(chanlist, ",", &saveptr);
           tok && i < BOUNCER_MAX_CHANNELS;
           tok = strtok_r(NULL, ",", &saveptr)) {
        parse_channel_modes(tok, session->hs_channels[i].name,
                           &session->hs_channels[i].modes);
        i++;
      }
      session->hs_chancount = i;
    }

    /* No hold timer on remote replicas — the managing server owns the
     * timer and sends BS X when it expires.  Running a local timer risks
     * premature replica destruction (race with managing server). */

  bsd_forward:
    /* Forward */
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                          cptr,
                          "D %s %s %s %Tu :%s",
                          account, sessid, ghost_numeric, disc_time,
                          channels ? channels : "");
    break;
  }

  case 'X': /* Destroy session */
  {
    /* BS X <account> <sessid> — destroy session.  An id we kept apart
     * from ours (unmirrored): the peer's session that stood beside ours
     * has ended. */
    int was_apart = unmirrored_marked(account, sessid);

    unmirrored_clear(account, sessid);
    /* The sender's session under this id has ended: a record of ours that
     * noted it as the id the sender announced ours under no longer takes a
     * client of the sender's under it for a member. */
    bounce_peer_sessid_clear_for_id(account, sessid, sptr);
    session = bounce_find_by_token_sessid(account, sessid);
    if (session) {
      struct Client *primary = session->hs_client;

      if (bounce_bsx_keeps(primary != NULL,
                           primary && MyConnect(primary) && IsUser(primary)
                             && !IsBouncerAlias(primary),
                           primary && HasFlag(primary, FLAG_KILLED))) {
        /* We hold the session: its primary is ours, live or a held ghost.
         * The sender ended its own copy -- a held copy's hold ran out, a
         * client of a session sharing this id lost a nick collision, an
         * older server's member end -- and that ends nothing of ours; our
         * KILL path, our hold timer and our users end it (a member's end
         * from another server comes to us as BS E).  Not relayed either:
         * no server behind us is told to end what we hold. */
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: %s ended %s's session %s, whose primary %s is %s "
                  "here: kept", cli_name(sptr), account, sessid,
                  cli_name(primary), IsBouncerHold(primary) ? "held" : "live");
        bounce_peer_holding_clear(session, sptr);
        /* The sender's link has no copy of ours now (it kept its own while
         * it stood under this id): a login there before the next link
         * burst would start a session of its own beside ours.  Announced
         * again, ours is mirrored there and such a login attaches to it. */
        if (bounce_bsx_keep_reannounces(1, IsHoldMark(cptr))) {
          log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session %s is "
                    "announced to %s again", account, sessid, cli_name(cptr));
          bounce_announce_session_to(session, cptr, 0);
        }
        break;
      }
      Debug((DEBUG_INFO, "Bouncer: destroy@bs-x-handler sess=%s from=%C",
             session->hs_sessid, sptr));
      bounce_bsx_end_devices(session, sptr, sessid);
      /* A primary kept for a crossed promote leaves with the session. */
      if (session->hs_crossed_face[0])
        crossed_primary_leaves(session, cptr, sptr, "Bouncer session ended");
      bounce_destroy(session);
    }
    /* The id is ended here: another server's client that still carries it
     * -- an ex-member carrying on outside the session, which its own
     * server gave an id of its own -- is in no session of it. */
    bounce_forget_ended_id(account, sessid);

    /* Forward */
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                          cptr,
                          "X %s %s",
                          account, sessid);

    /* The peer's session that stood beside ours has ended.  The peer has
     * no copy of ours (it skipped our announcement while its own stood),
     * so its next login of the account would make a session of its own
     * beside ours again.  Announced again on that link, ours is mirrored
     * there and the login attaches to it as an alias: one session, one
     * primary (bounce_bsx_reannounces).  The announcement carries our
     * live aliases as the burst does: the peer knows them (each was
     * announced when it attached) but filed them nowhere while it kept
     * our session apart, and its new record of ours must list them (its
     * live count, its away, a later promote's re-pointing).  Only toward a
     * link that announces the hold mark. */
    if (was_apart && !session) {
      struct AccountSessions *as_ours = bounce_find_by_account(account);
      struct BouncerSession *s2;
      int held_here = 0;

      for (s2 = as_ours ? as_ours->as_sessions : NULL; s2; s2 = s2->hs_anext)
        if (session_has_local_holder(s2))
          held_here = 1;
      if (bounce_bsx_reannounces(was_apart, held_here, IsHoldMark(cptr))) {
        for (s2 = as_ours->as_sessions; s2; s2 = s2->hs_anext) {
          if (!session_has_local_holder(s2))
            continue;
          /* A Debug line: the common case is a peer's holding session
           * that lost to our live one at a link burst and ended there,
           * after the peer had mirrored ours already, so the line
           * changes nothing on it. */
          Debug((DEBUG_INFO, "BS X: %s ended %s's session %s, kept apart "
                 "from ours %s: announcing ours to %s again", cli_name(sptr),
                 account, sessid, s2->hs_sessid, cli_name(cptr)));
          bounce_announce_session_to(s2, cptr, 0);
        }
      }
    }
    break;
  }

  case 'E': /* A member's end of the session, carried to its holder */
  {
    /* BS E <account> <sessid> <D|O|T|R> :<reason>  (bounce_member_end()) */
    struct Client *primary;
    int how, has = 0, ours = 0, handed = 0;

    if (parc < 6)
      break;
    how = bounce_member_end_parse(parv[4]);
    session = bounce_find_by_token_sessid(account, sessid);
    /* Nothing of the record is touched for a kind we do not know. */
    if (how >= 0 && session)
      member_end_primary(session, &has, &ours);
    primary = has ? session->hs_client : NULL;
    /* Is the primary the device a promote of ours handed the session to
     * (hs_handoff, set only with that promote's BX P)? */
    if (primary && !ours && session->hs_handoff[0]) {
      char full[6];

      ircd_snprintf(0, full, sizeof(full), "%s%s",
                    cli_yxx(cli_user(primary)->server), cli_yxx(primary));
      handed = 0 == strcmp(session->hs_handoff, full);
    }
    switch (bounce_bse_action(how >= 0, session != NULL, has, ours,
                              primary && cli_from(primary) == cptr,
                              primary && !ours
                                && bounce_route_reads_carry(cli_user(primary)->server),
                              session && session->hs_state == BOUNCE_ACTIVE,
                              handed, IsBurstGated(cptr))) {
    case BOUNCE_BSE_END:
      if (bounce_end_refused((enum bounce_member_end)how, session->hs_enforced)) {
        /* As the command would be refused here: a connection on a class
         * that enforces persistence holds the session open. */
        log_write(LS_USER, L_INFO, 0, "Bouncer: %s asks to end %s's session "
                  "%s (%s): refused, a connection here on a class that "
                  "enforces persistence holds it", cli_name(sptr), account,
                  sessid, member_end_name((enum bounce_member_end)how));
        break;
      }
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s asks to end %s's session "
                "%s (%s): it ends here", cli_name(sptr), account, sessid,
                member_end_name((enum bounce_member_end)how));
      /* The asking server applied none of the end's side effects: they
       * are the holder's to apply, once it accepts the end. */
      bounce_end_apply_side_effects(session, (enum bounce_member_end)how, 0);
      bounce_end_here(session, NULL, cptr, (enum bounce_member_end)how,
                      parv[5]);
      break;
    case BOUNCE_BSE_FORWARD:
      sendcmdto_one(sptr, CMD_BOUNCER_SESSION, primary, "E %s %s %s :%s",
                    account, sessid, parv[4], parv[5]);
      break;
    case BOUNCE_BSE_RETURN:
      /* Our own promote handed the session to this device, behind the
       * sender, while the line was on its way (12b M2): the device's
       * server holds it now.  Our BX P is queued on that link ahead of
       * this line, so that server reads that it holds the session first,
       * and decides (#11).  The line goes back once, as it came, from us
       * (a prefix not from the arriving link is dropped as a fake
       * direction); nothing changes here, and hs_handoff stays: a BX X of
       * the device crossing the promote is still ours to decide, by this
       * end, noted for that path. */
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s asks to end %s's session "
                "%s (%s): our promote handed it to %s (%s) there, its "
                "holder now; returned to it", cli_name(sptr), account,
                sessid, member_end_name((enum bounce_member_end)how),
                session->hs_handoff, cli_name(primary));
      end_note_record(session, (enum bounce_member_end)how, parv[5]);
      sendcmdto_one(&me, CMD_BOUNCER_SESSION, primary, "E %s %s %s :%s",
                    account, sessid, parv[4], parv[5]);
      break;
    case BOUNCE_BSE_DROP:
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s asks to end %s's session "
                "%s (%s): %s", cli_name(sptr), account, sessid,
                how < 0 ? parv[4] : member_end_name((enum bounce_member_end)how),
                how < 0 ? "an end this server does not know; dropped"
                : !session ? "no record of it here; dropped"
                : "its primary is not reached that way from here; dropped");
      break;
    }
    break;
  }

  case 'U': /* Update */
  {
    const char *field;

    if (parc < 5)
      return 0;

    field = parv[4];
    session = bounce_find_by_token_sessid(account, sessid);
    if (!session)
      return 0;

    /* Parse field=value */
    if (0 == strncmp(field, "name=", 5))
      bounce_setname(session, field + 5);

    /* Forward */
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                          cptr,
                          "U %s %s %s",
                          account, sessid, field);
    break;
  }

  case 'O': /* Oper grant set or clear (cross-server propagation) */
  {
    /* Wire forms:
     *   BS O <account> <sessid> <granted_at> <opername> [kcid=<id>]  (set)
     *   BS O <account> <sessid>                                      (clear)
     * A grant names the Keycloak user of the sending server's session
     * (#309): an account deleted and recreated while the network was split
     * can leave two sessions of two users under one id, and a grant for
     * one must not be written into the other's record (a restart of its
     * holder would give it oper).  A missing id never vetoes.  A clear
     * names nobody and is applied to every record under the id: a clear
     * that missed a record would leave a grant a restart gives back, and
     * one that reaches another user's only takes oper away. */
    time_t granted_at = 0;
    const char *opername = NULL;
    const char *line_kc = "";
    const char *kcarg = NULL;
    int refused;

    if (parc >= 6) {
      granted_at = (time_t)atol(parv[4]);
      opername = parv[5];
      if (parc >= 7)
        kcarg = parv[6];
    } else if (parc != 4) {
      break;  /* malformed */
    }
    /* A grant's one extra word is its id, well formed, or the line is
     * malformed (dropped, as a clear with extra words is). */
    if (kcarg) {
      if (0 != strncmp(kcarg, "kcid=", 5) || !account_id_valid(kcarg + 5))
        break;
      line_kc = kcarg + 5;
    }

    /* Forward to other peers first (this server bounces it onward like
     * the other BS subcommands): a clear may de-oper our own user below
     * and announce that -o, and a peer that saw the -o while its record
     * still held the name would clear, write and announce a clear of its
     * own. */
    if (opername && *opername)
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                            cptr,
                            "O %s %s %Tu %s%s%s",
                            account, sessid, granted_at, opername,
                            line_kc[0] ? " kcid=" : "", line_kc);
    else
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION, cptr, "O %s %s",
                               account, sessid);

    if (!(opername && *opername)) {
      /* A clear: every record under the id (see above). */
      struct AccountSessions *as = bounce_find_by_account(account);
      struct BouncerSession *next;

      for (session = as ? as->as_sessions : NULL; session; session = next) {
        next = session->hs_anext;
        if (0 == strcmp(session->hs_sessid, sessid))
          bounce_apply_remote_oper_grant(cptr, session, NULL, 0, "");
      }
      break;
    }
    session = bso_target(account, sessid, line_kc, &refused);
    if (!session && refused) {
      log_write(LS_USER, L_INFO, 0, "BS O: %s grants oper %s on %s's session "
                "%s of Keycloak id %s; ours under that id belongs to another "
                "user: not applied", cli_name(sptr), opername, account, sessid,
                line_kc);
      break;
    }
    if (session)
      bounce_apply_remote_oper_grant(cptr, session, opername, granted_at,
                                     line_kc);
    break;
  }

  case 'T': /* Transfer ownership (SQUIT promotion) */
  {
    /* BS T <account> <sessid> <new-origin>
     * Updates hs_origin so BS S and other origin-gated operations
     * route to the new managing server.
     */
    const char *new_origin;

    if (parc < 5)
      break;

    new_origin = parv[4];
    session = bounce_find_by_token_sessid(account, sessid);
    if (session) {
      struct Client *p = session->hs_client;

      ircd_strncpy(session->hs_origin, new_origin,
                    sizeof(session->hs_origin));
      /* The numeric that goes with the origin: the new primary's, which
       * the BX P before this line installed -- a member's end and the
       * auto-resume resolve the primary from the pair when the slot is
       * empty.  Its server's copy is live. */
      if (p && IsUser(p) && cli_user(p) && cli_user(p)->server
          && 0 == strcmp(cli_yxx(cli_user(p)->server), new_origin)) {
        ircd_strncpy(session->hs_ghost_numeric, cli_yxx(p),
                     sizeof(session->hs_ghost_numeric));
        bounce_peer_holding_clear(session, cli_user(p)->server);
      }
      Debug((DEBUG_INFO, "BS T: session %s/%s ownership transferred to %s",
             account, sessid, new_origin));
    }

    /* Forward */
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_SESSION,
                          cptr,
                          "T %s %s %s",
                          account, sessid, new_origin);
    break;
  }

  default:
    break;
  }

  return 0;
}

/* ---------------------------------------------------------------- */
/* Internal helper: find session by account + sessid                 */
/* ---------------------------------------------------------------- */

/** Find a session by account + session ID (for P10 messages). */
static struct BouncerSession *bounce_find_by_token_sessid(const char *account,
                                                          const char *sessid)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  struct BouncerSession *s;

  if (!as)
    return NULL;

  for (s = as->as_sessions; s; s = s->hs_anext) {
    if (0 == strcmp(s->hs_sessid, sessid))
      return s;
  }
  return NULL;
}


/* ---------------------------------------------------------------- */
/* SQUIT alias promotion                                             */
/* ---------------------------------------------------------------- */

/** Promote an alias to primary for a bouncer session.
 * Extracts the promotion logic shared by disconnect handlers and SQUIT.
 *
 * Tiebreaker: oldest connection (lowest cli_firsttime) wins.  This is
 * deterministic across all servers, ensuring consistent promotion during
 * SQUIT when multiple servers independently promote.
 *
 * After promotion, callers MUST call exit_client() on the old primary
 * to propagate S2S QUIT and free the numeric.  The old primary is already
 * removed from all channels here, so exit_client produces no visible QUIT.
 *
 * @param[in] session     Session whose primary is departing.
 * @param[in] local_only  Non-zero: only consider local-server aliases.
 *                        Returns -1 (caller falls through to
 *                        bounce_hold_client) if no local alias exists.
 *                        Used by m_quit.c to do an immediate promote
 *                        only when the chosen alias is on this server
 *                        — same-server alias state is synchronously
 *                        authoritative, so the BX P broadcast can't
 *                        race a concurrent BX X from the alias's
 *                        home server (we ARE the home server).
 * @return 0 on success, -1 if no eligible alias.
 */
int bounce_promote_alias(struct BouncerSession *session, int local_only)
{
  int j, k;
  const char *winner_numeric = NULL;
  const char *winner_server = NULL;
  struct Client *alias;
  struct Client *old_primary;
  char old_numeric[6];
  char ask_old[6] = "";  /* the old primary's own numeric, for an ask's answer */
  char saved_winner[6];  /* Copy of winner_numeric — pointer invalidated by memmove */
  char saved_server[3];  /* Copy of winner_server — same issue */
  struct Membership *member;
  int winner_idx = -1;
  time_t oldest_time = 0;
  time_t winner_activity = 0;
  const char *me_yxx;

  if (session->hs_alias_count <= 0)
    return -1;

  /* A merge decision pending on a link goes first, with the membership
   * before this promote (fix round 5): the promote itself recomputes
   * nothing. */
  away_merge_promote(session);

  /* A1: Save old primary reference before any changes.
   * May be NULL in SQUIT path (nulled by bounce_prepare_squit_promotions). */
  old_primary = session->hs_client;
  if (old_primary) {
    ircd_snprintf(0, old_numeric, sizeof(old_numeric), "%s%s",
                  cli_yxx(cli_user(old_primary)->server), cli_yxx(old_primary));
    ircd_strncpy(ask_old, old_numeric, sizeof(ask_old));
  }

  /* A0: the connection the user was actually using wins -- most recent
   * activity (local: the idle clock; remote: the replicated ba_last_active,
   * kept live by BX U la=), ties broken by the oldest connection (lowest
   * cli_firsttime), which was the whole rule while activity only
   * replicated at link time.  When `local_only` is set, candidates on
   * remote servers are skipped — the caller has decided that a
   * cross-server promote is unsafe in its call context (typical:
   * m_quit's immediate-promote path, which can't safely emit BX P
   * against an alias whose home server may be concurrently emitting
   * BX X for it). */
  me_yxx = cli_yxx(&me);
  for (j = 0; j < session->hs_alias_count; j++) {
    struct Client *candidate = findNUser(session->hs_aliases[j].ba_numeric);
    time_t activity;
    if (!candidate || !IsBouncerAlias(candidate))
      continue;
    if (local_only
        && 0 != strcmp(session->hs_aliases[j].ba_server, me_yxx))
      continue;
    /* Never another copy's device: it follows that copy's primary, whose
     * holder decides for it.  Made our primary, it would carry the
     * session under our nick into channels it is not in as a member. */
    if (!session_alias_is_own(session, candidate))
      continue;
    activity = session->hs_aliases[j].ba_last_active;
    if (MyConnect(candidate) && cli_user(candidate)
        && cli_user(candidate)->last > activity)
      activity = cli_user(candidate)->last;
    if (!winner_numeric
        || activity > winner_activity
        || (activity == winner_activity && cli_firsttime(candidate) < oldest_time)) {
      winner_activity = activity;
      oldest_time = cli_firsttime(candidate);
      winner_server = session->hs_aliases[j].ba_server;
      winner_numeric = session->hs_aliases[j].ba_numeric;
      winner_idx = j;
    }
  }

  if (!winner_numeric || winner_idx < 0)
    return -1;

  /* Save winner_numeric and winner_server — they're pointers into
   * hs_aliases[] which will be invalidated by the memmove that removes
   * the winner from the array. */
  ircd_strncpy(saved_winner, winner_numeric, sizeof(saved_winner));
  ircd_strncpy(saved_server, winner_server, sizeof(saved_server));
  winner_numeric = saved_winner;
  winner_server = saved_server;

  alias = findNUser(winner_numeric);
  if (!alias || !IsBouncerAlias(alias))
    return -1;

  /* A primary kept for a crossed promote (a split takes it away before
   * its holder decided): our legacy links hold the noted face for it, not
   * its own numeric.  The BX P renumbers that face to the winner, and the
   * note is done. */
  if (old_primary && crossed_state(session) == BOUNCE_NOTE_KEPT) {
    ircd_strncpy(old_numeric, session->hs_crossed_face, sizeof(old_numeric));
    crossed_note_clear(session);
  }

  Debug((DEBUG_INFO, "bounce_promote_alias: promoting alias %s (server %s) "
         "for session %s/%s",
         winner_numeric, winner_server,
         session->hs_account, session->hs_sessid));

  /* Promote: clear CHFL_ALIAS on all channel memberships, restore modes */
  for (member = cli_user(alias)->channel; member;
       member = member->next_channel) {
    if (IsMemberAlias(member)) {
      struct Channel *chptr = member->channel;

      member->status &= ~CHFL_ALIAS;

      /* Restore mode flags from session replica */
      for (k = 0; k < session->hs_chancount; k++) {
        if (0 == ircd_strcmp(session->hs_channels[k].name, chptr->chname)) {
          /* Never a swap's marks (a snapshot of an earlier build): they
           * follow by untold_marks_kept() below, or not at all. */
          member->status |= session->hs_channels[k].modes & ~CHFL_UNTOLD_MARKS;
          break;
        }
      }
      /* What a swap held back from a link on the old primary's membership
       * comes over with the channel only where the marks still name that
       * link (untold_marks_kept(); the BX P receiver keeps the same rule):
       * an ask's answer then says it naming the new primary
       * (relay_ask_renumbered()). */
      if (old_primary) {
        struct Membership *om = find_member_link(chptr, old_primary);

        if (om)
          member->status |= untold_marks_kept(old_primary, alias, om->status);
      }

      /* Fix counters: was tracked in aliases, now in users */
      if (chptr->aliases > 0)
        --chptr->aliases;
      ++chptr->users;
      ++((cli_user(alias))->joined);
      if (!IsSSL(alias) && !IsChannelService(alias))
        ++chptr->nonsslusers;
      if (IsAccount(alias))
        channel_authusers_add(chptr, 1);   /* re-decides the window (R43) */
    }
  }

  /* Clear alias flags — promoted alias becomes a normal primary.
   * Do NOT set IsBouncerHold: the promoted alias is a live connection,
   * not a ghost.  bounce_should_hold() needs to be able to create a
   * ghost if the promoted alias later disconnects. */
  {
    struct bounce_counts was;

    count_held(alias, &was);
    ClearBouncerAlias(alias);
    /* A primary now, announced: an alias of ours was counted as a socket
     * and a registered user only, an alias another server introduced by
     * BX C nowhere (it is that server's user now, in its count). */
    bounce_count_converted(alias, &was, cli_user(alias)->server, "promote");
  }
  alias_set_primary(alias, NULL);   /* a primary now */

  /* Preserve cli_lastnick across the promote.  Earlier this site reset
   * cli_lastnick to CurrentTime under the rationale "ensures promoted
   * alias wins over stale ghosts from reconnect" — but that defense
   * only worked under the classic same-user@host rule (newer wins) and
   * destroyed the session's age signal in every cross-server compare.
   *
   * The same-account override in m_nick.c flips collision resolution
   * to older-wins for matching accounts (so a bouncer session that's
   * existed for 20 minutes correctly beats a freshly-attached peer
   * connection on the other side of a link).  Bumping to CurrentTime
   * here would invert that — the just-promoted alias would lose every
   * cross-server collision against any peer with a stable older TS.
   *
   * The alias's lastnick at this point is the value inherited from
   * primary at bounce_setup_local_alias time (line 6172 in this file),
   * which is the session's original age.  Keep it. */

  /* Add to nick hash (aliases aren't in nick hash) */
  hAddClient(alias);

  /* opers / inv_clients: ClearBouncerAlias above made @a alias a real primary,
   * so reconcile its counting.  Flag-keyed + idempotent: a LOCAL alias was
   * already counted when created (no-op here); a REMOTE alias was never counted
   * (copy_umodes skipped the ineligible remote alias) and is bumped now that it
   * is an eligible primary.  Replaces the old unconditional ++ which double-
   * counted local aliases. */
  userstats_count_sync(alias);

  /* Remove promoted alias from hs_aliases[] */
  if (winner_idx < session->hs_alias_count - 1)
    memmove(&session->hs_aliases[winner_idx],
            &session->hs_aliases[winner_idx + 1],
            (session->hs_alias_count - 1 - winner_idx)
              * sizeof(struct BounceAlias));
  session->hs_alias_count--;

  /* Cancel hold timer if running — every HOLDING→ACTIVE transition must do this.
   * Without this, timer_init() on a still-queued timer corrupts the list. */
  if (t_active(&session->hs_hold_timer))
    timer_del(&session->hs_hold_timer);

  /* Update session to point to promoted alias.
   * Transition to ACTIVE — the promoted alias is a live connection. */
  {
    /* Per redesign C.2: detect "we held the primary locally → we no
     * longer hold any local Client" via runtime checks, not hs_origin.
     * Snapshot pre-update; the swap to `alias` happens next. */
    int we_were_holding_primary = (old_primary && MyConnect(old_primary));
    /* Close the attached stretch of the outgoing primary (nothing when
     * the session was held: the hold closed it) and open the new one if
     * the promoted alias is ours; a remote one starts its own stretch on
     * its server when BX P arrives. */
    bounce_accrue_active(session);
    session->hs_attach_time = MyConnect(alias) ? CurrentTime : 0;
    /* A device on another server takes over by our BX P: its own exit,
     * sent while it was still an alias there, can cross the BX P
     * (bounce_crossed_bxx_action()).  This server decides then.  A
     * member's end its server sent before it read the BX P is returned to
     * it (bounce_bse_action()). */
    handoff_set(session, MyConnect(alias) ? NULL : winner_numeric);
    session->hs_client = alias;
    /* A device's server that has not read the BX P below yet still names
     * the old primary in its BX C (bxc_renumbered_primary()).  A split's
     * promote has no old primary here: its server left with it. */
    ircd_strncpy(session->hs_renumbered_from, old_primary ? old_numeric : "",
                 sizeof(session->hs_renumbered_from));
    /* The promoted face shows what the session's face showed: no line, no
     * aggregation (no recompute at a promote, user 2026-11-07). */
    face_keeps_shown_away(session, old_primary, alias);
    session->hs_state = BOUNCE_ACTIVE;
    /* A promotion is never activity: the session's clock becomes the
     * later of its own and the promoted device's, never "now" (a
     * declared-away device that takes over keeps the time it was given;
     * an old primary active after the device attached is not stepped
     * back).  Restated to every server behind the BX P (below).  The
     * session's side includes the old primary's own idle clock when it
     * is ours: a primary that attached or revived declared away holds
     * user->last = the session's latest activity then, a device's
     * included, which can be later than hs_last_active (WHOIS idle read
     * it; leaving it out stepped idle back). */
    {
      time_t old_la = session->hs_last_active;

      if (old_primary && MyConnect(old_primary) && cli_user(old_primary)
          && cli_user(old_primary)->last > old_la)
        old_la = cli_user(old_primary)->last;
      session->hs_last_active =
        (time_t)bounce_promote_last_active((long)old_la,
                                           (long)winner_activity,
                                           (long)CurrentTime);
    }
    session->hs_disconnect_time = 0;
    ircd_strncpy(session->hs_origin, cli_yxx(cli_user(alias)->server),
                  sizeof(session->hs_origin));
    /* ... under the numeric the promoted connection has there, the pair
     * the BX P and BS T receivers keep too (W3 12c-2a). */
    ircd_strncpy(session->hs_ghost_numeric, cli_yxx(alias),
                 sizeof(session->hs_ghost_numeric));
    bounce_peer_holding_clear(session, cli_user(alias)->server);
    /* Session moved to a different server — delete stale MDBX record.
     * Without this, both servers persist the session and both restore
     * a ghost on restart, causing a nick collision on link. */
    if (we_were_holding_primary && !session_has_local_holder(session))
      bounce_db_del(session->hs_sessid);
    /* Our device is the primary now (every promote with a local winner,
     * the crossed one at BX X included): the record is ours to write --
     * with no hold behind it there may be none -- and the next persist
     * tick writes it, stamped for an unclean exit (bounce_record_stamp()).
     * After hs_state (#1). */
    if (MyConnect(alias))
      bounce_session_mark_dirty(session);
    /* Live again under the device: the last hold is over. */
    bounce_hold_reason_done(session, 0);
    /* The promoted device already holds the session's oper state, on
     * every server (bounce_copy_privs()).  It is not opered here from
     * this server's Operator block of the grant's name: that block need
     * not be the one the user authenticated to, and a local grant (+O)
     * made on another server would reach this one by it. */
  }

  /* A2: Update remaining aliases' alias_primary to point to new primary.
   * Must happen BEFORE A4 (remove old_primary from channels) so that
   * bounce_sync_alias_part() finds no aliases pointing to old_primary. */
  for (j = 0; j < session->hs_alias_count; j++) {
    struct Client *sibling = findNUser(session->hs_aliases[j].ba_numeric);
    if (sibling && IsBouncerAlias(sibling)) {
      alias_set_primary(sibling, alias);
    }
  }

  /* A0b/A3: Broadcast BX P + BS T to all servers.
   * In SQUIT path old_primary is NULL — use winner_numeric as fallback
   * (remote handlers will find old_client=NULL and forward as no-op).
   * BS T uses winner_server for consistency when multiple servers
   * independently promote during SQUIT. */
  sendcmdto_serv_butone(&me, CMD_BOUNCER_TRANSFER, NULL,
                        "P %s %s %s %s",
                        old_primary ? old_numeric : winner_numeric,
                        winner_numeric,
                        session->hs_sessid, cli_name(alias));
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_SESSION, NULL,
                        "T %s %s %s",
                        session->hs_account, session->hs_sessid,
                        winner_server);
  /* The outgoing stretch was just accrued: the new holder gets the
   * count and the total, and, when the promoted device is ours, the
   * start of the stretch that opens here. */
  bounce_emit_hold_inputs(session);
  /* ... and the session's clock under the new primary's numeric, forced
   * (no quiet period, no device needed): every receiver of the BX P keeps
   * the later of its own copy and this, so no server shows the promotion
   * as activity and all of them end on the same time.  BX P itself stays
   * as it was (the line a legacy server and X3 parse). */
  {
    char full_numeric[6];

    ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                  cli_yxx(cli_user(alias)->server), cli_yxx(alias));
    /* What the replicas now know of the primary's activity. */
    session->hs_last_active_emitted = session->hs_last_active;
    bounce_emit_last_active(full_numeric, session->hs_last_active);
  }

  /* A4: Remove old primary from channels silently.
   * After this, callers' exit_client() produces no visible QUIT
   * (sendcmdto_common_channels_butone is a no-op with no channels). */
  if (old_primary)
    remove_user_from_all_channels(old_primary);

  /* An ask for the old primary: waiting, it has its answer A (it left: a
   * split that took its server, or its quit); answered, it follows the
   * handover.  What the swap held back from the ask's link is judged and
   * said naming the promoted device. */
  if (ask_old[0])
    relay_ask_renumbered(ask_old, alias);

  return 0;
}

/** Timer callback for cross-server deferred promote.
 *
 * Fires from the 0-tick timer armed by
 * `bounce_schedule_cross_server_promote`.  Re-evaluates the alias
 * list (a BX X read in the intervening tick has removed its alias;
 * one still on the wire has not, and can cross the BX P sent here) and
 * promotes any-server winner.  If the session has revived (state == ACTIVE) between
 * schedule and fire, this is a no-op.  If no alias remains alive,
 * the session stays HOLDING and the regular hold-expire path will
 * eventually destroy or promote it -- at once for a brief hold (the
 * hold preference is off: bounce_hold_remaining() is 0), whose expiry
 * then ends the session.  Never ended from here: this timer lives in the
 * session, which must outlive its callback.
 */
static void bounce_finish_cross_server_promote(struct Event *ev)
{
  struct BouncerSession *session;
  struct Client *ghost;
  int promoted;

  assert(0 != ev_timer(ev));
  assert(0 != t_data(ev_timer(ev)));

  if (ev_type(ev) == ET_DESTROY)
    return;

  session = (struct BouncerSession *)t_data(ev_timer(ev));
  if (!session)
    return;

  /* Session may have revived via SASL (BOUNCE_ACTIVE), been moved
   * (BOUNCE_DESTROYING), or had its primary returned by some other
   * path between schedule and fire.  Only promote from a still-
   * holding session. */
  if (session->hs_state != BOUNCE_HOLDING) {
    Debug((DEBUG_INFO,
           "Bouncer: deferred-promote skipped — session %s no longer "
           "HOLDING (state=%d)", session->hs_sessid, session->hs_state));
    return;
  }

  ghost = session->hs_client;
  if (!ghost || !IsBouncerHold(ghost)) {
    Debug((DEBUG_INFO,
           "Bouncer: deferred-promote skipped — session %s ghost gone",
           session->hs_sessid));
    return;
  }

  if (session->hs_alias_count <= 0) {
    Debug((DEBUG_INFO,
           "Bouncer: deferred-promote skipped — session %s has no aliases "
           "(all dropped while deferred); hold-expire will handle",
           session->hs_sessid));
    return;
  }

  /* Promote.  Pick any alias: a BX X for one that was read by this tick
   * has removed it; one still on the wire can still cross this BX P. */
  promoted = bounce_promote_alias(session, 0 /* any */);
  if (promoted == 0) {
    /* Promote succeeded.  Exit ghost cleanly — same pattern as
     * bounce_hold_expire's promote-and-retire branch. */
    ClearBouncerHold(ghost);
    SetBouncerInternalDestroy(ghost);
    exit_client(ghost, ghost, &me, "Session transferred");
    Debug((DEBUG_INFO,
           "Bouncer: deferred-promote completed for session %s",
           session->hs_sessid));
  } else {
    Debug((DEBUG_INFO,
           "Bouncer: deferred-promote — no eligible alias for session %s; "
           "leaving HOLDING (hold-expire will handle%s)",
           session->hs_sessid,
           session->hs_hold_brief ? ", at once: a brief hold" : ""));
  }
}

void bounce_schedule_cross_server_promote(struct BouncerSession *session)
{
  assert(0 != session);

  if (t_active(&session->hs_promote_timer))
    return; /* already scheduled; idempotent */

  Debug((DEBUG_INFO,
         "Bouncer: scheduling cross-server promote for session %s "
         "(aliases=%d) at next tick",
         session->hs_sessid, session->hs_alias_count));

  timer_init(&session->hs_promote_timer);
  timer_add(&session->hs_promote_timer, bounce_finish_cross_server_promote,
            (void *)session, TT_RELATIVE, 0);
}

/** The uplink of server @a srv (bounce_server_at_or_behind()'s walk). */
static const void *server_uplink(const void *srv)
{
  struct Client *s = (struct Client *)srv;

  return (s && cli_serv(s)) ? (const void *)cli_serv(s)->up : NULL;
}

/** Is @a srv the server @a departing, or a server behind it?  Both are
 * server Clients; NULL is behind nothing. */
static int bounce_server_behind(const struct Client *srv,
                                const struct Client *departing)
{
  return bounce_server_at_or_behind(srv, departing, server_uplink);
}

/** Prepare bouncer sessions for SQUIT promotion.
 * Called from exit_client() BEFORE exit_downlinks().
 *
 * A session is readied when its primary leaves with the split: a client
 * of the departing server or of a server behind it.  Where the primary
 * is decides, not the origin the record noted -- that one goes stale
 * (a ghost rebind keeps it, a merge points it at the server merged
 * into), and deciding by it left an alias here without a primary when
 * the primary had moved to the departing server, and ended a record
 * whose primary is our own live client or held ghost.  Only a session
 * with no primary at all (a replica whose primary never resolved) still
 * goes by its origin (bounce_squit_prepares()).
 *
 * A readied session drops the roster entries of aliases behind the
 * departing server; if any alias survives, hs_promoting suppresses
 * bounce_sync_alias_part() during the exit_downlinks() pass and
 * bounce_execute_squit_promotions() promotes one.
 *
 * @param[in] server The departing server.
 */
void bounce_prepare_squit_promotions(struct Client *server)
{
  int i, j;
  struct BouncerSession *session, *next;
  const char *departed_yxx = cli_yxx(server);

  /* A relay ask over a link that goes is dropped, and one to a server
   * that goes is owed no PONG: before the promotions below, which can
   * answer it. */
  relay_ask_squit(server);
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (session = tokenHash[i]; session; session = next) {
      struct Client *primary = session->hs_client;

      next = session->hs_tnext;   /* the no-alias branch may destroy `session` */
      if (!bounce_squit_prepares(primary != NULL,
                                 primary && MyConnect(primary),
                                 bounce_server_behind(bounce_primary_server(session),
                                                      server),
                                 bounce_server_behind(FindNServer(session->hs_origin),
                                                      server)))
        continue;

      /* Remove the alias entries behind the departing server */
      j = 0;
      while (j < session->hs_alias_count) {
        if (bounce_server_behind(FindNServer(session->hs_aliases[j].ba_server),
                                 server)) {
          /* Shift remaining entries down */
          if (j < session->hs_alias_count - 1)
            memmove(&session->hs_aliases[j], &session->hs_aliases[j + 1],
                    (session->hs_alias_count - 1 - j) * sizeof(struct BounceAlias));
          session->hs_alias_count--;
          /* Don't increment j — shifted entry now at j */
        } else {
          j++;
        }
      }

      /* If any aliases survive, mark for promotion.
       *
       * Do NOT null hs_client here.  The original ordering called
       * execute_squit_promotions AFTER exit_downlinks (which would
       * free the primary), and the nulling was necessary to avoid a
       * dangling-pointer dereference inside promote.  With the new
       * ordering (execute BEFORE exit_downlinks, see s_misc.c),
       * promote runs while the primary is still alive — keeping
       * hs_client lets promote take its normal old_primary path:
       *   - construct old_numeric for BX P broadcast
       *   - remove_user_from_all_channels(old_primary), which is the
       *     critical step that prevents exit_downlinks's eventual
       *     exit_one_client(primary) from broadcasting a phantom-self
       *     QUIT to the promoted alias's user. */
      if (session->hs_alias_count > 0) {
        session->hs_promoting = 1;
        Debug((DEBUG_INFO, "bounce_prepare_squit: session %s/%s has %d "
               "surviving aliases, marking for promotion",
               session->hs_account, session->hs_sessid,
               session->hs_alias_count));
      } else {
        /* No surviving aliases — session enters HOLDING from MDBX on
         * reconnect.  hs_client gets cleared here because there's no
         * promote to consume it; exit_downlinks will free the primary
         * and we don't want a dangling pointer in the session record. */
        session->hs_client = NULL;
        Debug((DEBUG_INFO, "bounce_prepare_squit: session %s/%s has no "
               "surviving aliases", session->hs_account, session->hs_sessid));
        /* A replica with nothing local behind it is now unreachable
         * state: no holder here, and its primary (or, for one that never
         * had a primary here, its origin) just left.  Keeping it
         * made it immortal -- the next link burst re-exported it as
         * "holding", the peer seeded a fresh replica from ours, and the
         * pair kept each other alive across restarts while blocking
         * every login for the account (the pool00 zombie, 2026-09-16).
         * Every server applies this rule to its own replicas, so no BS X
         * is needed; if the departed server still holds the session it
         * announces it again on relink and we build a fresh replica. */
        if (!session_has_local_holder(session)) {
          Debug((DEBUG_INFO, "bounce_prepare_squit: dropping replica "
                 "%s/%s: its primary left with %s", session->hs_account,
                 session->hs_sessid, departed_yxx));
          bounce_destroy(session);
        }
      }
    }
  }
}

/** Execute SQUIT promotions for bouncer sessions.
 * Called from exit_client() AFTER exit_downlinks().
 *
 * For each session marked hs_promoting, delegates to bounce_promote_alias()
 * for the actual promotion logic (tiebreaker, counter fixup, broadcast).
 *
 * @param[in] server The departing server (for logging).
 */
void bounce_execute_squit_promotions(struct Client *server)
{
  int i;
  struct BouncerSession *session;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++) {
    for (session = tokenHash[i]; session; session = session->hs_tnext) {
      if (!session->hs_promoting)
        continue;

      session->hs_promoting = 0;

      if (bounce_promote_alias(session, 0) != 0) {
        /* No viable alias — session becomes orphaned */
        session->hs_client = NULL;
        Debug((DEBUG_INFO, "bounce_execute_squit: no alias to promote "
               "for session %s/%s",
               session->hs_account, session->hs_sessid));
      }
    }
  }
}

/* ---------------------------------------------------------------- */
/* Hold mode                                                         */
/* ---------------------------------------------------------------- */

/** @a s's hold preference for its primary @a cptr, a local logged-in
 * client: the session's override, else +b, else the account's stored
 * preference, else the class's (a bouncer class holds) or the network
 * default.  The one reading the disconnect and the record's stamp share. */
static int session_hold_wanted(struct BouncerSession *s, struct Client *cptr)
{
  struct ConnectionClass *cls;
  char hold_val[64];

  /* Check hold preference: session override > user mode/metadata > default */
  if (s->hs_hold_override >= 0)
    return s->hs_hold_override;
  /* User has +b mode set (synced with $draft/persistence/hold metadata) */
  if (IsBncHoldPref(cptr))
    return 1;
  /* Check persistent metadata — cli_metadata may not be populated
   * after a restart; metadata_account_get reads from mdbx. */
  if (metadata_account_get(cli_account(cptr), "draft/persistence/hold", hold_val) == 0)
    return hold_val[0] != '0';
  /* Bouncer class defaults to hold; normal class follows feature flag */
  cls = get_client_class_conf(cptr);
  return (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
         || feature_bool(FEAT_BOUNCER_DEFAULT_HOLD);
}

/** The ACTIVE session whose primary is @a cptr, a logged-in client, with
 * its hold preference in *wants_hold; NULL when there is none. */
static struct BouncerSession *active_session_of_primary(struct Client *cptr,
                                                        int *wants_hold)
{
  struct AccountSessions *as;
  struct BouncerSession *s;

  *wants_hold = 0;

  /* Find an ACTIVE session attached to this client */
  as = bounce_find_by_account(cli_account(cptr));
  if (!as)
    return NULL;

  for (s = as->as_sessions; s; s = s->hs_anext) {
    if (s->hs_client == cptr && s->hs_state == BOUNCE_ACTIVE) {
      *wants_hold = session_hold_wanted(s, cptr);
      return s;
    }
  }

  return NULL;
}

/** What a disconnect of @a cptr decides from (bounce_disconnect_action()),
 * filled in @a f; the session it would keep, or NULL.  The guards come
 * first: a session is looked up only for a client every guard lets
 * through. */
static struct BouncerSession *disconnect_facts(struct Client *cptr,
                                               struct bounce_disconnect_facts *f)
{
  struct BouncerSession *s = NULL;

  memset(f, 0, sizeof(*f));
  /* Forced exits: never hold (or promote for) a /KILL'd user */
  f->killed = HasFlag(cptr, FLAG_KILLED) ? 1 : 0;
  f->bouncer_on = bounce_enabled_for(cptr);
  f->logged_in = IsAccount(cptr) ? 1 : 0;
  /* Only local clients can enter hold on this server */
  f->local_user = MyUser(cptr) ? 1 : 0;
  if (!f->killed && f->bouncer_on && f->logged_in && f->local_user)
    s = active_session_of_primary(cptr, &f->wants_hold);
  f->active_primary = s != NULL;
  f->own_aliases = session_own_alias_count(s);
  return s;
}

/** Check if a client should enter bouncer hold mode on disconnect.
 * Returns the session if:
 * - Bouncer feature is enabled
 * - Client has an account
 * - Client has an active session attached
 * - Hold is enabled (per-session, account, or default)
 */
struct BouncerSession *bounce_should_hold(struct Client *cptr)
{
  struct bounce_disconnect_facts f;
  struct BouncerSession *s = disconnect_facts(cptr, &f);

  return (s && f.wants_hold) ? s : NULL;
}

/** The value of a session's BX U ta= as this server says it
 * (bounce_ta_read()): the closed attached time, and, when the primary is
 * this server's own, the start of the stretch its socket has been
 * attached -- 0 for a session that is held.  For another server's
 * primary the closed total alone: only that server knows the start. */
static const char *bounce_ta_value(struct BouncerSession *session, char *buf,
                                   size_t len)
{
  struct Client *primary = session->hs_client;

  if (primary && cli_user(primary) && cli_user(primary)->server == &me)
    ircd_snprintf(0, buf, len, "%Tu %Tu", session->hs_total_active,
                  session->hs_state == BOUNCE_ACTIVE
                  ? session->hs_attach_time : (time_t)0);
  else
    ircd_snprintf(0, buf, len, "%Tu", session->hs_total_active);
  return buf;
}

/** Tell the peers a session's active time (BX U ta=): a replica learns it
 * only from the BS C that created it, so the server that becomes the
 * holder by a promotion or a move armed the earned hold from a stale
 * figure (deferred-items B3).  Sent where it grows (the hold, a
 * promotion, a split-merge demote) and in the burst; receivers keep the
 * larger, so order and stale bursts cannot lower it. */
static void bounce_emit_total_active(struct BouncerSession *session)
{
  char full_numeric[16], value[48];
  struct Client *primary = session->hs_client;

  if (!primary || !cli_user(primary) || !cli_user(primary)->server)
    return;
  /* A client that is still registering has no numeric to be named by. */
  if (!cli_yxx(primary)[0])
    return;
  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(primary)->server), cli_yxx(primary));
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL, "U %s :ta=%s",
                        full_numeric,
                        bounce_ta_value(session, value, sizeof(value)));
}

/** Tell the peers both figures a session's hold is earned from: the
 * connection count, then the attached time (with the start of the open
 * stretch when the primary is ours).  Sent wherever a copy starts
 * following a primary -- a hold, a promotion, a demote, every BS A of a
 * primary of ours, a BX P that makes our connection the primary, a
 * device of another server attaching to our primary, our copy yielding
 * to another server's primary -- so the server that holds the session
 * next arms the hold from its whole history and every server shows the
 * same figure meanwhile.  Always after the line that makes the
 * receivers' copies name that primary: both lines find the session by
 * it. */
static void bounce_emit_hold_inputs(struct BouncerSession *session)
{
  bounce_emit_connect_count(session);
  bounce_emit_total_active(session);
}

/** Tell the BX-aware peers a connection's activity time (BX U
 * <YYXXX> :la=<ts>), the one emitter of la= (bouncer_wire.h: the activity
 * clocks).  Receivers merge it by max, clamped to their clock
 * (bounce_la_merge()), into the primary's clock or the device's roster
 * entry, whichever the numeric is there.  @a full_numeric is a live
 * client's server YY plus its XXX (never built from hs_origin, #3).
 * Nothing for an unknown time. */
static void bounce_emit_last_active(const char *full_numeric, time_t la)
{
  if (!full_numeric || !full_numeric[0] || la <= 0)
    return;
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                        "U %s :la=%lu", full_numeric, (unsigned long)la);
}

/** Say the figures of every session that owes them
 * (bounce_owe_hold_inputs()): the body of the timer below. */
static void bounce_say_owed_hold_inputs(void)
{
  struct AccountSessions *as;
  struct BouncerSession *session;
  int h;

  for (h = 0; h < BOUNCE_ACCOUNT_HASHSIZE; h++)
    for (as = accountHash[h]; as; as = as->as_hnext)
      for (session = as->as_sessions; session; session = session->hs_anext)
        if (session->hs_inputs_owed) {
          session->hs_inputs_owed = 0;
          bounce_emit_hold_inputs(session);
        }
}

static struct Timer hold_inputs_timer;

static void bounce_hold_inputs_cb(struct Event *ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;
  bounce_say_owed_hold_inputs();
}

/** Our copy of @a session has just taken another server's client as its
 * primary by a yield: this server says its own figures under that
 * primary (bounce_emit_hold_inputs()), so the larger count and the
 * larger attached time survive on every server -- at the next timer run,
 * after the line being handled.  Not now: the handler has yet to pass
 * that line on, and a server behind us files the figures by a primary
 * its copy learns from it; said first, they would find no copy there and
 * be dropped.  The mark is on the record, so a session that ends
 * meanwhile owes nothing, and one whose primary changed again says its
 * figures under the primary it has then. */
static void bounce_owe_hold_inputs(struct BouncerSession *session)
{
  session->hs_inputs_owed = 1;
  if (t_active(&hold_inputs_timer))
    return;
  timer_add(timer_init(&hold_inputs_timer), bounce_hold_inputs_cb, NULL,
            TT_RELATIVE, 0);
}

/** Tell the BX-aware peers a session's connection count (BX U cc=), so a
 * replica that later becomes the holder arms the same earned hold. */
static void bounce_emit_connect_count(struct BouncerSession *session)
{
  char full_numeric[16];
  struct Client *primary = session->hs_client;

  if (!primary || !cli_user(primary) || !cli_user(primary)->server)
    return;
  /* A client that is still registering has no numeric: the line would
   * name nobody, and every receiver would drop it. */
  if (!cli_yxx(primary)[0])
    return;
  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(primary)->server), cli_yxx(primary));
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                        "U %s :cc=%u", full_numeric, session->hs_connect_count);
}

/** Another server states @a sess's connection count (BX U cc=).  Every
 * server a connection lands on counts it on its own copy and says so (a
 * resume on the holder, a device anywhere), so, like ta=, the count only
 * grows and the larger figure wins whatever the order: a copy that missed
 * a connection never takes one back from the others.  A figure taken goes
 * into the record at the next persist tick, on a server that keeps one
 * (the primary's, or one with a device of the session).  Nothing brings
 * the figure down again: a wrong one from a peer stays, on every copy. */
static void bounce_count_heard(struct BouncerSession *sess, unsigned int cc)
{
  if (cc <= sess->hs_connect_count)
    return;
  sess->hs_connect_count = cc;
  bounce_session_mark_dirty(sess);
}

/** Another server, or a record that joins this one, states @a sess's
 * closed attached time (BX U ta=, a yield's merge).  Like the count it
 * only grows, so the larger figure stays, and a figure taken is part of
 * the record that is saved: the server that holds the session would
 * otherwise come back from a crash with the smaller one. */
static void bounce_total_heard(struct BouncerSession *sess, time_t total)
{
  if (total <= sess->hs_total_active)
    return;
  sess->hs_total_active = total;
  bounce_session_mark_dirty(sess);
}

/** One more connection of @a session.  The count stops at its ceiling:
 * it never wraps to a session with no connections, whatever figure a
 * peer stated. */
static void bounce_count_one(struct BouncerSession *session)
{
  if (session->hs_connect_count < UINT_MAX)
    session->hs_connect_count++;
}

/** A connection of ours joins @a session as a device: a login's alias
 * attach (bounce_setup_local_alias()) or a registered client's hold-on
 * join (bounce_live_join()).  It is a connection of the session as a
 * resume from a hold is (bounce_attach(), bounce_revive()), so it earns
 * the same quarter of the base hold (bounce_hold_length()).  Counted on
 * the server it lands on, the holder or not; the other servers hear the
 * figure and keep the larger one (BX U cc=), and the record follows at
 * the next persist tick.  Called before the device's BX C: the count
 * names the primary of before, and the primary's server may hand the
 * device the session inside that BX C.  Not for a device that is only
 * filed again (a re-point, an orphan's follow, a demoted face): that is
 * no new connection. */
static void bounce_count_device_connect(struct BouncerSession *session)
{
  bounce_count_one(session);
  bounce_emit_connect_count(session);
  bounce_session_mark_dirty(session);
}

/** Transition a client to bouncer HOLDING state (ghost mode).
 * This is called from s_bsd.c when a disconnect is detected and
 * bounce_should_hold() returned a session.
 */
const char *bounce_last_hold_reason(struct Client *cptr)
{
  struct BouncerSession *session = bounce_get_session(cptr);
  if (!session || !session->hs_resume_reason[0])
    return NULL;
  return session->hs_resume_reason;
}

/** Hold @a cptr, the primary of @a session, as its ghost.  @a brief: the
 * hold is taken only for a live device on another server to take over at
 * the next tick (the session's hold preference is off) -- it has no time
 * of its own (bounce_hold_remaining()), and the hold does not persist it
 * (a roster change within its tick can: bounce_alias_untrack). */
static int bounce_hold_session(struct Client *cptr,
                               struct BouncerSession *session,
                               const char *comment, int brief)
{
  struct Membership *member;

  /* Mark client as a ghost */
  SetBouncerHold(cptr);

  /* Snapshot channel memberships into session */
  bounce_snapshot_channels(session, cptr);

  /* Mark all channel memberships as HOLDING */
  for (member = cli_user(cptr)->channel; member; member = member->next_channel)
    SetMemberHolding(member);

  /* Save the user's idle time (last PRIVMSG) for auto-replay and persistence.
   * After a restart, the ghost's user->last is lost; this session-level
   * copy survives via MDBX so replay knows how far back to go. */
  if (cli_user(cptr) && cli_user(cptr)->last > 0)
    session->hs_last_msg_time = cli_user(cptr)->last;

  /* Transition session to HOLDING state.
   * Keep hs_client pointing to the ghost for cleanup on expiry.
   * Save ghost numeric for cross-server transfer.
   */
  session->hs_state = BOUNCE_HOLDING;
  session->hs_hold_brief = brief ? 1 : 0;
  session->hs_enforced = 0; /* Phase 3: cleared on transition to HOLDING */
  session->hs_disconnect_time = CurrentTime;
  /* Record WHY -- holds suppress QUIT and never reach the connexit
   * notice, so without this the cause of death is destroyed.  Echoed
   * to the user at resume (replay_send_summary) and shown in /CHECK. */
  ircd_strncpy(session->hs_hold_reason, comment ? comment : "unknown",
               sizeof(session->hs_hold_reason) - 1);
  log_write(LS_USER, L_INFO, 0, "Bouncer %shold for %s (%s): %s%s",
            brief ? "brief " : "", session->hs_account, cli_name(cptr),
            comment ? comment : "unknown",
            brief ? " (until a live device on another server takes over)" : "");
  ircd_strncpy(session->hs_ghost_numeric, cli_yxx(cptr), sizeof(session->hs_ghost_numeric));
  session->hs_ghost_numeric[sizeof(session->hs_ghost_numeric) - 1] = '\0';  /* redundant: strlcpy already terminates */
  /* hs_client still points to cptr (now a ghost) */

  /* The stretch this socket was attached becomes active time, then the
   * hold is the earned one (spec: adaptive hold), not the flat base. */
  bounce_accrue_active(session);
  bounce_arm_hold_timer(session, 1);

  /* Broadcast detach to all servers (sends channel list for cross-server) */
  bounce_broadcast(session, 'D', NULL);
  /* Both figures the hold was earned from, with no stretch open: the
   * server that holds the session next arms from them, and every copy
   * shows the hold this one armed.  Behind the BS D, as behind every line
   * that can make a copy name this client: a copy whose primary slot was
   * empty, or named another client, takes the ghost from the BS D and
   * only then finds it for these. */
  bounce_emit_hold_inputs(session);

  /* WebSocket farewell (best effort): tell the client WHY before the
   * socket drops, so browsers see a labeled close instead of a bare
   * 1006 indistinguishable from a network cut -- unless a refusal or the
   * client's own Close already set the status.  close_connection() below
   * sends it, after what is queued.  Dead sockets (write errors, EOF)
   * can't be written to -- skip. */
  if (IsWebSocket(cptr) && !IsDead(cptr) && cli_fd(cptr) >= 0)
    websocket_set_close(cptr, 1000, comment ? comment : "held");

  /* close_connection() below zeroes the server notice mask and leaves
   * the modes, +s included, on the ghost.  Keep the mask with the
   * session: the revive gives it back, and persisted it is what the oper
   * grant restores after a restart. */
  session->hs_snomask = HasFlag(cptr, FLAG_SERVNOTICE) ? cli_snomask(cptr) : 0;
  session->hs_snomask_known = 1;

  /* A SASL exchange in flight (a re-authentication) ends with the socket,
   * as exit_client() ends it -- the hold does not go through there: the
   * local exchange's session goes and abort_sasl() drops the cookie (a
   * late Keycloak answer, keyed by descriptor and cookie, then reaches
   * nobody, even on a revived connection that got the same descriptor),
   * deletes the exchange's timer and tells services.  Left in flight, the
   * revived connection's first AUTHENTICATE was taken as the dead
   * exchange's data, and its timeout answered the new device. */
  sasl_session_free(cptr);
  if (cli_saslcookie(cptr) && !IsSASLExchangeDone(cptr))
    log_write(LS_USER, L_INFO, 0, "SASL: fd %d (%s) is held with exchange %u "
              "in flight", cli_fd(cptr), cli_name(cptr)[0] ? cli_name(cptr) : "*",
              cli_saslcookie(cptr));
  abort_sasl(cptr, 0);

  /* An asynchronous OPER check in flight ends with the socket too: its
   * answer was that socket's.  Its completion (m_oper.c,
   * oper_password_verified()) finds no client pending with its cookie and
   * drops the result -- on a revived connection given the same descriptor
   * as well -- and the ghost is not left "already in progress".  So does
   * an asynchronous SETHOST check (m_sethost.c): its completion finds no
   * client with its cookie, and the revived session's SETHOST is not
   * ignored as "already pending" for the rest of its life. */
  ClearOperPending(cptr);
  cli_opercookie(cptr) = 0;
  ClearSetHostPending(cptr);
  cli_checkcookie(cptr) = 0;

  /* Connection-scoped metadata state ends with the socket as well: it is
   * the device's, never the session's (owner, 2026-11-27).  Its
   * subscriptions go -- a held client is sent no notification, and a
   * revive gives the held client the reviving connection's list
   * (bounce_revive(), metadata_sub_move()).  So does an open metadata
   * batch: the dead socket can never end it, and a held client's batch is
   * never timed out (check_pings() walks sockets): discarded, charged by
   * size, no tail.  The discard also clears the dead batch reference
   * (con_dead_batch_clear()) and ends a live tail: nothing can send a line
   * tagged with it any more, and a revive writes the reviving
   * connection's.  Multiline's open batch is left to the revive's
   * discard. */
  metadata_sub_free(cptr);
  metadata_batch_discard(cptr);
  /* A catch-up in progress goes with the socket: no leg of it may go on
   * into a ghost with none (a slot wait's timer would), and a revive
   * starts its own. */
  replay_forget(cptr);
  /* So does the connection's in-memory PM history
   * (chathistory_ephemeral.h): the rows of the private messages a
   * recipient's SILENCE kept from being delivered are shown to the
   * connection that sent them and to nobody else, and a revive puts
   * another device's socket on this Client.  Nothing of it is carried
   * into the session, replayed to a device or sent to another server. */
  chathistory_ephemeral_purge(cptr);

  /* Close the socket but keep the client structure alive.
   * Note: We do NOT call exit_client() here - that would destroy the client.
   * We only want to close the socket connection.
   */
  close_connection(cptr);

  /* The socket is gone: a held ghost of ours from here on.  It gives up
   * its local_clients count now (RPL_LUSERME counts live sockets), and
   * FLAG_NO_LC_DECREMENT says so to its exit and to a revive; it stays a
   * registered user the network knows by N (no Q was sent: that is what
   * holding means). */
  {
    struct bounce_counts was;

    count_held(cptr, &was);
    SetNoLcDecrement(cptr);
    bounce_count_converted(cptr, &was, &me, "hold");
  }

  /* Log the hold */
  log_write(LS_USER, L_TRACE, 0, "Bouncer HOLD: %s (%s@%s) session %s - %s",
            cli_name(cptr), cli_user(cptr)->username,
            cli_user(cptr)->realhost, session->hs_sessid, comment);

  /* Note: The client structure remains in memory, in all channels,
   * with FLAG_BOUNCER_HOLD set. It will not receive messages but
   * is visible (as a ghost) in WHO/NAMES until resumed or expired.
   */

  /* Roll primary connection's data counters into session aggregates.
   * The ghost's counters become stale once the socket is gone; zero
   * them so a future revive starts fresh. */
  bounce_accumulate_and_reset_primary(session, cptr);

  /* Record disconnect event in connection history */
  bounce_history_disconnect(session, cli_sock_ip(cptr));

  /* Persist with full ghost identity + channels -- not a brief hold: a
   * restart would restore it as a full one, against the preference. */
  if (!brief)
    bounce_db_put(session);

  return 0;
}

int bounce_hold_client(struct Client *cptr, const char *comment)
{
  struct BouncerSession *session = bounce_should_hold(cptr);

  if (!session)
    return -1;
  return bounce_hold_session(cptr, session, comment, 0);
}

/** See include/bouncer_session.h. */
int bounce_promote_or_hold(struct Client *cptr, const char *reason)
{
  struct bounce_disconnect_facts f;
  struct BouncerSession *session = disconnect_facts(cptr, &f);
  enum bounce_disconnect act = bounce_disconnect_action(&f);

  if (act == BOUNCE_DISCONNECT_PROMOTE_LOCAL) {
    /* A device here takes over now; its state here is the truth, so the
     * BX P cannot cross that device's own BX X. */
    if (bounce_promote_alias(session, 1) == 0) {
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s (%s) left (%s); its device "
                "%s%s here took over session %s", cli_name(cptr),
                session->hs_account, reason ? reason : "unknown",
                cli_yxx(&me), session->hs_client ? cli_yxx(session->hs_client) : "?",
                session->hs_sessid);
      return 1;
    }
    f.local_tried = 1;
    f.own_aliases = session_own_alias_count(session);
    act = bounce_disconnect_action(&f);
  }

  switch (act) {
  case BOUNCE_DISCONNECT_HOLD_PROMOTE:
  case BOUNCE_DISCONNECT_BRIEF_PROMOTE:
    /* Held first; a device on another server is promoted at the next
     * tick, after a BX X for it that this server has already read (that
     * device's own exit).  One still on the wire can cross the BX P: not
     * closed.  With hold off the hold lasts no longer than that. */
    if (bounce_hold_session(cptr, session, reason,
                            act == BOUNCE_DISCONNECT_BRIEF_PROMOTE) != 0)
      return -1;
    bounce_schedule_cross_server_promote(session);
    return 0;
  case BOUNCE_DISCONNECT_HOLD:
    return bounce_hold_session(cptr, session, reason, 0) == 0 ? 0 : -1;
  case BOUNCE_DISCONNECT_PROMOTE_LOCAL:  /* asked again with local_tried */
  case BOUNCE_DISCONNECT_EXIT:
    break;
  }
  return -1;
}

/** See include/bouncer_session.h. */
int bounce_forced_exit(struct Client *cptr, struct Client *victim,
                       enum bounce_forced_exit why, const char *comment)
{
  struct BouncerSession *s = NULL;
  struct Client *primary = NULL;
  int is_alias, session_primary = 0, primary_ours = 0, primary_remote = 0;

  if (!victim || !IsUser(victim) || !cli_user(victim) || !MyConnect(victim))
    return 0;
  is_alias = IsBouncerAlias(victim) ? 1 : 0;
  if (is_alias) {
    primary = cli_alias_primary(victim);
    if (primary && IsUser(primary) && cli_user(primary)
        && cli_user(primary)->server && !IsBouncerAlias(primary)
        && !HasFlag(primary, FLAG_CLOSING)
        && (s = bounce_get_session(primary)) && s->hs_client == primary) {
      if (MyConnect(primary))
        primary_ours = 1;
      else
        primary_remote = 1;
    }
  } else if (IsAccount(victim)) {
    s = bounce_get_session(victim);
    session_primary = s && s->hs_client == victim;
  }

  switch (bounce_forced_exit_action(why, is_alias, session_primary,
                                    primary_ours, primary_remote)) {
  case BOUNCE_FORCED_END_BY_HOLDER:
    /* The primary is its own server's to exit: the end goes there, which
     * ends the whole session (every device, everywhere, its primary with
     * this reason).  The device goes here, by the caller's exit.  Toward a
     * server that would drop the line, only the device goes. */
    if (bounce_end_route(1, 0, bounce_route_reads_carry(cli_user(primary)->server))
        == BOUNCE_ROUTE_CARRY) {
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s (a device) is forced off "
                "(%s): %s's session %s ends on its holder %s", cli_name(victim),
                comment ? comment : "", s->hs_account, s->hs_sessid,
                cli_name(cli_user(primary)->server));
      bounce_end_carry(s, primary, victim, BOUNCE_MEMBER_END_RESET,
                       comment && *comment ? comment : "Session killed");
    } else
      log_write(LS_USER, L_INFO, 0, "Bouncer: %s (a device) is forced off "
                "(%s); %s's session %s is held on %s, which this end does "
                "not reach: the device goes alone", cli_name(victim),
                comment ? comment : "", s->hs_account, s->hs_sessid,
                cli_name(cli_user(primary)->server));
    return 0;
  case BOUNCE_FORCED_DISCONNECT:
    return bounce_promote_or_hold(victim, comment) == 0;
  case BOUNCE_FORCED_END_SESSION:
  case BOUNCE_FORCED_END_BY_PRIMARY:
    log_write(LS_USER, L_INFO, 0, "Bouncer: %s (%s) is forced off (%s): "
              "%s's session %s ends with it", cli_name(victim),
              is_alias ? "a device" : "the primary", comment ? comment : "",
              s->hs_account, s->hs_sessid);
    /* The device being forced off is the caller's to exit, and so is the
     * connection being handled: off the roster, a session end exits
     * neither (the latter, left with no primary, goes by the orphan
     * sweep). */
    if (is_alias)
      session_roster_leave(s, victim);
    if (cptr && cptr != victim && MyConnect(cptr) && IsBouncerAlias(cptr)
        && session_roster_has(s, cptr))
      session_roster_leave(s, cptr);
    bounce_kill_session(s, comment);
    if (primary_ours) {
      if (primary != cptr) {
        /* A held ghost leaves as a user does, with its QUIT, not as a
         * ghost's silent BX X. */
        if (IsBouncerHold(primary))
          ClearBouncerHold(primary);
        exit_client(primary, primary, &me, comment ? comment : "Session killed");
      }
      else
        log_write(LS_USER, L_INFO, 0, "Bouncer: %s's session ended; its "
                  "primary %s is the connection that asked, and carries on",
                  cli_account(victim), cli_name(primary));
    }
    return 0;
  case BOUNCE_FORCED_PLAIN:
    break;
  }
  return 0;
}

/** Revive a ghost client by transplanting a socket from a temp client.
 *
 * Instead of creating a new client and transferring channels from ghost,
 * this transplants the temp client's socket directly onto the ghost Client
 * struct, keeping the ghost's nick, numeric, and channel memberships.
 *
 * This avoids nick collisions on legacy networks because no new client
 * is introduced to the network — the ghost simply "wakes up" with the
 * new socket attached.
 *
 * Handles two cases:
 * 1. HOLDING session: Ghost disconnected and holding. Normal revive.
 * 2. ACTIVE relay-only: Ghost has no local socket (cli_fd == -1), only
 *    remote aliases provide connectivity. A local client connecting
 *    to the managing server becomes the primary via socket transplant.
 *
 * One step can fail: registering the temp's descriptor with the event
 * engine for the ghost's socket (epoll: ENOMEM or ENOSPC).  It runs before
 * anything else changes -- the session, its timers, the burst gates, the
 * ghost's TLS object and the LocalClientArray slot -- so a refusal leaves
 * all of them as they were and puts nothing on the wire (#138's F6).
 *
 * @param[in] session The HOLDING or ACTIVE relay-only session.
 * @param[in] temp The temporary client whose socket will be transplanted.
 *                 The caller disposes of it (see the return values); this
 *                 function frees nothing.
 * @return 0 on success: the caller frees @a temp (bounce_free_temp_client).
 *         -1 when this is not a revive (a gate refused it): nothing was
 *         changed or taken, and @a temp may register by another route.
 *         -2 when the engine refused the descriptor: the session is
 *         untouched, but @a temp's socket is off the engine for good (its
 *         descriptor and TLS object are handed back to it, for its exit to
 *         close).  @a temp cannot register by any route; the caller exits
 *         it.
 */
int bounce_revive(struct BouncerSession *session, struct Client *temp)
{
  struct Client *ghost;
  struct Connection *ghost_con;
  struct Connection *temp_con;
  struct Membership *member;
  int fd;
  int was_holding;
  int fresh;            /* the ghost's socket is registered afresh */
  int active;           /* the revive is activity (bounce_connect_is_activity) */
#ifdef USE_SSL
  SSL *temp_ssl;
#endif

  if (!session)
    return -1;

  ghost = session->hs_client;
  if (!ghost || !MyUser(ghost))
    return -1;

  if (session->hs_state == BOUNCE_HOLDING) {
    /* Normal revive from hold state */
    if (!IsBouncerHold(ghost))
      return -1;
    was_holding = 1;
  } else if (session->hs_state == BOUNCE_ACTIVE) {
    /* Relay-only promotion: ghost has no local socket, remote alias(es)
     * provide connectivity. Local client should become primary. */
    if (cli_fd(ghost) >= 0)
      return -1;  /* Ghost has a local socket — use alias-attach instead */
    was_holding = 0;
  } else {
    return -1;
  }

  if (!temp || !MyConnect(temp))
    return -1;
  /* A connection with no fd has no socket to move (and the take below
   * would unregister a socket already off the engine).  No route gives a
   * revive one -- a refused take is exited at once (-2) -- and none ever
   * may: before -2 a refused revive left its login socketless, and a
   * deferred registration then retried it here with fd -1 (F6-d). */
  if (cli_fd(temp) < 0)
    return -1;

  ghost_con = cli_connect(ghost);
  temp_con = cli_connect(temp);

  if (!ghost_con || !temp_con)
    return -1;

  /* What the NEW socket declared before registration, read before Step 6b
   * copies it onto the ghost: one that declared nothing leaves the ghost's
   * own state (a star from before the hold) in place, and is still a
   * person opening a client. */
  active = bounce_connect_is_activity(con_pre_away(temp_con));

  /* What the ghost's Connection still holds of its OLD socket's protocol
   * state -- the hold closed the socket (close_connection()) but none of
   * this: an asynchronous LIST, a replay in progress, forwarded labels,
   * an open client multiline or metadata batch, open batches, a label --
   * would go on on the reviving socket (the next ET_WRITE resumes LIST
   * and replay into it).  It goes with the old socket: dropped now, while the ghost
   * has no socket, nothing on the wire. */
  if (cli_listing(ghost)) {
    MyFree(cli_listing(ghost));
    cli_listing(ghost) = NULL;
  }
  replay_forget(ghost);
  /* Federated history requests the old socket left in flight, found by
   * the numeric the ghost keeps: the queries and the old catch-up's legs
   * dropped, a REDACT's label dropped (it still applies).  The revive's
   * own catch-up starts after this block. */
  chathistory_forget_client(ghost);
  /* The old socket's in-memory PM history (the hold dropped the one of a
   * socket of ours, bounce_hold_session(); this covers a ghost that did
   * not go through it): the reviving connection reads none of it. */
  chathistory_ephemeral_purge(ghost);
  fwd_label_cleanup(ghost);
  multiline_discard_batch(ghost);
  /* An open metadata batch likewise (the hold discarded the one of a
   * socket of ours, bounce_hold_session(); this covers a ghost that did
   * not go through it).  Both discards clear the dead batch reference and
   * end a live tail.  Nothing of the temp's is taken here, before the
   * commit: after it (Step 8b) the ghost takes the reviving connection's
   * subscriptions, dead reference, opens count and tail.  What the
   * revived ghost keeps of the old socket is the client-batch meter's
   * connection clocks (con_batch_meter) only. */
  metadata_batch_discard(ghost);
  batch_end_all(ghost, 0);
  cli_label(ghost)[0] = '\0';
  cli_label_responded(ghost) = 0;
  /* An asynchronous OPER check of the old socket (the hold ends it too:
   * this covers a ghost that skipped it, the relay-only case): its
   * completion must not oper the new connection nor answer it under the
   * old line's label, and the ghost must not stay "already in progress".
   * The same for an asynchronous SETHOST check: its result was for the
   * old socket. */
  ClearOperPending(ghost);
  cli_opercookie(ghost) = 0;
  ClearSetHostPending(ghost);
  cli_checkcookie(ghost) = 0;

#ifdef USE_SSL
  /* Gate: Refuse revival if ghost is in +Z channels and temp is plaintext.
   * A non-TLS connection cannot be in SSL-only channels.  FLAG_SSL, as
   * +Z and BOUNCER_REQUIRE_TLS read it (a WEBIRC gateway's "secure" sets
   * it on a plaintext socket); Step 10 carries the same flag over. */
  if (!IsSSL(temp) && cli_user(ghost)) {
    for (member = cli_user(ghost)->channel; member; member = member->next_channel) {
      if (member->channel->mode.exmode & EXMODE_SSLONLY) {
        Debug((DEBUG_INFO,
               "Bouncer: refusing revival for %s - plaintext connection, ghost in +Z channel %s",
               cli_name(ghost), member->channel->chname));
        /* Send a helpful error to the temp client */
        sendrawto_one(temp,
          ":%s NOTE BOUNCER TLS_REQUIRED "
          ":Cannot resume session - session is in SSL-only (+Z) channels. "
          "Connect with TLS to resume.",
          cli_name(&me));
        return -1;  /* Fall back to normal registration */
      }
    }
  }
#endif

  Debug((DEBUG_INFO, "Bouncer: reviving ghost %s with socket from temp %s (fd %d)",
         cli_name(ghost), cli_name(temp), cli_fd(temp)));

  /* Step 1: Take the temp client's fd and SSL.
   * The socket keeps its data (the temp's Connection): its ET_DESTROY,
   * run here or at the end of the temp's own running callback, is what
   * clears FREEFLAG_SOCKET.  The Connection then goes the way any client's
   * does: free_client() deallocates it at once when no flag is left (no
   * proc or SASL timer pending), else the last destroy to clear its flag
   * (the socket's, a timer's) frees it once free_client() has let go of
   * it.  Clearing s_data first (as this did before) sent the destroy down
   * its "already claimed" branch, FREEFLAG_SOCKET stayed set, and the
   * temp's Connection was never freed: one leaked per revive.
   * IMPORTANT: Save and NULL the SSL pointer BEFORE socket_del,
   * because socket_del triggers ET_DESTROY which calls ssl_free().
   * If we don't NULL it first, the SSL context gets freed before we
   * can transfer it to the ghost.
   * EQUALLY CRITICAL: use socket_del_keepfd so the engine unregisters
   * fd (epoll_ctl DEL runs while s_fd is still valid) but ET_DESTROY's
   * close() is skipped (s_fd is zeroed between eng_closing and the
   * destroy event in the synchronous event model).  Clearing s_fd
   * before socket_del (as a plain socket_del variant) breaks eng_closing,
   * leaving the fd registered in epoll — the ghost's registration below
   * then fails with EEXIST.
   * From here on the temp's socket is off the engine for good: it cannot
   * be registered again (socket_add() would reset the gh_ref its own
   * running read callback may hold).  So a refusal below cannot fall
   * back to registering the temp by another route (-1); it returns -2. */
  fd = cli_fd(temp);
#ifdef USE_SSL
  temp_ssl = con_socket(temp_con).ssl;
  con_socket(temp_con).ssl = NULL;  /* Prevent ssl_free from freeing it */
#endif
  socket_del_keepfd(&cli_socket(temp));
  cli_fd(temp) = -1;

  /* Step 2: Ghost's old fd should be -1 from close_connection() during hold.
   * Just verify and update LocalClientArray if somehow it wasn't. */
  if (cli_fd(ghost) >= 0) {
    LocalClientArray[cli_fd(ghost)] = 0;
    close(cli_fd(ghost));
    cli_fd(ghost) = -1;
  }

  /* Step 3: Register the fd for the ghost's socket -- the one step that
   * can fail, so it runs before anything else changes.
   * For persisted ghosts (restored from MDBX on startup), socket_add was
   * never called, so the socket lacks s_data/s_func/GEN_ACTIVE; a ghost
   * held through close_connection() is inactive too (its ET_DESTROY ran).
   * bounce_transplant_register() uses socket_add for an inactive socket,
   * socket_reattach for an active one, and on a refusal leaves the
   * ghost's socket as it was: its fd (-1) and its flags.  A refused
   * socket_add() leaves the socket inactive and unlinked itself, but with
   * its flags reset and the refused fd in s_fd; the restore puts back
   * what the hold left, and the next revive again takes socket_add(), not
   * socket_reattach() of a socket on no list with no FREEFLAG_SOCKET
   * (#138's F6-b).
   *
   * Nothing is queued in this synchronous event model: a socket's
   * ET_DESTROY runs inside socket_del*(), or as the socket's own running
   * callback returns.  A held ghost's socket was unregistered in
   * close_connection(), in a callback of the ghost's own or outside any,
   * so its ET_DESTROY has run by the time another connection's
   * registration revives it: the socket is GEN_DESTROY and not GEN_ACTIVE,
   * and that destroy claimed its s_data (client_sock_callback). */
  Debug((DEBUG_INFO, "Bouncer: ghost %s socket gh_flags=0x%x GEN_ACTIVE=%d s_data=%p",
         cli_name(ghost), cli_socket(ghost).s_header.gh_flags,
         !!(cli_socket(ghost).s_header.gh_flags & GEN_ACTIVE),
         s_data(&cli_socket(ghost))));
  if (!bounce_transplant_register(&cli_socket(ghost), client_sock_callback,
                                  (void *)ghost_con, fd, &fresh)) {
    int err = errno;

    /* Refused (#138's F6).  The ghost's socket is as it was (above).  The
     * connection goes back to the temp, fd and TLS object, for its exit
     * to close: the ERROR line, the TLS close_notify, the FIN, the one
     * close (close_connection(), which knows the socket is already off
     * the engine).  LocalClientArray[fd] is still the temp's: it was never
     * touched.  The session, its timers and the burst gates were never
     * touched either, and nothing went on the wire: the session stays as
     * it was for the reconnect. */
    cli_fd(temp) = fd;
#ifdef USE_SSL
    con_socket(temp_con).ssl = temp_ssl;
#endif
    log_write(LS_USER, L_WARNING, 0,
              "Bouncer: could not move %s's connection onto %s (session %s "
              "of %s): the event engine refused it (%s); the session is "
              "left as it was and the connection is closed",
              cli_name(temp), cli_name(ghost), session->hs_sessid,
              session->hs_account, strerror(err));
    return -2;
  }
  Debug((DEBUG_INFO, "Bouncer: %s for the ghost's socket",
         fresh ? "socket_add" : "socket_reattach"));

  /* Commit: nothing below can fail. */

  /* Step 4: Update LocalClientArray */
  LocalClientArray[fd] = ghost;

  /* A REGISTER still in flight on the socket (draft/account-registration)
   * finds its client again by fd and this cookie (reg_ctx_client(),
   * m_register.c): the answer goes to the connection that asked, now the
   * ghost, and the one-in-flight guard moves with it. */
  cli_regcookie(ghost) = cli_regcookie(temp);
  cli_regcookie(temp) = 0;

#ifdef USE_SSL
  /* Free ghost's old SSL object (should be NULL from close_connection) */
  if (con_socket(ghost_con).ssl) {
    SSL_free(con_socket(ghost_con).ssl);
    con_socket(ghost_con).ssl = NULL;
  }
  /* Transfer temp's SSL object to ghost */
  con_socket(ghost_con).ssl = temp_ssl;
#endif

  /* CRITICAL: the Connection holds a registered socket again, so it has
   * FREEFLAG_SOCKET: free_client() then socket_del()s the socket and leaves
   * the Connection to the socket's ET_DESTROY, rather than deallocating it
   * under a socket still on the engine.  The held socket's own ET_DESTROY
   * cleared the flag, and a reattached socket cannot be counted on to
   * still have it.  Set on every registration (it is idempotent), not only
   * a fresh one. */
  con_freeflag(ghost_con) |= FREEFLAG_SOCKET;

  /* Active client is taking over the session — it's no longer a
   * tentative restore.  Clear the reconcile-pending flag so any
   * incoming BX R for this session treats us as firm. */
  session->hs_restore_pending = 0;

  /* Convergence-completion event: any peer that was waiting on a
   * pending-restore session can release its gate now.  Before any other
   * emit of the revive, as it always was: a released burst describes the
   * session as held, and the attach (BX U, BS A) follows it. */
  bounce_release_idle_gates();

  if (was_holding) {
    /* Mark session as ACTIVE before canceling timer.
     * This prevents a race where an already-queued ET_EXPIRE event
     * (processed after timer_del but before we reach the state update
     * at the end of this function) could trigger bounce_hold_expire
     * to destroy the session while we're still reviving it. */
    session->hs_state = BOUNCE_ACTIVE;

    /* Cancel hold timer if running */
    if (t_active(&session->hs_hold_timer))
      timer_del(&session->hs_hold_timer);
    /* Cancel deferred-promote timer too — the session has been revived
     * (a new client attached), so the promote is no longer wanted. */
    if (t_active(&session->hs_promote_timer))
      timer_del(&session->hs_promote_timer);
  }

  /* Step 6: Reset socket interest and clear stale flags.
   * FLAG_BLOCKED may be left over from the previous connection (before
   * HOLDING). If not cleared, send_queued() returns immediately and
   * the welcome sequence never gets written — the client hangs. */
  ClrFlag(ghost, FLAG_BLOCKED);
  ClrFlag(ghost, FLAG_DEADSOCKET);
  socket_events(&cli_socket(ghost), SOCK_EVENT_READABLE);

  /* Step 6a: Transfer connection identity from temp to ghost.
   * The ghost's IP, sockhost, port, listener, and confs may be stale
   * (from the original connection) or zeroed (MDBX-restored ghost).
   * Update them to reflect the actual reconnecting client's socket. */

  /* IPcheck rebalance for IP transplant.
   *
   * The original primary's connect ran IPcheck on its OLD IP (entry-
   * >connected ++).  bounce_hold_client did not symmetrically
   * IPcheck_disconnect when its socket closed, so the OLD IP entry
   * still holds that +1.  After this memcpy, cli_ip(ghost) points at
   * the temp's NEW IP — and a later exit_one_client(ghost) would call
   * IPcheck_disconnect against the NEW IP and miss the orphaned OLD
   * IP +1 entirely.  Worse, if the NEW IP's entry was reaped by
   * ip_registry_expire (no `connected` clients for 600 s) between
   * revive and exit, the IPcheck_disconnect on the NEW IP fires
   * `assert(entry)` in ip_registry_disconnect and SIGABRTs the whole
   * server.  See project_bouncer_ipcheck_assert.md.
   *
   * Release the orphaned OLD IP entry here, before we overwrite
   * cli_ip.  The NEW IP entry's +1 is donated by temp — we skip
   * IPcheck_disconnect(temp) below, just ClearIPChecked(temp).  Ghost
   * ends up accurately accounted on the NEW IP. */
  if (IsIPChecked(ghost)) {
    IPcheck_disconnect(ghost);
    ClearIPChecked(ghost);
  }
  memcpy(&cli_ip(ghost), &cli_ip(temp), sizeof(cli_ip(ghost)));
  if (IsIPChecked(temp))
    SetIPChecked(ghost);
  ircd_strncpy(con_sock_ip(ghost_con), con_sock_ip(temp_con), SOCKIPLEN + 1);
  ircd_strncpy(cli_sockhost(ghost), cli_sockhost(temp), HOSTLEN + 1);
  cli_port(ghost) = cli_port(temp);
  memcpy(&cli_connectip(ghost), &cli_connectip(temp), sizeof(cli_connectip(ghost)));
  ircd_strncpy(cli_connecthost(ghost), cli_connecthost(temp), HOSTLEN + 1);

  /* Refresh connection-derived identity fields that the original ghost
   * inherited from a prior session.  cli_user->realhost is the resolved
   * PTR / IAuth-spoofhost of the *current* connection; without
   * refreshing it here, shun_lookup (parse.c:1587) and other match
   * paths that consult realhost evaluate against the first connection's
   * value forever, even across IP changes / 16 resumes.  /CHECK exposes
   * this as `Real User/Host: user@stale.host (current.ip)`. */
  if (cli_user(ghost) && cli_user(temp))
    ircd_strncpy(cli_user(ghost)->realhost,
                 cli_user(temp)->realhost, HOSTLEN + 1);

  /* Re-apply GeoIP data based on the new connection's IP */
  geoip_apply(ghost);

  /* Transfer listener reference (temp's ref count transfers to ghost) */
  if (con_listener(ghost_con))
    release_listener(con_listener(ghost_con));
  con_listener(ghost_con) = con_listener(temp_con);
  con_listener(temp_con) = NULL;

  /* Transfer I-line confs from temp to ghost.
   * Ghost may have stale confs (from original connection) or none
   * (MDBX-restored). Detach ghost's old confs, then move temp's. */
  det_confs_butmask(ghost, 0);
  con_confs(ghost_con) = con_confs(temp_con);
  con_confs(temp_con) = NULL;

  /* The class values cached on the ghost's Connection belong to the class
   * it registered under -- or, for a ghost restored from the DB, to no
   * class at all: a zeroed Connection caches fake lag 0, which reads as
   * "fake lag off", and a restored ghost never passes register_user()'s
   * reset.  The reviving socket brought its own confs: look them up
   * again, as register_user() and OPER do. */
  con_lag_min(ghost_con) = -2;
  con_lag_factor(ghost_con) = -2;
  con_max_sendq(ghost_con) = 0;
  con_max_recvq(ghost_con) = 0;

  /* Step 6b: Reset data counters and update connection identity.
   * Ghost's data counters may be stale from a prior connection (or from
   * MDBX restore). Roll them into session aggregates, then zero so the
   * new connection starts fresh. Also update the primary connection
   * timestamp and ID to reflect this new connection. */
  bounce_accumulate_and_reset_primary(session, ghost);
  cli_firsttime(ghost) = cli_firsttime(temp);

  /* The new socket's pre-registration AWAY (draft/pre-away), present
   * included.  Only when it declared one: a socket that said nothing
   * leaves the ghost's own state as it was (an AWAY set before the hold
   * survives the revive). */
  if (con_pre_away(temp_con) || con_pre_away_ms(temp_con)) {
    /* A socket that said AWAY with no text before registration declared
     * itself present (stamped by mu_away): an explicit action, shown too
     * (fix round 3, item 4); one that said nothing leaves the ghost's. */
    con_pre_away(ghost_con) = con_pre_away(temp_con);
    ircd_strncpy(con_pre_away_msg(ghost_con), con_pre_away_msg(temp_con),
                 AWAYLEN + 1);
    /* ... with its event's time and msgid, which the session's decision
     * orders and shows it by (#4: the revive's fast path). */
    con_pre_away_ms(ghost_con) = con_pre_away_ms(temp_con);
    ircd_strncpy(con_pre_away_msgid(ghost_con), con_pre_away_msgid(temp_con),
                 sizeof(con_pre_away_msgid(ghost_con)));
  }
  /* Record connect event in connection history */
  bounce_history_connect(session, con_sock_ip(ghost_con),
                         cli_sockhost(ghost));

  /* Step 7: Transfer sendQ/recvQ from temp to ghost.
   * send_queues membership must follow the queues (send.c:1019 assert
   * class): temp may be listed with the replies queued to it this same
   * tick — after the move its queue is empty, so drop it (its
   * Connection is about to be discarded, and nothing later would).
   * The ghost may be listed from a pre-hold life (active-path revive)
   * or may now hold temp's undelivered bytes — reconcile it against
   * the transplanted queue and arm a write event so those bytes
   * actually flush on the new socket. */
  MsgQClear(&con_sendQ(ghost_con));
  con_sendQ(ghost_con) = con_sendQ(temp_con);
  msgq_init(&con_sendQ(temp_con));
  client_drop_sendq(temp_con);
  client_reconcile_sendq(ghost);

  DBufClear(&con_recvQ(ghost_con));
  con_recvQ(ghost_con) = con_recvQ(temp_con);
  memset(&con_recvQ(temp_con), 0, sizeof(con_recvQ(temp_con)));
  /* The recv classifier's line state counts the recvQ's bytes: it moves
   * with them, or a line split over the transplant would be cut against
   * the dead socket's count (recv_clip()). */
  con_recv_state(ghost_con) = con_recv_state(temp_con);
  con_recv_tag_bytes(ghost_con) = con_recv_tag_bytes(temp_con);
  con_recv_msg_bytes(ghost_con) = con_recv_msg_bytes(temp_con);
  recv_classify_reset(temp_con);

  /* WebSocket frame/fragment reassembly state rides with the recvQ:
   * a frame split across the transplant would otherwise be dropped
   * (#104, latent -- CAP END is complete when revive runs -- but the
   * queues and their decoder state must move together).  The handshake
   * buffer (con_ws_hs_buf) is NOT carried: the handshake is decided
   * before SASL completes, and temp's teardown frees it. */
  memcpy(con_ws_frame_buf(ghost_con), con_ws_frame_buf(temp_con),
         sizeof(con_ws_frame_buf(ghost_con)));
  con_ws_frame_len(ghost_con) = con_ws_frame_len(temp_con);
  con_ws_frame_len(temp_con) = 0;
  memcpy(con_ws_frag_buf(ghost_con), con_ws_frag_buf(temp_con),
         sizeof(con_ws_frag_buf(ghost_con)));
  con_ws_frag_len(ghost_con) = con_ws_frag_len(temp_con);
  con_ws_frag_opcode(ghost_con) = con_ws_frag_opcode(temp_con);
  con_ws_frag_len(temp_con) = 0;
  con_ws_frag_opcode(temp_con) = 0;
  /* Outbound partial-frame remainder follows the socket: the ghost's
   * old one (if any) died with its old socket; temp's rides along. */
  if (con_ws_txrem(ghost_con))
    MyFree(con_ws_txrem(ghost_con));
  con_ws_txrem(ghost_con) = con_ws_txrem(temp_con);
  con_ws_txrem_len(ghost_con) = con_ws_txrem_len(temp_con);
  con_ws_txrem_pos(ghost_con) = con_ws_txrem_pos(temp_con);
  con_ws_txrem(temp_con) = NULL;
  con_ws_txrem_len(temp_con) = con_ws_txrem_pos(temp_con) = 0;
  /* So does the Close: the ghost's is its old socket's (the hold's
   * farewell, set and sent), and with it kept the new socket could never
   * send its own (websocket_set_close() keeps the first status set, and
   * one Close goes out per connection). */
  con_ws_close_code(ghost_con) = con_ws_close_code(temp_con);
  memcpy(con_ws_close_reason(ghost_con), con_ws_close_reason(temp_con),
         sizeof(con_ws_close_reason(ghost_con)));
  con_ws_close_sent(ghost_con) = con_ws_close_sent(temp_con);
  con_ws_close_code(temp_con) = 0;
  con_ws_close_reason(temp_con)[0] = '\0';
  con_ws_close_sent(temp_con) = 0;

  /* Step 8: Copy CAP state from temp to ghost */
  memcpy(con_capab(ghost_con), con_capab(temp_con), sizeof(struct CapSet));
  memcpy(con_active_own(ghost_con), con_active_own(temp_con), sizeof(struct CapSet));
  memcpy(con_active(ghost_con), con_active_own(temp_con), sizeof(struct CapSet));
  con_capab_version(ghost_con) = con_capab_version(temp_con);

  /* draft/persistence M2: copy the per-connection active-profile name.
   * The reviving client may have done PERSISTENCE ATTACH pre-CAP-END;
   * that value lives on temp_con and must follow the transplanted
   * socket onto ghost_con.  Without this, ATTACH appears to "stick"
   * during pre-CAP-END but reverts to default once the bouncer takes
   * over the connection. */
  ircd_strncpy(con_active_profile(ghost_con), con_active_profile(temp_con),
               sizeof(con_active_profile(ghost_con)));
  /* Same for the ATTACH catch-up cursor (client's last-seen msgid): it
   * was stored on temp_con pre-CAP-END and is consumed at the replay
   * trigger after the transplant. */
  ircd_strncpy(con_attach_cursor(ghost_con), con_attach_cursor(temp_con),
               sizeof(con_attach_cursor(ghost_con)));

  /* Step 8b: the reviving connection's metadata subscriptions and client
   * batch state.  Connection-scoped state is the device's, never the
   * session's (owner, 2026-11-27): the ghost's subscriptions (a ghost
   * held by bounce_hold_session() has none left; a restored one never
   * had any) are replaced by what the reviving connection subscribed to
   * before registration, and the temp keeps none -- it is freed next
   * (bounce_free_temp_client()), and the burst after the welcome block
   * (metadata_burst_self_to_client()) sees the new list.  Its dead batch
   * reference, opens count and tail likewise (metadata_batch_state_move():
   * its open batch, if any, and the client-batch meter's clocks stay where
   * they are).  Here, after the
   * commit: a revive refused above (-1) leaves the temp everything it had
   * for the registration it goes on to, and a held ghost nothing of the
   * temp's; and after the discards above, which clear the ghost's dead
   * slot.  Before bounce_free_temp_client(), which frees what the temp
   * still has. */
  metadata_sub_move(ghost, temp);
  metadata_batch_state_move(ghost, temp);

  /* Step 9: Update timing */
  con_lasttime(ghost_con) = con_lasttime(temp_con);
  con_since(ghost_con) = con_since(temp_con);
  /* A revive is activity: the person just opened a client.  Without this
   * the ghost keeps its pre-hold idle clock, so the account still looks
   * unattended to webpush during its own connect (every welcome NOTICE
   * pushed) and WHOIS idle spans the hold.  The auto-replay "since" was
   * taken from the old clock before we got here (register_user Try 1).
   * Not when the new socket declared itself away (bounce_connect_is_
   * activity()): nobody is looking, webpush never counts an away
   * connection's activity, and stamping it showed every reconnect -- a
   * device on Away, a push worker's login -- as fresh activity in WHOIS,
   * WHO and last_present.  The ghost keeps its own clock (Step 13 the
   * session's).  Its first AWAY to present stamps it then (away_apply(),
   * con_connect_unstamped): a person looking, whose return is shown. */
  con_connect_unstamped(ghost_con) = !active;
  if (cli_user(ghost) && active) {
    cli_user(ghost)->last = CurrentTime;
    bounce_record_activity(ghost);
  } else if (cli_user(ghost) && cli_user(ghost)->last <= 0) {
    /* Never 0: a ghost restored with no recorded message time would show
     * WHO and /IRCOPS an idle time since the epoch.  The session's last
     * activity, else now as before. */
    time_t prior = bounce_session_last_active(session);

    cli_user(ghost)->last = (prior > 0 && prior <= CurrentTime) ? prior : CurrentTime;
  }

#ifdef USE_SSL
  /* Step 10: Update FLAG_SSL and channel nonsslusers counters.  The new
   * connection's own FLAG_SSL, the flag the gates above judged, not the
   * socket: a WEBIRC gateway's "secure" sets it on a plaintext socket. */
  {
    int was_ssl = IsSSL(ghost) ? 1 : 0;   /* flag beyond bit 31: never store the mask in an int */
    int now_ssl = IsSSL(temp) ? 1 : 0;
    if (now_ssl && !was_ssl) {
      SetSSL(ghost);
      if (cli_user(ghost)) {
        for (member = cli_user(ghost)->channel; member; member = member->next_channel)
          if (member->channel->nonsslusers > 0)
            member->channel->nonsslusers--;
      }
    } else if (!now_ssl && was_ssl) {
      ClearSSL(ghost);
      if (cli_user(ghost)) {
        for (member = cli_user(ghost)->channel; member; member = member->next_channel)
          member->channel->nonsslusers++;
      }
    }
  }
#endif

  /* Step 10b: WebSocket-ness follows the SOCKET, exactly like FLAG_SSL
   * above (#104).  The handshake set these on temp only; without the
   * mirror, a WS login reviving a TCP-born ghost writes raw IRC bytes
   * into the WebSocket stream from 001 on (undici/browsers die with
   * 'Expected RSV1 to be clear', close 1006, and reconnect-loop into
   * the same poisoned ghost), and the mirror case frames bytes onto a
   * raw socket.  Set/clear symmetric so a stale value never survives
   * in either direction; deliver_it()/read_packet() key framing on
   * these flags. */
  if (IsWebSocket(temp)) SetWebSocket(ghost); else ClearWebSocket(ghost);
  if (IsWSText(temp)) SetWSText(ghost); else ClearWSText(ghost);
  if (IsWSAutodetect(temp)) SetWSAutodetect(ghost); else ClearWSAutodetect(ghost);
  ircd_strncpy(cli_wsorigin(ghost), cli_wsorigin(temp),
               sizeof(cli_wsorigin(ghost)) - 1);

  /* Step 11: Clear holding flags on ghost.  Also on the relay-only
   * (ACTIVE) path when the ghost still carries them: a revived client
   * that kept FLAG_BOUNCER_HOLD reads as held to everything after
   * (deauth classified it as a held ghost and exited it; deferred-items
   * B4, a hardening -- no reproduced case). */
  if (was_holding || IsBouncerHold(ghost)) {
    ClearBouncerHold(ghost);
    /* Step 12: Clear CHFL_HOLDING on all channel memberships */
    if (cli_user(ghost)) {
      for (member = cli_user(ghost)->channel; member; member = member->next_channel) {
        ClearMemberHolding(member);
      }
    }
  }
  ClrFlag(ghost, FLAG_DEADSOCKET);

  /* The ghost has a live socket again (the Step 6-7 transplant): a live
   * user of ours, counted in local_clients, and its exit releases that
   * count.  The temp client releases its own registration counts in
   * bounce_free_temp_client (Count_clientdisconnects): one socket, one
   * count. */
  {
    struct bounce_counts was;

    count_held(ghost, &was);
    ClearNoLcDecrement(ghost);
    bounce_count_converted(ghost, &was, &me, "revive");
  }

  /* Step 13: Update session state (hs_state already set to ACTIVE earlier) */
  session->hs_client = ghost;
  handoff_set(session, NULL);   /* every install drops the hand-off */
  session->hs_attach_count++;
  bounce_count_one(session);
  if (active)                   /* Step 9: an away revive is no activity */
    session->hs_last_active = CurrentTime;
  session->hs_attach_time = CurrentTime;
  session->hs_disconnect_time = 0;
  /* (The count is said with the BS A below, bounce_broadcast().) */

  /* The held socket's server notice mask went with it (close_connection
   * zeroes it; bounce_hold_client kept it, BX K may have changed it since):
   * give the session's back, or the revived connection keeps +s with a
   * zero mask -- no server notices, and MODE <me> answers
   * "008 <me> 0 :: Server notice mask (0x0)" (field report 2026-10-21).
   * +s follows the mask.  Before register_user's send_umode_signon, so the
   * 008 there reports it. */
  if (session->hs_snomask_known) {
    set_snomask(ghost, session->hs_snomask, SNO_SET);
    if (cli_snomask(ghost))
      SetServNotice(ghost);
    else
      ClearServNotice(ghost);
  }

  /* The reused Connection still records how the previous socket died:
   * a later death of this one reported that socket's SSL error (even on
   * plain TCP) or its dead_link() reason. */
  con_error(ghost_con) = 0;
  con_sslerror(ghost_con) = NULL;
  con_exit_reason(ghost_con)[0] = '\0';

  /* A realname dead_link() wrote over before 2026-10 ("Write error: ...")
   * was kept, persisted and replayed as the user's name: the reviving
   * connection's USER line has the real one (user decision 2026-10-21). */
  if (cli_user(temp) && exit_reason_is_clobbered_info(cli_info(ghost))
      && cli_info(temp)[0] && !exit_reason_is_clobbered_info(cli_info(temp)))
    bounce_repair_realname(ghost, cli_info(temp));

  /* The login just proved its Keycloak id: a session without one (a record
   * from before the id was kept, an X3 login) adopts it (user decision
   * 2026-10-21) -- the ghost, its aliases here, the network.  A session
   * with a different id never gets here -- register_user refuses that
   * revive.  Only an id Keycloak itself confirmed at this login
   * (cli_saslkcidlive), as an alias attach does. */
  if (cli_user(temp) && account_id_valid(cli_user(temp)->kc_id)
      && cli_saslkcidlive(temp))
    bounce_session_adopt_kc_id(session, cli_user(temp)->kc_id);
  bounce_session_fill_member_ids(session);

  /* Phase 3 hs_enforced: a reviving client on a CRFLAG_BOUNCER class
   * re-enforces the session.  temp_con (now transplanted) is the
   * Connection that holds the class. */
  {
    struct ConnectionClass *cls = get_client_class_conf(ghost);
    if (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
      session->hs_enforced = 1;
  }

  /* Sync ghost's cli_session_id to the bouncer's durable hs_sessid.
   * MDBX-restored ghosts come from bounce_create_ghost, which mints a
   * fresh cli_session_id at make_client time; it doesn't match the
   * persisted hs_sessid.  Without this sync the post-revive ghost
   * carries a sessid that disagrees with the BouncerSession it's
   * bound to — same hazard as bounce_attach's sync at line 1486 (per
   * the contract in list.c:240-246: "on resume, overwrites it with
   * the bouncer's stored sessid so session-id continuity follows the
   * bouncer session, not the underlying socket").  Same as
   * bounce_create_ghost's sync above: nothing anchored on the
   * freshly-minted id yet, so no purge. */
  client_set_session_id(ghost, session->hs_sessid);

  /* Session is live again: its record is re-written at the next persist
   * tick, stamped for an unclean exit (bounce_record_stamp()).  Until
   * then it is the hold's, which a restart restores held, as before (or
   * already the live one, when the id adopt above wrote it). */
  bounce_session_mark_dirty(session);
  /* The hold is over: its reason goes to the resume summary, not /CHECK. */
  bounce_hold_reason_done(session, 1);

  /* Recompute session union caps */
  bounce_recompute_session_caps(ghost);

  /* Broadcast session attach to other servers.  Hold ghosts are
   * bursted as standard N to all peers (legacy and IRCv3-aware
   * alike — see server_finish_burst), and pre-burst BX R reconcile
   * resolves any cross-server collision before either side's N
   * tokens fire.  Peers already have a Client struct for the ghost's
   * numeric AND its channel memberships from channel B; the
   * hold→active transition is local-only state on this server.  No
   * post-revive N or JOIN replay needed; BS A links the session to
   * hs_client, and that's it. */
  bounce_broadcast(session, 'A', cli_yxx(ghost));

  log_write(LS_USER, L_TRACE, 0,
            "Bouncer: ghost %s %s via socket transplant for session %s",
            cli_name(ghost),
            was_holding ? "revived" : "promoted to primary",
            session->hs_sessid);

  return 0;
}

/** Free a temporary client after socket transplant.
 *
 * The temp client's socket has been stolen by bounce_revive().
 * This function frees the temp client WITHOUT:
 * - Sending QUIT to network (it was never introduced)
 * - Closing the fd (it was stolen)
 * - Double-freeing auth request
 *
 * @param[in] temp Temporary client to free.
 */
void bounce_free_temp_client(struct Client *temp)
{
  if (!temp)
    return;

  Debug((DEBUG_INFO, "Bouncer: freeing temp client %s after socket transplant",
         cli_name(temp)));

  /* Detach auth request to prevent double-free.
   * check_auth_finished() will try to destroy it later otherwise. */
  if (cli_auth(temp)) {
    auth_detach_client(cli_auth(temp));
    cli_auth(temp) = NULL;
  }

  /* fd should already be -1 from bounce_revive() */
  assert(cli_fd(temp) == -1);
  SetFlag(temp, FLAG_DEADSOCKET);

  /* Balance accounting from registration before tearing down.  By the time
   * we get here the temp has run through Count_unknownbecomesclient
   * (--unknowns; ++local_clients; ++clients) and IPcheck_local_connect
   * (entry->connected++).  remove_client_from_list/free_client touch none
   * of those counters, and we're skipping exit_one_client entirely, so
   * without explicit decrements every successful revive leaks +1 each in
   * UserStats.local_clients and UserStats.clients.
   * Must run while cli_status is still STAT_USER and cli_user is intact —
   * Count_clientdisconnects reads cli_sockhost via the macro.
   *
   * IPcheck is NOT decremented here — bounce_revive transferred the
   * temp's +1 to the ghost (Step 6a) by SetIPChecked(ghost) on the
   * new IP without releasing temp's entry.  Decrementing here would
   * double-release: ghost's later exit would underflow / miss the
   * entry.  Just clear the flag so any later code doesn't think temp
   * still owns an entry. */
  if (MyConnect(temp) && IsUser(temp))
    Count_clientdisconnects(temp, UserStats);
  if (IsIPChecked(temp))
    ClearIPChecked(temp);

  /* Remove from nick hash if present.
   * Temp client was added by m_nick during registration. */
  if (cli_name(temp)[0])
    hRemClient(temp);

  /* Prevent QUIT broadcast and WHOWAS history - client was never introduced
   * to network. Must be done before remove_client_from_list.
   * - server = NULL prevents sendcmdto_serv_butone in free_user
   * - Clearing STAT_USER prevents add_history call which crashes on NULL server */
  if (cli_user(temp)) {
    cli_user(temp)->server = NULL;
  }
  cli_status(temp) = STAT_UNKNOWN;

  /* Remove from global client list and free client.
   * Note: remove_client_from_list calls free_client internally. */
  remove_client_from_list(temp);
}

/** The user\@host a rebound ghost shows from here on, and the word of it
 * to the users of this server who see it.
 *
 * An N carries the REAL host of the client it introduces; the host
 * everyone is shown is derived from the client's modes.  A rebind does
 * not apply the N's mode string to the ghost, so the shown host is
 * derived here, by the rules every hidden client's is
 * (hidden_host_now()), from what the N's modes say of it (\a hiding: +x,
 * the sethost, the fake host, the cloak) laid over what the ghost
 * carries: the N adds to what hides the client here, or replaces it, and
 * never takes it away.  So this server shows no more of a user than the
 * user's own server does, and no more than it showed before.  Stored as
 * the shown host too, the N's host was shown by this server to every
 * user of it, while every other server showed the hidden one.
 *
 * The cloak is taken from the N and never computed here: the rules
 * compute a missing one from the client's own connection
 * (user_setcloaked()), and the rebound client's is its server's link by
 * now.  (A ghost restored from the store carries the cloak its restore
 * made from its last address; an N that names none leaves it.)
 *
 * The users here who share a channel with it and negotiated chghost get
 * one CHGHOST when the user\@host they know changes, under the one they
 * know (as hide_hostmask() tells it); none when it does not, and nobody
 * gets a QUIT and a JOIN (HIDDEN_HOST_QUIT belongs to a user's own mode
 * change: nobody left and nobody joined here).  The cached ban and
 * exception verdicts of its memberships go either way: a ban is matched
 * against the real host and the IP too, and both are new.
 *
 * Not taken from the N (registered): every other mode.  And a missing
 * cloak is still computed from the link's connection when neither the N
 * nor the ghost has one under a style that cloaks -- as for any client a
 * server without cloaks introduces to one with them.
 *
 * @param[in,out] ghost    The ghost: its real host and IP already the
 *                         N's, its shown user\@host still the one the
 *                         users here know.
 * @param[in] username     The N's user name.
 * @param[in] hiding       What the N's modes say of the host it shows.
 */
static void rebound_face(struct Client *ghost, const char *username,
                         const struct bounce_n_hiding *hiding)
{
  struct User *user = cli_user(ghost);
  struct Membership *member;
  char newhost[HOSTLEN + 1];
  char newuser[USERLEN + 1];
  char ruleuser[USERLEN + 1];

  /* As set_user_mode() stores them for a client the N introduces. */
  if (hiding->hidden)
    SetHiddenHost(ghost);
  if (hiding->sethost) {
    ircd_strncpy(user->sethost, hiding->sethost, HOSTLEN + 1);
    SetSetHost(ghost);
  }
  if (hiding->fakehost) {
    ircd_strncpy(user->fakehost, hiding->fakehost, HOSTLEN + 1);
    SetFakeHost(ghost);
  }
  if (hiding->cloakhost) {
    ircd_strncpy(user->cloakhost, hiding->cloakhost, HOSTLEN + 1);
    SetCloakHost(ghost);
  }
  if (hiding->cloakip) {
    ircd_strncpy(user->cloakip, hiding->cloakip, HOSTLEN + 1);
    SetCloakIP(ghost);
  }
  ircd_strncpy(newuser, username, USERLEN + 1);
  if (!hidden_host_now(ghost, newhost, ruleuser))
    ircd_strncpy(newhost, user->realhost, HOSTLEN + 1);
  else if (ruleuser[0])
    ircd_strncpy(newuser, ruleuser, USERLEN + 1);  /* a sethost's user@ */

  for (member = user->channel; member; member = member->next_channel) {
    ClearBanValid(member);
    ClearBanValidNick(member);
    ClearBanValidQuiet(member);
    ClearExceptValid(member);
    ClearExceptValidNick(member);
    ClearExceptValidQuiet(member);
  }

  if (feature_bool(FEAT_CAP_chghost)
      && (0 != strcmp(user->username, newuser)
          || 0 != strcmp(user->host, newhost))) {
    char msgid[64] = "";

    if (feature_bool(FEAT_MSGID)) {
      generate_msgid(msgid, sizeof(msgid));
      /* its own time, the msgid's mint time */
      sendcmdto_set_client_event(msgid, history_event_time_ms(NULL));
    }
    sendcmdto_common_channels_capab_butone(ghost, CMD_CHGHOST, ghost,
                                           CAP_CHGHOST, CAP_NONE, "%s %s",
                                           newuser, newhost);
    if (msgid[0])
      sendcmdto_set_client_msgid(NULL);
  }

  ircd_strncpy(cli_username(ghost), username, USERLEN + 1);
  ircd_strncpy(user->username, newuser, USERLEN + 1);
  ircd_strncpy(user->host, newhost, HOSTLEN + 1);
}

/** What an N says of the client it introduces, as a rebind uses it. */
struct rebind_n {
  const char *numeric;            /**< Its numeric, parv[parc - 2]. */
  time_t lastnick;                /**< Its nick's time, parv[3]. */
  const char *username;           /**< Its user name, parv[4]. */
  const char *host;               /**< Its REAL host, parv[5]. */
  struct bounce_n_hiding hiding;  /**< What its modes say of the host it
                                   *   shows (bounce_n_hiding_read()). */
  struct irc_in_addr ip;          /**< Its IP, parv[parc - 3]. */
  const char *info;               /**< Its realname, parv[parc - 1]. */
};

/** Read an N as its handler gets it (the nick at parv[1], the realname at
 * parv[parc - 1]) for a rebind.  The ONE reader: the rebinding server
 * reads the N that arrived, every server told of the rebind (BX B) the N
 * that line carries, and both hand the result to rebound_identity(), so
 * all of them end with the same client.
 * @return 0 when read; -1 for an N short of its eight fixed parameters or
 *   whose IP does not decode (nothing is to be done with it). */
static int rebind_n_read(struct rebind_n *out, int parc, char *const parv[])
{
  memset(out, 0, sizeof(*out));
  if (!parv || parc < 9)
    return -1;
  out->numeric = parv[parc - 2];
  out->lastnick = atoi(parv[3]);
  out->username = parv[4];
  out->host = parv[5];
  bounce_n_hiding_read(&out->hiding, parc, (char **)parv);
  out->info = parv[parc - 1];
  return base64toip(parv[parc - 3], &out->ip) ? -1 : 0;
}

/** Give a rebound client what the N says of the client it now is: the
 * real host and IP, the face (rebound_face(): the user name, and the host
 * it shows by the hiding rules), the realname and the nick's time.  The
 * rebinding server applies it to its ghost and every server told of the
 * rebind (BX B) to its copy: the same N through the same reader and this
 * function, so all of them show the same client.
 * @param[in,out] c The ghost, or the copy of it.
 * @param[in] n     The N (rebind_n_read()). */
static void rebound_identity(struct Client *c, const struct rebind_n *n)
{
  /* The N's host is the client's real host and its IP the real IP: taken
   * first, the hiding rules read them.  Never the shown host as it
   * stands: rebound_face() derives that. */
  ircd_strncpy(cli_user(c)->realhost, n->host, HOSTLEN + 1);
  memcpy(&cli_ip(c), &n->ip, sizeof(cli_ip(c)));
  rebound_face(c, n->username, &n->hiding);
  ircd_strncpy(cli_info(c), n->info, REALLEN + 1);
  cli_lastnick(c) = n->lastnick;
  /* Another client now, under another numeric: what a burst of ours
   * introduced to a link was the ghost (bounce_set_burst_n_hint()). */
  cli_user(c)->burst_intro_serial = 0;
  /* A decline noted for it (bounce_relay_declined()) stays: the declined
   * client's server is told of this rebind too and announces its device
   * again under the new numeric (rebind_tell_our_devices()), which
   * settles the note; and should this client leave before that, the
   * declined client is ended as for any other leaving. */
}

/** Tell the other fork servers that our ghost is being rebound (BX B,
 * include/bouncer_wire.h): the N that causes a rebind is relayed to
 * nobody, so a fork server on our side would keep the ghost's old numeric
 * as the user and drop every line that names the new one.  Sent while
 * the ghost still carries its old numeric, to every fork link but the
 * one the N came over -- that side never had our ghost -- and but one
 * whose burst we still hold back, which has no N of ours to renumber and
 * learns the client under its new numeric from that burst; and before
 * anything else names the new numeric.  A legacy link is told by BX P
 * (bounce_legacy_face_change()).
 *
 * @param[in] server     The server that introduced the client.
 * @param[in] held       The client is held on its server.
 * @param[in] n_parc     The N as its handler got it,
 * @param[in] n_parv     n_parv[n_parc - 2] its numeric.
 */
static void rebind_announce(struct BouncerSession *session,
                            struct Client *ghost, struct Client *server,
                            int held, int n_parc, char *const n_parv[])
{
  char old[NUMNICKLEN + 3];
  char text[BX_B_TEXT_MAX + 8];
  size_t len;
  int cut = 0;

  ircd_snprintf(0, old, sizeof(old), "%s%s", cli_yxx(&me), cli_yxx(ghost));
  len = bounce_bxb_text(text, sizeof(text), old, session->hs_sessid, held,
                        n_parc, n_parv, &cut);
  if (!len) {
    /* Not told: the other fork servers keep the old numeric, as they
     * did before this line existed. */
    log_write(LS_USER, L_WARNING, 0,
              "Bouncer rebind of %s (session %s) not told to the other "
              "servers: no line can carry its N (too long for one line "
              "even without its realname, or not a whole N)", old,
              session->hs_sessid);
    return;
  }
  if (cut) {
    /* The wire function cuts by bytes; a cut inside a character is moved
     * back to the character's start (ircd_utf8_cut_len(), the one UTF-8
     * cut), so a server told of the rebind shows no broken last one. */
    const char *name = n_parv[n_parc - 1];
    size_t kept = strlen(name) - (size_t)cut;
    size_t whole = ircd_utf8_cut_len(name, strlen(name), kept);

    if (whole < kept) {
      text[len - (kept - whole)] = '\0';
      cut += (int)(kept - whole);
    }
    log_write(LS_USER, L_INFO, 0,
              "Bouncer rebind of %s (session %s) told with %d bytes of the "
              "realname left out", old, session->hs_sessid, cut);
  }
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER,
                           cli_from(server) ? cli_from(server) : server,
                           "%s", text);
}

/** Our own devices that follow @a client were announced under the
 * numeric it had before a rebind, which the client's own server never
 * had: each is announced again under the numeric it carries now, with
 * its caps.  The rebinding server and every server told of the rebind
 * do this, behind the line that tells it.
 * @param[in] record Session the devices are in.
 * @param[in] client The rebound client, under its new numeric. */
static void rebind_tell_our_devices(struct BouncerSession *record,
                                    struct Client *client)
{
  struct Client *c;

  for (c = GlobalClientList; c; c = cli_next(c))
    if (MyConnect(c) && IsUser(c) && cli_user(c) && IsBouncerAlias(c)
        && cli_user(c)->alias_primary == client) {
      bounce_announce_alias(record, c, client);
      bounce_emit_alias_caps(c);
    }
}

/** Reuse a held local ghost's Client for a client another server
 * introduced in our ghost's session: re-key its hash entry, switch its
 * server, numeric and Connection to that server's, and clear the hold
 * flag (a remote client never carries it).  Channel memberships stay --
 * no QUIT, no JOIN.  Wire-invisible to IRCv3-aware peers; a legacy link
 * that may know the ghost's face by N is told of the renumbering with one
 * BX P each (bounce_legacy_face_change).  The counters move from the
 * local domain to the introducing server's, once.
 *
 * The identity is the N's -- user name, real host, IP, realname -- but
 * the host everyone is shown is derived here (rebound_face()): the N's
 * host is the real one.
 *
 * @param[in] n           The N that introduced it, read
 *                        (rebind_n_read()).
 * @param[in] keep_held 0: the introduced client is the session's live
 *                      primary; the session goes active.  1: it is the
 *                      session's held ghost on that server; our record
 *                      becomes a held replica of it.
 * @param[in] n_parc    The N that introduced it, as its handler got it:
 * @param[in] n_parv    told to the other fork servers (rebind_announce()).
 */
static void rebind_ghost(struct BouncerSession *session, struct Client *ghost,
                         struct Client *server, const struct rebind_n *n,
                         int keep_held, int n_parc, char *const n_parv[])
{
  const char *new_numeric = n->numeric;
  struct Membership *member;
  struct Connection *old_con;
  struct bounce_counts was;
  int i;

  /* What the ghost holds as a held ghost of ours, before it becomes a
   * client of the introducing server. */
  count_held(ghost, &was);

  /* Tell legacy links that may still know the ghost's old numeric that
   * it swapped to new_numeric, while ghost still carries the numeric
   * they know (the helper reads cli_user(ghost)->server/cli_yxx(ghost)
   * to build it) and before hRemClient/RemoveYXXClient below release
   * it.  No QUIT and no JOIN goes out anywhere: one BX P per legacy
   * link that may know the face (none when there is no such link); the
   * fork links are told by BX B, next.  A legacy link (L) and X3 behind
   * it swap the numeric in place; no collision, no KILL on the user's
   * next line. */
  bounce_legacy_face_change(ghost, session, NULL, new_numeric, NULL);

  /* And every other fork link, which has no N to learn it from. */
  rebind_announce(session, ghost, server, keep_held, n_parc, n_parv);

  /* Cancel the hold timer: the session goes active, or the introducing
   * server holds it now and runs its own. */
  if (t_active(&session->hs_hold_timer))
    timer_del(&session->hs_hold_timer);

  /* Drop ghost from nick hash and release its local numeric. */
  hRemClient(ghost);
  RemoveYXXClient(&me, cli_yxx(ghost));

  /* The ghost's connection count on its IP goes now, as an exit of ours
   * releases it (exit_one_client: IPcheck_disconnect while MyConnect).  A
   * held ghost still holds the +1 its socket took (the hold does not
   * release it; a revive moves it to the new IP, bounce_revive step 6a),
   * and after this it is another server's client, whose exit releases
   * nothing here.  Clearing the flag alone left the IP one connection
   * higher per rebind, until the Client block's per-IP limit refused it
   * (W3 final fix wave; pre-existing).  While the ghost still has its own
   * Connection (the registry copies its targets) and its old IP. */
  if (IsIPChecked(ghost)) {
    IPcheck_disconnect(ghost);
    ClearIPChecked(ghost);
  }

  /* Free the ghost's own Connection. The ghost now shares the server's
   * Connection so cli_from(ghost) routes outgoing messages through the
   * server link, like any other remote client. */
  old_con = cli_connect(ghost);
  if (old_con) {
    if (cli_fd(ghost) >= 0) {
      LocalClientArray[cli_fd(ghost)] = 0;
      close(cli_fd(ghost));
      cli_fd(ghost) = -1;
    }
    /* free_connection asserts con_client(con) == NULL */
    con_client(old_con) = NULL;
    free_connection(old_con);
  }
  cli_connect(ghost) = cli_connect(server);

  /* Local-only flags no longer apply (its IP count went above). */
  ClrFlag(ghost, FLAG_DEADSOCKET);

  /* Update identity from the N introduction. */
  cli_user(ghost)->server = server;

  /* The ghost is the introducing server's client now: a registered user
   * the network knows by N, in that server's count, and no longer one of
   * ours (its local_announced_clients count goes; it gave its socket's
   * count up when it was held, or never took one as a restored ghost --
   * FLAG_NO_LC_DECREMENT, cleared here as a remote client never reads
   * it).  Count_remoteclientquits releases the rest when it ends. */
  ClearNoLcDecrement(ghost);
  bounce_count_converted(ghost, &was, &me, "rebind");

  rebound_identity(ghost, n);

  /* Register hub-assigned numeric in the introducing server's client_list. */
  SetRemoteNumNick(ghost, new_numeric);

  /* Clear ghost flag and re-key the nick hash entry. */
  ClearBouncerHold(ghost);
  hAddClient(ghost);

  /* Channels were marked HOLDING in bounce_hold_client; clear the flag
   * so messages route through them again. Memberships, modes and
   * counters are otherwise untouched. */
  for (member = cli_user(ghost)->channel; member; member = member->next_channel)
    ClearMemberHolding(member);

  if (!keep_held) {
    /* Update session state.  The session's hs_origin is left as-is: it
     * is historical, and nothing that decides reads it while the session
     * has a primary (a split goes by where the primary is). */
    session->hs_state = BOUNCE_ACTIVE;
    session->hs_client = ghost;
    handoff_set(session, NULL);   /* every install drops the hand-off */
    /* A merge is never activity: our copy's clock is a real observation
     * and stays (never past our clock; unknown stays unknown, never
     * "now", which an la= could not lower).  The holder's next la=
     * or BS A raises it (a promoter's la= follows its BX P); until then
     * the two copies can differ (registered: split-merge agreement). */
    session->hs_last_active =
      (time_t)bounce_la_clamp((long)session->hs_last_active,
                              (long)CurrentTime);
    session->hs_disconnect_time = 0;
  } else {
    /* The session stays held, held now by the introducing server: our
     * record becomes a replica of it, as a BS C "holding" plus BS A from
     * that server would have built it -- its primary slot the client
     * just rebound (a remote client, as a replica's is), the ghost
     * numeric and origin that server's, and no hold timer here (the
     * holder runs it and ends the session with BS X). */
    session->hs_client = ghost;
    handoff_set(session, NULL);   /* every install drops the hand-off */
    ircd_strncpy(session->hs_origin, cli_yxx(server),
                 sizeof(session->hs_origin));
    ircd_strncpy(session->hs_ghost_numeric, new_numeric + 2,
                 sizeof(session->hs_ghost_numeric));
  }

  /* The rebound client is the same face, showing the away it showed; the
   * record's state follows it. */
  face_keeps_shown_away(session, ghost, ghost);

  /* Update local aliases' alias_primary pointer (struct address didn't
   * change, but be defensive — the session might have been restored
   * with stale state). */
  for (i = 0; i < session->hs_alias_count; i++) {
    struct Client *alias = findNUser(session->hs_aliases[i].ba_numeric);
    if (alias && IsBouncerAlias(alias)) {
      alias_set_primary(alias, ghost);
    }
  }
  /* And our own devices of it, announced under the ghost's numeric: the
   * client's side never had that one. */
  rebind_tell_our_devices(session, ghost);

  /* Persisted record represented a HOLDING ghost held here; it is
   * active now, or held by the introducing server. */
  bounce_db_del(session->hs_sessid);
  /* Our copy follows that server's client from here on, as after a
   * yield: our figures, under it, once the handler is done.  The stretch
   * our primary closed when it was held is known only here, and that
   * server's own announcement named a client we refused or never had. */
  bounce_owe_hold_inputs(session);
}

/** Rebind a held local ghost to be a remote primary on another server.
 *
 * Hub side: client connected, session is ACTIVE, primary is alive.
 * Leaf side: ghost was restored from MDBX (or never disconnected from leaf
 * after a netsplit). When the hub's burst introduces N for the live
 * primary, the leaf's standard P10 nick-collision path would kill both
 * because ghost and primary share user@host. They aren't independent
 * clients — they're one logical user in two representational states.
 *
 * Reuse the ghost's Client struct: re-key its hash entry, switch its
 * server/numeric/Connection ownership, and clear hold flags. Channel
 * memberships are untouched — no QUIT, no JOIN echo. Wire-invisible
 * to IRCv3-aware peers (only local state mutates); a legacy link that
 * may know the ghost's face by N is told of the renumbering with one
 * BX P each (bounce_legacy_face_change), since it has no other way to
 * learn it — the normal N-forward never reaches it either (the N that
 * triggered this rebind resolves locally instead of being relayed).
 */
int bounce_rebind_ghost_to_remote_primary(struct Client *ghost,
                                          struct Client *server,
                                          time_t incoming_acc_ts,
                                          const char *incoming_kc_id,
                                          int n_parc, char *const n_parv[])
{
  struct BouncerSession *session;
  enum BounceRebindAuth rebind_auth = BRA_NONE;
  struct rebind_n n;
  const char *new_numeric;

  if (!ghost || !server || rebind_n_read(&n, n_parc, n_parv))
    return -1;
  new_numeric = n.numeric;
  if (!new_numeric || !*new_numeric)
    return -1;
  if (!IsBouncerHold(ghost) || !MyConnect(ghost))
    return -1;
  if (!cli_user(ghost) || !cli_user(ghost)->account[0])
    return -1;

  session = bounce_find_best_held(cli_user(ghost)->account);
  if (!session || session->hs_client != ghost) {
    log_write(LS_USER, L_WARNING, 0,
              "bounce_rebind: no matching held session for ghost %s account %s",
              cli_name(ghost), cli_user(ghost)->account);
    return -1;
  }

  /* Authorization gate: rebind is allowed only when the introducing
   * message carries a ,S<sessid> compact tag whose value matches this
   * session's hs_sessid.  Sessid is a UUIDv7 — only servers that genuinely
   * hold (or replicate) the session know it, and they stamp it only on a
   * member's N, so the match is non-spoofable across BX-aware peers.
   *
   * Without it, any peer reintroducing a user via N during burst — even a
   * peer that doesn't run bouncer at all — could hijack the ghost as soon
   * as the +r account matched.
   *
   * There used to be an origin arm: the introducing server matching the
   * session's recorded hs_origin.  It is retired too: that origin goes
   * stale (a ghost rebind keeps it, a merge or a BS C yield moves it to
   * the peer), and a line whose session id is not ours says the client is
   * in another session or in none, so matching on the origin handed our
   * held session to a client that is not in it.  A meeting with a client
   * in no session is the collision rules' to decide, as it is on the
   * verdict path.
   *
   * There used to be a third arm: the incoming account timestamp matching
   * the ghost's acc_create.  It is retired (bouncer_rebind_auth.c).  It was
   * a receiver-side fallback (219ab03) meant to go once the sender-side
   * sessid hint (8cf493c) proved itself, and it is too coarse to authorize
   * anything: it matches any connection that shares the account, and the
   * same account is stamped with different timestamps depending on how
   * the user logged in.  It and the origin match are still computed so
   * the refusal below can log them.
   *
   * Per redesign A.2/C.2: sessid is the canonical session identity;
   * hs_origin is historical-only metadata. */
  {
    struct Client *link = cli_from(server) ? cli_from(server) : server;
    const char *wire_sessid = cli_s2s_sessid(link);
    int origin_match = (0 == strcmp(session->hs_origin, cli_yxx(server)));
    int sessid_match = (wire_sessid && wire_sessid[0]
                        && 0 == strcmp(wire_sessid, session->hs_sessid));
    int acc_ts_match = (incoming_acc_ts != 0
                        && cli_user(ghost)->acc_create != 0
                        && incoming_acc_ts == cli_user(ghost)->acc_create);

    rebind_auth = bounce_rebind_auth(origin_match, sessid_match, acc_ts_match);

    if (rebind_auth == BRA_NONE) {
      Debug((DEBUG_INFO,
             "bounce_rebind: refusing — session %s: the introduction from %s "
             "carries no matching session id (wire ,S='%s'); origin %s and "
             "account TS incoming=%ld ghost=%ld not consulted (account %s)",
             session->hs_sessid, cli_yxx(server),
             wire_sessid ? wire_sessid : "", session->hs_origin,
             (long)incoming_acc_ts, (long)cli_user(ghost)->acc_create,
             cli_user(ghost)->account));
      return -1;
    }

    Debug((DEBUG_INFO,
           "bounce_rebind: authorizing via %s — session %s origin %s, "
           "introducing server %s, account %s",
           bounce_rebind_auth_name(rebind_auth), session->hs_sessid,
           session->hs_origin, cli_yxx(server), cli_user(ghost)->account));
  }

  /* Whatever authorized it, a Keycloak id that differs from the ghost's is
   * a different user under the same name: refused, and the collision
   * handling the caller falls back to decides (bouncer_rebind_auth.h). */
  if (bounce_rebind_kc_conflict(cli_user(ghost)->kc_id, incoming_kc_id)) {
    log_write(LS_USER, L_INFO, 0,
              "Bouncer rebind refused: ghost %s (account %s) carries Keycloak "
              "id %s, the introduction from %s carries %s",
              cli_name(ghost), cli_user(ghost)->account, cli_user(ghost)->kc_id,
              cli_name(server), incoming_kc_id);
    return -1;
  }

  Debug((DEBUG_INFO,
         "bounce_rebind: ghost %s account %s -> remote primary %s on %s",
         cli_name(ghost), cli_user(ghost)->account, new_numeric,
         cli_name(server)));

  rebind_ghost(session, ghost, server, &n, 0, n_parc, n_parv);

  log_write(LS_USER, L_TRACE, 0,
            "Bouncer rebind: ghost %s rebound to remote primary %s on %s "
            "(session %s, authorized via %s)", cli_name(ghost), new_numeric,
            cli_name(server), session->hs_sessid,
            bounce_rebind_auth_name(rebind_auth));

  return 0;
}

/** See include/bouncer_session.h. */
int bounce_drop_held_ghost(struct BouncerSession *session, struct Client *ghost,
                           struct Client *server, const char *incoming_kc_id,
                           int incoming_held, int n_parc,
                           char *const n_parv[])
{
  struct rebind_n n;
  const char *new_numeric;

  if (!session || !ghost || !server || rebind_n_read(&n, n_parc, n_parv))
    return -1;
  new_numeric = n.numeric;
  if (!new_numeric || strlen(new_numeric) != 5)
    return -1;
  /* The caller decided on this session: our ghost holds its primary
   * slot.  Never a rebind without the session. */
  if (session->hs_client != ghost || !IsBouncerHold(ghost)
      || !MyConnect(ghost) || !cli_user(ghost) || !cli_user(ghost)->account[0])
    return -1;
  /* A Keycloak id that differs from the ghost's is a different user. */
  if (bounce_rebind_kc_conflict(cli_user(ghost)->kc_id, incoming_kc_id))
    return -1;

  rebind_ghost(session, ghost, server, &n, incoming_held, n_parc, n_parv);
  /* Settled: a restored session waiting on this meeting no longer holds
   * a burst gate up.  The release runs after this line. */
  session->hs_restore_pending = 0;
  bounce_schedule_gate_release();

  log_write(LS_USER, L_INFO, 0,
            "Bouncer drop: ghost %s became %s on %s, the session's %s "
            "(session %s)", cli_name(ghost), new_numeric, cli_name(server),
            incoming_held ? "held ghost there" : "live primary",
            session->hs_sessid);
  return 0;
}

/* ---------------------------------------------------------------- */
/* Live primary → alias demotion (split-merge)                       */
/* ---------------------------------------------------------------- */

/** Tell the IRCv3-aware links that @a alias, a connection of ours, is an
 * alias of @a primary in @a session: one BX C, carrying the channels the
 * alias is in (each with the JOIN's msgid).  A receiver files the alias
 * under the session id, else under the session @a primary holds. */
static void bounce_announce_alias(struct BouncerSession *session,
                                  struct Client *alias, struct Client *primary)
{
  char primary_full[6];
  char alias_full[6];
  char chanlist_buf[512];
  char *alias_modes;
  struct Membership *m;
  size_t len = 0;

  ircd_snprintf(0, primary_full, sizeof(primary_full), "%s%s",
                cli_yxx(cli_user(primary)->server), cli_yxx(primary));
  ircd_snprintf(0, alias_full, sizeof(alias_full), "%s%s",
                cli_yxx(&me), cli_yxx(alias));

  chanlist_buf[0] = '\0';
  for (m = cli_user(alias)->channel; m; m = m->next_channel) {
    if (!m->channel)
      continue;
    if (len > 0)
      str_appendf(chanlist_buf, sizeof(chanlist_buf), &len, " ");
    /* Per redesign F.2: per-channel JOIN msgid rides along as
     * "<chan>@<msgid>" so receivers can populate the alias's
     * Membership::join_msgid.  Single-msgid invariant: the alias's
     * cross-server join echo carries the same msgid as the primary's
     * original JOIN. */
    if (m->join_msgid[0])
      str_appendf(chanlist_buf, sizeof(chanlist_buf), &len,
                  "%s@%s", m->channel->chname, m->join_msgid);
    else
      str_appendf(chanlist_buf, sizeof(chanlist_buf), &len,
                  "%s", m->channel->chname);
  }

  alias_modes = umode_str(alias);
  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                           "C %s %s %s %s %s%s :%s",
                           primary_full, alias_full,
                           session->hs_account, session->hs_sessid,
                           *alias_modes ? "+" : "+", alias_modes,
                           chanlist_buf);
  /* Right behind it, its own away state with its event (W3 Task 16): a
   * receiver that refused this client's N at a merge (a D.2 keep) learns
   * the client only from this BX C, and the server of the primary decides
   * the session from the report -- a demoted face's own away included
   * (fix round 3). */
  own_away_send(alias, NULL);
  /* ... and its own activity time (BX U la=): a re-file or a demote is
   * no activity, so a receiver that already holds the device below this
   * time is raised to it.  A receiver that did not know the device filed
   * it at its own session clock and keeps that when it is later (the
   * merge only raises): its roster clock can then be ahead of ours.  Only
   * the promote ranking reads it; WHOIS idle and last_present do not. */
  if (cli_user(alias))
    bounce_emit_last_active(alias_full,
                            (time_t)bounce_la_clamp((long)cli_user(alias)->last,
                                                    (long)CurrentTime));
}

static void swap_kick_toward(struct Channel *chptr, struct Client *face,
                             struct Client *survivor, const char *why,
                             struct Client *skip, struct Client *mine);

/** A swap's survivor may not be in @a chptr by its admission modes
 * (bounce_swap_membership() KICK): @a face, the face being demoted, leaves
 * it everywhere it is held, as the netjoin's Net Rider KICK makes a member
 * leave a channel it may not ride into (W3 12c-2a fix round 1).
 *
 * - Here: the channel's members are told (from the hidden server, as a
 *   netjoin tells them), and the face and its devices leave it.
 * - The legacy links hold the face there under the survivor's numeric
 *   (the swap's BX P): a KICK of the survivor, as its own server's -- the
 *   server a netjoin's KICK comes from -- toward every link but the
 *   survivor's (its server never held it there), so a receiver removes
 *   the member at once instead of keeping a zombie for an acknowledgement
 *   no server would send, and logs no HACK.
 * - Our history gets the KICK of the face, under its one msgid and time
 *   (no other server stores it: the survivor's never held the face there,
 *   and a legacy server stores nothing).
 *
 * The settle of a membership the swap held back from the survivor's side
 * (bounce_settle_untold_channels()) kicks the same way, with @a face the
 * survivor itself: by then the survivor holds the membership here, its
 * devices are alias members of it, and its removal takes them out.
 * @param[in] why What shut it out, for the log. */
static void bounce_swap_kick(struct Channel *chptr, struct Client *face,
                             struct Client *survivor, const char *why)
{
  swap_kick_toward(chptr, face, survivor, why, survivor, NULL);
}

/** bounce_swap_kick(), toward every link but the one @a skip is behind.
 * A relay ask's answer that made our own client the primary kicks it
 * toward every link but the ask's: that side never had it there
 * (bounce_settle_untold_channels()).
 * @param[in] mine NULL, or the link @a survivor is behind when that side
 * holds it in the channel: the KICK goes there too, from us, as any server
 * kicks another server's user (its own server answers with the PART, and
 * each server of that side that no longer has us in burst shows its
 * operators a HACK(4) notice, as for a stock server's Net Rider KICK); one
 * msgid and time for every line. */
static void swap_kick_toward(struct Channel *chptr, struct Client *face,
                             struct Client *survivor, const char *why,
                             struct Client *skip, struct Client *mine)
{
  char msgid[64] = "";
  uint64_t ms = 0;
  int shown;
  /* Inside the line that introduced the survivor: none of these lines is
   * its relay (as bounce_swap_announce_channels()). */
  struct Client *inbound = sendcmdto_inbound_link();

  sendcmdto_set_inbound_link(NULL);
  if (feature_bool(FEAT_MSGID)) {
    generate_msgid(msgid, sizeof(msgid));
    ms = history_event_time_ms(NULL);
  }
  if (mine) {
    if (msgid[0]) {
      sendcmdto_set_s2s_tags(ms, msgid);
      sendcmdto_want_s2s_tags(1);
    }
    sendcmdto_one(&me, CMD_KICK, mine, "%H %C :Net Rider", chptr, survivor);
  }
  if (msgid[0]) {
    sendcmdto_set_s2s_tags(ms, msgid);
    sendcmdto_want_s2s_tags(1);
  }
  sendcmdto_serv_butone(cli_user(survivor)->server, CMD_KICK, skip,
                        "%H %C :Net Rider", chptr, survivor);
  if (msgid[0])
    sendcmdto_set_client_event(msgid, ms);
  shown = channel_show_netrider_kick(chptr, find_member_link(chptr, face), face);
  sendcmdto_set_client_msgid(NULL);
  log_write(LS_USER, L_INFO, 0, "Bouncer swap: %s may not be in %s (%s): %s "
            "leaves it (Net Rider)", cli_name(survivor), chptr->chname, why,
            cli_name(face));
#ifdef USE_ROCKSDB
  /* Our members saw the face kicked: the row, under the KICK's msgid and
   * time.  Before the removal: it can destroy chptr, and the row takes the
   * live incarnation.  With msgids off there is no row (m_kick would mint
   * one; recorded, W5 Task 3). */
  if (msgid[0] && shown)
    channel_store_kick(&his, chptr, cli_name(face), "Net Rider", msgid, ms,
                       channel_store_wanted(chptr, 1));   /* ours (W5 Task 13) */
#endif
  /* The face, still the primary here, and with it its alias members
   * (bounce_sync_alias_part); counts move as for any part.  The account's
   * presence closes (the face's own close) at the KICK's time. */
  presence_set_event_time(msgid[0] ? presence_event_time(msgid, ms) : 0);
  remove_user_from_channel(face, chptr);
  presence_set_event_time(0);
  sendcmdto_set_inbound_link(inbound);
}

/** Memberships a swap marked CHFL_UNTOLD that may still be anywhere:
 * bounce_settle_untold_channels() walks the channel list only while there
 * may be, and counts them again as it goes. */
static unsigned int untold_marks;

/** An ask (ship 2b, B2; bounce_relay_ask_begin()): our live primary went
 * under a relayed client of its session over a 'Y' link, and what that
 * link's side is told of the swap waits for the answer of the relayed
 * client's own server.
 *
 * Also the record of any other swap that holds channels back from a side
 * still bursting (relay_ask_record_swap()): an ask already answered, with
 * nothing to ask.  Either way it says which link was not told, so that a
 * handover before that side is complete -- to a client of ours, or to one
 * behind another link -- still finds what to say to it, and naming whom.
 * (Lines from one side arrive in order, so its own handover comes after
 * its end of burst; what comes first is a split: a server of that side
 * still joining behind the link leaves, and the server between it and us,
 * or we, promote another client of the session.) */
struct relay_ask {
  struct relay_ask *next;
  struct Client *link;       /**< the link the N came over */
  struct Client *home;       /**< the asked server, the kept client's;
                              *   NULL once it split away */
  char kept[6];              /**< the primary the answer settles: the kept
                              *   client, then the one answer A names */
  char demoted[6];           /**< our client that went under it */
  unsigned int waiting : 1;  /**< no answer yet */
  unsigned int asked : 1;    /**< its PING went and its PONG is due */
  unsigned int left : 1;     /**< the last settle of its link held back
                              *   something of its own client's */
  unsigned int split : 1;    /**< the asked server split away: its link is
                              *   settled again once the split is over */
  unsigned int noask : 1;    /**< a swap's record, not an ask: nothing was
                              *   asked and no answer was awaited */
  unsigned int moved : 1;    /**< renumbered, its link not yet settled
                              *   again (relay_ask_renumbered()) */
};

/** Every ask, oldest first (the PONGs come in that order). */
static struct relay_ask *relay_asks;

/** Take @a a off the list and free it. */
static void relay_ask_free(struct relay_ask *a)
{
  struct relay_ask **ap;

  for (ap = &relay_asks; *ap; ap = &(*ap)->next)
    if (*ap == a) {
      *ap = a->next;
      MyFree(a);
      return;
    }
}

/** After a settle of @a link: an ask of that link is done once it is
 * answered, owes no PONG, and the settle held nothing back for the client
 * its answer named.  Until then it stays: a settle that finds what it
 * holds for a client of ours, or one behind another link, says it to the
 * ask's link only while the ask is there (relay_ask_answered_away()). */
static void relay_ask_release(struct Client *link)
{
  struct relay_ask *a;
  struct relay_ask *next;

  for (a = relay_asks; a; a = next) {
    next = a->next;
    if (a->link == link && !a->waiting && !a->asked && !a->left)
      relay_ask_free(a);
  }
}

/** @a c's full numeric (its server's and its own) into @a buf. */
static void relay_full(struct Client *c, char buf[6])
{
  buf[0] = '\0';
  if (c && cli_user(c) && cli_user(c)->server)
    ircd_snprintf(0, buf, 6, "%s%s", cli_yxx(cli_user(c)->server),
                  cli_yxx(c));
}

/** An ask still waiting for its answer whose kept client is @a c. */
static struct relay_ask *relay_ask_waiting_on(struct Client *c)
{
  struct relay_ask *a;
  char full[6];

  if (!relay_asks)
    return NULL;
  relay_full(c, full);
  for (a = relay_asks; a; a = a->next)
    if (a->waiting && full[0] && 0 == strcmp(a->kept, full))
      return a;
  return NULL;
}

/** An ask, answered or not, whose primary to settle is @a c. */
static struct relay_ask *relay_ask_kept_by(struct Client *c)
{
  struct relay_ask *a;
  char full[6];

  if (!relay_asks || !c || !IsUser(c))
    return NULL;
  relay_full(c, full);
  for (a = relay_asks; a; a = a->next)
    if (full[0] && 0 == strcmp(a->kept, full))
      return a;
  return NULL;
}

/** An ask of @a link, answered or not, whose primary to settle is @a c. */
static struct relay_ask *relay_ask_of_link(struct Client *link,
                                           struct Client *c)
{
  struct relay_ask *a;
  char full[6];

  if (!relay_asks || !c || !IsUser(c))
    return NULL;
  relay_full(c, full);
  for (a = relay_asks; a; a = a->next)
    if (a->link == link && full[0] && 0 == strcmp(a->kept, full))
      return a;
  return NULL;
}

/** @a c, a client of ours, is no primary any more (it is demoted under
 * another server's): a record or answered ask that names it names nobody
 * whose memberships are left to say -- a device's are its primary's, and
 * what the demote hands over is the demote's own swap to say (it tells
 * every other link at once and records its own).  Kept, it would make a
 * later settle say a device's membership as a primary's, or take a later
 * primary's marks for its own link.  It goes; one whose PING is out keeps
 * its place for the PONG (they are matched oldest first) naming nobody,
 * and goes at the settle after it. */
static void relay_ask_drop_naming(struct Client *c)
{
  struct relay_ask *a;
  struct relay_ask *next;
  char full[6];

  if (!relay_asks || !c || !IsUser(c))
    return;
  relay_full(c, full);
  if (!full[0])
    return;
  for (a = relay_asks; a; a = next) {
    next = a->next;
    if (0 != strcmp(a->kept, full))
      continue;
    log_write(LS_USER, L_INFO, 0, "Bouncer swap: %s, which what was held "
              "back from %s names, is demoted; nothing is left to say of it",
              full, cli_name(a->link));
    if (a->asked)
      a->kept[0] = '\0';
    else
      relay_ask_free(a);
  }
}

/** The memberships of the client @a full names (its server's numeric and
 * its own) lose every mark a swap left on them. */
static void untold_strip(const char *full)
{
  struct Client *c = full && full[0] ? findNUser(full) : NULL;
  struct Membership *m;

  if (!c || !IsUser(c) || !cli_user(c))
    return;
  for (m = cli_user(c)->channel; m; m = m->next_channel)
    m->status &= ~CHFL_UNTOLD_MARKS;
}

/** An answered ask whose answer named @a c where @a c is not behind the
 * ask's link: a client of ours, or one behind another link.  What the
 * swap held back from the ask's link is said to that link naming @a c,
 * as @a c's own JOIN, and judged by the ask's side
 * (bounce_settle_untold_channels()).  An answer naming a client behind
 * the ask's link needs no ask: that link is its own.
 *
 * Two of them for @a c (two swaps of one session over two links, both
 * still held back, whose handovers left @a c the primary): the one of
 * @a link first, so that each link's settle finds its own; else the
 * first, which tells the settle that another link's is waiting.  (The
 * settle of the link @a c is behind does not ask: that link is its own.) */
static struct relay_ask *relay_ask_answered_away(struct Client *c,
                                                 struct Client *link)
{
  struct relay_ask *a;
  struct relay_ask *first = NULL;
  char full[6];

  if (!relay_asks || !c || !IsUser(c))
    return NULL;
  relay_full(c, full);
  for (a = relay_asks; a; a = a->next)
    if (!a->waiting && full[0] && 0 == strcmp(a->kept, full)
        && (MyConnect(c) || cli_from(c) != a->link)) {
      if (a->link == link)
        return a;
      if (!first)
        first = a;
    }
  return first;
}

/** The marks a swap left on @a from's membership (in @a status) that a
 * new primary @a to of the same session takes with the channel.  The
 * marks say a link was not told the membership: the link @a from is
 * behind, or an ask's.  They follow @a to only where they still say it:
 * @a to behind the same link as @a from, or any @a to while an ask or a
 * swap's record stands for @a from (relay_ask_renumbered() then makes it
 * name @a to, and it is the record of the link).  Without one, behind
 * another link they would make that link's settle take it for the one not
 * told, though the swap told it; ours, nothing could say it.  Neither
 * takes any.  (Without one the swap was held back only by our own burst
 * to the link, which names whoever is the primary when it goes out.) */
static unsigned int untold_marks_kept(struct Client *from, struct Client *to,
                                      unsigned int status)
{
  unsigned int marks = status & CHFL_UNTOLD_MARKS;

  if (!marks || !from || !to)
    return 0;
  if (relay_ask_kept_by(from))
    return marks;
  if (!MyConnect(from) && !MyConnect(to) && cli_from(to) == cli_from(from))
    return marks;
  return 0;
}

/** What we have of @a a's side is not complete: a burst on its way from
 * the asked server, or from any server between it and us, is not over
 * (the link's own when the asked server split away). */
static int relay_ask_side_open(const struct relay_ask *a)
{
  struct Client *s;

  if (!a->home)
    return IsBurst(a->link) ? 1 : 0;
  for (s = a->home; s && !IsMe(s); s = cli_serv(s) ? cli_serv(s)->up : NULL)
    if (IsBurst(s))
      return 1;
  return 0;
}

/** What we have of @a primary's side is not complete: a burst on its way
 * from the primary's server, or from any server between it and us, is not
 * over (FLAG_BURST: set where a link is established, and for a server
 * introduced as joining behind one; cleared at its end of burst).  That
 * side can hold an older channel of a name a swap hands the primary, whose
 * modes would shut it out, and nothing of it is here yet.  Only a link
 * that speaks BX: no other is told the swap's channels.  Not complete
 * either while an ask waits on @a primary (bounce_relay_ask_begin()): its
 * answer can name another primary, and what is said and judged waits for
 * it.
 * @param[in] primary A client of another server. */
static int untold_side_open(struct Client *primary)
{
  struct Client *home = cli_from(primary);
  struct Client *s;

  if (!home || !IsIRCv3Aware(home))
    return 0;
  if (relay_ask_waiting_on(primary))
    return 1;
  for (s = cli_user(primary)->server; s && !IsMe(s);
       s = cli_serv(s) ? cli_serv(s)->up : NULL)
    if (IsBurst(s))
      return 1;
  return 0;
}

/** Nothing a swap hands @a primary can be said to its own server now: its
 * side is not complete (untold_side_open()), or our burst to the link it
 * is behind is held back.
 * @param[in] primary A client of another server. */
static int untold_held(struct Client *primary)
{
  struct Client *home = cli_from(primary);

  if (!home || !IsIRCv3Aware(home))
    return 0;
  return IsBurstGated(home) || untold_side_open(primary);
}

/** The modes of @a chptr toward @a link alone, as a memberless BURST at
 * the channel's TS (bounce_swap_burst_modes() says why, and in what
 * form). */
static void swap_burst_modes_to(struct Channel *chptr, struct Client *link)
{
  char modebuf[MODEBUFLEN];
  char parabuf[MODEBUFLEN];

  *modebuf = *parabuf = '\0';
  channel_modes(link, modebuf, parabuf, sizeof(parabuf), chptr, 0);
  if (!modebuf[1])
    sendcmdto_one(&me, CMD_BURST, link, "%H %Tu", chptr, chptr->creationtime);
  else
    sendcmdto_one(&me, CMD_BURST, link, "%H %Tu %s%s%s", chptr,
                  chptr->creationtime, modebuf, *parabuf ? " " : "", parabuf);
}

/** The modes of @a chptr toward every IRCv3-aware link that is not
 * burst-gated, as the netjoin's memberless BURST at the channel's TS
 * (per link: apass/upass only where oplevels are taken).  A receiver that
 * holds the channel at that TS merges them -- no notice -- and relays
 * what it changed; one that holds them already changes nothing.  A
 * channel with no mode goes in the zannel form ("B #chan <ts>"), which
 * still makes the channel exist where it did not, so the JOIN after it
 * never makes it afresh with the receiver's own default modes (fix round
 * 2).
 * @param[in] skip A link passed over (NULL: none). */
static void bounce_swap_burst_modes(struct Channel *chptr, struct Client *skip)
{
  struct DLink *dl;

  for (dl = cli_serv(&me)->down; dl; dl = dl->next) {
    struct Client *link = dl->value.cptr;

    if (IsIRCv3Aware(link) && !IsBurstGated(link) && link != skip)
      swap_burst_modes_to(chptr, link);
  }
}

/** The status @a pm gives @a primary in @a chptr (op, halfop, voice), as
 * a server MODE at the channel's TS: to @a link alone, or (@a link NULL)
 * to every IRCv3-aware link that is not held back but @a skip.  Nothing
 * for no status. */
static void swap_status_mode(struct Client *primary, struct Channel *chptr,
                             struct Membership *pm, struct Client *link,
                             struct Client *skip)
{
  char letters[4];
  char args[3 * 6 + 3];
  size_t len = 0;
  int nl = 0;
  int i;

  if (pm->status & CHFL_CHANOP)
    letters[nl++] = 'o';
  if (pm->status & CHFL_HALFOP)
    letters[nl++] = 'h';
  if (pm->status & CHFL_VOICE)
    letters[nl++] = 'v';
  letters[nl] = '\0';
  if (!nl)
    return;
  args[0] = '\0';
  for (i = 0; i < nl; i++)
    str_appendf(args, sizeof(args), &len, "%s%s%s", i ? " " : "",
                cli_yxx(cli_user(primary)->server), cli_yxx(primary));
  if (feature_bool(FEAT_MSGID)) {
    char msgid[64];
    generate_msgid(msgid, sizeof(msgid));
    sendcmdto_set_s2s_tags(history_event_time_ms(NULL), msgid);
    if (!link)
      sendcmdto_want_s2s_tags(1);
  }
  if (link)
    sendcmdto_one(&me, CMD_MODE, link, "%H +%s %s %Tu", chptr, letters,
                  args, chptr->creationtime);
  else
    sendcmdto_serv_butone_v3(&me, CMD_MODE, skip, "%H +%s %s %Tu", chptr,
                             letters, args, chptr->creationtime);
}

/** Say one channel a D.2 swap handed @a primary, in the lines and the
 * order the header of bounce_swap_announce_channels() gives: the
 * channel's modes, the JOIN from @a alias, the modes again, the status
 * of @a pm (the membership of @a primary there) and the alias membership
 * of @a alias.
 *
 * @param[in] link NULL: to every IRCv3-aware link whose burst is not
 *   held back, as the swap says it.  Else to @a link alone, the server
 *   @a primary is behind: the swap passed it over, and what we have of
 *   that side is complete now (bounce_settle_untold_channels()).
 * @param[in] skip With @a link NULL: a link passed over (NULL: none), the
 *   one @a primary is behind while what we have of its side is not
 *   complete.
 *
 * @a alias is @a primary itself when a relay ask's answer made our own
 * client the primary (to @a link alone): its own JOIN, and no BX V.
 */
static void swap_announce_channel(struct Client *alias, struct Client *primary,
                                  struct Channel *chptr, struct Membership *pm,
                                  struct Client *link, struct Client *skip)
{
  char alias_full[6];

  ircd_snprintf(0, alias_full, sizeof(alias_full), "%s%s", cli_yxx(&me),
                cli_yxx(alias));

  if (link)
    swap_burst_modes_to(chptr, link);
  else
    bounce_swap_burst_modes(chptr, skip);
  /* A line to one link takes the tags armed here by itself.  Only the
   * senders to every link have to be asked for them, and an ask nobody
   * answers would tag the next such line instead. */
  if (feature_bool(FEAT_MSGID)) {
    char msgid[64];
    generate_msgid(msgid, sizeof(msgid));
    sendcmdto_set_s2s_tags(history_event_time_ms(NULL), msgid);
    if (!link)
      sendcmdto_want_s2s_tags(1);
  }
  if (link)
    sendcmdto_one(alias, CMD_JOIN, link, "%H %Tu", chptr, chptr->creationtime);
  else
    sendcmdto_serv_butone_v3(alias, CMD_JOIN, skip, "%H %Tu", chptr,
                             chptr->creationtime);
  if (link)
    swap_burst_modes_to(chptr, link);
  else
    bounce_swap_burst_modes(chptr, skip);

  swap_status_mode(primary, chptr, pm, link, skip);

  if (alias == primary)
    Debug((DEBUG_INFO, "Bouncer ask: %s is told that our %s is in %s",
           cli_name(link), cli_name(primary), chptr->chname));
  else if (link)
    sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link, "V %s +%s", alias_full,
                  chptr->chname);
  else
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, skip, "V %s +%s",
                             alias_full, chptr->chname);
  if (alias == primary)
    ;
  else if (link)
    Debug((DEBUG_INFO, "Bouncer swap: %s is told that %s took %s's "
           "membership of %s", cli_name(link), cli_name(primary),
           alias_full, chptr->chname));
  else
    Debug((DEBUG_INFO, "Bouncer swap: %s takes %s's membership of %s%s",
           cli_name(primary), alias_full, chptr->chname,
           skip ? " (its own server's side is not complete)" : ""));
}

/** Tell the IRCv3-aware links the channels a D.2 swap handed @a primary
 * (W3 12c-2a): the memberships the demote made from those of @a alias,
 * the demoted connection, which follows @a primary now and stays an alias
 * member of each -- the demote's own record of them, @a taken.  Sent
 * after the alias's BX C, so every receiver knows it.
 *
 * Each channel goes out as a device's own JOIN does (m_join's alias
 * rewrite; one msgid): a J from the alias toward the primary's server --
 * the only server that may say what its own client joins -- which joins
 * its client, shows the JOIN to its channel members and to the primary's
 * socket (topic, NAMES), and relays it on; and a J from the primary
 * toward every other aware link.
 *
 * The JOIN reaches servers that hold the channel with no member (they
 * learned it from a burst that named only the face, whose N they
 * refused; or that burst's end destroyed it), and a JOIN into an empty
 * channel wipes its modes there (ms_join's empty-channel rule), or makes
 * it afresh (with the server's own default modes when the joiner is its
 * client).  So a memberless BURST of the channel's modes at its TS -- the
 * netjoin's mode merge -- goes before the JOIN and again after it (fix
 * round 1).  The first makes the channel exist with its modes where it
 * did not, so the JOIN finds it and wipes all of it, never leaving a
 * receiver's own default modes behind; the second puts every mode back.
 * A receiver relays a BURST with what it changed, so a server behind the
 * survivor's (the slot, when the leaf loses) is wiped by the relayed
 * JOIN and restored in full the same way.  Then the alias's status there
 * (op, halfop, voice) as a server MODE, and its alias membership as BX
 * V.
 *
 * Nothing goes to the legacy links: the swap renumbered the face they
 * held to the primary (BX P), so they hold it in these channels with this
 * status already.  In the other direction -- the face this server demotes
 * is one a legacy link never knew, its channels made on this side of a
 * split -- the primary's own server relays the J, the BURST and the MODE
 * to its legacy links like any of its own. */
static void bounce_swap_announce_channels(struct Client *alias,
                                          struct Client *primary,
                                          struct SLink *taken)
{
  struct SLink *lp;
  struct Client *home = cli_from(primary);
  /* What we have of the primary's side is not complete: an older channel
   * of one of these names may still come from there, with modes that
   * would shut the primary out.  Its own server is told nothing of these
   * channels until that side is complete; then each is judged and said,
   * or the primary leaves it (bounce_settle_untold_channels()).  Every
   * other link is told now, as before: what it is told is ours to say,
   * and the settle's KICK takes it back where it must. */
  int held = untold_held(primary);
  int marked = 0;
  /* The swap runs inside the line that introduced the primary: none of
   * these lines is that line's relay, so they carry their own tags, never
   * its msgid, time, session id or hold mark (as a burst run inside
   * another link's line does, server_finish_burst()). */
  struct Client *inbound = sendcmdto_inbound_link();

  sendcmdto_set_inbound_link(NULL);
  for (lp = taken; lp; lp = lp->next) {
    struct Channel *chptr = lp->value.chptr;
    struct Membership *pm = find_member_link(chptr, primary);

    /* The demote handed it over; the primary is its member until a later
     * line moves it, and nothing has run since. */
    if (!pm)
      continue;
    /* Every line below passes over a link whose burst is held back.  Any
     * other such link loses nothing: its burst names the primary in the
     * channel as it names any user.  The link the primary is behind is
     * the one server that makes the JOIN its client's, and no burst tells
     * a server what its own client is in: the membership is marked, and
     * said when that side is complete. */
    if (held) {
      pm->status |= CHFL_UNTOLD;
      pm->status &= ~(CHFL_UNTOLD_MARKS & ~CHFL_UNTOLD);
      untold_marks++;
      marked = 1;
    }
    swap_announce_channel(alias, primary, chptr, pm, NULL, held ? home : NULL);
  }
  /* Held back from a side still bursting, with no ask that records the
   * link: a record of it, so that a handover before that side is complete
   * (a split takes part of it) -- to a client of ours, or to one behind
   * another link -- still says these channels to it, naming the new
   * primary (relay_ask_record_swap()).
   * Held back only by our own burst to the link, nothing: that burst names
   * whoever is the primary when it goes out. */
  if (marked && untold_side_open(primary) && !relay_ask_of_link(home, primary))
    relay_ask_record_swap(home, primary, alias);
  sendcmdto_set_inbound_link(inbound);
}

/** Would the swap's own rule (bounce_swap_membership()) refuse @a primary
 * in @a chptr by the modes the channel has now?  @a plaintext: a device of
 * ours that follows it stays in the channel over a plaintext connection
 * (for +Z, the face the swap judged; any of them, since the one a JOIN
 * would come from can be another). */
static int untold_swap_refuses(struct Channel *chptr, struct Client *primary,
                               int plaintext)
{
  struct bounce_swap_facts f;

  memset(&f, 0, sizeof f);
  f.swap = 1;
  f.ssl_only = (chptr->mode.exmode & EXMODE_SSLONLY) != 0;
  f.survivor_plaintext = !IsSSL(primary);
  f.face_plaintext = plaintext;
  f.oper_only = (chptr->mode.exmode & EXMODE_OPERONLY) != 0;
  f.survivor_oper = IsAnOper(primary) ? 1 : 0;
  f.admin_only = (chptr->mode.exmode & EXMODE_ADMINONLY) != 0;
  f.survivor_admin = IsAdmin(primary) ? 1 : 0;
  return bounce_swap_membership(&f) == BOUNCE_SWAP_KICK;
}

/** A connection of ours that follows @a primary and is an alias member of
 * @a chptr, the first on the channel's member list; NULL: none.
 * @param[out] plaintext Set when any such connection is plaintext. */
static struct Client *untold_device(struct Channel *chptr,
                                    struct Client *primary, int *plaintext)
{
  struct Membership *m;
  struct Client *first = NULL;

  *plaintext = 0;
  for (m = chptr->members; m; m = m->next_member) {
    struct Client *c = m->user;

    if (IsMemberAlias(m) && !IsZombie(m) && MyConnect(c)
        && IsBouncerAlias(c) && cli_alias_primary(c) == primary) {
      if (!first)
        first = c;
      if (!IsSSL(c))
        *plaintext = 1;
    }
  }
  return first;
}

/** The settle of @a link (bounce_settle_untold_channels()): every marked
 * membership whose judgment and saying belong to that link. */
static void untold_settle_link(struct Client *link)
{
  struct Client *inbound;
  struct Channel *chptr;
  struct Channel *next;
  unsigned int left = 0;

  if (!IsIRCv3Aware(link) || !untold_marks)
    return;
  /* As the swap's own lines: never the relay of a line being handled. */
  inbound = sendcmdto_inbound_link();
  sendcmdto_set_inbound_link(NULL);
  for (chptr = GlobalChannelList; chptr; chptr = next) {
    struct Membership *pm;

    next = chptr->next;
  again:
    for (pm = chptr->members; pm; pm = pm->next_member) {
      struct Client *primary = pm->user;
      struct bounce_untold_facts f;
      struct Client *device;
      struct relay_ask *own = NULL;
      struct relay_ask *ask;
      int plaintext;
      char name[CHANNELLEN + 1];

      if (!(pm->status & CHFL_UNTOLD))
        continue;
      /* Nothing left to say it of: a member gone to zombie, a local
       * channel. */
      if (IsZombie(pm) || !IsUser(primary) || IsLocalChannel(chptr->chname)) {
        pm->status &= ~CHFL_UNTOLD_MARKS;
        continue;
      }
      /* A relay ask's answer named it, or a swap's record followed a
       * handover to it, ours or behind another link than the record's: what
       * the swap passed over (bounce_relay_ask_begin(),
       * relay_ask_record_swap()) is said to the record's link naming it, as
       * its own JOIN.  Another link's record: that link's settle -- but not
       * for a primary behind this link, which this settle says as for any
       * client behind it (below), whatever another link's record holds. */
      own = !MyConnect(primary) && cli_from(primary) == link
            ? NULL : relay_ask_answered_away(primary, link);
      if (own) {
        if (own->link != link) {
          left++;
          continue;
        }
      } else if (MyConnect(primary)) {
        /* A later move made it ours with no ask or record: nothing is left
         * to say it of (untold_marks_kept() gives it none). */
        pm->status &= ~CHFL_UNTOLD_MARKS;
        continue;
      } else if (cli_from(primary) != link) {
        /* Another link's: its own settle. */
        left++;
        continue;
      }
      memset(&f, 0, sizeof f);
      /* The ask, if any, that waits with what it holds for this primary:
       * one naming ours or a client behind another link, or one of this
       * link whose primary is behind it (its answer B, or an answer naming
       * such a client).  A handover before its side is complete then still
       * finds it (untold_marks_kept(), relay_ask_renumbered()). */
      ask = own ? own : relay_ask_of_link(link, primary);
      /* The primary's side complete, or not: the judgment waits for it.
       * Our burst to its link held back: what is said to that link waits
       * for it; a KICK, which goes away from it, does not. */
      f.held = own ? relay_ask_side_open(own) : untold_side_open(primary);
      if (f.held) {
        if (ask)
          ask->left = 1;
        left++;
        continue;
      }
      f.gated = IsBurstGated(link);
      f.named = (pm->status & CHFL_UNTOLD_NAMED) != 0;
      /* Its own server has it in a +Z channel: a plaintext device of ours
       * is out of it, as the mirror keeps it out (#165). */
      if (f.named && !f.gated && (chptr->mode.exmode & EXMODE_SSLONLY))
        sslonly_drop_plaintext_devices(chptr);
      device = untold_device(chptr, primary, &plaintext);
      /* An ask's primary says it itself: ours, or one behind another link,
       * passed on toward a side it is not on. */
      if (own)
        device = primary;
      f.device_here = device != NULL;
      f.judged = (pm->status & CHFL_UNTOLD_JUDGED) != 0;
      /* A won +Z is judged now, by the client that is the primary now
       * (burst_judge_untold()). */
      f.refused = (pm->status & CHFL_UNTOLD_REFUSED)
                  || ((pm->status & CHFL_UNTOLD_WON_SSLONLY) && !IsSSL(primary));
      f.swap_refused = untold_swap_refuses(chptr, primary, plaintext);
      switch (bounce_untold_settle(&f)) {
      case BOUNCE_UNTOLD_WAIT:
        if (ask)
          ask->left = 1;
        left++;
        continue;
      case BOUNCE_UNTOLD_SAY:
        pm->status &= ~CHFL_UNTOLD_MARKS;
        swap_announce_channel(device, primary, chptr, pm, link, NULL);
        continue;
      case BOUNCE_UNTOLD_STATUS:
        pm->status &= ~CHFL_UNTOLD_MARKS;
        swap_status_mode(primary, chptr, pm, link, NULL);
        continue;
      case BOUNCE_UNTOLD_KICK:
        pm->status &= ~CHFL_UNTOLD_MARKS;
        ircd_strncpy(name, chptr->chname, sizeof(name));
        /* An ask's primary behind another link: its own side was told the
         * channel under the swap and holds it there, so it is kicked there
         * too (swap_kick_toward()'s @a mine); everywhere else as its own
         * server's.  The ask's link, which never had it, gets that one as
         * a no-op (one skip). */
        swap_kick_toward(chptr, primary, primary,
                         f.judged && f.refused
                         ? "the modes of the older channel that won"
                         : f.swap_refused ? "its admission modes"
                         : "no device of the session is left in it to tell "
                           "its own server",
                         own && MyConnect(primary) ? link : primary,
                         own && !MyConnect(primary) ? cli_from(primary) : NULL);
        /* The removal can destroy the channel, and changes its member
         * list either way: look again from the start, by name. */
        chptr = FindChannel(name);
        if (!chptr)
          break;
        goto again;
      }
      if (!chptr)
        break;
    }
  }
  untold_marks = left;
  sendcmdto_set_inbound_link(inbound);
}

/** See include/bouncer_session.h. */
void bounce_settle_untold_channels(struct Client *link)
{
  struct relay_ask *a;

  if (!link)
    return;
  for (a = relay_asks; a; a = a->next)
    if (a->link == link)
      a->left = 0;
  untold_settle_link(link);
  relay_ask_release(link);
}

/* ---------------------------------------------------------------- */
/* Ship 2b (B2): the ask                                             */
/* ---------------------------------------------------------------- */

/** See include/bouncer_session.h. */
void bounce_relay_ask_begin(struct Client *link, struct Client *kept,
                            struct Client *demoted)
{
  struct relay_ask *a;
  struct relay_ask **ap;

  if (!link || !kept || !demoted || !IsUser(kept) || !cli_user(kept)
      || !cli_user(kept)->server || !MyConnect(demoted))
    return;
  a = (struct relay_ask *)MyMalloc(sizeof(*a));
  memset(a, 0, sizeof(*a));
  a->link = link;
  a->home = cli_user(kept)->server;
  relay_full(kept, a->kept);
  relay_full(demoted, a->demoted);
  a->waiting = 1;
  for (ap = &relay_asks; *ap; ap = &(*ap)->next)
    ;
  *ap = a;
  log_write(LS_USER, L_INFO, 0, "Bouncer ask: %s went under %s, relayed by "
            "%s: what %s's side is told of the swap waits for %s's answer",
            a->demoted, a->kept, cli_name(link), cli_name(link),
            cli_name(a->home));
}

/** A swap with no ask held channels back from @a link, whose side is
 * still bursting (bounce_swap_announce_channels()): our @a demoted went
 * under @a kept, behind @a link.  Recorded as an ask already answered by
 * @a kept, with nothing to ask (no PING; bounce_relay_ask_go() skips it): what
 * an answered ask has then applies to it -- the marks follow a handover
 * (untold_marks_kept()), the record follows the new primary
 * (relay_ask_renumbered()), and once that side is complete (its end of
 * burst, or the split that took it) the channels are judged and said to
 * @a link naming whoever is the primary then, as its own JOIN when it is
 * ours or behind another link (bounce_settle_untold_channels()).  It goes
 * at the first settle of @a link that holds nothing back for it, with
 * @a link, or when the client it names is demoted
 * (relay_ask_drop_naming()). */
static void relay_ask_record_swap(struct Client *link, struct Client *kept,
                                  struct Client *demoted)
{
  struct relay_ask *a;
  struct relay_ask **ap;

  if (!link || !kept || !demoted || !IsUser(kept) || !cli_user(kept)
      || !cli_user(kept)->server || !MyConnect(demoted))
    return;
  a = (struct relay_ask *)MyMalloc(sizeof(*a));
  memset(a, 0, sizeof(*a));
  a->link = link;
  a->home = cli_user(kept)->server;
  relay_full(kept, a->kept);
  relay_full(demoted, a->demoted);
  a->noask = 1;
  for (ap = &relay_asks; *ap; ap = &(*ap)->next)
    ;
  *ap = a;
  log_write(LS_USER, L_INFO, 0, "Bouncer swap: %s went under %s while %s's "
            "side is still bursting; what %s is told of the swap waits for "
            "that side, and follows a handover", a->demoted, a->kept,
            cli_name(link), cli_name(link));
}

/** See include/bouncer_session.h. */
void bounce_relay_ask_go(struct Client *link)
{
  struct relay_ask *a;
  struct Client *inbound;

  if (!link || IsBurstGated(link))
    return;
  /* Never the relay of a line being handled (as the swap's own lines). */
  inbound = sendcmdto_inbound_link();
  sendcmdto_set_inbound_link(NULL);
  for (a = relay_asks; a; a = a->next) {
    if (a->link != link || !a->waiting || a->asked || !a->home)
      continue;
    /* Passed on to the asked server by name; its PONG is routed back to
     * us by ours (ms_ping(), ms_pong()). */
    sendcmdto_one(&me, CMD_PING, link, "%s :%s", cli_name(&me),
                  cli_name(a->home));
    a->asked = 1;
  }
  sendcmdto_set_inbound_link(inbound);
}

/** See include/bouncer_session.h. */
int bounce_relay_ask_pong(struct Client *link, struct Client *from)
{
  struct relay_ask *a;

  for (a = relay_asks; a; a = a->next)
    if (a->link == link && a->asked && a->home == from)
      break;
  if (!a)
    return 0;
  a->asked = 0;
  if (a->waiting) {
    /* Answer B: the kept client stays the primary, with our client as its
     * device; said naming it. */
    a->waiting = 0;
    log_write(LS_USER, L_INFO, 0, "Bouncer ask: %s answered with no move: %s "
              "keeps; what the swap held back from %s is said naming it",
              cli_name(from), a->kept, cli_name(link));
  }
  /* (Again after answer A: what waited on that side's burst then.)  The
   * settle lets the ask go once nothing is left for it. */
  bounce_settle_untold_channels(link);
  return 1;
}

/** See include/bouncer_session.h. */
void bounce_relay_ask_leaving(struct Client *demoted)
{
  struct relay_ask *a;
  char full[6];

  if (!relay_asks || !demoted || !MyConnect(demoted))
    return;
  relay_full(demoted, full);
  /* One at a time from the head: a settle can let any ask of its link go. */
  for (;;) {
    for (a = relay_asks; a; a = a->next)
      if (a->waiting && 0 == strcmp(a->demoted, full))
        break;
    if (!a)
      return;
    /* As answer B, while it is still in the channels to say them from:
     * the outcome before the ask. */
    a->waiting = 0;
    log_write(LS_USER, L_INFO, 0, "Bouncer ask: %s leaves before %s answered; "
              "what the swap held back from %s is said naming %s",
              full, a->home ? cli_name(a->home) : "the asked server",
              cli_name(a->link), a->kept);
    bounce_settle_untold_channels(a->link);
  }
}

/** See include/bouncer_session.h. */
void bounce_relay_ask_cancel(struct Client *demoted)
{
  struct relay_ask *a;
  struct relay_ask *next;
  char full[6];

  if (!relay_asks || !demoted)
    return;
  relay_full(demoted, full);
  for (a = relay_asks; a; a = next) {
    next = a->next;
    if (a->waiting && !a->asked && full[0] && 0 == strcmp(a->demoted, full)) {
      log_write(LS_USER, L_INFO, 0, "Bouncer ask: %s did not go under %s "
                "after all; nothing to ask", full, a->kept);
      relay_ask_free(a);
    }
  }
}

/** Answer A: @a new_primary took over from @a old_full, the kept client
 * of an ask still waiting -- by its server's BX P, or by our own promotion
 * when it left (bounce_relay_ask_begin()).  What the swap held back is
 * judged and said naming @a new_primary; when it is ours, as its own (its
 * device flags cleared first); and our devices are announced again under
 * it, toward the ask's link.  An ask already answered whose primary hands
 * over again while what it holds still waits for that side's burst (the
 * settle keeps it then, whatever its answer was) follows it the same way;
 * our devices are not announced again: the handover's own lines name them.
 * A swap's record (relay_ask_record_swap()) follows it as an answered ask.
 * Every record naming @a old_full follows, each link settled once. */
static void relay_ask_renumbered(const char *old_full,
                                 struct Client *new_primary)
{
  struct relay_ask *a;
  struct BouncerSession *s;
  struct Membership *m;
  struct Client *link;

  if (!relay_asks || !old_full || !new_primary || !IsUser(new_primary))
    return;
  for (a = relay_asks; a; a = a->next)
    if (0 == strcmp(a->kept, old_full))
      break;
  if (!a)
    return;
  if (MyConnect(new_primary)) {
    /* A primary is a device nowhere: a membership the BX P left flagged
     * (a local channel the swap passed over) is its own now, counted as
     * one (bounce_alias_promote()'s alias path). */
    for (m = cli_user(new_primary)->channel; m; m = m->next_channel) {
      struct Channel *chptr = m->channel;

      if (!IsMemberAlias(m))
        continue;
      m->status &= ~CHFL_ALIAS;
      if (chptr->aliases > 0)
        chptr->aliases--;
      chptr->users++;
      if (!IsSSL(new_primary) && !IsChannelService(new_primary))
        chptr->nonsslusers++;
      if (IsAccount(new_primary))
        channel_authusers_add(chptr, 1);
      ++(cli_user(new_primary))->joined;
    }
  }
  for (a = relay_asks; a; a = a->next) {
    int answer;

    if (0 != strcmp(a->kept, old_full))
      continue;
    a->moved = 1;
    answer = a->waiting;
    a->waiting = 0;
    relay_full(new_primary, a->kept);
    if (answer)
      log_write(LS_USER, L_INFO, 0, "Bouncer ask: %s moved to %s before %s "
                "answered; what the swap held back from %s is said naming it",
                old_full, a->kept,
                a->home ? cli_name(a->home) : "the asked server",
                cli_name(a->link));
    else if (a->noask)
      log_write(LS_USER, L_INFO, 0, "Bouncer swap: %s moved to %s while what "
                "the swap held back from %s still waits; it is said naming "
                "it", old_full, a->kept, cli_name(a->link));
    else
      log_write(LS_USER, L_INFO, 0, "Bouncer ask: %s, the primary after the "
                "answer, moved to %s; what still waits for %s is said naming "
                "it", old_full, a->kept, cli_name(a->link));
    /* Our devices, again under the new primary: lines of ours that named
     * the old one reached a server that had retired it.  (Not again after
     * an answer: the handover's own lines name them.) */
    s = answer ? bounce_session_of_primary(new_primary) : NULL;
    if (s)
      bounce_announce_aliases_to(s, a->link, 0);
  }
  /* Each link once, one at a time from the head: a settle can let any
   * record of its link go.  (The settle lets a record go once nothing is
   * left for it.) */
  for (;;) {
    for (a = relay_asks; a && !a->moved; a = a->next)
      ;
    if (!a)
      return;
    link = a->link;
    for (a = relay_asks; a; a = a->next)
      if (a->link == link)
        a->moved = 0;
    bounce_settle_untold_channels(link);
  }
}

/** @a server leaves, and every server behind it: an ask over a link that
 * goes is dropped (the next burst states everything); one to a server
 * that goes is owed no PONG, and waits for its answer alone (our own
 * promotion when the kept client goes with it).  Its link is settled
 * again once the split is over (bounce_relay_ask_after_squit()): what
 * waited for that side's burst waits no longer. */
static void relay_ask_squit(struct Client *server)
{
  struct relay_ask *a;
  struct relay_ask *next;

  for (a = relay_asks; a; a = next) {
    next = a->next;
    if (bounce_server_behind(a->link, server)) {
      struct relay_ask *b;

      /* The marks it kept go with it: they name a link that is gone, and
       * on a client behind another link that link's settle would take
       * them for its own.  Unless a record of a link that stays names the
       * same client: they are that one's still. */
      for (b = relay_asks; b; b = b->next)
        if (b != a && 0 == strcmp(b->kept, a->kept)
            && !bounce_server_behind(b->link, server))
          break;
      if (!b)
        untold_strip(a->kept);
      relay_ask_free(a);
      continue;
    }
    if (a->home && bounce_server_behind(a->home, server)) {
      a->home = NULL;
      a->asked = 0;
      a->split = 1;
    }
  }
}

/** See include/bouncer_session.h. */
void bounce_relay_ask_after_squit(void)
{
  struct relay_ask *a;
  struct Client *link;

  /* One link at a time from the head: a settle can let any ask of its
   * link go. */
  for (;;) {
    for (a = relay_asks; a && !a->split; a = a->next)
      ;
    if (!a)
      return;
    link = a->link;
    for (a = relay_asks; a; a = a->next)
      if (a->link == link)
        a->split = 0;
    bounce_settle_untold_channels(link);
  }
}

/** See include/bouncer_session.h. */
enum bounce_demote_bar bounce_demote_eligibility(enum bounce_demote_stage stage,
                                                 struct Client *face,
                                                 struct BouncerSession *session,
                                                 struct Client *new_home,
                                                 const char *new_account,
                                                 const char *new_kc_id)
{
  struct bounce_demote_facts f;
  const char *face_account = NULL;

  memset(&f, 0, sizeof f);
  if (face && IsUser(face) && cli_user(face) && IsAccount(face)) {
    f.face_account_user = 1;
    face_account = cli_account(face);
  }
  f.face_alias = face && IsBouncerAlias(face);
  f.face_held  = face && IsBouncerHold(face);
  f.face_dying = face && (IsDead(face) || HasFlag(face, FLAG_KILLED));
  f.session_found = (session != NULL);
  f.session_account = session && face_account
                      && 0 == ircd_strcmp(session->hs_account, face_account);
  if (!session)
    f.session_slot = BOUNCE_SLOT_OTHER;   /* unread: no session refuses first */
  else if (!session->hs_client)
    f.session_slot = BOUNCE_SLOT_EMPTY;
  else if (session->hs_client == face)
    f.session_slot = BOUNCE_SLOT_FACE;
  else
    f.session_slot = BOUNCE_SLOT_OTHER;
  f.new_home_known = (new_home != NULL);
  f.new_home_aware = new_home && IsIRCv3Aware(new_home);
  f.new_account = new_account && *new_account && face_account
                  && 0 == ircd_strcmp(new_account, face_account);
  /* A missing id on either side never vetoes. */
  f.kc_id_conflict = session
                     && bounce_rebind_kc_conflict(bounce_session_kc_id(session),
                                                  new_kc_id);
  return bounce_demote_check(stage, &f);
}

/** The eligibility wrapper for a new primary that exists as a Client. */
static enum bounce_demote_bar demote_eligibility_for(enum bounce_demote_stage stage,
                                                     struct Client *face,
                                                     struct BouncerSession *session,
                                                     struct Client *new_primary)
{
  struct Client *home = (new_primary && cli_user(new_primary))
                        ? cli_user(new_primary)->server : NULL;
  return bounce_demote_eligibility(stage, face, session, home,
                                   (new_primary && IsAccount(new_primary))
                                     ? cli_account(new_primary) : NULL,
                                   (new_primary && cli_user(new_primary))
                                     ? cli_user(new_primary)->kc_id : NULL);
}

/** A reconcile demote's face, @a face (ours, still a plain user under its
 * own nick), leaves the network once, as the legacy links see it (the
 * finish's Q, @a reason): the members of its channels here are told by a
 * QUIT under its old prefix -- its own devices excepted, they carry its
 * nick and go on as the session's -- with one msgid, and its WATCH/MONITOR
 * watchers by a logoff (W3 12c-3, ruling W3-T12c-3-a, as U1's joiner's
 * face leaves: exit_face_departs(), whose server Q this does not send:
 * the aware links learn the demote by its BX C).  Its socket is not told:
 * it carries on.
 * @return The presence time of the departure (0 with no msgid). */
static int64_t demote_face_departs(struct Client *face, const char *reason)
{
  char msgid[64] = "";
  uint64_t ms = 0;
  int64_t quit_time = 0;

  if (feature_bool(FEAT_MSGID) || feature_bool(FEAT_P10_MESSAGE_TAGS)) {
    generate_msgid(msgid, sizeof(msgid));
    ms = history_event_time_ms(NULL);
    quit_time = presence_event_time(msgid, ms);
  }
  if (msgid[0] && feature_bool(FEAT_MSGID))
    sendcmdto_set_client_event(msgid, ms);
  sendcmdto_common_channels_but_session(face, CMD_QUIT, ":%s", reason);
  sendcmdto_set_client_msgid(NULL);
  check_status_watch(face, RPL_LOGOFF);
  return quit_time;
}

/** A reconcile demote's face @a face (ours) and its devices here leave
 * @a chptr, a channel its new primary @a new_primary is not in: the
 * session is not in it (the legacy links had the face's QUIT and hold no
 * member of the session there).  Each socket is told by PART, under the
 * face it has, as U1's joiner's is; the members of the channel were told
 * by the face's QUIT (demote_face_departs()).  Counts move as for any
 * part. */
static void demote_face_leaves(struct Client *face, struct Channel *chptr,
                               struct Client *new_primary, const char *reason)
{
  struct Membership *m;

  for (m = chptr->members; m; m = m->next_member)
    if (MyConnect(m->user) && !IsZombie(m)
        && (m->user == face
            || (IsBouncerAlias(m->user) && cli_alias_primary(m->user) == face)))
      sendcmdto_one(m->user, CMD_PART, m->user, "%H :%s", chptr, reason);
  log_write(LS_USER, L_INFO, 0, "Bouncer demote: %s leaves %s, which its new "
            "primary %s is not in: the session is not in it", cli_name(face),
            chptr->chname, cli_name(new_primary));
  /* The face's devices here go with it (bounce_sync_alias_part()). */
  remove_user_from_channel(face, chptr);
}

int bounce_demote_live_primary_to_alias(struct Client *acptr,
                                        struct Client *new_primary,
                                        struct BouncerSession *session,
                                        struct SLink **taken)
{
  struct Membership *member;
  struct Membership *next_member;
  char alias_full[6];
  char reason[NICKLEN + 32];
  int64_t quit_time = 0;
  struct Client *new_primary_server;
  enum bounce_demote_bar bar;
  int held;

  /* The same decision the callers made before asking (a same-nick merge
   * decides before the new primary's N is relayed): never into a primary
   * homed on a legacy server, never a dying face (its own exit holds the
   * session, an alias exit would broadcast BX X and end it), and only
   * the session's own live primary, under the account the finish
   * checks. */
  bar = demote_eligibility_for(BOUNCE_DEMOTE_PLAN, acptr, session, new_primary);
  if (bar != BOUNCE_DEMOTE_OK) {
    Debug((DEBUG_INFO, "bounce_demote_live: not demoting %s: %s",
           acptr ? cli_name(acptr) : "(none)", bounce_demote_bar_name(bar)));
    return -1;
  }
  new_primary_server = cli_user(new_primary)->server;
  /* A swap while what we have of the new primary's side is not complete:
   * every membership is taken, and judged when that side is
   * (bounce_swap_announce_channels(), bounce_settle_untold_channels()).
   * With that side complete and only our burst to it held back, the
   * swap's rule judges now, as it always has; what it takes is said
   * when that burst goes out. */
  held = taken ? untold_side_open(new_primary) : 0;

  Debug((DEBUG_INFO,
         "bounce_demote_live: %s (account %s, session %s) demoting to "
         "alias of remote primary on %s",
         cli_name(acptr), cli_user(acptr)->account,
         session->hs_sessid, cli_name(new_primary_server)));

  /* Flip channel memberships from primary to alias.  Adjust the
   * channel-side counters (users / aliases / nonsslusers / authusers)
   * AND the user->joined counter — the inverse of bounce_promote_alias's
   * promotion path.  Missing the joined decrement leaves stale state
   * that crashes free_user's `0 == user->joined` assertion when the
   * client eventually exits, since remove_member_from_channel skips
   * the joined decrement for alias members on the way out.
   *
   * On a D.2 swap (@a taken) the membership becomes new_primary's as
   * well, with acptr's status and its JOIN's msgid and time (W3 12c-2a):
   * the legacy links renumbered acptr's face to new_primary in place and
   * hold it there, and the channel's members here saw the same nick
   * throughout, so nothing is shown.  Each count moves once: the flip
   * gives the channel's user count up, new_primary's membership takes it
   * again.  The channel goes on @a taken, for the finish to announce.  A
   * channel whose admission modes new_primary does not meet (+Z, +O, +a)
   * is left instead: acptr leaves it everywhere by a Net Rider KICK
   * (bounce_swap_membership(); fix round 1) -- unless new_primary's side
   * is not complete here yet: then every one is taken, and judged when it
   * is, against the modes that stand then (@a held). */
  /* A reconcile demote (no swap; W3 12c-3, ruling W3-T12c-3-a): the face
   * leaves the network once, as its legacy links see it, and the session
   * keeps only the channels its new primary is in -- the face and its
   * devices leave the rest (demote_face_departs(), demote_face_leaves()).
   * A swap's legacy links renumbered the face to the new primary (BX P),
   * who takes its channels below instead. */
  if (!taken) {
    ircd_snprintf(0, reason, sizeof(reason), "Promoted to alias of %s",
                  cli_name(new_primary));
    /* (Under one nick there is no face to see leave.) */
    if (0 != ircd_strcmp(cli_name(acptr), cli_name(new_primary)))
      quit_time = demote_face_departs(acptr, reason);
  }
  for (member = cli_user(acptr)->channel; member; member = next_member) {
    struct Channel *chptr = member->channel;
    struct bounce_swap_facts f;

    next_member = member->next_channel;
    if (!taken && !IsMemberAlias(member)
        && !find_member_link(chptr, new_primary)) {
      presence_set_event_time(quit_time);
      demote_face_leaves(acptr, chptr, new_primary, reason);
      presence_set_event_time(0);
      continue;     /* acptr is no member of it any more */
    }
    memset(&f, 0, sizeof f);
    f.swap = taken != NULL;
    f.face_alias = IsMemberAlias(member);
    f.zombie = IsZombie(member);
    f.local_channel = IsLocalChannel(chptr->chname);
    f.survivor_member = find_member_link(chptr, new_primary) != NULL;
    f.ssl_only = (chptr->mode.exmode & EXMODE_SSLONLY) != 0;
    /* +Z per connection (#165): the survivor's and the face's own TLS,
     * not the session's other devices (kept out by the mirror). */
    f.survivor_plaintext = !IsSSL(new_primary);
    f.face_plaintext = !IsSSL(acptr);
    f.oper_only = (chptr->mode.exmode & EXMODE_OPERONLY) != 0;
    f.survivor_oper = IsAnOper(new_primary) ? 1 : 0;
    f.admin_only = (chptr->mode.exmode & EXMODE_ADMINONLY) != 0;
    f.survivor_admin = IsAdmin(new_primary) ? 1 : 0;
    f.held = held;
    switch (bounce_swap_membership(&f)) {
    case BOUNCE_SWAP_KICK:
      bounce_swap_kick(chptr, acptr, new_primary, "its admission modes");
      continue;    /* acptr is no member of it any more */
    case BOUNCE_SWAP_TAKE: {
      struct Membership *nm;
      struct SLink *lp;

      add_user_to_channel(chptr, new_primary,
                          member->status & (CHFL_CHANOP | CHFL_HALFOP
                                            | CHFL_VOICE | CHFL_DELAYED),
                          OpLevel(member));
      nm = find_member_link(chptr, new_primary);
      if (nm) {
        memcpy(nm->join_msgid, member->join_msgid, sizeof(nm->join_msgid));
        nm->join_tv = member->join_tv;
      }
      lp = make_link();
      lp->value.chptr = chptr;
      lp->next = *taken;
      *taken = lp;
      break;
    }
    case BOUNCE_SWAP_SKIP:
      break;
    }
    /* A swap's marks say a link was not told this membership as a
     * primary's.  A device's membership is told by its primary's: what
     * this demote hands over is its own swap's to say, and nothing is left
     * to say of ours (relay_ask_drop_naming(), below). */
    member->status &= ~CHFL_UNTOLD_MARKS;
    if (!IsMemberAlias(member)) {
      member->status |= CHFL_ALIAS;
      if (chptr->users > 0)
        --chptr->users;
      ++chptr->aliases;
      if (cli_user(acptr)->joined > 0)
        --(cli_user(acptr)->joined);
      if (!IsSSL(acptr) && !IsChannelService(acptr)) {
        if (chptr->nonsslusers > 0)
          --chptr->nonsslusers;
      }
      if (IsAccount(acptr))
        channel_authusers_add(chptr, -1);   /* re-decides the window (R43) */
    }
  }

  /* Promote the Client to alias: flag, NULL alias_primary (caller
   * patches via bounce_finish_live_primary_demote), drop from nick
   * hash (aliases share their primary's nick and aren't hashed). */
  {
    struct bounce_counts was;

    count_held(acptr, &was);
    SetBouncerAlias(acptr);
    /* An alias of ours from here on, whether or not the finish takes the
     * session: still a socket and a registered user, no longer announced
     * (the new primary is the session's announced user).  Its exit, as an
     * alias, releases the rest. */
    bounce_count_converted(acptr, &was, &me, "demote");
  }
  /* A record of what an earlier swap held back that came to name it
   * (a handover made it the primary) names nobody now. */
  relay_ask_drop_naming(acptr);
  /* Arms the orphan sweep: should the finish refuse (its eligibility bar,
   * the checked install), the sweep re-points or ends this device. */
  alias_set_primary(acptr, NULL);
  hRemClient(acptr);

  /* Session moves to peer's authority.  hs_origin → introducing
   * server's numeric, hs_client → NULL pending caller patch.  Add
   * acptr to hs_aliases.  Drop persisted MDBX record — we no longer
   * own the session as primary. */
  ircd_strncpy(session->hs_origin, cli_yxx(new_primary_server),
               sizeof(session->hs_origin));
  session->hs_origin[sizeof(session->hs_origin) - 1] = '\0';  /* redundant: strlcpy already terminates */
  /* The demoted connection's attached stretch is active time; the new
   * primary's server keeps its own (sent once the new primary is
   * adopted, bounce_adopt_new_primary). */
  bounce_accrue_active(session);
  /* The slot is emptied, and filled by the finish, through the checked
   * install, as every write of a record's primary is. */
  bounce_hs_client_assign_checked(session, NULL, "demote");

  if (session->hs_alias_count < BOUNCER_MAX_ALIASES) {
    struct BounceAlias *ba = &session->hs_aliases[session->hs_alias_count++];
    ircd_snprintf(0, alias_full, sizeof(alias_full), "%s%s",
                  cli_yxx(&me), cli_yxx(acptr));
    ircd_strncpy(ba->ba_numeric, alias_full, sizeof(ba->ba_numeric));
    ircd_strncpy(ba->ba_server, cli_yxx(&me), sizeof(ba->ba_server));
    ba->ba_caps = 0;
    ba->ba_caps_known = 0;
  }

  bounce_db_del(session->hs_sessid);

  return 0;
}

int bounce_finish_live_primary_demote(struct Client *demoted_alias,
                                      struct Client *new_primary,
                                      struct BouncerSession *session,
                                      int legacy_done,
                                      struct SLink *taken)
{
  enum bounce_demote_bar bar;

  /* The demote's own decision, at its second step: the face is the alias
   * the demote made, the slot is empty, and the new primary carries the
   * account. */
  bar = demote_eligibility_for(BOUNCE_DEMOTE_FINISH, demoted_alias, session,
                               new_primary);
  if (bar != BOUNCE_DEMOTE_OK) {
    Debug((DEBUG_INFO, "bounce_finish_live: not finishing %s: %s",
           demoted_alias ? cli_name(demoted_alias) : "(none)",
           bounce_demote_bar_name(bar)));
    return -1;
  }

  /* Through the checked install: the eligibility above read the same
   * account and Keycloak facts, so it never refuses here; it retracts a
   * crossed promote's noted face and drops a promote's handoff. */
  if (!bounce_hs_client_assign_checked(session, new_primary, "demote")) {
    log_write(LS_USER, L_WARNING, 0, "Bouncer demote: session %s of %s "
              "refused %s as its primary after the demote's own checks "
              "passed; %s is left to the orphan sweep", session->hs_sessid,
              session->hs_account, cli_name(new_primary),
              cli_name(demoted_alias));
    return -1;
  }
  /* The new primary is the session's face here now.  A swap renumbered our
   * legacy links' face in place (legacy_done), which keeps its away: so
   * does ours.  Otherwise they had the demoted face's QUIT and know the
   * new primary by its own N: it keeps its own away (fix round 2, A-1). */
  face_keeps_shown_away(session, legacy_done ? demoted_alias : new_primary,
                        new_primary);
  /* The record now mirrors the new primary's server (the demote set the
   * origin): the numeric it knows the primary by, and that server's copy,
   * which is live, stay in step with it -- a member's end resolves the
   * primary from them if the slot is ever emptied. */
  ircd_strncpy(session->hs_ghost_numeric, cli_yxx(new_primary),
               sizeof(session->hs_ghost_numeric));
  bounce_peer_holding_clear(session, cli_user(new_primary)->server);
  /* The demoted connection is a connection of this session: it carries
   * the session's id, which the alias filing, the reconcile and history's
   * same-session lookups key on.  What the old id keyed goes with it: its
   * presence and its ephemeral read markers (fix round 2, N8, as the
   * join's departure does: exit_face_departs()). */
  if (0 != strcmp(cli_session_id(demoted_alias), session->hs_sessid)) {
    presence_purge_session(cli_session_id(demoted_alias));
    readmarker_ephemeral_purge(cli_session_id(demoted_alias));
    client_set_session_id(demoted_alias, session->hs_sessid);
  }
  /* Our figures, under the primary our record follows now: after a split
   * each side counted on its own, and the larger of each survives.  The
   * new primary's server says its own when our BX C below files the
   * demoted connection there (bounce_device_filed_restate()). */
  bounce_emit_hold_inputs(session);

  /* The demoted connection takes the new primary's face (the alias core,
   * W3 12c-2a): its nick (its socket told first, by the nick it has: #2),
   * user@host (told by CHGHOST when it has the cap), realname, nick
   * timestamp and the primary itself, then the session's modes (told its
   * change).  The BX C receivers copy the same face from new_primary, so
   * our view and theirs agree; it keeps its own real host and IP.
   *
   * Hashing: hRemClient (in the demote) left the old nick unhashed, and an
   * alias is never hashed; its lines go out as the new primary's.  No NICK
   * goes to the channels: the BX C below is the network's identity update,
   * and an alias membership is not shown in NAMES. */
  bounce_alias_take_face(demoted_alias, new_primary, BOUNCE_FACE_LIVE);
  /* A plaintext face that stayed in a +Z channel beside its survivor (the
   * swap's SKIP) is a device there now: it leaves, as every plaintext
   * device does (#165), before the BX C below lists its channels. */
  sslonly_drop_device_memberships(demoted_alias);

  /* Broadcast BX C so other peers learn about the newly-aliased
   * local connection — they'll create a remote-alias replica with
   * primary pointing at new_primary, channel memberships reflecting
   * the demoted_alias's channel list. */
  bounce_announce_alias(session, demoted_alias, new_primary);
  /* A swap handed the demoted client's channels to new_primary (the
   * demote, which recorded them in @a taken): the aware links learn them
   * now, before the devices' BX C, whose channel lists then file each
   * device beside its primary. */
  if (taken)
    bounce_swap_announce_channels(demoted_alias, new_primary, taken);
  /* Every other device of the demoted client moves with it (T12-2), each
   * announced after the demoted client's BX C.  Nothing goes toward the
   * legacy links for them: they never knew an alias. */
  bounce_repoint_aliases(demoted_alias, new_primary, session,
                         BOUNCE_REPOINT_ANNOUNCE);
  {
    /* Legacy peers: present the demote as a QUIT for the old primary.
     *
     * BX C is bouncer-aware-only; legacy peers see it as Unknown and
     * drop it.  Without further signal they'd retain the demoted client
     * as a regular primary — and when the winner side's primary N
     * arrives via mesh forwarding, legacy's m_nick fires same-user@host
     * collision rules and one or both sides die.  Retract the demoted
     * face from the legacy links that may know it ("Promoted to alias"
     * reason — legacy interprets as a normal QUIT, removes from its
     * view).  bounce_legacy_face_change skips aware links and links
     * still under the burst gate (their N hasn't been emitted yet; when
     * the gate releases the IsBouncerAlias filter on the N loop skips
     * this client), and clears the records of this face so a later emit
     * (a relay-path N, the next burst) may introduce a fresh one.
     *
     * A legacy link already knows the new primary: it learned every
     * client of ours and every one we relayed by its N (the burst toward
     * it suppresses none), and the only N we withhold from it -- the
     * incoming primary of a lost same-nick merge, or the one a held ghost
     * yields to -- reaches it as a renumbering of the face it holds
     * (BX P).  So retracting the demoted face leaves it with the survivor.
     *
     * The local Client struct stays alive on this server (it's now an
     * alias and continues to handle the user's connection).  Q here is
     * purely a peer-state retraction, not a destroy.  legacy_done: the
     * caller already swapped this face to the new primary (BX P), so
     * the legacy links hold the session's face and get nothing more. */
    if (!legacy_done) {
      char reason[NICKLEN + 32];
      ircd_snprintf(0, reason, sizeof(reason), "Promoted to alias of %s",
                    cli_name(new_primary));
      bounce_legacy_face_change(demoted_alias, session, NULL, NULL, reason);
    }
  }
  /* The session's members changed roles: its away is theirs again. */
  bounce_recompute_session_away(session);

  return 0;
}

/** See include/bouncer_session.h. */
void bounce_swap_take_id(struct BouncerSession *session,
                         struct Client *new_primary,
                         const char *incoming_sessid)
{
  struct BouncerSession *other;
  int same;

  if (!session || !new_primary || !IsUser(new_primary) || !cli_user(new_primary)
      || !cli_user(new_primary)->server || !incoming_sessid || !*incoming_sessid)
    return;
  same = 0 == strcmp(incoming_sessid, session->hs_sessid);
  other = same ? NULL : bounce_find_by_token_sessid(session->hs_account,
                                                    incoming_sessid);
  if (other == session)
    other = NULL;
  /* The yield's rule (bounce_yield_id()); the swap already vetoed another
   * Keycloak user (#16), so no conflict is read here. */
  switch (bounce_yield_id(same,
                          IsBurstOrBurstAck(cli_user(new_primary)->server),
                          other != NULL, 0)) {
  case BOUNCE_YIELD_TAKE_ID: {
    char old_id[BOUNCER_SESSID_LEN];

    ircd_strncpy(old_id, session->hs_sessid, sizeof(old_id));
    log_write(LS_USER, L_INFO, 0, "Bouncer swap: our record %s of %s takes "
              "the session id %s of its new primary %s on %s", old_id,
              session->hs_account, incoming_sessid, cli_name(new_primary),
              cli_name(cli_user(new_primary)->server));
    bounce_session_take_id(session, incoming_sessid);
    /* What the old id keyed goes with it, as the finish drops it from the
     * demoted connection when the ids differ (fix round 2, N8): take_id
     * purged its presence; its ephemeral read markers too. */
    readmarker_ephemeral_purge(old_id);
    break;
  }
  case BOUNCE_YIELD_MERGE:
    /* Two live records of one account and one Keycloak user here is what
     * BS C never builds (it converges or keeps the peer's apart, never
     * mirrors it beside a live one of ours): not reached.  Ours keeps its
     * id rather than share it with that record. */
    log_write(LS_USER, L_WARNING, 0, "Bouncer swap: our record %s of %s keeps "
              "its id: a record %s of its new primary %s's session id is here "
              "too", session->hs_sessid, session->hs_account, other->hs_sessid,
              cli_name(new_primary));
    break;
  case BOUNCE_YIELD_KEEP_ID:
    /* The same id, or a burst: the burst's BS C decides the id for the
     * record that follows the new primary (BOUNCE_BSC_FOLLOWED). */
    break;
  }
}

/** See include/bouncer_session.h. */
int bounce_yield_held_ghost(struct BouncerSession *session, struct Client *ghost,
                            struct Client *new_primary, struct Client *link,
                            const char *incoming_sessid)
{
  struct BouncerSession *target = session;
  /* A merge's record of ours, ended only after its devices are announced
   * in the record they join (below): kept by identity, with its account
   * and id. */
  struct BouncerSession *merged = NULL;
  char merged_account[ACCOUNTLEN + 1] = "";
  char merged_sessid[BOUNCER_SESSID_LEN] = "";
  char new_full[6];
  int i, installed;

  if (!session || !ghost || !new_primary || session->hs_client != ghost
      || !IsUser(new_primary) || !cli_user(new_primary)
      || !cli_user(new_primary)->server)
    return -1;
  ircd_snprintf(0, new_full, sizeof(new_full), "%s%s",
                cli_yxx(cli_user(new_primary)->server), cli_yxx(new_primary));

  /* The two are one session from here on, under one id
   * (bounce_yield_id): a record of the incoming id here already takes our
   * connections, and ours ends -- never a record of another Keycloak
   * user; outside a burst ours takes the incoming id now.  When the
   * incoming primary came in its server's link burst ours keeps its id
   * for now: that burst announces the incoming session (BS C) after its
   * users, and our record, which follows the incoming primary from here,
   * then ends with the id the peer ends with (bounce_follow_keeps_id) --
   * our own burst announced ours, and the peer may rename into it. */
  if (incoming_sessid && *incoming_sessid) {
    int same = 0 == strcmp(incoming_sessid, session->hs_sessid);
    struct BouncerSession *other =
      same ? NULL : bounce_find_by_token_sessid(session->hs_account,
                                                incoming_sessid);
    int other_kc_conflict;

    if (other == session)
      other = NULL;
    other_kc_conflict = other
      && bounce_rebind_kc_conflict(bounce_session_kc_id(session),
                                   bounce_session_kc_id(other));
    switch (bounce_yield_id(same,
                            IsBurstOrBurstAck(cli_user(new_primary)->server),
                            other != NULL, other_kc_conflict)) {
    case BOUNCE_YIELD_MERGE: {
      /* Our session's connections join it, each once (one it lists
       * already stays as it is, and the incoming primary is its primary,
       * never its alias), and ours ends. */
      char new_numeric[6];
      ircd_snprintf(0, new_numeric, sizeof(new_numeric), "%s%s",
                    cli_yxx(cli_user(new_primary)->server), cli_yxx(new_primary));
      for (i = 0; i < session->hs_alias_count; i++) {
        int j, listed = 0;
        if (0 == strcmp(session->hs_aliases[i].ba_numeric, new_numeric))
          continue;
        for (j = 0; j < other->hs_alias_count && !listed; j++)
          listed = 0 == strcmp(other->hs_aliases[j].ba_numeric,
                               session->hs_aliases[i].ba_numeric);
        if (listed)
          continue;
        if (other->hs_alias_count < BOUNCER_MAX_ALIASES)
          other->hs_aliases[other->hs_alias_count++] = session->hs_aliases[i];
        else
          log_write(LS_USER, L_WARNING, 0, "Bouncer yield: session %s is full; "
                    "alias %s of %s not moved", other->hs_sessid,
                    session->hs_aliases[i].ba_numeric, session->hs_sessid);
      }
      session->hs_alias_count = 0;
      /* One session from here on: the record that stays keeps the larger
       * count and the larger attached time of the two (each only grows;
       * ours would be lost with our record). */
      bounce_count_heard(other, session->hs_connect_count);
      bounce_total_heard(other, session->hs_total_active);
      bounce_hs_client_assign_checked(session, NULL, "yield");
      /* Ours ends (BS X, destroy) once its devices are announced in the
       * record they join (below): a peer then re-files them before the
       * BS X of the merged-away id reaches it. */
      merged = session;
      ircd_strncpy(merged_account, session->hs_account, sizeof(merged_account));
      ircd_strncpy(merged_sessid, session->hs_sessid, sizeof(merged_sessid));
      target = other;
      unmirrored_clear(target->hs_account, incoming_sessid);
      break;
    }
    case BOUNCE_YIELD_TAKE_ID:
      bounce_session_take_id(session, incoming_sessid);
      break;
    case BOUNCE_YIELD_KEEP_ID:
      if (other_kc_conflict)
        log_write(LS_USER, L_INFO, 0, "Bouncer yield: session %s of %s, the "
                  "incoming one's id, belongs to Keycloak id %s, ours %s to "
                  "%s: not joined", other->hs_sessid, session->hs_account,
                  bounce_session_kc_id(other), session->hs_sessid,
                  bounce_session_kc_id(session));
      break;
    }
  }
  /* The incoming primary's copy of the session is live. */
  bounce_peer_holding_clear(target, cli_user(new_primary)->server);

  /* The legacy links know the session by the ghost's face, and the
   * incoming N was withheld from them: they renumber the face to the new
   * primary in place (BX P, naming the session's id now), sent while the
   * ghost still has the numeric they know. */
  bounce_legacy_face_change(ghost, target, link, new_full, NULL);

  /* The primary slot is the incoming primary's, through the checked
   * install (the same-nick verdict vetoed another Keycloak user and
   * another account already, so it does not refuse): the session is live
   * again, held by its server; no hold timer runs here. */
  installed = bounce_hs_client_assign_checked(target, new_primary, "yield");
  /* The legacy links renumbered the ghost's face to it, and keep the away
   * it showed: so does our new face. */
  if (installed)
    face_keeps_shown_away(target, ghost, new_primary);
  /* Our figures, under the incoming primary, once its line has gone on. */
  if (installed)
    bounce_owe_hold_inputs(target);
  if (!installed)
    log_write(LS_USER, L_WARNING, 0, "Bouncer yield: session %s of %s "
              "refused %s as its primary after the same-nick verdict; the "
              "devices of %s are left to the orphan sweep", target->hs_sessid,
              target->hs_account, new_full, cli_name(ghost));
  if (t_active(&target->hs_hold_timer))
    timer_del(&target->hs_hold_timer);
  target->hs_state = BOUNCE_ACTIVE;
  target->hs_disconnect_time = 0;
  /* A merge is never activity: our copy's clock is a real observation
   * and stays (never past our clock; unknown stays unknown, never
   * "now", which an la= could not lower).  The holder's next la=
   * or BS A raises it (a promoter's la= follows its BX P); until then
   * the two copies can differ (registered: split-merge agreement). */
  target->hs_last_active =
    (time_t)bounce_la_clamp((long)target->hs_last_active, (long)CurrentTime);
  target->hs_restore_pending = 0;
  ircd_strncpy(target->hs_origin, cli_yxx(cli_user(new_primary)->server),
               sizeof(target->hs_origin));
  ircd_strncpy(target->hs_ghost_numeric, cli_yxx(new_primary),
               sizeof(target->hs_ghost_numeric));
  bounce_db_del(target->hs_sessid);

  /* Every device of the ghost follows the incoming primary (T12-2): ours
   * take its nick and the record's id and filing, and the aware links
   * learn them as its aliases (a peer that knew them from our burst as the
   * ghost's re-files them). */
  if (installed)
    bounce_repoint_aliases(ghost, new_primary, target, BOUNCE_REPOINT_ANNOUNCE);

  /* A merge's record of ours ends now, after its devices' BX C (12a fix-1
   * carry): the very record, if the account still lists it. */
  if (merged_sessid[0]) {
    struct BouncerSession *m = bounce_session_listed(merged_account, merged,
                                                     merged_sessid);

    if (m) {
      log_write(LS_USER, L_INFO, 0, "Bouncer yield: session %s of %s merged "
                "into %s; it ends", merged_sessid, merged_account,
                target->hs_sessid);
      bounce_broadcast(m, 'X', NULL);
      bounce_destroy(m);
    }
  }

  log_write(LS_USER, L_INFO, 0,
            "Bouncer yield: held ghost %s left; session %s follows %s on %s",
            cli_name(ghost), target->hs_sessid, new_full,
            cli_name(cli_user(new_primary)->server));

  /* The ghost leaves without a Q: the legacy links already hold the new
   * primary under its face, and an aware link learns it is gone by BX X
   * (exit_client).  Nothing names it any more. */
  SetBouncerInternalDestroy(ghost);
  exit_client(link, ghost, &me, "Bouncer session moved");

  /* Settled: the release of a burst gate this waited for runs after the
   * line being handled. */
  bounce_schedule_gate_release();
  return 0;
}

/* ---------------------------------------------------------------- */
/* Hold turned on: the client joins the account's session (W3 12c-2b) */
/* ---------------------------------------------------------------- */

/** Is a server link of ours mid-burst (R14(g): no hold or membership
 * transition between a client's burst N and the end of that link's
 * burst)?  Either direction: the link is bursting to us, or our burst
 * waits for its acknowledgement. */
static int bounce_links_mid_burst(void)
{
  struct DLink *dlp;

  if (!cli_serv(&me))
    return 0;
  for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
    struct Client *link = dlp->value.cptr;
    if (link && IsServer(link) && IsBurstOrBurstAck(link))
      return 1;
  }
  return 0;
}

/** A session the record holds @a c in by itself -- its primary slot, or
 * its alias roster -- whatever the account it is listed under; NULL when
 * none.  By the client, not by its account: a services rename (AC M)
 * changes a member's account and leaves it where it is (fix round 2, N4;
 * a SASL re-authentication no longer can, #223).  A
 * roster entry counts only for an alias: a stale entry whose numeric a
 * plain user now carries (the numeric reused) is not that user's session
 * (fix round 3, I-5), nor is an entry of an alias that follows another
 * primary (W3 12c-2b carry, nit). */
static struct BouncerSession *session_holding_client(struct Client *c)
{
  struct BouncerSession *s;
  int i;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      if (s->hs_client == c
          || (IsBouncerAlias(c) && cli_alias_primary(c) == s->hs_client
              && session_roster_has(s, c)))
        return s;
  return NULL;
}

/** The facts for @a cptr, and the plan (bounce_hold_on_plan()).  The one
 * change it makes is the chooser's: a session primary resolved from its
 * ghost numeric (bounce_choose_read()).
 *
 * @param[in]  cptr   The client turning hold on (ours).
 * @param[out] target The session to join, else NULL.
 * @param[out] choice The chooser's answer (NULL: not wanted). */
static enum bounce_hold_on_plan hold_on_read(struct Client *cptr,
                                             struct BouncerSession **target,
                                             struct bounce_choice *choice,
                                             struct BouncerSession **sessions,
                                             int *nsessions)
{
  struct bounce_choose_row rows[BOUNCE_CHOOSE_MAX_ROWS];
  struct bounce_hold_on_facts f;
  int n = 0;

  *target = NULL;
  *nsessions = 0;
  memset(&f, 0, sizeof(f));
  f.choice.kind = BOUNCE_CHOOSE_NONE;
  f.choice.index = f.choice.active_index = -1;
  /* Not a client of ours that can be in a session: nothing to do but the
   * preference, as before (a bouncer off for it, no account). */
  if (!cptr || !MyUser(cptr) || !IsAccount(cptr) || !cli_user(cptr)
      || !bounce_enabled_for(cptr))
    return BOUNCE_HOLD_NOOP;

  /* A member by its account, as before; one the record holds by itself in
   * a session of another account is no joiner either, and is refused
   * (N4): its +b would otherwise make or join a session of its new account
   * while it stays the old one's primary or device. */
  if (bounce_get_session(cptr))
    f.member = 1;
  else {
    struct BouncerSession *held = session_holding_client(cptr);
    if (held && 0 != ircd_strcmp(held->hs_account, cli_account(cptr))) {
      f.foreign_member = 1;
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: %s (%s) turns hold on while session %s of %s holds "
                "it: refused", cli_name(cptr), cli_account(cptr),
                held->hs_sessid, held->hs_account);
    } else
      f.member = held != NULL || IsBouncerAlias(cptr);
  }
  if (!f.member && !f.foreign_member) {
    f.burst = bounce_links_mid_burst();
    f.tls_refused = bounce_tls_refused(cptr);
    n = bounce_choose_read(cptr, cli_account(cptr),
                           cli_user(cptr) ? cli_user(cptr)->kc_id : NULL,
                           sessions, rows, "hold on", 0);
    bounce_choose(rows, n, f.tls_refused, &f.choice);
    if (f.choice.index >= 0) {
      struct BouncerSession *s = sessions[f.choice.index];
      struct Client *p = s->hs_client;

      f.primary_user = p && IsUser(p) && !IsBouncerAlias(p) && cli_user(p)
                       && cli_user(p)->server;
      f.primary_dying = p && (HasFlag(p, FLAG_KILLED)
                              || (MyConnect(p) && HasFlag(p, FLAG_CLOSING)));
      f.primary_home_aware = f.primary_user
                             && IsIRCv3Aware(cli_user(p)->server);
      f.full = rows[f.choice.index].full;
      *target = s;
    }
  }
  if (choice)
    *choice = f.choice;
  *nsessions = n;
  return bounce_hold_on_plan(&f);
}

/** See include/bouncer_session.h. */
enum bounce_hold_on_plan bounce_hold_on_plan_for(struct Client *cptr)
{
  struct BouncerSession *sessions[BOUNCE_CHOOSE_MAX_ROWS];
  struct BouncerSession *target;
  int n;

  return hold_on_read(cptr, &target, NULL, sessions, &n);
}

/** @a j, a live client of ours in no session, joins @a s as a device of its
 * primary (W3 12c-2b, design D; user decisions U1-U3).  In order:
 *  1. its old face leaves once, while it is still a plain user: one QUIT,
 *     one msgid (exit_face_departs());
 *  2. it leaves its own channels (U1): its socket is told PART for each,
 *     and it is removed from them, at the departure's presence time;
 *  3. it is converted into an alias of ours (the 8c counter rule:
 *     count_held, SetBouncerAlias, bounce_count_converted, hRemClient);
 *  4. it enters the record in the order the re-point shares
 *     (bounce_alias_enter_record(): id, filing, the core, P's channels,
 *     BX C, caps, away); the session's away is aggregated again;
 *  5. its socket is told the session's channels, the attach NOTE and its
 *     persistence state (the core already sent the NICK echo, CHGHOST and
 *     SETNAME: no second CHGHOST);
 *  6. when the primary is our own held ghost, the promote at the next tick
 *     hands it the slot (BX P ghost -> it, BS T), as a device that attached
 *     to a held session would be promoted (orphan_follow()).
 * No hs_client write here: the slot changes only by the promote. */
static void bounce_live_join(struct BouncerSession *s, struct Client *j,
                             int tell_status)
{
  struct Client *p = s->hs_client;
  struct Membership *m;
  struct bounce_counts was;
  char reason[NICKLEN + 32];
  char old_nick[NICKLEN + 1];
  int64_t quit_time;
  int promote = s->hs_state == BOUNCE_HOLDING && MyConnect(p)
                && IsBouncerHold(p);

  ircd_strncpy(old_nick, cli_name(j), sizeof(old_nick));
  ircd_snprintf(0, reason, sizeof(reason), "Attached to %s's session",
                cli_name(p));

  /* 1. The old face leaves (ruling W3-P2: as a plain user).  Its pending
   * INVITEs and its SILENCE list are the face's and go with it: an alias
   * keeps none (exit_one_client's alias branch, as the normal one, frees
   * them; free_user asserts no invite is left -- fix round 1, C1). */
  quit_time = exit_face_departs(j, reason);
  {
    struct SLink *lp;
    struct Ban *bp;

    while ((lp = cli_user(j)->invited))
      del_invite(j, lp->value.chptr);
    while ((bp = cli_user(j)->silence)) {
      cli_user(j)->silence = bp->next;
      free_ban(bp);
    }
  }

  /* 2. Its own channels (U1). */
  for (m = cli_user(j)->channel; m; m = m->next_channel)
    if (!IsZombie(m))
      sendcmdto_one(j, CMD_PART, j, "%H :%s", m->channel, reason);
  presence_set_event_time(quit_time);
  remove_user_from_all_channels(j);
  presence_set_event_time(0);

  /* 3. An alias of ours from here on: still a socket and a registered
   * user, no longer announced (the network learns it by BX C). */
  count_held(j, &was);
  SetBouncerAlias(j);
  bounce_count_converted(j, &was, &me, "join");
  hRemClient(j);

  /* 4. Into the record: one more connection of the session (the earned
   * hold), said before its BX C. */
  bounce_count_device_connect(s);
  bounce_alias_enter_record(s, j, p, 1);
  bounce_recompute_session_away(s);
  {
    struct ConnectionClass *cls = get_client_class_conf(j);
    if (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
      s->hs_enforced = 1;
  }
  bounce_db_put(s);

  /* 5. Its socket. */
  bounce_send_channel_state(j);
  /* Part of the answer to the line that joined it (BOUNCER SET HOLD on,
   * PERSISTENCE SET ON: j is the asker, its answer deferred), so in that
   * answer's batch or under its label; bare for a j that is not answering
   * a line (an oper's MODE +b on another user). */
  sendrawto_one_answer(j, ":%s NOTE BOUNCER ALIAS_ATTACHED :Attached to session %s "
                       "as alias on %s", cli_name(&me), s->hs_sessid, cli_name(&me));
  if (tell_status && CapActive(j, CAP_DRAFT_PERSISTENCE) && IsAccount(j))
    persistence_send_status(j);

  log_write(LS_USER, L_INFO, 0, "Bouncer: %s (%s%s) joined %s's session %s "
            "as a device of %s%s", old_nick, cli_yxx(&me), cli_yxx(j),
            s->hs_account, s->hs_sessid, cli_name(p),
            promote ? " (our held ghost: promoted at the next tick)" : "");

  /* 6. Our own held ghost hands it the slot. */
  if (promote)
    bounce_schedule_cross_server_promote(s);
}

/** See include/bouncer_session.h. */
enum bounce_hold_on_done bounce_hold_on(struct Client *cptr, int tell_status,
                                        struct BouncerSession **out)
{
  struct BouncerSession *sessions[BOUNCE_CHOOSE_MAX_ROWS];
  struct BouncerSession *target, *session = NULL;
  struct bounce_choice ch;
  enum bounce_hold_on_plan plan;
  int n, i, rounds;

  if (out)
    *out = NULL;
  for (rounds = 0; ; rounds++) {
    int changed = 0;

    plan = hold_on_read(cptr, &target, &ch, sessions, &n);
    if (!bounce_hold_on_acts(plan) || rounds >= BOUNCE_CHOOSE_MAX_ROWS)
      break;
    /* A replica nothing reachable holds is dropped, as a registration
     * drops it, and the sessions are read again.  (Another Keycloak user's
     * session is never ended here: the reader asked for no end, ruling
     * W3-T12c-2b-a, and the planner refuses one.) */
    for (i = 0; i < n && !changed; i++) {
      if (!(ch.discard & (1UL << i)))
        continue;
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: discarding unattachable replica %s for %s",
                sessions[i]->hs_sessid, cli_account(cptr));
      bounce_destroy(sessions[i]);
      changed = 1;
    }
    if (!changed)
      break;
  }

  log_write(LS_USER, L_INFO, 0, "Bouncer: %s turns hold on: %s%s%s",
            cli_name(cptr), bounce_hold_on_plan_name(plan),
            target ? " session " : "", target ? target->hs_sessid : "");
  /* Planned before (in the mode loop, or by the command just now) and
   * refused only when acting: the caller has set the preference already
   * (review M10).  Logged; the client keeps its +b and no session. */
  if (bounce_hold_on_refused(plan)) {
    log_write(LS_USER, L_WARNING, 0, "Bouncer: %s's hold-on was refused only "
              "when acting (%s): its +b and preference stand with no session",
              cli_name(cptr), bounce_hold_on_plan_name(plan));
    return BOUNCE_HOLD_ON_REFUSED;
  }
  switch (plan) {
  case BOUNCE_HOLD_JOIN:
  case BOUNCE_HOLD_JOIN_PROMOTE:
    bounce_live_join(target, cptr, tell_status);
    if (out)
      *out = target;
    return BOUNCE_HOLD_ON_JOINED;
  case BOUNCE_HOLD_CREATE:
    /* BS C, then BS A: the other servers' copy names its primary (W3
     * 12c-1: BS C alone left a copy a later login there took over). */
    if (bounce_create(cptr, &session) == 0 && session) {
      bounce_broadcast(session, 'C', NULL);
      bounce_broadcast(session, 'A', cli_yxx(cptr));
      if (out)
        *out = session;
      return BOUNCE_HOLD_ON_CREATED;
    }
    return BOUNCE_HOLD_ON_FAILED;
  default:
    break;
  }
  /* A member already: its session's hold preference may have just turned
   * on, which its record's stamp reads (bounce_record_stamp()). */
  bounce_session_mark_dirty(bounce_get_session(cptr));
  return BOUNCE_HOLD_ON_NOTHING;
}

/** See include/bouncer_session.h. */
void bounce_hold_on_fail(struct Client *to, const char *command,
                         enum bounce_hold_on_plan plan, const char *context)
{
  const char *code;
  const char *text;

  if (!to || !MyConnect(to))
    return;
  /* Registration's reject text for the same refusal (U2), without the
   * disconnect -- except where a hold-on refuses more cases than the
   * registration rejects (fix round 2, N6). */
  switch (plan) {
  case BOUNCE_HOLD_REFUSE_KC:
    /* Three cases, one text: the previous Keycloak user's session (the
     * registration's REJECT_KC_CONFLICT, whose own text names that user), a
     * session whose primary is of another identity (FOREIGN), and a client
     * already in a session of another account (N4). */
    code = "SESSION_CONFLICT";
    text = "The session and this connection belong to different identities; "
           "ask an operator";
    break;
  case BOUNCE_HOLD_REFUSE_FULL:
    code = "SESSION_FULL";
    text = "Account already has an active session on this network";
    break;
  case BOUNCE_HOLD_REFUSE_TLS:
    code = "TLS_REQUIRED";
    /* Joining the account's session or making one alike (#308). */
    text = "Bouncer sessions require a TLS connection; reconnect with TLS";
    break;
  case BOUNCE_HOLD_REFUSE_UNREACHABLE:
    /* Not a passing state: no "try again" (fix round 1, item 4), and no
     * promise either: a reconnect registers in no session when a held
     * session was passed over or an alias holds the slot (N6). */
    code = "SESSION_UNREACHABLE";
    text = "The account's session cannot be joined from here";
    break;
  default:
    code = "TRY_AGAIN";
    text = "The account's session is changing; try again";
    break;
  }
  /* PERSISTENCE SET follows the spec on its own subcommand (ruling
   * W3-T12c-2b-f1a): a SET that leaves the effective setting unchanged
   * MUST NOT FAIL; the STATUS it MUST send is its caller's, this WARN says
   * why. */
  if (0 == strcmp(command, "PERSISTENCE"))
    send_warn(to, command, code, context, text);
  else
    send_fail(to, command, code, context, text);
}

/* ---------------------------------------------------------------- */
/* Alias channel auto-sync                                           */
/* ---------------------------------------------------------------- */

/** Set by joinbuf_join() around its add_user_to_channel(): the JOIN it
 * is handling goes to the channel's local members -- a newly filed local
 * device included -- through the joinbuf's own fan-out, and the TOPIC/
 * NAMES replies through bounce_send_alias_join_replies(), so
 * bounce_sync_alias_join() files the devices and sends them nothing of
 * its own.  Its own echo gave a device that JOIN and NAMES twice, the
 * first without the JOIN's msgid (and, for the device whose JOIN it was,
 * outside its labeled batch).  Set as well around the return of the
 * devices a +Z kept out (channel.c): that caller sends each its JOIN
 * under the id and time of the event that returns it. */
static int alias_join_echo_quiet;

/** See include/bouncer_session.h. */
void bounce_alias_join_echo_quiet(int quiet)
{
  alias_join_echo_quiet = quiet;
}

/** Sync alias join: when primary joins a channel, add local aliases.
 * Called from add_user_to_channel() for non-alias members.
 * Iterates the primary's session aliases and adds any local ones
 * to the channel with CHFL_ALIAS.
 */
void bounce_sync_alias_join(struct Channel *chptr, struct Client *who)
{
  struct AccountSessions *as;
  struct BouncerSession *session;
  int i;
  /* M4b: when the account is held, filter aliases by whether their
   * effective profile wants this channel.  Non-held accounts keep
   * the legacy "all aliases mirror primary" behaviour. */
  int account_held = 0;
  {
    char hold[METADATA_VALUE_LEN];
    if (IsAccount(who) && cli_user(who)) {
      if (metadata_account_get(cli_user(who)->account, "draft/persistence/hold", hold) == 0)
        account_held = (hold[0] != '0');
      else
        account_held = feature_bool(FEAT_BOUNCER_DEFAULT_HOLD);
    }
  }

  if (!IsAccount(who) || IsBouncerAlias(who))
    return;

  as = bounce_find_by_account(cli_user(who)->account);
  if (!as)
    return;

  for (session = as->as_sessions; session; session = session->hs_anext) {
    for (i = 0; i < session->hs_alias_count; i++) {
      struct Client *alias = findNUser(session->hs_aliases[i].ba_numeric);
      struct Membership *pmem;
      struct Membership *amem;
      unsigned int aflags = CHFL_ALIAS;
      unsigned short aoplevel = MAXOPLEVEL;

      if (!(alias && IsBouncerAlias(alias)
            && cli_alias_primary(alias) == who
            && !find_member_link(chptr, alias)))
        continue;

      /* A local (&) channel is this server's alone: another server's device
       * is never filed in it (W3 12c-3 fix 2, I-1).  A device of ours keeps
       * its primary's local channels. */
      if (!MyConnect(alias) && IsLocalChannel(chptr->chname))
        continue;

      /* M4b filter: when held, only add aliases whose effective
       * profile wants this channel.  This is what makes per-profile
       * channel-list divergence actually divergent at the membership
       * level — otherwise bounce_sync_alias_join would undo every
       * BX V -#chan immediately.
       *
       * Permissive-default rule (matches M3): an empty effective
       * channel list means "no filter" — the alias mirrors the
       * primary like in the pre-M4b behaviour.  Only filter when
       * the alias's profile has a non-empty effective list AND the
       * channel is not in it. */
      if (account_held) {
        const char *prof = session->hs_aliases[i].ba_active_profile[0]
                             ? session->hs_aliases[i].ba_active_profile
                             : PERSISTENCE_PROFILE_DEFAULT;
        char eff[METADATA_VALUE_LEN];
        if (persistence_profile_channels_effective(cli_user(who)->account,
                                                    prof, eff,
                                                    sizeof(eff)) == 0
            && eff[0]
            && persistence_profile_channels_effective_has(
                 cli_user(who)->account, prof, chptr->chname) != 1)
          continue;
      }

      /* Skip +Z channels for non-TLS aliases.  The socket is told by its
       * own server, which runs this for its alias at the same JOIN: the
       * replica of another server's alias here is skipped silently (a
       * notice routed to it reached the device twice). */
      if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(alias)) {
        if (MyConnect(alias))
          sendcmdto_one(&me, CMD_NOTICE, alias,
            "%C :Not joining %s \xe2\x80\x94 channel requires TLS (+Z) "
            "but your connection is plaintext. Reconnect with TLS to join.",
            alias, chptr->chname);
        continue;
      }

      /* Copy primary's channel mode flags so operator commands and
       * @#channel delivery work for the alias. */
      pmem = find_member_link(chptr, who);
      if (pmem) {
        aflags |= (pmem->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE));
        aoplevel = OpLevel(pmem);
      }
      add_user_to_channel(chptr, alias, aflags, aoplevel);
      amem = find_member_link(chptr, alias);

      /* Inherit primary's join_msgid/join_tv so chathistory dedup
       * treats the alias's join echo as the same logical event as
       * the primary's.  Without this, a late-arriving alias attach
       * gets a fresh msgid and chathistory replay shows two distinct
       * JOIN entries for what is one connection event. */
      if (amem && pmem && pmem->join_msgid[0]) {
        memcpy(amem->join_msgid, pmem->join_msgid, sizeof(amem->join_msgid));
        amem->join_tv = pmem->join_tv;
      }

      /* (BX J retired in Phase 5.  Mid-session alias auto-attach
       * after BX C-with-chanlist relies on the standard P10 join
       * propagation that fires when add_user_to_channel runs through
       * the regular code path; the prior BX J wire was a fallback
       * for burst-race scenarios that no longer apply with the
       * tightened burst gate.) */

      /* Send post-join replies to the freshly-attached alias.  Without
       * this the alias's client sees no NAMES/TOPIC for the channel,
       * which manifests as an "empty room".  This path runs when the
       * primary joins a channel AFTER alias setup completed (e.g.
       * channel B burst arrives after bounce_setup_local_alias's
       * bounce_send_channel_state already iterated an empty channel
       * list on the alias side).
       *
       * Send the JOIN echo with the primary's join_msgid + timestamp
       * (set above) so clients that key off JOIN msgid for chathistory
       * see a stable identity.  That is right here because this runs at
       * the primary's own JOIN.  Not when the caller tells the device
       * itself (alias_join_echo_quiet): joinbuf_join(), whose fan-out
       * and replies do; and the return of the devices a +Z kept out
       * (channel.c), an event of its own long after that JOIN. */
      if (MyConnect(alias) && !alias_join_echo_quiet)
        bounce_alias_join_echo(alias, chptr,
                               (pmem && pmem->join_msgid[0])
                                 ? pmem->join_msgid : NULL,
                               (pmem && pmem->join_tv.tv_sec)
                                 ? (uint64_t)pmem->join_tv.tv_sec * 1000
                                   + (uint64_t)(pmem->join_tv.tv_usec / 1000)
                                 : 0);
    }
  }
}

/** See include/bouncer_session.h. */
void bounce_alias_join_echo(struct Client *alias, struct Channel *chptr,
                            const char *msgid, uint64_t ms)
{
  if (ms) {
    char timebuf[40];
    struct tm tm;
    time_t sec = (time_t)(ms / 1000);

    gmtime_r(&sec, &tm);
    ircd_snprintf(0, timebuf, sizeof(timebuf),
                  "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, (long)(ms % 1000));
    sendcmdto_set_client_time(timebuf);
  }
  if (CapRecipientHas(alias, CAP_EXTJOIN))
    sendcmdto_one_tags_ext(alias, CMD_JOIN, alias, msgid,
                           "%H %s :%s", chptr,
                           IsAccount(alias) ? cli_account(alias) : "*",
                           cli_info(alias));
  else
    sendcmdto_one_tags_ext(alias, CMD_JOIN, alias, msgid, ":%H", chptr);
  sendcmdto_set_client_time(NULL);
  if (chptr->topic[0]) {
    send_reply(alias, RPL_TOPIC, chptr->chname, chptr->topic);
    send_reply(alias, RPL_TOPICWHOTIME, chptr->chname,
               chptr->topic_nick, chptr->topic_time);
  }
  send_markread_on_join(alias, chptr->chname);
  if (!CapRecipientHas(alias, CAP_NOIMPLICITNAMES) &&
      !CapRecipientHas(alias, CAP_NOIMPLICITNAMES_LEGACY))
    do_names(alias, chptr, NAMES_ALL|NAMES_EON);
}

/** Send post-join replies (TOPIC, MARKREAD, NAMES) to all local aliases
 * of the given primary in the channel.  Each alias gets do_names called
 * with its own client so per-connection caps (UHNAMES etc.) are respected.
 * Must be called AFTER the JOIN echo so clients see JOIN before NAMES.
 */
void bounce_send_alias_join_replies(struct Channel *chptr, struct Client *who)
{
  struct Membership *member;

  if (!chptr || !who || !IsAccount(who) || IsBouncerAlias(who))
    return;

  /* Send to the primary itself if local. */
  if (MyConnect(who)) {
    if (chptr->topic[0]) {
      send_reply(who, RPL_TOPIC, chptr->chname, chptr->topic);
      send_reply(who, RPL_TOPICWHOTIME, chptr->chname, chptr->topic_nick,
                 chptr->topic_time);
    }
    send_markread_on_join(who, chptr->chname);
    if (!HasNoImplicitNames(who))
      do_names(who, chptr, NAMES_ALL|NAMES_EON);
  }

  /* Send to each local alias with per-connection caps. */
  for (member = chptr->members; member; member = member->next_member) {
    struct Client *acli = member->user;
    if (!IsMemberAlias(member) || !MyConnect(acli))
      continue;
    if (cli_alias_primary(acli) != who)
      continue;
    if (chptr->topic[0]) {
      send_reply(acli, RPL_TOPIC, chptr->chname, chptr->topic);
      send_reply(acli, RPL_TOPICWHOTIME, chptr->chname, chptr->topic_nick,
                 chptr->topic_time);
    }
    send_markread_on_join(acli, chptr->chname);
    if (!HasNoImplicitNames(acli))
      do_names(acli, chptr, NAMES_ALL|NAMES_EON);
  }

}

/** Sync alias part: when primary leaves a channel, remove local aliases.
 * Called from remove_user_from_channel() for non-alias members.
 * Iterates channel members and removes any aliases of the departing primary.
 */
void bounce_sync_alias_part(struct Channel *chptr, struct Client *who)
{
  struct BouncerSession *sess;
  struct Membership *member, *next;

  if (IsBouncerAlias(who))
    return;

  /* During SQUIT promotion, aliases must stay in channels so the
   * promoted alias inherits channel memberships without a gap. */
  if (IsAccount(who)) {
    sess = bounce_get_session(who);
    if (sess && sess->hs_promoting)
      return;
  }

  for (member = chptr->members; member; member = next) {
    next = member->next_member;
    if (IsMemberAlias(member) && cli_alias_primary(member->user) == who) {
      remove_user_from_channel(member->user, chptr);
    }
  }
}

/** Sync channel mode flags from primary to all aliases in the channel.
 * Called after the primary's CHFL_CHANOP/HALFOP/VOICE status changes
 * (e.g. from mode_process_clients() or CLEARMODE) so that aliases
 * inherit the same operator/voice status for command permissions and
 * @#channel message delivery.
 */
void bounce_sync_alias_chanmodes(struct Channel *chptr, struct Client *primary)
{
  struct Membership *member;
  struct Membership *primary_member;
  unsigned int mode_bits;
  unsigned short oplevel;

  if (!chptr || !primary || !IsAccount(primary) || IsBouncerAlias(primary))
    return;

  primary_member = find_member_link(chptr, primary);
  if (!primary_member)
    return;

  mode_bits = primary_member->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE);
  oplevel = OpLevel(primary_member);

  for (member = chptr->members; member; member = member->next_member) {
    if (!IsMemberAlias(member))
      continue;
    if (cli_alias_primary(member->user) != primary)
      continue;
    /* Replace mode bits, preserve CHFL_ALIAS and other flags */
    member->status = (member->status & ~(CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE))
                   | mode_bits;
    SetOpLevel(member, oplevel);
  }
}

/* ---------------------------------------------------------------- */
/* PM forwarding to aliases                                          */
/* ---------------------------------------------------------------- */

/** Forward a private message or notice to all aliases of the target.
 * When a PM/NOTICE is delivered to a bouncer primary, this function
 * forwards it to all alias connections so every bouncer connection
 * receives the message.
 *
 * The forward is the same event as the delivery to the primary, so every
 * copy carries its msgid and time: a local alias gets them as client tags
 * (with the sender's client-only tags, as the primary did), a remote
 * alias as the S2S tag region its server takes them from.  A remote
 * alias's next hop is always IRCv3-aware (the fork sends BX C only to
 * aware peers, so an alias is known only behind them), so that region
 * goes out whenever P10_MESSAGE_TAGS is on; with it off the line goes
 * bare and the alias's server mints its own msgid.
 *
 * Every server on the message's path runs this for the aliases in its
 * own replica of the session, so a remote alias is sent a copy only by
 * the path server where the alias's direction leaves the path:
 *  - an alias behind \a inbound is served by a server before this one;
 *  - when the target is remote, an alias in the target's direction is
 *    served further along (at the latest by the target's own server).
 * Sending in either case gave the alias the message twice.
 *
 * Every copy is sourced from the sender's session primary, as the
 * primary's own delivery is, except a remote copy whose alias lies in
 * that primary's direction: the alias's server would get it over a link
 * other than the source's own and drop it as a fake direction (with a
 * third fork direction; the server that skips the alias by the rules
 * above counts on this copy), so that copy is sourced from \a from.
 * Its direction is never the alias's (a remote \a from came over
 * \a inbound, whose aliases are skipped above), and an alias \a from is
 * known wherever the alias is (BX C introduces it to every aware server).
 *
 * @param[in] from        The original sender, never rewritten to its
 *                        session primary (this function does that).
 * @param[in] target      Target client (must be the primary, not an alias).
 * @param[in] inbound     Server link the message arrived on, or NULL when
 *                        its sender is local.
 * @param[in] cmd         Long command name (MSG_PRIVATE or MSG_NOTICE).
 * @param[in] tok         Short command token (TOK_PRIVATE or TOK_NOTICE).
 * @param[in] text        Message text.
 * @param[in] msgid       The message's msgid (NULL or empty when msgids
 *                        are off).
 * @param[in] event_ms    The message's one time, in epoch milliseconds.
 * @param[in] client_tags The sender's client-only tags, or NULL.
 */
void bounce_forward_pm_to_aliases(struct Client *from, struct Client *target,
                                  struct Client *inbound,
                                  const char *cmd, const char *tok,
                                  const char *text, const char *msgid,
                                  uint64_t event_ms, const char *client_tags)
{
  struct BouncerSession *sess;
  struct Client *primary;
  int i;

  /* Only forward for bouncer primaries with aliases */
  if (!IsAccount(target) || IsBouncerAlias(target))
    return;

  sess = bounce_get_session(target);
  if (!sess || sess->hs_alias_count <= 0)
    return;

  if (msgid && !*msgid)
    msgid = NULL;

  primary = (IsBouncerAlias(from) && cli_user(from)->alias_primary)
            ? cli_user(from)->alias_primary : from;

  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);
    struct Client *src;

    if (!alias || alias == target || !IsBouncerAlias(alias))
      continue;

    if (MyConnect(alias)) {
      /* The event's own time on the @time tag, and its msgid on the
       * tags of a client-tag delivery; cleared again right after, so it
       * cannot stamp a later send. */
      if (msgid)
        sendcmdto_set_client_event(msgid, event_ms);
      /* The device that sent a message to its own nick, without
       * echo-message: this copy is the delivered message, not the answer
       * to its command -- no label, and ACK answers (labeled-response;
       * see relay_private_message). */
      if (alias == from && !(feature_bool(FEAT_CAP_echo_message)
                             && CapOwnHas(alias, CAP_ECHOMSG)))
        sendcmdto_one_delivery(primary, cmd, tok, alias, client_tags,
                               "%C :%s", alias, text);
      else
        sendcmdto_one_tags_with_client(primary, cmd, tok, alias, msgid,
                                       client_tags, "%C :%s", alias, text);
      sendcmdto_set_client_msgid(NULL);
      continue;
    }

    if (inbound && cli_from(alias) == inbound)
      continue;
    if (!MyConnect(target) && cli_from(alias) == cli_from(target))
      continue;

    src = primary;
    if (src != from && !MyUser(src) && cli_from(src) == cli_from(alias))
      src = from;

    /* Armed per alias: the send consumes the overrides.  With msgids off
     * the inbound line's own tags (if any) are relayed. */
    sendcmdto_set_s2s_cptr(inbound);
    if (msgid)
      sendcmdto_set_s2s_tags(event_ms, msgid);
    sendcmdto_one_tags_with_client(src, cmd, tok, alias, msgid,
                                   client_tags, "%C :%s", alias, text);
  }
}

/* ---------------------------------------------------------------- */
/* PM echo: mirror outgoing PMs to other session members              */
/* ---------------------------------------------------------------- */

/** Echo an outgoing PM/NOTICE to all other members of the sender's session.
 * When any session member (primary or alias) sends a PM, the other members
 * need to see it so the conversation appears complete on all connections.
 *
 * For local members: direct client-format delivery.
 * For remote members: BX E token (see bounce_alias_echo handler).
 *
 * @param[in] sender  Client that sent the PM (primary or alias).
 * @param[in] target  PM recipient (external user).
 * @param[in] cmd     Long command name (e.g. "PRIVMSG").
 * @param[in] tok     Short command token (e.g. "P").
 * @param[in] text    Message text.
 * @param[in] msgid   Message ID for the BX E copies (may be NULL or empty).
 *                    Local members are tagged from the client event the
 *                    caller armed (sendcmdto_set_client_event), as a
 *                    delivered message is (sendcmdto_one_delivery): its
 *                    msgid and time, never a label or a batch they have open.
 * @param[in] event_ms The message's time (epoch ms), the one its msgid
 *                     was minted with; rides the BX E tag region.
 * @param[in] client_tags Sender's client-only tags (+reply, an edit tag), or
 *                        NULL. Local members get them; so do members on
 *                        other servers, in the BX E line's compact tag
 *                        region toward a link that takes S2S tags (#229):
 *                        @A<event_ms><msgid>,C<client_tags>, whole, outside
 *                        the 510-byte body.  A receiver that does not read
 *                        it delivers the copy as before.
 */
void bounce_echo_pm_to_session(struct Client *sender, struct Client *target,
                               const char *cmd, const char *tok,
                               const char *text, const char *msgid,
                               uint64_t event_ms, const char *client_tags)
{
  struct Client *primary;
  struct BouncerSession *sess;
  int i;

  /* Determine session primary */
  if (IsBouncerAlias(sender) && cli_user(sender)
      && cli_user(sender)->alias_primary)
    primary = cli_user(sender)->alias_primary;
  else
    primary = sender;

  if (!IsAccount(primary))
    return;

  sess = bounce_get_session(primary);
  if (!sess || sess->hs_alias_count <= 0)
    return;

  /* Guard: skip echo for self-PMs (target is a session member) */
  if (target == primary)
    return;
  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *a = findNUser(sess->hs_aliases[i].ba_numeric);
    if (a && a == target)
      return;
  }

  /* Normalize empty msgid */
  if (msgid && !*msgid)
    msgid = NULL;

  /* The echo is a message sourced from the user's own nick.  Only a
   * connection that negotiated echo-message can place it (ZNC's
   * znc.in/self-message solves the same problem by opt-in); a client
   * without it files a PRIVMSG to a non-channel target under its
   * SOURCE, i.e. a query window with the user's own nick.  Local
   * members are gated here, remote ones on the receiving server
   * (bounce_alias_echo / deliver_s2s_bxm_batch) and pre-filtered by
   * the replicated BX_CAP_ECHO_MESSAGE where known. */
  /* Echo to primary (if sender is not the primary) */
  if (sender != primary) {
    if (MyConnect(primary)) {
      if (CapActive(primary, CAP_ECHOMSG))
        sendcmdto_one_delivery(primary, cmd, tok, primary, client_tags,
                               "%s :%s", cli_name(target), text);
    } else {
      char nn[6];
      ircd_snprintf(0, nn, sizeof(nn), "%s%s", NumNick(primary));
      sendcmdto_one_region(&me, CMD_BOUNCER_TRANSFER, primary,
          event_ms, msgid, client_tags,
          "E %s %s%s %s %s %s :%s",
          nn, NumNick(primary), tok, cli_name(target),
          msgid ? msgid : "*", text);
    }
  }

  /* Echo to aliases (except the sender) */
  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);
    if (!alias || !IsBouncerAlias(alias) || alias == sender)
      continue;

    if (MyConnect(alias)) {
      if (CapActive(alias, CAP_ECHOMSG))
        sendcmdto_one_delivery(primary, cmd, tok, alias, client_tags,
                               "%s :%s", cli_name(target), text);
    } else {
      if (sess->hs_aliases[i].ba_caps_known
          && !(sess->hs_aliases[i].ba_caps & BX_CAP_ECHO_MESSAGE))
        continue;
      sendcmdto_one_region(&me, CMD_BOUNCER_TRANSFER, alias,
          event_ms, msgid, client_tags,
          "E %s %s%s %s %s %s :%s",
          sess->hs_aliases[i].ba_numeric,
          NumNick(primary), tok, cli_name(target),
          msgid ? msgid : "*", text);
    }
  }
}

/* ---------------------------------------------------------------- */
/* BX U emission: broadcast alias identity updates                    */
/* ---------------------------------------------------------------- */

/** Broadcast BX U identity updates to all aliases of a primary.
 * Called when a user's visible identity changes (sethost, setname,
 * fakehost, etc.) to keep alias Clients in sync.
 *
 * @param[in] primary The primary client whose identity changed.
 * @param[in] field   Field name (host, realname, fakehost, etc.).
 * @param[in] value   New value for the field.
 */
/** See include/bouncer_session.h. */
int bounce_account_deauth_apply(struct Client *acptr)
{
  struct AccountSessions *as;
  struct BouncerSession *sess;
  const char *account;

  assert(0 != acptr);
  assert(0 != cli_user(acptr));
  assert(0 != cli_user(acptr)->account[0]);
  account = cli_user(acptr)->account;

  /* Tell the aliases FIRST, for every session of the account:
   * bounce_emit_alias_update walks a session's roster through
   * bounce_get_session(), so it must run before the sessions are
   * destroyed below and before ClearAccount (it bails on
   * !IsAccount(primary)).  With it after the destroy loop the emit found
   * no session and cleared nothing -- on both callers.  And the loop
   * below takes every session of the account, not only acptr's, so a
   * sibling session's aliases would be left unheard if only acptr's
   * were told. */
  as = bounce_find_by_account(account);
  for (sess = as ? as->as_sessions : NULL; sess; sess = sess->hs_anext) {
    struct Client *primary = sess->hs_client;
    if (primary && IsAccount(primary) && !IsBouncerAlias(primary))
      bounce_emit_alias_update(primary, "account", "");
  }

  /* Destroy every session of the account before clearing it.  Re-lookup
   * each iteration because bounce_destroy() may free the AccountSessions
   * struct when the last session is removed.
   *
   * When acptr is the ghost of a held session, the account going away
   * leaves nothing to revive into: the session's aliases are exited the
   * way a KILL of the ghost would take them.  The ghost itself is the
   * caller's to exit (see the return value) -- the caller is still using
   * it, and only its own server may exit it (exit_client() on a remote
   * client is B-2; the home server gets the same AC U). */
  while ((sess = bounce_find_any_session(account)) != NULL) {
    if (sess->hs_client == acptr && IsBouncerHold(acptr) && MyConnect(acptr)) {
      int i;
      for (i = sess->hs_alias_count - 1; i >= 0; i--) {
        struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);
        /* Only aliases, and never the ghost: the caller exits it, and a
         * roster entry naming it would exit it twice. */
        if (alias && alias != acptr && IsBouncerAlias(alias))
          exit_client(alias, alias, &me, "Account deauthorized");
      }
    }
    sess->hs_client = NULL;
    bounce_destroy(sess);
  }

  /* Clear all persisted metadata for this account from the store and
   * free in-memory metadata entries.  Must happen while the account
   * string is still set so the lookup key is valid. */
  metadata_clear_client(acptr);

  /* Decrement authusers for all channels this user is in.
   * channel_account_adjust skips CHFL_ALIAS memberships, so a deauth
   * addressed at an alias numeric cannot steal counts the alias never
   * added. */
  channel_account_adjust(acptr, -1);

  /* Strict-presence anchor transfer: account -> session, closing the
   * account-anchored open interval (deauth previously left it open
   * forever -- unbounded forward visibility). */
  presence_anchor_transfer(acptr, cli_user(acptr)->account, 0,
                           cli_session_id(acptr), 1);

  ClearAccount(acptr);
  ircd_strncpy(cli_user(acptr)->account, "", ACCOUNTLEN + 1);
  cli_user(acptr)->acc_create = 0;      /* the removed account's, not the next one's */
  cli_user(acptr)->kc_id[0] = '\0';

  /* A local held ghost now has neither account nor session (a sibling's
   * deauth may have taken the session first; the ghost still has to go,
   * or it holds the nick forever with no timer to end it). */
  return (IsBouncerHold(acptr) && MyConnect(acptr)) ? 1 : 0;
}

/** See include/bouncer_session.h. */
void bounce_apply_alias_field(struct Client *alias, enum BounceAliasField id,
                              const char *value)
{
  assert(0 != alias);
  assert(0 != cli_user(alias));
  assert(0 != value);

  switch (id) {
  case BX_ALIAS_FIELD_HOST:
    ircd_strncpy(cli_user(alias)->host, value, HOSTLEN + 1);
    break;
  case BX_ALIAS_FIELD_REALHOST:
    ircd_strncpy(cli_user(alias)->realhost, value, HOSTLEN + 1);
    break;
  case BX_ALIAS_FIELD_REALNAME:
    ircd_strncpy(cli_info(alias), value, REALLEN + 1);
    break;
  case BX_ALIAS_FIELD_FAKEHOST:
    ircd_strncpy(cli_user(alias)->fakehost, value, HOSTLEN + 1);
    break;
  case BX_ALIAS_FIELD_CLOAKHOST:
    ircd_strncpy(cli_user(alias)->cloakhost, value, HOSTLEN + 1);
    break;
  case BX_ALIAS_FIELD_CLOAKIP:
    ircd_strncpy(cli_user(alias)->cloakip, value, HOSTLEN + 1);
    break;
  case BX_ALIAS_FIELD_USERNAME:
    ircd_strncpy(cli_user(alias)->username, value, USERLEN + 1);
    break;

  case BX_ALIAS_FIELD_ACCOUNT: {
    /* Both directions: "" clears, anything else sets.  This case was
     * absent from the local-apply block, so every account set (SASL
     * success, AC R, AC M) and every clear (AC U, webhook deauth) was
     * lost for aliases on the primary's own server.
     *
     * The account's identity travels with its name: the timestamp and the
     * Keycloak id come from the primary, never from the account the alias
     * had before.  Left alone, the next burst announced
     * newaccount:oldts:oldid, which X3 takes for a recreated account and
     * resets.  On a server where this update arrives before the AC that
     * changes the primary, the AC path catches up
     * (bounce_sync_alias_identity). */
    struct Client *primary = cli_user(alias)->alias_primary;

    ircd_strncpy(cli_user(alias)->account, value, ACCOUNTLEN + 1);
    if (value[0] != '\0') {
      SetAccount(alias);
      if (primary && cli_user(primary)
          && 0 == ircd_strcmp(cli_user(primary)->account, value)) {
        cli_user(alias)->acc_create = cli_user(primary)->acc_create;
        ircd_strncpy(cli_user(alias)->kc_id, cli_user(primary)->kc_id,
                     sizeof(cli_user(alias)->kc_id));
      } else {
        cli_user(alias)->acc_create = 0;
        cli_user(alias)->kc_id[0] = '\0';
      }
      Debug((DEBUG_DEBUG, "Alias %s follows account \"%s\" with id \"%s\"",
             cli_name(alias), value, cli_user(alias)->kc_id));
    } else {
      ClearAccount(alias);
      cli_user(alias)->acc_create = 0;
      cli_user(alias)->kc_id[0] = '\0';
      /* The device held the account's metadata (every client of an
       * account does, private keys included) and the account is gone:
       * drop this copy's list, here and on every server this runs on.
       * The deauth clears the primary's list and the stored rows
       * (metadata_clear_client); without this the device kept them,
       * shown on its own LIST and, the public ones, to a channel joiner
       * under the primary's nick (owner, 2026-11-25).  Memory only:
       * a store row is the account's, and its subscriptions are the
       * connection's. */
      metadata_clear_client_memory(alias);
    }
    break;
  }

  case BX_ALIAS_FIELD_CAPS: {
    /* Update the BounceAlias entry's ba_caps for this alias.  Walk
     * the alias's account's sessions, find the matching entry by
     * full YYXXX numeric, set ba_caps + ba_caps_known.  Sender-side
     * BX M dispatch consults this to pick BX M vs BX E. */
    unsigned long caps = strtoul(value, NULL, 16);
    if (IsAccount(alias)) {
      struct AccountSessions *as =
        bounce_find_by_account(cli_user(alias)->account);
      if (as) {
        char full_numeric[6];
        struct BouncerSession *sess;
        int i;
        ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                      cli_yxx(cli_user(alias)->server), cli_yxx(alias));
        for (sess = as->as_sessions; sess; sess = sess->hs_anext) {
          for (i = 0; i < sess->hs_alias_count; i++) {
            if (0 == strcmp(sess->hs_aliases[i].ba_numeric, full_numeric)) {
              sess->hs_aliases[i].ba_caps = (unsigned int)caps;
              sess->hs_aliases[i].ba_caps_known = 1;
              /* Persist updated caps (per redesign B.6 lifecycle hook)
               * so post-restart we know each alias's caps without
               * waiting for peer's BX U on next link. */
              bounce_db_put(sess);
            }
          }
        }
      }
    }
    break;
  }

  case BX_ALIAS_FIELD_UNKNOWN:
  case BX_ALIAS_FIELD_COUNT:
    break;
  }
}

void bounce_emit_alias_update(struct Client *primary, const char *field,
                              const char *value)
{
  struct BouncerSession *sess;
  int i;

  if (!IsAccount(primary) || IsBouncerAlias(primary))
    return;

  sess = bounce_get_session(primary);
  if (!sess || sess->hs_alias_count <= 0)
    return;

  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);
    /* The account field rides AC U's coherence rules: if the network
     * cannot be told the account was cleared (legacy accounts have no
     * AC unregister form), do not tell the aliases either -- a
     * half-applied clear leaves one session's connections disagreeing
     * about their own account. */
    int unsent = (bounce_alias_field_id(field) == BX_ALIAS_FIELD_ACCOUNT
                  && value[0] == '\0'
                  && !feature_bool(FEAT_EXTENDED_ACCOUNTS));

    /* This server's copy of every alias -- its own connections and its
     * replicas of other servers' -- takes the update directly.  The S2S
     * broadcast below skips us for loop-prevention, so without this pass
     * our own aliases stay stale, and a replica would learn the value
     * only from its home server's echo.  A field the wire is not told
     * stays off the replicas too: their home servers keep the old value. */
    if (alias && IsBouncerAlias(alias) && (MyConnect(alias) || !unsent))
      bounce_apply_alias_field(alias, bounce_alias_field_id(field), value);

    if (unsent)
      continue;

    /* The value is the trailing parameter: a realname has spaces, and a
     * receiver reads parv[3] whole (1.8). */
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                          "U %s :%s=%s",
                          sess->hs_aliases[i].ba_numeric, field, value);
  }
}

/** Bring this server's aliases of @a primary (its own connections and the
 * replicas of others) to the primary's account timestamp and Keycloak id
 * when they name its account.  The primary's server sends BX U account=
 * before the AC that changes the primary, so on the other servers the
 * alias took the primary's previous ts/id; the AC path calls this once the
 * primary is updated, and either order ends the same. */
void bounce_sync_alias_identity(struct Client *primary)
{
  struct BouncerSession *sess;
  int i;

  if (!primary || !cli_user(primary) || !IsAccount(primary)
      || IsBouncerAlias(primary))
    return;
  sess = bounce_get_session(primary);
  if (!sess)
    return;
  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);
    if (!alias || !IsBouncerAlias(alias) || !cli_user(alias)
        || cli_user(alias)->alias_primary != primary
        || 0 != ircd_strcmp(cli_user(alias)->account, cli_user(primary)->account))
      continue;
    cli_user(alias)->acc_create = cli_user(primary)->acc_create;
    ircd_strncpy(cli_user(alias)->kc_id, cli_user(primary)->kc_id,
                 sizeof(cli_user(alias)->kc_id));
  }
}

/** Compute the BX_CAP_* bitmask for a client from its active caps. */
static unsigned int
bounce_compute_bx_caps(struct Client *cptr)
{
  unsigned int caps = 0;
  if (CapActive(cptr, CAP_DRAFT_MULTILINE))
    caps |= BX_CAP_DRAFT_MULTILINE;
  if (CapActive(cptr, CAP_BATCH))
    caps |= BX_CAP_BATCH;
  if (CapActive(cptr, CAP_ECHOMSG))
    caps |= BX_CAP_ECHO_MESSAGE;
  return caps;
}

/** Broadcast a BX U caps=<hex> for a local client whose cap state
 * changed.  Called from m_cap.c (cap_req / cap_ack / cap_clear) right
 * after bounce_recompute_session_caps, and also from
 * bounce_alias_create's local-alias setup so newly-created aliases
 * publish their initial caps without waiting for a CAP REQ.
 *
 * The receiver uses the caps to pick BX M vs BX E in
 * emit_bxm_to_remote_member.  Updates the local-server view of its
 * own ba_caps too — keeps everyone (including the originator's
 * aliases on the same server) coherent.
 */
void bounce_emit_alias_caps(struct Client *cptr)
{
  unsigned int caps;
  char full_numeric[6];
  char hex[12];
  struct AccountSessions *as;
  struct BouncerSession *sess;
  int i;

  if (!cptr || !MyConnect(cptr) || !IsUser(cptr))
    return;
  if (!IsAccount(cptr))
    return;

  /* Only emit for clients participating in a bouncer session — primary
   * with hs_aliases, OR a bouncer alias.  Plain non-bouncer users
   * don't need their caps tracked across S2S. */
  as = bounce_find_by_account(cli_user(cptr)->account);
  if (!as || !as->as_sessions)
    return;
  if (!IsBouncerAlias(cptr)) {
    /* Primary — only emit if there are aliases that would care. */
    int has_any = 0;
    for (sess = as->as_sessions; sess; sess = sess->hs_anext) {
      if (sess->hs_alias_count > 0) {
        has_any = 1;
        break;
      }
    }
    if (!has_any)
      return;
  }

  caps = bounce_compute_bx_caps(cptr);
  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(cptr)->server), cli_yxx(cptr));
  ircd_snprintf(0, hex, sizeof(hex), "%x", caps);

  /* Update our own session-replica view first.  The S2S broadcast
   * below skips us via butone, so without this our own server's
   * ba_caps for this alias would stay stale. */
  for (sess = as->as_sessions; sess; sess = sess->hs_anext) {
    for (i = 0; i < sess->hs_alias_count; i++) {
      if (0 == strcmp(sess->hs_aliases[i].ba_numeric, full_numeric)) {
        sess->hs_aliases[i].ba_caps = caps;
        sess->hs_aliases[i].ba_caps_known = 1;
      }
    }
  }

  sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                        "U %s :caps=%s", full_numeric, hex);
}

/** User mode flags that should be synchronized between primary and aliases.
 * These are the user-visible mode flags (o, w, i, g, etc.) plus internal
 * oper tracking flags.  Internal state flags like FLAG_BOUNCER_ALIAS,
 * FLAG_IPCHECK, etc. are NOT synchronized.
 */
static const int umode_sync_flags[] = {
  FLAG_OPER, FLAG_LOCOP, FLAG_INVISIBLE, FLAG_WALLOP,
  FLAG_DEAF, FLAG_CHSERV, FLAG_DEBUG, FLAG_WHOIS_NOTICE,
  FLAG_HIDE_OPER, FLAG_NOIDLE, FLAG_NOCHAN, FLAG_COMMONCHANSONLY,
  FLAG_ACCOUNTONLY, FLAG_BOT, FLAG_PRIVDEAF, FLAG_ADMIN,
  FLAG_XTRAOP, FLAG_NOLINK, FLAG_MULTILINE_EXPAND, FLAG_NOSTORAGE,
  FLAG_OPERED_LOCAL, FLAG_OPERED_REMOTE,
  FLAG_CLOAKIP, FLAG_CLOAKHOST,
  /* Not FLAG_SSL: each connection's TLS is its own.  Synced, a plaintext
   * member's mode change took +z from a TLS alias (alias setup re-asserts
   * it once, the live sync never did). */
  /* FLAG_SERVNOTICE gates ALL server-notice delivery via
   * sendto_opmask_butone's opsarray walk.  Without it, an alias has
   * an inherited snomask but lands in NO bucket, so /OPER + cross-
   * server SNO_NETWORK / SNO_OLDSNO traffic is silently dropped on
   * that connection.  Sync alongside FLAG_WALLOP/FLAG_DEBUG so all
   * three oper-routing flags travel together. */
  FLAG_SERVNOTICE,
  -1
};

int bounce_umode_flag_synced(int flag)
{
  int i;

  for (i = 0; umode_sync_flags[i] >= 0; i++)
    if (umode_sync_flags[i] == flag)
      return 1;
  return 0;
}

/** Copy user mode flags from one client to another.
 * Only copies the flags listed in umode_sync_flags[].
 *
 * On MyConnect destinations, mirror set_user_mode's UserStats.opers /
 * UserStats.inv_clients bookkeeping for FLAG_OPER and FLAG_INVISIBLE
 * transitions (s_user.c:2440+).  Without this, an alias created with
 * +o or +i via the raw SetFlag here is never counted, leaving the
 * later exit_one_client normal-path decrement (s_misc.c:492-499) free
 * to underflow the network-wide counter.
 *
 * @param[in]  from Source client (usually the primary).
 * @param[out] to   Destination client (usually an alias).
 */
static void bounce_copy_umodes(struct Client *from, struct Client *to)
{
  int i;
  int was_deaf = IsDeaf(to) ? 1 : 0;

  for (i = 0; umode_sync_flags[i] >= 0; i++) {
    /* +s is known only where the connection is: P10 never carries it,
     * so a remote Client's flag says nothing (its server sends the mask
     * and the flag by BX K).  Copied from a remote source it would clear
     * +s on every local member at each umode change of the primary. */
    if (umode_sync_flags[i] == FLAG_SERVNOTICE && !MyConnect(from))
      continue;
    if (HasFlag(from, umode_sync_flags[i]))
      SetFlag(to, umode_sync_flags[i]);
    else
      ClrFlag(to, umode_sync_flags[i]);
  }

  /* Reconcile UserStats oper/inv counting to @a to's new mode + alias state.
   * Idempotent and flag-keyed (FLAG_COUNTED_*), so it is correct regardless of
   * MyConnect / registration timing / which path set +o|+i, and self-balances the
   * convert-in-place case (an already-counted client converted to a remote alias
   * becomes ineligible and releases its prior count). */
  userstats_count_sync(to);

  /* +d copied onto (or off) a local connection: channel messages skip a
   * deaf member, so its channels' receive windows may change (W5 Task 9). */
  if (MyConnect(to) && was_deaf != (IsDeaf(to) ? 1 : 0))
    channel_recv_member_changed(to);
}

/** The server notice mask of session member @a cptr as this server knows
 * it: a live local connection's own (0 without +s), a local held ghost's
 * as bounce_hold_client() saved it.  A remote Client's is not known here
 * -- its cli_snomask is its uplink link's Connection field, and P10 never
 * carries +s -- so *known is 0 and its own server is the one to say.
 * @param[in] cptr Session member.
 * @param[in] sess Its session.
 * @param[out] known Set to 1 when the returned mask is meaningful.
 * @return The mask.
 */
static unsigned int bounce_member_snomask(struct Client *cptr,
                                          struct BouncerSession *sess,
                                          int *known)
{
  *known = 0;
  if (!cptr || !MyConnect(cptr) || !IsUser(cptr))
    return 0;
  if (IsBouncerHold(cptr)) {
    if (!sess || !sess->hs_snomask_known)
      return 0;
    *known = 1;
    return sess->hs_snomask;
  }
  *known = 1;
  return HasFlag(cptr, FLAG_SERVNOTICE) ? cli_snomask(cptr) : 0;
}

/** Take a Lamport stamp for a change of @a sess's mask made on this
 * server: the clock, but past the last stamp seen, so a change made after
 * one received is ordered after it whatever the servers' clocks say. */
static void bounce_stamp_snomask(struct BouncerSession *sess)
{
  time_t ts = CurrentTime;

  if (ts <= sess->hs_snomask_ts)
    ts = sess->hs_snomask_ts + 1;
  sess->hs_snomask_ts = ts;
  ircd_strncpy(sess->hs_snomask_origin, cli_yxx(&me),
               sizeof(sess->hs_snomask_origin));
}

/** Is a change of @a sess's mask stamped @a ts by server @a origin later
 * than the last one taken?  The lower server numeric wins a tie, the same
 * answer on every server, so crossing changes converge. */
static int bounce_snomask_later(const struct BouncerSession *sess,
                                time_t ts, const char *origin)
{
  if (ts != sess->hs_snomask_ts)
    return ts > sess->hs_snomask_ts;
  return strcmp(origin, sess->hs_snomask_origin) < 0;
}

/** Tell the BX-aware server of remote session member @a target the
 * session's mask and its stamp (BX K), routed toward it.  The numeric is
 * the full YYXXX: the receiver resolves it with bx_find_user_strict. */
static void bounce_send_member_snomask(struct Client *target,
                                       struct BouncerSession *sess)
{
  struct Client *peer;

  if (!target || MyConnect(target) || !cli_user(target)
      || !cli_user(target)->server)
    return;
  peer = cli_from(target);
  if (!peer || !IsServer(peer) || !IsIRCv3Aware(peer))
    return;
  /* ... and the server that made the change (us, or the one we took it
   * from): the stamp orders two changes by (stamp, origin), and a line that only
   * repeats a stored change (the BX C answer) is ours on the wire.  Judged
   * by our numeric, the server that made the change dropped its own mask
   * coming back for a new device whenever its numeric was the lower one.
   * An older receiver ignores the extra parameter. */
  sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, target, "K %s%s %u %Tu %s",
                cli_yxx(cli_user(target)->server), cli_yxx(target),
                sess->hs_snomask, sess->hs_snomask_ts,
                sess->hs_snomask_origin[0] ? sess->hs_snomask_origin
                                           : cli_yxx(&me));
}

/** Give live local session member @a cptr the session's mask @a mask:
 * +s iff it is non-zero.  With @a tell, the client hears what changed --
 * for a mask that arrived by BX K, which it did not ask for and has no
 * other way to learn (send_umode_signon ran before it arrived).  The
 * session sync among one server's own members stays silent, as it is
 * for every other mode (deferred-items register). */
static void bounce_put_member_snomask(struct Client *cptr, unsigned int mask,
                                      int tell)
{
  int had = HasFlag(cptr, FLAG_SERVNOTICE) ? 1 : 0;
  unsigned int old = cli_snomask(cptr);

  assert(MyConnect(cptr));
  /* As set_user_mode: HIS_SNOTICES_OPER_ONLY keeps a non-oper from
   * taking +s, not from keeping it (a -o leaves it, clamped). */
  if (mask && !had && feature_bool(FEAT_HIS_SNOTICES_OPER_ONLY)
      && !IsAnOper(cptr))
    mask = 0;
  /* set_snomask() clamps a non-oper's mask to SNO_USER. */
  set_snomask(cptr, mask, SNO_SET);
  if (cli_snomask(cptr))
    SetServNotice(cptr);
  else
    ClearServNotice(cptr);

  if (!tell)
    return;
  if (had != (HasFlag(cptr, FLAG_SERVNOTICE) ? 1 : 0))
    sendcmdto_one(cptr, CMD_MODE, cptr, "%s %s", cli_name(cptr),
                  HasFlag(cptr, FLAG_SERVNOTICE) ? "+s" : "-s");
  if (cli_snomask(cptr) && cli_snomask(cptr) != old)
    send_reply(cptr, RPL_SNOMASK, cli_snomask(cptr), cli_snomask(cptr));
}

/** Clamp live local member @a cptr's mask to what it may still hold --
 * after it lost +o by a path that does not carry the mask (a remote
 * primary's -o arrives as a flag; a BS O clear): set_user_mode's -o keeps
 * +s and strips the oper-only bits, and so does this. */
static void bounce_reclamp_snomask(struct Client *cptr)
{
  if (!cptr || !MyConnect(cptr) || IsBouncerHold(cptr))
    return;
  set_snomask(cptr, cli_snomask(cptr), SNO_SET); /* clamps a non-oper's to SNO_USER */
  if (!cli_snomask(cptr))
    ClearServNotice(cptr);
}

/** Take what being an oper gave local connection @a cptr -- privileges,
 * OPER_HANDLER, the opername -- once it is no oper.  The session sync
 * used to copy them onto the other connections at +o and never take them
 * back at -o: they kept running oper commands, and the ones that assert
 * IsAnOper (KILL, CLOSE, CONNECT ...) aborted the server (deferred-items
 * B2, 2026-10-21).  The mode flags and the counters are the caller's
 * (bounce_copy_umodes / userstats_count_sync); this is the rest. */
static void bounce_strip_oper_privs(struct Client *cptr)
{
  if (!cptr || !MyConnect(cptr) || IsAnOper(cptr))
    return;
  client_set_privs(cptr, NULL);   /* clears every privilege */
  clear_privs(cptr);
  if (cli_handler(cptr) == OPER_HANDLER)
    cli_handler(cptr) = CLIENT_HANDLER;
  if (cli_user(cptr) && cli_user(cptr)->opername) {
    MyFree(cli_user(cptr)->opername);
    cli_user(cptr)->opername = NULL;
  }
}

/** Give @a to, a member of a session, the oper privileges of @a from, the
 * member this server's sync treats as the session's state (its copy of the
 * primary, or the member that just opered).
 *
 * The privilege list is kept on EVERY copy of every member, another
 * server's device included, never only on our own sockets: a device that
 * becomes its session's primary (bounce_promote_alias(), BX P) is then
 * already holding the list on every server, and a device that attaches
 * there afterwards copies it.  Kept on local connections only, a promoted
 * device's copy elsewhere had +o and no privileges, nobody sent PRIVS for
 * its numeric (X3 opers only a user it sees as no oper), and every device
 * attaching on that server was an oper that could do nothing (production,
 * 2026-11-23: "517 CHECK :Command disabled", no operator line in WHOIS).
 *
 * The list is a Client field; the oper handler is the Connection's, so it
 * is set only where the socket is (#13).  A member that is no oper holds
 * no privileges (#14).  One that is an oper while @a from is not (a BX C
 * whose modes are ahead of the primary's own mode line) keeps what it has
 * until the sync that follows that line.  The mode flags and the counters
 * are the caller's (bounce_copy_umodes()). */
static void bounce_copy_privs(struct Client *from, struct Client *to)
{
  if (!from || !to || from == to)
    return;
  if (IsAnOper(from) && IsAnOper(to)) {
    memcpy(&cli_privs(to), &cli_privs(from), sizeof(cli_privs(to)));
    if (MyConnect(to))
      cli_handler(to) = OPER_HANDLER;
    return;
  }
  if (IsAnOper(to))
    return;
  if (MyConnect(to))
    bounce_strip_oper_privs(to);
  else
    memset(&cli_privs(to), 0, sizeof(cli_privs(to)));
}

/** Give revived @a ghost its real realname back, spread as SETNAME is
 * (m_setname.c): the BX-aware servers by SETNAME, the legacy ones by SI
 * (stock ms_svsinfo takes it from any server), this server's aliases, and
 * the channel members that asked for setname. */
static void bounce_repair_realname(struct Client *ghost, const char *realname)
{
  log_write(LS_USER, L_INFO, 0, "Bouncer: %s's realname \"%s\" was an old "
            "exit reason; repaired to \"%s\" from the reviving connection",
            cli_name(ghost), cli_info(ghost), realname);
  ircd_strncpy(cli_info(ghost), realname, REALLEN + 1);
  member_ban_cache_clear(ghost);        /* ~r bans match it afresh */
  sendcmdto_serv_butone_v3(ghost, CMD_SETNAME, NULL, ":%s", cli_info(ghost));
  sendcmdto_legacy_serv_butone(&me, CMD_SVSINFO, NULL, "%C :%s", ghost,
                               cli_info(ghost));
  bounce_emit_alias_update(ghost, "realname", cli_info(ghost));
  sendcmdto_common_channels_capab_butone(ghost, CMD_SETNAME, ghost,
                                         CAP_SETNAME, CAP_NONE,
                                         ":%s", cli_info(ghost));
}

/** Look up the global O:line config item by name (CONF_OPERATOR only).
 * Returns NULL if no matching opername is configured locally.  Used by
 * the session-grant restoration path on alias promotion: when the new
 * primary inherits IsOper from the session's hs_oper_grant, we re-apply
 * privs/snomask/handler from the local O:line keyed by the stored
 * opername.  This is a simpler lookup than find_conf_exact() because
 * we trust the grant — no host/password verification is needed; the
 * grant came from an earlier successful /OPER on a session member. */
static struct ConfItem *find_oper_conf_by_name(const char *opername)
{
  struct ConfItem *aconf;
  if (!opername || !*opername)
    return NULL;
  for (aconf = GlobalConfList; aconf; aconf = aconf->next) {
    if ((aconf->status & CONF_OPERATOR) && aconf->name
        && 0 == strcmp(aconf->name, opername))
      return aconf;
  }
  return NULL;
}

/** Re-apply the session's oper grant to @a cptr, which has just become
 * a local primary (via promote or revival).  No-op if the session has
 * no grant, @a cptr isn't local, or no local O:line matches the grant
 * opername (config may have changed since the grant was made — fail
 * open: the new primary stays non-oper, the session retains the grant
 * for any future server that does have a matching O:line). */
static void bounce_apply_oper_grant(struct Client *cptr,
                                     struct BouncerSession *sess)
{
  struct ConfItem *aconf;
  if (!cptr || !sess || !MyConnect(cptr) || !IsUser(cptr))
    return;
  if (!sess->hs_oper_name[0])
    return;
  if (IsOper(cptr))
    return;   /* already opered — sync path will have populated privs */
  aconf = find_oper_conf_by_name(sess->hs_oper_name);
  if (!aconf)
    return;
  /* client_set_privs() early-returns if the client isn't already
   * IsAnOper.  do_oper() works around this by SetOper/ClearOper
   * bracketing the call; mirror that here.  Without the bracket, no
   * privs land on @a cptr, HasPriv(PRIV_PROPAGATE) is false below, the
   * else branch runs SetLocOp, and the resumed session comes back as
   * LocalOp (+O) instead of global oper (+o) — silently demoted on
   * every restart.  mo_oper short-circuits subsequent /OPER attempts
   * to a bare RPL_YOUREOPER (m_oper.c:557), so the user has no way to
   * recover their original grant. */
  SetOper(cptr);
  client_set_privs(cptr, aconf);
  ClearOper(cptr);
  if (HasPriv(cptr, PRIV_PROPAGATE)) {
    SetOper(cptr);
    if (HasPriv(cptr, PRIV_ADMIN))
      SetAdmin(cptr);
    /* Count the grant (flag-keyed source of truth, matched at exit/-o). */
    userstats_count_sync(cptr);
  } else {
    SetLocOp(cptr);
  }
  cli_handler(cptr) = OPER_HANDLER;
  /* Mirror do_oper (m_oper.c:222-229): the oper umode flags and snomask
   * are part of the oper grant, not just FLAG_OPER + privs.  Without
   * them the granted user has no server-notice routing, no wallops
   * delivery, and no debug snomask — they're opered but can't see any
   * of the SNO_NETWORK / SNO_OLDSNO traffic (SQUIT, Net break, KILL
   * notices) that opers normally rely on.  Applies to BS O receivers,
   * ghost revivals, and any other non-/OPER grant entry. */
  SetFlag(cptr, FLAG_WALLOP);
  SetFlag(cptr, FLAG_DEBUG);
  {
    unsigned int mask;

    if (sess->hs_snomask_known) {
      /* The oper's own mask, kept with the session (saved at hold,
       * persisted, carried by BX K): what they had, not the O:line
       * default -- and no +s if they had turned it off (user,
       * 2026-10-21: the mask comes back wherever +o does). */
      mask = sess->hs_snomask & SNO_ALL;
    } else {
      /* None recorded (a pre-v11 record): the O:line's, added to what
       * the client holds, as do_oper does; the session records it, so a
       * BX C answer and a later hold carry it. */
      mask = (ConfSnoMask(aconf) | aconf->snomask) & SNO_ALL;
      if (!mask)
        mask = feature_int(FEAT_SNOMASK_OPERDEFAULT);
      if (!IsBouncerHold(cptr))
        mask |= cli_snomask(cptr);
      sess->hs_snomask = mask;
      sess->hs_snomask_known = 1;
      bounce_stamp_snomask(sess);
    }
    if (mask)
      SetFlag(cptr, FLAG_SERVNOTICE);
    else
      ClrFlag(cptr, FLAG_SERVNOTICE);
    /* A held ghost (restored from the DB) stays out of the opsarray, as
     * every held ghost is: the revive gives it the session's mask. */
    if (!IsBouncerHold(cptr))
      set_snomask(cptr, mask, SNO_SET);
  }
  if (cli_user(cptr)) {
    if (cli_user(cptr)->opername)
      MyFree(cli_user(cptr)->opername);
    DupString(cli_user(cptr)->opername, sess->hs_oper_name);
  }
}

/** Record on @a sess the oper grant another server announced (BS O):
 * @a opername NULL or empty clears it.  @a kc is the Keycloak user the
 * grant's line named, kept with the grant (hs_oper_kc_id); "" for none,
 * and then the grant is taken as made for this record's OWN id, if it
 * has one (a missing id never vetoes) -- never for an id only a member
 * carries, which no line of this session has stated.
 *
 * One grant that names nobody is not recorded: one that is not newer
 * than this record's taking its id (hs_oper_idless_after).  It was made
 * before the session's user was known, and the stored grant of before
 * was dropped then, on every server by itself
 * (bounce_session_id_taken()); recorded again it would come back from a
 * restart as made for the id.  The caller has passed the line on: the
 * other servers decide for their own copies.
 *
 * A grant is the record only: it opers nobody.  A clear also de-opers our
 * own user if it is still an oper (below).  The record is what a restart
 * of the session's holder reads
 * (bounce_db_restore(): the grant comes back where this server's config
 * has the block, user 2026-11-23), and what CHECK shows.  The LIVE state
 * of the session's connections -- +o, the privilege list, the oper
 * handler -- travels by the mode line and the PRIVS lines, on every
 * server and for both ways to become an oper (/OPER and X3):
 * bounce_copy_privs(), bounce_member_privs_changed(), m_mode.c.
 *
 * This used to oper every local member from THIS server's Operator block
 * of the same name, and to clear them at a clear:
 *  - the block here need not be the block the user authenticated to on
 *    its own server (most opers have an O:line on one server), and a
 *    local grant (+O), which no mode line carries, reached this server's
 *    connections by it;
 *  - a clear stripped our own primary before the device's -o arrived, so
 *    that line changed nothing here and the network was never told. */
static void bounce_apply_remote_oper_grant(struct Client *cptr,
                                            struct BouncerSession *sess,
                                            const char *opername,
                                            time_t granted_at,
                                            const char *kc)
{
  int changed;

  if (!sess)
    return;

  if (opername && *opername) {
    if (!granted_at)
      granted_at = CurrentTime;
    if (!(kc && kc[0]) && sess->hs_oper_idless_after
        && granted_at <= sess->hs_oper_idless_after) {
      log_write(LS_USER, L_INFO, 0, "BS O: oper grant %s on session %s of "
                "%s names no Keycloak user and is not newer than the "
                "session's taking id %s: made before its user was known, "
                "not recorded", opername, sess->hs_sessid, sess->hs_account,
                sess->hs_kc_id);
      return;
    }
    changed = 0 != strcmp(sess->hs_oper_name, opername);
    ircd_strncpy(sess->hs_oper_name, opername, sizeof(sess->hs_oper_name));
    sess->hs_oper_granted_at = granted_at;
    ircd_strncpy(sess->hs_oper_kc_id, kc && kc[0] ? kc : sess->hs_kc_id,
                 sizeof(sess->hs_oper_kc_id));
  } else {
    changed = sess->hs_oper_name[0] != '\0';
    sess->hs_oper_name[0] = '\0';
    sess->hs_oper_granted_at = 0;
    sess->hs_oper_kc_id[0] = '\0';
  }
  /* Keyed on the session itself (bounce_mark_dirty gates on
   * BOUNCE_ACTIVE, and this path runs for HOLDING sessions too).  A
   * clear is written at once, durably: a record still carrying a revoked
   * grant would give it back at a restart (bounce_record_stamp()).  A
   * grant waits for the next persist tick -- lost at an unclean exit
   * before it, it fails closed.  Only a change is written: the echo of
   * our own BS O (and a repeat) would otherwise fsync again for nothing
   * (review m3). */
  if (changed) {
    if (sess->hs_oper_name[0])
      bounce_session_mark_dirty(sess);
    else
      bounce_session_persist_now(sess, 1);
  }

  /* A clear is the session's user giving oper up, on a device of another
   * server.  Its mode line (-o, under the device's numeric) follows, from
   * a server that sends one; a server on an older build sends that line
   * under the primary's numeric, which we drop as coming the wrong way --
   * the clear is then all we are told.  So our own user is de-opered here
   * and now, as by a server's -o: the socket and our devices are told,
   * and the network is.  (It used to be stripped in silence: the mode
   * line that followed changed nothing, and nobody else learned.)  The
   * record is already clear, so the -o does not announce a clear again. */
  if (!sess->hs_oper_name[0] && cptr && IsServer(cptr)) {
    struct Client *primary = sess->hs_client;

    if (primary && MyUser(primary) && IsAnOper(primary)) {
      char numeric[8];
      char modes[] = "-oO";
      char *parv[4];

      ircd_snprintf(0, numeric, sizeof(numeric), "%s%s", NumNick(primary));
      parv[0] = cli_name(cptr);
      parv[1] = numeric;
      parv[2] = modes;
      parv[3] = NULL;
      set_user_mode(cptr, cptr, 3, parv,
                    ALLOWMODES_ANY | ALLOWMODES_ALIAS_SYNC);
    }
  }
}

/** The oper privileges of session member @a member changed on this server
 * without a mode change: a PRIVS line named it (m_privs.c).  Give every
 * device of its session the primary's list.
 *
 * The mode mirror copies the list at each mode change of the primary, and
 * a PRIVS line used to change only the client it named.  A burst sends a
 * user's N, with its +o, and its PRIVS line after it; two halves of a
 * session that become one inside that N (the swap, a held ghost's yield)
 * mirror the surviving primary onto the losing side's connections before
 * the list has arrived -- they were left +o with no privileges until the
 * primary's next mode change (bed, 2026-11-23: a hub primary and a leaf
 * device, opered, the leaf split and relinked; the hub connection's CHECK
 * was answered 517).
 *
 * A PRIVS line that names a device of an oper session has already been
 * copied onto its primary by the caller (only while both are opers).
 *
 * Only a copy, never a clear, and only between two opers: an /OPER on a
 * device sends the device's list in several PRIVS lines BEFORE its mode
 * line, each given to the device's copy and then to the primary.  Cleared
 * here between two lines -- neither is an oper yet -- the device's copy
 * lost the earlier lines and the primary ended with the last one only
 * (review, 2026-11-23).  Whoever stops being an oper is cleared by the
 * mode line's own sync (bounce_copy_privs()). */
void bounce_member_privs_changed(struct Client *member)
{
  struct BouncerSession *sess;
  struct Client *primary;
  int i;

  if (!member || !IsUser(member))
    return;
  sess = bounce_get_session(member);
  if (!sess || !(primary = sess->hs_client) || !IsUser(primary)
      || !IsAnOper(primary))
    return;
  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);

    if (alias && IsBouncerAlias(alias) && IsAnOper(alias))
      bounce_copy_privs(primary, alias);
  }
}

/** Sync umode (and oper privileges, handler, snomask) across all
 * members of @a source's bouncer session, treating @a source as the
 * canonical state.  Used by /OPER, /DEOPER, and the general
 * umode-change paths so that flag changes on any one connection of a
 * session propagate to the primary and sibling aliases.
 *
 * The earlier `bounce_sync_alias_umodes` assumed the caller was the
 * primary and short-circuited when the caller was a bouncer alias —
 * which meant /OPER on an alias never reached the primary or sibling
 * aliases.  Now any session member can be the source; the function
 * walks primary + alias_count and propagates from source to all
 * others.
 *
 * Cross-server BX K (snomask) emission is gated on IsIRCv3Aware:
 * legacy peers don't see bouncer aliases at all, and BX is a v3
 * extension; emitting to legacy would be wasted bytes at best and a
 * misrouted command at worst. */
void bounce_sync_session_umodes(struct Client *source,
                                const struct Flags *source_before,
                                struct Client *told)
{
  bounce_sync_session_umodes_butone(source, source_before, told, NULL);
}

void bounce_sync_session_umodes_butone(struct Client *source,
                                       const struct Flags *source_before,
                                       struct Client *told,
                                       struct Client *untold)
{
  struct BouncerSession *sess;
  struct Client *primary;
  /* The other live local members, as they were before the copy: each is
   * told its own change afterwards (deferred-items, Rubin's #124 review:
   * a device already attached when X3 opers the session, or another
   * device runs OPER, was never told). */
  struct { struct Client *c; struct Flags flags; unsigned int mask; }
    before[BOUNCER_MAX_ALIASES + 1];
  int nbefore = 0;
  int i;

  if (!source || !IsUser(source))
    return;

  sess = bounce_get_session(source);
  if (!sess)
    return;

  primary = sess->hs_client;

  for (i = -1; i < sess->hs_alias_count && nbefore < BOUNCER_MAX_ALIASES + 1; i++) {
    struct Client *m = (i < 0) ? primary : findNUser(sess->hs_aliases[i].ba_numeric);
    if (!m || m == source || !IsUser(m) || !MyConnect(m) || IsBouncerHold(m)
        || (i >= 0 && !IsBouncerAlias(m)))
      continue;
    before[nbefore].c = m;
    before[nbefore].flags = cli_flags(m);
    before[nbefore].mask = cli_snomask(m);
    nbefore++;
  }

  /* Apply source's umode flags and privs to one target Client.  Self
   * (source == target) is skipped — bounce_copy_umodes would be wasted
   * work.  The server notice mask is bounce_sync_session_snomask's. */
#define APPLY_TO(target) do {                                              \
  struct Client *_t = (target);                                            \
  if (_t && _t != source && IsUser(_t)) {                                  \
    bounce_copy_umodes(source, _t);                                        \
    bounce_copy_privs(source, _t);                                         \
  }                                                                        \
} while (0)

  /* Primary covers the case where source is an alias.  When source IS
   * the primary, APPLY_TO short-circuits on source==target. */
  APPLY_TO(primary);

  /* Every alias except source. */
  for (i = 0; i < sess->hs_alias_count; i++) {
    struct Client *alias = findNUser(sess->hs_aliases[i].ba_numeric);
    if (alias && IsBouncerAlias(alias))
      APPLY_TO(alias);
  }

#undef APPLY_TO

  bounce_sync_session_snomask(source);

  /* Tell each member what changed for it (its own before/after, so a
   * second application -- BS O then MODE, a clamp then BX K -- tells
   * nothing), except the connection the change was already echoed to.
   * Here, not between a send_umode() and a read of its umodeBuf. */
  for (i = 0; i < nbefore; i++) {
    struct Client *m = before[i].c;
    if (m == told || m == untold || !MyConnect(m) || IsDead(m))
      continue;
    send_umode(m, m, &before[i].flags, ALL_UMODES);
    if (cli_snomask(m) && cli_snomask(m) != before[i].mask)
      send_reply(m, RPL_SNOMASK, cli_snomask(m), cli_snomask(m));
  }
  if (source_before && source != told && source != untold && MyConnect(source)
      && !IsBouncerHold(source) && !IsDead(source))
    send_umode(source, source, (struct Flags *)source_before, ALL_UMODES);
}

/** The server notice mask half of a session sync.
 *
 * A mask is known only where its connection is (bounce_member_snomask).
 * From a local @a source, the mask it holds is the session's: the
 * session keeps it (stamped, marked dirty for a restart), the other local
 * members get it, and the other members' servers get it by BX K -- only
 * when it changed (a new alias learns it from the BX C answer).  From a
 * remote source (a server MODE for a remote primary; set_user_mode acting
 * on one) nothing is known here: its own server sends BX K, and the local
 * members only have theirs clamped to what they still may hold, since a
 * -o of the primary arrives as a flag without the mask.
 * @param[in] source Session member whose state changed.
 */
void bounce_sync_session_snomask(struct Client *source)
{
  struct BouncerSession *sess;
  struct Client *member;
  unsigned int mask;
  int known;
  int changed = 0;
  int i;

  if (!source || !IsUser(source))
    return;
  sess = bounce_get_session(source);
  if (!sess)
    return;

  mask = bounce_member_snomask(source, sess, &known);
  if (known && !IsBouncerHold(source)
      && (!sess->hs_snomask_known || sess->hs_snomask != mask)) {
    sess->hs_snomask = mask;
    sess->hs_snomask_known = 1;
    bounce_stamp_snomask(sess);
    changed = 1;
    bounce_mark_dirty(source);
  }

  for (i = -1; i < sess->hs_alias_count; i++) {
    member = (i < 0) ? sess->hs_client
                     : findNUser(sess->hs_aliases[i].ba_numeric);
    if (!member || member == source || !IsUser(member))
      continue;
    if (i >= 0 && !IsBouncerAlias(member))
      continue;
    if (MyConnect(member)) {
      if (IsBouncerHold(member))
        continue;   /* its mask went with its socket; the session has it */
      if (known)
        bounce_put_member_snomask(member, mask, 0);
      else
        bounce_reclamp_snomask(member);
    } else if (known && changed) {
      bounce_send_member_snomask(member, sess);
    }
  }
}

/** Send the session's server notice mask to its members on other servers
 * AGAIN, under a newer stamp: @a member's /OPER has just been announced.
 *
 * A server gives a member the mask it is sent only as far as that member
 * may hold it then: a non-oper gets none of the oper bits (none at all
 * under HIS_SNOTICES_OPER_ONLY), and that cut-down value is what the
 * server keeps as the session's.  The session sync sends the mask (BX K)
 * as part of the /OPER, and an /OPER on a device is announced to the
 * network only after the sync, under the primary's numeric: a member on
 * another server was sent the mask while it was still no oper there, and
 * nothing sent it again.  It ended an oper without the oper notices.
 *
 * The receiver takes the later stamp and, where its member is an oper by
 * now, gives it the mask and tells it (+s, 008).  Where it is not (a local
 * grant; a server that only passes the device's line on and has not heard
 * the primary's server yet) the result is the first line's again. */
void bounce_session_snomask_again(struct Client *member)
{
  struct BouncerSession *sess;
  struct Client *m;
  int i;

  if (!member || !IsUser(member))
    return;
  sess = bounce_get_session(member);
  if (!sess || !sess->hs_snomask_known)
    return;
  bounce_stamp_snomask(sess);
  bounce_mark_dirty(member);
  for (i = -1; i < sess->hs_alias_count; i++) {
    m = (i < 0) ? sess->hs_client : findNUser(sess->hs_aliases[i].ba_numeric);
    if (!m || !IsUser(m) || MyConnect(m))
      continue;
    if (i >= 0 && !IsBouncerAlias(m))
      continue;
    bounce_send_member_snomask(m, sess);
  }
}

/* ---------------------------------------------------------------- */
/* Cross-server transfer (BT token)                                  */
/* ---------------------------------------------------------------- */

/** Handle BT (Bouncer Transfer) P10 message.
 * Format: BT <old-numeric> <new-numeric> <session-id>
 *
 * BX subcommand dispatch for multi-server bouncer presence.
 *
 * Subcommands:
 *   BX C <primary> <alias> <account> <sessid> [<modes>] :<channels>  -- Create alias
 *   BX X <alias>                                           -- Destroy alias
 *   BX P <old> <new> <sessid> <nick>                       -- Promote/transfer
 *   BX N <primary> <new_nick> <ts>                         -- Nick sync
 *   BX U <alias> <field>=<value>                           -- Identity update
 *   BX W <device> <nick> <ts>                              -- Nick request
 */

/* Forward declarations for BX subcommand handlers */
static int bounce_alias_create(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_destroy(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_promote(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_nicksync(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_update(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_echo(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_multiline_echo(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_snomask(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_alias_visibility(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_nick_request(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
static int bounce_rebind_told(struct Client *cptr, struct Client *sptr, int parc, char *parv[]);
/* BX R / BX F / BX J retired in Phase 5 (cluster-B coordination protocol
 * removed per redesign D.3 — deterministic convergence supersedes it).
 * Receivers drop silently; we no longer emit them. */

/* Pending BX queue helpers — defers BX subcommands targeting an alias
 * whose BX C hasn't been processed yet on this server (burst race).
 * See implementation block below the BX subcommand handlers. */
static void expire_pending_bx(void);
static int  defer_bx_for_alias(const char *alias_numeric,
                                struct Client *cptr, struct Client *sptr,
                                int parc, char *parv[]);
static void drain_pending_bx_for_alias(const char *alias_numeric);

/* BX M state cleanup for a destroyed alias.  Defined alongside
 * s2s_bxm_cleanup_link further down in the BX M section. */
static void s2s_bxm_cleanup_alias(struct Client *alias);

/* Recursion guard for the pending-BX drain.  Set across replay span
 * so BX handlers know not to re-defer or re-broadcast.  Defined here
 * because BX K / BX U handlers — which appear earlier in the file
 * than the pending-BX implementation block — read it. */
static int bx_drain_in_progress = 0;

/* The tag region a deferred BX line kept from its own arrival (#229),
 * armed by drain_pending_bx_for_alias() for that line's replay only: a
 * replay runs while another line (the BX C) is being handled, so the
 * link's stash is that line's.  Read through bx_line_event(). */
static struct {
  int armed;                         /**< the deferred line had a region */
  char msgid[S2S_MSGID_BUFSIZE];     /**< its msgid */
  uint64_t time_ms;                  /**< its time */
  const char *client_tags;           /**< its ,C tags, or NULL */
} bx_replay_region;

/** The event (time, client-only tags) a session echo line delivers:
 * the line's own tag region when it is this line's -- the link's stash
 * while this line is handled, or the copy a deferred line kept for its
 * replay -- and names the line's msgid parameter; otherwise the time the
 * msgid carries and no tags (bounce_bx_event_pick(), #229). */
static void bx_line_event(struct Client *cptr, const char *line_msgid,
                          struct bounce_bx_event *ev)
{
  uint64_t decoded = 0;

  if (line_msgid && strcmp(line_msgid, "*") != 0)
    decoded = msgid_decode_time_ms(line_msgid);
  if (bx_drain_in_progress)
    bounce_bx_event_pick(bx_replay_region.armed, bx_replay_region.msgid,
                         bx_replay_region.time_ms, bx_replay_region.client_tags,
                         line_msgid, decoded, ev);
  else
    bounce_bx_event_pick(sendcmdto_stash_is_current(cptr),
                         cli_s2s_msgid(cptr), cli_s2s_time_ms(cptr),
                         cli_s2s_client_tags(cptr), line_msgid, decoded, ev);
}

int bounce_handle_bt(struct Client *cptr, struct Client *sptr,
                     int parc, char *parv[])
{
  char subcmd;

  if (parc < 2)
    return 0;

  /* Opportunistic TTL sweep of the pending-BX queue.  Cheap (linear scan
   * of a small fixed array) and good enough — we only need expired
   * entries gone before they pile up across a long-quiet period. */
  expire_pending_bx();

  subcmd = parv[1][0];

  switch (subcmd) {
  case 'C':
    return bounce_alias_create(cptr, sptr, parc, parv);
  case 'X':
    return bounce_alias_destroy(cptr, sptr, parc, parv);
  case 'P':
    return bounce_alias_promote(cptr, sptr, parc, parv);
  case 'N':
    return bounce_alias_nicksync(cptr, sptr, parc, parv);
  case 'U':
    return bounce_alias_update(cptr, sptr, parc, parv);
  case 'E':
    return bounce_alias_echo(cptr, sptr, parc, parv);
  case 'M':
    return bounce_alias_multiline_echo(cptr, sptr, parc, parv);
  case 'K':
    return bounce_alias_snomask(cptr, sptr, parc, parv);
  case 'V':
    return bounce_alias_visibility(cptr, sptr, parc, parv);
  case 'W':
    return bounce_nick_request(cptr, sptr, parc, parv);
  case 'B':
    return bounce_rebind_told(cptr, sptr, parc, parv);
  case 'R': /* retired Phase 5 — silent drop */
  case 'J': /* retired Phase 5 — silent drop */
  case 'F': /* retired Phase 5 — silent drop */
    return 0;
  default: {
    char line[BUFSIZE] = "";
    size_t pos = 0;
    int i;

    Debug((DEBUG_INFO, "BX: unknown subcommand '%c' from %C", subcmd, sptr));
    /* Forward unknown subcommands, whole, for future compatibility */
    for (i = 1; i < parc; i++)
      str_appendf(line, sizeof(line), &pos, "%s%s%s", i > 1 ? " " : "",
                  i > 1 && i == parc - 1 ? ":" : "", parv[i]);
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr, "%s", line);
    return 0;
  }
  }
}

/** Resolve a wire numeric to a user ONLY if it is a syntactically
 * valid 5-char P10 user numeric (bounce_bx_numeric_ok()).  findNUser()
 * resolves a 3-character numeric as a one-character server and a
 * two-character client, and reads a character outside the numnick
 * alphabet as 'A' ("AB_AA" is ABAAA), so every BX handler that
 * mutates/converts/exits the resolved Client must gate on the whole
 * numeric first (F-BW2). */
static struct Client *bx_find_user_strict(const char *numeric)
{
  if (!bounce_bx_numeric_ok(numeric))
    return NULL;
  return findNUser(numeric);
}

/* ---------------------------------------------------------------- */
/* BX B: a ghost rebind on another server                            */
/* ---------------------------------------------------------------- */

/** Why a BX B line that is whole changes nothing here; NULL when it is
 * to be applied.
 *
 * What the server that rebound a ghost does not say -- @a stop is set,
 * and the line goes no further: it comes from a server, never a user;
 * the ghost's numeric is that server's own, whether or not we have a
 * client under it (its ghost was its own connection); the numeric the
 * ghost is rebound to (a full YYXXX: the reader takes no other) is one
 * of a server we know behind the link the line came over, never ours
 * (that server told every link but the one its client's N came over)
 * and never the rebinding server's own (the N came to it over a link);
 * and the N's IP decodes, as it did there.  A line that fails one of
 * these is not passed on to a server that knows less and would act on
 * it.
 *
 * One true line fails them all the same: the new client's server left
 * here (a SQUIT from our side of the rebinding server) while the line
 * was on its way.  The client it names is gone here and on every server
 * behind us, so stopping the line loses nothing a pass-on would have
 * kept -- and @a left is set: our copy of the ghost, under the numeric
 * the rebinding server gave up, is nobody's, and the caller ends it
 * (nothing else would, before that server reuses the numeric or leaves).
 *
 * What only our own copy lacks -- the line may be true, and goes on: we
 * have no such client; ours is a device, never a ghost; the new numeric
 * is in use here.
 * @param[out] old        The ghost's copy here.
 * @param[out] new_server The server of the new numeric.
 * @param[out] n          The N, read.
 * @param[out] stop       Set when the line is not to be passed on.
 * @param[out] left       Set when it stops because the new numeric's
 *                        server is not known here. */
static const char *rebind_told_refused(struct Client *cptr,
                                       struct Client *sptr,
                                       const struct bounce_bxb *b,
                                       struct Client **old,
                                       struct Client **new_server,
                                       struct rebind_n *n, int *stop,
                                       int *left)
{
  *old = bx_find_user_strict(b->old_numeric);
  *new_server = FindNServer(b->new_numeric);

  *stop = 1;
  *left = 0;
  if (!IsServer(sptr))
    return "not said by a server";
  if (FindNServer(b->old_numeric) != sptr)
    return "not a client of the server that says so";
  if (!*new_server) {
    *left = 1;
    return "its new server is not known here (a SQUIT of it crossed the "
           "line)";
  }
  if (cli_from(*new_server) != cptr)   /* so never us */
    return "its new server is not behind the link the line came over";
  if (*new_server == sptr)
    return "its new numeric is its own server's";
  if (rebind_n_read(n, b->n_parc, b->n_parv))
    return "its IP does not decode";

  *stop = 0;
  if (!*old || !IsUser(*old) || !cli_user(*old))
    return "no such client here";
  if (IsBouncerAlias(*old))
    return "a device, never a ghost";
  if (findNUser(b->new_numeric))
    return "its new numeric is in use";
  return NULL;
}

/** How many of our own devices follow @a client. */
static int our_devices_of(const struct Client *client)
{
  struct Client *c;
  int n = 0;

  for (c = GlobalClientList; c; c = cli_next(c))
    if (MyConnect(c) && IsUser(c) && cli_user(c) && IsBouncerAlias(c)
        && cli_user(c)->alias_primary == client)
      n++;
  return n;
}

/** The record of ours a rebind told of sets: the one whose primary our
 * copy @a old of the ghost is.  Of the line's session id; else the one
 * @a old is the primary of under another id, which keeps that id (the
 * two servers disagree on the session's id, and whose id it takes is its
 * holder's to say, not this line's).  A record of the line's id that
 * names another primary, or nobody, is not this client's and is left as
 * it is.  Whatever is not the ordinary case is logged, with what it
 * leaves undone.
 * @param[in] old_numeric The ghost's numeric, as the line names it.
 * @param[in] sessid      The line's session id.
 * @return The record, or NULL when no single record here has @a old as
 *         its primary (none, or more than one): only the client changes
 *         then. */
static struct BouncerSession *rebind_told_record(struct Client *old,
                                                 const char *old_numeric,
                                                 const char *sessid)
{
  struct BouncerSession *named, *record;

  named = bounce_find_by_token_sessid(IsAccount(old) ? cli_account(old) : "",
                                      sessid);
  if (named && named->hs_client == old)
    return named;
  if (named) {
    char who[NUMNICKLEN + 3] = "nobody";

    if (named->hs_client && cli_user(named->hs_client))
      ircd_snprintf(0, who, sizeof(who), "%s%s", NumNick(named->hs_client));
    log_write(LS_USER, L_INFO, 0, "BX B: the record of session %s here "
              "names %s as its primary, not %s: left as it is", sessid, who,
              old_numeric);
  }

  record = bounce_session_of_primary(old);
  if (record && record->hs_client != old)
    record = NULL;
  if (record)
    log_write(LS_USER, L_INFO, 0, "BX B: %s is the primary of session %s "
              "here, not of the line's session %s: that record is set and "
              "keeps its id", old_numeric, record->hs_sessid, sessid);
  else
    log_write(LS_USER, L_INFO, 0, "BX B: no single record here has %s as "
              "its primary: only the client changes (%d of our devices "
              "follow it and are not announced again)", old_numeric,
              our_devices_of(old));
  return record;
}

/** Our records let go of @a old, a copy about to leave because the
 * server of the client it became left us: what the departure of a
 * primary's own server does to them (bounce_prepare_squit_promotions()),
 * but for the promotion.
 *
 * A device of ours on a record that names @a old as its primary is not
 * promoted in its place.  A promotion renumbers the old primary where it
 * stands (BX P), and the side the line came from gave that numeric up:
 * it could never be told the new face, and the device would be a user
 * part of the network does not have.  (Left to the copy's exit, the
 * device was promoted after the copy's QUIT had gone out, so the legacy
 * links had lost the user as well.)  It leaves, as a device whose session
 * has no primary does, and before the copy does.
 *
 * The record then goes, a replica nothing of ours holds, and nobody is
 * told: the session did not end -- its primary is on the far side of a
 * split, and its server announces it again on a relink -- and a BS X
 * from here would end the copies of servers that can still reach it.
 *
 * Another server's device on the record is that server's: it hears the
 * copy's exit.
 */
static void rebind_told_copy_lets_go(struct Client *old)
{
  struct AccountSessions *as;
  struct BouncerSession *s, *next;
  int i;

  if (!IsAccount(old))
    return;
  as = bounce_find_by_account(cli_account(old));
  for (s = as ? as->as_sessions : NULL; s; s = next) {
    next = s->hs_anext;
    if (s->hs_client != old)
      continue;
    for (i = s->hs_alias_count - 1; i >= 0; i--) {
      struct Client *device;

      if (i >= s->hs_alias_count)   /* an exit took more than its own entry */
        continue;
      device = findNUser(s->hs_aliases[i].ba_numeric);
      if (device && device != old && MyConnect(device)
          && IsBouncerAlias(device) && !HasFlag(device, FLAG_CLOSING)) {
        log_write(LS_USER, L_INFO, 0, "BX B: device %s%s (%s) of session "
                  "%s leaves with our copy of its primary: no server the "
                  "line came from could be told of a promotion",
                  cli_yxx(&me), cli_yxx(device), cli_name(device),
                  s->hs_sessid);
        exit_client(device, device, &me, "Bouncer session ended");
      }
    }
    log_write(LS_USER, L_INFO, 0, "BX B: our record of session %s of %s "
              "goes with our copy of its primary (dropped here, nobody "
              "told: its primary is on a server that left us)",
              s->hs_sessid, s->hs_account);
    s->hs_client = NULL;
    bounce_destroy(s);
  }
}

/** Handle BX B: a server that held a session's ghost reused it for the
 * client another server introduced in that session (a rebind), and says
 * so, since the N that caused it is relayed to nobody.
 *
 * Wire format (include/bouncer_wire.h):
 *   <server> BX B <old> <sessid> <L|H> :<the N as it arrived>
 *
 * Our copy of the ghost becomes that client in place, as the rebinding
 * server's ghost did: the new server and numeric, and what the N says of
 * it (rebound_identity(), the function that server applied).  Its
 * memberships are untouched and nobody is sent a QUIT or a JOIN.  Always,
 * whatever our records say: the rebinding server gave the old numeric up,
 * and a copy left under it would be nobody's.
 *
 * The record whose primary our copy is (rebind_told_record()) is set as
 * the install of another server's primary sets it: L, live and held
 * nowhere; H, held, by the new server now (no BS C of that server says
 * so here: the rebinding server passes none on).  Either way under the
 * new server and numeric, and no hold timer here.  No such record: only
 * the client changes, and our devices that follow it are not announced
 * again (they have no record to be announced in).
 *
 * Our legacy links, which got no N either, are told to renumber the face
 * in place (BX P) while our copy still carries the numeric they know.
 * The line goes on to our other fork links as it came, under the server
 * that sent it; then our own devices of the session, announced under the
 * old numeric, are announced again under the new one.
 *
 * Nothing is decided here: only the server that held the ghost says it
 * was rebound, and the Keycloak check is that server's.
 *
 * One line ends our copy instead of renumbering it: the new client's
 * server is not known here.  It left (a SQUIT from our side of the
 * rebinding server) while the line was on its way, and the client the
 * ghost became left with it; the rebinding server gave the old numeric
 * up and hears of that SQUIT from us, so nothing it sends will ever end
 * our copy.  A user under the old numeric (never a device: a device is
 * no ghost) leaves as a user of a split server does: a plain exit, never
 * a KILL -- a KILL of a session's member ends the session everywhere --
 * and in the name of the server that said so, so that its QUIT does not
 * go back over the line's link (that server may have reused the
 * numeric).  Our other links hear the QUIT, as one event (one msgid and
 * time, minted for it: the line carries none), and our users see it.
 * Our records let go of the copy first (rebind_told_copy_lets_go()), so
 * that its exit promotes nobody and ends no session.  The line itself
 * goes no further.
 */
static int bounce_rebind_told(struct Client *cptr, struct Client *sptr,
                              int parc, char *parv[])
{
  struct bounce_bxb b;
  struct rebind_n n;
  struct bounce_counts was;
  struct Client *old, *new_server, *was_server;
  struct BouncerSession *record = NULL;
  const char *why;
  int stop, left;

  if (!bounce_bxb_read(&b, parc, parv)) {
    /* The bare letter a server without this handler passes on, or a line
     * cut short: it names nothing to change or to pass on. */
    Debug((DEBUG_INFO, "BX B: a line from %C that is not whole: dropped",
           sptr));
    return 0;
  }

  why = rebind_told_refused(cptr, sptr, &b, &old, &new_server, &n, &stop,
                            &left);
  if (why && stop && left && old && IsUser(old) && cli_user(old)
      && !IsBouncerAlias(old) && !MyConnect(old)) {
    /* Its new client's server left here meanwhile: the copy is nobody's. */
    log_write(LS_USER, L_WARNING, 0, "BX B: %s, over the link to %s, says %s "
              "became %s (session %s): %s; our copy of %s leaves as a split "
              "server's user does, and the line goes no further",
              cli_name(sptr), cli_name(cptr), b.old_numeric, b.new_numeric,
              b.sessid, why, b.old_numeric);
    rebind_told_copy_lets_go(old);
    /* One QUIT, one event: the line carries no msgid, so one is minted
     * into its link's stash -- what the QUIT toward each of our links
     * reads while this line is handled -- and armed for our users and
     * the history rows, as a relayed QUIT's is (ms_quit()). */
    if (feature_bool(FEAT_P10_MESSAGE_TAGS) && !cli_s2s_msgid(cptr)[0])
      s2s_mint_link_event(cptr);
    exit_arm_s2s_event(cli_s2s_msgid(cptr), cli_s2s_time_ms(cptr));
    exit_client(cptr, old, sptr, "*.net *.split");
    exit_arm_s2s_event(NULL, 0);
    return 0;
  }
  if (why && stop) {
    /* Not what the server that rebound it says: not passed on. */
    log_write(LS_USER, L_WARNING, 0, "BX B: %s, over the link to %s, says %s "
              "became %s (session %s): %s; nothing changed here and the line "
              "goes no further", cli_name(sptr), cli_name(cptr),
              b.old_numeric, b.new_numeric, b.sessid, why);
    return 0;
  }
  if (why) {
    log_write(LS_USER, L_INFO, 0, "BX B: %s says %s became %s (session %s): "
              "%s; nothing changed here", cli_name(sptr), b.old_numeric,
              b.new_numeric, b.sessid, why);
  } else {
    record = rebind_told_record(old, b.old_numeric, b.sessid);

    /* Our legacy links renumber the face, while our copy still carries
     * the numeric they know (the helper builds it from the client). */
    bounce_legacy_face_change(old, record, NULL, b.new_numeric, NULL);

    /* The copy becomes the new server's client, in that server's count. */
    count_held(old, &was);
    was_server = cli_user(old)->server;
    RemoveYXXClient(was_server, cli_yxx(old));
    cli_user(old)->server = new_server;
    cli_connect(old) = cli_connect(new_server);
    bounce_count_converted(old, &was, was_server, "rebind told");

    rebound_identity(old, &n);
    SetRemoteNumNick(old, b.new_numeric);

    if (record) {
      if (t_active(&record->hs_hold_timer))
        timer_del(&record->hs_hold_timer);
      handoff_set(record, NULL);   /* every install drops the hand-off */
      ircd_strncpy(record->hs_origin, cli_yxx(new_server),
                   sizeof(record->hs_origin));
      ircd_strncpy(record->hs_ghost_numeric, cli_yxx(old),
                   sizeof(record->hs_ghost_numeric));
      if (b.held) {
        /* Held there now, as that server's BS C "holding" would have
         * said over this link. */
        record->hs_state = BOUNCE_HOLDING;
        bounce_peer_holding_note(record, new_server, cptr);
      } else {
        record->hs_state = BOUNCE_ACTIVE;
        record->hs_disconnect_time = 0;
        /* A merge is never activity: our copy's clock stays, never past
         * our own. */
        record->hs_last_active =
          (time_t)bounce_la_clamp((long)record->hs_last_active,
                                  (long)CurrentTime);
        bounce_peer_holding_clear(record, was_server);
        bounce_peer_holding_clear(record, new_server);
      }
      /* The same face, showing the away it showed. */
      face_keeps_shown_away(record, old, old);
    }

    log_write(LS_USER, L_INFO, 0, "BX B: %s on %s became %s on %s, %s there "
              "(session %s)", b.old_numeric, cli_name(sptr), b.new_numeric,
              cli_name(new_server), b.held ? "held" : "live", b.sessid);
  }

  /* On to our other fork links as it came, whole. */
  sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr, "B %s %s %c :%s",
                           b.old_numeric, b.sessid, b.held ? 'H' : 'L',
                           b.n_text);

  /* Our own devices that follow the renumbered client were announced
   * under its old numeric, which its own server never had: again, under
   * the new one, behind the line. */
  if (!why && record)
    rebind_tell_our_devices(record, old);

  return 0;
}

/* ---------------------------------------------------------------- */
/* BX P: Promote/transfer — dual-mode handler                       */
/* ---------------------------------------------------------------- */

/** Handle BX P (Promote/Transfer).
 *
 * Dual-mode:
 *   - If new_client is a bouncer alias (CHFL_ALIAS in channels):
 *     Clear CHFL_ALIAS, apply mode flags from old's memberships.
 *   - If new_client has no channel memberships (legacy/sequential swap):
 *     Transfer memberships from old to new, rename new to nick.
 *
 * Wire format: <server> BX P <old_numeric> <new_numeric> <sessid> <nick>
 */
static int bounce_alias_promote(struct Client *cptr, struct Client *sptr,
                                int parc, char *parv[])
{
  struct Client *old_client;
  struct Client *new_client;
  int face_ours = 0;   /* the line names our record's own primary as new */
  int ambiguous;
  struct BouncerSession *crossed = NULL;  /* whose note this line settles */
  const char *old_numeric;
  const char *new_numeric;
  const char *sessid;
  const char *nick;
  struct Membership *member;
  struct Membership *next_member;
  time_t device_la = 0;    /* the promoted device's own last activity */
  time_t restate_la = 0;   /* our new primary's clock, said behind the line */
  char restate_numeric[6] = "";
  char ask_old[6] = "";  /* the old primary's own numeric, for an ask */
  int stretch_opened = 0;  /* our connection became the primary */

  if (parc < 6)
    return protocol_violation(sptr, "BX P requires 4 parameters");

  old_numeric = parv[2];
  new_numeric = parv[3];
  sessid = parv[4];
  nick = parv[5];

  old_client = bx_find_user_strict(old_numeric);
  new_client = bx_find_user_strict(new_numeric);

  if (!old_client || !new_client) {
    struct BouncerSession *os = NULL;
    struct BouncerSession *cs = NULL;

    Debug((DEBUG_INFO, "BX P: client not found - old=%s new=%s",
           old_numeric, new_numeric));
    /* The old face is a user the line's direction introduced, the primary
     * of a record of ours: of the line's id, else the one it is primary
     * of. */
    if (old_client && IsUser(old_client) && cli_user(old_client)
        && !IsBouncerAlias(old_client) && !MyConnect(old_client)
        && cli_from(old_client) == cptr) {
      os = bounce_find_by_token_sessid(IsAccount(old_client)
                                         ? cli_account(old_client) : "", sessid);
      if (!os || os->hs_client != old_client)
        os = bounce_session_of_primary(old_client);
      if (os && os->hs_client != old_client)
        os = NULL;
    }
    if (!old_client)
      cs = crossed_record_for(old_numeric);
    /* The device's server's side of a promote that crossed its device's
     * exit (user, 2026-10-27: clean up and accept the loss). */
    switch (bounce_bxp_unknown_action(old_client != NULL, new_client != NULL,
                                      os != NULL,
                                      bounce_bx_numeric_ok(new_numeric),
                                      cs != NULL)) {
    case BOUNCE_BXP_HOLD_OLD:
      /* The new face already left here: its own exit (BX X) crossed this
       * promote.  The old face, which the sender let go silently, stays
       * until the session's holder decides: another device takes over (a
       * BX P from the face noted here), or the session ends (BS X, which
       * takes it with it).  Our legacy links renumber it to the new face
       * (the line is passed on to them below): the note follows that
       * face. */
      log_write(LS_USER, L_INFO, 0, "BX P: %s names %s as the new face of "
                "%s (%s, session %s), which already left here: %s stays "
                "until the session's holder decides", cli_name(sptr),
                new_numeric, old_numeric, nick, sessid, old_numeric);
      crossed_note(os, new_numeric, old_numeric);
      /* Another server's promote supersedes any of ours: a hand-off we
       * noted (and an end noted with it) no longer names the session's
       * last move (W3 12c-4 fix 1). */
      handoff_set(os, NULL);
      break;
    case BOUNCE_BXP_RENUMBER_CROSSED:
      /* The new face left too: our legacy links renumber again. */
      log_write(LS_USER, L_INFO, 0, "BX P: %s names %s as the new face of "
                "%s, the face our legacy links hold for %s's session %s; "
                "it already left here too: the kept primary waits on",
                cli_name(sptr), new_numeric, old_numeric, cs->hs_account,
                cs->hs_sessid);
      ircd_strncpy(cs->hs_crossed_face, new_numeric,
                   sizeof(cs->hs_crossed_face));
      break;
    case BOUNCE_BXP_FOLLOW_CROSSED:
      if (crossed_state(cs) != BOUNCE_NOTE_KEPT) {
        /* Another client holds the slot now: the note is stale, and the
         * face our legacy links hold for the kept primary has nothing
         * behind it.  Retracted, then dropped. */
        bounce_retract_crossed_face(cs, "Bouncer session ended");
        break;
      }
      if (IsAccount(cs->hs_client) && cs->hs_client != new_client) {
        /* The holder decided: the device this line names takes over from
         * the primary kept here, through the path every BX P takes (with
         * its record guards); the line goes on as it came, and our legacy
         * links renumber the face they hold. */
        log_write(LS_USER, L_INFO, 0, "BX P: %s names %s, the face our "
                  "legacy links hold for %s's session %s, as the old face: "
                  "%s%s (%s), kept here since the crossed promote, hands the "
                  "session to %s", cli_name(sptr), old_numeric,
                  cs->hs_account, cs->hs_sessid,
                  cli_yxx(cli_user(cs->hs_client)->server),
                  cli_yxx(cs->hs_client), cli_name(cs->hs_client),
                  new_numeric);
        old_client = cs->hs_client;
        crossed = cs;
      }
      break;
    case BOUNCE_BXP_FORWARD:
      /* Never passed on with a numeric that is not a full YYXXX: a stock
       * server reads a shorter one as a server and a client, and a
       * character outside the numnick alphabet as 'A', and may renumber
       * an unrelated user (an older fork peer's oper RESUME sent
       * three-character ones).  Dropped here (W3 final fix wave, lens-1
       * M2; receiver-only). */
      if (!bounce_bxp_forwardable(old_numeric, new_numeric)) {
        log_write(LS_USER, L_INFO, 0, "BX P: %s names %s as the new face of "
                  "%s (%s, session %s): not well-formed five-character "
                  "numerics; dropped, not forwarded", cli_name(sptr),
                  new_numeric, old_numeric, nick, sessid);
        return 0;
      }
      if (!new_client)
        log_write(LS_USER, L_INFO, 0, "BX P: %s names %s as the new face of "
                  "%s (%s, session %s), which is not known here; the old "
                  "face is %s: forwarded only", cli_name(sptr), new_numeric,
                  old_numeric, nick, sessid,
                  old_client ? "kept" : "not known either");
      break;
    }
    if (!old_client || !new_client) {
      /* Forward anyway for other servers */
      sendcmdto_serv_butone(sptr, CMD_BOUNCER_TRANSFER, cptr,
                            "P %s %s %s %s", old_numeric, new_numeric, sessid, nick);
      return 0;
    }
  }

  /* The one key of an ask for the old primary, as the marks read it
   * (untold_marks_kept()): its own numeric, never the line's, which names
   * a crossed face when the primary kept here hands over. */
  relay_full(old_client, ask_old);

  /* SQUIT path: when old_primary was NULL, originating server sends
   * winner_numeric for both params.  If this server already promoted
   * independently, old_client == new_client — nothing to do. */
  if (old_client == new_client) {
    sendcmdto_serv_butone(sptr, CMD_BOUNCER_TRANSFER, cptr,
                          "P %s %s %s %s", old_numeric, new_numeric, sessid, nick);
    return 0;
  }

  /* Both are of one account, and an old one of ours belongs to a
   * session here (its id is not asked: two servers can know a session by
   * two).  Any other user would exit below with no QUIT, so the line stops
   * here. */
  if (!IsAccount(old_client) || !IsAccount(new_client)
      || ircd_strcmp(cli_account(old_client), cli_account(new_client))
      || (MyConnect(old_client) && !session_of_primary(old_client, &ambiguous)
          && !ambiguous)) {
    log_write(LS_USER, L_INFO, 0, "BX P: %s names %s (%s) as the new face of "
              "%s (%s), not a face of the same session: dropped",
              cli_name(sptr), new_numeric, cli_name(new_client), old_numeric,
              cli_name(old_client));
    return 0;
  }
  if (crossed)
    crossed_note_clear(crossed);

  /* Every alias that followed the old client follows the new one, filed
   * on a record's roster or not (the record's own loop below re-points one
   * roster; an alias of the old client can be filed in none, or in
   * another), before the old client leaves a channel -- which parts its
   * aliases from it (the swap below, or the exit) -- and exits, which
   * would leave them with no primary. */
  bounce_repoint_aliases(old_client, new_client, NULL, BOUNCE_REPOINT_ONLY);

  if (IsBouncerAlias(new_client)) {
    /* Alias path: new_client is already in channels with CHFL_ALIAS.
     * Copy mode flags from old's memberships, clear CHFL_ALIAS. */
    for (member = cli_user(old_client)->channel; member; member = next_member) {
      next_member = member->next_channel;
      struct Membership *alias_member = find_member_link(member->channel, new_client);
      if (alias_member && IsMemberAlias(alias_member)) {
        /* Transfer modes from old to alias, clear CHFL_ALIAS; a swap's
         * marks only where they still name the link not told
         * (untold_marks_kept()). */
        unsigned int modes = (member->status
                              & ~(CHFL_HOLDING | CHFL_ALIAS | CHFL_UNTOLD_MARKS))
                             | untold_marks_kept(old_client, new_client,
                                                 member->status);
        alias_member->status = modes;
        /* Adjust counters: alias becomes real member */
        member->channel->aliases--;
        member->channel->users++;
        if (!IsSSL(new_client) && !IsChannelService(new_client))
          member->channel->nonsslusers++;
        if (IsAccount(new_client))
          channel_authusers_add(member->channel, 1);   /* window: R43 */
        ++(cli_user(new_client))->joined;
      }
    }
    {
      struct bounce_counts was;

      count_held(new_client, &was);
      ClearBouncerAlias(new_client);
      /* A primary now, announced: the alias of ours a peer promotes is our
       * live user (announced again); an alias another server introduced by
       * BX C is that server's user (it gets the counts that server's N
       * would have given it).  old_client's exit below releases its own. */
      bounce_count_converted(new_client, &was, cli_user(new_client)->server,
                             "BX P");
    }
    alias_set_primary(new_client, NULL);   /* a primary now */
    /* C1: Add promoted alias to nick hash (aliases aren't in nick hash) */
    hAddClient(new_client);
    /* Reconcile opers/inv counting: ClearBouncerAlias made new_client an eligible
     * primary.  Flag-keyed + idempotent — a remote alias (was uncounted) is bumped
     * now (without this it exits +o uncounted -> opers underflow assert), the
     * alias's home leaf (already counted) is a no-op.  old_client is exited below
     * (count released by userstats_count_clear in exit_one_client). */
    userstats_count_sync(new_client);
  } else {
    /* Swap path: new_client has no channel memberships.
     * Transfer memberships from old to new (legacy/sequential).  A
     * channel the new client is in already keeps its one membership: it
     * can be a member when the line names a client of ours (our held
     * ghost, which the record then keeps) or one already in its own
     * channels. */
    for (member = cli_user(old_client)->channel; member; member = next_member) {
      next_member = member->next_channel;
      /* A swap's marks only where they still name the link not told
       * (untold_marks_kept()). */
      unsigned int modes = (member->status & ~(CHFL_HOLDING | CHFL_UNTOLD_MARKS))
                           | untold_marks_kept(old_client, new_client,
                                               member->status);
      if (!find_member_link(member->channel, new_client))
        add_user_to_channel(member->channel, new_client, modes, OpLevel(member));
      remove_user_from_channel(old_client, member->channel);
    }
    /* Nick should already match — don't propagate a desync from the wire. */
    if (ircd_strcmp(cli_name(new_client), nick)) {
      Debug((DEBUG_ERROR, "BX P: nick mismatch (swap) — local '%s' vs wire '%s', keeping local",
             cli_name(new_client), nick));
    }
  }

  /* C2: Update session via string-based lookup (reliable even when
   * hs_client is NULL, e.g. during SQUIT).  When the id misses -- a merge
   * left our record of the session under another id than the promoting
   * server's -- the record whose primary is the old client and which lists
   * the new one as its alias is that session too (bouncer_wire.h,
   * bounce_promote_session). */
  {
    struct BouncerSession *exact = bounce_find_by_token_sessid(
        cli_account(old_client), sessid);
    struct BouncerSession *by_old = NULL;
    struct BouncerSession *bsess = NULL;
    int on_roster = 0;

    ambiguous = 0;
    if (!exact) {
      by_old = session_of_primary(old_client, &ambiguous);
      if (by_old && by_old->hs_client != old_client)
        by_old = NULL;    /* a roster match: not the old primary's session */
      on_roster = by_old && session_roster_has(by_old, new_client);
    }
    switch (bounce_promote_session(exact != NULL, by_old != NULL || ambiguous,
                                   ambiguous, on_roster)) {
    case BOUNCE_PROMOTE_EXACT:
      bsess = exact;
      break;
    case BOUNCE_PROMOTE_PRIMARY:
      bsess = by_old;
      log_write(LS_USER, L_INFO, 0,
                "BX P: session %s not here; promoting %s to primary of our "
                "record %s of %s, whose primary was %s",
                sessid, new_numeric, by_old->hs_sessid, by_old->hs_account,
                old_numeric);
      break;
    case BOUNCE_PROMOTE_NONE:
      break;
    }
    /* The promoted client is a primary now, never an alias as well, in the
     * record the BX P names or in any other of its account (a record kept
     * apart, or none found for the id): every roster entry naming it goes
     * (a session ending exits each roster entry it finds, and would exit a
     * primary twice).  Before the record is decided: a yield below exits a
     * client, and nothing after it reads the roster for this one. */
    /* A merge decision pending on a link goes first, with the membership
     * before this promote (fix round 5): the install recomputes nothing. */
    away_merge_promote(bsess);
    /* The promoted device's own clock, before its roster entries go: what
     * we kept for it (its BX C's start, raised by its server's la=), and
     * its own idle clock when it is our connection (newer than what the
     * promoter knows, by up to a quiet period). */
    device_la = session_roster_clock(new_client);
    if (MyConnect(new_client) && cli_user(new_client)
        && cli_user(new_client)->last > device_la)
      device_la = cli_user(new_client)->last;
    session_roster_drop_account(new_client, bsess);
    /* A record whose primary slot holds our own client is ours to decide,
     * as at BS A and BS D (bounce_bxp_session_action): a BX P naming that
     * client as the old one renumbers it, one naming it as the new one
     * changes nothing (the record holds it already), and any other names
     * another server's copy of the session -- our live primary stays, and
     * our held ghost yields to the sender's live copy. */
    if (bsess) {
      struct Client *slot = bsess->hs_client;
      int slot_ours = slot && MyConnect(slot) && IsUser(slot)
                      && !IsBouncerAlias(slot);
      int kc_conflict = cli_user(new_client)
                        && bounce_rebind_kc_conflict(bounce_session_kc_id(bsess),
                                                     cli_user(new_client)->kc_id);
      switch (bounce_bxp_session_action(slot_ours, slot_ours && IsBouncerHold(slot),
                                        slot == old_client, slot == new_client,
                                        bsess->hs_state == BOUNCE_HOLDING
                                          && session_has_local_holder(bsess),
                                        kc_conflict)) {
      case BOUNCE_BXP_APPLY:
        break;
      case BOUNCE_BXP_KEEP:
        face_ours = slot == new_client;
        if (slot == new_client)
          log_write(LS_USER, L_INFO, 0,
                    "BX P: %s names our %s %s as the new face of %s's session "
                    "%s: our record holds it already", cli_name(sptr),
                    IsBouncerHold(slot) ? "held ghost" : "live primary",
                    cli_name(slot), bsess->hs_account, bsess->hs_sessid);
        else {
          log_write(LS_USER, L_INFO, 0,
                    "BX P: %s promotes %s in %s's session %s; our %s %s holds "
                    "its primary slot: not changed", cli_name(sptr),
                    cli_name(new_client), bsess->hs_account, bsess->hs_sessid,
                    IsBouncerHold(slot) ? "held ghost" : "live primary",
                    cli_name(slot));
          /* The promoted client left our record's roster above, and is
           * no member of it now. */
          bounce_recompute_session_away(bsess);
        }
        bsess = NULL;
        break;
      case BOUNCE_BXP_YIELD:
        bounce_held_copy_yields(bsess, new_client, cptr, sptr, "BX P");
        bsess = NULL;
        break;
      }
    }
    /* Through the checked install: never a primary of another account or
     * Keycloak user (a session kept apart after a split can share this
     * sessid). */
    if (bsess && bounce_hs_client_assign_checked(bsess, new_client, "BX P")) {
      /* Point session to new primary.
       * Transition to ACTIVE — the promoted alias is a live connection.
       * Without this, the session stays HOLDING on remote replicas and
       * exit_one_client destroys it instead of re-holding on disconnect. */
      bsess->hs_state = BOUNCE_ACTIVE;
      /* A device's server that has not read this line yet still names
       * the old primary in its BX C (bxc_renumbered_primary()). */
      ircd_strncpy(bsess->hs_renumbered_from, old_numeric,
                   sizeof(bsess->hs_renumbered_from));
      /* A promotion is never activity: the later of our copy of the
       * session's clock and the promoted device's.  On the new holder
       * (our connection) the promoter's rule, a face's clock never 0;
       * anywhere else only a merge, never "now" -- the promoter's la=
       * behind this line supplies its figure (bounce_install_last_active). */
      bsess->hs_last_active =
        (time_t)bounce_install_last_active(MyConnect(new_client),
                                           (long)bsess->hs_last_active,
                                           (long)device_la,
                                           (long)CurrentTime);
      /* Our connection is the primary now: say its time once, so every
       * server ends on the same maximum (the device's own clock can be
       * newer than the promoter's copy of it, and as a primary its
       * activity may never be sent again). */
      if (MyConnect(new_client)) {
        restate_la = bsess->hs_last_active;
        bsess->hs_last_active_emitted = restate_la;
        ircd_snprintf(0, restate_numeric, sizeof(restate_numeric), "%s%s",
                      cli_yxx(cli_user(new_client)->server),
                      cli_yxx(new_client));
      }
      bsess->hs_disconnect_time = 0;
      /* The promoted connection is ours: its attached stretch starts now
       * and accrues when this server holds the session. */
      bsess->hs_attach_time = MyConnect(new_client) ? CurrentTime : 0;
      stretch_opened = MyConnect(new_client) ? 1 : 0;
      /* The session is held where its new primary is (BS T says the same,
       * but only to a record of the id it names), under the numeric it has
       * there: the pair a member's end resolves the primary from, should
       * the slot be emptied (bounce_resolve_hs_client_from_ghost(),
       * member_end_resolve()).  Its server's copy is live. */
      ircd_strncpy(bsess->hs_origin, cli_yxx(cli_user(new_client)->server),
                   sizeof(bsess->hs_origin));
      ircd_strncpy(bsess->hs_ghost_numeric, cli_yxx(new_client),
                   sizeof(bsess->hs_ghost_numeric));
      bounce_peer_holding_clear(bsess, cli_user(new_client)->server);
      /* The record's own devices with no primary follow the new one too:
       * filed in it by numeric and by id, of its account and Keycloak user,
       * through the re-point's selection (the old client's followed above;
       * another copy's device, filed here by the id, follows its own copy's
       * primary and is left alone).  Our view only: every server applies
       * this BX P itself. */
      bounce_repoint_aliases(NULL, new_client, bsess, BOUNCE_REPOINT_ONLY);
      /* The new primary is ours: the record is ours to write, stamped for
       * an unclean exit at the next persist tick (bounce_record_stamp()). */
      if (MyConnect(new_client))
        bounce_session_mark_dirty(bsess);
    } else if (bsess) {
      /* Refused: the promoted client left the record's roster above and
       * is no member of it. */
      bounce_recompute_session_away(bsess);
    }
  }

  /* The new face shows what the old one showed (I-1): every server that
   * runs this line renumbers the face in place, as a legacy link does, and
   * keeps its away -- no line, no aggregation.  Not over our own primary,
   * whose away is ours to decide. */
  if (!face_ours)
    face_keeps_shown_away(NULL, old_client, new_client);

  /* C3: Remove old_client from channels silently, then exit with
   * FLAG_BOUNCER_INTERNAL_DESTROY to suppress S2S QUIT propagation —
   * BX P (the actual wire event for this transfer) has already gone
   * out and upstream servers don't need a Q on top of it (they'd
   * desync if they saw the QUIT).  The originating server's S2S QUIT
   * arrives later (TCP ordering) and is harmlessly ignored (numeric
   * already freed).
   *
   * Bouncer-internal-destroy flag rather than FLAG_KILLED: this is
   * internal cleanup tied to a successful BX P, not a network KILL.
   * Per invariant #12, network KILL would end the entire session
   * which is the opposite of what BX P-mediated transfer wants. */
  remove_user_from_all_channels(old_client);
  SetBouncerInternalDestroy(old_client);
  exit_client(old_client, old_client, &me, "Session transferred");

  /* Forward to other servers */
  sendcmdto_serv_butone(sptr, CMD_BOUNCER_TRANSFER, cptr,
                        "P %s %s %s %s", old_numeric, new_numeric, sessid, nick);

  /* ... then our new primary's clock, to every aware link (the promoter
   * included), under its live numeric (taken at the install: nothing of
   * the client is read after the old face's exit). */
  if (restate_la > 0)
    bounce_emit_last_active(restate_numeric, restate_la);
  /* ... and the figures its hold is earned from, with the start of the
   * stretch that opened here: only this server can state it.  The record
   * is looked up again: the old face has left since the install. */
  if (stretch_opened) {
    struct BouncerSession *ours = bounce_session_of_primary(new_client);

    if (ours)
      bounce_emit_hold_inputs(ours);
  }
  /* An ask for the old face: waiting, it has its answer A; answered, it
   * follows the handover.  What the swap held back from the ask's link is
   * judged and said naming the new one (the marks came over with the
   * memberships above). */
  relay_ask_renumbered(ask_old, new_client);

  return 0;
}

/* ---------------------------------------------------------------- */
/* Local alias setup (trigger for BX C)                              */
/* ---------------------------------------------------------------- */

/** Set up a local alias for a remote bouncer session.
 *
 * Called from register_user() when bounce_auto_resume() returns
 * BOUNCE_RESUME_ALIAS_REMOTE.  Converts the registering client in place
 * into a first-class alias: removes from nick hash, copies identity from
 * the primary, allocates a local P10 numeric, adds to primary's channels
 * with CHFL_ALIAS, broadcasts BX C, and sends the welcome sequence.
 *
 * The alias is NOT introduced via N token — other servers learn about it
 * through the BX C message.
 *
 * @param[in] sptr    The registering client to convert into an alias.
 * @param[in] session The remote bouncer session (replica on this server).
 * @return 0 on success, -1 on failure.
 */
int bounce_setup_local_alias(struct Client *sptr, struct BouncerSession *session)
{
  struct Client *primary;
  struct User *user;
  struct Membership *member;
  struct BounceAlias *ba = NULL;   /* our roster slot, once filed */
  struct bounce_counts was_counted;
  char chanlist_buf[512];
  size_t chanlist_len = 0;
  char *parv[2] = { NULL, NULL };
  int active;
  time_t prior;
  char login_kc_id[ACCOUNT_ID_LEN + 1];
  int own_ssl = IsSSL(sptr) ? 1 : 0;   /* before bounce_copy_umodes() */

  assert(sptr != NULL);
  assert(session != NULL);

  /* The Keycloak id this device's own login proved, before Step 2 gives it
   * the primary's face (and with it the primary's id, "" for a session
   * that began with an X3 login).  The session adopts it below. */
  ircd_strncpy(login_kc_id, cli_user(sptr) ? cli_user(sptr)->kc_id : "",
               sizeof(login_kc_id));

  /* A device that declared itself away before registration is no activity
   * (bounce_connect_is_activity()): its clock -- register_user() set it to
   * now -- takes the session's last activity, read before it joins the
   * roster, so WHOIS idle (the most recent over every connection) and
   * last_present do not move.  Never 0: a promoted device is the face. */
  active = !cli_connect(sptr)
           || bounce_connect_is_activity(con_pre_away(cli_connect(sptr)));
  prior = bounce_session_last_active(session);
  if (prior > CurrentTime)      /* another server's clock may run ahead */
    prior = CurrentTime;

  /* The primary must exist on the network (remote Client from N token) */
  primary = session->hs_client;
  if (!primary || !IsUser(primary)) {
    log_write(LS_USER, L_INFO, 0,
              "bounce_setup_local_alias: no primary for session %s "
              "(primary=%p IsUser=%d)",
              session->hs_sessid, (void*)primary,
              primary ? IsUser(primary) : 0);
    return -1;
  }

  user = cli_user(sptr);
  if (!user) {
    log_write(LS_USER, L_INFO, 0,
              "bounce_setup_local_alias: sptr has no User struct (session %s)",
              session->hs_sessid);
    return -1;
  }

  log_write(LS_USER, L_INFO, 0,
            "bounce_setup_local_alias: converting %s to alias of %s (session %s)",
            cli_name(sptr), cli_name(primary), session->hs_sessid);

  /* --- Reserve the local P10 numeric FIRST (the only fallible step) ---
   * SetLocalNumNick() is the sole operation in alias setup that can fail
   * (numeric pool exhausted).  Do it BEFORE any nick-hash removal,
   * identity overwrite, alias-flag set, or count adjustment below, so a
   * failure leaves sptr a pristine, plain, non-alias user.  register_user
   * (s_user.c) then SetFlag(FLAG_KILLED)+exit_client's it down the normal
   * non-alias teardown — the exact state/behaviour of the sibling
   * BOUNCE_RESUME_REJECT_DUPLICATE rejection.  This avoids the
   * poisoned-half-alias: no whole-session KILL cascade (invariant #6,
   * exit_one_client alias branch), no announced/oper/inv imbalance
   * (invariant #9), and no dangling nick-hash entry.
   *
   * Any future early-failure return added below this point MUST release
   * the reserved numeric (RemoveYXXClient(&me, cli_yxx(sptr))) before
   * returning, or the client_list slot leaks.
   *
   * user->server is already &me for a local registrant (set during
   * authentication); set it explicitly here because SetLocalNumNick()
   * asserts cli_user(sptr)->server == &me. */
  user->server = &me;
  if (!SetLocalNumNick(sptr)) {
    log_write(LS_USER, L_INFO, 0,
              "bounce_setup_local_alias: SetLocalNumNick failed (numeric pool "
              "exhausted) for session %s", session->hs_sessid);
    /* Nothing to unwind: no hRemClient, no identity overwrite, no alias
     * flags, and no count decrements have run yet. */
    return -1;
  }

  /* labeled-response: a labeled registration line is answered as on the
   * fresh path (register_user()): one labeled batch over everything sent
   * from here -- the IPcheck notice, the +Z notices, the welcome burst --
   * ended before the catch-up replay (Step 10).  Opened here, after the
   * one step that can fail: a failure return sends nothing, and
   * register_user() exits the client with no batch open.  A failure
   * return added below must end it (batch_end_line()) before returning. */
  labeled_batch_start(sptr);

  /* --- Step 0: Complete IPcheck connect ---
   * The alias keeps its own real socket IP (not overwritten from primary),
   * so IPcheck_connect_succeeded() can find the registry entry normally.
   * IPcheck_disconnect() is called in the alias exit path.
   * The login gives back the attempt the accept charged first
   * (IPcheck_login_refund), so the notice reports the refunded count.
   * Nothing below can fail: SetLocalNumNick() above is the one step that
   * can, and it has run.  A failure return added after this point must
   * come before the refund, or a connection that never registers keeps it. */
  if (IsSASLComplete(sptr) && IsAccount(sptr) && IsIPChecked(sptr))
    IPcheck_login_refund(sptr, cli_user(sptr)->account);
  if (IsIPChecked(sptr))
    IPcheck_connect_succeeded(sptr);

  /* --- Step 1: Remove from nick hash ---
   * The client was added during NICK registration.  Aliases must NOT be
   * in the nick hash — FindUser() should return the primary, not the alias. */
  hRemClient(sptr);

  /* --- Step 2: Take the primary's face (the alias core) ---
   * Its nick, user@host, realname, account, cloak and fake host, nick
   * timestamp, and the primary as its own; it keeps its real host and IP.
   * Still registering: its welcome below tells it its nick, and Step 3 its
   * modes. */
  bounce_alias_take_face(sptr, primary, BOUNCE_FACE_REGISTERING);

  /* Inherit the session's sessid so this alias's cli_session_id agrees
   * with the primary's and with the bouncer session record.  Supersedes
   * the freshly-minted value from make_client. */
  presence_purge_session(cli_session_id(sptr));
  client_set_session_id(sptr, session->hs_sessid);

  /* --- Step 3: Set alias flags --- */
  count_held(sptr, &was_counted);
  SetBouncerAlias(sptr);
  SetUser(sptr);
  SetAccount(sptr);
  cli_handler(sptr) = CLIENT_HANDLER;

  /* It registered as a live user of ours (Count_unknownbecomesclient)
   * and is an alias from here on: still a socket and a registered user,
   * no longer announced -- the network learns it by BX C, never by N. */
  bounce_count_converted(sptr, &was_counted, &me, "alias setup");

  /* Copy user mode flags from primary (oper, wallops, invisible, etc.) */
  bounce_copy_umodes(primary, sptr);

  /* Copy oper privileges from primary so HasPriv() works correctly.
   * Without this, umode_str() strips +o (PRIV_PROPAGATE check) and
   * oper commands are denied on the alias connection. */
  if (IsAnOper(primary)) {   /* a local oper (+O) too */
    memcpy(&cli_privs(sptr), &cli_privs(primary), sizeof(cli_privs(sptr)));
    cli_handler(sptr) = OPER_HANDLER;
  }

  /* The session's server notice mask, where this server knows it (a local
   * primary; bounce_member_snomask) -- +s follows it.  An alias of a
   * remote primary learns it from the primary's server: its BX C answer
   * is a BX K. */
  {
    int known;
    unsigned int mask = bounce_member_snomask(primary, session, &known);
    if (known) {
      set_snomask(sptr, mask, SNO_SET);
      if (cli_snomask(sptr))
        SetServNotice(sptr);
      else
        ClearServNotice(sptr);
    }
  }

  /* Re-assert the alias's own SSL state — bounce_copy_umodes copies the
   * primary's FLAG_SSL, but local aliases have their own TLS connection.
   * Its own flag as it registered, not the socket: a WEBIRC gateway's
   * "secure" sets it on a plaintext socket, and BOUNCER_REQUIRE_TLS and
   * +Z judged that flag. */
#ifdef USE_SSL
  if (own_ssl)
    SetSSL(sptr);
  else
    ClearSSL(sptr);
#endif

  /* --- Step 5: User cloaking ---
   * (The old Step 4 numeric allocation was hoisted to the top of the
   * function, before any identity/flag mutation, so a numeric-pool
   * failure can no longer leave a half-transformed poisoned alias.) */
  user_setcloaked(sptr);
  if (IsHiddenHost(sptr))
    hide_hostmask(sptr);

  /* --- Step 6: Track alias in session replica ---
   * Construct full YYXXX numerics: server YY + client XXX. */
  {
    char alias_full[6];   /* YYXXX + NUL */
    char primary_full[6];
    ircd_snprintf(0, alias_full, sizeof(alias_full), "%s%s",
                  cli_yxx(&me), cli_yxx(sptr));
    ircd_snprintf(0, primary_full, sizeof(primary_full), "%s%s",
                  cli_yxx(cli_user(primary)->server), cli_yxx(primary));

    /* The device's own clock: now for a connect that is activity; else
     * the session's last activity (never 0: a promoted device is the
     * face).  Whether or not a roster slot is free -- a full roster files
     * nothing here, but the device is still announced (BX C, la=). */
    if (cli_user(sptr))
      cli_user(sptr)->last =
        (time_t)bounce_device_first_active(active, (long)prior,
                                           (long)CurrentTime);
    if (cli_connect(sptr))         /* stamped at its first AWAY to present */
      con_connect_unstamped(cli_connect(sptr)) = !active;

    if (session->hs_alias_count < BOUNCER_MAX_ALIASES) {
      ba = &session->hs_aliases[session->hs_alias_count++];
      ircd_strncpy(ba->ba_numeric, alias_full, sizeof(ba->ba_numeric));
      ircd_strncpy(ba->ba_server, cli_yxx(&me), sizeof(ba->ba_server));
      /* The slot's own clock is this device's, never what a device that
       * used the slot before left there (the roster shifts down on a
       * leave without clearing the slot past its end). */
      ba->ba_last_active = cli_user(sptr) ? cli_user(sptr)->last : CurrentTime;
      /* ... and its own emit stamp: a recent one left by the previous
       * device would hold back this device's first la= (its comeback
       * stamp, away_apply()) for up to a quiet period. */
      ba->ba_last_active_emitted = 0;
      /* Phase 4 M4b: snapshot the connecting alias's active-profile
       * name from cli_active_profile (set by PERSISTENCE ATTACH
       * pre-CAP-END).  Empty string means "default" at the reconciler. */
      ircd_strncpy(ba->ba_active_profile, cli_active_profile(sptr),
                   sizeof(ba->ba_active_profile));
    }

    /* --- Step 7: Add to primary's channels with CHFL_ALIAS ---
     * Also build the channel list string for the BX C message. */
    chanlist_buf[0] = '\0';
    for (member = cli_user(primary)->channel; member; member = member->next_channel) {
      struct Channel *chptr = member->channel;

      if (IsZombie(member) || IsDelayedJoin(member))
        continue;

      /* Skip +Z channels for non-TLS aliases */
      if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(sptr)) {
        sendcmdto_one(&me, CMD_NOTICE, sptr,
          "%C :Not joining %s \xe2\x80\x94 channel requires TLS (+Z) "
          "but your connection is plaintext. Reconnect with TLS to join.",
          sptr, chptr->chname);
        continue;
      }

      if (!find_member_link(chptr, sptr)) {
        /* Copy primary's channel mode flags (member is the primary's membership) */
        unsigned int aflags = CHFL_ALIAS
                            | (member->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE));
        struct Membership *amemb;
        add_user_to_channel(chptr, sptr, aflags, OpLevel(member));
        /* Inherit primary's JOIN msgid/timestamp for bouncer replay */
        amemb = find_member_link(chptr, sptr);
        if (amemb && member->join_msgid[0]) {
          memcpy(amemb->join_msgid, member->join_msgid, sizeof(amemb->join_msgid));
          amemb->join_tv = member->join_tv;
        }
      }

      /* Append to channel list for BX C (only joined channels).
       * Per redesign F.2: ride-along JOIN msgid as "<chan>@<msgid>"
       * so peers can keep msgid parity for the alias's join echo. */
      if (chanlist_len > 0)
        str_appendf(chanlist_buf, sizeof(chanlist_buf), &chanlist_len, " ");
      if (member->join_msgid[0])
        str_appendf(chanlist_buf, sizeof(chanlist_buf), &chanlist_len,
                    "%s@%s", chptr->chname, member->join_msgid);
      else
        str_appendf(chanlist_buf, sizeof(chanlist_buf), &chanlist_len,
                    "%s", chptr->chname);
    }

    /* --- Step 8: Broadcast BX C to network ---
     * M4b: extended with active_profile positional after modes.  Old
     * peers parse the modes-version and ignore the profile token;
     * new peers consume both.
     *
     * BX C goes only to IRCv3-aware peers (sendcmdto_serv_butone_v3):
     * modern peers process it via bounce_alias_create, which creates their
     * copy of sptr as an alias of `primary`.  A legacy peer (evilnet/nefarious2
     * master with m_bouncer_transfer.c) acts only on BX P and relays
     * everything else unexamined, so BX C is pure noise to it.  Nor does
     * a legacy peer know sptr at all: register_user() takes this alias
     * path and returns before its N broadcast (s_user.c), so no N for
     * sptr ever left this server and no legacy peer counted it.
     *
     * So nothing goes to the legacy links: there is no face of theirs to
     * change.
     *
     * The emission is sourced from &me — the server itself, not the
     * alias — so the alias→primary egress rewrite (invariant #10) does
     * not apply here. */
    /* This device is one more connection of the session (the earned
     * hold); said first, see bounce_count_device_connect(). */
    bounce_count_device_connect(session);
    {
      char *alias_modes = umode_str(sptr);
      const char *alias_profile = cli_active_profile(sptr)[0]
                                    ? cli_active_profile(sptr)
                                    : PERSISTENCE_PROFILE_DEFAULT;
      sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL,
                             "C %s %s %s %s %s%s %s :%s",
                             primary_full,
                             alias_full,
                             session->hs_account,
                             session->hs_sessid,
                             *alias_modes ? "+" : "+",
                             alias_modes,
                             alias_profile,
                             chanlist_buf);
    }
    /* Right behind the BX C: the device's own away state (a
     * pre-registration AWAY, draft/pre-away) with its event's msgid and
     * time, which registration's pre-away block never reports for this
     * path (W3 Task 16, defect (b); #4).  The server of the primary
     * decides the session from it. */
    own_away_send(sptr, NULL);
    /* ... and its activity time (BX U la=), forced: now for an ordinary
     * connect, the kept time for a declared-away one.  The other servers
     * filed it at the session's last activity (the BX C receiver), and the
     * primary's server may have promoted it inside that BX C already; the
     * merge by max makes the order irrelevant.  The attach states the
     * device's clock; it is not the device's activity being told, so the
     * emit mark stays clear: the first real message, however soon, goes
     * out (a promotion decided on another server ranks devices by who
     * spoke last, not by who attached last), and so does a withheld
     * connect's comeback (away_apply()).  From that message on the quiet
     * period applies. */
    if (cli_user(sptr))
      bounce_emit_last_active(alias_full, cli_user(sptr)->last);
  } /* end YYXXX numeric scope */

  /* A session without a Keycloak id adopts the one this login proved, as a
   * revive does (bounce_revive) and a SASL re-login does (sasl_auth.c):
   * the record, its members here, and the peers (BX U kcid=, after the
   * BX C above so they know the alias).  Without it, two copies of an
   * id-less session that two Keycloak users joined while split stay
   * id-less, so a relink merges them and nothing can tell their BS O
   * apart (#309).  A different id never attaches (bounce_auto_resume's
   * gate); a member already tied to another id keeps the session as it
   * is (bounce_session_adopt_kc_id).  Only an id Keycloak itself confirmed
   * at this login (cli_saslkcidlive): a cached login of a deleted user
   * would otherwise give its id to the new owner's session, and the new
   * owner's own logins would then be refused beside it as another
   * user's (BOUNCE_RESUME_REJECT_KC_CONFLICT). */
  if (account_id_valid(login_kc_id) && cli_saslkcidlive(sptr))
    bounce_session_adopt_kc_id(session, login_kc_id);

  /* --- Step 9: Send welcome sequence to the alias client ---
   * The client expects 001-005 + MOTD on connect (inside the
   * registration line's labeled batch, opened before Step 0). */
  send_reply(sptr, RPL_WELCOME,
             feature_str(FEAT_NETWORK),
             feature_str(FEAT_PROVIDER) ? " via " : "",
             feature_str(FEAT_PROVIDER) ? feature_str(FEAT_PROVIDER) : "",
             cli_name(sptr));
  send_reply(sptr, RPL_YOURHOST, cli_name(&me), version);
  send_reply(sptr, RPL_CREATED, creation);
  send_reply(sptr, RPL_MYINFO, cli_name(&me), version, infousermodes,
             infochanmodes, infochanmodeswithparams);
  send_supported(sptr);

  /* draft/authtoken service list: mirror of the register_user emit */
  if (CapActive(sptr, CAP_BATCH) && CapActive(sptr, CAP_DRAFT_AUTHTOKEN))
    authtoken_send_servicelist(sptr);

#ifdef USE_SSL
  if (cli_socket(sptr).ssl)
    sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :You are connected to %s with %s",
                  sptr, cli_name(&me), ssl_get_cipher(cli_socket(sptr).ssl));
#endif

  m_lusers(sptr, sptr, 1, parv);

  /* IRCv3 draft/persistence: mirror normal-path emit so freshly-set-up
   * aliases also see the unsolicited STATUS line between 005 and
   * MOTD-END.  Same rationale as the local-revive path in
   * register_user(); without this aliases never learn their effective
   * hold state at attach time. */
  if (CapActive(sptr, CAP_DRAFT_PERSISTENCE) && IsAccount(sptr))
    persistence_send_status(sptr);

  /* IRCv3 draft/metadata-2: mirror of the normal path's self-metadata
   * batch, before the MOTD end.  Aliases inherit the primary's
   * account-scoped metadata at attach time, so the new local socket
   * learns its keys without an explicit METADATA SUB round-trip.  The
   * device is known to the network (BX C above): what it wrote before
   * registration is merged into the account as the device's SET. */
  metadata_burst_self_to_client(sptr, MD_REG_ATTACH);

  motd_signon(sptr);

  /* Post-registration fake-lag credit, and the shared-pool allowance:
   * see fakelag_grant(). */
  fakelag_grant(sptr);

  /* The end of this device's registration: the registered view of sasl,
   * if it differs from what its CAP LS gave it (cap_sasl_registered()). */
  cap_sasl_registered(sptr);

  /* Step 3 copied the primary's user modes, privileges and snomask onto
   * the alias; tell its client what it is attached as, the way
   * register_user() does for a fresh connection. */
  send_umode_signon(sptr);

  /* Informational NOTE (inside the registration line's labeled batch,
   * when one is open) */
  if (cli_batch_id(sptr)[0])
    sendrawto_one(sptr,
      "@batch=%s :%s NOTE BOUNCER ALIAS_ATTACHED :Attached to session %s as alias on %s",
      cli_batch_id(sptr), cli_name(&me), session->hs_sessid, cli_name(&me));
  else
    sendrawto_one(sptr,
      ":%s NOTE BOUNCER ALIAS_ATTACHED :Attached to session %s as alias on %s",
      cli_name(&me), session->hs_sessid, cli_name(&me));

  /* --- Step 10: Send channel state (JOINs, TOPICs, NAMES) --- */
  bounce_send_channel_state(sptr);

  /* The registration line's answer ends here (the replay is not part of
   * it, and a page that pauses would outlive the batch). */
  labeled_batch_end(sptr);

  /* Auto-replay missed messages for legacy clients.
   * Clients with draft/chathistory do their own replay via CHATHISTORY command.
   *
   * Two paths:
   * 1. Local MDBX available: use async replay_start_bouncer().
   * 2. No local store but federation available: use chathistory_auto_replay_fed()
   *    which issues CHATHISTORY LATEST * queries to storage servers.
   *    Follows IRCv3 chathistory client pseudocode pattern. */
  /* The FEAT_* gate stays as the operator-level kill switch.  The
   * per-user PERSISTENCE REPLAY SET (account-global or active-profile)
   * gates on top of it via persistence_replay_enabled_for. */
  if (feature_bool(FEAT_BOUNCER_AUTO_REPLAY)
      && (!CapOwnHas(sptr, CAP_DRAFT_CHATHISTORY)
          || cli_attach_cursor(sptr)[0])
      && persistence_replay_enabled_for(sptr)) {
    time_t since = session->hs_last_active;
    if (since == 0)
      since = session->hs_created;

    if (history_is_available()) {
      /* Local store: async replay from MDBX.  An explicit ATTACH
       * cursor requests server-driven catch-up even for chathistory-
       * capable clients (they msgid-dedup); replay_start_catchup
       * resolves the cursor, else falls back to `since`. */
      if (since > 0 && since < CurrentTime)
        replay_start_catchup(sptr, since, 0);
    } else {
      /* No local store: federate to storage servers */
      int limit = feature_int(FEAT_BOUNCER_AUTO_REPLAY_LIMIT);
      if (limit <= 0)
        limit = 100;
      chathistory_auto_replay_fed(sptr, since, limit);
    }
  }

  /* IPcheck already completed in Step 0 above, before IP overwrite. */

  log_write(LS_SYSTEM, L_INFO, 0,
            "Bouncer: alias %s (%s@%s) created for session %s on %s [%s]",
            cli_name(sptr), user->username, user->realhost,
            session->hs_sessid, cli_name(&me), cli_sock_ip(sptr));

  /* New session connection -- re-aggregate the session's away where we
   * hold its primary (a device of another server's primary was reported
   * above, and that server decides).  A present device attaching to an
   * away session makes it present though no /away was typed; its own
   * pre-registration text shows if it is the newest event. */
  session_away_decide(session, NULL);

  /* Publish initial cap state to the network so other servers can
   * decide BX M vs BX E for this alias without waiting for a
   * subsequent CAP REQ from the client. */
  bounce_emit_alias_caps(sptr);

  /* Note: the alias's active draft/persistence profile is replicated
   * to peers in the BX C wire emit above (M4b — positional param
   * after modes), not via a separate update.  Q1: profile is fixed
   * at registration, so no UPDATE wire is needed. */

  /* Phase 3 hs_enforced: an alias attaching on a CRFLAG_BOUNCER
   * class enforces the session. */
  {
    struct ConnectionClass *cls = get_client_class_conf(sptr);
    if (cls && FlagHas(&cls->restrictflags, CRFLAG_BOUNCER))
      session->hs_enforced = 1;
  }

  return 0;
}

/* ---------------------------------------------------------------- */
/* BX C: Create alias                                                */
/* ---------------------------------------------------------------- */

/** The record a BX C files its alias in, by bounce_alias_filing()'s order;
 * NULL for none.  Never a record of another Keycloak user than the alias's
 * primary.
 *
 * @param[in] account       The account the BX C names.
 * @param[in] sessid        The session id it names.
 * @param[in] primary       The primary it names.
 * @param[in] alias_numeric The alias it announces (for the log). */
static struct BouncerSession *bxc_filing_record(const char *account,
                                                const char *sessid,
                                                struct Client *primary,
                                                const char *alias_numeric)
{
  struct BouncerSession *session;

  /* The session of the id the BX C
   * names; else the session whose primary the BX C names (a merge can
   * leave the two servers' ids apart); else our session of the account.
   *
   * The account fallback covers the cross-sessid race: peer's BX C may
   * arrive with peer's *original* sessid (emitted before peer received
   * our BS C and renamed to our lex-lower sessid), and an account has
   * one local session once that rename has converged.  It never stands
   * in for an id BS C left unmirrored here (kept apart from ours, or a
   * holding loser of ours): that id is never renamed into ours, so an
   * alias of it is another session's, not ours (bounce_alias_filing). */
  session = bounce_find_by_token_sessid(account, sessid);
  {
    struct BouncerSession *of_primary = NULL;
    struct AccountSessions *as = NULL;
    int by_account = 0;
    int unmirrored = 0;

    if (!session) {
      /* The session the primary is the primary of; one that only lists
       * it on its roster is not its session. */
      of_primary = primary ? bounce_session_of_primary(primary) : NULL;
      if (of_primary && (of_primary->hs_client != primary
                         || 0 != ircd_strcmp(of_primary->hs_account, account)))
        of_primary = NULL;
      as = bounce_find_by_account(account);
      unmirrored = unmirrored_marked(account, sessid);
      /* ... nor a session of another Keycloak user than this alias's
       * primary: sessions kept apart after a split leave two per
       * account (user, 2026-10-23), and the alias is then tracked in
       * neither rather than in the wrong one. */
      if (!of_primary && !unmirrored && as && as->as_sessions && primary
          && cli_user(primary)
          && bounce_rebind_kc_conflict(bounce_session_kc_id(as->as_sessions),
                                       cli_user(primary)->kc_id)) {
        log_write(LS_USER, L_INFO, 0,
                  "BX C: sessid %s not found; account fallback session %s "
                  "belongs to another Keycloak id: alias %s not tracked",
                  sessid, as->as_sessions->hs_sessid, alias_numeric);
      } else if (as && as->as_sessions) {
        by_account = 1;
      }
    }
    switch (bounce_alias_filing(session != NULL, of_primary != NULL,
                                by_account, unmirrored)) {
    case BOUNCE_FILE_EXACT:
      break;
    case BOUNCE_FILE_PRIMARY:
      session = of_primary;
      Debug((DEBUG_INFO, "BX C: sessid %s not found, using session %s of "
             "primary %s for alias %s", sessid, session->hs_sessid,
             cli_name(primary), alias_numeric));
      break;
    case BOUNCE_FILE_ACCOUNT:
      session = as->as_sessions;
      Debug((DEBUG_INFO,
             "BX C: sessid %s not found, using account-fallback "
             "session %s for alias %s",
             sessid, session->hs_sessid, alias_numeric));
      break;
    case BOUNCE_FILE_NONE:
      if (unmirrored && by_account)
        log_write(LS_USER, L_INFO, 0,
                  "BX C: session %s of %s is kept apart from ours here: "
                  "alias %s not tracked", sessid, account, alias_numeric);
      session = NULL;
      break;
    }
  }
  /* Whichever was chosen, never a session of another Keycloak user: one
   * kept apart after a split can share the sessid of another Keycloak
   * user's (user, 2026-10-23). */
  if (session && primary && cli_user(primary)
      && bounce_rebind_kc_conflict(bounce_session_kc_id(session),
                                   cli_user(primary)->kc_id)) {
    log_write(LS_USER, L_INFO, 0, "BX C: session %s belongs to Keycloak id %s, "
              "alias %s's primary carries %s: alias not tracked",
              session->hs_sessid, bounce_session_kc_id(session), alias_numeric,
              cli_user(primary)->kc_id);
    session = NULL;
  }
  return session;
}

/** File the alias @a alias_numeric on @a session's roster, with the
 * persistence profile its BX C carries and the activity time it starts
 * with (@a last_active: what the persisted roster carries too), and
 * persist the roster. */
static void session_roster_add(struct BouncerSession *session,
                               const char *alias_numeric,
                               const char *alias_profile,
                               time_t last_active)
{
  if (session && session->hs_alias_count < BOUNCER_MAX_ALIASES) {
    struct BounceAlias *ba = &session->hs_aliases[session->hs_alias_count++];
    ircd_strncpy(ba->ba_numeric, alias_numeric, sizeof(ba->ba_numeric));
    ircd_strncpy(ba->ba_server, alias_numeric, sizeof(ba->ba_server));
    ba->ba_last_active = last_active;
    ba->ba_caps = 0;
    ba->ba_caps_known = 0;
    /* M4b: record the alias's active draft/persistence profile,
     * received as the positional field after modes.  Old peers
     * don't send this; default to empty (= "default" at the
     * reconciler).  Treat literal "default" verbatim — same as
     * empty for resolution purposes but more readable in logs. */
    if (alias_profile && *alias_profile
        && ircd_strcmp(alias_profile, PERSISTENCE_PROFILE_DEFAULT) != 0)
      ircd_strncpy(ba->ba_active_profile, alias_profile,
                   sizeof(ba->ba_active_profile));
    else
      ba->ba_active_profile[0] = '\0';
    /* Persist the updated roster (per redesign B.2 + 1b lifecycle
     * hook) so alias presence survives restart and feeds peers'
     * deterministic-dedup convergence on next link establishment. */
    bounce_db_put(session);
  }
}

/** Handle BX C (Create Alias).
 *
 * Wire format: <server> BX C <primary_numeric> <alias_numeric> <account> <sessid> :<channels>
 *
 * Creates a remote struct Client for the alias numeric on this server.
 * The alias is NOT added to the nick hash — FindUser() returns the primary.
 * The alias is added to each of the primary's channels with CHFL_ALIAS.
 */
/** The BX C naming @a alias, another server's client, an alias of
 * @a primary: its memberships here are the session's (W3 12c-3, ruling
 * W3-T12c-3-a: every server agrees with what the legacy links hold).
 * Since ruling W3-T12c-3-f the rule is the mirror invariant alone (W3
 * 12c-3 fix 1, item 6 keep rule): a membership of @a alias here stays when
 * @a primary is in the channel here, as an alias membership -- a real one,
 * a face converted in place, becomes one, its counts moving once, as the
 * demote moves them -- with its primary's op, halfop, voice and op level
 * here (W3 12c-3 fix 2, N-1: a re-file under another primary used to keep
 * the old one's).  The line's channel list no
 * longer decides: it is cut at the line's length (bxc_mirror_primary_
 * channels() adds what it leaves out), and a channel it lists that the
 * primary is not in here is one the primary left while the line was on
 * its way (its PART crossed the BX C): kept, it would be an alias
 * membership with no primary (12c-3 review M-1).  Every other membership
 * goes: the session is not in that channel (a face converted in place told
 * the members here by its QUIT before this; an alias membership is shown
 * to nobody).  A face converted in place can have devices of ours (they
 * follow it, carrying its nick): they leave such a channel with it
 * (bounce_sync_alias_part()), each socket told by PART under the nick it
 * has, with @a reason, as the demoting server tells its own
 * (demote_face_leaves(); W3 12c-3 fix 1, M-2). */
static void bxc_apply_channel_list(struct Client *alias, struct Client *primary,
                                   const char *reason)
{
  struct Membership *m;
  struct Membership *next;

  for (m = cli_user(alias)->channel; m; m = next) {
    struct Channel *chptr = m->channel;
    struct Membership *pm;

    next = m->next_channel;
    if ((pm = find_member_link(chptr, primary))) {
      /* Its op, halfop, voice and op level are its primary's here, as every
       * alias membership's (bounce_sync_alias_chanmodes()): re-filed under
       * another primary, or a face converted in place, it does not keep
       * its old ones (W3 12c-3 fix 2, N-1). */
      m->status = (m->status & ~(CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE))
                  | (pm->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE));
      SetOpLevel(m, OpLevel(pm));
      if (!IsMemberAlias(m)) {
        m->status |= CHFL_ALIAS;
        if (chptr->users > 0)
          --chptr->users;
        ++chptr->aliases;
        if (cli_user(alias)->joined > 0)
          --(cli_user(alias)->joined);
        if (!IsSSL(alias) && !IsChannelService(alias)) {
          if (chptr->nonsslusers > 0)
            --chptr->nonsslusers;
        }
        if (IsAccount(alias))
          channel_authusers_add(chptr, -1);   /* re-decides the window (R43) */
      }
      continue;
    }
    log_write(LS_USER, L_INFO, 0, "BX C: %s%s (%s) is in %s, which its "
              "primary %s is not in here: it leaves it",
              cli_yxx(cli_user(alias)->server), cli_yxx(alias), cli_name(alias),
              chptr->chname, cli_name(primary));
    {
      struct Membership *dm;

      for (dm = chptr->members; dm; dm = dm->next_member)
        if (MyConnect(dm->user) && !IsZombie(dm) && IsBouncerAlias(dm->user)
            && cli_alias_primary(dm->user) == alias)
          sendcmdto_one(dm->user, CMD_PART, dm->user, "%H :%s", chptr,
                        reason && *reason ? reason : "Bouncer session converging");
    }
    remove_user_from_channel(alias, chptr);
  }
}

/** Ruling W3-T12c-3-e (W3 12c-3 fix 1, item 6): another server's alias
 * @a alias of @a primary is a member, as an alias, of every channel its
 * primary is a member of here -- the same rule its own server applies
 * (bounce_setup_local_alias() at the attach, bounce_sync_alias_join() at
 * each later JOIN of the primary), with the same exception: a +Z channel
 * for a plaintext device (FLAG_SSL is a global user mode, carried in the
 * BX C's modes) -- and a local (&) channel, which exists here alone (W3
 * 12c-3 fix 2, I-1: filed there, the device drew every member's line in it
 * to its own server, which answered 403, and a session move made it a real
 * member of a channel its server does not have).  A BX C's channel list is
 * cut at the line's length (about a dozen channels, the most recent joins
 * first), so the list cannot be the source: a channel past the cut whose
 * only members on the device's side are the session's routed nothing
 * toward the device's server, and the device missed its traffic.  Each
 * membership is added
 * as bounce_sync_alias_join() adds one -- the primary's status and op
 * level, its JOIN msgid and time, an alias membership (no user count
 * moves, #9) -- and goes nowhere on the wire (#10).  Run after the list's
 * own pass, which stamps the msgid the line carries.
 * @return The memberships added. */
static int bxc_mirror_primary_channels(struct Client *alias,
                                       struct Client *primary)
{
  struct Membership *pm;
  int added = 0;

  if (!alias || !primary || !cli_user(alias) || !cli_user(primary)
      || MyConnect(alias))
    return 0;
  for (pm = cli_user(primary)->channel; pm; pm = pm->next_channel) {
    struct Channel *chptr = pm->channel;
    struct Membership *amem;

    if (IsZombie(pm) || find_member_link(chptr, alias))
      continue;
    /* A local (&) channel is this server's alone: the device's server has
     * no such channel (W3 12c-3 fix 2, I-1). */
    if (IsLocalChannel(chptr->chname))
      continue;
    if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(alias))
      continue;
    add_user_to_channel(chptr, alias,
                        CHFL_ALIAS | (pm->status & (CHFL_CHANOP | CHFL_HALFOP
                                                    | CHFL_VOICE)),
                        OpLevel(pm));
    amem = find_member_link(chptr, alias);
    if (amem && pm->join_msgid[0]) {
      memcpy(amem->join_msgid, pm->join_msgid, sizeof(amem->join_msgid));
      amem->join_tv = pm->join_tv;
    }
    added++;
  }
  return added;
}

/** A device of another server has been filed under @a primary, the
 * primary of @a session (the BX C receiver: an attach, a re-file, a face
 * a split-merge demoted).  When the primary is ours, its server says
 * once more what only it keeps current:
 *
 * - its clock (BX U <primary> :la=), so the device's server and every
 *   other copy -- which never heard its activity while it had no device
 *   (ordinary activity of a primary with no device is not sent) -- hold
 *   the same last_present from this attach on.  A restatement at the
 *   attach, not replication of ordinary activity.  A held ghost too
 *   (bounce_attach_restates_primary()): the session move that follows
 *   does not always promote, and when it does, this line names the
 *   ghost and the receivers only raise the same clock one line before
 *   the promoter's;
 * - the figures its hold is earned from (bounce_emit_hold_inputs()): the
 *   count, and the attached time with the start of the stretch that is
 *   open.  A copy hears them otherwise only at a hold, a promotion or a
 *   burst, so the device's server would show the hold as of the last of
 *   those; and after a split in which both sides had a primary, this is
 *   where the side that kept the primary answers the figures the other
 *   side said at its demote.
 *
 * Nothing for a primary of another server: that server says its own. */
static void bounce_device_filed_restate(struct BouncerSession *session,
                                        struct Client *primary)
{
  if (!session || !primary || !MyUser(primary))
    return;
  if (bounce_attach_restates_primary(1, IsBouncerHold(primary),
                                     session->hs_client == primary,
                                     (long)session->hs_last_active)) {
    char primary_full[6];

    ircd_snprintf(0, primary_full, sizeof(primary_full), "%s%s",
                  cli_yxx(cli_user(primary)->server), cli_yxx(primary));
    /* The value the replicas were last told. */
    session->hs_last_active_emitted = session->hs_last_active;
    bounce_emit_last_active(primary_full, session->hs_last_active);
  }
  if (session->hs_client == primary)
    bounce_emit_hold_inputs(session);
}

/** A BX C names @a numeric, which no client here has, as its primary:
 * is it the numeric the primary of the session it names (@a account,
 * @a sessid) had before a handover we applied (BX P; a promotion of our
 * own)?  A device's server announces its devices under the primary it
 * knows, and a line it sent before it read the handover names the old
 * one: a device attaching while its primary's exit promotes another;
 * the further devices of a copy whose first device made a held ghost's
 * server move the session to it, announced right behind the first.
 * Without this the line files nothing, here and on every server it is
 * passed on to, and nothing names the device again: its own server
 * re-points it without a line when it reads the handover.  Its lines
 * are dropped where it is unknown, and its promotion there is an
 * unknown numeric.
 * @return The primary the session has now, or NULL: no such session
 * here, another numeric, or nobody in the slot. */
static struct Client *bxc_renumbered_primary(const char *account,
                                             const char *sessid,
                                             const char *numeric)
{
  struct BouncerSession *s = bounce_find_by_token_sessid(account, sessid);
  struct Client *p;

  if (!s || !s->hs_renumbered_from[0]
      || 0 != strcmp(s->hs_renumbered_from, numeric))
    return NULL;
  p = s->hs_client;
  if (!p || !IsUser(p) || !cli_user(p) || !cli_user(p)->server
      || IsBouncerAlias(p))
    return NULL;
  return p;
}

static int bounce_alias_create(struct Client *cptr, struct Client *sptr,
                               int parc, char *parv[])
{
  struct Client *primary = NULL;
  struct Client *alias;
  struct Client *alias_server;
  struct User *user;
  struct BouncerSession *session = NULL;
  const char *primary_numeric;
  const char *alias_numeric;
  const char *account;
  const char *sessid;
  const char *chanlist;
  const char *alias_modes = NULL;
  const char *alias_profile = NULL;  /* M4b */
  char *chan_copy;
  char *chan_name;
  char *chan_tok;
  char convert_reason[NICKLEN + 32];
  char renumbered[6];
  int refiled = 0;

  if (parc < 7)
    return protocol_violation(sptr, "BX C requires 5 parameters");

  /* No BOUNCER_REQUIRE_TLS rule here, on purpose (owner, 2026-12-16): the
   * setting is each server's own (bounce_tls_refused()), and the device's
   * server decided by its.  A plaintext device another server let into
   * the session is filed -- out of every +Z channel, by the FLAG_SSL the
   * line's modes carry (below). */
  primary_numeric = parv[2];
  alias_numeric = parv[3];
  account = parv[4];
  sessid = parv[5];
  if (parc >= 9) {
    /* M4b format: BX C <primary> <alias> <account> <sessid> <modes>
     *             <profile> :<channels> */
    alias_modes = parv[6];
    alias_profile = parv[7];
    chanlist = parv[parc - 1];
  } else if (parc >= 8) {
    /* New format: BX C <primary> <alias> <account> <sessid> <modes> :<channels> */
    alias_modes = parv[6];
    chanlist = parv[parc - 1];
  } else {
    /* Old format: BX C <primary> <alias> <account> <sessid> :<channels> */
    chanlist = parv[6];
  }

  /* F-BW2: both numerics must be well-formed 5-char P10 user numerics
   * before we resolve or byte-index them (the svr_yy extraction below
   * reads alias_numeric[1] directly, and SetRemoteNumNick indexes
   * client_list[] from alias_numeric). */
  if (strlen(primary_numeric) != 5 || strlen(alias_numeric) != 5
      || !ValidUserNumNick(alias_numeric)) {
    Debug((DEBUG_INFO, "BX C: malformed numeric primary=%s alias=%s",
           primary_numeric, alias_numeric));
    goto forward;
  }

  /* Find the primary client */
  primary = bx_find_user_strict(primary_numeric);
  if (!primary) {
    Debug((DEBUG_INFO, "BX C: primary %s not found", primary_numeric));
    /* An answer to our burst from the server of a copy whose N we
     * declined, read after the client we kept had left: its device is
     * ended toward its server, and the line stops here. */
    if (relay_left_announced(cptr, primary_numeric, alias_numeric, account,
                             sessid))
      return 0;
    /* A line sent before its server read the handover that renumbered
     * the session's primary: it names the primary the session has now.
     * Passed on naming that one -- every server the line goes on to
     * read the handover before it (it came from one of them, or we
     * passed it on to them when we applied it). */
    primary = bxc_renumbered_primary(account, sessid, primary_numeric);
    if (!primary)
      goto forward;
    ircd_snprintf(0, renumbered, sizeof(renumbered), "%s%s",
                  cli_yxx(cli_user(primary)->server), cli_yxx(primary));
    log_write(LS_USER, L_INFO, 0, "BX C: %s names %s as the primary of %s "
              "in %s's session %s, the numeric its primary had before the "
              "session was handed to %s (%s): read as naming that",
              cli_name(sptr), primary_numeric, alias_numeric, account,
              sessid, renumbered, cli_name(primary));
    primary_numeric = renumbered;
  }

  /* Find the server that hosts the alias (from the 2-char numeric prefix) */
  {
    char svr_yy[3];
    svr_yy[0] = alias_numeric[0];
    svr_yy[1] = alias_numeric[1];
    svr_yy[2] = '\0';
    alias_server = FindNServer(svr_yy);
  }
  if (!alias_server) {
    Debug((DEBUG_INFO, "BX C: alias server not found for %s", alias_numeric));
    goto forward;
  }
  /* A device's server is behind the link that announces it: never us. */
  if (cli_from(alias_server) != cptr) {
    log_write(LS_USER, L_INFO, 0, "BX C: %s names %s as a device, whose "
              "server %s is not behind %s: dropped", cli_name(sptr),
              alias_numeric, cli_name(alias_server), cli_name(cptr));
    return 0;
  }

  /* Check if alias numeric already exists */
  alias = bx_find_user_strict(alias_numeric);
  Debug((DEBUG_INFO, "BX C: processing alias=%s primary=%s account=%s chanlist='%s' existing=%s",
         alias_numeric, primary_numeric, account,
         chanlist ? chanlist : "?",
         alias ? cli_name(alias) : "NULL"));
  if (alias && alias == primary) {
    Debug((DEBUG_INFO, "BX C: %s names %s as an alias of itself",
           cli_name(sptr), alias_numeric));
    goto forward;
  }
  if (alias) {
    if (IsBouncerAlias(alias)) {
      /* An alias we know already.  Its server announces it again -- a
       * link burst names every live alias of a session, held or active --
       * or names another primary or session for it: its held copy yielded
       * to another server's live primary, or its session took another id.
       * The line says what the alias is now, as for a new one: whose alias,
       * filed in which record, under which nick (its primary's: BX C
       * carries none, and a replica left with the old one shows another
       * face than its server's) and which session id.  Only its own server
       * speaks for it (bounce_bxc_known_alias). */
      struct BouncerSession *target;
      struct AccountSessions *as;
      struct BouncerSession *s;
      struct bounce_counts was;
      int in_target = 0, elsewhere = 0;

      if (!IsAccount(alias) || !cli_user(alias)
          || 0 != ircd_strcmp(cli_user(alias)->account, account)) {
        log_write(LS_USER, L_INFO, 0, "BX C: %s names alias %s (%s) under "
                  "account %s, which it is not logged in to: not re-filed",
                  cli_name(sptr), alias_numeric, cli_name(alias), account);
        goto forward;
      }
      /* Nor under a primary of another Keycloak user: an alias never
       * follows another user's session (a missing id never vetoes). */
      if (cli_user(primary)
          && bounce_rebind_kc_conflict(cli_user(alias)->kc_id,
                                       cli_user(primary)->kc_id)) {
        log_write(LS_USER, L_INFO, 0, "BX C: %s names alias %s (%s, Keycloak "
                  "id %s) as an alias of %s, which carries %s: not re-filed",
                  cli_name(sptr), alias_numeric, cli_name(alias),
                  cli_user(alias)->kc_id, cli_name(primary),
                  cli_user(primary)->kc_id);
        goto forward;
      }
      target = bxc_filing_record(account, sessid, primary, alias_numeric);
      as = bounce_find_by_account(account);
      for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext) {
        if (!session_roster_has(s, alias))
          continue;
        if (s == target)
          in_target = 1;
        else
          elsewhere = 1;
      }
      switch (bounce_bxc_known_alias(cli_from(alias) == cptr,
                                     cli_alias_primary(alias) == primary,
                                     target ? (in_target && !elsewhere) : !elsewhere,
                                     0 == ircd_strcmp(cli_name(alias), cli_name(primary)),
                                     0 == strcmp(cli_session_id(alias), sessid))) {
      case BOUNCE_BXC_KNOWN_IGNORE:
        Debug((DEBUG_INFO, "BX C: alias %s is not behind %s: not re-filed",
               alias_numeric, cli_name(cptr)));
        goto forward;
      case BOUNCE_BXC_KNOWN_KEEP:
        Debug((DEBUG_INFO, "BX C: alias %s already filed as announced",
               alias_numeric));
        goto forward;
      case BOUNCE_BXC_KNOWN_REFILE:
        break;
      }
      /* What it holds, before anything changes: a remote alias holds no
       * count, and stays one. */
      count_held(alias, &was);
      /* Out of every record but the one the line files it in. */
      for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
        if (s != target)
          session_roster_drop(s, alias, 0);
      log_write(LS_USER, L_INFO, 0, "BX C: %s re-files alias %s (%s, alias of "
                "%s) as an alias of %s (%s) in %s",
                cli_name(sptr), alias_numeric, cli_name(alias),
                cli_alias_primary(alias) ? cli_name(cli_alias_primary(alias)) : "none",
                primary_numeric, cli_name(primary),
                target ? target->hs_sessid : "no record of ours");
      cli_user(alias)->alias_primary = primary;   /* alias-primary-write: allowed (BX C, another server's alias) */
      /* Not ours (it is behind the line's link): no socket to tell of the
       * nick, and an alias is in no nick hash. */
      if (0 != ircd_strcmp(cli_name(alias), cli_name(primary)))
        ircd_strncpy(cli_name(alias), cli_name(primary), NICKLEN + 1);
      cli_lastnick(alias) = cli_lastnick(primary);
      /* ... and the rest of its new primary's face, as a new alias's
       * replica takes it below: its server gave the alias that face (the
       * alias core, W3 12c-2a), and a replica left with the old primary's
       * user@host and realname shows another face than its server's. */
      ircd_strncpy(cli_user(alias)->username, cli_user(primary)->username,
                   USERLEN + 1);
      ircd_strncpy(cli_user(alias)->host, cli_user(primary)->host, HOSTLEN + 1);
      ircd_strncpy(cli_user(alias)->realhost, cli_user(primary)->realhost,
                   HOSTLEN + 1);
      ircd_strncpy(cli_info(alias), cli_info(primary), REALLEN + 1);
      cli_user(alias)->acc_create = cli_user(primary)->acc_create;
      ircd_strncpy(cli_user(alias)->kc_id, cli_user(primary)->kc_id,
                   sizeof(cli_user(alias)->kc_id));
      memcpy(&cli_ip(alias), &cli_ip(primary), sizeof(cli_ip(alias)));
      ircd_strncpy(cli_user(alias)->cloakip, cli_user(primary)->cloakip,
                   HOSTLEN + 1);
      ircd_strncpy(cli_user(alias)->cloakhost, cli_user(primary)->cloakhost,
                   HOSTLEN + 1);
      ircd_strncpy(cli_user(alias)->fakehost, cli_user(primary)->fakehost,
                   HOSTLEN + 1);
      if (IsHiddenHost(primary))
        SetHiddenHost(alias);
      if (0 != strcmp(cli_session_id(alias), sessid)) {
        presence_purge_session(cli_session_id(alias));
        client_set_session_id(alias, sessid);
      }
      bounce_count_converted(alias, &was, cli_user(alias)->server, "BX C re-file");
      /* Its channels are its primary's here (W3 12c-3; ruling
       * W3-T12c-3-f).  An alias has no devices of its own to tell. */
      bxc_apply_channel_list(alias, primary, NULL);
      session = target;
      refiled = 1;
      goto track_alias;
    }
    /* Existing non-alias client -- convert it to an alias in place.
     *
     * The client was introduced by N, as a primary of its server, and its
     * server now announces it as an alias of `primary`: two live primaries
     * of one session met after a split under different nicks, and the
     * post-burst reconcile demoted the newer one on its own server (a
     * same-nick meeting is decided before the keeper accepts the other's
     * N, so the alias it makes is new here).  The everyday flows never
     * reach this branch: an alias is introduced by BX C alone, and the
     * burst sends no N for one.
     *
     * The legacy links know the client by its N, under its own nick.  It
     * leaves them as a QUIT ("Promoted to alias of <primary>"), sent while
     * it still has the numeric they know: they hold the primary's own
     * face, which they learned when it was introduced.  A BX P naming both
     * numerics would have them drop the face without telling anything
     * behind them (X3 kept a phantom of it).  Local users who share a
     * channel with the old nick are told by the QUIT below. */
    /* Only a client of the line's own direction: its server is the one
     * that demoted it and announces it, and that server is behind the
     * link the BX C came over.  A client of ours, or of another
     * direction, is not this BX C's to convert. */
    if (cli_from(alias) != cptr) {
      log_write(LS_USER, L_INFO, 0, "BX C: %s names %s (%s) as an alias of %s, "
                "but that client is not behind %s: not converted",
                cli_name(sptr), alias_numeric, cli_name(alias), cli_name(primary),
                cli_name(cptr));
      goto forward;
    }
    Debug((DEBUG_INFO, "BX C: converting existing client %s (%s) to alias of %s",
           alias_numeric, cli_name(alias), cli_name(primary)));
    user = cli_user(alias);
    if (!user)
      goto forward;
    /* F-BW1: refuse convert-in-place unless the existing client already
     * belongs to this session's account.  The block below overwrites
     * its entire identity; without this a malformed/hostile BX C
     * hijacks an unrelated user's Client slot.  Aliases are
     * account-anchored, so a legitimate convert target always has the
     * matching account set; a mismatch is drop-worthy and reported. */
    if (!IsAccount(alias) || 0 != ircd_strcmp(user->account, account)) {
      sendto_opmask_butone(0, SNO_NETWORK,
          "BX C convert-in-place REFUSED (account mismatch): alias=%s "
          "old_nick=%s old_acct=%s bx_acct=%s primary=%s",
          alias_numeric, cli_name(alias),
          IsAccount(alias) ? user->account : "*", account, primary_numeric);
      goto forward;
    }
    ircd_snprintf(0, convert_reason, sizeof(convert_reason),
                  "Promoted to alias of %s", cli_name(primary));
    /* A successor pair (the same-link successor rule): the merging server
     * says the client the successor stands beside is its device now.  As
     * there, the successor takes that client's channels first, so the
     * conversion below finds it in each and nobody here sees the nick
     * leave or join; our own devices follow it; and the legacy links,
     * which hold the successor's face since its N, are told nothing.
     * Keyed on the pair, never on the nick: without one this is the
     * reconcile's demote, as before. */
    {
      struct BouncerSession *pair = successor_pair(alias, primary);

      if (pair) {
        int taken = successor_take_channels(alias, primary);

        log_write(LS_USER, L_INFO, 0, "Bouncer successor: %s settles %s "
                  "(%s) as a device of %s, session %s of %s: %d channel(s) "
                  "taken over here", cli_name(sptr), alias_numeric,
                  cli_name(alias), primary_numeric, pair->hs_sessid,
                  pair->hs_account, taken);
        successor_settle(pair);
      } else
        bounce_legacy_face_change(alias,
                                  bounce_find_by_token_sessid(account, sessid),
                                  cptr, NULL, convert_reason);
    }
    /* Client-visible cleanup: this client was N-introduced with its OWN
     * nick and is about to be relabeled to the primary's nick and absorbed
     * as a hidden alias.  Local clients sharing a channel with the old nick
     * would keep it cached forever (a ghost): emit a QUIT for the old nick
     * to its common channels FIRST so they clean it up, with the legacy
     * links' text (W3 12c-3, ruling W3-T12c-3-a: the face leaves once, as
     * the legacy links see it; it was "Session converging", row 371(3)),
     * one msgid, and a WATCH/MONITOR logoff.  Local-only (it targets
     * local clients), so each aware server does this for its own clients
     * when it processes the BX C; the legacy links had their QUIT above.
     * Not to the face's own devices here, which carry its nick and go on
     * as the session's (W3 12c-3 fix 1, M-2: they heard their own nick
     * quit).  Skip when the nick is unchanged (no delta). */
    if (0 != ircd_strcmp(cli_name(alias), cli_name(primary))) {
      char msgid[64] = "";

      if (feature_bool(FEAT_MSGID)) {
        generate_msgid(msgid, sizeof(msgid));
        sendcmdto_set_client_event(msgid, history_event_time_ms(NULL));
      }
      sendcmdto_common_channels_but_session(alias, CMD_QUIT, ":%s",
                                            convert_reason);
      sendcmdto_set_client_msgid(NULL);
      check_status_watch(alias, RPL_LOGOFF);
    }
    /* Its memberships are the session's (rulings W3-T12c-3-a and -f):
     * the channels its new primary is in here become alias memberships,
     * the rest -- a channel only this face was in, which the session is
     * not in -- go, its devices here told by PART.  Before the identity
     * changes below: its counts move with the flags it joined under. */
    bxc_apply_channel_list(alias, primary, convert_reason);
    {
      /* What it holds as the user its server introduced by N, and that
       * server, before the conversion overwrites anything. */
      struct Client *original_server = user->server;
      struct bounce_counts was;

      count_held(alias, &was);
      hRemClient(alias);
      ircd_strncpy(cli_name(alias), cli_name(primary), NICKLEN + 1);
      ircd_strncpy(user->username, cli_user(primary)->username, USERLEN + 1);
      ircd_strncpy(user->host, cli_user(primary)->host, HOSTLEN + 1);
      ircd_strncpy(user->realhost, cli_user(primary)->realhost, HOSTLEN + 1);
      ircd_strncpy(cli_info(alias), cli_info(primary), REALLEN + 1);
      ircd_strncpy(user->account, account, ACCOUNTLEN + 1);
      user->acc_create = cli_user(primary)->acc_create;
      ircd_strncpy(user->kc_id, cli_user(primary)->kc_id, sizeof(user->kc_id));
      user->alias_primary = primary;   /* alias-primary-write: allowed (BX C, another server's alias) */
      memcpy(&cli_ip(alias), &cli_ip(primary), sizeof(cli_ip(alias)));
      ircd_strncpy(user->cloakip, cli_user(primary)->cloakip, HOSTLEN + 1);
      ircd_strncpy(user->cloakhost, cli_user(primary)->cloakhost, HOSTLEN + 1);
      ircd_strncpy(user->fakehost, cli_user(primary)->fakehost, HOSTLEN + 1);
      /* Inherit the session's sessid so this alias's cli_session_id
       * agrees with the primary's and with the bouncer session record. */
      presence_purge_session(cli_session_id(alias));
      client_set_session_id(alias, sessid);
      SetBouncerAlias(alias);
      if (IsHiddenHost(primary))
        SetHiddenHost(alias);
      cli_lastnick(alias) = cli_lastnick(primary);
      /* Copy user mode flags from primary (oper, wallops, invisible, etc.) */
      bounce_copy_umodes(primary, alias);

      /* An alias another server introduced is counted nowhere here (a BX C
       * for a new one counts nothing either): the user its N counted --
       * a registered user, announced, in its server's count -- gives every
       * count up, and its exit as an alias releases nothing more. */
      bounce_count_converted(alias, &was, original_server, "convert");
    }
    goto track_alias;
  }

  /* Create a remote client sharing the alias server's connection */
  alias = make_client(alias_server, STAT_UNKNOWN);
  if (!alias)
    goto forward;

  user = make_user(alias);
  if (!user)
    goto forward;

  /* Copy identity from primary */
  ircd_strncpy(cli_name(alias), cli_name(primary), NICKLEN + 1);
  ircd_strncpy(user->username, cli_user(primary)->username, USERLEN + 1);
  ircd_strncpy(user->host, cli_user(primary)->host, HOSTLEN + 1);
  ircd_strncpy(user->realhost, cli_user(primary)->realhost, HOSTLEN + 1);
  ircd_strncpy(cli_info(alias), cli_info(primary), REALLEN + 1);
  ircd_strncpy(user->account, account, ACCOUNTLEN + 1);
  user->acc_create = cli_user(primary)->acc_create;
  ircd_strncpy(user->kc_id, cli_user(primary)->kc_id, sizeof(user->kc_id));
  user->server = alias_server;
  user->alias_primary = primary;   /* alias-primary-write: allowed (BX C, another server's alias) */

  /* Copy IP and cloaked/fake host from primary */
  memcpy(&cli_ip(alias), &cli_ip(primary), sizeof(cli_ip(alias)));
  ircd_strncpy(user->cloakip, cli_user(primary)->cloakip, HOSTLEN + 1);
  ircd_strncpy(user->cloakhost, cli_user(primary)->cloakhost, HOSTLEN + 1);
  ircd_strncpy(user->fakehost, cli_user(primary)->fakehost, HOSTLEN + 1);

  /* Inherit the session's sessid so this alias's cli_session_id agrees
   * with the primary's and with the bouncer session record.  Remote
   * aliases share the alias_server's Connection (from != NULL path in
   * make_client), so cli_session_id was not minted at allocation — we
   * populate it explicitly from the BX C-announced sessid here. */
  presence_purge_session(cli_session_id(alias));
  client_set_session_id(alias, sessid);

  /* Register in P10 numeric space — NOT in nick hash */
  SetRemoteNumNick(alias, alias_numeric);

  /* Set client state.
   * Do NOT set cli_handler here — the remote alias shares the server
   * link's Connection, so cli_handler(alias) would overwrite
   * con_handler on the server link (SERVER_HANDLER → CLIENT_HANDLER),
   * causing all subsequent S2S messages to dispatch through CLIENT
   * handlers (crash: m_privmsg asserts cptr==sptr). */
  SetUser(alias);
  SetAccount(alias);
  if (IsHiddenHost(primary))
    SetHiddenHost(alias);
  SetBouncerAlias(alias);
  cli_lastnick(alias) = cli_lastnick(primary);
  /* Copy user mode flags from primary (oper, wallops, invisible, etc.) */
  bounce_copy_umodes(primary, alias);

  /* Add to global client list */
  add_client_to_list(alias);

track_alias:

  /* This line is the answer a decline waits for (bounce_relay_declined()):
   * the declined client is the primary's device here from now on. */
  relay_declined_settled(primary, alias_numeric);

  /* Apply mode string from BX C if present — overrides modes copied from
   * the local view of the primary, which may be stale or incomplete.
   * e.g. alias created on originating server after /OPER, but the
   * primary on this server hasn't received the mode change yet. */
  if (alias_modes && *alias_modes)
    user_apply_umode_str(alias, alias_modes);

  /* ... and the primary's privileges, on this copy too: the device may be
   * the session's primary one day (bounce_copy_privs()). */
  bounce_copy_privs(primary, alias);
  /* A plaintext device keeps no +Z membership it held as a face (a
   * demote's, #165): its own server drops it there as here. */
  sslonly_drop_device_memberships(alias);

  /* Track the alias in its session's record (a re-filed alias has its
   * record chosen above), once. */
  if (!refiled)
    session = bxc_filing_record(account, sessid, primary, alias_numeric);
  if (session && !session_roster_has(session, alias))
    /* Another server's device starts at the session's last activity, read
     * before it is filed -- never "now": nothing here knows whether its
     * connect was activity (a declared-away one is not); 0 (unknown) when
     * the session's is unknown.  Its server says its real time right
     * behind this line (BX U la=), and the merge raises it
     * (bounce_peer_device_first_active()). */
    session_roster_add(session, alias_numeric, alias_profile,
                       (time_t)bounce_peer_device_first_active(
                         (long)bounce_session_last_active(session),
                         (long)CurrentTime));

  /* Add alias to each of the primary's channels with CHFL_ALIAS */
  if (chanlist && *chanlist) {
    Debug((DEBUG_INFO, "BX C: chanlist='%s' for alias %s primary %s",
           chanlist, alias_numeric, primary_numeric));
    chan_copy = MyMalloc(strlen(chanlist) + 1);
    strcpy(chan_copy, chanlist);
    for (chan_name = ircd_strtok(&chan_tok, chan_copy, " ");
         chan_name;
         chan_name = ircd_strtok(&chan_tok, NULL, " ")) {
      struct Channel *chptr;
      const char *chan_msgid = NULL;
      char *at;
      /* Per redesign F.2: each token is "<chan>" or "<chan>@<msgid>".
       * Split on '@' to separate channel name from optional msgid. */
      at = strchr(chan_name, '@');
      if (at) {
        *at = '\0';
        chan_msgid = at + 1;
      }
      chptr = FindChannel(chan_name);
      if (!chptr) {
        Debug((DEBUG_INFO, "BX C: channel '%s' not found on this server", chan_name));
        continue;
      }
      if (!find_member_link(chptr, primary)) {
        Debug((DEBUG_INFO, "BX C: primary %s (%s) not in channel %s",
               primary_numeric, cli_name(primary), chan_name));
        continue;
      }
      /* A known alias (announced again) is in it already. */
      if (find_member_link(chptr, alias))
        continue;
      /* Another server's device is never in a local (&) channel of ours
       * (W3 12c-3 fix 2, I-1): a list naming one names the sender's own. */
      if (!MyConnect(alias) && IsLocalChannel(chptr->chname))
        continue;
      /* Skip +Z channels for non-TLS aliases */
      if ((chptr->mode.exmode & EXMODE_SSLONLY) && !IsSSL(alias)) {
        Debug((DEBUG_INFO, "BX C: skipping +Z channel %s (alias not SSL)", chan_name));
        continue;
      }
      /* Copy primary's channel mode flags so alias inherits op/voice status */
      {
        struct Membership *pmem = find_member_link(chptr, primary);
        struct Membership *amem;
        unsigned int aflags = CHFL_ALIAS;
        unsigned short aoplevel = MAXOPLEVEL;
        if (pmem) {
          aflags |= (pmem->status & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE));
          aoplevel = OpLevel(pmem);
        }
        add_user_to_channel(chptr, alias, aflags, aoplevel);
        /* Single-msgid invariant: alias's Membership inherits the JOIN
         * msgid that rode along on the BX C wire (or, if absent, falls
         * back to the primary's local membership msgid). */
        amem = find_member_link(chptr, alias);
        if (amem) {
          if (chan_msgid && *chan_msgid) {
            ircd_strncpy(amem->join_msgid, chan_msgid,
                         sizeof(amem->join_msgid));
          } else if (pmem && pmem->join_msgid[0]) {
            memcpy(amem->join_msgid, pmem->join_msgid,
                   sizeof(amem->join_msgid));
          }
          if (pmem && pmem->join_tv.tv_sec)
            amem->join_tv = pmem->join_tv;
        }
      }
      Debug((DEBUG_INFO, "BX C: added alias %s to channel %s msgid=%s (members=%d aliases=%d)",
             alias_numeric, chan_name,
             chan_msgid ? chan_msgid : "(none)",
             chptr->users, chptr->aliases));
    }
    MyFree(chan_copy);
  } else {
    Debug((DEBUG_INFO, "BX C: empty chanlist for alias %s", alias_numeric));
  }

  /* ... and every other channel its primary is in here: the list may be
   * cut (ruling W3-T12c-3-e).  A new alias, a re-filed one and a face
   * converted in place alike. */
  {
    int mirrored = bxc_mirror_primary_channels(alias, primary);

    if (mirrored)
      log_write(LS_USER, L_INFO, 0, "BX C: alias %s (%s) of %s is also filed "
                "in %d channel%s of its primary here that the line does not "
                "list", alias_numeric, cli_name(alias), cli_name(primary),
                mirrored, mirrored == 1 ? "" : "s");
  }

  /* The primary is ours: the alias's server learns the session's server
   * notice mask (and so +s) from us -- the only server that knows it.
   * Toward the alias, i.e. back over cptr (this used to go to every link
   * BUT cptr and never arrived), and before the session move below
   * promotes the alias and retires a held ghost, whose own mask
   * close_connection() zeroed: bounce_member_snomask() reads the saved
   * one for it. */
  if (MyUser(primary) && session) {
    int known;
    unsigned int mask = bounce_member_snomask(primary, session, &known);
    if (known && (!session->hs_snomask_known || session->hs_snomask != mask)) {
      /* A live primary whose mask was never synced (+s set before the
       * session existed): the session takes it now, stamped here. */
      session->hs_snomask = mask;
      session->hs_snomask_known = 1;
      bounce_stamp_snomask(session);
    }
    if (known && mask)
      bounce_send_member_snomask(alias, session);
  }

  /* The primary is ours: what its server says once more at the attach
   * (its clock, the figures of its hold). */
  bounce_device_filed_restate(session, primary);

  /* The primary is ours: we decide the session's away with the device in
   * it (W3 Task 16, (c)) -- when we know the device's own state: a device
   * re-filed or a face converted in place, whose server reported it
   * before.  A new device's own state comes right behind its BX C (BX U
   * aw=), and that line decides: deciding now, on a device we know
   * nothing of, would count it as looking and show an away user present
   * for one line when it attached away or with AWAY *.  Its event keeps
   * the time it had, so after a relink the text shown changes only for a
   * newer event (fix round 2). */
  if (session && MyConnect(primary) && cli_user(alias)
      && cli_user(alias)->own_away_known)
    session_away_decide(session, NULL);

  Debug((DEBUG_INFO, "BX C: created alias %s for primary %s (%s)",
         alias_numeric, primary_numeric, cli_name(primary)));

forward:
  /* Forward to other servers — include modes if present */
  if (alias_modes && *alias_modes)
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                          "C %s %s %s %s %s :%s",
                          primary_numeric, alias_numeric, account, sessid,
                          alias_modes, chanlist);
  else
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                          "C %s %s %s %s :%s",
                          primary_numeric, alias_numeric, account, sessid, chanlist);

  /* Nothing goes to the legacy links here.  An alias they never knew
   * (introduced by BX C alone) changes nothing of theirs; a client they
   * knew by its N, converted in place above, left them with a QUIT. */

  /* Session move: if the primary is a local HOLDING ghost, promote the
   * alias to primary BEFORE exiting the ghost.  This ensures the ghost's
   * channels are silently removed by promote (remove_user_from_all_channels)
   * while hs_client still points to the ghost.  After promote, the ghost
   * has no channels, so exit_one_client sends no visible QUIT.
   *
   * Wire ordering: BX C (forwarded above) → BX P + BS T (from promote)
   * → ghost exits with FLAG_BOUNCER_INTERNAL_DESTROY (no S2S D token).
   * Result: other IRC clients see no QUIT/JOIN — seamless transfer.
   *
   * FLAG_BOUNCER_INTERNAL_DESTROY is gated on promote success: if
   * promote returns nonzero, no BX P went out and exit_client's Q
   * broadcast must fire so peers can clean up the held-ghost phantom.
   *
   * Bouncer-internal-destroy flag rather than FLAG_KILLED: this is
   * internal cleanup, not a network KILL.  Per invariant #12, network
   * KILL would end the entire session which is wrong for a successful
   * session-move. */
  if (session && session->hs_state == BOUNCE_HOLDING
      && primary && MyConnect(primary) && IsBouncerHold(primary)) {
    Debug((DEBUG_INFO, "BX C: session move — promoting alias, retiring ghost %s",
           cli_name(primary)));
    if (bounce_promote_alias(session, 0) == 0) {
      SetBouncerInternalDestroy(primary);
      exit_client(primary, primary, &me, "Session transferred");
    } else {
      /* Nothing took over: the ghost stays held, and its hold's end
       * promotes or ends the session (an exit here would leave the
       * record with no primary and no timer). */
      Debug((DEBUG_INFO, "BX C: session move found no alias to promote; "
             "ghost %s stays held", cli_name(primary)));
    }
  }

  /* Drain any BX subcommands that were deferred waiting for this
   * alias's BX C.  alias_numeric here is the full YYXXX as it was
   * encoded on the wire — same form the deferred entries were
   * keyed by. */
  drain_pending_bx_for_alias(alias_numeric);

  return 0;
}

/* ---------------------------------------------------------------- */
/* BX X: Destroy alias                                               */
/* ---------------------------------------------------------------- */

/** Remove an alias from the session replica's hs_aliases[] array.
 * Walks all sessions for the primary's account to find the matching entry.
 */
void bounce_alias_untrack(struct Client *alias)
{
  struct AccountSessions *as;
  struct BouncerSession *session;
  char full_numeric[6];
  int i;

  /* Free any buffered BX M batches addressed to this alias.  Without
   * this, mid-batch alias destruction (alias quits between BX M+ and
   * BX M-) leaves the slot pinned until the next link-drop sweep or
   * MAXCONNECTIONS pressure. */
  s2s_bxm_cleanup_alias(alias);

  /* Use alias's own account — avoids use-after-free on cli_alias_primary
   * when the primary has already been freed (SQUIT ordering). */
  if (!IsAccount(alias))
    return;

  as = bounce_find_by_account(cli_user(alias)->account);
  if (!as)
    return;

  /* Reconstruct full YYXXX numeric: cli_yxx(server)=YY + cli_yxx(alias)=XXX */
  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(alias)->server), cli_yxx(alias));

  for (session = as->as_sessions; session; session = session->hs_anext) {
    for (i = 0; i < session->hs_alias_count; i++) {
      if (0 == strcmp(session->hs_aliases[i].ba_numeric, full_numeric)) {
        /* Shift remaining entries down */
        if (i < session->hs_alias_count - 1)
          memmove(&session->hs_aliases[i], &session->hs_aliases[i + 1],
                  (session->hs_alias_count - 1 - i) * sizeof(struct BounceAlias));
        session->hs_alias_count--;
        /* Persist the updated (shrunk) roster.  Alias is no longer
         * tracked; on next restart the session won't expect it. */
        bounce_db_put(session);
        /* Membership shrunk — re-aggregate effective away. A present
         * alias departing may flip the session back to away (if all
         * remaining connections are away). */
        bounce_recompute_session_away(session);
        return;
      }
    }
  }
}

/** Handle BX X (Destroy Alias).
 *
 * Wire format: <server> BX X <alias_numeric>
 *
 * Removes the alias Client from all channels and destroys it.
 * Unlike normal client exit, aliases are torn down silently:
 * no QUIT to channels, no chathistory events, no IPcheck, no nick hash.
 */
static int bounce_alias_destroy(struct Client *cptr, struct Client *sptr,
                                int parc, char *parv[])
{
  struct Client *target;
  const char *target_numeric;
  int was_alias;
  int target_promoted_from = 0;

  if (parc < 3)
    return protocol_violation(sptr, "BX X requires client numeric");

  target_numeric = parv[2];
  target = bx_find_user_strict(target_numeric);

  /* BX X is the silent-destroy command for any bouncer-managed client:
   * alias or held ghost.  The two are distinguishable on the originating
   * server (IsBouncerAlias vs IsBouncerHold are local-only flags), but
   * over the wire BX X is just "destroy this numeric without firing a
   * user-visible QUIT."  Receiving peers may not have either flag set
   * (held ghosts arrive via burst N as regular remote users — the flag
   * is local to the originating server only); the only check we can
   * meaningfully do here is that the numeric resolves to a Client. */
  if (!target) {
    Debug((DEBUG_INFO, "BX X: client %s not found", target_numeric));
    goto forward;
  }

  was_alias = IsBouncerAlias(target);

  /* A successor pair (the same-link successor rule): the server that
   * merged the two lets go of the client the successor stands beside,
   * with no BX C.  Two ways there, told apart by what our record says of
   * that client:
   *  - a held ghost (the record is held: its server said BS D) yielded.
   *    Nothing is handed over: the ghost leaves silently, with its
   *    channels, as it did there;
   *  - a live client was made the successor's alias there, its channels
   *    given to the successor, and the demote could not finish (the
   *    connection was already going), so the alias's exit is the only
   *    line.  The successor takes the channels here as it took them
   *    there.
   * Either way the record's primary is the successor and our own devices
   * follow it -- before the other goes, and before the decision below
   * could read it as a primary leaving with nobody to take over.  The
   * legacy links hold the successor's face since its N: no QUIT. */
  if (!was_alias) {
    struct BouncerSession *pair = successor_pair(target, NULL);

    if (pair) {
      int held = pair->hs_state == BOUNCE_HOLDING;

      log_write(LS_USER, L_INFO, 0, "Bouncer successor: %s lets go of %s "
                "(%s), %s %s%s, session %s of %s",
                cli_name(sptr), target_numeric, cli_name(target),
                held ? "a held ghost that yielded to"
                     : "whose channels go to",
                cli_yxx(cli_user(pair->hs_succ_new)->server),
                cli_yxx(pair->hs_succ_new), pair->hs_sessid,
                pair->hs_account);
      if (!held)
        successor_take_channels(target, pair->hs_succ_new);
      successor_settle(pair);
      target_promoted_from = 1;   /* the links' face is the successor's */
    }
  }

  /* A BX X removing the primary of one of our records, not an alias: the
   * device's own exit that crossed a promote making it the primary (its
   * server sent the BX X before it heard the BX P).  The server whose
   * promote made it the primary decides (user, 2026-10-27: clean up and
   * accept the loss): another device of the session's own copy takes
   * over -- now, while the face legacy links hold is still here to be
   * renumbered -- else the session ends, and the device leaves here as
   * a session's end does.  Any other server leaves its record to that
   * one. */
  if (!was_alias) {
    struct BouncerSession *ps = bounce_get_session(target);

    if (ps && ps->hs_client == target) {
      int handed = ps->hs_handoff[0] && 0 == strcmp(ps->hs_handoff, target_numeric);
      int active = ps->hs_state == BOUNCE_ACTIVE;
      /* The end we returned to that device (its server asked for it just
       * before the exit), noted for this path: it ends the session, by
       * its kind and reason (W3 12c-4).  A DETACH is refused here as our
       * own command would be, and today's decision stands. */
      int noted = ps->hs_end_noted;

      if (handed && active && noted
          && bounce_end_refused(ps->hs_end_note_how, ps->hs_enforced)) {
        log_write(LS_USER, L_INFO, 0, "BX X: %s removes %s (%s), the device "
                  "our promote made the primary of %s's session %s: the end "
                  "it asked for (%s), returned to it, is refused here, a "
                  "connection here on a class that enforces persistence "
                  "holds it", cli_name(sptr), target_numeric,
                  cli_name(target), ps->hs_account, ps->hs_sessid,
                  member_end_name(ps->hs_end_note_how));
        noted = 0;
      }
      switch (bounce_crossed_bxx_action(handed, active,
                                        session_own_alias_count(ps), noted)) {
      case BOUNCE_CROSSED_END_NOTED:
      {
        enum bounce_member_end how = ps->hs_end_note_how;
        char reason[sizeof(ps->hs_end_note_reason)];
        const char *why;

        ircd_strncpy(reason, ps->hs_end_note_reason, sizeof(reason));
        why = how == BOUNCE_MEMBER_END_RESET && reason[0]
              ? reason : "Bouncer session ended";
        log_write(LS_USER, L_INFO, 0, "BX X: %s removes %s (%s), the device "
                  "our promote made the primary of %s's session %s: its exit "
                  "crossed the promote; the end it asked for (%s), returned "
                  "to it, ends the session", cli_name(sptr), target_numeric,
                  cli_name(target), ps->hs_account, ps->hs_sessid,
                  member_end_name(how));
        /* Its side effects, which the device's server left to the holder:
         * addressed by the account, as the primary is leaving. */
        bounce_end_apply_side_effects(ps, how, 1);
        /* The session ends by that end: every device of ours that follows
         * the primary goes with it (a reset: every device, everywhere,
         * bounce_kill_session()), BS X, the record.  The primary is
         * another server's (REMOTE): never exited there; its own server
         * let it go already, and it leaves below. */
        bounce_end_here(ps, NULL, cptr, how, reason);
        ps = NULL;
        /* Then as the crossed END below: no record may name the device as
         * its primary when its FLAG_KILLED exit runs; our users and the
         * legacy links that know its face see it quit, with the reset's
         * (the ban's) reason. */
        bounce_null_hs_client_pointing_at(target);
        assert(!record_names_primary(target));
        bounce_legacy_face_change(target, NULL, cptr, NULL, why);
        SetFlag(target, FLAG_KILLED);
        exit_client(cptr, target, sptr, why);
        goto forward;
      }
      case BOUNCE_CROSSED_PROMOTE:
        if (bounce_promote_alias(ps, 0) == 0) {
          log_write(LS_USER, L_INFO, 0, "BX X: %s removes %s (%s), the "
                    "device our promote made the primary of %s's session "
                    "%s: its exit crossed the promote; device %s takes over",
                    cli_name(sptr), target_numeric, cli_name(target),
                    ps->hs_account, ps->hs_sessid,
                    ps->hs_client ? cli_name(ps->hs_client) : "?");
          /* The BX P renumbered the face for every link, legacy ones
           * included: the old face goes here silently. */
          target_promoted_from = 1;
          break;
        }
        /* No device could take over after all: the session ends. */
        /* fall through */
      case BOUNCE_CROSSED_END:
        log_write(LS_USER, L_INFO, 0, "BX X: %s removes %s (%s), the device "
                  "our promote made the primary of %s's session %s: its exit "
                  "crossed the promote, and no device of the session is "
                  "left; the session ends", cli_name(sptr), target_numeric,
                  cli_name(target), ps->hs_account, ps->hs_sessid);
        ps->hs_client = NULL;
        bounce_broadcast(ps, 'X', NULL);
        bounce_destroy(ps);
        /* The order is load-bearing: no record may name the device as
         * its primary when the FLAG_KILLED exit below runs, or
         * exit_one_client() would take it for a KILL of that session and
         * tear the whole session down.  This record is gone; any other
         * that names it lets go of it first. */
        bounce_null_hs_client_pointing_at(target);
        assert(!record_names_primary(target));
        /* The device leaves visibly: our users see the user quit (one
         * msgid for the QUIT and its history row), WATCH and MONITOR see
         * it go, and the legacy links that know its face get its QUIT.
         * Its own server let it go already: no QUIT toward the network
         * (FLAG_KILLED, as for a client a KILL from elsewhere removes).
         * The exit releases its counts; the teardown below is skipped. */
        bounce_legacy_face_change(target, NULL, cptr, NULL,
                                  "Bouncer session ended");
        SetFlag(target, FLAG_KILLED);
        exit_client(cptr, target, sptr, "Bouncer session ended");
        goto forward;
      case BOUNCE_CROSSED_LEAVE:
        log_write(LS_USER, L_INFO, 0, "BX X: %s removes %s (%s), the primary "
                  "of %s's session %s here (%s), which is not an alias: the "
                  "record is left with no primary, for the server that "
                  "promoted it", cli_name(sptr), target_numeric,
                  cli_name(target), ps->hs_account, ps->hs_sessid,
                  ps->hs_state == BOUNCE_HOLDING ? "holding" : "active");
        break;
      }
    }
  }

  /* A held ghost (or any N-introduced client) goes silently here and on
   * every aware link, but a legacy link learned it by N and gets no BX
   * X: the forward below is aware-only, and a legacy server would drop
   * it anyway.  Retract the face toward the legacy links that know it,
   * while it still has its numeric.  An alias was never N-introduced.
   * A face a promote just renumbered is no longer the links' face. */
  if (!was_alias && !target_promoted_from)
    bounce_legacy_face_change(target, bounce_get_session(target), cptr, NULL,
                              "Bouncer session moved");

  /* F-DS1: on the alias's OWNING server, BX X targets our OWN local
   * alias (MyConnect, real socket) — not a remote stub.  The bare
   * removal below assumed the target was always remote and left the
   * fd-indexed LocalClientArray slot dangling at a soon-to-be-pooled
   * Client (which then crashes every LocalClientArray walk — the send.c
   * WALL_ broadcast / DESYNCH loops NULL-deref con_client), and also
   * leaked the IPcheck entry and the local-client / oper / invis counts.
   * Mirror the canonical local-alias teardown (the exit_one_client
   * IsBouncerAlias branch in s_misc.c): release accounting, then
   * close_connection() to clear the array slot, shut the socket and
   * queue the Connection free.
   *
   * The counts are released as exit_one_client releases them: the
   * client of ours by Count_clientdisconnects; another server's client
   * that is not an alias -- a held ghost, which its server introduced by
   * N like any user of its own -- by Count_remoteclientquits; another
   * server's alias holds none (BX C counted nothing, and a client
   * converted into one gave its counts up then).  Without the remote
   * branch a held ghost a peer ends this way stays counted here, in
   * clients, announced_clients and its server's MAP line.
   * userstats_count_clear is flag-keyed: a no-op for an uncounted alias. */
  if (MyConnect(target)) {
    if (IsIPChecked(target))
      IPcheck_disconnect(target);
    Count_clientdisconnects(target, UserStats);
  } else if (!was_alias) {
    Count_remoteclientquits(UserStats, target);
  }
  userstats_count_clear(target);
  if (MyUser(target)) {
    del_list_watch(target);
    /* Its catch-up goes with it, as on exit_client's path (s_misc.c),
     * which this one does not take. */
    replay_forget(target);
  }
  if (MyConnect(target)) {
    /* A device of ours whose session ended elsewhere: its socket is told
     * why before it closes, as exit_client() tells every local client.
     * BX X carries no reason; the session's end is the one there is.
     * close_connection() sends a WebSocket's Close after the ERROR. */
    if ((IsUser(target) || IsUserPort(target)) && !IsDead(target)
        && cli_fd(target) >= 0) {
      if (IsWebSocket(target))
        websocket_set_close(target, 1000, "Bouncer session ended");
      sendrawto_one(target, MSG_ERROR " :Closing Link: %s by %s (%s)",
                    cli_name(target), cli_name(&his), "Bouncer session ended");
    }
    close_connection(target);
  }

  Debug((DEBUG_INFO, "BX X: destroying %s %s (%s)%s%s",
         was_alias ? "alias" : "client",
         target_numeric, cli_name(target),
         was_alias && cli_alias_primary(target) ? " for primary " : "",
         was_alias && cli_alias_primary(target)
           ? cli_name(cli_alias_primary(target)) : ""));

  /* Alias-only: remove from session replica tracking.  Held ghosts
   * aren't tracked in hs_aliases. */
  if (was_alias)
    bounce_alias_untrack(target);

  /* Remove from all channels silently.
   * Note: counter behavior (users vs aliases) is symmetrically wrong
   * here and in BX C until counter guards are added to
   * add_user_to_channel/remove_member_from_channel. */
  remove_user_from_all_channels(target);

  /* Held ghosts ARE in the nick hash (introduced via N); aliases are not.
   * hRemClient is needed for ghosts, harmless extra for aliases (returns
   * an error code we don't act on). */
  if (!was_alias)
    hRemClient(target);

  /* Remove from P10 numeric space */
  RemoveYXXClient(cli_user(target)->server, cli_yxx(target));

  /* Remove from global client list — frees User and Client structs. */
  remove_client_from_list(target);

forward:
  sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                        "X %s", target_numeric);
  return 0;
}

/* ---------------------------------------------------------------- */
/* BX W: a device's nick request, to the one writer                  */
/* ---------------------------------------------------------------- */

/** How long a returned request (BX W ... R) may take to come back to the
 * device that made it and still be applied. */
#define NICK_ASK_RETURN_WINDOW 60

/** Seconds between two reports of BX W violations from one link. */
#define NICK_REQUEST_ALARM_GAP 60

/** Whether a BX W line is well formed: a five-character device numeric,
 * a nick that is a valid nick here as it stands (no space, not cut), a TS
 * of digits only, and nothing after it but an optional "R".  Checked
 * before the line is judged or forwarded, so a line that would split
 * differently at the next hop never travels. */
static int nick_request_well_formed(int parc, char *parv[])
{
  char nick[NICKLEN + 2];
  const char *p;

  if (parc > 6 || (parc == 6 && strcmp(parv[5], "R")))
    return 0;
  if (strlen(parv[2]) != 5 || strchr(parv[2], ' '))
    return 0;
  if (!*parv[3] || strlen(parv[3]) > NICKLEN || strchr(parv[3], ' '))
    return 0;
  ircd_strncpy(nick, parv[3], sizeof(nick));
  if (!do_nick_name(nick) || strcmp(nick, parv[3]))
    return 0;
  if (!*parv[4])
    return 0;
  for (p = parv[4]; *p; p++)
    if (!IsDigit(*p))
      return 0;
  return 1;
}

/** Report a BX W violation by the server behind @a link: always to the
 * log, to opers (DESYNCH) at most once a minute per link, with the count
 * of those left unreported since. */
static void nick_request_violation(struct Client *link, const char *what)
{
  struct Server *sv = cli_serv(link);

  log_write(LS_USER, L_WARNING, 0, "Bouncer: %s (via %s)", what,
            cli_name(link));
  if (!sv)
    return;
  if (sv->nickreq_alarm && CurrentTime - sv->nickreq_alarm < NICK_REQUEST_ALARM_GAP) {
    sv->nickreq_quiet++;
    return;
  }
  if (sv->nickreq_quiet)
    protocol_violation(link, "%s (and %u more BX W violation%s from this "
                       "link since the last report)", what, sv->nickreq_quiet,
                       sv->nickreq_quiet == 1 ? "" : "s");
  else
    protocol_violation(link, "%s", what);
  sv->nickreq_alarm = CurrentTime;
  sv->nickreq_quiet = 0;
}

/** Handle BX W (a bouncer device's nick request).
 *
 * Wire format: <device's server> BX W <device YYXXX> <nick> <ts>
 *              <returning server> BX W <device YYXXX> <nick> <ts> R
 *
 * The primary's server is the one writer of its session user's nick.  A
 * device's server sends the request toward the primary only when every
 * server on the way announced SERVER flag N (nick_writer_route()), and
 * renames nothing itself.  What a linked server can cause with it: a
 * rename of a session primary of ours, asked for by one of that
 * session's own devices on the sending server (its own numeric, behind
 * the link the line came over), judged by every rule a NICK of that
 * primary meets here (bans, its NICKDELAY, a nick held, juped or invalid
 * here: refused, never a KILL); or, marked R, the return of a request one
 * of OUR devices made itself (its nick and TS, kept on its own
 * Connection, recent) after that device was promoted -- applied as its
 * own NICK.  It cannot rename any other client: a request naming a client
 * of ours, a device of another server or one behind another link, or a
 * return we never asked for, is a protocol violation, dropped and
 * reported to opers (nick_request_action()).
 */
static int bounce_nick_request(struct Client *cptr, struct Client *sptr,
                               int parc, char *parv[])
{
  struct nick_request_facts f;
  struct Client *dev, *primary = NULL;
  struct BouncerSession *s;

  /* Cut short: an older fork server forwards an unknown BX subcommand
   * as its letter alone.  Nothing to judge, nothing to alarm. */
  if (parc < 5) {
    log_write(LS_USER, L_INFO, 0, "Bouncer: BX W with %d parameter(s) from "
              "%s dropped", parc - 2, cli_name(sptr));
    return 0;
  }
  if (!nick_request_well_formed(parc, parv)) {
    char what[BUFSIZE];
    ircd_snprintf(0, what, sizeof(what), "malformed BX W from %s (%s %s %s%s%s)",
                  cli_name(sptr), parv[2], parv[3], parv[4],
                  parc > 5 ? " " : "", parc > 5 ? parv[5] : "");
    nick_request_violation(cptr, what);
    return 0;
  }

  memset(&f, 0, sizeof(f));
  dev = bx_find_user_strict(parv[2]);
  if (dev && (!IsUser(dev) || !cli_user(dev)))
    dev = NULL;
  f.found = (dev != NULL);
  f.is_return = (parc > 5 && 0 == strcmp(parv[5], "R"));
  if (dev) {
    f.device_ours = MyUser(dev);
    f.is_alias = IsBouncerAlias(dev) && cli_alias_primary(dev);
    if (f.is_alias) {
      primary = cli_alias_primary(dev);
      f.primary_ours = MyUser(primary);
      f.primary_dir_is_link = (cli_from(primary) == cptr);
    }
    f.device_dir_is_link = (cli_from(dev) == cptr);
    f.source_is_device_server = IsServer(sptr) && cli_user(dev)->server == sptr;
    if (f.device_ours) {
      s = bounce_get_session(dev);
      f.session_primary_ours = (s && s->hs_client == dev);
      f.return_link_ok = (0 == strcmp(cli_nickask_link(dev), cli_yxx(cptr)));
      f.asked_here = cli_nickask_ts(dev)
                     && cli_nickask_ts(dev) == (time_t)strtoul(parv[4], NULL, 10)
                     && 0 == strcmp(cli_nickask(dev), parv[3])
                     && TStime() - cli_nickask_ts(dev) <= NICK_ASK_RETURN_WINDOW;
    }
  }

  switch (nick_request_action(&f)) {
  case NICK_REQUEST_WRITE_DEVICE:
    return nick_device_request(cptr, primary, dev, parv[3], parv[4], 1);
  case NICK_REQUEST_WRITE_OWN: {
    /* Our own device's request, back after it was promoted here: its own
     * NICK, with every check a local NICK gets. */
    char *own[3];
    char asked[NICKLEN + 1];
    /* The nick this device asked for, as it asked: never the returning
     * peer's text (exact match above; a peer cannot change the case). */
    ircd_strncpy(asked, cli_nickask(dev), sizeof(asked));
    time_t next;
    int rc;
    cli_nickask_ts(dev) = 0;
    own[0] = cli_name(dev);
    own[1] = asked;
    own[2] = NULL;
    /* NICKDELAY was charged on this device's own Connection when it asked
     * (nick_device_ask()); applying the request does not charge it again.
     * Its budget comes out exactly as the asking left it: no rename is
     * ever free, none is paid twice. */
    next = cli_nextnick(dev);
    cli_nextnick(dev) = 0;
    rc = m_nick(dev, dev, 2, own);
    cli_nextnick(dev) = next;
    return rc;
  }
  case NICK_REQUEST_FORWARD:
    if (f.is_return)
      sendcmdto_one(sptr, CMD_BOUNCER_TRANSFER, cli_from(dev), "W %s %s %s R",
                    parv[2], parv[3], parv[4]);
    else
      sendcmdto_one(sptr, CMD_BOUNCER_TRANSFER, cli_from(primary), "W %s %s %s",
                    parv[2], parv[3], parv[4]);
    return 0;
  case NICK_REQUEST_RETURN:
    log_write(LS_USER, L_INFO, 0, "Bouncer: BX W for %s (%s) from %s "
              "returned: the device was promoted on that side", parv[2],
              parv[3], cli_name(sptr));
    /* Sourced from us: the sender is on that side, so its own prefix
     * coming back to it would be a fake direction. */
    sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, cptr, "W %s %s %s R",
                  parv[2], parv[3], parv[4]);
    return 0;
  case NICK_REQUEST_REJECT: {
    char what[BUFSIZE];
    ircd_snprintf(0, what, sizeof(what), "BX W%s from %s for %s (%s) to %s "
                  "rejected: not a device of the sender's, or not ours to "
                  "apply", f.is_return ? " R" : "", cli_name(sptr), parv[2],
                  dev ? cli_name(dev) : "?", parv[3]);
    nick_request_violation(cptr, what);
    return 0;
  }
  case NICK_REQUEST_DROP:
  default:
    log_write(LS_USER, L_INFO, 0, "Bouncer: BX W%s for %s (%s) from %s "
              "dropped: %s", f.is_return ? " R" : "", parv[2], parv[3],
              cli_name(sptr),
              !dev ? "no such device here"
              : (f.is_return && f.device_ours && !f.is_alias)
                ? "not its last request, or too late (superseded or delayed)"
              : "its primary is back the way it came (crossed promote)");
    return 0;
  }
}

/* ---------------------------------------------------------------- */
/* BX N: Nick sync                                                   */
/* ---------------------------------------------------------------- */

/** Handle BX N (Nick Sync).
 *
 * Wire format: <server> BX N <primary_numeric> <new_nick> <ts>
 *
 * Updates all aliases of the primary to match the new nick.
 */
static int bounce_alias_nicksync(struct Client *cptr, struct Client *sptr,
                                 int parc, char *parv[])
{
  struct Client *primary;
  const char *primary_numeric;
  const char *new_nick;
  struct AccountSessions *as;
  struct BouncerSession *session;
  int i;

  if (parc < 5)
    return protocol_violation(sptr, "BX N requires 3 parameters");

  primary_numeric = parv[2];
  new_nick = parv[3];
  /* parv[4] = ts (for collision resolution) */

  primary = bx_find_user_strict(primary_numeric);
  if (!primary || !IsAccount(primary))
    goto forward;

  /* Find all aliases of this primary and update their nicks.
   * Aliases are NOT in the nick hash, so no hRemClient/hAddClient needed. */
  as = bounce_find_by_account(cli_user(primary)->account);
  if (!as)
    goto forward;

  for (session = as->as_sessions; session; session = session->hs_anext) {
    for (i = 0; i < session->hs_alias_count; i++) {
      struct Client *alias = findNUser(session->hs_aliases[i].ba_numeric);
      if (alias && IsBouncerAlias(alias) && cli_alias_primary(alias) == primary) {
        /* If the alias is on our server, notify its socket BEFORE we
         * overwrite cli_name — same lockstep echo as the local-rename
         * pass in set_nick_name (s_user.c).  Without this, an alias
         * whose remote primary rules over the rename sees no signal of
         * its own nick change and the client UI drifts.  Only when it is
         * not already so named: the primary's N comes first on the same
         * link, and set_nick_name()'s device pass has renamed and told it
         * then -- a second NICK here was a duplicate (from the new nick
         * to itself). */
        if (MyConnect(alias) && strcmp(cli_name(alias), new_nick) != 0)
          sendcmdto_one(alias, CMD_NICK, alias, ":%s", new_nick);
        ircd_strncpy(cli_name(alias), new_nick, NICKLEN + 1);
      }
    }
  }

forward:
  sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                        "N %s %s %s", parv[2], parv[3], parv[4]);
  return 0;
}

/* ---------------------------------------------------------------- */
/* BX U: Identity update                                             */
/* ---------------------------------------------------------------- */

/** Handle BX U (Identity Update).
 *
 * Wire format: <server> BX U <alias_numeric> :<field>=<value>
 *
 * Updates an alias's identity fields (host, realname, etc.)  The value is
 * the trailing parameter, so parv[3] is all of it (a realname has spaces);
 * a sender before 1.8 put it in the middle, and only its first word
 * arrived.  Every relay keeps it trailing.
 */
static int bounce_alias_update(struct Client *cptr, struct Client *sptr,
                               int parc, char *parv[])
{
  struct Client *alias;
  const char *alias_numeric;
  const char *field_value;
  char *eq;
  char field[32];
  const char *value;
  int is_replay = bx_drain_in_progress;

  if (parc < 4)
    return protocol_violation(sptr, "BX U requires 2 parameters");

  alias_numeric = parv[2];
  field_value = parv[3];

  /* la=<unix time>: a connection's activity (quiet -> active transition
   * on its own server).  Applies to aliases AND primaries -- the numeric
   * may name a primary, which the alias guard below would otherwise
   * defer forever waiting for a BX C that never comes. */
  /* aw=<0|1|2>[ <text>]: a connection's OWN away state (0 present,
   * 1 away, 2 AWAY *) and, for 1, its own text (W3 Task 16; a sender
   * before it gave the state alone, and an older receiver atoi()s the
   * state and ignores the rest).  Kept on the connection's own User for
   * any user numeric -- it follows the client through a promote, a BX P,
   * a yield or a swap, and arrives in any order with BS A -- so the
   * server holding its session's primary aggregates the session from it,
   * and webpush judges attention by it.  The report carries the event it
   * stands for (its msgid and time; fix round 2), kept with the state, and
   * that server decides again now: the newest event's text shows, and its
   * line reuses the event only on its first showing. */
  if (0 == strncmp(field_value, "aw=", 3)) {
    struct Client *who = bx_find_user_strict(alias_numeric);
    struct bounce_away_report r;
    char ev_msgid[64] = "";
    uint64_t ev_time = cli_s2s_time_ms(cptr);

    ircd_strncpy(ev_msgid, cli_s2s_msgid(cptr), sizeof(ev_msgid));
    /* Onward first, with the report's own msgid and time. */
    if (!is_replay) {
      if (ev_msgid[0]) {
        sendcmdto_set_s2s_tags(ev_time, ev_msgid);
        sendcmdto_want_s2s_tags(1);
      }
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                               "U %s :%s", parv[2], parv[3]);
    }
    if (who && IsUser(who) && !MyConnect(who)
        && bounce_away_parse(field_value + 3, BOUNCE_AWAY_FORM_REPORT, AWAYLEN,
                             &r) != BOUNCE_AWAY_UNKNOWN) {
      /* With the event it stands for (fix round 2: the newest explicit
       * event wins): the report's time tag -- a re-report (a burst, a
       * re-point, a BS A) carries its stored event's -- else now while its
       * server is live, else none (0) while it bursts. */
      uint64_t ms = bounce_away_report_ms(ev_time,
                                          IsServer(sptr) && IsBurstOrBurstAck(sptr),
                                          history_event_time_ms(NULL));

      member_own_away_set(who, &r, ms, ev_time ? ev_msgid : "");
      member_away_changed(who);
    }
    return 0;
  }
  if (0 == strncmp(field_value, "la=", 3)) {
    struct Client *who = bx_find_user_strict(alias_numeric);
    time_t la = (time_t)strtoul(field_value + 3, NULL, 10);
    if (who && IsUser(who) && IsAccount(who) && la > 0) {
      struct AccountSessions *as = bounce_find_by_account(cli_user(who)->account);
      struct BouncerSession *sess;
      int i;
      /* Grow-only, clamped to our clock (bounce_la_merge()): a peer's
       * clock may run ahead, and a future value here would stick. */
      for (sess = as ? as->as_sessions : NULL; sess; sess = sess->hs_anext) {
        if (!IsBouncerAlias(who)) {
          if (sess->hs_client == who)
            sess->hs_last_active =
              (time_t)bounce_la_merge((long)sess->hs_last_active, (long)la,
                                      (long)CurrentTime);
          continue;
        }
        for (i = 0; i < sess->hs_alias_count; i++)
          if (0 == strcmp(sess->hs_aliases[i].ba_numeric, alias_numeric))
            sess->hs_aliases[i].ba_last_active =
              (time_t)bounce_la_merge((long)sess->hs_aliases[i].ba_last_active,
                                      (long)la, (long)CurrentTime);
      }
    }
    goto forward;
  }
  if (0 == strncmp(field_value, "ta=", 3)) {
    /* A session's attached time (bounce_emit_total_active(),
     * bounce_ta_read()).  The closed total only grows, so the larger
     * figure wins whatever the order and whoever says it.  The start of
     * the stretch that is still open is the primary's own server's to
     * say: from that server it replaces what was kept (no second word,
     * an older build's line, is no stretch known), from any other it is
     * not read. */
    struct Client *who = bx_find_user_strict(alias_numeric);
    unsigned long total;
    long since;

    bounce_ta_read(field_value + 3, &total, &since);
    if (who && IsUser(who) && IsAccount(who) && !IsBouncerAlias(who)) {
      struct AccountSessions *as = bounce_find_by_account(cli_user(who)->account);
      struct BouncerSession *sess;
      int its_own = cli_user(who)->server == sptr && !MyConnect(who);
      for (sess = as ? as->as_sessions : NULL; sess; sess = sess->hs_anext) {
        if (!session_figures_named_by(sess, who))
          continue;
        bounce_total_heard(sess, (time_t)total);
        if (its_own) {
          sess->hs_stated_attach_time = (time_t)since;
          ircd_strncpy(sess->hs_stated_attach_for, alias_numeric,
                       sizeof(sess->hs_stated_attach_for));
        }
      }
    }
    goto forward;
  }
  if (0 == strncmp(field_value, "kcid=", 5)) {
    /* The Keycloak user a session belongs to (bounce_emit_session_kc_id).
     * A replica without one takes it; one with a different id keeps its
     * own (never re-tied, user 2026-10-23) and says so. */
    struct Client *who = bx_find_user_strict(alias_numeric);
    const char *id = field_value + 5;
    if (!account_id_valid(id))
      return 0;
    if (who && IsUser(who) && IsAccount(who) && !IsBouncerAlias(who)) {
      struct AccountSessions *as = bounce_find_by_account(cli_user(who)->account);
      struct BouncerSession *sess;
      for (sess = as ? as->as_sessions : NULL; sess; sess = sess->hs_anext) {
        const char *have;
        if (sess->hs_client != who)
          continue;
        have = bounce_session_kc_id(sess);
        if (!sess->hs_kc_id[0] && (!have[0] || !strcmp(have, id))) {
          ircd_strncpy(sess->hs_kc_id, id, sizeof(sess->hs_kc_id));
          bounce_session_fill_member_ids(sess);
          /* Our own copy of a grant made before the id was known goes
           * with it; our user, if it is an oper, stays one. */
          bounce_session_id_taken(sess);
        } else if (strcmp(have, id))
          log_write(LS_USER, L_INFO, 0, "Bouncer: BX U kcid=%s for session %s "
                    "of %s, which belongs to %s: kept", id, sess->hs_sessid,
                    sess->hs_account, have);
      }
      /* The member itself, when it carries none: if no session matched
       * yet (a replica's primary comes with BS A), the id is still known
       * here through it. */
      if (!cli_user(who)->kc_id[0])
        ircd_strncpy(cli_user(who)->kc_id, id, sizeof(cli_user(who)->kc_id));
    }
    goto forward;
  }
  if (0 == strncmp(field_value, "cc=", 3)) {
    /* A session's connection count (bounce_emit_connect_count,
     * bounce_count_heard()), named by the session's primary. */
    struct Client *who = bx_find_user_strict(alias_numeric);
    unsigned int cc = (unsigned int)strtoul(field_value + 3, NULL, 10);
    if (who && IsUser(who) && IsAccount(who) && !IsBouncerAlias(who) && cc > 0) {
      struct AccountSessions *as = bounce_find_by_account(cli_user(who)->account);
      struct BouncerSession *sess;
      int named = 0;
      for (sess = as ? as->as_sessions : NULL; sess; sess = sess->hs_anext)
        if (session_figures_named_by(sess, who)) {
          bounce_count_heard(sess, cc);
          named = 1;
        }
      /* No copy names this user as its primary.  Two senders state a
       * count for a copy that has none yet: a server that announces a
       * session whose primary is another server's (it sends BS C and the
       * count, and no BS A: only the primary's own server names it), and
       * a build from before the count was sent after the BS A (between a
       * burst's BS C and BS A).  The count is then for the copy without
       * a primary that carries the user's own session id (its N's),
       * unless that copy is another Keycloak user's (two sessions kept
       * apart under one id).  A copy whose primary is somebody else is
       * never counted through this user. */
      if (!named && cli_session_id(who)[0])
        for (sess = as ? as->as_sessions : NULL; sess; sess = sess->hs_anext)
          if (!sess->hs_client
              && 0 == strcmp(sess->hs_sessid, cli_session_id(who))
              && !bounce_rebind_kc_conflict(sess->hs_kc_id,
                                            cli_user(who)->kc_id))
            bounce_count_heard(sess, cc);
    }
    goto forward;
  }

  alias = bx_find_user_strict(alias_numeric);
  if (!alias || !IsBouncerAlias(alias)) {
    /* Burst race: defer the local identity update for replay when
     * BX C arrives.  Forward immediately on first arrival so other
     * servers can process; replay skips forward (already broadcast). */
    if (!is_replay)
      defer_bx_for_alias(alias_numeric, cptr, sptr, parc, parv);
    if (!is_replay)
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                            "U %s :%s", parv[2], parv[3]);
    return 0;
  }

  /* Parse field=value */
  eq = strchr(field_value, '=');
  if (!eq)
    goto forward;

  {
    size_t flen = eq - field_value;
    if (flen >= sizeof(field))
      flen = sizeof(field) - 1;
    memcpy(field, field_value, flen);
    field[flen] = '\0';
    value = eq + 1;
  }

  /* Apply update based on field name */
  {
    enum BounceAliasField fid = bounce_alias_field_id(field);
    if (fid == BX_ALIAS_FIELD_UNKNOWN)
      Debug((DEBUG_INFO, "BX U: unknown field '%s' for alias %s",
             field, alias_numeric));
    else
      bounce_apply_alias_field(alias, fid, value);
  }

forward:
  /* Forward only on first arrival.  Replay skips since the original
   * arrival already broadcast — re-running here would duplicate. */
  if (!is_replay)
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                          "U %s :%s", parv[2], parv[3]);
  return 0;
}

/** Handle BX E: deliver a PM echo to a local session member.
 * When a session member sends a PM, the originating server sends BX E to
 * other servers hosting session members so they see the outgoing message.
 *
 * Wire format: <server> BX E <target_nn> <from_nn> <tok> <pm_target> <msgid> :<text>
 *
 * @param[in] cptr Client that sent us the message.
 * @param[in] sptr Original source of message (a server).
 * @param[in] parc Number of arguments.
 * @param[in] parv Argument vector.
 */
static int bounce_alias_echo(struct Client *cptr, struct Client *sptr,
                             int parc, char *parv[])
{
  struct Client *target, *from;
  const char *tok_char, *target_nick, *msgid, *text;
  const char *msg_cmd, *msg_tok;
  struct bounce_bx_event ev;

  if (parc < 8)
    return protocol_violation(sptr, "BX E requires 7 parameters");

  target = bx_find_user_strict(parv[2]);
  if (!target || !IsUser(target)) {
    /* Burst race: BX C for this alias may not have arrived yet.  Defer
     * and replay when it does; falls through to silent drop only if
     * the queue is full or we're inside a drain replay. */
    if (defer_bx_for_alias(parv[2], cptr, sptr, parc, parv) == 0)
      return 0;
    return 0;
  }

  /* The message's time and the sender's client-only tags (#229): the
   * line's own tag region, else the time its msgid carries. */
  bx_line_event(cptr, parv[6], &ev);

  /* Forward if target is not on this server, keeping the region (a
   * link that takes S2S tags gets it; any other the bare line). */
  if (!MyConnect(target)) {
    sendcmdto_one_region(sptr, CMD_BOUNCER_TRANSFER, target,
        ev.time_ms, parv[6], ev.client_tags,
        "E %s %s %s %s %s :%s",
        parv[2], parv[3], parv[4], parv[5], parv[6], parv[7]);
    return 0;
  }

  /* A session echo only makes sense to a connection that negotiated
   * echo-message (see bounce_echo_pm_to_session). */
  if (!CapActive(target, CAP_ECHOMSG))
    return 0;

  from = bx_find_user_strict(parv[3]);
  if (!from)
    return 0;

  tok_char = parv[4];
  target_nick = parv[5];
  msgid = parv[6];
  text = parv[7];

  if (strcmp(msgid, "*") == 0)
    msgid = NULL;

  if (tok_char[0] == 'P') {
    msg_cmd = MSG_PRIVATE;
    msg_tok = TOK_PRIVATE;
  } else {
    msg_cmd = MSG_NOTICE;
    msg_tok = TOK_NOTICE;
  }

  /* Deliver the echo to the local client as the delivered message, as
   * the local session echo is (bounce_echo_pm_to_session): the message's
   * msgid and its one time (the region's, else the msgid's; the clock
   * only for a line with neither), the sender's client-only tags under
   * message-tags (decided here, on the device's own server), and never
   * the device's label or a batch it has open. */
  if (msgid)
    sendcmdto_set_client_event(msgid, ev.time_ms);
  sendcmdto_one_delivery(from, msg_cmd, msg_tok, target, ev.client_tags,
                         "%s :%s", target_nick, text);
  sendcmdto_set_client_msgid(NULL);
  return 0;
}

/* ---------------------------------------------------------------- */
/* Pending BX queue: defer BX subcommands until BX C arrives        */
/* ---------------------------------------------------------------- */

/** Burst race: a BX subcommand can arrive on this server before the
 * matching BX C (alias-create) has been processed.  findNUser
 * returns NULL for the target alias and the message would be dropped.
 *
 * Defer the message into a small bounded queue instead.  When BX C
 * for the matching alias arrives, drain replays the deferred messages
 * through bounce_handle_bt — by then findNUser succeeds and the
 * handler proceeds to deliver locally or forward onward as
 * appropriate.
 *
 * Applies to BX E, BX M (all four variants), BX K, BX U.  BX P and
 * BX X are one-shot semantics where dropping is correct.  BX C
 * itself obviously can't be deferred.
 */

#define BX_PENDING_TTL 30   /* seconds before deferred entries expire */

struct PendingBxEntry {
  char alias_numeric[6];        /**< target alias YYXXX, drain key */
  char cptr_yxx[3];             /**< incoming link server numeric */
  char sptr_yxx[3];             /**< message-source server numeric */
  int  parc;
  char *parv[MAXPARA + 1];      /**< deep-copied; NULL-terminated */
  time_t buffered_at;
  char subcmd_char;             /**< 'E'/'M'/'K'/'U' for diagnostics */
  /* The line's own compact tag region, kept for its replay (#229): the
   * link's stash is another line's by then.  kept_msgid empty = none. */
  char kept_msgid[S2S_MSGID_BUFSIZE];
  uint64_t kept_time_ms;
  char *kept_ctags;             /**< heap copy of ,C, or NULL */
};

static struct PendingBxEntry *pending_bx[MAXCONNECTIONS];

/* bx_drain_in_progress is defined up near the forward declarations
 * because BX K / BX U handlers (which appear earlier in the file)
 * also read it to skip duplicate forwards during replay.  See
 * defer_bx_for_alias and drain_pending_bx_for_alias for the lifetime. */

/** Free a pending entry's deep-copied parv and the entry itself. */
static void
free_pending_bx_entry(struct PendingBxEntry *entry)
{
  int i;
  if (!entry)
    return;
  for (i = 0; i <= MAXPARA; i++) {
    if (entry->parv[i])
      MyFree(entry->parv[i]);
  }
  if (entry->kept_ctags)
    MyFree(entry->kept_ctags);
  MyFree(entry);
}

/** Walk the pending array, free entries older than TTL. */
static void
expire_pending_bx(void)
{
  int i;
  time_t cutoff = CurrentTime - BX_PENDING_TTL;
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (pending_bx[i] && pending_bx[i]->buffered_at < cutoff) {
      Debug((DEBUG_INFO,
             "BX: pending entry for alias %s (subcmd %c) expired",
             pending_bx[i]->alias_numeric, pending_bx[i]->subcmd_char));
      free_pending_bx_entry(pending_bx[i]);
      pending_bx[i] = NULL;
    }
  }
}

/** Buffer a BX subcommand whose target alias couldn't be resolved.
 * Returns 0 on success (caller should return without dropping), -1 if
 * we couldn't buffer (caller falls through to the silent-drop path).
 *
 * If we're inside a drain replay (bx_drain_in_progress != 0), refuse
 * to re-buffer to avoid infinite loops on alias-destroyed-mid-burst.
 *
 * Eviction policy when the array is full: drop the oldest entry.  The
 * window is short (BX_PENDING_TTL = 30s) so under sustained pressure
 * the FIFO behaviour is the right tradeoff — older entries are most
 * likely to be stale anyway.
 */
static int
defer_bx_for_alias(const char *alias_numeric,
                   struct Client *cptr, struct Client *sptr,
                   int parc, char *parv[])
{
  int i, oldest_i = -1;
  time_t oldest_t = CurrentTime;
  struct PendingBxEntry *entry;

  if (bx_drain_in_progress)
    return -1;
  if (!alias_numeric || !*alias_numeric || parc < 2)
    return -1;

  /* Find empty slot, or oldest entry to evict. */
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (!pending_bx[i]) {
      oldest_i = i;
      break;
    }
    if (pending_bx[i]->buffered_at <= oldest_t) {
      oldest_t = pending_bx[i]->buffered_at;
      oldest_i = i;
    }
  }
  if (oldest_i < 0)
    return -1;
  if (pending_bx[oldest_i])
    free_pending_bx_entry(pending_bx[oldest_i]);

  entry = (struct PendingBxEntry *)MyMalloc(sizeof(*entry));
  memset(entry, 0, sizeof(*entry));
  ircd_strncpy(entry->alias_numeric, alias_numeric,
               sizeof(entry->alias_numeric));
  /* Server numerics are 2 chars + null (3 bytes).  cptr is always a
   * server for S2S BX traffic; sptr is too. */
  if (cptr && IsServer(cptr))
    ircd_strncpy(entry->cptr_yxx, cli_yxx(cptr), sizeof(entry->cptr_yxx));
  if (sptr && IsServer(sptr))
    ircd_strncpy(entry->sptr_yxx, cli_yxx(sptr), sizeof(entry->sptr_yxx));
  entry->parc = (parc > MAXPARA) ? MAXPARA : parc;
  for (i = 0; i < entry->parc; i++) {
    if (parv[i])
      DupString(entry->parv[i], parv[i]);
    else
      entry->parv[i] = NULL;
  }
  entry->parv[entry->parc] = NULL;
  entry->buffered_at = CurrentTime;
  entry->subcmd_char = (parv[1] && parv[1][0]) ? parv[1][0] : '?';
  /* Keep the line's own tag region: its replay runs during another
   * line, whose tags the link's stash then holds (#229). */
  if (cptr && sendcmdto_stash_is_current(cptr) && cli_s2s_msgid(cptr)[0]) {
    ircd_strncpy(entry->kept_msgid, cli_s2s_msgid(cptr),
                 sizeof(entry->kept_msgid));
    entry->kept_time_ms = cli_s2s_time_ms(cptr);
    if (cli_s2s_client_tags(cptr)[0])
      DupString(entry->kept_ctags, cli_s2s_client_tags(cptr));
  }

  pending_bx[oldest_i] = entry;
  Debug((DEBUG_INFO,
         "BX: deferred subcmd %c for unknown alias %s (slot %d)",
         entry->subcmd_char, alias_numeric, oldest_i));
  return 0;
}

/** Replay deferred BX entries whose alias_numeric matches.  Called
 * from bounce_alias_create after the new alias's local Client is set
 * up; by then findNUser succeeds for the alias and replay can either
 * deliver locally or forward as appropriate.
 *
 * Replays MUST be issued in insertion order so a BX M start token
 * (M+) runs before its continuation tokens — create_s2s_bxm_batch
 * keys on the start frame and continuations dropped before the start
 * are unrecoverable.  The pending array uses FIFO eviction at insert
 * time but slot indices are reused, so iterating by slot index can
 * interleave the order.  Walk by buffered_at instead: repeatedly
 * pick the oldest matching entry, replay, free, until none remain.
 */
static void
drain_pending_bx_for_alias(const char *alias_numeric)
{
  if (!alias_numeric || !*alias_numeric)
    return;

  bx_drain_in_progress = 1;
  for (;;) {
    int i;
    int oldest_i = -1;
    time_t oldest_t = 0;
    struct PendingBxEntry *entry;
    struct Client *cptr;
    struct Client *sptr;

    /* Find the oldest entry matching this alias. */
    for (i = 0; i < MAXCONNECTIONS; i++) {
      if (!pending_bx[i])
        continue;
      if (strcmp(pending_bx[i]->alias_numeric, alias_numeric) != 0)
        continue;
      if (oldest_i < 0 || pending_bx[i]->buffered_at < oldest_t) {
        oldest_t = pending_bx[i]->buffered_at;
        oldest_i = i;
      }
    }
    if (oldest_i < 0)
      break;

    entry = pending_bx[oldest_i];
    pending_bx[oldest_i] = NULL;

    /* Re-resolve cptr / sptr from server numerics — the original
     * Client*'s could be stale if a server SQUITed in the meantime. */
    cptr = entry->cptr_yxx[0] ? FindNServer(entry->cptr_yxx) : NULL;
    sptr = entry->sptr_yxx[0] ? FindNServer(entry->sptr_yxx) : NULL;

    if (cptr && sptr) {
      Debug((DEBUG_INFO,
             "BX: replaying deferred subcmd %c for alias %s (buffered_at %lu)",
             entry->subcmd_char, alias_numeric,
             (unsigned long)entry->buffered_at));
      bx_replay_region.armed = (entry->kept_msgid[0] != '\0');
      ircd_strncpy(bx_replay_region.msgid, entry->kept_msgid,
                   sizeof(bx_replay_region.msgid));
      bx_replay_region.time_ms = entry->kept_time_ms;
      bx_replay_region.client_tags = entry->kept_ctags;
      bounce_handle_bt(cptr, sptr, entry->parc, entry->parv);
      memset(&bx_replay_region, 0, sizeof(bx_replay_region));
    } else {
      Debug((DEBUG_INFO,
             "BX: dropping deferred subcmd %c for alias %s "
             "(source server gone)",
             entry->subcmd_char, alias_numeric));
    }
    free_pending_bx_entry(entry);
  }
  bx_drain_in_progress = 0;
}

/** Free deferred entries pinned to a dying server link.  Called from
 * exit_one_client when a directly-connected server exits; matches
 * either the cptr_yxx or sptr_yxx field. */
void pending_bx_cleanup_link(struct Client *link)
{
  int i;
  const char *yxx;
  if (!link || !IsServer(link))
    return;
  yxx = cli_yxx(link);
  if (!yxx || !*yxx)
    return;

  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (pending_bx[i]
        && (strcmp(pending_bx[i]->cptr_yxx, yxx) == 0
            || strcmp(pending_bx[i]->sptr_yxx, yxx) == 0)) {
      free_pending_bx_entry(pending_bx[i]);
      pending_bx[i] = NULL;
    }
  }
}

/* ---------------------------------------------------------------- */
/* BX M: Multiline alias echo across S2S                            */
/* ---------------------------------------------------------------- */

/** Per-link multiline-echo buffer state.  Mirrors the shape of
 * S2SMultilineBatch in m_batch.c but keyed on (link, batch_id) so
 * concurrent batches arriving on different links can't collide.
 *
 * Wire format:
 *   BX M+<bid> <alias_num> <from_num><tok> <target_nick> <msgid> [@<ctags>] :<line>
 *   BX M <bid> <alias_num> :<line>
 *   BX Mc<bid> <alias_num> :<line>           (concat continuation)
 *   BX M-<bid> <alias_num> :<paste_url>      (end)
 *
 * Where alias_num is the final destination (sender's session member
 * receiving the echo), and target_nick is the original PM target —
 * the wire %C the alias's IRC client uses to route the conversation
 * into the correct query window.
 */
struct S2SBxmBatch {
  struct Client *link;          /**< incoming S2S link (cptr) */
  char batch_id[16];
  char alias_numeric[6];        /**< receiving session member */
  char from_numeric[6];         /**< sender_primary, source for wire :from */
  char target_nick[NICKLEN + 1];/**< original PM target — wire %C */
  char msgid[64];               /**< base msgid, "" if absent */
  char *client_tags;            /**< the sender's client-only tags (heap,
                                 *   whole: the region's ,C up to 4094
                                 *   bytes, else the start line's body
                                 *   parameter), or NULL */
  uint64_t time_ms;             /**< the batch's time (the region's, else
                                 *   the msgid's); 0 = unknown */
  int  is_notice;               /**< 1 if NOTICE batch, 0 if PRIVMSG */
  char paste_url[256];          /**< from -end token */
  struct SLink *messages;       /**< SLink<concat-flag-byte + text> */
  int  msg_count;
  unsigned int total_bytes;
  time_t start_time;
};

static struct S2SBxmBatch *s2s_bxm_batches[MAXCONNECTIONS];

/** Look up a buffered BX M batch by link + batch_id. */
static struct S2SBxmBatch *
find_s2s_bxm_batch(struct Client *link, const char *batch_id)
{
  int i;
  for (i = 0; i < MAXCONNECTIONS; i++) {
    struct S2SBxmBatch *b = s2s_bxm_batches[i];
    if (b && b->link == link && strcmp(b->batch_id, batch_id) == 0)
      return b;
  }
  return NULL;
}

/** A BX M batch whose '-' end token never arrives (the alias vanished on
 * a peer we cannot see, the batch was abandoned mid-stream) would otherwise
 * pin its slot until the link Client is freed.  Same window as m_batch.c's
 * S2S_ML_BATCH_TIMEOUT_S. */
#define S2S_BXM_BATCH_TIMEOUT_S 60
static void free_s2s_bxm_batch(struct S2SBxmBatch *b);

/** Allocate a new BX M batch slot.  Returns NULL if no slot is free.
 * Reaps timed-out batches first (F-MB3 shape). */
static struct S2SBxmBatch *
create_s2s_bxm_batch(struct Client *link, const char *batch_id,
                     const char *alias_num, const char *from_num,
                     const char *target_nick, const char *msgid,
                     const char *client_tags, uint64_t time_ms,
                     int is_notice)
{
  int i;
  struct S2SBxmBatch *b;

  for (i = 0; i < MAXCONNECTIONS; i++)
    if (s2s_bxm_batches[i] &&
        CurrentTime - s2s_bxm_batches[i]->start_time > S2S_BXM_BATCH_TIMEOUT_S) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "S2S BX M batch %s timed out (%ld s) -- reaping",
                s2s_bxm_batches[i]->batch_id,
                (long)(CurrentTime - s2s_bxm_batches[i]->start_time));
      free_s2s_bxm_batch(s2s_bxm_batches[i]);
    }
  for (i = 0; i < MAXCONNECTIONS; i++)
    if (!s2s_bxm_batches[i])
      break;
  if (i >= MAXCONNECTIONS)
    return NULL;

  b = (struct S2SBxmBatch *)MyMalloc(sizeof(*b));
  memset(b, 0, sizeof(*b));
  b->link = link;
  /* ircd_strncpy uses strlcpy semantics — pass full buffer size, NOT
   * sizeof-1.  Numerics are exactly 5 chars (YYXXX) and need a 6-byte
   * buffer with full sizeof to copy correctly. */
  ircd_strncpy(b->batch_id, batch_id, sizeof(b->batch_id));
  ircd_strncpy(b->alias_numeric, alias_num, sizeof(b->alias_numeric));
  ircd_strncpy(b->from_numeric, from_num, sizeof(b->from_numeric));
  ircd_strncpy(b->target_nick, target_nick, sizeof(b->target_nick));
  if (msgid && strcmp(msgid, "*") != 0)
    ircd_strncpy(b->msgid, msgid, sizeof(b->msgid));
  if (client_tags && *client_tags)
    DupString(b->client_tags, client_tags);   /* whole, never cut mid-tag */
  b->time_ms = time_ms;
  b->is_notice = is_notice;
  b->start_time = CurrentTime;
  s2s_bxm_batches[i] = b;
  return b;
}

/** Append a line to the buffered batch.  is_concat=1 carries the
 * draft/multiline-concat marker forward to delivery. */
static void
add_s2s_bxm_message(struct S2SBxmBatch *b, const char *text, int is_concat)
{
  size_t len;
  struct SLink *lp;
  char *buf;

  if (!b || !text)
    return;

  len = strlen(text);
  buf = (char *)MyMalloc(len + 2);
  buf[0] = is_concat ? 1 : 0;
  memcpy(buf + 1, text, len);
  buf[len + 1] = '\0';

  lp = make_link();
  lp->value.cp = buf;
  lp->next = NULL;

  if (!b->messages) {
    b->messages = lp;
  } else {
    struct SLink *tail = b->messages;
    while (tail->next)
      tail = tail->next;
    tail->next = lp;
  }
  b->msg_count++;
  b->total_bytes += (unsigned int)len;
}

/** Free a buffered batch and clear its slot. */
static void
free_s2s_bxm_batch(struct S2SBxmBatch *b)
{
  int i;
  struct SLink *lp, *next;

  if (!b)
    return;

  for (lp = b->messages; lp; lp = next) {
    next = lp->next;
    if (lp->value.cp)
      MyFree(lp->value.cp);
    free_link(lp);
  }
  if (b->client_tags)
    MyFree(b->client_tags);

  for (i = 0; i < MAXCONNECTIONS; i++)
    if (s2s_bxm_batches[i] == b) {
      s2s_bxm_batches[i] = NULL;
      break;
    }
  MyFree(b);
}

/** Free any S2S BX M batches buffered against \a link.
 *
 * Called from exit_one_client when a directly-connected server exits,
 * so partially-accumulated batches whose terminating BX M- token will
 * never arrive don't leak their slots in s2s_bxm_batches[].
 */
void s2s_bxm_cleanup_link(struct Client *link)
{
  int i;
  if (!link)
    return;
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (s2s_bxm_batches[i] && s2s_bxm_batches[i]->link == link)
      free_s2s_bxm_batch(s2s_bxm_batches[i]);
  }
}

/** Free any S2S BX M batches buffered with \a alias as the destination.
 *
 * Called from bounce_alias_untrack when an alias is destroyed mid-batch
 * (alias quits between BX M+ and BX M-) so the buffered slot doesn't
 * sit until the next link-drop sweep or MAXCONNECTIONS pressure.  The
 * batch's alias_numeric is the full YYXXX form built from the alias's
 * server and own numerics — same construction bounce_alias_untrack uses
 * to look up the session entry.
 */
static void s2s_bxm_cleanup_alias(struct Client *alias)
{
  char full_numeric[6];
  int i;

  if (!alias || !cli_user(alias) || !cli_user(alias)->server)
    return;

  ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                cli_yxx(cli_user(alias)->server), cli_yxx(alias));

  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (s2s_bxm_batches[i]
        && strcmp(s2s_bxm_batches[i]->alias_numeric, full_numeric) == 0)
      free_s2s_bxm_batch(s2s_bxm_batches[i]);
  }
}

/** Deliver a completed BX M batch to the local alias.
 *
 * If the alias has draft/multiline + batch caps, emit a real BATCH
 * wrapper with wire target = target_nick (so the alias's IRC client
 * routes the conversation into the correct query window).
 *
 * Otherwise fall back to send_multiline_fallback() — bounded preview
 * + truncation NOTICE — which already accepts (route_to, wire_target)
 * separately.
 */
static void
deliver_s2s_bxm_batch(struct S2SBxmBatch *b)
{
  struct Client *alias;
  struct Client *from;
  struct Client *wire_target;
  const char *cmd_str;
  struct SLink *lp;

  if (!b)
    return;

  alias = bx_find_user_strict(b->alias_numeric);
  if (!alias) {
    Debug((DEBUG_INFO,
           "BX M: deliver dropped — alias %s not found locally",
           b->alias_numeric));
    return;
  }
  if (!MyConnect(alias)) {
    Debug((DEBUG_INFO,
           "BX M: deliver dropped — alias %s is not local (MyConnect=0)",
           b->alias_numeric));
    return;
  }
  if (!IsUser(alias)) {
    Debug((DEBUG_INFO,
           "BX M: deliver dropped — alias %s is not a user",
           b->alias_numeric));
    return;
  }
  if (!CapActive(alias, CAP_ECHOMSG)) {
    /* A session echo only makes sense to a connection that negotiated
     * echo-message (see bounce_echo_pm_to_session). */
    Debug((DEBUG_INFO,
           "BX M: deliver dropped — alias %s has no echo-message",
           b->alias_numeric));
    return;
  }
  /* Don't require IsBouncerAlias here — the sender's primary-echo
   * path targets the bouncer session's PRIMARY (which is not an
   * IsBouncerAlias) when the sender itself is an alias.  Any local
   * user numeric the sender chose to address via BX M is a legitimate
   * delivery target; sender-side filtering already restricts BX M
   * emission to session members (hs_aliases + primary). */

  from = bx_find_user_strict(b->from_numeric);
  if (!from)
    from = &me;  /* sender vanished mid-batch: route to the &me-safe fallback below */

  /* The wire %C target on the inner messages is the original PM
   * target — resolve to a Client* for the helpers that take it. */
  wire_target = FindUser(b->target_nick);
  cmd_str = b->is_notice ? MSG_NOTICE : MSG_PRIVATE;

  /* The multiline BATCH path derefs cli_user(from) (batch-id, host, inner
   * prefixes) and REQUIRES a real user source per the multiline spec — so it
   * must NOT run when the sender vanished (from == &me, cli_user NULL).  Gate on
   * IsUser(from); a vanished sender falls through to send_multiline_fallback,
   * which is server-source-safe (renders &me as the source, no cli_user deref). */
  if (IsUser(from) && MultilineInUse(alias)) {
    char alias_batchid[BATCH_REF_SIZE];
    batch_ref_make(alias_batchid, sizeof(alias_batchid), cli_yxx(cli_user(from)->server),
                  cli_yxx(from), con_batch_seq(cli_connect(alias))++);

    /* BATCH +id draft/multiline <target_nick> opener.  Per IRCv3
     * multiline spec, the opener uses the user as source so the
     * receiving client can target the conversation correctly — server
     * source on the BATCH wrapper around user-originated content
     * causes some clients to route the batch into status instead of
     * the conversation window.  Client-only tags from the originating
     * BATCH +id pass through if present.  All inner messages share
     * the same user prefix. */
    {
      const char *from_host = IsHiddenHost(from) ? cli_user(from)->host
                                                  : cli_user(from)->realhost;
      /* The opener carries what the local echo's does (#229): the
       * batch's one time and msgid, the account and the sender's
       * client-only tags, each on the device's own caps; not nested in
       * a batch it has open. */
      char tagbuf[4608];
      int taglen = format_batch_open_tags_delivered(tagbuf, sizeof(tagbuf),
                       alias, from, b->time_ms,
                       b->msgid[0] ? b->msgid : NULL, b->client_tags);
      if (taglen) {
        sendrawto_one(alias,
                      "%s:%s!%s@%s BATCH +%s draft/multiline %s",
                      tagbuf,
                      cli_name(from), cli_user(from)->username, from_host,
                      alias_batchid, b->target_nick);
      } else {
        sendcmdto_one(from, CMD_BATCH_CMD, alias,
                      "+%s draft/multiline %s",
                      alias_batchid, b->target_nick);
      }

      /* Inner messages carry @batch=<id>; wire :from is from_user, wire
       * %s target is target_nick — alias's client routes accordingly. */
      for (lp = b->messages; lp; lp = lp->next) {
        int concat = lp->value.cp[0];
        const char *text = lp->value.cp + 1;
        if (concat) {
          sendrawto_one(alias,
                        "@batch=%s;draft/multiline-concat :%s!%s@%s %s %s :%s",
                        alias_batchid, cli_name(from),
                        cli_user(from)->username, from_host,
                        cmd_str, b->target_nick, text);
        } else {
          sendrawto_one(alias,
                        "@batch=%s :%s!%s@%s %s %s :%s",
                        alias_batchid, cli_name(from),
                        cli_user(from)->username, from_host,
                        cmd_str, b->target_nick, text);
        }
      }

      sendcmdto_one(from, CMD_BATCH_CMD, alias, "-%s", alias_batchid);
    }
  } else {
    /* Bounded fallback: preview + truncation NOTICE.  route_to=alias,
     * wire_target=resolved target_nick so the truncated lines land in
     * the alias's correct query window.  The lines carry the batch's
     * time (#229), as the origin's fallback does; the clock only when
     * the batch has none. */
    send_multiline_fallback(from, alias, wire_target,
                            b->msgid[0] ? b->msgid : NULL,
                            b->messages, b->msg_count,
                            0 /* not channel */, NULL /* chptr */,
                            b->paste_url[0] ? b->paste_url : NULL,
                            b->client_tags,
                            b->is_notice, b->time_ms);
  }
}

/** Re-emit a BX M line unchanged toward the alias's actual server.
 * Used when the local server is an intermediate hop.  Mirrors the
 * BX E forward at bounce_alias_echo above. */
static void
forward_bxm_line(struct Client *sptr, struct Client *next_hop,
                 const struct bounce_bx_event *ev, int parc, char *parv[])
{
  /* parv[0] is sender prefix, parv[1] is "M".  Re-emit parv[2..] as
   * the BX M payload.  Length-bounded paste-url end can have an empty
   * trailing param so we always pass at least up to whatever parv[]
   * carried.  The exact set of trailing params depends on whether
   * this is start / continuation / concat / end. */
  switch (parc) {
  case 5:
    sendcmdto_one(sptr, CMD_BOUNCER_TRANSFER, next_hop,
                  "M %s %s :%s", parv[2], parv[3], parv[4]);
    break;
  case 8:
    sendcmdto_one(sptr, CMD_BOUNCER_TRANSFER, next_hop,
                  "M %s %s %s %s %s :%s",
                  parv[2], parv[3], parv[4], parv[5], parv[6], parv[7]);
    break;
  case 9:
    /* The start line (+<bid> ... <msgid> :<line>): it keeps its tag
     * region toward a link that takes one (#229). */
    sendcmdto_one_region(sptr, CMD_BOUNCER_TRANSFER, next_hop,
                        ev ? ev->time_ms : 0, parv[7],
                        ev ? ev->client_tags : NULL,
                        "M %s %s %s %s %s %s :%s",
                        parv[2], parv[3], parv[4], parv[5], parv[6], parv[7],
                        parv[8]);
    break;
  case 10:
    /* The start line with its body "@<ctags>" parameter.  It used to be
     * dropped here, and with it the whole batch for the device behind
     * us (its continuation and end lines found no batch). */
    sendcmdto_one_region(sptr, CMD_BOUNCER_TRANSFER, next_hop,
                        ev ? ev->time_ms : 0, parv[7],
                        ev ? ev->client_tags : NULL,
                        "M %s %s %s %s %s %s %s :%s",
                        parv[2], parv[3], parv[4], parv[5], parv[6], parv[7],
                        parv[8], parv[9]);
    break;
  default:
    /* Unexpected param count — drop silently rather than emit a
     * malformed forward. */
    break;
  }
}

/** Handle BX M (multiline alias echo).
 *
 * parv[0] = source prefix (server)
 * parv[1] = "M"
 * parv[2] = batch_id with prefix ('+'<bid>, <bid>, 'c'<bid>, '-'<bid>)
 * parv[3] = alias_numeric (final destination)
 *
 * Start (parv[2] starts with '+'):
 *   parv[4] = from_numeric (sender_primary)
 *   parv[5] = command token char ('P' or 'O')
 *   parv[6] = target_nick
 *   parv[7] = msgid or "*"
 *   parv[8] = optional "@<ctags>", with first line in parv[9],
 *             OR first line if no ctags
 *
 * End (parv[2] starts with '-'):
 *   parv[4] = paste_url or "" (trailing)
 *
 * Continuation / concat:
 *   parv[4] = line text
 */
static int
bounce_alias_multiline_echo(struct Client *cptr, struct Client *sptr,
                            int parc, char *parv[])
{
  const char *bid_with_prefix;
  const char *bid;
  char prefix;
  struct Client *alias;
  struct S2SBxmBatch *batch;
  struct bounce_bx_event ev = { 0, NULL };

  if (parc < 5)
    return protocol_violation(sptr, "BX M requires at least 4 parameters");

  bid_with_prefix = parv[2];
  prefix = bid_with_prefix[0];
  bid = (prefix == '+' || prefix == '-' || prefix == 'c')
        ? bid_with_prefix + 1
        : bid_with_prefix;

  if (!*bid)
    return 0;  /* malformed; drop */

  alias = bx_find_user_strict(parv[3]);
  if (!alias || !IsUser(alias)) {
    /* Burst race: defer until BX C arrives.  Applies to all BX M
     * variants (start / cont / concat / end) — the alias_numeric is
     * always parv[3] regardless of prefix, and replay-in-order means
     * M+ runs before its continuations. */
    defer_bx_for_alias(parv[3], cptr, sptr, parc, parv);
    return 0;
  }

  /* A start line's event: its own tag region, else its msgid's time
   * (#229). */
  if (prefix == '+' && parc >= 9)
    bx_line_event(cptr, parv[7], &ev);

  /* Forward through if alias is on another server. */
  if (!MyConnect(alias)) {
    forward_bxm_line(sptr, alias, prefix == '+' ? &ev : NULL, parc, parv);
    return 0;
  }

  switch (prefix) {
  case '+': {
    /* Start.  Need from_num, tok, target_nick, msgid, then optional
     * @ctags + first line, or just first line. */
    const char *from_num, *tok_str, *target_nick, *msgid_str;
    const char *client_tags = "";
    const char *first_line = "";
    int is_notice;

    if (parc < 9)
      return protocol_violation(sptr,
          "BX M+ requires from/tok/target/msgid/text params");

    from_num    = parv[4];
    tok_str     = parv[5];
    target_nick = parv[6];
    msgid_str   = parv[7];

    if (parc >= 10 && parv[8][0] == '@') {
      client_tags = parv[8] + 1;
      first_line  = parv[9];
    } else {
      first_line  = parv[8];
    }

    is_notice = (tok_str[0] == 'O');

    /* Drop pre-existing batch with same id (collision) before opening. */
    if ((batch = find_s2s_bxm_batch(cptr, bid)))
      free_s2s_bxm_batch(batch);

    /* The region's client tags (whole) ahead of the body parameter,
     * which an older sender sends and a newer one sends for older
     * receivers only (bounce_bxm_start_ctags, #229). */
    batch = create_s2s_bxm_batch(cptr, bid, parv[3], from_num,
                                 target_nick, msgid_str,
                                 bounce_bxm_start_ctags(&ev, client_tags),
                                 ev.time_ms, is_notice);
    if (!batch)
      return 0;  /* no slot available */

    if (!EmptyString(first_line))
      add_s2s_bxm_message(batch, first_line, 0);
    return 0;
  }

  case '-':
    batch = find_s2s_bxm_batch(cptr, bid);
    if (!batch)
      return 0;
    /* parv[4] is paste_url (possibly empty).  ircd_strncpy uses full
     * buffer size (strlcpy semantics). */
    if (parc >= 5 && !EmptyString(parv[4]))
      ircd_strncpy(batch->paste_url, parv[4], sizeof(batch->paste_url));
    deliver_s2s_bxm_batch(batch);
    free_s2s_bxm_batch(batch);
    return 0;

  case 'c':
  default: {
    /* Concat or plain continuation.  parv[4] is the line text. */
    int is_concat = (prefix == 'c');
    batch = find_s2s_bxm_batch(cptr, bid);
    if (!batch)
      return 0;
    if (parc >= 5 && !EmptyString(parv[4]))
      add_s2s_bxm_message(batch, parv[4], is_concat);
    return 0;
  }
  }
}


/* ---------------------------------------------------------------- */
/* Pending registration during burst                                 */
/* ---------------------------------------------------------------- */

/* When an account-bearing local user finishes SASL while a peer link
 * is mid-burst, registering immediately would create a fresh standalone
 * primary that races the peer's in-flight N for the same account.
 * Each side ends up with a primary, m_nick collision kills one (or
 * both), session state diverges.
 *
 * Defer the register_user call until all bursts are done.  By then
 * peer's N for this account (if any) has been processed, the local
 * session table reflects reality, and bounce_auto_resume can find the
 * correct alias target instead of falling through to standalone-primary
 * creation.
 *
 * The steady-state defer (register_user()'s DEFER_PEER_INBOUND: a link
 * that can carry a BS C has unread bytes) waits for those bytes instead.
 * Both drain at the end of a server link's read, never inside a line
 * (bounce_link_input_read(): an end of burst or a BS C in that read is
 * acted on once the rest of the read -- the session's N and BS A -- is
 * parsed; W3 12c-2b fix round 3, I-1), or at the timer run a link's exit
 * asks for.  Both leave the client an unregistered connection until the
 * drain (W3 12c-2b fix 2). */
struct PendingRegistration {
  struct Client            *client;
  struct PendingRegistration *next;
  /** The nick a peer's N took from it while it waited (m_nick.c), for the
   * drain to resolve; "" otherwise (W3 12c-2b fix round 3, I-2). */
  char                      nick[NICKLEN + 1];
  /** Deferred by the chooser's WAIT (I-1, M-2): the record it waits on and
   * the end of that wait.  Until then the drain leaves the entry queued
   * while the record is still unnamed, or still keeps its primary for a
   * crossed promote (session_still_waits(); W3 12c-2b carry, Minor 5). */
  char                      wait_account[ACCOUNTLEN + 1];
  char                      wait_sessid[BOUNCER_SESSID_LEN];
  time_t                    wait_until;
};
/** The WAIT bounce_auto_resume() just answered, for the defer that follows
 * it to file on the queue entry (bounce_defer_registration() takes it). */
static struct {
  char   account[ACCOUNTLEN + 1];
  char   sessid[BOUNCER_SESSID_LEN];
  time_t until;
} registration_wait_next;

/** Note the WAIT on @a s that bounce_auto_resume() answers, for the defer
 * that follows (NULL: forget any note left). */
static void bounce_note_registration_wait(struct BouncerSession *s)
{
  memset(&registration_wait_next, 0, sizeof(registration_wait_next));
  if (!s)
    return;
  ircd_strncpy(registration_wait_next.account, s->hs_account,
               sizeof(registration_wait_next.account));
  ircd_strncpy(registration_wait_next.sessid, s->hs_sessid,
               sizeof(registration_wait_next.sessid));
  registration_wait_next.until = session_wait_until(s);
}
static struct PendingRegistration *pending_registrations = NULL;
/** The entries a running drain has taken off pending_registrations and not
 * reached yet.  Kept where bounce_remove_pending_registration() sees them:
 * a registration the drain runs can free another queued client (a nick
 * collision, a session reset), whose entry must not outlive it (hotfix
 * review Minor 1). */
static struct PendingRegistration *draining_registrations = NULL;

int bounce_burst_in_progress(void)
{
  int i;
  for (i = 0; i <= HighestFd; i++) {
    struct Client *cli = LocalClientArray[i];
    if (cli && IsServer(cli) && IsBurst(cli))
      return 1;
  }
  return 0;
}

/** Does a link that can carry a BS C have unread inbound bytes (kernel
 * recvbuf or parsed-but-unprocessed dbuf)?  Returns the first such link,
 * or NULL.
 *
 * Used to detect the steady-state BS C race: peer X creates a fresh
 * bouncer session, broadcasts BS C; meanwhile a second SASL'd client
 * arrives on local server Y for the same account.  If Y's
 * bounce_auto_resume runs BEFORE Y has read the BS C off the wire,
 * Y sees no session and creates a parallel primary — split-brain.
 *
 * bounce_burst_in_progress() catches the link-establishment burst
 * case via IsBurst.  This helper catches the steady-state case where
 * IsBurst is clear but data may still be in the kernel buffer
 * unprocessed.
 *
 * Strategy: FIONREAD for the kernel recvbuf + DBufLength for any
 * already-parsed-but-not-yet-dispatched bytes, the partial line the last
 * read left (cli_count), and on a TLS link the bytes OpenSSL holds
 * decrypted (SSL_pending: FIONREAD misses them).  Cheap (one ioctl per
 * peer) and avoids reentrant read_packet calls.
 *
 * Only an IRCv3-aware (fork) link counts.  A BS C goes to aware links
 * only (sendcmdto_serv_butone_v3, bounce_burst), so none ever arrives over
 * a legacy link, and a legacy link's unread bytes are no reason to hold a
 * login: before this they did, and a server whose links are all legacy
 * (prod F1 today) kept such a login waiting -- "waiting for peer session
 * announcement", no 001 -- until the next netjoin's end of burst.
 */
static int link_has_unread(struct Client *peer)
{
  int avail;

  if (cli_fd(peer) < 0)
    return 0;
  if (DBufLength(&cli_recvQ(peer)) > 0)
    return 1;
  /* The start of a line read already, its rest still to come. */
  if (cli_count(peer) > 0)
    return 1;
#ifdef USE_SSL
  /* Bytes OpenSSL has decrypted and holds: the kernel no longer has them,
   * so FIONREAD cannot see them (a TLS link, as F2's to F1). */
  if (cli_socket(peer).ssl && ssl_pending(&cli_socket(peer)) > 0)
    return 1;
#endif
  return ioctl(cli_fd(peer), FIONREAD, &avail) == 0 && avail > 0;
}

/** The first link of ours, IRCv3-aware or legacy as @a aware asks, with
 * unread input; NULL when none. */
static struct Client *link_with_unread(int aware)
{
  struct DLink *dlp;

  if (!cli_serv(&me))
    return NULL;
  for (dlp = cli_serv(&me)->down; dlp; dlp = dlp->next) {
    struct Client *peer = dlp->value.cptr;
    if (!peer || !IsServer(peer) || !IsIRCv3Aware(peer) != !aware)
      continue;
    if (link_has_unread(peer))
      return peer;
  }
  return NULL;
}

struct Client *bounce_peer_has_inbound_data(void)
{
  return link_with_unread(1);
}

/** Is the queue waiting on nothing the defer waited for: no link bursting
 * (the auth-time defer), no link that can carry a BS C with unread input
 * (the steady-state one)?  Then a drain registers every queued client, or
 * defers it again on a fresh reason. */
static int pending_registrations_released(void)
{
  return !bounce_burst_in_progress() && !bounce_peer_has_inbound_data();
}

/** See include/bouncer_session.h. */
void bounce_link_input_read(struct Client *link)
{
  if (!pending_registrations || !link || !IsServer(link))
    return;
  if (!pending_registrations_released())
    return;
  if (IsIRCv3Aware(link))
    log_write(LS_USER, L_INFO, 0,
              "Bouncer: the link to %s has no unread bytes left: draining the "
              "deferred registrations", cli_name(link));
  else
    log_write(LS_USER, L_INFO, 0,
              "Bouncer: after a read of the link to %s nothing holds the "
              "deferred registrations back: draining them", cli_name(link));
  bounce_drain_pending_registrations();
}

/** The scheduled drain: bounce_drain_pending_registrations() at the next
 * timer run, when the queue waits on nothing then. */
static struct Timer registration_drain_timer;

static void bounce_registration_drain_cb(struct Event *ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;
  if (pending_registrations && pending_registrations_released()) {
    log_write(LS_USER, L_INFO, 0,
              "Bouncer: no link holds the deferred registrations back any "
              "more: draining them");
    bounce_drain_pending_registrations();
  }
}

/** See include/bouncer_session.h. */
void bounce_schedule_registration_drain(void)
{
  if (t_active(&registration_drain_timer))
    return;
  timer_add(timer_init(&registration_drain_timer),
            bounce_registration_drain_cb, NULL, TT_RELATIVE, 0);
}

/** The drain a login waiting for an announced primary asks for, when its
 * wait ends (I-1): nothing else may come to set one off if the BS A never
 * does. */
static struct Timer registration_wait_timer;
/** Set while registration_wait_timer's own expiry runs the drain. */
static int registration_wait_running;
/** The shortest wait a login asked for while that drain ran (-1: none). */
static int registration_wait_rearm = -1;

/** registration_wait_timer's expiry: the drain, then the re-arm a login
 * waiting for another announced primary asked for meanwhile.  Inside the
 * callback the timer is still active, so bounce_schedule_registration_drain_in()
 * only notes the wait; timer_chg() from here re-queues the timer once the
 * callback returns (the timer code's GEN_READD).  W3 12c-2b carry, Minor 2:
 * the re-arm used to be dropped, and the later login waited for the next
 * read of a server link or its registration timeout. */
static void bounce_registration_wait_cb(struct Event *ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;
  registration_wait_running = 1;
  registration_wait_rearm = -1;
  bounce_registration_drain_cb(ev);
  registration_wait_running = 0;
  if (registration_wait_rearm >= 0)
    timer_chg(&registration_wait_timer, TT_RELATIVE,
              registration_wait_rearm > 0 ? registration_wait_rearm : 1);
  registration_wait_rearm = -1;
}

/** See include/bouncer_session.h.  One timer for every wait: the armed
 * one is kept when it ends first, else moved to the shorter wait. */
void bounce_schedule_registration_drain_in(int seconds)
{
  if (seconds < 0)
    seconds = 0;
  if (registration_wait_running) {
    if (registration_wait_rearm < 0 || seconds < registration_wait_rearm)
      registration_wait_rearm = seconds;
    return;
  }
  if (t_active(&registration_wait_timer)) {
    if (CurrentTime + seconds < t_expire(&registration_wait_timer))
      timer_chg(&registration_wait_timer, TT_RELATIVE,
                seconds > 0 ? seconds : 1);
    return;
  }
  timer_add(timer_init(&registration_wait_timer),
            bounce_registration_wait_cb, NULL, TT_RELATIVE, seconds);
}

int bounce_defer_registration(struct Client *cli)
{
  struct PendingRegistration *p;
  if (!cli)
    return -1;
  p = MyMalloc(sizeof *p);
  if (!p)
    return -1;
  p->client = cli;
  p->nick[0] = '\0';
  /* The WAIT the registration just answered, if any (taken once). */
  ircd_strncpy(p->wait_account, registration_wait_next.account,
               sizeof(p->wait_account));
  ircd_strncpy(p->wait_sessid, registration_wait_next.sessid,
               sizeof(p->wait_sessid));
  p->wait_until = registration_wait_next.until;
  memset(&registration_wait_next, 0, sizeof(registration_wait_next));
  p->next = pending_registrations;
  pending_registrations = p;
  log_write(LS_USER, L_INFO, 0,
            "Bouncer: registration of %s (fd %d) deferred until no link holds "
            "it back (an end of burst, a BS C, the link's unread bytes read)",
            cli_name(cli)[0] ? cli_name(cli) : "*", cli_fd(cli));
  return 0;
}

/** Take every entry for @a cli off @a list. */
static void pending_list_scrub(struct PendingRegistration **list,
                               struct Client *cli)
{
  struct PendingRegistration **pp = list;
  while (*pp) {
    if ((*pp)->client == cli) {
      struct PendingRegistration *gone = *pp;
      *pp = gone->next;
      MyFree(gone);
      continue;
    }
    pp = &(*pp)->next;
  }
}

/** Take every entry for @a cli off the queue, and off the part of it a
 * running drain has not reached yet (remove_client_from_list() calls this
 * for every client it frees).  Every one, not the first:
 * bounce_defer_registration() does not look for an existing entry, so
 * nothing keeps a client from being queued twice, and an entry left
 * behind would point at freed memory. */
void bounce_remove_pending_registration(struct Client *cli)
{
  pending_list_scrub(&pending_registrations, cli);
  pending_list_scrub(&draining_registrations, cli);
  /* A link gone: a login deferred on its unread bytes waits for no more of
   * them, and no read of it will set off the drain any more
   * (bounce_link_input_read()).  Checked again at the next timer run. */
  if (pending_registrations && IsServer(cli))
    bounce_schedule_registration_drain();
}

/** See include/bouncer_session.h. */
void bounce_pending_registration_nick_taken(struct Client *cli)
{
  struct PendingRegistration *p;

  if (!cli || !cli_name(cli)[0])
    return;
  for (p = pending_registrations; p; p = p->next)
    if (p->client == cli)
      ircd_strncpy(p->nick, cli_name(cli), sizeof(p->nick));
  for (p = draining_registrations; p; p = p->next)
    if (p->client == cli)
      ircd_strncpy(p->nick, cli_name(cli), sizeof(p->nick));
}

/** A queued client whose nick a peer's N took while it waited (I-2): the
 * resolution check_auth_finished() makes for a nick deferred during
 * authentication.  The holder is a session primary of the client's own
 * account and Keycloak identity (#16): the client takes the nick unhashed
 * and the registration's alias path gives it the primary's face.  The nick
 * is free again: it takes it.  Else ERR_NICKNAMEINUSE, and its next NICK
 * queues it again (set_nick_name()).
 * @return Non-zero when the client has a nick to register under. */
static int pending_nick_resolve(struct Client *cli, const char *nick)
{
  struct Client *holder = FindClient(nick);

  if (!holder) {
    strcpy(cli_name(cli), nick);
    hAddClient(cli);
    return 1;
  }
  if (holder != cli && IsUser(holder) && IsAccount(cli) && IsAccount(holder)
      && cli_user(holder) && cli_user(cli)
      && 0 == ircd_strcmp(cli_account(holder), cli_account(cli))
      && (IsBouncerHold(holder) || bounce_get_session(holder)
          || bounce_has_sessions(cli_account(cli)))
      && !bounce_rebind_kc_conflict(cli_user(holder)->kc_id,
                                    cli_user(cli)->kc_id)) {
    strcpy(cli_name(cli), nick);   /* the holder owns the hash entry */
    log_write(LS_USER, L_INFO, 0,
              "Bouncer: the deferred registration of %s (%s) takes its nick "
              "back from its session's primary %s: it attaches to it",
              nick, cli_account(cli), cli_name(holder));
    return 1;
  }
  log_write(LS_USER, L_INFO, 0,
            "Bouncer: the deferred registration's nick %s is %s's now: "
            "433, the client waits for a new NICK", nick, cli_name(holder));
  send_reply(cli, ERR_NICKNAMEINUSE, nick);
  return 0;
}

int bounce_is_pending_registration(const struct Client *cli)
{
  const struct PendingRegistration *p;
  if (!cli)
    return 0;
  for (p = pending_registrations; p; p = p->next) {
    if (p->client == cli)
      return 1;
  }
  for (p = draining_registrations; p; p = p->next) {
    if (p->client == cli)
      return 1;
  }
  return 0;
}

/** The client whose deferred registration the running drain is doing now
 * (register_user() asks: a defer of it is a re-defer). */
static struct Client *drain_current;

/** See include/bouncer_session.h. */
int bounce_is_draining_registration(const struct Client *cli)
{
  return cli && cli == drain_current;
}

void bounce_drain_pending_registrations(void)
{
  static int running;
  struct PendingRegistration *list;

  /* A drain a registration below would set off (none does today) leaves
   * the queue to the next trigger: the running walk owns
   * draining_registrations. */
  if (running)
    return;
  running = 1;
  draining_registrations = pending_registrations;
  pending_registrations = NULL;
  /* One entry at a time off the shared list: a registration below that
   * frees another queued client scrubs that client's entry from it
   * (bounce_remove_pending_registration()), and a registration deferred
   * again goes onto pending_registrations, not into this walk. */
  while ((list = draining_registrations)) {
    struct Client *cli = list->client;
    char taken[NICKLEN + 1];
    draining_registrations = list->next;
    /* Deferred by the chooser's WAIT: while the record it waits on is
     * still unnamed (or still keeps its primary for a crossed promote:
     * M-2) and the wait has not ended, a run of register_user() would
     * only meet the same WAIT (its prologue, the chooser and the unwind
     * for nothing, at every released read of any link).  Left queued:
     * the BS A that names the primary (the holder's BX P or BS X) is read
     * and drains it, or the wait timer does (W3 12c-2b carry, Minor 5) --
     * asked for here for this entry's own wait end: the drain that met
     * it can be the wait timer's, for an earlier wait, and nothing else
     * may come (W3 12c-3 fix 1, I-1).  Inside that timer's callback the
     * wait is noted and the timer re-armed (timer_chg); outside it, the
     * armed timer is kept when it ends first, else moved. */
    if (list->wait_until && CurrentTime < list->wait_until) {
      struct BouncerSession *ws =
        bounce_find_by_token_sessid(list->wait_account, list->wait_sessid);
      int rearm = 0;

      if (bounce_wait_entry_stays((long)list->wait_until, (long)CurrentTime,
                                  session_still_waits(ws), &rearm)) {
        list->next = pending_registrations;
        pending_registrations = list;
        bounce_schedule_registration_drain_in(rearm);
        continue;
      }
    }
    ircd_strncpy(taken, list->nick, sizeof(taken));
    MyFree(list);
    /* Its nick went to a peer's N while it waited (I-2). */
    if (cli && !IsDead(cli) && cli_fd(cli) >= 0 && !HasFlag(cli, FLAG_KILLED)
        && IsUnknown(cli) && cli_name(cli)[0] == '\0' && taken[0]
        && !pending_nick_resolve(cli, taken))
      continue;
    /* Skip clients that died waiting (KILL, timeout, SQUIT-via-burst
     * etc.).  ALSO skip clients that haven't received NICK yet — the
     * s_auth.c:725 defer fires the moment SASL completes during a
     * burst, regardless of whether the client has sent NICK.  If we
     * register_user(no-nick) here, the s_user.c:615 assertion
     * `*(cli_name(sptr))` fires before any guard.  These half-
     * registered clients will get their register_user call naturally
     * once NICK arrives (m_nick.c → register_user), so dropping the
     * deferred entry is the right move — natural NICK processing may
     * re-defer if burst is still in progress. */
    /* And never a client that is registered already: a queued client is
     * an unregistered connection until its registration here (both
     * defers; W3 12c-2b fix 2, N3), and register_user()'s prologue must
     * not run twice on one. */
    if (cli && !IsDead(cli) && cli_fd(cli) >= 0
        && !HasFlag(cli, FLAG_KILLED) && IsUnknown(cli)
        && cli_name(cli)[0] != '\0') {
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: draining the deferred registration of %s (fd %d)",
                cli_name(cli), cli_fd(cli));
      drain_current = cli;
      register_user(cli, cli);
      drain_current = NULL;
    } else {
      log_write(LS_USER, L_INFO, 0,
                "Bouncer: dropping the deferred registration of %s (%s)",
                cli && cli_name(cli)[0] ? cli_name(cli) : "*",
                (cli && cli_name(cli)[0] == '\0') ? "no NICK yet"
                                                  : "no longer eligible");
    }
  }
  running = 0;
}
/* ---------------------------------------------------------------- */
/* BX K: Sync snomask to alias                                       */
/* ---------------------------------------------------------------- */

/** Set a session member's server notice mask (and so +s).
 * Sent by the server where the session's mask is known -- where the
 * member that changed it, or the primary a new alias attached to, is
 * connected -- to each other member's server, routed toward the member,
 * so every server delivers its own server notices to its own members.
 *
 * Format: BX K <member_numeric YYXXX> <snomask_decimal> [<stamp> [<origin YY>]]
 *
 * The member may be an alias or the primary.  A live local member gets
 * the mask, +s iff it is non-zero, and is told; a local held ghost's mask
 * went with its socket, so the session keeps it for the revive.  Nothing
 * is synced onward from here: the sender addresses every member itself.
 *
 * Changes are ordered by (stamp, origin), the origin being the server that
 * MADE the change: named on the line, or the line's own source from a
 * sender on an older build.  The later one is kept.  A line under the
 * stamp and origin already kept is that same change for another of our
 * members -- a sender tells each member on its own line, and repeats a
 * stored change to a newly attached device (the BX C answer) -- and is
 * applied to it; the record is not written again.
 */
static int bounce_alias_snomask(struct Client *cptr, struct Client *sptr,
                                int parc, char *parv[])
{
  struct Client *target;
  struct BouncerSession *sess;
  unsigned int snomask;
  time_t ts;
  const char *origin;
  int is_replay = bx_drain_in_progress;

  if (parc < 4)
    return protocol_violation(sptr, "BX K requires 2 parameters");

  /* Older fork servers sent the 3-char client half of the numeric; it
   * resolves nowhere, and deferring it only filled the pending table and
   * broadcast it into every link. */
  if (strlen(parv[2]) != 5) {
    Debug((DEBUG_INFO, "BX K: dropping short numeric %s", parv[2]));
    return 0;
  }

  target = bx_find_user_strict(parv[2]);
  if (!target || !IsUser(target)) {
    /* Burst race: defer the local snomask-set for replay when BX C
     * arrives for this alias.  Forward to the other BX-aware servers on
     * first arrival (they may have BX C state already); replay skips
     * the forward since the original arrival already broadcast. */
    if (!is_replay) {
      defer_bx_for_alias(parv[2], cptr, sptr, parc, parv);
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                               "K %s %s%s%s%s%s", parv[2], parv[3],
                               parc > 4 ? " " : "", parc > 4 ? parv[4] : "",
                               parc > 5 ? " " : "", parc > 5 ? parv[5] : "");
    }
    return 0;
  }

  if (!MyConnect(target)) {
    /* On its way to the member's server, first arrival only.  Never back
     * where it came from: a relay that broadcasts (an older server) would
     * otherwise bounce it between us. */
    if (!is_replay && cli_from(target) != cptr)
      sendcmdto_one(sptr, CMD_BOUNCER_TRANSFER, target, "K %s %s%s%s%s%s",
                    parv[2], parv[3],
                    parc > 4 ? " " : "", parc > 4 ? parv[4] : "",
                    parc > 5 ? " " : "", parc > 5 ? parv[5] : "");
    return 0;
  }

  sess = bounce_get_session(target);
  if (!sess || (!IsBouncerAlias(target) && sess->hs_client != target))
    return 0;   /* not a session member here */

  snomask = (unsigned int)strtoul(parv[3], NULL, 10);
  ts = (parc > 4) ? (time_t)strtoul(parv[4], NULL, 10) : 0;
  /* The server that made the change: named on the line, or (a sender on
   * an older build) the line's own. */
  origin = (parc > 5 && parv[5][0] && strlen(parv[5]) <= 2) ? parv[5]
                                                             : cli_yxx(sptr);
  if (ts == sess->hs_snomask_ts
      && 0 == strcmp(origin, sess->hs_snomask_origin)) {
    /* The change we already took, addressed to another of our members: a
     * sender tells each member of the session on its own line, all under
     * one stamp.  Dropped as "not later", every member here but the first
     * kept what it had -- a second connection never got the mask at all.
     * The session's record is the first line's; this member takes the
     * mask as that one did. */
    if (!IsBouncerHold(target))
      bounce_put_member_snomask(target, snomask, 1);
    return 0;
  }
  if (!bounce_snomask_later(sess, ts, origin)) {
    /* An older change crossing a newer one: whoever made the newer one
     * has sent it everywhere, this one included. */
    Debug((DEBUG_INFO, "BX K: %s %u stamp %Tu from %s is older than %Tu",
           parv[2], snomask, ts, cli_name(sptr), sess->hs_snomask_ts));
    return 0;
  }
  sess->hs_snomask_ts = ts;
  ircd_strncpy(sess->hs_snomask_origin, origin,
               sizeof(sess->hs_snomask_origin));

  if (IsBouncerHold(target)) {
    /* Its mask went with its socket: the revive applies the session's. */
    sess->hs_snomask = snomask;
    sess->hs_snomask_known = 1;
    bounce_session_mark_dirty(sess);
  } else {
    bounce_put_member_snomask(target, snomask, 1);
    sess->hs_snomask = HasFlag(target, FLAG_SERVNOTICE) ? cli_snomask(target) : 0;
    sess->hs_snomask_known = 1;
    bounce_mark_dirty(target);
  }
  Debug((DEBUG_INFO, "BX K: snomask %u on %s (%s)", snomask,
         cli_name(target), parv[2]));
  return 0;
}

/* ---------------------------------------------------------------- */
/* BX V: Visibility (M4b)                                            */
/* ---------------------------------------------------------------- */

/** Handle BX V (Visibility membership).
 *
 * Wire format: <server> BX V <alias_numeric> <sign><channel>
 *   where <sign> is '+' (add CHFL_ALIAS membership) or '-' (remove).
 *
 * Carries an alias-scoped channel-membership change driven by the
 * Phase 4 reconciler.  When a profile loses a channel (auto-shrink
 * via /PART, or PROFILE SET -#x) and the union still wants the
 * channel (another profile has it / account-hold-sticky), the
 * affected aliases' CHFL_ALIAS memberships are removed via BX V
 * without disturbing the primary's network membership.  Symmetric
 * +<channel> for /JOIN-already-member: alias gains CHFL_ALIAS
 * membership locally + on each peer.
 *
 * Distinct from BX C (creates alias + bulk channel list) and BX X
 * (destroys alias entirely).  BX V is per-channel scoped.
 */
static int bounce_alias_visibility(struct Client *cptr, struct Client *sptr,
                                    int parc, char *parv[])
{
  struct Client *alias;
  struct Channel *chptr;
  const char *signed_chan;
  int add;
  int is_replay = bx_drain_in_progress;

  if (parc < 4)
    return protocol_violation(sptr, "BX V requires 2 parameters");

  signed_chan = parv[3];
  if (signed_chan[0] != '+' && signed_chan[0] != '-')
    return protocol_violation(sptr, "BX V channel arg must be +#chan or -#chan");
  add = (signed_chan[0] == '+');

  alias = bx_find_user_strict(parv[2]);
  if (!alias || !IsBouncerAlias(alias)) {
    /* Burst race: alias not yet present locally.  Defer for replay
     * when BX C arrives.  Forward on first arrival. */
    if (!is_replay)
      defer_bx_for_alias(parv[2], cptr, sptr, parc, parv);
    if (!is_replay)
      sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                            "V %s %s", parv[2], parv[3]);
    return 0;
  }

  chptr = FindChannel(signed_chan + 1);
  /* Another server's device is never filed in a local (&) channel of ours:
   * the sender's channel of that name is another channel (W3 12c-3 fix 2,
   * I-1; an older sender still sends it). */
  if (chptr && !(add && !MyConnect(alias) && IsLocalChannel(chptr->chname)))
    bounce_visibility_apply_local(alias, chptr, add);

  /* Forward only on first arrival. */
  if (!is_replay)
    sendcmdto_serv_butone_v3(sptr, CMD_BOUNCER_TRANSFER, cptr,
                          "V %s %s", parv[2], parv[3]);
  return 0;
}

/** Find the bouncer session for a client. */
struct BouncerSession *bounce_get_session(struct Client *cptr)
{
  struct AccountSessions *as;
  struct BouncerSession *s;
  struct BouncerSession *fallback = NULL;
  const char *me_yxx;

  if (!cptr || !IsAccount(cptr))
    return NULL;

  as = bounce_find_by_account(cli_account(cptr));
  if (!as)
    return NULL;

  /* Cross-sessid split-brain leaves multiple sessions for the same
   * account, both with hs_client pointing at the same primary
   * (the one that won reconcile + the post-BS-C replica from peer).
   * The first in linked-list order wins, but list is prepended on
   * add — so the LATEST-created session shadows ours.  Prefer the
   * session where we have a local presence (an alias on this server)
   * since that's the one /CHECK / channel-state / persistence
   * actually care about.  Fall back to first hs_client match. */
  me_yxx = cli_yxx(&me);

  /* If cptr is an alias (locally demoted, or a peer's primary
   * represented locally as an alias), follow the alias→primary link
   * first so we look for hs_client == primary, not == alias. */
  if (IsBouncerAlias(cptr) && cli_alias_primary(cptr))
    cptr = cli_alias_primary(cptr);

  for (s = as->as_sessions; s; s = s->hs_anext) {
    int i;

    /* Primary match (current/usual case for the canonical hs_client). */
    if (s->hs_client == cptr) {
      if (!fallback)
        fallback = s;
      for (i = 0; i < s->hs_alias_count; i++) {
        if (0 == strcmp(s->hs_aliases[i].ba_server, me_yxx))
          return s;
      }
      continue;
    }

    /* Alias match: cptr is recorded as a session alias (full numeric
     * compare against ba_numeric).  This catches /CHECK on a demoted
     * primary, on a peer's primary that we mirror as alias, and any
     * other "Client struct that participates in the session as an
     * alias" lookup.  Without this, bounce_get_session returned NULL
     * for those Clients and the caller (m_check, etc.) thought the
     * Client wasn't in any session despite hs_aliases[] saying it was. */
    {
      char full[6];
      if (cli_user(cptr) && cli_user(cptr)->server) {
        ircd_snprintf(0, full, sizeof(full), "%s%s",
                      cli_yxx(cli_user(cptr)->server), cli_yxx(cptr));
        for (i = 0; i < s->hs_alias_count; i++) {
          if (0 == strcmp(s->hs_aliases[i].ba_numeric, full)) {
            if (!fallback)
              fallback = s;
            break;
          }
        }
      }
    }
  }
  return fallback;
}

/** Find any session for an account (ACTIVE or HOLDING). */
struct BouncerSession *bounce_find_any_session(const char *account)
{
  struct AccountSessions *as = bounce_find_by_account(account);
  if (!as)
    return NULL;
  return as->as_sessions; /* Return first session, regardless of state */
}

/** Stage the hold mark (,H) of our own client's N beside the session id
 * the hint has just armed.  Only the client's home server stamps a mark,
 * and only on an N that carries an account: a server relaying another
 * server's client copies the mark that client's N arrived with
 * (register_user), or sends none.
 *
 * The mark is made of the predicates the same-nick verdict reads for
 * this client here, from the one bounce_nick_side_lookup() call the hint
 * makes (bounce_session_of_primary(): the session the client is the
 * primary or held ghost of, else one that lists it on its alias roster;
 * none when two sessions name it as their primary), so a peer decides
 * from the facts we would:
 *  - held: a held ghost whose session has no live alias (a held ghost
 *    with one counts as live); a client two sessions name is not held;
 *  - primary: the client is @a bs's hs_client (the verdict's
 *    local_is_session_primary).
 * So the ,S beside a held or primary mark is the session's id, and the
 * ,S beside an outsider mark is the client's own id, except:
 *  - a held ghost no session names: h beside its own id;
 *  - a client a session lists only on its alias roster: n beside that
 *    session's id (an alias comes by BX C, never by N, so only a stale
 *    roster entry puts an N-introduced client there);
 *  - a session with an empty id: h or p beside the client's own id.
 * A client two sessions name as their primary gets n beside its own id,
 * which may equal one of theirs (an attach copies the session's id).
 *
 * @param[in] cptr    Our client.
 * @param[in] held    bounce_nick_side_lookup()'s held fact for it.
 * @param[in] primary Its primary fact, from the same call.
 * @return The mark staged, or 0 when none is.
 */
static char bounce_stage_hold_mark(struct Client *cptr, int held, int primary)
{
  char mark;

  if (!MyConnect(cptr) || !IsAccount(cptr))
    return 0;
  mark = bounce_hold_stamp(held, primary);
  sendcmdto_set_s2s_held(mark);
  return mark;
}

/** Set the S2S sessid override for an outgoing N introduction.
 *
 * Stages the client's session id for the ,S compact-tag segment of the
 * next S2S emit: its bouncer session's hs_sessid when it is a member of
 * one, else its own cli_session_id.  Per redesign A.2: bouncer-aware
 * peers use this hint at-N-time for convergence dispatch in m_nick and
 * in the post-burst reconcile.  For a client of ours with an account it
 * also stages the hold mark (,H) beside it: one lookup for both.
 */
char bounce_set_n_sessid_hint(struct Client *cptr)
{
  struct BouncerSession *bs;
  int held = 0, primary = 0;

  if (!cptr || !IsUser(cptr))
    return 0;

  /* Only a member of the session carries its id: the primary, the held
   * ghost, or a connection on the session's alias roster -- what
   * bounce_session_of_primary() finds, the session the same-nick verdict
   * acts on, so the id and the hold mark come from one lookup.  A client
   * two sessions name as their primary carries its own id: neither is
   * the one.  A peer that receives this id treats the
   * client as part of the session: the ghost-rebind auth gate reads it
   * off the wire, and the receiver adopts it as the client's
   * cli_session_id, which the post-burst reconcile and PM history's
   * same-session lookups match on.  Naming a non-member here hands the
   * session to it.
   *
   * 8cf493c added an account fallback: a client in no session took the
   * id of any session of its account.  It served a local user who had
   * registered while a peer it could not reach held its account's
   * session: the user stayed sessionless, and at the relink its burst N
   * needed the held ghost's id for the peer's rebind, which the fallback
   * read from the replica of that session this server still kept from
   * before the split.  841f3ce made that case rare: SQUIT now destroys a
   * replica of the departed server with no local holder, and
   * bounce_auto_resume discards an unattachable replica, so a login that
   * sees one gets a session of its own.  It can still happen: a replica
   * whose primary never resolved (no hs_client, only hs_ghost_numeric)
   * goes at a split only by the origin it recorded, which can be stale,
   * and is neither discarded nor cleaned up when the ghost exits, so a
   * login beside it registers sessionless.  Without the fallback that login
   * meets the peer's held ghost as a non-member: classic collision.
   * What the fallback mostly reached was the harmful case: a
   * same-account client that is NOT in the session -- an alt on a legacy
   * server whose N we relay, or a connection that never joined -- was
   * stamped with the session's id, and a fork peer then merged the live
   * session into it. */
  bs = NULL;
  if (IsAccount(cptr)) {
    bs = bounce_nick_side_lookup(cptr, &held, &primary);
    if (bs && bs->hs_sessid[0]) {
      sendcmdto_set_s2s_sessid(bs->hs_sessid);
      return bounce_stage_hold_mark(cptr, held, primary);
    }
  }

  /* Fall back to the unified per-Client session ID populated at
   * make_client.  After Phase A this is always non-empty for clients
   * that went through make_client — locally-minted for non-bouncer
   * authed clients and ephemerals.  When we relay an N for a client
   * whose origin server sent ,S (bouncer-aware peer),
   * format_s2s_tags_with_client prefers cli_s2s_sessid over this
   * override — so this fallback only fires when the upstream didn't
   * carry a sessid, letting our minted value propagate downstream. */
  if (cli_session_id(cptr)[0]) {
    sendcmdto_set_s2s_sessid(cli_session_id(cptr));
    return bounce_stage_hold_mark(cptr, held, primary);
  }
  return 0;
}

/** See include/bouncer_session.h. */
int bounce_hold_marks_trusted(struct Client *home)
{
  struct Client *s;
  int hops = 0, hops_with_h = 0, reached_us = 0, sent_h = 0;

  if (!home)
    return 0;
  /* Walk from the client's home toward us, to our direct link. */
  for (s = home; s && IsServer(s) && !IsMe(s); s = cli_serv(s)->up) {
    hops++;
    if (IsHoldMark(s))
      hops_with_h++;
    if (cli_serv(s)->up && IsMe(cli_serv(s)->up)) {
      reached_us = 1;
      sent_h = IsHoldMarkSent(s);
      break;
    }
  }
  return bounce_hold_marks_trusted_path(hops, hops_with_h, reached_us, sent_h,
                                        feature_bool(FEAT_P10_MESSAGE_TAGS));
}

/** See include/bouncer_session.h. */
void bounce_note_burst_stamp(struct Client *c, struct Client *link, char mark)
{
  if (!c || !link || !MyConnect(c) || !cli_connect(c))
    return;
  con_burst_stamp_link(cli_connect(c)) = link;
  con_burst_stamp_serial(cli_connect(c)) =
    cli_serv(link) ? cli_serv(link)->link_serial : 0;
  con_burst_stamp(cli_connect(c)) = mark;
}

/** The mark a refusal pinned for our client @a c toward this
 * establishment of @a link (bounce_pin_burst_stamp()), or 0. */
static char burst_pin_for(struct Client *c, struct Client *link)
{
  struct Connection *con = cli_connect(c);

  /* The link, and this establishment of it: a Client pointer is reused
   * by a later link, a serial never. */
  if (con_burst_pin_link(con) != link || !cli_serv(link)
      || !con_burst_pin_serial(con)
      || con_burst_pin_serial(con) != cli_serv(link)->link_serial)
    return 0;
  return con_burst_pin(con);
}

/** See include/bouncer_session.h. */
void bounce_pin_burst_stamp(struct Client *c, struct Client *link, char mark)
{
  if (!c || !link || !MyConnect(c) || !cli_connect(c) || !cli_serv(link))
    return;
  /* Only a burst that is still to come can say otherwise. */
  if (!IsBurstGated(link))
    return;
  /* Only a refusal decided as a live primary.  That one a hold undoes:
   * stated as a ghost, our client loses to the other end's live one,
   * which we refused.  A refusal decided as a held ghost was against
   * another held ghost, and that one yields to our client revived as
   * well: stated as it is, nothing is contradicted, while "held" would
   * leave the other end holding a session whose user is back. */
  if (mark != BOUNCE_HOLD_MARK_PRIMARY)
    return;
  /* The first refusal stands: the other end decides once. */
  if (burst_pin_for(c, link))
    return;
  con_burst_pin_link(cli_connect(c)) = link;
  con_burst_pin_serial(cli_connect(c)) = cli_serv(link)->link_serial;
  con_burst_pin(cli_connect(c)) = mark;
}

/** See include/bouncer_session.h. */
char bounce_burst_stamp_for(struct Client *c, struct Client *link)
{
  if (!c || !link || !MyConnect(c) || !cli_connect(c) || !cli_serv(link))
    return 0;
  /* The link is still bursting to us: what its server reads about our
   * client, for an N of that burst, is what our burst states.  After its
   * burst it has had our later lines too. */
  if (!IsBurst(link))
    return 0;
  /* Our burst to it is held back and has stated nothing yet: what it
   * will state, if a refusal fixed that. */
  if (IsBurstGated(link))
    return burst_pin_for(c, link);
  /* Our burst went out.  The link, and this establishment of it: a
   * Client pointer is reused by a later link. */
  if (cli_burst_stamp_link(c) != link
      || cli_burst_stamp_serial(c) != cli_serv(link)->link_serial)
    return 0;
  return cli_burst_stamp(c);
}

/** See include/bouncer_session.h. */
char bounce_set_burst_n_hint(struct Client *acptr, struct Client *link)
{
  char mark = bounce_set_n_sessid_hint(acptr);

  if (!acptr || !link || !IsUser(acptr) || !cli_user(acptr))
    return mark;
  if (MyConnect(acptr)) {
    /* Ours: stamped above, kept by the caller.  We kept it, as a live
     * primary, against an N of this link while this burst was held back:
     * the burst states what that was decided from, not the ghost the
     * client has become since (bounce_pin_burst_stamp()).  Only for a
     * held ghost: a client that left its session's primary slot
     * meanwhile is stated as it is. */
    char pin = cli_connect(acptr) ? burst_pin_for(acptr, link) : 0;

    if (pin && pin != mark && mark == BOUNCE_HOLD_MARK_HELD) {
      sendcmdto_set_s2s_held(pin);
      mark = pin;
    }
    return mark;
  }
  /* Another server's: this establishment of the link meets it by our
   * burst.  A serial is never used twice. */
  cli_user(acptr)->burst_intro_serial =
    cli_serv(link) ? cli_serv(link)->link_serial : 0;
  return mark;
}

/** Purge per-Client ephemeral session-scoped state on exit.
 *
 * See bouncer_session.h for the contract.  Dispatches to each ephemeral
 * subsystem that maintains session-anchored state.  No-op for clients
 * whose state is owned by a persistent backing (bouncer-attached
 * accounts continue to hold their state in the bouncer record /
 * account-anchored CFs), but for the PM ring, which every connection
 * may have.
 *
 * METADATA state is keyed by Client* (cli_metadata) and freed alongside
 * the Client struct itself, so no explicit purge hook is needed there.
 */
void ephemeral_purge_session(struct Client *cli)
{
  if (!cli || !IsUser(cli))
    return;
  if (cli_session_id(cli)[0]) {
    presence_purge_session(cli_session_id(cli));
    readmarker_ephemeral_purge(cli_session_id(cli));
  }
  /* Free the per-Client PM ring: a connection's own, whether or not
   * the client has an account (a bouncer session's device has one too:
   * the private messages a recipient's SILENCE kept from being
   * delivered).  Safe to call even when the ring was never allocated
   * (no-op).  Doesn't need cli_session_id because the ring is keyed by
   * Client* directly. */
  chathistory_ephemeral_purge(cli);
}

/** Report @a who's own away state, a connection of ours: `BX U <YYXXX>
 * :aw=<0|1|2>[ <text>]` (W3 Task 16: the text of an away with one; an
 * older receiver atoi()s the state and ignores it), to @a link, or to
 * every IRCv3-aware link when @a link is NULL, always with the event that
 * set it -- its msgid and time, stored on the Connection with the state
 * (fix round 2): a re-report (the burst, a BS A, a re-point, the attach
 * right behind BX C) carries the event it stands for, so the server
 * deciding the session orders it by when it happened, not by when it
 * arrived.  The server of the session's primary aggregates from it, and
 * webpush judges attention by it. */
static void own_away_send(struct Client *who, struct Client *link)
{
  struct Connection *con;
  char full[6];
  int state;

  if (!who || !MyConnect(who) || !IsUser(who) || !cli_user(who)
      || !cli_user(who)->server || !(con = cli_connect(who)))
    return;
  state = con_pre_away(con);
  if (state > BOUNCE_AWAY_STAR)
    return;
  ircd_snprintf(0, full, sizeof(full), "%s%s",
                cli_yxx(cli_user(who)->server), cli_yxx(who));
  if (con_pre_away_msgid(con)[0] && con_pre_away_ms(con))
    sendcmdto_set_s2s_tags(con_pre_away_ms(con), con_pre_away_msgid(con));
  if (link) {
    /* sendcmdto_one() takes the armed msgid and time, and clears them. */
    if (state == BOUNCE_AWAY_AWAY && con_pre_away_msg(con)[0])
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link, "U %s :aw=1 %s", full,
                    con_pre_away_msg(con));
    else
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, link, "U %s :aw=%d", full,
                    state);
    return;
  }
  if (con_pre_away_msgid(con)[0] && con_pre_away_ms(con))
    sendcmdto_want_s2s_tags(1);
  if (state == BOUNCE_AWAY_AWAY && con_pre_away_msg(con)[0])
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL, "U %s :aw=1 %s",
                             full, con_pre_away_msg(con));
  else
    sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, NULL, "U %s :aw=%d",
                             full, state);
}

/** See include/bouncer_session.h. */
void bounce_note_away_state(struct Client *who)
{
  if (!who || !MyConnect(who) || !IsUser(who) || !IsAccount(who)
      || !cli_user(who) || !cli_user(who)->server)
    return;
  if (!bounce_has_sessions(cli_user(who)->account))
    return;
  own_away_send(who, NULL);
}

int bounce_activity_quiet(const char *account)
{
  long long idle = account ? webpush_idle_window(account) : 0;
  long long quiet = BOUNCE_ACTIVITY_QUIET;
  if (idle > 0 && idle / 2 < quiet)
    quiet = idle / 2;
  return quiet < 1 ? 1 : (int)quiet;
}

/** Record per-connection activity for bouncer-aware tiebreaking.
 *
 * Per redesign B.1: D.2's primary-identity tiebreaker operates on
 * per-connection granularity (oldest cli_firsttime → highest
 * last_active → lex on numeric).  This requires tracking last_active
 * per connection — primary's value lives on session->hs_last_active,
 * each alias's on its hs_aliases[i].ba_last_active entry.
 *
 * Called from the general idle-update chokepoints so every non-trivial
 * activity from a bouncer connection bumps the right slot.
 */
static void record_activity(struct Client *from, int forced)
{
  struct AccountSessions *as;
  struct BouncerSession *sess;

  if (!from || !IsUser(from) || !IsAccount(from))
    return;

  as = bounce_find_by_account(cli_account(from));
  if (!as)
    return;

  if (IsBouncerAlias(from)) {
    /* Alias: walk the account's sessions, find the matching alias
     * entry by full YYXXX numeric, bump ba_last_active. */
    char full_numeric[6];
    int i;
    if (!cli_user(from) || !cli_user(from)->server)
      return;
    ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                  cli_yxx(cli_user(from)->server), cli_yxx(from));
    for (sess = as->as_sessions; sess; sess = sess->hs_anext) {
      for (i = 0; i < sess->hs_alias_count; i++) {
        if (0 == strcmp(sess->hs_aliases[i].ba_numeric, full_numeric)) {
          sess->hs_aliases[i].ba_last_active = CurrentTime;
          /* Quiet -> active transition: tell the replicas.  Every
           * consumer of a remote connection's activity (promotion,
           * session idle, webpush attention) reads the replicated
           * value; before this it was frozen at link-burst time. */
          if (MyConnect(from)
              && bounce_activity_emit_due(forced, 1, (long)CurrentTime,
                                          (long)sess->hs_aliases[i].ba_last_active_emitted,
                                          (long)bounce_activity_quiet(cli_user(from)->account))) {
            sess->hs_aliases[i].ba_last_active_emitted = CurrentTime;
            bounce_emit_last_active(full_numeric, CurrentTime);
          }
          return;
        }
      }
    }
  } else {
    /* Primary: find session whose hs_client is this client, bump
     * hs_last_active.  Reuse bounce_get_session's matching logic. */
    for (sess = as->as_sessions; sess; sess = sess->hs_anext) {
      if (sess->hs_client == from) {
        sess->hs_last_active = CurrentTime;
        /* Same transition rule as aliases; only worth a line when the
         * session has other connections whose servers may read it --
         * unless forced (a withheld connect's comeback: the other
         * servers' last_present reads this clock). */
        if (MyConnect(from) && cli_user(from) && cli_user(from)->server
            && bounce_activity_emit_due(forced, sess->hs_alias_count > 0,
                                        (long)CurrentTime,
                                        (long)sess->hs_last_active_emitted,
                                        (long)bounce_activity_quiet(cli_user(from)->account))) {
          char full_numeric[6];

          ircd_snprintf(0, full_numeric, sizeof(full_numeric), "%s%s",
                        cli_yxx(cli_user(from)->server), cli_yxx(from));
          sess->hs_last_active_emitted = CurrentTime;
          bounce_emit_last_active(full_numeric, CurrentTime);
        }
        return;
      }
    }
  }
}

void bounce_record_activity(struct Client *from)
{
  record_activity(from, 0);
}

void bounce_record_activity_forced(struct Client *from)
{
  record_activity(from, 1);
}

time_t bounce_session_last_active(struct BouncerSession *session)
{
  time_t best = 0;
  int i;

  if (!session)
    return 0;
  if (session->hs_client && MyConnect(session->hs_client)
      && cli_user(session->hs_client) && cli_user(session->hs_client)->last > best)
    best = cli_user(session->hs_client)->last;
  if (session->hs_last_active > best)
    best = session->hs_last_active;
  for (i = 0; i < session->hs_alias_count; i++) {
    struct Client *alias = findNUser(session->hs_aliases[i].ba_numeric);
    time_t la = session->hs_aliases[i].ba_last_active;
    if (alias && MyConnect(alias) && cli_user(alias) && cli_user(alias)->last > la)
      la = cli_user(alias)->last;
    if (la > best)
      best = la;
  }
  return best;
}

/** Another server's member's last own-away event (W3 Task 16 fix round
 * 2): the time and msgid its report carried, kept with its own state on
 * its User -- allocated only for a client that reported one. */
struct UserAwayEvent {
  uint64_t ms;                       /**< the event's time (epoch ms); 0 none */
  char msgid[S2S_MSGID_BUFSIZE];     /**< its msgid; "" none */
};

/** See include/bouncer_session.h. */
int bounce_member_own_away(struct Client *c, const char **text, uint64_t *ms,
                           const char **msgid)
{
  if (text)
    *text = NULL;
  if (ms)
    *ms = 0;
  if (msgid)
    *msgid = "";
  if (!c || !IsUser(c) || !cli_user(c))
    return BOUNCE_AWAY_UNKNOWN;
  if (MyConnect(c)) {
    /* Ours, a held ghost included: its own connection says. */
    struct Connection *con = cli_connect(c);

    if (!con || con_pre_away(con) > BOUNCE_AWAY_STAR)
      return BOUNCE_AWAY_UNKNOWN;
    if (con_pre_away(con) == BOUNCE_AWAY_AWAY && text
        && con_pre_away_msg(con)[0])
      *text = con_pre_away_msg(con);
    if (ms)
      *ms = con_pre_away_ms(con);
    if (msgid)
      *msgid = con_pre_away_msgid(con);
    return con_pre_away(con);
  }
  /* Another server's: what its server replicated, never the link's
   * Connection (#13). */
  if (!cli_user(c)->own_away_known)
    return BOUNCE_AWAY_UNKNOWN;
  if (cli_user(c)->own_away == BOUNCE_AWAY_AWAY && text)
    *text = cli_user(c)->own_away_msg;
  if (cli_user(c)->own_away_ev) {
    if (ms)
      *ms = cli_user(c)->own_away_ev->ms;
    if (msgid)
      *msgid = cli_user(c)->own_away_ev->msgid;
  }
  return cli_user(c)->own_away;
}

/** Keep @a c's own away state as its server replicates it (BX U aw=, or
 * an older server's AWAY from it, read by bounce_away_parse()), with the
 * event it stands for (@a ms, @a msgid: fix round 2).  An untimed report
 * of what we have already (an older server's re-report while it bursts)
 * keeps the event we had.  Another server's client only. */
static void member_own_away_set(struct Client *c,
                                const struct bounce_away_report *r,
                                uint64_t ms, const char *msgid)
{
  struct User *u = cli_user(c);
  int same;

  if (!u || MyConnect(c) || r->state < BOUNCE_AWAY_PRESENT
      || r->state > BOUNCE_AWAY_STAR)
    return;
  same = u->own_away_known && u->own_away == r->state
         && (r->state != BOUNCE_AWAY_AWAY
             || (!u->own_away_msg == !r->text
                 && (!r->text || (strlen(u->own_away_msg) == r->len
                                  && 0 == memcmp(u->own_away_msg, r->text,
                                                 r->len)))));
  if (!same) {
    u->own_away_known = 1;
    u->own_away = (unsigned char)r->state;
    if (u->own_away_msg) {
      MyFree(u->own_away_msg);
      u->own_away_msg = NULL;
    }
    if (r->state == BOUNCE_AWAY_AWAY && r->text) {
      u->own_away_msg = (char *)MyMalloc(r->len + 1);
      memcpy(u->own_away_msg, r->text, r->len);
      u->own_away_msg[r->len] = '\0';
    }
  }
  if (!ms && same)
    return;
  if (!u->own_away_ev) {
    if (!ms)
      return;
    u->own_away_ev = (struct UserAwayEvent *)MyMalloc(sizeof(*u->own_away_ev));
  }
  u->own_away_ev->ms = ms;
  ircd_strncpy(u->own_away_ev->msgid, msgid ? msgid : "",
               sizeof(u->own_away_ev->msgid));
}

/** The away aggregation's view of session @a s: its primary first, then
 * every live device on its roster, each with its own state and the event
 * that set it (bounce_member_own_away()), whose msgid goes to @a msgids.
 * @return the number of members. */
static int session_away_members(struct BouncerSession *s,
                                struct bounce_away_member *m,
                                const char **msgids)
{
  int n = 0;
  int i;

  if (s->hs_client) {
    m[n].state = bounce_member_own_away(s->hs_client, &m[n].text, &m[n].ms,
                                        &msgids[n]);
    n++;
  }
  for (i = 0; i < s->hs_alias_count && n < BOUNCER_MAX_ALIASES + 1; i++) {
    struct Client *al = findNUser(s->hs_aliases[i].ba_numeric);

    if (!al || !IsBouncerAlias(al) || al == s->hs_client)
      continue;
    m[n].state = bounce_member_own_away(al, &m[n].text, &m[n].ms, &msgids[n]);
    n++;
  }
  return n;
}

/** Decide session @a s's away state (W3 Task 16; user decisions
 * 2026-11-07: the server holding the primary decides; on any other server
 * this does nothing -- it reported its devices, and hears the primary's
 * AWAY).  Aggregates every member's own state (bounce_away_aggregate():
 * the newest explicit event's text wins) and, when the session's state or
 * its text changed: every local member's away is set to it, AWAY goes
 * from the primary to every link (a star as the configured word to a
 * legacy one, away_send_to_servers()) and the primary's channels here are
 * told (away-notify).  The line carries the winning event's msgid and
 * time the first time that event is shown (bounce_away_first_showing():
 * newer than hs_effective_away_ms); any other decision -- a member
 * leaving, a merge, an older event surfacing again -- mints its own.
 *
 * A decision due on a line from a direct link in its merge window waits
 * for that link's barrier PONG (the record is marked pending on it), where
 * it is decided once from the whole merged membership (fix round 5:
 * bounce_away_merge_step()); with @a force (that PONG, a promote's flush,
 * the link going) it decides now.  Any decision that runs clears the mark:
 * it computed the whole current state.
 *
 * @param[in] s     The session.
 * @param[in] told  A connection of ours already answered (305/306): not
 *                  told again by away-notify; or NULL.
 * @param[in] force Decide now even on a line from a link in its window. */
static void session_away_decide_as(struct BouncerSession *s,
                                   struct Client *told, int force)
{
  struct bounce_away_member m[BOUNCER_MAX_ALIASES + 1];
  const char *msgids[BOUNCER_MAX_ALIASES + 1];
  struct Client *primary;
  const char *agg;
  const char *fallback;
  char eff_msg[AWAYLEN + 1];
  char away_msgid[64] = "";
  uint64_t time_ms;
  int n, prev, now, winner, i;

  if (!s || !s->hs_client)
    return;
  primary = s->hs_client;
  /* Defensive: if exit_one_client failed to null hs_client when the
   * primary was freed (pre-existing burst-desync can leave hs_client !=
   * dying bcptr, so the session-owner cleanup branch skips), MyConnect /
   * cli_user reads below would deref freed memory.  IsUser is a cheap
   * sanity gate -- a freed Client has cli_status zeroed in the typical
   * free path.  Not bulletproof against full UAF (reused memory could
   * pass), but pairs with the tokenHash sweep in exit_one_client. */
  if (!IsUser(primary) || !cli_user(primary)) {
    s->hs_client = NULL;
    s->hs_away_merge_link = NULL;
    return;
  }

  /* One writer per session: the server of its primary (a held ghost
   * included).  Any other server has reported its own devices (BX U aw=)
   * and leaves the session to that one; the AWAY it then hears from the
   * primary is the session's (bounce_effective_away_heard()).  A merge
   * decision pending here is the new holder's now. */
  if (bounce_away_role(MyConnect(primary)) != BOUNCE_AWAY_DECIDES) {
    s->hs_away_merge_link = NULL;
    return;
  }

  /* A line from a direct link in its merge window (a relink's merge lines
   * arrive one at a time: deciding on each would show an away and back):
   * wait for its barrier PONG (fix round 5).  Our own clients' actions, a
   * timer, a link out of its window: decide now. */
  if (!force) {
    struct Client *in = sendcmdto_inbound_link();
    int from_link = in && IsServer(in) && MyConnect(in) && cli_serv(in);

    if (bounce_away_merge_step(
          bounce_away_merge_decide_event(from_link,
                                         from_link && cli_serv(in)->away_merge),
          s->hs_away_merge_link != NULL, s->hs_away_merge_link == in)
        == BOUNCE_AWAY_MERGE_DEFER) {
      s->hs_away_merge_link = in;
      return;
    }
  }
  s->hs_away_merge_link = NULL;

  n = session_away_members(s, m, msgids);
  prev = s->hs_effective_away;
  fallback = feature_str(FEAT_AWAY_STAR_MSG);
  now = bounce_away_aggregate(m, n,
                              prev == BOUNCE_AWAY_AWAY ? s->hs_effective_away_msg
                                                       : NULL,
                              fallback, &agg, &winner);
  ircd_strncpy(eff_msg, agg, sizeof(eff_msg));
  if (now == prev && (now != BOUNCE_AWAY_AWAY
                      || 0 == strcmp(eff_msg, s->hs_effective_away_msg)))
    return;

  /* Every local member shows the session's state (WHOIS, the PRIVMSG
   * auto-reply): one user, whichever connection is asked. */
  if (MyConnect(primary))
    user_set_away(cli_user(primary), now ? eff_msg : NULL);
  for (i = 0; i < s->hs_alias_count; i++) {
    struct Client *al = findNUser(s->hs_aliases[i].ba_numeric);

    if (al && IsBouncerAlias(al) && MyConnect(al))
      user_set_away(cli_user(al), now ? eff_msg : NULL);
  }

  /* The line's msgid and time: the winning event's on its first showing
   * (one msgid per user action, on its report and on this line), else a
   * new msgid with the HLC's time -- a later, different line under an old
   * msgid could be dropped as a duplicate (the single-msgid rule). */
  if (winner >= 0 && bounce_away_first_showing(m[winner].ms,
                                               s->hs_effective_away_ms)) {
    time_ms = m[winner].ms;
    if (feature_bool(FEAT_MSGID) && msgids[winner] && msgids[winner][0])
      ircd_strncpy(away_msgid, msgids[winner], sizeof(away_msgid));
    else if (feature_bool(FEAT_MSGID))
      generate_msgid(away_msgid, sizeof(away_msgid));
  } else {
    if (feature_bool(FEAT_MSGID))
      generate_msgid(away_msgid, sizeof(away_msgid));
    time_ms = history_event_time_ms(NULL);
  }
  if (away_msgid[0]) {
    sendcmdto_set_s2s_tags(time_ms, away_msgid);
    sendcmdto_want_s2s_tags(1);
  }
  away_send_to_servers(primary, NULL, now ? eff_msg : NULL);
  if (away_msgid[0])
    sendcmdto_set_client_event(away_msgid, time_ms);
  /* Every channel member here, the primary's own socket too (it did not
   * ask), but the connection that asked: it had its 305/306. */
  if (now == BOUNCE_AWAY_PRESENT)
    sendcmdto_common_channels_capab_butone(primary, CMD_AWAY, told,
                                           CAP_AWAYNOTIFY, CAP_NONE, "");
  else
    away_notify_common(primary, told, eff_msg);
  sendcmdto_set_client_msgid(NULL);

  s->hs_effective_away = now;
  ircd_strncpy(s->hs_effective_away_msg, now ? eff_msg : "", AWAYLEN + 1);
  s->hs_effective_away_ms = time_ms;
}

/** Decide session @a s's away (session_away_decide_as()): deferred to the
 * barrier PONG on a merge line from a link in its window. */
static void session_away_decide(struct BouncerSession *s, struct Client *told)
{
  session_away_decide_as(s, told, 0);
}

/** A promote or install that recomputes nothing is about to change @a s's
 * face (no recompute at a promote): a merge decision pending on a link is
 * decided first, with the membership before the promote, so the merge's
 * effect is not lost and nothing is recomputed because of the promote --
 * unless the promote is itself a step of that merge (a line from the very
 * link the record waits on), whose PONG then decides the merged whole
 * (fix round 5, bounce_away_merge_step()). */
static void away_merge_promote(struct BouncerSession *s)
{
  if (!s)
    return;
  if (bounce_away_merge_step(BOUNCE_AWAY_MERGE_PROMOTE,
                             s->hs_away_merge_link != NULL,
                             s->hs_away_merge_link != NULL
                             && s->hs_away_merge_link == sendcmdto_inbound_link())
      == BOUNCE_AWAY_MERGE_FLUSH_THEN_PROMOTE)
    session_away_decide_as(s, NULL, 1);
}

/** The records whose away decision waits on @a link's merge window take
 * their step for @a ev (its PONG, or its going): each is decided once. */
static void away_merge_decide_pending(struct Client *link,
                                      enum bounce_away_merge_event ev)
{
  struct BouncerSession *s;
  int i;

  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext) {
      if (!s->hs_away_merge_link)
        continue;
      if (bounce_away_merge_step(ev, 1, s->hs_away_merge_link == link)
          != BOUNCE_AWAY_MERGE_DECIDE_PENDING)
        continue;
      session_away_decide_as(s, NULL, 1);
      s->hs_away_merge_link = NULL;
    }
}

/** See include/bouncer_session.h. */
void bounce_away_merge_link_up(struct Client *link)
{
  if (!link || !IsServer(link) || !MyConnect(link) || !cli_serv(link))
    return;
  cli_serv(link)->away_merge =
    bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINK_UP,
                             cli_serv(link)->away_merge, IsIRCv3Aware(link));
}

/** See include/bouncer_session.h. */
void bounce_away_merge_link_gone(struct Client *link)
{
  if (!link || !MyConnect(link))
    return;
  if (cli_serv(link))
    cli_serv(link)->away_merge =
      bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINK_GONE,
                               cli_serv(link)->away_merge, 0);
  /* Its server's clients go with it: no line of theirs is still to be
   * answered (relay_left_announced()). */
  relay_left_forget(link);
  away_merge_decide_pending(link, BOUNCE_AWAY_MERGE_LINK_GONE);
}


/** A new face of a session shows what L shows of it (W3 Task 16 fix
 * rounds 1 and 2, I-1 and A-1; user decision 3: a promote changes nothing
 * anyone sees).  WHOIS and the PRIVMSG auto-reply read the face's own
 * User, and a fork server must show every face as the legacy servers it
 * feeds do:
 *  - a face renumbered in place (a BX P: a promote, the BX P install, a
 *    held ghost's yield, a swap's demote) keeps the old face's away, so
 *    @a from's displayed away -- else, with no outgoing face (a SQUIT
 *    promote), the session's state -- goes onto @a face's User;
 *  - a face introduced by its own N (a held copy's yield, a demote with
 *    no swap, a BS A install, an attach) keeps its own: the caller passes
 *    @a from == @a face, which keeps what it shows (as a rebind does).
 * No line and no aggregation; a User write only (#13).
 *
 * Then every record of ours whose primary @a face is takes that as its
 * state (hs_effective_away/_msg): the baseline the next decision compares
 * against, so a mismatch neither sends a change nobody made nor swallows
 * a real one.
 *
 * @param[in] s    The session (its state stands in for a gone face), or NULL.
 * @param[in] from The outgoing face, or NULL.
 * @param[in] face The new face. */
static void face_keeps_shown_away(struct BouncerSession *s, struct Client *from,
                                  struct Client *face)
{
  char shown[AWAYLEN + 1];
  struct bounce_away_report r;
  struct AccountSessions *as;
  struct BouncerSession *rec;

  if (!face || !IsUser(face) || !cli_user(face))
    return;
  if (from && IsUser(from) && cli_user(from))
    ircd_strncpy(shown, cli_user(from)->away ? cli_user(from)->away : "",
                 sizeof(shown));
  else if (s)
    ircd_strncpy(shown, s->hs_effective_away != BOUNCE_AWAY_PRESENT
                        ? s->hs_effective_away_msg : "", sizeof(shown));
  else
    return;
  if (from != face)
    user_set_away(cli_user(face), shown[0] ? shown : NULL);

  bounce_away_parse(shown, BOUNCE_AWAY_FORM_LINE, AWAYLEN, &r);
  as = IsAccount(face) ? bounce_find_by_account(cli_user(face)->account) : NULL;
  for (rec = as ? as->as_sessions : NULL; rec; rec = rec->hs_anext) {
    if (rec->hs_client != face)
      continue;
    if (rec->hs_effective_away != r.state
        || 0 != strcmp(rec->hs_effective_away_msg, shown))
      log_write(LS_USER, L_INFO, 0, "Bouncer: session %s of %s shows \"%s\" "
                "on its new face %s, its state said %d \"%s\": the state "
                "follows the face", rec->hs_sessid, rec->hs_account, shown,
                cli_name(face), rec->hs_effective_away,
                rec->hs_effective_away_msg);
    rec->hs_effective_away = r.state;
    ircd_strncpy(rec->hs_effective_away_msg, shown,
                 sizeof(rec->hs_effective_away_msg));
  }
}

/** Is session @a s's primary ours to speak for (the holder)? */
static int restate_primary_ours(struct BouncerSession *s)
{
  struct Client *p = s->hs_client;

  return p && MyConnect(p) && IsUser(p) && !IsBouncerAlias(p) && cli_user(p);
}

/** Restate session @a s's decided away toward @a link: AWAY from its
 * primary (ours) with a minted msgid and the HLC's time -- the decided
 * state toward an IRCv3-aware link, present included; toward a legacy
 * link only a state that is not present.  The decision the session has:
 * nothing is decided here. */
static void restate_one(struct BouncerSession *s, struct Client *link)
{
  struct Client *p = s->hs_client;
  int aware = IsIRCv3Aware(link);
  char msgid[64] = "";

  if (!restate_primary_ours(s))
    return;
  if (s->hs_state != BOUNCE_ACTIVE && s->hs_state != BOUNCE_HOLDING)
    return;
  /* A legacy link's faces from our burst are fresh, so present: it is
   * told only an away. */
  if (!aware && s->hs_effective_away == BOUNCE_AWAY_PRESENT)
    return;
  /* A line of its own: a minted msgid and the HLC's time (never an earlier
   * event's, which its first showing carried). */
  if (aware && feature_bool(FEAT_MSGID)) {
    generate_msgid(msgid, sizeof(msgid));
    sendcmdto_set_s2s_tags(history_event_time_ms(NULL), msgid);
  }
  if (s->hs_effective_away == BOUNCE_AWAY_PRESENT)
    sendcmdto_one(p, CMD_AWAY, link, "");
  else if (s->hs_effective_away == BOUNCE_AWAY_STAR)
    sendcmdto_one(p, CMD_AWAY, link, ":%s",
                  aware ? "*" : away_text_for(NULL, "*"));
  else
    sendcmdto_one(p, CMD_AWAY, link, ":%s",
                  s->hs_effective_away_msg[0] ? s->hs_effective_away_msg
                                              : BOUNCE_AWAY_WORD);
}

/** Can a restatement go toward @a link (a direct server link, not going)? */
static int restate_link_ok(struct Client *link)
{
  return link && IsServer(link) && MyConnect(link) && !IsDead(link)
         && !HasFlag(link, FLAG_CLOSING);
}

/** See include/bouncer_session.h. */
void bounce_away_restate_to(struct Client *link)
{
  char token[BOUNCE_AWAY_BARRIER_TOKENLEN];

  if (!restate_link_ok(link) || !cli_serv(link))
    return;
  if (!bounce_away_barrier_token(token, sizeof(token),
                                 cli_serv(link)->link_serial))
    return;
  /* The normal queue, behind our whole burst: a priority PING (as
   * check_pings sends) could overtake it.  One parameter: no AsLL reply
   * (parc > 3 there) and no forwarding (no destination); the far side
   * answers "PONG <itself> :<token>" on its own normal queue, behind every
   * line it made reading our burst (fix round 4). */
  cli_serv(link)->away_barrier = 1;
  sendcmdto_one(&me, CMD_PING, link, ":%s", token);
}

/** See include/bouncer_session.h. */
int bounce_away_barrier_pong(struct Client *link, const char *token)
{
  char expected[BOUNCE_AWAY_BARRIER_TOKENLEN];
  struct BouncerSession *s;
  int i;

  if (!link || !IsServer(link) || !MyConnect(link) || !cli_serv(link))
    return 0;
  if (!bounce_away_barrier_token(expected, sizeof(expected),
                                 cli_serv(link)->link_serial)
      || !bounce_away_barrier_match(cli_serv(link)->away_barrier, token,
                                    expected))
    return 0;
  /* Once per establishment: a repeat PONG finds the barrier cleared. */
  cli_serv(link)->away_barrier = 0;
  /* Every line the far side made while reading our burst -- its D.2
   * demote or swap, the BX C converts and re-filed devices with their aw=
   * reports, a retired held ghost's Q -- came ahead of this PONG and has
   * been read.  The link's merge window closes, and each record whose
   * decision those lines deferred is decided once, from the whole merged
   * membership (fix round 5; the relink reconciliation the user allowed,
   * not a recompute: a record with nothing pending is not decided). */
  cli_serv(link)->away_merge =
    bounce_away_merge_window(BOUNCE_AWAY_MERGE_PONG,
                             cli_serv(link)->away_merge, IsIRCv3Aware(link));
  /* ...and every answer to a client we kept against one of its N lines:
   * a BX C that names a primary we do not have is, from here on, what it
   * always was (relay_left_announced()). */
  relay_left_forget(link);
  away_merge_decide_pending(link, BOUNCE_AWAY_MERGE_PONG);
  if (!restate_link_ok(link))
    return 1;
  /* Then each decision of ours is the one after the merge: restate it
   * toward the link, deciding nothing again. */
  for (i = 0; i < BOUNCE_TOKEN_HASHSIZE; i++)
    for (s = tokenHash[i]; s; s = s->hs_tnext)
      restate_one(s, link);
  return 1;
}

/** Re-aggregate effective away across a session and broadcast on change. */
void bounce_recompute_session_away(struct BouncerSession *session)
{
  session_away_decide(session, NULL);
}

/** See include/bouncer_session.h. */
void bounce_session_away_event(struct BouncerSession *session,
                               struct Client *told)
{
  session_away_decide(session, told);
}

/** Does @a c belong to session @a s (its primary, or a device on its
 * roster)? */
static int session_has_member(struct BouncerSession *s, struct Client *c)
{
  return s->hs_client == c || session_roster_has(s, c);
}

/** Another server's member @a c reported its own away state (BX U aw=,
 * or an older server's AWAY from it), its event kept with it: every
 * session of ours it belongs to whose primary is ours decides again (the
 * newest explicit event wins).  @return how many did. */
static int member_away_changed(struct Client *c)
{
  struct AccountSessions *as;
  struct BouncerSession *s;
  int decided = 0;

  if (!c || !IsUser(c) || !IsAccount(c) || !cli_user(c))
    return 0;
  as = bounce_find_by_account(cli_user(c)->account);
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext) {
    if (!s->hs_client || !MyConnect(s->hs_client)
        || !session_has_member(s, c))
      continue;
    session_away_decide(s, NULL);
    decided++;
  }
  return decided;
}

/** See include/bouncer_session.h. */
int bounce_member_away_report(struct Client *c, const char *away,
                              const char *msgid, uint64_t time_ms)
{
  struct bounce_away_report r;
  struct Client *server;
  uint64_t ms;

  if (!c || MyConnect(c) || !IsBouncerAlias(c))
    return 0;
  bounce_away_parse(away, BOUNCE_AWAY_FORM_LINE, AWAYLEN, &r);
  server = cli_user(c) ? cli_user(c)->server : NULL;
  ms = bounce_away_report_ms(time_ms, server && IsBurstOrBurstAck(server),
                             history_event_time_ms(NULL));
  member_own_away_set(c, &r, ms, time_ms ? msgid : "");
  return member_away_changed(c);
}

/** See include/bouncer_session.h. */
void bounce_effective_away_heard(struct Client *primary, const char *away,
                                 uint64_t time_ms)
{
  struct AccountSessions *as;
  struct BouncerSession *s;
  struct bounce_away_report r;

  if (!primary || MyConnect(primary) || !IsAccount(primary)
      || !cli_user(primary))
    return;
  bounce_away_parse(away, BOUNCE_AWAY_FORM_LINE, AWAYLEN, &r);
  as = bounce_find_by_account(cli_user(primary)->account);
  for (s = as ? as->as_sessions : NULL; s; s = s->hs_anext)
    if (s->hs_client == primary) {
      s->hs_effective_away = r.state;
      ircd_strncpy(s->hs_effective_away_msg,
                   r.state == BOUNCE_AWAY_PRESENT ? ""
                   : r.state == BOUNCE_AWAY_STAR ? "*" : away,
                   AWAYLEN + 1);
      /* The line's time is the shown-event mark: an event of a member
       * newer than it is a first showing, should we come to decide. */
      s->hs_effective_away_ms = time_ms ? time_ms : history_event_time_ms(NULL);
    }
}


/** Get the total number of connections for a session. */
int bounce_connection_count(struct BouncerSession *session)
{
  if (!session)
    return 0;
  if (session->hs_state != BOUNCE_ACTIVE || !session->hs_client)
    return 0;
  /* Primary (1) + aliases */
  return 1 + session->hs_alias_count;
}

/** Recompute cli_active from cli_active_own.
 * With the alias system, each alias has its own Client with its own caps,
 * so the primary's cli_active simply mirrors cli_active_own.
 *
 * @param[in] primary The primary client.
 */
void bounce_recompute_session_caps(struct Client *primary)
{
  if (!primary || !MyConnect(primary))
    return;

  /* cli_active == cli_active_own (aliases have their own Client caps) */
  *cli_active(primary) = *cli_active_own(primary);
}

/** Build a union CapSet from the primary connection's active capabilities.
 * With the alias system, each alias has its own Client and own caps,
 * so we just return the primary's caps.
 *
 * @param[in] session Bouncer session.
 * @param[out] out CapSet to populate with the primary's caps.
 */
void bounce_build_union_caps(struct BouncerSession *session, struct CapSet *out)
{
  unsigned int i;
  unsigned int nwords = sizeof(out->bits) / sizeof(out->bits[0]);

  assert(0 != session);
  assert(0 != out);

  /* Just return primary's active caps */
  if (session->hs_client && MyConnect(session->hs_client)) {
    struct CapSet *primary_caps = cli_active(session->hs_client);
    for (i = 0; i < nwords; i++)
      out->bits[i] = primary_caps->bits[i];
  } else {
    for (i = 0; i < nwords; i++)
      out->bits[i] = 0;
  }
}

/** Replay channel state to a client after held session resume.
 *
 * After bounce_attach() transfers memberships from ghost to the new
 * client, the client has channels in its membership list but has
 * never received JOIN/TOPIC/NAMES for them.  This function sends
 * the state the client needs to display the channels.
 *
 * @param[in] cptr  The client that just resumed a held session.
 */
void bounce_send_channel_state(struct Client *cptr)
{
  struct Membership *member;
  int wrap_in_persistence_batch;

  assert(0 != cptr);
  if (!cli_user(cptr))
    return;

  /* Wrap the JOIN/TOPIC/NAMES burst in a batch when the client has
   * negotiated `batch`, has at least one channel to restore, and can know
   * the batch's type: unsolicited output a client may not understand is
   * cap-gated.  The persistence draft defines no batch type, so:
   *  - a connection that negotiated evilnet.github.io/persistence gets a
   *    batch of that type (N027);
   *  - while PERSISTENCE_DRAFT_EXTRAS keeps the old names working, any
   *    other gets the old draft/persistence type, as before, so a client
   *    written against it (Seance before evilnet/seance#327) still
   *    recognises its restore (unknown batch types are tolerated per the
   *    batch spec, the grey area of this transition);
   *  - otherwise the same lines go out unwrapped.
   * Inside another batch open on the answer (a labeled registration
   * line's labeled-response batch) it is nested in it (send.c's nesting
   * model), never left out. */
  {
    const char *batch_type = NULL;

    if (MyConnect(cptr)
        && CapRecipientHas(cptr, CAP_BATCH)
        && cli_user(cptr)->channel != NULL)
      batch_type = persistence_restore_batch_type(
          cli_active_own(cptr),
          feature_bool(FEAT_PERSISTENCE_DRAFT_EXTRAS));
    wrap_in_persistence_batch = batch_type != NULL;
    if (wrap_in_persistence_batch)
      send_batch_start(cptr, batch_type);
  }

  for (member = cli_user(cptr)->channel; member; member = member->next_channel) {
    struct Channel *chptr = member->channel;

    if (IsZombie(member) || IsDelayedJoin(member))
      continue;

    /* draft/persistence M3 filter: skip channels not visible to this
     * client's active profile.  Empty / unset list = all visible. */
    if (!persistence_channel_visible(cptr, chptr->chname))
      continue;

    /* Send JOIN with original msgid and timestamp.  First try the
     * in-memory values (set when the JOIN happened this session), then
     * fall back to querying chathistory for the last JOIN by this nick. */
    {
      char hist_msgid[HISTORY_MSGID_LEN];
      char hist_ts[HISTORY_TIMESTAMP_LEN];
      const char *join_msgid = NULL;
      const char *join_ts = NULL;

      hist_msgid[0] = '\0';
      hist_ts[0] = '\0';

      if (member->join_msgid[0]) {
        /* In-memory: JOIN happened while server was running */
        join_msgid = member->join_msgid;
      }

      /* If no in-memory msgid (e.g. after restart/BURST), query history */
      if (!join_msgid && history_is_available()) {
        if (history_find_last_join(chptr->chname, cli_name(cptr),
                                   hist_msgid, sizeof(hist_msgid),
                                   hist_ts, sizeof(hist_ts))) {
          join_msgid = hist_msgid;
          join_ts = hist_ts;
        }
      }

      /* Set time override: prefer in-memory timeval, then history timestamp */
      if (member->join_tv.tv_sec) {
        char timebuf[40];
        struct tm tm;
        gmtime_r(&member->join_tv.tv_sec, &tm);
        ircd_snprintf(0, timebuf, sizeof(timebuf),
                      "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                      tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                      tm.tm_hour, tm.tm_min, tm.tm_sec,
                      (long)(member->join_tv.tv_usec / 1000));
        sendcmdto_set_client_time(timebuf);
      } else if (join_ts && join_ts[0]) {
        /* History stores Unix "seconds.milliseconds" — convert to ISO 8601 */
        char timebuf[40];
        struct tm tm;
        unsigned long sec = 0;
        unsigned long ms = 0;
        time_t t;
        sscanf(join_ts, "%lu.%lu", &sec, &ms);
        t = (time_t)sec;
        gmtime_r(&t, &tm);
        ircd_snprintf(0, timebuf, sizeof(timebuf),
                      "%04d-%02d-%02dT%02d:%02d:%02d.%03luZ",
                      tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                      tm.tm_hour, tm.tm_min, tm.tm_sec, ms);
        sendcmdto_set_client_time(timebuf);
      }

      if (CapRecipientHas(cptr, CAP_EXTJOIN))
        sendcmdto_one_tags_ext(cptr, CMD_JOIN, cptr, join_msgid,
                               "%H %s :%s", chptr,
                               IsAccount(cptr) ? cli_account(cptr) : "*",
                               cli_info(cptr));
      else
        sendcmdto_one_tags_ext(cptr, CMD_JOIN, cptr, join_msgid,
                               ":%H", chptr);

      sendcmdto_set_client_time(NULL);
    }

    if (chptr->topic[0]) {
      send_reply(cptr, RPL_TOPIC, chptr->chname, chptr->topic);
      send_reply(cptr, RPL_TOPICWHOTIME, chptr->chname, chptr->topic_nick,
                 chptr->topic_time);
    }

    send_markread_on_join(cptr, chptr->chname);

    /* no-implicit-names: ratified 2026-03-18; accept legacy draft/ form too. */
    if (!CapRecipientHas(cptr, CAP_NOIMPLICITNAMES) &&
        !CapRecipientHas(cptr, CAP_NOIMPLICITNAMES_LEGACY))
      do_names(cptr, chptr, NAMES_ALL|NAMES_EON);
  }

  if (wrap_in_persistence_batch)
    send_batch_end(cptr);
}
