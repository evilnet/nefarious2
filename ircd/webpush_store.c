/*
 * webpush_store.c - persistent storage for Web Push subscriptions and VAPID keys
 *
 * Three named column families in the webpush env:
 *   - "subscriptions": per-account push subscriptions
 *     Key:   account\0<sha256_hex(endpoint)[0:16]>
 *     Value: endpoint|p256dh_b64|auth_b64
 *   - "removed": removal markers, one per removed subscription
 *     Key:   <account, case-folded>\0<sha256_hex(endpoint)[0:16]>
 *     Value: the unix second of the removal, in decimal
 *     (created at the first open by a build that has it; a build without
 *     it opens the store all the same and leaves it alone)
 *   - "config": server-level config
 *     Key:   "key/<id>"       Value: webpush_key_format() text (the ring)
 *     Key:   "vapid_privkey"  Value: 32-byte raw private key (pre-ring,
 *                             migrated into the ring at setup)
 *     Key:   anything else    Value: opaque (bad-key quarantine, markers)
 *
 * Routes through the storage abstraction (db_env.h / db_txn.h /
 * db_cursor.h).  Backend (libmdbx today, RocksDB after migration) is
 * selected at link time.
 */

#include "config.h"

#ifdef USE_ROCKSDB  /* abstraction available */

#include "db_casefold.h"
#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "webpush_expiry.h"
#include "webpush_list.h"
#include "webpush_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------------------
 * Storage state
 * ---------------------------------------------------------------------------*/

static struct db_env *webpush_env = NULL;
static struct db_cf  *webpush_sub_cf = NULL;     /* subscriptions */
static struct db_cf  *webpush_cfg_cf = NULL;     /* config (VAPID key) */
static struct db_cf  *webpush_rem_cf = NULL;     /* removal markers */
static int            webpush_db_available = 0;

#define WEBPUSH_MAX_DBS     3
#define WEBPUSH_MAP_SIZE    (10UL * 1024 * 1024)  /* 10 MB */
#define WEBPUSH_KEY_MAX     256

/* ---------------------------------------------------------------------------
 * Key building helpers (unchanged from libmdbx version)
 * ---------------------------------------------------------------------------*/

static int build_sub_key(char *key, int keysize,
                         const char *account, const char *endpoint)
{
  int pos;
  int acct_len;

  if (!account || !endpoint)
    return -1;

  acct_len = (int)strlen(account);
  if (acct_len + 1 + WEBPUSH_SUB_ID_LEN + 1 > keysize)
    return -1;

  memcpy(key, account, acct_len);
  pos = acct_len;
  key[pos++] = '\0';

  /* The hash suffix is the subscription's id (webpush_list.h): WEBPUSH
   * LIST shows it and UNREGISTER <id> names it, so both must come from
   * the one function. */
  if (webpush_sub_id(endpoint, key + pos) != 0)
    return -1;
  pos += WEBPUSH_SUB_ID_LEN;

  return pos;
}

static int build_prefix_key(char *key, int keysize, const char *account)
{
  int acct_len;

  if (!account)
    return -1;

  acct_len = (int)strlen(account);
  if (acct_len + 1 > keysize)
    return -1;

  memcpy(key, account, acct_len);
  key[acct_len] = '\0';

  return acct_len + 1;
}

/** The key of a removal marker: the account FOLDED (db_casefold_bytes(),
 * as every store key that embeds a name is), a NUL, the endpoint's id.
 * Unlike a subscription's key, which is the account as given: a marker
 * written under one spelling of an account refuses a record that arrives
 * under another. */
static int build_removed_key(char *key, int keysize,
                             const char *account, const char *endpoint)
{
  int acct_len;

  if (!account || !endpoint)
    return -1;

  acct_len = (int)strlen(account);
  if (acct_len == 0 || acct_len + 1 + WEBPUSH_SUB_ID_LEN + 1 > keysize)
    return -1;

  db_casefold_bytes(key, account, (size_t)acct_len);
  key[acct_len] = '\0';
  if (webpush_sub_id(endpoint, key + acct_len + 1) != 0)
    return -1;
  return acct_len + 1 + WEBPUSH_SUB_ID_LEN;
}

/** The prefix of an account's removal markers: the folded account and
 * its NUL. */
static int build_removed_prefix(char *key, int keysize, const char *account)
{
  int acct_len;

  if (!account)
    return -1;

  acct_len = (int)strlen(account);
  if (acct_len == 0 || acct_len + 1 > keysize)
    return -1;

  db_casefold_bytes(key, account, (size_t)acct_len);
  key[acct_len] = '\0';
  return acct_len + 1;
}

/** A marker's stored value as a removal time; 0 when it is not one. */
static long long removed_value(const void *v, size_t vlen)
{
  char buf[24];

  if (!v || vlen == 0 || vlen >= sizeof(buf))
    return 0;
  memcpy(buf, v, vlen);
  buf[vlen] = '\0';
  return webpush_time_parse(buf);
}

/** Whether a walk that stopped with @a rc stopped on a store error: the
 * end of the data is DB_NOTFOUND, a loop left early is still DB_OK.  A
 * walk cut short by an error must not pass for a whole one -- a shorter
 * list, a smaller count, a clear that missed rows. */
static int walk_failed(int rc, const char *what, const char *account)
{
  if (rc == DB_OK || rc == DB_NOTFOUND)
    return 0;
  log_write(LS_SYSTEM, L_ERROR, 0,
            "WebPush store: %s of %s stopped on a store error: %s",
            what, account, db_strerror(rc));
  return 1;
}

/* ---------------------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------------------*/

int webpush_store_init(const char *dbpath)
{
  struct db_env_opts env_opts;
  struct db_cf_opts  cf_opts;
  int rc;

  if (webpush_db_available)
    return 0;

  if (!dbpath || !dbpath[0]) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: no database path specified");
    return -1;
  }

  memset(&env_opts, 0, sizeof env_opts);
  if (feature_bool(FEAT_WEBPUSH_DB_AUTOGROW)) {
    /* Autogrow up to WEBPUSH_MAP_SIZE; libmdbx grows from any starting size */
    env_opts.size_floor = 0;
    env_opts.size_max   = WEBPUSH_MAP_SIZE;
  } else {
    env_opts.size_floor = WEBPUSH_MAP_SIZE;
    env_opts.size_max   = WEBPUSH_MAP_SIZE;
  }

  rc = db_env_open(dbpath, &env_opts, WEBPUSH_MAX_DBS, &webpush_env);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: db_env_open(%s): %s", dbpath, db_strerror(rc));
    return -1;
  }

  memset(&cf_opts, 0, sizeof cf_opts);
  rc = db_cf_open(webpush_env, "subscriptions", &cf_opts, &webpush_sub_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: open subscriptions CF: %s", db_strerror(rc));
    db_env_close(webpush_env);
    webpush_env = NULL;
    return -1;
  }

  rc = db_cf_open(webpush_env, "config", &cf_opts, &webpush_cfg_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: open config CF: %s", db_strerror(rc));
    db_cf_close(webpush_env, webpush_sub_cf);
    db_env_close(webpush_env);
    webpush_sub_cf = NULL;
    webpush_env = NULL;
    return -1;
  }

  rc = db_cf_open(webpush_env, "removed", &cf_opts, &webpush_rem_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: open removed CF: %s", db_strerror(rc));
    db_cf_close(webpush_env, webpush_cfg_cf);
    db_cf_close(webpush_env, webpush_sub_cf);
    db_env_close(webpush_env);
    webpush_cfg_cf = NULL;
    webpush_sub_cf = NULL;
    webpush_env = NULL;
    return -1;
  }

  webpush_db_available = 1;
  log_write(LS_SYSTEM, L_INFO, 0,
            "WebPush store: storage initialized at %s", dbpath);
  return 0;
}

void webpush_store_shutdown(void)
{
  if (!webpush_db_available)
    return;

  db_cf_close(webpush_env, webpush_sub_cf);
  db_cf_close(webpush_env, webpush_cfg_cf);
  db_cf_close(webpush_env, webpush_rem_cf);
  db_env_close(webpush_env);
  webpush_sub_cf = NULL;
  webpush_cfg_cf = NULL;
  webpush_rem_cf = NULL;
  webpush_env = NULL;
  webpush_db_available = 0;

  log_write(LS_SYSTEM, L_INFO, 0, "WebPush store: shutdown");
}

int webpush_store_available(void)
{
  return webpush_db_available;
}

int webpush_store_add(const char *account, const char *stored)
{
  struct db_writebatch *wb;
  char keybuf[WEBPUSH_KEY_MAX];
  int keylen;
  const char *endpoint_end;
  char endpoint[512];
  size_t elen;
  int rc;

  if (!webpush_db_available || !account || !stored)
    return -1;

  endpoint_end = strchr(stored, '|');
  if (!endpoint_end)
    return -1;

  elen = (size_t)(endpoint_end - stored);
  if (elen == 0 || elen >= sizeof(endpoint))
    return -1;
  memcpy(endpoint, stored, elen);
  endpoint[elen] = '\0';

  keylen = build_sub_key(keybuf, sizeof(keybuf), account, endpoint);
  if (keylen < 0)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  rc = db_writebatch_put(wb, webpush_sub_cf, keybuf, (size_t)keylen,
                         stored, strlen(stored));
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: add put failed for %s: %s",
              account, db_strerror(rc));
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

int webpush_store_remove(const char *account, const char *endpoint)
{
  struct db_writebatch *wb;
  char keybuf[WEBPUSH_KEY_MAX];
  int keylen;
  int rc;

  if (!webpush_db_available || !account || !endpoint)
    return -1;

  keylen = build_sub_key(keybuf, sizeof(keybuf), account, endpoint);
  if (keylen < 0)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  rc = db_writebatch_del(wb, webpush_sub_cf, keybuf, (size_t)keylen);
  if (rc != DB_OK && rc != DB_NOTFOUND) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: remove failed for %s: %s",
              account, db_strerror(rc));
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

int webpush_store_get(const char *account, const char *endpoint,
                      char *out, size_t outsz)
{
  struct db_val val = { NULL, 0 };
  char keybuf[WEBPUSH_KEY_MAX];
  int keylen;
  int rc;

  if (!webpush_db_available || !account || !endpoint || !out || outsz == 0)
    return -1;
  keylen = build_sub_key(keybuf, sizeof(keybuf), account, endpoint);
  if (keylen < 0)
    return -1;
  rc = db_get(webpush_env, webpush_sub_cf, keybuf, (size_t)keylen, NULL, &val);
  if (rc == DB_NOTFOUND)
    return 1;
  if (rc != DB_OK)
    return -1;
  if (val.len >= outsz) {
    db_val_free(&val);
    return -1;
  }
  memcpy(out, val.base, val.len);
  out[val.len] = '\0';
  db_val_free(&val);
  return 0;
}

int webpush_store_clear(const char *account)
{
  /* Iterate to collect matching keys, then delete them via a single
   * write batch.  We don't delete during iteration because that's
   * libmdbx-cursor-specific behaviour and not portable to RocksDB. */
  struct db_iter *it;
  struct db_writebatch *wb;
  char prefix[WEBPUSH_KEY_MAX];
  int prefix_len;
  int count = 0;
  int rc;

  if (!webpush_db_available || !account)
    return -1;

  prefix_len = build_prefix_key(prefix, sizeof(prefix), account);
  if (prefix_len < 0)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  it = db_iter_open(webpush_env, webpush_sub_cf, NULL);
  if (!it) {
    db_writebatch_destroy(wb);
    return -1;
  }

  rc = db_iter_seek(it, prefix, (size_t)prefix_len);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen;
    const void *k = db_iter_key(it, &klen);
    if (klen < (size_t)prefix_len ||
        memcmp(k, prefix, (size_t)prefix_len) != 0)
      break;

    /* Stage the delete; key memory is borrowed and only valid until
     * the next iter op, so the writebatch must copy it.  Both
     * backends do (mdbx_del/rocksdb_writebatch_delete take a copy). */
    if (db_writebatch_del(wb, webpush_sub_cf, k, klen) == DB_OK)
      count++;

    rc = db_iter_next(it);
  }

  db_iter_close(it);

  /* Rows it could not see are rows it would leave: remove none. */
  if (walk_failed(rc, "clear", account)) {
    db_writebatch_destroy(wb);
    return -1;
  }

  if (count > 0) {
    if (db_writebatch_commit(wb, /*sync_durably=*/0) != DB_OK) {
      db_writebatch_destroy(wb);
      return -1;
    }
  }
  db_writebatch_destroy(wb);
  return count;
}

int webpush_store_count(const char *account)
{
  struct db_iter *it;
  char prefix[WEBPUSH_KEY_MAX];
  int prefix_len;
  int count = 0;
  int rc;

  if (!webpush_db_available || !account)
    return -1;

  prefix_len = build_prefix_key(prefix, sizeof(prefix), account);
  if (prefix_len < 0)
    return -1;

  it = db_iter_open(webpush_env, webpush_sub_cf, NULL);
  if (!it)
    return -1;

  rc = db_iter_seek(it, prefix, (size_t)prefix_len);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen;
    const void *k = db_iter_key(it, &klen);
    if (klen < (size_t)prefix_len ||
        memcmp(k, prefix, (size_t)prefix_len) != 0)
      break;
    count++;
    rc = db_iter_next(it);
  }
  db_iter_close(it);
  if (walk_failed(rc, "count", account))
    return -1;
  return count;
}

int webpush_store_foreach(const char *account, webpush_store_iter_cb cb,
                          void *data)
{
  struct db_iter *it;
  char prefix[WEBPUSH_KEY_MAX];
  int prefix_len;
  int count = 0;
  int rc;

  if (!webpush_db_available || !account || !cb)
    return -1;

  prefix_len = build_prefix_key(prefix, sizeof(prefix), account);
  if (prefix_len < 0)
    return -1;

  it = db_iter_open(webpush_env, webpush_sub_cf, NULL);
  if (!it)
    return -1;

  rc = db_iter_seek(it, prefix, (size_t)prefix_len);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen, vlen;
    const void *k = db_iter_key(it, &klen);
    const void *v = db_iter_value(it, &vlen);

    if (klen < (size_t)prefix_len ||
        memcmp(k, prefix, (size_t)prefix_len) != 0)
      break;

    {
      char stored[4096];
      size_t slen = vlen;
      if (slen >= sizeof(stored))
        slen = sizeof(stored) - 1;
      memcpy(stored, v, slen);
      stored[slen] = '\0';

      if (cb(stored, data) != 0)
        break;
    }

    count++;
    rc = db_iter_next(it);
  }
  db_iter_close(it);
  if (walk_failed(rc, "walk", account))
    return -1;
  return count;
}

/* ---------------------------------------------------------------------------
 * Removal markers
 * ---------------------------------------------------------------------------*/

long long webpush_store_removed_at(const char *account, const char *endpoint)
{
  struct db_val val = { NULL, 0 };
  char keybuf[WEBPUSH_KEY_MAX];
  long long removed;
  int keylen;
  int rc;

  if (!webpush_db_available || !account || !endpoint)
    return -1;
  keylen = build_removed_key(keybuf, sizeof(keybuf), account, endpoint);
  if (keylen < 0)
    return -1;
  rc = db_get(webpush_env, webpush_rem_cf, keybuf, (size_t)keylen, NULL, &val);
  if (rc == DB_NOTFOUND)
    return 0;
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: reading a removal marker of %s failed: %s",
              account, db_strerror(rc));
    return -1;
  }
  removed = removed_value(val.base, val.len);
  db_val_free(&val);
  return removed;
}

/** Drop @a account's oldest removal marker when it holds more than
 * @a max.  One walk of the account's markers and at most one removal: a
 * caller that writes one marker and then calls this keeps the account at
 * @a max, and an account over it (the bound was lowered) comes down one
 * per removal.  Not being able to trim is logged and is not the caller's
 * failure: the marker it wrote is written. */
static void removed_trim(const char *account, int max)
{
  struct db_writebatch *wb;
  struct db_iter *it;
  char prefix[WEBPUSH_KEY_MAX];
  char oldest[WEBPUSH_KEY_MAX];
  size_t oldest_len = 0;
  long long oldest_at = 0;
  int prefix_len;
  int count = 0;
  int rc;

  prefix_len = build_removed_prefix(prefix, sizeof(prefix), account);
  if (prefix_len < 0)
    return;
  it = db_iter_open(webpush_env, webpush_rem_cf, NULL);
  if (!it)
    return;

  rc = db_iter_seek(it, prefix, (size_t)prefix_len);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen, vlen;
    const void *k = db_iter_key(it, &klen);
    const void *v = db_iter_value(it, &vlen);
    long long at;

    if (klen < (size_t)prefix_len ||
        memcmp(k, prefix, (size_t)prefix_len) != 0)
      break;
    at = removed_value(v, vlen);
    if (klen <= sizeof(oldest) && (count == 0 || at < oldest_at)) {
      memcpy(oldest, k, klen);
      oldest_len = klen;
      oldest_at = at;
    }
    count++;
    rc = db_iter_next(it);
  }
  db_iter_close(it);

  if (walk_failed(rc, "trim of the removal markers", account))
    return;
  if (count <= max || oldest_len == 0)
    return;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return;
  if (db_writebatch_del(wb, webpush_rem_cf, oldest, oldest_len) != DB_OK
      || db_writebatch_commit(wb, /*sync_durably=*/0) != DB_OK)
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: could not drop the oldest removal marker of %s",
              account);
  db_writebatch_destroy(wb);
}

int webpush_store_unregister(const char *account, const char *endpoint,
                             long long removed_at, int max_markers)
{
  struct db_writebatch *wb;
  char subkey[WEBPUSH_KEY_MAX];
  char remkey[WEBPUSH_KEY_MAX];
  char value[24];
  long long held;
  int sublen, remlen, vlen;
  int rc;

  if (!webpush_db_available || !account || !endpoint || removed_at <= 0)
    return -1;

  sublen = build_sub_key(subkey, sizeof(subkey), account, endpoint);
  remlen = build_removed_key(remkey, sizeof(remkey), account, endpoint);
  if (sublen < 0 || remlen < 0)
    return -1;

  /* The newest removal is the one that counts: a marker already held
   * with a later time stays as it is. */
  held = webpush_store_removed_at(account, endpoint);
  if (held < 0)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  /* One batch: the subscription goes and its marker is written, or
   * neither.  A removal without its marker could be undone by a peer's
   * burst; a marker without the removal would refuse the peers' copies of
   * a subscription this server still pushes to. */
  rc = db_writebatch_del(wb, webpush_sub_cf, subkey, (size_t)sublen);
  if (rc == DB_NOTFOUND)
    rc = DB_OK;
  if (rc == DB_OK && removed_at > held) {
    vlen = snprintf(value, sizeof(value), "%lld", removed_at);
    rc = db_writebatch_put(wb, webpush_rem_cf, remkey, (size_t)remlen,
                           value, (size_t)vlen);
  }
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: unregister failed for %s: %s",
              account, db_strerror(rc));
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  if (rc != DB_OK) {
    /* Not every caller has somebody to tell (a peer's removal, the push
     * service's "gone", an account's removal): the failure is said here. */
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: the removal of a subscription of %s was not "
              "written; its record stays and no marker is left: %s",
              account, db_strerror(rc));
    return -1;
  }

  if (max_markers > 0)
    removed_trim(account, max_markers);
  return 0;
}

int webpush_store_removed_del(const char *account, const char *endpoint)
{
  struct db_writebatch *wb;
  char keybuf[WEBPUSH_KEY_MAX];
  int keylen;
  int rc;

  if (!webpush_db_available || !account || !endpoint)
    return -1;

  keylen = build_removed_key(keybuf, sizeof(keybuf), account, endpoint);
  if (keylen < 0)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  rc = db_writebatch_del(wb, webpush_rem_cf, keybuf, (size_t)keylen);
  if (rc != DB_OK && rc != DB_NOTFOUND) {
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

int webpush_store_removed_count(const char *account)
{
  struct db_iter *it;
  char prefix[WEBPUSH_KEY_MAX];
  int prefix_len;
  int count = 0;
  int rc;

  if (!webpush_db_available || !account)
    return -1;

  prefix_len = build_removed_prefix(prefix, sizeof(prefix), account);
  if (prefix_len < 0)
    return -1;

  it = db_iter_open(webpush_env, webpush_rem_cf, NULL);
  if (!it)
    return -1;

  rc = db_iter_seek(it, prefix, (size_t)prefix_len);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen;
    const void *k = db_iter_key(it, &klen);
    if (klen < (size_t)prefix_len ||
        memcmp(k, prefix, (size_t)prefix_len) != 0)
      break;
    count++;
    rc = db_iter_next(it);
  }
  db_iter_close(it);
  if (walk_failed(rc, "count of the removal markers", account))
    return -1;
  return count;
}

int webpush_store_removed_purge(time_t now, long long max_age)
{
  /* Collect, then delete in one batch: no delete under the iterator, as
   * webpush_store_clear(). */
  struct db_iter *it;
  struct db_writebatch *wb;
  int count = 0;
  int rc;

  if (!webpush_db_available)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  it = db_iter_open(webpush_env, webpush_rem_cf, NULL);
  if (!it) {
    db_writebatch_destroy(wb);
    return -1;
  }

  rc = db_iter_seek_first(it);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen, vlen;
    const void *k = db_iter_key(it, &klen);
    const void *v = db_iter_value(it, &vlen);

    long long at = removed_value(v, vlen);

    /* A value that is no time (0) marks nothing: it goes too. */
    if ((at <= 0 || webpush_removal_spent(at, now, max_age))
        && db_writebatch_del(wb, webpush_rem_cf, k, klen) == DB_OK)
      count++;
    rc = db_iter_next(it);
  }
  db_iter_close(it);

  if (walk_failed(rc, "purge of the removal markers", "every account")) {
    db_writebatch_destroy(wb);
    return -1;
  }
  if (count > 0 && db_writebatch_commit(wb, /*sync_durably=*/0) != DB_OK) {
    db_writebatch_destroy(wb);
    return -1;
  }
  db_writebatch_destroy(wb);
  return count;
}

int webpush_store_foreach_all(webpush_store_iter_all_cb cb, void *data)
{
  struct db_iter *it;
  int count = 0;
  int rc;

  if (!webpush_db_available || !cb)
    return -1;

  it = db_iter_open(webpush_env, webpush_sub_cf, NULL);
  if (!it)
    return -1;

  rc = db_iter_seek_first(it);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen, vlen;
    const void *k = db_iter_key(it, &klen);
    const void *v = db_iter_value(it, &vlen);

    /* Key format: account\0<hash_hex>.  Account is the prefix up to
     * the embedded NUL.  Borrow it directly from the iterator key —
     * cb is not allowed to retain it past return. */
    {
      const char *account = (const char *)k;
      size_t acct_len = strnlen(account, klen);
      if (acct_len < klen) {
        char stored[4096];
        size_t slen = vlen;
        if (slen >= sizeof(stored))
          slen = sizeof(stored) - 1;
        memcpy(stored, v, slen);
        stored[slen] = '\0';

        if (cb(account, stored, data) != 0)
          break;
        count++;
      }
    }

    rc = db_iter_next(it);
  }
  db_iter_close(it);
  return count;
}

/* ---------------------------------------------------------------------------
 * Config records: the key ring and the pre-ring VAPID key
 * ---------------------------------------------------------------------------*/

static const char vapid_key_name[] = "vapid_privkey";
static const char ring_prefix[] = "key/";

int webpush_store_cfg_put(const char *name, const void *val, size_t len)
{
  struct db_writebatch *wb;
  int rc;

  if (!webpush_db_available || !name || !name[0] || !val)
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;

  rc = db_writebatch_put(wb, webpush_cfg_cf, name, strlen(name), val, len);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: put config %s failed: %s", name, db_strerror(rc));
    db_writebatch_destroy(wb);
    return -1;
  }
  /* Config records hold private keys: durable commit. */
  rc = db_writebatch_commit(wb, /*sync_durably=*/1);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

int webpush_store_cfg_get(const char *name, char *out, size_t outsz, size_t *outlen)
{
  struct db_val val = { NULL, 0 };
  int rc;

  if (!webpush_db_available || !name || !name[0] || !out || outsz == 0)
    return -1;

  rc = db_get(webpush_env, webpush_cfg_cf, name, strlen(name), NULL, &val);
  if (rc == DB_NOTFOUND)
    return 1;
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: get config %s failed: %s", name, db_strerror(rc));
    return -1;
  }
  if (val.len >= outsz) {
    db_val_free(&val);
    return -1;
  }
  memcpy(out, val.base, val.len);
  out[val.len] = '\0';
  if (outlen)
    *outlen = val.len;
  db_val_free(&val);
  return 0;
}

int webpush_store_cfg_del(const char *name)
{
  struct db_writebatch *wb;
  int rc;

  if (!webpush_db_available || !name || !name[0])
    return -1;

  wb = db_writebatch_new(webpush_env);
  if (!wb)
    return -1;
  rc = db_writebatch_del(wb, webpush_cfg_cf, name, strlen(name));
  if (rc != DB_OK && rc != DB_NOTFOUND) {
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/1);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

static int ring_key_name(char *buf, size_t bufsz, const char *id)
{
  int n;
  if (!id || !id[0])
    return -1;
  n = snprintf(buf, bufsz, "%s%s", ring_prefix, id);
  return (n > 0 && (size_t)n < bufsz) ? 0 : -1;
}

int webpush_store_key_put(const char *id, const char *text)
{
  char name[WEBPUSH_KEY_MAX];
  if (ring_key_name(name, sizeof(name), id) != 0 || !text)
    return -1;
  return webpush_store_cfg_put(name, text, strlen(text));
}

int webpush_store_key_del(const char *id)
{
  char name[WEBPUSH_KEY_MAX];
  if (ring_key_name(name, sizeof(name), id) != 0)
    return -1;
  return webpush_store_cfg_del(name);
}

int webpush_store_key_foreach(webpush_store_key_cb cb, void *data)
{
  struct db_iter *it;
  size_t plen = sizeof(ring_prefix) - 1;
  int count = 0;
  int rc;

  if (!webpush_db_available || !cb)
    return -1;

  it = db_iter_open(webpush_env, webpush_cfg_cf, NULL);
  if (!it)
    return -1;

  rc = db_iter_seek(it, ring_prefix, plen);
  while (rc == DB_OK && db_iter_valid(it)) {
    size_t klen, vlen;
    const void *k = db_iter_key(it, &klen);
    const void *v = db_iter_value(it, &vlen);
    char id[WEBPUSH_KEY_MAX];
    char text[WEBPUSH_KEY_MAX];

    if (klen < plen || memcmp(k, ring_prefix, plen) != 0)
      break;
    if (klen - plen < sizeof(id) && vlen < sizeof(text)) {
      memcpy(id, (const char *)k + plen, klen - plen);
      id[klen - plen] = '\0';
      memcpy(text, v, vlen);
      text[vlen] = '\0';
      count++;
      if (cb(id, text, data) != 0)
        break;
    }
    rc = db_iter_next(it);
  }
  db_iter_close(it);
  return count;
}

int webpush_store_get_vapid_key(unsigned char *privkey, size_t *privkey_len)
{
  struct db_val val = { NULL, 0 };
  int rc;

  if (!webpush_db_available || !privkey || !privkey_len || *privkey_len < 32)
    return -1;

  rc = db_get(webpush_env, webpush_cfg_cf,
              vapid_key_name, sizeof(vapid_key_name) - 1,
              /*snap=*/NULL, &val);
  if (rc == DB_NOTFOUND)
    return -1;  /* no key stored */
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: get VAPID key failed: %s", db_strerror(rc));
    return -1;
  }

  if (val.len != 32) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "WebPush store: stored VAPID key has wrong size (%zu)", val.len);
    db_val_free(&val);
    return -1;
  }

  memcpy(privkey, val.base, 32);
  *privkey_len = 32;
  db_val_free(&val);
  return 0;
}

/* ---------------------------------------------------------------------------
 * Statistics
 * ---------------------------------------------------------------------------*/

int webpush_store_get_stats(struct webpush_store_stats *stats)
{
  struct db_env_stats env_stats;
  struct db_cf_stats  cf_stats;
  int rc;

  if (!webpush_db_available || !stats)
    return -1;

  memset(stats, 0, sizeof(*stats));

  rc = db_cf_stats(webpush_env, webpush_sub_cf, &cf_stats);
  if (rc == DB_OK)
    stats->total_subscriptions = (unsigned long)cf_stats.approx_keys;

  rc = db_env_stats(webpush_env, &env_stats);
  if (rc == DB_OK)
    stats->db_size_bytes = (unsigned long)env_stats.on_disk_bytes;

  /* total_accounts requires a full scan — skip for now */
  return 0;
}

#else /* neither backend — stub implementations */

#include "webpush_store.h"

int webpush_store_init(const char *dbpath) { (void)dbpath; return -1; }
void webpush_store_shutdown(void) {}
int webpush_store_available(void) { return 0; }

int webpush_store_add(const char *account, const char *stored)
{ (void)account; (void)stored; return -1; }

int webpush_store_remove(const char *account, const char *endpoint)
{ (void)account; (void)endpoint; return -1; }

int webpush_store_clear(const char *account) { (void)account; return -1; }
int webpush_store_get(const char *account, const char *endpoint,
                      char *out, size_t outsz)
{ (void)account; (void)endpoint; (void)out; (void)outsz; return -1; }
int webpush_store_count(const char *account) { (void)account; return -1; }

int webpush_store_foreach(const char *account, webpush_store_iter_cb cb,
                          void *data)
{ (void)account; (void)cb; (void)data; return -1; }

int webpush_store_unregister(const char *account, const char *endpoint,
                             long long removed_at, int max_markers)
{ (void)account; (void)endpoint; (void)removed_at; (void)max_markers; return -1; }
long long webpush_store_removed_at(const char *account, const char *endpoint)
{ (void)account; (void)endpoint; return -1; }
int webpush_store_removed_del(const char *account, const char *endpoint)
{ (void)account; (void)endpoint; return -1; }
int webpush_store_removed_count(const char *account) { (void)account; return -1; }
int webpush_store_removed_purge(time_t now, long long max_age)
{ (void)now; (void)max_age; return -1; }

int webpush_store_foreach_all(webpush_store_iter_all_cb cb, void *data)
{ (void)cb; (void)data; return -1; }

int webpush_store_cfg_put(const char *name, const void *val, size_t len)
{ (void)name; (void)val; (void)len; return -1; }
int webpush_store_cfg_get(const char *name, char *out, size_t outsz, size_t *outlen)
{ (void)name; (void)out; (void)outsz; (void)outlen; return -1; }
int webpush_store_cfg_del(const char *name) { (void)name; return -1; }
int webpush_store_key_put(const char *id, const char *text)
{ (void)id; (void)text; return -1; }
int webpush_store_key_del(const char *id) { (void)id; return -1; }
int webpush_store_key_foreach(webpush_store_key_cb cb, void *data)
{ (void)cb; (void)data; return -1; }

int webpush_store_get_vapid_key(unsigned char *privkey, size_t *privkey_len)
{ (void)privkey; (void)privkey_len; return -1; }

int webpush_store_get_stats(struct webpush_store_stats *stats)
{ (void)stats; return -1; }

#endif /* USE_ROCKSDB */
