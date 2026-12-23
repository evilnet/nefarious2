/*
 * IRC - Internet Relay Chat, ircd/metadata.c
 * Copyright (C) 2024 Nefarious Development Team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 1, or (at your option)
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
 * @brief Metadata storage implementation (IRCv3 draft/metadata-2).
 *
 * This module provides storage for user and channel metadata with:
 *   - In-memory storage for transient (non-account) user metadata
 *   - LMDB persistence for account-linked user metadata
 *   - In-memory storage for channel metadata (persists with channel)
 *
 * Account metadata is persisted via the db_* abstraction (RocksDB).
 * The LMDB environment is shared with the history subsystem.
 *
 * Key structure for account metadata: "account\0key"
 * Key structure for channel metadata: "#channel\0key"
 */
#include "config.h"

#include "bouncer_session.h"
#include "capab.h"
#include "channel.h"
#include "client.h"
#include "crdt_hlc.h"
#include "db_casefold.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_chattr.h"
#include "ircd_defs.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "metadata.h"
#include "metadata_lww.h"
#include "metadata_prereg.h"
#include "metadata_sync.h"
#include "msg.h"
#include "numeric.h"
#include "s_debug.h"
#include "s_stats.h"
#include "s_user.h"
#include "send.h"
#include "stale.h"
#include "struct.h"

#include <limits.h>
#include <string.h>

#include "ircd_compress.h"

/** Virtual presence metadata key */
#define METADATA_KEY_PRESENCE "presence"

/** Virtual last_present metadata key */
#define METADATA_KEY_LAST_PRESENT "last_present"

/** Virtual $away_message metadata key */
#define METADATA_KEY_AWAY_MESSAGE "away_message"

/** Static buffer for virtual presence metadata entry */
static struct MetadataEntry presence_entry;
static char presence_value[AWAYLEN + 1];

/** Forward decl: free an entire MetadataEntry list.  Defined below, OUTSIDE
 * the USE_ROCKSDB block; declared here so metadata_channel_load (B3), which
 * lives inside that block, can free the transient list it fetches. */
static void free_entry_list(struct MetadataEntry *head);

/** Mint a fresh HLC stamp for a local account-store write.  No storage
 * dependency (hlc_global_event() is pure clock state) -- defined
 * unconditionally rather than inside the USE_ROCKSDB block, matching
 * every other non-DB-touching helper below it. */
struct md_stamp metadata_stamp_now(void)
{
  struct HLC h = hlc_global_event();
  struct md_stamp st;

  st.ms = h.physical_ms;
  st.logical = h.logical;
  st.node = h.node_id;
  return st;
}

/** How far short of MD_STAMP_MS_MAX this server's HLC stops when it
 * adopts a row's time: a day, so no run of local events (65536 a
 * millisecond) can step it past what a peer takes. */
#define MD_HLC_ADOPT_MARGIN_MS (86400ULL * 1000)

/** Move this server's HLC to a stored or received row's stamp @a st
 * (hlc_global_receive(), within @a bound), but no nearer MD_STAMP_MS_MAX
 * than MD_HLC_ADOPT_MARGIN_MS: with the forward bound 0 (unbounded) a row
 * at the last stamp would otherwise step the clock past it, and every
 * later local stamp would be one each peer drops (md_row_from_future()).
 * A local write to such a row is still stamped past it (md_stamp_beat()). */
static void md_hlc_adopt(const struct md_stamp *st, uint64_t bound)
{
  struct HLC r;

  r.physical_ms = st->ms;
  r.logical = st->logical;
  r.node_id = st->node;
  if (r.physical_ms > MD_STAMP_MS_MAX - MD_HLC_ADOPT_MARGIN_MS) {
    r.physical_ms = MD_STAMP_MS_MAX - MD_HLC_ADOPT_MARGIN_MS;
    r.logical = 0;
  }
  hlc_global_receive(&r, bound, NULL);
}

/** See include/metadata.h. */
void metadata_clock_adopt(const struct md_stamp *st)
{
  if (st)
    md_hlc_adopt(st, hlc_max_forward_ms());
}

/** See include/metadata.h. */
struct md_stamp metadata_floor_now(void)
{
  struct md_stamp st;

  st.ms = hlc_wall_clock_ms();
  st.logical = 0;
  st.node = hlc_global()->node_id;
  return st;
}

#ifdef USE_ROCKSDB
#include "db_cursor.h"
#include "db_env.h"
#include "db_txn.h"
#include "db_types.h"
#include "history.h"

/** Storage environment opened through the db_* abstraction.
 * Owns the RocksDB env + per-CF handles; closed via db_env_close at
 * shutdown. */
static struct db_env *metadata_db_env = NULL;
static struct db_cf  *metadata_cf = NULL;
static struct db_cf  *readmarkers_cf = NULL;
static struct db_cf  *bouncer_cf = NULL;
static struct db_cf  *metadata_clock_cf = NULL; /**< W4: HLC stamp per
                                                      account-metadata row
                                                      ("L<stamp>"/"D<stamp>",
                                                      md_clock_encode),
                                                      same "account\0key"
                                                      keying as metadata_cf */

/** Flag indicating if storage is available */
static int metadata_lmdb_available = 0;

/** Maximum metadata database size (100MB) */
#define METADATA_MAP_SIZE (100UL * 1024 * 1024)

/** Key separator */
#define KEY_SEP '\0'

/* The libmdbx-specific FNV B-tree-traversal cache (mdbx_cache_init /
 * mdbx_cache_get_SingleThreaded) was retired alongside the conversion
 * of metadata_account_get to the abstraction.  RocksDB has its own
 * block cache that serves the same purpose; libmdbx's mmap means
 * repeated key lookups are already cheap without the extra layer. */

/** Build a lookup key for LMDB.
 * @param[out] key Output buffer.
 * @param[in] keysize Size of output buffer.
 * @param[in] target Account name or channel name.
 * @param[in] metakey Metadata key name.
 * @return Length of key, or -1 on error.
 */
static int build_lmdb_key(char *key, int keysize, const char *target, const char *metakey)
{
  int pos = 0;
  int len;

  /* Both halves fold (db_casefold.h): the target is a name, and key
   * names compare case-insensitively everywhere else (ircd_strcmp on
   * the in-memory lists), so the store must not tell "Foo" from "foo"
   * either -- that is also what makes a persistence profile named
   * "Work" and one named "work" the same profile on disk. */
  len = strlen(target);
  if (pos + len + 1 >= keysize) return -1;
  db_casefold_bytes(key + pos, target, len);
  pos += len;
  key[pos++] = KEY_SEP;

  len = strlen(metakey);
  if (pos + len >= keysize) return -1;
  db_casefold_bytes(key + pos, metakey, len);
  pos += len;

  return pos;
}

/** TTL value prefix marker */
#define TTL_PREFIX 'T'

/** Encode a value with TTL timestamp.
 * Format: T<timestamp>|<value>
 * @param[out] buf Output buffer.
 * @param[in] bufsize Size of output buffer.
 * @param[in] value Value to encode.
 * @param[in] timestamp Unix timestamp when cached.
 * @return Length written, or -1 on error.
 */
static int encode_ttl_value(char *buf, size_t bufsize, const char *value, time_t timestamp)
{
  int len;
  size_t value_len = strlen(value);

  len = ircd_snprintf(0, buf, bufsize, "%c%lu|", TTL_PREFIX, (unsigned long)timestamp);
  if (len < 0 || (size_t)len >= bufsize)
    return -1;

  if (len + value_len >= bufsize)
    return -1;

  memcpy(buf + len, value, value_len);
  return len + value_len;
}

/** Decode a TTL-encoded value.
 * @param[in] data Raw stored data.
 * @param[in] data_len Length of raw data.
 * @param[out] value Buffer for decoded value.
 * @param[in] value_size Size of value buffer.
 * @param[out] timestamp_out Pointer to store timestamp (may be NULL).
 * @return 0 on success, 1 if not TTL-encoded (legacy), -1 on error.
 */
static int decode_ttl_value(const void *data, size_t data_len, char *value,
                            size_t value_size, time_t *timestamp_out)
{
  const char *p = (const char *)data;
  const char *pipe;
  unsigned long ts;
  char *endp;
  size_t value_len;

  if (data_len == 0 || p[0] != TTL_PREFIX) {
    /* Legacy format - no TTL prefix, copy as-is */
    if (data_len >= value_size)
      return -1;
    memcpy(value, data, data_len);
    value[data_len] = '\0';
    if (timestamp_out)
      *timestamp_out = 0; /* Unknown timestamp */
    return 1; /* Legacy format */
  }

  /* Find the pipe separator */
  pipe = memchr(p + 1, '|', data_len - 1);
  if (!pipe)
    return -1;

  /* Parse timestamp */
  ts = strtoul(p + 1, &endp, 10);
  if (endp != pipe)
    return -1;

  if (timestamp_out)
    *timestamp_out = (time_t)ts;

  /* Extract value */
  value_len = data_len - (pipe - p) - 1;
  if (value_len >= value_size)
    return -1;

  memcpy(value, pipe + 1, value_len);
  value[value_len] = '\0';

  return 0;
}

/** Check if a cached value has expired.
 * @param[in] timestamp When the value was cached.
 * @param[in] ttl TTL in seconds (0 = no expiry).
 * @return 1 if expired, 0 if still valid.
 */
static int is_value_expired(time_t timestamp, int ttl)
{
  if (ttl <= 0 || timestamp == 0)
    return 0; /* No TTL or unknown timestamp - never expires */

  return (CurrentTime - timestamp) > ttl;
}

/** Initialize LMDB for metadata storage.
 * @param[in] dbpath Path to the database directory.
 * @return 0 on success, -1 on error.
 */
int metadata_lmdb_init(const char *dbpath)
{
  struct db_env_opts env_opts;
  struct db_cf_opts  cf_opts;
  int rc;

  if (metadata_lmdb_available)
    return 0;

  memset(&env_opts, 0, sizeof env_opts);
  if (feature_bool(FEAT_METADATA_DB_AUTOGROW)) {
    env_opts.size_floor = 0;
    env_opts.size_max   = METADATA_MAP_SIZE;
  } else {
    env_opts.size_floor = METADATA_MAP_SIZE;
    env_opts.size_max   = METADATA_MAP_SIZE;
  }
  /* Four CFs share this env's WAL; bouncer_sessions and metadata_clock
   * are written rarely and, uncapped, pinned every log file behind them
   * (prod held ~4.6 GB of WAL over 436 KB of data).  A small memtable too:
   * the store is tiny, and each WAL file is preallocated to ~1.1x it. */
  env_opts.max_total_wal_bytes = 128UL * 1024 * 1024;
  env_opts.write_buffer_bytes  = 8UL * 1024 * 1024;
  if (feature_bool(FEAT_METADATA_DB_NORDAHEAD)) {
    env_opts.random_access = 1;
    log_write(LS_SYSTEM, L_INFO, 0,
              "metadata: random-access I/O hint enabled");
  }

  rc = db_env_open(dbpath, &env_opts, /*max_cfs=*/4, &metadata_db_env);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: db_env_open(%s) failed: %s", dbpath, db_strerror(rc));
    return -1;
  }

  memset(&cf_opts, 0, sizeof cf_opts);
  rc = db_cf_open(metadata_db_env, "metadata", &cf_opts, &metadata_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: db_cf_open(metadata): %s", db_strerror(rc));
    db_env_close(metadata_db_env);
    metadata_db_env = NULL;
    return -1;
  }
  rc = db_cf_open(metadata_db_env, "readmarkers", &cf_opts, &readmarkers_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: db_cf_open(readmarkers): %s", db_strerror(rc));
    db_cf_close(metadata_db_env, metadata_cf);
    db_env_close(metadata_db_env);
    metadata_cf = NULL;
    metadata_db_env = NULL;
    return -1;
  }
  rc = db_cf_open(metadata_db_env, "bouncer_sessions", &cf_opts, &bouncer_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: db_cf_open(bouncer_sessions): %s", db_strerror(rc));
    db_cf_close(metadata_db_env, readmarkers_cf);
    db_cf_close(metadata_db_env, metadata_cf);
    db_env_close(metadata_db_env);
    readmarkers_cf = NULL;
    metadata_cf = NULL;
    metadata_db_env = NULL;
    return -1;
  }
  rc = db_cf_open(metadata_db_env, "metadata_clock", &cf_opts, &metadata_clock_cf);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: db_cf_open(metadata_clock): %s", db_strerror(rc));
    db_cf_close(metadata_db_env, bouncer_cf);
    db_cf_close(metadata_db_env, readmarkers_cf);
    db_cf_close(metadata_db_env, metadata_cf);
    db_env_close(metadata_db_env);
    bouncer_cf = NULL;
    readmarkers_cf = NULL;
    metadata_cf = NULL;
    metadata_db_env = NULL;
    return -1;
  }

  /* Rows written before the key builders folded names are moved to
   * folded keys once, before anything reads them (db_casefold.h).
   * bouncer_sessions is keyed by opaque session ids and the presence CF
   * (opened later by presence_init) already folds its channel half and
   * only ever sees canonical account names, so neither is rewritten.
   * metadata_clock shares metadata's "account\0key" keying exactly, so
   * it folds the same way. */
  {
    struct db_casefold_cf cfs[] = {
      { metadata_cf,       "metadata",       DB_CASEFOLD_ALL },   /* target\0key */
      { readmarkers_cf,    "readmarkers",    DB_CASEFOLD_ALL },   /* account\0target */
      { metadata_clock_cf, "metadata_clock", DB_CASEFOLD_ALL },   /* account\0key */
    };
    if (db_casefold_migrate(metadata_db_env, "metadata", cfs,
                            sizeof(cfs) / sizeof(cfs[0])) != 0)
      log_write(LS_SYSTEM, L_WARNING, 0,
                "metadata: case-fold key migration did not complete; "
                "rows keyed under an unfolded spelling stay invisible "
                "until the next start (%s)",
                db_env_last_error(metadata_db_env)
                  ? db_env_last_error(metadata_db_env) : "no backend detail");
  }

  metadata_lmdb_available = 1;

  log_write(LS_SYSTEM, L_INFO, 0, "metadata: storage initialized at %s", dbpath);

  /* Pre-fault database pages into OS page cache */
  db_env_warmup(metadata_db_env);

  return 0;
}

/** Get the storage environment handle (for bouncer persistence). */
struct db_env *metadata_get_env(void)
{
  return metadata_db_env;
}

/** Get the bouncer sessions CF handle (for bouncer persistence). */
struct db_cf *metadata_get_bouncer_cf(void)
{
  return bouncer_cf;
}

/** Shutdown metadata storage. */
void metadata_lmdb_shutdown(void)
{
  if (metadata_db_env) {
    db_cf_close(metadata_db_env, metadata_clock_cf);
    db_cf_close(metadata_db_env, bouncer_cf);
    db_cf_close(metadata_db_env, readmarkers_cf);
    db_cf_close(metadata_db_env, metadata_cf);
    db_env_close(metadata_db_env);
    metadata_db_env = NULL;
    metadata_cf = NULL;
    readmarkers_cf = NULL;
    bouncer_cf = NULL;
    metadata_clock_cf = NULL;
    metadata_lmdb_available = 0;
  }
}

/** Check if LMDB metadata storage is available. */
int metadata_lmdb_is_available(void)
{
  return metadata_lmdb_available;
}

/** Decode the visibility prefix from a just-decoded (post-TTL-strip) row
 * value, per the class rule that metadata_account_set_ts encodes by:
 *   - server-managed keys are always stored bare -> read PRIVATE by rule.
 *   - a "P:" / "*:" prefix on any other row is authoritative for that row.
 *   - a bare non-exempt row is either legacy/pre-A2 data or a TTL-class
 *     public row (bare by design) -> reads PUBLIC.
 * @param[in] key Metadata key (used only for the server-managed check).
 * @param[in] decoded The post-TTL-strip value (NUL-terminated).
 * @param[out] stripped Set to the prefix-stripped value pointer (either
 *             @a decoded itself, or @a decoded + 2).
 * @return The decoded visibility.
 */
static int metadata_decode_visibility(const char *key, char *decoded,
                                      const char **stripped)
{
  if (metadata_key_is_server_managed(key)) {
    *stripped = decoded;
    return METADATA_VIS_PRIVATE;
  }
  if (decoded[0] == 'P' && decoded[1] == ':') {
    *stripped = decoded + 2;
    return METADATA_VIS_PRIVATE;
  }
  if (decoded[0] == '*' && decoded[1] == ':') {
    *stripped = decoded + 2;
    return METADATA_VIS_PUBLIC;
  }
  *stripped = decoded;
  return METADATA_VIS_PUBLIC;
}

/** Get account metadata from LMDB, decoding the visibility prefix.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] value Buffer for the STRIPPED value.
 * @param[in] value_len Size of the value buffer.
 * @param[out] visibility Decoded visibility, or NULL if not needed.
 * @return 0 on success, 1 if not found or expired, -1 on error.
 */
int metadata_account_get_vis(const char *account, const char *key,
                             char *value, size_t value_len, int *visibility)
{
  struct db_val val = { NULL, 0 };
  /* @a account is an account name (<=ACCOUNTLEN) OR, since B1/B2's opaque
   * "#chan\0key" reuse, a channel name (<=CHANNELLEN) — size for the wider
   * of the two so a channel target doesn't silently fail the length check
   * in build_lmdb_key below. */
  char keybuf[CHANNELLEN + METADATA_KEY_LEN + 2];
  char decoded[METADATA_VALUE_LEN];
  const void *raw;
  size_t rawlen;
  const char *stripped;
  int vis;
  int keylen;
  int rc;
  time_t timestamp;
  int ttl;
#ifdef USE_ZSTD
  unsigned char decompressed[METADATA_VALUE_LEN + 64];
  size_t decompressed_len;
#endif

  if (!metadata_lmdb_available || !account || !key || !value || !value_len)
    return -1;

  keylen = build_lmdb_key(keybuf, sizeof(keybuf), account, key);
  if (keylen < 0)
    return -1;

  rc = db_get(metadata_db_env, metadata_cf, keybuf, (size_t)keylen,
              /*snap=*/NULL, &val);
  if (rc == DB_NOTFOUND)
    return 1;
  if (rc != DB_OK)
    return -1;

  raw = val.base;
  rawlen = val.len;
#ifdef USE_ZSTD
  if (is_compressed(val.base, val.len)) {
    if (decompress_data(val.base, val.len,
                        decompressed, sizeof(decompressed), &decompressed_len) < 0) {
      db_val_free(&val);
      return -1;
    }
    raw = decompressed;
    rawlen = decompressed_len;
  }
#endif

  rc = decode_ttl_value(raw, rawlen, decoded, sizeof(decoded), &timestamp);
  db_val_free(&val);
  if (rc < 0)
    return -1;

  ttl = feature_int(FEAT_METADATA_CACHE_TTL);
  if (is_value_expired(timestamp, ttl)) {
    Debug((DEBUG_DEBUG, "metadata: cached value for %s.%s expired", account, key));
    return 1;
  }

  vis = metadata_decode_visibility(key, decoded, &stripped);
  if (strlen(stripped) >= value_len)
    return -1;
  strcpy(value, stripped);
  if (visibility)
    *visibility = vis;
  return 0;
}

/** Get account metadata from LMDB.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] value Buffer for value (at least METADATA_VALUE_LEN).
 * @return 0 on success, 1 if not found or expired, -1 on error.
 */
int metadata_account_get(const char *account, const char *key, char *value)
{
  return metadata_account_get_vis(account, key, value, METADATA_VALUE_LEN, NULL);
}

/** Set account metadata in LMDB.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] value Value to set (NULL to delete).
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return 0 on success, -1 on error.
 */
/** Shared writer backing metadata_account_set_ts and
 * metadata_account_put_versioned: writes the value row (or deletes it)
 * AND the clock row (metadata_clock_cf, md_clock_encode(@a st,
 * tombstone = @a value==NULL)) in one write batch, so a row and its
 * stamp never land separately.  Every delete leaves a tombstone --
 * there is no path here that deletes the value row without also
 * recording a "D" clock row for it.
 *
 * Store-row encoding for the VALUE row (innermost->outermost): [vis
 * prefix][raw value] -> encode_ttl_value -> zstd.  The vis prefix is
 * the ONLY encode site — no other caller anywhere may pre-prefix a
 * value with "P:"/"*:".
 *   - server-managed keys (metadata_key_is_server_managed) are exempt:
 *     always stored bare, regardless of @a visibility.
 *   - non-exempt permanent rows (timestamp==0) are ALWAYS prefixed: "P:"
 *     for private, "*:" for public — every value round-trips byte-exact.
 *   - non-exempt TTL rows (timestamp!=0) are prefixed ONLY when private;
 *     a public TTL row stays bare (preserves the pre-A2 channel-cache and
 *     last_present on-disk shape exactly).
 * The prefixed buffer feeds encode_ttl_value.  (On the crdt-mesh branch the
 * same buffer also feeds the CRDT doc mirror at this chokepoint, so the doc
 * value carries visibility — no doc on this branch.)
 */
static int metadata_write_versioned(const char *account, const char *key,
                                     const char *value, time_t timestamp,
                                     int visibility, const struct md_stamp *st)
{
  struct db_writebatch *wb;
  /* @a account: account name (<=ACCOUNTLEN) or, since B1, a channel name
   * (<=CHANNELLEN) passed in by metadata_set_channel's +R persist leg — see
   * the keybuf comment in metadata_account_get_vis above. */
  char keybuf[CHANNELLEN + METADATA_KEY_LEN + 2];
  char prefixed[METADATA_VALUE_LEN + 8]; /* room for the 2-byte P:/ *: prefix */
  char encoded[METADATA_VALUE_LEN + 32]; /* Extra space for TTL prefix */
  char clockbuf[MD_STAMP_BUFSIZE + 1];
  const char *stored_value;
  int keylen;
  int encoded_len;
  int clocklen;
  int rc;
#ifdef USE_ZSTD
  unsigned char compressed[METADATA_VALUE_LEN + 64];
  size_t compressed_len;
#endif
  const void *vbuf = NULL;
  size_t       vlen = 0;

  if (!metadata_lmdb_available || !account || !key || !st)
    return -1;

  keylen = build_lmdb_key(keybuf, sizeof(keybuf), account, key);
  if (keylen < 0)
    return -1;

  clocklen = md_clock_encode(clockbuf, sizeof(clockbuf), st, value == NULL);
  if (clocklen < 0)
    return -1;

  wb = db_writebatch_new(metadata_db_env);
  if (!wb)
    return -1;

  stored_value = value;
  if (value && !metadata_key_is_server_managed(key)
      && (timestamp == 0 || visibility == METADATA_VIS_PRIVATE)) {
    const char *pfx = (visibility == METADATA_VIS_PRIVATE) ? "P:" : "*:";
    size_t vlen_raw = strlen(value);

    if (vlen_raw + 2 >= sizeof(prefixed)) {
      db_writebatch_destroy(wb);
      return -1;
    }
    memcpy(prefixed, pfx, 2);
    memcpy(prefixed + 2, value, vlen_raw + 1); /* + NUL */
    stored_value = prefixed;
  }

  if (stored_value) {
    encoded_len = encode_ttl_value(encoded, sizeof(encoded), stored_value, timestamp);
    if (encoded_len < 0) {
      db_writebatch_destroy(wb);
      return -1;
    }
#ifdef USE_ZSTD
    if (compress_data((const unsigned char *)encoded, encoded_len,
                      compressed, sizeof(compressed), &compressed_len) >= 0) {
      vbuf = compressed;
      vlen = compressed_len;
    } else {
      vbuf = encoded;
      vlen = (size_t)encoded_len;
    }
#else
    vbuf = encoded;
    vlen = (size_t)encoded_len;
#endif
    rc = db_writebatch_put(wb, metadata_cf, keybuf, (size_t)keylen, vbuf, vlen);
  } else {
    rc = db_writebatch_del(wb, metadata_cf, keybuf, (size_t)keylen);
    if (rc == DB_NOTFOUND)
      rc = DB_OK;
  }
  if (rc != DB_OK) {
    db_writebatch_destroy(wb);
    return -1;
  }

  rc = db_writebatch_put(wb, metadata_clock_cf, keybuf, (size_t)keylen,
                         clockbuf, (size_t)clocklen);
  if (rc != DB_OK) {
    db_writebatch_destroy(wb);
    return -1;
  }

  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

/** See include/metadata.h. */
int metadata_account_forget(const char *name)
{
  struct db_cf *cfs[2];
  struct db_writebatch *wb;
  char prefix[CHANNELLEN + 2];
  int prefixlen, i, rc = DB_OK;

  if (!metadata_lmdb_available || !name)
    return -1;
  prefixlen = strlen(name);
  if (prefixlen > CHANNELLEN)
    return -1;
  db_casefold_bytes(prefix, name, prefixlen);
  prefix[prefixlen++] = KEY_SEP;

  wb = db_writebatch_new(metadata_db_env);
  if (!wb)
    return -1;
  /* Value rows and clock rows alike: no tombstone is left, so nothing
   * here can beat a row that arrives afterwards. */
  cfs[0] = metadata_cf;
  cfs[1] = metadata_clock_cf;
  for (i = 0; i < 2; i++) {
    struct db_iter *it = db_iter_open(metadata_db_env, cfs[i], /*snap=*/NULL);

    if (!it) {
      db_writebatch_destroy(wb);
      return -1;
    }
    for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
         rc == DB_OK && db_iter_valid(it);
         rc = db_iter_next(it)) {
      size_t klen;
      const void *kbuf = db_iter_key(it, &klen);

      if (klen < (size_t)prefixlen ||
          memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
        break;
      db_writebatch_del(wb, cfs[i], kbuf, klen);
    }
    db_iter_close(it);
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

int metadata_clock_seed(void)
{
  struct db_iter *it;
  struct md_stamp newest = { 0, 0, 0 };
  uint64_t now, bound, far_ms = 0;
  int found = 0, far = 0;
  int rc;

  if (!metadata_lmdb_available)
    return -1;

  /* Every stamped row, account or channel, live or tombstone, has its
   * stamp in the clock column family.  The clock starts from the wall
   * time only (hlc_init), and a stamp this server took in before it
   * stopped -- a peer's clock it adopted, up to HLC_MAX_FORWARD_MS ahead,
   * or its own before a wall clock step back -- can sit ahead of that.  A
   * write stamped below the row it replaces is kept here and lost at
   * every peer (their row wins), and the next pull undoes it here too.
   *
   * Only a stamp within HLC_MAX_FORWARD_MS of the wall clock moves it, as
   * a peer's would.  One further ahead -- a row taken from a peer up to
   * twice that ahead (md_row_from_future()), or a store written under a
   * wrong clock -- leaves the clock where it is: the live path refuses
   * the same time for the HLC, a jump would put this server's stamps and
   * message times ahead for every peer within the bound to adopt, and a
   * write to such a row is stamped past it anyway (md_stamp_beat()). */
  now = hlc_wall_clock_ms();
  bound = hlc_max_forward_ms();
  it = db_iter_open(metadata_db_env, metadata_clock_cf, /*snap=*/NULL);
  if (!it)
    return -1;
  for (rc = db_iter_seek_first(it);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t vlen;
    const void *vbuf = db_iter_value(it, &vlen);
    struct md_stamp st;
    int tombstone = 0;

    if (md_clock_decode((const char *)vbuf, vlen, &st, &tombstone) != 0)
      continue;
    if (md_stamp_ahead(&st, now, bound)) {
      if (!far || st.ms > far_ms)
        far_ms = st.ms;
      far++;
      continue;
    }
    if (!found || md_stamp_cmp(&st, &newest) > 0) {
      newest = st;
      found = 1;
    }
  }
  db_iter_close(it);
  if (far)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: the store holds %d stamp(s) more than "
              "HLC_MAX_FORWARD_MS (%llu ms) ahead of the clock, the "
              "furthest %llu ms; the clock is not moved to them (a write "
              "to such a row is stamped past it)", far,
              (unsigned long long)bound,
              (unsigned long long)(far_ms - now));
  if (!found)
    return 0;
  md_hlc_adopt(&newest, bound);
  return 0;
}

/** Internal helper for metadata_account_set with explicit timestamp.
 * Pass timestamp=0 for permanent values (no TTL expiry).  Stamp-now
 * plus metadata_write_versioned: every existing writer (SET and
 * SET_PERMANENT, so every direct and oper-account write) is stamped,
 * and every delete through this path leaves a tombstone.
 */
static int metadata_account_set_ts(const char *account, const char *key,
                                    const char *value, time_t timestamp,
                                    int visibility)
{
  struct md_stamp st = metadata_stamp_now();

  if (metadata_account_stamp_past(account, key, &st) < 0)
    return -1;   /* no stamp that beats the row: not written (M5) */
  return metadata_write_versioned(account, key, value, timestamp, visibility, &st);
}

/** Set account metadata in LMDB with TTL timestamp (CurrentTime).
 * Values will expire after METADATA_CACHE_TTL seconds.
 * For permanent values (user preferences), use metadata_account_set_permanent().
 */
int metadata_account_set(const char *account, const char *key, const char *value, int visibility)
{
  return metadata_account_set_ts(account, key, value, CurrentTime, visibility);
}

/** Set account metadata in LMDB with no TTL (timestamp 0 = permanent).
 * Used for user preferences that should survive indefinitely.
 */
int metadata_account_set_permanent(const char *account, const char *key, const char *value, int visibility)
{
  return metadata_account_set_ts(account, key, value, 0, visibility);
}

/** Write (or tombstone) one stamped account-metadata row under an
 * EXPLICIT, caller-supplied stamp -- the W4 cross-server merge path
 * (metadata_account_merge persists the incoming row's own stamp, never
 * a freshly minted one) and the oper/receiver "*account" write path
 * (stamped at receipt).  Always a PERMANENT value row (timestamp 0):
 * an LWW-synced row's freshness is governed by its stamp, not a TTL
 * sweep.
 */
int metadata_account_put_versioned(const char *account, const char *key,
                                   const char *value, int vis,
                                   const struct md_stamp *st)
{
  return metadata_write_versioned(account, key, value, /*timestamp=*/0, vis, st);
}

/** Look up a key's clock row only (metadata_clock_cf): the stamp and
 * tombstone bit, with no value decode.  Internal to
 * metadata_account_get_version/merge/foreach_version.
 * @return 0 (found), 1 (absent), -1 (error: the read failed), -2 (a
 * clock row that does not decode).
 */
static int metadata_clock_get(const char *account, const char *key,
                              struct md_stamp *st, int *tombstone)
{
  char keybuf[CHANNELLEN + METADATA_KEY_LEN + 2];
  struct db_val val = { NULL, 0 };
  int keylen;
  int rc;

  if (!metadata_lmdb_available || !account || !key || !st || !tombstone)
    return -1;

  keylen = build_lmdb_key(keybuf, sizeof(keybuf), account, key);
  if (keylen < 0)
    return -1;

  rc = db_get(metadata_db_env, metadata_clock_cf, keybuf, (size_t)keylen,
             /*snap=*/NULL, &val);
  if (rc == DB_NOTFOUND)
    return 1;
  if (rc != DB_OK)
    return -1;

  rc = md_clock_decode((const char *)val.base, val.len, st, tombstone);
  db_val_free(&val);
  return (rc == 0) ? 0 : -2;
}

/** See include/metadata.h. */
int metadata_account_stamp_past(const char *account, const char *key,
                                struct md_stamp *st)
{
  struct md_stamp prev;
  int tombstone, rc;

  if (!metadata_lmdb_available)
    return 0;          /* no store: nothing to beat */
  rc = metadata_clock_get(account, key, &prev, &tombstone);
  if (rc == 1)
    return 0;          /* no row */
  if (rc == -2) {
    /* A clock row that does not decode says nothing a write must beat;
     * refusing would leave the key unwritable for good (the merge and
     * the purge both pass it over), so the write replaces it. */
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: the clock of %s/%s does not decode; a write "
              "replaces it", account, key);
    return 0;
  }
  if (rc != 0)
    return -1;         /* the read failed: a stamp could land below it */
  return md_stamp_beat(st, &prev);
}

/** Read one account-metadata row's current version: the clock row,
 * plus (for a live row) the decoded value.  A live row with no clock
 * entry (written before this feature existed) reads with stamp 0.0.0.
 * @return 0 (found — live row or tombstone), 1 (absent), -1 (error), -2
 * (its clock row does not decode: an error like -1 to every caller but
 * metadata_channel_get_version(), which reads it as no clock).
 */
int metadata_account_get_version(const char *account, const char *key,
                                 struct md_version *out,
                                 char *valbuf, size_t vlen)
{
  struct md_stamp st = { 0, 0, 0 };  /* stays zero when clock_rc == 1 (never stamped) */
  int tombstone = 0;
  int clock_rc;
  int vis = METADATA_VIS_PUBLIC;
  int get_rc;

  if (!account || !key || !out || !valbuf || !vlen)
    return -1;

  clock_rc = metadata_clock_get(account, key, &st, &tombstone);
  if (clock_rc < 0)
    return clock_rc;   /* -1 the read failed, -2 it does not decode */

  if (clock_rc == 0 && tombstone) {
    out->st = st;
    out->tombstone = 1;
    out->vis = METADATA_VIS_PUBLIC;
    out->value = NULL;
    out->vlen = 0;
    return 0;
  }

  /* clock_rc == 1 (no clock row -- never stamped: legacy/pre-feature
   * row, stamp defaults to 0.0.0) or clock_rc == 0 && !tombstone (a
   * normal live, stamped row) both fall through to the value read. */
  get_rc = metadata_account_get_vis(account, key, valbuf, vlen, &vis);
  if (get_rc == 1)
    return 1;   /* no clock row AND no value row: truly absent */
  if (get_rc < 0)
    return -1;

  out->st = st;
  out->tombstone = 0;
  out->vis = vis;
  out->value = valbuf;
  out->vlen = strlen(valbuf);
  return 0;
}

/** Merge an incoming stamped version against the stored one by the
 * pure LWW rule (md_lww_take).  On take: folds the incoming stamp into
 * this server's global HLC and persists the incoming row under its OWN
 * stamp.
 * @return 1 (taken), 0 (kept the local version), -1 (error).
 */
int metadata_account_merge(const char *account, const char *key,
                           const struct md_version *in)
{
  struct md_version local;
  char valbuf[METADATA_VALUE_LEN];
  int local_rc;
  int put_rc;
  int same;

  if (!account || !key || !in)
    return -1;

  local_rc = metadata_account_get_version(account, key, &local, valbuf, sizeof(valbuf));
  if (local_rc < 0)
    return -1;

  if (!md_lww_take(local_rc == 1 ? NULL : &local, in))
    return 0;
  same = md_row_unchanged(local_rc == 1 ? NULL : &local, in);

  metadata_stamp_seen(&in->st);

  put_rc = metadata_account_put_versioned(account, key,
                                          in->tombstone ? NULL : in->value,
                                          in->vis, &in->st);
  if (put_rc != 0)
    return -1;
  return same ? 2 : 1;
}

/** Visit every live row and every tombstone stored for @a account.
 * Pass 1 walks metadata_cf (the value rows: every live row, whether
 * stamped or not); pass 2 walks metadata_clock_cf for tombstones
 * (which, having no value row, pass 1 never sees).  Unlike
 * metadata_account_list, a key of any length is visited.
 * @return the number of rows visited, or -1 on error.
 */
int metadata_account_foreach_version(const char *account,
                     int (*cb)(const char *key, const struct md_version *v, void *arg),
                     void *arg)
{
  struct db_iter *it;
  char prefix[CHANNELLEN + 2];
  int prefixlen;
  int rc;
  int visited = 0;

  if (!metadata_lmdb_available || !account || !cb)
    return -1;

  prefixlen = strlen(account);
  if (prefixlen > CHANNELLEN)
    return -1;
  db_casefold_bytes(prefix, account, prefixlen);
  prefix[prefixlen++] = KEY_SEP;

  /* Pass 1: every live value row, stamped or not. */
  it = db_iter_open(metadata_db_env, metadata_cf, /*snap=*/NULL);
  if (!it)
    return -1;

  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen;
    const void *kbuf = db_iter_key(it, &klen);
    char keybuf[160]; /* draft/persistence/... keys run up to 127 bytes */
    size_t kpartlen;
    struct md_version v;
    char valbuf[METADATA_VALUE_LEN];
    int vis = METADATA_VIS_PUBLIC;
    struct md_stamp st;
    struct md_stamp unstamped = { 0, 0, 0 };
    int tombstone = 0;
    int clock_rc;
    int get_rc;

    if (klen < (size_t)prefixlen || memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      break;

    kpartlen = klen - (size_t)prefixlen;
    if (kpartlen >= sizeof(keybuf))
      continue;   /* defensive only: the wire codec caps keys at 127 bytes */
    memcpy(keybuf, (const char *)kbuf + prefixlen, kpartlen);
    keybuf[kpartlen] = '\0';

    get_rc = metadata_account_get_vis(account, keybuf, valbuf, sizeof(valbuf), &vis);
    if (get_rc != 0)
      continue;   /* expired TTL row or decode error -- nothing to visit */

    clock_rc = metadata_clock_get(account, keybuf, &st, &tombstone);
    /* clock_rc == 0 && !tombstone: a normal stamped live row.  Anything
     * else (no clock row -- legacy/unstamped; or a tombstone clock row
     * somehow paired with a live value row -- an anomaly atomic writes
     * should prevent) defaults to the unstamped 0.0.0 stamp rather than
     * trusting a reading that doesn't agree with the value row. */
    v.st = (clock_rc == 0 && !tombstone) ? st : unstamped;
    v.tombstone = 0;
    v.vis = vis;
    v.value = valbuf;
    v.vlen = strlen(valbuf);

    visited++;
    if (cb(keybuf, &v, arg) != 0) {
      db_iter_close(it);
      return visited;
    }
  }
  db_iter_close(it);

  /* Pass 2: tombstones (clock rows with no value row to find in pass 1). */
  it = db_iter_open(metadata_db_env, metadata_clock_cf, /*snap=*/NULL);
  if (!it)
    return visited;

  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, cvlen;
    const void *kbuf = db_iter_key(it, &klen);
    const void *cvbuf = db_iter_value(it, &cvlen);
    char keybuf[160];
    size_t kpartlen;
    struct md_stamp st;
    int tombstone = 0;
    struct md_version v;

    if (klen < (size_t)prefixlen || memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      break;

    kpartlen = klen - (size_t)prefixlen;
    if (kpartlen >= sizeof(keybuf))
      continue;
    memcpy(keybuf, (const char *)kbuf + prefixlen, kpartlen);
    keybuf[kpartlen] = '\0';

    if (md_clock_decode((const char *)cvbuf, cvlen, &st, &tombstone) != 0)
      continue;
    if (!tombstone)
      continue;   /* a live clock row was already visited in pass 1 */

    v.st = st;
    v.tombstone = 1;
    v.vis = METADATA_VIS_PUBLIC;
    v.value = NULL;
    v.vlen = 0;

    visited++;
    if (cb(keybuf, &v, arg) != 0) {
      db_iter_close(it);
      return visited;
    }
  }
  db_iter_close(it);

  return visited;
}

/** One side of a row walk: an iterator over the value rows (live) or the
 * clock rows (tombstones) of one account, positioned at its next row to
 * visit.  The key is the bytes after the "account\0" prefix, as stored. */
struct mdwalk_cur {
  struct db_iter *it;
  int live;              /**< value rows (1) or tombstone clock rows (0) */
  int has;               /**< positioned at a row to visit */
  int err;               /**< a store error stopped the iterator: not the end */
  char key[160];         /**< draft/persistence/... keys run up to 127 bytes */
  size_t klen;
  struct md_version v;
  char valbuf[METADATA_VALUE_LEN];
};

/** Step @a c's iterator; anything but a row or the true end is an error. */
static void mdwalk_step(struct mdwalk_cur *c)
{
  int rc = db_iter_next(c->it);

  if (rc != DB_OK && rc != DB_NOTFOUND)
    c->err = 1;
}

/** Position @a c at the first row from its iterator's current place on that
 * is one to visit, passing over the rest (expired, undecodable, live clock
 * rows, oversize keys).  Clears c->has at the end of the account's rows. */
static void mdwalk_settle(struct mdwalk_cur *c, const char *account,
                          const char *prefix, int prefixlen)
{
  c->has = 0;
  for (; !c->err && db_iter_valid(c->it); mdwalk_step(c)) {
    size_t klen, cvlen;
    const void *kbuf = db_iter_key(c->it, &klen);
    size_t kpartlen;

    if (klen < (size_t)prefixlen || memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      return;

    kpartlen = klen - (size_t)prefixlen;
    if (kpartlen >= sizeof(c->key))
      continue;   /* defensive only: the wire codec caps keys at 127 bytes */

    if (c->live) {
      int vis = METADATA_VIS_PUBLIC;
      struct md_stamp st;
      struct md_stamp unstamped = { 0, 0, 0 };
      int tombstone = 0;

      memcpy(c->key, (const char *)kbuf + prefixlen, kpartlen);
      c->key[kpartlen] = '\0';
      if (metadata_account_get_vis(account, c->key, c->valbuf,
                                   sizeof(c->valbuf), &vis) != 0)
        continue;   /* expired TTL row or decode error -- nothing to visit */

      /* clock_rc == 0 && !tombstone: a normal stamped live row.  Anything
       * else (no clock row -- legacy/unstamped; or a tombstone clock row
       * somehow paired with a live value row -- an anomaly atomic writes
       * should prevent) defaults to the unstamped 0.0.0 stamp rather than
       * trusting a reading that doesn't agree with the value row. */
      c->v.st = (metadata_clock_get(account, c->key, &st, &tombstone) == 0
                 && !tombstone) ? st : unstamped;
      c->v.tombstone = 0;
      c->v.vis = vis;
      c->v.value = c->valbuf;
      c->v.vlen = strlen(c->valbuf);
    } else {
      const void *cvbuf = db_iter_value(c->it, &cvlen);
      struct md_stamp st;
      int tombstone = 0;

      if (md_clock_decode((const char *)cvbuf, cvlen, &st, &tombstone) != 0)
        continue;
      if (!tombstone)
        continue;   /* a live clock row is visited with its value row */
      memcpy(c->key, (const char *)kbuf + prefixlen, kpartlen);
      c->key[kpartlen] = '\0';
      c->v.st = st;
      c->v.tombstone = 1;
      c->v.vis = METADATA_VIS_PUBLIC;
      c->v.value = NULL;
      c->v.vlen = 0;
    }
    c->klen = kpartlen;
    c->has = 1;
    return;
  }
}

/** Open @a c on column family @a cf and position it at the first row to
 * visit strictly after @a seekkey (the prefix alone: from the first row).
 * @return 0, or -1 if the iterator cannot be opened. */
static int mdwalk_open(struct mdwalk_cur *c, struct db_cf *cf, int live,
                       const char *account, const char *prefix, int prefixlen,
                       const char *seekkey, int seeklen, int has_after)
{
  int rc;

  c->live = live;
  c->has = 0;
  c->err = 0;
  c->it = db_iter_open(metadata_db_env, cf, /*snap=*/NULL);
  if (!c->it)
    return -1;
  rc = db_iter_seek(c->it, seekkey, (size_t)seeklen);
  if (rc == DB_NOTFOUND)
    return 0;   /* nothing at or past it: the true end */
  if (rc != DB_OK)
    return -1;  /* a store error is not the end of the rows */
  mdwalk_settle(c, account, prefix, prefixlen);
  if (has_after && c->has && c->klen == (size_t)(seeklen - prefixlen)
      && memcmp(c->key, seekkey + prefixlen, c->klen) == 0) {
    mdwalk_step(c);   /* strictly after: skip the row at the key */
    mdwalk_settle(c, account, prefix, prefixlen);
  }
  return 0;
}

/** Order of two walk positions: the key bytes (the store's own order). */
static int mdwalk_cmp(const struct mdwalk_cur *a, const struct mdwalk_cur *b)
{
  size_t n = a->klen < b->klen ? a->klen : b->klen;
  int r = memcmp(a->key, b->key, n);

  if (r)
    return r;
  return a->klen < b->klen ? -1 : a->klen > b->klen ? 1 : 0;
}

/** Visit every live row and every tombstone stored for @a account, in store
 * key order, starting strictly after @a after (NULL: the first row).  The
 * live rows are in metadata_cf (every live row, whether stamped or not);
 * the tombstones, which have no value row, in metadata_clock_cf: the two
 * are walked together, the lower key first (a live row before a marker of
 * the same key, an anomaly).  Unlike metadata_account_list, a key of any
 * length is visited.
 * @return the number of rows visited, or -1 on error.
 */
int metadata_account_foreach_version_from(const char *account, const char *after,
                     int (*cb)(const char *key, const struct md_version *v, void *arg),
                     void *arg)
{
  struct mdwalk_cur *cur;   /* [0] live rows, [1] tombstones; heap: valbuf */
  char seekkey[CHANNELLEN + 2 + 160];
  char prefix[CHANNELLEN + 2];
  int prefixlen, seeklen;
  int visited = 0;
  int ret = -1;

  if (!metadata_lmdb_available || !account || !cb)
    return -1;

  prefixlen = strlen(account);
  if (prefixlen > CHANNELLEN)
    return -1;
  db_casefold_bytes(prefix, account, prefixlen);
  prefix[prefixlen++] = KEY_SEP;
  memcpy(seekkey, prefix, (size_t)prefixlen);
  seeklen = prefixlen;
  if (after) {
    size_t alen = strlen(after);

    if (alen >= sizeof(cur->key))
      return -1;   /* no stored key is this long */
    db_casefold_bytes(seekkey + seeklen, after, alen);
    seeklen += (int)alen;
  }

  cur = calloc(2, sizeof(*cur));
  if (!cur)
    return -1;

  if (mdwalk_open(&cur[0], metadata_cf, 1, account, prefix, prefixlen,
                  seekkey, seeklen, after != NULL) != 0)
    goto out;
  if (mdwalk_open(&cur[1], metadata_clock_cf, 0, account, prefix, prefixlen,
                  seekkey, seeklen, after != NULL) != 0)
    goto out;

  for (;;) {
    struct mdwalk_cur *c;

    if (cur[0].err || cur[1].err)
      break;
    if (cur[0].has && cur[1].has)
      c = mdwalk_cmp(&cur[0], &cur[1]) <= 0 ? &cur[0] : &cur[1];
    else if (cur[0].has)
      c = &cur[0];
    else if (cur[1].has)
      c = &cur[1];
    else
      break;

    visited++;
    if (cb(c->key, &c->v, arg) != 0)
      break;
    mdwalk_step(c);
    mdwalk_settle(c, account, prefix, prefixlen);
  }
  /* A store error ended an iterator early: the walk is cut short, say so. */
  ret = (cur[0].err || cur[1].err) ? -1 : visited;
out:
  if (cur[0].it)
    db_iter_close(cur[0].it);
  if (cur[1].it)
    db_iter_close(cur[1].it);
  free(cur);
  return ret;
}

/** metadata_account_fingerprint's walk: rows added, the bound watched. */
struct mdfp_walk {
  struct md_fp *fp;
  int visited;
};

static int mdfp_cb(const char *key, const struct md_version *v, void *arg)
{
  struct mdfp_walk *w = arg;

  if (++w->visited > MDSYNC_FP_MAX_VISIT) {
    md_fp_mark_unknown(w->fp);
    return 1;
  }
  if (md_key_replicable(key))   /* as the pull answer: internal rows stay here */
    md_fp_add(w->fp, key, v);
  return 0;
}

/** Fingerprint @a account's replicable rows, live and deletion markers.
 * @return 0 (@a out is the fingerprint, unknown if the walk was capped at
 * MDSYNC_FP_MAX_VISIT rows), or -1 on a store error (@a out unknown).
 */
int metadata_account_fingerprint(const char *account, struct md_fp *out)
{
  struct mdfp_walk w;

  if (!out)
    return -1;
  md_fp_init(out);
  w.fp = out;
  w.visited = 0;
  if (metadata_account_foreach_version_from(account, NULL, mdfp_cb, &w) < 0) {
    md_fp_mark_unknown(out);
    return -1;
  }
  return 0;
}

/*
 * Read Marker API (IRCv3 draft/read-marker)
 *
 * Read markers are stored in the metadata LMDB environment in a dedicated
 * "readmarkers" DBI. This makes them available on ALL servers (not just
 * storing servers), since the metadata LMDB is independent of chathistory.
 *
 * Key: "account\0target"
 * Value: Unix timestamp string (seconds.milliseconds)
 */

/** Build a readmarker LMDB key.
 * @param[out] key Output buffer.
 * @param[in] keysize Size of output buffer.
 * @param[in] account Account name.
 * @param[in] target Channel name or nick.
 * @return Length of key, or -1 on error.
 */
static int build_readmarker_key(char *key, int keysize,
                                const char *account, const char *target)
{
  int pos = 0;
  int len;

  /* Both halves are names: fold them (db_casefold.h) so "#Linux" and
   * "#linux" address the same marker whoever typed which. */
  len = strlen(account);
  if (pos + len + 1 >= keysize) return -1;
  db_casefold_bytes(key + pos, account, len);
  pos += len;
  key[pos++] = KEY_SEP;

  len = strlen(target);
  if (pos + len >= keysize) return -1;
  db_casefold_bytes(key + pos, target, len);
  pos += len;

  return pos;
}

/** Get the read marker timestamp for an account and target.
 * @param[in] account Account name.
 * @param[in] target Channel name or nick.
 * @param[out] timestamp Buffer for timestamp (at least 32 bytes).
 * @return 0 on success, 1 if not found, -1 on error.
 */
int metadata_readmarker_get(const char *account, const char *target, char *timestamp)
{
  struct db_val val = { NULL, 0 };
  char keybuf[ACCOUNTLEN + CHANNELLEN + 4];
  int keylen;
  int rc;

  if (!metadata_lmdb_available)
    return -1;

  keylen = build_readmarker_key(keybuf, sizeof(keybuf), account, target);
  if (keylen < 0)
    return -1;

  rc = db_get(metadata_db_env, readmarkers_cf, keybuf, (size_t)keylen,
              /*snap=*/NULL, &val);
  if (rc == DB_NOTFOUND)
    return 1;
  if (rc != DB_OK)
    return -1;

  if (val.len >= 32) {
    db_val_free(&val);
    return -1;
  }
  memcpy(timestamp, val.base, val.len);
  timestamp[val.len] = '\0';
  db_val_free(&val);
  return 0;
}

/** Room for a key build_readmarker_key() makes. */
#define READMARKER_KEYLEN (ACCOUNTLEN + CHANNELLEN + 4)

/** Most rows readmarker_make_room() reads: an account can have more than
 * METADATA_READMARKER_MAX markers from a build that did not count them. */
#define READMARKER_MAX_VISIT (4 * METADATA_READMARKER_MAX)

/** Most rows readmarker_make_room() has deleted at once.  More than one, so
 * that an account with too many gets down to the bound. */
#define READMARKER_MAX_EVICT 8

/** Rows to delete, the oldest of an account's markers, oldest first. */
struct readmarker_evict {
  int count;
  struct {
    uint64_t age;
    size_t keylen;
    char key[READMARKER_KEYLEN];
  } row[READMARKER_MAX_EVICT];
};

/** A marker's timestamp as a number, for finding the oldest.
 * @return Unix milliseconds; 0, older than any, if it is not
 *   "seconds.milliseconds". */
static uint64_t readmarker_age(const char *ts, size_t len)
{
  uint64_t v = 0;
  size_t i;

  /* 12 digits of seconds reach past year 9999. */
  if (len < 5 || len > 16 || ts[len - 4] != '.')
    return 0;
  for (i = 0; i < len; i++) {
    if (i == len - 4)
      continue;
    if (ts[i] < '0' || ts[i] > '9')
      return 0;
    v = v * 10 + (uint64_t)(ts[i] - '0');
  }
  return v;
}

/** Find what a marker on a new target pushes out of an account that has
 * METADATA_READMARKER_MAX already.  The newest stay, and of two with the
 * same timestamp the one whose key sorts later: whatever order they come
 * in, so servers that are sent the same markers keep the same ones.
 * @param[in] key The new marker's key.
 * @param[in] keylen Its length.
 * @param[in] prefixlen How much of it is the account's prefix.
 * @param[in] age The new marker's readmarker_age().
 * @param[out] out The rows to delete when the marker is stored.
 * @return 1 to store it, 0 if the account is full of newer ones, -1 on
 *   error. */
static int readmarker_make_room(const char *key, size_t keylen,
                                size_t prefixlen, uint64_t age,
                                struct readmarker_evict *out)
{
  struct db_iter *it;
  int visited = 0, excess, rc, i;

  out->count = 0;
  it = db_iter_open(metadata_db_env, readmarkers_cf, /*snap=*/NULL);
  if (!it)
    return -1;
  for (rc = db_iter_seek(it, key, prefixlen);
       rc == DB_OK && db_iter_valid(it) && visited < READMARKER_MAX_VISIT;
       rc = db_iter_next(it)) {
    size_t klen, vlen;
    const char *k = db_iter_key(it, &klen);
    const char *v = db_iter_value(it, &vlen);
    uint64_t row_age;

    if (klen < prefixlen || memcmp(k, key, prefixlen) != 0)
      break;
    visited++;
    if (klen > READMARKER_KEYLEN)
      continue;   /* no handler stores one */
    /* The walk is in key order, so of two of one age the first is the
     * older. */
    row_age = readmarker_age(v, vlen);
    if (out->count == READMARKER_MAX_EVICT) {
      if (row_age >= out->row[out->count - 1].age)
        continue;
      out->count--;
    }
    for (i = out->count; i > 0 && out->row[i - 1].age > row_age; i--)
      out->row[i] = out->row[i - 1];
    out->row[i].age = row_age;
    out->row[i].keylen = klen;
    memcpy(out->row[i].key, k, klen);
    out->count++;
  }
  db_iter_close(it);
  if (rc != DB_OK && rc != DB_NOTFOUND)
    return -1;

  /* How many must go for the new one to fit. */
  excess = visited + 1 - METADATA_READMARKER_MAX;
  if (excess <= 0) {
    out->count = 0;
    return 1;
  }
  if (out->count > excess)
    out->count = excess;
  /* The new one is itself among those to go. */
  if (out->count == 0)
    return 0;
  i = out->count - 1;
  if (age != out->row[i].age)
    return age > out->row[i].age;
  rc = memcmp(key, out->row[i].key,
              keylen < out->row[i].keylen ? keylen : out->row[i].keylen);
  return rc ? rc > 0 : keylen > out->row[i].keylen;
}

/** Set the read marker timestamp for an account and target.
 * Only updates if the new timestamp is greater than the stored one.
 * @param[in] account Account name.
 * @param[in] target Channel name or nick.
 * @param[in] timestamp Unix timestamp (seconds.milliseconds as string).
 * @return 0 on success (updated), 1 if not updated (older timestamp), 2 if the
 *   account has METADATA_READMARKER_MAX newer ones and none for @a target,
 *   -1 on error.
 */
int metadata_readmarker_set(const char *account, const char *target, const char *timestamp)
{
  struct db_writebatch *wb;
  struct db_val cur = { NULL, 0 };
  char keybuf[ACCOUNTLEN + CHANNELLEN + 4];
  char existing_ts[32];
  struct readmarker_evict evict;
  int i;
  int keylen;
  int rc;

  if (!metadata_lmdb_available)
    return -1;

  keylen = build_readmarker_key(keybuf, sizeof(keybuf), account, target);
  if (keylen < 0)
    return -1;

  /* Check existing value via a get; only update if new timestamp is greater. */
  rc = db_get(metadata_db_env, readmarkers_cf, keybuf, (size_t)keylen,
              /*snap=*/NULL, &cur);
  if (rc == DB_OK) {
    if (cur.len < sizeof existing_ts) {
      memcpy(existing_ts, cur.base, cur.len);
      existing_ts[cur.len] = '\0';
      if (strcmp(timestamp, existing_ts) <= 0) {
        db_val_free(&cur);
        return 1;
      }
    }
    db_val_free(&cur);
  } else if (rc != DB_NOTFOUND) {
    return -1;
  }

  evict.count = 0;
  if (rc == DB_NOTFOUND) {
    /* The key starts with the account's prefix, "account\0". */
    rc = readmarker_make_room(keybuf, (size_t)keylen, strlen(account) + 1,
                              readmarker_age(timestamp, strlen(timestamp)),
                              &evict);
    if (rc <= 0)
      return rc < 0 ? -1 : 2;
  }

  wb = db_writebatch_new(metadata_db_env);
  if (!wb)
    return -1;
  rc = db_writebatch_put(wb, readmarkers_cf, keybuf, (size_t)keylen,
                         timestamp, strlen(timestamp));
  for (i = 0; rc == DB_OK && i < evict.count; i++)
    rc = db_writebatch_del(wb, readmarkers_cf, evict.row[i].key,
                           evict.row[i].keylen);
  if (rc != DB_OK) {
    db_writebatch_destroy(wb);
    return -1;
  }
  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  return (rc == DB_OK) ? 0 : -1;
}

/** Visit every read marker stored for @a account: its target name and
 * timestamp string. Used by the W4 pull responder (scope `A`) to find
 * the newest markers to send -- this walks ALL of them (in key, i.e.
 * target-name, order) and leaves picking the newest to the caller, the
 * same "iterate everything, caller bounds/selects" shape as
 * metadata_account_foreach_version.
 *
 * A row that is no marker -- a timestamp of 32 bytes or more, a target
 * longer than CHANNELLEN -- is handed to @a cb too, with @a target and
 * @a ts both NULL: the caller bounds the walk by counting its calls, so
 * a row passed over here in silence would be a row read that no bound
 * counts.  Only a server can store one: ms_markread() stores the
 * timestamp of an MR line as it came, and metadata_readmarker_set() does
 * not look at its length.
 * @param[in] account Account name.
 * @param[in] cb Called once per row; a nonzero return stops the walk.
 * @param[in] arg Opaque pointer passed through to @a cb.
 * @return the number of rows visited, or -1 on error.
 */
int metadata_readmarker_foreach(const char *account,
                                int (*cb)(const char *target, const char *ts, void *arg),
                                void *arg)
{
  struct db_iter *it;
  char prefix[ACCOUNTLEN + 2];
  int prefixlen;
  int rc;
  int visited = 0;

  if (!metadata_lmdb_available || !account || !cb)
    return -1;

  prefixlen = strlen(account);
  if (prefixlen > ACCOUNTLEN)
    return -1;
  db_casefold_bytes(prefix, account, prefixlen);
  prefix[prefixlen++] = KEY_SEP;

  it = db_iter_open(metadata_db_env, readmarkers_cf, /*snap=*/NULL);
  if (!it)
    return -1;

  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, vlen;
    const void *kbuf = db_iter_key(it, &klen);
    const void *vbuf = db_iter_value(it, &vlen);
    char targetbuf[CHANNELLEN + 1];
    char tsbuf[32];
    size_t tpartlen;
    int readable;

    if (klen < (size_t)prefixlen || memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      break;

    /* No marker: a target no channel or nick has (no handler stores
     * one), or a timestamp too long to be one (a server's MR line can
     * store that: nothing on the way checks it).  Counted and handed
     * over as such, not passed over. */
    tpartlen = klen - (size_t)prefixlen;
    readable = tpartlen < sizeof(targetbuf) && vlen < sizeof(tsbuf);
    if (readable) {
      memcpy(targetbuf, (const char *)kbuf + prefixlen, tpartlen);
      targetbuf[tpartlen] = '\0';
      memcpy(tsbuf, vbuf, vlen);
      tsbuf[vlen] = '\0';
    }

    visited++;
    if (cb(readable ? targetbuf : NULL, readable ? tsbuf : NULL, arg) != 0) {
      db_iter_close(it);
      return visited;
    }
  }
  db_iter_close(it);

  return visited;
}

/** Is the row @a vbuf / @a vlen, whose key's part after the account
 * prefix is @a keylen bytes, one metadata_account_list() returns?  Not a
 * key too long for METADATA_KEY_LEN, a value that does not decompress or
 * decode, or an expired cache row (METADATA_CACHE_TTL).
 * @param[out] decoded The value, TTL wrapper stripped (the visibility
 *   prefix still on), when the row is listed; METADATA_VALUE_LEN bytes.
 * @return 1 listed, 0 not. */
static int account_row_listed(size_t keylen, const void *vbuf, size_t vlen,
                              char *decoded)
{
  const unsigned char *raw = (const unsigned char *)vbuf;
  size_t rawlen = vlen;
  time_t timestamp;
#ifdef USE_ZSTD
  unsigned char decompressed[METADATA_VALUE_LEN];
  size_t decompressed_len;
#endif

  /* A 64+ byte key (draft/persistence/... profile keys run up to 127
   * bytes on the wire, metadata_lww.h's md_wire_key_valid) cannot fit
   * the fixed METADATA_KEY_LEN entry buffer: skipped, not an end -- the
   * walk is ordered by key bytes, not by length, so a long key can sort
   * before a short one (W4 review focus #2).  Callers needing every row
   * regardless of key length use metadata_account_foreach_version. */
  if (keylen >= METADATA_KEY_LEN)
    return 0;
#ifdef USE_ZSTD
  if (is_compressed((const unsigned char *)vbuf, vlen)) {
    if (decompress_data((const unsigned char *)vbuf, vlen,
                        decompressed, sizeof(decompressed), &decompressed_len) < 0)
      return 0;
    raw = decompressed;
    rawlen = decompressed_len;
  }
#endif
  /* Strip the TTL wrapper (T<ts>|value) exactly like metadata_account_get,
   * and skip an expired cache row rather than loading a stale value into
   * memory.  The listing backs metadata_load_account (the eager auth-time
   * memory fill); before it stripped the wrapper it returned the raw
   * "T0|..." store form undecoded, so a reconnecting user saw the wrapper
   * prefix -- the s5c_restore regression caught exactly that. */
  if (decode_ttl_value(raw, rawlen, decoded, METADATA_VALUE_LEN, &timestamp) < 0)
    return 0;
  if (is_value_expired(timestamp, feature_int(FEAT_METADATA_CACHE_TTL)))
    return 0;
  return 1;
}

/** Build the store prefix of @a account's rows ("account\0", folded).
 * @return Its length, or -1 when the name is longer than any target. */
static int account_prefix(char prefix[CHANNELLEN + 2], const char *account)
{
  int prefixlen = strlen(account);

  /* '>' not '>=': a name of EXACTLY CHANNELLEN bytes is valid (buffer is
   * CHANNELLEN + 2, room for the name + KEY_SEP).  The old '>=' silently
   * rejected a full-length (200-char) +R channel -- this backs
   * metadata_channel_load, so it must accept a full channel name. */
  if (prefixlen > CHANNELLEN)
    return -1;
  db_casefold_bytes(prefix, account, prefixlen);   /* folded, like the keys */
  prefix[prefixlen++] = KEY_SEP;
  return prefixlen;
}

/** See include/metadata.h.  The listing's rule (account_row_listed), up
 * to its first listed row @a viewer may view: one seek, where METADATA
 * GET used to walk and decode every row of the account only to see
 * whether there was one.  A viewer that may view every row of the
 * account (metadata_account_viewable()) stops at the first listed row;
 * anyone else at the first that decodes PUBLIC, past the private ones. */
int metadata_account_has_rows(struct Client *viewer, const char *account)
{
  struct db_iter *it;
  char prefix[CHANNELLEN + 2];
  char decoded[METADATA_VALUE_LEN];
  char key[METADATA_KEY_LEN];
  const char *stripped;
  int prefixlen;
  int all;
  int found = 0;
  int rc;

  if (!metadata_lmdb_available || !account)
    return 0;
  prefixlen = account_prefix(prefix, account);
  if (prefixlen < 0)
    return 0;
  all = metadata_account_viewable(viewer, account);

  it = db_iter_open(metadata_db_env, metadata_cf, /*snap=*/NULL);
  if (!it)
    return 0;
  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, vlen;
    const void *kbuf = db_iter_key(it, &klen);
    const void *vbuf = db_iter_value(it, &vlen);

    if (klen < (size_t)prefixlen ||
        memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      break;
    if (account_row_listed(klen - prefixlen, vbuf, vlen, decoded)) {
      if (!all) {
        /* listed: the key fits METADATA_KEY_LEN with its NUL */
        memcpy(key, (const char *)kbuf + prefixlen, klen - prefixlen);
        key[klen - prefixlen] = '\0';
        if (metadata_decode_visibility(key, decoded, &stripped)
            != METADATA_VIS_PUBLIC)
          continue;
      }
      found = 1;
      break;
    }
  }
  db_iter_close(it);
  return found;
}

/** List all metadata for an account from LMDB.
 * Caller must free the returned list with metadata entries.
 * @param[in] account Account name.
 * @return Head of metadata list, or NULL if none/error.
 */
struct MetadataEntry *metadata_account_list(const char *account)
{
  struct db_iter *it;
  /* @a account: account name or (B1) a channel name via the #chan\0key
   * reuse — same widened cap as metadata_account_get_vis/set_ts; this is
   * metadata_channel_load's backing call (metadata-era2-completion §B3),
   * so it must accept a full-length channel name too, even though that
   * caller isn't wired up yet. */
  char prefix[CHANNELLEN + 2];
  int prefixlen;
  struct MetadataEntry *head = NULL, *tail = NULL, *entry;
  int rc;

  if (!metadata_lmdb_available || !account)
    return NULL;
  prefixlen = account_prefix(prefix, account);
  if (prefixlen < 0)
    return NULL;

  it = db_iter_open(metadata_db_env, metadata_cf, /*snap=*/NULL);
  if (!it)
    return NULL;

  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, vlen;
    const void *kbuf = db_iter_key(it, &klen);
    const void *vbuf = db_iter_value(it, &vlen);
    char decoded[METADATA_VALUE_LEN];

    if (klen < (size_t)prefixlen ||
        memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      break;

    /* Skipped with `continue`, never `break` (account_row_listed). */
    if (!account_row_listed(klen - prefixlen, vbuf, vlen, decoded))
      continue;

    entry = (struct MetadataEntry *)MyMalloc(sizeof(struct MetadataEntry));
    if (!entry)
      break;
    memcpy(entry->key, (const char *)kbuf + prefixlen, klen - prefixlen);
    entry->key[klen - prefixlen] = '\0';

    {
      const char *stripped;

      /* Decode the vis prefix (same class rule as metadata_account_get_vis)
       * and store the STRIPPED value — entry->value is never prefixed. */
      entry->visibility = metadata_decode_visibility(entry->key, decoded, &stripped);
      entry->value = (char *)MyMalloc(strlen(stripped) + 1);
      if (!entry->value) { MyFree(entry); break; }
      strcpy(entry->value, stripped);
    }

    entry->next = NULL;
    if (tail) tail->next = entry; else head = entry;
    tail = entry;
  }

  db_iter_close(it);
  return head;
}

/** Clear all metadata for an account in LMDB (the deauth wipe), or for a
 * channel that lost +R: every live row becomes a tombstone, stamped from
 * this server's clock now, under its own node, and moved past the row's
 * own stored stamp when that is ahead (md_stamp_beat()).
 * @param[in] account Account name, or the channel's.
 * @return 0 on success, -1 on error or with a key left.
 */
int metadata_account_clear(const char *account)
{
  struct db_iter *it;
  struct db_writebatch *wb;
  /* CHANNELLEN, not ACCOUNTLEN: this now also wipes a channel's "#chan\0*"
   * rows (B3 -R hook via metadata_account_clear(chptr->chname)), so the
   * prefix buffer must hold a full channel name (<=CHANNELLEN=200) + KEY_SEP. */
  char prefix[CHANNELLEN + 2];
  int prefixlen;
  int rc;
  struct md_stamp st, base;
  char clockbuf[MD_STAMP_BUFSIZE + 1];
  int clocklen;
  int skipped = 0, bad = 0;

  if (!metadata_lmdb_available || !account)
    return -1;

  prefixlen = strlen(account);
  /* '>' not '>=' (off-by-one), widened to CHANNELLEN: a full-length +R
   * channel name must clear its store rows, not silently no-op. */
  if (prefixlen > CHANNELLEN)
    return -1;
  db_casefold_bytes(prefix, account, prefixlen);   /* folded, like the keys */
  prefix[prefixlen++] = KEY_SEP;

  /* One event: every key this clear deletes becomes a tombstone (W4: a
   * CLEAR during a split must stay cleared after relink -- a later merge
   * needs a clock row to win over a stale re-sync of the deleted value).
   * Each stamped from now, moved past that key's own stored stamp (M5 fix
   * round): a row taken from a peer whose clock runs ahead of ours stays
   * ahead of our HLC, and a bare tombstone below it would lose to a stale
   * copy of the very row it deletes.  One reading of the clock for the
   * whole wipe, a deauth's and a -R's alike.  (Not done here: a -R
   * tombstone that a write made after the -R on a slower server still
   * beats at the next +R.  That is a change of its own.) */
  base = metadata_stamp_now();

  /* Two-pass: iterate to collect matching keys, then delete via a
   * single writebatch.  Mirrors the libmdbx cursor_del-during-scan
   * pattern but uses portable abstraction primitives. */
  wb = db_writebatch_new(metadata_db_env);
  if (!wb)
    return -1;
  it = db_iter_open(metadata_db_env, metadata_cf, /*snap=*/NULL);
  if (!it) {
    db_writebatch_destroy(wb);
    return -1;
  }
  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen;
    const void *kbuf = db_iter_key(it, &klen);
    if (klen < (size_t)prefixlen ||
        memcmp(kbuf, prefix, (size_t)prefixlen) != 0)
      break;
    /* Same key, metadata_clock_cf: a tombstone for every key this
     * batch deletes, so a later merge from a stale peer sees a clock
     * row to compare against instead of silently resurrecting the row.
     * The stamp first: a key no tombstone can beat (its clock at the
     * last stamp) or whose tombstone cannot be encoded is left as it is,
     * not deleted under a tombstone that loses to the row (M5). */
    st = base;
    {
      struct db_val cv = { NULL, 0 };
      struct md_stamp prev;
      int ptomb, beat = 0;

      int grc = db_get(metadata_db_env, metadata_clock_cf, kbuf, klen, NULL, &cv);

      if (grc == DB_OK) {
        if (md_clock_decode((const char *)cv.base, cv.len, &prev, &ptomb) == 0)
          beat = md_stamp_beat(&st, &prev);
        else
          bad++;       /* says nothing to beat: as no clock, replaced */
        db_val_free(&cv);
      } else if (grc != DB_NOTFOUND)
        beat = -1;     /* the read failed: no stamp known to beat it */
      /* No clock (a row stored before stamps, read as 0.0.0), or one
       * that does not decode: the wipe's stamp is past it already, so it
       * gets its tombstone too, or a server that missed the -R could
       * bring it back at the next +R. */
      if (beat < 0) {
        skipped++;
        continue;
      }
    }
    clocklen = md_clock_encode(clockbuf, sizeof(clockbuf), &st, /*tombstone=*/1);
    if (clocklen < 0) {
      skipped++;
      continue;
    }
    db_writebatch_del(wb, metadata_cf, kbuf, klen);
    db_writebatch_put(wb, metadata_clock_cf, kbuf, klen, clockbuf, (size_t)clocklen);
  }
  db_iter_close(it);

  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  if (bad)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: the wipe of %s replaced %d clock row(s) that did "
              "not decode", account, bad);
  if (skipped)
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: the wipe of %s left %d key(s) it could not stamp "
              "past their stored clock", account, skipped);
  return (rc == DB_OK && !skipped) ? 0 : -1;
}

/** Count persisted metadata keys for an account (or a +R channel), only
 * those that count toward the cap (metadata_key_counts()).  Bounded: stops
 * counting at @a limit + 1 so a pathological account cannot make the scan
 * unbounded.  @a limit is the caller's: METADATA_MAX_KEYS for a write made
 * here, the key ceiling for a peer's row (a count stopped at the cap could
 * never reach the ceiling).  Counts TTL-cached rows too (cheap approximation —
 * decoding every value to check expiry is not worth it; after the
 * commit that stops TTL-downgrading user rows, user rows are
 * effectively all permanent).
 * @param[in] account Account name.
 * @param[in] limit The most keys the caller compares against (negative: 0).
 * @return number of keys (possibly capped at @a limit + 1), or 0 on
 *         storage unavailable/error.
 */
int metadata_account_count_keys(const char *account, int limit)
{
  struct db_iter *it;
  /* CHANNELLEN, not ACCOUNTLEN: the account slot now also carries channel
   * names (B1/B3 +R channel metadata), so size + gate on the wider cap. */
  char prefix[CHANNELLEN + 2];
  int prefixlen;
  int max_keys;
  int count = 0;
  int rc;
  int is_channel;

  if (!metadata_lmdb_available || !account)
    return 0;
  /* The slot holds a +R channel's name too: its keys count by the
   * channel list. */
  is_channel = IsChannelName(account);

  max_keys = limit;
  if (max_keys < 0)
    max_keys = 0;

  prefixlen = strlen(account);
  /* '>' not '>=' (off-by-one), widened to CHANNELLEN — see the sibling
   * length checks in metadata_account_list / metadata_account_clear. */
  if (prefixlen > CHANNELLEN)
    return 0;
  db_casefold_bytes(prefix, account, prefixlen);   /* folded, like the keys */
  prefix[prefixlen++] = KEY_SEP;

  it = db_iter_open(metadata_db_env, metadata_cf, /*snap=*/NULL);
  if (!it)
    return 0;

  for (rc = db_iter_seek(it, prefix, (size_t)prefixlen);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, kpartlen;
    const void *rawkey = db_iter_key(it, &klen);
    char kbuf[METADATA_KEY_LEN];

    if (klen < (size_t)prefixlen ||
        memcmp(rawkey, prefix, (size_t)prefixlen) != 0)
      break;

    /* The iterator key is not NUL-terminated; bound the copy and skip
     * anything that couldn't be a real key rather than misreading
     * adjacent memory. */
    kpartlen = klen - (size_t)prefixlen;
    if (kpartlen >= sizeof(kbuf))
      continue;
    memcpy(kbuf, (const char *)rawkey + prefixlen, kpartlen);
    kbuf[kpartlen] = '\0';

    if (!metadata_key_counts(kbuf, is_channel))
      continue;

    if (++count > max_keys)
      break;
  }
  db_iter_close(it);

  return count;
}

/** Hydrate a channel's in-memory metadata (chptr->metadata) from the
 * persistent store — the LOAD half of the B3 ±R transition hook
 * (metadata-era2-completion §B3, revived from its long-unwired stub).
 *
 * For every stored "#chan\0key" row NOT already present in chptr->metadata,
 * insert it via metadata_channel_memory_put (memory-only — NO notify: this
 * is hydration, not a change event, the same adjudication as the read-only
 * GET-fallback promotion).  A key already live in memory is left untouched:
 * the +R hook's persist half has just written memory -> store, so an
 * in-memory value is already consistent and may be fresher than the store.
 *
 * At burst/restart chptr->metadata is empty, so this materializes the whole
 * persisted set — the restart-hydration path.  At a live +R it only fills
 * rows the ephemeral memory did not already carry.
 *
 * Frees the transient list metadata_account_list() returns, per that API's
 * caller-frees contract.
 * @param[in] chptr Channel to hydrate.
 */

/** How long a tombstone (the CLEAR floor included) lives, in seconds:
 * METADATA_TOMBSTONE_TTL, never less than the stale-data limit
 * (STALE_AFTER), so a server back within the limit can still be told of
 * every deletion it missed.  0: for ever (METADATA_TOMBSTONE_TTL 0 or
 * less). */
static time_t tombstone_lifetime(void)
{
  return stale_lifetime((time_t)feature_int(FEAT_METADATA_TOMBSTONE_TTL),
                        stale_limit());
}

/** Delete metadata_clock_cf tombstones ("D" rows) older than their
 * lifetime (tombstone_lifetime()): a tombstone's job is to beat a stale
 * re-sync of the value it replaced, and that job is done once no peer
 * can plausibly still be offering the old value -- a peer away longer
 * than the stale-data limit treats what it stored as stale.  A
 * tombstone's value row is already gone (metadata_write_versioned /
 * metadata_account_clear never leave one behind), so this only ever
 * deletes from metadata_clock_cf.
 * @return Number of tombstones purged, or -1 on error.
 */
static int metadata_account_purge_old_tombstones(void)
{
  struct db_iter *it;
  struct db_writebatch *wb;
  time_t tombstone_ttl;
  int purged = 0;
  int rc;

  tombstone_ttl = tombstone_lifetime();
  if (tombstone_ttl <= 0)
    return 0; /* disabled: tombstones live forever */

  wb = db_writebatch_new(metadata_db_env);
  if (!wb)
    return -1;
  it = db_iter_open(metadata_db_env, metadata_clock_cf, /*snap=*/NULL);
  if (!it) {
    db_writebatch_destroy(wb);
    return -1;
  }

  for (rc = db_iter_seek_first(it);
       rc == DB_OK && db_iter_valid(it);
       rc = db_iter_next(it)) {
    size_t klen, vlen;
    const void *kbuf = db_iter_key(it, &klen);
    const void *vbuf = db_iter_value(it, &vlen);
    struct md_stamp st;
    int tombstone = 0;

    if (md_clock_decode((const char *)vbuf, vlen, &st, &tombstone) != 0)
      continue;
    if (!tombstone)
      continue;

    if ((time_t)(st.ms / 1000) + tombstone_ttl < CurrentTime) {
      db_writebatch_del(wb, metadata_clock_cf, kbuf, klen);
      purged++;
    }
  }
  db_iter_close(it);

  rc = db_writebatch_commit(wb, /*sync_durably=*/0);
  db_writebatch_destroy(wb);
  if (rc != DB_OK) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: tombstone purge commit failed: %s", db_strerror(rc));
    return -1;
  }
  if (purged > 0)
    log_write(LS_SYSTEM, L_INFO, 0, "metadata: purged %d expired tombstones", purged);
  return purged;
}

/** Purge expired metadata entries from LMDB.
 * Called periodically to enforce METADATA_CACHE_TTL (and, since W4,
 * METADATA_TOMBSTONE_TTL, never less than STALE_AFTER).
 * LEGACY-AGER ONLY as of era-2 (P0-P2; writer survey 2026-07-25): no live
 * code path mints new TTL-stamped rows — every reachable non-NULL write is
 * metadata_account_set_permanent (ts=0). This sweep exists solely to
 * physically reclaim pre-era-2 rows (old last_present, the retired remote
 * channel cache) that read-time expiry only masks. Do NOT add a TTL writer
 * on the assumption this machinery is load-bearing for current data.
 * @return Number of entries purged (value-row TTL expiry plus old
 *         tombstones), or -1 on error.
 */
int metadata_account_purge_expired(void)
{
  struct db_iter *it;
  struct db_writebatch *wb;
  int ttl;
  int purged = 0;
  int tomb_purged;
  int rc;
#ifdef USE_ZSTD
  unsigned char decompressed[METADATA_VALUE_LEN + 64];
  size_t decompressed_len;
#endif
  char decoded[METADATA_VALUE_LEN];
  time_t timestamp;

  if (!metadata_lmdb_available)
    return -1;

  ttl = feature_int(FEAT_METADATA_CACHE_TTL);
  if (ttl > 0) {
    wb = db_writebatch_new(metadata_db_env);
    if (!wb)
      return -1;
    it = db_iter_open(metadata_db_env, metadata_cf, /*snap=*/NULL);
    if (!it) {
      db_writebatch_destroy(wb);
      return -1;
    }

    for (rc = db_iter_seek_first(it);
         rc == DB_OK && db_iter_valid(it);
         rc = db_iter_next(it)) {
      size_t klen, vlen;
      const void *kbuf = db_iter_key(it, &klen);
      const void *vbuf = db_iter_value(it, &vlen);
      int decode_rc;
      int expired = 0;

#ifdef USE_ZSTD
      if (is_compressed((const unsigned char *)vbuf, vlen)) {
        if (decompress_data((const unsigned char *)vbuf, vlen,
                            decompressed, sizeof(decompressed), &decompressed_len) >= 0) {
          decode_rc = decode_ttl_value(decompressed, decompressed_len, decoded,
                                       sizeof(decoded), &timestamp);
          if (decode_rc >= 0 && is_value_expired(timestamp, ttl))
            expired = 1;
        }
      } else
#endif
      {
        decode_rc = decode_ttl_value(vbuf, vlen, decoded,
                                     sizeof(decoded), &timestamp);
        if (decode_rc >= 0 && is_value_expired(timestamp, ttl))
          expired = 1;
      }

      if (expired) {
        db_writebatch_del(wb, metadata_cf, kbuf, klen);
        purged++;
      }
    }
    db_iter_close(it);

    rc = db_writebatch_commit(wb, /*sync_durably=*/0);
    db_writebatch_destroy(wb);
    if (rc != DB_OK) {
      log_write(LS_SYSTEM, L_ERROR, 0,
                "metadata: purge commit failed: %s", db_strerror(rc));
      return -1;
    }
    if (purged > 0)
      log_write(LS_SYSTEM, L_INFO, 0, "metadata: purged %d expired cache entries", purged);
  }

  tomb_purged = metadata_account_purge_old_tombstones();
  if (tomb_purged < 0)
    return (purged > 0) ? purged : -1;

  return purged + tomb_purged;
}

#else /* !defined(USE_ROCKSDB) — no backend available */

/* Stub implementations when no storage backend is available */
int metadata_lmdb_init(const char *dbpath) { return -1; }
void metadata_lmdb_shutdown(void) { }
int metadata_lmdb_is_available(void) { return 0; }
int metadata_account_get(const char *account, const char *key, char *value) { return -1; }
int metadata_account_get_vis(const char *account, const char *key, char *value, size_t value_len, int *visibility) { (void)account; (void)key; (void)value; (void)value_len; (void)visibility; return -1; }
int metadata_account_set(const char *account, const char *key, const char *value, int visibility) { (void)visibility; return -1; }
int metadata_account_set_permanent(const char *account, const char *key, const char *value, int visibility) { (void)visibility; return -1; }
struct MetadataEntry *metadata_account_list(const char *account) { return NULL; }
int metadata_account_has_rows(struct Client *viewer, const char *account) { (void)viewer; (void)account; return 0; }
int metadata_account_clear(const char *account) { return -1; }
int metadata_account_forget(const char *name) { (void)name; return -1; }
int metadata_account_count_keys(const char *account, int limit) { return 0; }
int metadata_account_purge_expired(void) { return -1; }
int metadata_account_foreach_key(void (*cb)(const void *key, size_t klen, void *arg), void *arg) { (void)cb; (void)arg; return -1; }
int metadata_account_stamp_past(const char *account, const char *key, struct md_stamp *st) { (void)account; (void)key; (void)st; return 0; }
int metadata_account_put_versioned(const char *account, const char *key, const char *value, int vis, const struct md_stamp *st) { (void)account; (void)key; (void)value; (void)vis; (void)st; return -1; }
int metadata_account_get_version(const char *account, const char *key, struct md_version *out, char *valbuf, size_t vlen) { (void)account; (void)key; (void)out; (void)valbuf; (void)vlen; return -1; }
int metadata_account_merge(const char *account, const char *key, const struct md_version *in) { (void)account; (void)key; (void)in; return -1; }
int metadata_account_foreach_version(const char *account, int (*cb)(const char *key, const struct md_version *v, void *arg), void *arg) { (void)account; (void)cb; (void)arg; return -1; }
int metadata_account_foreach_version_from(const char *account, const char *after, int (*cb)(const char *key, const struct md_version *v, void *arg), void *arg) { (void)account; (void)after; (void)cb; (void)arg; return -1; }
int metadata_account_fingerprint(const char *account, struct md_fp *out) { (void)account; if (out) { md_fp_init(out); md_fp_mark_unknown(out); } return -1; }
int metadata_readmarker_get(const char *account, const char *target, char *timestamp) { (void)account; (void)target; (void)timestamp; return -1; }
int metadata_readmarker_set(const char *account, const char *target, const char *timestamp) { (void)account; (void)target; (void)timestamp; return -1; }
int metadata_readmarker_foreach(const char *account, int (*cb)(const char *target, const char *ts, void *arg), void *arg) { (void)account; (void)cb; (void)arg; return -1; }
int metadata_sync(void) { return -1; }

#endif /* USE_ROCKSDB */

/** See metadata_sync.h: both builds take a peer's row without a store. */
void metadata_stamp_seen(const struct md_stamp *st)
{
  /* Through the one adopt rule (md_hlc_adopt): within the forward bound,
   * and never up to the last stamp. */
  md_hlc_adopt(st, hlc_max_forward_ms());
}

/** Shutdown the metadata subsystem. */
void metadata_shutdown(void)
{
#ifdef USE_ROCKSDB
  metadata_lmdb_shutdown();
#endif
}

/** Create a new metadata entry. */
static struct MetadataEntry *create_entry(const char *key, const char *value)
{
  struct MetadataEntry *entry;

  entry = (struct MetadataEntry *)MyMalloc(sizeof(struct MetadataEntry));
  if (!entry)
    return NULL;

  ircd_strncpy(entry->key, key, METADATA_KEY_LEN);
  entry->key[METADATA_KEY_LEN - 1] = '\0';  /* redundant: strlcpy already NUL-terminates within bounds */

  if (value) {
    entry->value = (char *)MyMalloc(strlen(value) + 1);
    if (!entry->value) {
      MyFree(entry);
      return NULL;
    }
    strcpy(entry->value, value);
  } else {
    entry->value = NULL;
  }

  entry->visibility = METADATA_VIS_PUBLIC;
  memset(&entry->st, 0, sizeof(entry->st));
  entry->next = NULL;

  return entry;
}

/** Free a metadata entry. */
void metadata_free_entry(struct MetadataEntry *entry)
{
  if (!entry)
    return;

  if (entry->value)
    MyFree(entry->value);

  MyFree(entry);
}

/** Free an entire list of metadata entries. */
static void free_entry_list(struct MetadataEntry *head)
{
  struct MetadataEntry *entry, *next;

  for (entry = head; entry; entry = next) {
    next = entry->next;
    metadata_free_entry(entry);
  }
}

/** Insert or update a client's in-memory metadata entry WITHOUT touching
 * the persistent store or the CRDT doc — the pure-memory half of
 * metadata_set_client(), split out so read paths (GET-fallback promotion,
 * the lazy fill below) can cache a value they already fetched from the
 * store without re-entering the write chokepoint.  Re-entering it is
 * exactly the "reads stop writing" hole this closes: promoting a GET
 * result used to call metadata_set_client(), which re-persists the row as
 * permanent and re-mints a doc op — upgrading a TTL cache row into
 * permanent mesh state on a mere read.
 *
 * No mode-flag sync either (metadata_set_client's SetFlag/ClrFlag dance) —
 * this is a cache fill, not a semantic SET, matching the existing
 * lazy-fill precedent this function replaces below.
 *
 * @param[in] cptr Client whose in-memory cache gets the entry.
 * @param[in] key Key name.
 * @param[in] value Value to cache (non-NULL — promotion of a found value,
 *                   never a delete).
 * @param[in] visibility Visibility level, decoded from the store row.
 * @return The new-or-updated entry, or NULL on bad args / allocation failure.
 */
struct MetadataEntry *metadata_memory_put(struct Client *cptr, const char *key,
                                          const char *value, int visibility)
{
  struct MetadataEntry *entry;

  if (!cptr || !key || !value)
    return NULL;

  for (entry = cli_metadata(cptr); entry; entry = entry->next) {
    if (ircd_strcmp(entry->key, key) == 0)
      break;
  }

  if (entry) {
    char *newval = (char *)MyMalloc(strlen(value) + 1);
    if (!newval)
      return NULL;
    strcpy(newval, value);
    if (entry->value)
      MyFree(entry->value);
    entry->value = newval;
    entry->visibility = visibility;
  } else {
    entry = create_entry(key, value);
    if (!entry)
      return NULL;
    entry->visibility = visibility;
    entry->next = cli_metadata(cptr);
    cli_metadata(cptr) = entry;
  }

  return entry;
}

/** Insert or update a channel's in-memory metadata entry WITHOUT touching
 * the persistent store or the CRDT doc — the channel counterpart to
 * metadata_memory_put().  Factored out of metadata_set_channel()'s body so
 * the list-handling (find-or-create in chptr->metadata, update value +
 * visibility) lives in exactly one place: metadata_set_channel() calls this
 * for its memory half, then does its own (+R-gated) persist leg.  Also the
 * promotion primitive for the GET-fallback cache fill (m_metadata.c) — a
 * read must not persist or doc-mint, so it calls this, never
 * metadata_set_channel() directly, mirroring metadata_memory_put's role in
 * the user GET-fallback.
 *
 * @param[in] chptr Channel whose in-memory cache gets the entry.
 * @param[in] key Key name.
 * @param[in] value Value to cache (non-NULL — a delete goes through
 *                   metadata_channel_memory_del()).
 * @param[in] visibility Visibility level.
 * @return The new-or-updated entry, or NULL on bad args / allocation failure.
 */
struct MetadataEntry *metadata_channel_memory_put(struct Channel *chptr, const char *key,
                                                   const char *value, int visibility)
{
  struct MetadataEntry *entry;

  if (!chptr || !key || !value)
    return NULL;

  for (entry = chptr->metadata; entry; entry = entry->next) {
    if (ircd_strcmp(entry->key, key) == 0)
      break;
  }

  if (entry) {
    char *newval = (char *)MyMalloc(strlen(value) + 1);
    if (!newval)
      return NULL;
    strcpy(newval, value);
    if (entry->value)
      MyFree(entry->value);
    entry->value = newval;
    entry->visibility = visibility;
  } else {
    entry = create_entry(key, value);
    if (!entry)
      return NULL;
    entry->visibility = visibility;
    entry->next = chptr->metadata;
    chptr->metadata = entry;
  }

  return entry;
}

/** Remove a channel's in-memory metadata entry only — no store write, no doc
 * mirror.  The delete counterpart to metadata_channel_memory_put(): the
 * memory half metadata_set_channel() calls before its own (+R-gated)
 * persist leg. Mirrors metadata_memory_del()'s shape for chptr->metadata.
 * @param[in] chptr Channel whose in-memory cache loses the entry.
 * @param[in] key Key name to remove.
 * @return 1 if an entry was removed, 0 if none matched / bad args.
 */
int metadata_channel_memory_del(struct Channel *chptr, const char *key)
{
  struct MetadataEntry *entry, *prev = NULL;

  if (!chptr || !key)
    return 0;

  for (entry = chptr->metadata; entry; prev = entry, entry = entry->next) {
    if (ircd_strcmp(entry->key, key) == 0) {
      if (prev)
        prev->next = entry->next;
      else
        chptr->metadata = entry->next;
      metadata_free_entry(entry);
      return 1;
    }
  }
  return 0;
}
/** Get metadata for a client.
 * First checks in-memory cache, then LMDB for logged-in users.
 * @param[in] cptr Client to get metadata from.
 * @param[in] key Key name.
 * @return Metadata entry or NULL if not found.
 */
struct MetadataEntry *metadata_get_client(struct Client *cptr, const char *key)
{
  struct MetadataEntry *entry;

  if (!cptr || !key)
    return NULL;

  /* Handle virtual presence keys for a bouncer session's aggregated
   * presence (nothing to show for a connection outside a session). */
  if (IsAccount(cptr)) {
    struct BouncerSession *session = bounce_get_session(cptr);

    /* Handle presence key - returns state only (present/away/away-star) */
    if (ircd_strcmp(key, METADATA_KEY_PRESENCE) == 0) {
      if (session) {
        const char *state_str;
        switch (session->hs_effective_away) {
          case 0:
            state_str = "present";
            break;
          case 1:
            state_str = "away";
            break;
          case 2:
            state_str = "away-star";
            break;
          default:
            state_str = "unknown";
            break;
        }
        strcpy(presence_value, state_str);

        memset(&presence_entry, 0, sizeof(presence_entry));
        ircd_strncpy(presence_entry.key, METADATA_KEY_PRESENCE, METADATA_KEY_LEN);
        presence_entry.value = presence_value;
        presence_entry.visibility = METADATA_VIS_PUBLIC;
        presence_entry.next = NULL;
        return &presence_entry;
      }
    }

    /* Handle $away_message key - returns effective away message */
    if (ircd_strcmp(key, METADATA_KEY_AWAY_MESSAGE) == 0) {
      if (session && session->hs_effective_away_msg[0]) {
        ircd_strncpy(presence_value, session->hs_effective_away_msg, AWAYLEN + 1);

        memset(&presence_entry, 0, sizeof(presence_entry));
        ircd_strncpy(presence_entry.key, METADATA_KEY_AWAY_MESSAGE, METADATA_KEY_LEN);
        presence_entry.value = presence_value;
        presence_entry.visibility = METADATA_VIS_PUBLIC;
        presence_entry.next = NULL;
        return &presence_entry;
      }
      /* No away message - return NULL (key not found) */
      return NULL;
    }

    /* Handle last_present key */
    if (ircd_strcmp(key, METADATA_KEY_LAST_PRESENT) == 0) {
      if (session && session->hs_last_active > 0) {
        ircd_snprintf(0, presence_value, sizeof(presence_value), "%lu",
                      (unsigned long)session->hs_last_active);
        memset(&presence_entry, 0, sizeof(presence_entry));
        ircd_strncpy(presence_entry.key, METADATA_KEY_LAST_PRESENT, METADATA_KEY_LEN);
        presence_entry.value = presence_value;
        presence_entry.visibility = METADATA_VIS_PUBLIC;
        presence_entry.next = NULL;
        return &presence_entry;
      }
    }
  }

  /* Check in-memory cache first */
  for (entry = cli_metadata(cptr); entry; entry = entry->next) {
    if (ircd_strcmp(entry->key, key) == 0)
      return entry;
  }

  /* Fall through to persistent store for logged-in users.
   * After a restart the client struct is fresh — load the value
   * from mdbx on first access.  Create the in-memory entry directly via
   * metadata_memory_put (don't call metadata_set_client which would
   * re-persist to mdbx and re-mint a doc op).
   * NOTE: this lazy fill is now a BACKSTOP, not the primary restore path.
   * P1 A3 (2026-07-24) made metadata_load_account fire at every account-
   * attach site: the register_user chokepoint (s_user.c — before the
   * MyConnect/remote split, covering pre-reg SASL, IAuth D-with-account,
   * WEBIRC, pre-reg REGISTER, and remote N-burst intros) plus residues at
   * the SVSMODE/server MODE +r stamp (set_user_mode, s_user.c), post-reg
   * REGISTER (m_register.c), mesh materialization (crdt_shadow.c), and
   * bouncer ghost restore (bouncer_session.c) — on top of the original
   * four call sites (m_account.c's AC R/M/legacy-AC and LOC-reply
   * branches, sasl_auth.c's post-reg reauth). This path now only
   * backstops an attach flow that predates that sweep or one we missed.
   * It is not a resurrection vector: METADATA CLEAR now broadcasts a
   * per-key unset that removes the store row on every node (see
   * metadata_cmd_clear), so a cleared key has nothing left to promote.
   * (clocktest M8 finding, 2026-07-24.) */
  if (cli_user(cptr) && cli_user(cptr)->account[0] && key[0] != '$'
      && metadata_lmdb_is_available()) {
    char value[METADATA_VALUE_LEN];
    int vis = METADATA_VIS_PUBLIC;
    if (metadata_account_get_vis(cli_user(cptr)->account, key, value,
                                 sizeof(value), &vis) == 0) {
      entry = metadata_memory_put(cptr, key, value, vis);
      if (entry)
        return entry;
    }
  }

  return NULL;
}

/** Table mapping metadata keys to user mode flags for bidirectional sync.
 * When metadata is set/cleared, the corresponding mode flag is updated.
 * For normal keys: value present & non-"0" = set flag; absent = clear.
 * For inverted keys: value "0"/empty/NULL = set flag; anything else = clear.
 */
static const struct {
  const char *key;
  enum Flag flag;
  int invert;  /**< 1 = value "0"/empty means set flag (for chathistory.pm) */
} metadata_mode_sync[] = {
  { "umode.invisible",       FLAG_INVISIBLE,       0 },
  { "umode.nochan",          FLAG_NOCHAN,           0 },
  { "umode.commonchansonly", FLAG_COMMONCHANSONLY,  0 },
  { "umode.accountonly",     FLAG_ACCOUNTONLY,       0 },
  { "umode.privdeaf",        FLAG_PRIVDEAF,          0 },
  { "chathistory.nostorage", FLAG_NOSTORAGE,        0 },
  { "chathistory.pm",        FLAG_PM_OPTOUT,        1 },
  { "draft/persistence/hold", FLAG_BNC_HOLDPREF,   0 },
  { NULL, 0, 0 }
};

/** The metadata_mode_sync[] row for @a key, or -1 when the key is not
 * mode-synced. */
static int metadata_mode_sync_index(const char *key)
{
  int i;

  for (i = 0; metadata_mode_sync[i].key; i++)
    if (ircd_strcmp(key, metadata_mode_sync[i].key) == 0)
      return i;
  return -1;
}

/** The IRCv3 metadata key registry (https://ircv3.net/registry, as of
 * 2026-11-24): its user keys and its channel keys.  Keys outside
 * every key cap (owner, 2026-11-24).  A key registered later counts
 * toward the cap until it is added here. */
static const char *const metadata_registry_user_keys[] = {
  "avatar", "bot", "color", "display-name", "homepage", "pronouns", "status",
  NULL
};
static const char *const metadata_registry_channel_keys[] = {
  "avatar", "display-name",
  NULL
};

/** Whether @a key is in the registry list @a list. */
static int metadata_key_in(const char *const *list, const char *key)
{
  for (; *list; list++)
    if (ircd_strcmp(key, *list) == 0)
      return 1;
  return 0;
}

/** See include/metadata.h. */
int metadata_key_counts(const char *key, int is_channel)
{
  if (!key || metadata_key_is_server_managed(key))
    return 0;
  if (is_channel)
    return !metadata_key_in(metadata_registry_channel_keys, key);
  if (metadata_mode_sync_index(key) >= 0)
    return 0;
  return !metadata_key_in(metadata_registry_user_keys, key);
}

/** See include/metadata.h. */
int metadata_key_cap(enum md_holder who)
{
  int base = feature_int(FEAT_METADATA_MAX_KEYS);

  switch (who) {
  case MD_HOLDER_CHANNEL:
    return md_limit_resolve(feature_int(FEAT_METADATA_MAX_KEYS_CHANNEL), base);
  case MD_HOLDER_UNAUTH:
    return md_limit_resolve(feature_int(FEAT_METADATA_MAX_KEYS_UNAUTH), base);
  default:
    return md_limit_resolve(-1, base);
  }
}

/** See include/metadata.h. */
int metadata_sub_cap(int logged_in)
{
  int base = feature_int(FEAT_METADATA_MAX_SUBS);

  if (logged_in)
    return md_limit_resolve(-1, base);
  return md_limit_resolve(feature_int(FEAT_METADATA_MAX_SUBS_UNAUTH), base);
}

/** See include/metadata.h. */
enum md_holder metadata_holder_of(const struct Client *cptr)
{
  const char *account = cli_account(cptr);

  if (IsAccount(cptr) && account && *account)
    return MD_HOLDER_ACCOUNT;
  /* A connection of ours still registering has an account once SASL has
   * succeeded: registration applies that login (auth_complete_sasl()),
   * and only a completed one, not a name set while the exchange runs. */
  if (MyConnect(cptr) && !IsRegistered(cptr) && IsSASLComplete(cptr)
      && cli_saslaccount(cptr)[0])
    return MD_HOLDER_ACCOUNT;
  return MD_HOLDER_UNAUTH;
}

/** See include/metadata.h. */
int metadata_key_ceiling(enum md_holder who)
{
  int max_keys = metadata_key_cap(who);

  if (max_keys < 20)
    max_keys = 20;
  return max_keys * 4;
}

/** See include/metadata.h. */
int metadata_max_keys_total(void)
{
  int total = metadata_key_cap(MD_HOLDER_ACCOUNT);
  int i;

  for (i = 0; metadata_registry_user_keys[i]; i++)
    total++;
  /* draft/persistence/hold is mode-synced but the server's: a client
   * cannot set it (metadata_key_is_server_managed). */
  for (i = 0; metadata_mode_sync[i].key; i++)
    if (!metadata_key_is_server_managed(metadata_mode_sync[i].key))
      total++;
  return total;
}

int metadata_key_mode_synced(const char *key)
{
  return key && metadata_mode_sync_index(key) >= 0;
}

/** Whether mode-sync row @a i's flag is on for @a value. */
static int metadata_mode_sync_want(int i, const char *value)
{
  if (metadata_mode_sync[i].invert)
    /* Inverted: value "0" or empty = set flag; NULL or truthy = clear flag.
     * For chathistory.pm: "0" = opted out (flag set), deleted = not opted
     * out (flag clear). */
    return value && (value[0] == '\0' || value[0] == '0');
  /* Normal: value present & truthy = set flag; NULL/empty/"0" = clear flag */
  return value && value[0] != '\0' && value[0] != '0';
}

/** The in-memory list half of metadata_apply_client_memory: @a cptr's
 * MetadataEntry for @a key set, updated or deleted; no flag. */
static void metadata_apply_entry_list(struct Client *cptr, const char *key,
                                      const char *value, int visibility)
{
  struct MetadataEntry *entry, *prev = NULL;

  /* Find existing entry in memory */
  for (entry = cli_metadata(cptr); entry; prev = entry, entry = entry->next) {
    if (ircd_strcmp(entry->key, key) == 0)
      break;
  }

  if (value) {
    /* Set or update */
    if (entry) {
      /* Update existing */
      char *newval = (char *)MyMalloc(strlen(value) + 1);
      if (!newval)
        return;
      strcpy(newval, value);
      if (entry->value)
        MyFree(entry->value);
      entry->value = newval;
      entry->visibility = visibility;
    } else {
      /* Create new */
      entry = create_entry(key, value);
      if (!entry)
        return;
      entry->visibility = visibility;
      entry->next = cli_metadata(cptr);
      cli_metadata(cptr) = entry;
    }
  } else {
    /* Delete */
    if (entry) {
      if (prev)
        prev->next = entry->next;
      else
        cli_metadata(cptr) = entry->next;
      metadata_free_entry(entry);
    }
  }

}

/** The memory+flags half of metadata_set_client: updates @a cptr's
 * in-memory MetadataEntry list and sets its mode-sync flag
 * (metadata_mode_sync[]) silently -- no echo, no M line, no count -- for
 * one key change.  No store write.  For paths that echo and count
 * themselves (set_user_mode's own letters, metadata_client_memory_set) or
 * write a client that has no account (metadata_set_client).  An account
 * row's mode-synced key is applied by metadata_account_apply_memory
 * instead, through umode_sync_apply.
 * @param[in] cptr Client whose in-memory cache (and mode flags) change.
 * @param[in] key Key name.
 * @param[in] value Value to set, or NULL to delete.
 * @param[in] visibility Visibility level for a set; ignored for a delete.
 */
static void metadata_apply_client_memory(struct Client *cptr, const char *key,
                                         const char *value, int visibility)
{
  int i;

  metadata_apply_entry_list(cptr, key, value, visibility);

  /* Sync metadata keys with user mode flags */
  if (IsUser(cptr) && (i = metadata_mode_sync_index(key)) >= 0) {
    if (metadata_mode_sync_want(i, value))
      SetFlag(cptr, metadata_mode_sync[i].flag);
    else
      ClrFlag(cptr, metadata_mode_sync[i].flag);
  }
}

void metadata_client_memory_set(struct Client *cptr, const char *key,
                                const char *value, int visibility)
{
  if (!cptr || !key)
    return;
  metadata_apply_client_memory(cptr, key, value, visibility);
}

void metadata_mode_sync_restore(struct Client *cptr, int live)
{
  const char *account;
  int i;

  /* Our own connection with an account; never a device (alias): a device
   * follows its primary through the session mode mirror. */
  if (!cptr || !MyConnect(cptr) || !IsUser(cptr) || !cli_user(cptr)
      || IsBouncerAlias(cptr) || !cli_user(cptr)->account[0]
      || !metadata_lmdb_is_available())
    return;
  account = cli_user(cptr)->account;

  for (i = 0; metadata_mode_sync[i].key; i++) {
    struct md_version v;
    char valbuf[METADATA_VALUE_LEN];
    const char *value;
    int want;

    /* No row: the account never set this mode, and the connection keeps
     * what it has (its class default).  A tombstone is a row: the mode
     * was turned off (a -i, a METADATA SET with no value, a CLEAR). */
    if (metadata_account_get_version(account, metadata_mode_sync[i].key, &v,
                                     valbuf, sizeof(valbuf)) != 0)
      continue;
    value = v.tombstone ? NULL : v.value;
    want = metadata_mode_sync_want(i, value);

    if (live) {
      /* A login after registration: the connection is on the network,
       * so it is changed the way a self MODE looks (echo, counts, M line,
       * session mirror; the +p rule), and only where it differs. */
      umode_sync_apply(cptr, metadata_mode_sync[i].flag, want);
      continue;
    }

    /* Registration, before the N: set silently -- the N carries the
     * flags, send_umode_signon tells the client, and register_user's
     * userstats_count_sync counts them.  The list entry follows the row
     * (the class default modes noted their own values over the loaded
     * list). */
    metadata_apply_entry_list(cptr, metadata_mode_sync[i].key, value, v.vis);
    /* set_user_mode's +p rule: without PRIV_HIDE_CHANNELS, and unless
     * DERESTRICT_HIDECHANS opens it to everyone, +p is not this
     * connection's to take (fix round 3, N2). */
    if (want && metadata_mode_sync[i].flag == FLAG_NOCHAN
        && !feature_bool(FEAT_DERESTRICT_HIDECHANS)
        && !HasPriv(cptr, PRIV_HIDE_CHANNELS))
      continue;
    if (want)
      SetFlag(cptr, metadata_mode_sync[i].flag);
    else
      ClrFlag(cptr, metadata_mode_sync[i].flag);
  }
}

void metadata_mode_sync_rederive(struct Client *cptr)
{
  const char *account;
  int i;

  /* Our own registered connection with an account; never a device. */
  if (!cptr || !MyConnect(cptr) || !IsUser(cptr) || !cli_user(cptr)
      || IsBouncerAlias(cptr) || !cli_user(cptr)->account[0])
    return;
  account = cli_user(cptr)->account;

  for (i = 0; metadata_mode_sync[i].key; i++) {
    struct md_version v;
    char valbuf[METADATA_VALUE_LEN];
    int want;

    /* The account's row decides, as at a login; a key it has no row for
     * is what a connection that registered without an account has: its
     * class default -- never a flag the previous account's rows left
     * (its +b above all: a later -b would write hold=0 into this
     * account's row). */
    if (metadata_lmdb_is_available()
        && metadata_account_get_version(account, metadata_mode_sync[i].key,
                                        &v, valbuf, sizeof(valbuf)) == 0)
      want = metadata_mode_sync_want(i, v.tombstone ? NULL : v.value);
    else
      want = umode_class_default(cptr, metadata_mode_sync[i].flag) ? 1 : 0;
    /* As a self MODE looks, only where it differs (umode_sync_apply():
     * echo, counts, M line, the +p rule).  No row is written, and no
     * hold-on planner runs: the account change joins and creates no
     * session (owner's ruling). */
    umode_sync_apply(cptr, metadata_mode_sync[i].flag, want);
  }
}

/** Set metadata for a client.
 * For logged-in users, also persists to LMDB.
 * @param[in] cptr Client to set metadata on.
 * @param[in] key Key name.
 * @param[in] value Value to set (NULL to delete).
 * @param[in] visibility Visibility level (METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE).
 * @return 0 on success, -1 on error.
 */
int metadata_set_client(struct Client *cptr, const char *key, const char *value, int visibility)
{
  const char *account = NULL;

  if (!cptr || !key)
    return -1;

  /* Check if user is logged in */
  if (cli_user(cptr) && cli_user(cptr)->account[0])
    account = cli_user(cptr)->account;

  /* Store first, and memory untouched when the store does not take it
   * (M5 fix round 2: no stamp past the stored row): the client would
   * show a value the store, and so the next pull, does not hold. */
  if (account && metadata_lmdb_is_available()) {
    /* Persist for logged-in users -- a value permanently (no TTL): values
     * set via metadata_set_client are user preferences, not cache
     * entries, and should not expire after METADATA_CACHE_TTL. */
    if ((value ? metadata_account_set_permanent(account, key, value, visibility)
               : metadata_account_set(account, key, NULL, visibility)) < 0)
      return -1;
  }

  metadata_apply_client_memory(cptr, key, value, visibility);
  return 0;
}

/** W4: apply an account-store change to every IsUser client logged into
 * @a account, local or remote -- the in-memory + mode-flags half (see
 * metadata_apply_client_memory) for each.  No store write: callers that
 * need the store write call metadata_account_put_versioned /
 * metadata_account_merge separately.
 *
 * A mode-synced key (metadata_mode_sync[]) is the exception (fix round 2,
 * account-wide and echoed): only this server's own connections of the
 * account are touched; each one whose mode differs is changed the way a
 * self MODE looks (umode_sync_apply: flag, counts, echo, M line, session
 * mirror); a device (alias) takes the list entry only and follows its
 * primary through the session mirror; a remote copy is left to its
 * server's M line.
 *
 * Notification: PRIVATE delivers to every session of the account
 * regardless of which nick resolves it (metadata_notify_subscribers'
 * own account-wide PRIVATE scoping), so one call -- using any one
 * non-alias nick found during the walk -- reaches every recipient.
 * PUBLIC scoping is per-nick (who shares a channel with THAT nick), so
 * every distinct non-alias nick gets its own notify call.  A bouncer
 * alias is skipped for notify purposes either way: it shares its
 * primary's nick (and the primary nick already covers it), and an
 * alias nick is not in the nick hash (metadata_notify_subscribers'
 * FindUser(target) would come up empty for it).
 */
void metadata_account_apply_memory(const char *account, const char *key,
                                   const char *value, int vis)
{
  metadata_account_apply_memory_ex(account, key, value, vis, NULL, NULL, 1);
}

void metadata_account_apply_memory_ex(const char *account, const char *key,
                                      const char *value, int vis,
                                      struct Client *quiet,
                                      struct Client *butone, int tell)
{
  struct Client *cptr, *next;
  int private_notified = 0;
  const char *notified_nicks[64];
  int notified_count = 0;
  int ms;
  /* The visibility of the entry a private value replaces, as the
   * account's clients hold it (read before each is changed): made private
   * from public, it is unset for those who may no longer view it
   * (metadata_notify_subscribers_change()).  Not for a mode-synced key
   * changed by MODE: set_user_mode() has already rewritten the setter's
   * own entry (umode_md_note()) when this runs, so the old visibility is
   * read as the new one (or from another session of the account) and the
   * unset is not reliably sent; left as it is. */
  int old_vis = -1;
  int want_old = value && vis == METADATA_VIS_PRIVATE && tell;

  if (!account || !key)
    return;
  if (strlen(key) >= METADATA_KEY_LEN)
    return;   /* can't fit the in-memory key buffer */

  ms = metadata_mode_sync_index(key);

  for (cptr = GlobalClientList; cptr; cptr = next) {
    next = cli_next(cptr);
    if (!IsUser(cptr) || !cli_user(cptr) || !cli_user(cptr)->account[0])
      continue;
    if (ircd_strcmp(cli_user(cptr)->account, account) != 0)
      continue;

    if (want_old && old_vis < 0) {
      struct MetadataEntry *was = metadata_get_client(cptr, key);

      if (was)
        old_vis = was->visibility;
    }

    if (cptr == quiet) {
      /* A client of ours whose N has not gone out yet (its before-connect
       * write merged at registration): its list entry only, and nothing
       * said to or about it -- it shares no channel yet and its burst
       * carries the key.  A mode-synced key's flag is the caller's
       * (metadata_mode_sync_restore(), before the N). */
      metadata_apply_entry_list(cptr, key, value, vis);
      continue;
    }

    if (ms >= 0) {
      /* A mode-synced key (W4 Task 8 fix round 2, user decision
       * 2026-11-01: account-wide and echoed).  Our own connections only:
       * a remote copy changes by its server's M line, never by the row.
       * A device (alias) takes the list entry; its mode follows its
       * primary through the session mode mirror -- the primary's here
       * (umode_sync_apply's mirror call) or another server's (that
       * server's M line, set_user_mode's mirror call), each telling the
       * device once.  Any other connection of ours whose mode differs is
       * changed the way a self MODE looks (umode_sync_apply).  Connections
       * of the account on a legacy server are out of reach: nobody here
       * can tell them. */
      if (MyConnect(cptr)) {
        int want = metadata_mode_sync_want(ms, value);

        metadata_apply_entry_list(cptr, key, value, vis);
        if (!IsBouncerAlias(cptr))
          /* butone: a connection whose registration burst carries the
           * change (a revive, a device attach) hears its mode from its
           * sign-on mode line, not from here. */
          umode_sync_apply_butone(cptr, metadata_mode_sync[ms].flag, want,
                                  butone);
        else if (!bounce_umode_flag_synced(metadata_mode_sync[ms].flag)) {
          /* A flag the session mirror does not carry (+y
           * FLAG_PM_OPTOUT, +b FLAG_BNC_HOLDPREF -- umode_sync_flags[]):
           * the device would keep a stale one (BOUNCER INFO/SETTINGS
           * read it; a promoted device holds on it).  Set it here,
           * silently: a device is told its modes by its primary's
           * announce, never by the row (fix round 3, M-a). */
          if (want)
            SetFlag(cptr, metadata_mode_sync[ms].flag);
          else
            ClrFlag(cptr, metadata_mode_sync[ms].flag);
        }
      }
      /* A remote copy: no list or flag change here (its server's M line
       * makes it), but this server's subscribers are still told below --
       * through it, a PRIVATE key reaches every local session of the
       * account, a device of a remote primary included (fix round 3, N1;
       * the M line's own path, metadata_client_memory_set, tells nobody). */
    } else
      metadata_apply_client_memory(cptr, key, value, vis);

    if (IsBouncerAlias(cptr) || !tell)
      continue;

    if (vis == METADATA_VIS_PRIVATE) {
      if (!private_notified) {
        metadata_notify_subscribers_change(cli_name(cptr), key, value, vis,
                                           old_vis, butone);
        private_notified = 1;
      }
    } else {
      int i, already = 0;
      for (i = 0; i < notified_count; i++) {
        if (ircd_strcmp(notified_nicks[i], cli_name(cptr)) == 0) {
          already = 1;
          break;
        }
      }
      if (!already) {
        metadata_notify_subscribers_butone(cli_name(cptr), key, value, vis,
                                           butone);
        if (notified_count < (int)(sizeof(notified_nicks) / sizeof(notified_nicks[0])))
          notified_nicks[notified_count++] = cli_name(cptr);
      }
    }
  }
}

/** List all metadata for a client.
 * @param[in] cptr Client to list metadata for.
 * @return Head of metadata list (read-only).
 */
struct MetadataEntry *metadata_list_client(struct Client *cptr)
{
  if (!cptr)
    return NULL;
  return cli_metadata(cptr);
}

/** A user key that counts toward the cap (md_prereg_fits()'s test). */
static int prereg_key_counts(const char *key)
{
  return metadata_key_counts(key, 0);
}

/** See include/metadata.h. */
int metadata_prereg_record(struct Client *cptr, const char *key,
                           const char *value, int visibility,
                           const struct md_stamp *st)
{
  struct MetadataPrereg *w, *prev = NULL, *found = NULL, *found_prev = NULL;
  char *copy = NULL;

  if (!cptr || !key || !st)
    return -1;

  /* The bound on what a registering client can make us keep, of its own
   * (not the in-memory key count's): the cap of what the connection is
   * now (an account's once SASL has succeeded, metadata_holder_of()) in
   * sets and as many deletes -- it holds no more user keys than that. */
  if (!md_prereg_fits(cli_metadata_prereg(cptr), key, value == NULL,
                      metadata_key_cap(metadata_holder_of(cptr)),
                      prereg_key_counts))
    return -2;

  for (w = cli_metadata_prereg(cptr); w; prev = w, w = w->next) {
    if (ircd_strcmp(w->key, key) == 0) {
      found = w;
      found_prev = prev;
      break;
    }
  }

  if (value) {
    copy = (char *)MyMalloc(strlen(value) + 1);
    if (!copy)
      return -1;
    strcpy(copy, value);
  }
  if (found) {
    /* The last write per key, in the order of the last writes. */
    if (found_prev)
      found_prev->next = found->next;
    else
      cli_metadata_prereg(cptr) = found->next;
    MyFree(found->value);
  } else {
    found = (struct MetadataPrereg *)MyMalloc(sizeof(struct MetadataPrereg));
    if (!found) {
      MyFree(copy);
      return -1;
    }
    memset(found, 0, sizeof(*found));
    ircd_strncpy(found->key, key, sizeof(found->key));
  }
  found->value = copy;
  found->visibility = visibility;
  found->st = *st;
  found->next = NULL;

  if (!cli_metadata_prereg(cptr))
    cli_metadata_prereg(cptr) = found;
  else {
    for (w = cli_metadata_prereg(cptr); w->next; w = w->next)
      ;
    w->next = found;
  }
  return 0;
}

/** Free one before-connect note. */
static void prereg_note_free(struct MetadataPrereg *w)
{
  MyFree(w->value);
  MyFree(w);
}

/** Free a before-connect write list. */
static void prereg_list_free(struct MetadataPrereg *w)
{
  struct MetadataPrereg *next;

  for (; w; w = next) {
    next = w->next;
    prereg_note_free(w);
  }
}

/** See include/metadata.h. */
int metadata_prereg_record_clear(struct Client *cptr, const struct md_stamp *st)
{
  struct MetadataPrereg *marker;

  if (!cptr || !st)
    return -1;
  marker = (struct MetadataPrereg *)MyMalloc(sizeof(struct MetadataPrereg));
  if (!marker)
    return -1;
  memset(marker, 0, sizeof(*marker));
  marker->st = *st;
  /* Its floor, read now: the wall clock when the CLEAR was accepted
   * (metadata_floor_now()), raised when registration ends. */
  marker->floor = metadata_floor_now();
  md_prereg_note_clear(&cli_metadata_prereg(cptr), marker, prereg_note_free);
  return 0;
}

/** A key metadata_account_clear_keys() collected. */
struct clear_key {
  struct clear_key *next;
  int vis;
  char key[1];   /* allocated to fit */
};

/** See include/metadata.h. */
int metadata_key_clearable(const char *key)
{
  return key && !metadata_key_is_server_managed(key) && md_key_replicable(key);
}

/* The account's CLEAR floor (MD_KEY_CLEAR_FLOOR): an internal key, on the
 * wire only through mdsync_floor_send() (md_key_replicable() refuses '$'),
 * never listed or lazily loaded (its row is a clock-CF tombstone, no
 * value row), purged with the tombstones
 * (metadata_account_purge_old_tombstones()). */

/** See include/metadata.h. */
int metadata_account_floor_get(const char *account, struct md_stamp *out)
{
  struct md_version v;
  char valbuf[8];

  if (!account || !out || !metadata_lmdb_is_available())
    return 0;
  if (metadata_account_get_version(account, MD_KEY_CLEAR_FLOOR, &v, valbuf,
                                   sizeof(valbuf)) != 0 || !v.tombstone)
    return 0;
  *out = v.st;
  return 1;
}

/** See include/metadata.h. */
int metadata_account_floor_raise(const char *account, const struct md_stamp *tc)
{
  struct md_stamp floor;
  int have;

  if (!account || !tc || !metadata_lmdb_is_available())
    return 0;
  have = metadata_account_floor_get(account, &floor);
  if (!md_floor_raises(have ? &floor : NULL, tc))
    return 0;
  if (metadata_account_put_versioned(account, MD_KEY_CLEAR_FLOOR, NULL,
                                     METADATA_VIS_PUBLIC, tc) < 0) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: could not record the CLEAR floor of %s", account);
    return -1;
  }
  return 1;
}

/** The floor's life: the tombstones' (tombstone_lifetime(); 0: forever,
 * as the purge reads it). */
static uint64_t floor_ttl(void)
{
  time_t ttl = tombstone_lifetime();

  return ttl > 0 ? (uint64_t)ttl : 0;
}

/** See include/metadata.h. */
int metadata_floor_alive(const struct md_stamp *st)
{
  return md_floor_in_force(st, (uint64_t)CurrentTime, floor_ttl());
}

/** See include/metadata.h. */
int metadata_account_floor_in_force(const char *account)
{
  struct md_stamp floor;

  return metadata_account_floor_get(account, &floor)
         && md_floor_in_force(&floor, (uint64_t)CurrentTime, floor_ttl());
}

/** See include/metadata.h. */
int metadata_floor_converts(const char *account, const char *key,
                            const struct md_version *in, struct md_stamp *floor)
{
  if (!in || in->tombstone || !metadata_key_clearable(key)
      || !metadata_account_floor_get(account, floor))
    return 0;
  return md_floor_converts(floor, in, 1, (uint64_t)CurrentTime, floor_ttl());
}

/** metadata_account_foreach_version() callback: a live user key. */
static int clear_key_cb(const char *key, const struct md_version *v, void *arg)
{
  struct clear_key **head = arg, *k;

  if (v->tombstone || !metadata_key_clearable(key))
    return 0;
  k = (struct clear_key *)MyMalloc(sizeof(*k) + strlen(key));
  if (!k)
    return 0;
  strcpy(k->key, key);
  k->vis = v->vis;
  k->next = *head;
  *head = k;
  return 0;
}

/** See include/metadata.h. */
void metadata_account_clear_keys(const char *account,
                                 void (*each)(void *arg, const char *key, int vis),
                                 void *arg)
{
  struct clear_key *keys = NULL, *k, *next;

  if (!account || !each || !metadata_lmdb_is_available())
    return;
  /* Collected first: the walk's iterator must not see each's writes. */
  metadata_account_foreach_version(account, clear_key_cb, &keys);
  for (k = keys; k; k = k->next)
    each(arg, k->key, k->vis);
  for (k = keys; k; k = next) {
    next = k->next;
    MyFree(k);
  }
}

/** See include/metadata.h. */
void metadata_prereg_free(struct Client *cptr)
{
  if (!cptr)
    return;
  prereg_list_free(cli_metadata_prereg(cptr));
  cli_metadata_prereg(cptr) = NULL;
}

/** See include/metadata.h. */
void metadata_prereg_move(struct Client *to, struct Client *from)
{
  if (!to || !from || to == from)
    return;
  metadata_prereg_free(to);
  cli_metadata_prereg(to) = cli_metadata_prereg(from);
  cli_metadata_prereg(from) = NULL;
}

/** See include/metadata.h. */
void metadata_sub_move(struct Client *to, struct Client *from)
{
  if (!to || !from || to == from)
    return;
  metadata_sub_free(to);
  cli_metadatasub(to) = cli_metadatasub(from);
  cli_metadatasub(from) = NULL;
}

/** metadata_prereg_merge()'s context for md_prereg_merge()'s calls. */
struct prereg_merge_ctx {
  struct Client *cptr;        /**< The client registering */
  const char *account;        /**< Its account */
  int on_network;             /**< Known to the network already */
  int revive;                 /**< A held session's client, revived */
  int memory_rows;            /**< Read a key with no store row from memory
                               *   (a revive CLEAR's walk of the ghost's
                               *   memory only) */
  struct md_stamp clear_floor; /**< The noted CLEAR's floor (the wall
                               *   clock when it was accepted) */
  int mode_keys;              /**< A mode-synced key was applied */
};

/** @a cptr's own in-memory entry for @a key, no store lookup (unlike
 * metadata_get_client()'s lazy fill). */
static struct MetadataEntry *memory_entry(struct Client *cptr, const char *key)
{
  struct MetadataEntry *e;

  for (e = cli_metadata(cptr); e; e = e->next)
    if (ircd_strcmp(e->key, key) == 0)
      return e;
  return NULL;
}

/** A key the merging client holds in memory with no row in the store (a
 * revived session's ghost can: a value it was given that never became the
 * account's row) reads as a live row never stamped (0.0.0): it is what
 * the client and those who see it hold, so a delete of it -- a CLEAR's --
 * removes it and is told, and any write beats it. */
static int memory_row(struct Client *cptr, const char *key,
                      struct md_version *out, char *valbuf, size_t vlen)
{
  struct MetadataEntry *e = memory_entry(cptr, key);

  if (!e || !e->value)
    return 1;
  memset(out, 0, sizeof(*out));
  ircd_strncpy(valbuf, e->value, vlen);
  out->vis = e->visibility;
  out->value = valbuf;
  out->vlen = strlen(valbuf);
  return 0;
}

static int prereg_row(void *arg, const char *key, struct md_version *out,
                      char *valbuf, size_t vlen)
{
  struct prereg_merge_ctx *c = arg;
  int rc = metadata_account_get_version(c->account, key, out, valbuf, vlen);

  /* Memory stands in for the store only inside a revive CLEAR's walk of
   * the ghost's memory (review a1): elsewhere a key with no store row can
   * be in memory without being the account's -- register_user()'s class
   * default modes are noted in memory (umode_md_note()) and written
   * nowhere -- and a note must decide against the store, as a SET after
   * login does (metadata_account_write()). */
  return (rc == 1 && c->memory_rows)
         ? memory_row(c->cptr, key, out, valbuf, vlen) : rc;
}

static int prereg_store(void *arg, const char *key, const struct md_version *w)
{
  struct prereg_merge_ctx *c = arg;
  int rc = metadata_account_merge(c->account, key, w);

  /* Taken saying the same (2: a STAMP's re-stamped row) is taken. */
  return rc == 2 ? 1 : rc;
}

static void prereg_apply(void *arg, const char *key, const struct md_version *w)
{
  struct prereg_merge_ctx *c = arg;

  /* On the path that introduces the client by N after the burst nobody
   * knows it yet: its own entry silently (quiet).  It is told nothing
   * either way (butone): its burst carries the key, its sign-on mode line
   * a mode. */
  metadata_account_apply_memory_ex(c->account, key,
                                   w->tombstone ? NULL : w->value, w->vis,
                                   c->on_network ? NULL : c->cptr, c->cptr, 1);
  if (metadata_mode_sync_index(key) >= 0)
    c->mode_keys = 1;
}

static void prereg_send(void *arg, const char *key, const struct md_version *w)
{
  struct prereg_merge_ctx *c = arg;

  /* From this server: on the N path the client has no numeric on the
   * network yet; a receiver merges an account row whoever sends it. */
  metadata_emit_versioned(&me, NULL, NULL, c->account, key, w);
}

static void prereg_refuse(void *arg, const char *key, enum md_prereg_verdict why)
{
  struct prereg_merge_ctx *c = arg;
  char text[METADATA_KEY_LEN + 64];

  switch (why) {
  case MD_PREREG_LIMIT_KEYS:
    /* The reply a SET over the cap gets. */
    send_fail(c->cptr, "METADATA", "LIMIT_REACHED", key,
              "Maximum number of metadata keys reached");
    break;
  case MD_PREREG_LIMIT_VALUE:
    /* VALUE_INVALID carries no key: the text names it. */
    ircd_snprintf(0, text, sizeof(text), "value of %s is too long", key);
    send_fail(c->cptr, "METADATA", "VALUE_INVALID", NULL, text);
    break;
  default:
    send_fail(c->cptr, "METADATA", "INTERNAL_ERROR", key, "Failed to set metadata");
    break;
  }
}

/** Call @a each for every key a CLEAR deletes that @a cptr holds in
 * memory with no row in @a account's store (@a account NULL: no store,
 * every key in memory), the keys copied out first: @a each edits the
 * list. */
static void prereg_clear_memory(struct Client *cptr, const char *account,
                                void (*each)(void *each_arg, const char *key,
                                             int vis),
                                void *each_arg)
{
  struct clear_key *keys = NULL, *k, *next;
  struct MetadataEntry *e;

  for (e = cli_metadata(cptr); e; e = e->next) {
    struct md_version v;
    char valbuf[METADATA_VALUE_LEN];

    if (!e->value || !metadata_key_clearable(e->key))
      continue;
    if (account && metadata_account_get_version(account, e->key, &v, valbuf,
                                                sizeof(valbuf)) != 1)
      continue;   /* a row: the store's walk had it, or it is newer */
    k = (struct clear_key *)MyMalloc(sizeof(*k) + strlen(e->key));
    if (!k)
      continue;
    strcpy(k->key, e->key);
    k->vis = e->visibility;
    k->next = keys;
    keys = k;
  }
  for (k = keys; k; k = k->next)
    each(each_arg, k->key, k->vis);
  for (k = keys; k; k = next) {
    next = k->next;
    MyFree(k);
  }
}

static void prereg_clear_keys(void *arg, const struct md_stamp *st,
                              void (*each)(void *each_arg, const char *key,
                                           int vis),
                              void *each_arg)
{
  struct prereg_merge_ctx *c = arg;

  /* The floor first: a row older than the CLEAR that a peer answers the
   * login's pull with (or bursts later) is taken as a tombstone at it;
   * and the peers raise theirs (M4), sent after the deletes, so a peer's
   * sweep finds only what they did not reach.  The floor the note kept,
   * from the wall clock when the CLEAR was accepted; @a st, the HLC's, is
   * for the deletes.  Sent when the store refused it too (a stamp is all
   * a floor is), not when a floor as high was already in force. */
  int floor_up = metadata_account_floor_raise(c->account, &c->clear_floor) != 0;

  (void)st;
  metadata_account_clear_keys(c->account, each, each_arg);
  /* Then, on a revive only, what the ghost holds in memory with no row in
   * the store: its memory is the session's, as a CLEAR after registration
   * deletes its memory's keys too (prereg_row() reads them as unstamped
   * live rows during this walk).  A fresh registration's or a device's
   * memory is the store's rows plus register_user()'s class default modes,
   * which are not the account's (review a1). */
  if (c->revive) {
    c->memory_rows = 1;
    prereg_clear_memory(c->cptr, c->account, each, each_arg);
    c->memory_rows = 0;
  }
  if (floor_up)
    mdsync_floor_send(NULL, '=', c->account, &c->clear_floor);
}

/** No store (b2): the session's keys are what its OTHER connections hold
 * in memory -- a revived ghost's (its memory is the session's), a device's
 * primary.  Never the registering client's own memory (review a2): with no
 * store metadata_load_account() empties it (M8) and the notes put the
 * client's own before-connect values back, so every note would compare
 * equal to itself.  A fresh registration has no other holder: every key reads
 * as no row. */
static struct Client *nostore_holder(struct prereg_merge_ctx *c)
{
  if (c->revive)
    return c->cptr;
  if (IsBouncerAlias(c->cptr) && cli_alias_primary(c->cptr)
      && cli_alias_primary(c->cptr) != c->cptr)
    return cli_alias_primary(c->cptr);
  return NULL;
}

static int nostore_row(void *arg, const char *key, struct md_version *out,
                       char *valbuf, size_t vlen)
{
  struct prereg_merge_ctx *c = arg;
  struct Client *h = nostore_holder(c);

  return h ? memory_row(h, key, out, valbuf, vlen) : 1;
}

/** md_prereg_ops.store with no store: the write's stamp goes in the
 * stamp table, as a write after registration's does
 * (metadata_memory_stamp_take): 1 taken, 2 superseded by a row taken
 * here already. */
static int nostore_store(void *arg, const char *key, const struct md_version *w)
{
  struct prereg_merge_ctx *c = arg;

  return metadata_memory_stamp_take(c->account, key, w) ? 1 : 2;
}

static void nostore_clear_keys(void *arg, const struct md_stamp *st,
                               void (*each)(void *each_arg, const char *key,
                                            int vis),
                               void *each_arg)
{
  struct prereg_merge_ctx *c = arg;
  struct Client *h = nostore_holder(c);

  /* The other holder's memory only: the registering client's own was
   * emptied at login, and the notes after the CLEAR put back what it set
   * after it. */
  if (h)
    prereg_clear_memory(h, NULL, each, each_arg);
  /* No store: no floor kept here, but the CLEAR's goes to the peers,
   * which keep theirs (M4): the floor the note kept, from the wall clock
   * when the CLEAR was accepted (@a st is the deletes'). */
  (void)st;
  mdsync_floor_send(NULL, '=', c->account, &c->clear_floor);
}

static int prereg_no_row_is_state(void *arg, const char *key)
{
  (void)arg;
  /* A mode-synced key: no row leaves a connection's default mode, a
   * tombstone turns the mode off (metadata_mode_sync_restore()). */
  return metadata_mode_sync_index(key) >= 0;
}

/** Merge a metadata-aware client's before-connect writes into the account
 * it is logged in to as registration ends (owner, 2026-11-13; the rule and
 * the loop are metadata_prereg.h's, md_prereg_merge()): each write, in the
 * order the client sent them, as if it had sent the same METADATA SET
 * right after logging in -- the account's row (stamped with the time the
 * SET was accepted, merged by the cross-server LWW rule), every client of
 * the account here and the subscribers who may see the key, every fork
 * peer (MD =account) -- unless a write made after the SET stands.  What
 * the account here already reads (the same value, a delete of a key it
 * lacks) is still stored and sent under the SET's stamp when that is the
 * newer, telling nobody on this server (a fork peer announces it only
 * where it changes what that peer held): the login's pull of the account's rows from the
 * peers (mdsync_on_attach()) must not bring back an older write this
 * server missed.  A write that no longer fits the account (its key cap, a
 * value limit lowered since) is refused with the standard reply SET would
 * have given, before the registration burst that shows what stands.  A
 * CLEAR noted before registration (metadata_prereg_record_clear()) voids
 * the notes before it and deletes every live user key of the account
 * (metadata_account_clear_keys()) under its own stamp, each told and sent
 * as a CLEAR right after login would, before the notes after it apply.
 * Otherwise keys the client did not write stay as the account has them
 * (register_user()'s metadata_load_account() loaded them).
 *
 * On the path that introduces the client by N after the burst
 * (@a path MD_REG_FRESH) its own entry and mode flag are set silently (the N
 * carries the flag).  Revived and attached clients are known: they change
 * as a SET would change them, except that the registering connection is
 * told nothing beyond its burst and its sign-on mode line.
 */
/** md_prereg_ops.counts: a user's key, by metadata_key_counts(). */
static int prereg_counts(void *ctx, const char *key)
{
  (void)ctx;
  return metadata_key_counts(key, 0);
}

static void metadata_prereg_merge(struct Client *cptr, int path)
{
  static const struct md_prereg_ops store_ops = {
    prereg_row, prereg_store, prereg_apply, prereg_send, prereg_refuse,
    prereg_no_row_is_state, prereg_clear_keys, prereg_counts
  };
  /* No store (b2): rows read from the session's memory, each write's
   * stamp judged and noted in the stamp table (M8), a CLEAR deletes what
   * that memory holds -- as a CLEAR after
   * registration deletes the requester's memory's keys there. */
  static const struct md_prereg_ops nostore_ops = {
    nostore_row, nostore_store, prereg_apply, prereg_send, prereg_refuse,
    prereg_no_row_is_state, nostore_clear_keys, prereg_counts
  };
  struct MetadataPrereg *list = cli_metadata_prereg(cptr), *n;
  struct prereg_merge_ctx c;
  int store = metadata_lmdb_is_available();
  int max_value = feature_int(FEAT_METADATA_MAX_VALUE_BYTES);

  cli_metadata_prereg(cptr) = NULL;
  if (!list)
    return;
  if (!md_prereg_should_merge(IsAccount(cptr) && cli_user(cptr)
                              && cli_user(cptr)->account[0],
                              MetadataAware(cptr))) {
    prereg_list_free(list);
    return;
  }
  c.cptr = cptr;
  c.account = cli_user(cptr)->account;
  c.on_network = (path != MD_REG_FRESH);
  c.revive = (path == MD_REG_REVIVE);
  c.memory_rows = 0;
  c.mode_keys = 0;
  /* The CLEAR that counts is the last one noted (md_prereg_merge()). */
  memset(&c.clear_floor, 0, sizeof(c.clear_floor));
  for (n = list; n; n = n->next)
    if (n->clear)
      c.clear_floor = n->floor;
  if (max_value < 0)
    max_value = 0;

  /* The account's key budget as a SET after login would meet it: the
   * client's list is the account's rows here, the cap the one of what it
   * registered as (logged in: an account's).  With no store the client's
   * own list was emptied at login (metadata_load_account(), M8) and the
   * notes put back what it set, already within the cap when it set it: no
   * cap to apply again. */
  md_prereg_merge(list, metadata_count_client(cptr),
                  store ? metadata_key_cap(metadata_holder_of(cptr)) : INT_MAX,
                  (size_t)max_value, store ? &store_ops : &nostore_ops, &c);
  prereg_list_free(list);

  /* Before the N: a merged mode-synced key sets the flag silently, with
   * the rules registration applies to the account's other modes. */
  if (c.mode_keys && !c.on_network)
    metadata_mode_sync_restore(cptr, 0);
}

/** See include/metadata.h. */
int metadata_registration_check(struct Client *cptr, int path)
{
  if (!cptr || !MyConnect(cptr))
    return 0;
  if (MetadataAware(cptr)) {
    /* Logged in: its before-connect writes go to the account.  Not: they
     * are its own keys, already in its list (announced after its N,
     * metadata_announce_registered()), and the notes go. */
    metadata_prereg_merge(cptr, path);
    return 1;
  }
  /* It never became metadata-aware: what it set before registration goes
   * -- it was kept in this client's memory only (metadata_client_write()),
   * never stored, announced or sent to a peer.  A client with an account
   * holds the account's rows instead (register_user()'s
   * metadata_load_account() replaced whatever it set before registration),
   * and those stay. */
  metadata_prereg_free(cptr);
  if (!cli_user(cptr) || !cli_user(cptr)->account[0]) {
    free_entry_list(cli_metadata(cptr));
    cli_metadata(cptr) = NULL;
  }
  /* ... and so do its subscriptions. */
  metadata_sub_free(cptr);
  return 0;
}

void metadata_burst_self_to_client(struct Client *to, int path)
{
  struct MetadataEntry *md;
  char type[NICKLEN + 16];

  if (!to || !MyConnect(to))
    return;
  /* The registration check: only a metadata-aware client gets the burst
   * (and keeps what it set before registration, merged into its account
   * when it is logged in). */
  if (!metadata_registration_check(to, path))
    return;

  /* "If none exists, the server MUST send an empty batch instead."  The
   * batch carries the target, so a client can tell "nothing set" from
   * "not sent". */
  md = metadata_list_client(to);

  /* The batch type carries the target ("metadata <nick>"), as the spec
   * asks.  It nests in whatever batch is open on the answer (the labeled
   * registration batch): send.c's nesting model. */
  ircd_snprintf(0, type, sizeof(type), "metadata %s", cli_name(to));
  send_batch_start(to, type);
  while (md) {
    if (cli_batch_id(to)[0])
      sendrawto_one(to, "@batch=%s :%s METADATA %s %s %s :%s",
                    cli_batch_id(to), cli_name(&me),
                    cli_name(to), md->key,
                    get_visibility_str(md), md->value);
    else
      sendrawto_one(to, ":%s METADATA %s %s %s :%s", cli_name(&me),
                    cli_name(to), md->key, get_visibility_str(md), md->value);
    md = md->next;
  }
  send_batch_end(to);
}

/** See include/metadata.h. */
void metadata_clear_client_memory(struct Client *cptr)
{
  if (!cptr)
    return;
  free_entry_list(cli_metadata(cptr));
  cli_metadata(cptr) = NULL;
}

/** Clear all metadata for a client.
 * @param[in] cptr Client to clear.
 */
void metadata_clear_client(struct Client *cptr)
{
  const char *account = NULL;

  if (!cptr)
    return;

  /* Check if user is logged in */
  if (cli_user(cptr) && cli_user(cptr)->account[0])
    account = cli_user(cptr)->account;

  metadata_clear_client_memory(cptr);

  /* Clear from LMDB for logged-in users */
  if (account && metadata_lmdb_is_available()) {
    metadata_account_clear(account);
  }
}

/** Reserved prefixes for server-managed metadata.
 * Keys under these prefixes (currently just draft/persistence/...) are
 * written exclusively by server-side logic and are exempt from the
 * user-facing key-count budget.  Direct METADATA SET from a client is
 * refused for keys matching these prefixes.
 */
static const char *const server_managed_prefixes[] = {
  "draft/persistence/",
  NULL
};

int metadata_key_is_server_managed(const char *key)
{
  const char *const *p;
  size_t klen;

  if (!key)
    return 0;
  klen = strlen(key);
  for (p = server_managed_prefixes; *p; ++p) {
    size_t plen = strlen(*p);
    if (klen >= plen && strncasecmp(key, *p, plen) == 0)
      return 1;
  }
  return 0;
}

/** Count a client's metadata entries that count toward the cap
 * (metadata_key_counts(): not server-managed, mode-synced or registry keys).
 * @param[in] cptr Client to count.
 * @return Number of user-managed metadata entries.
 */
int metadata_count_client(struct Client *cptr)
{
  struct MetadataEntry *entry;
  int count = 0;

  if (!cptr)
    return 0;

  for (entry = cli_metadata(cptr); entry; entry = entry->next) {
    if (!metadata_key_counts(entry->key, 0))
      continue;
    count++;
  }

  return count;
}

/** Load metadata from LMDB for a logged-in user.  REPLACES cli_metadata
 * wholesale from the store — a full replace, so redundant/double calls
 * are idempotent (wasted store iteration only, never wrong data).
 * Self-guards on metadata_lmdb_is_available().
 * Called at every point an account attaches to a client (P1 A3,
 * 2026-07-24): the register_user chokepoint (s_user.c — pre-reg SASL,
 * IAuth D-with-account, WEBIRC account, pre-reg REGISTER, and remote
 * N-burst intros), the SVSMODE/server MODE +r stamp in set_user_mode
 * (s_user.c), post-reg REGISTER on an already-registered client
 * (m_register.c), S2S ACCOUNT R/M/legacy-AC and the pre-reg LOC reply
 * (m_account.c), SASL reauth on an already-registered client
 * (sasl_auth.c), mesh materialization of a remote user (crdt_shadow.c),
 * and bouncer ghost restore at startup (bouncer_session.c).
 * @param[in] cptr Client that just logged in.
 * @param[in] account Account name.
 */
void metadata_load_account(struct Client *cptr, const char *account)
{
  metadata_load_account_ex(cptr, account, 1);
}

/** With no store, a remote client's account change: free what it held
 * before it, all but its mode-synced keys' entries.  Those are no
 * account's rows.  Each is what a mode letter of its N or of an M line
 * noted (set_user_mode(), umode_md_note()): it says what the client's
 * mode flag says, the flags stay as they are across the change, and its
 * server sends an M line only for a mode that changes -- nothing would
 * put the entry back before that mode next moved.  has_pm_optout() reads
 * one of them (chathistory.pm, the +y opt-out) to decide whether a
 * message with this user is stored here: freed, the opt-out of a user
 * who logged in after connecting stopped counting on this server. */
static void scrub_but_mode_keys(struct Client *cptr)
{
  struct MetadataEntry **ep = &cli_metadata(cptr), *e;

  while ((e = *ep)) {
    if (metadata_mode_sync_index(e->key) >= 0) {
      ep = &e->next;
      continue;
    }
    *ep = e->next;
    metadata_free_entry(e);
  }
}

void metadata_load_account_ex(struct Client *cptr, const char *account,
                              int scrub)
{
  struct MetadataEntry *list, *entry;

  if (!cptr || !account) {
    log_write(LS_DEBUG, L_DEBUG, 0,
              "metadata_load_account: Invalid parameters (cptr=%p, account=%s)",
              (void *)cptr, account ? account : "(null)");
    return;
  }

  /* With no store, memory is all there is of the account here (M8):
   * emptied for @a scrub -- whatever changes the client's account, a
   * client of ours or a remote one (a login, a switch): the keys it held
   * before are not the new account's, and a private one of the old
   * account's would be shown to the new one's sessions.  Kept only for
   * a remote client's introduction (its memory holds what its N gave it:
   * its umode keys) and a services rename (the same account under a new
   * name).  A remote client keeps its mode-synced keys' entries through
   * any of it (scrub_but_mode_keys()): they follow its mode flags, not
   * its account. */
  if (metadata_lmdb_is_available() || (scrub && MyConnect(cptr))) {
    free_entry_list(cli_metadata(cptr));
    cli_metadata(cptr) = NULL;
  } else if (scrub)
    scrub_but_mode_keys(cptr);

  if (!metadata_lmdb_is_available()) {
    log_write(LS_DEBUG, L_DEBUG, 0,
              "metadata_load_account: LMDB not available for account '%s' (%C)",
              account, cptr);
    return;
  }

  /* Load from LMDB */
  list = metadata_account_list(account);
  cli_metadata(cptr) = list;

  /* W4 Task 9: every caller of this function is a point an account
   * attaches to a client -- pull its rows and read markers from the
   * other fork peers, in case this server missed
   * an update made while split off.  Self-guarded (storage, the 60s
   * dedup table, a mid-burst remote attach); see mdsync_on_attach. */
  mdsync_on_attach(cptr, account);
}

/** Free all metadata for a client (called on disconnect).
 * @param[in] cptr Client being freed.
 */
void metadata_free_client(struct Client *cptr)
{
  /* Note: We don't clear LMDB on disconnect - metadata persists with account */
  free_entry_list(cli_metadata(cptr));
  cli_metadata(cptr) = NULL;
  metadata_sub_free(cptr);
  metadata_prereg_free(cptr);
}

/** Get metadata for a channel.
 * @param[in] chptr Channel to get metadata from.
 * @param[in] key Key name.
 * @return Metadata entry or NULL if not found.
 */
struct MetadataEntry *metadata_get_channel(struct Channel *chptr, const char *key)
{
  struct MetadataEntry *entry;

  if (!chptr || !key)
    return NULL;

  for (entry = chptr->metadata; entry; entry = entry->next) {
    if (ircd_strcmp(entry->key, key) == 0)
      return entry;
  }

  return NULL;
}

/** Set metadata for a channel — THE persist chokepoint for +R channel
 * metadata (B1).
 *
 * Memory half: delegates to metadata_channel_memory_put()/
 * metadata_channel_memory_del() (find-or-create/update, or remove) so the
 * list-handling lives in exactly one place, shared with the GET-fallback
 * cache-fill promotion in m_metadata.c.
 *
 * Persist half: iff the channel is registered (MODE_REGISTERED), the
 * change also goes through metadata_account_set_permanent(chptr->chname,
 * key, value, visibility) — chptr->chname in the account slot reuses the
 * whole P1 machinery as-is (opaque "#chan\0key" store row, A2
 * visibility-prefixed): value!=NULL sets/updates the permanent row;
 * value==NULL deletes it. Not +R: memory only, unchanged.
 *
 * Runs on relayed applies too (ms_metadata, m_metadata.c): every node
 * persists its own store row from the applied value, which is what makes
 * +R rows restart-durable on every node of a legacy topology.  (On
 * crdt-mesh the same chokepoint also doc-mirrors at the origin only,
 * under ms_metadata's suspend bracket — no doc on this branch.)
 *
 * @param[in] chptr Channel to set metadata on.
 * @param[in] key Key name.
 * @param[in] value Value to set (NULL to delete).
 * @param[in] visibility Visibility level (METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE).
 * @return 0 on success, -1 on error.
 */
/* ========== Channel metadata, LWW-stamped ========== */
/* Metadata audit 2026-11-23 item 1; owner's rulings 2026-11-24.  See
 * include/metadata.h. */

/** Whether @a chptr keeps its rows in the store too. */
static int chan_stored(const struct Channel *chptr)
{
  return (chptr->mode.mode & MODE_REGISTERED) && metadata_lmdb_is_available();
}

/** Whether a tombstone (or the floor) stamped @a st is past its life
 * (floor_ttl(): the tombstones' lifetime, 0 for ever). */
static int chan_dead_expired(const struct md_stamp *st)
{
  uint64_t ttl = floor_ttl();

  return ttl && !md_floor_in_force(st, (uint64_t)CurrentTime, ttl);
}

/** @a chptr's tombstone for @a key, or NULL.  One past its life is
 * dropped on the way. */
static struct MetadataEntry *chan_dead_find(struct Channel *chptr, const char *key)
{
  struct MetadataEntry *e, *prev = NULL;

  for (e = chptr->metadata_dead; e; prev = e, e = e->next) {
    if (ircd_strcmp(e->key, key) != 0)
      continue;
    if (chan_dead_expired(&e->st)) {
      if (prev)
        prev->next = e->next;
      else
        chptr->metadata_dead = e->next;
      metadata_free_entry(e);
      return NULL;
    }
    return e;
  }
  return NULL;
}

static void chan_dead_del(struct Channel *chptr, const char *key)
{
  struct MetadataEntry *e, *prev = NULL;

  for (e = chptr->metadata_dead; e; prev = e, e = e->next)
    if (ircd_strcmp(e->key, key) == 0) {
      if (prev)
        prev->next = e->next;
      else
        chptr->metadata_dead = e->next;
      metadata_free_entry(e);
      return;
    }
}

static int chan_dead_put(struct Channel *chptr, const char *key,
                         const struct md_stamp *st)
{
  struct MetadataEntry *e = chan_dead_find(chptr, key);
  int n = 0;

  if (!e) {
    e = create_entry(key, NULL);
    if (!e)
      return -1;
    e->next = chptr->metadata_dead;
    chptr->metadata_dead = e;
  }
  e->st = *st;

  /* Bounded (review, 2026-11-24): a chanop could set and delete key after
   * key, each delete a tombstone for its whole life (for ever with the
   * lifetime 0), every one of them in every burst.  Past the key ceiling
   * the oldest goes; at worst a value deleted that long ago comes back
   * from a peer that still holds it (best effort, nothing indefinite). */
  for (e = chptr->metadata_dead; e; e = e->next)
    if (md_key_replicable(e->key))
      n++;
  while (n > metadata_key_ceiling(MD_HOLDER_CHANNEL)) {
    struct MetadataEntry *old = NULL, *p;

    for (p = chptr->metadata_dead; p; p = p->next)
      if (md_key_replicable(p->key)
          && (!old || md_stamp_cmp(&p->st, &old->st) < 0))
        old = p;
    if (!old)
      break;
    chan_dead_del(chptr, old->key);
    n--;
  }
  return 0;
}

/** See include/metadata.h. */
int metadata_channel_get_version(struct Channel *chptr, const char *key,
                                 struct md_version *out, char *valbuf,
                                 size_t vlen)
{
  struct MetadataEntry *e;

  if (!chptr || !key || !out)
    return -1;
  memset(out, 0, sizeof(*out));
  for (e = chptr->metadata; e; e = e->next)
    if (ircd_strcmp(e->key, key) == 0) {
      out->st = e->st;
      out->vis = e->visibility;
      out->value = e->value;
      out->vlen = e->value ? strlen(e->value) : 0;
      return 0;
    }
  if ((e = chan_dead_find(chptr, key))) {
    out->st = e->st;
    out->tombstone = 1;
    return 0;
  }
  if (chan_stored(chptr)) {
    int rc = metadata_account_get_version(chptr->chname, key, out, valbuf, vlen);

    if (rc != -2)
      return rc;
    /* The store's clock for the key does not decode (a tombstone's: a
     * live row would have been in memory).  It says nothing to beat or to
     * keep, and refusing would leave the key unwritable for good: read as
     * no clock, so a write here or a peer's row replaces it, as a channel
     * no longer registered and an account read one
     * (metadata_account_stamp_past()). */
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: the clock of %s/%s does not decode; a write "
              "replaces it", chptr->chname, key);
  }
  return 1;
}

/** Take the version @a in of @a key into @a chptr's memory. */
static int chan_memory_take(struct Channel *chptr, const char *key,
                            const struct md_version *in, const char *value)
{
  struct MetadataEntry *e;

  if (in->tombstone) {
    metadata_channel_memory_del(chptr, key);
    return chan_dead_put(chptr, key, &in->st);
  }
  e = metadata_channel_memory_put(chptr, key, value, in->vis);
  if (!e)
    return -1;
  e->st = in->st;
  chan_dead_del(chptr, key);
  return 0;
}

/** See include/metadata.h. */
int metadata_channel_merge(struct Channel *chptr, const char *key,
                           const struct md_version *in, int *old_vis)
{
  struct md_version cur;
  char curbuf[METADATA_VALUE_LEN];
  char value[METADATA_VALUE_LEN];
  int rc, same;

  if (!chptr || !key || !in || strlen(key) >= METADATA_KEY_LEN)
    return -1;
  if (!in->tombstone) {
    if (in->vlen >= sizeof(value) || (in->vlen && !in->value))
      return -1;
    if (in->vlen)
      memcpy(value, in->value, in->vlen);
    value[in->vlen] = '\0';
  }

  rc = metadata_channel_get_version(chptr, key, &cur, curbuf, sizeof(curbuf));
  if (rc < 0)
    return -1;
  if (!md_lww_take(rc == 1 ? NULL : &cur, in))
    return 0;
  same = md_row_unchanged(rc == 1 ? NULL : &cur, in);
  if (old_vis)
    *old_vis = (rc == 0 && !cur.tombstone) ? cur.vis : in->vis;

  md_hlc_adopt(&in->st, hlc_max_forward_ms());

  if (chan_stored(chptr)
      && metadata_account_put_versioned(chptr->chname, key,
                                        in->tombstone ? NULL : value,
                                        in->vis, &in->st) != 0)
    return -1;
  if (chan_memory_take(chptr, key, in, value) < 0)
    return -1;
  return same ? 2 : 1;
}

/** See include/metadata.h. */
int metadata_channel_write(struct Channel *chptr, const char *key,
                           const char *value, int vis, struct md_version *out)
{
  struct md_version v, cur;
  char curbuf[METADATA_VALUE_LEN];

  memset(&v, 0, sizeof(v));
  v.st = metadata_stamp_now();
  if (metadata_channel_get_version(chptr, key, &cur, curbuf,
                                   sizeof(curbuf)) == 0
      && md_stamp_beat(&v.st, &cur.st) < 0)
    return -1;   /* no stamp that beats the row: not written (M5) */
  /* Past what the store keeps of a channel no longer registered too: the
   * -R's tombstones, which come back at the next +R.  One left past a
   * row from a fast peer is ahead of this server's clock (M5).  The
   * clock alone, and a clock that cannot be read refuses the write:
   * stamped near now it could land below a -R tombstone and be erased at
   * the next +R. */
  if (!chan_stored(chptr) && metadata_lmdb_is_available()
      && metadata_account_stamp_past(chptr->chname, key, &v.st) < 0)
    return -1;
  v.tombstone = (value == NULL);
  v.vis = vis;
  v.value = value;
  v.vlen = value ? strlen(value) : 0;
  if (out)
    *out = v;
  return metadata_channel_merge(chptr, key, &v, NULL);
}

/** See include/metadata.h. */
void metadata_channel_forget(struct Channel *chptr)
{
  if (!chptr)
    return;
  free_entry_list(chptr->metadata);
  chptr->metadata = NULL;
  free_entry_list(chptr->metadata_dead);
  chptr->metadata_dead = NULL;
  if (metadata_lmdb_is_available())
    metadata_account_forget(chptr->chname);
}

/** See include/metadata.h. */
struct MetadataEntry *metadata_channel_memory_drop(struct Channel *chptr)
{
  struct MetadataEntry *live;

  if (!chptr)
    return NULL;
  live = chptr->metadata;
  chptr->metadata = NULL;
  free_entry_list(chptr->metadata_dead);
  chptr->metadata_dead = NULL;
  return live;
}

/** See include/metadata.h. */
void metadata_free_entry_list(struct MetadataEntry *head)
{
  free_entry_list(head);
}

/** See include/metadata.h. */
int metadata_channel_floor_raise(struct Channel *chptr, const struct md_stamp *st)
{
  struct MetadataEntry *e;
  int raised = 0;

  if (!chptr || !st)
    return 0;
  e = chan_dead_find(chptr, MD_KEY_CLEAR_FLOOR);
  if (md_floor_raises(e ? &e->st : NULL, st)) {
    chan_dead_put(chptr, MD_KEY_CLEAR_FLOOR, st);
    raised = 1;
  }
  if (chan_stored(chptr) && metadata_account_floor_raise(chptr->chname, st) == 1)
    raised = 1;
  return raised;
}

/** See include/metadata.h. */
int metadata_channel_floor_get(struct Channel *chptr, struct md_stamp *out)
{
  struct MetadataEntry *e;

  if (!chptr || !out || !(e = chan_dead_find(chptr, MD_KEY_CLEAR_FLOOR)))
    return 0;
  *out = e->st;
  return 1;
}

/** See include/metadata.h. */
int metadata_channel_floor_converts(struct Channel *chptr, const char *key,
                                    const struct md_version *in,
                                    struct md_stamp *floor)
{
  if (!chptr || !in || in->tombstone || !floor || !metadata_key_clearable(key))
    return 0;
  if (!metadata_channel_floor_get(chptr, floor)
      && (!chan_stored(chptr)
          || !metadata_account_floor_get(chptr->chname, floor)))
    return 0;
  return md_floor_converts(floor, in, 1, (uint64_t)CurrentTime, floor_ttl());
}

/** See include/metadata.h. */
void metadata_channel_foreach_version(struct Channel *chptr,
                                      int (*cb)(const char *key,
                                                const struct md_version *v,
                                                void *arg),
                                      void *arg)
{
  struct MetadataEntry *e, *next;
  struct md_version v;

  if (!chptr || !cb)
    return;
  for (e = chptr->metadata; e; e = e->next) {
    memset(&v, 0, sizeof(v));
    v.st = e->st;
    v.vis = e->visibility;
    v.value = e->value;
    v.vlen = e->value ? strlen(e->value) : 0;
    if (cb(e->key, &v, arg))
      return;
  }
  for (e = chptr->metadata_dead; e; e = next) {
    next = e->next;
    if (!md_key_replicable(e->key))
      continue;                        /* the CLEAR floor stays here */
    if (!chan_dead_find(chptr, e->key))
      continue;                        /* past its life: dropped */
    memset(&v, 0, sizeof(v));
    v.st = e->st;
    v.tombstone = 1;
    if (cb(e->key, &v, arg))
      return;
  }
}

/** metadata_channel_load()'s memory -> store leg: each memory row and
 * tombstone into the store by the LWW rule, under its own stamp. */
static int chan_store_cb(const char *key, const struct md_version *v, void *arg)
{
  struct Channel *chptr = arg;

  metadata_account_merge(chptr->chname, key, v);
  return 0;
}

/** metadata_channel_load()'s store -> memory leg: a stored row or
 * tombstone newer than memory's goes into memory. */
static int chan_hydrate_cb(const char *key, const struct md_version *v, void *arg)
{
  struct Channel *chptr = arg;
  struct MetadataEntry *e;
  struct md_version cur;
  int have = 0;
  char value[METADATA_VALUE_LEN];

  if (!md_key_replicable(key) || strlen(key) >= METADATA_KEY_LEN)
    return 0;
  if (!v->tombstone && v->vlen >= sizeof(value))
    return 0;
  memset(&cur, 0, sizeof(cur));
  for (e = chptr->metadata; e; e = e->next)
    if (ircd_strcmp(e->key, key) == 0) {
      cur.st = e->st;
      cur.vis = e->visibility;
      cur.value = e->value;
      cur.vlen = strlen(e->value);
      have = 1;
      break;
    }
  if (!have && (e = chan_dead_find(chptr, key))) {
    cur.st = e->st;
    cur.tombstone = 1;
    have = 1;
  }
  if (!md_lww_take(have ? &cur : NULL, v))
    return 0;
  if (!v->tombstone) {
    if (v->vlen)
      memcpy(value, v->value, v->vlen);
    value[v->vlen] = '\0';
  }
  chan_memory_take(chptr, key, v, value);
  return 0;
}

void metadata_channel_load(struct Channel *chptr)
{
  struct MetadataEntry *e;
  struct md_stamp floor;

  if (!chptr || !metadata_lmdb_is_available())
    return;

  /* Memory -> store: every row keeps its own stamp (a fresh one would
   * beat a peer's newer write). */
  metadata_channel_foreach_version(chptr, chan_store_cb, chptr);
  if ((e = chan_dead_find(chptr, MD_KEY_CLEAR_FLOOR)))
    metadata_account_floor_raise(chptr->chname, &e->st);

  /* Store -> memory, stamps and tombstones included. */
  metadata_account_foreach_version(chptr->chname, chan_hydrate_cb, chptr);
  if (metadata_account_floor_get(chptr->chname, &floor)) {
    e = chan_dead_find(chptr, MD_KEY_CLEAR_FLOOR);
    if (md_floor_raises(e ? &e->st : NULL, &floor))
      chan_dead_put(chptr, MD_KEY_CLEAR_FLOOR, &floor);
  }
}

int metadata_set_channel(struct Channel *chptr, const char *key, const char *value, int visibility)
{
  /* A write made here, stamped now (metadata_channel_write(): memory, and
   * a +R channel's store under the same stamp).  Sends nothing: a caller
   * that must tell peers uses metadata_channel_write() for the row. */
  return metadata_channel_write(chptr, key, value, visibility, NULL) < 0 ? -1 : 0;
}

/** List all metadata for a channel.
 * @param[in] chptr Channel to list metadata for.
 * @return Head of metadata list (read-only).
 */
struct MetadataEntry *metadata_list_channel(struct Channel *chptr)
{
  if (!chptr)
    return NULL;
  return chptr->metadata;
}

/** Clear all metadata for a channel.
 * @param[in] chptr Channel to clear.
 */
void metadata_clear_channel(struct Channel *chptr)
{
  if (!chptr)
    return;

  free_entry_list(chptr->metadata);
  chptr->metadata = NULL;
}

/** Count a channel's metadata entries that count toward the cap
 * (metadata_key_counts(): not server-managed or channel registry keys).
 * @param[in] chptr Channel to count.
 * @return Number of metadata entries.
 */
int metadata_count_channel(struct Channel *chptr)
{
  struct MetadataEntry *entry;
  int count = 0;

  if (!chptr)
    return 0;

  for (entry = chptr->metadata; entry; entry = entry->next) {
    if (!metadata_key_counts(entry->key, 1))
      continue;
    count++;
  }

  return count;
}

/** Free all metadata for a channel (called on channel destruction).
 * @param[in] chptr Channel being freed.
 */
void metadata_free_channel(struct Channel *chptr)
{
  metadata_clear_channel(chptr);
  if (chptr) {
    free_entry_list(chptr->metadata_dead);
    chptr->metadata_dead = NULL;
  }
}

/* ========== Subscription functions ========== */

/* A client's subscriptions are a set: an open-addressed table (linear
 * probing, no tombstones -- a removal shifts the run behind it back) over
 * the entries, which also form a doubly linked listing, newest first, the
 * order METADATA SUBS has always shown.  A key change asks every local
 * metadata-aware client whether it follows the key; with up to
 * METADATA_MAX_SUBS (hundreds) keys each, a list walk there measured
 * 2.2-3.7 ms per change at 300 clients x 550 keys (Task A4).
 *
 * Keys match as ircd_strcmp() matches them (case-insensitively, by
 * ToLower), so the hash is over the ToLower-folded key. */

/** Slots of a client's table on its first subscription. */
#define SUB_SLOTS_MIN 16

/** A client's subscriptions (cli_metadatasub); NULL while it has none. */
struct MetadataSubSet {
  struct MetadataSub *head;     /**< Listing, newest first */
  struct MetadataSub **slots;   /**< Table; NULL is an empty slot */
  unsigned int mask;            /**< Table size - 1 (a power of two) */
  unsigned int count;           /**< Entries */
};

/** Hash of a key, folded as ircd_strcmp() folds it (FNV-1a). */
static unsigned int sub_hash(const char *key)
{
  unsigned int h = 2166136261u;

  for (; *key; key++) {
    h ^= (unsigned char)ToLower(*key);
    h *= 16777619u;
  }
  return h;
}

/** The slot holding @a key, or the empty slot that ends its run. */
static unsigned int sub_find(const struct MetadataSubSet *set,
                             const char *key, unsigned int h)
{
  unsigned int i = h & set->mask;
  struct MetadataSub *sub;

  while ((sub = set->slots[i])) {
    if (sub->hash == h && ircd_strcmp(sub->key, key) == 0)
      break;
    i = (i + 1) & set->mask;
  }
  return i;
}

/** Put @a sub in the first empty slot of its run. */
static void sub_place(struct MetadataSub **slots, unsigned int mask,
                      struct MetadataSub *sub)
{
  unsigned int i = sub->hash & mask;

  while (slots[i])
    i = (i + 1) & mask;
  slots[i] = sub;
}

/** Double the table. */
static int sub_grow(struct MetadataSubSet *set)
{
  unsigned int mask = set->mask * 2 + 1;
  struct MetadataSub **slots;
  struct MetadataSub *sub;

  slots = (struct MetadataSub **)MyCalloc(mask + 1, sizeof(*slots));
  if (!slots)
    return -1;
  for (sub = set->head; sub; sub = sub->next)
    sub_place(slots, mask, sub);
  MyFree(set->slots);
  set->slots = slots;
  set->mask = mask;
  return 0;
}

/** Create a new subscription entry. */
static struct MetadataSub *create_sub(const char *key)
{
  struct MetadataSub *sub;

  sub = (struct MetadataSub *)MyMalloc(sizeof(struct MetadataSub));
  if (!sub)
    return NULL;

  ircd_strncpy(sub->key, key, METADATA_KEY_LEN);
  sub->key[METADATA_KEY_LEN - 1] = '\0';  /* redundant: strlcpy already NUL-terminates within bounds */
  sub->next = NULL;
  sub->prev = NULL;
  /* The spelling kept (truncated as stored) places the entry. */
  sub->hash = sub_hash(sub->key);

  return sub;
}

/** Add a subscription for a client.
 * The cap is the caller's (METADATA SUB checks metadata_sub_cap()).
 * @param[in] cptr Client subscribing.
 * @param[in] key Key to subscribe to.
 * @return 0 on success or if already subscribed, -1 on a bad argument
 * or no memory.
 */
int metadata_sub_add(struct Client *cptr, const char *key)
{
  struct MetadataSubSet *set;
  struct MetadataSub *sub;

  if (!cptr || !key)
    return -1;

  set = cli_metadatasub(cptr);
  if (set && set->slots[sub_find(set, key, sub_hash(key))])
    return 0;  /* Already subscribed, success */

  if (!set) {
    set = (struct MetadataSubSet *)MyCalloc(1, sizeof(*set));
    if (!set)
      return -1;
    set->slots = (struct MetadataSub **)MyCalloc(SUB_SLOTS_MIN,
                                                 sizeof(*set->slots));
    if (!set->slots) {
      MyFree(set);
      return -1;
    }
    set->mask = SUB_SLOTS_MIN - 1;
    cli_metadatasub(cptr) = set;
  } else if ((set->count + 1) * 4 > (set->mask + 1) * 3) {
    /* At most three quarters full: a run always ends. */
    if (sub_grow(set))
      return -1;
  }

  sub = create_sub(key);
  if (!sub) {
    if (!set->count)
      metadata_sub_free(cptr);
    return -1;
  }

  sub_place(set->slots, set->mask, sub);
  sub->next = set->head;
  if (set->head)
    set->head->prev = sub;
  set->head = sub;
  set->count++;

  return 0;
}

/** Remove a subscription for a client.
 * @param[in] cptr Client unsubscribing.
 * @param[in] key Key to unsubscribe from.
 * @return 0 on success, -1 if not subscribed.
 */
int metadata_sub_del(struct Client *cptr, const char *key)
{
  struct MetadataSubSet *set;
  struct MetadataSub *sub;
  unsigned int i, j, k;

  if (!cptr || !key || !(set = cli_metadatasub(cptr)))
    return -1;

  i = sub_find(set, key, sub_hash(key));
  if (!(sub = set->slots[i]))
    return -1;  /* Not found */

  if (sub->prev)
    sub->prev->next = sub->next;
  else
    set->head = sub->next;
  if (sub->next)
    sub->next->prev = sub->prev;

  /* Close the hole: an entry further along the run moves back into it
   * unless its home slot lies cyclically in (hole, entry]. */
  set->slots[i] = NULL;
  for (j = (i + 1) & set->mask; set->slots[j]; j = (j + 1) & set->mask) {
    k = set->slots[j]->hash & set->mask;
    if ((j > i) ? (k <= i || k > j) : (k <= i && k > j)) {
      set->slots[i] = set->slots[j];
      set->slots[j] = NULL;
      i = j;
    }
  }

  MyFree(sub);
  if (!--set->count)
    metadata_sub_free(cptr);

  return 0;
}

/** Check if a client is subscribed to a key.
 * @param[in] cptr Client to check.
 * @param[in] key Key to check.
 * @return 1 if subscribed, 0 if not.
 */
int metadata_sub_check(struct Client *cptr, const char *key)
{
  struct MetadataSubSet *set;

  if (!cptr || !key || !(set = cli_metadatasub(cptr)))
    return 0;

  return set->slots[sub_find(set, key, sub_hash(key))] != NULL;
}

/** List subscriptions for a client.
 * @param[in] cptr Client to list.
 * @return Head of the listing (newest first; follow MetadataSub::next).
 */
struct MetadataSub *metadata_sub_list(struct Client *cptr)
{
  if (!cptr || !cli_metadatasub(cptr))
    return NULL;
  return cli_metadatasub(cptr)->head;
}

/** Count subscriptions for a client.
 * @param[in] cptr Client to count.
 * @return Number of subscriptions.
 */
int metadata_sub_count(struct Client *cptr)
{
  if (!cptr || !cli_metadatasub(cptr))
    return 0;
  return (int)cli_metadatasub(cptr)->count;
}

/** Free all subscriptions for a client.
 * @param[in] cptr Client being freed.
 */
void metadata_sub_free(struct Client *cptr)
{
  struct MetadataSubSet *set;
  struct MetadataSub *sub, *next;

  if (!cptr || !(set = cli_metadatasub(cptr)))
    return;

  for (sub = set->head; sub; sub = next) {
    next = sub->next;
    MyFree(sub);
  }
  MyFree(set->slots);
  MyFree(set);

  cli_metadatasub(cptr) = NULL;
}

/* X3 dependency removed - Nefarious is now authoritative for metadata */

/* MDQ removed entirely (protocol + responder) - Nefarious answers GET
 * from local LMDB only */

void
metadata_report_stats(struct Client *to, const struct StatDesc *sd, char *param)
{
  struct db_env_stats env_stats;
  struct db_cf_stats cf_stats;
  (void)sd; (void)param;

  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "M :METADATA Statistics");
  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "M :  Backend: RocksDB (%s)",
             metadata_lmdb_available ? "available" : "unavailable");

  if (!metadata_lmdb_available || !metadata_db_env)
    return;

  /* Env-wide stats — backend-agnostic via abstraction. */
  if (db_env_stats(metadata_db_env, &env_stats) == DB_OK) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "M :  On-disk: %lu KB, ~%lu keys total",
               (unsigned long)(env_stats.on_disk_bytes / 1024),
               (unsigned long)env_stats.approx_keys_total);
    if (env_stats.pending_compaction > 0)
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
                 "M :  Pending compaction: %lu KB",
                 (unsigned long)(env_stats.pending_compaction / 1024));
    if (env_stats.level0_files > 0)
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
                 "M :  L0 files: %u", env_stats.level0_files);
    if (env_stats.active_readers > 0)
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
                 "M :  Active readers: %u", env_stats.active_readers);
  }

  /* Per-CF stats — backend-agnostic. */
  if (db_cf_stats(metadata_db_env, metadata_cf, &cf_stats) == DB_OK)
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "M :  Account metadata: ~%lu keys, %lu KB, depth %u",
               (unsigned long)cf_stats.approx_keys,
               (unsigned long)(cf_stats.on_disk_bytes / 1024),
               cf_stats.depth);
  if (db_cf_stats(metadata_db_env, readmarkers_cf, &cf_stats) == DB_OK)
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "M :  Read markers: ~%lu entries",
               (unsigned long)cf_stats.approx_keys);
  if (db_cf_stats(metadata_db_env, bouncer_cf, &cf_stats) == DB_OK)
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "M :  Bouncer sessions: ~%lu entries",
               (unsigned long)cf_stats.approx_keys);
}

/** \brief Report compaction (defrag) results for metadata DB */
void
metadata_report_defrag(struct Client *to)
{
  int rc;
  if (!metadata_lmdb_available || !metadata_db_env) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "D :  Metadata: unavailable");
    return;
  }
  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "D :  Metadata: compacting...");
  rc = db_env_compact(metadata_db_env, /*cf=*/NULL);
  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "D :  Metadata: compact %s (%s)",
             rc == DB_OK ? "done" : "failed",
             db_strerror(rc));
}

/** \brief Force sync/flush the metadata database to disk. */
int
metadata_sync(void)
{
  if (!metadata_lmdb_available || !metadata_db_env)
    return -1;
  return (db_env_sync(metadata_db_env) == DB_OK) ? 0 : -1;
}

/** \brief Report compaction info for the metadata database. */
void
metadata_report_gc(struct Client *to)
{
  struct db_env_stats env_stats;

  if (!metadata_lmdb_available || !metadata_db_env) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :  Metadata GC: unavailable");
    return;
  }

  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "X :  Metadata Compaction (RocksDB):");
  if (db_env_stats(metadata_db_env, &env_stats) == DB_OK) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    Pending: %lu KB",
               (unsigned long)(env_stats.pending_compaction / 1024));
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    L0 files: %u", env_stats.level0_files);
  }
  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "X :    Background compactor self-paces; no operator GC needed");
}

/** \brief Report environment info for the metadata database. */
void
metadata_report_store_info(struct Client *to)
{
  struct db_env_stats env_stats;
  struct db_cf_stats cf_stats;

  if (!metadata_lmdb_available || !metadata_db_env) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :  Metadata: unavailable");
    return;
  }

  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
             "X :  Metadata Environment (RocksDB):");

  if (db_env_stats(metadata_db_env, &env_stats) == DB_OK) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    On-disk: %lu KB total",
               (unsigned long)(env_stats.on_disk_bytes / 1024));
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    Approx keys (env-wide): %lu",
               (unsigned long)env_stats.approx_keys_total);
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    Pending compaction: %lu KB  L0 files: %u",
               (unsigned long)(env_stats.pending_compaction / 1024),
               env_stats.level0_files);
  }

  if (db_cf_stats(metadata_db_env, metadata_cf, &cf_stats) == DB_OK)
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    metadata: ~%lu keys, %lu KB, max-level %u",
               (unsigned long)cf_stats.approx_keys,
               (unsigned long)(cf_stats.on_disk_bytes / 1024),
               cf_stats.depth);
  if (db_cf_stats(metadata_db_env, readmarkers_cf, &cf_stats) == DB_OK)
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    readmarkers: ~%lu keys, %lu KB",
               (unsigned long)cf_stats.approx_keys,
               (unsigned long)(cf_stats.on_disk_bytes / 1024));
  if (db_cf_stats(metadata_db_env, bouncer_cf, &cf_stats) == DB_OK)
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               "X :    bouncer_sessions: ~%lu keys, %lu KB",
               (unsigned long)cf_stats.approx_keys,
               (unsigned long)(cf_stats.on_disk_bytes / 1024));
}

/** See include/metadata.h. */
int metadata_account_viewable(struct Client *viewer, const char *account)
{
  if (!viewer)
    return 0;
  if (IsOper(viewer))
    return 1;
  /* The same NON-EMPTY account (the notification fan-out's rule: an empty
   * one, which WEBIRC TRUSTACCOUNT can set, matches nobody). */
  return account && account[0] && IsAccount(viewer) && cli_user(viewer)
         && ircd_strcmp(cli_user(viewer)->account, account) == 0;
}

/** See include/metadata.h. */
int metadata_entry_viewable(struct Client *viewer, struct Client *owner,
                            struct Channel *chptr, int visibility)
{
  struct Membership *member;

  if (visibility == METADATA_VIS_PUBLIC)
    return 1;
  if (!viewer)
    return 0;
  if (IsOper(viewer))
    return 1;
  /* A connection with no User (a server port's, before it authenticates)
   * is nobody's member and nobody's owner; find_channel_member() would
   * dereference its User. */
  if (!cli_user(viewer))
    return 0;
  if (chptr) {
    /* A member, not a zombie (kicked, not yet acknowledged); a device by
     * its primary's status (find_acting_member(), #305). */
    member = find_acting_member(chptr, viewer);
    return member && !IsZombie(member) && (IsChanOp(member) || IsHalfOp(member));
  }
  if (!owner)
    return 0;
  if (owner == viewer)
    return 1;
  /* The owner's account's: a client logged in to the same account. */
  return IsAccount(owner) && cli_user(owner)
         && metadata_account_viewable(viewer, cli_user(owner)->account);
}

/** See include/metadata.h. */
int metadata_channel_writable(struct Client *writer, struct Channel *chptr,
                              int private_key)
{
  struct Membership *member;

  if (!writer || !chptr || !cli_user(writer))   /* no User: see above */
    return 0;
  /* Not a zombie; a device by its primary's status (#305). */
  member = find_acting_member(chptr, writer);
  if (!member || IsZombie(member))
    return 0;
  if (IsChanOp(member) || IsOper(writer))
    return 1;
  return IsHalfOp(member) && !private_key;
}
