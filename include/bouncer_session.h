/*
 * IRC - Internet Relay Chat, include/bouncer_session.h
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
 * @brief Built-in bouncer session management.
 *
 * Implements persistent IRC sessions that survive disconnection.
 * Sessions are BURST'd between servers via P10, following the same
 * distributed model as nicks and channels.
 */
#ifndef INCLUDED_bouncer_session_h
#define INCLUDED_bouncer_session_h

#ifndef INCLUDED_capab_h
#include "capab.h"
#endif

/** The batch type a held session's restored channel state is sent in
 * (N027): the vendor cap's name, as the persistence draft defines no
 * batch type.  Builds before it used "draft/persistence", which a
 * connection without the vendor cap still gets while
 * PERSISTENCE_DRAFT_EXTRAS is on (persistence_restore_batch_type()). */
#define PERSISTENCE_RESTORE_BATCH "evilnet.github.io/persistence"
/** The restore batch type of the builds before N027. */
#define PERSISTENCE_RESTORE_BATCH_OLD "draft/persistence"

/** The type of the batch a restore is wrapped in, for a connection that
 * can take a batch at all: the vendor cap's for a connection that
 * negotiated evilnet.github.io/persistence, the old type for any other
 * while PERSISTENCE_DRAFT_EXTRAS is on, and none (send it unwrapped)
 * otherwise.
 * @param[in] caps The connection's own active capabilities.
 * @param[in] draft_extras FEAT_PERSISTENCE_DRAFT_EXTRAS.
 * @return The batch type, or NULL for no batch. */
static inline const char *
persistence_restore_batch_type(const struct CapSet *caps, int draft_extras)
{
  if (CapHas(caps, CAP_EVILNET_PERSISTENCE) != 0)
    return PERSISTENCE_RESTORE_BATCH;
  if (draft_extras)
    return PERSISTENCE_RESTORE_BATCH_OLD;
  return 0;
}
/** The PERSISTENCE extras' CAP 302 value (evilnet.github.io/persistence,
 * and draft/persistence while PERSISTENCE_DRAFT_EXTRAS is on). */
#define PERSISTENCE_EXTRAS_VALUE "attach,detach,list,attach-cursor"

#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"
#endif
#ifndef INCLUDED_bouncer_deauth_h
#include "bouncer_deauth.h"
#include "account_id.h"
#endif
#ifndef INCLUDED_bouncer_wire_h
#include "bouncer_wire.h"
#endif
#ifndef INCLUDED_ircd_events_h
#include "ircd_events.h"
#endif
#ifndef INCLUDED_dbuf_h
#include "dbuf.h"
#endif
#ifndef INCLUDED_msgq_h
#include "msgq.h"
#endif
#ifndef INCLUDED_res_h
#include "res.h"
#endif
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>
#define INCLUDED_sys_types_h
#endif
#ifndef INCLUDED_stdint_h
#include <stdint.h>
#define INCLUDED_stdint_h
#endif

struct Channel;
struct Client;
struct SLink;
struct Listener;

/** Maximum length of a bouncer session token (base64). */
#define BOUNCER_TOKEN_LEN       64
/** Maximum length of a session ID.  Current: 22-char base64 of UUID v7
 * raw bytes (22 chars + null + slack).  Buffer is sized to also fit the
 * legacy 36-char hyphenated form so old persisted records load without
 * truncation.  v7 used "XX-NNNNN" (server-prefixed — replaced for
 * global uniqueness per redesign A.1). */
#define BOUNCER_SESSID_LEN      40
/** Maximum length of a session ID in the v7 on-disk format ("XX-NNNNN").
 * Used only by the historical-record migration path.  Do not use for
 * new code — use BOUNCER_SESSID_LEN for the v8/current format. */
#define BOUNCER_SESSID_V7_LEN   16
/** Maximum length of a user-assigned session name. */
#define BOUNCER_NAME_LEN        32
/** Maximum channels tracked per session. */
#define BOUNCER_MAX_CHANNELS    50
/** Maximum alias numerics per bouncer session (multi-server presence). */
#define BOUNCER_MAX_ALIASES     16
/** Maximum connection history entries per session (unique hosts). */
#define BOUNCER_MAX_CONN_HISTORY 10
/** Maximum legacy-peer-face entries per session (one face per legacy
 * peer — bounded; few legacy peers in any realistic mixed deployment). */
#define BOUNCER_LEGACY_INTRO_MAX 8

/** Hash table sizes for session lookups. */
#define BOUNCE_TOKEN_HASHSIZE   1024
#define BOUNCE_ACCOUNT_HASHSIZE 512

/** Session state. */
enum BouncerState {
  BOUNCE_ACTIVE,    /**< Client is connected */
  BOUNCE_HOLDING,   /**< Client disconnected, session preserved */
  BOUNCE_DESTROYING /**< Timer expired, awaiting ET_DESTROY to free */
};

/** A single connection history entry (deduped by IP). */
struct BounceConnHistory {
  char     bch_ip[SOCKIPLEN + 1];    /**< Remote IP as string */
  char     bch_host[HOSTLEN + 1];    /**< Resolved hostname */
  int64_t  bch_last_connect;         /**< Last connect timestamp */
  int64_t  bch_last_disconnect;      /**< Last disconnect timestamp (0=still connected) */
  uint32_t bch_count;                /**< Number of connections from this host */
};

/** Current version of the on-disk bouncer session record. */
#define BOUNCER_DB_VERSION 12

/** Persisted alias roster entry (v8+).  Records "this session has an
 * alias on server YY with numeric NNN, last active at T, with caps C."
 * On restore, peers' BS A bursts confirm/repopulate runtime state;
 * persisted entries serve as expectations to verify, not authoritative
 * live state. */
struct BounceSessionAliasRecord {
  char     bsar_numeric[6];     /**< Alias YYXXX (5 chars + null) */
  char     bsar_server[3];      /**< Server YY (2 chars + null) */
  uint32_t bsar_caps;            /**< BX_CAP_* bitmask */
  int64_t  bsar_last_active;     /**< Per-alias last-activity timestamp */
};

/** On-disk representation of a bouncer session for persistence.
 * Fixed-width, versioned. All IRC identifiers have known max lengths.
 *
 * Per redesign A.1: bsr_sessid is a UUID v7 (22-char base64 of raw bytes).
 * Per redesign B.1: bsr_last_active is the PRIMARY's last-active
 *   (per-connection split — alias values live in bsr_aliases[]).
 * Per redesign B.2 + B.6: bsr_aliases[] persists the alias roster
 *   with per-alias last_active and caps.
 * Per redesign C.1: bsr_origin is HISTORICAL METADATA ONLY and not
 *   used for any authorization or behavior decision.  It records the
 *   server that originally created the session, kept for debugging /
 *   audit value.
 */
struct BounceSessionRecord {
  uint32_t bsr_version;
  /* Session identity */
  char     bsr_account[ACCOUNTLEN + 1];
  char     bsr_sessid[BOUNCER_SESSID_LEN];
  char     bsr_token[BOUNCER_TOKEN_LEN + 1];
  char     bsr_name[BOUNCER_NAME_LEN];
  char     bsr_origin[NICKLEN + 1];        /**< Historical: server numeric that created this.
                                            *   NOT used for authorization or behavior. */
  int32_t  bsr_hold_override;
  /* Timestamps */
  int64_t  bsr_created;
  int64_t  bsr_disconnect_time;            /**< A held session's disconnect;
                                            *   for a live one 0 (expired
                                            *   at restore) or the restart
                                            *   marker -1, "held from the
                                            *   restart" (bounce_record_stamp(),
                                            *   bounce_record_restore():
                                            *   include/bouncer_record.h) */
  int64_t  bsr_last_active;                /**< Primary's last-active (per-connection split) */
  int64_t  bsr_last_msg_time;              /**< Last PRIVMSG time (user idle) */
  int64_t  bsr_total_active;
  uint32_t bsr_attach_count;
  uint32_t bsr_connect_count;
  /* Ghost client identity */
  char     bsr_nick[NICKLEN + 1];
  char     bsr_username[USERLEN + 1];
  char     bsr_realhost[HOSTLEN + 1];
  char     bsr_host[HOSTLEN + 1];          /**< Shown host while hidden (+x), else the real host */
  char     bsr_realname[REALLEN + 1];
  char     bsr_account_name[ACCOUNTLEN + 1];
  int64_t  bsr_acc_create;
  /* Last connection metadata (historical, reconciled on revive) */
  struct irc_in_addr bsr_ip;                /**< Last connection IP (binary) */
  char     bsr_sock_ip[SOCKIPLEN + 1];      /**< Last connection IP (string) */
  char     bsr_sockhost[HOSTLEN + 1];       /**< Last resolved hostname */
  uint16_t bsr_listener_port;               /**< Server listener port */
  /* Session-level aggregate counters (lifetime totals from dead connections) */
  uint64_t bsr_agg_sendB;
  uint64_t bsr_agg_receiveB;
  uint32_t bsr_agg_sendM;
  uint32_t bsr_agg_receiveM;
  /* Connection history (unique hosts, most recent first) */
  uint16_t bsr_histcount;
  struct BounceConnHistory bsr_history[BOUNCER_MAX_CONN_HISTORY];
  /* Channel memberships */
  uint16_t bsr_chancount;
  struct {
    char     name[CHANNELLEN + 1];
    uint32_t modes;
    int64_t  join_tv_sec;       /**< Original JOIN time (seconds) */
    int32_t  join_tv_usec;      /**< Original JOIN time (microseconds) */
    char     join_msgid[16];    /**< Original JOIN msgid */
  } bsr_channels[BOUNCER_MAX_CHANNELS];
  /* Alias roster (per-alias activity + caps, v8+) */
  uint16_t bsr_aliascount;
  struct BounceSessionAliasRecord bsr_aliases[BOUNCER_MAX_ALIASES];
  /* Session-anchored oper grant (v9+).  Empty bsr_oper_name = not opered.
   * On revival, the new primary inherits IsOper via bounce_apply_oper_grant
   * keyed on bsr_oper_name (looked up in the local O:line config). */
  char     bsr_oper_name[NICKLEN + 1];
  int64_t  bsr_oper_granted_at;
  /* Server notice mask (v11+): the session's own, which the oper grant
   * gives back after a restart instead of the O:line default.  Zero
   * bsr_snomask_known (every pre-v11 record) means none was recorded. */
  uint32_t bsr_snomask;
  uint32_t bsr_snomask_known;
  /* The primary's Keycloak id, compact (v12+); "" = none known.  Without
   * it a restored ghost carried no id until it revived, and its restore
   * burst introduced it without one.  It is the session's own id
   * (hs_kc_id) when the session has one, else the id a member carries
   * (bounce_session_kc_id()): the ghost needs it either way. */
  char     bsr_kc_id[ACCOUNT_ID_LEN + 1];
  /* 1: bsr_kc_id is a member's alone -- the session had no id of its own
   * when the row was written, and a restore gives it none (the id goes to
   * the ghost only).  0: it is the session's own, which is also how every
   * row written before this byte reads: it sits in what was the struct's
   * zero pad byte, so the size and BOUNCER_DB_VERSION are unchanged, and
   * a build before it reads the id as the session's, as it always did. */
  uint8_t  bsr_kc_id_member;
};

/** Frozen v11 layout for migration reads.  Do not modify — must mirror
 * the on-disk layout produced by code with BOUNCER_DB_VERSION=11.  v12
 * only appends bsr_kc_id, so a v11 record is a prefix of a v12 one
 * (bouncer_record.c checks that at compile time). */
struct BounceSessionRecord_v11 {
  uint32_t bsr_version;
  /* Session identity */
  char     bsr_account[ACCOUNTLEN + 1];
  char     bsr_sessid[BOUNCER_SESSID_LEN];
  char     bsr_token[BOUNCER_TOKEN_LEN + 1];
  char     bsr_name[BOUNCER_NAME_LEN];
  char     bsr_origin[NICKLEN + 1];        /**< Historical: server numeric that created this.
                                            *   NOT used for authorization or behavior. */
  int32_t  bsr_hold_override;
  /* Timestamps */
  int64_t  bsr_created;
  int64_t  bsr_disconnect_time;
  int64_t  bsr_last_active;                /**< Primary's last-active (per-connection split) */
  int64_t  bsr_last_msg_time;              /**< Last PRIVMSG time (user idle) */
  int64_t  bsr_total_active;
  uint32_t bsr_attach_count;
  uint32_t bsr_connect_count;
  /* Ghost client identity */
  char     bsr_nick[NICKLEN + 1];
  char     bsr_username[USERLEN + 1];
  char     bsr_realhost[HOSTLEN + 1];
  char     bsr_host[HOSTLEN + 1];          /**< Displayed/hidden host */
  char     bsr_realname[REALLEN + 1];
  char     bsr_account_name[ACCOUNTLEN + 1];
  int64_t  bsr_acc_create;
  /* Last connection metadata (historical, reconciled on revive) */
  struct irc_in_addr bsr_ip;                /**< Last connection IP (binary) */
  char     bsr_sock_ip[SOCKIPLEN + 1];      /**< Last connection IP (string) */
  char     bsr_sockhost[HOSTLEN + 1];       /**< Last resolved hostname */
  uint16_t bsr_listener_port;               /**< Server listener port */
  /* Session-level aggregate counters (lifetime totals from dead connections) */
  uint64_t bsr_agg_sendB;
  uint64_t bsr_agg_receiveB;
  uint32_t bsr_agg_sendM;
  uint32_t bsr_agg_receiveM;
  /* Connection history (unique hosts, most recent first) */
  uint16_t bsr_histcount;
  struct BounceConnHistory bsr_history[10]; /* frozen: v11 history size */
  /* Channel memberships */
  uint16_t bsr_chancount;
  struct {
    char     name[CHANNELLEN + 1];
    uint32_t modes;
    int64_t  join_tv_sec;       /**< Original JOIN time (seconds) */
    int32_t  join_tv_usec;      /**< Original JOIN time (microseconds) */
    char     join_msgid[16];    /**< Original JOIN msgid */
  } bsr_channels[50]; /* frozen: v11 channel count */
  /* Alias roster (per-alias activity + caps, v8+) */
  uint16_t bsr_aliascount;
  struct BounceSessionAliasRecord bsr_aliases[16]; /* frozen: v11 alias count */
  /* Session-anchored oper grant (v9+).  Empty bsr_oper_name = not opered.
   * On revival, the new primary inherits IsOper via bounce_apply_oper_grant
   * keyed on bsr_oper_name (looked up in the local O:line config). */
  char     bsr_oper_name[NICKLEN + 1];
  int64_t  bsr_oper_granted_at;
  /* Server notice mask (v11+): the session's own, which the oper grant
   * gives back after a restart instead of the O:line default.  Zero
   * bsr_snomask_known (every pre-v11 record) means none was recorded. */
  uint32_t bsr_snomask;
  uint32_t bsr_snomask_known;
};

/** Frozen v10 layout for migration reads.  Do not modify — must mirror
 * the on-disk layout produced by code with BOUNCER_DB_VERSION=10.  v11
 * only appends the snomask fields, so a v10 record is a prefix of a v11
 * one (bouncer_record.c checks that at compile time). */
struct BounceSessionRecord_v10 {
  uint32_t bsr_version;
  /* Session identity */
  char     bsr_account[ACCOUNTLEN + 1];
  char     bsr_sessid[BOUNCER_SESSID_LEN];
  char     bsr_token[BOUNCER_TOKEN_LEN + 1];
  char     bsr_name[BOUNCER_NAME_LEN];
  char     bsr_origin[NICKLEN + 1];
  int32_t  bsr_hold_override;
  /* Timestamps */
  int64_t  bsr_created;
  int64_t  bsr_disconnect_time;
  int64_t  bsr_last_active;
  int64_t  bsr_last_msg_time;
  int64_t  bsr_total_active;
  uint32_t bsr_attach_count;
  uint32_t bsr_connect_count;
  /* Ghost client identity */
  char     bsr_nick[NICKLEN + 1];
  char     bsr_username[USERLEN + 1];
  char     bsr_realhost[HOSTLEN + 1];
  char     bsr_host[HOSTLEN + 1];
  char     bsr_realname[REALLEN + 1];
  char     bsr_account_name[ACCOUNTLEN + 1];
  int64_t  bsr_acc_create;
  /* Last connection metadata */
  struct irc_in_addr bsr_ip;
  char     bsr_sock_ip[SOCKIPLEN + 1];
  char     bsr_sockhost[HOSTLEN + 1];
  uint16_t bsr_listener_port;
  /* Session-level aggregate counters */
  uint64_t bsr_agg_sendB;
  uint64_t bsr_agg_receiveB;
  uint32_t bsr_agg_sendM;
  uint32_t bsr_agg_receiveM;
  /* Connection history */
  uint16_t bsr_histcount;
  struct BounceConnHistory bsr_history[10]; /* frozen: v10 BOUNCER_MAX_CONN_HISTORY */
  /* Channel memberships */
  uint16_t bsr_chancount;
  struct {
    char     name[CHANNELLEN + 1];
    uint32_t modes;
    int64_t  join_tv_sec;
    int32_t  join_tv_usec;
    char     join_msgid[16];
  } bsr_channels[50]; /* frozen: v10 BOUNCER_MAX_CHANNELS */
  /* Alias roster */
  uint16_t bsr_aliascount;
  struct BounceSessionAliasRecord bsr_aliases[16]; /* frozen: v10 BOUNCER_MAX_ALIASES */
  /* Session-anchored oper grant */
  char     bsr_oper_name[NICKLEN + 1];
  int64_t  bsr_oper_granted_at;
};

/** Frozen v9 layout for migration reads.  Do not modify — must mirror
 * the on-disk layout produced by code with BOUNCER_DB_VERSION=9 (5a1ce208
 * up to 4ad2cd8a, when BOUNCER_MAX_ALIASES was 4, BOUNCER_MAX_CHANNELS
 * 50 and BOUNCER_MAX_CONN_HISTORY 10: 14360 bytes on LP64).  Used
 * exclusively by the v9 migration in bounce_record_decode; v10 only grows
 * the alias array to 16. */
struct BounceSessionRecord_v9 {
  uint32_t bsr_version;
  /* Session identity */
  char     bsr_account[ACCOUNTLEN + 1];
  char     bsr_sessid[BOUNCER_SESSID_LEN];
  char     bsr_token[BOUNCER_TOKEN_LEN + 1];
  char     bsr_name[BOUNCER_NAME_LEN];
  char     bsr_origin[NICKLEN + 1];        /**< Historical: server numeric that created this.
                                            *   NOT used for authorization or behavior. */
  int32_t  bsr_hold_override;
  /* Timestamps */
  int64_t  bsr_created;
  int64_t  bsr_disconnect_time;
  int64_t  bsr_last_active;                /**< Primary's last-active (per-connection split) */
  int64_t  bsr_last_msg_time;              /**< Last PRIVMSG time (user idle) */
  int64_t  bsr_total_active;
  uint32_t bsr_attach_count;
  uint32_t bsr_connect_count;
  /* Ghost client identity */
  char     bsr_nick[NICKLEN + 1];
  char     bsr_username[USERLEN + 1];
  char     bsr_realhost[HOSTLEN + 1];
  char     bsr_host[HOSTLEN + 1];          /**< Displayed/hidden host */
  char     bsr_realname[REALLEN + 1];
  char     bsr_account_name[ACCOUNTLEN + 1];
  int64_t  bsr_acc_create;
  /* Last connection metadata (historical, reconciled on revive) */
  struct irc_in_addr bsr_ip;                /**< Last connection IP (binary) */
  char     bsr_sock_ip[SOCKIPLEN + 1];      /**< Last connection IP (string) */
  char     bsr_sockhost[HOSTLEN + 1];       /**< Last resolved hostname */
  uint16_t bsr_listener_port;               /**< Server listener port */
  /* Session-level aggregate counters (lifetime totals from dead connections) */
  uint64_t bsr_agg_sendB;
  uint64_t bsr_agg_receiveB;
  uint32_t bsr_agg_sendM;
  uint32_t bsr_agg_receiveM;
  /* Connection history (unique hosts, most recent first) */
  uint16_t bsr_histcount;
  struct BounceConnHistory bsr_history[10]; /* frozen: v9 BOUNCER_MAX_CONN_HISTORY */
  /* Channel memberships */
  uint16_t bsr_chancount;
  struct {
    char     name[CHANNELLEN + 1];
    uint32_t modes;
    int64_t  join_tv_sec;       /**< Original JOIN time (seconds) */
    int32_t  join_tv_usec;      /**< Original JOIN time (microseconds) */
    char     join_msgid[16];    /**< Original JOIN msgid */
  } bsr_channels[50]; /* frozen: v9 BOUNCER_MAX_CHANNELS */
  /* Alias roster (per-alias activity + caps, v8+) */
  uint16_t bsr_aliascount;
  struct BounceSessionAliasRecord bsr_aliases[4]; /* frozen: v9 BOUNCER_MAX_ALIASES */
  /* Session-anchored oper grant (v9+).  Empty bsr_oper_name = not opered.
   * On revival, the new primary inherits IsOper via bounce_apply_oper_grant
   * keyed on bsr_oper_name (looked up in the local O:line config). */
  char     bsr_oper_name[NICKLEN + 1];
  int64_t  bsr_oper_granted_at;
};

/** Frozen v8 layout for migration reads.  Do not modify — must mirror
 * the on-disk layout produced by code with BOUNCER_DB_VERSION=8 (fa81e2fc
 * up to 5a1ce208, when BOUNCER_MAX_ALIASES was 4, BOUNCER_MAX_CHANNELS
 * 50 and BOUNCER_MAX_CONN_HISTORY 10: 14320 bytes on LP64).  Until the
 * alias array was frozen here it followed BOUNCER_MAX_ALIASES to 16, and
 * every real v8 record failed the size check.  Used exclusively by the
 * v8 migration in bounce_record_decode (the oper-grant fields stay zero —
 * pre-v9 sessions weren't opered as far as we know). */
struct BounceSessionRecord_v8 {
  uint32_t bsr_version;
  char     bsr_account[ACCOUNTLEN + 1];
  char     bsr_sessid[BOUNCER_SESSID_LEN];
  char     bsr_token[BOUNCER_TOKEN_LEN + 1];
  char     bsr_name[BOUNCER_NAME_LEN];
  char     bsr_origin[NICKLEN + 1];
  int32_t  bsr_hold_override;
  int64_t  bsr_created;
  int64_t  bsr_disconnect_time;
  int64_t  bsr_last_active;
  int64_t  bsr_last_msg_time;
  int64_t  bsr_total_active;
  uint32_t bsr_attach_count;
  uint32_t bsr_connect_count;
  char     bsr_nick[NICKLEN + 1];
  char     bsr_username[USERLEN + 1];
  char     bsr_realhost[HOSTLEN + 1];
  char     bsr_host[HOSTLEN + 1];
  char     bsr_realname[REALLEN + 1];
  char     bsr_account_name[ACCOUNTLEN + 1];
  int64_t  bsr_acc_create;
  struct irc_in_addr bsr_ip;
  char     bsr_sock_ip[SOCKIPLEN + 1];
  char     bsr_sockhost[HOSTLEN + 1];
  uint16_t bsr_listener_port;
  uint64_t bsr_agg_sendB;
  uint64_t bsr_agg_receiveB;
  uint32_t bsr_agg_sendM;
  uint32_t bsr_agg_receiveM;
  uint16_t bsr_histcount;
  struct BounceConnHistory bsr_history[10]; /* frozen: v8 BOUNCER_MAX_CONN_HISTORY */
  uint16_t bsr_chancount;
  struct {
    char     name[CHANNELLEN + 1];
    uint32_t modes;
    int64_t  join_tv_sec;
    int32_t  join_tv_usec;
    char     join_msgid[16];
  } bsr_channels[50]; /* frozen: v8 BOUNCER_MAX_CHANNELS */
  uint16_t bsr_aliascount;
  struct BounceSessionAliasRecord bsr_aliases[4]; /* frozen: v8 BOUNCER_MAX_ALIASES */
};

/** Frozen v7 layout for migration reads.  Do not modify — must mirror
 * the on-disk layout produced by code with BOUNCER_DB_VERSION=7 (063d2c2b
 * up to fa81e2fc, when BOUNCER_MAX_CHANNELS was 50 and
 * BOUNCER_MAX_CONN_HISTORY 10: 14192 bytes on LP64).  Used exclusively by
 * the v7 migration in bounce_record_decode. */
struct BounceSessionRecord_v7 {
  uint32_t bsr_version;
  char     bsr_account[ACCOUNTLEN + 1];
  char     bsr_sessid[BOUNCER_SESSID_V7_LEN];
  char     bsr_token[BOUNCER_TOKEN_LEN + 1];
  char     bsr_name[BOUNCER_NAME_LEN];
  char     bsr_origin[NICKLEN + 1];
  int32_t  bsr_hold_override;
  int64_t  bsr_created;
  int64_t  bsr_disconnect_time;
  int64_t  bsr_last_active;
  int64_t  bsr_last_msg_time;
  int64_t  bsr_total_active;
  uint32_t bsr_attach_count;
  uint32_t bsr_connect_count;
  char     bsr_nick[NICKLEN + 1];
  char     bsr_username[USERLEN + 1];
  char     bsr_realhost[HOSTLEN + 1];
  char     bsr_host[HOSTLEN + 1];
  char     bsr_realname[REALLEN + 1];
  char     bsr_account_name[ACCOUNTLEN + 1];
  int64_t  bsr_acc_create;
  struct irc_in_addr bsr_ip;
  char     bsr_sock_ip[SOCKIPLEN + 1];
  char     bsr_sockhost[HOSTLEN + 1];
  uint16_t bsr_listener_port;
  uint64_t bsr_agg_sendB;
  uint64_t bsr_agg_receiveB;
  uint32_t bsr_agg_sendM;
  uint32_t bsr_agg_receiveM;
  uint16_t bsr_histcount;
  struct BounceConnHistory bsr_history[10]; /* frozen: v7 BOUNCER_MAX_CONN_HISTORY */
  uint16_t bsr_chancount;
  struct {
    char     name[CHANNELLEN + 1];
    uint32_t modes;
    int64_t  join_tv_sec;
    int32_t  join_tv_usec;
    char     join_msgid[16];
  } bsr_channels[50]; /* frozen: v7 BOUNCER_MAX_CHANNELS */
};

/** Channel membership preserved in a held session. */
struct BounceChannel {
  char name[CHANNELLEN + 1];
  unsigned int modes;         /**< CHFL_CHANOP, CHFL_VOICE, etc. */
  int64_t  join_tv_sec;       /**< Original JOIN time (seconds) */
  int32_t  join_tv_usec;      /**< Original JOIN time (microseconds) */
  char     join_msgid[16];    /**< Original JOIN msgid */
};

/** Tracks an alias numeric for multi-server bouncer presence. */
struct BounceAlias {
  char ba_numeric[6];       /**< Alias P10 numeric (YYXXX) */
  char ba_server[3];        /**< Server numeric hosting this alias (YY) */
  unsigned int ba_caps;     /**< Bouncer-relevant cap bitmask (BX_CAP_*).
                                 Updated via BX U caps=<hex>; consulted
                                 by sender to pick BX M vs BX E. */
  int ba_caps_known;        /**< 1 once a BX U caps= has been received
                                 for this alias.  0 means "fall back to
                                 IsMultiline link-level proxy" — needed
                                 because ba_caps == 0 is otherwise
                                 ambiguous (no relevant caps vs. no info
                                 received yet). */
  time_t ba_last_active;    /**< Per-alias last-activity timestamp.  Per
                                 redesign B.1 — primary's last_active
                                 lives on hs_last_active; aliases each
                                 carry their own last_active here.  Used
                                 as the "most-active" disambiguator in
                                 D.2 tiebreaker rules. */
  time_t ba_last_active_emitted; /**< Local bookkeeping on the alias's own
                                 server: the activity time the other
                                 servers were last told (the value of the
                                 last BX U la=; 0 none).  Not replicated. */
  char ba_active_profile[33]; /**< Phase 4 M4b: alias's active draft/persistence
                                   profile name (PERSISTENCE_PROFILE_NAME_MAX + NUL).
                                   Empty string resolves to "default" by the
                                   reconciler.  Replicated via BX U profile=<name>
                                   after BX C / on link-up burst.  Drives the
                                   network-membership reconciler's union math. */
};

/* BX_CAP_* — bouncer-relevant subset of client capabilities, sent
 * across S2S in the BX U caps= field as a hex bitmask.  Curated set
 * (rather than the full cli_active_own flagset) keeps S2S noise
 * bounded and gives forward-compat headroom for new bits.
 *
 * Both DRAFT_MULTILINE + BATCH are required for BX M to be useful:
 * multiline alone gives N PRIVMSGs without the wrapper, batch alone
 * has nothing to wrap. */
#define BX_CAP_DRAFT_MULTILINE 0x01
#define BX_CAP_BATCH           0x02
#define BX_CAP_ECHO_MESSAGE    0x04  /**< echo-message: the connection can display self-sourced messages (session echo) */
/* Future: 0x04 MSGTAGS, 0x08 LABELEDRESP, 0x10 ECHOMSG */

/** A single bouncer session.
 *
 * Each session represents one logical connection to the IRC network.
 * Sessions are stored in two hash tables: by token (for RESUME lookups)
 * and by account (for per-account enumeration and limits).
 */
struct BouncerSession {
  struct BouncerSession *hs_tnext;    /**< Next in token hash chain */
  struct BouncerSession *hs_anext;    /**< Next in account session list */
  struct BouncerSession **hs_aprev_p; /**< Prev pointer for O(1) removal */

  char hs_account[ACCOUNTLEN + 1];    /**< Owning account name */
  /** The Keycloak user the session belongs to, compact; "" = none known
   * (a session begun by an X3 login, a record from before the id was
   * kept).  Set at create and when a session without one adopts a
   * login's (the transition), persisted (bsr_kc_id), replicated by
   * BX U kcid=.  Never changed to a different id (user, 2026-10-23). */
  char hs_kc_id[ACCOUNT_ID_LEN + 1];
  char hs_sessid[BOUNCER_SESSID_LEN]; /**< Session ID — 22-char base64 of UUID v7 raw bytes (no padding) */
  char hs_token[BOUNCER_TOKEN_LEN+1]; /**< Session token (base64) */
  char hs_name[BOUNCER_NAME_LEN];     /**< User-assigned name */

  enum BouncerState hs_state;         /**< Current state */
  struct Client *hs_client;           /**< Connected client (ghost if HOLDING) */
  char hs_origin[NICKLEN + 1];        /**< Historical: server numeric that
                                       *   originally created this session.
                                       *   Per redesign C.1: NOT used for
                                       *   authorization or behavior.  Kept
                                       *   for debugging / audit value only.
                                       *   Authoritative replacement for
                                       *   "is this session local?" queries
                                       *   is session_has_local_holder()
                                       *   (Phase 3); "where is it held"
                                       *   is bounce_primary_server().  A
                                       *   split reads the origin only for
                                       *   a session with no primary. */
  char hs_ghost_numeric[6];           /**< Ghost client numeric during HOLDING */
  time_t hs_announced;                /**< When a peer's live BS C for a
                                       *   fresh session made this record --
                                       *   outside a burst, and not the BS X
                                       *   re-announce of an id kept apart
                                       *   -- until a BS A names its primary
                                       *   (0 otherwise): for
                                       *   BOUNCE_ANNOUNCED_WAIT seconds the
                                       *   chooser waits for that primary
                                       *   rather than reclaim the record as
                                       *   an orphan (W3 12c-2b fix round 3,
                                       *   I-1; carry Minor 3). */

  int hs_hold_override;               /**< -1=use default, 0=no hold, 1=hold */
  char hs_hold_reason[128];           /**< Why the last hold happened (the
                                       *   disconnect comment: "Ping timeout",
                                       *   "Read error: ...", a QUIT message,
                                       *   "WebSocket closed", ...).  In-memory
                                       *   diagnostic only -- NOT persisted to
                                       *   MDBX (a restart clears it; a crash
                                       *   restore sets "Server restarted");
                                       *   shown in /CHECK while held, and
                                       *   moved to hs_resume_reason by the
                                       *   revive or attach that ends the hold. */
  char hs_resume_reason[128];         /**< The hold reason of the hold the
                                       *   last revive or attach ended: the
                                       *   resume summary's "Previous
                                       *   disconnect" (bounce_last_hold_reason()). */

  struct BounceChannel hs_channels[BOUNCER_MAX_CHANNELS];
  int hs_chancount;

  /** Alias numerics for multi-server presence. */
  struct BounceAlias hs_aliases[BOUNCER_MAX_ALIASES];
  int hs_alias_count;

  int hs_promoting;                    /**< Nonzero during SQUIT promotion (suppresses alias sync) */
  int hs_enforced;                     /**< Phase 3: set when any connection on a
                                            CRFLAG_BOUNCER class attaches to (or creates)
                                            this session.  PERSISTENCE DETACH refuses while
                                            this is set — the class enforces persistence,
                                            so the user can't opt out.  Cleared when the
                                            session transitions to HELD (no live connection),
                                            so a subsequent non-enforced attach can detach
                                            a stale-enforced session. */

  int hs_effective_away;               /**< The session's away state: 0=present, 1=away,
                                            2=all-star.  Decided by the server of the
                                            primary; another server keeps what that
                                            server's AWAY said (W3 Task 16).  A
                                            connection's own state is its own
                                            (bounce_member_own_away()). */
  char hs_effective_away_msg[AWAYLEN + 1]; /**< Its away text ("*" for 2) */
  uint64_t hs_effective_away_ms;       /**< The time of the event the session's state
                                            was last shown with (its line's): an event
                                            newer than this is shown under its own msgid,
                                            any other line mints one (fix round 2).  In
                                            memory only (#20). */
  struct Client *hs_away_merge_link;   /**< The direct link whose merge lines this
                                            record's away decision waits on (its
                                            barrier PONG decides it once), or NULL
                                            (fix round 5).  In memory only; cleared
                                            when that link goes. */

  /* Session-anchored oper state.  Set when any session member runs
   * /OPER; cleared on /DEOPER.  Persisted in BounceSessionRecord so
   * the grant survives restart, and applied to the new primary on
   * revival / promote / demote.  The opername labels the grant for
   * audit; the actual privs are derived per-server from the local
   * O:line config at the time of inheritance.  Empty opername means
   * the session is not opered. */
  char hs_oper_name[NICKLEN + 1];
  time_t hs_oper_granted_at;
  /** The Keycloak user the stored grant was made for, compact: the
   * session's when an /OPER here recorded it (bounce_session_kc_id():
   * the user who is there), the "kcid=" word of the BS O that brought it
   * (else this record's OWN id then, hs_kc_id -- never a member's), the
   * id in the row at a restore; "" when the session's user was not
   * known.  Read only while hs_oper_name is set, and written by every
   * writer of it.  It is set where the grant is made and travels with
   * it: a BS O sent from here names it, not whoever the session answers
   * for now.  When the record takes a Keycloak id, a stored grant that
   * does not name that id is dropped (bounce_session_id_taken(), #309).
   * In memory only; the row keeps a grant only beside the id it was made
   * for (bounce_db_write()), so a restore can read it back from there. */
  char hs_oper_kc_id[ACCOUNT_ID_LEN + 1];
  /** A grant that names no Keycloak user (a BS O with no "kcid=" word)
   * is recorded only when it is newer than this.  Set when the record
   * takes its id -- that moment, or the dropped grant's own time when a
   * faster clock made that later -- and when a restore reads a record
   * with an id of its own (the restart's time: the earlier value is not
   * stored).  A grant that names nobody and is not newer was made before
   * this record's user was known: the one dropped here, stated again by
   * a server that was split away or by an /OPER that crossed the
   * adoption.  0: the record has no id of its own, or was made with one
   * (every grant is then recorded, as before).  In memory only. */
  time_t hs_oper_idless_after;
  /** 1 once the log has said that the stored row leaves this grant out
   * (bounce_db_write(): the grant's user is not the id the row names).
   * It is said once per decision, not at every write of the row: cleared
   * when a row keeps the grant and when there is none.  In memory only. */
  unsigned char hs_oper_unstored;
  /* The session's server notice mask.  close_connection() zeroes a
   * held socket's mask but leaves its modes, +s included, so
   * bounce_hold_client() keeps it here for the revive to give back;
   * persisted, it is what the oper grant restores after a restart in
   * place of the O:line default.  hs_snomask_known is 0 until one was
   * recorded (a session restored from a pre-v11 record). */
  unsigned int hs_snomask;
  int hs_snomask_known;
  /* The order of the mask's changes across servers (not persisted): a
   * Lamport stamp -- this server's clock, but past the last stamp seen --
   * taken at every change made here, and the server that made it.  BX K
   * carries both; a receiver keeps the later change, the lower server
   * numeric on a tie, so two servers changing it at once (an /OPER on an
   * alias and the O:line mask the primary's server derives for the +o it
   * relays) settle on the same mask. */
  time_t hs_snomask_ts;
  char hs_snomask_origin[3];

  /** Memory only: the server (YY) whose BS C last announced this session
   * "holding" while our record of it stayed as it was, and the serial of
   * the link that BS C came over (struct Server link_serial); "" when
   * none.  Cleared when that server announces the session otherwise (BS C
   * "active", an attach's BS A, its BS X); a later establishment of the
   * link has another serial.  The post-burst reconcile reads that
   * server's client under this session's id as its held copy, which
   * yields to a live one (BS C), so it never demotes a live primary of
   * ours into it. */
  char hs_peer_holding[3];
  unsigned long hs_peer_holding_serial;

  /** Memory only: the id another server (hs_peer_sessid_server, its YY)
   * announced this session under when ours beat it at BS C in a link
   * burst (the lower id of two of one account), and that server is to
   * take ours.  Its clients
   * keep the id their N carried on our side: a client of that server
   * under this id is in the session too (the post-burst reconcile, the
   * yield at BS A).  "" when none; cleared when our record takes another
   * id, and at a split by that server. */
  char hs_peer_sessid[BOUNCER_SESSID_LEN];
  char hs_peer_sessid_server[3];

  /** Memory only: what we last announced of this session (BS C) on one
   * link: that link's serial (struct Server link_serial), the state
   * ("holding" or not) and the id.  A record that follows the primary of
   * a session the peer then announces under another id ends with the id
   * the peer ends with, which it decides from what we announced
   * (bounce_follow_keeps_id).  One link at a time: the latest burst. */
  unsigned long hs_announced_serial;
  int hs_announced_holding;
  char hs_announced_sessid[BOUNCER_SESSID_LEN];

  /** Memory only: the device (full YYXXX) a promote of ours last handed
   * this session to, on another server; "" when none.  A BX X for that
   * client while it is our primary is its own exit crossing our BX P:
   * this server decides then (bounce_crossed_bxx_action()); a member's end
   * that crossed the promote is returned to it (bounce_bse_action()).
   * Written only by handoff_set(): set by that promote; cleared by every
   * other install of a primary (the checked install, an attach, a revive,
   * a ghost rebind, a transfer), by another server's BS D (it holds the
   * session) and by a BX P whose new face already left here (HOLD_OLD).
   * NOT cleared when our own primary goes held (bounce_hold_session()):
   * both readers require an ACTIVE record (W3 12c-4 fix 1). */
  char hs_handoff[6];
  /** Memory only: a member's end (BS E) that reached us after a promote of
   * ours had handed the session to the device behind its sender, which we
   * returned to that device's server (bounce_bse_action(): RETURN), noted
   * for the crossed path: if that device's own exit (BX X) crosses the
   * promote, the session ends here by this end -- its kind, its reason,
   * its side effects (BOUNCE_CROSSED_END_NOTED).  It belongs to the
   * hand-off it was noted under: every write of hs_handoff drops it
   * (handoff_set()), and so does the record's destroy.  A RESET-kind end
   * overrides any other (bounce_end_note_replaces()). */
  int hs_end_noted;
  enum bounce_member_end hs_end_note_how;
  char hs_end_note_reason[TOPICLEN + 1];
  /** Memory only: the numeric (full YYXXX) this record's primary had
   * before the handover that made the client in the slot its primary --
   * a promotion made here, or a BX P applied; "" when the primary came
   * any other way.  A device's server that had not read the handover
   * yet still names that numeric in its BX C: bxc_renumbered_primary()
   * reads such a line as naming the primary the session has now. */
  char hs_renumbered_from[6];
  /** Memory only, on the device's server: a BX P named as the session's
   * new face a device that had already left here (its exit crossed the
   * promote).  The old face, the primary, is kept until the holder
   * decides, and this is the face (full YYXXX) the line renumbered our
   * legacy links to; "" when none.  A later BX P from it moves the kept
   * primary to the device that takes over (and our legacy links with
   * it); the session's end, or the kept primary's leaving by another
   * way, retracts it toward them (a QUIT from it). */
  char hs_crossed_face[6];
  /** The kept primary's own numeric (full YYXXX), noted with
   * hs_crossed_face: the note acts only while that client is still the
   * record's primary (bounce_crossed_note_state()). */
  char hs_crossed_kept[6];
  /** When hs_crossed_face was noted: a holder that never decides (an
   * older build) lets the record end here after ORPHAN_WAIT_MAX. */
  time_t hs_crossed_at;

  /** Memory only, on a server that hosts neither client: the same-link
   * successor pair (bounce_successor_installed()).  hs_succ_new is the
   * client an N introduced under the nick of hs_succ_old, this record's
   * primary, both behind one link; the line that settles the two is
   * behind that N.  Both NULL when there is no pair; both cleared when
   * either client goes or the pair is settled. */
  struct Client *hs_succ_old;
  struct Client *hs_succ_new;

  int hs_dirty;                       /**< Session state changed, needs periodic persist */
  time_t hs_restore_deadline;         /**< Restore-pending expiry: a HOLDING ghost
                                           nothing claims must stop gating bursts. */
  int hs_restore_pending;             /**< Set in bounce_db_restore; cleared on first
                                           successful BX R reconciliation, on any client
                                           attach (revive/alias-create), or when a
                                           remote BX R declares us the loser.  Drives
                                           the burst reconcile pass — only restore-
                                           pending sessions emit BX R, and only
                                           restore-pending sessions yield to a remote
                                           winner. */

  time_t hs_created;                  /**< When session was created */
  time_t hs_last_active;              /**< Last activity timestamp */
  time_t hs_last_active_emitted;      /**< The primary's activity time the
                                           other servers were last told (the
                                           value of the last BX U la=, 0
                                           none); local bookkeeping */
  time_t hs_last_msg_time;            /**< Last PRIVMSG time (user idle baseline) */
  time_t hs_disconnect_time;          /**< When client disconnected (0=active) */
  unsigned int hs_attach_count;       /**< Number of times resumed from HOLDING */
  unsigned int hs_connect_count;      /**< Total connections (resumes + alias attaches) */
  time_t hs_total_active;             /**< Cumulative active time (seconds) */
  time_t hs_attach_time;              /**< When the primary last got a live
                                         socket (0 = none); the stretch
                                         hs_total_active accrues at hold */
  time_t hs_stated_attach_time;       /**< For a primary on another server:
                                         when its socket attached, as its
                                         own server stated it (the second
                                         word of BX U ta=).  Shown, never
                                         accrued (bounce_open_stretch_shown()) */
  char hs_stated_attach_for[8];       /**< The primary (full numeric) that
                                         statement was about */
  unsigned char hs_inputs_owed;       /**< Our copy took another server's
                                         primary by a yield: our figures
                                         (BX U cc=, ta=) are said after the
                                         line being handled
                                         (bounce_owe_hold_inputs()) */
  struct Timer hs_hold_timer;         /**< Expiry timer for HOLDING state */
  struct Timer hs_promote_timer;      /**< 0-tick deferred-promote timer
                                       *   (cross-server clean-QUIT path)
                                       *   — fires at next event-loop
                                       *   iteration, so a BX X for the
                                       *   chosen winner already read in
                                       *   this one is seen before we emit
                                       *   BX P (one still on the wire can
                                       *   cross it).  See
                                       *   bounce_schedule_cross_server_promote.
                                       */
  unsigned char hs_hold_brief;        /**< Set by the hold that a primary's
                                       *   disconnect took only so that a
                                       *   live device on another server
                                       *   could take over at the next tick
                                       *   (its hold preference is off): the
                                       *   hold has no time left
                                       *   (bounce_hold_remaining()), so with
                                       *   no device left its expiry ends
                                       *   the session at once.  Set or
                                       *   cleared wherever a session goes
                                       *   HOLDING; read only while it is. */

  /* Session-level aggregate counters (lifetime totals from dead connections) */
  uint64_t     hs_agg_sendB;         /**< Lifetime bytes sent (dead connections) */
  uint64_t     hs_agg_receiveB;      /**< Lifetime bytes received (dead connections) */
  unsigned int hs_agg_sendM;         /**< Lifetime messages sent (dead connections) */
  unsigned int hs_agg_receiveM;      /**< Lifetime messages received (dead connections) */

  /* Connection history (unique hosts, most recent first) */
  int hs_histcount;
  struct BounceConnHistory hs_history[BOUNCER_MAX_CONN_HISTORY];

  /* Legacy-face records: the first face (client) of this session our
   * burst introduced to each legacy (non-IRCv3-aware) peer.  Shown by
   * CHECK -b; a BX P swap of that face toward the peer records the new
   * numeric, and a retraction of it, or the peer's split, drops the
   * record.  The burst holds back no client: a legacy peer learns every
   * face of ours, as it learns every N we relay. */
  struct {
    char bli_peer[NICKLEN + 1];         /**< legacy peer's server numeric */
    char bli_face[6];                   /**< full YYXXX of introduced client */
  } hs_legacy_intros[BOUNCER_LEGACY_INTRO_MAX];
  int hs_legacy_intro_count;
};

/** Per-account session list for enumeration and limit enforcement. */
struct AccountSessions {
  struct AccountSessions *as_hnext;   /**< Hash chain */
  char as_account[ACCOUNTLEN + 1];    /**< Account name */
  struct BouncerSession *as_sessions; /**< Linked list of sessions */
  int as_count;                       /**< Number of sessions */
};

/*
 * Session registry API
 */

/** Initialize the bouncer session subsystem. */
extern void bounce_init(void);

/** Apply a runtime change to FEAT_BOUNCER_PERSIST_INTERVAL to the
 * dirty-persist timer.  No-op if the timer is not currently armed
 * (no dirty sessions); the next mark_session_dirty will pick up the
 * new interval via bounce_start_dirty_persist_timer. */
extern void bounce_dirty_persist_restart_timer(void);

/** Apply a runtime change to FEAT_BOUNCER_RESTORE_CRASH_WINDOW: this
 * start's settle mark for the crash-loop breaker is due at its start plus
 * the new window (now, if that has passed, or the window is 0).  No-op
 * for a start that restored nothing or has settled. */
extern void bounce_restore_crash_window_changed(void);

/** @a cptr's hold preference (+b, FLAG_BNC_HOLDPREF) changed with no mode
 * command behind it -- the account row (umode_sync_apply()) -- which ends
 * no session: its session's record stamp reads the preference.  Turned
 * on, the session is marked dirty; turned off, written at once (a record
 * still carrying the restart marker would bring it back held). */
extern void bounce_hold_pref_changed(struct Client *cptr, int on);

/** After a REHASH: every live session whose primary is ours is marked
 * dirty, so its record stamp is recomputed against the new class and
 * features (BOUNCER_ENABLE, BOUNCER_DEFAULT_HOLD, a bouncer class). */
extern void bounce_restamp_sessions(void);

/** Create a new session for an authenticated client.
 * @param[in] cptr Client creating the session.
 * @param[out] session Pointer to created session (on success).
 * @return 0 on success, -1 on error (limit reached, not authenticated, etc.)
 */
extern int bounce_create(struct Client *cptr, struct BouncerSession **session);

/** Look up a session by its token.
 * @param[in] token Session token string.
 * @return Session pointer, or NULL if not found/expired.
 */
extern struct BouncerSession *bounce_find_by_token(const char *token);

/** Look up sessions for an account.
 * @param[in] account Account name.
 * @return AccountSessions pointer, or NULL if no sessions.
 */
extern struct AccountSessions *bounce_find_by_account(const char *account);

/** The record @a saved, found by identity: when @a account still lists
 * that very record under the id @a sessid, the record; else NULL.  For a
 * caller that saved a record before something that can end it (an exit,
 * a session end) and acts on it after: it compares @a saved with each
 * listed record and never reads through it, and two records of one
 * account can share an id (a session kept apart after a split), so a
 * lookup by id alone could find the other.
 *
 * @param[in] account The record's account, saved with it.
 * @param[in] saved   The record as saved (never dereferenced).
 * @param[in] sessid  Its id, saved with it.
 * @return The record, or NULL when it is gone. */
extern struct BouncerSession *bounce_session_listed(const char *account,
                                                    const struct BouncerSession *saved,
                                                    const char *sessid);

/** What turning hold on would do for @a cptr, a client of ours (MODE +b,
 * BOUNCER SET HOLD on, PERSISTENCE SET ON; W3 12c-2b, design A): the
 * planner (bounce_hold_on_plan()) over the facts read here, the session
 * chosen as a fresh login of the account would choose it
 * (bounce_choose()).  It changes nothing but a session primary resolved
 * from its ghost numeric, as the chooser resolves it.  A refusal
 * (bounce_hold_on_refused()) leaves the hold off: its callers answer with
 * bounce_hold_on_fail() and set nothing (user decision U2). */
extern enum bounce_hold_on_plan bounce_hold_on_plan_for(struct Client *cptr);

/** What bounce_hold_on() did. */
enum bounce_hold_on_done {
  BOUNCE_HOLD_ON_NOTHING,  /**< no session change (a member) */
  BOUNCE_HOLD_ON_CREATED,  /**< a session was made (BS C, BS A) */
  BOUNCE_HOLD_ON_JOINED,   /**< the client joined the account's session */
  BOUNCE_HOLD_ON_FAILED,   /**< a create was planned and failed */
  BOUNCE_HOLD_ON_REFUSED   /**< refused only when acting (logged) */
};

/** Is @a session's primary the session's identity for a login of
 * Keycloak id @a kc_id: a user of the session's account, not an alias, of
 * that Keycloak id (a missing id never conflicts)?  0 with no primary.
 * The chooser reads it for every session (ruling W3-T12c-2b-f1b), and
 * register_user()'s revive tries check it: never a revive into, an alias
 * of or a join into another identity. */
extern int bounce_session_primary_is_identity(struct BouncerSession *session,
                                              const char *kc_id);

/** Turn hold on for @a cptr (W3 12c-2b): plan again and act -- the client
 * joins the account's session (its old face quits once everywhere, it
 * leaves its own channels (U1), it becomes a device of the session's
 * primary, and takes our own held ghost's slot at the next tick), or a
 * session is made when the account has none.  Another Keycloak user's
 * session is never ended here (ruling W3-T12c-2b-a): it refuses.  The
 * hold preference is the caller's.
 *
 * @param[in]  cptr        The client (ours, in no session to act).
 * @param[in]  tell_status A join tells the socket its persistence STATUS
 *                         (a caller that sends its own passes 0).
 * @param[out] out         The session joined or made, or NULL.
 * @return What was done. */
extern enum bounce_hold_on_done bounce_hold_on(struct Client *cptr,
                                               int tell_status,
                                               struct BouncerSession **out);

/** Answer a hold turned on that @a plan refuses: FAIL @a command with
 * registration's reject text for the same refusal, without the
 * disconnect (U2); a TLS-specific text for TLS; TRY_AGAIN for a deferral,
 * SESSION_UNREACHABLE for a state that does not pass by itself.  For
 * PERSISTENCE it is a WARN, never a FAIL (ruling W3-T12c-2b-f1a: the
 * caller then sends the unchanged STATUS). */
extern void bounce_hold_on_fail(struct Client *to, const char *command,
                                enum bounce_hold_on_plan plan,
                                const char *context);

/** M4b reconciler: test whether any profile across the account
 * (active or HOLD-sticky inactive) effectively wants `channel`.
 * Returns 0 immediately when the account is not held — under the
 * "non-held = not a bouncer session" semantic, profiles are
 * irrelevant for non-held accounts and the reconciler bails.
 *
 * When held, walks every profile defined for the account (via
 * persistence_profile_list) and consults the effective channel set
 * (inheritance-aware).  Any hit returns 1.
 *
 * @param[in] account Account name.
 * @param[in] channel Channel name.
 * @param[in] exclude_profile If non-NULL, this profile is skipped
 *                            in the walk — useful for the m_part
 *                            decision "would the union still want
 *                            the channel if my profile dropped it?"
 * @return 1 if the union contains `channel`, 0 otherwise.
 */
extern int bounce_account_wants_channel(const char *account,
                                         const char *channel,
                                         const char *exclude_profile);

/** M4b: visibility-membership update for an alias.  Adds or removes
 * the alias's CHFL_ALIAS membership for the channel locally and
 * broadcasts BX V to peers so their local replicas of the alias do
 * the same.  Used when a profile-level channel-list change should
 * affect specific aliases without disturbing the primary's
 * network-level membership.
 *
 * @param[in] alias_full Full YYXXX numeric of the alias.
 * @param[in] channel Channel name (must include leading prefix).
 * @param[in] add Non-zero to add CHFL_ALIAS membership; zero to remove.
 */
extern void bounce_visibility_membership(const char *alias_full,
                                          const char *channel,
                                          int add);

/** Walk every session known to this server and invoke a callback.
 * Callback must not destroy, rehash, or free the session being visited.
 * @param[in] cb   Callback invoked once per session.
 * @param[in] data Opaque pointer passed through to callback.
 */
/** Walk all sessions and drop alias entries whose ba_numeric does not
 * resolve to a live Client tagged IsBouncerAlias for the same account.
 * Call from end-of-burst to clean stale entries that accumulate when
 * peers restart, change numeric pool, or BX X cleanup is missed. */
extern void bounce_prune_stale_aliases(void);

/** Post-burst reconcile: detect multi-primary-same-session states
 * (e.g., a peer's primary for our session arrived during burst alongside
 * our own local primary) and merge them by demoting the newer to alias
 * of the older.  Called from end-of-burst once peer's N tokens are in
 * the hash so cli_session_id from ,S compact tags is observable.  Both
 * sides run the same algorithm on the same inputs → deterministic
 * convergence without coordination. */
extern void bounce_post_burst_reconcile(void);

/** Is any bouncer-relevant convergence work in flight that should
 * defer a newly-linked peer's burst-emit?  True iff any session has
 * hs_restore_pending OR any peer (other than exclude_peer) is IsBurst.
 * Called from server_estab to decide whether to gate the new peer's
 * burst, and from bounce_release_idle_gates to re-check gated peers. */
extern int bounce_convergence_pending(struct Client *exclude_peer);

/** Walk gated peers and release any whose convergence wait is now
 * complete.  Called event-driven from hs_restore_pending=0 sites and
 * from ClearBurst sites so the gate releases as soon as the wait is
 * over, rather than running the 1-second timer fallback to expiry. */
extern void bounce_release_idle_gates(void);

/** Run bounce_release_idle_gates() at the next timer run, not now.  For a
 * convergence that completes while a server line is handled (a same-nick
 * decision in m_nick): a released gate runs server_finish_burst, whose N
 * lines must not read the line's tags.  Idempotent until it runs. */
extern void bounce_schedule_gate_release(void);

/** Does a link that can carry a BS C (an IRCv3-aware link) have unread
 * inbound bytes (kernel recvbuf or parsed-but-unprocessed dbuf)?  Returns
 * the first such link, or NULL.  Used by bounce_auto_resume to avoid
 * creating a parallel primary when peer might be in the middle of
 * broadcasting BS C for the very session this account is about to attach
 * to (steady-state BS C race).  A legacy link never counts: no BS C comes
 * over it. */
extern struct Client *bounce_peer_has_inbound_data(void);

extern void bounce_walk_sessions(void (*cb)(struct BouncerSession *,
                                            void *),
                                 void *data);

/** Sync alias join: when primary joins a channel, add local aliases.
 * Called from add_user_to_channel() for non-alias members.
 * @param[in] chptr Channel the primary just joined.
 * @param[in] who   The primary client.
 */
extern void bounce_sync_alias_join(struct Channel *chptr, struct Client *who);
/** Non-zero while the caller of bounce_sync_alias_join() tells the local
 * devices it files itself, so the mirror sends them no JOIN/TOPIC/NAMES
 * of its own: joinbuf_join() around its add_user_to_channel(), whose own
 * fan-out carries the JOIN it handles; and the return of the devices a
 * +Z kept out (channel.c), which names each JOIN after its own event
 * (bounce_alias_join_echo()). */
extern void bounce_alias_join_echo_quiet(int quiet);
/** What a device of ours is sent when it is filed into a channel its
 * primary is in: the JOIN under its own face, the topic, its read marker
 * and NAMES (unless it asked for none).
 * @param[in] alias The device, a client of ours.
 * @param[in] chptr The channel it is now in.
 * @param[in] msgid The JOIN's msgid, or NULL for none.
 * @param[in] ms    The JOIN's time (epoch ms), or 0 for the clock's.
 * The mirror passes the primary's own JOIN (it runs at that JOIN); a
 * device filed later by an event of its own gets that event's. */
extern void bounce_alias_join_echo(struct Client *alias, struct Channel *chptr,
                                   const char *msgid, uint64_t ms);

/** Sync alias part: when primary leaves a channel, remove local aliases.
 * Called from remove_user_from_channel() for non-alias members.
 * @param[in] chptr Channel the primary is leaving.
 * @param[in] who   The primary client.
 */
extern void bounce_sync_alias_part(struct Channel *chptr, struct Client *who);

/** Sync channel mode flags (op/halfop/voice) from primary to all aliases.
 * Called after a primary's channel membership status changes.
 */
extern void bounce_sync_alias_chanmodes(struct Channel *chptr, struct Client *primary);

/** Send post-join replies (TOPIC/MARKREAD/NAMES) to local aliases after JOIN echo. */
extern void bounce_send_alias_join_replies(struct Channel *chptr, struct Client *who);

/** Forward a PM/NOTICE to all aliases of the target bouncer primary,
 * under the message's own msgid and time; each alias gets one copy
 * network-wide (see bouncer_session.c).
 * @param[in] from        The original sender, never rewritten to its
 *                        session primary.
 * @param[in] target      Target client (primary).
 * @param[in] inbound     Server link the message arrived on, NULL if local.
 * @param[in] cmd         Long command name (MSG_PRIVATE or MSG_NOTICE).
 * @param[in] tok         Short command token (TOK_PRIVATE or TOK_NOTICE).
 * @param[in] text        Message text.
 * @param[in] msgid       The message's msgid (NULL or empty if none).
 * @param[in] event_ms    The message's time, in epoch milliseconds.
 * @param[in] client_tags The sender's client-only tags, or NULL.
 */
extern void bounce_forward_pm_to_aliases(struct Client *from,
    struct Client *target, struct Client *inbound,
    const char *cmd, const char *tok, const char *text,
    const char *msgid, uint64_t event_ms, const char *client_tags);

/** Remove an alias from its session replica's hs_aliases[].
 * Safe to call even if the alias is not found (no-op).
 * Uses the alias's own account (not primary's) to avoid use-after-free.
 * @param[in] alias The alias client being destroyed.
 */
extern void bounce_alias_untrack(struct Client *alias);

/** Free any BX M (multiline alias echo) batches buffered against \a link.
 * Called from exit_one_client when a directly-connected server exits,
 * so partially-accumulated batches whose terminating BX M- token will
 * never arrive don't leak their slots in s2s_bxm_batches[].
 */
extern void s2s_bxm_cleanup_link(struct Client *link);

/** Free any deferred BX subcommands pinned to a dying server link.
 * Called from exit_one_client.  Matches entries whose original cptr
 * (incoming link) or sptr (message-source server) numeric corresponds
 * to the exiting server; they couldn't be replayed correctly anyway
 * since the source is gone. */
extern void pending_bx_cleanup_link(struct Client *link);

/* bounce_emit_burst_reconciles + BX R/F/J handlers retired in Phase 5
 * — convergence runs at-N-time per redesign D.1/D.3 with deterministic
 * tiebreaker, no coordination protocol. */

/** Broadcast a BX U caps=<hex> message to all servers when a local
 * bouncer-session client's cap state changes.  Called from m_cap.c's
 * cap_req / cap_ack / cap_clear right after
 * bounce_recompute_session_caps.  Returns silently if the client
 * isn't part of a bouncer session.  Receivers update the matching
 * BounceAlias->ba_caps so the sender of a future BX M can decide
 * BX M vs BX E based on the alias's actual cap state instead of
 * the link-level IsMultiline proxy. */
extern void bounce_emit_alias_caps(struct Client *cptr);

/** Broadcast BX U identity updates to all aliases when primary changes.
 * Session identity fields only (realname, host, fakehost, username,
 * account) -- never caps, aw or la, which have emitters of their own.
 * This server's own copy of each alias (a local connection or a replica of
 * another server's) is updated directly; every other server gets
 * `BX U <alias> :<field>=<value>`, the value trailing (1.8; any new BX U
 * field must be sent trailing).
 * @param[in] primary The primary client whose identity changed.
 * @param[in] field   Field name (host, realname, fakehost, etc.).
 * @param[in] value   New value for the field.
 */
extern void bounce_emit_alias_update(struct Client *primary,
    const char *field, const char *value);

/** Whether the session mode mirror (bounce_sync_session_umodes /
 * bounce_copy_umodes) carries mode flag @a flag (an enum Flag) from a
 * session's source to its other members (umode_sync_flags[]).  A
 * mode-synced account row (metadata_account_apply_memory) sets a flag the
 * mirror does not carry on a session device itself, silently.
 * @return 1 if mirrored, 0 if not.
 */
extern int bounce_umode_flag_synced(int flag);

/** Synchronize user mode flags from a primary to all its aliases.
 * Call after mode changes on the primary so aliases stay in sync.
 * @param[in] primary The primary client whose modes changed.
 */
struct Flags;
/** Copy @a source's user modes (and privileges, snomask) to the other
 * members of its session and tell each local one what changed for it.
 * @param[in] source        The member whose modes changed.
 * @param[in] source_before Its flags before the change, to tell it too
 *                          when it is not @a told; NULL not to.
 * @param[in] told          The connection the change was already echoed
 *                          to (set_user_mode's cptr), or NULL. */
extern void bounce_sync_session_umodes(struct Client *source,
                                       const struct Flags *source_before,
                                       struct Client *told);
/** Send the session's server notice mask to its members on other servers
 * again, under a newer stamp, after @a member's /OPER was announced: sent
 * before the +o it was cut down to a non-oper's there. */
extern void bounce_session_snomask_again(struct Client *member);
/** The oper privileges of session member @a member changed on this server
 * without a mode change (a PRIVS line named it): give every device of its
 * session the primary's list, as the mode mirror does at a mode change.
 * A no-op for a client that is in no session. */
extern void bounce_member_privs_changed(struct Client *member);
/** bounce_sync_session_umodes(), with one more connection copied but not
 * told: @a untold, a connection still in its registration burst, which
 * hears its modes once, from its sign-on mode line (send_umode_signon()).
 * NULL: as bounce_sync_session_umodes(). */
extern void bounce_sync_session_umodes_butone(struct Client *source,
                                              const struct Flags *source_before,
                                              struct Client *told,
                                              struct Client *untold);
extern void bounce_sync_session_snomask(struct Client *source);
extern void bounce_sync_alias_identity(struct Client *primary);

/** Echo an outgoing PM/NOTICE to all other members of the sender's session.
 * @param[in] sender  Client that sent the PM (primary or alias).
 * @param[in] target  PM recipient (external user).
 * @param[in] cmd     Long command name (e.g. "PRIVMSG").
 * @param[in] tok     Short command token (e.g. "P").
 * @param[in] text    Message text.
 * @param[in] msgid   Message ID for the BX E copies (may be NULL or empty);
 *                    local members are tagged from the armed event (see
 *                    the definition).
 * @param[in] event_ms The message's time (epoch ms), for the BX E tag region.
 * @param[in] client_tags Sender's client-only tags, or NULL (see the definition).
 */
extern void bounce_echo_pm_to_session(struct Client *sender,
    struct Client *target, const char *cmd, const char *tok,
    const char *text, const char *msgid, uint64_t event_ms,
    const char *client_tags);

/** Prepare bouncer sessions for SQUIT promotion.
 * Called BEFORE exit_downlinks(). Marks the sessions whose primary is a
 * client of the departing server or of a server behind it (by origin
 * only for a session with no primary), and removes their roster entries
 * for aliases behind it.
 * @param[in] server The departing server.
 */
extern void bounce_prepare_squit_promotions(struct Client *server);

/** Execute SQUIT promotions for bouncer sessions.
 * Called AFTER exit_downlinks(). Promotes winning aliases,
 * restores mode flags, broadcasts BX P + BS T.
 * @param[in] server The departing server.
 */
extern void bounce_execute_squit_promotions(struct Client *server);

/** Promote an alias to primary for a bouncer session.
 * Used by disconnect handlers and SQUIT promotion.
 * @param[in] session Session whose primary is departing.
 * @return 0 on success, -1 if no aliases available.
 */
/** Promote an alias to primary for a bouncer session.
 *
 * @param[in] session     Session whose primary is departing.
 * @param[in] local_only  When non-zero, only promote if a local-server
 *                        alias is available.  Returns -1 without
 *                        broadcasting BX P if every alias is on a
 *                        remote server.  Used by the immediate promote
 *                        of bounce_promote_or_hold() — for the
 *                        cross-server case (only remote aliases) it
 *                        holds and promotes at the next tick instead,
 *                        so we don't broadcast a BX P that could race a
 *                        concurrent BX X from the alias's home server.
 * @return 0 on success, -1 if no eligible alias (the caller holds, or
 *         ends the session).
 */
extern int bounce_promote_alias(struct BouncerSession *session,
                                int local_only);

/** Schedule a cross-server alias promotion for the next event-loop
 * tick.  Used by bounce_promote_or_hold() after the hold when every live
 * device of the session is on a remote server: we don't promote inline
 * (would race a concurrent BX X from the alias's home server), but we
 * don't want to wait for hold-expire either.  A 0-tick `TT_RELATIVE`
 * timer fires after the current tick's I/O is dispatched, so a BX X
 * for the chosen winner that this server has already read lands first.
 * One still on the wire is not waited for: it can cross the BX P within
 * about two one-way link latencies (a device dropping together with its
 * primary).  The cross is narrowed, not closed; both ends log it (a BX P
 * naming a device the receiver no longer knows; a BX X removing a
 * session primary that is not an alias).
 * The timer callback re-evaluates the alias list and either runs
 * `bounce_promote_alias(session, 0)` (any alias of the session's own
 * copy, including remote) or leaves the session HOLDING for the regular
 * hold-expire path if no live alias remains (a brief hold, taken with
 * the hold preference off, expires at once and ends the session).
 *
 * Idempotent: a second call before the timer fires is a no-op.
 *
 * @param[in] session Session in BOUNCE_HOLDING state with at least
 *                    one (remote) alias entry.
 */
extern void bounce_schedule_cross_server_promote(struct BouncerSession *session);

/** What a session primary's disconnect does: one path for a QUIT, a
 * socket that died (EOF, a read or write error, a sendQ overflow) and a
 * WebSocket close.  Asked before the client exits; the rule is
 * bounce_disconnect_action().
 *
 * A live device of the session's own copy takes over first: one on this
 * server at once (bounce_promote_alias(session, 1)), else one elsewhere
 * after a hold and a promote at the next tick
 * (bounce_schedule_cross_server_promote(), which does not close a cross
 * with that device's own BX X still on the wire) -- with the hold preference
 * off as well, when that hold is brief and ends the session if no device
 * is left at the tick.  With no device, the preference decides: hold, or
 * exit.  The hold's other guards (not KILLed, still logged in, the
 * bouncer on, a local user, the primary of an ACTIVE session) stand for
 * the promote too.
 *
 * @param[in] cptr   The departing client.
 * @param[in] reason Why it went (kept as the hold reason, never put in the
 *                   realname).
 * @return 1 when a device here took over: the caller exits @a cptr
 *         normally (its channels are already left, BX P and BS T sent);
 *         0 when @a cptr is held (the caller keeps it); -1 when the
 *         caller exits it as it would without a session.
 */
extern int bounce_promote_or_hold(struct Client *cptr, const char *reason);

/** Before a forced exit of @a victim, a client of ours: act for the
 * session it carries (bounce_forced_exit_action(); user, 2026-10-27:
 * bans end the session, faults promote).
 *
 *  - A fault (a flood, a WebSocket error, a full buffer) on a session
 *    primary goes through the disconnect rule (bounce_promote_or_hold()):
 *    another device takes over, else the session holds or ends by its
 *    preference.
 *  - Enforcement (a G-, K- or Z-line, a banned client version, a quit
 *    services forced) ends the whole session first, the way a KILL does
 *    (bounce_kill_session(): every device, everywhere, then BS X); the
 *    caller's exit then sends the usual QUIT -- no FLAG_KILLED, which
 *    would suppress it.  On a device whose primary is ours, the primary
 *    exits too, with the same reason.  A primary on another server is
 *    that server's to exit (a remote exit splits the network): the
 *    device goes here, and the end goes to the primary's server as a
 *    RESET-kind member end with the ban's reason (bounce_member_end()),
 *    which ends the whole session there.  Toward a server that would
 *    drop that line, only the device goes.
 *
 * @a cptr, the connection being handled, is never exited here: a device
 * of the ended session that is @a cptr is left to the orphan sweep.  It
 * is read (MyConnect), so a ban loop that has already exited it (an
 * oper's own G-, Z- or K-line matched it; exit_client() returned
 * CPTR_KILLED) passes NULL for every later match.
 *
 * @param[in] cptr    The connection being handled (exit_client()'s cptr),
 *                    or NULL when it has gone.
 * @param[in] victim  The client being forced off.
 * @param[in] why     Why.
 * @param[in] comment The exit comment (the hold reason of a held fault).
 * @return 1 when @a victim was held (its socket is closed; the caller
 *         must not exit it: CPTR_KILLED when it is @a cptr), else 0: the
 *         caller exits it as usual.
 */
extern int bounce_forced_exit(struct Client *cptr, struct Client *victim,
                              enum bounce_forced_exit why,
                              const char *comment);

/** Attach a client to an existing session (resume): @a cptr becomes the
 * session's live primary; a held ghost of ours gives it its channels and
 * leaves (only after the record names @a cptr, so the ghost's exit ends
 * nothing: W3 Task 11, register row 346).  Every refusal changes nothing.
 * @param[in] session Session to attach to.
 * @param[in] cptr Client to attach.
 * @param[in] announce Non-zero when @a cptr is already on the network (a
 *            BOUNCER RESUME): the attach's BS A goes out here, before a
 *            held ghost leaves, so no other server reads that ghost's QUIT
 *            while its copy still names it.  Zero for a registering client
 *            (its N is not out yet): the caller announces it.
 * @return 0 on success; -2 when the session is held on another server
 *         (bounce_held_elsewhere(); never for an ACTIVE record, so never
 *         for the registration's orphan reclaim, nor for our own held
 *         ghost); -1 on any other refusal (already attached, a plaintext
 *         client and a ghost in a +Z channel, the account or Keycloak
 *         check).
 */
extern int bounce_attach(struct BouncerSession *session, struct Client *cptr,
                         int announce);

/** Whether @a session is held on another server: HOLDING here while its
 * ghost is not ours -- a client of another server, or a numeric the holder
 * announced that names another server.  Only that server can hand the
 * session over (a login there, by SASL).
 * @param[in] session The session.
 * @return The holder's server name (or "another server" when its server is
 *         not known here), or NULL when the session is not held elsewhere.
 */
extern const char *bounce_held_elsewhere(struct BouncerSession *session);

/** Whether @a c already belongs to a session here: it is an alias, or a
 * record names it as its primary or lists it on its roster.  A BOUNCER
 * RESUME from such a client is refused (W3 Task 11 fix 1, M-2).
 * @param[in] c The client.
 * @return Non-zero when it belongs to one.
 */
extern int bounce_client_in_session(struct Client *c);

/** The quit reason of a session a services rename ended: a held ghost's,
 * and its devices'. */
#define BOUNCE_RENAME_END_REASON "Session ended: its account was renamed"

/** Services renamed @a c's account (an "AC <user> M <new>" from a server
 * that is not the user's own: X3's RENAME): @a c already carries the new
 * name, @a old_account is the one it had.  A session is filed under the
 * account it was made with and found through its members' current
 * account, so a renamed primary is lost to its own session (#280); and
 * account names are not reused and renames not offered to users.  So the
 * session does not follow the name: it ends.
 *
 * Only on the primary's server, and only for a primary (services never
 * name a device): every session filed under @a old_account whose primary
 * is @a c ends here the way BOUNCER DISCONNECT ends one -- its devices
 * leave, "BS X <old account> <sessid>" tells every server (which ends its
 * copy and its devices there), the record goes -- and a live @a c carries
 * on under the new name, in no session, with a session id of its own.  A
 * held ghost has no connection to carry on with: its session ends and the
 * caller exits the ghost once it has relayed the change (as after an AC
 * U).  Nothing new goes on the wire.  A later login under the new name
 * finds no session and starts one.
 *
 * Not covered: a rename the holder never sees.  A holder on an older
 * build applies it and ends nothing: the session stays filed under the
 * former name with a primary that no longer finds it, as before.  A
 * holder the line does not reach (a split, the burst gate) keeps its
 * session whole under the former name, while on the servers the line did
 * reach the primary carries the new one and no longer finds its session
 * through it (the devices keep the former name everywhere: nothing
 * renames them).  Services that send no line rename nothing.
 * @param[in] c           The renamed client.
 * @param[in] old_account Its former account.
 * @return 1 when @a c is a held ghost of ours whose session ended: the
 *         caller exits it (ClearBouncerHold() first).  Else 0. */
extern int bounce_account_renamed(struct Client *c, const char *old_account);

/** Detach a client from its session (disconnect, entering HOLDING).
 * @param[in] session Session to detach.
 * @return 0 on success.
 */
extern time_t bounce_hold_remaining(struct BouncerSession *session);

/** Destroy a session entirely.
 * @param[in] session Session to destroy.
 */
extern void bounce_destroy(struct BouncerSession *session);

/** A member (or an oper) ends @a session (enum bounce_member_end):
 * BOUNCER DISCONNECT, which leaves a live primary connected outside the
 * session; the hold turned off (BOUNCER SET HOLD off, PERSISTENCE SET OFF,
 * MODE -b), which also writes the hold preference 0; PERSISTENCE DETACH,
 * which also forgets the account's webpush subscriptions and which the
 * holder refuses while a connection there on a class that enforces
 * persistence holds the session (bounce_end_refused()); BOUNCER RESET,
 * ORESET or a ban, which take every connection.
 *
 * The side effects (bounce_end_side_effects()) are the caller's to apply,
 * before this call, only when bounce_member_end_route() says the end is
 * not carried (bounce_end_asker_applies()); a carried end's are applied
 * by the holder when it accepts it, so a refused or lost end writes
 * nothing.
 *
 * Only the holder ends a session (bounce_end_route()).  When the
 * session's primary is ours, or there is none, it ends here: the record
 * and every copy of it (BS X, whose receivers end the session's devices
 * there), every device of ours that follows the primary (a device cannot
 * carry on outside a session), and the primary as bounce_end_primary()
 * says.  When the primary is another server's, the end goes to that
 * server (BS E) and nothing changes here until it decides; a server on
 * the way that would drop the line gets our copy's end instead (BS X).
 *
 * A live connection being handled (@a cptr) is never exited here: a
 * device of the session that asked is left with no primary, for the
 * orphan sweep (or for its own command, as RESET exits its caller last);
 * a primary that asked carries on.  A held ghost named as @a cptr is not
 * spared: it has no connection to carry on with and leaves with its
 * session (bounce_end_primary(); services' SVSMODE -b names the ghost
 * itself), so a caller that still uses @a cptr runs the end only once it
 * is done with it (set_user_mode() runs a -b's end last).  A local
 * primary and @a caller that carry on take a session id of their own, as
 * does a device left for the sweep: the ended session's id would make the
 * session-id hint stamp it on their N, and a peer would take a client in
 * no session for a member (its rebind and its post-burst merge match on
 * that id).
 *
 * @param[in] session The session to end; freed here unless the end is
 *                    carried to its holder.
 * @param[in] caller  The client that asked, or NULL.
 * @param[in] cptr    The connection being handled, or NULL.
 * @param[in] how     The kind of end.
 * @param[in] reason  Why (the quit of what a RESET-kind end exits), or
 *                    NULL for "Bouncer session ended".
 * @return Where the end was decided.
 */
extern enum bounce_end_route bounce_member_end(struct BouncerSession *session,
                                               struct Client *caller,
                                               struct Client *cptr,
                                               enum bounce_member_end how,
                                               const char *reason);

/** Where a member's end of @a session would be decided
 * (bounce_end_route()), without ending anything: the caller of
 * bounce_member_end() asks first, to know whether the end's side effects
 * are its own to apply.  It may install the record's primary, as the end
 * itself would: a record that knows it only by an announced ghost numeric
 * has it resolved first. */
extern enum bounce_end_route bounce_member_end_route(struct BouncerSession *session);

/** Force-destroy a session because its primary was network-KILLed
 * (invariant #12: KILL ends the whole session).  Exits every alias
 * with the provided comment, broadcasts BS X for peer cleanup, then
 * calls bounce_destroy.  Every other record that names the same primary
 * (left by a split) ends with it.
 *
 * Used by m_kill.c to plug the FLAG_KILLED gap for local-cptr-local-
 * victim KILLs, where m_kill skips FLAG_KILLED so the existing
 * FLAG_KILLED-gated cleanup in exit_one_client doesn't fire.
 *
 * Callers must NOT touch the session pointer after this returns
 * (it is freed by bounce_destroy).
 *
 * @param[in] session Session to kill-destroy.  Must be non-NULL.
 * @param[in] comment KILL reason text for alias exits; defaulted to
 *                    "Session killed" if NULL or empty.
 */
extern void bounce_kill_session(struct BouncerSession *session,
                                const char *comment);

/** End a held session whose Keycloak account was replaced, and its ghost:
 * this record alone.  Another record that names the ghost can have devices
 * in use, and is left to the ghost's exit. */
extern void bounce_end_replaced_session(struct BouncerSession *session);

/** Does @a c, a connection of ours, end with @a s: is it the primary, or a
 * device of a session with that primary?  Not a device left from an earlier
 * session, which only still points at the primary. */
extern int bounce_ends_with(struct BouncerSession *s, struct Client *c);

/** Before a KILL of @a victim by @a killer, the client whose KILL line is
 * being handled: when @a killer is a device of ours in the session whose
 * primary @a victim is (bounce_kill_takes_killer(): an opered device
 * KILLing its own nick), take it off that session's roster, so the
 * session's end under the KILL -- bounce_kill_session() for a primary of
 * ours, exit_one_client()'s KILLED cascade for another server's -- does
 * not exit (free) it mid-command (race survey #8, 2026-11-06).  The
 * caller then exits @a killer itself, last, after the victim: the KILL
 * ends the whole session (#12), its KILLer included.
 *
 * @param[in] killer The KILLer (do_kill()'s sptr).
 * @param[in] victim The client being KILLed.
 * @return 1 when @a killer was taken off the roster and must be exited
 *         last by the caller, else 0 (nothing changed).
 */
extern int bounce_kill_spare_killer(struct Client *killer,
                                    struct Client *victim);

/** A device (alias) of a session is being exited under a KILL
 * (FLAG_KILLED: a server KILL of its numeric): the KILL ends the whole
 * session (#6, #12).  When the session's primary is ours and not already
 * leaving (bounce_device_kill_action()), the device leaves every roster
 * (F-CN2), the session ends here (bounce_kill_session(): every other
 * device, everywhere, BS X, the record) and the primary exits with its
 * QUIT toward every link -- never under FLAG_KILLED, which would leave it
 * on every other server, since the KILL on the wire named the device only
 * (race survey #8, section 3).  A primary on another server is left to
 * the relayed KILL, which reaches its server.  Called from
 * exit_one_client()'s alias branch, while the device is being torn down.
 *
 * @param[in] device  The KILLed device.
 * @param[in] comment Its exit comment (the KILL's reason), passed on to
 *                    the session's other members and its primary.
 */
extern void bounce_device_killed(struct Client *device, const char *comment);

/** Retire a held session of ours: end it (its own copy's aliases, BS X
 * toward the aware links) and then exit its ghost (BX X toward the aware
 * links, a Q toward the legacy ones).  Unlike a KILL, a retire never
 * exits another copy's device on the roster (bounce_session_end_exits()):
 * that device follows its own copy's primary, which carries on.  The
 * caller makes sure nothing of our copy is live (bounce_session_held):
 * its aliases would be exited.  BS C's convergence and a same-nick
 * meeting at N time both retire through here.
 *
 * @param[in] s      The session; NULL for a ghost no session names (only
 *                   the ghost exits).  Freed on return.
 * @param[in] ghost  The held ghost; NULL takes s's primary slot.  Only a
 *                   held ghost of ours (MyConnect, IsBouncerHold) is
 *                   exited: another server's client in the slot is its
 *                   holder's to end (B-2).
 * @param[in] link   The link being handled (exit_client's cptr).
 * @param[in] reason The exit reason; NULL or empty: "Bouncer session moved".
 */
extern void bounce_retire_held_session(struct BouncerSession *s,
                                       struct Client *ghost,
                                       struct Client *link,
                                       const char *reason);

/** Set the S2S sessid override for an outgoing N introduction so that
 * bouncer-aware peers receive the session-identity hint via the
 * compact-tag ,S segment (per redesign A.2).
 *
 * A session member (primary, held ghost, roster alias) carries its
 * session's hs_sessid; any other client its own cli_session_id, as does
 * a client two sessions name as their primary.  The session is the one
 * bounce_session_of_primary() finds, and for a client of ours with an
 * account the hold mark (,H) is stamped beside it from the same lookup.
 * The override auto-clears after format_s2s_tags_with_client consumes it
 * during the next sendcmdto_* call.
 *
 * @param[in] cptr Client about to be N-introduced.
 * @return The hold mark staged beside the id (BOUNCE_HOLD_MARK_*), or 0
 *         when none is (not our client, no account, no id).
 */
extern char bounce_set_n_sessid_hint(struct Client *cptr);

/** May the hold mark (compact-tag ,H) on an N introduced by @a home be
 * trusted?  Yes when every server on the path from @a home to us
 * announces SERVER flag H, and so do we: our SERVER line to the link the
 * path arrives on announced it (the announcement the far end judges us
 * by), and we still send marks (P10_MESSAGE_TAGS on).  Both ends of the
 * path are included, so two servers trust each other's marks or neither
 * does: exact for a direct link; multi-hop and runtime-toggle residuals
 * are registered.  The rule itself is bounce_hold_marks_trusted_path()
 * (bouncer_wire.h); this walks the path for it.  A server that does not stamp
 * marks, or does not relay them, leaves the state of the clients behind
 * it unknown (bounce_nick_side_from_mark, bouncer_converge.h).
 *
 * @param[in] home The N's source server (the client's home); never &me,
 *                 whose clients' N are not incoming (0).
 * @return 1 if trusted, else 0.
 */
extern int bounce_hold_marks_trusted(struct Client *home);

/** Record that our burst N for our client @a c went to @a link carrying
 * hold mark @a mark (a link that trusts our marks). */
extern void bounce_note_burst_stamp(struct Client *c, struct Client *link,
                                    char mark);

/** The hold mark our burst N for our client @a c carried to @a link,
 * while that link is still bursting to us: the facts its server reads
 * about @a c for a same-nick verdict on the N it sends us.  While our
 * burst to the link is still held back (gated) it has carried nothing
 * yet: then this is the mark a refusal pinned
 * (bounce_pin_burst_stamp()), which the burst will state.  0 when not
 * known (no such N and nothing pinned, another link's, the link's burst
 * over): the caller reads @a c as it is now. */
extern char bounce_burst_stamp_for(struct Client *c, struct Client *link);

/** We keep our client @a c against an N from @a link while our own burst
 * to that link is still held back (gated), deciding from @a mark: pin
 * it.
 *
 * The server behind the link will read @a c from the mark our burst
 * states, when the gate opens, and decide the same meeting on its side.
 * It yields only if it reads what we decided from.  Between the refusal
 * and the burst @a c's socket can drop: stated as the held ghost it is
 * by then, it loses to the other end's live client, which keeps too, and
 * each side has a client the other does not.  So the burst states the
 * pinned mark (bounce_set_burst_n_hint()), and until then any other N of
 * that link is decided from it too (bounce_burst_stamp_for()).
 *
 * Kept only for a client of ours, a link that is gated, and a refusal
 * decided as a live primary (BOUNCE_HOLD_MARK_PRIMARY); the first one of
 * an establishment of the link stands.  A refusal decided as a held
 * ghost is not kept: it was against another held ghost, which yields to
 * our client revived as well, so the burst states that client as it is
 * -- a mark that still said "held" would leave the other end holding a
 * session whose user is back.
 *
 * @param[in] c    Our client, kept.
 * @param[in] link The gated server link the refused N came over.
 * @param[in] mark The hold mark (BOUNCE_HOLD_MARK_*) we decided from.
 */
extern void bounce_pin_burst_stamp(struct Client *c, struct Client *link,
                                   char mark);

/** Stage the session id (,S) and the hold mark (,H) for the N a link
 * burst to @a link sends for @a acptr: bounce_set_n_sessid_hint().
 *
 * A client of ours: the caller keeps the mark staged
 * (bounce_note_burst_stamp()); where we kept it as a live primary
 * against an N of this link while this burst was held back, and it is a
 * held ghost by now, the mark staged is the live one that was decided
 * from (bounce_pin_burst_stamp()).  A client of another server gets no mark
 * -- only its own server knows its state, and what that server stamped
 * at its N is not known now -- and the server on @a link reads it as a
 * client nobody vouches for.  What is kept for it is that this
 * establishment of @a link met it by our burst (one link at a time: a
 * later burst to another link replaces it), which bounce_relay_meets()
 * asks.
 *
 * @param[in] acptr The client about to be introduced.
 * @param[in] link  The link the burst goes to.
 * @return The hold mark staged, or 0 when none is.
 */
extern char bounce_set_burst_n_hint(struct Client *acptr, struct Client *link);

/** Generate a UUID v7 session ID and write its 22-char base64 form
 * (followed by nul) to @a buf.  Exposed so list.c can mint a per-Client
 * session ID at make_client time; bouncer-session adoption reuses the
 * Client's value rather than minting independently.
 *
 * @param[out] buf Buffer of at least 23 bytes (typically sized to
 *                 BOUNCER_SESSID_LEN / S2S_SESSID_BUFSIZE).
 */
extern void generate_sessid(char *buf);

/** Purge per-Client ephemeral session-scoped state on exit.
 *
 * Hook called once from exit_one_client() during teardown.  Ephemeral
 * subsystems (CHATHISTORY PM ring, READ_MARKER session table, etc.)
 * each register their cleanup here as those phases land.  Bouncer-
 * backed clients have their persistent state owned by the bouncer
 * record; each subsystem short-circuits in that case based on its
 * own key.  The PM ring is the exception: it is the connection's, with
 * an account or without (chathistory_ephemeral.h), and is freed for
 * every client -- here, and where a Client loses its socket without
 * exiting (bounce_hold_session(), bounce_revive(), free_client()).
 *
 * @param[in] cli Client being exited.
 */
extern void ephemeral_purge_session(struct Client *cli);

/** Record per-connection activity for bouncer-aware tiebreaking.
 *
 * Called from the general idle-update chokepoints (parse.c command
 * dispatch, m_privmsg PRIVMSG/NOTICE) so that every non-trivial
 * activity from a bouncer connection updates the connection-specific
 * last-active timestamp.
 *
 * For primary connections: updates the session's hs_last_active.
 * For aliases: updates the matching ba_last_active entry.
 * For non-bouncer / non-account clients: no-op.
 *
 * Per redesign B.1: enables D.2's primary-identity tiebreaker (oldest
 * cli_firsttime → highest last_active → lex on numeric) to operate on
 * per-connection granularity.
 *
 * @param[in] from Source client whose activity to record.
 */
extern void bounce_record_activity(struct Client *from);
/** As bounce_record_activity(), and the time is sent to the other servers
 * whatever the quiet period, also for a primary with no device
 * (bounce_activity_emit_due() forced): the comeback of a connection whose
 * connect was withheld (away_apply(), con_connect_unstamped), which
 * otherwise never left its server for a primary with no device, so the
 * other servers kept the old last_present.
 * @param[in] from Source client (ours) whose activity to record. */
extern void bounce_record_activity_forced(struct Client *from);
/** A local session connection's own away state changed (0 present, 1 away,
 * 2 AWAY *; con_pre_away): put it on the wire, `BX U <who> :aw=<n>[ <text>]`
 * with the event's msgid and time (stored on its Connection with the state),
 * so the server of the session's primary aggregates the session from each
 * connection's own state (W3 Task 16) and webpush judges attention by it --
 * never the session's state, which a present sibling hides.
 * @param[in] who     The connection (ours). */
extern void bounce_note_away_state(struct Client *who);


/** Set a session's user-assigned name.
 * @param[in] session Session to rename.
 * @param[in] name New name.
 */
extern void bounce_setname(struct BouncerSession *session, const char *name);

/** Save current channel memberships into a session.
 * Called when a client disconnects and enters HOLDING.
 * @param[in] session Session to update.
 * @param[in] cptr Client whose channels to snapshot.
 */
extern void bounce_snapshot_channels(struct BouncerSession *session,
                                     struct Client *cptr);

/** Find the bouncer session for a client (if any).
 * @param[in] cptr Client to look up.
 * @return Session pointer, or NULL if client has no bouncer session.
 */
extern struct BouncerSession *bounce_get_session(struct Client *cptr);

/** Reason recorded at this client's session's last hold, or NULL.
 * Diagnostic: lets the resume path tell the user why the previous
 * connection ended (the information is otherwise destroyed -- holds
 * never emit QUIT or connexit notices). */
extern const char *bounce_last_hold_reason(struct Client *cptr);

/** Find any session for an account (ACTIVE or HOLDING).
 * Unlike bounce_find_best_held(), this returns any session.
 * @param[in] account Account name.
 * @return Session pointer, or NULL if no sessions.
 */
extern struct BouncerSession *bounce_find_any_session(const char *account);

/** Get the total number of connections (primary + aliases) for a session.
 * @param[in] session Session to query.
 * @return Number of connections (0 if HOLDING, 1+ if ACTIVE).
 */
extern int bounce_connection_count(struct BouncerSession *session);

/** A session member's OWN away state (W3 Task 16): a connection of ours
 * (a held ghost included) from its own connection (con_pre_away), another
 * server's from what its server replicated (BX U aw=, kept on its User);
 * never another server's client's Connection, which is its link's (#13).
 * @param[in]  c     The member.
 * @param[out] text  Its own away text (state 1) when known, else NULL; may
 *                   be NULL.
 * @param[out] ms    The time of the event that set it (0 unknown); may be NULL.
 * @param[out] msgid That event's msgid ("" none); may be NULL.
 * @return enum bounce_away_state (BOUNCE_AWAY_UNKNOWN when its server
 *   never said). */
extern int bounce_member_own_away(struct Client *c, const char **text,
                                  uint64_t *ms, const char **msgid);

/** Re-aggregate the session's away state over its members' own states and,
 * when it or its text changed, tell the network and the channels (W3 Task
 * 16: only the server holding the primary decides).  Call when the
 * session's members change (a device attaches or leaves, a ghost revives,
 * a demote) so the network-visible away tracks who is looking without a
 * fresh /away.  Never after a promote (user, 2026-11-07: no presence
 * change the user did not ask for).
 *
 * @param[in] session Session to re-aggregate.
 */
extern void bounce_recompute_session_away(struct BouncerSession *session);

/** A member's own away state was set (a local AWAY, its event stamped on
 * its Connection): re-aggregate as bounce_recompute_session_away() does.
 * The newest explicit event wins, so this member's text shows; its line
 * carries the event's msgid and time on its first showing.
 * @param[in] session The member's session.
 * @param[in] told    The connection already answered (305/306), not told
 *                    again by away-notify; or NULL. */
extern void bounce_session_away_event(struct BouncerSession *session,
                                      struct Client *told);

/** An AWAY from another server's device @a c (an older server reports its
 * device's own state that way): keep it as @a c's own state and text, and
 * let every session of ours whose primary is ours decide again (the
 * event's @a msgid and @a time_ms, the time it stands for).
 * @return The number of sessions that decided: 0 when no session of ours
 *   with our primary lists @a c. */
extern int bounce_member_away_report(struct Client *c, const char *away,
                                     const char *msgid, uint64_t time_ms);

/** The holder's away barrier toward @a link, a direct server link whose
 * burst has ended and to which our own burst is fully out (its end of
 * burst, or the release of its burst gate after it): arm the barrier
 * (struct Server away_barrier) and send the link a PING whose origin is
 * the barrier token (bounce_away_barrier_token()), on the normal queue.
 * The far side's merge lines -- made while it reads our burst -- come
 * ahead of its PONG; bounce_away_barrier_pong() restates our decisions
 * then (W3 Task 16 fix round 4; AWAY is not in the P10 burst, and a relink
 * or a merge reconciles the two sides this way, user 2026-11-07).  Nothing
 * runs at a promote. */
extern void bounce_away_restate_to(struct Client *link);

/** A PONG from @a link, a direct server link, whose destination is
 * @a token: when it ends the link's away barrier (bounce_away_barrier_match()),
 * clear the barrier and restate every session of ours whose primary is ours
 * (a held ghost included) toward the link, once: AWAY from the primary with a
 * minted msgid and the HLC's time -- the decided state toward an IRCv3-aware
 * link, present included (a receiver showing it already does nothing,
 * ms_away), and toward a legacy link only a state that is not present (its
 * faces from our burst are fresh).  It restates the decision the session
 * has; it never decides again (no recompute, user 2026-11-07).
 * @return 1 when the PONG was the barrier's (the caller is done with it),
 *   else 0 (the PONG is the link's own business, untouched). */
extern int bounce_away_barrier_pong(struct Client *link, const char *token);

/** @a link, a direct server link, registered (server_estab(), both
 * directions): its away merge window opens when it is IRCv3-aware
 * (bounce_away_merge_window()).  Until its barrier PONG, a session away
 * decision due on a line from it is deferred and decided once at the PONG,
 * from the whole merged membership (W3 Task 16 fix round 5). */
extern void bounce_away_merge_link_up(struct Client *link);

/** @a link, a direct server link, is going (exit_one_client(), after the
 * clients behind it): every record whose away decision waits on its merge
 * window is decided now, and no record names the link any more. */
extern void bounce_away_merge_link_gone(struct Client *link);

/** An AWAY from another server's session primary @a primary is that
 * server's decision for the session: keep it as the session's state here
 * (hs_effective_away / _msg; the virtual metadata keys read them, and this
 * server compares against them when it decides); @a time_ms, the line's
 * time tag, is the shown-event mark (hs_effective_away_ms). */
extern void bounce_effective_away_heard(struct Client *primary,
                                        const char *away, uint64_t time_ms);

/** Activity replication: a connection's first message after a quiet
 * period puts its activity on the wire (BX U <numeric> la=<ts>), so every
 * replica's hs_last_active / ba_last_active tracks live use at a bounded
 * cost (one line per connection per quiet period).  The period is this
 * ceiling or half the account's webpush idle window, whichever is
 * shorter (bounce_activity_quiet): a replica's reading is then always
 * fresher than the window it is judged against, whatever WEBPUSH_IDLE or
 * the per-account override is set to. */
#define BOUNCE_ACTIVITY_QUIET 300
extern int bounce_activity_quiet(const char *account);

/** Most recent activity across every connection of @a session: the
 * primary's and each alias's, local from the idle clock, remote from the
 * replicated value.  0 when nothing is known. */
extern time_t bounce_session_last_active(struct BouncerSession *session);

/** Replay channel state (JOIN/TOPIC/NAMES) to a client after held session resume.
 * @param[in] cptr Client that just resumed a held session.
 */
extern void bounce_send_channel_state(struct Client *cptr);

/** Build a union CapSet from primary + all alias active capabilities.
 * Used to format outbound messages with the maximal set of tags any
 * connection might need. send_buffer() then strips per-connection.
 * @param[in] session Bouncer session.
 * @param[out] out CapSet to populate with the union of all connections' caps.
 */
extern void bounce_build_union_caps(struct BouncerSession *session,
                                     struct CapSet *out);

/** Check if the *receiving* connection has a capability.
 * With aliases, each connection is a full Client, so this simply
 * checks the client's own active caps.
 * @param[in] cli The client.
 * @param[in] cap The capability to check.
 * @return Non-zero if the client has the capability.
 */
#define CapRecipientHas(cli, cap) CapOwnHas(cli, cap)

/** Recompute cli_active as the union of all session connections' caps.
 * Called after any cap change on primary or alias, and on alias
 * attach/detach.  For non-bouncer clients this is a no-op.
 * @param[in] primary The primary client.
 */
extern void bounce_recompute_session_caps(struct Client *primary);

/*
 * P10 BURST / sync API
 */

/** Send all sessions as BS C messages during server BURST.
 * @param[in] cptr Server to burst to.
 */
extern void bounce_burst(struct Client *cptr);

/** Settle the channels a D.2 swap handed to a client of @a link's side
 * while what we had of that side was not complete -- a burst from there
 * was not over, or ours to it was held back (the memberships marked
 * CHFL_UNTOLD): the swap's lines passed that link over, since the
 * client's side could hold an older channel of the name that shuts the
 * client out, and a burst's channel lines cannot tell a server what its
 * own client is in.  Once that side is complete, each is judged
 * (bounce_untold_settle()): said once, in the lines the swap would have
 * sent, by a device of ours that follows the client there; or its status
 * alone, when the client's own server has the membership; or the client
 * leaves it by a Net Rider KICK toward every server but its own.
 * Called where that side may have become complete: our burst to @a link
 * goes out (after the session lines, which make the device known there,
 * and the channels), and a burst behind @a link ends (ms_end_of_burst()).
 * A membership still waiting is left marked.
 * @param[in] link A link of ours.
 */
extern void bounce_settle_untold_channels(struct Client *link);

/** Ship 2b (B2), the ask.  Our live primary @a demoted yields to a
 * relayed, unmarked N for @a kept at its own nick time, over @a link with
 * 'Y' at both ends (IsRelayYieldLink()).  When @a kept is a held ghost,
 * its server moves the session to @a demoted on reading our BX C (a BX P
 * back) and retires @a kept: every line of ours naming @a kept after that
 * is dropped there.  So what @a link's side is told of the swap waits for
 * the answer of @a kept's own server:
 *
 * - Begun before the swap: every channel the swap hands @a kept is taken
 *   and held back from @a link, as while @a kept's side is not complete
 *   (untold_held()), and neither said nor judged until the answer.
 * - The question: a PING to @a kept's server over @a link, behind the
 *   swap's own lines (bounce_relay_ask_go()).  A PING for another server
 *   is passed on to it and its PONG routed back by our name, so the PONG
 *   comes after every line that server sent on reading the swap.
 * - Answer A: a BX P renaming @a kept (from @a kept's side, or our own
 *   promotion of a device when @a kept leaves) before the PONG.  The
 *   channels are judged and said naming the new primary: through a device
 *   of ours, or as our own client's when it is ours (its device flags
 *   cleared first); and our devices are announced again under it.
 * - Answer B: the PONG and no BX P (@a kept is a live primary that took
 *   @a demoted as its device): judged and said naming @a kept.
 * - @a demoted leaves first: said naming @a kept, before its BX X.
 * - @a link is lost: dropped; the next burst states everything.
 * - @a kept's server splits away: no PONG is due; the answer is our own
 *   promotion (@a kept goes with it), and the link is settled again once
 *   the split is over (bounce_relay_ask_after_squit()).
 * An answered ask stays until a settle of @a link finds nothing held back
 * for the client its answer named (that side's burst not yet over).
 * @param[in] link The link the N came over.
 * @param[in] kept The relayed client that keeps (another server's).
 * @param[in] demoted Our client that goes under it.
 */
extern void bounce_relay_ask_begin(struct Client *link, struct Client *kept,
                                   struct Client *demoted);

/** Send the PING of every ask over @a link not yet asked
 * (bounce_relay_ask_begin()), unless our burst to @a link is held back:
 * then this runs again at its release, behind the burst's channels and
 * before its END_OF_BURST.
 * @param[in] link A link of ours. */
extern void bounce_relay_ask_go(struct Client *link);

/** A PONG over @a link, from @a from and addressed to us: the answer to
 * the oldest ask over @a link to @a from (answer B unless a BX P answered
 * first).
 * @return 1 when it was an ask's (nothing else is done with it), else 0. */
extern int bounce_relay_ask_pong(struct Client *link, struct Client *from);

/** Our device @a demoted is leaving: an ask about it still waiting is
 * answered as B now (bounce_relay_ask_begin()), before its BX X goes. */
extern void bounce_relay_ask_leaving(struct Client *demoted);

/** The swap an ask was begun for did not run (the demote refused):
 * @a demoted's ask, not yet asked, is dropped and holds nothing back. */
extern void bounce_relay_ask_cancel(struct Client *demoted);

/** A SQUIT is over (exit_client(), after every client behind the lost
 * server is gone): each link with an ask whose asked server split away is
 * settled again, so what waited for that server's burst is said now. */
extern void bounce_relay_ask_after_squit(void);

/** Handle incoming BS P10 message from another server.
 * @param[in] cptr Connected server.
 * @param[in] sptr Source server.
 * @param[in] parc Parameter count.
 * @param[in] parv Parameters.
 * @return 0 on success.
 */
extern int bounce_handle_bs(struct Client *cptr, struct Client *sptr,
                            int parc, char *parv[]);

/** Handle incoming BT (Bouncer Transfer) P10 message.
 * Transfers channel memberships from old client to new client for
 * cross-server resume.
 * @param[in] cptr Connected server.
 * @param[in] sptr Source server.
 * @param[in] parc Parameter count.
 * @param[in] parv Parameters.
 * @return 0 on success.
 */
extern int bounce_handle_bt(struct Client *cptr, struct Client *sptr,
                            int parc, char *parv[]);

/** Broadcast a session state change to all other servers.
 * @param[in] session The session that changed.
 * @param[in] subcmd BS subcommand character ('C', 'A', 'D', 'X', 'U').
 * @param[in] extra Optional extra parameter (client numeric, timestamp, etc.)
 */
extern void bounce_broadcast(struct BouncerSession *session, char subcmd,
                             const char *extra);

/*
 * Hold mode API (Phase 2)
 */

/** Transition a client to bouncer HOLDING state: the hold alone, when the
 * hold preference is on.  No disconnect calls it -- every one goes through
 * bounce_promote_or_hold(), which promotes a live device first and holds
 * through the same body.
 * - Sets client FLAG_BOUNCER_HOLD
 * - Closes the socket but keeps client structure alive
 * - Marks channel memberships as CHFL_HOLDING
 * - Suppresses QUIT message to channels
 * - Broadcasts BS D to other servers
 * @param[in] cptr Client to transition to hold.
 * @param[in] comment Disconnect reason (not sent to channels).
 * @return 0 on success (client is now a ghost), -1 if should exit normally.
 */
extern int bounce_hold_client(struct Client *cptr, const char *comment);

/** Check if a client has an active bouncer session and should enter hold:
 * the session it is the ACTIVE primary of, when every guard of a hold
 * holds and its hold preference is on.  A disconnect asks
 * bounce_promote_or_hold() instead, which promotes a live device first.
 * @param[in] cptr Client to check.
 * @return Session pointer if should hold, NULL if should exit normally.
 */
extern struct BouncerSession *bounce_should_hold(struct Client *cptr);

/** Revive a held ghost client by transplanting a socket from a temp client.
 *
 * Instead of creating a new client and transferring channels, this
 * transplants the temp client's socket directly onto the ghost Client.
 * The ghost "wakes up" with no network visibility — no NICK, no QUIT.
 *
 * For same-server resume only. Cross-server uses transfer protocol.
 *
 * @param[in] session Session to revive (must be HOLDING with local ghost).
 * @param[in] temp Temp client whose socket will be transplanted.
 *                 Socket is stolen; call bounce_free_temp_client() after.
 * @return 0 on success: @a temp is a husk; free it with
 *         bounce_free_temp_client().
 *         -1 when this is not a revive (a gate refused it): nothing was
 *         changed or taken; @a temp may register by another route.
 *         -2 when the event engine refused @a temp's descriptor for the
 *         ghost: the session, the ghost and the wire are untouched, but
 *         @a temp's socket is already off the engine for good (its fd and
 *         TLS object are back on it).  @a temp has not registered and
 *         cannot by any route: the caller exits it as the unregistered
 *         connection it was (register_user_unwind(), then exit_client(),
 *         whose close_connection() closes the fd), never as a husk --
 *         bounce_free_temp_client() releases none of what it still holds.
 */
extern int bounce_revive(struct BouncerSession *session, struct Client *temp);

/** Free a temporary client after socket transplant.
 *
 * Called after bounce_revive() succeeds. Frees the temp client without
 * sending network messages (it was never introduced) or closing the fd
 * (it was stolen by bounce_revive).
 *
 * @param[in] temp Temporary client to free.
 */
extern void bounce_free_temp_client(struct Client *temp);

/** Rebind a held local ghost to be a remote primary on another server.
 *
 * Called from ms_nick() when an N introduction from a server collides with
 * a held ghost representing the same logical user (same account). Avoids
 * the destructive P10 nick-collision path which would kill both the ghost
 * and the incoming primary because they share user@host.
 *
 * The ghost's Client struct is reused, so channel memberships, msgids,
 * etc. are preserved — no QUIT to channels, no JOIN echo. Ownership,
 * numeric, identity and flags are updated to match the introduced primary.
 *
 * @param[in] ghost  Held ghost client (FLAG_BOUNCER_HOLD set, MyConnect).
 * @param[in] server Server introducing the primary (cli_user->server target).
 * @param[in] incoming_acc_ts The account time the N's +r carries (logged).
 * @param[in] incoming_kc_id  The Keycloak id the N carries ("" if none).
 * @param[in] n_parc The N as its handler got it: its numeric, nick time,
 * @param[in] n_parv user name, REAL host, modes, IP and realname are read
 *                   from it by the one reader a server told of the rebind
 *                   (BX B) uses too, and it is what that line carries.
 * @return 0 on success, -1 on failure (caller should fall through to
 *         existing collision logic).
 */
extern int bounce_rebind_ghost_to_remote_primary(struct Client *ghost,
                                                 struct Client *server,
                                                 time_t incoming_acc_ts,
                                                 const char *incoming_kc_id,
                                                 int n_parc,
                                                 char *const n_parv[]);

/** A held ghost of ours gives its place to a client of the same session
 * another server introduces (a same-nick verdict's drop), reusing the
 * ghost's Client as the rebind does (no QUIT, no JOIN; one BX P per
 * legacy link that may know the face; the counters move to the
 * introducing server's domain).
 *
 * @param[in] session        The session the decision read; its primary
 *                           slot must be @a ghost.
 * @param[in] ghost          Our held ghost (MyConnect).
 * @param[in] server         The introducing server.
 * @param[in] incoming_kc_id The Keycloak id the N carries ("" if none).
 * @param[in] incoming_held  1: the introduced client is the session's
 *                           held ghost there; our record becomes a held
 *                           replica of it (no hold timer here).  0: it is
 *                           the session's live primary; the session goes
 *                           active.
 * @param[in] n_parc         The N as its handler got it: read as
 * @param[in] n_parv         bounce_rebind_ghost_to_remote_primary() reads
 *                           it, and told to the other fork servers.
 * @return 0 on success, -1 when the facts do not hold (nothing changed).
 */
extern int bounce_drop_held_ghost(struct BouncerSession *session,
                                  struct Client *ghost, struct Client *server,
                                  const char *incoming_kc_id,
                                  int incoming_held, int n_parc,
                                  char *const n_parv[]);

/** A held ghost of ours whose session the incoming live primary takes
 * over (a same-nick verdict that yields for a held ghost: it has no
 * socket to keep as an alias).  The caller installed @a new_primary from
 * the incoming N, withheld from the legacy links.  Here: the legacy links
 * swap the ghost's face to it (BX P); the session takes the incoming
 * primary's session id (or, when we already have a record of that
 * session, its connections join that record and ours ends with BS X);
 * its primary slot is @a new_primary and it is active; each live alias
 * follows @a new_primary and a local one is announced by BX C; the ghost
 * leaves without a Q (BX X toward the aware links).
 *
 * @param[in] session         The session the decision read; its primary
 *                            slot must be @a ghost.
 * @param[in] ghost           Our held ghost.
 * @param[in] new_primary     The incoming primary, installed.
 * @param[in] link            The link the N came on.
 * @param[in] incoming_sessid The session id the N carried (,S); NULL or
 *                            empty keeps ours.
 * @return 0 on success, -1 when the facts do not hold (nothing changed).
 */
extern int bounce_yield_held_ghost(struct BouncerSession *session,
                                   struct Client *ghost,
                                   struct Client *new_primary,
                                   struct Client *link,
                                   const char *incoming_sessid);

/** A same-nick swap (D.2, BNA_SWAP) makes our live primary an alias of
 * @a new_primary, under our record @a session: one session from here on,
 * under one id, as the yield's (bounce_yield_id()).  Outside a burst our
 * record takes the incoming primary's session id now (bounce_session_take_id:
 * the record, its unmirrored mark, every connection it names), so the
 * swap's BX C, a member's carried end (BS E) and either server's end of the
 * session name the same record on both servers.  Two fresh sessions of one
 * account made within one link round trip on two servers stay apart (BS C
 * outside a burst), then meet here by their nick: without this the merged
 * session kept two ids, one per server (W3 final fix wave, I-1).  Inside a
 * burst the id is the burst's BS C's to decide (BOUNCE_BSC_FOLLOWED).  Call
 * it after @a new_primary is installed and before the demote, while
 * @a incoming_sessid is a copy of the N's ,S (the link's stash goes stale).
 *
 * @param[in] session         The record the swap acts on (our primary's).
 * @param[in] new_primary     The incoming primary, installed.
 * @param[in] incoming_sessid The session id the N carried (,S); NULL or
 *                            empty changes nothing.
 */
extern void bounce_swap_take_id(struct BouncerSession *session,
                                struct Client *new_primary,
                                const char *incoming_sessid);

/** Demote a live local primary into an alias of an incoming remote
 * primary.  Used by m_nick during net-rejoin to merge two
 * post-split-promote primaries gracefully without disconnecting the
 * local user.
 *
 * Flips channel memberships from primary to alias (CHFL_ALIAS, counter
 * fixup), sets IsBouncerAlias on the client, removes from nick hash,
 * updates session origin, and adds the client to hs_aliases.
 *
 * alias_primary is left NULL — caller must invoke
 * bounce_finish_live_primary_demote() after the new primary's Client
 * struct exists (typically after set_nick_name's IsServer branch
 * creates it).
 *
 * On a D.2 swap (@a taken) the legacy links have renumbered acptr's face
 * to new_primary (BX P) and hold it in acptr's channels with acptr's
 * status: each membership acptr held as the primary becomes
 * new_primary's here too, with that status, and acptr stays its alias
 * member; the channel goes on @a taken.  Nothing is shown to the
 * channels: their members saw the same nick before and after.  A channel
 * whose admission modes new_primary does not meet (+Z, +O, +a) is left
 * instead: acptr leaves it everywhere by a Net Rider KICK
 * (bounce_swap_membership()).  The finish tells the other servers (W3
 * 12c-2a).
 *
 * Runs only when bounce_demote_eligibility() says so at
 * BOUNCE_DEMOTE_PLAN; nothing changes otherwise.
 *
 * @param[in] acptr       Live local primary to demote.
 * @param[in] new_primary The primary it becomes an alias of; its HOME
 *                        server, cli_user(new_primary)->server, becomes
 *                        the session origin (never the link it arrived on).
 * @param[in] session     The session acptr is the primary of (the one the
 *                        finish installs new_primary in).
 * @param[out] taken     On a D.2 swap (the legacy links renumbered
 *                        acptr's face to new_primary), the list the
 *                        channels handed to new_primary are added to (the
 *                        caller frees it); NULL for a demote that retracts
 *                        the face (the post-burst reconcile).
 * @return 0 on success, -1 when the demote is not eligible.
 */
extern int bounce_demote_live_primary_to_alias(struct Client *acptr,
                                               struct Client *new_primary,
                                               struct BouncerSession *session,
                                               struct SLink **taken);

/** May `face` be demoted into an alias of a new primary on `session`?
 * The one decision behind the live-primary demote: the same-nick merge
 * (m_nick.c) asks it before relaying the new primary's N, the post-burst
 * reconcile asks it of each co-session candidate, and the demote and its
 * finish ask it again at their own step.  Reads the facts for the pure
 * bounce_demote_check() (bouncer_wire.h).
 *
 * @param[in] stage       BOUNCE_DEMOTE_PLAN before the demote (face is
 *                        the session's live primary), BOUNCE_DEMOTE_FINISH
 *                        after it (face is the alias, the slot empty).
 * @param[in] face        Our client that becomes (or became) the alias.
 * @param[in] session     The session the demote runs on.
 * @param[in] new_home    The new primary's HOME server (the N's source
 *                        server before its Client exists), or NULL.
 * @param[in] new_account The new primary's account, or NULL.
 * @param[in] new_kc_id   The new primary's Keycloak id ("" or NULL: none);
 *                        one that differs from the session's refuses.
 * @return BOUNCE_DEMOTE_OK, or why not.
 */
extern enum bounce_demote_bar bounce_demote_eligibility(enum bounce_demote_stage stage,
                                                        struct Client *face,
                                                        struct BouncerSession *session,
                                                        struct Client *new_home,
                                                        const char *new_account,
                                                        const char *new_kc_id);

/** The session a same-nick decision about our client @a c acts on: the
 * session whose hs_client is @a c (its primary, or its held ghost),
 * else the first session that lists @a c on its alias roster.  A caller
 * that acts on the session as @a c's own (ends it, drops its ghost,
 * files into it as the primary's) does so only when the result's
 * hs_client is @a c: a roster match is the listing session, not @a c's.
 * Unlike
 * bounce_get_session(), a session that names @a c as its primary wins
 * over one met earlier that only lists it on its roster.  When two
 * sessions both name @a c as their primary (a split that converged
 * across session ids can leave that), neither is the one: NULL, logged
 * (Debug).
 *
 * The verdict's facts about @a c (bounce_nick_side_held(), and
 * local_is_session_primary = the result's hs_client is @a c), the hold
 * mark and session id its N carries (bounce_set_n_sessid_hint) and the
 * session a retire or a ghost drop then acts on all come from this one
 * lookup.  Pass the result on to the action; do not look the session up
 * again another way.
 *
 * @param[in] c The client.
 * @return The session, or NULL (none, or two claim @a c).
 */
extern struct BouncerSession *bounce_session_of_primary(struct Client *c);

/** bounce_session_of_primary() and the facts the verdict reads about @a
 * c, from that one lookup: @a held as bounce_nick_side_held() reads it,
 * and @a primary = the result's hs_client is @a c (the verdict's
 * local_is_session_primary).  A client two sessions name as their
 * primary gives NULL, held 0, primary 0.  The hold mark on @a c's N is
 * stamped from the same call.
 *
 * @param[in]  c       Our client.
 * @param[out] held    Set to the held fact; may be NULL.
 * @param[out] primary Set to the primary fact; may be NULL.
 * @return The session, or NULL.
 */
extern struct BouncerSession *bounce_nick_side_lookup(struct Client *c,
                                                      int *held,
                                                      int *primary);

/** Does @a s have a live device of its own copy on its alias roster: an
 * entry that resolves to an alias following the session's primary (or of
 * a record with no primary), not another copy's device filed here by the
 * session id (bounce_alias_is_own())?  The hold mark, the same-nick
 * verdict and BS C's retire branch read one answer.  NULL has none. */
extern int bounce_session_has_live_alias(struct BouncerSession *s);

/** Is @a c held, read from the session object @a s an action would use:
 * a held ghost whose session has no live alias of its own copy left
 * (bounce_session_has_live_alias())?  A held ghost with one counts as
 * live: ending its session (bounce_kill_session) would exit it.  Another
 * copy's device filed on the roster does not keep it live.  With @a s NULL
 * (a ghost no session names) there is no roster: held.
 *
 * @param[in] s The session; NULL for none.
 * @param[in] c The client.
 * @return 1 if held with no live alias, else 0.
 */
extern int bounce_session_held(struct BouncerSession *s, struct Client *c);

/** Is `cptr` held, as a same-nick verdict (bounce_nick_verdict) reads
 * it?  bounce_session_held() on bounce_session_of_primary(cptr); a
 * client two sessions name as their primary is not held (there is no
 * one session to end).  The hold mark its N carries is stamped from
 * this, so a peer reads the fact we would.
 *
 * @param[in] cptr Our client.
 * @return 1 if held with no live alias, else 0.
 */
extern int bounce_nick_side_held(struct Client *cptr);

/** Patch up alias_primary and hs_client after the new primary is
 * created by set_nick_name; broadcast BX C so peers learn about the
 * newly-aliased local connection, and retract the demoted face from the
 * legacy links that know it (bounce_legacy_face_change).
 *
 * The demoted client takes the new primary's face (the alias core: nick,
 * user@host, realname, nick timestamp, user modes; its socket told).  On
 * a D.2 swap the IRCv3-aware links learn the channels the demote handed
 * new_primary (@a taken) as a device's JOIN tells them (a J from the
 * demoted client toward new_primary's server, from new_primary
 * elsewhere), the channel's modes as a memberless BURST at its TS, the
 * demoted client's channel status as a server MODE, and the demoted
 * client's alias membership as BX V -- between its BX C and its devices'
 * (W3 12c-2a).
 *
 * @param[in] demoted_alias The freshly-demoted local client.
 * @param[in] new_primary   The remote primary client that replaces it.
 * @param[in] session       The session the demote ran on (its hs_client
 *                          is NULL until this call installs new_primary).
 * @param[in] legacy_done   1 when the caller already swapped the demoted
 *                          face to new_primary toward the legacy links
 *                          (BX P): no Q is sent then.
 * @param[in] taken         The channels the demote handed new_primary
 *                          (its record); NULL for none.
 * @return 0 on success, -1 on mismatch.
 */
extern int bounce_finish_live_primary_demote(struct Client *demoted_alias,
                                             struct Client *new_primary,
                                             struct BouncerSession *session,
                                             int legacy_done,
                                             struct SLink *taken);

/* bounce_resolve_pending_demotes retired in Phase 5 along with BX R. */

/** Returns nonzero if any directly-connected server is mid-burst.
 * Used to gate fresh-primary registration on burst settle so that a
 * local SASL completion doesn't race a peer's not-yet-arrived N for
 * the same account. */
extern int bounce_burst_in_progress(void);

/** Defer a client's register_user call: until burst completes (s_auth's
 * check_auth_finished, after auth_set_username), or until a link's unread
 * bytes are read (register_user's DEFER_PEER_INBOUND, which puts the client
 * back to the unregistered connection it was first: W3 12c-2b fix 2, N3).
 * The caller MUST skip register_user when this returns 0.  The client
 * stays an unregistered connection with its auth complete (no auth request
 * left) until the drain (bounce_drain_pending_registrations) invokes
 * register_user.  Returns 0 on success, -1 on alloc failure (caller should
 * fall through to immediate register_user). */
extern int bounce_defer_registration(struct Client *cli);

/** Drain queued deferred registrations.  Called from
 * bounce_link_input_read() and at the timer run
 * bounce_schedule_registration_drain() asks for -- never inside a line (an
 * end of burst or a BS C only makes the end-of-read check find the queue
 * released; W3 12c-2b fix round 3, I-1). */
extern void bounce_drain_pending_registrations(void);

/** Is @a cli the client whose deferred registration the running drain is
 * doing now?  register_user() asks: a defer then is a re-defer, which sends
 * no second notice and keeps the registration timeout it runs under. */
extern int bounce_is_draining_registration(const struct Client *cli);

/** A server link's input, as far as one read of it went, has been read and
 * parsed (read_packet(), after server_dopacket()).  When registrations are
 * deferred and nothing holds them back any more -- no link bursting, no
 * link that can carry a BS C with unread input -- they are drained here
 * (W3 12c-2b fix 2, register row 412): a login deferred on a link's unread
 * bytes is registered once those bytes are read, not at the next end of
 * burst.  Any server link, legacy ones too: the auth-time defer waits on
 * every link's burst, and a legacy link's end of burst releases it here
 * (fix round 3, I-1).  Called outside any line's handling: no S2S override
 * or line tag is armed. */
extern void bounce_link_input_read(struct Client *link);

/** Drain the deferred registrations at the next timer run, if nothing holds
 * them back then: for a deferral no link read will release (its link is
 * gone; a client queued again outside any link's read).  Idempotent until
 * it runs. */
extern void bounce_schedule_registration_drain(void);

/** As bounce_schedule_registration_drain(), @a seconds from now: when a
 * login waits for a peer's announced primary (the chooser's WAIT), the end
 * of that wait (W3 12c-2b fix round 3, I-1). */
extern void bounce_schedule_registration_drain_in(int seconds);

/** Remove a client from the pending-registration queue, every entry of
 * it, including the entries a running drain has taken off the queue and not
 * reached yet (a registration the drain runs can free another queued
 * client).  remove_client_from_list() calls it for every client it frees,
 * so a client never outlives its queue entry, whatever exit path it took
 * and whenever.  Idempotent; no-op if not queued. */
extern void bounce_remove_pending_registration(struct Client *cli);

/** A peer's N is taking the nick of @a cli, a client waiting in the
 * pending-registration queue (m_nick.c, before it clears the client's
 * name): its entry keeps the nick, and the drain resolves it as
 * check_auth_finished() resolves a nick deferred during authentication --
 * the nick of a session primary of the client's own account and Keycloak
 * identity is taken back for the alias attach, a free one taken, any
 * other answered ERR_NICKNAMEINUSE (W3 12c-2b fix round 3, I-2). */
extern void bounce_pending_registration_nick_taken(struct Client *cli);

/** Returns nonzero if the given client is currently waiting in the
 * pending-registration queue (SASL completed during burst, register_user
 * deferred until burst settles).  m_nick uses this to extend the
 * "mid-SASL defer" branch through the post-SASL defer window — without
 * it, an incoming peer N for the same nick would override-kill the
 * still-Unknown deferred client. */
extern int bounce_is_pending_registration(const struct Client *cli);

/* ---------------------------------------------------------------- */
/* Legacy-face records                                               */
/* ---------------------------------------------------------------- */

/** Look up the recorded legacy face (full YYXXX) for a session toward a
 * legacy peer: the first face our burst introduced to it.  Returns NULL
 * if none is recorded for this (session, peer) pair.  Caller passes
 * peer_yxx as the legacy peer server's two-character numeric
 * (cli_yxx(peer)). */
extern const char *bounce_session_legacy_face_for(
    struct BouncerSession *session, const char *peer_yxx);

/** Convenience: look up legacy face for any session of an account.  Used
 * at relay-time before broadcasting an N for a remote bouncer client —
 * bounce_get_session(cli) returns NULL when cli isn't this session's
 * canonical primary, so account-level lookup is needed. */
extern const char *bounce_account_legacy_face_for(const char *account,
                                                   const char *peer_yxx);

/** Record that this session has had a face introduced toward peer_yxx.
 * No-op if the entry already exists.  Bounded by BOUNCER_LEGACY_INTRO_MAX
 * (silently drops oversubscribed entries — exotic in practice). */
extern void bounce_session_record_legacy_intro(struct BouncerSession *session,
                                                const char *peer_yxx,
                                                const char *face_yxx);

/** Clear an entry — called from exit_one_client when the recorded face
 * Client is exiting, so the next emit re-introduces a live face. */
extern void bounce_session_clear_legacy_face(struct BouncerSession *session,
                                              const char *face_yxx);

/** Clear all legacy_face entries (across every session) keyed by a
 * departing peer's two-character server numeric.  Called from the SQUIT
 * path: a record names a face of the link that left, which a later link
 * of the same peer (even reusing the same numeric) has not been told
 * of. */
extern void bounce_clear_legacy_faces_for_peer(const char *peer_yxx);

/** Forget the session ids BS C left unmirrored here (kept apart from
 * ours, or holding losers of ours) that @a victim or a server behind it
 * announced.  Called from the SQUIT path before the downlinks exit; their
 * next burst announces those sessions again.  The marks are memory only
 * and also go at BS X for the id, or when the id is mirrored or becomes
 * ours. */
extern void bounce_unmirrored_clear_for_server(struct Client *victim);

/** Forget, in every session, the id a server announced it under before
 * taking ours (hs_peer_sessid) when that server is @a victim or behind
 * it: its clients leave with the split.  Called beside
 * bounce_unmirrored_clear_for_server(). */
extern void bounce_peer_sessid_clear_for_server(struct Client *victim);

/** Tell every direct legacy link that may know `face`
 * (bounce_legacy_link_knows, bouncer_wire.h: not IRCv3-aware, not
 * burst-gated, not the face's own direction) that it changed, except
 * toward `except_link`.  The session's burst records do not narrow it.
 *
 * new_numeric != NULL: a swap, "BX P <face> <new_numeric> <sessid|*> <nick>"
 * from us; the link renumbers its user in place, and a record of the face
 * toward that link is replaced by new_numeric.
 * new_numeric == NULL: a retraction, "Q :<reason>" from `face`.
 * Either way no record of the old face is left.
 *
 * Call it while `face` still has the numeric the links know.  Sent per
 * link (sendcmdto_one), never through a serv_butone sender: those rewrite
 * an alias source to its primary for a legacy next hop.  Each send clears
 * the S2S overrides (cptr, msgid, sessid, time): arm any a later send
 * needs after this call.
 *
 * @param[in] face        The client legacy links know by N.
 * @param[in] sess        The session the face belongs to (NULL: none);
 *                        gives the BX P its session id.
 * @param[in] except_link A link to skip (the line's own direction), or NULL.
 * @param[in] new_numeric Full YYXXX to swap the face to, or NULL to retract.
 * @param[in] reason      QUIT reason for a retraction.
 */
extern void bounce_legacy_face_change(struct Client *face,
                                      struct BouncerSession *sess,
                                      struct Client *except_link,
                                      const char *new_numeric,
                                      const char *reason);

/** The same-link successor rule, read from the clients (the rule itself
 * is bounce_same_link_successor(), bouncer_converge.h): does the N being
 * handled introduce the successor of @a acptr, the client we have under
 * its nick?  For a server that hosts neither: @a acptr is another
 * server's user behind the link the N came over, the primary on our
 * record of the session whose id the N carries, and the N's hold mark
 * says a live primary.  A server behind that link then merged the two
 * and the line that settles them follows the N.
 *
 * Nothing is changed.  On 1 the caller installs the N (set_nick_name(),
 * withheld from the legacy links) and calls bounce_successor_installed().
 * @param[in] cptr   The link the N came over.
 * @param[in] sptr   The server the N introduces a user of.
 * @param[in] acptr  The client that holds the nick here.
 * @param[in] theirs The incoming side: its hold mark's state and its
 *                   session id (NULL when the line carried none).
 * @param[in] incoming_acct  The account the N carries; NULL if none.
 * @param[in] incoming_kc_id The Keycloak id the N carries; "" if none.
 */
struct bounce_nick_side;
extern int bounce_successor_meets(struct Client *cptr, struct Client *sptr,
                                  struct Client *acptr,
                                  const struct bounce_nick_side *theirs,
                                  const char *incoming_acct,
                                  const char *incoming_kc_id);

/** Does the client @a acptr, another server's primary of a session we
 * have a record of, keep its nick against the N that arrived for that
 * nick over ANOTHER link than the one @a acptr is behind?  We stand
 * between two copies of one session: bounce_relay_keeps() over what
 * bounce_successor_meets() reads, with the client we have read from our
 * record of its session as it is now (bounce_record_hold_mark(): a held
 * ghost, or a live primary).
 *
 * Only for an N the incoming client's own server sent us in its burst
 * over its own link (@a sptr is @a cptr, still bursting), with a hold
 * mark we trust on it, about a client our burst to that link introduced
 * (bounce_set_burst_n_hint()), at the nick time @a acptr carries, and
 * only when @a acptr has the lower numeric of the two.
 *
 * And only while every fork server we know of (SERVER flag 'F', the
 * BX F handshake) announces these rules ('K').  One that does not is a
 * build before them, which answers the N a yielding server relays with a
 * KILL of @a acptr, or a server with P10_MESSAGE_TAGS off, which follows
 * that N itself but relays it without the session id it must carry, so
 * that the servers behind it send that KILL -- either way from a side
 * this server cannot see into.  The server tree is read as it is at
 * this N.  It does not hold a server whose SERVER line we have not read
 * yet (one that linked behind the incoming client's server after that
 * server sent its burst: the N we decline was sent before it), nor, as a
 * fork server, one behind a stock server, which passes on neither
 * letter.
 *
 * Nothing is changed.  On 1 the caller drops the N: the incoming
 * client's server yields to @a acptr on reading our N, and introduces its
 * client as a device (BX C) or rebinds its held ghost.  On 0 the classic
 * rules decide, as before.
 * @param[in] cptr   The link the N came over.
 * @param[in] sptr   The server the N introduces a user of.
 * @param[in] acptr  The client that holds the nick here.
 * @param[in] theirs The incoming side: its hold mark's state, its nick
 *                   timestamp, session id (NULL when the line carried
 *                   none) and full numeric.
 * @param[in] incoming_acct  The account the N carries; NULL if none.
 * @param[in] incoming_kc_id The Keycloak id the N carries; "" if none.
 */
/** The linking server's reading of an N for the same-nick verdict (ship
 * 2b): when @a sptr, the N's client's server, is not @a cptr, the link
 * it came over (the N is relayed), sets @a theirs->relayed_yield when
 * both ends of @a cptr announce 'Y' (IsRelayYieldLink()), and
 * @a theirs->relayed_unfollowed when a fork server ('F') at or behind
 * one of our links other than @a cptr does not announce the relay rules
 * ('K').  Nothing for an N its link's own server sent.
 * @param[in] cptr The link the N came over.
 * @param[in] sptr The server that introduces the N's client.
 * @param[in,out] theirs The incoming side. */
extern void bounce_relay_incoming_side(struct Client *cptr,
                                       struct Client *sptr,
                                       struct bounce_nick_side *theirs);

extern int bounce_relay_meets(struct Client *cptr, struct Client *sptr,
                              struct Client *acptr,
                              const struct bounce_nick_side *theirs,
                              const char *incoming_acct,
                              const char *incoming_kc_id);

/** The comment on the KILL that ends a declined client whose kept client
 * left first (bounce_relay_kept_left()). */
#define BOUNCE_DECLINED_END_REASON "Bouncer session merge interrupted"

/** Note that this server, standing between two copies of a session,
 * declined an N because @a kept keeps its nick (bounce_relay_meets()).
 * Kept on @a kept's user: one decline at a time, a later one replaces
 * it.  Nothing is noted
 * unless @a kept is a user of another server, @a link a direct link and
 * @a declined a user numeric of that link's own server.
 * @param[in,out] kept  The client we have, which keeps.
 * @param[in] link      The link the N came over (its own server's).
 * @param[in] declined  The numeric the N introduced (YYXXX). */
extern void bounce_relay_declined(struct Client *kept, struct Client *link,
                                  const char *declined);

/** @a kept leaves this server (exit_one_client(): a QUIT, a KILL, its
 * server's SQUIT, the BX P receiver's exit of the old face, a
 * collision).  When an N was declined for it and the declined client's
 * server has not answered our burst yet (its PONG to the PING behind our
 * burst is not read: the link's merge window is open; and its socket is
 * not dead), two things follow.  The declined client is ended toward
 * its own server unless its BX C had made it a device here
 * (bounce_declined_ends()): one KILL over the link the N came over, and
 * nothing else.  And the leaving is remembered for that link until its
 * PONG (bounce_declined_watches()): each BX C read over it that still
 * names @a kept as its primary -- the declined copy's other devices,
 * announced behind the declined client's own line -- ends its device
 * toward its server and goes no further
 * (bounce_left_announce_action()).  The note is dropped either way.
 * (A rebind that renumbers @a kept in place is no leaving: the note
 * stays with the client.  The reap of an alias does not come here: a
 * kept client that was made a device in place keeps its note, and is
 * reaped without it being read.)
 * @return non-zero when the declined client was ended. */
extern int bounce_relay_kept_left(struct Client *kept);

/** The successor's N is installed: @a new_primary stands beside @a old
 * under one nick until the line that settles them.  The pair is noted on
 * the record that names @a old (hs_succ_old, hs_succ_new), and our legacy
 * links, which were not sent the N, renumber the face they hold to
 * @a new_primary in place (BX P; same nick, same channels).  Nothing else:
 * @a old is another server's client and is neither demoted nor announced
 * here.
 * @param[in] cptr        The link both are behind.
 * @param[in] old         The client that held the nick.
 * @param[in] new_primary The client the N introduced.
 */
extern void bounce_successor_installed(struct Client *cptr, struct Client *old,
                                       struct Client *new_primary);

/** The client @a who is the noted successor of; NULL if none.  A KICK
 * that names @a who before the pair is settled is about the membership
 * the other still holds here, whatever link it comes over: the deciding
 * server's Net Rider KICK, from the pair's own link, or a KICK from a
 * legacy link, which holds the successor's face in the other's channels
 * since its BX P. */
extern struct Client *bounce_successor_predecessor(struct Client *who);

/** Null any session's hs_client that points at this dying client, across
 * the full tokenHash.  exit_one_client's primary BOUNCER_ACTIVE / HOLDING
 * cleanup is gated on bsess->hs_client == bcptr; if a session's view of
 * its primary is stale (pre-existing burst-desync bug), that gate misses
 * and the dying client's pointer is left dangling in hs_client, causing
 * UAF in any subsequent recompute / lookup that reads hs_client.  Call
 * after the gated cleanup so any session still pointing at the corpse
 * gets nulled. */
extern void bounce_null_hs_client_pointing_at(struct Client *cli);

/** Guarded install of session->hs_client from a numeric-lookup result.
 * Refuses the install if `candidate`'s cli_account doesn't match the
 * session's hs_account, logging a warning that names the call site.
 * Returns 1 if accepted, 0 if refused (session->hs_client unchanged
 * unless candidate is NULL, in which case it is cleared). */
extern int bounce_hs_client_assign_checked(struct BouncerSession *session,
                                           struct Client *candidate,
                                           const char *site_label);

/* bounce_session_is_local retired in Phase 5; use session_has_local_holder
 * for the runtime "do we hold this locally?" check. */

/* ---------------------------------------------------------------- */
/* Session state transition funnel                                   */
/* ---------------------------------------------------------------- */

/** Transition kinds.  Every state-changing operation on a
 * BouncerSession goes through bounce_session_transition() with one of
 * these kinds.  The funnel asserts the session invariant on entry and
 * exit; direct mutation of hs_client / hs_aliases[] / hs_state by
 * other code is being phased out.  See .claude/plans/bouncer-state-funnel.md. */
enum bounce_transition_kind {
  BST_REVIVE,                /**< held ghost (this server) -> live primary (this server) */
  BST_ATTACH_LOCAL_ALIAS,    /**< fresh local connection attached as alias of an existing primary */
  BST_DEMOTE_TO_ALIAS,       /**< local primary -> alias of a remote primary */
  BST_REBIND_TO_REMOTE,      /**< local held ghost -> remote-alias replica (peer's primary takes over) */
  BST_PROMOTE_ALIAS,         /**< local alias -> primary (on prior primary's exit) */
  BST_RECEIVE_REMOTE_PRIMARY,/**< peer's BS A says peer holds primary; install hs_client to remote */
  BST_DESTROY                /**< end-of-session (KILL, hold-expiry, BX X) */
};

struct bounce_transition_params {
  /** REVIVE / PROMOTE / REBIND / ATTACH_LOCAL_ALIAS / RECEIVE_REMOTE_PRIMARY:
   * the Client to install as the new primary view.  For ATTACH the
   * Client becomes an alias; for the others it becomes hs_client. */
  struct Client *new_primary;
  /** DEMOTE / REBIND: the local Client being flipped from primary/ghost to alias. */
  struct Client *demoted_alias;
  /** DEMOTE / REBIND: the remote primary the demoted_alias now mirrors. */
  struct Client *peer_primary;
  /** DESTROY: free-text reason for logs and Q broadcasts. */
  const char *reason;
  /** DEMOTE: 1 when the caller already swapped the demoted face to
   * peer_primary toward the legacy links (no retraction Q then). */
  int legacy_done;
};

/** Apply a single state transition to a session.
 *
 * Asserts the session invariant before and after (see
 * .claude/plans/bouncer-state-funnel.md):
 *   - exactly one canonical primary at rest,
 *   - all hs_aliases[] entries resolve to IsBouncerAlias Clients
 *     pointing to that primary,
 *   - hs_state is consistent with hs_client's flags.
 *
 * Emits the canonical wire signal for the kind (BX C / BX P / BX X /
 * legacy Q + N as appropriate) and persists the post-transition state.
 *
 * Returns 0 on success, negative on rejected transition.  This is the
 * sole supported API for changing session->hs_client, hs_aliases[],
 * hs_state once the call-site conversion is complete (Phase 7). */
extern int bounce_session_transition(
    struct BouncerSession *session,
    enum bounce_transition_kind kind,
    const struct bounce_transition_params *params);

/** Verify the session invariant.  Called at funnel entry/exit and
 * from /CHECK / /BOUNCER STATUS audits.  Returns 0 if the invariant
 * holds, negative with a diagnostic written to LS_USER otherwise.
 * Non-fatal — the goal is observability of state-machine drift, not
 * crashing on it. */
extern int bounce_session_assert_invariant(
    struct BouncerSession *session, const char *site);

/** Runtime check: do we currently hold this session locally?
 *
 * Returns non-zero iff this server has a local Client* representing this
 * session — either a live primary, a local held-ghost, or any local
 * alias.  Independent of `hs_origin` (which is historical only per C.1).
 *
 * Use this for "do I own this session's persistence / bursting / channel
 * sync responsibility?" decisions.
 */
extern int session_has_local_holder(struct BouncerSession *session);

/** The server the session's primary (hs_client, live or a held ghost) is
 * a client of; NULL when the session has none.  This, not `hs_origin`,
 * is where the session is held: the origin a record noted goes stale (a
 * ghost rebind keeps it, a merge points it at the server merged into).
 */
extern struct Client *bounce_primary_server(struct BouncerSession *session);

/** Are there any locally-held bouncer sessions on this server?
 *
 * Used to decide whether a fresh server link's burst needs to be gated
 * for legacy-peer convergence.  No held sessions → no risk of two
 * faces colliding on a legacy peer → no gate needed.
 */
extern int bounce_have_local_sessions(void);

/** Periodic check that walks server connections and force-releases
 * any legacy-peer burst gate whose deadline has expired.  Called once
 * per second from a global timer initialized in bounce_init. */
extern void bounce_legacy_burst_gate_tick(void);

/** Event-callback wrapper for the periodic 1-second tick — registered
 * from ircd.c as a TT_PERIODIC timer at server init. */
struct Event;
extern void bounce_legacy_burst_gate_callback(struct Event *ev);

/** Per-link grace period in seconds for the legacy-peer burst gate.
 * Long enough for typical BX-aware peer link establishment and BX R
 * exchange to complete before legacy peers see N's. */
#define BOUNCE_LEGACY_GATE_SECS 30

/*
 * Utility
 */


/** Compute adaptive hold time for a session.
 * @param[in] session Session to compute for.
 * @return Hold time in seconds.
 */
extern time_t bounce_compute_hold_time_ext(struct BouncerSession *session);

/** The attached time of @a session as this server shows it (/CHECK's
 * "Active time", and what the hold shown is earned from): the closed
 * total, plus, for a live session, the stretch that is still open -- its
 * own primary's, or the one the primary's server stated
 * (bounce_open_stretch_shown()).  For showing: only the closed total is
 * kept, sent and armed from. */
extern time_t bounce_active_time_shown(struct BouncerSession *session);

/** Check if bouncer feature is enabled. */
extern int bounce_enabled(void);

/** Check if bouncer is enabled for a specific client (class flag or global). */
extern int bounce_enabled_for(struct Client *cptr);

/** Does BOUNCER_REQUIRE_TLS keep @a cptr, a client of ours, out of every
 * session: the setting is on and the connection is not TLS (#308)?  Such a
 * client neither makes a session nor goes into one -- a login registers
 * in none, beside the account's session when it has one, and a hold
 * turned on is refused.  It is never refused the login itself.  TLS is
 * FLAG_SSL (+z), the test +Z uses, so a WEBIRC gateway's "secure"
 * connection counts as TLS for both.  Always 0 in a build without
 * USE_SSL.
 *
 * The setting is this server's, and this asks about its own clients
 * only: a device or a primary that another server announces (BX C, BS C,
 * N) is taken as that server decided, with no check here.  Every server
 * of a network is meant to run the same setting (doc/readme.features). */
extern int bounce_tls_refused(struct Client *cptr);
/** Is @a cptr a login that BOUNCER_REQUIRE_TLS left outside every
 * session: a registered client of ours, logged in, that the setting
 * refuses (bounce_tls_refused()), with the bouncer on for it
 * (bounce_enabled_for()), and a member of no session -- neither a primary
 * nor a device?  Whether its account has a session is not asked: with
 * one it is registered beside it, without one it was kept from making
 * it.
 *
 * This is the rule for JOIN, PART and delivery, the three places that
 * read it: such a connection's JOIN and PART are an ordinary user's
 * (m_join(), m_part(): nothing is added to or taken from a channel list
 * of the account's persistence profiles, no PART is suppressed, no device
 * of the session loses a channel by it), a session's suppressed PART is
 * not told to it, and the delivery filter (persistence_channel_visible())
 * shows it every channel it is in.
 *
 * It is the same for an account with no session, on purpose: a plaintext
 * connection on a server that requires TLS never writes the account's
 * profile lists by its JOIN or PART and is never filtered by them,
 * session or no session, for as long as it is connected.  Were the
 * session asked here, the answer would change under the connection when
 * the account's session ends or one is made, and the filter would then
 * hide every channel it had joined meanwhile, which are in no list.  That
 * does happen when the setting or the bouncer is turned off while it is
 * connected (the answer goes to 0): those channels stay hidden from it
 * until it joins them again (doc/readme.features).
 *
 * Never a member of a session, plaintext as it may be: a primary or a
 * device from before the setting was turned on stays what it was.  Never
 * a client the bouncer is off for: BOUNCER_REQUIRE_TLS is on by default
 * and BOUNCER_ENABLE off, and where there is no bouncer the setting keeps
 * a plaintext login out of nothing (this predicate changes nothing on a
 * server that does not run the bouncer).  0 for a client that is not
 * registered yet, for one with no account, and for another server's
 * user. */
extern int bounce_tls_kept_out(struct Client *cptr);
/** Tell @a cptr, a plaintext login that BOUNCER_REQUIRE_TLS kept out of
 * every session (bounce_auto_resume()'s BOUNCE_RESUME_PLAINTEXT), why it
 * has none and what to do: NOTE BOUNCER TLS_REQUIRED.  Called by
 * register_user() once the login is certain to register, inside the
 * labeled batch of the line that completed registration, and by
 * bounce_tls_login_beside() for a later login.
 *
 * The wording promises what a TLS login would get, asked of the chooser
 * and the route rule a registration uses: beside a session that login
 * would go into, "reconnect with TLS to use it"; beside sessions it would
 * go into none of (passed over, a primary of another identity, no room,
 * another Keycloak user's), only that it is beside the account's session
 * and that sessions take TLS connections only -- a TLS login there
 * registers alone or is refused; with no session of the account, that it
 * has none.  It is worded for the Keycloak id the login brought: the
 * client's own here, the one handed to bounce_tls_login_beside() there.
 *
 * Once for a connection (cli_bnc_tls_noted()): a second call on the same
 * connection sends nothing.
 * @param[in] cptr    The client, registering in no session.
 * @param[in] account The account whose session it is beside; NULL when
 *                    the account has none (it made none). */
extern void bounce_tls_login_note(struct Client *cptr, const char *account);
/** A login to @a account has completed on @a cptr, a registered
 * connection of ours (a services AUTH, SASL after registration, an
 * SVSMODE +r).  Such a login joins and makes no session, TLS or not; a
 * plaintext one under BOUNCER_REQUIRE_TLS whose account has a session is
 * told what a registration is told, once for the connection: that it is
 * beside the session and why (bounce_tls_login_note()).  Nothing for a
 * client that is not registered yet (register_user() tells that one),
 * for a TLS client, with the setting off, with the bouncer off for the
 * connection (bounce_enabled_for(): the setting keeps it out of nothing
 * there, though the server may know the account's session), for a member
 * of a session, or for an account with no session.
 *
 * The caller places it where the line belongs: sasl_auth.c inside the
 * AUTHENTICATE line's labeled batch; an AC from services answers no line
 * of the client's.
 * @param[in] cptr    The client that logged in.
 * @param[in] account The account (the client's own may not be set yet).
 * @param[in] kc_id   That login's Keycloak id, NULL or "" when it brought
 *                    none (the client's own may not be set yet either:
 *                    the NOTE is worded for this id, not for one a
 *                    previous login left on the client). */
extern void bounce_tls_login_beside(struct Client *cptr, const char *account,
                                    const char *kc_id);

/** Get the number of sessions for an account. */
extern int bounce_count(const char *account);

/** Check if an account has any bouncer sessions (ACTIVE or HOLDING).
 * @param[in] account Account name.
 * @return 1 if the account has sessions, 0 otherwise.
 */
extern int bounce_has_sessions(const char *account);

/** Find the best HOLDING session for an account.
 * Prefers local ghosts and most recently disconnected.
 * @param[in] account Account name.
 * @return Session pointer, or NULL if no held sessions.
 */
extern struct BouncerSession *bounce_find_best_held(const char *account);

/** SASL-triggered automatic resume.
 * If account has a held session, resumes it. Otherwise auto-creates one.
 * Called from register_user() before network introduction.
 * @param[in] cptr Newly authenticated client.
 * @param[out] out_session Set to session if resumed or created.
 * @param[out] out_since_time Set to the user's idle time (user->last) for
 *             replay, falling back to disconnect time if unavailable.
 * @return 1 if resumed,
 *         4 if remote alias path selected (caller must call bounce_setup_local_alias),
 *         5 if local alias path selected (caller must call bounce_setup_local_alias),
 *         0 otherwise.
 */
#define BOUNCE_RESUME_NONE           0
#define BOUNCE_RESUME_HELD           1
#define BOUNCE_RESUME_ALIAS_REMOTE   4
#define BOUNCE_RESUME_ALIAS_LOCAL    5
#define BOUNCE_RESUME_REJECT_DUPLICATE 6
/** Defer-and-retry: a peer has unread inbound bytes that may carry a
 * BS C announcing the very session this account is about to attach to.
 * Caller (register_user) should bounce_defer_registration and let the
 * drain-on-BS-C path retry the auto_resume once peer data is processed. */
#define BOUNCE_RESUME_DEFER_PEER_INBOUND 7
/** A session of this account belongs to a different Keycloak user and is
 * still in use: the login is refused, never attached to it (caller
 * register_user exits the client). */
#define BOUNCE_RESUME_REJECT_KC_CONFLICT 8
/** The login's nick is another client's in the nick hash (a deferred nick
 * resolved for an alias attach: check_auth_finished(), the drain's
 * pending-nick resolution) and the route chosen is not that alias: the
 * caller (register_user) answers ERR_NICKNAMEINUSE and lets the client
 * wait for a new NICK, before the route changes anything (W3 12c-2b
 * carry, Minor 1). */
#define BOUNCE_RESUME_NICK_HELD 9
/** A plaintext login under BOUNCER_REQUIRE_TLS (#308): it goes into no
 * session and makes none.  It is not refused: the caller (register_user)
 * goes on as for BOUNCE_RESUME_NONE and, once the login registers, tells
 * it why (bounce_tls_login_note()).  *out_session is the session it
 * registers beside -- the one a TLS login would have gone into, held or
 * live, here or on another server, with room or without
 * (bounce_choose()'s TLS), or where no login can go into the sessions
 * left, one of those (the route BESIDE) -- or NULL when the account has
 * none; the caller attaches it to neither.  A login that
 * asked for that session's own nick is answered ERR_NICKNAMEINUSE by the
 * caller's nick check, as any route other than the alias attach is. */
#define BOUNCE_RESUME_PLAINTEXT 10
/** Is @a cptr's nick another client's in the nick hash (it holds it
 * unhashed)?  A registration's route other than the alias attach must not
 * go on under it (W3 12c-2b carry, Minor 1). */
extern int bounce_login_nick_held_elsewhere(struct Client *cptr);
/** The Keycloak id a session belongs to, as this server knows it (its
 * primary's or held ghost's, else an alias's); "" when none is known. */
extern const char *bounce_session_kc_id(struct BouncerSession *session);
/** A session that has no Keycloak id adopts @a id (the transition): the
 * session, every member here that carries none, and the network
 * (BX U kcid=).  A session that has one is never changed. */
extern void bounce_session_adopt_kc_id(struct BouncerSession *session,
                                       const char *id);
/** Does a session of @a account belong to a Keycloak id other than
 * @a kc_id?  (A missing id on either side never conflicts.) */
extern int bounce_account_kc_conflict(const char *account, const char *kc_id);
extern int bounce_auto_resume(struct Client *cptr,
                               struct BouncerSession **out_session,
                               time_t *out_since_time);

/** Set up a local alias for a remote bouncer session.
 * Called from register_user() when bounce_auto_resume() returns
 * BOUNCE_RESUME_ALIAS_REMOTE.  Converts the registering client into
 * a first-class alias: own numeric, channels mirrored from primary
 * with CHFL_ALIAS, BX C broadcast to network.
 * @param[in] sptr The registering client (will be converted in place).
 * @param[in] session The remote session to alias into.
 * @return 0 on success, -1 on failure (caller should fall through to normal registration).
 */
extern int bounce_setup_local_alias(struct Client *sptr,
                                     struct BouncerSession *session);

/*
 * MDBX persistence API (FEAT_BOUNCER_PERSIST)
 */

/** Restore bouncer sessions from MDBX after restart.
 * Creates ghost clients, joins them to channels, registers sessions in hash tables.
 * Called from ircd.c after bounce_init() and metadata_lmdb_init().
 * @return Number of sessions restored, or -1 on error.
 */
extern int bounce_db_restore(void);

/** Persist all local bouncer sessions to MDBX before shutdown.
 * Snapshots ACTIVE sessions and writes all local sessions.
 * Called from server_die()/server_restart() before flush_connections().
 */
extern void bounce_db_shutdown(void);

/** Mark a bouncer session as dirty (needs periodic persist).
 * Called from channel.c on JOIN/PART/KICK and MODE changes that affect
 * channel membership state. The periodic persist timer will snapshot
 * and persist dirty sessions.
 * @param[in] cptr Client whose session to mark dirty.
 */
extern void bounce_mark_dirty(struct Client *cptr);

/** @a cptr shows another host than it did (hide_hostmask() and
 * unhide_hostmask(), once the new host is the one shown): a session's
 * stored record keeps the host its primary shows, so every record that
 * names @a cptr as its primary, live or held, is written again at the
 * next persist tick.  A restore after an unclean restart otherwise shows
 * the host of the record's last write, whatever the user had changed
 * since.  A device's face is not in the record: nothing is marked for
 * it, nor for a user in no session.
 * @param[in] cptr The user whose shown host changed.
 */
extern void bounce_shown_host_changed(struct Client *cptr);

/** Mark @a session itself dirty (hs_dirty) and arm the persist timer,
 * whatever its state: the next tick writes the record
 * (bounce_session_persist_now()) -- a live session's with its channels
 * snapshotted and its unclean-exit stamp recomputed (bounce_record_stamp(),
 * include/bouncer_record.h), a held one as it is (a brief hold or another
 * server's hold carries 0: never ours to bring back).  Every path that makes
 * a client of ours the primary of a live session marks it (the promote,
 * the BX P install, revive, attach), so an unclean exit after the next
 * tick brings the session back held.  NULL is a no-op.
 * @param[in] session Session to mark.
 */
extern void bounce_session_mark_dirty(struct BouncerSession *session);

/** Write @a session's record now: the dirty timer's own body, for a change
 * that may not wait for its tick.  A live primary of ours has its
 * channels snapshotted; the stamp is recomputed (bounce_record_stamp());
 * the dirty mark is cleared, or set again (the timer retries) when the
 * write fails.  Nothing is written for a session we hold nothing of, or
 * with persistence off.  A revoked oper grant is written this way, with
 * @a durable: a record still carrying it would give it back at a restart.
 * @param[in] session Session to write (NULL: no-op).
 * @param[in] durable Commit with an fsync.
 * @return 0, or -1 when the write failed.
 */
extern int bounce_session_persist_now(struct BouncerSession *session,
                                      int durable);

/** Apply one BX U field update to a bouncer alias.
 *
 * The single applier for both directions: the pass inside
 * bounce_emit_alias_update() (this server's copy of every alias of the
 * primary -- its own connections and its replicas of other servers' --
 * which the S2S broadcast deliberately skips for loop prevention) and the
 * bounce_alias_update() receiver (aliases reached over BX U).  Having
 * one body is the point -- the two open-coded dispatches had drifted
 * two fields apart, so local aliases silently never learned account or
 * caps changes.
 *
 * @param[in] alias  A bouncer alias with cli_user() set.  The caller has
 *                   already validated IsBouncerAlias().
 * @param[in] id     Field identity from bounce_alias_field_id().
 * @param[in] value  New value; "" clears for account.
 */
extern void bounce_apply_alias_field(struct Client *alias,
                                     enum BounceAliasField id,
                                     const char *value);

/** Apply an account deauthorization to one client, locally.
 *
 * The shared body of every deauth: the AC U receiver (ms_account) and
 * the Keycloak webhook both call it.  They had separate copies and the
 * copies drifted -- the webhook's omitted the session destroy and the
 * metadata clear, so the deauthing server kept a revivable session and a
 * bounce_db record for an account every peer had discarded.
 *
 * Does NOT emit anything on the network and does NOT send the
 * CAP_ACCNOTIFY channel notice: the receiver relays while the originator
 * broadcasts, and each wraps the notice in its own msgid, so both stay
 * at the call site.
 *
 * The account string is still set on entry and cleared on exit -- the
 * metadata and presence lookups key off it.  The account timestamp and
 * the Keycloak id go with it: they are the removed account's, not the
 * next one's.
 *
 * Every session of the account goes, and a held session whose ghost is
 * acptr loses its aliases too (the way a KILL of the ghost would): with
 * the account gone there is nothing to revive into.  The ghost itself is
 * left to the caller, which is still using acptr.
 *
 * @param[in] acptr  A client with IsAccount() set.
 * @return Non-zero when acptr is a local held ghost that the caller must
 *         now exit (ClearBouncerHold + exit_client) once it is done with
 *         it: its session is gone and no timer will ever remove it.
 */
extern int bounce_account_deauth_apply(struct Client *acptr);

/** Null every alias's alias_primary that points at a departing client.
 *
 * The mirror of bounce_null_hs_client_pointing_at() for the other
 * direction.  exit_client() does not promote or reap aliases when hold
 * is disabled (bounce_should_hold() returning NULL, e.g. G-line
 * enforcement), so a surviving alias can outlive its primary; once
 * free_client() recycles the struct, the next alias->primary rewrite in
 * ircd_relay.c reads freed memory.
 *
 * @param[in] gone  The client being removed.
 */
extern void bounce_null_alias_primary_pointing_at(struct Client *gone);

/** An alias of ours left without a primary (an orphan) is given at least
 * BOUNCE_ORPHAN_GRACE seconds for a session end or a promote on its way to
 * reach it; the orphan sweep then re-points it or exits it, never later
 * than BOUNCE_ORPHAN_WAIT_MAX seconds after the oldest unswept orphan was
 * made (bounce_orphan_alias_sweep()).  Its input is held meanwhile
 * (s_bsd.c input_held()), within a bound derived from these. */
#define BOUNCE_ORPHAN_GRACE     2
#define BOUNCE_ORPHAN_WAIT_MAX  10

/** How many orphan sweep passes have run (a held device's input asks
 * whether one has run since it asked for one). */
extern unsigned int bounce_orphan_sweep_count(void);

/** Run the orphan sweep at the next timer pass, its grace or not (a held
 * device's input reached its bound): never inline, so a caller inside a
 * read is never re-entered by an exit. */
extern void bounce_orphan_sweep_now(void);

#endif /* INCLUDED_bouncer_session_h */
