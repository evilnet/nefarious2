/*
 * IRC - Internet Relay Chat, include/metadata.h
 * Copyright (C) 2024 Nefarious Development Team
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
 * @brief Metadata storage declarations (IRCv3 draft/metadata-2).
 *
 * Implements IRCv3 draft/metadata-2 extension for user/channel key-value storage.
 *
 * Specification: https://ircv3.net/specs/extensions/metadata
 * Capability: draft/metadata-2
 */
#ifndef INCLUDED_metadata_h
#define INCLUDED_metadata_h

#ifndef INCLUDED_metadata_lww_h
#include "metadata_lww.h"

#endif
#ifndef INCLUDED_metadata_prereg_h
#include "metadata_prereg.h"
#endif

/* The metadata capability half of "metadata-aware": draft/metadata-2
 * today.  The owner (2026-11-12): draft/metadata-3 will not replace it,
 * "it's just another layer; we'll ultimately have to handle both" -- a
 * second capability is OR'd in here (and in MetadataCapIn()), every site
 * asks MetadataAware() / MetadataCapActive(), and version-specific
 * differences stay at the edges.  The caller includes client.h and
 * capab.h. */
#define MetadataCapActive(cli)  CapActive((cli), CAP_DRAFT_METADATA2)
/* A CapSet (a CAP REQ's removals, say) names the metadata capability. */
#define MetadataCapIn(set)      CapHas((set), CAP_DRAFT_METADATA2)
/* A capability is the metadata capability, or batch: the two that make a
 * client metadata-aware. */
#define MetadataAwareCap(cap)   ((cap) == CAP_DRAFT_METADATA2 || (cap) == CAP_BATCH)
/* A metadata capability is offered now (CAP LS lists it): its switch.  A
 * second metadata capability's switch is OR'd in here.  The caller
 * includes ircd_features.h. */
#define MetadataCapOffered()    feature_bool(FEAT_CAP_draft_metadata_2)
/* evilnet.github.io/metadata-batch is offered now: its switch on,
 * METADATA_BATCH_MAX_LINES above 0 (0 withdraws it), and a metadata
 * capability offered (without one the batch cannot be used).  What
 * cap_offered_at() (m_cap.c), the capability's announce hook
 * (feature_notify_metadata_batch_capvalue()) and the opening of a batch
 * (m_batch.c) each ask. */
#define MetadataBatchOffered() \
  (feature_bool(FEAT_CAP_evilnet_metadata_batch) \
   && feature_int(FEAT_METADATA_BATCH_MAX_LINES) > 0 && MetadataCapOffered())

/** @a cli is a metadata-aware client: the metadata capability AND batch
 * both active on its connection.  "This specification depends on the
 * batch capability which MUST be negotiated to use draft/metadata-2"; the
 * owner's reading (2026-11-12): negotiating draft/metadata-2 is a no-op
 * until batch is negotiated too -- the proposed draft/metadata-3
 * (ircv3-specifications PR #613) words the same rule: "A metadata-aware
 * client is a client who has negotiated both the draft/metadata-3
 * capability and the batch capability."  The cap is ACKed alone (the order
 * of negotiation is never enforced).  After registration a client that is
 * not metadata-aware is treated exactly as one without the cap, until
 * batch is there, and again whenever either is dropped (which clears its
 * subscriptions: m_cap.c).  During registration negotiation is still in
 * progress, and batch is judged when it ends (owner, 2026-11-12, "the
 * order of capability negotiation is not significant and MUST NOT be
 * enforced"): a client with the metadata capability may SET, SUB and
 * UNSUB before batch arrives (their replies are not batches), and
 * metadata_burst_self_to_client() decides once, at registration
 * (metadata_registration_check()).  CapActive() reads the capabilities of
 * every connection of a bouncer session on its primary, so there this is
 * the session's answer, not one device's (CapOwnHas() is the test of one
 * connection). */
#define MetadataAware(cli) (MetadataCapActive(cli) && CapActive((cli), CAP_BATCH))

struct Client;
struct Channel;

/** Maximum length of a metadata key name */
#define METADATA_KEY_LEN 64

/** Our buffer size for a metadata value, its NUL included: a value of up
 * to 1023 bytes can be held, stored and read back.  Not from any spec
 * (draft/metadata-2 only has a server announce its own max-value-bytes);
 * chosen with the first implementation (f8232880).  The limit a client
 * meets is METADATA_MAX_VALUE_BYTES (300), and a peer's row is refused
 * only past this buffer (m_metadata.c metadata_check_received()). */
#define METADATA_VALUE_LEN 1024

/** Visibility levels for metadata */
#define METADATA_VIS_PUBLIC  0  /* Anyone can see */
#define METADATA_VIS_PRIVATE 1  /* Only owner can see */
#define METADATA_VIS_ERROR   2  /* Error response (no such target) */

/** Metadata entry structure */
struct MetadataEntry {
  char key[METADATA_KEY_LEN];           /**< Key name */
  char *value;                          /**< Value (dynamically allocated) */
  int visibility;                       /**< Visibility level */
  struct md_stamp st;                   /**< A channel's row: its LWW stamp
                                         *   (0.0.0: none).  A user's
                                         *   entries leave it zero. */
  struct MetadataEntry *next;           /**< Next entry in list */
};

/* struct MetadataPrereg -- a before-connect write, cli_metadata_prereg --
 * is metadata_prereg.h's, which sizes it with these two limits. */
typedef char metadata_prereg_key_len_check[(MD_PREREG_KEY_LEN == METADATA_KEY_LEN) ? 1 : -1];
typedef char metadata_prereg_value_len_check[(MD_PREREG_VALUE_LEN == METADATA_VALUE_LEN) ? 1 : -1];

/** Metadata subscription for a client: one key of its set
 * (metadata_sub_list() gives the listing, newest first). */
struct MetadataSub {
  char key[METADATA_KEY_LEN];           /**< Key being subscribed to */
  struct MetadataSub *next;             /**< Next (older) subscription in the listing */
  struct MetadataSub *prev;             /**< Previous (newer) one; NULL at the head */
  unsigned int hash;                    /**< Hash of the case-folded key */
};

/** Shutdown the metadata subsystem */
extern void metadata_shutdown(void);

/** Initialize LMDB for metadata persistence.
 * @param[in] dbpath Path to the database directory.
 * @return 0 on success, -1 on error.
 */
extern int metadata_lmdb_init(const char *dbpath);

/** Shutdown LMDB metadata storage. */
extern void metadata_lmdb_shutdown(void);

/** Check if LMDB metadata storage is available.
 * @return 1 if available, 0 if not.
 */
extern int metadata_lmdb_is_available(void);

/** Get account metadata from LMDB, decoding the visibility prefix and
 * stripping it from the returned value.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] value Buffer for the STRIPPED value.
 * @param[in] value_len Size of the value buffer.
 * @param[out] visibility Decoded visibility (METADATA_VIS_PUBLIC/PRIVATE),
 *             or NULL if the caller doesn't need it.
 * @return 0 on success, 1 if not found or expired, -1 on error.
 */
extern int metadata_account_get_vis(const char *account, const char *key,
                                    char *value, size_t value_len, int *visibility);

/** Get account metadata from LMDB. Equivalent to
 * metadata_account_get_vis(account, key, value, METADATA_VALUE_LEN, NULL) —
 * the visibility prefix is decoded and stripped; the caller only sees the
 * raw value.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] value Buffer for value (at least METADATA_VALUE_LEN).
 * @return 0 on success, 1 if not found, -1 on error.
 */
extern int metadata_account_get(const char *account, const char *key, char *value);

/** Set account metadata in LMDB.
 * Store-row encoding (see metadata_account_set_ts in metadata.c): non-exempt
 * permanent rows (metadata_account_set_permanent) always carry a P:/ *:
 * prefix; non-exempt TTL rows (metadata_account_set) carry the prefix only
 * when @a visibility is METADATA_VIS_PRIVATE (bare = public); server-managed
 * keys (metadata_key_is_server_managed) are always stored bare regardless of
 * @a visibility.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] value Value to set (NULL to delete; @a visibility is ignored).
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return 0 on success, -1 on error.
 */
extern int metadata_account_set(const char *account, const char *key, const char *value, int visibility);
extern int metadata_account_set_permanent(const char *account, const char *key, const char *value, int visibility);

/** List all metadata for an account from LMDB. Each entry's value is the
 * STRIPPED form and entry->visibility carries the decoded/rule visibility
 * (see metadata_account_get_vis).
 * @param[in] account Account name.
 * @return Head of metadata list (caller must free).
 */
extern struct MetadataEntry *metadata_account_list(const char *account);

/** Would metadata_account_list() return a row for @a account that
 * @a viewer may view?  Any listed row when the viewer may view every row
 * of the account (metadata_account_viewable(): an oper, a connection
 * logged in to that non-empty account); otherwise only a listed row that
 * decodes PUBLIC (a server-managed key, stored bare, reads private), so a
 * stranger is not told that an account holding only private rows exists
 * (owner, 2026-12-02).  Stops at the first such row instead of reading
 * them all.  Tombstones are not rows (they live in the clock store).
 * @param[in] viewer The client asking (NULL: nobody's connection).
 * @param[in] account Account name.
 * @return 1 yes; 0 no, the store unavailable, or a read error.
 */
extern int metadata_account_has_rows(struct Client *viewer, const char *account);

/*
 * Read Marker API (IRCv3 draft/read-marker)
 *
 * Read markers are stored in the metadata LMDB environment (available on
 * all servers, not just storing servers). Uses a dedicated "readmarkers" DBI.
 */

/** Get the read marker timestamp for an account and target.
 * @param[in] account Account name.
 * @param[in] target Channel name or nick.
 * @param[out] timestamp Buffer for timestamp (at least 32 bytes).
 * @return 0 on success, 1 if not found, -1 on error.
 */
extern int metadata_readmarker_get(const char *account, const char *target, char *timestamp);

/** Set the read marker timestamp for an account and target.
 * Only updates if the new timestamp is greater than the stored one.
 * @param[in] account Account name.
 * @param[in] target Channel name or nick.
 * @param[in] timestamp Unix timestamp (seconds.milliseconds as string).
 * @return 0 on success (updated), 1 if not updated (older timestamp), -1 on error.
 */
extern int metadata_readmarker_set(const char *account, const char *target, const char *timestamp);

/** Visit every read marker stored for an account: its target name and
 * timestamp string, in key (target-name) order -- it does not sort or
 * bound by timestamp itself; a caller wanting the newest N decides that.
 * A stored row that is no marker (a timestamp of 32 bytes or more, a
 * target longer than CHANNELLEN) is handed to @a cb with @a target and
 * @a ts both NULL, so a caller that bounds the walk by its calls counts
 * every row read: @a cb must expect it.
 * @param[in] account Account name.
 * @param[in] cb Called once per row; a nonzero return stops the walk.
 * @param[in] arg Opaque pointer passed through to @a cb.
 * @return the number of rows visited, or -1 on error.
 */
extern int metadata_readmarker_foreach(const char *account,
                       int (*cb)(const char *target, const char *ts, void *arg),
                       void *arg);

/** Clear all metadata for an account in LMDB.
 * @param[in] account Account name.
 * @return 0 on success, -1 on error.
 */
extern int metadata_account_clear(const char *account);

/** Purge expired metadata entries from LMDB.
 * Called periodically to enforce METADATA_CACHE_TTL.
 * @return Number of entries purged, or -1 on error.
 */
extern int metadata_account_purge_expired(void);

/** Load metadata from LMDB for a logged-in user.
 * Called when a user logs into an account.
 * @param[in] cptr Client that just logged in.
 * @param[in] account Account name.
 */
extern void metadata_load_account(struct Client *cptr, const char *account);
/** metadata_load_account(), saying whether a server with no store empties
 * the client's memory first (@a scrub: any change of the client's
 * account, a client of ours or a remote one; not a remote client's
 * introduction, nor a services rename).  A remote client keeps the
 * entries of its mode-synced keys through a scrub: its mode letters
 * noted them, and they follow its mode flags, not its account.
 * metadata_load_account() always scrubs. */
extern void metadata_load_account_ex(struct Client *cptr, const char *account,
                                     int scrub);

/** Get metadata for a client.
 * @param[in] cptr Client to get metadata from.
 * @param[in] key Key name.
 * @return Metadata entry or NULL if not found.
 */
extern struct MetadataEntry *metadata_get_client(struct Client *cptr, const char *key);

/** Set metadata for a client.
 * @param[in] cptr Client to set metadata on.
 * @param[in] key Key name.
 * @param[in] value Value to set (NULL to delete).
 * @param[in] visibility Visibility level (METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE).
 * @return 0 on success, -1 on error.
 */
extern int metadata_set_client(struct Client *cptr, const char *key, const char *value, int visibility);

/** Insert or update a client's in-memory metadata entry only — no store
 * write, no doc mirror.  The read-path counterpart to metadata_set_client:
 * use this to cache a value a read already fetched from the store (GET
 * fallback promotion, lazy fill) so the read never re-enters the write
 * chokepoint.
 * @param[in] cptr Client whose in-memory cache gets the entry.
 * @param[in] key Key name.
 * @param[in] value Value to cache (non-NULL).
 * @param[in] visibility Visibility level, decoded from the store row.
 * @return The new-or-updated entry, or NULL on bad args / allocation failure.
 */
extern struct MetadataEntry *metadata_memory_put(struct Client *cptr, const char *key,
                                                  const char *value, int visibility);

/** Insert or update a channel's in-memory metadata entry only — no store
 * write, no doc mirror.  The channel counterpart to metadata_memory_put:
 * use this to cache a value a read already fetched from the store (GET
 * fallback promotion) so the read never re-enters metadata_set_channel,
 * which is now the +R persist chokepoint (B1).
 * @param[in] chptr Channel whose in-memory cache gets the entry.
 * @param[in] key Key name.
 * @param[in] value Value to cache (non-NULL).
 * @param[in] visibility Visibility level, decoded from the store row.
 * @return The new-or-updated entry, or NULL on bad args / allocation failure.
 */
extern struct MetadataEntry *metadata_channel_memory_put(struct Channel *chptr, const char *key,
                                                          const char *value, int visibility);

/** Remove a channel's in-memory metadata entry only — no store write, no
 * doc mirror.  The channel counterpart to metadata_memory_del.
 * @param[in] chptr Channel whose in-memory cache loses the entry.
 * @param[in] key Key name to remove.
 * @return 1 if an entry was removed, 0 if none matched / bad args.
 */
extern int metadata_channel_memory_del(struct Channel *chptr, const char *key);
/** List all metadata for a client.
 * @param[in] cptr Client to list metadata for.
 * @return Head of metadata list (read-only).
 */
extern struct MetadataEntry *metadata_list_client(struct Client *cptr);

/** Emit the draft/metadata-2 self-metadata BATCH to @a to.
 *
 * The registration check is folded in (metadata_registration_check()):
 * a client that is not metadata-aware when it runs gets nothing, and loses
 * what it set before registration.  Used by
 * register_user (normal path) and the bouncer-revive / alias-setup
 * fast paths so each emit point doesn't have to repeat the BATCH
 * open / METADATA loop / batch end sequence.
 *
 * @param[in] to Client receiving the burst (must be local).
 * @param[in] path Which registration: MD_REG_FRESH (introduced by N after
 *   the burst), MD_REG_ATTACH (a device attached to a session: known to
 *   the network), MD_REG_REVIVE (a held session's client revived: known
 *   to the network, its memory the session's own).
 */
extern void metadata_burst_self_to_client(struct Client *to, int path);

/** metadata_burst_self_to_client()'s registration paths. */
#define MD_REG_FRESH  0   /**< register_user()'s own: the N follows */
#define MD_REG_ATTACH 1   /**< a device attaching (bounce_setup_local_alias()) */
#define MD_REG_REVIVE 2   /**< a held session revived (register_user()) */

/** The registration check (owner, 2026-11-12): whether batch was
 * negotiated is judged once, when registration ends -- the point the
 * registration burst goes out, on each path (register_user(), the bouncer
 * revive, a device attach; metadata_burst_self_to_client() runs it).
 * A metadata-aware client keeps what it set before registration -- and
 * when it is logged in by then, those writes are merged into its account
 * (owner, 2026-11-13: metadata_prereg.h's rule, metadata_prereg_merge()).
 * One that is not never became metadata-aware: its own keys (a client
 * with no account: everything it set before registration), its
 * before-connect writes and its subscriptions are dropped, and it is
 * inert from then on.
 * Nothing of the metadata batch meter is cleared: a batch taken before
 * registration was judged on the SASL account's debt, the same account's.
 * @param[in] cptr A local client completing registration.
 * @param[in] path As for metadata_burst_self_to_client().
 * @return Non-zero if it is metadata-aware.
 */
extern int metadata_registration_check(struct Client *cptr, int path);

/** Note a before-connect write of @a cptr (a client of ours still
 * registering) to itself: the last write per key is kept, with @a st, the
 * time its SET was accepted, until registration ends
 * (cli_metadata_prereg).  Sets and deletes are each capped at the key cap
 * of what the connection is at that moment (metadata_key_cap() of
 * metadata_holder_of(): an account's once SASL has succeeded, else an
 * unauthenticated user's; md_prereg_fits()): it never holds more user
 * keys than that, so no more of either can matter.
 * @return 0, -1 on allocation failure, -2 when the note is over its cap
 *   (the SET is to be refused: LIMIT_REACHED). */
extern int metadata_prereg_record(struct Client *cptr, const char *key,
                                  const char *value, int visibility,
                                  const struct md_stamp *st);

/** Note a before-connect CLEAR of @a cptr, stamped @a st (the time it
 * was accepted): every earlier note goes, and the CLEAR is the only note
 * until later writes are noted after it (md_prereg_note_clear()).  The
 * note keeps the CLEAR's floor too, read here from the wall clock
 * (metadata_floor_now()); the merge at the end of registration raises it.
 * @return 0, or -1 on allocation failure (nothing changed). */
extern int metadata_prereg_record_clear(struct Client *cptr,
                                        const struct md_stamp *st);

/** A key a CLEAR deletes: not server-managed (draft/persistence/), not
 * internal (md_key_replicable(): last_present, the CLEAR floor). */
extern int metadata_key_clearable(const char *key);

/** The account's CLEAR floor (owner, 2026-11-13): the stamp of its latest
 * CLEAR, kept in its store as an internal tombstone row, purged with the
 * tombstones (METADATA_TOMBSTONE_TTL, never sooner than STALE_AFTER).
 * @return 1 and @a out set when there is one. */
extern int metadata_account_floor_get(const char *account, struct md_stamp *out);

/** The CLEAR floor's key: an internal tombstone row, on the wire only as
 * "=<acct> <stamp> $cleared D" / "%<#chan> <stamp> $cleared D" (M4). */
#define MD_KEY_CLEAR_FLOOR "$cleared"

/** The floor of a channel CLEAR by a chanop who is not an oper: as
 * MD_KEY_CLEAR_FLOOR, but it does not cover MD_KEY_HISTORY_LIMIT, which
 * only an oper may write.  A key of its own, so a server that does not
 * know it drops the row instead of taking it for a floor over every key. */
#define MD_KEY_CHANOP_FLOOR "$cleared.chanop"

/** The channel key HISTORY SET LIMIT writes; only an oper may. */
#define MD_KEY_HISTORY_LIMIT "history.limit"

/** Record a CLEAR of @a account at @a tc: the floor goes up to @a tc, never
 * down (md_floor_raises()).
 * @return 1 raised, 0 already there or higher (or no store), -1 when the
 * store refused it. */
extern int metadata_account_floor_raise(const char *account,
                                        const struct md_stamp *tc);

/** Whether a CLEAR floor stamped @a st is still in force here
 * (md_floor_in_force() with the tombstones' lifetime, 0 for ever): one
 * past it is neither sent nor taken (M4). */
extern int metadata_floor_alive(const struct md_stamp *st);

/** Whether @a account has a CLEAR floor in force (md_floor_in_force()). */
extern int metadata_account_floor_in_force(const char *account);

/** Does the account's floor turn the incoming row @a in for @a key into a
 * tombstone (md_floor_converts(): a live row of a key a CLEAR deletes,
 * older than a floor in force)?
 * @return 1 and @a floor set to the floor's stamp when it does. */
extern int metadata_floor_converts(const char *account, const char *key,
                                   const struct md_version *in,
                                   struct md_stamp *floor);

/** Call @a each with every live user key of @a account in the store and
 * its visibility -- not a server-managed key (draft/persistence/), not an
 * internal one (md_key_replicable(): last_present) -- once the walk is
 * over, so @a each may write the store.  The set a CLEAR deletes beyond
 * the keys its client held in memory, and all a before-connect CLEAR
 * deletes at the merge.
 * @param[in] account Account name.
 * @param[in] each Called per key.
 * @param[in] arg Passed to @a each. */
extern void metadata_account_clear_keys(const char *account,
                                        void (*each)(void *arg, const char *key,
                                                     int vis),
                                        void *arg);

/** Drop @a cptr's before-connect writes. */
extern void metadata_prereg_free(struct Client *cptr);

/** Hand @a from's before-connect writes to @a to (a bouncer revive: the
 * connection that registered becomes the held session's client), dropping
 * any @a to had. */
extern void metadata_prereg_move(struct Client *to, struct Client *from);

/** Announce to the network the keys a client of ours set before
 * registration and kept (a metadata-aware client with no account): run by
 * register_user() after the client's N, since a peer drops a line for a
 * client it does not know.  The keys were kept in memory only until then
 * (metadata_client_write()).
 * @param[in] cptr A local client that has just been introduced.
 */
extern void metadata_announce_registered(struct Client *cptr);

/** Clear all metadata for a client.
 * @param[in] cptr Client to clear.
 */
extern void metadata_clear_client(struct Client *cptr);

/** Get metadata for a channel.
 * @param[in] chptr Channel to get metadata from.
 * @param[in] key Key name.
 * @return Metadata entry or NULL if not found.
 */
extern struct MetadataEntry *metadata_get_channel(struct Channel *chptr, const char *key);

/** Set metadata for a channel. THE persist chokepoint for +R (registered)
 * channel metadata (B1): memory half always runs (metadata_channel_memory_put/
 * _del); for a MODE_REGISTERED channel the change is also persisted via
 * metadata_account_set_permanent(chptr->chname, ...) through the single
 * store chokepoint, metadata_account_set_ts (on crdt-mesh the CRDT doc
 * mirror also rides that chokepoint).
 * Not +R: memory only. See metadata.c for the full contract.
 * @param[in] chptr Channel to set metadata on.
 * @param[in] key Key name.
 * @param[in] value Value to set (NULL to delete).
 * @param[in] visibility Visibility level (METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE).
 * @return 0 on success, -1 on error.
 */
extern int metadata_set_channel(struct Channel *chptr, const char *key, const char *value, int visibility);

/** Hydrate a channel's in-memory metadata (chptr->metadata) from the
 * persistent store — the LOAD half of the B3 ±R transition hook.  Inserts
 * every stored "#chan\0key" row not already present in memory via
 * metadata_channel_memory_put (memory-only, NO notify — hydration, not a
 * change event); rows already in memory are left untouched.  Frees the
 * transient list it fetches.  At burst/restart memory is empty, so this
 * materializes the full persisted set (the restart-hydration path).
 * @param[in] chptr Channel to hydrate.
 */
extern void metadata_channel_load(struct Channel *chptr);

/** List all metadata for a channel.
 * @param[in] chptr Channel to list metadata for.
 * @return Head of metadata list (read-only).
 */
extern struct MetadataEntry *metadata_list_channel(struct Channel *chptr);

/** Clear all metadata for a channel.
 * @param[in] chptr Channel to clear.
 */
extern void metadata_clear_channel(struct Channel *chptr);

/** Count metadata entries for a client.
 * Server-managed entries (draft/persistence/...) are excluded from
 * the count so they do not consume the user-facing key budget.
 * @param[in] cptr Client to count.
 * @return Number of user-managed metadata entries.
 */
extern int metadata_count_client(struct Client *cptr);

/** Count metadata entries for a channel.
 * Server-managed entries are excluded from the count.
 * @param[in] chptr Channel to count.
 * @return Number of user-managed metadata entries.
 */
extern int metadata_count_channel(struct Channel *chptr);

/** Count persisted metadata keys for an account (or a +R channel), only
 * those that count toward the cap (metadata_key_counts()).  Used where
 * there is no in-memory MetadataEntry list to walk: METADATA_MAX_KEYS for
 * the oper "*account" SET path, the key ceiling for a peer's account row.
 * Bounded: stops counting at @a limit + 1 so a pathological account
 * cannot make the scan unbounded.
 * @param[in] account Account name.
 * @param[in] limit The most keys the caller compares against (negative: 0).
 * @return Number of keys (possibly capped at @a limit + 1), or 0 on
 *         storage unavailable/error.
 */
extern int metadata_account_count_keys(const char *account, int limit);

/** Test whether a metadata key is server-managed.
 * Server-managed keys live under the reserved prefix (draft/persistence/...).
 * They are written exclusively by server-side logic, never
 * by direct METADATA SET from a client, and do not count against the
 * per-target key-count limit.
 * @param[in] key Metadata key name.
 * @return Non-zero if the key is server-managed.
 */
extern int metadata_key_is_server_managed(const char *key);

/** Remove every stored row of @a name (an account or a channel), value
 * rows and clock rows alike, leaving no tombstone -- a channel that lost
 * on TS (metadata_channel_forget()), whose rows must not beat the
 * winner's.  Unlike metadata_account_clear(), which deletes with a fresh
 * stamp.  @return 0, or -1 (no store, a name over CHANNELLEN, an error). */
extern int metadata_account_forget(const char *name);

/* Channel metadata, LWW-stamped like an account's (metadata audit
 * 2026-11-23 item 1; owner's rulings 2026-11-24).  Every channel keeps
 * its rows' stamps and its tombstones in memory (chptr->metadata,
 * chptr->metadata_dead); a +R channel keeps them in the store too,
 * under each row's own stamp.  A tombstone lives tombstone_lifetime(),
 * as an account's does. */

/** @a key's version on @a chptr: memory, else (+R) the store.  A store
 * clock that does not decode is read as no clock (none), with a log
 * line: a write or a peer's row replaces it.
 * @return 0 (a live row or a tombstone in @a out), 1 (none), -1 (error). */
extern int metadata_channel_get_version(struct Channel *chptr, const char *key,
                                        struct md_version *out, char *valbuf,
                                        size_t vlen);

/** Merge one stamped row into @a chptr by the LWW rule (md_lww_take): on
 * taking it, memory changes and a +R channel's store gets the row under
 * its own stamp; the stamp is folded into the HLC.  @a old_vis (may be
 * NULL) gets the visibility a change is told with: the replaced live
 * row's, else the row's own.
 * @return 1 taken, 2 taken but saying the same thing, 0 kept the local
 * version, -1 error. */
extern int metadata_channel_merge(struct Channel *chptr, const char *key,
                                  const struct md_version *in, int *old_vis);

/** A write made here (a client's SET or delete, HISTORY SET): stamped now
 * (after every stamp this server has seen), past the row it replaces --
 * for a channel no longer registered, past the store's clock too (the
 * -R's tombstones) -- and merged.  @a out (may be NULL) gets the version
 * written, for the wire; its value is @a value.
 * @return as metadata_channel_merge(); -1 also when no stamp beats the
 * row, or the store's clock for it cannot be read (nothing written). */
extern int metadata_channel_write(struct Channel *chptr, const char *key,
                                  const char *value, int vis,
                                  struct md_version *out);

/** @a chptr lost on channel TS (owner, 2026-11-24): drop every row, every
 * tombstone and the CLEAR floor, and its stored rows
 * (metadata_account_forget()), so the winner's rows are taken whatever
 * their stamps.  Tells no one: the caller does. */
extern void metadata_channel_forget(struct Channel *chptr);

/** Take @a chptr's in-memory rows off the channel and free its tombstones
 * and CLEAR floor (chptr->metadata, chptr->metadata_dead), leaving the
 * store alone: a server MODE that re-dates a channel and sets +R drops
 * the re-created channel's interim metadata, so the +R load brings the
 * registration's stored rows back.  Tells no one: the caller does, from
 * the old rows.  NULL-safe.
 * @return The old live rows (the caller frees them with
 * metadata_free_entry_list()), or NULL. */
extern struct MetadataEntry *metadata_channel_memory_drop(struct Channel *chptr);

/** Free a list of metadata entries (NULL-safe). */
extern void metadata_free_entry_list(struct MetadataEntry *head);

/** Raise @a chptr's CLEAR floor @a floor_key (MD_KEY_CLEAR_FLOOR or
 * MD_KEY_CHANOP_FLOOR) to @a st (memory; +R: the store too).
 * @return 1 raised, 0 already there or higher. */
extern int metadata_channel_floor_raise(struct Channel *chptr,
                                        const char *floor_key,
                                        const struct md_stamp *st);

/** @a chptr's CLEAR floor @a floor_key, when it has one in memory.
 * @return 1 and @a out set when there is one. */
extern int metadata_channel_floor_get(struct Channel *chptr,
                                      const char *floor_key,
                                      struct md_stamp *out);

/** Whether the live row @a in of @a key, written before @a chptr's CLEAR
 * floor (md_floor_converts()), becomes a tombstone at the floor's stamp
 * (@a floor gets it), as an account's does (metadata_floor_converts()). */
extern int metadata_channel_floor_converts(struct Channel *chptr,
                                           const char *key,
                                           const struct md_version *in,
                                           struct md_stamp *floor);

/** Visit @a chptr's live rows and its tombstones still in force (the
 * link burst's set); @a cb returning non-zero stops the walk. */
extern void metadata_channel_foreach_version(struct Channel *chptr,
                                             int (*cb)(const char *key,
                                                       const struct md_version *v,
                                                       void *arg),
                                             void *arg);

/** Whether @a key counts toward a target's key cap (metadata_key_cap())
 * (owner, 2026-11-24).  The cap is for a target's own keys: a server-managed key
 * (draft/persistence/...), a mode-synced key on a user (umode.*,
 * chathistory.nostorage, chathistory.pm), and a key in the IRCv3 metadata
 * registry (ircv3.net/registry, its user or channel list) stand outside it.
 * Each of those is one of a fixed few, so the store stays bounded.
 * @param[in] key The key.
 * @param[in] is_channel Non-zero for a channel target.
 * @return non-zero if it counts. */
extern int metadata_key_counts(const char *key, int is_channel);

/** The draft/metadata-2 max-keys value: "the maximum number of keys a
 * client is allowed to set on its own nickname" -- an account's cap
 * (metadata_key_cap(MD_HOLDER_ACCOUNT), METADATA_MAX_KEYS) plus
 * every key outside the cap a client may set on itself (the registry's
 * user keys and the mode-synced keys that are not server-managed). */
extern int metadata_max_keys_total(void);

/** Who holds a metadata target, as far as the limits go. */
enum md_holder {
  MD_HOLDER_ACCOUNT,   /**< a logged-in user (or a stored account's rows) */
  MD_HOLDER_CHANNEL,   /**< a channel */
  MD_HOLDER_UNAUTH     /**< a user not logged in */
};

/** The most keys that count toward the cap a server keeps for one target
 * it did not write: four times the holder's cap (metadata_key_cap()), and
 * never under four times 20 (80).  The cap itself is the writing server's (owner,
 * 2026-11-24): a server applies a peer's row whatever its own cap says,
 * or a server with a lower cap -- or both halves of a split filling the
 * last places with different keys -- would hold another set of keys than
 * its peers for good, which no pull can repair.  The ceiling only stops a
 * runaway peer.  A channel's tombstones are held to it too (the oldest
 * goes past it). */
extern int metadata_key_ceiling(enum md_holder who);

/** The most keys that count toward the cap a holder may set: its own
 * setting (METADATA_MAX_KEYS_CHANNEL, METADATA_MAX_KEYS_UNAUTH) or, when
 * that is unset (-1), METADATA_MAX_KEYS.  A negative result reads as 0. */
extern int metadata_key_cap(enum md_holder who);

/** The most subscriptions a connection may hold: METADATA_MAX_SUBS, or
 * METADATA_MAX_SUBS_UNAUTH when not logged in and that is set. */
extern int metadata_sub_cap(int logged_in);

/** The holder kind of a client: MD_HOLDER_ACCOUNT when it is logged in
 * with a non-empty account -- or, a connection of ours still registering,
 * once SASL has succeeded (cli_saslaccount(), the login registration
 * applies) -- else MD_HOLDER_UNAUTH. */
extern enum md_holder metadata_holder_of(const struct Client *cptr);

/** Check if a viewer can see a metadata entry.
 * @param[in] viewer Client viewing the metadata.
 * @param[in] owner Client owning the metadata (NULL for channel metadata).
 * @param[in] entry Metadata entry to check.
 * @return Non-zero if visible.
 */
extern int can_view_metadata(struct Client *viewer, struct Client *owner,
                             struct MetadataEntry *entry);

/** can_view_metadata() for an entry of channel @a chptr. */
extern int can_view_channel_metadata(struct Client *viewer,
                                     struct Channel *chptr,
                                     struct MetadataEntry *entry);

/** THE rule of who may view an entry of @a visibility (owner, 2026-11-30):
 * every path that sends a key or a value to a client asks it (through
 * can_view_metadata() / can_view_channel_metadata() where it holds an
 * entry).  PUBLIC: everyone (who may see the target: the caller's test).
 * PRIVATE, or any visibility this rule does not know: opers; for a user's
 * entry (@a owner, @a chptr NULL) its owner's own connections -- the same
 * client, or a client logged in to the owner's NON-EMPTY account
 * (metadata_account_viewable()); for a channel's (@a chptr) a member, not
 * a zombie, who is chanop or halfop (oplevels are not taken into
 * account).  A client with no User (a server port's) views no private
 * entry.
 * @param[in] viewer Client the entry would be sent to.
 * @param[in] owner Client the entry belongs to (NULL for a channel's).
 * @param[in] chptr Channel the entry belongs to (NULL for a user's).
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return Non-zero if @a viewer may be sent it. */
extern int metadata_entry_viewable(struct Client *viewer, struct Client *owner,
                                   struct Channel *chptr, int visibility);

/** Whether @a viewer may read a key of @a visibility of channel @a chptr:
 * the check METADATA <channel> GET applies -- the channel is a target
 * @a viewer may name (it may see the channel, ShowChannel(), or it is an
 * oper) and metadata_entry_viewable() lets it view the entry.  LIST's
 * avatar tag asks the same (metadata_list_avatar()), so a LIST row never
 * shows what GET would refuse: a +s channel LIST names to a client
 * invited to it (IsInvited()) or to a local oper listing secret channels
 * is no GET target for them.
 * @param[in] viewer Client the value would be sent to.
 * @param[in] chptr Channel the key belongs to.
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 * @return Non-zero if @a viewer may be sent it. */
extern int metadata_channel_key_viewable(struct Client *viewer,
                                         struct Channel *chptr, int visibility);

/** The account half of metadata_entry_viewable(): whether @a viewer may
 * view a private entry of @a account -- an oper, or a client logged in to
 * that account when it is not empty (an empty account matches nobody).
 * Also the test for a stored row of an account with no client here
 * (METADATA GET's store fallback). */
extern int metadata_account_viewable(struct Client *viewer, const char *account);

/** THE rule of who may write a key of channel @a chptr from a client
 * (owner, 2026-11-30): a member who is chanop, or an oper member (as
 * before); a halfop only when no private entry is involved -- @a
 * private_key is non-zero when the key exists as private or is being made
 * private (a set, change or delete of a private key, turning a public key
 * private; a CLEAR of a private key).  Never a non-member.  Writes from
 * other servers are not gated.
 * @return Non-zero if @a writer may make the write. */
extern int metadata_channel_writable(struct Client *writer,
                                     struct Channel *chptr, int private_key);

/** Get visibility string for metadata entry.
 * @param[in] entry Metadata entry.
 * @return "*" for public, "private" for private.
 */
extern const char *get_visibility_str(struct MetadataEntry *entry);

/** Free a metadata entry.
 * @param[in] entry Entry to free.
 */
extern void metadata_free_entry(struct MetadataEntry *entry);

/** Free all metadata for a client (called on disconnect).
 * @param[in] cptr Client being freed.
 */
extern void metadata_free_client(struct Client *cptr);
/** Drop @a cptr's in-memory metadata list only: no store row, no
 * subscription, no notice.  For a session device whose account is
 * cleared (bounce_apply_alias_field): it held the account's keys, which
 * the account's deauth removes (metadata_clear_client() on the primary).
 */
extern void metadata_clear_client_memory(struct Client *cptr);

/** Free all metadata for a channel (called on channel destruction).
 * @param[in] chptr Channel being freed.
 */
extern void metadata_free_channel(struct Channel *chptr);

/* Subscription functions */

/** Add a subscription for a client.
 * @param[in] cptr Client subscribing.
 * @param[in] key Key to subscribe to.
 * @return 0 on success or if already subscribed, -1 on a bad argument or
 * no memory (the cap is the caller's: metadata_sub_cap()).
 */
extern int metadata_sub_add(struct Client *cptr, const char *key);

/** Remove a subscription for a client.
 * @param[in] cptr Client unsubscribing.
 * @param[in] key Key to unsubscribe from.
 * @return 0 on success, -1 if not subscribed.
 */
extern int metadata_sub_del(struct Client *cptr, const char *key);

/** Check if a client is subscribed to a key.
 * @param[in] cptr Client to check.
 * @param[in] key Key to check.
 * @return 1 if subscribed, 0 if not.
 */
extern int metadata_sub_check(struct Client *cptr, const char *key);

/** List subscriptions for a client.
 * @param[in] cptr Client to list.
 * @return Head of the listing, newest first (follow MetadataSub::next).
 */
extern struct MetadataSub *metadata_sub_list(struct Client *cptr);

/** Count subscriptions for a client.
 * @param[in] cptr Client to count.
 * @return Number of subscriptions.
 */
extern int metadata_sub_count(struct Client *cptr);

/** Free all subscriptions for a client.
 * @param[in] cptr Client being freed.
 */
extern void metadata_sub_free(struct Client *cptr);

/** Hand @a from's subscriptions to @a to, freeing any @a to had; @a from
 * is left with none.  A bouncer revive (bounce_revive()): the held
 * client takes the reviving connection's subscriptions, which is freed
 * next -- a subscription is the device's, never the session's.  No-op
 * for NULL or @a to == @a from (metadata_prereg_move(), the shape).
 * @param[in] to Client that takes the list.
 * @param[in] from Client that gives it up. */
extern void metadata_sub_move(struct Client *to, struct Client *from);

/** Send metadata subscription notifications when a client joins a channel.
 * @param[in] joiner Client that just joined.
 * @param[in] chptr Channel being joined.
 */
extern void metadata_send_join_notifications(struct Client *joiner, struct Channel *chptr);

/** The avatar a LIST row for @a chptr carries to @a to, as the
 * evilnet.github.io/avatar tag (reply_tag.h): with the LIST_AVATAR_TAG
 * feature on, to a local user that has message-tags, is metadata-aware
 * (MetadataAware(), as metadata_send_join_notifications() asks) and is
 * subscribed to `avatar` (list_avatar_wanted()), the channel's `avatar`
 * key when it is public, set, and one METADATA <channel> GET avatar would
 * give @a to (metadata_channel_key_viewable(); list_avatar_value()).
 * Read from the channel's memory: no store read.
 * @param[in] to Client the LIST is for.
 * @param[in] chptr Channel of the row.
 * @return The value (the channel's own storage), or NULL for no tag.
 */
extern const char *metadata_list_avatar(struct Client *to, struct Channel *chptr);

/** Note that @a chptr's avatar @a value was left off @a to's LIST row
 * because it did not fit (send_reply_tag() returned 1): a debug-level
 * log line naming the channel, no server notice.  The row itself went
 * out whole, without the tag.
 * @param[in] to Client the LIST is for.
 * @param[in] chptr Channel of the row.
 * @param[in] value The value that did not fit.
 */
extern void metadata_list_avatar_unsent(struct Client *to, struct Channel *chptr,
                                        const char *value);

/** Notify local draft/metadata-2 subscribers of a metadata change on @a target.
 * Walks LocalClientArray and sends `:me METADATA <target> <key> * [:value]` to
 * each qualifying local client that has CAP_DRAFT_METADATA2 and is subscribed
 * to @a key.  Recipient scoping depends on @a visibility:
 *   - METADATA_VIS_PUBLIC: current behavior — the target user/channel itself,
 *     or any local client sharing a channel with the target user (channel
 *     targets: any member).
 *   - METADATA_VIS_PRIVATE: ONLY the target's own subscribed sessions — for
 *     an account-anchored target this means every LOCAL session authed to the
 *     SAME account (bouncer aliases + any other concurrent login), not just
 *     the specific nick @a target resolves to (aliases are removed from the
 *     nick hash — see the bouncer-architecture skill).  An unauthenticated
 *     target reduces to exact client identity (no multi-session concept).
 *     A channel target: its subscribed MEMBERS who may view the entry
 *     (metadata_entry_viewable(): chanops, halfops, an oper who is a
 *     member; not a zombie, not an oper who is not a member; owner,
 *     2026-12-02).  Nothing is sent when a member gains op or halfop: a
 *     client asks with METADATA <channel> SYNC.
 * LOCAL delivery only — no S2S emission.  value==NULL/empty is an unset
 * notification (wire form unchanged regardless of visibility — a value-less
 * unset carries no value, so scoping is the only thing visibility affects).
 * @param[in] target Nick or channel name the change applies to.
 * @param[in] key Metadata key that changed.
 * @param[in] value New value, or NULL/empty for an unset.
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 */
extern void metadata_notify_subscribers(const char *target, const char *key,
                                        const char *value, int visibility);

/** metadata_notify_subscribers(), telling everyone but @a butone (NULL:
 * everyone) -- a client whose registration burst carries the change.
 */
extern void metadata_notify_subscribers_butone(const char *target, const char *key,
                                               const char *value, int visibility,
                                               struct Client *butone);

/** metadata_notify_subscribers_butone() for a change from an entry of
 * visibility @a old_visibility (-1: none, or not known).  The same lines;
 * and when a value is made PRIVATE from PUBLIC, a local subscriber that
 * was told the key as public and may not view it now is sent its unset,
 * as a public key's delete sends it (`METADATA <target> <key> *`), once
 * per target it was told the key of -- the channel, or each nick of the
 * user's account (controller ruling, 2026-12-02).  Nobody who may view
 * the new entry is sent the unset.  An absent or unchanged old visibility,
 * a delete, or private made public: exactly the butone call.
 */
extern void metadata_notify_subscribers_change(const char *target, const char *key,
                                               const char *value, int visibility,
                                               int old_visibility,
                                               struct Client *butone);

/** Change one key of @a cptr's in-memory metadata and its mode-sync flag
 * (metadata_mode_sync[]) only: no store row, no notification, nothing
 * sent.  For a server that learns a user's mode-synced key from another
 * fork server's M line: that user's own server is the one writer of the
 * account's row (set_user_mode), and the stamped row it sends is what
 * this server stores.
 * @param[in] cptr Client whose memory changes.
 * @param[in] key Key name.
 * @param[in] value Value to set, or NULL to delete.
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 */
/** Give one of our connections the account's stored modes (push-2 final
 * fix wave, I-1): for each mode-synced key (metadata_mode_sync[]:
 * umode.*, chathistory.*, draft/persistence/hold) the account has a row
 * for, the flag follows the row -- a live row by its value, a tombstone
 * as off; a key with no row leaves the flag as it is.  The +p rule
 * (PRIV_HIDE_CHANNELS / DERESTRICT_HIDECHANS) applies.  Not for a device
 * (bouncer alias) or a remote copy.
 * @param[in] cptr Our connection, a user with an account.
 * @param[in] live 0 at registration, before the N (flags and list set
 *            silently: the N carries them); 1 for a login after
 *            registration (each change through umode_sync_apply: echo,
 *            counts, M line, session mirror).
 */
extern void metadata_mode_sync_restore(struct Client *cptr, int live);

/** Whether @a key is one of the mode-synced keys (metadata_mode_sync[]:
 * umode.*, chathistory.nostorage, chathistory.pm, draft/persistence/hold),
 * whose value a connection's mode can hold in memory with no stored row
 * (its class default).
 * @return 1 if mode-synced, 0 if not. */
extern int metadata_key_mode_synced(const char *key);

/** Re-derive our connection's mode-synced flags (metadata_mode_sync[]) for
 * the account it now holds, after a SASL account change: each key the
 * account has a row for follows the row (as metadata_mode_sync_restore()
 * with @a live); each key it has none for takes the connection class's
 * default (umode_class_default()), what a connection that registered
 * without an account has -- no flag survives from the previous account.
 * Each change through umode_sync_apply() (echo, counts, M line, no row
 * written); no hold-on planner, no session joined or made.  Not for a
 * device (bouncer alias) or a remote copy.
 * @param[in] cptr Our connection, a user with an account. */
extern void metadata_mode_sync_rederive(struct Client *cptr);

extern void metadata_client_memory_set(struct Client *cptr, const char *key,
                                       const char *value, int visibility);

/* ========== W4: stamped account store (cross-fork-server sync) ========== */

/** Mint a fresh HLC stamp for a local account-store write.
 * Thin wrapper over hlc_global_event() (crdt_hlc.h) in the struct
 * md_stamp shape the metadata_lww.h codec and store use.
 */
extern struct md_stamp metadata_stamp_now(void);

/** Move this server's clock to a stamp taken from a peer, as the merge
 * of a taken row does: within HLC_MAX_FORWARD_MS of the wall clock (0:
 * unbounded), and never nearer the top of the stamp range than a day
 * (with the bound 0 a stamp near MD_STAMP_MS_MAX would otherwise put
 * every later local stamp where each peer drops it).  A CLEAR floor
 * taken from the wire goes through here (mdsync_floor_receive()), so the
 * bound 0 means the same for a floor as for a row. */
extern void metadata_clock_adopt(const struct md_stamp *st);

/** The stamp a CLEAR made now raises its floor to: this server's wall
 * clock (hlc_wall_clock_ms(), read here: once per CLEAR), logical 0, this
 * server's node.  Not its HLC (metadata_stamp_now()), which may run up to
 * HLC_MAX_FORWARD_MS ahead of the wall clock: the floor's margin
 * (MD_FLOOR_MARGIN_MS) is measured from the wall clock, the least a
 * writer near this server stamps from.  Raising a floor never lowers the
 * one in force (md_floor_raises()).  Mints nothing: a CLEAR's deletes
 * are stamped from the HLC, past the rows they delete. */
extern struct md_stamp metadata_floor_now(void);

/** Move the caller's stamp *@a st for a local write of @a account's (or a
 * channel's) @a key past the stored row's stamp (md_stamp_beat()), so the
 * write wins over a row taken from a peer whose clock runs ahead of ours.
 * Mints nothing: *@a st is the one stamp the caller already holds, left
 * as it is with no store, no row, or a clock row that does not decode
 * (logged: it says nothing to beat, and refusing would leave the key
 * unwritable for good).
 * @return 0; -1 when the row's clock could not be read, or nothing sorts
 * after it: the caller does not write (its stamp could land below the
 * row it means to replace). */
extern int metadata_account_stamp_past(const char *account, const char *key,
                                       struct md_stamp *st);

/** At start-up, once the store is open: move this server's clock past the
 * newest stamp the store holds (account and channel rows, live or
 * tombstone), so a write made right after a restart is never stamped
 * below the row it replaces.  A stored stamp further ahead of the wall
 * clock than HLC_MAX_FORWARD_MS (a row taken from a peer up to twice
 * that ahead, or a store written under a wrong clock) does not move it,
 * as a peer's would not, with a warning: a write to such a row is
 * stamped past it (metadata_account_stamp_past()), and the newest stamp
 * within the bound still moves the clock.
 * @return 0 when the store was read, -1 when there is no store.
 */
extern int metadata_clock_seed(void);

/** Write (or tombstone) one stamped account-metadata row: the value row
 * and its clock row (metadata_clock column family) in one write batch.
 * metadata_account_set_ts (the backing of metadata_account_set /
 * metadata_account_set_permanent) is stamp-now plus this writer, so
 * every existing writer is stamped and every delete leaves a tombstone.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] value Value to set, or NULL to tombstone (delete the value
 *             row; the clock row is still written, with tombstone=1).
 * @param[in] vis METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE (meaningless
 *             for a tombstone, but still recorded).
 * @param[in] st Stamp to record in the clock row.
 * @return 0 on success, -1 on error.
 */
extern int metadata_account_put_versioned(const char *account, const char *key,
                                          const char *value, int vis,
                                          const struct md_stamp *st);

/** Read one account-metadata row's current version: the clock row plus
 * (for a live row) the decoded value.  A live row with no clock entry
 * (written before this feature existed) reads with stamp 0.0.0.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[out] out Version info (stamp/tombstone/vis/value/vlen); on a
 *             live row, @a out->value points into @a valbuf.
 * @param[out] valbuf Buffer the live value is decoded into.
 * @param[in] vlen Size of @a valbuf.
 * @return 0 (found — live row or tombstone), 1 (absent), -1 (error), -2
 * (its clock row does not decode; an error to every caller but
 * metadata_channel_get_version()).
 */
extern int metadata_account_get_version(const char *account, const char *key,
                                        struct md_version *out,
                                        char *valbuf, size_t vlen);

/** Merge an incoming stamped version against the stored one by the pure
 * LWW rule (metadata_lww.h's md_lww_take).  On take: folds the incoming
 * stamp into this server's global HLC (hlc_global_receive, so our clock
 * never reads behind a peer's) and persists the incoming row under its
 * OWN stamp (metadata_account_put_versioned) — never a freshly minted
 * one, so every peer that merges the same row agrees on its stamp.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] in Incoming version to merge.
 * @return 1 (taken), 2 (taken, changing nothing a subscriber has seen:
 *   md_row_unchanged() -- the same content, only the stamp moved, or a
 *   tombstone where there was no row), 0 (kept the local version), -1
 *   (error).
 */
extern int metadata_account_merge(const char *account, const char *key,
                                  const struct md_version *in);

/** Visit every live row and every tombstone stored for @a account.
 * Unlike metadata_account_list, a key of any length is visited — a
 * 64+ byte draft/persistence/... key is never skipped or truncated.
 * @param[in] account Account name.
 * @param[in] cb Called once per row; a nonzero return stops the walk.
 * @param[in] arg Opaque pointer passed through to @a cb.
 * @return the number of rows visited, or -1 on error.
 */
extern int metadata_account_foreach_version(const char *account,
                       int (*cb)(const char *key, const struct md_version *v, void *arg),
                       void *arg);

/** Most rows a fingerprint walk (metadata_account_fingerprint) visits, the
 * internal ones too: the bound is on the work done. */
#define MDSYNC_FP_MAX_VISIT 4096

/** As metadata_account_foreach_version(), in store key order (live rows and
 * deletion markers interleaved by key), starting strictly after @a after:
 * the row keyed @a after is not visited, whether or not it exists.  (The
 * whole-account walk, metadata_account_foreach_version(), keeps its own
 * order -- every live row, then every deletion marker -- which the answer
 * to a pull in the names form depends on.)
 * @param[in] account Account name.
 * @param[in] after Store (folded) key to continue after; NULL: from the
 *   first row.
 * @param[in] cb Called once per row with the key as the store keys the row;
 *   a nonzero return stops the walk.
 * @param[in] arg Opaque pointer passed through to @a cb.
 * @return the number of rows visited, or -1 on error.
 */
extern int metadata_account_foreach_version_from(const char *account,
                       const char *after,
                       int (*cb)(const char *key, const struct md_version *v, void *arg),
                       void *arg);

/** Fingerprint @a account's replicable rows (md_key_replicable(); live rows
 * and deletion markers) as the store keys them.
 * @param[in] account Account name.
 * @param[out] out The fingerprint; unknown if the walk visited more than
 *   MDSYNC_FP_MAX_VISIT rows or the store failed.
 * @return 0 on success (a capped walk included), -1 on a store error.
 */
extern int metadata_account_fingerprint(const char *account, struct md_fp *out);

/** Apply an account-store change to every IsUser client logged into
 * @a account, local or remote: updates the in-memory MetadataEntry list
 * (metadata_apply_client_memory's per-client half) and the mode-sync
 * flag table (metadata_mode_sync[]) for each.  A mode-synced key touches
 * only this server's own connections: each non-device connection whose
 * mode differs is changed as a self MODE (umode_sync_apply: echo, counts,
 * M line, session mirror); remote copies change by their servers' M
 * lines.  No store write.  Keys of METADATA_KEY_LEN or longer are skipped (they
 * cannot fit the in-memory key buffer).  Notifies local
 * draft/metadata-2 subscribers once for a PRIVATE key (any one session
 * of the account resolves every session, per metadata_notify_subscribers'
 * own account-wide PRIVATE scoping), or once per distinct non-alias nick
 * for a PUBLIC one.
 * @param[in] account Account name.
 * @param[in] key Metadata key.
 * @param[in] value New value, or NULL for an unset.
 * @param[in] vis METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 */
extern void metadata_account_apply_memory(const char *account, const char *key,
                                          const char *value, int vis);

/** metadata_account_apply_memory() for a client's before-connect write
 * merged into its account at registration (metadata_prereg_merge()):
 * @a quiet, when not NULL, is that client on the path that introduces it
 * by N after the burst -- nobody knows it yet, so its own list entry and
 * mode flag are set silently (the N carries the flag), as at
 * metadata_mode_sync_restore(..., 0); @a butone, when not NULL, is told
 * nothing: its registration burst carries the key, and a mode-synced key
 * changes its flag (as the account's connection, or as a device through
 * its primary's session mirror) without a MODE line -- its sign-on mode
 * line says it (umode_sync_apply_butone()).  @a tell 0: no METADATA
 * notification to anyone -- a taken row that says what the replaced one
 * said (ms_metadata_stamped(), metadata_account_merge() 2); memory and
 * mode flags are still applied (a mode already so changes nothing).
 */
extern void metadata_account_apply_memory_ex(const char *account, const char *key,
                                             const char *value, int vis,
                                             struct Client *quiet,
                                             struct Client *butone, int tell);

/* X3 dependency removed - Nefarious is now authoritative for metadata */

/* MDQ removed entirely (protocol + responder) - Nefarious answers GET
 * from local LMDB only */

struct StatDesc;

/** Report METADATA statistics for /STATS.
 * @param[in] to Client requesting stats.
 * @param[in] sd Stats descriptor.
 * @param[in] param Extra parameter (unused).
 */
extern void metadata_report_stats(struct Client *to, const struct StatDesc *sd, char *param);

/** Report defrag results for the metadata database.
 * @param[in] to Client to send results to.
 */
extern void metadata_report_defrag(struct Client *to);

/** Force sync/flush the metadata database to disk.
 * @return 0 on success, -1 on error.
 */
extern int metadata_sync(void);

/** Report detailed GC info for the metadata database.
 * @param[in] to Client to send results to.
 */
extern void metadata_report_gc(struct Client *to);

/** Report detailed MDBX environment info for the metadata database.
 * @param[in] to Client to send results to.
 */
extern void metadata_report_store_info(struct Client *to);

/* ========== Bouncer Persistence Accessors ========== */

struct db_env;
struct db_cf;

/** Get the storage environment handle (for bouncer session persistence).
 * @return db_env pointer, or NULL if storage not initialized.
 */
extern struct db_env *metadata_get_env(void);

/** Get the bouncer_sessions CF handle.
 * @return db_cf pointer for the bouncer_sessions column family.
 */
extern struct db_cf *metadata_get_bouncer_cf(void);

/* ========== Client metadata batches (m_metadata.c) ========== */

/** The client batch type of docs/specs/metadata-batch.md: a client sends
 * METADATA lines on itself in it, of one kind -- SETs, or SUBs and UNSUBs
 * -- the server holds them and applies them in the order sent when it
 * closes, and answers with one batch of the kind (below).  Clients only:
 * the server never sends a batch of this type. */
#define METADATA_BATCH_TYPE "evilnet.github.io/metadata-batch"
/** The batch holding the replies of a metadata batch of SET lines, sent
 * after the batch is processed: exactly one 761, 766 or FAIL METADATA
 * per SET, in order, and nothing else; its one parameter is the client's
 * nickname ("*" before it has one).  Sent only when the batch held a SET;
 * never used for anything else. */
#define METADATA_BATCH_SET_TYPE "evilnet.github.io/metadata-batch-set"
/** The batch holding the replies of a metadata batch of SUB and UNSUB
 * lines, with the same parameter.  Sent only when the batch held a SUB or
 * an UNSUB; never used for anything else. */
#define METADATA_BATCH_SUB_TYPE "evilnet.github.io/metadata-batch-sub"

struct Connection;
/** A connection's open metadata batch: its reference, target, label, the
 * held lines, their line and byte counts and when it opened. */
struct MdBatch;

/** Open a metadata batch on @a sptr's connection (m_batch(), BATCH +):
 * an open one is replaced first (metadata_batch_replaced()); then the
 * opening is refused (metadata_batch_fail(): METADATA_BATCH_INVALID, its
 * lines dead) for a target that is not the client itself, "*" or its own
 * nick -- a channel, another client, anything else.
 * The meter never refuses an opening: it judges the batch at its close
 * (BATCH_RATE_LIMIT, the caller's, may refuse an opening).  The label
 * of the BATCH + line is kept for the batch's answer (the labeled response
 * at its close) and answers nothing now.  The caller has checked the
 * capability, the reference and the other batch type, and counted the
 * opening against BATCH_RATE_LIMIT -- m_batch() after registration,
 * mr_batch() before it (inside the window: after a SASL login, before CAP
 * END, target "*").
 * @param[in] sptr Local client opening it.
 * @param[in] ref The batch reference (without its '+').
 * @param[in] target The batch's target: "*" or the client's own nick.
 * @param[in] prereg Non-zero: taken before registration (mr_batch()); the
 *   batch holds SUB and UNSUB only, a SET fails it METADATA_BATCH_INVALID
 *   (md_batch_classify()'s subs_only).  m_batch() passes 0.
 * @return 1 when opened, 0 when not.
 */
extern int metadata_batch_open(struct Client *sptr, const char *ref,
                               const char *target, int prereg);

/** A METADATA line tagged with the open batch's reference.  Its price
 * (con_line_cost) and dead price are added to the batch's first, whatever
 * becomes of it.  Held (a copy of parv[1..], its target as "*") when it
 * carries no tag but batch, is one the batch can hold -- a SET, SUB or
 * UNSUB naming the client itself ("*", its nick now, or the spelling the
 * batch was opened on, also after a rename), of the kind the
 * batch's first member fixed (SETs, or SUBs and UNSUBs) -- and is within
 * max-lines and max-bytes (tested before anything is copied); otherwise
 * the batch fails with it, nothing of it applied (md_batch_stopped():
 * METADATA_BATCH_INVALID -- another tag, a label,
 * draft/multiline-concat included, a member of the other kind --,
 * METADATA_BATCH_INVALID_TARGET <batch-target> <line-target>,
 * METADATA_BATCH_MAX_LINES, ..._MAX_BYTES).
 * @return 1 the line was the batch's (held, or failed it), 0 not ours
 * (the ordinary handler goes on with it).
 */
extern int metadata_batch_take(struct Client *sptr, int parc, char *parv[]);

/** Is the line being parsed (command @a cmd, unsplit parameters
 * @a params) a dead line of the metadata batch for @a cptr?  1 when the
 * client uses the metadata batch (MetadataBatchInUse()) or its metadata
 * tail is live, and either a METADATA line carries a batch tag naming
 * anything but the open metadata batch, or a BATCH -<ref> names neither
 * open batch while the metadata tail is live or multiline's rule does not
 * hold for the client (a dead BATCH - is the tail's kind's, multiline's
 * when there is no tail: multiline_dead_line()).  Registered or not.
 * Pure: changes nothing but an expired tail. */
extern int metadata_dead_line(struct Client *cptr, const char *cmd,
                              const char *params);

/** The reference of @a cptr's open metadata batch, "" when none. */
extern const char *metadata_batch_ref(struct Client *cptr);

/** Stop @a cptr's open metadata batch (no-op when none is open) before
 * its end, where there is a socket and lines of it may still be arriving:
 * a failure part-way (a member, or a line that is not part of it), the
 * timeout, still open at CAP END, replaced by an opening of either kind,
 * the capability dropped.  (A batch refused by the meter at its close
 * ends in m_metadata.c's md_batch_stop() without a tail:
 * md_batch_admit().)  FAIL BATCH @a code [@a context] :@a text (when
 * @a code)
 * under the label of the batch's BATCH + line, the line being handled
 * keeping its own; what was read for it charged once, by size, to the
 * connection's metadata meter (batch_meter_dead()) -- and, for a
 * registered client, the share of its ordinary price that clock did not
 * absorb, once a window's worth of thrown-away input is behind it, on the
 * ordinary fake-lag clock (before registration nothing is); its tail
 * begun (con_batch_tail); its reference the dead one (con_dead_batch_id);
 * nothing of it applied, freed. */
extern void md_batch_stopped(struct Client *cptr, const char *context,
                             const char *code, const char *text);

/** Fail a metadata batch as a whole (the specification, "Errors").
 * @param[in] sptr Local client.
 * @param[in] ref NULL: @a sptr's open batch fails (md_batch_stopped()).
 *   Else the opening of batch @a ref is refused (m_batch(), mr_batch(),
 *   metadata_batch_open()): nothing is held, the FAIL answers the BATCH +
 *   line being handled under its own label, the metadata tail begins, and
 *   @a ref is the dead reference (con_dead_batch_id).
 * @param[in] code The FAIL code.
 * @param[in] context Its context parameter(s), NULL for none.
 * @param[in] description Its description.
 */
extern void metadata_batch_fail(struct Client *sptr, const char *ref,
                                const char *code, const char *context,
                                const char *description);

/** @a cptr's open metadata batch has been open client_batch_timeout()
 * seconds or more (CLIENT_BATCH_TIMEOUT; below 1 it acts as 1): it stops
 * with FAIL BATCH TIMEOUT <ref> (md_batch_stopped()), as a client
 * multiline batch does (check_client_batch_timeout()).
 * @return 1 it timed out, 0 not (or none open).
 */
extern int metadata_batch_check_timeout(struct Client *cptr);

/** BATCH -<ref> of the open metadata batch.  First the meter
 * (batch_meter.h), on the batch's price (the sum of its members' prices
 * alone): when the larger of the account's metadata debt and the
 * connection's leaves no room for it within METADATA_BATCH_METER_WINDOW,
 * the batch is refused whole -- charged by size, then FAIL BATCH
 * METADATA_BATCH_COOLDOWN <seconds> (the wait as of then, that charge
 * included) under its BATCH + label, none of its lines run, no tail
 * begun (its BATCH - has been read).  Admitted, it is charged its price and applied:
 * its lines, all of one kind, in the order sent, their replies in one
 * batch of the kind (METADATA_BATCH_SET_TYPE or METADATA_BATCH_SUB_TYPE;
 * none for a batch with no line) -- top-level, or,
 * for a batch whose BATCH + was labeled, the labeled response to that
 * line, as the labeled-response machinery makes any
 * (labeled_batch_defer()).  A command line a SET causes (a mode-synced
 * key's MODE) is never in the -set batch: it takes the frame enclosing
 * it, or no batch tag (con_md_cmd_steer).  It counts once against
 * METADATA_RATE_LIMIT.  The BATCH - line's own label is left for the
 * parser's ACK.  The batch is freed.
 * @return CPTR_KILLED if applying a line exited @a sptr, else 0.
 */
extern int metadata_batch_close(struct Client *sptr);

/** Discard @a cptr's open metadata batch where there is no socket to tell
 * (a client going into hold, bounce_hold_session(); a held ghost's, at its
 * revive): nothing sent, nothing applied, charged by size, no tail; and no
 * dead reference nor live tail (either kind's) kept, whether or not one
 * was open (multiline_discard_batch(), the model). */
extern void metadata_batch_discard(struct Client *cptr);

/** @a cptr's open metadata batch is replaced by an opening of either kind
 * (metadata_batch_open(), m_batch()): it stops, FAIL BATCH
 * METADATA_BATCH_INVALID :<description naming its reference>
 * (md_batch_stopped()).  No-op when none is open. */
extern void metadata_batch_replaced(struct Client *cptr);

/** evilnet.github.io/metadata-batch goes out of use for @a cptr
 * (cap_dependents_drop(), before the CAP ACK) with a batch open: it stops,
 * FAIL BATCH METADATA_BATCH_INVALID :<description naming its reference>
 * (md_batch_stopped()), under its label while labeled-response stays in
 * use (@a labels_stay) -- else unlabeled, its label inert with the
 * capability.  Its tail keeps the lines the client sends behind it dead.
 * No-op when none is open. */
extern void metadata_cap_dropped(struct Client *cptr, int labels_stay);

/** A bouncer revive (bounce_revive()): @a to, the held client that takes
 * the socket, gets the client batch state of @a from, the connection that
 * brought it (freed next) -- connection-scoped state is the device's,
 * never the session's.  Copied: the dead batch reference
 * (con_dead_batch_id, through con_dead_batch_set()), the
 * BATCH_RATE_LIMIT opens count and its minute (shared with multiline),
 * and the tail (con_batch_tail and its two companions, either kind's).
 * Never an open batch (con_md_batch, a pointer the Connection owns;
 * multiline's con_ml_*), nor the meter's clocks.  Both must be ours
 * (MyConnect): otherwise, and for NULL or @a to == @a from, nothing is
 * done. */
extern void metadata_batch_state_move(struct Client *to, struct Client *from);

/** A Connection is freed (list.c): the metadata batch it still had open
 * goes with it. */
extern void metadata_batch_free_connection(struct Connection *con);

#endif /* INCLUDED_metadata_h */
