/*
 * IRC - Internet Relay Chat, include/gitsync.h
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
 * @brief GitSync - centralized config distribution via git.
 *
 * GitSync provides automated synchronization of network configuration
 * (K-lines, G-lines, Jupes, etc.) from a central git repository.
 * This replaces the older HTTP-based linesync with a more robust
 * git-based approach using libgit2.
 */
#ifndef INCLUDED_gitsync_h
#define INCLUDED_gitsync_h

#include "config.h"
#include <time.h>

#ifdef USE_LIBGIT2

struct Client;
struct StatDesc;

/** GitSync status codes */
enum GitsyncStatus {
  GITSYNC_OK,              /**< Success */
  GITSYNC_DISABLED,        /**< Feature disabled */
  GITSYNC_NO_REPO,         /**< No repository configured */
  GITSYNC_CLONE_ERROR,     /**< Git clone failed */
  GITSYNC_FETCH_ERROR,     /**< Git fetch failed */
  GITSYNC_CHECKOUT_ERROR,  /**< Git checkout failed */
  GITSYNC_SSH_ERROR,       /**< SSH authentication error */
  GITSYNC_VALIDATION_ERROR,/**< Content validation failed */
  GITSYNC_APPLY_ERROR,     /**< Failed to apply config */
  GITSYNC_REFUSED          /**< Content refused before, unchanged: skipped */
};

/** GitSync statistics */
struct GitsyncStats {
  time_t last_sync;         /**< Timestamp of last successful sync */
  time_t last_attempt;      /**< Timestamp of last sync attempt */
  unsigned long syncs;      /**< Total successful syncs */
  unsigned long failures;   /**< Total failed syncs */
  enum GitsyncStatus last_status; /**< Status of last sync */
  char last_error[256];     /**< Last error message */
  char last_commit[64];     /**< Last synced commit hash */
  unsigned long stash_entries; /**< Entries in the checkout's git stash */
  char cert_refused[320];   /**< Why the certificate pulled last was refused
                                 (it would not load as the server's); empty
                                 once the certificate in place is the one
                                 pulled */
};

/** The file GitSync writes its configuration to (GITSYNC_CONF_FILE, or
 * "gitsync.conf"). */
extern const char *gitsync_conf_file(void);

/** Forget the hash of the content applied last: the next sync writes. */
extern void gitsync_forget_applied(void);

/** Non-zero while a sync runs. */
extern int gitsync_busy(void);

/** GitSync's file was replaced by a placeholder: sync soon. */
extern void gitsync_conf_file_lost(void);

/** ssh-keygen as found on PATH (before a fork), or NULL. */
extern const char *gitsync_ssh_keygen_path(void);

/** Before fork(): the descriptor limit gitsync_child_close_fds() needs. */
extern int gitsync_fd_limit(void);

/** In a child, between fork() and exec(): close every descriptor above
 * stderr.  Async-signal-safe. */
extern void gitsync_child_close_fds(int limit);

/** Initialize gitsync subsystem */
extern void gitsync_init(void);

/** Start the gitsync timer after config is loaded.
 * Idempotent: no-op if the timer is already active or if
 * FEAT_GITSYNC_ENABLE is false. */
extern void gitsync_start_timer(void);

/** Stop the gitsync timer if it is currently active. */
extern void gitsync_stop_timer(void);

/** Restart the gitsync timer with the current FEAT_GITSYNC_INTERVAL.
 * No-op if the timer is not currently running — callers that want
 * the timer to start regardless should use gitsync_start_timer(). */
extern void gitsync_restart_timer(void);

/** Trigger a gitsync
 * @param cptr Connection whose line asked for the sync (&me for the
 *   timer); the sync's rehash can K-line it, as m_rehash's can
 * @param sptr Client triggering the sync (NULL for timer)
 * @param force Force sync even if interval not elapsed
 * @return CPTR_KILLED when the sync's rehash exited \a cptr (a handler
 *   returns it to its parser and touches nothing more), else 0; the sync's
 *   own status is gitsync_get_stats()->last_status
 */
extern int gitsync_trigger(struct Client *cptr, struct Client *sptr,
                           int force);

/** Get gitsync status as string
 * @param status Status code
 * @return Human-readable status string
 */
extern const char *gitsync_status_str(enum GitsyncStatus status);

/** Get gitsync statistics */
extern const struct GitsyncStats *gitsync_get_stats(void);

/** Report gitsync statistics for /STATS
 * @param to Client requesting stats
 * @param sd Stats descriptor
 * @param param Extra parameter (unused)
 */
extern void gitsync_report_stats(struct Client *to, const struct StatDesc *sd, char *param);

/** Get current SSH host fingerprint
 * @param[out] host Buffer for host name (may be NULL)
 * @param hostlen Host buffer size
 * @return Fingerprint string, or NULL if not established
 */
extern const char *gitsync_get_host_fingerprint(char *host, size_t hostlen);

/** Clear runtime SSH host fingerprint (for TOFU reset)
 */
extern void gitsync_clear_host_fingerprint(void);

/** Generate an Ed25519 SSH key for GitSync authentication
 * @param key_path Path to save the private key (OpenSSH format)
 * @return 1 on success, 0 on failure
 */
extern int gitsync_generate_ssh_key(const char *key_path);

#endif /* USE_LIBGIT2 */

#endif /* INCLUDED_gitsync_h */
