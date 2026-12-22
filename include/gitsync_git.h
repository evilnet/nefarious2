/*
 * IRC - Internet Relay Chat, include/gitsync_git.h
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
 * @brief GitSync - the git half of a sync, a module of its own.
 *
 * Everything a sync does on the network and in the checkout: the first
 * clone, the fetch and reset (a changed origin followed), the stash, the
 * checkout's mark, the stash count and the certificate tag's blob.  It
 * reads no configuration and includes no server header: what it needs
 * comes in a request, what it found goes back in a result, and what it
 * has to say goes through hooks (gitsync.c logs it and tells the
 * operators).  The server's own half -- reading and validating
 * linesync.data, writing the include file, the rehash, the certificate's
 * install, the host key's bookkeeping -- stays in gitsync.c.
 */
#ifndef INCLUDED_gitsync_git_h
#define INCLUDED_gitsync_git_h

#include <stddef.h>
#include <sys/types.h>
#include <sys/stat.h>

/** The largest certificate blob a result carries. */
#define GITSYNC_CERT_MAX 65536   /* largest certificate blob carried */

/** The statuses a sync can end with, the values of enum GitsyncStatus
 * (gitsync.h, which this header may not include: it pulls in server
 * headers); gitsync.c checks at compile time that they agree. */
#define GSR_OK             0    /**< GITSYNC_OK */
#define GSR_CLONE_ERROR    3    /**< GITSYNC_CLONE_ERROR */
#define GSR_FETCH_ERROR    4    /**< GITSYNC_FETCH_ERROR */
#define GSR_CHECKOUT_ERROR 5    /**< GITSYNC_CHECKOUT_ERROR */
#define GSR_SSH_ERROR      6    /**< GITSYNC_SSH_ERROR */

/** What a sync is asked to do: everything it would read from the
 * configuration, settled by the server. */
struct gitsync_req {
  char repo_url[512];
  char branch[256];
  char repo_path[1024];     /* the checkout, resolved by gitsync_local_path_check() */
  char ssh_key[1024];       /* the key file (the server generated it when missing, for an SSH remote) */
  char host_fp[128];        /* the trusted host key: configured, else learned this run, else "" */
  int connect_timeout_ms;   /* 0 = the system's */
  int io_timeout_ms;        /* 0 = none */
  int deadline_s;           /* for the child's own alarm() backstop */
  char ca_file[512];        /* "" = none */
  char cert_tag[256];       /* "" = no certificate tag */
  int repair;               /* the last sync did not end OK (or none has run): gitsync_git_repair() first; a lock file it leaves fails the sync */
};

/** The level a note is logged at, the server's log level of the same
 * name (GSN_DEBUG through its Debug()).  GSN_NOTICE is the level of the
 * line that says a changed GITSYNC_REPOSITORY is followed.  The values are
 * fixed: a note crosses from the sync's process as its number. */
enum gitsync_note_level {
  GSN_DEBUG = 0,                /**< L_DEBUG, through Debug() */
  GSN_INFO = 1,                 /**< L_INFO */
  GSN_NOTICE = 2,               /**< L_NOTICE */
  GSN_WARNING = 3,              /**< L_WARNING */
  GSN_CRIT = 4                  /**< L_CRIT */
};

/** Where a note goes, its tell_opers: an int, 0, 1 or 2, fixed (it
 * crosses from the sync's process as its number).  Where today's code
 * says one thing to the log and something else to the operators, it is
 * two notes, GSN_LOG_ONLY with the log's text and GSN_OPERS_ONLY with
 * the operators', each text as it was. */
#define GSN_LOG_ONLY    0       /**< The log only. */
#define GSN_LOG_OPERS   1       /**< The log and the operators. */
#define GSN_OPERS_ONLY  2       /**< The operators only: not logged. */

/** What the remote's SSH host key was, judged against the request's
 * host_fp. */
enum gitsync_hostkey { GSH_NONE, GSH_MATCHED, GSH_TRUSTED_NEW, GSH_MISMATCH };

/** What a sync calls as it goes.  Either may be NULL.
 *
 * phase: "connecting" "authenticating" "fetching" "checkout", each time
 * it changes; \a where is the remote's "host:port"
 * (gitsync_git_remote_where()), "" when the URL names none (file://).
 *
 * note: something to say, \a text logged at \a level and, as
 * \a tell_opers says, told to the operators: GSN_LOG_ONLY (0) the log
 * only, GSN_LOG_OPERS (1) the log and the operators, GSN_OPERS_ONLY (2)
 * the operators only. */
struct gitsync_hooks {
  void (*phase)(void *ctx, const char *phase, const char *where);
  void (*note)(void *ctx, enum gitsync_note_level level,
               int tell_opers,  /* GSN_LOG_ONLY 0, GSN_LOG_OPERS 1, GSN_OPERS_ONLY 2 */
               const char *text);
  void *ctx;
};

/** What a sync found. */
struct gitsync_res {
  int status;                 /* an enum GitsyncStatus value */
  char error[256];
  char commit[64];
  unsigned long stash_entries;
  enum gitsync_hostkey hostkey;
  char seen_host[256];
  char seen_fp[128];
  char *cert;                 /* the certificate tag's blob (malloc), NULL when none */
  size_t cert_len;
};

extern int gitsync_git_sync(const struct gitsync_req *req,
                            const struct gitsync_hooks *hooks,
                            struct gitsync_res *res);   /* returns res->status */
extern int gitsync_git_repair(const char *repo_path,
                              const struct gitsync_hooks *hooks); /* returns how many entries it removed, -1 when a lock file stayed (a clone directory that stays is only logged) */
/** Whether the repair takes a "<checkout>.clone-*" entry that fstatat()
 * without following a link described as \a st: only a directory the
 * server's user (\a euid, geteuid()) owns.  A file, a link, or anything
 * another user owns is left alone. */
extern int gitsync_git_clone_dir_ours(const struct stat *st, uid_t euid);
/** Remove the directory \a name of the directory open at \a dfd, and all
 * in it, by descriptor -- but only while it is the directory \a was
 * describes (fstatat() without following a link, made before): it is
 * opened without following a link and must have \a was's device, inode
 * and owner, else nothing of it is touched.  Inside, nothing is followed:
 * each entry is looked at with fstatat() (AT_SYMLINK_NOFOLLOW), a
 * directory opened and checked the same way and removed in turn,
 * anything else (a symbolic link among it) unlinked with unlinkat().
 * \a shown is what the notes call it.
 * @return 0 (removed, or gone already), -1 when something stayed (errno
 *   the first error met, 0 when an entry changed while it was looked at). */
extern int gitsync_git_remove_dir_at(int dfd, const char *name,
                                     const struct stat *was, const char *shown,
                                     const struct gitsync_hooks *hooks);
extern int gitsync_git_remote_where(const char *url, char *buf, size_t len); /* "host:port" of an ssh, scp-style or https URL; 0 ok, -1 not parsed */
extern int gitsync_git_url_is_ssh(const char *url); /* non-zero for an ssh:// (git+ssh://, ssh+git://) or scp-style URL: one whose sync offers the SSH key */
extern void gitsync_git_res_free(struct gitsync_res *res);

#endif /* INCLUDED_gitsync_git_h */
