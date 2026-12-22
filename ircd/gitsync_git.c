/*
 * IRC - Internet Relay Chat, ircd/gitsync_git.c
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
 * @brief GitSync - the git half of a sync (see gitsync_git.h).
 *
 * No server header (config.h, gitsync_git.h, the pure gitsync_content.h,
 * libc and libgit2 only), so the CMocka suite links it alone, and it
 * depends on nothing the server sets up but git_libgit2_init(): libgit2's
 * options are set here, from the request, at the start of every sync.
 */
#include "config.h"

#ifdef USE_LIBGIT2

#include "gitsync_git.h"
#include "gitsync_content.h"

#include <git2.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/** The libgit2 version built against, as major * 100 + minor. */
#if defined(LIBGIT2_VERSION_MAJOR)
#define GITSYNC_GIT2_VERSION (LIBGIT2_VERSION_MAJOR * 100 + LIBGIT2_VERSION_MINOR)
#elif defined(LIBGIT2_VER_MAJOR)
#define GITSYNC_GIT2_VERSION (LIBGIT2_VER_MAJOR * 100 + LIBGIT2_VER_MINOR)
#else
#define GITSYNC_GIT2_VERSION 0
#endif

/** One sync: the callbacks' payload. */
struct gitsync_git {
  const struct gitsync_req *req;
  const struct gitsync_hooks *hooks;
  struct gitsync_res *res;
  const char *phase;            /**< The phase reported last. */
  char where[600];              /**< The remote's "host:port", or "". */
  char trusted[128];            /**< The host key trusted: the request's,
                                     or the one this sync trusted first. */
  /** Track credential callback attempts to prevent infinite retry loops.
   * libgit2 calls the callback again after auth failure — if we already
   * provided credentials, there's no point retrying with the same key. */
  int cred_attempts;
  /** Why the credential callback gave up, for the failure it causes:
   * libgit2 reports a callback's refusal with no message of its own ("no
   * error").  Empty when it did not. */
  char cred_failure[256];
  /** The key and user the credential callback offered last. */
  char cred_key[200];
  char cred_user[64];
};

/** Copy \a src into \a dst, a buffer of \a size bytes: cut to fit and
 * always terminated (ircd_strncpy()'s semantics). */
static void
gitsync_git_strlcpy(char *dst, const char *src, size_t size)
{
  size_t n;

  if (!size)
    return;
  for (n = 0; n + 1 < size && src[n]; n++)
    dst[n] = src[n];
  dst[n] = '\0';
}

#if defined(__GNUC__)
#define GITSYNC_PRINTF(f, a) __attribute__((format(printf, f, a)))
#else
#define GITSYNC_PRINTF(f, a)
#endif

static void gitsync_fmt(char *buf, size_t size, const char *fmt, ...)
  GITSYNC_PRINTF(3, 4);
static void gitsync_note(const struct gitsync_hooks *hooks,
                         enum gitsync_note_level level, int tell_opers,
                         const char *fmt, ...) GITSYNC_PRINTF(4, 5);

/** Format into the message buffer \a buf of \a size bytes, cut to fit
 * as ircd_snprintf() cut it: a long path or libgit2 message shortens the
 * message, never overflows it. */
static void
gitsync_fmt(char *buf, size_t size, const char *fmt, ...)
{
  va_list vl;

  va_start(vl, fmt);
  vsnprintf(buf, size, fmt, vl);
  va_end(vl);
}

/** Say something through the note hook: the server logs it at \a level
 * and, as \a tell_opers says (GSN_LOG_ONLY, GSN_LOG_OPERS,
 * GSN_OPERS_ONLY), tells the operators. */
static void
gitsync_note(const struct gitsync_hooks *hooks, enum gitsync_note_level level,
             int tell_opers, const char *fmt, ...)
{
  char text[2048];
  va_list vl;

  if (!hooks || !hooks->note)
    return;
  va_start(vl, fmt);
  vsnprintf(text, sizeof(text), fmt, vl);
  va_end(vl);
  hooks->note(hooks->ctx, level, tell_opers, text);
}

/** Report the phase the sync is in, once each time it changes, with the
 * remote's host and port. */
static void
gitsync_phase(struct gitsync_git *g, const char *phase)
{
  if (g->phase && 0 == strcmp(g->phase, phase))
    return;
  g->phase = phase;
  if (g->hooks && g->hooks->phase)
    g->hooks->phase(g->hooks->ctx, phase, g->where);
}

/** Transfer progress: the first one starts the "fetching" phase. */
static int
gitsync_progress_cb(const git_indexer_progress *stats, void *payload)
{
  (void)stats;
  gitsync_phase(payload, "fetching");
  return 0;
}

/** Write the failure of a libgit2 transfer into res->error: the
 * credential callback's reason when it gave up, else libgit2's message,
 * else its error code.
 * @param what "Clone" or "Fetch".
 * @param error The libgit2 return code.
 * @return Non-zero if it was an SSH authentication failure.
 */
static int
gitsync_transfer_error(struct gitsync_git *g, const char *what, int error)
{
  const git_error *e = git_error_last();
  struct gitsync_res *res = g->res;

  if (g->cred_failure[0]) {
    gitsync_fmt(res->error, sizeof(res->error), "%s failed: %s", what,
             g->cred_failure);
    return 1;
  }
  if (e && e->klass != GIT_ERROR_NONE && e->message && *e->message) {
    gitsync_fmt(res->error, sizeof(res->error), "%s failed: %s", what,
             e->message);
    return strstr(e->message, "authentication") || strstr(e->message, "SSH")
      || strstr(e->message, "key");
  }
  gitsync_fmt(res->error, sizeof(res->error),
           "%s failed: libgit2 error %d, no message", what, error);
  return 0;
}

/** SSH credentials callback for libgit2: the request's key, which the
 * server chose and generated when it was missing -- one that is not there
 * now fails the sync, never generated here.
 * @param out Credential output
 * @param url URL being accessed
 * @param username_from_url Username from URL
 * @param allowed_types Allowed credential types
 * @param payload The sync (struct gitsync_git)
 * @return 0 on success, negative on error
 */
static int
gitsync_cred_callback(git_credential **out, const char *url,
                      const char *username_from_url,
                      unsigned int allowed_types, void *payload)
{
  struct gitsync_git *g = payload;
  const char *ssh_key = g->req->ssh_key;
  const char *pubkey_path;
  struct stat st;

  (void)url;

  gitsync_phase(g, "authenticating");
  if (!(allowed_types & GIT_CREDENTIAL_SSH_KEY))
    return GIT_PASSTHROUGH;

  /* If we already provided credentials and they failed, stop retrying */
  if (g->cred_attempts > 0) {
    gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
                 "GitSync: SSH auth failed, not retrying");
    if (!g->cred_failure[0])
      gitsync_fmt(g->cred_failure, sizeof(g->cred_failure),
               "SSH authentication refused by the remote for user %s "
               "with the key at %s", g->cred_user, g->cred_key);
    return GIT_EUSER;
  }
  g->cred_attempts++;

  if (stat(ssh_key, &st) != 0) {
    gitsync_fmt(g->cred_failure, sizeof(g->cred_failure),
             "the SSH key %s does not exist", ssh_key);
    return GIT_EAUTH;
  }

  /* For PEM files, we don't have a separate .pub file - libgit2 can extract it */
  pubkey_path = NULL;

  gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
               "GitSync: Using SSH key from %s", ssh_key);
  /* Named if the remote refuses it (the callback is called again). */
  gitsync_git_strlcpy(g->cred_key, ssh_key, sizeof(g->cred_key));
  gitsync_git_strlcpy(g->cred_user, username_from_url ? username_from_url
                      : "git", sizeof(g->cred_user));

  return git_credential_ssh_key_new(out,
                                    username_from_url ? username_from_url : "git",
                                    pubkey_path,
                                    ssh_key,
                                    NULL);  /* No passphrase */
}

/** Format SSH host key fingerprint as hex string
 * @param hash Raw hash bytes
 * @param hash_len Length of hash
 * @param buf Output buffer
 * @param buflen Buffer size
 */
static void
gitsync_format_fingerprint(const unsigned char *hash, size_t hash_len,
                           char *buf, size_t buflen)
{
  size_t i;
  size_t pos = 0;

  for (i = 0; i < hash_len && pos + 3 < buflen; i++) {
    if (i > 0)
      buf[pos++] = ':';
    snprintf(buf + pos, buflen - pos, "%02x", hash[i]);
    pos += 2;
  }
  buf[pos] = '\0';
}

/** Note what the host key was in the result.  A sync makes one SSH
 * connection; should there be more, the outcome that matters most stays:
 * a refusal over a key trusted new over a match. */
static void
gitsync_note_hostkey(struct gitsync_git *g, enum gitsync_hostkey kind,
                     const char *host, const char *fingerprint)
{
  struct gitsync_res *res = g->res;

  if (kind < res->hostkey)
    return;
  res->hostkey = kind;
  gitsync_git_strlcpy(res->seen_host, host, sizeof(res->seen_host));
  gitsync_git_strlcpy(res->seen_fp, fingerprint, sizeof(res->seen_fp));
}

/** Certificate check callback with TOFU (Trust On First Use), judged
 * against the request's host_fp (the configured fingerprint, else the
 * one trusted earlier in this run).  With none, the key is accepted and
 * reported as trusted new; one that differs is refused and reported.  The
 * server stores a key trusted new and says what happened (the TOFU
 * notices, the mismatch warnings): nothing is said here.
 * @param cert Certificate
 * @param valid Validity flag from libgit2
 * @param host Host being accessed
 * @param payload The sync (struct gitsync_git)
 * @return 0 to accept an SSH host key, -1 to reject it; GIT_PASSTHROUGH
 *   (a negative code) for any other certificate, so that libgit2's own
 *   verification decides
 */
static int
gitsync_cert_callback(git_cert *cert, int valid, const char *host, void *payload)
{
  struct gitsync_git *g = payload;
  git_cert_hostkey *hostkey;
  char fingerprint[128];

  if (!host)
    host = "";

  /* Only handle SSH host keys.  Any other certificate (an HTTPS remote's
   * X.509) is libgit2's to judge: GIT_PASSTHROUGH honours its own
   * verification.  (0 here meant "proceed" whatever that said: any
   * certificate was accepted.) */
  if (cert->cert_type != GIT_CERT_HOSTKEY_LIBSSH2) {
    gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
                 "GitSync: Non-SSH certificate type %d (%s by libgit2)",
                 cert->cert_type, valid ? "valid" : "not valid");
    return GIT_PASSTHROUGH;
  }

  hostkey = (git_cert_hostkey *)cert;

  /* Format the fingerprint - prefer SHA256, fallback to SHA1 */
  if (hostkey->type & GIT_CERT_SSH_SHA256) {
    gitsync_format_fingerprint(hostkey->hash_sha256, 32, fingerprint, sizeof(fingerprint));
  } else if (hostkey->type & GIT_CERT_SSH_SHA1) {
    gitsync_format_fingerprint(hostkey->hash_sha1, 20, fingerprint, sizeof(fingerprint));
  } else if (hostkey->type & GIT_CERT_SSH_MD5) {
    gitsync_format_fingerprint(hostkey->hash_md5, 16, fingerprint, sizeof(fingerprint));
  } else {
    gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
                 "GitSync: Unknown host key hash type");
    return -1;  /* Reject unknown hash type */
  }

  if (!g->trusted[0]) {
    /* TOFU: First connection, trust this fingerprint (the server stores
     * it) */
    gitsync_git_strlcpy(g->trusted, fingerprint, sizeof(g->trusted));
    gitsync_note_hostkey(g, GSH_TRUSTED_NEW, host, fingerprint);
    return 0;  /* Accept */
  }

  /* Verify fingerprint matches (case aside, as ircd_strcmp() compared a
   * configured one) */
  if (strcasecmp(fingerprint, g->trusted) != 0) {
    /* FINGERPRINT MISMATCH - possible MITM attack! */
    gitsync_note_hostkey(g, GSH_MISMATCH, host, fingerprint);
    return -1;  /* REJECT */
  }

  gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
               "GitSync: Host key verified for %s", host);
  gitsync_note_hostkey(g, GSH_MATCHED, host, fingerprint);
  return 0;  /* Accept - fingerprint matches */
}

/** Set a transfer's callbacks: the credentials, the host key, the
 * progress, each given the sync. */
static void
gitsync_set_callbacks(struct gitsync_git *g, git_remote_callbacks *cb)
{
  cb->credentials = gitsync_cred_callback;
  cb->certificate_check = gitsync_cert_callback;
  cb->transfer_progress = gitsync_progress_cb;
  cb->payload = g;
}

/** Clone repository if it doesn't exist
 * @param repo_url Repository URL
 * @param local_path Local path to clone to
 * @param[out] repo Opened repository
 * @return GSR_OK on success, error code otherwise
 */
static int
gitsync_clone(struct gitsync_git *g, const char *repo_url,
              const char *local_path, const char *branch,
              git_repository **repo)
{
  git_clone_options clone_opts;
  int error;

  /* Initialize clone options - use runtime init for ABI compatibility */
  git_clone_options_init(&clone_opts, GIT_CLONE_OPTIONS_VERSION);
  git_fetch_options_init(&clone_opts.fetch_opts, GIT_FETCH_OPTIONS_VERSION);

  gitsync_set_callbacks(g, &clone_opts.fetch_opts.callbacks);
  /* The configured branch, not the remote's default: the first sync
   * reads what a later fetch-and-reset would. */
  clone_opts.checkout_branch = branch;
  /* Nothing written to the working tree yet: the commit is checked first
   * (gitsync_first_clone()). */
  clone_opts.checkout_opts.checkout_strategy = GIT_CHECKOUT_NONE;
  clone_opts.fetch_opts.proxy_opts.type = GIT_PROXY_NONE;

  gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY, "GitSync: Cloning %s to %s",
               repo_url, local_path);

  g->cred_attempts = 0;
  g->cred_failure[0] = '\0';
  gitsync_phase(g, "connecting");
  error = git_clone(repo, repo_url, local_path, &clone_opts);
  if (error < 0)
    return gitsync_transfer_error(g, "Clone", error) ? GSR_SSH_ERROR
      : GSR_CLONE_ERROR;

  return GSR_OK;
}

/** The file inside a checkout that says GitSync cloned or adopted it and
 * may fetch into it and reset it; it holds the repository URL. */
#define GITSYNC_MARK ".git/gitsync-checkout"

/** Whether the checkout at \a path carries GitSync's mark: GitSync
 * cloned it, or adopted it with the configured origin, and may re-point
 * it when GITSYNC_REPOSITORY changes. */
static int
gitsync_checkout_marked(const char *path)
{
  char mark[1100];
  struct stat st;

  snprintf(mark, sizeof(mark), "%s/" GITSYNC_MARK, path);
  return 0 == lstat(mark, &st) && S_ISREG(st.st_mode);
}

/** Mark the checkout at \a path as GitSync's ("cloned <url>" for one its
 * clone made, "adopted <url>" for an existing checkout of the configured
 * repository it fetched into; the word is for the reader).
 * @return 0, or -1 (errno set). */
static int
gitsync_checkout_mark(const char *path, const char *word, const char *url)
{
  char mark[1100];
  int fd;
  ssize_t n = (ssize_t) strlen(url);
  ssize_t w = (ssize_t) strlen(word);

  snprintf(mark, sizeof(mark), "%s/" GITSYNC_MARK, path);
  fd = open(mark, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return -1;
  if (write(fd, word, w) != w || write(fd, " ", 1) != 1
      || write(fd, url, n) != n || write(fd, "\n", 1) != 1) {
    close(fd);
    return -1;
  }
  return close(fd);
}

/** Make the checkout directory \a path 0700 -- the directory itself,
 * never what a link there points to.  It holds the configuration GitSync
 * pulls (and may hold the server's SSH key). */
static void
gitsync_checkout_private(const struct gitsync_hooks *hooks, const char *path)
{
  int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);

  if (fd < 0 || fchmod(fd, 0700) != 0)
    gitsync_note(hooks, GSN_WARNING, GSN_LOG_ONLY, "GitSync: cannot make the "
                 "checkout %s 0700: %s", path, strerror(errno));
  if (fd >= 0)
    close(fd);
}

/** Remove \a path and, when it is a directory, what is in it: each entry
 * lstat()ed, a symbolic link unlinked, never followed.  A path that would
 * not fit the buffer stops the removal there (logged), never a cut one.
 * @return 0, or -1 if something stayed. */
static int
gitsync_remove_tree_at(const struct gitsync_hooks *hooks, const char *path)
{
  struct stat st;
  struct dirent *d;
  DIR *dir;
  char sub[1200];
  int ret = 0;

  if (lstat(path, &st) != 0)
    return errno == ENOENT ? 0 : -1;
  if (!S_ISDIR(st.st_mode))
    return unlink(path);
  if (!(dir = opendir(path)))
    return -1;
  while ((d = readdir(dir)))
    if (strcmp(d->d_name, ".") && strcmp(d->d_name, "..")) {
      if ((size_t) snprintf(sub, sizeof(sub), "%s/%s", path, d->d_name)
          >= sizeof(sub)) {
        gitsync_note(hooks, GSN_WARNING, GSN_LOG_ONLY, "GitSync: not removing "
                     "%s/%s: path too long", path, d->d_name);
        ret = -1;
        continue;
      }
      if (gitsync_remove_tree_at(hooks, sub) != 0)
        ret = -1;
    }
  closedir(dir);
  return rmdir(path) != 0 ? -1 : ret;
}

/** Remove the temporary directory a first clone made in THIS sync:
 * \a tmp_path, which mkdtemp() made as "<repo_path>.clone-XXXXXX" -- never
 * the checkout itself, nothing that existed before the sync. */
static void
gitsync_remove_clone_tmp(const struct gitsync_hooks *hooks,
                         const char *repo_path, const char *tmp_path)
{
  size_t n = strlen(repo_path);

  assert(0 == strncmp(tmp_path, repo_path, n)
         && 0 == strncmp(tmp_path + n, ".clone-", 7));
  if (gitsync_remove_tree_at(hooks, tmp_path) != 0)
    gitsync_note(hooks, GSN_WARNING, GSN_LOG_ONLY, "GitSync: could not "
                 "remove all of %s", tmp_path);
}

/** Whether directory \a path is empty. */
static int
gitsync_dir_empty(const char *path)
{
  struct dirent *d;
  DIR *dir = opendir(path);
  int empty = 1;

  if (!dir)
    return 0;
  while ((d = readdir(dir)))
    if (strcmp(d->d_name, ".") && strcmp(d->d_name, "..")) {
      empty = 0;
      break;
    }
  closedir(dir);
  return empty;
}

/** Payload of gitsync_mode_walk(). */
struct gitsync_mode_walk {
  char path[512];               /**< The first entry refused. */
  unsigned int mode;
};

/** git_tree_walk() callback: stop at the first entry that is not a
 * regular file or a tree. */
static int
gitsync_mode_walk(const char *root, const git_tree_entry *entry, void *payload)
{
  struct gitsync_mode_walk *w = payload;
  unsigned int mode = (unsigned int) git_tree_entry_filemode(entry);

  if (gitsync_filemode_allowed(mode))
    return 0;
  snprintf(w->path, sizeof(w->path), "%s%s", root, git_tree_entry_name(entry));
  w->mode = mode;
  return -1;
}

/** Refuse a commit whose tree holds anything but regular files
 * (100644/100755) and trees -- a symbolic link, a submodule: the
 * configuration repository needs none, and a link could make a checkout
 * write, or a read, go outside the tree.  The whole tree is walked.
 * @return 0, or -1 with res->error set. */
static int
gitsync_check_commit(struct gitsync_git *g, git_object *commit)
{
  struct gitsync_mode_walk walk;
  git_tree *tree = NULL;
  struct gitsync_res *res = g->res;

  if (git_commit_tree(&tree, (git_commit *) commit) < 0) {
    const git_error *e = git_error_last();

    gitsync_fmt(res->error, sizeof(res->error),
             "Cannot read the commit's tree: %s",
             e && e->message ? e->message : "unknown error");
    return -1;
  }
  walk.path[0] = '\0';
  git_tree_walk(tree, GIT_TREEWALK_PRE, gitsync_mode_walk, &walk);
  git_tree_free(tree);
  if (walk.path[0]) {
    gitsync_fmt(res->error, sizeof(res->error),
             "the repository contains %s at %s; not applied",
             walk.mode == 0120000 ? "a symbolic link"
             : walk.mode == 0160000 ? "a submodule"
             : "an entry that is not a regular file", walk.path);
    return -1;
  }
  return 0;
}

/** Payload of gitsync_way_cb(). */
struct gitsync_in_the_way {
  int n;                        /**< Paths found. */
  char paths[300];              /**< The first few. */
  int nreplaced;                /**< Directories turned to files. */
  char replaced[16][512];
};

static void
gitsync_way_add(struct gitsync_in_the_way *w, const char *path)
{
  if (w->n < 3)
    snprintf(w->paths + strlen(w->paths), sizeof(w->paths) - strlen(w->paths),
             "%s%s", w->n ? ", " : "", path);
  w->n++;
}

/** Notify callback of the dry run.  libgit2 reports as a CONFLICT with no
 * baseline every untracked (and, with DONT_OVERWRITE_IGNORED, ignored)
 * path the commit would write over -- a directory where it needs a file,
 * or a file where it needs a directory, included.  A tracked directory
 * the commit turns into a file is reported UPDATED and untracked files in
 * it UNTRACKED: those are in the way too.  A CONFLICT with a baseline is a
 * tracked file modified locally: GitSync's own, reset as before. */
static int
gitsync_way_cb(git_checkout_notify_t why, const char *path,
               const git_diff_file *baseline, const git_diff_file *target,
               const git_diff_file *workdir, void *payload)
{
  struct gitsync_in_the_way *w = payload;
  int i;

  (void)workdir;
  if (why == GIT_CHECKOUT_NOTIFY_CONFLICT && !baseline)
    gitsync_way_add(w, path);
  else if (why == GIT_CHECKOUT_NOTIFY_UPDATED && baseline && target
           && baseline->mode == GIT_FILEMODE_TREE
           && target->mode != GIT_FILEMODE_TREE) {
    if (w->nreplaced < 16)
      gitsync_git_strlcpy(w->replaced[w->nreplaced], path,
                          sizeof(w->replaced[0]));
    else
      gitsync_way_add(w, path);         /* too many to follow: refuse */
    w->nreplaced++;
  } else if (why == GIT_CHECKOUT_NOTIFY_UNTRACKED)
    for (i = 0; i < w->nreplaced && i < 16; i++)
      if (gitsync_path_under(path, w->replaced[i])) {
        gitsync_way_add(w, path);
        break;
      }
  return 0;
}

/** Dry-run a SAFE checkout of \a commit (GIT_CHECKOUT_SAFE |
 * GIT_CHECKOUT_DRY_RUN | GIT_CHECKOUT_DONT_OVERWRITE_IGNORED) and gather
 * what is in the way (gitsync_way_cb()) into \a w.
 * @return 0, or -1 with res->error set. */
static int
gitsync_dry_run(struct gitsync_git *g, git_repository *repo,
                git_object *commit, struct gitsync_in_the_way *w)
{
  git_checkout_options opts;
  int error;

  memset(w, 0, sizeof(*w));
  git_checkout_options_init(&opts, GIT_CHECKOUT_OPTIONS_VERSION);
  opts.checkout_strategy = GIT_CHECKOUT_SAFE | GIT_CHECKOUT_DRY_RUN
    | GIT_CHECKOUT_DONT_OVERWRITE_IGNORED;
  opts.notify_flags = GIT_CHECKOUT_NOTIFY_CONFLICT | GIT_CHECKOUT_NOTIFY_UPDATED
    | GIT_CHECKOUT_NOTIFY_UNTRACKED;
  opts.notify_cb = gitsync_way_cb;
  opts.notify_payload = w;
  error = git_checkout_tree(repo, commit, &opts);
  if (error < 0 && error != GIT_ECONFLICT && !w->n) {
    const git_error *e = git_error_last();

    gitsync_fmt(g->res->error, sizeof(g->res->error), "Checkout check failed: %s",
             e && e->message ? e->message : "unknown error");
    return -1;
  }
  return 0;
}

/** git_stash_foreach() callback: the newest entry's id. */
static int
gitsync_stash_top_cb(size_t index, const char *message,
                     const git_oid *stash_id, void *payload)
{
  (void)message;
  if (index == 0)
    git_oid_cpy(payload, stash_id);
  return 1;                     /* the newest only */
}

/** A sync refused after it stashed the checkout's untracked files: put
 * them back (git_stash_pop() of entry 0, once it is checked to be the one
 * this sync made, \a stashed).  If they cannot be put back, the stash is
 * kept and the refusal says so, in the status and to the operators. */
static void
gitsync_unstash(struct gitsync_git *g, git_repository *repo,
                const git_oid *stashed, const char *checkout)
{
  const git_error *e;
  const char *why = "it is no longer the newest stash entry";
  char reason[sizeof(g->res->error)];
  git_oid top;

  memset(&top, 0, sizeof(top));
  git_stash_foreach(repo, gitsync_stash_top_cb, &top);
  if (git_oid_equal(&top, stashed)) {
    if (git_stash_pop(repo, 0, NULL) == 0)
      return;
    e = git_error_last();
    why = (e && e->message) ? e->message : "unknown error";
  }
  /* What to do first, the refusal's own reason after it. */
  gitsync_git_strlcpy(reason, g->res->error, sizeof(reason));
  gitsync_fmt(g->res->error, sizeof(g->res->error),
           "the update was not applied; the files moved to the stash "
           "could not be put back: run \"git -C %s stash pop\" (%s) -- %s",
           checkout, why, reason);
  gitsync_note(g->hooks, GSN_WARNING, GSN_LOG_ONLY, "GitSync: the update was "
               "not applied; the files moved to the stash could not be put "
               "back: run \"git -C %s stash pop\" (%s) -- %s", checkout, why,
               reason);
  gitsync_note(g->hooks, GSN_WARNING, GSN_OPERS_ONLY, "GitSync: the update "
               "was not applied; the files moved to the stash of %s could not "
               "be put back: run \"git -C %s stash pop\"", checkout, checkout);
}

/** A sync never destroys a file it did not put there: when a dry run finds
 * something untracked or ignored in the way of the update, the checkout's
 * untracked (and ignored) files -- all of them -- are moved to its git
 * stash (one entry, as "GitSync"), and the update proceeds.  If they
 * cannot be stashed, or something is still in the way afterwards (the
 * stash is then put back, gitsync_unstash()), the sync is refused and
 * nothing changes.  The hard reset that follows has only tracked files --
 * GitSync's -- to update.
 * @param[out] stashed The stash entry made, or all zero for none.
 * @return 0, or -1 with res->error set. */
static int
gitsync_clear_the_way(struct gitsync_git *g, git_repository *repo,
                      git_object *commit, const char *checkout,
                      git_oid *stashed)
{
  struct gitsync_in_the_way w;
  git_signature *sig = NULL;
  git_oid oid;
  char msg[200], when[32];
  time_t now = time(NULL);
  int error;

  memset(stashed, 0, sizeof(*stashed));
  if (gitsync_dry_run(g, repo, commit, &w))
    return -1;
  if (!w.n)
    return 0;                   /* a normal sync touches nothing untracked */

  strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S UTC", gmtime(&now));
  snprintf(msg, sizeof(msg), "GitSync: files in the way of commit %.8s, %s",
           git_oid_tostr_s(git_object_id(commit)), when);
  error = git_signature_now(&sig, "GitSync", "gitsync@localhost");
  if (error == 0)
    error = git_stash_save(&oid, repo, sig, msg, GIT_STASH_INCLUDE_UNTRACKED
                           | GIT_STASH_INCLUDE_IGNORED);
  git_signature_free(sig);
  if (error < 0) {
    const git_error *e = git_error_last();

    gitsync_fmt(g->res->error, sizeof(g->res->error),
             "commit %.8s would overwrite or remove %s%s in %s, which "
             "GitSync did not put there, and the checkout cannot be "
             "stashed (%s); not applied",
             git_oid_tostr_s(git_object_id(commit)), w.paths,
             w.n > 3 ? " and more" : "", checkout,
             e && e->message ? e->message : "unknown error");
    return -1;
  }
  gitsync_note(g->hooks, GSN_WARNING, GSN_LOG_ONLY, "GitSync: %s%s (%d) in the "
               "way of commit %.8s: ALL untracked and ignored files in %s were "
               "moved to its git stash -- "
               "\"git -C %s stash list\" shows them, \"git -C %s stash pop\" "
               "puts them back", w.paths, w.n > 3 ? " ..." : "", w.n,
               git_oid_tostr_s(git_object_id(commit)), checkout, checkout,
               checkout);
  gitsync_note(g->hooks, GSN_WARNING, GSN_OPERS_ONLY, "GitSync: %s%s (%d) in "
               "the way of commit %.8s: ALL untracked and ignored files in %s "
               "were moved to its git stash -- \"git -C %s stash pop\" puts "
               "them back", w.paths, w.n > 3 ? " ..." : "", w.n,
               git_oid_tostr_s(git_object_id(commit)), checkout, checkout);

  git_oid_cpy(stashed, &oid);

  /* Still in the way (a case the stash does not clear): refuse, never
   * force -- with the stash put back. */
  if (gitsync_dry_run(g, repo, commit, &w) == 0) {
    if (!w.n)
      return 0;
    gitsync_fmt(g->res->error, sizeof(g->res->error),
             "commit %.8s would still overwrite or remove %s%s in %s "
             "after stashing; not applied",
             git_oid_tostr_s(git_object_id(commit)), w.paths,
             w.n > 3 ? " and more" : "", checkout);
  }
  gitsync_unstash(g, repo, stashed, checkout);
  return -1;
}

/** git_stash_foreach() callback: count. */
static int
gitsync_stash_count_cb(size_t index, const char *message,
                       const git_oid *stash_id, void *payload)
{
  (void)index;
  (void)message;
  (void)stash_id;
  ++*(unsigned long *) payload;
  return 0;
}

/** The checkout's origin URL as its configuration spells it
 * (remote.origin.url, without url.<base>.insteadOf rewriting), copied
 * into \a buf ("" when it has none). */
static void
gitsync_origin_url(git_repository *repo, char *buf, size_t size)
{
  git_config *cfg = NULL;
  git_config *snap = NULL;
  const char *url = NULL;

  buf[0] = '\0';
  if (git_repository_config(&cfg, repo) < 0)
    return;
  if (git_config_snapshot(&snap, cfg) == 0
      && git_config_get_string(&url, snap, "remote.origin.url") == 0 && url)
    gitsync_git_strlcpy(buf, url, size);
  git_config_free(snap);
  git_config_free(cfg);
}

/** Note the checkout's HEAD commit as the commit synced. */
static void
gitsync_note_head(git_repository *repo, struct gitsync_res *res)
{
  git_reference *head_ref = NULL;
  git_object *head_obj = NULL;

  if (git_repository_head(&head_ref, repo) == 0 &&
      git_reference_peel(&head_obj, head_ref, GIT_OBJECT_COMMIT) == 0) {
    git_oid_tostr(res->commit, sizeof(res->commit), git_object_id(head_obj));
    git_object_free(head_obj);
  }
  if (head_ref)
    git_reference_free(head_ref);
}

/** First clone of \a repo_url for the checkout \a repo_path (resolved),
 * which does not exist or is an empty directory of the server's own:
 * into a fresh "<checkout>.clone-XXXXXX" (mkdtemp(), 0700) without
 * writing the working tree; the commit is checked (gitsync_check_commit())
 * and only then checked out (SAFE), the directory marked and renamed into
 * place (rename() replaces an empty directory).  A failed clone removes
 * only that temporary directory, made in this sync.
 * @param[out] repo The new checkout, open.
 * @return GSR_OK, or an error (res->error set). */
static int
gitsync_first_clone(struct gitsync_git *g, const char *repo_url,
                    const char *repo_path, const char *branch,
                    git_repository **repo)
{
  char tmp_path[1100];
  git_repository *fresh = NULL;
  git_object *head = NULL;
  git_checkout_options copts;
  struct gitsync_res *res = g->res;
  int status;
  int error;

  snprintf(tmp_path, sizeof(tmp_path), "%s.clone-XXXXXX", repo_path);
  if (!mkdtemp(tmp_path)) {
    gitsync_fmt(res->error, sizeof(res->error),
             "Cannot make a directory beside %s to clone into: %s",
             repo_path, strerror(errno));
    return GSR_CLONE_ERROR;
  }
  status = gitsync_clone(g, repo_url, tmp_path, branch, &fresh);
  if (status != GSR_OK) {
    gitsync_remove_clone_tmp(g->hooks, repo_path, tmp_path); /* made in this sync */
    return status;
  }
  /* The remote is done with: the rest is the checkout's. */
  gitsync_phase(g, "checkout");
  if (git_revparse_single(&head, fresh, "HEAD") < 0
      || gitsync_check_commit(g, head) != 0) {
    if (!head)
      gitsync_fmt(res->error, sizeof(res->error), "The clone has no HEAD");
    git_object_free(head);
    git_repository_free(fresh);
    gitsync_remove_clone_tmp(g->hooks, repo_path, tmp_path);
    return GSR_CHECKOUT_ERROR;
  }
  git_checkout_options_init(&copts, GIT_CHECKOUT_OPTIONS_VERSION);
  copts.checkout_strategy = GIT_CHECKOUT_SAFE;
  error = git_checkout_tree(fresh, head, &copts);
  git_object_free(head);
  git_repository_free(fresh);
  if (error < 0) {
    const git_error *e = git_error_last();

    gitsync_fmt(res->error, sizeof(res->error), "Checkout failed: %s",
             e && e->message ? e->message : "unknown error");
    gitsync_remove_clone_tmp(g->hooks, repo_path, tmp_path);
    return GSR_CHECKOUT_ERROR;
  }
  gitsync_checkout_private(g->hooks, tmp_path);
  if (gitsync_checkout_mark(tmp_path, "cloned", repo_url) != 0
      || rename(tmp_path, repo_path) != 0) {      /* replaces an empty dir */
    gitsync_fmt(res->error, sizeof(res->error),
             "Cannot put the new checkout in place at %s: %s", repo_path,
             strerror(errno));
    gitsync_remove_clone_tmp(g->hooks, repo_path, tmp_path);
    return GSR_CLONE_ERROR;
  }
  error = git_repository_open(repo, repo_path);
  if (error < 0) {
    const git_error *e = git_error_last();

    gitsync_fmt(res->error, sizeof(res->error), "Cannot open repository: %s",
             e ? e->message : "unknown error");
    return GSR_CLONE_ERROR;
  }
  return GSR_OK;
}

/** Fetch GITSYNC_REPOSITORY's branch into the checkout and reset to it.
 * The fetch goes to \a repo_url itself, through an anonymous remote made
 * without the checkout's url.<base>.insteadOf rewriting
 * (GIT_REMOTE_CREATE_SKIP_INSTEADOF) and without a proxy
 * (GIT_PROXY_NONE): whatever the checkout's .git/config says about
 * "origin", insteadOf or proxies does not redirect it.  The tip is what
 * this fetch wrote to refs/remotes/origin/<branch> (cleared first): a
 * repository without the branch fails the sync.  The commit is
 * checked (gitsync_check_commit()), and when something untracked is in
 * the way the checkout's untracked files go to its git stash
 * (gitsync_clear_the_way()); a refusal from either changes nothing.  Then a hard
 * reset: tracked files (GitSync's) are updated, other untracked ones stay
 * -- no clean ever runs; objects left behind stay in .git (no gc).
 * @param repo The checkout.
 * @param repo_url GITSYNC_REPOSITORY.
 * @param branch GITSYNC_BRANCH.
 * @param checkout Its directory, resolved.
 */
static int
gitsync_fetch_and_reset(struct gitsync_git *g, git_repository *repo,
                        const char *repo_url, const char *branch,
                        const char *checkout)
{
  git_remote *remote = NULL;
  git_object *before = NULL;
  git_oid stashed;
  git_remote_create_options ropts;
  git_fetch_options fetch_opts;
  git_reference *ref = NULL;
  git_object *target = NULL;
  struct gitsync_res *res = g->res;
  char refspec[1200], tracking[600];
  char *specs[1];
  git_strarray refspecs;
  int error;

  /* Initialize fetch options - use runtime init for ABI compatibility */
  git_fetch_options_init(&fetch_opts, GIT_FETCH_OPTIONS_VERSION);

  gitsync_set_callbacks(g, &fetch_opts.callbacks);
  fetch_opts.proxy_opts.type = GIT_PROXY_NONE;
  /* Fetch all tags (equivalent to git fetch --tags) */
  fetch_opts.download_tags = GIT_REMOTE_DOWNLOAD_TAGS_ALL;

  git_remote_create_options_init(&ropts, GIT_REMOTE_CREATE_OPTIONS_VERSION);
  ropts.repository = repo;
  ropts.name = NULL;            /* anonymous: nothing read from the config */
  ropts.flags = GIT_REMOTE_CREATE_SKIP_INSTEADOF
    | GIT_REMOTE_CREATE_SKIP_DEFAULT_FETCHSPEC;
  error = git_remote_create_with_opts(&remote, repo_url, &ropts);
  if (error < 0) {
    const git_error *e = git_error_last();
    gitsync_fmt(res->error, sizeof(res->error), "Remote setup failed: %s",
             e ? e->message : "unknown error");
    return GSR_FETCH_ERROR;
  }

  /* The tip is what THIS fetch brings: a tracking ref left by an earlier
   * one (another repository, or a branch since deleted) goes first, so a
   * repository without the branch fails the sync instead of resetting to
   * a stale commit.  The checkout itself (HEAD) is not touched. */
  snprintf(tracking, sizeof(tracking), "refs/remotes/origin/%s", branch);
  if (git_reference_lookup(&ref, repo, tracking) == 0) {
    error = git_reference_delete(ref);
    git_reference_free(ref);
    ref = NULL;
    if (error < 0) {
      const git_error *e = git_error_last();
      gitsync_fmt(res->error, sizeof(res->error),
               "Cannot clear %s before the fetch: %s", tracking,
               e ? e->message : "unknown error");
      git_remote_free(remote);
      return GSR_FETCH_ERROR;
    }
  }

  snprintf(refspec, sizeof(refspec), "+refs/heads/%s:%s", branch, tracking);
  specs[0] = refspec;
  refspecs.strings = specs;
  refspecs.count = 1;

  gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
               "GitSync: Fetching %s (with tags)", branch);
  g->cred_attempts = 0;
  g->cred_failure[0] = '\0';
  gitsync_phase(g, "connecting");
  error = git_remote_fetch(remote, &refspecs, &fetch_opts, "gitsync fetch");
  git_remote_free(remote);

  if (error < 0)
    return gitsync_transfer_error(g, "Fetch", error) ? GSR_SSH_ERROR
      : GSR_FETCH_ERROR;

  /* The remote is done with: the rest is the checkout's. */
  gitsync_phase(g, "checkout");

  /* Get reference to origin/branch, as this fetch wrote it */
  error = git_reference_lookup(&ref, repo, tracking);
  if (error == GIT_ENOTFOUND) {
    gitsync_fmt(res->error, sizeof(res->error),
             "branch %s not found in %s; not applied", branch, repo_url);
    return GSR_FETCH_ERROR;
  }
  if (error < 0) {
    const git_error *e = git_error_last();
    gitsync_fmt(res->error, sizeof(res->error), "Branch lookup failed: %s",
             e ? e->message : "unknown error");
    return GSR_CHECKOUT_ERROR;
  }

  /* Get the commit object */
  error = git_reference_peel(&target, ref, GIT_OBJECT_COMMIT);
  git_reference_free(ref);

  if (error < 0) {
    const git_error *e = git_error_last();
    gitsync_fmt(res->error, sizeof(res->error), "Peel failed: %s",
             e ? e->message : "unknown error");
    return GSR_CHECKOUT_ERROR;
  }

  /* Nothing of the commit reaches the checkout before it is checked, and
   * a sync never overwrites a file it did not put there. */
  if (gitsync_check_commit(g, target)
      || gitsync_clear_the_way(g, repo, target, checkout, &stashed)) {
    git_object_free(target);
    return GSR_CHECKOUT_ERROR;
  }

  /* Hard reset to origin/branch (unrelated histories too: no merge) */
  gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY, "GitSync: Resetting to %s",
               git_oid_tostr_s(git_object_id(target)));
  if (git_revparse_single(&before, repo, "HEAD") < 0)
    before = NULL;
  error = git_reset(repo, target, GIT_RESET_HARD, NULL);
  if (error >= 0)
    git_oid_tostr(res->commit, sizeof(res->commit), git_object_id(target));
  git_object_free(target);

  if (error < 0) {
    const git_error *e = git_error_last();
    gitsync_fmt(res->error, sizeof(res->error), "Reset failed: %s",
             e ? e->message : "unknown error");
    /* After a stash, the checkout as it was found: its tracked files back
     * from a reset that failed half way, then the stash on top of them. */
    if (!git_oid_is_zero(&stashed)) {
      if (before)
        git_reset(repo, before, GIT_RESET_HARD, NULL);
      gitsync_unstash(g, repo, &stashed, checkout);
    }
    git_object_free(before);
    return GSR_CHECKOUT_ERROR;
  }

  git_object_free(before);
  return GSR_OK;
}

/** The certificate tag's blob, into res->cert for the server to install
 * (the tag \a tag_name as refs/tags/<name>, else as any revision, peeled
 * when it is an annotated tag).  None when it is missing, not a blob, or
 * more than GITSYNC_CERT_MAX bytes (said). */
static void
gitsync_cert_blob(struct gitsync_git *g, git_repository *repo,
                  const char *tag_name)
{
  git_object *obj = NULL;
  const git_blob *blob = NULL;
  struct gitsync_res *res = g->res;
  size_t cert_size;
  int error;
  char refspec[300];

  /* Look up the tag */
  snprintf(refspec, sizeof(refspec), "refs/tags/%s", tag_name);
  error = git_revparse_single(&obj, repo, refspec);
  if (error < 0) {
    error = git_revparse_single(&obj, repo, tag_name);
    if (error < 0) {
      gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
                   "GitSync: Tag %s not found", tag_name);
      return;
    }
  }

  /* Peel to blob if it's an annotated tag */
  if (git_object_type(obj) == GIT_OBJECT_TAG) {
    git_object *target = NULL;
    error = git_tag_peel(&target, (git_tag *)obj);
    git_object_free(obj);
    if (error < 0) {
      gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
                   "GitSync: Cannot peel tag %s", tag_name);
      return;
    }
    obj = target;
  }

  /* Must be a blob */
  if (git_object_type(obj) != GIT_OBJECT_BLOB) {
    gitsync_note(g->hooks, GSN_DEBUG, GSN_LOG_ONLY,
                 "GitSync: Tag %s is not a blob (type %d)", tag_name,
                 git_object_type(obj));
    git_object_free(obj);
    return;
  }

  blob = (const git_blob *)obj;
  cert_size = (size_t) git_blob_rawsize(blob);
  if (cert_size > GITSYNC_CERT_MAX) {
    gitsync_note(g->hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: Certificate "
                 "from tag %s too large (%lu bytes, at most %d); not "
                 "installed", tag_name, (unsigned long) cert_size,
                 GITSYNC_CERT_MAX);
    git_object_free(obj);
    return;
  }
  if (!(res->cert = malloc(cert_size + 1))) {
    gitsync_note(g->hooks, GSN_WARNING, GSN_LOG_ONLY, "GitSync: no memory "
                 "for the certificate from tag %s", tag_name);
    git_object_free(obj);
    return;
  }
  memcpy(res->cert, git_blob_rawcontent(blob), cert_size);
  res->cert[cert_size] = '\0';
  res->cert_len = cert_size;
  git_object_free(obj);
}

/** libgit2's options for the sync, from the request, before anything
 * else: they are process-wide, and the process may have set nothing.
 *
 * Bound what a sync may wait for the remote: GITSYNC_CONNECT_TIMEOUT
 * for a connection, GITSYNC_TIMEOUT for each read or write.  The sync
 * runs in the sync process, so the server keeps serving meanwhile; without
 * them a remote that accepts and never answers, or drops the connection
 * attempt, holds the sync for as long as the system lets it (minutes) or
 * for ever.  libgit2 1.7 and later only; older libraries keep their
 * defaults.
 *
 * Not bounded: an SSH server that accepts and never answers.  libgit2
 * (1.9, libssh2 transport) hands the I/O timeout to libssh2, whose
 * handshake gives up after it, but calls the handshake again while it
 * reports a timeout, so the sync waits for as long as the server holds
 * the connection.  Only the kill at GITSYNC_DEADLINE, which the server
 * sends to the sync process, bounds that loop.
 *
 * Load GITSYNC_CA_FILE as the certificate authorities an HTTPS remote's
 * certificate may be signed by, when it is set.  libgit2's TLS backend
 * decides what that means: with mbedTLS (Debian's build) the file
 * replaces the system's list (SSL_CERT_FILE and SSL_CERT_DIR are not
 * read), with OpenSSL it adds to it.  Emptying the feature again keeps
 * the file loaded until a restart. */
static void
gitsync_git_options(struct gitsync_git *g)
{
  const struct gitsync_req *req = g->req;

#if GITSYNC_GIT2_VERSION >= 107
  git_libgit2_opts(GIT_OPT_SET_SERVER_CONNECT_TIMEOUT, req->connect_timeout_ms);
  git_libgit2_opts(GIT_OPT_SET_SERVER_TIMEOUT, req->io_timeout_ms);
#endif
  if (req->ca_file[0]
      && git_libgit2_opts(GIT_OPT_SET_SSL_CERT_LOCATIONS, req->ca_file,
                          NULL) < 0) {
    const git_error *e = git_error_last();

    gitsync_note(g->hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: cannot load "
                 "the CA file %s: %s", req->ca_file,
                 e && e->message ? e->message : "unknown error");
  }
}

/** Remove the lock files (a name ending in ".lock" that is not a
 * directory) under \a dir, a checkout's .git, directories searched, a
 * link never followed.
 * @param[out] failed Set when one stayed, or a directory could not be
 *   read.
 * @return How many were removed. */
static int
gitsync_repair_locks(const struct gitsync_hooks *hooks, const char *dir,
                     int *failed)
{
  struct dirent *d;
  struct stat st;
  DIR *dirp;
  char sub[1200];
  size_t n;
  int removed = 0;

  if (!(dirp = opendir(dir))) {
    gitsync_note(hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: cannot look for "
                 "lock files in %s: %s", dir, strerror(errno));
    *failed = 1;
    return 0;
  }
  while ((d = readdir(dirp))) {
    if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
      continue;
    if ((size_t) snprintf(sub, sizeof(sub), "%s/%s", dir, d->d_name)
        >= sizeof(sub)) {
      gitsync_note(hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: not looking "
                   "at %s/%s: path too long", dir, d->d_name);
      *failed = 1;
      continue;
    }
    if (lstat(sub, &st) != 0)
      continue;                         /* gone since */
    if (S_ISDIR(st.st_mode))
      removed += gitsync_repair_locks(hooks, sub, failed);
    else if ((n = strlen(d->d_name)) > 5
             && 0 == strcmp(d->d_name + n - 5, ".lock")) {
      if (unlink(sub) == 0) {
        gitsync_note(hooks, GSN_INFO, GSN_LOG_ONLY, "GitSync: removed %s, "
                     "left by a sync that did not finish", sub);
        removed++;
      } else {
        gitsync_note(hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: cannot "
                     "remove %s, left by a sync that did not finish: %s", sub,
                     strerror(errno));
        *failed = 1;
      }
    }
  }
  closedir(dirp);
  return removed;
}

/** After a sync that did not end with an OK result (killed, crashed or
 * failed), and at a process's first sync: remove what such a sync can
 * have left that would fail the next one -- every lock file under
 * <repo_path>/.git, and every
 * <repo_path>.clone-* directory (a first clone's, before its rename).
 * Nothing else: not a file or a link named like a clone directory, not a
 * sibling of another name, nothing else in .git.  The next sync's fetch
 * and hard reset rewrite a half-updated working tree.  Each removal is
 * logged; what stays is said to the operators too.
 * @param repo_path The checkout, resolved.
 * @param hooks Where the notes go (may be NULL).
 * @return How many lock files and directories it removed, or -1 when
 *   something stayed or could not be looked at (it removes what it can
 *   first). */
int
gitsync_git_repair(const char *repo_path, const struct gitsync_hooks *hooks)
{
  char git_dir[1100], parent[1024], sub[1200];
  const char *slash = strrchr(repo_path, '/');
  const char *base;
  struct dirent *d;
  struct stat st;
  DIR *dirp;
  size_t baselen;
  int removed = 0, failed = 0;

  /* The lock files under .git */
  if ((size_t) snprintf(git_dir, sizeof(git_dir), "%s/.git", repo_path)
      >= sizeof(git_dir))
    return -1;
  if (0 == lstat(git_dir, &st) && S_ISDIR(st.st_mode))
    removed += gitsync_repair_locks(hooks, git_dir, &failed);

  /* The clone directories beside the checkout */
  if (slash) {
    base = slash + 1;
    if (slash == repo_path)
      gitsync_git_strlcpy(parent, "/", sizeof(parent));
    else if ((size_t) (slash - repo_path) < sizeof(parent))
      snprintf(parent, sizeof(parent), "%.*s", (int) (slash - repo_path),
               repo_path);
    else
      return -1;
  } else {
    base = repo_path;
    gitsync_git_strlcpy(parent, ".", sizeof(parent));
  }
  baselen = strlen(base);
  if (!baselen)
    return failed ? -1 : removed;
  if (!(dirp = opendir(parent))) {
    gitsync_note(hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: cannot look for "
                 "clone directories in %s: %s", parent, strerror(errno));
    return -1;
  }
  while ((d = readdir(dirp))) {
    if (strncmp(d->d_name, base, baselen)
        || strncmp(d->d_name + baselen, ".clone-", 7))
      continue;
    if ((size_t) snprintf(sub, sizeof(sub), "%s/%s",
                          strcmp(parent, "/") ? parent : "", d->d_name)
        >= sizeof(sub)) {
      gitsync_note(hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: not looking "
                   "at %s/%s: path too long", parent, d->d_name);
      failed = 1;
      continue;
    }
    if (lstat(sub, &st) != 0 || !S_ISDIR(st.st_mode))
      continue;                         /* a file or a link: not GitSync's */
    if (gitsync_remove_tree_at(hooks, sub) == 0) {
      gitsync_note(hooks, GSN_INFO, GSN_LOG_ONLY, "GitSync: removed %s, left "
                   "by a sync that did not finish", sub);
      removed++;
    } else {
      gitsync_note(hooks, GSN_WARNING, GSN_LOG_OPERS, "GitSync: cannot remove "
                   "all of %s, left by a sync that did not finish", sub);
      failed = 1;
    }
  }
  closedir(dirp);
  return failed ? -1 : removed;
}

/** The host and port a URL's sync connects to, for what it tells: an
 * ssh://, git+ssh://, ssh+git:// (port 22), https:// (443), http:// (80)
 * or git:// (9418) URL, or scp-style "[user@]host:path" (22).  An IPv6
 * host keeps its brackets.
 * @param[out] buf "host:port".
 * @return 0, or -1 (\a buf "") for a URL without a remote host (file://,
 *   a local path) or one that does not fit. */
int
gitsync_git_remote_where(const char *url, char *buf, size_t len)
{
  static const struct {
    const char *scheme;
    const char *port;
  } schemes[] = {
    { "ssh://", "22" }, { "git+ssh://", "22" }, { "ssh+git://", "22" },
    { "https://", "443" }, { "http://", "80" }, { "git://", "9418" }
  };
  const char *host, *host_end, *port = "", *port_end = NULL, *dflt = NULL;
  const char *end, *p;
  size_t i;
  int n;

  if (len)
    buf[0] = '\0';
  if (!url || !*url)
    return -1;
  for (i = 0; i < sizeof(schemes) / sizeof(schemes[0]); i++)
    if (0 == strncmp(url, schemes[i].scheme, strlen(schemes[i].scheme))) {
      dflt = schemes[i].port;
      url += strlen(schemes[i].scheme);
      break;
    }

  if (dflt) {
    /* scheme://[user[:password]@]host[:port][/path] */
    if (!(end = strchr(url, '/')))
      end = url + strlen(url);
    host = url;
    for (p = url; p < end; p++)
      if (*p == '@')
        host = p + 1;
    if (*host == '[') {
      if (!(host_end = memchr(host, ']', end - host)))
        return -1;
      host_end++;
    } else {
      host_end = memchr(host, ':', end - host);
      if (!host_end)
        host_end = end;
    }
    if (host_end < end) {
      if (*host_end != ':')
        return -1;
      port = host_end + 1;
      port_end = end;
    }
  } else if (strstr(url, "://")) {
    return -1;                          /* file://, or a scheme not known */
  } else {
    /* scp-style: [user@]host:path, no slash before the host's colon */
    p = strpbrk(url, "@:/[");
    host = (p && *p == '@') ? p + 1 : url;
    if (*host == '[') {
      if (!(host_end = strchr(host, ']')))
        return -1;
      host_end++;
      if (*host_end != ':')
        return -1;
    } else {
      host_end = strchr(host, ':');
      p = strchr(host, '/');
      if (!host_end || (p && p < host_end))
        return -1;                      /* a local path */
    }
    dflt = "22";
  }

  if (host_end == host || (host_end - host == 2 && *host == '['))
    return -1;
  if (port_end)
    for (p = port; p < port_end; p++)
      if (*p < '0' || *p > '9')
        return -1;
  if (!port_end || port == port_end) {
    port = dflt;
    port_end = dflt + strlen(dflt);
  }
  n = snprintf(buf, len, "%.*s:%.*s", (int) (host_end - host), host,
               (int) (port_end - port), port);
  if (n < 0 || (size_t) n >= len) {
    if (len)
      buf[0] = '\0';
    return -1;
  }
  return 0;
}

/** Whether a sync of \a url goes over SSH, and so offers the SSH key: an
 * ssh://, git+ssh:// or ssh+git:// URL, or scp-style "[user@]host:path"
 * (git's rule: a colon with no slash before it).  Not https://, http://,
 * git://, file:// or another scheme, nor a local path.  The server makes
 * a missing GITSYNC_SSH_KEY only for these: today's credential callback,
 * which made it, is asked for a key only over SSH.
 * @return Non-zero for SSH. */
int
gitsync_git_url_is_ssh(const char *url)
{
  const char *colon, *slash;

  if (!url || !*url)
    return 0;
  if (0 == strncmp(url, "ssh://", 6) || 0 == strncmp(url, "git+ssh://", 10)
      || 0 == strncmp(url, "ssh+git://", 10))
    return 1;
  if (strstr(url, "://"))
    return 0;
  colon = strchr(url, ':');
  slash = strchr(url, '/');
  return colon && colon != url && (!slash || slash > colon);
}

/** Run the git half of a sync.  The checkout: GitSync never deletes or
 * replaces an existing directory: a missing or empty one gets a first
 * clone; a git repository is fetched into and reset (a changed
 * GITSYNC_REPOSITORY re-points it in place) when its origin is the
 * configured repository or it is marked as GitSync's, and is left alone
 * otherwise; anything else is refused.  (libgit2's owner validation, on
 * by default, refuses to open a repository another user owns.)  Then,
 * when the request names a certificate tag, its blob, and the stash
 * count.
 * @param req What to sync.
 * @param hooks Told the phases and the notes (may be NULL).
 * @param[out] res What it found; gitsync_git_res_free() frees its blob.
 * @return res->status: GSR_OK, or the error (res->error says why).
 */
int
gitsync_git_sync(const struct gitsync_req *req,
                 const struct gitsync_hooks *hooks, struct gitsync_res *res)
{
  struct gitsync_git g;
  git_repository *repo = NULL;
  const char *repo_url = req->repo_url;
  const char *repo_path = req->repo_path;
  const char *branch = req->branch;
  int status = GSR_OK;

  memset(res, 0, sizeof(*res));
  res->hostkey = GSH_NONE;
  res->cert = NULL;
  memset(&g, 0, sizeof(g));
  g.req = req;
  g.hooks = hooks;
  g.res = res;
  gitsync_git_strlcpy(g.trusted, req->host_fp, sizeof(g.trusted));
  if (gitsync_git_remote_where(repo_url, g.where, sizeof(g.where)) != 0)
    g.where[0] = '\0';

  gitsync_git_options(&g);
  /* The last sync did not end with an OK result, or this process has not
   * synced yet: what such a sync can have left is removed first.  What
   * cannot be removed fails this sync before the fetch (the server then
   * asks for the repair again), never a lock left for the next one. */
  if (req->repair && gitsync_git_repair(repo_path, hooks) < 0) {
    gitsync_fmt(res->error, sizeof(res->error), "cannot repair %s after a "
                "sync that did not finish (the log says what stayed); the "
                "next sync tries again", repo_path);
    res->status = GSR_CHECKOUT_ERROR;
    return GSR_CHECKOUT_ERROR;
  }

  {
    struct stat st;
    int exists = (0 == lstat(repo_path, &st));

    if (exists && !S_ISDIR(st.st_mode)) {
      gitsync_fmt(res->error, sizeof(res->error),
               "%s exists and is not a directory; not touched", repo_path);
      status = GSR_CLONE_ERROR;
    } else if (!exists || gitsync_dir_empty(repo_path)) {
      status = gitsync_first_clone(&g, repo_url, repo_path, branch, &repo);
      if (status == GSR_OK)
        gitsync_note_head(repo, res);
    } else if (git_repository_open_ext(&repo, repo_path,
                                       GIT_REPOSITORY_OPEN_NO_SEARCH,
                                       NULL) < 0) {
      const git_error *e = git_error_last();

      repo = NULL;
      gitsync_fmt(res->error, sizeof(res->error),
               "%s exists and is not a GitSync checkout (%s); not "
               "touched", repo_path,
               e && e->message ? e->message : "not a git repository");
      status = GSR_CLONE_ERROR;
    } else {
      char old_url[512];

      gitsync_origin_url(repo, old_url, sizeof(old_url));
      switch (gitsync_checkout_action(0 == strcmp(old_url, repo_url),
                                      gitsync_checkout_marked(repo_path))) {
      case GITSYNC_CHECKOUT_FETCH:
        gitsync_checkout_private(hooks, repo_path);
        status = gitsync_fetch_and_reset(&g, repo, repo_url, branch,
                                         repo_path);
        break;
      case GITSYNC_CHECKOUT_FETCH_ADOPT:
        status = gitsync_fetch_and_reset(&g, repo, repo_url, branch,
                                         repo_path);
        if (status == GSR_OK
            && gitsync_checkout_mark(repo_path, "adopted", repo_url) == 0)
          gitsync_checkout_private(hooks, repo_path);
        break;
      case GITSYNC_CHECKOUT_REPOINT:
        /* GITSYNC_REPOSITORY changed: point origin at it (for the record;
         * the fetch goes to the configured URL anyway), fetch, reset -- in
         * place; untracked files stay.  On any failure the old URL goes
         * back and the working tree is as it was. */
        if (git_remote_set_url(repo, "origin", repo_url) < 0) {
          const git_error *e = git_error_last();

          gitsync_fmt(res->error, sizeof(res->error), "Cannot set origin: %s",
                   e ? e->message : "unknown error");
          status = GSR_FETCH_ERROR;
          break;
        }
        status = gitsync_fetch_and_reset(&g, repo, repo_url, branch,
                                         repo_path);
        if (status != GSR_OK) {
          git_remote_set_url(repo, "origin", old_url);
          gitsync_fmt(res->error + strlen(res->error),
                   sizeof(res->error) - strlen(res->error),
                   " (GITSYNC_REPOSITORY changed: origin put back; the "
                   "checkout and the configuration in force are "
                   "unchanged)");
        } else {
          gitsync_checkout_mark(repo_path, "cloned", repo_url);
          gitsync_checkout_private(hooks, repo_path);
          gitsync_note(hooks, GSN_NOTICE, GSN_LOG_OPERS, "GitSync: "
                       "GITSYNC_REPOSITORY changed: the checkout %s now "
                       "follows it", repo_path);
        }
        break;
      case GITSYNC_CHECKOUT_REFUSE_FOREIGN:
        gitsync_fmt(res->error, sizeof(res->error),
                 "%s is not a GitSync checkout (a repository of another "
                 "origin); not touched -- move it away or point "
                 "GITSYNC_LOCAL_PATH elsewhere", repo_path);
        status = GSR_CLONE_ERROR;
        break;
      }
    }
    if (status != GSR_OK) {
      if (repo)
        git_repository_free(repo);
      res->status = status;
      return status;
    }
  }

  /* The certificate tag's blob, for the server to install */
  if (req->cert_tag[0])
    gitsync_cert_blob(&g, repo, req->cert_tag);

  git_stash_foreach(repo, gitsync_stash_count_cb, &res->stash_entries);
  git_repository_free(repo);
  res->status = GSR_OK;
  return GSR_OK;
}

/** Free the certificate blob a result holds. */
void
gitsync_git_res_free(struct gitsync_res *res)
{
  free(res->cert);
  res->cert = NULL;
  res->cert_len = 0;
}

#endif /* USE_LIBGIT2 */
