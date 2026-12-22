/*
 * IRC - Internet Relay Chat, ircd/gitsync.c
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
 */
#include "config.h"

#ifdef USE_LIBGIT2

#include "gitsync.h"
#include "gitsync_content.h"
#include "gitsync_git.h"
#include "client.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_events.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_stats.h"
#include "send.h"
#ifdef USE_SSL
#include "ssl.h"
#endif

#include <git2.h>
#include <openssl/err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

/** Maximum size of linesync.data file (1 MB) */
#define GITSYNC_MAX_SIZE (1024 * 1024)

/* The git half's statuses (gitsync_git.h, which cannot include this
 * file's headers) are enum GitsyncStatus's values: checked here, at
 * compile time (the pre-C11 negative-array form). */
#define GITSYNC_GSR_CHECK(gsr, status) \
  typedef char gitsync_gsr_check_##gsr[((gsr) == (status)) ? 1 : -1]
GITSYNC_GSR_CHECK(GSR_OK, GITSYNC_OK);
GITSYNC_GSR_CHECK(GSR_CLONE_ERROR, GITSYNC_CLONE_ERROR);
GITSYNC_GSR_CHECK(GSR_FETCH_ERROR, GITSYNC_FETCH_ERROR);
GITSYNC_GSR_CHECK(GSR_CHECKOUT_ERROR, GITSYNC_CHECKOUT_ERROR);
GITSYNC_GSR_CHECK(GSR_SSH_ERROR, GITSYNC_SSH_ERROR);

/** Global gitsync statistics */
static struct GitsyncStats gitsync_stats;

/** libgit2 initialized flag */
static int git_initialized = 0;

/** Runtime storage for TOFU host fingerprint */
static char gitsync_runtime_fingerprint[128];
static char gitsync_runtime_host[256];

/** Status code to string mapping */
static const char *status_strings[] = {
  "OK",
  "Disabled",
  "No repository configured",
  "Clone error",
  "Fetch error",
  "Checkout error",
  "SSH authentication error",
  "Validation error",
  "Apply error",
  "Content refused, waiting for a change"
};

/** Validate a file path contains only safe characters.
 * Allowed: alphanumeric, underscore, hyphen, dot, forward slash
 * @param path Path to validate
 * @return 1 if valid, 0 if contains unsafe characters
 */
static int
validate_safe_path(const char *path)
{
  const char *p;
  if (!path || !*path)
    return 0;
  for (p = path; *p; p++) {
    if (!isalnum((unsigned char)*p) &&
        *p != '_' && *p != '-' && *p != '.' && *p != '/') {
      return 0;
    }
  }
  /* Reject paths with .. to prevent directory traversal */
  if (strstr(path, ".."))
    return 0;
  return 1;
}

/** Find ssh-keygen on PATH, in the parent before a fork(): the child
 * then runs it with execv(), which is async-signal-safe (execlp()'s PATH
 * search is not).
 * @return Its path (a static buffer), or NULL if it is not on PATH.
 */
const char *
gitsync_ssh_keygen_path(void)
{
  static char path[1024];
  const char *env = getenv("PATH");
  const char *p, *q;

  if (!env || !*env)
    env = "/usr/bin:/bin";
  for (p = env; ; p = q + 1) {
    q = strchr(p, ':');
    if (!q)
      q = p + strlen(p);
    if (q > p) {
      ircd_snprintf(0, path, sizeof(path), "%.*s/ssh-keygen", (int)(q - p), p);
      if (0 == access(path, X_OK))
        return path;
    }
    if (!*q)
      return NULL;
  }
}

/** The descriptor limit, computed before a fork() for
 * gitsync_child_close_fds()'s fallback loop. */
int
gitsync_fd_limit(void)
{
  long n = sysconf(_SC_OPEN_MAX);

  return (n <= 0 || n > 1048576) ? 1048576 : (int) n;
}

/** In a child between fork() and exec(): close every descriptor above
 * stderr -- listeners, client sockets, database files, the log -- so
 * ssh-keygen gets none of the server's.  Async-signal-safe: closefrom()
 * where the C library has it, else close() on each up to \a limit.
 * @param limit gitsync_fd_limit(), from before the fork. */
void
gitsync_child_close_fds(int limit)
{
#ifdef HAVE_CLOSEFROM
  (void) limit;
  closefrom(STDERR_FILENO + 1);
#else
  int fd;

  for (fd = STDERR_FILENO + 1; fd < limit; fd++)
    close(fd);
#endif
}

/** Generate an Ed25519 SSH key for GitSync authentication using ssh-keygen
 * Uses fork/exec to avoid shell command injection vulnerabilities.
 * Uses atomic file creation to prevent TOCTOU race conditions.
 * @param key_path Path to save the private key (OpenSSH format)
 * @return 1 on success (including if key already exists), 0 on failure
 */
int
gitsync_generate_ssh_key(const char *key_path)
{
  char pubkey_path[512];
  char pubkey_line[512];
  FILE *fp;
  pid_t pid;
  int status;
  int fd;
  struct stat st;
  const char *keygen;
  int fd_limit;

  /* Validate path contains only safe characters */
  if (!validate_safe_path(key_path)) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Invalid characters in key path: %s", key_path);
    return 0;
  }

  /* Atomic check: try to create the file with O_CREAT | O_EXCL | O_NOFOLLOW
   * This prevents TOCTOU race conditions and symlink attacks */
  fd = open(key_path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
  if (fd < 0) {
    if (errno == EEXIST) {
      /* File already exists - check if it's a regular file (not a symlink) */
      if (lstat(key_path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
          log_write(LS_SYSTEM, L_ERROR, 0,
                    "GitSync: SSH key path is a symlink (possible attack): %s", key_path);
          return 0;
        }
        if (S_ISREG(st.st_mode)) {
          /* Regular file exists - key already generated */
          return 1;
        }
      }
      log_write(LS_SYSTEM, L_ERROR, 0,
                "GitSync: SSH key path exists but is not a regular file: %s", key_path);
      return 0;
    }
#ifdef ELOOP
    if (errno == ELOOP) {
      log_write(LS_SYSTEM, L_ERROR, 0,
                "GitSync: SSH key path is a symlink (possible attack): %s", key_path);
      return 0;
    }
#endif
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Cannot create SSH key file: %s: %s", key_path, strerror(errno));
    return 0;
  }

  /* We successfully created a placeholder file atomically - remove it before ssh-keygen */
  close(fd);
  unlink(key_path);

  /* Use fork/exec to run ssh-keygen safely without shell.  Everything
   * the child needs is ready before the fork. */
  if (!(keygen = gitsync_ssh_keygen_path())) {
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: ssh-keygen not found on PATH");
    return 0;
  }
  fd_limit = gitsync_fd_limit();
  pid = fork();
  if (pid < 0) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: fork() failed: %s", strerror(errno));
    return 0;
  }

  if (pid == 0) {
    /* Child process - exec ssh-keygen */
    /* Close stdin, redirect stdout/stderr to /dev/null for -q behavior */
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
      dup2(devnull, STDOUT_FILENO);
      dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO)
        close(devnull);
    }

    gitsync_child_close_fds(fd_limit);
    execl(keygen, "ssh-keygen",
          "-t", "ed25519",
          "-f", key_path,
          "-N", "",
          "-C", "gitsync@nefarious",
          "-q",
          (char *)NULL);

    /* If exec fails, exit with error */
    _exit(127);
  }

  /* Parent process - wait for child */
  if (waitpid(pid, &status, 0) < 0) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: waitpid() failed: %s", strerror(errno));
    return 0;
  }

  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: ssh-keygen failed with exit code %d",
              WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
  }

  /* Log the public key for reference */
  ircd_snprintf(0, pubkey_path, sizeof(pubkey_path), "%s.pub", key_path);
  fp = fopen(pubkey_path, "r");
  if (fp) {
    if (fgets(pubkey_line, sizeof(pubkey_line), fp)) {
      /* Remove trailing newline */
      char *nl = strchr(pubkey_line, '\n');
      if (nl) *nl = '\0';

      log_write(LS_SYSTEM, L_INFO, 0,
        "GitSync: Generated SSH key at %s, public key: %s", key_path, pubkey_line);
    }
    fclose(fp);
  }

  return 1;
}

/** Get full path to local repository
 * @param buf Buffer to store path
 * @param bufsize Buffer size
 * @return Pointer to buf
 */
static char *
gitsync_get_repo_path(char *buf, size_t bufsize)
{
  const char *local_path = feature_str(FEAT_GITSYNC_LOCAL_PATH);

  if (!local_path || !*local_path)
    local_path = "gitsync";

  ircd_strncpy(buf, local_path, bufsize - 1);
  buf[bufsize - 1] = '\0';
  return buf;
}

/** Check if directory exists
 * @param path Path to check
 * @return 1 if exists and is directory, 0 otherwise
 */
static int
dir_exists(const char *path)
{
  struct stat st;
  return (stat(path, &st) == 0 && S_ISDIR(st.st_mode));
}

/** Open the regular file \a rel of the checkout \a checkout (resolved)
 * for reading: it must resolve (realpath()) to a path inside the checkout
 * -- an untracked symbolic link put in place of a file or directory on the
 * way is not followed out of it -- and is opened with O_NOFOLLOW and
 * fstat()ed to be a regular file.
 * @param[out] st Its fstat().
 * @return The descriptor, or -1. */
static int
gitsync_open_in_checkout(const char *checkout, const char *rel,
                         struct stat *st)
{
  char path[1200], real[PATH_MAX];
  int fd;

  ircd_snprintf(0, path, sizeof(path), "%s/%s", checkout, rel);
  if (!realpath(path, real) || !gitsync_path_under(real, checkout)
      || !strcmp(real, checkout))
    return -1;
  if ((fd = open(real, O_RDONLY | O_NOFOLLOW)) < 0)
    return -1;
  if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode)) {
    close(fd);
    return -1;
  }
  return fd;
}

/** Read linesync.data file from repository
 * @param repo_path Path to repository
 * @param[out] content Content buffer (caller must free)
 * @param[out] len Content length
 * @return GITSYNC_OK on success, error code otherwise
 */
static enum GitsyncStatus
gitsync_read_data(const char *repo_path, char **content, size_t *len)
{
  struct stat st;
  char *buf;
  ssize_t n;
  int fd;

  fd = gitsync_open_in_checkout(repo_path, "linesync.data", &st);
  if (fd < 0) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "linesync.data not found in repository (or not a regular "
                  "file there)");
    return GITSYNC_VALIDATION_ERROR;
  }

  if (st.st_size > GITSYNC_MAX_SIZE) {
    close(fd);
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "linesync.data too large (%ld bytes)", (long)st.st_size);
    return GITSYNC_VALIDATION_ERROR;
  }

  buf = (char *)MyMalloc(st.st_size + 1);
  n = read(fd, buf, st.st_size);
  close(fd);
  if (n < 0) {
    MyFree(buf);
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "Cannot read linesync.data: %s", strerror(errno));
    return GITSYNC_VALIDATION_ERROR;
  }

  *len = (size_t) n;
  buf[*len] = '\0';
  *content = buf;

  return GITSYNC_OK;
}

/** Check for dangerous include directives
 * Allows relative includes (e.g., include "klines.conf";)
 * Blocks absolute paths and path traversal
 * @param content Content to search
 * @return 1 if dangerous include found, 0 if safe
 */
static int
gitsync_has_dangerous_include(const char *content)
{
  const char *p = content;

  while (*p) {
    /* Check for "include" keyword (case-insensitive) */
    if ((*p == 'i' || *p == 'I') &&
        (p[1] == 'n' || p[1] == 'N') &&
        (p[2] == 'c' || p[2] == 'C') &&
        (p[3] == 'l' || p[3] == 'L') &&
        (p[4] == 'u' || p[4] == 'U') &&
        (p[5] == 'd' || p[5] == 'D') &&
        (p[6] == 'e' || p[6] == 'E')) {
      /* Check it's at start of line or after whitespace */
      if (p == content || isspace((unsigned char)p[-1])) {
        const char *q = p + 7;
        /* Skip whitespace after "include" */
        while (*q && isspace((unsigned char)*q))
          q++;
        /* Check for quoted path */
        if (*q == '"') {
          q++;
          /* Check for absolute path */
          if (*q == '/') {
            return 1;  /* Absolute path - dangerous */
          }
          /* Check for path traversal */
          if (q[0] == '.' && q[1] == '.') {
            return 1;  /* Path traversal - dangerous */
          }
        }
      }
    }
    p++;
  }
  return 0;
}

/** Validate downloaded content
 * @param content Downloaded content
 * @param len Length of content
 * @return 1 if valid, 0 if invalid
 */
static int
gitsync_validate_content(const char *content, size_t len)
{
  const char *p;
  int brace_depth = 0;

  if (!content || len == 0)
    return 0;

  /* Reject dangerous include directives (absolute paths, path traversal) */
  if (gitsync_has_dangerous_include(content)) {
    ircd_strncpy(gitsync_stats.last_error,
                 "Content contains dangerous include (absolute path or ../)",
                 sizeof(gitsync_stats.last_error) - 1);
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: Rejected content with dangerous include directive");
    return 0;
  }

  /* Basic validation: check for balanced braces and no dangerous patterns */
  for (p = content; *p; p++) {
    if (*p == '{') {
      brace_depth++;
    } else if (*p == '}') {
      brace_depth--;
      if (brace_depth < 0)
        return 0; /* Unbalanced braces */
    }
  }

  if (brace_depth != 0)
    return 0; /* Unbalanced braces */

  /* Reject content with shell metacharacters that could be dangerous */
  if (strstr(content, "$(") || strstr(content, "`"))
    return 0;

  /* Reject path traversal anywhere in content */
  if (strstr(content, "../") || strstr(content, "..\\"))
    return 0;

  return 1;
}

/** Check if content matches last applied content
 * We store a hash of the last applied content (gitsync_content_hash():
 * every byte) to detect changes.
 */
static char gitsync_last_content_hash[GITSYNC_HASHLEN];

/** The hash of the content refused last (it did not parse and the backup
 * was restored): a periodic sync does not apply it again until it
 * changes; a forced one does. */
static char gitsync_refused_content_hash[GITSYNC_HASHLEN];

/** The file the content of gitsync_last_content_hash was written to. */
static char gitsync_last_content_file[512];

/** Set by gitsync_apply() when the sync in progress wrote new content
 * and rehashed with it. */
static int gitsync_applied;

/** Non-zero while gitsync_trigger() runs a sync. */
static int gitsync_running;

/** Open \a path for writing a file only the server's user may read:
 * created 0600, and an existing one truncated and made 0600 (fchmod, so
 * the umask does not matter and a looser file is tightened); a symbolic
 * link is not followed.
 * @return The open stream, or NULL (errno set).
 */
static FILE *
gitsync_open_private(const char *path)
{
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
  FILE *fp;

  if (fd < 0)
    return NULL;
  if (fchmod(fd, 0600) < 0 || !(fp = fdopen(fd, "w"))) {
    int err = errno;

    close(fd);
    errno = err;
    return NULL;
  }
  return fp;
}

/** Apply downloaded configuration
 * Writes to gitsync.conf and triggers a rehash only if content changed.
 * Uses safe write: writes to .new, backs up old to .bak, then renames.
 * If rehash fails, restores from backup.
 * @param content Configuration content
 * @param len Content length
 * @param force Non-zero to apply content refused before as well.
 * @param cptr The connection whose line asked for the sync (&me for the
 *   timer), handed to rehash() as m_rehash does: the new configuration
 *   can K-line it.
 * @param[out] killed Set to CPTR_KILLED when a rehash exited \a cptr;
 *   nothing may touch it then.
 * @return GITSYNC_OK on success (or unchanged content), GITSYNC_REFUSED
 *   for content refused before and not forced, an error code otherwise
 */
static enum GitsyncStatus
gitsync_apply(const char *content, size_t len, int force,
              struct Client *cptr, int *killed)
{
  const char *conf_file;
  FILE *fp;
  size_t written;
  char content_hash[GITSYNC_HASHLEN];
  char new_file[512];
  char bak_file[512];
  struct stat st;
  int had_backup = 0;

  conf_file = gitsync_conf_file();

  /* What was applied last counts only for the file it was written to,
   * and only while that file is there. */
  if (strcmp(conf_file, gitsync_last_content_file) || stat(conf_file, &st))
    gitsync_last_content_hash[0] = '\0';

  /* Check if content has changed */
  gitsync_content_hash(content, len, content_hash, sizeof(content_hash));
  switch (gitsync_content_verdict(content_hash, gitsync_last_content_hash,
                                  gitsync_refused_content_hash, force)) {
  case GITSYNC_CONTENT_UNCHANGED:
    Debug((DEBUG_INFO, "GitSync: Content unchanged, skipping write"));
    return GITSYNC_OK;
  case GITSYNC_CONTENT_REFUSED:
    /* Reported when it was refused; GITSYNC status still says so. */
    Debug((DEBUG_INFO, "GitSync: Content refused before, skipping write"));
    return GITSYNC_REFUSED;
  case GITSYNC_CONTENT_APPLY:
    break;
  }

  /* Build temp and backup filenames */
  ircd_snprintf(0, new_file, sizeof(new_file), "%s.new", conf_file);
  ircd_snprintf(0, bak_file, sizeof(bak_file), "%s.bak", conf_file);

  Debug((DEBUG_INFO, "GitSync: Writing %zu bytes to %s", len, conf_file));

  /* Write content to temp file first: the content holds link passwords,
   * so it (and the file it becomes) is the server's user's only. */
  fp = gitsync_open_private(new_file);
  if (!fp) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "Cannot open %s for writing: %s", new_file, strerror(errno));
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: %s", gitsync_stats.last_error);
    return GITSYNC_APPLY_ERROR;
  }

  /* Write header comment */
  fprintf(fp, "# GitSync configuration - DO NOT EDIT\n");
  fprintf(fp, "# Auto-generated from git commit %.8s\n", gitsync_stats.last_commit);
  fprintf(fp, "# Last sync: %s\n\n", myctime(CurrentTime));

  /* Write the actual content */
  written = fwrite(content, 1, len, fp);
  fclose(fp);

  if (written != len) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "Short write to %s: wrote %zu of %zu bytes",
                  new_file, written, len);
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: %s", gitsync_stats.last_error);
    unlink(new_file);
    return GITSYNC_APPLY_ERROR;
  }

  /* Backup existing config file if it exists */
  if (stat(conf_file, &st) == 0) {
    unlink(bak_file);  /* Remove old backup */
    if (rename(conf_file, bak_file) == 0) {
      had_backup = 1;
      chmod(bak_file, 0600);   /* whatever mode the old file had */
      Debug((DEBUG_INFO, "GitSync: Backed up %s to %s", conf_file, bak_file));
    }
  }

  /* Rename new file to config file (atomic on most filesystems) */
  if (rename(new_file, conf_file) != 0) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "Cannot rename %s to %s: %s", new_file, conf_file, strerror(errno));
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: %s", gitsync_stats.last_error);
    /* Try to restore backup */
    if (had_backup)
      rename(bak_file, conf_file);
    return GITSYNC_APPLY_ERROR;
  }

  sendto_opmask_butone(0, SNO_OLDSNO,
                       "GitSync: Wrote %zu bytes to %s (commit %.8s), rehashing",
                       len, conf_file, gitsync_stats.last_commit);

  /* Trigger a rehash to load the new configuration.  Its K-line pass can
   * exit the oper who asked (cptr): it says so only when told which
   * connection that is. */
  if (rehash(cptr, 0) == CPTR_KILLED)
    *killed = CPTR_KILLED;

  /* The rehash was abandoned before it discarded anything: the running
   * configuration is the one from before it.  Put the file back; the next
   * sync tries the content again, whatever the reason (errors the check
   * found, or a check that crashed, timed out or could not run, or a file
   * that changed while it was checked).  The check judges the whole
   * configuration, so its errors need not be this commit's: refusing the
   * content here would outlast a fix made outside it. */
  if (conf_get_error_flag() && conf_rehash_abandoned()) {
    sendto_opmask_butone(0, SNO_OLDSNO, "GitSync: Rehash abandoned, %s",
                         had_backup ? "restoring backup"
                         : "removing the new file (no previous file)");
    if (!(had_backup ? 0 == rename(bak_file, conf_file)
                     : 0 == unlink(conf_file)))
      ircd_snprintf(0, gitsync_stats.last_error,
                    sizeof(gitsync_stats.last_error),
                    "Rehash with commit %.8s abandoned - cannot %s %s: %s; "
                    "retried at the next sync", gitsync_stats.last_commit,
                    had_backup ? "restore the backup of" : "remove",
                    conf_file, strerror(errno));
    else
      ircd_snprintf(0, gitsync_stats.last_error,
                    sizeof(gitsync_stats.last_error),
                    "Rehash with commit %.8s abandoned (see the CONFIG log) - "
                    "%s; retried at the next sync", gitsync_stats.last_commit,
                    had_backup ? "restored from backup"
                    : "taken back (there was no previous file)");
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: %s", gitsync_stats.last_error);
    return GITSYNC_VALIDATION_ERROR;
  }

  /* Check if config parsing failed */
  if (conf_get_error_flag()) {
    sendto_opmask_butone(0, SNO_OLDSNO,
                         "GitSync: Config parse error detected, %s",
                         had_backup ? "restoring backup"
                         : "removing the new file (no previous file)");
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: Config parse error, %s %s%s",
              had_backup ? "restoring" : "removing", conf_file,
              had_backup ? " from backup" : " (no previous file)");

    /* Back to the configuration as it was: the backup, or no file at all
     * when there was none (an include of it then reads as empty). */
    if (had_backup ? 0 == rename(bak_file, conf_file)
                   : 0 == unlink(conf_file)) {
      /* Rehash again with restored config (never handing it a cptr the
       * first one exited) */
      if (rehash(*killed ? &me : cptr, 0) == CPTR_KILLED)
        *killed = CPTR_KILLED;
      if (!conf_get_error_flag()) {
        /* Clean without the content: the content is what failed.  Not
         * written and rehashed again by every periodic sync. */
        ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                      "Config parse error in commit %.8s - %s; not applied "
                      "again until the content changes",
                      gitsync_stats.last_commit, had_backup
                      ? "restored from backup"
                      : "taken back (there was no previous file; the include "
                        "now reads as empty)");
        ircd_strncpy(gitsync_refused_content_hash, content_hash,
                     sizeof(gitsync_refused_content_hash));
      } else {
        /* The configuration fails without the content too (a local
         * error, ircd.conf or another include): the content is not shown
         * to be at fault, and the next sync tries it again. */
        ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                      "Config parse error with commit %.8s, and with %s too: "
                      "the configuration has errors of its own; retried at "
                      "the next sync", gitsync_stats.last_commit, had_backup
                      ? "the backup restored"
                      : "it taken back (there was no previous file)");
      }
    } else {
      ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                    "Config parse error with commit %.8s - cannot %s %s: %s; "
                    "retried at the next sync", gitsync_stats.last_commit,
                    had_backup ? "restore the backup of" : "remove", conf_file,
                    strerror(errno));
    }
    return GITSYNC_VALIDATION_ERROR;
  }

  /* Success - remember hash and clean up backup */
  ircd_strncpy(gitsync_last_content_hash, content_hash,
               sizeof(gitsync_last_content_hash) - 1);
  ircd_strncpy(gitsync_last_content_file, conf_file,
               sizeof(gitsync_last_content_file));
  gitsync_refused_content_hash[0] = '\0';
  gitsync_applied = 1;

  /* Keep backup for safety, but could optionally delete it here */
  /* unlink(bak_file); */

  return GITSYNC_OK;
}

#ifdef USE_SSL
/** Whether PEM content holds a private key ("-----BEGIN ... PRIVATE KEY"). */
static int
gitsync_pem_has_key(const char *content, size_t size)
{
  static const char marker[] = "PRIVATE KEY-----";
  size_t n = sizeof(marker) - 1;
  size_t i;

  for (i = 0; i + n <= size; i++)
    if (content[i] == 'P' && !memcmp(content + i, marker, n))
      return 1;
  return 0;
}

/** Validate that content looks like a PEM certificate.
 * Checks for BEGIN/END markers and reasonable size.
 * Does NOT do full X.509 parsing — that's OpenSSL's job during ssl_reinit().
 * @param content Certificate content to validate
 * @param size Size of content in bytes
 * @return 1 if content appears to be valid PEM, 0 otherwise
 */
static int
gitsync_validate_pem(const char *content, size_t size)
{
  const char *p;

  if (!content || size < 100 || size > GITSYNC_MAX_SIZE)
    return 0;

  /* Skip leading whitespace */
  p = content;
  while (p < content + size && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
    p++;

  /* Must start with -----BEGIN */
  if (p + 10 > content + size || memcmp(p, "-----BEGIN", 10) != 0)
    return 0;

  /* Must contain at least one -----END marker */
  {
    size_t i;
    int found_end = 0;
    for (i = 0; i + 8 <= size; i++) {
      if (memcmp(content + i, "-----END", 8) == 0) {
        found_end = 1;
        break;
      }
    }
    if (!found_end)
      return 0;
  }

  return 1;
}

/** The hash of the certificate content refused last (it would not load
 * as the server's certificate): the same content is not written, checked
 * or reported again until it changes.  Empty when none is. */
static char gitsync_refused_cert_hash[GITSYNC_HASHLEN];

/** Install a certificate to disk atomically.
 * Writes to a temp file, preserves permissions, and loads it as the
 * server would at its next start (ssl_check_cert_pair(), with the key the
 * server reads) before it renames it into place: content that would not
 * load is refused and the certificate in place is left alone, so a bad
 * push cannot stop the server from starting again.  Should the reload
 * still fail after the rename, the previous certificate is put back.
 * Shared by both blob-tag and file-based cert update paths.
 * @param content Certificate PEM content
 * @param size Size of content in bytes
 * @param source_desc Human-readable description of cert source (for snomask)
 * @param force Non-zero to check content refused before again (GITSYNC
 *   FORCE), as gitsync_apply() does for configuration content.
 * @return 1 if certificate was updated, 0 if unchanged, -1 on error
 */
static int
gitsync_install_cert(const char *content, size_t size, const char *source_desc,
                     int force)
{
  const char *cert_file;
  char new_file[512];
  char bak_file[512];
  char *old_content = NULL;
  size_t old_size = 0;
  struct stat st;
  FILE *fp;
  int had_backup = 0;
  mode_t old_mode = 0600;
  char content_hash[GITSYNC_HASHLEN];
  char cwd[PATH_MAX];
  char why[320];
  const char *check_cert, *check_key;

  /* Validate PEM content */
  if (!gitsync_validate_pem(content, size)) {
    sendto_opmask_butone(0, SNO_OLDSNO,
                         "GitSync: Rejected invalid PEM certificate from %s", source_desc);
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Certificate from %s failed PEM validation", source_desc);
    return -1;
  }

  /* Resolve destination path */
  cert_file = feature_str(FEAT_GITSYNC_CERT_FILE);
  if (!cert_file || !*cert_file)
    cert_file = feature_str(FEAT_SSL_CERTFILE);

  /* Read existing cert for comparison */
  if (stat(cert_file, &st) == 0 && st.st_size > 0) {
    old_mode = st.st_mode & 0777;
    fp = fopen(cert_file, "r");
    if (fp) {
      old_content = (char *)MyMalloc(st.st_size + 1);
      if (old_content) {
        old_size = fread(old_content, 1, st.st_size, fp);
        old_content[old_size] = '\0';
      }
      fclose(fp);
    }
  }

  /* Check if content changed */
  if (old_content && old_size == size &&
      memcmp(old_content, content, size) == 0) {
    MyFree(old_content);
    gitsync_refused_cert_hash[0] = '\0';    /* the one in place is it */
    gitsync_stats.cert_refused[0] = '\0';
    return 0;  /* Unchanged */
  }

  if (old_content)
    MyFree(old_content);

  /* Refused before and not changed since: reported when it was refused. */
  gitsync_content_hash(content, size, content_hash, sizeof(content_hash));
  if (!force && gitsync_refused_cert_hash[0]
      && 0 == strcmp(content_hash, gitsync_refused_cert_hash)) {
    Debug((DEBUG_INFO, "GitSync: Certificate from %s refused before, "
           "skipping", source_desc));
    return 0;
  }

  /* Build temp and backup filenames */
  ircd_snprintf(0, new_file, sizeof(new_file), "%s.new", cert_file);
  ircd_snprintf(0, bak_file, sizeof(bak_file), "%s.backup", cert_file);

  /* Write to temp file (0600 until its mode is settled below) */
  fp = gitsync_open_private(new_file);
  if (!fp) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Cannot open %s for writing: %s", new_file, strerror(errno));
    return -1;
  }

  if (fwrite(content, 1, size, fp) != size) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Short write to %s", new_file);
    fclose(fp);
    unlink(new_file);
    return -1;
  }
  fclose(fp);

  /* Preserve permissions from existing cert (or 0600 default) -- but a
   * PEM with a private key in it is never group or world readable. */
  if (gitsync_pem_has_key(content, size))
    old_mode &= 0700;
  chmod(new_file, old_mode | 0600);

  /* Load it as the server would at its next start, with the key it reads
   * (the new file itself where it is SSL_KEYFILE), before anything the
   * server boots from is touched. */
  gitsync_cert_check_files(cert_file, new_file,
                           feature_str(FEAT_SSL_CERTFILE),
                           feature_str(FEAT_SSL_KEYFILE),
                           gitsync_pem_has_key(content, size),
                           getcwd(cwd, sizeof(cwd)) ? cwd : NULL,
                           &check_cert, &check_key);
  if (ssl_check_cert_pair(check_cert, check_key, why, sizeof(why)) != 0) {
    unlink(new_file);
    ircd_strncpy(gitsync_refused_cert_hash, content_hash,
                 sizeof(gitsync_refused_cert_hash));
    ircd_strncpy(gitsync_stats.cert_refused, why,
                 sizeof(gitsync_stats.cert_refused));
    sendto_opmask_butone(0, SNO_OLDSNO,
                         "GitSync: Refused TLS certificate from %s: %s; "
                         "%s left as it was", source_desc, why, cert_file);
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Refused TLS certificate from %s: %s; %s left as it "
              "was", source_desc, why, cert_file);
    return -1;
  }

  /* Backup existing cert (it may hold the previous key: owner only) */
  if (stat(cert_file, &st) == 0) {
    unlink(bak_file);
    if (rename(cert_file, bak_file) == 0) {
      had_backup = 1;
      chmod(bak_file, 0600);
    }
  }

  /* Atomic rename */
  if (rename(new_file, cert_file) != 0) {
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Cannot rename %s to %s: %s", new_file, cert_file, strerror(errno));
    if (had_backup)
      rename(bak_file, cert_file);
    return -1;
  }

  /* Reload SSL certificates (0 = no extra snomask from ssl_reinit).  The
   * pair loaded above; should the reload fail all the same (the files
   * changed under us, an SNI certificate), put the previous certificate
   * back so the next start finds what this one runs on. */
  if (ssl_reinit(0) != 0) {
    const char *undo;

    ircd_strncpy(gitsync_refused_cert_hash, content_hash,
                 sizeof(gitsync_refused_cert_hash));
    ircd_strncpy(gitsync_stats.cert_refused, "it did not reload",
                 sizeof(gitsync_stats.cert_refused));
    if (had_backup)
      undo = (rename(bak_file, cert_file) == 0)
        ? "the previous one is back in place"
        : "the previous one could not be put back";
    else
      undo = (unlink(cert_file) == 0) ? "removed again"
        : "it could not be removed";
    ssl_reinit(0);
    sendto_opmask_butone(0, SNO_OLDSNO,
                         "GitSync: TLS certificate from %s did not reload; %s",
                         source_desc, undo);
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: TLS certificate from %s did not reload; %s",
              source_desc, undo);
    return -1;
  }
  gitsync_refused_cert_hash[0] = '\0';
  gitsync_stats.cert_refused[0] = '\0';

  sendto_opmask_butone(0, SNO_OLDSNO,
                       "GitSync: Updated TLS certificate from %s", source_desc);
  log_write(LS_SYSTEM, L_INFO, 0,
            "GitSync: Updated TLS certificate from %s", source_desc);
  return 1;
}

/** Update TLS certificate from git blob tag (legacy mode).
 * The sync read the blob the tag resolves to (gitsync_git.c: none when
 * the tag is missing, is not a blob, or is too large); it is installed
 * atomically.
 * @param res The sync's result, with the blob
 * @param tag_name Name of tag containing certificate blob
 * @param force Non-zero for GITSYNC FORCE (see gitsync_install_cert())
 * @return 1 if certificate was updated, 0 otherwise
 */
static int
gitsync_update_cert(const struct gitsync_res *res, const char *tag_name,
                    int force)
{
  int result;
  char source_desc[128];

  if (!res->cert)
    return 0;

  ircd_snprintf(0, source_desc, sizeof(source_desc), "tag %s", tag_name);
  result = gitsync_install_cert(res->cert, res->cert_len, source_desc, force);

  return (result > 0) ? 1 : 0;
}

/** Update TLS certificate from a file in the repository working tree.
 * Reads the cert from <repo_path>/<cert_path> after fetch+reset.
 * @param repo_path Path to the local git repository
 * @param cert_path Relative path to cert file within the repository
 * @param force Non-zero for GITSYNC FORCE (see gitsync_install_cert())
 * @return 1 if certificate was updated, 0 otherwise
 */
static int
gitsync_update_cert_from_file(const char *repo_path, const char *cert_path,
                              int force)
{
  struct stat st;
  char *content;
  ssize_t n;
  size_t nread;
  char source_desc[128];
  int result;
  int fd;

  fd = gitsync_open_in_checkout(repo_path, cert_path, &st);
  if (fd < 0 || st.st_size == 0) {
    if (fd >= 0)
      close(fd);
    Debug((DEBUG_INFO, "GitSync: Cert file %s not found in repo", cert_path));
    return 0;
  }

  if ((size_t)st.st_size > GITSYNC_MAX_SIZE) {
    close(fd);
    log_write(LS_SYSTEM, L_ERROR, 0,
              "GitSync: Cert file %s too large (%ld bytes)", cert_path, (long)st.st_size);
    return 0;
  }

  content = (char *)MyMalloc(st.st_size + 1);
  n = read(fd, content, st.st_size);
  close(fd);
  if (n < 0) {
    MyFree(content);
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: Cannot read cert file %s: %s",
              cert_path, strerror(errno));
    return 0;
  }
  nread = (size_t) n;
  content[nread] = '\0';

  ircd_snprintf(0, source_desc, sizeof(source_desc), "file %s", cert_path);
  result = gitsync_install_cert(content, nread, source_desc, force);

  MyFree(content);
  return (result > 0) ? 1 : 0;
}
#endif /* USE_SSL */

/** The file GitSync writes the configuration it pulls into (and the
 * operator's ircd.conf includes): GITSYNC_CONF_FILE, or "gitsync.conf"
 * when that is empty.
 * @return The name, as configured.
 */
const char *
gitsync_conf_file(void)
{
  const char *conf_file = feature_str(FEAT_GITSYNC_CONF_FILE);

  return (conf_file && *conf_file) ? conf_file : "gitsync.conf";
}

void
gitsync_init(void)
{
  memset(&gitsync_stats, 0, sizeof(gitsync_stats));

  if (!git_initialized) {
    git_libgit2_init();
    git_initialized = 1;
  }
}

/** Feature \a feat, in seconds, as libgit2's milliseconds: 0 (the system
 * default) for 0 or less, at most a day. */
static int
gitsync_timeout_ms(enum Feature feat)
{
  int secs = feature_int(feat);

  if (secs <= 0)
    return 0;
  if (secs > 86400)
    secs = 86400;
  return secs * 1000;
}

/** Say a note of the git half (gitsync_git.c) as the server said it when
 * the code was its own: logged at the note's level (GSN_DEBUG through
 * Debug(), as before), and told to the operators as tell_opers says. */
static void
gitsync_replay_note(void *ctx, enum gitsync_note_level level, int tell_opers,
                    const char *text)
{
  enum LogLevel lev;

  (void)ctx;
  if (tell_opers != GSN_OPERS_ONLY) {
    switch (level) {
    case GSN_DEBUG:
      Debug((DEBUG_INFO, "%s", text));
      break;
    case GSN_INFO:
    case GSN_NOTICE:
    case GSN_WARNING:
    case GSN_CRIT:
      lev = level == GSN_INFO ? L_INFO : level == GSN_NOTICE ? L_NOTICE
        : level == GSN_WARNING ? L_WARNING : L_CRIT;
      log_write(LS_SYSTEM, lev, 0, "%s", text);
      break;
    }
  }
  if (tell_opers != GSN_LOG_ONLY)
    sendto_opmask_butone(0, SNO_OLDSNO, "%s", text);
}

/** What the sync's host key check found: a key trusted on first use is
 * stored for this run and announced, a changed one warned about -- the
 * texts the certificate callback said when it was the server's.
 * @param res The sync's result.
 * @param trusted_fp The fingerprint it was judged against ("" for none).
 */
static void
gitsync_host_key_seen(const struct gitsync_res *res, const char *trusted_fp)
{
  const char *host = res->seen_host;
  const char *fingerprint = res->seen_fp;

  switch (res->hostkey) {
  case GSH_TRUSTED_NEW:
    /* TOFU: First connection, trust and store this fingerprint */
    ircd_strncpy(gitsync_runtime_fingerprint, fingerprint,
                 sizeof(gitsync_runtime_fingerprint) - 1);
    ircd_strncpy(gitsync_runtime_host, host,
                 sizeof(gitsync_runtime_host) - 1);

    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: TOFU - Trusting host %s with fingerprint %s", host, fingerprint);
    log_write(LS_SYSTEM, L_INFO, 0,
      "GitSync: TOFU - Trusting host %s with fingerprint %s", host, fingerprint);
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: To persist, add to config: Set GITSYNC_HOST_FINGERPRINT \"%s\"",
      fingerprint);
    break;
  case GSH_MISMATCH:
    /* FINGERPRINT MISMATCH - possible MITM attack! */
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: WARNING! Host key for %s has CHANGED!", host);
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: Expected: %s", trusted_fp);
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: Got:      %s", fingerprint);
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: Rejecting connection - possible MITM attack!");
    log_write(LS_SYSTEM, L_CRIT, 0,
      "GitSync: HOST KEY MISMATCH for %s! Expected %s, got %s",
      host, trusted_fp, fingerprint);
    break;
  case GSH_NONE:
  case GSH_MATCHED:
    break;
  }
}

/** The SSH key a sync of \a repo_url offers: GITSYNC_SSH_KEY, else
 * SSL_CERTFILE (a PEM with the private key), else ssl/ircd.pem.  A
 * missing GITSYNC_SSH_KEY is generated now when the sync goes over SSH
 * (gitsync_git_url_is_ssh()), as the credential callback did when the
 * remote asked for it; a failure is logged, and the sync then fails on the
 * missing key.  Another remote never asks for a key: none is made, and
 * the sync does not need ssh-keygen. */
static const char *
gitsync_ssh_key(const char *repo_url)
{
  const char *ssh_key = feature_str(FEAT_GITSYNC_SSH_KEY);
  struct stat st;

  if (ssh_key && *ssh_key) {
    /* GITSYNC_SSH_KEY is set - use dedicated gitsync key */
    if (gitsync_git_url_is_ssh(repo_url) && stat(ssh_key, &st) != 0) {
      /* Key file doesn't exist - generate it using ssh-keygen */
      Debug((DEBUG_INFO, "GitSync: SSH key %s not found, generating...", ssh_key));
      gitsync_generate_ssh_key(ssh_key);
    }
    return ssh_key;
  }
  /* Fall back to SSL certificate (contains private key) */
  ssh_key = feature_str(FEAT_SSL_CERTFILE);
  if (!ssh_key || !*ssh_key)
    ssh_key = "ssl/ircd.pem";  /* Default location */
  return ssh_key;
}

/** Copy \a value, what \a name says, into the request's \a field of
 * \a size bytes.  A value that does not fit is never cut (a cut URL or
 * path names something else): the sync is refused.
 * @return 0, or -1 with gitsync_stats.last_error set. */
static int
gitsync_req_set(char *field, size_t size, const char *value,
                const char *name)
{
  if (strlen(value) >= size) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "%s is longer than %d characters: refused", name,
                  (int) size - 1);
    return -1;
  }
  ircd_strncpy(field, value, size);
  return 0;
}

/** The request for the git half, from the configuration as it is now.
 * @param[out] req The request.
 * @param repo_url GITSYNC_REPOSITORY.
 * @param branch GITSYNC_BRANCH (or its default).
 * @param repo_path The checkout, resolved (gitsync_local_path_check()).
 * @return 0, or -1 with gitsync_stats.last_error set. */
static int
gitsync_fill_req(struct gitsync_req *req, const char *repo_url,
                 const char *branch, const char *repo_path)
{
  const char *trusted_fp = gitsync_get_host_fingerprint(NULL, 0);
  const char *ca = feature_str(FEAT_GITSYNC_CA_FILE);
#ifdef USE_SSL
  const char *cert_tag = feature_str(FEAT_GITSYNC_CERT_TAG);
#endif

  memset(req, 0, sizeof(*req));
  if (gitsync_req_set(req->repo_url, sizeof(req->repo_url), repo_url,
                      "GITSYNC_REPOSITORY")
      || gitsync_req_set(req->branch, sizeof(req->branch), branch,
                         "GITSYNC_BRANCH")
      || gitsync_req_set(req->repo_path, sizeof(req->repo_path), repo_path,
                         "GITSYNC_LOCAL_PATH")
      || gitsync_req_set(req->ssh_key, sizeof(req->ssh_key),
                         gitsync_ssh_key(repo_url), "The SSH key's path")
      || gitsync_req_set(req->host_fp, sizeof(req->host_fp),
                         trusted_fp ? trusted_fp : "",
                         "GITSYNC_HOST_FINGERPRINT")
      || gitsync_req_set(req->ca_file, sizeof(req->ca_file),
                         ca ? ca : "", "GITSYNC_CA_FILE"))
    return -1;
#ifdef USE_SSL
  if (gitsync_req_set(req->cert_tag, sizeof(req->cert_tag),
                      cert_tag ? cert_tag : "", "GITSYNC_CERT_TAG"))
    return -1;
#endif
  req->connect_timeout_ms = gitsync_timeout_ms(FEAT_GITSYNC_CONNECT_TIMEOUT);
  req->io_timeout_ms = gitsync_timeout_ms(FEAT_GITSYNC_TIMEOUT);
  req->deadline_s = 0;          /* in-process: no backstop of its own */
  req->repair = 0;
  return 0;
}

/** Run a sync.
 * @param cptr The connection whose line asked for it (&me for the timer).
 * @param sptr The oper who asked (NULL for the timer), told how it went.
 * @param force Sync even if the interval has not elapsed.
 * @param[out] killed Set to CPTR_KILLED when the sync's rehash exited
 *   \a cptr; nothing may touch it (or \a sptr, the same client then).
 * @return The sync's status.
 */
static enum GitsyncStatus
gitsync_run(struct Client *cptr, struct Client *sptr, int force, int *killed)
{
  const char *repo_url;
  const char *branch;
  char repo_path[1024];
  struct gitsync_req req;
  struct gitsync_res res;
  const struct gitsync_hooks hooks = { NULL, gitsync_replay_note, NULL };
  char *content = NULL;
  size_t len = 0;
  enum GitsyncStatus status = GITSYNC_OK;
  time_t now = CurrentTime;
  char local_path[512];
  const char *why;
  int interval;

  gitsync_stats.last_attempt = now;
  gitsync_applied = 0;

  /* Check if enabled */
  if (!feature_bool(FEAT_GITSYNC_ENABLE)) {
    gitsync_stats.last_status = GITSYNC_DISABLED;
    return GITSYNC_DISABLED;
  }

  /* Check if repository is configured */
  repo_url = feature_str(FEAT_GITSYNC_REPOSITORY);
  if (!repo_url || !*repo_url) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "No repository configured");
    gitsync_stats.last_status = GITSYNC_NO_REPO;
    return GITSYNC_NO_REPO;
  }

  /* Check interval (unless forced) */
  if (!force) {
    interval = feature_int(FEAT_GITSYNC_INTERVAL);
    if (gitsync_stats.last_sync > 0 &&
        (now - gitsync_stats.last_sync) < interval) {
      /* Not time yet */
      return GITSYNC_OK;
    }
  }

  /* Notify if triggered by oper */
  if (sptr) {
    sendto_opmask_butone(0, SNO_OLDSNO,
                         "GitSync triggered by %s", cli_name(sptr));
  }

  /* Get paths: the checkout directory, resolved (symbolic links
   * followed) and judged before anything touches it; everything below
   * uses the resolved path.  (Between this check and libgit2's use of the
   * path, a component an attacker could write to could still be swapped
   * for a link: the parents of GITSYNC_LOCAL_PATH must be the server's.) */
  gitsync_get_repo_path(local_path, sizeof(local_path));
  if ((why = gitsync_local_path_check(local_path, repo_path,
                                      sizeof(repo_path)))) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "GITSYNC_LOCAL_PATH %s %s: refused", local_path, why);
    gitsync_stats.failures++;
    gitsync_stats.last_status = GITSYNC_CLONE_ERROR;
    if (sptr)
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync failed: %s",
                    sptr, gitsync_stats.last_error);
    return GITSYNC_CLONE_ERROR;
  }
  branch = feature_str(FEAT_GITSYNC_BRANCH);
  if (!branch || !*branch)
    branch = "master";

  /* Initialize libgit2 if needed */
  if (!git_initialized) {
    git_libgit2_init();
    git_initialized = 1;
  }

  /* The git half (gitsync_git.c): the checkout cloned, or fetched into
   * and reset, the certificate tag's blob read.  Everything it would read
   * from the configuration goes in the request. */
  if (gitsync_fill_req(&req, repo_url, branch, repo_path) != 0) {
    gitsync_stats.failures++;
    gitsync_stats.last_status = GITSYNC_CLONE_ERROR;
    if (sptr)
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync failed: %s",
                    sptr, gitsync_stats.last_error);
    return GITSYNC_CLONE_ERROR;
  }
  status = (enum GitsyncStatus) gitsync_git_sync(&req, &hooks, &res);
  gitsync_host_key_seen(&res, req.host_fp);
  if (status != GITSYNC_OK) {
    ircd_strncpy(gitsync_stats.last_error, res.error,
                 sizeof(gitsync_stats.last_error));
    gitsync_git_res_free(&res);
    gitsync_stats.failures++;
    gitsync_stats.last_status = status;
    if (sptr) {
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync failed: %s",
                    sptr, gitsync_stats.last_error);
    }
    return status;
  }
  if (res.commit[0])
    ircd_strncpy(gitsync_stats.last_commit, res.commit,
                 sizeof(gitsync_stats.last_commit));
  gitsync_stats.stash_entries = res.stash_entries;

  /* Check for certificate update */
#ifdef USE_SSL
  {
    const char *cert_path = feature_str(FEAT_GITSYNC_CERT_PATH);
    if (req.cert_tag[0]) {
      gitsync_update_cert(&res, req.cert_tag, force);    /* Legacy blob-tag mode */
    } else if (cert_path && *cert_path) {
      gitsync_update_cert_from_file(repo_path, cert_path, force); /* File-based */
    }
  }
#endif
  gitsync_git_res_free(&res);

  /* Read linesync.data */
  status = gitsync_read_data(repo_path, &content, &len);

  if (status != GITSYNC_OK) {
    gitsync_stats.failures++;
    gitsync_stats.last_status = status;
    if (sptr) {
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync failed: %s",
                    sptr, gitsync_stats.last_error);
    }
    return status;
  }

  /* Validate content */
  if (!gitsync_validate_content(content, len)) {
    MyFree(content);
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "Content validation failed");
    gitsync_stats.failures++;
    gitsync_stats.last_status = GITSYNC_VALIDATION_ERROR;
    if (sptr) {
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync failed: validation error",
                    sptr);
    }
    return GITSYNC_VALIDATION_ERROR;
  }

  /* Apply configuration */
  status = gitsync_apply(content, len, force, cptr, killed);
  MyFree(content);
  if (*killed && sptr == cptr)
    sptr = NULL;   /* its own ban exited it: nobody to tell */

  if (status == GITSYNC_REFUSED) {
    /* The content refused before, unchanged: not a new failure.  The
     * error that refused it stands in GITSYNC status. */
    if (sptr)
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync: %s", sptr,
                    gitsync_stats.last_error);
  } else if (status == GITSYNC_OK) {
    gitsync_stats.last_sync = now;
    gitsync_stats.syncs++;
    gitsync_stats.last_error[0] = '\0';
    if (sptr) {
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :GitSync completed successfully (commit %.8s)",
                    sptr, gitsync_stats.last_commit);
    }
  } else {
    gitsync_stats.failures++;
    if (sptr) {
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync failed: %s",
                    sptr, gitsync_stats.last_error);
    }
  }

  gitsync_stats.last_status = status;
  return status;
}

int
gitsync_trigger(struct Client *cptr, struct Client *sptr, int force)
{
  int killed = 0;
  enum GitsyncStatus status;

  gitsync_running = 1;
  status = gitsync_run(cptr, sptr, force, &killed);
  gitsync_running = 0;

  /* A sync nobody asked for -- the immediate one when GitSync starts or
   * its file was replaced by a placeholder, or a periodic one -- says
   * what it did in the log: new content applied
   * (operators were told "Wrote ..., rehashing"), or a failure and why
   * (operators are told too, as the oper who asks for one is).  Nothing
   * for unchanged content, for content refused before, or when it was
   * not yet time. */
  if (!sptr) {
    const char *kind = force ? "Immediate sync" : "Periodic sync";

    if (status == GITSYNC_OK) {
      if (gitsync_applied)
        log_write(LS_SYSTEM, L_NOTICE, 0, "GitSync: %s applied commit "
                  "%.8s to %s", kind, gitsync_stats.last_commit,
                  gitsync_conf_file());
    } else if (status != GITSYNC_REFUSED && status != GITSYNC_DISABLED) {
      log_write(LS_SYSTEM, L_WARNING, 0, "GitSync: %s failed (%s): %s",
                kind, gitsync_status_str(status), gitsync_stats.last_error);
      sendto_opmask_butone(0, SNO_OLDSNO, "GitSync: %s failed (%s): %s",
                           kind, gitsync_status_str(status),
                           gitsync_stats.last_error);
    }
  }

  /* libssh2 runs on OpenSSL's libcrypto and leaves errors on this
   * thread's queue: it reads an OpenSSH-format key through OpenSSL's PEM
   * decoder first, which fails ("DECODER routines::unsupported").  A TLS
   * link's next would-block write then read it as its own SSL_ERROR_SSL
   * and the link dropped; the periodic sync shares its timer second with
   * the chathistory purge, whose stall makes that backlog
   * (ssl_clear_errors() in ssl.c).  Leave nothing behind. */
  ERR_clear_error();
  return killed;
}

/** Forget the content applied last: the next sync writes and rehashes
 * whatever it pulls (GitSync starting again, or its file replaced by a
 * placeholder). */
void
gitsync_forget_applied(void)
{
  gitsync_last_content_hash[0] = '\0';
}

/** @return Non-zero while a sync runs (its rehash among it). */
int
gitsync_busy(void)
{
  return gitsync_running;
}

const char *
gitsync_status_str(enum GitsyncStatus status)
{
  if (status >= 0 && status < sizeof(status_strings) / sizeof(status_strings[0]))
    return status_strings[status];
  return "Unknown";
}

const struct GitsyncStats *
gitsync_get_stats(void)
{
  return &gitsync_stats;
}

void
gitsync_report_stats(struct Client *to, const struct StatDesc *sd, char *param)
{
  const struct GitsyncStats *stats = &gitsync_stats;
  char timebuf[64];

  (void)sd;
  (void)param;

  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":GitSync Statistics:");

  if (feature_bool(FEAT_GITSYNC_ENABLE)) {
    const char *cert_tag;
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Status: Enabled");
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Repository: %s",
               feature_str(FEAT_GITSYNC_REPOSITORY));
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Branch: %s",
               feature_str(FEAT_GITSYNC_BRANCH));
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Interval: %d seconds",
               feature_int(FEAT_GITSYNC_INTERVAL));
    cert_tag = feature_str(FEAT_GITSYNC_CERT_TAG);
    if (cert_tag && *cert_tag) {
      const char *cert_file = feature_str(FEAT_GITSYNC_CERT_FILE);
      if (!cert_file || !*cert_file)
        cert_file = feature_str(FEAT_SSL_CERTFILE);
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Cert Tag: %s",
                 cert_tag);
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Cert File: %s",
                 cert_file);
    }
  } else {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Status: Disabled");
  }

  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Successful syncs: %lu",
             stats->syncs);
  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Failed syncs: %lu",
             stats->failures);

  if (stats->last_sync > 0) {
    struct tm *tm = localtime(&stats->last_sync);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", tm);
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Last sync: %s", timebuf);
  } else {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Last sync: Never");
  }

  if (stats->last_commit[0]) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Last commit: %.8s",
               stats->last_commit);
  }

  send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Last status: %s",
             gitsync_status_str(stats->last_status));

  if (stats->last_error[0]) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Last error: %s",
               stats->last_error);
  }

  if (stats->cert_refused[0]) {
    send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG,
               ":  Certificate refused: %s", stats->cert_refused);
  }
}

const char *
gitsync_get_host_fingerprint(char *host, size_t hostlen)
{
  const char *configured_fp;

  /* Return configured fingerprint if set */
  configured_fp = feature_str(FEAT_GITSYNC_HOST_FINGERPRINT);
  if (configured_fp && *configured_fp) {
    if (host && hostlen > 0)
      ircd_strncpy(host, "(configured)", hostlen - 1);
    return configured_fp;
  }

  /* Return runtime TOFU fingerprint if established */
  if (gitsync_runtime_fingerprint[0]) {
    if (host && hostlen > 0)
      ircd_strncpy(host, gitsync_runtime_host, hostlen - 1);
    return gitsync_runtime_fingerprint;
  }

  return NULL;
}

void
gitsync_clear_host_fingerprint(void)
{
  if (gitsync_runtime_fingerprint[0]) {
    sendto_opmask_butone(0, SNO_OLDSNO,
      "GitSync: Cleared TOFU host fingerprint for %s", gitsync_runtime_host);
    log_write(LS_SYSTEM, L_INFO, 0,
      "GitSync: Cleared TOFU host fingerprint for %s", gitsync_runtime_host);
  }
  gitsync_runtime_fingerprint[0] = '\0';
  gitsync_runtime_host[0] = '\0';
}

#endif /* USE_LIBGIT2 */
