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
#include "gitsync_proto.h"
#include "gitsync_sched.h"
#include "gitsync_spawn.h"
#include "client.h"
#include "conf_precheck.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_events.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_signal.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_stats.h"
#include "send.h"
#ifdef USE_SSL
#include "ssl.h"
#endif

#include <openssl/err.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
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
  "Content refused, waiting for a change",
  "Timeout",
  "Sync process error"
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

/** The one sync that can run at a time, as gitsync_sched.c sees it:
 * IDLE, RUNNING (its process is alive), APPLYING (the result is applied,
 * inline). */
static struct gss gitsync_sched;

/** The sync's process and the server's ends of its pipes; pid 0 when
 * there is none, or once it is reaped (gitsync_kill() is never aimed at
 * a number the kernel may have given to another process), and -1 for a
 * descriptor that is closed. */
static struct gitsync_proc gitsync_proc = { 0, -1, -1 };

/** The binary a sync runs (conf_precheck_binary(), chosen at startup as
 * for the REHASH check). */
static const char *gitsync_exe;

/** The process's record pipe in the event engine, and whether it is
 * registered there. */
static struct Socket gitsync_rec_sock;
static int gitsync_rec_on;

/** The records read so far; gitsync_rec_state is 0 while more are
 * wanted, 1 once the stream is over ("end" or "proto"), -1 when it was
 * malformed (what follows is ignored). */
static struct gitsync_parser *gitsync_parser;
static int gitsync_rec_state;

/** What a "proto" record said: the binary is another protocol's. */
static int gitsync_their_proto;

/** The process's wait status once reaped; gitsync_status_lost when it
 * could not be had (reaped by another waitpid(), and on the kqueue engine
 * always: it ignores SIGCHLD, so the kernel reaps). */
static int gitsync_exit_status;
static int gitsync_status_lost;

/** The request could not be written whole (the child then refuses the
 * cut request). */
static int gitsync_req_short;

/** The running sync's request (for the result: the host key judged,
 * the configuration it was made for), whether it was forced, whether an
 * oper asked for it, when it started, and the last phase it reported. */
static struct gitsync_req gitsync_cur_req;
static int gitsync_cur_force;
static int gitsync_cur_asked;
static time_t gitsync_cur_start;
static char gitsync_cur_phase[32];
static char gitsync_cur_where[256];

/** Whether an oper asked for the queued sync. */
static int gitsync_q_asked;

/** Why the server killed the running sync, and what it is told as. */
static enum {
  GITSYNC_KILL_DEADLINE,        /**< GITSYNC_DEADLINE passed */
  GITSYNC_KILL_OFF,             /**< GITSYNC_ENABLE turned off */
  GITSYNC_KILL_UNWATCHED        /**< its pipe could not be watched */
} gitsync_kill_why;
static char gitsync_kill_text[300];

/** The deadline; the reap that is polled for while the pipe has ended
 * and no SIGCHLD has come; the completion, run from the event loop. */
static struct Timer gitsync_deadline_timer;
static struct Timer gitsync_reap_timer;
static struct Timer gitsync_done_timer;

/** APPLY or DROP: how the running sync ended (gitsync_sched.c). */
static enum gss_act gitsync_outcome;

/** The opers told the running sync's result, and those waiting for the
 * queued one's. */
static struct gss_waiters gitsync_waiters;
static struct gss_waiters gitsync_q_waiters;

/** What the running sync's opers are told when it ends ("" for
 * nothing), as the oper who asked was told when the sync ran inline. */
static char gitsync_told[512];

/** Set by gitsync_shutdown(): the server is going down. */
static int gitsync_dying;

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
 * The rehash runs from the event loop (the sync's completion), with no
 * connection on its stack: it is handed &me, as a SIGHUP's is.  Its
 * K-line pass can exit the oper who asked for the sync, who is then not
 * told the result (gitsync_waiter_tell()).
 * @return GITSYNC_OK on success (or unchanged content), GITSYNC_REFUSED
 *   for content refused before and not forced, an error code otherwise
 */
static enum GitsyncStatus
gitsync_apply(const char *content, size_t len, int force)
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

  /* Trigger a rehash to load the new configuration. */
  rehash(&me, 0);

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
      /* Rehash again with restored config */
      rehash(&me, 0);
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
  /* Nothing on disk says a sync was killed before this process (a
   * RESTART execs, a crash leaves no trace): its first sync repairs. */
  gss_init(&gitsync_sched);

  /* The server never runs libgit2 itself: every sync runs in a process
   * of its own (gitsync_child.c), the binary chosen as the REHASH check
   * chooses its own -- the running image, or the file the server was
   * started as when that is another (under valgrind) -- and a request of
   * another protocol refused by a binary replaced on disk since. */
  gitsync_exe = conf_precheck_binary("/proc/self/exe", SPATH);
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

/** What a sync started now would be fetched under: the remote, the
 * branch, and what the remote is trusted by.  The request is filled from
 * it (gitsync_fill_req()), and a result is applied only while it is still
 * what its request carried (gitsync_apply_result()): the server serves
 * while a sync runs, so any of it can be SET meanwhile. */
static void
gitsync_conf_now(struct gss_conf *c)
{
  const char *branch = feature_str(FEAT_GITSYNC_BRANCH);
  const char *fp = gitsync_get_host_fingerprint(NULL, 0);
  const char *ca = feature_str(FEAT_GITSYNC_CA_FILE);
#ifdef USE_SSL
  const char *cert_tag = feature_str(FEAT_GITSYNC_CERT_TAG);
#endif

  c->url = feature_str(FEAT_GITSYNC_REPOSITORY);
  c->branch = (branch && *branch) ? branch : "master";
  c->host_fp = fp ? fp : "";
  c->ca_file = ca ? ca : "";
#ifdef USE_SSL
  c->cert_tag = cert_tag ? cert_tag : "";
#else
  c->cert_tag = "";
#endif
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
  struct gss_conf now;

  gitsync_conf_now(&now);
  memset(req, 0, sizeof(*req));
  if (gitsync_req_set(req->repo_url, sizeof(req->repo_url), repo_url,
                      "GITSYNC_REPOSITORY")
      || gitsync_req_set(req->branch, sizeof(req->branch), branch,
                         "GITSYNC_BRANCH")
      || gitsync_req_set(req->repo_path, sizeof(req->repo_path), repo_path,
                         "GITSYNC_LOCAL_PATH")
      || gitsync_req_set(req->ssh_key, sizeof(req->ssh_key),
                         gitsync_ssh_key(repo_url), "The SSH key's path")
      || gitsync_req_set(req->host_fp, sizeof(req->host_fp), now.host_fp,
                         "GITSYNC_HOST_FINGERPRINT")
      || gitsync_req_set(req->ca_file, sizeof(req->ca_file), now.ca_file,
                         "GITSYNC_CA_FILE")
      || gitsync_req_set(req->cert_tag, sizeof(req->cert_tag), now.cert_tag,
                         "GITSYNC_CERT_TAG"))
    return -1;
  req->connect_timeout_ms = gitsync_timeout_ms(FEAT_GITSYNC_CONNECT_TIMEOUT);
  req->io_timeout_ms = gitsync_timeout_ms(FEAT_GITSYNC_TIMEOUT);
  req->deadline_s = gss_deadline_clamp(feature_int(FEAT_GITSYNC_DEADLINE));
  /* The last sync did not end with an OK result, or this process has not
   * synced yet (gitsync_sched.c decides). */
  req->repair = gitsync_sched.repair_next;
  return 0;
}

/** Say \a fmt to the running sync's opers when it ends (the last thing
 * said wins), as the oper who asked was told when the sync ran inline. */
static void
gitsync_say(const char *fmt, ...)
{
  va_list vl;

  va_start(vl, fmt);
  ircd_vsnprintf(0, gitsync_told, sizeof(gitsync_told), fmt, vl);
  va_end(vl);
}

/** What a waiter is told: \a text, and for a force routed from another
 * server the line its handler said after an inline sync. */
struct gitsync_telling {
  const char *text;
  int with_status;
};

static void *
gitsync_waiter_find(void *ctx, const char *numeric)
{
  (void)ctx;
  return findNUser(numeric);
}

/** Tell \a who (a waiter found again by numeric) a sync's outcome.  The
 * number may have been given to another client since: only an oper hears
 * it -- one with the privilege that asked here, any oper for a force
 * routed from another server (as its handler checked). */
static void
gitsync_waiter_tell(void *ctx, void *who, int remote)
{
  const struct gitsync_telling *t = ctx;
  struct Client *acptr = who;

  if (!IsUser(acptr)
      || (remote ? !IsOper(acptr)
          : !(MyUser(acptr) && HasPriv(acptr, PRIV_GITSYNC))))
    return;
  if (t->text[0])
    sendcmdto_one(&me, CMD_NOTICE, acptr, "%C :%s", acptr, t->text);
  if (remote && t->with_status)
    sendcmdto_one(&me, CMD_NOTICE, acptr, "%C :GitSync on %s: %s (commit %.8s)",
                  acptr, cli_name(&me),
                  gitsync_status_str(gitsync_stats.last_status),
                  gitsync_stats.last_commit);
}

/** Keep \a sptr, who forced a sync, in \a l to be told its result.
 * @return As gss_waiter_add(): -1 when it is not kept. */
static int
gitsync_wait(struct gss_waiters *l, struct Client *sptr)
{
  char numeric[6];

  if (!IsUser(sptr))
    return -1;
  ircd_snprintf(0, numeric, sizeof(numeric), "%s%s", NumNick(sptr));
  return gss_waiter_add(l, numeric, !MyConnect(sptr));
}

/** A sync has ended with \a status (gitsync_stats holds the rest): its
 * opers are told, and one nobody asked for says what it did in the log.
 */
static void
gitsync_ended(enum GitsyncStatus status)
{
  struct gitsync_telling t;

  /* A sync nobody asked for -- the immediate one when GitSync starts or
   * its file was replaced by a placeholder, or a periodic one -- says
   * what it did in the log: new content applied
   * (operators were told "Wrote ..., rehashing"), or a failure and why
   * (operators are told too, as the oper who asks for one is).  Nothing
   * for unchanged content, for content refused before, or when it was
   * not yet time. */
  if (!gitsync_cur_asked) {
    const char *kind = gitsync_cur_force ? "Immediate sync" : "Periodic sync";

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

  /* The certificate check (OpenSSL) can leave errors on this thread's
   * queue; a TLS link's next would-block write would read them as its own
   * SSL_ERROR_SSL and the link drop (ssl_clear_errors() in ssl.c).  Leave
   * nothing behind.  (libssh2, which did the same when the sync ran here,
   * now runs in the sync process.) */
  ERR_clear_error();

  /* The opers who forced it, found again by numeric: one who left, or
   * whom this sync's own rehash exited, is told nothing. */
  t.text = gitsync_told;
  t.with_status = 1;
  gss_waiters_tell(&gitsync_waiters, gitsync_waiter_find, gitsync_waiter_tell,
                   &t);
  gitsync_told[0] = '\0';
}

/** A sync ended in failure \a status, \a gitsync_stats.last_error set:
 * counted, and told as an inline sync told it. */
static void
gitsync_failed(enum GitsyncStatus status)
{
  gitsync_stats.failures++;
  gitsync_stats.last_status = status;
  gitsync_say("GitSync failed: %s", gitsync_stats.last_error);
}

static void gitsync_begin(struct Client *sptr, int force);

/** The result has been applied, or dropped: the next sync may start,
 * and the forced one queued while this one ran does. */
static void
gitsync_next(void)
{
  if (gss_applied(&gitsync_sched) != GSA_START_QUEUED)
    return;
  /* Its opers are the next sync's. */
  gss_waiters_take(&gitsync_waiters, &gitsync_q_waiters);
  gitsync_cur_asked = gitsync_q_asked;
  gitsync_q_asked = 0;
  gitsync_begin(NULL, 1);
}

/** Stop reading the record pipe: out of the event engine (while the
 * descriptor is still open, so the engine forgets this one and not a
 * later owner of its number), then closed.  Inside the pipe's own
 * callback the socket's destroy comes after it returns; the next sync's
 * socket_add() runs from a timer, after that. */
static void
gitsync_rec_close(void)
{
  if (gitsync_rec_on) {
    gitsync_rec_on = 0;
    socket_del(&gitsync_rec_sock);
  }
  if (gitsync_proc.rec_fd >= 0) {
    close(gitsync_proc.rec_fd);
    gitsync_proc.rec_fd = -1;
  }
}

static void gitsync_done_callback(struct Event *ev);
static void gitsync_reap_callback(struct Event *ev);

/** Act on what gitsync_sched.c answered to the pipe's end or the reap.
 * APPLY and DROP: the sync is over; it is completed from the event loop
 * (gitsync_done_callback()), never from here -- a reap is reported from
 * inside the server's list of child callbacks, which the next sync's
 * register_child() changes, and the pipe's end from inside its socket's
 * callback, which the next sync's socket_add() would reuse.  Otherwise,
 * once the pipe has ended without a reap, the reap is polled for: the
 * SIGCHLD may have been lost (the REHASH check waits inline with SIGCHLD
 * at its default). */
static void
gitsync_settled(enum gss_act act)
{
  if (act == GSA_APPLY || act == GSA_DROP) {
    if (t_active(&gitsync_deadline_timer))
      timer_del(&gitsync_deadline_timer);
    if (t_active(&gitsync_reap_timer))
      timer_del(&gitsync_reap_timer);
    gitsync_outcome = act;
    /* Inside its own expiry (it never is: kept safe all the same) a
     * timer is added again without timer_init(), and runs again. */
    if (gitsync_done_timer.t_header.gh_flags & GEN_MARKED)
      timer_add(&gitsync_done_timer, gitsync_done_callback, NULL,
                TT_RELATIVE, 0);
    else if (!t_active(&gitsync_done_timer))
      timer_add(timer_init(&gitsync_done_timer), gitsync_done_callback,
                NULL, TT_RELATIVE, 0);
    return;
  }
  if (gitsync_sched.state == GSS_RUNNING && gitsync_sched.eof
      && !gitsync_sched.reaped && !t_active(&gitsync_reap_timer))
    timer_add(timer_init(&gitsync_reap_timer), gitsync_reap_callback, NULL,
              TT_PERIODIC, 1);
}

/** The child, reaped by the event loop (register_child()).  The number
 * is forgotten here, so it is never signalled again. */
static void
gitsync_child_reaped(pid_t child, void *datum, int status)
{
  (void)datum;
  if (child <= 0 || child != gitsync_proc.pid)
    return;
  gitsync_proc.pid = 0;
  gitsync_exit_status = status;
  if (gitsync_dying)
    return;
  gitsync_settled(gss_reaped(&gitsync_sched));
}

/** Reap the child here (WNOHANG), as the event loop would have: at the
 * pipe's end, and while polling for it after.  Whichever reaps it, the
 * other does not: the loop's record of it is dropped here, and the
 * number forgotten there.
 * @return What gitsync_sched.c answers (NONE while it still runs). */
static enum gss_act
gitsync_try_reap(void)
{
  pid_t pid = gitsync_proc.pid, r;
  int st = 0;

  if (pid <= 0)
    return GSA_NONE;
  r = waitpid(pid, &st, WNOHANG);
  if (r == 0 || (r < 0 && errno == EINTR))
    return GSA_NONE;
  unregister_child(pid);
  gitsync_proc.pid = 0;
  if (r < 0) {
    /* Reaped by someone else, unreported: its status is gone.  That is
     * no error of the child's, and a complete result still applies
     * (gitsync_child_error()): on the kqueue engine, which ignores
     * SIGCHLD so the kernel reaps every child, this is the normal end. */
    gitsync_status_lost = 1;
    st = 0;
  }
  gitsync_exit_status = st;
  return gss_reaped(&gitsync_sched);
}

/** Poll for the reap of a child whose pipe has ended. */
static void
gitsync_reap_callback(struct Event *ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;
  gitsync_settled(gitsync_try_reap());
}

/** The record pipe has ended: closed, and the reap looked for.  The
 * scheduler is told whether the records held a complete OK result: the
 * next sync repairs unless they did (and the server did not kill it). */
static void
gitsync_rec_ended(void)
{
  enum gss_act act;

  gitsync_rec_close();
  act = gss_eof(&gitsync_sched,
                gitsync_parser_status(gitsync_parser) == GITSYNC_OK);
  if (act == GSA_NONE && !gitsync_sched.reaped)
    act = gitsync_try_reap();
  gitsync_settled(act);
}

/** A "phase" record: where the sync is now (GITSYNC status, the
 * timeout's text). */
static void
gitsync_rec_phase(void *ctx, const char *phase, const char *where)
{
  (void)ctx;
  ircd_strncpy(gitsync_cur_phase, phase, sizeof(gitsync_cur_phase));
  ircd_strncpy(gitsync_cur_where, where, sizeof(gitsync_cur_where));
  gss_sanitize(gitsync_cur_phase);    /* the sync process's: untrusted */
  gss_sanitize(gitsync_cur_where);
}

/** A "note" record: said as the git half said it inline, once every
 * control byte in it is a space -- the text is partly the remote's (an
 * error it sent), and a CR or LF in it would start a line of its own on
 * IRC and in the log. */
static void
gitsync_rec_note(void *ctx, enum gitsync_note_level level, int tell_opers,
                 const char *text)
{
  static char buf[GITSYNC_LINE_MAX + 1];

  ircd_strncpy(buf, text, sizeof(buf));
  gss_sanitize(buf);
  gitsync_replay_note(ctx, level, tell_opers, buf);
}

/** The result's texts, sanitized as a note's are: the error, the host
 * and fingerprint seen, the commit (written into GitSync's file too). */
static void
gitsync_res_sanitize(struct gitsync_res *res)
{
  gss_sanitize(res->error);
  gss_sanitize(res->commit);
  gss_sanitize(res->seen_host);
  gss_sanitize(res->seen_fp);
}

/** A "proto" record: the binary speaks another protocol. */
static void
gitsync_rec_proto(void *ctx, int proto)
{
  (void)ctx;
  gitsync_their_proto = proto;
}

/** Read what the child wrote: phases kept, notes said as they come (as
 * the git half said them inline), the result kept for the completion.
 * @param to_end The pipe has ended or failed: read all that is left
 *   (bounded: the writer is gone, so at most the pipe's buffer), then
 *   close it.  Else at most a few reads per event (the engine calls
 *   again while more is there), and the end when read() says so. */
static void
gitsync_rec_read(int to_end)
{
  static const struct gitsync_sink sink = {
    gitsync_rec_phase, gitsync_rec_note, gitsync_rec_proto, NULL
  };
  static char buf[4096];
  int i, limit = to_end ? 1024 : 16;
  ssize_t n;

  for (i = 0; i < limit; i++) {
    n = read(gitsync_proc.rec_fd, buf, sizeof(buf));
    if (n > 0) {
      if (gitsync_rec_state == 0)
        gitsync_rec_state = gitsync_parser_feed(gitsync_parser, buf,
                                                (size_t) n, &sink);
      continue;
    }
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && !to_end)
      return;
    break;                      /* the end, or an error: either ends it */
  }
  if (i == limit && !to_end)
    return;                     /* more to read: the engine says when */
  gitsync_rec_ended();
}

/** The record pipe's events.  A pipe is not a socket (SS_NOTSOCK): every
 * engine then reads it as it reads the signal pipe.  An engine that sees
 * the writer gone reports the end alone, whatever is still unread: it is
 * read then. */
static void
gitsync_rec_callback(struct Event *ev)
{
  switch (ev_type(ev)) {
  case ET_READ:
    if (gitsync_rec_on)
      gitsync_rec_read(0);
    break;
  case ET_EOF:
  case ET_ERROR:
    if (gitsync_rec_on)
      gitsync_rec_read(1);
    break;
  default:                      /* ET_DESTROY: gitsync_rec_close() did it */
    break;
  }
}

/** GITSYNC_DEADLINE has passed: the process's group is killed; nothing
 * of it is applied, and the next sync repairs the checkout first. */
static void
gitsync_deadline_callback(struct Event *ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;
  if (gss_deadline(&gitsync_sched) != GSA_KILL)
    return;
  gitsync_kill_why = GITSYNC_KILL_DEADLINE;
  gss_timeout_text(gitsync_kill_text, sizeof(gitsync_kill_text),
                   gitsync_cur_req.deadline_s, gitsync_cur_phase,
                   gitsync_cur_where);
  Debug((DEBUG_INFO, "GitSync: the sync process (pid %d) %s: killed",
         (int) gitsync_proc.pid, gitsync_kill_text));
  gitsync_kill(&gitsync_proc);
  /* Already reaped, its pipe still open (something it started holds the
   * other end): nothing is left to kill; stop reading it. */
  if (gitsync_sched.reaped && !gitsync_sched.eof)
    gitsync_rec_ended();
}

/** Why the sync process failed, from how it ended and what it wrote, or
 * NULL when it ran to its end.  Precedence: another protocol's binary,
 * then a death by a signal (ours never reaches here: a killed sync is
 * dropped), then the exit status, then the records. */
static const char *
gitsync_child_error(char *buf, size_t len)
{
  int st = gitsync_exit_status;

  if (gitsync_their_proto) {
    ircd_snprintf(0, buf, len, "the ircd binary on disk speaks GitSync "
                  "protocol %d; RESTART to sync", gitsync_their_proto);
    return buf;
  }
  /* A lost exit status (ECHILD: reaped by another waitpid(), and always on
   * the kqueue engine, where SIGCHLD is ignored and the kernel reaps) is
   * no error: what follows judges the records alone.  That is safe because
   * the child writes "end" only after the whole result, so a child that
   * died or was refused before it left an incomplete result, which is not
   * applied ("ended without a result").  Never make it a child error: on
   * kqueue every sync would fail. */
  if (!gitsync_status_lost) {
    if (WIFSIGNALED(st)) {
      ircd_snprintf(0, buf, len, "the sync process died of signal %d",
                    WTERMSIG(st));
      return buf;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) != 0) {
      switch (WEXITSTATUS(st)) {
      case 127:
        ircd_snprintf(0, buf, len, "the sync process could not be "
                      "started (%s did not run)", gitsync_exe);
        break;
      case 65:
        ircd_snprintf(0, buf, len, "the ircd binary on disk speaks another "
                      "GitSync protocol; RESTART to sync");
        break;
      case 66:
        ircd_snprintf(0, buf, len, gitsync_req_short
                      ? "the request could not be written to the sync "
                        "process whole"
                      : "the sync process refused its request");
        break;
      default:
        ircd_snprintf(0, buf, len, "the sync process exited with status %d",
                      WEXITSTATUS(st));
        break;
      }
      return buf;
    }
  }
  if (gitsync_rec_state < 0) {
    ircd_snprintf(0, buf, len, "the sync process wrote a malformed record");
    return buf;
  }
  return NULL;
}

/** The apply half: what the sync process found, applied as an inline
 * sync applied it -- the host key's bookkeeping, the certificate, then
 * linesync.data read, validated, written and rehashed.
 * @param req The request the sync ran.
 * @param res Its result.
 * @return The sync's status. */
static enum GitsyncStatus
gitsync_apply_result(const struct gitsync_req *req, struct gitsync_res *res)
{
  struct gss_conf was, now;
  const char *changed;
  enum GitsyncStatus status = (enum GitsyncStatus) res->status;
  char *content = NULL;
  size_t len = 0;

  /* Fetched under a configuration that has changed since -- another
   * repository or branch, or another trust in the remote: a fingerprint
   * pinned, changed or reset, another GITSYNC_CA_FILE or GITSYNC_CERT_TAG
   * -- nothing of it is applied, and a host key it trusted on first use
   * is not kept (the key it was shown was judged by what no longer
   * holds).  A mismatch is still said. */
  was.url = req->repo_url;
  was.branch = req->branch;
  was.host_fp = req->host_fp;
  was.ca_file = req->ca_file;
  was.cert_tag = req->cert_tag;
  gitsync_conf_now(&now);
  changed = gss_config_changed(&was, &now);
  if (!changed || res->hostkey != GSH_TRUSTED_NEW)
    gitsync_host_key_seen(res, req->host_fp);
  if (changed) {
    ircd_strncpy(gitsync_stats.last_error, changed,
                 sizeof(gitsync_stats.last_error));
    gitsync_failed(GITSYNC_APPLY_ERROR);
    return GITSYNC_APPLY_ERROR;
  }

  if (status != GITSYNC_OK) {
    ircd_strncpy(gitsync_stats.last_error, res->error,
                 sizeof(gitsync_stats.last_error));
    gitsync_failed(status);
    return status;
  }
  if (res->commit[0])
    ircd_strncpy(gitsync_stats.last_commit, res->commit,
                 sizeof(gitsync_stats.last_commit));
  gitsync_stats.stash_entries = res->stash_entries;

  /* Check for certificate update */
#ifdef USE_SSL
  {
    const char *cert_path = feature_str(FEAT_GITSYNC_CERT_PATH);
    if (req->cert_tag[0]) {
      gitsync_update_cert(res, req->cert_tag, gitsync_cur_force);  /* Legacy blob-tag mode */
    } else if (cert_path && *cert_path) {
      gitsync_update_cert_from_file(req->repo_path, cert_path,
                                    gitsync_cur_force);  /* File-based */
    }
  }
#endif

  /* Read linesync.data */
  status = gitsync_read_data(req->repo_path, &content, &len);

  if (status != GITSYNC_OK) {
    gitsync_failed(status);
    return status;
  }

  /* Validate content */
  if (!gitsync_validate_content(content, len)) {
    MyFree(content);
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "Content validation failed");
    gitsync_stats.failures++;
    gitsync_stats.last_status = GITSYNC_VALIDATION_ERROR;
    gitsync_say("GitSync failed: validation error");
    return GITSYNC_VALIDATION_ERROR;
  }

  /* Apply configuration */
  status = gitsync_apply(content, len, gitsync_cur_force);
  MyFree(content);

  if (status == GITSYNC_REFUSED) {
    /* The content refused before, unchanged: not a new failure.  The
     * error that refused it stands in GITSYNC status. */
    gitsync_say("GitSync: %s", gitsync_stats.last_error);
  } else if (status == GITSYNC_OK) {
    gitsync_stats.last_sync = gitsync_cur_start;
    gitsync_stats.syncs++;
    gitsync_stats.last_error[0] = '\0';
    gitsync_say("GitSync completed successfully (commit %.8s)",
                gitsync_stats.last_commit);
  } else {
    gitsync_stats.failures++;
    gitsync_say("GitSync failed: %s", gitsync_stats.last_error);
  }

  gitsync_stats.last_status = status;
  return status;
}

/** A sync the server killed, ended: nothing of it is applied. */
static enum GitsyncStatus
gitsync_dropped(void)
{
  switch (gitsync_kill_why) {
  case GITSYNC_KILL_OFF:
    ircd_strncpy(gitsync_stats.last_error, "GITSYNC_ENABLE was turned off "
                 "during the sync: its process was stopped, nothing "
                 "applied", sizeof(gitsync_stats.last_error));
    gitsync_stats.last_status = GITSYNC_DISABLED;
    gitsync_say("GitSync: %s", gitsync_stats.last_error);
    return GITSYNC_DISABLED;
  case GITSYNC_KILL_UNWATCHED:
    ircd_strncpy(gitsync_stats.last_error, gitsync_kill_text,
                 sizeof(gitsync_stats.last_error));
    gitsync_failed(GITSYNC_CHILD_ERROR);
    return GITSYNC_CHILD_ERROR;
  case GITSYNC_KILL_DEADLINE:
    break;
  }
  ircd_strncpy(gitsync_stats.last_error, gitsync_kill_text,
               sizeof(gitsync_stats.last_error));
  gitsync_failed(GITSYNC_TIMEOUT);
  return GITSYNC_TIMEOUT;
}

/** The running sync is over (APPLYING): its result applied, or why
 * there is none said; its opers told; then the next sync, if one is
 * queued.  From the event loop, with no connection on the stack. */
static void
gitsync_done_callback(struct Event *ev)
{
  struct gitsync_res res;
  enum GitsyncStatus status;
  char why[300];
  const char *err;

  if (ev_type(ev) != ET_EXPIRE || gitsync_sched.state != GSS_APPLYING)
    return;
  memset(&res, 0, sizeof(res));
  if (gitsync_outcome == GSA_DROP)
    status = gitsync_dropped();
  else if ((err = gitsync_child_error(why, sizeof(why)))
           || gitsync_parser_result(gitsync_parser, &res) != 0) {
    ircd_strncpy(gitsync_stats.last_error, err ? err : "the sync process "
                 "ended without a result", sizeof(gitsync_stats.last_error));
    gitsync_failed(GITSYNC_CHILD_ERROR);
    status = GITSYNC_CHILD_ERROR;
  } else {
    gitsync_res_sanitize(&res);
    status = gitsync_apply_result(&gitsync_cur_req, &res);
  }
  gitsync_git_res_free(&res);
  gitsync_parser_free(gitsync_parser);
  gitsync_parser = NULL;
  gitsync_ended(status);
  gitsync_next();
}

/** Start the sync process for \a req: the request written to it, its
 * records watched, its reap and its deadline waited for.  From the main
 * thread only (PR_SET_PDEATHSIG follows the thread that forks).
 * @return 0 when it runs (whatever happens next comes back through the
 *   event loop), -1 when it could not start (\a why says why). */
static int
gitsync_start_child(struct gitsync_req *req, char *why, size_t whylen)
{
  static char buf[GITSYNC_REQ_MAX];
  struct timespec t0, t1;
  ssize_t n;
  int len, off;

  if ((len = gitsync_proto_req_encode(req, buf, sizeof(buf))) < 0) {
    ircd_snprintf(0, why, whylen, "the request does not fit %d bytes",
                  GITSYNC_REQ_MAX);
    return -1;
  }
  if (!(gitsync_parser = gitsync_parser_new())) {
    ircd_snprintf(0, why, whylen, "out of memory");
    return -1;
  }
  gitsync_rec_state = 0;
  gitsync_their_proto = 0;
  gitsync_exit_status = 0;
  gitsync_status_lost = 0;
  gitsync_req_short = 0;
  gitsync_cur_phase[0] = gitsync_cur_where[0] = '\0';

  clock_gettime(CLOCK_MONOTONIC, &t0);
  if (gitsync_spawn(gitsync_exe, &gitsync_proc) < 0) {
    ircd_snprintf(0, why, whylen, "cannot start the sync process %s: %s",
                  gitsync_exe, strerror(errno));
    gitsync_proc.pid = 0;
    gitsync_parser_free(gitsync_parser);
    gitsync_parser = NULL;
    return -1;
  }
  clock_gettime(CLOCK_MONOTONIC, &t1);
  /* The child is reaped through the event loop's reaper; its number is
   * forgotten when it is (gitsync_child_reaped()). */
  register_child(gitsync_proc.pid, gitsync_child_reaped, NULL);
  log_write(LS_SYSTEM, L_DEBUG, 0, "GitSync: started the sync process "
            "(pid %d, %s) in %ld us", (int) gitsync_proc.pid, gitsync_exe,
            (long) ((t1.tv_sec - t0.tv_sec) * 1000000L
                    + (t1.tv_nsec - t0.tv_nsec) / 1000L));

  /* The request: small, it fits the pipe's buffer.  Should it not, or
   * the child be gone already, the child reads a cut request and refuses
   * it (or its exit says why); the server does not wait. */
  for (off = 0; off < len; ) {
    n = write(gitsync_proc.req_fd, buf + off, len - off);
    if (n > 0)
      off += n;
    else if (!(n < 0 && errno == EINTR)) {
      gitsync_req_short = 1;
      break;
    }
  }
  close(gitsync_proc.req_fd);
  gitsync_proc.req_fd = -1;

  timer_add(timer_init(&gitsync_deadline_timer), gitsync_deadline_callback,
            NULL, TT_RELATIVE, req->deadline_s);

  if (!socket_add(&gitsync_rec_sock, gitsync_rec_callback, NULL, SS_NOTSOCK,
                  SOCK_EVENT_READABLE, gitsync_proc.rec_fd)) {
    /* Nothing could tell its records or its end: it is killed, and
     * reported once reaped. */
    ircd_snprintf(0, gitsync_kill_text, sizeof(gitsync_kill_text),
                  "cannot watch the sync process: %s", strerror(errno));
    if (gss_deadline(&gitsync_sched) == GSA_KILL) {
      gitsync_kill_why = GITSYNC_KILL_UNWATCHED;
      gitsync_kill(&gitsync_proc);
    }
    close(gitsync_proc.rec_fd);
    gitsync_proc.rec_fd = -1;
    gitsync_settled(gss_eof(&gitsync_sched, 0));
    return 0;
  }
  gitsync_rec_on = 1;
  return 0;
}

/** Start a sync: the checks before the git work, as an inline sync made
 * them, then its process.  The sync's opers (gitsync_waiters) and
 * whether one asked (gitsync_cur_asked) are the caller's to set.
 * @param sptr The oper whose force starts it, said to the operators
 *   (NULL for the timer, and for a queued sync: said when it was asked
 *   for).
 * @param force Sync even if the interval has not elapsed (and apply
 *   content refused before).
 */
static void
gitsync_begin(struct Client *sptr, int force)
{
  const char *repo_url;
  const char *branch;
  char repo_path[1024];
  char local_path[512];
  char why[300];
  const char *bad;
  time_t now = CurrentTime;
  int interval;

  gitsync_stats.last_attempt = now;
  gitsync_applied = 0;
  gitsync_cur_force = force;
  gitsync_cur_start = now;

  /* Check if enabled */
  if (!feature_bool(FEAT_GITSYNC_ENABLE)) {
    gitsync_stats.last_status = GITSYNC_DISABLED;
    gitsync_say("GitSync is disabled");   /* a queued force's opers */
    gitsync_ended(GITSYNC_DISABLED);
    return;
  }

  /* Check if repository is configured */
  repo_url = feature_str(FEAT_GITSYNC_REPOSITORY);
  if (!repo_url || !*repo_url) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "No repository configured");
    gitsync_stats.last_status = GITSYNC_NO_REPO;
    gitsync_ended(GITSYNC_NO_REPO);
    return;
  }

  /* Check interval (unless forced) */
  if (!force) {
    interval = feature_int(FEAT_GITSYNC_INTERVAL);
    if (gitsync_stats.last_sync > 0 &&
        (now - gitsync_stats.last_sync) < interval) {
      /* Not time yet */
      return;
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
  if ((bad = gitsync_local_path_check(local_path, repo_path,
                                      sizeof(repo_path)))) {
    ircd_snprintf(0, gitsync_stats.last_error, sizeof(gitsync_stats.last_error),
                  "GITSYNC_LOCAL_PATH %s %s: refused", local_path, bad);
    gitsync_failed(GITSYNC_CLONE_ERROR);
    gitsync_ended(GITSYNC_CLONE_ERROR);
    return;
  }
  branch = feature_str(FEAT_GITSYNC_BRANCH);
  if (!branch || !*branch)
    branch = "master";

  /* The git half runs in the sync process (gitsync_child.c): the
   * checkout cloned, or fetched into and reset, the certificate tag's
   * blob read.  Everything it would read from the configuration goes in
   * the request; the SSH key is generated first when it is missing. */
  if (gitsync_fill_req(&gitsync_cur_req, repo_url, branch, repo_path) != 0) {
    gitsync_failed(GITSYNC_CLONE_ERROR);
    gitsync_ended(GITSYNC_CLONE_ERROR);
    return;
  }

  if (gss_request(&gitsync_sched, force) != GSA_START)
    return;                     /* never: the callers start from IDLE */
  if (gitsync_start_child(&gitsync_cur_req, why, sizeof(why)) != 0) {
    /* No process: the sync is over, as one that could not run (no
     * result: the next sync still repairs). */
    gss_reaped(&gitsync_sched);
    gss_eof(&gitsync_sched, 0);
    ircd_strncpy(gitsync_stats.last_error, why,
                 sizeof(gitsync_stats.last_error));
    log_write(LS_SYSTEM, L_ERROR, 0, "GitSync: %s", why);
    gitsync_failed(GITSYNC_CHILD_ERROR);
    gitsync_ended(GITSYNC_CHILD_ERROR);
    gitsync_next();
  }
}

int
gitsync_trigger(struct Client *cptr, struct Client *sptr, int force)
{
  (void)cptr;   /* the rehash runs from the event loop: no connection */

  if (gitsync_dying)
    return 0;

  if (gitsync_sched.state != GSS_IDLE) {
    if (gss_request(&gitsync_sched, force) != GSA_JOIN_QUEUED) {
      Debug((DEBUG_INFO, "GitSync: a sync is running; this periodic sync "
             "is skipped"));
      return 0;
    }
    /* A force while one runs: one forced sync runs once it has ended, and
     * every oper who forced meanwhile is told its result. */
    if (sptr) {
      gitsync_q_asked = 1;
      sendto_opmask_butone(0, SNO_OLDSNO,
                           "GitSync triggered by %s", cli_name(sptr));
      /* Only an oper is told: a force a server prefixed (a broadcast
       * from services, say) has no one to tell, and a server is sent no
       * NOTICE. */
      if (IsUser(sptr)) {
        if (gitsync_wait(&gitsync_q_waiters, sptr) >= 0)
          sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync: a sync is "
                        "running; yours runs when it ends", sptr);
        else
          sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :GitSync: a sync is "
                        "running; yours runs when it ends, but more opers "
                        "than %d wait for it: its result will not be sent "
                        "to you", sptr, GSS_WAITERS_MAX);
      }
    }
    return 0;
  }

  gitsync_waiters.count = 0;
  gitsync_told[0] = '\0';
  gitsync_cur_asked = (sptr != NULL);
  if (sptr)
    gitsync_wait(&gitsync_waiters, sptr);
  gitsync_begin(sptr, force);
  return 0;
}

/** GITSYNC_ENABLE was turned off: a running sync's process is killed
 * (nothing of it is applied; its opers are told once it is reaped), and
 * the forced sync queued after it will not run.  A result being applied
 * is the server's own by now and finishes; a force queued after it finds
 * GitSync off when it would start. */
void
gitsync_stop_sync(void)
{
  struct gitsync_telling t;

  if (gitsync_sched.state != GSS_RUNNING)
    return;
  if (gss_shutdown(&gitsync_sched) == GSA_KILL) {
    gitsync_kill_why = GITSYNC_KILL_OFF;
    log_write(LS_SYSTEM, L_INFO, 0, "GitSync: GITSYNC_ENABLE turned off "
              "during a sync: its process (pid %d) is stopped",
              (int) gitsync_proc.pid);
    gitsync_kill(&gitsync_proc);
  }
  t.text = "GitSync: GITSYNC_ENABLE was turned off: the forced sync "
    "queued will not run";
  t.with_status = 0;
  gss_waiters_tell(&gitsync_q_waiters, gitsync_waiter_find,
                   gitsync_waiter_tell, &t);
  gitsync_q_asked = 0;
}

/** The server is going down (DIE, RESTART, a fatal error): the sync's
 * process group is killed before the server exits or execs -- RESTART
 * keeps the process, so PR_SET_PDEATHSIG would not fire, and two
 * processes must never write one checkout.  Nothing is reported. */
void
gitsync_shutdown(void)
{
  gitsync_dying = 1;
  gss_shutdown(&gitsync_sched);
  if (gitsync_proc.pid > 0)
    gitsync_kill(&gitsync_proc);
  gitsync_rec_close();
  if (gitsync_proc.req_fd >= 0) {
    close(gitsync_proc.req_fd);
    gitsync_proc.req_fd = -1;
  }
  if (t_active(&gitsync_deadline_timer))
    timer_del(&gitsync_deadline_timer);
  if (t_active(&gitsync_reap_timer))
    timer_del(&gitsync_reap_timer);
  if (t_active(&gitsync_done_timer))
    timer_del(&gitsync_done_timer);
  gitsync_parser_free(gitsync_parser);
  gitsync_parser = NULL;
}

/** Forget the content applied last: the next sync writes and rehashes
 * whatever it pulls (GitSync starting again, or its file replaced by a
 * placeholder). */
void
gitsync_forget_applied(void)
{
  gitsync_last_content_hash[0] = '\0';
}

/** @return Non-zero while a sync runs: its process, or its result being
 * applied (its rehash among it). */
int
gitsync_busy(void)
{
  return gitsync_sched.state != GSS_IDLE;
}

/** @return Non-zero while a sync's result is being applied: from the end
 * of its process until its completion has run (its rehash among it). */
int
gitsync_applying(void)
{
  return gitsync_sched.state == GSS_APPLYING;
}

int
gitsync_running_for(char *phase, size_t len)
{
  if (gitsync_sched.state != GSS_RUNNING)
    return -1;
  gss_phase_text(phase, len, gitsync_cur_phase, gitsync_cur_where);
  return (int) (CurrentTime - gitsync_cur_start);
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
    char phase[300];
    int secs;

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
    if ((secs = gitsync_running_for(phase, sizeof(phase))) >= 0)
      send_reply(to, SND_EXPLICIT | RPL_STATSDEBUG, ":  Running: %d s, %s",
                 secs, phase);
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
