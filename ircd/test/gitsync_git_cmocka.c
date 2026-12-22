/*
 * gitsync_git_cmocka.c - the git half of a sync: gitsync_git_sync()
 * against local repositories
 *
 * Each test makes a bare origin with libgit2 (gitsync_origin.c: a commit
 * on main holding linesync.data; for the certificate tests a lightweight
 * tag cert-tag at a blob, which libgit2's file:// fetch of a new commit
 * cannot take: see gitsync_origin.h) and syncs from it over file://, into
 * a checkout beside it.  Pinned: a
 * first clone makes the checkout (into a directory beside it, renamed into
 * place, marked as GitSync's); a fetch resets it to the new commit; a
 * branch the origin lacks fails the sync and changes nothing; the
 * certificate tag's blob comes back, up to GITSYNC_CERT_MAX bytes; an
 * existing checkout is followed to a changed origin, adopted, or refused
 * as the server did it in-process; something untracked in the way goes
 * to the checkout's stash; the repair (at a process's first sync, and
 * after one that did not end OK) removes the lock files under .git and
 * the <checkout>.clone-* directories, nothing else, and logs each without
 * a cause; a lock file it cannot remove or look at fails the sync, a
 * clone directory it cannot remove or a parent it cannot list does not
 * (a log-only WARNING); without it a stale lock fails the sync; the
 * repair works by descriptor
 * and follows no link (a linked clone name, a link inside a clone
 * directory, a linked lock file, an entry swapped after it was looked at)
 * and takes only a directory of the server's user (the owner predicate
 * alone: another owner needs root); the phases are reported;
 * gitsync_git_remote_where() names the host and port of each URL form.
 *
 * An SSH remote (the credential and host key callbacks) needs a server
 * the suite does not have: the bed covers those.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cmocka.h>

#ifdef USE_LIBGIT2

#include <git2.h>

#include "gitsync_git.h"
#include "gitsync_origin.h"

/* ------------------------------------------------------------------ */
/* The fixture: an origin and where its checkout goes                  */
/* ------------------------------------------------------------------ */

static char olddir[1024];
static char top[1024];          /* the test's directory, resolved */
static char origin[1100];       /* <top>/origin.git */
static char checkout[1100];     /* <top>/checkout, not made */

/** The notes and phases the hooks were given. */
struct note {
  enum gitsync_note_level level;
  int tell;
  char text[2048];
};
static struct note notes[64];
static int nnotes;
static char phases[32][32];
static char wheres[32][128];
static int nphases;

static void rec_phase(void *ctx, const char *phase, const char *where)
{
  (void)ctx;
  assert_true(nphases < 32);
  snprintf(phases[nphases], sizeof(phases[0]), "%s", phase);
  snprintf(wheres[nphases], sizeof(wheres[0]), "%s", where);
  nphases++;
}

static void rec_note(void *ctx, enum gitsync_note_level level, int tell,
                     const char *text)
{
  (void)ctx;
  if (nnotes < 64) {
    notes[nnotes].level = level;
    notes[nnotes].tell = tell;
    snprintf(notes[nnotes].text, sizeof(notes[0].text), "%s", text);
  }
  nnotes++;
}

static const struct gitsync_hooks hooks = { rec_phase, rec_note, NULL };

/** A note holding \a s at \a level, logged (tell 0 or 1) or told to the
 * operators (tell 1 or 2) as asked; NULL if none was given. */
static const struct note *find_note(enum gitsync_note_level level,
                                    int logged, int told, const char *s)
{
  int i;

  for (i = 0; i < nnotes && i < 64; i++)
    if (notes[i].level == level && strstr(notes[i].text, s)
        && (!logged || notes[i].tell != 2) && (!told || notes[i].tell != 0))
      return &notes[i];
  return NULL;
}

/** No note says \a s. */
static void no_note_says(const char *s)
{
  int i;

  for (i = 0; i < nnotes && i < 64; i++)
    if (strstr(notes[i].text, s))
      fail_msg("a note says \"%s\": %s", s, notes[i].text);
}

/** The test's directory, and the origin in it (with the tag cert-tag
 * when \a cert_tag). */
static int setup_with(int cert_tag)
{
  char p[1024];

  assert_non_null(getcwd(olddir, sizeof(olddir)));
  strcpy(top, "gitsync_git_test.XXXXXX");
  assert_non_null(mkdtemp(top));
  assert_non_null(realpath(top, p));
  strcpy(top, p);
  snprintf(origin, sizeof(origin), "%s/origin.git", top);
  snprintf(checkout, sizeof(checkout), "%s/checkout", top);
  assert_int_equal(0, origin_make(origin, cert_tag));
  nnotes = nphases = 0;
  return 0;
}

static int setup(void **state)
{
  (void)state;
  return setup_with(0);
}

static int setup_tagged(void **state)
{
  (void)state;
  return setup_with(1);
}

static int teardown(void **state)
{
  char cmd[2200];

  (void)state;
  assert_int_equal(0, chdir(olddir));
  /* A test that failed half-way can leave a directory it made read-only. */
  snprintf(cmd, sizeof(cmd), "chmod -R u+rwx '%s'; rm -rf '%s'", top, top);
  assert_int_equal(0, system(cmd));
  return 0;
}

/** A request for the origin's main into the checkout.  Its SSH key does
 * not exist: a sync that does not go over SSH never needs one, so every
 * test's file:// sync also checks that a missing key does not fail it. */
static void fill_req(struct gitsync_req *req)
{
  memset(req, 0, sizeof(*req));
  origin_url(origin, req->repo_url, sizeof(req->repo_url));
  strcpy(req->branch, "main");
  assert_true((size_t) snprintf(req->repo_path, sizeof(req->repo_path), "%s",
                                checkout) < sizeof(req->repo_path));
  assert_true((size_t) snprintf(req->ssh_key, sizeof(req->ssh_key),
                                "%s/no-such-key", top) < sizeof(req->ssh_key));
  req->deadline_s = 120;
}

/** Sync; say why when it failed. */
static int run(const struct gitsync_req *req, struct gitsync_res *res)
{
  int status = gitsync_git_sync(req, &hooks, res);

  assert_int_equal(status, res->status);
  if (status != GSR_OK)
    print_message("    (sync status %d: %s)\n", status, res->error);
  return status;
}

/** The content of <dir>/<rel> (a static buffer), or NULL. */
static const char *file_in(const char *dir, const char *rel)
{
  static char buf[4096];
  char path[1200];
  FILE *fp;
  size_t n;

  snprintf(path, sizeof(path), "%s/%s", dir, rel);
  if (!(fp = fopen(path, "r")))
    return NULL;
  n = fread(buf, 1, sizeof(buf) - 1, fp);
  fclose(fp);
  buf[n] = '\0';
  return buf;
}

static int exists(const char *fmt, const char *a, const char *b)
{
  char path[1200];
  struct stat st;

  snprintf(path, sizeof(path), fmt, a, b);
  return 0 == lstat(path, &st);
}

/** Make the file <dir>/<rel> holding \a content. */
static void plant(const char *dir, const char *rel, const char *content)
{
  char path[1200];
  FILE *fp;

  snprintf(path, sizeof(path), "%s/%s", dir, rel);
  assert_non_null(fp = fopen(path, "w"));
  fputs(content, fp);
  fclose(fp);
}

/** Whether a <checkout>.clone-* entry is left in the test's directory. */
static int clone_dir_left(void)
{
  DIR *d = opendir(top);
  struct dirent *e;
  int found = 0;

  assert_non_null(d);
  while ((e = readdir(d)))
    if (0 == strncmp(e->d_name, "checkout.clone-", 15))
      found = 1;
  closedir(d);
  return found;
}

/** The checkout's HEAD commit, as hex, into \a hex. */
static void checkout_head(char *hex, size_t len)
{
  git_repository *repo = NULL;
  git_object *obj = NULL;

  assert_int_equal(0, git_repository_open(&repo, checkout));
  assert_int_equal(0, git_revparse_single(&obj, repo, "HEAD"));
  git_oid_tostr(hex, len, git_object_id(obj));
  git_object_free(obj);
  git_repository_free(repo);
}

/* ------------------------------------------------------------------ */
/* The first clone, the fetch                                          */
/* ------------------------------------------------------------------ */

/** No checkout yet: the first sync clones it, marks it as GitSync's, and
 * names the origin's head as the commit synced. */
static void first_clone_makes_checkout(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char head[64], url[600], mark[700];
  size_t i;

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
  assert_int_equal(0, origin_head(origin, head, sizeof(head)));
  assert_int_equal(40, strlen(res.commit));
  for (i = 0; i < 40; i++)
    assert_true(isxdigit((unsigned char)res.commit[i]));
  assert_string_equal(head, res.commit);
  assert_null(res.cert);
  assert_int_equal(0, res.stash_entries);
  assert_int_equal(GSH_NONE, res.hostkey);
  origin_url(origin, url, sizeof(url));
  snprintf(mark, sizeof(mark), "cloned %s\n", url);
  assert_string_equal(mark, file_in(checkout, ".git/gitsync-checkout"));
  assert_false(clone_dir_left());
  gitsync_git_res_free(&res);
}

/** An empty directory where the checkout goes (the server's own) is
 * cloned into too: the rename replaces it. */
static void first_clone_into_empty_directory(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  assert_int_equal(0, mkdir(checkout, 0700));
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
  assert_false(clone_dir_left());
  gitsync_git_res_free(&res);
}

/** A later sync fetches and resets the checkout to the new commit. */
static void fetch_resets_to_new_commit(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char first[64], head[64];

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  strcpy(first, res.commit);
  gitsync_git_res_free(&res);

  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
  assert_string_not_equal(first, res.commit);
  assert_int_equal(0, origin_head(origin, head, sizeof(head)));
  assert_string_equal(head, res.commit);
  gitsync_git_res_free(&res);
}

/** A branch the origin does not have fails the fetch, as the server's
 * gitsync_fetch_and_reset() did (GITSYNC_FETCH_ERROR, "branch ... not
 * found"), and the checkout stays at the commit it had. */
static void missing_branch_fails(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char first[64], now[64];

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  strcpy(first, res.commit);
  gitsync_git_res_free(&res);

  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  strcpy(req.branch, "nosuch");
  assert_int_equal(GSR_FETCH_ERROR, run(&req, &res));
  assert_non_null(strstr(res.error, "branch nosuch not found"));
  assert_string_equal("", res.commit);
  gitsync_git_res_free(&res);
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
  checkout_head(now, sizeof(now));
  assert_string_equal(first, now);
}

/** The same with no checkout yet: the clone fails, nothing is left. */
static void missing_branch_first_clone_fails(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  fill_req(&req);
  strcpy(req.branch, "nosuch");
  assert_int_equal(GSR_CLONE_ERROR, run(&req, &res));
  assert_non_null(strstr(res.error, "Clone failed"));
  gitsync_git_res_free(&res);
  assert_false(exists("%s%s", checkout, ""));
  assert_false(clone_dir_left());
}

/* ------------------------------------------------------------------ */
/* The certificate tag                                                 */
/* ------------------------------------------------------------------ */

/** The blob the certificate tag points at comes back with the result
 * (the server installs it); a tag the origin lacks gives none, and the
 * sync is still OK. */
static void cert_tag_blob_returned(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  fill_req(&req);
  strcpy(req.cert_tag, "cert-tag");
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_non_null(res.cert);
  assert_int_equal(strlen(ORIGIN_CERT), res.cert_len);
  assert_memory_equal(ORIGIN_CERT, res.cert, res.cert_len);
  gitsync_git_res_free(&res);
  assert_null(res.cert);
  assert_int_equal(0, res.cert_len);

  /* A fetch (the second sync) reads it too. */
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_non_null(res.cert);
  assert_memory_equal(ORIGIN_CERT, res.cert, res.cert_len);
  gitsync_git_res_free(&res);

  strcpy(req.cert_tag, "no-such-tag");
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_null(res.cert);
  assert_int_equal(0, res.cert_len);
  gitsync_git_res_free(&res);
}

/** A blob of GITSYNC_CERT_MAX bytes is carried; a 70000-byte one is not,
 * and a warning says it is too large.  (Each a first clone: see the file's
 * comment.) */
static void cert_blob_over_cap_refused(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char *big = malloc(70000);

  (void)state;
  assert_non_null(big);
  memset(big, 'A', 70000);
  fill_req(&req);
  strcpy(req.cert_tag, "cert-tag");

  assert_int_equal(0, origin_tag_blob(origin, "cert-tag", big, GITSYNC_CERT_MAX));
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_non_null(res.cert);
  assert_int_equal(GITSYNC_CERT_MAX, res.cert_len);
  assert_memory_equal(big, res.cert, res.cert_len);
  gitsync_git_res_free(&res);
  assert_null(find_note(GSN_WARNING, 1, 0, "too large"));

  assert_int_equal(0, origin_tag_blob(origin, "cert-tag", big, 70000));
  assert_true((size_t) snprintf(req.repo_path, sizeof(req.repo_path),
                                "%s/checkout2", top) < sizeof(req.repo_path));
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_null(res.cert);
  assert_int_equal(0, res.cert_len);
  assert_non_null(find_note(GSN_WARNING, 1, 1, "too large"));
  assert_non_null(find_note(GSN_WARNING, 1, 1, "cert-tag"));
  gitsync_git_res_free(&res);
  free(big);
}

/* ------------------------------------------------------------------ */
/* An existing checkout: followed, adopted, refused                    */
/* ------------------------------------------------------------------ */

/** GitSync's checkout and a changed origin: it is re-pointed in place,
 * and the operators are told. */
static void repoint_follows_new_origin(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char other[1200], url[600], mark[700];
  const struct note *n;

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);

  snprintf(other, sizeof(other), "%s/other.git", top);
  assert_int_equal(0, origin_make(other, 0));
  assert_int_equal(0, origin_commit(other, "# other\n", NULL, NULL));
  origin_url(other, req.repo_url, sizeof(req.repo_url));
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_string_equal("# other\n", file_in(checkout, "linesync.data"));
  origin_url(other, url, sizeof(url));
  snprintf(mark, sizeof(mark), "cloned %s\n", url);
  assert_string_equal(mark, file_in(checkout, ".git/gitsync-checkout"));
  assert_non_null(n = find_note(GSN_NOTICE, 1, 1, "now follows it"));
  assert_non_null(strstr(n->text, "GitSync: GITSYNC_REPOSITORY changed: the "
                         "checkout "));
}

/** A checkout of the configured origin without GitSync's mark (an older
 * build's, or the operator's) is fetched into and then marked. */
static void unmarked_same_origin_adopted(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char path[1200], mark[700];

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  snprintf(path, sizeof(path), "%s/.git/gitsync-checkout", checkout);
  assert_int_equal(0, unlink(path));

  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
  snprintf(mark, sizeof(mark), "adopted %s\n", req.repo_url);
  assert_string_equal(mark, file_in(checkout, ".git/gitsync-checkout"));
}

/** A checkout of another origin without the mark is someone else's: not
 * touched. */
static void unmarked_other_origin_refused(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char path[1200], other[1200];

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  snprintf(path, sizeof(path), "%s/.git/gitsync-checkout", checkout);
  assert_int_equal(0, unlink(path));

  snprintf(other, sizeof(other), "%s/other.git", top);
  assert_int_equal(0, origin_make(other, 0));
  assert_int_equal(0, origin_commit(other, "# other\n", NULL, NULL));
  origin_url(other, req.repo_url, sizeof(req.repo_url));
  assert_int_equal(GSR_CLONE_ERROR, run(&req, &res));
  assert_non_null(strstr(res.error, "is not a GitSync checkout (a repository "
                         "of another origin); not touched"));
  gitsync_git_res_free(&res);
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
}

/** A file where the checkout goes is refused, not replaced. */
static void file_in_place_refused(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  plant(top, "checkout", "mine\n");
  fill_req(&req);
  assert_int_equal(GSR_CLONE_ERROR, run(&req, &res));
  assert_non_null(strstr(res.error, "exists and is not a directory; not "
                         "touched"));
  gitsync_git_res_free(&res);
  assert_string_equal("mine\n", file_in(top, "checkout"));
}

/** An untracked file where the new commit puts one is moved to the
 * checkout's stash (with everything else untracked), the update applies,
 * the stash count says one, and the log and the operators are told. */
static void untracked_in_the_way_stashed(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);

  plant(checkout, "extra.conf", "the operator's\n");
  assert_int_equal(0, origin_commit(origin, "# test 2\n", "extra.conf",
                                    "the origin's\n"));
  assert_int_equal(GSR_OK, run(&req, &res));
  assert_int_equal(1, res.stash_entries);
  gitsync_git_res_free(&res);
  assert_string_equal("the origin's\n", file_in(checkout, "extra.conf"));
  assert_non_null(find_note(GSN_WARNING, 1, 0, "were moved to its git stash "
                            "-- \"git -C "));
  assert_non_null(find_note(GSN_WARNING, 1, 0, "stash list\" shows them"));
  assert_non_null(find_note(GSN_WARNING, 0, 1, "were moved to its git stash "
                            "-- \"git -C "));
}

/* ------------------------------------------------------------------ */
/* The repair after a sync that did not end OK                         */
/* ------------------------------------------------------------------ */

/** Plant what a killed sync leaves, and what the repair must keep. */
static void plant_debris(void)
{
  char path[1200];

  plant(checkout, ".git/index.lock", "");
  plant(checkout, ".git/refs/heads/main.lock", "");
  snprintf(path, sizeof(path), "%s.clone-abc123", checkout);
  assert_int_equal(0, mkdir(path, 0700));
  plant(path, "half-cloned", "x");
  snprintf(path, sizeof(path), "%s.clone-abc123/.git", checkout);
  assert_int_equal(0, mkdir(path, 0700));
  plant(path, "HEAD", "ref: refs/heads/main\n");
  snprintf(path, sizeof(path), "%s.keep", checkout);
  assert_int_equal(0, mkdir(path, 0700));
  plant(path, "mine", "keep\n");
}

/** The lock files under .git and the <checkout>.clone-* directory go;
 * a sibling of another name, a file or a link named like a clone
 * directory, and the rest of .git stay; a sync afterwards is OK. */
static void repair_removes_locks_and_clone_dirs(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char path[1200], elsewhere[1200];

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  plant_debris();
  plant(top, "checkout.clone-notadir", "a file\n");
  snprintf(elsewhere, sizeof(elsewhere), "%s/elsewhere", top);
  assert_int_equal(0, mkdir(elsewhere, 0700));
  plant(elsewhere, "theirs", "keep\n");
  snprintf(path, sizeof(path), "%s.clone-link", checkout);
  assert_int_equal(0, symlink(elsewhere, path));

  nnotes = 0;
  assert_int_equal(3, gitsync_git_repair(checkout, &hooks));
  /* Each removal is logged, saying what it was and giving no cause: the
   * repair also runs at a process's first sync and after a failed one. */
  assert_non_null(find_note(GSN_INFO, 1, 0, "the repair removed the lock file"));
  assert_non_null(find_note(GSN_INFO, 1, 0, "index.lock"));
  assert_non_null(find_note(GSN_INFO, 1, 0, "the repair removed the clone directory"));
  no_note_says("did not finish");
  no_note_says("left by");
  assert_false(exists("%s%s", checkout, "/.git/index.lock"));
  assert_false(exists("%s%s", checkout, "/.git/refs/heads/main.lock"));
  assert_false(exists("%s%s", checkout, ".clone-abc123"));
  assert_string_equal("keep\n", file_in(top, "checkout.keep/mine"));
  assert_string_equal("a file\n", file_in(top, "checkout.clone-notadir"));
  assert_true(exists("%s%s", checkout, ".clone-link"));
  assert_string_equal("keep\n", file_in(elsewhere, "theirs"));
  assert_true(exists("%s%s", checkout, "/.git/HEAD"));
  assert_true(exists("%s%s", checkout, "/.git/gitsync-checkout"));
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));

  /* Nothing left to repair. */
  assert_int_equal(0, gitsync_git_repair(checkout, &hooks));

  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
}

/** With the request's repair flag the sync repairs first. */
static void repair_flag_repairs_first(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  plant_debris();

  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  req.repair = 1;
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
  assert_false(exists("%s%s", checkout, "/.git/index.lock"));
  assert_false(exists("%s%s", checkout, ".clone-abc123"));
  assert_true(exists("%s%s", checkout, ".keep"));
}

/** A checkout synced once, the origin a commit ahead, and the request
 * asking for the repair: what each repair-failure case starts from. */
static void synced_and_repair_owed(struct gitsync_req *req)
{
  struct gitsync_res res;

  fill_req(req);
  assert_int_equal(GSR_OK, run(req, &res));
  gitsync_git_res_free(&res);
  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  req->repair = 1;
  nnotes = 0;
}

/** A lock file the repair cannot remove fails the sync, before the
 * fetch: the server keeps the repair owed and the next sync tries again.
 * The lock is in a directory the server's user cannot write, one the
 * fetch never needs, so without the check the sync would go on and end
 * OK, and the repair be forgotten.  Root can remove it: skipped as
 * root. */
static void repair_lock_that_stays_fails_the_sync(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char hooksdir[1200];

  (void)state;
  if (geteuid() == 0)
    skip();                     /* permissions do not hold root */
  synced_and_repair_owed(&req);
  snprintf(hooksdir, sizeof(hooksdir), "%s/.git/hooks", checkout);
  plant(hooksdir, "stale.lock", "");
  assert_int_equal(0, chmod(hooksdir, 0500));

  assert_int_equal(GSR_CHECKOUT_ERROR, gitsync_git_sync(&req, &hooks, &res));
  assert_int_equal(GSR_CHECKOUT_ERROR, res.status);
  assert_non_null(strstr(res.error, "cannot repair"));
  assert_non_null(strstr(res.error, "a lock file under its .git may stay"));
  assert_null(strstr(res.error, "did not finish"));
  assert_non_null(find_note(GSN_WARNING, 1, 1, "stale.lock"));
  assert_non_null(find_note(GSN_WARNING, 1, 1, "Permission denied"));
  no_note_says("did not finish");
  gitsync_git_res_free(&res);
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
  assert_true(exists("%s%s", hooksdir, "/stale.lock"));
  assert_int_equal(0, chmod(hooksdir, 0700));

  /* Writable again: the next sync repairs and syncs. */
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_false(exists("%s%s", hooksdir, "/stale.lock"));
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
}

/** A "*.lock" the repair cannot look at (fstatat() fails: its directory
 * can be read but not searched) counts as a lock that stays: the sync
 * fails before the fetch, as for one it cannot remove.  Root can look:
 * skipped as root. */
static void repair_lock_it_cannot_look_at_fails_the_sync(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char hooksdir[1200];

  (void)state;
  if (geteuid() == 0)
    skip();                     /* permissions do not hold root */
  synced_and_repair_owed(&req);
  snprintf(hooksdir, sizeof(hooksdir), "%s/.git/hooks", checkout);
  plant(hooksdir, "stale.lock", "");
  assert_int_equal(0, chmod(hooksdir, 0600));

  assert_int_equal(GSR_CHECKOUT_ERROR, gitsync_git_sync(&req, &hooks, &res));
  assert_non_null(strstr(res.error, "cannot repair"));
  assert_non_null(find_note(GSN_WARNING, 1, 1, "stale.lock"));
  assert_non_null(find_note(GSN_WARNING, 1, 1, "Permission denied"));
  gitsync_git_res_free(&res);
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
  assert_int_equal(0, chmod(hooksdir, 0700));
  assert_true(exists("%s%s", hooksdir, "/stale.lock"));

  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_false(exists("%s%s", hooksdir, "/stale.lock"));
}

/** A clone directory the repair cannot remove never fails the sync (a
 * first clone's mkdtemp() picks a fresh name): a WARNING to the log only,
 * naming it and the error, and the sync goes on.  Root can remove it:
 * skipped as root. */
static void repair_clone_dir_that_stays_lets_the_sync_go_on(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  const struct note *n;
  char clone[1200], ro[1300];

  (void)state;
  if (geteuid() == 0)
    skip();                     /* permissions do not hold root */
  synced_and_repair_owed(&req);
  snprintf(clone, sizeof(clone), "%s.clone-ro1234", checkout);
  assert_int_equal(0, mkdir(clone, 0700));
  snprintf(ro, sizeof(ro), "%s/sub", clone);
  assert_int_equal(0, mkdir(ro, 0700));
  plant(ro, "f", "x");
  assert_int_equal(0, chmod(ro, 0500));

  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
  assert_true(exists("%s%s", clone, "/sub/f"));
  assert_non_null(n = find_note(GSN_WARNING, 1, 0, "checkout.clone-ro1234"));
  assert_int_equal(GSN_LOG_ONLY, n->tell);
  assert_non_null(strstr(n->text, "Permission denied"));
  no_note_says("did not finish");

  /* Removable again: the next repair takes it. */
  assert_int_equal(0, chmod(ro, 0700));
  assert_int_equal(1, gitsync_git_repair(checkout, &hooks));
  assert_false(exists("%s%s", clone, ""));
}

/** A checkout's parent the server's user can search but not list (as a
 * root-owned 0711 one is to it): the repair cannot look for clone
 * directories there, which never fails the sync -- a WARNING to the log
 * only, naming the directory and the error, and the sync goes on.  Root
 * can list it: skipped as root. */
static void repair_unlistable_parent_lets_the_sync_go_on(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  const struct note *n;

  (void)state;
  if (geteuid() == 0)
    skip();                     /* permissions do not hold root */
  synced_and_repair_owed(&req);
  plant(checkout, ".git/index.lock", "");
  assert_int_equal(0, chmod(top, 0311));

  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_int_equal(0, chmod(top, 0700));
  assert_string_equal("# test 2\n", file_in(checkout, "linesync.data"));
  assert_false(exists("%s%s", checkout, "/.git/index.lock"));
  assert_non_null(n = find_note(GSN_WARNING, 1, 0, "clone directories"));
  assert_int_equal(GSN_LOG_ONLY, n->tell);
  assert_non_null(strstr(n->text, top));
  assert_non_null(strstr(n->text, "Permission denied"));
}

/** A directory beside the test's checkout, holding the file \a file with
 * \a content: what a link points at, which must survive. */
static void outside_dir(char *path, size_t len, const char *name,
                        const char *file, const char *content)
{
  assert_true((size_t) snprintf(path, len, "%s/%s", top, name) < len);
  assert_int_equal(0, mkdir(path, 0700));
  plant(path, file, content);
}

/** A "<checkout>.clone-*" entry that is a symbolic link to a directory:
 * not followed, the directory and its file survive, and the link itself
 * is left (it is not a directory of GitSync's). */
static void repair_leaves_a_linked_clone_name(void **state)
{
  char out[1200], link[1200];

  (void)state;
  outside_dir(out, sizeof(out), "outside", "theirs", "keep\n");
  snprintf(link, sizeof(link), "%s.clone-lnk123", checkout);
  assert_int_equal(0, symlink(out, link));
  assert_int_equal(0, gitsync_git_repair(checkout, &hooks));
  assert_string_equal("keep\n", file_in(out, "theirs"));
  assert_true(exists("%s%s", link, ""));
  assert_non_null(find_note(GSN_DEBUG, 1, 0, "left"));
}

/** A clone directory holding links to a directory and a file outside it:
 * the links are unlinked, never followed; what they point at survives;
 * the tree is removed. */
static void repair_never_follows_a_link_in_a_clone_dir(void **state)
{
  char out[1200], precious[1200], clone[1200], sub[1300], link[1400];

  (void)state;
  outside_dir(out, sizeof(out), "outside", "theirs", "keep\n");
  plant(top, "precious", "mine\n");
  snprintf(precious, sizeof(precious), "%s/precious", top);
  snprintf(clone, sizeof(clone), "%s.clone-in4567", checkout);
  assert_int_equal(0, mkdir(clone, 0700));
  snprintf(link, sizeof(link), "%s/escape", clone);
  assert_int_equal(0, symlink(out, link));
  snprintf(sub, sizeof(sub), "%s/sub", clone);
  assert_int_equal(0, mkdir(sub, 0700));
  snprintf(link, sizeof(link), "%s/escape-file", sub);
  assert_int_equal(0, symlink(precious, link));
  snprintf(link, sizeof(link), "%s/dangling", sub);
  assert_int_equal(0, symlink("/nonexistent/x", link));

  assert_int_equal(1, gitsync_git_repair(checkout, &hooks));
  assert_false(exists("%s%s", clone, ""));
  assert_string_equal("keep\n", file_in(top, "outside/theirs"));
  assert_string_equal("mine\n", file_in(top, "precious"));
}

/** Under .git: a "*.lock" that is a link to a file outside is unlinked
 * itself, the file survives; a directory link is not walked into (the
 * lock file it leads to survives); a "*.lock" that is neither a regular
 * file nor a link (a FIFO) is left. */
static void repair_never_follows_a_link_under_git(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  char out[1200], link[1200], fifo[1200];

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  plant(top, "precious", "mine\n");
  outside_dir(out, sizeof(out), "outside", "x.lock", "theirs\n");
  snprintf(link, sizeof(link), "%s/.git/index.lock", checkout);
  snprintf(fifo, sizeof(fifo), "%s/precious", top);
  assert_int_equal(0, symlink(fifo, link));
  snprintf(link, sizeof(link), "%s/.git/refs/linked", checkout);
  assert_int_equal(0, symlink(out, link));
  snprintf(fifo, sizeof(fifo), "%s/.git/odd.lock", checkout);
  assert_int_equal(0, mkfifo(fifo, 0600));

  assert_int_equal(1, gitsync_git_repair(checkout, &hooks));
  assert_false(exists("%s%s", checkout, "/.git/index.lock"));
  assert_string_equal("mine\n", file_in(top, "precious"));
  assert_true(exists("%s%s", checkout, "/.git/refs/linked"));
  assert_string_equal("theirs\n", file_in(out, "x.lock"));
  assert_true(exists("%s%s", checkout, "/.git/odd.lock"));
  assert_int_equal(0, unlink(fifo));
}

/** The repair takes a "<checkout>.clone-*" entry only when it is a
 * directory the server's user owns (one another local user owns, in a
 * parent others can write, is left).  A foreign owner cannot be made
 * without root: the predicate is tested alone. */
static void clone_dir_ours_predicate(void **state)
{
  struct stat st;

  (void)state;
  memset(&st, 0, sizeof(st));
  st.st_mode = S_IFDIR | 0700;
  st.st_uid = 1000;
  assert_true(gitsync_git_clone_dir_ours(&st, 1000));
  assert_false(gitsync_git_clone_dir_ours(&st, 1001));
  assert_false(gitsync_git_clone_dir_ours(&st, 0));
  st.st_uid = 0;
  assert_false(gitsync_git_clone_dir_ours(&st, 1000));
  st.st_uid = 1000;
  st.st_mode = S_IFLNK | 0777;
  assert_false(gitsync_git_clone_dir_ours(&st, 1000));
  st.st_mode = S_IFREG | 0600;
  assert_false(gitsync_git_clone_dir_ours(&st, 1000));
  st.st_mode = S_IFIFO | 0600;
  assert_false(gitsync_git_clone_dir_ours(&st, 1000));
}

/** The race the descriptors close, made to happen: the entry the repair
 * looked at is replaced before it is removed -- by another directory, or
 * by a link to one.  Nothing of the replacement is touched.  Unswapped,
 * the same call removes the tree. */
static void remove_dir_at_refuses_a_swapped_entry(void **state)
{
  static const char name[] = "checkout.clone-swap01";
  char a[1200], moved[1200], moved2[1200], out[1200];
  struct stat st;
  int dfd;

  (void)state;
  outside_dir(out, sizeof(out), "outside", "theirs", "keep\n");
  dfd = open(top, O_RDONLY | O_DIRECTORY);
  assert_true(dfd >= 0);
  snprintf(a, sizeof(a), "%s/%s", top, name);
  snprintf(moved, sizeof(moved), "%s/moved", top);
  snprintf(moved2, sizeof(moved2), "%s/moved2", top);

  /* Looked at, then swapped for another directory: left alone. */
  assert_int_equal(0, mkdir(a, 0700));
  plant(a, "first", "x\n");
  assert_int_equal(0, fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW));
  assert_int_equal(0, rename(a, moved));
  assert_int_equal(0, mkdir(a, 0700));
  plant(a, "other", "keep\n");
  assert_int_equal(-1, gitsync_git_remove_dir_at(dfd, name, &st, a, &hooks));
  assert_string_equal("keep\n", file_in(a, "other"));
  assert_string_equal("x\n", file_in(moved, "first"));

  /* Looked at, then swapped for a link to a directory: not followed. */
  assert_int_equal(0, fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW));
  assert_int_equal(0, rename(a, moved2));
  assert_int_equal(0, symlink(out, a));
  assert_int_equal(-1, gitsync_git_remove_dir_at(dfd, name, &st, a, &hooks));
  assert_string_equal("keep\n", file_in(out, "theirs"));
  assert_true(exists("%s%s", a, ""));
  assert_int_equal(0, unlink(a));

  /* The directory looked at, unswapped: removed, with what is in it. */
  assert_int_equal(0, rename(moved2, a));
  assert_int_equal(0, fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW));
  assert_int_equal(0, gitsync_git_remove_dir_at(dfd, name, &st, a, &hooks));
  assert_false(exists("%s%s", a, ""));
  close(dfd);
}

/** A first clone killed before its rename leaves only the clone
 * directory: the repair removes it, and there is no checkout to look in. */
static void repair_without_checkout(void **state)
{
  char path[1200];

  (void)state;
  snprintf(path, sizeof(path), "%s.clone-Zz9xQ1", checkout);
  assert_int_equal(0, mkdir(path, 0700));
  assert_int_equal(1, gitsync_git_repair(checkout, &hooks));
  assert_false(exists("%s%s", path, ""));
}

/** Without the repair, the lock a killed sync left fails every sync:
 * why the repair is needed. */
static void stale_lock_without_repair_fails(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  fill_req(&req);
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  plant(checkout, ".git/index.lock", "");

  assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
  assert_int_equal(GSR_CHECKOUT_ERROR, run(&req, &res));
  assert_non_null(strstr(res.error, "locked"));
  gitsync_git_res_free(&res);
  assert_string_equal(ORIGIN_DATA, file_in(checkout, "linesync.data"));
}

/* ------------------------------------------------------------------ */
/* Phases, the URL's host, the CA file                                 */
/* ------------------------------------------------------------------ */

/** "connecting" first (no host for a file:// URL), "checkout" last, for
 * a first clone and for a fetch. */
static void phases_reported(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;
  int i, round;

  (void)state;
  fill_req(&req);
  for (round = 0; round < 2; round++) {
    nphases = 0;
    if (round)
      assert_int_equal(0, origin_commit(origin, "# test 2\n", NULL, NULL));
    assert_int_equal(GSR_OK, run(&req, &res));
    gitsync_git_res_free(&res);
    assert_true(nphases >= 2);
    assert_string_equal("connecting", phases[0]);
    assert_string_equal("", wheres[0]);
    assert_string_equal("checkout", phases[nphases - 1]);
    for (i = 0; i < nphases; i++)
      assert_true(!strcmp(phases[i], "connecting")
                  || !strcmp(phases[i], "fetching")
                  || !strcmp(phases[i], "checkout"));
  }
}

static const char *where(const char *url)
{
  static char buf[128];

  if (gitsync_git_remote_where(url, buf, sizeof(buf)) != 0)
    return NULL;
  return buf;
}

/** Host and port of each URL form; a URL that names no remote host is
 * not parsed. */
static void remote_where_parses(void **state)
{
  char small[8];

  (void)state;
  assert_string_equal("h.example:2222", where("ssh://git@h.example:2222/x.git"));
  assert_string_equal("h.example:22", where("git@h.example:x.git"));
  assert_string_equal("h.example:443", where("https://h.example/x.git"));
  assert_null(where("file:///tmp/x"));

  assert_string_equal("h.example:22", where("ssh://h.example/x.git"));
  assert_string_equal("h.example:22", where("ssh://git@h.example/x.git"));
  assert_string_equal("h.example:22", where("git+ssh://git@h.example/x"));
  assert_string_equal("h.example:22", where("h.example:x.git"));
  assert_string_equal("h.example:22", where("git@h.example:/srv/x.git"));
  assert_string_equal("h.example:8443", where("https://u:p@h.example:8443/x"));
  assert_string_equal("h.example:80", where("http://h.example/x.git"));
  assert_string_equal("h.example:9418", where("git://h.example/x.git"));
  assert_string_equal("h.example:443", where("https://h.example"));
  assert_string_equal("[::1]:2222", where("ssh://git@[::1]:2222/x.git"));
  assert_string_equal("[2001:db8::1]:22", where("git@[2001:db8::1]:x.git"));
  assert_null(where("/srv/git/x.git"));
  assert_null(where("./x.git"));
  assert_null(where("x.git"));
  assert_null(where("ftp://h.example/x.git"));
  assert_null(where("ssh:///x.git"));
  assert_null(where(""));
  assert_int_equal(-1, gitsync_git_remote_where("https://h.example/x", small,
                                                sizeof(small)));
}

/** The URLs whose sync offers the SSH key (the server makes a missing
 * one first): ssh://, its two other spellings, and scp-style; never an
 * https://, http://, git:// or file:// one, or a local path. */
static void url_is_ssh_decides(void **state)
{
  (void)state;
  assert_true(gitsync_git_url_is_ssh("ssh://git@h.example/x.git"));
  assert_true(gitsync_git_url_is_ssh("ssh://h.example:2222/x.git"));
  assert_true(gitsync_git_url_is_ssh("git+ssh://git@h.example/x"));
  assert_true(gitsync_git_url_is_ssh("ssh+git://git@h.example/x"));
  assert_true(gitsync_git_url_is_ssh("git@h.example:org/x.git"));
  assert_true(gitsync_git_url_is_ssh("git@h.example:/srv/x.git"));
  assert_true(gitsync_git_url_is_ssh("h.example:x.git"));
  assert_true(gitsync_git_url_is_ssh("git@[2001:db8::1]:x.git"));

  assert_false(gitsync_git_url_is_ssh("https://h.example/x.git"));
  assert_false(gitsync_git_url_is_ssh("https://git@h.example:8443/x"));
  assert_false(gitsync_git_url_is_ssh("http://h.example/x.git"));
  assert_false(gitsync_git_url_is_ssh("git://h.example/x.git"));
  assert_false(gitsync_git_url_is_ssh("file:///tmp/x"));
  assert_false(gitsync_git_url_is_ssh("ftp://h.example/x.git"));
  assert_false(gitsync_git_url_is_ssh("/srv/git/x.git"));
  assert_false(gitsync_git_url_is_ssh("./x:y.git"));
  assert_false(gitsync_git_url_is_ssh("/srv/a:b"));
  assert_false(gitsync_git_url_is_ssh("x.git"));
  assert_false(gitsync_git_url_is_ssh(":x.git"));
  assert_false(gitsync_git_url_is_ssh(""));
  assert_false(gitsync_git_url_is_ssh(NULL));
}

/** A CA file libgit2 cannot load is said, to the log and the operators,
 * and the sync goes on. */
static void ca_file_unloadable_noted(void **state)
{
  struct gitsync_req req;
  struct gitsync_res res;

  (void)state;
  fill_req(&req);
  assert_true((size_t) snprintf(req.ca_file, sizeof(req.ca_file),
                                "%s/no-such-ca.pem", top) < sizeof(req.ca_file));
  assert_int_equal(GSR_OK, run(&req, &res));
  gitsync_git_res_free(&res);
  assert_non_null(find_note(GSN_WARNING, 1, 1, "GitSync: cannot load the CA "
                            "file "));
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(first_clone_makes_checkout, setup, teardown),
    cmocka_unit_test_setup_teardown(first_clone_into_empty_directory, setup, teardown),
    cmocka_unit_test_setup_teardown(fetch_resets_to_new_commit, setup, teardown),
    cmocka_unit_test_setup_teardown(missing_branch_fails, setup, teardown),
    cmocka_unit_test_setup_teardown(missing_branch_first_clone_fails, setup, teardown),
    cmocka_unit_test_setup_teardown(cert_tag_blob_returned, setup_tagged, teardown),
    cmocka_unit_test_setup_teardown(cert_blob_over_cap_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(repoint_follows_new_origin, setup, teardown),
    cmocka_unit_test_setup_teardown(unmarked_same_origin_adopted, setup, teardown),
    cmocka_unit_test_setup_teardown(unmarked_other_origin_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(file_in_place_refused, setup, teardown),
    cmocka_unit_test_setup_teardown(untracked_in_the_way_stashed, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_removes_locks_and_clone_dirs, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_flag_repairs_first, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_lock_that_stays_fails_the_sync, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_lock_it_cannot_look_at_fails_the_sync, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_clone_dir_that_stays_lets_the_sync_go_on, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_unlistable_parent_lets_the_sync_go_on, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_leaves_a_linked_clone_name, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_never_follows_a_link_in_a_clone_dir, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_never_follows_a_link_under_git, setup, teardown),
    cmocka_unit_test(clone_dir_ours_predicate),
    cmocka_unit_test_setup_teardown(remove_dir_at_refuses_a_swapped_entry, setup, teardown),
    cmocka_unit_test_setup_teardown(repair_without_checkout, setup, teardown),
    cmocka_unit_test_setup_teardown(stale_lock_without_repair_fails, setup, teardown),
    cmocka_unit_test_setup_teardown(phases_reported, setup, teardown),
    cmocka_unit_test(remote_where_parses),
    cmocka_unit_test(url_is_ssh_decides),
    cmocka_unit_test_setup_teardown(ca_file_unloadable_noted, setup, teardown),
  };
  int ret;

  git_libgit2_init();
  ret = cmocka_run_group_tests(tests, NULL, NULL);
  git_libgit2_shutdown();
  return ret;
}

#else /* !USE_LIBGIT2 */

int main(void)
{
  printf("gitsync_git_cmocka: GitSync not built (no libgit2), nothing to test\n");
  return 0;
}

#endif /* USE_LIBGIT2 */
