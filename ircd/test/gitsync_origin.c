/*
 * gitsync_origin.c - a GitSync origin for the tests: a bare repository
 * made with libgit2 that a sync reads over file:// (see gitsync_origin.h)
 */
#include "config.h"

#ifdef USE_LIBGIT2

#include "gitsync_origin.h"

#include <git2.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/** Say what libgit2 said about the call that failed, and fail. */
static int
origin_fail(const char *what)
{
  const git_error *e = git_error_last();

  fprintf(stderr, "gitsync_origin: %s: %s\n", what,
          e && e->message ? e->message : "unknown error");
  return -1;
}

/** A blob of \a len bytes at \a bytes in \a repo. */
static int
origin_blob(git_repository *repo, const char *bytes, size_t len, git_oid *oid)
{
  if (git_blob_create_from_buffer(oid, repo, bytes, len) < 0)
    return origin_fail("git_blob_create_from_buffer");
  return 0;
}

/** Commit, on main, a tree of linesync.data and the optional \a extra. */
static int
origin_commit_in(git_repository *repo, const char *data, const char *extra,
                 const char *extra_data)
{
  git_treebuilder *tb = NULL;
  git_tree *tree = NULL;
  git_signature *sig = NULL;
  git_commit *parent = NULL;
  const git_commit *parents[1] = { NULL };
  git_oid blob, tree_oid, parent_oid, commit_oid;
  int ret = -1;

  if (origin_blob(repo, data, strlen(data), &blob))
    return -1;
  if (git_treebuilder_new(&tb, repo, NULL) < 0
      || git_treebuilder_insert(NULL, tb, "linesync.data", &blob,
                                GIT_FILEMODE_BLOB) < 0) {
    origin_fail("git_treebuilder");
    goto done;
  }
  if (extra) {
    if (origin_blob(repo, extra_data, strlen(extra_data), &blob))
      goto done;
    if (git_treebuilder_insert(NULL, tb, extra, &blob, GIT_FILEMODE_BLOB) < 0) {
      origin_fail("git_treebuilder_insert");
      goto done;
    }
  }
  if (git_treebuilder_write(&tree_oid, tb) < 0
      || git_tree_lookup(&tree, repo, &tree_oid) < 0) {
    origin_fail("git_treebuilder_write");
    goto done;
  }
  /* A fixed author: the user's git configuration is not read. */
  if (git_signature_new(&sig, "GitSync test", "gitsync-test@example.invalid",
                        time(NULL), 0) < 0) {
    origin_fail("git_signature_new");
    goto done;
  }
  if (git_reference_name_to_id(&parent_oid, repo, "refs/heads/main") == 0) {
    if (git_commit_lookup(&parent, repo, &parent_oid) < 0) {
      origin_fail("git_commit_lookup");
      goto done;
    }
    parents[0] = parent;
  }
  if (git_commit_create(&commit_oid, repo, "refs/heads/main", sig, sig, NULL,
                        parent ? "next" : "first", tree, parent ? 1 : 0,
                        parents) < 0) {
    origin_fail("git_commit_create");
    goto done;
  }
  ret = 0;
done:
  git_commit_free(parent);
  git_signature_free(sig);
  git_tree_free(tree);
  git_treebuilder_free(tb);
  return ret;
}

/** Point the lightweight tag \a tag in \a repo at a blob of \a bytes. */
static int
origin_tag_blob_in(git_repository *repo, const char *tag, const char *bytes,
                   size_t len)
{
  git_object *obj = NULL;
  git_oid blob, tag_oid;
  int ret = 0;

  if (origin_blob(repo, bytes, len, &blob))
    return -1;
  if (git_object_lookup(&obj, repo, &blob, GIT_OBJECT_BLOB) < 0)
    return origin_fail("git_object_lookup");
  if (git_tag_create_lightweight(&tag_oid, repo, tag, obj, 1) < 0)
    ret = origin_fail("git_tag_create_lightweight");
  git_object_free(obj);
  return ret;
}

int
origin_make(const char *dir, int cert_tag)
{
  git_repository_init_options opts;
  git_repository *repo = NULL;
  int ret;

  git_repository_init_options_init(&opts, GIT_REPOSITORY_INIT_OPTIONS_VERSION);
  opts.flags = GIT_REPOSITORY_INIT_BARE | GIT_REPOSITORY_INIT_MKPATH
    | GIT_REPOSITORY_INIT_MKDIR;
  opts.initial_head = "main";
  if (git_repository_init_ext(&repo, dir, &opts) < 0)
    return origin_fail("git_repository_init_ext");
  ret = origin_commit_in(repo, ORIGIN_DATA, NULL, NULL);
  if (ret == 0 && cert_tag)
    ret = origin_tag_blob_in(repo, "cert-tag", ORIGIN_CERT,
                             strlen(ORIGIN_CERT));
  git_repository_free(repo);
  return ret;
}

int
origin_commit(const char *dir, const char *data, const char *extra,
              const char *extra_data)
{
  git_repository *repo = NULL;
  int ret;

  if (git_repository_open_bare(&repo, dir) < 0)
    return origin_fail("git_repository_open_bare");
  ret = origin_commit_in(repo, data, extra, extra_data);
  git_repository_free(repo);
  return ret;
}

int
origin_tag_blob(const char *dir, const char *tag, const char *bytes,
                size_t len)
{
  git_repository *repo = NULL;
  int ret;

  if (git_repository_open_bare(&repo, dir) < 0)
    return origin_fail("git_repository_open_bare");
  ret = origin_tag_blob_in(repo, tag, bytes, len);
  git_repository_free(repo);
  return ret;
}

int
origin_head(const char *dir, char *hex, size_t len)
{
  git_repository *repo = NULL;
  git_oid oid;
  int ret = 0;

  if (git_repository_open_bare(&repo, dir) < 0)
    return origin_fail("git_repository_open_bare");
  if (git_reference_name_to_id(&oid, repo, "refs/heads/main") < 0)
    ret = origin_fail("git_reference_name_to_id");
  else
    git_oid_tostr(hex, len, &oid);
  git_repository_free(repo);
  return ret;
}

void
origin_url(const char *dir, char *buf, size_t len)
{
  snprintf(buf, len, "file://%s", dir);
}

#endif /* USE_LIBGIT2 */
