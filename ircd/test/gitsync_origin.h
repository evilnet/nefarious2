/*
 * gitsync_origin.h - a GitSync origin for the tests: a bare repository
 * made with libgit2 that a sync reads over file://
 *
 * origin_make() makes it: one commit on branch main holding linesync.data
 * ("# test\n"), HEAD at main, and when asked a lightweight tag cert-tag
 * pointing at a blob that holds ORIGIN_CERT.  origin_commit() adds a
 * commit on main, origin_tag_blob() points a lightweight tag at a blob of
 * any bytes.  The suites call git_libgit2_init() first.  Every function
 * returns 0, or -1 with libgit2's message on stderr.
 *
 * The tag is asked for, not made always: libgit2's file:// transport
 * (seen with 1.9) fails a fetch that has anything to download into a
 * checkout holding a ref to a blob ("object is not a committish"), where
 * git's own fetch does not.  A first clone brings the tag without
 * trouble, and so does a fetch with nothing new.  A test that fetches a
 * new commit uses an origin without the tag.
 */
#ifndef INCLUDED_gitsync_origin_h
#define INCLUDED_gitsync_origin_h

#include <stddef.h>

/** What linesync.data holds in the first commit. */
#define ORIGIN_DATA "# test\n"

/** What the blob tagged cert-tag holds. */
#define ORIGIN_CERT "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"

/** Make the origin, a bare repository, at \a dir (made, with any missing
 * parent): the first commit on main, and the tag cert-tag when
 * \a cert_tag is non-zero. */
extern int origin_make(const char *dir, int cert_tag);

/** Add a commit on main whose tree is linesync.data = \a data, plus the
 * file \a extra (a name at the top of the tree) holding \a extra_data
 * when \a extra is not NULL. */
extern int origin_commit(const char *dir, const char *data, const char *extra,
                         const char *extra_data);

/** Point the lightweight tag \a tag at a new blob of the \a len bytes at
 * \a bytes, replacing the tag if it exists. */
extern int origin_tag_blob(const char *dir, const char *tag, const char *bytes,
                           size_t len);

/** The commit main points at, as 40 hex digits, into \a hex (at least 41
 * bytes). */
extern int origin_head(const char *dir, char *hex, size_t len);

/** "file://" and \a dir, into \a buf. */
extern void origin_url(const char *dir, char *buf, size_t len);

#endif /* INCLUDED_gitsync_origin_h */
