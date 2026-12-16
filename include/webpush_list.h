/*
 * webpush_list.h - helpers for WEBPUSH LIST and for UNREGISTER by id.
 *
 * A user lists the push subscriptions held for their account with
 * WEBPUSH LIST and removes one without knowing its endpoint URL with
 * WEBPUSH UNREGISTER <id>.
 * The id is the one the store already keys a subscription by: the first
 * 16 hex characters of the SHA-256 of its endpoint (webpush_store.c
 * builds its keys with webpush_sub_id), so it is stable for as long as
 * the subscription exists and the same on every server.
 *
 * No ircd dependencies (libcrypto only); unit-tested in
 * ircd/test/webpush_list_cmocka.c.
 */
#ifndef INCLUDED_webpush_list_h
#define INCLUDED_webpush_list_h

#include <stddef.h>

/** Length of a subscription id in hex characters. */
#define WEBPUSH_SUB_ID_LEN 16

/** Write the id of `endpoint` (WEBPUSH_SUB_ID_LEN lowercase hex chars and
 * a NUL) into `out`, which holds at least WEBPUSH_SUB_ID_LEN + 1 bytes.
 * Returns 0, or -1 (out left empty) when endpoint is NULL or the digest
 * fails. */
int webpush_sub_id(const char *endpoint, char *out);

/** 1 when `s` has the shape of a subscription id: exactly
 * WEBPUSH_SUB_ID_LEN hex digits (either case), else 0.  An endpoint URL
 * never has this shape, so UNREGISTER can tell the two apart. */
int webpush_sub_id_syntax(const char *s);

/** 1 when `s` may be stored as one field of a subscription record and
 * sent as one parameter of a WP R / WP B line, else 0: nonempty, free of
 * the record's '|' separator and of any byte at or below a space, and
 * not starting with ':'.  A '|' in a client's keys (or a peer's) would
 * shift the fields after it in the record -- the arming time included,
 * which decides when the record expires; a space would do the same to
 * the parameters of the line the peers get ("auth=B 1" put 1 where they
 * read the arming time), and a leading ':' would take the rest of that
 * line as one parameter. */
int webpush_record_field_ok(const char *s);

/** Copy a stored record's endpoint (its first `|`-separated field) into
 * `out`.  Returns 0, or -1 when the record is NULL, the field is empty
 * or it does not fit in `outsz` (out left empty). */
int webpush_record_endpoint(const char *stored, char *out, size_t outsz);

#endif /* INCLUDED_webpush_list_h */
