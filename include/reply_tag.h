/** @file
 * @brief One more server tag on a reply's tag region (pure: no ircd deps).
 */
#ifndef INCLUDED_reply_tag_h
#define INCLUDED_reply_tag_h

#include <stddef.h>

/** The tag a LIST row carries the channel's avatar in: the value of the
 * channel's public draft/metadata-2 `avatar` key, for a client subscribed
 * to that key (m_metadata.c metadata_list_avatar()). */
#define LIST_AVATAR_TAG "evilnet.github.io/avatar"

/** Add the tag @a name=@a value to a reply's tag region.
 *
 * @a tags is the region the reply already carries -- "@batch=1;time=... ",
 * with its trailing space -- or NULL for none.  The result is that region
 * with the tag at its end ("@batch=1;time=...;name=value "), or a region
 * of the one tag ("@name=value ").  The value is escaped per the IRCv3
 * message-tags spec.  The tag goes in whole or not at all.
 *
 * @param[out] out Buffer for the new region.
 * @param[in] outlen Size of @a out.
 * @param[in] tags Region to extend, trailing space included, or NULL.
 * @param[in] name Tag name (no '=', ';' or space).
 * @param[in] value Tag value, unescaped.
 * @return @a out, or NULL when there is nothing to add (no name, no or an
 *   empty value, a malformed @a tags) or it does not fit: the caller then
 *   sends @a tags as they were.
 */
extern char *reply_tag_add(char *out, size_t outlen, const char *tags,
                           const char *name, const char *value);

#endif /* INCLUDED_reply_tag_h */
