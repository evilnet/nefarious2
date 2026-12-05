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

/** The channel's draft/metadata-2 key the tag carries. */
#define LIST_AVATAR_KEY "avatar"

/** Who a LIST's rows carry the avatar tag to, as plain values
 * (m_metadata.c metadata_list_avatar() fills them in). */
struct ListAvatarFor {
  int setting;        /**< The LIST_AVATAR_TAG feature is on. */
  int local_user;     /**< The LIST is a local user's. */
  int takes_tags;     /**< message-tags is offered and on for this
                           connection. */
  int metadata_aware; /**< A metadata capability is offered and the client
                           is metadata-aware (MetadataAware()): what the
                           JOIN path asks. */
  int subscribed;     /**< The client is subscribed to LIST_AVATAR_KEY. */
};

/** Whether a LIST's rows carry the avatar tag to a client at all: the
 * setting is on, and the client is a local user that takes tags, is
 * metadata-aware and is subscribed to the key.
 * @param[in] who The client, as plain values (NULL: no).
 * @return Non-zero for yes.
 */
extern int list_avatar_wanted(const struct ListAvatarFor *who);

/** The value a row carries, for a client list_avatar_wanted() says yes
 * to: a public value only (the tag has no visibility of its own, and a
 * JOIN sends no private key either), and only when the client may read
 * the key -- the check METADATA GET applies to a channel key
 * (metadata_channel_key_viewable()).
 * @param[in] viewable The client may read the channel's key.
 * @param[in] is_public The key is public.
 * @param[in] value The key's value.
 * @return @a value, or NULL for no tag (also for a NULL or empty value).
 */
extern const char *list_avatar_value(int viewable, int is_public,
                                     const char *value);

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
