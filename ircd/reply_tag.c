/** @file
 * @brief One more server tag on a reply's tag region (pure: no ircd deps).
 *
 * send_reply_tag() (ircd_reply.c) builds the region a numeric carries with
 * this; ircd/test/reply_tag_cmocka.c pins what goes on the wire.  Also who
 * a LIST row's avatar tag goes to and with what value
 * (list_avatar_wanted(), list_avatar_value(); m_metadata.c
 * metadata_list_avatar() fills in the plain values).
 */
#include "reply_tag.h"

#include <string.h>

char *reply_tag_add(char *out, size_t outlen, const char *tags,
                    const char *name, const char *value)
{
  size_t pos = 0;
  size_t n;

  if (!out || outlen == 0)
    return NULL;
  out[0] = '\0';
  if (!name || !*name || strpbrk(name, "=; ") || !value || !*value)
    return NULL;

  if (tags && *tags) {
    /* "@a=b " -> "@a=b;": at least "@x " and the space where it ends */
    n = strlen(tags);
    if (n < 3 || tags[0] != '@' || tags[n - 1] != ' ' || n >= outlen)
      return NULL;
    memcpy(out, tags, n - 1);
    pos = n - 1;
    out[pos++] = ';';
  } else {
    out[pos++] = '@';
  }

  n = strlen(name);
  if (pos + n + 1 >= outlen)
    goto nofit;
  memcpy(out + pos, name, n);
  pos += n;
  out[pos++] = '=';

  for (; *value; ++value) {
    char esc = 0;

    switch (*value) {
    case ';':  esc = ':'; break;
    case ' ':  esc = 's'; break;
    case '\\': esc = '\\'; break;
    case '\r': esc = 'r'; break;
    case '\n': esc = 'n'; break;
    default:   break;
    }
    /* this byte (two when escaped), then the space and the NUL */
    if (pos + (esc ? 2 : 1) + 2 > outlen)
      goto nofit;
    if (esc) {
      out[pos++] = '\\';
      out[pos++] = esc;
    } else {
      out[pos++] = *value;
    }
  }

  if (pos + 2 > outlen)
    goto nofit;
  out[pos++] = ' ';
  out[pos] = '\0';
  return out;

nofit:
  out[0] = '\0';
  return NULL;
}

int list_avatar_wanted(const struct ListAvatarFor *who)
{
  return who && who->setting && who->local_user && who->takes_tags
         && who->metadata_aware && who->subscribed;
}

const char *list_avatar_value(int viewable, int is_public, const char *value)
{
  return (viewable && is_public && value && *value) ? value : NULL;
}
