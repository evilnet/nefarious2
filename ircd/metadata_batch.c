/*
 * IRC - Internet Relay Chat, ircd/metadata_batch.c
 *
 * The pure decisions of the metadata-batch client batch type; see
 * include/metadata_batch.h.  No ircd dependencies.
 */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "../include/metadata_batch.h"

/* Case-insensitive ASCII compare of @a s against upper-case @a want. */
static int sub_is(const char *s, const char *want)
{
  for (; *want; s++, want++) {
    char c = *s;
    if (c >= 'a' && c <= 'z')
      c = (char)(c - 'a' + 'A');
    if (c != *want)
      return 0;
  }
  return *s == '\0';
}

/** @a kind's kind: MD_BL_SUB and MD_BL_UNSUB are one (subscriptions). */
static enum md_batch_line kind_of(enum md_batch_line kind)
{
  return kind == MD_BL_UNSUB ? MD_BL_SUB : kind;
}

enum md_batch_line md_batch_classify(int parc, char *const parv[],
                                     int is_self,
                                     enum md_batch_line batch_kind,
                                     int subs_only)
{
  enum md_batch_line kind;

  if (parc < 3 || !parv[2])
    return MD_BL_INVALID;
  if (sub_is(parv[2], "SET"))
    kind = MD_BL_SET;
  else if (sub_is(parv[2], "SUB"))
    kind = MD_BL_SUB;
  else if (sub_is(parv[2], "UNSUB"))
    kind = MD_BL_UNSUB;
  else
    return MD_BL_INVALID;
  if (kind == MD_BL_SET && subs_only)
    return MD_BL_INVALID;
  if (!is_self)
    return MD_BL_BAD_TARGET;
  if ((batch_kind == MD_BL_SET || batch_kind == MD_BL_SUB
       || batch_kind == MD_BL_UNSUB)
      && kind_of(kind) != kind_of(batch_kind))
    return MD_BL_OTHER_KIND;
  return kind;
}

int md_batch_cap_value(char *buf, size_t buflen, int max_lines,
                       int max_bytes, int before_connect)
{
  int n;

  if (!buf || buflen == 0)
    return 0;
  n = snprintf(buf, buflen, "max-lines=%d,max-bytes=%d%s",
               max_lines < 0 ? 0 : max_lines, max_bytes < 0 ? 0 : max_bytes,
               before_connect ? ",before-connect" : "");
  if (n < 0) {
    buf[0] = '\0';
    return 0;
  }
  return (size_t)n >= buflen ? (int)(buflen - 1) : n;
}

size_t md_batch_line_bytes(int parc, char *const parv[])
{
  size_t n = 8; /* "METADATA" */
  int i;

  for (i = 1; i < parc; i++)
    n += 1 + (parv[i] ? strlen(parv[i]) : 0);
  return n;
}
