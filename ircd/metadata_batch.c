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

enum md_batch_line md_batch_classify(int parc, char *const parv[],
                                     int batch_is_self, int same_target,
                                     int subs_only)
{
  if (parc < 3 || !parv[2])
    return MD_BL_INVALID;
  if (sub_is(parv[2], "SET"))
    return subs_only ? MD_BL_INVALID : same_target ? MD_BL_SET : MD_BL_BAD_TARGET;
  if (sub_is(parv[2], "SUB"))
    return (batch_is_self && same_target) ? MD_BL_SUB : MD_BL_BAD_TARGET;
  if (sub_is(parv[2], "UNSUB"))
    return (batch_is_self && same_target) ? MD_BL_UNSUB : MD_BL_BAD_TARGET;
  return MD_BL_INVALID;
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

int md_batch_cooldown(size_t total_bytes, int discount)
{
  return batch_cooldown_seconds((int)total_bytes, discount);
}

void md_fail_window_open(struct MdFailWindow *w, time_t at, int max_lines,
                         int max_bytes, size_t held)
{
  w->at = at;
  w->max_lines = max_lines;
  w->max_bytes = max_bytes;
  w->lines = 0;
  w->bytes = 0;
  w->held = held;
  w->open = 1;
}

int md_fail_window_take(struct MdFailWindow *w, size_t line_bytes)
{
  if (!w->open)
    return 0;
  if (w->lines >= w->max_lines || w->max_bytes < 0
      || w->bytes + line_bytes > (size_t)w->max_bytes) {
    w->open = 0;            /* past a limit: closed for good */
    return 0;
  }
  w->lines++;
  w->bytes += line_bytes;
  return 1;
}

int md_fail_window_end(struct MdFailWindow *w)
{
  if (!w->open)
    return 0;
  w->open = 0;
  return 1;
}

time_t md_fail_cooldown_until(const struct MdFailWindow *w, time_t until,
                              int discount)
{
  size_t total = w->held + w->bytes;
  int secs;

  /* Never more than two batches' worth (held + taken, each within
   * max-bytes); clamped anyway, the price takes an int. */
  if (total > (size_t)0x3fffffff)
    total = (size_t)0x3fffffff;
  secs = batch_cooldown_seconds((int)total, discount);
  if (secs <= 0)
    return until;
  return (w->at + secs > until) ? w->at + secs : until;
}
