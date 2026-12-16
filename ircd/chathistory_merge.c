/*
 * IRC - Internet Relay Chat, ircd/chathistory_merge.c
 * Copyright (C) 2026 Nefarious Development Team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 1, or (at your option)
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
 * @brief Merging a federated chathistory page (moved out of
 *   m_chathistory.c, where it was message_exists / merge_messages, so the
 *   merge can be unit-tested without the store).
 *
 * The requester of a federated page holds two row lists: its own store's
 * (local_msgs) and the rows its peers sent back (fed_msgs).  hm_merge
 * makes the page from both; hm_find_dup is its duplicate test, also used
 * by the context splice (hm_splice_context).  The children request's pure
 * parts live here too (W5 Task 14): which of a page's rows to ask about
 * (hm_children_wanted) and a CH Q K line's msgid list (hm_pack_ids,
 * hm_parse_ids).  So do CHATHISTORY TARGETS' (W5 Task 11): a bound's time,
 * the merge of the requester's and its peers' targets, the page, and a
 * responder's order and cut (hm_targets_*).
 */
#include "config.h"

#include "chathistory_merge.h"
#include "history.h"
#include "ircd_alloc.h"
#include "ircd_string.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/** The reply tag in @a tags ("+reply=..." or "+draft/reply=...", at the
 * start of the list or after a ';'), its length in *@a len; NULL for none. */
static const char *reply_tag_of(const char *tags, size_t *len)
{
  static const char *const needles[] = { "+reply=", "+draft/reply=" };
  const char *p, *end;
  size_t i;

  for (i = 0; i < sizeof(needles) / sizeof(needles[0]); i++)
    for (p = tags; (p = strstr(p, needles[i])) != NULL; p++)
      if (p == tags || p[-1] == ';') {
        end = strchr(p, ';');
        *len = end ? (size_t)(end - p) : strlen(p);
        return p;
      }
  return NULL;
}

void hm_lend_tags(struct HistoryMessage *kept, const char *tags)
{
  const char *r;
  size_t have, rlen;

  if (!tags || !tags[0])
    return;
  if (!kept->client_tags[0]) {
    ircd_strncpy(kept->client_tags, tags, sizeof(kept->client_tags));
    return;
  }
  /* Its own tags stay; only the reply a partial list lost (a CH C that
   * trimmed it off the end) is added, when it fits whole. */
  if (reply_tag_of(kept->client_tags, &have) || !(r = reply_tag_of(tags, &rlen)))
    return;
  have = strlen(kept->client_tags);
  if (have + 1 + rlen >= sizeof(kept->client_tags))
    return;
  kept->client_tags[have] = ';';
  memcpy(kept->client_tags + have + 1, r, rlen);
  kept->client_tags[have + 1 + rlen] = '\0';
}

void hm_lend_copy_tags(struct HistoryMessage *kept, const struct HistoryMessage *copy)
{
  if (kept->type == copy->type && strcmp(kept->msgid, copy->msgid) == 0
      && strcmp(kept->timestamp, copy->timestamp) == 0)
    hm_lend_tags(kept, copy->client_tags);
  else if (!kept->client_tags[0])
    ircd_strncpy(kept->client_tags, copy->client_tags, sizeof(kept->client_tags));
}

/** Are @a m and @a check the same message (hm_find_dup's test)? */
static int hm_same_message(const struct HistoryMessage *m,
                           const struct HistoryMessage *check)
{
  const char *mc, *cc;

  /* Exact msgid match */
  if (strcmp(m->msgid, check->msgid) == 0)
    return 1;
  /* Semantic duplicate: same timestamp + sender + type + content.
   * Catches the same message stored on different servers with
   * different msgids (e.g. Bj-* on hub vs AC-* on leaf). */
  if (m->type != check->type
      || strcmp(m->timestamp, check->timestamp)
      || strcmp(m->sender, check->sender))
    return 0;
  mc = m->dyn_content ? m->dyn_content : m->content;
  cc = check->dyn_content ? check->dyn_content : check->content;
  return strcmp(mc, cc) == 0;
}

struct HistoryMessage *hm_find_dup(struct HistoryMessage *list,
                                   const struct HistoryMessage *check)
{
  struct HistoryMessage *m;

  for (m = list; m; m = m->next)
    if (hm_same_message(m, check))
      return m;
  return NULL;
}

int hm_same_copy(const struct HistoryMessage *a, const struct HistoryMessage *b)
{
  char pa[HISTORY_MSGID_LEN], pb[HISTORY_MSGID_LEN];
  const char *ra, *rb;

  if (!a->is_context != !b->is_context || a->type != b->type
      || strcmp(a->msgid, b->msgid) != 0 || strcmp(a->timestamp, b->timestamp) != 0)
    return 0;
  if (a->is_context && strcmp(a->ctx_parent, b->ctx_parent) != 0)
    return 0;
  ra = hm_context_parent(a, pa, sizeof(pa));
  rb = hm_context_parent(b, pb, sizeof(pb));
  if (ra && rb)
    return strcmp(ra, rb) == 0;
  /* One names no parent of its own (a store that sent it without its
   * +reply): the same copy when neither does; for two rows, whose place
   * is their time, also when the other does -- the held one takes the
   * +reply with its tags; for context, declared under one parent, when
   * the other's names that parent.  Never for a REDACT: its target is its
   * content, and a copy without one would lose the row it hides. */
  if (!ra && !rb)
    return 1;
  if (a->type == HISTORY_REDACT)
    return 0;
  return !a->is_context || strcmp(ra ? ra : rb, a->ctx_parent) == 0;
}

static int hm_row_cmp(const struct HistoryMessage *a, const struct HistoryMessage *b);
static int hm_row_qcmp(const void *a, const void *b);

/** The rows of @a list (without its context rows when @a rows_only) as an
 * array in (time, msgid) order: a peer leg's rows are in arrival order,
 * each responder's run after the last (H2 fix round).  *@a n its length.
 * @return The array (MyFree it), NULL when empty. */
static struct HistoryMessage **hm_rows_vec(struct HistoryMessage *list,
                                           int rows_only, int *n)
{
  struct HistoryMessage *m, **v;
  int k = 0;

  for (m = list; m; m = m->next)
    if (!rows_only || !m->is_context)
      k++;
  *n = k;
  if (k == 0)
    return NULL;
  v = (struct HistoryMessage **)MyMalloc((size_t)k * sizeof(*v));
  k = 0;
  for (m = list; m; m = m->next)
    if (!rows_only || !m->is_context)
      v[k++] = m;
  if (k > 1)
    qsort(v, (size_t)k, sizeof(*v), hm_row_qcmp);
  return v;
}

/** hm_merge's walk, on rows it does not copy: @a a and @a b in (time,
 * msgid) order, merged into @a out (room for na + nb) with a row that is
 * the same message as one already kept (hm_same_message) dropped.  Ties
 * on the millisecond go in msgid order, @a a first on a full tie.  With
 * @a lend, a kept row takes a dropped copy's client-only tags as
 * hm_lend_copy_tags lends them.  With @a by_id only a row under the msgid
 * of one already kept is the same message (hm_merge_by_id).
 * @return How many rows @a out holds (uncut). */
static int hm_merge_walk(struct HistoryMessage **a, int na,
                         struct HistoryMessage **b, int nb, int lend,
                         int by_id, struct HistoryMessage **out)
{
  int i = 0, j = 0, n = 0, k;

  while (i < na || j < nb) {
    struct HistoryMessage *pick;

    /* Same-millisecond rows from two legs must land in store-key
     * order (msgid), or the client's next exact AFTER seek steps past
     * the sibling the merge emitted first (re-review R10). */
    if (j >= nb || (i < na && hm_row_cmp(a[i], b[j]) <= 0))
      pick = a[i++];
    else
      pick = b[j++];
    /* Deduplicate; the kept row takes the dropped one's tags when it has
     * none (W5 Task 1), and its reply tag only from a copy of the same
     * message (hm_lend_copy_tags). */
    for (k = 0; k < n; k++)
      if (by_id ? strcmp(out[k]->msgid, pick->msgid) == 0
                : hm_same_message(out[k], pick))
        break;
    if (k < n) {
      if (lend)
        hm_lend_copy_tags(out[k], pick);
      continue;
    }
    out[n++] = pick;
  }
  return n;
}

/** The part of @a n merged rows a page with @a limit keeps: the oldest
 * when @a keep_oldest, else the newest.  [*@a lo, *@a hi). */
static void hm_limit_range(int n, int limit, int keep_oldest, int *lo, int *hi)
{
  *lo = 0;
  *hi = n;
  if (limit < 0)
    limit = 0;
  if (n > limit) {
    if (keep_oldest)
      *hi = limit;
    else
      *lo = n - limit;
  }
}

/** hm_merge, hm_merge_by_id and hm_peek_by_id: one merge, told which rows
 * are one message (@a by_id: only those under one msgid) and whether its
 * copies take their sources' heap content (not with @a bare). */
static struct HistoryMessage *hm_merge_rule(struct HistoryMessage *list1,
                                            struct HistoryMessage *list2,
                                            int limit, int keep_oldest,
                                            int by_id, int bare)
{
  struct HistoryMessage *result = NULL, **tail = &result, **va, **vb, **out;
  int na, nb, n, lo, hi, i;

  /* Collect ALL unique messages first, then truncate to keep the N most
   * recent. The old code greedily filled from list1 first, which meant
   * stale local messages (e.g. typing indicators) could crowd out newer
   * federated messages.  Each list is put in order first: a peer leg's
   * rows come in arrival order (H2 fix round). */
  va = hm_rows_vec(list1, 0, &na);
  vb = hm_rows_vec(list2, 0, &nb);
  if (na + nb == 0)
    return NULL;
  out = (struct HistoryMessage **)MyMalloc((size_t)(na + nb) * sizeof(*out));
  n = hm_merge_walk(va, na, vb, nb, 1, by_id, out);

  /* Trim to `limit`.  Direction matters: LATEST/BEFORE and a
   * descending BETWEEN keep the NEWEST `limit` (drop from the front);
   * AFTER and an ascending BETWEEN keep the OLDEST `limit` (drop from
   * the tail) -- keeping the newest for a forward query dropped the
   * rows right after the anchor, so the client's next AFTER started
   * past them (audit 2026-09-06 #9).  An AROUND page is not cut here:
   * its caller merges it uncut and centres it on its reference
   * (hm_trim_around; W5 Push D -- keeping the newest drifted it off). */
  hm_limit_range(n, limit, keep_oldest, &lo, &hi);
  for (i = lo; i < hi; i++) {
    struct HistoryMessage *pick = out[i];
    struct HistoryMessage *copy = (struct HistoryMessage *)MyCalloc(1, sizeof(*copy));

    memcpy(copy, pick, sizeof(*copy));
    copy->next = NULL;
    /* Ownership of the heap content moves to the copy: the merged list
     * is handed to the replay engine, which frees it with
     * history_free_messages, and the source lists are freed by
     * free_fed_request afterwards.  Leaving both pointing at the same
     * raw_content/dyn_content was a double free on every federated page
     * with a compressed (>256 B) or multiline local row (2026-09-06).
     * A dropped duplicate or a row cut keeps its own: its source frees
     * it.  A bare copy takes none and its source keeps it all. */
    if (bare) {
      copy->raw_content = NULL;
      copy->raw_content_len = 0;
      copy->dyn_content = NULL;
      copy->dyn_content_len = 0;
    } else {
      pick->raw_content = NULL;
      pick->raw_content_len = 0;
      pick->dyn_content = NULL;
      pick->dyn_content_len = 0;
    }
    *tail = copy;
    tail = &copy->next;
  }
  MyFree(out);
  if (va)
    MyFree(va);
  if (vb)
    MyFree(vb);
  return result;
}

struct HistoryMessage *hm_merge(struct HistoryMessage *list1,
                                struct HistoryMessage *list2,
                                int limit, int keep_oldest)
{
  return hm_merge_rule(list1, list2, limit, keep_oldest, 0, 0);
}

struct HistoryMessage *hm_merge_by_id(struct HistoryMessage *list1,
                                      struct HistoryMessage *list2,
                                      int limit, int keep_oldest)
{
  return hm_merge_rule(list1, list2, limit, keep_oldest, 1, 0);
}

struct HistoryMessage *hm_peek_by_id(struct HistoryMessage *list1,
                                     struct HistoryMessage *list2,
                                     int limit, int keep_oldest)
{
  return hm_merge_rule(list1, list2, limit, keep_oldest, 1, 1);
}

/** Epoch ms of a row's "sec.mmm" timestamp (a shorter fraction is scaled:
 * "sec.5" is 500 ms). */
static uint64_t hm_ts_ms(const char *ts)
{
  char *p;
  uint64_t ms = (uint64_t)strtoull(ts, &p, 10) * 1000ULL, frac = 0;
  int d;

  if (*p == '.')
    p++;
  for (d = 0; d < 3; d++) {
    frac *= 10;
    if (*p >= '0' && *p <= '9')
      frac += (uint64_t)(*p++ - '0');
  }
  return ms + frac;
}

/** Order of a row against a selector: <0 before it, 0 at it (the row
 * itself, or any row of a whole-millisecond selector), >0 after it. */
static int hm_pos_cmp(const struct HistoryMessage *m, const struct hm_pos *p)
{
  uint64_t t = hm_ts_ms(m->timestamp);

  if (t != p->ms)
    return t < p->ms ? -1 : 1;
  if (!p->msgid || !p->msgid[0])
    return 0;
  return strcmp(m->msgid, p->msgid);
}

/** Order of two rows: time, then msgid. */
static int hm_row_cmp(const struct HistoryMessage *a, const struct HistoryMessage *b)
{
  uint64_t ta = hm_ts_ms(a->timestamp), tb = hm_ts_ms(b->timestamp);

  if (ta != tb)
    return ta < tb ? -1 : 1;
  return strcmp(a->msgid, b->msgid);
}

/** Order of two selectors, for BETWEEN's direction (a whole millisecond
 * sorts before the rows in it, as its key prefix does in the store). */
static int hm_pos_pos_cmp(const struct hm_pos *a, const struct hm_pos *b)
{
  const char *ia = a->msgid ? a->msgid : "", *ib = b->msgid ? b->msgid : "";

  if (a->ms != b->ms)
    return a->ms < b->ms ? -1 : 1;
  return strcmp(ia, ib);
}

/** Stable insertion sort.  The lists are a client's ring, which keeps
 * delivery order: a row that is not before the last one sorted is put
 * after it at once, so a list already in order -- the ring's, but for a
 * clock that stepped back -- costs one comparison a row (a ring holds a
 * few hundred rows, and more under a raised cap); only a row out of its
 * place is walked to it from the head. */
static struct HistoryMessage *hm_sort_rows(struct HistoryMessage *list)
{
  struct HistoryMessage *sorted = NULL, *last = NULL, *m, **pp;

  while (list) {
    m = list;
    list = list->next;
    if (last && hm_row_cmp(last, m) <= 0) {
      m->next = NULL;
      last->next = m;
      last = m;
      continue;
    }
    for (pp = &sorted; *pp && hm_row_cmp(*pp, m) <= 0; pp = &(*pp)->next)
      ;
    m->next = *pp;
    *pp = m;
    if (!m->next)
      last = m;
  }
  return sorted;
}

struct HistoryMessage *hm_page_select(struct HistoryMessage *rows,
                                      enum hm_page_op op,
                                      const struct hm_pos *p1,
                                      const struct hm_pos *p2,
                                      int limit, int *count, int *complete)
{
  struct HistoryMessage **v, *m, *page = NULL, **tail = &page;
  int n = 0, i, lo, hi, take_lo, take_hi, centre = -1;
  int desc = 0;

  *count = 0;
  *complete = 1;
  rows = hm_sort_rows(rows);
  for (m = rows; m; m = m->next)
    n++;
  if (n == 0)
    return NULL;
  if (limit < 0)
    limit = 0;
  v = (struct HistoryMessage **)MyMalloc((size_t)n * sizeof(*v));
  for (i = 0, m = rows; m; m = m->next)
    v[i++] = m;

  /* The eligible window [lo, hi) of the sorted rows, and which end of it
   * the page is taken from. */
  lo = 0;
  hi = n;
  take_lo = take_hi = 0;
  switch (op) {
  case HM_PAGE_LATEST:
    if (p1)
      while (lo < n && hm_pos_cmp(v[lo], p1) <= 0)
        lo++;
    take_hi = 1;
    break;
  case HM_PAGE_BEFORE:
    while (hi > 0 && hm_pos_cmp(v[hi - 1], p1) >= 0)
      hi--;
    take_hi = 1;
    break;
  case HM_PAGE_AFTER:
    while (lo < n && hm_pos_cmp(v[lo], p1) <= 0)
      lo++;
    take_lo = 1;
    break;
  case HM_PAGE_BETWEEN:
    desc = hm_pos_pos_cmp(p1, p2) > 0;
    {
      const struct hm_pos *first = desc ? p2 : p1, *last = desc ? p1 : p2;
      while (lo < n && hm_pos_cmp(v[lo], first) <= 0)
        lo++;
      while (hi > lo && hm_pos_cmp(v[hi - 1], last) >= 0)
        hi--;
    }
    if (desc)
      take_hi = 1;
    else
      take_lo = 1;
    break;
  case HM_PAGE_AROUND:
  default:
    break;
  }

  if (op == HM_PAGE_AROUND) {
    /* before: rows < p1; the centre: the row AT a msgid selector; after:
     * the rest (with a timestamp selector its whole millisecond). */
    int nb = 0, half = limit / 2, kb, ka, room, b0, a0, na;

    while (nb < n && hm_pos_cmp(v[nb], p1) < 0)
      nb++;
    if (limit > 0 && p1->msgid && p1->msgid[0] && nb < n && hm_pos_cmp(v[nb], p1) == 0)
      centre = nb;
    a0 = nb + (centre >= 0 ? 1 : 0);
    na = n - a0;
    kb = nb < half ? nb : half;
    room = limit - kb - (centre >= 0 ? 1 : 0);
    if (room < 0)
      room = 0;
    ka = na < room ? na : room;
    b0 = nb - kb;
    for (i = 0; i < n; i++) {
      int keep = (i >= b0 && i < nb) || i == centre || (i >= a0 && i < a0 + ka);
      if (keep) {
        *tail = v[i];
        tail = &v[i]->next;
        (*count)++;
      } else {
        v[i]->next = NULL;
        history_free_messages(v[i]);
      }
    }
    *tail = NULL;
    *complete = kb == nb && ka == na;
    MyFree(v);
    return page;
  }

  {
    int avail = hi > lo ? hi - lo : 0, k = avail < limit ? avail : limit;
    int from = take_hi ? hi - k : lo, to = from + k;

    (void)take_lo;
    for (i = 0; i < n; i++) {
      if (i >= from && i < to) {
        *tail = v[i];
        tail = &v[i]->next;
        (*count)++;
      } else {
        v[i]->next = NULL;
        history_free_messages(v[i]);
      }
    }
    *tail = NULL;
    *complete = k == avail;
  }
  MyFree(v);
  return page;
}

/** Is @a m before an AROUND reference (hm_trim_around)? */
static int hm_before_ref(const struct HistoryMessage *m, uint64_t ref_ms,
                         const char *ref_msgid)
{
  uint64_t t = hm_ts_ms(m->timestamp);

  if (t != ref_ms)
    return t < ref_ms;
  return ref_msgid && ref_msgid[0] && strcmp(m->msgid, ref_msgid) < 0;
}

/** How many of an AROUND page's @a before rows (those before its
 * reference) and @a after rows it keeps (hm_trim_around). */
static void hm_around_keep(int before, int after, int limit,
                           int *keep_before, int *keep_after)
{
  if (limit < 0)
    limit = 0;
  *keep_before = before < limit / 2 ? before : limit / 2;
  *keep_after = after < limit - *keep_before ? after : limit - *keep_before;
}

int hm_around_last(const struct HistoryMessage *list, int limit,
                   uint64_t ref_ms, const char *ref_msgid)
{
  const struct HistoryMessage *m;
  int before = 0, after = 0, centre = 0, half;

  if (limit < 0)
    limit = 0;
  half = limit / 2;
  for (m = list; m; m = m->next) {
    if (hm_before_ref(m, ref_ms, ref_msgid))
      before++;
    else if (ref_msgid && ref_msgid[0] && hm_ts_ms(m->timestamp) == ref_ms
             && strcmp(m->msgid, ref_msgid) == 0)
      centre = 1;
    else
      after++;
  }
  /* A page of one row looks at neither side. */
  if (half == 0)
    return before + after == 0;
  return before < half && after < limit - before - centre;
}

struct HistoryMessage *hm_trim_around(struct HistoryMessage *list, int limit,
                                      uint64_t ref_ms, const char *ref_msgid)
{
  struct HistoryMessage *m, **pp;
  int before = 0, after = 0, keep_before, keep_after, drop_before;

  for (m = list; m; m = m->next) {
    if (hm_before_ref(m, ref_ms, ref_msgid))
      before++;
    else
      after++;
  }
  hm_around_keep(before, after, limit, &keep_before, &keep_after);
  /* The list is in time order: the before rows to drop are the first ones
   * met (the oldest), the after rows to keep the first ones met. */
  drop_before = before - keep_before;
  pp = &list;
  while ((m = *pp)) {
    int drop;

    if (hm_before_ref(m, ref_ms, ref_msgid)) {
      drop = drop_before > 0;
      if (drop)
        drop_before--;
    } else {
      drop = keep_after <= 0;
      if (!drop)
        keep_after--;
    }
    if (drop) {
      *pp = m->next;
      m->next = NULL;
      history_free_messages(m);
    } else
      pp = &m->next;
  }
  return list;
}

const char *hm_context_parent(const struct HistoryMessage *m, char *buf,
                              size_t buflen)
{
  /* history.c's extract_reply_tag: the ratified +reply wins over the
   * legacy +draft/reply, each only at the start of the list or after a
   * separator. */
  static const char *const needles[] = { "+reply=", "+draft/reply=" };
  const char *p, *end;
  size_t i, len;

  if (!m || !buf || !buflen)
    return NULL;
  if (m->type == HISTORY_REDACT) {
    p = m->dyn_content ? m->dyn_content : m->content;
    end = strchr(p, ' ');
    len = end ? (size_t)(end - p) : strlen(p);
    if (len == 0 || len >= buflen)
      return NULL;
    memcpy(buf, p, len);
    buf[len] = '\0';
    return buf;
  }
  if (m->type != HISTORY_TAGMSG || !m->client_tags[0])
    return NULL;
  for (i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
    size_t nlen = strlen(needles[i]);

    for (p = m->client_tags; (p = strstr(p, needles[i])) != NULL; p += nlen) {
      if (p != m->client_tags && p[-1] != ';')
        continue;
      p += nlen;
      end = strchr(p, ';');
      len = end ? (size_t)(end - p) : strlen(p);
      if (len == 0 || len >= buflen)
        return NULL;
      memcpy(buf, p, len);
      buf[len] = '\0';
      return buf;
    }
  }
  return NULL;
}

/** hm_splice_context and hm_splice_context_by_id: one splice, told which
 * child the page already holds (@a by_id: only one under its msgid) and
 * where a new one goes among its parent's children (@a by_id: at its
 * place by time and msgid; else after them all). */
static void hm_splice_rule(struct HistoryMessage *merged,
                           struct HistoryMessage *ctx_list, int by_id)
{
  struct HistoryMessage *ctx = ctx_list;

  while (ctx) {
    struct HistoryMessage *next_ctx = ctx->next;
    struct HistoryMessage *parent = NULL, *m, *dup;

    ctx->next = NULL;

    /* The row under its own msgid first: an earlier semantic match (the
     * same sender, time, type and content under another msgid) must not
     * hide the row that needs the tags. */
    for (dup = merged; dup && strcmp(dup->msgid, ctx->msgid) != 0; dup = dup->next)
      ;
    if (dup || (!by_id && (dup = hm_find_dup(merged, ctx)) != NULL)) {
      /* A copy of a row the page holds: it goes, and lends that row the
       * tags a bare copy of it lacks (a reaction a store sent as a page row
       * without its +draft/reply, another as a context child with it). */
      if (dup->type == ctx->type && strcmp(dup->msgid, ctx->msgid) == 0
          && strcmp(dup->timestamp, ctx->timestamp) == 0)
        hm_lend_tags(dup, ctx->client_tags);
    } else {
      for (m = merged; m; m = m->next) {
        if (!m->is_context && strcmp(m->msgid, ctx->ctx_parent) == 0) {
          parent = m;
          break;
        }
      }
    }

    if (parent) {
      /* After the parent's existing context run: the children of another
       * store follow this one's.  A row of this server (@a by_id) goes
       * where the store's walk would have hung it had it been stored:
       * before the first child that is later than it (time, then msgid,
       * the reply index's order). */
      struct HistoryMessage *ins = parent;
      while (ins->next && ins->next->is_context
             && (!by_id || hm_row_cmp(ins->next, ctx) <= 0))
        ins = ins->next;
      ctx->next = ins->next;
      ins->next = ctx;
    } else {
      history_free_messages(ctx);
    }
    ctx = next_ctx;
  }
}

void hm_splice_context(struct HistoryMessage *merged,
                       struct HistoryMessage *ctx_list)
{
  hm_splice_rule(merged, ctx_list, 0);
}

void hm_splice_context_by_id(struct HistoryMessage *merged,
                             struct HistoryMessage *ctx_list)
{
  hm_splice_rule(merged, ctx_list, 1);
}

/** The cut shared by both children asks: @a v holds @a n rows oldest
 * first; returns the index of the newest row whose context range was not
 * received (-1 when every row's was).
 *
 * received() is monotone in the row's time (a later start is a sub-range
 * of an earlier one): every row up to the newest rejected one is
 * rejected, every row after it passes.  So the oldest row decides whether
 * anything is wanted, the newest whether everything is, and between them
 * a bisection finds the cut: at most ceil(log2 n) + 2 calls (each reads
 * the window record and scans every storage peer's absences; fix round
 * 1). */
static int wanted_cut(const struct HistoryMessage **v, int n,
                      int (*received)(uint64_t ms, void *ctx), void *ctx)
{
  int lo = 0, hi = n - 1;   /* v[lo] rejected, v[hi] passes */

  if (received(hm_ts_ms(v[0]->timestamp), ctx))
    return -1;
  if (n == 1 || !received(hm_ts_ms(v[n - 1]->timestamp), ctx))
    return n - 1;
  while (hi - lo > 1) {
    int mid = lo + (hi - lo) / 2;
    if (received(hm_ts_ms(v[mid]->timestamp), ctx))
      hi = mid;
    else
      lo = mid;
  }
  return lo;
}

int hm_children_wanted(const struct HistoryMessage *rows,
                       int (*received)(uint64_t ms, void *ctx), void *ctx,
                       const char **ids, int max)
{
  const struct HistoryMessage *m, **v;
  int n = 0, i, cut, out = 0;

  if (!rows || !received || !ids || max <= 0)
    return 0;
  for (m = rows; m; m = m->next)
    if (!m->is_context)
      n++;
  if (n == 0)
    return 0;
  v = (const struct HistoryMessage **)MyMalloc((size_t)n * sizeof(*v));
  for (i = 0, m = rows; m; m = m->next)
    if (!m->is_context)
      v[i++] = m;
  cut = wanted_cut(v, n, received, ctx);
  for (i = 0; i <= cut && out < max; i++)
    ids[out++] = v[i]->msgid;
  MyFree(v);
  return out;
}

int hm_peer_children_wanted(struct HistoryMessage *peer,
                            struct HistoryMessage *local,
                            int limit, int keep_oldest, int around,
                            uint64_t ref_ms, const char *ref_msgid,
                            int (*listed)(const char *msgid, void *ctx),
                            void *lctx,
                            int (*received)(uint64_t ms, void *ctx), void *rctx,
                            const char **ids, int max)
{
  struct HistoryMessage **va, **vb, **out;
  const struct HistoryMessage **v;
  int na, nb, n, lo, hi, i, k = 0, cut, out_n = 0;

  if (!peer || !received || !ids || max <= 0)
    return 0;
  vb = hm_rows_vec(peer, 1, &nb);
  if (nb == 0)
    return 0;
  va = hm_rows_vec(local, 1, &na);
  /* The rows the page's merge will keep, as it keeps them: in order, each
   * message once (the same message under two msgids included), cut to
   * the limit or centred on an AROUND reference (H2 fix round: a cut of
   * our own let a row the page drops crowd out one it keeps). */
  out = (struct HistoryMessage **)MyMalloc((size_t)(na + nb) * sizeof(*out));
  n = hm_merge_walk(va, na, vb, nb, 0, 0, out);
  if (around) {
    int before = 0, kb, ka;

    while (before < n && hm_before_ref(out[before], ref_ms, ref_msgid))
      before++;
    hm_around_keep(before, n - before, limit, &kb, &ka);
    lo = before - kb;
    hi = before + ka;
  } else
    hm_limit_range(n, limit, keep_oldest, &lo, &hi);
  /* The peers' rows on the page that are not ours (the same message under
   * another msgid included: a peer's copy can sort ahead of ours) nor
   * asked about already. */
  v = (const struct HistoryMessage **)out;
  for (i = lo; i < hi; i++) {
    if (hm_find_dup(local, out[i])
        || (listed && listed(out[i]->msgid, lctx)))
      continue;
    v[k++] = out[i];
  }
  if (k > 0) {
    cut = wanted_cut(v, k, received, rctx);
    for (i = 0; i <= cut && out_n < max; i++)
      ids[out_n++] = v[i]->msgid;
  }
  MyFree(out);
  if (va)
    MyFree(va);
  MyFree(vb);
  return out_n;
}

int hm_pack_ids(const char *const *ids, int n, int from, size_t room,
                char *out, size_t outsz)
{
  size_t len = 0;
  int k = 0, i;

  if (!out || !outsz)
    return 0;
  out[0] = '\0';
  if (!ids || from < 0)
    return 0;
  for (i = from; i < n; i++) {
    size_t l = strlen(ids[i]);
    size_t need = len + (k ? 1 : 0) + l;

    if (need > room || need + 1 > outsz)
      break;
    if (k)
      out[len++] = ' ';
    memcpy(out + len, ids[i], l);
    len += l;
    out[len] = '\0';
    k++;
  }
  return k;
}

int hm_parse_ids(char *list, const char **ids, int max)
{
  char *p = list;
  int n = 0;

  if (!list || !ids || max <= 0)
    return 0;
  while (*p && n < max) {
    char *tok;
    size_t len;

    while (*p == ' ')
      p++;
    if (!*p)
      break;
    tok = p;
    while (*p && *p != ' ')
      p++;
    len = (size_t)(p - tok);
    if (*p)
      *p++ = '\0';
    if (len < HISTORY_MSGID_LEN)
      ids[n++] = tok;
  }
  return n;
}

/* ---- W5 Task 15: redaction and context on history pages ---- */

/** Can a REDACT name @a m?  redact_authorize's rule: a PRIVMSG, a NOTICE,
 * a TAGMSG or a stored multiline. */
static int hm_redactable(const struct HistoryMessage *m)
{
  return m->type == HISTORY_PRIVMSG || m->type == HISTORY_NOTICE
         || m->type == HISTORY_TAGMSG || m->type == HISTORY_MULTILINE;
}

/** qsort/bsearch order of the REDACT target set. */
static int hm_id_cmp(const void *a, const void *b)
{
  return strcmp((const char *)a, (const char *)b);
}

/** The walk of hm_redact_filter and hm_redact_filter_closed: @a set holds
 * @a nset sorted names, or @a closed names every redactable entry.  A row
 * (not context) ends the context run of the row before it, so
 * @a parent_gone says whether the run being walked hangs on a row dropped
 * here. */
static int hm_redact_walk(struct HistoryMessage **head, int count,
                          const char (*set)[HISTORY_MSGID_LEN], int nset,
                          int closed, hm_redacted_fn redacted, void *arg)
{
  struct HistoryMessage **pp = head;
  int kept = 0, dropped = 0, parent_gone = 0;

  while (*pp) {
    struct HistoryMessage *cur = *pp;
    char parent[HISTORY_MSGID_LEN];
    int drop = 0;

    if (!cur->is_context)
      parent_gone = 0;
    if (cur->type != HISTORY_REDACT) {
      if (hm_redactable(cur)
          && (closed || (nset > 0 && bsearch(cur->msgid, set, (size_t)nset,
                                             sizeof(set[0]), hm_id_cmp))))
        drop = 1;   /* F-6: a REDACT of the page names it */
      else if (!cur->is_context && cur->ctx_unread && hm_redactable(cur))
        drop = 1;   /* a child of it could not be read: it may be redacted */
      else if (cur->is_context && parent_gone)
        drop = 1;   /* F-7: the row it hangs on went for redaction */
      else if (cur->type == HISTORY_TAGMSG && nset > 0
               && hm_context_parent(cur, parent, sizeof(parent))
               && bsearch(parent, set, (size_t)nset, sizeof(set[0]), hm_id_cmp))
        drop = 1;   /* F-7, a reaction row too: what it reacts to is redacted */
      else if (cur->is_context && redacted && hm_redactable(cur)
               && redacted(cur, arg) != 0)
        drop = 1;   /* F-2: redacted here, or not provably not */
      if (drop && !cur->is_context)
        parent_gone = 1;
    }
    if (drop) {
      *pp = cur->next;
      cur->next = NULL;
      history_free_messages(cur);
      dropped++;
    } else {
      pp = &cur->next;
      kept++;
    }
  }
  return dropped ? kept : count;
}

int hm_redact_filter_closed(struct HistoryMessage **head, int count)
{
  if (!head || !*head || count <= 0)
    return count;
  return hm_redact_walk(head, count, NULL, 0, 1, NULL, NULL);
}

int hm_fail_closed(struct HistoryMessage **list)
{
  struct HistoryMessage *m;
  int before = 0, after = 0;

  if (!list || !*list)
    return 0;
  for (m = *list; m; m = m->next)
    before++;
  hm_redact_walk(list, before, NULL, 0, 1, NULL, NULL);
  for (m = *list; m; m = m->next)
    after++;
  return before - after;
}

int hm_redact_filter(struct HistoryMessage **head, int count,
                     const struct hm_idset *extra,
                     hm_redacted_fn redacted, void *arg)
{
  struct HistoryMessage *m;
  char (*set)[HISTORY_MSGID_LEN] = NULL;
  int n = 0, nset = 0, rc;

  if (!head || !*head || count <= 0)
    return count;

  /* The targets of the page's REDACT entries, as many as it carries (F-6:
   * the old fixed table of 100 showed the redacted originals past it),
   * and of the REDACTs dropped for budget (@a extra). */
  for (m = *head; m; m = m->next)
    if (m->type == HISTORY_REDACT)
      n++;
  if (extra)
    n += extra->n;
  if (n > 0) {
    set = (char (*)[HISTORY_MSGID_LEN])MyMalloc((size_t)n * sizeof(*set));
    /* MyMalloc's out-of-memory handler does not return; were it to, no
     * redacted text may show for want of the set. */
    if (!set)
      return hm_redact_filter_closed(head, count);
    for (m = *head; m; m = m->next)
      if (m->type == HISTORY_REDACT
          && hm_context_parent(m, set[nset], sizeof(set[nset])))
        nset++;
    if (extra && extra->n > 0) {
      memcpy(set[nset], extra->ids, (size_t)extra->n * sizeof(*set));
      nset += extra->n;
    }
    qsort(set, (size_t)nset, sizeof(*set), hm_id_cmp);
  }
  rc = hm_redact_walk(head, count, (const char (*)[HISTORY_MSGID_LEN])set,
                      nset, 0, redacted, arg);
  if (set)
    MyFree(set);
  return rc;
}

/** Sort @a s and drop its duplicates; all of it is then the sorted prefix. */
static void hm_idset_compact(struct hm_idset *s)
{
  int i, w;

  if (s->n > 1) {
    qsort(s->ids, (size_t)s->n, sizeof(*s->ids), hm_id_cmp);
    for (i = 1, w = 1; i < s->n; i++) {
      if (strcmp(s->ids[i], s->ids[w - 1]) == 0)
        continue;
      if (w != i)
        memcpy(s->ids[w], s->ids[i], sizeof(*s->ids));
      w++;
    }
    s->n = w;
  }
  s->nsorted = s->n;
}

/** Is @a id in @a s?  A bsearch of the sorted prefix, then a scan of the
 * short unsorted tail (at most HM_IDSET_TAIL). */
static int hm_idset_has(const struct hm_idset *s, const char *id)
{
  int i;

  if (s->nsorted > 0
      && bsearch(id, s->ids, (size_t)s->nsorted, sizeof(*s->ids), hm_id_cmp))
    return 1;
  for (i = s->nsorted; i < s->n; i++)
    if (strcmp(s->ids[i], id) == 0)
      return 1;
  return 0;
}

int hm_idset_add(struct hm_idset *s, const char *id)
{
  char key[HISTORY_MSGID_LEN];

  if (!s || !id || !id[0])
    return 0;
  /* A target already kept is not kept twice: duplicates -- the same
   * REDACT from three stores, a row and its seeded copy -- never count
   * toward HM_IDSET_MAX (fix round 3).  Lookups stay cheap: the set is
   * sorted whenever its unsorted tail reaches HM_IDSET_TAIL. */
  ircd_strncpy(key, id, sizeof(key));
  if (hm_idset_has(s, key))
    return 1;
  if (s->n - s->nsorted >= HM_IDSET_TAIL || s->n >= HM_IDSET_MAX)
    hm_idset_compact(s);
  if (s->n >= HM_IDSET_MAX) {
    s->lost = 1;
    return 0;
  }
  if (s->n >= s->cap) {
    int cap = s->cap ? s->cap * 2 : 16;
    if (cap > HM_IDSET_MAX)
      cap = HM_IDSET_MAX;
    s->ids = (char (*)[HISTORY_MSGID_LEN])MyRealloc(s->ids, (size_t)cap * sizeof(*s->ids));
    s->cap = cap;
  }
  memcpy(s->ids[s->n], key, sizeof(key));
  s->n++;
  return 1;
}

void hm_idset_note_redact(struct hm_idset *s, int type, const char *content)
{
  char id[HISTORY_MSGID_LEN];
  const char *end;
  size_t len;

  if (!s || type != HISTORY_REDACT || !content)
    return;
  /* hm_context_parent's REDACT rule: the first content word. */
  end = strchr(content, ' ');
  len = end ? (size_t)(end - content) : strlen(content);
  if (len == 0 || len >= sizeof(id))
    return;   /* names nothing: hides nothing */
  memcpy(id, content, len);
  id[len] = '\0';
  hm_idset_add(s, id);
}

void hm_idset_note_list(struct hm_idset *s, const struct HistoryMessage *list)
{
  const struct HistoryMessage *m;

  for (m = list; m; m = m->next)
    if (m->type == HISTORY_REDACT)
      hm_idset_note_redact(s, m->type, m->dyn_content ? m->dyn_content : m->content);
}

void hm_idset_free(struct hm_idset *s)
{
  if (!s)
    return;
  if (s->ids)
    MyFree(s->ids);
  s->ids = NULL;
  s->n = s->cap = s->nsorted = 0;
  s->lost = 0;
}

const char *hm_page_parent(const struct HistoryMessage *m,
                           const struct HistoryMessage *local,
                           const struct HistoryMessage *peer,
                           char *buf, size_t buflen)
{
  const struct HistoryMessage *r;
  char own[HISTORY_MSGID_LEN];

  if (!m || !hm_context_parent(m, buf, buflen))
    return NULL;
  /* A copy of a local row stays a row: hm_merge keeps one and lends it
   * the other's tags (hm_find_dup only reads the list). */
  if (local && hm_find_dup((struct HistoryMessage *)local, m))
    return NULL;
  for (r = local; r; r = r->next)
    if (!r->is_context && strcmp(r->msgid, buf) == 0)
      return buf;
  for (r = peer; r; r = r->next)
    if (r != m && !r->is_context && strcmp(r->msgid, buf) == 0
        && !hm_context_parent(r, own, sizeof(own)))
      return buf;
  return NULL;
}

int hm_derive_context(struct HistoryMessage **peer,
                      const struct HistoryMessage *local,
                      struct HistoryMessage **ctx_list)
{
  struct HistoryMessage **pp, **tp;
  int moved = 0;

  if (!peer || !ctx_list)
    return 0;
  for (tp = ctx_list; *tp; tp = &(*tp)->next)
    ;
  pp = peer;
  while (*pp) {
    struct HistoryMessage *m = *pp;
    char parent[HISTORY_MSGID_LEN];

    if (!m->is_context && hm_page_parent(m, local, *peer, parent, sizeof(parent))) {
      *pp = m->next;
      m->next = NULL;
      m->is_context = 1;
      ircd_strncpy(m->ctx_parent, parent, sizeof(m->ctx_parent));
      *tp = m;
      tp = &m->next;
      moved++;
    } else
      pp = &m->next;
  }
  return moved;
}

enum hm_admit hm_fed_admit(int is_context, int *rows, int *ctx,
                           int row_max, int ctx_max)
{
  if (is_context) {
    if (*ctx >= ctx_max)
      return HM_DROP_CONTEXT;
    (*ctx)++;
    return HM_ADMIT_CONTEXT;
  }
  if (*rows >= row_max)
    return HM_DROP_ROW;
  (*rows)++;
  return HM_ADMIT_ROW;
}

int hm_decl_put(struct hm_decl *tab, int *n, int max, const char *parent,
                const char *child, const char *tags, const char *from)
{
  struct hm_decl *d;

  if (*n >= max)
    return 0;
  d = &tab[(*n)++];
  ircd_strncpy(d->child, child, sizeof(d->child));
  ircd_strncpy(d->parent, parent, sizeof(d->parent));
  ircd_strncpy(d->tags, tags ? tags : "", sizeof(d->tags));
  ircd_strncpy(d->from, from, sizeof(d->from));
  return 1;
}

int hm_decl_take(struct hm_decl *tab, int *n, const char *child, const char *from,
                 char *parent, size_t plen, char *tags, size_t tlen)
{
  int i;

  for (i = 0; i < *n; i++) {
    if (strcmp(tab[i].child, child) == 0 && strcmp(tab[i].from, from) == 0) {
      if (parent && plen)
        ircd_strncpy(parent, tab[i].parent, plen);
      if (tags && tlen)
        ircd_strncpy(tags, tab[i].tags, tlen);
      tab[i] = tab[--(*n)];
      return 1;
    }
  }
  return 0;
}

void hm_decl_drop_from(struct hm_decl *tab, int *n, const char *from)
{
  int i = 0;

  while (i < *n) {
    if (strcmp(tab[i].from, from) == 0)
      tab[i] = tab[--(*n)];
    else
      i++;
  }
}

enum hm_admit hm_leg_add(struct hm_page_leg *leg, struct HistoryMessage *msg,
                         const char *from, const struct HistoryMessage *local,
                         int row_max, int ctx_max)
{
  char parent[HISTORY_MSGID_LEN], tags[sizeof(leg->decl[0].tags)];
  struct HistoryMessage **tp;
  enum hm_admit a;

  /* A type out of range (a peer's) is never taken: nothing downstream
   * filters, shifts or indexes by it. */
  if (!history_type_valid(msg->type)) {
    /* Its declaration goes with it: nothing else would take it out. */
    (void)hm_decl_take(leg->decl, &leg->ndecl, msg->msgid, from, NULL, 0, NULL, 0);
    history_free_messages(msg);
    return HM_DROP_INVALID;
  }

  if (hm_decl_take(leg->decl, &leg->ndecl, msg->msgid, from, parent, sizeof(parent),
                   tags, sizeof(tags))) {
    msg->is_context = 1;
    ircd_strncpy(msg->ctx_parent, parent, sizeof(msg->ctx_parent));
    hm_lend_tags(msg, tags);
  } else if (leg->derive && leg->decl_lost
             && hm_page_parent(msg, local, leg->msgs, parent, sizeof(parent))) {
    /* F-3's fallback: its declaration may be the one the full table lost */
    msg->is_context = 1;
    ircd_strncpy(msg->ctx_parent, parent, sizeof(msg->ctx_parent));
  }

  /* Another responder's copy, already held (every store asked may hold
   * the row; H5): not counted, so copies never fill the caps and push out
   * a row or child held only once.  The held one takes its tags. */
  for (tp = &leg->msgs; *tp; tp = &(*tp)->next)
    if (hm_same_copy(*tp, msg)) {
      hm_lend_tags(*tp, msg->client_tags);
      history_free_messages(msg);
      return HM_DROP_COPY;
    }

  a = hm_fed_admit(msg->is_context, &leg->rows, &leg->ctx, row_max, ctx_max);
  if (a == HM_DROP_ROW || a == HM_DROP_CONTEXT) {
    hm_idset_note_redact(&leg->side, msg->type,
                         msg->dyn_content ? msg->dyn_content : msg->content);
    history_free_messages(msg);
    return a;
  }
  msg->next = NULL;
  *tp = msg;
  return a;
}

void hm_leg_declare(struct hm_page_leg *leg, const char *parent,
                    const char *child, const char *tags, const char *from)
{
  if (!hm_decl_put(leg->decl, &leg->ndecl, HM_DECL_MAX, parent, child, tags, from))
    leg->decl_lost = 1;   /* its row will come undeclared: F-3's fallback */
}

void hm_leg_redact_lost(struct hm_page_leg *leg, const char *msgid)
{
  if (!msgid || !msgid[0] || !hm_idset_add(&leg->lost_rdx, msgid))
    leg->side.lost = 1;
}

void hm_leg_settle_lost(struct hm_page_leg *leg,
                        const struct HistoryMessage *const *lists, int nlists)
{
  int i, l;

  for (i = 0; i < leg->lost_rdx.n && !leg->side.lost; i++) {
    const struct HistoryMessage *m = NULL;

    for (l = 0; l < nlists && !m; l++)
      for (m = lists[l]; m; m = m->next)
        if (m->type == HISTORY_REDACT && !strcmp(m->msgid, leg->lost_rdx.ids[i]))
          break;
    if (!m)
      leg->side.lost = 1;   /* no copy of it came intact */
  }
  hm_idset_free(&leg->lost_rdx);
}

int hm_leg_row_lost(struct hm_page_leg *leg, const char *msgid)
{
  return msgid && msgid[0] && hm_idset_add(&leg->lost_rows, msgid);
}

int hm_leg_settle_rows(struct hm_page_leg *leg, const struct HistoryMessage *local)
{
  const struct HistoryMessage *m;
  int i, missing = 0;

  for (i = 0; i < leg->lost_rows.n; i++) {
    for (m = leg->msgs; m; m = m->next)
      if (!m->is_context && !strcmp(m->msgid, leg->lost_rows.ids[i]))
        break;
    if (!m)
      for (m = local; m; m = m->next)
        if (!m->is_context && !strcmp(m->msgid, leg->lost_rows.ids[i]))
          break;
    if (!m)
      missing++;
  }
  hm_idset_free(&leg->lost_rows);
  return missing;
}

int hm_leg_close_page(const struct hm_page_leg *leg, struct HistoryMessage **page)
{
  if (!leg->side.lost)
    return 0;
  return hm_fail_closed(page);
}

void hm_responder_skip(struct HistoryMessage **head, int skip_unread_rows,
                       hm_redacted_fn redacted, void *arg)
{
  struct HistoryMessage **pp, *m;
  int skip_run = 0;

  for (pp = head; (m = *pp); ) {
    int drop = 0;

    if (!m->is_context) {
      skip_run = skip_unread_rows && m->ctx_unread && hm_redactable(m);
      drop = skip_run;
    } else if (m->type != HISTORY_REDACT) {
      /* The skipped row's reactions go with it, unlooked; any other's go
       * unless the lookup clears them. */
      drop = skip_run || (redacted && redacted(m, arg) != 0);
    }
    /* A REDACT entry always stays.  Its row skipped, send_ch_rows declares
     * it under the row before (or sends it bare when none came first): its
     * target still reaches the requester's redacted set by its content. */
    if (drop) {
      *pp = m->next;
      m->next = NULL;
      history_free_messages(m);
    } else
      pp = &m->next;
  }
}

int hm_chunk_of_request(const char *key, const char *reqid)
{
  size_t n;

  if (!key || !reqid || !reqid[0])
    return 0;
  n = strlen(reqid);
  if (strncmp(key, reqid, n) != 0)
    return 0;
  if (key[n] == 'K')
    n++;
  /* The id it went out under to one store (H6: fed_wire_id), '.' and
   * that store's numeric. */
  if (key[n] == '.' && key[n + 1] && key[n + 2])
    n += 3;
  return key[n] == ':';
}

struct HistoryMessage *hm_leg_extract_context(struct hm_page_leg *leg)
{
  struct HistoryMessage **pp = &leg->msgs, *head = NULL, **tp = &head;

  while (*pp) {
    struct HistoryMessage *m = *pp;
    if (m->is_context && m->ctx_parent[0]) {
      *pp = m->next;
      m->next = NULL;
      *tp = m;
      tp = &m->next;
      leg->ctx--;   /* never counted as a row */
    } else
      pp = &m->next;
  }
  return head;
}

int hm_leg_derive(struct hm_page_leg *leg, const struct HistoryMessage *local,
                  struct HistoryMessage **ctx_list)
{
  int moved;

  if (!leg->derive || !leg->decl_lost)
    return 0;
  moved = hm_derive_context(&leg->msgs, local, ctx_list);
  leg->rows -= moved;
  return moved;
}

int hm_leg_derive_in_place(struct hm_page_leg *leg, const struct HistoryMessage *local)
{
  struct HistoryMessage *moved = NULL, **tp;
  int n = hm_leg_derive(leg, local, &moved);

  if (n > 0) {
    for (tp = &leg->msgs; *tp; tp = &(*tp)->next)
      ;
    *tp = moved;
    leg->ctx += n;   /* context of the leg now: hm_leg_extract_context */
  }
  return n;
}

int hm_leg_has_rows(const struct hm_page_leg *leg)
{
  return leg->rows > 0 && leg->msgs != NULL;
}

void hm_leg_free(struct hm_page_leg *leg)
{
  if (leg->msgs)
    history_free_messages(leg->msgs);
  leg->msgs = NULL;
  leg->rows = leg->ctx = 0;
  leg->ndecl = 0;
  leg->decl_lost = 0;
  hm_idset_free(&leg->side);
  hm_idset_free(&leg->lost_rdx);
  hm_idset_free(&leg->lost_rows);
}

/* ------------------------------------------------------------------ */
/* CHATHISTORY TARGETS (W5 Task 11; chathistory_merge.h)               */
/* ------------------------------------------------------------------ */

/** The largest whole second whose ms (with a .999 fraction) fits a
 * uint64_t: a bound past it is clamped, never wrapped. */
#define HM_SEC_MAX (UINT64_MAX / 1000ULL - 1ULL)

/** Days in month @a mo (1-12) of year @a y (proleptic Gregorian). */
static int hm_month_days(long y, long mo)
{
  static const int days[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
  if (mo == 2 && ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0))
    return 29;
  return days[mo - 1];
}

/** Read @a n digits at @a p as a number; -1 when one is not a digit. */
static long hm_digits(const char *p, int n)
{
  long v = 0;
  int i;
  for (i = 0; i < n; i++) {
    if (p[i] < '0' || p[i] > '9')
      return -1;
    v = v * 10 + (p[i] - '0');
  }
  return v;
}

int hm_targets_ref_ms(const char *ref, uint64_t *ms)
{
  const char *p;
  uint64_t frac = 0;
  int d;

  if (!ref || !*ref || !ms)
    return -1;
  if (strlen(ref) >= 19 && ref[4] == '-' && ref[7] == '-' && ref[10] == 'T'
      && ref[13] == ':' && ref[16] == ':') {
    /* ISO 8601, UTC: YYYY-MM-DDThh:mm:ss[.fff...][Z] */
    struct tm tm;
    long y = hm_digits(ref, 4), mo = hm_digits(ref + 5, 2), da = hm_digits(ref + 8, 2);
    long h = hm_digits(ref + 11, 2), mi = hm_digits(ref + 14, 2), se = hm_digits(ref + 17, 2);
    time_t t;

    /* A day its month does not have is refused: timegm would roll it
     * over ("Feb 30" is March 2), paging from a time the client never
     * meant.  A leap second (:60) is accepted and is the next second. */
    if (y < 0 || mo < 1 || mo > 12 || da < 1 || da > hm_month_days(y, mo)
        || h < 0 || h > 23 || mi < 0 || mi > 59 || se < 0 || se > 60)
      return -1;
    p = ref + 19;
    if (*p == '.') {
      /* A decimal fraction: ".5" is 500 ms, ".123456" is 123 ms. */
      p++;
      if (*p < '0' || *p > '9')
        return -1;
      for (d = 0; *p >= '0' && *p <= '9'; p++, d++)
        if (d < 3)
          frac = frac * 10 + (uint64_t)(*p - '0');
      for (; d < 3; d++)
        frac *= 10;
    }
    if (*p == 'Z')
      p++;
    if (*p)
      return -1;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = (int)(y - 1900);
    tm.tm_mon = (int)(mo - 1);
    tm.tm_mday = (int)da;
    tm.tm_hour = (int)h;
    tm.tm_min = (int)mi;
    tm.tm_sec = (int)se;
    t = timegm(&tm);
    if (t == (time_t)-1 && y != 1969)
      return -1;
    *ms = t < 0 ? 0 : (uint64_t)t * 1000ULL + frac;
    return 0;
  }
  /* "sec[.mmm]": seconds past HM_SEC_MAX clamp to it (a far bound),
   * never wrap through the x1000. */
  {
    uint64_t sec = 0;
    int clamped = 0;
    for (p = ref; *p >= '0' && *p <= '9'; p++) {
      unsigned int dgt = (unsigned int)(*p - '0');
      if (!clamped && sec > (HM_SEC_MAX - dgt) / 10ULL)
        clamped = 1;
      if (!clamped)
        sec = sec * 10ULL + dgt;
    }
    if (p == ref)
      return -1;
    if (*p == '.') {
      for (p++, d = 0; *p >= '0' && *p <= '9'; p++, d++)
        if (d < 3)
          frac = frac * 10 + (uint64_t)(*p - '0');
      for (; d < 3; d++)
        frac *= 10;
    }
    if (*p)
      return -1;
    if (clamped) {
      sec = HM_SEC_MAX;
      frac = 999;
    }
    *ms = sec * 1000ULL + frac;
    return 0;
  }
}

uint64_t hm_targets_stamp_ms(const char *stamp)
{
  return stamp ? hm_ts_ms(stamp) : 0;
}

/** A target and its stamp in ms, for sorting. */
struct hm_tent {
  struct HistoryTarget *t;
  uint64_t ms;
};

/** Ascending stamp, then folded name (then bytes, so two spellings of
 * one name, which a merged list never holds, still order). */
static int hm_tent_asc(const void *a, const void *b)
{
  const struct hm_tent *x = (const struct hm_tent *)a;
  const struct hm_tent *y = (const struct hm_tent *)b;
  int c;
  if (x->ms != y->ms)
    return x->ms < y->ms ? -1 : 1;
  c = ircd_strcmp(x->t->target, y->t->target);
  return c ? c : strcmp(x->t->target, y->t->target);
}

/** Descending stamp, then folded name ascending. */
static int hm_tent_desc(const void *a, const void *b)
{
  const struct hm_tent *x = (const struct hm_tent *)a;
  const struct hm_tent *y = (const struct hm_tent *)b;
  int c;
  if (x->ms != y->ms)
    return x->ms > y->ms ? -1 : 1;
  c = ircd_strcmp(x->t->target, y->t->target);
  return c ? c : strcmp(x->t->target, y->t->target);
}

/** Folded name, then the latest stamp first (hm_targets_merge). */
static int hm_tent_name(const void *a, const void *b)
{
  const struct hm_tent *x = (const struct hm_tent *)a;
  const struct hm_tent *y = (const struct hm_tent *)b;
  int c = ircd_strcmp(x->t->target, y->t->target);
  if (c)
    return c;
  if (x->ms != y->ms)
    return x->ms > y->ms ? -1 : 1;
  return strcmp(x->t->target, y->t->target);
}

/** The list as an array (the nodes are not copied); its length in @a n. */
static struct hm_tent *hm_tent_array(struct HistoryTarget *list, int *n)
{
  struct HistoryTarget *t;
  struct hm_tent *arr;
  int i = 0;

  *n = 0;
  for (t = list; t; t = t->next)
    (*n)++;
  if (*n == 0)
    return NULL;
  arr = (struct hm_tent *)MyMalloc(sizeof(*arr) * (size_t)*n);
  for (t = list; t; t = t->next, i++) {
    arr[i].t = t;
    arr[i].ms = hm_ts_ms(t->last_timestamp);
  }
  return arr;
}

/** Relink the entries @a keep marks, in array order; free the others. */
static struct HistoryTarget *hm_tent_relink(struct hm_tent *arr, const char *keep, int n)
{
  struct HistoryTarget *head = NULL, **tail = &head;
  int i;
  for (i = 0; i < n; i++) {
    if (keep[i]) {
      *tail = arr[i].t;
      tail = &arr[i].t->next;
    } else {
      MyFree(arr[i].t);
    }
  }
  *tail = NULL;
  return head;
}

struct HistoryTarget *hm_targets_merge(struct HistoryTarget *a, struct HistoryTarget *b)
{
  struct HistoryTarget **tail = &a;
  struct hm_tent *arr;
  char *keep;
  int n, i;

  while (*tail)
    tail = &(*tail)->next;
  *tail = b;
  arr = hm_tent_array(a, &n);
  if (!arr)
    return NULL;
  qsort(arr, (size_t)n, sizeof(*arr), hm_tent_name);
  keep = (char *)MyCalloc(1, (size_t)n);
  for (i = 0; i < n; i++)
    keep[i] = (i == 0 || ircd_strcmp(arr[i].t->target, arr[i - 1].t->target) != 0);
  a = hm_tent_relink(arr, keep, n);
  MyFree(keep);
  MyFree(arr);
  return a;
}

int hm_targets_page(struct HistoryTarget **list, uint64_t first_ms, uint64_t second_ms,
                    int limit, hm_target_ok_fn ok, void *ctx, int *more)
{
  uint64_t lo = first_ms < second_ms ? first_ms : second_ms;
  uint64_t hi = first_ms < second_ms ? second_ms : first_ms;
  int fwd = first_ms < second_ms;
  struct hm_tent *arr;
  char *keep;
  uint64_t edge = 0;
  int n, i, step, taken = 0;

  *more = 0;
  if (limit < 1)
    limit = 1;
  arr = hm_tent_array(*list, &n);
  if (!arr) {
    *list = NULL;
    return 0;
  }
  qsort(arr, (size_t)n, sizeof(*arr), hm_tent_asc);
  keep = (char *)MyCalloc(1, (size_t)n);
  step = fwd ? 1 : -1;
  for (i = fwd ? 0 : n - 1; i >= 0 && i < n; i += step) {
    const struct hm_tent *e = &arr[i];
    if (e->ms <= lo || e->ms >= hi)
      continue;   /* outside the window: both bounds are exclusive */
    if (taken >= limit && e->ms != edge) {
      /* Past the page and its last group: is anything here to page on to? */
      if (!ok || ok(e->t, ctx)) {
        *more = 1;
        break;
      }
      continue;
    }
    if (ok && !ok(e->t, ctx))
      continue;
    keep[i] = 1;
    taken++;
    edge = e->ms;
  }
  *list = hm_tent_relink(arr, keep, n);
  MyFree(keep);
  MyFree(arr);
  return taken;
}

int hm_targets_responder(struct HistoryTarget **list, uint64_t first_ms, uint64_t second_ms,
                         int cap, int *cut)
{
  uint64_t lo = first_ms < second_ms ? first_ms : second_ms;
  uint64_t hi = first_ms < second_ms ? second_ms : first_ms;
  int fwd = first_ms < second_ms;
  struct hm_tent *arr, *in, *veto;
  struct HistoryTarget *head = NULL, **tail = &head;
  uint64_t edge = 0;
  int n, i, nin = 0, nveto = 0, kept = 0;

  *cut = 0;
  if (cap < 1)
    cap = 1;
  arr = hm_tent_array(*list, &n);
  if (!arr) {
    *list = NULL;
    return 0;
  }
  in = (struct hm_tent *)MyMalloc(sizeof(*in) * (size_t)n);
  veto = (struct hm_tent *)MyMalloc(sizeof(*veto) * (size_t)n);
  for (i = 0; i < n; i++) {
    if (arr[i].ms <= lo) {
      MyFree(arr[i].t);          /* no use to the requester: below the window */
    } else if (arr[i].ms < hi)
      in[nin++] = arr[i];
    else
      veto[nveto++] = arr[i];
  }
  qsort(in, (size_t)nin, sizeof(*in), fwd ? hm_tent_asc : hm_tent_desc);
  qsort(veto, (size_t)nveto, sizeof(*veto), hm_tent_asc);
  for (i = 0; i < nin; i++) {
    /* Past the cap only to finish the last kept group of equal stamps. */
    if (kept >= cap && (*cut || in[i].ms != edge)) {
      *cut = 1;
      MyFree(in[i].t);
      continue;
    }
    *tail = in[i].t;
    tail = &in[i].t->next;
    kept++;
    edge = in[i].ms;
  }
  /* Veto rows fill what the cap leaves.  When nothing in-window was cut,
   * one goes out even past the cap: the requester reads a cut (T) with no
   * veto row as a cut among the in-window rows (hm_targets_cut_partial) and
   * would flag a hole that is not there (Task 11 re-review nit; W5 Push F). */
  for (i = 0; i < nveto; i++) {
    if (kept >= cap && (*cut || i > 0)) {
      *cut = 1;
      MyFree(veto[i].t);
      continue;
    }
    *tail = veto[i].t;
    tail = &veto[i].t->next;
    kept++;
  }
  *tail = NULL;
  *list = head;
  MyFree(in);
  MyFree(veto);
  MyFree(arr);
  return kept;
}

void hm_targets_resp_row(struct hm_targets_resp *r, uint64_t first_ms,
                         uint64_t second_ms, uint64_t ms)
{
  uint64_t lo = first_ms < second_ms ? first_ms : second_ms;
  uint64_t hi = first_ms < second_ms ? second_ms : first_ms;

  if (ms > lo && ms < hi) {
    r->any_in = 1;
    r->last_in_ms = ms;
  } else if (ms >= hi)
    r->saw_veto = 1;
}

int hm_targets_cut_partial(const struct hm_targets_resp *resp, int n,
                           uint64_t first_ms, uint64_t second_ms,
                           const struct HistoryTarget *page, int more)
{
  int fwd = first_ms < second_ms, has = 0, i;
  uint64_t horizon = 0;
  const struct HistoryTarget *t;

  for (i = 0; i < n; i++) {
    uint64_t h;
    if (!resp[i].cut || resp[i].saw_veto)
      continue;
    h = resp[i].any_in ? resp[i].last_in_ms : first_ms;
    if (!has || (fwd ? h < horizon : h > horizon))
      horizon = h;
    has = 1;
  }
  if (!has)
    return 0;
  /* A page that claims the rest of the window (nothing eligible beyond
   * it) claims what lies past the horizon too: a hole (review of
   * 28cc0b18).  A full page with more beyond is whole up to its edge when
   * the edge is inside the horizon; the next page asks again from there. */
  if (!more)
    return 1;
  for (t = page; t; t = t->next) {
    uint64_t ms = hm_ts_ms(t->last_timestamp);
    if (fwd ? ms > horizon : ms < horizon)
      return 1;
  }
  return 0;
}

static int hm_row_qcmp(const void *a, const void *b)
{
  return hm_row_cmp(*(struct HistoryMessage *const *)a,
                    *(struct HistoryMessage *const *)b);
}

struct HistoryMessage *hm_keep_newest(struct HistoryMessage *list, int limit)
{
  struct HistoryMessage *m, **all, *out = NULL;
  int total = 0, k, keep;

  for (m = list; m; m = m->next)
    total++;
  if (total == 0)
    return NULL;
  all = (struct HistoryMessage **)MyMalloc(total * sizeof(*all));
  for (k = 0, m = list; m; m = m->next)
    all[k++] = m;
  if (total > 1)
    qsort(all, total, sizeof(*all), hm_row_qcmp);
  keep = limit < 0 ? 0 : (total < limit ? total : limit);
  for (k = total - 1; k >= 0; k--) {
    all[k]->next = NULL;
    if (k < total - keep) {
      history_free_messages(all[k]);
      continue;
    }
    all[k]->next = out;
    out = all[k];
  }
  MyFree(all);
  return out;
}

void hm_search_agg_init(struct hm_search_agg *a, int limit)
{
  a->limit = limit;
  a->pending = 1;
  a->rows = NULL;
}

void hm_search_agg_start(struct hm_search_agg *a)
{
  a->pending++;
}

int hm_search_agg_finish(struct hm_search_agg *a, struct HistoryMessage *rows,
                         struct HistoryMessage **out)
{
  struct HistoryMessage *tail;

  *out = NULL;
  /* Trimmed as they come, so what is held stays bounded by the limit. */
  if (rows) {
    for (tail = rows; tail->next; tail = tail->next)
      ;
    tail->next = a->rows;
    a->rows = hm_keep_newest(rows, a->limit);
  }
  if (--a->pending > 0)
    return 0;
  *out = a->rows;
  a->rows = NULL;
  return 1;
}

int hm_fed_slots_admit(int free_slots, int own, int wanted, int own_max,
                       int reserve)
{
  if (wanted <= 0)
    return 1;
  return wanted <= own_max - own && free_slots - wanted >= reserve;
}
