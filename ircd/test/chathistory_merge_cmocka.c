/* chathistory_merge_cmocka.c - CMocka tests for the federated page merge
 *
 * Links the REAL ircd/chathistory_merge.c (../chathistory_merge.o): the
 * merge a federated CHATHISTORY page runs over the requester's local rows
 * and the rows its peers sent (send_fed_response, the auto-replay leg and
 * federated SEARCH), and the duplicate test the context splice uses.
 *
 * Under test:
 *  - a duplicate dropped by the merge hands its client-only tags to the
 *    row kept in its place when that row has none (a row fetched from a
 *    peer carries the tags a local copy stored without; W5 Task 2), and
 *    never overwrites tags the kept row has;
 *  - the semantic duplicate rule (one message stored on two servers under
 *    different msgids);
 *  - the trim direction (keep_oldest);
 *  - same-millisecond rows from two legs in msgid order (re-review R10);
 *  - the ownership hand-off of heap content to the copy (2026-09-06: two
 *    owners of one raw_content/dyn_content was a double free);
 *  - hm_trim_around: a merged AROUND page cut on its reference as a local
 *    AROUND page is (W5 Push D: keeping the newest rows drifted it off);
 *  - hm_context_parent: the row a peer's reaction or REDACT hangs on;
 *  - the children request (W5 Task 14): hm_children_wanted (which of a
 *    page's rows to ask about, newest first with the monotone stop),
 *    hm_pack_ids / hm_parse_ids (a CH Q K line's msgid list), and
 *    hm_splice_context (the context splice, moved from m_chathistory.c);
 *  - the redaction filter of a history page (W5 Task 15): hm_redact_filter
 *    drops every message a REDACT of the page names, with no cap on their
 *    number (F-6), and its fail-closed form every message a REDACT could
 *    name; the context reactions of a message it drops go too, its REDACTs
 *    stay (F-7); a context reaction this store knows redacted, or cannot
 *    read, goes (F-2);
 *  - a federated page's context (W5 Task 15): hm_page_parent /
 *    hm_derive_context (a peer row with no CH C declaration whose own
 *    parent is on the page is context, F-3) and hm_fed_admit (context
 *    children have a budget apart from the rows', F-4);
 *  - fix round 1: the page leg's state (hm_page_leg: remove-on-match
 *    declarations, the derivation only once one was lost, the two budgets
 *    wired), a REDACT's target kept past every cap (hm_idset) and the
 *    fail-closed peer lists when even that overflows, F-7 for rows, and a
 *    row whose child could not be read;
 *  - fix round 2: a lost REDACT withholds the local rows too, a declared
 *    one lost keeps its target, every REDACT a peer sent is kept past the
 *    merge's cut, two responders declaring one child, and the CH B entries
 *    a request owns;
 *  - fix round 3: the responder's skip never drops a REDACT (and does no
 *    row skip on the children leg); the side set's duplicates;
 *  - CHATHISTORY TARGETS (W5 Task 11): a bound's time as an integer
 *    (hm_targets_ref_ms), the merge's latest per target (hm_targets_merge),
 *    the page (hm_targets_page: exclusive bounds, the limit counted from
 *    the first argument, a group of equal stamps never split at its edge,
 *    rows ascending with ties by folded name) and a responder's order and
 *    cut (hm_targets_responder: in-window rows nearest the first selector
 *    first, veto rows last).
 *
 * The rows are built here; history_free_messages (history.c, which needs
 * the store) is defined here with the same body.
 */

#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <cmocka.h>

#include "history.h"
#include "chathistory_merge.h"
#include "ircd_alloc.h"
#include "ircd_string.h"

/* history.c's, verbatim: the merge frees the rows it trims with it. */
void history_free_messages(struct HistoryMessage *list)
{
  struct HistoryMessage *msg, *next;

  for (msg = list; msg; msg = next) {
    next = msg->next;
    if (msg->dyn_content)
      MyFree(msg->dyn_content);
    if (msg->raw_content)
      MyFree(msg->raw_content);
    MyFree(msg);
  }
}

/** One stored row: sender n!u@h, type 0 (PRIVMSG), content "x". */
static struct HistoryMessage *row(const char *msgid, const char *ts, const char *tags)
{
  struct HistoryMessage *m = (struct HistoryMessage *)MyCalloc(1, sizeof(*m));

  ircd_strncpy(m->msgid, msgid, sizeof(m->msgid));
  ircd_strncpy(m->timestamp, ts, sizeof(m->timestamp));
  ircd_strncpy(m->target, "#t", sizeof(m->target));
  ircd_strncpy(m->sender, "n!u@h", sizeof(m->sender));
  m->type = HISTORY_PRIVMSG;
  ircd_strncpy(m->content, "x", sizeof(m->content));
  ircd_strncpy(m->client_tags, tags, sizeof(m->client_tags));
  return m;
}

/** Link @a n rows into a list, in argument order. */
static struct HistoryMessage *chain(int n, ...)
{
  struct HistoryMessage *head = NULL, *tail = NULL;
  va_list ap;
  int i;

  va_start(ap, n);
  for (i = 0; i < n; i++) {
    struct HistoryMessage *m = va_arg(ap, struct HistoryMessage *);
    if (tail)
      tail->next = m;
    else
      head = m;
    tail = m;
  }
  va_end(ap);
  return head;
}

static int count(const struct HistoryMessage *m)
{
  int n = 0;
  for (; m; m = m->next)
    n++;
  return n;
}

static const char *ids(const struct HistoryMessage *m);

/* ---- hm_page_select: a page from the ephemeral ring (issue 215) ---- */

/** Six rows r1..r6, one per millisecond, given out of order (the ring is
 * delivery order), plus two siblings in millisecond 7. */
static struct HistoryMessage *ring6(void)
{
  return chain(8,
               row("AAAAAAAAAAAAA3", "1790000000.003", ""),
               row("AAAAAAAAAAAAA1", "1790000000.001", ""),
               row("AAAAAAAAAAAAA2", "1790000000.002", ""),
               row("AAAAAAAAAAAAA4", "1790000000.004", ""),
               row("AAAAAAAAAAAAA6", "1790000000.006", ""),
               row("AAAAAAAAAAAAA5", "1790000000.005", ""),
               row("CAAAAAAAAAAAA7", "1790000000.007", ""),
               row("BAAAAAAAAAAAA7", "1790000000.007", ""));
}

/** The page as "1 2 3" (the last msgid character per row; 7 as B7/C7). */
static const char *page_ids(const struct HistoryMessage *m)
{
  static char buf[128];
  size_t o = 0;
  buf[0] = '\0';
  for (; m; m = m->next) {
    size_t l = strlen(m->msgid);
    if (m->msgid[l - 1] == '7')
      o += (size_t)snprintf(buf + o, sizeof(buf) - o, "%s%c7", o ? " " : "", m->msgid[0]);
    else
      o += (size_t)snprintf(buf + o, sizeof(buf) - o, "%s%c", o ? " " : "", m->msgid[l - 1]);
  }
  return buf;
}

static void check_page(enum hm_page_op op, const struct hm_pos *p1,
                       const struct hm_pos *p2, int limit,
                       const char *want, int want_complete)
{
  int n = -1, complete = -1;
  struct HistoryMessage *page = hm_page_select(ring6(), op, p1, p2, limit, &n, &complete);
  assert_string_equal(want, page_ids(page));
  assert_int_equal(count(page), n);
  assert_int_equal(want_complete, complete);
  history_free_messages(page);
}

static const struct hm_pos R1 = { 1790000000001ULL, "AAAAAAAAAAAAA1" };
static const struct hm_pos R2 = { 1790000000002ULL, "AAAAAAAAAAAAA2" };
static const struct hm_pos R3 = { 1790000000003ULL, "AAAAAAAAAAAAA3" };
static const struct hm_pos R4 = { 1790000000004ULL, "AAAAAAAAAAAAA4" };
static const struct hm_pos R6 = { 1790000000006ULL, "AAAAAAAAAAAAA6" };
static const struct hm_pos MS3 = { 1790000000003ULL, NULL };
static const struct hm_pos MS7 = { 1790000000007ULL, NULL };
static const struct hm_pos C7 = { 1790000000007ULL, "CAAAAAAAAAAAA7" };
/** An id the ring does not hold, minted in millisecond 3 after r3. */
static const struct hm_pos X3 = { 1790000000003ULL, "ZAAAAAAAAAAAA3" };

/* LATEST: the NEWEST rows (the ring query used to take the oldest), after
 * the selector when there is one, the end tag only when nothing is left. */
static void test_page_latest(void **s)
{
  (void)s;
  check_page(HM_PAGE_LATEST, NULL, NULL, 2, "B7 C7", 0);
  check_page(HM_PAGE_LATEST, NULL, NULL, 8, "1 2 3 4 5 6 B7 C7", 1);
  check_page(HM_PAGE_LATEST, NULL, NULL, 50, "1 2 3 4 5 6 B7 C7", 1);
  check_page(HM_PAGE_LATEST, &C7, NULL, 10, "", 1);
  check_page(HM_PAGE_LATEST, &R4, NULL, 10, "5 6 B7 C7", 1);
  check_page(HM_PAGE_LATEST, &R4, NULL, 1, "C7", 0);
  check_page(HM_PAGE_LATEST, &MS7, NULL, 10, "", 1);   /* a whole ms excludes it all */
}

static void test_page_before_after(void **s)
{
  (void)s;
  check_page(HM_PAGE_BEFORE, &R6, NULL, 10, "1 2 3 4 5", 1);
  check_page(HM_PAGE_BEFORE, &R6, NULL, 2, "4 5", 0);
  check_page(HM_PAGE_BEFORE, &R1, NULL, 2, "", 1);
  check_page(HM_PAGE_BEFORE, &C7, NULL, 1, "B7", 0);   /* a sibling in its ms */
  check_page(HM_PAGE_BEFORE, &MS7, NULL, 1, "6", 0);
  check_page(HM_PAGE_AFTER, &R2, NULL, 2, "3 4", 0);
  check_page(HM_PAGE_AFTER, &R2, NULL, 10, "3 4 5 6 B7 C7", 1);
  check_page(HM_PAGE_AFTER, &X3, NULL, 1, "4", 0);      /* an id the ring lacks: its place */
  check_page(HM_PAGE_AFTER, &MS3, NULL, 2, "4 5", 0);   /* a whole ms excludes its rows */
}

/* AROUND: limit/2 before, the row at a msgid selector, the rest after; the
 * end only when both sides ran out; a timestamp puts its ms after. */
static void test_page_around(void **s)
{
  (void)s;
  check_page(HM_PAGE_AROUND, &R3, NULL, 3, "2 3 4", 0);
  check_page(HM_PAGE_AROUND, &R3, NULL, 20, "1 2 3 4 5 6 B7 C7", 1);
  check_page(HM_PAGE_AROUND, &C7, NULL, 1, "C7", 0);
  check_page(HM_PAGE_AROUND, &R1, NULL, 1, "1", 0);
  check_page(HM_PAGE_AROUND, &MS3, NULL, 2, "2 3", 0);
  check_page(HM_PAGE_AROUND, &X3, NULL, 4, "2 3 4 5", 0);  /* no centre row */
}

/* BETWEEN: both selectors exclusive, counted from the first, either way. */
static void test_page_between(void **s)
{
  (void)s;
  check_page(HM_PAGE_BETWEEN, &R1, &R6, 10, "2 3 4 5", 1);
  check_page(HM_PAGE_BETWEEN, &R1, &R6, 2, "2 3", 0);
  check_page(HM_PAGE_BETWEEN, &R6, &R1, 2, "4 5", 0);
  check_page(HM_PAGE_BETWEEN, &R6, &R1, 4, "2 3 4 5", 1);
  check_page(HM_PAGE_BETWEEN, &MS3, &MS7, 10, "4 5 6", 1);
}

/* The page's rows are sorted first, and the sort is stable: a ring holds
 * its rows in delivery order, so a long one is in order already but for
 * a row a stepped-back clock put late, which is walked to its place; two
 * rows of one time and msgid keep the order they were given in, at the
 * end of the list and in its middle. */
static void test_page_sorts_a_long_ring_stably(void **s)
{
  struct HistoryMessage *list = NULL, **tail = &list, *page, *m;
  char id[HISTORY_MSGID_LEN], ts[HISTORY_TIMESTAMP_LEN];
  int n = -1, complete = -1, i, seen = 0;
  (void)s;

  for (i = 0; i < 3000; i++) {
    snprintf(id, sizeof(id), "AAAAAAAAAA%04d", i);
    snprintf(ts, sizeof(ts), "1790000%03d.%03d", i / 1000, i % 1000);
    *tail = row(id, ts, "");
    tail = &(*tail)->next;
    if (i == 2000) {          /* a row from a second ago, delivered now */
      *tail = row("AAAAAAAAAA1000", "1790000001.000", "+late=twin");
      tail = &(*tail)->next;
    }
    if (i == 2999) {          /* and a twin of the newest row */
      *tail = row(id, ts, "+last=twin");
      tail = &(*tail)->next;
    }
  }

  page = hm_page_select(list, HM_PAGE_LATEST, NULL, NULL, 5000, &n, &complete);
  assert_int_equal(3002, n);
  assert_int_equal(1, complete);
  for (m = page, i = 0; m; m = m->next, i++) {
    int want = i <= 1000 ? i : i <= 3000 ? i - 1 : 2999;

    snprintf(id, sizeof(id), "AAAAAAAAAA%04d", want);
    assert_string_equal(id, m->msgid);
    /* the twin given second sorts second */
    if (i == 1001 || i == 3001) {
      assert_string_equal(i == 1001 ? "+late=twin" : "+last=twin", m->client_tags);
      seen++;
    } else
      assert_string_equal("", m->client_tags);
  }
  assert_int_equal(2, seen);
  history_free_messages(page);
}

static void test_page_empty(void **s)
{
  int n = -1, complete = -1;
  (void)s;
  assert_null(hm_page_select(NULL, HM_PAGE_LATEST, NULL, NULL, 10, &n, &complete));
  assert_int_equal(0, n);
  assert_int_equal(1, complete);
}

/* The local copy has no tags (stored before relays kept them); the peer's
 * copy has +reply: the kept row takes the peer's. */
static void test_merge_adopts_tags_from_duplicate(void **s)
{
  struct HistoryMessage *a = row("AAAAAAAAAAAAA1", "1790000000.000", "");
  struct HistoryMessage *b = row("AAAAAAAAAAAAA1", "1790000000.000", "+reply=AAAAAAAAAAAAA0");
  struct HistoryMessage *m = hm_merge(a, b, 10, 0);

  (void)s;
  assert_non_null(m);
  assert_null(m->next);
  assert_string_equal(m->msgid, "AAAAAAAAAAAAA1");
  assert_string_equal(m->client_tags, "+reply=AAAAAAAAAAAAA0");
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* Both copies have tags: the kept (local, first) row's stand. */
static void test_merge_keeps_first_tags(void **s)
{
  struct HistoryMessage *a = row("AAAAAAAAAAAAA1", "1790000000.000", "+reply=X");
  struct HistoryMessage *b = row("AAAAAAAAAAAAA1", "1790000000.000", "+reply=Y");
  struct HistoryMessage *m = hm_merge(a, b, 10, 0);

  (void)s;
  assert_non_null(m);
  assert_null(m->next);
  assert_string_equal(m->client_tags, "+reply=X");
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* One message stored on two servers under two msgids: same time, sender,
 * type and content.  One row survives (the first in key order), and it
 * takes the duplicate's tags when it has none. */
static void test_merge_semantic_dup(void **s)
{
  struct HistoryMessage *a = row("AAAAAAAAAAAAA1", "1790000000.000", "");
  struct HistoryMessage *b = row("AAAAAAAAAAAAB1", "1790000000.000", "+reply=Z");
  struct HistoryMessage *m = hm_merge(a, b, 10, 0);

  (void)s;
  assert_non_null(m);
  assert_null(m->next);
  assert_string_equal(m->msgid, "AAAAAAAAAAAAA1");
  assert_string_equal(m->client_tags, "+reply=Z");
  assert_ptr_equal(hm_find_dup(m, b), m);
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* hm_merge_by_id: two lists of ONE server's rows, where a msgid is a
 * message.  Rows of one sender, millisecond, type and text under two
 * msgids are two messages (written in one segment): all are kept, in one
 * list or across both, where hm_merge keeps one.  A msgid in both lists
 * is one row, and the kept one takes the other's tags as in hm_merge. */
static void test_merge_by_id_keeps_same_ms_twins(void **s)
{
  struct HistoryMessage *a = chain(2, row("AAAAAAAAAAAAA1", "1790000000.000", ""),
                                      row("AAAAAAAAAAAAA3", "1790000000.000", ""));
  struct HistoryMessage *b = chain(2, row("AAAAAAAAAAAAA2", "1790000000.000", ""),
                                      row("AAAAAAAAAAAAA3", "1790000000.000", "+reply=Z"));
  struct HistoryMessage *m;

  (void)s;
  m = hm_merge(a, b, 10, 0);
  assert_int_equal(count(m), 1);          /* the federated rule: one message */
  history_free_messages(m);

  m = hm_merge_by_id(a, b, 10, 0);
  assert_string_equal(ids(m), "AAAAAAAAAAAAA1 AAAAAAAAAAAAA2 AAAAAAAAAAAAA3");
  assert_string_equal(m->next->next->client_tags, "+reply=Z");
  history_free_messages(m);

  /* the cut and its direction are hm_merge's */
  m = hm_merge_by_id(a, b, 2, 0);
  assert_string_equal(ids(m), "AAAAAAAAAAAAA2 AAAAAAAAAAAAA3");
  history_free_messages(m);
  m = hm_merge_by_id(a, b, 2, 1);
  assert_string_equal(ids(m), "AAAAAAAAAAAAA1 AAAAAAAAAAAAA2");
  history_free_messages(m);
  m = hm_merge_by_id(a, NULL, 10, 0);
  assert_string_equal(ids(m), "AAAAAAAAAAAAA1 AAAAAAAAAAAAA3");
  history_free_messages(m);
  assert_null(hm_merge_by_id(NULL, NULL, 10, 0));
  history_free_messages(a);
  history_free_messages(b);
}

/* It hands the heap content of the rows it keeps to its copies, as
 * hm_merge does. */
static void test_merge_by_id_moves_heap_content(void **s)
{
  struct HistoryMessage *a = row("AAAAAAAAAAAAA1", "1790000001.000", "");
  struct HistoryMessage *b = row("AAAAAAAAAAAAA2", "1790000001.000", "");
  char *dyn = (char *)MyMalloc(8);
  struct HistoryMessage *m;

  (void)s;
  strcpy(dyn, "multi");
  a->dyn_content = dyn;
  a->dyn_content_len = 5;
  m = hm_merge_by_id(a, b, 10, 0);
  assert_int_equal(count(m), 2);
  assert_ptr_equal(m->dyn_content, dyn);
  assert_null(a->dyn_content);
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* hm_peek_by_id: the page hm_merge_by_id would give, to look at: its
 * copies carry no heap content and the lists keep theirs, so the same
 * lists can still be merged for sending. */
static void test_peek_by_id_leaves_heap_content(void **s)
{
  struct HistoryMessage *a = chain(2, row("AAAAAAAAAAAAA1", "1790000001.000", ""),
                                      row("AAAAAAAAAAAAA3", "1790000003.000", ""));
  struct HistoryMessage *b = row("AAAAAAAAAAAAA2", "1790000002.000", "");
  char *dyn = (char *)MyMalloc(8);
  unsigned char *raw = (unsigned char *)MyMalloc(8);
  struct HistoryMessage *m;

  (void)s;
  strcpy(dyn, "multi");
  a->dyn_content = dyn;
  a->dyn_content_len = 5;
  memcpy(raw, "zstd", 4);
  a->next->raw_content = raw;
  a->next->raw_content_len = 4;

  m = hm_peek_by_id(a, b, 2, 0);
  assert_string_equal(ids(m), "AAAAAAAAAAAAA2 AAAAAAAAAAAAA3");
  assert_null(m->next->raw_content);
  assert_int_equal(m->next->raw_content_len, 0);
  history_free_messages(m);
  m = hm_peek_by_id(a, b, 10, 0);
  assert_string_equal(ids(m), "AAAAAAAAAAAAA1 AAAAAAAAAAAAA2 AAAAAAAAAAAAA3");
  assert_null(m->dyn_content);
  assert_int_equal(m->dyn_content_len, 0);
  history_free_messages(m);
  assert_ptr_equal(a->dyn_content, dyn);
  assert_int_equal(a->dyn_content_len, 5);
  assert_ptr_equal(a->next->raw_content, raw);

  /* and the merge that is sent still gets it */
  m = hm_merge_by_id(a, b, 10, 0);
  assert_ptr_equal(m->dyn_content, dyn);
  assert_ptr_equal(m->next->next->raw_content, raw);
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* Two TAGMSGs of one sender in one millisecond are a semantic match (their
 * content is empty) under two msgids, and may be two messages: the kept
 * one, which has tags of its own, takes no reply tag from the other.  A
 * kept row with no tags still takes them all (W5 Task 1). */
static void test_merge_semantic_match_lends_no_reply(void **s)
{
  struct HistoryMessage *a = row("A-1", "5.000", "+typing=done");
  struct HistoryMessage *b = row("A-2", "5.000", "+draft/react=x;+draft/reply=P");
  struct HistoryMessage *m;

  (void)s;
  a->type = b->type = HISTORY_TAGMSG;
  a->content[0] = b->content[0] = '\0';
  m = hm_merge(a, b, 10, 0);
  assert_non_null(m);
  assert_null(m->next);
  assert_string_equal(m->msgid, "A-1");
  assert_string_equal(m->client_tags, "+typing=done");
  history_free_messages(m);

  /* the same message (msgid, time, type): the reply a partial list lost
   * is lent */
  ircd_strncpy(b->msgid, "A-1", sizeof(b->msgid));
  m = hm_merge(a, b, 10, 0);
  assert_string_equal(m->client_tags, "+typing=done;+draft/reply=P");
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* Rows t1 < t2 < t3 from two legs, limit 2: a forward page keeps the
 * oldest two, a backward page the newest two. */
static void test_merge_trim_direction(void **s)
{
  struct HistoryMessage *a, *b, *m;

  (void)s;
  a = chain(2, row("AAAAAAAAAAAAA1", "1790000001.000", ""),
               row("AAAAAAAAAAAAA3", "1790000003.000", ""));
  b = chain(1, row("AAAAAAAAAAAAA2", "1790000002.000", ""));
  m = hm_merge(a, b, 2, 1);
  assert_int_equal(count(m), 2);
  assert_string_equal(m->timestamp, "1790000001.000");
  assert_string_equal(m->next->timestamp, "1790000002.000");
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);

  a = chain(2, row("AAAAAAAAAAAAA1", "1790000001.000", ""),
               row("AAAAAAAAAAAAA3", "1790000003.000", ""));
  b = chain(1, row("AAAAAAAAAAAAA2", "1790000002.000", ""));
  m = hm_merge(a, b, 2, 0);
  assert_int_equal(count(m), 2);
  assert_string_equal(m->timestamp, "1790000002.000");
  assert_string_equal(m->next->timestamp, "1790000003.000");
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* Two different messages in one millisecond, B from the first leg and A
 * from the second: they come out A, B (store-key order). */
static void test_merge_same_ms_msgid_order(void **s)
{
  struct HistoryMessage *a = row("AAAAAAAAAAAAB1", "1790000000.000", "");
  struct HistoryMessage *b = row("AAAAAAAAAAAAA1", "1790000000.000", "");
  struct HistoryMessage *m;

  (void)s;
  ircd_strncpy(b->content, "y", sizeof(b->content));   /* not a semantic dup */
  m = hm_merge(a, b, 10, 0);
  assert_int_equal(count(m), 2);
  assert_string_equal(m->msgid, "AAAAAAAAAAAAA1");
  assert_string_equal(m->next->msgid, "AAAAAAAAAAAAB1");
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* Heap content moves to the kept copy and leaves the source empty, so the
 * merged list and the source lists can each be freed (2026-09-06).  A
 * dropped duplicate keeps its own. */
static void test_merge_moves_heap_content(void **s)
{
  struct HistoryMessage *a = row("AAAAAAAAAAAAA1", "1790000001.000", "");
  struct HistoryMessage *b = chain(2, row("AAAAAAAAAAAAA1", "1790000001.000", ""),
                                      row("AAAAAAAAAAAAA2", "1790000002.000", ""));
  char *dyn = (char *)MyMalloc(8);
  unsigned char *raw = (unsigned char *)MyMalloc(8);
  char *dup_dyn = (char *)MyMalloc(8);
  struct HistoryMessage *m;

  (void)s;
  strcpy(dyn, "multi");
  a->dyn_content = dyn;
  a->dyn_content_len = 5;
  memcpy(raw, "zstd", 4);
  b->next->raw_content = raw;
  b->next->raw_content_len = 4;
  strcpy(dup_dyn, "multi");
  b->dyn_content = dup_dyn;          /* the duplicate's, dropped */
  b->dyn_content_len = 5;

  m = hm_merge(a, b, 10, 0);
  assert_int_equal(count(m), 2);
  assert_ptr_equal(m->dyn_content, dyn);
  assert_null(a->dyn_content);
  assert_int_equal(a->dyn_content_len, 0);
  assert_ptr_equal(m->next->raw_content, raw);
  assert_null(b->next->raw_content);
  assert_int_equal(b->next->raw_content_len, 0);
  assert_ptr_equal(b->dyn_content, dup_dyn);   /* not moved: freed with b */
  history_free_messages(m);
  history_free_messages(a);
  history_free_messages(b);
}

/* hm_find_dup: the matching row itself, or NULL. */
static void test_find_dup(void **s)
{
  struct HistoryMessage *list = chain(2, row("AAAAAAAAAAAAA1", "1790000001.000", ""),
                                         row("AAAAAAAAAAAAA2", "1790000002.000", ""));
  struct HistoryMessage *same = row("AAAAAAAAAAAAA2", "1790000009.000", "");
  struct HistoryMessage *other = row("AAAAAAAAAAAAA3", "1790000003.000", "");

  (void)s;
  assert_ptr_equal(hm_find_dup(list, same), list->next);
  assert_null(hm_find_dup(list, other));
  assert_null(hm_find_dup(NULL, other));
  history_free_messages(list);
  history_free_messages(same);
  history_free_messages(other);
}

/* The msgids of @a m, space-separated, for one assert_string_equal. */
static const char *ids(const struct HistoryMessage *m)
{
  static char buf[512];
  size_t n = 0;

  buf[0] = '\0';
  for (; m; m = m->next)
    n += (size_t)snprintf(buf + n, sizeof(buf) - n, "%s%s", n ? " " : "", m->msgid);
  return buf;
}

/** The peers' rows as two responders sent them, B's run and then C's (a
 * peer leg is in arrival order), and the local rows; C4 and L4 are two
 * messages of one millisecond.  The local B3 lost its reply tag; C's copy
 * of it has it. */
static void two_runs(struct HistoryMessage **local, struct HistoryMessage **peer)
{
  *local = chain(3, row("L0", "1790000000.500", ""),
                    row("B3", "1790000003.000", "+draft/react=x"),
                    row("L4", "1790000004.000", ""));
  ircd_strncpy((*local)->next->next->content, "another", sizeof((*local)->content));
  *peer = chain(6, row("B1", "1790000001.000", ""), row("B3", "1790000003.000", ""),
                   row("B5", "1790000005.000", ""),
                   row("C2", "1790000002.000", ""), row("C4", "1790000004.000", ""),
                   row("B3", "1790000003.000", "+draft/react=x;+draft/reply=P"));
}

/* Two responders, each with rows the other lacks: the page is in time
 * order whatever order the rows arrived in (a millisecond's rows in msgid
 * order), each message once, and its limit cuts that order -- the newest
 * for a backward page, the oldest for a forward one.  A copy lends the
 * kept row the reply tag it lost, wherever in the arrival order it came. */
static void test_merge_two_responders_runs(void **s)
{
  struct HistoryMessage *local, *peer, *m;

  (void)s;
  two_runs(&local, &peer);
  m = hm_merge(local, peer, 100, 0);
  assert_string_equal(ids(m), "L0 B1 C2 B3 C4 L4 B5");
  assert_string_equal(m->next->next->next->client_tags, "+draft/react=x;+draft/reply=P");
  history_free_messages(m);
  history_free_messages(local);
  history_free_messages(peer);

  two_runs(&local, &peer);
  m = hm_merge(local, peer, 3, 0);              /* LATEST / BEFORE */
  assert_string_equal(ids(m), "C4 L4 B5");
  history_free_messages(m);
  history_free_messages(local);
  history_free_messages(peer);

  two_runs(&local, &peer);
  m = hm_merge(local, peer, 3, 1);              /* AFTER */
  assert_string_equal(ids(m), "L0 B1 C2");
  history_free_messages(m);
  history_free_messages(local);
  history_free_messages(peer);

  /* The peers' rows alone (a storeless server's page). */
  two_runs(&local, &peer);
  m = hm_merge(NULL, peer, 2, 0);
  assert_string_equal(ids(m), "C4 B5");
  history_free_messages(m);
  history_free_messages(local);
  history_free_messages(peer);
}

/* Seven rows a second apart, msgids P1 P2 P3 R Q1 Q2 Q3: the union a
 * federated AROUND page merges when the requester holds P2 P3 R Q1 and a
 * peer missing the P rows sent R Q1 Q2 Q3. */
static struct HistoryMessage *around_union(void)
{
  return chain(7, row("P1", "1790000001.000", ""), row("P2", "1790000002.000", ""),
                  row("P3", "1790000003.000", ""), row("R",  "1790000004.000", ""),
                  row("Q1", "1790000005.000", ""), row("Q2", "1790000006.000", ""),
                  row("Q3", "1790000007.000", ""));
}

/* AROUND msgid=R 4, as a local AROUND page is cut: the newest limit/2 rows
 * before the reference, then the reference and the rows after it up to the
 * limit.  (Keeping the newest four gave R Q1 Q2 Q3: off its reference.) */
static void test_trim_around_centres_on_msgid_ref(void **s)
{
  struct HistoryMessage *m;

  (void)s;
  m = hm_trim_around(around_union(), 4, 1790000004000ULL, "R");
  assert_string_equal(ids(m), "P2 P3 R Q1");
  history_free_messages(m);

  /* An odd limit: the after side takes the extra row. */
  m = hm_trim_around(around_union(), 5, 1790000004000ULL, "R");
  assert_string_equal(ids(m), "P2 P3 R Q1 Q2");
  history_free_messages(m);
}

/* Fewer rows before the reference than half the limit: the rows after it
 * fill the rest.  Fewer after: the before side is NOT topped up past
 * limit/2 -- a local AROUND page is not either. */
static void test_trim_around_short_sides(void **s)
{
  struct HistoryMessage *m;

  (void)s;
  m = hm_trim_around(around_union(), 4, 1790000002000ULL, "P2");
  assert_string_equal(ids(m), "P1 P2 P3 R");
  m = hm_trim_around(m, 4, 1790000006000ULL, "Q2");   /* before: P1 P2 P3 R */
  assert_string_equal(ids(m), "P3 R");
  history_free_messages(m);
}

/* A timestamp reference: the rows in its own millisecond belong to the
 * after side (a local AROUND anchors its after-walk one ms earlier); a
 * msgid reference splits that millisecond at the reference row, in msgid
 * order. */
static void test_trim_around_same_ms(void **s)
{
  struct HistoryMessage *m;

  (void)s;
  m = chain(4, row("A", "1790000003.000", ""), row("M3", "1790000004.000", ""),
               row("M5", "1790000004.000", ""), row("M7", "1790000005.000", ""));
  m = hm_trim_around(m, 2, 1790000004000ULL, NULL);
  assert_string_equal(ids(m), "A M3");
  history_free_messages(m);

  m = chain(4, row("A", "1790000003.000", ""), row("M3", "1790000004.000", ""),
               row("M5", "1790000004.000", ""), row("M7", "1790000004.000", ""));
  m = hm_trim_around(m, 2, 1790000004000ULL, "M5");
  assert_string_equal(ids(m), "M3 M5");
  history_free_messages(m);
}

/* Nothing to cut under the limit; an empty list stays empty. */
static void test_trim_around_under_limit(void **s)
{
  struct HistoryMessage *m;

  (void)s;
  m = hm_trim_around(around_union(), 10, 1790000004000ULL, "R");
  assert_int_equal(count(m), 7);
  history_free_messages(m);
  assert_null(hm_trim_around(NULL, 4, 1790000004000ULL, "R"));
}

/* ---- hm_around_last: the last AROUND page, told from two lists' pages ---- */

/** history_query_around's rule for the last page, on what one walk finds:
 * @a b rows before the reference, @a a after it, @a c its own row. */
static int one_walk_last(int b, int a, int c, int limit)
{
  int half = limit / 2, got_before = b < half ? b : half;
  int after_limit = limit - got_before - c, before_done, after_done;

  before_done = half > 0 ? got_before < half : b == 0;
  if (after_limit > 0)
    after_done = (a < after_limit ? a : after_limit) < after_limit;
  else
    after_done = before_done ? a == 0 : 0;
  return before_done && after_done;
}

/** @a b rows before millisecond 1790000000500, the row "R" at it when
 * @a c, and @a a rows after it (from the millisecond itself when the
 * reference is a time); msgids start with @a tag. */
static struct HistoryMessage *around_side(char tag, int b, int c, int a, int by_time)
{
  struct HistoryMessage *head = NULL, **tail = &head;
  char id[16], ts[24];
  int i;

  for (i = 0; i < b; i++) {
    snprintf(id, sizeof(id), "%cb%d", tag, i);
    snprintf(ts, sizeof(ts), "1790000000.%03d", 100 + 10 * i + (tag == 'S'));
    *tail = row(id, ts, "");
    tail = &(*tail)->next;
  }
  if (c) {
    *tail = row("R", "1790000000.500", "");
    tail = &(*tail)->next;
  }
  for (i = 0; i < a; i++) {
    snprintf(id, sizeof(id), "%ca%d", tag, i);
    snprintf(ts, sizeof(ts), "1790000000.%03d",
             (by_time ? 500 : 501) + 10 * i + (tag == 'S'));
    *tail = row(id, ts, "");
    tail = &(*tail)->next;
  }
  return head;
}

/* Every split of a small conversation between two lists, every limit: the
 * two lists' own AROUND pages, merged, say "last" exactly when one walk
 * over all the rows would -- with each list's own walk asked too, which a
 * page of one row needs. */
static void test_around_last_is_the_rule_of_one_walk(void **s)
{
  struct hm_pos p;
  int limit, bs, as, bo, ao, c, by_time, checked = 0;

  (void)s;
  p.ms = 1790000000500ULL;
  for (limit = 1; limit <= 7; limit++)
    for (bs = 0; bs <= 4; bs++)
      for (as = 0; as <= 4; as++)
        for (bo = 0; bo <= 4; bo++)
          for (ao = 0; ao <= 4; ao++)
            for (c = 0; c <= 2; c++)          /* none; the store's; the other's */
              for (by_time = 0; by_time <= (c == 0); by_time++) {
                struct HistoryMessage *ps, *po, *u;
                int ns, no, done_o, exact, got;

                p.msgid = by_time ? NULL : "R";
                ps = hm_page_select(around_side('S', bs, c == 1, as, by_time),
                                    HM_PAGE_AROUND, &p, NULL, limit, &ns, &exact);
                po = hm_page_select(around_side('O', bo, c == 2, ao, by_time),
                                    HM_PAGE_AROUND, &p, NULL, limit, &no, &done_o);
                u = hm_merge_by_id(ps, po, INT_MAX, 0);
                got = one_walk_last(bs, as, c == 1, limit) && done_o
                      && hm_around_last(u, limit, p.ms, p.msgid);
                if (got != one_walk_last(bs + bo, as + ao, c != 0, limit))
                  fail_msg("limit %d: store %d before, %d after; other %d before, "
                           "%d after; centre %d; by time %d: said %d",
                           limit, bs, as, bo, ao, c, by_time, got);
                history_free_messages(u);
                history_free_messages(ps);
                history_free_messages(po);
                checked++;
              }
  assert_true(checked > 10000);
  assert_int_equal(hm_around_last(NULL, 4, p.ms, "R"), 1);
}

/* The row a reaction or REDACT hangs on, by the reply index's own rule
 * (history.c: a TAGMSG's +reply, else +draft/reply; a REDACT's first
 * content word); anything else hangs on nothing. */
static void test_context_parent(void **s)
{
  char buf[HISTORY_MSGID_LEN];
  struct HistoryMessage *m = row("C", "1790000004.000", "+draft/react=x;+reply=PARENT");

  (void)s;
  m->type = HISTORY_TAGMSG;
  assert_string_equal(hm_context_parent(m, buf, sizeof buf), "PARENT");
  ircd_strncpy(m->client_tags, "+draft/reply=OLD;+draft/react=x", sizeof(m->client_tags));
  assert_string_equal(hm_context_parent(m, buf, sizeof buf), "OLD");
  ircd_strncpy(m->client_tags, "+draft/reply=OLD;+reply=NEW", sizeof(m->client_tags));
  assert_string_equal(hm_context_parent(m, buf, sizeof buf), "NEW");
  ircd_strncpy(m->client_tags, "+xreply=NO;+draft/react=x", sizeof(m->client_tags));
  assert_null(hm_context_parent(m, buf, sizeof buf));

  m->type = HISTORY_REDACT;
  ircd_strncpy(m->client_tags, "", sizeof(m->client_tags));
  ircd_strncpy(m->content, "TARGET :spam", sizeof(m->content));
  assert_string_equal(hm_context_parent(m, buf, sizeof buf), "TARGET");
  ircd_strncpy(m->content, "TARGET", sizeof(m->content));
  assert_string_equal(hm_context_parent(m, buf, sizeof buf), "TARGET");

  /* A reply is a message in its own right, never context. */
  m->type = HISTORY_PRIVMSG;
  ircd_strncpy(m->client_tags, "+reply=PARENT", sizeof(m->client_tags));
  assert_null(hm_context_parent(m, buf, sizeof buf));
  history_free_messages(m);
}

/* ---- W5 Task 14: the children request's pure parts ---- */

static int received_calls;
static int received_always;      /* 0 or 1: a constant answer; -1: received_from */
static uint64_t received_from;   /* received(ms) = ms >= received_from */

/* A store's "was [ms, now] received here, clear of every absence?" */
static int fake_received(uint64_t ms, void *ctx)
{
  (void)ctx;
  received_calls++;
  if (received_always >= 0)
    return received_always;
  return ms >= received_from;
}

/* a(1000) b(2000) [context c(2500)] d(3000) e(4000), times in ms. */
static struct HistoryMessage *wanted_rows(void)
{
  struct HistoryMessage *m = chain(5, row("a", "1.000", ""), row("b", "2.000", ""),
                                      row("c", "2.500", ""), row("d", "3.000", ""),
                                      row("e", "4.000", ""));
  m->next->next->is_context = 1;
  return m;
}

/* received() rejects [b, now] and passes [d, now]: a and b are asked
 * about.  The oldest (a) is rejected and the newest (e) passes, so a
 * bisection finds the cut: a, e, b, d -- four calls for four rows. */
static void test_children_wanted_cuts_at_newest_unreceived(void **s)
{
  struct HistoryMessage *m = wanted_rows();
  const char *out[5] = { NULL, NULL, NULL, NULL, NULL };

  (void)s;
  received_calls = 0;
  received_always = -1;
  received_from = 3000;
  assert_int_equal(hm_children_wanted(m, fake_received, NULL, out, 5), 2);
  assert_string_equal(out[0], "a");
  assert_string_equal(out[1], "b");
  assert_null(out[2]);
  assert_int_equal(received_calls, 4);
  history_free_messages(m);
}

/* H2: the second children request.  The page's peer-only rows -- not
 * context, not a local row, not asked about already, each msgid once --
 * in time order whatever order they came in, cut by the same rule. */
static int listed_x(const char *msgid, void *ctx)
{
  (void)ctx;
  return strcmp(msgid, "x") == 0;
}

static void test_peer_children_wanted(void **s)
{
  /* peers' rows as they came: q(3.0) p(1.0) [ctx k] x(0.5, asked) l(2.0,
   * local) p again (another store's copy) r(5.0), and m: l under another
   * msgid (the same time, sender and text) */
  struct HistoryMessage *peer = chain(8, row("q", "3.000", ""), row("p", "1.000", ""),
                                      row("k", "1.500", ""), row("x", "0.500", ""),
                                      row("l", "2.000", ""), row("p", "1.000", ""),
                                      row("r", "5.000", ""), row("m", "2.000", ""));
  struct HistoryMessage *local = row("l", "2.000", "");
  const char *out[8] = { NULL };

  (void)s;
  peer->next->next->is_context = 1;
  received_calls = 0;
  received_always = -1;
  received_from = 4000;                 /* rejects [p..q], passes [r, now] */
  assert_int_equal(hm_peer_children_wanted(peer, local, INT_MAX, 0, 0, 0, NULL, listed_x, NULL,
                                           fake_received, NULL, out, 8), 2);
  assert_string_equal(out[0], "p");
  assert_string_equal(out[1], "q");
  assert_null(out[2]);
  /* Where the page's limit cuts it: the newest 3 of x p l q r are l q r,
   * the oldest 3 x p l. */
  assert_int_equal(hm_peer_children_wanted(peer, local, 3, 0, 0, 0, NULL, listed_x, NULL,
                                           fake_received, NULL, out, 8), 1);
  assert_string_equal(out[0], "q");
  assert_int_equal(hm_peer_children_wanted(peer, local, 3, 1, 0, 0, NULL, listed_x, NULL,
                                           fake_received, NULL, out, 8), 1);
  assert_string_equal(out[0], "p");
  assert_int_equal(hm_peer_children_wanted(peer, local, INT_MAX, 0, 0, 0, NULL, listed_x, NULL,
                                           fake_received, NULL, out, 1), 1);
  assert_string_equal(out[0], "p");     /* max */
  received_always = 1;
  assert_int_equal(hm_peer_children_wanted(peer, local, INT_MAX, 0, 0, 0, NULL, listed_x, NULL,
                                           fake_received, NULL, out, 8), 0);
  assert_int_equal(hm_peer_children_wanted(NULL, local, INT_MAX, 0, 0, 0, NULL, listed_x, NULL,
                                           fake_received, NULL, out, 8), 0);
  history_free_messages(peer);
  history_free_messages(local);
}

/* H2 fix round: the rows asked about are the rows the page keeps, picked
 * as hm_merge picks them.  LATEST 1 from two responders: B sends the newer
 * q first, C the older p after it; the page keeps q, and q is asked. */
static void test_peer_children_wanted_in_arrival_order(void **s)
{
  struct HistoryMessage *peer = chain(2, row("q", "3.000", ""), row("p", "1.000", ""));
  struct HistoryMessage *page;
  const char *out[4] = { NULL };

  (void)s;
  received_always = -1;
  received_from = 4000;
  page = hm_merge(NULL, peer, 1, 0);
  assert_non_null(page);
  assert_string_equal(page->msgid, "q");
  assert_null(page->next);
  history_free_messages(page);
  assert_int_equal(hm_peer_children_wanted(peer, NULL, 1, 0, 0, 0, NULL, listed_x,
                                           NULL, fake_received, NULL, out, 4), 1);
  assert_string_equal(out[0], "q");
  history_free_messages(peer);
}

/* A peer's copy of a local row under another msgid takes no place of the
 * page's: the newest 3 of p l(=m) q are all three, so p and q are asked. */
static void test_peer_children_wanted_semantic_duplicate(void **s)
{
  struct HistoryMessage *peer = chain(3, row("p", "1.000", ""), row("m", "2.000", ""),
                                      row("q", "3.000", ""));
  struct HistoryMessage *local = row("l", "2.000", "");
  const char *out[4] = { NULL };

  (void)s;
  received_always = -1;
  received_from = 4000;
  assert_int_equal(hm_peer_children_wanted(peer, local, 3, 0, 0, 0, NULL, listed_x,
                                           NULL, fake_received, NULL, out, 4), 2);
  assert_string_equal(out[0], "p");
  assert_string_equal(out[1], "q");
  history_free_messages(peer);
  history_free_messages(local);
}

/* An AROUND page: AROUND 2 at 3.000 keeps l (the newest before) and q (the
 * reference's millisecond), as hm_trim_around does; p and r are not on it. */
static void test_peer_children_wanted_around(void **s)
{
  struct HistoryMessage *peer = chain(3, row("r", "5.000", ""), row("q", "3.000", ""),
                                      row("p", "1.000", ""));
  struct HistoryMessage *local = row("l", "2.000", "");
  const char *out[4] = { NULL };

  (void)s;
  received_always = -1;
  received_from = 6000;
  assert_int_equal(hm_peer_children_wanted(peer, local, 2, 0, 1, 3000, NULL, listed_x,
                                           NULL, fake_received, NULL, out, 4), 1);
  assert_string_equal(out[0], "q");
  history_free_messages(peer);
  history_free_messages(local);
}

/* Every row's context range was received: nothing to ask.  The oldest
 * row passing settles it: one call. */
static void test_children_wanted_all_received(void **s)
{
  struct HistoryMessage *m = wanted_rows();
  const char *out[5] = { NULL, NULL, NULL, NULL, NULL };

  (void)s;
  received_calls = 0;
  received_always = 1;
  assert_int_equal(hm_children_wanted(m, fake_received, NULL, out, 5), 0);
  assert_null(out[0]);
  assert_int_equal(received_calls, 1);   /* the oldest row passes: so do the rest */
  history_free_messages(m);
}

/* None was: every non-context row, in time order; the context row c is no
 * parent (no context of context).  The oldest and the newest both reject:
 * two calls. */
static void test_children_wanted_none_received_skips_context(void **s)
{
  struct HistoryMessage *m = wanted_rows();
  const char *out[5] = { NULL, NULL, NULL, NULL, NULL };

  (void)s;
  received_calls = 0;
  received_always = 0;
  assert_int_equal(hm_children_wanted(m, fake_received, NULL, out, 5), 4);
  assert_string_equal(out[0], "a");
  assert_string_equal(out[1], "b");
  assert_string_equal(out[2], "d");
  assert_string_equal(out[3], "e");
  assert_null(out[4]);
  assert_int_equal(received_calls, 2);
  history_free_messages(m);
}

/* A full page (1000 rows, one a second): wherever the cut falls, the ids
 * are every row up to it and received() runs at most ceil(log2 n) + 2
 * times (fix round 1: the per-row check reads the window record and scans
 * every storage peer's absences). */
static void test_children_wanted_bisects(void **s)
{
  enum { N = 1000 };
  static const int cuts[] = { -1, 0, 1, 2, 499, 500, 997, 998, 999 };
  struct HistoryMessage *head = NULL, *tail = NULL, *m;
  static const char *out[N];
  char id[16], ts[24];
  size_t c;
  int i;

  (void)s;
  for (i = 0; i < N; i++) {
    snprintf(id, sizeof id, "R%04d", i);
    snprintf(ts, sizeof ts, "%d.000", i + 1);
    m = row(id, ts, "");
    if (tail)
      tail->next = m;
    else
      head = m;
    tail = m;
  }
  for (c = 0; c < sizeof(cuts) / sizeof(cuts[0]); c++) {
    int k = cuts[c];   /* rows 0..k rejected (-1: none) */
    received_calls = 0;
    received_always = -1;
    received_from = (uint64_t)(k + 2) * 1000ULL;   /* row i is at (i + 1) * 1000 ms */
    assert_int_equal(hm_children_wanted(head, fake_received, NULL, out, N), k + 1);
    if (k >= 0) {
      assert_string_equal(out[0], "R0000");
      snprintf(id, sizeof id, "R%04d", k);
      assert_string_equal(out[k], id);
    }
    assert_true(received_calls <= 12);   /* ceil(log2 1000) + 2 */
  }
  history_free_messages(head);
}

/* At most max ids are written, nothing past them. */
static void test_children_wanted_max(void **s)
{
  struct HistoryMessage *m = wanted_rows();
  const char *sentinel = "untouched";
  const char *out[4] = { NULL, NULL, sentinel, sentinel };

  (void)s;
  received_calls = 0;
  received_always = 0;
  assert_int_equal(hm_children_wanted(m, fake_received, NULL, out, 2), 2);
  assert_non_null(out[0]);
  assert_non_null(out[1]);
  assert_ptr_equal(out[2], sentinel);
  assert_ptr_equal(out[3], sentinel);
  assert_int_equal(hm_children_wanted(NULL, fake_received, NULL, out, 2), 0);
  history_free_messages(m);
}

/* Packing a CH Q K line's list: whole ids, space-separated, within room. */
static void test_pack_ids_room(void **s)
{
  const char *const in[3] = { "AAAAAAAAAAAAA1", "AAAAAAAAAAAAA2", "AAAAAAAAAAAAA3" };
  char out[64];

  (void)s;
  assert_int_equal(hm_pack_ids(in, 3, 0, 29, out, sizeof out), 2);
  assert_string_equal(out, "AAAAAAAAAAAAA1 AAAAAAAAAAAAA2");
  assert_int_equal(hm_pack_ids(in, 3, 0, 13, out, sizeof out), 0);
  assert_int_equal(hm_pack_ids(in, 3, 2, 14, out, sizeof out), 1);
  assert_string_equal(out, "AAAAAAAAAAAAA3");
  /* The output buffer bounds it too. */
  assert_int_equal(hm_pack_ids(in, 3, 0, 500, out, 20), 1);
  assert_string_equal(out, "AAAAAAAAAAAAA1");
  assert_int_equal(hm_pack_ids(in, 3, 3, 500, out, sizeof out), 0);
}

/* Parsing a CH Q K list in place: runs of spaces, an over-long token
 * skipped, at most max. */
static void test_parse_ids_tokens(void **s)
{
  char l1[] = "a  b c";
  char l2[128];
  char l3[] = "a b c";
  char l4[] = "  ";
  const char *out[4];
  int i;

  (void)s;
  assert_int_equal(hm_parse_ids(l1, out, 4), 3);
  assert_string_equal(out[0], "a");
  assert_string_equal(out[1], "b");
  assert_string_equal(out[2], "c");

  strcpy(l2, "x ");
  for (i = 0; i < 70; i++)
    strcat(l2, "L");
  strcat(l2, " y");
  assert_int_equal(hm_parse_ids(l2, out, 4), 2);
  assert_string_equal(out[0], "x");
  assert_string_equal(out[1], "y");

  assert_int_equal(hm_parse_ids(l3, out, 2), 2);
  assert_string_equal(out[0], "a");
  assert_string_equal(out[1], "b");

  assert_int_equal(hm_parse_ids(l4, out, 4), 0);
  assert_int_equal(hm_parse_ids(NULL, out, 4), 0);
}

/* A context row on @a parent. */
static struct HistoryMessage *ctx_row(const char *msgid, const char *ts, const char *parent)
{
  struct HistoryMessage *m = row(msgid, ts, "");

  m->type = HISTORY_TAGMSG;
  m->is_context = 1;
  ircd_strncpy(m->ctx_parent, parent, sizeof(m->ctx_parent));
  return m;
}

/* A spliced child goes after its parent's existing context run. */
/* H5: a kept copy with a partial tag list takes the reply tag a copy
 * carries, and keeps its own; one with a reply of its own takes nothing. */
static void test_lend_tags_adds_a_lost_reply(void **s)
{
  struct HistoryMessage *m = row("A", "1.000", "+draft/react=x");

  (void)s;
  hm_lend_tags(m, "+draft/react=x;+draft/reply=P");
  assert_string_equal(m->client_tags, "+draft/react=x;+draft/reply=P");
  hm_lend_tags(m, "+reply=Q");
  assert_string_equal(m->client_tags, "+draft/react=x;+draft/reply=P");
  hm_lend_tags(m, "");
  assert_string_equal(m->client_tags, "+draft/react=x;+draft/reply=P");
  history_free_messages(m);
}

/* H5: the splice lends to the row under the copy's own msgid, not to an
 * earlier row that matches it only semantically. */
static void test_splice_lends_to_the_exact_row(void **s)
{
  struct HistoryMessage *e = row("E", "2.000", ""), *x = row("X", "2.000", "");
  struct HistoryMessage *merged, *c = ctx_row("X", "2.000", "P");

  (void)s;
  e->type = x->type = HISTORY_TAGMSG;
  e->content[0] = x->content[0] = '\0';
  merged = chain(3, row("P", "1.000", ""), e, x);
  ircd_strncpy(c->client_tags, "+draft/react=y;+reply=P", sizeof(c->client_tags));
  c->content[0] = '\0';
  hm_splice_context(merged, c);
  assert_string_equal(e->client_tags, "");
  assert_string_equal(x->client_tags, "+draft/react=y;+reply=P");
  history_free_messages(merged);
}

static void test_splice_after_context_run(void **s)
{
  struct HistoryMessage *merged = chain(3, row("P", "1.000", ""), ctx_row("x", "2.000", "P"),
                                           row("Q", "3.000", ""));

  (void)s;
  hm_splice_context(merged, ctx_row("y", "2.500", "P"));
  assert_string_equal(ids(merged), "P x y Q");
  history_free_messages(merged);
}

/* Freed, merged unchanged: a duplicate of a child already there (by
 * msgid), a child whose parent is not on the page, and a child whose
 * parent is itself context (no context of context). */
static void test_splice_drops_dup_and_orphan(void **s)
{
  struct HistoryMessage *merged = chain(3, row("P", "1.000", ""), ctx_row("x", "2.000", "P"),
                                           row("Q", "3.000", ""));
  int before = count(merged);

  (void)s;
  hm_splice_context(merged, chain(3, ctx_row("x", "2.200", "P"),
                                     ctx_row("z", "2.300", "NOPE"),
                                     ctx_row("w", "2.400", "x")));
  assert_int_equal(count(merged), before);
  assert_string_equal(ids(merged), "P x Q");
  history_free_messages(merged);
}

/* hm_splice_context_by_id: children that are rows of this server, where
 * a msgid is a message.  Two reactions of one sender in one millisecond
 * are two children, and a child that only resembles a row of the page
 * (same sender, time, type and empty content) still hangs on its parent;
 * hm_splice_context drops both.  A child whose msgid the page holds, or
 * whose parent it does not, goes as there. */
static void test_splice_by_id_keeps_same_ms_twins(void **s)
{
  struct HistoryMessage *e = row("E", "2.000", "+draft/react=a;+reply=Q");
  struct HistoryMessage *merged;
  struct HistoryMessage *c1, *c2, *c3, *c4;

  (void)s;
  e->type = HISTORY_TAGMSG;
  e->content[0] = '\0';
  merged = chain(3, row("P", "1.000", ""), e, row("Q", "3.000", ""));
  c1 = ctx_row("X", "2.000", "P");
  c2 = ctx_row("Y", "2.000", "P");
  c3 = ctx_row("E", "2.000", "P");      /* on the page under its msgid */
  c4 = ctx_row("Z", "2.000", "NOPE");   /* its parent is not on the page */
  c1->type = c2->type = c3->type = c4->type = HISTORY_TAGMSG;
  c1->content[0] = c2->content[0] = c3->content[0] = c4->content[0] = '\0';

  hm_splice_context_by_id(merged, chain(4, c1, c2, c3, c4));
  assert_string_equal(ids(merged), "P X Y E Q");
  history_free_messages(merged);

  /* the federated rule, for the same children */
  e = row("E", "2.000", "");
  e->type = HISTORY_TAGMSG;
  e->content[0] = '\0';
  merged = chain(3, row("P", "1.000", ""), e, row("Q", "3.000", ""));
  c1 = ctx_row("X", "2.000", "P");
  c2 = ctx_row("Y", "2.000", "P");
  c1->type = c2->type = HISTORY_TAGMSG;
  c1->content[0] = c2->content[0] = '\0';
  hm_splice_context(merged, chain(2, c1, c2));
  assert_string_equal(ids(merged), "P E Q");
  history_free_messages(merged);
}

/* A requester's own child takes its place among the children its parent
 * already has, by time and then msgid, where the store's walk would have
 * hung it had it been stored (it went after all of them, whatever its
 * time).  The children of other stores still go after the run. */
static void test_splice_by_id_places_a_child_by_time(void **s)
{
  struct HistoryMessage *merged, *c;

  (void)s;
  /* P has stored children at 3 and 5; Q has one at 7 */
  merged = chain(5, row("P", "1.000", ""), ctx_row("C3", "3.000", "P"),
                 ctx_row("C5", "5.000", "P"), row("Q", "6.000", ""),
                 ctx_row("D7", "7.000", "Q"));
  hm_splice_context_by_id(merged,
                          chain(6, ctx_row("O4", "4.000", "P"),   /* between */
                                ctx_row("O2", "2.000", "P"),      /* first */
                                ctx_row("O9", "9.000", "P"),      /* last */
                                ctx_row("C3a", "3.000", "P"),     /* a tie: by msgid */
                                ctx_row("C2z", "3.000", "P"),
                                ctx_row("O8", "8.000", "Q")));
  assert_string_equal(ids(merged), "P O2 C2z C3 C3a O4 C5 O9 Q D7 O8");
  for (c = merged; c; c = c->next)
    assert_int_equal(c->is_context, strcmp(c->msgid, "P") && strcmp(c->msgid, "Q"));
  history_free_messages(merged);

  /* the federated rule, for the same children: after the run */
  merged = chain(3, row("P", "1.000", ""), ctx_row("C3", "3.000", "P"),
                 ctx_row("C5", "5.000", "P"));
  hm_splice_context(merged, chain(2, ctx_row("O4", "4.000", "P"),
                                  ctx_row("O2", "2.000", "P")));
  assert_string_equal(ids(merged), "P C3 C5 O4 O2");
  history_free_messages(merged);
}

/* ---- W5 Task 15: redaction and context on history pages ---- */

/* A row of @a type; a REDACT's content names @a target_msgid. */
static struct HistoryMessage *typed(const char *msgid, const char *ts, int type,
                                    const char *target_msgid)
{
  struct HistoryMessage *m = row(msgid, ts, "");

  m->type = type;
  if (type == HISTORY_REDACT)
    ircd_strncpy(m->content, target_msgid, sizeof(m->content));
  else if (type == HISTORY_TAGMSG)
    m->content[0] = '\0';
  return m;
}

/* A context row (history_attach_context's: is_context, no ctx_parent). */
static struct HistoryMessage *as_ctx(struct HistoryMessage *m)
{
  m->is_context = 1;
  return m;
}

/* The local-store check a page runs on a context row (F-2): an answer per
 * msgid prefix ("RED" redacted, "ERR" unreadable, else not), and a count. */
static int redacted_calls;
static int fake_redacted(const struct HistoryMessage *m, void *arg)
{
  (void)arg;
  redacted_calls++;
  if (strncmp(m->msgid, "RED", 3) == 0)
    return 1;
  if (strncmp(m->msgid, "ERR", 3) == 0)
    return -1;
  return 0;
}

/* F-6: no cap on the REDACT targets.  150 messages and their 150 REDACT
 * rows on one page (the old filter kept 100 targets and showed the rest):
 * every message goes, every REDACT stays.  Then the same with the REDACTs
 * as context, each after its message. */
static void test_redact_filter_no_cap(void **s)
{
  struct HistoryMessage *head = NULL, **tp = &head, *m;
  char id[16], ts[24], tgt[16];
  int i, n;

  (void)s;
  for (i = 0; i < 150; i++) {
    snprintf(id, sizeof id, "M%03d", i);
    snprintf(ts, sizeof ts, "1790000%03d.000", i);
    *tp = typed(id, ts, HISTORY_PRIVMSG, NULL);
    tp = &(*tp)->next;
  }
  for (i = 0; i < 150; i++) {
    snprintf(id, sizeof id, "D%03d", i);
    snprintf(ts, sizeof ts, "1790001%03d.000", i);
    snprintf(tgt, sizeof tgt, "M%03d", 149 - i);
    *tp = typed(id, ts, HISTORY_REDACT, tgt);
    tp = &(*tp)->next;
  }
  n = hm_redact_filter(&head, 300, NULL, NULL, NULL);
  assert_int_equal(n, 150);
  assert_int_equal(count(head), 150);
  for (m = head; m; m = m->next)
    assert_int_equal(m->type, HISTORY_REDACT);
  history_free_messages(head);

  head = NULL;
  tp = &head;
  for (i = 0; i < 150; i++) {
    snprintf(id, sizeof id, "M%03d", i);
    snprintf(ts, sizeof ts, "1790000%03d.000", i);
    *tp = typed(id, ts, HISTORY_PRIVMSG, NULL);
    tp = &(*tp)->next;
    snprintf(id, sizeof id, "D%03d", i);
    snprintf(tgt, sizeof tgt, "M%03d", i);
    *tp = as_ctx(typed(id, "1790009000.000", HISTORY_REDACT, tgt));
    tp = &(*tp)->next;
  }
  n = hm_redact_filter(&head, 150, NULL, NULL, NULL);
  assert_int_equal(n, 150);
  for (m = head; m; m = m->next)
    assert_int_equal(m->type, HISTORY_REDACT);
  history_free_messages(head);
}

/* F-7: a message dropped for redaction takes its context reactions with
 * it, never its REDACT rows; another row's context stays.  A reaction
 * dropped that way is not looked up (F-2's check runs on survivors). */
static void test_redact_filter_drops_children_of_redacted(void **s)
{
  struct HistoryMessage *head = chain(6,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      as_ctx(typed("R", "5.000", HISTORY_TAGMSG, NULL)),
      as_ctx(typed("D", "6.000", HISTORY_REDACT, "M")),
      as_ctx(typed("R1", "7.000", HISTORY_TAGMSG, NULL)),
      typed("N", "2.000", HISTORY_PRIVMSG, NULL),
      as_ctx(typed("R2", "8.000", HISTORY_TAGMSG, NULL)));

  (void)s;
  redacted_calls = 0;
  assert_int_equal(hm_redact_filter(&head, 2, NULL, fake_redacted, NULL), 3);
  assert_string_equal(ids(head), "D N R2");
  assert_int_equal(redacted_calls, 1);
  history_free_messages(head);
}

/* F-2: each surviving context row that could be a target is checked once
 * against the local store: redacted or unreadable (fail closed) goes.  A
 * row, a REDACT row and a context reaction a REDACT of the list names are
 * not looked up. */
static void test_redact_filter_checks_context(void **s)
{
  struct HistoryMessage *head = chain(8,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      as_ctx(typed("REDa", "5.000", HISTORY_TAGMSG, NULL)),
      as_ctx(typed("ERRb", "6.000", HISTORY_TAGMSG, NULL)),
      as_ctx(typed("okc", "7.000", HISTORY_TAGMSG, NULL)),
      as_ctx(typed("okd", "7.500", HISTORY_TAGMSG, NULL)),
      as_ctx(typed("REDe", "8.000", HISTORY_REDACT, "okd")),
      typed("REDrow", "2.000", HISTORY_TAGMSG, NULL),
      typed("N", "3.000", HISTORY_PRIVMSG, NULL));

  (void)s;
  redacted_calls = 0;
  assert_int_equal(hm_redact_filter(&head, 3, NULL, fake_redacted, NULL), 5);
  assert_string_equal(ids(head), "M okc REDe REDrow N");
  assert_int_equal(redacted_calls, 3);   /* REDa, ERRb, okc */
  history_free_messages(head);
}

/* Nothing dropped: the count comes back as given (here 7, not the list's
 * length); no check without a callback (a server with no store has no
 * authority to ask).  With one, the redacted context row goes and the
 * count is the rows left. */
static void test_redact_filter_nothing_dropped(void **s)
{
  struct HistoryMessage *head = chain(3,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      as_ctx(typed("REDx", "5.000", HISTORY_TAGMSG, NULL)),
      typed("N", "2.000", HISTORY_PRIVMSG, NULL));

  (void)s;
  assert_int_equal(hm_redact_filter(&head, 7, NULL, NULL, NULL), 7);
  assert_string_equal(ids(head), "M REDx N");
  redacted_calls = 0;
  assert_int_equal(hm_redact_filter(&head, 7, NULL, fake_redacted, NULL), 2);
  assert_int_equal(redacted_calls, 1);
  assert_string_equal(ids(head), "M N");
  history_free_messages(head);
  head = NULL;
  assert_int_equal(hm_redact_filter(&head, 0, NULL, fake_redacted, NULL), 0);
  assert_int_equal(hm_redact_filter(NULL, 0, NULL, NULL, NULL), 0);
}

/* The fail-closed form (the target set could not be allocated): every row
 * a REDACT could name goes, context or not; REDACTs and events stay. */
static void test_redact_filter_closed(void **s)
{
  struct HistoryMessage *head = chain(6,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      as_ctx(typed("R", "5.000", HISTORY_TAGMSG, NULL)),
      typed("J", "2.000", HISTORY_JOIN, NULL),
      typed("D", "3.000", HISTORY_REDACT, "X"),
      typed("N", "4.000", HISTORY_NOTICE, NULL),
      typed("ML", "4.500", HISTORY_MULTILINE, NULL));

  (void)s;
  assert_int_equal(hm_redact_filter_closed(&head, 5), 2);
  assert_string_equal(ids(head), "J D");
  history_free_messages(head);
}

/* A reaction with +reply=@a parent. */
static struct HistoryMessage *reaction(const char *msgid, const char *ts, const char *parent)
{
  char tags[128];
  struct HistoryMessage *m;

  snprintf(tags, sizeof tags, "+draft/react=x;+reply=%s", parent);
  m = row(msgid, ts, tags);
  m->type = HISTORY_TAGMSG;
  m->content[0] = '\0';
  return m;
}

/* F-3: a page-leg row with no declaration is context when its own parent
 * is a row of the page: a local row, or a peer row that hangs on nothing
 * itself.  A child of a child, an orphan and a duplicate of a local row
 * stay rows (the merge decides them, as before). */
static void test_page_parent_derives_context(void **s)
{
  struct HistoryMessage *local = chain(2, row("P", "1.000", ""),
                                          reaction("dup", "1.500", "P"));
  struct HistoryMessage *peer = chain(7,
      reaction("rr", "6.000", "r1"),          /* child of a child: before it */
      row("A", "2.000", ""),
      reaction("r1", "3.000", "P"),           /* local parent */
      reaction("r2", "4.000", "A"),           /* peer parent */
      typed("rd", "5.000", HISTORY_REDACT, "A"),
      reaction("r3", "7.000", "GONE"),        /* parent not on the page */
      reaction("dup", "1.500", "P"));         /* the local row's copy */
  struct HistoryMessage *ctx = NULL;
  char buf[HISTORY_MSGID_LEN];

  (void)s;
  assert_string_equal(hm_page_parent(peer->next->next, local, peer, buf, sizeof buf), "P");
  assert_null(hm_page_parent(peer, local, peer, buf, sizeof buf));
  assert_null(hm_page_parent(peer->next, local, peer, buf, sizeof buf));
  assert_int_equal(hm_derive_context(&peer, local, &ctx), 3);
  assert_string_equal(ids(peer), "rr A r3 dup");
  assert_string_equal(ids(ctx), "r1 r2 rd");
  assert_int_equal(ctx->is_context, 1);
  assert_string_equal(ctx->ctx_parent, "P");
  assert_string_equal(ctx->next->ctx_parent, "A");
  assert_string_equal(ctx->next->next->ctx_parent, "A");
  /* Appended after what the list already held. */
  {
    struct HistoryMessage *more = chain(1, reaction("r4", "8.000", "A"));
    assert_int_equal(hm_derive_context(&more, NULL, &ctx), 0);   /* A is not local */
    assert_string_equal(ids(more), "r4");
    peer->next->next->next->next = more;   /* dup -> r4 */
    assert_int_equal(hm_derive_context(&peer, local, &ctx), 1);
    assert_string_equal(ids(ctx), "r1 r2 rd r4");
  }
  history_free_messages(local);
  history_free_messages(peer);
  history_free_messages(ctx);
}

/* H2 fix round: rows derived to context before the second children pick
 * stay on the leg as its context, counted there, for the merge to take as
 * it takes declared ones: no row slot, and taken once. */
static void test_leg_derive_in_place(void **s)
{
  struct HistoryMessage *local = chain(1, row("P", "1.000", ""));
  struct hm_page_leg leg;
  struct HistoryMessage *ctx;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  leg.derive = 1;
  leg.decl_lost = 1;
  leg.msgs = chain(2, reaction("r1", "3.000", "P"), row("A", "2.000", ""));
  leg.rows = 2;
  assert_int_equal(hm_leg_derive_in_place(&leg, local), 1);
  assert_int_equal(leg.rows, 1);
  assert_int_equal(leg.ctx, 1);
  assert_string_equal(ids(leg.msgs), "A r1");
  assert_int_equal(leg.msgs->next->is_context, 1);
  assert_int_equal(hm_leg_derive_in_place(&leg, local), 0);   /* once */
  ctx = hm_leg_extract_context(&leg);
  assert_string_equal(ids(ctx), "r1");
  assert_int_equal(leg.ctx, 0);
  assert_string_equal(ids(leg.msgs), "A");
  history_free_messages(ctx);
  history_free_messages(local);
  hm_leg_free(&leg);
}

/* F-4: a context child counts against its own cap, never the row cap, and
 * past it is dropped without touching the rows; a row past the row cap is
 * the cut (partial), as before. */
static void test_fed_admit_two_budgets(void **s)
{
  int rows = 0, ctx = 0, i;

  (void)s;
  assert_int_equal(hm_fed_admit(0, &rows, &ctx, 2, 3), HM_ADMIT_ROW);
  for (i = 0; i < 3; i++)
    assert_int_equal(hm_fed_admit(1, &rows, &ctx, 2, 3), HM_ADMIT_CONTEXT);
  assert_int_equal(hm_fed_admit(1, &rows, &ctx, 2, 3), HM_DROP_CONTEXT);
  assert_int_equal(rows, 1);
  assert_int_equal(ctx, 3);
  assert_int_equal(hm_fed_admit(0, &rows, &ctx, 2, 3), HM_ADMIT_ROW);
  assert_int_equal(hm_fed_admit(0, &rows, &ctx, 2, 3), HM_DROP_ROW);
  assert_int_equal(hm_fed_admit(1, &rows, &ctx, 2, 3), HM_DROP_CONTEXT);
  assert_int_equal(rows, 2);
  assert_int_equal(ctx, 3);
  /* 500 context children before a single row: the row still fits. */
  rows = ctx = 0;
  for (i = 0; i < 500; i++)
    hm_fed_admit(1, &rows, &ctx, 500, 500);
  assert_int_equal(hm_fed_admit(0, &rows, &ctx, 500, 500), HM_ADMIT_ROW);
}

/* ---- W5 Task 15 fix round 1 ---- */

/* A TAGMSG with no reply tag (a declared child carries its parent in the
 * declaration). */
static struct HistoryMessage *bare_tag(const char *msgid, const char *ts)
{
  return typed(msgid, ts, HISTORY_TAGMSG, NULL);
}

/* A row type comes from a peer as a number (CH R / B): one this server
 * does not know -- negative, or at or past HISTORY_TYPE_COUNT, where a
 * shift by it would be undefined and a type >= 32 would slip past a type
 * mask -- is dropped as it comes in, counted nowhere, and no filter lets
 * one through. */
static void test_leg_drops_out_of_range_type(void **s)
{
  static const int bad[] = { -1, HISTORY_TYPE_COUNT, 31, 32, 33, 64, 1000 };
  struct hm_page_leg leg;
  struct HistoryMessage *m;
  size_t i;
  unsigned int all = (1u << HISTORY_TYPE_COUNT) - 1;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    hm_leg_declare(&leg, "P", "X", "", "AA");
    m = row("X", "1.000", "");
    m->type = (enum HistoryMessageType)bad[i];
    assert_int_equal(hm_leg_add(&leg, m, "AA", NULL, 500, 500), HM_DROP_INVALID);
    assert_int_equal(leg.ndecl, 0);   /* its declaration went with it */
    assert_null(leg.msgs);
    assert_int_equal(leg.rows, 0);
    assert_int_equal(leg.ctx, 0);
    /* and no filter passes it: not the "every type" mask, not a full one */
    assert_false(history_type_wanted(0, bad[i]));
    assert_false(history_type_wanted(all, bad[i]));
    assert_false(history_type_wanted(0xffffffffu, bad[i]));
  }
  /* a known type still goes in, and passes the masks that name it */
  assert_int_equal(hm_leg_add(&leg, row("P", "1.000", ""), "AA", NULL, 500, 500), HM_ADMIT_ROW);
  assert_true(history_type_wanted(0, HISTORY_PRIVMSG));
  assert_true(history_type_wanted(1u << HISTORY_PRIVMSG, HISTORY_PRIVMSG));
  assert_false(history_type_wanted(1u << HISTORY_NOTICE, HISTORY_PRIVMSG));
  hm_leg_free(&leg);
}

/* Remove-on-match: a responder sends each CH C right before its row, so
 * the 65th and later declarations are honoured exactly -- 70 children of
 * one row, each declared then sent, all context, the table never full.
 * The declaration's tags fill a child that brought none. */
static void test_leg_decl_remove_on_match(void **s)
{
  struct hm_page_leg leg;
  char id[16];
  int i;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  assert_int_equal(hm_leg_add(&leg, row("P", "1.000", ""), "AA", NULL, 500, 500), HM_ADMIT_ROW);
  for (i = 0; i < 70; i++) {
    snprintf(id, sizeof id, "c%02d", i);
    hm_leg_declare(&leg, "P", id, "+draft/react=x;+reply=P", "AA");
    assert_int_equal(leg.ndecl, 1);
    assert_int_equal(hm_leg_add(&leg, bare_tag(id, "9.000"), "AA", NULL, 500, 500), HM_ADMIT_CONTEXT);
    assert_int_equal(leg.ndecl, 0);
  }
  assert_int_equal(leg.decl_lost, 0);
  assert_int_equal(leg.rows, 1);
  assert_int_equal(leg.ctx, 70);
  assert_string_equal(leg.msgs->next->ctx_parent, "P");
  assert_string_equal(leg.msgs->next->client_tags, "+draft/react=x;+reply=P");
  hm_leg_free(&leg);
  assert_null(leg.msgs);
}

/* The derivation is a fallback: a peer's in-span reaction (never declared)
 * stays a row, as on a local page -- until a declaration is lost to a full
 * table; then an undeclared reaction whose parent is on the page is
 * context, at arrival and at completion.  Not on a request that is not a
 * page (derive 0). */
static void test_leg_fallback_flag(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *ctx = NULL, *late;
  char id[16];
  int i;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  leg.derive = 1;
  hm_leg_add(&leg, row("A", "1.000", ""), "AA", NULL, 500, 500);
  assert_int_equal(hm_leg_add(&leg, reaction("rin", "2.000", "A"), "AA", NULL, 500, 500), HM_ADMIT_ROW);
  late = reaction("rlate", "3.000", "B");          /* its parent comes later */
  assert_int_equal(hm_leg_add(&leg, late, "AA", NULL, 500, 500), HM_ADMIT_ROW);
  assert_int_equal(hm_leg_derive(&leg, NULL, &ctx), 0);   /* nothing lost: no derivation */
  for (i = 0; i < HM_DECL_MAX; i++) {
    snprintf(id, sizeof id, "d%02d", i);
    hm_leg_declare(&leg, "A", id, "", "AA");
  }
  assert_int_equal(leg.decl_lost, 0);
  hm_leg_declare(&leg, "A", "dlost", "", "AA");
  assert_int_equal(leg.decl_lost, 1);
  assert_int_equal(leg.ndecl, HM_DECL_MAX);
  assert_int_equal(hm_leg_add(&leg, reaction("rlost", "4.000", "A"), "AA", NULL, 500, 500),
                   HM_ADMIT_CONTEXT);
  hm_leg_add(&leg, row("B", "1.500", ""), "AA", NULL, 500, 500);
  assert_int_equal(leg.rows, 4);                   /* A rin rlate B */
  assert_int_equal(hm_leg_derive(&leg, NULL, &ctx), 2);   /* rin and rlate */
  assert_string_equal(ids(ctx), "rin rlate");
  assert_int_equal(leg.rows, 2);
  history_free_messages(ctx);
  hm_leg_free(&leg);

  memset(&leg, 0, sizeof(leg));                    /* derive 0: not a page */
  hm_leg_add(&leg, row("A", "1.000", ""), "AA", NULL, 500, 500);
  leg.decl_lost = 1;
  assert_int_equal(hm_leg_add(&leg, reaction("r", "2.000", "A"), "AA", NULL, 500, 500), HM_ADMIT_ROW);
  hm_leg_free(&leg);
}

/* A REDACT is never lost to a cap: dropped as a row past the row cap or as
 * a context child past the context cap, its target is kept and the filter
 * still hides it. */
static void test_leg_redact_kept_past_every_cap(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *page;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  assert_int_equal(hm_leg_add(&leg, row("P", "1.000", ""), "AA", NULL, 1, 1), HM_ADMIT_ROW);
  assert_int_equal(hm_leg_add(&leg, typed("D1", "2.000", HISTORY_REDACT, "T1 :why"), "AA",
                              NULL, 1, 1), HM_DROP_ROW);
  hm_leg_declare(&leg, "P", "c1", "", "AA");
  assert_int_equal(hm_leg_add(&leg, bare_tag("c1", "3.000"), "AA", NULL, 1, 1), HM_ADMIT_CONTEXT);
  hm_leg_declare(&leg, "P", "D3", "", "AA");
  assert_int_equal(hm_leg_add(&leg, typed("D3", "5.000", HISTORY_REDACT, "T3"), "AA",
                              NULL, 1, 1), HM_DROP_CONTEXT);
  assert_int_equal(hm_leg_add(&leg, typed("D2", "4.000", HISTORY_REDACT, "T2"), "AA",
                              NULL, 1, 1), HM_DROP_ROW);
  assert_int_equal(leg.side.n, 3);
  assert_int_equal(leg.side.lost, 0);

  page = chain(5, typed("T1", "1.000", HISTORY_PRIVMSG, NULL),
                  typed("T2", "1.100", HISTORY_NOTICE, NULL),
                  as_ctx(bare_tag("x", "1.150")),
                  typed("T3", "1.200", HISTORY_TAGMSG, NULL),
                  typed("N", "1.300", HISTORY_PRIVMSG, NULL));
  assert_int_equal(hm_redact_filter(&page, 4, &leg.side, NULL, NULL), 1);
  assert_string_equal(ids(page), "N");
  history_free_messages(page);
  hm_leg_free(&leg);
  assert_int_equal(leg.side.n, 0);   /* freed with the leg */
}

/* The side set is bounded: past HM_IDSET_MAX it is lost, and a lost side
 * set makes the page's peer lists fail closed. */
static void test_idset_overflow_closed(void **s)
{
  struct hm_idset set;
  struct HistoryMessage *peer;
  char id[16];
  int i;

  (void)s;
  memset(&set, 0, sizeof(set));
  hm_idset_note_redact(&set, HISTORY_PRIVMSG, "X");   /* not a REDACT: ignored */
  assert_int_equal(set.n, 0);
  for (i = 0; i < HM_IDSET_MAX; i++) {
    snprintf(id, sizeof id, "T%04d", i);
    assert_int_equal(hm_idset_add(&set, id), 1);
  }
  assert_int_equal(set.lost, 0);
  hm_idset_note_redact(&set, HISTORY_REDACT, "ONEMORE :r");
  assert_int_equal(set.lost, 1);
  assert_int_equal(set.n, HM_IDSET_MAX);
  hm_idset_free(&set);
  assert_int_equal(set.n, 0);

  peer = chain(4, typed("M", "1.000", HISTORY_PRIVMSG, NULL),
                  typed("D", "2.000", HISTORY_REDACT, "Q"),
                  typed("J", "3.000", HISTORY_JOIN, NULL),
                  bare_tag("R", "4.000"));
  assert_int_equal(hm_fail_closed(&peer), 2);
  assert_string_equal(ids(peer), "D J");
  history_free_messages(peer);
  peer = NULL;
  assert_int_equal(hm_fail_closed(&peer), 0);
}

/* F-4's wiring: context children never count as rows -- extracting them
 * leaves the row count alone; the auto-replay delivers a channel only when
 * a row came, not context alone.  A declaration names only its own
 * responder's row: another store's page row of the same message stays a
 * row beside the child (the merge splices no child the page has as a
 * row), and a lost row's declaration is taken out by that responder. */
static void test_leg_f4_wiring(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *ctx;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  hm_leg_declare(&leg, "R", "C1", "", "AA");
  hm_leg_add(&leg, bare_tag("C1", "2.000"), "AA", NULL, 500, 500);
  assert_int_equal(hm_leg_has_rows(&leg), 0);      /* context alone: no delivery */
  hm_leg_add(&leg, row("R", "1.000", ""), "AA", NULL, 500, 500);
  hm_leg_declare(&leg, "R", "C2", "", "AA");
  hm_leg_add(&leg, bare_tag("C2", "2.500"), "AA", NULL, 500, 500);
  hm_leg_add(&leg, bare_tag("X", "3.000"), "AA", NULL, 500, 500);     /* AA's page row */
  assert_int_equal(hm_leg_has_rows(&leg), 1);
  hm_leg_declare(&leg, "R", "X", "+draft/react=y", "AB");         /* AB's child */
  assert_int_equal(leg.ndecl, 1);
  assert_int_equal(hm_leg_add(&leg, bare_tag("X", "3.000"), "AB", NULL, 500, 500),
                   HM_ADMIT_CONTEXT);
  assert_int_equal(leg.rows, 2);
  assert_int_equal(leg.ctx, 3);
  hm_leg_declare(&leg, "R", "LOST", "", "AB");        /* its row never comes */
  assert_int_equal(hm_decl_take(leg.decl, &leg.ndecl, "LOST", "AA", NULL, 0, NULL, 0), 0);
  assert_int_equal(hm_decl_take(leg.decl, &leg.ndecl, "LOST", "AB", NULL, 0, NULL, 0), 1);
  assert_int_equal(hm_decl_take(leg.decl, &leg.ndecl, "LOST", "AB", NULL, 0, NULL, 0), 0);
  assert_int_equal(leg.ndecl, 0);
  ctx = hm_leg_extract_context(&leg);
  assert_string_equal(ids(ctx), "C1 C2 X");
  assert_string_equal(ctx->next->next->ctx_parent, "R");
  assert_string_equal(ctx->next->next->client_tags, "+draft/react=y");
  assert_int_equal(leg.rows, 2);
  assert_int_equal(leg.ctx, 0);
  assert_string_equal(ids(leg.msgs), "R X");
  /* The splice: the context copy of the page row X is dropped, and lends
   * it the tags the bare page copy lacks (the reaction stays a reaction). */
  hm_splice_context(leg.msgs, ctx);
  assert_string_equal(ids(leg.msgs), "R C1 C2 X");
  assert_string_equal(leg.msgs->next->next->next->client_tags, "+draft/react=y");
  hm_leg_free(&leg);
}

/* F-7 for rows: a reaction that is a row of the page, to a message a
 * REDACT of the page (or the side set) names, goes too; a reaction to an
 * unredacted message stays. */
static void test_redact_filter_rows_of_redacted(void **s)
{
  struct HistoryMessage *head = chain(6,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      typed("D", "2.000", HISTORY_REDACT, "M"),
      reaction("Rm", "3.000", "M"),
      typed("N", "4.000", HISTORY_PRIVMSG, NULL),
      reaction("Rn", "5.000", "N"),
      reaction("Rgone", "6.000", "GONE"));
  struct hm_idset side;

  (void)s;
  memset(&side, 0, sizeof(side));
  hm_idset_add(&side, "GONE");
  assert_int_equal(hm_redact_filter(&head, 6, &side, NULL, NULL), 3);
  assert_string_equal(ids(head), "D N Rn");
  history_free_messages(head);
  hm_idset_free(&side);
}

/* A row one of whose children could not be read (history_attach_context's
 * ctx_unread) may be redacted: it goes, and its context run with it. */
static void test_redact_filter_unread_child(void **s)
{
  struct HistoryMessage *head = chain(4,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      as_ctx(bare_tag("R", "5.000")),
      typed("N", "2.000", HISTORY_PRIVMSG, NULL),
      as_ctx(bare_tag("R2", "6.000")));

  (void)s;
  head->ctx_unread = 1;
  assert_int_equal(hm_redact_filter(&head, 2, NULL, NULL, NULL), 2);
  assert_string_equal(ids(head), "N R2");
  history_free_messages(head);

  /* An event can never be redacted: it stays. */
  head = chain(1, typed("J", "1.000", HISTORY_JOIN, NULL));
  head->ctx_unread = 1;
  assert_int_equal(hm_redact_filter(&head, 1, NULL, NULL, NULL), 1);
  assert_string_equal(ids(head), "J");
  history_free_messages(head);
}

/* ---- W5 Task 15 fix round 2 ---- */

/* I-A(b): a REDACT whose target this request could not keep (side.lost)
 * may name a LOCAL row too (a children-leg REDACT always does; a peer
 * row's local duplicate is the one the merge keeps; a context-only page is
 * all local rows): every row of the finished page a REDACT could name is
 * withheld, local ones included.  Without lost, nothing is. */
static void test_leg_close_page_local_rows(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *page;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  page = chain(5, typed("L1", "1.000", HISTORY_PRIVMSG, NULL),
                  as_ctx(bare_tag("Lr", "5.000")),
                  typed("J", "2.000", HISTORY_JOIN, NULL),
                  typed("D", "3.000", HISTORY_REDACT, "Q"),
                  typed("L2", "4.000", HISTORY_NOTICE, NULL));
  assert_int_equal(hm_leg_close_page(&leg, &page), 0);
  assert_string_equal(ids(page), "L1 Lr J D L2");
  leg.side.lost = 1;
  assert_int_equal(hm_leg_close_page(&leg, &page), 3);
  assert_string_equal(ids(page), "J D");
  history_free_messages(page);
  hm_leg_free(&leg);
}

/* H5: a REDACT copy lost before it was read fails the page closed only
 * when no other copy of it came intact -- from another store, or this
 * one: the intact copy named its target.  A set too full to note it, or
 * no msgid, fails it closed at once. */
static void test_leg_lost_redact_settled_by_a_copy(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *peer, *local;
  const struct HistoryMessage *lists[2];

  (void)s;
  memset(&leg, 0, sizeof(leg));
  peer = chain(2, typed("P1", "1.000", HISTORY_PRIVMSG, NULL),
                  typed("R1", "2.000", HISTORY_REDACT, "P1"));
  local = chain(1, typed("R2", "3.000", HISTORY_REDACT, "L1"));
  lists[0] = peer;
  lists[1] = local;

  hm_leg_redact_lost(&leg, "R1");                 /* another store's copy came */
  hm_leg_redact_lost(&leg, "R2");                 /* this store holds it */
  hm_leg_settle_lost(&leg, lists, 2);
  assert_int_equal(leg.side.lost, 0);
  assert_int_equal(leg.lost_rdx.n, 0);

  hm_leg_redact_lost(&leg, "R1");
  hm_leg_redact_lost(&leg, "R3");                 /* no copy of it anywhere */
  hm_leg_settle_lost(&leg, lists, 2);
  assert_int_equal(leg.side.lost, 1);

  leg.side.lost = 0;
  hm_leg_redact_lost(&leg, "P1");                 /* a row, not a REDACT */
  hm_leg_settle_lost(&leg, lists, 2);
  assert_int_equal(leg.side.lost, 1);

  leg.side.lost = 0;
  hm_leg_redact_lost(&leg, "");                   /* names nothing */
  assert_int_equal(leg.side.lost, 1);

  history_free_messages(peer);
  history_free_messages(local);
  hm_leg_free(&leg);
}

/* A page row lost from one store before it was read (hm_leg_row_lost):
 * at the request's end a copy held as a row -- another store's, or this
 * store's own -- settles it; one held only as context, or none, does not
 * (hm_leg_settle_rows). */
static void test_leg_lost_row_settled_by_a_copy(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *local;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  leg.msgs = chain(2, row("M1", "1.000", ""), as_ctx(row("M3", "3.000", "")));
  local = chain(1, row("M2", "2.000", ""));

  assert_true(hm_leg_row_lost(&leg, "M1"));       /* another store's copy came */
  assert_true(hm_leg_row_lost(&leg, "M2"));       /* this store holds it */
  assert_true(hm_leg_row_lost(&leg, "M1"));       /* a third store lost it too */
  assert_int_equal(hm_leg_settle_rows(&leg, local), 0);
  assert_int_equal(leg.lost_rows.n, 0);

  assert_true(hm_leg_row_lost(&leg, "M3"));       /* held only as context */
  assert_true(hm_leg_row_lost(&leg, "M4"));       /* no copy anywhere */
  assert_int_equal(hm_leg_settle_rows(&leg, local), 2);

  assert_false(hm_leg_row_lost(&leg, ""));        /* names nothing */
  assert_int_equal(hm_leg_settle_rows(&leg, local), 0);

  history_free_messages(local);
  hm_leg_free(&leg);
}

/* A row lost before it was read (a CH B with no slot, an undecodable
 * line): its declaration is taken back, once, and hands back its parent. */
static void test_leg_forget_decl_parent(void **s)
{
  struct hm_page_leg leg;
  char parent[HISTORY_MSGID_LEN];

  (void)s;
  memset(&leg, 0, sizeof(leg));
  hm_leg_declare(&leg, "P", "RD", "", "AA");
  assert_int_equal(hm_decl_take(leg.decl, &leg.ndecl, "RD", "AA", parent, sizeof parent,
                                NULL, 0), 1);
  assert_string_equal(parent, "P");
  assert_int_equal(leg.ndecl, 0);
  assert_int_equal(hm_decl_take(leg.decl, &leg.ndecl, "RD", "AA", parent, sizeof parent,
                                NULL, 0), 0);
  hm_leg_free(&leg);
}

/* I-B: the merge limit can cut a peer's REDACT row (newer) while the row
 * it names (older) stays on the page.  Every REDACT the peers sent is seeded
 * into the side set before the merge, so the filter still hides its
 * target. */
static void test_side_seeded_before_merge(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *merged;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  hm_leg_add(&leg, typed("T", "1.000", HISTORY_PRIVMSG, NULL), "AA", NULL, 500, 500);
  hm_leg_add(&leg, typed("D", "9.000", HISTORY_REDACT, "T :spam"), "AA", NULL, 500, 500);
  hm_idset_note_list(&leg.side, leg.msgs);
  hm_idset_note_list(&leg.side, NULL);
  assert_int_equal(leg.side.n, 1);
  merged = hm_merge(NULL, leg.msgs, 1, 1);             /* AFTER: keeps the oldest */
  assert_string_equal(ids(merged), "T");
  assert_int_equal(hm_redact_filter(&merged, 1, &leg.side, NULL, NULL), 0);
  assert_null(merged);
  hm_leg_free(&leg);
}

/* With three or more stores two responders can each declare the same
 * child.  Each declaration waits for its own responder's row: another
 * responder's row of that msgid neither takes it nor is made context by
 * it.  The second copy then takes its own declaration and is dropped
 * uncounted (H5), so copies of one child count once against the context
 * cap and a distinct child of the same time still gets in. */
static void test_leg_two_responders_declare_one_child(void **s)
{
  struct hm_page_leg leg;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  hm_leg_add(&leg, row("P", "1.000", ""), "AA", NULL, 500, 2);
  hm_leg_declare(&leg, "P", "X", "", "AA");
  hm_leg_declare(&leg, "P", "X", "", "AB");
  assert_int_equal(leg.ndecl, 2);
  assert_int_equal(hm_leg_add(&leg, bare_tag("X", "5.000"), "AA", NULL, 500, 2),
                   HM_ADMIT_CONTEXT);
  assert_int_equal(leg.ndecl, 1);
  assert_int_equal(hm_leg_add(&leg, bare_tag("X", "5.000"), "AB", NULL, 500, 2),
                   HM_DROP_COPY);
  assert_int_equal(leg.ndecl, 0);
  hm_leg_declare(&leg, "P", "X", "", "AC");
  assert_int_equal(hm_leg_add(&leg, bare_tag("X", "5.000"), "AC", NULL, 500, 2),
                   HM_DROP_COPY);
  hm_leg_declare(&leg, "P", "Y", "", "AC");
  assert_int_equal(hm_leg_add(&leg, bare_tag("Y", "5.000"), "AC", NULL, 500, 2),
                   HM_ADMIT_CONTEXT);
  assert_int_equal(leg.rows, 1);
  assert_int_equal(leg.ctx, 2);
  /* AD's declaration of Z: AA's row Z is not its child, and stays a row. */
  hm_leg_declare(&leg, "P", "Z", "", "AD");
  assert_int_equal(hm_leg_add(&leg, bare_tag("Z", "6.000"), "AA", NULL, 500, 2),
                   HM_ADMIT_ROW);
  assert_int_equal(leg.ndecl, 1);
  hm_leg_free(&leg);
}

/* H5: two context copies of a child declared under one parent are the same
 * copy when one lacks the +reply the other carries and that +reply names
 * the declared parent; two explicit +reply that differ stay apart.  Two
 * page rows agree when one lacks the +reply: a row's place is its time.
 * A REDACT without its target never agrees with one that has one. */
static void test_same_copy_of_a_declared_child(void **s)
{
  struct HistoryMessage *bare = bare_tag("C", "2.000");
  struct HistoryMessage *tagged = reaction("C", "2.000", "P");
  struct HistoryMessage *other = reaction("C", "2.000", "Q");

  (void)s;
  bare->is_context = tagged->is_context = other->is_context = 1;
  ircd_strncpy(bare->ctx_parent, "P", sizeof(bare->ctx_parent));
  ircd_strncpy(tagged->ctx_parent, "P", sizeof(tagged->ctx_parent));
  ircd_strncpy(other->ctx_parent, "P", sizeof(other->ctx_parent));
  assert_true(hm_same_copy(bare, tagged));
  assert_true(hm_same_copy(tagged, bare));
  assert_false(hm_same_copy(tagged, other));
  assert_false(hm_same_copy(bare, other));           /* Q is not the declared parent */
  bare->is_context = tagged->is_context = 0;
  assert_true(hm_same_copy(bare, tagged));           /* rows: placed by time */
  assert_false(hm_same_copy(tagged, other));
  history_free_messages(bare);
  history_free_messages(tagged);
  history_free_messages(other);

  bare = typed("D", "4.000", HISTORY_REDACT, "");
  tagged = typed("D", "4.000", HISTORY_REDACT, "P");
  assert_false(hm_same_copy(bare, tagged));
  assert_false(hm_same_copy(tagged, bare));
  bare->is_context = tagged->is_context = 1;
  ircd_strncpy(bare->ctx_parent, "P", sizeof(bare->ctx_parent));
  ircd_strncpy(tagged->ctx_parent, "P", sizeof(tagged->ctx_parent));
  assert_false(hm_same_copy(bare, tagged));          /* the target is the content */
  history_free_messages(bare);
  history_free_messages(tagged);
}

/* H5: every store asked may hold a row, so each answer can carry a copy
 * of it.  Another responder's copy of a row the leg holds is dropped
 * uncounted (HM_DROP_COPY): copies never fill the row cap and push out a
 * row held once, and the page is not cut for them.  The held row takes a
 * copy's tags only when it has none.  A copy is the same msgid, time and
 * type with the same parent of its own (hm_same_copy): one re-stamped with
 * another time is kept (the presence filter judges each time by itself),
 * and so is one whose +reply or REDACT target differs, which would place
 * it elsewhere or hide another row.  The requester's own rows are left to
 * the merge. */
static void test_leg_copies_are_not_counted(void **s)
{
  struct hm_page_leg leg;
  struct HistoryMessage *local = row("L", "1.000", ""), *m;

  (void)s;
  memset(&leg, 0, sizeof(leg));
  assert_int_equal(hm_leg_add(&leg, row("A", "2.000", ""), "AA", local, 2, 500), HM_ADMIT_ROW);
  m = row("A", "2.000", "+draft/react=a");
  assert_int_equal(hm_leg_add(&leg, m, "AB", local, 2, 500), HM_DROP_COPY);
  m = row("A", "2.000", "+draft/react=b");
  assert_int_equal(hm_leg_add(&leg, m, "AC", local, 2, 500), HM_DROP_COPY);
  assert_string_equal(leg.msgs->client_tags, "+draft/react=a");
  assert_int_equal(hm_leg_add(&leg, row("B", "3.000", ""), "AA", local, 2, 500), HM_ADMIT_ROW);
  assert_int_equal(hm_leg_add(&leg, row("B", "3.001", ""), "AB", local, 2, 500), HM_DROP_ROW);
  assert_int_equal(hm_leg_add(&leg, row("L", "1.000", ""), "AA", local, 2, 500), HM_DROP_ROW);
  assert_int_equal(leg.rows, 2);
  hm_leg_free(&leg);

  memset(&leg, 0, sizeof(leg));
  assert_int_equal(hm_leg_add(&leg, typed("D", "4.000", HISTORY_REDACT, "T1"), "AA",
                              NULL, 500, 500), HM_ADMIT_ROW);
  assert_int_equal(hm_leg_add(&leg, typed("D", "4.000", HISTORY_REDACT, "T2"), "AB",
                              NULL, 500, 500), HM_ADMIT_ROW);
  assert_int_equal(hm_leg_add(&leg, bare_tag("R", "5.000"), "AA", NULL, 500, 500),
                   HM_ADMIT_ROW);
  /* A copy with the +reply the held one lacks: one slot, its tags lent. */
  assert_int_equal(hm_leg_add(&leg, reaction("R", "5.000", "P"), "AB", NULL, 500, 500),
                   HM_DROP_COPY);
  assert_int_equal(hm_leg_add(&leg, reaction("R", "5.000", "Q"), "AC", NULL, 500, 500),
                   HM_ADMIT_ROW);
  assert_int_equal(hm_leg_add(&leg, reaction("R", "5.000", "Q"), "AD", NULL, 500, 500),
                   HM_DROP_COPY);
  assert_int_equal(leg.rows, 4);
  for (m = leg.msgs; m && strcmp(m->msgid, "R"); m = m->next)
    ;
  assert_non_null(m);
  assert_string_equal(m->client_tags, "+draft/react=x;+reply=P");
  hm_leg_free(&leg);
  history_free_messages(local);
}

/* Minor 2: a request's CH B reassembly entries are keyed "<reqid>:<msgid>"
 * (page leg) and "<reqid>K:<msgid>" (children leg); freeing the request
 * frees exactly those. */
static void test_chunk_of_request(void **s)
{
  (void)s;
  assert_int_equal(hm_chunk_of_request("Bj12:AAAA", "Bj12"), 1);
  assert_int_equal(hm_chunk_of_request("Bj12K:AAAA:CD", "Bj12"), 1);   /* responder in the key */
  assert_int_equal(hm_chunk_of_request("Bj12K:AAAA", "Bj12"), 1);
  assert_int_equal(hm_chunk_of_request("Bj123:AAAA", "Bj12"), 0);
  assert_int_equal(hm_chunk_of_request("Bj12KK:AAAA", "Bj12"), 0);
  assert_int_equal(hm_chunk_of_request("Bj1:AAAA", "Bj12"), 0);
  assert_int_equal(hm_chunk_of_request("Bj12", "Bj12"), 0);
  assert_int_equal(hm_chunk_of_request(NULL, "Bj12"), 0);
  assert_int_equal(hm_chunk_of_request("Bj12:AAAA", ""), 0);
  assert_int_equal(hm_chunk_of_request("Bj12.AC:AAAA:AC", "Bj12"), 1);   /* H6 */
  assert_int_equal(hm_chunk_of_request("Bj12K.AC:AAAA:AC", "Bj12"), 1);
  assert_int_equal(hm_chunk_of_request("Bj12.A:AAAA", "Bj12"), 0);
  assert_int_equal(hm_chunk_of_request("Bj123.AC:AAAA", "Bj12"), 0);
}

/* ---- W5 Task 15 fix round 3 ---- */

/* I-C: the responder's skip.  A row its attach could not fully read goes
 * with its non-REDACT context -- never its REDACTs, which may be all that
 * hides the requester's own copy.  On the children leg (stubs, never sent)
 * there is no row skip: each child is checked by itself.  A context
 * reaction the lookup does not clear (redacted, or unknown) goes. */
static void test_responder_skip_keeps_redacts(void **s)
{
  struct HistoryMessage *head = chain(6,
      typed("M", "1.000", HISTORY_PRIVMSG, NULL),
      as_ctx(bare_tag("R", "5.000")),
      as_ctx(typed("D", "6.000", HISTORY_REDACT, "M")),
      typed("N", "2.000", HISTORY_PRIVMSG, NULL),
      as_ctx(bare_tag("REDr", "7.000")),
      as_ctx(bare_tag("ok", "8.000")));

  (void)s;
  head->ctx_unread = 1;
  redacted_calls = 0;
  hm_responder_skip(&head, 1, fake_redacted, NULL);
  assert_string_equal(ids(head), "D N ok");
  assert_int_equal(redacted_calls, 2);   /* REDr, ok: R went with M unlooked */
  history_free_messages(head);

  /* The children leg: a stub with an unreadable child keeps its children,
   * each checked by itself; its REDACT always stays. */
  head = chain(4, typed("STUB", "0", HISTORY_PRIVMSG, NULL),
                  as_ctx(bare_tag("ok", "5.000")),
                  as_ctx(bare_tag("ERRx", "6.000")),
                  as_ctx(typed("D", "7.000", HISTORY_REDACT, "STUB")));
  head->ctx_unread = 1;
  redacted_calls = 0;
  hm_responder_skip(&head, 0, fake_redacted, NULL);
  assert_string_equal(ids(head), "STUB ok D");
  assert_int_equal(redacted_calls, 2);
  history_free_messages(head);

  /* An event's unread child skips nothing (it cannot be redacted). */
  head = chain(2, typed("J", "1.000", HISTORY_JOIN, NULL),
                  as_ctx(bare_tag("ok", "5.000")));
  head->ctx_unread = 1;
  hm_responder_skip(&head, 1, fake_redacted, NULL);
  assert_string_equal(ids(head), "J ok");
  history_free_messages(head);
}

/* m1: duplicates never count toward HM_IDSET_MAX -- three stores each
 * sending the same mass self-redaction must not withhold the page. */
static void test_idset_duplicates_do_not_overflow(void **s)
{
  struct hm_idset set;
  char id[16];
  int i, round;

  (void)s;
  memset(&set, 0, sizeof(set));
  for (i = 0; i < 5000; i++)
    assert_int_equal(hm_idset_add(&set, "SAME"), 1);
  assert_int_equal(set.n, 1);
  hm_idset_free(&set);

  for (round = 0; round < 3; round++)          /* three stores, one set */
    for (i = 0; i < HM_IDSET_MAX; i++) {
      snprintf(id, sizeof id, "T%04d", (i * 7 + round) % HM_IDSET_MAX);
      assert_int_equal(hm_idset_add(&set, id), 1);
    }
  assert_int_equal(set.lost, 0);
  assert_int_equal(set.n, HM_IDSET_MAX);
  assert_int_equal(hm_idset_add(&set, "NEW"), 0);   /* a distinct one past it */
  assert_int_equal(set.lost, 1);
  hm_idset_free(&set);
}

/* ------------------------------------------------------------------ */
/* CHATHISTORY TARGETS (W5 Task 11): BETWEEN's semantics               */
/*   (chathistory.md :111, :119): both bounds exclusive, the limit     */
/*   counted from the first argument, its order the direction; rows    */
/*   ascending (:126), ties by folded name (:128); a group of equal    */
/*   stamps never split at the page edge (:69 "MAY return more").      */
/* ------------------------------------------------------------------ */

static struct HistoryTarget *tgt(const char *name, const char *ts)
{
  struct HistoryTarget *t = (struct HistoryTarget *)MyCalloc(1, sizeof(*t));
  ircd_strncpy(t->target, name, sizeof(t->target));
  ircd_strncpy(t->last_timestamp, ts, sizeof(t->last_timestamp));
  return t;
}

static struct HistoryTarget *tchain(int n, ...)
{
  struct HistoryTarget *head = NULL, *tail = NULL;
  va_list ap;
  int i;

  va_start(ap, n);
  for (i = 0; i < n; i++) {
    struct HistoryTarget *t = va_arg(ap, struct HistoryTarget *);
    if (tail)
      tail->next = t;
    else
      head = t;
    tail = t;
  }
  va_end(ap);
  return head;
}

static void tfree(struct HistoryTarget *t)
{
  while (t) {
    struct HistoryTarget *n = t->next;
    MyFree(t);
    t = n;
  }
}

/** "name@ts name@ts ..." of a list, for one-line comparisons. */
static const char *tdump(const struct HistoryTarget *t)
{
  static char buf[4096];
  size_t o = 0;
  buf[0] = '\0';
  for (; t && o < sizeof(buf) - 64; t = t->next)
    o += (size_t)snprintf(buf + o, sizeof(buf) - o, "%s%s@%s", o ? " " : "",
                          t->target, t->last_timestamp);
  return buf;
}

/** Seconds -> ms. */
#define S(x) ((uint64_t)(x) * 1000ULL)

static void test_targets_ref_ms(void **s)
{
  uint64_t ms = 1;
  (void)s;
  assert_int_equal(hm_targets_ref_ms("2000-01-01T00:00:00.000Z", &ms), 0);
  assert_true(ms == 946684800000ULL);
  assert_int_equal(hm_targets_ref_ms("2300-01-01T00:00:00.000Z", &ms), 0);
  assert_true(ms == 10413792000000ULL);
  assert_int_equal(hm_targets_ref_ms("9999-01-01T00:00:00Z", &ms), 0);
  assert_true(ms == 253370764800000ULL);
  assert_int_equal(hm_targets_ref_ms("2001-09-09T00:00:00.5Z", &ms), 0);
  assert_true(ms == 999993600500ULL);
  assert_int_equal(hm_targets_ref_ms("1790000000.25", &ms), 0);
  assert_true(ms == 1790000000250ULL);
  assert_int_equal(hm_targets_ref_ms("1790000000", &ms), 0);
  assert_true(ms == 1790000000000ULL);
  assert_int_equal(hm_targets_ref_ms("yesterday", &ms), -1);
  assert_int_equal(hm_targets_ref_ms("", &ms), -1);
  assert_int_equal(hm_targets_ref_ms("2026-11-09T12:00:00.000Zjunk", &ms), -1);
}

/* Stamps equal to either bound are outside the window, either direction. */
static void test_page_exclusive_bounds(void **s)
{
  struct HistoryTarget *l;
  int more = -1, n;
  (void)s;
  l = tchain(3, tgt("#a", "1000.000"), tgt("#b", "2000.000"), tgt("#c", "3000.000"));
  n = hm_targets_page(&l, S(1000), S(3000), 10, NULL, NULL, &more);
  assert_int_equal(n, 1);
  assert_string_equal(tdump(l), "#b@2000.000");
  assert_int_equal(more, 0);
  tfree(l);

  l = tchain(3, tgt("#a", "1000.000"), tgt("#b", "2000.000"), tgt("#c", "3000.000"));
  n = hm_targets_page(&l, S(3000), S(1000), 10, NULL, NULL, &more);
  assert_int_equal(n, 1);
  assert_string_equal(tdump(l), "#b@2000.000");
  assert_int_equal(more, 0);
  tfree(l);

  /* An empty window (equal bounds) lists nothing and has nothing beyond. */
  l = tchain(1, tgt("#a", "1000.000"));
  n = hm_targets_page(&l, S(1000), S(1000), 10, NULL, NULL, &more);
  assert_int_equal(n, 0);
  assert_null(l);
  assert_int_equal(more, 0);
}

static struct HistoryTarget *tie_run(void)
{
  /* 10, 20 x4, 30 -- given out of order on purpose. */
  return tchain(6, tgt("#t30", "30.000"), tgt("#t20d", "20.000"), tgt("#t20a", "20.000"),
                tgt("#t10", "10.000"), tgt("#t20c", "20.000"), tgt("#t20b", "20.000"));
}

/* Forward, limit 3: the page runs on through the whole group at 20, and
 * the next page from 20 starts right after it -- no omission, no stall. */
static void test_page_tie_run_extends(void **s)
{
  struct HistoryTarget *l;
  int more = -1, n;
  (void)s;
  l = tie_run();
  n = hm_targets_page(&l, S(0), S(100), 3, NULL, NULL, &more);
  assert_int_equal(n, 5);
  assert_string_equal(tdump(l), "#t10@10.000 #t20a@20.000 #t20b@20.000 #t20c@20.000 #t20d@20.000");
  assert_int_equal(more, 1);
  tfree(l);

  l = tie_run();
  n = hm_targets_page(&l, S(20), S(100), 3, NULL, NULL, &more);
  assert_int_equal(n, 1);
  assert_string_equal(tdump(l), "#t30@30.000");
  assert_int_equal(more, 0);
  tfree(l);

  /* Backward, limit 2: 30, then the whole group at 20; next from 20: 10. */
  l = tie_run();
  n = hm_targets_page(&l, S(100), S(0), 2, NULL, NULL, &more);
  assert_int_equal(n, 5);
  assert_string_equal(tdump(l), "#t20a@20.000 #t20b@20.000 #t20c@20.000 #t20d@20.000 #t30@30.000");
  assert_int_equal(more, 1);
  tfree(l);

  l = tie_run();
  n = hm_targets_page(&l, S(20), S(0), 2, NULL, NULL, &more);
  assert_int_equal(n, 1);
  assert_string_equal(tdump(l), "#t10@10.000");
  assert_int_equal(more, 0);
  tfree(l);
}

/* A group of equal stamps larger than the limit comes whole; the page
 * from that stamp is empty and final. */
static void test_page_tie_run_over_limit(void **s)
{
  struct HistoryTarget *l;
  int more = -1, n;
  (void)s;
  l = tchain(4, tgt("#d", "20.000"), tgt("#c", "20.000"), tgt("#b", "20.000"), tgt("#a", "20.000"));
  n = hm_targets_page(&l, S(0), S(100), 2, NULL, NULL, &more);
  assert_int_equal(n, 4);
  assert_string_equal(tdump(l), "#a@20.000 #b@20.000 #c@20.000 #d@20.000");
  assert_int_equal(more, 0);
  tfree(l);

  l = tchain(4, tgt("#d", "20.000"), tgt("#c", "20.000"), tgt("#b", "20.000"), tgt("#a", "20.000"));
  n = hm_targets_page(&l, S(20), S(100), 2, NULL, NULL, &more);
  assert_int_equal(n, 0);
  assert_null(l);
  assert_int_equal(more, 0);
}

static struct HistoryTarget *eight(void)
{
  return tchain(8, tgt("#e", "5.000"), tgt("#a", "1.000"), tgt("#h", "8.000"), tgt("#c", "3.000"),
                tgt("#g", "7.000"), tgt("#b", "2.000"), tgt("#f", "6.000"), tgt("#d", "4.000"));
}

/* The limit counts from the first argument: forward the oldest, backward
 * the newest; both sent ascending. */
static void test_page_direction(void **s)
{
  struct HistoryTarget *l;
  int more = -1, n;
  (void)s;
  l = eight();
  n = hm_targets_page(&l, S(0), S(100), 2, NULL, NULL, &more);
  assert_int_equal(n, 2);
  assert_string_equal(tdump(l), "#a@1.000 #b@2.000");
  assert_int_equal(more, 1);
  tfree(l);

  l = eight();
  n = hm_targets_page(&l, S(100), S(0), 2, NULL, NULL, &more);
  assert_int_equal(n, 2);
  assert_string_equal(tdump(l), "#g@7.000 #h@8.000");
  assert_int_equal(more, 1);
  tfree(l);

  /* The whole window fits: nothing beyond. */
  l = eight();
  n = hm_targets_page(&l, S(100), S(0), 8, NULL, NULL, &more);
  assert_int_equal(n, 8);
  assert_int_equal(more, 0);
  tfree(l);
}

/* The same input in any order gives the same page, ties by folded name. */
static void test_page_tiebreak_deterministic(void **s)
{
  struct HistoryTarget *l;
  int more, n;
  char first[256];
  (void)s;
  l = tchain(4, tgt("#d", "20.000"), tgt("#B", "20.000"), tgt("#a", "20.000"), tgt("#C", "20.000"));
  n = hm_targets_page(&l, S(0), S(100), 10, NULL, NULL, &more);
  assert_int_equal(n, 4);
  snprintf(first, sizeof first, "%s", tdump(l));
  assert_string_equal(first, "#a@20.000 #B@20.000 #C@20.000 #d@20.000");
  tfree(l);

  l = tchain(4, tgt("#C", "20.000"), tgt("#a", "20.000"), tgt("#d", "20.000"), tgt("#B", "20.000"));
  n = hm_targets_page(&l, S(0), S(100), 10, NULL, NULL, &more);
  assert_int_equal(n, 4);
  assert_string_equal(tdump(l), first);
  tfree(l);
}

static int not_b(const struct HistoryTarget *t, void *ctx)
{
  (*(int *)ctx)++;
  return strcmp(t->target, "#b") != 0;
}

/* A row the requester may not see never counts toward the limit, and
 * never makes the page look unfinished. */
static void test_page_skips_ineligible(void **s)
{
  struct HistoryTarget *l;
  int more = -1, n, calls = 0;
  (void)s;
  l = tchain(4, tgt("#a", "1.000"), tgt("#b", "2.000"), tgt("#c", "3.000"), tgt("#d", "4.000"));
  n = hm_targets_page(&l, S(0), S(100), 2, not_b, &calls, &more);
  assert_int_equal(n, 2);
  assert_string_equal(tdump(l), "#a@1.000 #c@3.000");
  assert_int_equal(more, 1);
  /* Asked about #a, #b, #c, and #d to learn there is more: never past it. */
  assert_int_equal(calls, 4);
  tfree(l);

  l = tchain(2, tgt("#a", "1.000"), tgt("#b", "2.000"));
  n = hm_targets_page(&l, S(0), S(100), 1, not_b, &calls, &more);
  assert_int_equal(n, 1);
  assert_string_equal(tdump(l), "#a@1.000");
  assert_int_equal(more, 0);
  tfree(l);
}

/* Bounds and stamps compare as integers: a start before 2001-09-09 or an
 * end after 2286 used to compare as strings and list nothing. */
static void test_bounds_width(void **s)
{
  struct HistoryTarget *l;
  uint64_t y2000, y2300, y9999;
  int more, n;
  (void)s;
  assert_int_equal(hm_targets_ref_ms("2000-01-01T00:00:00.000Z", &y2000), 0);
  assert_int_equal(hm_targets_ref_ms("2300-01-01T00:00:00.000Z", &y2300), 0);
  assert_int_equal(hm_targets_ref_ms("9999-01-01T00:00:00.000Z", &y9999), 0);

  l = tchain(3, tgt("#now", "1790000000.000"), tgt("#old", "999999999.999"), tgt("#new", "1000000000.000"));
  n = hm_targets_page(&l, y2000, y2300, 10, NULL, NULL, &more);
  assert_int_equal(n, 3);
  assert_string_equal(tdump(l), "#old@999999999.999 #new@1000000000.000 #now@1790000000.000");
  tfree(l);

  l = tchain(3, tgt("#now", "1790000000.000"), tgt("#old", "999999999.999"), tgt("#new", "1000000000.000"));
  n = hm_targets_page(&l, y9999, y2000, 2, NULL, NULL, &more);
  assert_int_equal(n, 2);
  assert_string_equal(tdump(l), "#new@1000000000.000 #now@1790000000.000");
  assert_int_equal(more, 1);
  tfree(l);
}

/* The merge keeps each target once, at its latest stamp compared as an
 * integer, whatever case each server keyed it under. */
static void test_targets_merge_integer_max(void **s)
{
  struct HistoryTarget *a, *b, *m, *t;
  int n = 0;
  (void)s;
  a = tchain(2, tgt("#x", "999999999.999"), tgt("#z", "7.000"));
  b = tchain(3, tgt("#X", "1000000000.000"), tgt("#y", "5.000"), tgt("#z", "6.000"));
  m = hm_targets_merge(a, b);
  for (t = m; t; t = t->next) {
    n++;
    if (!ircd_strcmp(t->target, "#x"))
      assert_string_equal(t->last_timestamp, "1000000000.000");
    else if (!strcmp(t->target, "#y"))
      assert_string_equal(t->last_timestamp, "5.000");
    else if (!strcmp(t->target, "#z"))
      assert_string_equal(t->last_timestamp, "7.000");
    else
      fail_msg("unexpected %s", t->target);
  }
  assert_int_equal(n, 3);
  tfree(m);
}

/* The responder sends the in-window rows first, nearest the first
 * selector, and the veto rows last: a cut at the cap drops veto rows
 * (duplicates at worst) before any in-window row (a hole). */
static void test_responder_cut_priority(void **s)
{
  struct HistoryTarget *l = NULL, **tail = &l, *t;
  int i, cut = -1, n;
  (void)s;
  for (i = 0; i < 600; i++) {
    char name[32], ts[32];
    snprintf(name, sizeof name, "#veto%03d", i);
    snprintf(ts, sizeof ts, "%d.000", 2000 + i);
    *tail = tgt(name, ts);
    tail = &(*tail)->next;
    if (i == 300) {   /* the in-window rows in the middle of the input */
      int j;
      for (j = 0; j < 5; j++) {
        snprintf(name, sizeof name, "#in%d", j);
        snprintf(ts, sizeof ts, "%d.000", 14 - j);
        *tail = tgt(name, ts);
        tail = &(*tail)->next;
      }
    }
  }
  /* Rows at or below the lower bound are of no use to the requester. */
  *tail = tgt("#below", "1.000");
  n = hm_targets_responder(&l, S(1), S(1000), 500, &cut);
  assert_int_equal(n, 500);
  assert_int_equal(cut, 1);
  for (i = 0, t = l; i < 5; i++, t = t->next) {
    char want[8];
    snprintf(want, sizeof want, "#in%d", 4 - i);   /* forward: oldest first */
    assert_string_equal(t->target, want);
  }
  for (; t; t = t->next)
    assert_int_equal(strncmp(t->target, "#veto", 5), 0);
  tfree(l);
}

/* Backward, the in-window rows go newest first; a cut inside a group of
 * equal in-window stamps takes the whole group. */
static void test_responder_direction_and_ties(void **s)
{
  struct HistoryTarget *l;
  int cut = -1, n;
  (void)s;
  l = tchain(7, tgt("#c30", "30.000"), tgt("#b40", "40.000"), tgt("#v", "500.000"),
             tgt("#a50", "50.000"), tgt("#d40", "40.000"), tgt("#e40", "40.000"),
             tgt("#low", "5.000"));
  n = hm_targets_responder(&l, S(100), S(10), 2, &cut);
  assert_int_equal(n, 4);
  assert_string_equal(tdump(l), "#a50@50.000 #b40@40.000 #d40@40.000 #e40@40.000");
  assert_int_equal(cut, 1);
  tfree(l);

  /* Under the cap: everything above the lower bound, in-window first. */
  l = tchain(4, tgt("#v", "500.000"), tgt("#a", "20.000"), tgt("#b", "30.000"), tgt("#low", "10.000"));
  n = hm_targets_responder(&l, S(10), S(100), 500, &cut);
  assert_int_equal(n, 3);
  assert_string_equal(tdump(l), "#a@20.000 #b@30.000 #v@500.000");
  assert_int_equal(cut, 0);
  tfree(l);
}

/* Fix round 1 (review of 28cc0b18): where a responder's cut leaves a hole.
 * A responder that cut (T) before any veto row may hold in-window rows past
 * the last one it sent (its horizon). */
static struct hm_targets_resp resp_cut(int any_in, uint64_t last_in_ms, int saw_veto, int cut)
{
  struct hm_targets_resp r;
  memset(&r, 0, sizeof r);
  r.any_in = any_in;
  r.last_in_ms = last_in_ms;
  r.saw_veto = saw_veto;
  r.cut = cut;
  return r;
}

/* The page reaches past the horizon: partial. */
static void test_cut_partial_page_past_horizon(void **s)
{
  struct hm_targets_resp r = resp_cut(1, S(20), 0, 1);
  struct HistoryTarget *page = tchain(2, tgt("#a", "10.000"), tgt("#b", "30.000"));
  (void)s;
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(0), S(100), page, 1), 1);
  tfree(page);
}

/* The page stops at or before the horizon and more lies beyond it: the
 * next page asks the responder again from there -- no hole. */
static void test_cut_partial_full_page_inside_horizon(void **s)
{
  struct hm_targets_resp r = resp_cut(1, S(20), 0, 1);
  struct HistoryTarget *page = tchain(2, tgt("#a", "10.000"), tgt("#b", "20.000"));
  (void)s;
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(0), S(100), page, 1), 0);
  tfree(page);
}

/* The gap the review found: a short (or last) page inside the horizon
 * claims the whole rest of the window, but the cut responder holds
 * in-window rows past its horizon that never arrived.  Partial. */
static void test_cut_partial_short_page_inside_horizon(void **s)
{
  struct hm_targets_resp r = resp_cut(1, S(20), 0, 1);
  struct HistoryTarget *page = tchain(1, tgt("#a", "10.000"));
  (void)s;
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(0), S(100), page, 0), 1);
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(0), S(100), NULL, 0), 1);
  tfree(page);
}

/* Backwards: the horizon is the oldest in-window stamp it reached. */
static void test_cut_partial_backward(void **s)
{
  struct hm_targets_resp r = resp_cut(1, S(50), 0, 1);
  struct HistoryTarget *page;
  (void)s;
  page = tchain(1, tgt("#a", "40.000"));
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(100), S(0), page, 1), 1);
  tfree(page);
  page = tchain(1, tgt("#a", "60.000"));
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(100), S(0), page, 1), 0);
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(100), S(0), page, 0), 1);
  tfree(page);
}

/* No hole: a responder that did not cut, or cut only among its veto rows
 * (it sent one, so every in-window row came first). */
static void test_cut_partial_no_hole(void **s)
{
  struct hm_targets_resp r[2];
  struct HistoryTarget *page = tchain(1, tgt("#a", "90.000"));
  (void)s;
  r[0] = resp_cut(1, S(20), 0, 0);
  r[1] = resp_cut(1, S(20), 1, 1);
  assert_int_equal(hm_targets_cut_partial(r, 2, S(0), S(100), page, 0), 0);
  assert_int_equal(hm_targets_cut_partial(NULL, 0, S(0), S(100), page, 0), 0);
  tfree(page);
}

/* Task 11 leftover (W5 Push F): two cut responders, neither with a veto
 * row, leave two horizons; the page is held to the NEAREST one -- the
 * smallest stamp forwards, the largest backwards -- whichever order the
 * responders came in. */
static void test_cut_partial_two_responders_nearest(void **s)
{
  struct hm_targets_resp r[2];
  struct HistoryTarget *page;
  (void)s;
  /* Forwards from 0: horizons 30 and 20; the nearest is 20. */
  r[0] = resp_cut(1, S(30), 0, 1);
  r[1] = resp_cut(1, S(20), 0, 1);
  page = tchain(2, tgt("#a", "10.000"), tgt("#b", "25.000"));
  assert_int_equal(hm_targets_cut_partial(r, 2, S(0), S(100), page, 1), 1);
  assert_int_equal(hm_targets_cut_partial(&r[1], 1, S(0), S(100), page, 1), 1);
  assert_int_equal(hm_targets_cut_partial(&r[0], 1, S(0), S(100), page, 1), 0);   /* 25 < 30 */
  r[0] = resp_cut(1, S(20), 0, 1);   /* the other order */
  r[1] = resp_cut(1, S(30), 0, 1);
  assert_int_equal(hm_targets_cut_partial(r, 2, S(0), S(100), page, 1), 1);
  tfree(page);
  page = tchain(1, tgt("#a", "15.000"));   /* inside both horizons, more beyond */
  assert_int_equal(hm_targets_cut_partial(r, 2, S(0), S(100), page, 1), 0);
  tfree(page);

  /* Backwards from 100: horizons 50 and 60; the nearest is 60. */
  r[0] = resp_cut(1, S(50), 0, 1);
  r[1] = resp_cut(1, S(60), 0, 1);
  page = tchain(2, tgt("#a", "55.000"), tgt("#b", "90.000"));
  assert_int_equal(hm_targets_cut_partial(r, 2, S(100), S(0), page, 1), 1);
  assert_int_equal(hm_targets_cut_partial(&r[0], 1, S(100), S(0), page, 1), 0);   /* 55 > 50 */
  r[0] = resp_cut(1, S(60), 0, 1);
  r[1] = resp_cut(1, S(50), 0, 1);
  assert_int_equal(hm_targets_cut_partial(r, 2, S(100), S(0), page, 1), 1);
  tfree(page);
  page = tchain(1, tgt("#a", "70.000"));
  assert_int_equal(hm_targets_cut_partial(r, 2, S(100), S(0), page, 1), 0);
  tfree(page);

  /* A responder that cut before sending any in-window row: its horizon is
   * the first bound itself, so any page row is past it. */
  r[0] = resp_cut(0, 0, 0, 1);
  r[1] = resp_cut(1, S(30), 0, 1);
  page = tchain(1, tgt("#a", "10.000"));
  assert_int_equal(hm_targets_cut_partial(r, 2, S(0), S(100), page, 1), 1);
  tfree(page);
}

/* Task 11 re-review nit (W5 Push F): a responder whose in-window rows fill
 * its cap exactly, with veto rows left over, cut nothing in-window.  It
 * sends one veto row past the cap, so the requester (which reads a T with
 * no veto row as an in-window cut: hm_targets_cut_partial) does not flag a
 * hole that is not there.  A responder that did cut in-window rows still
 * sends no veto row. */
static void test_responder_veto_past_cap(void **s)
{
  struct HistoryTarget *l, *t;
  struct hm_targets_resp r;
  int cut = -1, n;
  (void)s;
  /* Three in-window rows, cap three, two veto rows: one veto row past the cap. */
  l = tchain(5, tgt("#v2", "300.000"), tgt("#c", "40.000"), tgt("#a", "20.000"),
             tgt("#v1", "200.000"), tgt("#b", "30.000"));
  n = hm_targets_responder(&l, S(10), S(100), 3, &cut);
  assert_int_equal(n, 4);
  assert_string_equal(tdump(l), "#a@20.000 #b@30.000 #c@40.000 #v1@200.000");
  assert_int_equal(cut, 1);
  /* What the requester records of it: a veto row, so no horizon. */
  memset(&r, 0, sizeof r);
  r.cut = cut;
  for (t = l; t; t = t->next)
    hm_targets_resp_row(&r, S(10), S(100), (uint64_t)atoi(t->last_timestamp) * 1000ULL);
  assert_int_equal(r.saw_veto, 1);
  tfree(l);
  l = tchain(1, tgt("#a", "90.000"));
  assert_int_equal(hm_targets_cut_partial(&r, 1, S(10), S(100), l, 0), 0);
  tfree(l);

  /* Backwards, the same. */
  l = tchain(4, tgt("#v1", "200.000"), tgt("#c", "40.000"), tgt("#a", "20.000"),
             tgt("#v2", "300.000"));
  n = hm_targets_responder(&l, S(100), S(10), 2, &cut);
  assert_int_equal(n, 3);
  assert_string_equal(tdump(l), "#c@40.000 #a@20.000 #v1@200.000");
  assert_int_equal(cut, 1);
  tfree(l);

  /* In-window rows cut at the cap: no veto row follows (the requester's
   * horizon is right). */
  l = tchain(5, tgt("#v1", "200.000"), tgt("#a", "20.000"), tgt("#b", "30.000"),
             tgt("#c", "40.000"), tgt("#d", "50.000"));
  n = hm_targets_responder(&l, S(10), S(100), 3, &cut);
  assert_int_equal(n, 3);
  assert_string_equal(tdump(l), "#a@20.000 #b@30.000 #c@40.000");
  assert_int_equal(cut, 1);
  tfree(l);

  /* Room under the cap: veto rows fill it as before, the rest cut. */
  l = tchain(4, tgt("#a", "20.000"), tgt("#v1", "200.000"), tgt("#v2", "300.000"),
             tgt("#v3", "400.000"));
  n = hm_targets_responder(&l, S(10), S(100), 2, &cut);
  assert_int_equal(n, 2);
  assert_string_equal(tdump(l), "#a@20.000 #v1@200.000");
  assert_int_equal(cut, 1);
  tfree(l);

  /* Exactly the cap and no veto row: nothing cut. */
  l = tchain(2, tgt("#a", "20.000"), tgt("#b", "30.000"));
  n = hm_targets_responder(&l, S(10), S(100), 2, &cut);
  assert_int_equal(n, 2);
  assert_int_equal(cut, 0);
  tfree(l);
}

/* hm_targets_resp_row: what a responder's rows tell (in-window, veto). */
static void test_resp_row(void **s)
{
  struct hm_targets_resp r;
  (void)s;
  memset(&r, 0, sizeof r);
  hm_targets_resp_row(&r, S(0), S(100), S(0));     /* at the bound: neither */
  assert_int_equal(r.any_in, 0);
  hm_targets_resp_row(&r, S(0), S(100), S(30));
  hm_targets_resp_row(&r, S(0), S(100), S(40));
  assert_int_equal(r.any_in, 1);
  assert_true(r.last_in_ms == S(40));
  assert_int_equal(r.saw_veto, 0);
  hm_targets_resp_row(&r, S(0), S(100), S(100));   /* the upper bound: veto */
  assert_int_equal(r.saw_veto, 1);
}

/* A bound's seconds past what ms can hold clamp, never wrap. */
static void test_targets_ref_ms_huge(void **s)
{
  uint64_t ms = 0, big = 0;
  (void)s;
  assert_int_equal(hm_targets_ref_ms("18446744073709552", &ms), 0);   /* x1000 wraps */
  assert_true(ms > 253370764800000ULL);                               /* past 9999 */
  assert_int_equal(hm_targets_ref_ms("99999999999999999999999.999", &big), 0);
  assert_true(big >= ms);
  assert_int_equal(hm_targets_ref_ms("253370764800", &ms), 0);
  assert_true(ms == 253370764800000ULL);
}

/* An ISO day that does not exist in its month is refused (timegm would
 * roll it into the next month: "Feb 30" would page from March 2). */
static void test_targets_ref_ms_calendar(void **s)
{
  uint64_t ms;
  (void)s;
  assert_int_equal(hm_targets_ref_ms("2026-02-30T00:00:00.000Z", &ms), -1);
  assert_int_equal(hm_targets_ref_ms("2023-02-29T00:00:00.000Z", &ms), -1);
  assert_int_equal(hm_targets_ref_ms("1900-02-29T00:00:00.000Z", &ms), -1);
  assert_int_equal(hm_targets_ref_ms("2026-04-31T00:00:00.000Z", &ms), -1);
  assert_int_equal(hm_targets_ref_ms("2024-02-29T00:00:00.000Z", &ms), 0);
  assert_int_equal(hm_targets_ref_ms("2000-02-29T00:00:00.000Z", &ms), 0);
  assert_true(ms == 951782400000ULL);
  assert_int_equal(hm_targets_ref_ms("2026-12-31T23:59:59.999Z", &ms), 0);
}

/* ---- SEARCH without `in` (N013): hm_keep_newest and the aggregate ---- */

static int ids_are(struct HistoryMessage *l, const char *want)
{
  char got[256] = "";

  for (; l; l = l->next) {
    if (got[0])
      strcat(got, ",");
    strcat(got, l->msgid);
  }
  if (strcmp(got, want))
    print_error("rows %s, wanted %s\n", got, want);
  return !strcmp(got, want);
}

/* Unsorted in, newest limit out ascending; ties by msgid. */
static void test_keep_newest(void **state)
{
  struct HistoryMessage *l;
  (void)state;

  l = chain(5, row("c", "300.000", ""), row("a", "100.000", ""),
            row("e", "500.000", ""), row("d2", "400.000", ""),
            row("d1", "400.000", ""));
  l = hm_keep_newest(l, 3);
  assert_true(ids_are(l, "d1,d2,e"));
  history_free_messages(l);
  l = chain(2, row("b", "200.000", ""), row("a", "100.000", ""));
  l = hm_keep_newest(l, 10);
  assert_true(ids_are(l, "a,b"));
  history_free_messages(l);
  l = chain(1, row("a", "100.000", ""));
  assert_null(hm_keep_newest(l, 0));
  assert_null(hm_keep_newest(NULL, 5));
}

/* The hold: parts that end before every channel is started do not send
 * the batch; releasing it does, with the newest limit across parts. */
static void test_search_agg_hold_and_limit(void **state)
{
  struct hm_search_agg a;
  struct HistoryMessage *out = (struct HistoryMessage *)1;
  (void)state;

  hm_search_agg_init(&a, 3);
  hm_search_agg_start(&a);                  /* #a, federated */
  hm_search_agg_start(&a);                  /* #b, local only */
  assert_int_equal(hm_search_agg_finish(&a, chain(2, row("b1", "150.000", ""),
                                                  row("b2", "450.000", "")),
                                        &out), 0);
  assert_null(out);
  assert_int_equal(hm_search_agg_finish(&a, chain(3, row("a1", "100.000", ""),
                                                  row("a3", "300.000", ""),
                                                  row("a2", "200.000", "")),
                                        &out), 0);
  /* Every part is in, but the hold is not released: nothing sent yet. */
  assert_null(out);
  assert_int_equal(hm_search_agg_finish(&a, NULL, &out), 1);
  assert_true(ids_are(out, "a2,a3,b2"));
  history_free_messages(out);
}

/* A part freed unfinished (its request torn down: a split, a timeout)
 * counts as finished with no rows, so the aggregate still answers; with
 * no part at all, releasing the hold answers an empty batch. */
static void test_search_agg_part_freed_and_empty(void **state)
{
  struct hm_search_agg a;
  struct HistoryMessage *out;
  (void)state;

  hm_search_agg_init(&a, 5);
  hm_search_agg_start(&a);
  hm_search_agg_start(&a);
  assert_int_equal(hm_search_agg_finish(&a, NULL, &out), 0);   /* the hold */
  assert_int_equal(hm_search_agg_finish(&a, chain(1, row("x", "100.000", "")),
                                        &out), 0);
  assert_int_equal(hm_search_agg_finish(&a, NULL, &out), 1);   /* freed */
  assert_true(ids_are(out, "x"));
  history_free_messages(out);

  hm_search_agg_init(&a, 5);
  assert_int_equal(hm_search_agg_finish(&a, NULL, &out), 1);
  assert_null(out);
}


/* A client's federated lookups take the shared slot table only within its
 * own bound and never below the reserve: SEARCH's parts and REDACT's
 * lookups alike.  Shown with SEARCH's numbers (64 slots, 8 per client, 16
 * kept free). */
static void test_fed_slots_admit_own_bound_and_reserve(void **state)
{
  (void)state;
  /* Nothing wanted is never refused, even with nothing free. */
  assert_int_equal(hm_fed_slots_admit(0, 8, 0, 8, 16), 1);
  /* An idle table: up to the client's bound, not past it. */
  assert_int_equal(hm_fed_slots_admit(64, 0, 8, 8, 16), 1);
  assert_int_equal(hm_fed_slots_admit(64, 0, 9, 8, 16), 0);
  /* What the client has in flight counts against its bound. */
  assert_int_equal(hm_fed_slots_admit(64, 7, 1, 8, 16), 1);
  assert_int_equal(hm_fed_slots_admit(64, 8, 1, 8, 16), 0);
  assert_int_equal(hm_fed_slots_admit(64, 3, 6, 8, 16), 0);
  /* The reserve: the last slots above it may be taken, none below. */
  assert_int_equal(hm_fed_slots_admit(17, 0, 1, 8, 16), 1);
  assert_int_equal(hm_fed_slots_admit(16, 0, 1, 8, 16), 0);
  assert_int_equal(hm_fed_slots_admit(20, 0, 5, 8, 16), 0);
  assert_int_equal(hm_fed_slots_admit(0, 0, 1, 8, 16), 0);
}

/* The CH W / CH WB type letters (history_wf_type_char / _from_char): one
 * table for the sender and both receiving forms.  A letter this build does
 * not know names no type -- the line is dropped, in the chunked form too
 * (it used to be stored there as a PRIVMSG with its text, a 'G' gap row
 * included). */
static void test_wf_type_letters(void **state)
{
  static const struct { int type; char c; } known[] = {
    { HISTORY_PRIVMSG, 'P' }, { HISTORY_NOTICE, 'N' }, { HISTORY_JOIN, 'J' },
    { HISTORY_PART, 'L' },    { HISTORY_QUIT, 'Q' },   { HISTORY_KICK, 'I' },
    { HISTORY_MODE, 'M' },    { HISTORY_TOPIC, 'O' },  { HISTORY_TAGMSG, 'T' },
    { HISTORY_NICK, 'K' },    { HISTORY_REDACT, 'R' }, { HISTORY_GAP, 'G' },
  };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
    assert_int_equal(history_wf_type_char(known[i].type), known[i].c);
    assert_int_equal(history_wf_type_from_char(known[i].c), known[i].type);
  }
  /* Unknown letters, lower case, NUL: no type. */
  assert_int_equal(history_wf_type_from_char('X'), -1);
  assert_int_equal(history_wf_type_from_char('g'), -1);
  assert_int_equal(history_wf_type_from_char('0'), -1);
  assert_int_equal(history_wf_type_from_char('\0'), -1);
  /* A type the write-forward does not carry, or no type at all: no letter. */
  assert_int_equal(history_wf_type_char(HISTORY_MULTILINE), 0);
  assert_int_equal(history_wf_type_char(HISTORY_TYPE_COUNT), 0);
  assert_int_equal(history_wf_type_char(-1), 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_cut_partial_page_past_horizon),
    cmocka_unit_test(test_cut_partial_full_page_inside_horizon),
    cmocka_unit_test(test_cut_partial_short_page_inside_horizon),
    cmocka_unit_test(test_cut_partial_backward),
    cmocka_unit_test(test_cut_partial_no_hole),
    cmocka_unit_test(test_cut_partial_two_responders_nearest),
    cmocka_unit_test(test_responder_veto_past_cap),
    cmocka_unit_test(test_resp_row),
    cmocka_unit_test(test_targets_ref_ms_huge),
    cmocka_unit_test(test_targets_ref_ms_calendar),
    cmocka_unit_test(test_targets_ref_ms),
    cmocka_unit_test(test_page_exclusive_bounds),
    cmocka_unit_test(test_page_tie_run_extends),
    cmocka_unit_test(test_page_tie_run_over_limit),
    cmocka_unit_test(test_page_direction),
    cmocka_unit_test(test_page_tiebreak_deterministic),
    cmocka_unit_test(test_page_skips_ineligible),
    cmocka_unit_test(test_bounds_width),
    cmocka_unit_test(test_targets_merge_integer_max),
    cmocka_unit_test(test_responder_cut_priority),
    cmocka_unit_test(test_responder_direction_and_ties),
    cmocka_unit_test(test_redact_filter_no_cap),
    cmocka_unit_test(test_redact_filter_drops_children_of_redacted),
    cmocka_unit_test(test_redact_filter_checks_context),
    cmocka_unit_test(test_redact_filter_nothing_dropped),
    cmocka_unit_test(test_redact_filter_closed),
    cmocka_unit_test(test_page_parent_derives_context),
    cmocka_unit_test(test_leg_derive_in_place),
    cmocka_unit_test(test_fed_admit_two_budgets),
    cmocka_unit_test(test_leg_decl_remove_on_match),
    cmocka_unit_test(test_leg_fallback_flag),
    cmocka_unit_test(test_leg_redact_kept_past_every_cap),
    cmocka_unit_test(test_idset_overflow_closed),
    cmocka_unit_test(test_leg_f4_wiring),
    cmocka_unit_test(test_redact_filter_rows_of_redacted),
    cmocka_unit_test(test_redact_filter_unread_child),
    cmocka_unit_test(test_leg_close_page_local_rows),
    cmocka_unit_test(test_leg_lost_redact_settled_by_a_copy),
    cmocka_unit_test(test_leg_lost_row_settled_by_a_copy),
    cmocka_unit_test(test_leg_forget_decl_parent),
    cmocka_unit_test(test_side_seeded_before_merge),
    cmocka_unit_test(test_leg_two_responders_declare_one_child),
    cmocka_unit_test(test_same_copy_of_a_declared_child),
    cmocka_unit_test(test_leg_copies_are_not_counted),
    cmocka_unit_test(test_chunk_of_request),
    cmocka_unit_test(test_responder_skip_keeps_redacts),
    cmocka_unit_test(test_idset_duplicates_do_not_overflow),
    cmocka_unit_test(test_children_wanted_cuts_at_newest_unreceived),
    cmocka_unit_test(test_peer_children_wanted),
    cmocka_unit_test(test_peer_children_wanted_in_arrival_order),
    cmocka_unit_test(test_peer_children_wanted_semantic_duplicate),
    cmocka_unit_test(test_peer_children_wanted_around),
    cmocka_unit_test(test_children_wanted_all_received),
    cmocka_unit_test(test_children_wanted_none_received_skips_context),
    cmocka_unit_test(test_children_wanted_max),
    cmocka_unit_test(test_children_wanted_bisects),
    cmocka_unit_test(test_pack_ids_room),
    cmocka_unit_test(test_parse_ids_tokens),
    cmocka_unit_test(test_lend_tags_adds_a_lost_reply),
    cmocka_unit_test(test_splice_lends_to_the_exact_row),
    cmocka_unit_test(test_splice_after_context_run),
    cmocka_unit_test(test_splice_drops_dup_and_orphan),
    cmocka_unit_test(test_splice_by_id_keeps_same_ms_twins),
    cmocka_unit_test(test_splice_by_id_places_a_child_by_time),
    cmocka_unit_test(test_merge_adopts_tags_from_duplicate),
    cmocka_unit_test(test_page_latest),
    cmocka_unit_test(test_page_before_after),
    cmocka_unit_test(test_page_around),
    cmocka_unit_test(test_page_between),
    cmocka_unit_test(test_page_sorts_a_long_ring_stably),
    cmocka_unit_test(test_page_empty),
    cmocka_unit_test(test_merge_keeps_first_tags),
    cmocka_unit_test(test_merge_semantic_dup),
    cmocka_unit_test(test_merge_by_id_keeps_same_ms_twins),
    cmocka_unit_test(test_merge_by_id_moves_heap_content),
    cmocka_unit_test(test_peek_by_id_leaves_heap_content),
    cmocka_unit_test(test_around_last_is_the_rule_of_one_walk),
    cmocka_unit_test(test_merge_semantic_match_lends_no_reply),
    cmocka_unit_test(test_merge_two_responders_runs),
    cmocka_unit_test(test_merge_trim_direction),
    cmocka_unit_test(test_merge_same_ms_msgid_order),
    cmocka_unit_test(test_merge_moves_heap_content),
    cmocka_unit_test(test_find_dup),
    cmocka_unit_test(test_trim_around_centres_on_msgid_ref),
    cmocka_unit_test(test_trim_around_short_sides),
    cmocka_unit_test(test_trim_around_same_ms),
    cmocka_unit_test(test_trim_around_under_limit),
    cmocka_unit_test(test_context_parent),
    cmocka_unit_test(test_leg_drops_out_of_range_type),
    cmocka_unit_test(test_keep_newest),
    cmocka_unit_test(test_search_agg_hold_and_limit),
    cmocka_unit_test(test_search_agg_part_freed_and_empty),
    cmocka_unit_test(test_fed_slots_admit_own_bound_and_reserve),
    cmocka_unit_test(test_wf_type_letters),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
