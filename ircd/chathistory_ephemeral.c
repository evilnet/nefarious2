/*
 * IRC - Internet Relay Chat, ircd/chathistory_ephemeral.c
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
 */
/** @file
 * @brief In-memory PM ring of a connection: the conversation of two
 *   parties without an account, and the sender-only rows of a private
 *   message its recipient's SILENCE kept from being delivered.
 */
#include "config.h"

#include "chathistory_ephemeral.h"

#include "chathistory_merge.h"
#include "client.h"
#include "history.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_relay.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "s_user.h"
#include "struct.h"        /* full struct User layout for cli_user()->username/host */

#include <stddef.h>
#include <string.h>

/** The cap of one ring, in bytes.  Nothing fits a cap of 0 (or a
 * negative one): every ring stays empty, which is how the ring is
 * switched off. */
static size_t ring_byte_cap(void)
{
  int v = feature_int(FEAT_EPHEMERAL_HISTORY_BYTES);
  return v > 0 ? (size_t)v : 0;
}

/** The client tags a row holds: a HistoryMessage's. */
#define EPM_TAGS_MAX (sizeof(((struct HistoryMessage *)0)->client_tags) - 1)

/** The most an entry keeps of each of its strings: what a HistoryMessage
 * holds of it (the pair key: what a pair key can be), so that a row reads
 * back from the ring as long as the store would give it.  These also
 * bound one entry -- a little over 5 KB when every string is at its
 * limit -- which is what lets its size and its offsets be 16 bits. */
static const unsigned short epm_max[EPM_FIELDS] = {
  HISTORY_MSGID_LEN - 1,       /* EPM_MSGID */
  HISTORY_TIMESTAMP_LEN - 1,   /* EPM_TIMESTAMP */
  PM_PAIRKEY_BUFSIZE - 1,      /* EPM_TARGET */
  CHANNELLEN,                  /* EPM_ORIGINAL_TARGET */
  HISTORY_SENDER_LEN - 1,      /* EPM_SENDER */
  ACCOUNTLEN,                  /* EPM_ACCOUNT */
  HISTORY_CONTENT_LEN - 1,     /* EPM_CONTENT */
  EPM_TAGS_MAX                 /* EPM_TAGS */
};

/** The largest entry: the head and every string at its limit. */
#define EPM_ENTRY_MAX \
  (offsetof(struct EphemeralPmEntry, text) \
   + HISTORY_MSGID_LEN + HISTORY_TIMESTAMP_LEN + PM_PAIRKEY_BUFSIZE \
   + (CHANNELLEN + 1) + HISTORY_SENDER_LEN + (ACCOUNTLEN + 1) \
   + HISTORY_CONTENT_LEN + (EPM_TAGS_MAX + 1))

/* An entry's size and the offsets of its strings are unsigned short. */
typedef char epm_entry_fits_16_bits[EPM_ENTRY_MAX <= 65535 ? 1 : -1];

/** A string on its way into an entry: where it is, and how much of it is
 * kept. */
struct epm_str {
  const char *s;
  size_t len;
};

/** @a s (NULL: empty) as the string @a field of an entry, cut to what the
 * field keeps. */
static void epm_set(struct epm_str *v, enum EphemeralPmField field, const char *s)
{
  size_t len = s ? strlen(s) : 0;

  v[field].s = s ? s : "";
  v[field].len = len > epm_max[field] ? epm_max[field] : len;
}

/** The string @a field of @a e. */
static const char *epm(const struct EphemeralPmEntry *e, enum EphemeralPmField field)
{
  return e->text + e->at[field];
}

/** Build the canonical "lowerNick:higherNick" pair-key for two
 * clients, matching store_private_history's ordering exactly so both
 * sides agree on the target string. */
static void build_pair_target(const struct Client *a, const struct Client *b,
                              char *out, size_t outsz)
{
  char ida[S2S_SESSID_BUFSIZE], idb[S2S_SESSID_BUFSIZE];
  const char *n1, *n2;
  history_pm_identity((struct Client *)a, ida, sizeof(ida));
  history_pm_identity((struct Client *)b, idb, sizeof(idb));
  if (ircd_strcmp(ida, idb) < 0) { n1 = ida; n2 = idb; }
  else                           { n1 = idb; n2 = ida; }
  ircd_snprintf(0, out, outsz, "%s:%s", n1, n2);
}

/** Build "nick!user@host" sender form to mirror what history.c does
 * on retrieval; clients can ignore it but having it match the LMDB
 * format keeps the replay layer simpler. */
static void build_sender(const struct Client *cli, char *out, size_t outsz)
{
  if (cli_user(cli))
    ircd_snprintf(0, out, outsz, "%s!%s@%s",
                  cli_name(cli),
                  cli_user(cli)->username,
                  cli_user(cli)->host);
  else
    ircd_strncpy(out, cli_name(cli), outsz);
}

/** Allocate the ring on first use.  Returns the (possibly new) ring;
 * never NULL unless @a cli is bad. */
static struct EphemeralPmRing *ring_get(struct Client *cli)
{
  if (!cli)
    return NULL;
  if (!cli_ephemeral_pm(cli))
    cli_ephemeral_pm(cli) =
        (struct EphemeralPmRing *)MyCalloc(1, sizeof(struct EphemeralPmRing));
  return cli_ephemeral_pm(cli);
}

/** Drop the oldest entry; updates accounting.  Caller must ensure
 * head is non-NULL. */
static void ring_drop_oldest(struct EphemeralPmRing *r)
{
  struct EphemeralPmEntry *doomed = r->head;
  r->head = doomed->next;
  if (!r->head)
    r->tail = NULL;
  r->total_bytes -= doomed->bytes;
  r->count--;
  MyFree(doomed);
}

/** Drop @a r's oldest entries until it holds no more than @a room bytes. */
static void ring_trim(struct EphemeralPmRing *r, size_t room)
{
  while (r->head && r->total_bytes > room)
    ring_drop_oldest(r);
}

/** Put a row on @a holder's ring: the strings @a v (each cut to what its
 * field keeps, epm_set), as one entry allocated to their length.  The
 * oldest entries make room before it is linked, so the ring's total is
 * never above its cap, and the cap counts what the entry really takes:
 * the allocation.  An entry that alone is larger than the cap is not kept
 * (the ring still comes down to a cap that was lowered since its last
 * row), and neither is one that cannot be allocated: the ring has not
 * been touched by then, so it loses nothing for a row it did not get. */
static void ring_put(struct Client *holder, int sender_only,
                     enum HistoryMessageType type, const struct epm_str *v)
{
  struct EphemeralPmRing *r = cli_ephemeral_pm(holder);
  struct EphemeralPmEntry *e;
  /* No overflow: at most EPM_ENTRY_MAX, every length being cut to its
   * field's (epm_set). */
  size_t cap = ring_byte_cap(), bytes = offsetof(struct EphemeralPmEntry, text);
  size_t at = 0;
  int i;

  for (i = 0; i < EPM_FIELDS; i++)
    bytes += v[i].len + 1;
  if (bytes > cap) {
    if (r)
      ring_trim(r, cap);
    return;
  }
  if (!(e = (struct EphemeralPmEntry *)MyMalloc(bytes)))
    return;
  if (!(r = ring_get(holder))) {
    MyFree(e);
    return;
  }

  e->next = NULL;
  e->type = type;
  e->sender_only = sender_only ? 1 : 0;
  e->bytes = (unsigned short)bytes;
  for (i = 0; i < EPM_FIELDS; i++) {
    e->at[i] = (unsigned short)at;
    memcpy(e->text + at, v[i].s, v[i].len);
    e->text[at + v[i].len] = '\0';
    at += v[i].len + 1;
  }

  ring_trim(r, cap - bytes);
  if (r->tail)
    r->tail->next = e;
  else
    r->head = e;
  r->tail = e;
  r->total_bytes += bytes;
  r->count++;
}

/** Put the row of @a sender's message to @a recipient, two parties
 * without an account, on @a holder's ring (one of the two, and ours). */
static void pair_row_put(struct Client *holder, struct Client *sender,
                         struct Client *recipient, const char *text,
                         enum HistoryMessageType type, const char *msgid,
                         const char *timestamp, const char *client_tags)
{
  struct epm_str v[EPM_FIELDS];
  char pair[PM_PAIRKEY_BUFSIZE], mask[HISTORY_SENDER_LEN];

  build_pair_target(sender, recipient, pair, sizeof(pair));
  build_sender(sender, mask, sizeof(mask));
  epm_set(v, EPM_MSGID, msgid);
  epm_set(v, EPM_TIMESTAMP, timestamp);
  epm_set(v, EPM_TARGET, pair);
  epm_set(v, EPM_ORIGINAL_TARGET, cli_name(recipient));
  epm_set(v, EPM_SENDER, mask);
  epm_set(v, EPM_ACCOUNT, NULL);       /* neither party has one */
  epm_set(v, EPM_CONTENT, text);
  epm_set(v, EPM_TAGS, client_tags);
  ring_put(holder, 0, type, v);
}

void chathistory_ephemeral_store_pair(struct Client *sender,
                                       struct Client *recipient,
                                       const char *text,
                                       enum HistoryMessageType type,
                                       const char *msgid,
                                       const char *timestamp,
                                       const char *client_tags)
{
  if (!sender || !recipient || !text || !msgid || !timestamp)
    return;
  /* Each side gets its own copy on its own server.  We only have
   * access to rings of locally-connected Clients; the remote side
   * stores via its own server's relay path when the message lands
   * there.  No-op for an end that isn't local — keeps the ring memory
   * proportional to local users.
   *
   * Each ring's eviction state is also independent, so even when both
   * sides are local we allocate two entries rather than aliasing one
   * (a shared entry would be a use-after-free hazard when one side
   * hits the cap and frees while the other still references it). */
  if (MyConnect(sender))
    pair_row_put(sender, sender, recipient, text, type, msgid, timestamp,
                 client_tags);
  /* A DM to yourself: one ring, one copy (it was appended twice, and
   * replayed twice). */
  if (MyConnect(recipient) && recipient != sender)
    pair_row_put(recipient, sender, recipient, text, type, msgid, timestamp,
                 client_tags);
}

void chathistory_ephemeral_store_silenced(struct Client *sender,
                                          struct Client *recipient,
                                          const char *text,
                                          enum HistoryMessageType type,
                                          const char *msgid,
                                          const char *timestamp,
                                          const char *client_tags)
{
  if (!sender || !recipient || !text || !msgid || !timestamp)
    return;
  /* The recipient never saw it: its ring gets nothing, here or on its
   * own server (nothing was sent there). */
  if (MyConnect(sender))
    pair_row_put(sender, sender, recipient, text, type, msgid, timestamp,
                 client_tags);
}

/** How much of the multiline body @a content (lines joined by \x1F) an
 * entry keeps: all of it when it fits the text of one row, else its whole
 * lines that do -- never a cut line, but for a body with no line break in
 * its first HISTORY_CONTENT_LEN - 1 bytes (a first line longer than that:
 * lines joined with draft/multiline-concat are one line here), which is
 * cut there. */
static size_t multiline_keep(const char *content)
{
  size_t len = strlen(content), max = HISTORY_CONTENT_LEN - 1, cut;

  if (len <= max)
    return len;
  for (cut = max; cut > 0 && content[cut] != '\x1F'; cut--)
    ;
  return cut ? cut : max;
}

void chathistory_sender_remember(struct Client *sender, const char *pair,
                                 const char *original_target,
                                 const char *sender_mask, const char *account,
                                 enum HistoryMessageType type,
                                 const char *content, const char *client_tags,
                                 const char *msgid, const char *timestamp)
{
  struct epm_str v[EPM_FIELDS];

  if (!sender || !MyConnect(sender) || !pair || !*pair || !sender_mask
      || !msgid || !*msgid || !timestamp || !*timestamp)
    return;
  epm_set(v, EPM_MSGID, msgid);
  epm_set(v, EPM_TIMESTAMP, timestamp);
  epm_set(v, EPM_TARGET, pair);
  epm_set(v, EPM_ORIGINAL_TARGET, original_target);
  epm_set(v, EPM_SENDER, sender_mask);
  epm_set(v, EPM_ACCOUNT, account);
  epm_set(v, EPM_CONTENT, content);
  if (type == HISTORY_MULTILINE && content)
    v[EPM_CONTENT].len = multiline_keep(content);
  epm_set(v, EPM_TAGS, client_tags);
  ring_put(sender, 1, type, v);
}

/** Allocate a HistoryMessage and copy fields from a ring entry.
 * Returns NULL on allocation failure (caller has nothing to clean
 * up). */
static struct HistoryMessage *entry_to_history(const struct EphemeralPmEntry *e)
{
  struct HistoryMessage *m =
      (struct HistoryMessage *)MyCalloc(1, sizeof(struct HistoryMessage));
  if (!m)
    return NULL;
  /* The buffer's size, not one less (ircd_strncpy is strlcpy): a row
   * reads back as long as it was kept, which is as long as the store
   * would have kept it. */
  ircd_strncpy(m->msgid, epm(e, EPM_MSGID), sizeof(m->msgid));
  ircd_strncpy(m->timestamp, epm(e, EPM_TIMESTAMP), sizeof(m->timestamp));
  ircd_strncpy(m->target, epm(e, EPM_TARGET), sizeof(m->target));
  ircd_strncpy(m->original_target, epm(e, EPM_ORIGINAL_TARGET),
               sizeof(m->original_target));
  ircd_strncpy(m->sender, epm(e, EPM_SENDER), sizeof(m->sender));
  m->type = e->type;
  ircd_strncpy(m->content, epm(e, EPM_CONTENT), sizeof(m->content));
  ircd_strncpy(m->client_tags, epm(e, EPM_TAGS), sizeof(m->client_tags));
  /* The sender's account: empty for a pair's row (neither party has
   * one), the sender's own for a sender-only row.  dyn_content and
   * raw_content stay zero: the ring has no multiline carrier, and a
   * sender-only multiline row's lines are inline (send_history_message
   * splits a HISTORY_MULTILINE row's content either way). */
  ircd_strncpy(m->account, epm(e, EPM_ACCOUNT), sizeof(m->account));
  return m;
}

/** Copies of @a cli's sender-only rows of @a pair whose type @a type_mask
 * lets through, in ring order, on *@a head. */
static void sender_rows_of(struct Client *cli, const char *pair,
                           unsigned int type_mask, struct HistoryMessage **head)
{
  struct EphemeralPmRing *r = cli_ephemeral_pm(cli);
  struct EphemeralPmEntry *e;
  struct HistoryMessage **tail = head, *m;

  *head = NULL;
  for (e = r ? r->head : NULL; e; e = e->next) {
    if (!e->sender_only || 0 != ircd_strcmp(epm(e, EPM_TARGET), pair)
        || !history_type_wanted(type_mask, e->type))
      continue;
    if (!(m = entry_to_history(e)))
      break;
    *tail = m;
    tail = &m->next;
  }
}

int chathistory_sender_rows(struct Client *cli, const char *pair,
                            unsigned int type_mask, enum hm_page_op op,
                            const struct hm_pos *p1, const struct hm_pos *p2,
                            int limit, struct HistoryMessage **out,
                            int *complete)
{
  struct HistoryMessage *rows = NULL;
  int count = 0, done = 1;

  if (out)
    *out = NULL;
  if (complete)
    *complete = 1;
  if (!cli || !pair || !out || !MyConnect(cli))
    return 0;
  /* A subcommand without the selector it is cut by reads nothing. */
  if (((op == HM_PAGE_BEFORE || op == HM_PAGE_AFTER || op == HM_PAGE_AROUND
        || op == HM_PAGE_BETWEEN) && !p1)
      || (op == HM_PAGE_BETWEEN && !p2))
    return 0;

  /* This connection's own ring, and nothing else: the ring is found by
   * the Client, never by an account or a session id, so another
   * connection of the same user reads its own. */
  sender_rows_of(cli, pair, type_mask, &rows);
  if (!rows)
    return 0;
  *out = hm_page_select(rows, op, p1, p2, limit, &count, &done);
  if (complete)
    *complete = done;
  return count;
}

int chathistory_ephemeral_rows(struct Client *cli,
                                const char *canonical_target,
                                struct HistoryMessage **result_head)
{
  struct EphemeralPmRing *r;
  struct EphemeralPmEntry *e;
  struct HistoryMessage *tail = NULL;
  int produced = 0;

  if (!cli || !canonical_target || !result_head)
    return 0;
  r = cli_ephemeral_pm(cli);
  if (!r || !r->head)
    return 0;

  /* Find existing tail of *result_head so we append in order. */
  if (*result_head) {
    tail = *result_head;
    while (tail->next)
      tail = tail->next;
  }

  for (e = r->head; e; e = e->next) {
    struct HistoryMessage *m;
    if (e->sender_only || 0 != ircd_strcmp(epm(e, EPM_TARGET), canonical_target))
      continue;
    m = entry_to_history(e);
    if (!m)
      break;
    if (tail)
      tail->next = m;
    else
      *result_head = m;
    tail = m;
    produced++;
  }

  return produced;
}

int chathistory_ephemeral_has_target(struct Client *cli,
                                      const char *canonical_target)
{
  struct EphemeralPmRing *r;
  struct EphemeralPmEntry *e;
  if (!cli || !canonical_target)
    return 0;
  r = cli_ephemeral_pm(cli);
  if (!r)
    return 0;
  for (e = r->head; e; e = e->next) {
    if (!e->sender_only && 0 == ircd_strcmp(epm(e, EPM_TARGET), canonical_target))
      return 1;
  }
  return 0;
}

/** The pairs of @a cli's ring of one kind (@a sender_only), each at its
 * newest entry, above @a lo_ms. */
static int ring_targets(struct Client *cli, uint64_t lo_ms,
                        struct HistoryTarget **out, int sender_only)
{
  struct EphemeralPmRing *r;
  struct EphemeralPmEntry *e;
  struct HistoryTarget *list = NULL, *t;
  int n = 0;

  if (out)
    *out = NULL;
  if (!cli || !out)
    return 0;
  r = cli_ephemeral_pm(cli);
  if (!r)
    return 0;

  /* One row per pair key, at its newest entry.  The ring is bounded (a
   * byte cap per client) and its pairs fewer, so a list walk per entry is
   * fine. */
  for (e = r->head; e; e = e->next) {
    if (!e->sender_only != !sender_only)
      continue;
    for (t = list; t; t = t->next)
      if (0 == ircd_strcmp(t->target, epm(e, EPM_TARGET)))
        break;
    if (!t) {
      t = (struct HistoryTarget *)MyCalloc(1, sizeof(*t));
      ircd_strncpy(t->target, epm(e, EPM_TARGET), sizeof(t->target));
      t->next = list;
      list = t;
    }
    if (!t->last_timestamp[0]
        || history_parse_ms(epm(e, EPM_TIMESTAMP)) > history_parse_ms(t->last_timestamp))
      ircd_strncpy(t->last_timestamp, epm(e, EPM_TIMESTAMP),
                   sizeof(t->last_timestamp));
  }

  /* Keep the pairs whose newest entry is above @a lo_ms. */
  while (list) {
    t = list;
    list = list->next;
    if (history_parse_ms(t->last_timestamp) > lo_ms) {
      t->next = *out;
      *out = t;
      n++;
    } else
      MyFree(t);
  }
  return n;
}

int chathistory_ephemeral_targets(struct Client *cli, uint64_t lo_ms,
                                  struct HistoryTarget **out)
{
  return ring_targets(cli, lo_ms, out, 0);
}

int chathistory_sender_targets(struct Client *cli, uint64_t lo_ms,
                               struct HistoryTarget **out)
{
  if (out)
    *out = NULL;
  if (!cli || !MyConnect(cli))
    return 0;
  return ring_targets(cli, lo_ms, out, 1);
}

void chathistory_ephemeral_purge(struct Client *cli)
{
  struct EphemeralPmRing *r;
  if (!cli)
    return;
  r = cli_ephemeral_pm(cli);
  if (!r)
    return;
  while (r->head) {
    struct EphemeralPmEntry *next = r->head->next;
    MyFree(r->head);
    r->head = next;
  }
  MyFree(r);
  cli_ephemeral_pm(cli) = NULL;
}
