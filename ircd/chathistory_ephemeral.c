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

/** The least EPHEMERAL_HISTORY_BYTES is read as.  One entry is larger
 * than this (its text and tag buffers are in the entry), and an entry
 * that does not fit the cap is not kept: a setting below one entry's
 * size -- 0 is the plain way to write it -- leaves every ring empty,
 * which is how the ring is switched off. */
#define EPHEMERAL_RING_MIN_BYTES 2048u

static size_t ring_byte_cap(void)
{
  int v = feature_int(FEAT_EPHEMERAL_HISTORY_BYTES);
  if (v < (int)EPHEMERAL_RING_MIN_BYTES)
    return EPHEMERAL_RING_MIN_BYTES;
  return (size_t)v;
}

/** Estimate the in-memory footprint of a new entry.  Used for the
 * byte-cap accounting; doesn't have to be exact, just monotone with
 * actual allocation cost. */
static size_t entry_bytes(const char *content, const char *tags)
{
  return sizeof(struct EphemeralPmEntry)
         + (content ? strlen(content) : 0)
         + (tags    ? strlen(tags)    : 0);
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

/** Append @a e to @a r and evict oldest entries until the total
 * footprint is under the configured cap.  Takes ownership of @a e. */
static void ring_append(struct EphemeralPmRing *r, struct EphemeralPmEntry *e)
{
  size_t cap = ring_byte_cap();
  e->next = NULL;
  if (r->tail)
    r->tail->next = e;
  else
    r->head = e;
  r->tail = e;
  r->total_bytes += e->bytes;
  r->count++;
  while (r->head && r->total_bytes > cap)
    ring_drop_oldest(r);
}

/** Build one entry from the source data; returns NULL if it would
 * exceed the cap on its own (huge single message). */
static struct EphemeralPmEntry *make_entry(struct Client *sender,
                                            struct Client *recipient,
                                            const char *text,
                                            enum HistoryMessageType type,
                                            const char *msgid,
                                            const char *timestamp,
                                            const char *client_tags)
{
  struct EphemeralPmEntry *e;
  size_t bytes = entry_bytes(text, client_tags);
  if (bytes > ring_byte_cap())
    return NULL;
  e = (struct EphemeralPmEntry *)MyCalloc(1, sizeof(*e));
  /* ircd_strncpy takes the buffer's size (strlcpy): handed the size less
   * one, each of these kept a byte less than its field holds. */
  ircd_strncpy(e->msgid, msgid ? msgid : "", sizeof(e->msgid));
  ircd_strncpy(e->timestamp, timestamp ? timestamp : "", sizeof(e->timestamp));
  build_pair_target(sender, recipient, e->target, sizeof(e->target));
  ircd_strncpy(e->original_target, cli_name(recipient), sizeof(e->original_target));
  build_sender(sender, e->sender, sizeof(e->sender));
  e->type = type;
  if (text)
    ircd_strncpy(e->content, text, sizeof(e->content));
  if (client_tags)
    ircd_strncpy(e->client_tags, client_tags, sizeof(e->client_tags));
  e->bytes = bytes;
  return e;
}

/** Put the row of @a sender's message to @a recipient, two parties
 * without an account, on @a holder's ring (one of the two, and ours). */
static void pair_row_put(struct Client *holder, struct Client *sender,
                         struct Client *recipient, const char *text,
                         enum HistoryMessageType type, const char *msgid,
                         const char *timestamp, const char *client_tags)
{
  struct EphemeralPmEntry *e =
      make_entry(sender, recipient, text, type, msgid, timestamp, client_tags);

  if (e) {
    struct EphemeralPmRing *r = ring_get(holder);
    if (r) ring_append(r, e);
    else   MyFree(e);
  }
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
 * entry keeps: all of it when it fits, else its whole lines that do --
 * never a cut line (the first line is cut only when it alone is too long,
 * which a line off the wire never is). */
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
  struct EphemeralPmEntry *e;
  struct EphemeralPmRing *r;
  size_t keep, bytes;

  if (!sender || !MyConnect(sender) || !pair || !*pair || !sender_mask
      || !msgid || !*msgid || !timestamp || !*timestamp)
    return;
  if (!content)
    content = "";
  if (!client_tags)
    client_tags = "";
  keep = type == HISTORY_MULTILINE ? multiline_keep(content) : strlen(content);
  if (keep > HISTORY_CONTENT_LEN - 1)
    keep = HISTORY_CONTENT_LEN - 1;
  /* The same accounting as a pair's row (entry_bytes), on what is kept. */
  bytes = sizeof(struct EphemeralPmEntry) + keep + strlen(client_tags);
  if (bytes > ring_byte_cap())
    return;
  if (!(r = ring_get(sender)))
    return;

  e = (struct EphemeralPmEntry *)MyCalloc(1, sizeof(*e));
  e->sender_only = 1;
  ircd_strncpy(e->msgid, msgid, sizeof(e->msgid));
  ircd_strncpy(e->timestamp, timestamp, sizeof(e->timestamp));
  ircd_strncpy(e->target, pair, sizeof(e->target));
  ircd_strncpy(e->original_target, original_target ? original_target : "",
               sizeof(e->original_target));
  ircd_strncpy(e->sender, sender_mask, sizeof(e->sender));
  ircd_strncpy(e->account, account ? account : "", sizeof(e->account));
  e->type = type;
  memcpy(e->content, content, keep);
  e->content[keep] = '\0';
  ircd_strncpy(e->client_tags, client_tags, sizeof(e->client_tags));
  e->bytes = bytes;
  ring_append(r, e);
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
  ircd_strncpy(m->msgid, e->msgid, sizeof(m->msgid));
  ircd_strncpy(m->timestamp, e->timestamp, sizeof(m->timestamp));
  ircd_strncpy(m->target, e->target, sizeof(m->target));
  ircd_strncpy(m->original_target, e->original_target, sizeof(m->original_target));
  ircd_strncpy(m->sender, e->sender, sizeof(m->sender));
  m->type = e->type;
  ircd_strncpy(m->content, e->content, sizeof(m->content));
  ircd_strncpy(m->client_tags, e->client_tags, sizeof(m->client_tags));
  /* The sender's account: empty for a pair's row (neither party has
   * one), the sender's own for a sender-only row.  dyn_content and
   * raw_content stay zero: the ring has no multiline carrier, and a
   * sender-only multiline row's lines are inline (send_history_message
   * splits a HISTORY_MULTILINE row's content either way). */
  ircd_strncpy(m->account, e->account, sizeof(m->account));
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
    if (!e->sender_only || 0 != ircd_strcmp(e->target, pair)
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
    if (e->sender_only || 0 != ircd_strcmp(e->target, canonical_target))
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
    if (!e->sender_only && 0 == ircd_strcmp(e->target, canonical_target))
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

  /* One row per pair key, at its newest entry.  The ring is small (a byte
   * cap per client) and its pairs fewer, so a list walk per entry is
   * fine. */
  for (e = r->head; e; e = e->next) {
    if (!e->sender_only != !sender_only)
      continue;
    for (t = list; t; t = t->next)
      if (0 == ircd_strcmp(t->target, e->target))
        break;
    if (!t) {
      t = (struct HistoryTarget *)MyCalloc(1, sizeof(*t));
      ircd_strncpy(t->target, e->target, sizeof(t->target));
      t->next = list;
      list = t;
    }
    if (!t->last_timestamp[0]
        || history_parse_ms(e->timestamp) > history_parse_ms(t->last_timestamp))
      ircd_strncpy(t->last_timestamp, e->timestamp, sizeof(t->last_timestamp));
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
