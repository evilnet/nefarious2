/*
 * IRC - Internet Relay Chat, ircd/replay.c
 * Copyright (C) 2026 Nefarious Development Team
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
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
 * @brief SendQ-aware async history replay iterator.
 *
 * Modeled after the LIST async iterator (hash.c list_next_channels()),
 * this provides paced history delivery that pauses when sendQ reaches
 * a threshold and resumes when the ET_WRITE handler fires.
 */

#include "config.h"

#include "replay.h"
#include "chathistory.h"
#include "bouncer_session.h"
#include "capab.h"
#include "channel.h"
#include "class.h"
#include "chathistory_recv.h"
#include "client.h"
#include "hash.h"
#include "chathistory_ephemeral.h"
#include "chathistory_presence.h"
#include "history.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_events.h"
#include "ircd_features.h"
#include "ircd_relay.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "metadata.h"
#include "msg.h"
#include "msgq.h"
#include "numnicks.h"
#include "s_bsd.h"
#include "send.h"

#include <ctype.h>
#include <string.h>

/** Check if a PM target name involves this client.
 * PM targets are stored as "nick1:nick2" in history.
 */
static int is_pm_target_for_client(const char *target, struct Client *cptr)
{
  const char *colon = strchr(target, ':');
  if (!colon)
    return 0;
  if (history_pm_identity_matches(cptr, target, (size_t)(colon - target)))
    return 1;
  if (history_pm_identity_matches(cptr, colon + 1, strlen(colon + 1)))
    return 1;
  return 0;
}

/** Cap on the session's own PM conversations listed for one replay. */
#define REPLAY_PM_TARGETS_MAX 200
/** The PM legs one catch-up may federate.  A PM leg short of the limit --
 * nearly every one -- waits for the eligible stores (up to
 * CHATHISTORY_TIMEOUT) before the next pair is read.  Later legs, and
 * every leg after one that waited out that timeout for a store that never
 * answered, are the local rows, partial (rcv_pm_leg_may_federate).  A
 * store that is away is not asked and costs no wait: a leg that is partial
 * only for that stops nothing. */
#define REPLAY_PM_FED_LEGS_MAX 16
/** How long one catch-up may wait for request slots, all its legs
 * together, in CHATHISTORY_TIMEOUTs (as the timeout is at its first wait).
 * One wait lasts a timeout at most, and one that runs out ends the waiting
 * (ReplayState.slot_gave_up); this bounds a catch-up whose waits are each
 * met in time, which could otherwise wait a timeout for every channel.
 * Past it a leg that finds no slot is its local rows, partial -- nothing
 * else depends on the figure. */
#define REPLAY_SLOT_WAIT_TIMEOUTS 2

/* Recover the counterparty DISPLAY nick from the batch's messages.
 * `me` tiebreak uses current nick — display-only (access already
 * authorized), so a mutable nick is acceptable here.  Returns 1+fills
 * buf, else 0. */
/** Copy the nick part of a stored sender mask ("nick!user@host"). */
static void pm_sender_nick(const struct HistoryMessage *m, char *buf, size_t buflen)
{
  const char *bang = strchr(m->sender, '!');
  size_t n = bang ? (size_t)(bang - m->sender) : strlen(m->sender);
  if (n >= buflen) n = buflen - 1;
  memcpy(buf, m->sender, n);
  buf[n] = '\0';
}

/** A per-connection session id: 22 chars of base64 (UUID v7).  The one
 * identity half that is not a name anyone could have typed; an account
 * name, by contrast, is a reasonable label even when nobody is logged
 * into it. */
static int pm_half_is_session_id(const char *s, size_t len)
{
  size_t i;
  if (len != 22)
    return 0;
  for (i = 0; i < len; i++) {
    char c = s[i];
    if (!(isalnum((unsigned char)c) || c == '+' || c == '/' || c == '_' || c == '-'))
      return 0;
  }
  return 1;
}

/** The value of internal tag @a name ("+evilnet.github.io/ssid=") in a
 * row's client_tags, or "" -- server-injected, first occurrence. */
static void pm_tag_value(const char *tags, const char *name, char *buf, size_t buflen)
{
  size_t nlen = strlen(name);
  const char *p = tags;

  buf[0] = '\0';
  while (p && *p) {
    const char *end = strchr(p, ';');
    size_t len = end ? (size_t)(end - p) : strlen(p);
    if (len > nlen && memcmp(p, name, nlen) == 0) {
      size_t vlen = len - nlen;
      if (vlen >= buflen) vlen = buflen - 1;
      memcpy(buf, p + nlen, vlen);
      buf[vlen] = '\0';
      return;
    }
    p = end ? end + 1 : p + len;
  }
}

/** The live client holding @a nick, when it is the party the row named:
 * on @a account when the row has one, else in @a sessid's session. */
static struct Client *pm_nick_held_by(const char *nick, const char *account,
                                      const char *sessid)
{
  struct Client *acptr = (nick && *nick) ? FindUser(nick) : NULL;
  if (!acptr || !cli_user(acptr))
    return NULL;
  if (account && *account)
    return (IsAccount(acptr) && ircd_strcmp(cli_user(acptr)->account, account) == 0)
           ? acptr : NULL;
  return (sessid && *sessid && strcmp(cli_session_id(acptr), sessid) == 0)
         ? acptr : NULL;
}

/** A live client of the SAME session as the row's party: same account
 * (when the row has one) and the same session id.  A bouncer primary
 * and its aliases share the id; a same-account alt on a legacy server,
 * which cannot join the session, does not, and must never be taken for
 * it (user, 2026-09-24: an account's connections are not
 * interchangeable). */
static struct Client *pm_same_session_client(const char *account, const char *sessid)
{
  struct Client *acptr;
  if (!sessid || !*sessid)
    return NULL;
  for (acptr = GlobalClientList; acptr; acptr = cli_next(acptr)) {
    if (!IsUser(acptr) || !cli_user(acptr))
      continue;
    if (strcmp(cli_session_id(acptr), sessid) != 0)
      continue;
    if (account && *account
        && !(IsAccount(acptr) && ircd_strcmp(cli_user(acptr)->account, account) == 0))
      continue;
    return acptr;
  }
  return NULL;
}

/** The connected party whose PM identity is @a half -- a session id: an
 * IsUser client in that session with no account (history_pm_identity_
 * matches; an account would make its identity the account).  An
 * unauthenticated session is one connection (bouncer sessions need an
 * account); more than one candidate is not one party, and gives NULL. */
static struct Client *pm_ring_party(const char *half)
{
  struct Client *found[8], *one = NULL;
  size_t n, i, hlen = strlen(half);

  n = client_find_by_session_id(half, found, sizeof(found) / sizeof(found[0]));
  if (n > sizeof(found) / sizeof(found[0]))
    n = sizeof(found) / sizeof(found[0]);
  for (i = 0; i < n; i++) {
    struct Client *c = found[i];
    if (!c || !IsUser(c) || !cli_user(c) || IsBouncerAlias(c)
        || !history_pm_identity_matches(c, half, hlen))
      continue;
    if (one)
      return NULL;
    one = c;
  }
  return one;
}

/** The half of pair key @a key that is not the caller's identity. */
static void pm_other_half(struct Client *sptr, const char *key, char *buf, size_t buflen)
{
  const char *colon = strchr(key, ':');
  size_t left_len = colon ? (size_t)(colon - key) : strlen(key);
  const char *other = key;
  size_t olen = left_len;

  if (colon && history_pm_identity_matches(sptr, key, left_len)) {
    other = colon + 1;
    olen = strlen(other);
  }
  if (olen >= buflen) olen = buflen - 1;
  memcpy(buf, other, olen);
  buf[olen] = '\0';
}

/** Is @a m a row the replaying client sent?  By sender account when the
 * client is logged in (the client may have changed nick since the row
 * was stored, and an older nick of their own must not read as the
 * other party); by sender nick otherwise. */
int pm_row_is_own(struct Client *sptr, const struct HistoryMessage *m)
{
  char snick[NICKLEN + 1];
  if (IsAccount(sptr) && cli_user(sptr) && cli_user(sptr)->account[0]
      && m->account[0]
      && ircd_strcmp(m->account, cli_user(sptr)->account) == 0)
    return 1;
  pm_sender_nick(m, snick, sizeof(snick));
  return ircd_strcmp(snick, cli_name(sptr)) == 0;
}

/** Derive the other party's nick for a PM page from the rows.  The page
 * can span months of one pair key, so rows carry whatever nicks both
 * sides had at the time: identify the caller's own rows by identity,
 * take the NEWEST row the other party sent (else the nick the caller
 * addressed) and name them, in this order: the SAME SESSION under its
 * current nick (a bouncer session that renamed itself; its aliases share
 * the session id the row carries); else a session on that account still
 * holding the historical nick; else the historical nick as written.
 * Never merely the same account under another nick: an account can be
 * online under several nicks at once, a bouncer session plus an alt on a
 * legacy server that cannot join it, and a conversation is with a nick
 * (user, 2026-09-24). */
static int pm_other_nick_from_messages(struct Client *sptr,
                                       const struct HistoryMessage *msgs,
                                       char *buf, size_t buflen)
{
  const struct HistoryMessage *m;
  const struct HistoryMessage *other = NULL;   /* newest row the other party sent */
  const struct HistoryMessage *own = NULL;     /* newest own row naming its target */

  for (m = msgs; m; m = m->next) {
    if (!pm_row_is_own(sptr, m)) {
      if (!other || strcmp(m->timestamp, other->timestamp) > 0)
        other = m;
    } else if (m->original_target[0]) {
      if (!own || strcmp(m->timestamp, own->timestamp) > 0)
        own = m;
    }
  }

  if (other) {
    char snick[NICKLEN + 1], ssid[S2S_SESSID_BUFSIZE];
    struct Client *same;

    pm_sender_nick(other, snick, sizeof(snick));
    pm_tag_value(other->client_tags, "+evilnet.github.io/ssid=", ssid, sizeof(ssid));
    if ((same = pm_same_session_client(other->account, ssid)))
      ircd_strncpy(buf, cli_name(same), buflen);        /* the same session, under its current nick */
    else if (pm_nick_held_by(snick, other->account, ssid))
      ircd_strncpy(buf, snick, buflen);                 /* a session on that account holding the historical nick */
    else
      ircd_strncpy(buf, snick, buflen);                 /* the historical nick, as written */
    return 1;
  }
  if (own) {
    char half[CHANNELLEN + 1], rsid[S2S_SESSID_BUFSIZE];
    struct Client *same;
    const char *account;

    pm_other_half(sptr, own->target, half, sizeof(half));
    account = pm_half_is_session_id(half, strlen(half)) ? NULL : half;
    pm_tag_value(own->client_tags, "+evilnet.github.io/rsid=", rsid, sizeof(rsid));
    if ((same = pm_same_session_client(account, rsid)))
      ircd_strncpy(buf, cli_name(same), buflen);        /* the same session, under its current nick */
    else if (pm_nick_held_by(own->original_target, account, rsid))
      ircd_strncpy(buf, own->original_target, buflen);  /* a session on that account holding the nick the caller addressed */
    else
      ircd_strncpy(buf, own->original_target, buflen);  /* the historical nick, as written */
    return 1;
  }
  return 0;
}

/** Translate a PM storage-key target ("nick1:nick2") into the wire
 * target (the OTHER party's nick) and stash both in the ReplayState.
 *
 * For channel targets (no ':' present) this is a no-op apart from
 * copying through `rs->target`.  For PMs it sets `rs->is_pm = 1`,
 * `rs->other_nick` = derived other party, `rs->target` =
 * `rs->other_nick`, so BATCH and per-message wire output never carry
 * the literal `nick1:nick2` storage key.
 *
 * Shared between the bouncer auto-replay path (replay_next_pm, and
 * replay_leg_done for a leg that was federated) and the on-demand
 * CHATHISTORY query path (replay_start_batch).
 */
/** @return 1 when the wire target names a person (channel, a nick from
 * the rows, or the live client on the other half's account); 0 when it
 * fell back to the raw other half of the key, which for an account-less
 * party is a session id nobody would recognise.  On-demand queries echo
 * what the client asked for; the bouncer's auto-replay skips such pages. */
static int replay_set_target_from_storage(struct Client *sptr,
                                           struct ReplayState *rs,
                                           const char *storage_target)
{
  const char *colon;
  int named = 0;

  if (!storage_target || !*storage_target) {
    rs->target[0] = '\0';
    rs->other_nick[0] = '\0';
    rs->is_pm = 0;
    return 0;
  }

  colon = strchr(storage_target, ':');
  if (!colon || IsChannelName(storage_target)) {
    /* Channel target — pass through unchanged. */
    ircd_strncpy(rs->target, storage_target, sizeof(rs->target));
    rs->other_nick[0] = '\0';
    rs->is_pm = 0;
    return 1;
  }

  rs->is_pm = 1;
  if (pm_other_nick_from_messages(sptr, rs->messages,
                                  rs->other_nick, sizeof(rs->other_nick))) {
    named = 1;   /* real nick from the stream */
  } else {
    /* No usable row: the other half of the key is an identity, an
     * account or a session id.  An account name is a label a person
     * would recognise; a session id is not, and nobody online is
     * consulted for a nick (a conversation is with a nick, not with
     * whoever holds the account right now). */
    size_t left_len = (size_t)(colon - storage_target);
    const char *other;
    size_t olen;

    if (history_pm_identity_matches(sptr, storage_target, left_len)) {
      other = colon + 1;
      olen = strlen(other);
    } else {
      other = storage_target;
      olen = left_len;
    }
    if (olen >= sizeof(rs->other_nick))
      olen = sizeof(rs->other_nick) - 1;
    memcpy(rs->other_nick, other, olen);
    rs->other_nick[olen] = '\0';

    if (!pm_half_is_session_id(rs->other_nick, strlen(rs->other_nick)))
      named = 1;   /* an account name: a label a person would recognise */
  }
  ircd_strncpy(rs->target, rs->other_nick, sizeof(rs->target));
  return named;
}

int replay_pm_display_nick(struct Client *sptr, const char *pair_key,
                           char *buf, size_t buflen)
{
  const char *colon = pair_key ? strchr(pair_key, ':') : NULL;
  struct Client *live;
  char half[CHANNELLEN + 1];
  int named = 0;
  /* Rows first, then the account-name label.  Nobody online under the
   * account is consulted: a conversation is with a nick, and an
   * account's connections are not interchangeable. */

  if (!colon || !buf || buflen == 0)
    return 0;
  buf[0] = '\0';

  /* The other half of the key: an account, or a session id. */
  {
    size_t left_len = (size_t)(colon - pair_key);
    const char *other;
    size_t olen;

    if (history_pm_identity_matches(sptr, pair_key, left_len)) {
      other = colon + 1;
      olen = strlen(other);
    } else {
      other = pair_key;
      olen = left_len;
    }
    if (olen >= sizeof(half))
      return 0;
    memcpy(half, other, olen);
    half[olen] = '\0';
  }

  /* The newest rows: the nick the other party held this conversation
   * with, as they wrote it, else the nick the caller addressed.  The
   * caller's own sender-only rows of the pair (private messages the other
   * party's SILENCE kept from being delivered; this connection's alone,
   * chathistory_sender_rows) are rows of the conversation as the caller
   * reads it, and name it as its stored rows do: a conversation that
   * holds nothing else is named after the nick the caller wrote to, as it
   * would be had the messages been delivered. */
  {
    struct HistoryMessage *msgs = NULL, *own = NULL, **tail = &msgs;
    int complete;

    if (history_query_latest(pair_key, HISTORY_REF_NONE, NULL, 20, &msgs, NULL) <= 0
        && msgs) {
      history_free_messages(msgs);
      msgs = NULL;
    }
    chathistory_sender_rows(sptr, pair_key, 0, HM_PAGE_LATEST, NULL, NULL, 20,
                            &own, &complete);
    while (*tail)
      tail = &(*tail)->next;
    *tail = own;
    if (msgs) {
      named = pm_other_nick_from_messages(sptr, msgs, buf, buflen);
      history_free_messages(msgs);
    }
  }

  /* No stored row, and the caller's ephemeral ring holds the pair: a
   * conversation between two parties without an account, kept only in
   * the ring of each one's own connection (ircd_relay.c
   * store_private_history), its key two session ids (#215).  It is named
   * after the other half's SAME session under its current nick, while
   * that session is connected and still has no account -- the one name
   * CHATHISTORY reaches the ring by (normalize_pm_target keys the other
   * party by its identity, so a login changes the key and a departed
   * session leaves nobody to hold it).  Whoever took the nick since, or
   * any other connection, is never consulted.  Never the label fallback
   * below: the half is a session id. */
  if (!named && chathistory_ephemeral_has_target(sptr, pair_key)) {
    struct Client *same = pm_ring_party(half);
    if (!same)
      return 0;
    ircd_strncpy(buf, cli_name(same), buflen);
    named = 1;
  }


  /* Else an account name is still a label; a session id is not. */
  if (!named && !pm_half_is_session_id(half, strlen(half))) {
    ircd_strncpy(buf, half, buflen);
    named = 1;
  }
  if (!named)
    return 0;

  /* A service bot is not a correspondent (rows from before service
   * traffic stopped being stored). */
  live = FindUser(buf);
  if (live && IsServiceClient(live))
    return 0;
  return 1;
}

/** Add to @a *list -- the caller's stored PM pairs, newest first -- the
 * conversations @a sptr's connection holds sender-only rows of
 * (chathistory_sender_targets): each at the later of its two stamps, in
 * its place by that stamp.  A conversation that holds nothing else is in
 * no index, and the name TARGETS lists it under must still find it. */
static void pm_pairs_add_own(struct Client *sptr, struct HistoryTarget **list)
{
  struct HistoryTarget *own = NULL, *o, *next, **pp;

  if (chathistory_sender_targets(sptr, 0, &own) <= 0)
    return;
  for (o = own; o; o = next) {
    uint64_t ms = history_parse_ms(o->last_timestamp);
    int older = 0;

    next = o->next;
    for (pp = list; *pp; pp = &(*pp)->next)
      if (ircd_strcmp((*pp)->target, o->target) == 0) {
        if (history_parse_ms((*pp)->last_timestamp) >= ms)
          older = 1;   /* the stored pair is the newer: it stays as it is */
        else {
          struct HistoryTarget *stored = *pp;
          *pp = stored->next;
          MyFree(stored);
        }
        break;
      }
    if (older) {
      MyFree(o);
      continue;
    }
    for (pp = list; *pp && history_parse_ms((*pp)->last_timestamp) >= ms;
         pp = &(*pp)->next)
      ;
    o->next = *pp;
    *pp = o;
  }
}

int replay_pm_pair_for_nick(struct Client *sptr, const char *nick,
                            char *out, size_t outsz)
{
  struct HistoryTarget *list = NULL, *t;
  char identity[S2S_SESSID_BUFSIZE];
  int found = 0;

  if (!nick || !*nick || !out || outsz == 0)
    return 0;
  out[0] = '\0';

  /* The caller's own PM pairs (the pair index, W5 Task 11), newest first.
   * Of those whose other party the TARGETS derivation names @a nick, the
   * most recently active wins: a guest nick is reused by different people
   * over time.  Only the newest REPLAY_PM_TARGETS_MAX are looked at: each
   * costs a page read (replay_pm_display_nick) on the main loop, and a
   * CHATHISTORY for a nick nobody holds reaches here; a conversation older
   * than that many others is "not found", as on a nick with no rows.
   * (This used to walk every target on the server in key order, keeping
   * the first 200 of the caller's: on a busy server the newest could lie
   * past them.  No index names a pair by the nick its rows carry, so there
   * is no direct lookup; the walk itself is one point read per pair.) */
  history_pm_identity(sptr, identity, sizeof(identity));
  if (history_identity_pm_targets(identity, 0, UINT64_MAX, /*include_newer=*/1,
                                  REPLAY_PM_TARGETS_MAX, &list, NULL, NULL) <= 0)
    list = NULL;
  pm_pairs_add_own(sptr, &list);
  if (!list)
    return 0;
  for (t = list; t; t = t->next) {
    char name[NICKLEN + 1];
    if (!is_pm_target_for_client(t->target, sptr))
      continue;
    if (replay_pm_display_nick(sptr, t->target, name, sizeof(name))
        && ircd_strcmp(name, nick) == 0) {
      ircd_strncpy(out, t->target, outsz);
      found = 1;
      break;   /* newest first: the first match is the most recent */
    }
  }
  history_free_targets(list);
  return found;
}

struct PmNickEntry {
  char name[NICKLEN + 1];
  char pair[CHANNELLEN + 1];
};

struct PmNickMap {
  int n;
  struct PmNickEntry *e;
};

struct PmNickMap *replay_pm_nick_map(struct Client *sptr)
{
  struct PmNickMap *map = (struct PmNickMap *)MyCalloc(1, sizeof(*map));
  struct HistoryTarget *list = NULL, *t;
  char identity[S2S_SESSID_BUFSIZE];
  int max = 0, i;

  /* replay_pm_pair_for_nick's walk, every name kept: the newest pair per
   * name (ircd_strcmp), so a find answers what that function would. */
  history_pm_identity(sptr, identity, sizeof(identity));
  if (history_identity_pm_targets(identity, 0, UINT64_MAX, /*include_newer=*/1,
                                  REPLAY_PM_TARGETS_MAX, &list, NULL, NULL) <= 0)
    list = NULL;
  pm_pairs_add_own(sptr, &list);
  if (!list)
    return map;
  for (t = list; t; t = t->next)
    max++;
  map->e = (struct PmNickEntry *)MyCalloc((size_t)max, sizeof(*map->e));
  for (t = list; t; t = t->next) {
    char name[NICKLEN + 1];
    if (!is_pm_target_for_client(t->target, sptr))
      continue;
    if (!replay_pm_display_nick(sptr, t->target, name, sizeof(name)))
      continue;
    for (i = 0; i < map->n; i++)
      if (ircd_strcmp(map->e[i].name, name) == 0)
        break;
    if (i < map->n)
      continue;   /* an older pair with a name already taken */
    ircd_strncpy(map->e[map->n].name, name, sizeof(map->e[0].name));
    ircd_strncpy(map->e[map->n].pair, t->target, sizeof(map->e[0].pair));
    map->n++;
  }
  history_free_targets(list);
  return map;
}

int replay_pm_nick_map_find(const struct PmNickMap *map, const char *nick,
                            char *out, size_t outsz)
{
  int i;

  if (!map || !nick || !*nick || !out || outsz == 0)
    return 0;
  for (i = 0; i < map->n; i++)
    if (ircd_strcmp(map->e[i].name, nick) == 0) {
      ircd_strncpy(out, map->e[i].pair, outsz);
      return 1;
    }
  return 0;
}

void replay_pm_nick_map_free(struct PmNickMap *map)
{
  if (!map)
    return;
  if (map->e)
    MyFree(map->e);
  MyFree(map);
}

/** Lazily emit the outer evilnet.github.io/bouncer-replay batch on first
 * inner-batch open.  Only relevant when wants_outer_batch is set.
 * Suppressed for empty replays because no inner batch ever opens.
 * The rule wants_outer_batch was set by is checked again here: a
 * federated first page can arrive after the client dropped the vendor
 * cap.  A replay whose first inner batch goes out unwrapped stays
 * unwrapped, so no wrapper ever holds only its tail.
 */
static void replay_emit_outer_batch_if_needed(struct Client *sptr,
                                               struct ReplayState *rs)
{
  if (!rs->wants_outer_batch || rs->outer_batch_open)
    return;
  if (!rs->framed)
    return;
  if (!CapRecipientHas(sptr, CAP_EVILNET_PERSISTENCE)
      && !feature_bool(FEAT_PERSISTENCE_DRAFT_EXTRAS)) {
    rs->wants_outer_batch = 0;
    return;
  }
  generate_batch_id(rs->outer_batch_id, sizeof(rs->outer_batch_id), sptr);
  sendcmdto_one(&me, CMD_BATCH_CMD, sptr, "+%s evilnet.github.io/bouncer-replay",
                rs->outer_batch_id);
  rs->outer_batch_open = 1;
}

/** Open a chathistory batch for the current target.
 * Handles labeled-response on the first batch if applicable.
 * If is_last_page is set, includes @draft/chathistory-end tag
 * on the BATCH start line to signal no more pages available.
 * When wants_outer_batch is set, also emits the outer
 * `evilnet.github.io/bouncer-replay` batch lazily on the first inner
 * open and tags subsequent inner BATCH starts with @batch=<outer>.
 */
static void replay_open_batch(struct Client *sptr, struct ReplayState *rs)
{
  const char *outer_tag = "";
  char outer_buf[64];

  generate_batch_id(rs->batch_id, sizeof(rs->batch_id), sptr);

  replay_emit_outer_batch_if_needed(sptr, rs);

  if (rs->outer_batch_open) {
    ircd_snprintf(0, outer_buf, sizeof(outer_buf), "batch=%s", rs->outer_batch_id);
    outer_tag = outer_buf;
  }

  rs->batch_framed = rs->framed;   /* the replay's decision, made at its start */
  if (rs->batch_framed) {
    /* Assemble the tag list so it never ends in ';' -- a truncated inner
     * page used to open as "@batch=<outer>; :srv BATCH ..." (an empty
     * trailing tag, illegal per message-tags; audit 2026-09-06 #13). */
    char tagbuf[256];
    int tl = 0;
    int want_label = !rs->label_used && rs->label[0] &&
        feature_bool(FEAT_CAP_labeled_response) &&
        LabeledResponseInUse(sptr);
    tagbuf[0] = '\0';
    if (outer_tag[0])
      tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl, "%s%s", tl ? ";" : "", outer_tag);
    if (rs->is_last_page && !rs->is_partial)
      tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl, "%sdraft/chathistory-end", tl ? ";" : "");
    if (rs->is_partial)
      tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl,
                          "%sevilnet.github.io/chathistory-partial", tl ? ";" : "");
    if (want_label)
      tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl, "%slabel=%s", tl ? ";" : "", rs->label);

    if (want_label) {
      sendrawto_one(sptr, "@%s :%s " MSG_BATCH_CMD " +%s chathistory %s",
                    tagbuf, cli_name(&me), rs->batch_id, rs->target);
      cli_label_responded(sptr) = 1;
      rs->label_used = 1;
    } else if (tagbuf[0]) {
      sendrawto_one(sptr, "@%s :%s " MSG_BATCH_CMD " +%s chathistory %s",
                    tagbuf, cli_name(&me), rs->batch_id, rs->target);
    } else {
      sendcmdto_one(&me, CMD_BATCH_CMD, sptr, "+%s chathistory %s",
                    rs->batch_id, rs->target);
    }
  }
  rs->batch_open = 1;
}

/** Close the current chathistory batch. */
static void replay_close_batch(struct Client *sptr, struct ReplayState *rs)
{
  if (rs->batch_open && rs->batch_framed) {
    if (rs->outer_batch_open)
      sendrawto_one(sptr, "@batch=%s :%s " MSG_BATCH_CMD " -%s",
                    rs->outer_batch_id, cli_name(&me), rs->batch_id);
    else
      sendcmdto_one(&me, CMD_BATCH_CMD, sptr, "-%s", rs->batch_id);
  }
  rs->batch_open = 0;
}

/** Close the outer bouncer-replay batch if it was opened. */
static void replay_close_outer_batch(struct Client *sptr, struct ReplayState *rs)
{
  if (!rs->outer_batch_open)
    return;
  /* Opened, so closed -- whatever the client's batch is now. */
  sendcmdto_one(&me, CMD_BATCH_CMD, sptr, "-%s", rs->outer_batch_id);
  rs->outer_batch_open = 0;
}

/** Send messages from the current batch until sendQ threshold is hit.
 * @return 1 if batch completed, 0 if paused for sendQ.
 */
static int replay_send_messages(struct Client *sptr, struct ReplayState *rs)
{
  char iso_time[32];
  const char *time_str;
  const char *cmd;
  const char *batchid;

  /* The page's own decisions (replay_open_batch, the page's reader), not
   * the client's capabilities now: a page is sent as it was opened. */
  batchid = rs->batch_framed ? rs->batch_id : NULL;

  while (rs->current) {
    struct HistoryMessage *msg = rs->current;

    /* Only the row types the page was read with (event-playback and the
     * other per-type capabilities, as they were then). */
    if (!history_type_wanted(rs->type_mask, msg->type)) {
      rs->current = msg->next;
      continue;
    }

    /* Skip typing-only TAGMSGs (legacy data stored before typing filter) */
    if (msg->type == HISTORY_TAGMSG) {
      const char *tags = msg->client_tags[0] ? msg->client_tags
                       : (msg->dyn_content ? msg->dyn_content : msg->content);
      int dominated = 1;
      const char *tp = tags;
      if (!tags[0]) { dominated = 1; }
      else while (tp && *tp) {
        const char *sep = strchr(tp, ';');
        size_t tlen = sep ? (size_t)(sep - tp) : strlen(tp);
        if (tlen < 7 || strncmp(tp, "+typing", 7) != 0 ||
            (tlen > 7 && tp[7] != '=')) {
          dominated = 0;
          break;
        }
        tp = sep ? sep + 1 : NULL;
      }
      if (dominated) {
        rs->current = msg->next;
        continue;
      }
    }

    /* Convert Unix timestamp to ISO 8601 for @time= tag */
    if (history_unix_to_iso(msg->timestamp, iso_time, sizeof(iso_time)) == 0)
      time_str = iso_time;
    else
      time_str = msg->timestamp;

    /* Handle gap markers: collapse consecutive gaps from the same sender */
    if (msg->type == HISTORY_GAP) {
      int gap_count = 1;
      struct HistoryMessage *gap_start = msg;

      while (msg->next && msg->next->type == HISTORY_GAP &&
             ircd_strcmp(msg->sender, msg->next->sender) == 0) {
        msg = msg->next;
        gap_count++;
      }

      send_gap_marker(sptr,
                      rs->is_pm ? (pm_row_is_own(sptr, gap_start) ? rs->other_nick
                                                                   : cli_name(sptr))
                                : rs->target,
                      batchid, time_str,
                      gap_start->msgid, gap_start->sender, gap_count);
      rs->current = msg->next;
      rs->total_replayed += gap_count;
    } else {
      const char *per_msg_target = rs->target;

      cmd = history_type_valid(msg->type) ? msg_type_cmd[msg->type] : "PRIVMSG";

      /* For PM batches the wire target follows the row's DIRECTION, in
       * today's nicks: the replaying client's own rows go to the other
       * party's current nick (rs->other_nick), incoming rows to the
       * client's own current nick.  The stored original_target is the
       * nick typed when the row was written; replaying it would scatter
       * a conversation that spans nick changes across several buffers
       * (the storage-key leak this path was fixed for, in another
       * guise). */
      if (rs->is_pm)
        per_msg_target = pm_row_is_own(sptr, msg) ? rs->other_nick
                                                  : cli_name(sptr);

      send_history_message(sptr, msg, per_msg_target, batchid, time_str, cmd);
      rs->current = msg->next;
      if (!msg->is_context)
        rs->total_replayed++;
    }

    /* Check sendQ threshold after each message */
    if (rs->current && !sendq_replay_ok(sptr))
      return 0;  /* Paused — will resume from ET_WRITE */
  }

  return 1;  /* Batch completed */
}

/** The number of the next federated catch-up leg (W5 Push F, I-2): never
 * reused, so a leg that comes back after its catch-up was cancelled, or a
 * new one started, finds nobody waiting for it. */
static unsigned long replay_leg_counter;

/* ---- catch-up legs waiting for a request slot (REPLAY_LEG_DEFERRED) ---- */
/* A leg the reserve held out (chathistory_replay_leg) waits.  Its client  */
/* is queued here by numeric and by the number of the wait (leg_seq, never */
/* reused), and one timer looks at the queue: at once when a slot frees,   */
/* else at the soonest deadline.  An entry whose client is gone, or whose  */
/* catch-up no longer waits under that number (cancelled, replaced, a      */
/* revived device on the same numeric), is stale: it is dropped when the   */
/* timer's pass reaches it, and is nobody until then.                      */
/* First come, first served: the pass serves the head of the queue, and a  */
/* leg that is not in the queue takes no slot while a live entry is        */
/* (slot_queued_ahead).  A slot is never open with a live entry queued and */
/* no pass due: a freed slot arms the pass at once                         */
/* (replay_fed_slot_freed), and so does a pass that leaves both.           */
/* The pass runs no catch-up.  It tries the waiting leg of a head that has */
/* a slot open -- the slot must be that leg's before another can ask --    */
/* and nothing after it (slot_pass_yields).  Every catch-up it lets go     */
/* goes on from its client's own writable event, as one that a full sendQ  */
/* paused does: N waits ending in one second are then N events between     */
/* the loop's other work, not N catch-ups run to their end in one timer    */
/* callback.                                                               */

struct SlotWaiter {
  struct SlotWaiter *next;
  char yxx[NUMNICKLEN + 1];   /**< the client's numeric */
  unsigned long seq;      /**< the wait's number (ReplayState.leg_seq) */
  time_t deadline;        /**< its wait runs out (ReplayState.slot_deadline) */
};
static struct SlotWaiter *slot_waiters;
static struct SlotWaiter **slot_waiters_tail = &slot_waiters;
static struct Timer slot_timer;
/** The catch-up whose waiting leg the pass is trying at the head of the
 * queue, for the length of that call only: nobody waits ahead of that
 * leg, and the call ends with it. */
static const struct ReplayState *slot_serving;

static void slot_timer_cb(struct Event *ev);

/** Look at the queue at @a when, or sooner if the timer is set sooner.
 * Inside its own expiry nothing is done here: the expiry re-arms last. */
static void slot_timer_at(time_t when)
{
  if (!t_active(&slot_timer))
    timer_add(timer_init(&slot_timer), slot_timer_cb, NULL, TT_ABSOLUTE, when);
  else if (t_onqueue(&slot_timer) && when < t_value(&slot_timer))
    timer_chg(&slot_timer, TT_ABSOLUTE, when);
}

/** The catch-up state of @a sptr whose leg @a seq is pending (federated,
 * or waiting for a slot): the active one, or one suspended behind an
 * on-demand page (replay_start_batch keeps it in ->resume); NULL for
 * none. */
static struct ReplayState *leg_waiting_state(struct Client *sptr, unsigned long seq)
{
  struct ReplayState *rs;

  if (!sptr || !MyConnect(sptr) || IsDead(sptr))
    return NULL;
  for (rs = cli_replay(sptr); rs; rs = rs->resume)
    if (rs->leg_pending && rs->leg_seq == seq)
      return rs;
  return NULL;
}

/** The catch-up state whose wait the queue entry @a w stands for, its
 * client in @a sptr_out; NULL for a stale entry. */
static struct ReplayState *slot_waiter_state(const struct SlotWaiter *w,
                                             struct Client **sptr_out)
{
  struct Client *sptr = findNUser(w->yxx);
  struct ReplayState *rs = leg_waiting_state(sptr, w->seq);

  if (rs && rs->slot_deadline <= 0)
    rs = NULL;   /* that number is a federated leg's: not a wait */
  if (sptr_out)
    *sptr_out = sptr;
  return rs;
}

/** Does a leg wait for a slot ahead of @a rs's next one?  Every live entry
 * in the queue is ahead of a leg that is not in it: a first try, or one
 * let go while its catch-up was kept behind the user's own page.  Nobody
 * is ahead of the waiting leg the pass is letting go at the head.  Stale
 * entries are passed over, so one never holds a leg back; the walk ends at
 * the first live entry. */
static int slot_queued_ahead(const struct ReplayState *rs)
{
  const struct SlotWaiter *w;

  if (rs == slot_serving && rs->slot_deadline > 0)
    return 0;
  for (w = slot_waiters; w; w = w->next)
    if (slot_waiter_state(w, NULL))
      return 1;
  return 0;
}

/** Is @a rs being continued from inside the queue's pass with its waiting
 * leg dealt with (asked, local or skipped)?  Then the call ends here: the
 * rest of the catch-up -- its other channels, its PM list and pairs -- is
 * not the pass's to run, however that leg came out.  The pass has asked
 * for the client's writable event, which goes on from where this stops. */
static int slot_pass_yields(const struct ReplayState *rs)
{
  return rs == slot_serving && rs->slot_deadline <= 0;
}

/** The current leg of @a rs waits for a slot: hold the catch-up and queue
 * the client.  Its deadline is set once, at its first wait: a timeout
 * from now, or what the catch-up has left to wait when that is less.  What
 * the catch-up may wait in all is set once too, at its first wait. */
static void slot_wait(struct Client *sptr, struct ReplayState *rs)
{
  struct SlotWaiter *w = (struct SlotWaiter *)MyCalloc(1, sizeof(*w));

  if (!rs->slot_deadline) {
    time_t len = feature_int(FEAT_CHATHISTORY_TIMEOUT);

    if (!rs->slot_budget_set) {
      rs->slot_budget_left = REPLAY_SLOT_WAIT_TIMEOUTS * len;
      rs->slot_budget_set = 1;
    }
    if (len > rs->slot_budget_left)
      len = rs->slot_budget_left;
    rs->slot_wait_began = CurrentTime;
    rs->slot_deadline = CurrentTime + len;
  }
  rs->leg_pending = 1;
  rs->leg_seq = ++replay_leg_counter;
  ircd_snprintf(0, w->yxx, sizeof(w->yxx), "%s%s", NumNick(sptr));
  w->seq = rs->leg_seq;
  w->deadline = rs->slot_deadline;
  *slot_waiters_tail = w;
  slot_waiters_tail = &w->next;
  slot_timer_at(w->deadline);
}

/** The deadline @a rs's next leg passes to chathistory_replay_leg: the
 * one it has when it waits already, reached or not (a timeout changed
 * meanwhile moves nothing, as for a federated leg), else -1 when it may
 * not wait (an earlier wait of this catch-up ran out, its waits together
 * have lasted all they may, or there is no timeout), else 0 (it has not
 * waited). */
static time_t slot_deadline_for(const struct ReplayState *rs)
{
  if (rs->slot_deadline > 0)
    return rs->slot_deadline;
  if (rs->slot_gave_up || feature_int(FEAT_CHATHISTORY_TIMEOUT) <= 0
      || (rs->slot_budget_set && rs->slot_budget_left <= 0))
    return -1;
  return 0;
}

/** Is a slot open for @a rs's next leg now: one free past the reserve, and
 * no leg waiting ahead of it? */
static int slot_open_for(const struct ReplayState *rs)
{
  return chathistory_catchup_slot_open() && !slot_queued_ahead(rs);
}

/** The leg of @a rs is done waiting (asked, local, or skipped).  @a unasked:
 * it was still held out, by the reserve or by the queue (REPLAY_UNASKED;
 * for a skipped target, no slot is open for it now).  Such a wait stops
 * every later leg of this catch-up from waiting; one met at its deadline,
 * by a slot the timeout that ended it freed, does not. */
static void slot_wait_done(struct ReplayState *rs, int unasked)
{
  if (rs->slot_deadline > 0) {
    /* What the wait lasted comes off what the catch-up may still wait: to
     * its deadline at most, however long after it the leg was tried (a
     * catch-up kept behind the user's own page). */
    time_t end = CurrentTime < rs->slot_deadline ? CurrentTime : rs->slot_deadline;

    if (end > rs->slot_wait_began)
      rs->slot_budget_left -= end - rs->slot_wait_began;
    if (unasked && CurrentTime >= rs->slot_deadline)
      rs->slot_gave_up = 1;
  }
  rs->slot_deadline = 0;
}

void replay_fed_slot_freed(void)
{
  if (slot_waiters)
    slot_timer_at(CurrentTime);
}

static void slot_timer_cb(struct Event *ev)
{
  struct SlotWaiter *w, **pp = &slot_waiters;
  time_t next = 0;
  int n = 0;

  if (ev_type(ev) != ET_EXPIRE)
    return;

  /* The entries queued now, in order, each once.  The queue is walked in
   * place, so a leg tried meanwhile sees who still waits ahead of it; one
   * that waits (again) during the pass is queued behind them all and
   * looked at on the next pass.  Only this pass takes entries off the
   * queue, so the place it holds (the queue's head, or an entry it kept)
   * stays good across the calls below. */
  for (w = slot_waiters; w; w = w->next)
    n++;
  while (n-- > 0 && (w = *pp)) {
    struct Client *sptr;
    struct ReplayState *rs = slot_waiter_state(w, &sptr);
    int head = pp == &slot_waiters;   /* no live entry ahead still waits */

    /* A slot is the head's alone; the others keep their place until it is
     * theirs or their wait is over. */
    if (rs && CurrentTime < rs->slot_deadline
        && !(head && chathistory_catchup_slot_open())) {
      pp = &w->next;
      continue;
    }
    *pp = w->next;
    if (!w->next)
      slot_waiters_tail = pp;
    MyFree(w);
    if (rs) {
      /* Asked again when it goes on: the leg is read anew. */
      rs->leg_pending = 0;
      rs->leg_seq = 0;
      if (rs == cli_replay(sptr)) {
        /* It goes on from its own writable event (one kept behind the
         * user's own page: when the page is done)... */
        update_write(sptr);
        /* ...but for the head with a slot open, whose waiting leg is
         * tried here and now, and that leg alone.  One let go because its
         * wait is over with no slot for it is tried from its event as any
         * leg outside the queue: still held then, it goes local and its
         * catch-up runs on there, not in this callback. */
        if (head && chathistory_catchup_slot_open()) {
          slot_serving = rs;
          replay_continue(sptr);
          slot_serving = NULL;
        }
      }
    }
  }
  /* The one re-arm: at once when a slot is free for an entry still
   * queued (the next pass takes the head off: no spin), else at the
   * soonest deadline (always after now: a waiter at or past its deadline
   * was let go above, and a new one's is ahead). */
  for (w = slot_waiters; w; w = w->next)
    if (!next || w->deadline < next)
      next = w->deadline;
  if (next)
    timer_chg(&slot_timer, TT_ABSOLUTE,
              chathistory_catchup_slot_open() ? CurrentTime : next);
}

/** A leg went unasked for want of a request slot and has no row here.
 * The client is told with an empty batch for @a name tagged partial, as an
 * on-demand page with no rows is (replay_start_batch): sent nothing, it
 * would take a target this server received nothing of for one with nothing
 * missed.  A client without batch gets no line (replay_open_batch); the
 * summary tells it.  @a is_pm: @a name is a PM pair's other party. */
static void replay_open_unasked_batch(struct Client *sptr, struct ReplayState *rs,
                                      const char *name, int is_pm)
{
  rs->messages = NULL;
  rs->current = NULL;
  rs->type_mask = chathistory_type_mask(sptr);
  ircd_strncpy(rs->target, name, sizeof(rs->target));
  if (is_pm)
    ircd_strncpy(rs->other_nick, name, sizeof(rs->other_nick));
  else
    rs->other_nick[0] = '\0';
  rs->is_pm = is_pm;
  rs->is_partial = 1;
  rs->is_last_page = 0;
  replay_open_batch(sptr, rs);
}

/** Advance to the next channel in a bouncer replay.
 * Queries history for each channel, skipping channels with no missed messages.
 * @return 1 if a new batch was started (an empty one for a leg that went
 * unasked with no rows), 0 if channels exhausted, -1 when a channel's leg
 * was federated (rs->leg_pending; replay_leg_done resumes), waits for a
 * slot, or is the next one after the leg the queue's pass tried
 * (slot_pass_yields; the client's writable event resumes).
 */
static int replay_next_channel(struct Client *sptr, struct ReplayState *rs)
{
  while (rs->chan_index < rs->num_channels) {
    const char *channame = rs->chan_names[rs->chan_index];
    const char *chan_since = rs->since_timestamp;
    struct HistoryMessage *messages = NULL;
    struct Channel *chptr;
    int count;

    if (slot_pass_yields(rs))
      return -1;
    rs->chan_index++;

    /* Verify channel still exists and user is still a member */
    chptr = FindChannel(channame);
    if (!chptr || !find_member_link(chptr, sptr)) {
      /* a wait for it ends with it */
      slot_wait_done(rs, !slot_open_for(rs));
      continue;
    }

    /* NOTE: replay used to fast-forward past the account's READ MARKER
     * here ("don't re-send what was read").  Markers are account-global
     * and every device advances them, so a phone reattaching after a
     * day of desktop use replayed NOTHING for the whole day -- "history
     * skipped all day long activity" (Rubin, 2026-08-30).  Read-on-one-
     * device is not delivered-to-another: markers are unread-pointer
     * UX, not delivery accounting.  Replay everything since the
     * cursor/detach point; msgid-deduping clients drop true dupes. */

    /* Query one past the limit: an over-limit result means this leg is
     * TRUNCATED at the server cap.  A complete leg carries the
     * @draft/chathistory-end tag on its batch opener ("no more
     * pages"); a truncated leg withholds it so the client knows to
     * backfill via CHATHISTORY (#104 note; spec: Auto-replay
     * completeness).  The list is chronological (oldest first) of the
     * LATEST results, so the overflow extra is the head -- drop it to
     * keep exactly the limit-sized set the old query returned. */
    /* The on-demand page builder: presence hook + type mask + typing
     * veto inside the walk, context attached, redacted originals
     * dropped.  A bare walk here replayed redacted content and let a
     * JOIN/PART run empty the page (audit 2026-09-06, wave 1). */
    /* A store's leg is checked against its receive windows and the
     * storage peers' absences as an on-demand LATEST page is (W5 Push F,
     * I-2): a channel this server had no member in while the session was
     * away, so was routed none of its traffic, is federated -- the leg
     * waits for its page (replay_leg_done), and the next channel waits
     * behind it, so the order and batching stay as they were.  A leg that
     * cannot be federated while a peer may hold the rest is partial: no
     * draft/chathistory-end. */
    {
      int flags = 0;
      unsigned long seq = ++replay_leg_counter;

      count = chathistory_replay_leg(sptr, channame, rs->replay_limit,
                                     chan_since, rs->since_msgid, seq, 1,
                                     slot_deadline_for(rs), slot_queued_ahead(rs),
                                     &messages, &flags);
      if (count == REPLAY_LEG_DEFERRED) {
        rs->chan_index--;   /* this channel again, when a slot frees */
        slot_wait(sptr, rs);
        return -1;
      }
      slot_wait_done(rs, (flags & REPLAY_UNASKED) != 0);
      if (count == REPLAY_LEG_PENDING) {
        rs->leg_pending = 1;
        rs->leg_seq = seq;
        return -1;
      }
      if (flags & REPLAY_UNASKED)
        rs->legs_unasked++;
      if (count <= 0 || !messages) {
        if (!(flags & REPLAY_UNASKED))
          continue;
        replay_open_unasked_batch(sptr, rs, channame, 0);
        return 1;
      }
      rs->is_partial = (flags & REPLAY_PARTIAL) != 0;
      rs->is_last_page = (flags & REPLAY_COMPLETE) && !rs->is_partial;
    }

    /* Set up new batch, with the type mask the leg was just read with */
    rs->messages = messages;
    rs->current = messages;
    rs->type_mask = chathistory_type_mask(sptr);
    ircd_strncpy(rs->target, channame, sizeof(rs->target));
    rs->other_nick[0] = '\0';
    rs->is_pm = 0;
    rs->chan_count++;

    replay_open_batch(sptr, rs);
    return 1;
  }

  return 0;  /* No more channels */
}

/** Advance to the next PM target in a bouncer replay.
 * @return 1 if a new batch was started (an empty one for a leg that went
 * unasked with no rows), 0 if PMs exhausted, -1 when the pair's leg was
 * federated (rs->leg_pending; replay_leg_done resumes), waits for a slot,
 * or is the next one after the leg the queue's pass tried
 * (slot_pass_yields; the client's writable event resumes).
 */
static int replay_next_pm(struct Client *sptr, struct ReplayState *rs)
{
  while (rs->pm_cursor) {
    struct HistoryTarget *tgt = rs->pm_cursor;
    struct HistoryMessage *messages = NULL;
    int count;

    if (slot_pass_yields(rs))
      return -1;
    rs->pm_cursor = tgt->next;

    /* Check if this PM target involves us */
    if (!strchr(tgt->target, ':') || !is_pm_target_for_client(tgt->target, sptr)) {
      /* a wait for it ends with it */
      slot_wait_done(rs, !slot_open_for(rs));
      continue;
    }

    /* The channel legs' builder: a short page asks the eligible stores
     * (within REPLAY_PM_FED_LEGS_MAX) and comes back through
     * replay_leg_done.  Complete => the opener carries
     * @draft/chathistory-end, else the tag is withheld. */
    {
      int flags = 0;
      unsigned long seq = ++replay_leg_counter;

      count = chathistory_replay_leg(sptr, tgt->target, rs->replay_limit,
                                     rs->since_timestamp, rs->since_msgid, seq,
                                     rcv_pm_leg_may_federate(rs->pm_fed_legs,
                                                             REPLAY_PM_FED_LEGS_MAX,
                                                             rs->pm_fed_timed_out),
                                     slot_deadline_for(rs), slot_queued_ahead(rs),
                                     &messages, &flags);
      if (count == REPLAY_LEG_DEFERRED) {
        rs->pm_cursor = tgt;   /* this pair again, when a slot frees */
        slot_wait(sptr, rs);
        return -1;
      }
      slot_wait_done(rs, (flags & REPLAY_UNASKED) != 0);
      if (count == REPLAY_LEG_PENDING) {
        rs->leg_pending = 1;
        rs->leg_seq = seq;
        rs->pm_fed_legs++;
        return -1;
      }
      if (flags & REPLAY_UNASKED)
        rs->legs_unasked++;
      if (count <= 0 || !messages) {
        char name[NICKLEN + 1];

        /* No row of the page names the other party: the pair is named as
         * TARGETS names it (its newest stored rows), and gets no batch
         * when nobody can be named. */
        if (!(flags & REPLAY_UNASKED)
            || !replay_pm_display_nick(sptr, tgt->target, name, sizeof(name)))
          continue;
        replay_open_unasked_batch(sptr, rs, name, 1);
        return 1;
      }
      rs->is_partial = (flags & REPLAY_PARTIAL) != 0;
      rs->is_last_page = (flags & REPLAY_COMPLETE) && !rs->is_partial;
    }

    /* Set up new batch.  Storage key is "lowerNick:higherNick" — the
     * wire target must be the OTHER party's nick.  Shared helper with
     * replay_start_batch ensures both auto-replay and on-demand
     * CHATHISTORY queries use the same translation.  rs->messages must
     * be populated BEFORE this call — replay_set_target_from_storage
     * derives the display nick from the message stream. */
    rs->messages = messages;
    rs->type_mask = chathistory_type_mask(sptr);   /* read just now */
    rs->current = messages;
    if (!replay_set_target_from_storage(sptr, rs, tgt->target)) {
      /* Nobody to name the page after (the other half is a session id
       * with no usable row): an auto-replay must not open a
       * conversation on it. */
      history_free_messages(messages);
      rs->messages = NULL;
      rs->current = NULL;
      continue;
    }

    rs->pm_count++;

    replay_open_batch(sptr, rs);
    return 1;
  }

  return 0;  /* No more PMs */
}

/** Send the bouncer replay summary notice. */
static void replay_send_summary(struct Client *sptr, struct ReplayState *rs)
{
  if (rs->total_replayed > 0) {
    if (rs->pm_count > 0 && rs->chan_count > 0) {
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :Session resumed. Replayed %d message(s) from %d channel(s) and %d PM(s).",
                    sptr, rs->total_replayed, rs->chan_count, rs->pm_count);
    } else if (rs->pm_count > 0) {
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :Session resumed. Replayed %d message(s) from %d PM(s).",
                    sptr, rs->total_replayed, rs->pm_count);
    } else {
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :Session resumed. Replayed %d message(s) from %d channel(s).",
                    sptr, rs->total_replayed, rs->chan_count);
    }
  } else {
    struct Membership *member;
    int total_chans = 0;

    for (member = cli_user(sptr)->channel; member; member = member->next_channel)
      total_chans++;
    if (total_chans > 0 && rs->legs_unasked > 0) {
      /* Never "No missed messages": for those legs nobody was asked. */
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :Session resumed. You are in %d channel(s). Nothing to "
                    "replay from this server; the other servers could not be "
                    "asked about %d conversation(s).",
                    sptr, total_chans, rs->legs_unasked);
    } else if (total_chans > 0) {
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :Session resumed. You are in %d channel(s). No missed messages.",
                    sptr, total_chans);
    }
  }

  /* Diagnostic: why did the previous connection end?  Holds destroy
   * the QUIT/notice trail, so this is the user's only view of it. */
  {
    const char *why = bounce_last_hold_reason(sptr);
    if (why)
      sendcmdto_one(&me, CMD_NOTICE, sptr,
                    "%C :Previous disconnect: %s", sptr, why);
  }
}

/*
 * Public API
 */

/** Check if sendQ has room for more replay messages.
 * Uses FEAT_REPLAY_SENDQ_THRESHOLD (default 50% of limit).
 */
int sendq_replay_ok(struct Client *sptr)
{
  unsigned int threshold, current, limit;

  if (!MyConnect(sptr) || IsDead(sptr))
    return 0;

  threshold = feature_int(FEAT_REPLAY_SENDQ_THRESHOLD);
  if (threshold == 0)
    return 1;  /* protection disabled */

  current = MsgQLength(&(cli_sendQ(sptr)));
  limit = get_sendq(sptr);
  return (current <= (limit * threshold / 100));
}

/** Continue sending messages from an in-progress replay.
 * Called from ET_WRITE handler and from replay_start_* functions.
 * Like list_next_channels() for LIST.
 */
int replay_wants_write(struct Client *cptr)
{
  struct ReplayState *rs = cli_replay(cptr);

  return rs && !rs->leg_pending;
}

void replay_continue(struct Client *sptr)
{
  struct ReplayState *rs = cli_replay(sptr);

  if (!rs)
    return;

  /* Dead client — abort */
  if (IsDead(sptr)) {
    replay_cancel(sptr);
    return;
  }

  /* A federated leg is out, a channel's or a PM pair's (W5 Push F, I-2):
   * replay_leg_done resumes. */
  if (rs->leg_pending)
    return;

  /* If we have messages queued, keep sending.  A page resumed after a
   * suspension has rows but its batch was closed: reopen it. */
  if (rs->current) {
    if (!rs->batch_open)
      replay_open_batch(sptr, rs);
    if (!replay_send_messages(sptr, rs))
      return;  /* Paused for sendQ */

    /* Batch completed — close it */
    replay_close_batch(sptr, rs);

    /* Free the completed message list */
    if (rs->messages) {
      history_free_messages(rs->messages);
      rs->messages = NULL;
    }
    rs->current = NULL;
  }

  /* Single-batch mode — we're done */
  if (rs->phase == REPLAY_PHASE_SINGLE) {
    replay_cancel(sptr);
    return;
  }

  /* Multi-channel bouncer replay — advance to next target */
  for (;;) {
    if (rs->phase == REPLAY_PHASE_CHANNELS) {
      int next = replay_next_channel(sptr, rs);

      if (next < 0)
        return;   /* a leg is out or waits, or the pass's one is done */
      if (next) {
        /* New batch opened — send messages */
        if (!replay_send_messages(sptr, rs))
          return;  /* Paused for sendQ */

        /* Batch completed */
        replay_close_batch(sptr, rs);
        if (rs->messages) {
          history_free_messages(rs->messages);
          rs->messages = NULL;
        }
        rs->current = NULL;
        continue;  /* Try next channel */
      }

      /* Channels exhausted — move to PMs.  Not inside the queue's pass:
       * the PM list is read from the client's own writable event. */
      if (slot_pass_yields(rs))
        return;
      if (feature_bool(FEAT_CHATHISTORY_PRIVATE) && IsAccount(sptr)) {
        char identity[S2S_SESSID_BUFSIZE];
        uint64_t since_ms = history_parse_ms(rs->since_timestamp);
        /* Auto-replay wants the plain in-window view: no veto rows
         * (this is a local availability sweep, not #565 matching), the
         * session's own pairs active since it left -- since itself
         * included -- through the end of the current second, newest
         * first: the pair index (W5 Task 11) gives exactly this
         * identity's pairs, so the cap keeps the newest 200 rather than
         * the first 200 in key order. */
        history_pm_identity(sptr, identity, sizeof(identity));
        if (history_identity_pm_targets(identity, since_ms ? since_ms - 1 : 0,
                                        ((uint64_t)CurrentTime + 1) * 1000ULL,
                                        /*include_newer=*/0, REPLAY_PM_TARGETS_MAX,
                                        &rs->pm_targets, NULL, NULL) < 0)
          rs->pm_targets = NULL;
        rs->pm_cursor = rs->pm_targets;
        rs->phase = REPLAY_PHASE_PMS;
      } else {
        rs->phase = REPLAY_PHASE_DONE;
      }
    }

    if (rs->phase == REPLAY_PHASE_PMS) {
      int next = replay_next_pm(sptr, rs);

      if (next < 0)
        return;   /* a leg is out or waits, or the pass's one is done */
      if (next) {
        /* New batch opened — send messages */
        if (!replay_send_messages(sptr, rs))
          return;  /* Paused for sendQ */

        /* Batch completed */
        replay_close_batch(sptr, rs);
        if (rs->messages) {
          history_free_messages(rs->messages);
          rs->messages = NULL;
        }
        rs->current = NULL;
        continue;  /* Try next PM */
      }

      /* PMs exhausted */
      rs->phase = REPLAY_PHASE_DONE;
    }

    if (rs->phase == REPLAY_PHASE_DONE) {
      /* Close the outer bouncer-replay batch before the summary NOTICE
       * so the user-facing summary lives outside the batch wrapper. */
      if (rs->outer_batch_open && !IsDead(sptr))
        replay_close_outer_batch(sptr, rs);
      replay_send_summary(sptr, rs);
      replay_cancel(sptr);
      return;
    }
  }
}

/** An on-demand query answers about the target the client named.  For a
 * plain nick that is the batch target and the wire target of the caller's
 * own rows, whatever the storage key's other half resolves to: a session
 * id for an account-less partner with no rows yet, or -- for two
 * connections of one account -- an arbitrary live client on that account,
 * often the requester (2026-09-04).  Channels keep the canonical name and
 * an explicit "a:b" request keeps the derived other party. */
static void replay_name_after_request(struct ReplayState *rs, const char *requested)
{
  struct Client *live;

  if (!requested || !*requested || !rs->is_pm
      || IsChannelName(requested) || strchr(requested, ':'))
    return;
  /* The batch is named as the request named it.  The caller's own rows
   * go to the nick as its holder spells it now, not as the request
   * happened to be typed ("FOO" for foo): nicks compare without case,
   * so only the letter case can differ.  With nobody on the nick, as
   * typed. */
  live = FindUser(requested);
  ircd_strncpy(rs->target, requested, sizeof(rs->target));
  ircd_strncpy(rs->other_nick, live ? cli_name(live) : requested,
               sizeof(rs->other_nick));
}

/** Start async replay of a single chathistory batch.
 * Transfers ownership of messages to the ReplayState.
 */
void replay_start_batch(struct Client *sptr, const char *target,
                         struct HistoryMessage *messages, int count,
                         int ops_override, const char *label, int complete,
                         const char *requested, unsigned int type_mask)
{
  struct ReplayState *rs;
  /* Translate `target` (may be a PM storage key "nick1:nick2") to the
   * wire form (other party's nick).  Without this, on-demand
   * CHATHISTORY queries on PMs leak the storage-key colon into the
   * BATCH tag and every per-message PRIVMSG target — see project
   * memory project_pm_replay_storage_key_leak. */
  struct ReplayState tmp_rs;
  struct ReplayState *suspended = NULL;
  int partial = (complete & REPLAY_PARTIAL) != 0;

  /* A partial page is never "the end": a known store was away over the
   * span or a responder was cut (docs/features/chathistory.md). */
  complete = (complete & REPLAY_COMPLETE) && !partial;

  /* An in-flight bouncer catch-up is SUSPENDED, not cancelled: its
   * inner and outer batches close cleanly here, its cursor (phase,
   * channel index, PM list, the rest of the current page) stays in the
   * state, and replay_cancel reinstalls it when this on-demand page is
   * done.  The user's own query is served first; nothing is dropped.
   * Anything else in the slot (another on-demand page) is cancelled as
   * before -- and a catch-up THAT page had suspended, which replay_cancel
   * reinstalls, is suspended behind this one in turn (it used to be
   * overwritten below and leaked, its remaining channels never sent;
   * reachable once a catch-up leg can wait on a peer: W5 Push F, I-2). */
  if (cli_replay(sptr)) {
    struct ReplayState *old = cli_replay(sptr);
    if (old->phase != REPLAY_PHASE_CHANNELS && old->phase != REPLAY_PHASE_PMS) {
      replay_cancel(sptr);
      old = cli_replay(sptr);
    }
    if (old && (old->phase == REPLAY_PHASE_CHANNELS || old->phase == REPLAY_PHASE_PMS)) {
      if (old->batch_open && !IsDead(sptr))
        replay_close_batch(sptr, old);
      if (old->outer_batch_open && !IsDead(sptr))
        replay_close_outer_batch(sptr, old);
      cli_replay(sptr) = NULL;
      suspended = old;
    }
  }

  /* Pre-translate the wire target for the empty-batch path which
   * doesn't allocate a full ReplayState. */
  memset(&tmp_rs, 0, sizeof(tmp_rs));
  replay_set_target_from_storage(sptr, &tmp_rs, target);
  replay_name_after_request(&tmp_rs, requested);

  if (!messages || count == 0) {
    /* Empty batch.  NOT inherently the last page: reply-side filters
     * (redact originals, cap-gated REDACT events, strict presence) can
     * empty a page whose QUERY was not exhausted -- claiming finality
     * there stopped paginators with history remaining.  Honor the
     * caller's query-exhaustion verdict. */
    char batchid[REPLAY_BATCH_ID_LEN];
    char tagbuf[128];
    int tl = 0;
    generate_batch_id(batchid, sizeof(batchid), sptr);

    if (CapRecipientHas(sptr, CAP_BATCH)) {
      int want_label = label && label[0] && feature_bool(FEAT_CAP_labeled_response)
                       && LabeledResponseInUse(sptr);
      tagbuf[0] = '\0';
      if (complete)
        tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl, "%sdraft/chathistory-end", tl ? ";" : "");
      if (partial)
        tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl, "%sevilnet.github.io/chathistory-partial", tl ? ";" : "");
      if (want_label) {
        tl += ircd_snprintf(0, tagbuf + tl, sizeof(tagbuf) - tl, "%slabel=%s", tl ? ";" : "", label);
        cli_label_responded(sptr) = 1;
      }
      if (tl)
        sendrawto_one(sptr, "@%s :%s " MSG_BATCH_CMD " +%s chathistory %s",
                      tagbuf, cli_name(&me), batchid, tmp_rs.target);
      else
        sendrawto_one(sptr, ":%s " MSG_BATCH_CMD " +%s chathistory %s",
                      cli_name(&me), batchid, tmp_rs.target);
      sendcmdto_one(&me, CMD_BATCH_CMD, sptr, "-%s", batchid);
    }

    if (messages)
      history_free_messages(messages);
    if (suspended) {
      cli_replay(sptr) = suspended;
      update_write(sptr);   /* ET_WRITE -> replay_continue picks it up */
    }
    return;
  }

  rs = MyCalloc(1, sizeof(struct ReplayState));
  rs->framed = CapRecipientHas(sptr, CAP_BATCH) ? 1 : 0;
  rs->resume = suspended;
  rs->messages = messages;
  rs->current = messages;
  rs->type_mask = type_mask;   /* what the page was read with */
  replay_set_target_from_storage(sptr, rs, target);
  replay_name_after_request(rs, requested);
  rs->ops_override = ops_override;
  if (label && label[0])
    ircd_strncpy(rs->label, label, sizeof(rs->label));
  rs->phase = REPLAY_PHASE_SINGLE;
  /* Single-shot on-demand query.  "No continuation" is NOT "history
   * exhausted": the old unconditional is_last_page=1 stamped EVERY
   * page final, so end-tag-honoring paginators stopped at filter-
   * shrunk pages with history remaining.  The caller judged
   * completeness on the raw pre-filter row count. */
  rs->is_last_page = complete ? 1 : 0;
  rs->is_partial = partial;

  cli_replay(sptr) = rs;

  /* Open the batch */
  replay_open_batch(sptr, rs);

  /* Start sending immediately, update_write if we pause */
  if (!replay_send_messages(sptr, rs)) {
    /* Paused for sendQ — ET_WRITE will resume */
    update_write(sptr);
    return;
  }

  /* Completed synchronously */
  replay_close_batch(sptr, rs);
  replay_cancel(sptr);
}

/** Start async bouncer auto-replay across all channels + PMs.
 * Builds channel name list from current memberships.
 */
void replay_start_bouncer(struct Client *sptr, time_t since_time, int limit)
{
  char ts[32];

  if (since_time == 0)
    return;
  ircd_snprintf(0, ts, sizeof(ts), "%lu.000", (unsigned long)since_time);
  replay_start_bouncer_at(sptr, ts, NULL, limit);
}

/** Start a bouncer auto-replay from an explicit "sec.msec" timestamp
 * cursor (millisecond-precise — used by the ATTACH catch-up cursor,
 * where the anchor comes from the msgid index rather than a time_t).
 * Same semantics as replay_start_bouncer otherwise.
 */
void replay_start_bouncer_at(struct Client *sptr, const char *since_timestamp,
                             const char *since_msgid, int limit)
{
  struct ReplayState *rs;
  struct Membership *member;
  time_t since_time;
  int count = 0;

  if (!feature_bool(FEAT_BOUNCER_AUTO_REPLAY))
    return;
  if (!since_timestamp || !since_timestamp[0])
    return;
  since_time = (time_t)strtoul(since_timestamp, NULL, 10);
  if (since_time == 0)
    return;

  /* Cancel any existing replay: a cancel may reinstall a suspended catch-up */
  while (cli_replay(sptr))
    replay_cancel(sptr);

  /* Count channels */
  for (member = cli_user(sptr)->channel; member; member = member->next_channel)
    count++;

  if (count == 0 && !feature_bool(FEAT_CHATHISTORY_PRIVATE))
    return;

  rs = MyCalloc(1, sizeof(struct ReplayState));
  rs->phase = REPLAY_PHASE_CHANNELS;
  /* The inner chathistory batches need `batch` alone.  The outer
   * evilnet.github.io/bouncer-replay batch around them is unprompted
   * output of an extra with a vendor batch type, so it follows the
   * restore batch's rule (persistence_restore_batch_type()): for a
   * connection that negotiated evilnet.github.io/persistence, and for any
   * other only while PERSISTENCE_DRAFT_EXTRAS keeps the old behaviour.
   * It is emitted lazily on the first inner batch open so empty replays
   * don't ship an empty wrapper. */
  rs->framed = CapRecipientHas(sptr, CAP_BATCH) ? 1 : 0;
  rs->wants_outer_batch = rs->framed
      && (CapRecipientHas(sptr, CAP_EVILNET_PERSISTENCE)
          || feature_bool(FEAT_PERSISTENCE_DRAFT_EXTRAS));
  rs->replay_limit = (limit > 0) ? limit : feature_int(FEAT_BOUNCER_AUTO_REPLAY_LIMIT);
  if (rs->replay_limit <= 0)
    rs->replay_limit = 100;
  rs->since_time = since_time;
  ircd_strncpy(rs->since_timestamp, since_timestamp,
               sizeof(rs->since_timestamp));
  /* The ATTACH cursor names the exact last-seen row: the page floor is
   * that row's full key, so same-millisecond rows minted after it are
   * replayed (re-review 2026-09-07 R3).  Applied to every target: for
   * the cursor's own target it is exact, elsewhere it orders same-ms
   * rows by msgid, the same order the store keys use. */
  if (since_msgid && since_msgid[0])
    ircd_strncpy(rs->since_msgid, since_msgid, sizeof(rs->since_msgid));

  /* Copy channel names — safe across event loop iterations */
  if (count > 0) {
    int i = 0;
    rs->chan_names = MyCalloc(count, sizeof(char *));
    for (member = cli_user(sptr)->channel; member; member = member->next_channel) {
      DupString(rs->chan_names[i], member->channel->chname);
      i++;
    }
    rs->num_channels = count;
  }

  cli_replay(sptr) = rs;
  update_write(sptr);
  replay_continue(sptr);
}

/** Start the post-revive/attach catch-up replay: resolve the client's
 * PERSISTENCE ATTACH cursor (last-seen msgid) to a millisecond
 * timestamp via the global msgid index and replay from there;
 * without a cursor — or when the msgid is unknown/evicted — fall back
 * to the server-derived since_time.  On an unknown cursor the client
 * gets FAIL PERSISTENCE CURSOR_UNKNOWN (it converged, but should
 * consider a full resync) rather than a silent divergence.
 */
void replay_start_catchup(struct Client *sptr, time_t since_time, int limit)
{
  const char *cursor = cli_attach_cursor(sptr);

  /* The catch-up is not the answer of the line that starts it, and its
   * pages may pause on the sendQ and outlive that line: a labeled batch
   * still open on the answer (a deferred one included, which would count
   * and hold the replay's lines) ends here, before the first replay line.
   * Every caller ends it already; this keeps a new one from forgetting. */
  labeled_batch_end(sptr);

  if (cursor[0]) {
    char ts[HISTORY_TIMESTAMP_LEN];

    if (history_msgid_to_timestamp(cursor, ts) == 0) {
      replay_start_bouncer_at(sptr, ts, cursor, limit);
      return;
    }
    send_fail(sptr, "PERSISTENCE", "CURSOR_UNKNOWN", cursor,
              "Cursor msgid not found; replaying from last activity");
  }
  replay_start_bouncer(sptr, since_time, limit);
}

void replay_leg_done(struct Client *sptr, unsigned long seq, const char *target,
                     struct HistoryMessage *msgs, int count, int flags,
                     unsigned int type_mask)
{
  struct ReplayState *rs = leg_waiting_state(sptr, seq);

  if (!rs) {
    if (msgs)
      history_free_messages(msgs);
    return;
  }
  rs->leg_pending = 0;
  if (rs->phase == REPLAY_PHASE_PMS) {
    /* A PM leg that waited out the timeout for a store that never
     * answered starts no more PM federations: each would wait as long
     * again.  Partial alone does not: a store that is away was not asked,
     * and the stores that are linked answered at once. */
    if (flags & REPLAY_TIMED_OUT)
      rs->pm_fed_timed_out = 1;
    /* The pair was the client's own when the leg went out; it may not be
     * now (deauthenticated meanwhile). */
    if (!is_pm_target_for_client(target, sptr)) {
      if (msgs)
        history_free_messages(msgs);
      msgs = NULL;
      count = 0;
    }
  }
  if (count > 0 && msgs) {
    /* The leg's page, as replay_next_channel / replay_next_pm set up a
     * local one: a channel keeps its name, a PM page is named after the
     * other party from its rows (replay_set_target_from_storage reads
     * rs->messages) or dropped when nobody can be named.  Its batch opens
     * when it is sent (replay_continue opens one for a page that has rows
     * and no open batch). */
    rs->messages = msgs;
    rs->current = msgs;
    rs->type_mask = type_mask;   /* the leg's request's, not today's */
    if (replay_set_target_from_storage(sptr, rs, target)) {
      rs->is_partial = (flags & REPLAY_PARTIAL) != 0;
      rs->is_last_page = (flags & REPLAY_COMPLETE) && !rs->is_partial;
      if (rs->is_pm)
        rs->pm_count++;
      else
        rs->chan_count++;
    } else {
      history_free_messages(msgs);
      rs->messages = NULL;
      rs->current = NULL;
    }
  } else if (msgs)
    history_free_messages(msgs);
  /* Suspended: it goes on when the on-demand page is done (replay_cancel
   * reinstalls it). */
  if (rs == cli_replay(sptr)) {
    update_write(sptr);
    replay_continue(sptr);
  }
}

/** Cancel and clean up any in-progress replay.
 * Called on disconnect, new CHATHISTORY, new replay, etc.
 */
void replay_forget(struct Client *sptr)
{
  int i;

  while (cli_replay(sptr)) {
    struct ReplayState *rs = cli_replay(sptr);

    cli_replay(sptr) = rs->resume;
    if (rs->messages)
      history_free_messages(rs->messages);
    if (rs->chan_names) {
      for (i = 0; i < rs->num_channels; i++)
        MyFree(rs->chan_names[i]);
      MyFree(rs->chan_names);
    }
    if (rs->pm_targets)
      history_free_targets(rs->pm_targets);
    MyFree(rs);
  }
}

void replay_batch_drop(struct Client *sptr)
{
  struct ReplayState *rs;

  for (rs = cli_replay(sptr); rs; rs = rs->resume) {
    if (rs->batch_open && rs->batch_framed) {
      replay_close_batch(sptr, rs);   /* tagged with the outer, if open */
      rs->batch_open = 1;             /* the page goes on, unframed */
    }
    rs->batch_framed = 0;
    if (rs->outer_batch_open)
      replay_close_outer_batch(sptr, rs);
    rs->framed = 0;
    rs->wants_outer_batch = 0;
  }
}

void replay_cancel(struct Client *sptr)
{
  struct ReplayState *rs = cli_replay(sptr);
  struct ReplayState *resume;
  int i;

  if (!rs)
    return;
  resume = rs->resume;
  rs->resume = NULL;

  /* Close open batch */
  if (rs->batch_open && !IsDead(sptr))
    replay_close_batch(sptr, rs);

  /* Close outer bouncer-replay wrapper if it was emitted */
  if (rs->outer_batch_open && !IsDead(sptr))
    replay_close_outer_batch(sptr, rs);

  /* Free message list */
  if (rs->messages)
    history_free_messages(rs->messages);

  /* Free channel names */
  if (rs->chan_names) {
    for (i = 0; i < rs->num_channels; i++)
      MyFree(rs->chan_names[i]);
    MyFree(rs->chan_names);
  }

  /* Free PM targets */
  if (rs->pm_targets)
    history_free_targets(rs->pm_targets);

  MyFree(rs);
  cli_replay(sptr) = NULL;

  /* Reinstall a suspended bouncer catch-up.  Its current page (if any)
   * continues in a fresh inner batch, the outer wrapper reopens lazily
   * (replay_open_batch); a dead client just tears it down too. */
  if (resume) {
    cli_replay(sptr) = resume;
    if (IsDead(sptr)) {
      replay_cancel(sptr);
      return;
    }
  }
  update_write(sptr);
}
