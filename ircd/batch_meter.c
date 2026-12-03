/*
 * IRC - Internet Relay Chat, ircd/batch_meter.c
 *
 * The client-batch meter: a debt clock per account and per connection for
 * each kind of client batch.  See include/batch_meter.h.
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
#include "config.h"

#include "batch_meter.h"
#include "ircd_chattr.h"
#include "ircd_defs.h"
#include "ircd_string.h"
#include "random.h"

#include <string.h>

/** Slots in the account table (a power of two), and how many a lookup
 * tries before it gives up: that account is then judged and charged on
 * its connection's clock alone.  Overridable at build time (the unit
 * suite uses a 4-slot table probed 2 deep). */
#ifndef BATCH_METER_SLOTS
#define BATCH_METER_SLOTS 1024
#endif
#ifndef BATCH_METER_PROBE
#define BATCH_METER_PROBE 16
#endif

typedef char batch_meter_slots_pow2[
  (BATCH_METER_SLOTS & (BATCH_METER_SLOTS - 1)) == 0 ? 1 : -1];

/** An account's clocks.  Live while one of its clocks is ahead of now; a
 * slot that is not live is free for any account, and a live one is never
 * taken from its account, so no account can push another's debt out. */
struct meter {
  char   account[ACCOUNTLEN + 1];       /**< Account name; "" = never used. */
  time_t since[BATCH_METER_KINDS];      /**< Ahead of now = a debt. */
};
static struct meter  meters[BATCH_METER_SLOTS];
static unsigned int  meter_seed;        /**< Keeps the slots unguessable. */

/** The debt a clock holds at @a now: since - now, never below 0 and never
 * above @a clamp (a wall clock stepped back must not lock anyone out). */
static int debt_of(time_t since, time_t now, int clamp)
{
  time_t d;

  if (clamp < 0)
    clamp = 0;
  if (since <= now)
    return 0;
  d = since - now;
  return d > (time_t)clamp ? clamp : (int)d;
}

/** Re-base a clock standing more than @a clamp ahead of now to exactly
 * @a clamp ahead.  Every function that reads a clock it may write does
 * this, so the effect of a wall clock stepped back ends within @a clamp
 * seconds wherever the clock is read, not only at the next charge. */
static void rebase(time_t *since, int clamp, time_t now)
{
  if (clamp < 0)
    clamp = 0;
  if (*since > now && *since - now > (time_t)clamp)
    *since = now + clamp;
}

/** Add @a cost to a clock: from now, or from where it stands when that is
 * ahead, after re-basing it to the clamp. */
static void advance(time_t *since, int cost, int clamp, time_t now)
{
  rebase(since, clamp, now);
  *since = (*since < now ? now : *since) + cost;
}

/** Is @a m holding a debt at @a now? */
static int meter_live(const struct meter *m, time_t now)
{
  int k;

  if (!m->account[0])
    return 0;
  for (k = 0; k < BATCH_METER_KINDS; k++)
    if (m->since[k] > now)
      return 1;
  return 0;
}

/** Find @a account's live entry.  Names fold and compare as the server
 * compares them (ToLower, ircd_strncmp()), over their first ACCOUNTLEN
 * bytes, which is all a slot keeps.
 * @param[in] account The account name (non-empty).
 * @param[in] now The clock.
 * @param[in] create Non-zero: when it has none, claim the first slot of
 *   its probe that is not live, cleared and named for it.
 * @return Its entry; NULL when it has none (and, with @a create, when
 *   every slot it may use is live for another account). */
static struct meter *meter_find(const char *account, time_t now, int create)
{
  struct meter *spare = NULL;
  unsigned int h, i;
  const char *p;

  if (!meter_seed)
    meter_seed = ircrandom() | 1;
  h = 2166136261u ^ meter_seed;                 /* FNV-1a over the fold */
  for (p = account; *p && p - account < ACCOUNTLEN; p++)
    h = (h ^ (unsigned char)ToLower(*p)) * 16777619u;
  h ^= h >> 16;                                 /* mix the high bits down */
  h *= 0x85ebca6bu;
  h ^= h >> 13;
  for (i = 0; i < BATCH_METER_PROBE; i++) {
    struct meter *m = &meters[(h + i) & (BATCH_METER_SLOTS - 1)];
    int live = meter_live(m, now);

    if (live && !ircd_strncmp(m->account, account, ACCOUNTLEN))
      return m;
    if (!live && !spare)
      spare = m;
  }
  if (!create || !spare)
    return NULL;
  memset(spare, 0, sizeof(*spare));
  ircd_strncpy(spare->account, account, sizeof(spare->account));
  return spare;
}

static int kind_ok(enum BatchMeterKind kind)
{
  return (unsigned int)kind < (unsigned int)BATCH_METER_KINDS;
}

int batch_meter_price(int lagmin, int lagfactor, unsigned int bytes)
{
  if (lagfactor <= 0)
    return 0;
  return lagmin + (int)(bytes / (unsigned int)lagfactor);
}

int batch_meter_dead_price(int lagfactor, unsigned int bytes)
{
  int p;

  if (lagfactor <= 0)
    return 0;
  p = (int)(bytes / (unsigned int)lagfactor);
  return p < 1 ? 1 : p;
}

unsigned int batch_meter_room_multiline(int max_lines, int max_bytes)
{
  return (unsigned int)max_lines * 307u + (unsigned int)max_bytes + 362u;
}

unsigned int batch_meter_room_metadata(int max_lines, int max_bytes)
{
  return (unsigned int)max_lines * 75u + (unsigned int)max_bytes + 245u;
}

int batch_meter_clamp(int window, int max_lines, unsigned int room,
                      int lagmin, int lagfactor)
{
  long one;

  if (lagfactor <= 0)
    return window;
  one = (long)max_lines * lagmin + (long)(room / (unsigned int)lagfactor)
        + max_lines;
  return one > window ? (int)one : window;
}

int batch_meter_wait(const struct BatchMeterClocks *conn, const char *account,
                     enum BatchMeterKind kind, int cost, int window, int clamp,
                     time_t now)
{
  struct meter *m;
  long debt = 0;

  if (window <= 0 || cost <= 0 || !kind_ok(kind))
    return 0;
  if (conn)
    debt = debt_of(conn->since[kind], now, clamp);
  if (account && *account && (m = meter_find(account, now, 0))) {
    int a;

    /* The connection's clocks are the caller's and stay untouched; the
     * account's entry is re-based so a stepped-back one frees its slot. */
    rebase(&m->since[kind], clamp, now);
    a = debt_of(m->since[kind], now, clamp);

    if (a > debt)
      debt = a;
  }
  if (debt == 0 || debt + cost <= window)
    return 0;
  return (int)(cost > window ? debt : debt + cost - window);
}

void batch_meter_charge(struct BatchMeterClocks *conn, const char *account,
                        enum BatchMeterKind kind, int cost, int window,
                        int clamp, time_t now)
{
  struct meter *m;

  if (window <= 0 || cost <= 0 || !kind_ok(kind))
    return;
  if (conn)
    advance(&conn->since[kind], cost, clamp, now);
  if (account && *account && (m = meter_find(account, now, 1)))
    advance(&m->since[kind], cost, clamp, now);
}

int batch_meter_dead(struct BatchMeterClocks *conn, enum BatchMeterKind kind,
                     int cost, int window, int clamp, time_t now)
{
  time_t debt, next;

  if (window <= 0 || !conn || !kind_ok(kind))
    return 0;
  rebase(&conn->since[kind], clamp, now);
  debt = conn->since[kind] > now ? conn->since[kind] - now : 0;
  if (debt >= window)
    return 0;
  next = debt + (cost > 0 ? cost : 0);
  if (next > window)
    next = window;
  conn->since[kind] = now + next;
  return 1;
}

/** Does the token [@a p, @a e) equal @a name, case-insensitively? */
static int token_is(const char *p, const char *e, const char *name)
{
  size_t n = strlen(name);

  if ((size_t)(e - p) != n)
    return 0;
  for (; p < e; p++, name++)
    if (ToLower(*p) != ToLower(*name))
      return 0;
  return 1;
}

/** The end of the token starting at @a p (the next space, or @a end). */
static const char *token_end(const char *p, const char *end)
{
  while (p < end && *p != ' ')
    p++;
  return p;
}

static const char *skip_spaces(const char *p, const char *end)
{
  while (p < end && *p == ' ')
    p++;
  return p;
}

int batch_meter_opener_kind(const char *line, unsigned int len)
{
  const char *p = line, *end, *e;
  int kind;

  if (!line)
    return 0;
  for (end = line; end < line + len && *end && *end != '\r' && *end != '\n';
       end++)
    ;
  p = skip_spaces(p, end);
  if (p < end && *p == '@')                     /* tags */
    p = skip_spaces(token_end(p, end), end);
  if (p < end && *p == ':')                     /* prefix */
    p = skip_spaces(token_end(p, end), end);

  e = token_end(p, end);                        /* the command */
  if (!token_is(p, e, "BATCH"))
    return 0;
  p = skip_spaces(e, end);

  e = token_end(p, end);                        /* +<ref> */
  if (e - p < 2 || *p != '+')
    return 0;
  p = skip_spaces(e, end);

  e = token_end(p, end);                        /* <type>; trailing = no target */
  if (token_is(p, e, "draft/multiline"))
    kind = BATCH_METER_MULTILINE;
  else if (token_is(p, e, "evilnet.github.io/metadata-batch"))
    kind = BATCH_METER_METADATA;
  else
    return 0;
  p = skip_spaces(e, end);

  if (p < end && *p == ':')                     /* <target>, trailing form */
    p++;
  if (p >= end)
    return 0;
  return 1 + kind;
}

void batch_meter_test_reset(void)
{
  memset(meters, 0, sizeof(meters));
  meter_seed = 0;
}
