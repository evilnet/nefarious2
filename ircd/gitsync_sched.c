/*
 * IRC - Internet Relay Chat, ircd/gitsync_sched.c
 * Copyright (C) 2025 Nefarious Development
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
 * @brief GitSync - when a sync process starts, ends and is applied.
 *
 * libc only, so the CMocka suite links it alone.  What it answers is
 * described in include/gitsync_sched.h.
 */
#include "config.h"

#include "gitsync_sched.h"

#include <stdio.h>
#include <string.h>

void
gss_init(struct gss *s)
{
  memset(s, 0, sizeof(*s));
  s->state = GSS_IDLE;
  s->repair_next = 1;
}

enum gss_act
gss_request(struct gss *s, int force)
{
  if (s->state == GSS_IDLE) {
    s->state = GSS_RUNNING;
    s->eof = s->reaped = s->killed = s->result_ok = 0;
    return GSA_START;
  }
  if (!force)
    return GSA_SKIP;            /* a periodic tick: the next one comes */
  s->queued = 1;                /* one more, however many force */
  return GSA_JOIN_QUEUED;
}

/** The pipe's end and the reap are both in: the sync is over.  The next
 * sync repairs unless this one's result was complete and OK and it was
 * not killed: only then is nothing of it left in the checkout (its
 * repair, when it was asked for one, done -- a lock file the repair
 * cannot remove fails the sync).  Any other end -- a crash, the OOM killer, its own alarm(),
 * an operator's kill, a failed status -- can have left a lock file. */
static enum gss_act
gss_settle(struct gss *s)
{
  if (!s->eof || !s->reaped)
    return GSA_NONE;
  s->state = GSS_APPLYING;
  s->repair_next = !(s->result_ok && !s->killed);
  return s->killed ? GSA_DROP : GSA_APPLY;
}

enum gss_act
gss_eof(struct gss *s, int result_ok)
{
  if (s->state != GSS_RUNNING || s->eof)
    return GSA_NONE;
  s->eof = 1;
  s->result_ok = result_ok ? 1 : 0;
  return gss_settle(s);
}

enum gss_act
gss_reaped(struct gss *s)
{
  if (s->state != GSS_RUNNING || s->reaped)
    return GSA_NONE;
  s->reaped = 1;
  return gss_settle(s);
}

/** Kill the running sync: whatever it left is repaired by the next. */
static enum gss_act
gss_kill(struct gss *s)
{
  if (s->state != GSS_RUNNING || s->killed)
    return GSA_NONE;
  s->killed = 1;
  s->repair_next = 1;
  return GSA_KILL;
}

enum gss_act
gss_deadline(struct gss *s)
{
  return gss_kill(s);
}

enum gss_act
gss_applied(struct gss *s)
{
  if (s->state != GSS_APPLYING)
    return GSA_NONE;
  s->state = GSS_IDLE;
  if (!s->queued)
    return GSA_NONE;
  s->queued = 0;
  return GSA_START_QUEUED;
}

enum gss_act
gss_shutdown(struct gss *s)
{
  s->queued = 0;
  return gss_kill(s);
}

int
gss_deadline_clamp(int secs)
{
  if (secs < GSS_DEADLINE_MIN)
    return GSS_DEADLINE_MIN;
  if (secs > GSS_DEADLINE_MAX)
    return GSS_DEADLINE_MAX;
  return secs;
}

int
gss_waiter_add(struct gss_waiters *l, const char *numeric, int remote)
{
  size_t len = strlen(numeric);
  int i;

  if (len >= sizeof(l->w[0].numeric))
    return -1;
  for (i = 0; i < l->count; i++)
    if (0 == strcmp(l->w[i].numeric, numeric))
      return 0;
  if (l->count >= GSS_WAITERS_MAX)
    return -1;
  memcpy(l->w[l->count].numeric, numeric, len + 1);
  l->w[l->count].remote = remote;
  l->count++;
  return 1;
}

void
gss_waiters_tell(struct gss_waiters *l,
                 void *(*find)(void *ctx, const char *numeric),
                 void (*tell)(void *ctx, void *who, int remote), void *ctx)
{
  int i;
  void *who;

  for (i = 0; i < l->count; i++)
    if ((who = find(ctx, l->w[i].numeric)))
      tell(ctx, who, l->w[i].remote);
  l->count = 0;
}

void
gss_waiters_take(struct gss_waiters *to, struct gss_waiters *from)
{
  *to = *from;
  from->count = 0;
}

#define GSS_STR(s) ((s) ? (s) : "")

const char *
gss_config_changed(const struct gss_conf *was, const struct gss_conf *now)
{
  if (strcmp(GSS_STR(was->url), GSS_STR(now->url))
      || strcmp(GSS_STR(was->branch), GSS_STR(now->branch))
      || strcmp(GSS_STR(was->host_fp), GSS_STR(now->host_fp))
      || strcmp(GSS_STR(was->ca_file), GSS_STR(now->ca_file))
      || strcmp(GSS_STR(was->cert_tag), GSS_STR(now->cert_tag)))
    return GSS_CONFIG_CHANGED;
  return NULL;
}

void
gss_sanitize(char *s)
{
  unsigned char *p;

  if (!s)
    return;
  for (p = (unsigned char *) s; *p; p++)
    if (*p < 0x20 || *p == 0x7f)
      *p = ' ';
}

void
gss_phase_text(char *buf, size_t len, const char *phase, const char *where)
{
  const char *at = (where && *where) ? where : "the remote";

  if (!len)
    return;
  if (!phase || !*phase)
    snprintf(buf, len, "starting the sync");
  else if (!strcmp(phase, "connecting"))
    snprintf(buf, len, "connecting to %s (the connection or the SSH "
             "handshake)", at);
  else if (!strcmp(phase, "authenticating"))
    snprintf(buf, len, "authenticating to %s", at);
  else if (!strcmp(phase, "fetching"))
    snprintf(buf, len, "fetching from %s", at);
  else if (!strcmp(phase, "checkout"))
    snprintf(buf, len, "updating the checkout");
  else
    snprintf(buf, len, "in phase %s", phase);
}

void
gss_timeout_text(char *buf, size_t len, int secs, const char *phase,
                 const char *where)
{
  char what[512];

  if (!len)
    return;
  gss_phase_text(what, sizeof(what), phase, where);
  snprintf(buf, len, "timed out after %d s %s", secs, what);
}
