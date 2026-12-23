/*
 * IRC - Internet Relay Chat, ircd/m_burst.c
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
 *
 * See file AUTHORS in IRC package for additional names of
 * the programmers.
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
 *
 * $Id: m_burst.c 1941 2010-01-14 02:35:51Z entrope $
 */

/*
 * m_functions execute protocol messages on this server:
 *
 *    cptr    is always NON-NULL, pointing to a *LOCAL* client
 *            structure (with an open socket connected!). This
 *            identifies the physical socket where the message
 *            originated (or which caused the m_function to be
 *            executed--some m_functions may call others...).
 *
 *    sptr    is the source of the message, defined by the
 *            prefix part of the message if present. If not
 *            or prefix not found, then sptr==cptr.
 *
 *            (!IsServer(cptr)) => (cptr == sptr), because
 *            prefixes are taken *only* from servers...
 *
 *            (IsServer(cptr))
 *                    (sptr == cptr) => the message didn't
 *                    have the prefix.
 *
 *                    (sptr != cptr && IsServer(sptr) means
 *                    the prefix specified servername. (?)
 *
 *                    (sptr != cptr && !IsServer(sptr) means
 *                    that message originated from a remote
 *                    user (not local).
 *
 *            combining
 *
 *            (!IsServer(sptr)) means that, sptr can safely
 *            taken as defining the target structure of the
 *            message in this server.
 *
 *    *Always* true (if 'parse' and others are working correct):
 *
 *    1)      sptr->from == cptr  (note: cptr->from == cptr)
 *
 *    2)      MyConnect(sptr) <=> sptr == cptr (e.g. sptr
 *            *cannot* be a local connection, unless it's
 *            actually cptr!). [MyConnect(x) should probably
 *            be defined as (x == x->from) --msa ]
 *
 *    parc    number of variable parameter strings (if zero,
 *            parv is allowed to be NULL)
 *
 *    parv    a NULL terminated list of parameter pointers,
 *
 *                    parv[0], sender (prefix string), if not present
 *                            this points to an empty string.
 *                    parv[1]...parv[parc-1]
 *                            pointers to additional parameters
 *                    parv[parc] == NULL, *always*
 *
 *            note:   it is guaranteed that parv[0]..parv[parc-1] are all
 *                    non-NULL pointers.
 */
#include "config.h"

#include "bouncer_session.h"
#include "channel.h"
#include "chathistory_presence.h"
#include "client.h"
#include "destruct_event.h"
#include "hash.h"
#include "history.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "list.h"
#include "match.h"
#include "metadata_sync.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "s_conf.h"
#include "s_misc.h"
#include "send.h"
#include "s_user.h"
#include "struct.h"
#include "sys.h"
#include "ircd_snprintf.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

static int
netride_modes(int parc, char **parv, const char *curr_key)
{
  char *modes = parv[0];
  int result = 0;

  assert(modes && modes[0] == '+');
  while (*modes) {
    switch (*modes++) {
    case '-':
      return -1;
    case 'i':
      result |= MODE_INVITEONLY;
      break;
    case 'k':
      if (--parc > 0 && strcmp(curr_key, *++parv))
        result |= MODE_KEY;
      break;
    /* Every other letter mode_parse() gives a parameter to while adding
     * (channel.c, the BURST takes the same path): the limit and redirect
     * l L, the op-level passwords A U, the lists b e and the prefixes o h
     * v.  Pass over theirs, so 'k' compares its own.  No exmode takes
     * one. */
    case 'l':
    case 'L':
    case 'A':
    case 'U':
    case 'b':
    case 'e':
    case 'o':
    case 'h':
    case 'v':
      if (--parc > 0)
        ++parv;
      break;
    case 'r':
      result |= MODE_REGONLY;
      break;
    }
  }
  return result;
}

static int
netride_exmodes(int parc, char **parv, const char *curr_key)
{
  char *modes = parv[0];
  int result = 0;

  assert(modes && modes[0] == '+');
  while (*modes) {
    switch (*modes++) {
    case '-':
      return -1;
    case 'a':
      result |= EXMODE_ADMINONLY;
      break;
    case 'O':
      result |= EXMODE_OPERONLY;
      break;
    case 'Z':
      result |= EXMODE_SSLONLY;
    }
  }
  return result;
}

/** Whether a BURST's winning modes shut @a victim out of @a chptr (the
 * Net Rider rule): a key it did not match, or +i/+r/+a/+O/+Z it does not
 * pass.  @a victim is never a bouncer device on its own.  +Z judges the
 * victim's own connection: its plaintext devices' alias memberships have
 * left the channel before this pass (sslonly_drop_plaintext_devices(),
 * #165), so a device no longer takes its primary out with it.
 * @param[in] victim A local user, a session's primary when it is in one.
 * @param[in] check_modes netride_modes() of the BURST.
 * @param[in] check_exmodes netride_exmodes() of the BURST.
 * @return Non-zero when @a victim rides out. */
static int
netride_kicks(struct Client *victim, int check_modes,
              int check_exmodes)
{
  if (check_modes & MODE_KEY)
    return 1;
  if ((check_modes & MODE_INVITEONLY) && !IsAnOper(victim))
    return 1;
  if ((check_modes & MODE_REGONLY) && !IsAccount(victim))
    return 1;
  if ((check_exmodes & EXMODE_ADMINONLY) && !IsAdmin(victim))
    return 1;
  if ((check_exmodes & EXMODE_OPERONLY) && !IsAnOper(victim))
    return 1;
  if ((check_exmodes & EXMODE_SSLONLY) && !IsSSL(victim))
    return 1;
  return 0;
}

/** Our @a chptr loses its timestamp to a BURST (@a parc, @a parv as
 * ms_burst() has them): each member a swap made here for another server's
 * client and has not told that client's own server (CHFL_UNTOLD) is judged
 * by the Net Rider rule on the BURST's modes, the key compared with ours
 * before the wipe-out takes it (a won +Z only marked: CHFL_UNTOLD_WON_SSLONLY,
 * judged at the settle).  Nobody is kicked here: the client is not
 * ours, and the swap's word of the channel waits for that side's end of
 * burst, where the judgment is acted on (bounce_settle_untold_channels()).
 * A member the BURST names is cleared later, on its member list.  A second
 * loss judges again and can refuse, never readmit.  A member its own server named in an earlier BURST
 * that did not lose (CHFL_UNTOLD_NAMED) is not judged: that server holds
 * the membership and judges it itself, against its own key. */
static void
burst_judge_untold(struct Channel *chptr, int parc, char **parv)
{
  struct Membership *member;
  int param, check_modes = 0, check_exmodes = 0;

  for (param = 3; param < parc; param++)
    if (parv[param][0] == '+') {
      check_modes = netride_modes(parc - param, parv + param, chptr->mode.key);
      check_exmodes = netride_exmodes(parc - param, parv + param, chptr->mode.key);
      break;
    }
  if (check_modes < 0 || check_exmodes < 0)
    return;   /* the caller refuses the line */
  for (member = chptr->members; member; member = member->next_member) {
    if (!(member->status & CHFL_UNTOLD) || MyConnect(member->user))
      continue;
    /* Its own server named it: that server holds the membership and
     * judges it itself at this loss, against its own key.  A second
     * judgment here, against ours, could disagree with it. */
    if (member->status & CHFL_UNTOLD_NAMED)
      continue;
    /* A refusal stands: a plain member refused at an earlier loss was
     * kicked then, and this BURST is compared with that winner's modes,
     * which the member never passed.  A won +Z is marked, not judged: +Z
     * is per connection, and the client the settle judges can be another
     * than this one by then (a relay ask's answer names the session's
     * primary, bounce_relay_ask_begin()); the settle judges it. */
    member->status |= CHFL_UNTOLD_JUDGED;
    if (netride_kicks(member->user, check_modes,
                      check_exmodes & ~EXMODE_SSLONLY))
      member->status |= CHFL_UNTOLD_REFUSED;
    if (check_exmodes & EXMODE_SSLONLY)
      member->status |= CHFL_UNTOLD_WON_SSLONLY;
  }
}

/** A Net Rider KICK ms_burst() made, kept until the channel has taken the
 * BURST's TS and modes: its row is stored then, under the surviving
 * incarnation, unless the merged channel is +P. */
struct NetRiderKick {
  char nick[NICKLEN + 1];       /**< The kicked member, as the KICK named it. */
  char msgid[64];               /**< The KICK's msgid ("" with msgids off). */
  uint64_t ms;                  /**< The KICK's time (0 with msgids off). */
  int wanted;                   /**< channel_store_wanted(chptr, 1) at the
                                 *   KICK, the rider still a member (m1) */
};

/** The BURST lines ms_burst() relays for the one it received, in two
 * forms: with op-levels for the peers that have them, and with "o" for
 * the others.  What is relayed can be longer than what came in -- a short
 * ban mask is expanded ("a" becomes "a!*@*"), a member's mode field can
 * grow -- so it goes on as many lines as it needs, split as
 * send_channel_modes() splits a channel's own BURST: each line starts
 * "<source> B <channel> <timestamp>", the modes go on the first one, and
 * members and bans continue on the next.  Each buffer holds at most one
 * line, so no input overruns it. */
struct BurstRelay {
  struct Client *sptr;          /**< Source of the BURST. */
  struct Client *cptr;          /**< The link it came from: not sent back. */
  struct Channel *chptr;        /**< The channel. */
  int room;                     /**< Bytes a line has after its prefix. */
  int excepts;                  /**< Ban exceptions are relayed (EXCEPTS). */
  int modes_pending;            /**< The modes are not on a line yet. */
  int lines;                    /**< Lines sent so far. */
  int nickpos, nickposo, banpos, expos;
  char modestr[BUFSIZE], modestro[BUFSIZE];  /**< " +modes params" or "" */
  char nickstr[BUFSIZE], nickstro[BUFSIZE];  /**< " nick[:mode],..." or "" */
  char banstr[BUFSIZE];         /**< " :%ban ban" (and the separator
                                 *   before the exceptions) or "" */
  char exstr[BUFSIZE];          /**< "~ except except" or "" */
};

/** Start the relay of a BURST of @a chptr from @a sptr, received on
 * @a cptr.  Called once the channel has its final timestamp. */
static void burst_relay_init(struct BurstRelay *rl, struct Client *sptr,
                             struct Client *cptr, struct Channel *chptr)
{
  char ts[24];
  int prefix;

  rl->sptr = sptr;
  rl->cptr = cptr;
  rl->chptr = chptr;
  rl->excepts = feature_bool(FEAT_EXCEPTS);
  rl->modes_pending = rl->lines = 0;
  rl->nickpos = rl->nickposo = rl->banpos = rl->expos = 0;
  rl->modestr[0] = rl->modestro[0] = '\0';
  ircd_snprintf(0, ts, sizeof(ts), "%Tu", chptr->creationtime);
  /* "<source> B <channel> <ts>", the source a numnick of at most
   * NUMNICKLEN characters; a line is at most BUFSIZE - 2 before CR LF. */
  prefix = NUMNICKLEN + 3 + strlen(chptr->chname) + 1 + strlen(ts);
  rl->room = IRCD_MAX(BUFSIZE - 2 - prefix, 0);
}

/** Whether the line being built has nothing on it. */
static int burst_relay_empty(const struct BurstRelay *rl)
{
  return !rl->modes_pending && !rl->nickpos && !rl->nickposo
    && !rl->banpos && !rl->expos;
}

/** Bytes the line being built takes, in its longer form. */
static int burst_relay_used(const struct BurstRelay *rl)
{
  int used = 0;

  if (rl->modes_pending)
    used += IRCD_MAX(strlen(rl->modestr), strlen(rl->modestro));
  used += IRCD_MAX(rl->nickpos, rl->nickposo) + rl->banpos;
  if (rl->excepts)
    used += rl->expos;
  return used;
}

/** Send the line built so far, in both forms, and start an empty one. */
static void burst_relay_send(struct BurstRelay *rl)
{
  const char *modes = rl->modes_pending ? rl->modestr : "";
  const char *modeso = rl->modes_pending ? rl->modestro : "";

  rl->nickstr[rl->nickpos] = '\0';
  rl->nickstro[rl->nickposo] = '\0';
  rl->banstr[rl->banpos] = '\0';
  rl->exstr[rl->expos] = '\0';

  /* Send oplevels to servers with oplevels support. */
  sendcmdto_flag_serv_butone(rl->sptr, CMD_BURST, rl->cptr, FLAG_OPLEVELS,
                             FLAG_LAST_FLAG, "%H %Tu%s%s%s%s", rl->chptr,
                             rl->chptr->creationtime, modes, rl->nickstr,
                             rl->banstr, rl->excepts ? rl->exstr : "");
  /* Send mode o to servers without oplevels support. */
  sendcmdto_flag_serv_butone(rl->sptr, CMD_BURST, rl->cptr, FLAG_LAST_FLAG,
                             FLAG_OPLEVELS, "%H %Tu%s%s%s%s", rl->chptr,
                             rl->chptr->creationtime, modeso, rl->nickstro,
                             rl->banstr, rl->excepts ? rl->exstr : "");

  rl->modes_pending = 0;
  rl->nickpos = rl->nickposo = rl->banpos = rl->expos = 0;
  rl->lines++;
}

/** Make room for @a len more bytes on the line being built: when they do
 * not fit, send the line and start a new one.
 * @return Non-zero when a new line was started. */
static int burst_relay_need(struct BurstRelay *rl, int len)
{
  if (burst_relay_empty(rl) || burst_relay_used(rl) + len <= rl->room)
    return 0;
  burst_relay_send(rl);
  return 1;
}

/** Take the modes the BURST has set so far (@a mbuf) for the relay.
 * They go on the next line sent; normally that is the first, as the mode
 * parameters come before the members and bans. */
static void burst_relay_modes(struct BurstRelay *rl, struct ModeBuf *mbuf)
{
  char modes[BUFSIZE], modeso[BUFSIZE];

  modebuf_extract(mbuf, modes + 1, 1);
  modebuf_extract(mbuf, modeso + 1, 0);
  modes[0] = modes[1] ? ' ' : '\0';
  modeso[0] = modeso[1] ? ' ' : '\0';
  if (!strcmp(modes, rl->modestr) && !strcmp(modeso, rl->modestro))
    return;
  ircd_strncpy(rl->modestr, modes, sizeof(rl->modestr));
  ircd_strncpy(rl->modestro, modeso, sizeof(rl->modestro));
  rl->modes_pending = (modes[0] != '\0');
}

/** Relay a ban (@a except: a ban exception) the BURST added. */
static void burst_relay_ban(struct BurstRelay *rl, const char *ban, int except)
{
  int len = strlen(ban);

  if (except && !rl->excepts)
    return;             /* not relayed without EXCEPTS */

  /* " :%" opens the list, a space separates; an exception puts its
   * separator in banstr and itself in exstr, after the "~ " that ends the
   * bans. */
  burst_relay_need(rl, (rl->banpos ? 1 : 3)
                   + (except ? (rl->expos ? 1 : 2) : 0) + len);
  if (rl->banpos + 3 + len >= (int)sizeof(rl->banstr)
      || rl->expos + 2 + len >= (int)sizeof(rl->exstr))
    return;             /* longer than a line: cannot happen */

  if (!rl->banpos) {
    memcpy(rl->banstr, " :%", 3);
    rl->banpos = 3;
  } else
    rl->banstr[rl->banpos++] = ' ';

  if (except) {
    if (!rl->expos) {
      memcpy(rl->exstr, "~ ", 2);
      rl->expos = 2;
    } else
      rl->exstr[rl->expos++] = ' ';
    memcpy(rl->exstr + rl->expos, ban, len);
    rl->expos += len;
  } else {
    memcpy(rl->banstr + rl->banpos, ban, len);
    rl->banpos += len;
  }
}

/** Relay a member the BURST named: @a ent in the op-level form, @a ento
 * in the "o" form, each with its separator, both from
 * burst_member_entry().  The caller has made room with
 * burst_relay_need(). */
static void burst_relay_member(struct BurstRelay *rl, const char *ent,
                               const char *ento)
{
  int len = strlen(ent), leno = strlen(ento);

  if (rl->nickpos + len >= (int)sizeof(rl->nickstr)
      || rl->nickposo + leno >= (int)sizeof(rl->nickstro))
    return;             /* longer than a line: cannot happen */
  memcpy(rl->nickstr + rl->nickpos, ent, len);
  rl->nickpos += len;
  memcpy(rl->nickstro + rl->nickposo, ento, leno);
  rl->nickposo += leno;
}

/** Size of a member's relay entry: a separator, the numnick, and a mode
 * field (':', 'v', 'h', and an op-level of up to ten digits). */
#define BURST_ENTRY_LEN (1 + NUMNICKLEN + 3 + 10 + 1)

/** A member's entry in the relayed member list, in both forms: the
 * separator (@a first: ' ', else ','), @a nick, and a ":<mode>" field
 * when its mode (@a mode, @a oplevel) is not the one the previous entry
 * left (@a last_mode, @a last_oplevel), which are updated.  @a nick is a
 * numnick findNUser() resolved, so at most NUMNICKLEN characters. */
static void burst_member_entry(char *ent, char *ento, int first,
                               const char *nick, int mode, int oplevel,
                               int *last_mode, int *last_oplevel)
{
  char num[16];
  int pos = 0, poso = 0;

  ent[pos++] = ento[poso++] = first ? ' ' : ',';
  for (; *nick && pos < 1 + NUMNICKLEN; nick++)
    ent[pos++] = ento[poso++] = *nick;

  if (mode != *last_mode) { /* if mode changed... */
    *last_mode = mode;
    *last_oplevel = oplevel;

    ent[pos++] = ento[poso++] = ':'; /* add a specifier */
    if (mode & CHFL_VOICE)
      ent[pos++] = ento[poso++] = 'v';
    if (mode & CHFL_HALFOP)
      ent[pos++] = ento[poso++] = 'h';
    if (mode & CHFL_CHANOP) {
      if (oplevel != MAXOPLEVEL) {
        ircd_snprintf(0, num, sizeof(num), "%u", oplevel);
        memcpy(ent + pos, num, strlen(num));
        pos += strlen(num);
      } else
        ent[pos++] = 'o';
      ento[poso++] = 'o';
    }
  } else if (mode & CHFL_CHANOP && oplevel != *last_oplevel) {
    /* if just op level changed: nothing to say in the "o" form */
    ent[pos++] = ':'; /* add a specifier */
    ircd_snprintf(0, num, sizeof(num), "%u", oplevel - *last_oplevel);
    memcpy(ent + pos, num, strlen(num));
    pos += strlen(num);
    *last_oplevel = oplevel;
  }
  ent[pos] = ento[poso] = '\0';
}

/* channel.h: next to its Net Rider caller (m_kick's are the others). */
void channel_kick_hidden(struct Channel *chptr, struct Client *source,
                         struct Client *victim, const char *comment)
{
  struct Membership *m;

  for (m = chptr->members; m; m = m->next_member)
    if (IsOwnLocalConn(m->user, victim))
      sendcmdto_one_event(source, CMD_KICK, m->user, 0, "%H %C :%s", chptr,
                          victim, comment);
}

/** Show here the Net Rider KICK of @a victim (@a member its membership),
 * under the event the caller armed: to the channel; or, for a member still
 * hidden (+D), to the victim's own local connections alone -- the user and
 * the session's devices (H9).  m_kick tells only the user itself.
 * @return 1 when the channel saw it (its row is stored), 0 when hidden. */
int channel_show_netrider_kick(struct Channel *chptr, struct Membership *member,
                               struct Client *victim)
{
  if (!member || !IsDelayedJoin(member)) {
    sendcmdto_channel_butserv_butone(&his, CMD_KICK, chptr, NULL, 0,
                                     "%H %C :Net Rider", chptr, victim);
    return 1;
  }
  channel_kick_hidden(chptr, &his, victim, "Net Rider");
  return 0;
}

/** Settle a key or password of ours that the lost timestamp cleared and
 * the winning BURST did not replace.
 *
 * A BURST made by the server it comes from carries that server's whole
 * channel, so one it does not carry, the winner does not have: ours stays
 * cleared, and our members and the other servers are told -- a server
 * behind us that keeps its own at a lost timestamp (an older build, a
 * stock server) hears of it only from us.
 *
 * The key is put back where the BURST does not say whether the winner has
 * one: a BURST passed on by another server may have lost it on the way (a
 * server that keeps its own at a lost timestamp where it sorts first, or
 * is the same, passes the BURST on without it), so ours stays, as that
 * server has it, and a server on the way that cleared it tells us; and a
 * key the BURST names and the parse refused (not clean) is one the winner
 * has and we cannot hold.  Kept, the key leaves the channel closed;
 * cleared, it would leave it open while the winner is keyed.
 *
 * An Apass or Upass is never put back.  A JOIN with either gives ops (the
 * Apass, channel manager too) past the key, invite-only, the limit and
 * bans, so one kept from the losing channel would let whoever holds it
 * take ops in the winning channel here.  Cleared where the winner has one,
 * it refuses a JOIN here until it is set again.  So ours stay cleared
 * also for a BURST passed on, for a password the parse refused, and when
 * we do not announce op-levels (a server sends such a link a BURST without
 * them, channel_modes(), so the BURST does not say whether the winner has
 * one), and our members are told.  The other servers are told only by the
 * server that got the BURST from the server that made it: one that gets it
 * passed on clears its own, and the server in front of it, if it clears
 * them too, has told every server already (each telling again would send
 * every server behind it a line per server in front).
 *
 * What is told names none of ours: "*".  A server removes whatever key
 * or password a forced MODE names (ours, a stock server's, services'),
 * and members are shown none (DEST_NOKEY).
 *
 * @param[in] mbuf The handler's modebuf, which tells our members.
 * @param[in,out] voided The modebuf that tells the other servers, made
 *   here (in @a voidbuf) when the handler has not made it yet.
 * @param[in] voidbuf Storage for it.
 * @param[in] cptr The link the BURST came in on.
 * @param[in] sptr The server that made the BURST.
 * @param[in] chptr The channel.
 * @param[in] burst_modes The BURST's mode string, or NULL for none.
 * @param[in,out] now The channel's key, Upass or Apass.
 * @param[in] lost Ours, from before the wipe-out.
 * @param[in] letter Its mode letter.
 * @param[in] mode Its MODE_ flag.
 */
static void burst_settle_lost(struct ModeBuf *mbuf, struct ModeBuf **voided,
                              struct ModeBuf *voidbuf, struct Client *cptr,
                              struct Client *sptr, struct Channel *chptr,
                              const char *burst_modes, char *now,
                              const char *lost, char letter, unsigned int mode)
{
  char *told;

  if (!*lost || *now)
    return; /* none of ours, or the winner's is set */
  if (mode == MODE_KEY
      && (cptr != sptr || (burst_modes && strchr(burst_modes, letter)))) {
    ircd_strncpy(now, lost, KEYLEN + 1);
    return;
  }
  /* each modebuf keeps a reference to what it is given and frees it */
  DupString(told, "*");
  modebuf_mode_string(mbuf, MODE_DEL | mode, told, 1);
  if (cptr != sptr)
    return; /* a password, passed on: the server in front tells the rest */
  if (!*voided)
    modebuf_init(*voided = voidbuf, &me, cptr, chptr, MODEBUF_DEST_SERVER);
  DupString(told, "*");
  modebuf_mode_string(*voided, MODE_DEL | mode, told, 1);
}

/*
 * ms_burst - server message handler
 *
 * --  by Run carlo@runaway.xs4all.nl  december 1995 till march 1997
 *
 * parv[0] = sender prefix
 * parv[1] = channel name
 * parv[2] = channel timestamp
 * The meaning of the following parv[]'s depend on their first character:
 * If parv[n] starts with a '+':
 * Net burst, additive modes
 *   parv[n] = <mode>
 *   parv[n+1] = <param> (optional)
 *   parv[n+2] = <param> (optional)
 * If parv[n] starts with a '%', then n will be parc-1:
 *   parv[n] = %<ban> <ban> <ban> ...
 * If parv[n] starts with another character:
 *   parv[n] = <nick>[:<mode>],<nick>[:<mode>],...
 *   where <mode> defines the mode and op-level
 *   for nick and all following nicks until the
 *   next <mode> field.
 *   Digits in the <mode> field have of two meanings:
 *   1) if it is the first field in this BURST message
 *      that contains digits, and/or when a 'v' is
 *      present in the <mode>:
 *      The absolute value of the op-level.
 *   2) if there are only digits in this field and
 *      it is not the first field with digits:
 *      An op-level increment relative to the previous
 *      op-level.
 *   First all modeless nicks must be emmitted,
 *   then all combinations of modes without ops
 *   (currently that is only 'v') followed by the same
 *   series but then with ops (currently 'o','ov').
 *
 * Example:
 * "A8 B #test 87654321 +ntkAl key secret 123 A8AAG,A8AAC:v,A8AAA:0,A8AAF:2,A8AAD,A8AAB:v1,A8AAE:1 :%ban1 ban2"
 *
 * <mode> list example:
 *
 * "xxx,sss:v,ttt,aaa:123,bbb,ccc:2,ddd,kkk:v2,lll:2,mmm"
 *
 * means
 *
 *  xxx		// first modeless nicks
 *  sss +v	// then opless nicks
 *  ttt +v	// no ":<mode>": everything stays the same
 *  aaa -123	// first field with digit: absolute value
 *  bbb -123
 *  ccc -125	// only digits, not first field: increment
 *  ddd -125
 *  kkk -2 +v	// field with a 'v': absolute value
 *  lll -4 +v	// only digits: increment
 *  mmm -4 +v
 *
 * Anti net.ride code.
 *
 * When the channel already exist, and its TS is larger than
 * the TS in the BURST message, then we cancel all existing modes.
 * If its is smaller then the received BURST message is ignored.
 * If it's equal, then the received modes are just added.
 *
 * BURST is also accepted outside a netburst now because it
 * is sent upstream as reaction to a DESTRUCT message.  For
 * these BURST messages it is possible that the listed channel
 * members are already joined.
 */
int ms_burst(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  struct ModeBuf modebuf, *mbuf = 0;
  struct ModeBuf voidbuf, *voided = 0;
  struct Channel *chptr;
  time_t timestamp;
  struct Membership *member;
  struct Ban *lp, **lp_p;
  unsigned int parse_flags = (MODE_PARSE_FORCE | MODE_PARSE_BURST);
  int param, banned = 0, excepted = 0;
  struct BurstRelay relay;
  struct NetRiderKick *riders = NULL;   /* this BURST's Net Rider KICKs */
  int nriders = 0, riders_max = 0;
  unsigned int wiped_exmode = 0;        /* our extended modes, at a TS loss */
  char lost_key[KEYLEN + 1] = "";       /* our key and passwords, at a TS loss */
  char lost_upass[KEYLEN + 1] = "";
  char lost_apass[KEYLEN + 1] = "";
  const char *burst_modes = NULL;       /* the BURST's mode string */
  int lost_persist = 0;                 /* our +z went at a TS loss */
  unsigned int wipe_exmode = ~0u;       /* the extended modes a TS loss takes */

  /* A channel's state from a server (its own, or relayed): a BURST from
   * a user would be applied and relayed with the user as its source. */
  if (!IsServer(sptr))
    return protocol_violation(sptr, "BURST from non-server %s", cli_name(sptr));

  if (parc < 3)
    return protocol_violation(sptr,"Too few parameters for BURST");

  if (!(chptr = get_channel(sptr, parv[1], CGT_CREATE)))
    return 0; /* can't create the channel? */

  timestamp = atoi(parv[2]);

  if (chptr->creationtime)	/* 0 for new (empty) channels,
                                   i.e. when this server just restarted. */
  {
    if (parc == 3)		/* Zannel BURST? */
    {
      /* An empty channel without +A set, will cause a BURST message
	 with exactly 3 parameters (because all modes have been reset).
	 If the timestamp on such channels is only a few seconds older
	 from our own, then we ignore this burst: we do not deop our
	 own side.
	 Likewise, we expect the other (empty) side to copy our timestamp
	 from our own BURST message, even though it is slightly larger.

	 The reason for this is to allow people to join an empty
	 non-A channel (a zannel) during a net.split, and not be
	 deopped when the net reconnects (with another zannel). When
	 someone joins a split zannel, their side increments the TS by one.
	 If they cycle a few times then we still don't have a reason to
	 deop them. Theoretically I see no reason not to accept ANY timestamp,
	 but to be sure, we only accept timestamps that are just a few
	 seconds off (one second for each time they cycled the channel). */

      /* Don't even deop users who cycled four times during the net.break. */
      if (timestamp < chptr->creationtime &&
          chptr->creationtime <= timestamp + 4 &&
	  chptr->users != 0)	/* Only do this when WE have users, so that
	  			   if we do this the BURST that we sent has
				   parc > 3 and the other side will use the
				   test below: */
	timestamp = chptr->creationtime; /* Do not deop our side. */
    }
    else if (chptr->creationtime < timestamp &&
             timestamp <= chptr->creationtime + 4 &&
	     chptr->users == 0)
    {
      /* If one side of the net.junction does the above
         timestamp = chptr->creationtime, then the other
	 side must do this: */
      time_t old_ts = chptr->creationtime;

      chptr->creationtime = timestamp;	/* Use the same TS on both sides. */
#ifdef USE_ROCKSDB
      history_recv_reset(chptr);	/* another TS: W5 Task 9 fix round 1, M6 */
#endif
      /* Our EMPTY channel takes the other side's later timestamp: from
       * here on it is the channel the other side made.  A relocation
       * tombstone bound to ours -- as its own channel, or as its target
       * -- does not follow it (m_rename.c). */
      relocate_channel_restamped(chptr, old_ts);
    }
    /* In more complex cases, we might still end up with a
       creationtime desync of a few seconds, but that should
       be synced automatically rather quickly (every JOIN
       caries a timestamp and will sync it; modes by users do
       not carry timestamps and are accepted regardless).
       Only when nobody joins the channel on the side with
       the oldest timestamp before a new net.break occurs
       precisely inbetween the desync, an unexpected bounce
       might happen on reconnect. */
  }

  if (!chptr->creationtime || chptr->creationtime > timestamp) {
    /* Before the kicks below, which can take the channel. */
    burst_judge_untold(chptr, parc, parv);
    /*
     * Kick local members if channel is +i or +k and our TS was larger
     * than the burst TS (anti net.ride). The modes hack is here because
     * we have to do this before mode_parse, as chptr may go away.
     */
    for (param = 3; param < parc; param++)
    {
      int check_modes, check_exmodes;
      if (parv[param][0] != '+')
        continue;
      check_modes = netride_modes(parc - param, parv + param, chptr->mode.key);
      check_exmodes = netride_exmodes(parc - param, parv + param, chptr->mode.key);
      if ((check_modes < 0) || (check_exmodes < 0))
      {
        if (chptr->users == 0)
          sub1_from_channel(chptr);
        return protocol_violation(sptr, "Invalid mode string in BURST");
      }
      else if (check_modes || check_exmodes)
      {
        /* Clear any outstanding rogue invites */
        mode_invite_clear(chptr);
        /* The winning +Z takes our plaintext devices out first, alone
         * (#165): it does not take their primaries.  No channel goes: a
         * device leaves only while a member that is neither a device
         * nor a zombie is in the channel. */
        if (check_exmodes & EXMODE_SSLONLY)
          sslonly_drop_plaintext_devices(chptr);
        /* Kick as netrider each local user the winning modes shut out
         * (netride_kicks()).  A bouncer session is kicked once, as its
         * primary: a device's alias membership is never kicked on its own
         * -- the primary's removal takes its devices out with it
         * (bounce_sync_alias_part()), and a KICK naming a device's numeric
         * is unknown to a legacy peer (bouncer-architecture #10).
         *
         * A kick can take other members with it (those devices; every
         * zombie, once only zombies are left) and can destroy the channel,
         * so no member is held across one: after each kick the walk looks
         * the channel up again and starts over from the head.  A local
         * member is removed at once (make_zombie()), so none is kicked
         * twice and each pass is shorter.
         *
         * Each KICK is one event, minted here: one msgid and one time for
         * the S2S KICK (@A, so every receiver delivers and stores it under
         * them), our members' line, the presence close and our row.  The
         * row waits until the channel has taken the BURST's TS and modes
         * (below): stored now it would carry the losing incarnation and be
         * pruned with it, and miss a +P the BURST brings. */
        member = chptr->members;
        while (member)
        {
          struct Client *victim = member->user;
          char msgid[64] = "";
          uint64_t ms = 0;
          int shown;

          if (!MyUser(victim) || IsZombie(member) || IsMemberAlias(member)
              || !netride_kicks(victim, check_modes, check_exmodes))
          {
            member = member->next_member;
            continue;
          }
          if (feature_bool(FEAT_MSGID)) {
            generate_msgid(msgid, sizeof(msgid));
            ms = history_event_time_ms(NULL);
            sendcmdto_set_s2s_tags(ms, msgid);
            sendcmdto_want_s2s_tags(1);
          }
          sendcmdto_serv_butone(&me, CMD_KICK, NULL, "%H %C :Net Rider", chptr, victim);
          if (msgid[0])
            sendcmdto_set_client_event(msgid, ms);
          shown = channel_show_netrider_kick(chptr, member, victim);
          sendcmdto_set_client_msgid(NULL);
          if (nriders == riders_max) {
            riders_max = riders_max ? 2 * riders_max : 8;
            riders = (struct NetRiderKick *)MyRealloc(riders,
                                                      riders_max * sizeof(*riders));
          }
          ircd_strncpy(riders[nriders].nick, cli_name(victim),
                       sizeof(riders[nriders].nick));
          ircd_strncpy(riders[nriders].msgid, msgid, sizeof(riders[nriders].msgid));
          riders[nriders].ms = ms;
          /* The storage gate as the channel was at this KICK, the rider
           * still counted (its departure can take the channel's last
           * authenticated member); +P is checked again at the store. */
          riders[nriders].wanted = shown && channel_store_wanted(chptr, 1);
          nriders++;
          /* The victim's presence closes at the KICK's own time. */
          presence_set_event_time(msgid[0] ? presence_event_time(msgid, ms) : 0);
          make_zombie(member, victim, &me, &me, chptr);
          presence_set_event_time(0);
          /* Looked up by the BURST's own name: chptr may be gone. */
          if (!(chptr = FindChannel(parv[1])))
            break;
          member = chptr->members;
        }
      }
      break;
    }

    /* If the channel had only locals, it went away by now. */
    if (!(chptr = get_channel(sptr, parv[1], CGT_CREATE))) {
      MyFree(riders);
      return 0; /* can't create the channel? */
    }
  }

  /* turn off burst joined flag */
  for (member = chptr->members; member; member = member->next_member)
    member->status &= ~(CHFL_BURST_JOINED | CHFL_BURST_ALREADY_OPPED
                        | CHFL_BURST_ALREADY_HALFOPPED
                        | CHFL_BURST_ALREADY_VOICED);

  if (!chptr->creationtime) /* mark channel as created during BURST */
    chptr->mode.mode |= MODE_BURSTADDED;

  /* new channel or an older one */
  if (!chptr->creationtime || chptr->creationtime > timestamp) {
#ifdef USE_ROCKSDB
    /* Our incarnation lost: the rows we stored for it are not the
     * surviving channel's history (a channel recreated behind a split;
     * 2026-09-08).  Prune them now, while we still know which
     * creationtime they carry. */
    if (chptr->creationtime)
      history_purge_incarnation(chptr->chname, chptr->creationtime);
    /* What this server received was the losing incarnation's traffic,
     * never the surviving side's: its receive windows go too, and one
     * still open (local members stay) restarts now (W5 Task 9).  A channel
     * new here takes an older TS as well: a record left by an earlier
     * incarnation of the name says nothing about this one (fix round 1,
     * M6).
     * Every restart lands here for every channel it held (Ruling R34):
     * a channel the restart restored (a held ghost's) is recreated at boot
     * time and loses this burst, any other is new here; so the windows
     * from before a server's last restart are gone after its first burst,
     * and scrollback wholly before that restart always federates.
     * Accepted; keeping them needs an incarnation stamp on the record. */
    history_recv_reset(chptr);
#endif
    /* +z is taken only from a BURST that could set it again: mode_parse()
     * takes +z from a server only while that server is in its netburst,
     * or from services.  Every server a netburst's BURST reaches, directly
     * or relayed, has its source in its netburst, so the winner's +z comes
     * back below; a BURST sent outside a netburst (the bouncer's mode
     * BURST) cannot set it, and our +z is left as it is, as it always was.
     * Whether +z held the channel open is noted before a relocation
     * tombstone's record takes its own +z off (just below): a channel left
     * empty without it then needs a destruct event, once the BURST is
     * taken in. */
    if (!IsBurst(sptr) && !IsService(sptr))
      wipe_exmode &= ~EXMODE_PERSIST;
    lost_persist = !!(chptr->mode.exmode & wipe_exmode & EXMODE_PERSIST);
    /* Our channel of this name lost: a relocation tombstone held for it
     * is over (its record, its +z and its redirect). */
    if (chptr->creationtime)
      relocate_tombstone_ts_lost(chptr);
    /* Its metadata goes with its modes and topic (owner, 2026-11-24): the
     * winner's rows follow its BURST, stamped.  A channel new here has
     * none to lose, and a +R channel's stored rows from before it last
     * emptied here are kept for the winner's +R to load. */
    if (chptr->creationtime)
      channel_metadata_ts_lost(chptr);
    chptr->creationtime = timestamp;

    /* What this BURST changes here is shown to our members, and never
     * stored: every server the BURST reaches makes lines of its own for
     * it, each under a msgid of its own, and history then held one copy
     * per server, which federation showed side by side (prod #gamedev,
     * 2026-12-23).  A netjoin's JOINs were never stored either.  A change
     * made behind the split is stored once, as its maker's event, where
     * it was made; a losing copy's history goes just above. */
    modebuf_init(mbuf = &modebuf, &me, cptr, chptr,
		 MODEBUF_DEST_CHANNEL | MODEBUF_DEST_NOKEY
		 | MODEBUF_DEST_NOHISTORY);
    modebuf_mode(mbuf, MODE_DEL | chptr->mode.mode); /* wipeout modes */
    chptr->mode.mode &= MODE_BURSTADDED | MODE_WASDELJOINS;
    /* The extended modes go with the rest (#168): the BURST's mode string
     * sets the winner's again, every one of them (channel_modes() bursts
     * them all).  Kept, they were the loser's on top of the winner's here
     * and nowhere else, and the next netjoin at equal timestamps spread
     * them.  Like the classic modes, they are wiped here and on every
     * other server the BURST reaches, each of which finds its own copy
     * younger: nothing is sent to any server for it. */
    wiped_exmode = chptr->mode.exmode & wipe_exmode;
    modebuf_exmode(mbuf, MODE_DEL | wiped_exmode);
    chptr->mode.exmode &= ~wiped_exmode;

    /* wipeout any limit and keys that are set */
    parse_flags |= (MODE_PARSE_SET | MODE_PARSE_WIPEOUT);

    /* The key and the two passwords go with the rest (doc/p10.txt): each
     * is enforced straight off its string, so it is cleared here, and the
     * BURST's mode string sets the winner's whatever they sort (the rule
     * for two channels of one timestamp finds nothing to compare).  Ours
     * are kept for burst_settle_lost(), once the BURST is relayed.  The
     * Net Rider pass above has judged our members by them already. */
    ircd_strncpy(lost_key, chptr->mode.key, sizeof(lost_key));
    ircd_strncpy(lost_upass, chptr->mode.upass, sizeof(lost_upass));
    ircd_strncpy(lost_apass, chptr->mode.apass, sizeof(lost_apass));
    *chptr->mode.key = *chptr->mode.upass = *chptr->mode.apass = '\0';

    /* mark bans for wipeout */
    for (lp = chptr->banlist; lp; lp = lp->next)
      lp->flags |= BAN_BURST_WIPEOUT;

    /* mark ban exceptions for wipeout */
    for (lp = chptr->exceptlist; lp; lp = lp->next)
      lp->flags |= BAN_BURST_WIPEOUT;

    /* clear topic set by netrider (if set) */
    if (*chptr->topic) {
      *chptr->topic = '\0';
      *chptr->topic_nick = '\0';
      chptr->topic_time = 0;
      sendcmdto_channel_butserv_butone(&his, CMD_TOPIC, chptr, NULL, 0,
                                       "%H :%s", chptr, chptr->topic);
    }
  } else if (chptr->creationtime == timestamp) {
    /* Shown and not stored, as above. */
    modebuf_init(mbuf = &modebuf, &me, cptr, chptr,
		 MODEBUF_DEST_CHANNEL | MODEBUF_DEST_NOKEY
		 | MODEBUF_DEST_NOHISTORY);

    parse_flags |= MODE_PARSE_SET; /* set new modes */
  }

  /* Our channel won (the incoming one is younger): the channel rows this
   * link sends after this BURST are the loser's, and are dropped
   * (metadata_burst_lost()).  Any other outcome clears the mark. */
  metadata_burst_mark(cptr, chptr,
                      chptr->creationtime && chptr->creationtime < timestamp);

  burst_relay_init(&relay, sptr, cptr, chptr);

  param = 3; /* parse parameters */
  while (param < parc) {
    switch (*parv[param]) {
    case '+': /* parameter introduces a mode string */
      burst_modes = parv[param];
      param += mode_parse(mbuf, cptr, sptr, chptr, parc - param,
			  parv + param, parse_flags, NULL);
      if (parse_flags & MODE_PARSE_SET)
        burst_relay_modes(&relay, mbuf);
      break;

    case '%': /* parameter contains bans */
      if (parse_flags & MODE_PARSE_SET) {
	char *banlist = parv[param] + 1, *p = 0, *ban;
	struct Ban *newban;
        int excepts = 0;

	for (ban = ircd_strtok(&p, banlist, " "); ban;
	     ban = ircd_strtok(&p, 0, " ")) {
          if ((*ban == '~') && (ban[1] == '\0')) {
            excepts = 1;
            continue;
          }

          ban = collapse(pretty_extmask(ban));

          if (!ban)
            continue;

	    /*
	     * Yeah, we should probably do this elsewhere, and make it better
	     * and more general; this will hold until we get there, though.
	     * I dislike the current add_banid API... -Kev
	     *
	     * I wish there were a better algo. for this than the n^2 one
	     * shown below *sigh*
	     */
	  for (lp = (excepts ? chptr->exceptlist : chptr->banlist); lp; lp = lp->next) {
	    if (!ircd_strcmp(lp->banstr, ban)) {
	      ban = 0; /* don't add ban */
	      lp->flags &= ~BAN_BURST_WIPEOUT; /* not wiping out */
	      break; /* new ban already existed; don't even repropagate */
	    } else if (!(lp->flags & BAN_BURST_WIPEOUT) &&
		       !mmatch(lp->banstr, ban)) {
	      ban = 0; /* don't add ban unless wiping out bans */
	      break; /* new ban is encompassed by an existing one; drop */
	    } else if (!mmatch(ban, lp->banstr))
	      lp->flags |= BAN_OVERLAPPED; /* remove overlapping ban */

	    if (!lp->next)
	      break;
	  }

	  if (ban) { /* add the new ban to the end of the list */
	    /* Relay it: a ban that does not fit the line goes on the next. */
	    burst_relay_ban(&relay, ban, excepts);
	    banned = 1;
	    if (excepts)
	      excepted = 1;

	    newban = make_ban(ban); /* create new ban */
            strcpy(newban->who, "*");
	    newban->when = TStime();
	    newban->flags |= BAN_BURSTED;
	    newban->next = 0;
	    if (lp)
	      lp->next = newban; /* link it in */
	    else
              if (excepts)
                chptr->exceptlist = newban;
              else
                chptr->banlist = newban;
	  }
	}
      } 
      param++; /* look at next param */
      break;

    default: /* parameter contains clients */
      {
	struct Client *acptr;
	char *nicklist = parv[param], *p = 0, *nick, *ptr;
	int current_mode, last_mode, base_mode;
	int oplevel = -1;	/* Mark first field with digits: means the same as 'o' (but with level). */
	int last_oplevel = 0;
	int level;		/* what the member gets */
	struct Membership* member;

        base_mode = CHFL_DEOPPED | CHFL_BURST_JOINED;
        if (chptr->mode.mode & MODE_DELJOINS)
            base_mode |= CHFL_DELAYED;
        current_mode = last_mode = base_mode;

	/* Each list starts with no mode, so it is relayed on a line of its own. */
	if (relay.nickpos)
	  burst_relay_send(&relay);

	for (nick = ircd_strtok(&p, nicklist, ","); nick;
	     nick = ircd_strtok(&p, 0, ",")) {

	  if ((ptr = strchr(nick, ':'))) { /* new flags; deal */
	    *ptr++ = '\0';

	    if (parse_flags & MODE_PARSE_SET) {
	      int current_mode_needs_reset;
	      for (current_mode_needs_reset = 1; *ptr; ptr++) {
		if (*ptr == 'o') { /* has oper status */
		  /*
		   * An 'o' is pre-oplevel protocol, so this is only for
		   * backwards compatibility.  Give them an op-level of
		   * MAXOPLEVEL so everyone can deop them.
		   */
		  oplevel = MAXOPLEVEL;
		  if (current_mode_needs_reset) {
		    current_mode = base_mode;
		    current_mode_needs_reset = 0;
		  }
		  current_mode = (current_mode & ~(CHFL_DEOPPED | CHFL_DELAYED)) | CHFL_CHANOP;
                  /*
                   * Older servers may send XXYYY:ov, in which case we
                   * do not want to use the code for 'v' below.
                   */
                  if (ptr[1] == 'h') {
                    current_mode |= CHFL_HALFOP;
                    ptr++;
                  }
                  if (ptr[1] == 'v') {
                    current_mode |= CHFL_VOICE;
                    ptr++;
                  }
		}
                else if (*ptr == 'h') { /* has halfop status */
                  if (current_mode_needs_reset) {
                    current_mode = base_mode;
                    current_mode_needs_reset = 0;
                  }
                  current_mode = (current_mode & ~CHFL_DELAYED) | CHFL_HALFOP;
                  oplevel = -1; /* subsequent digits are an absolute op-level value. */

                  if (ptr[1] == 'v') {
                    current_mode |= CHFL_VOICE;
                    ptr++;
                  }
                }
		else if (*ptr == 'v') { /* has voice status */
		  if (current_mode_needs_reset) {
                    current_mode = base_mode;
		    current_mode_needs_reset = 0;
		  }
		  current_mode = (current_mode & ~CHFL_DELAYED) | CHFL_VOICE;
		  oplevel = -1;	/* subsequent digits are an absolute op-level value. */
                }
		else if (IsDigit(*ptr)) {
		  int level_increment = 0;
		  if (oplevel == -1) { /* op-level is absolute value? */
		    if (current_mode_needs_reset) {
		      current_mode = base_mode;
		      current_mode_needs_reset = 0;
		    }
		    oplevel = 0;
		  }
		  current_mode = (current_mode & ~(CHFL_DEOPPED | CHFL_DELAYED)) | CHFL_CHANOP;
		  do {
		    if (level_increment <= MAXOPLEVEL)
		      level_increment = 10 * level_increment + *ptr - '0';
		  } while (IsDigit(*++ptr));
		  --ptr;
		  oplevel += level_increment;
                  if (oplevel > MAXOPLEVEL) {
                    protocol_violation(sptr, "Invalid cumulative oplevel %u during burst", oplevel);
                    oplevel = MAXOPLEVEL;
                    break;
                  }
		}
		else { /* I don't recognize that flag */
		  protocol_violation(sptr, "Invalid flag '%c' in nick part of burst", *ptr);
		  break; /* so stop processing */
		}
	      }
	    }
	  }

	  if (!(acptr = findNUser(nick)) || cli_from(acptr) != cptr)
	    continue; /* ignore this client */

	  /* "5h": the level is not known, so it is the weakest.  oplevel stays
	   * as it is: the next digits are still an absolute value. */
	  level = oplevel;
	  if (level == -1 && (current_mode & CHFL_CHANOP))
	    level = MAXOPLEVEL;

	  /* A receiver adds a level to the one before it, unless a "v" or "h"
	   * comes first: a lower one goes on a line of its own. */
	  if ((current_mode & CHFL_CHANOP) && level < last_oplevel
	      && (current_mode == last_mode
	          || !(current_mode & (CHFL_HALFOP | CHFL_VOICE)))) {
	    burst_relay_send(&relay);
	    last_mode = base_mode;
	    last_oplevel = 0;
	  }

	  /* Relay the member.  One that does not fit the line goes on the
	   * next, and states its mode there: a receiver reads each line's
	   * mode fields from scratch. */
	  {
	    char ent[BURST_ENTRY_LEN], ento[BURST_ENTRY_LEN];
	    int entry_mode = last_mode, entry_oplevel = last_oplevel;

	    burst_member_entry(ent, ento, !relay.nickpos, nick, current_mode,
	                       level, &entry_mode, &entry_oplevel);
	    if (burst_relay_need(&relay, IRCD_MAX(strlen(ent), strlen(ento)))) {
	      entry_mode = base_mode;
	      entry_oplevel = 0;
	      burst_member_entry(ent, ento, 1, nick, current_mode, level,
	                         &entry_mode, &entry_oplevel);
	    }
	    burst_relay_member(&relay, ent, ento);
	    last_mode = entry_mode;
	    last_oplevel = entry_oplevel;
	  }

	  if (!(member = find_member_link(chptr, acptr)))
	  {
	    add_user_to_channel(chptr, acptr, current_mode, level);
            if (!(current_mode & CHFL_DELAYED)) {
              char burst_msgid[64] = "";
              if (feature_bool(FEAT_MSGID)) {
                generate_msgid(burst_msgid, sizeof(burst_msgid));
                /* its own time, the msgid's mint time */
                sendcmdto_set_client_event(burst_msgid, history_event_time_ms(NULL));
              }
              sendcmdto_channel_capab_butserv_butone(acptr, CMD_JOIN, chptr, NULL, 0,
                                                     CAP_NONE, CAP_EXTJOIN, "%H", chptr);
              sendcmdto_channel_capab_butserv_butone(acptr, CMD_JOIN, chptr, NULL, 0,
                                                     CAP_EXTJOIN, CAP_NONE, "%H %s :%s",
                                                     chptr, IsAccount(acptr) ? cli_account(acptr) : "*",
                                                     cli_info(acptr));
              if (cli_user(acptr)->away) {
                const char *away = cli_user(acptr)->away;

                /* The AWAY is an event of its own: it gets its own msgid,
                 * not the JOIN's, and its time from the same clock the
                 * JOIN's comes from, so it never sorts before it. */
                if (burst_msgid[0]) {
                  generate_msgid(burst_msgid, sizeof(burst_msgid));
                  sendcmdto_set_client_event(burst_msgid,
                                             history_event_time_ms(NULL));
                }
                /* The pre-away star as a star to draft/pre-away clients
                 * and as the configured text to the rest, as
                 * away_notify_channel() does (which skips chghost
                 * clients, as its callers need; a netjoin skips no one). */
                if (away[0] == '*' && away[1] == '\0') {
                  sendcmdto_set_extra_withcap(CAP_DRAFT_PREAWAY);
                  sendcmdto_channel_capab_butserv_butone(acptr, CMD_AWAY, chptr, NULL, 0,
                                                         CAP_AWAYNOTIFY, CAP_NONE, ":*");
                  sendcmdto_channel_capab_butserv_butone(acptr, CMD_AWAY, chptr, NULL, 0,
                                                         CAP_AWAYNOTIFY, CAP_DRAFT_PREAWAY,
                                                         ":%s", away_text_for(NULL, away));
                } else
                  sendcmdto_channel_capab_butserv_butone(acptr, CMD_AWAY, chptr, NULL, 0,
                                                         CAP_AWAYNOTIFY, CAP_NONE, ":%s", away);
              }
              sendcmdto_set_client_msgid(NULL);
            }
	  }
	  else
	  {
	    /* The member was already joined (either by CREATE or JOIN).
	       Remember the current mode. */
	    if (member->status & CHFL_CHANOP)
	      member->status |= CHFL_BURST_ALREADY_OPPED;
            if (member->status & CHFL_HALFOP)
              member->status |= CHFL_BURST_ALREADY_HALFOPPED;
	    if (member->status & CHFL_VOICE)
	      member->status |= CHFL_BURST_ALREADY_VOICED;
	    /* Our channel lost to the burst's older one: every status our
	     * side gave is void.  The wipe-out below takes it from the
	     * members the burst does not name.  A member it names can hold
	     * one from our side as well -- a client of the burst's side
	     * that a swap made a member here, with the status of the device
	     * of ours it took the membership from
	     * (bounce_demote_live_primary_to_alias()) -- and keeps only what
	     * the burst itself gives it.  Nothing is said of it here: a
	     * change put in the modebuf before the BURST is relayed can
	     * flush it, and the relayed line would go out without the
	     * winner's modes (burst_relay_modes()).  The pass after the
	     * relay tells it, from the status remembered just above. */
	    if (parse_flags & MODE_PARSE_WIPEOUT) {
	      unsigned int lost = member->status & ~current_mode
	                          & (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE);

	      member->status &= ~(lost | CHFL_CHANNEL_MANAGER);
	      if (lost & CHFL_CHANOP)
	        member->status |= CHFL_DEOPPED;
	      /* Its own server has said the membership itself: nothing of
	       * it is left to tell that server or to judge
	       * (bounce_settle_untold_channels()). */
	      member->status &= ~CHFL_UNTOLD_MARKS;
	    } else if (member->status & CHFL_UNTOLD) {
	      /* A BURST that did not lose names it.  After a loss (a later
	       * line of the winning BURST): its own server has said the
	       * membership, and the loss took what we gave it -- nothing is
	       * left.  Else the status earned here stands and is unknown
	       * over there: still to be told, but the client is in the
	       * channel on that side by that server's own word, and is
	       * never kicked from here. */
	      if (member->status & CHFL_UNTOLD_JUDGED)
	        member->status &= ~CHFL_UNTOLD_MARKS;
	      else
	        member->status |= CHFL_UNTOLD_NAMED;
	    }
	    /* Synchronize with the burst. */
	    member->status |= CHFL_BURST_JOINED | (current_mode & (CHFL_CHANOP|CHFL_HALFOP|CHFL_VOICE));
	    SetOpLevel(member, level);
	  }
	}
      }
      param++;
      break;
    } /* switch (*parv[param]) */
  } /* while (param < parc) */

  /* A +H or +P the TS loss took re-decides the receive window (R43), once
   * the winner's are back: mode_parse() saw only what the BURST set. */
  if (wiped_exmode)
    channel_store_modes_changed(chptr, wiped_exmode);

  /* A channel the TS loss took +z off, which the winner's modes, applied
   * by now, do not hold open either, gets what a -z gets in mode_parse():
   * when nobody is in it, a destruct event.  Left as it was, nothing would
   * ever remove it.  A member joining in the meantime cancels it. */
  if (lost_persist && !(chptr->mode.exmode & EXMODE_PERSIST) && chptr->users == 0)
    schedule_destruct_event_1m(chptr);

  /* The Net Rider KICKs (made only when our TS lost), stored now: under
   * the surviving incarnation, taken above, and after the BURST's modes
   * are applied, so channel_store_kick() sees the winning side's +P and
   * not ours (the TS loss wiped our extended modes). */
#ifdef USE_ROCKSDB
  {
    int nr;
    for (nr = 0; nr < nriders; nr++)
      channel_store_kick(&his, chptr, riders[nr].nick, "Net Rider",
                         riders[nr].msgid[0] ? riders[nr].msgid : NULL,
                         riders[nr].ms, riders[nr].wanted);
  }
#endif
  MyFree(riders);

  /* Send the relay's last line (its only one, unless it was split; an
   * empty BURST is relayed as one). */
  if (parse_flags & MODE_PARSE_SET)
    burst_relay_modes(&relay, mbuf);
  if (!burst_relay_empty(&relay) || !relay.lines)
    burst_relay_send(&relay);

  if (parse_flags & MODE_PARSE_WIPEOUT || banned)
    mode_ban_invalidate(chptr);
  if (parse_flags & MODE_PARSE_WIPEOUT || excepted)
    mode_except_invalidate(chptr);

  if (parse_flags & MODE_PARSE_SET) { /* any modes changed? */
    /* Our key and passwords that the BURST did not replace (cleared at
     * the wipe-out above).  Before the members: the modebuf that tells
     * the other servers is the one their status changes go in. */
    if (parse_flags & MODE_PARSE_WIPEOUT) {
      burst_settle_lost(mbuf, &voided, &voidbuf, cptr, sptr, chptr,
                        burst_modes, chptr->mode.key, lost_key, 'k',
                        MODE_KEY);
      burst_settle_lost(mbuf, &voided, &voidbuf, cptr, sptr, chptr,
                        burst_modes, chptr->mode.upass, lost_upass,
                        'U', MODE_UPASS);
      burst_settle_lost(mbuf, &voided, &voidbuf, cptr, sptr, chptr,
                        burst_modes, chptr->mode.apass, lost_apass,
                        'A', MODE_APASS);
    }
    /* first deal with channel members */
    for (member = chptr->members; member; member = member->next_member) {
      if (member->status & CHFL_BURST_JOINED) { /* joined during burst */
	if ((member->status & CHFL_CHANOP) && !(member->status & CHFL_BURST_ALREADY_OPPED))
	  modebuf_mode_client(mbuf, MODE_ADD | CHFL_CHANOP, member->user, OpLevel(member));
        if ((member->status & CHFL_HALFOP) && !(member->status & CHFL_BURST_ALREADY_HALFOPPED))
          modebuf_mode_client(mbuf, MODE_ADD | CHFL_HALFOP, member->user, OpLevel(member));
	if ((member->status & CHFL_VOICE) && !(member->status & CHFL_BURST_ALREADY_VOICED))
	  modebuf_mode_client(mbuf, MODE_ADD | CHFL_VOICE, member->user, OpLevel(member));
	/* What the lost timestamp took from a member the BURST names
	 * (the member loop above).  Our members are told, as the
	 * wipe-out below tells them of the members it does not name.
	 * So is every server but the BURST's own, in a line of its
	 * own behind the relayed BURST: a server that keeps a named
	 * member's status at a lost timestamp would go on showing one
	 * the winning channel never gave.  Of a device's membership
	 * nobody is told: everyone sees the primary alone. */
	if ((parse_flags & MODE_PARSE_WIPEOUT) && !IsMemberAlias(member)) {
	  static const struct { unsigned int had, has; } st[] = {
	    { CHFL_BURST_ALREADY_OPPED, CHFL_CHANOP },
	    { CHFL_BURST_ALREADY_HALFOPPED, CHFL_HALFOP },
	    { CHFL_BURST_ALREADY_VOICED, CHFL_VOICE },
	  };
	  unsigned int i;

	  for (i = 0; i < sizeof(st) / sizeof(st[0]); i++) {
	    if (!(member->status & st[i].had) || (member->status & st[i].has))
	      continue;
	    modebuf_mode_client(mbuf, MODE_DEL | st[i].has, member->user,
	                        OpLevel(member));
	    if (!voided)
	      modebuf_init(voided = &voidbuf, &me, cptr, chptr,
	                   MODEBUF_DEST_SERVER);
	    /* a removal carries no op level */
	    modebuf_mode_client(voided, MODE_DEL | st[i].has, member->user,
	                        MAXOPLEVEL + 1);
	  }
	}
      } else if (parse_flags & MODE_PARSE_WIPEOUT) { /* wipeout old ops */
	if (!IsMemberAlias(member)) {
	  if (member->status & CHFL_CHANOP)
	    modebuf_mode_client(mbuf, MODE_DEL | CHFL_CHANOP, member->user, OpLevel(member));
	  if (member->status & CHFL_HALFOP)
	    modebuf_mode_client(mbuf, MODE_DEL | CHFL_HALFOP, member->user, OpLevel(member));
	  if (member->status & CHFL_VOICE)
	    modebuf_mode_client(mbuf, MODE_DEL | CHFL_VOICE, member->user, OpLevel(member));
	}
	member->status = (member->status
                          & ~(CHFL_CHANNEL_MANAGER | CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE))
			 | CHFL_DEOPPED;
      }
    }
    if (voided)
      modebuf_flush(voided);

    /* Now deal with channel bans */
    lp_p = &chptr->banlist;
    while (*lp_p) {
      lp = *lp_p;

      /* remove ban from channel */
      if (lp->flags & (BAN_OVERLAPPED | BAN_BURST_WIPEOUT)) {
        char *bandup;
        DupString(bandup, lp->banstr);
	modebuf_mode_string(mbuf, MODE_DEL | MODE_BAN,
			    bandup, 1);
	*lp_p = lp->next; /* clip out of list */
        free_ban(lp);
	continue;
      } else if (lp->flags & BAN_BURSTED) /* add ban to channel */
	modebuf_mode_string(mbuf, MODE_ADD | MODE_BAN,
			    lp->banstr, 0); /* don't free banstr */

      lp->flags &= BAN_IPMASK | BAN_EXTENDED; /* reset the flag */
      lp_p = &(*lp_p)->next;
    }

    /* Now deal with channel ban exceptions */
    lp_p = &chptr->exceptlist;
    while (*lp_p) {
      lp = *lp_p;

      /* remove ban exceptionfrom channel */
      if (lp->flags & (BAN_OVERLAPPED | BAN_BURST_WIPEOUT)) {
        char *bandup;
        DupString(bandup, lp->banstr);
        modebuf_mode_string(mbuf, MODE_DEL | MODE_EXCEPT,
                            bandup, 1);
        *lp_p = lp->next; /* clip out of list */
        free_ban(lp);
        continue;
      } else if (lp->flags & BAN_BURSTED) /* add ban to channel */
        modebuf_mode_string(mbuf, MODE_ADD | MODE_EXCEPT,
                            lp->banstr, 0); /* don't free banstr */

      lp->flags &= BAN_IPMASK | BAN_EXTENDED; /* reset the flag */
      lp_p = &(*lp_p)->next;
    }
  }

  /* A +Z the TS loss took, which the winner's modes, applied by now, did
   * not bring back, returns the session devices it kept out (#165):
   * mode_parse() saw only what the BURST set.  With every status settled,
   * before the members are told.  (A +Z the winner brings is
   * mode_parse()'s, and the Net Rider pass's above.) */
  if (wiped_exmode & EXMODE_SSLONLY)
    sslonly_mode_changed(chptr, wiped_exmode, NULL, 0);

  {
    int ret = mbuf ? modebuf_flush(mbuf) : 0;

    /* A relocation tombstone keeps its form through a merge, and one
     * that was waiting for this channel's BURST gets its channel. */
    relocate_tombstone_burst_done(chptr);
    return ret;
  }
}
