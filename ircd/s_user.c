/*
 * IRC - Internet Relay Chat, ircd/s_user.c (formerly ircd/s_msg.c)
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
 */
/** @file
 * @brief Miscellaneous user-related helper functions.
 * @version $Id: s_user.c 1919 2009-07-31 02:04:15Z entrope $
 */
#include "config.h"
#include "account_id.h"

#include "s_user.h"
#include "chathistory.h"
#include "webpush.h"
#include "bouncer_session.h"
#include "bouncer_rebind_auth.h"
#include "history.h"
#include "history_trim_codec.h"
#include "capab.h"
#include "IPcheck.h"
#include "channel.h"
#include "chathistory_presence.h"
#include "class.h"
#include "fakelag.h"
#include "authtoken.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_chattr.h"
#include "ircd_cloaking.h"
#include "forwarded_label.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_relay.h"
#include "ircd_string.h"
#include "list.h"
#include "mark.h"
#include "match.h"
#include "metadata.h"
#include "metadata_sync.h"
#include "motd.h"
#include "msg.h"
#include "msgq.h"
#include "nick_delay.h"
#include "numeric.h"
#include "numnicks.h"
#include "parse.h"
#include "querycmds.h"
#include "replay.h"
#include "random.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_serv.h" /* max_client_count */
#include "send.h"
#include "shun.h"
#include "ssl.h"
#include "struct.h"
#include "supported.h"
#include "sys.h"
#include "userload.h"
#include "version.h"
#include "watch.h"
#include "whowas.h"

#include "handlers.h" /* m_motd and m_lusers */

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

/** Count of allocated User structures. */
static int userCount = 0;

/** Makes sure that \a cptr has a User information block.
 * If cli_user(cptr) != NULL, does nothing.
 * @param[in] cptr Client to attach User struct to.
 * @return User struct associated with \a cptr.
 */
struct User *make_user(struct Client *cptr)
{
  assert(0 != cptr);

  if (!cli_user(cptr)) {
    cli_user(cptr) = (struct User*) MyMalloc(sizeof(struct User));
    assert(0 != cli_user(cptr));

    /* All variables are 0 by default */
    memset(cli_user(cptr), 0, sizeof(struct User));
    ++userCount;
    cli_user(cptr)->refcnt = 1;
  }
  return cli_user(cptr);
}

/** Dereference \a user.
 * User structures are reference-counted; if the refcount of \a user
 * becomes zero, free it.
 * @param[in] user User to dereference.
 */
void free_user(struct User* user)
{
  assert(0 != user);
  assert(0 < user->refcnt);

  if (--user->refcnt == 0) {
    if (user->away)
      MyFree(user->away);
    if (user->own_away_msg)
      MyFree(user->own_away_msg);
    if (user->own_away_ev)
      MyFree(user->own_away_ev);
    if (user->opername)
      MyFree(user->opername);
    /*
     * sanity check
     */
    assert(0 == user->joined);
    assert(0 == user->invited);
    assert(0 == user->channel);

    MyFree(user);
    assert(userCount>0);
    --userCount;
  }
}

/** Free what a user holds besides its channels: its pending INVITEs, its
 * SILENCE list and its MARKs.
 *
 * remove_client_from_list() calls this for every client with a User, just
 * before free_user(), so no exit path leaves them behind.  The normal
 * branch of exit_one_client() frees them itself (this then finds the lists
 * empty); its bouncer branches (an alias, a held ghost) return before that.
 * A held ghost keeps its live face's INVITEs and, being MyConnect, is
 * invited while it is held: its KILL, a collision or an X3 GHOST then
 * failed free_user()'s assert(0 == user->invited) and aborted the server
 * (without asserts, the channel's invite list kept the freed client and
 * destruct_channel() read it).
 *
 * Call it after the client has left its channels.  An INVITE's channel is
 * still valid then: destruct_channel() deletes a channel's invites before
 * it frees the channel.  Local frees only; nothing is sent.
 *
 * @param[in] cptr Client whose lists are freed.
 */
void free_user_lists(struct Client *cptr)
{
  struct SLink *lp;
  struct Ban *bp;

  assert(0 != cptr);
  assert(0 != cli_user(cptr));

  while ((lp = cli_user(cptr)->invited))
    del_invite(cptr, lp->value.chptr);

  while ((bp = cli_user(cptr)->silence)) {
    cli_user(cptr)->silence = bp->next;
    free_ban(bp);
  }

  del_marks(cptr);
}

/** Find number of User structs allocated and memory used by them.
 * @param[out] count_out Receives number of User structs allocated.
 * @param[out] bytes_out Receives number of bytes used by User structs.
 */
void user_count_memory(size_t* count_out, size_t* bytes_out)
{
  assert(0 != count_out);
  assert(0 != bytes_out);
  *count_out = userCount;
  *bytes_out = userCount * sizeof(struct User);
}


/** Find the next client (starting at \a next) with a name that matches \a ch.
 * Normal usage loop is:
 * for (x = client; x = next_client(x,mask); x = x->next)
 *     HandleMatchingClient;
 *
 * @param[in] next First client to check.
 * @param[in] ch Name mask to check against.
 * @return Next matching client found, or NULL if none.
 */
struct Client *next_client(struct Client *next, const char* ch)
{
  struct Client *tmp = next;

  if (!tmp)
    return NULL;

  next = FindClient(ch);
  next = next ? next : tmp;
  if (cli_prev(tmp) == next)
    return NULL;
  if (next != tmp)
    return next;
  for (; next; next = cli_next(next))
    if (!match(ch, cli_name(next)))
      break;
  return next;
}

/** A command forwarded on for another server's user (we are a hop on
 * its way) keeps the compact msgid it arrived with: the asker's server
 * matches the replies to the command by it, and the destination echoes
 * the msgid of the line it receives (reply_tags()).  Without it a
 * command over two fork hops reached its destination untagged, and its
 * replies came back with no msgid.  Only the line being handled is
 * relayed (its link's stash is current); send.c drops the tag toward a
 * legacy peer, as for any line.
 * @param[in] from The command's source, a remote user (anything else is
 *   left alone). */
static void hunt_relay_msgid(struct Client *from)
{
  struct Client *link;

  if (MyConnect(from) || !IsUser(from) || !feature_bool(FEAT_P10_MESSAGE_TAGS))
    return;
  link = cli_from(from);
  if (!sendcmdto_stash_is_current(link) || !cli_s2s_msgid(link)[0])
    return;
  sendcmdto_set_s2s_tags(cli_s2s_time_ms(link), cli_s2s_msgid(link));
}

/** Find the destination server for a command, and forward it if that is not us.
 *
 * \a server may be a nickname, server name, server mask (if \a from
 * is a local user) or server numnick (if \a is a server or remote
 * user).
 *
 * @param[in] from Client that sent the command to us.
 * @param[in] cmd Long-form command text.
 * @param[in] tok Token-form command text.
 * @param[in] one Client that originated the command (ignored).
 * @param[in] MustBeOper If non-zero and \a from is not an operator, return HUNTED_NOSUCH.
 * @param[in] pattern Format string of arguments to command.
 * @param[in] server Index of target name or mask in \a parv.
 * @param[in] parc Number of valid elements in \a parv (must be less than 9).
 * @param[in] parv Array of arguments to command.
 * @return One of HUNTED_ISME, HUNTED_NOSUCH or HUNTED_PASS.
 */
int hunt_server_cmd(struct Client *from, const char *cmd, const char *tok,
                    struct Client *one, int MustBeOper, const char *pattern,
                    int server, int parc, char *parv[])
{
  struct Client *acptr, *asker;
  char *to;

  /* Assume it's me, if no server or an unregistered client */
  if (parc <= server || EmptyString((to = parv[server])) || IsUnknown(from))
    return (HUNTED_ISME);

  if (MustBeOper && !IsPrivileged(from))
  {
    send_reply(from, ERR_NOPRIVILEGES);
    return HUNTED_NOSUCH;
  }

  /* Make sure it's a server */
  if (MyUser(from)) {
    /* Make sure it's a server */
    if (!strchr(to, '*')) {
      if (0 == (acptr = FindClient(to))) {
        send_reply(from, ERR_NOSUCHSERVER, to);
        return HUNTED_NOSUCH;
      }

      if (cli_user(acptr))
        acptr = cli_user(acptr)->server;
    } else if (!(acptr = find_match_server(to))) {
      send_reply(from, ERR_NOSUCHSERVER, to);
      return (HUNTED_NOSUCH);
    }
  } else if (!(acptr = FindNServer(to))) {
    send_reply(from, SND_EXPLICIT | ERR_NOSUCHSERVER, "* :Server has disconnected");
    return (HUNTED_NOSUCH);        /* Server broke off in the meantime */
  }

  if (IsMe(acptr))
    return (HUNTED_ISME);

  if (MustBeOper && !IsPrivileged(from)) {
    send_reply(from, ERR_NOPRIVILEGES);
    return HUNTED_NOSUCH;
  }

  /* assert(!IsServer(from)); */

  parv[server] = (char *) acptr; /* HACK! HACK! HACK! ARGH! */

  /* Bouncer invariant #10: an alias numeric is introduced only via
   * BX C, which legacy peers never see -- sourced from the alias, a
   * routed command is an unknown source at the first legacy hop and
   * is dropped silently (no reply, no error).  Rewrite to the primary
   * unless the route heads toward the primary's own server, which
   * knows the alias (and where a primary-sourced line would be a fake
   * direction).  Replies then arrive addressed to the primary; the
   * command is remembered below, and the numeric relay hands a reply to
   * the connection that asked (do_numeric()). */
  asker = from;
  if (IsBouncerAlias(from) && cli_user(from) && cli_user(from)->alias_primary) {
    struct Client *prim = cli_user(from)->alias_primary;
    if (MyUser(prim) || cli_from(prim) != cli_from(acptr))
      from = prim;
  }

  /* Track the command for the asker's labeled-response, and arm its
   * compact msgid -- before sendcmdto_one, which picks up the s2s
   * overrides.  A fork server answers with the msgid, and the reply is
   * matched to the command by it; a legacy server (send.c gates the @A
   * prefix on IsIRCv3Aware) answers without one, and the reply is
   * matched by what it names (fwd_label_match()).  On the way for
   * another server's user, the command keeps the msgid it came with. */
  if (MyConnect(asker)) {
    /* The label, and so the entry, is the connection's that sent the
     * command -- a bouncer device's own, though the command goes out
     * under its primary's numeric, whichever server that primary is on:
     * the reply comes back through this server, addressed to the primary,
     * and is handed to the device here (do_numeric()). */
    char msgid[S2S_MSGID_BUFSIZE];
    uint64_t time_ms;
    if (fwd_label_forward(asker, NULL, cmd, acptr, parc, parv, msgid, &time_ms)
        && feature_bool(FEAT_P10_MESSAGE_TAGS))
      sendcmdto_set_s2s_tags(time_ms, msgid);
  } else if (asker != from && MyUser(from)) {
    /* Another server's device, whose command we send on under its
     * primary's numeric -- our user's.  The reply will come here addressed
     * to the primary: the primary's entry remembers which device it is
     * for, and the reply is sent on to it. */
    char msgid[S2S_MSGID_BUFSIZE];
    uint64_t time_ms;
    if (fwd_label_forward(from, asker, cmd, acptr, parc, parv, msgid, &time_ms)) {
      if (feature_bool(FEAT_P10_MESSAGE_TAGS))
        sendcmdto_set_s2s_tags(time_ms, msgid);
    } else
      hunt_relay_msgid(asker);
  } else
    hunt_relay_msgid(asker);

  sendcmdto_one(from, cmd, tok, acptr, pattern, parv[1], parv[2], parv[3],
                parv[4], parv[5], parv[6], parv[7], parv[8]);

  return (HUNTED_PASS);
}

/** Find the destination server for a command, and forward it (as a
 * high-priority command) if that is not us.
 *
 * \a server may be a nickname, server name, server mask (if \a from
 * is a local user) or server numnick (if \a is a server or remote
 * user).
 * Unlike hunt_server_cmd(), this appends the message to the
 * high-priority message queue for the destination server.
 *
 * @param[in] from Client that sent the command to us.
 * @param[in] cmd Long-form command text.
 * @param[in] tok Token-form command text.
 * @param[in] one Client that originated the command (ignored).
 * @param[in] MustBeOper If non-zero and \a from is not an operator, return HUNTED_NOSUCH.
 * @param[in] pattern Format string of arguments to command.
 * @param[in] server Index of target name or mask in \a parv.
 * @param[in] parc Number of valid elements in \a parv (must be less than 9).
 * @param[in] parv Array of arguments to command.
 * @return One of HUNTED_ISME, HUNTED_NOSUCH or HUNTED_PASS.
 */
int hunt_server_prio_cmd(struct Client *from, const char *cmd, const char *tok,
			 struct Client *one, int MustBeOper,
			 const char *pattern, int server, int parc,
			 char *parv[])
{
  struct Client *acptr, *asker;
  char *to;

  /* Assume it's me, if no server or an unregistered client */
  if (parc <= server || EmptyString((to = parv[server])) || IsUnknown(from))
    return (HUNTED_ISME);

  /* Make sure it's a server */
  if (MyUser(from)) {
    /* Make sure it's a server */
    if (!strchr(to, '*')) {
      if (0 == (acptr = FindClient(to))) {
        send_reply(from, ERR_NOSUCHSERVER, to);
        return HUNTED_NOSUCH;
      }

      if (cli_user(acptr))
        acptr = cli_user(acptr)->server;
    } else if (!(acptr = find_match_server(to))) {
      send_reply(from, ERR_NOSUCHSERVER, to);
      return (HUNTED_NOSUCH);
    }
  } else if (!(acptr = FindNServer(to)))
    return (HUNTED_NOSUCH);        /* Server broke off in the meantime */

  if (IsMe(acptr))
    return (HUNTED_ISME);

  if (MustBeOper && !IsPrivileged(from)) {
    send_reply(from, ERR_NOPRIVILEGES);
    return HUNTED_NOSUCH;
  }

  /* assert(!IsServer(from)); SETTIME to particular destinations permitted */

  parv[server] = (char *) acptr; /* HACK! HACK! HACK! ARGH! */

  /* Bouncer invariant #10: an alias numeric is introduced only via
   * BX C, which legacy peers never see -- sourced from the alias, a
   * routed command is an unknown source at the first legacy hop and
   * is dropped silently (no reply, no error).  Rewrite to the primary
   * unless the route heads toward the primary's own server, which
   * knows the alias (and where a primary-sourced line would be a fake
   * direction).  Replies then arrive addressed to the primary; the
   * command is remembered below, and the numeric relay hands a reply to
   * the connection that asked (do_numeric()). */
  asker = from;
  if (IsBouncerAlias(from) && cli_user(from) && cli_user(from)->alias_primary) {
    struct Client *prim = cli_user(from)->alias_primary;
    if (MyUser(prim) || cli_from(prim) != cli_from(acptr))
      from = prim;
  }

  /* Labeled-response tracking and the compact msgid -- see
   * hunt_server_cmd. */
  if (MyConnect(asker)) {
    /* The label, and so the entry, is the connection's that sent the
     * command -- a bouncer device's own, though the command goes out
     * under its primary's numeric, whichever server that primary is on:
     * the reply comes back through this server, addressed to the primary,
     * and is handed to the device here (do_numeric()). */
    char msgid[S2S_MSGID_BUFSIZE];
    uint64_t time_ms;
    if (fwd_label_forward(asker, NULL, cmd, acptr, parc, parv, msgid, &time_ms)
        && feature_bool(FEAT_P10_MESSAGE_TAGS))
      sendcmdto_set_s2s_tags(time_ms, msgid);
  } else if (asker != from && MyUser(from)) {
    /* Another server's device, whose command we send on under its
     * primary's numeric -- our user's.  The reply will come here addressed
     * to the primary: the primary's entry remembers which device it is
     * for, and the reply is sent on to it. */
    char msgid[S2S_MSGID_BUFSIZE];
    uint64_t time_ms;
    if (fwd_label_forward(from, asker, cmd, acptr, parc, parv, msgid, &time_ms)) {
      if (feature_bool(FEAT_P10_MESSAGE_TAGS))
        sendcmdto_set_s2s_tags(time_ms, msgid);
    } else
      hunt_relay_msgid(asker);
  } else
    hunt_relay_msgid(asker);

  sendcmdto_prio_one(from, cmd, tok, acptr, pattern, parv[1], parv[2], parv[3],
		     parv[4], parv[5], parv[6], parv[7], parv[8]);

  return (HUNTED_PASS);
}


/** Set by set_nick_relay_withhold_legacy(): the next register_user()
 * relays a remote client's N to IRCv3-aware links only.  A plain static,
 * which no S2S override reset touches: register_user() clears it on
 * every call, and the one caller clears it again after its
 * set_nick_name(), so it never outlives the introduction it was armed
 * for.  Left set, it would hide the next remote user from the legacy
 * links, which would KILL that user at its next nick change as an
 * unknown numeric. */
static int nick_relay_withhold_legacy;

/** See include/s_user.h. */
void set_nick_relay_withhold_legacy(void)
{
  nick_relay_withhold_legacy = 1;
}

/** See include/s_user.h. */
void clear_nick_relay_withhold_legacy(void)
{
  nick_relay_withhold_legacy = 0;
}

/*
 * register_user
 *
 * This function is called when both NICK and USER messages
 * have been accepted for the client, in whatever order. Only
 * after this the USER message is propagated.
 *
 * NICK's must be propagated at once when received, although
 * it would be better to delay them too until full info is
 * available. Doing it is not so simple though, would have
 * to implement the following:
 *
 * 1) user telnets in and gives only "NICK foobar" and waits
 * 2) another user far away logs in normally with the nick
 *    "foobar" (quite legal, as this server didn't propagate it).
 * 3) now this server gets nick "foobar" from outside, but
 *    has already the same defined locally. Current server
 *    would just issue "KILL foobar" to clean out dups. But,
 *    this is not fair. It should actually request another
 *    nick from local user or kill him/her...
 */
/** Arm, for the N relayed for another server's client, the hold mark
 * (,H) that client's N arrived with.  A server never stamps a mark for a
 * client it is not the home of: it passes on what came, or nothing.
 * When the client's server is the link itself, the relay's tag source
 * is no link (send.c reads a link's tags only for a client behind it),
 * so the mark is armed here, beside the session id the hint armed --
 * read from the line's own link, and only while that line is the one
 * being handled.  Further away, the relay reads the link's ,S and ,H
 * itself and this copy, the same mark, goes unused.  A mark that came
 * without a session id is not passed on: it describes the client beside
 * the id its home server sent, and the id armed here would be another
 * (the hint's), so the pair would say something the home never said.
 *
 * @param[in] cptr The link the N arrived on.
 * @param[in] sptr The client it introduced.
 */
static void relay_hold_mark(struct Client *cptr, struct Client *sptr)
{
  if (MyConnect(sptr) || !sendcmdto_stash_is_current(cptr))
    return;
  if (cli_s2s_held(cptr) && cli_s2s_sessid(cptr)[0])
    sendcmdto_set_s2s_held(cli_s2s_held(cptr));
}

/** Put a local client whose registration the bouncer defers back to the
 * unregistered connection it was before register_user()'s prologue
 * (W3 12c-2b fix 2, N3): uncounted as a client and counted as unknown, its
 * old status and command table, no oper or invisible count, no server
 * notice mask.  The other user modes the prologue set stay; the drain's
 * register_user() sets the same again.
 * The wait from its first defer is the server's, not the client's: it gets
 * a full CONNECTTIMEOUT for it (check_pings()), as iauth's extra wait does
 * (check_auth_finished()); a re-defer by the drain keeps that clock, so the
 * wait stays bounded (fix round 3, I-1).  A drain that never comes ends in
 * "Registration Timeout", the auth-time defer's bound too.
 *
 * @param[in] sptr       The client (ours, not yet given a numeric).
 * @param[in] status     Its status before the prologue.
 * @param[in] handler    Its command table before the prologue.
 * @param[in] first      Its first defer (else the drain deferred it again).
 */
static void register_user_unwind(struct Client *sptr, short status,
                                 HandlerType handler, int first)
{
  assert(MyConnect(sptr) && IsUser(sptr));
  Count_clientbecomesunknown(sptr, UserStats);
  cli_status(sptr) = status;
  cli_handler(sptr) = handler;
  userstats_count_sync(sptr);   /* no user: no oper or invisible count */
  /* Off the server-notice lists: an unknown client's exit never unlinks a
   * snomask (fix round 3, I-3).  The drain's prologue sets +s again. */
  ClearServNotice(sptr);
  set_snomask(sptr, 0, SNO_SET);
  if (first)
    cli_firsttime(sptr) = CurrentTime;
}

/** Finish registering a user who has sent both NICK and USER.
 * For local connections, possibly check IAuth; make sure there is a
 * matching Client config block; clean the username field; check
 * K/k-lines; check for "hacked" looking usernames; assign a numnick;
 * and send greeting (WELCOME, ISUPPORT, MOTD, etc).
 * For all connections, update the invisible user and operator counts;
 * run IPcheck against their address; and forward the NICK.
 *
 * @param[in] cptr Client who introduced the user.
 * @param[in,out] sptr Client who has been fully introduced.
 * @return Zero or CPTR_KILLED.
 */
int register_user(struct Client *cptr, struct Client *sptr)
{
  char*            parv[4];
  char*            tmpstr;
  char*            join[3];
  char             chan[CHANNELLEN + 1];
  struct ConnectionClass* connclass = NULL;
  struct ConfItem* cliconf = NULL;
  struct User*     user = cli_user(sptr);
  char             ip_base64[25];
  struct Shun*     ashun = NULL;
  int              res = 0;
  int              catchup = 0;      /* start the catch-up replay at the end */
  time_t           catchup_since = 0;
  struct SHostConf* sconf = NULL;
  struct Channel*  chptr;
  struct BouncerSession* auto_session = NULL;
  int              auto_resumed = 0;
  int              tls_note = 0;     /* a plaintext login kept out of every
                                      * session: 1 the account has none,
                                      * 2 it registers beside one */
  /* One-shot, consumed here by every call (every return path below
   * leaves it clear); honoured only for a remote client's N relay. */
  int              withhold_legacy = nick_relay_withhold_legacy;

  nick_relay_withhold_legacy = 0;
  user->last = CurrentTime;
  parv[0] = cli_name(sptr);
  parv[1] = parv[2] = NULL;

  /* IRCv3 draft/metadata-2 (P1 A3): eager metadata load at the account-
   * attach chokepoint.  By the time register_user runs, every inbound
   * path that stamps an account onto this client has already completed:
   * pre-reg SASL (auth_complete_sasl), IAuth D-with-account, WEBIRC
   * account, and pre-reg REGISTER (all funnel through auth_complete_sasl
   * before register_user is called for MyConnect clients) — plus remote
   * N-burst intros, where set_nick_name applies the +r stamp via
   * set_user_mode immediately before calling register_user.  Placed
   * before the MyConnect/remote split (not after the require-sasl gate a
   * few lines below, which lives inside the MyConnect-only branch and
   * would miss remote N-burst intros — the client isn't IsRegistered yet
   * at that point, so the set_user_mode +r residue below deliberately
   * skips them and relies on this hook instead) so one call covers both
   * paths.  metadata_load_account replaces cli_metadata wholesale from
   * the store; it self-guards on metadata_lmdb_is_available() and is
   * idempotent if a flow happens to also touch one of the residue hooks
   * (wasted store iteration only, never wrong data). */
  if (IsAccount(sptr) && user->account[0])
    /* A remote client's introduction: a server with no store keeps the
     * memory its N gave it (M8). */
    metadata_load_account_ex(sptr, user->account, MyConnect(sptr));

  if (MyConnect(sptr))
  {
    /* What the prologue below changes, for a registration the bouncer
     * defers to put back (register_user_unwind()). */
    short pre_status = cli_status(sptr);
    HandlerType pre_handler = cli_handler(sptr);

    assert(cptr == sptr);

    /* Pre-flight: require-sasl reject must happen BEFORE
     * Count_unknownbecomesclient. If we count the client as registered first
     * and then exit_client without SetUser, exit_one_client's IsUnknown
     * branch runs Count_unknowndisconnects — a second --unknowns on top of
     * the one inside Count_unknownbecomesclient, underflowing the counter,
     * and local_clients/clients are left inflated with no matching
     * decrement. get_client_class_conf only reads cli_confs (attached
     * during auth), so it's safe to call here. */
    connclass = get_client_class_conf(sptr);
    if (connclass && FlagHas(&connclass->restrictflags, CRFLAG_REQUIRE_SASL) &&
        !IsAccount(sptr)) {
      /* #585: FAIL * ACCOUNT_REQUIRED is the signal that makes our
       * advertised before-connect registration actionable -- a
       * conformant client reacts by offering REGISTER/SASL instead of
       * showing a bare disconnect.  (Clients that DO complete
       * registration on a gated class also see the per-connection
       * draft/ACCOUNTREQUIRED ISUPPORT token -- send_supported.) */
      send_fail(sptr, "*", "ACCOUNT_REQUIRED", NULL,
                "Authentication required; register an account (REGISTER) "
                "or log in with SASL");
      ++ServerStats->is_ref;
      return exit_client(cptr, sptr, &me,
                         "SASL authentication required for this connection class");
    }

    Count_unknownbecomesclient(sptr, UserStats);

    /*
     * Ensure fake lag minimum and factor are retrived from the users class.
     */
    cli_lag_min(sptr) = -2;
    cli_lag_factor(sptr) = -2;

    /*
     * Set user's initial modes
     */
    tmpstr = (char*)client_get_default_umode(sptr);
    if (tmpstr) {
      char *umodev[] = { NULL, NULL, NULL, NULL };
      umodev[2] = tmpstr;
      set_user_mode(cptr, sptr, 3, umodev, ALLOWMODES_ANY);
    }

    SetUser(sptr);
    cli_handler(sptr) = CLIENT_HANDLER;

    /* SASL-triggered bouncer resume — BEFORE network introduction.
     *
     * Priority order:
     * 1. Socket transplant: If there's a local HOLDING ghost or a local
     *    relay-only ACTIVE ghost, transplant this client's socket onto it.
     *    The ghost "wakes up" with no network visibility.
     * 2. Alias attach: If there's an ACTIVE session with a local primary
     *    socket, become an alias.
     * 3. Fall back to auto_resume for remote ghosts or new sessions.
     */
    auto_session = NULL;
    auto_resumed = 0;
    time_t saved_since_time = 0;
    if (IsAccount(sptr) && bounce_enabled_for(sptr)) {
      struct BouncerSession *revive_target = NULL;

      /* Try 1: Local HOLDING ghost — highest priority */
      revive_target = bounce_find_best_held(cli_account(sptr));
      if (revive_target && revive_target->hs_client
          && MyUser(revive_target->hs_client)) {
        time_t idle = cli_user(revive_target->hs_client)
                    ? cli_user(revive_target->hs_client)->last : 0;
        saved_since_time = (idle > 0) ? idle : revive_target->hs_disconnect_time;
      } else {
        revive_target = NULL;
      }

      /* Try 2: Local relay-only ACTIVE ghost (no local socket, remote
       * aliases only). When a user reconnects to the server holding it,
       * they should become the primary instead of another alias.  The
       * primary being ours (MyUser) is what makes this server the one: the
       * origin the record noted goes stale. */
      if (!revive_target) {
        struct BouncerSession *active = bounce_find_any_session(cli_account(sptr));
        if (active && active->hs_state == BOUNCE_ACTIVE
            && active->hs_client && MyUser(active->hs_client)
            && cli_fd(active->hs_client) == -1) {
          time_t idle = cli_user(active->hs_client)
                      ? cli_user(active->hs_client)->last : 0;
          saved_since_time = (idle > 0) ? idle : active->hs_last_active;
          revive_target = active;
        }
      }

      /* A different Keycloak user under this account name (the account
       * was deleted and recreated): the held session is not this
       * login's (user decision 2026-10-21).  A held session with no
       * other connection ends -- its user is gone -- and this connection
       * registers fresh; one with aliases elsewhere is not revived, and
       * bounce_auto_resume() below refuses the login rather than attach
       * it to that session (user, 2026-10-23).  A ghost without an id
       * adopts the login's (bounce_revive). */
      if (revive_target && revive_target->hs_client
          && bounce_rebind_kc_conflict(bounce_session_kc_id(revive_target),
                                       cli_user(sptr)->kc_id)) {
        struct Client *stale = revive_target->hs_client;
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: not reviving %s for %s: the session belongs to Keycloak "
                  "id %s, the login %s%s", cli_name(stale), cli_account(sptr),
                  bounce_session_kc_id(revive_target), cli_user(sptr)->kc_id,
                  (revive_target->hs_state == BOUNCE_HOLDING
                   && revive_target->hs_alias_count == 0
                   && cli_saslkcidlive(sptr))
                    ? "; ending the stale session" : "");
        /* Ended only by a login Keycloak itself just confirmed (user,
         * 2026-10-23): a deleted user's cached login or still-valid token
         * must not end the current owner's session. */
        if (revive_target->hs_state == BOUNCE_HOLDING
            && revive_target->hs_alias_count == 0 && IsBouncerHold(stale)
            && cli_saslkcidlive(sptr)) {
          bounce_kill_session(revive_target,
                              "Session ended: its Keycloak account was replaced");
          ClearBouncerHold(stale);
          exit_client(stale, stale, &me,
                      "Session ended: its Keycloak account was replaced");
        }
        revive_target = NULL;
      }
      /* Never a revive into another identity (ruling W3-T12c-2b-f1b): a
       * session whose primary's account changed under it (a services
       * rename, AC M) is listed under this account with a primary of another;
       * the chooser in bounce_auto_resume() below lets this login register
       * in no session then. */
      if (revive_target && revive_target->hs_client
          && !bounce_session_primary_is_identity(revive_target,
                                                 cli_user(sptr)->kc_id)) {
        log_write(LS_USER, L_INFO, 0,
                  "Bouncer: not reviving %s for %s: session %s's primary is "
                  "not that identity (account %s)",
                  cli_name(revive_target->hs_client), cli_account(sptr),
                  revive_target->hs_sessid,
                  IsAccount(revive_target->hs_client)
                    ? cli_account(revive_target->hs_client) : "*");
        revive_target = NULL;
      }

      /* A plaintext login under BOUNCER_REQUIRE_TLS revives nothing: it
       * would be the session's primary.  The chooser in
       * bounce_auto_resume() below keeps it out of the session, and it
       * registers beside it (#308). */
      if (revive_target && bounce_tls_refused(sptr))
        revive_target = NULL;

      /* Did the reviving socket say AWAY before registration -- present
       * included (draft/pre-away; mu_away stamps every one)?  Read before
       * the revive moves it onto the ghost and the socket's client goes. */
      int pre_away_said = cli_connect(sptr)
                          && con_pre_away_ms(cli_connect(sptr)) != 0;
      int revived = revive_target ? bounce_revive(revive_target, sptr) : -1;

      /* The event engine would not take this connection's socket for the
       * ghost (bounce_revive() -2): the session was left as it was, but
       * the socket is off the engine and cannot go back on, so this
       * connection cannot register by any route.  It closes as the
       * unregistered connection it was before the prologue above
       * (register_user_unwind(): no WHOWAS entry, no MONITOR offline for
       * the nick the ghost still holds, the counts it took given back);
       * its exit sends the ERROR line, the TLS close_notify, the FIN, and
       * releases its IPcheck entry, confs and listener.  The reconnect
       * revives the session. */
      if (revived == -2) {
        register_user_unwind(sptr, pre_status, pre_handler, 0);
        ++ServerStats->is_ref;
        return exit_client(cptr, sptr, &me,
                           "Could not resume your session; please reconnect");
      }

      if (revived == 0) {
        /* Success! Ghost is now alive with our socket.
         * sptr is now a husk with fd=-1. Free it silently. */
        struct Client *ghost = revive_target->hs_client;
        char original_nick[NICKLEN + 1];

        /* Save temp client's nick in case ghost has different nick */
        ircd_strncpy(original_nick, cli_name(sptr), NICKLEN + 1);

        /* The login gives back the connection attempt the accept charged
         * (IPcheck_login_refund).  The attempt sits on the ghost's entry
         * now (bounce_revive step 6a moved the IP and the flag); the
         * SASL flag is still the temp's, so this goes before it is freed. */
        if (IsSASLComplete(sptr) && IsIPChecked(ghost))
          IPcheck_login_refund(ghost, cli_user(ghost)->account);

        /* labeled-response: the registration line is answered on the
         * ghost, which now has the socket -- the mirror of the fresh
         * path's batch.  The label was the temp's (its Connection); it
         * goes with the line's answer. */
        ircd_strncpy(cli_label(ghost), cli_label(sptr), sizeof(cli_label(ghost)));
        cli_label_responded(ghost) = cli_label_responded(sptr);

        /* draft/metadata-2: what the reviving connection wrote to itself
         * before registration (before-connect) goes with it: merged into
         * the account at the burst below, as the session's SET. */
        metadata_prereg_move(ghost, sptr);

        /* Free the temp client (no network messages) */
        bounce_free_temp_client(sptr);

        labeled_batch_start(ghost);

        /* Send welcome sequence to the revived ghost.
         * Note: We can't use the normal register_user flow because
         * the ghost is already on the network with a numeric.
         *
         * Send welcome block to the revived ghost. */
        send_reply(ghost, RPL_WELCOME, feature_str(FEAT_NETWORK),
                   feature_str(FEAT_PROVIDER) ? " via " : "",
                   feature_str(FEAT_PROVIDER) ? feature_str(FEAT_PROVIDER) : "",
                   cli_name(ghost));
        send_reply(ghost, RPL_YOURHOST, cli_name(&me), version);
        send_reply(ghost, RPL_CREATED, creation);
        send_reply(ghost, RPL_MYINFO, cli_name(&me), version, infousermodes,
                   infochanmodes, infochanmodeswithparams);
        send_supported(ghost);

        /* draft/authtoken service list: mirror of the register_user emit */
        if (CapActive(ghost, CAP_BATCH) && CapActive(ghost, CAP_DRAFT_AUTHTOKEN))
          authtoken_send_servicelist(ghost);

#ifdef USE_SSL
        if (cli_socket(ghost).ssl) {
          sendcmdto_one(&me, CMD_NOTICE, ghost,
                        "%C :You are connected to %s with %s", ghost,
                        cli_name(&me), ssl_get_cipher(cli_socket(ghost).ssl));
        }
#endif

        m_lusers(ghost, ghost, 1, parv);

        /* IRCv3 draft/persistence: mirror normal-path emit so revived
         * bouncer sessions also see the unsolicited STATUS line between
         * 005 and MOTD-END.  Without this, clients reattaching to a
         * held ghost never learn their effective hold state at attach
         * time and have to issue an explicit PERSISTENCE STATUS. */
        if (CapActive(ghost, CAP_DRAFT_PERSISTENCE) && IsAccount(ghost))
          persistence_send_status(ghost);

        /* IRCv3 draft/metadata-2: mirror of the normal path's self-
         * metadata batch, before the MOTD end, so a reviving client sees
         * its persisted keys (or an empty batch) in its registration
         * burst.  See project_bouncer_revive_alias_emit_gaps.md.  The
         * ghost is known to the network: a before-connect write merged
         * here goes out as the session's SET would. */
        metadata_burst_self_to_client(ghost, MD_REG_REVIVE);

        motd_signon(ghost);
        /* Post-registration fake-lag credit, and the shared-pool allowance:
         * see fakelag_grant(). */
        fakelag_grant(ghost);
        /* The end of this connection's registration: the registered view
         * of sasl, if it differs from what its CAP LS gave it. */
        cap_sasl_registered(ghost);

        /* Notify client if their nick changed (ghost had different nick) */
        if (ircd_strcmp(original_nick, cli_name(ghost)) != 0) {
          sendcmdto_one(ghost, CMD_NICK, ghost, "%s", cli_name(ghost));
        }

        /* The new socket takes over the ghost's user modes (+o, +x,
         * +s ...); tell it what they are, as registration would. */
        send_umode_signon(ghost);

        /* The reviving socket's pre-registration AWAY (draft/pre-away),
         * carried over by bounce_revive(); applied here as the fresh
         * path does after the MOTD.  Through away_apply() so the
         * session re-aggregates and the channels get away-notify.  A
         * declared present (AWAY with no text) is an explicit action too
         * and is decided (W3 Task 16 fix round 3, item 4). */
        if (pre_away_said || con_pre_away(cli_connect(ghost)))
          away_apply(ghost, ghost,
                     con_pre_away(cli_connect(ghost)) == 2 ? (char *)"*"
                     : con_pre_away(cli_connect(ghost)) == 1
                       ? con_pre_away_msg(cli_connect(ghost)) : NULL,
                     0);

        /* Replay channel state */
        bounce_send_channel_state(ghost);

        /* The line's answer ends here: its labeled batch (and anything
         * nested in it) closes, and its label is done with -- parse_client()
         * does neither for a CPTR_KILLED line.  The catch-up replay comes
         * after, outside it. */
        batch_end_line(ghost);
        send_labeled_ack(ghost);
        cli_label(ghost)[0] = '\0';
        cli_label_responded(ghost) = 0;

        /* Async auto-replay missed messages for legacy clients,
         * unless the user has disabled it via PERSISTENCE REPLAY SET
         * OFF on their active profile or account-global. */
        if ((!CapOwnHas(ghost, CAP_DRAFT_CHATHISTORY)
             || cli_attach_cursor(ghost)[0])
            && persistence_replay_enabled_for(ghost)) {
          replay_start_catchup(ghost, saved_since_time, 0);
        }

        /* Return special code — caller must not dereference sptr */
        return CPTR_KILLED;
      }

      /* Fall back to existing auto_resume (handles aliases, remote ghosts, etc.) */
      auto_resumed = bounce_auto_resume(sptr, &auto_session, &saved_since_time);
    }

    /* Alias path: session is on a remote server, create local alias.
     * The client becomes a first-class alias — own numeric, own connection,
     * channels mirrored from primary with CHFL_ALIAS.  Not introduced via
     * N token; other servers learn about it through BX C. */
    if ((auto_resumed == BOUNCE_RESUME_ALIAS_REMOTE
         || auto_resumed == BOUNCE_RESUME_ALIAS_LOCAL) && auto_session) {
      int alias_result;

      /* The registration line's labeled batch is opened inside the alias
       * setup, once nothing in it can fail (before its IPcheck notice),
       * and ended there before its catch-up replay: a setup that fails
       * below has sent nothing, and its exit leaves no batch open. */
      alias_result = bounce_setup_local_alias(sptr, auto_session);
      if (alias_result == 0)
        return 0;  /* Alias setup complete — client is alive */
      /* Alias setup failed for an account with a live primary already
       * on the network.  We cannot fall through to normal registration
       * — the NICK N broadcast would collide with the primary on any
       * upstream server (same user@host kill).  Reject. */
      log_write(LS_USER, L_INFO, 0,
                "register_user: alias setup failed for %s, rejecting "
                "(auto_resumed=%d)", cli_name(sptr), auto_resumed);
      ++ServerStats->is_ref;
      /* sptr has no P10 numeric yet (SetLocalNumNick hasn't run) and was
       * never introduced to peers, so we must not broadcast QUIT — the
       * source would degrade to just our server prefix and upstream
       * servers parse it as ":<server> Q" (Server QUIT, not SQUIT
       * protocol violation).  FLAG_KILLED suppresses the QUIT broadcast
       * in exit_one_client. */
      SetFlag(sptr, FLAG_KILLED);
      return exit_client(cptr, sptr, &me,
                         "Could not attach as alias to existing session");
    }

    /* A session of this account belongs to a different Keycloak user and
     * is still in use: never joined (bounce_auto_resume), and this login
     * cannot register beside it.  Nothing was introduced, so no QUIT. */
    if (auto_resumed == BOUNCE_RESUME_REJECT_KC_CONFLICT) {
      ++ServerStats->is_ref;
      SetFlag(sptr, FLAG_KILLED);
      return exit_client(cptr, sptr, &me,
                         "This account's session belongs to its previous "
                         "Keycloak user; ask an operator");
    }

    /* BOUNCER_REQUIRE_TLS: a plaintext login goes into no session of the
     * account and makes none (#308).  It is not refused: it goes on as a
     * login of an account without a session does -- beside the session,
     * when the account has one -- which is what a later login (a services
     * AUTH, SASL after registration) leaves a connected client with, and
     * no server can refuse that one.  The session it is beside
     * (auto_session) is not this route's to use.  It is told below, once
     * it is certain to register: under the session's own nick it is
     * answered 433 first (the nick check below), and the next run decides
     * again. */
    if (auto_resumed == BOUNCE_RESUME_PLAINTEXT) {
      tls_note = auto_session ? 2 : 1;
      auto_session = NULL;
      auto_resumed = BOUNCE_RESUME_NONE;
    }

    /* An ACTIVE bouncer session with a live primary exists for this
     * account but has no room for another device (bounce_auto_resume()'s
     * FULL).  Proceeding with a normal NICK N introduction would collide
     * with the primary on upstream servers (same user@host kill).  Reject
     * the duplicate. */
    if (auto_resumed == BOUNCE_RESUME_REJECT_DUPLICATE) {
      ++ServerStats->is_ref;
      /* See note above: no numeric, no prior introduction → no QUIT. */
      SetFlag(sptr, FLAG_KILLED);
      return exit_client(cptr, sptr, &me,
                         "Account already has an active session on this network");
    }

    /* Steady-state BS C race guard: peer has inbound bytes that may
     * carry a BS C for this account.  Defer registration; the drain
     * (bounce_drain_pending_registrations()) runs register_user() again
     * once the peer data has been read.  See project_bsc_n_ordering_race
     * memory for full discussion.
     *
     * Until then the client is the unregistered connection it was before
     * the prologue above (W3 12c-2b fix 2, N3): counted as unknown, the
     * unregistered command table (no JOIN, no PRIVMSG), no numeric, nothing
     * on the wire -- a QUIT of a client with no numeric went out sourced
     * from this server alone, which a peer reads as a server's QUIT.  The
     * drain runs register_user() from the top, prologue and all, once. */
    if (auto_resumed == BOUNCE_RESUME_DEFER_PEER_INBOUND) {
      /* Deferred again by the drain that retried it: no second notice,
       * and the registration timeout it waits under stays as it was (fix
       * round 3, I-1: the bound is from the first defer). */
      int again = bounce_is_draining_registration(sptr);
      if (bounce_defer_registration(sptr) == 0) {
        register_user_unwind(sptr, pre_status, pre_handler, !again);
        if (!again)   /* the registration line's answer: its label */
          sendrawto_one_answer(sptr,
                               "NOTICE * :*** Bouncer: waiting for peer session "
                               "announcement to settle before registering");
        return 0;
      }
      /* defer failed (OOM?) — fall through to create as best-effort */
    }

    /* The nick this registration goes out under must be its own in the
     * nick hash.  A deferred nick resolved for an alias attach
     * (check_auth_finished(), the drain's pending-nick resolution) is set
     * unhashed: its holder, a session primary of the same account, owns
     * the hash entry, and only the alias route above registers under it.
     * Any other route -- a hold opt-out, FOREIGN, a revive that fell back,
     * and the orphan reclaim or create bounce_auto_resume() stops before
     * changing anything (BOUNCE_RESUME_NICK_HELD) -- would introduce a
     * second user of that nick, which the holder's servers answer with a
     * nick-collision KILL.  A free nick is taken; a held one is refused:
     * ERR_NICKNAMEINUSE, the client goes back to the unregistered
     * connection it was, and its next NICK queues it again
     * (set_nick_name()).  W3 12c-2b carry, Minor 1. */
    if (auto_resumed == BOUNCE_RESUME_NICK_HELD
        || (*(cli_name(sptr)) && FindClient(cli_name(sptr)) != sptr)) {
      struct Client *owner = FindClient(cli_name(sptr));

      if (auto_resumed != BOUNCE_RESUME_NICK_HELD && !owner)
        hAddClient(sptr);
      else {
        char nick[NICKLEN + 1];

        ircd_strncpy(nick, cli_name(sptr), sizeof(nick));
        log_write(LS_USER, L_INFO, 0,
                  "register_user: %s (%s) cannot register under %s, which %s "
                  "holds: 433, it waits for a new NICK", nick,
                  IsAccount(sptr) ? cli_account(sptr) : "*", nick,
                  owner ? cli_name(owner) : "*");
        register_user_unwind(sptr, pre_status, pre_handler, 0);
        /* Never a hash entry left under a name it no longer has: the
         * routes here hold the nick unhashed (another client owns the
         * entry), but the clear must not depend on that (W3 final fix
         * wave). */
        if (FindClient(cli_name(sptr)) == sptr)
          hRemClient(sptr);
        cli_name(sptr)[0] = '\0';
        send_reply(sptr, ERR_NICKNAMEINUSE, nick);
        return 0;
      }
    }

    /* The account's modes (push-2 final fix wave, I-1): every
     * mode-synced key the account has a row for (umode.*, chathistory.*,
     * the hold preference) sets this connection's flag, over the class
     * default modes above, before the N below carries them -- so the
     * connection starts as the account's other connections are, and
     * nobody else is told anything (each of them already has the mode).
     * Only here, on the route that introduces the connection by N: a
     * revive took the ghost's own modes and an alias (a device) follows
     * its primary through the session mode mirror, and both returned
     * above.  Counted by the userstats_count_sync after this block. */
    if (IsAccount(sptr))
      metadata_mode_sync_restore(sptr, 0);

    SetLocalNumNick(sptr);

    /* cli_name must be set by NICK before registration proceeds.
     * Assert in debug builds to get a core dump revealing the cause;
     * guard in release builds to prevent corrupted state propagation. */
    assert(*(cli_name(sptr)));
    if (!*(cli_name(sptr))) {
      log_write(LS_SYSTEM, L_CRIT, 0,
                "register_user: cli_name is empty for client %p (fd %d, account %s)",
                (void*)sptr, cli_fd(sptr),
                (cli_user(sptr) && cli_user(sptr)->account[0])
                  ? cli_user(sptr)->account : "<none>");
      return exit_client(cptr, sptr, &me, "Registration failed: no nickname");
    }

    /* labeled-response: the line that completed registration (CAP END,
     * NICK or USER, with a label) is answered by everything from here on
     * -- the shun notice, 001 ... the MOTD, the channel state -- many
     * lines: one labeled batch, opened right after the last early return
     * and closed by parse_client() when the line is done (or before the
     * catch-up replay below, which is not the line's answer).  Batches the
     * burst opens (metadata, authtoken, persistence) nest in it.  Nothing
     * is opened when registration completes later (DNS, ident, iauth): no
     * line is being answered then.  Mirrored on the bouncer fast paths
     * (the revive below, bounce_setup_local_alias()). */
    labeled_batch_start(sptr);

    /* A plaintext login BOUNCER_REQUIRE_TLS kept out of every session is
     * told why it has none, and what to do: here, on the run that
     * registers it, as part of the line's answer (sent before the batch
     * opened, the NOTE took the label and the rest went out unlabelled).
     * Neither bouncer fast path needs it: such a login takes neither. */
    if (tls_note)
      bounce_tls_login_note(sptr, tls_note > 1 ? cli_account(sptr) : NULL);

    if ((ashun = shun_lookup(sptr, 0))) {
       sendto_opmask_butone_global(&me, SNO_GLINE, "Shun active for %s%s",
                          IsUnknown(sptr) ? "Unregistered Client ":"",
                          get_client_name(sptr, SHOW_IP));
      if (!feature_bool(FEAT_HIS_SHUN_REASON))
        sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :You are shunned: %s", sptr,
             ashun->sh_reason);
    }

    if (feature_bool(FEAT_CTCP_VERSIONING)) {
      if (feature_str(FEAT_CTCP_VERSIONING_NOTICE)) {
        /* Through the normal send path (NOT a raw socket write): the
         * old sendheader macro bypassed deliver_it's WebSocket framing,
         * so every WS client received these bytes unframed and died
         * with "invalid opcode".  Same fix s_auth.c's sendheader got;
         * this was the last raw-write straggler.  (Upstream master
         * s_user.c:83/416 has the identical defect.) */
        sendrawto_one(sptr, "NOTICE * :%s",
                      feature_str(FEAT_CTCP_VERSIONING_NOTICE));
      }

      if (!EmptyString(feature_str(FEAT_CTCP_VERSIONING_NICK)))
        sendrawto_one(sptr, ":%s PRIVMSG %C :\001VERSION\001", feature_str(FEAT_CTCP_VERSIONING_NICK), sptr);
      else
        sendrawto_one(sptr, ":%s PRIVMSG %C :\001VERSION\001", cli_name(&me), sptr);
    }

    /* Look for an automatic Spoofhost to apply */
    sconf = find_shost_conf(sptr, NULL, NULL, &res);
    if ((res == 0) && (sconf != 0)) {
      if (strchr(sconf->spoofhost, '@') != NULL)
        ircd_strncpy(cli_user(sptr)->sethost, sconf->spoofhost, USERLEN + HOSTLEN + 1);
      else
        ircd_snprintf(0, cli_user(sptr)->sethost, USERLEN + HOSTLEN + 1, "%s@%s",
                      cli_user(sptr)->username, sconf->spoofhost);
      SetSetHost(sptr);
      SetHiddenHost(sptr);
    }

    send_reply(sptr,
               RPL_WELCOME,
               feature_str(FEAT_NETWORK),
               feature_str(FEAT_PROVIDER) ? " via " : "",
               feature_str(FEAT_PROVIDER) ? feature_str(FEAT_PROVIDER) : "",
               cli_name(sptr));
    /*
     * This is a duplicate of the NOTICE but see below...
     */
    send_reply(sptr, RPL_YOURHOST, cli_name(&me), version);
    send_reply(sptr, RPL_CREATED, creation);
    send_reply(sptr, RPL_MYINFO, cli_name(&me), version, infousermodes,
               infochanmodes, infochanmodeswithparams);
    send_supported(sptr);

    /* IRCv3 draft/authtoken: service list rides the registration burst
     * when batch + draft/authtoken were negotiated (after ISUPPORT,
     * before LUSERS).  Mirrored on both bouncer fast paths. */
    if (CapActive(sptr, CAP_BATCH) && CapActive(sptr, CAP_DRAFT_AUTHTOKEN))
      authtoken_send_servicelist(sptr);

#ifdef USE_SSL
    if (cli_socket(sptr).ssl)
    {
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :You are connected to %s with %s", sptr,
                    cli_name(&me), ssl_get_cipher(cli_socket(sptr).ssl));
      if (!EmptyString(cli_sslclifp(sptr)))
        sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :Client certificate status: %s",
                      sptr, ssl_get_verify_result(cli_socket(sptr).ssl));
    }
#endif

    m_lusers(sptr, sptr, 1, parv);
    update_load();

    /* IRCv3 draft/persistence: unsolicited STATUS once the client has
     * negotiated the cap AND is authenticated.  Lands after the 005
     * block and before MOTD so the client knows its effective hold
     * state at registration time without having to ask. */
    if (CapActive(sptr, CAP_DRAFT_PERSISTENCE) && IsAccount(sptr))
      persistence_send_status(sptr);

    /* IRCv3 draft/metadata-2: the client's own metadata, in a metadata
     * batch with its nick as target (empty when it has none), "as part of
     * the registration burst, i.e. before RPL_ENDOFMOTD or ERR_NOMOTD".
     * The account's rows were loaded above (metadata_load_account(), at
     * the top), and what the client wrote before registration is merged
     * into them here when it is logged in (metadata_registration_check():
     * before the N below, so silently for this client).  Mirrored on both
     * bouncer fast paths (invariant #4). */
    metadata_burst_self_to_client(sptr, MD_REG_FRESH);

    motd_signon(sptr);
    /* Post-registration fake-lag credit, and the shared-pool allowance:
     * see fakelag_grant(). */
    fakelag_grant(sptr);
    /* The end of registration: the registered view of sasl, if it differs
     * from what the client's CAP LS gave it (cap_sasl_registered()). */
    cap_sasl_registered(sptr);

    if (cli_snomask(sptr) & SNO_NOISY)
      set_snomask(sptr, cli_snomask(sptr) & SNO_NOISY, SNO_ADD);
    if (feature_bool(FEAT_CONNEXIT_NOTICES))
      sendto_opmask_butone_global(&me, SNO_CONNEXIT,
                           "Client connecting: %s (%s@%s) [%s] {%s} [%s] <%s%s>",
                           cli_name(sptr), user->username, user->realhost,
                           cli_sock_ip(sptr), get_client_class(sptr),
                           cli_info(sptr), NumNick(cptr) /* two %s's */);

    /* A SASL login gives back the connection attempt the accept charged
     * (IPcheck_login_refund: capped per account, off by default), before
     * the IPcheck notice below reports the count. */
    if (IsSASLComplete(sptr) && IsAccount(sptr) && IsIPChecked(sptr))
      IPcheck_login_refund(sptr, cli_user(sptr)->account);
    if (IsIPChecked(sptr))
      IPcheck_connect_succeeded(sptr);

    /* Replay channel state and chathistory after session resume. */
    if (auto_resumed && auto_session) {
      if (auto_resumed == 1)
        bounce_send_channel_state(sptr);

      /* Async auto-replay for legacy clients (no chathistory CAP),
       * unless the user has disabled it via PERSISTENCE REPLAY.  Started
       * at the end of the registration, after the labeled batch of the
       * line ends: the replay is not that line's answer, and a page that
       * pauses on the sendQ would outlive the batch. */
      if ((!CapOwnHas(sptr, CAP_DRAFT_CHATHISTORY)
           || cli_attach_cursor(sptr)[0])
          && persistence_replay_enabled_for(sptr)) {
        catchup = 1;
        catchup_since = saved_since_time;
      }
    }
  }
  else {
    struct Client *acptr = user->server;

    if (cli_from(acptr) != cli_from(sptr))
    {
      sendcmdto_one(&me, CMD_KILL, cptr, "%C :%s (%s != %s[%s])",
                    sptr, cli_name(&me), cli_name(user->server), cli_name(cli_from(acptr)),
                    cli_sockhost(cli_from(acptr)));
      SetFlag(sptr, FLAG_KILLED);
      return exit_client(cptr, sptr, &me, "NICK server wrong direction");
    }
    else if (HasFlag(acptr, FLAG_TS8))
      SetFlag(sptr, FLAG_TS8);

    /* Remote users are not counted in IPcheck: the registry is per
     * server.  (A check here used to read IsIPChecked(sptr) &&
     * !IPcheck_remote_connect(sptr, is_burst), but nothing sets that flag
     * on a remote client before this point and IPcheck_remote_connect()
     * asserts it is clear, so it never ran -- not since upstream 57aad727
     * made it test the flag instead of an except lookup.  The burst walk
     * that fed it its is_burst went with it.) */
    SetUser(sptr);
  }

  /* Set the users cloaked host and IP fields. */
  user_setcloaked(sptr);

  /* If they get both +x and an account during registration, hide
   * their hostmask here.  Calling hide_hostmask() from IAuth's
   * account assignment causes a numeric reply during registration.
   */
  if (IsHiddenHost(sptr))
    hide_hostmask(sptr);
  /* Count this newly-registered user's +o/+i (flag-keyed source of truth so the
   * matching exit decrement can't mismatch). */
  userstats_count_sync(sptr);

  tmpstr = umode_str(sptr);
  /* Per redesign A.2: stage the bouncer session-id hint for the outgoing
   * N's ,S compact-tag segment so BX-aware peers can use it for at-N-time
   * convergence dispatch.  Set before each broadcast because the
   * override auto-clears after consumption.  No-op for non-bouncer
   * users.  The hold mark (,H) rides beside it: the hint stamps one for
   * a user of ours with an account, relay_hold_mark() copies the one a
   * relayed N arrived with; both after the hint, which disarms any
   * earlier mark.
   *
   * The frontier-introducer defer-to-legacy mechanism (skip_legacy_canon
   * + pending_canon_register) was REMOVED 2026-05-08: it broke fresh
   * bouncer-account primaries on production by suppressing the N token
   * to legacy (non-IRCv3-aware) peers for ~5 seconds, during which the
   * user could JOIN channels and PRIVMSG.  Channel joins propagated
   * normally to all peers, but the user's N had not yet reached legacy
   * peers — so server_relay_channel_message on those peers had no
   * Membership for the source numeric (no JOIN-target user known) and
   * replied ERR_CANNOTSENDTOCHAN back to the home server, surfacing as
   * "Cannot send to channel" while other members still saw the message.
   *
   * The defer was a cascade-prevention measure for testnet's specific
   * multi-bouncer-server topology and was incorrect to apply to plain
   * single-primary bouncer accounts in production.  Always emit N
   * unconditionally to all peers; cascade-prevention happens elsewhere
   * (D.2 at-N-time dispatch on the receive side handles the multi-
   * server convergence cases without needing to defer the introduction). */
  if (withhold_legacy && !MyConnect(sptr)) {
    /* The relayed N goes to IRCv3-aware links only: the legacy links
     * already hold this user under another numeric, and the caller
     * renumbers that face to this one (BX P) instead.  An N here would
     * make a legacy server collide the nick and KILL one side.  Every
     * IRCv3-aware server announces IPv6, so the full-IP form is the only
     * one needed. */
    bounce_set_n_sessid_hint(sptr);
    relay_hold_mark(cptr, sptr);
    sendcmdto_flag_serv_butone(user->server, CMD_NICK, cptr,
                               FLAG_IRCV3AWARE, FLAG_LAST_FLAG,
                               "%s %d %Tu %s %s %s%s%s%s %s%s :%s",
                               cli_name(sptr), cli_hopcount(sptr) + 1,
                               cli_lastnick(sptr),
                               user->username, user->realhost,
                               *tmpstr ? "+" : "", tmpstr, *tmpstr ? " " : "",
                               iptobase64(ip_base64, &cli_ip(sptr), sizeof(ip_base64), 1),
                               NumNick(sptr), cli_info(sptr));
  } else {
    bounce_set_n_sessid_hint(sptr);
    relay_hold_mark(cptr, sptr);
    /* Send full IP address to IPv6-grokking servers. */
    sendcmdto_flag_serv_butone(user->server, CMD_NICK, cptr,
                               FLAG_IPV6, FLAG_LAST_FLAG,
                               "%s %d %Tu %s %s %s%s%s%s %s%s :%s",
                               cli_name(sptr), cli_hopcount(sptr) + 1,
                               cli_lastnick(sptr),
                               user->username, user->realhost,
                               *tmpstr ? "+" : "", tmpstr, *tmpstr ? " " : "",
                               iptobase64(ip_base64, &cli_ip(sptr), sizeof(ip_base64), 1),
                               NumNick(sptr), cli_info(sptr));
    bounce_set_n_sessid_hint(sptr);
    relay_hold_mark(cptr, sptr);
    /* Send fake IPv6 addresses to pre-IPv6 servers. */
    sendcmdto_flag_serv_butone(user->server, CMD_NICK, cptr,
                               FLAG_LAST_FLAG, FLAG_IPV6,
                               "%s %d %Tu %s %s %s%s%s%s %s%s :%s",
                               cli_name(sptr), cli_hopcount(sptr) + 1,
                               cli_lastnick(sptr),
                               user->username, user->realhost,
                               *tmpstr ? "+" : "", tmpstr, *tmpstr ? " " : "",
                               iptobase64(ip_base64, &cli_ip(sptr), sizeof(ip_base64), 0),
                               NumNick(sptr), cli_info(sptr));
  }

  /* Broadcast BS A for a newly created bouncer session.  Must come AFTER
   * the N token above so that receiving servers can findNUser() the
   * primary when resolving hs_client. */
  if (auto_session && auto_session->hs_client == sptr)
    bounce_broadcast(auto_session, 'A', cli_yxx(sptr));

  /* Apply a pre-registration AWAY (IRCv3 draft/pre-away) the way a live
   * AWAY is applied: own state, session aggregation and replication,
   * network broadcast.  Here, after the N and BS A above: the AWAY and
   * BX U aw= it sends name the user and its session, and a peer that has
   * not had the introduction drops them as from an unknown numeric.
   * con_pre_away stays set -- it IS this connection's own state, and the
   * aggregation reads it.  No numerics: the pre-registration AWAY got
   * none either. */
  if (MyUser(sptr) && con_pre_away(cli_connect(sptr)))
    away_apply(sptr, sptr,
               con_pre_away(cli_connect(sptr)) == 2
                 ? (char *)"*" : con_pre_away_msg(cli_connect(sptr)),
               0);

  /* draft/metadata-2: the keys a metadata-aware client set before
   * registration (kept by the registration check in the welcome block
   * above, held in its memory until now) go to the network here, after
   * the N for the same reason as the AWAY above. */
  if (MyUser(sptr))
    metadata_announce_registered(sptr);

  clear_privs(sptr);

  /* Send user mode to client */
  if (MyUser(sptr))
  {
    struct SLink *lp;

    if (cli_webirc(sptr) && !EmptyString(cli_webirc(sptr)))
      sendcmdto_serv_butone(&me, CMD_MARK, cptr, "%s %s :%s", cli_name(cptr), MARK_WEBIRC, cli_webirc(sptr));

    for (lp = cli_marks(cptr); lp; lp = lp->next) {
      sendcmdto_serv_butone(&me, CMD_MARK, cptr, "%s %s :%s", cli_name(cptr), MARK_MARK, lp->value.cp);
    }

    if (cli_sslclifp(sptr) && !EmptyString(cli_sslclifp(sptr))) {
      sendcmdto_serv_butone(&me, CMD_MARK, cptr, "%s %s :%s", cli_name(cptr), MARK_SSLCLIFP, cli_sslclifp(sptr));
      if (feature_bool(FEAT_CERT_EXPIRY_TRACKING) && cli_sslcliexp(sptr) > 0)
        sendcmdto_serv_butone_v3(&me, CMD_MARK, cptr, "%s %s :%lu", cli_name(cptr), MARK_SSLCLIEXP, (unsigned long)cli_sslcliexp(sptr));
    }

    if (!EmptyString(cli_wsorigin(sptr)))
      sendcmdto_serv_butone_v3(&me, CMD_MARK, cptr, "%s %s :%s", cli_name(cptr), MARK_WEBSOCKET, cli_wsorigin(sptr));

    if (cli_version(sptr) && !EmptyString(cli_version(sptr))) {
      sendcmdto_serv_butone(&me, CMD_MARK, cptr, "%s %s :%s", cli_name(cptr), MARK_CVERSION, cli_version(sptr));
      SetCVersionSent(sptr);

      if (feature_bool(FEAT_CTCP_VERSIONING_CHAN)) {
        /* Announce to channel. */
        if ((chptr = FindChannel(feature_str(FEAT_CTCP_VERSIONING_CHANNAME)))) {
          if (feature_bool(FEAT_CTCP_VERSIONING_USEMSG))
            sendcmdto_channel_butone(&me, CMD_PRIVATE, chptr, &me, SKIP_DEAF | SKIP_BURST,
                                     '\0', "%H :%s has version \002%s\002", chptr,
                                     cli_name(sptr), cli_version(sptr));
          else
            sendcmdto_channel_butone(&me, CMD_NOTICE, chptr, &me, SKIP_DEAF | SKIP_BURST,
                                     '\0', "%H :%s has version \002%s\002", chptr,
                                     cli_name(sptr), cli_version(sptr));
        }
      }
    }

    if (cli_killmark(sptr) && !EmptyString(cli_killmark(sptr)))
      sendcmdto_serv_butone(&me, CMD_MARK, cptr, "%s %s :%s", cli_name(cptr), MARK_KILL, cli_killmark(sptr));

    if (IsGeoIP(sptr)) {
      if (cli_countrycode(sptr) && !EmptyString(cli_countrycode(sptr)) &&
          cli_continentcode(sptr) && !EmptyString(cli_continentcode(sptr)))
        sendcmdto_serv_butone(&me, CMD_MARK, cptr, "%s %s %s %s :%s",
                      cli_name(sptr), MARK_GEOIP, cli_countrycode(sptr),
                      cli_continentcode(sptr), cli_countryname(sptr));
    }

    client_set_privs(sptr, NULL);
    send_umode_signon(sptr);

    if ((connclass = get_client_class_conf(sptr)) != NULL)
    {
      if (!EmptyString(connclass->autojoinchan))
      {
        if (!EmptyString(connclass->autojoinnotice))
          sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :%s", sptr, connclass->autojoinnotice);

        ircd_strncpy(chan, connclass->autojoinchan, CHANNELLEN + 1);
        join[0] = cli_name(sptr);
        join[1] = chan;
        join[2] = NULL;
        m_join(sptr, sptr, 2, join);
      }
    }

    if ((cliconf = get_client_conf(sptr)) != NULL)
    {
      if (!EmptyString(cliconf->autojoinchan))
      {
        if (!EmptyString(cliconf->autojoinnotice))
          sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :%s", sptr, cliconf->autojoinnotice);

        ircd_strncpy(chan, cliconf->autojoinchan, CHANNELLEN + 1);
        join[0] = cli_name(sptr);
        join[1] = chan;
        join[2] = NULL;
        m_join(sptr, sptr, 2, join);
      }
    }

    if (connclass != NULL) {
      if (FlagHas(&connclass->restrictflags, CRFLAG_JOIN))
        SetRestrictJoin(sptr);
      if (FlagHas(&connclass->restrictflags, CRFLAG_PRIVMSG))
        SetRestrictPrivMsg(sptr);
      if (FlagHas(&connclass->restrictflags, CRFLAG_UMODE))
        SetRestrictUMode(sptr);
    }

  }

  /* Notify new local/remote user.
   * Skip aliases — they share the primary's nick, and the primary's own
   * registration already fired the LOGON for this nick. Firing here would
   * produce a phantom second "online" notification. */
  if (!IsBouncerAlias(sptr))
    check_status_watch(sptr, RPL_LOGON);

  if (catchup) {
    labeled_batch_end(sptr);
    replay_start_catchup(sptr, catchup_since, 0);
  }

  return 0;
}

/** List of user mode characters. */
static const struct UserMode {
  unsigned int flag; /**< User mode constant. */
  char         c;    /**< Character corresponding to the mode. */
} userModeList[] = {
  { FLAG_OPER,         'o' },
  { FLAG_LOCOP,        'O' },
  { FLAG_INVISIBLE,    'i' },
  { FLAG_WALLOP,       'w' },
  { FLAG_SERVNOTICE,   's' },
  { FLAG_DEAF,         'd' },
  { FLAG_CHSERV,       'k' },
  { FLAG_DEBUG,        'g' },
  { FLAG_HIDDENHOST,   'x' },
  { FLAG_NOCHAN,       'p' },
  { FLAG_COMMONCHANSONLY, 'q' },
  { FLAG_BOT,          'B' },
  { FLAG_PRIVDEAF,     'D' },
  { FLAG_HIDE_OPER,    'H' },
  { FLAG_NOIDLE,       'I' },
  { FLAG_ACCOUNTONLY,  'R' },
  { FLAG_WHOIS_NOTICE, 'W' },
  { FLAG_ADMIN,        'a' },
  { FLAG_XTRAOP,       'X' },
  { FLAG_NOLINK,       'L' },
  { FLAG_SSL,          'z' },
  { FLAG_ACCOUNT,      'r' },
  { FLAG_SETHOST,      'h' },
  { FLAG_FAKEHOST,     'f' },
  { FLAG_CLOAKHOST,    'C' },
  { FLAG_CLOAKIP,      'c' },
  { FLAG_MULTILINE_EXPAND, 'M' },
  { FLAG_NOSTORAGE,    'Y' },
  { FLAG_PM_OPTOUT,    'y' },
  { FLAG_BNC_HOLDPREF, 'b' }
};

/** Length of #userModeList. */
#define USERMODELIST_SIZE sizeof(userModeList) / sizeof(struct UserMode)

/*
 * XXX - find a way to get rid of this
 */
/** Nasty global buffer used for communications with umode_str() and others. */
static char umodeBuf[BUFSIZE];

/** Whether the session user is told of a refusal of its bouncer device's
 * nick request (437/438/433/432 and the NICKDELAY bounce NICK).  0 (the
 * owner's default for single writer): only the device that asked is told
 * -- the user did not ask.  1: the user is told as well, as before. */
#define NICK_REFUSAL_TELLS_PRIMARY 0

/** Tell the server a bouncer device's nick request came from what the
 * session user's nick now is, after this server -- the primary's, the one
 * authority for it -- accepted or refused the request.
 *
 * The device's server renamed the user before asking (m_nick()), and so
 * did every server on its side that the rename reached; all of them are in
 * @a cptr's direction.  A refusal (a ban, NICKDELAY) sends the current nick
 * back, a correction; an acceptance sends the new one: a no-op where it
 * already matches, and the tie-breaker when the primary's own rename
 * crossed the device's on the link.  It is a plain N from the user, a nick
 * change every server, stock ones too, applies.  It carries a msgid and
 * time of its own: where it changes the nick it is a new event (the
 * request's msgid is already stored on the device's side).
 * @param[in] cptr The server link the request came from.
 * @param[in] sptr The session user, ours.
 */
static void nick_request_answer(struct Client *cptr, struct Client *sptr)
{
  char msgid[64];

  if (!MyUser(sptr) || !IsServer(cptr))
    return;
  if (feature_bool(FEAT_MSGID)) {
    generate_msgid(msgid, sizeof(msgid));
    sendcmdto_set_s2s_tags(history_event_time_ms(NULL), msgid);
  }
  sendcmdto_one(sptr, CMD_NICK, cptr, "%s %Tu", cli_name(sptr),
                cli_lastnick(sptr));
  /* sendcmdto_set_s2s_tags() also armed the client-facing event time;
   * no client line belongs to this event here. */
  sendcmdto_set_client_msgid(NULL);
}

/** Send a refusal of a nick change to the bouncer device that asked for
 * it, as well as to the user: a device of ours, or another server's
 * device whose request reached us over an IRCv3-aware link (a numeric
 * addressed to a device's numeric means nothing to a legacy server).
 * @param[in] device The device that asked, or NULL.
 * @param[in] reply The numeric.
 * @param[in] arg Its argument (a channel name, or the nick asked for).
 * @param[in] secs ERR_NICKTOOFAST's wait; unused otherwise.
 */
static void nick_refusal_to_device(struct Client *device, int reply,
                                   const char *arg, time_t secs)
{
  if (!device || !IsUser(device)
      || !(MyConnect(device) || IsIRCv3Aware(cli_from(device))))
    return;
  if (reply == ERR_NICKTOOFAST)
    send_reply(device, reply, arg, secs);
  else
    send_reply(device, reply, arg);
}

/** Refuse a nick change another server's bouncer device asked its session
 * user, our client, for, before set_nick_name()'s own checks: the nick is
 * held here by someone else (433, nick_change_meets() says
 * NICK_MEET_REFUSE), juped here (433), or not a valid nick here (432).
 * As a ban or NICKDELAY refuses it: the user and the device that asked
 * are told, the user keeps its nick, nobody is killed, and a device's
 * server that renamed already (an alias-numeric N, @a cptr a link) is
 * answered with the user's nick (the correction).  A BX W request
 * (@a cptr is &me) renamed nothing and needs no answer.
 * @param[in] cptr The server link the request came from, or &me.
 * @param[in] sptr The session user, ours.
 * @param[in] device The device that asked, or NULL.
 * @param[in] reply ERR_NICKNAMEINUSE or ERR_ERRONEUSNICKNAME.
 * @param[in] nick The nick asked for.
 * @return Zero.
 */
/** The NICK event set_nick_name_event() armed (empty: none). */
static char nick_event_msgid[64] = "";
static uint64_t nick_event_ms = 0;

/** See s_user.h. */
void set_nick_name_event(const char *msgid, uint64_t time_ms)
{
  if (msgid && msgid[0]) {
    ircd_strncpy(nick_event_msgid, msgid, sizeof(nick_event_msgid));
    nick_event_ms = time_ms;
  } else {
    nick_event_msgid[0] = '\0';
    nick_event_ms = 0;
  }
}

int set_nick_name_refused(struct Client *cptr, struct Client *sptr,
                          struct Client *device, int reply,
                          const char *nick)
{
  if (!device || NICK_REFUSAL_TELLS_PRIMARY)
    send_reply(sptr, reply, nick);
  nick_refusal_to_device(device, reply, nick, 0);
  nick_request_answer(cptr, sptr);
  return 0;
}

/** Try to set a user's nickname.
 * If \a sptr is a server, the client is being introduced for the first time.
 * @param[in] cptr Client to set nickname.
 * @param[in] sptr Client sending the NICK.
 * @param[in] nick New nickname.
 * @param[in] parc Number of arguments to NICK.
 * @param[in] parv Argument list to NICK.
 * @return CPTR_KILLED if \a cptr was killed, else 0.
 */
int set_nick_name(struct Client* cptr, struct Client* sptr,
                  const char* nick, int parc, char* parv[],
                  int svsnick)
{
  return set_nick_name_device(cptr, sptr, NULL, nick, parc, parv, svsnick);
}

/** set_nick_name() for a nick change a bouncer device asked its session
 * user for.
 * @param[in] device The device whose NICK this is, when it is another
 * server's (ms_nick() rewrote its request to our primary, and @a cptr is
 * the link it came over).  A device of ours is @a cptr itself and is found
 * without it (m_nick() rewrote its request to the primary, here or not).
 */
int set_nick_name_device(struct Client* cptr, struct Client* sptr,
                         struct Client* device, const char* nick,
                         int parc, char* parv[], int svsnick)
{
  /* The device that asked: given, or our connection the NICK came from
   * when the rename is its primary's (cptr == sptr for the user's own
   * NICK, and for SVSNICK). */
  if (!device && cptr != sptr && MyUser(cptr))
    device = cptr;

  if (IsServer(sptr)) {

    /*
     * A server introducing a new client, change source
     */
    struct Client* new_client = make_client(cptr, STAT_UNKNOWN);
    assert(0 != new_client);

    cli_hopcount(new_client) = atoi(parv[2]);
    cli_lastnick(new_client) = atoi(parv[3]);

    /*
     * Set new nick name.
     */
    strcpy(cli_name(new_client), nick);
    cli_user(new_client) = make_user(new_client);
    cli_user(new_client)->server = sptr;
    SetRemoteNumNick(new_client, parv[parc - 2]);
    /*
     * IP# of remote client
     */
    base64toip(parv[parc - 3], &cli_ip(new_client));

    add_client_to_list(new_client);
    hAddClient(new_client);

    cli_serv(sptr)->ghost = 0;        /* :server NICK means end of net.burst */
    ircd_strncpy(cli_username(new_client), parv[4], USERLEN + 1);
    ircd_strncpy(cli_user(new_client)->username, parv[4], USERLEN + 1);
    ircd_strncpy(cli_user(new_client)->host, parv[5], HOSTLEN + 1);
    ircd_strncpy(cli_user(new_client)->realhost, parv[5], HOSTLEN + 1);
    ircd_strncpy(cli_info(new_client), parv[parc - 1], REALLEN + 1);

    Count_newremoteclient(UserStats, sptr);

    if (parc > 7 && *parv[6] == '+') {
      /* (parc-4) -3 for the ip, numeric nick, realname */
      set_user_mode(cptr, new_client, parc-7, parv+4, ALLOWMODES_ANY);
    }

    return register_user(cptr, new_client);
  }
  else if ((cli_name(sptr))[0]) {
    /*
     * Client changing its nick
     *
     * If the client belongs to me, then check to see
     * if client is on any channels where it is currently
     * banned.  If so, do not allow the nick change to occur.
     */
    if (MyUser(sptr)) {
      const char* channel_name;
      struct Membership *member;
      if ((channel_name = find_no_nickchange_channel(sptr))
          && !IsXtraOp(sptr) && !svsnick) {
        if (!device || NICK_REFUSAL_TELLS_PRIMARY)
          send_reply(sptr, ERR_BANNICKCHANGE, channel_name);
        nick_refusal_to_device(device, ERR_BANNICKCHANGE, channel_name, 0);
        nick_request_answer(cptr, sptr);
        return 0;
      }
      /*
       * Refuse nick change if the last nick change was less
       * then 30 seconds ago. This is intended to get rid of
       * clone bots doing NICK FLOOD. -SeKs
       * If someone didn't change their nick for more then 60 seconds
       * however, allow to do two nick changes immediately after another
       * before limiting the nick flood. -Run
       *
       * Use sptr, not cptr: the MyUser block operates on the user, but
       * cptr can be the incoming server link rather than the user when
       * an alias-source NICK was rewritten to its local primary (see
       * m_nick.c:401), or under SVSNICK / oper-forced rename paths.
       */
      if (nick_delay_refuses(&cli_nextnick(sptr), CurrentTime,
                             feature_int(FEAT_NICKDELAY))) {
        if (!device || NICK_REFUSAL_TELLS_PRIMARY) {
          send_reply(sptr, ERR_NICKTOOFAST, parv[1],
                     cli_nextnick(sptr) - CurrentTime);
          /* Send error message */
          sendcmdto_one(sptr, CMD_NICK, sptr, "%s", cli_name(sptr));
          /* bounce NICK to user */
        }
        nick_refusal_to_device(device, ERR_NICKTOOFAST, parv[1],
                               cli_nextnick(sptr) - CurrentTime);
        /* The bounce NICK goes to the device that asked, when it is ours
         * (a NICK line cannot be sent to another server's client). */
        if (device && MyUser(device))
          sendcmdto_one(device, CMD_NICK, device, "%s", cli_name(device));
        nick_request_answer(cptr, sptr);
        return 0;                /* ignore nick change! */
      }
      /* Invalidate all bans against the user so we check them again */
      for (member = (cli_user(sptr))->channel; member;
	   member = member->next_channel) {
        ClearBanValid(member);
        ClearBanValidNick(member);
        ClearBanValidQuiet(member);
        ClearExceptValid(member);
        ClearExceptValidNick(member);
        ClearExceptValidQuiet(member);
      }
    }
    else if (device && MyUser(device)) {
      /* A device of ours asks for its primary's rename, and the primary is
       * on another server, which judges it (bans, its own NICKDELAY) and
       * answers (nick_request_answer()).  The device's own connection
       * still has a NICKDELAY here -- its own, never the primary's: the
       * primary's Connection on this server is its link's. */
      if (nick_delay_refuses(&cli_nextnick(device), CurrentTime,
                             feature_int(FEAT_NICKDELAY))) {
        send_reply(device, ERR_NICKTOOFAST, parv[1],
                   cli_nextnick(device) - CurrentTime);
        sendcmdto_one(device, CMD_NICK, device, "%s", cli_name(device));
        return 0;
      }
    }
    /*
     * Also set 'lastnick' to current time, if changed.
     */
    if (0 != ircd_strcmp(parv[0], nick))
      cli_lastnick(sptr) = (sptr == cptr) ? TStime() : atoi(parv[2]);

    /*
     * Client just changing his/her nick. If he/she is
     * on a channel, send note of change to all clients
     * on that channel. Propagate notice to other servers.
     */
    /* Check for case-only nick changes — suppress MONITOR notifications */
    {
    int case_only_change = IsUser(sptr) && (ircd_strcmp(cli_name(sptr), nick) == 0);
    if (IsUser(sptr)) {
      /* The event's msgid and time: the live NICK, the stored rows, the
       * relay and the device pass below all carry them. */
      char nick_msgid[64] = "";
      uint64_t nick_ms;

      /* Notify exit user — skip for case-only nick changes (same nick per
       * RFC1459) and for aliases (which share the primary's nick; the
       * primary's own NICK handling fires the LOGOFF for this nick). */
      if (!case_only_change && !IsBouncerAlias(sptr))
        check_status_watch(sptr, RPL_LOGOFF);

      /* Generate msgid for NICK change so clients get @msgid tag */
      {
        /* The event's ONE msgid and time, from one source.  A remote
         * nick change reuses the tags its NICK line carried (cptr's
         * stash), so all servers share one id -- but only while cptr's
         * link is the one whose line is being handled.  SVSNICK passes
         * the target user as cptr, and its stash is the target's link's
         * last line, wherever the SVSNICK came from: another event,
         * whose msgid and time the NICK went out and was stored under.
         * Without such a source, mint, as for a local change.  Our own
         * user renamed from a link is another server's bouncer device's
         * request (ms_nick()): the device's server stored and relayed it
         * under the tags it sent, so this side does too. */
        struct Client *tag_src = ((!MyUser(sptr) || IsServer(cptr))
                                  && sendcmdto_stash_is_current(cptr)
                                  && cli_s2s_msgid(cptr)[0]) ? cptr : NULL;

        /* An armed event (set_nick_name_event(): SVSNICK) wins: its
         * caller chose it from the SVSNICK line, or minted it to send on
         * the SVSNICK it relays. */
        if (nick_event_msgid[0] && feature_bool(FEAT_MSGID)) {
          ircd_strncpy(nick_msgid, nick_event_msgid, sizeof(nick_msgid));
          nick_ms = nick_event_ms ? nick_event_ms : history_event_time_ms(NULL);
        } else {
          if (feature_bool(FEAT_MSGID)) {
            if (tag_src)
              ircd_strncpy(nick_msgid, cli_s2s_msgid(tag_src), sizeof(nick_msgid));
            else
              generate_msgid(nick_msgid, sizeof(nick_msgid));
          }
          /* After any mint: the origin's tag time for a reused msgid, the
           * mint time for a minted one.  The live NICK, the stored rows
           * and the relay all carry it. */
          nick_ms = history_event_time_ms(tag_src);
        }
        set_nick_name_event(NULL, 0);
        if (feature_bool(FEAT_MSGID))
          sendcmdto_set_client_event(nick_msgid, nick_ms);

        /* If sender has a labeled-response label, send them a labeled NICK
         * echo first, then skip them in the broadcast to other members.
         * The user's own bouncer devices here are left to the device pass
         * below, which tells each of them once, in a channel or not (a
         * device is a member of its primary's channels, and was told
         * twice). */
        if (MyConnect(sptr) && cli_label(sptr)[0]
            && feature_bool(FEAT_CAP_labeled_response)
            && LabeledResponseInUse(sptr)) {
          sendcmdto_one_tags(sptr, CMD_NICK, sptr, ":%s", nick);
          if (IsAccount(sptr))
            sendcmdto_common_channels_but_devices(sptr, CMD_NICK, sptr, ":%s", nick);
          else
            sendcmdto_common_channels_butone(sptr, CMD_NICK, sptr, ":%s", nick);
        } else if (IsAccount(sptr)) {
          sendcmdto_common_channels_but_devices(sptr, CMD_NICK, NULL, ":%s", nick);
        } else {
          sendcmdto_common_channels_butone(sptr, CMD_NICK, NULL, ":%s", nick);
        }

        sendcmdto_set_client_msgid(NULL);

#ifdef USE_ROCKSDB
        /* Store NICK event in chathistory for each common channel.
         * cli_name(sptr) still has the OLD nick at this point. */
        /* Receiver-side storage (see store_kick_event): remote nick
         * changes store too, under the unified msgid. */
        if (history_is_available() && feature_bool(FEAT_CHATHISTORY_STORE)) {
          struct Membership *chan;
          char timestamp[32];
          char old_sender[HISTORY_SENDER_LEN];
          char owner[HTC_OWNER_MAX];
          const char *account = (cli_user(sptr) && cli_user(sptr)->account[0])
                                ? cli_user(sptr)->account : NULL;

          /* The rows' trim owner: the client whose account they carry. */
          history_owner_of(owner, sizeof(owner), sptr);

          ircd_snprintf(0, old_sender, sizeof(old_sender), "%s!%s@%s",
                        cli_name(sptr), cli_user(sptr)->username, cli_user(sptr)->host);

          /* Same event time the live NICK was tagged with (above) */
          history_format_ms(timestamp, sizeof(timestamp), nick_ms);

          for (chan = cli_user(sptr)->channel; chan; chan = chan->next_channel) {
            /* The storage gate every channel row passes (W5 Task 13), per
             * channel: our own user's NICK is ours; a remote one is stored
             * only where a member of ours is in the channel; and the
             * CHATHISTORY_REQUIRE_AUTH rule.  No row in a +P channel, nor
             * where the user is hidden (+D) or a zombie: the channel was
             * not shown this NICK (H9 fix round). */
            if (!channel_store_member_wanted(chan, MyUser(sptr)))
              continue;
            history_store_message(nick_msgid, timestamp, chan->channel->chname,
                                  NULL, old_sender, account, HISTORY_NICK,
                                  nick, NULL, owner);
          }
        }
#endif

      /* Set S2S msgid override so NICK relay carries same msgid as local storage.
       * Static globals survive past the nick_msgid scope closure. */
      if (nick_msgid[0]) {
        /* The same event time the rows were stored with (above), so every
         * server stores this msgid at ONE time (audit 2026-09-06 #16). */
        sendcmdto_set_s2s_tags(nick_ms, nick_msgid);
        sendcmdto_want_s2s_tags(1);
      }
      }
      add_history(sptr, 1);
      /* Another server's device asked for another server's user (we are
       * a middle server on a route without BX W, its server renamed
       * already): toward the primary the line keeps the device's
       * numeric, so the primary's server judges it as a device's request
       * (under the primary's numeric it is dropped there as a fake
       * direction); elsewhere the primary's. */
      if (device && !MyConnect(device) && !MyUser(sptr))
        sendcmdto_set_alias_source(device);
      sendcmdto_serv_butone(sptr, CMD_NICK, cptr, "%s %Tu", nick,
                            cli_lastnick(sptr));

      /* BX N: sync nick change to aliases if user has any */
      if (MyUser(sptr) && IsAccount(sptr)) {
        struct BouncerSession *bsess = bounce_get_session(sptr);
        if (bsess && bsess->hs_alias_count > 0) {
          sendcmdto_serv_butone_v3(&me, CMD_BOUNCER_TRANSFER, cptr,
                                "N %s%s %s %Tu",
                                cli_yxx(cli_user(sptr)->server), cli_yxx(sptr),
                                nick, cli_lastnick(sptr));
        }
      }

      /* Local-alias rename pass.  Aliases are mirrors of the primary;
       * their nick must follow.  BX N (above) covers aliases on remote
       * servers, but two cases require a direct local rename here:
       *   1) Aliases on the primary's home server — BX N is broadcast
       *      to peers but doesn't loop back to ourselves.
       *   2) The /nick was issued from an alias on this server (m_nick
       *      rewrote sptr to a remote primary) — BX N is gated on
       *      MyUser(sptr) and is skipped, so other servers learn via
       *      the primary's home-server BX N triggered when it
       *      processes our NICK relay.  Either way, our local aliases
       *      need their cli_name updated here.
       * Aliases are not in the nick hash, so no hRemClient/hAddClient.
       * This is each local device's one NICK line (the channel walk above
       * skipped them), with the event's msgid and time, and the label of
       * the device whose own NICK this answers. */
      if (IsAccount(sptr) && IsUser(sptr)) {
        struct AccountSessions *as_sib =
            bounce_find_by_account(cli_user(sptr)->account);
        if (nick_msgid[0])
          sendcmdto_set_client_event(nick_msgid, nick_ms);
        if (as_sib) {
          struct BouncerSession *sib_session;
          for (sib_session = as_sib->as_sessions; sib_session;
               sib_session = sib_session->hs_anext) {
            int sib_i;
            for (sib_i = 0; sib_i < sib_session->hs_alias_count; sib_i++) {
              struct Client *sib_alias =
                  findNUser(sib_session->hs_aliases[sib_i].ba_numeric);
              if (sib_alias && IsBouncerAlias(sib_alias)
                  && cli_alias_primary(sib_alias) == sptr
                  && MyConnect(sib_alias)) {
                /* Notify the alias's own socket of the rename FIRST,
                 * while cli_name(sib_alias) still holds the OLD nick so
                 * the line prefix carries it.  Without this echo, the
                 * alias's IRC client retains the old nick in its UI even
                 * though the server's cli_name is already up to date —
                 * violating the lockstep invariant from the alias's POV
                 * (bouncer-design-intent.md §"Nick lockstep invariant"). */
                sendcmdto_one_event(sib_alias, CMD_NICK, sib_alias,
                                    sib_alias == device, ":%s", nick);
                /* Its own request (BX W) for this nick is answered: a
                 * return of it can no longer be applied. */
                if (cli_nickask_ts(sib_alias)
                    && 0 == strcmp(cli_nickask(sib_alias), nick))
                  cli_nickask_ts(sib_alias) = 0;
                ircd_strncpy(cli_name(sib_alias), nick, NICKLEN + 1);
                cli_name(sib_alias)[NICKLEN] = '\0';
              } else if (sib_alias && IsBouncerAlias(sib_alias)
                         && cli_alias_primary(sib_alias) == sptr) {
                /* Another server's device: no socket here to tell, but
                 * its name must follow too.  A promote of it here puts
                 * that name in our nick hash and on the wire (BX P);
                 * left stale, the promoted user kept its old nick here
                 * while every other server had the new one.  (The BX N
                 * handler does the same on the other servers; BX N is
                 * never sent back to the primary's own server.) */
                ircd_strncpy(cli_name(sib_alias), nick, NICKLEN + 1);
                cli_name(sib_alias)[NICKLEN] = '\0';
              }
            }
          }
        }
        sendcmdto_set_client_msgid(NULL);
      }
    }
    else
      sendcmdto_one(sptr, CMD_NICK, sptr, ":%s", nick);

    /*
     * Send out a connexit notice for the nick change before
     * cli_name(sptr) is overwritten with the new nick. -reed
     */
    if (MyUser(sptr) && feature_bool(FEAT_CONNEXIT_NOTICES))
      sendto_opmask_butone_global(&me, SNO_NICKCHG,
                         "Nick change: From %s to %s [%s@%s] <%s%s>",
                         cli_name(sptr), nick,
                         cli_user(sptr)->username,
                         cli_user(sptr)->realhost,
                         NumNick(sptr) /* Two %'s */
                         );

    if ((cli_name(sptr))[0])
      hRemClient(sptr);
    strcpy(cli_name(sptr), nick);
    hAddClient(sptr);
    /* A connection of ours renamed: any request it made as a device
     * (BX W) is overtaken -- a late return of it must not undo this. */
    if (MyConnect(sptr))
      cli_nickask_ts(sptr) = 0;
    /* A session's primary or held ghost renamed (its own NICK, an
     * SVSNICK, a device's request): its stored record carries the nick
     * it had when last written, and a crash-restore would bring the
     * session back under that -- while the old nick, free now, may be
     * taken and kept by someone else, and two ghosts then come back.
     * Write the new one now, not at the next persist tick: a crash
     * inside the tick's window was that case.  A failed write leaves it
     * to the tick; a session with no holder here writes nothing. */
    {
      struct BouncerSession *nick_sess = bounce_session_of_primary(sptr);

      if (nick_sess && nick_sess->hs_client == sptr)
        bounce_session_persist_now(nick_sess, 0);
    }

    /* Notify change nick local/remote user — skip for case-only changes
     * and for aliases (shared primary nick — see RPL_LOGOFF site above). */
    if (!case_only_change && !IsBouncerAlias(sptr))
      check_status_watch(sptr, RPL_LOGON);
    } /* end case_only_change scope */

    /* A device's request from another server: the answer goes back. */
    nick_request_answer(cptr, sptr);
  }
  else {
    /* Local client setting NICK the first time */
    Debug((DEBUG_INFO, "set_nick_name: first NICK for %p (fd %d): setting cli_name to '%s'",
           (void*)sptr, cli_fd(sptr), nick));
    strcpy(cli_name(sptr), nick);
    hAddClient(sptr);
    /* A registration the bouncer deferred has no auth request left (it
     * completed); a peer's N took its nick meanwhile (m_nick.c).  With a
     * nick again, it waits for the drain once more.  W3 12c-2b fix 2. */
    if (!cli_auth(sptr)) {
      if (!bounce_is_pending_registration(sptr)
          && bounce_defer_registration(sptr) == 0)
        bounce_schedule_registration_drain();
      return 0;
    }
    return auth_set_nick(cli_auth(sptr), nick);
  }
  return 0;
}

/** Calculate the hash value for a target.
 * @param[in] target Pointer to target, cast to unsigned int.
 * @return Hash value constructed from the pointer.
 */
static unsigned char hash_target(unsigned int target)
{
  return (unsigned char) (target >> 16) ^ (target >> 8);
}

/** Records \a target as a recent target for \a sptr.
 * @param[in] sptr User who has sent to a new target.
 * @param[in] target Target to add.
 */
void
add_target(struct Client *sptr, void *target)
{
  /* Ok, this shouldn't work esp on alpha
  */
  unsigned char  hash = hash_target((unsigned long) target);
  unsigned char* targets;
  int            i;
  assert(0 != sptr);
  assert(cli_local(sptr));

  targets = cli_targets(sptr);

  /* 
   * Already in table?
   */
  for (i = 0; i < MAXTARGETS; ++i) {
    if (targets[i] == hash)
      return;
  }
  /*
   * New target
   */
  memmove(&targets[RESERVEDTARGETS + 1],
          &targets[RESERVEDTARGETS], MAXTARGETS - RESERVEDTARGETS - 1);
  targets[RESERVEDTARGETS] = hash;
}

/** Check whether \a sptr can send to or join \a target yet.
 * @param[in] sptr User trying to join a channel or send a message.
 * @param[in] target Target of the join or message.
 * @param[in] name Name of the target.
 * @param[in] created If non-zero, trying to join a new channel.
 * @return Non-zero if too many target changes; zero if okay to send.
 */
int check_target_limit(struct Client *sptr, void *target, const char *name,
    int created)
{
  unsigned char hash = hash_target((unsigned long) target);
  int            i;
  unsigned char* targets;

  assert(0 != sptr);
  assert(cli_local(sptr));
  targets = cli_targets(sptr);

  /* Is target limiting even enabled? */
  if (!feature_bool(FEAT_TARGET_LIMITING))
    return 0;

  /* Is the client exempt from target limiting */
  if (find_except_conf(sptr, EFLAG_TARGLIMIT))
    return 0;

  /*
   * Same target as last time?
   */
  if (targets[0] == hash)
    return 0;
  for (i = 1; i < MAXTARGETS; ++i) {
    if (targets[i] == hash) {
      memmove(&targets[1], &targets[0], i);
      targets[0] = hash;
      return 0;
    }
  }
  /*
   * New target
   */
  if (!created) {
    if (CurrentTime < cli_nexttarget(sptr)) {
      /* If user is invited to channel, give him/her a free target */
      if (IsChannelName(name) && IsInvited(sptr, target))
        return 0;

      if (cli_nexttarget(sptr) - CurrentTime < TARGET_DELAY + 8) {
        /*
         * No server flooding
         */
        cli_nexttarget(sptr) += 2;
        send_reply(sptr, ERR_TARGETTOOFAST, name,
                   cli_nexttarget(sptr) - CurrentTime);
      }
      return 1;
    }
    else {
      cli_nexttarget(sptr) += TARGET_DELAY;
      if (cli_nexttarget(sptr) < CurrentTime - (TARGET_DELAY * (MAXTARGETS - 1)))
        cli_nexttarget(sptr) = CurrentTime - (TARGET_DELAY * (MAXTARGETS - 1));
    }
  }
  memmove(&targets[1], &targets[0], MAXTARGETS - 1);
  targets[0] = hash;
  return 0;
}

/** Allows a channel operator to avoid target change checks when
 * sending messages to users on their channel.
 * @param[in] source User sending the message.
 * @param[in] nick Destination of the message.
 * @param[in] channel Name of channel being sent to.
 * @param[in] text Message to send.
 * @param[in] is_notice If non-zero, use CNOTICE instead of CPRIVMSG.
 */
/* Added 971023 by Run. */
int whisper(struct Client* source, const char* nick, const char* channel,
            const char* text, int is_notice)
{
  struct Client*     dest;
  struct Channel*    chptr;
  struct Membership* membership;
  char               cutbuf[BUFSIZE];

  assert(0 != source);
  assert(0 != nick);
  assert(0 != channel);
  assert(MyUser(source));

  if (!(dest = FindUser(nick))) {
    return send_reply(source, ERR_NOSUCHNICK, nick);
  }
  if (!(chptr = FindChannel(channel))) {
    return send_reply(source, ERR_NOSUCHCHANNEL, channel);
  }
  /*
   * compare both users channel lists, instead of the channels user list
   * since the link is the same, this should be a little faster for channels
   * with a lot of users
   */
  for (membership = cli_user(source)->channel; membership; membership = membership->next_channel) {
    if (chptr == membership->channel)
      break;
  }
  if (0 == membership) {
    return send_reply(source, ERR_NOTONCHANNEL, chptr->chname);
  }
  /* A device by its primary's status (find_acting_member(), #305). */
  membership = find_acting_member(chptr, source);
  if (!membership || IsZombie(membership) || !IsVoicedOrOpped(membership)) {
    return send_reply(source, ERR_VOICENEEDED, chptr->chname);
  }
  /*
   * lookup channel in destination
   */
  assert(0 != cli_user(dest));
  for (membership = cli_user(dest)->channel; membership; membership = membership->next_channel) {
    if (chptr == membership->channel)
      break;
  }
  if (0 == membership || IsZombie(membership)) {
    return send_reply(source, ERR_USERNOTINCHANNEL, cli_name(dest), chptr->chname);
  }

  if (IsAccountOnly(dest) && !IsAccount(source) && !IsOper(source) && (dest != source)) {
    send_reply(source, ERR_ACCOUNTONLY, cli_name(dest), (is_notice) ? "CNOTICE" : "CPRIVMSG", cli_name(dest));
    return 0;
  }

  if (IsPrivDeaf(dest) && !IsOper(source) && (dest != source)) {
    send_reply(source, ERR_PRIVDEAF, cli_name(dest), (is_notice) ? "CNOTICE" : "CPRIVMSG", cli_name(dest));
    return 0;
  }

  /* SILENCE after +R and +D, and answered as a delivered one is (RPL_AWAY
   * to a CPRIVMSG to an away target), so the answer never tells a
   * silenced sender apart (#227).  Nothing is remembered for the sender's
   * history, unlike a silenced PRIVMSG (store_silenced_private_history()):
   * this server stores no row for a delivered CPRIVMSG or CNOTICE either
   * (below: no msgid, no echo, no store), so there is no row to stand in
   * for. */
  if (is_silenced_private(source, dest)) {
    if (!is_notice && cli_user(dest)->away)
      send_reply(source, RPL_AWAY, cli_name(dest), away_text_for(source, cli_user(dest)->away));
    return 0;
  }

  /* The recipient gets ":nick!user@host PRIVMSG|NOTICE <their nick> :" --
   * the channel parameter is gone -- so cut the text to that line once,
   * here (relay_cut_text), not per recipient at output.  Not for a
   * service (ChanServ sits in channels): it reads the P10 line, whole. */
  if (!IsServiceClient(dest))
    text = relay_cut_text(source, is_notice ? MSG_NOTICE : MSG_PRIVATE,
                          strlen(cli_name(dest)), 0, text, cutbuf, sizeof(cutbuf));

  if (is_notice)
    sendcmdto_one(source, CMD_NOTICE, dest, "%C :%s", dest, text);
  else
  {
    if (cli_user(dest)->away)
      send_reply(source, RPL_AWAY, cli_name(dest), away_text_for(source, cli_user(dest)->away));
    sendcmdto_one(source, CMD_PRIVATE, dest, "%C :%s", dest, text);
  }
  return 0;
}


/** Send a user mode change for \a cptr to neighboring servers.
 * @param[in] cptr User whose mode is changing.
 * @param[in] sptr Client who sent us the mode change message.
 * @param[in] old Prior set of user flags.
 * @param[in] prop If non-zero, also include FLAG_OPER.
 */
void send_umode_out(struct Client *cptr, struct Client *sptr,
                    struct Flags *old, int prop)
{
  int i;
  struct Client *acptr;

  send_umode(NULL, sptr, old, prop ? SEND_UMODES : SEND_UMODES_BUT_OPER);

  for (i = HighestFd; i >= 0; i--)
  {
    if ((acptr = LocalClientArray[i]) && IsServer(acptr) &&
        (acptr != cptr) && (acptr != sptr) && *umodeBuf)
      sendcmdto_one(sptr, CMD_MODE, acptr, "%s %s", cli_name(sptr), umodeBuf);
  }
  if (cptr && MyUser(cptr))
    send_umode(cptr, sptr, old, ALL_UMODES);
}


/** send_umode_out() for a mode change a local device (alias) made to its
 * session's primary on ANOTHER server.
 *
 * The line used to go to every link under the primary's numeric.  The
 * primary's own server drops a line for its user that arrives from another
 * server (a wrong direction), so it never learned the change: it told
 * nobody behind it, the primary's socket was not told, and a -o left that
 * server, the legacy servers behind it and X3 holding an oper.
 *
 * Toward the primary's server the line now goes under the DEVICE's numeric,
 * the carrier /OPER on a device already uses (m_mode.c, "Alias->primary
 * mode sync"): that server applies it to its user as a server's mode
 * change, tells the socket and its own devices, and announces it under the
 * primary's numeric to every link.  The other links are told here, under
 * the primary's numeric, as before.  The user rules (no self +o, the +p
 * rule) were applied by this server, where the device typed the command.
 *
 * @param[in] device  The local device that changed the mode.
 * @param[in] primary Its session's primary, another server's user.
 * @param[in] old     The primary's flags before the change.
 * @param[in] prop    If non-zero, also include FLAG_OPER. */
static void send_umode_out_device(struct Client *device, struct Client *primary,
                                  struct Flags *old, int prop)
{
  struct Client *toward = cli_from(primary);
  struct Client *acptr;
  int i;

  send_umode(NULL, primary, old, prop ? SEND_UMODES : SEND_UMODES_BUT_OPER);

  for (i = HighestFd; i >= 0; i--)
  {
    if (!(acptr = LocalClientArray[i]) || !IsServer(acptr) || !*umodeBuf)
      continue;
    sendcmdto_one(acptr == toward ? device : primary, CMD_MODE, acptr,
                  "%s %s", cli_name(primary), umodeBuf);
  }
  send_umode(device, primary, old, ALL_UMODES);
}


/** The first half of telling the network about an /OPER on a device, for a
 * primary that is ANOTHER server's user: the device's own mode line, under
 * the device's numeric, toward that server only.  It applies the line to
 * its user and takes the device's privilege list for it (m_mode.c).
 *
 * Sent BEFORE the session sync, as it always was: the sync sends the
 * session's notice mask (BX K) to the primary's server, and a mask that
 * arrives before the +o is cut down to a non-oper's there and kept so.
 *
 * @param[in] device     The local device that opered.
 * @param[in] primary    Its session's primary.
 * @param[in] device_old The device's flags before the grant. */
void send_umode_out_device_toward_primary(struct Client *device,
                                          struct Client *primary,
                                          struct Flags *device_old)
{
  struct Client *toward;
  int global = (IsOper(device) && HasPriv(device, PRIV_PROPAGATE)) ? 1 : 0;

  if (MyConnect(primary))
    return;
  toward = cli_from(primary);
  if (!IsIRCv3Aware(toward))
    return;
  send_umode(NULL, device, device_old,
             global ? SEND_UMODES : SEND_UMODES_BUT_OPER);
  if (*umodeBuf)
    sendcmdto_one(device, CMD_MODE, toward, "%s %s", cli_name(primary),
                  umodeBuf);
}

/** Tell the network that a session's user became an oper by an /OPER on
 * one of its devices, here: the session sync has just given @a primary
 * (our user, or our copy of another server's) the device's oper state.
 *
 * Under the PRIMARY's numeric, the one every server knows: its privilege
 * list (a global grant only), then its mode change.  The device's own
 * mode line used to go to every link under the device's numeric, which a
 * legacy server and X3 do not know; and a fork server that had already
 * set +o on its copy passed on no change when the primary's server
 * announced it -- so the legacy servers and X3 behind it never saw the
 * oper (a device beside its primary, and a device between the primary's
 * server and them).
 *
 * The link toward a primary on another server is not told here: it got the
 * DEVICE's line before the sync (send_umode_out_device_toward_primary()),
 * and its server tells its own side.  A local grant (+O) is no network
 * state: no list is sent, and the mode change goes without +o.
 *
 * @param[in] device      The local device that opered.
 * @param[in] primary     Its session's primary.
 * @param[in] primary_old The primary's flags before the session sync. */
void send_umode_out_device_oper(struct Client *device, struct Client *primary,
                                struct Flags *primary_old)
{
  struct Client *toward = MyConnect(primary) ? NULL : cli_from(primary);
  struct Client *acptr;
  char modes[BUFSIZE];
  /* What the DEVICE was granted decides what is announced, never what
   * our copy of the primary happens to hold: a global grant is +o with
   * PRIV_PROPAGATE on the connection that authenticated. */
  int global = (IsOper(device) && HasPriv(device, PRIV_PROPAGATE)) ? 1 : 0;
  int i;

  send_umode(NULL, primary, primary_old,
             global ? SEND_UMODES : SEND_UMODES_BUT_OPER);
  ircd_strncpy(modes, umodeBuf, sizeof(modes));

  /* A first hop that does not know devices: told as every other link. */
  if (toward && !IsIRCv3Aware(toward))
    toward = NULL;

  for (i = HighestFd; i >= 0; i--)
  {
    if (!(acptr = LocalClientArray[i]) || !IsServer(acptr))
      continue;
    if (acptr == toward)
      continue;   /* told already: send_umode_out_device_toward_primary() */
    if (global)
      client_send_privs(cli_user(primary)->server, acptr, primary);
    if (*modes)
      sendcmdto_one(primary, CMD_MODE, acptr, "%s %s", cli_name(primary), modes);
  }
}


/** Call \a fmt for each Client named in \a names.
 * @param[in] sptr Client requesting information.
 * @param[in] names Space-delimited list of nicknames.
 * @param[in] rpl Base reply string for messages.
 * @param[in] fmt Formatting callback function.
 */
void send_user_info(struct Client* sptr, char* names, int rpl, InfoFormatter fmt)
{
  char*          name;
  char*          p = 0;
  int            arg_count = 0;
  int            users_found = 0;
  struct Client* acptr;
  struct MsgBuf* mb;

  assert(0 != sptr);
  assert(0 != names);
  assert(0 != fmt);

  mb = msgq_make(sptr, rpl_str(rpl), cli_name(&me), cli_name(sptr));

  for (name = ircd_strtok(&p, names, " "); name; name = ircd_strtok(&p, 0, " ")) {
    if ((acptr = FindUser(name))) {
      if (users_found++)
	msgq_append(0, mb, " ");
      (*fmt)(acptr, sptr, mb);
    }
    if (5 == ++arg_count)
      break;
  }
  send_reply_buffer(sptr, mb);
  msgq_clean(mb);
}

/** Tell the clients that see \a cptr, and \a cptr itself, that its
 * user@host becomes \a user@\a host: CHGHOST to the chghost clients in its
 * channels and to its own connection if it negotiated chghost.  Call it
 * before the new user@host is stored, so the line's prefix is the old one
 * (the chghost spec's ":nick!olduser@oldhost CHGHOST newuser newhost").
 * The caller arms the event's msgid; the user's own copy carries it, as an
 * event's line (sendcmdto_one_event()), not as an answer to a command.
 */
static void send_chghost(struct Client *cptr, const char *user,
                         const char *host)
{
  sendcmdto_common_channels_capab_butone(cptr, CMD_CHGHOST, cptr,
                CAP_CHGHOST, CAP_NONE, "%s %s", user, host);
  if (MyConnect(cptr) && CapOwnHas(cptr, CAP_CHGHOST))
    sendcmdto_one_event(cptr, CMD_CHGHOST, cptr, 0, "%s %s", user, host);
}

/** The host the host-hiding rules give \a cptr as it is now: its sethost,
 * its fake host, its account's hidden host, its cloaked host, or, under a
 * style that names none of them, its real host.  Reads the client's
 * flags, account, sethost, fake host and real host, and computes its
 * cloak when a rule needs one that is not there yet (user_setcloaked()).
 * Tells nobody and stores nothing else: hide_hostmask() does that.
 * @param[in,out] cptr The user.
 * @param[out] newhost The host the rules give, HOSTLEN + 1 bytes.
 * @param[out] newuser The user a sethost of the form user\@host names,
 *   USERLEN + 1 bytes; empty when the rules name none.
 * @return 1 when a rule applies; 0 when the client is not hidden (+x) or
 *   no rule applies to it (a style that hides nothing: its host is what
 *   it was), with nothing written to \a newhost.
 */
int
hidden_host_now(struct Client *cptr, char *newhost, char *newuser)
{
  char* sethostat = NULL;
  char* userat = NULL;

  newuser[0] = '\0';

  if (!IsHiddenHost(cptr))
    return 0;
  if (!IsFakeHost(cptr) && !IsSetHost(cptr)) {
    if ((feature_int(FEAT_HOST_HIDING_STYLE) < 0) ||
        (feature_int(FEAT_HOST_HIDING_STYLE) > 3))
      return 0;
    if ((feature_int(FEAT_HOST_HIDING_STYLE) == 1) && !IsAccount(cptr))
      return 0;
  }

  if (!IsCloakHost(cptr) && ((feature_int(FEAT_HOST_HIDING_STYLE) == 2) ||
      (feature_int(FEAT_HOST_HIDING_STYLE) == 3)))
    user_setcloaked(cptr);

  /* Select the new host to change to. */
  if (IsSetHost(cptr)) {
    if ((sethostat = strstr(cli_user(cptr)->sethost, "@")) != NULL) {
      ircd_strncpy(newhost, sethostat+1, HOSTLEN + 1);
      ircd_strncpy(newuser, cli_user(cptr)->sethost, USERLEN + 1);
      if ((userat = strstr(newuser, "@")) != NULL)
        *userat = '\0';
    } else
      ircd_strncpy(newhost, cli_user(cptr)->sethost, HOSTLEN + 1);
  } else if (IsFakeHost(cptr)) {
    ircd_strncpy(newhost, cli_user(cptr)->fakehost, HOSTLEN + 1);
  } else if ((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
      ((feature_int(FEAT_HOST_HIDING_STYLE) == 3) && IsAccount(cptr))) {
    if (IsAnOper(cptr) && !IsHideOper(cptr) && feature_bool(FEAT_OPERHOST_HIDING))
      ircd_snprintf(0, newhost, HOSTLEN + 1, "%s.%s",
                    cli_user(cptr)->account, feature_str(FEAT_HIDDEN_OPERHOST));
    else
      ircd_snprintf(0, newhost, HOSTLEN + 1, "%s.%s",
                    cli_user(cptr)->account, feature_str(FEAT_HIDDEN_HOST));
  } else if (IsCloakHost(cptr) && ((feature_int(FEAT_HOST_HIDING_STYLE) == 2) ||
             (feature_int(FEAT_HOST_HIDING_STYLE) == 3))) {
    ircd_strncpy(newhost, cli_user(cptr)->cloakhost, HOSTLEN + 1);
  } else {
    ircd_strncpy(newhost, cli_user(cptr)->realhost, HOSTLEN + 1);
  }
  return 1;
}

/** Set \a flag on \a cptr and possibly hide the client's hostmask.
 * @param[in,out] cptr User who is getting a new flag.
 * @param[in] flag Some flag that affects host-hiding (FLAG_HIDDENHOST, FLAG_ACCOUNT).
 * @return Zero.
 */
int
hide_hostmask(struct Client *cptr)
{
  char newhost[HOSTLEN+1];
  char newuser[USERLEN+1];
  char oldhost[HOSTLEN+1];
  char olduser[USERLEN+1];
  struct Membership *chan;

  /* Select the new host to change to. */
  if (!hidden_host_now(cptr, newhost, newuser))
    return 0;

  /* If the new host is the same as the current host return silently. */
  if (!ircd_strncmp(cli_user(cptr)->host, newhost, HOSTLEN))
    return 0;

  /* Invalidate all bans against the user so we check them again but only
   * if the host has actually changed, */
  for (chan = (cli_user(cptr))->channel; chan; chan = chan->next_channel) {
    ClearBanValid(chan);
    ClearBanValidNick(chan);
    ClearBanValidQuiet(chan);
    ClearExceptValid(chan);
    ClearExceptValidNick(chan);
    ClearExceptValidQuiet(chan);
  }

  /* Save old user/host for CHGHOST notification */
  ircd_strncpy(oldhost, cli_user(cptr)->host, HOSTLEN + 1);
  ircd_strncpy(olduser, cli_user(cptr)->username, USERLEN + 1);

  /* Generate one msgid for both QUIT (non-CHGHOST) and CHGHOST broadcasts */
  {
    char hh_msgid[64] = "";
    if (feature_bool(FEAT_MSGID)) {
      generate_msgid(hh_msgid, sizeof(hh_msgid));
      /* its own time, the msgid's mint time */
      sendcmdto_set_client_event(hh_msgid, history_event_time_ms(NULL));
    }

    /* For clients without chghost capability, use QUIT+JOIN if enabled */
    if (feature_bool(FEAT_HIDDEN_HOST_QUIT))
      sendcmdto_common_channels_capab_but_session(cptr, CMD_QUIT,
                    CAP_NONE, CAP_CHGHOST, ":%s",
                    feature_str(FEAT_HIDDEN_HOST_SET_MESSAGE));

    /* CHGHOST to clients with the chghost capability, under the
     * user@host they know (the old one, as the spec has it), and to the
     * user itself, which otherwise learns its new host only from 396. */
    if (feature_bool(FEAT_CAP_chghost))
      send_chghost(cptr, newuser[0] ? newuser : cli_user(cptr)->username,
                   newhost);

    /* Finally copy the new host to the users current host. */
    ircd_strncpy(cli_user(cptr)->host, newhost, HOSTLEN + 1);
    if (newuser[0] != '\0')
      ircd_strncpy(cli_user(cptr)->username, newuser, USERLEN + 1);
    /* A session's stored record keeps the host its primary shows. */
    bounce_shown_host_changed(cptr);

    sendcmdto_set_client_msgid(NULL);
  }

  /* ok, the client is now fully hidden, so let them know -- hikari */
  if (MyConnect(cptr))
   send_reply(cptr, RPL_HOSTHIDDEN, cli_user(cptr)->host, " hidden");

  if (!feature_bool(FEAT_HIDDEN_HOST_QUIT))
    return 0;

  /*
   * Go through all channels the client was on, rejoin him
   * and set the modes, if any
   */
  for (chan = cli_user(cptr)->channel; chan; chan = chan->next_channel)
  {
    if (IsZombie(chan))
      continue;
    /* Send a JOIN unless the user's join has been delayed.
     * Skip clients with chghost capability - they got CHGHOST instead.
     */
    if (!IsDelayedJoin(chan)) {
      sendcmdto_channel_capab_butserv_butone(cptr, CMD_JOIN, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                         CAP_NONE, CAP_EXTJOIN, "%H", chan->channel);
      sendcmdto_channel_capab_butserv_butone(cptr, CMD_JOIN, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                         CAP_EXTJOIN, CAP_NONE, "%H %s :%s", chan->channel,
                                         IsAccount(cptr) ? cli_account(cptr) : "*",
                                         cli_info(cptr));
      if (cli_user(cptr)->away)
        away_notify_channel(cptr, chan->channel, cli_user(cptr)->away);
    }
    if (IsChanOp(chan) && IsHalfOp(chan) && HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +ohv %C %C %C", chan->channel, cptr,
                                       cptr, cptr);
    else if (IsChanOp(chan) && IsHalfOp(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +oh %C %C", chan->channel, cptr,
                                       cptr);
    else if (IsChanOp(chan) && HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +ov %C %C", chan->channel, cptr,
                                       cptr);
    else if (IsHalfOp(chan) && HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +hv %C %C", chan->channel, cptr,
                                       cptr);
    else if (IsChanOp(chan) || IsHalfOp(chan) || HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
        "%H +%c %C", chan->channel, IsChanOp(chan) ? 'o' : (IsHalfOp(chan) ? 'h' : 'v'), cptr);
  }
  return 0;
}

/** Unhide a client's hostmask.
 * @param[in,out] cptr User who is getting a new flag.
 * @param[in] flag Some flag that affects host-hiding (FLAG_HIDDENHOST, FLAG_ACCOUNT).
 * @return Zero.
 */
int
unhide_hostmask(struct Client *cptr)
{
  struct Membership *chan;

  if (IsHiddenHost(cptr))
    return 0;

  /* If the real host is the same as the current host return silently. */
  if (!ircd_strncmp(cli_user(cptr)->host, cli_user(cptr)->realhost, HOSTLEN))
    return 0;

  /* Invalidate all bans against the user so we check them again */
  for (chan = (cli_user(cptr))->channel; chan; chan = chan->next_channel) {
    ClearBanValid(chan);
    ClearBanValidQuiet(chan);
    ClearBanValidNick(chan);
    ClearExceptValid(chan);
    ClearExceptValidQuiet(chan);
    ClearExceptValidNick(chan);
  }

  /* Generate one msgid for both QUIT (non-CHGHOST) and CHGHOST broadcasts */
  {
    char uh_msgid[64] = "";
    if (feature_bool(FEAT_MSGID)) {
      generate_msgid(uh_msgid, sizeof(uh_msgid));
      /* its own time, the msgid's mint time */
      sendcmdto_set_client_event(uh_msgid, history_event_time_ms(NULL));
    }

    /* For clients without chghost capability, use QUIT+JOIN if enabled */
    if (feature_bool(FEAT_HIDDEN_HOST_QUIT))
      sendcmdto_common_channels_capab_but_session(cptr, CMD_QUIT,
                    CAP_NONE, CAP_CHGHOST, ":%s",
                    feature_str(FEAT_HIDDEN_HOST_UNSET_MESSAGE));
    /* CHGHOST under the old user@host, to channel members and the user
     * itself (see hide_hostmask()). */
    if (feature_bool(FEAT_CAP_chghost))
      send_chghost(cptr, cli_user(cptr)->username, cli_user(cptr)->realhost);

    ircd_strncpy(cli_user(cptr)->host, cli_user(cptr)->realhost, HOSTLEN + 1);
    /* A session's stored record keeps the host its primary shows. */
    bounce_shown_host_changed(cptr);

    sendcmdto_set_client_msgid(NULL);
  }

  /* ok, the client is now fully unhidden, so let them know -- hikari */
  if (MyConnect(cptr))
   send_reply(cptr, RPL_HOSTHIDDEN, cli_user(cptr)->host, "");

  if (!feature_bool(FEAT_HIDDEN_HOST_QUIT))
    return 0;

  /*
   * Go through all channels the client was on, rejoin him
   * and set the modes, if any.
   * Skip clients with chghost capability - they got CHGHOST instead.
   */
  for (chan = cli_user(cptr)->channel; chan; chan = chan->next_channel)
  {
    if (IsZombie(chan))
      continue;
    /* Send a JOIN unless the user's join has been delayed. */
    if (!IsDelayedJoin(chan)) {
      sendcmdto_channel_capab_butserv_butone(cptr, CMD_JOIN, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                         CAP_NONE, CAP_EXTJOIN, "%H", chan->channel);
      sendcmdto_channel_capab_butserv_butone(cptr, CMD_JOIN, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                         CAP_EXTJOIN, CAP_NONE, "%H %s :%s", chan->channel,
                                         IsAccount(cptr) ? cli_account(cptr) : "*",
                                         cli_info(cptr));
      if (cli_user(cptr)->away)
        away_notify_channel(cptr, chan->channel, cli_user(cptr)->away);
    }
    if (IsChanOp(chan) && IsHalfOp(chan) && HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +ohv %C %C", chan->channel, cptr,
                                       cptr, cptr);
    else if (IsChanOp(chan) && IsHalfOp(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +oh %C %C", chan->channel, cptr,
                                       cptr);
    else if (IsChanOp(chan) && HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +ov %C %C", chan->channel, cptr,
                                       cptr);
    else if (IsHalfOp(chan) && HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
                                       "%H +hv %C %C", chan->channel, cptr,
                                       cptr);
    else if (IsChanOp(chan) || IsHalfOp(chan) || HasVoice(chan))
      sendcmdto_channel_butserv_butone(&his, CMD_MODE, chan->channel, cptr, SKIP_CHGHOST | SKIP_SESSION,
        "%H +%c %C", chan->channel, IsChanOp(chan) ? 'o' : (IsHalfOp(chan) ? 'h' : 'v'), cptr);
  }
  return 0;
}

/** Whether @a cptr should currently be counted in UserStats.opers.
 * A registered user that is +o (and not hidden/chanserv/bot), excluding REMOTE
 * bouncer aliases — those aren't in the nick hash and peers don't see them as
 * users (local aliases ARE counted: they're real sockets here). */
static int userstats_should_count_oper(const struct Client *cptr)
{
  if (!IsUser(cptr))
    return 0;
  if (IsBouncerAlias(cptr) && !MyConnect(cptr))
    return 0;
  return IsOper(cptr) && !IsHideOper(cptr)
      && !IsChannelService(cptr) && !IsBot(cptr);
}

/** Whether @a cptr should currently be counted in UserStats.inv_clients. */
static int userstats_should_count_inv(const struct Client *cptr)
{
  if (!IsUser(cptr))
    return 0;
  if (IsBouncerAlias(cptr) && !MyConnect(cptr))
    return 0;
  return IsInvisible(cptr) ? 1 : 0;
}

/* See querycmds.h for the rationale (single source of truth for oper/inv
 * counting; the FLAG_COUNTED_* flags make every ++ have exactly one --). */
void userstats_count_sync(struct Client *cptr)
{
  if (!cptr)
    return;
  if (userstats_should_count_oper(cptr)) {
    if (!HasFlag(cptr, FLAG_COUNTED_OPER)) {
      ++UserStats.opers;
      SetFlag(cptr, FLAG_COUNTED_OPER);
    }
  } else if (HasFlag(cptr, FLAG_COUNTED_OPER)) {
    assert(UserStats.opers > 0);
    --UserStats.opers;
    ClrFlag(cptr, FLAG_COUNTED_OPER);
  }
  if (userstats_should_count_inv(cptr)) {
    if (!HasFlag(cptr, FLAG_COUNTED_INV)) {
      ++UserStats.inv_clients;
      SetFlag(cptr, FLAG_COUNTED_INV);
    }
  } else if (HasFlag(cptr, FLAG_COUNTED_INV)) {
    assert(UserStats.inv_clients > 0);
    --UserStats.inv_clients;
    ClrFlag(cptr, FLAG_COUNTED_INV);
  }
}

void userstats_count_clear(struct Client *cptr)
{
  if (!cptr)
    return;
  if (HasFlag(cptr, FLAG_COUNTED_OPER)) {
    assert(UserStats.opers > 0);
    --UserStats.opers;
    ClrFlag(cptr, FLAG_COUNTED_OPER);
  }
  if (HasFlag(cptr, FLAG_COUNTED_INV)) {
    assert(UserStats.inv_clients > 0);
    --UserStats.inv_clients;
    ClrFlag(cptr, FLAG_COUNTED_INV);
  }
}

int umode_class_default(struct Client *cptr, int flag)
{
  const char *m = cptr ? client_get_default_umode(cptr) : NULL;
  int sign = 1, on = 0;
  unsigned int i;

  for (; m && *m; m++) {
    if (*m == '+')
      sign = 1;
    else if (*m == '-')
      sign = 0;
    else
      for (i = 0; i < USERMODELIST_SIZE; i++)
        if (userModeList[i].c == *m && userModeList[i].flag == (unsigned int)flag)
          on = sign;
  }
  return on;
}

void umode_sync_apply(struct Client *cptr, int flag, int on)
{
  umode_sync_apply_butone(cptr, flag, on, NULL);
}

void umode_sync_apply_butone(struct Client *cptr, int flag, int on,
                             struct Client *untold)
{
  struct Flags before;

  /* Our own connections only: a remote copy changes by its server's M
   * line, never by the account row.  A device (alias) follows its
   * primary through the session mode mirror, never by the row. */
  if (!cptr || !MyUser(cptr) || IsBouncerAlias(cptr))
    return;
  if ((HasFlag(cptr, (enum Flag)flag) ? 1 : 0) == (on ? 1 : 0))
    return;   /* already so: nothing to tell (the mirror may have set it) */
  /* The rule set_user_mode applies to a +p (FLAG_NOCHAN) of this user:
   * without PRIV_HIDE_CHANNELS, and unless DERESTRICT_HIDECHANS opens it
   * to everyone, the mode is not this connection's to take -- from the
   * account's row (another connection's +p, a METADATA SET of
   * umode.nochan, or a row an earlier build stored for a refused +p) no
   * more than from its own MODE (fix round 3, N2). */
  if (on && flag == FLAG_NOCHAN && !feature_bool(FEAT_DERESTRICT_HIDECHANS)
      && !HasPriv(cptr, PRIV_HIDE_CHANNELS))
    return;

  before = cli_flags(cptr);
  if (on)
    SetFlag(cptr, (enum Flag)flag);
  else
    ClrFlag(cptr, (enum Flag)flag);
  /* The counts follow the flag, as after any mode change (+i/-i). */
  userstats_count_sync(cptr);
  /* An M line to every server, as a self MODE sends: the other servers'
   * copies (and legacy peers) learn the mode from it.  A fork server that
   * gets it over an IRCv3-aware link changes memory only and writes no
   * row (umode_md_write). */
  send_umode_out(NULL, cptr, &before, 0);
  /* Told as its own mode change, unless no one is on the socket, or it is
   * in its registration burst (@a untold: its sign-on mode line says it). */
  if (cptr != untold && !IsBouncerHold(cptr) && !IsDead(cptr))
    send_umode(cptr, cptr, &before, ALL_UMODES);
  /* Its session's devices here follow it through the existing mirror,
   * each told its own change once; this connection was told above, and a
   * device in its registration burst is told by its sign-on. */
  bounce_sync_session_umodes_butone(cptr, NULL, cptr, untold);
  /* The hold preference is what a crash restore reads from the session's
   * record (bounce_record_stamp()); this path ends no session. */
  if (flag == FLAG_BNC_HOLDPREF)
    bounce_hold_pref_changed(cptr, on);
}

/** One mode-synced metadata key a MODE command changed (umode.*,
 * chathistory.*, draft/persistence/hold): its final value in this
 * command.  The values are string literals. */
struct umode_md {
  const char *key;
  const char *value;   /**< NULL: deleted */
  int vis;
};

/** At most one entry per mode-synced key (metadata_mode_sync[], eight). */
#define UMODE_MD_MAX 8

/** A mode letter changed a mode-synced key: change @a acptr's memory and
 * mode-sync flag now (no store row, nothing sent), and note the key's
 * final value in this command -- a later letter for the same key
 * replaces it (the last letter wins, ruling W3-T12b-f4b / 12b M1).
 * Whether the account's stored row is written is decided after the loop
 * (umode_md_write): one server writes it, every other server that sees
 * the mode by its M line keeps it in memory only. */
static void umode_md_note(struct umode_md *t, int *n, struct Client *acptr,
                          const char *key, const char *value, int vis)
{
  int i;

  metadata_client_memory_set(acptr, key, value, vis);
  for (i = 0; i < *n; i++)
    if (0 == strcmp(t[i].key, key)) {
      t[i].value = value;
      t[i].vis = vis;
      return;
    }
  if (*n < UMODE_MD_MAX) {
    t[*n].key = key;
    t[*n].value = value;
    t[*n].vis = vis;
    (*n)++;
  }
}

/** Each mode-synced key's flag and the values set_user_mode notes for it
 * (the letters' own: on = the flag set, off = the flag cleared). */
struct umode_md_key {
  const char *key;
  int flag;
  const char *on;
  int on_vis;
  const char *off;
};

static const struct umode_md_key umode_md_keys[] = {
  { "umode.invisible",        FLAG_INVISIBLE,        "1", METADATA_VIS_PRIVATE, NULL },
  { "umode.nochan",           FLAG_NOCHAN,           "1", METADATA_VIS_PRIVATE, NULL },
  { "umode.commonchansonly",  FLAG_COMMONCHANSONLY,  "1", METADATA_VIS_PRIVATE, NULL },
  { "umode.accountonly",      FLAG_ACCOUNTONLY,      "1", METADATA_VIS_PUBLIC,  NULL },
  { "umode.privdeaf",         FLAG_PRIVDEAF,         "1", METADATA_VIS_PUBLIC,  NULL },
  { "chathistory.nostorage",  FLAG_NOSTORAGE,        "1", METADATA_VIS_PUBLIC,  NULL },
  { "chathistory.pm",         FLAG_PM_OPTOUT,        "0", METADATA_VIS_PUBLIC,  NULL },
  { "draft/persistence/hold", FLAG_BNC_HOLDPREF,     "1", METADATA_VIS_PRIVATE, "0" },
  { NULL, 0, NULL, 0, NULL }
};

/** For umode_md_finalize's M-d drop: does the hold preference's stored
 * row differ from @a value (the note), for a key whose flag did not
 * move?  Only the hold key can (its row has a third state, none = the
 * network default, that the flag cannot show); every other key's flag
 * is its whole state, so an unmoved flag never differs.  Read from the
 * account's store; no account (or no store): nothing to write anyway. */
static int umode_md_row_differs(struct Client *acptr,
                                const struct umode_md_key *kr,
                                const char *value)
{
  struct md_version v;
  char valbuf[METADATA_VALUE_LEN];
  const char *stored;

  if (kr->flag != FLAG_BNC_HOLDPREF)
    return 0;
  if (!IsUser(acptr) || !cli_user(acptr)->account[0]
      || !metadata_lmdb_is_available())
    return 0;
  if (metadata_account_get_version(cli_user(acptr)->account, kr->key, &v,
                                   valbuf, sizeof(valbuf)) != 0
      || v.tombstone)
    stored = NULL;
  else
    stored = v.value;
  if (!stored || !value)
    return stored != value;
  return 0 != strcmp(stored, value);
}

/** After the mode loop and the rules that take back modes the user may
 * not hold (a +p without PRIV_HIDE_CHANNELS, ...): every noted key's
 * value is what @a acptr's FINAL flag says, not the letter's -- a refused
 * +p must not be written as umode.nochan=1 (fix round 3, N2).  The memory
 * entry follows the value.
 *
 * A key whose flag is where it was before the command (@a before) is
 * dropped: the command changed nothing for it, and nothing is written
 * (push-2 final fix wave, M-d).  That covers a letter the rules took
 * back (as for a refused +b, U2 -- a write of "off" would take the mode
 * from the account's other, privileged connections), a letter that
 * re-asserts the flag (a client's auto MODE +i at connect, when the
 * connection already has the account's +i: a fresh row would stamp the
 * account's +i anew and could undo a -i another connection made), and a
 * +x-x pair.  The hold preference is the one exception: its flag shows
 * only on/off, but the account's row has three states (1, 0, none = the
 * default), so a -b on a connection already -b is still the user's
 * opt-out ("0") when the row is not "0" yet -- under
 * BOUNCER_DEFAULT_HOLD, without it the next login would make a session
 * again.  It is dropped only when the row already says what it notes. */
static void umode_md_finalize(struct umode_md *t, int *n, struct Client *acptr,
                              const struct Flags *before)
{
  int i, k;

  for (i = 0; i < *n; i++) {
    const char *want;

    for (k = 0; umode_md_keys[k].key; k++)
      if (0 == strcmp(umode_md_keys[k].key, t[i].key))
        break;
    if (!umode_md_keys[k].key)
      continue;
    want = HasFlag(acptr, (enum Flag)umode_md_keys[k].flag)
           ? umode_md_keys[k].on : umode_md_keys[k].off;
    if (!((!want && !t[i].value)
          || (want && t[i].value && 0 == strcmp(want, t[i].value)))) {
      /* The rules changed the letter's value: the final flag's stands. */
      t[i].value = want;
      if (want)
        t[i].vis = umode_md_keys[k].on_vis;
      metadata_client_memory_set(acptr, t[i].key, t[i].value, t[i].vis);
    }
    if ((FlagHas(before, (enum Flag)umode_md_keys[k].flag) ? 1 : 0)
        == (HasFlag(acptr, (enum Flag)umode_md_keys[k].flag) ? 1 : 0)
        && !umode_md_row_differs(acptr, &umode_md_keys[k], t[i].value)) {
      t[i] = t[--(*n)];   /* the flag did not move: nothing to write */
      i--;
    }
  }
}

/** Forget a noted key: a later letter in the same command took back the
 * write (a -b after a +b: the -b decides the hold preference itself). */
static void umode_md_drop(struct umode_md *t, int *n, const char *key)
{
  int i;

  for (i = 0; i < *n; i++)
    if (0 == strcmp(t[i].key, key)) {
      t[i] = t[--(*n)];
      return;
    }
}

/** After the mode loop: write the account's row of every noted key, once,
 * on the one server that writes it (W4 Task 8 fix round 1, I1: single
 * writer per mode event).  The writer is
 *  - the user's own server (MyUser);
 *  - the server of a device of ours that asked for its primary on another
 *    server (that server never sees the M line: a fake direction there --
 *    the f4a gate's hold tells, now for every mode-synced key);
 *  - a fork server that received the M line from a link that is not
 *    IRCv3-aware (the user is behind a legacy hop: no fork server is its
 *    home).
 * A server that received the M line from an IRCv3-aware link has already
 * changed memory and writes nothing: the writer's stamped row
 * (metadata_account_write, "MD =account") reaches it, and its own stamp
 * on the same key -- minted later, never sent -- would beat the writer's
 * row for the user's next command and keep the older value for good.
 * A user with no account has no row: memory only, as before.
 */
static void umode_md_write(const struct umode_md *t, int n,
                           struct Client *cptr, struct Client *acptr,
                           int asker_device)
{
  int i;

  if (!n || !IsUser(acptr) || !cli_user(acptr)->account[0])
    return;
  if (!(MyUser(acptr) || asker_device
        || (IsServer(cptr) && !IsIRCv3Aware(cptr))))
    return;
  for (i = 0; i < n; i++)
    metadata_account_write(&me, cli_user(acptr)->account, t[i].key,
                           t[i].value, t[i].vis);
}

/** Set a user's mode.  This function checks that \a cptr is trying to
 * set his own mode, prevents local users from setting inappropriate
 * modes through this function, and applies any other side effects of
 * a successful mode change.
 *
 * @param[in,out] cptr User setting someone's mode.
 * @param[in] sptr Client who sent the mode change message.
 * @param[in] parc Number of parameters in \a parv.
 * @param[in] parv Parameters to MODE.
 * @param[in] allow_modes ALLOWMODES_ANY for any mode, ALLOWMODES_DEFAULT for 
 *                        only permitting legitimate default user modes.
 * @return Zero.
 */
int set_user_mode(struct Client *cptr, struct Client *sptr, int parc, 
		char *parv[], int allow_modes)
{
  char** p;
  char*  m;
  int what;
  int i;
  struct Flags setflags;
  unsigned int tmpmask = 0;
  int snomask_given = 0;
  char buf[BUFSIZE];
  int prop = 0;
  int do_host_hiding = 0;
  int force = 0;
  int is_svsmode = 0;
  char* account = NULL;
  char* cloakip = NULL;
  char* cloakhost = NULL;
  char* fakehost = NULL;
  char* sethost = NULL;
  struct Client *acptr = NULL;
  struct Client *snoc = NULL;
  int sno_touched = 0;
  /* What a -b does, after the mode loop (a +b later in the same command
   * cancels all of it: the final state wins).  The hold preference to 0
   * (hold_off), noted with the command's other mode-synced keys and
   * written by their one writer (umode_md_write).  The session end, run
   * at the end of this function (see there): the record by its identity
   * (end_session, compared, never read) and its account and id. */
  int hold_off = 0;
  struct BouncerSession *end_session = NULL;
  char end_account[ACCOUNTLEN + 1] = "";
  char end_sessid[BOUNCER_SESSID_LEN] = "";
  /* What the command's hold letters leave for the end of this function
   * (bounce_hold_tail_step(): the last letter wins, ruling W3-T12b-f4b and
   * 12b M1): the -b's end above, or the +b's join or create (W3 12c-2b),
   * never both.  (A +b of a device of ours toward a primary on another
   * server: its server writes the preference, umode_md_write.) */
  enum bounce_hold_tail hold_tail = BOUNCE_HOLD_TAIL_NONE;
  /* The mode-synced keys this command changed (umode_md_note), written to
   * the account's store by one server only, after the loop
   * (umode_md_write).  asker_device: the command comes from a device of
   * ours whose primary, the target, is on another server. */
  struct umode_md umd[UMODE_MD_MAX];
  int umd_n = 0;
  int asker_device = 0;
  /* remote_device: the command was typed by a device of our user on
   * another server, which sends it here under the device's numeric
   * (send_umode_out_device()); ms_mode() applies it as the link's mode
   * change with ALLOWMODES_ALIAS_SYNC, so the device itself is not
   * sptr here.  Such a change only changes the mode here: that server
   * ends a session (BS E) and writes the account's rows. */
  int remote_device = 0;
  /* This command logged a registered user in (+r): the account's modes
   * follow, after the write (metadata_mode_sync_restore). */
  int account_login = 0;

  if (MyUser(sptr) && (allow_modes & ALLOWMODES_SVSMODE))
    is_svsmode = 1;

  what = MODE_ADD;

  if (parc < 2)
    return need_more_params(sptr, "MODE");

  if (IsServer(cptr))
    acptr = findNUser(parv[1]);

  if (!(parv[1]))
    acptr = sptr;

  if (!acptr && !(acptr = FindUser(parv[1])))
  {
    if (IsServer(cptr) && !MyConnect(sptr)) {
      acptr = sptr;
    } else {
      if (MyConnect(sptr))
        send_reply(sptr, ERR_NOSUCHCHANNEL, parv[1]);
      return 0;
    }
  }

  /* Aliases share their primary's session identity; a user on an
   * alias connection sending /MODE for their primary's nick (which is
   * the alias's effective nick post-attach) is acting on their own
   * user state.  Pre-fix, this hit ERR_USERSDONTMATCH because the
   * Client structs differ.  Treat (sptr is alias of acptr) as
   * equivalent to (sptr == acptr) so /MODE -o, /MODE -i etc. work
   * from any session member; the bounce_sync_session_umodes call at
   * the end of this function then propagates the change to other
   * session members. */
  {
    int _alias_of_target = (sptr != acptr && cli_user(sptr)
                            && cli_user(sptr)->alias_primary == acptr);
    if (IsServer(sptr) || (sptr != acptr && !_alias_of_target))
    {
    if (IsServer(sptr)) {
      if (!MyConnect(acptr)) {
        /* Just propagate and ignore */
        char bufh[BUFSIZE] = "";
        for (i=1;i<parc;i++) {
          strcat(bufh, " ");
          strcat(bufh, parv[i]);
        }
        sendcmdto_serv_butone(sptr, CMD_MODE, cptr, "%s", bufh);

        /* Our copy of the user, and our devices of its session, follow
         * the user's own server: it applies the change and announces it
         * to every link, this one included.  The copy used to be changed
         * here at once when the session had a device; that announcement
         * was then no change here and was not passed on, so the servers
         * on the line's own side (the legacy servers, X3 itself) never
         * saw a mode X3 had set -- an oper they did not know of -- and a
         * -o left the copy its privileges. */

        return 0;
      }
      force = 1;
    }
    else {
      send_reply(sptr, ERR_USERSDONTMATCH);
      return 0;
    }
    }
  }

  /* The connection whose server notice mask this command reads and sets:
   * the target when it is ours, else the asking alias when its primary is
   * on another server.  A mask lives where its connection is (a remote
   * Client's cli_snomask is its uplink link's Connection field); the
   * session's other servers hear of it by BX K. */
  if (MyConnect(acptr))
    snoc = acptr;
  else if (MyConnect(sptr) && sptr != acptr && cli_user(sptr)
           && cli_user(sptr)->alias_primary == acptr)
    snoc = sptr;
  asker_device = MyConnect(sptr) && IsBouncerAlias(sptr)
                 && cli_alias_primary(sptr) == acptr;
  remote_device = MyUser(acptr) && IsServer(sptr)
                  && (allow_modes & ALLOWMODES_ALIAS_SYNC);

  if (parc < 3)
  {
    m = buf;
    *m++ = '+';
    for (i = 0; i < USERMODELIST_SIZE; i++)
    {
      if (HasFlag(sptr, userModeList[i].flag) &&
          (userModeList[i].flag != FLAG_ACCOUNT) &&
          (userModeList[i].flag != FLAG_CLOAKIP) &&
          (userModeList[i].flag != FLAG_CLOAKHOST) &&
          (userModeList[i].flag != FLAG_FAKEHOST) &&
          (userModeList[i].flag != FLAG_SETHOST))
        *m++ = userModeList[i].c;
    }
    *m = '\0';
    /* RPL_UMODEIS goes to the REQUESTER (sptr), not the target
     * (acptr).  These are the same in the canonical self-query case
     * (sptr == acptr) but differ when the requester is an alias of
     * the target — see the _alias_of_target carve-out above.  Without
     * this fix, `MODE primaryNick` from an alias's connection sent the
     * reply to the primary's socket and the alias never saw its own
     * umode query response. */
    send_reply(sptr, RPL_UMODEIS, buf);
    if (snoc && HasFlag(snoc, FLAG_SERVNOTICE) && MyConnect(sptr)
        && cli_snomask(snoc) !=
        (unsigned int)(IsOper(snoc) ? feature_int(FEAT_SNOMASK_OPERDEFAULT) :
         feature_int(FEAT_SNOMASK_DEFAULT)))
      send_reply(sptr, RPL_SNOMASK, cli_snomask(snoc), cli_snomask(snoc));
    return 0;
  }

  /* For an alias of a remote primary, the primary's +s here is a
   * replica's (P10 never carries it): take the alias's own before setflags
   * is, or the echo of this command (send_umode against setflags) shows a
   * change of +s that did not happen and misses one that did. */
  if (snoc && snoc != acptr)
  {
    if (HasFlag(snoc, FLAG_SERVNOTICE))
      SetServNotice(acptr);
    else
      ClearServNotice(acptr);
  }

  /*
   * find flags already set for user
   * why not just copy them?
   */
  setflags = cli_flags(acptr);

  if (snoc)
    tmpmask = cli_snomask(snoc);

  /*
   * parse mode change string(s)
   */
  for (p = &parv[2]; *p && p<&parv[parc]; p++) {       /* p is changed in loop too */
    for (m = *p; *m; m++) {
      switch (*m) {
      case '+':
        what = MODE_ADD;
        break;
      case '-':
        what = MODE_DEL;
        break;
      case 's':
        sno_touched = 1;
        if (*(p + 1) && is_snomask(*(p + 1))) {
          snomask_given = 1;
          tmpmask = umode_make_snomask(tmpmask, *++p, what);
          tmpmask &= (IsAnOper(acptr) ? SNO_ALL : SNO_USER);
        }
        else
          tmpmask = (what == MODE_ADD) ?
              (IsAnOper(acptr) ? feature_int(FEAT_SNOMASK_OPERDEFAULT) :
               feature_int(FEAT_SNOMASK_DEFAULT)) : 0;
        if (tmpmask)
	  SetServNotice(acptr);
        else
	  ClearServNotice(acptr);
        break;
      case 'w':
        if (what == MODE_ADD)
          SetWallops(acptr);
        else
          ClearWallops(acptr);
        break;
      case 'o':
        if (what == MODE_ADD)
          SetOper(acptr);
        else {
          struct BouncerSession *_oper_sess;
          ClrFlag(acptr, FLAG_OPER);
          ClrFlag(acptr, FLAG_LOCOP);
          ClrFlag(acptr, FLAG_ADMIN);
          ClrFlag(acptr, FLAG_OPERED_LOCAL);
          ClrFlag(acptr, FLAG_OPERED_REMOTE);
          if (snoc)
          {
            tmpmask = cli_snomask(snoc) & ~SNO_OPER;
            sno_touched = 1;
          }
          if (MyUser(acptr))
            cli_handler(acptr) = CLIENT_HANDLER;
          /* Clear the session-level oper grant.  Mirrors the do_oper
           * grant-set: state survives across primary changes, so we
           * must explicitly clear it on /DEOPER so a subsequent
           * promote/demote/revival doesn't re-grant.  Cross-server:
           * propagate the clear via BS O so other servers' session
           * records don't keep a stale grant that'd re-light +o on
           * restart there. */
          _oper_sess = bounce_get_session(acptr);
          if (_oper_sess && _oper_sess->hs_oper_name[0]) {
            _oper_sess->hs_oper_name[0] = '\0';
            _oper_sess->hs_oper_granted_at = 0;
            /* Written at once, durably, keyed on the session (a held
             * ghost's too): a record still carrying the revoked grant
             * would give it back at a restart, a crash restore
             * included (bounce_record_stamp()).  A deferred dirty mark
             * left a window of one persist tick. */
            bounce_session_persist_now(_oper_sess, 1);
            bounce_broadcast(_oper_sess, 'O', NULL);
          }
        }
        break;
      case 'O':
        if (what == MODE_ADD)
          SetLocOp(acptr);
        else
        {
          struct BouncerSession *_oper_sess;
          ClrFlag(acptr, FLAG_OPER);
          ClrFlag(acptr, FLAG_LOCOP);
          ClrFlag(acptr, FLAG_OPERED_LOCAL);
          ClrFlag(acptr, FLAG_OPERED_REMOTE);
          if (snoc)
          {
            tmpmask = cli_snomask(snoc) & ~SNO_OPER;
            sno_touched = 1;
          }
          if (MyUser(acptr))
            cli_handler(acptr) = CLIENT_HANDLER;
          _oper_sess = bounce_get_session(acptr);
          if (_oper_sess && _oper_sess->hs_oper_name[0]) {
            _oper_sess->hs_oper_name[0] = '\0';
            _oper_sess->hs_oper_granted_at = 0;
            /* Written at once, durably (see the -o branch above). */
            bounce_session_persist_now(_oper_sess, 1);
            bounce_broadcast(_oper_sess, 'O', NULL);
          }
        }
        break;
      case 'i':
        if (what == MODE_ADD) {
          SetInvisible(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.invisible", "1", METADATA_VIS_PRIVATE);
        } else {
          ClearInvisible(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.invisible", NULL, 0);
        }
        break;
      case 'd':
        if (what == MODE_ADD)
          SetDeaf(acptr);
        else
          ClearDeaf(acptr);
        break;
      case 'k':
        if (what == MODE_ADD)
          SetChannelService(acptr);
        else
          ClearChannelService(acptr);
        break;
      case 'g':
        if (what == MODE_ADD)
          SetDebug(acptr);
        else
          ClearDebug(acptr);
        break;
      case 'W':
        if (what == MODE_ADD)
          SetWhoisNotice(acptr);
        else
          ClearWhoisNotice(acptr);
        break;
      case 'H':
        if (what == MODE_ADD)
          SetHideOper(acptr);
        else
          ClearHideOper(acptr);
        break;
      case 'I':
        if (what == MODE_ADD)
          SetNoIdle(acptr);
        else
          ClearNoIdle(acptr);
        break;
      case 'p':
        if (what == MODE_ADD) {
          SetNoChan(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.nochan", "1", METADATA_VIS_PRIVATE);
        } else {
          ClearNoChan(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.nochan", NULL, 0);
        }
        break;
      case 'q':
        if (what == MODE_ADD) {
          SetCommonChansOnly(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.commonchansonly", "1", METADATA_VIS_PRIVATE);
        } else {
          ClearCommonChansOnly(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.commonchansonly", NULL, 0);
        }
        break;
      case 'R':
        if (what == MODE_ADD) {
          SetAccountOnly(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.accountonly", "1", METADATA_VIS_PUBLIC);
        } else {
          ClearAccountOnly(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.accountonly", NULL, 0);
        }
        break;
      case 'B':
        if (what == MODE_ADD)
          SetBot(acptr);
        else
          ClearBot(acptr);
        break;
      case 'D':
        if (what == MODE_ADD) {
          SetPrivDeaf(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.privdeaf", "1", METADATA_VIS_PUBLIC);
        } else {
          ClearPrivDeaf(acptr);
          umode_md_note(umd, &umd_n, acptr, "umode.privdeaf", NULL, 0);
        }
        break;
      case 'a':
        if (what == MODE_ADD)
          SetAdmin(acptr);
        else
          ClearAdmin(acptr);
        break;
      case 'X':
        if (what == MODE_ADD)
          SetXtraOp(acptr);
        else
          ClearXtraOp(acptr);
        break;
      case 'L':
        if (what == MODE_ADD)
          SetNoLink(acptr);
        else
          ClearNoLink(acptr);
        break;
      case 'M':
        if (what == MODE_ADD)
          SetFlag(acptr, FLAG_MULTILINE_EXPAND);
        else
          ClrFlag(acptr, FLAG_MULTILINE_EXPAND);
        break;
      case 'Y':
        if (what == MODE_ADD) {
          SetNoStorage(acptr);
          umode_md_note(umd, &umd_n, acptr, "chathistory.nostorage", "1", METADATA_VIS_PUBLIC);
        } else {
          ClearNoStorage(acptr);
          umode_md_note(umd, &umd_n, acptr, "chathistory.nostorage", NULL, 0);
        }
        break;
      case 'b':
        if (what == MODE_ADD) {
          enum bounce_hold_on_plan plan = BOUNCE_HOLD_NOOP;

          /* Turning hold on for a client of ours joins the account's
           * session, or makes one when it has none (W3 12c-2b, user
           * decisions U1-U3).  Planned here, run at the end of this
           * function, after the mode line and the session sync (joining
           * mid-loop would send this command's mode line from an alias).
           * A refusal sets nothing: no +b, no preference, nothing on the
           * wire (U2); an earlier -b in this command then stands.
           * Not for a +b a device of ours on another server typed: that
           * device is in the session already, and its server decided the
           * mode (remote_device: the mode only changes here). */
          if (MyUser(acptr) && !remote_device) {
            plan = bounce_hold_on_plan_for(acptr);
            if (bounce_hold_on_refused(plan)) {
              /* Whoever asked: a user of ours (an oper's SVSMODE too), else
               * the target (a server's mode, services). */
              bounce_hold_on_fail(MyUser(sptr) ? sptr : acptr, "MODE", plan,
                                  cli_name(acptr));
              hold_tail = bounce_hold_tail_step(hold_tail, 1, 0, 1);
              break;
            }
          }
          /* A -b earlier in this command does not stand: as for any mode
           * string, the final state wins (ruling W3-T12b-f4b).  No
           * preference write or end of its goes ahead. */
          hold_tail = bounce_hold_tail_step(hold_tail, 1,
                                            bounce_hold_on_acts(plan), 0);
          hold_off = 0;
          end_session = NULL;
          end_account[0] = end_sessid[0] = '\0';
          SetBncHoldPref(acptr);
          umode_md_note(umd, &umd_n, acptr, "draft/persistence/hold", "1",
                        METADATA_VIS_PRIVATE);
        } else {
          struct BouncerSession *session = NULL;

          /* The session to end: ours, or the one a device of ours of a
           * primary on another server is in.  Not when a device of ours
           * on another server typed it: its server sends the end itself
           * (BS E, bounce_end_carry()), and the holder ends the session
           * and writes the preference from that (owner, 2026-11-25: one
           * route for the end; the mode line only changes the mode).
           * Toward a holder without the carry the device's server ends
           * its own copy and tells the preference by METADATA; this
           * server's session stays.  No row is written here either
           * (umode_md_write() below). */
          if ((MyUser(acptr) && !remote_device) || asker_device)
            session = bounce_get_session(acptr);
          ClearBncHoldPref(acptr);
          /* A +b earlier in this command does not stand: its join or
           * create is cancelled, and its device's preference is not told
           * (12b M1: the last letter wins). */
          hold_tail = bounce_hold_tail_step(hold_tail, 0, session != NULL, 0);
          umode_md_drop(umd, &umd_n, "draft/persistence/hold");
          /* The preference, unless the end goes to the session's holder on
           * another server, which writes it (to every server) when it
           * accepts the end.  Written after the mode loop (a +b later in
           * this command cancels it), before the mode line goes out. */
          hold_off = !session
                     || bounce_end_asker_applies(bounce_member_end_route(session));
          /* A primary on another server never sees this mode change (its
           * server drops the M line, sourced from its own client, as a
           * fake direction): the server of the device that asked writes
           * the preference for every server, as BOUNCER SET HOLD off
           * does (umode_md_write's device case).  Only that server, or
           * the user's own (ruling W3-T12b-f4a): a server that receives a
           * remote user's -b by its M line changes its own copy in memory
           * and tells nobody -- a hold 0 sent from there reaches the
           * user's server after the user's own next +b and turns it off
           * again -- and nothing goes out for a client that is not a user
           * yet (a -b in USER, an iauth or class mode). */
          /* End the session: its holder does (here, or the end goes
           * there); the primary carries on outside it, every device of it
           * goes.  Run last (below): the end can exit the mode's target. */
          end_session = NULL;
          end_account[0] = end_sessid[0] = '\0';
          if (session) {
            end_session = session;
            ircd_strncpy(end_account, session->hs_account, sizeof(end_account));
            ircd_strncpy(end_sessid, session->hs_sessid, sizeof(end_sessid));
          }
        }
        break;
      case 'y':
        if (what == MODE_ADD) {
          SetPMOptout(acptr);
          umode_md_note(umd, &umd_n, acptr, "chathistory.pm", "0", METADATA_VIS_PUBLIC);
        } else {
          ClearPMOptout(acptr);
          umode_md_note(umd, &umd_n, acptr, "chathistory.pm", NULL, 0);
        }
        break;
      case 'x':
        if (what == MODE_ADD) {
          SetHiddenHost(acptr);
        } else {
          if (feature_bool(FEAT_ALLOWRMX) ||
              (feature_int(FEAT_HOST_HIDING_STYLE) == 2) ||
              (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) {
            ClearHiddenHost(acptr);
          }
        }
	break;
      case 'z':
        if (what == MODE_ADD)
          SetSSL(acptr);
        else
          ClearSSL(acptr);
        break;
      case 'r':
	if (*(p + 1) && (what == MODE_ADD)) {
	  account = *(++p);
	  SetAccount(acptr);
	}
	/* There is no -r */
	break;
      case 'C':
        if (*(p + 1) && (what == MODE_ADD)) {
          cloakhost = *(++p);
          SetCloakHost(acptr);
        }
        break;
      case 'c':
        if (*(p + 1) && (what == MODE_ADD)) {
          cloakip = *(++p);
          SetCloakIP(acptr);
        }
        break;
      case 'f':
        if (*(p + 1) && (what == MODE_ADD)) {
          fakehost = *(++p);
          SetFakeHost(acptr);
        }
        break;
      case 'h':
        if (what == MODE_ADD) {
          if (*(p + 1) && (what == MODE_ADD)) {
            sethost = *(++p);
            SetSetHost(acptr);
          }
        } else
          ClearSetHost(acptr);
        break;
      default:
        send_reply(acptr, ERR_UMODEUNKNOWNFLAG, *m);
        break;
      }
    }
  }
  /*
   * Evaluate rules for new user mode
   * Stop users making themselves operators too easily:
   */
  if (!IsServer(cptr) && !is_svsmode)
  {
    if (!FlagHas(&setflags, FLAG_OPER) && IsOper(acptr))
      ClearOper(acptr);
    if (!FlagHas(&setflags, FLAG_LOCOP) && IsLocOp(acptr))
      ClearLocOp(acptr);
    if (!HasPriv(acptr, PRIV_ADMIN) && !FlagHas(&setflags, FLAG_ADMIN) && IsAdmin(acptr))
      ClearAdmin(acptr);
    if (!FlagHas(&setflags, FLAG_ACCOUNT) && IsAccount(acptr))
      ClrFlag(acptr, FLAG_ACCOUNT);
    if (!FlagHas(&setflags, FLAG_CLOAKIP) && IsCloakIP(acptr))
      ClearCloakIP(acptr);
    if (!FlagHas(&setflags, FLAG_CLOAKHOST) && IsCloakHost(acptr))
      ClearCloakHost(acptr);
    if (!FlagHas(&setflags, FLAG_FAKEHOST) && IsFakeHost(acptr))
      ClearFakeHost(acptr);
    if (!FlagHas(&setflags, FLAG_SETHOST) && IsSetHost(acptr))
      ClearSetHost(acptr);
    if (FlagHas(&setflags, FLAG_SETHOST) && !IsSetHost(acptr))
      SetSetHost(acptr);
    if (!FlagHas(&setflags, FLAG_SSL) && IsSSL(acptr))
      ClearSSL(acptr);
    if (FlagHas(&setflags, FLAG_SSL) && !IsSSL(acptr))
      SetSSL(acptr);
    if (IsSetHost(acptr) && (sethost != NULL))
      sethost = NULL;
    /*
     * new umode; servers can set it, local users cannot;
     * prevents users from /kick'ing or /mode -o'ing
     */
    if (!HasPriv(acptr, PRIV_SERVICE) && IsChannelService(acptr))
      ClearChannelService(acptr);
    /*
     * only send wallops to opers
     */
    if (feature_bool(FEAT_WALLOPS_OPER_ONLY) && !IsAnOper(acptr) &&
	SendWallops(acptr))
      ClearWallops(acptr);
    if (feature_bool(FEAT_HIS_SNOTICES_OPER_ONLY) && MyConnect(acptr) &&
        !IsAnOper(acptr) && !FlagHas(&setflags, FLAG_SERVNOTICE))
    {
      ClearServNotice(acptr);
      set_snomask(acptr, 0, SNO_SET);
    }
    if (feature_bool(FEAT_HIS_DEBUG_OPER_ONLY) &&
        !IsAnOper(acptr) && !FlagHas(&setflags, FLAG_DEBUG))
      ClearDebug(acptr);
    if (!(feature_bool(FEAT_OPER_WHOIS_PARANOIA) && HasPriv(acptr, PRIV_WHOIS_NOTICE)) &&
        IsWhoisNotice(acptr))
      ClearWhoisNotice(acptr);
    if (!(feature_bool(FEAT_OPER_HIDE) && HasPriv(acptr, PRIV_HIDE_OPER)) && IsHideOper(acptr))
      ClearHideOper(acptr);
    if (!feature_bool(FEAT_DERESTRICT_HIDECHANS) && !HasPriv(acptr, PRIV_HIDE_CHANNELS) && IsNoChan(acptr))
      ClearNoChan(acptr);
    if (!HasPriv(acptr, PRIV_HIDE_IDLE) && IsNoIdle(acptr))
      ClearNoIdle(acptr);
    if (!(feature_bool(FEAT_OPER_XTRAOP) && HasPriv(acptr, PRIV_XTRAOP)) && IsXtraOp(acptr))
      ClearXtraOp(acptr);
    if (!FlagHas(&setflags, FLAG_HIDDENHOST) && IsHiddenHost(acptr) &&
        !(feature_bool(FEAT_HOST_HIDING) && (feature_int(FEAT_HOST_HIDING_STYLE) > 0)))
      ClearHiddenHost(acptr);
  }
  if (MyConnect(acptr))
  {
    /* remember propagate privilege setting */
    if (HasPriv(acptr, PRIV_PROPAGATE)) {
      prop = 1;
    }
    if ((FlagHas(&setflags, FLAG_OPER) || FlagHas(&setflags, FLAG_LOCOP)) &&
        !IsAnOper(acptr))
    {
      det_confs_butmask(acptr, CONF_CLIENT & ~CONF_OPERATOR);
      client_set_privs(acptr, NULL);
    }

    if (SendServNotice(acptr))
    {
      if (tmpmask != cli_snomask(acptr))
	set_snomask(acptr, tmpmask, SNO_SET);
      /* The answer goes to whoever asked: an alias's MODE <nick> acts on
       * its primary (the _alias_of_target carve-out above), and the 008
       * landed on the primary's socket while the alias that asked got
       * none (field report 2026-10-21).  A server or services change
       * still tells the user it changed. */
      if (cli_snomask(acptr) && snomask_given)
	send_reply((sptr != acptr && cli_user(sptr)
	            && cli_user(sptr)->alias_primary == acptr) ? sptr : acptr,
	           RPL_SNOMASK, cli_snomask(acptr), cli_snomask(acptr));
    }
    else
      set_snomask(acptr, 0, SNO_SET);
  }
  else if (snoc && sno_touched)
  {
    /* A local alias of a primary on another server: the mask is this
     * connection's own.  Only what the command touched (+s/-s, a mask,
     * a -o strip) changes it -- the primary's flags here are a replica,
     * and +s never travels in P10. */
    if (tmpmask && feature_bool(FEAT_HIS_SNOTICES_OPER_ONLY)
        && !IsAnOper(acptr) && !HasFlag(snoc, FLAG_SERVNOTICE))
      tmpmask = 0;
    if (tmpmask)
    {
      SetServNotice(snoc);
      if (tmpmask != cli_snomask(snoc))
        set_snomask(snoc, tmpmask, SNO_SET);
      if (cli_snomask(snoc) && snomask_given)
        send_reply(sptr, RPL_SNOMASK, cli_snomask(snoc), cli_snomask(snoc));
    }
    else
    {
      ClearServNotice(snoc);
      set_snomask(snoc, 0, SNO_SET);
    }
  }
  /*
   * Compare new flags with old flags and send string which
   * will cause servers to update correctly.
   */
  if (!FlagHas(&setflags, FLAG_ACCOUNT) && IsAccount(acptr)) {
      int len = ACCOUNTLEN + 1;
      char *ts;
      if ((ts = strchr(account, ':'))) {
	len = (ts++) - account + 1; /* +1: ircd_strncpy copies len-1 chars */
	if (len > ACCOUNTLEN + 1)
	  len = ACCOUNTLEN + 1;
	cli_user(acptr)->acc_create = atoi(ts);
	Debug((DEBUG_DEBUG, "Received timestamped account in user mode; "
	      "account \"%s\", timestamp %Tu", account,
	      cli_user(acptr)->acc_create));
	{
	  const char *id = strchr(ts, ':');
	  if (id && account_id_valid(id + 1)) {
	    ircd_strncpy(cli_user(acptr)->kc_id, id + 1, sizeof(cli_user(acptr)->kc_id));
	    Debug((DEBUG_DEBUG, "Received account id %s in user mode for "
		   "\"%s\"", cli_user(acptr)->kc_id, account));
	  } else
	    cli_user(acptr)->kc_id[0] = '\0';
	}
      } else
	cli_user(acptr)->kc_id[0] = '\0';   /* +r arrived without one */
      ircd_strncpy(cli_user(acptr)->account, account, len);
      /* Account bans (~a:) match it now: a member of ours forgets its
       * cached ban verdicts. */
      if (MyConnect(acptr))
        member_ban_cache_clear(acptr);
      /* P1 A3 residue: eager metadata load for a live client that just
       * attached an account via SVSMODE/server MODE +r.  Guarded on
       * IsRegistered so a client mid N-burst-intro (not yet registered —
       * set_nick_name applies burst umodes here BEFORE calling
       * register_user) is skipped here and hits the register_user
       * chokepoint moments later instead, avoiding a double load.  Must
       * run AFTER the strncpy above: cli_user(acptr)->account is the
       * ts-trimmed value, while the raw `account` variable used above
       * still carries "name:ts". */
      if (IsRegistered(acptr)) {
        metadata_load_account(acptr, cli_user(acptr)->account);
        account_login = 1;
      }
      /* Fork chathistory gate: the authusers counter (born c07b9d9) never
       * learned about this upstream-era account attach.  A live client
       * gaining an account here must be counted, or its eventual PART
       * decrements a count it never added and the REQUIRE_AUTH storage
       * gate drifts low.  Pre-registration clients (mid burst-intro)
       * hold no memberships, so the walk no-ops for them. */
      channel_account_adjust(acptr, +1);
      /* Strict-presence anchor transfer: session -> stamped account.
       * Pre-registration clients hold no memberships; the walk no-ops. */
      presence_anchor_transfer(acptr, cli_session_id(acptr), 1,
                               cli_user(acptr)->account, 0);
  }

  if (!FlagHas(&setflags, FLAG_CLOAKIP) && IsCloakIP(acptr))
    ircd_strncpy(cli_user(acptr)->cloakip, cloakip, HOSTLEN + 1);
  if (!FlagHas(&setflags, FLAG_CLOAKHOST) && IsCloakHost(acptr))
    ircd_strncpy(cli_user(acptr)->cloakhost, cloakhost, HOSTLEN + 1);
  if (!FlagHas(&setflags, FLAG_FAKEHOST) && IsFakeHost(acptr))
    ircd_strncpy(cli_user(acptr)->fakehost, fakehost, HOSTLEN + 1);
  if (IsSetHost(acptr) && (sethost != NULL)) {
    if (!FlagHas(&setflags, FLAG_SETHOST) ||
        (FlagHas(&setflags, FLAG_SETHOST) &&
         ircd_strncmp(cli_user(acptr)->sethost, sethost, HOSTLEN))) {
      /* Make sure we forward the sethost if its changed */
      FlagClr(&setflags, FLAG_SETHOST);
      ircd_strncpy(cli_user(acptr)->sethost, sethost, HOSTLEN + 1);
      if (IsHiddenHost(acptr))
        do_host_hiding = 1;
    }
  }

  if (IsRegistered(acptr)) {
    if (!FlagHas(&setflags, FLAG_OPER) && IsOper(acptr)) {
      /* user now oper (UserStats counted by userstats_count_sync below) */
      if (IsHiddenHost(acptr))
        do_host_hiding = 1;
      if (MyUser(acptr))
        cli_handler(acptr) = OPER_HANDLER;
    }
    if (!FlagHas(&setflags, FLAG_LOCOP) && IsLocOp(acptr)) {
      if (IsHiddenHost(acptr))
        do_host_hiding = 1;
      if (MyUser(acptr))
        cli_handler(acptr) = OPER_HANDLER;
    }
    /* remember propagate privilege setting */
    if (HasPriv(acptr, PRIV_PROPAGATE)) {
      prop = 1;
    }
    /* Alias->primary sync: the alias has PRIV_PROPAGATE from the leaf's
     * Oper block (via PRIVS message), but the primary doesn't.  Force
     * propagation so +o is included in the S2S mode string. */
    if (allow_modes & ALLOWMODES_ALIAS_SYNC) {
      prop = 1;
    }
    if (FlagHas(&setflags, FLAG_OPER) && !IsOper(acptr)) {
      /* user no longer oper (UserStats counted by userstats_count_sync below) */
      if (IsHiddenHost(acptr))
        do_host_hiding = 1;
      client_set_privs(acptr, NULL); /* will clear propagate privilege */
      clear_privs(acptr);
      if (MyUser(acptr))
        cli_handler(acptr) = CLIENT_HANDLER;
    }
    if (FlagHas(&setflags, FLAG_LOCOP) && !IsLocOp(acptr)) {
      if (IsHiddenHost(acptr))
        do_host_hiding = 1;
      if (MyUser(acptr))
        cli_handler(acptr) = CLIENT_HANDLER;
    }
    /* +H/+k/+B (hide-oper) transitions while opered change oper visibility;
     * UserStats is reconciled by userstats_count_sync below. */
    if ((!FlagHas(&setflags, FLAG_HIDE_OPER) && IsHideOper(acptr)) ||
        (FlagHas(&setflags, FLAG_HIDE_OPER) && !IsHideOper(acptr))) {
      do_host_hiding = 1;
    }
    /* +i/-i: UserStats reconciled by userstats_count_sync below. */
    if (FlagHas(&setflags, FLAG_SETHOST) && !IsSetHost(acptr)) {
      FlagClr(&setflags, FLAG_SETHOST); /* Dont let the user see -h */
      if (IsHiddenHost(acptr) && !IsFakeHost(acptr)) {
        if ((feature_int(FEAT_HOST_HIDING_STYLE) == 0) ||
            ((feature_int(FEAT_HOST_HIDING_STYLE) == 1) && !IsAccount(acptr)) ||
            (feature_int(FEAT_HOST_HIDING_STYLE) > 3))
          ClearHiddenHost(acptr);
        else
          do_host_hiding = 1;
      } else
        do_host_hiding = 1;
    }
    if (!FlagHas(&setflags, FLAG_HIDDENHOST) && IsHiddenHost(acptr)) {
      do_host_hiding = 1;
    }

    /* Reconcile UserStats.opers / inv_clients to acptr's final mode state.
     * Single source of truth (flag-keyed, idempotent) — replaces the per-
     * transition ++/-- above whose gates didn't all match the exit decrement. */
    userstats_count_sync(acptr);

    assert(UserStats.opers <= UserStats.clients + UserStats.unknowns);
    assert(UserStats.inv_clients <= UserStats.clients + UserStats.unknowns);
    if (MyUser(sptr) && IsBouncerAlias(sptr) && sptr != acptr
        && !MyConnect(acptr) && IsIRCv3Aware(cli_from(acptr)))
      /* +o is network state for another server's user whatever privilege
       * list our copy of it holds: a -o read from a copy without
       * PRIV_PROPAGATE would be told to nobody. */
      send_umode_out_device(sptr, acptr, &setflags, 1);
    else
      send_umode_out(cptr, acptr, &setflags, prop);

    if (force) /* Let the user know */
      send_umode_out(acptr, acptr, &setflags, 1);

    if (FlagHas(&setflags, FLAG_HIDDENHOST) && !IsHiddenHost(acptr)) {
      unhide_hostmask(acptr);
      bounce_emit_alias_update(acptr, "host", cli_user(acptr)->host);
    }
  }

  if (do_host_hiding) {
    if (IsHiddenHost(acptr)) {
      hide_hostmask(acptr);
      bounce_emit_alias_update(acptr, "host", cli_user(acptr)->host);
    }
  }

  /* Sync user mode flags to all aliases of this primary.
   * Must be after mode application so aliases reflect the new state. */
  bounce_sync_session_umodes(acptr, &setflags,
                             MyUser(cptr) ? cptr : (force ? acptr : NULL));
  /* An alias whose primary is remote holds the mask itself: the mask (and
   * only the mask -- its other flags, FLAG_SSL among them, are its own)
   * goes from it to the primary's server and the other members by BX K;
   * the sync from a remote acptr leaves the mask alone. */
  if (snoc && snoc != acptr)
    bounce_sync_session_snomask(snoc);

  /* A -b that stands (no +b after it in this command): the hold
   * preference.  Then every mode-synced key this command changed is
   * written to the account's store by its one writer (umode_md_write: the
   * user's server, the asking device's server, or the fork server that got
   * the M line from a legacy hop) as a stamped row every fork server
   * merges; every other server has changed memory only.  Each value is the
   * target's FINAL flag, after the rules above took back what the user may
   * not hold (umode_md_finalize, N2).  Here -- after this command's own M
   * line went out (send_umode_out above), before the end below -- so every
   * server sees the user's M line before the account's row: an older fork
   * server applies a row to every client of the account, and a row first
   * would leave the M line showing no change there, never relayed to its
   * legacy links (fix round 3, N3).  The writer's account-wide apply also
   * changes the account's other connections here, each told (fix round
   * 2). */
  if (hold_off)
    umode_md_note(umd, &umd_n, acptr, "draft/persistence/hold", "0",
                  METADATA_VIS_PRIVATE);
  umode_md_finalize(umd, &umd_n, acptr, &setflags);
  /* One writer for a device's mode change (owner, 2026-11-25): the server
   * of the device that typed it writes the account's rows (asker_device);
   * the primary's server, which takes the change under the device's
   * numeric, changes the mode and writes none (it wrote them too, so each
   * row went out twice, the second back toward the device's server). */
  if (!remote_device)
    umode_md_write(umd, umd_n, cptr, acptr, asker_device);
  /* Channel messages skip a deaf member, so +d/-d on a local user may
   * change whether this server receives its channels (receive windows,
   * W5 Task 9).  Before the hold tail below, which may exit acptr. */
  if (MyConnect(acptr) && !FlagHas(&setflags, FLAG_DEAF) != !IsDeaf(acptr))
    channel_recv_member_changed(acptr);
  /* A login by this command (an SVSMODE/OPMODE +r of a registered user):
   * our connection takes the account's modes, each change echoed with
   * its M line (push-2 final fix wave, I-1) -- after this command's own
   * M line and rows, so a letter of this command, already written, is
   * what the account's row says. */
  if (account_login) {
    metadata_mode_sync_restore(acptr, 1);
    /* ... and joins no session: a plaintext one under BOUNCER_REQUIRE_TLS
     * is told it is beside its account's (once for the connection). */
    if (IsAccount(acptr))
      bounce_tls_login_beside(acptr, cli_account(acptr),
                              cli_user(acptr)->kc_id);
  }

  /* A -b ends its session last: the end can exit the mode's target (a
   * held ghost leaves with its session), and nothing above may touch the
   * target after that.  The session is the very record the -b named,
   * if its account still lists it (ruling W3-T12b-f4c): two records of
   * one account can share an id (a session kept apart after a split), so
   * the first record of that id may be another; the walk compares the
   * saved record with each listed one and never reads through it. */
  if (hold_tail == BOUNCE_HOLD_TAIL_END && end_sessid[0]) {
    struct BouncerSession *es = bounce_session_listed(end_account, end_session,
                                                      end_sessid);

    if (es)
      bounce_member_end(es, sptr, cptr, BOUNCE_MEMBER_END_HOLD_OFF, NULL);
  }
  /* A +b that stands joins the account's session, or makes one (W3
   * 12c-2b): last, after the mode line and the session sync, as the target
   * of this command is still the plain user that sent it.  The tail runs
   * at most one of this and the end above. */
  else if (hold_tail == BOUNCE_HOLD_TAIL_ON && MyUser(acptr))
    bounce_hold_on(acptr, 1, NULL);

  return 0;
}

/** Build a mode string to describe modes for \a cptr.
 * @param[in] cptr Some user.
 * @return Pointer to a static buffer.
 */
char *umode_str(struct Client *cptr)
{
  /* Maximum string size: "owidgrx\0" */
  char *m = umodeBuf;
  int i;
  struct Flags c_flags = cli_flags(cptr);

  if (MyUser(cptr) && !IsBouncerAlias(cptr) && !HasPriv(cptr, PRIV_PROPAGATE))
    FlagClr(&c_flags, FLAG_OPER);

  for (i = 0; i < USERMODELIST_SIZE; ++i)
  {
    if (FlagHas(&c_flags, userModeList[i].flag) &&
        userModeList[i].flag >= FLAG_GLOBAL_UMODES)
      *m++ = userModeList[i].c;
  }

  if (IsAccount(cptr))
  {
    char* t = cli_user(cptr)->account;

    *m++ = ' ';
    while ((*m++ = *t++))
      ; /* Empty loop */
    m--; /* back up over nul-termination */

    if (cli_user(cptr)->acc_create || cli_user(cptr)->kc_id[0]) {
      char nbuf[24 + ACCOUNT_ID_LEN];
      Debug((DEBUG_DEBUG, "Sending timestamped account in user mode for "
	     "account \"%s\"; timestamp %Tu", cli_user(cptr)->account,
	     cli_user(cptr)->acc_create));
      /* ":ts" as before; with an id, ":ts:id" -- ts is 0 when unknown so
       * the id is always the third field. */
      if (cli_user(cptr)->kc_id[0])
        ircd_snprintf(0, t = nbuf, sizeof(nbuf), ":%Tu:%s",
                      cli_user(cptr)->acc_create, cli_user(cptr)->kc_id);
      else
        ircd_snprintf(0, t = nbuf, sizeof(nbuf), ":%Tu",
                      cli_user(cptr)->acc_create);
      while ((*m++ = *t++))
	; /* Empty loop */
      m--; /* back up over nul-termination */
    }
  }

  if (IsSetHost(cptr))
  {
    char* t = cli_user(cptr)->sethost;
    *m++ = ' ';
    while ((*m++ = *t++))
      ; /* Empty loop */
    m--; /* back up over nul-termination */
  }

  if (IsFakeHost(cptr))
  {
    char* t = cli_user(cptr)->fakehost;
    *m++ = ' ';
    while ((*m++ = *t++))
      ; /* Empty loop */
    m--; /* back up over nul-termination */
  }

  if (IsCloakHost(cptr))
  {
    char* t = cli_user(cptr)->cloakhost;
    *m++ = ' ';
    while ((*m++ = *t++))
      ; /* Empty loop */
    m--; /* back up over nul-termination */
  }

  if (IsCloakIP(cptr))
  {
    char* t = cli_user(cptr)->cloakip;
    *m++ = ' ';
    while ((*m++ = *t++))
      ; /* Empty loop */
    m--; /* back up over nul-termination */
  }

  *(m) = '\0';

  return umodeBuf;                /* Note: static buffer, gets
                                   overwritten by send_umode() */
}

/** Apply a mode string (e.g. "+owgxzrCc") to a client's flags.
 * Only sets global umode flags; does not process account/host suffixes.
 * Used by BX C to apply the originating server's mode state to remote aliases.
 * @param[in,out] cptr Client to modify.
 * @param[in] modes Mode string (may start with '+').
 */
void user_apply_umode_str(struct Client *cptr, const char *modes)
{
  const char *m;
  unsigned int i;

  if (!modes || !*modes)
    return;

  m = modes;
  if (*m == '+') m++;

  for (; *m && *m != ' '; m++) {
    for (i = 0; i < USERMODELIST_SIZE; i++) {
      if (userModeList[i].c == *m && userModeList[i].flag >= FLAG_GLOBAL_UMODES) {
        SetFlag(cptr, userModeList[i].flag);
        break;
      }
    }
  }
}

/** Send a mode change string for \a sptr to \a cptr.
 * @param[in] cptr Destination of mode change message.
 * @param[in] sptr User whose mode has changed.
 * @param[in] old Pre-change set of modes for \a sptr.
 * @param[in] sendset One of ALL_UMODES, SEND_UMODES_BUT_OPER,
 * SEND_UMODES, to select which changed user modes to send.
 */
void send_umode(struct Client *cptr, struct Client *sptr, struct Flags *old,
                int sendset)
{
  int i;
  int flag;
  char *m;
  int what = MODE_NULL;
  int needsethost = 0;

  /*
   * Build a string in umodeBuf to represent the change in the user's
   * mode between the new (cli_flags(sptr)) and 'old', but skipping
   * the modes indicated by sendset.
   */
  m = umodeBuf;
  *m = '\0';
  for (i = 0; i < USERMODELIST_SIZE; ++i)
  {
    flag = userModeList[i].flag;
    if (FlagHas(old, flag)
        == HasFlag(sptr, flag))
      continue;
    switch (sendset)
    {
    case ALL_UMODES:
      break;
    case SEND_UMODES_BUT_OPER:
      if (flag == FLAG_OPER)
        continue;
      /* and fall through */
    case SEND_UMODES:
      if (flag < FLAG_GLOBAL_UMODES)
        continue;
      break;      
    }
    if (cptr && MyUser(cptr)) {
      switch (flag)
      {
        case FLAG_CLOAKHOST:
        case FLAG_CLOAKIP:
        case FLAG_FAKEHOST:
        case FLAG_SETHOST:
          continue;
          break;
      }
    }
    if (FlagHas(old, flag))
    {
      if (what == MODE_DEL)
        *m++ = userModeList[i].c;
      else
      {
        what = MODE_DEL;
        *m++ = '-';
        *m++ = userModeList[i].c;
      }
    }
    else /* !FlagHas(old, flag) */
    {
      if (what == MODE_ADD)
        *m++ = userModeList[i].c;
      else
      {
        what = MODE_ADD;
        *m++ = '+';
        *m++ = userModeList[i].c;
      }
      if (flag == FLAG_SETHOST)
        needsethost++;
    }
  }

  if (needsethost)
    ircd_snprintf(0, m, USERLEN + HOSTLEN + 1, " %s", cli_user(sptr)->sethost);
  else
    *m = '\0';
  if (*umodeBuf && cptr && *(cli_name(sptr)))
    sendcmdto_one(sptr, CMD_MODE, cptr, "%s %s", cli_name(sptr), umodeBuf);
}

/** Tell a newly signed-on connection the user modes it holds, and its
 * server notice mask when that is not the default for what it is.  The
 * end of registration does this; a bouncer revive or alias attach must
 * too, since the connection takes over modes it never set itself (a
 * services auto-oper's +o, +x, +s ...) and has no other way to learn
 * them short of asking.
 * @param[in] sptr Local user to tell.
 */
void send_umode_signon(struct Client *sptr)
{
  struct Flags flags;
  unsigned int snodefault;

  memset(&flags, 0, sizeof(flags));

  /* To avoid sending +r to the client due to auth-on-connect, set
   * the "old" FLAG_ACCOUNT bit to match the client's value.  The
   * host-hiding flags are never shown to the client either.
   */
  if (IsAccount(sptr))
    FlagSet(&flags, FLAG_ACCOUNT);
  if (IsCloakHost(sptr))
    FlagSet(&flags, FLAG_CLOAKHOST);
  if (IsCloakIP(sptr))
    FlagSet(&flags, FLAG_CLOAKIP);
  if (IsFakeHost(sptr))
    FlagSet(&flags, FLAG_FAKEHOST);
  if (IsSetHost(sptr))
    FlagSet(&flags, FLAG_SETHOST);
  send_umode(sptr, sptr, &flags, ALL_UMODES);

  /* As the reply to MODE <nick> does: the mask is news only when it is
   * not what +s alone implies.  A zero mask is not announced: an alias
   * of a remote primary has none until BX K brings it. */
  snodefault = IsAnOper(sptr) ? feature_int(FEAT_SNOMASK_OPERDEFAULT)
                              : feature_int(FEAT_SNOMASK_DEFAULT);
  if (HasFlag(sptr, FLAG_SERVNOTICE) && cli_snomask(sptr) &&
      cli_snomask(sptr) != snodefault)
    send_reply(sptr, RPL_SNOMASK, cli_snomask(sptr), cli_snomask(sptr));
}

/**
 * Check to see if this resembles a sno_mask.  It is if 1) there is
 * at least one digit and 2) The first digit occurs before the first
 * alphabetic character.
 * @param[in] word Word to check for sno_mask-ness.
 * @return Non-zero if \a word looks like a server notice mask; zero if not.
 */
int is_snomask(char *word)
{
  if (word)
  {
    if (ircd_strcmp(word, "all") == 0)
      return 1;
    for (; *word; word++)
      if (IsDigit(*word))
        return 1;
      else if (IsAlpha(*word))
        return 0;
  }
  return 0;
}

/** Update snomask \a oldmask according to \a arg and \a what.
 * @param[in] oldmask Original user mask.
 * @param[in] arg Update string (either a number or '+'/'-' followed by a number).
 * @param[in] what MODE_ADD if adding the mask.
 * @return New value of service notice mask.
 */
unsigned int umode_make_snomask(unsigned int oldmask, char *arg, int what)
{
  unsigned int sno_what;
  unsigned int newmask;
  if (what == MODE_ADD)
    if (ircd_strcmp(arg, "all") == 0)
      return SNO_ALL;
  if (*arg == '+')
  {
    arg++;
    if (what == MODE_ADD)
      sno_what = SNO_ADD;
    else
      sno_what = SNO_DEL;
  }
  else if (*arg == '-')
  {
    arg++;
    if (what == MODE_ADD)
      sno_what = SNO_DEL;
    else
      sno_what = SNO_ADD;
  }
  else
    sno_what = (what == MODE_ADD) ? SNO_SET : SNO_DEL;
  /* pity we don't have strtoul everywhere */
  newmask = (unsigned int)atoi(arg);
  if (sno_what == SNO_DEL)
    newmask = oldmask & ~newmask;
  else if (sno_what == SNO_ADD)
    newmask |= oldmask;
  return newmask;
}

/** Remove \a cptr from the singly linked list \a list.
 * @param[in] cptr Client to remove from list.
 * @param[in,out] list Pointer to head of list containing \a cptr.
 */
static void delfrom_list(struct Client *cptr, struct SLink **list)
{
  struct SLink* tmp;
  struct SLink* prv = NULL;

  for (tmp = *list; tmp; tmp = tmp->next) {
    if (tmp->value.cptr == cptr) {
      if (prv)
        prv->next = tmp->next;
      else
        *list = tmp->next;
      free_link(tmp);
      break;
    }
    prv = tmp;
  }
}

/** Set \a cptr's server notice mask, according to \a what.
 * @param[in,out] cptr Client whose snomask is updating.
 * @param[in] newmask Base value for new snomask.
 * @param[in] what One of SNO_ADD, SNO_DEL, SNO_SET, to choose operation.
 */
void set_snomask(struct Client *cptr, unsigned int newmask, int what)
{
  unsigned int oldmask, diffmask;        /* unsigned please */
  int i;
  struct SLink *tmp;

  oldmask = cli_snomask(cptr);

  if (what == SNO_ADD)
    newmask |= oldmask;
  else if (what == SNO_DEL)
    newmask = oldmask & ~newmask;
  else if (what != SNO_SET)        /* absolute set, no math needed */
    sendto_opmask_butone(0, SNO_OLDSNO, "setsnomask called with %d ?!", what);

  newmask &= (IsAnOper(cptr) ? SNO_ALL : SNO_USER);

  diffmask = oldmask ^ newmask;

  for (i = 0; diffmask >> i; i++) {
    if (((diffmask >> i) & 1))
    {
      if (((newmask >> i) & 1))
      {
        tmp = make_link();
        tmp->next = opsarray[i];
        tmp->value.cptr = cptr;
        opsarray[i] = tmp;
      }
      else
        /* not real portable :( */
        delfrom_list(cptr, &opsarray[i]);
    }
  }
  cli_snomask(cptr) = newmask;
}

/** Whether \a cptr's SILENCE list holds a positive (non-~) mask.
 * Channel messages from a matching sender skip it (FEAT_SILENCE_CHANMSGS,
 * applied on the sender's server), so the receive windows never count it
 * (W5 Task 9).
 * @param[in] cptr Client whose SILENCE list to read.
 * @return Non-zero if it holds at least one positive mask.
 */
int has_positive_silence(const struct Client *cptr)
{
  const struct Ban *sile;

  if (!cptr || !cli_user(cptr))
    return 0;
  for (sile = cli_user(cptr)->silence; sile; sile = sile->next)
    if (!(sile->flags & BAN_EXCEPTION))
      return 1;
  return 0;
}

/** Whether \a owner's SILENCE list refuses \a sptr, matched as \a face.
 * When it does, \a sptr is a remote user and \a tell is set, some server
 * has an outdated SILENCE list for \a owner: the missing mask(s) are sent
 * back in the direction of \a sptr, under \a owner, naming \a sptr.
 * @param[in] sptr Client trying to send a message.
 * @param[in] face Client the masks are matched against: \a sptr, or its
 *   session's primary when \a sptr is a bouncer device.
 * @param[in] owner Client whose SILENCE list is read.
 * @param[in] ischanmsg Non-zero for a channel message.
 * @param[in] tell Non-zero when the mask may be sent back under \a owner.
 * @return Non-zero if \a owner's list refuses \a sptr. */
static int silenced_by(struct Client *sptr, struct Client *face,
                       struct Client *owner, int ischanmsg, int tell)
{
  struct Ban *found;
  struct User *user;
  size_t buf_used, slen;
  char buf[BUFSIZE];

  if (!(user = cli_user(owner))
      || !(found = find_ban(face, user->silence, EBAN_NONE, 0)))
    return 0;
  assert(!(found->flags & BAN_EXCEPTION));

  if (ischanmsg && feature_bool(FEAT_SILENCE_CHANMSGS))
    return 1;

  if (!MyConnect(sptr) && tell) {
    /* Buffer positive silence to send back. */
    buf_used = strlen(found->banstr);
    memcpy(buf, found->banstr, buf_used);
    /* Add exceptions to buffer. */
    for (found = user->silence; found; found = found->next) {
      if (!(found->flags & BAN_EXCEPTION))
        continue;
      slen = strlen(found->banstr);
      if (buf_used + slen + 4 > 400) {
        buf[buf_used] = '\0';
        sendcmdto_one(owner, CMD_SILENCE, cli_from(sptr), "%C %s", sptr, buf);
        buf_used = 0;
      }
      if (buf_used)
        buf[buf_used++] = ',';
      buf[buf_used++] = '+';
      buf[buf_used++] = '~';
      memcpy(buf + buf_used, found->banstr, slen);
      buf_used += slen;
    }
    /* Flush silence buffer. */
    if (buf_used) {
      buf[buf_used] = '\0';
      sendcmdto_one(owner, CMD_SILENCE, cli_from(sptr), "%C %s", sptr, buf);
      buf_used = 0;
    }
  }
  return 1;
}

/** Check whether \a sptr is allowed to send a message to \a acptr.
 * If \a sptr is a remote user, it means some server has an outdated
 * SILENCE list for \a acptr, so send the missing SILENCE mask(s) back
 * in the direction of \a sptr.  Skip the check if \a sptr is a server.
 *
 * A private message for a bouncer device is the session's (#305): its
 * copy reaches the device's server addressed to the device (the forward
 * of a single line, a multiline batch's fallback lines), and everyone
 * else sees only the primary's face, so the primary's list decides, as
 * this server knows it; the device's own list (a SILENCE typed on the
 * device) still counts too.  A mask found in the primary's list is sent
 * back under the primary only when the primary is not in the sender's
 * direction: the network is a tree, so then the next server toward the
 * sender reaches the primary through us; otherwise the line would arrive
 * over a link that is not the primary's direction there, and the
 * primary's own server sends it back when its copy arrives.  A channel
 * message keeps the member's own list: what a server is routed for its
 * channels (channel_has_local_member()) reads that list.
 *
 * A bouncer device that sends is matched as its session's primary, on
 * the device's server as on any other: it carries the primary's nick,
 * user and shown host, but its own socket's IP and real host, which
 * find_ban() matches too and which nobody else ever sees -- a mask on the
 * primary's address silences the user on every device, and one on a
 * device's own address silences nobody.  Only the match is the
 * primary's: whether a mask is sent back, where to and whom it names
 * are still \a sptr's, so nothing goes out for a device of ours (a line
 * under \a acptr toward the primary's server would be for a client that
 * sent nothing, and a fake direction there when \a acptr lies the same
 * way), and another server's device is answered the way its line came.
 * An orphan device (no primary) is matched as itself.
 * @param[in] sptr Client trying to send a message.
 * @param[in] acptr Destination of message.
 * @param[in] ischanmsg Non-zero for a channel message.
 * @return Non-zero if \a sptr is SILENCEd by \a acptr, zero if not.
 */
int is_silenced(struct Client *sptr, struct Client *acptr, int ischanmsg)
{
  struct Client *primary, *face = sptr;

  if (ischanmsg && !feature_bool(FEAT_SILENCE_CHANMSGS))
    return 0;

  if (IsServer(sptr) || IsMe(sptr))
    return 0;

  if (IsBouncerAlias(sptr) && (primary = cli_alias_primary(sptr)))
    face = primary;

  /* The session's own traffic -- from its primary or another of its
   * devices -- is not judged by the primary's list: a broad mask there
   * (*!*@*, or the user's own host) never refused it on the device. */
  if (!ischanmsg && IsBouncerAlias(acptr)
      && (primary = cli_alias_primary(acptr)) && primary != acptr
      && sptr != primary && cli_alias_primary(sptr) != primary
      && silenced_by(sptr, face, primary, 0,
                     cli_from(primary) != cli_from(sptr)))
    return 1;

  return silenced_by(sptr, face, acptr, ischanmsg, 1);
}

/** Set a users cloaked host and IP
 * @param[in/out] cptr Client to set cloaked host and IP for.
 */
void
user_setcloaked(struct Client *cptr)
{
  int components = 0;

  if ((feature_int(FEAT_HOST_HIDING_STYLE) != 2) &&
      (feature_int(FEAT_HOST_HIDING_STYLE) != 3))
    return;

  components = client_get_hidehostcomponents(cptr);

  if (!IsCloakIP(cptr)) {
    if (irc_in_addr_is_ipv4(&(cli_ip(cptr))))
      ircd_snprintf(0, cli_user(cptr)->cloakip, HOSTLEN+1, hidehost_ipv4(&(cli_ip(cptr))));
    else
      ircd_snprintf(0, cli_user(cptr)->cloakip, HOSTLEN+1, hidehost_ipv6(&(cli_ip(cptr))));
    SetCloakIP(cptr);
  }

  if (!IsCloakHost(cptr)) {
    struct irc_in_addr addr;

    /* A real host that is an address: the client has no host name.  Not
     * judged by the connection's address: for another server's client that
     * is its server's link. */
    if (!ircd_aton(&addr, cli_user(cptr)->realhost))
      ircd_strncpy(cli_user(cptr)->cloakhost,
                   hidehost_normalhost(cli_user(cptr)->realhost, components),
                   HOSTLEN + 1);
    else if (irc_in_addr_valid(&cli_ip(cptr)))
      ircd_strncpy(cli_user(cptr)->cloakhost, cli_user(cptr)->cloakip, HOSTLEN + 1);
    else /* no address was given for it: the host is the only one known */
      ircd_strncpy(cli_user(cptr)->cloakhost,
                   irc_in_addr_is_ipv4(&addr) ? hidehost_ipv4(&addr)
                                              : hidehost_ipv6(&addr),
                   HOSTLEN + 1);
    SetCloakHost(cptr);
  }
}

/** Describes one element of the ISUPPORT list. */
struct ISupport {
    const char *is_name; /**< Name of supported feature. */
    enum {
        OPT_NONE,
        OPT_INT,
        OPT_STRING
    } is_type; /**< Type of the feature's value. */
    union {
        int iv;
        char *sv;
    } is_value; /**< Feature's value. */
    struct ISupport *is_next; /**< Pointer to next feature. */
};

static struct ISupport *isupport; /**< List of supported ISUPPORT features. */
static struct SLink *isupport_lines; /**< List of formatted ISUPPORT lines. */

/** Mark #isupport_lines as dirty and needing a rebuild. */
static void
touch_isupport(void)
{
  while (isupport_lines) {
    struct SLink *link = isupport_lines;
    isupport_lines = link->next;
    MyFree(link->value.cp);
    free_link(link);
  }
}

/** Get (or create) an ISupport element from #isupport with the
 * specified name and OPT_NONE type.
 * @param[in] name Name of ISUPPORT feature to describe.
 * @return Pre-existing or newly allocated ISupport structure.
 */
static struct ISupport *
get_clean_isupport(const char *name)
{
  struct ISupport *isv, *prev;

  for (isv = isupport, prev = 0; isv; prev = isv, isv = isv->is_next) {
    if (strcmp(isv->is_name, name))
      continue;
    if (isv->is_type == OPT_STRING)
      MyFree(isv->is_value.sv);
    break;
  }

  if (!isv) {
    isv = MyMalloc(sizeof(*isv));
    if (prev)
        prev->is_next = isv;
    else
        isupport = isv;
    isv->is_next = NULL;
  }

  isv->is_name = name;
  isv->is_type = OPT_NONE;
  touch_isupport();
  return isv;
}

/** Declare support for a feature with no parameter.
 * @param[in] name Name of ISUPPORT feature to announce.
 */
void add_isupport(const char *name)
{
  get_clean_isupport(name);
}

/** Declare support for a feature with an integer parameter.
 * @param[in] name Name of ISUPPORT feature to announce.
 * @param[in] value Value associated with the feature.
 */
void add_isupport_i(const char *name, int value)
{
  struct ISupport *isv = get_clean_isupport(name);
  isv->is_type = OPT_INT;
  isv->is_value.iv = value;
}

/** Declare support for a feature with a string parameter.
 * @param[in] name Name of ISUPPORT feature to announce.
 * @param[in] value Value associated with the feature.
 */
void add_isupport_s(const char *name, const char *value)
{
  struct ISupport *isv = get_clean_isupport(name);
  isv->is_type = OPT_STRING;
  DupString(isv->is_value.sv, value);
}

/** Stop announcing support for a feature.
 * @param[in] name Name of ISUPPORT feature to revoke.
 */
void del_isupport(const char *name)
{
  struct ISupport *isv, *prev;

  for (isv = isupport, prev = 0; isv; prev = isv, isv = isv->is_next) {
    if (strcmp(isv->is_name, name))
      continue;
    if (isv->is_type == OPT_STRING)
      MyFree(isv->is_value.sv);
    if (prev)
      prev->is_next = isv->is_next;
    else
      isupport = isv->is_next;
    break;
  }
  touch_isupport();
}

/** Populate #isupport_lines from #isupport.
 *
 * ircd_snprintf() returns the C99 "would-be" length even when its
 * write was truncated (see its own doc comment).  This used to render
 * each item directly into `buf + used` and then do `used += len` on
 * that would-be length regardless -- so one ISUPPORT value longer
 * than the room left on the current line (`usable - used`) made
 * `used` run past `usable`, and on an unlucky value (long enough:
 * CLIENTTAGDENY can run close to BUFSIZE since the hotfix 6 series)
 * past BUFSIZE outright.  `used`/`usable`/`len` were plain `int`, so
 * `usable - used` going negative became a huge size_t the next time
 * it was handed to ircd_snprintf() as a buffer size, or the final
 * `buf[used] = '\0'` wrote straight past buf[BUFSIZE].  Any
 * add_isupport_s() value can trigger this given a long enough
 * string, not just CLIENTTAGDENY -- NETWORK, a custom draft/ICON or
 * draft/FILEHOST URL, the VAPID key, etc.  Reachable by an operator
 * via config or SET, so this is reachable without a compromised
 * client.
 *
 * Now: each item renders into its own scratch buffer first, so
 * `used` only ever advances by what's ACTUALLY there (strlen() of
 * that scratch buffer), never by a would-be length that might exceed
 * it.  An item that doesn't fit on the current line starts a fresh
 * one instead of overflowing it; an item too long to fit even alone
 * on an empty line is logged and skipped, never written at all. */
static void
build_isupport_lines(void)
{
  struct ISupport *is;
  struct SLink **plink;
  char buf[BUFSIZE];
  char tmp[BUFSIZE];
  size_t used, actual;
  int len, usable, item = 0;

  /* Extra buffer space for :me.name 005 ClientNick <etc>.  The nick is
   * budgeted at the compile-time NICKLEN, the hard cap on any nick
   * (m_nick.c clamps to IRCD_MIN(NICKLEN, FEAT_NICKLEN)): FEAT_NICKLEN
   * is an unchecked oper setting, and a value outside [0, NICKLEN]
   * would push `usable` below 0 or past BUFSIZE.  With server names at
   * most HOSTLEN, `usable` stays within buf. */
  assert(isupport_lines == 0);
  usable = BUFSIZE - 10
      - strlen(cli_name(&me))
      - strlen(get_error_numeric(RPL_ISUPPORT)->format)
      - NICKLEN;
  plink = &isupport_lines;
  used = 0;

  /* For each ISUPPORT feature, */
  for (is = isupport; is; is = is->is_next) {
    /* Render into a scratch buffer, not into `buf` directly -- see
     * the function comment for why `len` (ircd_snprintf()'s return)
     * is never trusted for arithmetic that writes into `buf`. */
    switch (is->is_type) {
    case OPT_NONE:
      len = ircd_snprintf(NULL, tmp, sizeof(tmp), " %s", is->is_name);
      break;
    case OPT_INT:
      len = ircd_snprintf(NULL, tmp, sizeof(tmp), " %s=%d", is->is_name, is->is_value.iv);
      break;
    case OPT_STRING:
      len = ircd_snprintf(NULL, tmp, sizeof(tmp), " %s=%s", is->is_name, is->is_value.sv);
      break;
    default:
      assert(0 && "Unhandled ISUPPORT option type");
      len = 0;
      break;
    }

    actual = strlen(tmp);   /* what's ACTUALLY in tmp, truncated or not */

    if (len < 0 || (size_t)len != actual) {
      /* Truncated even inside a fresh BUFSIZE-sized scratch buffer:
       * this one token cannot be advertised on any line, full or
       * empty.  Skip it rather than clip it silently mid-value. */
      log_write(LS_SYSTEM, L_WARNING, 0,
                "ISUPPORT token %s is too long to advertise (%d bytes, max %zu)",
                is->is_name, len, sizeof(tmp) - 1);
      continue;
    }

    if (actual > (size_t)usable) {
      /* Fits in the scratch buffer but not within one 005 line's
       * byte budget even alone on an otherwise-empty line. */
      log_write(LS_SYSTEM, L_WARNING, 0,
                "ISUPPORT token %s is too long to advertise (%zu bytes, line budget %d)",
                is->is_name, actual, usable);
      continue;
    }

    if (used + actual > (size_t)usable || item >= 13) {
      /* Doesn't fit on the current line, or the line already holds
       * the usual 13-item cap -- flush it and start a fresh one.
       * `actual <= usable` is already established above, so this
       * item is guaranteed to fit once `used` resets to 0. */
      if (used > 0) {
        buf[used] = '\0';
        *plink = make_link();
        DupString((*plink)->value.cp, buf + 1);
        (*plink)->next = 0;
        plink = &(*plink)->next;
      }
      used = 0;
      item = 0;
    }

    memcpy(buf + used, tmp, actual + 1);
    used += actual;
    item++;
  }

  if (used > 0) {
    /* Terminate buffer and flush last bit of it out. */
    buf[used] = '\0';
    *plink = make_link();
    DupString((*plink)->value.cp, buf + 1);
    (*plink)->next = 0;
  }
}

/** Announce fixed-parameter and parameter-free ISUPPORT features
 * provided by ircu's core code.
 */
void init_isupport(void)
{
  char imaxlist[BUFSIZE] = "";
  char cmodebuf[BUFSIZE] = "";
  char extbanbuf[BUFSIZE] = "";

  strcat(imaxlist, "b:");
  strcat(imaxlist, itoa(feature_int(FEAT_MAXBANS)));
  if (feature_bool(FEAT_EXCEPTS)) {
    strcat(imaxlist, ",e:");
    strcat(imaxlist, itoa(feature_int(FEAT_MAXEXCEPTS)));
  }

  ircd_snprintf(0, cmodebuf, BUFSIZE, "b%s,%sk%s,Ll,aCcDdHiMmNnOPpQRrSsTtZz",
                feature_bool(FEAT_EXCEPTS) ? "e" : "",
                feature_bool(FEAT_OPLEVELS) ? "A" : "",
                feature_bool(FEAT_OPLEVELS) ? "U" : "");

  add_isupport("WHOX");
  add_isupport("WALLCHOPS");
  add_isupport("WALLHOPS");
  add_isupport("WALLVOICES");
  add_isupport("USERIP");
  add_isupport("CPRIVMSG");
  add_isupport("CNOTICE");
  add_isupport("NAMESX");
  add_isupport("UHNAMES");

  add_isupport_i("SILENCE", feature_int(FEAT_MAXSILES));
  add_isupport_i("WATCH", feature_int(FEAT_MAXWATCHS));
  add_isupport_i("MONITOR", feature_int(FEAT_MAXWATCHS));
  add_isupport_i("MODES", MAXMODEPARAMS);
  add_isupport_i("MAXCHANNELS", feature_int(FEAT_MAXCHANNELSPERUSER));
  add_isupport_i("MAXBANS", feature_int(FEAT_MAXBANS));
  add_isupport_i("NICKLEN", feature_int(FEAT_NICKLEN));
  add_isupport_i("MAXNICKLEN", NICKLEN);
  add_isupport_i("TOPICLEN", TOPICLEN);
  add_isupport_i("AWAYLEN", AWAYLEN);
  add_isupport_i("KICKLEN", TOPICLEN);
  add_isupport_i("CHANNELLEN", feature_int(FEAT_CHANNELLEN));
  add_isupport_i("MAXCHANNELLEN", CHANNELLEN);
  add_isupport_s("CHANTYPES", feature_bool(FEAT_LOCAL_CHANNELS) ? "#&" : "#");
  add_isupport_s("PREFIX", feature_bool(FEAT_HALFOPS) ? "(ohv)@%+" : "(ov)@+");
  add_isupport_s("STATUSMSG", feature_bool(FEAT_HALFOPS) ? "@%+" : "@+");
  add_isupport_s("BOT", "B");

  add_isupport_s("CHANMODES", cmodebuf);

  if (feature_bool(FEAT_EXCEPTS)) {
    add_isupport_s("EXCEPTS", "e");
    add_isupport_i("MAXEXCEPTS", feature_int(FEAT_MAXEXCEPTS));
  }

  if (feature_bool(FEAT_EXTBANS)) {
    strcat(extbanbuf, "~,");

    if (feature_bool(FEAT_EXTBAN_a))
      strcat(extbanbuf, "a");
    if (feature_bool(FEAT_EXTBAN_c))
      strcat(extbanbuf, "c");
    if (feature_bool(FEAT_EXTBAN_j))
      strcat(extbanbuf, "j");
    if (feature_bool(FEAT_EXTBAN_n))
      strcat(extbanbuf, "n");
    if (feature_bool(FEAT_EXTBAN_q))
      strcat(extbanbuf, "q");
    if (feature_bool(FEAT_EXTBAN_r))
      strcat(extbanbuf, "r");

    /* EXTBAN is the canonical ISUPPORT token, predating IRCv3.
     * Our previous EXTBANS spelling was idiosyncratic. */
    add_isupport_s("EXTBAN", extbanbuf);
  }

  add_isupport_s("CASEMAPPING", "rfc1459");
  add_isupport_s("NETWORK", feature_str(FEAT_NETWORK));

  /* IRCv3 draft/ICON - network icon URL */
  {
    const char *icon_url = feature_str(FEAT_NETWORK_ICON);
    if (icon_url && *icon_url)
      add_isupport_s("draft/ICON", icon_url);
  }

  /* IRCv3 UTF8ONLY - server enforces UTF-8 encoding */
  if (feature_bool(FEAT_UTF8ONLY))
    add_isupport("UTF8ONLY");

  add_isupport_s("MAXLIST", imaxlist);
  add_isupport_s("ELIST", "CT");

  /* TARGMAX - per-command target limits (modern IRC docs)
   * Format: TARGMAX=CMD:limit,CMD:limit,...
   * Empty value means no limit for that command */
  {
    char targmaxbuf[128];
    ircd_snprintf(0, targmaxbuf, sizeof(targmaxbuf),
                  "PRIVMSG:%d,NOTICE:%d,JOIN:,PART:",
                  MAXTARGETS, MAXTARGETS);
    add_isupport_s("TARGMAX", targmaxbuf);
  }

  /* IRCv3 draft/chathistory support */
  if (feature_bool(FEAT_CAP_draft_chathistory)) {
    add_isupport_i("CHATHISTORY", feature_int(FEAT_CHATHISTORY_MAX));
    add_isupport_s("MSGREFTYPES", "timestamp,msgid");
    /* Fork extension: how far back this server keeps history, in
     * seconds: the widest retention over the stores this server can reach
     * (chathistory_retention_advertised), so a client does not page past
     * the horizon (a goguma
     * kept asking for May with a pre-repack msgid, 2026-09-08).  A hint,
     * not a permission: older requests are still answered honestly.
     * Storage servers only; federated peers may keep more or less.
     * Vendor-prefixed like draft/ICON (network-icon spec): fork-only
     * tokens take a DNS-name prefix, evilnet.github.io/, as vendor
     * capability names must; the old evilnet/ name is advertised beside
     * it for a transition release (bare RELOCATE predates the rule;
     * VAPID is draft/webpush's own).  See docs/features/chathistory.md. */
    chathistory_update_retention_isupport(0);   /* widest over the reachable stores */
  }

  /* IRCv3 draft/FILEHOST (PR #562): the upload URL, when an Authtoken
   * service named FILEHOST is configured.  goguma keys on the soju
   * spelling, so both are published (documented compatibility alias). */
  {
    const char *fh = authtoken_filehost_url();
    if (fh) {
      add_isupport_s("draft/FILEHOST", fh);
      add_isupport_s("soju.im/FILEHOST", fh);
    } else {
      del_isupport("draft/FILEHOST");
      del_isupport("soju.im/FILEHOST");
    }
  }

  /* evilnet.github.io/channel-relocate: relocation mode + tombstone grace
   * period.  RENAME_CONSENT is RENAME's sub-flag; a REHASH that turns
   * either off takes the token away. */
  if (feature_bool(FEAT_RENAME) && feature_bool(FEAT_RENAME_CONSENT))
    add_isupport_i("RELOCATE", feature_int(FEAT_RELOCATE_GRACE));
  else
    del_isupport("RELOCATE");

  /* IRCv3 CLIENTTAGDENY - advertise blocked client-only tag patterns.
   * Sanitised through ircd_clienttagdeny_isupport() (ircd_string.c),
   * the SAME pure helper set_isupport_clienttagdeny()'s change notify
   * uses -- this call runs at boot and unconditionally on every
   * REHASH (s_conf.c rehash()).  (A REHASH resetting a SET-only value
   * back to its config/default is normal and by design, via
   * feature_mark(); that part was never the bug.)  Using the raw
   * feature value here instead of this sanitiser used to skip the
   * "+" normalisation on whatever value WAS current post-REHASH --
   * config-set or still-SET, either way. */
  {
    const char *deny_list = feature_str(FEAT_CLIENTTAGDENY);
    char clean[BUFSIZE];
    ircd_clienttagdeny_isupport(deny_list, clean, sizeof(clean));
    if (clean[0])
      add_isupport_s("CLIENTTAGDENY", clean);
    else
      del_isupport("CLIENTTAGDENY");
  }
}

/** Send RPL_ISUPPORT lines to \a cptr.
 * @param[in] cptr Client to send ISUPPORT to.
 * @return Zero.
 */
int
send_supported(struct Client *cptr)
{
  struct SLink *line;
  struct ConnectionClass *cclass;

  if (isupport && !isupport_lines)
    build_isupport_lines();

  for (line = isupport_lines; line; line = line->next)
    send_reply(cptr, RPL_ISUPPORT, line->value.cp);

  /* #585 draft/ACCOUNTREQUIRED: per-CONNECTION, not static -- our
   * account gating is class-conditional (require_sasl on the resolved
   * connection class, which ports select via Client blocks), so the
   * token is true exactly for clients whose class carries the gate.
   * A client seeing it either authenticated already or is inside a
   * grace the class allows. */
  cclass = get_client_class_conf(cptr);
  if (cclass && FlagHas(&cclass->restrictflags, CRFLAG_REQUIRE_SASL))
    send_reply(cptr, RPL_ISUPPORT, "draft/ACCOUNTREQUIRED");

  /* The VAPID token the client just saw is the key it will register
   * under (draft/webpush key binding). */
  webpush_note_key_seen(cptr);

  return 0; /* convenience return, if it's ever needed */
}

/** Return the head of the ISUPPORT lines list.
 * Builds the list if necessary.  Each SLink's value.cp is one 005 line
 * (the tokens portion, without the leading ":server 005 nick " prefix
 * or trailing ":are supported by this server").
 */
struct SLink *get_isupport_lines(void)
{
  if (isupport && !isupport_lines)
    build_isupport_lines();
  return isupport_lines;
}

/** Send RPL_ISUPPORT lines to \a cptr wrapped in a batch.
 * Used when client has both batch and draft/extended-isupport capabilities.
 * @param[in] cptr Client to send ISUPPORT to.
 * @return Zero.
 */
int
send_supported_batched(struct Client *cptr)
{
  struct SLink *line;

  if (isupport && !isupport_lines)
    build_isupport_lines();

  /* Check if we should use batch wrapping: this connection's own batch
   * (as the batch stack decides, send.c's batch_wire()), never the bouncer
   * session's union -- a device without batch is sent no batch. */
  if (!feature_bool(FEAT_CAP_batch) || !CapOwnHas(cptr, CAP_BATCH)) {
    /* No batch support: the plain 005 lines, the same tokens as the
     * batch below sends (draft/ACCOUNTREQUIRED included), and the key
     * note -- send_supported() does all of it. */
    return send_supported(cptr);
  }

  /* Start batch: BATCH +id draft/isupport -- through the connection's
   * batch helper, so a labeled ISUPPORT's label goes on it and it nests in
   * any batch open on the answer (send.c's nesting model). */
  send_batch_start(cptr, "draft/isupport");

  /* Send each ISUPPORT line with batch tag -- the innermost open batch
   * (draft/isupport, or the one it is nested in past the depth cap); with
   * none, untagged: never an empty "@batch=". */
  for (line = isupport_lines; line; line = line->next) {
    if (cli_batch_id(cptr)[0])
      sendrawto_one(cptr, "@batch=%s :%s 005 %s %s :are supported by this server",
                    cli_batch_id(cptr), cli_name(&me),
                    IsRegistered(cptr) ? cli_name(cptr) : "*",
                    line->value.cp);
    else
      sendrawto_one(cptr, ":%s 005 %s %s :are supported by this server",
                    cli_name(&me), IsRegistered(cptr) ? cli_name(cptr) : "*",
                    line->value.cp);
  }

  /* Per-connection draft/ACCOUNTREQUIRED (see send_supported) */
  {
    struct ConnectionClass *cclass = get_client_class_conf(cptr);
    if (cclass && FlagHas(&cclass->restrictflags, CRFLAG_REQUIRE_SASL)) {
      if (cli_batch_id(cptr)[0])
        sendrawto_one(cptr, "@batch=%s :%s 005 %s draft/ACCOUNTREQUIRED "
                      ":are supported by this server",
                      cli_batch_id(cptr), cli_name(&me),
                      IsRegistered(cptr) ? cli_name(cptr) : "*");
      else
        sendrawto_one(cptr, ":%s 005 %s draft/ACCOUNTREQUIRED "
                      ":are supported by this server",
                      cli_name(&me), IsRegistered(cptr) ? cli_name(cptr) : "*");
    }
  }

  /* End batch: BATCH -id */
  send_batch_end(cptr);

  webpush_note_key_seen(cptr);

  return 0;
}

/** Push updated ISUPPORT to all local clients with draft/extended-isupport.
 * Called after rehash or feature changes to proactively notify clients
 * per the IRCv3 extended-isupport specification.
 */
void
send_isupport_update(void)
{
  struct Client *cptr;

  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!MyConnect(cptr) || IsServer(cptr) || !IsUser(cptr))
      continue;
    /* This connection's own capability, not the bouncer session's union:
     * a device that never negotiated draft/extended-isupport is sent no
     * unsolicited 005 lines because a sibling did. */
    if (!CapOwnHas(cptr, CAP_DRAFT_EXTISUPPORT))
      continue;
    send_supported_batched(cptr);
  }
}

/** See include/s_user.h. */
int is_silenced_private(struct Client *sptr, struct Client *acptr)
{
  struct Client *ps, *pa;

  if (sptr == acptr)
    return 0;
  ps = (IsBouncerAlias(sptr) && cli_alias_primary(sptr)) ? cli_alias_primary(sptr) : sptr;
  pa = (IsBouncerAlias(acptr) && cli_alias_primary(acptr)) ? cli_alias_primary(acptr) : acptr;
  if (ps == pa)
    return 0;
  return is_silenced(sptr, acptr, 0);
}

/* vim: shiftwidth=2
 */
