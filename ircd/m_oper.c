/*
 * IRC - Internet Relay Chat, ircd/m_oper.c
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
 * $Id: m_oper.c 1327 2005-03-19 22:52:33Z entrope $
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

#include "channel.h"
#include "class.h"
#include "client.h"
#include "handlers.h"
#include "hash.h"
#include "ircd.h"
#include "random.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "ircd_crypt.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "querycmds.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_user.h"
#include "s_misc.h"
#include "s_bsd.h"
#include "send.h"
#include "bouncer_session.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <stdlib.h>
#include <string.h>

/* Forward declarations */
void do_oper(struct Client* cptr, struct Client* sptr, struct ConfItem* aconf, int flags);

/**
 * Context for async OPER password verification.
 * This is passed to the thread pool callback.
 */
struct oper_verify_ctx {
  int fd;                         /**< Client file descriptor */
  unsigned int cookie;            /**< Unique cookie to verify client identity */
  char *name;                     /**< The Operator block's name */
  char *passwd;                   /**< The password (hash) it was checked
                                       against.  No pointer to the block
                                       itself: a rehash during the check
                                       frees or replaces it. */
  char label[64];                 /**< The OPER line's label ("" = none) */
};

/** Free an OPER check's context. */
static void oper_ctx_free(struct oper_verify_ctx *ctx)
{
  MyFree(ctx->name);
  MyFree(ctx->passwd);
  MyFree(ctx);
}

/** The Operator block an OPER whose password check has finished is judged
 * by: the one the configuration in force NOW gives the client for \a name
 * (find_conf_exact(): name, and user@host or IP), still with the password
 * the check was made against and the client's SSL fingerprint.  A rehash
 * during the check may have removed the block, narrowed its hosts or
 * changed its password: then there is none.  Its class and privileges are
 * the live block's.
 * @param[in] sptr The client.
 * @param[in] name The block's name, as the OPER gave it.
 * @param[in] passwd The password (hash) that was verified.
 * @param[out] why Why there is none (for the failure notice).
 * @return The live block, or NULL.
 */
static struct ConfItem *oper_live_block(struct Client *sptr, const char *name,
                                        const char *passwd, const char **why)
{
  struct ConfItem *aconf = find_conf_exact(name, sptr, CONF_OPERATOR);

  if (!aconf || IsIllegal(aconf)) {
    *why = "no operator block";
    return NULL;
  }
  if (!aconf->passwd || strcmp(aconf->passwd, passwd)) {
    *why = "password mis-match";
    return NULL;
  }
  if (!verify_sslclifp(sptr, aconf)) {
    *why = "SSL fingerprint mismatch";
    return NULL;
  }
  return aconf;
}

/** The reply a refusal by oper_live_block() gets: what the synchronous
 * path (can_oper()) answers for the same reason -- ERR_SSLCLIFP for a
 * fingerprint, ERR_PASSWDMISMATCH for a password, ERR_NOOPERHOST for no
 * block.
 * @param[in] why The reason oper_live_block() gave.
 * @return The numeric.
 */
static int oper_live_reply(const char *why)
{
  if (!strcmp(why, "SSL fingerprint mismatch"))
    return ERR_SSLCLIFP;
  if (!strcmp(why, "password mis-match"))
    return ERR_PASSWDMISMATCH;
  return ERR_NOOPERHOST;
}

/** labeled-response for the asynchronous answer: the OPER line was not
 * ACKed (its label was kept in the context); its answer -- several lines
 * on success, one on failure -- goes out under that label, in a
 * labeled-response batch, as a synchronous OPER's would.  The connection's
 * own label state (a later line's) is put back afterwards.  Nothing is
 * labelled once labeled-response is no longer in use. */
struct oper_label_state {
  char label[64];
  unsigned char responded;
  struct BatchSave batches;   /* the connection's open batches, set aside */
  int batch;
};

static void oper_answer_begin(struct Client *sptr, const char *label,
                              struct oper_label_state *st)
{
  memcpy(st->label, cli_label(sptr), sizeof(st->label));
  st->responded = cli_label_responded(sptr);
  batch_save(sptr, &st->batches);   /* this answer is not the current line's */
  ircd_strncpy(cli_label(sptr), label, sizeof(st->label));
  cli_label_responded(sptr) = 0;
  st->batch = label[0] ? labeled_batch_start(sptr) : 0;
}

static void oper_answer_end(struct Client *sptr, struct oper_label_state *st)
{
  if (st->batch)
    labeled_batch_end(sptr);
  else if (cli_label(sptr)[0] && !cli_label_responded(sptr))
    send_labeled_ack(sptr);
  batch_restore(sptr, &st->batches);   /* ends anything the answer left open */
  memcpy(cli_label(sptr), st->label, sizeof(st->label));
  cli_label_responded(sptr) = st->responded;
}

/**
 * Callback invoked when async OPER password verification completes.
 * Called in main thread context via thread_pool_poll().
 */
static void oper_password_verified(int result, void *arg)
{
  struct oper_verify_ctx *ctx = arg;
  struct Client *sptr;
  struct oper_label_state st;
  struct ConfItem *aconf = NULL;
  const char *why = "";

  /* Look up client by fd */
  if (ctx->fd < 0 || ctx->fd >= MAXCONNECTIONS) {
    oper_ctx_free(ctx);
    return;
  }

  sptr = LocalClientArray[ctx->fd];

  /* Verify client still exists and matches our cookie: the fd alone may
   * have been reused by another client since, with an OPER of its own
   * pending -- it must not receive this check's result. */
  if (!sptr || IsDead(sptr) || !IsOperPending(sptr)
      || !ctx->cookie || cli_opercookie(sptr) != ctx->cookie) {
    Debug((DEBUG_DEBUG, "oper_password_verified: client gone or not pending "
           "(fd %d)", ctx->fd));
    oper_ctx_free(ctx);
    return;
  }

  /* Clear pending flag; the lines the client sent after its OPER waited
   * for this answer (s_bsd.c input_awaits_answer()), and are parsed at the
   * next timer pass, after it. */
  ClearOperPending(sptr);
  cli_opercookie(sptr) = 0;
  client_input_resume(sptr);

  oper_answer_begin(sptr, ctx->label, &st);
  if (result == CRYPT_VERIFY_MATCH && IsAnOper(sptr)) {
    /* It became an oper while its password was being checked: X3's
     * auto-oper landed, or another connection of its session opered.  An
     * oper's own OPER is answered and changes nothing (mo_oper()); the
     * grant run here regardless took its +o for a local block's +O with no
     * -o announced, and, for a device, sent privilege lines that emptied
     * or replaced the list its session already held on other servers. */
    send_reply(sptr, RPL_YOUREOPER);
  } else if (result == CRYPT_VERIFY_MATCH
      && !(aconf = oper_live_block(sptr, ctx->name, ctx->passwd, &why))) {
    /* The password matched the block as it was; the configuration in force
     * now has no such block for this client: a rehash during the check, or
     * the block's class filled up meanwhile, or the client's host changed. */
    send_reply(sptr, oper_live_reply(why));
    sendto_opmask_butone_global(&me, SNO_OLDREALOP,
        "Failed OPER attempt by %s (%s@%s) (%s when the password check "
        "finished)", cli_name(sptr), cli_user(sptr)->username,
        cli_user(sptr)->realhost, why);
  } else if (result == CRYPT_VERIFY_MATCH) {
    /* Password matched - complete OPER, under the live block */
    if (MyUser(sptr)) {
      int attach_result = attach_conf(sptr, aconf);
      if ((ACR_OK != attach_result) && (ACR_ALREADY_AUTHORIZED != attach_result)) {
        send_reply(sptr, ERR_NOOPERHOST);
        sendto_opmask_butone_global(&me, SNO_OLDREALOP,
            "Failed OPER attempt by %s (%s@%s) (attach failed after async)",
            cli_name(sptr), cli_user(sptr)->username, cli_user(sptr)->realhost);
        oper_answer_end(sptr, &st);
        oper_ctx_free(ctx);
        return;
      }
    }
    do_oper(sptr, sptr, aconf, 0);
    SetOperedLocal(sptr);
    ClearOperedRemote(sptr);
    Debug((DEBUG_INFO, "oper_password_verified: OPER success for %s",
           cli_name(sptr)));
  } else {
    /* Password didn't match */
    send_reply(sptr, ERR_PASSWDMISMATCH);
    sendto_opmask_butone_global(&me, SNO_OLDREALOP,
        "Failed OPER attempt by %s (%s@%s) (password mismatch)",
        cli_name(sptr), cli_user(sptr)->username, cli_user(sptr)->realhost);
    Debug((DEBUG_INFO, "oper_password_verified: OPER failed for %s",
           cli_name(sptr)));
  }
  oper_answer_end(sptr, &st);

  oper_ctx_free(ctx);
}

/** Copy @a modes into @a buf (of @a size) without any 'b'.  b is the
 * bouncer hold (+b joins or makes the account's session, -b ends it): a
 * mode string applied by do_oper() would run that in the middle of the
 * OPER, on a client that may just have become an alias.  A hold is the
 * user's own choice, never an Operator block's (W3 final fix wave).
 * @return 1 when a 'b' was left out. */
static int oper_umode_without_b(char *buf, size_t size, const char *modes)
{
  size_t n = 0;
  int dropped = 0;

  for (; *modes && n + 1 < size; modes++) {
    if (*modes == 'b') {
      dropped = 1;
      continue;
    }
    buf[n++] = *modes;
  }
  buf[n] = '\0';
  return dropped;
}

void do_oper(struct Client* cptr, struct Client* sptr, struct ConfItem* aconf, int flags)
{
  struct Flags old_mode = cli_flags(sptr);
  char*        modes;
  char*        class_umode = NULL;  /* our own user's class modes, applied last */
  char*        parv[2];
  char*        join[3];
  char         chan[CHANNELLEN + 1];
  char*        ajoinchan;
  char*        ajoinnotice;
  unsigned int snomask = 0;
  char         umode_buf[BUFSIZE];

  parv[0] = cli_name(sptr);
  parv[1] = NULL;

  SetOper(sptr);
  /* A device (alias).  The other fork servers keep its privilege list on
   * their copy of it, and the primary's server hands that copy's list to
   * the session when the device's mode line makes it an oper (m_mode.c).
   * PRIVS lines only add, so the copy is started from nothing first: what
   * an earlier grant left on it is no part of this one.  (A local grant,
   * +O, changes no mode another server sees; after one whose mode letters
   * were already set no line followed its PRIVS at all, and its list
   * stayed on the copies -- a later /OPER then gave the session both
   * blocks' privileges.)  Only the servers that know devices are told. */
  if (MyUser(sptr) && IsBouncerAlias(sptr))
    sendcmdto_serv_butone_v3(&me, CMD_PRIVS, NULL, "%C PRIV_NONE", sptr);

  client_set_privs(sptr, aconf);
  ClearOper(sptr);

  /* ... and a LOCAL grant (+O) of a device stays on this server: the list
   * client_set_privs() just announced is taken back from the copies. */
  if (MyUser(sptr) && IsBouncerAlias(sptr) && !HasPriv(sptr, PRIV_PROPAGATE))
    sendcmdto_serv_butone_v3(&me, CMD_PRIVS, NULL, "%C PRIV_NONE", sptr);

  snomask = ConfSnoMask(aconf) & SNO_ALL;
  snomask |= aconf->snomask & SNO_ALL;

  ajoinchan = ConfAjoinChan(aconf);
  ajoinnotice = ConfAjoinNotice(aconf);

  if (MyUser(sptr)) {
    SetLocOp(sptr);
    if (HasPriv(sptr, PRIV_PROPAGATE))
    {
      ClearLocOp(sptr);
      SetOper(sptr);
      if (HasPriv(sptr, PRIV_ADMIN))
        SetAdmin(sptr);
      userstats_count_sync(sptr); /* count +o (flag-keyed source of truth) */
    }
    cli_handler(sptr) = OPER_HANDLER;

    SetFlag(sptr, FLAG_WALLOP);
    SetFlag(sptr, FLAG_SERVNOTICE);
    SetFlag(sptr, FLAG_DEBUG);

    if (snomask)
      set_snomask(sptr, snomask, SNO_ADD);
    else
      set_snomask(sptr, feature_int(FEAT_SNOMASK_OPERDEFAULT), SNO_ADD);
    cli_max_sendq(sptr) = 0; /* Get the sendq from the oper's class */
    cli_max_recvq(sptr) = 0; /* Get the recvq from the oper's class */
    cli_lag_min(sptr) = -2; /* Get the fake lag minimum from the oper's class */
    cli_lag_factor(sptr) = -2; /* Get the fake lag factor from the oper's class */

    if (cli_user(sptr)->opername)
      MyFree(cli_user(sptr)->opername);
    DupString(cli_user(sptr)->opername, aconf->name);

    if (IsBouncerAlias(sptr) && cli_user(sptr)->alias_primary) {
      /* A device.  A primary on another server gets the device's line
       * now, ahead of the session sync and its notice mask; the device's
       * socket is told; the rest of the network is told after the sync,
       * under the primary's numeric (send_umode_out_device_oper()). */
      send_umode_out_device_toward_primary(sptr, cli_user(sptr)->alias_primary,
                                           &old_mode);
      send_umode(sptr, sptr, &old_mode, ALL_UMODES);
    } else
      send_umode_out(sptr, sptr, &old_mode, HasPriv(sptr, PRIV_PROPAGATE));
  } else {
    client_send_privs(&me, sptr, sptr);

    if (HasPriv(sptr, PRIV_PROPAGATE)) {
      modes = (HasPriv(sptr, PRIV_ADMIN) ? "aowsg" : "owsg");
    } else {
      modes = "Owsg";
    }

    sendcmdto_one(&me, CMD_MODE, sptr, "%s %s", cli_name(sptr), modes);
  }

  modes = ConfUmode(aconf);
  if (modes && oper_umode_without_b(umode_buf, sizeof(umode_buf), modes)) {
    log_write(LS_OPER, L_WARNING, 0, "OPER (%s) by (%#C): the umode \"%s\" "
              "of its class %s has b, which is not applied (a bouncer hold "
              "is the user's own)", aconf->name, sptr, modes,
              aconf->conn_class ? aconf->conn_class->cc_name : "*");
    /* Nothing left but signs: no mode change to apply. */
    modes = umode_buf[strspn(umode_buf, "+-")] ? umode_buf : NULL;
  }
  /* Our own user's class modes are applied at the end, once its session is
   * an oper as a whole (below). */
  class_umode = MyUser(sptr) ? modes : NULL;
  if (modes && !MyUser(sptr)) {
    if (snomask)
      sendcmdto_one(&me, CMD_MODE, sptr, "%s %s+s +%d", cli_name(sptr), modes, snomask);
    else
      sendcmdto_one(&me, CMD_MODE, sptr, "%s %s", cli_name(sptr), modes);
  }

  /* Record the oper grant on the session record so the state survives
   * primary changes (promote/demote) and server restart.  No-op for
   * clients without a bouncer session (oper without an account).
   * Propagate the grant to every other server so cross-server alias
   * promote / server restart elsewhere can apply it without rerunning
   * /OPER.  P10 MODE +o (via send_umode_out above) already covers the
   * live flag on remote primaries — BS O is for the session record.
   *
   * Use bounce_mark_dirty (not a manual hs_dirty=1) so the periodic
   * persist timer actually arms: the record is written at its next tick
   * (BOUNCER_PERSIST_INTERVAL), else only by the next dirty event or a
   * graceful shutdown (`/RESTART`, `/DIE`, SIGTERM: bounce_db_shutdown).
   * An abrupt termination (SIGKILL, container kill, OOM) brings a live
   * session back only when its record carries the restart marker -- hold
   * on, primary here, no device on another server (bounce_record_stamp())
   * -- and as that record has it: with the grant once this tick has
   * written it, without it before (fails closed).  A grant's clear (-o,
   * -O, BS O) does not wait: it is written at once
   * (bounce_session_persist_now()). */
  {
    struct BouncerSession *sess = bounce_get_session(sptr);
    if (sess) {
      ircd_strncpy(sess->hs_oper_name, aconf->name,
                   sizeof(sess->hs_oper_name));
      sess->hs_oper_granted_at = CurrentTime;
      /* The Keycloak user it is made for: the session's now, or none
       * known (a session that takes an id later drops this record). */
      ircd_strncpy(sess->hs_oper_kc_id, bounce_session_kc_id(sess),
                   sizeof(sess->hs_oper_kc_id));
      bounce_mark_dirty(sptr);
      bounce_broadcast(sess, 'O', aconf->name);
    }
  }

  /* Sync oper mode flags across all members of this client's bouncer
   * session — handles /OPER on alias as well as on primary.  The
   * class's usermode is applied after it (below).
   *
   * A device that opers: the sync gives its primary (our user, or our
   * copy of another server's) the oper state, and the network is then
   * told under the primary's numeric (send_umode_out_device_oper()). */
  {
    struct Client *primary = (MyUser(sptr) && IsBouncerAlias(sptr)
                              && cli_user(sptr))
                             ? cli_user(sptr)->alias_primary : NULL;
    struct Flags primary_before;

    if (primary)
      primary_before = cli_flags(primary);

    bounce_sync_session_umodes(sptr, NULL, sptr);

    if (primary) {
      send_umode_out_device_oper(sptr, primary, &primary_before);
      /* The sync sent the session's notice mask before that announcement:
       * a member on another server was no oper yet when it arrived. */
      bounce_session_snomask_again(sptr);
    }
  }

  /* The class's usermode, now that every member of the session is an oper.
   * The mode command names the nick, which for a device is its primary:
   * applied before the sync above, the user rules were judged on a primary
   * that was no oper yet (oper-only modes refused), and the sync that
   * follows a mode change of the primary copied that primary onto the
   * device -- taking its +o, its privileges and the oper handler away
   * again.  Nobody ended an oper, after a 381. */
  if (class_umode) {
    char *umodev[] = { NULL, NULL, NULL, NULL };
    umodev[1] = cli_name(sptr);
    umodev[2] = class_umode;
    old_mode = cli_flags(sptr);
    set_user_mode(sptr, sptr, 3, umodev, ALLOWMODES_ANY);
    send_umode(NULL, sptr, &old_mode, HasPriv(sptr, PRIV_PROPAGATE));
    if ((cli_snomask(sptr) != feature_int(FEAT_SNOMASK_OPERDEFAULT)) &&
        HasFlag(sptr, FLAG_SERVNOTICE))
      send_reply(sptr, RPL_SNOMASK, cli_snomask(sptr), cli_snomask(sptr));
  }

  send_reply(sptr, RPL_YOUREOPER);

  if ((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
      (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) {
    struct Client *face = sptr;

    /* Everyone else sees a device as its primary: the new host is the
     * primary's, and the session's devices follow it.  A local grant (+O)
     * is known here alone: another server's user keeps its host. */
    if (IsBouncerAlias(sptr) && cli_user(sptr)->alias_primary)
      face = cli_user(sptr)->alias_primary;
    if (MyConnect(face) || IsOper(sptr)) {
      hide_hostmask(face);
      if (strcmp(cli_user(sptr)->host, cli_user(face)->host))
        send_reply(sptr, RPL_HOSTHIDDEN, cli_user(face)->host, " hidden");
      /* The devices' host goes to every server: only for a grant told there. */
      if (IsOper(sptr))
        bounce_emit_alias_update(face, "host", cli_user(face)->host);
      else if (face != sptr)
        ircd_strncpy(cli_user(sptr)->host, cli_user(face)->host, HOSTLEN + 1);
    }
  }

  if (!EmptyString(ajoinchan))
  {
    if (!EmptyString(ajoinnotice))
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :%s", sptr, ajoinnotice);

    if (!MyUser(sptr)) {
      sendcmdto_serv_butone(&me, CMD_SVSJOIN, NULL, "%C %s", sptr, ajoinchan);
    } else {
      ircd_strncpy(chan, ajoinchan, CHANNELLEN + 1);
      join[0] = cli_name(sptr);
      join[1] = chan;
      join[2] = NULL;
      m_join(sptr, sptr, 2, join);
    }
  }

  if (!EmptyString(aconf->autojoinchan))
  {
    if (!EmptyString(aconf->autojoinnotice))
      sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :%s", sptr, aconf->autojoinnotice);

    if (!MyUser(sptr)) {
      sendcmdto_serv_butone(&me, CMD_SVSJOIN, NULL, "%C %s", sptr, aconf->autojoinchan);
    } else {
      ircd_strncpy(chan, aconf->autojoinchan, CHANNELLEN + 1);
      join[0] = cli_name(sptr);
      join[1] = chan;
      join[2] = NULL;
      m_join(sptr, sptr, 2, join);
    }
  }

  if (!EmptyString(aconf->swhois))
  {
    ircd_strncpy(cli_user(sptr)->swhois, aconf->swhois, BUFSIZE + 1);
    sendcmdto_serv_butone(&me, CMD_SWHOIS, NULL, "%C :%s", sptr, aconf->swhois);
  }

  if (!(flags & OPER_FLAG_SILENT)) {
    sendto_opmask_butone_global((MyUser(sptr) ? &me : NULL), SNO_OLDSNO,
       "%s (%s@%s) is now a %s operator (%c)",
       cli_name(sptr), cli_user(sptr)->username, cli_user(sptr)->realhost,
       HasPriv(sptr, PRIV_PROPAGATE) ? "global" : "local",
       HasPriv(sptr, PRIV_PROPAGATE) ? 'O' : 'o');

    if (feature_bool(FEAT_OPERMOTD))
      m_opermotd(sptr, sptr, 1, parv);

    log_write(LS_OPER, L_INFO, 0, "OPER (%s) by (%#C)", aconf->name, sptr);
  }
}

int can_oper(struct Client *cptr, struct Client *sptr, char *name,
             char *password, struct ConfItem **_aconf)
{
  struct ConfItem *aconf;

  aconf = find_conf_exact(name, sptr, CONF_OPERATOR);
  if (!aconf || IsIllegal(aconf))
  {
    send_reply(sptr, ERR_NOOPERHOST);
    sendto_opmask_butone_global(&me, SNO_OLDREALOP, "Failed %sOPER attempt by %s (%s@%s) "
                         "(no operator block)", (!MyUser(sptr) ? "remote " : ""),
                         cli_name(sptr), cli_user(sptr)->username, cli_user(sptr)->realhost);
    return 0;
  }
  assert(0 != (aconf->status & CONF_OPERATOR));

  if (!MyUser(sptr)) {
    if (FlagHas(&aconf->privs, PRIV_REMOTE)) {
    } else if (aconf->conn_class && FlagHas(&aconf->conn_class->privs, PRIV_REMOTE)) {
    } else {
      send_reply(sptr, ERR_NOOPERHOST);
      sendto_opmask_butone_global(&me, SNO_OLDREALOP, "Failed %sOPER attempt by %s (%s@%s) "
                           "(no remote oper priv)", (!MyUser(sptr) ? "remote " : ""),
                           cli_name(sptr), cli_user(sptr)->username, cli_user(sptr)->realhost);
      return 0;
    }
  }

  if (!verify_sslclifp(sptr, aconf))
  {
    send_reply(sptr, ERR_SSLCLIFP);
    sendto_opmask_butone_global(&me, SNO_OLDREALOP, "Failed %sOPER attempt by %s "
                                "(%s@%s) (SSL fingerprint mismatch)",
                                (!MyUser(sptr) ? "remote " : ""), cli_name(sptr),
                                cli_user(sptr)->username, cli_user(sptr)->realhost);
    return 0;
  }

  /*
   * Try async password verification if available.
   * This prevents blocking the event loop during bcrypt/PBKDF2 hashing.
   * Falls back to synchronous verification if async is not available.
   */
  if (MyUser(sptr) && ircd_crypt_async_available() && !IsOperPending(sptr)) {
    struct oper_verify_ctx *ctx;

    ctx = (struct oper_verify_ctx *)MyMalloc(sizeof(struct oper_verify_ctx));
    ctx->fd = cli_fd(sptr);
    DupString(ctx->passwd, aconf->passwd);
    DupString(ctx->name, name);
    ctx->cookie = (ircrandom() & 0x7fffffff) | 1;   /* never 0 */
    ctx->label[0] = '\0';

    if (ircd_crypt_verify_async(password, aconf->passwd,
                                 oper_password_verified, ctx) == 0) {
      /* Async verification started.  The answer is this line's: keep
       * its label for it, and send no ACK now. */
      SetOperPending(sptr);
      cli_opercookie(sptr) = ctx->cookie;
      if (cli_label(sptr)[0] && !cli_label_responded(sptr)) {
        ircd_strncpy(ctx->label, cli_label(sptr), sizeof(ctx->label));
        cli_label_responded(sptr) = 1;
      }
      Debug((DEBUG_INFO, "can_oper: started async verification for %s",
             cli_name(sptr)));
      *_aconf = aconf;
      return 1; /* Return 1 = pending async */
    }

    /* Async failed to start, fall back to sync */
    oper_ctx_free(ctx);
    Debug((DEBUG_DEBUG, "can_oper: async failed, falling back to sync for %s",
           cli_name(sptr)));
  }

  /* Synchronous password verification (blocking) */
  if (oper_password_match(password, aconf->passwd))
  {
    if (MyUser(sptr))
    {
      int attach_result = attach_conf(sptr, aconf);
      if ((ACR_OK != attach_result) && (ACR_ALREADY_AUTHORIZED != attach_result)) {
        send_reply(sptr, ERR_NOOPERHOST);
        sendto_opmask_butone_global(&me, SNO_OLDREALOP, "Failed %sOPER attempt by %s "
                                    "(%s@%s) (no operator block)",
                                    (!MyUser(sptr) ? "remote " : ""), cli_name(sptr),
                                    cli_user(sptr)->username, cli_user(sptr)->realhost);
        return 0;
      }
    }
    *_aconf = aconf;
    return -1;
  }
  else
  {
    send_reply(sptr, ERR_PASSWDMISMATCH);
    sendto_opmask_butone_global(&me, SNO_OLDREALOP, "Failed %sOPER attempt by %s (%s@%s) "
                                 "(password mis-match)", (!MyUser(sptr) ? "remote " : ""),
                                 cli_name(sptr), cli_user(sptr)->username,
                                 cli_user(sptr)->realhost);
    return 0;
  }
}

/*
 * m_oper - generic message handler
 */
int m_oper(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct ConfItem* aconf;
  char*            name;
  char*            password;

  assert(0 != cptr);
  assert(cptr == sptr);

  if ((parc > 3) && feature_bool(FEAT_REMOTE_OPER)) {
    struct Client *srv;

    if (!string_has_wildcards(parv[1]))
      srv = FindServer(parv[1]);
    else
      srv = find_match_server(parv[1]);

    if (!srv)
      return send_reply(sptr, ERR_NOOPERHOST);

    if (IsMe(srv)) {
      parv[1] = parv[2];
      parv[2] = parv[3];
    } else {
      /* Not from a device (alias) of a bouncer session.  The other server
       * answers with privileges for the DEVICE and a mode change by nick,
       * which lands on the session's primary: the session ended +o with no
       * privileges on every server (and the request itself goes out under
       * a numeric no legacy server knows).  Until that path carries a
       * session, the device is refused; the primary's own connection, or
       * an /OPER on this server, works. */
      if (IsBouncerAlias(sptr)) {
        /* Two lines: one labeled-response batch, closed by parse_client()
         * when the line is done. */
        labeled_batch_start(sptr);
        sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :OPER on another server "
                      "is not available from this connection of your "
                      "session", sptr);
        return send_reply(sptr, ERR_NOOPERHOST);
      }
      sendcmdto_one(sptr, CMD_OPER, srv, "%C %s %s", srv, parv[2], parv[3]);
      SetOperedRemote(sptr);
      ClearOperedLocal(sptr);
      return 0;
    }
  }

  name     = parc > 1 ? parv[1] : 0;
  password = parc > 2 ? parv[2] : 0;

  if (EmptyString(name) || EmptyString(password))
    return need_more_params(sptr, "OPER");

  /* Reject if async verification already in progress */
  if (IsOperPending(sptr)) {
    sendcmdto_one(&me, CMD_NOTICE, sptr, "%C :OPER authentication already in progress",
                  sptr);
    return 0;
  }

  {
    int result = can_oper(cptr, sptr, name, password, &aconf);
    if (result == -1) {
      /* Sync verification succeeded.  The answer is several lines (the
       * MODE, 381, the snomask...): one labeled-response batch, closed
       * by parse_client() when the line is done. */
      labeled_batch_start(sptr);
      do_oper(cptr, sptr, aconf, 0);
      SetOperedLocal(sptr);
      ClearOperedRemote(sptr);
    }
    /* result == 1 means async pending, callback will handle it */
    /* result == 0 means failed, error already sent */
  }

  return 0;
}

/*
 * ms_oper - server message handler
 */
int ms_oper(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Client *acptr;
  struct ConfItem *aconf;

  assert(0 != cptr);
  assert(IsServer(cptr));
  /*
   * if message arrived from server, trust it, and set to oper
   */

  if (!IsServer(sptr) && !IsOper(sptr)) {
    if (parc < 4)
      return send_reply(sptr, ERR_NOOPERHOST);

    /* A device (alias) of a bouncer session is refused here too, and not
     * passed on: its own server refuses it now (m_oper), a server on an
     * older build still sends it, and opering it leaves the session +o
     * with no privileges on every server. */
    if (IsBouncerAlias(sptr))
      return send_reply(sptr, ERR_NOOPERHOST);

    if (!(acptr = FindNServer(parv[1])))
      return send_reply(sptr, ERR_NOOPERHOST);
    else if (!IsMe(acptr)) {
      sendcmdto_one(sptr, CMD_OPER, acptr, "%C %s %s", acptr, parv[2],
                    parv[3]);
      return 0;
    }

    if (can_oper(cptr, sptr, parv[2], parv[3], &aconf))
      do_oper(cptr, sptr, aconf, 0);
  } else if (!IsServer(sptr))
    send_reply(sptr, RPL_YOUREOPER);

  return 0;
}

/*
 * mo_oper - oper message handler
 */
int mo_oper(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  assert(0 != cptr);
  assert(cptr == sptr);
  send_reply(sptr, RPL_YOUREOPER);
  return 0;
}

