/*
 * IRC - Internet Relay Chat, ircd/m_sasl.c
 * Copyright (C) 2013 Matthew Beeching (Jobe)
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
 * $Id:$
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

#include "capab.h"
#include "client.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "random.h"
#include "send.h"
#include "bouncer_session.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "s_misc.h"
#include "s_user.h"
#include "metadata.h"
#include "sasl_auth.h"
#include "sasl_turn.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */

/** End a relayed exchange that did not log \a acptr in (services failed
 * or aborted it, or its answer was refused): its agent, cookie and timer
 * go, and registration, if the exchange held it, goes on.  Its result
 * (whether acptr survived registration) is not for the caller: the line
 * came from a server link, which must not be told CPTR_KILLED, and nothing
 * may touch acptr afterwards. */
static void sasl_relay_end(struct Client *acptr)
{
  if ((cli_saslagent(acptr) != NULL) && cli_saslagentref(cli_saslagent(acptr)))
    cli_saslagentref(cli_saslagent(acptr))--;
  cli_saslagent(acptr) = NULL;
  EndSASLExchange(acptr);
  if (t_active(&cli_sasltimeout(acptr)))
    timer_del(&cli_sasltimeout(acptr));

  if (cli_auth(acptr))
    auth_sasl_done(cli_auth(acptr));
}

/** Is \a list fit for the sasl= cap value: comma-separated entries that
 * are each a mechanism name (sasl_mechanism_name_ok(): RFC 4422's
 * characters, no empty entry), short enough to be stored whole?  It is the
 * trailing parameter of "SASL * * M", goes into every client's CAP LS line
 * as it is, and AUTHENTICATE takes its entries as names
 * (sasl_mechanism_listed()).  The empty list is fit: it withdraws the
 * list (sasl_mechanisms_announced()). */
static int sasl_mech_list_clean(const char *list)
{
  char name[SASL_MECHANISM_NAME_MAX + 1];
  const char *p = list;

  if (!*list)
    return 1;
  if (strlen(list) > SASL_MECHS_LEN - 2)
    return 0;
  for (;;) {
    size_t len = strcspn(p, ",");

    if (len == 0 || len > SASL_MECHANISM_NAME_MAX)
      return 0;
    memcpy(name, p, len);
    name[len] = '\0';
    if (!sasl_mechanism_name_ok(name))
      return 0;
    if (p[len] == '\0')
      return 1;
    p += len + 1;
  }
}

/** What a SASL log line says of a services reply: its type, with its data
 * where that tells nothing secret -- an empty challenge ("+"), the account
 * of an L, the outcome of a D, the list of an M -- else the data's length.
 * @param[out] buf Where to write it.
 * @param[in] len Size of \a buf.
 * @param[in] reply The reply's type (C, L, D, M).
 * @param[in] data Its data. */
static void sasl_log_reply(char *buf, size_t len, const char *reply,
                           const char *data)
{
  if (reply[0] == 'C' && !strcmp(data, "+"))
    ircd_snprintf(0, buf, len, "C + (empty challenge)");
  else if (reply[0] == 'C')
    ircd_snprintf(0, buf, len, "C <%u bytes>", (unsigned int)strlen(data));
  else if (reply[0] == 'L' || reply[0] == 'D' || reply[0] == 'M')
    ircd_snprintf(0, buf, len, "%c %.64s", reply[0], data);
  else
    ircd_snprintf(0, buf, len, "%.8s <%u bytes>", reply,
                  (unsigned int)strlen(data));
}

int ms_sasl(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Client* acptr;
  const char* token;
  const char* reply;
  const char* data;
  const char* ext = NULL;
  char* fdstr;
  char* cookiestr;
  unsigned int fd, cookie;
  char what[96];      /* the reply, as a SASL log line tells it */

  if (parc < 5) /* have enough parameters? */
    return need_more_params(sptr, "SASL");

  token = parv[2];
  reply = parv[3];
  data = parv[4];
  if (parc > 5)
    ext = parv[5];
  sasl_log_reply(what, sizeof(what), reply, data);

  if (!strcmp(parv[1], "*")) {
    /* Network-wide forms are relayed as-is.  "SASL * * M :<mechanisms>"
     * is the list services announce (and re-send when servers link); it
     * is stored here for the sasl= cap value (see cap_sasl_mechanisms())
     * and relayed like the rest.  A list that is not comma-separated
     * mechanism names, or too long to store whole, is relayed only, and
     * logged once until a good list comes. */
    if (!strcmp(token, "*") && reply[0] == 'M' && reply[1] == '\0') {
      static int warned;

      if (sasl_mech_list_clean(data)) {
        /* The server that announced it: when that server leaves, the list
         * goes with it (sasl_mechanisms_server_gone()). */
        struct Client *from = IsServer(sptr) || !cli_user(sptr)
                              ? sptr : cli_user(sptr)->server;

        sasl_mechanisms_announced(cli_name(from), data);
        warned = 0;
      } else if (!warned) {
        warned = 1;
        log_write(LS_SYSTEM, L_WARNING, 0, "SASL mechanism list from %C "
                  "is not comma-separated mechanism names that fit: not "
                  "stored", sptr);
      }
    }

    if (ext != NULL)
      sendcmdto_serv_butone(sptr, CMD_SASL, cptr, "* %s %s %s :%s",
                                   token, reply, data, ext);
    else
      sendcmdto_serv_butone(sptr, CMD_SASL, cptr, "* %s %s :%s",
                                   token, reply, data);
    return 0;
  } else {
    /* Look up the target */
    if (!(acptr = FindNServer(parv[1])))
      return send_reply(sptr, SND_EXPLICIT | ERR_NOSUCHSERVER,
                        "* :Server has disconnected");

    /* If it's not to us, forward the reply */
    if (!IsMe(acptr)) {
      if (ext != NULL)
        sendcmdto_one(sptr, CMD_SASL, acptr, "%C %s %s %s :%s", acptr, token,
                      reply, data, ext);
      else
        sendcmdto_one(sptr, CMD_SASL, acptr, "%C %s %s :%s", acptr, token,
                      reply, data);
      return 0;
    }
  }

  /* If token is not prefixed with my numnick then ignore */
  if (strncmp(cli_yxx(&me), token, 2)) {
    log_write(LS_DEBUG, L_DEBUG, 0, "SASL: Token prefix mismatch - expected %s, got %.2s (from %C)",
              cli_yxx(&me), token, sptr);
    return 0;
  }

  /* If there is no fd then it is an invalid token */
  if ((fdstr = strchr(token, '!')) == NULL) {
    protocol_violation(sptr, "SASL: Malformed token - missing fd separator '!' in '%s'", token);
    return 0;
  }
  fdstr++;

  /* If there is no cookie then it is also an invalid token */
  if ((cookiestr = strchr(token, '.')) == NULL) {
    protocol_violation(sptr, "SASL: Malformed token - missing cookie separator '.' in '%s'", token);
    return 0;
  }
  *cookiestr++ = '\0';

  fd = atoi(fdstr);
  cookie = atoi(cookiestr);

  /* This server never issues a cookie of 0 (m_authenticate(),
   * sasl_start() draw again until it is not); 0 is what a client with no
   * exchange in flight has -- never authenticated, done, aborted, a
   * server link -- so a reply saying 0 (or anything atoi() reads as 0)
   * names nobody. */
  if (!cookie) {
    log_write(LS_USER, L_INFO, 0, "SASL: reply %s with cookie 0 for fd %u "
              "dropped (from %C)", what, fd, sptr);
    return 0;
  }

  /* Bounds-check the wire-supplied fd before indexing.  LocalClientArray is
   * [MAXCONNECTIONS], indexed by raw socket fd; os_set_fdlimit() caps real
   * fds below MAXCONNECTIONS, so that is the structural bound (not HighestFd,
   * a mutable high-water mark).  fd is unsigned, so this single >= test also
   * rejects a negative atoi() result (wrapped to a huge value).  An in-bounds
   * but unused slot is still rejected by the NULL check that follows. */
  if (fd >= MAXCONNECTIONS || !(acptr = LocalClientArray[fd])) {
    log_write(LS_USER, L_INFO, 0, "SASL: reply %s for fd %u dropped: no "
              "client there (from %C, cookie %u)", what, fd, sptr, cookie);
    return 0;
  }
  if (cli_saslcookie(acptr) != cookie) {
    /* A late answer to an exchange that already ended (its timeout, an
     * abort) lands here: the client has no cookie, or a new exchange's. */
    if (cli_saslcookie(acptr))
      log_write(LS_USER, L_INFO, 0, "SASL: reply %s for fd %u (%s) dropped: "
                "exchange %u is not in flight, the client's is %u (from %C)",
                what, fd, cli_name(acptr)[0] ? cli_name(acptr) : "*", cookie,
                cli_saslcookie(acptr), sptr);
    else
      log_write(LS_USER, L_INFO, 0, "SASL: reply %s for fd %u (%s) dropped: "
                "exchange %u is not in flight, the client has none (from %C)",
                what, fd, cli_name(acptr)[0] ? cli_name(acptr) : "*", cookie,
                sptr);
    return 0;
  }

  /* Check for stale SASL responses (FD reuse protection) */
  if (cli_saslstart(acptr) > 0) {
    int timeout = feature_int(FEAT_SASL_TIMEOUT);
    if (timeout > 0 && (CurrentTime - cli_saslstart(acptr)) > timeout) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "SASL: Stale response for %C (fd %u) - session started %ld seconds ago (timeout %d)",
                acptr, fd, (long)(CurrentTime - cli_saslstart(acptr)), timeout);
      return 0;
    }
  }

  /* OK we now know who the message is for, let's deal with it! */

  /* Validate the sender is a valid server (not dead/disconnecting) */
  if (!IsServer(sptr) || IsDead(sptr)) {
    log_write(LS_DEBUG, L_DEBUG, 0,
              "SASL: Response from invalid/dead server %C, ignoring", sptr);
    return 0;
  }

  /* If we don't know who the agent is we do now, else check its the same agent */
  if (!cli_saslagent(acptr)) {
    cli_saslagent(acptr) = sptr;
    cli_saslagentref(sptr)++;
  } else if (cli_saslagent(acptr) != sptr) {
    /* Check if existing agent is dead - if so, accept new agent */
    if (IsDead(cli_saslagent(acptr)) || !IsServer(cli_saslagent(acptr))) {
      log_write(LS_DEBUG, L_DEBUG, 0,
                "SASL: Previous agent %C is dead, accepting new agent %C",
                cli_saslagent(acptr), sptr);
      if (cli_saslagentref(cli_saslagent(acptr)))
        cli_saslagentref(cli_saslagent(acptr))--;
      cli_saslagent(acptr) = sptr;
      cli_saslagentref(sptr)++;
    } else {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "SASL: Agent mismatch for %C - expected %C, got %C (ignoring response)",
                acptr, cli_saslagent(acptr), sptr);
      return 0;
    }
  }

  log_write(LS_USER, L_INFO, 0, "SASL: services %C answer exchange %u of "
            "fd %u (%s), %lds in: %s", sptr, cookie, fd,
            cli_name(acptr)[0] ? cli_name(acptr) : "*",
            cli_saslstart(acptr) ? (long)(CurrentTime - cli_saslstart(acptr))
                                 : 0L, what);

  if (reply[0] == 'C') {
    /* services answered (sasl_relay_challenge(): whose turn it is) */
    sasl_relay_challenge(acptr, data);
    return 0;
  } else if (reply[0] == 'L') {
    /* A logged-in client's re-authentication that services answer with an
     * account it may not take (SASL_REAUTH: another account under refresh
     * or same, or for a bouncer session's connection) is refused here, as
     * soon as the account is known and before anything of it is kept: the
     * client keeps its login and its record (sasl_reauth_refused(), the
     * rule sasl_login_apply() applies to every tier, and applies again at
     * the D S).  The exchange ends; the D S that follows finds no cookie
     * and reaches nobody, and services announce nothing for it. */
    if (sasl_reauth_refused(acptr, data, NULL)) {
      sasl_relay_end(acptr);
      return 0;
    }
    /* The account (and creation time) services name for this exchange,
     * kept for its D S (sasl_complete_login()).  Not the login identity
     * yet: that is the success's to set, and a REGISTER login landing
     * before it (draft/account-registration: the two may overlap) writes
     * the identity meanwhile.  No timestamp in the reply: none, not an
     * earlier attempt's. */
    ircd_strncpy(cli_saslnamed(acptr), data, sizeof(cli_saslnamed(acptr)));
    cli_saslnamedts(acptr) = (parc > 5) ? atoi(parv[5]) : 0;
  } else if (reply[0] == 'D') {
    if (data[0] == 'S') {
      /* Success — use shared login completion function, as the account
       * services named in L (no id: the wire from X3 carries none), else,
       * with no L, the identity as it stands, whole -- its name, timestamp,
       * Keycloak id and its mark: a second exchange beside a login keeps
       * that login exactly as it was, never its name without its id.  The
       * mark is passed only while no login is applied yet (before
       * registration the record is written from what is passed here): for
       * a login in place (sasl_logged_in()) this exchange is a refresh
       * that named nothing and proved nothing about the id, so it brings
       * no mark of its own -- the record keeps the one it has
       * (sasl_login_apply() step 1), and a bouncer session takes no id on
       * a mark from an earlier login (step 7).  Its
       * result says whether acptr survived the registration it resumed;
       * cptr is the server link, so it must not be returned from here, and
       * nothing touches acptr after it. */
      char named[ACCOUNTLEN + 1];
      char named_id[ACCOUNT_ID_LEN + 1] = "";
      time_t named_ts = cli_saslnamedts(acptr);
      int named_live = 0;

      if (cli_saslnamed(acptr)[0])
        ircd_strncpy(named, cli_saslnamed(acptr), sizeof(named));
      else {
        ircd_strncpy(named, cli_saslaccount(acptr), sizeof(named));
        named_ts = cli_saslacccreate(acptr);
        ircd_strncpy(named_id, cli_saslkcid(acptr), sizeof(named_id));
        named_live = sasl_logged_in(acptr) ? 0 : cli_saslkcidlive(acptr);
      }
      cli_saslnamed(acptr)[0] = '\0';
      cli_saslnamedts(acptr) = 0;
      sasl_complete_login(acptr, named, named_ts,
                          named_id[0] ? named_id : NULL, named_live);
      return 0;
    } else if (data[0] == 'F') {
      sasl_failure_count(acptr);       /* services failed it: counted */
      send_reply(acptr, ERR_SASLFAIL, "");
    } else if (data[0] == 'A') {
      send_reply(acptr, ERR_SASLABORTED);
    }
    /* Cleanup for failure/abort cases (success cleanup is in sasl_complete_login) */
    sasl_relay_end(acptr);
    return 0;
  } else if (reply[0] == 'M') {
    /* RPL_SASLMECHS lists what the sasl capability advertises, not the
     * services' own list: with the local Keycloak tier the two differ
     * (sasl=PLAIN,OAUTHBEARER,SCRAM-SHA-256 against services' PLAIN), and a
     * client that rebuilds its list from 908 would drop working
     * mechanisms.  Services' list only when the capability has none. */
    const char *mechs = cap_sasl_mechanisms_to(acptr);
    send_reply(acptr, ERR_SASLMECHS, mechs ? mechs : data);
    /* A 908 answers a mechanism services do not offer: the exchange
     * cannot go on.  It ends now, with its 904, as a D F ends it -- not at
     * the SASL timeout, which a services implementation that sends M
     * alone would leave it to (registration held all that time).  The D F
     * services send after it finds no cookie and reaches nobody. */
    send_reply(acptr, ERR_SASLFAIL, "");
    sasl_relay_end(acptr);
    return 0;
  }

  return 0;
}

/** Pass a challenge line from services (SASL ... C) or IAuth (its SASL
 * challenge, s_auth.c) on to our client \a cptr.  The exchange is the
 * client's turn (SASL_MAX_FAILURES: a timeout from here is the client's)
 * once no line of its is left unanswered -- a client that sent its
 * response before this challenge (pipelined credentials) still waits for
 * the backend's answer to it.  A challenge of 400 bytes or more comes in
 * several lines: its last one hands the turn over.
 * @param[in] cptr Our client.
 * @param[in] data The challenge line.
 */
void sasl_relay_challenge(struct Client *cptr, const char *data)
{
  sendrawto_one(cptr, MSG_AUTHENTICATE " %s", data);
  if (sasl_line_ends_message(data)
      && sasl_turn_challenge_in(&con_sasl_unanswered(cli_connect(cptr))))
    con_sasl_xflags(cli_connect(cptr)) |= SASLX_CLIENTTURN;
}

int abort_sasl(struct Client* cptr, int timeout) {
  struct Client* acptr;

  if (t_active(&cli_sasltimeout(cptr)))
    timer_del(&cli_sasltimeout(cptr));

  /* Nothing in flight, or the exchange completed (a cookie left with the
   * flag: none since an IAuth success drops its own).  A REGISTER login meanwhile completes no exchange: one
   * still in flight is aborted, and its timeout fires (IsSASLExchangeDone). */
  if (!cli_saslcookie(cptr) || IsSASLExchangeDone(cptr))
    return 0;

  log_write(LS_USER, L_INFO, 0, "SASL: exchange %u of fd %d (%s) ends %lds "
            "in, %s's turn, %s: %s", cli_saslcookie(cptr), cli_fd(cptr),
            cli_name(cptr)[0] ? cli_name(cptr) : "*",
            cli_saslstart(cptr) ? (long)(CurrentTime - cli_saslstart(cptr))
                                : 0L,
            (con_sasl_xflags(cli_connect(cptr)) & SASLX_CLIENTTURN)
              ? "the client" : "the backend",
            cli_saslagent(cptr) ? "services answered before"
                                : "no answer from services",
            timeout == SASL_ABORT_REPLY_TIMEOUT ? "timed out, 904"
            : timeout == SASL_ABORT_REPLY_ABORTED ? "aborted, 906"
            : "aborted, no reply here");

  /* Look up the target server */
  if (!(acptr = cli_saslagent(cptr))) {
    if (strcmp(feature_str(FEAT_SASL_SERVER), "*"))
      acptr = find_match_server((char *)feature_str(FEAT_SASL_SERVER));
    else
      acptr = NULL;
  }

  /* Validate agent is still a valid, connected server */
  if (acptr && (IsDead(acptr) || !IsServer(acptr))) {
    log_write(LS_DEBUG, L_DEBUG, 0,
              "SASL abort: Agent %C is dead/invalid, broadcasting instead", acptr);
    acptr = NULL;
  }

  if (timeout == SASL_ABORT_REPLY_TIMEOUT)
    send_reply(cptr, ERR_SASLFAIL, ": request timed out");
  else if (timeout == SASL_ABORT_REPLY_ABORTED)
    send_reply(cptr, ERR_SASLABORTED);
  /* SASL_ABORT_REPLY_NONE: the caller has answered the client already. */

  if (acptr)
    sendcmdto_one(&me, CMD_SASL, acptr, "%C %C!%u.%u D A", acptr,
                  &me, cli_fd(cptr), cli_saslcookie(cptr));
  else
    sendcmdto_serv_butone(&me, CMD_SASL, cptr, "* %C!%u.%u D A",
                          &me, cli_fd(cptr), cli_saslcookie(cptr));

  if ((cli_saslagent(cptr)!= NULL) && cli_saslagentref(cli_saslagent(cptr)))
    cli_saslagentref(cli_saslagent(cptr))--;
  cli_saslagent(cptr) = NULL;
  EndSASLExchange(cptr);

  /* Drop the registration hold.  Do not resume registration from
   * here: auth_complete_sasl() calls this from inside
   * check_auth_finished(), and exit_client() calls it on a client
   * that is already closing.  The SASL timeout resumes explicitly. */
  if (cli_auth(cptr))
    auth_sasl_clear(cli_auth(cptr));

  return 0;
}

