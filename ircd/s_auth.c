/************************************************************************
 *   IRC - Internet Relay Chat, src/s_auth.c
 *   Copyright (C) 1992 Darren Reed
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 1, or (at your option)
 *   any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 *
 * Changes:
 *   July 6, 1999 - Rewrote most of the code here. When a client connects
 *     to the server and passes initial socket validation checks, it
 *     is owned by this module (auth) which returns it to the rest of the
 *     server when dns and auth queries are finished. Until the client is
 *     released, the server does not know it exists and does not process
 *     any messages from it.
 *     --Bleep  Thomas Helvey <tomh@inxpress.net>
 *
 *  December 26, 2005 - Rewrite the flag handling and integrate that with
 *     an IRCnet-style IAuth protocol.
 *     -- Michael Poole
 */
/** @file
 * @brief Implementation of DNS and ident lookups.
 * @version $Id: s_auth.c 1934 2010-01-04 17:15:13Z klmitch $
 */
#include "config.h"

#include "s_auth.h"
#include "bouncer_session.h"
#include "capab.h"
#include "class.h"
#include "dnsbl.h"
#include "authtoken.h"
#include "client.h"
#include "hash.h"
#include "iauth_held.h"
#include "iauth_respawn.h"
#include "IPcheck.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_chattr.h"
#include "ircd_events.h"
#include "ircd_features.h"
#include "ircd_geoip.h"
#include "ircd_log.h"
#include "ircd_osdep.h"
#include "ircd_signal.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "mark.h"
#include "msg.h"	/* for MAXPARA */
#include "numeric.h"
#include "numnicks.h"
#include "querycmds.h"
#include "random.h"
#include "res.h"
#include "s_bsd.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_user.h"
#include "sasl_auth.h"
#include "sasl_turn.h"
#include "send.h"
#include "ssl.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>

/** Maximum number of config/stats entries from IAuth to prevent DoS. */
#define IAUTH_LIST_MAX 1000

/** Circuit breaker threshold: consecutive timeouts before bypassing IAUTH_REQUIRED. */
#define IAUTH_CIRCUIT_BREAKER_THRESHOLD 10

/** Pending operations during registration. */
enum AuthRequestFlag {
    AR_AUTH_PENDING,    /**< ident connecting or waiting for response */
    AR_DNS_PENDING,     /**< dns request sent, waiting for response */
    AR_CAP_PENDING,     /**< in middle of CAP negotiations */
    AR_NEEDS_PONG,      /**< user has not PONGed */
    AR_NEEDS_USER,      /**< user must send USER command */
    AR_NEEDS_NICK,      /**< user must send NICK command */
    AR_SASL_PENDING,    /**< SASL authentication in progress */
    AR_WEBIRC_PENDING,  /**< a WEBIRC password check is out (m_webirc.c):
                         * the client's address is not known yet */
    AR_LAST_SCAN = AR_WEBIRC_PENDING, /**< maximum flag to scan through */
    AR_IAUTH_PENDING,   /**< iauth request sent, waiting for response */
    AR_IAUTH_HURRY,     /**< we told iauth to hurry up */
    AR_IAUTH_USERNAME,  /**< iauth sent a username (preferred or forced) */
    AR_IAUTH_FUSERNAME, /**< iauth sent a forced username */
    AR_IAUTH_SOFT_DONE, /**< iauth has no objection to client */
    AR_PASSWORD_CHECKED, /**< client password already checked */
    AR_LOC_DONE,        /**< loc messages have been sent */
    AR_DNSBL_PENDING,   /**< native DNSBL check pending */
    AR_IAUTH_CLASS,     /**< IAuth's D gave the client a class: the native
                         * DNSBL's class= does not replace it */
    AR_DNSBL_APPLIED,   /**< the native DNSBL verdict (marks, exemption) is
                         * applied: a later address change undoes it
                         * (auth_dnsbl_restart()) */
    AR_CAP_DONE,        /**< CAP negotiation completed (CAP END received) */
    AR_RECHECK,         /**< on #auth_recheck_list: a check is owed from the event loop */
    AR_IAUTH_SASL,      /**< the SASL exchange in progress is iauth's */
    AR_IAUTH_HELD,      /**< iauth went away while checking; held (not
                         * registering) until its owed check
                         * (auth_recheck_callback()) hands it over,
                         * refuses or releases it */
    AR_IAUTH_HELD_REQ,  /**< the check of the held client was required */
    AR_IAUTH_HURRY_LATE, /**< hurried before the policy that decides its
                          * extra wait (W) was known: decided when it is
                          * (iauth_said_flush()) */
    AR_NUM_FLAGS
};

DECLARE_FLAGSET(AuthRequestFlags, AR_NUM_FLAGS);

/** Stores registration state of a client. */
struct AuthRequest {
  struct AuthRequest* next;       /**< linked list node ptr */
  struct AuthRequest* prev;       /**< linked list node ptr */
  struct Client*      client;     /**< pointer to client struct for request */
  struct irc_sockaddr local;      /**< local endpoint address */
  struct irc_in_addr  original;   /**< original client IP address */
  struct Socket       socket;     /**< socket descriptor for auth queries */
  struct Timer        timeout;    /**< timeout timer for ident and dns queries */
  struct Timer        loctimeout; /**< timeout timer for Login On Connect */
  struct AuthRequestFlags flags;  /**< current state of request */
  unsigned int        cookie;     /**< cookie the user must PONG */
  unsigned short      port;       /**< client's remote port number */
  struct DNSBLRequest *dnsbl_request; /**< native DNSBL check request */
  struct ConfItem    *dnsbl_conf; /**< the class conf its verdict attached
                                   * (class=), undone with the verdict */
  char deferred_nick[NICKLEN + 1]; /**< nick deferred due to bouncer ghost collision */
  struct AuthRequest* recheck_next; /**< next on #auth_recheck_list */
  struct IAuthSaid*   iauth_said; /**< what IAuth was told of the client */
  char*               iauth_user_arg; /**< the client's USER argument as
                                       * given: the short U line's */
  unsigned int        handed_pass; /**< the decision pass that handed it
                                    * over (#iauth_held_pass), or 0 */
};

/** A line IAuth was told about a client (without the client id), kept so
 * that a later instance can be told the same (iauth_hand_over()). */
struct IAuthSaid {
  struct IAuthSaid*   next;       /**< later line */
  char                untold;     /**< not told to the current instance yet:
                                   * kept for its policy (iauth_said_flush()) */
  char                text[1];    /**< the line; allocated to its length */
};

/** Array of AUTH status message texts (CRLF is added by msgq).
 * Indexed using #ReportType.
 */
static const char* HeaderMessages [] = {
  "NOTICE * :*** Looking up your hostname",
  "NOTICE * :*** Found your hostname",
  "NOTICE * :*** Couldn't look up your hostname",
  "NOTICE * :*** Checking Ident",
  "NOTICE * :*** Got ident response",
  "NOTICE * :*** No ident response",
  "NOTICE * :*** ",
  "NOTICE * :*** Your forward and reverse DNS do not match, "
    "ignoring hostname.",
  "NOTICE * :*** Invalid hostname"
};

/** Enum used to index messages in the HeaderMessages[] array. */
typedef enum {
  REPORT_DO_DNS,
  REPORT_FIN_DNS,
  REPORT_FAIL_DNS,
  REPORT_DO_ID,
  REPORT_FIN_ID,
  REPORT_FAIL_ID,
  REPORT_FAIL_IAUTH,
  REPORT_IP_MISMATCH,
  REPORT_INVAL_DNS
} ReportType;

/** Sends response \a r (from #ReportType) to client \a c.
 *
 * Always goes through the client's sendQ (msgq appends the CRLF).
 * This used to be a raw write() on plain sockets, which bypassed the
 * IsWSNeedHandshake()/IsWSSniff() hold in deliver_it() and put bare
 * IRC lines on the wire ahead of the HTTP 101 on plain-text WebSocket
 * ports.  Queuing it means the hold applies, and once the handshake
 * completes the notices are delivered as proper WebSocket frames.  For
 * ordinary plain IRC ports the sendQ is flushed immediately, so the
 * behaviour there is unchanged.
 */
#define sendheader(c, r) \
   do { sendrawto_one((c), "%s", HeaderMessages[(r)]); \
        send_queued(c); } while (0)

/** Enumeration of IAuth connection flags. */
enum IAuthFlag
{
  IAUTH_BLOCKED,                        /**< socket buffer full */
  IAUTH_CLOSING,                        /**< candidate to be disposed */
  IAUTH_SPAWN_UNDO,                     /**< a failed spawn is deleting its
                                         * sockets: no automatic respawn */
  IAUTH_ANNOUNCED,                      /**< the program has sent a policy
                                         * (O) line */
  /* The following flags are controlled by iauth's "O" options command. */
  IAUTH_ADDLINFO,                       /**< Send additional info
                                         * (password and username). */
  IAUTH_FIRST_OPTION = IAUTH_ADDLINFO,  /**< First flag that is a policy option. */
  IAUTH_REQUIRED,                       /**< IAuth completion required for registration. */
  IAUTH_TIMEOUT,                        /**< Refuse new connections if IAuth is behind. */
  IAUTH_EXTRAWAIT,                      /**< Give IAuth extra time to answer. */
  IAUTH_UNDERNET,                       /**< Enable Undernet extensions. */
  IAUTH_WEBIRC,                         /**< Enable Nefarious WEBIRC extensions. */
  IAUTH_SSLFP,                          /**< Enable Nefarious SSL client certificate fingerprint notifcation. */
  IAUTH_ACCOUNT,                        /**< Enable Nefarious SASL account notification. */
  IAUTH_EVENTS,                         /**< Enable Nefarious Event notifications. */
  IAUTH_SASL,                           /**< Enable SASL authentication handling in IAuth. */
  IAUTH_LAST_FLAG                       /**< total number of flags */
};
/** Declare a bitset structure indexed by IAuthFlag. */
DECLARE_FLAGSET(IAuthFlags, IAUTH_LAST_FLAG);

/** Describes state of an IAuth connection. */
struct IAuth {
  struct MsgQ i_sendQ;                  /**< messages queued to send */
  struct Socket i_socket;               /**< main socket to iauth */
  struct Socket i_stderr;               /**< error socket for iauth */
  struct IAuthFlags i_flags;            /**< connection state/status/flags */
  uint64_t i_recvB;                     /**< bytes received */
  uint64_t i_sendB;                     /**< bytes sent */
  time_t started;                       /**< time that this instance was started */
  unsigned int i_recvM;                 /**< messages received */
  unsigned int i_sendM;                 /**< messages sent */
  unsigned int i_count;                 /**< characters used in i_buffer */
  unsigned int i_errcount;              /**< characters used in i_errbuf */
  int i_debug;                          /**< debug level */
  char i_buffer[BUFSIZE+1];             /**< partial unprocessed line from server */
  char i_errbuf[BUFSIZE+1];             /**< partial unprocessed error line */
  char *i_version;                      /**< iauth version string */
  struct SLink *i_config;               /**< configuration string list */
  struct SLink *i_config_tail;          /**< tail of config list for O(1) append */
  unsigned int i_config_count;          /**< number of config entries */
  struct SLink *i_stats;                /**< statistics string list */
  struct SLink *i_stats_tail;           /**< tail of stats list for O(1) append */
  unsigned int i_stats_count;           /**< number of stats entries */
  char i_sasl_mechs[128];               /**< SASL mechanisms supported by IAuth */
  char **i_argv;                        /**< argument list */
  int i_argc;                           /**< number of arguments in argument list */
  unsigned int i_timeout_count;         /**< consecutive auth timeout counter for circuit breaker */
  int i_circuit_open;                   /**< 1 if circuit breaker is tripped (bypassing IAUTH_REQUIRED) */
  struct IAuthRespawn i_backoff;        /**< failure streak of the program */
  struct Timer i_respawn;               /**< next start, or end of a streak */
  pid_t i_pid;                          /**< the program's process while it
                                         * is ours to signal; 0 once it has
                                         * been signalled or reaped */
};

/** Return whether flag \a flag is set on \a iauth. */
#define IAuthHas(iauth, flag) ((iauth) && FlagHas(&(iauth)->i_flags, flag))
/** Set flag \a flag on \a iauth. */
#define IAuthSet(iauth, flag) FlagSet(&(iauth)->i_flags, flag)
/** Clear flag \a flag from \a iauth. */
#define IAuthClr(iauth, flag) FlagClr(&(iauth)->i_flags, flag)
/** Get connected flag for \a iauth. */
#define i_GetConnected(iauth) ((iauth) && s_fd(i_socket(iauth)) > -1)

/** Return socket event generator for \a iauth. */
#define i_socket(iauth) (&(iauth)->i_socket)
/** Return stderr socket for \a iauth. */
#define i_stderr(iauth) (&(iauth)->i_stderr)
/** Return outbound message queue for \a iauth. */
#define i_sendQ(iauth) (&(iauth)->i_sendQ)
/** Return debug level for \a iauth. */
#define i_debug(iauth) ((iauth)->i_debug)

/** Active instance of IAuth. */
static struct IAuth *iauth;
/** Freelist of AuthRequest structures. */
static struct AuthRequest *auth_freelist;
/** Auth requests owed a registration check from the event loop
 * (auth_recheck_later()), linked by AuthRequest::recheck_next. */
static struct AuthRequest *auth_recheck_list;
/** Runs the checks on #auth_recheck_list, in this pass of the event loop. */
static struct Timer auth_recheck_timer;

/** The decision pass running now (auth_recheck_callback()), counted so
 * that a client handed over in it and held again before it ends is not
 * counted as handed (iauth_disconnect()). */
static unsigned int iauth_held_pass = 1;
/** What the held clients' decisions since the last report did. */
static int iauth_held_handed, iauth_held_refused, iauth_held_released;
/** Set while sendto_iauth() sends a line that is not the one kept for
 * its kind (the short U: auth_set_user()). */
static int iauth_unkept;

/** Whether the policy that decides what \a auth's client is told is known:
 * not while the client is held (between instances), nor while the
 * running instance has not announced one (its O line: a program just
 * started).  With no instance running, nothing is told anyway.
 * @param[in] auth Auth request of a client, or NULL.
 * @return Non-zero when the policy is known.
 */
static int iauth_policy_known(struct AuthRequest *auth)
{
  if (auth && FlagHas(&auth->flags, AR_IAUTH_HELD))
    return 0;
  return !i_GetConnected(iauth) || IAuthHas(iauth, IAUTH_ANNOUNCED);
}

/** Whether a line told only under policy option \a flag is built for
 * \a auth's client: when the policy asks for it, and whenever the policy
 * is not known yet -- the line is then kept untold, and told or forgotten
 * when it is (sendto_iauth(), iauth_said_flush()).
 * @param[in] auth Auth request of a client.
 * @param[in] flag Policy option the line is told under.
 * @return Non-zero if the line is built.
 */
static int iauth_asks(struct AuthRequest *auth, enum IAuthFlag flag)
{
  return !iauth_policy_known(auth) || IAuthHas(iauth, flag);
}

static void iauth_sock_callback(struct Event *ev);
static void iauth_stderr_callback(struct Event *ev);
static int sendto_iauth(struct Client *cptr, const char *format, ...);
static int preregister_user(struct Client *cptr);
static int auth_assign_class(struct Client *cli, const char *name,
                             const char *who, struct ConfItem **attached);
static void iauth_said_free(struct AuthRequest *auth);
static void iauth_said_record(struct AuthRequest *auth, const char *line,
                              int untold);
static void iauth_held_decide(struct AuthRequest *auth);
static void iauth_held_report(void);
static int iauth_asks(struct AuthRequest *auth, enum IAuthFlag flag);
static int iauth_policy_known(struct AuthRequest *auth);
typedef int (*iauth_cmd_handler)(struct IAuth *iauth, struct Client *cli,
				 int parc, char **params);

/** Copies a username, cleaning it in the process.
 *
 * @param[out] dest Destination buffer for user name.
 * @param[in] src Source buffer for user name.  Must be distinct from
 *   \a dest.
 */
void clean_username(char *dest, const char *src)
{
  int rlen = USERLEN;
  char ch;

  /* First character can be ~, later characters cannot. */
  if (!IsCntrl(*src))
  {
    ch = *src++;
    *dest++ = IsUserChar(ch) ? ch : '_';
    rlen--;
  }
  while (rlen-- && !IsCntrl(ch = *src++))
  {
    *dest++ = (IsUserChar(ch) && (ch != '~')) ? ch : '_';
  }
  *dest = '\0';
}

/** Set username for user associated with \a auth.
 * @param[in] auth Client authorization request to work on.
 * @return Zero if client is kept, CPTR_KILLED if client rejected.
 */
static int auth_set_username(struct AuthRequest *auth)
{
  struct Client *sptr = auth->client;
  struct User   *user = cli_user(sptr);
  char *d;
  char *s;
  int   killreason;
  short upper = 0;
  short lower = 0;
  short leadcaps = 0;
  short other = 0;
  short digits = 0;
  short digitgroups = 0;
  char  ch;
  char  last;

  if (FlagHas(&auth->flags, AR_IAUTH_FUSERNAME))
  {
    ircd_strncpy(user->username, cli_username(sptr), USERLEN + 1);
  }
  else if (IsIdented(sptr))
  {
    clean_username(user->username, cli_username(sptr));
  }
  else if (HasFlag(sptr, FLAG_DOID))
  {
    /* Prepend ~ to user->username. */
    s = user->username;
    s[USERLEN-1] = '\0';
    for (last = '~'; last != '\0'; )
    {
      ch = *s;
      *s++ = last;
      last = ch;
    }
    *s = '\0';
  } /* else cleaned version of client-provided name is in place */

  /* If username is empty or just ~, reject. */
  if ((user->username[0] == '\0')
      || ((user->username[0] == '~') && (user->username[1] == '\0')))
    return exit_client(sptr, sptr, &me, "USER: Bogus userid.");

  /* Check for K-, G- or Z-line. */
  killreason = find_kill(sptr);
  if (killreason) {
    ServerStats->is_ref++;
    return exit_client(sptr, sptr, &me,
                       (killreason == -1 ? "K-lined" :
                        (killreason == -2 ? "G-lined" : "Z-lined")));
  }

  if (!FlagHas(&auth->flags, AR_IAUTH_FUSERNAME))
  {
    /* Check for mixed case usernames, meaning probably hacked.  Jon2 3-94
     * Explanations of rules moved to where it is checked     Entrope 2-06
     */
    s = d = user->username + (user->username[0] == '~');
    for (last = '\0';
         (ch = *d++) != '\0';
         last = ch)
    {
      if (IsLower(ch))
      {
        lower++;
      }
      else if (IsUpper(ch))
      {
        upper++;
        /* Accept caps as leading if we haven't seen lower case or digits yet. */
        if ((leadcaps || last == '\0') && !lower && !digits)
          leadcaps++;
      }
      else if (IsDigit(ch))
      {
        digits++;
        if (!IsDigit(last))
        {
          digitgroups++;
          /* If more than two groups of digits, reject. */
          if (digitgroups > 2)
            goto badid;
        }
      }
      else if (ch == '-' || ch == '_' || ch == '.')
      {
        other++;
        /* If -_. exist at start, consecutively, or more than twice, reject. */
        if (last == '\0' || last == '-' || last == '_' || last == '.' || other > 2)
          goto badid;
      }
      else /* All other punctuation is rejected. */
        goto badid;
    }

    /* If mixed case, first must be capital, but no more than three;
     * but if three capitals, they must all be leading. */
    if (lower && upper && (!leadcaps || leadcaps > 3 ||
                           (upper > 2 && upper > leadcaps)))
      goto badid;
    /* If two different groups of digits, one must be either at the
     * start or end. */
    if (digitgroups == 2 && !(IsDigit(s[0]) || IsDigit(ch)))
      goto badid;
    /* Must have at least one letter. */
    if (!lower && !upper)
      goto badid;
    /* Final character must not be punctuation. */
    if (!IsAlnum(last))
      goto badid;
  }

  return 0;

badid:
  /* If we confirmed their username, and it is what they claimed,
   * accept it. */
  if (IsIdented(sptr) && !strcmp(cli_username(sptr), user->username))
    return 0;

  if (!feature_bool(FEAT_STRICTUSERNAME))
    return 0;

  ServerStats->is_ref++;
  send_reply(sptr, SND_EXPLICIT | ERR_INVALIDUSERNAME,
             ":Your username is invalid.");
  send_reply(sptr, SND_EXPLICIT | ERR_INVALIDUSERNAME,
             ":Connect with your real username, in lowercase.");
  send_reply(sptr, SND_EXPLICIT | ERR_INVALIDUSERNAME,
             ":If your mail address were foo@bar.com, your username "
             "would be foo.");
  return exit_client(sptr, sptr, &me, "USER: Bad username");
}

void auth_end_loc(struct AuthRequest *auth)
{
  if (!auth)
    return;

  if (t_active(&auth->loctimeout))
    timer_del(&auth->loctimeout);
}

/** Timeout a given auth request.
 * @param[in] ev A timer event whose associated data is the expired
 *   struct AuthRequest.
 */
static void auth_loc_timeout_callback(struct Event* ev)
{
  struct AuthRequest *auth;
  struct Client *cptr;

  assert(0 != ev_timer(ev));
  assert(0 != t_data(ev_timer(ev)));

  if (ev_type(ev) == ET_EXPIRE) {
    auth = (struct AuthRequest*) t_data(ev_timer(ev));
    cptr = auth->client;

    /* Client was freed (e.g. bouncer alias conversion) - clean up orphaned auth */
    if (!cptr) {
      destroy_auth_request(auth);
      return;
    }

    if (!cli_loc(cptr))
      return;

    sendcmdto_one(&me, CMD_NOTICE, cptr, "%s :Service '%s' is not available (timeout)",
                  (cli_name(cptr) ? cli_name(cptr) : "*"), cli_loc(cptr)->service);
    sendcmdto_one(&me, CMD_NOTICE, cptr, "%s :Type \002/QUOTE PASS\002 to "
                  "connect anyway", (cli_name(cptr) ? cli_name(cptr) : "*"));
  }
}

static void auth_complete_sasl(struct Client *client)
{
  if (IsSASLComplete(client) && cli_saslaccount(client)[0]) {
    /* The login's own timestamp (0 for a Keycloak login), never one left
     * by an earlier login of this connection. */
    cli_user(client)->acc_create = cli_saslacccreate(client);
    ircd_strncpy(cli_user(client)->account, cli_saslaccount(client), ACCOUNTLEN + 1);
    ircd_strncpy(cli_user(client)->kc_id, cli_saslkcid(client), sizeof(cli_user(client)->kc_id));
    SetAccount(client);
  }

  /* An exchange still in flight is aborted here: the client went on to
   * register mid-exchange.  One whose credentials went out counts
   * (SASL_MAX_FAILURES; the limit is final then, and this registration
   * goes on). */
  if (cli_saslcookie(client) && !IsSASLExchangeDone(client))
    log_write(LS_USER, L_INFO, 0, "SASL: fd %d (%s) registers with exchange "
              "%u still in flight: it is aborted", cli_fd(client),
              cli_name(client)[0] ? cli_name(client) : "*",
              cli_saslcookie(client));
  sasl_exchange_abandoned(client, 0);
  abort_sasl(client, 0);
}

static void auth_do_loc(struct Client *client, struct Client *service)
{
  /* If a cookie already exists, we're already doing LOC */
  if (cli_loc(client)->cookie)
    return;

  /* the cookie is used to verify replies from the service, in case the
   * client disconnects and the fd is reused
   */
  do {
    cli_loc(client)->cookie = ircrandom() & 0x7fffffff;
  } while (!cli_loc(client)->cookie);

  sendcmdto_one(&me, CMD_NOTICE, client, "%s :Attempting service login to %s",
                (cli_name(client) ? cli_name(client) : "*"), cli_loc(client)->service);

  if ( feature_bool(FEAT_LOC_SENDHOST) ) {
    char realhost[HOSTLEN + 3];
    char *hoststr = (cli_sockhost(client) ? cli_sockhost(client) : cli_sock_ip(client));

    if (strchr(hoststr, ':') != NULL)
      ircd_snprintf(0, realhost, sizeof(realhost), "[%s]", hoststr);
    else
      ircd_strncpy(realhost, hoststr, sizeof(realhost));

    if (cli_sslclifp(client) && !EmptyString(cli_sslclifp(client)) && feature_bool(FEAT_LOC_SENDSSLFP)) {
      sendcmdto_one(&me, CMD_ACCOUNT, service, "%C S .%u.%u %s@%s:%s %s %s :%s", service,
                    cli_fd(client), cli_loc(client)->cookie, cli_username(client),
                    realhost, cli_sock_ip(client), cli_sslclifp(client), cli_loc(client)->account,
                    cli_loc(client)->password);
    } else {
      sendcmdto_one(&me, CMD_ACCOUNT, service, "%C H .%u.%u %s@%s:%s %s :%s", service,
                    cli_fd(client), cli_loc(client)->cookie, cli_username(client),
                    realhost, cli_sock_ip(client), cli_loc(client)->account,
                    cli_loc(client)->password);
    }
  } else {
    sendcmdto_one(&me, CMD_ACCOUNT, service, "%C C .%u.%u %s :%s", service,
                  cli_fd(client), cli_loc(client)->cookie,
                  cli_loc(client)->account, cli_loc(client)->password);
  }
}

/** Check whether an authorization request is complete.
 * This means that no flags from 0 to #AR_LAST_SCAN are set on \a auth.
 * If #AR_IAUTH_PENDING is set, optionally go into "hurry" state.  If
 * 0 through #AR_LAST_SCAN and #AR_IAUTH_PENDING are all clear,
 * destroy \a auth, clear the password, set the username, and register
 * the client.
 * @param[in] auth Authorization request to check.
 * @return Zero if client is kept, CPTR_KILLED if client rejected.
 */
static int check_auth_finished(struct AuthRequest *auth)
{
  enum AuthRequestFlag flag;
  int res;
  struct Client *acptr;
  struct Client *cptr = auth->client;

  /* SASL_MAX_FAILURES reached before registration (sasl_failure_count()):
   * the failure's numeric has gone, and the connection closes now, before
   * anything else registration waits for -- but never under an exchange's
   * hold (AR_SASL_PENDING): a login completing holds registration while
   * it uses the client (sasl_login_apply() step 3 runs this check), and
   * the exchange that reached the limit has released it.  Every end of an exchange runs
   * this check or owes it to the event loop, and every caller already
   * returns its CPTR_KILLED (SASL 3.2: the reason before the
   * disconnection: the 904, then the ERROR line's). */
  if (cptr && cli_connect(cptr) && con_sasl_limited(cli_connect(cptr))
      && !FlagHas(&auth->flags, AR_SASL_PENDING))
    return exit_client(cptr, cptr, &me, "Too many SASL failures");

  /* Check non-iauth registration blocking flags. */
  for (flag = 0; flag <= AR_LAST_SCAN; ++flag)
    if (FlagHas(&auth->flags, flag))
    {
      Debug((DEBUG_INFO, "Auth %p [%d] still has flag %d", auth,
             cli_fd(auth->client), flag));
      /* DIAGNOSTIC: SASL-then-stall investigation.  When a SASL'd
       * client gets 900/903 but never receives 001, we're returning 0
       * from here with one of the AR_* PENDING flags still set.
       * Promote to INFO when the auth has been alive >5s so we see it
       * under minimal logging.  flag values: 0=AUTH(ident), 1=DNS,
       * 2=CAP, 3=NEEDS_PONG, 4=NEEDS_USER, 5=NEEDS_NICK, 6=SASL,
       * 7=WEBIRC. */
      if (cli_firsttime(cptr) > 0
          && CurrentTime - cli_firsttime(cptr) > 5) {
        log_write(LS_USER, L_INFO, 0,
                  "check_auth_finished: auth %p (fd %d, nick=%s, "
                  "acct=%s) BLOCKED on flag %d after %ds — "
                  "SASL-stall diagnostic",
                  (void*)auth, cli_fd(cptr),
                  cli_name(cptr)[0] ? cli_name(cptr) : "*",
                  (cli_user(cptr) && cli_user(cptr)->account[0])
                    ? cli_user(cptr)->account : "*",
                  (int)flag,
                  (int)(CurrentTime - cli_firsttime(cptr)));
      }
      return 0;
    }

  if (IsUserPort(cptr) && cli_loc(cptr)) {
    if (FlagHas(&auth->flags, AR_LOC_DONE))
      return 0;
    FlagSet(&auth->flags, AR_LOC_DONE);
    if ((acptr = FindUser(cli_loc(cptr)->service)) && IsChannelService(acptr)) {
      timer_add(timer_init(&auth->loctimeout), auth_loc_timeout_callback, (void*) auth,
                TT_RELATIVE, feature_int(FEAT_LOC_TIMEOUT));
      auth_do_loc(cptr, acptr);
      return 0;
    } else {
      sendcmdto_one(&me, CMD_NOTICE, cptr, "%s :Service '%s' is not available (%s)",
                    (cli_name(cptr) ? cli_name(cptr) : "*"), cli_loc(cptr)->service,
                    (acptr ? "not a service" : "no such service"));
      sendcmdto_one(&me, CMD_NOTICE, cptr, "%s :Type \002/QUOTE PASS\002 to "
                    "connect anyway", (cli_name(cptr) ? cli_name(cptr) : "*"));
      return 0;
    }
  }

  /* Finish off SASL. */
  if (IsUserPort(auth->client))
    auth_complete_sasl(auth->client);

  /* Resolve deferred bouncer nick collision.
   * If SASL set an account matching the nick holder's account, accept
   * the nick (register_user will do ghost revive or alias creation).
   * Otherwise send ERR_NICKNAMEINUSE and wait for a new NICK. */
  if (auth->deferred_nick[0]) {
    struct Client *holder = FindClient(auth->deferred_nick);
    if (holder && IsAccount(auth->client)
        && (IsBouncerHold(holder) || bounce_get_session(holder)
            || (IsAccount(holder) && bounce_has_sessions(cli_account(holder))))
        && 0 == ircd_strcmp(cli_user(holder)->account,
                            cli_user(auth->client)->account)) {
      /* Same account — set cli_name but don't add to hash (holder owns it).
       * register_user() will do ghost revive or alias creation. */
      strcpy(cli_name(auth->client), auth->deferred_nick);
    } else if (!holder) {
      /* Nick holder gone during auth — nick is free, claim it */
      strcpy(cli_name(auth->client), auth->deferred_nick);
      hAddClient(auth->client);
    } else {
      /* Different account, no SASL, or nick now held by non-bouncer */
      send_reply(auth->client, ERR_NICKNAMEINUSE, auth->deferred_nick);
      FlagSet(&auth->flags, AR_NEEDS_NICK);
      auth->deferred_nick[0] = '\0';
      return 0;
    }
    auth->deferred_nick[0] = '\0';
  }

  /* If appropriate, do preliminary assignment to connection class. */
  if (IsUserPort(auth->client)
      && !FlagHas(&auth->flags, AR_IAUTH_HURRY)
      && preregister_user(auth->client))
    return CPTR_KILLED;

  /* If we have not done so, check client password.  Do this as soon
   * as possible so that iauth's challenge/response (which uses PASS
   * for responses) is not confused with the client's password.
   */
  if (IsUserPort(auth->client)
      && !FlagHas(&auth->flags, AR_PASSWORD_CHECKED))
  {
    struct ConfItem *aconf;

    aconf = cli_confs(auth->client)->value.aconf;

    if (!verify_sslclifp(auth->client, aconf))
    {
      ServerStats->is_ref++;
      send_reply(auth->client, ERR_SSLCLIFP);
      return exit_client(auth->client, auth->client, &me, "SSL fingerprint mismatch");
    }

    if (aconf
        && !EmptyString(aconf->passwd)
        && strcmp(cli_passwd(auth->client), aconf->passwd))
    {
      ServerStats->is_ref++;
      send_reply(auth->client, ERR_PASSWDMISMATCH);
      return exit_client(auth->client, auth->client, &me, "Bad Password");
    }
    FlagSet(&auth->flags, AR_PASSWORD_CHECKED);
  }

  /* Check if native DNSBL lookup is done. */
  if (FlagHas(&auth->flags, AR_DNSBL_PENDING))
  {
    Debug((DEBUG_INFO, "Auth %p [%d] still has flag AR_DNSBL_PENDING", auth,
           cli_fd(auth->client)));
    if (cli_firsttime(cptr) > 0 && CurrentTime - cli_firsttime(cptr) > 5) {
      log_write(LS_USER, L_INFO, 0,
                "check_auth_finished: auth %p BLOCKED on AR_DNSBL_PENDING "
                "after %ds (fd %d, nick=%s, acct=%s) — SASL-stall diag",
                (void*)auth, (int)(CurrentTime - cli_firsttime(cptr)),
                cli_fd(cptr),
                cli_name(cptr)[0] ? cli_name(cptr) : "*",
                (cli_user(cptr) && cli_user(cptr)->account[0])
                  ? cli_user(cptr)->account : "*");
    }
    return 0;
  }

  /* Check if iauth is done.  A held client waits as a pending one does:
   * for the instance it is handed to, or to be refused or released (its
   * owed check, iauth_held_decide()). */
  if (FlagHas(&auth->flags, AR_IAUTH_PENDING)
      || FlagHas(&auth->flags, AR_IAUTH_HELD))
  {
    /* Switch auth request to hurry-up state. */
    if (!FlagHas(&auth->flags, AR_IAUTH_HURRY))
    {
      /* Set "hurry" flag in auth request. */
      FlagSet(&auth->flags, AR_IAUTH_HURRY);

      /* If iauth wants it, send notification. */
      if (iauth_asks(auth, IAUTH_UNDERNET))
        sendto_iauth(auth->client, "H %s", get_client_class(auth->client));

      /* If iauth wants it, give client more time -- once the policy that
       * says so is known, if it is not yet (iauth_said_flush()). */
      if (!iauth_policy_known(auth))
        FlagSet(&auth->flags, AR_IAUTH_HURRY_LATE);
      else if (IAuthHas(iauth, IAUTH_EXTRAWAIT))
        cli_firsttime(auth->client) = CurrentTime;
    }

    Debug((DEBUG_INFO, "Auth %p [%d] still has flag %d", auth,
           cli_fd(auth->client), AR_IAUTH_PENDING));
    if (cli_firsttime(cptr) > 0 && CurrentTime - cli_firsttime(cptr) > 5) {
      log_write(LS_USER, L_INFO, 0,
                "check_auth_finished: auth %p BLOCKED on AR_IAUTH_PENDING "
                "after %ds (fd %d, nick=%s, acct=%s) — SASL-stall diag",
                (void*)auth, (int)(CurrentTime - cli_firsttime(cptr)),
                cli_fd(cptr),
                cli_name(cptr)[0] ? cli_name(cptr) : "*",
                (cli_user(cptr) && cli_user(cptr)->account[0])
                  ? cli_user(cptr)->account : "*");
    }
    return 0;
  }
  else
    FlagSet(&auth->flags, AR_IAUTH_HURRY);

  /* Check DNSBL result and reject if blocked -- only now, after IAuth:
   * while an IAuth check is out it can still give the client another
   * address (its I line: an IAuth-handled WEBIRC), and the verdict is the
   * new address's (the lookup restarts, auth_dnsbl_restart()).  Applied
   * before, a verdict on the gateway (a cached one at once) refused,
   * marked or exempted the client for its gateway's listing. */
  if (IsUserPort(auth->client) && auth->dnsbl_request)
  {
    enum DNSBLAction action;
    const char *mark;
    int blocked = dnsbl_result(auth->client, auth->dnsbl_request, &action, &mark);

    if (action == DNSBL_ACT_WHITELIST)
    {
      /* Native DNSBL whitelist hit: no native DNSBL block applies (the
       * flag records it; IAuth's kills are IAuth's own decision) */
      SetDNSBLExempt(auth->client);
      Debug((DEBUG_DNS, "DNSBL: Client %s whitelisted, setting exempt flag",
             cli_name(auth->client)));
    }
    else if (blocked && action == DNSBL_ACT_BLOCK_ALL)
    {
      ServerStats->is_ref++;
      sendto_opmask_butone(0, SNO_GLINE, "DNSBL blocked connection from %s (%s@%s) [%s]",
                           cli_name(auth->client),
                           IsIdented(auth->client) ? cli_username(auth->client) : "unknown",
                           cli_sockhost(auth->client),
                           ircd_ntoa(&cli_ip(auth->client)));
      send_reply(auth->client, SND_EXPLICIT | ERR_YOUREBANNEDCREEP,
                 ":%s", feature_str(FEAT_DNSBL_BLOCKMSG));
      return exit_client(auth->client, auth->client, &me, "DNSBL blocked");
    }
    else if (blocked && action == DNSBL_ACT_BLOCK_ANON && EmptyString(cli_user(auth->client)->account))
    {
      /* Block anonymous - will be checked again after auth */
      ServerStats->is_ref++;
      sendto_opmask_butone(0, SNO_GLINE, "DNSBL blocked anonymous connection from %s (%s@%s) [%s]",
                           cli_name(auth->client),
                           IsIdented(auth->client) ? cli_username(auth->client) : "unknown",
                           cli_sockhost(auth->client),
                           ircd_ntoa(&cli_ip(auth->client)));
      send_reply(auth->client, SND_EXPLICIT | ERR_YOUREBANNEDCREEP,
                 ":%s (Log in to connect)", feature_str(FEAT_DNSBL_BLOCKMSG));
      return exit_client(auth->client, auth->client, &me, "DNSBL blocked (anonymous)");
    }
    /* The client stays (not listed, whitelisted, marked, or blocked as
     * anonymous but logged in): every matching entry's mark applies, as
     * the iauthd scripts mark the clients they pass. */
    dnsbl_apply_marks(auth->client, auth->dnsbl_request);
    FlagSet(&auth->flags, AR_DNSBL_APPLIED);

    /* class= of the last matching entry that gives one: the class, as
     * IAuth's D line would give it (auth_assign_class()) -- unless IAuth's
     * D gave one: when both run with the same lists they agree, and when
     * they do not, IAuth's (the scripts', which alone decide the class
     * there) stands. */
    if (dnsbl_class(auth->dnsbl_request)
        && !FlagHas(&auth->flags, AR_IAUTH_CLASS)
        && auth_assign_class(auth->client, dnsbl_class(auth->dnsbl_request),
                             "DNSBL", &auth->dnsbl_conf) == CPTR_KILLED)
      return CPTR_KILLED;
  }


  if (IsUserPort(auth->client))
  {
    Debug((DEBUG_INFO, "check_auth_finished: completing auth for %p (fd %d), cli_name='%s'",
           (void*)auth->client, cli_fd(auth->client), cli_name(auth->client)));
    authtoken_note_pass(auth->client);   /* validator PASS survives registration */
    memset(cli_passwd(auth->client), 0, sizeof(cli_passwd(auth->client)));
    res = auth_set_username(auth);
    if (res == 0) {
      /* Defer registration during burst when this would create a
       * fresh standalone primary that races peer's in-flight N for
       * the same account at a non-bouncer-aware peer (which would
       * KILL on same-user@host collision before the BX-aware ring
       * could converge).  D.2 at-N-time handles BX-aware peers, but
       * register_user broadcasts N network-wide synchronously — that
       * N reaches legacy peers before any gate releases.  The defer
       * holds register_user until burst settles; bounce_auto_resume
       * then attaches as alias if peer already has the primary.
       *
       * Surface a NOTICE so the client knows SASL succeeded and we're
       * waiting for burst-settle, not hung. */
      if (IsAccount(auth->client) && bounce_enabled_for(auth->client)
          && bounce_burst_in_progress()
          && bounce_defer_registration(auth->client) == 0) {
        /* The wait from here is the server's, not the client's: a full
         * CONNECTTIMEOUT for it, as register_user()'s own defer gives
         * (register_user_unwind()); a re-defer by the drain keeps this
         * clock, so the wait stays bounded.  Without it a login that
         * spent most of its window in CAP/SASL met "Registration Timeout"
         * part-way through a long netburst (W3 12c-2b carry, Minor 4). */
        cli_firsttime(auth->client) = CurrentTime;
        sendrawto_one(auth->client,
                      "NOTICE * :*** Bouncer: SASL complete, waiting "
                      "for burst convergence before registration "
                      "(usually <30s)");
        res = 0;
      } else {
        /* register_user() can exit the client (SASL-required class, alias
         * attach failure, duplicate account session, no nickname, wrong
         * NICK direction, host throttle — s_user.c:427/596/609/640/783/806).
         * Its teardown deliberately NULLs cli_connect (list.c:446/461/465)
         * so MyConnect() on a freed Client reads false instead of dangling.
         * cli_fd() is con_fd(cli_connect(cli)), so touching cptr after the
         * call reads through NULL: that is the SIGSEGV at 0x23e0
         * (offsetof(Connection,con_socket) 9128 + offsetof(Socket,s_fd) 56).
         * Capture the fd up front; never deref cptr after register_user.
         *
         * The `if (res == 0) destroy_auth_request(auth)` tail below is safe
         * only because THIS call passes the same client as both cptr and
         * sptr: exit_client() returns CPTR_KILLED when cptr == victim and 0
         * otherwise (s_misc.c:244), so every exiting path above returns
         * non-zero here and the tail is skipped — which matters because the
         * client's own teardown already freed this auth request
         * (list.c:336-337).  If this call is ever changed to pass distinct
         * cptr/sptr, an exiting path would return 0 and double-free it. */
        int diag_fd = cli_fd(cptr);

        log_write(LS_USER, L_INFO, 0,
                  "check_auth_finished: calling register_user for %p "
                  "(fd %d, nick=%s, acct=%s) — SASL-stall diag entry",
                  (void*)auth, diag_fd,
                  cli_name(cptr)[0] ? cli_name(cptr) : "*",
                  (cli_user(cptr) && cli_user(cptr)->account[0])
                    ? cli_user(cptr)->account : "*");
        res = register_user(auth->client, auth->client);
        log_write(LS_USER, L_INFO, 0,
                  "check_auth_finished: register_user returned %d for %p "
                  "(fd %d) — SASL-stall diag exit",
                  res, (void*)auth, diag_fd);
      }
    }
  }
  else
    res = 0;
  if (res == 0)
    destroy_auth_request(auth);
  return res;
}

/* ---- Registration checks owed from the event loop ---- */

/* A Keycloak answer (a libkc completion: SASL's and REGISTER's callbacks)
 * never runs registration in its own stack.  libkc can deliver it inside
 * any request call -- kc_http_request() drives the transfers (curl's
 * timeout action) and reaps every finished one before it returns, and
 * kc_token_ensure() answers some failures at once -- so inside whatever
 * handler made that request: the client's own AUTHENTICATE or REGISTER,
 * or another client's PRIVMSG sending a web push.  Registration there can
 * exit or free the client whose line is being handled, or one the handler
 * holds a pointer to.  The answer ends what it ends (the exchange, the
 * hold) and owes a check: auth_recheck_later() queues it, and the check
 * runs from the event loop's timer pass (a 0-second timer: the pass that
 * follows the current dispatch), where no handler is in progress.  A
 * check found satisfied meanwhile (the client's own CAP END registered it,
 * or it left) has nothing left to do.
 *
 * The clients an IAuth program was still checking when it went away are
 * decided the same way (iauth_disconnect() holds them, and their owed
 * check hands them over, refuses or releases them: iauth_held_decide()):
 * that is reached from inside a client's own registration step (a write to
 * the program that fails), from a client's exit and from a rehash. */

/** Take \a auth off #auth_recheck_list, if it is queued. */
static void auth_recheck_unlink(struct AuthRequest *auth)
{
  struct AuthRequest **pp;

  if (!FlagHas(&auth->flags, AR_RECHECK))
    return;
  for (pp = &auth_recheck_list; *pp; pp = &(*pp)->recheck_next)
    if (*pp == auth) {
      *pp = auth->recheck_next;
      break;
    }
  auth->recheck_next = NULL;
  FlagClr(&auth->flags, AR_RECHECK);
}

/** Run the owed checks.  A check can register, exit or free its client
 * (and so destroy its auth request), and could queue another: each request
 * is taken off the list before its check, and the list is drained. */
static void auth_recheck_callback(struct Event *ev)
{
  struct AuthRequest *auth;

  if (ev_type(ev) != ET_EXPIRE)
    return;
  while ((auth = auth_recheck_list)) {
    auth_recheck_list = auth->recheck_next;
    auth->recheck_next = NULL;
    FlagClr(&auth->flags, AR_RECHECK);
    if (!auth->client)
      continue;
    if (FlagHas(&auth->flags, AR_IAUTH_HELD))
      iauth_held_decide(auth);
    else
      check_auth_finished(auth);
  }
  iauth_held_report();
}

/** Owe \a auth a registration check from the event loop.  For a Keycloak
 * answer that has just released what held registration, and for a client
 * held by an IAuth program that went away (see above); never for a
 * handler's own synchronous path, which checks at once and returns the
 * result to its parser.
 * @param[in] auth Authorization request of a client.
 */
void auth_recheck_later(struct AuthRequest *auth)
{
  assert(auth != NULL);
  if (FlagHas(&auth->flags, AR_RECHECK))
    return;
  FlagSet(&auth->flags, AR_RECHECK);
  auth->recheck_next = auth_recheck_list;
  auth_recheck_list = auth;
  if (!t_active(&auth_recheck_timer))
    timer_add(timer_init(&auth_recheck_timer), auth_recheck_callback, NULL,
              TT_RELATIVE, 0);
}

/** Verify that a hostname is valid, i.e., only contains characters
 * valid for a hostname and that a hostname is not too long.
 * @param host Hostname to check.
 * @param maxlen Maximum length of hostname, not including NUL terminator.
 * @return Non-zero if the hostname is valid.
 */
static int
auth_verify_hostname(const char *host, int maxlen)
{
  int i;

  /* Walk through the host name */
  for (i = 0; host[i]; i++)
    /* If it's not a hostname character or if it's too long, return false */
    if (!IsHostChar(host[i]) || i >= maxlen)
      return 0;

  return 1; /* it's a valid hostname */
}

/** Check whether a client already has a CONF_CLIENT configuration
 * item.
 *
 * @return A pointer to the client's first CONF_CLIENT, or NULL if
 *   there are none.
 */
static struct ConfItem *find_conf_client(struct Client *cptr)
{
  struct SLink *list;

  for (list = cli_confs(cptr); list != NULL; list = list->next) {
    struct ConfItem *aconf;
    aconf = list->value.aconf;
    if (aconf->status & CONF_CLIENT)
      return aconf;
  }

  return NULL;
}

/** Assign a client to a connection class.
 * @param[in] cptr Client to assign to a class.
 * @return Zero if client is kept, CPTR_KILLED if rejected.
 */
static int preregister_user(struct Client *cptr)
{
  static time_t last_too_many1;
  static time_t last_too_many2;

  ircd_strncpy(cli_user(cptr)->host, cli_sockhost(cptr), HOSTLEN + 1);
  ircd_strncpy(cli_user(cptr)->realhost, cli_sockhost(cptr), HOSTLEN + 1);

  /* Set client's GeoIP data */
  geoip_apply(cptr);

  if (find_conf_client(cptr)) {
    return 0;
  }

  switch (conf_check_client(cptr))
  {
  case ACR_OK:
    break;
  case ACR_NO_AUTHORIZATION:
    sendto_opmask_butone(0, SNO_UNAUTH, "Unauthorized connection from %s.",
                         get_client_name(cptr, HIDE_IP));
    ++ServerStats->is_ref;
    return exit_client(cptr, cptr, &me,
                       "No Authorization - use another server");
  case ACR_TOO_MANY_IN_CLASS:
    sendto_opmask_butone_ratelimited(0, SNO_TOOMANY, &last_too_many1,
                                     "Too many connections in class %s for %s.",
                                     get_client_class(cptr),
                                     get_client_name(cptr, SHOW_IP));
    ++ServerStats->is_ref;
    return exit_client(cptr, cptr, &me,
                       "Sorry, your connection class is full - try "
                       "again later or try another server");
  case ACR_TOO_MANY_FROM_IP:
    sendto_opmask_butone_ratelimited(0, SNO_TOOMANY, &last_too_many2,
                                     "Too many connections from same IP for %s.",
                                     get_client_name(cptr, SHOW_IP));
    ++ServerStats->is_ref;
    return exit_client(cptr, cptr, &me,
                       "Too many connections from your host");
  case ACR_ALREADY_AUTHORIZED:
    /* Can this ever happen? */
  case ACR_BAD_SOCKET:
    ++ServerStats->is_ref;
    if (IsIPChecked(cptr))
      IPcheck_connect_fail(cptr, 0);
    return exit_client(cptr, cptr, &me, "Unknown error -- Try again");
  case ACR_SASL_UNAVAILABLE:
    sendto_opmask_butone_ratelimited(0, SNO_UNAUTH, &last_too_many1,
                                     "Connection from %s rejected: class %s requires SASL but services unavailable.",
                                     get_client_name(cptr, SHOW_IP),
                                     get_client_class(cptr));
    ++ServerStats->is_ref;
    return exit_client(cptr, cptr, &me,
                       "SASL authentication required but temporarily unavailable - try again later");
  }
  return 0;
}

/** Send the ident server a query giving "theirport , ourport". The
 * write is only attempted *once* so it is deemed to be a fail if the
 * entire write doesn't write all the data given.  This shouldn't be a
 * problem since the socket should have a write buffer far greater
 * than this message to store it in should problems arise. -avalon
 * @param[in] auth The request to send.
 */
static void send_auth_query(struct AuthRequest* auth)
{
  char               authbuf[32];
  unsigned int       count;

  assert(0 != auth);

  ircd_snprintf(0, authbuf, sizeof(authbuf), "%hu , %hu\r\n",
                auth->port, auth->local.port);

  if (IO_SUCCESS != os_send_nonb(s_fd(&auth->socket), authbuf, strlen(authbuf), &count)) {
    close(s_fd(&auth->socket));
    socket_del(&auth->socket);
    s_fd(&auth->socket) = -1;
    ++ServerStats->is_abad;
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FAIL_ID);
    FlagClr(&auth->flags, AR_AUTH_PENDING);
    check_auth_finished(auth);
  }
}

/** Enum used to index ident reply fields in a human-readable way. */
enum IdentReplyFields {
  IDENT_PORT_NUMBERS,
  IDENT_REPLY_TYPE,
  IDENT_OS_TYPE,
  IDENT_INFO,
  USERID_TOKEN_COUNT
};

/** Parse an ident reply line and extract the userid from it.
 * @param[in] reply The ident reply line.
 * @return The userid, or NULL on parse failure.
 */
static char* check_ident_reply(char* reply)
{
  char* token;
  char* end;
  char* vector[USERID_TOKEN_COUNT];
  int count = token_vector(reply, ':', vector, USERID_TOKEN_COUNT);

  if (USERID_TOKEN_COUNT != count)
    return 0;
  /*
   * second token is the reply type
   */
  token = vector[IDENT_REPLY_TYPE];
  if (EmptyString(token))
    return 0;

  while (IsSpace(*token))
    ++token;

  if (0 != strncmp(token, "USERID", 6))
    return 0;

  /*
   * third token is the os type
   */
  token = vector[IDENT_OS_TYPE];
  if (EmptyString(token))
    return 0;
  while (IsSpace(*token))
   ++token;

  /*
   * Unless "OTHER" is specified as the operating system
   * type, the server is expected to return the "normal"
   * user identification of the owner of this connection.
   * "Normal" in this context may be taken to mean a string
   * of characters which uniquely identifies the connection
   * owner such as a user identifier assigned by the system
   * administrator and used by such user as a mail
   * identifier, or as the "user" part of a user/password
   * pair used to gain access to system resources.  When an
   * operating system is specified (e.g., anything but
   * "OTHER"), the user identifier is expected to be in a
   * more or less immediately useful form - e.g., something
   * that could be used as an argument to "finger" or as a
   * mail address.
   */
  if (0 == strncmp(token, "OTHER", 5))
    return 0;
  /*
   * fourth token is the username
   */
  token = vector[IDENT_INFO];
  if (EmptyString(token))
    return 0;
  while (IsSpace(*token))
    ++token;
  /*
   * look for the end of the username, terminators are '\0, @, <SPACE>, :'
   */
  for (end = token; *end; ++end) {
    if (IsSpace(*end) || '@' == *end || ':' == *end)
      break;
  }
  *end = '\0';
  return token;
}

/** Read the reply (if any) from the ident server we connected to.  We
 * only give it one shot, if the reply isn't good the first time fail
 * the authentication entirely. --Bleep
 * @param[in] auth The request to read.
 */
static void read_auth_reply(struct AuthRequest* auth)
{
  char*        username = 0;
  unsigned int len;
  /*
   * rfc1453 sez we MUST accept 512 bytes
   */
  char   buf[BUFSIZE + 1];

  assert(0 != auth);
  assert(0 != auth->client);
  assert(auth == cli_auth(auth->client));

  if (IO_SUCCESS == os_recv_nonb(s_fd(&auth->socket), buf, BUFSIZE, &len)) {
    buf[len] = '\0';
    Debug((DEBUG_INFO, "Auth %p [%d] reply: %s", auth, cli_fd(auth->client), buf));
    username = check_ident_reply(buf);
    Debug((DEBUG_INFO, "Username: %s", username));
  }

  Debug((DEBUG_INFO, "Deleting auth [%d] socket %p", auth, cli_fd(auth->client)));
  close(s_fd(&auth->socket));
  socket_del(&auth->socket);
  s_fd(&auth->socket) = -1;

  if (EmptyString(username)) {
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FAIL_ID);
    ++ServerStats->is_abad;
    if (iauth_asks(auth, IAUTH_UNDERNET))
      sendto_iauth(auth->client, "u");
  } else {
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FIN_ID);
    ++ServerStats->is_asuc;
    if (!FlagHas(&auth->flags, AR_IAUTH_USERNAME)) {
      ircd_strncpy(cli_username(auth->client), username, USERLEN + 1);
      SetGotId(auth->client);
    }
    if (iauth_asks(auth, IAUTH_UNDERNET))
      sendto_iauth(auth->client, "u %s", username);
  }

  FlagClr(&auth->flags, AR_AUTH_PENDING);
  check_auth_finished(auth);
}

/** Handle socket I/O activity.
 * @param[in] ev A socket event whos associated data is the active
 *   struct AuthRequest.
 */
static void auth_sock_callback(struct Event* ev)
{
  struct AuthRequest* auth;

  assert(0 != ev_socket(ev));
  assert(0 != s_data(ev_socket(ev)));

  auth = (struct AuthRequest*) s_data(ev_socket(ev));

  switch (ev_type(ev)) {
  case ET_DESTROY: /* being destroyed */
    break;

  case ET_CONNECT: /* socket connection completed */
    Debug((DEBUG_INFO, "Connection completed for auth %p [%d]; sending query",
           auth, cli_fd(auth->client)));
    socket_state(&auth->socket, SS_CONNECTED);
    send_auth_query(auth);
    break;

  case ET_READ: /* socket is readable */
  case ET_EOF: /* end of file on socket */
  case ET_ERROR: /* error on socket */
    Debug((DEBUG_INFO, "Auth socket %p [%p] readable", auth, ev_socket(ev)));
    read_auth_reply(auth);
    break;

  default:
    assert(0 && "Unrecognized event in auth_socket_callback().");
    break;
  }
}

/** Stop an auth request completely.
 * @param[in] auth The struct AuthRequest to cancel.
 */
void destroy_auth_request(struct AuthRequest* auth)
{
  Debug((DEBUG_INFO, "Deleting auth request for %p", auth->client));

  auth_recheck_unlink(auth);

  if (FlagHas(&auth->flags, AR_DNS_PENDING)) {
    delete_resolver_queries(auth);
  }

  if (FlagHas(&auth->flags, AR_DNSBL_PENDING) || auth->dnsbl_request) {
    dnsbl_cancel(auth->dnsbl_request);
    auth->dnsbl_request = NULL;
  }

  if (-1 < s_fd(&auth->socket)) {
    close(s_fd(&auth->socket));
    socket_del(&auth->socket);
    s_fd(&auth->socket) = -1;
  }

  if (t_active(&auth->timeout))
    timer_del(&auth->timeout);

  if (t_active(&auth->loctimeout))
    timer_del(&auth->loctimeout);

  if (auth->client)
    cli_auth(auth->client) = NULL;

  /* Defensive check: detect double-free using prev as a "on freelist" marker.
   * We set prev to a magic value when adding to freelist, and clear it when
   * allocating. If prev already has the magic value, this is a double-free. */
#define AUTH_FREELIST_MARKER ((struct AuthRequest*)0xDEADBEEF)
  if (auth->prev == AUTH_FREELIST_MARKER) {
    log_write(LS_SYSTEM, L_CRIT, 0,
              "BUG: Double-free of auth %p detected! Already on freelist.",
              (void*)auth);
    return; /* Don't corrupt the freelist further */
  }
  iauth_said_free(auth);
  MyFree(auth->iauth_user_arg);
  auth->prev = AUTH_FREELIST_MARKER;

  auth->next = auth_freelist;
  auth_freelist = auth;
#undef AUTH_FREELIST_MARKER
}

/** Detach a client from its auth request.
 * Sets the auth request's client pointer to NULL so that
 * destroy_auth_request() won't dereference freed memory.
 * Used when the Client is freed before auth cleanup (e.g.,
 * bouncer alias conversion).
 * @param[in] auth The auth request to detach from its client.
 */
void auth_detach_client(struct AuthRequest *auth)
{
  if (auth) {
    auth_recheck_unlink(auth);
    auth->client = NULL;
  }
}

/** Called when DNSBL lookup completes for a client.
 * @param[in] auth The auth request whose DNSBL lookup is complete.
 */
void auth_dnsbl_complete(struct AuthRequest *auth)
{
  if (!auth || !auth->client)
    return;

  Debug((DEBUG_DNS, "DNSBL: Lookup complete for client %p", auth->client));
  FlagClr(&auth->flags, AR_DNSBL_PENDING);
  check_auth_finished(auth);
}

/** Start the native DNSBL lookup again, for the client's address as it is
 * now: a WEBIRC has replaced the gateway's address the connect-time lookup
 * asked about.  A lookup still in flight is cancelled (its answers are
 * dropped, not cached) and a finished one's result discarded.
 * @param[in] auth The auth request of an unregistered client.
 */
void auth_dnsbl_restart(struct AuthRequest *auth)
{
  if (!auth || !auth->client || !IsUserPort(auth->client))
    return;
  if (auth->dnsbl_request) {
    /* What a verdict on the old address gave the client goes with it:
     * its marks, the whitelist's exemption and its class (a refusal would
     * have exited it). */
    if (FlagHas(&auth->flags, AR_DNSBL_APPLIED)) {
      dnsbl_unapply_marks(auth->client, auth->dnsbl_request);
      ClearDNSBLExempt(auth->client);
      if (auth->dnsbl_conf) {             /* its class= */
        conf_detach(auth->client, auth->dnsbl_conf);
        auth->dnsbl_conf = NULL;
      }
      FlagClr(&auth->flags, AR_DNSBL_APPLIED);
    }
    dnsbl_cancel(auth->dnsbl_request);
    auth->dnsbl_request = NULL;
  }
  FlagClr(&auth->flags, AR_DNSBL_PENDING);
  if (dnsbl_check(auth->client, &auth->dnsbl_request)) {
    Debug((DEBUG_DNS, "DNSBL: Restarted check for client %p", auth->client));
    FlagSet(&auth->flags, AR_DNSBL_PENDING);
  }
}

/** Handle a 'ping' (authorization) timeout for a client.
 * @param[in] cptr The client whose session authorization has timed out.
 * @return Zero if client is kept, CPTR_KILLED if client rejected.
 */
int auth_ping_timeout(struct Client *cptr)
{
  struct AuthRequest *auth;
  enum AuthRequestFlag flag;

  auth = cli_auth(cptr);

  /* Check whether the auth request is gone (more likely, it never
   * existed, as in an outbound server connection). */
  if (!auth || cli_loc(cptr))
      return exit_client_msg(cptr, cptr, &me, "Registration Timeout");

  /* Check for a user-controlled timeout. */
  for (flag = 0; flag <= AR_LAST_SCAN; ++flag) {
    if (FlagHas(&auth->flags, flag)) {
      /* Display message if they have sent a NICK and a USER but no
       * nospoof PONG.
       */
      if (*(cli_name(cptr)) && cli_user(cptr) && *(cli_user(cptr))->username) {
        send_reply(cptr, SND_EXPLICIT | ERR_BADPING,
                   ":Your client may not be compatible with this server.");
        send_reply(cptr, SND_EXPLICIT | ERR_BADPING,
                   ":Compatible clients are available at %s",
                   feature_str(FEAT_URL_CLIENTS));
      }
      return exit_client_msg(cptr, cptr, &me, "Registration Timeout");
    }
  }

  /* Check for iauth timeout.  A client handed over from an instance that
   * went away (iauth_hand_over()) stays as required as it was while the
   * new instance has announced no policy; otherwise this is a timeout of
   * the instance like any other, the circuit breaker's included. */
  if (FlagHas(&auth->flags, AR_IAUTH_PENDING)) {
    if ((IAuthHas(iauth, IAUTH_REQUIRED)
         || (!IAuthHas(iauth, IAUTH_ANNOUNCED)
             && FlagHas(&auth->flags, AR_IAUTH_HELD_REQ)))
        && !FlagHas(&auth->flags, AR_IAUTH_SOFT_DONE)) {
      /* Circuit breaker: track consecutive timeouts. */
      if (iauth)
        iauth->i_timeout_count++;

      /* Check if circuit breaker should trip. */
      if (iauth && !iauth->i_circuit_open &&
          iauth->i_timeout_count >= IAUTH_CIRCUIT_BREAKER_THRESHOLD) {
        iauth->i_circuit_open = 1;
        log_write(LS_IAUTH, L_WARNING, 0,
                  "IAuth circuit breaker tripped after %u timeouts - "
                  "bypassing IAUTH_REQUIRED",
                  iauth->i_timeout_count);
        sendto_opmask_butone(NULL, SNO_AUTH,
                             "IAuth circuit breaker OPEN: bypassing "
                             "IAUTH_REQUIRED after %u consecutive timeouts",
                             iauth->i_timeout_count);
      }

      /* If circuit is open, allow client through instead of killing. */
      if (!iauth || !iauth->i_circuit_open) {
        sendheader(cptr, REPORT_FAIL_IAUTH);
        return exit_client_msg(cptr, cptr, &me, "Authorization Timeout");
      }
      /* Circuit open: let client proceed despite timeout. */
    }
    /* A T that cannot be written takes the program away under this client
     * and every other it was checking (iauth_disconnect()), which holds
     * them for the next instance.  This one's wait is over either way: it
     * is finished here, as it would have been, not held. */
    sendto_iauth(cptr, "T");
    FlagClr(&auth->flags, AR_IAUTH_PENDING);
    FlagClr(&auth->flags, AR_IAUTH_HELD);
    return check_auth_finished(auth);
  }

  /* Held after its IAuth instance went away, and the decision owed from
   * the event loop (iauth_held_decide()) has not been made yet: the
   * registration timeout decides as it does for a pending client, by the
   * departed instance's policy -- refused if the check was required and
   * IAuth had not tentatively accepted it, otherwise let through.  No
   * instance was asked, so no circuit breaker counts it. */
  if (FlagHas(&auth->flags, AR_IAUTH_HELD)) {
    auth_recheck_unlink(auth);
    FlagClr(&auth->flags, AR_IAUTH_HELD);
    if (FlagHas(&auth->flags, AR_IAUTH_HELD_REQ)
        && !FlagHas(&auth->flags, AR_IAUTH_SOFT_DONE)) {
      sendheader(cptr, REPORT_FAIL_IAUTH);
      return exit_client_msg(cptr, cptr, &me, "Authorization Timeout");
    }
    return check_auth_finished(auth);
  }

  /* Check for native DNSBL timeout.  The DNSBL is advisory (it blocks known-
   * bad sources); if the lookup has not completed by the registration
   * timeout, cancel it and let the client proceed rather than blocking
   * registration indefinitely.  Without this branch AR_DNSBL_PENDING (which
   * is past AR_LAST_SCAN, so the scan loop above never clears it) falls
   * through to the assert() below and abort()s on a --enable-debug build. */
  if (FlagHas(&auth->flags, AR_DNSBL_PENDING)) {
    if (auth->dnsbl_request) {
      dnsbl_cancel(auth->dnsbl_request);
      auth->dnsbl_request = NULL;
    }
    FlagClr(&auth->flags, AR_DNSBL_PENDING);
    log_write(LS_USER, L_INFO, 0,
              "auth_ping_timeout: native DNSBL lookup did not complete for %s; "
              "proceeding without it",
              cli_name(cptr)[0] ? cli_name(cptr) : "*");
    return check_auth_finished(auth);
  }

  /* Owed a check from the event loop (auth_recheck_later(): a hold that
   * ended outside the event loop, a failed IAuth SASL exchange) that has
   * not run yet: it runs now. */
  if (FlagHas(&auth->flags, AR_RECHECK)) {
    auth_recheck_unlink(auth);
    return check_auth_finished(auth);
  }

  assert(0 && "Unexpectedly reached end of auth_ping_timeout()");
  return 0;
}

/** Timeout a given auth request.
 * @param[in] ev A timer event whose associated data is the expired
 *   struct AuthRequest.
 */
static void auth_timeout_callback(struct Event* ev)
{
  struct AuthRequest* auth;

  assert(0 != ev_timer(ev));
  assert(0 != t_data(ev_timer(ev)));

  auth = (struct AuthRequest*) t_data(ev_timer(ev));

  if (ev_type(ev) == ET_EXPIRE) {
    /* Client was freed (e.g. bouncer alias conversion) — just clean up */
    if (!auth->client) {
      destroy_auth_request(auth);
      return;
    }

    /* Report the timeout in the log. */
    log_write(LS_RESOLVER, L_INFO, 0, "Registration timeout %s",
              get_client_name(auth->client, HIDE_IP));

    /* Notify client if ident lookup failed. */
    if (FlagHas(&auth->flags, AR_AUTH_PENDING)) {
      FlagClr(&auth->flags, AR_AUTH_PENDING);
      if (IsUserPort(auth->client))
        sendheader(auth->client, REPORT_FAIL_ID);
    }

    /* Likewise if dns lookup failed. */
    if (FlagHas(&auth->flags, AR_DNS_PENDING)) {
      FlagClr(&auth->flags, AR_DNS_PENDING);
      delete_resolver_queries(auth);
      if (IsUserPort(auth->client))
        sendheader(auth->client, REPORT_FAIL_DNS);
    }

    /* Try to register the client. */
    check_auth_finished(auth);
  }
}

/** Handle a complete DNS lookup.  Send the client on it's way to a
 * connection completion, regardless of success or failure -- unless
 * there was a mismatch and KILL_IPMISMATCH is set.
 * @param[in] vptr The pending struct AuthRequest.
 * @param[in] addr IP address being resolved.
 * @param[in] h_name Resolved name, or NULL if lookup failed.
 */
static void auth_dns_callback(void* vptr, const struct irc_in_addr *addr, const char *h_name)
{
  struct AuthRequest* auth = (struct AuthRequest*) vptr;
  assert(0 != auth);

  FlagClr(&auth->flags, AR_DNS_PENDING);
  if (!addr) {
    /* DNS entry was missing for the IP. */
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FAIL_DNS);
    sendto_iauth(auth->client, "d");
  } else if (!irc_in_addr_valid(addr)
             || (irc_in_addr_cmp(&cli_ip(auth->client), addr)
                 && irc_in_addr_cmp(&auth->original, addr))) {
    /* IP for hostname did not match client's IP. */
    sendto_opmask_butone(0, SNO_IPMISMATCH, "IP# Mismatch: %s != %s[%s]",
                         cli_sock_ip(auth->client), h_name,
                         ircd_ntoa(addr));
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_IP_MISMATCH);
    if (feature_bool(FEAT_KILL_IPMISMATCH)) {
      exit_client(auth->client, auth->client, &me, "IP mismatch");
      return;
    }
  } else if (!auth_verify_hostname(h_name, HOSTLEN)) {
    /* Hostname did not look valid. */
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_INVAL_DNS);
    sendto_iauth(auth->client, "d");
  } else {
    /* Hostname and mappings checked out. */
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FIN_DNS);
    if (IsIPSpoofed(auth->client))
      ircd_strncpy(cli_connecthost(auth->client), h_name, HOSTLEN + 1);
    else
      ircd_strncpy(cli_sockhost(auth->client), h_name, HOSTLEN + 1);
    sendto_iauth(auth->client, "N %s", h_name);
  }
  check_auth_finished(auth);
}

/** Flag the client to show an attempt to contact the ident server on
 * the client's host.  Should the connect or any later phase of the
 * identifying process fail, it is aborted and the user is given a
 * username of "unknown".
 * @param[in] auth The request for which to start the ident lookup.
 */
static void start_auth_query(struct AuthRequest* auth)
{
  struct irc_sockaddr remote_addr;
  struct irc_sockaddr local_addr;
  int                 fd;
  IOResult            result;

  assert(0 != auth);
  assert(0 != auth->client);

  if (feature_bool(FEAT_NOIDENT) || find_except_conf(auth->client, EFLAG_IDENT))
    return;

  /*
   * get the local address of the client and bind to that to
   * make the auth request.  This used to be done only for
   * ifdef VIRTUAL_HOST, but needs to be done for all clients
   * since the ident request must originate from that same address--
   * and machines with multiple IP addresses are common now
   */
  memcpy(&local_addr, &auth->local, sizeof(local_addr));
  local_addr.port = 0;
  memcpy(&remote_addr.addr, &cli_ip(auth->client), sizeof(remote_addr.addr));
  remote_addr.port = 113;
  fd = os_socket(&local_addr, SOCK_STREAM, "auth query", 0);
  if (fd < 0) {
    ++ServerStats->is_abad;
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FAIL_ID);
    return;
  }
  if (IsUserPort(auth->client))
    sendheader(auth->client, REPORT_DO_ID);

  if ((result = os_connect_nonb(fd, &remote_addr)) == IO_FAILURE ||
      !socket_add(&auth->socket, auth_sock_callback, (void*) auth,
                  result == IO_SUCCESS ? SS_CONNECTED : SS_CONNECTING,
                  SOCK_EVENT_READABLE, fd)) {
    ++ServerStats->is_abad;
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FAIL_ID);
    close(fd);
    /* Nothing is registered (a refused socket_add() leaves the socket
     * inactive): the teardown must neither close this number again nor
     * socket_del() it. */
    s_fd(&auth->socket) = -1;
    return;
  }

  FlagSet(&auth->flags, AR_AUTH_PENDING);
  if (result == IO_SUCCESS)
    send_auth_query(auth);
}

/** Initiate DNS lookup for a client.
 * @param[in] auth The auth request for which to start the DNS lookup.
 */
static void start_dns_query(struct AuthRequest *auth)
{
  if (feature_bool(FEAT_NODNS) || find_except_conf(auth->client, EFLAG_RDNS)) {
    sendto_iauth(auth->client, "d");
    return;
  }

  if (irc_in_addr_is_loopback(&cli_ip(auth->client))) {
    ircd_strncpy(cli_sockhost(auth->client), cli_name(&me), HOSTLEN + 1);
    sendto_iauth(auth->client, "N %s", cli_sockhost(auth->client));
    return;
  }

  if (IsUserPort(auth->client))
    sendheader(auth->client, REPORT_DO_DNS);

  FlagSet(&auth->flags, AR_DNS_PENDING);
  gethost_byaddr(&cli_ip(auth->client), auth_dns_callback, auth);
}

/** Initiate IAuth check for a client.
 * @param[in] auth The auth request for which to star the IAuth check.
 */
static void start_iauth_query(struct AuthRequest *auth)
{
  FlagSet(&auth->flags, AR_IAUTH_PENDING);
  if (!sendto_iauth(auth->client, "C %s %hu %s %hu",
                    cli_sock_ip(auth->client), auth->port,
                    ircd_ntoa(&auth->local.addr), auth->local.port)) {
    FlagClr(&auth->flags, AR_IAUTH_PENDING);
    return;
  }

  if (iauth_asks(auth, IAUTH_SSLFP) && cli_sslclifp(auth->client) && !EmptyString(cli_sslclifp(auth->client)))
    sendto_iauth(auth->client, "F %s", cli_sslclifp(auth->client));
}

/** Starts auth (identd) and dns queries for a client.
 * @param[in] client The client for which to start queries.
 */
void start_auth(struct Client* client)
{
  struct irc_sockaddr remote;
  struct AuthRequest* auth;

  assert(0 != client);
  Debug((DEBUG_INFO, "Beginning auth request on client %p", client));

  /* Register with event handlers.  The socket's event interest is
   * add_connection's: readable from registration, and while a TLS
   * handshake is pending whatever OpenSSL asks for (writable interest
   * armed there must survive this call). */
  cli_lasttime(client) = CurrentTime;
  cli_since(client) = CurrentTime;
  if (cli_fd(client) > HighestFd)
    HighestFd = cli_fd(client);
  LocalClientArray[cli_fd(client)] = client;

  /* Allocate the AuthRequest. */
#define AUTH_FREELIST_MARKER ((struct AuthRequest*)0xDEADBEEF)
  auth = auth_freelist;
  if (auth) {
      /* Defensive check: detect freelist corruption */
      if (auth->next == auth) {
        log_write(LS_SYSTEM, L_CRIT, 0,
                  "BUG: Auth freelist has self-cycle! Allocating fresh auth.");
        auth = MyMalloc(sizeof(*auth));
        /* Don't touch auth_freelist - it's corrupted */
      } else if (auth->prev != AUTH_FREELIST_MARKER) {
        log_write(LS_SYSTEM, L_CRIT, 0,
                  "BUG: Auth %p from freelist missing marker (prev=%p)! "
                  "Possible corruption. Allocating fresh auth.",
                  (void*)auth, (void*)auth->prev);
        auth = MyMalloc(sizeof(*auth));
        /* Don't touch auth_freelist - it's corrupted */
      } else if (t_active(&auth->timeout) || t_active(&auth->loctimeout)) {
        log_write(LS_SYSTEM, L_CRIT, 0,
                  "BUG: Auth from freelist has active timer! timeout=%d loc=%d. "
                  "Allocating fresh auth.",
                  t_active(&auth->timeout), t_active(&auth->loctimeout));
        auth = MyMalloc(sizeof(*auth));
        /* Don't touch auth_freelist - it's corrupted */
      } else {
        auth_freelist = auth->next;
      }
  } else {
      auth = MyMalloc(sizeof(*auth));
  }
#undef AUTH_FREELIST_MARKER
  assert(0 != auth);
  memset(auth, 0, sizeof(*auth));  /* Clears prev, removing freelist marker */
  auth->client = client;
  cli_auth(client) = auth;
  s_fd(&auth->socket) = -1;
  timer_add(timer_init(&auth->timeout), auth_timeout_callback, (void*) auth,
            TT_RELATIVE, feature_int(FEAT_AUTH_TIMEOUT));

  /* Try to get socket endpoint addresses. */
  if (!os_get_sockname(cli_fd(client), &auth->local)
      || !os_get_peername(cli_fd(client), &remote)) {
    ++ServerStats->is_abad;
    if (IsUserPort(auth->client))
      sendheader(auth->client, REPORT_FAIL_ID);
    exit_client(auth->client, auth->client, &me, "Socket local/peer lookup failed");
    return;
  }
  auth->port = remote.port;

  /* Set required client inputs for users. */
  if (IsUserPort(client)) {
    cli_user(client) = make_user(client);
    cli_user(client)->server = &me;
    FlagSet(&auth->flags, AR_NEEDS_USER);
    FlagSet(&auth->flags, AR_NEEDS_NICK);

    /* Try to start iauth lookup. */
    start_iauth_query(auth);
  }

  /* Try to start DNS lookup. */
  start_dns_query(auth);

  /* Try to start ident lookup. */
  start_auth_query(auth);

  /* Try to start native DNSBL lookup. */
  if (IsUserPort(client) && dnsbl_check(client, &auth->dnsbl_request)) {
    Debug((DEBUG_DNS, "DNSBL: Started check for client %p", client));
    FlagSet(&auth->flags, AR_DNSBL_PENDING);
  }

  /* Add client to GlobalClientList. */
  add_client_to_list(client);

  /* Check which auth events remain pending. */
  check_auth_finished(auth);
}

/** Mark that a user has PONGed while unregistered.
 * @param[in] auth Authorization request for client.
 * @param[in] cookie PONG cookie value sent by client.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_set_pong(struct AuthRequest *auth, unsigned int cookie)
{
  assert(auth != NULL);
  if (!FlagHas(&auth->flags, AR_NEEDS_PONG))
    return 0;
  if (cookie != auth->cookie)
  {
    send_reply(auth->client, SND_EXPLICIT | ERR_BADPING,
               ":To connect, type /QUOTE PONG %u", auth->cookie);
    return 0;
  }
  cli_lasttime(auth->client) = CurrentTime;
  FlagClr(&auth->flags, AR_NEEDS_PONG);
  return check_auth_finished(auth);
}

/** Record a user's claimed username and userinfo.
 * @param[in] auth Authorization request for client.
 * @param[in] username Client's asserted username.
 * @param[in] hostname Third argument of USER command (client's
 *   hostname, per RFC 1459).
 * @param[in] servername Fourth argument of USER command (server's
 *   name, per RFC 1459).
 * @param[in] userinfo Client's asserted self-description.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_set_user(struct AuthRequest *auth, const char *username, const char *hostname, const char *servername, const char *userinfo)
{
  struct Client *cptr;

  assert(auth != NULL);
  if (FlagHas(&auth->flags, AR_IAUTH_HURRY))
    return 0;
  FlagClr(&auth->flags, AR_NEEDS_USER);
  cptr = auth->client;
  ircd_strncpy(cli_info(cptr), userinfo, REALLEN + 1);
  clean_username(cli_user(cptr)->username, username);
  ircd_strncpy(cli_user(cptr)->host, cli_sockhost(cptr), HOSTLEN + 1);
  /* The full form is the one kept, whatever form is told: an instance the
   * client is handed to, or whose policy is not known yet, is told the
   * form its own policy asks for (iauth_line_asked()).  The short form
   * carries the USER argument as given, kept here for it. */
  MyFree(auth->iauth_user_arg);
  DupString(auth->iauth_user_arg, username);
  if (iauth_asks(auth, IAUTH_UNDERNET))
    sendto_iauth(cptr, "U %s %s %s :%s", cli_user(cptr)->username, hostname, servername, userinfo);
  else if (iauth_asks(auth, IAUTH_ADDLINFO)) {
    char full[BUFSIZE];
    int told;

    ircd_snprintf(0, full, sizeof(full), "U %s %s %s :%s",
                  cli_user(cptr)->username, hostname, servername, userinfo);
    iauth_unkept = 1;
    told = sendto_iauth(cptr, "U %s", username);
    iauth_unkept = 0;
    if (told)
      iauth_said_record(auth, full, 0);
  }
  return check_auth_finished(auth);
}

/** Handle authorization-related aspects of initial nickname selection.
 * This is called after verifying that the nickname is available.
 * @param[in] auth Authorization request for client.
 * @param[in] nickname Client's requested nickname.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_set_nick(struct AuthRequest *auth, const char *nickname)
{
  assert(auth != NULL);
  auth->deferred_nick[0] = '\0';
  FlagClr(&auth->flags, AR_NEEDS_NICK);
  /*
   * If the client hasn't gotten a cookie-ping yet,
   * choose a cookie and send it. -record!jegelhof@cloud9.net
   *
   * Skip for clients that did CAP negotiation — the bidirectional
   * CAP LS/REQ/ACK/END exchange already proves connectivity, and
   * the cookie PING breaks pre-registration command flows (metadata
   * before-connect, etc.) where the client expects burst immediately
   * after CAP END without an intermediate PING/PONG handshake.
   */
  if (!auth->cookie && !FlagHas(&auth->flags, AR_CAP_DONE) && !FlagHas(&auth->flags, AR_CAP_PENDING)) {
    do {
      auth->cookie = ircrandom();
    } while (!auth->cookie);
    sendrawto_one(auth->client, "PING :%u", auth->cookie);
    FlagSet(&auth->flags, AR_NEEDS_PONG);
  }
  if (iauth_asks(auth, IAUTH_UNDERNET))
    sendto_iauth(auth->client, "n %s", nickname);
  return check_auth_finished(auth);
}

/** Defer a nick that collides with a bouncer ghost.
 * Instead of rejecting immediately with ERR_NICKNAMEINUSE, store the
 * nick and clear AR_NEEDS_NICK so registration can proceed after SASL.
 * Resolution happens in check_auth_finished() before register_user().
 * @param[in] auth Authorization request for client.
 * @param[in] nickname Client's requested nickname (collides with ghost).
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_defer_nick(struct AuthRequest *auth, const char *nickname)
{
  assert(auth != NULL);
  ircd_strncpy(auth->deferred_nick, nickname, NICKLEN);
  FlagClr(&auth->flags, AR_NEEDS_NICK);

  if (!auth->cookie && !FlagHas(&auth->flags, AR_CAP_DONE) && !FlagHas(&auth->flags, AR_CAP_PENDING)) {
    do {
      auth->cookie = ircrandom();
    } while (!auth->cookie);
    sendrawto_one(auth->client, "PING :%u", auth->cookie);
    FlagSet(&auth->flags, AR_NEEDS_PONG);
  }

  if (iauth_asks(auth, IAUTH_UNDERNET))
    sendto_iauth(auth->client, "n %s", nickname);

  return check_auth_finished(auth);
}

/** Record a user's password.
 * @param[in] auth Authorization request for client.
 * @param[in] password Client's password.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_set_password(struct AuthRequest *auth, const char *password)
{
  assert(auth != NULL);
  if (iauth_asks(auth, IAUTH_ADDLINFO))
    sendto_iauth(auth->client, "P :%s", password);
  return check_auth_finished(auth);
}

/** Forward a clients WEBIRC request.
 * @param[in] auth Authorization request for client.
 * @param[in] password Password supplied in the WEBIRC message.
 * @param[in] username User name supplied in the WEBIRC message.
 * @param[in] hostname Host name supplied in the WEBIRC message.
 * @param[in] ip IP address supplied in the WEBIRC message.
 * @return Zero if client should be kept, -1 if not forwarded.
 */
int auth_set_webirc(struct AuthRequest *auth, const char *password, const char *username, const char *hostname, const char *ip, const char *opts)
{
  assert(auth != NULL);
  if (IAuthHas(iauth, IAUTH_WEBIRC))
  {
    if (opts != NULL)
      sendto_iauth(auth->client, "W %s %s %s %s :%s", password, username, hostname, ip, opts);
    else
      sendto_iauth(auth->client, "W %s %s %s %s", password, username, hostname, ip);
    return 0;
  }
  return -1;
}

/** Forward a clients SASL/LOC account name.
 * @param[in] auth Authorization request for client.
 * @param[in] account Account name applied to the client.
 * @return Zero if client should be kept, -1 if not forwarded.
 */
int auth_set_account(struct AuthRequest *auth, const char *account)
{
  assert(auth != NULL);
  if (iauth_asks(auth, IAUTH_ACCOUNT))
    sendto_iauth(auth->client, "R %s", account);
  return check_auth_finished(auth);
}

/** Forward a clients account name from a Keycloak answer (REGISTER's), and
 * owe it a registration check from the event loop (auth_recheck_later()).
 * @param[in] auth Authorization request for client.
 * @param[in] account Account name applied to the client.
 */
void auth_set_account_later(struct AuthRequest *auth, const char *account)
{
  assert(auth != NULL);
  if (iauth_asks(auth, IAUTH_ACCOUNT))
    sendto_iauth(auth->client, "R %s", account);
  auth_recheck_later(auth);
}

/** Hold registration while a WEBIRC password check is out.  Until it
 * finishes the client's address is the gateway's, and everything
 * registration decides by address -- K-, G- and Z-lines, the connection
 * class, IPcheck, the host the network is told -- would be decided by
 * that.  The registration timeout still bounds the wait.
 * @param[in] auth Authorization request for client.
 */
void auth_webirc_hold(struct AuthRequest *auth)
{
  assert(auth != NULL);
  FlagSet(&auth->flags, AR_WEBIRC_PENDING);
}

/** End the WEBIRC hold: the check has finished and its result (the
 * client's real address, host and ident) is applied.  Called from the
 * check's completion (a thread-pool callback, which also runs while the
 * pool shuts down), so registration is owed from the event loop
 * (auth_recheck_later()), not run here.
 * @param[in] auth Authorization request for client.
 */
void auth_webirc_release_later(struct AuthRequest *auth)
{
  assert(auth != NULL);
  if (!FlagHas(&auth->flags, AR_WEBIRC_PENDING))
    return;
  FlagClr(&auth->flags, AR_WEBIRC_PENDING);
  auth_recheck_later(auth);
}

/** Updates a client's original IP.
 * @param[in] auth Authorization request for client.
 * @param[in] addr Original address to set.
 */
void auth_set_originalip(struct AuthRequest *auth, const struct irc_in_addr addr)
{
  assert(auth != NULL);

  if (!irc_in_addr_valid(&auth->original))
    memcpy(&auth->original, &addr, sizeof(auth->original));
}

/** Forward a clients WEBIRC request.
 * @param[in] auth Authorization request for client.
 * @param[in] password Password supplied in the WEBIRC message.
 * @param[in] username User name supplied in the WEBIRC message.
 * @param[in] hostname Host name supplied in the WEBIRC message.
 * @param[in] ip IP address supplied in the WEBIRC message.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_set_webirc_trusted(struct AuthRequest *auth, const char *password, const char *username, const char *hostname, const char *ip, const char *opts)
{
  assert(auth != NULL);
  /* A policy line: kept untold while the policy is not known (a new
   * instance before its O line, a held client), and told then if it asks
   * for w -- else the instance would judge the gateway's address. */
  if (iauth_asks(auth, IAUTH_WEBIRC)) {
    if (opts != NULL)
      sendto_iauth(auth->client, "w %s %s %s %s :%s", password, username, hostname, ip, opts);
    else
      sendto_iauth(auth->client, "w %s %s %s %s", password, username, hostname, ip);
  }
  return 0;
}

void auth_send_event(const char *event, const char *paramstring)
{
  if (IAuthHas(iauth, IAUTH_EVENTS))
    sendto_iauth(NULL, "e %s%s%s", event, (paramstring ? " :" : ""), (paramstring ? paramstring : ""));
}

/** Send exit notification for \a cptr to iauth: "<cli_fd> D".
 * close_connection() sends it as a user connection's socket closes,
 * while cli_fd is still the socket's descriptor.
 * @param[in] cptr Client whose socket is closing.
 */
void auth_send_exit(struct Client *cptr)
{
  sendto_iauth(cptr, "D");
}

/** Forward an XREPLY on to iauth.
 * @param[in] sptr Source of the XREPLY.
 * @param[in] routing Routing information for the original XQUERY.
 * @param[in] reply Contents of the reply.
 */
void auth_send_xreply(struct Client *sptr, const char *routing,
		      const char *reply)
{
  sendto_iauth(NULL, "X %#C %s :%s", sptr, routing, reply);
}

/** Mark that a user has started capabilities negotiation.
 * This blocks authorization until auth_cap_done() is called.
 * @param[in] auth Authorization request for client.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_cap_start(struct AuthRequest *auth)
{
  assert(auth != NULL);
  FlagSet(&auth->flags, AR_CAP_PENDING);
  return 0;
}

/** Mark that a user has completed capabilities negotiation.
 * This unblocks authorization if auth_cap_start() was called.
 * @param[in] auth Authorization request for client.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_cap_done(struct AuthRequest *auth)
{
  assert(auth != NULL);
  FlagClr(&auth->flags, AR_CAP_PENDING);
  FlagSet(&auth->flags, AR_CAP_DONE);
  return check_auth_finished(auth);
}

/** Has @a cptr sent CAP END (or is it past the point where one matters)?
 * Asked by mr_batch(): a metadata batch is taken before registration only
 * before CAP END.  An auth request with AR_CAP_DONE has received it; a
 * connection with no auth request any more is registering already -- the
 * request goes once every check is done, CAP END among them when
 * negotiation was started (auth_cap_start()), and in the cases where
 * registration is still pending after that (a NICK deferred against a
 * held session, a bouncer burst defer) the request is already gone.
 * @param[in] cptr Local client, not registered.
 * @return 1 so, 0 CAP END not received yet.
 */
int auth_cap_end_received(const struct Client *cptr)
{
  const struct AuthRequest *auth;

  if (!cptr || !cli_connect(cptr) || !(auth = cli_auth(cptr)))
    return 1;
  return FlagHas(&auth->flags, AR_CAP_DONE) ? 1 : 0;
}

/** Mark that SASL authentication has started.
 * This blocks authorization until auth_sasl_done() is called.
 * @param[in] auth Authorization request for client.
 */
void auth_sasl_start(struct AuthRequest *auth)
{
  assert(auth != NULL);
  FlagSet(&auth->flags, AR_SASL_PENDING);
  FlagClr(&auth->flags, AR_IAUTH_SASL);
}

/** Mark that SASL authentication has completed (success, fail, or abort).
 * This unblocks authorization if auth_sasl_start() was called.
 * @param[in] auth Authorization request for client.
 * @return Zero if client should be kept, CPTR_KILLED if rejected.
 */
int auth_sasl_done(struct AuthRequest *auth)
{
  assert(auth != NULL);
  FlagClr(&auth->flags, AR_SASL_PENDING);
  FlagClr(&auth->flags, AR_IAUTH_SASL);
  return check_auth_finished(auth);
}

/** Drop the SASL hold without re-checking registration.
 * For callers that already run inside check_auth_finished() (the
 * abort in auth_complete_sasl()) or while the client is being torn
 * down (exit_client()), where resuming registration would be wrong.
 * @param[in] auth Authorization request for client.
 */
void auth_sasl_clear(struct AuthRequest *auth)
{
  assert(auth != NULL);
  FlagClr(&auth->flags, AR_SASL_PENDING);
  FlagClr(&auth->flags, AR_IAUTH_SASL);
}

/** Check if IAuth is configured to handle SASL authentication.
 * @return Non-zero if IAuth handles SASL, zero otherwise.
 */
/** Is an IAuth program's policy (its O line) still to come: an instance
 * exists that has not announced one -- a program the last rehash started,
 * or one not running yet?  Until then auth_iauth_handles_sasl() does not
 * say what the program will do.
 * @return Non-zero while the policy is not known.
 */
int auth_iauth_policy_pending(void)
{
  return iauth && !IAuthHas(iauth, IAUTH_ANNOUNCED);
}

int auth_iauth_handles_sasl(void)
{
  return IAuthHas(iauth, IAUTH_SASL);
}

/** Get the SASL mechanisms advertised by IAuth.
 * @return Comma-separated mechanism list, or NULL if none.
 */
const char *auth_iauth_sasl_mechs(void)
{
  if (!iauth || !IAuthHas(iauth, IAUTH_SASL))
    return NULL;
  if (iauth->i_sasl_mechs[0] == '\0')
    return NULL;
  return iauth->i_sasl_mechs;
}

/** Send SASL authentication start to IAuth.
 * @param[in] cptr Client starting SASL.
 * @param[in] mechanism SASL mechanism name.
 * @param[in] certfp SSL certificate fingerprint (may be NULL).
 * @return Non-zero on success, zero on failure.
 */
int auth_send_sasl_start(struct Client *cptr, const char *mechanism, const char *certfp)
{
  struct AuthRequest *auth = cli_auth(cptr);
  int res;

  if (!IAuthHas(iauth, IAUTH_SASL))
    return 0;

  /* The exchange is iauth's from here (marked before the line goes, so
   * that a write that fails finds it): if the program goes away before it
   * ends, iauth_disconnect() fails it. */
  if (auth)
    FlagSet(&auth->flags, AR_IAUTH_SASL);
  if (!EmptyString(certfp))
    res = sendto_iauth(cptr, "A S %s :%s", mechanism, certfp);
  else
    res = sendto_iauth(cptr, "A S :%s", mechanism);
  if (!res && auth)
    FlagClr(&auth->flags, AR_IAUTH_SASL);
  return res;
}

/** Send SASL host information to IAuth.
 * @param[in] cptr Client authenticating.
 * @param[in] username Client's username.
 * @param[in] host Client's hostname.
 * @param[in] ip Client's IP address.
 * @return Non-zero on success, zero on failure.
 */
int auth_send_sasl_host(struct Client *cptr, const char *username, const char *host, const char *ip)
{
  if (!IAuthHas(iauth, IAUTH_SASL))
    return 0;

  return sendto_iauth(cptr, "A H :%s@%s:%s", username, host, ip);
}

/** Send SASL authentication data to IAuth.
 * @param[in] cptr Client authenticating.
 * @param[in] data Base64-encoded SASL data.
 * @return Non-zero on success, zero on failure.
 */
int auth_send_sasl_data(struct Client *cptr, const char *data)
{
  if (!IAuthHas(iauth, IAUTH_SASL))
    return 0;

  return sendto_iauth(cptr, "a :%s", data);
}

/** Fail \a cptr's SASL exchange with IAuth, which can no longer be
 * answered: the program went away, or the exchange's line could not be
 * sent to it.  The client gets ERR_SASLFAIL (and a FAIL, with
 * standard-replies), as when no SASL service is reachable; the exchange's
 * state and its timer are dropped, so the next AUTHENTICATE starts a new
 * one.  The SASL hold on registration is dropped but registration is not
 * resumed here: the caller does that (auth_sasl_done()), or a check owed
 * from the event loop does (iauth_disconnect(), auth_recheck_later()).
 * @param[in] cptr Local client in an IAuth SASL exchange.
 * @return Non-zero when an exchange was in progress and has failed.
 */
int auth_iauth_sasl_fail(struct Client *cptr)
{
  struct AuthRequest *auth = cli_auth(cptr);

  if (auth)
    FlagClr(&auth->flags, AR_IAUTH_SASL);
  if (!cli_saslcookie(cptr) || IsSASLExchangeDone(cptr))
    return 0;
  if (auth)
    FlagClr(&auth->flags, AR_SASL_PENDING);
  if (CapActive(cptr, CAP_STANDARDREPLIES))
    send_fail(cptr, "AUTHENTICATE", "SASL_FAIL", NULL,
              "SASL service unavailable");
  send_reply(cptr, ERR_SASLFAIL, ": service unavailable");
  if (t_active(&cli_sasltimeout(cptr)))
    timer_del(&cli_sasltimeout(cptr));
  EndSASLExchange(cptr);
  return 1;
}

/** Tell IAuth that \a cptr's SASL exchange has ended here, if IAuth has it.
 * It is no longer IAuth's then, so a write that fails answers the client
 * nothing (iauth_disconnect()): the caller does.
 * @param[in] cptr Client whose exchange ended.
 * @return Non-zero on success, zero on failure or with nothing to tell.
 */
int auth_send_sasl_abort(struct Client *cptr)
{
  struct AuthRequest *auth = cli_auth(cptr);

  /* The request says whose it is, whatever IAuth's policy says by now; a
   * registered client has no request. */
  if (auth ? !FlagHas(&auth->flags, AR_IAUTH_SASL)
           : !IAuthHas(iauth, IAUTH_SASL))
    return 0;
  if (auth)
    FlagClr(&auth->flags, AR_IAUTH_SASL);

  return sendto_iauth(cptr, "A X");
}

/** The server reaped a child process: if it is the program of the current
 * instance, that program is no longer ours to signal.
 * @param[in] child Process that was reaped.
 * @param[in] datum Unused.
 * @param[in] status Its exit status (unused).
 */
static void iauth_child_reaped(pid_t child, void *datum, int status)
{
  if (iauth && iauth->i_pid == child)
    iauth->i_pid = 0;
}

/** Attempt to spawn the process for an IAuth instance.  When to try
 * (again) is the callers' business: iauth_start().
 * @param[in] iauth IAuth descriptor.
 * @return 0 on success, non-zero on failure.
 */
static int iauth_do_spawn(struct IAuth *iauth)
{
  pid_t cpid;
  int s_io[2] = { -1, -1 };
  int s_err[2] = { -1, -1 };
  int res;
  const char *step;

  /* Record time we tried to spawn the iauth process. */
  iauth->started = CurrentTime;

  /* A new child is a new conversation: nothing queued for, or half read
   * from, a program that went away carries over to it. */
  MsgQClear(i_sendQ(iauth));
  IAuthClr(iauth, IAUTH_BLOCKED);
  iauth->i_count = 0;
  iauth->i_errcount = 0;

  /* Attempt to allocate a pair of sockets. */
  if (os_socketpair(s_io)) {
    res = errno;
    step = "create IAuth socketpair";
    s_io[0] = s_io[1] = -1;
    goto failed;
  }

  /* Mark the parent's side of the pair (element 0) as non-blocking. */
  if (!os_set_nonblocking(s_io[0])) {
    res = errno;
    step = "make IAuth socket non-blocking";
    goto failed;
  }

  /* Initialize the socket structure to talk to the child. */
  if (!socket_add(i_socket(iauth), iauth_sock_callback, iauth,
                  SS_CONNECTED, SOCK_EVENT_READABLE, s_io[0])) {
    res = errno;
    step = "register IAuth socket";
    goto failed;
  }

  /* Allocate another pair for stderr. */
  if (os_socketpair(s_err)) {
    res = errno;
    step = "create IAuth stderr";
    s_err[0] = s_err[1] = -1;
    goto failed;
  }

  /* Mark parent side of this pair non-blocking, too. */
  if (!os_set_nonblocking(s_err[0])) {
    res = errno;
    step = "make IAuth stderr non-blocking";
    goto failed;
  }

  /* And set up i_stderr(iauth). */
  if (!socket_add(i_stderr(iauth), iauth_stderr_callback, iauth,
                  SS_CONNECTED, SOCK_EVENT_READABLE, s_err[0])) {
    res = errno;
    step = "register IAuth stderr";
    goto failed;
  }

  /* Attempt to fork a child process. */
  cpid = fork();
  if (cpid < 0) {
    /* Error forking the child, still in parent. */
    res = errno;
    step = "fork IAuth child";
    goto failed;
  }

  if (cpid > 0) {
    /* We are the parent process.  Close the child's sockets. */
    close(s_io[1]);
    close(s_err[1]);
    /* Remember the process, to stop it when this instance is closed;
     * forget it once it is reaped, so a number the kernel has given to
     * another process is never signalled.  Before the first line goes: a
     * write that fails closes the instance (iauth_disconnect()). */
    iauth->i_pid = cpid;
    register_child(cpid, iauth_child_reaped, NULL);
    /* Send our server name (supposedly for proxy checking purposes)
     * and maximum number of connections (for allocation hints).
     * Need to use conf_get_local() since &me may not be fully
     * initialized the first time we run.
     */
    sendto_iauth(NULL, "M %s %d", conf_get_local()->name, MAXCONNECTIONS);
    /* Indicate success (until the child dies). */
    return 0;
  }

  /* We are the child process.
   * Duplicate our end of the socket to stdin, stdout and stderr.
   * Then close all the higher-numbered FDs and exec the process.
   */
  if (dup2(s_io[1], 0) == 0
      && dup2(s_io[1], 1) == 1
      && dup2(s_err[1], 2) == 2) {
    close_connections(0);
    execvp(iauth->i_argv[0], iauth->i_argv);
  }

  /* If we got here, something was seriously wrong (the program is
   * missing or not executable).  _exit(): this is a copy of the server,
   * whose exit handlers and buffers are not the child's to run. */
  _exit(EXIT_FAILURE);

failed:
  /* Say so; the caller schedules the next attempt.  An engine other than
   * epoll may refuse a registration without setting errno. */
  log_write(LS_IAUTH, L_ERROR, 0, "IAuth spawn failed: unable to %s: %s",
            step, res ? strerror(res) : "no error code");
  sendto_opmask_butone(NULL, SNO_AUTH, "IAuth spawn failed: unable to %s: %s",
                       step, res ? strerror(res) : "no error code");

  /* A spawn that fails part-way leaves nothing behind.  Each socket
   * registered so far is deleted while its descriptor is still open, so
   * the engine unregisters that descriptor and not a later owner of the
   * number.  Then the ends that exist are closed, and neither socket keeps
   * a number: i_GetConnected() is false, a rehash spawns afresh, and
   * iauth_disconnect() finds nothing to close.  A refused socket is not
   * active and is not deleted.  The deletes run the sockets' ET_DESTROY
   * callbacks, which must not take this failure for a program that went
   * away (iauth_went_away()): the caller schedules the next attempt.
   * IAUTH_SPAWN_UNDO keeps them from it. */
  IAuthSet(iauth, IAUTH_SPAWN_UNDO);
  if (s_active(i_stderr(iauth)))
    socket_del(i_stderr(iauth));
  if (s_active(i_socket(iauth)))
    socket_del(i_socket(iauth));
  IAuthClr(iauth, IAUTH_SPAWN_UNDO);
  if (s_err[1] >= 0)
    close(s_err[1]);
  if (s_err[0] >= 0)
    close(s_err[0]);
  if (s_io[1] >= 0)
    close(s_io[1]);
  if (s_io[0] >= 0)
    close(s_io[0]);
  s_fd(i_stderr(iauth)) = -1;
  s_fd(i_socket(iauth)) = -1;
  return res ? res : -1;          /* a failure, even without an errno */
}

static void iauth_respawn_callback(struct Event *ev);

/** Arm the respawn timer of \a iauth for \a delay (non-zero) seconds,
 * replacing whatever it was waiting for.  Safe inside the timer's own
 * callback, where timer_chg() re-adds it after the callback returns.
 * @param[in] iauth IAuth descriptor.
 * @param[in] delay Seconds from now.
 */
static void iauth_timer_arm(struct IAuth *iauth, unsigned int delay)
{
  if (t_active(&iauth->i_respawn))
    timer_chg(&iauth->i_respawn, TT_RELATIVE, delay);
  else
    timer_add(timer_init(&iauth->i_respawn), iauth_respawn_callback, iauth,
              TT_RELATIVE, delay);
}

/** Start the program of \a iauth.  When no child could be started the
 * next attempt is scheduled; while a failure streak runs, a new child is
 * watched until it has run long enough to end the streak.
 * @param[in] iauth IAuth descriptor.
 * @return 0 when a child was started, non-zero otherwise.
 */
static int iauth_start(struct IAuth *iauth)
{
  unsigned int delay;
  int res;

  res = iauth_do_spawn(iauth);
  if (res) {
    delay = iauth_respawn_exited(&iauth->i_backoff, 0);
    log_write(LS_IAUTH, L_WARNING, 0, "IAuth program %s not started; "
              "trying again in %u seconds", iauth->i_argv[0], delay);
    sendto_opmask_butone(NULL, SNO_AUTH, "IAuth program %s not started; "
                         "trying again in %u seconds", iauth->i_argv[0],
                         delay);
    iauth_timer_arm(iauth, delay);
  } else if (iauth->i_backoff.failures && i_GetConnected(iauth))
    iauth_timer_arm(iauth, IAUTH_RESPAWN_STABLE);
  /* (Not connected after a start: the first write failed and
   * iauth_went_away() has scheduled the next attempt.) */
  return res;
}

/** The program of \a iauth went away on its own: both its sockets are
 * gone and nothing is closing it.  Start it again -- at once after a good
 * run, otherwise after the backoff delay (iauth_respawn.h).  Until then
 * clients register without IAuth.
 * @param[in] iauth IAuth descriptor.
 */
static void iauth_went_away(struct IAuth *iauth)
{
  long up = (long)(CurrentTime - iauth->started);
  unsigned int delay;

  delay = iauth_respawn_exited(&iauth->i_backoff, CurrentTime - iauth->started);
  if (!delay) {
    log_write(LS_IAUTH, L_WARNING, 0, "IAuth program %s exited after %ld "
              "seconds; restarting it", iauth->i_argv[0], up);
    sendto_opmask_butone(NULL, SNO_AUTH, "IAuth program %s exited after %ld "
                         "seconds; restarting it", iauth->i_argv[0], up);
    iauth_start(iauth);
    return;
  }
  log_write(LS_IAUTH, L_WARNING, 0, "IAuth program %s exited after %ld "
            "seconds (%u in a row); restarting it in %u seconds",
            iauth->i_argv[0], up, iauth->i_backoff.failures, delay);
  sendto_opmask_butone(NULL, SNO_AUTH, "IAuth program %s exited after %ld "
                       "seconds (%u in a row); restarting it in %u seconds",
                       iauth->i_argv[0], up, iauth->i_backoff.failures,
                       delay);
  iauth_timer_arm(iauth, delay);
}

/** Respawn timer of an %IAuth instance: start a program that is due to be
 * started again, or end the failure streak of one that has now run long
 * enough.
 * @param[in] ev Timer event; the IAuth instance is its data.
 */
static void iauth_respawn_callback(struct Event *ev)
{
  struct IAuth *iauth = (struct IAuth *) t_data(ev_timer(ev));
  unsigned int failures;

  if (ev_type(ev) != ET_EXPIRE)
    return;
  if (!i_GetConnected(iauth)) {
    iauth_start(iauth);
    return;
  }
  failures = iauth_respawn_stable(&iauth->i_backoff);
  if (failures) {
    log_write(LS_IAUTH, L_NOTICE, 0, "IAuth program %s recovered: running "
              "for %ld seconds after %u failure%s", iauth->i_argv[0],
              (long)(CurrentTime - iauth->started), failures,
              failures == 1 ? "" : "s");
    sendto_opmask_butone(NULL, SNO_AUTH, "IAuth program %s recovered: "
                         "running for %ld seconds after %u failure%s",
                         iauth->i_argv[0],
                         (long)(CurrentTime - iauth->started), failures,
                         failures == 1 ? "" : "s");
  }
}

/** See if an %IAuth program must be spawned.
 * If a process is already running with the specified options, keep it.
 * Otherwise spawn a new child process to perform the %IAuth function.
 * @param[in] argc Number of parameters to use when starting process.
 * @param[in] argv Array of parameters to start process.
 * @return 0 on failure, 1 on new process, 2 on reuse of existing process.
 */
int auth_spawn(int argc, char *argv[])
{
  int ii;

  if (iauth) {
    int same = 1;

    /* Check that incoming arguments all match pre-existing arguments. */
    for (ii = 0; same && (ii < argc); ++ii) {
      if (NULL == iauth->i_argv[ii]
          || 0 != strcmp(iauth->i_argv[ii], argv[ii]))
        same = 0;
    }
    /* Check that we have no more pre-existing arguments. */
    if (same && iauth->i_argv[ii])
      same = 0;
    /* If they are the same and still connected, clear the "closing" flag and exit. */
    if (same && i_GetConnected(iauth)) {
      Debug((DEBUG_INFO, "Reusing existing IAuth process"));
      IAuthClr(iauth, IAUTH_CLOSING);
      return 2;
    }
    /* Only one program runs: the one being replaced is closed (and freed,
     * which clears the pointer) before the next is spawned, whoever asked
     * for the replacement. */
    IAuthSet(iauth, IAUTH_CLOSING);
    auth_close_unused();
  }

  /* Need to initialize a new connection. */
  iauth = MyCalloc(1, sizeof(*iauth));
  msgq_init(i_sendQ(iauth));
  /* No descriptors yet (0 is someone else's): until a spawn registers
   * them, i_GetConnected() is false and iauth_disconnect() leaves them. */
  s_fd(i_socket(iauth)) = -1;
  s_fd(i_stderr(iauth)) = -1;
  /* Populate iauth's argv array. */
  iauth->i_argv = MyCalloc(argc + 1, sizeof(iauth->i_argv[0]));
  for (ii = 0; ii < argc; ++ii)
    DupString(iauth->i_argv[ii], argv[ii]);
  iauth->i_argv[ii] = NULL;
  iauth->i_argc = argc;
  /* Try to spawn it; when that fails, iauth_start() schedules a retry. */
  if (iauth_start(iauth))
    return 0;
  IAuthClr(iauth, IAUTH_CLOSING);
  return 1;
}

/** The IAuth{} block read so far in this configuration pass.  Only one
 * %IAuth program runs: blocks are collected while the file (and its
 * includes) is parsed and the LAST one is spawned once, by
 * auth_conf_apply(), after the whole configuration is read.  Spawning
 * each block as it was parsed reused the running program for one block,
 * then replaced the pointer to it for the next -- an orphaned process
 * that respawned itself when killed and survived every rehash until a
 * restart. */
static int conf_iauth_argc;
static char **conf_iauth_argv;
static int conf_iauth_toplevel;   /**< recorded block came from ircd.conf itself */
/** Non-zero when the configuration is only being checked (ircd -k). */
static int conf_check_only;

/** Depth of the configuration include stack (ircd_lexer.l); 0 while the
 * top-level file is being read. */
extern int include_stack_ptr;

static void auth_conf_free(void)
{
  int ii;

  for (ii = 0; ii < conf_iauth_argc; ++ii)
    MyFree(conf_iauth_argv[ii]);
  MyFree(conf_iauth_argv);
  conf_iauth_argv = NULL;
  conf_iauth_argc = 0;
  conf_iauth_toplevel = 0;
}

/** Record \a argv as the program to run, replacing any earlier record.
 * @param[in] argc Number of program arguments.
 * @param[in] argv Program arguments (copied).
 */
static void auth_conf_record(int argc, char *argv[])
{
  int ii;

  auth_conf_free();
  if (argc <= 0)
    return;
  conf_iauth_argv = MyCalloc(argc + 1, sizeof(conf_iauth_argv[0]));
  for (ii = 0; ii < argc; ++ii)
    DupString(conf_iauth_argv[ii], argv[ii]);
  conf_iauth_argc = argc;
}

/** Spawn the recorded program, or keep the running one when its arguments
 * are unchanged, and forget the record.
 * @return As auth_spawn(); 2 when nothing is recorded.
 */
static int auth_spawn_recorded(void)
{
  int res = 2;

  if (conf_iauth_argv)
    res = auth_spawn(conf_iauth_argc, conf_iauth_argv);
  auth_conf_free();
  return res;
}

/** This process only checks the configuration (ircd -k): an IAuth{} block
 * is read and checked as usual, but no program is started. */
void auth_conf_check_only(void)
{
  conf_check_only = 1;
}

/** Start a configuration pass: forget any IAuth{} block from the last. */
void auth_conf_begin(void)
{
  auth_conf_free();
}

/** Record an IAuth{} block.  A block in the top-level configuration file
 * always wins over one from an included file (e.g. a network-wide synced
 * include), whether it stands before or after the include line; among
 * blocks of the same kind the last one read wins.  The configuration is
 * read in the order it is written: an included file where its include
 * directive stands, and the rest of that line after the included file.
 * @param[in] argc Number of program arguments.
 * @param[in] argv Program arguments (copied).
 */
void auth_conf_iauth(int argc, char *argv[])
{
  int toplevel = (include_stack_ptr == 0);

  if (conf_iauth_argv) {
    if (conf_iauth_toplevel && !toplevel) {
      log_write(LS_CONFIG, L_WARNING, 0, "IAuth: ignoring an IAuth block "
                "in an included file; the one in the main file is used");
      return;
    }
    log_write(LS_CONFIG, L_WARNING, 0, "IAuth: more than one IAuth block; "
              "using %s (%s)", toplevel ? "the one in the main file"
              : "the last one", argc > 0 ? argv[0] : "");
    sendto_opmask_butone(0, SNO_OLDSNO, "IAuth: more than one IAuth block; "
                         "using %s", toplevel ? "the one in the main file"
                         : "the last one");
  }
  auth_conf_record(argc, argv);
  conf_iauth_toplevel = toplevel;
}

/** End of a configuration pass: spawn the recorded program, or keep the
 * running one when its arguments are unchanged.  With no IAuth{} block,
 * the running program stays marked closing and auth_close_unused() ends it.
 *
 * A pass that reported a configuration error (yyerror(): a syntax error,
 * a refused block, an include that could not be read) changes nothing
 * here: the error may have swallowed the IAuth{} block, and without a
 * program clients are admitted unchecked whatever its policy said.  The
 * running program (or none) stays as it was until a pass parses cleanly.
 * A configuration check (ircd -k, auth_conf_check_only()) starts nothing. */
void auth_conf_apply(void)
{
  if (conf_get_error_flag()) {
    if (iauth || conf_iauth_argv) {
      const char *what = iauth ? iauth->i_argv[0] : "none";
      const char *state = !iauth ? "" : i_GetConnected(iauth) ? ", running"
        : ", not running";

      if (iauth)
        IAuthClr(iauth, IAUTH_CLOSING);
      /* LS_CONFIG also tells SNO_OLDSNO operators. */
      log_write(LS_CONFIG, L_WARNING, 0, "IAuth: the configuration has "
                "errors; IAuth is left as it was (program: %s%s)", what,
                state);
    }
    auth_conf_free();
    return;
  }
  if (conf_check_only) {
    auth_conf_free();
    return;
  }
  auth_spawn_recorded();
}

/** Restart the %IAuth program ("REHASH a").  The running program is
 * closed -- the clients it was still checking are held, as when an IAuth
 * program goes away, and handed to the new one -- and the same program is
 * started again by the path a configuration pass takes, so exactly one
 * runs afterwards.
 * @return 0 on failure, 1 on success, 2 on no IAuth program.
 */
int auth_restart(void)
{
  if (!iauth)
    return 2;
  /* Recorded as a copy: the instance holding the arguments is freed
   * before the new one is spawned. */
  auth_conf_record(iauth->i_argc, iauth->i_argv);
  IAuthSet(iauth, IAUTH_CLOSING);
  auth_close_unused();
  return auth_spawn_recorded();
}

/** Mark all %IAuth connections as closing. */
void auth_mark_closing(void)
{
  if (iauth)
    IAuthSet(iauth, IAUTH_CLOSING);
}

/** Complete disconnection of an %IAuth connection.
 * @param[in] iauth %Connection to fully close.
 */
static void iauth_disconnect(struct IAuth *iauth)
{
  int ii;
  int held = 0, held_req = 0;
  int sasl = 0;
  int announced, policy_r;
  struct Client *cli;
  struct AuthRequest *auth;
  pid_t pid;

  if (iauth == NULL)
    return;

  /* The program being let go, and its policy, taken before the sockets
   * close: a respawn from their teardown (below) records its own child in
   * i_pid.  R counts while its circuit breaker has not bypassed it. */
  pid = iauth->i_pid;
  iauth->i_pid = 0;
  announced = IAuthHas(iauth, IAUTH_ANNOUNCED);
  policy_r = iauth_held_policy_r(IAuthHas(iauth, IAUTH_REQUIRED),
                                 iauth->i_circuit_open);

  /* Close both sockets.  A socket_del() can respawn IAuth: when the other
   * socket is no longer active and we are not closing, the ET_DESTROY
   * callback calls iauth_went_away(), which after a good run spawns the
   * program at once: that registers this same Socket again, with the new
   * child's descriptor, before socket_del() returns
   * (outside the socket's own callbacks the destroy is not deferred).  So
   * clear s_fd only if the socket still reads as deleted (GEN_DESTROY).
   * Comparing numbers cannot tell: socketpair() reuses the number just
   * closed. */
  if (s_fd(i_stderr(iauth)) != -1) {
    close(s_fd(i_stderr(iauth)));
    socket_del(i_stderr(iauth));
    if (i_stderr(iauth)->s_header.gh_flags & GEN_DESTROY)
      s_fd(i_stderr(iauth)) = -1;
  }

  if (s_fd(i_socket(iauth)) != -1) {
    close(s_fd(i_socket(iauth)));
    socket_del(i_socket(iauth));
    if (i_socket(iauth)->s_header.gh_flags & GEN_DESTROY)
      s_fd(i_socket(iauth)) = -1;
  }

  /* Closing its sockets tells the program to exit; one that does not
   * read them (or ignores end of file) is told with SIGTERM, so that a
   * program replaced or removed never stays running beside the next one.
   * A program that went away on its own is a zombie here, or already
   * reaped (pid 0): the signal reaches nothing else. */
  if (pid > 0)
    kill(pid, SIGTERM);

  /* Hold the clients this instance was still checking: nothing can
   * answer for them now.  A held client does not register; what it would
   * be told is kept, not sent (sendto_iauth()), and its fate is decided by
   * its owed check from the event loop (auth_recheck_later(),
   * iauth_held_decide()), once it is known whether a new instance took
   * this one's place -- one started in this same step (REHASH a, a changed
   * program, a restart at once after a good run) is running by then and
   * the client is handed to it.  With none, a client whose check was
   * required is refused and any other released (iauth_held.h).  Required
   * is this instance's announced policy (R, unless its circuit breaker had
   * it bypassed); an instance that went away before announcing one leaves
   * each client as required as it was (one handed to it keeps the departed
   * one's).  Nothing is decided here: this is reached from inside a
   * client's own registration step (a write that fails in sendto_iauth(),
   * e.g. of its U line or its T line), from a client's exit (its D line,
   * sent by close_connection()), from a rehash, while IAuth's own lines are
   * parsed and while held clients are handed over, and registering or
   * exiting a client there -- the one whose step is running, or another
   * one -- frees it under its caller.
   * A SASL exchange with the program can never be answered now: it fails
   * at once (904; the client may start another), and the registration of a
   * client that is not held is owed a check the same way (the exchange no
   * longer holds it). */
  for (ii = 0; ii <= HighestFd; ii++) {
    if (!(cli = LocalClientArray[ii]) || !(auth = cli_auth(cli)))
      continue;
    if (FlagHas(&auth->flags, AR_IAUTH_SASL) && auth_iauth_sasl_fail(cli)) {
      auth_recheck_later(auth);
      sasl++;
    }
    if (FlagHas(&auth->flags, AR_IAUTH_PENDING)) {
      FlagClr(&auth->flags, AR_IAUTH_PENDING);
      FlagSet(&auth->flags, AR_IAUTH_HELD);
      if (iauth_held_required(announced, policy_r,
                              FlagHas(&auth->flags, AR_IAUTH_HELD_REQ))) {
        FlagSet(&auth->flags, AR_IAUTH_HELD_REQ);
        held_req++;
      } else
        FlagClr(&auth->flags, AR_IAUTH_HELD_REQ);
      /* Handed over in the decision pass running now, and held again
       * before it ended: it is decided again, not counted as handed. */
      if (auth->handed_pass && auth->handed_pass == iauth_held_pass
          && iauth_held_handed > 0)
        iauth_held_handed--;
      auth->handed_pass = 0;
      auth_recheck_later(auth);
      held++;
    }
  }

  if (held > 0) {
    log_write(LS_IAUTH, L_NOTICE, 0, "IAuth disconnected: holding %d "
              "pending client(s) (%d required)", held, held_req);
    sendto_opmask_butone(NULL, SNO_AUTH, "IAuth disconnected: holding %d "
                         "pending client(s) (%d required)", held, held_req);
  }
  if (sasl > 0) {
    log_write(LS_IAUTH, L_NOTICE, 0, "IAuth disconnected: failed %d SASL "
              "exchange(s)", sasl);
    sendto_opmask_butone(NULL, SNO_AUTH,
                         "IAuth disconnected: failed %d SASL exchange(s)",
                         sasl);
  }
}

/** Close all %IAuth connections marked as closing. */
void auth_close_unused(void)
{
  if (IAuthHas(iauth, IAUTH_CLOSING)) {
    int ii;
    struct SLink *node, *next;

    iauth_disconnect(iauth);

    /* No retry or streak watch outlives the instance; nor does output
     * queued for its program. */
    if (t_active(&iauth->i_respawn))
      timer_del(&iauth->i_respawn);
    MsgQClear(i_sendQ(iauth));

    /* Free version string */
    MyFree(iauth->i_version);
    iauth->i_version = NULL;

    /* Free config list */
    for (node = iauth->i_config; node; node = next) {
      next = node->next;
      MyFree(node->value.cp);
      free_link(node);
    }
    iauth->i_config = NULL;

    /* Free stats list */
    for (node = iauth->i_stats; node; node = next) {
      next = node->next;
      MyFree(node->value.cp);
      free_link(node);
    }
    iauth->i_stats = NULL;

    /* Free argv */
    if (iauth->i_argv) {
      for (ii = 0; iauth->i_argv[ii]; ++ii)
        MyFree(iauth->i_argv[ii]);
      MyFree(iauth->i_argv);
    }
    MyFree(iauth);
  }
}

/** Send queued output to \a iauth.
 * @param[in] iauth Writable connection with queued data.
 */
static void iauth_write(struct IAuth *iauth)
{
  unsigned int bytes_tried, bytes_sent;
  IOResult iores;

  if (IAuthHas(iauth, IAUTH_BLOCKED))
    return;
  while (MsgQLength(i_sendQ(iauth)) > 0) {
    iores = os_sendv_nonb(s_fd(i_socket(iauth)), i_sendQ(iauth), &bytes_tried, &bytes_sent);
    switch (iores) {
    case IO_SUCCESS:
      msgq_delete(i_sendQ(iauth), bytes_sent);
      iauth->i_sendB += bytes_sent;
      if (bytes_tried == bytes_sent)
        break;
      /* If bytes_sent < bytes_tried, fall through to IO_BLOCKED. */
    case IO_BLOCKED:
      IAuthSet(iauth, IAUTH_BLOCKED);
      socket_events(i_socket(iauth), SOCK_ACTION_ADD | SOCK_EVENT_WRITABLE);
      return;
    case IO_FAILURE:
      iauth_disconnect(iauth);
      return;
    }
  }
  /* We were able to flush all events, so remove notification. */
  socket_events(i_socket(iauth), SOCK_ACTION_DEL | SOCK_EVENT_WRITABLE);
}

/** Whether a line told to IAuth about a client is kept for a later
 * instance (iauth_hand_over()).  A SASL exchange (A, a) cannot be resumed
 * on another instance, T ends the wait, D is sent when the client is
 * gone, and E answers a line of the departed instance's that the next one
 * never sent; everything else is part of the picture an instance builds.
 * @param[in] cmd The line's command letter.
 * @return Non-zero if the line is kept.
 */
static int iauth_said_kept(char cmd)
{
  return cmd != 'A' && cmd != 'a' && cmd != 'T' && cmd != 'D' && cmd != 'E';
}

/** Overwrite a line that may carry a password (P, W, w) with zeroes, in
 * a way the compiler may not drop as a store to memory about to go away.
 * @param[in] text Buffer to wipe.
 * @param[in] len Number of bytes to wipe.
 */
static void iauth_line_wipe(char *text, size_t len)
{
  volatile char *p = text;

  while (len--)
    *p++ = 0;
}

/** Forget one kept line, wiping it first (P, W and w carry a password).
 * @param[in] said Line to free.
 */
static void iauth_said_free_one(struct IAuthSaid *said)
{
  iauth_line_wipe(said->text, strlen(said->text));
  MyFree(said);
}

/** Forget every line kept for \a auth.
 * @param[in] auth Auth request.
 */
static void iauth_said_free(struct AuthRequest *auth)
{
  struct IAuthSaid *said;

  while ((said = auth->iauth_said)) {
    auth->iauth_said = said->next;
    iauth_said_free_one(said);
  }
}

/** Keep a line IAuth is told about a client, for a later instance.  A line
 * replaces any earlier one of the same command, which a later one of the
 * same kind supersedes (a new nick, password or user line), and goes
 * last: an instance is told the latest of each kind in the order they
 * were last told, and what is kept stays bounded however often a client
 * repeats a command.
 * @param[in] auth Auth request of the client.
 * @param[in] line The line, without the client id.
 * @param[in] untold Non-zero when the current instance is not told it now
 *   (the policy that decides is not known yet: iauth_said_flush()).
 */
static void iauth_said_record(struct AuthRequest *auth, const char *line,
                              int untold)
{
  struct IAuthSaid **pp, *said;
  size_t len;

  if (!iauth_said_kept(line[0]))
    return;
  for (pp = &auth->iauth_said; (said = *pp); ) {
    if (said->text[0] == line[0]) {
      *pp = said->next;
      iauth_said_free_one(said);
    } else
      pp = &said->next;
  }
  len = strlen(line);
  said = (struct IAuthSaid *) MyMalloc(sizeof(*said) + len);
  said->next = NULL;
  said->untold = untold ? 1 : 0;
  memcpy(said->text, line, len + 1);
  *pp = said;
}

/** Whether a line told about a client is told only under a policy option
 * (H, n, u: U; U: U or A; P: A; F: F; R: r; w: w).  Such a line is kept
 * untold while the policy is not known.  Every other kept line (C, N, d,
 * and the untrusted W, whose caller decides by the policy it sees) is
 * told at once.
 * @param[in] cmd The line's command letter.
 * @return Non-zero if the line is told only under a policy option.
 */
static int iauth_line_gated(char cmd)
{
  switch (cmd) {
  case 'H': case 'n': case 'u': case 'U': case 'P': case 'F': case 'R':
  case 'w':
    return 1;
  }
  return 0;
}

/** The form of a kept policy line that the current instance's announced
 * policy asks for.  U is always kept in the full form (U option, the
 * username as cleaned); a policy with A but not U is told the short form,
 * "U <USER argument as given>" -- the same line a client checked under
 * that policy is told at once (auth_set_user()).
 * @param[in] auth Auth request of the client.
 * @param[in] text The kept line.
 * @param[out] buf Room for the short form.
 * @param[in] len Size of \a buf.
 * @return The line to tell, or NULL if the policy does not ask for it.
 */
static const char *iauth_line_asked(struct AuthRequest *auth,
                                    const char *text, char *buf, size_t len)
{
  size_t n;

  switch (text[0]) {
  case 'H': case 'n': case 'u':
    return IAuthHas(iauth, IAUTH_UNDERNET) ? text : NULL;
  case 'U':
    if (IAuthHas(iauth, IAUTH_UNDERNET))
      return text;
    if (!IAuthHas(iauth, IAUTH_ADDLINFO))
      return NULL;
    if (auth->iauth_user_arg) {
      ircd_snprintf(0, buf, len, "U %s", auth->iauth_user_arg);
      return buf;
    }
    /* (A kept U always has its argument: auth_set_user().) */
    n = 2 + strcspn(text + 2, " ");
    if (n >= len)
      n = len - 1;
    memcpy(buf, text, n);
    buf[n] = '\0';
    return buf;
  case 'P':
    return IAuthHas(iauth, IAUTH_ADDLINFO) ? text : NULL;
  case 'F':
    return IAuthHas(iauth, IAUTH_SSLFP) ? text : NULL;
  case 'R':
    return IAuthHas(iauth, IAUTH_ACCOUNT) ? text : NULL;
  case 'w':
    return IAuthHas(iauth, IAUTH_WEBIRC) ? text : NULL;
  }
  return text;
}

/** Tell the current (running) %IAuth instance what it has not been told
 * of a client it is checking, in the order kept: a line that is not a
 * policy line at once; a policy line once the instance has announced its
 * policy -- in the form it asks for, or forgotten if it does not ask for
 * it -- and until then kept untold.  A client that hurried before the
 * policy was known gets the extra wait W gives then.  A write that fails
 * takes the instance away (iauth_disconnect()), which holds the client
 * again with every line kept: nothing of the client may be relied on
 * after this returns but its auth request.
 * @param[in] cli Client pending on the current instance.
 * @param[in] auth Its auth request.
 */
static void iauth_said_flush(struct Client *cli, struct AuthRequest *auth)
{
  struct IAuthSaid **pp, *said;
  struct MsgBuf *mb;
  const char *text;
  char buf[BUFSIZE];
  int announced = IAuthHas(iauth, IAUTH_ANNOUNCED);
  int queued = 0;

  if (announced && FlagHas(&auth->flags, AR_IAUTH_HURRY_LATE)) {
    FlagClr(&auth->flags, AR_IAUTH_HURRY_LATE);
    if (IAuthHas(iauth, IAUTH_EXTRAWAIT))
      cli_firsttime(cli) = CurrentTime;
  }
  for (pp = &auth->iauth_said; (said = *pp); ) {
    if (!said->untold) {
      pp = &said->next;
      continue;
    }
    text = said->text;
    if (iauth_line_gated(text[0])) {
      if (!announced) {
        pp = &said->next;
        continue;
      }
      if (!(text = iauth_line_asked(auth, said->text, buf, sizeof(buf)))) {
        *pp = said->next;
        iauth_said_free_one(said);
        continue;
      }
    }
    mb = msgq_make(NULL, "%d %s", cli_fd(cli), text);
    ++iauth->i_sendM;
    msgq_add(i_sendQ(iauth), mb, 0);
    msgq_clean(mb);
    said->untold = 0;
    queued++;
    pp = &said->next;
  }
  if (queued)
    iauth_write(iauth);
}

/** Hand a held client to the running %IAuth instance: introduce it again
 * with every line the departed instance was told (iauth_said_record()),
 * in the order kept -- the policy lines once the new instance's policy
 * asks for them (iauth_said_flush()) -- and make it pending on it.  If the new
 * instance goes away while it is told, iauth_disconnect() holds the
 * client again (and its owed check decides it again).
 * @param[in] cli Held client.
 * @param[in] auth Its auth request.
 * @return Non-zero if handed over; zero if nothing introduces it (no C
 *   line was kept), and it cannot be.
 */
static int iauth_hand_over(struct Client *cli, struct AuthRequest *auth)
{
  struct IAuthSaid *said;

  if (!auth->iauth_said || auth->iauth_said->text[0] != 'C')
    return 0;
  FlagClr(&auth->flags, AR_IAUTH_HELD);
  /* The new instance judges afresh: a tentative accept (d) was the
   * departed one's. */
  FlagClr(&auth->flags, AR_IAUTH_SOFT_DONE);
  FlagSet(&auth->flags, AR_IAUTH_PENDING);
  auth->handed_pass = iauth_held_pass;
  iauth_held_handed++;
  /* Nothing has been told to this instance: the lines that are not policy
   * lines go at once (C first), the policy lines when its policy asks. */
  for (said = auth->iauth_said; said; said = said->next)
    said->untold = 1;
  iauth_said_flush(cli, auth);
  return 1;
}

/** Decide a client an %IAuth instance was still checking when it went away
 * (#AR_IAUTH_HELD), now that it is known whether another instance took its
 * place (iauth_held.h): it is handed to a running instance; with none, it
 * is refused when its check was required, and otherwise released -- it
 * continues as a client that never had IAuth, and registers if nothing
 * else holds it.  Its owed check (auth_recheck_callback()) calls this,
 * from the event loop, outside whatever closed the instance.
 * @param[in] auth Auth request of a held client.
 */
static void iauth_held_decide(struct AuthRequest *auth)
{
  struct Client *cli = auth->client;

  if (i_GetConnected(iauth) && !IAuthHas(iauth, IAUTH_CLOSING)
      && iauth_hand_over(cli, auth))
    return;
  FlagClr(&auth->flags, AR_IAUTH_HELD);
  if (IAUTH_HELD_REFUSE ==
      iauth_held_fate(0, FlagHas(&auth->flags, AR_IAUTH_HELD_REQ),
                      FlagHas(&auth->flags, AR_IAUTH_SOFT_DONE))) {
    iauth_held_refused++;
    ++ServerStats->is_ref;
    sendheader(cli, REPORT_FAIL_IAUTH);
    exit_client_msg(cli, cli, &me, "Authorization Unavailable");
  } else {
    iauth_held_released++;
    check_auth_finished(auth);
  }
}

/** Tell interested operators what the decisions of the pass that has just
 * ended did with the held clients, and start the next pass. */
static void iauth_held_report(void)
{
  if (iauth_held_handed || iauth_held_refused || iauth_held_released) {
    log_write(LS_IAUTH, L_NOTICE, 0, "IAuth: of the clients held when an "
              "instance went away, %d handed to the new instance, %d "
              "refused (IAuth required), %d released", iauth_held_handed,
              iauth_held_refused, iauth_held_released);
    sendto_opmask_butone(NULL, SNO_AUTH, "IAuth: of the clients held when "
                         "an instance went away, %d handed to the new "
                         "instance, %d refused (IAuth required), %d "
                         "released", iauth_held_handed, iauth_held_refused,
                         iauth_held_released);
  }
  iauth_held_handed = iauth_held_refused = iauth_held_released = 0;
  if (++iauth_held_pass == 0)
    iauth_held_pass = 1;
}

/** Send a message to iauth.
 * @param[in] cptr Optional client context for message.
 * @param[in] format Format string for message.
 * @return Non-zero on successful send or buffering, zero on failure.
 */
static int sendto_iauth(struct Client *cptr, const char *format, ...)
{
  struct AuthRequest *auth = cptr ? cli_auth(cptr) : NULL;
  struct VarData vd;
  struct MsgBuf *mb;
  char line[BUFSIZE];
  va_list vl;

  /* A held client is between instances: what it would be told is kept for
   * the one it is handed to, and nothing is sent.  A line that is not kept
   * (a SASL exchange, which cannot be resumed; T; E) is refused, as when no
   * instance runs.  Its D (it is gone) is not about the check. */
  if (auth && (format[0] != 'D') && FlagHas(&auth->flags, AR_IAUTH_HELD)) {
    if (!iauth_said_kept(format[0]))
      return 0;
    va_start(vl, format);
    ircd_vsnprintf(0, line, sizeof(line), format, vl);
    va_end(vl);
    iauth_said_record(auth, line, 1);
    iauth_line_wipe(line, sizeof(line));
    return 1;
  }
  /* Do not send requests when we have no iauth. */
  if (!i_GetConnected(iauth))
    return 0;
  /* Do not send for clients in the NORMAL state. */
  if (cptr
      && (format[0] != 'D')
      && (!auth || !FlagHas(&auth->flags, AR_IAUTH_PENDING)))
    return 0;

  /* Build the message buffer, keeping a client's line for a later
   * instance. */
  if (0 == cptr) {
    vd.vd_format = format;
    va_start(vd.vd_args, format);
    mb = msgq_make(NULL, "-1 %v", &vd);
    va_end(vd.vd_args);
  } else {
    va_start(vl, format);
    ircd_vsnprintf(0, line, sizeof(line), format, vl);
    va_end(vl);
    /* A policy line built before the instance announced its policy is
     * kept untold, and told or forgotten when it does
     * (iauth_cmd_policy(), iauth_said_flush()). */
    if (auth && (format[0] != 'D') && iauth_line_gated(line[0])
        && !IAuthHas(iauth, IAUTH_ANNOUNCED)) {
      iauth_said_record(auth, line, 1);
      iauth_line_wipe(line, sizeof(line));
      return 1;
    }
    if (auth && (format[0] != 'D') && !iauth_unkept)
      iauth_said_record(auth, line, 0);
    mb = msgq_make(NULL, "%d %s", cli_fd(cptr), line);
    iauth_line_wipe(line, sizeof(line));
  }

  /* Tack it onto the iauth sendq and try to write it. */
  ++iauth->i_sendM;
  msgq_add(i_sendQ(iauth), mb, 0);
  msgq_clean(mb);
  iauth_write(iauth);
  return 1;
}

/** Send text to interested operators (SNO_AUTH server notice).
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Text to send.
 * @return Zero.
 */
static int iauth_cmd_snotice(struct IAuth *iauth, struct Client *cli,
			     int parc, char **params)
{
  sendto_opmask_butone(NULL, SNO_AUTH, "%s", params[0]);
  return 0;
}

/** Set the debug level for the session.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params String starting with an integer.
 * @return Zero.
 */
static int iauth_cmd_debuglevel(struct IAuth *iauth, struct Client *cli,
				int parc, char **params)
{
  int new_level = 0;

  if (parc > 0 && params[0]) {
    char *endptr;
    long val;
    errno = 0;
    val = strtol(params[0], &endptr, 10);
    /* Accept the value if it parsed successfully and fits in int range */
    if (errno != ERANGE && endptr != params[0] && val >= 0 && val <= INT_MAX)
      new_level = (int)val;
  }
  if (i_debug(iauth) > 0 || new_level > 0) {
    /* The "ia_dbg" name is borrowed from (IRCnet) ircd. */
    sendto_opmask_butone(NULL, SNO_AUTH, "ia_dbg = %d", new_level);
  }
  i_debug(iauth) = new_level;
  return 0;
}

/** Set policy options for the session.
 * Old policy is forgotten, and any of the following characters in \a
 * params enable the corresponding policy:
 * \li A IAUTH_ADDLINFO
 * \li R IAUTH_REQUIRED
 * \li T IAUTH_TIMEOUT
 * \li W IAUTH_EXTRAWAIT
 * \li U IAUTH_UNDERNET
 *
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Zero or more policy options.
 * @return Zero.
 */
static int iauth_cmd_policy(struct IAuth *iauth, struct Client *cli,
			    int parc, char **params)
{
  enum IAuthFlag flag;
  struct AuthRequest *auth;
  char *p;
  int ii;

  /* Erase old policy first. */
  for (flag = IAUTH_FIRST_OPTION; flag < IAUTH_LAST_FLAG; ++flag)
    IAuthClr(iauth, flag);
  IAuthSet(iauth, IAUTH_ANNOUNCED);

  if (parc > 0) /* only try to parse if we were given a policy string */
    /* Parse new policy set. */
    for (p = params[0]; *p; p++) switch (*p) {
    case 'A': IAuthSet(iauth, IAUTH_ADDLINFO); break;
    case 'R': IAuthSet(iauth, IAUTH_REQUIRED); break;
    case 'T': IAuthSet(iauth, IAUTH_TIMEOUT); break;
    case 'W': IAuthSet(iauth, IAUTH_EXTRAWAIT); break;
    case 'U': IAuthSet(iauth, IAUTH_UNDERNET); break;
    case 'w': IAuthSet(iauth, IAUTH_WEBIRC); break;
    case 'F': IAuthSet(iauth, IAUTH_SSLFP); break;
    case 'r': IAuthSet(iauth, IAUTH_ACCOUNT); break;
    case 'e': IAuthSet(iauth, IAUTH_EVENTS); break;
    case 'S': IAuthSet(iauth, IAUTH_SASL); break;
    }

  /* A policy without S: IAuth does not handle SASL, and the mechanism
   * list it gave no longer counts (get_sasl_mechanisms() reads IAuth's
   * list only while it does).  With S and a list this instance gave
   * before (it dropped S and takes it again), that list counts again.
   * Either way tell clients what that changed in what CAP LS says of
   * sasl.  With S and no list yet (a program just started), its mechanism
   * list (its W line) is what tells: until it comes the program offers
   * nothing, and telling now would take sasl away only to give it back. */
  if (!IAuthHas(iauth, IAUTH_SASL))
    sasl_tell_now("IAuth policy without SASL");
  else if (iauth->i_sasl_mechs[0])
    sasl_tell_now("IAuth policy with SASL");

  /* Optionally notify operators. */
  if (i_debug(iauth) > 0)
    sendto_opmask_butone(NULL, SNO_AUTH, "iauth options: %s",
                         parc > 0 ? params[0] : "");

  /* The policy is known now: each client this instance is checking is
   * told what was kept for it untold until now, if the policy asks for it
   * (the rest is forgotten), in the order kept.  A write that fails takes
   * the instance away and holds its clients (iauth_disconnect()): the walk
   * ends there, and they are decided from the event loop.  A later O finds
   * nothing untold. */
  for (ii = 0; ii <= HighestFd && i_GetConnected(iauth); ii++) {
    if (!(cli = LocalClientArray[ii]) || !(auth = cli_auth(cli))
        || !FlagHas(&auth->flags, AR_IAUTH_PENDING))
      continue;
    iauth_said_flush(cli, auth);
  }
  return 0;
}

/** Set the iauth program version number.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Version number or name.
 * @return Zero.
 */
static int iauth_cmd_version(struct IAuth *iauth, struct Client *cli,
			     int parc, char **params)
{
  MyFree(iauth->i_version);
  DupString(iauth->i_version, parc > 0 ? params[0] : "<NONE>");
  sendto_opmask_butone(NULL, SNO_AUTH, "iauth version %s running.",
		       iauth->i_version);
  return 0;
}

/** Paste a parameter list together into a single string.
 * @param[in] parc Number of parameters.
 * @param[in] params Parameter list to paste together.
 * @return Pasted parameter list.
 */
static char *paste_params(int parc, char **params)
{
  char *str, *tmp;
  int len = 0, lengths[MAXPARA], i;

  /* Compute the length... */
  for (i = 0; i < parc; i++)
    len += lengths[i] = strlen(params[i]);

  /* Allocate memory, accounting for string lengths, spaces (parc - 1), a
   * sentinel, and the trailing \0
   */
  str = MyMalloc(len + parc + 1);

  /* Build the pasted string */
  for (tmp = str, i = 0; i < parc; i++) {
    if (i) /* add space separator... */
      *(tmp++) = ' ';
    if (i == parc - 1) /* add colon sentinel */
      *(tmp++) = ':';

    /* Copy string component... */
    memcpy(tmp, params[i], lengths[i]);
    tmp += lengths[i]; /* move to end of string */
  }

  /* terminate the string... */
  *tmp = '\0';

  return str; /* return the pasted string */
}

/** Clear cached iauth configuration information.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (0).
 * @param[in] params Parameter list (ignored).
 * @return Zero.
 */
static int iauth_cmd_newconfig(struct IAuth *iauth, struct Client *cli,
			       int parc, char **params)
{
  struct SLink *head;
  struct SLink *next;

  head = iauth->i_config;
  iauth->i_config = NULL;
  iauth->i_config_tail = NULL;
  iauth->i_config_count = 0;
  for (; head; head = next) {
    next = head->next;
    MyFree(head->value.cp);
    free_link(head);
  }
  sendto_opmask_butone(NULL, SNO_AUTH, "New iauth configuration.");
  return 0;
}

/** Append iauth configuration information.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Description of configuration element.
 * @return Zero.
 */
static int iauth_cmd_config(struct IAuth *iauth, struct Client *cli,
			    int parc, char **params)
{
  struct SLink *node;

  /* Enforce limit to prevent DoS from misbehaving IAuth */
  if (iauth->i_config_count >= IAUTH_LIST_MAX) {
    log_write(LS_IAUTH, L_WARNING, 0,
              "IAuth config list limit reached (%u entries)", IAUTH_LIST_MAX);
    return 0;
  }

  node = make_link();
  node->value.cp = paste_params(parc, params);
  node->next = 0; /* must be explicitly cleared */

  /* Use tail pointer for O(1) append */
  if (iauth->i_config_tail) {
    iauth->i_config_tail->next = node;
  } else {
    iauth->i_config = node;
  }
  iauth->i_config_tail = node;
  iauth->i_config_count++;
  return 0;
}

/** Clear cached iauth configuration information.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (0).
 * @param[in] params Parameter list (ignored).
 * @return Zero.
 */
static int iauth_cmd_newstats(struct IAuth *iauth, struct Client *cli,
			      int parc, char **params)
{
  struct SLink *head;
  struct SLink *next;

  head = iauth->i_stats;
  iauth->i_stats = NULL;
  iauth->i_stats_tail = NULL;
  iauth->i_stats_count = 0;
  for (; head; head = next) {
    next = head->next;
    MyFree(head->value.cp);
    free_link(head);
  }
  sendto_opmask_butone(NULL, SNO_AUTH, "New iauth statistics.");
  return 0;
}

/** Append iauth statistics information.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Statistics element.
 * @return Zero.
 */
static int iauth_cmd_stats(struct IAuth *iauth, struct Client *cli,
			   int parc, char **params)
{
  struct SLink *node;

  /* Enforce limit to prevent DoS from misbehaving IAuth */
  if (iauth->i_stats_count >= IAUTH_LIST_MAX) {
    log_write(LS_IAUTH, L_WARNING, 0,
              "IAuth stats list limit reached (%u entries)", IAUTH_LIST_MAX);
    return 0;
  }

  node = make_link();
  node->value.cp = paste_params(parc, params);
  node->next = 0; /* must be explicitly cleared */

  /* Use tail pointer for O(1) append */
  if (iauth->i_stats_tail) {
    iauth->i_stats_tail->next = node;
  } else {
    iauth->i_stats = node;
  }
  iauth->i_stats_tail = node;
  iauth->i_stats_count++;
  return 0;
}

/** Set client's username to a trusted string even if it breaks the rules.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Forced username.
 * @return One.
 */
static int iauth_cmd_username_forced(struct IAuth *iauth, struct Client *cli,
				     int parc, char **params)
{
  assert(cli_auth(cli) != NULL);
  FlagClr(&cli_auth(cli)->flags, AR_AUTH_PENDING);
  if (!EmptyString(params[0])) {
    /* Log forced username change for audit trail. */
    log_write(LS_IAUTH, L_INFO, 0,
              "IAuth forced username for %s: %s",
              cli_sock_ip(cli), params[0]);
    ircd_strncpy(cli_username(cli), params[0], USERLEN + 1);
    SetGotId(cli);
    FlagSet(&cli_auth(cli)->flags, AR_IAUTH_USERNAME);
    FlagSet(&cli_auth(cli)->flags, AR_IAUTH_FUSERNAME);
  }
  return 1;
}

/** Set client's username to a trusted string.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Trusted username.
 * @return One.
 */
static int iauth_cmd_username_good(struct IAuth *iauth, struct Client *cli,
				   int parc, char **params)
{
  assert(cli_auth(cli) != NULL);
  FlagClr(&cli_auth(cli)->flags, AR_AUTH_PENDING);
  if (!EmptyString(params[0])) {
    ircd_strncpy(cli_username(cli), params[0], USERLEN + 1);
    SetGotId(cli);
    FlagSet(&cli_auth(cli)->flags, AR_IAUTH_USERNAME);
  }
  return 1;
}

/** Set client's username to an untrusted string.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Untrusted username.
 * @return One.
 */
static int iauth_cmd_username_bad(struct IAuth *iauth, struct Client *cli,
				  int parc, char **params)
{
  assert(cli_auth(cli) != NULL);
  FlagClr(&cli_auth(cli)->flags, AR_AUTH_PENDING);
  if (!EmptyString(params[0]))
    ircd_strncpy(cli_user(cli)->username, params[0], USERLEN + 1);
  return 1;
}

/** Set client's hostname.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params New hostname for client.
 * @return Non-zero if \a cli authorization should be checked for completion.
 */
static int iauth_cmd_hostname(struct IAuth *iauth, struct Client *cli,
			      int parc, char **params)
{
  struct AuthRequest *auth;

  if (EmptyString(params[0])) {
    sendto_iauth(cli, "E Missing :Missing hostname parameter");
    return 0;
  }

  auth = cli_auth(cli);
  assert(auth != NULL);

  /* If a DNS request is pending, abort it. */
  if (FlagHas(&auth->flags, AR_DNS_PENDING)) {
    FlagClr(&auth->flags, AR_DNS_PENDING);
    delete_resolver_queries(auth);
    if (IsUserPort(cli))
      sendheader(cli, REPORT_FIN_DNS);
  }

  /* Copy old details to cli_connectip and cli_connecthost. */
  if (!IsIPSpoofed(cli)) {
    memcpy(&cli_connectip(cli), &cli_ip(cli), sizeof(cli_ip(cli)));
    ircd_strncpy(cli_connecthost(cli), cli_sockhost(cli), HOSTLEN + 1);
    SetIPSpoofed(cli);
  }

  /* Log the hostname change for audit trail. */
  log_write(LS_IAUTH, L_INFO, 0,
            "IAuth changed hostname for %s from %s to %s",
            cli_sock_ip(cli), cli_sockhost(cli), params[0]);

  /* Set hostname from params. */
  ircd_strncpy(cli_sockhost(cli), params[0], HOSTLEN + 1);
  /* If we have gotten here, the user is in a "hurry" state and has
   * been pre-registered.  Their hostname was set during that, and
   * needs to be overwritten now.
   */
  if (FlagHas(&auth->flags, AR_IAUTH_HURRY)) {
    ircd_strncpy(cli_user(cli)->host, cli_sockhost(cli), HOSTLEN + 1);
    ircd_strncpy(cli_user(cli)->realhost, cli_sockhost(cli), HOSTLEN + 1);
  }
  return 1;
}

/** Set client's IP address.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params New IP address for client in dotted quad or
 *   standard IPv6 format.
 * @return Zero.
 */
static int iauth_cmd_ip_address(struct IAuth *iauth, struct Client *cli,
				int parc, char **params)
{
  struct irc_in_addr addr;
  struct AuthRequest *auth;

  if (EmptyString(params[0])) {
    sendto_iauth(cli, "E Missing :Missing IP address parameter");
    return 0;
  }

  /* Get AuthRequest for client. */
  auth = cli_auth(cli);
  assert(auth != NULL);

  /* Parse the client's new IP address. */
  if (!ircd_aton(&addr, params[0])) {
    sendto_iauth(cli, "E Invalid :Unable to parse IP address [%s]", params[0]);
    return 0;
  }

  /* Copy old details to cli_connectip and cli_connecthost. */
  if (!IsIPSpoofed(cli)) {
    memcpy(&cli_connectip(cli), &cli_ip(cli), sizeof(cli_ip(cli)));
    ircd_strncpy(cli_connecthost(cli), cli_sockhost(cli), HOSTLEN + 1);
    SetIPSpoofed(cli);
  }

  /* If this is the first IP override, save the client's original
   * address in case we get a DNS response later.
   */
  if (!irc_in_addr_valid(&auth->original))
    memcpy(&auth->original, &cli_ip(cli), sizeof(auth->original));

  /* Undo original IP connection in IPcheck. */
  if (IsIPChecked(cli)) {
    IPcheck_connect_fail(cli, 1);
    ClearIPChecked(cli);
  }

  /* Log the IP change for audit trail. */
  log_write(LS_IAUTH, L_INFO, 0,
            "IAuth changed IP for client from %s to %s",
            ircd_ntoa(&cli_ip(cli)), params[0]);

  /* Update the IP and charge them as a remote connect. */
  memcpy(&cli_ip(cli), &addr, sizeof(cli_ip(cli)));
  if (!find_except_conf(cli, EFLAG_IPCHECK))
    IPcheck_remote_connect(cli, 0);

  /* The native DNSBL lookup made at connect asked about the old address:
   * ask about the new one (as a local WEBIRC does). */
  auth_dnsbl_restart(auth);

  return 0;
}

/** Find a ConfItem structure for a named connection class.
 * @param[in] class_name Name of configuration class to find.
 * @return A ConfItem of type CONF_CLIENT for the class, or NULL on failure.
 */
static struct ConfItem *auth_find_class_conf(const char *class_name)
{
  static struct ConfItem *aconf_list;
  struct ConnectionClass *class;
  struct ConfItem *aconf;

  /* Make sure the configuration class is valid. */
  class = find_class(class_name);
  if (!class || !class->valid)
    return NULL;

  /* Look for an existing ConfItem for the class. */
  for (aconf = aconf_list; aconf; aconf = aconf->next)
    if (aconf->conn_class == class)
      break;

  /* If no ConfItem, create one. */
  if (!aconf) {
    aconf = make_conf(CONF_CLIENT);
    if (!aconf) {
      sendto_opmask_butone(NULL, SNO_AUTH,
                           "Unable to allocate ConfItem for class %s!",
                           ConClass(class));
      return NULL;
    }
    /* make_conf() "helpfully" links the conf into GlobalConfList,
     * which we do not want, so undo that.  (Ugh.)
     */
    if (aconf == GlobalConfList) {
      GlobalConfList = aconf->next;
    }
    /* Back to business as usual. */
    aconf->conn_class = class;
    aconf->next = aconf_list;
    aconf_list = aconf;
  }

  return aconf;
}

/** Put a client in the connection class \a name, as IAuth's D line does
 * (and the native DNSBL's class=, the scripts' class= on their side).
 * @param[in] cli The client.
 * @param[in] name The class.
 * @param[in] who Who asked ("iauth", "DNSBL"), for the notice when there
 *   is no such class.
 * @param[out] attached If not NULL, the conf attached (or NULL).
 * @return CPTR_KILLED if the client was exited (its class is full, or it
 *   needs SASL that is not available), else zero.
 */
static int auth_assign_class(struct Client *cli, const char *name,
                             const char *who, struct ConfItem **attached)
{
  static time_t warn_time;
  struct ConfItem *aconf;

  aconf = auth_find_class_conf(name);
  if (aconf) {
    enum AuthorizationCheckResult acr;

    acr = attach_conf(cli, aconf);
    switch (acr) {
    case ACR_OK:
      /* There should maybe be some way to set FLAG_DOID here.. */
      if (attached)
        *attached = aconf;
      break;
    case ACR_ALREADY_AUTHORIZED:
      /* Already in that class (IAuth and the native DNSBL named the same
       * one): nothing to do. */
      break;
    case ACR_TOO_MANY_IN_CLASS:
      ++ServerStats->is_ref;
      return exit_client(cli, cli, &me,
                         "Sorry, your connection class is full - try "
                         "again later or try another server");
    case ACR_SASL_UNAVAILABLE:
      ++ServerStats->is_ref;
      return exit_client(cli, cli, &me,
                         "SASL authentication required but temporarily unavailable - try again later");
    default:
      log_write(LS_IAUTH, L_ERROR, 0, "IAuth: Unexpected AuthorizationCheckResult %d from attach_conf()", acr);
      break;
    }
  } else
    sendto_opmask_butone_ratelimited(NULL, SNO_AUTH, &warn_time,
                                     "%s tried to use undefined class [%s]",
                                     who, name);
  return 0;
}

/** Tentatively accept a client in IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Optional class name for client.
 * @return Negative (CPTR_KILLED) if the connection is refused, one otherwise.
 */
static int iauth_cmd_soft_done(struct IAuth *iauth, struct Client *cli,
			       int parc, char **params)
{
  /* Clear iauth pending flag. */
  assert(cli_auth(cli) != NULL);
  FlagSet(&cli_auth(cli)->flags, AR_IAUTH_SOFT_DONE);
  return 1;
}

/** Accept a client in IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Optional class name for client.
 * @return Negative (CPTR_KILLED) if the connection is refused, one otherwise.
 */
static int iauth_cmd_done_client(struct IAuth *iauth, struct Client *cli,
				 int parc, char **params)
{
  Debug((DEBUG_INFO, "iauth_cmd_done_client: cli=%p fd=%d cli_name='%s'",
         (void*)cli, cli_fd(cli), cli_name(cli)));

  /* Clear iauth pending flag. */
  assert(cli_auth(cli) != NULL);
  FlagClr(&cli_auth(cli)->flags, AR_IAUTH_PENDING);

  /* Reset circuit breaker on successful IAuth response. */
  if (iauth && iauth->i_timeout_count > 0) {
    if (iauth->i_circuit_open) {
      log_write(LS_IAUTH, L_INFO, 0,
                "IAuth circuit breaker reset - IAuth responding again");
      sendto_opmask_butone(NULL, SNO_AUTH,
                           "IAuth circuit breaker CLOSED: IAuth responding "
                           "normally again");
    }
    iauth->i_timeout_count = 0;
    iauth->i_circuit_open = 0;
  }

  /* If a connection class was specified (and usable), assign the client to it. */
  if (!EmptyString(params[0])) {
    if (auth_assign_class(cli, params[0], "iauth", NULL) == CPTR_KILLED)
      return CPTR_KILLED;
    FlagSet(&cli_auth(cli)->flags, AR_IAUTH_CLASS);
  }

  return 1;
}

/** Accept a client in IAuth and assign them to an account.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Account name and optional class name for client.
 * @return Negative if the connection is refused, otherwise non-zero
 *   if \a cli authorization should be checked for completion.
 */
static int iauth_cmd_done_account(struct IAuth *iauth, struct Client *cli,
				  int parc, char **params)
{
  size_t len;

  /* Sanity check. */
  if (EmptyString(params[0])) {
    sendto_iauth(cli, "E Missing :Missing account parameter");
    return 0;
  }
  /* Check length of account name. */
  len = strcspn(params[0], ": ");
  if (len > ACCOUNTLEN) {
    sendto_iauth(cli, "E Invalid :Account parameter too long");
    return 0;
  }
  /* If account has a creation timestamp, use it -- and only it: without
   * one, none, not what an earlier login of this connection left.  IAuth
   * carries no Keycloak id either. */
  assert(cli_user(cli) != NULL);
  if (params[0][len] == ':') {
    cli_user(cli)->acc_create = strtoul(params[0] + len + 1, NULL, 10);
    params[0][len] = '\0';
  } else
    cli_user(cli)->acc_create = 0;
  cli_user(cli)->kc_id[0] = '\0';

  /* Copy account name to User structure. */
  ircd_strncpy(cli_user(cli)->account, params[0], ACCOUNTLEN + 1);
  SetAccount(cli);

  /* Fall through to the normal "done" handler. */
  return iauth_cmd_done_client(iauth, cli, parc - 1, params + 1);
}

/** Reject a client's connection.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Optional kill message.
 * @return Zero.
 */
static int iauth_cmd_kill(struct IAuth *iauth, struct Client *cli,
			  int parc, char **params)
{
  /* Carried out at once, whitelisted by the native DNSBL or not: a native
   * whitelist hit overrides native DNSBL blocks only.  An IAuth program
   * that checks DNSBLs (the iauthd scripts: their only kill is a DNSBL
   * refusal) applies its own whitelist before it kills -- "listed users
   * wont be blocked by any rbl" -- so with the same lists on both sides
   * the native exemption has nothing to add; with different lists, its
   * whitelist belongs in its own configuration (doc/example.conf). */
  if (cli_auth(cli))
    FlagClr(&cli_auth(cli)->flags, AR_IAUTH_PENDING);
  if (EmptyString(params[0]))
    params[0] = "Access denied";
  exit_client(cli, cli, &me, params[0]);
  return 0;
}

/** Change a client's usermode.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (at least one).
 * @param[in] params Usermode arguments for client.
 * @return Zero.
 */
static int iauth_cmd_mark(struct IAuth *iauth, struct Client *cli,
                              int parc, char **params)
{
  if ((parc < 2) || EmptyString(params[0])) {
    sendto_iauth(cli, "E Missing :Missing mark parameter");
    return 0;
  }
  /* params[0] == type, params[1] == data */
  if (!ircd_strcmp(params[0], MARK_WEBIRC)) {
    ircd_strncpy(cli_webirc(cli), params[1], BUFSIZE + 1);
  } else if (!ircd_strcmp(params[0], MARK_GEOIP)) {
    if ((parc < 3) || EmptyString(params[1]) || EmptyString(params[2])) {
      sendto_iauth(cli, "E Missing :Missing mark geoip parameter");
      return 0;
    }
    geoip_apply_mark(cli, params[1], params[2], (parc > 3 ? params[3] : NULL));
  } else if (!ircd_strcmp(params[0], MARK_CVERSION)) {
    ircd_strncpy(cli_version(cli), params[1], VERSIONLEN + 1);
  } else if (!ircd_strcmp(params[0], MARK_SSLCLIFP)) {
    ircd_strncpy(cli_sslclifp(cli), params[1], BUFSIZE + 1);
  } else if (!ircd_strcmp(params[0], MARK_SSLCLIEXP)) {
    cli_sslcliexp(cli) = strtoul(params[1], NULL, 10);
  } else if (!ircd_strcmp(params[0], MARK_KILL)) {
    ircd_strncpy(cli_killmark(cli), params[1], BUFSIZE + 1);
  } else if (!ircd_strcmp(params[0], MARK_MARK) || !ircd_strcmp(params[0], MARK_DNSBL_DATA)) {
    add_mark(cli, params[1]);
    SetMarked(cli);
  } else {
    sendto_iauth(cli, "E Invalid :Invalid mark type");
  }
  return 0;
}

/** Change a client's usermode.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (at least one).
 * @param[in] params Usermode arguments for client (with the first
 *   starting with '+').
 * @return Zero.
 */
static int iauth_cmd_usermode(struct IAuth *iauth, struct Client *cli,
                              int parc, char **params)
{
  char *parv[MAXPARA + 3];
  int ii;

  if (parc > 0 && params[0][0] == '+')
  {
    /* set_user_mode() reads the modes from parv[2] on.  It finds its
     * target by the name in parv[1], and an unregistered client -- the
     * only kind an M line can name -- is not in the user hash: with no
     * name it changes the client itself, as m_user() does for USER's
     * mode argument. */
    parv[0] = parv[1] = NULL;
    for (ii = 0; ii < parc && ii < MAXPARA; ++ii)
      parv[ii + 2] = params[ii];
    parv[ii + 2] = NULL;
    set_user_mode(cli, cli, ii + 2, parv, ALLOWMODES_ANY);
  }
  return 0;
}

/** Send a challenge string to the client.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Challenge message for client.
 * @return Zero.
 */
static int iauth_cmd_challenge(struct IAuth *iauth, struct Client *cli,
			       int parc, char **params)
{
  if (!EmptyString(params[0]))
    sendrawto_one(cli, "NOTICE * :*** %s", params[0]);
  return 0;
}

/** Send an extension query to a specified remote server.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (3).
 * @param[in] params Remote server, routing information, and query.
 * @return Zero.
 */
static int iauth_cmd_xquery(struct IAuth *iauth, struct Client *cli,
			    int parc, char **params)
{
  char *serv;
  const char *routing;
  const char *query;
  struct Client *acptr;

  /* Process parameters */
  if (EmptyString(params[0])) {
    sendto_iauth(cli, "E Missing :Missing server parameter");
    return 0;
  } else
    serv = params[0];

  if (EmptyString(params[1])) {
    sendto_iauth(cli, "E Missing :Missing routing parameter");
    return 0;
  } else
    routing = params[1];

  if (EmptyString(params[2])) {
    sendto_iauth(cli, "E Missing :Missing query parameter");
    return 0;
  } else
    query = params[2];

  /* Try to find the specified server */
  if (!(acptr = find_match_server(serv))) {
    sendto_iauth(cli, "x %s %s :Server not online", serv, routing);
    return 0;
  }

  /* If it's to us, do nothing; otherwise, forward the query */
  if (!IsMe(acptr))
    /* The "iauth:" prefix helps ircu route the reply to iauth */
    sendcmdto_one(&me, CMD_XQUERY, acptr, "%C iauth:%s :%s", acptr, routing,
		  query);

  return 0;
}

/** Whether \a cli has an exchange that is IAuth's: an answer to one that ended
 * here may come late, when the client is in another with services or us.  A
 * registered client has no request to say so: IAuth has what we have not. */
static int iauth_has_exchange(struct Client *cli)
{
  return cli_saslcookie(cli)
    && (cli_auth(cli) ? FlagHas(&cli_auth(cli)->flags, AR_IAUTH_SASL)
                      : !cli_saslsession(cli));
}

/** Handle SASL challenge from IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Challenge data (base64).
 * @return Zero.
 */
static int iauth_cmd_sasl_challenge(struct IAuth *iauth, struct Client *cli,
                                    int parc, char **params)
{
  if (EmptyString(params[0]))
    return 0;

  /* No exchange (it ended here, and this came late): shown it, the client
   * would answer with its credentials. */
  if (!iauth_has_exchange(cli) || IsSASLExchangeDone(cli))
    return 0;

  /* Forward challenge to client (sasl_relay_challenge(): whose turn it is) */
  sasl_relay_challenge(cli, params[0]);
  return 0;
}

/** Handle SASL login success from IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1+).
 * @param[in] params Account name.
 * @return Non-zero to check auth completion.
 */
static int iauth_cmd_sasl_loggedin(struct IAuth *iauth, struct Client *cli,
                                   int parc, char **params)
{
  size_t len;

  if (EmptyString(params[0])) {
    sendto_iauth(cli, "E Missing :Missing account parameter");
    return 0;
  }

  /* Check length of account name. */
  len = strcspn(params[0], ": ");
  if (len > ACCOUNTLEN) {
    sendto_iauth(cli, "E Invalid :Account parameter too long");
    return 0;
  }

  /* No exchange (it failed, was aborted or timed out, or none began: no
   * cookie): nothing to log in. */
  if (!iauth_has_exchange(cli))
    return 0;

  /* A logged-in client's re-authentication takes only an account
   * SASL_REAUTH allows it (sasl_reauth_refused(), the rule every tier
   * applies): another is refused before anything is named for the
   * exchange, which ends here, so the Z that follows finds none.  (IAuth serves a client only while its own checks
   * are pending, before registration: no logged-in client gets here
   * through m_authenticate(); the rule holds for any line naming one.) */
  {
    char account[ACCOUNTLEN + 1];

    memcpy(account, params[0], len);
    account[len] = '\0';
    if (sasl_reauth_refused(cli, account, NULL)) {
      if (t_active(&cli_sasltimeout(cli)))
        timer_del(&cli_sasltimeout(cli));
      EndSASLExchange(cli);
      if (cli_auth(cli))
        return auth_sasl_done(cli_auth(cli));
      return 0;
    }
  }

  /* The account IAuth names for this exchange (without a ":<timestamp>"
   * suffix) and its timestamp when IAuth gives one, kept for the success
   * (iauth_cmd_sasl_done()), which sets the login's identity from it as a
   * whole -- not the identity yet: a REGISTER login landing before the
   * success (draft/account-registration) writes it meanwhile. */
  memcpy(cli_saslnamed(cli), params[0], len);
  cli_saslnamed(cli)[len] = '\0';
  cli_saslnamedts(cli) = params[0][len] == ':'
                         ? strtoul(params[0] + len + 1, NULL, 10) : 0;

  /* Send RPL_LOGGEDIN to client */
  send_reply(cli, RPL_LOGGEDIN, cli_name(cli), cli_user(cli) ? cli_user(cli)->username : "*",
             cli_user(cli) ? cli_user(cli)->host : "*", cli_saslnamed(cli), cli_saslnamed(cli));

  return 0;
}

/** End \a cli's IAuth exchange as failed: 904 (with \a reason, "" for
 * none), no cookie, its timer gone, registration let go on; a failure the
 * client caused (\a counted: IAuth's f) counts toward SASL_MAX_FAILURES,
 * an unsupported mechanism (l) does not.
 * @return What letting registration go on returned (CPTR_KILLED: \a cli
 * is gone), else zero.
 */
static int iauth_sasl_end_failed(struct Client *cli, const char *reason,
                                 int counted)
{
  if (counted)
    sasl_failure_count(cli);           /* SASL_MAX_FAILURES */
  send_reply(cli, ERR_SASLFAIL, reason);

  /* The exchange is over, as when services fail one (ms_sasl(), D F):
   * the next AUTHENTICATE starts a new exchange, and this one's timer
   * goes with it. */
  if (t_active(&cli_sasltimeout(cli)))
    timer_del(&cli_sasltimeout(cli));
  EndSASLExchange(cli);

  /* Unblock registration if SASL was holding it */
  if (cli_auth(cli))
    return auth_sasl_done(cli_auth(cli));

  return 0;
}

/** Handle SASL authentication failure from IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Unused.
 * @return Zero.
 */
static int iauth_cmd_sasl_fail(struct IAuth *iauth, struct Client *cli,
                               int parc, char **params)
{
  /* No exchange (it ended here -- an abort, a timeout -- and IAuth's
   * answer to it came late: no cookie): no failure to give.  Told, the
   * client would read it as the end of an exchange it started since. */
  if (!iauth_has_exchange(cli))
    return 0;

  return iauth_sasl_end_failed(cli, EmptyString(params[0]) ? "" : params[0], 1);
}

/** Handle SASL mechanism list from IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters (1).
 * @param[in] params Mechanism list.
 * @return Zero, or what ending the exchange returned (CPTR_KILLED: gone).
 */
static int iauth_cmd_sasl_mechs(struct IAuth *iauth, struct Client *cli,
                                int parc, char **params)
{
  const char *mechs;

  if (EmptyString(params[0]))
    return 0;

  /* What the sasl capability advertises (cap_sasl_mechanisms(), as for
   * services' list in ms_sasl()), IAuth's own only when it has none. */
  mechs = cap_sasl_mechanisms_to(cli);
  send_reply(cli, ERR_SASLMECHS, mechs ? mechs : params[0]);

  /* A 908 answers a mechanism IAuth does not offer: the exchange cannot go
   * on, and IAuth sends nothing after it (iauthd-ts: l alone).  It ends
   * now with its 904, as an f ends it, not at the SASL timeout with
   * registration held all that time.  With no exchange in flight the list
   * is all there is to tell. */
  if (iauth_has_exchange(cli))
    return iauth_sasl_end_failed(cli, "", 0);
  return 0;
}

/** Handle global SASL mechanism broadcast from IAuth.
 * Stores the mechanism list for use in CAP LS when services is unavailable.
 * @param[in] iauth IAuth connection context.
 * @param[in] cli Ignored (no client context).
 * @param[in] parc Number of parameters (1).
 * @param[in] params Comma-separated mechanism list (e.g. "PLAIN").
 * @return Zero.
 */
static int iauth_cmd_sasl_global_mechs(struct IAuth *iauth, struct Client *cli,
                                        int parc, char **params)
{
  /* IAuth's previous list, copied: i_sasl_mechs is rewritten below.  The
   * stored list is IAuth's when the store says so (it used to be judged by
   * equal text, which let IAuth take over a list services announced with
   * the same text -- read from IAuth from then on, it went when IAuth
   * stopped handling SASL while services were still linked). */
  char old_mechs[sizeof(iauth->i_sasl_mechs)];
  const char *current = get_sasl_mechanisms();
  int iauth_set_it = sasl_mechanisms_from_iauth();

  ircd_strncpy(old_mechs, iauth->i_sasl_mechs, sizeof(old_mechs));

  if (EmptyString(params[0])) {
    iauth->i_sasl_mechs[0] = '\0';

    /* If the stored list is IAuth's, it is withdrawn; a list services
     * announced stays. */
    if (old_mechs[0]) {
      if (iauth_set_it) {
        log_write(LS_SYSTEM, L_INFO, 0,
                  "IAuth SASL mechanisms withdrawn (no healthy providers)");
        set_sasl_mechanisms(NULL);
      }
    }
    /* IAuth's own list decides whether CAP LS offers sasl while IAuth
     * handles it, whichever list is stored. */
    sasl_tell_now("IAuth mechanisms");
    return 0;
  }

  ircd_strncpy(iauth->i_sasl_mechs, params[0], sizeof(iauth->i_sasl_mechs) - 1);
  iauth->i_sasl_mechs[sizeof(iauth->i_sasl_mechs) - 1] = '\0';

  log_write(LS_SYSTEM, L_INFO, 0, "IAuth SASL mechanisms: %s", iauth->i_sasl_mechs);

  /* IAuth's list becomes the global one (CAP LS, 908) when none is set,
   * and replaces it when the one set is IAuth's earlier list -- never a
   * list services set.  What that changes in what CAP LS says is told
   * (set_sasl_mechanisms()). */
  if (!current || iauth_set_it)
    set_sasl_mechanisms(iauth->i_sasl_mechs);
  /* ... and with a list of its own IAuth makes CAP LS offer sasl,
   * whichever list is stored: tell what that changed. */
  sasl_tell_now("IAuth mechanisms");

  return 0;
}

/** Handle SASL authentication success (done) from IAuth.
 * @param[in] iauth Active IAuth session.
 * @param[in] cli Client referenced by command.
 * @param[in] parc Number of parameters.
 * @param[in] params Unused.
 * @return Zero.
 */
static int iauth_cmd_sasl_done(struct IAuth *iauth, struct Client *cli,
                               int parc, char **params)
{
  /* No exchange (its L was refused, or it failed, was aborted or timed
   * out: no cookie): no success to give. */
  if (!iauth_has_exchange(cli))
    return 0;

  /* The login's identity as a whole (sasl_identity_set()), from what the
   * exchange's L named: no Keycloak id -- IAuth carries none, and none may
   * be left from an earlier login on this connection.  With no L, the
   * identity stays as it is (as before). */
  if (cli_saslnamed(cli)[0]) {
    sasl_identity_set(cli, cli_saslnamed(cli), cli_saslnamedts(cli), NULL, 0);
    cli_saslnamed(cli)[0] = '\0';
    cli_saslnamedts(cli) = 0;
  }

  /* Mark SASL as complete: an exchange's completion (not a REGISTER
   * login's, IsSASLExchangeDone()) */
  SetFlag(cli, FLAG_SASLCOMPLETE);
  cli_sasl_failures(cli) = 0;          /* a login: SASL_MAX_FAILURES */
  ClrFlag(cli, FLAG_REGLOGIN);

  /* Send success to client */
  send_reply(cli, RPL_SASLSUCCESS);

  /* The exchange is over, as when services complete one: its cookie and
   * timer go.  A cookie left behind would read as an exchange still in
   * flight -- the next AUTHENTICATE taken for its data, past the check
   * that allows a client with a login only OAUTHBEARER, and only on CAP
   * 302 (m_authenticate()). */
  EndSASLExchange(cli);
  if (t_active(&cli_sasltimeout(cli)))
    timer_del(&cli_sasltimeout(cli));

  /* Unblock registration if SASL was holding it */
  if (cli_auth(cli))
    return auth_sasl_done(cli_auth(cli));

  return 0;
}

/** Parse a \a message from \a iauth.
 * @param[in] iauth Active IAuth session.
 * @param[in] message Message to be parsed.
 */
static void iauth_parse(struct IAuth *iauth, char *message)
{
  char *params[MAXPARA + 1]; /* leave space for NULL */
  int parc = 0;
  iauth_cmd_handler handler;
  struct AuthRequest *auth;
  struct Client *cli;
  int has_cli;
  int min = 0;  /* parameters the handler reads, after <id> <ip> <port> */
  char cmd;

  /* An empty line is not a command (and has no character after it). */
  if (!*message)
    return;

  /* Find command handler... */
  switch (cmd = *(message++)) {
  case '>': handler = iauth_cmd_snotice; has_cli = 0; min = 1; break;
  case 'G': handler = iauth_cmd_debuglevel; has_cli = 0; break;
  case 'O': handler = iauth_cmd_policy; has_cli = 0; break;
  case 'V': handler = iauth_cmd_version; has_cli = 0; break;
  case 'a': handler = iauth_cmd_newconfig; has_cli = 0; break;
  case 'A': handler = iauth_cmd_config; has_cli = 0; break;
  case 's': handler = iauth_cmd_newstats; has_cli = 0; break;
  case 'S': handler = iauth_cmd_stats; has_cli = 0; break;
  case 'W': handler = iauth_cmd_sasl_global_mechs; has_cli = 0; break;
  case 'X': handler = iauth_cmd_xquery; has_cli = 0; min = 3; break;
  case 'o': handler = iauth_cmd_username_forced; has_cli = 1; break;
  case 'U': handler = iauth_cmd_username_good; has_cli = 1; break;
  case 'u': handler = iauth_cmd_username_bad; has_cli = 1; break;
  case 'N': handler = iauth_cmd_hostname; has_cli = 1; min = 1; break;
  case 'I': handler = iauth_cmd_ip_address; has_cli = 1; min = 1; break;
  case 'm': handler = iauth_cmd_mark; has_cli = 1; min = 2; break;
  case 'M': handler = iauth_cmd_usermode; has_cli = 1; min = 1; break;
  case 'C': handler = iauth_cmd_challenge; has_cli = 1; break;
  case 'd': handler = iauth_cmd_soft_done; has_cli = 1; break;
  case 'D': handler = iauth_cmd_done_client; has_cli = 1; break;
  case 'R': handler = iauth_cmd_done_account; has_cli = 1; min = 1; break;
  case 'k': /* The 'k' command indicates the user should be booted
	     * off without telling opers.  There is no way to
	     * signal that to exit_client(), so we fall through to
	     * the case that we do implement.
	     */
  case 'K': handler = iauth_cmd_kill; has_cli = 2; break;
  case 'r': /* we handle termination directly */ return;
  /* SASL-related commands from IAuth */
  case 'c': handler = iauth_cmd_sasl_challenge; has_cli = 2; break;
  case 'L': handler = iauth_cmd_sasl_loggedin; has_cli = 2; min = 1; break;
  case 'f': handler = iauth_cmd_sasl_fail; has_cli = 2; break;
  case 'l': handler = iauth_cmd_sasl_mechs; has_cli = 2; break;
  case 'Z': handler = iauth_cmd_sasl_done; has_cli = 2; break;
  default:  sendto_iauth(NULL, "E Garbage :[%s]", message); return;
  }

  while (parc < MAXPARA) {
    while (IsSpace(*message)) /* skip leading whitespace */
      message++;

    if (!*message) /* hit the end of the string, break out */
      break;

    if (*message == ':') { /* found sentinel... */
      params[parc++] = message + 1;
      break; /* it's the last parameter anyway */
    }

    params[parc++] = message; /* save the parameter */
    while (*message && !IsSpace(*message))
      message++; /* find the end of the parameter */

    if (*message) /* terminate the parameter */
      *(message++) = '\0';
  }

  params[parc] = NULL; /* terminate the parameter list */

  /* Every handler may read the parameters it needs without checking:
   * a line with fewer is refused here. */
  if (has_cli && parc < 3) {
    sendto_iauth(NULL, "E Missing :Need <id> <ip> <port>");
    return;
  }
  if (parc - (has_cli ? 3 : 0) < min) {
    sendto_iauth(NULL, "E Missing :[%c] needs %d parameter%s", cmd, min,
                 min == 1 ? "" : "s");
    return;
  }

  /* Check to see if the command specifies a client... */
  if (!has_cli) {
    /* Handler does not need a client. */
    handler(iauth, NULL, parc, params);
  } else {
    /* Try to find the client associated with the request.  The id is
     * range-checked as parsed (a long), before it can be narrowed. */
    char *endptr;
    long id;
    errno = 0;
    id = strtol(params[0], &endptr, 10);
    if (errno == ERANGE || endptr == params[0] || (*endptr && !IsSpace(*endptr)))
      /* Invalid client ID format. */
      sendto_iauth(NULL, "E BadId :[%s] is not a valid client id", params[0]);
    else if (id < 0 || id > HighestFd || !(cli = LocalClientArray[id])) {
      /* Client no longer exists (or never existed). */
      Debug((DEBUG_INFO, "iauth_parse: Gone fd=%ld (no client)", id));
      sendto_iauth(NULL, "E Gone :[%s %s %s]", params[0], params[1],
		   params[2]);
    } else if ((!(auth = cli_auth(cli)) ||
	      !FlagHas(&auth->flags, AR_IAUTH_PENDING)) &&
	     has_cli == 1)
      /* Client is done with IAuth checks. */
      sendto_iauth(cli, "E Done :[%s %s %s]", params[0], params[1], params[2]);
    else {
      struct irc_sockaddr addr;
      int res;
      long port_val;
      char *port_end;

      /* Parse IP address and port number from parameters */
      res = ipmask_parse(params[1], &addr.addr, NULL);
      errno = 0;
      port_val = strtol(params[2], &port_end, 10);
      if (errno == ERANGE || port_end == params[2] ||
          (*port_end && !IsSpace(*port_end)) ||
          port_val < 0 || port_val > 65535) {
        sendto_iauth(cli, "E BadPort :[%s] is not a valid port", params[2]);
      }
      else {
        addr.port = (unsigned short)port_val;

        /* Check IP address and port number against expected: the
         * client's address, or the one it connected from when that was
         * replaced (an unset connect address, all zeros, matches nothing),
         * and its remote port -- after registration, when the auth
         * request is gone, the connection's. */
        if (0 == res ||
            (irc_in_addr_cmp(&addr.addr, &cli_ip(cli)) &&
             (irc_in_addr_unspec(&cli_connectip(cli)) ||
              irc_in_addr_cmp(&addr.addr, &cli_connectip(cli)))) ||
            addr.port != (auth ? auth->port : cli_port(cli))) {
          /* Report mismatch to iauth. */
          Debug((DEBUG_INFO, "iauth_parse: MISMATCH for fd %d cli=%p cli_name='%s' "
                 "iauth_port=%hu auth_port=%hu",
                 cli_fd(cli), (void*)cli, cli_name(cli),
                 addr.port, auth ? auth->port : 0));
          sendto_iauth(cli, "E Mismatch :[%s] != [%s]", params[1],
                       ircd_ntoa(&cli_ip(cli)));
        } else if (handler(iauth, cli, parc - 3, params + 3) > 0)
          /* Handler indicated a possible state change. */
          check_auth_finished(auth);
      }
    }
  }
}

/** Read input from \a iauth.
 * Reads up to SERVER_TCP_WINDOW bytes per pass.
 * @param[in] iauth Readable connection.
 */
static void iauth_read(struct IAuth *iauth)
{
  static char readbuf[SERVER_TCP_WINDOW];
  unsigned int length, count;
  char *sol;
  char *eol;

  /* Copy partial data to readbuf, append new data. */
  length = iauth->i_count;
  memcpy(readbuf, iauth->i_buffer, length);
  if (IO_SUCCESS != os_recv_nonb(s_fd(i_socket(iauth)),
				 readbuf + length,
				 sizeof(readbuf) - length - 1,
				 &count))
    return;
  readbuf[length += count] = '\0';

  /* Parse each complete line. */
  for (sol = readbuf; (eol = strchr(sol, '\n')) != NULL; sol = eol + 1) {
    *eol = '\0';
    if (eol > sol && *(eol - 1) == '\r') /* take out carriage returns, too... */
      *(eol - 1) = '\0';

    /* If spammy debug, send the message to opers. */
    if (i_debug(iauth) > 1)
      sendto_opmask_butone(NULL, SNO_AUTH, "Parsing: \"%s\"", sol);

    /* Parse the line... */
    iauth_parse(iauth, sol);
  }

  /* Put unused data back into connection's buffer. */
  iauth->i_count = strlen(sol);
  if (iauth->i_count > BUFSIZE) {
    log_write(LS_IAUTH, L_WARNING, 0,
              "IAuth partial line truncated: %u > %u bytes",
              iauth->i_count, BUFSIZE);
    iauth->i_count = BUFSIZE;
  }
  memcpy(iauth->i_buffer, sol, iauth->i_count);
}

/** Handle socket activity for an %IAuth connection.
 * @param[in] ev &Socket event; the IAuth connection is the user data
 *   pointer for the socket.
 */
static void iauth_sock_callback(struct Event *ev)
{
  struct IAuth *iauth;

  assert(0 != ev_socket(ev));
  iauth = (struct IAuth*) s_data(ev_socket(ev));
  assert(0 != iauth);

  switch (ev_type(ev)) {
  case ET_DESTROY:
    if (!IAuthHas(iauth, IAUTH_CLOSING) && !IAuthHas(iauth, IAUTH_SPAWN_UNDO)
        && !s_active(i_stderr(iauth)))
      iauth_went_away(iauth);
    break;
  case ET_READ:
    iauth_read(iauth);
    break;
  case ET_WRITE:
    IAuthClr(iauth, IAUTH_BLOCKED);
    iauth_write(iauth);
    break;
  case ET_ERROR:
    if (s_fd(ev_socket(ev)) == -1)
      break; /* already disconnected */
    log_write(LS_IAUTH, L_ERROR, 0, "IAuth socket error: %s", strerror(ev_data(ev)));
    /* and fall through to the ET_EOF case */
  case ET_EOF:
    if (s_fd(ev_socket(ev)) != -1)
      iauth_disconnect(iauth);
    break;
  default:
    assert(0 && "Unrecognized event type");
    break;
  }
}

/** Read error input from \a iauth.
 * @param[in] iauth Readable connection.
 */
static void iauth_read_stderr(struct IAuth *iauth)
{
  static char readbuf[SERVER_TCP_WINDOW];
  unsigned int length, count;
  char *sol;
  char *eol;

  /* Copy partial data to readbuf, append new data. */
  length = iauth->i_errcount;
  memcpy(readbuf, iauth->i_errbuf, length);
  if (IO_SUCCESS != os_recv_nonb(s_fd(i_stderr(iauth)),
                                 readbuf + length,
                                 sizeof(readbuf) - length - 1,
                                 &count))
    return;
  readbuf[length += count] = '\0';

  /* Send each complete line to SNO_AUTH. */
  for (sol = readbuf; (eol = strchr(sol, '\n')) != NULL; sol = eol + 1) {
    *eol = '\0';
    if (eol > sol && *(eol - 1) == '\r') /* take out carriage returns, too... */
      *(eol - 1) = '\0';
    Debug((DEBUG_ERROR, "IAuth error: %s", sol));
    log_write(LS_IAUTH, L_ERROR, 0, "IAuth error: %s", sol);
    sendto_opmask_butone(NULL, SNO_AUTH, "%s", sol);
  }

  /* Put unused data back into connection's buffer. */
  iauth->i_errcount = strlen(sol);
  if (iauth->i_errcount > BUFSIZE) {
    log_write(LS_IAUTH, L_WARNING, 0,
              "IAuth stderr line truncated: %u > %u bytes",
              iauth->i_errcount, BUFSIZE);
    iauth->i_errcount = BUFSIZE;
  }
  memcpy(iauth->i_errbuf, sol, iauth->i_errcount);
}

/** Handle error socket activity for an %IAuth connection.
 * @param[in] ev &Socket event; the IAuth connection is the user data
 *   pointer for the socket.
 */
static void iauth_stderr_callback(struct Event *ev)
{
  struct IAuth *iauth;

  assert(0 != ev_socket(ev));
  iauth = (struct IAuth*) s_data(ev_socket(ev));
  assert(0 != iauth);

  switch (ev_type(ev)) {
  case ET_DESTROY:
    if (!IAuthHas(iauth, IAUTH_CLOSING) && !IAuthHas(iauth, IAUTH_SPAWN_UNDO)
        && !s_active(i_socket(iauth)))
      iauth_went_away(iauth);
    break;
  case ET_READ:
    iauth_read_stderr(iauth);
    break;
  case ET_ERROR:
    if (s_fd(ev_socket(ev)) == -1)
      break; /* already disconnected */
    log_write(LS_IAUTH, L_ERROR, 0, "IAuth stderr error: %s", strerror(ev_data(ev)));
    /* and fall through to the ET_EOF case */
  case ET_EOF:
    if (s_fd(ev_socket(ev)) != -1)
      iauth_disconnect(iauth);
    break;
  default:
    assert(0 && "Unrecognized event type");
    break;
  }
}

/** Report active iauth's configuration to \a cptr.
 * @param[in] cptr Client requesting statistics.
 * @param[in] sd Stats descriptor for request.
 * @param[in] param Extra parameter from user (may be NULL).
 */
void report_iauth_conf(struct Client *cptr, const struct StatDesc *sd, char *param)
{
    struct SLink *link;

    if (iauth) for (link = iauth->i_config; link; link = link->next)
    {
        send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":%s",
                   link->value.cp);
    }
}

/** Report active iauth's statistics to \a cptr.
 * @param[in] cptr Client requesting statistics.
 * @param[in] sd Stats descriptor for request.
 * @param[in] param Extra parameter from user (may be NULL).
 */
 void report_iauth_stats(struct Client *cptr, const struct StatDesc *sd, char *param)
{
    struct SLink *link;

    if (iauth) for (link = iauth->i_stats; link; link = link->next)
    {
        send_reply(cptr, SND_EXPLICIT | RPL_STATSDEBUG, ":%s",
                   link->value.cp);
    }
}
