/*
 * IRC - Internet Relay Chat, include/client.h
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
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
 * @brief Structures and functions for handling local clients.
 * @version $Id: client.h 1907 2009-02-09 04:11:04Z entrope $
 */
#ifndef INCLUDED_client_h
#define INCLUDED_client_h
#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"
#endif
#ifndef INCLUDED_account_id_h
#include "account_id.h"      /* ACCOUNT_ID_LEN */
#endif
#ifndef INCLUDED_sessid_index_h
#include "sessid_index.h"    /* struct SessidLink */
#endif
#ifndef INCLUDED_dbuf_h
#include "dbuf.h"
#endif
#ifndef INCLUDED_input_hold_h
#include "input_hold.h"      /* struct InputHold */
#endif
#ifndef INCLUDED_msgq_h
#include "msgq.h"
#endif
#ifndef INCLUDED_ircd_events_h
#include "ircd_events.h"
#endif
#ifndef INCLUDED_ircd_handler_h
#include "ircd_handler.h"
#endif
#ifndef INCLUDED_res_h
#include "res.h"
#endif
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>          /* time_t, size_t */
#define INCLUDED_sys_types_h
#endif
#ifdef USE_SSL
#ifndef INCLUDED_ssl_h
#include "ssl.h"
#endif
#endif /* USE_SSL */
#ifndef INCLUDED_websocket_h
#include "websocket.h"          /* WS_MAX_FRAME */
#endif
#ifndef INCLUDED_batch_meter_h
#include "batch_meter.h"        /* struct BatchMeterClocks */
#endif

struct ConfItem;
struct Listener;
struct ListingArgs;
struct ReplayState;
struct SLink;
struct Server;
struct User;
struct Whowas;
struct hostent;
struct Privs;
struct AuthRequest;
struct MetadataEntry;
struct MetadataSubSet;
struct MetadataPrereg;
struct MdBatch;
struct SASLSession;

/*
 * Structures
 *
 * Only put structures here that are being used in a very large number of
 * source files. Other structures go in the header file of there corresponding
 * source file, or in the source file itself (when only used in that file).
 */

/** Single element in a flag bitset array. */
typedef unsigned long flagpage_t;

/** Number of bits in a flagpage_t. */
#ifndef FLAGSET_NBITS
#define FLAGSET_NBITS (8 * sizeof(flagpage_t))
#endif
/** Element number for flag \a flag. */
#ifndef FLAGSET_INDEX
#define FLAGSET_INDEX(flag) ((flag) / FLAGSET_NBITS)
#endif
/** Element bit for flag \a flag. */
#ifndef FLAGSET_MASK
#define FLAGSET_MASK(flag) (1ul<<((flag) % FLAGSET_NBITS))
#endif

/** Declare a flagset structure of a particular size. */
#ifndef DECLARE_FLAGSET
#define DECLARE_FLAGSET(name,max) \
  struct name \
  { \
    unsigned long bits[((max + FLAGSET_NBITS - 1) / FLAGSET_NBITS)]; \
  }
#endif

/** Test whether a flag is set in a flagset. */
#ifndef FlagHas
#define FlagHas(set,flag) ((set)->bits[FLAGSET_INDEX(flag)] & FLAGSET_MASK(flag))
#endif
/** Set a flag in a flagset. */
#ifndef FlagSet
#define FlagSet(set,flag) ((set)->bits[FLAGSET_INDEX(flag)] |= FLAGSET_MASK(flag))
#endif
/** Clear a flag in a flagset. */
#ifndef FlagClr
#define FlagClr(set,flag) ((set)->bits[FLAGSET_INDEX(flag)] &= ~FLAGSET_MASK(flag))
#endif

/** String containing valid user modes, in no particular order. */
#define infousermodes "abdgiknoqswxyzBDHLMNORWXY"

/** Operator privileges. */
enum Priv
  {
    PRIV_CHAN_LIMIT, /**< no channel limit on oper */
    PRIV_MODE_LCHAN, /**< oper can mode local chans */
    PRIV_WALK_LCHAN, /**< oper can walk through local modes */
    PRIV_DEOP_LCHAN, /**< no deop oper on local chans */
    PRIV_SHOW_INVIS, /**< show local invisible users */
    PRIV_SHOW_ALL_INVIS, /**< show all invisible users */
    PRIV_UNLIMIT_QUERY, /**< unlimit who queries */
    PRIV_KILL, /**< oper can KILL */
    PRIV_LOCAL_KILL, /**< oper can local KILL */
    PRIV_REHASH, /**< oper can REHASH */
    PRIV_RESTART, /**< oper can RESTART */
    PRIV_GITSYNC, /**< oper can trigger GITSYNC */
    PRIV_DIE, /**< oper can DIE */
    PRIV_GLINE, /**< oper can GLINE */
    PRIV_LOCAL_GLINE, /**< oper can local GLINE */
    PRIV_JUPE, /**< oper can JUPE */
    PRIV_LOCAL_JUPE, /**< oper can local JUPE */
    PRIV_OPMODE, /**< oper can OP/CLEARMODE */
    PRIV_LOCAL_OPMODE, /**< oper can local OP/CLEARMODE */
    PRIV_SET,  /**< oper can SET */
    PRIV_WHOX, /**< oper can use /who x */
    PRIV_BADCHAN, /**< oper can BADCHAN */
    PRIV_LOCAL_BADCHAN, /**< oper can local BADCHAN */
    PRIV_SEE_CHAN, /**< oper can see in secret chans */
    PRIV_PROPAGATE, /**< propagate oper status */
    PRIV_DISPLAY, /**< "Is an oper" displayed */
    PRIV_SEE_OPERS, /**< display hidden opers */
    PRIV_WIDE_GLINE, /**< oper can set wider G-lines */
    PRIV_LIST_CHAN, /**< oper can list secret channels */
    PRIV_FORCE_OPMODE, /**< can hack modes on quarantined channels */
    PRIV_FORCE_LOCAL_OPMODE, /**< can hack modes on quarantined local channels */
    PRIV_APASS_OPMODE, /**< can hack modes +A/-A/+U/-U */
    PRIV_CHECK, /**< can use /CHECK */
    PRIV_WHOIS_NOTICE, /**< oper can set user mode +W */
    PRIV_HIDE_OPER, /**< oper can set user mode +H */
    PRIV_HIDE_CHANNELS, /**< oper can set user mode +n */
    PRIV_HIDE_IDLE, /**< oper can set user mode +I */
    PRIV_ADMIN, /**< oper is an admin (gets, can set and unset mode +a) */
    PRIV_XTRAOP, /**< oper can set/unset user mode +X */
    PRIV_SERVICE, /**< oper can set/unset user mode +k */
    PRIV_REMOTE, /**< oper can OPER from another server */
    PRIV_SHUN, /**< oper can SHUN */
    PRIV_LOCAL_SHUN, /**< oper can local SHUN */
    PRIV_WIDE_SHUN, /**< oper can set wider Shuns */
    PRIV_FREEFORM, /**< oper can use SETHOST with custom host names */
    PRIV_REMOTEREHASH, /**< oper can REHASH remote servers */
    PRIV_REMOVE, /**< oper can REMOVE glines, zlines and shuns */
    PRIV_LOCAL_ZLINE, /**< oper can local ZLINE */
    PRIV_ZLINE, /**< oper can ZLINE */
    PRIV_WIDE_ZLINE, /**< oper can set wider Z-lines */
    PRIV_TEMPSHUN, /**< oper can use the TEMPSHUN command */
    PRIV_LAST_PRIV /**< number of privileges */
  };

/** Client flags and modes.
 * Note that flags at least FLAG_LOCAL_UMODES but less than
 * FLAG_GLOBAL_UMODES are treated as local modes, and flags at least
 * FLAG_GLOBAL_UMODES (but less than FLAG_LAST_FLAG) are treated as
 * global modes.
 */
enum Flag
  {
    FLAG_PINGSENT,                  /**< Unreplied ping sent */
    FLAG_DEADSOCKET,                /**< Local socket is dead--Exiting soon */
    FLAG_KILLED,                    /**< Prevents "QUIT" from being sent for this */
    FLAG_BLOCKED,                   /**< socket is in a blocked condition */
    FLAG_CLOSING,                   /**< set when closing to suppress errors */
    FLAG_UPING,                     /**< has active UDP ping request */
    FLAG_HUB,                       /**< server is a hub */
    FLAG_IPV6,                      /**< server understands P10 IPv6 addrs */
    FLAG_SERVICE,                   /**< server is a service */
    FLAG_OPLEVELS,                  /**< server has oplevels support */
    FLAG_MULTILINE,                 /**< server supports P10 multiline batches */
    FLAG_IRCV3AWARE,                /**< server speaks IRCv3 message-tag wire extensions */
    FLAG_RENAME_CAPABLE,            /**< server applies and relays RENAME
                                         (P10 RN) without being IRCv3-aware —
                                         set on peers like X3 that advertise
                                         'r' in their SERVER flags. Advertised
                                         via 'r' in SERVER flags. Fork servers
                                         are IRCv3-aware and use 'v' instead;
                                         we never set this on &me. */
    FLAG_BXF_AWARE,                 /**< server speaks BX F (reconcile-end)
                                         marker — gates the burst N tail on
                                         peer's BX F arrival.  Strictly a
                                         superset of FLAG_IRCV3AWARE: a peer
                                         with v but without F is an older
                                         IRCv3-aware build that doesn't yet
                                         emit BX F, so we must NOT gate on
                                         it (gate would hang the burst).
                                         Advertised via 'F' in SERVER flags. */
    FLAG_HOLDMARK,                  /**< server stamps its own users' N with
                                         the bouncer hold mark (compact-tag
                                         ,H segment) and relays the marks it
                                         receives.  Advertised via 'H' in
                                         SERVER flags, only while
                                         P10_MESSAGE_TAGS is on. */
    FLAG_HOLDMARK_SENT,             /**< on a server link: OUR SERVER line to
                                         it announced 'H'.  The far end of
                                         a path judges our marks by that
                                         announcement, so our trust in the
                                         marks arriving over this link asks
                                         it too (bounce_hold_marks_trusted). */
    FLAG_NICKWRITER,                /**< server is the one writer of its
                                         session users' nicks: a bouncer
                                         device elsewhere asks it (BX W)
                                         instead of renaming the user
                                         itself.  Advertised via 'N' in
                                         SERVER flags, unconditionally; a
                                         route is trusted only when every
                                         server on it announced it
                                         (nick_writer_route()). */
    FLAG_STATUSMSG_AWARE,           /**< server relays a status message
                                         (PRIVMSG/NOTICE to "@#chan",
                                         "%#chan", "+#chan") as the
                                         PRIVMSG/NOTICE it is, marked with
                                         the compact-tag ,P<status>
                                         segment, and stores it as one.
                                         Advertised via 'S' in SERVER
                                         flags.  A link without it gets the
                                         WALLCHOPS / WALLHOPS / WALLVOICES
                                         line it always did. */
    FLAG_RELAY_RULES,               /**< server follows the relay rules
                                         for two same-nick clients of one
                                         bouncer session met across a
                                         server that hosts neither: it
                                         follows the N a yielding server
                                         relays with no hold mark at one
                                         nick time, where a server before
                                         them answers it with the classic
                                         rules.  Advertised via 'K' in
                                         SERVER flags, only while
                                         P10_MESSAGE_TAGS is on
                                         (server_own_flags()): the servers
                                         behind us follow that N by the
                                         session id we relay with it.  A
                                         server between
                                         declines an N only while every
                                         server it knows of that announces
                                         'F' announces it too
                                         (bounce_relay_meets()).  To go
                                         when no build before it is left. */
    FLAG_RELAY_YIELD,               /**< on a server link: the far end
                                         announced 'Y', the yield rule
                                         across a server between (ship
                                         2b).  Per link: never relayed,
                                         and acted on only together with
                                         FLAG_RELAY_YIELD_SENT
                                         (IsRelayYieldLink()).  To go with
                                         'K'. */
    FLAG_RELAY_YIELD_SENT,          /**< on a server link: OUR SERVER line
                                         to it announced 'Y'.  Both ends
                                         act on the letter only when both
                                         announced it: with one end's off,
                                         the other would decline or yield
                                         alone and both clients would
                                         keep. */
    FLAG_GOTID,                     /**< successful ident lookup achieved */
    FLAG_DOID,                      /**< I-lines say must use ident return */
    FLAG_NONL,                      /**< No \n in buffer */
    FLAG_TS8,                       /**< Why do you want to know? */
    FLAG_MAP,                       /**< Show server on the map */
    FLAG_JUNCTION,                  /**< Junction causing the net.burst. */
    FLAG_BURST,                     /**< Server is receiving a net.burst */
    FLAG_BURST_ACK,                 /**< Server is waiting for eob ack */
    FLAG_BURST_GATED,               /**< Our burst tail to this link is held
                                         while bouncer convergence is in
                                         flight (server_estab).  Meanwhile
                                         sendcmdto_serv_butone and
                                         sendcmdto_flag_serv_butone send it
                                         only what
                                         bounce_burst_gate_passes() lets
                                         through; the IRCv3-only and
                                         legacy-only senders send it
                                         nothing.  Cleared by
                                         server_release_burst_gate(). */
    FLAG_IPCHECK,                   /**< Added or updated IPregistry data */
    FLAG_LOCOP,                     /**< Local operator -- SRB */
    FLAG_SERVNOTICE,                /**< server notices such as kill */
    FLAG_OPER,                      /**< Operator */
    FLAG_INVISIBLE,                 /**< makes user invisible */
    FLAG_WALLOP,                    /**< send wallops to them */
    FLAG_DEAF,                      /**< Makes user deaf */
    FLAG_CHSERV,                    /**< Disallow KICK or MODE -o on the user;
                                       don't display channels in /whois */
    FLAG_DEBUG,                     /**< send global debug/anti-hack info */
    FLAG_ACCOUNT,                   /**< account name has been set */
    FLAG_HIDDENHOST,                /**< user's host is hidden */

    FLAG_WHOIS_NOTICE,              /**< user can see WHOIS notices */
    FLAG_HIDE_OPER,                 /**< user's oper status is hidden */
    FLAG_NOCHAN,                    /**< user's channels are hidden in WHOIS */
    FLAG_NOIDLE,                    /**< user's idle time is hidden in WHOIS */
    FLAG_NAMESX,                    /**< Client supports extended NAMES replies */
    FLAG_UHNAMES,                   /**< Client supports user-host NAMES replies */
    FLAG_WEBIRC,                    /**< Client is a WEBIRC client */
    FLAG_WEBIRC_USERIDENT,          /**< Client should use USER username param as ident */
    FLAG_IPSPOOFED,                 /**< Client has had his IP/host changed */
    FLAG_ACCOUNTONLY,               /**< hide privmsgs/notices if user is
                                       not authed or opered */
    FLAG_PRIVDEAF,                  /**< Client is deaf to all private messages */
    FLAG_COMMONCHANSONLY,           /**< SNIRCD_q: hide privmsgs/notices if in no
                                         common channels (with +ok exceptions) */
    FLAG_BOT,                       /**< Bot */
    FLAG_GEOIP,                     /**< User has had GeoIP data applied */
    FLAG_ADMIN,                     /**< User is an admin (user mode +a) */
    FLAG_XTRAOP,                    /**< User has user mode +X (XtraOp) */
    FLAG_NOLINK,                    /**< Client will not automatically get redirected if +L is set on a chan */

    FLAG_CLOAKIP,                   /**< User has a cloaked IP (+c) */
    FLAG_CLOAKHOST,                 /**< User has a cloaked host (+C) */
    FLAG_FAKEHOST,                  /**< User has a fake host (+f) */
    FLAG_SETHOST,                   /**< User has a set host (+h) */
    FLAG_SSL,                       /**< User is connected via SSL (+z) */
    FLAG_STARTTLS,                  /**< User is connecting with StartTLS */
    FLAG_SSLNEEDACCEPT,             /**< Client needs SSL_accept() to be called again */
    FLAG_SSLNEEDCONNECT,            /**< Outbound TLS handshake pending: SSL_connect() again */
    FLAG_WEBSOCKET,                 /**< Client is connected via WebSocket */
    FLAG_WSNEEDHANDSHAKE,           /**< WebSocket client needs handshake */
    FLAG_WSTEXT,                    /**< WebSocket uses text frames (not binary) */
    FLAG_WSAUTODETECT,              /**< WebSocket mode pending autodetection from first frame */
    FLAG_WSSNIFF,                   /**< Protocol sniffing pending - WebSocket or plain IRC */

    FLAG_IPCEXEMPT,                 /**< User is IPcheck exempt */
    FLAG_IPCNOTEXEMPT,              /**< User is not IPcheck exempt */

    FLAG_SASLCOMPLETE,              /**< SASL Complete */

    FLAG_MARKED,                    /**< Client is marked */

    FLAG_RESTRICT_JOIN,             /**< Client is in a client class that has the restrict_join option */
    FLAG_RESTRICT_PRIVMSG,          /**< Client is in a client class that has the restrict_privmsg option */
    FLAG_RESTRICT_UMODE,            /**< Client is in a client class that has the restrict_umode option */

	FLAG_TEMPSHUN,					/**< Client has temporarily been shunned */

    FLAG_OPERED_LOCAL,              /**< Client /OPER'ed using a local O:Line */
    FLAG_OPERED_REMOTE,             /**< Client /OPER'ed using a remote O:Line */
    FLAG_SERVER_NOOP,               /**< Server has been NOOP'ed */
    FLAG_SENT_CVERSION,             /**< Client's CTCP VERSION reply has been sent out */

    FLAG_MULTILINE_EXPAND,          /**< User opts into full multiline expansion (+M) */

    FLAG_OPER_PENDING,              /**< Async OPER password verification in progress */
    FLAG_WEBIRC_PENDING,            /**< Async WEBIRC password verification in progress */
    FLAG_SETHOST_PENDING,           /**< Async SETHOST password verification in progress */

    FLAG_NOSTORAGE,                 /**< User's messages not stored in chathistory (+Y) */
    FLAG_PM_OPTOUT,                 /**< User opted out of PM history storage (+y) */
    FLAG_BNC_HOLDPREF,              /**< User prefers bouncer hold mode enabled (+b) */

    FLAG_BOUNCER_HOLD,              /**< Client is in bouncer HOLDING state (ghost) */
    FLAG_BOUNCER_ALIAS,             /**< Client is an alias numeric for multi-server bouncer presence */
    FLAG_NO_LC_DECREMENT,           /**< local_clients already settled (decremented at hold, or
                                      *  never bumped for boot-spawned ghost).  Tells
                                      *  Count_clientdisconnects NOT to decrement local_clients
                                      *  on this Client's destroy.  Cleared by bounce_revive when
                                      *  a new socket attaches and bumps local_clients again. */
    FLAG_BOUNCER_INTERNAL_DESTROY,  /**< Client is being destroyed via bouncer-internal cleanup
                                     *   (silent ghost destroy, BX P-handled retire, etc.).
                                     *   Suppresses standard QUIT broadcast like FLAG_KILLED, but
                                     *   does NOT trigger session-destroy semantics — only an
                                     *   actual network KILL (FLAG_KILLED) ends the entire session
                                     *   per design intent invariant #12. */

    FLAG_DNSBL_EXEMPT,              /**< Client is exempt from blocks (native DNSBL whitelist hit) */

    FLAG_COUNTED_OPER,             /**< This client currently contributes +1 to UserStats.opers.
                                     *   Source of truth for oper counting: set/cleared ONLY by
                                     *   userstats_count_sync()/userstats_count_clear() so every ++
                                     *   has exactly one matching -- regardless of which path set/
                                     *   cleared +o or created/destroyed the client (idempotent,
                                     *   race-proof). Never set/cleared directly elsewhere. */
    FLAG_COUNTED_INV,              /**< This client currently contributes +1 to UserStats.inv_clients.
                                     *   Same discipline as FLAG_COUNTED_OPER. */
    FLAG_REGLOGIN,                  /**< The SASL-complete flag was set by a REGISTER login
                                     *   (draft/account-registration), not by a SASL exchange:
                                     *   an exchange in flight has not completed
                                     *   (IsSASLExchangeDone()) */
    FLAG_SASLREAUTH,                /**< The SASL exchange in flight was started by a
                                     *   client holding a login -- a logged-in client
                                     *   (sasl_logged_in()), or before registration one
                                     *   with a 903, a REGISTER login or an account:
                                     *   that login stands until the exchange succeeds,
                                     *   and the exchange has not completed
                                     *   (IsSASLExchangeDone()) */
    FLAG_SASLREAUTHTOKEN,           /**< That re-authentication began with a token
                                     *   mechanism (OAUTHBEARER): what SASL_REAUTH
                                     *   refresh allows, read again when it completes */
    FLAG_WEBIRC_BADPASS,            /**< A WEBIRC from this connection failed the
                                     *   WebIRC block's password and was handed to
                                     *   IAuth (m_webirc.c): no later WEBIRC is
                                     *   checked */

    FLAG_LAST_FLAG,                 /**< number of flags */
    FLAG_LOCAL_UMODES = FLAG_LOCOP, /**< First local mode flag */
    FLAG_GLOBAL_UMODES = FLAG_OPER  /**< First global mode flag */
  };

/** Declare flagset type for operator privileges. */
DECLARE_FLAGSET(Privs, PRIV_LAST_PRIV);
/** Declare flagset type for user flags. */
DECLARE_FLAGSET(Flags, FLAG_LAST_FLAG);

#include "capab.h" /* client capabilities */
#include "fwd_match.h" /* FWD_SUBJECT_MAX */
#include "webpush_keyring.h" /* WEBPUSH_KEY_ID_LEN */

/** Maximum number of concurrent forwarded label entries per connection. */
#define MAX_FORWARDED_LABELS 8

/** State of a forwarded label entry in the FIFO queue. */
enum ForwardedLabelState {
  FWD_LABEL_EMPTY = 0,    /**< Slot is available */
  FWD_LABEL_PENDING,      /**< Waiting for first response numeric */
  FWD_LABEL_ACTIVE,       /**< Batch opened, receiving numerics */
  FWD_LABEL_DRAINING      /**< Terminal seen, draining trailing messages */
};

/** Tracks a command forwarded to a remote server via hunt_server_cmd(),
 * for a client using labeled-response.  Stored in a per-connection FIFO
 * array on the Connection struct.
 *
 * Replies that echo fl_msgid (from fork servers) are matched by it;
 * replies without a msgid (a legacy server answered) by the command's
 * family and subject, over the link it went out on (fwd_match.h).  An
 * unlabeled command is tracked too (fl_plain: no label, no batch), so
 * that its replies are never taken for a labeled one's -- and, for a
 * bouncer session with more than one connection, so that its reply goes
 * to the connection that sent it (do_numeric()), whether or not any of
 * them uses labeled-response.
 */
struct ForwardedLabel {
  char                     fl_label[64];   /**< Saved client label ("" for fl_plain) */
  char                     fl_batch_id[16]; /**< Batch ID for labeled-response batch */
  char                     fl_msgid[16];   /**< Compact tag msgid for correlation */
  char                     fl_subject[FWD_SUBJECT_MAX]; /**< What it asked about (fwd_match.h) */
  char                     fl_dest[4];     /**< Numeric of the server it was sent to */
  char                     fl_link[4];     /**< Numeric of our link it went out on */
  char                     fl_asker[6];    /**< "" = this connection sent the command;
                                                else the numeric of the bouncer device
                                                on another server it was sent on for
                                                (the entry is its primary's, fl_plain) */
  unsigned long            fl_seq;         /**< Send order (oldest answered first) */
  unsigned char            fl_family;      /**< enum FwdFamily */
  unsigned char            fl_plain;       /**< No label to answer: tracked to keep its replies apart */
  unsigned char            fl_remaining;   /**< NAMES: channels whose 366 is still to come */
  unsigned short           fl_terminal;    /**< Primary terminal numeric */
  unsigned short           fl_terminal2;   /**< Alternate terminal (0 = none) */
  time_t                   fl_created;     /**< For timeout cleanup */
  enum ForwardedLabelState fl_state;       /**< Current state */
};

/** Longest exit reason kept for a dying socket (con_exit_reason): room
 * for "Write error: " and a full OpenSSL reason, which the realname's
 * REALLEN cut short ("... protocol er"). */
#define EXITREASONLEN 127

/** Represents a local connection.
 * This contains a lot of stuff irrelevant to server connections, but
 * those are so rare as to not be worth special-casing.
 */
/** Batches nested on one connection's answer: at most this many open at
 * once (labeled-response > metadata or authtoken or persistence > one more
 * level); a start past it opens nothing (send_batch_start()). */
#define BATCH_NEST_MAX 4
/** One open batch: its reference and the batch its own BATCH +/- lines are
 * tagged with ("" = top level).  An id of "" is a frame with nothing on
 * the wire (the client does not hold batch). */
struct BatchFrame {
  char id[16];
  char parent[16];
};
/** A labeled-response batch whose BATCH + line waits until the answer is
 * known to need it (send.c, labeled_batch_defer()). */
struct BatchHold;
/** A connection's open batches set aside (batch_save()/batch_restore()). */
struct BatchSave {
  struct BatchFrame frames[BATCH_NEST_MAX];
  unsigned char depth, over, labeled, adopted;
  unsigned char md_cmd_steer, md_cmd_frame;   /**< con_md_cmd_steer / con_md_cmd_frame */
  struct BatchHold *hold;   /**< a deferred labeled batch's held lines, set aside */
};

struct Connection
{
  unsigned long       con_magic;     /**< magic number */
  struct Connection*  con_next;      /**< Next connection with queued data */
  struct Connection** con_prev_p;    /**< What points to us */
  struct Client*      con_client;    /**< Client associated with connection */
  unsigned int        con_count;     /**< Amount of data in buffer */
  int                 con_freeflag;  /**< indicates if connection can be freed */
  int                 con_error;     /**< last socket level error for client */
  int                 con_sentalong; /**< sentalong marker for connection */
  unsigned int        con_snomask;   /**< mask for server messages */
  time_t              con_nextnick;  /**< Next time a nick change is allowed */
  time_t              con_nickask_ts; /**< TS of this bouncer device's last
                                          nick request (BX W), 0 if none */
  char                con_nickask[NICKLEN + 1]; /**< the nick it asked for */
  char                con_nickask_link[4]; /**< numeric of the server link
                                          the request went out on: a
                                          return is taken only over it */
  time_t              con_nexttarget;/**< Next time a target change is allowed */
  time_t              con_nextaway;  /**< Next time an AWAY change is allowed */
  time_t              con_lasttime;  /**< Last time data read from socket */
  time_t              con_since;     /**< Last time we accepted a command */
  int                 con_lagcredit; /**< Fake-lag seconds still to be
                                        absorbed before con_since is
                                        charged (post-registration grace) */
  time_t              con_lagborrow_until; /**< Last second the pool
                                        allowance is live */
  struct InputHold    con_input_hold; /**< The orphan hold of this
                                        connection's input (a bouncer
                                        device of ours with no primary:
                                        s_bsd.c input_held()) */
  struct MsgQ         con_sendQ;     /**< Outgoing message queue */
  struct DBuf         con_recvQ;     /**< Incoming data yet to be parsed */
  unsigned int        con_sendM;     /**< Stats: protocol messages sent */
  unsigned int        con_receiveM;  /**< Stats: protocol messages received */
  uint64_t            con_sendB;     /**< Bytes sent. */
  uint64_t            con_receiveB;  /**< Bytes received. */
  struct Listener*    con_listener;  /**< Listening socket which we accepted
                                        from. */
  struct SLink*       con_confs;     /**< Associated configuration records. */
  HandlerType         con_handler;   /**< Message index into command table
                                        for parsing. */
  struct ListingArgs* con_listing;   /**< Current LIST status. */
  struct ReplayState* con_replay;    /**< Current chathistory replay status. */
  char con_vapid_seen[WEBPUSH_KEY_ID_LEN + 1]; /**< VAPID key id in the last
                                        ISUPPORT this connection was sent
                                        (draft/webpush REGISTER binds to it) */
  unsigned int        con_max_sendq; /**< cached max send queue for client */
  unsigned int        con_max_recvq; /**< cached max recv queue for client */
  unsigned int        con_ping_freq; /**< cached ping freq */
  int                 con_lag_min;   /**< cached fake lag minimum */
  int                 con_lag_factor; /**< cached fake lag factor */
  unsigned short      con_lastsq;    /**< # 2k blocks when sendqueued
                                        called last. */
  unsigned short      con_port;       /**< and the remote port# too :-) */
  unsigned char       con_targets[MAXTARGETS]; /**< Hash values of
						  current targets. */
  char con_sock_ip[SOCKIPLEN + 1];   /**< Remote IP address as a string. */
  char con_sockhost[HOSTLEN + 1];    /**< This is the host name from
                                        the socket and after which the
                                        connection was accepted. */
  char con_passwd[PASSWDLEN + 1];    /**< Password given by user. */
  char con_buffer[FULL_MSG_SIZE];    /**< Incoming message buffer; sized
                                        for IRCv3 message-tags, or the
                                        error that caused this clients
                                        socket to close. */
  char*               con_sslerror;  /**< SSL Error. */
  /** Why the socket died (dead_link): read where the exit message is
   * built.  dead_link() used to write it into the realname, which a held
   * session then kept, persisted and replayed as the user's name. */
  char                con_exit_reason[EXITREASONLEN + 1];

  struct Socket       con_socket;    /**< socket descriptor for
                                      client */
  struct Timer        con_proc;      /**< process latent messages from
                                      client */
  struct Timer        con_sasltimeout; /**< timeout timer for SASL */
  struct SLink*       con_saslheld;  /**< AUTHENTICATE lines held while a
                                          WEBIRC check is out (value.cp,
                                          in arrival order;
                                          m_authenticate.c) */
  struct CapSet       con_capab;     /**< Client capabilities (from us) */
  struct CapSet       con_active;    /**< Active capabilities (to us) — for bouncer
                                        sessions this becomes the union of all
                                        connections' caps (primary + aliases) */
  struct CapSet       con_active_own; /**< This connection's own negotiated caps.
                                        For non-bouncer clients, identical to con_active.
                                        For bouncer primaries, tracks only this connection's
                                        own CAP REQ/ACK state (not the session union). */
  unsigned short      con_capab_version; /**< CAP version (0, 301, 302) */
  unsigned short      con_sasl_failures; /**< SASL exchanges that failed on this
                                              connection since its last login
                                              (SASL_MAX_FAILURES) */
  unsigned char       con_sasl_limited;  /**< SASL_MAX_FAILURES reached: final
                                              for the connection (closed before
                                              registration, refused after) */
  unsigned char       con_sasl_xflags;   /**< the SASL exchange in flight, for
                                              SASL_MAX_FAILURES (SASLX_*) */
  unsigned char       con_sasl_unanswered; /**< lines of the exchange in flight
                                              passed to services or IAuth and
                                              not yet answered by a challenge
                                              (sasl_turn.h) */
  struct AuthRequest* con_auth;      /**< Auth request for client */
  struct LOCInfo*     con_loc;       /**< Login-on-connect information */
  char                con_label[64]; /**< Current command label for labeled-response */
  unsigned char       con_label_responded; /**< Whether a response was sent for current label */
  unsigned char       con_bnc_tls_noted;   /**< Told, once, why BOUNCER_REQUIRE_TLS
                                            *   keeps this connection out of every
                                            *   bouncer session
                                            *   (bounce_tls_login_note()) */
  /** The batches open on this connection's current answer, outermost
   * first (send.c, send_batch_start(): the nesting model). */
  struct BatchFrame   con_batch[BATCH_NEST_MAX];
  unsigned char       con_batch_depth; /**< Frames in use in con_batch */
  unsigned char       con_batch_over;  /**< Starts past BATCH_NEST_MAX, each still to be ended */
  struct BatchHold   *con_batch_hold;  /**< A deferred labeled batch's held lines, or NULL (send.c) */
  unsigned int        con_line_seq;    /**< Lines from this client parsed so far (parse_client()):
                                            an asynchronous answer tells the line that asked
                                            from a later one by it (sasl_auth.c) */
  unsigned int        con_batch_seq;  /**< Batch sequence number for generating IDs */
  unsigned int        con_token_auth; /**< draft/authtoken: service slots this connection's PASS may validate */
  char                con_client_tags[4096]; /**< Client-only tags (+tag=value) for TAGMSG relay (IRCv3: 4094 max) */
  uint64_t            con_s2s_time_ms;   /**< S2S @time as epoch milliseconds (0 = not set) */
#define S2S_MSGID_BUFSIZE 64  /**< Msgid buffer: fits both verbose (~34 chars) and compact (14 chars) */
  char                con_s2s_msgid[S2S_MSGID_BUFSIZE]; /**< S2S @msgid tag (first/only) from incoming message */
#define S2S_MULTI_MSGID_BUFSIZE 256  /**< Multi-msgid: up to 15 x (14+1) = 225 chars */
  char                con_s2s_multi_msgid[S2S_MULTI_MSGID_BUFSIZE]; /**< Full multi-msgid string (+-separated, empty if single) */
  char                con_s2s_client_tags[4096]; /**< S2S compact-tag ,C<client_tags> segment (IRCv3: 4094 max) */
#define S2S_SESSID_BUFSIZE 40  /**< Session ID buffer (sized for either 22-char base64 UUID v7 or legacy 36-char hyphenated form + slack) */
/** Buffer for a DM history pair-key "idA:idB", where each id is an
 *  account (<=ACCOUNTLEN) or, for an unauthenticated party, a session
 *  id (<=S2S_SESSID_BUFSIZE-1).  Worst case: two session-id halves. */
#define PM_PAIRKEY_BUFSIZE (2 * S2S_SESSID_BUFSIZE + 2)   /* = 82 */
  char                con_s2s_sessid[S2S_SESSID_BUFSIZE]; /**< S2S compact-tag ,S<sessid> segment from incoming message — bouncer session identity hint per redesign A.2 */
#define S2S_ML_BUFSIZE 32  /**< ML framing: one flag byte + a multiline batch reference (senders use <=15) + NUL */
  char                con_s2s_ml[S2S_ML_BUFSIZE]; /**< S2S compact-tag ,M<flag><batchref> segment (multiline framing, audit 0.1); empty when absent */
  char                con_s2s_fallback[S2S_MSGID_BUFSIZE]; /**< S2S compact-tag ,F<msgid> segment: the line is a multiline fallback line rendering message <msgid> (only its target's server stores it); empty when absent */
  char                con_s2s_held;  /**< S2S compact-tag ,H<x> segment: the bouncer hold mark of the N's client (BOUNCE_HOLD_MARK_*), 0 when absent or invalid */
  char                con_s2s_statusmsg; /**< S2S compact-tag ,P segment (#226): 1 for the bare ,P (the line, a WALLCHOPS/WALLHOPS/WALLVOICES, is a PRIVMSG to a status target, delivered here in the PRIVMSG form); '@', '%' or '+' for ,P<status> (the line, a PRIVMSG/NOTICE to a channel, is addressed to that status); 0 when absent */
  struct Client*      con_burst_stamp_link; /**< Local client: the server link our last burst N for it went to with a hold mark (compared only, never dereferenced) */
  char                con_burst_stamp; /**< Local client: the hold mark (BOUNCE_HOLD_MARK_*) that N carried, 0 when none */
  unsigned long       con_burst_stamp_serial; /**< Local client: that link's link_serial when the N went (struct Server) */
  struct Client*      con_burst_pin_link; /**< Local client: the gated server link whose N for our nick we refused (compared only, never dereferenced) */
  char                con_burst_pin; /**< Local client: BOUNCE_HOLD_MARK_PRIMARY when that refusal was decided as a live primary, which our burst to the link then states; 0 when none */
  unsigned long       con_burst_pin_serial; /**< Local client: that link's link_serial at the refusal (struct Server) */
  char                con_s2s_batch_id[32]; /**< Active S2S batch ID from server */
  char                con_s2s_batch_type[16]; /**< Active S2S batch type (netjoin, netsplit) */
  unsigned char       con_pre_away;   /**< Pre-registration away state: 0=none, 1=away, 2=away-star */
  char                con_pre_away_msg[AWAYLEN + 1]; /**< Pre-registration away message */
  uint64_t            con_pre_away_ms; /**< When this connection last set its own away state (the event's HLC time, epoch ms); 0 never (W3 Task 16) */
  char                con_pre_away_msgid[S2S_MSGID_BUFSIZE]; /**< That event's msgid; "" none */
  unsigned char       con_connect_unstamped; /**< Its connect was not counted as activity (declared away before registration, bounce_connect_is_activity()); its first AWAY to present stamps it */
  /* draft/persistence active profile (Phase 4 / M2).
   * Set via PERSISTENCE ATTACH pre-CAP-END or implicitly to
   * "default" at registration if not specified.  Per-connection
   * (aliases each have their own value). */
  char                con_active_profile[33]; /* PERSISTENCE_PROFILE_NAME_MAX + 1 */
  char                con_attach_cursor[64];  /* HISTORY_MSGID_LEN: client's last-seen
                                                 msgid from PERSISTENCE ATTACH (catch-up
                                                 anchor); empty = none supplied */
  /* Multiline batch state (draft/multiline) */
  char                con_ml_batch_id[65]; /**< Active multiline batch ID (IRCv3 allows up to 64 chars) */
  char                con_dead_batch_id[BATCH_METER_REF_MAX + 1]; /**< The reference of the last metadata batch
                                              *   that stopped (md_batch_stopped()), ended (metadata_batch_close())
                                              *   or whose opening was refused (metadata_batch_fail()), whole (64
                                              *   bytes, is_valid_batch_reftag()).  Read only through MsgInDeadBatch()
                                              *   (m_privmsg(), mo_privmsg(), m_notice(), mo_notice()): a PRIVMSG or NOTICE tagged with it is dropped, for a
                                              *   client no dead-line rule holds for (no draft/multiline in use, no
                                              *   multiline tail).  METADATA lines need no reference: the dead-line
                                              *   rule (metadata_dead_line()) drops every one tagged with anything
                                              *   but the open batch's.  Cleared when a batch opens, at a discard and
                                              *   when draft/multiline goes out of use.  Written and cleared only
                                              *   through con_dead_batch_set() / con_dead_batch_clear() */
  char                con_ml_target[CHANNELLEN + 1]; /**< Multiline batch target (channel or nick) */
  struct SLink*       con_ml_messages; /**< List of multiline messages */
  int                 con_ml_msg_count; /**< Number of messages in batch */
  int                 con_ml_total_bytes; /**< Total bytes in batch */
  time_t              con_ml_batch_start; /**< When batch was started (for timeout) */
  int                 con_ml_cost; /**< The open batch's price for the client-batch meter: the sum of its members' con_line_cost, each added as multiline_add_message() is given it (the member that fails the batch included); judged and charged at the batch's close */
  int                 con_ml_dead_cost; /**< The sum of its members' dead price, batch_meter_dead_price() of each member's con_line_bytes with the class's lag factor */
  char                con_ml_label[64];   /**< The label of the batch's BATCH + line: the batch's whole answer goes under it (the echo, a WARN, a refusal, a FAIL), never the label of the line being handled */
  char                con_ml_client_tags[4096]; /**< Client-only tags from BATCH open command (as con_client_tags) */
  /* Batch rate limiting (FEAT_BATCH_RATE_LIMIT) */
  time_t              con_batch_minute;   /**< Start of current rate limit window */
  int                 con_batch_count;    /**< Number of batches in current window: ONE count for multiline and metadata openings (batch_open_rate_limited()), per device -- a bouncer revive gives the held client the reviving connection's, with its minute (metadata_batch_state_move()) */
  int                 con_ml_is_notice;    /**< 1=NOTICE batch, 0=PRIVMSG batch, -1=not yet set */
  unsigned int        con_batch_opened;   /**< Client batches opened on this connection so far, either kind (ml_batch_begin(), metadata_batch_open()): parse_client() tells the batch open after a BATCH or CAP line's handler from the one open before it by this, whatever their references */
  /* Client metadata batch state (evilnet.github.io/metadata-batch) */
  struct MdBatch*     con_md_batch;   /**< The open metadata batch: its reference, target, label and held lines (m_metadata.c); NULL when none.  One client batch per connection: opening a multiline batch stops it (FAIL BATCH METADATA_BATCH_INVALID, md_batch_stopped()), and opening it stops an open multiline batch (FAIL BATCH MULTILINE_INVALID, ml_batch_stopped()) */
  /* Current message @batch tag for PRIVMSG interception */
  char                con_msg_batch_tag[65]; /**< @batch tag from current message (IRCv3 allows up to 64 chars) */
  unsigned char       con_msg_concat; /**< draft/multiline-concat tag present */
  /* The current line's figures for the client-batch meter (parse_client(),
   * zeroed at the start of every line; both 0 for a cut, overlong line). */
  unsigned int        con_line_bytes; /**< The line as received: tags, any prefix, command and parameters, without the line ending */
  int                 con_line_cost;  /**< Its price alone, batch_meter_price() of con_line_bytes with the class's lag minimum and factor as the fake-lag charge resolves them (2 and 120 before registration); before any oper or MFLG_SLOW exemption and any credit.  Set at the parser's ordinary charge site: 0 on a line refused before it (an empty line, an unknown command, a shunned client's command), which has its con_line_bytes */
  unsigned char       con_line_other_tags; /**< 1 when its tag region held a tag other than batch and draft/multiline-concat (read or not, whatever capabilities are negotiated) */
  unsigned char       con_line_concat_tag; /**< 1 when its tag region held draft/multiline-concat (read or not): a tag a member of a metadata batch may not carry (metadata_batch_take()) */
  unsigned char       con_line_dead;  /**< 1 + the BatchMeterKind when it is a dead line of a client batch (multiline_dead_line(), metadata_dead_line()), 0 when not: dropped before its handler, charged by size to that kind's meter clock of the connection */
  unsigned char       con_line_own;   /**< 1 when it is a line of the open client batch, taken with it (parse_client(): ml_batch_own_line(), md_batch_own_line()) */
  unsigned char       con_line_batch_cmd; /**< 1 when its command is BATCH.  A line that is none of own, dead or BATCH -- one the parser did not get that far with (cut too long, empty, refused for its tags) included -- is an ordinary line: taken while a client batch is in flight with more than the receive queue's normal size behind it, it is an excess flood (s_bsd.c, read_packet(); batch_meter_line_floods()) */
  /* The tail of a client batch that stopped before its end, where lines of
   * it may still be arriving (ml_batch_stopped(), md_batch_stopped(), or a
   * refused opening; not one that ended at its BATCH - or was discarded
   * with no socket, which begin none): while
   * it is live that kind's dead rule holds for the connection even without
   * the batch's capability, and a dead BATCH - is that kind's, so
   * the lines the client still sends behind it are dropped, never run as
   * plain commands.  It ends at the first dead BATCH -, the next BATCH +,
   * CLIENT_BATCH_TIMEOUT seconds after it began (client_batch_timeout():
   * below 1 acts as 1), or once the kind's maximum line count
   * (MULTILINE_MAX_LINES, METADATA_BATCH_MAX_LINES) of dead lines has been
   * seen. */
  unsigned char       con_batch_tail;       /**< 1 + the BatchMeterKind of the live tail, 0 none */
  int                 con_batch_tail_lines; /**< Dead lines seen since it began */
  time_t              con_batch_tail_at;    /**< When it began */
  /* A client batch's opening line found waiting in the unparsed receive
   * queue (s_bsd.c, read_packet()): while it is remembered the queue has
   * room for one batch of that kind (recvq_cap()).  Cleared when the
   * parser takes a batch's opening line, when the queue is wiped, and when
   * the hold's QUIT scan drops the lines ahead of a QUIT. */
  unsigned char       con_batch_wait;       /**< 1 + the BatchMeterKind of the waiting opening, 0 none */
  struct BatchMeterClocks con_batch_meter; /**< The connection's client-batch debt clocks, one per kind (batch_meter.h) */
  unsigned char       con_labeled_batch; /**< Depth (1-based) of the frame labeled_batch_start() opened, 0 = none.  Second use: metadata_batch_close() (m_metadata.c, md_batch_replay()) sets it to the depth of the batch holding the replies (evilnet.github.io/metadata-batch-set or -sub: a batch holds one kind) while its lines are replayed, so the standard replies of those lines (FAIL METADATA ...; send_standard_reply_ex() puts a reply in this frame) go inside it as its numerics do; send_batch_end() clears it with the frame, and it is put back on what it was (the labeled response's frame, or 0) after the replay */
  unsigned char       con_md_cmd_steer; /**< 1 while metadata_batch_close() (m_metadata.c) replays a metadata batch's SETs inside its -set batch: a command line this connection is sent meanwhile (format_message_tags_for_ex(): the MODE a mode-synced key causes) is not one of the -set batch's replies, and takes the batch tag of the frame enclosing the -set batch (con_md_cmd_frame: the labeled response's), or none -- sendcmdto_one() then sends it untagged, as for the SET sent alone without a label.  Numerics and standard replies are not affected.  Cleared at the end of the replay (md_batch_replay()), with the enclosing frame (batch_pop(), batch_detach()) and at the end of the line (batch_end_line()); set aside by batch_save() */
  unsigned char       con_md_cmd_frame; /**< With con_md_cmd_steer: the depth (1-based) of the frame enclosing the -set batch, 0 = none */
  unsigned char       con_fwd_adopted; /**< Depth (1-based) of the labeled batch a forwarded label took over (it outlives the line), 0 = none */
  struct ForwardedLabel con_fwd_labels[MAX_FORWARDED_LABELS]; /**< Forwarded label FIFO */
  unsigned int        con_fwd_untracked; /**< Families (1 << enum FwdFamily) of a forwarded command left untracked, since con_fwd_untracked_at */
  time_t              con_fwd_untracked_at; /**< When the last of them went out */
  /* WebSocket state for RFC 6455 compliance */
  unsigned char       con_ws_frame_buf[WS_MAX_FRAME]; /**< Partial WebSocket frame buffer (holds one max-size frame) */
  int                 con_ws_frame_len;   /**< Length of data in frame buffer */
  char                con_ws_frag_buf[WS_MAX_PAYLOAD + 2]; /**< Fragment reassembly buffer (+ NUL and line ending) */
  int                 con_ws_frag_len;    /**< Length of data in fragment buffer */
  int                 con_ws_frag_opcode; /**< Opcode of first fragment */
  time_t              con_ws_ctl_since;   /**< Control-frame meter: debt clock (same shape as con_since, own budget) */
  char*               con_ws_hs_buf;      /**< HTTP upgrade request being accumulated (heap, WS_HANDSHAKE_MAX + 1; freed once the handshake is decided) */
  int                 con_ws_hs_len;      /**< Bytes in con_ws_hs_buf */
  char*               con_ws_txrem;       /**< Unsent tail of a partially-written outbound WS frame (heap, on demand; plaintext sockets) */
  int                 con_ws_txrem_len;   /**< Total bytes in con_ws_txrem */
  int                 con_ws_txrem_pos;   /**< Bytes of con_ws_txrem already written */
  int                 con_ws_close_code;  /**< Status of the one Close frame this socket ends with (RFC 6455 §5.5.1), set by websocket_set_close(); 0 = none yet, WS_CLOSE_NO_STATUS = an empty Close */
  char                con_ws_close_reason[WS_CLOSE_REASON_MAX + 1]; /**< Its reason text */
  int                 con_ws_close_sent;  /**< That Close has gone out (websocket_close_flush()) */
  time_t              con_burst_gate_deadline; /**< Deadline at which to force-release a
                                                  burst gate held on a non-BXF-aware (legacy)
                                                  peer.  Only meaningful while IsBurstGated().
                                                  Enforces design intent #135 + #254 (legacy
                                                  peer sees one face per bouncer session) by
                                                  withholding bouncer-account N's until BX R
                                                  convergence with BXF-aware peers can settle. */
  /* Per-class recv classifier state — see
   * .claude/para/projects/per-class-recvq-buffers.md.  Tracks the
   * shape of the in-flight (un-terminated) wire line so per-class
   * byte caps (tag region, msg region) can be enforced at byte-append
   * time rather than recomputed from CAP arithmetic at flood-check time.
   * Counters reset on \r\n; state is resumable across read() boundaries. */
  unsigned char       con_recv_state;     /**< RECV_TAGS or RECV_MSG */
  unsigned int        con_recv_tag_bytes; /**< Bytes of @-region in current line (incl. @) */
  unsigned int        con_recv_msg_bytes; /**< Bytes of message region in current line */
};

/** Magic constant to identify valid Connection structures. */
#define CONNECTION_MAGIC 0x12f955f3

/** Represents a client anywhere on the network. */
struct Client {
  unsigned long  cli_magic;       /**< magic number */
  struct Client* cli_next;        /**< link in GlobalClientList */
  struct Client* cli_prev;        /**< link in GlobalClientList */
  struct Client* cli_hnext;       /**< link in hash table bucket or this */
  struct Connection* cli_connect; /**< Connection structure associated with us */
  struct User*   cli_user;        /**< Defined if this client is a user */
  struct Server* cli_serv;        /**< Defined if this client is a server */
  struct Whowas* cli_whowas;      /**< Pointer to ww struct to be freed on quit */
  struct Privs   cli_privs;       /**< Oper privileges */
  char           cli_yxx[4];      /**< Numeric Nick: YY if this is a
                                     server, XXX if this is a user */
  time_t         cli_firsttime;   /**< time client was created */
  time_t         cli_lastnick;    /**< TimeStamp on nick */
  int            cli_marker;      /**< /who processing marker */
  struct Flags   cli_flags;       /**< client flags */
  unsigned int   cli_hopcount;    /**< number of servers to this 0 = local */
  struct irc_in_addr cli_ip;      /**< Real IP of client */
  short          cli_status;      /**< Client type */
  char cli_name[HOSTLEN + 1];     /**< Unique name of the client, nick or host */
  char cli_username[USERLEN + 1]; /**< Username determined by ident lookup */
  char cli_info[REALLEN + 1];     /**< Free form additional client information */

  struct irc_in_addr cli_connectip;  /**< Client connection IP address. */
  char cli_connecthost[HOSTLEN + 1]; /**< Client connection host name. */

  struct SLink* cli_marks;       /**< chain of mark pointer blocks */

  /* GeoIP data */
  char cli_countrycode[3];          /**< GeoIP 2 letter country code. */
  char cli_countryname[256];        /**< GeoIP country name. */
  char cli_continentcode[3];        /**< GeoIP 2 letter continent code. */
  char cli_continentname[256];      /**< GeoIP continent name. */

  /* MARKs */
  char cli_webirc[BUFSIZE + 1];     /**< webirc description */
  char cli_version[VERSIONLEN + 1]; /**< Free form client version information */
  char cli_sslclifp[BUFSIZE + 1];   /**< SSL client certificate fingerprint if available */
  time_t cli_sslcliexp;             /**< SSL client certificate expiration timestamp */
  char cli_killmark[BUFSIZE + 1];   /**< Kill block mark */
  char cli_wsorigin[256];           /**< WebSocket Origin header (oper WHOIS mark); empty = not WS */

  /* SASL */
  int            cli_saslagentref; /**< Number of clients that reference this client as an SASL agent */
  struct Client* cli_saslagent;     /**< SASL agent handling SASL exchange */
  char cli_saslaccount[ACCOUNTLEN + 1]; /**< SASL authenticated account name */
  time_t cli_saslacccreate;         /**< SASL authenticate account timestamp */
  char cli_saslkcid[ACCOUNT_ID_LEN + 1]; /**< SASL authenticated Keycloak user id, compact; "" = none */
  unsigned char cli_saslkcidlive; /**< 1 when Keycloak itself confirmed that id during this login
                                   *   (a grant, a user lookup, introspection) -- not a cached answer
                                   *   or a token checked locally, which a deleted user can still hold */
  char cli_saslnamed[ACCOUNTLEN + 1]; /**< The account the services' or IAuth's L named for the
                                   *   exchange in flight, applied at its success; kept apart from
                                   *   the login identity, which a REGISTER login may write meanwhile */
  time_t cli_saslnamedts;           /**< Its timestamp (X3's), 0 for none */
  unsigned int cli_saslcookie;      /**< SASL session cookie */
  time_t cli_saslstart;             /**< When SASL authentication started (for stale response detection) */
  struct SASLSession* cli_saslsession; /**< Local SASL session state (NULL if not using local path) */

  /* IRCv3 draft/account-registration */
  unsigned int cli_opercookie;      /**< Nonzero while an async OPER check is out; its refind key (m_oper.c) */
  unsigned int cli_checkcookie;     /**< Nonzero while an async WEBIRC (unregistered) or SETHOST (registered) password check is out; its refind key */
  unsigned int cli_regcookie;       /**< Nonzero exactly while a REGISTER async chain is outstanding on this connection; doubles as that chain's client-refind key and as the one-in-flight guard. Deliberately NOT cli_saslcookie, which SASL zeroes on its own failure paths. See m_register.c */

  /* IRCv3 Metadata */
  struct MetadataEntry* cli_metadata;    /**< Client metadata key-value pairs */
  struct MetadataSubSet* cli_metadatasub; /**< Client metadata subscriptions (metadata.c) */
  struct MetadataPrereg* cli_metadata_prereg; /**< Before-connect writes to itself, until registration ends (metadata.h) */
  time_t                cli_metadata_lastcmd;  /**< Time of last metadata command */
  int                   cli_metadata_cmdcnt;   /**< Metadata commands this second */

  /* Per-Client session identity (UUID v7, 22-char base64).
   * Generated at make_client for local clients; adopted from a bouncer
   * session's stored sessid on resume; for remote clients, populated by
   * the ,S S2S compact tag (currently bouncer-only senders, extended to
   * all clients in a future phase).  Empty string if not yet generated.
   * Used as the presence anchor for ephemeral METADATA / READ_MARKER /
   * CHATHISTORY (PM) and as the source of truth for the wire-emitted
   * ,S<sessid> compact tag on outgoing N introductions.
   *
   * The ONLY writer is client_set_session_id() (list.c) -- it keeps
   * this field and cli_sesslink below (the session-id -> Client index)
   * in agreement.  Never write cli_session_id directly. */
  char                  cli_session_id[S2S_SESSID_BUFSIZE];

  /** This Client's filing in the session-id -> Client index
   * (sessid_index.h), keyed by cli_session_id.  One id can name
   * several Clients at once (a bouncer primary and its aliases; two
   * kept-apart sessions that briefly share an id), so a lookup is a
   * multi-match the caller interprets, not a single answer. */
  struct SessidLink     cli_sesslink;

  /* The connection's in-memory PM history (chathistory_ephemeral.h): the
   * conversations of two parties without an account, and -- for any
   * sender, with an account or without -- the rows of the private
   * messages a recipient's SILENCE kept from being delivered, which only
   * the sending connection reads.  NULL until first insert; freed at
   * exit (ephemeral_purge_session), when a bouncer hold closes the
   * socket (bounce_hold_session) and by free_client.  Defined opaque
   * here to avoid pulling chathistory_ephemeral.h everywhere that
   * includes client.h; full type lives in that header. */
  struct EphemeralPmRing *cli_ephemeral_pm;
};

/** Magic constant to identify valid Client structures. */
#define CLIENT_MAGIC 0x4ca08286

/** Verify that a client is valid. */
#define cli_verify(cli)		((cli)->cli_magic == CLIENT_MAGIC)
/** Get client's magic number. */
#define cli_magic(cli)		((cli)->cli_magic)
/** Get global next client. */
#define cli_next(cli)		((cli)->cli_next)
/** Get global previous client. */
#define cli_prev(cli)		((cli)->cli_prev)
/** Get next client in hash bucket chain. */
#define cli_hnext(cli)		((cli)->cli_hnext)
/** Get connection associated with client. */
#define cli_connect(cli)	((cli)->cli_connect)
/** Get local client that links us to \a cli. */
#define cli_from(cli)		con_client(cli_connect(cli))
/** Get User structure for client, if client is a user. */
#define cli_user(cli)		((cli)->cli_user)
/** Get Server structure for client, if client is a server. */
#define cli_serv(cli)		((cli)->cli_serv)
/** Get Whowas link for client. */
#define cli_whowas(cli)		((cli)->cli_whowas)
/** Get client numnick. */
#define cli_yxx(cli)		((cli)->cli_yxx)
/** Get time we last read data from the client socket. */
#define cli_lasttime(cli)	con_lasttime(cli_connect(cli))
/** Get time we last parsed something from the client. */
#define cli_since(cli)		con_since(cli_connect(cli))
/** Get the client's unspent fake-lag credit. */
#define cli_lagcredit(cli)	con_lagcredit(cli_connect(cli))
/** Get the last second the client's fake-lag pool allowance is live. */
#define cli_lagborrow_until(cli)	con_lagborrow_until(cli_connect(cli))
/** Get time client was created. */
#define cli_firsttime(cli)	((cli)->cli_firsttime)
/** Get time client last changed nickname. */
#define cli_lastnick(cli)	((cli)->cli_lastnick)
/** Get WHO marker for client. */
#define cli_marker(cli)		((cli)->cli_marker)
/** Get flags flagset for client. */
#define cli_flags(cli)		((cli)->cli_flags)
/** Get hop count to client. */
#define cli_hopcount(cli)	((cli)->cli_hopcount)
/** Get client IP address. */
#define cli_ip(cli)		((cli)->cli_ip)
/** Get status bitmask for client. */
#define cli_status(cli)		((cli)->cli_status)
/** Return non-zero if the client is local. */
#define cli_local(cli)          (cli_from(cli) == cli)
/** Get oper privileges for client. */
#define cli_privs(cli)		((cli)->cli_privs)
/** Get client capabilities for client */
#define cli_capab(cli)		con_capab(cli_connect(cli))
/** Get active client capabilities for client (union for bouncer sessions) */
#define cli_active(cli)		con_active(cli_connect(cli))
/** Get this client's own negotiated caps (not the session union) */
#define cli_active_own(cli)	con_active_own(cli_connect(cli))
/** Get CAP version for client (0, 301, 302) */
#define cli_capab_version(cli)	con_capab_version(cli_connect(cli))
/** Get the number of failed SASL exchanges since the client's last login. */
#define cli_sasl_failures(cli)	con_sasl_failures(cli_connect(cli))
/** Get current command label for labeled-response */
#define cli_label(cli)		con_label(cli_connect(cli))
/** Check if labeled response was sent for this command */
#define cli_label_responded(cli)	con_label_responded(cli_connect(cli))
/** Whether the connection has had its NOTE BOUNCER TLS_REQUIRED. */
#define cli_bnc_tls_noted(cli)	con_bnc_tls_noted(cli_connect(cli))
/** The innermost batch open on the client's current answer ("" = none):
 * the batch its lines are tagged with.  Read-only; batches are opened and
 * ended only by send_batch_start()/send_batch_end() (send.c). */
#define cli_batch_id(cli)	batch_current_id(cli)
/** Get batch sequence number */
#define cli_batch_seq(cli)	con_batch_seq(cli_connect(cli))
#define cli_token_auth(cli)	con_token_auth(cli_connect(cli))
/** Get client-only tags buffer for TAGMSG relay */
#define cli_client_tags(cli)	con_client_tags(cli_connect(cli))
/** Get S2S @time as epoch milliseconds from incoming message */
#define cli_s2s_time_ms(cli)	con_s2s_time_ms(cli_connect(cli))
/** Get S2S @msgid tag from incoming message */
#define cli_s2s_msgid(cli)	con_s2s_msgid(cli_connect(cli))
/** Get multi-msgid string from incoming message (+-separated, for batched CREATE/PART) */
#define cli_s2s_multi_msgid(cli) con_s2s_multi_msgid(cli_connect(cli))
/** Get client-only tags from compact-tag ,C segment of incoming S2S message */
#define cli_s2s_client_tags(cli) con_s2s_client_tags(cli_connect(cli))
/** Get bouncer session ID hint from compact-tag ,S segment of incoming S2S message (per redesign A.2) */
#define cli_s2s_sessid(cli)      con_s2s_sessid(cli_connect(cli))
/** Get multiline framing (flag + batch reference) from compact-tag ,M segment of incoming S2S message */
#define cli_s2s_ml(cli)          con_s2s_ml(cli_connect(cli))
/** Get the bouncer hold mark from compact-tag ,H segment of incoming S2S message (0 = none) */
#define cli_s2s_held(cli)        con_s2s_held(cli_connect(cli))
/** Get the multiline-fallback mark (,F<msgid>) of the incoming S2S message ("" = none) */
#define cli_s2s_fallback(cli)    con_s2s_fallback(cli_connect(cli))
#define cli_s2s_statusmsg(cli)   con_s2s_statusmsg(cli_connect(cli))
/** Get the link our last burst N for a local client carried a hold mark to */
#define cli_burst_stamp_link(cli) con_burst_stamp_link(cli_connect(cli))
/** Get the hold mark that burst N carried (0 = none) */
#define cli_burst_stamp(cli)     con_burst_stamp(cli_connect(cli))
/** Get the link incarnation the burst stamp was recorded for */
#define cli_burst_stamp_serial(cli) con_burst_stamp_serial(cli_connect(cli))
/** Get per-Client session ID (UUID v7 base64 — generated at make_client, adopted by bouncer on resume). */
#define cli_session_id(cli)      ((cli)->cli_session_id)
/** Get this Client's session-id index filing (sessid_index.h). */
#define cli_sesslink(cli)         ((cli)->cli_sesslink)
/** Get S2S batch ID from server */
#define cli_s2s_batch_id(cli)	con_s2s_batch_id(cli_connect(cli))
/** Get S2S batch type from server */
#define cli_s2s_batch_type(cli)	con_s2s_batch_type(cli_connect(cli))
/** Get active multiline batch ID. */
#define cli_ml_batch_id(cli)	con_ml_batch_id(cli_connect(cli))
/** Get the dead client batch reference (con_dead_batch_id). */
#define cli_dead_batch_id(cli)	con_dead_batch_id(cli_connect(cli))
/** Get multiline batch target. */
#define cli_ml_target(cli)	con_ml_target(cli_connect(cli))
/** Get multiline message list. */
#define cli_ml_messages(cli)	con_ml_messages(cli_connect(cli))
/** Get multiline message count. */
#define cli_ml_msg_count(cli)	con_ml_msg_count(cli_connect(cli))
/** Get multiline total bytes. */
#define cli_ml_total_bytes(cli)	con_ml_total_bytes(cli_connect(cli))
/** Get multiline batch start time. */
#define cli_ml_batch_start(cli)	con_ml_batch_start(cli_connect(cli))
/** Get the open multiline batch's meter price. */
#define cli_ml_cost(cli)	con_ml_cost(cli_connect(cli))
/** Get the open multiline batch's dead price. */
#define cli_ml_dead_cost(cli)	con_ml_dead_cost(cli_connect(cli))
/** Get label from BATCH +id for labeled-response. */
#define cli_ml_label(cli)	con_ml_label(cli_connect(cli))
/** Get client-only tags from BATCH open command. */
#define cli_ml_client_tags(cli)	con_ml_client_tags(cli_connect(cli))
/** Get batch rate limit window start time. */
#define cli_batch_minute(cli)	con_batch_minute(cli_connect(cli))
/** Get batch count in current rate limit window. */
#define cli_batch_count(cli)	con_batch_count(cli_connect(cli))
/** Get whether batch is NOTICE (1), PRIVMSG (0), or unset (-1). */
#define cli_ml_is_notice(cli)	con_ml_is_notice(cli_connect(cli))
/** Get the count of client batches opened on the client's connection. */
#define cli_batch_opened(cli)	con_batch_opened(cli_connect(cli))
/** Get the client's open metadata batch (NULL when none). */
#define cli_md_batch(cli)	con_md_batch(cli_connect(cli))
/** Get current message @batch tag. */
#define cli_msg_batch_tag(cli)	con_msg_batch_tag(cli_connect(cli))
/** Get current message concat flag. */
#define cli_msg_concat(cli)	con_msg_concat(cli_connect(cli))
/** Depth of the labeled-response batch labeled_batch_start() opened (0 = none). */
#define cli_labeled_batch(cli)	con_labeled_batch(cli_connect(cli))
/** Whether a metadata batch's SET pass steers command lines now. */
#define cli_md_cmd_steer(cli)	con_md_cmd_steer(cli_connect(cli))
/** The frame enclosing the -set batch those lines take (0 = none). */
#define cli_md_cmd_frame(cli)	con_md_cmd_frame(cli_connect(cli))
/** Get the depth of the labeled batch a forwarded label took over. */
#define cli_fwd_adopted(cli)	con_fwd_adopted(cli_connect(cli))
/** Get forwarded label FIFO array. */
#define cli_fwd_labels(cli)	con_fwd_labels(cli_connect(cli))
/** Get WebSocket partial frame buffer. */
#define cli_ws_frame_buf(cli)	con_ws_frame_buf(cli_connect(cli))
/** Get WebSocket partial frame buffer length. */
#define cli_ws_frame_len(cli)	con_ws_frame_len(cli_connect(cli))
/** Get WebSocket fragment reassembly buffer. */
#define cli_ws_frag_buf(cli)	con_ws_frag_buf(cli_connect(cli))
/** Get WebSocket fragment reassembly buffer length. */
#define cli_ws_frag_len(cli)	con_ws_frag_len(cli_connect(cli))
/** Get WebSocket first fragment opcode. */
#define cli_ws_frag_opcode(cli)	con_ws_frag_opcode(cli_connect(cli))
#define cli_ws_ctl_since(cli)	con_ws_ctl_since(cli_connect(cli))
/** Get WebSocket handshake accumulation buffer. */
#define cli_ws_hs_buf(cli)	con_ws_hs_buf(cli_connect(cli))
/** Get WebSocket handshake accumulation buffer length. */
#define cli_ws_hs_len(cli)	con_ws_hs_len(cli_connect(cli))
/** Get per-class recv classifier state. */
#define cli_recv_state(cli)     con_recv_state(cli_connect(cli))
/** Get tag-region byte count for the in-flight wire line. */
#define cli_recv_tag_bytes(cli) con_recv_tag_bytes(cli_connect(cli))
/** Get message-region byte count for the in-flight wire line. */
#define cli_recv_msg_bytes(cli) con_recv_msg_bytes(cli_connect(cli))
/** Get client name. */
#define cli_name(cli)		((cli)->cli_name)
/** Get client username (ident). */
#define cli_username(cli)	((cli)->cli_username)
/** Get client realname (information field). */
#define cli_info(cli)		((cli)->cli_info)
/** Get client account string. */
#define cli_account(cli)       (cli_user(cli) ? cli_user(cli)->account : "0")
/** Get the primary Client for an alias numeric (NULL if not an alias). */
#define cli_alias_primary(cli) (cli_user(cli) ? cli_user(cli)->alias_primary : NULL)
/** Get client connection IP address. */
#define cli_connectip(cli)      ((cli)->cli_connectip)
/** Get client connection host name. */
#define cli_connecthost(cli)     ((cli)->cli_connecthost)
/** Get client WEBIRC info line. */
#define cli_webirc(cli)         ((cli)->cli_webirc)
/** Get a clients CTCP version string. */
#define cli_version(cli)        ((cli)->cli_version)
/** Get a clients SSL fingerprint string. */
#define cli_sslclifp(cli)       ((cli)->cli_sslclifp)
#define cli_wsorigin(cli)       ((cli)->cli_wsorigin)
/** Get a clients SSL certificate expiration timestamp. */
#define cli_sslcliexp(cli)      ((cli)->cli_sslcliexp)
/** Get a clients Kill block exemption mark. */
#define cli_killmark(cli)       ((cli)->cli_killmark)
/** Get all marks set for client. */
#define cli_marks(cli)        ((cli)->cli_marks)
/** Get client GeoIP country code. */
#define cli_countrycode(cli)    ((cli)->cli_countrycode)
/** Get client GeoIP country name. */
#define cli_countryname(cli)    ((cli)->cli_countryname)
/** Get client GeoIP continent code. */
#define cli_continentcode(cli)  ((cli)->cli_continentcode)
/** Get client GeoIP continent name. */
#define cli_continentname(cli)  ((cli)->cli_continentname)
/** Get SASL agent ref count. */
#define cli_saslagentref(cli)   ((cli)->cli_saslagentref)
/** Get SASL agent name. */
#define cli_saslagent(cli)      ((cli)->cli_saslagent)
/** Get SASL authenticated account name. */
#define cli_saslaccount(cli)    ((cli)->cli_saslaccount)
/** Get SASL authenticated account timestamp. */
#define cli_saslacccreate(cli)  ((cli)->cli_saslacccreate)
/** Get SASL authenticated Keycloak user id (compact). */
#define cli_saslkcid(cli)       ((cli)->cli_saslkcid)
#define cli_saslkcidlive(cli)   ((cli)->cli_saslkcidlive)
#define cli_saslnamed(cli)      ((cli)->cli_saslnamed)
#define cli_saslnamedts(cli)    ((cli)->cli_saslnamedts)
/** Get SASL session cookie. */
#define cli_saslcookie(cli)     ((cli)->cli_saslcookie)
/** Get SASL start timestamp. */
#define cli_saslstart(cli)      ((cli)->cli_saslstart)
/** Get Timer for SASL timeout. */
#define cli_sasltimeout(cli)     con_sasltimeout(cli_connect(cli))
/** AUTHENTICATE lines held while a WEBIRC check is out (m_authenticate.c). */
#define cli_saslheld(cli)        con_saslheld(cli_connect(cli))
/** Get local SASL session (may be NULL). */
#define cli_saslsession(cli)     ((cli)->cli_saslsession)
/** Get the REGISTER in-flight cookie (nonzero => a chain is outstanding). */
#define cli_regcookie(cli)       ((cli)->cli_regcookie)
/** Nonzero exactly while an asynchronous OPER password check is out for
 * this client: the check's refind key (m_oper.c).  alloc_client() zeroes
 * it, so a connection that only reused the fd never matches. */
#define cli_opercookie(cli)      ((cli)->cli_opercookie)
/** Nonzero exactly while an asynchronous WEBIRC password check (before
 * registration) or SETHOST password check (after) is out for this
 * client: the check's refind key (m_webirc.c, m_sethost.c).  Zero in a
 * new client, so a connection that only reused the fd never matches. */
#define cli_checkcookie(cli)     ((cli)->cli_checkcookie)
/** Get client metadata list. */
#define cli_metadata(cli)        ((cli)->cli_metadata)
/** Get client metadata subscriptions. */
#define cli_metadatasub(cli)     ((cli)->cli_metadatasub)
/** Get the client's before-connect METADATA writes (registration only). */
#define cli_metadata_prereg(cli) ((cli)->cli_metadata_prereg)
/** Get time of last metadata command. */
#define cli_metadata_lastcmd(cli) ((cli)->cli_metadata_lastcmd)
/** Get metadata command count for current second. */
#define cli_metadata_cmdcnt(cli)  ((cli)->cli_metadata_cmdcnt)
/** Get/set the connection's in-memory PM ring pointer. */
#define cli_ephemeral_pm(cli)    ((cli)->cli_ephemeral_pm)

/** Get number of incoming bytes queued for client. */
#define cli_count(cli)		con_count(cli_connect(cli))
/** Get file descriptor for sending in client's direction. */
#define cli_fd(cli)		con_fd(cli_connect(cli))
/** Get free flags for the client's connection. */
#define cli_freeflag(cli)	con_freeflag(cli_connect(cli))
/** Get last error code for the client's connection. */
#define cli_error(cli)		con_error(cli_connect(cli))
/** Get last SSL error string. */
#define cli_sslerror(cli)       con_sslerror(cli_connect(cli))
/** Get why a client's socket died ("" while it has not). */
#define cli_exit_reason(cli)    con_exit_reason(cli_connect(cli))
/** Get server notice mask for the client. */
#define cli_snomask(cli)	con_snomask(cli_connect(cli))
/** Get next time a nick change is allowed for the client. */
#define cli_nextnick(cli)	con_nextnick(cli_connect(cli))
#define cli_nickask_ts(cli)	con_nickask_ts(cli_connect(cli))
#define cli_nickask(cli)	con_nickask(cli_connect(cli))
#define cli_nickask_link(cli)	con_nickask_link(cli_connect(cli))
/** Get next time a target change is allowed for the client. */
#define cli_nexttarget(cli)	con_nexttarget(cli_connect(cli))
/** Get next time an AWAY change is allowed for the client. */
#define cli_nextaway(cli)	con_nextaway(cli_connect(cli))
/** Get SendQ for client. */
#define cli_sendQ(cli)		con_sendQ(cli_connect(cli))
/** Get RecvQ for client. */
#define cli_recvQ(cli)		con_recvQ(cli_connect(cli))
/** Get count of messages sent to client. */
#define cli_sendM(cli)		con_sendM(cli_connect(cli))
/** Get number of messages received from client. */
#define cli_receiveM(cli)	con_receiveM(cli_connect(cli))
/** Get number of bytes (modulo 1024) sent to client. */
#define cli_sendB(cli)		con_sendB(cli_connect(cli))
/** Get number of bytes (modulo 1024) received from client. */
#define cli_receiveB(cli)	con_receiveB(cli_connect(cli))
/** Get listener that accepted the client's connection. */
#define cli_listener(cli)	con_listener(cli_connect(cli))
/** Get list of attached conf lines. */
#define cli_confs(cli)		con_confs(cli_connect(cli))
/** Get handler type for client. */
#define cli_handler(cli)	con_handler(cli_connect(cli))
/** Get LIST status for client. */
#define cli_listing(cli)	con_listing(cli_connect(cli))
/** Get chathistory replay status for client. */
#define cli_replay(cli)		con_replay(cli_connect(cli))
/** Get cached max SendQ for client. */
#define cli_max_sendq(cli)	con_max_sendq(cli_connect(cli))
/** Get cached max RecvQ for client. */
#define cli_max_recvq(cli)      con_max_recvq(cli_connect(cli))
/** Get ping frequency for client. */
#define cli_ping_freq(cli)	con_ping_freq(cli_connect(cli))
/** Get cached fake lag minimum for client. */
#define cli_lag_min(cli)        con_lag_min(cli_connect(cli))
/** Get cached fake lag factor for client. */
#define cli_lag_factor(cli)     con_lag_factor(cli_connect(cli))
/** Get lastsq for client's connection. */
#define cli_lastsq(cli)		con_lastsq(cli_connect(cli))
/** Get port that the client is connected to */
#define cli_port(cli)           ((cli)->cli_connect->con_port)
/** Get the array of current targets for the client.  */
#define cli_targets(cli)	con_targets(cli_connect(cli))
/** Get the string form of the client's IP address. */
#define cli_sock_ip(cli)	con_sock_ip(cli_connect(cli))
/** Get the resolved hostname for the client. */
#define cli_sockhost(cli)	con_sockhost(cli_connect(cli))
/** Get the VAPID key id the client last saw in ISUPPORT. */
#define cli_vapid_seen(cli)	con_vapid_seen(cli_connect(cli))
/** Get the client's password. */
#define cli_passwd(cli)		con_passwd(cli_connect(cli))
/** Get the unprocessed input buffer for a client's connection.  */
#define cli_buffer(cli)		con_buffer(cli_connect(cli))
/** Get the Socket structure for sending to a client. */
#define cli_socket(cli)		con_socket(cli_connect(cli))
/** Get Timer for processing waiting messages from the client. */
#define cli_proc(cli)		con_proc(cli_connect(cli))
/** Get auth request for client. */
#define cli_auth(cli)		con_auth(cli_connect(cli))
/** Get login on connect request for client. */
#define cli_loc(cli)            ((cli)->cli_connect->con_loc)
/** Get sentalong marker for client. */
#define cli_sentalong(cli)      con_sentalong(cli_connect(cli))

/** Verify that a connection is valid. */
#define con_verify(con)		((con)->con_magic == CONNECTION_MAGIC)
/** Get connection's magic number. */
#define con_magic(con)		((con)->con_magic)
/** Get global next connection. */
#define con_next(con)		((con)->con_next)
/** Get global previous connection. */
#define con_prev_p(con)		((con)->con_prev_p)
/** Get locally connected client for connection. */
#define con_client(con)		((con)->con_client)
/** Get number of unprocessed data bytes from connection. */
#define con_count(con)		((con)->con_count)
/** Get file descriptor for connection. */
#define con_fd(con)		s_fd(&(con)->con_socket)
/** Get freeable flags for connection. */
#define con_freeflag(con)	((con)->con_freeflag)
/** Get last error code on connection. */
#define con_error(con)		((con)->con_error)
/** Get last SSL error string. */
#define con_sslerror(con)       ((con)->con_sslerror)
/** Get why a connection's socket died ("" while it has not). */
#define con_exit_reason(con)    ((con)->con_exit_reason)
/** Get sentalong marker for connection. */
#define con_sentalong(con)      ((con)->con_sentalong)
/** Get server notice mask for connection. */
#define con_snomask(con)	((con)->con_snomask)
/** Get next nick change time for connection. */
#define con_nextnick(con)	((con)->con_nextnick)
#define con_nickask_ts(con)	((con)->con_nickask_ts)
#define con_nickask(con)	((con)->con_nickask)
#define con_nickask_link(con)	((con)->con_nickask_link)
/** Get next new target time for connection. */
#define con_nexttarget(con)	((con)->con_nexttarget)
/** Get next AWAY change time for connection. */
#define con_nextaway(con)	((con)->con_nextaway)
/** Get last time we read from the connection. */
#define con_lasttime(con)       ((con)->con_lasttime)
/** Get last time we accepted a command from the connection. */
#define con_since(con)          ((con)->con_since)
/** Get the connection's unspent fake-lag credit. */
#define con_lagcredit(con)      ((con)->con_lagcredit)
/** Get the last second the connection's fake-lag pool allowance is live. */
#define con_lagborrow_until(con) ((con)->con_lagborrow_until)
/** Get the connection's orphan hold (input_hold.h). */
#define con_input_hold(con)     ((con)->con_input_hold)
/** Get SendQ for connection. */
#define con_sendQ(con)		((con)->con_sendQ)
/** Get RecvQ for connection. */
#define con_recvQ(con)		((con)->con_recvQ)
/** Get number of messages sent to connection. */
#define con_sendM(con)		((con)->con_sendM)
/** Get number of messages received from connection. */
#define con_receiveM(con)	((con)->con_receiveM)
/** Get number of bytes (modulo 1024) sent to connection. */
#define con_sendB(con)		((con)->con_sendB)
/** Get number of bytes (modulo 1024) received from connection. */
#define con_receiveB(con)	((con)->con_receiveB)
/** Get listener that accepted the connection. */
#define con_listener(con)	((con)->con_listener)
/** Burst-gate deadline (legacy peers gated for bouncer convergence). */
#define con_burst_gate_deadline(con)	((con)->con_burst_gate_deadline)
/** As above, accessed by Client (forwards to its Connection). */
#define cli_burst_gate_deadline(cli)	con_burst_gate_deadline(cli_connect(cli))
/** Get list of ConfItems attached to the connection. */
#define con_confs(con)		((con)->con_confs)
/** Get command handler for the connection. */
#define con_handler(con)	((con)->con_handler)
/** Get the LIST status for the connection. */
#define con_listing(con)	((con)->con_listing)
/** Get the chathistory replay status for the connection. */
#define con_replay(con)		((con)->con_replay)
/** Get the maximum permitted SendQ size for the connection. */
#define con_max_sendq(con)	((con)->con_max_sendq)
/** Get the maximum permitted RecvQ size for the connection. */
#define con_max_recvq(con)      ((con)->con_max_recvq)
/** Get the ping frequency for the connection. */
#define con_ping_freq(con)	((con)->con_ping_freq)
/** Get the minimum fake lag for the connection. */
#define con_lag_min(con)        ((con)->con_lag_min)
/** Get the fake lag factor for the connection. */
#define con_lag_factor(con)     ((con)->con_lag_factor)
/** Get the lastsq for the connection. */
#define con_lastsq(con)		((con)->con_lastsq)
/** Get the current targets array for the connection. */
#define con_targets(con)	((con)->con_targets)
/** Get the string-formatted IP address for the connection. */
#define con_sock_ip(con)	((con)->con_sock_ip)
/** Get the resolved hostname for the connection. */
#define con_sockhost(con)	((con)->con_sockhost)
/** Get the VAPID key id the connection last saw in ISUPPORT. */
#define con_vapid_seen(con)	((con)->con_vapid_seen)
/** Get the password sent by the remote end of the connection.  */
#define con_passwd(con)		((con)->con_passwd)
/** Get the buffer of unprocessed incoming data from the connection. */
#define con_buffer(con)		((con)->con_buffer)
/** Get the Socket for the connection. */
#define con_socket(con)		((con)->con_socket)
/** Get the Timer for processing more data from the connection. */
#define con_proc(con)		((con)->con_proc)
/** Get the SASL timeout timer for the connection. */
#define con_sasltimeout(con)	((con)->con_sasltimeout)
/** Get the AUTHENTICATE lines held for a WEBIRC check. */
#define con_saslheld(con)	((con)->con_saslheld)
/** Get the peer's capabilities for the connection. */
#define con_capab(con)          (&(con)->con_capab)
/** Get the active capabilities for the connection (union for bouncer sessions). */
#define con_active(con)         (&(con)->con_active)
/** Get this connection's own negotiated caps (not the session union). */
#define con_active_own(con)     (&(con)->con_active_own)
/** Get the CAP version for the connection (0, 301, 302). */
#define con_capab_version(con)  ((con)->con_capab_version)
/** Get the number of failed SASL exchanges since the connection's last login. */
#define con_sasl_failures(con)  ((con)->con_sasl_failures)
/** Get whether SASL_MAX_FAILURES was reached (final for the connection). */
#define con_sasl_limited(con)   ((con)->con_sasl_limited)
/** Get the number of the exchange's lines services or IAuth have not
 * answered yet (sasl_turn.h). */
#define con_sasl_unanswered(con) ((con)->con_sasl_unanswered)
/** Get the SASLX_* marks of the connection's SASL exchange in flight. */
#define con_sasl_xflags(con)    ((con)->con_sasl_xflags)
/** The exchange's request has gone out to a backend (the client's
 * credentials reached Keycloak, services or IAuth). */
#define SASLX_SENT        0x01
/** The exchange is counted already (SASL_MAX_FAILURES counts it once). */
#define SASLX_COUNTED     0x02
/** The backend answered with a challenge: the client's turn. */
#define SASLX_CLIENTTURN  0x04
/** Get the auth request for the connection. */
#define con_auth(con)		((con)->con_auth)
/** Get the current command label for labeled-response. */
#define con_label(con)		((con)->con_label)
/** Check if labeled response was sent for this command. */
#define con_label_responded(con)	((con)->con_label_responded)
/** Whether the connection has had its NOTE BOUNCER TLS_REQUIRED. */
#define con_bnc_tls_noted(con)	((con)->con_bnc_tls_noted)
/** Get the current batch reference ID. */
/** Get the batch sequence number. */
#define con_batch_seq(con)	((con)->con_batch_seq)
/** Get the number of outgoing batch frames in use (con_batch). */
#define con_batch_depth(con)	((con)->con_batch_depth)
/** Get the held lines of a connection's deferred labeled batch. */
#define con_batch_hold(con)	((con)->con_batch_hold)
/** Get the number of lines parsed from a connection's client. */
#define con_line_seq(con)	((con)->con_line_seq)
/** Get the number of lines parsed from a client. */
#define cli_line_seq(cli)	con_line_seq(cli_connect(cli))
/** Get the size of a connection's current line as received. */
#define con_line_bytes(con)	((con)->con_line_bytes)
/** Get the size of a client's current line as received. */
#define cli_line_bytes(cli)	con_line_bytes(cli_connect(cli))
/** Get the price of a connection's current line alone (batch meter). */
#define con_line_cost(con)	((con)->con_line_cost)
/** Get the price of a client's current line alone (batch meter). */
#define cli_line_cost(cli)	con_line_cost(cli_connect(cli))
/** Did a connection's current line carry a tag other than batch and
 * draft/multiline-concat? */
#define con_line_other_tags(con)	((con)->con_line_other_tags)
/** Did a client's current line carry a tag other than batch and
 * draft/multiline-concat? */
#define cli_line_other_tags(cli)	con_line_other_tags(cli_connect(cli))
/** Did a connection's current line carry draft/multiline-concat? */
#define con_line_concat_tag(con)	((con)->con_line_concat_tag)
/** Did a client's current line carry draft/multiline-concat? */
#define cli_line_concat_tag(cli)	con_line_concat_tag(cli_connect(cli))
/** Is a connection's current line a dead line of a client batch (1 + its
 * BatchMeterKind), or not (0)? */
#define con_line_dead(con)	((con)->con_line_dead)
/** Is a client's current line a dead line of a client batch? */
#define cli_line_dead(cli)	con_line_dead(cli_connect(cli))
/** Is a connection's current line one of its open client batch's own? */
#define con_line_own(con)	((con)->con_line_own)
/** Is a client's current line one of its open client batch's own? */
#define cli_line_own(cli)	con_line_own(cli_connect(cli))
/** Is a connection's current line a BATCH command? */
#define con_line_batch_cmd(con)	((con)->con_line_batch_cmd)
/** Is a client's current line a BATCH command? */
#define cli_line_batch_cmd(cli)	con_line_batch_cmd(cli_connect(cli))
/** Get the kind (1 + BatchMeterKind) of a connection's live batch tail, 0 none. */
#define con_batch_tail(con)	((con)->con_batch_tail)
#define cli_batch_tail(cli)	con_batch_tail(cli_connect(cli))
/** Get the number of dead lines seen in a connection's batch tail. */
#define con_batch_tail_lines(con)	((con)->con_batch_tail_lines)
#define cli_batch_tail_lines(cli)	con_batch_tail_lines(cli_connect(cli))
/** Get when a connection's batch tail began. */
#define con_batch_tail_at(con)	((con)->con_batch_tail_at)
#define cli_batch_tail_at(cli)	con_batch_tail_at(cli_connect(cli))
/** Get the kind (1 + BatchMeterKind) of the batch opening waiting in a
 * connection's receive queue, 0 none. */
#define con_batch_wait(con)	((con)->con_batch_wait)
#define cli_batch_wait(cli)	con_batch_wait(cli_connect(cli))
/** Get a connection's client-batch meter clocks. */
#define con_batch_meter(con)	((con)->con_batch_meter)
/** Get a client's connection's client-batch meter clocks. */
#define cli_batch_meter(cli)	con_batch_meter(cli_connect(cli))
#define con_token_auth(con)	((con)->con_token_auth)
/** Get the client-only tags buffer for TAGMSG relay. */
#define con_client_tags(con)	((con)->con_client_tags)
/** Get the S2S @time as epoch milliseconds from incoming message. */
#define con_s2s_time_ms(con)	((con)->con_s2s_time_ms)
/** Get the S2S @msgid tag from incoming message. */
#define con_s2s_msgid(con)	((con)->con_s2s_msgid)
/** Get the full multi-msgid string from incoming message. */
#define con_s2s_multi_msgid(con) ((con)->con_s2s_multi_msgid)
/** Get the client-only tags from compact-tag ,C segment of incoming S2S message. */
#define con_s2s_client_tags(con) ((con)->con_s2s_client_tags)
/** Get the bouncer session ID hint from compact-tag ,S segment of incoming S2S message. */
#define con_s2s_sessid(con)      ((con)->con_s2s_sessid)
/** Get the multiline framing (flag + batch reference) from compact-tag ,M segment of incoming S2S message. */
#define con_s2s_ml(con)          ((con)->con_s2s_ml)
/** Get the bouncer hold mark from compact-tag ,H segment of incoming S2S message. */
#define con_s2s_held(con)        ((con)->con_s2s_held)
/** Get the multiline-fallback mark from compact-tag ,F segment of incoming S2S message. */
#define con_s2s_fallback(con)    ((con)->con_s2s_fallback)
#define con_s2s_statusmsg(con)   ((con)->con_s2s_statusmsg)
/** Get the link our last burst N for this local client carried a hold mark to. */
#define con_burst_stamp_link(con) ((con)->con_burst_stamp_link)
/** Get the hold mark that burst N carried. */
#define con_burst_stamp(con)     ((con)->con_burst_stamp)
/** Get the link incarnation the burst stamp was recorded for. */
#define con_burst_stamp_serial(con) ((con)->con_burst_stamp_serial)
/** Get the gated link whose N for this local client's nick was refused. */
#define con_burst_pin_link(con)  ((con)->con_burst_pin_link)
/** Get the hold mark that refusal was decided from. */
#define con_burst_pin(con)       ((con)->con_burst_pin)
/** Get the link incarnation the refusal was pinned for. */
#define con_burst_pin_serial(con) ((con)->con_burst_pin_serial)
/** Get the S2S batch ID from server. */
#define con_s2s_batch_id(con)	((con)->con_s2s_batch_id)
/** Get the S2S batch type from server. */
#define con_s2s_batch_type(con)	((con)->con_s2s_batch_type)
/** Get the pre-registration away state. */
#define con_pre_away(con)	((con)->con_pre_away)
/** Get the pre-registration away message. */
#define con_pre_away_msg(con)	((con)->con_pre_away_msg)
/** Get the time of the connection's last own-away event. */
#define con_pre_away_ms(con)	((con)->con_pre_away_ms)
/** Get the msgid of the connection's last own-away event. */
#define con_pre_away_msgid(con)	((con)->con_pre_away_msgid)
/** Get whether the connection's connect stamp is still withheld. */
#define con_connect_unstamped(con)	((con)->con_connect_unstamped)
/** Get the active draft/persistence profile name (per-connection). */
#define con_active_profile(con)	((con)->con_active_profile)
#define cli_active_profile(cli)	con_active_profile(cli_connect(cli))
#define con_attach_cursor(con)	((con)->con_attach_cursor)
#define cli_attach_cursor(cli)	con_attach_cursor(cli_connect(cli))
/** Get the multiline batch ID. */
#define con_ml_batch_id(con)	((con)->con_ml_batch_id)
/** Get the dead client batch reference. */
#define con_dead_batch_id(con)	((con)->con_dead_batch_id)
/** Make @a ref the connection's dead batch reference (ircd_strncpy(): the
 * slot holds a whole 64-byte reference). */
#define con_dead_batch_set(con, ref) \
  ircd_strncpy((con)->con_dead_batch_id, (ref), \
               sizeof((con)->con_dead_batch_id))
/** Forget the connection's dead batch reference. */
#define con_dead_batch_clear(con) ((con)->con_dead_batch_id[0] = '\0')
/** The line being handled (a PRIVMSG or NOTICE) is tagged with @a cli's
 * dead client batch reference (con_dead_batch_id), and not with the open
 * multiline batch's: it is ignored, as the client-batch specification
 * asks (m_privmsg(), mo_privmsg(), m_notice(), mo_notice()) -- for a
 * client the parser's dead-line rule does not hold for (no draft/multiline
 * in use, no multiline tail); one it holds for never gets there with such
 * a tag (multiline_dead_line()).  Needs <string.h>. */
#define MsgInDeadBatch(cli) \
  (cli_msg_batch_tag(cli)[0] != '\0' && cli_dead_batch_id(cli)[0] != '\0' \
   && 0 == strcmp(cli_msg_batch_tag(cli), cli_dead_batch_id(cli)) \
   && 0 != strcmp(cli_msg_batch_tag(cli), cli_ml_batch_id(cli)))
/** Get the multiline batch target. */
#define con_ml_target(con)	((con)->con_ml_target)
/** Get the multiline message list. */
#define con_ml_messages(con)	((con)->con_ml_messages)
/** Get the multiline message count. */
#define con_ml_msg_count(con)	((con)->con_ml_msg_count)
/** Get the multiline total bytes. */
#define con_ml_total_bytes(con)	((con)->con_ml_total_bytes)
/** Get the multiline batch start time. */
#define con_ml_batch_start(con)	((con)->con_ml_batch_start)
/** Get the open multiline batch's meter price (the sum of its members' prices). */
#define con_ml_cost(con)	((con)->con_ml_cost)
/** Get the open multiline batch's dead price (the sum of its members' dead prices). */
#define con_ml_dead_cost(con)	((con)->con_ml_dead_cost)
/** Get the label from BATCH +id for labeled-response on WARN. */
#define con_ml_label(con)	((con)->con_ml_label)
/** Get client-only tags from BATCH open command. */
#define con_ml_client_tags(con)	((con)->con_ml_client_tags)
/** Get the batch rate limit window start time. */
#define con_batch_minute(con)	((con)->con_batch_minute)
/** Get the batch count in current rate limit window. */
#define con_batch_count(con)	((con)->con_batch_count)
/** Get whether batch is NOTICE (1), PRIVMSG (0), or unset (-1). */
#define con_ml_is_notice(con)	((con)->con_ml_is_notice)
/** Get the count of client batches opened on the connection. */
#define con_batch_opened(con)	((con)->con_batch_opened)
/** Get the open client metadata batch (NULL when none). */
#define con_md_batch(con)	((con)->con_md_batch)
/** Get the current message @batch tag. */
#define con_msg_batch_tag(con)	((con)->con_msg_batch_tag)
/** Get the current message draft/multiline-concat flag. */
#define con_msg_concat(con)	((con)->con_msg_concat)
/** Get the labeled batch flag (1 if labeled_batch_start opened a batch). */
#define con_labeled_batch(con)	((con)->con_labeled_batch)
/** Get whether a metadata batch's SET pass steers command lines now. */
#define con_md_cmd_steer(con)	((con)->con_md_cmd_steer)
/** Get the frame enclosing the -set batch those lines take (0 = none). */
#define con_md_cmd_frame(con)	((con)->con_md_cmd_frame)
/** Get the depth of the labeled batch a forwarded label took over. */
#define con_fwd_adopted(con)	((con)->con_fwd_adopted)
/** Get the forwarded label FIFO array. */
#define con_fwd_labels(con)	((con)->con_fwd_labels)
/** Get WebSocket partial frame buffer. */
#define con_ws_frame_buf(con)	((con)->con_ws_frame_buf)
/** Get WebSocket partial frame buffer length. */
#define con_ws_frame_len(con)	((con)->con_ws_frame_len)
/** Get WebSocket fragment reassembly buffer. */
#define con_ws_frag_buf(con)	((con)->con_ws_frag_buf)
/** Get WebSocket fragment reassembly buffer length. */
#define con_ws_frag_len(con)	((con)->con_ws_frag_len)
/** Get WebSocket first fragment opcode. */
#define con_ws_frag_opcode(con)	((con)->con_ws_frag_opcode)
#define con_ws_ctl_since(con)	((con)->con_ws_ctl_since)
/** Get WebSocket handshake accumulation buffer. */
#define con_ws_hs_buf(con)	((con)->con_ws_hs_buf)
/** Get WebSocket handshake accumulation buffer length. */
#define con_ws_hs_len(con)	((con)->con_ws_hs_len)
#define con_ws_txrem(con)	((con)->con_ws_txrem)
#define con_ws_txrem_len(con)	((con)->con_ws_txrem_len)
#define con_ws_txrem_pos(con)	((con)->con_ws_txrem_pos)
/** Status of the WebSocket Close this socket ends with (0 = none set). */
#define con_ws_close_code(con)	((con)->con_ws_close_code)
/** Reason text of the WebSocket Close this socket ends with. */
#define con_ws_close_reason(con)	((con)->con_ws_close_reason)
/** Non-zero once the WebSocket Close frame has gone out on this socket. */
#define con_ws_close_sent(con)	((con)->con_ws_close_sent)
/** Get per-class recv classifier state. */
#define con_recv_state(con)     ((con)->con_recv_state)
/** Get tag-region byte count for the in-flight wire line. */
#define con_recv_tag_bytes(con) ((con)->con_recv_tag_bytes)
/** Get message-region byte count for the in-flight wire line. */
#define con_recv_msg_bytes(con) ((con)->con_recv_msg_bytes)

/* recv classifier states (con_recv_state) */
#define RECV_TAGS 0  /**< Inside @-region; before first SPACE on the line. */
#define RECV_MSG  1  /**< Inside message region; until \r\n. */

#define STAT_CONNECTING         0x001 /**< connecting to another server */
#define STAT_HANDSHAKE          0x002 /**< pass - server sent */
#define STAT_ME                 0x004 /**< this server */
#define STAT_UNKNOWN            0x008 /**< unidentified connection */
#define STAT_UNKNOWN_USER       0x010 /**< connection on a client port */
#define STAT_UNKNOWN_SERVER     0x020 /**< connection on a server port */
#define STAT_SERVER             0x040 /**< fully registered server */
#define STAT_USER               0x080 /**< fully registered user */

/*
 * status macros.
 */
/** Return non-zero if the client is registered. */
#define IsRegistered(x)         (cli_status(x) & (STAT_SERVER | STAT_USER))
/** Return non-zero if the client is an outbound connection that is
 * still connecting. */
#define IsConnecting(x)         (cli_status(x) == STAT_CONNECTING)
/** Return non-zero if the client is an outbound connection that has
 * sent our password. */
#define IsHandshake(x)          (cli_status(x) == STAT_HANDSHAKE)
/** Return non-zero if the client is this server. */
#define IsMe(x)                 (cli_status(x) == STAT_ME)
/** Return non-zero if the client has not yet registered. */
#define IsUnknown(x)            (cli_status(x) & \
        (STAT_UNKNOWN | STAT_UNKNOWN_USER | STAT_UNKNOWN_SERVER))
/** Return non-zero if the client is an unregistered connection on a
 * server port. */
#define IsServerPort(x)         (cli_status(x) == STAT_UNKNOWN_SERVER )
/** Return non-zero if the client is an unregistered connection on a
 * user port. */
#define IsUserPort(x)           (cli_status(x) == STAT_UNKNOWN_USER )
/** Return non-zero if the client is a real client connection. */
#define IsClient(x)             (cli_status(x) & \
        (STAT_HANDSHAKE | STAT_ME | STAT_UNKNOWN |\
         STAT_UNKNOWN_USER | STAT_UNKNOWN_SERVER | STAT_SERVER | STAT_USER))
/** Return non-zero if the client ignores flood limits. */
#define IsTrusted(x)            (cli_status(x) & \
        (STAT_CONNECTING | STAT_HANDSHAKE | STAT_ME | STAT_SERVER))
/** Return non-zero if the client is a registered server. */
#define IsServer(x)             (cli_status(x) == STAT_SERVER)
/** Return non-zero if the client is a registered user. */
#define IsUser(x)               (cli_status(x) == STAT_USER)


/** Mark a client with STAT_CONNECTING. */
#define SetConnecting(x)        (cli_status(x) = STAT_CONNECTING)
/** Mark a client with STAT_HANDSHAKE. */
#define SetHandshake(x)         (cli_status(x) = STAT_HANDSHAKE)
/** Mark a client with STAT_SERVER. */
#define SetServer(x)            (cli_status(x) = STAT_SERVER)
/** Mark a client with STAT_ME. */
#define SetMe(x)                (cli_status(x) = STAT_ME)
/** Mark a client with STAT_USER. */
#define SetUser(x)              (cli_status(x) = STAT_USER)

/** Return non-zero if a client is directly connected to me. */
#define MyConnect(x)    (cli_from(x) == (x))
/** Return non-zero if a client is a locally connected user. */
#define MyUser(x)       (MyConnect(x) && IsUser(x))
/** Return non-zero if a client is a locally connected IRC operator. */
#define MyOper(x)       (MyConnect(x) && IsOper(x))
/** Return protocol version used by a server. */
#define Protocol(x)     ((cli_serv(x))->prot)

/*
 * flags macros
 */
/** Set a flag in a client's flags. */
#define SetFlag(cli, flag)  FlagSet(&cli_flags(cli), flag)
/** Clear a flag from a client's flags. */
#define ClrFlag(cli, flag)  FlagClr(&cli_flags(cli), flag)
/** Return non-zero if a flag is set in a client's flags. */
#define HasFlag(cli, flag)  FlagHas(&cli_flags(cli), flag)

/** Return non-zero if the client is an IRC operator (global or local). */
#define IsAnOper(x)             (IsOper(x) || IsLocOp(x) || IsAdmin(x))
/** Return non-zero if the client's connection is blocked. */
#define IsBlocked(x)            HasFlag(x, FLAG_BLOCKED)
/** Return non-zero if the client's connection is still being burst. */
#define IsBurst(x)              HasFlag(x, FLAG_BURST)
/** Return non-zero if we have received the peer's entire burst but
 * not their EOB ack. */
#define IsBurstAck(x)           HasFlag(x, FLAG_BURST_ACK)
/** Return non-zero if we are still bursting to the client. */
#define IsBurstOrBurstAck(x)    (HasFlag(x, FLAG_BURST) || HasFlag(x, FLAG_BURST_ACK))
/** Return non-zero if the outbound burst is gated awaiting peer's BX F. */
#define IsBurstGated(x)         HasFlag(x, FLAG_BURST_GATED)
/** Return non-zero if the client has set mode +k (channel service). */
#define IsChannelService(x)     HasFlag(x, FLAG_CHSERV)
/** Return non-zero if the client's socket is disconnected. */
#define IsDead(x)               HasFlag(x, FLAG_DEADSOCKET)
/** Return non-zero if the client has set mode +d (deaf). */
#define IsDeaf(x)               HasFlag(x, FLAG_DEAF)
/** Return non-zero if the client has set mode +Y (no history storage). */
#define IsNoStorage(x)          HasFlag(x, FLAG_NOSTORAGE)
#define IsPMOptout(x)           HasFlag(x, FLAG_PM_OPTOUT)
/** Return non-zero if user prefers bouncer hold mode. */
#define IsBncHoldPref(x)        HasFlag(x, FLAG_BNC_HOLDPREF)
#define SetBncHoldPref(x)       SetFlag(x, FLAG_BNC_HOLDPREF)
#define ClearBncHoldPref(x)     ClrFlag(x, FLAG_BNC_HOLDPREF)
/** Return non-zero if client is a bouncer ghost (in HOLDING state). */
#define IsBouncerHold(x)        HasFlag(x, FLAG_BOUNCER_HOLD)
#define SetBouncerHold(x)       SetFlag(x, FLAG_BOUNCER_HOLD)
#define ClearBouncerHold(x)     ClrFlag(x, FLAG_BOUNCER_HOLD)
/** Return non-zero if client is an alias numeric for multi-server bouncer presence. */
#define IsBouncerAlias(x)       HasFlag(x, FLAG_BOUNCER_ALIAS)
/** Is @a to one of @a who's own local connections -- the user, or a
 * device of its session here (an alias whose primary it is)?  Who a
 * hidden (+D) member's JOIN, PART or KICK is shown to. */
#define IsOwnLocalConn(to, who) \
  (MyUser(to) && ((to) == (who) \
                  || (IsBouncerAlias(to) && cli_alias_primary(to) == (who))))
#define SetBouncerAlias(x)      SetFlag(x, FLAG_BOUNCER_ALIAS)
#define ClearBouncerAlias(x)    ClrFlag(x, FLAG_BOUNCER_ALIAS)
/** Return non-zero if local_clients should NOT be decremented when this
 *  Client is destroyed.  Set by bounce_hold_client after the inline
 *  --local_clients (so destroy doesn't double-decrement), and by
 *  bounce_create_ghost at boot (so destroy doesn't decrement a counter
 *  that was never bumped).  Cleared by bounce_revive when a new socket
 *  attaches and bumps local_clients again. */
#define IsNoLcDecrement(x)      HasFlag(x, FLAG_NO_LC_DECREMENT)
#define SetNoLcDecrement(x)     SetFlag(x, FLAG_NO_LC_DECREMENT)
#define ClearNoLcDecrement(x)   ClrFlag(x, FLAG_NO_LC_DECREMENT)
/** Return non-zero if client is being destroyed via bouncer-internal cleanup
 *  (silent ghost destroy, BX P-handled retire, etc.).  Suppresses standard
 *  QUIT broadcast on exit like FLAG_KILLED does, but does NOT trigger
 *  session-destroy semantics — only an actual network KILL (FLAG_KILLED)
 *  ends the entire session per design intent invariant #12. */
#define IsBouncerInternalDestroy(x)    HasFlag(x, FLAG_BOUNCER_INTERNAL_DESTROY)
#define SetBouncerInternalDestroy(x)   SetFlag(x, FLAG_BOUNCER_INTERNAL_DESTROY)
#define ClearBouncerInternalDestroy(x) ClrFlag(x, FLAG_BOUNCER_INTERNAL_DESTROY)
/** Return non-zero if the client has been IP-checked for clones. */
#define IsIPChecked(x)          HasFlag(x, FLAG_IPCHECK)
/** Return non-zero if we have received an ident response for the client. */
#define IsIdented(x)            HasFlag(x, FLAG_GOTID)
/** Return non-zero if the client has set mode +i (invisible). */
#define IsInvisible(x)          HasFlag(x, FLAG_INVISIBLE)
/** Return non-zero if the client caused a net.burst. */
#define IsJunction(x)           HasFlag(x, FLAG_JUNCTION)
/** Return non-zero if the client has set mode +O (local operator) locally. */
#define IsLocOp(x)              (MyConnect(x) && HasFlag(x, FLAG_LOCOP))
/** Return non-zero if the client has set mode +o (global operator). */
#define IsOper(x)               HasFlag(x, FLAG_OPER)
/** Return non-zero if the client has pending async OPER verification. */
#define IsOperPending(x)        HasFlag(x, FLAG_OPER_PENDING)
/** Return non-zero if the client has pending async WEBIRC verification. */
#define IsWebIRCPending(x)      HasFlag(x, FLAG_WEBIRC_PENDING)
/** Return non-zero if a WEBIRC from the client failed a block's password. */
#define IsWebIRCBadPass(x)      HasFlag(x, FLAG_WEBIRC_BADPASS)
/** Return non-zero if the client has pending async SETHOST verification. */
#define IsSetHostPending(x)     HasFlag(x, FLAG_SETHOST_PENDING)
/** Return non-zero if the client has an active UDP ping request. */
#define IsUPing(x)              HasFlag(x, FLAG_UPING)
/** Return non-zero if the client has no '\n' in its buffer. */
#define NoNewLine(x)            HasFlag(x, FLAG_NONL)
/** Return non-zero if the client has set mode +g (debugging). */
#define SendDebug(x)            HasFlag(x, FLAG_DEBUG)
/** Return non-zero if the client has set mode +s (server notices). */
#define SendServNotice(x)       HasFlag(x, FLAG_SERVNOTICE)
/** Return non-zero if the client has set mode +w (wallops). */
#define SendWallops(x)          HasFlag(x, FLAG_WALLOP)
/** Return non-zero if the client has set mode +F (auto-follow relocations). */
/** Return non-zero if the client claims to be a hub. */
#define IsHub(x)                HasFlag(x, FLAG_HUB)
/** Return non-zero if the client understands IPv6 addresses in P10. */
#define IsIPv6(x)               HasFlag(x, FLAG_IPV6)
/** Return non-zero if the client claims to be a services server. */
#define IsService(x)            HasFlag(x, FLAG_SERVICE)
/** A service bot: carries the channel-service user mode (+k) or sits on a
 * server that announced itself as a service (SERVER ... +s).  Neither
 * needs a U-line. */
#define IsServiceClient(x)      (IsChannelService(x) \
                                 || (cli_user(x) && cli_user(x)->server \
                                     && IsService(cli_user(x)->server)))
/** Return non-zero if the client has oplevels support. */
#define IsOpLevels(x)           HasFlag(x, FLAG_OPLEVELS)
/** Return non-zero if the server supports P10 multiline batches. */
#define IsMultiline(x)          HasFlag(x, FLAG_MULTILINE)
/** Return non-zero if the server speaks IRCv3 message-tag wire extensions. */
#define IsIRCv3Aware(x)         HasFlag(x, FLAG_IRCV3AWARE)
/** Return non-zero if the server applies/relays RENAME without being
 * IRCv3-aware (e.g. X3 advertising 'r'). */
#define IsRenameCapable(x)      HasFlag(x, FLAG_RENAME_CAPABLE)
/** Return non-zero if the server emits BX F (reconcile-end) markers. */
#define IsBxfAware(x)           HasFlag(x, FLAG_BXF_AWARE)
/** Return non-zero if the server stamps and relays the bouncer hold mark. */
#define IsHoldMark(x)           HasFlag(x, FLAG_HOLDMARK)
/** Return non-zero if our SERVER line to this link announced 'H'. */
#define IsHoldMarkSent(x)       HasFlag(x, FLAG_HOLDMARK_SENT)
#define IsNickWriter(x)         HasFlag(x, FLAG_NICKWRITER)
/** Return non-zero if the server relays status messages as tagged
 * PRIVMSG/NOTICE ('S'). */
#define IsStatusMsgAware(x)     HasFlag(x, FLAG_STATUSMSG_AWARE)
/** Return non-zero if the server follows the relay rules for two
 * same-nick clients of one bouncer session ('K'). */
#define IsRelayRules(x)         HasFlag(x, FLAG_RELAY_RULES)
/** Return non-zero if the far end of this link announced 'Y'. */
#define IsRelayYield(x)         HasFlag(x, FLAG_RELAY_YIELD)
/** Return non-zero if our SERVER line to this link announced 'Y'. */
#define IsRelayYieldSent(x)     HasFlag(x, FLAG_RELAY_YIELD_SENT)
/** Return non-zero if both ends of this server link announced 'Y': the
 * yield rule across a server between holds over it. */
#define IsRelayYieldLink(x)     (IsRelayYield(x) && IsRelayYieldSent(x))
/** Return non-zero if the client has an account stamp. */
#define IsAccount(x)            HasFlag(x, FLAG_ACCOUNT)
/** Return non-zero if the client has set mode +x (hidden host). */
#define IsHiddenHost(x)         HasFlag(x, FLAG_HIDDENHOST)
/** Return non-zero if the client has set mode +W (whois notices). */
#define IsWhoisNotice(x)        HasFlag(x, FLAG_WHOIS_NOTICE)
/** Return non-zero if the client has set mode +H (hide oper status). */
#define IsHideOper(x)           HasFlag(x, FLAG_HIDE_OPER)
/** Return non-zero if the client has the channel hiding mode set. */
#define IsNoChan(x)		HasFlag(x, FLAG_NOCHAN)
/** Return non-zero if the client has the hidden idle time mode set. */
#define IsNoIdle(x)		HasFlag(x, FLAG_NOIDLE)
/** Return non-zero if the client supports extended NAMES */
#define IsNamesX(x)             HasFlag(x, FLAG_NAMESX)
/** Return non-zero if the client supports user-host NAMES */
#define IsUHNames(x)            HasFlag(x, FLAG_UHNAMES)
/** Return non-zero if the client is a WEBIRC client. */
#define IsWebIRC(x)             HasFlag(x, FLAG_WEBIRC)
/** Return non-zero if the client should use USER username as ident. */
#define IsWebIRCUserIdent(x)    HasFlag(x, FLAG_WEBIRC_USERIDENT)
/** Return non-zero if the client has had its IP address or host name changed. */
#define IsIPSpoofed(x)          HasFlag(x, FLAG_IPSPOOFED)
/** Return non-zero if the client only accepts messages from clients with an account. */
#define IsAccountOnly(x)	HasFlag(x, FLAG_ACCOUNTONLY)
/** Return non-zero if the client is private deaf */
#define IsPrivDeaf(x)           HasFlag(x, FLAG_PRIVDEAF)
/** Return non-zero if the client has set mode +q (common chans only). */
#define IsCommonChansOnly(x)    HasFlag(x, FLAG_COMMONCHANSONLY)
/** Return non-zero if the client has set +B. */
#define IsBot(x)                HasFlag(x, FLAG_BOT)
/** Return non-zero if the client has got GeoIP data. */
#define IsGeoIP(x)              HasFlag(x, FLAG_GEOIP)
/** Return non-zero if the client is an admin. */
#define IsAdmin(x)              HasFlag(x, FLAG_ADMIN)
/** Return non-zero if the client has set +X. */
#define IsXtraOp(x)             HasFlag(x, FLAG_XTRAOP)
/** Return non-zero if the client has set +L. */
#define IsNoLink(x)              HasFlag(x, FLAG_NOLINK)
/** Return non-zero if the client has a cloaked IP. */
#define IsCloakIP(x)            HasFlag(x, FLAG_CLOAKIP)
/** Return non-zero if the client has a cloaked host. */
#define IsCloakHost(x)          HasFlag(x, FLAG_CLOAKHOST)
/** Return non-zero if the client has a fake host. */
#define IsFakeHost(x)           HasFlag(x, FLAG_FAKEHOST)
/** Return non-zero if the client has a set host. */
#define IsSetHost(x)            HasFlag(x, FLAG_SETHOST)
/** Return non-zero if the client is connected via SSL. */
#define IsSSL(x)                HasFlag(x, FLAG_SSL)
/** Return non-zero if the client is connecting using STARTTLS. */
#define IsStartTLS(x)           HasFlag(x, FLAG_STARTTLS)
/** Return non-zero if the client still needs SSL_accept(). */
#define IsSSLNeedAccept(x)      HasFlag(x, FLAG_SSLNEEDACCEPT)
#define IsSSLNeedConnect(x)     HasFlag(x, FLAG_SSLNEEDCONNECT)
/** Return non-zero if the client is connected via WebSocket. */
#define IsWebSocket(x)          HasFlag(x, FLAG_WEBSOCKET)
/** Return non-zero if the client needs WebSocket handshake. */
#define IsWSNeedHandshake(x)    HasFlag(x, FLAG_WSNEEDHANDSHAKE)
/** Return non-zero if the WebSocket client uses text mode (vs binary). */
#define IsWSText(x)             HasFlag(x, FLAG_WSTEXT)
/** Return non-zero if the WebSocket client needs mode autodetection. */
#define IsWSAutodetect(x)       HasFlag(x, FLAG_WSAUTODETECT)
#define IsWSSniff(x)            HasFlag(x, FLAG_WSSNIFF)
/** Return non-zero if the client is IPcheck exempt. */
#define IsIPCheckExempt(x)      HasFlag(x, FLAG_IPCEXEMPT)
/** Return non-zero if the client is not IPcheck exempt. */
#define IsNotIPCheckExempt(x)   HasFlag(x, FLAG_IPCNOTEXEMPT)
/** Return non-zero if the client has completed SASL authentication. */
#define IsSASLComplete(x)       HasFlag(x, FLAG_SASLCOMPLETE)
/** Has the SASL exchange the connection's cookie belongs to completed?
 * The SASL-complete flag says the connection holds a completed login; a
 * REGISTER login (draft/account-registration) sets it too, possibly while
 * a SASL exchange is still in flight (FLAG_REGLOGIN), and a client that
 * starts another exchange beside its login -- after registration or
 * before it -- keeps it while that exchange runs (FLAG_SASLREAUTH):
 * either way that exchange has not completed, stays
 * abortable and times out.  (Every completion drops its cookie; an IAuth
 * success sets the flag as an exchange does.) */
#define IsSASLExchangeDone(x)   (IsSASLComplete(x) && !HasFlag(x, FLAG_REGLOGIN) \
                                 && !IsSASLReauth(x))
/** Return non-zero if the client's SASL exchange was started beside a login
 * it holds (a logged-in client's re-authentication, or a second exchange
 * before registration). */
#define IsSASLReauth(x)         HasFlag(x, FLAG_SASLREAUTH)
/** End the connection side of a SASL exchange, whatever ends it (a login,
 * a refusal, a failure, an abort, a timeout, an agent's split, a hold):
 * no cookie (a late answer for it reaches nobody), no start time, no
 * account named for it, no re-authentication mark.  Every place that
 * drops a cookie goes through this, so none of them leaves the mark
 * behind.  The timer, the agent and a local session are the caller's. */
#define EndSASLExchange(x)      do { cli_saslcookie(x) = 0; cli_saslstart(x) = 0; \
                                     cli_saslnamed(x)[0] = '\0'; \
                                     cli_saslnamedts(x) = 0; \
                                     ClearSASLReauth(x); \
                                     ClrFlag(x, FLAG_SASLREAUTHTOKEN); } while (0)
/** Return non-zero if the client has been marked. */
#define IsMarked(x)             HasFlag(x, FLAG_MARKED)
/** Return non-zero if the client cannot join channels. */
#define IsRestrictJoin(x)       HasFlag(x, FLAG_RESTRICT_JOIN)
/** Return non-zero if the client cannot send private PRIVMSG or NOTICE. */
#define IsRestrictPrivMsg(x)    HasFlag(x, FLAG_RESTRICT_PRIVMSG)
/** Return non-zero if the client cannot change his/her user modes. */
#define IsRestrictUMode(x)      HasFlag(x, FLAG_RESTRICT_UMODE)
/** Return non-zero if the client is temporarily shunned. */
#define IsTempShun(x)           HasFlag(x, FLAG_TEMPSHUN)
/** Return non-zero if the client /OPER'ed using a local O:Line. */
#define IsOperedLocal(x)        HasFlag(x, FLAG_OPERED_LOCAL)
/** Return non-zero if the client /OPER'ed using a remote O:Line. */
#define IsOperedRemote(x)       HasFlag(x, FLAG_OPERED_REMOTE)
/** Return non-zero if the server is NOOP'ed. */
#define IsServerNoop(x)         HasFlag(x, FLAG_SERVER_NOOP)
/** Return non-zero if the client's CTCP VERSION reply has been sent out. */
#define IsCVersionSent(x)       HasFlag(x, FLAG_SENT_CVERSION)
/** Return non-zero if the client is exempt from blocks (native DNSBL whitelist). */
#define IsDNSBLExempt(x)        HasFlag(x, FLAG_DNSBL_EXEMPT)
/** Return non-zero if the client has an active PING request. */
#define IsPingSent(x)           HasFlag(x, FLAG_PINGSENT)

/** Return non-zero if the client has operator or server privileges. */
#define IsPrivileged(x)         (IsAnOper(x) || IsServer(x))
/** Return non-zero if the client's host is hidden. */
#define HasHiddenHost(x)        (IsHiddenHost(x) && IsAccount(x))

/** Mark a client as having an in-progress net.burst. */
#define SetBurst(x)             SetFlag(x, FLAG_BURST)
/** Mark a client as being between EOB and EOB ACK. */
#define SetBurstAck(x)          SetFlag(x, FLAG_BURST_ACK)
/** Mark a server's outbound burst as gated on peer's BX F. */
#define SetBurstGated(x)        SetFlag(x, FLAG_BURST_GATED)
/** Mark a client as having mode +k (channel service). */
#define SetChannelService(x)    SetFlag(x, FLAG_CHSERV)
/** Mark a client as having mode +d (deaf). */
#define SetDeaf(x)              SetFlag(x, FLAG_DEAF)
/** Mark a client as having mode +Y (no history storage). */
#define SetNoStorage(x)         SetFlag(x, FLAG_NOSTORAGE)
#define SetPMOptout(x)          SetFlag(x, FLAG_PM_OPTOUT)
/** Mark a client as having mode +g (debugging). */
#define SetDebug(x)             SetFlag(x, FLAG_DEBUG)
/** Mark a client as having ident looked up. */
#define SetGotId(x)             SetFlag(x, FLAG_GOTID)
/** Mark a client as being IP-checked. */
#define SetIPChecked(x)         SetFlag(x, FLAG_IPCHECK)
/** Mark a client as having mode +i (invisible). */
#define SetInvisible(x)         SetFlag(x, FLAG_INVISIBLE)
/** Mark a client as causing a net.join. */
#define SetJunction(x)          SetFlag(x, FLAG_JUNCTION)
/** Mark a client as having mode +O (local operator). */
#define SetLocOp(x)             SetFlag(x, FLAG_LOCOP)
/** Mark a client as having mode +o (global operator). */
#define SetOper(x)              SetFlag(x, FLAG_OPER)
/** Mark a client as having pending async OPER verification. */
#define SetOperPending(x)       SetFlag(x, FLAG_OPER_PENDING)
/** Mark a client as having pending async WEBIRC verification. */
#define SetWebIRCPending(x)     SetFlag(x, FLAG_WEBIRC_PENDING)
/** Mark a client whose WEBIRC failed a block's password (handed to IAuth). */
#define SetWebIRCBadPass(x)     SetFlag(x, FLAG_WEBIRC_BADPASS)
/** Mark a client as having pending async SETHOST verification. */
#define SetSetHostPending(x)    SetFlag(x, FLAG_SETHOST_PENDING)
/** Mark a client as having a pending UDP ping. */
#define SetUPing(x)             SetFlag(x, FLAG_UPING)
/** Mark a client as having mode +w (wallops). */
#define SetWallops(x)           SetFlag(x, FLAG_WALLOP)
/** Mark a client as having mode +F (auto-follow relocations). */
/** Mark a client as having mode +s (server notices). */
#define SetServNotice(x)        SetFlag(x, FLAG_SERVNOTICE)
/** Mark a client as being a hub server. */
#define SetHub(x)               SetFlag(x, FLAG_HUB)
/** Mark a client as being an IPv6-grokking server. */
#define SetIPv6(x)              SetFlag(x, FLAG_IPV6)
/** Mark a client as being a services server. */
#define SetService(x)           SetFlag(x, FLAG_SERVICE)
/** Mark a client as having oplevels support. */
#define SetOpLevels(x)          SetFlag(x, FLAG_OPLEVELS)
/** Mark a server as supporting P10 multiline batches. */
#define SetMultiline(x)         SetFlag(x, FLAG_MULTILINE)
/** Mark a server as speaking IRCv3 message-tag wire extensions. */
#define SetIRCv3Aware(x)        SetFlag(x, FLAG_IRCV3AWARE)
/** Mark a server as applying/relaying RENAME without being IRCv3-aware. */
#define SetRenameCapable(x)     SetFlag(x, FLAG_RENAME_CAPABLE)
/** Mark a server as supporting the BX F handshake. */
#define SetBxfAware(x)          SetFlag(x, FLAG_BXF_AWARE)
/** Mark a server as stamping and relaying the bouncer hold mark. */
#define SetHoldMark(x)          SetFlag(x, FLAG_HOLDMARK)
/** Record that our SERVER line to this link announced 'H'. */
#define SetHoldMarkSent(x)      SetFlag(x, FLAG_HOLDMARK_SENT)
#define SetNickWriter(x)        SetFlag(x, FLAG_NICKWRITER)
/** Mark a server as relaying status messages as tagged PRIVMSG/NOTICE. */
#define SetStatusMsgAware(x)    SetFlag(x, FLAG_STATUSMSG_AWARE)
/** Mark a server as following the relay rules ('K'). */
#define SetRelayRules(x)        SetFlag(x, FLAG_RELAY_RULES)
/** Record that the far end of this link announced 'Y'. */
#define SetRelayYield(x)        SetFlag(x, FLAG_RELAY_YIELD)
/** Record that our SERVER line to this link announced 'Y'. */
#define SetRelayYieldSent(x)    SetFlag(x, FLAG_RELAY_YIELD_SENT)
/** Mark a client as having an account stamp. */
#define SetAccount(x)           SetFlag(x, FLAG_ACCOUNT)
/** Mark a client as having mode +x (hidden host). */
#define SetHiddenHost(x)        SetFlag(x, FLAG_HIDDENHOST)
/** Mark a client as having mode +W (whois notices). */
#define SetWhoisNotice(x)       SetFlag(x, FLAG_WHOIS_NOTICE)
/** Mark a client as having mode +H (hide oper status). */
#define SetHideOper(x)          SetFlag(x, FLAG_HIDE_OPER)
/** Mark a client as having the channel hiding mode set. */
#define SetNoChan(x)		SetFlag(x, FLAG_NOCHAN)
/** Mark a client as having the hidden idle time mode set. */
#define SetNoIdle(x)		SetFlag(x, FLAG_NOIDLE)
/** Mark a client as supporting extended NAMES. */
#define SetNamesX(x)            SetFlag(x, FLAG_NAMESX)
/** Mark a client as supporting user-host NAMES. */
#define SetUHNames(x)           SetFlag(x, FLAG_UHNAMES)
/** Mark a client as a WEBIRC client. */
#define SetWebIRC(x)            SetFlag(x, FLAG_WEBIRC)
/** Mark a client as having to use USER username as ident. */
#define SetWebIRCUserIdent(x)   SetFlag(x, FLAG_WEBIRC_USERIDENT)
/** Mark a client as having a spoofed IP or host name. */
#define SetIPSpoofed(x)         SetFlag(x, FLAG_IPSPOOFED)
/** Mark a client as only accepting messages from users with accounts. */
#define SetAccountOnly(x)	SetFlag(x, FLAG_ACCOUNTONLY)
/** Mark a client as being private deaf. */
#define SetPrivDeaf(x)          SetFlag(x, FLAG_PRIVDEAF)
/** Mark a client as having mode +q (common chans only). */
#define SetCommonChansOnly(x)   SetFlag(x, FLAG_COMMONCHANSONLY)
/** Mark a client as having mode +B (bot). */
#define SetBot(x)               SetFlag(x, FLAG_BOT)
/** Mark a client as having GeoIP data. */
#define SetGeoIP(x)             SetFlag(x, FLAG_GEOIP)
/** Mark a client as being an admin. */
#define SetAdmin(x)             SetFlag(x, FLAG_ADMIN)
/** Mark a client as having mode +X (XtraOp). */
#define SetXtraOp(x)            SetFlag(x, FLAG_XTRAOP)
/** Mark a client as having mode +L (No Redirect). */
#define SetNoLink(x)            SetFlag(x, FLAG_NOLINK)
/** Mark a client as having a cloaked IP. */
#define SetCloakIP(x)           SetFlag(x, FLAG_CLOAKIP)
/** Mark a client as having a cloaked host. */
#define SetCloakHost(x)         SetFlag(x, FLAG_CLOAKHOST)
/** Mark a client as having a fake host. */
#define SetFakeHost(x)          SetFlag(x, FLAG_FAKEHOST)
/** Mark a client as having a set host. */
#define SetSetHost(x)           SetFlag(x, FLAG_SETHOST)
/** Mark a client as having connected via SSL. */
#define SetSSL(x)               SetFlag(x, FLAG_SSL)
/** Mark a client as using STARTTLS. */
#define SetStartTLS(x)          SetFlag(x, FLAG_STARTTLS)
/** Mark a client as needing SSL_accept(). */
#define SetSSLNeedAccept(x)     SetFlag(x, FLAG_SSLNEEDACCEPT)
#define SetSSLNeedConnect(x)    SetFlag(x, FLAG_SSLNEEDCONNECT)
/** Mark a client as connected via WebSocket. */
#define SetWebSocket(x)         SetFlag(x, FLAG_WEBSOCKET)
/** Mark a client as needing WebSocket handshake. */
#define SetWSNeedHandshake(x)   SetFlag(x, FLAG_WSNEEDHANDSHAKE)
/** Mark a WebSocket client as using text mode. */
#define SetWSText(x)            SetFlag(x, FLAG_WSTEXT)
/** Mark a WebSocket client as needing mode autodetection. */
#define SetWSAutodetect(x)      SetFlag(x, FLAG_WSAUTODETECT)
#define SetWSSniff(x)           SetFlag(x, FLAG_WSSNIFF)
/** Mark a client as IPcheck exempt. */
#define SetIPCheckExempt(x)     SetFlag(x, FLAG_IPCEXEMPT)
/** Mark a client as not IPcheck exempt. */
#define SetNotIPCheckExempt(x)  SetFlag(x, FLAG_IPCNOTEXEMPT)
/** Mark a client as having completed SASL authentication. */
#define SetSASLComplete(x)      SetFlag(x, FLAG_SASLCOMPLETE)
/** Mark the client's SASL exchange as a logged-in client's re-authentication. */
#define SetSASLReauth(x)        SetFlag(x, FLAG_SASLREAUTH)
/** Mark a client as having been marked.. */
#define SetMarked(x)            SetFlag(x, FLAG_MARKED)
/** Mark a client as not being allowed to join channels. */
#define SetRestrictJoin(x)      SetFlag(x, FLAG_RESTRICT_JOIN)
/** Mark a client as not being allowed to send private PRIVMSG and NOTICE. */
#define SetRestrictPrivMsg(x)   SetFlag(x, FLAG_RESTRICT_PRIVMSG)
/** Mark a client as not being allowed to change user modes. */
#define SetRestrictUMode(x)     SetFlag(x, FLAG_RESTRICT_UMODE)
/** Mark a client as temporarily shunned. */
#define SetTempShun(x)          SetFlag(x, FLAG_TEMPSHUN)
/** Mark a client as having /OPER'ed using a local O:Line. */
#define SetOperedLocal(x)       SetFlag(x, FLAG_OPERED_LOCAL)
/** Mark a client as having /OPER'ed using a remote O:Line. */
#define SetOperedRemote(x)      SetFlag(x, FLAG_OPERED_REMOTE)
/** Mark a server as having been NOOP'ed. */
#define SetServerNoop(x)        SetFlag(x, FLAG_SERVER_NOOP)
/** Mark a client as having had it's CTCP VERSION sent out. */
#define SetCVersionSent(x)      SetFlag(x, FLAG_SENT_CVERSION)
/** Mark a client as exempt from blocks (native DNSBL whitelist). */
#define SetDNSBLExempt(x)       SetFlag(x, FLAG_DNSBL_EXEMPT)
/** Mark a client as having a pending PING. */
#define SetPingSent(x)          SetFlag(x, FLAG_PINGSENT)

/** Return non-zero if \a sptr sees \a acptr as an operator. */
#define SeeOper(sptr,acptr) (IsAnOper(acptr) && ((HasPriv(acptr, PRIV_DISPLAY) && \
                             !IsHideOper(acptr)) || HasPriv(sptr, PRIV_SEE_OPERS)))

/** Clear the client's net.burst in-progress flag. */
#define ClearBurst(x)           ClrFlag(x, FLAG_BURST)
/** Clear the client's between EOB and EOB ACK flag. */
#define ClearBurstAck(x)        ClrFlag(x, FLAG_BURST_ACK)
/** Clear the burst-gated flag (peer sent BX F; finish bursting now). */
#define ClearBurstGated(x)      ClrFlag(x, FLAG_BURST_GATED)
/** Remove mode +k (channel service) from the client. */
#define ClearChannelService(x)  ClrFlag(x, FLAG_CHSERV)
/** Remove mode +d (deaf) from the client. */
#define ClearDeaf(x)            ClrFlag(x, FLAG_DEAF)
/** Remove mode +Y (no history storage) from the client. */
#define ClearNoStorage(x)       ClrFlag(x, FLAG_NOSTORAGE)
#define ClearPMOptout(x)        ClrFlag(x, FLAG_PM_OPTOUT)
/** Remove mode +g (debugging) from the client. */
#define ClearDebug(x)           ClrFlag(x, FLAG_DEBUG)
/** Remove the client's IP-checked flag. */
#define ClearIPChecked(x)       ClrFlag(x, FLAG_IPCHECK)
/** Remove mode +i (invisible) from the client. */
#define ClearInvisible(x)       ClrFlag(x, FLAG_INVISIBLE)
/** Remove mode +O (local operator) from the client. */
#define ClearLocOp(x)           ClrFlag(x, FLAG_LOCOP)
/** Remove mode +o (global operator) from the client. */
#define ClearOper(x)            ClrFlag(x, FLAG_OPER)
/** Clear the client's pending async OPER verification flag. */
#define ClearOperPending(x)     ClrFlag(x, FLAG_OPER_PENDING)
/** Clear the client's pending async WEBIRC verification flag. */
#define ClearWebIRCPending(x)   ClrFlag(x, FLAG_WEBIRC_PENDING)
/** Clear the client's pending async SETHOST verification flag. */
#define ClearSetHostPending(x)  ClrFlag(x, FLAG_SETHOST_PENDING)
/** Clear the native DNSBL whitelist exemption. */
#define ClearDNSBLExempt(x)     ClrFlag(x, FLAG_DNSBL_EXEMPT)
/** Clear the client's pending UDP ping flag. */
#define ClearUPing(x)           ClrFlag(x, FLAG_UPING)
/** Remove mode +w (wallops) from the client. */
#define ClearWallops(x)         ClrFlag(x, FLAG_WALLOP)
/** Remove mode +F (auto-follow relocations) from the client. */
/** Remove mode +s (server notices) from the client. */
#define ClearServNotice(x)      ClrFlag(x, FLAG_SERVNOTICE)
/** Remove mode +x (hidden host) from the client. */
#define ClearHiddenHost(x)      ClrFlag(x, FLAG_HIDDENHOST)
/** Remove mode +W (whois notices) from the client. */
#define ClearWhoisNotice(x)     ClrFlag(x, FLAG_WHOIS_NOTICE)
/** Remove mode +H (hide oper status) from the client. */
#define ClearHideOper(x)        ClrFlag(x, FLAG_HIDE_OPER)
/** Remove mode +n (hide channels in whois) from the client. */
#define ClearNoChan(x)		ClrFlag(x, FLAG_NOCHAN)
/** Remove mode +I (hide idle time in whois) from the client. */
#define ClearNoIdle(x)		ClrFlag(x, FLAG_NOIDLE)
/** Client no longer supports extended names. */
#define ClearNamesX(x)          ClrFlag(x, FLAG_NAMESX)
/** Client no longer supports user-host names. */
#define ClearUHNames(x)         ClrFlag(x, FLAG_UHNAMES)
/** Client is no long a WEBIRC client. */
#define ClearWebIRC(x)          ClrFlag(x, FLAG_WEBIRC)
/** Client no longer has to use USER username as ident. */
#define ClearWebIRCUserIdent(x) ClrFlag(x, FLAG_WEBIRC_USERIDENT)
/** Client no longer has a spoofed IP or host name. */
#define ClearIPSpoofed(x)       ClrFlag(x, FLAG_IPSPOOFED)
/** Remove mode +R (only accept pms from users with an account) from the client. */
#define ClearAccountOnly(x)	ClrFlag(x, FLAG_ACCOUNTONLY)
/** Client is no longer private deaf. */
#define ClearPrivDeaf(x)        ClrFlag(x, FLAG_PRIVDEAF)
/** Remove mode +q (common chans only) from a client */
#define ClearCommonChansOnly(x) ClrFlag(x, FLAG_COMMONCHANSONLY)
/** Remove mode +B (bot) flag from the client */
#define ClearBot(x)             ClrFlag(x, FLAG_BOT)
/** Client no longer has GeoIP data. */
#define ClearGeoIP(x)           ClrFlag(x, FLAG_GEOIP)
/** Client is no long an admin. */
#define ClearAdmin(x)           ClrFlag(x, FLAG_ADMIN)
/** Remove mode +X (XtraOp) flag from client */
#define ClearXtraOp(x)          ClrFlag(x, FLAG_XTRAOP)
/** Remove mode +L (No Redirect) flag from client */
#define ClearNoLink(x)          ClrFlag(x, FLAG_NOLINK)
/** Client no longer has a cloaked IP. */
#define ClearCloakIP(x)         ClrFlag(x, FLAG_CLOAKIP)
/** Client no longer has a cloaked host. */
#define ClearCloakHost(x)       ClrFlag(x, FLAG_CLOAKHOST)
/** Client no longer has a fake host. */
#define ClearFakeHost(x)        ClrFlag(x, FLAG_FAKEHOST)
/** Client no longer has a set host. */
#define ClearSetHost(x)         ClrFlag(x, FLAG_SETHOST)
/** Client is no longer connected via SSL (this cannot be possible). */
#define ClearSSL(x)             ClrFlag(x, FLAG_SSL)
/** Client is no longer using STARTTLS. */
#define ClearStartTLS(x)        ClrFlag(x, FLAG_STARTTLS)
/** Client no longer needs SSL_accept(). */
#define ClearSSLNeedAccept(x)   ClrFlag(x, FLAG_SSLNEEDACCEPT)
#define ClearSSLNeedConnect(x)  ClrFlag(x, FLAG_SSLNEEDCONNECT)
/** Client no longer connected via WebSocket. */
#define ClearWebSocket(x)       ClrFlag(x, FLAG_WEBSOCKET)
/** Client no longer needs WebSocket handshake. */
#define ClearWSNeedHandshake(x) ClrFlag(x, FLAG_WSNEEDHANDSHAKE)
/** Clear WebSocket text mode flag. */
#define ClearWSText(x)          ClrFlag(x, FLAG_WSTEXT)
/** Clear WebSocket autodetect flag. */
#define ClearWSAutodetect(x)    ClrFlag(x, FLAG_WSAUTODETECT)
#define ClearWSSniff(x)         ClrFlag(x, FLAG_WSSNIFF)
/** Clear the client's join restriction. */
#define ClearRestrictJoin(x)    ClrFlag(x, FLAG_RESTRICT_JOIN)
/** Clear the client's PRIVMSG/NOTICE restriction. */
#define ClearRestrictPrivMsg(x) ClrFlag(x, FLAG_RESTRICT_PRIVMSG)
/** Clear the client's user mode restriction. */
#define ClearRestrictUMode(x)   ClrFlag(x, FLAG_RESTRICT_UMODE)
/** Client is no longer temporarily shunned. */
#define ClearTempShun(x)        ClrFlag(x, FLAG_TEMPSHUN)
/** Client is no longer OPER'ed using a local O:Line. */
#define ClearOperedLocal(x)     ClrFlag(x, FLAG_OPERED_LOCAL)
/** Client is no longet OPER'ed using a remote O:Line. */
#define ClearOperedRemote(x)    ClrFlag(x, FLAG_OPERED_REMOTE)
/** Server is no longer NOOP'ed. */
#define ClearServerNoop(x)      ClrFlag(x, FLAG_SERVER_NOOP)
/** Clear the client's pending PING flag. */
#define ClearPingSent(x)        ClrFlag(x, FLAG_PINGSENT)
/** Clear the client's HUB flag. */
#define ClearHub(x)             ClrFlag(x, FLAG_HUB)
/** Clear the client's OPLEVELS flag. */
#define ClearOpLevels(x)        ClrFlag(x, FLAG_OPLEVELS)
/** Clear the server's MULTILINE flag. */
#define ClearMultiline(x)       ClrFlag(x, FLAG_MULTILINE)
/** Clear the client's account status. */
#define ClearAccount(x)         ClrFlag(x, FLAG_ACCOUNT)
/** Clear the client's SASL authentication complete flag. */
#define ClearSASLComplete(x)    ClrFlag(x, FLAG_SASLCOMPLETE)
/** Clear the client's re-authentication mark. */
#define ClearSASLReauth(x)      ClrFlag(x, FLAG_SASLREAUTH)

/* free flags */
#define FREEFLAG_SOCKET	0x0001	/**< socket needs to be freed */
#define FREEFLAG_TIMER	0x0002	/**< timer needs to be freed */
#define FREEFLAG_SASLTIMER	0x0004	/**< SASL timer needs to be freed */

/* server notice stuff */

#define SNO_ADD         1       /**< Perform "or" on server notice mask. */
#define SNO_DEL         2       /**< Perform "and ~x" on server notice mask. */
#define SNO_SET         3       /**< Set server notice mask. */
                                /* DON'T CHANGE THESE VALUES ! */
                                /* THE CLIENTS DEPEND ON IT  ! */
#define SNO_OLDSNO      0x1     /**< unsorted old messages */
#define SNO_SERVKILL    0x2     /**< server kills (nick collisions) */
#define SNO_OPERKILL    0x4     /**< oper kills */
#define SNO_HACK2       0x8     /**< desyncs */
#define SNO_HACK3       0x10    /**< temporary desyncs */
#define SNO_UNAUTH      0x20    /**< unauthorized connections */
#define SNO_TCPCOMMON   0x40    /**< common TCP or socket errors */
#define SNO_TOOMANY     0x80    /**< too many connections */
#define SNO_HACK4       0x100   /**< Uworld actions on channels */
#define SNO_GLINE       0x200   /**< glines */
#define SNO_NETWORK     0x400   /**< net join/break, etc */
#define SNO_IPMISMATCH  0x800   /**< IP mismatches */
#define SNO_THROTTLE    0x1000  /**< host throttle add/remove notices */
#define SNO_OLDREALOP   0x2000  /**< old oper-only messages */
#define SNO_CONNEXIT    0x4000  /**< client connect/exit (ugh) */
#define SNO_AUTO        0x8000  /**< AUTO G-Lines */
#define SNO_DEBUG       0x10000 /**< debugging messages (DEBUGMODE only) */
#define SNO_NICKCHG     0x20000 /**< Nick change notices */
#define SNO_AUTH        0x40000 /**< IAuth notices */
#define SNO_WEBIRC      0x80000 /**< WebIRC notices */

/** Bitmask of all valid server notice bits. */
#ifdef DEBUGMODE
# define SNO_ALL        0xfffff
#else
# define SNO_ALL        0xeffff
#endif

/** Server notice bits allowed to normal users. */
#define SNO_USER        (SNO_ALL & ~SNO_OPER)

/** Server notice bits enabled by default for normal users. */
#define SNO_DEFAULT (SNO_NETWORK|SNO_OPERKILL|SNO_GLINE)
/** Server notice bits enabled by default for IRC operators. */
#define SNO_OPERDEFAULT (SNO_DEFAULT|SNO_HACK2|SNO_THROTTLE|SNO_OLDSNO)
/** Server notice bits reserved to IRC operators. */
#define SNO_OPER (SNO_CONNEXIT|SNO_OLDREALOP|SNO_AUTH)
/** Noisy server notice bits that cause other bits to be cleared during connect. */
#define SNO_NOISY (SNO_SERVKILL|SNO_UNAUTH)

/** Test whether a privilege has been granted to a client. */
#define HasPriv(cli, priv)  FlagHas(&cli_privs(cli), priv)
/** Grant a privilege to a client. */
#define SetPriv(cli, priv)  FlagSet(&cli_privs(cli), priv)
/** Revoke a privilege from a client. */
#define ClrPriv(cli, priv)  FlagClr(&cli_privs(cli), priv)

/** Used in setting and unsetting privs. */
#define PRIV_ADD 1
/** Used in setting and unsetting privs. */
#define PRIV_DEL 0

/** Test whether a client has a capability */
#define HasCap(cli, cap)    CapHas(cli_capab(cli), (cap))
/** Test whether a client has the capability active (union for bouncer sessions) */
#define CapActive(cli, cap) CapHas(cli_active(cli), (cap))
/** Test whether this specific connection has the capability (not the session union) */
#define CapOwnHas(cli, cap) CapHas(cli_active_own(cli), (cap))

/* Capabilities that depend on `batch`.  labeled-response, draft/multiline
 * and draft/event-playback each say: "This specification depends on the
 * batch capability which MUST be negotiated to use <it>.  The order of
 * capability negotiation is not significant and MUST NOT be enforced."
 * So the CAP REQ is ACKed whatever the state of `batch`, and the
 * capability is a no-op until `batch` is active too: it goes live the
 * moment both are active on the connection, in either order, and inert
 * again when the client drops `batch`.  While inert, the client is
 * treated exactly as a client that never requested the capability -- for
 * labeled-response: its label tag is ignored and the command runs, as for
 * a client with message-tags that sends a label without labeled-response
 * (the bare capability still lets it send tagged lines, parse.c).  The
 * decision is this connection's own (each bouncer device's), never the
 * session's.  Every test of one of these capabilities on a client goes
 * through its predicate below, not the bare capability bit -- with these
 * deliberate exceptions: parse.c's "may this client send tagged lines at
 * all" gate counts bare labeled-response (tag-awareness; the label itself
 * is gated); cap_dependents_drop() (send.c) compares the sets before and
 * after a CAP change; msgq.c's tag table strips a label= tag only a
 * predicate-gated sender could have written.  (The CAP LS value is
 * advertisement, and the BX U caps bits carry the raw bits; their readers
 * test multiline and batch together.) */

/** labeled-response and batch both in the capability set @a cs. */
#define CapSetLabeledResponseInUse(cs) \
  (CapHas((cs), CAP_LABELEDRESP) && CapHas((cs), CAP_BATCH))
/** labeled-response is in use on this connection: a label is accepted
 * from it and answered (labeled-response requires batch). */
#define LabeledResponseInUse(cli) CapSetLabeledResponseInUse(cli_active_own(cli))
/** draft/multiline is in use on this connection: it may send multiline
 * batches and is sent them (draft/multiline requires batch). */
#define MultilineInUse(cli) \
  (CapOwnHas((cli), CAP_DRAFT_MULTILINE) && CapOwnHas((cli), CAP_BATCH))
/** evilnet.github.io/metadata-batch is in use on this connection: its
 * batch= tags are read, a refused open records the dead metadata
 * reference, mr_batch() takes one before registration inside the
 * before-connect window and refuses the rest.  Asks
 * MetadataAware(), not a metadata capability of its own
 * (include/metadata.h) -- which holds only with batch too (CapActive(),
 * the same set as the connection's own: bounce_recompute_session_caps()).
 * Opening one tests batch on the connection's own set as well
 * (md_batch_open_allowed(), m_batch.c): the answer is a server-initiated
 * batch. */
#define MetadataBatchInUse(cli) \
  (CapOwnHas((cli), CAP_EVILNET_METADATA_BATCH) && MetadataAware(cli))
/** draft/event-playback is in use on this connection: its history
 * batches carry the stored events (JOIN, PART, ...); draft/event-playback
 * requires batch. */
#define EventPlaybackInUse(cli) \
  (CapOwnHas((cli), CAP_DRAFT_EVENTPLAYBACK) && CapOwnHas((cli), CAP_BATCH))

/** Test whether a client has no-implicit-names (ratified or legacy draft form).
 * IRCv3 spec ratified 2026-03-18 (#590); legacy draft/ form kept for
 * backward compat with clients that haven't updated yet. */
#define HasNoImplicitNames(cli) \
  (HasCap((cli), CAP_NOIMPLICITNAMES) || HasCap((cli), CAP_NOIMPLICITNAMES_LEGACY))

#define HIDE_IP 0 /**< Do not show IP address in get_client_name() */
#define SHOW_IP 1 /**< Show ident and IP address in get_client_name() */

extern const char* get_client_name(const struct Client* sptr, int showip);
/* The innermost batch open on @a cli's current answer, "" if none (send.c). */
extern const char *batch_current_id(struct Client *cli);
extern const char* client_get_default_umode(const struct Client* sptr);
extern int client_get_hidehostcomponents(const struct Client* sptr);
extern int client_get_ping(const struct Client* local_client);
extern void client_drop_sendq(struct Connection* con);
extern void client_add_sendq(struct Connection* con,
			     struct Connection** con_p);
extern void client_set_privs(struct Client *client, struct ConfItem *oper);
extern int client_report_privs(struct Client* to, struct Client* client);
extern void client_check_privs(struct Client *client, struct Client *replyto);
extern void client_send_privs(struct Client *from, struct Client *to, struct Client *client);
extern void client_check_marks(struct Client *client, struct Client *replyto);
extern void client_sendtoserv_privs(struct Client *client);
extern char *client_print_privs(struct Client *client);

extern int client_modify_priv_by_name(struct Client *who, char *priv, int what);
extern int clear_privs(struct Client *who);

/* True for a privilege name that exists only in this fork's priv table
 * (currently GITSYNC) and must never reach a legacy (non-IRCv3-aware)
 * server link. */
extern int priv_is_fork_only(const char *name);
/* Copy the whitespace-separated PRIVS token list \a in into \a out,
 * dropping any token (optionally '+'/'-'-prefixed, and/or a
 * comma-separated name list) that names a fork-only privilege. */
extern void privs_strip_fork_only(const char *in, char *out, size_t outlen);

#endif /* INCLUDED_client_h */

