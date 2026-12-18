/*
 * IRC - Internet Relay Chat, include/struct.h
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
 * Copyright (C) 1996 -1997 Carlo Wood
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
 * @brief Structure definitions for users and servers.
 * @version $Id: struct.h 1746 2007-01-15 03:08:23Z entrope $
 */
#ifndef INCLUDED_struct_h
#define INCLUDED_struct_h
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>      /* time_t */
#define INCLUDED_sys_types_h
#endif
#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"       /* sizes */
#endif
#ifndef INCLUDED_account_id_h
#include "account_id.h"      /* ACCOUNT_ID_LEN */
#endif

struct DLink;
struct Client;
struct User;
struct Membership;
struct SLink;
struct MdSyncLink;

struct RelayLeft;       /* bouncer_session.c: a kept client that left a link unanswered */

/** Describes a server on the network. */
struct Server {
  struct Client*  up;           /**< Server one closer to me */
  struct DLink*   down;         /**< List with downlink servers */
  struct DLink*   updown;       /**< own Dlink in up->serv->down struct */
  struct Client** client_list;  /**< List with client pointers on this server */
  struct User*    user;         /**< who activated this connection */
  time_t          timestamp;    /**< Remotely determined connect try time */
  time_t          ghost;        /**< Local time at which a new server
                                   caused a Ghost */
  int             lag;          /**< Approximation of the amount of lag to this server */
  unsigned int    clients;      /**< Number of clients on the server */
  unsigned short  prot;         /**< Major protocol */
  unsigned int    nn_mask;      /**< Number of clients supported by server, minus 1 */
  char          nn_capacity[4]; /**< Numeric representation of server capacity */

  int            asll_rtt;      /**< AsLL round-trip time */
  int            asll_to;       /**< AsLL upstream lag */
  int            asll_from;     /**< AsLL downstream lag */
  time_t         asll_last;     /**< Last time we sent or received an AsLL ping */

  char *last_error_msg;         /**< Allocated memory with last message receive with an ERROR */
  char by[NICKLEN + 1];         /**< Numnick of client who requested the link */
  char batch_id[32];            /**< IRCv3 batch ID for netjoin/netsplit */

  unsigned int ml_max_bytes;    /**< Remote server's MULTILINE_MAX_BYTES (0 = unknown/legacy) */
  unsigned int ml_max_lines;    /**< Remote server's MULTILINE_MAX_LINES (0 = unknown/legacy) */
  unsigned long link_serial;    /**< Direct link: which establishment of a link
                                     this is (server_estab), never reused; 0
                                     for a server behind another */
  unsigned char away_barrier;   /**< Direct link: the holder's away barrier
                                     PING is out and its PONG not read yet
                                     (bounce_away_restate_to(), W3 Task 16);
                                     its token names link_serial */
  unsigned char away_merge;     /**< Direct link: its away merge window is
                                     open (registration to barrier PONG): a
                                     session away decision due on a line
                                     from it waits for the PONG (W3 Task 16
                                     fix round 5).  Also read as "its
                                     server's answers to our burst can
                                     still be on their way" by the declined
                                     N's rules (bounce_relay_kept_left()) */
  struct RelayLeft *relay_left; /**< Direct link, until its barrier PONG:
                                     the clients that kept their nick here
                                     against an N it sent and left before
                                     it answered (bouncer_session.c,
                                     bounce_relay_kept_left()); freed at the
                                     PONG and with the link */

  struct MdSyncLink *mdsync;    /**< W4 stamped account-metadata sync state
                                     for this direct link (metadata_sync.h);
                                     lazily allocated, freed with the link */
  time_t          nickreq_alarm; /**< last BX W violation this direct link
                                     was reported for (one per minute) */
  unsigned int    nickreq_quiet; /**< violations not reported since */
};

/** Describes a user on the network. */
struct UserAwayEvent;   /* bouncer_session.c: a remote member's own-away event */

struct User {
  struct Client*     server;         /**< client structure of server */
  struct Client*     alias_primary;  /**< For alias numerics: pointer to the primary Client */
  struct Membership* channel;        /**< chain of channel pointer blocks */
  struct SLink*      invited;        /**< chain of invite pointer blocks */
  struct SLink*      watch;          /**< chain of watch pointer blocks */
  struct Ban*        silence;        /**< chain of silence pointer blocks */
  char*              away;           /**< pointer to away message */
  /** Another server's connection's OWN away state, as its server
   * replicates it (BX U aw=; W3 Task 16): what the server holding its
   * session's primary aggregates, and webpush judges attention by.  Never
   * set for a connection of ours, whose own state is its Connection's
   * con_pre_away (a remote client shares its link's Connection, #13). */
  unsigned char      own_away_known; /**< 1 once its server said */
  unsigned char      own_away;       /**< 0 present, 1 away, 2 AWAY * */
  /** Another server's user: the establishment of the link our burst last
   * introduced it to (struct Server link_serial, never reused; 0 none)
   * -- bounce_set_burst_n_hint(), read by bounce_relay_meets().  One
   * link at a time: a later burst to another link replaces it.  Never
   * set for a client of ours. */
  unsigned long      burst_intro_serial;
  /** Another server's user that kept its nick here against an N we
   * declined as the server between (bounce_relay_meets()): the numeric
   * that N introduced, "" none, and the establishment of the link it
   * came over (struct Server link_serial) -- bounce_relay_declined().
   * Read, and dropped, when this client leaves
   * (bounce_relay_kept_left()), which acts on it only until the
   * declined client's server has answered our burst.  The BX C that
   * makes the declined client a device marks it answered.  It stays
   * through a rebind that renumbers this client in place.  One at a
   * time: a later decline for this client replaces it. */
  char               relay_declined[6];
  unsigned long      relay_declined_serial;
  unsigned char      relay_declined_answered;
  char*              own_away_msg;   /**< its own text (state 1), or NULL */
  struct UserAwayEvent* own_away_ev; /**< the event its last report carried
                                      * (time, msgid), lazily; NULL none */
  char*              opername;       /**< pointer to /OPER user name */
  time_t             last;           /**< last time user sent a message */
  unsigned int       refcnt;         /**< Number of times this block is referenced */
  unsigned int       joined;         /**< number of channels joined */
  unsigned int       watches;        /**< Number of entrances in the watch list */
  unsigned int       invites;        /**< Number of channels we've been invited to */
  /** Remote account name.  Before registration is complete, this is
   * either empty or contains the username from the USER command.
   * After registration, that may be prefixed with ~ or it may be
   * overwritten with the ident response.
   */
  char               username[USERLEN + 1];
  char               host[HOSTLEN + 1];       /**< displayed hostname */
  char               realhost[HOSTLEN + 1];   /**< actual hostname */
  char               account[ACCOUNTLEN + 1]; /**< IRC account name */
  time_t             acc_create;              /**< IRC account timestamp */
  char               kc_id[ACCOUNT_ID_LEN + 1];  /**< Keycloak user id, compact; "" = unknown */
  char               swhois[BUFSIZE + 1];     /**< SWHOIS message */
  char               cloakip[HOSTLEN + 1];    /**< Cloaked IP */
  char               cloakhost[HOSTLEN + 1];  /**< Cloaked host */
  char               fakehost[HOSTLEN + 1];   /**< Fake host */
  char               sethost[HOSTLEN + USERLEN + 2]; /**< Set host */
};

/** Describes a Login on connect session on the network. */
struct LOCInfo {
  unsigned int       cookie;                      /**< Cookie sent to services */
  char               service[NICKLEN + 1];        /**< Service that we are querying */
  char               account[ACCOUNTLEN + 1];     /**< Account name we are trying to auth as */
  char               password[ACCPASSWDLEN + 1];  /**< Password we are using */
};

#endif /* INCLUDED_struct_h */
