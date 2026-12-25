/*
 * IRC - Internet Relay Chat, ircd/channel.h
 * Copyright (C) 1990 Jarkko Oikarinen
 * Copyright (C) 1996 - 1997 Carlo Wood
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
 * @brief Channel management and maintenance.
 * @version $Id: channel.h 1913 2009-07-04 22:46:00Z entrope $
 */
#ifndef INCLUDED_channel_h
#define INCLUDED_channel_h
#ifndef INCLUDED_ircd_defs_h
#include "ircd_defs.h"        /* NICKLEN */
#endif
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>
#define INCLUDED_sys_types_h
#endif
#include <sys/time.h>
#ifndef INCLUDED_res_h
#include "res.h"
#endif

struct SLink;
struct Client;
struct MetadataEntry;

/*
 * General defines
 */

#define MAXMODEPARAMS   6	/**< Maximum number of mode parameters */
#define MODEBUFLEN      200	/**< Maximum length of a mode */

#define KEYLEN          23	/**< Maximum length of a key */
#define CHANNELLEN      200	/**< Maximum length of a channel */

#define MAXJOINARGS	15 	/**< number of slots for join buffer */
#define STARTJOINLEN	10 	/**< fuzzy numbers */
#define STARTCREATELEN	20

/*
 * Macro's
 */

#define ChannelExists(n)        (0 != FindChannel(n))

#define CHFL_CHANOP             0x0001  /**< Channel operator */
#define CHFL_VOICE              0x0002  /**< the power to speak */
#define CHFL_DEOPPED            0x0004  /**< Is de-opped by a server */
#define CHFL_SERVOPOK           0x0008  /**< Server op allowed */
#define CHFL_ZOMBIE             0x0010  /**< Kicked from channel */
#define CHFL_UNTOLD             0x0020  /**< Made here by a swap for another
                                             server's client, whose own
                                             server has not been told: what
                                             we have of its side is not
                                             complete, or our burst to it
                                             is held back
                                             (bounce_settle_untold_channels()) */
#define CHFL_UNTOLD_JUDGED      0x0040  /**< ... and the channel lost its
                                             timestamp to a BURST that did
                                             not name the client */
#define CHFL_UNTOLD_REFUSED     0x0080  /**< ... whose modes shut the
                                             client out (the Net Rider
                                             rule) */
#define CHFL_UNTOLD_NAMED       0x0200  /**< ... or a BURST that did not
                                             lose named it: its own server
                                             has it in the channel */
#define CHFL_UNTOLD_WON_SSLONLY 0x0400  /**< ... and the BURST that won had
                                             +Z: judged at the settle, by
                                             the TLS of the client that is
                                             the primary then (a relay
                                             ask's answer can name another,
                                             bounce_relay_ask_begin()) */
#define CHFL_UNTOLD_MARKS       (CHFL_UNTOLD | CHFL_UNTOLD_JUDGED \
                                 | CHFL_UNTOLD_REFUSED | CHFL_UNTOLD_NAMED \
                                 | CHFL_UNTOLD_WON_SSLONLY)
#define CHFL_BURST_JOINED       0x0100  /**< Just joined by net.junction */
#define CHFL_BANNED             0x1000  /**< Channel member is banned */
#define CHFL_SILENCE_IPMASK     0x2000  /**< silence mask is a CIDR */
#define CHFL_BURST_ALREADY_OPPED	0x04000  
					/**< In oob BURST, but was already 
					 * joined and opped 
					 */
#define CHFL_BURST_ALREADY_VOICED	0x08000  
					/**, In oob BURST, but was already 
					 * joined and voiced 
					 */
#define CHFL_CHANNEL_MANAGER	0x10000	/**< Set when creating channel or using 
					 * Apass 
					 */
#define CHFL_USER_PARTING       0x20000 /**< User is already parting that 
					 * channel 
					 */
#define CHFL_DELAYED            0x40000 /**< User's join message is delayed */
#define CHFL_HOLDING            0x80000 /**< User membership held during bouncer disconnect */
#define CHFL_ALIAS              0x100000 /**< Alias numeric — invisible member for multi-server bouncer */

#define CHFL_BURST_ALREADY_HALFOPPED	0x400000
					/**< In oob BURST, but was already
					 * joined and halfopped
					 */
#define CHFL_HALFOP             0x800000 /**< Channel half operator */

#define CHFL_OVERLAP         (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE)
#define CHFL_VOICED_OR_OPPED (CHFL_CHANOP | CHFL_HALFOP | CHFL_VOICE)

#define MBFL_BANVALID           0x0001  /**< MBFL_BANNED bit is valid */
#define MBFL_BANNED             0x0002  /**< Channel member is banned */
#define MBFL_BANVALID_QUIET     0x0004  /**< MBFL_BANNED_QUIET bit is valid */
#define MBFL_BANNED_QUIET       0x0008  /**< Channel member is banned from speaking */
#define MBFL_BANVALID_NICK      0x0010  /**< MBFL_BANNED_NICK bit is valid */
#define MBFL_BANNED_NICK        0x0020  /**< Channel member is banned from changing nick */
#define MBFL_EXCEPTVALID        0x0040 /**< MBFL_EXCEPTED is valid */
#define MBFL_EXCEPTED           0x0080 /**< Channel member is ban excepted */
#define MBFL_EXCEPTVALID_QUIET  0x0100 /**< MBFL_EXCEPTED_QUIET is valid */
#define MBFL_EXCEPTED_QUIET     0x0200 /**< Channel member is ban excepted */
#define MBFL_EXCEPTVALID_NICK   0x0400 /**< MBFL_EXCEPTED_NICK is valid */
#define MBFL_EXCEPTED_NICK      0x0800 /**< Channel member is ban excepted */
#define MBFL_BANCACHE_OPER      0x1000 /**< The valid verdicts were found while
                                        *   the user was an oper */

/* Channel Visibility macros */

#define MODE_CHANOP     CHFL_CHANOP	/**< +o Chanop */
#define MODE_VOICE      CHFL_VOICE	/**< +v Voice */
#define MODE_PRIVATE    0x0004		/**< +p Private */
#define MODE_SECRET     0x0008		/**< +s Secret */
#define MODE_MODERATED  0x0010		/**< +m Moderated */
#define MODE_TOPICLIMIT 0x0020		/**< +t Topic Limited */
#define MODE_INVITEONLY 0x0040		/**< +i Invite only */
#define MODE_NOPRIVMSGS 0x0080		/**< +n No Private Messages */
#define MODE_KEY        0x0100		/**< +k Keyed */
#define MODE_BAN        0x0200		/**< +b Ban */
#define MODE_LIMIT      0x0400		/**< +l Limit */
#define MODE_REGONLY    0x0800  	/**< Only +r users may join */
#define MODE_DELJOINS   0x1000  	/**< New join messages are delayed */
#define MODE_REGISTERED 0x2000  	/**< Channel marked as registered
					 * (for future semantic expansion) */
#define MODE_SAVE	0x20000		/**< save this mode-with-arg 'til 
					 * later */
#define MODE_FREE	0x40000 	/**< string needs to be passed to 
					 * MyFree() */
#define MODE_BURSTADDED	0x80000		/**< channel was created by a BURST */
#define MODE_UPASS	0x100000
#define MODE_APASS	0x200000
#define MODE_WASDELJOINS 0x400000 	/**< Not DELJOINS, but some joins 
					 * pending */

#define MODE_HALFOP     CHFL_HALFOP     /**< +h Halfop */
#define MODE_EXCEPT     0x1000000       /**< +e Ban exception */
#define MODE_REDIRECT   0x2000000       /**< +L Channel redirect */

#define EXMODE_ADMINONLY    0x00000001	/**< +a User mode +a only may join */
#define EXMODE_OPERONLY     0x00000002	/**< +O User mode +o only may join */
#define EXMODE_REGMODERATED 0x00000004	/**< +M Like +m but allows registered users too */
#define EXMODE_NONOTICES    0x00000008	/**< +N No notices allowed to the channel */
#define EXMODE_PERSIST      0x00000010  /**< +z Channel remains even if empty */
#define EXMODE_SSLONLY      0x00000020  /**< +Z Only SSL users (user mode +z) may join */
#define EXMODE_NOQUITPARTS  0x00000040  /**< +Q Strip QUIT/PART messages */
#define EXMODE_NOCTCPS      0x00000080  /**< +C Block CTCP messages */
#define EXMODE_NOMULTITARG  0x00000100  /**< +T Block messages with a list of targets */
#define EXMODE_NOCOLOR      0x00000200  /**< +c Block messages containing color */
#define EXMODE_STRIPCOLOR   0x00000400  /**< +S Strip color from messages */
#define EXMODE_PUBLICHISTORY 0x00000800 /**< +H Public history (bypass membership checks) */
#define EXMODE_NOSTORAGE    0x00001000  /**< +P No message storage in chathistory */

/** mode flags which take another parameter (With PARAmeterS)
 */
#define MODE_WPARAS     (MODE_CHANOP|MODE_HALFOP|MODE_VOICE|MODE_BAN|MODE_KEY|MODE_LIMIT|MODE_APASS|MODE_UPASS)

/** Available Channel modes */
#define infochanmodes feature_bool(FEAT_OPLEVELS) ? "AabCcDdhHikLlMmNnOopPQRrSsTtUvZz" : "abCcDdhHikLlMmNnOopPQRrSsTtvZz"
/** Available Channel modes that take parameters */
#define infochanmodeswithparams feature_bool(FEAT_OPLEVELS) ? \
                                (feature_bool(FEAT_HALFOPS) ? "AbhkLloUv" : "AbkLloUv") : \
                                (feature_bool(FEAT_HALFOPS) ? "bhkLlov" : "bkLlov")

#define HoldChannel(x)          (!(x))
/** name invisible */
#define SecretChannel(x)        ((x) && ((x)->mode.mode & MODE_SECRET))
/** channel not shown but names are */
#define HiddenChannel(x)        ((x) && ((x)->mode.mode & MODE_PRIVATE))
/** channel visible */
#define ShowChannel(v,c)        (PubChannel(c) || find_channel_member((v),(c)))
#define PubChannel(x)           ((!x) || ((x)->mode.mode & \
                                    (MODE_PRIVATE | MODE_SECRET)) == 0)

#define IsGlobalChannel(name)   (*(name) == '#')
#define IsLocalChannel(name)    (*(name) == '&')
#define IsChannelName(name)     (IsGlobalChannel(name) || IsLocalChannel(name))

typedef enum ChannelGetType {
  CGT_NO_CREATE,
  CGT_CREATE
} ChannelGetType;

/* used in SetMode() in channel.c and m_umode() in s_msg.c */

#define MODE_NULL      0
#define MODE_ADD       0x40000000
#define MODE_DEL       0x20000000

/* used in ListingArgs.flags */

#define LISTARG_TOPICLIMITS     0x0001
#define LISTARG_SHOWSECRET      0x0002
#define LISTARG_NEGATEWILDCARD  0x0004
#define LISTARG_SHOWMODES       0x0008

/**
 * Maximum acceptable lag time in seconds: A channel younger than
 * this is not protected against hacking admins.
 * Mainly here to check if the TS clocks really sync (otherwise this
 * will start causing HACK notices.
 * This value must be the same on all servers.
 *
 * This value has been increased to 1 day in order to distinguish this
 * "normal" type of HACK wallops / desyncs, from possiblity still
 * existing bugs.
 */
#define TS_LAG_TIME 86400



extern const char* const PartFmt1;
extern const char* const PartFmt2;
extern const char* const PartFmt1serv;
extern const char* const PartFmt2serv;


/*
 * Structures
 */

/** Information about a client on one channel
 *
 * This structure forms a sparse matrix with users down the side, and
 * channels across the top.  This matrix holds all the information about
 * which users are on what channels, and what modes that user has on that
 * channel (if they are op'd, voice'd and cached information if they are
 * banned or not)
 */
struct Membership {
  struct Client*     user;		/**< The user */
  struct Channel*    channel;		/**< The channel */
  struct Membership* next_member;	/**< The next user on this channel */
  struct Membership* prev_member;	/**< The previous user on this channel*/
  struct Membership* next_channel;	/**< Next channel this user is on */
  struct Membership* prev_channel;	/**< Previous channel this user is on*/
  unsigned int       status;		/**< Flags for op'd, voice'd, etc */
  unsigned int       banflags;          /**< Ban cache flags */
  unsigned short     oplevel;		/**< Op level */
  char               join_msgid[16];    /**< Msgid from the original JOIN */
  struct timeval     join_tv;           /**< Timestamp of the original JOIN */
};

#define MAXOPLEVELDIGITS    3
#define MAXOPLEVEL          999

#define IsZombie(x)         ((x)->status & CHFL_ZOMBIE) /**< see \ref zombie */
#define IsDeopped(x)        ((x)->status & CHFL_DEOPPED)
#define IsBanned(x)         ((x)->banflags & MBFL_BANNED)
#define IsBanValid(x)       ((x)->banflags & MBFL_BANVALID)
#define IsBannedQuiet(x)    ((x)->banflags & MBFL_BANNED_QUIET)
#define IsBanValidQuiet(x)  ((x)->banflags & MBFL_BANVALID_QUIET)
#define IsBannedNick(x)     ((x)->banflags & MBFL_BANNED_NICK)
#define IsBanValidNick(x)   ((x)->banflags & MBFL_BANVALID_NICK)
#define IsChanOp(x)         ((x)->status & CHFL_CHANOP)
#define IsHalfOp(x)         ((x)->status & CHFL_HALFOP)
#define ExtBanTypes(x)      ((x)->extbantype)
#define OpLevel(x)          ((x)->oplevel)
#define HasVoice(x)         ((x)->status & CHFL_VOICE)
#define IsServOpOk(x)       ((x)->status & CHFL_SERVOPOK)
#define IsBurstJoined(x)    ((x)->status & CHFL_BURST_JOINED)
#define IsVoicedOrOpped(x)  ((x)->status & CHFL_VOICED_OR_OPPED)
#define IsChannelManager(x) ((x)->status & CHFL_CHANNEL_MANAGER)
#define IsUserParting(x)    ((x)->status & CHFL_USER_PARTING)
#define IsDelayedJoin(x)    ((x)->status & CHFL_DELAYED)
#define IsMemberHolding(x)  ((x)->status & CHFL_HOLDING)
#define SetMemberHolding(x) ((x)->status |= CHFL_HOLDING)
#define ClearMemberHolding(x) ((x)->status &= ~CHFL_HOLDING)
#define IsMemberAlias(x)    ((x)->status & CHFL_ALIAS)
#define SetMemberAlias(x)   ((x)->status |= CHFL_ALIAS)
#define ClearMemberAlias(x) ((x)->status &= ~CHFL_ALIAS)
#define IsExcepted(x)       ((x)->banflags & MBFL_EXCEPTED)
#define IsExceptValid(x)    ((x)->banflags & MBFL_EXCEPTVALID)
#define IsExceptedQuiet(x)  ((x)->banflags & MBFL_EXCEPTED_QUIET)
#define IsExceptValidQuiet(x) ((x)->banflags & MBFL_EXCEPTVALID_QUIET)
#define IsExceptedNick(x)   ((x)->banflags & MBFL_EXCEPTED_NICK)
#define IsExceptValidNick(x) ((x)->banflags & MBFL_EXCEPTVALID_NICK)

#define SetBanned(x)        ((x)->banflags |= MBFL_BANNED)
#define SetBanValid(x)      ((x)->banflags |= MBFL_BANVALID)
#define SetBannedQuiet(x)   ((x)->banflags |= MBFL_BANNED_QUIET)
#define SetBanValidQuiet(x) ((x)->banflags |= MBFL_BANVALID_QUIET)
#define SetBannedNick(x)    ((x)->banflags |= MBFL_BANNED_NICK)
#define SetBanValidNick(x)  ((x)->banflags |= MBFL_BANVALID_NICK)
#define SetDeopped(x)       ((x)->status |= CHFL_DEOPPED)
#define SetServOpOk(x)      ((x)->status |= CHFL_SERVOPOK)
#define SetBurstJoined(x)   ((x)->status |= CHFL_BURST_JOINED)
#define SetZombie(x)        ((x)->status |= CHFL_ZOMBIE)
#define SetChannelManager(x) ((x)->status |= CHFL_CHANNEL_MANAGER)
#define SetOpLevel(x, v)    (void)((x)->oplevel = (v))
#define SetUserParting(x)   ((x)->status |= CHFL_USER_PARTING)
#define SetDelayedJoin(x)   ((x)->status |= CHFL_DELAYED)
#define SetExcepted(x)      ((x)->banflags |= MBFL_EXCEPTED)
#define SetExceptValid(x)   ((x)->banflags |= MBFL_EXCEPTVALID)
#define SetExceptedQuiet(x) ((x)->banflags |= MBFL_EXCEPTED_QUIET)
#define SetExceptValidQuiet(x) ((x)->banflags |= MBFL_EXCEPTVALID_QUIET)
#define SetExceptedNick(x)  ((x)->banflags |= MBFL_EXCEPTED_NICK)
#define SetExceptValidNick(x) ((x)->banflags |= MBFL_EXCEPTVALID_NICK)

#define ClearBanned(x)      ((x)->banflags &= ~MBFL_BANNED)
#define ClearBanValid(x)    ((x)->banflags &= ~MBFL_BANVALID)
#define ClearBannedQuiet(x) ((x)->banflags &= ~MBFL_BANNED_QUIET)
#define ClearBanValidQuiet(x) ((x)->banflags &= ~MBFL_BANVALID_QUIET)
#define ClearBannedNick(x)  ((x)->banflags &= ~MBFL_BANNED_NICK)
#define ClearBanValidNick(x)((x)->banflags &= ~MBFL_BANVALID_NICK)
#define ClearDeopped(x)     ((x)->status &= ~CHFL_DEOPPED)
#define ClearServOpOk(x)    ((x)->status &= ~CHFL_SERVOPOK)
#define ClearBurstJoined(x) ((x)->status &= ~CHFL_BURST_JOINED)
#define ClearDelayedJoin(x) ((x)->status &= ~CHFL_DELAYED)
#define ClearExcepted(x)    ((x)->banflags &= ~MBFL_EXCEPTED)
#define ClearExceptValid(x) ((x)->banflags &= ~MBFL_EXCEPTVALID)
#define ClearExceptedQuiet(x) ((x)->banflags &= ~MBFL_EXCEPTED_QUIET)
#define ClearExceptValidQuiet(x) ((x)->banflags &= ~MBFL_EXCEPTVALID_QUIET)
#define ClearExceptedNick(x) ((x)->banflags &= ~MBFL_EXCEPTED_NICK)
#define ClearExceptValidNick(x) ((x)->banflags &= ~MBFL_EXCEPTVALID_NICK)

/** Mode information for a channel */
struct Mode {
  unsigned int mode;
  unsigned int exmode;
  unsigned int limit;
  char key[KEYLEN + 1];
  char upass[KEYLEN + 1];
  char apass[KEYLEN + 1];
  char redir[CHANNELLEN + 1];
};

#define EBAN_NONE       0x00000000      /* Passed to find_ban() when no extended ban type is specified. */
#define EBAN_EXCEPTLIST 0x10000000      /* Only ever passed to find_ban() so wont conflic with EBAN_NOCHILD. */

#define EBAN_NOCHILD    0x10000000      /* Extended Ban cannot have a nested extended ban. */
#define EBAN_NEGATEMASK 0x20000000      /* Mask is negated (extended ban applies to users who do not match). */

#define EBAN_QUIET      0x00000001      /* Extended Ban quiets matching users. */
#define EBAN_NICK       0x00000002      /* Extended Ban stops matching users changing nick. */
#define EBAN_JOIN       0x00000010      /* Extended Ban checks the specified channels ban list. */
#define EBAN_ACCOUNT    0x00000020      /* Extended Ban matches against a users account names. */
#define EBAN_CHANNEL    0x00000040      /* Extended Ban matches against channels the user is a member of. */
#define EBAN_REALNAME   0x00000080      /* Extended Ban matches against a users real name. */
#define EBAN_MARK       0x00000100	/* Extended Ban matches marks on all users. */
#define EBAN_MARKUA     0x00000200	/* Extended Ban matches marks on unauthenticated users. */

#define EBAN_TYPES      0x000003FF      /* Mask of all extended ban types. */
#define EBAN_CRITERIA   0xF0000000      /* Mask of all extended ban criteria. */
#define EBAN_MASKTYPE   0x000003F0      /* Mask of all mask types. */
#define EBAN_ACTIVITY   0x0000000F      /* Mask of all extended bans that block a specific activity. */

struct ExtBanInfo {
  char banchar;
  int flags;
  int feat;
};

struct ExtBan {
  int flags;                              /**< Flags describing this extended ban. */
  unsigned int prefixlen;                 /**< Length of the extended ban prefix. */
  unsigned int nu_len;                    /**< length of nick!user part of mask. */
  char delimiter;                         /**< Character used as the delimiter. */
  char mask[NICKLEN+USERLEN+HOSTLEN+3];   /**< Mask to match the client against. */
};

#define BAN_IPMASK         0x0001  /**< ban mask is an IP-number mask */
#define BAN_OVERLAPPED     0x0002  /**< ban overlapped, need bounce */
#define BAN_BURSTED        0x0004  /**< Ban part of last BURST */
#define BAN_BURST_WIPEOUT  0x0008  /**< Ban will be wiped at EOB */
#define BAN_EXCEPTION      0x0010  /**< Ban is an exception */
#define BAN_EXTENDED       0x0020  /**< Ban is an Extended Ban */
#define BAN_DEL            0x4000  /**< Ban is being removed */
#define BAN_ADD            0x8000  /**< Ban is being added */

/** A single ban for a channel. */
struct Ban {
  struct Ban* next;           /**< next ban in the channel */
  struct irc_in_addr address; /**< address for BAN_IPMASK bans */
  struct ExtBan extban;       /**< extended ban info */
  time_t when;                /**< timestamp when ban was added */
  unsigned short flags;       /**< modifier flags for the ban */
  unsigned char nu_len;       /**< length of nick!user part of banstr */
  unsigned char addrbits;     /**< netmask length for BAN_IPMASK bans */
  char who[NICKLEN+1];        /**< name of client that set the ban */
  char banstr[NICKLEN+USERLEN+HOSTLEN+3];  /**< hostmask that the ban matches */
};

/** Information about a channel */
struct Channel {
  struct Channel*    next;	/**< next channel in the global channel list */
  struct Channel*    prev;	/**< previous channel */
  struct Channel*    hnext;	/**< Next channel in the hash table */
  struct DestructEvent* destruct_event;
  time_t             creationtime; /**< Creation time of this channel */
  time_t             topic_time;   /**< Modification time of the topic */
  unsigned int       users;	   /**< Number of clients on this channel */
  unsigned int       nonsslusers;  /**< Number of clients without user mode +z */
  unsigned int       authusers;    /**< Number of authenticated (logged-in) members */
  unsigned int       aliases;      /**< Number of CHFL_ALIAS members (not counted in users) */
  unsigned char      recv_open;    /**< This run has the channel's receive window
                                    *   open: a local member is here and the
                                    *   store keeps the channel's rows (W5 Task 9,
                                    *   Task 13 R43; history_recv_update) */
  unsigned char      recv_shut;    /**< The storage rule's channel half
                                    *   (channel_store_open) has failed at some
                                    *   point since the creation: a window never
                                    *   starts at the creation (R43) */
  int64_t            recv_open_since; /**< Where that window starts (epoch ms;
                                    *   0 while closed).  history_recv_covers
                                    *   reads it, never the record's copy, which
                                    *   a failed write can leave stale */
  struct Membership* members;	   /**< Pointer to the clients on this channel*/
  struct SLink*      invites;	   /**< List of invites on this channel */
  struct Ban*        banlist;      /**< List of bans on this channel */
  struct Ban*        exceptlist;   /**< List of excepts on this channel */
  struct Mode        mode;	   /**< This channels mode */
  char               topic[TOPICLEN + 1]; /**< Channels topic */
  char               topic_nick[NICKLEN + USERLEN + HOSTLEN + 3]; /**< Nick of the person who set
						*  The topic
						*/
  struct MetadataEntry* metadata;  /**< Channel metadata (draft/metadata-2) */
  struct MetadataEntry* metadata_dead; /**< Its tombstones (value NULL, the
                                        *   delete's stamp in st), and the
                                        *   CLEAR floor ("$cleared") */
  char               chname[1];	   /**< Dynamically allocated string of the
				     * channel name
				     */
};

/** Information about a /list in progress */
struct ListingArgs {
  time_t max_time;
  time_t min_time;
  unsigned int max_users;
  unsigned int min_users;
  unsigned int flags;
  time_t max_topic_time;
  time_t min_topic_time;
  unsigned int bucket;
  char wildcard[CHANNELLEN + 1];
  char batch_id[16]; /**< Labeled-response batch ID for async LIST */
};

struct ModeBuf {
  unsigned int		mb_add;		/**< Modes to add */
  unsigned int		mb_exadd;	/**< Extended modes to add */
  unsigned int		mb_rem;		/**< Modes to remove */
  unsigned int		mb_exrem;	/**< Extended modes to remove */
  struct Client	       *mb_source;	/**< Source of MODE changes */
  struct Client	       *mb_connect;	/**< Connection of MODE changes */
  struct Channel       *mb_channel;	/**< Channel they affect */
  unsigned int		mb_dest;	/**< Destination of MODE changes */
  unsigned int		mb_count;	/**< Number of modes w/args */
  int			mb_line_id_used; /**< A chunk took the line's msgid */
  char			mb_event_msgid[64]; /**< The event's msgid, if the
					 *   caller has one (modebuf_event) */
  uint64_t		mb_event_ms;	/**< ... and its time */
  struct {
    unsigned int	mbm_type;	/**< Type of argument */
    union {
      unsigned int	mbma_uint;	/**< A limit */
      char	       *mbma_string;	/**< A string */
      struct Client    *mbma_client;	/**< A client */
    }			mbm_arg;	/**< The mode argument */
    unsigned short      mbm_oplevel;    /**< Oplevel for a bounce */
  }			mb_modeargs[MAXMODEPARAMS];
					/**< A mode w/args */
};

#define MODEBUF_DEST_CHANNEL	0x00001	/**< Mode is flushed to channel */
#define MODEBUF_DEST_SERVER	0x00002	/**< Mode is flushed to server */

#define MODEBUF_DEST_OPMODE	0x00100	/**< Send server mode as OPMODE */
#define MODEBUF_DEST_DEOP	0x00200	/**< Deop the offender */
#define MODEBUF_DEST_BOUNCE	0x00400	/**< Bounce the modes */
#define MODEBUF_DEST_LOG	0x00800	/**< Log the mode changes to OPATH */

#define MODEBUF_DEST_HACK2	0x02000	/**< Send a HACK(2) notice, reverse */
#define MODEBUF_DEST_HACK3	0x04000	/**< Send a HACK(3) notice, TS == 0 */
#define MODEBUF_DEST_HACK4	0x08000	/**< Send a HACK(4) notice, TS == 0 */

#define MODEBUF_DEST_NOKEY	0x10000	/**< Don't send the real key */
#define MODEBUF_DEST_NOHISTORY	0x20000	/**< Shown, never stored in history:
					 *   what a BURST changed here */

#define MB_TYPE(mb, i)		((mb)->mb_modeargs[(i)].mbm_type)
#define MB_UINT(mb, i)		((mb)->mb_modeargs[(i)].mbm_arg.mbma_uint)
#define MB_STRING(mb, i)	((mb)->mb_modeargs[(i)].mbm_arg.mbma_string)
#define MB_CLIENT(mb, i)	((mb)->mb_modeargs[(i)].mbm_arg.mbma_client)
#define MB_OPLEVEL(mb, i)       ((mb)->mb_modeargs[(i)].mbm_oplevel)

/** A buffer represeting a list of joins to send */
struct JoinBuf {
  struct Client	       *jb_source;	/**< Source of joins (ie, joiner) */
  struct Client	       *jb_connect;	/**< Connection of joiner */
  unsigned int		jb_type;	/**< Type of join (JOIN or CREATE) */
  char		       *jb_comment;	/**< part comment */
  time_t		jb_create;	/**< Creation timestamp */
  unsigned int		jb_count;	/**< Number of channels */
  unsigned int		jb_strlen;	/**< length so far */
  struct Client	       *jb_alias_source; /**< Alias for split S2S delivery (NULL if none) */
  struct Client	       *jb_asker;	/**< Local connection whose own command the
					     joins/parts answer (labeled-response:
					     its copy carries the label); NULL when
					     none does (a server's, services') */
  char			jb_msgids[MAXJOINARGS][16]; /**< Per-channel msgids for S2S relay */
  uint64_t		jb_msgid_time_ms; /**< Timestamp for S2S tags (ms since epoch) */
  struct Channel       *jb_channels[MAXJOINARGS];
					/**< channels joined or whatever */
};

#define JOINBUF_TYPE_JOIN	0	/**< send JOINs */
#define JOINBUF_TYPE_CREATE	1	/**< send CREATEs */
#define JOINBUF_TYPE_PART	2	/**< send PARTs */
#define JOINBUF_TYPE_PARTALL	3	/**< send local PARTs, but not remote */

extern struct Channel* GlobalChannelList;
extern int             LocalChanOperMode;

/*
 * Proto types
 */
extern void channel_modes(struct Client *cptr, char *mbuf, char *pbuf,
                          int buflen, struct Channel *chptr,
			  struct Membership *member);
extern int set_mode(struct Client* cptr, struct Client* sptr,
                    struct Channel* chptr, int parc, char* parv[],
                    char* mbuf, char* pbuf, char* npbuf, int* badop);
extern void send_hack_notice(struct Client *cptr, struct Client *sptr,
                             int parc, char *parv[], int badop, int mtype);
extern struct Channel *get_channel(struct Client *cptr,
                                   char *chname, ChannelGetType flag);
extern int rename_channel(struct Channel **chptr_p, const char *newname);

/* Pending rename infrastructure (for services-authorized renames) */
struct PendingRename;
extern struct PendingRename *pending_rename_find(unsigned int cookie);
extern void pending_rename_complete(struct PendingRename *pr);
extern void pending_rename_deny(struct PendingRename *pr, const char *reason);
extern void pending_rename_client_exit(struct Client *cptr);
extern void pending_rename_server_exit(struct Client *server);
extern int rename_services_ac(struct Client *cptr, struct Client *sptr,
                              int parc, char *parv[]);

/* Relocation tombstones (evilnet.github.io/channel-relocate).  Called from
 * destruct_channel() so a tombstone channel that dies before its grace
 * period elapses takes its record and grace timer with it. */
extern void relocate_tombstone_channel_gone(struct Channel *chptr);

/* Called by server_finish_burst() right after a channel's BURST has been
 * sent to `cptr`: when the channel is a live tombstone, its record follows
 * (old name, creation timestamp, target, deadline). */
extern void relocate_burst(struct Client *cptr, struct Channel *chptr);

/* A relocation tombstone's record is bound to its channel, and to its
 * target, by name and creation timestamp, so whatever changes a channel's
 * creationtime calls one of these (ircd/m_rename.c, "A channel's creation
 * timestamp changes"): _ts_lost() BEFORE a channel is wiped for an older
 * timestamp (ms_burst(), ms_join()) -- a tombstone held for it is over;
 * relocate_channel_restamped() AFTER a timestamp is changed with the
 * channel left as it is (mode_parse(), ms_create(), ms_burst()'s
 * few-seconds rule) -- to an OLDER timestamp the records follow, to a
 * later one they do not.  _burst_done(): a BURST has been taken in (a
 * tombstone keeps its form, and one that was waiting for its channel gets
 * it). */
extern void relocate_tombstone_ts_lost(struct Channel *chptr);
extern void relocate_channel_restamped(struct Channel *chptr, time_t old_ts);
extern void relocate_tombstone_burst_done(struct Channel *chptr);

/* Status preservation (spec): called from do_join() when a LOCAL user's
 * own JOIN of `chptr` has succeeded.  If the user is, right now, a member
 * of a live tombstone that redirects to `chptr`, it is given in `chptr`
 * the status it holds there and is parted from the tombstone (a real
 * PART).  ircd/m_rename.c, "Following: live status, then part". */
extern void relocate_follow(struct Client *cptr, struct Client *sptr,
                            struct Channel *chptr);

/* Is `chptr` a live relocation tombstone?  do_join() forwards every JOIN
 * of one to its target, whatever the channel's limit: a tombstone admits
 * nobody (ircd/m_rename.c, "Who can be in a tombstone"). */
extern int relocate_is_tombstone(struct Channel *chptr);

/* What do_join() does with a local JOIN of `chptr`, asked before any
 * admission check: the ordinary rules, forward it to the redirect
 * whatever the limit (a live tombstone), or refuse it (a tombstone that
 * is detached from its target -- or is found, at this moment, to point at
 * a name another channel has taken). */
#define RELOCATE_JOIN_ORDINARY 0
#define RELOCATE_JOIN_FORWARD  1
#define RELOCATE_JOIN_REFUSE   2
extern int relocate_join_verdict(struct Channel *chptr);

/* Called wherever a MODE has just changed a channel's redirect
 * (mode.redir) or its persist flag (EXMODE_PERSIST): mode_parse_redir(),
 * mode_parse()'s exmode flush, CLEARMODE.  A tombstone that lost a mark
 * is ended there and then.  Not for a BURST's mode merge
 * (relocate_tombstone_burst_done() settles that). */
extern void relocate_tombstone_marks_changed(struct Channel *chptr);

extern struct Membership* find_member_link(struct Channel * chptr,
                                           const struct Client* cptr);
extern int sub1_from_channel(struct Channel* chptr);
extern int destruct_channel(struct Channel* chptr);
extern void add_user_to_channel(struct Channel* chptr, struct Client* who,
                                unsigned int flags, int oplevel);
/** Does @a chptr have a member this server is relayed the channel's
 * messages for: non-zombie, MyConnect (a local user, a local alias, a
 * local held ghost), not deaf (+d) and with no positive SILENCE mask?
 * What decides whether this server receives the channel's traffic (W5
 * Task 9): a remote alias membership (a BX V receiver's CHFL_ALIAS
 * member) never counts.  channel_has_local_interest() (the storage gate)
 * must never be narrower than this. */
extern int channel_has_local_member(const struct Channel *chptr);
/** Does @a chptr have a non-zombie member with MyConnect: a user, a local
 * bouncer device, a local held ghost -- deaf, silencing and +D members
 * included?  The local-interest half of the storage gate (W5 Task 13).
 * Never narrower than channel_has_local_member().  Storage covers what a
 * receive window claims because the window is channel_has_local_member()
 * AND channel_store_open(), and the gate is (ours OR
 * channel_has_local_interest()) AND the same channel_store_open() (R43). */
extern int channel_has_local_interest(const struct Channel *chptr);
/** The channel half of the storage rule (W5 Task 13, R43): not +P, and
 * with CHATHISTORY_REQUIRE_AUTH on an authenticated member or +H
 * (rcv_store_open).  Read by the storage gate and by the receive window,
 * which is open only while it holds: every input change re-decides the
 * window (channel_authusers_add, the ±H/±P mode writes, the feature). */
extern int channel_store_open(const struct Channel *chptr);
/** The storage gate for a channel row on a store (W5 Task 13): (@a ours
 * || channel_has_local_interest()) AND channel_store_open().  @a ours =
 * the event was made here: a local client's command, this server's own
 * act.  Per-user exclusions (+Y) stay at their sites.  Not used by CH W's
 * receiving side (process_write_forward), REDACT rows or PM stores. */
extern int channel_store_wanted(const struct Channel *chptr, int ours);
/** channel_store_wanted() for the row a member's own event (QUIT, NICK)
 * stores in @a member's channel: never while the member is hidden (+D)
 * or a zombie, the live lines' rule, nor in a +P channel. */
extern int channel_store_member_wanted(const struct Membership *member,
                                       int ours);
/** Whether a server with no store write-forwards a channel row (CH W):
 * @a ours || channel_has_local_interest() (rcv_forward_wanted) -- a row it
 * only relays toward other servers is not forwarded.  @a ours as for
 * channel_store_wanted(). */
extern int channel_forward_wanted(const struct Channel *chptr, int ours);
/** Add @a delta (+1 or -1; a decrement never goes below 0) to @a chptr's
 * authenticated-member count, and re-decide the receive window when the
 * count crosses 0 (it is an input of channel_store_open()).  Every change
 * of authusers goes through here. */
extern void channel_authusers_add(struct Channel *chptr, int delta);
/** @a chptr's extended modes were @a old_exmode before a write: re-decide
 * its receive window when +H or +P changed (R43). */
extern void channel_store_modes_changed(struct Channel *chptr,
                                        unsigned int old_exmode);
/** A local member's own relay state changed (+d, its first or last
 * positive SILENCE mask): re-decide the receive window of each of its
 * channels (history_recv_update). */
extern void channel_recv_member_changed(struct Client *cptr);
extern void make_zombie(struct Membership* member, struct Client* who,
                        struct Client* cptr, struct Client* sptr,
                        struct Channel* chptr);
extern struct Client* find_chasing(struct Client* sptr, const char* user, int* chasing);
void add_invite(struct Client *cptr, struct Channel *chptr);
int number_of_zombies(struct Channel *chptr);

extern const char* find_no_nickchange_channel(struct Client* cptr);
extern struct Membership* find_channel_member(struct Client* cptr, struct Channel* chptr);
extern int member_can_send_to_channel(struct Membership* member, int reveal);
extern void member_ban_cache_clear(struct Client *cptr);
extern int client_can_send_to_channel(struct Client *cptr, struct Channel *chptr, int reveal);
extern int join_sslonly_refused(const struct Channel *chptr,
                                struct Client *member, struct Client *asker);
extern int sslonly_drops_member(struct Channel *chptr,
                                const struct Membership *m);
extern void sslonly_drop_plaintext_devices(struct Channel *chptr);
extern void sslonly_drop_device_memberships(struct Client *device);
extern void sslonly_mode_changed(struct Channel *chptr,
                                 unsigned int old_exmode,
                                 const char *event_msgid, uint64_t event_ms);

extern void remove_user_from_channel(struct Client *sptr, struct Channel *chptr);
#ifdef USE_ROCKSDB
/* m_kick.c: one KICK row, "victim :comment", from src (&his for a server),
 * under the event's msgid and time (NULL / 0: minted here), when the
 * caller's storage gate said so (@a wanted: channel_store_wanted, judged
 * while the victim was still a member); +P at store time skips too. */
extern void channel_store_kick(struct Client *src, struct Channel *chptr,
                               const char *victim, const char *comment,
                               const char *msgid, uint64_t event_ms,
                               int wanted);
#endif
extern void remove_user_from_all_channels(struct Client* cptr);
extern void channel_account_adjust(struct Client *cptr, int delta);

extern int is_chan_op(struct Client *cptr, struct Channel *chptr);
extern struct Membership *find_acting_member(struct Channel *chptr,
                                             struct Client *cptr);
extern int is_zombie(struct Client *cptr, struct Channel *chptr);
extern int is_half_op(struct Client *cptr, struct Channel *chptr);
extern int has_voice(struct Client *cptr, struct Channel *chptr);
/*
   NOTE: pointer is compared, and not dereferenced, called by
   add_target with a void*, since targets could be anything,
   this function can't make any assumptions that it has a channel
*/
extern int IsInvited(struct Client* cptr, const void* chptr);
/** A channel that lost on TS drops its metadata (channel.c). */
extern void channel_metadata_ts_lost(struct Channel *chptr);
/** A server MODE re-dated the channel and sets +R: its in-memory
 * metadata goes, the store stays, the +R hook runs and subscribers are
 * told what changed (channel.c). */
extern void channel_metadata_redated(struct Channel *chptr, struct Client *cptr);
extern void send_channel_modes(struct Client *cptr, struct Channel *chptr);
extern char *pretty_mask(char *mask);
extern char *pretty_extmask(char *mask);
extern void del_invite(struct Client *cptr, struct Channel *chptr);
extern void list_set_default(void); /* this belongs elsewhere! */

extern void RevealDelayedJoinIfNeeded(struct Client *sptr, struct Channel *chptr,
                                      const char *event_msgid);
extern int channel_show_netrider_kick(struct Channel *chptr, struct Membership *member,
                                      struct Client *victim);
/* The KICK of a hidden (+D) member @a victim, from @a source: to the
 * victim's own local connections alone -- the user, if it is ours, and
 * the devices of its session here (IsOwnLocalConn) -- before the
 * membership goes.  The channel never saw the member, so nobody else is
 * told (H9). */
extern void channel_kick_hidden(struct Channel *chptr, struct Client *source,
                                struct Client *victim, const char *comment);
/* @a event_msgid: the msgid of the event that shows the member, when the
 * caller has minted it already; NULL for the line's own or the one the
 * event is about to mint (see channel.c). */
extern void RevealDelayedJoin(struct Membership *member, const char *event_msgid);
/* RevealDelayedJoin() with @a event_ms, the time @a event_msgid's event
 * is shown and stored at (0: its msgid's): the JOIN stays before it when
 * that time is not the msgid's (a line's that parse.c replaced). */
extern void RevealDelayedJoinAt(struct Membership *member,
                                const char *event_msgid, uint64_t event_ms);
extern void modebuf_event(struct ModeBuf *mbuf, const char *msgid,
                          uint64_t ms);
extern void CheckDelayedJoins(struct Channel *chan);

extern void modebuf_init(struct ModeBuf *mbuf, struct Client *source,
			 struct Client *connect, struct Channel *chan,
			 unsigned int dest);
extern void modebuf_mode(struct ModeBuf *mbuf, unsigned int mode);
extern void modebuf_exmode(struct ModeBuf *mbuf, unsigned int mode);
extern void modebuf_mode_uint(struct ModeBuf *mbuf, unsigned int mode,
			      unsigned int uint);
extern void modebuf_mode_string(struct ModeBuf *mbuf, unsigned int mode,
				char *string, int free);
extern void modebuf_mode_client(struct ModeBuf *mbuf, unsigned int mode,
				struct Client *client, int oplevel);
extern int modebuf_flush(struct ModeBuf *mbuf);
extern void modebuf_extract(struct ModeBuf *mbuf, char *buf, int oplevels);

extern void mode_ban_invalidate(struct Channel *chan);
extern void mode_except_invalidate(struct Channel *chan);
extern void mode_invite_clear(struct Channel *chan);

extern int mode_parse(struct ModeBuf *mbuf, struct Client *cptr,
		      struct Client *sptr, struct Channel *chptr,
		      int parc, char *parv[], unsigned int flags,
		      struct Membership* member);

#define MODE_PARSE_SET		0x01	/**< actually set channel modes */
#define MODE_PARSE_STRICT	0x02	/**< +m +n +t style not supported */
#define MODE_PARSE_FORCE	0x04	/**< force the mode to be applied */
#define MODE_PARSE_BOUNCE	0x08	/**< we will be bouncing the modes */
#define MODE_PARSE_NOTOPER	0x10	/**< send "not chanop" to user */
#define MODE_PARSE_NOTMEMBER	0x20	/**< send "not member" to user */
#define MODE_PARSE_WIPEOUT	0x40	/**< wipe out +k and +l during burst */
#define MODE_PARSE_BURST	0x80	/**< be even more strict w/extra args */
#define MODE_PARSE_ISHALFOP	0x100	/**< op and halfop differentiation */

extern int joinbuf_load_s2s_msgids(struct Client *cptr, char out[][16],
                                   int max);
extern void joinbuf_init(struct JoinBuf *jbuf, struct Client *source,
			 struct Client *connect, unsigned int type,
			 char *comment, time_t create);
extern void joinbuf_join(struct JoinBuf *jbuf, struct Channel *chan,
			 unsigned int flags);
extern int joinbuf_flush(struct JoinBuf *jbuf);
extern struct Ban *make_ban(const char *banstr);
extern struct Ban *find_ban(struct Client *cptr, struct Ban *banlist, int extbantype, int level);
extern int apply_ban(struct Ban **banlist, struct Ban *newban, int free);
extern int apply_except(struct Ban **banlist, struct Ban *newban, int do_free);
extern void free_ban(struct Ban *ban);

extern int SetAutoChanModes(struct Channel *chptr);
extern int common_chan_count(struct Client *a, struct Client *b, int max);

#endif /* INCLUDED_channel_h */
