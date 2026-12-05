/*
 * IRC - Internet Relay Chat, common/parse.c
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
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
 * @brief Parse input from IRC clients and other servers.
 * @version $Id: parse.c 1925 2010-01-02 20:33:10Z klmitch $
 */
#include "config.h"

#include "parse.h"
#include "recv_classify.h"
#include "m_batch.h"
#include "metadata.h"
#include "bouncer_session.h"
#include "capab.h"
#include "class.h"
#include "crdt_hlc.h"
#include "authtoken.h"
#include "batch_meter.h"
#include "client.h"
#include "forwarded_label.h"
#include "channel.h"
#include "handlers.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_chattr.h"
#include "ircd_features.h"
#include "fakelag.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "opercmds.h"
#include "querycmds.h"
#include "res.h"
#include "s_bsd.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_numeric.h"
#include "s_user.h"
#include "send.h"
#include "shun.h"
#include "struct.h"
#include "sys.h"
#include "whocmds.h"
#include "whowas.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <string.h>
#include <stdlib.h>

/*
 * Message Tree stuff mostly written by orabidoo, with changes by Dianora.
 * Adapted to Undernet, adding token support, etc by comstud 10/06/97
 *
 * completely rewritten June 2, 2003 - Dianora
 *
 * This has always just been a trie. Look at volume III of Knuth ACP
 *
 *
 * ok, you start out with an array of pointers, each one corresponds
 * to a letter at the current position in the command being examined.
 *
 * so roughly you have this for matching 'trie' or 'tie'
 *
 * 't' points -> [MessageTree *] 'r' -> [MessageTree *] -> 'i'
 *   -> [MessageTree *] -> [MessageTree *] -> 'e' and matches
 *
 *				 'i' -> [MessageTree *] -> 'e' and matches
 */

/** Number of children under a trie node. */
#define MAXPTRLEN	32	/* Must be a power of 2, and
				 * larger than 26 [a-z]|[A-Z]
				 * its used to allocate the set
				 * of pointers at each node of the tree
				 * There are MAXPTRLEN pointers at each node.
				 * Obviously, there have to be more pointers
				 * Than ASCII letters. 32 is a nice number
				 * since there is then no need to shift
				 * 'A'/'a' to base 0 index, at the expense
				 * of a few never used pointers. For a small
				 * parser like this, this is a good compromise
				 * and does make it somewhat faster.
				 *
				 * - Dianora
				 */

/** Node in the command lookup trie. */
struct MessageTree {
  struct Message *msg; /**< Message (if any) if the string ends now. */
  struct MessageTree *pointers[MAXPTRLEN]; /**< Child nodes for each letter. */
};

/** Root of command lookup trie. */
static struct MessageTree msg_tree;
static struct MessageTree tok_tree;

/** Array of all supported commands. */
struct Message msgtab[] = {
  {
    MSG_PRIVATE,
    TOK_PRIVATE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_privmsg, ms_privmsg, mo_privmsg, m_ignore },
    "<target> :<message> - Sends a message to a channel or a user",
  },
  {
    MSG_NICK,
    TOK_NICK,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_nick, m_nick, ms_nick, m_nick, m_ignore },
    "<nick> - Changes your nick"
  },
  {
    MSG_NOTICE,
    TOK_NOTICE,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_IGNORE, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_notice, m_notice, ms_notice, mo_notice, m_ignore },
    "<target> :<message> - Sends a message to a channel or a user",
  },
  {
    MSG_WALLCHOPS,
    TOK_WALLCHOPS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_wallchops, ms_wallchops, m_wallchops, m_ignore },
    "<channel> :<message> - Sends a message to all channel operators in the channel",
  },
  {
    MSG_WALLVOICES,
    TOK_WALLVOICES,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_wallvoices, ms_wallvoices, m_wallvoices, m_ignore },
    "<channel> :<message> - Sends a message to all voiced users in the channel",
  },
  {
    MSG_CPRIVMSG,
    TOK_CPRIVMSG,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_cprivmsg, m_ignore, m_cprivmsg, m_ignore },
    "<nick> <channel> :<message> - Whispers a message to one person as if it was sent to the given channel",
  },
  {
    MSG_CNOTICE,
    TOK_CNOTICE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_cnotice, m_ignore, m_cnotice, m_ignore },
    "<nick> <channel> :<message> - Whispers a message to one person as if it was sent to the given channel",
  },
  {
    MSG_JOIN,
    TOK_JOIN,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_join, ms_join, m_join, m_ignore },
    "<channel> - Joins a channel"
  },
  {
    MSG_MODE,
    TOK_MODE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_mode, ms_mode, m_mode, m_ignore },
    "<target> [<modestring> [<mode arguments>...]] - Changes the parameter of a user or channel"
  },
  {
    MSG_BURST,
    TOK_BURST,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_burst, m_ignore, m_ignore },
    ""
  },
  {
    MSG_CREATE,
    TOK_CREATE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_create, m_ignore, m_ignore },
    ""
  },
  {
    MSG_DESTRUCT,
    TOK_DESTRUCT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_destruct, m_ignore, m_ignore },
    ""
  },
  {
    MSG_QUIT,
    TOK_QUIT,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_quit, m_quit, ms_quit, m_quit, m_ignore },
    "[:<message>] - Disconnect from the network, optionally with a message."
  },
  {
    MSG_PART,
    TOK_PART,
    0, MAXPARA, MFLG_SLOW | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_part, ms_part, m_part, m_ignore },
    "<channel> [:<message>] - Leaves a channel, optionally with a message."
  },
  {
    MSG_TOPIC,
    TOK_TOPIC,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_topic, ms_topic, m_topic, m_ignore },
    "<channel> [:<new topic>] - Gets or sets the current topic of the channel."
  },
  {
    MSG_INVITE,
    TOK_INVITE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_invite, ms_invite, m_invite, m_ignore },
    "<nick> <channel> - Invites someone to join the channel."
  },
  {
    MSG_KICK,
    TOK_KICK,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_kick, ms_kick, m_kick, m_ignore },
    "<channel> <nick> - Kicks someone out of the channel."
  },
  {
    MSG_WALLOPS,
    TOK_WALLOPS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_wallops, mo_wallops, m_ignore },
    ":<message> - Sends a message to everyone"
  },
  {
    MSG_WALLUSERS,
    TOK_WALLUSERS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_wallusers, mo_wallusers, m_ignore },
    ":<message> - Sends a message to everyone"
  },
  {
    MSG_DESYNCH,
    TOK_DESYNCH,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_desynch, m_ignore, m_ignore },
    ""
  },
  {
    MSG_PING,
    TOK_PING,
    0, MAXPARA, MFLG_SLOW | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ping, m_ping, ms_ping, mo_ping, m_ignore },
    ""
  },
  {
    MSG_PONG,
    TOK_PONG,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_pong, m_pong, ms_pong, m_pong, m_ignore },
    ""
  },
  {
    MSG_ERROR,
    TOK_ERROR,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_error, m_ignore, ms_error, m_ignore, m_ignore },
    ""
  },
  {
    MSG_KILL,
    TOK_KILL,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_kill, mo_kill, m_ignore },
    "<nick> [:<reason>] - Disconnects someone else."
  },
  {
    MSG_USER,
    TOK_USER,
    0, MAXPARA, MFLG_SLOW | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_user, m_registered, m_ignore, m_registered, m_ignore },
    ""
  },
  {
    MSG_AWAY,
    TOK_AWAY,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mu_away, m_away, ms_away, m_away, m_ignore },
    "[:<reason>] - Marks yourself as away, or back."
  },
  {
    MSG_ISON,
    TOK_ISON,
    0, 1, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_ison, m_ignore, m_ison, m_ignore },
    "<nick> - Returns whether someone is online."
  },
  {
    MSG_SERVER,
    TOK_SERVER,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_server, m_registered, ms_server, m_registered, m_ignore },
    ""
  },
  {
    MSG_SQUIT,
    TOK_SQUIT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_squit, mo_squit, m_ignore },
    ""
  },
  {
    MSG_WHOIS,
    TOK_WHOIS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_whois, ms_whois, m_whois, m_ignore },
    "<nick> - Returns information on someone"
  },
  {
    MSG_WHO,
    TOK_WHO,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_who, m_ignore, m_who, m_ignore },
    "<nick> - Returns information on someone"
  },
  {
    MSG_WHOWAS,
    TOK_WHOWAS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_whowas, m_whowas, m_whowas, m_ignore },
    "<nick> - Returns information on someone who left the network"
  },
  {
    MSG_LIST,
    TOK_LIST,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_list, m_ignore, m_list, m_ignore },
    "- Lists all channels"
  },
  {
    MSG_NAMES,
    TOK_NAMES,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_names, m_names, m_names, m_ignore },
    "<channel> - Returns a list of users in the channel"
  },
  {
    MSG_USERHOST,
    TOK_USERHOST,
    0, 1, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_userhost, m_ignore, m_userhost, m_ignore },
    ""
  },
  {
    MSG_USERIP,
    TOK_USERIP,
    0, 1, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_userip, m_ignore, m_userip, m_ignore },
    ""
  },
  {
    MSG_TRACE,
    TOK_TRACE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_trace, ms_trace, mo_trace, m_ignore },
    "<server> - Returns the list of links between the local server and the other one"
  },
  {
    MSG_PASS,
    TOK_PASS,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_pass, m_registered, m_ignore, m_registered, m_ignore },
    ""
  },
  {
    MSG_LUSERS,
    TOK_LUSERS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_lusers, ms_lusers, m_lusers, m_ignore },
    "- Returns user statistics of the local server and the network"
  },
  {
    MSG_TIME,
    TOK_TIME,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_time, m_time, m_time, m_ignore },
    "- Returns the current time"
  },
  {
    MSG_SETTIME,
    TOK_SETTIME,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_settime, mo_settime, m_ignore },
    ""
  },
  {
    MSG_RPING,
    TOK_RPING,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_rping, mo_rping, m_ignore },
    ""
  },
  {
    MSG_RPONG,
    TOK_RPONG,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_ignore, ms_rpong, m_ignore, m_ignore },
    ""
  },
  {
    MSG_OPER,
    TOK_OPER,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_oper, ms_oper, mo_oper, m_ignore },
    ""
  },
  {
    MSG_CONNECT,
    TOK_CONNECT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_connect, mo_connect, m_ignore },
    ""
  },
  {
    MSG_MAP,
    TOK_MAP,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_map, m_ignore, m_map, m_ignore },
    "- Returns the complete tree of the network's server"
  },
  {
    MSG_VERSION,
    TOK_VERSION,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_version, m_version, ms_version, mo_version, m_ignore },
    "- Returns the version of the local server"
  },
  {
    MSG_STATS,
    TOK_STATS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_stats, m_stats, m_stats, m_ignore },
    ""
  },
  {
    MSG_LINKS,
    TOK_LINKS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_links, ms_links, m_links, m_ignore },
    "- Returns the list of server links in the network"
  },
  {
    MSG_ADMIN,
    TOK_ADMIN,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0,  NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_admin, m_admin, ms_admin, mo_admin, m_ignore },
    "- Returns details about the local administrator"
  },
  {
    MSG_HELP,
    TOK_HELP,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_help, m_ignore, m_help, m_ignore },
    "- Returns this message"
  },
  {
    MSG_INFO,
    TOK_INFO,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_info, ms_info, mo_info, m_ignore },
    "- Returns information about the local server"
  },
  {
    MSG_ISUPPORT,
    TOK_ISUPPORT,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_isupport, m_isupport, m_ignore, m_isupport, m_ignore },
    "- Returns ISUPPORT tokens (requires draft/extended-isupport cap)"
  },
  {
    MSG_MOTD,
    TOK_MOTD,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_motd, m_motd, m_motd, m_ignore },
    "- Returns the message of the day"
  },
  {
    MSG_CLOSE,
    TOK_CLOSE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_close, m_ignore },
    ""
  },
  {
    MSG_SILENCE,
    TOK_SILENCE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_silence, ms_silence, m_silence, m_ignore },
    ""
  },
  {
    MSG_GLINE,
    TOK_GLINE,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_gline, ms_gline, mo_gline, m_ignore },
    ""
  },
  {
    MSG_JUPE,
    TOK_JUPE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_jupe, mo_jupe, m_ignore },
    ""
  },
  {
    MSG_OPMODE,
    TOK_OPMODE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_opmode, mo_opmode, m_ignore },
    ""
  },
  {
    MSG_CLEARMODE,
    TOK_CLEARMODE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_clearmode, mo_clearmode, m_ignore },
    ""
  },
  {
    MSG_UPING,
    TOK_UPING,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_uping, mo_uping, m_ignore },
    ""
  },
  {
    MSG_END_OF_BURST,
    TOK_END_OF_BURST,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_end_of_burst, m_ignore, m_ignore },
    ""
  },
  {
    MSG_END_OF_BURST_ACK,
    TOK_END_OF_BURST_ACK,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_end_of_burst_ack, m_ignore, m_ignore },
    ""
  },
  {
    MSG_HASH,
    TOK_HASH,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_hash, m_hash, m_hash, m_ignore },
    ""
  },
  {
    MSG_REHASH,
    TOK_REHASH,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_rehash, mo_rehash, m_ignore },
    "- Reloads the server's configuration"
  },
#ifdef USE_LIBGIT2
  {
    MSG_GITSYNC,
    TOK_GITSYNC,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_gitsync, mo_gitsync, m_ignore },
    "- Triggers or shows status of gitsync"
  },
#endif
  {
    MSG_RESTART,
    TOK_RESTART,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_restart, m_ignore },
    "- Restarts the server"
  },
  {
    MSG_DIE,
    TOK_DIE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_die, m_ignore },
    "- Stops the server"
  },
  {
    MSG_PROTO,
    TOK_PROTO,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_proto, m_proto, m_proto, m_proto, m_ignore },
    ""
  },
  {
    MSG_SET,
    TOK_SET,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_set, m_ignore },
    ""
  },
  {
    MSG_RESET,
    TOK_RESET,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_reset, m_ignore },
    ""
  },
  {
    MSG_GET,
    TOK_GET,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_get, m_ignore },
    ""
  },
  {
    MSG_PRIVS,
    TOK_PRIVS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_privs, mo_privs, m_ignore },
    ""
  },
  {
    MSG_ACCOUNT,
    TOK_ACCOUNT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_account, m_ignore, m_ignore },
    ""
  },
  {
    MSG_CACHEINVAL,
    TOK_CACHEINVAL,
    0, MAXPARA, 0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_cacheinval, m_ignore, m_ignore },
    ""
  },
  {
    MSG_ASLL,
    TOK_ASLL,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_not_oper, ms_asll, mo_asll, m_ignore },
    ""
   },
  {
    MSG_XQUERY,
    TOK_XQUERY,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_xquery, mo_xquery, m_ignore },
    ""
  },
  {
    MSG_XREPLY,
    TOK_XREPLY,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_xreply, m_ignore, m_ignore },
    ""
  },
  {
    MSG_CAP,
    TOK_CAP,
    /* MFLG_NOSHUN: CAP is capability negotiation about the client's own
     * connection — it reaches no other user, reveals no one else's state,
     * and carries nothing worth silencing.  Without the exemption the shun
     * gate below drops post-registration CAP, which wedges clients: the
     * server itself sends CAP NEW/DEL to cap-notify clients (m_cap.c
     * cap_notify_flush) and then discards the CAP REQ its own notification
     * invited, leaving the client waiting on an ACK/NAK that never comes. */
    0, MAXPARA, MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_cap, m_cap, m_ignore, m_cap, m_ignore },
    ""
  },
  {
    MSG_ISNEF,
    TOK_ISNEF,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_isnef, m_ignore, m_isnef, m_ignore },
    ""
  },
  {
    MSG_CHECK,
    TOK_CHECK,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, mo_check, mo_check, m_ignore },
    ""
  },
  {
    MSG_STORE,
    TOK_STORE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, m_ignore, mo_store, m_ignore },
    "<DEFRAG|SYNC|GC|INFO> [history|metadata|all] - storage admin"
  },
  {
    MSG_PROTOCTL,
    TOK_PROTOCTL,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_protoctl, m_ignore, m_protoctl, m_ignore },
    ""
  },
  {
    MSG_SVSIDENT,
    TOK_SVSIDENT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsident, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSINFO,
    TOK_SVSINFO,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsinfo, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSQUIT,
    TOK_SVSQUIT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsquit, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SNO,
    TOK_SNO,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_sno, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SMO,
    TOK_SMO,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_smo, m_ignore, m_ignore },
    ""
  },
  {
    MSG_WEBIRC,
    TOK_WEBIRC,
    0, MAXPARA, MFLG_SLOW | MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_webirc, m_registered, m_ignore, m_registered, m_ignore },
    ""
  },
  {
    MSG_MARK,
    TOK_MARK,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_mark, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSNOOP,
    TOK_SVSNOOP,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsnoop, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSMODE,
    TOK_SVSMODE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsmode, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSNICK,
    TOK_SVSNICK,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsnick, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSPART,
    TOK_SVSPART,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svspart, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SVSJOIN,
    TOK_SVSJOIN,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_svsjoin, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SWHOIS,
    TOK_SWHOIS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_swhois, m_ignore, m_ignore },
    ""
  },
  {
    MSG_FAKE,
    TOK_FAKE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_fake, m_ignore, m_ignore },
    ""
  },
  {
    MSG_MKPASSWD,
    TOK_MKPASSWD,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_mkpasswd, m_ignore, m_mkpasswd, m_ignore },
    ""
  },
  {
    MSG_OPERMOTD,
    TOK_OPERMOTD,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_opermotd, m_opermotd, m_ignore },
    "- Returns the current Operator Message of the Day"
  },
  {
    MSG_RULES,
    TOK_RULES,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_rules, ms_rules, m_rules, m_ignore },
    "- Returns server rules"
  },
  {
    MSG_SHUN,
    TOK_SHUN,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_shun, ms_shun, mo_shun, m_ignore },
    ""
  },
  {
    MSG_SETHOST,
    TOK_SETHOST,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_sethost, m_ignore, mo_sethost, m_ignore },
    ""
  },
  {
    MSG_SETNAME,
    TOK_SETNAME,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_setname, ms_setname, m_setname, m_ignore },
    "- SETNAME :newrealname - Change your realname (GECOS)"
  },
  {
    MSG_TAGMSG,
    TOK_TAGMSG,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_tagmsg, ms_tagmsg, m_tagmsg, m_ignore },
    "- TAGMSG target - Send message with only tags (no content)"
  },
  {
    MSG_BATCH_CMD,
    TOK_BATCH_CMD,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_batch, m_batch, ms_batch, m_batch, m_ignore },
    "+id type [params] | -id - Start or end a message batch"
  },
  {
    MSG_MULTILINE,
    TOK_MULTILINE,
    0, MAXPARA, 0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_multiline, m_ignore, m_ignore },
    "S2S multiline batch relay - internal use only"
  },
  {
    MSG_CHATHISTORY,
    TOK_CHATHISTORY,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_chathistory, ms_chathistory, m_chathistory, m_ignore },
    "subcommand target ref [ref] limit - Query message history"
  },
  {
    MSG_SEARCH,
    TOK_SEARCH,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_search, m_ignore, m_search, m_ignore },
    "in=<target>[;from=<nick>][;text=<words>][;after=<ts>][;before=<ts>][;limit=<n>] - Search message history (soju.im/search)"
  },
  {
    MSG_HISTORY,
    TOK_HISTORY,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_history, m_ignore, m_history, m_ignore },
    "SET|GET #channel <setting> [value] - Manage history settings"
  },
  {
    MSG_REDACT,
    TOK_REDACT,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_redact, ms_redact, m_redact, m_ignore },
    "<target> <msgid> [:<reason>] - Redact a previously sent message"
  },
  {
    MSG_REGISTER,
    TOK_REGISTER,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_register, m_register, m_ignore, m_register, m_ignore },
    "<account> <email|*> <password> - Register an account"
  },
  {
    MSG_VERIFY,
    TOK_VERIFY,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_verify, m_verify, m_ignore, m_verify, m_ignore },
    "<account> <code> - Verify account registration"
  },
  {
    MSG_MARKREAD,
    TOK_MARKREAD,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_markread, ms_markread, m_markread, m_ignore },
    "<target> [timestamp=<ts>] - Get or set read marker for target"
  },
  {
    MSG_PRESENCE,
    TOK_PRESENCE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_ignore, ms_presencesync, m_ignore, m_ignore },
    "S2S-only: strict-presence interval replication"
  },
  {
    MSG_RENAME,
    TOK_RENAME,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_rename, ms_rename, m_rename, m_ignore },
    "<oldchannel> <newchannel> [:<reason>] - Rename a channel"
  },
  {
    MSG_RELOCATE,
    TOK_RELOCATE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, m_ignore, m_ignore, m_ignore },
    "<oldchannel> <newchannel> [:<reason>] - Server-to-client relocation notice (no client command)"
  },
  {
    MSG_TOMBSTONE,
    TOK_TOMBSTONE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_ignore, ms_tombstone, m_ignore, m_ignore },
    "S2S-only: a relocation tombstone, announced after its channel's BURST"
  },
  {
    MSG_METADATA,
    TOK_METADATA,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_metadata, m_metadata, ms_metadata, m_metadata, m_ignore },
    "<subcommand> [args] - Manage user/channel metadata"
  },
  {
    MSG_TOKEN,
    TOK_TOKEN,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { mr_token, m_token, ms_token, m_token, m_ignore },
    "SERVICELIST|GENERATE <service> [scope]|VALIDATE <service> :<token> - draft/authtoken"
  },
  {
    MSG_WEBPUSH,
    TOK_WEBPUSH,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_webpush, ms_webpush, m_webpush, m_ignore },
    "REGISTER|UNREGISTER <endpoint> [keys] - Manage web push subscriptions"
  },
  {
    MSG_BOUNCER,
    TOK_BOUNCER,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_bouncer, m_ignore, m_bouncer, m_ignore },
    "TOKEN|RESUME|LISTSESSIONS|DISCONNECT|SETNAME|SET|SETTINGS - Bouncer session management"
  },
  {
    MSG_PERSISTENCE,
    TOK_PERSISTENCE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE.  UNREG must accept ATTACH
     * during the SASL-success/pre-CAP-END window so clients can pin
     * an active profile before registration completes. */
    { m_persistence, m_persistence, m_ignore, m_persistence, m_ignore },
    "STATUS|GET|SET|ATTACH|DETACH|LIST|PROFILE|REPLAY - draft/persistence and its extras"
  },
  {
    MSG_BOUNCER_SESSION,
    TOK_BOUNCER_SESSION,
    0, MAXPARA, 0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_bouncer_session, m_ignore, m_ignore },
    "C|A|D|X|U <account> <sessid> [args] - S2S bouncer session sync"
  },
  {
    MSG_BOUNCER_TRANSFER,
    TOK_BOUNCER_TRANSFER,
    0, MAXPARA, 0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_bouncer_transfer, m_ignore, m_ignore },
    "C|X|P|N|U <args> - Bouncer alias/transfer management"
  },
  {
    MSG_FINGERPRINT,
    TOK_FINGERPRINT,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_fingerprint, m_ignore, m_fingerprint, m_ignore },
    ""
  },
  {
    MSG_STARTTLS,
    TOK_STARTTLS,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_starttls, m_registered, m_ignore, m_registered, m_ignore },
    ""
  },
  {
    MSG_WALLHOPS,
    TOK_WALLHOPS,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_wallhops, ms_wallhops, m_wallhops, m_ignore },
    "<channel> :<message> - Sends a message to all halfops in the channel",
  },
  {
    MSG_AUTHENTICATE,
    TOK_AUTHENTICATE,
    0, MAXPARA, MFLG_UNREG | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_authenticate, m_authenticate, m_ignore, m_authenticate, m_ignore },
    ""
  },
  {
    MSG_SASL,
    TOK_SASL,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_sasl, m_ignore, m_ignore },
    ""
  },
  {
    MSG_REMOVE,
    TOK_REMOVE,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_not_oper, ms_remove, mo_remove, m_ignore },
    ""
  },
  {
    MSG_WATCH,
    TOK_WATCH,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_watch, m_ignore, m_watch, m_ignore },
    ""
  },
  {
    MSG_MONITOR,
    TOK_MONITOR,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_monitor, m_ignore, m_monitor, m_ignore },
    ""
  },
  {
    MSG_ZLINE,
    TOK_ZLINE,
    0, MAXPARA,         0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_zline, ms_zline, mo_zline, m_ignore },
    ""
  },
  {
    MSG_IRCOPS,
    TOK_IRCOPS,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_unregistered, m_ircops, m_ignore, m_ircops, m_ignore },
    ""
  },
  {
    MSG_TEMPSHUN,
    TOK_TEMPSHUN,
    0, MAXPARA, MFLG_SLOW, 0, NULL,
   /* UNREG, CLIENT, SERVER, OPER, SERVICE */
   { m_unregistered, m_not_oper, ms_tempshun, mo_tempshun, m_ignore },
    ""
  },

  /* This command is an alias for QUIT during the unregistered part of
   * of the server.  This is because someone jumping via a broken web
   * proxy will send a 'POST' as their first command - which we will
   * obviously disconnect them immediately for, stopping people abusing
   * open gateways
   */
  {
    MSG_POST,
    TOK_POST,
    0, MAXPARA, MFLG_SLOW | MFLG_NOSHUN, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_quit, m_ignore, m_ignore, m_ignore, m_ignore },
    ""
  },
  /* These commands are currently unimplimented and have associated MSG/TOK
   * defines so we will define them here as m_ignore handlers
   */
  {
    MSG_DNS,
    TOK_DNS,
    0, MAXPARA, MFLG_SLOW | MFLG_IGNORE, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, m_ignore, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SERVLIST,
    TOK_SERVLIST,
    0, MAXPARA, MFLG_SLOW | MFLG_IGNORE, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, m_ignore, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SERVSET,
    TOK_SERVSET,
    0, MAXPARA, MFLG_SLOW | MFLG_IGNORE, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, m_ignore, m_ignore, m_ignore },
    ""
  },
  {
    MSG_SQUERY,
    TOK_SQUERY,
    0, MAXPARA, MFLG_SLOW | MFLG_IGNORE, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, m_ignore, m_ignore, m_ignore },
    ""
  },
  {
    MSG_BOUNCER_TRANSFER,
    TOK_BOUNCER_TRANSFER,
    0, MAXPARA, 0, 0, NULL,
    /* UNREG, CLIENT, SERVER, OPER, SERVICE */
    { m_ignore, m_ignore, ms_bouncer_transfer, m_ignore, m_ignore },
    ""
  },
  { 0 }
};

/** Array of command parameters. */
static char *para[MAXPARA + 2]; /* leave room for prefix and null */


/** Add a message to the lookup trie.
 * @param[in,out] mtree_p Trie node to insert under.
 * @param[in] msg_p Message to insert.
 * @param[in] cmd Text of command to insert.
 */
void
add_msg_element(struct MessageTree *mtree_p, struct Message *msg_p, char *cmd)
{
  struct MessageTree *ntree_p;

  if (*cmd == '\0')
  {
    mtree_p->msg = msg_p;
    return;
  }

  if ((ntree_p = mtree_p->pointers[*cmd & (MAXPTRLEN-1)]) != NULL)
  {
    add_msg_element(ntree_p, msg_p, cmd+1);
  }
  else
  {
    ntree_p = (struct MessageTree *)MyCalloc(sizeof(struct MessageTree), 1);
    mtree_p->pointers[*cmd & (MAXPTRLEN-1)] = ntree_p;
    add_msg_element(ntree_p, msg_p, cmd+1);
  }
}

/** Remove a message from the lookup trie.
 * @param[in,out] mtree_p Trie node to remove command from.
 * @param[in] cmd Text of command to remove.
 */
struct MessageTree *
del_msg_element(struct MessageTree *mtree_p, char *cmd)
{
  int slot = *cmd & (MAXPTRLEN-1);

  /* Either remove leaf message or from appropriate child. */
  if (*cmd == '\0')
    mtree_p->msg = NULL;
  else
    mtree_p->pointers[slot] = del_msg_element(mtree_p->pointers[slot], cmd + 1);

  /* If current message or any child still exists, keep this node. */
  if (mtree_p->msg)
    return mtree_p;
  for (slot = 0; slot < MAXPTRLEN; ++slot)
    if (mtree_p->pointers[slot])
      return mtree_p;

  /* Otherwise, if we're not a root node, free it and return null. */
  if (mtree_p != &msg_tree && mtree_p != &tok_tree)
    MyFree(mtree_p);
  return NULL;
}

/** Initialize the message lookup trie with all known commands. */
void
initmsgtree(void)
{
  int i;

  memset(&msg_tree, 0, sizeof(msg_tree));
  memset(&tok_tree, 0, sizeof(tok_tree));

  for (i = 0; msgtab[i].cmd != NULL ; i++)
  {
    add_msg_element(&msg_tree, &msgtab[i], msgtab[i].cmd);
    add_msg_element(&tok_tree, &msgtab[i], msgtab[i].tok);
  }
}

/** Look up a command in the message trie.
 * @param cmd Text of command to look up.
 * @param root Root of message trie.
 * @return Pointer to matching message, or NULL if non exists.
 */
static struct Message *
msg_tree_parse(char *cmd, struct MessageTree *root)
{
  struct MessageTree *mtree;

  for (mtree = root; mtree; mtree = mtree->pointers[(*cmd++) & (MAXPTRLEN-1)]) {
      if (*cmd == '\0' && mtree->msg)
          return mtree->msg;
      else if (!IsNickChar(*cmd))
          return NULL;
  }
  return NULL;
}

/** Registers a service mapping to the pseudocommand handler.
 * @param[in] map Service mapping to add.
 * @return Non-zero on success; zero if a command already used the name.
 */
int register_mapping(struct s_map *map)
{
  struct Message *msg;

  if (msg_tree_parse(map->command, &msg_tree))
    return 0;

  msg = (struct Message *)MyMalloc(sizeof(struct Message));
  msg->cmd = map->command;
  msg->tok = map->command;
  msg->count = 0;
  msg->parameters = 2;
  msg->flags = MFLG_EXTRA;
  if (!(map->flags & SMAP_FAST))
    msg->flags |= MFLG_SLOW;
  msg->bytes = 0;
  msg->extra = map;

  msg->handlers[UNREGISTERED_HANDLER] = m_ignore;
  msg->handlers[CLIENT_HANDLER] = m_pseudo;
  msg->handlers[SERVER_HANDLER] = m_ignore;
  msg->handlers[OPER_HANDLER]   = m_pseudo;
  msg->handlers[SERVICE_HANDLER] = m_ignore;

  add_msg_element(&msg_tree, msg, msg->cmd);
  map->msg = msg;

  return 1;
}

/** Removes a service mapping.
 * @param[in] map Service mapping to remove.
 * @return Non-zero on success; zero if no command used the name.
 */
int unregister_mapping(struct s_map *map)
{
  if (!msg_tree_parse(map->command, &msg_tree))
  {
    /* This simply should never happen. */
    assert(0);
    return 0;
  }

  del_msg_element(&msg_tree, map->msg->cmd);

  map->msg->extra = NULL;
  MyFree(map->msg);
  map->msg = NULL;

  return 1;
}

static int parse_client_line(struct Client *cptr, char *buffer, char *bufend);

/** Take @a len bytes at @a val, a client line's label= value, as the
 * line's label -- only while labeled-response is in use (labeled-response
 * and batch both active).  Without batch the tag is ignored and the
 * command runs: the client is answered as a tag-capable client without
 * labeled-response that sent a label -- no label, no ACK, no labeled
 * batch.  Every later reader of cli_label() sees only a label taken here. */
static void client_take_label(struct Client *cptr, const char *val, size_t len)
{
  if (!LabeledResponseInUse(cptr) || !feature_bool(FEAT_CAP_labeled_response))
    return;
  if (len >= sizeof(cli_label(cptr)))
    len = sizeof(cli_label(cptr)) - 1;
  memcpy(cli_label(cptr), val, len);
  cli_label(cptr)[len] = '\0';
}

/** The label of a line recv_clip() cut, read for its ERR_INPUTTOOLONG:
 * only when its tag region (the @ to the space) is whole, at most 4095
 * bytes -- the body was the part over its cap.  A cut tag region is not
 * read: its label may be the part cut.  Nothing but label= is read, and
 * of several the last wins, as on a line of legal length. */
static void overlong_line_label(struct Client *cptr, const char *line,
                                const char *end)
{
  const char *tag_end, *scan;

  if (line >= end || *line != '@')
    return;
  tag_end = memchr(line, ' ', end - line);
  if (!tag_end || tag_end - line > 4095)
    return;
  for (scan = line + 1; scan < tag_end; ) {
    const char *next_semi = memchr(scan, ';', tag_end - scan);

    if (!next_semi)
      next_semi = tag_end;
    /* No early return: the last label= wins, as in parse_client(). */
    if (next_semi - scan >= 6 && strncmp(scan, "label=", 6) == 0)
      client_take_label(cptr, scan + 6, next_semi - (scan + 6));
    scan = next_semi + 1;
  }
}

/** Is the cut line @a line an AUTHENTICATE?  Its tags, when whole, are
 * stepped over. */
static int overlong_line_is_authenticate(const char *line, const char *end)
{
  static const char cmd[] = "AUTHENTICATE";

  if (line < end && *line == '@' && !(line = memchr(line, ' ', end - line)))
    return 0;
  while (line < end && *line == ' ')
    line++;
  return end - line > (long)sizeof(cmd) - 1
      && 0 == ircd_strncmp(line, cmd, sizeof(cmd) - 1)
      && line[sizeof(cmd) - 1] == ' ';
}

/** Parse a line of data from a user.
 * NOTE: parse_*() should not be called recursively by any other
 * functions!
 *
 * A labeled-response label belongs to the line that carried it: when the
 * line is done -- its handler has run, its labeled batch is closed and
 * any ACK sent, or it was refused before reaching one -- the label is
 * forgotten, so nothing sent to the client later (another client's
 * event, a numeric relayed from a server, a timer's notice) can carry
 * it.  A command whose answer comes after it returns keeps the label it
 * needs itself (a multiline batch's con_ml_label, a forwarded label's
 * entry, a chathistory request's req->label).
 * @param[in] cptr Client that sent the data.
 * @param[in] buffer Start of input line.
 * @param[in] bufend End of input line.
 * @return 0 on success, -1 on parse error, or CPTR_KILLED if message
 * handler returns it.
 */
int parse_client(struct Client *cptr, char *buffer, char *bufend)
{
  int result;

  cli_line_seq(cptr)++;   /* a new line: see con_line_seq */
  result = parse_client_line(cptr, buffer, bufend);

  if (result != CPTR_KILLED) {
    cli_label(cptr)[0] = '\0';
    cli_label_responded(cptr) = 0;
  }
  return result;
}

/** Whether the parameters @a params of a BATCH line are "-<ref>" for the
 * open batch @a ref (spaces around it allowed). */
static int batch_end_names(const char *params, const char *ref)
{
  size_t n = strlen(ref);

  while (*params == ' ')
    params++;
  if (*params != '-' || strncmp(params + 1, ref, n) != 0)
    return 0;
  params += 1 + n;
  while (*params == ' ')
    params++;
  return *params == '\0';
}

/** Is the client tag @a tag (@a len bytes, "key" or "key=value") one a
 * batch member may carry -- batch or draft/multiline-concat?  An empty
 * item (";;") is no tag and counts as one that may be carried. */
static int client_tag_member_ok(const char *tag, size_t len)
{
  const char *eq = memchr(tag, '=', len);
  size_t key = eq ? (size_t)(eq - tag) : len;

  if (len == 0)
    return 1;
  return (key == 5 && 0 == strncmp(tag, "batch", 5))
      || (key == 22 && 0 == strncmp(tag, "draft/multiline-concat", 22));
}

/** The line being handled belongs to @a cptr's open multiline batch
 * (draft/multiline), while the capability is in use: a PRIVMSG or NOTICE
 * tagged with the batch's reference, or the batch's own "BATCH -<ref>"
 * carrying no batch tag (the client-batch draft: "Clients MUST NOT send
 * nested batches, i.e. clients may not send BATCH commands with a batch
 * tag").  Those are charged with the batch, at its close
 * (ml_batch_refused()), not one by one. */
static int ml_batch_own_line(struct Client *cptr, const char *cmd,
                             const char *params)
{
  const char *ref;

  if (!MultilineInUse(cptr))
    return 0;
  ref = cli_ml_batch_id(cptr);
  if (!ref[0])
    return 0;
  if (0 == strcmp(cmd, MSG_PRIVATE) || 0 == strcmp(cmd, MSG_NOTICE))
    return 0 == strcmp(cli_msg_batch_tag(cptr), ref);
  return 0 == strcmp(cmd, MSG_BATCH_CMD) && !cli_msg_batch_tag(cptr)[0]
         && params && batch_end_names(params, ref);
}

/** The line being handled belongs to @a cptr's open metadata batch
 * (evilnet.github.io/metadata-batch), while the capability is in use: a
 * METADATA line tagged with the batch's reference, or the batch's own
 * "BATCH -<ref>" carrying no batch tag.  Those are charged with the batch,
 * at its close (metadata_batch_close()), not one by one. */
static int md_batch_own_line(struct Client *cptr, const char *cmd,
                             const char *params)
{
  const char *ref;

  if (!MetadataBatchInUse(cptr))
    return 0;
  ref = metadata_batch_ref(cptr);
  if (!ref[0])
    return 0;
  if (0 == strcmp(cmd, MSG_METADATA))
    return 0 == strcmp(cli_msg_batch_tag(cptr), ref);
  return 0 == strcmp(cmd, MSG_BATCH_CMD) && !cli_msg_batch_tag(cptr)[0]
         && params && batch_end_names(params, ref);
}

/** The line being handled is tagged with the reference of @a cptr's open
 * metadata batch, while the capability is in use (md_batch_foreign_line()
 * judges such a line when it is not a METADATA command). */
static int md_batch_ref_tagged(struct Client *cptr)
{
  const char *ref;

  if (!MetadataBatchInUse(cptr) || !cli_msg_batch_tag(cptr)[0])
    return 0;
  ref = metadata_batch_ref(cptr);
  return ref[0] && 0 == strcmp(cli_msg_batch_tag(cptr), ref);
}

/** A line tagged with the reference of @a cptr's open metadata batch that
 * is not a METADATA command (@a cmd, the command as known, or as the
 * client wrote it when no command has that name) is a command the batch
 * may not hold: the batch fails with METADATA_BATCH_INVALID (the
 * specification, "Errors") and the line is not run -- a PRIVMSG reaches
 * no one.  The line was charged as an ordinary one: it is not the
 * batch's own.
 * @return 1 the batch failed and the line is dropped, 0 not. */
static int md_batch_foreign_line(struct Client *cptr, const char *cmd)
{
  if (!md_batch_ref_tagged(cptr))
    return 0;
  if (cmd && 0 == ircd_strcmp(cmd, MSG_METADATA))
    return 0;
  metadata_batch_fail(cptr, NULL, "METADATA_BATCH_INVALID", NULL,
                      "Invalid metadata batch");
  /* The line's own label, if it had one, is answered as for a line that
   * sent nothing. */
  send_labeled_ack(cptr);
  return 1;
}

/** Is a client batch open on @a cptr, for the rule on lines that are not
 * part of it (batch_line_rule())?  A multiline batch while draft/multiline
 * is in use; a metadata batch while the capability is in use once
 * registered, and before registration inside the before-connect window
 * (md_batch_prereg_window()), where mr_batch() takes one. */
static int client_batch_open(struct Client *cptr)
{
  if (cli_ml_batch_id(cptr)[0] && MultilineInUse(cptr))
    return 1;
  if (!metadata_batch_ref(cptr)[0])
    return 0;
  return IsUser(cptr) ? MetadataBatchInUse(cptr)
                      : md_batch_prereg_window(cptr);
}

/** Fail @a cptr's open client batch: a line that is not part of it was
 * taken.  FAIL BATCH MULTILINE_INVALID (multiline_foreign_line()) or
 * METADATA_BATCH_INVALID, under the BATCH + line's label, charged by size,
 * its tail begun -- the kind's way of a batch stopped before its end. */
static void client_batch_foreign_line(struct Client *cptr)
{
  if (cli_ml_batch_id(cptr)[0] && MultilineInUse(cptr))
    multiline_foreign_line(cptr);
  else if (metadata_batch_ref(cptr)[0])
    metadata_batch_fail(cptr, NULL, "METADATA_BATCH_INVALID", NULL,
                        "Invalid metadata batch");
}

/** Where a line that is not part of the open batch fails it. */
enum batch_line_when {
  BATCH_LINE_PART,    /**< no batch open, or the line is part of it (or it
                       * is md_batch_foreign_line()'s to judge) */
  BATCH_LINE_BEFORE,  /**< not part of it: fails it before it is handled */
  BATCH_LINE_AFTER    /**< a BATCH line without a batch tag that is not a
                       * dead line, or a CAP line: after its handler, when
                       * the same batch is still open (its handler may end
                       * the batch itself -- a replacing opening, a
                       * capability dropped, CAP END -- with an answer of
                       * its own) */
};

/** The client-batch draft (client-batch, "The client-to-server BATCH
 * verb"): "Once a client has opened a batch, it MUST NOT send any messages
 * that are not part of the batch, until it is closed (with BATCH
 * -reference-tag)", and "Clients MUST NOT send nested batches, i.e.
 * clients may not send BATCH commands with a batch tag".  A line taken
 * while a client batch is open (client_batch_open()) that is not one of
 * its own (@a own: ml_batch_own_line(), md_batch_own_line()) fails it --
 * once -- and is then handled exactly as it would be with no batch open:
 * an ordinary command is run, charged its ordinary fake lag and answers its
 * own label; a dead line stays dead.  A line tagged with the open metadata
 * batch's reference is md_batch_foreign_line()'s, which fails the batch and
 * drops the line.
 * @param[in] cptr The client.
 * @param[in] cmd The command, as known or as written.
 * @param[in] own Non-zero when the line is the open batch's own.
 * @return When the batch fails (enum batch_line_when). */
static enum batch_line_when batch_line_rule(struct Client *cptr,
                                            const char *cmd, int own)
{
  if (own || !client_batch_open(cptr) || md_batch_ref_tagged(cptr))
    return BATCH_LINE_PART;
  if (!cli_line_dead(cptr)
      && ((0 == strcmp(cmd, MSG_BATCH_CMD) && !cli_msg_batch_tag(cptr)[0])
          || 0 == strcmp(cmd, MSG_CAP)))
    return BATCH_LINE_AFTER;
  return BATCH_LINE_BEFORE;
}

/** The body of parse_client(): one line from a user. */
static int
parse_client_line(struct Client *cptr, char *buffer, char *bufend)
{
  struct Client*  from = cptr;
  char*           ch;
  char*           s;
  int             i;
  int             paramcount;
  int             isshun = 0;
  int             lagmin = -1;
  int             lagfactor = -1;
  struct Message* mptr;
  MessageHandler  handler = 0;
  int             own;
  enum batch_line_when when;
  unsigned int    opened = 0;

  Debug((DEBUG_DEBUG, "Client Parsing: %s", buffer));

  /* The client-batch meter's figures for this line (batch_meter.h): none
   * until the line is known to be whole, below. */
  cli_line_bytes(cptr) = 0;
  cli_line_cost(cptr) = 0;
  cli_line_other_tags(cptr) = 0;
  cli_line_concat_tag(cptr) = 0;
  cli_line_dead(cptr) = 0;
  cli_line_own(cptr) = 0;
  cli_line_batch_cmd(cptr) = 0;

  if (IsDead(cptr))
    return 0;

  /* Close any DRAINING forwarded label batches before processing new command */
  fwd_label_close_draining(cptr);

  /* Clear any previous label, client-only tags, and batch tags */
  cli_label(cptr)[0] = '\0';
  cli_label_responded(cptr) = 0;  /* Reset labeled-response tracking for ACK */
  cli_client_tags(cptr)[0] = '\0';
  cli_msg_batch_tag(cptr)[0] = '\0';
  cli_msg_concat(cptr) = 0;

  /* A line recv_clip() cut down: too long to run, and the client stays
   * (message-tags: tags over the limit get ERR_INPUTTOOLONG; the body cap
   * is answered the same way).  Of its tags only a label is read, and only
   * when the tag region is whole (overlong_line_label()): a line cut in
   * its tags gets an unlabeled 417.  It is charged as a line with a full body, or a client
   * could have 417s answered at wire speed.  An open multiline batch
   * fails: the cut line may have been one of its lines, and delivering
   * the rest would change the message.  Its batch-meter figures stay 0:
   * it is charged here, on the ordinary clock, and never joins a batch. */
  if (!IsServer(cptr) && !IsHandshake(cptr)
      && recv_line_overlong(cptr, buffer, bufend - buffer)) {
    int is_auth = overlong_line_is_authenticate(buffer, bufend);

    overlong_line_label(cptr, buffer, bufend);
    if (!is_auth)
      send_reply(cptr, ERR_INPUTTOOLONG);
    if (cli_ml_batch_id(cptr)[0])
      multiline_fail_batch(cptr);
    /* An open metadata batch fails the same way: the cut line may have
     * been one of its lines, and its answer would lack that line's. */
    if (metadata_batch_ref(cptr)[0])
      metadata_batch_fail(cptr, NULL, "METADATA_BATCH_INVALID", NULL,
                          "A line of the metadata batch was too long");
    if (!IsAnOper(cptr)) {
      lagmin = get_lag_min(cptr);
      lagfactor = get_lag_factor(cptr);
      if (lagmin < 0)
        lagmin = 2;
      if (lagfactor < 0)
        lagfactor = 120;
      /* As a line with a full body: the parameters a line is charged
       * for (below) are at most BUFSIZE.  Its cut tags cost nothing more,
       * as legal tags do not. */
      if (lagfactor > 0)
        cli_since(cptr) += fakelag_charge_client(cptr, "",
                             lagmin + BUFSIZE / lagfactor);
    }
    /* An AUTHENTICATE gets SASL's own answer, 905, and its exchange ends
     * (sasl-3.1), as for one that is too long but fits a line.  Last:
     * that may exit the client. */
    if (is_auth && authenticate_too_long(cptr) == CPTR_KILLED)
      return CPTR_KILLED;
    return -1;
  }

  /* The line as it reached us, tags, any prefix and leading spaces
   * included -- taken before anything below writes into the buffer. */
  cli_line_bytes(cptr) = bufend - buffer;

  para[0] = cli_name(from);
  for (ch = buffer; *ch == ' '; ch++);  /* Eat leading spaces */

  /* Parse message tags if present (IRCv3.2) */
  if (*ch == '@') {
    char *tag_end;
    char *tag_start = ch + 1;  /* Skip the @ */

    /* Registered clients must have negotiated *some* tag-using CAP
     * before they may send @-prefixed lines.  Without any such CAP,
     * the tag region would be a non-negotiated bytes channel — pair
     * the recv-side 4095 byte cap (recv_clip) with a parse-side
     * rejection so the tag region is semantically gated, not just
     * byte-bounded.
     *
     * Caps that imply legitimate client-to-server tag emission:
     *   - message-tags: the canonical "I speak @-tags" cap.
     *   - batch: clients SHOULD send `@batch=<reftag>` on lines
     *     belonging to a batch even without message-tags (the batch
     *     reference is the spec-required tag for batched delivery,
     *     including multiline).
     *   - labeled-response: clients send `@label=<value>` on commands
     *     they want correlated.  The bare capability counts here: this
     *     gate is about tag-awareness, which negotiating it shows.  The
     *     label itself is honoured only while labeled-response is in use
     *     (with batch, LabeledResponseInUse(); see the label= tag below):
     *     without batch the tag is ignored and the command runs.
     *   - server-time: strict IRCv3 reads server-time as server→client
     *     only (the server adds `@time=` to messages it generates).
     *     But a client that negotiated server-time has demonstrated
     *     tag-awareness, and some relay/bouncer-style clients do
     *     forward `@time=` tags on backfill.  Accepting it as a
     *     bypass costs nothing (the tag-region byte cap still bounds
     *     abuse) and avoids rejecting clients that negotiate only the
     *     older time-stamping cap.
     *
     * Servers, handshakes, and pre-registration clients are exempt:
     * server-direction traffic and pre-CAP-END labelling legitimately
     * use the tag surface before any CAP is fully active. */
    if (IsUser(cptr)
        && !CapActive(cptr, CAP_MSGTAGS)
        && !CapActive(cptr, CAP_BATCH)
        && !CapActive(cptr, CAP_LABELEDRESP)
        && !CapActive(cptr, CAP_SERVERTIME)) {
      Debug((DEBUG_DEBUG, "Rejecting @-tagged line from non-tag-CAP client %s",
             cli_name(cptr)));
      ServerStats->is_ref++;
      return -1;
    }

    /* Find end of tags (space before command) */
    tag_end = strchr(tag_start, ' ');
    if (tag_end) {
      char *scan = tag_start;
      int client_tags_pos = 0;
      size_t total_tags_len = tag_end - ch;  /* Include @ prefix */

      /* IRCv3 message-tags spec: server-to-client tags max 8191 bytes,
       * client-to-server tags max 4094 bytes (+ @ prefix = 4095 total).
       * Messages from clients exceeding 4095 get ERR_INPUTTOOLONG. */
      if (total_tags_len > 8191) {
        Debug((DEBUG_DEBUG, "Rejecting message: tags exceed 8191 byte limit (%zu)", total_tags_len));
        ServerStats->is_ref++;
        return -1;
      }
      if (!IsServer(cptr) && !IsHandshake(cptr) && total_tags_len > 4095) {
        send_reply(from, ERR_INPUTTOOLONG);
        return -1;
      }

      while (scan < tag_end) {
        char *tag_name = scan;
        char *next_semi = scan;
        size_t tag_len;

        /* Find end of this tag (semicolon or end) */
        while (next_semi < tag_end && *next_semi != ';')
          next_semi++;
        tag_len = next_semi - tag_name;

        /* For the batch meter: a tag a batch member may not carry, seen
         * whether or not the branches below act on it. */
        if (!client_tag_member_ok(tag_name, tag_len))
          cli_line_other_tags(cptr) = 1;
        /* draft/multiline-concat, valued or not, read or not: a tag a
         * member of a metadata batch may not carry (metadata_batch_take()). */
        if (tag_len >= 22 && 0 == strncmp(tag_name, "draft/multiline-concat", 22)
            && (tag_len == 22 || tag_name[22] == '='))
          cli_line_concat_tag(cptr) = 1;

        /* Check for label= tag */
        if (strncmp(tag_name, "label=", 6) == 0) {
          /* Only while labeled-response is in use (client_take_label). */
          client_take_label(cptr, tag_name + 6, next_semi - (tag_name + 6));
        }
        /* Check for batch= tag (draft/multiline, evilnet.github.io/metadata-batch) */
        else if (strncmp(tag_name, "batch=", 6) == 0) {
          /* Extract batch ID for client batch handling -- only while a
           * client batch type is in use: draft/multiline (it and batch
           * active) or evilnet.github.io/metadata-batch
           * (MetadataBatchInUse()).  A client holding draft/multiline
           * without batch is one without it: its batch= and
           * draft/multiline-concat tags are not read, and each line goes
           * out as the plain message it is.  Also while a multiline tail
           * is live (a batch stopped, the capability dropped since): the
           * lines behind the batch are still dead lines
           * (multiline_dead_line()); a metadata tail the same
           * (metadata_dead_line()). */
          if (MultilineInUse(cptr) || multiline_tail_live(cptr)
              || MetadataBatchInUse(cptr) || metadata_tail_live(cptr)) {
            char *batch_val = tag_name + 6;
            size_t batch_len = next_semi - batch_val;
            if (batch_len >= sizeof(cli_msg_batch_tag(cptr)))
              batch_len = sizeof(cli_msg_batch_tag(cptr)) - 1;
            memcpy(cli_msg_batch_tag(cptr), batch_val, batch_len);
            cli_msg_batch_tag(cptr)[batch_len] = '\0';
          }
        }
        /* Check for draft/multiline-concat tag */
        else if (tag_len == 22 && strncmp(tag_name, "draft/multiline-concat", 22) == 0) {
          if (MultilineInUse(cptr))
            cli_msg_concat(cptr) = 1;
        }
        /* Check for client-only tags (prefixed with +) */
        else if (*tag_name == '+') {
          /* Only from a client that negotiated message-tags itself: one
           * here for batch, labeled-response or server-time cannot
           * receive tags, so it does not send them either. */
          if (!CapOwnHas(cptr, CAP_MSGTAGS))
            ; /* Not negotiated, silently drop it */
          /* IRCv3 CLIENTTAGDENY: check if this tag is blocked by operator config */
          else if (is_client_tag_denied(tag_name, tag_len))
            ; /* Tag is denied, silently drop it */
          /* Reserved vendor tags: a client must not squat the NAMES
           * the server itself writes and trusts --
           * `+evilnet.github.io/{sid,ssid,rsid,chathistory-gap}` (sid
           * is the PM-history auth marker; forging it would grant
           * access to another session's PM history) -- or any of the
           * legacy `+afternet.org/*` namespace.  Everything else
           * under `+evilnet.github.io/` is an ordinary client-only
           * tag (Seance, an evilnet project, uses that room for its
           * own, e.g. `+evilnet.github.io/machine-translated`).
           * Drop a reserved one silently, same as a denied tag. */
          else if (is_reserved_vendor_tag(tag_name, tag_len))
            ; /* Reserved for the server, silently drop it */
          /* Copy client-only tag to buffer for TAGMSG relay.
           * IRCv3 message-tags spec: 4094 bytes max for client-only tags.
           * Silently drop excess tags rather than rejecting the message.
           */
          else {
            size_t needed = (client_tags_pos > 0) ? tag_len + 1 : tag_len;
            if (client_tags_pos + needed <= 4094 &&
                client_tags_pos + needed + 1 < sizeof(cli_client_tags(cptr))) {
              if (client_tags_pos > 0)
                cli_client_tags(cptr)[client_tags_pos++] = ';';
              memcpy(cli_client_tags(cptr) + client_tags_pos, tag_name, tag_len);
              client_tags_pos += tag_len;
              cli_client_tags(cptr)[client_tags_pos] = '\0';
            }
          }
        }

        /* Move to next tag */
        scan = next_semi;
        if (*scan == ';')
          scan++;
      }
      /* Advance past tags to the command */
      ch = tag_end;
      while (*ch == ' ')
        ch++;
    }
  }

  if (*ch == ':')               /* Is any client doing this ? */
  {
    for (++ch; *ch && *ch != ' '; ++ch)
      ; /* Ignore sender prefix from client */
    while (*ch == ' ')
      ch++;                     /* Advance to command */
  }
  if (*ch == '\0')
  {
    ServerStats->is_empt++;
    Debug((DEBUG_NOTICE, "Empty message from host %s:%s",
        cli_name(cptr), cli_name(from)));
    return (-1);
  }

  if ((s = strchr(ch, ' ')))
    *s++ = '\0';

  if (IsRegistered(cptr)) {
    if (*(cli_user(cptr)->username) && *(cli_user(cptr)->host)) {
      if (IsTempShun(cptr) || shun_lookup(cptr, 0))
        isshun = 1;
    }
  }

  if ((mptr = msg_tree_parse(ch, &msg_tree)) == NULL)
  {
    /*
     * Note: Give error message *only* to recognized
     * persons. It's a nightmare situation to have
     * two programs sending "Unknown command"'s or
     * equivalent to each other at full blast....
     * If it has got to person state, it at least
     * seems to be well behaving. Perhaps this message
     * should never be generated, though...  --msa
     * Hm, when is the buffer empty -- if a command
     * code has been found ?? -Armin
     */
    /* A line of an open metadata batch with no command of that name is
     * not one the batch may hold: the batch fails, nothing else is sent. */
    if (!isshun && md_batch_foreign_line(cptr, ch))
      return (-1);
    /* Any other is not part of an open client batch, which it fails
     * (batch_line_rule()); it is then answered as with none open. */
    if (!isshun && batch_line_rule(cptr, ch, 0) != BATCH_LINE_PART)
      client_batch_foreign_line(cptr);
    if (buffer[0] != '\0' && !isshun)
    {
      if (IsUser(from))
	send_reply(from, ERR_UNKNOWNCOMMAND, ch);
      Debug((DEBUG_ERROR, "Unknown (%s) from %s",
            ch, get_client_name(cptr, HIDE_IP)));
    }
    ServerStats->is_unco++;
    return (-1);
  }

  if (isshun && !(mptr->flags & MFLG_NOSHUN))
    return 0;

  paramcount = mptr->parameters;
  i = bufend - ((s) ? s : ch);
  mptr->bytes += i;
  lagmin = get_lag_min(cptr);
  lagfactor = get_lag_factor(cptr);
  if (lagmin < 0)
    lagmin = 2;
  if (lagfactor < 0)
    lagfactor = 120;
  /* The line's price alone for the batch meter, over the whole line as
   * received: the raw figure, before the oper / MFLG_SLOW exemption and
   * any credit below.  Before registration the class's figures are not
   * in force (the cached 0 makes the ordinary charge nothing), so the
   * defaults apply. */
  cli_line_cost(cptr) = IsUser(cptr)
      ? batch_meter_price(lagmin, lagfactor, cli_line_bytes(cptr))
      : batch_meter_price(2, 120, cli_line_bytes(cptr));
  /* A dead line of a client batch -- multiline's (multiline_dead_line(): a
   * PRIVMSG or NOTICE tagged with a reference that is not the open batch's,
   * or the BATCH - of a batch that is not open) or the metadata batch's
   * (metadata_dead_line(): a METADATA line tagged with a reference that is
   * not the open metadata batch's, or a dead BATCH - while its tail is live
   * or multiline's rule does not hold): it is dropped -- its handler is not
   * called -- and charged by its SIZE through batch_meter_dead(): to the
   * connection's meter clock of its kind (capped at one window, with no
   * consequence but the wait of its own next batch) and to its separate
   * clock for thrown-away input.  When any of it is over one window's worth
   * of thrown-away input (what batch_meter_dead() returns) -- or with that
   * kind's meter off -- it is charged on the ordinary clock exactly as a
   * line of its command is, below.  It counts in its kind's tail, which a
   * dead BATCH - or the kind's maximum line count of dead lines end. */
  if (multiline_dead_line(cptr, mptr->cmd, s))
    cli_line_dead(cptr) = 1 + BATCH_METER_MULTILINE;
  else if (metadata_dead_line(cptr, mptr->cmd, s))
    cli_line_dead(cptr) = 1 + BATCH_METER_METADATA;
  if (cli_line_dead(cptr) && cli_batch_tail(cptr) == cli_line_dead(cptr)
      && (0 == strcmp(mptr->cmd, MSG_BATCH_CMD)
          || ++cli_batch_tail_lines(cptr)
             >= feature_int(cli_line_dead(cptr) == 1 + BATCH_METER_METADATA
                            ? FEAT_METADATA_BATCH_MAX_LINES
                            : FEAT_MULTILINE_MAX_LINES)))
    cli_batch_tail(cptr) = 0;
  /* A line that is not part of an open client batch fails it
   * (batch_line_rule()): here, before it is charged and handled -- a dead
   * line too, after it was counted in a tail as with the batch open, so the
   * tail the failure begins is not ended by it -- or, for a BATCH line
   * without a batch tag and a CAP line, after its handler (below), and
   * only if the batch open now is still open then (con_batch_opened). */
  own = ml_batch_own_line(cptr, mptr->cmd, s)
        || md_batch_own_line(cptr, mptr->cmd, s);
  /* What the read loop judges an ordinary line by (s_bsd.c,
   * read_packet(): batch_meter_line_floods()), with con_line_dead. */
  cli_line_own(cptr) = own ? 1 : 0;
  cli_line_batch_cmd(cptr) = 0 == strcmp(mptr->cmd, MSG_BATCH_CMD);
  when = batch_line_rule(cptr, mptr->cmd, own);
  if (when == BATCH_LINE_BEFORE)
    client_batch_foreign_line(cptr);
  else if (when == BATCH_LINE_AFTER)
    opened = cli_batch_opened(cptr);
  if (((mptr->flags & MFLG_SLOW) || !IsAnOper(cptr)) && lagfactor > 0) {
    int lag = lagmin + i / lagfactor;
    /*
     * Inside a multiline batch, do NOT accumulate per-line lag against
     * cli_since.  The batch is one logical sender action from the
     * client's perspective; per-line fakelag would freeze the whole
     * connection while inside the batch.  Each member's price
     * (con_line_cost, above) is added to the batch's (con_ml_cost), and
     * the batch is judged and charged once, at its BATCH -, on the
     * multiline meter (batch_meter.h; m_batch.c ml_batch_refused()).
     *
     * Exempt are only the batch's OWN lines (ml_batch_own_line()): a
     * PRIVMSG or NOTICE tagged with the open batch's reference, while
     * draft/multiline is in use, and its "BATCH -<ref>" without a batch
     * tag: the meter judges the batch at it, uncharged itself.  A PRIVMSG
     * or NOTICE tagged with another reference is a dead line, charged by
     * size (above, and here once the meter's connection clock is a window
     * ahead).  Every other line sent while a batch is open -- untagged, or
     * a command that does not join the batch (`@batch=<ref> WHOIS x`) --
     * is charged as usual, and has failed the batch (batch_line_rule()):
     * testing only that a batch was open let a client flood anything for
     * the batch timeout, renewably.  A batch left open by a client that
     * then dropped batch (or draft/multiline) has been stopped
     * (multiline_cap_dropped()).
     *
     * An open metadata batch (evilnet.github.io/metadata-batch) the same
     * way, and only its own lines (md_batch_own_line()): a METADATA line
     * tagged with its reference and its "BATCH -<ref>" without a batch
     * tag, while the capability is in use; its "BATCH +" was charged as
     * any command.
     * Each member's price is added to the batch's, which is judged and
     * charged once, at its close, on the metadata batch meter
     * (metadata_batch_close()).  The lines tagged with any other
     * reference are dead lines (metadata_dead_line(), above).
     */
    /* A dead line any part of whose price did not fit under the window
     * (batch_meter_dead() returns that part) is charged whole on the
     * ordinary clock: a line is not split, and what did not fit is never
     * forgiven. */
    if (cli_line_dead(cptr)) {
      enum BatchMeterKind kind =
          (enum BatchMeterKind)(cli_line_dead(cptr) - 1);

      if (batch_meter_dead(&cli_batch_meter(cptr), kind,
                           batch_meter_dead_price(lagfactor,
                                                  cli_line_bytes(cptr)),
                           batch_meter_window(kind),
                           batch_meter_clamp_for(cptr, kind),
                           CurrentTime) > 0)
        cli_since(cptr) += fakelag_charge_client(cptr, mptr->cmd, lag);
    }
    /* The PONG to a server PING an orphan hold sent (s_bsd.c): a line
     * the server caused, parsed with the held lines at the release --
     * not charged, within the bounds input_hold_pong_free() keeps. */
    else if (!own
        && !(0 == strcmp(mptr->cmd, MSG_PONG) && cli_connect(cptr)
             && input_hold_pong_free(&con_input_hold(cli_connect(cptr)),
                                     CurrentTime, s, cli_name(&me))))
      cli_since(cptr) += fakelag_charge_client(cptr, mptr->cmd, lag);
  }
  /* Before registration no line is fake-lagged (no class is in force, the
   * lag factor read is 0): a dead line of the metadata batch taken there
   * (a batch refused or failed before CAP END) is charged by size to the
   * connection's metadata meter at the default lag factor, as the batch's
   * members are priced; the ordinary price of a line is 0 then, so nothing
   * goes on the ordinary clock. */
  else if (cli_line_dead(cptr) && !IsUser(cptr)) {
    enum BatchMeterKind kind =
        (enum BatchMeterKind)(cli_line_dead(cptr) - 1);

    (void)batch_meter_dead(&cli_batch_meter(cptr), kind,
                           batch_meter_dead_price(120, cli_line_bytes(cptr)),
                           batch_meter_window(kind),
                           batch_meter_clamp_for(cptr, kind), CurrentTime);
  }
  /* A dead line goes no further: no handler, no idle time.  A label on it
   * is answered by ACK -- it has no other answer. */
  if (cli_line_dead(cptr)) {
    send_labeled_ack(cptr);
    return 0;
  }

  /* A line tagged with the open metadata batch's reference that is not a
   * METADATA command fails the batch and is not run (charged above). */
  if (md_batch_foreign_line(cptr, mptr->cmd))
    return 0;
  /*
   * Allow only 1 msg per 2 seconds
   * (on average) to prevent dumping.
   * to keep the response rate up,
   * bursts of up to 5 msgs are allowed
   * -SRB
   */

  /*
   * Must the following loop really be so devious? On
   * surface it splits the message to parameters from
   * blank spaces. But, if paramcount has been reached,
   * the rest of the message goes into this last parameter
   * (about same effect as ":" has...) --msa
   */

  /* Note initially true: s==NULL || *(s-1) == '\0' !! */

  if (mptr->flags & MFLG_EXTRA) {
    /* This is a horrid kludge to avoid changing the command handler
     * argument list. */
    para[1] = (char*)mptr->extra;
    i = 1;
  } else {
    i = 0;
  }
  if (s)
  {
    if (paramcount > MAXPARA)
      paramcount = MAXPARA;
    for (;;)
    {
      /*
       * Never "FRANCE " again!! ;-) Clean
       * out *all* blanks.. --msa
       */
      while (*s == ' ')
        *s++ = '\0';

      if (*s == '\0')
        break;
      if (*s == ':')
      {
        /*
         * The rest is single parameter--can
         * include blanks also.
         */
        para[++i] = s + 1;
        break;
      }
      para[++i] = s;
      if (i >= paramcount)
        break;
      for (; *s != ' ' && *s; s++);
    }
  }
  para[++i] = NULL;
  ++mptr->count;

  handler = mptr->handlers[cli_handler(cptr)];
  assert(0 != handler);

  if (!feature_bool(FEAT_IDLE_FROM_MSG) && IsUser(cptr) &&
      handler != m_ping && handler != m_ignore) {
    cli_user(from)->last = CurrentTime;
    bounce_record_activity(from);
  }

  {
    int result = (*handler) (cptr, from, i, para);
    /* End every batch the line's answer left open, innermost first --
     * the labeled-response batch labeled_batch_start() opened, and any
     * batch nested in it (send.c: the nesting model) -- so none outlives
     * its line; an asynchronous owner (LIST) has detached its own. */
    if (result != CPTR_KILLED)
      batch_end_line(cptr);
    /* A BATCH line without a batch tag, or a CAP line, that is not part of
     * the open client batch (batch_line_rule()): it fails the batch now if
     * its handler left that same batch open -- no opening since
     * (con_batch_opened), and still open.  A handler that ended it (a
     * replacing opening, a capability dropped, CAP END) gave its own
     * answer, the batch's one FAIL. */
    if (result != CPTR_KILLED && when == BATCH_LINE_AFTER
        && opened == cli_batch_opened(cptr) && client_batch_open(cptr))
      client_batch_foreign_line(cptr);
    /* IRCv3 labeled-response: send ACK if command produced no response */
    if (result != CPTR_KILLED)
      send_labeled_ack(cptr);
    return result;
  }
}

/** Parse a line of data from a server.
 * @param[in] cptr Client that sent the data.
 * @param[in] buffer Start of input line.
 * @param[in] bufend End of input line.
 * @return 0 on success, -1 on parse error, or CPTR_KILLED if message
 * handler returns it.
 */
int parse_server(struct Client *cptr, char *buffer, char *bufend)
{
  struct Client*  from = cptr;
  char*           ch = buffer;
  char*           s;
  int             len;
  int             i;
  int             numeric = 0;
  int             paramcount;
  struct Message* mptr;

  Debug((DEBUG_DEBUG, "Server Parsing: %s", buffer));

  if (IsDead(cptr))
    return 0;

  /*
   * IRCv3.2 Message Tags: If line starts with @, extract and store tags.
   * Format: @tag1=value;tag2;+clienttag=value NUMERIC TOKEN params
   * We extract @time and @msgid for S2S relay (Phase 13c).
   */
  /* Clear previous S2S tags */
  cli_s2s_time_ms(cptr) = 0;
  cli_s2s_msgid(cptr)[0] = '\0';
  cli_s2s_multi_msgid(cptr)[0] = '\0';
  cli_s2s_client_tags(cptr)[0] = '\0';
  cli_s2s_sessid(cptr)[0] = '\0';
  cli_s2s_ml(cptr)[0] = '\0';
  cli_s2s_fallback(cptr)[0] = '\0';
  cli_s2s_held(cptr) = '\0';
  cli_s2s_statusmsg(cptr) = 0;

  if (*ch == '@') {
    /* Find the end of tags (first space after @) */
    char *tagend = strchr(ch, ' ');
    if (tagend) {
      /* Compact format A: @A<time_7><msgid_14>[+<msgid_14>]*
       * Dispatch on the version letter. Anything else (malformed,
       * unknown version, or — historically — verbose @key=value;...
       * format) is silently ignored; we just skip past it to the
       * message proper. The verbose-format S2S parser was carried for
       * hypothetical interop that never materialised, and its dispatch
       * heuristic (no '=' → compact, has '=' → verbose) breaks once
       * extension segments embed '=' (planned ,C<client_tags>). */
      int tag_len = tagend - ch - 1;  /* chars after @ */
      if (tag_len >= 22 && ch[1] == 'A') {  /* version A: 1+7+14=22 */
        char time_b64[8];

        /* Decode time: 7 base64 chars -> epoch_ms */
        memcpy(time_b64, ch + 2, 7);
        time_b64[7] = '\0';
        cli_s2s_time_ms(cptr) = base64toint_64(time_b64);

        /* Extract first msgid: 14 chars */
        if (14 < S2S_MSGID_BUFSIZE) {
          memcpy(cli_s2s_msgid(cptr), ch + 9, 14);
          cli_s2s_msgid(cptr)[14] = '\0';
        }

        /* Find the segment-separator (first ',' after the msgid).
         * Everything before this is multi-msgid payload (+-separated);
         * everything after is one or more extension segments
         * (',<marker><data>'). */
        {
          char *seg_start = memchr(ch + 9, ',', tagend - (ch + 9));
          char *multi_end = seg_start ? seg_start : tagend;

          /* Extract full multi-msgid string (msgid1+msgid2+...) if present.
           * Starts at ch+9, runs until first ',' or tagend. Contains
           * +-separated msgids for batched CREATE/PART. */
          {
            int multi_len = multi_end - (ch + 9);
            if (multi_len > 14 && multi_len < S2S_MULTI_MSGID_BUFSIZE) {
              memcpy(cli_s2s_multi_msgid(cptr), ch + 9, multi_len);
              cli_s2s_multi_msgid(cptr)[multi_len] = '\0';
            }
          }

          /* Walk extension segments after the msgid. Each segment is
           * ',<marker><data>' where data runs until the next ',' or
           * tagend. Marker is a single ASCII char identifying the
           * segment type:
           *   S — bouncer session-identity hint
           *   H — bouncer hold mark of the N's client (one of h, p, n)
           *   M — multiline framing, <flag><batchref> (ML lines only)
           *   F — multiline fallback mark, <msgid> (P/O lines)
           *   P — status-message PRIVMSG mark, no data (WC/WH/WV lines)
           *   C — client-only tags (literal IRCv3 client-tag string)
           * Unknown markers are silently skipped (forward-compatible
           * for future segments).
           *
           * ,C is always the LAST segment and its data runs to
           * tagend, full stop. Client-tag values are arbitrary
           * IRCv3 tag-value strings and may themselves contain
           * commas, so there is no safe inner delimiter for it —
           * unlike every other segment, we must not look for a
           * terminating comma inside ,C's data. A sender never
           * emits anything after ,C (see format_s2s_tags_with_client
           * in send.c); walking stops as soon as ,C is seen. */
          while (seg_start && seg_start < tagend) {
            char marker;
            char *seg_data;
            char *seg_end;

            /* Skip the comma; require at least one byte for the marker */
            if (seg_start + 1 >= tagend)
              break;
            marker = seg_start[1];
            seg_data = seg_start + 2;
            if (marker == 'C')
              seg_end = tagend;
            else {
              seg_end = memchr(seg_data, ',', tagend - seg_data);
              if (!seg_end)
                seg_end = tagend;
            }

            switch (marker) {
            case 'C': {
              /* Client-only tags segment: literal IRCv3 client-tag
               * string, copy verbatim into per-Connection buffer for
               * ms_privmsg/ms_notice/ms_tagmsg to forward to local
               * recipients. Terminal segment — runs to tagend (see
               * comment above the loop). */
              size_t data_len = seg_end - seg_data;
              if (data_len > 0 &&
                  data_len < sizeof(con_s2s_client_tags(cli_connect(cptr)))) {
                memcpy(cli_s2s_client_tags(cptr), seg_data, data_len);
                cli_s2s_client_tags(cptr)[data_len] = '\0';
              }
              break;
            }
            case 'S': {
              /* Bouncer session-identity hint (per redesign A.2).
               * Carries the session UUID v7 for the message's source
               * client.  Used by m_nick at-N-time recognition to
               * dispatch convergence rules vs. standard P10 collision.
               * Bouncer-aware peers only — legacy peers don't see this. */
              size_t data_len = seg_end - seg_data;
              if (data_len > 0 &&
                  data_len < sizeof(con_s2s_sessid(cli_connect(cptr)))) {
                memcpy(cli_s2s_sessid(cptr), seg_data, data_len);
                cli_s2s_sessid(cptr)[data_len] = '\0';
              }
              break;
            }
            case 'H': {
              /* Bouncer hold mark: what the N's client is on its home
               * server -- a held ghost, a live session primary, or a
               * live login that is not a session's primary -- for the
               * same-nick verdict.  Exactly one of the three letters;
               * anything else reads as no mark. */
              size_t data_len = seg_end - seg_data;
              if (data_len == 1 && bounce_hold_mark_valid(seg_data[0]))
                cli_s2s_held(cptr) = seg_data[0];
              break;
            }
            case 'M': {
              /* Multiline framing (audit 0.1): one flag byte ('+'
               * start, 'c' concat, '-' end, '.' plain) followed by the
               * batch reference.  Carrying it here instead of in the
               * ML body keeps that body one byte longer than the
               * client's PRIVMSG, so a client line at the maximum
               * crosses the link whole.  ms_multiline reads it, and
               * its presence is what tells that handler the body is
               * "<target> :<text>" rather than the older
               * "<flag><ref> <target> :<text>".  Needs a flag and at
               * least one reference byte.  A segment that is present
               * but unusable (empty, or too long for the buffer) is
               * stored as "?", a flag no sender emits, so the handler
               * drops the line instead of misreading its body as the
               * older form. */
              size_t data_len = seg_end - seg_data;
              if (data_len >= 2 &&
                  data_len < sizeof(con_s2s_ml(cli_connect(cptr)))) {
                memcpy(cli_s2s_ml(cptr), seg_data, data_len);
                cli_s2s_ml(cptr)[data_len] = '\0';
              } else {
                cli_s2s_ml(cptr)[0] = '?';
                cli_s2s_ml(cptr)[1] = '\0';
              }
              break;
            }
            case 'F': {
              /* Multiline fallback mark: the line (a PRIVMSG/NOTICE)
               * is one of the single-line fallback lines an originating
               * server sent for multiline message <msgid>, which that
               * server stored whole.  Only the target's own server
               * stores the line; a server it passes through does not
               * (server_relay_private_message).  A segment present but
               * unusable (empty, too long) still marks the line: "?". */
              size_t data_len = seg_end - seg_data;
              if (data_len > 0 &&
                  data_len < sizeof(con_s2s_fallback(cli_connect(cptr)))) {
                memcpy(cli_s2s_fallback(cptr), seg_data, data_len);
                cli_s2s_fallback(cptr)[data_len] = '\0';
              } else {
                cli_s2s_fallback(cptr)[0] = '?';
                cli_s2s_fallback(cptr)[1] = '\0';
              }
              break;
            }
            case 'P': {
              /* Status message (#226).  Bare ,P: the line, a WALLCHOPS /
               * WALLHOPS / WALLVOICES whose text starts with the
               * "<status> " lead, is a PRIVMSG to "<status><chan>"
               * (server_relay_channel_statusmsg).  ,P<status> (one of
               * @ % +): the line, a PRIVMSG or NOTICE to a channel, is
               * addressed to the members with that status
               * (server_relay_tagged_statusmsg).  Any other data is a
               * later version's and is skipped. */
              if (seg_end == seg_data)
                cli_s2s_statusmsg(cptr) = 1;
              else if (seg_end - seg_data == 1
                       && (seg_data[0] == '@' || seg_data[0] == '%'
                           || seg_data[0] == '+'))
                cli_s2s_statusmsg(cptr) = seg_data[0];
              break;
            }
            default:
              /* Unknown segment marker — skip silently.  Rollouts of a
               * new segment rest on this: an older server ignores it
               * (and does not relay it), never rejects the line. */
              break;
            }

            /* ,C is terminal: stop walking regardless of its
             * (always tagend) seg_end. Every other segment continues
             * to whatever follows, if anything remains. */
            seg_start = (marker == 'C') ? NULL :
                        (seg_end < tagend) ? seg_end : NULL;
          }
        }

        /* Update local HLC from remote's time + logical (HLC receive) */
        {
          struct HLC remote_hlc;
          char logical_b64[4], node_b64[3];
          remote_hlc.physical_ms = cli_s2s_time_ms(cptr);
          memcpy(logical_b64, cli_s2s_msgid(cptr) + 2, 3);
          logical_b64[3] = '\0';
          remote_hlc.logical = (uint16_t)base64toint_64(logical_b64);
          node_b64[0] = cli_s2s_msgid(cptr)[0];
          node_b64[1] = cli_s2s_msgid(cptr)[1];
          node_b64[2] = '\0';
          remote_hlc.node_id = (uint16_t)base64toint(node_b64);

          {
            static time_t hlc_refuse_rate;
            uint64_t ahead = 0;
            uint64_t hlc_max_forward = hlc_max_forward_ms();

            if (hlc_global_receive(&remote_hlc, hlc_max_forward, &ahead)) {
              sendto_opmask_butone_ratelimited(0, SNO_NETWORK, &hlc_refuse_rate,
                                               "Clock of %s is %llu ms ahead of ours "
                                               "(HLC_MAX_FORWARD_MS %llu); its time was "
                                               "not adopted",
                                               cli_name(cptr),
                                               (unsigned long long)ahead,
                                               (unsigned long long)hlc_max_forward);
              /* Refused for the HLC, so refused as the line's event time
               * too: replace it here, once, so every reader of the stash
               * (history rows, @time, presence, the onward relay) agrees
               * on one time for this line. */
              cli_s2s_time_ms(cptr) = hlc_global()->physical_ms;
            }
          }
        }
      }

      /* Skip past the @ prefix and tags to the actual message */
      ch = tagend;
      while (*ch == ' ')
        ch++;
    }
    /* If no space found, malformed - continue with original parse */
  }

  /* Tags and nothing after them: an empty line.  Going on would take the
   * terminator for a missing prefix and step over it, into whatever an
   * earlier, longer line left in the buffer. */
  if (*ch == '\0')
  {
    ServerStats->is_empt++;
    return (-1);
  }

  para[0] = cli_name(from);

  /*
   * A server ALWAYS sends a prefix. When it starts with a ':' it's the
   * protocol 9 prefix: a nick or a server name. Otherwise it's a numeric
   * nick or server
   */
  if (*ch == ':')
  {
    /* Let para[0] point to the name of the sender */
    para[0] = ch + 1;
    if (!(ch = strchr(ch, ' ')))
      return -1;
    *ch++ = '\0';

    /* And let `from' point to its client structure,
       opps.. a server is _also_ a client --Nem */
    from = FindClient(para[0]);

    /*
     * If the client corresponding to the
     * prefix is not found. We must ignore it,
     * it is simply a lagged message traveling
     * upstream a SQUIT that removed the client
     * --Run
     */
    if (from == NULL)
    {
      Debug((DEBUG_NOTICE, "Unknown prefix (%s)(%s) from (%s)",
          para[0], buffer, cli_name(cptr)));
      ++ServerStats->is_unpf;
      while (*ch == ' ')
        ch++;
      /*
       * However, the only thing that MUST be
       * allowed to travel upstream against an
       * squit, is an SQUIT itself (the timestamp
       * protects us from being used wrong)
       */
      if (*ch && ch[1] == 'Q')
      {
        para[0] = cli_name(cptr);
        from = cptr;
      }
      else
        return 0;
    }
    else if (cli_from(from) != cptr)
    {
      ++ServerStats->is_wrdi;
      Debug((DEBUG_NOTICE, "Fake direction: Message (%s) coming from (%s)",
          buffer, cli_name(cptr)));
      return 0;
    }
  }
  else
  {
    char numeric_prefix[6];
    int  i;
    for (i = 0; i < 5; ++i)
    {
      if ('\0' == ch[i] || ' ' == (numeric_prefix[i] = ch[i]))
      {
        break;
      }
    }
    numeric_prefix[i] = '\0';

    /*
     * We got a numeric nick as prefix
     * 1 or 2 character prefixes are from servers
     * 3 or 5 chars are from clients
     */
    if (0 == i)
    {
      protocol_violation(cptr,"Missing Prefix");
      from = cptr;
    }
    else if (' ' == ch[1] || (ch[1] && ' ' == ch[2]))
      from = FindNServer(numeric_prefix);
    else
      from = findNUser(numeric_prefix);

    /* Never past the terminator: ch[2] above, and the tests below, read no
     * further than the line either. */
    if (*ch)
      do
      {
        ++ch;
      }
      while (*ch != ' ' && *ch);

    /*
     * If the client corresponding to the
     * prefix is not found. We must ignore it,
     * it is simply a lagged message traveling
     * upstream a SQUIT that removed the client
     * --Run
     * There turned out to be other reasons that
     * a prefix is unknown, needing an upstream
     * KILL.  Also, next to an SQUIT we better
     * allow a KILL to pass too.
     * --Run
     */
    if (from == NULL)
    {
      ServerStats->is_unpf++;
      while (*ch == ' ')
        ch++;
      if (*ch == 'N' && (ch[1] == ' ' || ch[1] == 'I'))
        /* Only sent a KILL for a nick change */
      {
        struct Client *server;
        /* Kill the unknown numeric prefix upstream if
         * it's server still exists: */
        if ((server = FindNServer(numeric_prefix)) && cli_from(server) == cptr)
	  sendcmdto_one(&me, CMD_KILL, cptr, "%s :%s (Unknown numeric nick)",
			numeric_prefix, cli_name(&me));
      }
      /*
       * Things that must be allowed to travel
       * upstream against an squit:
       */
      if (*ch && (ch[1] == 'Q' || (*ch == 'D' && ch[1] == ' ') ||
                  (*ch == 'K' && ch[1] && ch[2] == 'L')))
        from = cptr;
      else
        return 0;
    }

    /* Let para[0] point to the name of the sender */
    para[0] = cli_name(from);

    if (cli_from(from) != cptr)
    {
      ServerStats->is_wrdi++;
      Debug((DEBUG_NOTICE, "Fake direction: Message (%s) coming from (%s)",
          buffer, cli_name(cptr)));
      return 0;
    }
  }

  while (*ch == ' ')
    ch++;
  if (*ch == '\0')
  {
    ServerStats->is_empt++;
    Debug((DEBUG_NOTICE, "Empty message from host %s:%s",
        cli_name(cptr), cli_name(from)));
    return (-1);
  }

  /*
   * Extract the command code from the packet.   Point s to the end
   * of the command code and calculate the length using pointer
   * arithmetic.  Note: only need length for numerics and *all*
   * numerics must have parameters and thus a space after the command
   * code. -avalon
   */
  s = strchr(ch, ' ');          /* s -> End of the command code */
  len = (s) ? (s - ch) : 0;
  if (len == 3 && IsDigit(*ch) && IsDigit(*(ch + 1)) && IsDigit(*(ch + 2)))
  {
    numeric = (*ch - '0') * 100 + (*(ch + 1) - '0') * 10 + (*(ch + 2) - '0');
    /* 000 is no numeric, and the dispatch below takes numeric == 0 for
     * a command with mptr set: drop it as an unknown command. */
    if (numeric == 0) {
      ServerStats->is_unco++;
      return (-1);
    }
    paramcount = 2; /* destination, and the rest of it */
    ServerStats->is_num++;
    mptr = NULL;                /* Init. to avoid stupid compiler warning :/ */
  }
  else
  {
    if (s)
      *s++ = '\0';

    /* Version      Receive         Send
     * 2.9          Long            Long
     * 2.10.0       Tkn/Long        Long
     * 2.10.10      Tkn/Long        Tkn
     * 2.10.20      Tkn             Tkn
     *
     * Clients/unreg servers always receive/
     * send long commands   -record
     *
     * And for the record, this trie parser really does not care. - Dianora
     */

    mptr = msg_tree_parse(ch, &tok_tree);

    if (mptr == NULL)
    {
      mptr = msg_tree_parse(ch, &msg_tree);
    }

    if (mptr == NULL)
    {
      /*
       * Note: Give error message *only* to recognized
       * persons. It's a nightmare situation to have
       * two programs sending "Unknown command"'s or
       * equivalent to each other at full blast....
       * If it has got to person state, it at least
       * seems to be well behaving. Perhaps this message
       * should never be generated, though...   --msa
       * Hm, when is the buffer empty -- if a command
       * code has been found ?? -Armin
       */
#ifdef DEBUGMODE
      if (buffer[0] != '\0')
      {
        Debug((DEBUG_ERROR, "Unknown (%s) from %s",
              ch, get_client_name(cptr, HIDE_IP)));
      }
#endif
      ServerStats->is_unco++;
      return (-1);
    }

    paramcount = mptr->parameters;
    i = bufend - ((s) ? s : ch);
    mptr->bytes += i;
  }
  /*
   * Must the following loop really be so devious? On
   * surface it splits the message to parameters from
   * blank spaces. But, if paramcount has been reached,
   * the rest of the message goes into this last parameter
   * (about same effect as ":" has...) --msa
   */

  /* Note initially true: s==NULL || *(s-1) == '\0' !! */

  i = 0;
  if (s)
  {
    if (paramcount > MAXPARA)
      paramcount = MAXPARA;
    for (;;)
    {
      /*
       * Never "FRANCE " again!! ;-) Clean
       * out *all* blanks.. --msa
       */
      while (*s == ' ')
        *s++ = '\0';

      if (*s == '\0')
        break;
      if (*s == ':')
      {
        /*
         * The rest is single parameter--can
         * include blanks also.
         */
	if (numeric)
	  para[++i] = s; /* preserve the colon to make do_numeric happy */
	else
	  para[++i] = s + 1;
        break;
      }
      para[++i] = s;
      if (i >= paramcount)
        break;
      for (; *s != ' ' && *s; s++);
    }
  }
  para[++i] = NULL;
  if (numeric)
    return (do_numeric(numeric, (*buffer != ':'), cptr, from, i, para));
  mptr->count++;

  return (*mptr->handlers[cli_handler(cptr)]) (cptr, from, i, para);
}
