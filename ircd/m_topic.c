/*
 * IRC - Internet Relay Chat, ircd/m_topic.c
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
 * $Id: m_topic.c 1938 2010-01-07 03:23:57Z entrope $
 */

#include "config.h"

#include "channel.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "send.h"
#include "history.h"
#include "history_trim_codec.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <stdlib.h> /* for atoi() */
#include <string.h>
#include <sys/time.h>
#include <time.h>

#ifdef USE_ROCKSDB
/** Store a TOPIC event in the history database.
 * @param[in] sptr Client that set the topic.
 * @param[in] chptr Channel where topic was set.
 * @param[in] topic The new topic text.
 */
static void store_topic_event(struct Client *sptr, struct Channel *chptr,
                              const char *topic,
                              const char *broadcast_msgid, uint64_t event_ms)
{
  char timestamp[32];
  char fallback_msgid[64];
  const char *msgid;
  char sender[HISTORY_SENDER_LEN];
  char owner[HTC_OWNER_MAX];
  const char *account;

  if (!history_is_available())
    return;

  /* Check if chathistory storage is enabled */
  if (!feature_bool(FEAT_CHATHISTORY_STORE))
    return;

  /* Receiver-side storage (see channel_store_kick): every server with a
   * member in the channel stores its own copy; the msgid is unified via
   * the S2S tag, so federated merges dedup cleanly. */

  /* Check if channel has +P (no storage) mode */
  if (chptr->mode.exmode & EXMODE_NOSTORAGE)
    return;

  /* The storage gate every channel row passes (channel_store_wanted, W5
   * Task 13): a local user's TOPIC is ours; a remote one (or a server's)
   * is stored only while a member of ours is in the channel; and the
   * CHATHISTORY_REQUIRE_AUTH rule. */
  if (!channel_store_wanted(chptr, MyUser(sptr)))
    return;

  /* Check if sender has +Y (no storage) user mode */
  if (IsNoStorage(sptr))
    return;

  /* Use broadcast msgid so clients can deduplicate */
  if (broadcast_msgid && broadcast_msgid[0])
    msgid = broadcast_msgid;
  else
    msgid = generate_msgid(fallback_msgid, sizeof(fallback_msgid));

  /* Row time: the event's one time (the S2S tag time the caller already
   * put on the wire), else the mint time of the msgid chosen above. */
  history_format_ms(timestamp, sizeof(timestamp),
                    event_ms ? event_ms : history_event_time_ms(NULL));

  /* Build sender string: nick!user@host */
  if (cli_user(sptr))
    ircd_snprintf(0, sender, sizeof(sender), "%s!%s@%s",
                  cli_name(sptr),
                  cli_user(sptr)->username,
                  cli_user(sptr)->host);
  else
    ircd_strncpy(sender, cli_name(sptr), sizeof(sender) - 1);

  /* Get account name if logged in */
  account = (cli_user(sptr) && cli_user(sptr)->account[0])
            ? cli_user(sptr)->account : NULL;
  /* The row's trim owner: the client whose account it carries. */
  history_owner_of(owner, sizeof(owner), sptr);

  /* Store in database */
  history_store_message(msgid, timestamp, chptr->chname, NULL, sender,
                        account, HISTORY_TOPIC, topic ? topic : "", NULL, owner);
}
#endif /* USE_ROCKSDB */

/** Set a channel topic or report an error.
 * @param[in] sptr Original topic setter.
 * @param[in] cptr Neighbor that sent the topic message.
 * @param[in] chptr Channel to set topic on.
 * @param[in] topic New topic.
 * @param[in] ts Timestamp that topic was set (0 for current time).
 */
static void do_settopic(struct Client *sptr, struct Client *cptr,
		        struct Channel *chptr, char *topic, time_t ts, char *setter)
{
   struct Client *from;
   char* p = 0;
   char* nicktok = NULL;
   char nick[NICKLEN + 1];
   int newtopic;

   if (feature_bool(FEAT_HIS_BANWHO) && IsServer(sptr))
       from = &his;
   else
       from = sptr;
   /* A setter field with no nick in it (nothing but '!') is no setter
    * field: the topic names its source, as one sent without the field
    * does.  nick[] would otherwise be shown to the members unset. */
   if (setter != NULL && setter[strspn(setter, "!")] == '\0')
     setter = NULL;
   /* Note if this is just a refresh of an old topic, and don't
    * send it to all the clients to save bandwidth.  We still send
    * it to other servers as they may have split and lost the topic.
    */
   newtopic=ircd_strncmp(chptr->topic,topic,TOPICLEN)!=0;
   /* setting a topic */
   ircd_strncpy(chptr->topic, topic, TOPICLEN + 1);
   if (setter != NULL) {
     memset(chptr->topic_nick, 0, NICKLEN + USERLEN + HOSTLEN + 3);
     ircd_strncpy(chptr->topic_nick, setter, NICKLEN + USERLEN + HOSTLEN + 3);
     nicktok = ircd_strtok(&p, setter, "!");
     if (nicktok != NULL)
       ircd_strncpy((char *)&nick, nicktok, NICKLEN + 1);
   } else {
     memset(chptr->topic_nick, 0, NICKLEN + USERLEN + HOSTLEN + 3);
     /* A server (or &his) has no user@host to show. */
     if (feature_bool(FEAT_HOST_IN_TOPIC) && cli_user(from)) {
       ircd_snprintf(0, chptr->topic_nick, NICKLEN + USERLEN + HOSTLEN + 3, "%s!%s@%s",
                     cli_name(from), cli_user(from)->username, cli_user(from)->host);
     } else {
       ircd_strncpy(chptr->topic_nick, cli_name(from), NICKLEN + USERLEN + HOSTLEN + 3);
     }
     ircd_strncpy((char *)&nick, cli_name(from), NICKLEN + 1);
   }
   chptr->topic_time = ts ? ts : TStime();

   /* A hidden setter is shown before the TOPIC's msgid is minted: the
    * TOPIC's time is read right after its mint, and the reveal names its
    * JOIN after the id that mint gets (RevealDelayedJoin). */
   if (newtopic)
   {
     struct Membership *member = find_channel_member(sptr, chptr);
     if (member && IsDelayedJoin(member))
       RevealDelayedJoin(member, NULL);
   }

   /* Generate or reuse msgid before S2S relay so all servers use the same one */
   {
     char topic_msgid[64] = "";
     uint64_t topic_time_ms = 0;
     if (newtopic && feature_bool(FEAT_MSGID)) {
       if (cli_s2s_msgid(cptr)[0]) {
         ircd_strncpy(topic_msgid, cli_s2s_msgid(cptr), sizeof(topic_msgid));
         topic_time_ms = cli_s2s_time_ms(cptr);
       } else
         generate_msgid(topic_msgid, sizeof(topic_msgid));
     }

   /* Fixed in 2.10.11: Don't propagate local topics */
   if (!IsLocalChannel(chptr->chname))
   {
     if (topic_msgid[0]) {
       if (!topic_time_ms)
         topic_time_ms = history_event_time_ms(NULL);  /* mint time */
       sendcmdto_set_s2s_tags(topic_time_ms, topic_msgid);
     }
     sendcmdto_want_s2s_tags(1);
     if (setter != NULL)
       sendcmdto_serv_butone(sptr, CMD_TOPIC, cptr, "%H %s %Tu %Tu :%s", chptr,
                             chptr->topic_nick, chptr->creationtime,
                             chptr->topic_time, chptr->topic);
     else
       sendcmdto_serv_butone(sptr, CMD_TOPIC, cptr, "%H %Tu %Tu :%s", chptr,
                             chptr->creationtime, chptr->topic_time,
                             chptr->topic);
   }
   if (newtopic)
   {
     /* Use the same msgid for broadcast and chathistory storage */
     {
       if (topic_msgid[0])
         sendcmdto_set_client_event(topic_msgid, topic_time_ms);

       /* The setter's own copy answers its TOPIC (its label, or the
        * labeled batch m_topic opened). */
       sendcmdto_channel_butserv_respond(from, CMD_TOPIC, chptr,
                                         MyUser(cptr) ? cptr : NULL, 0,
                                         (setter ? "%H :%s (%s)" : "%H :%s%s"),
                                         chptr, chptr->topic, (setter ? nick : ""));

       sendcmdto_set_client_msgid(NULL);

#ifdef USE_ROCKSDB
       /* Store TOPIC event in history — same msgid as broadcast */
       store_topic_event(sptr, chptr, chptr->topic,
                         topic_msgid[0] ? topic_msgid : NULL, topic_time_ms);
#endif
     }
   }
      /* if this is the same topic as before we send it to the person that
       * set it (so they knew it went through ok), but don't bother sending
       * it to everyone else on the channel to save bandwidth
       */
    else if (MyUser(sptr))
      sendcmdto_one_event(sptr, CMD_TOPIC, sptr, 1, "%H :%s", chptr, chptr->topic);
   } /* end topic_msgid scope */
}

/** Handle a local user's attempt to get or set a channel topic.
 *
 * \a parv has the following elements:
 * \li \a parv[1] is the channel name
 * \li \a parv[\a parc - 1] is the topic (if \a parc > 2)
 *
 * See @ref m_functions for discussion of the arguments.
 * @param[in] cptr Client that sent us the message.
 * @param[in] sptr Original source of message.
 * @param[in] parc Number of arguments.
 * @param[in] parv Argument vector.
 */
int m_topic(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel *chptr;
  struct Membership *amember;
  char *topic = 0, *name, *p = 0;
  const char *topicnocolor = 0;
  int hascolor = 0;
  int lb = 0;

  if (parc < 2)
    return need_more_params(sptr, "TOPIC");

  if (parc > 2) {
    topic = parv[parc - 1];

    /* UTF8ONLY enforcement */
    if (feature_bool(FEAT_UTF8ONLY) && !string_is_valid_utf8(topic)) {
      if (feature_bool(FEAT_UTF8ONLY_STRICT)) {
        send_fail(sptr, "TOPIC", "INVALID_UTF8", NULL,
                  "Topic contains invalid UTF-8 and was rejected");
        return 0;
      }
      /* Warn mode: sanitize the topic */
      string_sanitize_utf8(topic);
      send_warn(sptr, "TOPIC", "INVALID_UTF8", NULL,
                "Topic contained invalid UTF-8 and was sanitized");
      if (EmptyString(topic)) {
        send_reply(sptr, ERR_NOTEXTTOSEND);
        return 0;
      }
    }

    hascolor = HasColor(topic);
    if (hascolor)
      topicnocolor = StripColor(topic);
  }

  /* A TOPIC of two or more channels answers with a line (or two) per
   * channel: a labeled one gets them in a labeled-response batch. */
  lb = labeled_batch_start_list(cptr, parv[1]);

  for (; (name = ircd_strtok(&p, parv[1], ",")); parv[1] = 0)
  {
    chptr = 0;
    /* Does the channel exist */
    if (!IsChannelName(name) || !(chptr = FindChannel(name)))
    {
    	send_reply(sptr,ERR_NOSUCHCHANNEL,name);
    	continue;
    }
    /* Trying to check a topic outside a secret channel */
    if ((topic || SecretChannel(chptr)) && !find_channel_member(sptr, chptr))
    {
      send_reply(sptr, ERR_NOTONCHANNEL, chptr->chname);
      continue;
    }

    /* only asking for topic */
    if (!topic)
    {
      if (chptr->topic[0] == '\0')
	send_reply(sptr, RPL_NOTOPIC, chptr->chname);
      else
      {
	/* Two lines (332, 333): a labeled query gets them in a batch. */
	if (!lb)
	  lb = labeled_batch_start(cptr);
	send_reply(sptr, RPL_TOPIC, chptr->chname, chptr->topic);
	send_reply(sptr, RPL_TOPICWHOTIME, chptr->chname, chptr->topic_nick,
		   chptr->topic_time);
      }
      continue;
    }
    /* Under +t, op or halfop by the acting membership: a device of ours
     * by its primary's (find_acting_member(), #305). */
    else if ((chptr->mode.mode & MODE_TOPICLIMIT) &&
             !((amember = find_acting_member(chptr, sptr))
               && !IsZombie(amember)
               && (IsChanOp(amember) || IsHalfOp(amember))))
    {
      send_reply(sptr, ERR_CHANOPRIVSNEEDED, chptr->chname);
      continue;
    }
    else if (!client_can_send_to_channel(sptr, chptr, 1))
    {
      send_reply(sptr, ERR_CANNOTSENDTOCHAN, chptr->chname);
      continue;
    }

    if (hascolor && (chptr->mode.exmode & EXMODE_NOCOLOR))
    {
      send_reply(sptr, ERR_CANNOTSENDTOCHAN, chptr->chname);
      continue;
    }

    if (hascolor && (chptr->mode.exmode & EXMODE_STRIPCOLOR))
    {
      do_settopic(sptr,cptr,chptr,(char*)topicnocolor,0,NULL);
      continue;
    }

    do_settopic(sptr,cptr,chptr,topic,0,NULL);
  }
  if (lb)
    labeled_batch_end(cptr);
  return 0;
}

/** Handle a remote user's attempt to set a channel topic.
 * \a parv has the following elements:
 * \li \a parv[1] is the channel name
 * \li \a parv[\a parc - 4] is the topic setter (optional)
 * \li \a parv[\a parc - 3] is the channel creation timestamp (optional)
 * \li \a parv[\a parc - 2] is the topic's timestamp (optional)
 * \li \a parv[\a parc - 1] is the topic
 *
 * See @ref m_functions for discussion of the arguments.
 * @param[in] cptr Client that sent us the message.
 * @param[in] sptr Original source of message.
 * @param[in] parc Number of arguments.
 * @param[in] parv Argument vector.
 */
int ms_topic(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Channel *chptr;
  char *topic = 0, *name, *p = 0;
  char *setter = NULL;
  time_t ts = 0;

  if (parc < 3)
    return need_more_params(sptr, "TOPIC");

  topic = parv[parc - 1];

  for (; (name = ircd_strtok(&p, parv[1], ",")); parv[1] = 0)
  {
    chptr = 0;
    /* Does the channel exist */
    if (!IsChannelName(name) || !(chptr = FindChannel(name)))
    {
    	send_reply(sptr,ERR_NOSUCHCHANNEL,name);
    	continue;
    }

    /* Ignore requests for topics from remote servers */
    if (IsLocalChannel(name) && !MyUser(sptr))
    {
      protocol_violation(sptr,"Topic request");
      continue;
    }

    if (parc > 5)
      setter = parv[parc - 4];

    /* If existing channel is older or has newer topic, ignore */
    if (parc > 4 && (ts = atoi(parv[parc - 3])) && chptr->creationtime < ts)
      continue;

    ts = 0; /* Default to the current time if no topic_time is passed. */
    if (parc > 3 && (ts = atoi(parv[parc - 2])) && chptr->topic_time > ts)
      continue;

    do_settopic(sptr,cptr,chptr,topic, ts, setter);
  }
  return 0;
}
