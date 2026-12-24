/*
 * IRC - Internet Relay Chat, ircd/features.c
 * Copyright (C) 2000 Kevin L. Mitchell <klmitch@mit.edu>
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
 * @brief Implementation of configurable feature support.
 * @version $Id: ircd_features.c 1922 2010-01-02 04:00:13Z entrope $
 */
#include "config.h"

#include "ircd_features.h"
#include "chathistory.h"
#include "handlers.h"
#include "chathistory_presence.h"
#include "capab.h"	/* send_cap_notify */
#include "channel.h"	/* list_set_default */
#include "class.h"
#include "authtoken.h"
#include "client.h"
#include "hash.h"
#include "history.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_compress.h"
#include "ircd_geoip.h"
#include "ircd_log.h"
#include "ircd_log_async.h"
#include "main_thread.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "match.h"
#include "metadata.h"	/* MetadataBatchOffered */
#include "metadata_batch.h"	/* md_batch_cap_value */
#include "motd.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "random.h"	/* random_seed_set */
#include "s_bsd.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_stats.h"
#include "s_user.h"
#include "stale.h"
#include "send.h"
#include "struct.h"
#include "sys.h"    /* FALSE bleah */
#include "thread_pool.h"
#include "webpush.h"
#include "whowas.h"	/* whowas_realloc */
#include "gitsync.h"
#include "bouncer_session.h"
#include "sasl_auth.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <stdlib.h>
#include <string.h>

struct Client his;

/** List of log output types that can be set */
static struct LogTypes {
  char *type; /**< Settable name. */
  int (*set)(const char *, const char *); /**< Function to set the value. */
  char *(*get)(const char *); /**< Function to get the value. */
} logTypes[] = {
  { "FILE", log_set_file, log_get_file },
  { "FACILITY", log_set_facility, log_get_facility },
  { "SNOMASK", log_set_snomask, log_get_snomask },
  { "LEVEL", log_set_level, log_get_level },
  { 0, 0, 0 }
};

/** Look up a struct LogType given the type string.
 * @param[in] from &Client requesting type, or NULL.
 * @param[in] type Name of log type to find.
 * @return Pointer to the found LogType, or NULL if none was found.
 */
static struct LogTypes *
feature_log_desc(struct Client* from, const char *type)
{
  int i;

  assert(0 != type);

  for (i = 0; logTypes[i].type; i++) /* find appropriate descriptor */
    if (!ircd_strcmp(type, logTypes[i].type))
      return &logTypes[i];

  Debug((DEBUG_ERROR, "Unknown log feature type \"%s\"", type));
  if (from) /* send an error; if from is NULL, called from conf parser */
    send_reply(from, ERR_BADLOGTYPE, type);
  else
    log_write(LS_CONFIG, L_ERROR, 0, "Unknown log feature type \"%s\"", type);

  return 0; /* not found */
}

/** Set the value of a log output type for a log subsystem.
 * @param[in] from &Client trying to set the log type, or NULL.
 * @param[in] fields Array of parameters to set.
 * @param[in] count Number of parameters in \a fields.
 * @return -1 to clear the mark, 0 to leave the mask alone, 1 to set the mask.
 */
static int
feature_log_set(struct Client* from, const char* const* fields, int count)
{
  struct LogTypes *desc;
  char *subsys;

  if (count < 2) { /* set default facility */
    if (log_set_default(count < 1 ? 0 : fields[0])) {
      assert(count >= 1); /* should always accept default */

      if (from) /* send an error */
	send_reply(from, ERR_BADLOGVALUE, fields[0]);
      else {
	log_write(LS_CONFIG, L_ERROR, 0,
		  "Bad value \"%s\" for default facility", fields[0]);
	/* The facility stays as it was.  Reading ircd.conf, every mark was
	 * cleared, and log_feature_mark() would put an unmarked facility
	 * back to the default: mark it, so a refused value keeps the
	 * running one.  A running facility that is the default stays
	 * unmarked, so STATS f does not report it as configured. */
	return ircd_strcmp(log_get_default(), "USER") ? 1 : 0;
      }
    } else
      return count < 1 ? -1 : 1; /* tell feature to set or clear mark */
  } else if (!(subsys = log_canon(fields[0]))) { /* no such subsystem */
    if (from) /* send an error */
      send_reply(from, ERR_BADLOGSYS, fields[0]);
    else
      log_write(LS_CONFIG, L_ERROR, 0,
		"No such logging subsystem \"%s\"", fields[0]);
  } else if ((desc = feature_log_desc(from, fields[1]))) { /* set value */
    if ((*desc->set)(fields[0], count < 3 ? 0 : fields[2])) {
      assert(count >= 3); /* should always accept default */

      if (from) /* send an error */
	send_reply(from, ERR_BADLOGVALUE, fields[2]);
      else
	log_write(LS_CONFIG, L_ERROR, 0,
		  "Bad value \"%s\" for log type %s (subsystem %s)",
		  fields[2], desc->type, subsys);
    }
  }

  return 0;
}

/** Reset a log type for a subsystem to its default value.
 * @param[in] from &Client trying to reset the subsystem.
 * @param[in] fields Array of parameters to reset.
 * @param[in] count Number of fields in \a fields.
 * @return -1 to unmark the entry, or zero to leave it alone.
 */
static int
feature_log_reset(struct Client* from, const char* const* fields, int count)
{
  struct LogTypes *desc;
  char *subsys;

  assert(0 != from); /* Never called by the .conf parser */

  if (count < 1) { /* reset default facility */
    log_set_default(0);
    return -1; /* unmark this entry */
  } else if (count < 2)
    need_more_params(from, "RESET");
  else if (!(subsys = log_canon(fields[0]))) /* no such subsystem */
    send_reply(from, ERR_BADLOGSYS, fields[0]);
  else if ((desc = feature_log_desc(from, fields[1]))) /* reset value */
    (*desc->set)(fields[0], 0); /* default should always be accepted */

  return 0;
}

/** Handle an update to FEAT_HIS_SERVERNAME. */
static void
feature_notify_servername(void)
{
  ircd_strncpy(cli_name(&his), feature_str(FEAT_HIS_SERVERNAME), HOSTLEN + 1);
}

/** Handle an update to FEAT_HIS_SERVERINFO. */
static void
feature_notify_serverinfo(void)
{
  ircd_strncpy(cli_info(&his), feature_str(FEAT_HIS_SERVERINFO), REALLEN + 1);
}

/** Report the value of a log setting.
 * @param[in] from &Client asking for details.
 * @param[in] fields Array of parameters to get.
 * @param[in] count Number of fields in \a fields.
 */
static void
feature_log_get(struct Client* from, const char* const* fields, int count)
{
  struct LogTypes *desc;
  char *value, *subsys;

  assert(0 != from); /* never called by .conf parser */

  if (count < 1) /* return default facility */
    send_reply(from, SND_EXPLICIT | RPL_FEATURE, ":Log facility: %s",
	       log_get_default());
  else if (count < 2)
    need_more_params(from, "GET");
  else if (!(subsys = log_canon(fields[0]))) { /* no such subsystem */
    send_reply(from, ERR_BADLOGSYS, fields[0]);
  } else if ((desc = feature_log_desc(from, fields[1]))) {
    if ((value = (*desc->get)(fields[0]))) /* send along value */
      send_reply(from, SND_EXPLICIT | RPL_FEATURE,
		 ":Log %s for subsystem %s: %s", desc->type, subsys,
		 (*desc->get)(subsys));
    else
      send_reply(from, SND_EXPLICIT | RPL_FEATURE,
		 ":No log %s is set for subsystem %s", desc->type, subsys);
  }
}

/** Update whether #me is a hub or not.
 */
static void
feature_notify_hub(void)
{
  if (feature_bool(FEAT_HUB))
    SetHub(&me);
  else
    ClearHub(&me);
}

/** Update whether #me has oplevels support or not.
*/
static void
feature_notify_oplevels(void)
{
  char cmodebuf[BUFSIZE] = "";

  if (feature_bool(FEAT_OPLEVELS))
    SetOpLevels(&me);
  else
   ClearOpLevels(&me);

  ircd_snprintf(0, cmodebuf, BUFSIZE, "b%s,%sk%s,Ll,aCcDdHiMmNnOPpQRrSsTtZz",
                feature_bool(FEAT_EXCEPTS) ? "e" : "",
                feature_bool(FEAT_OPLEVELS) ? "A" : "",
                feature_bool(FEAT_OPLEVELS) ? "U" : "");

  add_isupport_s("CHANMODES", cmodebuf);
}

/** Update whether #me has halfops support or not.
*/
static void
feature_notify_halfops(void)
{
  add_isupport_s("PREFIX", feature_bool(FEAT_HALFOPS) ? "(ohv)@%+" : "(ov)@+");
  add_isupport_s("STATUSMSG", feature_bool(FEAT_HALFOPS) ? "@%+" : "@+");
}

static void
feature_notify_excepts(void)
{
  char imaxlist[BUFSIZE] = "";
  char cmodebuf[BUFSIZE] = "";

  if (feature_bool(FEAT_EXCEPTS)) {
    add_isupport_s("EXCEPTS", "e");
    add_isupport_i("MAXEXCEPTS", feature_int(FEAT_MAXEXCEPTS));
  } else {
    del_isupport("EXCEPTS");
    del_isupport("MAXEXCEPTS");
  }

  ircd_snprintf(0, cmodebuf, BUFSIZE, "b%s,%sk%s,Ll,aCcDdHiMmNnOPpQRrSsTtZz",
                feature_bool(FEAT_EXCEPTS) ? "e" : "",
                feature_bool(FEAT_OPLEVELS) ? "A" : "",
                feature_bool(FEAT_OPLEVELS) ? "U" : "");

  add_isupport_s("CHANMODES", cmodebuf);

  /* Use ircd_snprintf for safer string formatting */
  if (feature_bool(FEAT_EXCEPTS)) {
    ircd_snprintf(0, imaxlist, sizeof(imaxlist), "b:%d,e:%d",
                  feature_int(FEAT_MAXBANS), feature_int(FEAT_MAXEXCEPTS));
  } else {
    ircd_snprintf(0, imaxlist, sizeof(imaxlist), "b:%d",
                  feature_int(FEAT_MAXBANS));
  }

  add_isupport_s("MAXLIST", imaxlist);
}

/** Set MAXEXCEPTS, self explanatory */
static void
set_isupport_maxexcepts(void)
{
    char imaxlist[BUFSIZE] = "";

    add_isupport_i("MAXBANS", feature_int(FEAT_MAXBANS));

    /* Use ircd_snprintf for safer string formatting */
    if (feature_bool(FEAT_EXCEPTS)) {
      ircd_snprintf(0, imaxlist, sizeof(imaxlist), "b:%d,e:%d",
                    feature_int(FEAT_MAXBANS), feature_int(FEAT_MAXEXCEPTS));
    } else {
      ircd_snprintf(0, imaxlist, sizeof(imaxlist), "b:%d",
                    feature_int(FEAT_MAXBANS));
    }

    add_isupport_s("MAXLIST", imaxlist);
}

/** Set EXTBANS if they are enabled. */
static void
set_isupport_extbans(void)
{
  char imaxlist[BUFSIZE] = "";

  if (feature_bool(FEAT_EXTBANS)) {
    strcat(imaxlist, "~,");

    if (feature_bool(FEAT_EXTBAN_a))
      strcat(imaxlist, "a");
    if (feature_bool(FEAT_EXTBAN_c))
      strcat(imaxlist, "c");
    if (feature_bool(FEAT_EXTBAN_j))
      strcat(imaxlist, "j");
    if (feature_bool(FEAT_EXTBAN_n))
      strcat(imaxlist, "n");
    if (feature_bool(FEAT_EXTBAN_q))
      strcat(imaxlist, "q");
    if (feature_bool(FEAT_EXTBAN_r))
      strcat(imaxlist, "r");
    if (feature_bool(FEAT_EXTBAN_m))
      strcat(imaxlist, "m");
    if (feature_bool(FEAT_EXTBAN_M))
      strcat(imaxlist, "M");

    /* EXTBAN (singular) is the canonical ISUPPORT token name, predating
     * the IRCv3 working group. Our previous EXTBANS (plural) was an
     * idiosyncratic spelling that only clients written specifically
     * against this codebase would have parsed; mainstream clients have
     * always been reading EXTBAN. */
    add_isupport_s("EXTBAN", imaxlist);
    del_isupport("EXTBANS");

    /* IRCv3 account-extban (ratified 2026-03-18, #587):
     * Servers publishing ACCOUNTEXTBAN MUST also publish EXTBAN.
     * Value is the comma-separated list of extban-type names that
     * match against account names; for us that's just 'a'. */
    if (feature_bool(FEAT_EXTBAN_a))
      add_isupport_s("ACCOUNTEXTBAN", "a");
    else
      del_isupport("ACCOUNTEXTBAN");
  } else {
    del_isupport("ACCOUNTEXTBAN");
  }
}

/** Handle update to FEAT_GEOIP_ENABLE. */
static void feature_notify_geoip_enable(void)
{
  geoip_handle_enable();
}

/** Handle update to FEAT_MMDB_FILE. */
static void feature_notify_geoip_mmdb_file(void)
{
  geoip_handle_mmdb_file();
}

/** Handle update to FEAT_GEOIP_FILE. */
static void feature_notify_geoip_file(void)
{
  geoip_handle_file();
}

/** Handle update to FEAT_GEOIP_IPV6_FILE. */
static void feature_notify_geoip_ipv6_file(void)
{
  geoip_handle_ipv6_file();
}

/** Set WATCH if they are enabled. */
static void
set_isupport_watchs(void)
{
    add_isupport_i("WATCH", feature_int(FEAT_MAXWATCHS));
}

/** Set MAXSILES (maximum silences). */
static void
set_isupport_maxsiles(void)
{
    add_isupport_i("SILENCE", feature_int(FEAT_MAXSILES));
}

/** Set MAXCHANNNELS, self explanatory */
static void
set_isupport_maxchannels(void)
{
    /* uint */
    add_isupport_i("MAXCHANNELS", feature_int(FEAT_MAXCHANNELSPERUSER));
}

/** Set MAXBANS, self explanatory */
static void
set_isupport_maxbans(void)
{
    char imaxlist[BUFSIZE] = "";

    add_isupport_i("MAXBANS", feature_int(FEAT_MAXBANS));

    strcat(imaxlist, "b:");
    strcat(imaxlist, itoa(feature_int(FEAT_MAXBANS)));
    if (feature_bool(FEAT_EXCEPTS)) {
      strcat(imaxlist, ",e:");
      strcat(imaxlist, itoa(feature_int(FEAT_MAXEXCEPTS)));
    }

    add_isupport_s("MAXLIST", imaxlist);    
}

/** Set NICKLEN, self explanatory */
static void
set_isupport_nicklen(void)
{
    /* uint */
    add_isupport_i("NICKLEN", feature_int(FEAT_NICKLEN));
}

/** Set CHANNELLEN, self explanatory */
static void
set_isupport_channellen(void)
{
    /* uint */
    add_isupport_i("CHANNELLEN", feature_int(FEAT_CHANNELLEN));
}

/** Set CHANTYPES, self explanatory */
static void
set_isupport_chantypes(void)
{
    add_isupport_s("CHANTYPES", feature_bool(FEAT_LOCAL_CHANNELS) ? "#&" : "#");
}

/** Set NETWORK, self explanatory */
static void
set_isupport_network(void)
{
    add_isupport_s("NETWORK", feature_str(FEAT_NETWORK));
}

/** Set draft/ICON from FEAT_NETWORK_ICON.  Empty value removes the
 * token so clients don't see a meaningless `draft/ICON=` advert.
 * Without this notify callback wired on the feature, a runtime
 * `/SET NETWORK_ICON ...` would update the in-memory feature value
 * but the cached ISUPPORT line (built once at init_conf time in
 * register_user → send_supported) would stay stale until a
 * /REHASH — which itself re-reads ircd.conf and would clobber the
 * /SET-only value if it isn't also in the conf. */
static void
set_isupport_network_icon(void)
{
    const char *icon_url = feature_str(FEAT_NETWORK_ICON);
    if (icon_url && *icon_url)
        add_isupport_s("draft/ICON", icon_url);
    else
        del_isupport("draft/ICON");
}

/** Set UTF8ONLY from FEAT_UTF8ONLY.  The token is value-less — its
 * mere presence in RPL_ISUPPORT signals UTF-8 enforcement.  Empty
 * (feature false) removes the token. */
static void
set_isupport_utf8only(void)
{
    if (feature_bool(FEAT_UTF8ONLY))
        add_isupport("UTF8ONLY");
    else
        del_isupport("UTF8ONLY");
}

/** Set CLIENTTAGDENY from FEAT_CLIENTTAGDENY.  IRCv3 token
 * advertising blocked client-only tag patterns; empty value
 * removes the advert.
 *
 * The message-tags spec writes entries WITHOUT the client-only '+'
 * prefix ("*,-draft/react"); this fork's config has historically
 * carried entries with it ("+draft/language").  Both name the same
 * tag, so the sanitiser (ircd_clienttagdeny_isupport(), ircd_string.c)
 * normalises each entry's single leading '+' away, applies the #600
 * dedup, and trims spaces -- see that function's doc comment.  The
 * 005 always ends up in spec form either way;
 * ircd_clienttagdeny_match() (ircd_string.c) accepts both forms on
 * the matching side.
 *
 * init_isupport() (s_user.c) calls the SAME sanitiser at boot and on
 * every REHASH; this notify and that call are the only two places
 * CLIENTTAGDENY reaches the 005, and both must agree. */
static void
set_isupport_clienttagdeny(void)
{
    const char *deny_list = feature_str(FEAT_CLIENTTAGDENY);
    static char clean[BUFSIZE];

    ircd_clienttagdeny_isupport(deny_list, clean, sizeof(clean));

    if (clean[0])
        add_isupport_s("CLIENTTAGDENY", clean);
    else
        del_isupport("CLIENTTAGDENY");
}

#ifdef USE_ZSTD
/** Update compression threshold from feature. */
static void
feature_notify_compress_threshold(void)
{
    compress_set_threshold((size_t)feature_int(FEAT_COMPRESS_THRESHOLD));
}

/** Update compression level from feature. */
static void
feature_notify_compress_level(void)
{
    compress_set_level(feature_int(FEAT_COMPRESS_LEVEL));
}
#endif /* USE_ZSTD */

/** P10_MESSAGE_TAGS changed (SET, RESET, REHASH).  What a server sends
 * only at link time does not follow the change on links already up: the
 * SERVER line's flags H and K, and the session id each client's N carried (a
 * client introduced while this was FALSE has a different id on every
 * peer, so a "!sessid" METADATA row for it is dropped there).  Tell the
 * operator to relink.  Silent before the server is set up (the conf's
 * first parse) and with no server link. */
static void
feature_notify_p10_message_tags(void)
{
  if (!cli_serv(&me) || !cli_serv(&me)->down)
    return;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "P10_MESSAGE_TAGS changed to %s with server links up: SQUIT "
            "and relink them (link-time flags H and K and session ids do "
            "not follow the change)",
            feature_bool(FEAT_P10_MESSAGE_TAGS) ? "TRUE" : "FALSE");
  sendto_opmask_butone(0, SNO_NETWORK,
                       "P10_MESSAGE_TAGS changed to %s with server links up; "
                       "SQUIT and relink them (flags H and K and session ids "
                       "are only exchanged at link time)",
                       feature_bool(FEAT_P10_MESSAGE_TAGS) ? "TRUE" : "FALSE");
}

/* Forward declarations for mutual dependency */
static void feature_notify_chathistory_caps(void);
static void feature_notify_multiline(void);

/** Notify clients when CAP_draft_multiline feature flag changes.
 * Sends CAP NEW with parameters when enabled, CAP DEL when disabled.
 */
static void
feature_notify_cap_multiline(void)
{
  if (feature_bool(FEAT_CAP_draft_multiline)) {
    /* Cap enabled - send CAP NEW with current parameters */
    feature_notify_multiline();
  } else {
    /* Cap disabled - send CAP DEL */
    send_cap_notify("draft/multiline", 0, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "multiline: capability disabled, sent CAP DEL to cap-notify clients");
  }
}

/** Notify clients when CAP_draft_chathistory feature flag changes.
 * Sends CAP NEW with parameters when enabled, CAP DEL when disabled.
 */
static void
feature_notify_cap_chathistory(void)
{
  if (feature_bool(FEAT_CAP_draft_chathistory)) {
    /* Cap enabled - send CAP NEW with current parameters */
    feature_notify_chathistory_caps();
  } else {
    /* Cap disabled - send CAP DEL */
    send_cap_notify("draft/chathistory", 0, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "chathistory: capability disabled, sent CAP DEL to cap-notify clients");
  }
}

/** Notify clients when a simple CAP feature flag changes.
 * Helper macro to generate callbacks for caps whose value, if any, is the
 * stored one (send_cap_notify() adds it to CAP NEW).
 * Uses featname for C identifier (function name) and capname for the CAP string.
 */
#define DEFINE_CAP_NOTIFY(capname, featname) \
static void feature_notify_cap_##featname(void) { \
  if (feature_bool(FEAT_CAP_##featname)) { \
    send_cap_notify(capname, 1, NULL); \
    log_write(LS_SYSTEM, L_INFO, 0, \
              capname ": capability enabled, sent CAP NEW to cap-notify clients"); \
  } else { \
    send_cap_notify(capname, 0, NULL); \
    log_write(LS_SYSTEM, L_INFO, 0, \
              capname ": capability disabled, sent CAP DEL to cap-notify clients"); \
  } \
}

/* Generate notify functions for simple caps (no parameters) */
/** sasl: switching CAP_sasl, or changing a SASL setting that decides the
 * sasl value (the local tier, its list, SASL_LOCAL_MERGE, the default
 * list, the services server), changes what CAP LS says of sasl, and
 * clients are told the difference from what they were last told, logged
 * under the setting's name (sasl_setting_changed(), sasl_mechs.c).  Not
 * during a configuration read: a rehash tells once, when everything it
 * changed is in effect (sasl_tell_after_rehash()). */
#define SASL_SETTING_NOTIFY(fn, name) \
static void fn(void) \
{ \
  sasl_setting_changed(name); \
}
SASL_SETTING_NOTIFY(feature_notify_cap_sasl, "CAP_sasl")
SASL_SETTING_NOTIFY(feature_notify_sasl_local, "SASL_LOCAL")
SASL_SETTING_NOTIFY(feature_notify_sasl_local_mechanisms, "SASL_LOCAL_MECHANISMS")
SASL_SETTING_NOTIFY(feature_notify_sasl_local_merge, "SASL_LOCAL_MERGE")
SASL_SETTING_NOTIFY(feature_notify_sasl_default_mechanisms, "SASL_DEFAULT_MECHANISMS")
SASL_SETTING_NOTIFY(feature_notify_sasl_server, "SASL_SERVER")
#undef SASL_SETTING_NOTIFY

/** draft/authtoken: CAP NEW only makes sense with a configured service. */
static void feature_notify_cap_draft_authtoken(void)
{
  if (feature_bool(FEAT_CAP_draft_authtoken)) {
    if (authtoken_service_count())
      send_cap_notify("draft/authtoken", 1, NULL);
  } else
    send_cap_notify("draft/authtoken", 0, NULL);
}

DEFINE_CAP_NOTIFY("multi-prefix", multi_prefix)
DEFINE_CAP_NOTIFY("soju.im/search", soju_search)
DEFINE_CAP_NOTIFY("userhost-in-names", userhost_in_names)
DEFINE_CAP_NOTIFY("extended-join", extended_join)
DEFINE_CAP_NOTIFY("away-notify", away_notify)
DEFINE_CAP_NOTIFY("account-notify", account_notify)
DEFINE_CAP_NOTIFY("cap-notify", cap_notify)
DEFINE_CAP_NOTIFY("server-time", server_time)
DEFINE_CAP_NOTIFY("echo-message", echo_message)
DEFINE_CAP_NOTIFY("account-tag", account_tag)
DEFINE_CAP_NOTIFY("draft/oper-tag", oper_tag)
DEFINE_CAP_NOTIFY("chghost", chghost)
DEFINE_CAP_NOTIFY("invite-notify", invite_notify)
DEFINE_CAP_NOTIFY("labeled-response", labeled_response)
DEFINE_CAP_NOTIFY("batch", batch)
DEFINE_CAP_NOTIFY("setname", setname)
DEFINE_CAP_NOTIFY("standard-replies", standard_replies)
DEFINE_CAP_NOTIFY("message-tags", message_tags)
DEFINE_CAP_NOTIFY("no-implicit-names", no_implicit_names)
DEFINE_CAP_NOTIFY("draft/extended-isupport", draft_extended_isupport)
DEFINE_CAP_NOTIFY("draft/pre-away", draft_pre_away)
DEFINE_CAP_NOTIFY("draft/event-playback", draft_event_playback)
DEFINE_CAP_NOTIFY("draft/message-redaction", draft_message_redaction)
DEFINE_CAP_NOTIFY("draft/read-marker", draft_read_marker)
void set_isupport_relocate(void)
{
  if (feature_bool(FEAT_RENAME) && feature_bool(FEAT_RENAME_CONSENT))
    add_isupport_i("RELOCATE", feature_int(FEAT_RELOCATE_GRACE));
  else
    del_isupport("RELOCATE");
}

/** evilnet.github.io/channel-relocate is offered while RENAME and its
 * sub-flag RENAME_CONSENT are both on (cap_offered_at(), m_cap.c).  The
 * hook of RENAME_CONSENT, and of RENAME after its own NEW or DEL:
 * clients are told only a change from what they were last told, so
 * switching RENAME with RENAME_CONSENT off says nothing of relocation.
 * cap_announced (m_cap.c) is not the memory for this, for the reason
 * feature_notify_metadata_batch_capvalue() gives.  Both defaults leave
 * the capability withdrawn, hence the 0.  Not while the configuration
 * loads, when one of the two can have its new value and the other not
 * yet: feature_mark() calls it at the end. */
static void feature_notify_relocate_cap(void)
{
  static int offered = 0;   /* what clients were last told */
  int now = feature_bool(FEAT_RENAME) && feature_bool(FEAT_RENAME_CONSENT);

  if (feature_conf_loading() || now == offered)
    return;
  offered = now;
  send_cap_notify("evilnet.github.io/channel-relocate", now, NULL);
  log_write(LS_SYSTEM, L_INFO, 0,
            "evilnet.github.io/channel-relocate: capability %s, sent CAP %s "
            "to cap-notify clients", now ? "enabled" : "disabled",
            now ? "NEW" : "DEL");
}

/** evilnet.github.io/webpush-manage (WEBPUSH LIST, UNREGISTER by id and
 * UNREGISTER *, which draft/webpush does not define) is offered while
 * draft/webpush is and its own switch, CAP_evilnet_webpush_manage, is on
 * (cap_offered_at(), m_cap.c); that switch is CAP_draft_webpush's
 * sub-flag.  The hook of CAP_evilnet_webpush_manage, and of
 * CAP_draft_webpush after its own NEW or DEL: clients are told only a
 * change from what they were last told, as for
 * evilnet.github.io/channel-relocate (feature_notify_relocate_cap()).
 * CAP_draft_webpush is off by default, which leaves the capability
 * withdrawn, hence the 0.  Not while the configuration loads, as there. */
static void feature_notify_webpush_manage_cap(void)
{
  static int offered = 0;   /* what clients were last told */
  int now = feature_bool(FEAT_CAP_draft_webpush)
            && feature_bool(FEAT_CAP_evilnet_webpush_manage);

  if (feature_conf_loading() || now == offered)
    return;
  offered = now;
  send_cap_notify("evilnet.github.io/webpush-manage", now, NULL);
  log_write(LS_SYSTEM, L_INFO, 0,
            "evilnet.github.io/webpush-manage: capability %s, sent CAP %s "
            "to cap-notify clients", now ? "enabled" : "disabled",
            now ? "NEW" : "DEL");
}

/** RENAME_CONSENT: the capability and the ISUPPORT token. */
static void feature_notify_rename_consent(void)
{
  feature_notify_relocate_cap();
  set_isupport_relocate();
}

/** draft/webpush: CAP NEW or DEL as for a simple capability, and then
 * evilnet.github.io/webpush-manage, which is offered only while
 * draft/webpush is. */
static void feature_notify_cap_draft_webpush(void)
{
  if (feature_bool(FEAT_CAP_draft_webpush)) {
    send_cap_notify("draft/webpush", 1, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "draft/webpush: capability enabled, sent CAP NEW to cap-notify clients");
  } else {
    send_cap_notify("draft/webpush", 0, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "draft/webpush: capability disabled, sent CAP DEL to cap-notify clients");
  }
  feature_notify_webpush_manage_cap();
}

/** RENAME: draft/channel-rename is offered while it is on, and only then
 * may a local client issue RENAME (m_rename()); a rename from a peer is
 * applied whatever it says (ms_rename()).  CAP NEW or DEL of
 * draft/channel-rename, then of evilnet.github.io/channel-relocate, which
 * follows RENAME as well as RENAME_CONSENT. */
static void feature_notify_rename(void)
{
  if (feature_bool(FEAT_RENAME)) {
    send_cap_notify("draft/channel-rename", 1, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "draft/channel-rename: capability enabled, sent CAP NEW to cap-notify clients");
  } else {
    send_cap_notify("draft/channel-rename", 0, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "draft/channel-rename: capability disabled, sent CAP DEL to cap-notify clients");
  }
  feature_notify_rename_consent();
}
/** draft/metadata-2: CAP NEW or DEL as for a simple capability, and then
 * evilnet.github.io/metadata-batch, which is offered only while a
 * metadata capability is (MetadataBatchOffered()): its own hook decides
 * whether that changes what its clients were told, so switching the
 * metadata capability off and on gives one DEL and one NEW of the batch
 * capability, after the metadata capability's own, and nothing while the
 * batch capability stays withdrawn for another reason. */
static void feature_notify_cap_draft_metadata_2(void)
{
  if (feature_bool(FEAT_CAP_draft_metadata_2)) {
    send_cap_notify("draft/metadata-2", 1, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "draft/metadata-2: capability enabled, sent CAP NEW to cap-notify clients");
  } else {
    send_cap_notify("draft/metadata-2", 0, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "draft/metadata-2: capability disabled, sent CAP DEL to cap-notify clients");
  }
  feature_notify_metadata_batch_capvalue();
}
DEFINE_CAP_NOTIFY("evilnet.github.io/persistence", evilnet_persistence)
DEFINE_CAP_NOTIFY("draft/persistence", draft_persistence)
DEFINE_CAP_NOTIFY("tls", tls)

/** PERSISTENCE_DRAFT_EXTRAS: draft/persistence carries the extras' value
 * only while the old names are kept working (N027).  While the cap is
 * offered, cap-notify clients are told its new value (or that it has
 * none); the caps' own hooks above send the stored value as well. */
static void feature_notify_persistence_draft_extras(void)
{
  cap_set_value(CAP_DRAFT_PERSISTENCE,
                feature_bool(FEAT_PERSISTENCE_DRAFT_EXTRAS)
                ? PERSISTENCE_EXTRAS_VALUE : NULL);
  if (feature_bool(FEAT_CAP_draft_persistence))
    send_cap_notify("draft/persistence", 1, NULL);
}

/** Notify clients when STS feature flag changes.
 * STS has parameters: port, duration, and optionally preload.
 */
static void
feature_notify_cap_sts(void)
{
  char valbuf[64];

  if (feature_bool(FEAT_CAP_sts)) {
    /* Cap enabled - send CAP NEW with STS parameters */
    if (feature_bool(FEAT_STS_PRELOAD)) {
      ircd_snprintf(0, valbuf, sizeof(valbuf), "port=%d,duration=%d,preload",
                    feature_int(FEAT_STS_PORT),
                    feature_int(FEAT_STS_DURATION));
    } else {
      ircd_snprintf(0, valbuf, sizeof(valbuf), "port=%d,duration=%d",
                    feature_int(FEAT_STS_PORT),
                    feature_int(FEAT_STS_DURATION));
    }
    send_cap_notify("sts", 1, valbuf);
    log_write(LS_SYSTEM, L_INFO, 0,
              "sts: capability enabled (%s), sent CAP NEW to cap-notify clients",
              valbuf);
  } else {
    /* Cap disabled - send CAP DEL */
    send_cap_notify("sts", 0, NULL);
    log_write(LS_SYSTEM, L_INFO, 0,
              "sts: capability disabled, sent CAP DEL to cap-notify clients");
  }
}

/** Notify peer servers of chathistory retention change (CH A R).
 * Called when CHATHISTORY_RETENTION is modified via SET or REHASH.
 * Only sends if we're a storage server (CHATHISTORY_STORE enabled).
 */
/** Notify handler for FEAT_CHATHISTORY_STRICT_PRESENCE.  A runtime
 * flip to ON leaves every pre-existing membership without an open
 * presence interval (the join hook early-returns while the feature is
 * off), hiding all history from current members until they part and
 * rejoin.  Backfill open intervals for everyone present now.  Guarded
 * for the conf-parse-time firing (no channels exist yet). */
static void
feature_notify_strict_presence(void)
{
  if (!feature_bool(FEAT_CHATHISTORY_STRICT_PRESENCE))
    return;
  if (!cli_serv(&me))
    return;
  if (!presence_account_store_ready()) {
    /* SET at runtime without the metadata env: every authenticated
     * user would see empty history.  Refuse, loudly (2026-09-06). */
    static const char *const off[] = { "CHATHISTORY_STRICT_PRESENCE", "FALSE" };
    log_write(LS_CONFIG, L_ERROR, 0,
              "CHATHISTORY_STRICT_PRESENCE refused: the metadata database "
              "(CAP_draft_metadata_2) is not available for account presence");
    sendto_opmask_butone(0, SNO_OLDSNO,
                         "CHATHISTORY_STRICT_PRESENCE refused: metadata database "
                         "not available for account presence records");
    feature_set(NULL, off, 2);
    return;
  }
  presence_backfill_now();
}

/** CHATHISTORY_REQUIRE_AUTH is an input of the storage rule's channel half
 * (channel_store_open), which the receive windows read (W5 Task 13, R43):
 * a SET, a RESET or a rehash re-decides every channel's window.  Before
 * the server exists (conf parse, `ircd -k`) there is no channel and no
 * window: nothing to do. */
static void
feature_notify_chathistory_require_auth(void)
{
  if (!cli_serv(&me))
    return;
  history_recv_recheck_all();
}

static void
feature_notify_chathistory_retention(void)
{
  int retention;

  /* Only advertise retention changes if we're a storage server */
  if (!feature_bool(FEAT_CHATHISTORY_STORE))
    return;

  retention = feature_int(FEAT_CHATHISTORY_RETENTION);

  /* feature_set fires this notify during initial conf parse from
   * init_conf() -- but make_server(&me) hasn't run yet, so
   * cli_serv(&me) is NULL and sendcmdto_serv_butone_v3 walks a NULL
   * down-link list and SIGSEGVs.  Hit by `ircd -k` (conf check) and
   * by any normal start where the conf value differs from the
   * compiled-in default.  Skip the broadcast pre-server-init; the
   * post-init burst path (CH A S/R at server_estab time) handles
   * advertising the configured retention to peers when links come up. */
  if (!cli_serv(&me))
    return;

  /* Age-out under the new cutoff: a pass at the next trim tick (a
   * shorter retention drains in slices, never in one go). */
  history_trim_kick();

  log_write(LS_SYSTEM, L_INFO, 0,
            "chathistory: retention changed to %d days", retention);

  /* Peers hear the coverage this retention gives (CH A R), when it
   * changed: a coverage floor inside retention bounds it either way. */
  chathistory_coverage_changed();

  /* Also notify clients via cap-notify */
  feature_notify_chathistory_caps();
}

/** Notify clients with cap-notify of multiline parameter changes.
 * Called when MULTILINE_MAX_BYTES or MULTILINE_MAX_LINES is modified.
 * Sends CAP NEW draft/multiline=max-bytes=X,max-lines=Y to all clients
 * that have negotiated cap-notify.
 */
static void
feature_notify_multiline(void)
{
  char valbuf[64];

  /* Only notify if multiline capability is enabled */
  if (!feature_bool(FEAT_CAP_draft_multiline))
    return;

  ircd_snprintf(0, valbuf, sizeof(valbuf), "max-bytes=%d,max-lines=%d",
                feature_int(FEAT_MULTILINE_MAX_BYTES),
                feature_int(FEAT_MULTILINE_MAX_LINES));

  send_cap_notify("draft/multiline", 1, valbuf);

  log_write(LS_SYSTEM, L_INFO, 0,
            "multiline: parameters changed to %s, notified cap-notify clients",
            valbuf);
}

/** evilnet.github.io/metadata-batch: its value follows the two limits and
 * the capability follows its switch, METADATA_BATCH_MAX_LINES (0
 * withdraws it) and the metadata capability's switch, as cap_offered_at()
 * has it (MetadataBatchOffered()).  Called from each of the three
 * settings, from CAP_draft_metadata_2's hook, and once at boot (ircd.c)
 * for the configured values. */
void
feature_notify_metadata_batch_capvalue(void)
{
  static int offered = 1;   /* what clients were last told */
  char val[64];
  int lines = feature_int(FEAT_METADATA_BATCH_MAX_LINES);
  int bytes = feature_int(FEAT_METADATA_BATCH_MAX_BYTES);

  md_batch_cap_value(val, sizeof(val), lines, bytes,
                     feature_bool(FEAT_METADATA_BATCH_BEFORE_CONNECT));
  cap_set_value(CAP_EVILNET_METADATA_BATCH, val);

  /* A withdrawn capability stays silent: a DEL only on the change from
   * offered to withdrawn, a NEW whenever it is offered (a new value, or
   * its return).  cap_announced (m_cap.c) is not the memory for this: a
   * NEW does not set it again, only a CAP LS that lists the capability
   * does, so after DEL then NEW with no LS between, the next DEL would be
   * thought unneeded.  The switch's own hook is this function, and the
   * metadata capability's calls it once after its own NEW or DEL, so one
   * change is announced once. */
  if (MetadataBatchOffered()) {
    send_cap_notify("evilnet.github.io/metadata-batch", 1, val);
    offered = 1;
  } else if (offered) {
    send_cap_notify("evilnet.github.io/metadata-batch", 0, NULL);
    offered = 0;
  }
}

/** Notify clients with cap-notify of chathistory parameter changes.
 * Called when CHATHISTORY_MAX, CHATHISTORY_RETENTION, or CHATHISTORY_PRIVATE
 * is modified. Sends CAP NEW draft/chathistory=limit=X,retention=Xd[,pm].
 */
static void
feature_notify_chathistory_caps(void)
{
  char valbuf[64];
  int retention_days;

  /* Only notify if chathistory capability is enabled */
  if (!feature_bool(FEAT_CAP_draft_chathistory))
    return;

  ircd_snprintf(0, valbuf, sizeof(valbuf), "%d",
                feature_int(FEAT_CHATHISTORY_MAX));

  send_cap_notify("draft/chathistory", 1, valbuf);

  /* Keep ISUPPORT CHATHISTORY (and the fork's CHATHISTORYRETENTION,
   * seconds, storage servers only) in sync and push to clients with
   * draft/extended-isupport. */
  add_isupport_i("CHATHISTORY", feature_int(FEAT_CHATHISTORY_MAX));
  chathistory_update_retention_isupport(0);   /* widest over the reachable stores */
  send_isupport_update();

  log_write(LS_SYSTEM, L_INFO, 0,
            "chathistory: parameters changed to %s, notified cap-notify clients",
            valbuf);
}

/** Handle FEAT_WEBPUSH_VAPID_PRIVKEY change.
 * Re-runs webpush_setup() which now checks the config key first,
 * falling back to LMDB then generation.
 */
static void
feature_notify_webpush_vapid_privkey(void)
{
  webpush_setup();
}

/** Handle FEAT_METADATA_PURGE_FREQUENCY change — re-arm the
 * metadata cache purge timer at the new cadence.
 */
static void
feature_notify_metadata_purge_frequency(void)
{
  metadata_purge_restart_timer();
}

/** Handle FEAT_CHATHISTORY_MAINTENANCE_INTERVAL change — re-arm the
 * history purge / maintenance timer at the new cadence.
 */
static void
feature_notify_chathistory_maintenance_interval(void)
{
  history_purge_restart_timer();
}

/** Handle FEAT_CHATHISTORY_TRIM_SLICE_MS change — the longest trim slice
 * so far (STATS chathistory "max") was measured under the old budget.
 */
static void
feature_notify_chathistory_trim_slice_ms(void)
{
  history_trim_slice_budget_changed();
}

/** Handle FEAT_BOUNCER_PERSIST_INTERVAL change — re-arm the dirty-persist
 * timer to fire at the new interval (no-op if no sessions are dirty).
 */
static void
feature_notify_bouncer_persist_interval(void)
{
  bounce_dirty_persist_restart_timer();
}

/** Handle FEAT_BOUNCER_RESTORE_CRASH_WINDOW change -- re-arm (or fire) the
 * timer that marks this start settled for the crash-loop breaker.
 */
static void
feature_notify_bouncer_restore_crash_window(void)
{
  bounce_restore_crash_window_changed();
}

#ifdef USE_LIBKC
/** Handle FEAT_SASL_HEALTH_INTERVAL change — re-arm the Keycloak
 * health retry timer at the new cadence (no-op if Keycloak is healthy).
 */
static void
feature_notify_sasl_health_interval(void)
{
  sasl_health_restart_timer();
}
#endif /* USE_LIBKC */

#ifdef USE_LIBGIT2
/** Handle FEAT_GITSYNC_ENABLE change — start GitSync (its first sync a
 * second later, from the event loop, then the periodic timer) or stop it
 * to match the new value: its timers, and the process of a sync running
 * then.  Starting a running GitSync does nothing.
 */
static void
feature_notify_gitsync_enable(void)
{
  if (feature_bool(FEAT_GITSYNC_ENABLE))
    gitsync_start_timer();
  else {
    gitsync_stop_timer();
    gitsync_stop_sync();
  }
}

/** Handle FEAT_GITSYNC_INTERVAL change — re-arm the periodic
 * gitsync timer so the new interval takes effect without a restart.
 */
static void
feature_notify_gitsync_interval(void)
{
  gitsync_restart_timer();
}
#endif /* USE_LIBGIT2 */

/** Sets a feature to the given value.
 * @param[in] from Client trying to set parameters.
 * @param[in] fields Array of parameters to set.
 * @param[in] count Number of fields in \a count.
 * @return <0 to clear the feature mark, 0 to leave it, >0 to set the feature mark.
 */
typedef int  (*feat_set_call)(struct Client* from, const char* const* fields, int count);
/** Gets the value of a feature.
 * @param[in] from Client trying to get parameters.
 * @param[in] fields Array of parameters to set.
 * @param[in] count Number of fields in \a count.
 */
typedef void (*feat_get_call)(struct Client* from, const char* const* fields, int count);
/** Callback to notify of a feature's change. */
typedef void (*feat_notify_call)(void);

/** THREAD_POOL_SIZE or ASYNC_LOGGING changed on a running server (REHASH,
 * SET).  Both are read once, at startup: say that the new value waits
 * for a restart, rather than leave GET showing one that is not in force.
 * Nothing while ircd.conf is first read (no server yet). */
static void feature_notify_pool_size(void)
{
  if (cli_serv(&me))
    log_write(LS_CONFIG, L_WARNING, 0, "THREAD_POOL_SIZE is read at "
              "startup: %d takes effect at the next restart (%d workers "
              "running)", feature_int(FEAT_THREAD_POOL_SIZE),
              thread_pool_workers());
}

static void feature_notify_async_logging(void)
{
  if (cli_serv(&me))
    log_write(LS_CONFIG, L_WARNING, 0, "ASYNC_LOGGING is read at startup: "
              "%s takes effect at the next restart (async logging is %s)",
              feature_bool(FEAT_ASYNC_LOGGING) ? "TRUE" : "FALSE",
              log_async_available() ? "on" : "off");
}
/** Unmarks all sub-feature values prior to reading .conf. */
typedef void (*feat_unmark_call)(void);
/** Resets to defaults all currently unmarked values.
 * @param[in] marked Non-zero if the feature is marked.
 */
typedef int  (*feat_mark_call)(int marked);
/* Reports features as a /stats f list.
 * @param[in] sptr Client asking for feature list.
 * @param[in] marked Non-zero if the feature is marked.
 */
typedef void (*feat_report_call)(struct Client* sptr, int marked);

#define FEAT_NONE   0x0000	/**< no value */
#define FEAT_INT    0x0001	/**< set if entry contains an integer value */
#define FEAT_BOOL   0x0002	/**< set if entry contains a boolean value */
#define FEAT_STR    0x0003	/**< set if entry contains a string value */
#define FEAT_ALIAS  0x0004      /**< set if entry is alias for another entry */
#define FEAT_MASK   0x000f	/**< possible value types */

#define FEAT_MARK   0x0010	/**< set if entry has been changed */
#define FEAT_NULL   0x0020	/**< NULL string is permitted */
#define FEAT_CASE   0x0040	/**< string is case-sensitive */

#define FEAT_OPER   0x0100	/**< set to display only to opers */
#define FEAT_MYOPER 0x0200	/**< set to display only to local opers */
#define FEAT_NODISP 0x0400	/**< feature must never be displayed */

#define FEAT_READ   0x1000	/**< feature is read-only (for now, perhaps?) */

/** SASL_REAUTH: what a logged-in SASL 3.2 client's re-authentication may
 * do (sasl_reauth_mode(), sasl_auth.c). */
static const char *const sasl_reauth_choices[] = { "any", "same", "refresh", NULL };

/** Is \a value one of \a choices (case aside)? */
static int feature_choice_ok(const char *const *choices, const char *value)
{
  for (; *choices; choices++)
    if (!ircd_strcmp(*choices, value))
      return 1;
  return 0;
}

/** Declare a feature with custom behavior. */
#define F_N(type, flags, set, reset, get, notify, unmark, mark, report)	      \
  { FEAT_ ## type, #type, FEAT_NONE | (flags), 0, 0, 0, 0,		      \
    (set), (reset), (get), (notify), (unmark), (mark), (report) }
/** Declare a feature that takes integer values. */
#define F_I(type, flags, v_int, notify)					      \
  { FEAT_ ## type, #type, FEAT_INT | (flags), 0, (v_int), 0, 0,		      \
    0, 0, 0, (notify), 0, 0, 0 }
/** Declare a feature that takes boolean values. */
#define F_B(type, flags, v_int, notify)					      \
  { FEAT_ ## type, #type, FEAT_BOOL | (flags), 0, (v_int), 0, 0,	      \
    0, 0, 0, (notify), 0, 0, 0 }
/** Declare a feature that takes string values. */
#define F_S(type, flags, v_str, notify)					      \
  { FEAT_ ## type, #type, FEAT_STR | (flags), 0, 0, 0, (v_str),		      \
    0, 0, 0, (notify), 0, 0, 0 }
/** Declare a feature that takes one of a fixed set of string values
 * (\a choices, NULL-terminated, compared without regard to case); any
 * other value is refused as a bad value and the feature keeps the one it
 * had. */
#define F_SC(type, flags, v_str, notify, choices)			      \
  { FEAT_ ## type, #type, FEAT_STR | (flags), 0, 0, 0, (v_str),		      \
    0, 0, 0, (notify), 0, 0, 0, (choices) }
/** Declare a feature as an alias for another feature. */
#define F_A(type, alias)                                                      \
  { FEAT_ ## type, #type, FEAT_ALIAS, 0, FEAT_ ## alias, 0, 0,                \
    0, 0, 0, 0, 0, 0, 0 }

/** Table of feature descriptions. */
static struct FeatureDesc {
  enum Feature	   feat;    /**< feature identifier */
  char*		   type;    /**< string describing type */
  unsigned int     flags;   /**< flags for feature */
  int		   v_int;   /**< integer value */
  int		   def_int; /**< default value */
  char*		   v_str;   /**< string value */
  char*		   def_str; /**< default value */
  feat_set_call	   set;	    /**< set feature values */
  feat_set_call	   reset;   /**< reset feature values to defaults */
  feat_get_call	   get;	    /**< get feature values */
  feat_notify_call notify;  /**< notify of value change */
  feat_unmark_call unmark;  /**< unmark all feature change values */
  feat_mark_call   mark;    /**< reset to defaults all unchanged features */
  feat_report_call report;  /**< report feature values */
  const char *const *choices; /**< the values a string may take (F_SC),
                                   NULL for any */
} features[] = {
  /* Misc. features */
  F_N(LOG, FEAT_MYOPER, feature_log_set, feature_log_reset, feature_log_get,
      0, log_feature_unmark, log_feature_mark, log_feature_report),
  F_S(DOMAINNAME, 0, DOMAINNAME, 0),
  F_B(RELIABLE_CLOCK, 0, 1, 0),
  F_I(BUFFERPOOL, 0, 27000000, 0),
  F_B(HAS_FERGUSON_FLUSHER, 0, 0, 0),
  F_I(CLIENT_FLOOD, 0, 1024, 0),
  F_I(SERVER_PORT, FEAT_OPER, 4400, 0),
  F_B(NODEFAULTMOTD, 0, 1, 0),
  F_S(MOTD_BANNER, FEAT_NULL, 0, 0),
  F_S(PROVIDER, FEAT_NULL, 0, 0),
  F_B(KILL_IPMISMATCH, FEAT_OPER, 0, 0),
  F_B(IDLE_FROM_MSG, 0, 1, 0),
  F_B(HUB, 0, 0, feature_notify_hub),
  F_B(WALLOPS_OPER_ONLY, 0, 0, 0),
  F_B(NODNS, 0, 0, 0),
  F_B(TCP_NODELAY_C2S, 0, 0, 0),
  F_B(TCP_NODELAY_S2S, 0, 0, 0),
  F_B(FLUSH_ULINE_IMMEDIATE, 0, 1, 0),
  F_N(RANDOM_SEED, FEAT_NODISP, random_seed_set, 0, 0, 0, 0, 0, 0),
  F_S(DEFAULT_LIST_PARAM, FEAT_NULL, 0, list_set_default),
  F_I(NICKNAMEHISTORYLENGTH, 0, 800, whowas_realloc),
  F_B(HOST_HIDING, 0, 1, 0),
  F_S(HIDDEN_HOST, FEAT_CASE, "Users.Nefarious", 0),
  F_S(HIDDEN_IP, 0, "127.0.0.1", 0),
  F_B(CONNEXIT_NOTICES, 0, 0, 0),
  F_B(OPLEVELS, 0, 0, feature_notify_oplevels),
  F_B(ZANNELS, 0, 0, 0),
  F_B(LOCAL_CHANNELS, 0, 1, set_isupport_chantypes),
  F_B(TOPIC_BURST, 0, 1, 0),
  F_B(DISABLE_GLINES, 0, 0, 0),

  /* features that probably should not be touched */
  F_I(KILLCHASETIMELIMIT, 0, 30, 0),
  F_I(MAXCHANNELSPERUSER, 0, 20, set_isupport_maxchannels),
  F_I(NICKLEN, 0, 15, set_isupport_nicklen),
  F_I(AVBANLEN, 0, 40, 0),
  F_I(MAXBANS, 0, 50, set_isupport_maxbans),
  F_I(MAXSILES, 0, 25, set_isupport_maxsiles),
  F_I(HANGONGOODLINK, 0, 300, 0),
  F_I(HANGONRETRYDELAY, 0, 10, 0),
  F_I(CONNECTTIMEOUT, 0, 60, 0),
  F_I(MAXIMUM_LINKS, 0, 1, init_class), /* reinit class 0 as needed */
  F_I(PINGFREQUENCY, 0, 120, init_class),
  F_I(CONNECTFREQUENCY, 0, 600, init_class),
  F_I(DEFAULTMAXSENDQLENGTH, 0, 40000, init_class),
  F_I(GLINEMAXUSERCOUNT, 0, 20, 0),
  F_I(SOCKSENDBUF, 0, SERVER_TCP_WINDOW, 0),
  F_I(SOCKRECVBUF, 0, SERVER_TCP_WINDOW, 0),
  F_I(IPCHECK_CLONE_LIMIT, 0, 4, 0),
  F_I(IPCHECK_CLONE_PERIOD, 0, 40, 0),
  F_I(IPCHECK_CLONE_DELAY, 0, 600, 0),
  F_B(IPCHECK_COUNT_REFUSALS, 0, 1, 0),
  F_I(IPCHECK_SASL_REFUND, 0, 0, 0),
  F_I(IPCHECK_SASL_REFUND_PERIOD, 0, 600, 0),
  F_I(CHANNELLEN, 0, 200, set_isupport_channellen),

  /* Some misc. default paths */
  F_S(MPATH, FEAT_CASE | FEAT_MYOPER, "ircd.motd", motd_init),
  F_S(RPATH, FEAT_CASE | FEAT_MYOPER, "remote.motd", motd_init),
  F_S(PPATH, FEAT_CASE | FEAT_MYOPER | FEAT_READ, "ircd.pid", 0),

  /* Networking features */
  F_I(TOS_SERVER, 0, 0x08, 0),
  F_I(TOS_CLIENT, 0, 0x08, 0),
  F_I(POLLS_PER_LOOP, 0, 200, 0),
  F_I(THREAD_POOL_SIZE, 0, 4, feature_notify_pool_size),
  F_B(ASYNC_LOGGING, 0, 0, feature_notify_async_logging),
  F_I(IRCD_RES_RETRIES, 0, 2, 0),
  F_I(IRCD_RES_TIMEOUT, 0, 4, 0),
  F_I(AUTH_TIMEOUT, 0, 9, 0),
  F_B(ANNOUNCE_INVITES, 0, 0, 0),

  /* features that affect all operators */
  F_B(CONFIG_OPERCMDS, 0, 1, 0),

  /* HEAD_IN_SAND Features */
  F_B(HIS_SNOTICES, 0, 1, 0),
  F_B(HIS_SNOTICES_OPER_ONLY, 0, 1, 0),
  F_B(HIS_DEBUG_OPER_ONLY, 0, 1, 0),
  F_B(HIS_WALLOPS, 0, 1, 0),
  F_B(HIS_MAP, 0, 1, 0),
  F_B(HIS_LINKS, 0, 1, 0),
  F_B(HIS_TRACE, 0, 1, 0),
  F_B(HIS_STATS_a, 0, 1, 0),
  F_B(HIS_STATS_c, 0, 1, 0),
  F_B(HIS_STATS_d, 0, 1, 0),
  F_B(HIS_STATS_e, 0, 1, 0),
  F_B(HIS_STATS_f, 0, 1, 0),
  F_B(HIS_STATS_g, 0, 1, 0),
  F_B(HIS_STATS_i, 0, 1, 0),
  F_B(HIS_STATS_j, 0, 1, 0),
  F_B(HIS_STATS_J, 0, 1, 0),
  F_B(HIS_STATS_k, 0, 1, 0),
  F_B(HIS_STATS_l, 0, 1, 0),
  F_B(HIS_STATS_L, 0, 1, 0),
  F_B(HIS_STATS_M, 0, 1, 0),
  F_B(HIS_STATS_m, 0, 1, 0),
  F_B(HIS_STATS_o, 0, 1, 0),
  F_B(HIS_STATS_p, 0, 1, 0),
  F_B(HIS_STATS_q, 0, 1, 0),
  F_B(HIS_STATS_R, 0, 1, 0),
  F_B(HIS_STATS_r, 0, 1, 0),
  F_B(HIS_STATS_S, 0, 1, 0),
  F_B(HIS_STATS_t, 0, 1, 0),
  F_B(HIS_STATS_T, 0, 1, 0),
  F_B(HIS_STATS_u, 0, 0, 0),
  F_B(HIS_STATS_U, 0, 1, 0),
  F_B(HIS_STATS_v, 0, 1, 0),
  F_B(HIS_STATS_w, 0, 0, 0),
  F_B(HIS_STATS_x, 0, 1, 0),
  F_B(HIS_STATS_y, 0, 1, 0),
  F_B(HIS_STATS_z, 0, 1, 0),
  F_B(HIS_STATS_IAUTH, 0, 1, 0),
  F_B(HIS_WHOIS_SERVERNAME, 0, 1, 0),
  F_B(HIS_WHOIS_IDLETIME, 0, 1, 0),
  F_B(HIS_WHOIS_LOCALCHAN, 0, 1, 0),
  F_B(HIS_WHO_SERVERNAME, 0, 1, 0),
  F_B(HIS_WHO_HOPCOUNT, 0, 1, 0),
  F_B(HIS_MODEWHO, 0, 1, 0),
  F_B(HIS_BANWHO, 0, 1, 0),
  F_B(HIS_KILLWHO, 0, 0, 0),
  F_B(HIS_REWRITE, 0, 1, 0),
  F_I(HIS_REMOTE, 0, 1, 0),
  F_B(HIS_NETSPLIT, 0, 1, 0),
  F_S(HIS_SERVERNAME, 0, "*.Nefarious", feature_notify_servername),
  F_S(HIS_SERVERINFO, 0, "evilnet development", feature_notify_serverinfo),
  F_S(HIS_URLSERVERS, 0, "http://sourceforge.net/projects/evilnet/", 0),

  /* Misc. random stuff */
  F_S(NETWORK, 0, "Nefarious", set_isupport_network),
  F_S(URL_CLIENTS, 0, "http://www.ircreviews.org/clients/", 0),
  F_S(URLREG, 0, "http://sourceforge.net/projects/evilnet/", 0),
  F_S(NETWORK_ICON, 0, "", set_isupport_network_icon),
  F_B(UTF8ONLY, 0, 0, set_isupport_utf8only),
  F_B(UTF8ONLY_STRICT, 0, 0, 0),

  /* Nefarious FEAT_'s */
  F_B(CHECK, 0, 1, 0),
  F_B(CHECK_EXTENDED, 0, 1, 0),
  F_I(MAX_CHECK_OUTPUT, 0, 1000, 0),
  F_B(OPER_WHOIS_PARANOIA, 0, 0, 0),
  F_B(OPER_HIDE, 0, 0, 0),
  F_B(AUTOCHANMODES, 0, 0, 0),
  F_S(AUTOCHANMODES_LIST, FEAT_CASE | FEAT_NULL, 0, 0),
  F_B(UHNAMES, 0, 1, 0),
  F_S(RESTARTPASS, FEAT_NULL | FEAT_CASE | FEAT_NODISP | FEAT_READ, 0, 0),
  F_S(DIEPASS, FEAT_NULL | FEAT_CASE | FEAT_NODISP | FEAT_READ, 0, 0),
  F_B(HIS_STATS_W, 0, 1, 0),
  F_S(WHOIS_OPER, 0, "is an IRC Operator", 0),
  F_S(WHOIS_ADMIN, 0, "is an IRC Administrator", 0),
  F_S(WHOIS_SERVICE, 0, "is a Network Service", 0),
  F_B(TARGET_LIMITING, 0, 1, 0),
  F_B(OPER_XTRAOP, 0, 0, 0),
  F_B(REMOTE_OPER, 0, 1, 0),
  F_B(OPERMOTD, 0, 0, 0),
  F_B(RULES, 0, 0, 0),
  F_B(DISABLE_SHUNS, 0, 0, 0),
  F_I(SHUNMAXUSERCOUNT, 0, 20, 0),
  F_B(HIS_SHUN_REASON, 0, 1, 0),
  F_B(HIS_GLINE_REASON, 0, 0, 0),
  F_B(NOIDENT, 0, 0, 0),
  F_B(EXTENDED_ACCOUNTS, 0, 1, 0),
  F_B(LOGIN_ON_CONNECT, 0, 0, 0),
  F_B(LOC_SENDHOST, 0, 0, 0),
  F_B(LOC_SENDSSLFP, 0, 0, 0),
  F_S(LOC_DEFAULT_SERVICE, 0, "AuthServ", 0),
  F_I(LOC_TIMEOUT, 0, 3, 0),
  F_B(STRICTUSERNAME, 0, 0, 0),
  F_B(APASS_CANSEND, 0, 0, 0),
  F_B(HOST_IN_TOPIC, 0, 1, 0),
  F_B(HIS_STATS_s, 0, 1, 0),
  F_B(SETHOST, 0, 1, 0),
  F_B(FLEXIBLEKEYS, 0, 0, 0),
  F_B(HIS_STATS_E, 0, 1, 0),
  F_S(SASL_SERVER, 0, "*", feature_notify_sasl_server),  /* sasl value */
  F_I(LISTDELAY, 0, 0, 0),
  F_B(ALLOW_OPLEVEL_CHANGE, 0, 0, 0),
  F_B(NETWORK_REHASH, 0, 1, 0),
  F_B(LIST_SHOWMODES_OPERONLY, 0, 0, 0),
  F_S(LIST_PRIVATE_CHANNELS, FEAT_NULL, 0, 0),
  F_B(LIST_AVATAR_TAG, 0, 1, 0),
  F_I(MAXWATCHS, 0, 128, set_isupport_watchs),
  F_I(NICKDELAY, 0, 30, 0),
  F_B(HIS_STATS_Z, 0, 1, 0),
  F_I(SASL_TIMEOUT, 0, 10, 0),
  F_B(NOMULTITARGETS, 0, 0, 0),
  F_B(HIS_IRCOPS, 0, 1, 0),
  F_B(HIS_IRCOPS_SERVERS, 0, 1, 0),
  F_B(SASL_SENDHOST, 0, 1, 0),
  F_B(SASL_AUTOHIDEHOST, 0, 1, 0),
  F_S(SASL_DEFAULT_MECHANISMS, 0, "", feature_notify_sasl_default_mechanisms),
  F_B(SASL_LOCAL, 0, 0, feature_notify_sasl_local),
  F_S(SASL_LOCAL_MECHANISMS, 0, "PLAIN,OAUTHBEARER", feature_notify_sasl_local_mechanisms),
  F_B(SASL_LOCAL_MERGE, 0, 0, feature_notify_sasl_local_merge),  /* sasl value */
  F_S(SASL_TRUSTED_AUTHZID, FEAT_NULL, 0, 0),
  F_SC(SASL_REAUTH, 0, "any", 0, sasl_reauth_choices),
  F_I(SASL_MAX_FAILURES, 0, 5, 0),
  F_S(KEYCLOAK_URL, 0, "", 0),
  F_S(KEYCLOAK_REALM, 0, "master", 0),
  F_S(KEYCLOAK_CLIENT_ID, 0, "", 0),
  F_S(KEYCLOAK_CLIENT_SECRET, FEAT_NODISP, "", 0),
  F_S(KEYCLOAK_ISSUER, 0, "", 0),
  F_S(KEYCLOAK_ALLOWED_CLIENTS, 0, "", 0),
  F_B(KEYCLOAK_INSECURE_TOKEN_VALIDATION, 0, 0, 0),
  F_I(SASL_NEGCACHE_TTL, 0, 60, 0),
  F_I(SASL_POSCACHE_TTL, 0, 300, 0),
#ifdef USE_LIBKC
  F_I(SASL_HEALTH_INTERVAL, 0, 30, feature_notify_sasl_health_interval),
#else
  F_I(SASL_HEALTH_INTERVAL, 0, 30, 0),
#endif
  F_I(WEBHOOK_PORT, 0, 0, 0),
  F_S(WEBHOOK_SECRET, FEAT_NODISP, "", 0),
  F_B(WEBHOOK_KILL_ON_DISABLE, 0, 0, 0),
  F_I(WEBHOOK_EVENTLOG_SIZE, 0, 1024, 0),      /* applied-events log entries (webhook plan 4) */
  F_I(WEBHOOK_EVENTLOG_WINDOW, 0, 86400, 0),   /* seconds of it a newly linked peer is caught up on */
  /* Default OFF: deauth (AC U) propagates correctly network-wide, a
   * local-only kill does not.  Forced network-wide disconnect needs its
   * own design -- see the open design item in
   * .claude/para/projects/2026-09-22-bouncer-deauth-correctness.md */
  F_B(WEBHOOK_KILL_ON_DELETE, 0, 0, 0),
  F_I(SNOMASK_DEFAULT, 0, SNO_DEFAULT, 0),
  F_I(SNOMASK_OPERDEFAULT, 0, SNO_OPERDEFAULT, 0),
  F_S(TPATH, FEAT_CASE | FEAT_MYOPER, "ircd.tune", 0),
  F_B(CHMODE_m_NONICKCHANGE, 0, 1, 0 ),
  F_B(CHMODE_r_NONICKCHANGE, 0, 1, 0 ),
  F_B(SILENCE_CHANMSGS, 0, 1, 0 ),
  F_B(CHANNEL_CREATE_IRCOPONLY, 0, 0, 0 ),
  F_B(JOIN_ON_REMOVEDELAY, 0, 1, 0 ),
  F_B(DERESTRICT_HIDECHANS, 0, 1, 0 ),
  F_B(VALID_UTF8_CHANNELS_ONLY, 0, 1, 0 ),

  /* Extended channel modes */
  F_B(CHMODE_a, 0, 1, 0),
  F_B(CHMODE_c, 0, 1, 0),
  F_B(CHMODE_C, 0, 1, 0),
  F_B(CHMODE_L, 0, 1, 0),
  F_B(CHMODE_M, 0, 1, 0),
  F_B(CHMODE_N, 0, 1, 0),
  F_B(CHMODE_O, 0, 1, 0),
  F_B(CHMODE_Q, 0, 1, 0),
  F_B(CHMODE_S, 0, 1, 0),
  F_B(CHMODE_T, 0, 1, 0),
  F_B(CHMODE_Z, 0, 1, 0),
  F_B(HALFOPS, FEAT_READ, 0, feature_notify_halfops),
  F_B(EXCEPTS, FEAT_READ, 0, feature_notify_excepts),
  F_I(MAXEXCEPTS, 0, 45, set_isupport_maxexcepts),
  F_I(AVEXCEPTLEN, 0, 40, 0),
  F_B(CHMODE_e_CHMODEEXCEPTION, 0, 0, 0),
  F_B(HALFOP_DEHALFOP_SELF, 0, 0, 0),
  F_B(CHMODE_Z_STRICT, 0, 1, 0),
  F_I(MAX_BOUNCE, 0, 5, 0),

  /* Extended bans */
  F_B(EXTBANS, 0, 0, set_isupport_extbans),
  F_I(EXTBAN_j_MAXDEPTH, 0, 1, 0),
  F_I(EXTBAN_j_MAXPERCHAN, 0, 2, 0),
  F_B(EXTBAN_a, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_c, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_j, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_n, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_q, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_r, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_m, 0, 1, set_isupport_extbans),
  F_B(EXTBAN_M, 0, 1, set_isupport_extbans),

  /* Some misc. Nefarious default paths */
  F_S(OMPATH, FEAT_CASE | FEAT_MYOPER, "ircd.opermotd", motd_init),
  F_S(EPATH, FEAT_CASE | FEAT_MYOPER, "ircd.rules", motd_init),

  /* Host hiding FEAT_'s */
  F_B(HIDDEN_HOST_QUIT, 0, 1, 0),
  F_S(HIDDEN_HOST_SET_MESSAGE, 0, "Registered", 0),
  F_S(HIDDEN_HOST_UNSET_MESSAGE, 0, "UnRegistered", 0),
  F_B(ALLOWRMX, 0, 0, 0),
  F_B(OPERHOST_HIDING, 0, 1, 0),
  F_S(HIDDEN_OPERHOST, FEAT_CASE, "Staff.Nefarious", 0),
  F_I(HOST_HIDING_STYLE, 0, 1, 0),
  F_S(HOST_HIDING_PREFIX, 0, "Nefarious", 0),
  F_S(HOST_HIDING_KEY1, 0, "aoAr1HnR6gl3sJ7hVz4Zb7x4YwpW", 0),
  F_S(HOST_HIDING_KEY2, 0, "sdfjkLJKHlkjdkfjsdklfjlkjKLJ", 0),
  F_S(HOST_HIDING_KEY3, 0, "KJklJSDFLkjLKDFJSLKjlKJFlkjS", 0),
  F_A(HOST_HIDING_COMPONANTS, HOST_HIDING_COMPONENTS),
  F_I(HOST_HIDING_COMPONENTS, 0, 1, 0),

  /* CTCP VERSION FEAT_'s */
  F_B(CTCP_VERSIONING, 0, 0, 0),
  F_B(CTCP_VERSIONING_KILL, 0, 0, 0),
  F_B(CTCP_VERSIONING_CHAN, 0, 0, 0),
  F_S(CTCP_VERSIONING_CHANNAME, 0, "#opers", 0),
  F_B(CTCP_VERSIONING_USEMSG, 0, 0, 0),
  F_S(CTCP_VERSIONING_NOTICE, 0, "*** Checking your client version", 0),
  F_S(CTCP_VERSIONING_NICK, FEAT_NULL, 0, 0),

  /* GeoIP FEAT_'s */
  F_B(GEOIP_ENABLE, 0, 0, feature_notify_geoip_enable),
  F_S(MMDB_FILE, 0, "GeoLite2-Country.mmdb", feature_notify_geoip_mmdb_file),
  F_S(GEOIP_FILE, 0, "GeoIP.dat", feature_notify_geoip_file),
  F_S(GEOIP_IPV6_FILE, 0, "GeoIPv6.dat", feature_notify_geoip_ipv6_file),

  /* SSL FEAT_'s */
  F_S(SSL_CERTFILE, FEAT_CASE, "ircd.pem", 0),
  F_S(SSL_KEYFILE, FEAT_CASE, "ircd.pem", 0),
  F_S(SSL_CACERTFILE, FEAT_CASE | FEAT_NULL, 0, 0),
  F_B(SSL_VERIFYCERT, 0, 0, 0),
  F_B(SSL_NOSELFSIGNED, 0, 0, 0),
  F_B(SSL_REQUIRECLIENTCERT, 0, 0, 0),
  F_B(SSL_NOSSLV2, 0, 1, 0),
  F_B(SSL_NOSSLV3, 0, 1, 0),
  F_B(SSL_NOTLSV1, 0, 1, 0),
  F_S(SSL_CIPHERS, FEAT_NULL, 0, 0),
  F_B(CERT_EXPIRY_TRACKING, 0, 1, 0),

  /* ZLINE FEAT_'s */
  F_B(DISABLE_ZLINES, 0, 0, 0),
  F_B(HIS_ZLINE_REASON, 0, 0, 0),
  F_I(ZLINEMAXUSERCOUNT, 0, 20, 0),

  /* CAP FEAT_'s - notify callbacks send CAP NEW/DEL on rehash */
  F_B(CAP_multi_prefix, 0, 1, feature_notify_cap_multi_prefix),
  F_B(CAP_userhost_in_names, 0, 1, feature_notify_cap_userhost_in_names),
  F_B(CAP_extended_join, 0, 1, feature_notify_cap_extended_join),
  F_B(CAP_away_notify, 0, 1, feature_notify_cap_away_notify),
  F_B(CAP_account_notify, 0, 1, feature_notify_cap_account_notify),
  F_B(CAP_sasl, 0, 1, feature_notify_cap_sasl),  /* told by sasl_tell_now() */
  F_B(CAP_cap_notify, 0, 1, feature_notify_cap_cap_notify),
  F_B(CAP_server_time, 0, 1, feature_notify_cap_server_time),
  F_B(CAP_echo_message, 0, 1, feature_notify_cap_echo_message),
  F_B(CAP_account_tag, 0, 1, feature_notify_cap_account_tag),
  F_B(CAP_oper_tag, 0, 1, feature_notify_cap_oper_tag),
  /* Disclose the opername as the draft/oper tag value.  OFF: the bare
   * tag signals oper status without identifying which oper. */
  F_B(OPERTAG_VALUE, 0, 0, 0),
  F_B(CAP_chghost, 0, 1, feature_notify_cap_chghost),
  F_B(CAP_invite_notify, 0, 1, feature_notify_cap_invite_notify),
  F_B(CAP_labeled_response, 0, 1, feature_notify_cap_labeled_response),
  F_B(CAP_batch, 0, 1, feature_notify_cap_batch),
  F_B(CAP_setname, 0, 1, feature_notify_cap_setname),
  F_B(SETNAME_STRICT_LENGTH, 0, 0, 0),
  F_B(CAP_standard_replies, 0, 1, feature_notify_cap_standard_replies),
  F_B(CAP_message_tags, 0, 1, feature_notify_cap_message_tags),
  F_S(CLIENTTAGDENY, FEAT_NULL, 0, set_isupport_clienttagdeny),
  F_B(CAP_no_implicit_names, 0, 1, feature_notify_cap_no_implicit_names),
  F_A(CAP_draft_no_implicit_names, CAP_no_implicit_names),
  F_B(CAP_draft_extended_isupport, 0, 1, feature_notify_cap_draft_extended_isupport),
  F_B(CAP_draft_pre_away, 0, 1, feature_notify_cap_draft_pre_away),
  F_B(CAP_draft_multiline, 0, 1, feature_notify_cap_multiline),
  F_B(CAP_draft_chathistory, 0, 1, feature_notify_cap_chathistory),
  F_B(CAP_soju_search, 0, 1, feature_notify_cap_soju_search),
  F_B(CAP_draft_event_playback, 0, 0, feature_notify_cap_draft_event_playback),
  F_B(CAP_draft_message_redaction, 0, 0, feature_notify_cap_draft_message_redaction),
  F_B(CAP_draft_account_registration, 0, 0, feature_notify_cap_accountreg),
  /* REGISTER policy: when on, accounts are created with emailVerified=false
   * plus a VERIFY_EMAIL required action and Keycloak mails a verification
   * link; an email address then becomes mandatory on REGISTER.  The notify
   * hook rebuilds the draft/account-registration CAP value (email-required)
   * so a rehash cannot leave a stale advertisement behind. */
  F_B(REGISTER_VERIFY_EMAIL, 0, 0, feature_notify_accountreg_capvalue),
  /* Cross-connection REGISTER throttle (register_throttle.c, consulted by
   * m_register.c): LIMIT counted attempts per PERIOD seconds per client
   * IP (/64 for IPv6), plus a server-wide GLOBAL backstop per PERIOD.
   * 0 disables that limiter; attempts are counted, not successes; opers
   * bypass.  Defaults are meant for an exposed network -- the testnet bed
   * pins LIMIT/GLOBAL to 0 in its confs. */
  F_I(POSTREG_GRACE, 0, 20, 0),
  /* Fake-lag pool (fakelag.c): POOL lag-seconds shared by the server,
   * refilled over 60 s; for BORROW_TIME seconds after registration a
   * logged-in client may draw on it once its POSTREG_GRACE is spent, and
   * an account at most BORROW of them per ACCOUNT_TIME.  0 = off. */
  F_I(FAKELAG_POOL, 0, 0, 0),
  F_I(FAKELAG_BORROW, 0, 0, 0),
  F_I(FAKELAG_BORROW_TIME, 0, 30, 0),
  F_I(FAKELAG_ACCOUNT_TIME, 0, 60, 0),
  F_I(REGISTER_THROTTLE_LIMIT, 0, 3, 0),
  F_I(REGISTER_THROTTLE_PERIOD, 0, 3600, 0),
  F_I(REGISTER_THROTTLE_GLOBAL, 0, 60, 0),
  /* Channel rename, on by default: advertises draft/channel-rename and
   * lets a local client issue RENAME.  Off, only this server's own users
   * are refused; a rename from a peer is still applied here. */
  F_B(RENAME, 0, 1, feature_notify_rename),
  /* Off by default: only a services build that disambiguates RENAME
   * requests from account-stamp notifications on the AC 'R' subcommand
   * (see the protocol-history comment in m_rename.c) should have this
   * enabled. */
  F_B(RENAME_SERVICES, 0, 0, 0),
  /* relocation mode -- renames move only the issuer and +F users;
   * see docs/specs/channel-relocate.md in the testnet repo.  A sub-flag
   * of RENAME: nothing while RENAME is off.  With RENAME on it also
   * advertises evilnet.github.io/channel-relocate. */
  F_B(RENAME_CONSENT, 0, 0, feature_notify_rename_consent),
  F_I(RELOCATE_GRACE, 0, 900, set_isupport_relocate),
  F_B(CAP_draft_read_marker, 0, 0, feature_notify_cap_draft_read_marker),
  F_A(CAP_draft_channel_rename, RENAME),
  F_B(CAP_evilnet_channel_relocate, 0, 0, 0),  /* obsolete: RENAME_CONSENT advertises the cap; nothing reads it */
  F_B(CAP_draft_metadata_2, 0, 0, feature_notify_cap_draft_metadata_2),
  F_B(CAP_draft_webpush, 0, 0, feature_notify_cap_draft_webpush),  /* NEW also follows the VAPID key */
  F_B(CAP_evilnet_webpush_manage, 0, 1, feature_notify_webpush_manage_cap),  /* evilnet.github.io/webpush-manage: a sub-flag of CAP_draft_webpush */
  /* draft/authtoken: advertised only while an Authtoken{} service exists */
  F_B(CAP_draft_authtoken, 0, 1, feature_notify_cap_draft_authtoken),
  F_I(AUTHTOKEN_EXPIRE, 0, 600, 0),   /* seconds a generated token stays valid */
  F_I(AUTHTOKEN_MAX, 0, 4096, 0),     /* outstanding tokens per server */
  F_S(WEBPUSH_DB, 0, "webpush", 0),
  F_B(WEBPUSH_DB_AUTOGROW, 0, 1, 0),
  F_S(WEBPUSH_VAPID_PRIVKEY, 0, "", feature_notify_webpush_vapid_privkey),
  F_B(WEBPUSH_NOTIFY, 0, 1, 0),
  F_I(WEBPUSH_COOLDOWN, 0, 60, 0),
  F_I(WEBPUSH_EXPIRE, 0, 0, 0),  /* seconds since the last REGISTER; 0 (the default) = never: no sweep, nothing refused as expired.  On only once clients are known to REGISTER at every login */
  F_I(WEBPUSH_MAX_REGISTRATIONS, 0, 30, 0), /* endpoints per account; 0 = unlimited */
  F_B(WEBPUSH_HIGHLIGHTS, 0, 1, 0),
  F_I(WEBPUSH_KEY_ROTATE, 0, 7776000, 0), /* 90 days between VAPID key rotations; 0 = never */
  F_I(WEBPUSH_IDLE, 0, 900, 0), /* a connection attends while it spoke within this many seconds; 0 = held/away only */
  F_I(WEBPUSH_MULTILINE_LINES, 0, 8, 0), /* lines of a multiline message pushed, one notification each; below 1 acts as 1, clamped to at most 64 */
  F_I(METADATA_MAX_KEYS, 0, 20, feature_notify_metadata_capvalue),  /* A logged-in user's (an account's) own keys, and the figure METADATA_MAX_KEYS_CHANNEL and METADATA_MAX_KEYS_UNAUTH follow at -1; mode-synced, IRCv3-registry and draft/persistence/ keys stand outside it, and draft/metadata-2's max-keys adds those a client may set on itself (metadata_max_keys_total). The writing server's: a peer's row is applied whatever this says (metadata.c metadata_key_ceiling) */
  F_I(METADATA_MAX_KEYS_CHANNEL, 0, -1, 0),  /* A channel's own keys; -1 follows METADATA_MAX_KEYS (metadata.c metadata_key_cap) */
  F_I(METADATA_MAX_KEYS_UNAUTH, 0, -1, 0),  /* An unauthenticated user's own keys; -1 follows METADATA_MAX_KEYS */
  F_I(METADATA_MAX_VALUE_BYTES, 0, 300, feature_notify_metadata_capvalue),  /* A client SET is also refused when its 761 line could pass 510 bytes (m_metadata.c metadata_value_fits_line): 300 fits a user's key of up to 63 bytes set public */
  F_I(METADATA_MAX_SUBS, 0, 50, feature_notify_metadata_capvalue),
  F_I(METADATA_MAX_SUBS_UNAUTH, 0, -1, 0),  /* Subscriptions of a connection not logged in; -1 follows METADATA_MAX_SUBS */
  F_I(METADATA_RATE_LIMIT, 0, 10, 0),
  F_B(CAP_evilnet_metadata_batch, 0, 1, feature_notify_metadata_batch_capvalue),  /* evilnet.github.io/metadata-batch */
  F_I(METADATA_BATCH_MAX_LINES, 0, 100, feature_notify_metadata_batch_capvalue),  /* METADATA lines one batch may hold; the cap's max-lines. 0 withdraws the capability */
  F_I(METADATA_BATCH_MAX_BYTES, 0, 32768, feature_notify_metadata_batch_capvalue),  /* bytes of those lines one batch may hold; the cap's max-bytes */
  /* Seconds of debt the metadata batch meter allows: a batch is admitted at
   * its BATCH - while debt + its price (each member what it costs alone) is
   * within this, or when there is no debt; 0 turns the meter off. */
  F_I(METADATA_BATCH_METER_WINDOW, 0, 600, 0),
  F_B(METADATA_BATCH_BEFORE_CONNECT, 0, 1, feature_notify_metadata_batch_capvalue),  /* the metadata batch capability's before-connect token: a logged-in client may send a batch of SUB/UNSUB lines before registration; OFF = a batch only after registration */
  F_I(REDACT_WINDOW, 0, 300, 0),
  F_I(REDACT_OPER_WINDOW, 0, 0, 0),
  F_B(REDACT_CHANOP_OTHERS, 0, 1, 0),
  F_I(CHATHISTORY_MAX, 0, 100, feature_notify_chathistory_caps),
  F_B(CHATHISTORY_PRIVATE, 0, 1, feature_notify_chathistory_caps),
  F_S(CHATHISTORY_DB, 0, "history", 0),
  F_B(CHATHISTORY_DB_AUTOGROW, 0, 1, 0),
  F_B(CHATHISTORY_DB_NOSYNC, 0, 1, 0),
  F_I(CHATHISTORY_DB_SYNC_INTERVAL, 0, 10, 0),      /* seconds between syncs when nosync enabled */
  F_I(CHATHISTORY_RETENTION, 0, 7, feature_notify_chathistory_retention),
  F_B(CHATHISTORY_FEDERATION, 0, 1, 0),
  F_B(CHATHISTORY_FED_CHILDREN, 0, 1, 0),   /* A federated channel page asks K-capable stores for its rows' children (CH Q K) and advertises K on CH A S at the next link; answers K regardless (W5 Task 14) */
  F_I(CHATHISTORY_TIMEOUT, 0, 5, 0),
  F_B(CHATHISTORY_STORE, 0, 1, feature_notify_chathistory_caps),   /* CHATHISTORYRETENTION token follows the store */
  F_B(CHATHISTORY_WRITE_FORWARD, 0, 1, 0),
  F_B(CHATHISTORY_STORE_REGISTERED, 0, 1, 0),
  F_I(CHATHISTORY_HIGH_WATERMARK, 0, 85, 0),
  F_I(CHATHISTORY_LOW_WATERMARK, 0, 75, 0),
  F_I(CHATHISTORY_MAINTENANCE_INTERVAL, 0, 300, feature_notify_chathistory_maintenance_interval),
  F_I(CHATHISTORY_EVICT_BATCH_SIZE, 0, 1000, 0),

  F_B(CHATHISTORY_OPS_OVERRIDE, 0, 0, 0), /* :full bypass for channel ops -- default OFF (was on by oversight; grant deliberately per network) */
  F_B(CHATHISTORY_USER_QUOTA, 0, 1, 0),      /* Enable per-user quotas */
  F_I(CHATHISTORY_USER_QUOTA_PCT, 0, 10, 0), /* Max % of channel history per user */
  F_I(CHATHISTORY_TRIM_SLICE_MS, 0, 15, feature_notify_chathistory_trim_slice_ms),  /* Main-loop ms one trim slice may take (clamped 1..1000) */
  F_B(CHATHISTORY_REQUIRE_AUTH, 0, 0, feature_notify_chathistory_require_auth),   /* Require auth for channel history (non-+H) — default off so unauthed/ephemeral clients can use CHATHISTORY out of the box; Afternet sets this to 1 in ircd.conf */
  F_B(CHATHISTORY_STRICT_PRESENCE, 0, 0, feature_notify_strict_presence), /* Filter chathistory to caller's presence windows (strict mode) */
  F_I(CHATHISTORY_PRESENCE_MAX_INTERVALS, 0, 64, 0), /* Per-(anchor,channel) cap on retained presence intervals; oldest evicted FIFO when exceeded */
  F_I(CHATHISTORY_PRESENCE_SYNC_SLICE, 0, 2000, 0), /* Link-time presence sync: PN lines per one-second slice (whole records; below 1 counts as 1); a slice also stops while the link's sendq is over half full */
  F_I(EPHEMERAL_HISTORY_BYTES, 0, 65536, 0), /* Per-Client byte cap on the in-memory PM ring: the conversations of two parties without an account, and a sender's private messages its recipient silenced (64KB default, about 230 ordinary rows: a row counts for the bytes it takes; 0 holds nothing) */
  F_I(MULTILINE_MAX_BYTES, 0, 16384, feature_notify_multiline),
  F_I(MULTILINE_MAX_LINES, 0, 100, feature_notify_multiline),
  F_I(MULTILINE_COOLDOWN_DISCOUNT, 0, 50, 0), /* obsolete: the cooldown is gone (MULTILINE_METER_WINDOW); nothing reads it */
  /* Seconds of debt the multiline meter allows: a batch is admitted at its
   * BATCH - while debt + its price (each member what it costs alone) is
   * within this, or when there is no debt; 0 turns the meter off. */
  F_I(MULTILINE_METER_WINDOW, 0, 360, 0),
  F_I(MULTILINE_LEGACY_THRESHOLD, 0, 3, 0),
  F_I(MULTILINE_LEGACY_MAX_LINES, 0, 5, 0),
  F_B(MULTILINE_FALLBACK_NOTIFY, 0, 1, 0),
  /* Network-wide multiline buffer sizing — see s2s-multiline-limits plan.
   * CEILING: hard cap on receive buffer growth, regardless of what peers
   * advertise via ML burst (defends against misconfigured/hostile servers).
   * LINES_CEILING: same for line count.
   * SHRINK_DELAY: lazy shrink window after a peer SQUITs / lowers limit;
   * grow is immediate, shrink is delayed to absorb netflaps. */
  F_I(MULTILINE_BUFFER_CEILING,       0, 65536, 0),
  F_I(MULTILINE_BUFFER_LINES_CEILING, 0, 1000,  0),
  F_I(MULTILINE_BUFFER_SHRINK_DELAY,  0, 1800,  0),
  F_I(BATCH_RATE_LIMIT, 0, 10, 0),
  /* Seconds an open client batch may stay open, and a dead-line tail may
   * last; below 1 acts as 1 (m_batch.c, client_batch_timeout()): the floor
   * only keeps a batch from staying open forever, it is not a recommended
   * value; under 5 s is not sensible (a refused batch's remaining lines
   * keep their Excess Flood room only this long). */
  F_I(CLIENT_BATCH_TIMEOUT, 0, 30, 0),
  F_B(WEBSOCKET, 0, 1, 0),
  F_A(DRAFT_WEBSOCKET, WEBSOCKET),
  F_S(WEBSOCKET_ORIGIN, 0, "", 0),
  F_I(WEBSOCKET_PING_INTERVAL, 0, 30, 0),
  F_B(MSGID, 0, 1, 0),
  F_B(P10_MESSAGE_TAGS, 0, 1, feature_notify_p10_message_tags),
  F_S(AWAY_STAR_MSG, FEAT_NULL, "Away", 0),
  F_I(HLC_MAX_FORWARD_MS, 0, 60000, 0),
  F_I(AWAY_THROTTLE, 0, 0, 0),
  F_B(METADATA_BURST, 0, 1, 0),
  F_B(METADATA_SEND_CLEAR_FLOOR, 0, 0, 0),
  F_S(METADATA_DB, 0, "metadata", 0),
  F_B(METADATA_DB_AUTOGROW, 0, 1, 0),
  F_B(METADATA_DB_NORDAHEAD, 0, 1, 0),
  F_I(METADATA_CACHE_TTL, 0, 14400, 0),
  F_I(METADATA_PURGE_FREQUENCY, 0, 3600, feature_notify_metadata_purge_frequency),
  F_I(METADATA_TOMBSTONE_TTL, 0, 2592000, 0), /* 30 days; a D clock row older than this and than STALE_AFTER is purged */
  F_I(STALE_AFTER, 0, 1209600, 0), /* 14 days; read through stale_limit() */
#ifdef USE_ZSTD
  F_I(COMPRESS_THRESHOLD, 0, 256, feature_notify_compress_threshold),
  F_I(COMPRESS_LEVEL, 0, 3, feature_notify_compress_level),
#endif
  /* Bouncer */
  F_B(BOUNCER_ENABLE, 0, 0, 0),
  F_I(BOUNCER_MAX_SESSIONS, 0, 1, 0),         /* 1 session per account (single-server) */
  F_I(BOUNCER_SESSION_HOLD, 0, 14400, 0),    /* 4 hours */
  F_I(BOUNCER_TOKEN_EXPIRY, 0, 86400, 0),    /* 24 hours */
  F_B(BOUNCER_DEFAULT_HOLD, 0, 1, 0),
  F_B(BOUNCER_AUTO_RESUME, 0, 1, 0),
  F_B(BOUNCER_AUTO_REPLAY, 0, 1, 0),
  F_I(BOUNCER_AUTO_REPLAY_LIMIT, 0, 100, 0),
  F_I(REPLAY_SENDQ_THRESHOLD, 0, 50, 0),
  F_B(BOUNCER_REQUIRE_TLS, 0, 1, 0),
  F_I(BOUNCER_MAX_HOLD, 0, 1209600, 0),      /* 14 days */
  F_I(BOUNCER_HOLD_DECAY_PERCENT, 0, 50, 0), /* decay starts at 50% of hold */
  F_B(BOUNCER_PERSIST, 0, 0, 0),             /* persist sessions across restarts */
  F_I(BOUNCER_PERSIST_INTERVAL, 0, 5, feature_notify_bouncer_persist_interval), /* periodic persist interval (seconds) */
  F_I(BOUNCER_RESTORE_CRASH_WINDOW, 0, 600, feature_notify_bouncer_restore_crash_window), /* a start that dies sooner after restoring sessions does not get them back at the next (seconds; 0: off) */
  F_B(CAP_evilnet_persistence, 0, 1, feature_notify_cap_evilnet_persistence),
  F_B(CAP_draft_bouncer, 0, 0, 0),   /* obsolete: draft/bouncer is gone (N027); nothing reads it */
  F_B(PERSISTENCE_DRAFT_EXTRAS, 0, 0, feature_notify_persistence_draft_extras),
  F_B(CAP_draft_persistence, 0, 1, feature_notify_cap_draft_persistence),
  F_I(HISTORY_MAP_SIZE_MB, 0, 1024, 0),
#ifdef USE_SSL
  F_B(CAP_tls, 0, 0, feature_notify_cap_tls), /* deprecated by IRCv3 (STS replaces it); STARTTLS is refused while off */
  F_B(CAP_sts, 0, 0, feature_notify_cap_sts),
  F_I(STS_PORT, 0, 6697, feature_notify_cap_sts),
  F_I(STS_DURATION, 0, 2592000, feature_notify_cap_sts),  /* 30 days in seconds */
  F_B(STS_PRELOAD, 0, 0, feature_notify_cap_sts),
#endif

  F_B(UPING_ENABLE, FEAT_READ, 1, 0),
  F_I(UPING_PORT, FEAT_READ, UDP_PORT, 0),

  /* Paste service (multiline HTTP fallback) — bind/port/enable come from
   * Port { paste = yes; ssl = yes; } blocks, not features. */
  F_I(PASTE_TTL, 0, 14400, 0),              /* 4 hours - ephemeral */
  F_I(PASTE_MAX_SIZE, 0, 65536, 0),         /* 64KB max paste */
  F_I(PASTE_MAX_ENTRIES, 0, 100000, 0),
  F_S(PASTE_URL_BASE, 0, "", 0),            /* empty = use server name + port */
  F_I(PASTE_MAX_CONNECTIONS, 0, 64, 0),     /* concurrent HTTP connections */
  F_I(PASTE_REQUEST_TIMEOUT, 0, 30, 0),     /* seconds before killing slow clients */
  F_I(PASTE_MAX_REQUEST_SIZE, 0, 4096, 0),  /* max HTTP request size */
  F_I(PASTE_RATE_LIMIT, 0, 60, 0),          /* max requests per IP per minute */
  F_I(PASTE_COMPRESS_THRESHOLD, 0, 128, 0), /* min bytes before compressing */
  F_I(PASTE_COMPRESS_LEVEL, 0, 3, 0),       /* zstd level (1-19, default 3) */

  /* Native DNSBL FEAT_'s */
  F_B(NATIVE_DNSBL, 0, 0, 0),
  F_I(DNSBL_TIMEOUT, 0, 5, 0),
  F_I(DNSBL_CACHETIME, 0, 86400, 0),
  F_I(DNSBL_CACHEMAX, 0, 16384, 0),
  F_S(DNSBL_BLOCKMSG, 0, "Your IP is listed in a DNS blacklist", 0),

#ifdef USE_LIBGIT2
  /* GitSync FEAT_'s */
#ifdef USE_LIBGIT2
  F_B(GITSYNC_ENABLE, 0, 0, feature_notify_gitsync_enable),
  F_I(GITSYNC_INTERVAL, 0, 300, feature_notify_gitsync_interval),
#else
  F_B(GITSYNC_ENABLE, 0, 0, 0),
  F_I(GITSYNC_INTERVAL, 0, 300, 0),
#endif
  F_I(GITSYNC_CONNECT_TIMEOUT, 0, 5, 0),  /* seconds to connect; 0 = system */
  F_I(GITSYNC_TIMEOUT, 0, 10, 0),         /* seconds a read/write may wait */
  F_I(GITSYNC_DEADLINE, 0, 120, 0),       /* seconds a sync process may run (30..3600) */
  F_S(GITSYNC_CA_FILE, 0, "", 0),         /* CAs an HTTPS remote may use */
  F_S(GITSYNC_REPOSITORY, 0, "", 0),
  F_S(GITSYNC_BRANCH, 0, "master", 0),
  F_S(GITSYNC_SSH_KEY, 0, "", 0),
  F_S(GITSYNC_LOCAL_PATH, 0, "gitsync", 0),
  F_S(GITSYNC_CONF_FILE, 0, "gitsync.conf", 0),
  F_S(GITSYNC_CERT_TAG, 0, "", 0),
  F_S(GITSYNC_CERT_PATH, 0, "", 0),  /* Cert file path in repo (alternative to blob tag) */
  F_S(GITSYNC_CERT_FILE, 0, "", 0),  /* Empty = use SSL_CERTFILE */
  F_S(GITSYNC_HOST_FINGERPRINT, 0, "", 0),  /* SSH host key fingerprint (TOFU) */
#endif
  F_I(BOUNCER_MAX_ALIASES, 0, 4, 0),

#undef F_S
#undef F_B
#undef F_I
#undef F_N
#undef F_A
  { FEAT_LAST_F, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }
};

/** Given a feature's identifier, look up the feature descriptor.
 * @param[in] from Client looking up feature, or NULL.
 * @param[in] feature Feature name to find.
 * @return Pointer to a FeatureDesc, or NULL if none was found.
 */
static struct FeatureDesc *
feature_desc(struct Client* from, const char *feature)
{
  int i;

  assert(0 != feature);
  for (i = 0; features[i].type; i++) { /* find appropriate descriptor */
    if (!strcmp(feature, features[i].type)) {
      switch (features[i].flags & FEAT_MASK) {
        case FEAT_ALIAS:
          Debug((DEBUG_NOTICE, "Deprecated feature \"%s\" referenced; replace "
                 "with %s", feature, features[features[i].def_int].type));
          if (from) /* report a warning */
            send_reply(from, SND_EXPLICIT | ERR_NOFEATURE,
                       "%s :Feature deprecated, use %s", feature,
                       features[features[i].def_int].type);
          else
            log_write(LS_CONFIG, L_WARNING, 0, "Feature \"%s\" deprecated, "
                      "use \"%s\"", feature, features[features[i].def_int].type);

          return &features[features[i].def_int];
          break;
        default:
          return &features[i];
          break;
      }
    }
  }

  Debug((DEBUG_ERROR, "Unknown feature \"%s\"", feature));
  if (from) /* report an error */
    send_reply(from, ERR_NOFEATURE, feature);
  else
    log_write(LS_CONFIG, L_ERROR, 0, "Unknown feature \"%s\"", feature);

  return 0; /* not found */
}

/** Given a feature vector string, set the value of a feature.
 * @param[in] from Client trying to set the feature, or NULL.
 * @param[in] fields Parameters to set, starting with feature name.
 * @param[in] count Number of fields in \a fields.
 * @return Zero (or, theoretically, CPTR_KILLED).
 */
int
feature_set(struct Client* from, const char* const* fields, int count)
{
  int i, change = 0, tmp;
  const char *t_str;
  struct FeatureDesc *feat;

  if (from && !HasPriv(from, PRIV_SET))
    return send_reply(from, ERR_NOPRIVILEGES);

  if (count < 1) {
    if (from) /* report an error in the number of arguments */
      need_more_params(from, "SET");
    else
      log_write(LS_CONFIG, L_ERROR, 0, "Not enough fields in F line");
  } else if ((feat = feature_desc(from, fields[0]))) { /* find feature */
    if (from && feat->flags & FEAT_READ)
      return send_reply(from, ERR_NOFEATURE, fields[0]);

    switch (feat->flags & FEAT_MASK) {
    case FEAT_NONE:
      if (feat->set && (i = (*feat->set)(from, fields + 1, count - 1))) {
	change++; /* feature handler wants a change recorded */

	if (i > 0) /* call the set callback and do marking */
	  feat->flags |= FEAT_MARK;
	else /* i < 0 */
	  feat->flags &= ~FEAT_MARK;
      }
      /* A handler's 0 leaves the mark alone.  Falling through to
       * FEAT_INT read the value as a number and cleared the mark, so a
       * LOG subsystem line cleared the mark of a default facility set
       * before it (log_feature_mark()). */
      break;

    case FEAT_INT: /* an integer value */
      tmp = feat->v_int; /* detect changes... */

      if (count < 2) { /* reset value */
	feat->v_int = feat->def_int;
	feat->flags &= ~FEAT_MARK;
      } else { /* ok, figure out the value and whether to mark it */
	if (!ircd_strtoint(fields[1], &feat->v_int)) {
	  /* The value stays as it was.  Reading ircd.conf, feature_unmark()
	   * has cleared every mark, and feature_mark() would put an unmarked
	   * feature back to its default: keep the mark for a kept value. */
	  if (feat->v_int != feat->def_int)
	    feat->flags |= FEAT_MARK;
	  if (from) /* report an error... */
	    return send_reply(from, ERR_BADFEATVALUE, fields[1], feat->type);
	  log_write(LS_CONFIG, L_ERROR, 0, "Bad value \"%s\" for feature %s",
		    fields[1], feat->type);
	  return 0;
	}
	if (feat->v_int == feat->def_int)
	  feat->flags &= ~FEAT_MARK;
	else
	  feat->flags |= FEAT_MARK;
      }

      if (feat->v_int != tmp) /* check for change */
	change++;
      break;

    case FEAT_BOOL: /* it's a boolean value--true or false */
      tmp = feat->v_int; /* detect changes... */

      if (count < 2) { /* reset value */
	feat->v_int = feat->def_int;
	feat->flags &= ~FEAT_MARK;
      } else { /* figure out the value and whether to mark it */
	if (!ircd_strncmp(fields[1], "TRUE", strlen(fields[1])) ||
	    !ircd_strncmp(fields[1], "YES", strlen(fields[1])) ||
	    (strlen(fields[1]) >= 2 &&
	     !ircd_strncmp(fields[1], "ON", strlen(fields[1]))))
	  feat->v_int = 1;
	else if (!ircd_strncmp(fields[1], "FALSE", strlen(fields[1])) ||
		 !ircd_strncmp(fields[1], "NO", strlen(fields[1])) ||
		 (strlen(fields[1]) >= 2 &&
		  !ircd_strncmp(fields[1], "OFF", strlen(fields[1]))))
	  feat->v_int = 0;
	else {
	  /* The value stays as it was, and keeps its mark, as for a refused
	   * integer (FEAT_INT above). */
	  if (feat->v_int != feat->def_int)
	    feat->flags |= FEAT_MARK;
	  if (from) /* report an error... */
	    return send_reply(from, ERR_BADFEATVALUE, fields[1], feat->type);
	  log_write(LS_CONFIG, L_ERROR, 0, "Bad value \"%s\" for feature %s",
		    fields[1], feat->type);
	  return 0;
	}

	if (feat->v_int == feat->def_int) /* figure out whether to mark it */
	  feat->flags &= ~FEAT_MARK;
	else
	  feat->flags |= FEAT_MARK;
      }

      if (feat->v_int != tmp) /* check for change */
	change++;
      break;

    case FEAT_STR: /* it's a string value */
      if (count < 2)
	t_str = feat->def_str; /* changing to default */
      else
	t_str = *fields[1] ? fields[1] : 0;

      if (!t_str && !(feat->flags & FEAT_NULL)) { /* NULL value permitted? */
	if (from)
	  return send_reply(from, ERR_BADFEATVALUE, "NULL", feat->type);
	else {
	  log_write(LS_CONFIG, L_ERROR, 0, "Bad value \"NULL\" for feature %s",
		    feat->type);
	  return 0;
	}
      }

      /* One of a fixed set of values (F_SC): anything else is refused and
       * the feature keeps the value it had -- at a rehash too, where an
       * unmarked feature would fall back to its default (feature_mark()). */
      if (t_str && feat->choices && !feature_choice_ok(feat->choices, t_str)) {
	if (feat->v_str != feat->def_str)
	  feat->flags |= FEAT_MARK;
	if (from)
	  return send_reply(from, ERR_BADFEATVALUE, t_str, feat->type);
	log_write(LS_CONFIG, L_ERROR, 0, "Bad value \"%s\" for feature %s",
		  t_str, feat->type);
	return 0;
      }

      if (t_str == feat->def_str ||
	  (t_str && feat->def_str &&
	   !strcmp(t_str, feat->def_str))) { /* resetting to default */
	if (feat->v_str != feat->def_str) {
	  change++; /* change from previous value */

	  if (feat->v_str)
	    MyFree(feat->v_str); /* free old value */
	}

	feat->v_str = feat->def_str; /* very special... */

	feat->flags &= ~FEAT_MARK;
      } else if (!t_str) {
	if (feat->v_str) {
	  change++; /* change from previous value */

	  if (feat->v_str != feat->def_str)
	    MyFree(feat->v_str); /* free old value */
	}

	feat->v_str = 0; /* set it to NULL */

	feat->flags |= FEAT_MARK;
      } else if (!feat->v_str ||
		 strcmp(t_str, feat->v_str)) { /* new value */
	change++; /* change from previous value */

	if (feat->v_str && feat->v_str != feat->def_str)
	  MyFree(feat->v_str); /* free old value */
	DupString(feat->v_str, t_str); /* store new value */

	feat->flags |= FEAT_MARK;
      } else /* they match, but don't match the default */
	feat->flags |= FEAT_MARK;
      break;
    }

    if (change && feat->notify) /* call change notify function */
      (*feat->notify)();

    if (from)
      return feature_get(from, fields, count);
  }

  return 0;
}

/** Reset a feature to its default values.
 * @param[in] from Client trying to reset the feature, or NULL.
 * @param[in] fields Parameters to set, starting with feature name.
 * @param[in] count Number of fields in \a fields.
 * @return Zero (or, theoretically, CPTR_KILLED).
 */
int
feature_reset(struct Client* from, const char* const* fields, int count)
{
  int i, change = 0;
  struct FeatureDesc *feat;

  assert(0 != from);

  if (!HasPriv(from, PRIV_SET))
    return send_reply(from, ERR_NOPRIVILEGES);

  if (count < 1) /* check arguments */
    need_more_params(from, "RESET");
  else if ((feat = feature_desc(from, fields[0]))) { /* get descriptor */
    if (from && feat->flags & FEAT_READ)
      return send_reply(from, ERR_NOFEATURE, fields[0]);

    switch (feat->flags & FEAT_MASK) {
    case FEAT_NONE: /* None... */
      if (feat->reset && (i = (*feat->reset)(from, fields + 1, count - 1))) {
	change++; /* feature handler wants a change recorded */

	if (i > 0) /* call reset callback and parse mark return */
	  feat->flags |= FEAT_MARK;
	else /* i < 0 */
	  feat->flags &= ~FEAT_MARK;
      }
      break;

    case FEAT_INT:  /* Integer... */
    case FEAT_BOOL: /* Boolean... */
      if (feat->v_int != feat->def_int)
	change++; /* change will be made */

      feat->v_int = feat->def_int; /* set the default */
      feat->flags &= ~FEAT_MARK; /* unmark it */
      break;

    case FEAT_STR: /* string! */
      if (feat->v_str != feat->def_str) {
	change++; /* change has been made */
	if (feat->v_str)
	  MyFree(feat->v_str); /* free old value */
      }

      feat->v_str = feat->def_str; /* set it to default */
      feat->flags &= ~FEAT_MARK; /* unmark it */
      break;
    }

    if (change && feat->notify) /* call change notify function */
      (*feat->notify)();

    if (from)
      return feature_get(from, fields, count);
  }

  return 0;
}

/** Gets the value of a specific feature and reports it to the user.
 * @param[in] from Client trying to get the feature.
 * @param[in] fields Parameters to set, starting with feature name.
 * @param[in] count Number of fields in \a fields.
 * @return Zero (or, theoretically, CPTR_KILLED).
 */
int
feature_get(struct Client* from, const char* const* fields, int count)
{
  struct FeatureDesc *feat;

  assert(0 != from);

  if (count < 1) /* check parameters */
    need_more_params(from, "GET");
  else if ((feat = feature_desc(from, fields[0]))) {
    if ((feat->flags & FEAT_NODISP) ||
	(feat->flags & FEAT_MYOPER && !MyOper(from)) ||
	(feat->flags & FEAT_OPER && !IsAnOper(from))) /* check privs */
      return send_reply(from, ERR_NOPRIVILEGES);

    switch (feat->flags & FEAT_MASK) {
    case FEAT_NONE: /* none, call the callback... */
      if (feat->get) /* if there's a callback, use it */
	(*feat->get)(from, fields + 1, count - 1);
      break;

    case FEAT_INT: /* integer, report integer value */
      send_reply(from, SND_EXPLICIT | RPL_FEATURE,
		 ":Integer value of %s: %d", feat->type, feat->v_int);
      break;

    case FEAT_BOOL: /* boolean, report boolean value */
      send_reply(from, SND_EXPLICIT | RPL_FEATURE,
		 ":Boolean value of %s: %s", feat->type,
		 feat->v_int ? "TRUE" : "FALSE");
      break;

    case FEAT_STR: /* string, report string value */
      if (feat->v_str) /* deal with null case */
	send_reply(from, SND_EXPLICIT | RPL_FEATURE,
		   ":String value of %s: %s", feat->type, feat->v_str);
      else
	send_reply(from, SND_EXPLICIT | RPL_FEATURE,
		   ":String value for %s not set", feat->type);
      break;
    }
  }

  return 0;
}

static int features_loading = 0; /**< True while config file is being parsed */

/** Return whether a config file is currently being parsed.
 * Feature notify callbacks can use this to defer work until
 * after all features are set.
 */
int feature_conf_loading(void)
{
  return features_loading;
}

/** Called before reading the .conf to clear all dirty marks. */
void
feature_unmark(void)
{
  int i;

  features_loading = 1;

  /* Start batching CAP notify calls for aggregation */
  cap_notify_begin_batch();

  for (i = 0; features[i].type; i++) {
    features[i].flags &= ~FEAT_MARK; /* clear the marks... */
    if (features[i].unmark) /* call the unmark callback if necessary */
      (*features[i].unmark)();
  }
}

/** Called after reading the .conf to reset unmodified values to defaults. */
void
feature_mark(void)
{
  int i, change;

  for (i = 0; features[i].type; i++) {
    change = 0;

    switch (features[i].flags & FEAT_MASK) {
    case FEAT_NONE:
      if (features[i].mark &&
	  (*features[i].mark)(features[i].flags & FEAT_MARK ? 1 : 0))
	change++; /* feature handler wants a change recorded */
      break;

    case FEAT_INT:  /* Integers or Booleans... */
    case FEAT_BOOL:
      if (!(features[i].flags & FEAT_MARK)) { /* not changed? */
	if (features[i].v_int != features[i].def_int)
	  change++; /* we're making a change */
	features[i].v_int = features[i].def_int;
      }
      break;

    case FEAT_STR: /* strings... */
      if (!(features[i].flags & FEAT_MARK)) { /* not changed? */
	if (features[i].v_str != features[i].def_str) {
	  change++; /* we're making a change */
	  if (features[i].v_str)
	    MyFree(features[i].v_str); /* free old value */
	}
	features[i].v_str = features[i].def_str;
      }
      break;
    }

    if (change && features[i].notify)
      (*features[i].notify)(); /* call change notify function */
  }

  features_loading = 0;

  /* The capabilities that two settings decide, now that both are final. */
  feature_notify_relocate_cap();
  feature_notify_webpush_manage_cap();

  /* Flush aggregated CAP notify messages */
  cap_notify_flush();
}

/** Initialize the features subsystem. */
void
feature_init(void)
{
  int i;

  for (i = 0; features[i].type; i++) {
    switch (features[i].flags & FEAT_MASK) {
    case FEAT_NONE: /* you're on your own */
      break;

    case FEAT_INT:  /* Integers or Booleans... */
    case FEAT_BOOL:
      features[i].v_int = features[i].def_int;
      break;

    case FEAT_STR:  /* Strings */
      features[i].v_str = features[i].def_str;
      assert(features[i].def_str || (features[i].flags & FEAT_NULL));
      break;
    }
  }

  cli_magic(&his) = CLIENT_MAGIC;
  cli_status(&his) = STAT_SERVER;
  feature_notify_servername();
  feature_notify_serverinfo();
}

/** Report all F-lines to a user.
 * @param[in] to Client requesting statistics.
 * @param[in] sd Stats descriptor for request (ignored).
 * @param[in] param Extra parameter from user (ignored).
 */
void
feature_report(struct Client* to, const struct StatDesc* sd, char* param)
{
  char changed;
  int report;
  int i;

  for (i = 0; features[i].type; i++) {
    if ((features[i].flags & FEAT_NODISP) ||
	(features[i].flags & FEAT_MYOPER && !MyOper(to)) ||
	(features[i].flags & FEAT_OPER && !IsAnOper(to)))
      continue; /* skip this one */

    changed = (features[i].flags & FEAT_MARK) ? 'F' : 'f';
    report = (features[i].flags & FEAT_MARK) || sd->sd_funcdata;

    switch (features[i].flags & FEAT_MASK) {
    case FEAT_NONE:
      if (features[i].report) /* let the callback handle this */
	(*features[i].report)(to, report);
      break;


    case FEAT_INT: /* Report an F-line with integer values */
      if (report) /* it's been changed */
	send_reply(to, SND_EXPLICIT | RPL_STATSFLINE, "%c %s %d",
		   changed, features[i].type, features[i].v_int);
      break;

    case FEAT_BOOL: /* Report an F-line with boolean values */
      if (report) /* it's been changed */
	send_reply(to, SND_EXPLICIT | RPL_STATSFLINE, "%c %s %s",
		   changed, features[i].type, features[i].v_int ? "TRUE" : "FALSE");
      break;

    case FEAT_STR: /* Report an F-line with string values */
      if (report) { /* it's been changed */
	if (features[i].v_str)
	  send_reply(to, SND_EXPLICIT | RPL_STATSFLINE, "%c %s %s",
		     changed, features[i].type, features[i].v_str);
	else /* Actually, F:<type> would reset it; you want F:<type>: */
	  send_reply(to, SND_EXPLICIT | RPL_STATSFLINE, "%c %s",
		     changed, features[i].type);
      }
      break;
    }
  }
}

/** Return a feature's integer value.
 * @param[in] feat &Feature identifier.
 * @return Integer value of feature.
 */
int
feature_int(enum Feature feat)
{
  assert_main_thread();
  assert(features[feat].feat == feat);
  assert((features[feat].flags & FEAT_MASK) == FEAT_INT);

  return features[feat].v_int;
}

/** The stale-data limit, in seconds: STALE_AFTER, never below
 * STALE_LIMIT_MIN.  Every reader of the setting reads it here.
 */
time_t
stale_limit(void)
{
  return stale_limit_clamp(feature_int(FEAT_STALE_AFTER));
}

/** Return a feature's boolean value.
 * @param[in] feat &Feature identifier.
 * @return Boolean value of feature.
 */
int
feature_bool(enum Feature feat)
{
  assert_main_thread();
  assert(feat <= FEAT_LAST_F);
  if (FEAT_LAST_F < feat)
    return 0;
  assert(features[feat].feat == feat);
  assert((features[feat].flags & FEAT_MASK) == FEAT_BOOL);

  return features[feat].v_int;
}

/** Return a feature's string value.
 * @param[in] feat &Feature identifier.
 * @return String value of feature.
 */
const char *
feature_str(enum Feature feat)
{
  assert_main_thread();
  assert(features[feat].feat == feat);
  assert((features[feat].flags & FEAT_MASK) == FEAT_STR);

  return features[feat].v_str;
}
