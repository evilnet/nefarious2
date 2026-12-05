/*
 * IRC - Internet Relay Chat, ircd/sasl_mechs.c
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
 * @brief The stored SASL mechanism list: the one services announce
 * ("<server> SASL * * M :<list>", ms_sasl()) or IAuth's
 * (iauth_cmd_sasl_global_mechs()).  cap_sasl_mechanisms() gives it to CAP
 * LS and RPL_SASLMECHS after the server's own Keycloak mechanisms.
 */
#include "config.h"

#include "capab.h"
#include "client.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "match.h"
#include "s_auth.h"

#include <string.h>

/** SASL mechanism list received from services. Empty means use default. */
static char SaslMechanisms[SASL_MECHS_LEN] = "";

/** Non-zero while the stored list is IAuth's (set_sasl_mechanisms(), or
 * IAuth's taking the place of services' when their server left).  It is
 * not copied: get_sasl_mechanisms() reads IAuth's list as it is now
 * (auth_iauth_sasl_mechs()), which is none once IAuth no longer handles
 * SASL -- a policy without S, its program removed -- so a list whose
 * owner is gone is never advertised, nor merged after the tier's. */
static int sasl_list_iauth;

/** Non-zero while SaslMechanisms holds a list services announced
 * ("SASL * * M", sasl_mechanisms_announced()) rather than IAuth's: an
 * empty announcement withdraws only such a list. */
static int sasl_list_announced;

/** The server that announced the stored list (the source of its
 * "SASL * * M" line), while sasl_list_announced: under SASL_SERVER "*"
 * that server leaving is what takes the list away
 * (sasl_mechanisms_server_gone()). */
static char sasl_list_source[HOSTLEN + 1];

/** What CAP LS says of sasl to a registered client -- cap-notify clients
 * are registered ones (send_cap_notify()): whether it is offered, and its
 * value (cap_sasl_mechanisms_registered(); empty for none). */
struct sasl_told {
  int offered;
  char value[512];
};

/** What cap-notify clients were last told of sasl (a CAP NEW with its
 * value, or a CAP DEL); set at the end of start-up, before any client is
 * accepted (sasl_told_set_now()). */
static struct sasl_told sasl_last_told;

/** What CAP LS says of sasl now.
 * @param[out] told Filled in.
 */
static void sasl_told_now(struct sasl_told *told)
{
  const char *value = cap_sasl_mechanisms_registered();

  told->offered = cap_sasl_offered();
  ircd_strncpy(told->value, value ? value : "", sizeof(told->value));
}

/** Tell cap-notify clients what changed in what CAP LS says of sasl since
 * they were last told, nothing when nothing did, and remember what CAP LS
 * says now: CAP NEW with the value when sasl became offered or its value
 * changed, CAP DEL when it stopped being offered.  Called after every
 * change it can depend on is in effect: a stored list (services' or
 * IAuth's), IAuth's own mechanism list, the local Keycloak tier's health,
 * a server leaving, any server's end of burst, the CAP_sasl setting, the
 * end of start-up and of a rehash.  Never the stored list itself: the
 * server's own Keycloak mechanisms come before it, alone or, with
 * SASL_LOCAL_MERGE, followed by the stored list's others
 * (cap_sasl_mechanisms()).
 * What it sends is logged, with @a event.
 * @param[in] event What happened, for the log.
 * @return 1 for a CAP NEW, -1 for a CAP DEL, 0 when nothing was sent.
 */
int sasl_tell_now(const char *event)
{
  struct sasl_told now;
  int sent = 0;

  sasl_told_now(&now);
  if (!now.offered) {
    if (sasl_last_told.offered) {
      send_cap_notify("sasl", 0, NULL);
      sent = -1;
    }
  } else if (!sasl_last_told.offered
             || strcmp(sasl_last_told.value, now.value) != 0) {
    send_cap_notify("sasl", 1, now.value[0] ? now.value : NULL);
    sent = 1;
  }
  sasl_last_told = now;
  if (sent > 0)
    log_write(LS_SYSTEM, L_INFO, 0, "SASL: told clients CAP NEW :sasl%s%s (%s)",
              now.value[0] ? "=" : "", now.value, event);
  else if (sent < 0)
    log_write(LS_SYSTEM, L_INFO, 0, "SASL: told clients CAP DEL :sasl (%s)",
              event);
  return sent;
}

/** The end of a rehash (rehash(), after a removed IAuth program is gone):
 * tell the difference -- unless an IAuth program's policy is still to come
 * (auth_iauth_policy_pending(): a program the rehash started).  Until it
 * comes CAP LS does not say what the program will offer; what clients
 * were last told stays, and the next event (the program's mechanism list
 * among them) tells the difference. */
void sasl_tell_after_rehash(void)
{
  if (auth_iauth_policy_pending())
    return;
  sasl_tell_now("rehash");
}

/** A setting that changes what CAP LS says of sasl (CAP_sasl, SASL_LOCAL,
 * SASL_LOCAL_MECHANISMS, SASL_LOCAL_MERGE, SASL_DEFAULT_MECHANISMS,
 * SASL_SERVER) was changed by /SET or /RESET (its notifier,
 * ircd_features.c): tell clients the difference, logged as
 * "<setting> changed".  Not during a configuration read: a rehash tells
 * once, when everything it changed is in effect, logged as "rehash"
 * (sasl_tell_after_rehash()).
 * @param[in] name The setting's name.
 */
void sasl_setting_changed(const char *name)
{
  char event[64];

  if (feature_conf_loading())
    return;
  ircd_snprintf(0, event, sizeof(event), "%s changed", name);
  sasl_tell_now(event);
}

/** Remember what CAP LS says of sasl as what clients were last told,
 * telling nobody: the end of start-up, before any client is accepted
 * (main()). */
void sasl_told_set_now(void)
{
  sasl_told_now(&sasl_last_told);
}

/** Copy a list into SaslMechanisms (NULL or empty clears it). */
static void sasl_store(const char *mechs)
{
  if (mechs && *mechs) {
    ircd_strncpy(SaslMechanisms, mechs, SASL_MECHS_LEN - 1);
    SaslMechanisms[SASL_MECHS_LEN - 1] = '\0';
  } else
    SaslMechanisms[0] = '\0';
}

/** Store a list and tell clients what that changes in what CAP LS says of
 * sasl (sasl_tell_now()).
 * @param[in] mechs List to store; NULL or empty clears.
 * @param[in] source The server that announced it (services' list), or
 *   NULL: IAuth's (then read from IAuth, sasl_list_iauth), or none.
 */
static void sasl_store_told(const char *mechs, const char *source)
{
  sasl_store(source ? mechs : NULL);
  sasl_list_iauth = !source && mechs && *mechs;
  sasl_list_announced = source && SaslMechanisms[0];
  ircd_strncpy(sasl_list_source, sasl_list_announced ? source : "",
               sizeof(sasl_list_source));
  sasl_tell_now("mechanism list");
}

/** Set the SASL mechanism list: IAuth's (iauth_cmd_sasl_global_mechs()),
 * or none.  Clients are told what that changes in what CAP LS says of
 * sasl (sasl_tell_now()).  The list stored afterwards is not services'
 * announcement; IAuth's is read from IAuth from now on
 * (get_sasl_mechanisms()), so it goes when IAuth stops handling SASL.
 * @param[in] mechs Comma-separated list of mechanism names; NULL or empty
 *   clears.
 */
void set_sasl_mechanisms(const char *mechs)
{
  sasl_store_told(mechs, NULL);
}

/** Get the SASL mechanism list for CAP LS.
 * @return Mechanism list, or NULL if none set.
 */
const char* get_sasl_mechanisms(void)
{
  if (sasl_list_iauth)
    return auth_iauth_sasl_mechs();
  return SaslMechanisms[0] ? SaslMechanisms : NULL;
}

/** Whether the stored list is IAuth's (set_sasl_mechanisms(), or IAuth's
 * taking the place of services' when their server left) rather than
 * services' announcement or none: IAuth's own updates replace or withdraw
 * only such a list (iauth_cmd_sasl_global_mechs()).
 * @return Non-zero for IAuth's list.
 */
int sasl_mechanisms_from_iauth(void)
{
  return sasl_list_iauth;
}

/** Store the list services announced ("<server> SASL * * M :<list>",
 * ms_sasl()) and the server that announced it; it replaces whatever list
 * is stored, IAuth's included.  Clients are told only what changes in
 * what CAP LS says of sasl.  An empty list withdraws a list services
 * announced, and leaves IAuth's.
 * @param[in] source Name of the server that announced it (the line's
 *   source).
 * @param[in] mechs Comma-separated list of mechanism names.
 */
void sasl_mechanisms_announced(const char *source, const char *mechs)
{
  if (EmptyString(mechs)) {
    if (sasl_list_announced) {
      sasl_store_told(NULL, NULL);
      log_write(LS_SYSTEM, L_INFO, 0, "SASL mechanisms withdrawn by services (%s)",
                source);
    }
    return;
  }
  sasl_store_told(mechs, source);
  log_write(LS_SYSTEM, L_INFO, 0, "SASL mechanisms set to: %s (%s)", mechs,
            source);
}

/** Does @a cptr leaving take the stored list away?  With SASL_SERVER
 * naming the services server (a mask), a server matching it does,
 * whoever announced the list.  Under "*" (the default) only the server
 * that announced the list does: any server may be the services server
 * there, and services announce their list when a server links, not when
 * one leaves, so a list cleared by an unrelated split would stay gone
 * until the next link.  A hub's split frees each server behind it
 * (exit_downlinks(), each through free_client()), the announcer among
 * them.
 * @param[in] cptr The server that left.
 */
static int sasl_list_goes_with(struct Client *cptr)
{
  const char *sasl_server = feature_str(FEAT_SASL_SERVER);

  if (strcmp(sasl_server, "*"))
    return match(sasl_server, cli_name(cptr)) == 0;
  return sasl_list_announced
         && ircd_strcmp(sasl_list_source, cli_name(cptr)) == 0;
}

/** A server left (free_client(): it is already out of the server table).
 * One that takes the stored list with it (sasl_list_goes_with(): one
 * matching a named SASL_SERVER, or under "*" the server that announced
 * the list) clears it, and IAuth's list, when IAuth handles SASL, takes
 * its place.  Then, for any server, clients are told what that changed in
 * what CAP LS says (sasl_tell_now()).
 * @param[in] cptr The server.
 */
void sasl_mechanisms_server_gone(struct Client *cptr)
{
  if (sasl_list_goes_with(cptr)) {
    /* Check if SASL was available (either dynamic or default mechanisms) */
    const char *default_mechs = feature_str(FEAT_SASL_DEFAULT_MECHANISMS);
    int had_dynamic = (get_sasl_mechanisms() != NULL);
    int had_default = (default_mechs && *default_mechs);

    if (auth_iauth_handles_sasl() && (had_dynamic || had_default)) {
      /* IAUTH still provides SASL: the stored list gives way to IAuth's
       * (or to none). */
      const char *iauth_mechs = auth_iauth_sasl_mechs();
      log_write(LS_SYSTEM, L_INFO, 0,
                "Services disconnect: falling back to IAUTH SASL%s%s (%C)",
                iauth_mechs ? ", mechanisms: " : "",
                iauth_mechs ? iauth_mechs : "", cptr);
      sasl_store(NULL);
      sasl_list_iauth = (iauth_mechs != NULL);
      sasl_list_announced = 0;
      sasl_list_source[0] = '\0';
    } else if (!auth_iauth_handles_sasl() && had_dynamic) {
      log_write(LS_SYSTEM, L_INFO, 0,
                "Services disconnect: clearing SASL (%C)", cptr);
      sasl_store(NULL);
      sasl_list_iauth = 0;
      sasl_list_announced = 0;
      sasl_list_source[0] = '\0';
    }
  }

  /* Any server leaving can change what CAP LS says (the services server,
   * or a hub it was behind). */
  sasl_tell_now("a server left");
}

/** A server finished its burst (ms_end_of_burst()): it, and any server
 * its net burst brought (a services server returning behind a hub sends
 * no end of burst of its own), is in the server table.  Clients are told
 * what that changed in what CAP LS says (sasl_tell_now()).
 * @param[in] sptr The server.
 */
void sasl_mechanisms_server_linked(struct Client *sptr)
{
  /* Check if the linking server is the SASL server (for legacy X3 support).
   * If SASL_DEFAULT_MECHANISMS is set and no dynamic mechanisms have been
   * received yet, enable SASL with the default mechanisms.
   */
  const char *sasl_server = feature_str(FEAT_SASL_SERVER);
  int is_sasl_server = (!strcmp(sasl_server, "*") ||
                        match(sasl_server, cli_name(sptr)) == 0);
  const char *default_mechs = feature_str(FEAT_SASL_DEFAULT_MECHANISMS);
  /* In wildcard mode, SASL was already being advertised (UserStats.servers > 0
   * is always true due to local server), using these same default mechanisms.
   * In specific server mode, SASL wasn't advertised before. */
  int enables_default = (is_sasl_server && !get_sasl_mechanisms()
                         && default_mechs && *default_mechs
                         && strcmp(sasl_server, "*") != 0);

  if (sasl_tell_now("end of burst") > 0 && enables_default)
    log_write(LS_SYSTEM, L_INFO, 0,
              "SASL server linked (%C), enabling SASL with default mechanisms: %s",
              sptr, default_mechs);
}
