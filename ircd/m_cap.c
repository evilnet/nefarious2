/*
 * IRC - Internet Relay Chat, ircd/m_cap.c
 * Copyright (C) 2004 Kevin L. Mitchell <klmitch@mit.edu>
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
 */
/** @file
 * @brief Capability negotiation commands
 * @version $Id: m_cap.c 1620 2006-02-16 03:49:55Z entrope $
 */

#include "config.h"

#include "bouncer_session.h"
#include "capab.h"
#include "cap_line.h"
#include "s_debug.h"
#include "authtoken.h"
#include "client.h"
#include "ircd.h"
#include "ircd_chattr.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "metadata.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "querycmds.h"
#include "send.h"
#include "s_auth.h"
#include "s_user.h"
#include "sasl_auth.h"

#include <stdlib.h>
#include <string.h>

struct capabilities {
  enum Capab cap;
  char *capstr;
  unsigned long flags;
  char *name;
  int namelen;
  int feat;
  char *value;           /**< CAP 302 value (e.g., "PLAIN,EXTERNAL" for sasl) */
};
static const struct capabilities *cap_named(const char *name);

/** The capabilities some client was told are offered (listed by CAP LS,
 * or ACKed) since their last CAP DEL.  A CAP NEW for one of them changes
 * only its value: news for a CAP 302 client, nothing for an older one,
 * which sees no values.  One set for the server: every change of what CAP
 * LS lists is announced, so the clients that know of a capability are all
 * of them or none. */
static struct CapSet cap_announced;
static int cap_offered_at(const struct capabilities *cap,
                          unsigned short version);
static int cap_offered_to(struct Client *sptr, const struct capabilities *cap);
static const char *cap_new_value(const struct capabilities *cap,
                                 const char *value);
static void cap_take_away(struct Client *cptr, const struct capabilities *cap);
static int cap_change_untold(struct Client *cptr,
                             const struct capabilities *cap, int available);

/* ---------------------------------------------------------------------------
 * CAP notify batching for rehash
 *
 * During rehash, multiple feature flags may change, each triggering
 * send_cap_notify(). Instead of sending individual CAP NEW/DEL messages,
 * we buffer them and send aggregated messages at the end.
 * ---------------------------------------------------------------------------*/

/** Maximum number of CAP changes to buffer */
#define CAP_BATCH_MAX 64

/** Maximum length of aggregated CAP string */

/** Pending CAP change entry */
struct cap_batch_entry {
  char capname[64];    /**< CAP name (e.g., "draft/multiline") */
  char value[256];     /**< Optional value (e.g., "max-bytes=4096") */
  int available;       /**< 1 for NEW, 0 for DEL */
  int known;           /**< A NEW of a capability already announced
                        *   (cap_announced): only its value changes */
};

/** CAP notify batch state */
static struct {
  int active;                                 /**< Batching in progress */
  int count;                                  /**< Number of pending entries */
  struct cap_batch_entry entries[CAP_BATCH_MAX];
} cap_batch = { 0, 0, {{0}} };

/** Does this client want CAP NEW/DEL notifications?
 *
 * Explicit negotiation is not the only way to opt in: the cap-notify spec
 * states that support is *implied* by CAP LS 302, so a 302 client need not
 * (and generally does not) list cap-notify in its CAP REQ.  Gating solely on
 * CapActive(CAP_CAPNOTIFY) silently withheld CAP NEW/DEL from exactly the
 * modern clients most able to act on them.
 *
 * @param[in] cptr Local client to test.
 * @return Non-zero if the client should receive CAP NEW/DEL.
 */
static int
cap_notify_wanted(struct Client *cptr)
{
  return CapOwnHas(cptr, CAP_CAPNOTIFY) || cli_capab_version(cptr) >= 302;
}

/** Begin batching CAP notify calls.
 * Called at start of rehash/config reload.
 */
void cap_notify_begin_batch(void)
{
  cap_batch.active = 1;
  cap_batch.count = 0;
}

/** Add a CAP change to the batch buffer.
 * @return 1 if buffered, 0 if buffer full (should send immediately)
 */
static int cap_batch_add(const char *capname, int available, const char *value,
                         int known)
{
  struct cap_batch_entry *entry;
  int i;

  if (!cap_batch.active || cap_batch.count >= CAP_BATCH_MAX)
    return 0;

  /* Check if we already have an entry for this cap - update it */
  for (i = 0; i < cap_batch.count; i++) {
    if (!strcmp(cap_batch.entries[i].capname, capname)) {
      cap_batch.entries[i].available = available;
      cap_batch.entries[i].known = known;
      if (value && *value)
        ircd_strncpy(cap_batch.entries[i].value, value, sizeof(cap_batch.entries[i].value) - 1);
      else
        cap_batch.entries[i].value[0] = '\0';
      return 1;
    }
  }

  /* Add new entry */
  entry = &cap_batch.entries[cap_batch.count++];
  ircd_strncpy(entry->capname, capname, sizeof(entry->capname) - 1);
  entry->capname[sizeof(entry->capname) - 1] = '\0';
  entry->available = available;
  entry->known = known;
  if (value && *value)
    ircd_strncpy(entry->value, value, sizeof(entry->value) - 1);
  else
    entry->value[0] = '\0';

  return 1;
}

/** Whether \a cptr takes CAP 302's additions in CAP NEW/DEL: values
 * (sasl=PLAIN,EXTERNAL) and the sts capability, as CAP LS gives them
 * only to a CAP LS 302 client.  A client with cap-notify from a plain
 * CAP LS gets bare names and no sts.
 * @param[in] cptr Local client.
 * @return Non-zero for a CAP 302 client. */
static int
cap_notify_v302(struct Client *cptr)
{
  return cli_capab_version(cptr) >= 302;
}

/** The longest list one CAP NEW/DEL line carries: with ":<server> CAP
 * <nick> NEW :" and the CRLF the line stays under 512 bytes, unless the
 * server name and the nick are long enough to leave it less room
 * (cap_batch_send()). */
#define CAP_LINE_LIST 400

/** Send the batched changes of one kind to \a to, as many CAP lines as
 * they need, each under 512 bytes and never splitting a name or value
 * (to NULL: log them instead).
 * @param[in] to        Local client, or NULL to log.
 * @param[in] available 1 for the NEW list, 0 for the DEL list.
 * @param[in] v302      A CAP 302 client: values and sts.  Others get bare
 *                      names, no sts, and no NEW that only changes a
 *                      value (it would tell them nothing). */
static void
cap_batch_send(struct Client *to, int available, int v302)
{
  char buf[CAP_LINE_LIST + 1], item[sizeof(cap_batch.entries[0].capname)
                                    + sizeof(cap_batch.entries[0].value) + 1];
  int len = 0, i, room = CAP_LINE_LIST;

  /* What 510 bytes leave the list after ":<server> CAP <nick> NEW :". */
  if (to) {
    int head = (int)(strlen(cli_name(&me)) + strlen(cli_name(to)))
               + (int)sizeof(": CAP  NEW :") - 1;
    if (BUFSIZE - 2 - head < room)
      room = BUFSIZE - 2 - head;
  }

  for (i = 0; i <= cap_batch.count; i++) {
    int n = 0;

    if (i < cap_batch.count) {
      struct cap_batch_entry *entry = &cap_batch.entries[i];

      if (!entry->available != !available)
        continue;
      if (!v302 && (!strcmp(entry->capname, "sts")
                    || (available && entry->known)))
        continue;
      if (to) {
        const struct capabilities *cap = cap_named(entry->capname);

        if (cap && cap_change_untold(to, cap, available))
          continue;
      }
      if (v302 && entry->value[0])
        ircd_snprintf(0, item, sizeof(item), "%s=%s", entry->capname,
                      entry->value);
      else
        ircd_strncpy(item, entry->capname, sizeof(item));
      n = strlen(item);
    }
    /* Flush before an item that does not fit, and at the end. */
    if (len && (i == cap_batch.count || len + 1 + n > room)) {
      if (to)
        sendrawto_one(to, ":%s CAP %s %s :%s", cli_name(&me), cli_name(to),
                      available ? "NEW" : "DEL", buf);
      else
        log_write(LS_SYSTEM, L_INFO, 0, "CAP notify: %s %s",
                  available ? "NEW" : "DEL", buf);
      len = 0;
    }
    if (i == cap_batch.count)
      break;
    if (n > room)
      n = room;               /* one item longer than a line: cut it */
    if (len)
      buf[len++] = ' ';
    memcpy(buf + len, item, n);
    len += n;
    buf[len] = '\0';
  }
}

/** Flush batched CAP notifications.
 * Sends aggregated CAP NEW and CAP DEL messages to all clients with cap-notify.
 * Called at end of rehash/config reload.
 */
void cap_notify_flush(void)
{
  struct Client *cptr;

  if (!cap_batch.active) {
    cap_batch.count = 0;
    return;
  }

  cap_batch.active = 0;

  if (cap_batch.count == 0)
    return;

  /* No NEW for a capability that CAP LS does not offer once the batch is
   * done (a CAP 302 client's view); sasl's and draft/webpush's values as
   * they stand now, since the same rehash may have changed them after
   * the entry was queued. */
  {
    int i, kept = 0;

    for (i = 0; i < cap_batch.count; i++) {
      struct cap_batch_entry *entry = &cap_batch.entries[i];
      const struct capabilities *cap = cap_named(entry->capname);

      if (entry->available && cap) {
        const char *val;

        if (!cap_offered_at(cap, CAP_VERSION_302))
          continue;
        val = cap_new_value(cap, entry->value);
        if (val != entry->value)
          ircd_strncpy(entry->value, val ? val : "", sizeof(entry->value));
      }
      if (kept != i)
        cap_batch.entries[kept] = *entry;
      kept++;
    }
    cap_batch.count = kept;
  }

  /* Send to all clients with cap-notify: CAP 302 clients with values and
   * sts, older ones with neither (cap_batch_send()). */
  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    int v302;

    if (!MyConnect(cptr) || IsServer(cptr) || !IsUser(cptr))
      continue;
    if (!cap_notify_wanted(cptr))
      continue;

    v302 = cap_notify_v302(cptr);
    cap_batch_send(cptr, 1, v302);
    {
      int i;

      /* A DEL takes the capability from the client it goes to
       * (cap_take_away()). */
      for (i = 0; i < cap_batch.count; i++) {
        const struct capabilities *cap = cap_named(cap_batch.entries[i].capname);

        if (cap && !cap_batch.entries[i].available)
          cap_take_away(cptr, cap);
      }
    }
    cap_batch_send(cptr, 0, v302);
  }

  /* Log the aggregated changes */
  cap_batch_send(NULL, 1, 1);
  cap_batch_send(NULL, 0, 1);

  cap_batch.count = 0;
}

/** Whether @a list names a mechanism at all: a list with no name in it
 * (empty, or only commas) is no list, on every path -- the value, whether
 * sasl is offered, and the merge.
 * @param[in] list A comma-separated list, or NULL.
 */
static int
sasl_list_named(const char *list)
{
  return list && list[strspn(list, ",")] != '\0';
}

/** The local Keycloak tier's list while the tier is available and the list
 * names a mechanism (sasl_list_named()).  A tier whose list names none
 * takes no mechanism (sasl_start()), and AUTHENTICATE passes every one on
 * to IAuth or services, as with the tier down.
 * @return The list, or NULL.
 */
static const char *
sasl_local_list(void)
{
  const char *mechs = sasl_local_mechanisms();

  return sasl_list_named(mechs) ? mechs : NULL;
}

/** The mechanisms SASL relayed past the local Keycloak tier would offer:
 * the dynamic list (IAuth's, or services'), else SASL_DEFAULT_MECHANISMS
 * -- each only when it names a mechanism (sasl_list_named()).
 * @return Mechanism string, or NULL if none.
 */
static const char *
sasl_relay_mechanisms(void)
{
  const char *mechs = get_sasl_mechanisms();
  if (sasl_list_named(mechs))
    return mechs;

  /* Fall back to configured default mechanisms (for legacy X3) */
  mechs = feature_str(FEAT_SASL_DEFAULT_MECHANISMS);
  if (sasl_list_named(mechs))
    return mechs;

  return NULL;
}

/** Whether SASL relayed past the local Keycloak tier (to IAuth or to
 * services) can be taken now.
 * @return 1 if it can, 0 otherwise.
 */
static int
sasl_relay_available(void)
{
  const char *sasl_server;

  /* IAUTH can provide SASL independently of P10 services (supports fallback
   * when services disconnects). But we still require mechanisms - if IAUTH
   * announces SASL capability without providing mechanisms, don't advertise.
   * Note: IAUTH runs locally and supports dynamic mechanisms, so we check
   * IAUTH's own mechanism list directly - SASL_DEFAULT_MECHANISMS is only
   * for legacy X3 that can't advertise mechanisms dynamically. */
  if (auth_iauth_handles_sasl())
    return sasl_list_named(auth_iauth_sasl_mechs());

  /* No mechanisms = no SASL, regardless of server connectivity */
  if (!sasl_relay_mechanisms())
    return 0;

  sasl_server = feature_str(FEAT_SASL_SERVER);

  /* If set to "*", SASL is broadcast to all servers - check if any exist
   * (this server itself counts) */
  if (!strcmp(sasl_server, "*"))
    return (UserStats.servers > 0);

  /* Otherwise, check if the specific SASL server is connected */
  return (find_match_server((char *)sasl_server) != NULL);
}

/** Whether a comma-separated list names a mechanism (case ignored).
 * @param[in] list The list.
 * @param[in] name The mechanism's name.
 * @param[in] len Its length (@a name need not end there).
 */
static int
sasl_list_has(const char *list, const char *name, size_t len)
{
  while (*list) {
    size_t n = strcspn(list, ",");

    if (n == len && ircd_strncmp(list, name, len) == 0)
      return 1;
    list += n;
    if (*list == ',')
      list++;
  }
  return 0;
}

/** Append each name of @a list that @a buf does not hold yet, whole
 * names only (one that does not fit is left out).
 * @param[in,out] buf The list built so far.
 * @param[in] size Size of @a buf.
 * @param[in] list A comma-separated list.
 */
static void
sasl_list_append(char *buf, size_t size, const char *list)
{
  size_t used = strlen(buf);

  while (*list) {
    size_t n = strcspn(list, ",");

    if (n && !sasl_list_has(buf, list, n)
        && used + (used ? 1 : 0) + n < size) {
      if (used)
        buf[used++] = ',';
      memcpy(buf + used, list, n);
      used += n;
      buf[used] = '\0';
    }
    list += n;
    if (*list == ',')
      list++;
  }
}

/** A clean list into @a buf: @a first's names, then each name of @a then
 * (NULL: none) that is not listed yet, each once (case ignored, the
 * first spelling kept), no empty name, whole names only -- at most what
 * CAP LS can carry as a value (send_caplist_lines()'s "=<value>" in 128
 * bytes; a name that does not fit is left out).  So a respelled setting
 * that names the same mechanisms (a trailing comma, a name twice) gives
 * the same value, and tells clients nothing (sasl_tell_now()).
 * @param[out] buf Where the list is built.
 * @param[in] size Size of @a buf (at most SASL_MECHS_LEN - 1).
 * @param[in] first A list (the local tier's, or the only one).
 * @param[in] then A list whose other names follow (SASL_LOCAL_MERGE:
 *   the list IAuth or services offer), or NULL.
 * @return @a buf, or NULL when the list has no name.
 */
static const char *
sasl_clean_mechanisms(char *buf, size_t size, const char *first,
                      const char *then)
{
  buf[0] = '\0';
  sasl_list_append(buf, size, first);
  if (then)
    sasl_list_append(buf, size, then);
  return buf[0] ? buf : NULL;
}

/** The mechanisms the sasl capability advertises now (CAP LS 302's
 * sasl=<value>): the local Keycloak tier's, else the dynamic list (IAuth's,
 * or services'), else SASL_DEFAULT_MECHANISMS.  With SASL_LOCAL_MERGE the
 * tier's list is followed by what IAuth or services take that the tier
 * does not (while they can take it: sasl_relay_available()), since
 * m_authenticate() passes a mechanism the tier does not take on to them --
 * except, for a registered client (@a registered), IAuth's: while IAuth
 * handles SASL every mechanism the tier does not take goes to IAuth, which
 * serves only clients that are registering (sendto_iauth()), so a
 * registered client's re-authentication with one of them fails.  Always a
 * clean list (sasl_clean_mechanisms()).
 * Also the list RPL_SASLMECHS (908) gives, so that a client rebuilding
 * its list from 908 keeps what CAP offered.
 * @param[in] registered Non-zero: the value for a registered client.
 * @return Mechanism string (in a static buffer, one per view), or NULL if
 *   none available.
 */
static const char *
sasl_mechanisms_view(int registered)
{
  static char value[2][SASL_MECHS_LEN - 1];
  char *buf = value[!!registered];
  /* Local Keycloak mechanisms take priority.
   * Without SASL_LOCAL_MERGE this overrides any P10 SASL M broadcast from
   * X3 (stored by sasl_mechanisms_announced(), which then tells clients
   * nothing: this value does not change). */
  const char *local_mechs = sasl_local_list();
  const char *relay;

  if (local_mechs) {
    /* IAuth, when it handles SASL, takes every mechanism the tier does not
     * (m_authenticate()): its own list, not one services stored -- and
     * none for a registered client. */
    if (feature_bool(FEAT_SASL_LOCAL_MERGE) && sasl_relay_available()
        && !(registered && auth_iauth_handles_sasl())
        && (relay = auth_iauth_handles_sasl() ? auth_iauth_sasl_mechs()
                                              : sasl_relay_mechanisms()))
      return sasl_clean_mechanisms(buf, sizeof(value[0]), local_mechs, relay);
    return sasl_clean_mechanisms(buf, sizeof(value[0]), local_mechs, NULL);
  }

  relay = sasl_relay_mechanisms();
  return relay ? sasl_clean_mechanisms(buf, sizeof(value[0]), relay, NULL)
               : NULL;
}

/** The sasl capability's value for a client still registering: CAP LS,
 * and 908 (sasl_mechanisms_view()).
 * @return Mechanism string, or NULL if none available.
 */
const char *
cap_sasl_mechanisms(void)
{
  return sasl_mechanisms_view(0);
}

/** The sasl capability's value for a registered client: CAP LS, 908, and
 * CAP NEW, which only registered clients get (send_cap_notify()).
 * @return Mechanism string, or NULL if none available.
 */
const char *
cap_sasl_mechanisms_registered(void)
{
  return sasl_mechanisms_view(1);
}

/** The sasl capability's value for @a cptr (registered or not).
 * @param[in] cptr A local client.
 * @return Mechanism string, or NULL if none available.
 */
const char *
cap_sasl_mechanisms_to(struct Client *cptr)
{
  return sasl_mechanisms_view(IsUser(cptr));
}

/** The end of @a cptr's registration -- register_user() for a fresh
 * connection, its bouncer revive (the reviving connection on the ghost),
 * and an alias attach (bounce_setup_local_alias()): each is the end of
 * registration for that connection, and what it was told is that
 * connection's.  A client does its CAP LS before registering, so it holds
 * the value for a client still registering (sasl_mechanisms_view(0)),
 * while cap-notify tells registered clients the registered view
 * (sasl_mechanisms_view(1), what sasl_tell_now() diffs against).  Where
 * the two differ -- SASL_LOCAL_MERGE with IAuth handling SASL: IAuth's
 * mechanisms are only for clients still registering -- a cap-notify CAP
 * 302 client is sent CAP NEW with the registered value, once, here, while
 * sasl is offered (now: what its CAP LS listed is not recorded, so a
 * client whose CAP LS came before sasl was offered gets this CAP NEW too,
 * which is then a correct CAP NEW of a capability now available); from
 * then on it holds the value later tellings are diffed against.  Nothing for a client whose two views are equal, one
 * without cap-notify, or an older client with cap-notify, which never saw
 * a value (send_cap_notify() tells such a client no new value either).
 * Whether sasl is offered does not depend on the view
 * (cap_sasl_offered()), so this is never a CAP DEL.
 * @param[in] cptr A local client that has just registered.
 */
void
cap_sasl_registered(struct Client *cptr)
{
  const char *before, *after;

  if (!MyConnect(cptr) || !IsUser(cptr)
      || !cap_notify_wanted(cptr) || !cap_notify_v302(cptr))
    return;
  if (!cap_sasl_offered())
    return;                     /* sasl is not offered now */
  before = sasl_mechanisms_view(0);
  after = sasl_mechanisms_view(1);
  if (!before == !after && (!before || strcmp(before, after) == 0))
    return;
  if (after)
    sendrawto_one(cptr, ":%s CAP %s NEW :sasl=%s", cli_name(&me),
                  cli_name(cptr), after);
  else
    sendrawto_one(cptr, ":%s CAP %s NEW :sasl", cli_name(&me),
                  cli_name(cptr));
}

/** Check if the SASL server is available.
 * @return 1 if SASL server is connected and mechanisms available, 0 otherwise.
 */
static int
sasl_server_available(void)
{
  /* Local Keycloak SASL — only if Keycloak is actually reachable.
   * Per IRCv3 spec: "Servers MUST NOT advertise the sasl capability
   * if the authentication layer is unavailable."  A tier whose list names
   * no mechanism takes none: what IAuth or services take decides. */
  if (sasl_local_list())
    return 1;

  return sasl_relay_available();
}

/** Does CAP LS offer the sasl capability (its feature on, and SASL
 * available: sasl_server_available())?  With cap_sasl_mechanisms(), what
 * a client is told of sasl.
 * @return Non-zero if sasl is offered.
 */
int
cap_sasl_offered(void)
{
  if (!feature_bool(FEAT_CAP_sasl))
    return 0;
  return sasl_server_available();
}

/**
 * Send CAP NEW or CAP DEL notification to all clients with cap-notify.
 * Per IRCv3 spec, servers MUST send CAP NEW when a capability becomes
 * available and CAP DEL when it becomes unavailable.
 *
 * If batching is active (during rehash), changes are buffered and sent
 * as aggregated messages when cap_notify_flush() is called.
 *
 * @param[in] capname Name of the capability (e.g., "sasl").
 * @param[in] available 1 if capability is now available, 0 if removed.
 * @param[in] value Value for CAP NEW (e.g., mechanism list).  NULL or ""
 *   for the capability's stored one, if it has one.
 *
 * A client is told only what CAP LS says to it (cap_change_untold()):
 * CAP NEW goes only to a client that CAP LS would offer the capability
 * to now, so a client never hears of a capability that its CAP REQ
 * would then NAK, and CAP DEL only to one CAP LS no longer offers it
 * to.  sasl's and draft/webpush's values are always what CAP LS gives
 * (cap_new_value()), whatever the caller had at hand.
 */
void send_cap_notify(const char *capname, int available, const char *value)
{
  struct Client *cptr;
  const struct capabilities *cap = cap_named(capname);
  /* A NEW of a capability already announced changes only its value. */
  int known = cap && CapHas(&cap_announced, cap->cap);

  if (cap && !available)
    CapClr(&cap_announced, cap->cap);

  /* A caller need not know which capabilities have a value: given none,
   * the stored one that CAP LS 302 lists (cap_set_value()). */
  if (available && !(value && *value))
    value = cap ? cap->value : NULL;

  /* If batching is active, buffer instead of sending immediately */
  if (cap_batch.active) {
    if (cap_batch_add(capname, available, value, known))
      return;
    /* Buffer full - fall through to send immediately */
  }

  /* As CAP LS spells it: the caller's list may be another tier's, or
   * none at all (a re-advertisement after services left). */
  if (available && cap)
    value = cap_new_value(cap, value);

  /* Iterate all local clients with cap-notify enabled */
  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!MyConnect(cptr) || IsServer(cptr) || !IsUser(cptr))
      continue;
    if (!cap_notify_wanted(cptr))
      continue;
    /* sts and values are CAP 302's (see cap_notify_v302()). */
    if (!cap_notify_v302(cptr) && !strcmp(capname, "sts"))
      continue;
    /* A new value of a capability it knows tells a pre-302 client nothing. */
    if (!cap_notify_v302(cptr) && available && known)
      continue;

    /* Never what CAP LS does not say to this client. */
    if (cap && cap_change_untold(cptr, cap, available))
      continue;

    if (available) {
      /* CAP NEW with optional value */
      if (value && *value && cap_notify_v302(cptr))
        sendrawto_one(cptr, ":%s CAP %s NEW :%s=%s",
                      cli_name(&me), cli_name(cptr), capname, value);
      else
        sendrawto_one(cptr, ":%s CAP %s NEW :%s", cli_name(&me),
                      cli_name(cptr), capname);
    } else {
      /* CAP DEL */
      if (cap)
        cap_take_away(cptr, cap);
      sendrawto_one(cptr, ":%s CAP %s DEL :%s", cli_name(&me),
                    cli_name(cptr), capname);
    }
  }
}


static struct capabilities capab_list[] = {
#define _CAP(cap, flags, name, feat) \
    { CAP_ ## cap, #cap, (flags), (name), sizeof(name) - 1, feat, 0 }
#define _CAP_V(cap, flags, name, feat, val) \
    { CAP_ ## cap, #cap, (flags), (name), sizeof(name) - 1, feat, val }
  _CAP(NONE, CAPFL_HIDDEN|CAPFL_PROHIBIT, "none", 0),
  _CAP(NAMESX, 0, "multi-prefix", FEAT_CAP_multi_prefix),
  _CAP(UHNAMES, 0, "userhost-in-names", FEAT_CAP_userhost_in_names),
  _CAP(EXTJOIN, 0, "extended-join", FEAT_CAP_extended_join),
  _CAP(AWAYNOTIFY, 0, "away-notify", FEAT_CAP_away_notify),
  _CAP(ACCNOTIFY, 0, "account-notify", FEAT_CAP_account_notify),
  _CAP(SASL, 0, "sasl", FEAT_CAP_sasl),
  _CAP(CAPNOTIFY, 0, "cap-notify", FEAT_CAP_cap_notify),
  _CAP(SERVERTIME, 0, "server-time", FEAT_CAP_server_time),
  _CAP(ECHOMSG, 0, "echo-message", FEAT_CAP_echo_message),
  _CAP(ACCOUNTTAG, 0, "account-tag", FEAT_CAP_account_tag),
  _CAP(CHGHOST, 0, "chghost", FEAT_CAP_chghost),
  _CAP(INVITENOTIFY, 0, "invite-notify", FEAT_CAP_invite_notify),
  _CAP(LABELEDRESP, 0, "labeled-response", FEAT_CAP_labeled_response),
  _CAP(BATCH, 0, "batch", FEAT_CAP_batch),
  _CAP(SETNAME, 0, "setname", FEAT_CAP_setname),
  _CAP(STANDARDREPLIES, 0, "standard-replies", FEAT_CAP_standard_replies),
  _CAP(MSGTAGS, 0, "message-tags", FEAT_CAP_message_tags),
  _CAP(NOIMPLICITNAMES, 0, "no-implicit-names", FEAT_CAP_no_implicit_names),
  _CAP(NOIMPLICITNAMES_LEGACY, 0, "draft/no-implicit-names", FEAT_CAP_no_implicit_names),
  _CAP(DRAFT_EXTISUPPORT, 0, "draft/extended-isupport", FEAT_CAP_draft_extended_isupport),
  _CAP(DRAFT_PREAWAY, 0, "draft/pre-away", FEAT_CAP_draft_pre_away),
  _CAP(DRAFT_MULTILINE, 0, "draft/multiline", FEAT_CAP_draft_multiline),
  _CAP(DRAFT_CHATHISTORY, 0, "draft/chathistory", FEAT_CAP_draft_chathistory),
  _CAP(SOJU_SEARCH, 0, "soju.im/search", FEAT_CAP_soju_search),
  _CAP(DRAFT_EVENTPLAYBACK, 0, "draft/event-playback", FEAT_CAP_draft_event_playback),
  _CAP(DRAFT_REDACT, 0, "draft/message-redaction", FEAT_CAP_draft_message_redaction),
  _CAP_V(DRAFT_ACCOUNTREG, 0, "draft/account-registration", FEAT_CAP_draft_account_registration, "before-connect,custom-account-name,min-password-length=5,max-password-length=300"),
  _CAP(DRAFT_READMARKER, 0, "draft/read-marker", FEAT_CAP_draft_read_marker),
  _CAP(DRAFT_CHANRENAME, 0, "draft/channel-rename", FEAT_RENAME),
  _CAP(EVILNET_RELOCATE, 0, "evilnet.github.io/channel-relocate", FEAT_RENAME_CONSENT),  /* and RENAME (cap_offered_at()) */
  _CAP_V(DRAFT_METADATA2, 0, "draft/metadata-2", FEAT_CAP_draft_metadata_2, "before-connect,max-subs=50,max-keys=34,max-value-bytes=300"),  /* the defaults; feature_notify_metadata_capvalue() replaces it from the settings at boot */
  _CAP_V(EVILNET_METADATA_BATCH, 0, "evilnet.github.io/metadata-batch", FEAT_CAP_evilnet_metadata_batch, "max-lines=100,max-bytes=32768,before-connect"),  /* the defaults; feature_notify_metadata_batch_capvalue() replaces it from the settings at boot */
  _CAP(DRAFT_WEBPUSH, 0, "draft/webpush", FEAT_CAP_draft_webpush),
  _CAP(EVILNET_WEBPUSH_MANAGE, 0, "evilnet.github.io/webpush-manage", FEAT_CAP_evilnet_webpush_manage),  /* and draft/webpush (cap_offered_at()) */
  _CAP(DRAFT_AUTHTOKEN, 0, "draft/authtoken", FEAT_CAP_draft_authtoken),
  _CAP(EVILNET_PERSISTENCE, 0, "evilnet.github.io/persistence", FEAT_CAP_evilnet_persistence),
  _CAP(DRAFT_PERSISTENCE, 0, "draft/persistence", FEAT_CAP_draft_persistence),
  _CAP(DRAFT_OPERTAG, 0, "draft/oper-tag", FEAT_CAP_oper_tag),
#ifdef USE_SSL
  _CAP(TLS, 0, "tls", FEAT_CAP_tls),
  _CAP(STS, CAPFL_PROHIBIT, "sts", FEAT_CAP_sts),
#endif
/*  CAPLIST */
#undef _CAP
#undef _CAP_V
};

#define CAPAB_LIST_LEN (sizeof(capab_list) / sizeof(struct capabilities))

/** Backing store for capability values overridden at runtime.
 *
 * capab_list[].value is a plain char* that normally points at the string
 * literal supplied by _CAP_V(), so an override needs storage that outlives
 * the cap_set_value() call.  That storage deliberately does NOT live inside
 * the capab_list entry: find_cap() qsort()s capab_list, and a pointer into
 * the entry itself would not survive the shuffle.  Slots are keyed by
 * capability and reused, so a rehash storm cannot exhaust them.
 */
#define CAP_VALUE_SLOTS 8
#define CAP_VALUE_LEN   256

static struct {
  enum Capab cap;
  char value[CAP_VALUE_LEN];
} cap_value_store[CAP_VALUE_SLOTS];
static int cap_value_count = 0;

/** Overwrite a capability's advertised CAP 302 value at runtime.
 *
 * The value is copied, so the caller may pass a temporary.  An empty or
 * NULL value clears the advertisement (the capability is then listed
 * without an "=value" suffix).  Used by draft/account-registration to
 * follow FEAT_REGISTER_VERIFY_EMAIL.
 *
 * @param[in] cap Capability to update.
 * @param[in] value New value string, or NULL/"" to advertise no value.
 */
void cap_set_value(enum Capab cap, const char *value)
{
  size_t i;
  int slot = -1;

  for (i = 0; i < (size_t)cap_value_count; i++)
    if (cap_value_store[i].cap == cap) {
      slot = (int)i;
      break;
    }

  if (slot < 0) {
    if (cap_value_count >= CAP_VALUE_SLOTS)
      return;                   /* out of slots; keep the compiled-in value */
    slot = cap_value_count++;
    cap_value_store[slot].cap = cap;
  }

  /* strlcpy semantics: the third argument is the buffer size. */
  ircd_strncpy(cap_value_store[slot].value, value ? value : "",
               sizeof(cap_value_store[slot].value));

  for (i = 0; i < CAPAB_LIST_LEN; i++)
    if (capab_list[i].cap == cap) {
      capab_list[i].value = cap_value_store[slot].value[0] ?
                            cap_value_store[slot].value : NULL;
      return;
    }
}

/** The capability called \a name, or NULL. */
static const struct capabilities *
cap_named(const char *name)
{
  size_t i;

  for (i = 0; i < CAPAB_LIST_LEN; i++)
    if (!strcmp(capab_list[i].name, name))
      return &capab_list[i];
  return NULL;
}

/* qsort/bsearch comparators take const void *: calling one through a
 * pointer of another type is undefined (clang -fsanitize=function). */
static int
capab_sort(const void *a, const void *b)
{
  const struct capabilities *cap1 = a, *cap2 = b;
  return ircd_strcmp(cap1->name, cap2->name);
}

static int
capab_search(const void *key_, const void *cap_)
{
  const char *key = key_;
  const struct capabilities *cap = cap_;
  const char *rb = cap->name;
  while (ToLower(*key) == ToLower(*rb)) /* walk equivalent part of strings */
    if (!*key++) /* hit the end, all right... */
      return 0;
    else /* OK, let's move on... */
      rb++;

  /* If the character they differ on happens to be a space, and it happens
   * to be the same length as the capability name, then we've found a
   * match; otherwise, return the difference of the two.
   */
  return (IsSpace(*key) && !*rb) ? 0 : (ToLower(*key) - ToLower(*rb));
}

static struct capabilities *
find_cap(const char **caplist_p, int *neg_p)
{
  static int inited = 0;
  const char *caplist = *caplist_p;
  struct capabilities *cap = 0;

  *neg_p = 0; /* clear negative flag... */

  if (!inited) { /* First, let's sort the array... */
    qsort(capab_list, CAPAB_LIST_LEN, sizeof(struct capabilities),
          capab_sort);
    inited++; /* remember that we've done this step... */
  }

  /* Next, find first non-whitespace character... */
  while (*caplist && IsSpace(*caplist))
    caplist++;

  /* We are now at the beginning of an element of the list; is it negative? */
  if (*caplist == '-') {
    caplist++; /* yes; step past the flag... */
    *neg_p = 1; /* remember that it is negative... */
  }

  /* OK, now see if we can look up the capability... */
  if (*caplist) {
    if (!(cap = (struct capabilities *)bsearch(caplist, capab_list,
                 CAPAB_LIST_LEN,
                 sizeof(struct capabilities),
                 capab_search))) {
      /* Couldn't find the capability; advance to first whitespace character */
      while (*caplist && !IsSpace(*caplist))
        caplist++;
    } else
      caplist += cap->namelen; /* advance to end of capability name */
  }

  assert(caplist != *caplist_p || !*caplist); /* we *must* advance */

  /* skip past any trailing whitespace... */
  while (*caplist && IsSpace(*caplist))
    caplist++;

  /* move ahead in capability list string--or zero pointer if we hit end */
  *caplist_p = *caplist ? caplist : 0;

  return cap; /* and return the capability (if any) */
}

/** Look up a capability by name from the capability list.
 * Initializes the sorted capability table on first call.
 * @param[in,out] caplist_p Pointer into capability name list string.
 *                          Advanced past the found cap (or past unknown caps).
 * @param[out] neg_p Set to 1 if prefixed with '-', 0 otherwise.
 * @param[out] cap_out Set to the capability enum value if found.
 * @param[out] flags_out Set to the capability flags if found.
 * @return 1 if a capability was found, 0 if not (end of list or unknown cap).
 */
int cap_lookup(const char **caplist_p, int *neg_p, int *cap_out, unsigned long *flags_out)
{
  struct capabilities *cap = find_cap(caplist_p, neg_p);
  if (cap) {
    *cap_out = cap->cap;
    *flags_out = cap->flags;
    return 1;
  }
  return 0;
}

/** Send a CAP reply of @a n lines (@a lines, each "CAP <nick> <sub> ...")
 * as the answer to a labeled CAP line: one line carries the label itself;
 * several go in a labeled-response batch (while the client holds batch;
 * else the first takes the label).  The label is the line's, accepted
 * when it was parsed -- a CAP REQ :-batch or :-labeled-response that ends
 * labels is still answered under it. */
static void cap_reply(struct Client *sptr, char lines[][BUFSIZE], int n)
{
  int i, pending = feature_bool(FEAT_CAP_labeled_response)
                   && cli_label(sptr)[0] && !cli_label_responded(sptr);
  int batch = pending && n > 1 && labeled_batch_start(sptr);

  for (i = 0; i < n; i++) {
    if (batch && cli_batch_id(sptr)[0])
      sendrawto_one(sptr, "@batch=%s :%s %s", cli_batch_id(sptr),
                    cli_name(&me), lines[i]);
    else if (pending && !cli_label_responded(sptr)) {
      cli_label_responded(sptr) = 1;   /* answered: no ACK */
      sendrawto_one(sptr, "@label=%s :%s %s", cli_label(sptr),
                    cli_name(&me), lines[i]);
    } else
      sendrawto_one(sptr, ":%s %s", cli_name(&me), lines[i]);
  }
  if (batch)
    labeled_batch_end(sptr);
}

/** Whether CAP LS offers \a cap to \a sptr now, and so whether CAP REQ
 * may add it (cap_offered(), capab.h).  What decides it:
 * - its feature switch;
 * - sasl: a SASL server ("Servers MUST NOT advertise the sasl capability
 *   if the authentication layer is unavailable");
 * - draft/authtoken: a service, since without one there is nothing to
 *   negotiate (registration-burst SERVICELIST, TOKEN NEW/DEL); the TOKEN
 *   command itself never needs the cap;
 * - evilnet.github.io/metadata-batch: METADATA_BATCH_MAX_LINES above 0 (0
 *   withdraws it) and a metadata capability offered (MetadataBatchOffered());
 * - evilnet.github.io/channel-relocate: RENAME as well as its own switch,
 *   RENAME_CONSENT, which is RENAME's sub-flag;
 * - draft/webpush: libkc's HTTP transport, which delivers the pushes and
 *   is set up only at boot (switching the feature on later cannot
 *   start it);
 * - evilnet.github.io/webpush-manage: draft/webpush offered as well as its
 *   own switch, CAP_evilnet_webpush_manage, which is CAP_draft_webpush's
 *   sub-flag (its subcommands are WEBPUSH's);
 * - sts: CAP 302, for its value to mean anything. */
static int
cap_offered_at(const struct capabilities *cap, unsigned short version)
{
  int available = 1;
  unsigned short min_version = 0;

  /* cap-notify: "Servers MUST accept and CAP ACK the request" from a
   * CAP 302 client, which gets CAP NEW and DEL whether it asks or not
   * (cap_notify_wanted()), whatever CAP_cap_notify says. */
  if (cap->cap == CAP_CAPNOTIFY && version >= CAP_VERSION_302)
    return 1;

  if (cap->cap == CAP_SASL)
    available = sasl_server_available();
  else if (cap->cap == CAP_DRAFT_AUTHTOKEN)
    available = authtoken_service_count() != 0;
  else if (cap->cap == CAP_DRAFT_WEBPUSH)
    available = kc_transport_ready;   /* no delivery without libkc */
  else if (cap->cap == CAP_EVILNET_WEBPUSH_MANAGE)
    available = feature_bool(FEAT_CAP_draft_webpush) && kc_transport_ready;   /* only beside draft/webpush */
  else if (cap->cap == CAP_EVILNET_METADATA_BATCH)
    available = MetadataBatchOffered(); /* 0 lines, or no metadata capability, withdraws it */
  else if (cap->cap == CAP_EVILNET_RELOCATE)
    available = feature_bool(FEAT_RENAME);   /* RENAME_CONSENT is RENAME's sub-flag */
#ifdef USE_SSL
  else if (cap->cap == CAP_STS)
    min_version = CAP_VERSION_302;
#endif

  return cap_offered(cap->flags, !cap->feat || feature_bool(cap->feat),
                     available, min_version, version);
}

/** CAP DEL is about to tell \a cptr that \a cap is gone: the client no
 * longer has it ("servers MUST cancel any capability-specific behavior
 * for a client after sending the CAP DEL message to the client"), as if
 * it had sent CAP REQ -cap -- unless CAP LS still offers it to that
 * client.  Its next CAP REQ for it is judged by what
 * CAP LS offers then. */
static void
cap_take_away(struct Client *cptr, const struct capabilities *cap)
{
  struct CapSet before = *cli_active_own(cptr);

  if (!HasCap(cptr, cap->cap) && !CapOwnHas(cptr, cap->cap))
    return;
  /* Not one the client can still have: cap-notify at CAP 302 with its
   * feature off, or sasl announced gone while another tier keeps it
   * offered (a DEL and a NEW follow each other there). */
  if (cap_offered_to(cptr, cap))
    return;
  CapClr(cli_capab(cptr), cap->cap);
  CapClr(cli_active_own(cptr), cap->cap);
  if (MetadataAwareCap(cap->cap))
    metadata_sub_free(cptr);
  cap_dependents_drop(cptr, &before, cli_active_own(cptr));
  bounce_recompute_session_caps(cptr);
  bounce_emit_alias_caps(cptr);
}

/** cap_offered_at() for \a sptr's CAP version. */
static int
cap_offered_to(struct Client *sptr, const struct capabilities *cap)
{
  return cap_offered_at(cap, cli_capab_version(sptr));
}

/** Whether a CAP NEW (\a available) or CAP DEL of \a cap is not for
 * \a cptr, because it would say what CAP LS does not say to that client:
 * a NEW of a capability CAP LS does not offer it, or a DEL of one CAP LS
 * still offers it (sasl announced gone while another tier keeps it up).
 * cap-notify is offered to a CAP 302 client whatever CAP_cap_notify
 * says, so switching that feature tells such a client nothing. */
static int
cap_change_untold(struct Client *cptr, const struct capabilities *cap,
                  int available)
{
  if (cap->cap == CAP_CAPNOTIFY && cli_capab_version(cptr) >= CAP_VERSION_302)
    return 1;
  return available ? !cap_offered_to(cptr, cap) : cap_offered_to(cptr, cap);
}

/** The value CAP NEW gives \a cap, as CAP LS 302 spells it now: sasl's
 * mechanism list as a registered client sees it -- only registered clients
 * are sent CAP NEW (cap_sasl_mechanisms_registered()) -- and
 * draft/webpush's vapid=<key>
 * (get_vapid_pubkey()), whatever the caller had at hand; any other
 * capability keeps \a value.  NULL or "" for none.  The webpush value is
 * in a static buffer, good until the next call. */
static const char *
cap_new_value(const struct capabilities *cap, const char *value)
{
  static char webpush_val[sizeof("vapid=") + VAPID_KEY_LEN];

  if (cap->cap == CAP_SASL)
    return cap_sasl_mechanisms_registered();
  if (cap->cap == CAP_DRAFT_WEBPUSH) {
    const char *vapid = get_vapid_pubkey();

    if (!vapid)
      return NULL;
    ircd_snprintf(0, webpush_val, sizeof(webpush_val), "vapid=%s", vapid);
    return webpush_val;
  }
  return value;
}

#define CAP_REPLY_LINES 16

/** Send a CAP reply listing capabilities (send_caplist()).
 * @param[in] narrow Leave out the vendor and draft capabilities from an
 * LS (cap_ls_left_out()).
 * @return 0, or -1 when nothing was sent because an LS for a client
 * that must get one line did not fit on it: send it again narrow.
 */
static int
send_caplist_lines(struct Client *sptr, const struct CapSet *set,
                   const struct CapSet *rem, const char *subcmd, int narrow)
{
  char capbuf[BUFSIZE] = "", pfx[16], valbuf[128];
  static char lines[CAP_REPLY_LINES][BUFSIZE];
  int nlines = 0;
  struct MsgBuf *mb;
  int i, loc, len, flags, pfx_len, val_len;
  int cap_version = cli_capab_version(sptr);
  int is_ls = (ircd_strcmp(subcmd, "LS") == 0);
  int ls_or_list = is_ls || (ircd_strcmp(subcmd, "LIST") == 0);
  /* A client older than CAP 302 gets one LS or LIST line, with no room
   * kept for the "* " marker it never sees (cap_line.h). */
  int multiline = cap_reply_multiline(cap_version, ls_or_list);
  int reserve = cap_line_reserve(cap_version, ls_or_list);

  /* set up the buffer for the final LS message... */
  mb = msgq_make(sptr, "%:#C " MSG_CAP " %s %s :", &me,
                 BadPtr(cli_name(sptr)) ? "*" : cli_name(sptr), subcmd);

  for (i = 0, loc = 0; i < CAPAB_LIST_LEN; i++) {
    flags = capab_list[i].flags;
    /* This is a little bit subtle, but just involves applying de
     * Morgan's laws to the obvious check: We must display the
     * capability if (and only if) it is set in \a rem or \a set, or
     * if both are null and the capability is hidden.
     */
    if (!(rem && CapHas(rem, capab_list[i].cap))
        && !(set && CapHas(set, capab_list[i].cap))
        && (rem || set || !cap_offered_to(sptr, &capab_list[i])))
      continue;


    /* An LS that must fit one line and did not: the vendor and draft
     * capabilities are left out (cap_line.h). */
    if (is_ls && cap_ls_left_out(capab_list[i].name, narrow))
      continue;

    if (!(rem && CapHas(rem, capab_list[i].cap)))   /* LS, ACK: told */
      CapSet(&cap_announced, capab_list[i].cap);

    /* Build the prefix (space separator and any modifiers needed). */
    pfx_len = 0;
    if (loc)
      pfx[pfx_len++] = ' ';
    if (rem && CapHas(rem, capab_list[i].cap))
        pfx[pfx_len++] = '-';
    else {
      if (flags & CAPFL_PROTO)
        pfx[pfx_len++] = '~';
      if (flags & CAPFL_STICKY)
        pfx[pfx_len++] = '=';
    }
    pfx[pfx_len] = '\0';

    /* Build value string for CAP 302+ */
    valbuf[0] = '\0';
    val_len = 0;
    if (is_ls && cap_version >= 302) {
      /* For SASL, use effective mechanism list (dynamic or default fallback) */
      if (capab_list[i].cap == CAP_SASL) {
        const char *mechs = cap_sasl_mechanisms_to(sptr);
        if (mechs)
          val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=%s", mechs);
      } else if (capab_list[i].cap == CAP_DRAFT_MULTILINE) {
        /* Build dynamic multiline value from features */
        val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=max-bytes=%d,max-lines=%d",
                                feature_int(FEAT_MULTILINE_MAX_BYTES),
                                feature_int(FEAT_MULTILINE_MAX_LINES));
      } else if (capab_list[i].cap == CAP_DRAFT_WEBPUSH) {
        /* Show VAPID key if available from services */
        const char *vapid = get_vapid_pubkey();
        if (vapid)
          val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=vapid=%s", vapid);
      } else if (capab_list[i].cap == CAP_DRAFT_CHATHISTORY) {
        /* NON-SPEC VALUE, kept deliberately (audit 2026-09-06 #29, checked
         * against goguma's source): goguma reads this as its page size --
         * `max = caps.chatHistory; if (max == 0) max = 1000` -- and stops
         * paging a target's backlog when a page comes back SHORTER than
         * max.  A bare cap therefore means max = 1000 against our clamp of
         * CHATHISTORY_MAX rows: every full page looks short and goguma
         * fetches ONE page per target.  Bare integer; the limit is also
         * ISUPPORT CHATHISTORY=<n>.  Document any change in
         * FEATURE_FLAGS_CONFIG.md. */
        val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=%d",
                                feature_int(FEAT_CHATHISTORY_MAX));
#ifdef USE_SSL
      } else if (capab_list[i].cap == CAP_STS) {
        /* STS value depends on whether connection is secure or not */
        if (IsSSL(sptr)) {
          /* Secure connection: advertise duration (and optional preload) */
          int duration = feature_int(FEAT_STS_DURATION);
          if (feature_bool(FEAT_STS_PRELOAD)) {
            val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=duration=%d,preload", duration);
          } else {
            val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=duration=%d", duration);
          }
        } else {
          /* Insecure connection: advertise secure port to upgrade to */
          int port = feature_int(FEAT_STS_PORT);
          val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=port=%d", port);
        }
#endif
      } else if (capab_list[i].value) {
        val_len = ircd_snprintf(0, valbuf, sizeof(valbuf), "=%s", capab_list[i].value);
      }
    }

    len = capab_list[i].namelen + pfx_len + val_len; /* how much we'd add... */
    if (msgq_bufleft(mb) < loc + len + reserve) { /* would add too much; must flush */
      if (!multiline) {
        /* One line only: an LS is sent again without the vendor and
         * draft capabilities; past that (or for a LIST), the line ends
         * with the last capability that fits. */
        if (is_ls && !narrow) {
          msgq_clean(mb);
          return -1;
        }
        Debug((DEBUG_INFO, "CAP %s for %s: list cut to one line at %s",
               subcmd, cli_name(sptr), capab_list[i].name));
        break;
      }
      /* A 302 client's LS or LIST line is marked "* " to continue */
      if (nlines == CAP_REPLY_LINES - 1) {   /* cannot happen with today's list */
        cap_reply(sptr, lines, nlines);
        nlines = 0;
      }
      ircd_snprintf(0, lines[nlines++], BUFSIZE, MSG_CAP " %s %s %s:%s",
                    BadPtr(cli_name(sptr)) ? "*" : cli_name(sptr), subcmd,
                    reserve ? "* " : "", capbuf);
      capbuf[(loc = 0)] = '\0'; /* re-terminate the buffer... */
    }

    /* A line just flushed: this capability starts the next one, without
     * the separator built while it was still going to follow another. */
    loc += ircd_snprintf(0, capbuf + loc, sizeof(capbuf) - loc, "%s%s%s",
                         (!loc && pfx[0] == ' ') ? pfx + 1 : pfx,
                         capab_list[i].name, valbuf);
  }

  msgq_clean(mb); /* the buffer only measured the room per line */
  ircd_snprintf(0, lines[nlines++], BUFSIZE, MSG_CAP " %s %s :%s",
                BadPtr(cli_name(sptr)) ? "*" : cli_name(sptr), subcmd, capbuf);
  cap_reply(sptr, lines, nlines);   /* labeled: one line or one batch */

  return 0;
}

/** Send a CAP \a subcmd list of capabilities to \a sptr.  A 302
 * client's LS or LIST may take several lines, each before the last with
 * an added "*" parameter before its capability list; any other client's
 * LS or LIST is one line (cap_line.h).  Other replies split unmarked.
 * @param[in] sptr Client receiving capability list.
 * @param[in] set Capabilities to show as set (with ack and sticky modifiers).
 * @param[in] rem Capabalities to show as removed (with no other modifier).
 * @param[in] subcmd Name of capability subcommand.
 * @return Zero.
 */
static int
send_caplist(struct Client *sptr, const struct CapSet *set,
             const struct CapSet *rem, const char *subcmd)
{
  if (send_caplist_lines(sptr, set, rem, subcmd, 0) < 0)
    send_caplist_lines(sptr, set, rem, subcmd, 1);
  return 0; /* convenience return */
}

static int
cap_ls(struct Client *sptr, const char *caplist)
{
  if (IsUnknown(sptr) && cli_auth(sptr)) /* registration hasn't completed; suspend it... */
    auth_cap_start(cli_auth(sptr));

  /* The CAP version: the highest this connection ever sent.  A client that
   * sent CAP LS 302 stays a 302 client for the life of the connection (the
   * capability-negotiation spec); a later CAP LS with no version or a lower
   * one does not make it an older client again. */
  cli_capab_version(sptr) = cap_version_after_ls(cli_capab_version(sptr),
                                                 caplist);

  return send_caplist(sptr, 0, 0, "LS"); /* send list of capabilities */
}

static int
cap_req(struct Client *sptr, const char *caplist)
{
  const char *cl = caplist;
  struct capabilities *cap;
  struct CapSet set, rem;
  struct CapSet cs = *cli_capab(sptr); /* capability set */
  struct CapSet as = *cli_active_own(sptr); /* active set (per-connection, not union) */
  int neg;

  if (IsUnknown(sptr) && cli_auth(sptr)) /* registration hasn't completed; suspend it... */
    auth_cap_start(cli_auth(sptr));

  memset(&set, 0, sizeof(set));
  memset(&rem, 0, sizeof(rem));
  while (cl) { /* walk through the capabilities list... */
    if (!(cap = find_cap(&cl, &neg)) /* look up capability... */
        || cap_req_refused(cap->flags, neg, /* prohibited, not offered, sticky? */
                           neg || CapHas(cli_capab(sptr), cap->cap)
                           || cap_offered_to(sptr, cap))
        || (neg && cap_kept_on(cap->cap, cli_capab_version(sptr)))) {
      static char nak[1][BUFSIZE];
      ircd_snprintf(0, nak[0], BUFSIZE, MSG_CAP " %s NAK :%s",
                    BadPtr(cli_name(sptr)) ? "*" : cli_name(sptr), caplist);
      cap_reply(sptr, nak, 1);
      return 0; /* can't complete requested op... */
    }

    if (neg) { /* set or clear the capability... */
      CapSet(&rem, cap->cap);
      CapClr(&set, cap->cap);
      CapClr(&cs, cap->cap);
      if (!(cap->flags & CAPFL_PROTO))
        CapClr(&as, cap->cap);
    } else {
      CapClr(&rem, cap->cap);
      CapSet(&set, cap->cap);
      CapSet(&cs, cap->cap);
      if (!(cap->flags & CAPFL_PROTO))
        CapSet(&as, cap->cap);
    }
  }

  /* Notify client of accepted changes and copy over results. */
  cap_dependents_drop(sptr, cli_active_own(sptr), &as);   /* before the ACK */
  /* What starts a SASL exchange on most clients: the ACK of sasl. */
  if (MyConnect(sptr) && (CapHas(&set, CAP_SASL) || CapHas(&rem, CAP_SASL)))
    log_write(LS_USER, L_INFO, 0, "SASL: fd %d (%s, %s) CAP REQ %ssasl, "
              "ACK (it was %son)", cli_fd(sptr),
              cli_name(sptr)[0] ? cli_name(sptr) : "*",
              IsUnknown(sptr) ? "unregistered" : "registered",
              CapHas(&rem, CAP_SASL) ? "-" : "",
              CapHas(cli_active_own(sptr), CAP_SASL) ? "" : "not ");
  send_caplist(sptr, &set, &rem, "ACK");
  *cli_capab(sptr) = cs;
  *cli_active_own(sptr) = as;
  /* A client that removes draft/metadata-2 or batch is no longer
   * metadata-aware (MetadataAware()): its subscription list goes, as
   * cap_ack() and cap_clear() drop it ("If a client removes this
   * capability or the batch capability from themselves, servers MUST
   * clear that client's subscription list", draft/metadata-3, PR #613).
   * This, the common path, used to keep it. */
  if (MetadataCapIn(&rem) || CapHas(&rem, CAP_BATCH))
    metadata_sub_free(sptr);
  bounce_recompute_session_caps(sptr);
  bounce_emit_alias_caps(sptr);

  return 0;
}

static int
cap_ack(struct Client *sptr, const char *caplist)
{
  const char *cl = caplist;
  struct capabilities *cap;
  int neg;
  struct CapSet before = *cli_active_own(sptr);

  /* Coming from the client, this generally indicates that the client
   * is using a new backwards-incompatible protocol feature.  As such,
   * it does not require further response from the server.
   */
  while (cl) { /* walk through the capabilities list... */
    if (!(cap = find_cap(&cl, &neg)) || /* look up capability... */
        (neg ? HasCap(sptr, cap->cap) : !HasCap(sptr, cap->cap))) /* uh... */
      continue;

    if (neg) { /* set or clear the active capability... */
      if ((cap->flags & CAPFL_STICKY)
          || cap_kept_on(cap->cap, cli_capab_version(sptr)))
        continue; /* but don't clear sticky capabilities */
      CapClr(cli_active_own(sptr), cap->cap);

      /* Clean up metadata subscriptions when metadata-2 is disabled, or
       * batch, without which the client is not metadata-aware
       * (MetadataAware()): "If a client removes this capability or the
       * batch capability from themselves, servers MUST clear that client's
       * subscription list" (draft/metadata-3, PR #613). */
      if (MetadataAwareCap(cap->cap)) {
        metadata_sub_free(sptr);
      }
    } else {
      if (cap->flags & CAPFL_PROHIBIT)
        continue; /* and don't set prohibited ones */
      CapSet(cli_active_own(sptr), cap->cap);
    }
  }

  cap_dependents_drop(sptr, &before, cli_active_own(sptr));
  bounce_recompute_session_caps(sptr);
  bounce_emit_alias_caps(sptr);
  return 0;
}

static int
cap_clear(struct Client *sptr, const char *caplist)
{
  struct CapSet cleared;
  struct capabilities *cap;
  unsigned int ii;
  struct CapSet before = *cli_active_own(sptr);

  /* XXX: If we ever add a capab list sorted by capab value, it would
   * be good cache-wise to use it here. */
  memset(&cleared, 0, sizeof(cleared));
  for (ii = 0; ii < CAPAB_LIST_LEN; ++ii) {
    cap = &capab_list[ii];
    /* Only clear active non-sticky capabilities. */
    if (!HasCap(sptr, cap->cap) || (cap->flags & CAPFL_STICKY)
        || cap_kept_on(cap->cap, cli_capab_version(sptr)))
      continue;
    CapSet(&cleared, cap->cap);
    CapClr(cli_capab(sptr), cap->cap);
    if (!(cap->flags & CAPFL_PROTO))
      CapClr(cli_active_own(sptr), cap->cap);

    /* Clean up metadata subscriptions when metadata-2 or batch is
     * cleared (as for CAP REQ -cap, above) */
    if (MetadataAwareCap(cap->cap)) {
      metadata_sub_free(sptr);
    }
  }
  cap_dependents_drop(sptr, &before, cli_active_own(sptr));   /* before the ACK */
  send_caplist(sptr, 0, &cleared, "ACK");
  bounce_recompute_session_caps(sptr);
  bounce_emit_alias_caps(sptr);

  return 0;
}

static int
cap_end(struct Client *sptr, const char *caplist)
{
  if (!IsUnknown(sptr)) /* registration has completed... */
    return 0; /* so just ignore the message... */

  /* A metadata batch taken before registration (mr_batch()) ends before
   * CAP END: one still open here fails as a whole, nothing of it applied
   * (the specification, "Errors"), charged by size, its later lines dead
   * (md_batch_stopped()).  Before the auth request hears of CAP END, which
   * may complete registration at once. */
  if (metadata_batch_ref(sptr)[0])
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_INVALID", NULL,
                        "Metadata batch still open at CAP END");

  if (!cli_auth(sptr)) /* registration is already under way */
    return 0;

  return auth_cap_done(cli_auth(sptr));
}

static int
cap_list(struct Client *sptr, const char *caplist)
{
  /* Send the list of the client's capabilities */
  return send_caplist(sptr, cli_capab(sptr), 0, "LIST");
}

static struct subcmd {
  char *cmd;
  int (*proc)(struct Client *sptr, const char *caplist);
} cmdlist[] = {
  { "ACK",   cap_ack   },
  { "CLEAR", cap_clear },
  { "END",   cap_end   },
  { "LIST",  cap_list  },
  { "LS",    cap_ls    },
  { "NAK",   0         },
  { "REQ",   cap_req   }
};

static int
subcmd_search(const void *cmd, const void *elem)
{
  return ircd_strcmp(cmd, ((const struct subcmd *)elem)->cmd);
}

/** Handle a capability request or response from a client.
 * @param[in] cptr Client that sent us the message.
 * @param[in] sptr Original source of message.
 * @param[in] parc Number of arguments.
 * @param[in] parv Argument vector.
 * @see \ref m_functions
 */
int
m_cap(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  char *subcmd, *caplist = 0;
  struct subcmd *cmd;

  if (parc < 2) /* a subcommand is required */
    return 0;
  subcmd = parv[1];
  if (parc > 2) /* a capability list was provided */
    caplist = parv[2];

  /* find the subcommand handler */
  if (!(cmd = (struct subcmd *)bsearch(subcmd, cmdlist,
      sizeof(cmdlist) / sizeof(struct subcmd),
      sizeof(struct subcmd),
      subcmd_search)))
    return send_reply(sptr, ERR_UNKNOWNCAPCMD, subcmd);

  /* then execute it... */
  return cmd->proc ? (cmd->proc)(sptr, caplist) : 0;
}

void client_check_caps(struct Client *client, struct Client *replyto)
{
  char outbuf[BUFSIZE];
  int i = 0;
  static char capbufp[BUFSIZE] = "";

  memset(&capbufp, 0, BUFSIZE);

  for (i = 0; i < CAPAB_LIST_LEN; i++) {
    if (CapActive(client, capab_list[i].cap)) {
      if (strlen(capbufp) + capab_list[i].namelen + 4 > 70) {
        ircd_snprintf(0, outbuf, sizeof(outbuf), "   Capabilities:: %s", capbufp);
        send_reply(replyto, RPL_DATASTR, outbuf);
        memset(&capbufp, 0, BUFSIZE);
      }

      strcat(capbufp, capab_list[i].name);
      strcat(capbufp, " ");
    }
  }

  if (strlen(capbufp) > 0) {
    ircd_snprintf(0, outbuf, sizeof(outbuf), "   Capabilities:: %s", capbufp);
    send_reply(replyto, RPL_DATASTR, outbuf);
  }
}
