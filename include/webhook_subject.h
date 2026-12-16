/*
 * IRC - Internet Relay Chat, include/webhook_subject.h
 *
 * What a Keycloak USER admin event asks of the ircd, decided from the
 * event alone.  Keycloak names the subject of delete, disable and
 * password-reset events only by uuid (resourcePath "users/<uuid>"); the
 * compact form of that uuid is the Keycloak id every logged-in client and
 * positive-cache entry carries (step 5), so the ircd resolves the subject
 * itself.  Pure: no ircd headers, unit tested against real payloads.
 */
#ifndef INCLUDED_webhook_subject_h
#define INCLUDED_webhook_subject_h

#include "account_id.h"
#include "webhook_eventlog.h"   /* the WH_RELAY_* kind letters */
#include "webhook_listener.h"

enum WebhookSubjectKind {
  WH_SUBJECT_NONE = 0,        /**< nothing for the ircd to do */
  WH_SUBJECT_DELETE,          /**< USER/DELETE */
  WH_SUBJECT_DISABLE,         /**< USER/UPDATE whose representation carries enabled:false */
  WH_SUBJECT_ENABLE,          /**< USER/UPDATE carrying enabled:true (log only) */
  WH_SUBJECT_PASSWORD_RESET,  /**< USER/ACTION users/<uuid>/reset-password */
  WH_SUBJECT_CREDENTIAL_REMOVED, /**< users/<uuid>/credentials/<id>, DELETE or ACTION: a credential is gone */
  WH_SUBJECT_LOGOUT           /**< USER/ACTION users/<uuid>/logout (log only) */
};

struct WebhookSubject {
  enum WebhookSubjectKind kind;
  /** Compact Keycloak id of resourcePath's uuid; "" when the event has none or it is malformed. */
  char kc_id[ACCOUNT_ID_LEN + 1];
  /** The subject's own name when the payload carries one (root-level, or a
   * full representation); NULL otherwise.  Never the acting admin. */
  const char *username;
};

/** Decide what ev asks for.  out is always filled (kind NONE when there is
 * nothing to do, including a subject nobody can name).  Only the bare path
 * "users/<uuid>" (or no path at all, a synthetic name-carrying event) is
 * the user; a DELETE or UPDATE on a sub-resource of the user (a federated
 * identity link, a consent, a group) is nothing to do, and a credential
 * removal is a cache purge.
 * @return 1 when out->kind != WH_SUBJECT_NONE. */
/** Whether @a u can travel on the P10 wire as one token, be one name of
 * a relay's comma list and match a cache entry (no byte at or below
 * space, no colon, no comma, no DEL, at most 32 bytes): anything else is
 * not a name, and is neither relayed nor matched. */
extern int webhook_username_usable(const char *u);
extern int webhook_subject_resolve(const struct kc_webhook_event *ev,
                                   struct WebhookSubject *out);

/** A short lower-case name for logs ("delete", "disable", ...). */
extern const char *webhook_subject_kind_name(enum WebhookSubjectKind kind);

/** The kind letter a CI relay carries for a subject kind (webhook plan 4),
 * 0 for the kinds that are log-only here and are not relayed. */
extern char webhook_relay_kind_for(enum WebhookSubjectKind kind);
/** The subject kind a relay's letter stands for; WH_SUBJECT_NONE for a
 * purge-only line ('P') or anything unknown. */
extern enum WebhookSubjectKind webhook_subject_kind_for_relay(char kind);

/** Whether the ircd does anything with @a ev beyond noting it: a credential
 * event, or a USER event whose subject kind is relayed (a delete, a
 * disable or enable, an admin reset, a removed credential).  Everything
 * else -- a login or logout, a token refresh, a created or edited user,
 * an admin logout, a group -- is not acted on.  The webhook listener asks
 * this before it keeps an event's id against replay (the acts_on of
 * struct kc_webhook_config): an event this is 0 for takes no place in the
 * replay store and never reaches the handler, so the handler
 * (sasl_webhook.c) must act on nothing this is 0 for. */
extern int webhook_event_acted_on(const struct kc_webhook_event *ev);

/** The subject of a credential event (the SPI's user events for a changed
 * or removed credential: a root userId, and a username on a change only):
 * its user id in compact form, and its name when that can stand in the
 * name slot of the CI relay.  That slot is a comma list of account names,
 * so a name that cannot be one name of it (webhook_name_is_listable(): a
 * comma, a colon, a space or control byte, longer than an account name
 * can be) is left out: out->username is NULL, and the event is applied
 * and relayed by its id alone (CI * <id> <event> P), which every server
 * purges by.  out->kind is not used.
 * @return 1 when @a out names the user (an id, a name, or both), 0 when
 * neither: then there is nobody to purge. */
extern int webhook_credential_subject(const struct kc_webhook_event *ev,
                                      struct WebhookSubject *out);

#endif /* INCLUDED_webhook_subject_h */
