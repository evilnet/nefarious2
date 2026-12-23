/*
 * IRC - Internet Relay Chat, ircd/test/sasl_conf_cmocka.c
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 */
/** @file
 * @brief The Keycloak {} and Webhook {} blocks across rehashes: the REAL
 * sasl_conf.o drives the REAL kc_keycloak.o, whose HTTP requests the test
 * records.  What matters is which Keycloak is asked, as which client, after
 * a rehash.  The local tier (sasl_auth.c), the webhook listener and the
 * features are stubs.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <cmocka.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kc/kc.h>
#include <kc/kc_http.h>
#include <kc/kc_keycloak.h>

#include "ircd_features.h"
#include "ircd_log.h"
#include "sasl_conf.h"
#include "webhook_listener.h"

/* ---- libkc's surroundings ---- */

const struct kc_log_ops *kc_get_log_ops(void) { return NULL; }
const struct kc_event_ops *kc_get_event_ops(void) { return NULL; }

static int n_requests;
static char last_url[512], last_body[512];
static kc_http_callback last_cb;
static void *last_data;
int kc_http_request(const struct kc_http_request *req, kc_http_callback cb,
                    void *data)
{
  n_requests++;
  snprintf(last_url, sizeof(last_url), "%s", req->url);
  snprintf(last_body, sizeof(last_body), "%s", req->body ? req->body : "");
  last_cb = cb;
  last_data = data;
  return 0;
}

/* ---- The ircd ---- */

int log_inassert;

static int sasl_local_on;
int feature_bool(enum Feature f) { return f == FEAT_SASL_LOCAL && sasl_local_on; }
int feature_int(enum Feature f) { return 0; }
const char *feature_str(enum Feature f) { return ""; }
int feature_set(struct Client *from, const char *const *fields, int count)
{ return 0; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}

/* The local tier, in the order it is called. */
static char calls[256];
static void token_cb(int result, const struct kc_access_token *token,
                     void *data) {}
static int started;
static char secret_read[64];        /* as sasl_auth.c reads the feature */
int sasl_local_started(void) { return started; }
int sasl_local_init(void)
{
  if (!secret_read[0]) {
    strcat(calls, "refused ");
    return -1;
  }
  strcat(calls, "init ");
  started = 1;
  return kc_token_ensure(token_cb, NULL);
}
void sasl_local_config_changing(void) { strcat(calls, "changing "); }
void sasl_health_check(void)
{
  strcat(calls, "check ");
  if (started)
    (void)kc_token_ensure(token_cb, NULL);
}

static int wh_inits;
static char wh_realm[64];
int sasl_webhook_init(const struct kc_webhook_config *cfg)
{
  wh_inits++;
  snprintf(wh_realm, sizeof(wh_realm), "%s",
           cfg->realm_name ? cfg->realm_name : "(none)");
  return 0;
}
void sasl_webhook_shutdown(void) {}
void kc_webhook_set_secret(const char *secret) {}

/* ---- One reading of the configuration ---- */

static void read_conf(const char *url, const char *realm, const char *client,
                      const char *secret, const char *webhook_realm)
{
  calls[0] = '\0';
  n_requests = wh_inits = 0;
  sasl_conf_reset_pending();
  if (url) {
    sasl_conf_keycloak_begin();
    sasl_conf_keycloak_set_url(url);
    sasl_conf_keycloak_set_realm(realm);
    sasl_conf_keycloak_set_client_id(client);
    sasl_conf_keycloak_set_client_secret(secret);
    snprintf(secret_read, sizeof(secret_read), "%s", secret);
  }
  sasl_conf_webhook_begin();
  sasl_conf_webhook_set_port(8081);
  sasl_conf_webhook_set_secret("hook");
  if (webhook_realm)
    sasl_conf_webhook_set_realm(webhook_realm);
  sasl_conf_apply();
}

/** The last request is a token request to \a url as \a client with
 * \a secret. */
static void assert_asked(const char *url, const char *client,
                         const char *secret)
{
  char want[128];

  assert_int_equal(n_requests, 1);
  assert_string_equal(last_url, url);
  snprintf(want, sizeof(want), "client_id=%s", client);
  assert_non_null(strstr(last_body, want));
  snprintf(want, sizeof(want), "client_secret=%s", secret);
  assert_non_null(strstr(last_body, want));
}

#define TOKEN_AT(host, realm) \
  "https://" host "/realms/" realm "/protocol/openid-connect/token"

/** Booted with SASL_LOCAL off and no client secret: the local tier starts at
 * the rehash that first has both, with or without a changed Keycloak
 * setting, and once. */
static void rehash_starts_a_tier_boot_could_not(void **state)
{
  read_conf("https://old.test", "one", "ircd", "", NULL);
  sasl_conf_boot_apply();
  assert_string_equal(calls, "");

  sasl_local_on = 1;                       /* on, but no secret */
  read_conf("https://old.test", "one", "ircd", "", NULL);
  assert_string_equal(calls, "refused ");
  assert_int_equal(n_requests, 0);

  read_conf("https://old.test", "one", "ircd", "s0", NULL);
  assert_string_equal(calls, "changing check init ");
  assert_asked(TOKEN_AT("old.test", "one"), "ircd", "s0");

  /* The other way in: the settings were good, the feature comes on. */
  started = sasl_local_on = 0;
  read_conf("https://old.test", "one", "ircd", "s0", NULL);
  assert_string_equal(calls, "");
  sasl_local_on = 1;
  read_conf("https://new.test", "", "ircd", "s0", NULL);
  assert_string_equal(calls, "");      /* incomplete: not on the old one */
  assert_int_equal(n_requests, 0);
  read_conf(NULL, NULL, NULL, NULL, NULL);
  assert_string_equal(calls, "");
  read_conf("https://old.test", "one", "ircd", "s0", NULL);
  assert_string_equal(calls, "init ");
}

/** Then rehashes: each changed setting is in use after the rehash
 * that changed it, and one that changes nothing leaves all alone. */
static void rehash_applies_changed_keycloak_settings(void **state)
{
  read_conf("https://old.test", "one", "ircd", "s1", NULL);
  assert_asked(TOKEN_AT("old.test", "one"), "ircd", "s1");
  assert_string_equal(wh_realm, "one");

  /* Nothing changed. */
  read_conf("https://old.test", "one", "ircd", "s1", NULL);
  assert_string_equal(calls, "");
  assert_int_equal(n_requests, 0);
  assert_int_equal(wh_inits, 0);

  /* Each of the four. */
  read_conf("https://new.test", "one", "ircd", "s1", NULL);
  assert_string_equal(calls, "changing check ");
  assert_asked(TOKEN_AT("new.test", "one"), "ircd", "s1");
  assert_int_equal(wh_inits, 0);
  read_conf("https://new.test", "one", "ircd", "s2", NULL);
  assert_asked(TOKEN_AT("new.test", "one"), "ircd", "s2");
  read_conf("https://new.test", "one", "ircd2", "s2", NULL);
  assert_asked(TOKEN_AT("new.test", "one"), "ircd2", "s2");
  assert_int_equal(wh_inits, 0);

  /* The realm: the webhook listener that names none follows it. */
  read_conf("https://new.test", "two", "ircd2", "s2", NULL);
  assert_asked(TOKEN_AT("new.test", "two"), "ircd2", "s2");
  assert_int_equal(wh_inits, 1);
  assert_string_equal(wh_realm, "two");
}

/** A rehash whose configuration has no Keycloak block leaves the Keycloak in
 * use alone, and the webhook listener goes on refusing other realms. */
static void rehash_without_the_block_keeps_the_one_in_use(void **state)
{
  read_conf(NULL, NULL, NULL, NULL, NULL);
  assert_string_equal(calls, "");
  assert_int_equal(n_requests, 0);
  assert_int_equal(wh_inits, 0);
  assert_string_equal(wh_realm, "two");
}

/** A listener with a realm of its own keeps it when Keycloak's changes. */
static void a_listener_with_its_own_realm_keeps_it(void **state)
{
  read_conf("https://new.test", "two", "ircd2", "s2", "hooks");
  assert_int_equal(wh_inits, 1);
  assert_string_equal(wh_realm, "hooks");
  read_conf("https://new.test", "three", "ircd2", "s2", "hooks");
  assert_asked(TOKEN_AT("new.test", "three"), "ircd2", "s2");
  assert_int_equal(wh_inits, 0);
  assert_string_equal(wh_realm, "hooks");
}

/* The cases follow one another: the settings in use are the file's own. */
int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(rehash_starts_a_tier_boot_could_not),
    cmocka_unit_test(rehash_applies_changed_keycloak_settings),
    cmocka_unit_test(rehash_without_the_block_keeps_the_one_in_use),
    cmocka_unit_test(a_listener_with_its_own_realm_keeps_it),
  };
  int rc = cmocka_run_group_tests(tests, NULL, NULL);

  kc_keycloak_shutdown();
  return rc;
}
