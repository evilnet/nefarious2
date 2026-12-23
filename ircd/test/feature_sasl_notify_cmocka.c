/*
 * feature_sasl_notify_cmocka.c - each setting that changes what CAP LS
 * says of sasl has its notifier in the feature table
 *
 * A /SET (or /RESET) of CAP_sasl, SASL_LOCAL, SASL_LOCAL_MECHANISMS,
 * SASL_LOCAL_MERGE, SASL_DEFAULT_MECHANISMS or SASL_SERVER changes the sasl
 * value or whether it is offered (m_cap.c), and cap-notify clients are told
 * the difference through the setting's notifier, which calls
 * sasl_setting_changed() with the setting's name (sasl_mechs.c; what it
 * tells is sasl_mechs_cmocka's).  Dropping one of those notifiers from the
 * table would leave clients untold until some later event: this suite sets
 * each through the REAL feature_set() and checks the call.
 *
 * ircd_features.c is included, so the test reads its table; the
 * notifiers of every other feature (and what feature_set() reports to an
 * oper) are stubbed below, never called here.
 *
 * The same table, read for web push:
 *  - evilnet.github.io/webpush-manage is offered while CAP_draft_webpush
 *    and its own switch CAP_evilnet_webpush_manage are both on: switching
 *    either sends cap-notify clients one CAP NEW or DEL of it when that
 *    changes whether it is offered, after draft/webpush's own, and
 *    nothing otherwise.  send_cap_notify() is recorded.
 *  - WEBPUSH_EXPIRE is 0 (never) unless it is configured: a server that
 *    sets nothing sweeps no subscription.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../ircd_features.c"

/* ------------------------------------------------------------------ */
/* What the code under test calls                                      */
/* ------------------------------------------------------------------ */

static int changed_calls;
static char changed_name[64];

void sasl_setting_changed(const char *name)
{
  changed_calls++;
  ircd_strncpy(changed_name, name, sizeof(changed_name));
}

/* ------------------------------------------------------------------ */
/* The rest of the ircd the feature table names (never called here)    */
/* ------------------------------------------------------------------ */

struct Client me;
int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}
int send_reply(struct Client *to, int reply, ...) { return 0; }
int need_more_params(struct Client *cptr, const char *cmd) { return 0; }
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...) {}
void add_isupport(const char *name) {}
static int relocate_token = -1;       /* RELOCATE's value; -1: not there */
void add_isupport_i(const char *name, int value)
{
  if (!strcmp(name, "RELOCATE"))
    relocate_token = value;
}
void add_isupport_s(const char *name, const char *value) {}
void del_isupport(const char *name)
{
  if (!strcmp(name, "RELOCATE"))
    relocate_token = -1;
}
void send_isupport_update(void) {}
int authtoken_service_count(void) { return 0; }
void bounce_dirty_persist_restart_timer(void) {}
void bounce_restore_crash_window_changed(void) {}
void cap_notify_begin_batch(void) {}
void cap_notify_flush(void) {}
void cap_set_value(enum Capab cap, const char *value) {}
/* CAP NEW (+) and DEL (-) as sent, in order: "+draft/webpush ...". */
static char cap_notes[512];
void send_cap_notify(const char *capname, int available, const char *value)
{
  size_t n = strlen(cap_notes);

  snprintf(cap_notes + n, sizeof(cap_notes) - n, "%s%c%s", n ? " " : "",
           available ? '+' : '-', capname);
}
void chathistory_coverage_changed(void) {}
void chathistory_update_retention_isupport(int announce) {}
void compress_set_level(int level) {}
void compress_set_threshold(size_t threshold) {}
void feature_notify_accountreg_capvalue(void) {}
void feature_notify_cap_accountreg(void) {}
void feature_notify_metadata_capvalue(void) {}
void geoip_handle_enable(void) {}
void geoip_handle_file(void) {}
void geoip_handle_ipv6_file(void) {}
void geoip_handle_mmdb_file(void) {}
void gitsync_restart_timer(void) {}
void gitsync_start_timer(void) {}
void gitsync_stop_timer(void) {}
void gitsync_stop_sync(void) {}
void history_purge_restart_timer(void) {}
void history_recv_recheck_all(void) {}
void history_trim_kick(void) {}
void history_trim_slice_budget_changed(void) {}
void init_class(void) {}
void list_set_default(void) {}
int log_async_available(void) { return 0; }
char *log_canon(const char *subsys) { return NULL; }
int log_feature_mark(int flag) { return 0; }
void log_feature_report(struct Client *to, int flag) {}
void log_feature_unmark(void) {}
char *log_get_default(void) { return NULL; }
char *log_get_facility(const char *subsys) { return NULL; }
char *log_get_file(const char *subsys) { return NULL; }
char *log_get_level(const char *subsys) { return NULL; }
char *log_get_snomask(const char *subsys) { return NULL; }
int log_set_default(const char *facility) { return 0; }
int log_set_facility(const char *subsys, const char *facility) { return 0; }
int log_set_file(const char *subsys, const char *filename) { return 0; }
int log_set_level(const char *subsys, const char *level) { return 0; }
int log_set_snomask(const char *subsys, const char *facility) { return 0; }
int log_thread_muted(void) { return 0; }
void metadata_purge_restart_timer(void) {}
void motd_init(void) {}
int presence_account_store_ready(void) { return 0; }
void presence_backfill_now(void) {}
void sasl_health_restart_timer(void) {}
int thread_pool_workers(void) { return 0; }
int webpush_setup(void) { return 0; }
void whowas_realloc(void) {}
int md_batch_cap_value(char *buf, size_t buflen, int max_lines,
                       int max_bytes, int before_connect) { return 0; }
int random_seed_set(struct Client *from, const char *const *fields,
                    int count) { return 0; }
time_t stale_limit_clamp(long configured) { return configured; }

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** The settings that change what CAP LS says of sasl. */
static const char *const sasl_settings[] = {
  "CAP_sasl", "SASL_LOCAL", "SASL_LOCAL_MECHANISMS", "SASL_LOCAL_MERGE",
  "SASL_DEFAULT_MECHANISMS", "SASL_SERVER",
};

/** Change @a name's value through feature_set() (as /SET does): a
 * boolean to the other value, a string to one it does not have. */
static void set_other_value(const char *name)
{
  struct FeatureDesc *feat = feature_desc(NULL, name);
  const char *fields[2];

  assert_non_null(feat);
  fields[0] = name;
  if ((feat->flags & FEAT_MASK) == FEAT_BOOL)
    fields[1] = feat->v_int ? "FALSE" : "TRUE";
  else
    fields[1] = (feat->v_str && !strcmp(feat->v_str, "TEST1")) ? "TEST2"
                                                               : "TEST1";
  feature_set(NULL, fields, 2);
}

/** Each of them, changed: its notifier calls sasl_setting_changed() with
 * its name, once. */
static void each_sasl_setting_notifies(void **state)
{
  size_t i;
  (void)state;

  for (i = 0; i < sizeof(sasl_settings) / sizeof(sasl_settings[0]); i++) {
    changed_calls = 0;
    changed_name[0] = '\0';
    set_other_value(sasl_settings[i]);
    if (changed_calls != 1)
      fail_msg("%s: sasl_setting_changed() called %d times", sasl_settings[i],
               changed_calls);
    assert_string_equal(changed_name, sasl_settings[i]);
  }
}

/** Setting one to the value it has changes nothing and calls nothing. */
static void same_value_notifies_nothing(void **state)
{
  const char *fields[2] = { "SASL_LOCAL_MERGE", "TRUE" };
  (void)state;

  feature_set(NULL, fields, 2);
  changed_calls = 0;
  feature_set(NULL, fields, 2);
  assert_int_equal(changed_calls, 0);
}

/** A setting that does not change the sasl value (SASL_TIMEOUT) does not
 * call it. */
static void other_setting_notifies_nothing(void **state)
{
  const char *fields[2] = { "SASL_TIMEOUT", "17" };
  (void)state;

  changed_calls = 0;
  feature_set(NULL, fields, 2);
  assert_int_equal(changed_calls, 0);
}

/** Set boolean @a name to @a value through feature_set(), and return the
 * CAP NEW / DEL it sent. */
static const char *set_bool(const char *name, int value)
{
  const char *fields[2];

  fields[0] = name;
  fields[1] = value ? "TRUE" : "FALSE";
  cap_notes[0] = '\0';
  feature_set(NULL, fields, 2);
  return cap_notes;
}

/** evilnet.github.io/webpush-manage follows CAP_draft_webpush as well as
 * its own switch: one NEW or DEL when whether it is offered changes,
 * after draft/webpush's own, and nothing while it stays withdrawn. */
static void webpush_manage_follows_both_switches(void **state)
{
  (void)state;

  /* As a server starts: draft/webpush off, its sub-flag on. */
  assert_int_equal(features[FEAT_CAP_draft_webpush].def_int, 0);
  assert_int_equal(features[FEAT_CAP_evilnet_webpush_manage].def_int, 1);
  features[FEAT_CAP_draft_webpush].v_int = 0;
  features[FEAT_CAP_evilnet_webpush_manage].v_int = 1;

  assert_string_equal(set_bool("CAP_draft_webpush", 1),
                      "+draft/webpush +evilnet.github.io/webpush-manage");
  assert_string_equal(set_bool("CAP_evilnet_webpush_manage", 0),
                      "-evilnet.github.io/webpush-manage");
  assert_string_equal(set_bool("CAP_draft_webpush", 0), "-draft/webpush");
  assert_string_equal(set_bool("CAP_evilnet_webpush_manage", 1), "");
  assert_string_equal(set_bool("CAP_draft_webpush", 1),
                      "+draft/webpush +evilnet.github.io/webpush-manage");
  assert_string_equal(set_bool("CAP_draft_webpush", 0),
                      "-draft/webpush -evilnet.github.io/webpush-manage");
}

/** Read a configuration that sets booleans @a a and @a b (NULL: a line it
 * does not have), and return the CAP NEW / DEL it sent. */
static const char *load_conf(const char *a, const char *a_value,
                             const char *b, const char *b_value)
{
  const char *fields[2];

  cap_notes[0] = '\0';
  feature_unmark();
  if ((fields[0] = a)) {
    fields[1] = a_value;
    feature_set(NULL, fields, 2);
  }
  if ((fields[0] = b)) {
    fields[1] = b_value;
    feature_set(NULL, fields, 2);
  }
  feature_mark();
  return cap_notes;
}

/** A capability two settings decide is judged when the whole configuration
 * is read: one that is offered neither before nor after is not named,
 * though the settings pass through a state that offers it. */
static void a_reload_judges_both_switches_at_the_end(void **state)
{
  (void)state;

  load_conf("RENAME", "FALSE", "RENAME_CONSENT", "TRUE");
  assert_string_equal(load_conf(NULL, NULL, NULL, NULL),
                      "+draft/channel-rename");
  assert_string_equal(load_conf("RENAME_CONSENT", "TRUE", NULL, NULL),
                      "+evilnet.github.io/channel-relocate");
  assert_string_equal(load_conf(NULL, NULL, NULL, NULL),
                      "-evilnet.github.io/channel-relocate");

  load_conf("CAP_draft_webpush", "TRUE", "CAP_evilnet_webpush_manage",
            "FALSE");
  assert_string_equal(load_conf("CAP_evilnet_webpush_manage", "TRUE",
                                NULL, NULL), "-draft/webpush");
}

/** The ISUPPORT token RELOCATE follows a runtime SET of each setting it
 * reads. */
static void relocate_token_follows_a_set(void **state)
{
  const char *grace[2] = { "RELOCATE_GRACE", "60" };
  (void)state;

  load_conf(NULL, NULL, NULL, NULL);
  set_bool("RENAME_CONSENT", 1);
  assert_int_equal(relocate_token, 900);
  feature_set(NULL, grace, 2);
  assert_int_equal(relocate_token, 60);
  set_bool("RENAME", 0);
  assert_int_equal(relocate_token, -1);
  set_bool("RENAME", 1);
  assert_int_equal(relocate_token, 60);
  set_bool("RENAME_CONSENT", 0);
  assert_int_equal(relocate_token, -1);
}

/** Subscriptions do not expire unless WEBPUSH_EXPIRE is configured: its
 * default is 0, which webpush_expired() and the sweep read as never. */
static void webpush_expiry_is_off_unless_configured(void **state)
{
  (void)state;

  assert_int_equal(features[FEAT_WEBPUSH_EXPIRE].def_int, 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(each_sasl_setting_notifies),
    cmocka_unit_test(same_value_notifies_nothing),
    cmocka_unit_test(other_setting_notifies_nothing),
    cmocka_unit_test(webpush_manage_follows_both_switches),
    cmocka_unit_test(a_reload_judges_both_switches_at_the_end),
    cmocka_unit_test(relocate_token_follows_a_set),
    cmocka_unit_test(webpush_expiry_is_off_unless_configured),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
