/*
 * burst_gate_release_cmocka.c - what the release of a gated burst sends
 * after the burst (server_release_burst_gate)
 *
 * A link whose burst we gated gets our burst at the release.  When its own
 * END_OF_BURST came already (it waited behind the gate), both bursts are
 * done now: the holder's away restate goes, and so do the storage ads its
 * EB left to the release (chathistory_link_ready) -- once, and only to a
 * link that speaks the CH token.  A link whose EB is still to come gets
 * them there (m_endburst.c, s2s_handlers_cmocka).
 *
 * And where the burst says the channels a swap handed to a client of the
 * link's side while the burst was held back
 * (bounce_settle_untold_channels()): after the channel bursts and before
 * the burst's end.
 *
 * This includes the REAL s_serv.c, compiled with -ffunction-sections and
 * linked with --gc-sections; what the burst reaches of the rest of the
 * ircd is stubbed below (an empty network: no other client, no channel).
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "../s_serv.c"

/* ------------------------------------------------------------------ */
/* The ircd around the release                                         */
/* ------------------------------------------------------------------ */

struct Client me;
struct Channel *GlobalChannelList;

static int nready, nrestate;
static struct Client *ready_to, *restate_to;

void chathistory_link_ready(struct Client *link) { nready++; ready_to = link; }
void bounce_away_restate_to(struct Client *link) { nrestate++; restate_to = link; }

const char *away_text_for(struct Client *v, const char *a) { (void)v; return a; }
/* The order of the burst's tail: the sessions (S), each channel (C), the
 * channels a swap handed over while the burst was held back (F), a relay
 * ask's PING held back with it (A), and the burst's end (E). */
static char order[16];
static struct Client *followed_to;
static void note(char what)
{
  size_t n = strlen(order);

  if (n + 1 < sizeof(order))
    order[n] = what;
}
void bounce_burst(struct Client *c) { (void)c; note('S'); }
void bounce_settle_untold_channels(struct Client *c) { followed_to = c; note('F'); }
static struct Client *asked_to;
void bounce_relay_ask_go(struct Client *c) { asked_to = c; note('A'); }
struct BouncerSession *bounce_get_session(struct Client *c) { (void)c; return NULL; }
int bounce_hold_marks_trusted(struct Client *h) { (void)h; return 0; }
void bounce_note_burst_stamp(struct Client *c, struct Client *l, char m) { (void)c; (void)l; (void)m; }
void bounce_session_record_legacy_intro(struct BouncerSession *s, const char *p, const char *f)
{ (void)s; (void)p; (void)f; }
char bounce_set_burst_n_hint(struct Client *c, struct Client *l) { (void)c; (void)l; return 0; }
char bounce_set_n_sessid_hint(struct Client *c) { (void)c; return 0; }
void client_send_privs(struct Client *f, struct Client *t, struct Client *c) { (void)f; (void)t; (void)c; }
static int bouncer_on;
int feature_bool(enum Feature f) { return f == FEAT_BOUNCER_ENABLE && bouncer_on; }
void gline_burst(struct Client *c) { (void)c; }
void jupe_burst(struct Client *c) { (void)c; }
void shun_burst(struct Client *c) { (void)c; }
void zline_burst(struct Client *c) { (void)c; }
const char *iptobase64(char *b, const struct irc_in_addr *a, unsigned int n, int v6)
{ (void)a; (void)v6; if (n) b[0] = '\0'; return b; }
int ircd_snprintf(struct Client *to, char *buf, size_t len, const char *fmt, ...)
{
  va_list ap;
  int n;
  (void)to;
  va_start(ap, fmt);
  n = vsnprintf(buf, len, fmt, ap);
  va_end(ap);
  return n;
}
int md_key_replicable(const char *k) { (void)k; return 0; }
int metadata_account_get_version(const char *a, const char *k, struct md_version *o,
                                 char *v, size_t n) { (void)a; (void)k; (void)o; (void)v; (void)n; return -1; }
int metadata_key_mode_synced(const char *k) { (void)k; return 0; }
int metadata_lmdb_is_available(void) { return 0; }
int metadata_session_addressable(struct Client *t) { (void)t; return 0; }
void relocate_burst(struct Client *c, struct Channel *ch) { (void)c; (void)ch; }
void send_channel_modes(struct Client *c, struct Channel *ch) { (void)c; (void)ch; note('C'); }
static struct Client *inbound;
struct Client *sendcmdto_inbound_link(void) { return inbound; }
void sendcmdto_set_inbound_link(struct Client *l) { inbound = l; }
void sendcmdto_set_s2s_held(char m) { (void)m; }
void sendcmdto_set_s2s_sessid(const char *s) { (void)s; }
void sendcmdto_one(struct Client *f, const char *c, const char *t, struct Client *to,
                   const char *p, ...)
{
  (void)f; (void)c; (void)to; (void)p;
  if (0 == strcmp(t, TOK_END_OF_BURST))
    note('E');
}
char *umode_str(struct Client *c) { (void)c; return ""; }
void metadata_emit_versioned(struct Client *s, struct Client *o, struct Client *b,
                             const char *a, const char *k, const struct md_version *v)
{ (void)s; (void)o; (void)b; (void)a; (void)k; (void)v; }

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

static struct Client link_cli;
static struct Connection link_con, me_con;
static struct Server link_serv, me_serv;

static int setup(void **state)
{
  (void)state;
  memset(&me, 0, sizeof me);
  memset(&me_con, 0, sizeof me_con);
  memset(&me_serv, 0, sizeof me_serv);
  cli_connect(&me) = &me_con;
  con_client(&me_con) = &me;
  cli_serv(&me) = &me_serv;
  cli_status(&me) = STAT_ME;
  strcpy(cli_name(&me), "hub.test");

  memset(&link_cli, 0, sizeof link_cli);
  memset(&link_con, 0, sizeof link_con);
  memset(&link_serv, 0, sizeof link_serv);
  cli_connect(&link_cli) = &link_con;
  con_client(&link_con) = &link_cli;
  cli_serv(&link_cli) = &link_serv;
  cli_status(&link_cli) = STAT_SERVER;
  strcpy(cli_name(&link_cli), "leaf.test");
  SetBurstGated(&link_cli);

  nready = nrestate = 0;
  ready_to = restate_to = NULL;
  inbound = NULL;
  memset(order, 0, sizeof(order));
  followed_to = NULL;
  asked_to = NULL;
  bouncer_on = 0;
  GlobalChannelList = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** The link's EB came while the gate held: the release sends the ads,
 * once, with the away restate. */
static void a_release_after_the_links_eb_sends_the_ads(void **state)
{
  (void)state;
  SetFlag(&link_cli, FLAG_IRCV3AWARE);
  server_release_burst_gate(&link_cli);
  assert_false(IsBurstGated(&link_cli));
  assert_int_equal(nready, 1);
  assert_ptr_equal(ready_to, &link_cli);
  assert_int_equal(nrestate, 1);
}

/** Its EB is still to come: the EB sends them (m_endburst.c), not this. */
static void a_release_before_the_links_eb_leaves_them_to_it(void **state)
{
  (void)state;
  SetFlag(&link_cli, FLAG_IRCV3AWARE);
  SetBurst(&link_cli);
  server_release_burst_gate(&link_cli);
  assert_false(IsBurstGated(&link_cli));
  assert_int_equal(nready, 0);
  assert_int_equal(nrestate, 0);
}

/** A link that does not speak the CH token gets no ads. */
static void a_legacy_link_gets_no_ads(void **state)
{
  (void)state;
  server_release_burst_gate(&link_cli);
  assert_int_equal(nready, 0);
  assert_int_equal(nrestate, 1);
}

/** The channels a swap handed to a client of the link's side while the
 * burst was held back are said after the session lines, which tell the
 * link of the device that sources each JOIN, and after the channel
 * bursts, and before the burst's end: this burst is the only word the
 * link gets of them.  A relay ask's PING held back with the burst goes
 * behind them and before the end (bounce_relay_ask_go()). */
static void the_burst_says_the_untold_channels_after_the_channels(void **state)
{
  static struct Channel a_channel;

  (void)state;
  SetFlag(&link_cli, FLAG_IRCV3AWARE);
  bouncer_on = 1;
  memset(&a_channel, 0, sizeof(a_channel));
  GlobalChannelList = &a_channel;
  server_release_burst_gate(&link_cli);
  assert_string_equal(order, "SCFAE");
  assert_ptr_equal(followed_to, &link_cli);
  assert_ptr_equal(asked_to, &link_cli);
}

/** With the bouncer off the burst says nothing of sessions or devices. */
static void the_burst_says_none_with_the_bouncer_off(void **state)
{
  static struct Channel a_channel;

  (void)state;
  SetFlag(&link_cli, FLAG_IRCV3AWARE);
  memset(&a_channel, 0, sizeof(a_channel));
  GlobalChannelList = &a_channel;
  server_release_burst_gate(&link_cli);
  assert_string_equal(order, "CE");
  assert_null(followed_to);
  assert_null(asked_to);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(a_release_after_the_links_eb_sends_the_ads, setup),
    cmocka_unit_test_setup(a_release_before_the_links_eb_leaves_them_to_it, setup),
    cmocka_unit_test_setup(a_legacy_link_gets_no_ads, setup),
    cmocka_unit_test_setup(the_burst_says_the_untold_channels_after_the_channels, setup),
    cmocka_unit_test_setup(the_burst_says_none_with_the_bouncer_off, setup),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
