/*
 * burst_modes_cmocka.c - the modes a relayed BURST carries.
 *
 * A server that receives a channel's BURST relays it to its other links
 * (ms_burst(), m_burst.c), with the modes the BURST set read back from the
 * modebuf by modebuf_extract(): with oplevels for the peers that have
 * them, and without them (no +A/+U and their parameters) for the others.
 * Every other mode goes to both, extended modes (+a +O +M +N +z +Z +Q +C
 * +T +c +S +H +P) included, so a server two or more hops from the
 * channel's side of a netjoin rebuilds the channel with the modes it has.
 *
 * This drives the REAL modebuf_extract() and mode_parse(): channel.c is
 * included, compiled with -ffunction-sections and linked with
 * --gc-sections, so the program keeps those and what they call; the rest
 * of the ircd they reach is stubbed here.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../channel.c"

/* What +Z's drop of a plaintext device (sslonly_drop_plaintext_devices(),
 * #165) links in from mode_parse(): a member's removal.  No device is a
 * member in these tests, so none is reached. */
struct UserStatistics UserStats;
void bounce_sync_alias_part(struct Channel *chptr, struct Client *who)
{ (void)chptr; (void)who; fail(); }
/* ... and -Z's return of the devices (sslonly_restore_devices()): no
 * member here has a session, so the mirror files nothing and no device
 * is told. */
void bounce_sync_alias_join(struct Channel *chptr, struct Client *who)
{ (void)chptr; (void)who; }
void bounce_alias_join_echo_quiet(int quiet) { (void)quiet; }
void bounce_alias_join_echo(struct Client *alias, struct Channel *chptr,
                            const char *msgid, uint64_t ms)
{ (void)alias; (void)chptr; (void)msgid; (void)ms; fail(); }
void presence_on_channel_remove(struct Client *who, struct Channel *chptr)
{ (void)who; (void)chptr; fail(); }
void schedule_destruct_event_48h(struct Channel *chptr) { (void)chptr; fail(); }
void relocate_tombstone_channel_gone(struct Channel *chptr) { (void)chptr; fail(); }
void metadata_free_channel(struct Channel *chptr) { (void)chptr; fail(); }
int hRemChannel(struct Channel *chptr) { (void)chptr; fail(); return 0; }

/* ------------------------------------------------------------------ */
/* The ircd around modebuf_extract() and mode_parse()                  */
/* ------------------------------------------------------------------ */

struct Client me;
struct Client his;
time_t CurrentTime;
int log_inassert;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

int feature_bool(enum Feature feat) { return 1; }
int feature_int(enum Feature feat) { return 0; }
const char *feature_str(enum Feature feat) { return ""; }

/* What a parse from a server reaches and nothing here asks of it: a parse
 * of good modes sends no reply, invalidates nothing, stores nothing. */
int send_reply(struct Client *to, int reply, ...)
{
  fail_msg("a reply was sent (%d)", reply);
  return 0;
}
int need_more_params(struct Client *cptr, const char *cmd)
{
  fail_msg("too few parameters for %s", cmd);
  return 0;
}
int protocol_violation(struct Client *cptr, const char *pattern, ...)
{
  fail_msg("protocol violation: %s", pattern);
  return 0;
}
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...) {}
void sendcmdto_flag_serv_butone(struct Client *from, const char *cmd,
                                const char *tok, struct Client *one,
                                int require, int forbid,
                                const char *pattern, ...) {}
void sendcmdto_channel_butserv_respond(struct Client *from, const char *cmd,
                                       const char *tok, struct Channel *to,
                                       struct Client *one, unsigned int skip,
                                       const char *pattern, ...) {}
void sendcmdto_channel_butserv_butone(struct Client *from, const char *cmd,
                                      const char *tok, struct Channel *to,
                                      struct Client *one, unsigned int skip,
                                      const char *pattern, ...) {}
void sendcmdto_channel_capab_butserv_butone(struct Client *from, const char *cmd,
                                            const char *tok, struct Channel *to,
                                            struct Client *one, unsigned int skip,
                                            int withcap, int skipcap,
                                            const char *pattern, ...) {}
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...) {}
void sendcmdto_set_client_event(const char *msgid, uint64_t event_ms) {}
void sendcmdto_set_client_msgid(const char *msgid) {}
void sendcmdto_set_s2s_tags(uint64_t time_ms, const char *msgid) {}
void sendcmdto_want_s2s_tags(int want) {}
void schedule_destruct_event_1m(struct Channel *chptr) {}
void relocate_channel_restamped(struct Channel *chptr, time_t old_ts) {}
void relocate_tombstone_marks_changed(struct Channel *chptr) {}
struct Channel *hSeekChannel(const char *name) { return NULL; }
struct Client *hSeekClient(const char *name, int TMask) { return NULL; }
struct Client *findNUser(const char *yxx) { return NULL; }
struct Client *get_history(const char *nick, time_t timelimit) { return NULL; }
struct Client *sendcmdto_inbound_link(void) { return NULL; }
time_t TSoffset;
void free_link(struct SLink *lp) {}
char *generate_msgid(char *buf, size_t buflen)
{
  ircd_strncpy(buf, "ABAAAZp6]R57AA", buflen);
  return buf;
}
const char *generate_msgid_ahead(void) { return "ABAAAZp6]R57AA"; }

/* No history store, no metadata store, no bouncer session. */
uint64_t history_event_time_ms(struct Client *link) { return 0; }
int history_is_available(void) { return 0; }
void history_format_ms(char *buf, size_t buflen, uint64_t ms) { buf[0] = '\0'; }
const char *history_owner_of(char *buf, size_t size, struct Client *sptr) { return NULL; }
int history_store_message(const char *msgid, const char *timestamp,
                          const char *target, const char *original_target,
                          const char *sender, const char *account,
                          enum HistoryMessageType type,
                          const char *content, const char *client_tags,
                          const char *owner)
{
  fail_msg("a history row was stored");
  return -1;
}
int rcv_store_open(int require_auth, unsigned int authusers,
                   int public_history, int nostorage) { return 0; }
void history_recv_reset(struct Channel *chptr) {}
int history_restamp_incarnation(const char *channel, time_t from, time_t to) { return 0; }
void history_recv_update(struct Channel *chptr) {}
void bounce_mark_dirty(struct Client *cptr) {}
void bounce_sync_alias_chanmodes(struct Channel *chptr, struct Client *primary) {}
/* What the -R hook asks of the metadata store and memory, counted
 * (minus_r_wipes_the_store_and_clears_memory). */
static int md_store_open;                /**< metadata_lmdb_is_available() */
static int md_clears;                    /**< metadata_account_clear() calls */
static char md_cleared[CHANNELLEN + 1];  /**< ... and the last one's name */
static int md_unsets;                    /**< unsets told to subscribers */

int metadata_account_clear(const char *account)
{
  md_clears++;
  ircd_strncpy(md_cleared, account, sizeof(md_cleared));
  return 0;
}
int metadata_account_set_permanent(const char *account, const char *key,
                                   const char *value, int visibility) { return 0; }
void metadata_channel_load(struct Channel *chptr) {}
int metadata_channel_memory_del(struct Channel *chptr, const char *key)
{
  struct MetadataEntry *e, *prev = NULL;

  for (e = chptr->metadata; e; prev = e, e = e->next)
    if (!strcmp(e->key, key)) {
      if (prev)
        prev->next = e->next;
      else
        chptr->metadata = e->next;
      free(e);
      return 1;
    }
  return 0;
}
struct MetadataEntry *metadata_channel_memory_drop(struct Channel *chptr) { return 0; }
void metadata_free_entry_list(struct MetadataEntry *head) {}
int metadata_lmdb_is_available(void) { return md_store_open; }
void metadata_notify_subscribers(const char *target, const char *key,
                                 const char *value, int visibility)
{
  if (!value)
    md_unsets++;
}
void metadata_notify_subscribers_change(const char *target, const char *key,
                                        const char *value, int visibility,
                                        int old_visibility,
                                        struct Client *butone) {}

/* ------------------------------------------------------------------ */
/* Servers and channels                                                */
/* ------------------------------------------------------------------ */

/* The server whose BURST is parsed: a link of ours in its burst. */
static struct Client peer;
static struct Connection peer_con;
static struct Server peer_serv;

static void peer_init(void)
{
  memset(&peer, 0, sizeof(peer));
  memset(&peer_con, 0, sizeof(peer_con));
  memset(&peer_serv, 0, sizeof(peer_serv));
  cli_status(&peer) = STAT_SERVER;
  cli_connect(&peer) = &peer_con;
  con_client(&peer_con) = &peer;
  cli_serv(&peer) = &peer_serv;
  ircd_strncpy(cli_name(&peer), "leaf.example", sizeof(cli_name(&peer)));
  SetFlag(&peer, FLAG_BURST);
}

static struct Channel *chan_new(const char *name)
{
  struct Channel *ch = calloc(1, sizeof(*ch) + strlen(name) + 1);
  strcpy(ch->chname, name);
  ch->creationtime = 1700000000;
  return ch;
}

/** Split @a line at spaces into @a parv (modified in place). */
static int split(char *line, char *parv[], int max)
{
  int parc = 0;
  char *p = strtok(line, " ");

  while (p && parc < max) {
    parv[parc++] = p;
    p = strtok(NULL, " ");
  }
  return parc;
}

/** Parse the mode part of a BURST (@a modes: "+modes params") into @a ch
 * as ms_burst() does for a channel that takes the BURST's modes, from the
 * peer, into @a mbuf.  @a modes is modified. */
static void burst_parse(struct ModeBuf *mbuf, struct Channel *ch, char *modes)
{
  char *parv[MAXPARA];
  int parc = split(modes, parv, MAXPARA);

  modebuf_init(mbuf, &me, &peer, ch,
               MODEBUF_DEST_CHANNEL | MODEBUF_DEST_NOKEY);
  assert_int_equal(mode_parse(mbuf, &peer, &peer, ch, parc, parv,
                              MODE_PARSE_FORCE | MODE_PARSE_SET |
                              MODE_PARSE_BURST, NULL),
                   parc);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/* Every extended mode and its letter (the 005 CHANMODES list, by hand). */
static const struct { unsigned int exmode; const char *letter; } exrows[] = {
  { EXMODE_ADMINONLY, "a" },
  { EXMODE_OPERONLY, "O" },
  { EXMODE_REGMODERATED, "M" },
  { EXMODE_NONOTICES, "N" },
  { EXMODE_PERSIST, "z" },
  { EXMODE_SSLONLY, "Z" },
  { EXMODE_NOQUITPARTS, "Q" },
  { EXMODE_NOCTCPS, "C" },
  { EXMODE_NOMULTITARG, "T" },
  { EXMODE_NOCOLOR, "c" },
  { EXMODE_STRIPCOLOR, "S" },
  { EXMODE_PUBLICHISTORY, "H" },
  { EXMODE_NOSTORAGE, "P" },
};

/** Each extended mode is in the relayed modes, for a peer with oplevels
 * and for one without them. */
static void exmodes_in_both_forms(void **state)
{
  size_t i;
  int oplevels;

  for (i = 0; i < sizeof(exrows) / sizeof(exrows[0]); i++)
  for (oplevels = 0; oplevels < 2; oplevels++) {
    struct ModeBuf mbuf;
    char buf[BUFSIZE], want[8];

    memset(&mbuf, 0, sizeof(mbuf));
    mbuf.mb_exadd = exrows[i].exmode;
    modebuf_extract(&mbuf, buf, oplevels);
    snprintf(want, sizeof(want), "+%s", exrows[i].letter);
    if (strcmp(buf, want))
      fail_msg("+%s, oplevels %d: extracted \"%s\"", exrows[i].letter,
               oplevels, buf);
  }
}

/** With parameter modes: the letters come first and the parameters follow
 * in the letters' order, the extended modes taking none.  Only +A/+U and
 * their parameters are left out without oplevels. */
static void params_line_up(void **state)
{
  struct Channel *ch = chan_new("#params");
  struct ModeBuf mbuf;
  char buf[BUFSIZE];

  modebuf_init(&mbuf, &me, &peer, ch, MODEBUF_DEST_CHANNEL);
  modebuf_mode(&mbuf, MODE_ADD | MODE_TOPICLIMIT | MODE_NOPRIVMSGS);
  modebuf_exmode(&mbuf, MODE_ADD | EXMODE_SSLONLY | EXMODE_OPERONLY);
  modebuf_mode_string(&mbuf, MODE_ADD | MODE_KEY, "sekrit", 0);
  modebuf_mode_string(&mbuf, MODE_ADD | MODE_APASS, "apw", 0);
  modebuf_mode_string(&mbuf, MODE_ADD | MODE_UPASS, "upw", 0);
  modebuf_mode_uint(&mbuf, MODE_ADD | MODE_LIMIT, 5);
  modebuf_mode_string(&mbuf, MODE_ADD | MODE_REDIRECT, "#over", 0);

  modebuf_extract(&mbuf, buf, 1);
  assert_string_equal(buf, "+tnkAUlLOZ sekrit apw upw 5 #over");
  modebuf_extract(&mbuf, buf, 0);
  assert_string_equal(buf, "+tnklLOZ sekrit 5 #over");
}

/** The relayed BURST, parsed at the next server, sets what the BURST
 * that came in set: the same simple modes, limit, key and redirect, and
 * the same extended modes. */
static void relay_parses_like_the_burst(void **state)
{
  static const char *bursts[] = {
    "+ntZ",
    "+ntklL key 7 #elsewhere",
    "+smaOMNzZQCTcHP",
    "+imlSk 12 k2",
    "+nzP",
  };
  size_t i;

  peer_init();
  for (i = 0; i < sizeof(bursts) / sizeof(bursts[0]); i++) {
    struct Channel *hub = chan_new("#relay");    /* the BURST's first hop */
    struct Channel *far = chan_new("#relay");    /* the relay's next hop */
    struct ModeBuf in, out;
    char line[BUFSIZE], relayed[BUFSIZE];

    ircd_strncpy(line, bursts[i], sizeof(line));
    burst_parse(&in, hub, line);
    modebuf_extract(&in, relayed, 0);           /* burst_relay_modes() */
    burst_parse(&out, far, relayed);
    if (far->mode.mode != hub->mode.mode
        || far->mode.exmode != hub->mode.exmode
        || far->mode.limit != hub->mode.limit
        || strcmp(far->mode.key, hub->mode.key)
        || strcmp(far->mode.redir, hub->mode.redir))
      fail_msg("\"%s\": relayed as \"%s\"; modes %#x/%#x, exmodes %#x/%#x, "
               "limit %u/%u, key \"%s\"/\"%s\", redirect \"%s\"/\"%s\"",
               bursts[i], relayed, hub->mode.mode, far->mode.mode,
               hub->mode.exmode, far->mode.exmode, hub->mode.limit,
               far->mode.limit, hub->mode.key, far->mode.key,
               hub->mode.redir, far->mode.redir);
    assert_true(hub->mode.exmode || !strpbrk(bursts[i], "aOMNzZQCTcSHP"));
  }
}

/** Two servers whose keys or passwords differ only in case keep the same one
 * after their bursts, whichever side had which. */
static void case_only_difference_settles_alike(void **state)
{
  static const struct { const char *has, *burst, *keeps; } rows[] = {
    { "Sekrit", "sekrit", "Sekrit" },
    { "sekrit", "Sekrit", "Sekrit" },
    { "Bravo", "alpha", "alpha" },      /* not byte order, which is Bravo */
    { "alpha", "Bravo", "alpha" },
  };
  size_t i;

  peer_init();
  for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
    struct Channel *ch = chan_new("#case");
    struct ModeBuf mbuf;
    char line[BUFSIZE], relayed[BUFSIZE], want[BUFSIZE];

    ircd_strncpy(ch->mode.key, rows[i].has, sizeof(ch->mode.key));
    ircd_strncpy(ch->mode.apass, rows[i].has, sizeof(ch->mode.apass));
    ircd_strncpy(ch->mode.upass, rows[i].has, sizeof(ch->mode.upass));
    snprintf(line, sizeof(line), "+kAU %s %s %s", rows[i].burst,
             rows[i].burst, rows[i].burst);
    burst_parse(&mbuf, ch, line);
    assert_string_equal(ch->mode.key, rows[i].keeps);
    assert_string_equal(ch->mode.apass, rows[i].keeps);
    assert_string_equal(ch->mode.upass, rows[i].keeps);

    /* The next server is told exactly when ours changed. */
    modebuf_extract(&mbuf, relayed, 1);
    snprintf(want, sizeof(want), "+kAU %s %s %s", rows[i].keeps,
             rows[i].keeps, rows[i].keeps);
    assert_string_equal(relayed,
                        strcmp(rows[i].has, rows[i].keeps) ? want : "");
    free(ch);
  }
}

/** One memory row of @a ch (the hook's own notify and delete take it off). */
static void chan_row(struct Channel *ch, const char *key)
{
  struct MetadataEntry *e = calloc(1, sizeof(*e));

  ircd_strncpy(e->key, key, sizeof(e->key));
  e->next = ch->metadata;
  ch->metadata = e;
}

/** -R: this server's store rows of the channel go by the store's own wipe
 * (metadata_account_clear(): a tombstone for each row, from this server's
 * clock), then memory is cleared with an unset per key.  A server with no
 * store has no rows to wipe and clears its memory all the same: kept, its
 * LIST would differ from every other server's, and its next burst would
 * bring the rows back. */
static void minus_r_wipes_the_store_and_clears_memory(void **state)
{
  struct Channel *ch = chan_new("#Reg");

  md_store_open = 1;
  md_clears = md_unsets = 0;
  chan_row(ch, "url");
  chan_row(ch, "topic2");
  mode_channel_registered_hook(ch, &peer, 0);
  assert_int_equal(md_clears, 1);
  assert_string_equal(md_cleared, "#Reg");
  assert_null(ch->metadata);
  assert_int_equal(md_unsets, 2);

  md_store_open = 0;
  md_clears = md_unsets = 0;
  chan_row(ch, "url");
  mode_channel_registered_hook(ch, &peer, 0);
  assert_int_equal(md_clears, 0);
  assert_null(ch->metadata);
  assert_int_equal(md_unsets, 1);
  free(ch);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(exmodes_in_both_forms),
    cmocka_unit_test(params_line_up),
    cmocka_unit_test(relay_parses_like_the_burst),
    cmocka_unit_test(case_only_difference_settles_alike),
    cmocka_unit_test(minus_r_wipes_the_store_and_clears_memory),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
