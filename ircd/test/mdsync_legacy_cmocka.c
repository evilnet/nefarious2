/*
 * mdsync_legacy_cmocka.c - servers reached only through a stock server
 * (M9)
 *
 * A stock server relays a SERVER line without the flags it does not
 * know, so a fork server behind one shows no 'v' and gets nothing that
 * goes only to IRCv3-aware links from this side.  At a server's end of
 * burst, direct or relayed, mdsync_legacy_path_notice tells opers of
 * every server it brings that is behind a server without 'v', on the
 * REAL code:
 *
 *  - a fork link with only fork servers behind it: nothing;
 *  - a direct stock link: itself is not behind one, nothing; a server
 *    behind it is named, with the stock server;
 *  - a stock server further out: the servers behind it are named, with
 *    the stock server nearest us;
 *  - services are left out;
 *  - the notice names five, the log every one;
 *  - each server is told once per link of its own: the same servers at
 *    another end of burst are quiet, a new server is named alone;
 *  - a server that linked again (its link time is new) is told once
 *    more, alone, and keeps its one entry, also in a full memory;
 *  - the servers behind a hub that links again are not told again;
 *  - past the names the memory holds, a server is told at every end of
 *    burst that brings it;
 *  - a fork server joining behind a stock server already linked is told
 *    at its own (relayed) end of burst, with that stock server.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps only what the notice
 * reaches.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../metadata_sync.c"

time_t CurrentTime;
int log_inassert;
struct Client me;

void debug(int level, const char *form, ...) { (void)level; (void)form; }

/* Every log line of one end of burst, one after another. */
static char logged[8192];
static int n_logged;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  va_list ap;
  size_t len = strlen(logged);
  (void)subsys; (void)severity; (void)flags;
  va_start(ap, fmt);
  vsnprintf(logged + len, sizeof(logged) - len, fmt, ap);
  va_end(ap);
  len = strlen(logged);
  if (len + 1 < sizeof(logged)) {
    logged[len] = '\n';
    logged[len + 1] = '\0';
  }
  n_logged++;
}

static char notice[1024];
static int n_notices;
void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  va_list ap;
  (void)one;
  assert_int_equal(mask, SNO_NETWORK);
  va_start(ap, pattern);
  vsnprintf(notice, sizeof(notice), pattern, ap);
  va_end(ap);
  n_notices++;
}

/* ------------------------------------------------------------------ */
/* A tree of servers                                                   */
/* ------------------------------------------------------------------ */

#define MAX_SRV (MDSYNC_LEGACY_TOLD_MAX + 8)    /* more than the memory holds */
static struct srv {
  struct Client cli;
  struct Server serv;
  struct DLink dl;
} srv[MAX_SRV];
static struct Server me_serv;
static int n_srv;

/** A server named @a name below @a up, 'v' when @a fork. */
static struct Client *server(const char *name, struct Client *up, int fork)
{
  struct srv *s = &srv[n_srv++];

  assert_true(n_srv <= MAX_SRV);
  memset(s, 0, sizeof(*s));
  cli_serv(&s->cli) = &s->serv;
  cli_status(&s->cli) = STAT_SERVER;
  ircd_strncpy(cli_name(&s->cli), name, sizeof(cli_name(&s->cli)));
  if (fork)
    SetIRCv3Aware(&s->cli);
  s->serv.up = up;
  s->dl.value.cptr = &s->cli;
  s->dl.next = cli_serv(up)->down;
  cli_serv(up)->down = &s->dl;
  return &s->cli;
}

/** The same, its own link made at @a link: the link time of its SERVER
 * line, which every server passes on unchanged, a stock one too. */
static struct Client *server_at(const char *name, struct Client *up, int fork,
                                time_t link)
{
  struct Client *c = server(name, up, fork);

  cli_serv(c)->timestamp = link;
  return c;
}

/** Every server is gone; what was told of since boot stays remembered. */
static void all_gone(void)
{
  memset(&me_serv, 0, sizeof(me_serv));
  n_srv = 0;
}

static void eob(struct Client *s)
{
  n_notices = n_logged = 0;
  notice[0] = logged[0] = '\0';
  mdsync_legacy_path_notice(s);
}

static int setup(void **state)
{
  (void)state;
  memset(&me, 0, sizeof(me));
  memset(&me_serv, 0, sizeof(me_serv));
  cli_serv(&me) = &me_serv;
  cli_status(&me) = STAT_ME;
  SetIRCv3Aware(&me);
  n_srv = 0;
  mdsync_legacy_n_told = 0;                     /* a fresh boot */
  return 0;
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void fork_servers_behind_a_fork_link_are_not_told(void **state)
{
  struct Client *b = server("b.net", &me, 1);
  (void)state;
  server("c.net", b, 1);
  eob(b);
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
}

/* A server behind a stock link shows no 'v' here, fork or not. */
static void a_server_behind_a_direct_stock_link_is_told(void **state)
{
  struct Client *s = server("stock.net", &me, 0);
  (void)state;
  eob(s);                                       /* a stock leaf: as meant */
  assert_int_equal(n_notices, 0);
  server("f.net", s, 0);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "1 server newly reaches"));
  assert_non_null(strstr(notice, "f.net (via stock.net)"));
  assert_int_equal(n_logged, 2);                /* the count, the names */
}

/* Two stock servers in a row behind a fork hub: the nearer one is named;
 * services are left out, the servers behind one are not. */
static void the_stock_server_named_is_the_nearest(void **state)
{
  struct Client *b = server("b.net", &me, 1);
  struct Client *s1 = server("s1.net", b, 0);
  struct Client *s2 = server("s2.net", s1, 0);
  struct Client *svc;
  (void)state;
  server("f1.net", s2, 0);
  svc = server("x3.net", s2, 0);
  SetService(svc);
  server("f2.net", svc, 0);
  eob(b);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "3 servers newly reach"));
  assert_non_null(strstr(notice, "s2.net (via s1.net)"));
  assert_non_null(strstr(notice, "f1.net (via s1.net)"));
  assert_non_null(strstr(notice, "f2.net (via s1.net)"));
  assert_null(strstr(notice, "x3.net ("));
  assert_null(strstr(notice, "b.net ("));
  assert_null(strstr(notice, "s1.net ("));
}

/* Past five, the rest are counted, not named. */
static void past_five_the_rest_are_counted(void **state)
{
  struct Client *s = server("s.net", &me, 0);
  static const char *names[] = { "a.net", "b.net", "c.net", "d.net",
                                 "e.net", "f.net" };
  int i, named = 0;
  (void)state;
  for (i = 0; i < 6; i++)
    server(names[i], s, 0);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "6 servers newly reach"));
  for (i = 0; i < 6; i++)
    if (strstr(notice, names[i]))
      named++;
  assert_int_equal(named, 5);
  assert_non_null(strstr(notice, ", ..."));
  /* the advice comes before the names, so a cut line keeps it */
  assert_true(strstr(notice, "links through fork servers")
              < strstr(notice, "(via s.net)"));
}

/* The notice names five; the log names every one, on as many lines as
 * the list needs. */
static void the_log_names_every_one(void **state)
{
  struct Client *s = server("s.net", &me, 0);
  char name[64];
  int i;
  (void)state;
  for (i = 0; i < 40; i++) {
    snprintf(name, sizeof(name), "leaf-%02d.example.net", i);
    server(name, s, 0);
  }
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "40 servers newly reach"));
  assert_true(n_logged > 2);                    /* the list is split */
  for (i = 0; i < 40; i++) {
    snprintf(name, sizeof(name), "leaf-%02d.example.net (via s.net)", i);
    assert_non_null(strstr(logged, name));
  }
}

/* Told once per link of its own: the same servers, at the links they
 * had, say nothing at another end of burst; a new one behind the stock
 * server is named alone. */
static void each_server_is_told_once(void **state)
{
  struct Client *s = server("s.net", &me, 0);
  (void)state;
  server("old1.net", s, 0);
  server("old2.net", s, 0);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_int_equal(n_logged, 2);
  eob(s);                                       /* the same, again */
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
  server("new.net", s, 1);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "1 server newly reaches"));
  assert_non_null(strstr(notice, "new.net (via s.net)"));
  assert_null(strstr(notice, "old1.net"));
  assert_null(strstr(logged, "old2.net"));
  assert_non_null(strstr(logged, "new.net (via s.net)"));
}

/* A server is remembered by its name and its own link time.  One that
 * linked again behind the stock server -- restarted or not, converted to
 * this build or not: from here they look the same, no 'v' either way --
 * is told once more, alone, and keeps its one entry. */
static void a_server_that_linked_again_is_told_once_more(void **state)
{
  struct Client *s = server_at("s.net", &me, 0, 1000);
  struct Client *x;
  (void)state;
  server_at("x.net", s, 0, 500);
  server_at("y.net", s, 0, 600);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers newly reach"));
  assert_int_equal(mdsync_legacy_n_told, 2);

  all_gone();
  s = server_at("s.net", &me, 0, 1000);
  server_at("y.net", s, 0, 600);
  x = server_at("x.net", s, 0, 700);            /* x.net linked again */
  eob(x);                                       /* relayed through s.net */
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "1 server newly reaches"));
  assert_non_null(strstr(notice, "x.net (via s.net)"));
  assert_null(strstr(notice, "y.net"));
  assert_int_equal(n_logged, 2);
  assert_non_null(strstr(logged, "x.net (via s.net)"));
  assert_null(strstr(logged, "y.net"));
  assert_int_equal(mdsync_legacy_n_told, 2);    /* its entry, not a second */

  eob(x);                                       /* told at this link now */
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
  eob(s);
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
}

/* A hub that links again brings the servers behind it at the links they
 * had: they are not told again, at our own link's end of burst or at a
 * relayed one.  A legacy hub that linked again behind the stock server
 * is itself told once more, like any server whose own link is new. */
static void a_hub_linking_again_is_quiet_about_its_servers(void **state)
{
  struct Client *s = server_at("s.net", &me, 0, 1000);
  struct Client *h = server_at("h.net", s, 0, 400);
  (void)state;
  server_at("x.net", h, 0, 500);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers newly reach"));

  all_gone();                                   /* our link to s.net dropped */
  s = server_at("s.net", &me, 0, 2000);         /* and was made again */
  h = server_at("h.net", s, 0, 400);
  server_at("x.net", h, 0, 500);
  eob(s);
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);

  all_gone();                                   /* h.net left s.net */
  s = server_at("s.net", &me, 0, 2000);
  h = server_at("h.net", s, 0, 3000);           /* and linked to it again */
  server_at("x.net", h, 0, 500);                /* x.net stayed behind it */
  eob(h);                                       /* relayed through s.net */
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "1 server newly reaches"));
  assert_non_null(strstr(notice, "h.net (via s.net)"));
  assert_null(strstr(notice, "x.net"));
  assert_null(strstr(logged, "x.net"));
}

/* A hub that moves off the stock path and back is told of again, as its
 * link is new, and so are the servers behind it, whose links are not. */
static void a_hub_that_left_the_stock_path_comes_back_with_its_servers(void **state)
{
  struct Client *s = server_at("s.net", &me, 0, 1000);
  struct Client *h = server_at("h.net", s, 1, 400);
  (void)state;
  server_at("x.net", h, 1, 500);
  eob(s);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers newly reach"));

  all_gone();                                   /* h.net links to us */
  server_at("s.net", &me, 0, 1000);
  h = server_at("h.net", &me, 1, 2000);
  server_at("x.net", h, 1, 500);
  eob(h);
  assert_int_equal(n_notices, 0);

  all_gone();                                   /* and behind s.net again */
  s = server_at("s.net", &me, 0, 1000);
  h = server_at("h.net", s, 1, 3000);
  server_at("x.net", h, 1, 500);
  eob(h);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers newly reach"));
  assert_non_null(strstr(notice, "h.net (via s.net)"));
  assert_non_null(strstr(notice, "x.net (via s.net)"));
  assert_int_equal(mdsync_legacy_n_told, 2);    /* the same two entries */
}

/* The memory holds MDSYNC_LEGACY_TOLD_MAX names and is never cleared.  A
 * server that finds no room in it is not remembered, so it is told again
 * at every end of burst that brings it: louder, never silent.  The servers
 * that did fit stay quiet. */
static void past_the_memory_a_server_is_told_every_time(void **state)
{
  struct Client *s = server("s.net", &me, 0);
  char text[64], last[64];
  int i, round;
  (void)state;
  for (i = 0; i < MDSYNC_LEGACY_TOLD_MAX; i++) {
    snprintf(last, sizeof(last), "l%03d.net", i);
    server(last, s, 0);
  }
  eob(s);                                       /* fills the memory */
  assert_int_equal(n_notices, 1);
  snprintf(text, sizeof(text), "%d servers newly reach",
           MDSYNC_LEGACY_TOLD_MAX);
  assert_non_null(strstr(notice, text));
  assert_int_equal(mdsync_legacy_n_told, MDSYNC_LEGACY_TOLD_MAX);
  eob(s);                                       /* every one remembered */
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);

  server("late1.net", s, 0);                    /* no room for these two */
  server("late2.net", s, 0);
  for (round = 0; round < 3; round++) {
    eob(s);
    assert_int_equal(n_notices, 1);
    assert_non_null(strstr(notice, "2 servers newly reach"));
    assert_non_null(strstr(notice, "late1.net (via s.net)"));
    assert_non_null(strstr(notice, "late2.net (via s.net)"));
    assert_int_equal(n_logged, 2);              /* the count, the two names */
    assert_non_null(strstr(logged, "late1.net (via s.net)"));
    assert_non_null(strstr(logged, "late2.net (via s.net)"));
    assert_null(strstr(logged, "l000.net"));    /* the remembered stay quiet */
    assert_null(strstr(logged, last));
    assert_int_equal(mdsync_legacy_n_told, MDSYNC_LEGACY_TOLD_MAX);
  }
}

/* A remembered server keeps its entry when it links again, also with the
 * memory full: it is told once at its new link, not at every end of burst
 * like a server that found no room. */
static void a_remembered_server_keeps_its_entry_in_a_full_memory(void **state)
{
  struct Client *s = server_at("s.net", &me, 0, 1000);
  struct Client *x = NULL;
  char text[96], last[64];
  int i;
  (void)state;
  for (i = 0; i < MDSYNC_LEGACY_TOLD_MAX; i++) {
    snprintf(last, sizeof(last), "l%03d.net", i);
    x = server_at(last, s, 0, 500);
  }
  eob(s);                                       /* fills the memory */
  assert_int_equal(mdsync_legacy_n_told, MDSYNC_LEGACY_TOLD_MAX);

  cli_serv(x)->timestamp = 700;                 /* the last linked again */
  eob(x);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "1 server newly reaches"));
  snprintf(text, sizeof(text), "%s (via s.net)", last);
  assert_non_null(strstr(notice, text));
  assert_int_equal(mdsync_legacy_n_told, MDSYNC_LEGACY_TOLD_MAX);
  eob(x);
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
  eob(s);                                       /* nor the 255 others */
  assert_int_equal(n_notices, 0);
  assert_int_equal(n_logged, 0);
}

/* Fork hub b, stock s behind it, both linked: a fork server joining
 * behind s is told at its own end of burst, relayed through b, with s;
 * the servers behind it too. */
static void a_fork_server_joining_behind_a_linked_stock_one_is_told(void **state)
{
  struct Client *b = server("b.net", &me, 1);
  struct Client *s = server("s.net", b, 0);
  struct Client *f;
  (void)state;
  eob(b);                                       /* s is a leaf: nothing */
  assert_int_equal(n_notices, 0);
  f = server("f.net", s, 1);
  server("g.net", f, 1);
  eob(f);
  assert_int_equal(n_notices, 1);
  assert_non_null(strstr(notice, "2 servers newly reach"));
  assert_non_null(strstr(notice, "f.net (via s.net)"));
  assert_non_null(strstr(notice, "g.net (via s.net)"));
  assert_int_equal(n_logged, 2);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(fork_servers_behind_a_fork_link_are_not_told, setup),
    cmocka_unit_test_setup(a_server_behind_a_direct_stock_link_is_told, setup),
    cmocka_unit_test_setup(the_stock_server_named_is_the_nearest, setup),
    cmocka_unit_test_setup(past_five_the_rest_are_counted, setup),
    cmocka_unit_test_setup(the_log_names_every_one, setup),
    cmocka_unit_test_setup(each_server_is_told_once, setup),
    cmocka_unit_test_setup(a_server_that_linked_again_is_told_once_more, setup),
    cmocka_unit_test_setup(a_hub_linking_again_is_quiet_about_its_servers,
                           setup),
    cmocka_unit_test_setup(
        a_hub_that_left_the_stock_path_comes_back_with_its_servers, setup),
    cmocka_unit_test_setup(past_the_memory_a_server_is_told_every_time, setup),
    cmocka_unit_test_setup(a_remembered_server_keeps_its_entry_in_a_full_memory,
                           setup),
    cmocka_unit_test_setup(a_fork_server_joining_behind_a_linked_stock_one_is_told,
                           setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
