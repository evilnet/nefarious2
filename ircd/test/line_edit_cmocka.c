/*
 * line_edit_cmocka.c - an oper's edit of a G-line, a Shun or a Z-line
 * carries a time later than the line's last change, so that no server
 * takes it for a version it already has.
 *
 * Includes the command files; what else they call is stubbed.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

#include "../m_gline.c"
#include "../m_shun.c"
#include "../m_zline.c"

#define NOW 1000000

time_t CurrentTime = NOW;
time_t TSoffset;
struct Client me;

static struct Client oper;
static struct Connection oper_con;
static struct Gline gline;
static struct Shun shun;
static struct Zline zline;
static time_t sent;                     /* the time the edit was given */

struct Gline *gline_find(char *userhost, unsigned int flags)
{ (void)userhost; (void)flags; return &gline; }
struct Shun *shun_find(char *userhost, unsigned int flags)
{ (void)userhost; (void)flags; return &shun; }
struct Zline *zline_find(char *userhost, unsigned int flags)
{ (void)userhost; (void)flags; return &zline; }
#define MODIFY(kind, type)                                                  \
int kind##_modify(struct Client *cptr, struct Client *sptr, struct type *l, \
                  enum type##Action action, char *reason, time_t expire,    \
                  time_t lastmod, time_t lifetime, unsigned int flags)      \
{                                                                           \
  (void)cptr; (void)sptr; (void)l; (void)action; (void)reason;              \
  (void)expire; (void)lifetime; (void)flags;                                \
  sent = lastmod;                                                           \
  return 0;                                                                 \
}
MODIFY(gline, Gline)
MODIFY(shun, Shun)
MODIFY(zline, Zline)
int feature_bool(enum Feature feat) { (void)feat; return 1; }

/* Never reached by an edit of a line that is there. */
#define OTHERS(kind, type)                                                  \
int kind##_add(struct Client *cptr, struct Client *sptr, char *mask,        \
               char *reason, time_t expire, time_t lastmod,                 \
               time_t lifetime, unsigned int flags)                         \
{                                                                           \
  (void)cptr; (void)sptr; (void)mask; (void)reason; (void)expire;           \
  (void)lastmod; (void)lifetime; (void)flags;                               \
  fail_msg(#kind "_add called");                                            \
  return 0;                                                                 \
}                                                                           \
int kind##_destroy(struct Client *cptr, struct Client *sptr, struct type *l) \
{                                                                           \
  (void)cptr; (void)sptr; (void)l;                                          \
  fail_msg(#kind "_destroy called");                                        \
  return 0;                                                                 \
}                                                                           \
int kind##_list(struct Client *sptr, char *mask)                            \
{                                                                           \
  (void)sptr; (void)mask;                                                   \
  fail_msg(#kind "_list called");                                           \
  return 0;                                                                 \
}
OTHERS(gline, Gline)
OTHERS(shun, Shun)
OTHERS(zline, Zline)
struct Client *find_match_server(char *mask)
{ (void)mask; fail_msg("find_match_server called"); return NULL; }
int need_more_params(struct Client *cptr, const char *cmd)
{ (void)cptr; fail_msg("%s: need_more_params called", cmd); return 0; }
int send_reply(struct Client *to, int reply, ...)
{ (void)to; fail_msg("send_reply(%d) called", reply); return 0; }
void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{ (void)from; (void)cmd; (void)tok; (void)to; (void)pattern; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{ (void)subsys; (void)severity; (void)flags; (void)fmt; }
void debug(int level, const char *form, ...) { (void)level; (void)form; }
int log_inassert;

static time_t edit(int (*handler)(struct Client *, struct Client *, int, char **),
                   time_t *lastmod, time_t was)
{
  char mask[] = "*@192.0.2.1", to[] = "*", expire[] = "3600", reason[] = "why";
  char *parv[] = { NULL, mask, to, expire, reason, NULL };

  *lastmod = was;
  sent = 0;
  handler(&oper, &oper, 5, parv);
  return sent;
}

static void an_edit_is_newer_than_the_line(void **state)
{
  struct { int (*handler)(struct Client *, struct Client *, int, char **);
           time_t *lastmod; } kind[] = {
    { mo_gline, &gline.gl_lastmod },
    { mo_shun, &shun.sh_lastmod },
    { mo_zline, &zline.zl_lastmod },
  };
  unsigned int i;

  (void)state;
  cli_connect(&oper) = &oper_con;
  SetPriv(&oper, PRIV_GLINE);
  SetPriv(&oper, PRIV_SHUN);
  SetPriv(&oper, PRIV_ZLINE);
  for (i = 0; i < sizeof(kind) / sizeof(kind[0]); i++) {
    assert_int_equal(edit(kind[i].handler, kind[i].lastmod, NOW - 5), NOW);
    /* changed in this second, and by a server whose clock is ahead */
    assert_int_equal(edit(kind[i].handler, kind[i].lastmod, NOW), NOW + 1);
    assert_int_equal(edit(kind[i].handler, kind[i].lastmod, NOW + 9), NOW + 10);
  }
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(an_edit_is_newer_than_the_line),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
