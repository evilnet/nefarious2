/*
 * markread_error_log_cmocka.c - a server's read marker the store fails to
 * take.
 *
 * Links the REAL m_markread.o (with the ircd's own printf and string
 * helpers) and stubs what is underneath it: the store fails every write,
 * and the send layer and the log count and record.
 *
 * - Every such marker is relayed, and told to no client.
 * - It is logged once a minute, with how many were not logged.
 */
#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "capab.h"
#include "channel.h"
#include "client.h"
#include "handlers.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "metadata.h"
#include "send.h"
#include "struct.h"

struct Client me;
struct Client *GlobalClientList;
time_t CurrentTime = 2000000000;
int log_inassert;

static int nevents;                     /* lines to a client */
static int nrelays;                     /* lines to servers */
static char relay[512];                 /* the last of them */
static int nlogs;
static char logged[512];                /* the last line logged */

void sendcmdto_one_event(struct Client *from, const char *cmd,
                         const char *tok, struct Client *to, int respond,
                         const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)to; (void)respond; (void)pattern;
  nevents++;
}

void send_reply_line(struct Client *to, const char *pattern, ...)
{ (void)to; (void)pattern; }
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  struct VarData vd;

  (void)from; (void)cmd; (void)tok; (void)one;
  vd.vd_format = pattern;
  va_start(vd.vd_args, pattern);
  ircd_snprintf(0, relay, sizeof(relay), "%v", &vd);
  va_end(vd.vd_args);
  nrelays++;
}
int send_reply(struct Client *to, int reply, ...)
{ (void)to; (void)reply; return 0; }
void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{ (void)to; (void)command; (void)code; (void)context; (void)description; fail(); }
int protocol_violation(struct Client *cptr, const char *pattern, ...)
{ (void)cptr; (void)pattern; return 0; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  struct VarData vd;

  (void)subsys; (void)severity; (void)flags;
  vd.vd_format = fmt;
  va_start(vd.vd_args, fmt);
  ircd_snprintf(0, logged, sizeof(logged), "%v", &vd);
  va_end(vd.vd_args);
  nlogs++;
}
void debug(int level, const char *form, ...) { (void)level; (void)form; }
void webpush_notify_read(const char *account, const char *target,
                         const char *timestamp)
{ (void)account; (void)target; (void)timestamp; }
/* No window comes in here; int, for a caller that reads an answer. */
int presence_apply_close(const char *anchor, int anchor_is_session,
                         const char *channel, int64_t start, int64_t end)
{
  (void)anchor; (void)anchor_is_session; (void)channel; (void)start; (void)end;
  return 0;
}
int64_t presence_norm_time(int64_t v) { return v; }

/* The store: there, and failing. */
static int store_answer = -1;
int metadata_lmdb_is_available(void) { return 1; }
int metadata_readmarker_get(const char *account, const char *target,
                            char *timestamp)
{ (void)account; (void)target; (void)timestamp; return -1; }
int metadata_readmarker_set(const char *account, const char *target,
                            const char *timestamp)
{ (void)account; (void)target; (void)timestamp; return store_answer; }

int history_unix_to_iso(const char *unix_ts, char *iso_buf, size_t iso_buflen)
{ (void)unix_ts; (void)iso_buf; (void)iso_buflen; return -1; }
int history_iso_to_unix(const char *iso_ts, char *unix_buf, size_t unix_buflen)
{ (void)iso_ts; (void)unix_buf; (void)unix_buflen; return -1; }

/** "MR ann #<n> 1700000000.000" from another server, @a count of them. */
static void markers(struct Client *peer, unsigned int count)
{
  unsigned int n;

  for (n = 1; n <= count; n++) {
    char cmd[] = "MR", account[] = "ann", target[16], ts[] = "1700000000.000";
    char *parv[5] = { cmd, account, target, ts, NULL };

    snprintf(target, sizeof(target), "#%u", n);
    ms_markread(peer, peer, 4, parv);
  }
}

static void a_failing_store_logs_once_a_minute(void **state)
{
  static struct Client peer, ann;
  static struct Connection ann_con;
  static struct User ann_user;

  (void)state;
  /* A client the marker would be told to, had it been stored. */
  cli_connect(&ann) = &ann_con;
  con_client(&ann_con) = &ann;
  cli_user(&ann) = &ann_user;
  cli_status(&ann) = STAT_USER;
  ircd_strncpy(ann_user.account, "ann", sizeof(ann_user.account));
  CapSet(cli_active(&ann), CAP_DRAFT_READMARKER);
  GlobalClientList = &ann;

  markers(&peer, 5);
  assert_int_equal(nrelays, 5);
  assert_string_equal(relay, "ann #5 1700000000.000");
  assert_int_equal(nevents, 0);
  assert_int_equal(nlogs, 1);
  assert_non_null(strstr(logged, "ann/#1 "));
  assert_non_null(strstr(logged, "(0 more "));

  CurrentTime += 59;
  markers(&peer, 1);
  assert_int_equal(nlogs, 1);

  CurrentTime += 1;
  markers(&peer, 3);
  assert_int_equal(nlogs, 2);
  assert_non_null(strstr(logged, "ann/#1 "));
  assert_non_null(strstr(logged, "(5 more "));
  assert_int_equal(nrelays, 9);
  assert_int_equal(nevents, 0);

  /* Stored, it is told to the client and not logged. */
  store_answer = 0;
  markers(&peer, 1);
  assert_int_equal(nevents, 1);
  assert_int_equal(nlogs, 2);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(a_failing_store_logs_once_a_minute),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
