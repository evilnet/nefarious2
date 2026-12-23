/*
 * dead_link_cmocka.c - a link marked dead is exited in the pass of the
 * event loop that marked it
 *
 * A write error, or a sendQ over its limit, is found in the middle of a
 * send, where the caller may be walking a channel's members: dead_link()
 * marks the link, and reap_dead_links() exits it from the loop.  Left to
 * the next ping check, the link dropped every line sent to it and raised a
 * write event in every pass.
 *
 * This includes the real send.c, compiled with -ffunction-sections and
 * linked with --gc-sections, and links the real event core and epoll
 * engine.  Links are socketpairs, writable throughout.  exit_dead_client()
 * comes here: it notes the exit and closes the link.
 */
#include "config.h"

#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <cmocka.h>

/* send.c's headers carry a comment with a slash-star in it, and it has
 * static helpers no caller here keeps; -Wall's reports are send.c's. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wformat-truncation"
#include "../send.c"
#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* The links                                                           */
/* ------------------------------------------------------------------ */

#define NLINKS 2
#define SENDQ_LIMIT 5000

static struct link {
  struct Client client;
  struct Connection con;
  int peer;
  int write_events;
  int exits;
  char reason[EXITREASONLEN + 1];
} links[NLINKS];

/** What another link's exit sends to, as an exit's QUITs and notices do. */
static struct link *exit_sends_to;
/** The socket refuses the next write. */
static int write_fails;

static struct link *link_of(struct Client *cptr)
{
  int i;

  for (i = 0; i < NLINKS; i++)
    if (cptr == &links[i].client)
      return &links[i];
  fail_msg("not a link of ours");
  return NULL;
}

/** The socket side of client_sock_callback(). */
static void link_callback(struct Event *ev)
{
  struct link *l = (struct link *) s_data(ev_socket(ev));

  if (ev_type(ev) == ET_WRITE) {
    l->write_events++;
    ClrFlag(&l->client, FLAG_BLOCKED);
    send_queued(&l->client);
  }
}

static void link_open(struct link *l)
{
  int sv[2];

  memset(l, 0, sizeof(*l));
  l->client.cli_connect = &l->con;
  l->con.con_client = &l->client;
  cli_from(&l->client) = &l->client;
  cli_status(&l->client) = STAT_SERVER;
  snprintf(cli_name(&l->client), HOSTLEN, "leaf%d.test", (int)(l - links));
  assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
  l->peer = sv[1];
  assert_true(socket_add(&l->con.con_socket, link_callback, l, SS_CONNECTED,
                         SOCK_EVENT_READABLE, sv[0]));
  LocalClientArray[sv[0]] = &l->client;
  if (sv[0] > HighestFd)
    HighestFd = sv[0];
}

static void link_close(struct link *l)
{
  int fd = cli_fd(&l->client);

  if (fd < 0)
    return;
  LocalClientArray[fd] = NULL;
  socket_del(&l->con.con_socket);
  close(fd);
  close(l->peer);
  cli_fd(&l->client) = -1;
}

/** Queue a line, with no attempt to write it. */
static void queue(struct link *l, unsigned int length)
{
  struct MsgBuf *mb = msgq_make(NULL, "x");

  send_buffer(&l->client, mb, 0);
  msgq_clean(mb);
  if (!IsDead(&l->client))
    cli_sendQ(&l->client).length = length;
}

static void kill_by_sendq(struct link *l)
{
  queue(l, SENDQ_LIMIT + 1);
  queue(l, 0);
}

/* ------------------------------------------------------------------ */
/* The ircd around send.c                                              */
/* ------------------------------------------------------------------ */

struct Client me;
static struct Connection me_con;     /* the send counters */
struct Client his;
int HighestFd;
struct Client *LocalClientArray[MAXCONNECTIONS];
time_t CurrentTime;
int running = 1;
int log_inassert;

int exit_dead_client(struct Client *cptr, const char *dflt)
{
  struct link *l = link_of(cptr);

  assert_true(IsDead(cptr));
  l->exits++;
  snprintf(l->reason, sizeof(l->reason), "%s",
           cli_exit_reason(cptr)[0] ? cli_exit_reason(cptr) : dflt);
  link_close(l);
  if (exit_sends_to && l != exit_sends_to)
    kill_by_sendq(exit_sends_to);
  return CPTR_KILLED;
}

struct MsgBuf { int refs; };

struct MsgBuf *msgq_make(struct Client *dest, const char *format, ...)
{
  struct MsgBuf *mb = calloc(1, sizeof(*mb));

  (void)dest; (void)format;
  assert_non_null(mb);
  mb->refs = 1;
  return mb;
}
struct MsgBuf *msgq_vmake(struct Client *dest, const char *format, va_list vl)
{
  (void)vl;
  return msgq_make(dest, "%s", format);
}
void msgq_clean(struct MsgBuf *mb)
{
  if (--mb->refs == 0)
    free(mb);
}
void msgq_add(struct MsgQ *mq, struct MsgBuf *mb, int prio)
{
  (void)mb; (void)prio;
  mq->length++;
}
void msgq_delete(struct MsgQ *mq, unsigned int length) { mq->length -= length; }
void dbuf_delete(struct DBuf *dyn, unsigned int length) { dyn->length -= length; }

unsigned int get_sendq(struct Client *cptr) { (void)cptr; return SENDQ_LIMIT; }

/* s_bsd.c's */
unsigned int deliver_it(struct Client *cptr, struct MsgQ *buf)
{
  if (write_fails) {
    cli_error(cptr) = EPIPE;
    SetFlag(cptr, FLAG_DEADSOCKET);
    return 0;
  }
  return buf->length;
}
void update_write(struct Client *cptr)
{
  socket_events(&cli_socket(cptr),
                (MsgQLength(&cli_sendQ(cptr)) ? SOCK_ACTION_ADD
                                              : SOCK_ACTION_DEL)
                | SOCK_EVENT_WRITABLE);
}
int ws_flush_txrem(struct Client *cptr, unsigned int *wrote_out)
{
  (void)cptr; (void)wrote_out;
  fail();
  return 0;
}

/* list.c's, enough to keep con_prev_p in step */
void client_add_sendq(struct Connection *con, struct Connection **con_p)
{
  (void)con_p;
  con_prev_p(con) = &con_next(con);
}
void client_drop_sendq(struct Connection *con) { con_prev_p(con) = NULL; }

int feature_int(enum Feature feat)
{
  return feat == FEAT_POLLS_PER_LOOP ? 20 : 0;
}
int feature_bool(enum Feature feat) { (void)feat; return 0; }

void events_assert(int ok, const char *expression, const char *file, int line)
{
  if (!ok)
    mock_assert(0, expression, file, line);
}

void server_restart(const char *message)
{
  fail_msg("server_restart: %s", message);
}
void thread_pool_poll(void) { }
/* The configured fallback engine; epoll is chosen ahead of it. */
static int no_engine_init(int max_sockets) { (void)max_sockets; return 0; }
struct Engine engine_poll = { "unused", no_engine_init, 0, 0, 0, 0, 0, 0 };

void msgq_buf_data(struct MsgBuf *mb, const char **data, unsigned int *len)
{
  (void)mb;
  *data = "x";
  *len = 1;
}
void *DoMalloc(size_t len, const char *type, const char *file, int line)
{
  void *p = malloc(len);

  (void)type; (void)file; (void)line;
  assert_non_null(p);
  return p;
}
void *DoRealloc(void *p, size_t len, const char *file, int line)
{
  (void)file; (void)line;
  p = realloc(p, len);
  assert_non_null(p);
  return p;
}
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}
/* Debug(())'s, in a DEBUGMODE build */
void debug(int level, const char *form, ...) { (void)level; (void)form; }

/* ------------------------------------------------------------------ */
/* The loop                                                            */
/* ------------------------------------------------------------------ */

static void stop_loop(struct Event *ev)
{
  if (ev_type(ev) == ET_EXPIRE)
    running = 0;
}

/** Run the event loop for one pass: its events, then the timers due. */
static void one_pass(void)
{
  struct Timer stop;

  CurrentTime = time(NULL);
  timer_add(timer_init(&stop), stop_loop, NULL, TT_RELATIVE, 0);
  running = 1;
  event_loop();
  running = 1;
}

static int group_setup(void **state)
{
  (void)state;
  CurrentTime = time(NULL);
  event_init(MAXCONNECTIONS);
  me.cli_connect = &me_con;
  me_con.con_client = &me;
  cli_status(&me) = STAT_ME;
  return 0;
}

static int setup(void **state)
{
  int i;

  (void)state;
  write_fails = 0;
  exit_sends_to = NULL;
  for (i = 0; i < NLINKS; i++)
    link_open(&links[i]);
  return 0;
}

static int teardown(void **state)
{
  int i;

  (void)state;
  for (i = 0; i < NLINKS; i++)
    link_close(&links[i]);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/* The write event that finds the error is the link's last: the same pass
 * exits it, with the error as the reason. */
static void write_error_exits_in_the_same_pass(void **state)
{
  (void)state;
  queue(&links[0], 100);
  update_write(&links[0].client);
  write_fails = 1;

  one_pass();
  assert_int_equal(links[0].exits, 1);
  assert_string_equal(links[0].reason, "Write error: Broken pipe");
  one_pass();
  one_pass();
  assert_int_equal(links[0].exits, 1);
  assert_int_equal(links[0].write_events, 1);
}

/* An overflow is found inside a send: nothing is exited there, and the
 * next pass does it.  The other link is left alone. */
static void sendq_overflow_exits_from_the_loop(void **state)
{
  (void)state;
  update_write(&links[0].client);
  kill_by_sendq(&links[0]);
  assert_true(IsDead(&links[0].client));
  assert_int_equal(links[0].exits, 0);

  one_pass();
  assert_int_equal(links[0].exits, 1);
  assert_string_equal(links[0].reason, "Max sendQ exceeded");
  assert_int_equal(links[1].exits, 0);
}

/* What an exit sends can kill a link the walk is already past. */
static void link_killed_by_an_exit_goes_in_the_same_pass(void **state)
{
  int low = cli_fd(&links[0].client) > cli_fd(&links[1].client);

  (void)state;
  exit_sends_to = &links[low];
  kill_by_sendq(&links[!low]);
  one_pass();
  assert_int_equal(links[!low].exits, 1);
  assert_int_equal(links[low].exits, 1);
}

/* The timer is armed anew for a link that dies later. */
static void later_death_is_reaped_too(void **state)
{
  (void)state;
  kill_by_sendq(&links[0]);
  one_pass();
  one_pass();
  kill_by_sendq(&links[1]);
  one_pass();
  assert_int_equal(links[0].exits, 1);
  assert_int_equal(links[1].exits, 1);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(write_error_exits_in_the_same_pass, setup, teardown),
    cmocka_unit_test_setup_teardown(sendq_overflow_exits_from_the_loop, setup, teardown),
    cmocka_unit_test_setup_teardown(link_killed_by_an_exit_goes_in_the_same_pass, setup, teardown),
    cmocka_unit_test_setup_teardown(later_death_is_reaped_too, setup, teardown),
  };

  return cmocka_run_group_tests(tests, group_setup, NULL);
}
