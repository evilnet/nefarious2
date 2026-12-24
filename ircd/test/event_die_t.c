/*
 * event_die_t.c - what still runs once a handler has stopped the server
 * (server_die() clears `running').
 *
 * The real event core and the engine the server is built with: nothing of
 * the pass that is under way may run after it -- no other socket's
 * handler, no timer, no signal read together with the one that did it.
 *
 * A failed assertion prints where and what; the program exits non-zero
 * if any did.
 */
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "ircd.h"
#include "ircd_events.h"
#include "ircd_features.h"

time_t CurrentTime;
int running = 1;

int feature_int(enum Feature feat)
{
  (void)feat;
  return 20;                    /* FEAT_POLLS_PER_LOOP */
}

void server_restart(const char *message)
{
  (void)message;
}

static int checks;              /**< assertions evaluated */
static int failures;            /**< assertions that did not hold */

static void check(int ok, const char *file, int line, const char *what)
{
  checks++;
  if (!ok) {
    failures++;
    printf("FAILED %s:%d: %s\n", file, line, what);
  }
}

#define assert_int_equal(a, b) \
  check((long)(a) == (long)(b), __FILE__, __LINE__, #a " == " #b)

static int reads, timers, signals;

/** Every handler here stops the server, as server_die() does. */
static void stopping_handler(struct Event *ev)
{
  switch (ev_type(ev)) {
  case ET_READ:   reads++;   break;
  case ET_EXPIRE: timers++;  break;
  case ET_SIGNAL: signals++; break;
  default:        return;
  }
  running = 0;
}

static void nothing_of_the_pass_runs_after_die(void)
{
  struct Socket sock[2];
  struct Timer timer;
  int sv[2][2], i;

  for (i = 0; i < 2; i++) {
    assert_int_equal(socketpair(AF_UNIX, SOCK_STREAM, 0, sv[i]), 0);
    assert_int_equal(socket_add(&sock[i], stopping_handler, 0, SS_CONNECTED,
                                SOCK_EVENT_READABLE, sv[i][0]), 1);
    assert_int_equal(write(sv[i][1], "x", 1), 1);
  }
  timer_add(timer_init(&timer), stopping_handler, 0, TT_RELATIVE, 0);

  running = 1;
  event_loop();
  assert_int_equal(reads, 1);
  assert_int_equal(timers, 0);

  /* The exit path closes what is left. */
  if (!timers)
    timer_del(&timer);
  for (i = 0; i < 2; i++) {
    socket_del(&sock[i]);
    close(sv[i][0]);
    close(sv[i][1]);
  }
}

static void a_signal_read_with_the_last_one_is_not_handled(void)
{
  static struct Signal term, hup;

  signal_add(&term, stopping_handler, 0, SIGTERM);
  signal_add(&hup, stopping_handler, 0, SIGHUP);
  raise(SIGTERM);
  raise(SIGTERM);
  raise(SIGHUP);

  running = 1;
  event_loop();
  assert_int_equal(signals, 1);
}

int main(void)
{
  CurrentTime = time(0);
  event_init(64);
  nothing_of_the_pass_runs_after_die();
  a_signal_read_with_the_last_one_is_not_handled();
  printf("event_die_t: %d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
