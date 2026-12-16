/* cmocka suite for the webhook listener (ircd/webhook_listener.c) over a real
 * loopback socket.  The event loop is a fake that records the callbacks the
 * listener registers; each test connects, writes a request, runs the
 * listener's accept and read callbacks by hand, and reads the answer. */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <cmocka.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "../../include/kc/kc.h"
#include "../../include/webhook_listener.h"

#define SECRET "x3-webhook-secret"

/* --- the clock --- */

/* The listener's time() and the suite's own are this one (the suite is
 * linked with -Wl,--wrap=time): the real clock plus what a test stepped it
 * forward by, or the instant a test holds it at.  A step is never taken
 * back: the listener's replay store, its floor and its log gates outlive
 * every restart of it, so no later test may see the clock run backwards. */
static long long clock_step;
static long long clock_held;           /* nonzero: the clock stands here */

time_t __real_time(time_t *t);
time_t __wrap_time(time_t *t);

time_t __wrap_time(time_t *t)
{
  time_t v = clock_held ? (time_t)clock_held : (time_t)(__real_time(NULL) + clock_step);

  if (t)
    *t = v;
  return v;
}

/* --- fake event loop: remembers callbacks, fires only when told --- */

#define MAX_FDS 64
static struct {
  int used;
  void (*cb)(int fd, int events, void *data);
  void *data;
} fds[MAX_FDS];
static int dummy_timer;
static int timers_added;

static int fake_socket_add(int fd, int events,
                           void (*cb)(int fd, int events, void *data), void *data)
{
  (void)events;
  if (fd < 0 || fd >= MAX_FDS)
    return -1;
  fds[fd].used = 1;
  fds[fd].cb = cb;
  fds[fd].data = data;
  return 0;
}
static int fake_socket_update(int fd, int events) { (void)fd; (void)events; return 0; }
static void fake_socket_remove(int fd)
{
  if (fd >= 0 && fd < MAX_FDS)
    fds[fd].used = 0;
}
/* The event queue's tick (the one timer armed for 0 ms; a connection's
 * timeout is not), so a test can run the queue.  Armed once while events
 * wait, so it is kept across tests. */
static void (*queue_tick)(void *data);
static void *queue_tick_data;

static void *fake_timer_add(unsigned long ms, void (*cb)(void *data), void *data)
{
  timers_added++;
  if (ms == 0) {
    queue_tick = cb;
    queue_tick_data = data;
  }
  return &dummy_timer;
}
static void fake_timer_cancel(void *h) { (void)h; }
static unsigned long fake_now(void) { return (unsigned long)time(NULL); }
static void fake_poll_hint_ms(long ms) { (void)ms; }

static const struct kc_event_ops fake_ops = {
  fake_socket_add, fake_socket_update, fake_socket_remove,
  fake_timer_add, fake_timer_cancel, fake_now, fake_poll_hint_ms
};

/* --- log capture --- */

static int warnings;
static char last_warning[512];

static void fake_log(enum kc_log_level level, const char *fmt, ...)
{
  va_list ap;
  if (level != KC_LOG_WARNING)
    return;
  warnings++;
  va_start(ap, fmt);
  vsnprintf(last_warning, sizeof(last_warning), fmt, ap);
  va_end(ap);
}
static const struct kc_log_ops fake_log_ops = { fake_log };

/* --- listener --- */

static int port;
static int listener = -1;

/* What the last event handed to the host carried. */
static int events_seen;
static char seen_user_id[64];

static void on_event(const struct kc_webhook_event *ev, void *data)
{
  (void)data;
  events_seen++;
  snprintf(seen_user_id, sizeof(seen_user_id), "%s", ev->user_id ? ev->user_id : "");
}

static int free_port(void)
{
  struct sockaddr_in a;
  socklen_t len = sizeof(a);
  int fd = socket(AF_INET, SOCK_STREAM, 0), p;

  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert_int_equal(bind(fd, (struct sockaddr *)&a, sizeof(a)), 0);
  assert_int_equal(getsockname(fd, (struct sockaddr *)&a, &len), 0);
  p = ntohs(a.sin_port);
  close(fd);
  return p;
}

/* What the host says it acts on: everything but a session event (a login). */
static int host_acts_on(const struct kc_webhook_event *ev, void *data)
{
  (void)data;
  return ev->resource_type != KC_WH_RESOURCE_USER_SESSION;
}

/* Start (or restart, as a rehash does) the listener on loopback.  batch
 * stands for any setting other than the secret. */
static int legacy_on;          /* the next start takes the plain secret header */
static size_t max_size;        /* the next start's max_request_size (0: default) */
static const char *bind_name;  /* the next start's bind address (NULL: 127.0.0.1) */

static void start_window(int batch, int window)
{
  struct kc_webhook_config cfg;
  int fd;

  memset(&cfg, 0, sizeof(cfg));
  cfg.port = port;
  cfg.legacy_secret = legacy_on;
  cfg.max_request_size = max_size;
  cfg.bind_address = bind_name ? bind_name : "127.0.0.1";
  cfg.secret = SECRET;
  cfg.batch_size = batch;
  cfg.signature_window = window;
  cfg.acts_on = host_acts_on;
  assert_int_equal(kc_webhook_init(&cfg, on_event, NULL), 0);
  listener = -1;
  for (fd = 0; fd < MAX_FDS; fd++)
    if (fds[fd].used && fds[fd].data == NULL)
      listener = fd;
  assert_true(listener >= 0);
}

static void start(int batch)
{
  start_window(batch, 0);
}

static void sign(const char *body, long long t, char *out, size_t outlen)
{
  unsigned char mac[32];
  unsigned int maclen = sizeof(mac);
  char msg[4096];
  int i, n;

  n = snprintf(msg, sizeof(msg), "%lld.%s", t, body);
  HMAC(EVP_sha256(), SECRET, (int)strlen(SECRET), (unsigned char *)msg, (size_t)n, mac, &maclen);
  n = snprintf(out, outlen, "t=%lld,v1=", t);
  for (i = 0; i < 32; i++)
    n += snprintf(out + n, outlen - (size_t)n, "%02x", mac[i]);
}

/* Send raw over a fresh connection, drive the listener, and return the
 * status line's code; *resp (if given) gets the whole answer. */
static int request(const char *raw, char *resp, size_t resplen)
{
  struct sockaddr_in a;
  char buf[2048];
  ssize_t n;
  int c, fd, guard, code = -1;

  c = socket(AF_INET, SOCK_STREAM, 0);
  {
    /* A listener that never answers fails the test, not hangs it. */
    struct timeval tv = { 5, 0 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  }
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons((unsigned short)port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert_int_equal(connect(c, (struct sockaddr *)&a, sizeof(a)), 0);
  assert_true(write(c, raw, strlen(raw)) == (ssize_t)strlen(raw));

  fds[listener].cb(listener, 1, fds[listener].data);         /* accept */
  for (guard = 0; guard < 16; guard++) {                     /* read until it answers and closes */
    int any = 0;
    for (fd = 0; fd < MAX_FDS; fd++)
      if (fds[fd].used && fd != listener && fds[fd].data) {
        fds[fd].cb(fd, 1, fds[fd].data);
        any = 1;
        break;
      }
    if (!any)
      break;
  }
  n = read(c, buf, sizeof(buf) - 1);
  close(c);
  if (n <= 0)
    return -1;
  buf[n] = '\0';
  sscanf(buf, "HTTP/1.1 %d", &code);
  if (resp)
    snprintf(resp, resplen, "%s", buf);
  return code;
}

static int post(const char *path, const char *body, const char *sig)
{
  char raw[4096];
  snprintf(raw, sizeof(raw),
           "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
           "%s%s%sContent-Length: %zu\r\n\r\n%s",
           path, sig ? "X-Webhook-Signature: " : "", sig ? sig : "", sig ? "\r\n" : "",
           strlen(body), body);
  return request(raw, NULL, 0);
}

static int setup_group(void **s)
{
  (void)s;
  port = free_port();
  return kc_init(&fake_ops, &fake_log_ops);
}

static int teardown_group(void **s)
{
  (void)s;
  kc_webhook_shutdown();
  kc_shutdown();
  return 0;
}

#define EVENT(id) "{\"id\":\"" id "\",\"time\":1,\"realmName\":\"testnet\",\"resourceType\":\"USER\"," \
                  "\"operationType\":\"DELETE\",\"resourcePath\":\"users/0b4a2f0e-1d4c-4c4a-9a1e-000000000001\"}"

/* #301: a request that is not a POST to the webhook path is refused, not
 * answered 200 as if a healthy endpoint had taken it. */
static void test_wrong_method_or_path_is_refused(void **s)
{
  char resp[2048];
  (void)s;
  start(0);
  assert_int_equal(request("GET / HTTP/1.1\r\nHost: x\r\n\r\n", resp, sizeof(resp)), 405);
  assert_non_null(strstr(resp, "\r\nAllow: POST\r\n"));
  assert_int_equal(post("/admin", "{}", NULL), 404);
}

/* #300: a rehash that re-creates the listener keeps the ids it accepted, so
 * a captured delivery is still refused after it. */
static void test_replay_is_refused_after_a_restart(void **s)
{
  char sig[128];
  long long t = (long long)time(NULL);
  (void)s;
  start(0);
  sign(EVENT("restart-1"), t, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("restart-1"), sig), 200);
  assert_int_equal(post("/", EVENT("restart-1"), sig), 401);
  start(7);                                          /* a setting other than the secret changed */
  assert_int_equal(post("/", EVENT("restart-1"), sig), 401);
}

/* #300: a signed delivery that names no event id cannot be guarded against
 * replay, and every signing SPI sends one: refused. */
static void test_signed_event_without_an_id_is_refused(void **s)
{
  const char *body = "{\"time\":1,\"realmName\":\"testnet\",\"resourceType\":\"USER\","
                     "\"operationType\":\"DELETE\",\"resourcePath\":\"users/x\"}";
  struct kc_webhook_stats st;
  char sig[128];
  (void)s;
  start(0);
  sign(body, (long long)time(NULL), sig, sizeof(sig));
  assert_int_equal(post("/", body, sig), 400);
  kc_webhook_stats_get(&st);
  assert_int_equal(st.events_no_id, 1);
}

/* #301: a flood of refusals writes one warning per cause per minute, and the
 * next one says how many were held back. */
static void test_refusals_do_not_flood_the_log(void **s)
{
  int i, before;
  (void)s;
  start(0);
  before = warnings;
  for (i = 0; i < 20; i++)
    assert_int_equal(post("/", EVENT("flood"), "t=1,v1=00"), 401);   /* malformed */
  assert_int_equal(warnings - before, 1);
  assert_non_null(strstr(last_warning, "rejected request"));
}

/* Review of #325: a rehash that widens the signature window cannot bring
 * back the ids the narrower one let go (kept twice the window).  A
 * delivery signed before the ring's memory begins is refused; one after
 * it is taken as before.
 *
 * The rule only shows on a listener that has been up longer than twice
 * the narrow window: until then the start floor is the later of the two,
 * and refuses the same deliveries by itself.  So the clock is stepped:
 * 1000 s after the suite's first start the window goes from 300 s to
 * 3000 s, and the store is complete from 600 s before that moment only.
 * The deliveries signed one second either side of it are both later than
 * the start floor and inside the new window: only the widening tells them
 * apart.  Runs last: it leaves a floor later than the start floor, which
 * test_signed_before_start_is_refused needs to be the one in force. */
static void test_widened_window_does_not_reopen_replay(void **s)
{
  long long now, kept_from;
  struct kc_webhook_stats st;
  char sig[128];
  (void)s;
  start_window(0, 300);
  now = (long long)time(NULL) + 1000;
  clock_held = now;
  start_window(0, 3000);                 /* the ring kept ids for 600 s */
  kept_from = now - 600;
  sign(EVENT("widen-old"), kept_from - 1, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("widen-old"), sig), 401);
  kc_webhook_stats_get(&st);
  assert_string_equal(st.last_reject_cause, "signed before the replay store");
  sign(EVENT("widen-kept"), kept_from + 1, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("widen-kept"), sig), 200);
  sign(EVENT("widen-new"), now, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("widen-new"), sig), 200);
  clock_step = now - (long long)__real_time(NULL);   /* the clock runs on from here */
  clock_held = 0;
}

/* Review of #325: an id longer than any Keycloak id is refused, not kept
 * in the replay store for twice the window. */
static void test_overlong_id_is_refused(void **s)
{
  char id[KC_WEBHOOK_ID_MAX + 2];
  char body[512];
  char sig[128];
  (void)s;
  start(0);
  memset(id, 'a', sizeof(id) - 1);
  id[sizeof(id) - 1] = '\0';
  snprintf(body, sizeof(body), "{\"id\":\"%s\",\"time\":1,\"realmName\":\"testnet\","
           "\"type\":\"LOGIN\"}", id);
  sign(body, (long long)time(NULL), sig, sizeof(sig));
  assert_int_equal(post("/", body, sig), 400);
}

/* Review of #325: the replay store starts empty, so a delivery signed
 * before the listener first started could be one it took before a
 * restart: refused.  The SPI signs every attempt afresh, so its retries
 * pass. */
static void test_signed_before_start_is_refused(void **s)
{
  long long now = (long long)time(NULL);
  struct kc_webhook_stats st;
  char sig[128];
  (void)s;
  start(0);
  /* 200 s back: inside the signature window (300 s), and before the
   * suite's first start unless the tests before this one took that long
   * (at 5 s back, a slow run of them answered 200). */
  sign(EVENT("before-start"), now - 200, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("before-start"), sig), 401);
  kc_webhook_stats_get(&st);
  assert_string_equal(st.last_reject_cause, "signed before the replay store");
  sign(EVENT("before-start"), now, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("before-start"), sig), 200);
}

/* Review of #325: a first read that fills the 4096-byte buffer exactly
 * is parsed (it was answered 400). */
static void test_exactly_full_first_read_is_parsed(void **s)
{
  char raw[8192];
  char pad[4096];
  int head, n;
  (void)s;
  start(0);
  head = snprintf(raw, sizeof(raw), "POST / HTTP/1.1\r\nHost: x\r\nX-Pad: \r\n"
                  "Content-Length: 2\r\n\r\n{}");
  n = 4096 - head;
  memset(pad, 'p', (size_t)n);
  pad[n] = '\0';
  snprintf(raw, sizeof(raw), "POST / HTTP/1.1\r\nHost: x\r\nX-Pad: %s\r\n"
           "Content-Length: 2\r\n\r\n{}", pad);
  assert_int_equal((int)strlen(raw), 4096);
  assert_int_equal(request(raw, NULL, 0), 401);       /* no signature */
}

/* Review of #325: a request over max_request_size is refused 413 and
 * counted. */
static void test_too_large_is_refused(void **s)
{
  static char raw[4097];
  struct kc_webhook_stats st;
  unsigned long before;
  int head;
  (void)s;
  max_size = 2048;
  start(0);
  max_size = 0;
  /* 4096 bytes: one read takes them all, so the answer is not lost to a
   * reset over unread bytes. */
  head = snprintf(raw, sizeof(raw), "POST / HTTP/1.1\r\nHost: x\r\n"
                  "Content-Length: 4000\r\n\r\n");
  memset(raw + head, 'x', (size_t)(4096 - head));
  raw[4096] = '\0';
  kc_webhook_stats_get(&st);
  before = st.requests_too_large;
  assert_int_equal(request(raw, NULL, 0), 413);
  kc_webhook_stats_get(&st);
  assert_int_equal(st.requests_too_large, before + 1);
}

/* Review of #325: the plain secret header (legacy_secret) is held to the
 * same id cap as a signed delivery. */
static void test_overlong_id_is_refused_on_the_legacy_path(void **s)
{
  char id[KC_WEBHOOK_ID_MAX + 2];
  char body[512];
  char raw[1024];
  (void)s;
  legacy_on = 1;
  start(0);
  legacy_on = 0;
  memset(id, 'b', sizeof(id) - 1);
  id[sizeof(id) - 1] = '\0';
  snprintf(body, sizeof(body), "{\"id\":\"%s\",\"time\":1,\"realmName\":\"testnet\","
           "\"type\":\"LOGIN\"}", id);
  snprintf(raw, sizeof(raw), "POST / HTTP/1.1\r\nHost: x\r\nX-Webhook-Secret: %s\r\n"
           "Content-Length: %zu\r\n\r\n%s", SECRET, strlen(body), body);
  assert_int_equal(request(raw, NULL, 0), 400);
  start(0);                                          /* legacy off again */
}

static int post_raw_length(const char *length_header)
{
  char raw[1024];
  snprintf(raw, sizeof(raw),
           "POST / HTTP/1.1\r\nHost: x\r\n%s\r\n\r\n{}", length_header);
  return request(raw, NULL, 0);
}

/* #169: a Content-Length that is not a length is refused, not read with
 * atoi (which took "-1" and "12abc"); a second one that disagrees is
 * refused; one larger than any request the listener takes is refused at
 * once rather than waited for. */
static void test_content_length_must_be_a_length(void **s)
{
  (void)s;
  start(0);
  assert_int_equal(post_raw_length("Content-Length: -1"), 400);
  assert_int_equal(post_raw_length("Content-Length: 2abc"), 400);
  assert_int_equal(post_raw_length("Content-Length: "), 400);
  assert_int_equal(post_raw_length("Content-Length: 99999999999999999999999"), 400);
  assert_int_equal(post_raw_length("Content-Length: 2\r\nContent-Length: 3"), 400);
  {
    struct kc_webhook_stats st;
    unsigned long before;

    kc_webhook_stats_get(&st);
    before = st.requests_too_large;
    assert_int_equal(post_raw_length("Content-Length: 10000000"), 413);
    kc_webhook_stats_get(&st);
    assert_int_equal(st.requests_too_large, before + 1);
  }
  /* None at all: 411, not a signature failure. */
  assert_int_equal(post_raw_length("X-No-Length: 1"), 411);
  /* A well-formed one still reaches the signature check. */
  assert_int_equal(post_raw_length("Content-Length:  2 "), 401);
}

/* #169: a user event (the SPI's REMOVE_CREDENTIAL, as CREDENTIAL/DELETE)
 * has no resource path and no username; its subject is the root userId,
 * which the event handed to the host must carry. */
static void test_user_event_subject_is_its_user_id(void **s)
{
  const char *body = "{\"id\":\"cred-1\",\"time\":1,\"realmName\":\"testnet\","
                     "\"type\":\"REMOVE_CREDENTIAL\",\"resourceType\":\"CREDENTIAL\","
                     "\"operationType\":\"DELETE\","
                     "\"userId\":\"0b4a2f0e-1d4c-4c4a-9a1e-000000000002\"}";
  char sig[128];
  (void)s;
  start(0);
  sign(body, (long long)time(NULL), sig, sizeof(sig));
  events_seen = 0;
  assert_int_equal(post("/", body, sig), 200);
  assert_non_null(queue_tick);
  queue_tick(queue_tick_data);                       /* runs what earlier tests queued too */
  assert_true(events_seen >= 1);
  assert_string_equal(seen_user_id, "0b4a2f0e-1d4c-4c4a-9a1e-000000000002");
}

/* Hand the host every queued event (earlier tests' too). */
static void run_queue(void)
{
  struct kc_webhook_stats st;
  int guard;

  for (guard = 0; guard < 1000; guard++) {
    kc_webhook_stats_get(&st);
    if (!st.queue_depth)
      return;
    assert_non_null(queue_tick);
    queue_tick(queue_tick_data);
  }
  fail_msg("the event queue never emptied");
}

#define LOGIN_EVENT(id) "{\"id\":\"" id "\",\"time\":1,\"realmName\":\"testnet\",\"type\":\"LOGIN\"," \
                        "\"resourceType\":\"USER_SESSION\",\"operationType\":\"ACTION\"," \
                        "\"userId\":\"0b4a2f0e-1d4c-4c4a-9a1e-000000000003\"}"

/* An event the host does not act on (a login: what an SPI set to send
 * every event delivers, one per password grant) is answered 200 without
 * its id taking a place in the replay store, and is not handed to the
 * host: such events cannot fill the store and have a delete or a disable
 * refused 503.  Played back it is answered the same and still does
 * nothing.  An event the host acts on is guarded as before. */
static void test_event_not_acted_on_takes_no_slot(void **s)
{
  struct kc_webhook_stats before, st;
  long long t = (long long)time(NULL);
  char sig[128];
  (void)s;
  start(0);
  run_queue();
  events_seen = 0;
  kc_webhook_stats_get(&before);

  sign(LOGIN_EVENT("login-1"), t, sig, sizeof(sig));
  assert_int_equal(post("/", LOGIN_EVENT("login-1"), sig), 200);
  assert_int_equal(post("/", LOGIN_EVENT("login-1"), sig), 200);     /* the same bytes again */
  kc_webhook_stats_get(&st);
  assert_int_equal(st.replay_ids, before.replay_ids);
  assert_int_equal(st.events_not_acted, before.events_not_acted + 2);
  assert_int_equal(st.events_replayed, before.events_replayed);
  assert_int_equal(st.queue_depth, 0);

  sign(EVENT("acted-1"), t, sig, sizeof(sig));
  assert_int_equal(post("/", EVENT("acted-1"), sig), 200);
  assert_int_equal(post("/", EVENT("acted-1"), sig), 401);           /* guarded: a replay */
  kc_webhook_stats_get(&st);
  assert_int_equal(st.replay_ids, before.replay_ids + 1);
  assert_int_equal(st.events_not_acted, before.events_not_acted + 2);
  run_queue();
  assert_int_equal(events_seen, 1);                                  /* the delete, not the logins */
}

/* "Last event" in STATS webhook is how an operator sees that Keycloak
 * still reaches the listener with the right secret.  An event that is
 * answered and not acted on is such a delivery too -- with an SPI set to
 * send every event a login is the commonest one there is -- so it moves the
 * time, still without taking a place in the replay store.  A delivery that
 * is refused does not. */
static void test_event_not_acted_on_moves_last_event(void **s)
{
  struct kc_webhook_stats before, st;
  long long t;
  char sig[128];
  (void)s;
  run_queue();
  start(0);                              /* a start zeroes the listener's counters */
  kc_webhook_stats_get(&before);
  assert_int_equal(before.last_event_time, 0);

  assert_int_equal(post("/", LOGIN_EVENT("login-2"), NULL), 401);    /* no signature */
  kc_webhook_stats_get(&st);
  assert_int_equal(st.last_event_time, 0);

  t = (long long)time(NULL);
  sign(LOGIN_EVENT("login-2"), t, sig, sizeof(sig));
  assert_int_equal(post("/", LOGIN_EVENT("login-2"), sig), 200);
  kc_webhook_stats_get(&st);
  assert_true(st.last_event_time >= (time_t)t);
  assert_int_equal(st.events_not_acted, 1);
  assert_int_equal(st.replay_ids, before.replay_ids);
  assert_int_equal(st.queue_depth, 0);
}

/* A vhost given as a host name that has an address of each family
 * (localhost: ::1 and 127.0.0.1) is bound on the IPv4 one, where it was
 * before an IPv6 address could be configured: this suite's client, like a
 * sender given 127.0.0.1, connects over IPv4. */
static void test_host_name_is_bound_on_its_ipv4_address(void **s)
{
  (void)s;
  bind_name = "localhost";
  start(0);
  bind_name = NULL;
  assert_string_equal(kc_webhook_bound_address(), "127.0.0.1");
  assert_int_equal(post("/", "{}", NULL), 401);       /* answered: no signature */
  start(0);
}

/* An IPv6 literal is still bound as written, and the listener names it.
 * Skipped where the host has no IPv6 loopback (a container without IPv6). */
static void test_ipv6_literal_is_bound(void **s)
{
  struct sockaddr_in6 a6;
  int probe = socket(AF_INET6, SOCK_STREAM, 0), ok;
  (void)s;
  memset(&a6, 0, sizeof(a6));
  a6.sin6_family = AF_INET6;
  a6.sin6_addr = in6addr_loopback;
  ok = probe >= 0 && bind(probe, (struct sockaddr *)&a6, sizeof(a6)) == 0;
  if (probe >= 0)
    close(probe);
  if (!ok)
    skip();
  bind_name = "::1";
  start(0);
  bind_name = NULL;
  assert_string_equal(kc_webhook_bound_address(), "::1");
  start(0);
  assert_string_equal(kc_webhook_bound_address(), "127.0.0.1");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(test_wrong_method_or_path_is_refused),
    cmocka_unit_test(test_replay_is_refused_after_a_restart),
    cmocka_unit_test(test_signed_event_without_an_id_is_refused),
    cmocka_unit_test(test_refusals_do_not_flood_the_log),
    cmocka_unit_test(test_overlong_id_is_refused),
    cmocka_unit_test(test_signed_before_start_is_refused),
    cmocka_unit_test(test_exactly_full_first_read_is_parsed),
    cmocka_unit_test(test_too_large_is_refused),
    cmocka_unit_test(test_overlong_id_is_refused_on_the_legacy_path),
    cmocka_unit_test(test_content_length_must_be_a_length),
    cmocka_unit_test(test_user_event_subject_is_its_user_id),
    cmocka_unit_test(test_event_not_acted_on_takes_no_slot),
    cmocka_unit_test(test_event_not_acted_on_moves_last_event),
    cmocka_unit_test(test_host_name_is_bound_on_its_ipv4_address),
    cmocka_unit_test(test_ipv6_literal_is_bound),
    cmocka_unit_test(test_widened_window_does_not_reopen_replay),   /* last: it steps the clock */
  };
  return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
