/*
 * webpush_send_cmocka.c - what webpush_send_async() hands the HTTP client.
 *
 * Links the REAL webpush.o and webpush_endpoint.o.  kc_http_request() is a
 * stub that keeps the Authorization header of the last request.  The link
 * wraps curl_slist_append() (-Wl,--wrap), which counts the headers made and
 * can fail like one out of memory, and curl_slist_free_all(), which counts
 * the ones freed.
 *
 *  - The VAPID audience ("aud", RFC 8292 section 2) is the endpoint's
 *    origin, whatever follows the host.
 *  - Every header made is freed, whichever append fails.
 */
#include "config.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include <curl/curl.h>
#include <kc/kc.h>
#include <kc/kc_http.h>

#include "ircd_log.h"
#include "webpush.h"
#include "webpush_keyring.h"

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/* ------------------------------------------------------------------ */
/* The header list                                                     */
/* ------------------------------------------------------------------ */

static int appends;       /* calls */
static int fail_append;   /* the call that fails, 0 = none */
static int live;          /* headers made and not freed */

struct curl_slist *__real_curl_slist_append(struct curl_slist *l, const char *s);
struct curl_slist *__wrap_curl_slist_append(struct curl_slist *l, const char *s);
void __real_curl_slist_free_all(struct curl_slist *l);
void __wrap_curl_slist_free_all(struct curl_slist *l);

struct curl_slist *__wrap_curl_slist_append(struct curl_slist *l, const char *s)
{
  struct curl_slist *r;

  if (++appends == fail_append)
    return NULL;
  r = __real_curl_slist_append(l, s);
  assert_non_null(r);
  live++;
  return r;
}

void __wrap_curl_slist_free_all(struct curl_slist *l)
{
  struct curl_slist *p;

  for (p = l; p; p = p->next)
    live--;
  __real_curl_slist_free_all(l);
}

/* ------------------------------------------------------------------ */
/* The HTTP client                                                     */
/* ------------------------------------------------------------------ */

static int requests;
static int request_rc;    /* what it answers */
static char authorization[1200];

int kc_http_request(const struct kc_http_request *req, kc_http_callback cb,
                    void *data)
{
  const struct curl_slist *h;

  requests++;
  authorization[0] = '\0';
  for (h = req->headers; h; h = h->next)
    if (0 == strncmp(h->data, "Authorization: ", 15))
      snprintf(authorization, sizeof(authorization), "%s", h->data + 15);
  if (request_rc == 0)
    cb(NULL, data);       /* over at once: frees the context */
  return request_rc;
}

static int setup(void **state)
{
  unsigned char priv[32];
  char id[WEBPUSH_KEY_ID_LEN + 1];

  (void)state;
  memset(priv, 7, sizeof(priv));
  assert_int_equal(webpush_key_load(priv, sizeof(priv), NULL, id, sizeof(id)), 0);
  assert_int_equal(webpush_set_current_key(id), 0);
  appends = fail_append = live = requests = request_rc = 0;
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  webpush_cleanup();
  return 0;
}

static int send_to(const char *endpoint)
{
  struct webpush_subscription sub;

  memset(&sub, 0, sizeof(sub));
  snprintf(sub.endpoint, sizeof(sub.endpoint), "%s", endpoint);
  return webpush_send_async(&sub, (const unsigned char *)"x", 1, 60, NULL, NULL);
}

/** The payload of the last request's token ("vapid t=<h>.<payload>.<s>,
 * k=..."), decoded. */
static const char *token_payload(void)
{
  static char out[600];
  const char *p = strchr(authorization, '.');
  size_t len;

  assert_int_equal(strncmp(authorization, "vapid t=", 8), 0);
  assert_non_null(p);
  p++;
  assert_int_equal(webpush_b64url_decode(p, strcspn(p, "."),
                                         (unsigned char *)out,
                                         sizeof(out) - 1, &len), 0);
  out[len] = '\0';
  return out;
}

/** The audience is scheme, host and port: it ends where a path, a query
 * or a fragment starts, whichever is first. */
static void the_audience_is_the_origin(void **state)
{
  static const struct { const char *endpoint, *aud; } t[] = {
    { "https://push.example/one",         "https://push.example" },
    { "https://push.example/one?a=b",     "https://push.example" },
    { "https://push.example",             "https://push.example" },
    { "https://push.example?a=b",         "https://push.example" },
    { "https://push.example?a=b/c",       "https://push.example" },
    { "https://push.example#a/b",         "https://push.example" },
    { "https://push.example:8443?a=b/c",  "https://push.example:8443" },
  };
  char want[128];
  unsigned int i;

  (void)state;
  for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    assert_int_equal(send_to(t[i].endpoint), 0);
    snprintf(want, sizeof(want), "{\"aud\":\"%s\",\"exp\":", t[i].aud);
    if (strncmp(token_payload(), want, strlen(want)) != 0)
      fail_msg("%s: %s", t[i].endpoint, token_payload());
  }
  assert_int_equal(live, 0);
}

/** An endpoint is checked again when a delivery starts, wherever its
 * record came from: nothing is sent to one REGISTER would not take. */
static void a_stored_endpoint_is_checked_again(void **state)
{
  (void)state;
  assert_int_equal(send_to("http://push.example/one"), -1);
  assert_int_equal(send_to("https://127.0.0.1/one"), -1);
  assert_int_equal(send_to(""), -1);
  assert_int_equal(requests, 0);
  assert_int_equal(send_to("https://push.example/one"), 0);
  assert_int_equal(requests, 1);
}

/** No header is left behind: not when the delivery starts, not when the
 * HTTP client refuses it, and not when any one of the appends fails, which
 * sends nothing. */
static void every_header_is_freed(void **state)
{
  int i, n;

  (void)state;
  assert_int_equal(send_to("https://push.example/one"), 0);
  assert_int_equal(requests, 1);
  assert_int_equal(live, 0);
  n = appends;
  assert_true(n >= 4);

  request_rc = -1;
  assert_int_equal(send_to("https://push.example/one"), -1);
  assert_int_equal(requests, 2);
  assert_int_equal(live, 0);

  for (i = 1; i <= n; i++) {
    appends = 0;
    fail_append = i;
    assert_int_equal(send_to("https://push.example/one"), -1);
    assert_int_equal(appends, i);
    assert_int_equal(requests, 2);
    assert_int_equal(live, 0);
  }
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(the_audience_is_the_origin, setup, teardown),
    cmocka_unit_test_setup_teardown(a_stored_endpoint_is_checked_again, setup, teardown),
    cmocka_unit_test_setup_teardown(every_header_is_freed, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
