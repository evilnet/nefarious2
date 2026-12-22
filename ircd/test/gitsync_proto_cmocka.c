/*
 * gitsync_proto_cmocka.c - the request and the records GitSync's sync
 * process reads and writes
 *
 * The server hands the sync process its request on stdin; the process
 * answers on stdout in line records the server feeds a parser from its
 * event loop.  These tests pin the format: every request field survives
 * the trip, a record stream parses the same however it is cut up, a
 * certificate blob with newlines and NULs survives, and nothing the
 * writers produce is a line the parser would refuse.
 *
 * Links only the pure ../gitsync_proto.c; the records are written to a
 * temporary file and read back.
 */
#include "config.h"

#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <cmocka.h>

#include "gitsync_git.h"
#include "gitsync_proto.h"

/* ---- helpers ---- */

struct seen {
  int phases, notes, others;
  char phase[4][GITSYNC_LINE_MAX + 1];
  char where[4][GITSYNC_LINE_MAX + 1];
  int level[8], tell[8];
  char text[8][GITSYNC_LINE_MAX + 1];
  int other;
};

static void s_phase(void *ctx, const char *phase, const char *where)
{
  struct seen *s = ctx;

  assert_true(s->phases < 4);
  strcpy(s->phase[s->phases], phase);
  strcpy(s->where[s->phases], where);
  s->phases++;
}

static void s_note(void *ctx, enum gitsync_note_level level, int tell,
                   const char *text)
{
  struct seen *s = ctx;

  assert_true(s->notes < 8);
  s->level[s->notes] = level;
  s->tell[s->notes] = tell;
  strcpy(s->text[s->notes], text);
  s->notes++;
}

static void s_other(void *ctx, int proto)
{
  struct seen *s = ctx;

  s->others++;
  s->other = proto;
}

static struct gitsync_sink sink_for(struct seen *s)
{
  struct gitsync_sink k;

  memset(s, 0, sizeof(*s));
  k.phase = s_phase;
  k.note = s_note;
  k.other_proto = s_other;
  k.ctx = s;
  return k;
}

/** A temporary file to write records to. */
static int tmp_open(void)
{
  char name[] = "/tmp/gitsync_proto_XXXXXX";
  int fd = mkstemp(name);

  assert_true(fd >= 0);
  unlink(name);
  return fd;
}

/** Everything written to \a fd, malloc'd, its length in \a *len. */
static char *tmp_slurp(int fd, size_t *len)
{
  off_t end = lseek(fd, 0, SEEK_END);
  char *b = malloc((size_t) end + 1);
  size_t got = 0;

  assert_non_null(b);
  assert_true(lseek(fd, 0, SEEK_SET) == 0);
  while (got < (size_t) end) {
    ssize_t r = read(fd, b + got, (size_t) end - got);
    assert_true(r > 0);
    got += (size_t) r;
  }
  b[got] = '\0';
  *len = got;
  return b;
}

static struct gitsync_req full_req(void)
{
  struct gitsync_req r;

  memset(&r, 0, sizeof(r));
  strcpy(r.repo_url, "ssh://git@host.example:2222/some repo with spaces.git");
  strcpy(r.branch, "feature/a b");
  strcpy(r.repo_path, "/var/lib/ircd/back\\slash\nand newline");
  strcpy(r.ssh_key, "/home/irc/.ssh/id ed25519");
  strcpy(r.host_fp, "SHA256:abc+/=");
  r.connect_timeout_ms = 5000;
  r.io_timeout_ms = 20000;
  r.deadline_s = 90;
  strcpy(r.ca_file, "/etc/ssl/ca bundle.pem");
  strcpy(r.cert_tag, "tls-cert");
  r.repair = 1;
  return r;
}

static void req_equal(const struct gitsync_req *a, const struct gitsync_req *b)
{
  assert_string_equal(a->repo_url, b->repo_url);
  assert_string_equal(a->branch, b->branch);
  assert_string_equal(a->repo_path, b->repo_path);
  assert_string_equal(a->ssh_key, b->ssh_key);
  assert_string_equal(a->host_fp, b->host_fp);
  assert_int_equal(a->connect_timeout_ms, b->connect_timeout_ms);
  assert_int_equal(a->io_timeout_ms, b->io_timeout_ms);
  assert_int_equal(a->deadline_s, b->deadline_s);
  assert_string_equal(a->ca_file, b->ca_file);
  assert_string_equal(a->cert_tag, b->cert_tag);
  assert_int_equal(a->repair, b->repair);
}

/** Write a full stream: phases, notes, a result with a certificate. */
static void write_stream(int fd, const char *cert, size_t cert_len)
{
  struct gitsync_res res;

  assert_int_equal(0, gitsync_proto_put_phase(fd, "connecting", "host.example:22"));
  assert_int_equal(0, gitsync_proto_put_phase(fd, "checkout", ""));
  assert_int_equal(0, gitsync_proto_put_note(fd, GSN_NOTICE, GSN_LOG_OPERS,
                                             "origin changed: a b\\c"));
  assert_int_equal(0, gitsync_proto_put_note(fd, GSN_CRIT, GSN_OPERS_ONLY,
                                             "two\nlines"));
  memset(&res, 0, sizeof(res));
  res.status = GSR_OK;
  strcpy(res.commit, "0123456789abcdef0123456789abcdef01234567");
  res.stash_entries = 3;
  res.hostkey = GSH_TRUSTED_NEW;
  strcpy(res.seen_host, "host.example:22");
  strcpy(res.seen_fp, "SHA256:xyz");
  strcpy(res.error, "all well, with spaces");
  if (cert_len > 0) {
    res.cert = malloc(cert_len);
    assert_non_null(res.cert);
    memcpy(res.cert, cert, cert_len);
    res.cert_len = cert_len;
  }
  assert_int_equal(0, gitsync_proto_put_result(fd, &res));
  free(res.cert);
}

static void check_stream(const struct seen *s, struct gitsync_parser *p,
                         const char *cert, size_t cert_len)
{
  struct gitsync_res got;

  assert_int_equal(2, s->phases);
  assert_string_equal("connecting", s->phase[0]);
  assert_string_equal("host.example:22", s->where[0]);
  assert_string_equal("checkout", s->phase[1]);
  assert_string_equal("", s->where[1]);
  assert_int_equal(2, s->notes);
  assert_int_equal(GSN_NOTICE, s->level[0]);
  assert_int_equal(GSN_LOG_OPERS, s->tell[0]);
  assert_string_equal("origin changed: a b\\c", s->text[0]);
  assert_int_equal(GSN_CRIT, s->level[1]);
  assert_int_equal(GSN_OPERS_ONLY, s->tell[1]);
  assert_string_equal("two\nlines", s->text[1]);

  memset(&got, 0xAA, sizeof(got));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(GSR_OK, got.status);
  assert_string_equal("all well, with spaces", got.error);
  assert_string_equal("0123456789abcdef0123456789abcdef01234567", got.commit);
  assert_int_equal(3, got.stash_entries);
  assert_int_equal(GSH_TRUSTED_NEW, got.hostkey);
  assert_string_equal("host.example:22", got.seen_host);
  assert_string_equal("SHA256:xyz", got.seen_fp);
  if (cert_len > 0) {
    assert_non_null(got.cert);
    assert_int_equal(cert_len, got.cert_len);
    assert_memory_equal(cert, got.cert, cert_len);
  } else {
    assert_null(got.cert);
    assert_int_equal(0, got.cert_len);
  }
  free(got.cert);
}

/* ---- request ---- */

static void req_round_trip(void **state)
{
  struct gitsync_req in = full_req(), out;
  char buf[GITSYNC_REQ_MAX];
  int n, theirs = -9;

  (void) state;
  n = gitsync_proto_req_encode(&in, buf, sizeof(buf));
  assert_true(n > 0);
  memset(&out, 0x55, sizeof(out));
  assert_int_equal(0, gitsync_proto_req_decode(buf, (size_t) n, &out, &theirs));
  req_equal(&in, &out);
}

static void req_empty_fields_round_trip(void **state)
{
  struct gitsync_req in, out;
  char buf[GITSYNC_REQ_MAX];
  int n, theirs;

  (void) state;
  memset(&in, 0, sizeof(in));
  strcpy(in.repo_url, "file:///srv/x.git");
  n = gitsync_proto_req_encode(&in, buf, sizeof(buf));
  assert_true(n > 0);
  memset(&out, 0x55, sizeof(out));
  assert_int_equal(0, gitsync_proto_req_decode(buf, (size_t) n, &out, &theirs));
  req_equal(&in, &out);
}

static void req_full_arrays_round_trip(void **state)
{
  struct gitsync_req in, out;
  char buf[GITSYNC_REQ_MAX];
  int n, theirs;

  (void) state;
  memset(&in, 0, sizeof(in));
  memset(in.repo_url, 'u', sizeof(in.repo_url) - 1);
  memset(in.branch, 'b', sizeof(in.branch) - 1);
  memset(in.repo_path, '\\', sizeof(in.repo_path) - 1);
  memset(in.ssh_key, '\n', sizeof(in.ssh_key) - 1);
  memset(in.host_fp, 'f', sizeof(in.host_fp) - 1);
  memset(in.ca_file, 'c', sizeof(in.ca_file) - 1);
  memset(in.cert_tag, 't', sizeof(in.cert_tag) - 1);
  n = gitsync_proto_req_encode(&in, buf, sizeof(buf));
  assert_true(n > 0);
  assert_true(n <= GITSYNC_REQ_MAX);
  assert_int_equal(0, gitsync_proto_req_decode(buf, (size_t) n, &out, &theirs));
  req_equal(&in, &out);
}

static void req_too_small_buffer(void **state)
{
  struct gitsync_req in = full_req();
  char buf[GITSYNC_REQ_MAX];
  int n, i;

  (void) state;
  n = gitsync_proto_req_encode(&in, buf, sizeof(buf));
  assert_true(n > 0);
  assert_int_equal(-1, gitsync_proto_req_encode(&in, buf, 10));
  assert_int_equal(-1, gitsync_proto_req_encode(&in, buf, (size_t) n - 1));
  assert_int_equal(n, gitsync_proto_req_encode(&in, buf, (size_t) n));
  for (i = 0; i < n; i += 7)
    assert_int_equal(-1, gitsync_proto_req_encode(&in, buf, (size_t) i));
}

static void req_missing_end_malformed(void **state)
{
  struct gitsync_req in = full_req(), out;
  char buf[GITSYNC_REQ_MAX];
  int n, theirs;

  (void) state;
  n = gitsync_proto_req_encode(&in, buf, sizeof(buf));
  assert_true(n > 4);
  /* "end\n" cut off the tail */
  assert_int_equal(-1, gitsync_proto_req_decode(buf, (size_t) n - 4, &out, &theirs));
  assert_int_equal(-1, gitsync_proto_req_decode(buf, (size_t) n - 1, &out, &theirs));
  assert_int_equal(-1, gitsync_proto_req_decode("", 0, &out, &theirs));
  assert_int_equal(-1, gitsync_proto_req_decode("url x\nend\n", 10, &out, &theirs));
}

static void req_field_too_long_malformed(void **state)
{
  struct gitsync_req out;
  char buf[GITSYNC_REQ_MAX];
  int theirs, n;

  (void) state;
  /* branch holds 255 characters; 256 do not fit, and are not cut */
  memset(buf, 'x', sizeof(buf));
  n = snprintf(buf, sizeof(buf), "proto 1\nbranch %.*s\nend\n", 256,
               "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
  assert_int_equal(-1, gitsync_proto_req_decode(buf, (size_t) n, &out, &theirs));
  n = snprintf(buf, sizeof(buf), "proto 1\nbranch %.*s\nend\n", 255,
               "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
  assert_int_equal(0, gitsync_proto_req_decode(buf, (size_t) n, &out, &theirs));
  assert_int_equal(255, (int) strlen(out.branch));
}

static void req_bad_numbers_malformed(void **state)
{
  struct gitsync_req out;
  int theirs;
  const char *bad[] = {
    "proto 1\nctimeout abc\nend\n",
    "proto 1\nctimeout -5\nend\n",
    "proto 1\nctimeout 99999999999999\nend\n",
    "proto 1\nrepair\nend\n",
    "proto x\nend\n",
    "url x\nproto 1\nend\n",
  };
  size_t i;

  (void) state;
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    assert_int_equal(-1, gitsync_proto_req_decode(bad[i], strlen(bad[i]), &out, &theirs));
}

/** A number past its field's range is refused, never wrapped: with a
 * 32-bit long, 4294967296 would read as 0 and 4294967297 as protocol 1.
 * INT_MAX itself is the last number an int field takes. */
static void req_numbers_past_range_malformed(void **state)
{
  struct gitsync_req out;
  int theirs = 0;
  const char *bad[] = {
    "proto 1\nctimeout 4294967296\nend\n",
    "proto 1\nctimeout 4294967297\nend\n",
    "proto 1\nctimeout 2147483648\nend\n",
    "proto 1\ndeadline 4294967416\nend\n",
    "proto 1\nrepair 4294967297\nend\n",
    "proto 4294967297\nend\n",
    "proto 2147483648\nend\n",
  };
  const char *edge = "proto 1\niotimeout 2147483647\nend\n";
  size_t i;

  (void) state;
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    assert_int_equal(-1, gitsync_proto_req_decode(bad[i], strlen(bad[i]), &out, &theirs));
  assert_int_equal(0, theirs);
  assert_int_equal(0, gitsync_proto_req_decode(edge, strlen(edge), &out, &theirs));
  assert_int_equal(2147483647, out.io_timeout_ms);
}

static void req_unknown_key_ignored(void **state)
{
  struct gitsync_req out;
  const char *b = "proto 1\nfuture thing\nurl file:///x\nend\n";
  int theirs;

  (void) state;
  assert_int_equal(0, gitsync_proto_req_decode(b, strlen(b), &out, &theirs));
  assert_string_equal("file:///x", out.repo_url);
}

static void proto_other_version(void **state)
{
  struct gitsync_req out;
  const char *b = "proto 2\nsomething new\n";
  int theirs = 0;

  (void) state;
  assert_int_equal(-2, gitsync_proto_req_decode(b, strlen(b), &out, &theirs));
  assert_int_equal(2, theirs);
}

/* ---- records ---- */

static void records_round_trip_in_one_feed(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  char cert[] = "-----BEGIN-----\nabc\n-----END-----\n";

  (void) state;
  assert_non_null(p);
  write_stream(fd, cert, sizeof(cert) - 1);
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  check_stream(&s, p, cert, sizeof(cert) - 1);
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void records_empty_values_round_trip(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res res, got;

  (void) state;
  assert_int_equal(0, gitsync_proto_put_phase(fd, "fetching", ""));
  assert_int_equal(0, gitsync_proto_put_phase(fd, "", ""));
  assert_int_equal(0, gitsync_proto_put_note(fd, GSN_DEBUG, GSN_LOG_ONLY, ""));
  memset(&res, 0, sizeof(res));
  res.status = GSR_FETCH_ERROR;
  res.hostkey = GSH_NONE;
  assert_int_equal(0, gitsync_proto_put_result(fd, &res));
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(2, s.phases);
  assert_string_equal("fetching", s.phase[0]);
  assert_string_equal("", s.where[0]);
  assert_string_equal("", s.phase[1]);
  assert_string_equal("", s.where[1]);
  assert_int_equal(1, s.notes);
  assert_string_equal("", s.text[0]);
  memset(&got, 0xAA, sizeof(got));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(GSR_FETCH_ERROR, got.status);
  assert_int_equal(GSH_NONE, got.hostkey);
  assert_string_equal("", got.seen_host);
  assert_string_equal("", got.seen_fp);
  assert_string_equal("", got.error);
  assert_string_equal("", got.commit);
  assert_int_equal(0, got.stash_entries);
  assert_null(got.cert);
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void records_spaces_in_non_last_values(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res res, got;

  (void) state;
  assert_int_equal(0, gitsync_proto_put_phase(fd, "a b  c", " w h e r e "));
  memset(&res, 0, sizeof(res));
  res.hostkey = GSH_MISMATCH;
  strcpy(res.seen_host, " odd host ");
  strcpy(res.seen_fp, "fp with spaces");
  assert_int_equal(0, gitsync_proto_put_result(fd, &res));
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_string_equal("a b  c", s.phase[0]);
  assert_string_equal(" w h e r e ", s.where[0]);
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(GSH_MISMATCH, got.hostkey);
  assert_string_equal(" odd host ", got.seen_host);
  assert_string_equal("fp with spaces", got.seen_fp);
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void records_byte_by_byte(void **state)
{
  int fd = tmp_open();
  size_t len, i;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  char cert[300];

  (void) state;
  for (i = 0; i < sizeof(cert); i++)
    cert[i] = (char) (i % 7 == 0 ? '\n' : i % 11 == 0 ? '\0' : 'a' + i % 26);
  write_stream(fd, cert, sizeof(cert));
  data = tmp_slurp(fd, &len);
  for (i = 0; i < len; i++) {
    int r = gitsync_parser_feed(p, data + i, 1, &k);
    assert_int_equal(i + 1 == len ? 1 : 0, r);
  }
  check_stream(&s, p, cert, sizeof(cert));
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void records_odd_chunks(void **state)
{
  int fd = tmp_open();
  size_t len, i, step;
  char *data;
  char cert[100];

  (void) state;
  memset(cert, '\n', sizeof(cert));
  write_stream(fd, cert, sizeof(cert));
  data = tmp_slurp(fd, &len);
  for (step = 2; step < 40; step += 3) {
    struct seen s;
    struct gitsync_sink k = sink_for(&s);
    struct gitsync_parser *p = gitsync_parser_new();
    int r = 0;

    for (i = 0; i < len; i += step) {
      size_t n = len - i < step ? len - i : step;
      r = gitsync_parser_feed(p, data + i, n, &k);
      assert_true(r >= 0);
    }
    assert_int_equal(1, r);
    check_stream(&s, p, cert, sizeof(cert));
    gitsync_parser_free(p);
  }
  free(data);
  close(fd);
}

static void cert_with_newlines_and_nul(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  const char cert[] = "\n\n\0\0a\nb\0\n";
  struct gitsync_res got;

  (void) state;
  write_stream(fd, cert, sizeof(cert) - 1);
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(sizeof(cert) - 1, got.cert_len);
  assert_memory_equal(cert, got.cert, sizeof(cert) - 1);
  free(got.cert);
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void cert_at_cap_round_trips(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data, *cert = malloc(GITSYNC_CERT_MAX);
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res got;
  size_t i;

  (void) state;
  assert_non_null(cert);
  for (i = 0; i < GITSYNC_CERT_MAX; i++)
    cert[i] = (char) (i * 31);
  write_stream(fd, cert, GITSYNC_CERT_MAX);
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(GITSYNC_CERT_MAX, got.cert_len);
  assert_memory_equal(cert, got.cert, GITSYNC_CERT_MAX);
  free(got.cert);
  free(cert);
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void cert_over_cap_not_written(void **state)
{
  int fd = tmp_open();
  struct gitsync_res res;
  size_t len;
  char *data;

  (void) state;
  memset(&res, 0, sizeof(res));
  res.cert = malloc(GITSYNC_CERT_MAX + 1);
  res.cert_len = GITSYNC_CERT_MAX + 1;
  assert_int_equal(-1, gitsync_proto_put_result(fd, &res));
  data = tmp_slurp(fd, &len);
  assert_int_equal(0, len);
  free(data);
  free(res.cert);
  close(fd);
}

static void cert_over_cap_malformed(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  const char *b = "cert 70000\n";

  (void) state;
  assert_int_equal(-1, gitsync_parser_feed(p, b, strlen(b), &k));
  gitsync_parser_free(p);
}

static void cert_without_newline_malformed(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  const char *b = "cert 3\nabcX";

  (void) state;
  assert_int_equal(-1, gitsync_parser_feed(p, b, strlen(b), &k));
  gitsync_parser_free(p);
}

static void line_over_max_malformed(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  char *b = malloc(GITSYNC_LINE_MAX + 64);
  size_t pre;

  (void) state;
  pre = (size_t) sprintf(b, "note 1 0 ");
  memset(b + pre, 'x', GITSYNC_LINE_MAX - pre);          /* exactly MAX */
  b[GITSYNC_LINE_MAX] = '\n';
  assert_int_equal(0, gitsync_parser_feed(p, b, GITSYNC_LINE_MAX + 1, &k));
  assert_int_equal(1, s.notes);
  /* one more byte: refused, even before its newline comes */
  memset(b + pre, 'x', GITSYNC_LINE_MAX - pre + 1);
  assert_int_equal(-1, gitsync_parser_feed(p, b + 0, GITSYNC_LINE_MAX + 1, &k));
  free(b);
  gitsync_parser_free(p);
}

static void note_text_far_over_max_is_cut(void **state)
{
  int fd = tmp_open();
  size_t len, i;
  char *data, *text = malloc(5 * GITSYNC_LINE_MAX + 1);
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();

  (void) state;
  memset(text, 'n', 5 * GITSYNC_LINE_MAX);
  text[5 * GITSYNC_LINE_MAX] = '\0';
  assert_int_equal(0, gitsync_proto_put_note(fd, GSN_WARNING, GSN_LOG_ONLY, text));
  data = tmp_slurp(fd, &len);
  assert_true(len <= GITSYNC_LINE_MAX + 1);
  assert_int_equal(0, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(1, s.notes);
  assert_true(strlen(s.text[0]) > 0);
  assert_true(strlen(s.text[0]) < 5 * GITSYNC_LINE_MAX);
  for (i = 0; s.text[0][i]; i++)
    assert_int_equal('n', s.text[0][i]);
  free(data);
  free(text);
  gitsync_parser_free(p);
  close(fd);
}

/** A cut never falls inside an escape, whatever the text is made of. */
static void cut_on_whole_escape(void **state)
{
  const char fill[] = { '\\', '\n', 'x', ' ' };
  size_t f;

  (void) state;
  for (f = 0; f < sizeof(fill); f++) {
    int fd = tmp_open();
    size_t len, i, n = 3 * GITSYNC_LINE_MAX;
    char *data, *text = malloc(n + 1);
    struct seen s;
    struct gitsync_sink k = sink_for(&s);
    struct gitsync_parser *p = gitsync_parser_new();

    memset(text, fill[f], n);
    text[n] = '\0';
    /* at each prefix length the cut lands on a different parity */
    assert_int_equal(0, gitsync_proto_put_phase(fd, "p", text));
    assert_int_equal(0, gitsync_proto_put_note(fd, GSN_INFO, GSN_LOG_ONLY, text));
    data = tmp_slurp(fd, &len);
    assert_int_equal(0, gitsync_parser_feed(p, data, len, &k));
    assert_int_equal(1, s.phases);
    assert_int_equal(1, s.notes);
    for (i = 0; s.text[0][i]; i++)
      assert_int_equal(fill[f], s.text[0][i]);
    for (i = 0; s.where[0][i]; i++)
      assert_int_equal(fill[f], s.where[0][i]);
    free(data);
    free(text);
    gitsync_parser_free(p);
    close(fd);
  }
}

/** Long values in a record's earlier positions are cut too: no line the
 * parser would refuse. */
static void long_non_last_values_are_cut(void **state)
{
  int fd = tmp_open();
  size_t len, n = 4 * GITSYNC_LINE_MAX;
  char *data, *big = malloc(n + 1);
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res res;

  (void) state;
  memset(big, 'z', n);
  big[n] = '\0';
  assert_int_equal(0, gitsync_proto_put_phase(fd, big, big));
  memset(&res, 0, sizeof(res));
  res.status = GSR_OK;
  res.hostkey = GSH_MATCHED;
  /* the struct's own arrays are short; the writer's guard is for a
   * caller that hands it more */
  assert_int_equal(0, gitsync_proto_put_result(fd, &res));
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(1, s.phases);
  free(data);
  free(big);
  gitsync_parser_free(p);
  close(fd);
}

static void note_out_of_range_malformed(void **state)
{
  const char *bad[] = {
    "note 5 0 x\n", "note -1 0 x\n", "note 1 3 x\n", "note 1 -1 x\n",
    "note a 0 x\n", "note 1\n", "note\n",
  };
  size_t i;

  (void) state;
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    struct seen s;
    struct gitsync_sink k = sink_for(&s);
    struct gitsync_parser *p = gitsync_parser_new();

    assert_int_equal(-1, gitsync_parser_feed(p, bad[i], strlen(bad[i]), &k));
    assert_int_equal(0, s.notes);
    gitsync_parser_free(p);
  }
}

static void writers_refuse_out_of_range(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;

  (void) state;
  assert_int_equal(-1, gitsync_proto_put_note(fd, (enum gitsync_note_level) 5, 0, "x"));
  assert_int_equal(-1, gitsync_proto_put_note(fd, (enum gitsync_note_level) -1, 0, "x"));
  assert_int_equal(-1, gitsync_proto_put_note(fd, GSN_INFO, 3, "x"));
  assert_int_equal(-1, gitsync_proto_put_note(fd, GSN_INFO, -1, "x"));
  data = tmp_slurp(fd, &len);
  assert_int_equal(0, len);
  free(data);
  close(fd);
}

static void bad_records_malformed(void **state)
{
  const char *bad[] = {
    "hostkey 9 h f\n", "hostkey x h f\n", "hostkey 1\n", "hostkey 1  f\n", "status x t\n",
    "status\n", "stash x\n", "stash\n", "cert x\n", "cert -1\n",
    "phase\n", "phase  w\n", "proto x\n", "stash 1 2\n",
    "note 1 0 bad\\qescape\n", "note 1 0 trailing\\\n",
    "phase a\\e b\n",
  };
  size_t i;

  (void) state;
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    struct seen s;
    struct gitsync_sink k = sink_for(&s);
    struct gitsync_parser *p = gitsync_parser_new();

    assert_int_equal(-1, gitsync_parser_feed(p, bad[i], strlen(bad[i]), &k));
    gitsync_parser_free(p);
  }
}

/** A record's number past its field's range is malformed, never wrapped:
 * with a 32-bit long, "status 4294967296" would read as status 0 (OK).
 * The field's own maximum is taken. */
static void record_numbers_past_range_malformed(void **state)
{
  const char *bad[] = {
    "status 4294967296 wrapped\n", "status 4294967297 x\n",
    "status 2147483648 x\n", "stash 4294967296\n", "stash 2147483648\n",
    "note 4294967296 0 x\n", "note 0 4294967296 x\n", "note 4294967300 0 x\n",
    "hostkey 4294967297 h f\n", "cert 4294967296\n", "cert 4294967297\n",
    "proto 4294967297\n",
  };
  const char *edge = "stash 2147483647\nstatus 2147483647 x\nend\n";
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p;
  struct gitsync_res got;
  size_t i;

  (void) state;
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    p = gitsync_parser_new();
    assert_int_equal(-1, gitsync_parser_feed(p, bad[i], strlen(bad[i]), &k));
    gitsync_parser_free(p);
  }
  p = gitsync_parser_new();
  assert_int_equal(1, gitsync_parser_feed(p, edge, strlen(edge), &k));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(2147483647, got.status);
  assert_true(got.stash_entries == 2147483647UL);
  gitsync_parser_free(p);
}

static void status_without_end_incomplete(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res got;
  const char *b = "commit abc\nstatus 0 fine\n";

  (void) state;
  assert_int_equal(0, gitsync_parser_feed(p, b, strlen(b), &k));
  assert_int_not_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(1, gitsync_parser_feed(p, "end\n", 4, &k));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_string_equal("fine", got.error);
  gitsync_parser_free(p);
}

static void end_without_status_incomplete(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res got;

  (void) state;
  assert_int_equal(1, gitsync_parser_feed(p, "end\n", 4, &k));
  assert_int_not_equal(0, gitsync_parser_result(p, &got));
  gitsync_parser_free(p);
}

/** gitsync_parser_status(): what the server's scheduler is told at the
 * pipe's end -- a complete result's status, -1 for none -- without
 * taking the result (the certificate stays for gitsync_parser_result()). */
static void status_of_a_complete_result(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p;
  struct gitsync_res got;
  const char *ok = "commit abc\ncert 2\nab\nstatus 0 fine\nend\n";
  const char *failed = "status 4 Fetch failed: no route\nend\n";

  (void) state;
  /* Nothing yet, a status without its end, an end without a status. */
  p = gitsync_parser_new();
  assert_int_equal(-1, gitsync_parser_status(p));
  assert_int_equal(0, gitsync_parser_feed(p, "status 0 fine\n", 14, &k));
  assert_int_equal(-1, gitsync_parser_status(p));
  gitsync_parser_free(p);
  p = gitsync_parser_new();
  assert_int_equal(1, gitsync_parser_feed(p, "end\n", 4, &k));
  assert_int_equal(-1, gitsync_parser_status(p));
  gitsync_parser_free(p);

  /* Another protocol's answer: no result. */
  p = gitsync_parser_new();
  assert_int_equal(1, gitsync_parser_feed(p, "proto 2\n", 8, &k));
  assert_int_equal(-1, gitsync_parser_status(p));
  gitsync_parser_free(p);

  /* Malformed after a status: no result. */
  p = gitsync_parser_new();
  assert_int_equal(-1, gitsync_parser_feed(p, "status 0 x\nstash x\nend\n", 23, &k));
  assert_int_equal(-1, gitsync_parser_status(p));
  gitsync_parser_free(p);

  /* A complete OK result: 0, and the result is still there whole. */
  p = gitsync_parser_new();
  assert_int_equal(1, gitsync_parser_feed(p, ok, strlen(ok), &k));
  assert_int_equal(0, gitsync_parser_status(p));
  assert_int_equal(0, gitsync_parser_status(p));
  assert_int_equal(0, gitsync_parser_result(p, &got));
  assert_int_equal(2, (int) got.cert_len);
  assert_memory_equal("ab", got.cert, 2);
  free(got.cert);
  gitsync_parser_free(p);

  /* A complete failed result: its status. */
  p = gitsync_parser_new();
  assert_int_equal(1, gitsync_parser_feed(p, failed, strlen(failed), &k));
  assert_int_equal(4, gitsync_parser_status(p));
  gitsync_parser_free(p);
}

static void unknown_record_ignored(void **state)
{
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res got;
  const char *b = "future 1 2 3\nphase connecting h:1\nfuture\n"
                  "status 0 ok\nend\n";

  (void) state;
  assert_int_equal(1, gitsync_parser_feed(p, b, strlen(b), &k));
  assert_int_equal(1, s.phases);
  assert_int_equal(0, gitsync_parser_result(p, &got));
  gitsync_parser_free(p);
}

static void put_proto_reaches_sink(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res got;

  (void) state;
  assert_int_equal(0, gitsync_proto_put_proto(fd, 7));
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(1, s.others);
  assert_int_equal(7, s.other);
  assert_int_not_equal(0, gitsync_parser_result(p, &got));
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void result_moves_cert_out_once(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();
  struct gitsync_res a, b;

  (void) state;
  write_stream(fd, "xyz", 3);
  data = tmp_slurp(fd, &len);
  assert_int_equal(1, gitsync_parser_feed(p, data, len, &k));
  assert_int_equal(0, gitsync_parser_result(p, &a));
  assert_non_null(a.cert);
  assert_int_equal(0, gitsync_parser_result(p, &b));
  assert_null(b.cert);
  free(a.cert);
  free(data);
  gitsync_parser_free(p);
  close(fd);
}

static void free_with_cert_unread(void **state)
{
  int fd = tmp_open();
  size_t len;
  char *data;
  struct seen s;
  struct gitsync_sink k = sink_for(&s);
  struct gitsync_parser *p = gitsync_parser_new();

  (void) state;
  write_stream(fd, "xyz", 3);
  data = tmp_slurp(fd, &len);
  /* cut in the middle of the blob; freed without being read */
  assert_int_equal(0, gitsync_parser_feed(p, data, len - 30, &k));
  gitsync_parser_free(p);
  gitsync_parser_free(NULL);
  free(data);
  close(fd);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(req_round_trip),
    cmocka_unit_test(req_empty_fields_round_trip),
    cmocka_unit_test(req_full_arrays_round_trip),
    cmocka_unit_test(req_too_small_buffer),
    cmocka_unit_test(req_missing_end_malformed),
    cmocka_unit_test(req_field_too_long_malformed),
    cmocka_unit_test(req_bad_numbers_malformed),
    cmocka_unit_test(req_numbers_past_range_malformed),
    cmocka_unit_test(req_unknown_key_ignored),
    cmocka_unit_test(proto_other_version),
    cmocka_unit_test(records_round_trip_in_one_feed),
    cmocka_unit_test(records_empty_values_round_trip),
    cmocka_unit_test(records_spaces_in_non_last_values),
    cmocka_unit_test(records_byte_by_byte),
    cmocka_unit_test(records_odd_chunks),
    cmocka_unit_test(cert_with_newlines_and_nul),
    cmocka_unit_test(cert_at_cap_round_trips),
    cmocka_unit_test(cert_over_cap_not_written),
    cmocka_unit_test(cert_over_cap_malformed),
    cmocka_unit_test(cert_without_newline_malformed),
    cmocka_unit_test(line_over_max_malformed),
    cmocka_unit_test(note_text_far_over_max_is_cut),
    cmocka_unit_test(cut_on_whole_escape),
    cmocka_unit_test(long_non_last_values_are_cut),
    cmocka_unit_test(note_out_of_range_malformed),
    cmocka_unit_test(writers_refuse_out_of_range),
    cmocka_unit_test(bad_records_malformed),
    cmocka_unit_test(record_numbers_past_range_malformed),
    cmocka_unit_test(status_without_end_incomplete),
    cmocka_unit_test(end_without_status_incomplete),
    cmocka_unit_test(status_of_a_complete_result),
    cmocka_unit_test(unknown_record_ignored),
    cmocka_unit_test(put_proto_reaches_sink),
    cmocka_unit_test(result_moves_cert_out_once),
    cmocka_unit_test(free_with_cert_unread),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
