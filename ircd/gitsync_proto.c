/*
 * IRC - Internet Relay Chat, ircd/gitsync_proto.c
 * Copyright (C) 2025 Nefarious Development
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */
/** @file
 * @brief GitSync - the request and the records between the server and its
 * sync process.
 *
 * libc only, so the CMocka suite links it alone.  The format is described
 * in include/gitsync_proto.h.
 */
#include "config.h"

#include "gitsync_proto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- escapes ---- */

/** Append \a v, escaped, to \a line at \a *pos, never letting the line
 * grow past \a limit bytes and never cutting an escape in half.
 * @param[in,out] line The line being built.
 * @param[in,out] pos Its length so far.
 * @param[in] limit The longest the line may be after this value.
 * @param[in] v The value (NULL is empty).
 * @param[in] nonlast Non-zero when a value follows: space is escaped, and
 *   an empty value is written as "\\e".
 */
static void
esc_append(char *line, size_t *pos, size_t limit, const char *v, int nonlast)
{
  size_t p = *pos;

  if (!v)
    v = "";
  if (nonlast && !*v) {
    if (p + 2 <= limit) {
      line[p++] = '\\';
      line[p++] = 'e';
    }
    *pos = p;
    return;
  }
  for (; *v; v++) {
    char c = 0;

    if (*v == '\\')
      c = '\\';
    else if (*v == '\n')
      c = 'n';
    else if (*v == ' ' && nonlast)
      c = 's';
    if (c) {
      if (p + 2 > limit)
        break;
      line[p++] = '\\';
      line[p++] = c;
    } else {
      if (p + 1 > limit)
        break;
      line[p++] = *v;
    }
  }
  *pos = p;
}

/** Undo esc_append() on \a n bytes.
 * @param[in] in The escaped value.
 * @param[in] n Its length.
 * @param[out] out Where the value goes, NUL terminated.
 * @param[in] cap Size of \a out.
 * @param[in] nonlast Non-zero for a value that is not last on its line:
 *   it may not be empty, and "\\e" alone is the empty value.
 * @return The value's length, -1 when it is malformed or does not fit.
 */
static int
unesc(const char *in, size_t n, char *out, size_t cap, int nonlast)
{
  size_t i, o = 0;

  if (nonlast) {
    if (n == 0)
      return -1;
    if (n == 2 && in[0] == '\\' && in[1] == 'e') {
      if (cap < 1)
        return -1;
      out[0] = '\0';
      return 0;
    }
  }
  for (i = 0; i < n; i++) {
    char c = in[i];

    if (c == '\0')
      return -1;
    if (c == '\\') {
      if (++i >= n)
        return -1;
      if (in[i] == '\\')
        c = '\\';
      else if (in[i] == 'n')
        c = '\n';
      else if (in[i] == 's')
        c = ' ';
      else
        return -1;
    }
    if (o + 1 >= cap)
      return -1;
    out[o++] = c;
  }
  if (cap < 1)
    return -1;
  out[o] = '\0';
  return (int) o;
}

/** Read a plain non-negative decimal number: digits only (at most 10),
 * at most \a max.  A number past \a max is refused as each digit is
 * added, before it can wrap: ten digits overflow a 32-bit long, which
 * would read 4294967296 as 0.
 * @return 0 ok, -1 not one.
 */
static int
parse_num(const char *s, size_t n, unsigned long max, unsigned long *out)
{
  unsigned long v = 0, d;
  size_t i;

  if (n == 0 || n > 10)
    return -1;
  for (i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9')
      return -1;
    d = (unsigned long) (s[i] - '0');
    if (d > max || v > (max - d) / 10)
      return -1;                /* v * 10 + d would be past max */
    v = v * 10 + d;
  }
  *out = v;
  return 0;
}

/* ---- request ---- */

struct out {
  char *buf;
  size_t cap, pos;
  int bad;
};

static void
out_str(struct out *o, const char *s, size_t n)
{
  if (o->bad)
    return;
  if (o->pos + n > o->cap) {
    o->bad = 1;
    return;
  }
  memcpy(o->buf + o->pos, s, n);
  o->pos += n;
}

/** One request line, "key value\n", the value escaped as a last value. */
static void
out_line(struct out *o, const char *key, const char *v)
{
  out_str(o, key, strlen(key));
  out_str(o, " ", 1);
  for (; v && *v; v++) {
    if (*v == '\\')
      out_str(o, "\\\\", 2);
    else if (*v == '\n')
      out_str(o, "\\n", 2);
    else
      out_str(o, v, 1);
  }
  out_str(o, "\n", 1);
}

static void
out_int(struct out *o, const char *key, int v)
{
  char n[16];

  if (v < 0) {
    o->bad = 1;
    return;
  }
  snprintf(n, sizeof(n), "%d", v);
  out_line(o, key, n);
}

int
gitsync_proto_req_encode(const struct gitsync_req *req, char *buf, size_t len)
{
  struct out o;

  o.buf = buf;
  o.cap = len < GITSYNC_REQ_MAX ? len : GITSYNC_REQ_MAX;
  o.pos = 0;
  o.bad = 0;
  out_int(&o, "proto", GITSYNC_PROTO);
  out_line(&o, "url", req->repo_url);
  out_line(&o, "branch", req->branch);
  out_line(&o, "path", req->repo_path);
  out_line(&o, "key", req->ssh_key);
  out_line(&o, "fp", req->host_fp);
  out_int(&o, "ctimeout", req->connect_timeout_ms);
  out_int(&o, "iotimeout", req->io_timeout_ms);
  out_int(&o, "deadline", req->deadline_s);
  out_line(&o, "ca", req->ca_file);
  out_line(&o, "certtag", req->cert_tag);
  out_int(&o, "repair", req->repair ? 1 : 0);
  out_str(&o, "end\n", 4);
  return o.bad ? -1 : (int) o.pos;
}

/** A request line's string value into a field. */
static int
req_str(const char *v, size_t n, char *field, size_t cap)
{
  return unesc(v, n, field, cap, 0) < 0 ? -1 : 0;
}

/** A request line's non-negative int value into a field. */
static int
req_int(const char *v, size_t n, int *field)
{
  unsigned long u;

  if (parse_num(v, n, 2147483647UL, &u) < 0)
    return -1;
  *field = (int) u;
  return 0;
}

int
gitsync_proto_req_decode(const char *buf, size_t len, struct gitsync_req *req,
                         int *their_proto)
{
  size_t pos = 0;
  int first = 1;

  if (len > GITSYNC_REQ_MAX)
    return -1;
  memset(req, 0, sizeof(*req));
  while (pos < len) {
    const char *line = buf + pos, *nl, *sp, *v;
    size_t n, klen, vlen;

    nl = memchr(line, '\n', len - pos);
    if (!nl)
      return -1;                /* a line with no end: truncated */
    n = (size_t) (nl - line);
    pos += n + 1;
    if (memchr(line, '\0', n))
      return -1;
    sp = memchr(line, ' ', n);
    klen = sp ? (size_t) (sp - line) : n;
    v = sp ? sp + 1 : line + n;
    vlen = sp ? n - klen - 1 : 0;

    if (first) {
      unsigned long pv;

      if (klen != 5 || memcmp(line, "proto", 5) || !sp
          || parse_num(v, vlen, 2147483647UL, &pv) < 0)
        return -1;
      if (pv != GITSYNC_PROTO) {
        if (their_proto)
          *their_proto = (int) pv;
        return -2;
      }
      first = 0;
      continue;
    }
#define KEY(k) (klen == sizeof(k) - 1 && !memcmp(line, k, klen))
    if (KEY("end")) {
      if (sp)
        return -1;
      return 0;
    }
    if (KEY("url")) {
      if (req_str(v, vlen, req->repo_url, sizeof(req->repo_url)) < 0) return -1;
    } else if (KEY("branch")) {
      if (req_str(v, vlen, req->branch, sizeof(req->branch)) < 0) return -1;
    } else if (KEY("path")) {
      if (req_str(v, vlen, req->repo_path, sizeof(req->repo_path)) < 0) return -1;
    } else if (KEY("key")) {
      if (req_str(v, vlen, req->ssh_key, sizeof(req->ssh_key)) < 0) return -1;
    } else if (KEY("fp")) {
      if (req_str(v, vlen, req->host_fp, sizeof(req->host_fp)) < 0) return -1;
    } else if (KEY("ca")) {
      if (req_str(v, vlen, req->ca_file, sizeof(req->ca_file)) < 0) return -1;
    } else if (KEY("certtag")) {
      if (req_str(v, vlen, req->cert_tag, sizeof(req->cert_tag)) < 0) return -1;
    } else if (KEY("ctimeout")) {
      if (req_int(v, vlen, &req->connect_timeout_ms) < 0) return -1;
    } else if (KEY("iotimeout")) {
      if (req_int(v, vlen, &req->io_timeout_ms) < 0) return -1;
    } else if (KEY("deadline")) {
      if (req_int(v, vlen, &req->deadline_s) < 0) return -1;
    } else if (KEY("repair")) {
      if (req_int(v, vlen, &req->repair) < 0) return -1;
    }
    /* any other key is a newer server's: skipped */
#undef KEY
  }
  return -1;                    /* no "end" */
}

/* ---- the writers ---- */

static int
write_all(int fd, const char *b, size_t n)
{
  while (n > 0) {
    ssize_t w = write(fd, b, n);

    if (w < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    b += w;
    n -= (size_t) w;
  }
  return 0;
}

/** Finish and write a line of \a pos bytes (the newline is added). */
static int
put_line(int fd, char *line, size_t pos)
{
  line[pos++] = '\n';
  return write_all(fd, line, pos);
}

/** The most a non-last value may take of a line, escaped; the last value
 * on the line gets what is left (more than its own array can need). */
#define NONLAST_CAP 600

int
gitsync_proto_put_phase(int fd, const char *phase, const char *where)
{
  char line[GITSYNC_LINE_MAX + 1];
  size_t pos = 0;

  memcpy(line, "phase ", 6);
  pos = 6;
  esc_append(line, &pos, pos + NONLAST_CAP, phase, 1);
  line[pos++] = ' ';
  esc_append(line, &pos, GITSYNC_LINE_MAX, where, 0);
  return put_line(fd, line, pos);
}

int
gitsync_proto_put_note(int fd, enum gitsync_note_level level, int tell,
                       const char *text)
{
  char line[GITSYNC_LINE_MAX + 1];
  size_t pos;

  if ((int) level < GSN_DEBUG || (int) level > GSN_CRIT
      || tell < GSN_LOG_ONLY || tell > GSN_OPERS_ONLY)
    return -1;
  pos = (size_t) sprintf(line, "note %d %d ", (int) level, tell);
  esc_append(line, &pos, GITSYNC_LINE_MAX, text, 0);
  return put_line(fd, line, pos);
}

/** A record whose one value is a string. */
static int
put_text(int fd, const char *kind, const char *v)
{
  char line[GITSYNC_LINE_MAX + 1];
  size_t pos = (size_t) sprintf(line, "%s ", kind);

  esc_append(line, &pos, GITSYNC_LINE_MAX, v, 0);
  return put_line(fd, line, pos);
}

int
gitsync_proto_put_result(int fd, const struct gitsync_res *res)
{
  char line[GITSYNC_LINE_MAX + 1];
  size_t pos;

  if (res->cert && res->cert_len > GITSYNC_CERT_MAX)
    return -1;
  pos = (size_t) sprintf(line, "hostkey %d ", (int) res->hostkey);
  esc_append(line, &pos, pos + NONLAST_CAP, res->seen_host, 1);
  line[pos++] = ' ';
  esc_append(line, &pos, GITSYNC_LINE_MAX, res->seen_fp, 0);
  if (put_line(fd, line, pos) < 0)
    return -1;
  if (put_text(fd, "commit", res->commit) < 0)
    return -1;
  pos = (size_t) sprintf(line, "stash %lu", res->stash_entries);
  if (put_line(fd, line, pos) < 0)
    return -1;
  if (res->cert && res->cert_len > 0) {
    pos = (size_t) sprintf(line, "cert %lu", (unsigned long) res->cert_len);
    if (put_line(fd, line, pos) < 0
        || write_all(fd, res->cert, res->cert_len) < 0
        || write_all(fd, "\n", 1) < 0)
      return -1;
  }
  pos = (size_t) sprintf(line, "status %d ", res->status);
  esc_append(line, &pos, GITSYNC_LINE_MAX, res->error, 0);
  if (put_line(fd, line, pos) < 0)
    return -1;
  return write_all(fd, "end\n", 4);
}

int
gitsync_proto_put_proto(int fd, int proto)
{
  char line[64];
  int n = snprintf(line, sizeof(line), "proto %d\n", proto);

  return write_all(fd, line, (size_t) n);
}

/* ---- the parser ---- */

enum pstate { PS_LINE, PS_CERT, PS_CERT_NL, PS_DONE, PS_BAD };

struct gitsync_parser {
  enum pstate state;
  char line[GITSYNC_LINE_MAX + 1];
  size_t linelen;
  struct gitsync_res res;       /* being built; res.cert is the malloc'd blob */
  size_t cert_got;
  int have_status;
  int have_end;
};

struct gitsync_parser *
gitsync_parser_new(void)
{
  struct gitsync_parser *p = calloc(1, sizeof(*p));

  if (p)
    p->state = PS_LINE;
  return p;
}

void
gitsync_parser_free(struct gitsync_parser *p)
{
  if (!p)
    return;
  free(p->res.cert);
  free(p);
}

/** Split \a rest into \a n values, the first n-1 at single spaces and the
 * last the remainder; a missing last value is empty.  Splits in place.
 * @return 0 ok, -1 a value other than the last is missing.
 */
static int
split_values(char *rest, int n, char **v)
{
  int i;
  char *cur = rest;

  for (i = 0; i < n - 1; i++) {
    char *sp;

    if (!cur)
      return -1;
    sp = strchr(cur, ' ');
    v[i] = cur;
    if (sp) {
      *sp = '\0';
      cur = sp + 1;
    } else {
      cur = NULL;
    }
  }
  v[n - 1] = cur ? cur : (char *) "";
  return 0;
}

/** Handle one complete line.
 * @return 0 more, 1 the stream is over, -1 malformed.
 */
static int
parse_line(struct gitsync_parser *p, const struct gitsync_sink *sink)
{
  char *line = p->line, *rest, *v[3];
  char a[GITSYNC_LINE_MAX + 1], b[GITSYNC_LINE_MAX + 1];
  unsigned long num;
  size_t kl;

  if (strlen(line) != p->linelen)
    return -1;                  /* a NUL inside the line */
  rest = strchr(line, ' ');
  if (rest)
    *rest++ = '\0';
  kl = strlen(line);
  if (!rest)
    rest = line + kl;           /* "" */

  if (!strcmp(line, "end")) {
    p->have_end = 1;
    p->state = PS_DONE;
    return 1;
  }
  if (!strcmp(line, "phase")) {
    if (split_values(rest, 2, v) < 0
        || unesc(v[0], strlen(v[0]), a, sizeof(a), 1) < 0
        || unesc(v[1], strlen(v[1]), b, sizeof(b), 0) < 0)
      return -1;
    if (sink && sink->phase)
      sink->phase(sink->ctx, a, b);
    return 0;
  }
  if (!strcmp(line, "note")) {
    unsigned long level, tell;

    if (split_values(rest, 3, v) < 0
        || parse_num(v[0], strlen(v[0]), GSN_CRIT, &level) < 0
        || parse_num(v[1], strlen(v[1]), GSN_OPERS_ONLY, &tell) < 0
        || unesc(v[2], strlen(v[2]), a, sizeof(a), 0) < 0)
      return -1;
    if (sink && sink->note)
      sink->note(sink->ctx, (enum gitsync_note_level) level, (int) tell, a);
    return 0;
  }
  if (!strcmp(line, "hostkey")) {
    unsigned long kind;

    if (split_values(rest, 3, v) < 0
        || parse_num(v[0], strlen(v[0]), GSH_MISMATCH, &kind) < 0
        || unesc(v[1], strlen(v[1]), p->res.seen_host, sizeof(p->res.seen_host), 1) < 0
        || unesc(v[2], strlen(v[2]), p->res.seen_fp, sizeof(p->res.seen_fp), 0) < 0)
      return -1;
    p->res.hostkey = (enum gitsync_hostkey) kind;
    return 0;
  }
  if (!strcmp(line, "commit"))
    return unesc(rest, strlen(rest), p->res.commit, sizeof(p->res.commit), 0) < 0 ? -1 : 0;
  if (!strcmp(line, "stash")) {
    if (parse_num(rest, strlen(rest), 2147483647UL, &num) < 0)
      return -1;
    p->res.stash_entries = num;
    return 0;
  }
  if (!strcmp(line, "cert")) {
    if (parse_num(rest, strlen(rest), GITSYNC_CERT_MAX, &num) < 0)
      return -1;
    free(p->res.cert);
    p->res.cert = NULL;
    p->res.cert_len = 0;
    p->cert_got = 0;
    if (num > 0) {
      p->res.cert = malloc(num);
      if (!p->res.cert)
        return -1;
      p->res.cert_len = num;
      p->state = PS_CERT;
    } else {
      p->state = PS_CERT_NL;
    }
    return 0;
  }
  if (!strcmp(line, "status")) {
    unsigned long code;

    if (split_values(rest, 2, v) < 0
        || parse_num(v[0], strlen(v[0]), 2147483647UL, &code) < 0
        || unesc(v[1], strlen(v[1]), p->res.error, sizeof(p->res.error), 0) < 0)
      return -1;
    p->res.status = (int) code;
    p->have_status = 1;
    return 0;
  }
  if (!strcmp(line, "proto")) {
    if (parse_num(rest, strlen(rest), 2147483647UL, &num) < 0)
      return -1;
    if (sink && sink->other_proto)
      sink->other_proto(sink->ctx, (int) num);
    p->state = PS_DONE;
    return 1;
  }
  return 0;                     /* a newer child's record: skipped */
}

int
gitsync_parser_feed(struct gitsync_parser *p, const char *data, size_t len,
                    const struct gitsync_sink *sink)
{
  size_t i = 0;

  if (p->state == PS_BAD)
    return -1;
  while (i < len) {
    if (p->state == PS_DONE)
      return 1;
    if (p->state == PS_CERT) {
      size_t want = p->res.cert_len - p->cert_got, have = len - i;
      size_t n = want < have ? want : have;

      memcpy(p->res.cert + p->cert_got, data + i, n);
      p->cert_got += n;
      i += n;
      if (p->cert_got == p->res.cert_len)
        p->state = PS_CERT_NL;
      continue;
    }
    if (p->state == PS_CERT_NL) {
      if (data[i++] != '\n') {
        p->state = PS_BAD;
        return -1;
      }
      p->state = PS_LINE;
      continue;
    }
    /* PS_LINE */
    {
      char c = data[i++];

      if (c == '\n') {
        int r;

        p->line[p->linelen] = '\0';
        r = parse_line(p, sink);
        p->linelen = 0;
        if (r < 0) {
          p->state = PS_BAD;
          return -1;
        }
        if (r == 1)
          return 1;
      } else {
        if (p->linelen >= GITSYNC_LINE_MAX) {
          p->state = PS_BAD;
          return -1;
        }
        p->line[p->linelen++] = c;
      }
    }
  }
  return p->state == PS_DONE ? 1 : 0;
}

int
gitsync_parser_status(const struct gitsync_parser *p)
{
  if (!p || p->state == PS_BAD || !p->have_status || !p->have_end)
    return -1;
  return p->res.status;
}

int
gitsync_parser_result(struct gitsync_parser *p, struct gitsync_res *res)
{
  if (!p->have_status || !p->have_end)
    return -1;
  *res = p->res;
  p->res.cert = NULL;
  p->res.cert_len = 0;
  return 0;
}
