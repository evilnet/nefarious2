/*
 * IRC - Internet Relay Chat, include/gitsync_proto.h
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
 * The server hands the sync process (ircd --gitsync-sync) its request on
 * the process's stdin; the process answers on its stdout in line records
 * the server feeds a parser from its event loop.  Neither side includes a
 * server header here: this module is libc and gitsync_git.h only.
 *
 * Request (server to child), lines "key value" in this order, then "end":
 * proto 1, url, branch, path, key, fp, ctimeout, iotimeout, deadline, ca,
 * certtag, repair.  A key the reader does not know is skipped.
 *
 * Records (child to server), one per line:
 *   phase <name> <where>
 *   note <level> <tell> <text>        level 0..4, tell 0..2, as numbers
 *   hostkey <kind> <host> <fp>        kind 0..3 (enum gitsync_hostkey)
 *   commit <hex>
 *   stash <n>
 *   cert <n>                          then exactly n raw bytes and "\n"
 *   status <code> <text>
 *   end                               the result is complete
 *   proto <n>                         the child's answer to another
 *                                     protocol; the last thing it sends
 * A record kind the reader does not know is skipped.  A line is at most
 * GITSYNC_LINE_MAX bytes, not counting its newline.
 *
 * Escapes.  The last value on a line (a note's text, a status's text, a
 * request line's value) may hold spaces as they are.  Every value
 * before the last on its line also escapes space.  The spellings:
 *   backslash   \\
 *   newline     \n
 *   space       \s   (not in a last value's spelling; a reader takes it there too)
 *   empty       \e   (a non-last value that is empty is written as this
 *                     alone; an empty last value is written as nothing)
 * Any other backslash sequence, a trailing backslash and an empty
 * non-last token are malformed.
 */
#ifndef INCLUDED_gitsync_proto_h
#define INCLUDED_gitsync_proto_h

#include <stddef.h>

#include "gitsync_git.h"

/** The protocol's version, the request's first line. */
#define GITSYNC_PROTO 1
/** The most a request holds, and the least a reader's buffer has to be. */
#define GITSYNC_REQ_MAX 8192
/** The longest record line, its newline not counted. */
#define GITSYNC_LINE_MAX 1024

/** Write \a req into \a buf (no terminating NUL).
 * @return bytes written, -1 when \a len, or GITSYNC_REQ_MAX, is too small
 * (or a timeout is negative). */
extern int gitsync_proto_req_encode(const struct gitsync_req *req, char *buf, size_t len);
/** Read a request.
 * @return 0 ok, -1 malformed (no "end", a field that does not fit its
 * array, a bad number: nothing is cut), -2 another protocol
 * (*\a their_proto is set). */
extern int gitsync_proto_req_decode(const char *buf, size_t len, struct gitsync_req *req, int *their_proto);

/** Records, child to server.  Each writes whole lines to \a fd, retrying
 * on EINTR; a value too long for the line is cut on a whole escape, so
 * the parser never meets a line it refuses.  0 ok, -1 on a write error or
 * an argument out of range (a level outside 0..4, a tell outside 0..2, a
 * certificate over GITSYNC_CERT_MAX: nothing is written for it). */
extern int gitsync_proto_put_phase(int fd, const char *phase, const char *where);
extern int gitsync_proto_put_note(int fd, enum gitsync_note_level level, int tell, const char *text);
/** hostkey, commit, stash, cert (when there is one), status, end. */
extern int gitsync_proto_put_result(int fd, const struct gitsync_res *res);
/** The child's answer to another protocol: "proto <n>", and nothing after. */
extern int gitsync_proto_put_proto(int fd, int proto);

/** What the parser calls as records arrive.  Any may be NULL. */
struct gitsync_sink {
  void (*phase)(void *ctx, const char *phase, const char *where);
  void (*note)(void *ctx, enum gitsync_note_level level, int tell, const char *text);
  void (*other_proto)(void *ctx, int proto);
  void *ctx;
};

struct gitsync_parser;   /* opaque; holds a partial line and the result being built */
extern struct gitsync_parser *gitsync_parser_new(void);
extern void gitsync_parser_free(struct gitsync_parser *p);   /* NULL ok; frees an unread cert */
/** Feed the bytes read from the child, however they are cut.
 * @return 0 more wanted, 1 the stream is over ("end", or "proto"; bytes
 * after it are ignored), -1 malformed (a line over GITSYNC_LINE_MAX, a
 * value out of range, a bad number, a bad escape, a cert over
 * GITSYNC_CERT_MAX or not followed by a newline); after -1 every feed is
 * -1. */
extern int gitsync_parser_feed(struct gitsync_parser *p, const char *data, size_t len,
                               const struct gitsync_sink *sink);
/** 0 when a complete result was read: a status and the "end".  Moves the
 * cert out (the caller frees it, gitsync_git_res_free()); a second call
 * finds none. */
extern int gitsync_parser_result(struct gitsync_parser *p, struct gitsync_res *res);
/** The status of the complete result read (a status and the "end", the
 * stream not malformed), or -1 when there is none.  Takes nothing:
 * gitsync_parser_result() still finds the whole result.  NULL is -1. */
extern int gitsync_parser_status(const struct gitsync_parser *p);

#endif /* INCLUDED_gitsync_proto_h */
