/*
 * IRC - Internet Relay Chat, ircd/s_bsd.c
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 1, or (at your option)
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
 * @brief Functions that now (or in the past) relied on BSD APIs.
 * @version $Id: s_bsd.c 1932 2010-01-04 00:37:28Z entrope $
 */
#include "config.h"

#include "s_bsd.h"
#include "batch_meter.h"
#include "bouncer_session.h"
#include "capab.h"
#include "client.h"
#include "IPcheck.h"
#include "input_hold.h"
#include "channel.h"
#include "class.h"
#include "gline.h"
#include "hash.h"
#include "ircd_alloc.h"
#include "ircd_log.h"
#include "ircd_features.h"
#include "ircd_osdep.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "ircd.h"
#include "list.h"
#include "listener.h"
#include "m_batch.h"
#include "metadata.h"      /* MetadataBatchInUse()'s MetadataAware() */
#include "recv_classify.h"
#include "msg.h"
#include "msgq.h"
#include "numeric.h"
#include "numnicks.h"
#include "packet.h"
#include "replay.h"
#include "parse.h"
#include "querycmds.h"
#include "res.h"
#include "s_auth.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_user.h"
#include "send.h"
#include "struct.h"
#include "websocket.h"
#include "sys.h"
#include "uping.h"
#include "version.h"
#include "zline.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef IOV_MAX
#define IOV_MAX 1024
#endif /* IOV_MAX */

/** Array of my own clients, indexed by file descriptor. */
struct Client*            LocalClientArray[MAXCONNECTIONS];
/** Maximum file descriptor in current use. */
int                       HighestFd = -1;
/** Default local address for outbound IPv4 connections. */
struct irc_sockaddr       VirtualHost_v4;
/** Default local address for outbound IPv6 connections. */
struct irc_sockaddr       VirtualHost_v6;
/** Temporary buffer for reading data from a peer. */
static char               readbuf[SERVER_TCP_WINDOW];

/*
 * report_error text constants
 */
const char* const ACCEPT_ERROR_MSG    = "error accepting connection for %s: %s";
const char* const BIND_ERROR_MSG      = "bind error for %s: %s";
const char* const CONNECT_ERROR_MSG   = "connect to host %s failed: %s";
const char* const CONNLIMIT_ERROR_MSG = "connect limit exceeded for %s: %s";
const char* const LISTEN_ERROR_MSG    = "listen error for %s: %s";
const char* const NONB_ERROR_MSG      = "error setting non-blocking for %s: %s";
const char* const PEERNAME_ERROR_MSG  = "getpeername failed for %s: %s";
const char* const POLL_ERROR_MSG      = "poll error for %s: %s";
const char* const REGISTER_ERROR_MSG  = "registering %s: %s";
const char* const REUSEADDR_ERROR_MSG = "error setting SO_REUSEADDR for %s: %s";
const char* const SELECT_ERROR_MSG    = "select error for %s: %s";
const char* const SETBUFS_ERROR_MSG   = "error setting buffer size for %s: %s";
const char* const SOCKET_ERROR_MSG    = "error creating socket for %s: %s";
const char* const TOS_ERROR_MSG	      = "error setting TOS for %s: %s";


void client_sock_callback(struct Event* ev);
static void client_timer_callback(struct Event* ev);


/*
 * Cannot use perror() within daemon. stderr is closed in
 * ircd and cannot be used. And, worse yet, it might have
 * been reassigned to a normal connection...
 */

/** Replacement for perror(). Record error to log.  Send a copy to all
 * *LOCAL* opers, but only if no errors were sent to them in the last
 * 20 seconds.
 * @param text A *format* string for outputting error. It must contain
 * only two '%s', the first will be replaced by the sockhost from the
 * cptr, and the latter will be taken from sys_errlist[errno].
 * @param who The client associated with the error.
 * @param err The errno value to display.
 */
void report_error(const char* text, const char* who, int err)
{
  static time_t last_notice = 0;
  int           errtmp = errno;   /* debug may change 'errno' */
  const char*   errmsg = (err) ? strerror(err) : "";

  if (!errmsg)
    errmsg = "Unknown error"; 

  if (EmptyString(who))
    who = "unknown";

  sendto_opmask_butone_ratelimited(0, SNO_OLDSNO, &last_notice, text, who, errmsg);
  log_write(LS_SOCKET, L_ERROR, 0, text, who, errmsg);
  errno = errtmp;
}


/** Called when resolver query finishes.  If the DNS lookup was
 * successful, start the connection; otherwise notify opers of the
 * failure.
 * @param vptr The struct ConfItem representing the Connect block.
 * @param hp A pointer to the DNS lookup results (NULL on failure).
 */
static void connect_dns_callback(void* vptr, const struct irc_in_addr *addr, const char *h_name)
{
  struct ConfItem* aconf = (struct ConfItem*) vptr;
  assert(aconf);
  aconf->dns_pending = 0;
  if (addr) {
    memcpy(&aconf->address, addr, sizeof(aconf->address));
    connect_server(aconf, 0);
  }
  else
    sendto_opmask_butone(0, SNO_OLDSNO, "Connect to %s failed: host lookup",
                         aconf->name);
}

/** Closes all file descriptors.
 * @param close_stderr If non-zero, also close stderr.
 */
void close_connections(int close_stderr)
{
  int i;
  if (close_stderr)
  {
    close(0);
    close(1);
    close(2);
  }
  for (i = 3; i < MAXCONNECTIONS; ++i)
    close(i);
}

/** Initialize process fd limit to MAXCONNECTIONS.
 */
int init_connection_limits(void)
{
  int limit = os_set_fdlimit(MAXCONNECTIONS);
  if (0 == limit)
    return 1;
  if (limit < 0) {
    fprintf(stderr, "error setting max fds to %d: %s\n", limit, strerror(errno));
  }
  else if (limit > 0) {
    fprintf(stderr, "ircd fd table too big\nHard Limit: %d IRC max: %d\n",
            limit, MAXCONNECTIONS);
    fprintf(stderr, "set MAXCONNECTIONS to a smaller value");
  }
  return 0;
}

/** Set up address and port and make a connection.
 * @param aconf Provides the connection information.
 * @param cptr Client structure for the peer.
 * @return Non-zero on success; zero on failure.
 */
static int connect_inet(struct ConfItem* aconf, struct Client* cptr)
{
  const struct irc_sockaddr *local;
  IOResult result;
  int family = 0;

  assert(0 != aconf);
  assert(0 != cptr);
  /*
   * Might as well get sockhost from here, the connection is attempted
   * with it so if it fails its useless.
   */
  if (irc_in_addr_valid(&aconf->origin.addr))
    local = &aconf->origin;
  else if (irc_in_addr_is_ipv4(&aconf->address.addr)) {
    local = &VirtualHost_v4;
    family = AF_INET;
  } else
    local = &VirtualHost_v6;
  cli_fd(cptr) = os_socket(local, SOCK_STREAM, cli_name(cptr), family);
  if (cli_fd(cptr) < 0)
    return 0;

  /*
   * save connection info in client
   */
  memcpy(&cli_ip(cptr), &aconf->address.addr, sizeof(cli_ip(cptr)));
  cli_port(cptr) = aconf->address.port;
  ircd_ntoa_r(cli_sock_ip(cptr), &cli_ip(cptr));
  /*
   * we want a big buffer for server connections
   */
  if (!os_set_sockbufs(cli_fd(cptr), feature_int(FEAT_SOCKSENDBUF), feature_int(FEAT_SOCKRECVBUF))) {
    cli_error(cptr) = errno;
    report_error(SETBUFS_ERROR_MSG, cli_name(cptr), errno);
    close(cli_fd(cptr));
    cli_fd(cptr) = -1;
    return 0;
  }
  /*
   * Set the TOS bits - this is nonfatal if it doesn't stick.
   */
  if (!os_set_tos(cli_fd(cptr), feature_int(FEAT_TOS_SERVER), family)) {
    report_error(TOS_ERROR_MSG, cli_name(cptr), errno);
  }
  /*
   * Disable Nagle's algorithm for low-latency server-to-server links.
   */
  if (feature_bool(FEAT_TCP_NODELAY_S2S)) {
    os_set_tcp_nodelay(cli_fd(cptr));
  }
  if ((result = os_connect_nonb(cli_fd(cptr), &aconf->address)) == IO_FAILURE) {
    cli_error(cptr) = errno;
    report_error(CONNECT_ERROR_MSG, cli_name(cptr), errno);
    close(cli_fd(cptr));
    cli_fd(cptr) = -1;
    return 0;
  }
  if (!socket_add(&(cli_socket(cptr)), client_sock_callback,
		  (void*) cli_connect(cptr),
		  (result == IO_SUCCESS) ? SS_CONNECTED : SS_CONNECTING,
		  SOCK_EVENT_READABLE, cli_fd(cptr))) {
    cli_error(cptr) = ENFILE;
    report_error(REGISTER_ERROR_MSG, cli_name(cptr), ENFILE);
    close(cli_fd(cptr));
    cli_fd(cptr) = -1;
    return 0;
  }
  cli_freeflag(cptr) |= FREEFLAG_SOCKET;
  return 1;
}

#ifdef USE_SSL
/* Helper routines */
static IOResult client_recv(struct Client *cptr, char *buf, unsigned int length, unsigned int* count_out)
{
  if (cli_socket(cptr).ssl)
    return ssl_recv(&cli_socket(cptr), cptr, buf, length, count_out);
  else
    return os_recv_nonb(cli_fd(cptr), buf, length, count_out);
}

static IOResult client_sendv(struct Client *cptr, struct MsgQ *buf, unsigned int *count_in, unsigned int *count_out)
{
  if (cli_socket(cptr).ssl)
    return ssl_sendv(&cli_socket(cptr), cptr, buf, count_in, count_out);
  else
    return os_sendv_nonb(cli_fd(cptr), buf, count_in, count_out);
}

/** Set the event interest of a socket whose TLS handshake is still in
 * progress to what OpenSSL needs next: readable always (the peer's next
 * flight, an alert, or a close can arrive at any point), writable only
 * while SSL_accept holds handshake bytes the kernel would not take.
 *
 * The write side is the one that matters.  Client listeners give their
 * accepted sockets a CLIENT_TCP_WINDOW send buffer (2 KB, which the
 * kernel doubles), and a server flight with a real certificate chain is
 * larger than that, so SSL_accept regularly writes the first 4 KB, gets
 * EAGAIN, and returns SSL_ERROR_WANT_WRITE.  Nothing else arms writable
 * interest for it: the auth notices are queued behind the handshake, and
 * once the idle-socket spin was fixed their interest is dropped whenever
 * SSL_accept waits to read.  The handshake then sat until an unrelated
 * event (a late DNS notice, or the peer poking the socket) or the connect
 * timeout -- which the client saw as an EOF mid-handshake.
 *
 * Called after every SSL_accept that reports the handshake still pending.
 * Anything queued meanwhile gets the writable interest back through
 * update_write once the handshake completes. */
static void ssl_handshake_events(struct Client *cptr)
{
  socket_events(&(cli_socket(cptr)),
                SOCK_ACTION_SET | SOCK_EVENT_READABLE
                | (ssl_want_write(cptr) ? SOCK_EVENT_WRITABLE : 0));
}
#endif /* USE_SSL */

/** Complete a WebSocket frame left pending on the wire.
 * Writes the remainder of con_ws_txrem from where the last attempt
 * stopped.  OpenSSL is retried from the stash, which is the very buffer
 * the frame was first offered from (ws_send_raw writes from its heap
 * copy), as the retry-same-buffer rule requires.
 * @param[in] cptr WebSocket client with a pending frame.
 * @param[in,out] wrote_out Incremented by the bytes written here when
 * the frame completes; when it does not, the bytes are accounted to
 * sendB here and *wrote_out is reset to 0.
 * @return 1 when the frame is complete (the stash is freed), 0 when it
 * is still pending (FLAG_BLOCKED set) or the socket died
 * (FLAG_DEADSOCKET set).
 */
int ws_flush_txrem(struct Client *cptr, unsigned int *wrote_out)
{
  struct Connection *wcon = cli_connect(cptr);
  unsigned int remlen = (unsigned)(con_ws_txrem_len(wcon) - con_ws_txrem_pos(wcon));
  unsigned int wrote = 0;
  IOResult r = IO_BLOCKED;

  assert(0 != con_ws_txrem(wcon));
#ifdef USE_SSL
  if (cli_socket(cptr).ssl) {
    int sr;

    ssl_clear_errors("before SSL_write");
    sr = SSL_write(cli_socket(cptr).ssl,
                   con_ws_txrem(wcon) + con_ws_txrem_pos(wcon), remlen);
    if (sr > 0) { wrote = (unsigned)sr; r = IO_SUCCESS; }
    else {
      int se = SSL_get_error(cli_socket(cptr).ssl, sr);
      r = (se == SSL_ERROR_WANT_WRITE || se == SSL_ERROR_WANT_READ)
            ? IO_BLOCKED : IO_FAILURE;
    }
  } else
#endif
    r = os_send_nonb(cli_fd(cptr), con_ws_txrem(wcon) + con_ws_txrem_pos(wcon),
                     remlen, &wrote);
  if (wrote) {
    *wrote_out += wrote;
    con_ws_txrem_pos(wcon) += (int)wrote;
  }
  if (con_ws_txrem_pos(wcon) >= con_ws_txrem_len(wcon)) {
    MyFree(con_ws_txrem(wcon));
    con_ws_txrem(wcon) = NULL;
    con_ws_txrem_len(wcon) = con_ws_txrem_pos(wcon) = 0;
    return 1;
  }
  cli_sendB(cptr) += *wrote_out;
  cli_sendB(&me)  += *wrote_out;
  *wrote_out = 0;
  if (r == IO_FAILURE) {
    cli_error(cptr) = errno;
    SetFlag(cptr, FLAG_DEADSOCKET);
    return 0;
  }
  SetFlag(cptr, FLAG_BLOCKED);
  return 0;
}

/** Attempt to send a sequence of bytes to the connection.
 * As a side effect, updates \a cptr's FLAG_BLOCKED setting
 * and sendB/sendK fields.
 * @param cptr Client that should receive data.
 * @param buf Message buffer to send to client.
 * @return Negative on connection-fatal error; otherwise
 *  number of bytes sent.
 */
unsigned int deliver_it(struct Client *cptr, struct MsgQ *buf)
{
  unsigned int bytes_written = 0;
  unsigned int bytes_count = 0;
  assert(0 != cptr);

  /*
   * For WebSocket clients awaiting handshake or protocol sniffing,
   * don't send any IRC data yet. Data will be queued and delivered
   * after handshake/sniff completes.
   */
  if (IsWSNeedHandshake(cptr) || IsWSSniff(cptr)) {
    SetFlag(cptr, FLAG_BLOCKED);
    /* Nothing can go out until the sniff/handshake decides, so drop
     * write interest: the auth notices queued at accept had armed it,
     * and an idle socket is always writable, so leaving it armed made
     * epoll return instantly for the life of the connection -- one
     * silent TCP connection pinned a core for CONNECTTIMEOUT seconds.
     * The paths that resolve the state (sniff -> plain IRC, handshake
     * complete) call send_queued, which re-arms via update_write if the
     * socket then really blocks. */
    socket_events(&(cli_socket(cptr)), SOCK_ACTION_DEL | SOCK_EVENT_WRITABLE);
    return 0;
  }

  /*
   * For WebSocket clients, we need to wrap each IRC line in a WebSocket frame.
   * We extract data from the MsgQ, frame it, and send the framed version.
   */
  if (IsWebSocket(cptr)) {
    static char ws_frame[FULL_MSG_SIZE + 16];
    static char concat_buf[FULL_MSG_SIZE * 4];
    struct iovec iov[IOV_MAX];
    int iovcnt;
    int i, buf_len = 0;
    IOResult result = IO_SUCCESS;
    int text_mode = IsWSText(cptr) ? 1 : 0;
    unsigned int total_ws_written = 0;
    unsigned int consumed = 0;  /* input bytes whose frames were FULLY written */
    struct Connection *wcon = cli_connect(cptr);

    /* A previous flush left a frame pending on the wire: a plaintext
     * short write, or an out-of-band frame (keepalive PING, PONG) that
     * went want-write inside OpenSSL.  Its bytes precede everything still
     * queued, so the REST of that exact frame must go out before any new
     * frame -- resending from the frame start would corrupt the stream,
     * and a different frame is OpenSSL's "bad write retry". */
    if (con_ws_txrem(wcon) && !ws_flush_txrem(cptr, &total_ws_written))
      return 0;  /* still pending (or dead); nothing new consumed */

    /* Get data from message queue as iovecs */
    iovcnt = msgq_mapiov(buf, iov, IOV_MAX, &bytes_count);

    /* Concatenate iovecs into single buffer */
    for (i = 0; i < iovcnt && buf_len < (int)sizeof(concat_buf) - 1; i++) {
      int copy_len = iov[i].iov_len;
      if (buf_len + copy_len >= (int)sizeof(concat_buf))
        copy_len = sizeof(concat_buf) - buf_len - 1;
      memcpy(concat_buf + buf_len, iov[i].iov_base, copy_len);
      buf_len += copy_len;
    }
    concat_buf[buf_len] = '\0';

    /* IRCv3 WebSocket spec: each IRC message = one WebSocket frame.
     * Split the concatenated sendQ on \r\n boundaries and send each
     * IRC message as its own WebSocket frame.
     */
    {
      char *pos = concat_buf;
      char *end = concat_buf + buf_len;

      while (pos < end) {
        char *crlf = strstr(pos, "\r\n");
        int line_len;
        int in_len;
        int frame_len;

        if (!crlf) {
          /* Incomplete tail: an artifact of the concat_buf cap when the
           * mapped batch exceeded it.  Do NOT frame a truncated line --
           * leave it queued (consumed stops before it) and the next
           * flush re-frames it whole.  Every sender terminates lines
           * with \r\n, so a permanent crlf-less tail cannot occur. */
          break;
        }
        line_len = crlf - pos;  /* exclude \r\n */
        in_len = line_len + 2;  /* this line's share of queue bytes */

        if (line_len > 0) {
          char irc_line[FULL_MSG_SIZE + 4];
          if (line_len >= (int)sizeof(irc_line))
            line_len = sizeof(irc_line) - 1;
          memcpy(irc_line, pos, line_len);
          irc_line[line_len] = '\0';

          /* For text mode, validate UTF-8 and sanitize if needed.
           * RFC 6455: Servers MUST NOT relay non-UTF-8 content to clients
           * using text messages. We replace invalid bytes with U+FFFD.
           */
          if (text_mode && !string_is_valid_utf8(irc_line)) {
            /* string_sanitize_utf8() returns -1 for "nothing modified",
             * which happens whenever the offending bytes sit past its
             * BUFSIZE working window: the line is then unchanged and its
             * original length still stands.  Assigning that -1 into
             * line_len would hand websocket_encode_frame() a data_len of
             * -1, i.e. memcpy(..., SIZE_MAX).  The inbound path at the
             * bottom of this file already guards it; do the same here. */
            int sanitized_len = string_sanitize_utf8(irc_line);
            if (sanitized_len >= 0)
              line_len = sanitized_len;
          }

          /* Encode as WebSocket frame using client's negotiated/detected mode */
          frame_len = websocket_encode_frame(irc_line, line_len,
                                             (unsigned char *)ws_frame, text_mode);

          Debug((DEBUG_DEBUG, "WebSocket deliver: line_len=%d, frame_len=%d, msg='%.50s'",
                 line_len, frame_len, irc_line));

          if (frame_len <= 0) {
            /* Un-encodable line: consume and SKIP it.  (PR #102 wrote a
             * bare break against the old return-bytes_count accounting,
             * where the batch was deleted wholesale; under per-line
             * consumed accounting a break would leave this line at the
             * queue head and stall the connection's output forever.) */
            consumed += (unsigned)in_len;
            pos = crlf + 2;
            continue;
          }

#ifdef USE_SSL
          if (cli_socket(cptr).ssl) {
            int send_result;

            ssl_clear_errors("before SSL_write");
            send_result = SSL_write(cli_socket(cptr).ssl, ws_frame, frame_len);
            if (send_result > 0) {
              result = IO_SUCCESS;
              total_ws_written += send_result;
              consumed += (unsigned)in_len;
            } else {
              int ssl_err = SSL_get_error(cli_socket(cptr).ssl, send_result);
              if (ssl_err == SSL_ERROR_WANT_WRITE || ssl_err == SSL_ERROR_WANT_READ)
                result = IO_BLOCKED;
              else
                result = IO_FAILURE;
              break;  /* Stop sending on error */
            }
          } else
#endif
          {
            unsigned int frame_written;
            result = os_send_nonb(cli_fd(cptr), ws_frame, frame_len, &frame_written);
            if (result == IO_SUCCESS) {
              total_ws_written += frame_written;
              if (frame_written < (unsigned)frame_len) {
                /* Short write: part of this frame is on the wire.  Stash
                 * the remainder to be completed FIRST next flush, and
                 * count the line consumed (its bytes precede everything
                 * still queued). */
                int rem = frame_len - (int)frame_written;
                con_ws_txrem(wcon) = (char *)MyMalloc(rem);
                memcpy(con_ws_txrem(wcon), ws_frame + frame_written, rem);
                con_ws_txrem_len(wcon) = rem;
                con_ws_txrem_pos(wcon) = 0;
                consumed += (unsigned)in_len;
                result = IO_BLOCKED;
                break;
              }
              consumed += (unsigned)in_len;
            } else {
              break;  /* Error — stop sending */
            }
          }
        } else {
          consumed += (unsigned)in_len;  /* bare CRLF: swallow */
        }

        /* Advance past this message (including \r\n) */
        pos = crlf + 2;
      }
    }

    switch (result) {
    case IO_SUCCESS:
      ClrFlag(cptr, FLAG_BLOCKED);
      cli_sendB(cptr) += total_ws_written;
      cli_sendB(&me)  += total_ws_written;
      /* Consumed = bytes of lines whose frames were fully written.  Not
       * bytes_count: a concat_buf-capped tail was never framed and must
       * stay queued (the old return silently DROPPED it). */
      bytes_written = consumed;
      break;
    case IO_BLOCKED:
      SetFlag(cptr, FLAG_BLOCKED);
      cli_sendB(cptr) += total_ws_written;
      cli_sendB(&me)  += total_ws_written;
      /* Consume exactly the fully-sent lines so the BLOCKED line sits at
       * the queue head for the retry.  The retry then re-frames the SAME
       * bytes into the same static buffer, satisfying OpenSSL's
       * retry-same-buffer rule.  (The old return of 0 re-framed from the
       * batch start: after a mid-batch WANT_WRITE the next SSL_write
       * presented a DIFFERENT frame -> SSL_ERROR_SSL "bad write retry"
       * -> the mid-session "Internal OpenSSL error" kill -- and every
       * already-sent frame went out again as a duplicate.) */
      bytes_written = consumed;
      break;
    case IO_FAILURE:
      cli_error(cptr) = errno;
      SetFlag(cptr, FLAG_DEADSOCKET);
      bytes_written = 0;
      break;
    }
    return bytes_written;
  }

#ifdef USE_SSL
  switch (client_sendv(cptr, buf, &bytes_count, &bytes_written)) {
#else
  switch (os_sendv_nonb(cli_fd(cptr), buf, &bytes_count, &bytes_written)) {
#endif /* USE_SSL */
  case IO_SUCCESS:
    ClrFlag(cptr, FLAG_BLOCKED);

    cli_sendB(cptr) += bytes_written;
    cli_sendB(&me)  += bytes_written;
    /* A partial write implies that future writes will block. */
    if (bytes_written < bytes_count)
      SetFlag(cptr, FLAG_BLOCKED);
    break;
  case IO_BLOCKED:
    SetFlag(cptr, FLAG_BLOCKED);
    break;
  case IO_FAILURE:
    cli_error(cptr) = errno;
    SetFlag(cptr, FLAG_DEADSOCKET);
    break;
  }
  return bytes_written;
}

/** Complete non-blocking connect()-sequence. Check access and
 * terminate connection, if trouble detected.
 * @param cptr Client to which we have connected, with all ConfItem structs attached.
 * @return Zero on failure (caller should exit_client()), non-zero on success.
 */
static int completed_connection(struct Client* cptr)
{
  struct ConfItem *aconf;
  time_t newts;
  struct Client *acptr;
  int i;
#ifdef USE_SSL
  int r;
  char *sslfp;
#endif

  assert(0 != cptr);

  /*
   * get the socket status from the fd first to check if
   * connection actually succeeded
   */
  if ((cli_error(cptr) = os_get_sockerr(cli_fd(cptr)))) {
    const char* msg = strerror(cli_error(cptr));
    if (!msg)
      msg = "Unknown error";
    sendto_opmask_butone(0, SNO_OLDSNO, "Connection failed to %s: %s",
                         cli_name(cptr), msg);
    return 0;
  }
  if (!(aconf = find_conf_byname(cli_confs(cptr), cli_name(cptr), CONF_SERVER))) {
    sendto_opmask_butone(0, SNO_OLDSNO, "Lost Server Line for %s", cli_name(cptr));
    return 0;
  }

  if (aconf->flags & CONF_SSL) {
#ifdef USE_SSL
    r = ssl_connect(&(cli_socket(cptr)), aconf);
    if (r == -1) {
      sendto_opmask_butone(0, SNO_OLDSNO, "Connection failed to %s: SSL error",
                           cli_name(cptr));
      return 0;
    } else if (r == -2) {
      sendto_opmask_butone(0, SNO_OLDSNO, "Connection failed to %s: Unable to select SSL ciphers",
                           cli_name(cptr));
      return 0;
    } else if (r == 0) {
      /* TCP is up and the TLS handshake waits on the peer.  Leave the
       * connect-pending state: its interest is write-only, and an
       * established socket is always writable, so the loop re-entered
       * here on every iteration until the peer's flight arrived -- a peer
       * that accepts and then stalls pinned a core until the connect
       * timeout.  Wait instead on what OpenSSL asks for (the accept
       * side's ssl_handshake_events); the read and write handlers bring
       * the handshake back here while the flag is set. */
      SetSSLNeedConnect(cptr);
      if (s_state(&(cli_socket(cptr))) == SS_CONNECTING)
        socket_state(&(cli_socket(cptr)), SS_CONNECTED);
      ssl_handshake_events(cptr);
      return 1;
    }
    ClearSSLNeedConnect(cptr);
    sslfp = ssl_get_fingerprint(cli_socket(cptr).ssl);
    if (sslfp) {
      ircd_strncpy(cli_sslclifp(cptr), sslfp, BUFSIZE+1);
      if (feature_bool(FEAT_CERT_EXPIRY_TRACKING))
        cli_sslcliexp(cptr) = ssl_get_cert_expiry(cli_socket(cptr).ssl);
    }
    SetSSL(cptr);
#endif
  }

  if (s_state(&(cli_socket(cptr))) == SS_CONNECTING)
    socket_state(&(cli_socket(cptr)), SS_CONNECTED);

  if (!EmptyString(aconf->passwd))
    sendrawto_one(cptr, MSG_PASS " :%s", aconf->passwd);

  /*
   * Create a unique timestamp
   */
  newts = TStime();
  for (i = HighestFd; i > -1; --i) {
    if ((acptr = LocalClientArray[i]) && 
        (IsServer(acptr) || IsHandshake(acptr))) {
      if (cli_serv(acptr)->timestamp >= newts)
        newts = cli_serv(acptr)->timestamp + 1;
    }
  }
  assert(0 != cli_serv(cptr));

  cli_serv(cptr)->timestamp = newts;
  SetHandshake(cptr);
  /*
   * Make us timeout after twice the timeout for DNS look ups
   */
  cli_lasttime(cptr) = CurrentTime;
  ClearPingSent(cptr);

  /* Flag string: h=hub, 6=ipv6, o=oplevels, v=IRCv3-aware S2S extensions,
   * F=BX F (reconcile-end) handshake supported, H=bouncer hold mark (,H)
   * stamped and relayed (only while P10_MESSAGE_TAGS is on: the mark
   * rides the compact tags), N=the one writer of its session users' nicks
   * (BX W; always, so both ends of a route agree), S=status messages
   * relayed as PRIVMSG/NOTICE marked ,P<status> (always), K=a BS O clear
   * that names its Keycloak user (kcid=) is read (always; #309).
   * Legacy peers ignore unknown flag chars. */
  sendrawto_one(cptr, MSG_SERVER " %s 1 %Tu %Tu J%s %s%s +%s6%svF%sNSK :%s",
                cli_name(&me), cli_serv(&me)->timestamp, newts,
		MAJOR_PROTOCOL, NumServCap(&me),
		feature_bool(FEAT_HUB) ? "h" : "",
                feature_bool(FEAT_OPLEVELS) ? "o" : "",
                feature_bool(FEAT_P10_MESSAGE_TAGS) ? "H" : "",
                cli_info(&me));
  if (feature_bool(FEAT_P10_MESSAGE_TAGS))
    SetHoldMarkSent(cptr);

  return (IsDead(cptr)) ? 0 : 1;
}

/** Why @a cptr's socket died, as dead_link() recorded it, or @a dflt.
 * (These read cli_info -- the realname -- when nothing was recorded, so a
 * socket error could quit a user with their own realname.) */
static const char *dead_reason(struct Client *cptr, const char *dflt)
{
  return (cptr && cli_connect(cptr) && cli_exit_reason(cptr)[0])
         ? cli_exit_reason(cptr) : dflt;
}

/** Exit a client whose socket died -- or let the bouncer keep its
 * session, when it is a session primary: the decision
 * client_sock_callback() makes for an EOF or a read error.  A write error
 * or a sendQ overflow is a dropped connection too (user decision
 * 2026-10-21): a live device of the session takes over, as after a QUIT,
 * else the session holds (bounce_promote_or_hold()).  The parse loops and
 * check_pings() exited it outright, and a session with no other
 * connection ended with it.
 * @param[in] cptr Local client marked dead.
 * @param[in] dflt Exit message when dead_link() recorded none.
 * @return CPTR_KILLED when the client is gone, 0 when it is held.
 */
int exit_dead_client(struct Client *cptr, const char *dflt)
{
  const char *msg = dead_reason(cptr, dflt);

  if (IsUser(cptr) && !IsBouncerAlias(cptr)) {
    if (IsBouncerHold(cptr))
      return 0;
    /* Held: 0.  A device here took over (1), or nothing to keep: the
     * client exits; after a promote its channels are already left. */
    if (bounce_promote_or_hold(cptr, msg) == 0)
      return 0;
  }
  return exit_client(cptr, cptr, &me, (char *)msg);
}

/** Close the physical connection.  Side effects: MyConnect(cptr)
 * becomes false and cptr->from becomes NULL.
 * @param cptr Client to disconnect.
 */
void close_connection(struct Client *cptr)
{
  struct ConfItem* aconf;

  /* iauth knows a user connection by its descriptor (start_auth() sends
   * the C on a user port) and is owed "<fd> D" when that socket closes:
   * here, whichever path closes it -- exit_client(), a bouncer hold (the
   * client stays, a held ghost), BX X's close of a device of ours.  It
   * goes before the descriptor is touched: socket_del_keepfd() below
   * makes cli_fd -1, and once close() returns the number belongs to the
   * next accept(), whose C must come after this D (iauthd-ts and
   * iauthd.pl exit on a C for a number they still hold).  A client with no
   * descriptor sends nothing: a held ghost's exit, whose hold already
   * told iauth.  A revive closes no socket (bounce_revive() moves the
   * descriptor onto the ghost, whose own close owes the D later). */
  if ((IsUser(cptr) || IsUserPort(cptr)) && cli_fd(cptr) >= 0)
    auth_send_exit(cptr);

  if (IsServer(cptr)) {
    ServerStats->is_sv++;
    ServerStats->is_sbs += cli_sendB(cptr);
    ServerStats->is_sbr += cli_receiveB(cptr);
    ServerStats->is_sti += CurrentTime - cli_firsttime(cptr);
    /*
     * If the connection has been up for a long amount of time, schedule
     * a 'quick' reconnect, else reset the next-connect cycle.
     */
    if ((aconf = find_conf_exact(cli_name(cptr), cptr, CONF_SERVER))) {
      /*
       * Reschedule a faster reconnect, if this was a automatically
       * connected configuration entry. (Note that if we have had
       * a rehash in between, the status has been changed to
       * CONF_ILLEGAL). But only do this if it was a "good" link.
       */
      aconf->hold = CurrentTime;
      aconf->hold += ((aconf->hold - cli_since(cptr) >
		       feature_int(FEAT_HANGONGOODLINK)) ?
		      feature_int(FEAT_HANGONRETRYDELAY) : ConfConFreq(aconf));
/*        if (nextconnect > aconf->hold) */
/*          nextconnect = aconf->hold; */
    }
  }
  else if (IsUser(cptr)) {
    ServerStats->is_cl++;
    ServerStats->is_cbs += cli_sendB(cptr);
    ServerStats->is_cbr += cli_receiveB(cptr);
    ServerStats->is_cti += CurrentTime - cli_firsttime(cptr);
  }
  else
    ServerStats->is_ni++;

  if (-1 < cli_fd(cptr)) {
    /* The fd is closed here, once, and nothing touches its number after
     * that.  Everything that writes to it -- the queued lines, the TLS
     * close_notify, the FIN -- goes first.  The number is free the moment
     * close() returns, and the next open() in any thread (a RocksDB flush,
     * a log file) gets it: a write after the close lands in that file (on
     * the bed a 24-byte close_notify corrupted an SST being flushed), a
     * second close() closes that file under its owner. */
    int fd = cli_fd(cptr);

    /* A WebSocket's one Close frame goes after the queued lines -- the
     * ERROR exit_client() queued last among them -- since nothing may
     * follow a Close (RFC 6455 §5.5.1). */
    if (IsWebSocket(cptr))
      websocket_close_flush(cptr);
    else
      flush_connections(cptr);
    LocalClientArray[fd] = 0;

    /* Drain any data sitting in the recv buffer before close.  Linux's
     * close() sends RST (not FIN) when there's unread data in the kernel
     * recv buffer at close time, even if shutdown(SHUT_RDWR) was called
     * first — RST then discards data still in flight in both directions,
     * including the KILL message and ERROR :Closing Link we just queued.
     * Symptom: TCP RST instead of clean FIN; client sees "Disconnected
     * (transport error)" with no visible KILL or ERROR rendered. */
    {
      char drainbuf[1024];
      while (recv(fd, drainbuf, sizeof(drainbuf), MSG_DONTWAIT) > 0)
        ;
    }

#ifdef USE_SSL
    /* The TLS close_notify, after the last line and before the FIN, while
     * the fd is still ours (non-blocking, best effort).  The SSL object
     * goes with it: its BIO caches the fd number, and an SSL left for the
     * socket's ET_DESTROY wrote its close_notify there after the close --
     * into whatever had reused the number. */
    ssl_free(&(cli_socket(cptr)));
#endif /* USE_SSL */

    /* shutdown(SHUT_RDWR) sends the FIN and silently ACKs any data still
     * arriving, so the close() below does not turn it into an RST that
     * would discard what the peer has not read yet. */
    shutdown(fd, SHUT_RDWR);

    /* Unregister from the engine while fd is still open (epoll_ctl DEL on
     * a valid fd), and leave the socket no fd: socket_del_keepfd() sets
     * s_fd -- which is cli_fd -- to -1 before the ET_DESTROY, synchronous
     * here or deferred to the end of the running callback, so the
     * ET_DESTROY never closes it a second time.  Then the one close.
     * A socket already off the engine (GEN_DESTROY: a revive took it and
     * the engine would not take it for the ghost, bounce_revive() -2)
     * only gives up the fd. */
    if (cli_socket(cptr).s_header.gh_flags & GEN_DESTROY) {
      /* Reached only by a connection that never registered: bounce_revive()
       * -2, whose caller puts it back to unregistered before it exits. */
      assert(!IsRegistered(cptr));
      s_fd(&(cli_socket(cptr))) = -1;
    } else
      socket_del_keepfd(&(cli_socket(cptr)));
    close(fd);
  }
  SetFlag(cptr, FLAG_DEADSOCKET);

  MsgQClear(&(cli_sendQ(cptr)));
  client_drop_sendq(cli_connect(cptr));
  DBufClear(&(cli_recvQ(cptr)));
  cli_batch_wait(cptr) = 0;     /* an opening it held is gone with it */
  /* The queue a hold kept is gone with the socket: so is the hold, and its
   * allowance (a held ghost keeps its Connection; a revive onto it must
   * find neither). */
  input_hold_clear(&con_input_hold(cli_connect(cptr)));
  memset(cli_passwd(cptr), 0, sizeof(cli_passwd(cptr)));
  set_snomask(cptr, 0, SNO_SET);

  det_confs_butmask(cptr, 0);

  if (cli_listener(cptr)) {
    release_listener(cli_listener(cptr));
    cli_listener(cptr) = 0;
  }

  for ( ; HighestFd > 0; --HighestFd) {
    if (LocalClientArray[HighestFd])
      break;
  }
}

/** Close all unregistered connections.
 * @param source Oper who requested the close.
 * @return Number of closed connections.
 */
int net_close_unregistered_connections(struct Client* source)
{
  int            i;
  struct Client* cptr;
  int            count = 0;
  assert(0 != source);

  for (i = HighestFd; i > 0; --i) {
    if ((cptr = LocalClientArray[i]) && !IsRegistered(cptr)) {
      send_reply(source, RPL_CLOSING, get_client_name(source, HIDE_IP));
      exit_client(source, cptr, &me, "Oper Closing");
      ++count;
    }
  }
  return count;
}

/** Give up on a client add_connection() made but never registered:
 * release its IPcheck charge and free the Client and its Connection.  The
 * client is on no list yet, so free_client() deallocates it at once; its
 * fd must already be closed (cli_fd -1) and its socket, if it had one,
 * deleted.
 * @param[in] new_client Client to discard.
 * @param[in] refund Give the attempt back as well as the live count: the
 *   failure was not the client's doing.  Otherwise the attempt stays, as
 *   it does when the same client fails in the read path a moment later.
 */
static void add_connection_drop(struct Client* new_client, int refund)
{
  if (IsIPChecked(new_client)) {
    if (refund)
      IPcheck_connect_fail(new_client, 1);
    else
      IPcheck_disconnect(new_client);
  }
  free_client(new_client);
}

/** Creates a client which has just connected to us on the given fd.
 * The sockhost field is initialized with the ip# of the host.
 * The client is not added to the linked list of clients, it is
 * passed off to the auth handler for dns and ident queries.
 * @param listener Listening socket that received the connection.
 * @param fd File descriptor of new connection.
 */
#ifdef USE_SSL
void add_connection(struct Listener* listener, int fd, void *ssl) {
#else
void add_connection(struct Listener* listener, int fd) {
#endif /* USE_SSL */
  struct irc_sockaddr addr;
  struct Client      *new_client;
  time_t              next_target = 0;
  struct Zline*       azline = NULL;
  struct Gline*       agline = NULL;
  char                zreason[256];
  char                greason[256];
#ifdef USE_SSL
  char               *sslfp;
#endif

  const char* const throttle_message =
         "ERROR :Your host is trying to (re)connect too fast -- throttled\r\n";
       /* 12345678901234567890123456789012345679012345678901234567890123456 */
  const char* const register_message =
         "ERROR :Unable to complete your registration\r\n";
#ifdef USE_SSL
  const char* const sslerr_message =
         "ERROR :SSL connection error\r\n";
#endif

  assert(0 != listener);

  /*
   * Removed preliminary access check. Full check is performed in m_server and
   * m_user instead. Also connection time out help to get rid of unwanted
   * connections.
   */
  if (!os_get_peername(fd, &addr) || !os_set_nonblocking(fd)) {
    ++ServerStats->is_ref;
#ifdef USE_SSL
    ssl_murder(ssl, fd, NULL);
#else
    close(fd);
#endif /* USE_SSL */
    return;
  }
  /*
   * Disable IP (*not* TCP) options.  In particular, this makes it impossible
   * to use source routing to connect to the server.  If we didn't do this
   * (and if intermediate networks didn't drop source-routed packets), an
   * attacker could successfully IP spoof us...and even return the anti-spoof
   * ping, because the options would cause the packet to be routed back to
   * the spoofer's machine.  When we disable the IP options, we delete the
   * source route, and the normal routing takes over.
   */
  os_disable_options(fd);
  /*
   * Disable Nagle's algorithm for low-latency client connections.
   */
  if (feature_bool(FEAT_TCP_NODELAY_C2S)) {
    os_set_tcp_nodelay(fd);
  }

  if (listener_server(listener))
  {
    new_client = make_client(0, STAT_UNKNOWN_SERVER);
  }
  else
  {
    int isipcexempt = 0;
    /*
     * Add this local client to the IPcheck registry.
     *
     * If they're throttled, murder them, but tell them why first.
     */
    if (find_except_conf_by_ip(&addr.addr, EFLAG_IPCHECK))
      isipcexempt = 1;
    if (!isipcexempt &&
        !IPcheck_local_connect(&addr.addr, &next_target))
    {
      ++ServerStats->is_ref;
#ifdef USE_SSL
      ssl_murder(ssl, fd, throttle_message);
#else
      write(fd, throttle_message, strlen(throttle_message));
      close(fd);
#endif /* USE_SSL */
      return;
    }
    new_client = make_client(0, STAT_UNKNOWN_USER);
    if (!isipcexempt)
      SetIPChecked(new_client);
  }

  /*
   * Copy ascii address to 'sockhost' just in case. Then we have something
   * valid to put into error messages...
   */
  ircd_ntoa_r(cli_sock_ip(new_client), &addr.addr);
  strcpy(cli_sockhost(new_client), cli_sock_ip(new_client));
  memcpy(&cli_ip(new_client), &addr.addr, sizeof(cli_ip(new_client)));
  cli_port(new_client) = addr.port;

  if (next_target)
    cli_nexttarget(new_client) = next_target;

/* Begin Zline */
  if (!feature_bool(FEAT_DISABLE_ZLINES) && (azline = zline_lookup(new_client, 0))) {
    ircd_snprintf(0, zreason, sizeof(zreason), "ERROR :Z-lined (%s)", azline->zl_reason);
#ifdef USE_SSL
    ssl_murder(ssl, fd, zreason);
#else
    write(fd, zreason, strlen(zreason));
    close(fd);
#endif
    cli_fd(new_client) = -1;
    add_connection_drop(new_client, 1);
    return;
  }
/* End Zline */

/* Begin Gline */
  if (!feature_bool(FEAT_DISABLE_GLINES) && (agline = gline_lookup(new_client, 0))) {
    ircd_snprintf(0, greason, sizeof(greason), "ERROR :G-lined (%s)", agline->gl_reason);
#ifdef USE_SSL
    ssl_murder(ssl, fd, greason);
#else
    write(fd, greason, strlen(greason));
    close(fd);
#endif
    cli_fd(new_client) = -1;
    add_connection_drop(new_client, 1);
    return;
  }
/* End Gline */

  cli_fd(new_client) = fd;
  /* Readable from the start: nothing is delivered before this function
   * returns, and the TLS handshake below is driven by read events (plus
   * write interest while OpenSSL asks for it -- ssl_handshake_events). */
  if (!socket_add(&(cli_socket(new_client)), client_sock_callback,
		  (void*) cli_connect(new_client), SS_CONNECTED,
		  SOCK_EVENT_READABLE, fd)) {
    ++ServerStats->is_ref;
#ifdef USE_SSL
    ssl_murder(ssl, fd, register_message);
#else
    write(fd, register_message, strlen(register_message));
    close(fd);
#endif /* USE_SSL */
    cli_fd(new_client) = -1;
    add_connection_drop(new_client, 1);
    return;
  }

#ifdef USE_SSL
  if (ssl) {
    cli_socket(new_client).ssl = ssl;
    SetSSLNeedAccept(new_client);
    if (!ssl_accept(new_client)) {
      /* The handshake failed on bytes that were already waiting (a
       * plaintext client on a TLS port, or a peer already gone);
       * ssl_accept() freed the SSL.  The socket is unregistered with the
       * fd still open and given no fd (socket_del_keepfd), so its
       * ET_DESTROY -- synchronous here, the socket is not in a callback
       * -- neither closes the fd nor, the Connection still naming its
       * Client, frees anything; ssl_murder() then writes the ERROR, shuts
       * down and closes the fd, once, and add_connection_drop() frees the
       * Client and its Connection.  The live count is released and the
       * attempt stays, as it does when the same bytes arrive a moment
       * later and the read path exits the client. */
      cli_socket(new_client).ssl = NULL;
      socket_del_keepfd(&(cli_socket(new_client)));
      ssl_murder(NULL, fd, sslerr_message);
      cli_fd(new_client) = -1;
      add_connection_drop(new_client, 0);
      return;
    }
    /* The ClientHello may already have been waiting, in which case the
     * server flight just went out -- possibly only part of it. */
    if (IsSSLNeedAccept(new_client))
      ssl_handshake_events(new_client);
  }
#endif

  cli_freeflag(new_client) |= FREEFLAG_SOCKET;
  cli_listener(new_client) = listener;
  ++listener->ref_count;

#ifdef USE_SSL
  if (ssl) {
    SetSSL(new_client);
    cli_socket(new_client).ssl = ssl;
    sslfp = ssl_get_fingerprint(ssl);
    if (sslfp) {
      ircd_strncpy(cli_sslclifp(new_client), sslfp, BUFSIZE+1);
      if (feature_bool(FEAT_CERT_EXPIRY_TRACKING))
        cli_sslcliexp(new_client) = ssl_get_cert_expiry(ssl);
    }
  }
#endif

  /* Mark WebSocket connections - they need handshake before IRC protocol */
  Debug((DEBUG_DEBUG, "WebSocket check: listener_websocket=%d, listener_websocket_auto=%d, FEAT_WEBSOCKET=%d, listener_port=%d",
         listener_websocket(listener), listener_websocket_auto(listener),
         feature_bool(FEAT_WEBSOCKET), listener->addr.port));
  if (feature_bool(FEAT_WEBSOCKET)) {
    if (listener_websocket(listener)) {
      Debug((DEBUG_DEBUG, "Setting WSNeedHandshake for new client"));
      SetWSNeedHandshake(new_client);
    } else if (listener_websocket_auto(listener)) {
      Debug((DEBUG_DEBUG, "Setting WSSniff for new client (auto-detect)"));
      SetWSSniff(new_client);
      SetFlag(new_client, FLAG_BLOCKED);
    }
  }

  Count_newunknown(UserStats);
  /* if we've made it this far we can put the client on the auth query pile */
  start_auth(new_client);
}

/** Determines whether to tell the events engine we're interested in
 * writable events.
 * @param cptr Client for which to decide this.
 */
void update_write(struct Client* cptr)
{
  /* If there are messages that need to be sent along, or if the client
   * is in the middle of a /list, then we need to tell the engine that
   * we're interested in writable events--otherwise, we need to drop
   * that interest.  A WebSocket frame left pending on the wire (an
   * out-of-band PING or PONG that went want-write, with nothing queued
   * behind it) counts: without the event, send_queued never completes it
   * and it waits for the next line.  A replay waiting for a federated
   * leg does not count (replay_wants_write): it has nothing to write
   * until replay_leg_done brings the page and calls this again, and
   * interest held meanwhile wakes the loop on every pass.
   */
  socket_events(&(cli_socket(cptr)),
		((MsgQLength(&cli_sendQ(cptr)) || cli_listing(cptr) || replay_wants_write(cptr)
		  || (IsWebSocket(cptr) && con_ws_txrem(cli_connect(cptr)))) ?
		 SOCK_ACTION_ADD : SOCK_ACTION_DEL) | SOCK_EVENT_WRITABLE);
}

/** A connection fault forces @a cptr off: a flood, a WebSocket frame,
 * size, fragment or UTF-8 error, a receive buffer that took no more
 * data.  A fault is not an oper's verdict (user, 2026-10-27: bans end the
 * session, faults promote): a session primary's other device takes over,
 * or the session holds, as for a dead socket (bounce_forced_exit()).
 * @return CPTR_KILLED, as exit_client() returns it for cptr itself. */
static int exit_client_fault(struct Client *cptr, enum bounce_forced_exit why,
                             const char *comment)
{
  if (bounce_forced_exit(cptr, cptr, why, comment))
    return CPTR_KILLED; /* held: the ghost keeps the client, not the socket */
  return exit_client(cptr, cptr, &me, comment);
}

/** Queue one complete WebSocket message on a client's recvQ.  Both the
 * single-frame and the reassembled-fragment paths come through here, so
 * neither can skip the per-class recv caps.
 * @param cptr Client the message came from.
 * @param buf Message bytes; must have room for one byte past @a len.
 * @param len Message length.
 * @return 1 to carry on, or exit_client_fault()'s result (CPTR_KILLED).
 */
static int ws_deliver(struct Client *cptr, char *buf, int len)
{
  int classify;

  if (len <= 0)
    return 1;
  /* WebSocket IRC: messages don't require \r\n, add \n for parser */
  if (buf[len - 1] != '\n')
    buf[len++] = '\n';
  /* An overlong message is cut down and answered with ERR_INPUTTOOLONG
   * when parsed, as on a plain connection (recv_clip()).  Every message
   * ends in the LF added above and is at most WS_MAX_PAYLOAD, under
   * recv_clip()'s flood bound, so the Close below (1009, RFC 6455
   * §7.4.1, as for a frame over WS_MAX_PAYLOAD) is a guard that cannot
   * fire today. */
  {
    unsigned int kept = len;

    classify = recv_clip(cptr, buf, &kept);
    len = kept;
  }
  if (classify != RECV_CLASSIFY_OK) {
    const char *why = "Excess Flood: line too long";

    websocket_set_close(cptr, 1009, why);
    return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, why);
  }
  if (dbuf_put(&(cli_recvQ(cptr)), buf, len) == 0)
    return exit_client_fault(cptr, BOUNCE_FORCED_BUFFER, "dbuf_put fail");
  return 1;
}

/** Hand one data frame of a fragmented message to the reassembly
 * buffer, and queue the message once its final frame arrives.
 * @return 1 to carry on, or exit_client_fault()'s result (CPTR_KILLED).
 */
static int ws_frag_feed(struct Client *cptr, int opcode, int is_fin,
                        const char *payload, int len)
{
  char *msg;
  int msg_len;

  /* On a refusal websocket_frag_feed() has already set the connection's
   * Close (1002, 1007 or 1009); what is left is to drop the connection,
   * which sends it. */
  switch (websocket_frag_feed(cptr, opcode, is_fin, payload, len,
                              &msg, &msg_len)) {
  case WS_FRAG_MORE:
    return 1;
  case WS_FRAG_DONE:
    return ws_deliver(cptr, msg, msg_len);
  case WS_FRAG_ORPHAN:
    return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket continuation without a message");
  case WS_FRAG_BADUTF8:
    return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket text frame: invalid UTF-8");
  case WS_FRAG_INTERLEAVED:
    return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket data frame inside a fragmented message");
  default: /* WS_FRAG_OVERFLOW */
    return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket fragment overflow");
  }
}

/*
 * The orphan hold.  A bouncer device of ours whose primary is momentarily
 * gone -- a promote, or the session's end, is on its way (a BX P, a BS X),
 * and the orphan sweep re-points or exits it within its window
 * (BOUNCE_ORPHAN_GRACE / BOUNCE_ORPHAN_WAIT_MAX, bouncer_session.c) -- can
 * do nothing correct: it has no face to speak with (a channel's speak
 * check refuses it) and its lines would go out under a numeric legacy
 * servers drop.  So while it is one its input is held, not parsed: the
 * socket is still read into the receive queue (a closed socket, and the
 * liveness a read gives check_pings(), are seen at once), the lines stay
 * there in order, and once it has a primary again (or is a primary
 * itself) they are parsed as if they had just arrived -- woken at once
 * (client_input_wake(), from bouncer_session.c's alias_set_primary(),
 * through which every write of a local alias's primary goes), and by the
 * 2-second process timer read_packet() keeps armed while lines wait.  A
 * QUIT in the queue ends the connection promptly: the lines before it are
 * dropped with it, as an EOF drops what is queued.  The hold changes
 * nothing of the session and nothing of when the orphan is resolved.
 *
 * Bounded (the pure rules: input_hold.c): at INPUT_HOLD_MAX the orphan
 * sweep is asked to run at once (never inline) and the lines wait for that
 * pass; only if the device is still an orphan after it are they parsed as
 * an orphan's (the speak check refuses it); INPUT_HOLD_AFTER_ASK seconds
 * after that request (the ceiling) they are parsed whatever happened -- the
 * request always comes first, however late the hold is looked at.  The
 * queue may grow to twice the usual cap while held and for at most
 * INPUT_HOLD_GRACE seconds after the release
 * (less once it is back under the usual cap), once per hold; then the
 * usual cap applies whatever the backlog -- a time limit, not "until
 * drained", which a client that keeps sending would keep for good, nor
 * "leave the socket unread while it drains", which would stop the reads
 * check_pings() goes by.  Released lines are charged fake lag as they are
 * parsed, as lines that arrived together always are.
 */
#if INPUT_HOLD_MAX <= BOUNCE_ORPHAN_WAIT_MAX + BOUNCE_ORPHAN_GRACE
#error "INPUT_HOLD_MAX must outlast the orphan sweep's window"
#endif

/** One queued line, for the scans of the queue: a held connection's QUIT
 * (input_held()), a batch's waiting opening (batch_opener_waits()). */
static char heldscan[FULL_MSG_SIZE];

/** dbuf_find_line()'s matcher: a QUIT (input_hold_is_quit()). */
static int line_is_quit(const char *line, void *ctx)
{
  (void)ctx;
  return input_hold_is_quit(line);
}

/** The normal size of a user connection's receive queue
 * (input_hold_cap(): its class's recvq plus one message of the largest
 * size; twice that while held and a while after).
 * @param[in] cptr A local client.
 * @return The size in bytes. */
static unsigned int recvq_normal(struct Client *cptr)
{
  return input_hold_cap(&con_input_hold(cli_connect(cptr)),
                        get_recvq(cptr) + FULL_MSG_SIZE,
                        DBufLength(&(cli_recvQ(cptr))), CurrentTime);
}

/** May @a cptr have a client batch of @a kind (1 + its BatchMeterKind)
 * in flight, for the room?  draft/multiline: a registered client using it
 * (MultilineInUse()); multiline is not taken before registration.  The
 * metadata batch: a registered client using it (MetadataBatchInUse()),
 * and before registration a connection inside the before-connect window,
 * exactly where mr_batch() takes one (md_batch_prereg_window()).
 * @param[in] cptr A local client.
 * @param[in] kind 1 + the BatchMeterKind (batch_meter_opener_kind()).
 * @return Non-zero when it may. */
static int batch_kind_in_use(struct Client *cptr, int kind)
{
  if (kind == 1 + BATCH_METER_MULTILINE)
    return IsUser(cptr) && MultilineInUse(cptr);
  if (kind == 1 + BATCH_METER_METADATA)
    return IsUser(cptr) ? MetadataBatchInUse(cptr)
                        : md_batch_prereg_window(cptr);
  return 0;
}

/** Is a client batch of @a kind (1 + its BatchMeterKind) in flight for
 * @a cptr: its tail live (multiline_tail_live(), metadata_tail_live()), or,
 * for a client that may send that kind (@a may: batch_kind_in_use()), one
 * open -- or, with @a count_wait, its opening waiting in the queue
 * (con_batch_wait)?  The one in-flight test: batch_room() counts the waiting
 * opening, batch_in_flight() does not.  A tail counts for a registered
 * client whether or not it may still send that kind (its capability may
 * have been dropped since: the tail keeps its room).  Before registration
 * only the metadata batch has a tail, and it counts only inside the
 * before-connect window (@a may); multiline has none there.
 * @param[in] cptr A local client.
 * @param[in] kind 1 + the BatchMeterKind.
 * @param[in] may batch_kind_in_use(cptr, kind).
 * @param[in] count_wait Non-zero to count a waiting opening of @a kind.
 * @return Non-zero when one is. */
static int batch_kind_in_flight(struct Client *cptr, int kind, int may,
                                int count_wait)
{
  if (kind == 1 + BATCH_METER_MULTILINE)
    return (IsUser(cptr) && multiline_tail_live(cptr))
           || (may && (cli_ml_batch_id(cptr)[0]
                       || (count_wait && cli_batch_wait(cptr) == kind)));
  return ((IsUser(cptr) || may) && metadata_tail_live(cptr))
         || (may && (cli_md_batch(cptr)
                     || (count_wait && cli_batch_wait(cptr) == kind)));
}

/** The room a client batch in flight adds to @a cptr's receive queue: one
 * batch as large as it can be on the wire (its max-lines members at their
 * largest and an untagged opening and closing line; tags on those two
 * lines count against the normal size) -- of the LARGER kind
 * (batch_meter_room_in_flight()).
 *
 * In flight, for each kind (batch_kind_in_flight(), the waiting opening
 * counted):
 *  - draft/multiline, registered clients only: for a client using it
 *    (batch_kind_in_use()) a multiline batch is open or its opening waits
 *    in the queue (con_batch_wait); or the multiline tail is live (a batch
 *    stopped and its lines may still be arriving, multiline_tail_live());
 *  - the metadata batch: the same, with a metadata batch open or its
 *    opening waiting for a client that may send one, or the metadata tail
 *    live (metadata_tail_live()); before registration all of it only
 *    inside the before-connect window (batch_kind_in_use()), where
 *    mr_batch() takes the batch.
 *
 * Once a batch of either kind is in flight, the room is the larger room
 * over every kind the client may send (and the kind of a live tail):
 * what comes behind the batch in flight may be an opening of the other
 * kind, which batch_opener_waits() does not look for while a room is
 * counted.  Room for one batch only, never the sum: batches sent together
 * are not given room each.  Nothing in flight: no room, whatever
 * capabilities are negotiated.
 * @param[in] cptr A local client.
 * @return The room in bytes, 0 with no batch in flight. */
static unsigned int batch_room(struct Client *cptr)
{
  int ml_may = batch_kind_in_use(cptr, 1 + BATCH_METER_MULTILINE);
  int md_may = batch_kind_in_use(cptr, 1 + BATCH_METER_METADATA);
  int ml_flight = batch_kind_in_flight(cptr, 1 + BATCH_METER_MULTILINE,
                                       ml_may, 1);
  int md_flight = batch_kind_in_flight(cptr, 1 + BATCH_METER_METADATA,
                                       md_may, 1);

  return batch_meter_room_in_flight(
           ml_may, ml_flight,
           batch_meter_room_multiline(feature_int(FEAT_MULTILINE_MAX_LINES)),
           md_may, md_flight,
           batch_meter_room_metadata(
             feature_int(FEAT_METADATA_BATCH_MAX_LINES)));
}

/** Is a client batch in flight for @a cptr, apart from an opening still
 * waiting in the queue: a batch of either kind open, or either kind's tail
 * live -- the states in which batch_room() gives room (and in which an
 * ordinary line with more than the normal size behind it is an excess
 * flood: read_packet(), batch_meter_line_floods()).  batch_kind_in_flight()
 * without the waiting opening.
 * @param[in] cptr A local client.
 * @return Non-zero when one is. */
static int batch_in_flight(struct Client *cptr)
{
  return batch_kind_in_flight(cptr, 1 + BATCH_METER_MULTILINE,
                              batch_kind_in_use(cptr,
                                                1 + BATCH_METER_MULTILINE), 0)
      || batch_kind_in_flight(cptr, 1 + BATCH_METER_METADATA,
                              batch_kind_in_use(cptr,
                                                1 + BATCH_METER_METADATA), 0);
}

/** How much a user connection's receive queue may hold before it is an
 * excess flood: its normal size (recvq_normal()), plus the room for one
 * client batch while one is in flight (batch_room()).  With no batch in
 * flight the normal size applies, whatever capabilities are negotiated.
 * @param[in] cptr A local client.
 * @return The cap in bytes. */
static unsigned int recvq_cap(struct Client *cptr)
{
  unsigned int normal = recvq_normal(cptr);
  unsigned int room = batch_room(cptr);

  /* The room is at most BATCH_METER_ROOM_MAX; the sum saturates too, so
   * no setting of the class's recvq or either kind's max-lines wraps it. */
  return room > ~0u - normal ? ~0u : normal + room;
}

/** What batch_opener_waits() hands its matcher. */
struct opener_scan {
  struct Client *cptr;   /**< The client whose queue is scanned */
  int kind;              /**< 1 + the BatchMeterKind of the opening found */
};

/** dbuf_find_line()'s matcher: the opening of a client batch of a kind
 * the client may send (batch_meter_opener_kind(), batch_kind_in_use());
 * the kind found is left in @a ctx (a struct opener_scan). */
static int line_is_batch_opener(const char *line, void *ctx)
{
  struct opener_scan *scan = (struct opener_scan *)ctx;
  int kind = batch_meter_opener_kind(line, strlen(line));

  if (!kind || !batch_kind_in_use(scan->cptr, kind))
    return 0;
  scan->kind = kind;
  return 1;
}

/** @a cptr's receive queue is over its cap with no batch in flight: does
 * the opening of a client batch wait in it?  One scan of the queue, for a
 * client that may send a batch of either kind (batch_kind_in_use()), for
 * the first opening of a kind it may send; it counts only when it starts
 * within the normal size of the queue's head (what is queued ahead of it
 * is held to the normal size).  Found, it and its kind are remembered
 * (con_batch_wait = 1 + its kind) until the parser takes it or the queue
 * is wiped, and the queue has room for one batch of the larger kind the
 * client may send (batch_room()), whichever kind was found first.  Not
 * found, the client is an excess flood as before.  Nothing is scanned
 * while a batch is in flight: the room counted then is already the larger
 * kind's, so an opening of either kind waiting behind it changes
 * nothing.
 * @param[in] cptr A local client.
 * @return Non-zero when an opening was found and remembered. */
static int batch_opener_waits(struct Client *cptr)
{
  struct opener_scan scan;
  unsigned int off = 0;

  if ((!batch_kind_in_use(cptr, 1 + BATCH_METER_MULTILINE)
       && !batch_kind_in_use(cptr, 1 + BATCH_METER_METADATA))
      || batch_room(cptr))
    return 0;
  scan.cptr = cptr;
  scan.kind = 0;
  if (!dbuf_find_line(&(cli_recvQ(cptr)), heldscan, sizeof(heldscan),
                      line_is_batch_opener, &scan, &off)
      || off > recvq_normal(cptr))
    return 0;
  cli_batch_wait(cptr) = (unsigned char)scan.kind;
  return 1;
}

/** Is @a cptr a holdable orphan: a registered bouncer device of ours with
 * no primary, not on its way out? */
static int input_orphan(struct Client *cptr)
{
  return IsUser(cptr) && IsBouncerAlias(cptr) && !cli_alias_primary(cptr)
         && !HasFlag(cptr, FLAG_CLOSING) && !HasFlag(cptr, FLAG_KILLED);
}

/** Run the hold's rule for @a cptr (input_hold_step()), and log what
 * changed.
 * @param[in] cptr A local client.
 * @return What to do with its queued lines. */
static enum input_hold_action input_hold_run(struct Client *cptr)
{
  struct InputHold *h = &con_input_hold(cli_connect(cptr));
  time_t since = h->since;
  enum input_hold_event ev;
  enum input_hold_action act;

  act = input_hold_step(h, input_orphan(cptr), CurrentTime,
                        bounce_orphan_sweep_count(), &ev);
  switch (ev) {
  case INPUT_HOLD_EV_NONE:
    break;
  case INPUT_HOLD_EV_BEGAN:
    log_write(LS_USER, L_INFO, 0, "Bouncer: device %s%s (%s) has no primary: "
              "its input is held", cli_yxx(&me), cli_yxx(cptr), cli_name(cptr));
    break;
  case INPUT_HOLD_EV_ENDED:
    log_write(LS_USER, L_INFO, 0, "Bouncer: device %s%s (%s) %s after %d s: "
              "its %u queued bytes are parsed now",
              cli_yxx(&me), cli_yxx(cptr), cli_name(cptr),
              (HasFlag(cptr, FLAG_CLOSING) || HasFlag(cptr, FLAG_KILLED))
                ? "is leaving"
                : !IsBouncerAlias(cptr) ? "is a primary now"
                                        : "has a primary again",
              (int)(CurrentTime - since), DBufLength(&(cli_recvQ(cptr))));
    break;
  case INPUT_HOLD_EV_ASKED:
    log_write(LS_USER, L_NOTICE, 0, "Bouncer: device %s%s (%s) still has no "
              "primary after %d s: the orphan sweep is asked to run now",
              cli_yxx(&me), cli_yxx(cptr), cli_name(cptr),
              (int)(CurrentTime - since));
    bounce_orphan_sweep_now();
    break;
  case INPUT_HOLD_EV_SWEPT:
    log_write(LS_USER, L_NOTICE, 0, "Bouncer: device %s%s (%s) is still an "
              "orphan after the sweep: its input is parsed as an orphan's",
              cli_yxx(&me), cli_yxx(cptr), cli_name(cptr));
    break;
  case INPUT_HOLD_EV_CEILING:
    log_write(LS_USER, L_WARNING, 0, "Bouncer: device %s%s (%s) still has no "
              "primary after %d s and no orphan sweep has run: its input is "
              "released at the hold's ceiling", cli_yxx(&me), cli_yxx(cptr),
              cli_name(cptr), (int)(CurrentTime - since));
    break;
  }
  return act;
}

/** Is @a cptr's input held (its lines not parsed now)?  input_hold_run(),
 * and, while held, a QUIT found in the queue: the lines before it are
 * dropped so that the QUIT is the next line parsed.
 * @param[in] cptr A local client whose queue holds a line.
 * @return Non-zero when its lines must wait. */
static int input_held(struct Client *cptr)
{
  unsigned int off = 0;

  if (input_hold_run(cptr) == INPUT_HOLD_PARSE)
    return 0;
  if (dbuf_find_line(&(cli_recvQ(cptr)), heldscan, sizeof(heldscan),
                     line_is_quit, NULL, &off)) {
    if (off)
      log_write(LS_USER, L_INFO, 0, "Bouncer: device %s%s (%s) quits while "
                "its input is held: the %u bytes queued before its QUIT are "
                "dropped", cli_yxx(&me), cli_yxx(cptr), cli_name(cptr), off);
    dbuf_delete(&(cli_recvQ(cptr)), off);
    if (off)
      cli_batch_wait(cptr) = 0;   /* an opening it held may be gone */
    return 0;
  }
  /* A long hold: a server PING now and then, so that a client whose
   * keepalive needs inbound traffic hears something (input_hold_ping_due()).
   * Not check_pings()'s: PingSent stays as it is (liveness is still every
   * read), and the PONG is parsed in order at the release (m_pong()). */
  if (input_hold_ping_due(&con_input_hold(cli_connect(cptr)), CurrentTime))
    sendrawto_one(cptr, MSG_PING " :%s", cli_name(&me));
  return 1;
}

/** Must @a cptr's queued lines wait for the answer to an earlier command
 * of its that is being computed off the main thread (an OPER or SETHOST
 * password check, ircd_crypt_verify_async())?  Lines parsed meanwhile
 * would be answered first, and a client (or a test) that reads replies in
 * order would take them for the earlier command's.
 * @param[in] cptr A local client whose queue holds a line.
 * @return Non-zero when its lines must wait. */
static int input_awaits_answer(struct Client *cptr)
{
  return IsOperPending(cptr) || IsSetHostPending(cptr);
}

/** The off-thread answer @a cptr's input waited for has been sent
 * (input_awaits_answer()): its queued lines are parsed at the event
 * loop's next timer pass -- never here, inside the answer's callback.
 * @param[in] cptr A local client. */
void client_input_resume(struct Client *cptr)
{
  if (!cptr || !MyConnect(cptr) || !DBufLength(&(cli_recvQ(cptr))))
    return;
  if (t_onqueue(&(cli_proc(cptr))))
    timer_chg(&(cli_proc(cptr)), TT_ABSOLUTE, CurrentTime);
  else {
    cli_freeflag(cptr) |= FREEFLAG_TIMER;
    timer_add(&(cli_proc(cptr)), client_timer_callback, cli_connect(cptr),
              TT_RELATIVE, 0);
  }
}

/** A connection whose input was held may have its lines parsed again (a
 * device of ours has a primary again, or became one): the hold ends now
 * (its allowance starts), and its queue is processed at the event loop's
 * next timer pass -- never here, inside whatever line of another
 * connection ended the orphan.  A no-op for a connection that is not
 * held or is still an orphan.
 * @param[in] cptr A client (any; only a local held one is woken). */
void client_input_wake(struct Client *cptr)
{
  if (!cptr || !MyConnect(cptr) || !cli_connect(cptr)
      || !con_input_hold(cli_connect(cptr)).since || input_orphan(cptr))
    return;
  (void)input_hold_run(cptr);   /* ends the hold: logged, allowance set */
  if (!DBufLength(&(cli_recvQ(cptr))))
    return;
  if (t_onqueue(&(cli_proc(cptr))))
    timer_chg(&(cli_proc(cptr)), TT_ABSOLUTE, CurrentTime);
  else {
    cli_freeflag(cptr) |= FREEFLAG_TIMER;
    timer_add(&(cli_proc(cptr)), client_timer_callback, cli_connect(cptr),
              TT_RELATIVE, 0);
  }
}

/** Read a 'packet' of data from a connection and process it.  Read in
 * 8k chunks to give a better performance rating (for server
 * connections).  Do some tricky stuff for client connections to make
 * sure they don't do any flooding >:-) -avalon
 * @param cptr Client from which to read data.
 * @param socket_ready If non-zero, more data can be read from the client's socket.
 * @return Positive number on success, zero on connection-fatal failure, negative
 *   if user is killed.
 */
static int read_packet(struct Client *cptr, int socket_ready)
{
  unsigned int dolen = 0;
  unsigned int length = 0;

#ifdef USE_SSL
ssl_read_again:
#endif
  if (socket_ready &&
      !(IsUser(cptr) && DBufLength(&(cli_recvQ(cptr))) > recvq_cap(cptr))) {
#ifdef USE_SSL
    switch (client_recv(cptr, readbuf, sizeof(readbuf), &length)) {
#else
    switch (os_recv_nonb(cli_fd(cptr), readbuf, sizeof(readbuf), &length)) {
#endif /* USE_SSL */
    case IO_SUCCESS:
      if (length)
      {
        cli_lasttime(cptr) = CurrentTime;
        ClearPingSent(cptr);
        ClrFlag(cptr, FLAG_NONL);
        if (cli_lasttime(cptr) > cli_since(cptr))
          cli_since(cptr) = cli_lasttime(cptr);
      }
      break;
    case IO_BLOCKED:
      break;
    case IO_FAILURE:
      cli_error(cptr) = errno;
      /* SetFlag(cptr, FLAG_DEADSOCKET); */
      return 0;
    }
  }

#ifdef USE_SSL
  /*
   * SSL can buffer decrypted data internally. After SSL_read() returns,
   * there may be more data waiting that won't trigger epoll (since the
   * kernel socket appears empty). For non-server connections, accumulate
   * all SSL data in the receive queue before processing.
   */
  if (length > 0 && cli_socket(cptr).ssl && !IsServer(cptr) &&
      !IsHandshake(cptr) && !IsConnecting(cptr)) {
    if (ssl_pending(&cli_socket(cptr)) > 0) {
      /* Buffer current data and read more */
      if (dbuf_put(&(cli_recvQ(cptr)), readbuf, length) == 0)
        return exit_client_fault(cptr, BOUNCE_FORCED_BUFFER, "dbuf_put fail");
      length = 0;
      goto ssl_read_again;
    }
  }
#endif

  /*
   * For server connections, we process as many as we can without
   * worrying about the time of day or anything :)
   */
  if (length > 0 && IsServer(cptr)) {
    int classify = recv_classify(cptr, readbuf, length);
    if (classify == RECV_CLASSIFY_TAG_OVERRUN)
      return exit_client(cptr, cptr, &me, "Excess Flood: tag region too large");
    if (classify == RECV_CLASSIFY_MSG_OVERRUN)
      return exit_client(cptr, cptr, &me, "Excess Flood: S2S body exceeds 512");
    int result = server_dopacket(cptr, readbuf, length);
#ifdef USE_SSL
    /* Check for more SSL-buffered data after processing */
    if (result > 0 && cli_socket(cptr).ssl && ssl_pending(&cli_socket(cptr)) > 0)
      goto ssl_read_again;
#endif
    /* This read of the link is parsed: a registration deferred on its
     * unread bytes may go ahead now (W3 12c-2b fix 2, row 412). */
    if (result > 0)
      bounce_link_input_read(cptr);
    return result;
  }
  else if (length > 0 && (IsHandshake(cptr) || IsConnecting(cptr))) {
    int classify = recv_classify(cptr, readbuf, length);
    if (classify == RECV_CLASSIFY_TAG_OVERRUN)
      return exit_client(cptr, cptr, &me, "Excess Flood: tag region too large");
    if (classify == RECV_CLASSIFY_MSG_OVERRUN)
      return exit_client(cptr, cptr, &me, "Excess Flood: S2S body exceeds 512");
    int result = connect_dopacket(cptr, readbuf, length);
#ifdef USE_SSL
    /* Check for more SSL-buffered data after processing */
    if (result > 0 && cli_socket(cptr).ssl && ssl_pending(&cli_socket(cptr)) > 0)
      goto ssl_read_again;
#endif
    /* A link that registered in this read may have sent its whole burst,
     * end of burst included, in it (fix round 3, I-1). */
    if (result > 0 && IsServer(cptr))
      bounce_link_input_read(cptr);
    return result;
  }
  else
  {
    /*
     * Protocol sniffing for auto-detect WebSocket ports.
     * Peek at first 4 bytes to distinguish "GET " (WebSocket) from IRC commands.
     */
    if (IsWSSniff(cptr)) {
      char *client_buffer = cli_buffer(cptr);
      int buffered = cli_count(cptr);

      /* Accumulate if we don't have 4 bytes total yet */
      if (buffered + length < 4) {
        memcpy(client_buffer + buffered, readbuf, length);
        cli_count(cptr) = buffered + length;
        return 1; /* Need more data */
      }

      /* Build 4-byte peek from buffered + new data */
      char peek[4];
      int from_buffer = (buffered < 4) ? buffered : 4;
      memcpy(peek, client_buffer, from_buffer);
      if (from_buffer < 4)
        memcpy(peek + from_buffer, readbuf, 4 - from_buffer);

      ClearWSSniff(cptr);

      if (peek[0] == 'G' && peek[1] == 'E' && peek[2] == 'T' && peek[3] == ' ') {
        /* WebSocket — transition to handshake state */
        Debug((DEBUG_DEBUG, "WSSniff: detected WebSocket (GET), switching to handshake"));
        SetWSNeedHandshake(cptr);
        /* Fall through to WSNeedHandshake handler which accumulates cli_buffer + readbuf */
      } else {
        /* Plain IRC — unblock and process normally */
        Debug((DEBUG_DEBUG, "WSSniff: detected plain IRC, unblocking"));
        ClrFlag(cptr, FLAG_BLOCKED);
        send_queued(cptr);
        /* Flush any previously buffered bytes into recvQ */
        if (buffered > 0) {
          if (dbuf_put(&(cli_recvQ(cptr)), client_buffer, buffered) == 0)
            return exit_client_fault(cptr, BOUNCE_FORCED_BUFFER, "dbuf_put fail");
          cli_count(cptr) = 0;
        }
        /* readbuf falls through to normal dbuf_put below */
      }
    }

    /*
     * Handle WebSocket handshake for client connections.
     * This must happen before normal client data processing.
     */
    if (IsWSNeedHandshake(cptr)) {
      int result;
      int consumed;

      Debug((DEBUG_DEBUG, "Client WebSocket handshake: length=%d", length));

      /*
       * The request is accumulated in a per-connection buffer of up to
       * WS_HANDSHAKE_MAX bytes (browsers send 500-700 byte requests,
       * more than cli_buffer holds) and the handshake runs once the
       * blank line arrives, however many reads that takes.
       */

      /* The sniff step above may have parked up to 3 bytes in
       * cli_buffer; they are the start of the request.  Too short to
       * complete anything, so the result is not interesting. */
      if (cli_count(cptr) > 0) {
        (void)websocket_handshake_feed(cptr, cli_buffer(cptr), cli_count(cptr),
                                       &consumed);
        cli_count(cptr) = 0;
      }

      result = websocket_handshake_feed(cptr, readbuf, length, &consumed);
      if (result == 0) {
        /* Need more data */
        return 1;
      } else if (result == WS_HANDSHAKE_TOOBIG) {
        return exit_client(cptr, cptr, &me, "WebSocket handshake too large");
      } else if (result < 0) {
        /* Handshake failed */
        return exit_client(cptr, cptr, &me, "WebSocket handshake failed");
      }
      /* Handshake succeeded - unblock sends */
      Debug((DEBUG_DEBUG, "WebSocket handshake completed successfully"));
      ClrFlag(cptr, FLAG_BLOCKED);  /* Allow queued messages to be sent */
      /* Trigger send of queued data */
      send_queued(cptr);
      /* Anything after the request in this read is already WebSocket
       * frame data: move it to the front of readbuf for the decoder
       * below instead of dropping it. */
      length -= consumed;
      if (length <= 0)
        return 1;
      memmove(readbuf, readbuf + consumed, length);
    }

    /*
     * For WebSocket clients, decode frames before queuing.
     * WebSocket frames wrap the IRC protocol data.
     * Supports RFC 6455 fragmentation and partial frame buffering.
     */
    if (length > 0 && IsWebSocket(cptr)) {
      /* Decode buffer.  The decoder rejects any payload >= the buffer
       * size, so this must be larger than WS_MAX_PAYLOAD (the largest
       * frame it accepts) plus the '\n' appended below.  Static rather
       * than stack: 16 KB is too much stack, and read_packet() is not
       * reentrant anyway (readbuf is static too). */
      static char ws_payload[WS_MAX_PAYLOAD + 2];
      int ws_len = 0, opcode = 0, consumed, is_fin = 0, ret;
      unsigned char *ws_data;
      int ws_remaining;
      int copy_len;
      const char *src = readbuf;
      int src_len = length;

      Debug((DEBUG_DEBUG, "WebSocket receive: length=%d, IsWebSocket=%d", length, IsWebSocket(cptr)));

      /*
       * All input goes through the per-connection frame buffer, which
       * holds exactly one maximum-size frame (WS_MAX_FRAME).  readbuf
       * (SERVER_TCP_WINDOW) can be much larger than that, so the loop
       * below tops the frame buffer up from readbuf whenever it holds
       * no complete frame, decodes what it can, and repeats until the
       * read is drained.  A frame split across reads is thus reassembled
       * whatever its size, and bytes after a completed frame are never
       * dropped.
       */
      ws_data = cli_ws_frame_buf(cptr);
      ws_remaining = cli_ws_frame_len(cptr);

      while (ws_remaining > 0 || src_len > 0) {
        consumed = 0;
        if (ws_remaining > 0) {
          consumed = websocket_decode_frame(ws_data, ws_remaining,
                                            ws_payload, sizeof(ws_payload),
                                            &ws_len, &opcode, &is_fin);
          Debug((DEBUG_DEBUG, "WebSocket decode: consumed=%d, ws_len=%d, opcode=%d, is_fin=%d, remaining=%d",
                 consumed, ws_len, opcode, is_fin, ws_remaining));
        }
        if (consumed == 0) {
          /* Incomplete frame (or empty buffer): pull in more of the read */
          if (src_len <= 0) {
            Debug((DEBUG_DEBUG, "WebSocket: Incomplete frame, saving %d bytes", ws_remaining));
            break;  /* tail is saved after the loop */
          }
          if (ws_remaining > 0 && ws_data != cli_ws_frame_buf(cptr))
            memmove(cli_ws_frame_buf(cptr), ws_data, ws_remaining);
          ws_data = cli_ws_frame_buf(cptr);
          copy_len = (int)sizeof(cli_ws_frame_buf(cptr)) - ws_remaining;
          if (copy_len <= 0) {
            /* Buffer full and still no complete frame.  Cannot happen for
             * a frame the decoder accepts (WS_MAX_FRAME covers the largest
             * header plus WS_MAX_PAYLOAD), so treat it as a protocol error
             * rather than spin. */
            websocket_set_close(cptr, 1002, "Protocol error");
            return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket frame error");
          }
          if (copy_len > src_len)
            copy_len = src_len;
          memcpy(cli_ws_frame_buf(cptr) + ws_remaining, src, copy_len);
          ws_remaining += copy_len;
          src += copy_len;
          src_len -= copy_len;
          continue;
        } else if (consumed == WS_DECODE_TOOBIG) {
          /* Over WS_MAX_PAYLOAD: the Close tells the client why */
          websocket_set_close(cptr, 1009, "Message too big");
          return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket message too big");
        } else if (consumed < 0) {
          /* A protocol error (RFC 6455: RSV bits, a reserved opcode, an
           * unmasked frame, a control frame over 125 bytes or without
           * FIN): it is dropped with Close 1002 */
          Debug((DEBUG_DEBUG, "WebSocket: Frame error (consumed=%d)", consumed));
          websocket_set_close(cptr, 1002, "Protocol error");
          return exit_client_fault(cptr, BOUNCE_FORCED_WEBSOCKET, "WebSocket frame error");
        }

        Debug((DEBUG_DEBUG, "WebSocket frame payload: '%.50s'", ws_payload));

        /* Frames that put nothing on the recvQ never meet fakelag, so a
         * 6-byte PING (or an empty TEXT frame) cost a decode iteration,
         * and for PING a TLS record and a syscall, unbounded.  They are
         * metered on their own clock (see WS_CONTROL_FLOOD_CEIL).  CLOSE
         * ends the connection; an empty FIN continuation completes a
         * fragmented message, so both stay free. */
        if ((opcode >= WS_OPCODE_CLOSE && opcode != WS_OPCODE_CLOSE)
            || (opcode < WS_OPCODE_CLOSE && ws_len == 0
                && !(opcode == WS_OPCODE_CONTINUATION && is_fin))) {
          if (cli_ws_ctl_since(cptr) < CurrentTime)
            cli_ws_ctl_since(cptr) = CurrentTime;
          cli_ws_ctl_since(cptr) += WS_CONTROL_FLOOD_CHARGE;
          if (cli_ws_ctl_since(cptr) - CurrentTime > WS_CONTROL_FLOOD_CEIL) {
            websocket_set_close(cptr, 1008, "Excess Flood");
            return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, "Excess Flood");
          }
        }

        /* Handle control frames (always complete, can be interleaved) */
        if (opcode >= WS_OPCODE_CLOSE) {
          if (!websocket_handle_control(cptr, opcode, ws_payload, ws_len)) {
            /* Close frame received.  A WS CLOSE is transport teardown --
             * the WebSocket-layer FIN -- so it goes through the bouncer's
             * disconnect rule exactly like the dead-link path below does
             * for a TCP drop, and a QUIT does: a live device of the
             * session takes over, else the session holds or (hold off)
             * ends.  Without this, a clean WS close destroyed a
             * persistent session an unclean drop would have kept. */
            if (IsUser(cptr) && !IsBouncerAlias(cptr)
                && bounce_promote_or_hold(cptr, "WebSocket closed") == 0)
              return CPTR_KILLED; /* held: ghost owns the socket now */
            /* Promoted here (channels already left), or nothing to keep */
            return exit_client(cptr, cptr, &me, "WebSocket closed");
          }
        }
        /* Handle continuation frame (part of fragmented message) */
        else if (opcode == WS_OPCODE_CONTINUATION) {
          if ((ret = ws_frag_feed(cptr, opcode, is_fin, ws_payload, ws_len)) != 1)
            return ret;
        }
        /* Handle data frames (TEXT or BINARY) */
        else if (opcode == WS_OPCODE_TEXT || opcode == WS_OPCODE_BINARY) {
          /* Autodetect mode from the first incoming frame.  Text is the
           * default (set at handshake), so only a BINARY first frame
           * changes anything -- switch this client to binary. */
          if (IsWSAutodetect(cptr)) {
            if (opcode == WS_OPCODE_BINARY)
              ClearWSText(cptr);
            /* TEXT: leave the default text flag set */
            ClearWSAutodetect(cptr);
            Debug((DEBUG_DEBUG, "WebSocket: Autodetected mode from opcode %d, text=%d",
                   opcode, IsWSText(cptr)));
          }
          if (!is_fin || cli_ws_frag_opcode(cptr) != 0) {
            /* A first fragment starts the reassembly buffer.  A data
             * frame while a fragmented message is in progress goes there
             * too, and is refused (RFC 6455 §5.4). */
            if ((ret = ws_frag_feed(cptr, opcode, is_fin, ws_payload, ws_len)) != 1)
              return ret;
          } else {
            /* Complete frame - deliver immediately */
            if (ws_len > 0) {
              /* RFC 6455 Section 8.1: text frames must be valid UTF-8.
               * Sanitize invalid sequences to U+FFFD. */
              if (opcode == WS_OPCODE_TEXT) {
                ws_payload[ws_len] = '\0';
                /* The whole payload: a U+0000 in it is a character, and
                 * a check of the C string stopped there. */
                if (!string_is_valid_utf8_len(ws_payload, ws_len)) {
                  /* string_sanitize_utf8() reads the C string too: it
                   * returns the length up to the first NUL, or -1 when
                   * nothing before it needed a change.  What follows the
                   * NUL it never saw, so it is not delivered (the parser
                   * ends the line at a NUL anyway). */
                  int new_len = string_sanitize_utf8(ws_payload);
                  ws_len = new_len >= 0 ? new_len : (int)strlen(ws_payload);
                }
              }
              if ((ret = ws_deliver(cptr, ws_payload, ws_len)) != 1)
                return ret;
            }
          }
        }

        ws_data += consumed;
        ws_remaining -= consumed;
      }

      /* Keep any partial frame at the front of the buffer for the next read */
      if (ws_remaining > 0 && ws_data != cli_ws_frame_buf(cptr))
        memmove(cli_ws_frame_buf(cptr), ws_data, ws_remaining);
      cli_ws_frame_len(cptr) = ws_remaining;
      length = 0; /* Data processed via WebSocket path */
    }

    /*
     * Before we even think of parsing what we just read, stick
     * it on the end of the receive queue and do it when its
     * turn comes around.
     */
    if (length > 0 && !IsServer(cptr) && !IsHandshake(cptr)) {
      /* A client's overlong line is cut down here and answered with
       * ERR_INPUTTOOLONG when parsed (recv_clip()); only a line that
       * never ends drops the client. */
      unsigned int kept = length;

      if (recv_clip(cptr, readbuf, &kept) != RECV_CLASSIFY_OK)
        return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, "Excess Flood: line too long");
      length = kept;
      if (length > 0 && dbuf_put(&(cli_recvQ(cptr)), readbuf, length) == 0)
        return exit_client_fault(cptr, BOUNCE_FORCED_BUFFER, "dbuf_put fail");
    } else if (length > 0) {
      int classify = recv_classify(cptr, readbuf, length);
      if (classify == RECV_CLASSIFY_TAG_OVERRUN)
        return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, "Excess Flood: tag region too large");
      if (classify == RECV_CLASSIFY_MSG_OVERRUN)
        return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, "Excess Flood: message region too large");
      if (dbuf_put(&(cli_recvQ(cptr)), readbuf, length) == 0)
        return exit_client_fault(cptr, BOUNCE_FORCED_BUFFER, "dbuf_put fail");
    }

    /*
     * Sustained-flood check.  Per-line per-class caps are enforced by
     * recv_classify above; this guards against pipelined-message
     * saturation where each individual line is well-formed but the
     * client never drains.  The +FULL_MSG_SIZE allowance is one
     * max-legal in-flight line — the recvQ may legitimately hold a
     * single large IRCv3 message (e.g. SASL OAUTHBEARER, a big-tag
     * PRIVMSG) at this point because the parse loop below runs AFTER
     * this check.  No per-CAP arithmetic: every client gets the same
     * one-message-worth of headroom regardless of which caps are
     * active.  A connection whose input is held (input_held()) may queue
     * twice that while held and for at most INPUT_HOLD_GRACE seconds after
     * its release (recvq_normal()).  The one other allowance is room for
     * ONE client batch while one is in flight (batch_room()): a batch can
     * be several times this size on the wire and waits here like any line
     * when the client is lagged, or arrives in one read.  Over the cap with
     * none in flight, one scan of the queue looks for a batch's waiting
     * opening (batch_opener_waits()); found, its room counts and the check
     * is made again; not found, the client is dropped as before.
     */
    {
      unsigned int cap = recvq_cap(cptr);

      if (DBufLength(&(cli_recvQ(cptr))) > cap && batch_opener_waits(cptr))
        cap = recvq_cap(cptr);
      if (DBufLength(&(cli_recvQ(cptr))) > cap)
        return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, "Excess Flood");
    }

    /* A held connection's lines wait (input_held()): the process timer
     * below comes back for them, and client_input_wake() at once when the
     * hold ends.  So do the lines after a command whose answer is computed
     * off the main thread (input_awaits_answer()), until
     * client_input_resume(). */
    while (DBufLength(&(cli_recvQ(cptr))) && !NoNewLine(cptr) &&
           !input_awaits_answer(cptr) && !input_held(cptr) &&
           (IsTrusted(cptr) || cli_since(cptr) - CurrentTime < 10))
    {
      dolen = dbuf_getmsg(&(cli_recvQ(cptr)), cli_buffer(cptr), FULL_MSG_SIZE);
      /* The parser takes a batch's opening line: the opening remembered
       * waiting (batch_opener_waits()) is no longer waiting -- whatever
       * becomes of the line (an opened batch, a refused opening and its
       * tail, a line cut too long), batch_room() now goes by that. */
      if (dolen && cli_batch_wait(cptr)
          && batch_meter_opener_kind(cli_buffer(cptr), dolen))
        cli_batch_wait(cptr) = 0;
      /*
       * If a client sends a long message without CR/LF, dbuf_getmsg
       * returns 0.  Allow up to FULL_MSG_SIZE (IRCv3 tags + command).
       */
      if (dolen == 0)
      {
        if (DBufLength(&(cli_recvQ(cptr))) < (FULL_MSG_SIZE - 2))
          SetFlag(cptr, FLAG_NONL);
        else
        {
          /* Exceeds IRCv3 maximum message size — drop and warn */
          DBufClear(&(cli_recvQ(cptr)));
          cli_batch_wait(cptr) = 0;
          send_reply(cptr, ERR_INPUTTOOLONG);
        }
      }
      else {
        /* The room of a batch in flight (batch_room()) holds that batch,
         * not ordinary lines queued under it: a line taken while a batch
         * was in flight (batch_in_flight(): open, or its tail live) that
         * is ordinary -- not the batch's own line, not a dead line, not a
         * BATCH command, as the parser finds it -- with more than the
         * queue's normal size still behind it is an excess flood, exited
         * exactly as the check above exits one
         * (batch_meter_line_floods()).  The line is handled first: whether
         * it is ordinary is the parser's finding.
         * The client is gone either way. */
        int in_flight = batch_in_flight(cptr);
        unsigned int behind = DBufLength(&(cli_recvQ(cptr)));
        unsigned int normal = in_flight ? recvq_normal(cptr) : 0;

        if (client_dopacket(cptr, dolen) == CPTR_KILLED)
          return CPTR_KILLED;
        if (in_flight && cli_fd(cptr) >= 0 && !IsDead(cptr)
            && batch_meter_line_floods(in_flight, cli_line_own(cptr),
                                       cli_line_dead(cptr),
                                       cli_line_batch_cmd(cptr),
                                       behind, normal)) {
          return exit_client_fault(cptr, BOUNCE_FORCED_FLOOD, "Excess Flood");
        }
      }
      /*
       * If it has become registered as a Server
       * then skip the per-message parsing below.
       */
      if (IsHandshake(cptr) || IsServer(cptr))
      {
        while (-1)
        {
          dolen = dbuf_get(&(cli_recvQ(cptr)), readbuf, sizeof(readbuf));
          if (dolen <= 0)
            return 1;
          else if (dolen == 0)
          {
            if (DBufLength(&(cli_recvQ(cptr))) < 510)
              SetFlag(cptr, FLAG_NONL);
            else
              DBufClear(&(cli_recvQ(cptr)));
          }
          else if ((IsServer(cptr) &&
                    server_dopacket(cptr, readbuf, dolen) == CPTR_KILLED) ||
                   (!IsServer(cptr) &&
                    connect_dopacket(cptr, readbuf, dolen) == CPTR_KILLED))
            return CPTR_KILLED;
        }
      }
    }

    /* If there's still data to process, wait 2 seconds first */
    if (DBufLength(&(cli_recvQ(cptr))) && !NoNewLine(cptr) &&
	!t_onqueue(&(cli_proc(cptr))))
    {
      Debug((DEBUG_LIST, "Adding client process timer for %C", cptr));
      cli_freeflag(cptr) |= FREEFLAG_TIMER;
      timer_add(&(cli_proc(cptr)), client_timer_callback, cli_connect(cptr),
		TT_RELATIVE, 2);
    }
  }
  return 1;
}

/** Start a connection to another server.
 * @param aconf Connect block data for target server.
 * @param by Client who requested the connection (if any).
 * @return Non-zero on success; zero on failure.
 */
int connect_server(struct ConfItem* aconf, struct Client* by)
{
  struct Client*   cptr = 0;
  assert(0 != aconf);

  if (aconf->dns_pending) {
    sendto_opmask_butone(0, SNO_OLDSNO, "Server %s connect DNS pending",
                         aconf->name);
    return 0;
  }
  Debug((DEBUG_NOTICE, "Connect to %s[@%s]", aconf->name,
         ircd_ntoa(&aconf->address.addr)));

  if ((cptr = FindClient(aconf->name))) {
    if (IsServer(cptr) || IsMe(cptr)) {
      sendto_opmask_butone(0, SNO_OLDSNO, "Server %s already present from %s", 
                           aconf->name, cli_name(cli_from(cptr)));
      if (by && IsUser(by) && !MyUser(by)) {
        sendcmdto_one(&me, CMD_NOTICE, by, "%C :Server %s already present "
                      "from %s", by, aconf->name, cli_name(cli_from(cptr)));
      }
      return 0;
    }
    else if (IsHandshake(cptr) || IsConnecting(cptr)) {
      if (by && IsUser(by)) {
        sendcmdto_one(&me, CMD_NOTICE, by, "%C :Connection to %s already in "
                      "progress", by, cli_name(cptr));
      }
      return 0;
    }
  }
  /*
   * If we don't know the IP# for this host and it is a hostname and
   * not a ip# string, then try and find the appropriate host record.
   */
  if (!irc_in_addr_valid(&aconf->address.addr)
      && !ircd_aton(&aconf->address.addr, aconf->host)) {
    char buf[HOSTLEN + 1];

    host_from_uh(buf, aconf->host, HOSTLEN);
    gethost_byname(buf, connect_dns_callback, aconf);
    aconf->dns_pending = 1;
    return 0;
  }
  cptr = make_client(NULL, STAT_UNKNOWN_SERVER);

  /*
   * Copy these in so we have something for error detection.
   */
  ircd_strncpy(cli_name(cptr), aconf->name, HOSTLEN + 1);
  ircd_strncpy(cli_sockhost(cptr), aconf->host, HOSTLEN + 1);

  /*
   * Attach config entries to client here rather than in
   * completed_connection. This to avoid null pointer references
   */
  attach_confs_byhost(cptr, aconf->host, CONF_SERVER);

  if (!find_conf_byhost(cli_confs(cptr), aconf->host, CONF_SERVER)) {
    sendto_opmask_butone(0, SNO_OLDSNO, "Host %s is not enabled for "
                         "connecting: no Connect block", aconf->name);
    if (by && IsUser(by) && !MyUser(by)) {
      sendcmdto_one(&me, CMD_NOTICE, by, "%C :Connect to host %s failed: no "
                    "Connect block", by, aconf->name);
    }
    det_confs_butmask(cptr, 0);
    free_client(cptr);
    return 0;
  }
  /*
   * attempt to connect to the server in the conf line
   */
  if (!connect_inet(aconf, cptr)) {
    if (by && IsUser(by) && !MyUser(by)) {
      sendcmdto_one(&me, CMD_NOTICE, by, "%C :Couldn't connect to %s", by,
                    cli_name(cptr));
    }
    det_confs_butmask(cptr, 0);
    free_client(cptr);
    return 0;
  }
  /*
   * NOTE: if we're here we have a valid C:Line and the client should
   * have started the connection and stored the remote address/port and
   * ip address name in itself
   *
   * The socket has been connected or connect is in progress.
   */
  make_server(cptr);
  if (by && IsUser(by)) {
    ircd_snprintf(0, cli_serv(cptr)->by, sizeof(cli_serv(cptr)->by), "%s%s",
		  NumNick(by));
    assert(0 == cli_serv(cptr)->user);
    cli_serv(cptr)->user = cli_user(by);
    cli_user(by)->refcnt++;
  }
  else {
    *(cli_serv(cptr))->by = '\0';
    /* strcpy(cptr->serv->by, "Auto"); */
  }
  cli_serv(cptr)->up = &me;
  SetConnecting(cptr);

  if (cli_fd(cptr) > HighestFd)
    HighestFd = cli_fd(cptr);

  LocalClientArray[cli_fd(cptr)] = cptr;

  Count_newunknown(UserStats);
  /* Actually we lie, the connect hasn't succeeded yet, but we have a valid
   * cptr, so we register it now.
   * Maybe these two calls should be merged.
   */
  add_client_to_list(cptr);
  hAddClient(cptr);
/*    nextping = CurrentTime; */

  return (s_state(&cli_socket(cptr)) == SS_CONNECTED) ?
    completed_connection(cptr) : 1;
}

/** Find the real hostname for the host running the server (or one which
 * matches the server's name) and its primary IP#.  Hostname is stored
 * in the client structure passed as a pointer.
 */
void init_server_identity(void)
{
  const struct LocalConf* conf = conf_get_local();
  assert(0 != conf);

  ircd_strncpy(cli_name(&me), conf->name, HOSTLEN + 1);
  SetYXXServerName(&me, conf->numeric);
}

/** Process events on a client socket.
 * @param ev Socket event structure that has a struct Connection as
 *   its associated data.
 */
void client_sock_callback(struct Event* ev)
{
  struct Client* cptr;
  struct Connection* con;
  char *fmt = "%s";
  const char *fallback = 0;

  assert(0 != ev_socket(ev));

  /* For ET_DESTROY, atomically claim s_data to handle multiple queued events.
   * When a socket goes through delete/add cycles (e.g., bouncer revival),
   * stale ET_DESTROY events may be pending.  By atomically swapping s_data
   * to NULL, only the FIRST ET_DESTROY processes the connection; subsequent
   * events see NULL and return early.  This prevents double-free. */
  if (ev_type(ev) == ET_DESTROY) {
    con = (struct Connection*) s_data(ev_socket(ev));
    s_data(ev_socket(ev)) = NULL;  /* Claim it - subsequent events see NULL */
    if (!con) {
      /* Still need to release a socket that still owns its fd even if the
       * connection was already claimed: the SSL first (its close_notify
       * needs the open fd; ssl_free sends none once s_fd is -1), then the
       * one close. */
#ifdef USE_SSL
      ssl_free(ev_socket(ev));
#endif
      if (s_fd(ev_socket(ev)) >= 0) {
        close(s_fd(ev_socket(ev)));
        s_fd(ev_socket(ev)) = -1;
      }
      return;  /* Already claimed by earlier event or intentionally NULL */
    }
  } else {
    con = (struct Connection*) s_data(ev_socket(ev));
    if (!con) {
      /* Non-destroy event with NULL s_data is a bug */
      assert(0 && "client_sock_callback: s_data is NULL for non-destroy event");
      return;
    }
  }

  assert(0 != con_client(con) || ev_type(ev) == ET_DESTROY);

  cptr = con_client(con);

  assert(0 == cptr || con == cli_connect(cptr));

  switch (ev_type(ev)) {
  case ET_DESTROY:
    con_freeflag(con) &= ~FREEFLAG_SOCKET;

#ifdef USE_SSL
    /* Free SSL BEFORE potentially freeing the Connection, because the
     * Socket struct is embedded inside Connection.  Reversing the order
     * would read/write freed memory (use-after-free).  And before the
     * close below: its close_notify goes to the fd while it is still
     * open.  A socket close_connection() released has no fd (s_fd -1) and
     * no SSL by now; ssl_free never writes once s_fd is -1. */
    ssl_free(ev_socket(ev));
#endif /* USE_SSL */

    /* A socket that still owns its fd (s_fd >= 0: freed without
     * close_connection(), e.g. a local alias's direct free) is closed
     * here, once.  close_connection() and the bouncer revive hand the
     * socket over with s_fd -1 (socket_del_keepfd), and closed or moved
     * the fd themselves. */
    if (s_fd(ev_socket(ev)) >= 0) {
      close(s_fd(ev_socket(ev)));
      s_fd(ev_socket(ev)) = -1;
    }

    if (!con_freeflag(con) && !cptr)
      free_connection(con);
    break;

  case ET_CONNECT: /* socket connection completed */
    if (!completed_connection(cptr) || IsDead(cptr))
      fallback = dead_reason(cptr, "Connection failed");
    break;

  case ET_ERROR: /* an error occurred */
    fallback = dead_reason(cptr, "Socket error");
    cli_error(cptr) = ev_data(ev);
    /* If the OS told us we have a bad file descriptor, we should
     * record that for future reference.
     */
    if (cli_error(cptr) == EBADF) {
      /* F-DS1: deregister from LocalClientArray BEFORE dropping the fd
       * index.  The array is fd-indexed and close_connection() gates its
       * slot-clear on cli_fd >= 0, so once cli_fd is -1 the slot can never
       * be recovered — the client is later pooled (cli_connect == NULL)
       * yet still registered here, and every LocalClientArray walk
       * (the send.c WALL_ broadcast/desynch loops) then derefs
       * NULL->con_client and crashes.  Same clear-then-null idiom as
       * close_connection() and bounce_revive(). */
      if (-1 < cli_fd(cptr))
        LocalClientArray[cli_fd(cptr)] = 0;
      cli_fd(cptr) = -1;
    }
    if (s_state(&(con_socket(con))) == SS_CONNECTING) {
      completed_connection(cptr);
      /* for some reason, the os_get_sockerr() in completed_connect()
       * can return 0 even when ev_data(ev) indicates a real error, so
       * re-assign the client error here.
       */
      cli_error(cptr) = ev_data(ev);
      break;
    }
    /*FALLTHROUGH*/
  case ET_EOF: /* end of file on socket */
    Debug((DEBUG_ERROR, "READ ERROR: fd = %d %d", cli_fd(cptr),
	   cli_error(cptr)));
    SetFlag(cptr, FLAG_DEADSOCKET);
    if ((IsServer(cptr) || IsHandshake(cptr)) && cli_error(cptr) == 0) {
      exit_client_msg(cptr, cptr, &me, "Server %s closed the connection (%s)",
		      cli_name(cptr), cli_serv(cptr)->last_error_msg);
      return;
    } else {
      fmt = "Read error: %s";
      fallback = "EOF from client";
    }
#ifdef USE_SSL
    ssl_abort(cptr);
#endif
    break;

  case ET_WRITE: /* socket is writable */
#ifdef USE_SSL
    if (IsSSLNeedAccept(cptr)) {
      int r = ssl_accept(cptr);
      if (r == 1) {
        /* Still in progress: wait for what OpenSSL needs.  This drops
         * the writable interest an auth notice may have armed, so an
         * idle socket (no ClientHello yet) does not spin the loop. */
        ssl_handshake_events(cptr);
        break;
      } else if (r == 0) {
        SetFlag(cptr, FLAG_DEADSOCKET);
        fmt = "SSL Write error: %s";
        fallback = "SSL_accept failed";
        ssl_abort(cptr);
        break;
      }
    }
    if (s_state(&(con_socket(con))) == SS_CONNECTING || IsSSLNeedConnect(cptr)) {
      if (!completed_connection(cptr)) {
        fallback = dead_reason(cptr, "Connection failed");
        break;
      }
      if (IsSSLNeedConnect(cptr))
        break;   /* still handshaking: nothing to write yet */
    }
#endif
    ClrFlag(cptr, FLAG_BLOCKED);
    if (cli_replay(cptr) && MsgQLength(&(cli_sendQ(cptr))) < 2048)
      replay_continue(cptr);
    if (cli_listing(cptr) && MsgQLength(&(cli_sendQ(cptr))) < 2048)
      list_next_channels(cptr);
    Debug((DEBUG_SEND, "Sending queued data to %C", cptr));
    send_queued(cptr);
    break;

  case ET_READ: /* socket is readable */
    if (!IsDead(cptr)) {
#ifdef USE_SSL
      if (IsSSLNeedAccept(cptr)) {
        int r = ssl_accept(cptr);
        if (r == 1) {
          /* Usually the ClientHello was just consumed and the server
           * flight written; when only part of it fit the socket buffer
           * this arms the writable interest that finishes it. */
          ssl_handshake_events(cptr);
          break;
        } else if (r == 0) {
          SetFlag(cptr, FLAG_DEADSOCKET);
          fmt = "SSL Read error: %s";
          fallback = "SSL_accept failed";
          ssl_abort(cptr);
          break;
        }
        /* Handshake done: whatever was queued meanwhile (the auth
         * notices) needs the writable interest the handshake did not. */
        update_write(cptr);
      }
      if (s_state(&(con_socket(con))) == SS_CONNECTING || IsSSLNeedConnect(cptr)) {
        if (!completed_connection(cptr)) {
          fallback = dead_reason(cptr, "Connection failed");
          break;
        }
        if (IsSSLNeedConnect(cptr))
          break;   /* still handshaking: nothing to read as data yet */
      }
#endif
      Debug((DEBUG_DEBUG, "Reading data from %C", cptr));
      if (read_packet(cptr, 1) == 0) /* error while reading packet */
        fallback = "EOF from client";
    }
    break;

  default:
    assert(0 && "Unrecognized socket event in client_sock_callback()");
    break;
  }

  assert(0 == cptr || 0 == cli_connect(cptr) || con == cli_connect(cptr));

  if (fallback) {
    const char* msg = (cli_error(cptr)) ? strerror(cli_error(cptr)) : fallback;
    msg = (cli_sslerror(cptr)) ? cli_sslerror(cptr) : msg;
    if (!msg)
      msg = "Unknown error";

    /* Re-entrancy guard.  Nefarious's event model is synchronous
     * (event_add == event_execute).  If we got here via an ET_ERROR
     * synthesised from inside engine_set_events on epoll_ctl failure —
     * which can happen when send_buffer → update_write → socket_events
     * tries to MOD a dead fd — then the outer frame is already inside
     * exit_client (FLAG_CLOSING is set there).  A recursive
     * exit_client_msg here would run remove_client_from_list, zero
     * cli_connect, and return into the outer send_buffer mid-line,
     * which then NULL-derefs at `++cli_sendM(to)`.  Let the outer
     * frame finish the teardown; we've already marked DEADSOCKET.
     * First, before the bouncer is asked: the client is already on its
     * way out, and its exit decided what happens to its session (a
     * promote or hold here would act on a client being exited). */
    if (HasFlag(cptr, FLAG_CLOSING))
      return;

    /* Bouncer alias: skip hold logic — just clean up.
     * exit_client_msg() → exit_client() sends BX X to other servers. */
    if (IsUser(cptr) && IsBouncerAlias(cptr)) {
      exit_client_msg(cptr, cptr, &me, fmt, msg);
      return;
    }

    /* If client is already in bouncer HOLD (e.g., QUIT handler ran hold
     * before EOF arrived), don't exit — the ghost is already set up. */
    if (IsUser(cptr) && IsBouncerHold(cptr))
      return;

    /* A session primary: an EOF or a read error goes through the
     * bouncer's disconnect rule as a QUIT does (bounce_promote_or_hold).
     * A live device of the session takes over: one on this server at
     * once (its state here is the truth, so the BX P cannot cross its own
     * BX X), one on another server after a hold, at the next tick: a BX X
     * for it this server has already read is seen first, one still on the
     * wire can cross the BX P (narrowed, not closed).  With no device the
     * session holds, or with hold off ends.  Cooperative roaming (user alive on
     * both ends) uses the BX C session move instead. */
    {
      /* The exit's own comment ("Read error: ..."): a hold keeps it, and
       * a hold that ends with nothing to take over leaves with it. */
      char reason[1024];

      ircd_snprintf(0, reason, sizeof(reason), fmt, msg);
      if (IsUser(cptr) && bounce_promote_or_hold(cptr, reason) == 0)
        return; /* held: the ghost keeps its channels, no QUIT */
      /* Promoted here (channels already left), or nothing to keep */
      exit_client(cptr, cptr, &me, reason);
    }
  }
}

/** Process a timer on client socket.
 * @param ev Timer event that has a struct Connection as its
 * associated data.
 */
static void client_timer_callback(struct Event* ev)
{
  struct Client* cptr;
  struct Connection* con;

  assert(0 != ev_timer(ev));
  assert(0 != t_data(ev_timer(ev)));
  assert(ET_DESTROY == ev_type(ev) || ET_EXPIRE == ev_type(ev));

  con = (struct Connection*) t_data(ev_timer(ev));

  assert(0 != con_client(con) || ev_type(ev) == ET_DESTROY);

  cptr = con_client(con);

  assert(0 == cptr || con == cli_connect(cptr));

  if (ev_type(ev)== ET_DESTROY) {
    con_freeflag(con) &= ~FREEFLAG_TIMER; /* timer has expired... */

    if (!con_freeflag(con) && !cptr)
      free_connection(con); /* client is being destroyed */
  } else {
    Debug((DEBUG_LIST, "Client process timer for %C expired; processing",
	   cptr));
    read_packet(cptr, 0); /* read_packet will re-add timer if needed */
  }

  assert(0 == cptr || 0 == cli_connect(cptr) || con == cli_connect(cptr));
}
