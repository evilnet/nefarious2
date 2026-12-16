/*
 * webhook_listener.c - Keycloak webhook HTTP server
 *
 * Generic TCP listener with HTTP/1.1 parsing, secret validation,
 * async event queue, and JSON event parsing.
 *
 * Uses POSIX socket API for the listener (curl has no server mode),
 * but all fd monitoring and timers go through kc_event_ops.
 */

#include <kc/kc.h>
#include "webhook_listener.h"

#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/crypto.h>   /* CRYPTO_memcmp - constant-time secret compare */

/* ===================================================================
 * Defaults
 * =================================================================== */

#define DEFAULT_MAX_REQUEST_SIZE  65536
#define DEFAULT_MAX_CONNECTIONS   16
#define DEFAULT_QUEUE_MAX         1000
#define DEFAULT_BATCH_SIZE        10
#define CONN_TIMEOUT_MS           10000  /* 10s slow-client timeout */

/* ===================================================================
 * Static state
 * =================================================================== */

/* Configuration (copied at init) */
static int         cfg_port = 0;
static char       *cfg_bind_address = NULL;
static char       *cfg_secret = NULL;
static char       *cfg_path = NULL;
static size_t      cfg_max_request_size = DEFAULT_MAX_REQUEST_SIZE;
static int         cfg_max_connections = DEFAULT_MAX_CONNECTIONS;
static int         cfg_queue_max = DEFAULT_QUEUE_MAX;
static int         cfg_batch_size = DEFAULT_BATCH_SIZE;
#define DEFAULT_SIGNATURE_WINDOW 300
static int         cfg_signature_window = DEFAULT_SIGNATURE_WINDOW;
static int         cfg_legacy_secret = 0;
static char       *cfg_realm_name = NULL;
static void      (*cfg_on_reject)(const char *, const char *, void *) = NULL;
static void       *cfg_reject_data = NULL;
static int       (*cfg_acts_on)(const struct kc_webhook_event *, void *) = NULL;
static void       *cfg_acts_on_data = NULL;
/* The ids of accepted events.  Set up once, on the first init, and never
 * emptied by a later one: a rehash that re-creates the listener must not
 * forget an id whose signature is still fresh. */
static struct kc_replay_ring replay_ring;
static int         replay_ring_ready = 0;
/* How long the ring keeps an id: by the widest signature window configured
 * since it was set up, never a narrower later one -- an id let go under a
 * window a rehash then widened would let its delivery play back.  And the
 * oldest signature time the ring is complete for: a widening rehash cannot
 * bring back ids the narrower window already let go, so a delivery signed
 * before the ring's memory of that time began is refused (0: none). */
static int         replay_window = 0;
static long long   replay_floor = 0;

/* Listener */
static int         listener_fd = -1;
static char        bound_address[INET6_ADDRSTRLEN] = "";   /* numeric; "" while closed */

/* Callback */
static kc_webhook_event_cb  event_callback = NULL;
static void                *event_cb_data = NULL;

/* Statistics */
static struct kc_webhook_stats stats;

/* Active connections */
static int active_connections = 0;

/* ===================================================================
 * HTTP connection state
 * =================================================================== */

struct wh_conn {
    int         fd;
    char       *buffer;
    size_t      buf_size;
    size_t      buf_used;
    int         headers_complete;
    size_t      content_length;
    int         content_length_seen;  /* a Content-Length header was read */
    char        method[16];
    char        path[256];
    char        secret_header[256];   /* X-Webhook-Secret or Authorization value */
    char        signature_header[192]; /* X-Webhook-Signature value */
    char        peer[64];             /* Peer address, for logs and the reject callback */
    void       *timeout_handle;       /* Slow-client timeout timer */
};

/* ===================================================================
 * Event queue
 * =================================================================== */

struct wh_queued_event {
    char   *payload;
    size_t  payload_len;
    struct wh_queued_event *next;
};

static struct wh_queued_event *queue_head = NULL;
static struct wh_queued_event *queue_tail = NULL;
static unsigned int queue_size = 0;
static void *queue_timer = NULL;

/* ===================================================================
 * Forward declarations
 * =================================================================== */

static void listener_readable(int fd, int events, void *data);
static void conn_readable(int fd, int events, void *data);
static void conn_timeout(void *data);
static void conn_close(struct wh_conn *conn);
static int  parse_http_headers(struct wh_conn *conn);
static int process_request(struct wh_conn *conn, const char **msg);
static void send_response(int fd, int status, const char *message);
static int  queue_event(const char *payload, size_t len);
static void process_queue(void *data);
static void dispatch_event(const char *payload, size_t payload_len);
static void event_read(json_t *root, struct kc_webhook_event *out);

/* ===================================================================
 * Utility: enum parsers
 * =================================================================== */

enum kc_webhook_resource_type
kc_webhook_parse_resource_type(const char *str)
{
    if (!str) return KC_WH_RESOURCE_UNKNOWN;
    if (strcmp(str, "USER") == 0) return KC_WH_RESOURCE_USER;
    if (strcmp(str, "CREDENTIAL") == 0) return KC_WH_RESOURCE_CREDENTIAL;
    if (strcmp(str, "GROUP_MEMBERSHIP") == 0) return KC_WH_RESOURCE_GROUP_MEMBERSHIP;
    if (strcmp(str, "GROUP") == 0) return KC_WH_RESOURCE_GROUP;
    if (strcmp(str, "USER_SESSION") == 0) return KC_WH_RESOURCE_USER_SESSION;
    if (strcmp(str, "ADMIN_EVENT") == 0) return KC_WH_RESOURCE_ADMIN_EVENT;
    return KC_WH_RESOURCE_UNKNOWN;
}

enum kc_webhook_operation_type
kc_webhook_parse_operation_type(const char *str)
{
    if (!str) return KC_WH_OP_UNKNOWN;
    if (strcmp(str, "CREATE") == 0) return KC_WH_OP_CREATE;
    if (strcmp(str, "UPDATE") == 0) return KC_WH_OP_UPDATE;
    if (strcmp(str, "DELETE") == 0) return KC_WH_OP_DELETE;
    if (strcmp(str, "ACTION") == 0) return KC_WH_OP_ACTION;
    return KC_WH_OP_UNKNOWN;
}

const char *
kc_webhook_extract_user_id(const char *path)
{
    if (!path) return NULL;
    if (strncmp(path, "users/", 6) != 0) return NULL;
    const char *uuid_start = path + 6;
    /* UUID is 36 chars (8-4-4-4-12) - validate minimally */
    if (strlen(uuid_start) < 36) return NULL;
    /* Check for slash or end after UUID */
    if (uuid_start[36] != '\0' && uuid_start[36] != '/') return NULL;
    return uuid_start;
}

/* ===================================================================
 * Public API
 * =================================================================== */

int
kc_webhook_init(const struct kc_webhook_config *config,
                kc_webhook_event_cb cb, void *cb_data)
{
    const struct kc_event_ops *ops;
    struct addrinfo hints, *ai, *ai_list;
    char port_str[16];
    char numeric[INET6_ADDRSTRLEN];
    int res, optval = 1;

    if (!config || !cb)
        return -1;

    ops = kc_get_event_ops();
    if (!ops) {
        kc_log_error("kc_webhook: kc_init() not called");
        return -1;
    }

    /* Apply config with defaults */
    cfg_port = config->port;
    if (cfg_port <= 0) {
        kc_log_debug("kc_webhook: disabled (port=0)");
        return 0;
    }

    free(cfg_bind_address);
    cfg_bind_address = config->bind_address ? strdup(config->bind_address) : NULL;

    free(cfg_secret);
    cfg_secret = config->secret ? strdup(config->secret) : NULL;

    if (!cfg_secret || !cfg_secret[0])
        kc_log_warning("kc_webhook: SECURITY - no webhook secret configured; "
                       "all incoming webhook events will be REJECTED. Set a "
                       "secret to enable the endpoint.");

    free(cfg_path);
    cfg_path = config->path ? strdup(config->path) : NULL;

    cfg_max_request_size = config->max_request_size > 0
        ? config->max_request_size : DEFAULT_MAX_REQUEST_SIZE;
    cfg_max_connections = config->max_connections > 0
        ? config->max_connections : DEFAULT_MAX_CONNECTIONS;
    cfg_queue_max = config->queue_max > 0
        ? config->queue_max : DEFAULT_QUEUE_MAX;
    cfg_batch_size = config->batch_size > 0
        ? config->batch_size : DEFAULT_BATCH_SIZE;
    cfg_signature_window = config->signature_window > 0
        ? config->signature_window : DEFAULT_SIGNATURE_WINDOW;
    cfg_legacy_secret = config->legacy_secret ? 1 : 0;
    free(cfg_realm_name);
    cfg_realm_name = (config->realm_name && config->realm_name[0]) ? strdup(config->realm_name) : NULL;
    cfg_on_reject = config->on_reject;
    cfg_reject_data = config->reject_data;
    cfg_acts_on = config->acts_on;
    cfg_acts_on_data = config->acts_on_data;
    if (!replay_ring_ready) {
        kc_replay_ring_init(&replay_ring);
        replay_ring_ready = 1;
        /* The ring starts empty: an id accepted before a restart is not in
         * it, so a copy signed before now could be one played back.  The
         * SPI signs each attempt afresh (its retries carry a new time), so
         * only captured deliveries are refused by this. */
        replay_floor = (long long)time(NULL);
    }
    if (cfg_signature_window > replay_window) {
        /* Ids older than twice the old window are already gone (the
         * ring's own retention, webhook_sig.c). */
        if (replay_window) {
            long long floor_t = (long long)time(NULL) - 2LL * replay_window;
            if (floor_t > replay_floor)
                replay_floor = floor_t;
        }
        replay_window = cfg_signature_window;
    }

    event_callback = cb;
    event_cb_data = cb_data;

    /* Close existing listener if any */
    if (listener_fd >= 0) {
        ops->socket_remove(listener_fd);
        close(listener_fd);
        listener_fd = -1;
    }
    bound_address[0] = '\0';

    /* Resolve address */
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_PASSIVE;
    /* A configured address of either family (::1 included); the wildcard,
     * with none configured, stays the IPv4 one it always was. */
    hints.ai_family = cfg_bind_address ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    snprintf(port_str, sizeof(port_str), "%d", cfg_port);
    res = getaddrinfo(cfg_bind_address, port_str, &hints, &ai_list);
    if (res) {
        kc_log_error("kc_webhook: getaddrinfo failed: %s", gai_strerror(res));
        return -1;
    }

    /* A host name can have an address of each family (localhost: ::1 and
     * 127.0.0.1), and the one socket binds one of them.  Its IPv4 address
     * is taken when it has one, as it was before an IPv6 address could be
     * configured, so a sender given 127.0.0.1 still reaches a listener on
     * "localhost"; only a name or a literal with no IPv4 address is bound
     * on IPv6.  The lines below print the address taken, not the name. */
    ai = ai_list;
    {
        struct addrinfo *p;

        for (p = ai_list; p; p = p->ai_next)
            if (p->ai_family == AF_INET) {
                ai = p;
                break;
            }
    }
    if (!(ai->ai_family == AF_INET6
          ? inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)ai->ai_addr)->sin6_addr,
                      numeric, sizeof(numeric))
          : ai->ai_family == AF_INET
          ? inet_ntop(AF_INET, &((const struct sockaddr_in *)ai->ai_addr)->sin_addr,
                      numeric, sizeof(numeric))
          : NULL))
        snprintf(numeric, sizeof(numeric), "?");

    /* The listener speaks plain HTTP.  The signature keeps a delivery from
     * being forged or altered, not from being read: the event (who was
     * deleted, disabled, changed a password) and, while legacy_secret is
     * set, the secret itself cross the wire in the clear.  Off loopback,
     * that wire has to be one nobody else can read, or a TLS proxy has to
     * end the connection in front of this port. */
    if (!(ai->ai_family == AF_INET
          && (ntohl(((const struct sockaddr_in *)ai->ai_addr)->sin_addr.s_addr) >> 24) == 127)
        && !(ai->ai_family == AF_INET6
             && IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)ai->ai_addr)->sin6_addr)))
        kc_log_warning("kc_webhook: listening on %s port %d, not a loopback address: deliveries "
                       "arrive as plain HTTP (signed, but readable, and the SPI sends the "
                       "secret itself in an X-Webhook-Secret header with every one%s); bind "
                       "to 127.0.0.1 behind a TLS proxy, or keep the path between Keycloak "
                       "and this server private",
                       numeric, cfg_port,
                       cfg_legacy_secret ? ", which legacy_secret accepts on its own" : "");

    /* Create, bind, listen */
    listener_fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (listener_fd < 0) {
        kc_log_error("kc_webhook: socket() failed: %s", strerror(errno));
        freeaddrinfo(ai_list);
        return -1;
    }

    setsockopt(listener_fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    /* Set non-blocking */
    {
        int flags = fcntl(listener_fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(listener_fd, F_SETFL, flags | O_NONBLOCK);
    }

    if (bind(listener_fd, ai->ai_addr, ai->ai_addrlen) < 0) {
        kc_log_error("kc_webhook: bind() failed on %s port %d: %s",
                     numeric, cfg_port, strerror(errno));
        close(listener_fd);
        listener_fd = -1;
        freeaddrinfo(ai_list);
        return -1;
    }

    freeaddrinfo(ai_list);

    if (listen(listener_fd, 16) < 0) {
        kc_log_error("kc_webhook: listen() failed: %s", strerror(errno));
        close(listener_fd);
        listener_fd = -1;
        return -1;
    }

    /* Register with event loop for read events */
    if (ops->socket_add(listener_fd, KC_EVENT_READ,
                        listener_readable, NULL) != 0) {
        kc_log_error("kc_webhook: socket_add() failed for listener");
        close(listener_fd);
        listener_fd = -1;
        return -1;
    }

    memset(&stats, 0, sizeof(stats));
    snprintf(bound_address, sizeof(bound_address), "%s", numeric);
    kc_log_info("kc_webhook: listening on %s port %d", bound_address, cfg_port);
    return 0;
}

void
kc_webhook_shutdown(void)
{
    const struct kc_event_ops *ops = kc_get_event_ops();
    struct wh_queued_event *evt, *next;

    if (listener_fd >= 0) {
        if (ops)
            ops->socket_remove(listener_fd);
        close(listener_fd);
        listener_fd = -1;
        kc_log_info("kc_webhook: listener closed");
    }
    bound_address[0] = '\0';

    /* Cancel queue timer */
    if (queue_timer && ops) {
        ops->timer_cancel(queue_timer);
        queue_timer = NULL;
    }

    /* Drain event queue */
    for (evt = queue_head; evt; evt = next) {
        next = evt->next;
        free(evt->payload);
        free(evt);
    }
    queue_head = queue_tail = NULL;
    queue_size = 0;

    /* Free config strings */
    free(cfg_bind_address);
    cfg_bind_address = NULL;
    free(cfg_secret);
    cfg_secret = NULL;
    free(cfg_path);
    cfg_path = NULL;
    free(cfg_realm_name);
    cfg_realm_name = NULL;
    cfg_on_reject = NULL;
    cfg_reject_data = NULL;
    cfg_acts_on = NULL;
    cfg_acts_on_data = NULL;

    event_callback = NULL;
    event_cb_data = NULL;
    active_connections = 0;
}

int
kc_webhook_is_running(void)
{
    return listener_fd >= 0;
}

const char *
kc_webhook_bound_address(void)
{
    return bound_address;
}

void
kc_webhook_set_secret(const char *secret)
{
    free(cfg_secret);
    cfg_secret = secret ? strdup(secret) : NULL;
}

void
kc_webhook_stats_get(struct kc_webhook_stats *out)
{
    if (out) {
        *out = stats;
        out->queue_depth = queue_size;
        out->connections_active = active_connections;
        out->replay_ids = (unsigned long)kc_replay_ring_count(&replay_ring);
    }
}

void
kc_webhook_stats_reset(void)
{
    time_t last = stats.last_event_time;
    memset(&stats, 0, sizeof(stats));
    stats.last_event_time = last;
}

/* ===================================================================
 * Listener: accept new connections
 * =================================================================== */

/* A warning anyone who can reach the port can cause (before any
 * signature is checked) is logged at most once a minute per kind; the
 * counters in kc_webhook_get_stats() still count every one. */
struct warn_gate {
    time_t        last;
    unsigned long held;     /* not logged since the last one that was */
};

static int
warn_due(struct warn_gate *g, unsigned long *held_out)
{
    time_t now = time(NULL);

    if (g->last && now - g->last < 60) {
        g->held++;
        return 0;
    }
    *held_out = g->held;
    g->held = 0;
    g->last = now;
    return 1;
}

static struct warn_gate gate_maxconn, gate_too_large, gate_timeout;

static void
listener_readable(int fd, int events, void *data)
{
    const struct kc_event_ops *ops = kc_get_event_ops();
    struct sockaddr_storage addr;
    socklen_t addrlen = sizeof(addr);
    int client_fd;
    unsigned long held;
    struct wh_conn *conn;

    (void)events;
    (void)data;

    client_fd = accept(fd, (struct sockaddr *)&addr, &addrlen);
    if (client_fd < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            kc_log_error("kc_webhook: accept() failed: %s", strerror(errno));
        return;
    }

    /* Enforce max connections */
    if (active_connections >= cfg_max_connections) {
        if (warn_due(&gate_maxconn, &held))
            kc_log_warning("kc_webhook: max connections reached (%d), rejecting "
                           "(%lu more not logged in the last minute)",
                           cfg_max_connections, held);
        close(client_fd);
        stats.connections_rejected++;
        return;
    }

    /* Set non-blocking */
    {
        int flags = fcntl(client_fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(client_fd, F_SETFL, flags | O_NONBLOCK);
    }

    /* Allocate connection state */
    conn = calloc(1, sizeof(*conn));
    if (!conn) {
        close(client_fd);
        return;
    }

    conn->fd = client_fd;
    if (!(addr.ss_family == AF_INET6
          ? inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&addr)->sin6_addr,
                      conn->peer, sizeof(conn->peer))
          : addr.ss_family == AF_INET
          ? inet_ntop(AF_INET, &((struct sockaddr_in *)&addr)->sin_addr,
                      conn->peer, sizeof(conn->peer))
          : NULL))
        snprintf(conn->peer, sizeof(conn->peer), "?");
    conn->buf_size = 4096;
    conn->buffer = malloc(conn->buf_size);
    if (!conn->buffer) {
        free(conn);
        close(client_fd);
        return;
    }

    /* Register for read events */
    if (ops->socket_add(client_fd, KC_EVENT_READ, conn_readable, conn) != 0) {
        free(conn->buffer);
        free(conn);
        close(client_fd);
        return;
    }

    /* Start slow-client timeout */
    conn->timeout_handle = ops->timer_add(CONN_TIMEOUT_MS, conn_timeout, conn);

    active_connections++;
    stats.connections_total++;
    kc_log_debug("kc_webhook: connection accepted (active: %d)", active_connections);
}

/* ===================================================================
 * Connection: read and process HTTP data
 * =================================================================== */

static void
conn_readable(int fd, int events, void *data)
{
    struct wh_conn *conn = data;
    char readbuf[4096];
    ssize_t nbytes;

    (void)events;
    (void)fd;

    nbytes = recv(conn->fd, readbuf, sizeof(readbuf), 0);
    if (nbytes <= 0) {
        conn_close(conn);
        return;
    }

    stats.bytes_received += (unsigned long)nbytes;

    /* Expand buffer if needed, keeping a byte for the terminator the
     * parser writes (a first read that filled the buffer exactly was
     * answered 400). */
    if (conn->buf_used + (size_t)nbytes >= conn->buf_size) {
        size_t new_size = conn->buf_size * 2;
        unsigned long held;
        if (new_size > cfg_max_request_size) {
            stats.requests_too_large++;
            if (warn_due(&gate_too_large, &held))
                kc_log_warning("kc_webhook: request from %s too large (%lu more not "
                               "logged in the last minute)", conn->peer, held);
            send_response(conn->fd, 413, "Request Too Large");
            conn_close(conn);
            return;
        }
        char *new_buf = realloc(conn->buffer, new_size);
        if (!new_buf) {
            conn_close(conn);
            return;
        }
        conn->buffer = new_buf;
        conn->buf_size = new_size;
    }

    memcpy(conn->buffer + conn->buf_used, readbuf, (size_t)nbytes);
    conn->buf_used += (size_t)nbytes;
    conn->buffer[conn->buf_used] = '\0';   /* for the strstr() below */

    /* Try to parse headers if not done yet */
    if (!conn->headers_complete) {
        int rc = parse_http_headers(conn);
        if (rc == -2) {
            unsigned long held;

            stats.requests_too_large++;
            if (warn_due(&gate_too_large, &held))
                kc_log_warning("kc_webhook: request from %s declares a body too large "
                               "(%lu more not logged in the last minute)", conn->peer, held);
            send_response(conn->fd, 413, "Request Too Large");
            conn_close(conn);
            return;
        }
        if (rc < 0) {
            stats.requests_malformed++;
            send_response(conn->fd, 400, "Bad Request");
            conn_close(conn);
            return;
        }
        if (!conn->headers_complete)
            return;  /* Need more data */
    }

    /* Check if we have the complete body */
    char *body_start = strstr(conn->buffer, "\r\n\r\n");
    if (!body_start)
        return;
    body_start += 4;

    size_t headers_len = (size_t)(body_start - conn->buffer);
    size_t body_received = conn->buf_used - headers_len;

    if (body_received < conn->content_length)
        return;  /* Need more body data */

    /* Process the complete request */
    {
        const char *msg = "OK";
        int status = process_request(conn, &msg);
        send_response(conn->fd, status, msg);
    }

    conn_close(conn);
}

static void
conn_timeout(void *data)
{
    struct wh_conn *conn = data;
    unsigned long held;

    stats.connections_timed_out++;
    if (warn_due(&gate_timeout, &held))
        kc_log_warning("kc_webhook: connection from %s timed out (%lu more not "
                       "logged in the last minute)", conn->peer, held);
    conn->timeout_handle = NULL;  /* Timer already fired */
    send_response(conn->fd, 408, "Request Timeout");
    conn_close(conn);
}

static void
conn_close(struct wh_conn *conn)
{
    const struct kc_event_ops *ops = kc_get_event_ops();

    if (!conn) return;

    if (ops) {
        ops->socket_remove(conn->fd);
        if (conn->timeout_handle)
            ops->timer_cancel(conn->timeout_handle);
    }

    close(conn->fd);
    free(conn->buffer);
    free(conn);

    if (active_connections > 0)
        active_connections--;
}

/* ===================================================================
 * HTTP parsing
 * =================================================================== */

/* The value of a Content-Length header: decimal digits only, after
 * optional blanks, with nothing but blanks after them.  0 when it is one,
 * -1 when it is not a length (a sign, no digits, junk after them, or more
 * than a size_t holds). */
static int
parse_content_length(const char *v, size_t *out)
{
    size_t n = 0;

    while (*v == ' ' || *v == '\t')
        v++;
    if (*v < '0' || *v > '9')
        return -1;
    for (; *v >= '0' && *v <= '9'; v++) {
        if (n > (SIZE_MAX - (size_t)(*v - '0')) / 10)
            return -1;
        n = n * 10 + (size_t)(*v - '0');
    }
    while (*v == ' ' || *v == '\t')
        v++;
    if (*v)
        return -1;
    *out = n;
    return 0;
}

/* Returns 0 for "headers read, or more data needed" (headers_complete
 * says which), -1 for a request to answer 400, -2 for one whose declared
 * body is larger than any request this listener takes (413). */
static int
parse_http_headers(struct wh_conn *conn)
{
    char *line_end;
    char *p = conn->buffer;

    /* Null-terminate for string operations */
    if (conn->buf_used >= conn->buf_size)
        return -1;
    conn->buffer[conn->buf_used] = '\0';

    /* Parse request line */
    line_end = strstr(p, "\r\n");
    if (!line_end)
        return 0;  /* Need more data */

    if (sscanf(p, "%15s %255s", conn->method, conn->path) != 2)
        return -1;

    p = line_end + 2;

    /* Parse headers */
    while ((line_end = strstr(p, "\r\n")) != NULL) {
        if (p == line_end) {
            /* Empty line = end of headers */
            conn->headers_complete = 1;
            return 0;
        }

        *line_end = '\0';

        if (strncasecmp(p, "Content-Length:", 15) == 0) {
            size_t len;

            /* A length that is not one, or a second header that disagrees
             * with the first, is refused: the body's end would be a guess. */
            if (parse_content_length(p + 15, &len) < 0
                || (conn->content_length_seen && len != conn->content_length))
                return -1;
            if (len > cfg_max_request_size)
                return -2;
            conn->content_length = len;
            conn->content_length_seen = 1;
        } else if (strncasecmp(p, "X-Webhook-Secret:", 17) == 0) {
            const char *val = p + 17;
            while (*val == ' ') val++;
            snprintf(conn->secret_header, sizeof(conn->secret_header), "%s", val);
        } else if (strncasecmp(p, "X-Webhook-Signature:", 20) == 0) {
            const char *val = p + 20;
            while (*val == ' ') val++;
            snprintf(conn->signature_header, sizeof(conn->signature_header), "%s", val);
        } else if (strncasecmp(p, "Authorization:", 14) == 0) {
            /* Fall back to Authorization header if no X-Webhook-Secret */
            if (!conn->secret_header[0]) {
                const char *val = p + 14;
                while (*val == ' ') val++;
                snprintf(conn->secret_header, sizeof(conn->secret_header), "%s", val);
            }
        }

        *line_end = '\r';  /* Restore */
        p = line_end + 2;
    }

    return 0;  /* Need more data */
}

/* ===================================================================
 * Request processing
 * =================================================================== */

/* The refusal warning is written at most once per cause per
 * REJECT_LOG_INTERVAL seconds, with the number held back since the last
 * line: anyone who can reach the port can make refusals, and must not be
 * able to fill the log with them.  Causes past the table's size share its
 * last slot. */
#define REJECT_LOG_SLOTS    12
#define REJECT_LOG_INTERVAL 60
static struct {
    char          cause[32];
    time_t        last;
    unsigned long held;
} reject_log[REJECT_LOG_SLOTS];

static void
reject_log_line(const char *peer, const char *cause, time_t now)
{
    int i;

    for (i = 0; i < REJECT_LOG_SLOTS - 1; i++)
        if (!reject_log[i].cause[0] || strcmp(reject_log[i].cause, cause) == 0)
            break;
    if (!reject_log[i].cause[0])
        snprintf(reject_log[i].cause, sizeof(reject_log[i].cause), "%s", cause);
    if (reject_log[i].last && now - reject_log[i].last < REJECT_LOG_INTERVAL) {
        reject_log[i].held++;
        return;
    }
    if (reject_log[i].held)
        kc_log_warning("kc_webhook: rejected request from %s: %s (and %lu more refusals "
                       "not logged in the last %d s)", peer, cause,
                       reject_log[i].held, REJECT_LOG_INTERVAL);
    else
        kc_log_warning("kc_webhook: rejected request from %s: %s", peer, cause);
    reject_log[i].last = now;
    reject_log[i].held = 0;
}

/* Record a refusal: counters (the caller's), the last cause, a warning (at
 * most one a minute per cause) and the ircd's callback.  The HTTP status is
 * the caller's to answer with. */
static void
reject(struct wh_conn *conn, const char *cause)
{
    stats.last_reject_time = time(NULL);
    snprintf(stats.last_reject_cause, sizeof(stats.last_reject_cause), "%s", cause);
    reject_log_line(conn->peer, cause, stats.last_reject_time);
    if (cfg_on_reject)
        cfg_on_reject(conn->peer, cause, cfg_reject_data);
}

/* Returns the HTTP status to answer with; 200 means the event was queued
 * (or was the sender's retry of one already queued).  *msg names the reason
 * otherwise.  A request that is not a POST to the webhook path is not one of
 * ours: 405 or 404, so nothing probing the port sees a healthy endpoint. */
static int
process_request(struct wh_conn *conn, const char **msg)
{
    char *body;
    size_t body_len;
    enum kc_sig_result sig;
    long long now, t_sig;
    char *event_id = NULL;          /* the id the ring remembered, to forget on a full queue */
    int status;

    *msg = "OK";

    /* Verify method */
    if (strcmp(conn->method, "POST") != 0) {
        kc_log_debug("kc_webhook: refusing %s request", conn->method);
        stats.requests_not_delivery++;
        *msg = "Method Not Allowed";
        return 405;
    }

    /* Verify path */
    if (cfg_path) {
        if (strcmp(conn->path, cfg_path) != 0) {
            kc_log_debug("kc_webhook: no webhook at %s", conn->path);
            stats.requests_not_delivery++;
            *msg = "Not Found";
            return 404;
        }
    } else {
        /* Default: accept /keycloak-webhook, /webhook, or / */
        if (strcmp(conn->path, "/keycloak-webhook") != 0 &&
            strcmp(conn->path, "/webhook") != 0 &&
            strcmp(conn->path, "/") != 0) {
            kc_log_debug("kc_webhook: no webhook at %s", conn->path);
            stats.requests_not_delivery++;
            *msg = "Not Found";
            return 404;
        }
    }

    /* A POST that does not say its length: its body's end would be a
     * guess, so it is no delivery (the SPI always sends one). */
    if (!conn->content_length_seen) {
        stats.requests_malformed++;
        *msg = "Length Required";
        return 411;
    }

    /* The body comes first: the signature covers it. */
    body = strstr(conn->buffer, "\r\n\r\n");
    if (!body) {
        stats.events_invalid++;
        *msg = "Bad Request";
        return 400;
    }
    body += 4;
    body_len = conn->content_length;

    /* Authenticate (fail closed).  A webhook with no configured secret is an
     * unauthenticated destructive endpoint, so reject every request when none
     * is set (a loud warning is also logged once at init).  Otherwise the
     * delivery must carry a signature made with the secret, fresh within the
     * window; the plain secret header alone passes only while legacy_secret
     * is set (the window between deploying a signing SPI and this ircd). */
    if (!cfg_secret || !cfg_secret[0]) {
        stats.events_rejected_auth++;
        reject(conn, "no secret configured");
        *msg = "Unauthorized";
        return 401;
    }
    now = (long long)time(NULL);
    t_sig = now;                    /* the plain-header transition path has no signature time */
    sig = kc_webhook_sig_verify(cfg_secret, conn->signature_header, body, body_len,
                                now, cfg_signature_window, &t_sig);
    if (sig != KC_SIG_OK) {
        size_t provided_len = strlen(conn->secret_header);
        size_t expected_len = strlen(cfg_secret);
        if (sig == KC_SIG_MISSING && cfg_legacy_secret
            && provided_len == expected_len
            && CRYPTO_memcmp(conn->secret_header, cfg_secret, expected_len) == 0) {
            stats.events_unsigned_legacy++;
        } else {
            stats.events_rejected_auth++;
            reject(conn, kc_sig_result_name(sig));
            *msg = "Unauthorized";
            return 401;
        }
    }

    /* A genuine signature says nothing about a captured delivery played back,
     * or about an event from another realm the same SPI serves: both are
     * refused here, at HTTP time, by the event id and the realm name. */
    {
        json_t *root = json_loadb(body, body_len, 0, NULL);
        if (root) {
            json_t *idv = json_object_get(root, "id");
            json_t *rn = json_object_get(root, "realmName");
            const char *id = (idv && json_is_string(idv)) ? json_string_value(idv) : NULL;

            /* The realm first: an event refused here was never accepted, so
             * it takes no place in the ring. */
            if (cfg_realm_name && rn && json_is_string(rn)
                && strcmp(json_string_value(rn), cfg_realm_name) != 0) {
                stats.events_rejected_realm++;
                reject(conn, "realm");
                json_decref(root);
                *msg = "Forbidden";
                return 403;
            }
            if (!rn || !json_is_string(rn)) {
                /* A pre-signing SPI names no realm: accepted, but counted so
                 * the rollout (and a stray old SPI) stays visible. */
                stats.events_no_realm++;
                kc_log_debug("kc_webhook: event %s names no realm", id ? id : "(no id)");
            }

            /* Every SPI that signs puts the event's id in the body, and
             * without one a signed delivery could be played back for the
             * whole window: refused.  (A delivery on the plain secret
             * header, the transition path, has no signature time either;
             * it is let through as before.) */
            if (sig == KC_SIG_OK && !(id && id[0])) {
                stats.events_no_id++;
                reject(conn, "no id");
                json_decref(root);
                *msg = "Bad Request";
                return 400;
            }
            /* An id is remembered for twice the window: one longer than
             * any Keycloak id would only cost the store memory.  The plain
             * secret path (no signature) is held to the same cap. */
            if (id && strlen(id) > KC_WEBHOOK_ID_MAX) {
                stats.events_id_too_long++;
                reject(conn, "id too long");
                json_decref(root);
                *msg = "Bad Request";
                return 400;
            }

            /* The ring holds the ids we accepted with their newest signature
             * time, for as long as a copy could still pass the signature
             * check.  A copy signed no later than that is a replay; a copy the
             * SPI signed again later is its own retry of an event we already
             * queued (its answer was lost): answered 200 so the retries stop,
             * not queued again. */
            /* Signed before the ring's memory begins (the listener's first
             * start, or a rehash that widened the window past what the ring
             * kept): whether it was accepted before cannot be told, so it
             * is refused like a stale one. */
            if (sig == KC_SIG_OK && t_sig < replay_floor) {
                stats.events_rejected_auth++;
                reject(conn, "signed before the replay store");
                json_decref(root);
                *msg = "Unauthorized";
                return 401;
            }
            /* An event the host does nothing with (a login, a token
             * refresh, an admin event on something that is not a user:
             * what an SPI set to send every event delivers) is answered
             * here.  Its id is not kept and it is not queued: played back
             * it would again do nothing, while kept, such events could
             * fill the store and have the ones that matter (a delete, a
             * disable, a changed credential) refused 503 until ids
             * expire.  Everything above still holds for it: the signature
             * and its window, the realm, the id rules, the start floor. */
            if (cfg_acts_on) {
                struct kc_webhook_event ev;
                int acts;

                event_read(root, &ev);
                acts = cfg_acts_on(&ev, cfg_acts_on_data);
                if (ev.representation)
                    json_decref(ev.representation);
                if (!acts) {
                    stats.events_received++;
                    stats.events_not_acted++;
                    /* Never dispatched, so the time is taken here: it is
                     * a delivery the sender got through all the same. */
                    stats.last_event_time = (time_t)now;
                    json_decref(root);
                    return 200;
                }
            }
            switch (kc_replay_ring_check(&replay_ring, id, t_sig, now, replay_window)) {
            case KC_RING_REPLAY:
                stats.events_replayed++;
                reject(conn, "replay");
                json_decref(root);
                *msg = "Unauthorized";
                return 401;
            case KC_RING_DUPLICATE:
                stats.events_duplicate++;
                kc_log_debug("kc_webhook: event %s delivered again with a newer signature: "
                             "the sender's retry, not queued again", id);
                json_decref(root);
                return 200;
            case KC_RING_FULL:
                /* So many ids are still fresh that a new one cannot be
                 * remembered; taking the event anyway would leave it open
                 * to replay.  The sender retries. */
                stats.events_store_full++;
                reject(conn, "replay store full");
                json_decref(root);
                *msg = "Service Unavailable";
                return 503;
            case KC_RING_NEW:
                if (id && id[0] && !(event_id = strdup(id))) {
                    /* Without the copy a full queue could not let the id
                     * go, and the sender's retry would be taken for a
                     * duplicate and lost: let it go now, and ask for the
                     * retry. */
                    kc_replay_ring_forget(&replay_ring, id);
                    stats.events_dropped++;
                    json_decref(root);
                    *msg = "Service Unavailable";
                    return 503;
                }
                break;
            }
            json_decref(root);
        }
        /* A body that is not JSON is queued and refused by the parser as
         * before (events_invalid), with the signature already checked. */
    }

    stats.events_received++;      /* authenticated, fresh, ours */

    /* Queue for async processing */
    status = 200;
    if (queue_event(body, body_len) < 0) {
        stats.events_dropped++;
        kc_replay_ring_forget(&replay_ring, event_id);   /* never accepted: the retry is new */
        *msg = "Service Unavailable";
        status = 503;
    }
    free(event_id);
    return status;
}

static void
send_response(int fd, int status, const char *message)
{
    char response[512];
    const char *status_text;

    switch (status) {
    case 200: status_text = "OK"; break;
    case 400: status_text = "Bad Request"; break;
    case 401: status_text = "Unauthorized"; break;
    case 403: status_text = "Forbidden"; break;
    case 404: status_text = "Not Found"; break;
    case 405: status_text = "Method Not Allowed"; break;
    case 408: status_text = "Request Timeout"; break;
    case 411: status_text = "Length Required"; break;
    case 413: status_text = "Payload Too Large"; break;
    case 503: status_text = "Service Unavailable"; break;
    case 500: status_text = "Internal Server Error"; break;
    default:  status_text = "Unknown"; break;
    }

    snprintf(response, sizeof(response),
             "HTTP/1.1 %d %s\r\n"
             "%s"
             "Content-Type: text/plain\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n"
             "\r\n"
             "%s",
             status, status_text, status == 405 ? "Allow: POST\r\n" : "",
             strlen(message), message);

    /* Best-effort send - connection closing anyway */
    (void)send(fd, response, strlen(response), MSG_NOSIGNAL);
}

/* ===================================================================
 * Event queue
 * =================================================================== */

static int
queue_event(const char *payload, size_t len)
{
    const struct kc_event_ops *ops = kc_get_event_ops();
    struct wh_queued_event *evt;

    if ((int)queue_size >= cfg_queue_max) {
        kc_log_warning("kc_webhook: queue full (%u events), dropping", queue_size);
        return -1;
    }

    evt = calloc(1, sizeof(*evt));
    if (!evt)
        return -1;

    evt->payload = malloc(len + 1);
    if (!evt->payload) {
        free(evt);
        return -1;
    }

    memcpy(evt->payload, payload, len);
    evt->payload[len] = '\0';
    evt->payload_len = len;
    evt->next = NULL;

    if (queue_tail) {
        queue_tail->next = evt;
    } else {
        queue_head = evt;
    }
    queue_tail = evt;
    queue_size++;

    /* Schedule processing if not already scheduled */
    if (!queue_timer && ops) {
        queue_timer = ops->timer_add(0, process_queue, NULL);
    }

    return 0;
}

static void
process_queue(void *data)
{
    const struct kc_event_ops *ops = kc_get_event_ops();
    struct wh_queued_event *evt;
    int batch = 0;

    (void)data;
    queue_timer = NULL;

    while (queue_head && batch < cfg_batch_size) {
        evt = queue_head;
        queue_head = evt->next;
        if (!queue_head)
            queue_tail = NULL;
        queue_size--;

        dispatch_event(evt->payload, evt->payload_len);

        free(evt->payload);
        free(evt);
        batch++;
    }

    /* If more events remain, schedule another round */
    if (queue_head && ops) {
        queue_timer = ops->timer_add(0, process_queue, NULL);
    }
}

/* ===================================================================
 * Event dispatch: JSON parsing → callback
 * =================================================================== */

/* Read a delivery's JSON into the event the host is shown: once when the
 * request is answered (for acts_on), once when the queue hands it over.
 * *out points into root, and its user_id into a static buffer, so it is
 * good until the next call; out->representation, when set, is the
 * caller's to json_decref. */
static void
event_read(json_t *root, struct kc_webhook_event *out)
{
    struct kc_webhook_event event;
    /* Static buffer for user_id extraction (UUID = 36 chars) */
    static char user_id_buf[40];

    memset(&event, 0, sizeof(event));

    event.raw = root;

    /* Extract standard fields */
    {
        json_t *v;

        v = json_object_get(root, "id");
        if (v && json_is_string(v))
            event.id = json_string_value(v);

        v = json_object_get(root, "time");
        if (v && json_is_integer(v))
            event.time = json_integer_value(v);

        v = json_object_get(root, "realmId");
        if (v && json_is_string(v))
            event.realm_id = json_string_value(v);
    }

    /* Resource and operation types */
    {
        json_t *rt = json_object_get(root, "resourceType");
        json_t *ot = json_object_get(root, "operationType");

        if (rt && json_is_string(rt)) {
            event.resource_type_str = json_string_value(rt);
            event.resource_type = kc_webhook_parse_resource_type(event.resource_type_str);
        }
        if (ot && json_is_string(ot)) {
            event.operation_type_str = json_string_value(ot);
            event.operation_type = kc_webhook_parse_operation_type(event.operation_type_str);
        }
    }

    /* Resource path + user_id extraction */
    {
        json_t *rp = json_object_get(root, "resourcePath");
        if (rp && json_is_string(rp)) {
            event.resource_path = json_string_value(rp);
            /* Extract user UUID from "users/<uuid>/..." */
            const char *uid = kc_webhook_extract_user_id(event.resource_path);
            if (uid) {
                /* Copy to static buffer so it's null-terminated at 36 chars */
                size_t uid_len = strlen(uid);
                /* Find end of UUID (until '/' or end) */
                const char *slash = strchr(uid, '/');
                if (slash)
                    uid_len = (size_t)(slash - uid);
                if (uid_len < sizeof(user_id_buf)) {
                    memcpy(user_id_buf, uid, uid_len);
                    user_id_buf[uid_len] = '\0';
                    event.user_id = user_id_buf;
                }
            }
        } else if (json_is_string(json_object_get(root, "type"))) {
            /* A user event (the SPI's credential changes and removals, its
             * logins: the ones that carry a "type") has no resource path:
             * its subject is the root "userId".  Nothing else is read for
             * one: an event with neither names no user. */
            json_t *u = json_object_get(root, "userId");
            if (u && json_is_string(u)
                && strlen(json_string_value(u)) < sizeof(user_id_buf)) {
                snprintf(user_id_buf, sizeof(user_id_buf), "%s", json_string_value(u));
                event.user_id = user_id_buf;
            }
        }
    }

    /* Representation: parse the JSON string into json_t */
    {
        json_t *rep = json_object_get(root, "representation");
        if (rep && json_is_string(rep)) {
            event.representation_str = json_string_value(rep);
            /* Parse the nested JSON string */
            event.representation = json_loads(event.representation_str, 0, NULL);
        }
    }

    /* Resolve the subject's username from the payload:
     * 1. Root-level "username" (injected by the webhook SPI on user events)
     * 2. representation.username (a full user representation)
     * authDetails names the acting admin, never the subject, and is not a
     * source. */
    {
        json_t *v;

        v = json_object_get(root, "username");
        if (v && json_is_string(v)) {
            event.username = json_string_value(v);
        }

        if (!event.username && event.representation) {
            v = json_object_get(event.representation, "username");
            if (v && json_is_string(v))
                event.username = json_string_value(v);
        }
    }

    /* Auth details */
    {
        json_t *auth = json_object_get(root, "authDetails");
        if (auth && json_is_object(auth)) {
            event.has_auth_details = 1;
            json_t *v;

            v = json_object_get(auth, "userId");
            if (v && json_is_string(v))
                event.auth_details.user_id = json_string_value(v);

            v = json_object_get(auth, "username");
            if (v && json_is_string(v))
                event.auth_details.username = json_string_value(v);

            v = json_object_get(auth, "ipAddress");
            if (v && json_is_string(v))
                event.auth_details.ip_address = json_string_value(v);

            v = json_object_get(auth, "realmId");
            if (v && json_is_string(v))
                event.auth_details.realm_id = json_string_value(v);
        }
    }

    /* SCRAM data (custom webhook SPI extension) */
    {
        json_t *scram = json_object_get(root, "scram");
        if (scram && json_is_object(scram)) {
            json_t *salt = json_object_get(scram, "salt");
            json_t *iter = json_object_get(scram, "iterations");
            json_t *sk   = json_object_get(scram, "storedKey");
            json_t *svk  = json_object_get(scram, "serverKey");

            if (salt && json_is_string(salt) &&
                iter && json_is_integer(iter) &&
                sk && json_is_string(sk) &&
                svk && json_is_string(svk)) {
                event.has_scram = 1;
                event.scram.salt = json_string_value(salt);
                event.scram.iterations = (int)json_integer_value(iter);
                event.scram.stored_key = json_string_value(sk);
                event.scram.server_key = json_string_value(svk);
            }
        }
    }

    *out = event;
}

static void
dispatch_event(const char *payload, size_t payload_len)
{
    json_t *root = NULL;
    json_error_t error;
    struct kc_webhook_event event;

    /* Parse JSON */
    root = json_loadb(payload, payload_len, 0, &error);
    if (!root) {
        kc_log_warning("kc_webhook: JSON parse error: %s", error.text);
        stats.events_invalid++;
        return;
    }

    event_read(root, &event);

    /* Update stats */
    stats.last_event_time = time(NULL);

    /* Deliver to callback */
    kc_log_debug("kc_webhook: dispatching event: resource=%s op=%s user=%s",
                 event.resource_type_str ? event.resource_type_str : "(null)",
                 event.operation_type_str ? event.operation_type_str : "(null)",
                 event.username ? event.username : "(null)");

    if (event_callback)
        event_callback(&event, event_cb_data);

    stats.events_processed++;

    /* Cleanup */
    if (event.representation)
        json_decref(event.representation);
    json_decref(root);
}
