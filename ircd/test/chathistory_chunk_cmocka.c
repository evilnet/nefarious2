/*
 * chathistory_chunk_cmocka.c - a federated row that comes in pieces
 *
 * A storage server answers a page (CH Q) with one line per row; a row
 * whose base64 does not fit one line goes as a CH B first line ("+": more
 * follows) and continuation lines, the last without "+".  The requester
 * puts the pieces together in pending_chunks (m_chathistory.c) and, at
 * the last one, decodes the row into the request.
 *
 * Every store asked gets the same reqid, and the stores hold the same
 * rows, so with two or more responders the same row can come in pieces
 * from two of them at once -- over two links, or interleaved by a hub on
 * one.  Each responder's pieces belong to its own row: a continuation is
 * matched to the first line of the server that sent it, never to
 * another's, whatever the order they arrive in.  These cases hold the
 * real CH B path to that, on both legs (the page's, and the children's
 * under <reqid>K), and check that the pieces still go with the request
 * when it ends (hm_chunk_of_request).
 *
 * A storeless server forwards the channel rows it is relayed to a store
 * (CH W, or CH WB in pieces), and two of them can forward the same row
 * to one store at once: the same rule holds there, per forwarder.
 *
 * m_chathistory.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_search_job_cmocka does), so
 * the program keeps ms_chathistory() and what it reaches.  Only the CH B
 * path may run: the rest of the ircd is named at the end of this file so
 * the program links, and fails the case if it is reached.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include <openssl/evp.h>

#include "../m_chathistory.c"

/* ------------------------------------------------------------------ */
/* The ircd around the CH B path                                       */
/* ------------------------------------------------------------------ */

time_t CurrentTime = 1700009999;
int log_inassert;
struct Client me;

static struct Client hub;         /**< the link both stores are behind */
static struct Connection hub_con;
static struct Client other_link;  /**< a second direct link */
static struct Connection other_con;
static struct Client store_x;     /**< a storage server, numeric CD */
static struct Client store_y;     /**< another, numeric EF */

struct Client *FindNServer(const char *numeric)
{
  if (!strcmp(numeric, "AB"))
    return &me;
  if (!strcmp(numeric, "CD"))
    return &store_x;
  if (!strcmp(numeric, "EF"))
    return &store_y;
  return NULL;
}

static int rows_lost;             /**< "lost a peer's row" notices */
static int nstored;               /**< rows the store took (CH W/WB) */
static char stored[8][HISTORY_CONTENT_LEN];

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  if (strstr(fmt, "lost a peer's row"))
    rows_lost++;
}

void debug(int level, const char *form, ...) {}
int feature_int(enum Feature feat) { return 0; }
int feature_bool(enum Feature feat) { return feat == FEAT_CHATHISTORY_STORE; }

void history_free_messages(struct HistoryMessage *list)
{
  struct HistoryMessage *next;

  for (; list; list = next) {
    next = list->next;
    MyFree(list);
  }
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

#define REQID "ABq1"

static struct FedRequest *req;
static const char *row_type;    /**< the first lines' type */
static int same_time;           /**< every store's copy at one time (H5) */

/** A request of ours in flight, as start_fed_query leaves it. */
static struct FedRequest *request_starts(void)
{
  req = MyCalloc(1, sizeof(*req));
  strcpy(req->reqid, REQID);
  strcpy(req->target, "#chan");
  req->servers_pending = 2;
  fed_requests[0] = req;
  return req;
}

/** A server reached over @a con (whose client is the link). */
static void server_is(struct Client *c, const char *name, const char *yxx,
                      struct Connection *con)
{
  memset(c, 0, sizeof(*c));
  cli_status(c) = STAT_SERVER;
  strcpy(cli_name(c), name);
  strcpy(cli_yxx(c), yxx);
  cli_connect(c) = con;
}

static struct Connection me_con;

static int setup(void **state)
{
  int i;

  memset(&me_con, 0, sizeof(me_con));
  memset(&hub_con, 0, sizeof(hub_con));
  memset(&other_con, 0, sizeof(other_con));
  server_is(&me, "a.test", "AB", &me_con);
  con_client(&me_con) = &me;
  server_is(&hub, "hub.test", "GH", &hub_con);
  con_client(&hub_con) = &hub;
  server_is(&other_link, "other.test", "IJ", &other_con);
  con_client(&other_con) = &other_link;
  server_is(&store_x, "x.test", "CD", &hub_con);
  server_is(&store_y, "y.test", "EF", &hub_con);
  for (i = 0; i < MAX_PENDING_CHUNKS; i++)
    assert_null(pending_chunks[i]);
  rows_lost = 0;
  nstored = 0;
  row_type = "0";
  same_time = 0;
  request_starts();
  return 0;
}

static int teardown(void **state)
{
  if (req)
    free_fed_request(req);
  req = NULL;
  return 0;
}

/** @a text's base64, in pieces of @a piece bytes (a multiple of 4). */
static int b64_pieces(const char *text, size_t piece, char out[][600], int max)
{
  static unsigned char b64[4096];
  size_t len, off;
  int n = 0;

  len = EVP_EncodeBlock(b64, (const unsigned char *)text, strlen(text));
  for (off = 0; off < len; off += piece) {
    size_t k = len - off < piece ? len - off : piece;
    assert_true(n < max);
    memcpy(out[n], b64 + off, k);
    out[n][k] = '\0';
    n++;
  }
  return n;
}

/** One CH B line from @a store over @a link: the first (@a first) or a
 * continuation, with "+" when @a more. */
static void b_line(struct Client *link, struct Client *store, const char *reqid,
                   const char *msgid, int first, int more, const char *b64)
{
  char *parv[12];
  int parc = 0;

  parv[parc++] = cli_name(store);
  parv[parc++] = "B";
  parv[parc++] = (char *)reqid;
  parv[parc++] = (char *)msgid;
  if (first) {
    /* each store's copy at its own millisecond (as a store that re-stamped
     * a row would have it): two copies of the row are kept, each to be
     * checked whole */
    parv[parc++] = same_time ? "1700000001.000"
                   : store == &store_x ? "1700000001.000"
                   : store == &store_y ? "1700000001.001" : "1700000001.002";
    parv[parc++] = (char *)row_type;
    parv[parc++] = "ann!a@h";
    parv[parc++] = "ann";
  }
  if (more)
    parv[parc++] = "+";
  parv[parc++] = (char *)b64;
  parv[parc] = NULL;
  ms_chathistory(link, store, parc, parv);
}

/** The rows the request now holds under @a msgid on its page leg, each
 * of which must read @a text. */
static int rows_reading(struct HistoryMessage *list, const char *msgid,
                        const char *text)
{
  struct HistoryMessage *m;
  int n = 0;

  for (m = list; m; m = m->next)
    if (!strcmp(m->msgid, msgid)) {
      assert_string_equal(m->content, text);
      n++;
    }
  return n;
}

/** The copies under @a msgid in @a list that read @a text. */
static int copies_reading(struct HistoryMessage *list, const char *msgid,
                          const char *text)
{
  struct HistoryMessage *m;
  int n = 0;

  for (m = list; m; m = m->next)
    if (!strcmp(m->msgid, msgid) && !strcmp(m->content, text))
      n++;
  return n;
}

static int copies(struct HistoryMessage *list, const char *msgid)
{
  struct HistoryMessage *m;
  int n = 0;

  for (m = list; m; m = m->next)
    n += !strcmp(m->msgid, msgid);
  return n;
}

static int chunks_held(void)
{
  int i, n = 0;

  for (i = 0; i < MAX_PENDING_CHUNKS; i++)
    if (pending_chunks[i])
      n++;
  return n;
}

/* A long row: four pieces at 120 base64 bytes. */
static const char long_row[] =
  "The quick brown fox jumps over the lazy dog, and then it does it again, "
  "and again, until the whole of the line no longer fits on one P10 line "
  "and has to go in pieces; this is that row, as two stores hold it, word "
  "for word the same on each of them, and the requester gets it from both.";

/* The same row as another store holds it, two words apart (first and last): which store's
 * pieces went where shows in what each copy reads. */
static const char other_row[] =
  "THE quick brown fox jumps over the lazy dog, and then it does it again, "
  "and again, until the whole of the line no longer fits on one P10 line "
  "and has to go in pieces; this is that row, as two stores hold it, word "
  "for word the same on each of them, and the requester gets it from BOTH.";

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

/** One responder: the pieces make the row (the path as it was). */
static void one_responder_s_pieces_make_the_row(void **state)
{
  char p[8][600];
  int n = b64_pieces(long_row, 120, p, 8), i;

  assert_true(n >= 3);
  for (i = 0; i < n; i++)
    b_line(&hub, &store_x, REQID, "AB-1", i == 0, i < n - 1, p[i]);
  assert_int_equal(rows_reading(req->leg.msgs, "AB-1", long_row), 1);
  assert_int_equal(chunks_held(), 0);
  assert_int_equal(rows_lost, 0);
}

/** Two stores behind one hub send the same row, their pieces taking
 * turns: each store's pieces make its own copy, whole. */
static void two_responders_interleaved_on_one_link(void **state)
{
  char p[8][600];
  int n = b64_pieces(long_row, 120, p, 8), i;

  assert_true(n >= 3);
  for (i = 0; i < n; i++) {
    b_line(&hub, &store_x, REQID, "AB-1", i == 0, i < n - 1, p[i]);
    b_line(&hub, &store_y, REQID, "AB-1", i == 0, i < n - 1, p[i]);
  }
  assert_int_equal(rows_reading(req->leg.msgs, "AB-1", long_row), 2);
  assert_int_equal(chunks_held(), 0);
  assert_int_equal(rows_lost, 0);
}

/** The same over two links, the second store's copy (two words apart)
 * starting after the first's and finishing before it: each copy is
 * the one its store sent. */
static void two_responders_over_two_links_out_of_step(void **state)
{
  char p[8][600], q[8][600];
  int n = b64_pieces(long_row, 120, p, 8);
  int m = b64_pieces(other_row, 120, q, 8);
  int i;

  cli_connect(&store_y) = &other_con;
  assert_true(n >= 3 && m >= 3);
  b_line(&hub, &store_x, REQID, "AB-1", 1, 1, p[0]);
  for (i = 0; i < m; i++)
    b_line(&other_link, &store_y, REQID, "AB-1", i == 0, i < m - 1, q[i]);
  for (i = 1; i < n; i++)
    b_line(&hub, &store_x, REQID, "AB-1", 0, i < n - 1, p[i]);
  assert_int_equal(copies(req->leg.msgs, "AB-1"), 2);
  assert_int_equal(copies_reading(req->leg.msgs, "AB-1", long_row), 1);
  assert_int_equal(copies_reading(req->leg.msgs, "AB-1", other_row), 1);
  assert_int_equal(chunks_held(), 0);
  assert_int_equal(rows_lost, 0);
}

/** Two stores whose copies are cut at different places (one row's
 * pieces of 120, the other's of 96): neither copy takes the other's. */
static void pieces_cut_at_different_places_stay_apart(void **state)
{
  char p[8][600], q[8][600];
  int n = b64_pieces(long_row, 120, p, 8);
  int m = b64_pieces(long_row, 96, q, 8);
  int i;

  for (i = 0; i < n || i < m; i++) {
    if (i < n)
      b_line(&hub, &store_x, REQID, "AB-1", i == 0, i < n - 1, p[i]);
    if (i < m)
      b_line(&hub, &store_y, REQID, "AB-1", i == 0, i < m - 1, q[i]);
  }
  assert_int_equal(rows_reading(req->leg.msgs, "AB-1", long_row), 2);
  assert_int_equal(chunks_held(), 0);
}

/** The children leg asks the children of AB-0, and each of @a n stores
 * declares AB-1 under it (CH C <reqid>K), a TAGMSG. */
static void k_leg_declared(struct Client **stores, int n)
{
  int i;

  req->k_ids = MyCalloc(1, sizeof(*req->k_ids));
  strcpy(req->k_ids[0], "AB-0");
  req->k_id_count = 1;
  req->k_pending = n;
  for (i = 0; i < n; i++) {
    strcpy(req->k_decl[i].child, "AB-1");
    strcpy(req->k_decl[i].parent, "AB-0");
    strcpy(req->k_decl[i].from, cli_yxx(stores[i]));
  }
  req->k_decl_count = n;
  row_type = "8";                      /* HISTORY_TAGMSG */
}

/** The children leg (<reqid>K) keeps its responders apart too: two
 * stores each send their copy of a reaction to a row the request asked
 * the children of, each declared by its CH C. */
static void the_children_leg_keeps_responders_apart(void **state)
{
  char p[8][600], q[8][600];
  struct Client *stores[2] = { &store_x, &store_y };
  int n = b64_pieces(long_row, 120, p, 8);
  int m = b64_pieces(other_row, 120, q, 8);
  int i;

  k_leg_declared(stores, 2);
  for (i = 0; i < n || i < m; i++) {
    if (i < n)
      b_line(&hub, &store_x, REQID "K", "AB-1", i == 0, i < n - 1, p[i]);
    if (i < m)
      b_line(&hub, &store_y, REQID "K", "AB-1", i == 0, i < m - 1, q[i]);
  }
  assert_int_equal(copies(req->k_msgs, "AB-1"), 2);
  assert_int_equal(copies_reading(req->k_msgs, "AB-1", long_row), 1);
  assert_int_equal(copies_reading(req->k_msgs, "AB-1", other_row), 1);
  assert_int_equal(chunks_held(), 0);
  assert_int_equal(rows_lost, 0);
  assert_int_equal(req->k_decl_count, 0);
}

/** Two stores send their copy of the same child, at the same time and
 * under the same parent (H5): it is held and counted once, and each copy
 * took its own responder's declaration. */
static void copies_of_a_child_count_once(void **state)
{
  char p[8][600];
  struct Client *stores[2] = { &store_x, &hub };
  int i;

  (void)b64_pieces("short", 120, p, 8);
  k_leg_declared(stores, 2);
  same_time = 1;
  for (i = 0; i < 2; i++)
    b_line(&hub, stores[i], REQID "K", "AB-1", 1, 0, p[0]);
  assert_int_equal(copies(req->k_msgs, "AB-1"), 1);
  assert_int_equal(req->k_count, 1);
  assert_int_equal(req->k_decl_count, 0);
}

/** With FED_CHILDREN_MAX children held, a copy of one of them is still a
 * copy: dropped uncounted, its tags lent to the held one, not refused by
 * the cap. */
static void a_full_children_leg_still_takes_a_copy_s_tags(void **state)
{
  char p[8][600];
  struct Client *stores[2] = { &store_x, &hub };
  unsigned long dropped;

  (void)b64_pieces("short", 120, p, 8);
  k_leg_declared(stores, 2);
  same_time = 1;
  b_line(&hub, &store_x, REQID "K", "AB-1", 1, 0, p[0]);
  req->k_count = FED_CHILDREN_MAX;
  dropped = fed_children_dropped;
  strcpy(cli_s2s_client_tags(&hub), "+draft/react=y");
  b_line(&hub, &hub, REQID "K", "AB-1", 1, 0, p[0]);
  cli_s2s_client_tags(&hub)[0] = '\0';
  assert_int_equal(copies(req->k_msgs, "AB-1"), 1);
  assert_string_equal(req->k_msgs->client_tags, "+draft/react=y");
  assert_int_equal(fed_children_dropped, dropped);
}

/** A REDACT on the children leg declared under a row the request did not
 * ask about is dropped, and still hides the row it names: its target is
 * kept in the side set, as past the cap. */
static void a_k_redact_dropped_unlisted_keeps_its_target(void **state)
{
  char p[8][600];
  struct Client *stores[1] = { &store_x };
  unsigned long dropped = fed_children_dropped;

  (void)b64_pieces("AB-5", 120, p, 8);
  k_leg_declared(stores, 1);
  strcpy(req->k_decl[0].parent, "AB-9");   /* not one it asked about */
  row_type = "11";                         /* HISTORY_REDACT */
  b_line(&hub, &store_x, REQID "K", "AB-1", 1, 0, p[0]);
  assert_int_equal(copies(req->k_msgs, "AB-1"), 0);
  assert_int_equal(fed_children_dropped, dropped + 1);
  assert_int_equal(req->leg.side.n, 1);
  assert_string_equal(req->leg.side.ids[0], "AB-5");
}

/** A responder's continuation with no first line of its own is not put
 * on another responder's row. */
static void a_continuation_never_joins_another_store_s_row(void **state)
{
  char p[8][600];
  int n = b64_pieces(long_row, 120, p, 8), i;

  b_line(&hub, &store_x, REQID, "AB-1", 1, 1, p[0]);
  b_line(&hub, &store_y, REQID, "AB-1", 0, 1, p[1]);   /* Y's first was lost */
  for (i = 1; i < n; i++)
    b_line(&hub, &store_x, REQID, "AB-1", 0, i < n - 1, p[i]);
  assert_int_equal(rows_reading(req->leg.msgs, "AB-1", long_row), 1);
  assert_int_equal(chunks_held(), 0);
}

/** A store that is itself the link (no hub between): its pieces and a
 * second store's, interleaved, are each read whole. */
static void a_direct_link_s_pieces_stay_its_own(void **state)
{
  char p[8][600], q[8][600];
  int n = b64_pieces(long_row, 120, p, 8);
  int m = b64_pieces(other_row, 120, q, 8);
  int i;

  for (i = 0; i < n || i < m; i++) {
    if (i < n)
      b_line(&hub, &hub, REQID, "AB-1", i == 0, i < n - 1, p[i]);
    if (i < m)
      b_line(&hub, &store_x, REQID, "AB-1", i == 0, i < m - 1, q[i]);
  }
  assert_int_equal(copies_reading(req->leg.msgs, "AB-1", long_row), 1);
  assert_int_equal(copies_reading(req->leg.msgs, "AB-1", other_row), 1);
  assert_int_equal(chunks_held(), 0);
}

/** Two rows whose msgids are as long as a msgid can be (63 bytes) and
 * differ only in the last byte, interleaved: each keeps its whole msgid
 * and its own text. */
static void the_longest_msgids_are_kept_whole(void **state)
{
  char p[8][600], q[8][600], id1[HISTORY_MSGID_LEN], id2[HISTORY_MSGID_LEN];
  int n = b64_pieces(long_row, 120, p, 8);
  int m = b64_pieces(other_row, 120, q, 8);
  int i;

  memset(id1, 'A', sizeof(id1) - 1);
  id1[sizeof(id1) - 1] = '\0';
  strcpy(id2, id1);
  id2[sizeof(id2) - 2] = 'B';
  for (i = 0; i < n || i < m; i++) {
    if (i < n)
      b_line(&hub, &store_x, REQID, id1, i == 0, i < n - 1, p[i]);
    if (i < m)
      b_line(&hub, &store_x, REQID, id2, i == 0, i < m - 1, q[i]);
  }
  assert_int_equal(copies_reading(req->leg.msgs, id1, long_row), 1);
  assert_int_equal(copies_reading(req->leg.msgs, id2, other_row), 1);
  assert_int_equal(chunks_held(), 0);
}

/** One CH WB line from @a forwarder over @a link: the first (@a first)
 * or a continuation, with "+" when @a more. */
static void wb_line(struct Client *link, struct Client *forwarder,
                    const char *msgid, int first, int more, const char *b64)
{
  char *parv[12];
  int parc = 0;

  parv[parc++] = cli_name(forwarder);
  parv[parc++] = "WB";
  parv[parc++] = "#chan";
  parv[parc++] = (char *)msgid;
  if (first) {
    parv[parc++] = "1700000001.000";
    parv[parc++] = "ann!a@h";
    parv[parc++] = "ann";
    parv[parc++] = "P";              /* HISTORY_PRIVMSG */
  }
  if (more)
    parv[parc++] = "+";
  parv[parc++] = (char *)b64;
  parv[parc] = NULL;
  ms_chathistory(link, forwarder, parc, parv);
}

/** Two servers forward the same row to this store at once, in pieces
 * that take turns (copies two words apart): each forwarded copy is
 * stored as its forwarder sent it. */
static void two_forwarders_interleaved_on_one_link(void **state)
{
  char p[8][600], q[8][600];
  int n = b64_pieces(long_row, 120, p, 8);
  int m = b64_pieces(other_row, 120, q, 8);
  int i;

  assert_true(n >= 3 && m >= 3);
  for (i = 0; i < n || i < m; i++) {
    if (i < n)
      wb_line(&hub, &store_x, "AB-1", i == 0, i < n - 1, p[i]);
    if (i < m)
      wb_line(&hub, &store_y, "AB-1", i == 0, i < m - 1, q[i]);
  }
  assert_int_equal(nstored, 2);
  assert_true((!strcmp(stored[0], long_row) && !strcmp(stored[1], other_row))
              || (!strcmp(stored[0], other_row) && !strcmp(stored[1], long_row)));
}

/** The request's end takes every responder's unfinished pieces with it,
 * and nobody else's. */
static void the_request_s_end_takes_its_pieces(void **state)
{
  char p[8][600];
  struct FedRequest *later;

  (void)b64_pieces(long_row, 120, p, 8);
  b_line(&hub, &store_x, REQID, "AB-1", 1, 1, p[0]);
  b_line(&hub, &store_y, REQID, "AB-1", 1, 1, p[0]);
  b_line(&hub, &store_y, REQID "K", "AB-2", 1, 1, p[0]);
  later = MyCalloc(1, sizeof(*later));
  strcpy(later->reqid, "ABq10");
  strcpy(later->target, "#chan");
  fed_requests[1] = later;
  b_line(&hub, &store_x, "ABq10", "AB-1", 1, 1, p[0]);
  assert_int_equal(chunks_held(), 4);
  free_fed_request(req);
  req = NULL;
  assert_int_equal(chunks_held(), 1);
  free_fed_request(later);
  assert_int_equal(chunks_held(), 0);
}

/* ------------------------------------------------------------------ */
/* Declarations end with their responder's answer (H5 round 2)         */
/* ------------------------------------------------------------------ */

/** One CH C line from @a store: @a child is declared under @a parent. */
static void c_line(struct Client *store, const char *reqid, const char *parent,
                   const char *child)
{
  char *parv[] = { cli_name(store), "C", (char *)reqid, (char *)parent,
                   (char *)child, NULL };

  ms_chathistory(&hub, store, 5, parv);
}

/** One bare CH E line from @a store for @a reqid. */
static void e_line(struct Client *store, const char *reqid)
{
  char *parv[] = { cli_name(store), "E", (char *)reqid, "0", NULL };

  ms_chathistory(&hub, store, 4, parv);
}

/** A responder's E ends its answer: what it declared and never sent goes,
 * on each leg, and another responder's declarations stay. */
static void a_responder_s_e_drops_what_it_declared(void **state)
{
  req->servers_pending = 2;
  req->k_pending = 1;
  c_line(&store_x, REQID, "P", "C1");
  c_line(&store_y, REQID, "P", "C2");
  c_line(&store_x, REQID "K", "P", "C3");
  assert_int_equal(req->leg.ndecl, 2);
  assert_int_equal(req->k_decl_count, 1);
  e_line(&store_x, REQID);
  assert_int_equal(req->leg.ndecl, 1);
  assert_string_equal(req->leg.decl[0].child, "C2");
  e_line(&store_x, REQID "K");
  assert_int_equal(req->k_decl_count, 0);
}

/** A REDACT lost on the page leg, even declared, names no target this
 * request knows (a page leg's CH C parent is where the row is spliced):
 * it is noted, and the page fails closed at its close unless another
 * copy of it came intact (hm_leg_settle_lost). */
static void a_lost_page_redact_fails_closed(void **state)
{
  row_type = "11";                     /* HISTORY_REDACT */
  c_line(&store_x, REQID, "P", "D1");
  b_line(&hub, &store_x, REQID, "D1", 1, 0, "!!!!");   /* will not decode */
  assert_int_equal(rows_lost, 1);
  assert_false(req->leg.side.lost);
  assert_int_equal(req->leg.lost_rdx.n, 1);
  assert_string_equal(req->leg.lost_rdx.ids[0], "D1");
  assert_int_equal(req->leg.ndecl, 0);
  fed_seed_side(req, NULL);                         /* no copy came */
  assert_true(req->leg.side.lost);
}

/* ------------------------------------------------------------------ */
/* A row lost from one store while another's copy is held (H5 round 3) */
/* ------------------------------------------------------------------ */

static int completed_cut = -1;    /**< req->cut as the completion saw it */

static void note_completion(struct FedRequest *r)
{
  completed_cut = r->cut;
}

/** The request ends: its completion sees what the page holds. */
static void request_completes(void)
{
  completed_cut = -1;
  req->completion_cb = note_completion;
  complete_fed_request(req);
}

/** Another request's long rows take every reassembly slot. */
static struct FedRequest *the_table_is_full(const char *b64)
{
  struct FedRequest *other = MyCalloc(1, sizeof(*other));
  char id[16];
  int i;

  strcpy(other->reqid, "ABq10");
  strcpy(other->target, "#chan");
  fed_requests[1] = other;
  for (i = 0; i < MAX_PENDING_CHUNKS; i++) {
    snprintf(id, sizeof(id), "AB-F%d", i);
    b_line(&hub, &store_y, "ABq10", id, 1, 1, b64);
  }
  assert_int_equal(chunks_held(), MAX_PENDING_CHUNKS);
  return other;
}

static void the_table_frees(struct FedRequest *other)
{
  free_fed_request(other);
  fed_requests[1] = NULL;
  assert_int_equal(chunks_held(), 0);
}

/** Store X's copy of a long row finds the reassembly table full and is
 * lost before it is read; store Y's copy arrives whole.  The page holds
 * the row, so it is not partial. */
static void a_lost_copy_of_a_held_row_is_not_partial(void **state)
{
  char p[8][600];
  int n = b64_pieces(long_row, 120, p, 8), i;
  struct FedRequest *other = the_table_is_full(p[0]);

  b_line(&hub, &store_x, REQID, "AB-1", 1, 1, p[0]);
  for (i = 1; i < n; i++)
    b_line(&hub, &store_x, REQID, "AB-1", 0, i < n - 1, p[i]);
  assert_int_equal(rows_lost, 1);
  the_table_frees(other);
  for (i = 0; i < n; i++)
    b_line(&hub, &store_y, REQID, "AB-1", i == 0, i < n - 1, p[i]);
  assert_int_equal(rows_reading(req->leg.msgs, "AB-1", long_row), 1);
  request_completes();
  assert_int_equal(completed_cut, 0);
}

/** The same row lost with no other copy: the page is partial. */
static void a_lost_row_with_no_copy_is_partial(void **state)
{
  char p[8][600];
  struct FedRequest *other;

  (void)b64_pieces(long_row, 120, p, 8);
  other = the_table_is_full(p[0]);
  b_line(&hub, &store_x, REQID, "AB-1", 1, 1, p[0]);
  assert_int_equal(rows_lost, 1);
  the_table_frees(other);
  request_completes();
  assert_int_equal(completed_cut, 1);
}

/** This store holds the row a peer's lost copy was of: not partial. */
static void a_lost_copy_of_a_local_row_is_not_partial(void **state)
{
  char p[8][600];
  struct FedRequest *other;

  (void)b64_pieces(long_row, 120, p, 8);
  req->local_msgs = MyCalloc(1, sizeof(*req->local_msgs));
  strcpy(req->local_msgs->msgid, "AB-1");
  other = the_table_is_full(p[0]);
  b_line(&hub, &store_x, REQID, "AB-1", 1, 1, p[0]);
  the_table_frees(other);
  request_completes();
  assert_int_equal(completed_cut, 0);
}

/* ------------------------------------------------------------------ */
/* The page leg through ms_chathistory (H5 round 3)                    */
/* ------------------------------------------------------------------ */

/** Three stores send the same row at the same time: one row is held and
 * counted, and the page is neither cut nor truncated. */
static void copies_of_a_page_row_count_once(void **state)
{
  char p[8][600];
  struct Client *stores[3] = { &store_x, &store_y, &hub };
  int i;

  (void)b64_pieces("short", 120, p, 8);
  same_time = 1;
  for (i = 0; i < 3; i++)
    b_line(&hub, stores[i], REQID, "AB-1", 1, 0, p[0]);
  assert_int_equal(copies(req->leg.msgs, "AB-1"), 1);
  assert_int_equal(req->leg.rows, 1);
  assert_false(req->cut);
  assert_false(req->fed_truncated);
}

/** The same at the row cap: the first copy takes the last slot, and the
 * others, copies, cost nothing. */
static void copies_reaching_a_full_page_leg_are_not_cut(void **state)
{
  char p[8][600];
  struct Client *stores[3] = { &store_x, &store_y, &hub };
  int i;

  (void)b64_pieces("short", 120, p, 8);
  same_time = 1;
  req->leg.rows = MAX_FED_MESSAGES - 1;
  for (i = 0; i < 3; i++)
    b_line(&hub, stores[i], REQID, "AB-1", 1, 0, p[0]);
  assert_int_equal(copies(req->leg.msgs, "AB-1"), 1);
  assert_int_equal(req->leg.rows, MAX_FED_MESSAGES);
  assert_false(req->cut);
  assert_false(req->fed_truncated);
}

/** A REDACT lost from store X whose copy came whole from store Y: the
 * settle step (fed_seed_side) finds Y's copy, and the page stays open. */
static void a_lost_page_redact_with_a_copy_leaves_the_page_open(void **state)
{
  char p[8][600];

  (void)b64_pieces("AB-5 :spam", 120, p, 8);
  row_type = "11";                     /* HISTORY_REDACT */
  same_time = 1;
  b_line(&hub, &store_x, REQID, "D1", 1, 0, "!!!!");   /* will not decode */
  b_line(&hub, &store_y, REQID, "D1", 1, 0, p[0]);
  assert_int_equal(rows_lost, 1);
  assert_int_equal(copies(req->leg.msgs, "D1"), 1);
  fed_seed_side(req, NULL);
  assert_false(req->leg.side.lost);
  assert_int_equal(req->leg.lost_rdx.n, 0);
}

/* ------------------------------------------------------------------ */
/* A semantic match lends no reply tag (H5 round 3)                    */
/* ------------------------------------------------------------------ */

/** A TAGMSG of ours, @a msgid at 5.000 from s, with @a tags. */
static struct HistoryMessage *tagmsg(const char *msgid, const char *tags)
{
  struct HistoryMessage *m = MyCalloc(1, sizeof(*m));

  strcpy(m->msgid, msgid);
  strcpy(m->timestamp, "5.000");
  strcpy(m->sender, "s!u@h");
  m->type = HISTORY_TAGMSG;
  strcpy(m->client_tags, tags);
  return m;
}

/** A page federated for its context only: a peer's TAGMSG under another
 * msgid, from the same sender in the same millisecond, matches a local
 * one only semantically and may be another message.  The local row,
 * which has tags of its own, takes no reply tag from it. */
static void a_context_only_page_lends_no_reply_across_msgids(void **state)
{
  struct HistoryMessage *local = tagmsg("A-1", "+typing=done"), *ctx;

  req->leg.msgs = tagmsg("A-2", "+draft/react=x;+draft/reply=P");
  req->leg.rows = 1;
  ctx = context_only_peer_rows(req, local, NULL);
  assert_null(ctx);
  assert_string_equal(local->client_tags, "+typing=done");
  /* the same message, its reply trimmed off here: lent */
  strcpy(req->leg.msgs->msgid, "A-1");
  ctx = context_only_peer_rows(req, local, NULL);
  assert_string_equal(local->client_tags, "+typing=done;+draft/reply=P");
  history_free_messages(local);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(one_responder_s_pieces_make_the_row, setup, teardown),
    cmocka_unit_test_setup_teardown(two_responders_interleaved_on_one_link, setup, teardown),
    cmocka_unit_test_setup_teardown(two_responders_over_two_links_out_of_step, setup, teardown),
    cmocka_unit_test_setup_teardown(pieces_cut_at_different_places_stay_apart, setup, teardown),
    cmocka_unit_test_setup_teardown(the_children_leg_keeps_responders_apart, setup, teardown),
    cmocka_unit_test_setup_teardown(a_full_children_leg_still_takes_a_copy_s_tags, setup, teardown),
    cmocka_unit_test_setup_teardown(a_k_redact_dropped_unlisted_keeps_its_target, setup, teardown),
    cmocka_unit_test_setup_teardown(copies_of_a_child_count_once, setup, teardown),
    cmocka_unit_test_setup_teardown(a_continuation_never_joins_another_store_s_row, setup, teardown),
    cmocka_unit_test_setup_teardown(a_direct_link_s_pieces_stay_its_own, setup, teardown),
    cmocka_unit_test_setup_teardown(the_longest_msgids_are_kept_whole, setup, teardown),
    cmocka_unit_test_setup_teardown(two_forwarders_interleaved_on_one_link, setup, teardown),
    cmocka_unit_test_setup_teardown(the_request_s_end_takes_its_pieces, setup, teardown),
    cmocka_unit_test_setup_teardown(a_responder_s_e_drops_what_it_declared, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lost_page_redact_fails_closed, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lost_page_redact_with_a_copy_leaves_the_page_open, setup, teardown),
    cmocka_unit_test_setup_teardown(copies_of_a_page_row_count_once, setup, teardown),
    cmocka_unit_test_setup_teardown(copies_reaching_a_full_page_leg_are_not_cut, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lost_copy_of_a_held_row_is_not_partial, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lost_row_with_no_copy_is_partial, setup, teardown),
    cmocka_unit_test_setup_teardown(a_lost_copy_of_a_local_row_is_not_partial, setup, teardown),
    cmocka_unit_test_setup_teardown(a_context_only_page_lends_no_reply_across_msgids, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* The rest of the ircd: never reached from the CH B path              */
/* ------------------------------------------------------------------ */

static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  fail_msg("reached %s", what);
  abort();
}

char *history_forward_split(char *p0, char **p1) { *p1 = NULL; return p0; }
const char *inttobase64(char *p0, unsigned int p1, unsigned int p2) { never("inttobase64"); }
const char *presence_anchor_for(const struct Client *p0, int *p1) { never("presence_anchor_for"); }
enum rdx_retry rdx_retry_decide(enum rdx_wm p0, int p1) { never("rdx_retry_decide"); }
enum rdx_wm rdx_watermark_decide(int p0, int p1, int p2, int p3, uint64_t p4, uint64_t p5, uint64_t *p6) { never("rdx_watermark_decide"); }
int chathistory_ephemeral_has_target(struct Client *p0, const char *p1) { never("chathistory_ephemeral_has_target"); }
int chathistory_ephemeral_targets(struct Client *p0, uint64_t p1, struct HistoryTarget **p2) { never("chathistory_ephemeral_targets"); }
int history_attach_context(const char *p0, struct HistoryMessage *p1) { never("history_attach_context"); }
int history_attach_context_max(const char *p0, struct HistoryMessage *p1, int p2, int p3) { never("history_attach_context_max"); }
int history_between_descending(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4) { never("history_between_descending"); }
int history_deserialize_record(const void *p0, size_t p1, struct HistoryMessage *p2) { never("history_deserialize_record"); }
int history_has_channel(const char *p0) { return 1; }
int history_has_msgid(const char *p0) { return 0; }
int history_identity_pm_targets(const char *p0, uint64_t p1, uint64_t p2, int p3, int p4, struct HistoryTarget **p5, history_target_filter_fn p6, void *p7) { never("history_identity_pm_targets"); }
int history_is_available(void) { never("history_is_available"); }
int history_lookup_live_message(const char *p0, const char *p1, struct HistoryMessage **p2) { never("history_lookup_live_message"); }
int history_message_is_redacted_view(struct HistoryView *p0, const char *p1, const char *p2) { never("history_message_is_redacted_view"); }
int history_msgid_ref_timestamp(const char *p0, const char *p1, char *p2) { never("history_msgid_ref_timestamp"); }
int history_pm_identity_matches(struct Client *p0, const char *p1, size_t p2) { never("history_pm_identity_matches"); }
int history_pm_index_whole(void) { never("history_pm_index_whole"); }
int history_pm_target_has_sessid(const char *p0, const char *p1) { never("history_pm_target_has_sessid"); }
int history_query_after(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_after"); }
int history_query_around(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5, int *p6) { never("history_query_around"); }
int history_query_before(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_before"); }
int history_query_between(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4, int p5, struct HistoryMessage **p6, struct HistoryRowFilter *p7) { never("history_query_between"); }
int history_query_latest(const char *p0, enum HistoryRefType p1, const char *p2, int p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_latest"); }
int history_redact_index_scan(uint64_t p0, int p1, history_rdx_cb p2, void *p3, int *p4) { never("history_redact_index_scan"); }
int history_redact_lookup(struct HistoryRedactLookup *p0, const char *p1, const char *p2, int p3) { never("history_redact_lookup"); }
int history_redact_message(const char *p0, const char *p1) { never("history_redact_message"); }
int history_redact_watermark_set(const char *p, uint64_t p0) { never("history_redact_watermark_set"); }
void history_redact_watermark_touch(const char *p, time_t b) { (void)b; never("history_redact_watermark_touch"); }
int history_ref_to_unix(const char *p0, char *p1, size_t p2) { never("history_ref_to_unix"); }
/* The store, for the forwarded rows: what was stored, in order. */
#define STORED_MAX 8

int history_store_message(const char *msgid, const char *ts, const char *target,
                          const char *orig, const char *sender, const char *account,
                          enum HistoryMessageType type, const char *content,
                          const char *tags, const char *owner)
{
  assert_true(nstored < STORED_MAX);
  snprintf(stored[nstored++], sizeof(stored[0]), "%s", content);
  return 1;   /* not a new channel's first row: no CH A + */
}
int history_target_latest(const char *p0, char *p1, size_t p2) { never("history_target_latest"); }
int history_unix_to_iso(const char *p0, char *p1, size_t p2) { never("history_unix_to_iso"); }
int htc_owner_key(char *p0, size_t p1, const char *p2, const struct irc_in_addr *p3, const char *p4) { return -1; }
int presence_filter_messages(struct Client *p0, const char *p1, struct HistoryMessage **p2, int p3, int p4) { never("presence_filter_messages"); }
int presence_was_present(const char *p0, int p1, const char *p2, int64_t p3) { never("presence_was_present"); }
int rdx_reply_parse(int p0, char **p1, struct rdx_reply *p2) { never("rdx_reply_parse"); }
int rdx_retry_next_delay(int p0) { never("rdx_retry_next_delay"); }
int redact_apply_row(struct Client *p0, struct Channel *p1, const char *p2, const char *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, int p8) { never("redact_apply_row"); }
int redact_row_judge(const char *p0, const char *p1) { never("redact_row_judge"); }
int replay_pm_display_nick(struct Client *p0, const char *p1, char *p2, size_t p3) { never("replay_pm_display_nick"); }
int replay_pm_nick_map_find(const struct PmNickMap *p0, const char *p1, char *p2, size_t p3) { never("replay_pm_nick_map_find"); }
int replay_pm_pair_for_nick(struct Client *p0, const char *p1, char *p2, size_t p3) { never("replay_pm_pair_for_nick"); }
size_t ch_ad_letters(const char *p0, char *p1, size_t p2) { never("ch_ad_letters"); }
size_t client_find_by_session_id(const char *p0, struct Client **p1, size_t p2) { never("client_find_by_session_id"); }
struct Channel *hSeekChannel(const char *p0) { return NULL; }
struct Client *findNUser(const char *p0) { never("findNUser"); }
struct Client *hSeekClient(const char *p0, int p1) { never("hSeekClient"); }
struct ConfItem *find_conf_byhost(struct SLink *p0, const char *p1, int p2) { never("find_conf_byhost"); }
struct HistoryRedactLookup *history_redact_lookup_open(void) { never("history_redact_lookup_open"); }
struct HistoryRowFilter *presence_query_filter_hook(struct PresenceQueryFilter *p0) { never("presence_query_filter_hook"); }
struct HistoryView *history_view_open(void) { never("history_view_open"); }
struct Membership *find_member_link(struct Channel *p0, const struct Client *p1) { never("find_member_link"); }
struct PmNickMap *replay_pm_nick_map(struct Client *p0) { never("replay_pm_nick_map"); }
struct PresenceQueryFilter *presence_query_filter_open(struct Client *p0, const char *p1, int p2, int *p3) { never("presence_query_filter_open"); }
struct Timer *timer_init(struct Timer *p0) { never("timer_init"); }
time_t history_live_incarnation(const char *p0) { never("history_live_incarnation"); }
time_t stale_limit(void) { never("stale_limit"); }
/* "<seconds>.<ms>", for context_only_peer_rows' span. */
uint64_t history_parse_ms(const char *p0)
{
  char *dot;
  uint64_t ms = strtoull(p0, &dot, 10) * 1000ULL;

  return *dot == '.' ? ms + strtoull(dot + 1, NULL, 10) : ms;
}
uint64_t history_redact_watermark_get(const char *p0) { never("history_redact_watermark_get"); }
/* The stores' table indexes (server_ad_index): any distinct numbers. */
unsigned int base64toint(const char *p0)
{
  static const char *const known[] = { "AB", "CD", "EF", "GH", "IJ" };
  unsigned int i;

  for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
    if (!strcmp(p0, known[i]))
      return i + 1;
  never("base64toint");
}
unsigned int ch_ad_features(const char *p0) { never("ch_ad_features"); }
unsigned int ch_e_flags(const char *p0) { return 0; }
void add_isupport_i(const char *p0, int p1) { never("add_isupport_i"); }
void del_isupport(const char *p0) { never("del_isupport"); }
void history_format_ms(char *p0, size_t p1, uint64_t p2) { never("history_format_ms"); }
void history_free_targets(struct HistoryTarget *p0) { never("history_free_targets"); }
void history_pm_identity(struct Client *p0, char *p1, size_t p2) { never("history_pm_identity"); }
void history_recv_link_up(void) { never("history_recv_link_up"); }
void history_recv_peers_linked(int p0) { never("history_recv_peers_linked"); }
int history_recv_absences_put(const char *p0, time_t p1, const int64_t *p2, int p3) { never("history_recv_absences_put"); }
void history_redact_lookup_close(struct HistoryRedactLookup *p0) { never("history_redact_lookup_close"); }
void history_view_close(struct HistoryView *p0) { never("history_view_close"); }
void presence_query_filter_close(struct PresenceQueryFilter *p0) { never("presence_query_filter_close"); }
void replay_pm_nick_map_free(struct PmNickMap *p0) { never("replay_pm_nick_map_free"); }
void replay_start_batch(struct Client *p0, const char *p1, struct HistoryMessage *p2, int p3, int p4, const char *p5, int p6, const char *p7, unsigned int p8) { never("replay_start_batch"); }
void send_isupport_update(void) { never("send_isupport_update"); }
void sendcmdto_one(struct Client *p0, const char *p1, const char *p2, struct Client *p3, const char *p4, ...) { never("sendcmdto_one"); }
void sendcmdto_one_ctags(struct Client *p0, const char *p1, const char *p2, struct Client *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, ...) { never("sendcmdto_one_ctags"); }
void sendcmdto_serv_butone_v3(struct Client *p0, const char *p1, const char *p2, struct Client *p3, const char *p4, ...) { never("sendcmdto_serv_butone_v3"); }
void sendrawto_one(struct Client *p0, const char *p1, ...) { never("sendrawto_one"); }
void store_job_start(struct StoreJob *p0) { never("store_job_start"); }
void timer_add(struct Timer *p0, EventCallBack p1, void *p2, enum TimerType p3, time_t p4) { never("timer_add"); }
void timer_del(struct Timer *p0) { never("timer_del"); }
