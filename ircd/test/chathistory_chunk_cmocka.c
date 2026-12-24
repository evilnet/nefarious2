/*
 * chathistory_chunk_cmocka.c - a federated row that comes in pieces
 *
 * A storage server answers a page (CH Q) with one line per row; a row
 * whose base64 does not fit one line goes as a CH B first line ("+": more
 * follows) and continuation lines, the last without "+".  The requester
 * puts the pieces together in pending_chunks (m_chathistory.c) and, at
 * the last one, decodes the row into the request.
 *
 * The stores asked hold the same rows (each answers under its own id,
 * the request's and its numeric, but an older origin sends them all the
 * same one), so with two or more responders the same row can come in
 * pieces from two of them at once -- over two links, or interleaved by a
 * hub on one.  Each responder's pieces belong to its own row: a continuation is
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
 * The request ends when every store it asked has sent its last line (CH
 * E) or left (H6).  Each store owes one E per leg it was asked on: an E
 * from a store not asked there, a second one, or one after the store was
 * counted off as it left changes nothing, flags included; a departure
 * that leaves nothing to wait for moves the request's timer to now.  A
 * hop that gets a query addressed to a store it no longer knows drops it:
 * it neither forwards it, nor answers it from its own store, nor sends
 * anything back for it.  A store asked twice on one leg still owes one E,
 * and a SEARCH line is measured with the id it goes out under.
 *
 * m_chathistory.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections (as chathistory_search_job_cmocka does), so
 * the program keeps ms_chathistory() and what it reaches.  Only the CH B
 * and CH E paths may run: the rest of the ircd is named at the end of this
 * file so the program links, and fails the case if it is reached.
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
static struct Client store_z;     /**< a third, numeric KL */
static struct Client requester;   /**< a user here, ABAAC (findNUser) */
static struct User requester_user;

struct Client *FindNServer(const char *numeric)
{
  if (!strcmp(numeric, "AB"))
    return &me;
  if (!strcmp(numeric, "CD"))
    return &store_x;
  if (!strcmp(numeric, "EF"))
    return &store_y;
  if (!strcmp(numeric, "KL"))
    return &store_z;
  return NULL;
}

static int rows_lost;             /**< "lost a peer's row" notices */
/* A request's timer: deleted when it completes early, moved to expire now
 * when a departure leaves it nothing to wait for. */
static int timer_dels, timer_chgs;
static time_t timer_chg_to;
static int nstored;               /**< rows the store took (CH W/WB) */
static char stored[8][HISTORY_CONTENT_LEN];

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  if (strstr(fmt, "lost a peer's row"))
    rows_lost++;
}

void debug(int level, const char *form, ...) {}
static int timeout;               /**< FEAT_CHATHISTORY_TIMEOUT */
int feature_int(enum Feature feat) { return feat == FEAT_CHATHISTORY_TIMEOUT ? timeout : 0; }
static int children_on;           /**< FEAT_CHATHISTORY_FED_CHILDREN */
static int federation_on;         /**< FEAT_CHATHISTORY_FEDERATION */
int feature_bool(enum Feature feat)
{
  return feat == FEAT_CHATHISTORY_STORE
         || (feat == FEAT_CHATHISTORY_FED_CHILDREN && children_on)
         || (feat == FEAT_CHATHISTORY_FEDERATION && federation_on);
}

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

/** Set while a case's stores are taken as asked whenever they answer (the
 * cases before H6's owed check); the H6 cases ask their stores themselves
 * (asked_x_and_y) and clear it. */
static int auto_owe;

/* What the handler sent (sendcmdto_one, below). */
static int nsends, sends_expected;
static char sent[8][512];        /**< what sendcmdto_one sent, the first 8 */
static struct Client *sent_to[8];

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
  server_is(&store_z, "z.test", "KL", &hub_con);
  memset(&requester, 0, sizeof(requester));
  memset(&requester_user, 0, sizeof(requester_user));
  cli_status(&requester) = STAT_USER;
  strcpy(cli_yxx(&requester), "AAC");
  cli_user(&requester) = &requester_user;
  requester_user.server = &me;
  for (i = 0; i < MAX_PENDING_CHUNKS; i++)
    assert_null(pending_chunks[i]);
  rows_lost = 0;
  nstored = 0;
  auto_owe = 1;
  row_type = "0";
  same_time = 0;
  request_starts();
  return 0;
}

static int teardown(void **state)
{
  int n = nsends, expected = sends_expected;

  /* Reset first: a case that failed leaves the next one its own start. */
  nsends = sends_expected = 0;
  if (req)
    free_fed_request(req);
  req = NULL;
  clear_server_ad(&store_z);   /* a third store for one case only */
  assert_int_equal(n, expected);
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

/** The id @a reqid (REQID, or REQID "K" for the children leg) went out
 * under to @a store (fed_wire_id), into @a buf; one with a '.' already is
 * the id as given (a reply under another store's id). */
static const char *wire_id(char *buf, size_t len, struct Client *store, const char *reqid)
{
  if (strchr(reqid, '.'))
    snprintf(buf, len, "%s", reqid);
  else
    snprintf(buf, len, "%s.%s", reqid, cli_yxx(store));
  if (auto_owe) {
    int k = reqid[strlen(REQID)] == 'K';
    int si = base64toint(cli_yxx(store));

    FlagSet(k ? &req->k_owed : &req->owed, si);
  }
  return buf;
}

/** One CH B line from @a store over @a link: the first (@a first) or a
 * continuation, with "+" when @a more. */
static void b_line(struct Client *link, struct Client *store, const char *reqid,
                   const char *msgid, int first, int more, const char *b64)
{
  char *parv[12], wid[48];
  int parc = 0;

  parv[parc++] = cli_name(store);
  parv[parc++] = "B";
  parv[parc++] = (char *)wire_id(wid, sizeof(wid), store, reqid);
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

/** The children leg asks each of @a n stores the children of AB-0
 * (fed_note_asked: each owes the leg its E), and each declares AB-1 under
 * it (CH C <reqid>K), a TAGMSG. */
static void k_leg_declared(struct Client **stores, int n)
{
  int i;

  req->k_ids = MyCalloc(1, sizeof(*req->k_ids));
  strcpy(req->k_ids[0], "AB-0");
  req->k_id_count = 1;
  for (i = 0; i < n; i++) {
    fed_note_asked(req, stores[i], 1);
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
  FlagSet(&later->owed, base64toint(cli_yxx(&store_x)));   /* it asked X */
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

/** One CH C line from @a store, under the id @a reqid went out to it
 * with (wire_id): @a child is declared under @a parent. */
static void c_line(struct Client *store, const char *reqid, const char *parent,
                   const char *child)
{
  char wid[48];
  char *parv[] = { cli_name(store), "C",
                   (char *)wire_id(wid, sizeof(wid), store, reqid),
                   (char *)parent, (char *)child, NULL };

  ms_chathistory(&hub, store, 5, parv);
}

static void e_line(struct Client *link, struct Client *store, const char *reqid,
                   const char *flags);

/** A responder's E ends its answer: what it declared and never sent goes,
 * on each leg, and another responder's declarations stay. */
static void a_responder_s_e_drops_what_it_declared(void **state)
{
  auto_owe = 0;
  fed_note_asked(req, &store_x, 0);
  fed_note_asked(req, &store_y, 0);
  fed_note_asked(req, &store_x, 1);
  c_line(&store_x, REQID, "P", "C1");
  c_line(&store_y, REQID, "P", "C2");
  c_line(&store_x, REQID "K", "P", "C3");
  assert_int_equal(req->leg.ndecl, 2);
  assert_int_equal(req->k_decl_count, 1);
  e_line(&hub, &store_x, REQID, NULL);
  assert_int_equal(req->leg.ndecl, 1);
  assert_string_equal(req->leg.decl[0].child, "C2");
  e_line(&hub, &store_x, REQID "K", NULL);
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
  fed_note_asked(other, &store_y, 0);   /* it asked Y */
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

/* ------------------------------------------------------------------ */
/* Who still owes the request its CH E (H6)                            */
/* ------------------------------------------------------------------ */

static int completions;          /**< the request's completion ran */

static void completed(struct FedRequest *r)
{
  completions++;
}

/** The request asked X and Y for their page, and X for the children of a
 * row, its timer running. */
static void asked_x_and_y(void)
{
  auto_owe = 0;
  fed_note_asked(req, &store_x, 0);
  fed_note_asked(req, &store_y, 0);
  fed_note_asked(req, &store_x, 1);
  assert_int_equal(req->servers_pending, 2);   /* counted as asked */
  assert_int_equal(req->k_pending, 1);
  req->completion_cb = completed;
  req->timer_active = 1;
  completions = timer_dels = timer_chgs = 0;
}

/** One CH E line from @a store over @a link: its last line for @a reqid,
 * with @a flags (NULL: none). */
static void e_line(struct Client *link, struct Client *store, const char *reqid,
                   const char *flags)
{
  char *parv[6], wid[48];
  int parc = 0;

  parv[parc++] = cli_name(store);
  parv[parc++] = "E";
  parv[parc++] = (char *)wire_id(wid, sizeof(wid), store, reqid);
  parv[parc++] = "0";
  if (flags)
    parv[parc++] = (char *)flags;
  parv[parc] = NULL;
  ms_chathistory(link, store, parc, parv);
}

/** A hop that was never asked sends an E of its own (one a release older
 * answered for itself when it had lost X while X's query was on its way;
 * this build's drops such a query), and X then left: the hop's E counts
 * for nobody, X is counted off, and the request still waits for Y, whose
 * rows are not lost. */
static void an_e_from_a_store_not_asked_changes_nothing(void **state)
{
  unsigned long off = fed_stores_counted_off;

  asked_x_and_y();
  e_line(&hub, &hub, REQID, "U");
  assert_int_equal(req->servers_pending, 2);
  assert_false(req->cut);
  clear_server_ad(&store_x);
  assert_int_equal(req->servers_pending, 1);
  assert_true(req->cut);
  assert_int_equal(fed_stores_counted_off, off + 1);   /* STATS shows it */
  e_line(&hub, &store_x, REQID, NULL);           /* late: counted off */
  assert_int_equal(req->servers_pending, 1);
  assert_int_equal(completions, 0);
  e_line(&hub, &store_y, REQID, NULL);
  assert_int_equal(req->servers_pending, 0);
  assert_int_equal(req->k_pending, 0);            /* X's children: gone too */
  assert_int_equal(completions, 1);
}

/** An older hub, asked itself, answers X's query under its own prefix
 * after losing X (H6): the id names X, so it settles neither X nor the
 * hub, whose own E still counts. */
static void a_hub_answering_another_store_s_id_settles_nothing(void **state)
{
  unsigned long refused = fed_replies_refused;

  asked_x_and_y();
  fed_note_asked(req, &hub, 0);
  e_line(&hub, &hub, REQID "." "CD", "U");          /* X's id, from the hub */
  assert_int_equal(req->servers_pending, 3);
  assert_int_equal(fed_replies_refused, refused + 1);   /* STATS shows it */
  assert_false(req->cut);
  e_line(&hub, &hub, REQID, NULL);                  /* its own */
  assert_int_equal(req->servers_pending, 2);
}

/** A store counted off adds no more rows: a body under its id that comes
 * after its departure (a relay that learned a new server on its numeric)
 * is dropped. */
static void a_row_after_a_store_is_counted_off_is_dropped(void **state)
{
  char p[8][600];

  (void)b64_pieces("short", 120, p, 8);
  asked_x_and_y();
  clear_server_ad(&store_x);
  b_line(&hub, &store_x, REQID, "AB-1", 1, 0, p[0]);
  assert_int_equal(copies(req->leg.msgs, "AB-1"), 0);
  b_line(&hub, &store_y, REQID, "AB-1", 1, 0, p[0]);
  assert_int_equal(copies(req->leg.msgs, "AB-1"), 1);
}

/** A second E from a store changes nothing: not its count, nor its
 * flags (an unanswered or truncated mark it did not send the first time). */
static void a_second_e_changes_nothing(void **state)
{
  asked_x_and_y();
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID, "TU");
  assert_int_equal(req->servers_pending, 1);
  assert_false(req->cut);
  assert_false(req->fed_truncated);
  /* On the children leg: Y was not asked there, X answers once. */
  e_line(&hub, &store_y, REQID "K", NULL);
  assert_int_equal(req->k_pending, 1);
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  assert_int_equal(req->k_pending, 0);
  assert_int_equal(completions, 0);
}

/** X answers its page, then leaves before its children E: context only,
 * counted unanswered, the page not cut for it; Y still owes its page. */
static void a_children_leg_store_leaving_costs_context_only(void **state)
{
  unsigned long unanswered = fed_children_unanswered;

  asked_x_and_y();
  e_line(&hub, &store_x, REQID, NULL);
  clear_server_ad(&store_x);
  assert_int_equal(req->k_pending, 0);
  assert_int_equal(fed_children_unanswered, unanswered + 1);
  assert_false(req->cut);
  assert_int_equal(req->servers_pending, 1);
  assert_int_equal(timer_chgs, 0);
}

/** A store counted off as it leaves never sends the E that ends its
 * answer: what it declared and never sent goes with it, on each leg, as
 * its E would have taken it, and another store's declarations stay. */
static void a_store_counted_off_drops_what_it_declared(void **state)
{
  asked_x_and_y();
  c_line(&store_x, REQID, "P", "C1");
  c_line(&store_y, REQID, "P", "C2");
  c_line(&store_x, REQID "K", "P", "C3");
  assert_int_equal(req->leg.ndecl, 2);
  assert_int_equal(req->k_decl_count, 1);
  clear_server_ad(&store_x);
  assert_int_equal(req->leg.ndecl, 1);
  assert_string_equal(req->leg.decl[0].child, "C2");
  assert_int_equal(req->k_decl_count, 0);
}

/** A store not asked changes nothing at its departure; nor does any store
 * for a request already answered. */
static void a_store_not_waited_for_changes_nothing(void **state)
{
  asked_x_and_y();
  clear_server_ad(&hub);
  e_line(&hub, &store_y, REQID, NULL);
  clear_server_ad(&store_y);
  assert_int_equal(req->servers_pending, 1);
  assert_false(req->cut);
  req->response_sent = 1;
  clear_server_ad(&store_x);
  assert_int_equal(req->servers_pending, 1);
  assert_int_equal(req->k_pending, 1);
  assert_int_equal(timer_chgs, 0);
}

/** X answers both legs, then Y leaves: nothing is left to wait for, so the
 * request's timer is moved to expire now -- completion sends to clients,
 * and this runs inside Y's exit -- and when it does, the page is cut but
 * not timed out (nobody waited for Y). */
static void the_last_asked_store_leaving_completes_the_page(void **state)
{
  struct Event ev;

  asked_x_and_y();
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  clear_server_ad(&store_y);
  assert_int_equal(completions, 0);
  assert_int_equal(timer_chgs, 1);
  assert_int_equal(timer_chg_to, CurrentTime);

  memset(&ev, 0, sizeof(ev));
  ev.ev_type = ET_EXPIRE;
  ev.ev_gen.gen_timer = &req->timer;
  t_data(&req->timer) = req;
  fed_timeout_callback(&ev);
  assert_int_equal(completions, 1);
  assert_true(req->cut);
  assert_false(req->timed_out);
}

/** A hop gets a query addressed to a store it no longer knows (it left
 * while the query was on its way): the query is dropped.  It is not
 * forwarded, not answered from this server's own store as if it were that
 * store's answer (every read of the store here is never()), and nothing
 * goes back to the asker, whichever query it is: a page, a children
 * request's line (more to follow, or its last), the REDACT lookup, the
 * REDACT catch-up, or an older origin's page under a bare id. */
static void a_query_for_a_store_gone_from_here_is_dropped(void **state)
{
  char *page[] = { "a.test", "Q", "#chan", "L", "*", "50", "ABq9.IJ", "IJ", NULL };
  char *kmore[] = { "a.test", "Q", "#chan", "K", "+", "500", "ABq9K.IJ", "IJ", "*",
                    "Pa", "0", "AB-1", NULL };
  char *klast[] = { "a.test", "Q", "#chan", "K", "*", "500", "ABq9K.IJ", "IJ", "*",
                    "Pa", "0", "AB-2", NULL };
  char *exact[] = { "a.test", "Q", "#chan", "X", "MAB-1", "1", "ABq9.IJ", "IJ", NULL };
  char *catchup[] = { "a.test", "Q", "*", "D", "0", "200", "ABq9.IJ", "IJ", NULL };
  char *older[] = { "a.test", "Q", "#chan", "L", "*", "50", "ABq9", "IJ", NULL };

  assert_int_equal(ms_chathistory(&hub, &hub, 8, page), 0);
  assert_int_equal(ms_chathistory(&hub, &hub, 12, kmore), 0);
  assert_int_equal(ms_chathistory(&hub, &hub, 12, klast), 0);
  assert_int_equal(ms_chathistory(&hub, &hub, 8, exact), 0);
  assert_int_equal(ms_chathistory(&hub, &hub, 8, catchup), 0);
  assert_int_equal(ms_chathistory(&hub, &hub, 8, older), 0);
  assert_int_equal(nsends, 0);
}

/** A send site that asks the same store twice on one leg (a loop that
 * visits it again) leaves it owing one E: its E brings the leg to zero,
 * rather than leaving a count the timeout ends as timed_out. */
static void a_store_asked_twice_still_owes_one_e(void **state)
{
  asked_x_and_y();
  fed_note_asked(req, &store_x, 0);
  fed_note_asked(req, &store_x, 1);
  assert_int_equal(req->servers_pending, 2);
  assert_int_equal(req->k_pending, 1);
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_y, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  assert_int_equal(req->servers_pending, 0);
  assert_int_equal(req->k_pending, 0);
  assert_int_equal(completions, 1);
}

/** The SEARCH line is measured as it goes out, under the id of the store
 * it is sent to (fed_wire_id: three bytes past the request's own): a
 * selector that brings the line as sent exactly to the limit fits, one
 * byte more does not -- else msgq would cut its "text=". */
static void a_search_line_is_measured_with_its_wire_id(void **state)
{
  static struct Client user;
  static struct User u;
  static struct Connection ucon;
  struct SearchMatch sm;
  char text[BUFSIZE], line[BUFSIZE * 2];
  const unsigned long reqno = 7;
  size_t fixed, n;
  int len;

  memset(&user, 0, sizeof(user));
  memset(&u, 0, sizeof(u));
  memset(&ucon, 0, sizeof(ucon));
  cli_connect(&user) = &ucon;
  con_client(&ucon) = &user;
  cli_status(&user) = STAT_USER;
  strcpy(cli_yxx(&user), "AAA");
  cli_user(&user) = &u;
  u.server = &me;
  memset(&sm, 0, sizeof(sm));
  sm.text = text;

  /* The line start_fed_search sends store X for request ABq<reqno>, with
   * an empty text: the selector's bytes come on top. */
  text[0] = '\0';
  fixed = (size_t)snprintf(line, sizeof(line),
                           "Q %s S %s %d %s%lu.%s %s %s P%s%s %x :text=",
                           "#chan", "1700000000.000", 50, "AB", reqno, "CD",
                           "CD", "*", "AB", "AAA", requester_type_mask(&user));
  /* "<YY> CH " + line + margin 4 < 510: at most 499 bytes of line. */
  n = 499 - fixed;
  memset(text, 'a', n);
  text[n] = '\0';
  len = snprintf(line, sizeof(line), "Q %s S %s %d %s %s %s P%s%s %x :text=%s",
                 "#chan", "1700000000.000", 50, fed_wire_id("AB7", "CD"), "CD",
                 "*", "AB", "AAA", requester_type_mask(&user), text);
  assert_int_equal(len, 499);       /* the line as sent, at the limit */
  assert_true(search_fed_line_fits(&user, "#chan", "1700000000.000", NULL, 50,
                                   &sm, reqno));
  text[n] = 'a';
  text[n + 1] = '\0';
  assert_false(search_fed_line_fits(&user, "#chan", "1700000000.000", NULL, 50,
                                    &sm, reqno));
}

/* ------------------------------------------------------------------ */
/* The children of a row only a peer holds (H2)                         */
/* ------------------------------------------------------------------ */

static int received;             /**< history_recv_covers() */

static struct HistoryMessage *a_row(const char *msgid, const char *ts)
{
  struct HistoryMessage *m = MyCalloc(1, sizeof(*m));

  strcpy(m->msgid, msgid);
  strcpy(m->timestamp, ts);
  strcpy(m->target, "#chan");
  m->type = HISTORY_PRIVMSG;
  return m;
}

/** X and Y advertise storage with K. */
static void stores_answer_children(void)
{
  struct Client *s[] = { &store_x, &store_y };
  int i;

  for (i = 0; i < 2; i++) {
    struct ChathistoryAd *ad = get_server_ad(s[i]);
    ad->has_advertisement = 1;
    ad->is_storage_server = 1;
    ad->features |= CH_AD_CHILDREN;
  }
}

/** A channel page that asked X and Y, and X for the children of its own
 * row L; Y's page brought P, a row this server never had. */
static void a_page_with_a_peer_only_row(void)
{
  children_on = 1;
  received = 0;
  stores_answer_children();
  req->leg.derive = 1;
  req->limit = 10;
  strcpy(req->client_yxx, "ABAAC");
  req->deadline = CurrentTime + 5;
  req->local_msgs = a_row("L", "1700000002.000");
  req->leg.msgs = a_row("P", "1700000001.000");
  req->leg.rows = 1;
  req->k_ids = MyMalloc(sizeof(req->k_ids[0]));
  strcpy(req->k_ids[0], "L");
  req->k_id_count = 1;
  asked_x_and_y();
}

/** Both legs in, the second children request goes out: P's children are
 * asked of every K-capable store, on the same leg, and the page waits for
 * them; their E completes it, and nothing is asked a third time. */
static void a_peer_only_row_s_children_are_asked_for(void **state)
{
  unsigned long second = fed_children_second;

  a_page_with_a_peer_only_row();
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  assert_int_equal(nsends, 0);
  e_line(&hub, &store_y, REQID, NULL);
  assert_int_equal(completions, 0);
  assert_int_equal(nsends, 2);
  assert_ptr_equal(sent_to[0], &store_x);
  assert_string_equal(sent[0], "Q #chan K * 500 ABq1K.CD CD * PABAAC 0 :P");
  assert_ptr_equal(sent_to[1], &store_y);
  assert_string_equal(sent[1], "Q #chan K * 500 ABq1K.EF EF * PABAAC 0 :P");
  assert_int_equal(req->k_pending, 2);
  assert_true(fed_k_listed(req, "P"));
  assert_true(fed_k_listed(req, "L"));
  assert_int_equal(fed_children_second, second + 1);   /* STATS shows it */
  e_line(&hub, &store_y, REQID "K", NULL);
  assert_int_equal(completions, 0);
  e_line(&hub, &store_x, REQID "K", NULL);
  assert_int_equal(completions, 1);
  assert_int_equal(nsends, 2);
  sends_expected = 2;
}

/** Nothing to ask: P's context range was received here (so were its
 * children), or the page is federated for its own rows' context only (P
 * is not on it), or children are not asked for at all.  The last E
 * completes the page. */
static void no_second_children_request_when_none_is_wanted(void **state)
{
  int c;

  for (c = 0; c < 3; c++) {
    a_page_with_a_peer_only_row();
    if (c == 0)
      received = 1;
    else if (c == 1)
      req->context_only = 1;
    else
      children_on = 0;
    e_line(&hub, &store_x, REQID, NULL);
    e_line(&hub, &store_x, REQID "K", NULL);
    e_line(&hub, &store_y, REQID, NULL);
    assert_int_equal(nsends, 0);
    assert_int_equal(completions, 1);
    free_fed_request(req);
    request_starts();
  }
}

/** Round one settled by a departure, not an E: Y leaves owing its page,
 * the request's timer is moved to now, and when it fires the peers' rows'
 * children are still asked (of X: Y is gone), the timer moved back to
 * the deadline the request started with (not one a rehash since would
 * give); X's E then completes the page. */
static void a_departure_that_ends_round_one_still_asks_for_children(void **state)
{
  struct Event ev;

  a_page_with_a_peer_only_row();
  timeout = 9;                          /* rehashed since the request started */
  req->deadline = CurrentTime + 5;
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  clear_server_ad(&store_y);
  assert_int_equal(timer_chgs, 1);
  assert_int_equal(nsends, 0);

  memset(&ev, 0, sizeof(ev));
  ev.ev_type = ET_EXPIRE;
  ev.ev_gen.gen_timer = &req->timer;
  t_data(&req->timer) = req;
  fed_timeout_callback(&ev);
  assert_int_equal(nsends, 1);
  assert_ptr_equal(sent_to[0], &store_x);
  assert_string_equal(sent[0], "Q #chan K * 500 ABq1K.CD CD * PABAAC 0 :P");
  assert_int_equal(timer_chgs, 2);
  assert_int_equal(timer_chg_to, CurrentTime + 5);
  assert_int_equal(completions, 0);
  e_line(&hub, &store_x, REQID "K", NULL);
  assert_int_equal(completions, 1);
  timeout = 0;
  sends_expected = 1;
}

/** The request's timer fires (ET_EXPIRE), at the time it is now. */
static void timer_fires(void)
{
  struct Event ev;

  memset(&ev, 0, sizeof(ev));
  ev.ev_type = ET_EXPIRE;
  ev.ev_gen.gen_timer = &req->timer;
  t_data(&req->timer) = req;
  fed_timeout_callback(&ev);
}

/** The page leg's first two E (X's page and children, then Y's page):
 * the second children request goes to X and Y. */
static void round_one_ends_with_a_second_ask(void)
{
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_y, REQID, NULL);
  assert_int_equal(nsends, 2);
  assert_int_equal(req->k_pending, 2);
  assert_true(req->k_second);
}

/** A reply line under @a reqid from @a store: a row (CH R) @a msgid at
 * @a ts of @a type, declared first (CH C) as a context child of @a parent
 * unless that is NULL. */
static void r_line(struct Client *store, const char *reqid, const char *parent,
                   const char *msgid, const char *ts, int type)
{
  char wid[48], tbuf[8];
  char *cparv[6], *rparv[10];

  (void)wire_id(wid, sizeof(wid), store, reqid);
  if (parent) {
    cparv[0] = cli_name(store);
    cparv[1] = "C";
    cparv[2] = wid;
    cparv[3] = (char *)parent;
    cparv[4] = (char *)msgid;
    cparv[5] = NULL;
    ms_chathistory(&hub, store, 5, cparv);
  }
  snprintf(tbuf, sizeof(tbuf), "%d", type);
  rparv[0] = cli_name(store);
  rparv[1] = "R";
  rparv[2] = wid;
  rparv[3] = (char *)msgid;
  rparv[4] = (char *)ts;
  rparv[5] = tbuf;
  rparv[6] = "ann!a@h";
  rparv[7] = "ann";
  rparv[8] = "";
  rparv[9] = NULL;
  ms_chathistory(&hub, store, 9, rparv);
}

/** A reaction (TAGMSG) @a msgid to @a parent, from @a store under @a reqid. */
static void reaction(struct Client *store, const char *reqid, const char *parent,
                     const char *msgid)
{
  r_line(store, reqid, parent, msgid, "1700000001.500", HISTORY_TAGMSG);
}

/** How many of req->k_msgs are @a msgid as a child of @a parent. */
static int k_children(const char *msgid, const char *parent)
{
  struct HistoryMessage *m;
  int n = 0;

  for (m = req->k_msgs; m; m = m->next)
    n += !strcmp(m->msgid, msgid) && m->is_context && !strcmp(m->ctx_parent, parent);
  return n;
}

/** Z, a third store, answers K too. */
static void z_answers_children(void)
{
  struct ChathistoryAd *ad = get_server_ad(&store_z);

  ad->has_advertisement = 1;
  ad->is_storage_server = 1;
  ad->features |= CH_AD_CHILDREN;
}

/** H2 with three stores (review of #343, finding 1): X and Y hold the
 * same 260 reactions to P, Z one more, R.  Asked about P, X's and Y's
 * answers come first; Y's copies of X's children take none of the
 * request's FED_CHILDREN_MAX (500), so Z's R is kept, not dropped past a
 * budget the copies used up. */
static void copies_of_children_leave_room_for_a_third_store_s(void **state)
{
  unsigned long dropped = fed_children_dropped;
  char id[16];
  int i;

  z_answers_children();
  a_page_with_a_peer_only_row();
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_y, REQID, NULL);
  assert_int_equal(nsends, 3);
  assert_ptr_equal(sent_to[2], &store_z);
  for (i = 0; i < 260; i++) {
    snprintf(id, sizeof(id), "C%03d", i);
    reaction(&store_x, REQID "K", "P", id);
  }
  for (i = 0; i < 260; i++) {
    snprintf(id, sizeof(id), "C%03d", i);
    reaction(&store_y, REQID "K", "P", id);
  }
  reaction(&store_z, REQID "K", "P", "R");
  assert_int_equal(k_children("R", "P"), 1);
  assert_int_equal(k_children("C007", "P"), 1);       /* one copy */
  assert_int_equal(req->k_count, 261);
  assert_int_equal(fed_children_dropped, dropped);    /* a copy is no loss */
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_y, REQID "K", NULL);
  e_line(&hub, &store_z, REQID "K", NULL);
  assert_int_equal(completions, 1);
  sends_expected = 3;
}

/** The same, with the 260 reactions on the page leg already: Y returned
 * P with them attached (CH C), and X and Y send them again when asked
 * about P.  None of the copies is counted; Z's R is the one child the
 * children leg holds. */
static void children_the_page_leg_brought_are_not_counted_again(void **state)
{
  char id[16];
  int i;

  z_answers_children();
  a_page_with_a_peer_only_row();
  for (i = 0; i < 260; i++) {
    snprintf(id, sizeof(id), "C%03d", i);
    reaction(&store_y, REQID, "P", id);
  }
  assert_int_equal(req->leg.ctx, 260);
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_y, REQID, NULL);
  assert_int_equal(nsends, 3);
  for (i = 0; i < 260; i++) {
    snprintf(id, sizeof(id), "C%03d", i);
    reaction(&store_x, REQID "K", "P", id);
    reaction(&store_y, REQID "K", "P", id);
  }
  reaction(&store_z, REQID "K", "P", "R");
  assert_int_equal(req->k_count, 1);
  assert_int_equal(k_children("R", "P"), 1);
  /* A child of another parent is not a copy of P's. */
  reaction(&store_z, REQID "K", "L", "C001");
  assert_int_equal(k_children("C001", "L"), 1);
  assert_int_equal(req->k_count, 2);
  sends_expected = 3;
}

/** A child the page leg brought with no client-only tags (its store sent
 * none), then another store's copy of it on the children leg with them:
 * the copy is dropped uncounted, and the held child takes its tags, as one
 * held on the children leg does. */
static void a_copy_of_a_page_leg_child_lends_it_its_tags(void **state)
{
  struct HistoryMessage *held;

  z_answers_children();
  a_page_with_a_peer_only_row();
  reaction(&store_y, REQID, "P", "C1");
  e_line(&hub, &store_x, REQID, NULL);
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_y, REQID, NULL);
  assert_int_equal(nsends, 3);
  strcpy(cli_s2s_client_tags(&hub), "+draft/react=y");
  reaction(&store_z, REQID "K", "P", "C1");
  cli_s2s_client_tags(&hub)[0] = '\0';
  assert_int_equal(req->k_count, 0);
  for (held = req->leg.msgs; held && strcmp(held->msgid, "C1"); held = held->next)
    ;
  assert_non_null(held);
  assert_string_equal(held->client_tags, "+draft/react=y");
  sends_expected = 3;
}

/** A REDACT @a msgid from @a store under @a reqid, declared (CH C) as a
 * child of @a parent, its row reading @a content ("<target>[ :reason]"). */
static void redact_child(struct Client *store, const char *reqid, const char *parent,
                         const char *msgid, const char *content)
{
  char wid[48];
  char *cparv[] = { cli_name(store), "C", wid, (char *)parent, (char *)msgid, NULL };
  char *rparv[] = { cli_name(store), "R", wid, (char *)msgid, "1700000001.700", "11",
                    "ann!a@h", "ann", (char *)content, NULL };

  (void)wire_id(wid, sizeof(wid), store, reqid);
  ms_chathistory(&hub, store, 5, cparv);
  ms_chathistory(&hub, store, 9, rparv);
}

/** Is @a id among the targets the request's side set keeps? */
static int side_has(const char *id)
{
  int i;

  for (i = 0; i < req->leg.side.n; i++)
    if (!strcmp(req->leg.side.ids[i], id))
      return 1;
  return 0;
}

/** A REDACT on the children leg is a copy of one held only when it names
 * the same target.  A true copy is dropped uncounted, its target kept all
 * the same.  One that names a target where the held one names none (a
 * store whose row lost it) is not a copy: it is kept, and the row it names
 * is hidden -- dropped as a copy, it would hide nothing. */
static void a_redact_child_is_a_copy_only_with_its_target(void **state)
{
  a_page_with_a_peer_only_row();
  round_one_ends_with_a_second_ask();

  redact_child(&store_x, REQID "K", "P", "D1", "P :spam");
  assert_int_equal(req->k_count, 1);
  redact_child(&store_y, REQID "K", "P", "D1", "P :spam");
  assert_int_equal(req->k_count, 1);
  assert_int_equal(k_children("D1", "P"), 1);
  assert_true(side_has("P"));                    /* at the drop */

  redact_child(&store_x, REQID "K", "L", "D2", "");
  redact_child(&store_y, REQID "K", "L", "D2", "L");
  assert_int_equal(k_children("D2", "L"), 2);
  assert_int_equal(req->k_count, 3);
  fed_seed_side(req, NULL);
  assert_true(side_has("L"));
  sends_expected = 2;
}

/** The deadline comes while the second ask is out, Y having answered it
 * and X not: the page completes with what came, not cut and not timed
 * out (a context gap is never partial), X counted unanswered, and the
 * second ask counted as cut by the deadline. */
static void the_deadline_during_the_second_ask_completes_the_page(void **state)
{
  unsigned long unanswered = fed_children_unanswered;
  unsigned long cut = fed_children_second_cut;
  time_t now = CurrentTime;

  a_page_with_a_peer_only_row();
  round_one_ends_with_a_second_ask();
  e_line(&hub, &store_y, REQID "K", NULL);
  assert_int_equal(req->k_pending, 1);
  CurrentTime = req->deadline;
  timer_fires();
  CurrentTime = now;
  assert_int_equal(completions, 1);
  assert_false(req->cut);
  assert_false(req->timed_out);
  assert_int_equal(fed_children_unanswered, unanswered + 1);
  assert_int_equal(fed_children_second_cut, cut + 1);   /* STATS shows it */
  assert_int_equal(timer_chgs, 0);
  sends_expected = 2;
}

/** Y, the last store the second ask still waits for, leaves: the timer is
 * moved to now and, when it fires, completes the page -- nothing is asked
 * a third time, the timer is not moved back. */
static void the_last_store_owed_the_second_ask_leaving_completes_the_page(void **state)
{
  unsigned long unanswered = fed_children_unanswered;
  unsigned long cut = fed_children_second_cut;

  a_page_with_a_peer_only_row();
  round_one_ends_with_a_second_ask();
  e_line(&hub, &store_x, REQID "K", NULL);
  clear_server_ad(&store_y);
  assert_int_equal(req->k_pending, 0);
  assert_int_equal(fed_children_unanswered, unanswered + 1);
  assert_int_equal(completions, 0);
  assert_int_equal(timer_chgs, 1);
  assert_int_equal(timer_chg_to, CurrentTime);
  timer_fires();
  assert_int_equal(completions, 1);
  assert_int_equal(nsends, 2);
  assert_int_equal(timer_chgs, 1);
  assert_false(req->timed_out);
  assert_int_equal(fed_children_second_cut, cut);
  sends_expected = 2;
}

/** H2's result: X, which answered the first children request, holds R, a
 * reaction to P (a row only Y returned), and sends it when asked about P.
 * R ends in the children leg under P, and the page as send_fed_response
 * builds it (fed_merged_page) shows P with R after it. */
static void a_child_on_the_second_ask_is_shown_after_its_row(void **state)
{
  struct HistoryMessage *page, *m;
  int total;

  a_page_with_a_peer_only_row();
  round_one_ends_with_a_second_ask();
  reaction(&store_x, REQID "K", "P", "R");
  e_line(&hub, &store_x, REQID "K", NULL);
  e_line(&hub, &store_y, REQID "K", NULL);
  assert_int_equal(completions, 1);
  assert_int_equal(k_children("R", "P"), 1);

  page = fed_merged_page(req, &total, &requester);
  assert_int_equal(total, 2);
  m = page;
  assert_non_null(m);
  assert_string_equal(m->msgid, "P");
  m = m->next;
  assert_non_null(m);
  assert_string_equal(m->msgid, "R");
  assert_true(m->is_context);
  m = m->next;
  assert_non_null(m);
  assert_string_equal(m->msgid, "L");
  assert_null(m->next);
  history_free_messages(page);
  sends_expected = 2;
}

/** Nothing is picked or sent when the second ask could not help, and the
 * last E completes the page: an E in the deadline's own second (the
 * timer would complete the page at once, dropping the replies), a
 * requester that is gone (completion sends nothing), no store that
 * answers K. */
static void no_second_ask_that_could_not_help(void **state)
{
  int c;

  for (c = 0; c < 3; c++) {
    a_page_with_a_peer_only_row();
    if (c == 0)
      req->deadline = CurrentTime;
    else if (c == 1)
      strcpy(req->client_yxx, "ABAAD");
    else {
      get_server_ad(&store_x)->features &= ~CH_AD_CHILDREN;
      get_server_ad(&store_y)->features &= ~CH_AD_CHILDREN;
    }
    e_line(&hub, &store_x, REQID, NULL);
    e_line(&hub, &store_x, REQID "K", NULL);
    e_line(&hub, &store_y, REQID, NULL);
    assert_int_equal(nsends, 0);
    assert_int_equal(completions, 1);
    assert_false(req->k_second);      /* asked before the pick */
    free_fed_request(req);
    request_starts();
  }
}

/** A storeless server's session replay (autoreplay_next_channel): its
 * page is all a peer's rows, and the second children request about them
 * carries the replay's type mask, as its CH Q L does. */
static void the_storeless_replay_asks_with_its_type_mask(void **state)
{
  struct AutoReplayContext *ctx;
  struct Membership member;
  struct Channel *chan;
  char kq[128];
  int i;

  free_fed_request(req);
  req = NULL;
  auto_owe = 0;
  children_on = 1;
  received = 0;
  timeout = 9;
  stores_answer_children();
  chan = MyCalloc(1, sizeof(*chan) + 8);
  strcpy(chan->chname, "#chan");
  memset(&member, 0, sizeof(member));
  member.channel = chan;
  requester_user.channel = &member;
  ctx = autoreplay_context(&requester);
  ctx->limit = 10;
  ctx->type_mask = 0x5;

  autoreplay_next_channel(ctx);
  for (i = 0; i < MAX_FED_REQUESTS; i++)
    if (fed_requests[i])
      req = fed_requests[i];
  assert_non_null(req);
  assert_int_equal(nsends, 2);
  assert_int_equal(req->type_mask, 0x5);
  r_line(&store_y, req->reqid, NULL, "P", "1700000001.000", HISTORY_PRIVMSG);
  assert_int_equal(req->leg.rows, 1);
  e_line(&hub, &store_x, req->reqid, NULL);
  e_line(&hub, &store_y, req->reqid, NULL);
  assert_int_equal(nsends, 4);
  assert_ptr_equal(sent_to[2], &store_x);
  snprintf(kq, sizeof(kq), "Q #chan K * 500 %sK.CD CD * PABAAC 5 :P", req->reqid);
  assert_string_equal(sent[2], kq);
  timeout = 0;
  MyFree(chan);
  sends_expected = 4;
}

/** The storeless replay waits for each channel's page, and the client can
 * leave meanwhile: a membership's storage is then another's.  A channel it
 * left is neither shown nor asked for. */
static void the_storeless_replay_forgets_a_channel_left(void **state)
{
  static struct Connection requester_con;
  struct Channel *chan[3];
  struct Membership member[3];
  int i;

  free_fed_request(req);
  req = NULL;
  cli_connect(&requester) = &requester_con;
  federation_on = 1;
  auto_owe = children_on = 0;
  timeout = 9;
  memset(member, 0, sizeof(member));
  for (i = 0; i < 3; i++) {
    chan[i] = MyCalloc(1, sizeof(struct Channel) + CHANNELLEN);
    sprintf(chan[i]->chname, "#chan%d", i);
    member[i].channel = chan[i];
  }
  memset(chan[0]->chname + 6, 'x', CHANNELLEN - 6);   /* the longest name */
  member[0].next_channel = &member[1];
  requester_user.channel = &member[0];

  assert_int_equal(chathistory_auto_replay_fed(&requester, 0, 10), 0);
  assert_int_equal(nsends, 2);                  /* #chan0, of two stores */

  /* It leaves both; somebody else joins #chan2, in #chan1's storage. */
  requester_user.channel = NULL;
  member[1].channel = chan[2];
  for (i = 0; i < MAX_FED_REQUESTS; i++)
    if (fed_requests[i])
      req = fed_requests[i];
  assert_non_null(req);
  assert_string_equal(req->target, chan[0]->chname);
  r_line(&store_y, req->reqid, NULL, "P", "1700000001.000", HISTORY_PRIVMSG);
  e_line(&hub, &store_x, req->reqid, NULL);
  e_line(&hub, &store_y, req->reqid, NULL);

  assert_int_equal(nsends, 2);
  timeout = federation_on = 0;
  for (i = 0; i < 3; i++)
    MyFree(chan[i]);
  sends_expected = 2;
}

/** The children leg's first ask, from the real start function: a page
 * whose own row L has a context range not received here asks each store
 * for its page, then each K-capable store for L's children under the
 * request's id, K, '.', and that store's numeric.  Each store owes the
 * request one E on each leg, as sent. */
static void a_page_s_children_are_asked_under_each_store_s_own_id(void **state)
{
  static struct Connection requester_con;
  char page[128], kids[128];
  unsigned int mask;
  int i;

  free_fed_request(req);
  req = NULL;
  auto_owe = 0;
  children_on = federation_on = 1;
  received = 0;
  timeout = 9;
  stores_answer_children();
  memset(&requester_con, 0, sizeof(requester_con));
  cli_connect(&requester) = &requester_con;
  mask = requester_type_mask(&requester);

  req = start_fed_query(&requester, "#chan", "#chan", "LATEST", "*", 10,
                        a_row("L", "1700000002.000"), 1, 0, NULL, 0);
  federation_on = 0;
  timeout = 0;
  assert_non_null(req);
  assert_int_equal(nsends, 4);
  for (i = 0; i < 2; i++) {
    struct Client *store = i ? &store_y : &store_x;

    snprintf(page, sizeof(page), "Q #chan L * 10 %s.%s %s * PABAAC %x :S",
             req->reqid, cli_yxx(store), cli_yxx(store), mask);
    assert_ptr_equal(sent_to[i], store);
    assert_string_equal(sent[i], page);
    snprintf(kids, sizeof(kids), "Q #chan K * 500 %sK.%s %s * PABAAC %x :L",
             req->reqid, cli_yxx(store), cli_yxx(store), mask);
    assert_ptr_equal(sent_to[2 + i], store);
    assert_string_equal(sent[2 + i], kids);
    assert_true(FlagHas(&req->owed, server_ad_index(store)) != 0);
    assert_true(FlagHas(&req->k_owed, server_ad_index(store)) != 0);
  }
  assert_int_equal(req->servers_pending, 2);
  assert_int_equal(req->k_pending, 2);
  assert_true(fed_k_listed(req, "L"));
  sends_expected = 4;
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
    cmocka_unit_test_setup_teardown(an_e_from_a_store_not_asked_changes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_hub_answering_another_store_s_id_settles_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_row_after_a_store_is_counted_off_is_dropped, setup, teardown),
    cmocka_unit_test_setup_teardown(a_second_e_changes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(a_children_leg_store_leaving_costs_context_only, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_counted_off_drops_what_it_declared, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_not_waited_for_changes_nothing, setup, teardown),
    cmocka_unit_test_setup_teardown(the_last_asked_store_leaving_completes_the_page, setup, teardown),
    cmocka_unit_test_setup_teardown(a_query_for_a_store_gone_from_here_is_dropped, setup, teardown),
    cmocka_unit_test_setup_teardown(a_store_asked_twice_still_owes_one_e, setup, teardown),
    cmocka_unit_test_setup_teardown(a_search_line_is_measured_with_its_wire_id, setup, teardown),
    cmocka_unit_test_setup_teardown(a_peer_only_row_s_children_are_asked_for, setup, teardown),
    cmocka_unit_test_setup_teardown(no_second_children_request_when_none_is_wanted, setup, teardown),
    cmocka_unit_test_setup_teardown(a_departure_that_ends_round_one_still_asks_for_children, setup, teardown),
    cmocka_unit_test_setup_teardown(copies_of_children_leave_room_for_a_third_store_s, setup, teardown),
    cmocka_unit_test_setup_teardown(children_the_page_leg_brought_are_not_counted_again, setup, teardown),
    cmocka_unit_test_setup_teardown(a_copy_of_a_page_leg_child_lends_it_its_tags, setup, teardown),
    cmocka_unit_test_setup_teardown(a_redact_child_is_a_copy_only_with_its_target, setup, teardown),
    cmocka_unit_test_setup_teardown(the_deadline_during_the_second_ask_completes_the_page, setup, teardown),
    cmocka_unit_test_setup_teardown(the_last_store_owed_the_second_ask_leaving_completes_the_page, setup, teardown),
    cmocka_unit_test_setup_teardown(a_child_on_the_second_ask_is_shown_after_its_row, setup, teardown),
    cmocka_unit_test_setup_teardown(no_second_ask_that_could_not_help, setup, teardown),
    cmocka_unit_test_setup_teardown(the_storeless_replay_asks_with_its_type_mask, setup, teardown),
    cmocka_unit_test_setup_teardown(the_storeless_replay_forgets_a_channel_left, setup, teardown),
    cmocka_unit_test_setup_teardown(a_page_s_children_are_asked_under_each_store_s_own_id, setup, teardown),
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
/* The inverse of base64toint, below. */
const char *inttobase64(char *p0, unsigned int p1, unsigned int p2)
{
  static const char *const known[] = { "AB", "CD", "EF", "GH", "IJ", "KL" };

  if (p2 != 2 || p1 < 1 || p1 > 6)
    never("inttobase64");
  return strcpy(p0, known[p1 - 1]);
}
const char *presence_anchor_for(const struct Client *p0, int *p1) { never("presence_anchor_for"); }
enum rdx_retry rdx_retry_decide(enum rdx_wm p0, int p1) { never("rdx_retry_decide"); }
enum rdx_wm rdx_watermark_decide(int p0, int p1, int p2, int p3, uint64_t p4, uint64_t p5, uint64_t *p6) { never("rdx_watermark_decide"); }
int chathistory_ephemeral_has_target(struct Client *p0, const char *p1) { never("chathistory_ephemeral_has_target"); }
int chathistory_ephemeral_targets(struct Client *p0, uint64_t p1, struct HistoryTarget **p2) { never("chathistory_ephemeral_targets"); }
int chathistory_sender_rows(struct Client *p0, const char *p1, unsigned int p2, enum hm_page_op p3, const struct hm_pos *p4, const struct hm_pos *p5, int p6, struct HistoryMessage **p7, int *p8) { never("chathistory_sender_rows"); }
int chathistory_sender_targets(struct Client *p0, uint64_t p1, struct HistoryTarget **p2) { never("chathistory_sender_targets"); }
/* The page's local context (fed_merged_page): none here. */
int history_attach_context(const char *p0, struct HistoryMessage *p1) { return 0; }
/* Called by m_chathistory.c once the bounded attach (H10) and the catch-up
 * slot wake (H7) are in; unused until then (the link drops them). */
int history_attach_context_max(const char *p0, struct HistoryMessage *p1, int p2, int p3) { never("history_attach_context_max"); }
void replay_fed_slot_freed(void) { }
int history_between_descending(const char *p0, enum HistoryRefType p1, const char *p2, enum HistoryRefType p3, const char *p4) { never("history_between_descending"); }
int history_deserialize_record(const void *p0, size_t p1, struct HistoryMessage *p2) { never("history_deserialize_record"); }
int history_has_channel(const char *p0) { return 1; }
int history_has_msgid(const char *p0) { return 0; }
int history_identity_pm_targets(const char *p0, uint64_t p1, uint64_t p2, int p3, int p4, struct HistoryTarget **p5, history_target_filter_fn p6, void *p7) { never("history_identity_pm_targets"); }
int history_is_available(void) { never("history_is_available"); }
int history_iso_to_unix(const char *p0, char *p1, size_t p2) { never("history_iso_to_unix"); }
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
/* The requester of the H2 cases: gone when its numeric is any other. */
struct Client *findNUser(const char *p0)
{
  return !strcmp(p0, "ABAAC") ? &requester : NULL;
}
struct Client *hSeekClient(const char *p0, int p1) { never("hSeekClient"); }
int sendq_replay_ok(struct Client *p0) { never("sendq_replay_ok"); }
struct ConfItem *find_conf_byhost(struct SLink *p0, const char *p1, int p2) { return NULL; }
/* A peer row's context range (fed_ctx_received): received or not. */
int history_recv_covers(const char *p0, uint64_t p1, uint64_t p2) { return received; }
int history_recv_peer_missing(void) { return 0; }
uint64_t history_live_floor_ms(void) { return 0; }
uint64_t history_recv_now_ms(void) { return (uint64_t)CurrentTime * 1000ULL; }
struct HistoryRedactLookup *history_redact_lookup_open(void) { never("history_redact_lookup_open"); }
struct HistoryRowFilter *presence_query_filter_hook(struct PresenceQueryFilter *p0) { never("presence_query_filter_hook"); }
struct HistoryView *history_view_open(void) { never("history_view_open"); }
struct Membership *find_member_link(struct Channel *p0, const struct Client *p1) { never("find_member_link"); }
struct Membership *find_acting_member(struct Channel *p0, struct Client *p1) { never("find_acting_member"); }
struct PmNickMap *replay_pm_nick_map(struct Client *p0) { never("replay_pm_nick_map"); }
struct PresenceQueryFilter *presence_query_filter_open(struct Client *p0, const char *p1, int p2, int *p3) { never("presence_query_filter_open"); }
/* A request's timer (fed_timer_start): started, never run. */
struct Timer *timer_init(struct Timer *p0) { return p0; }
time_t history_live_incarnation(const char *p0) { never("history_live_incarnation"); }
time_t stale_limit(void) { return 14 * 86400; }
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
  static const char *const known[] = { "AB", "CD", "EF", "GH", "IJ", "KL" };
  unsigned int i;

  for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
    if (!strcmp(p0, known[i]))
      return i + 1;
  never("base64toint");
}
unsigned int ch_ad_features(const char *p0) { never("ch_ad_features"); }
unsigned int ch_e_flags(const char *p0)
{
  return !p0 ? 0 : (strchr(p0, 'T') ? CH_E_TRUNCATED : 0)
                   | (strchr(p0, 'U') ? CH_E_UNANSWERED : 0);
}
/* A store leaving (clear_server_ad) re-reads the retention ISUPPORT. */
void add_isupport_i(const char *p0, int p1) { }
void del_isupport(const char *p0) { }
void history_format_ms(char *p0, size_t p1, uint64_t p2) { never("history_format_ms"); }
void history_free_targets(struct HistoryTarget *p0) { never("history_free_targets"); }
void history_pm_identity(struct Client *p0, char *p1, size_t p2) { never("history_pm_identity"); }
void history_recv_link_up(void) { never("history_recv_link_up"); }
void history_recv_peers_linked(int p0) { }
/* A store leaving writes its absence (clear_server_ad): taken, not kept. */
int history_recv_absences_put(const char *p0, time_t p1, const int64_t *p2, int p3) { return 0; }
/* Nothing was trimmed: no floor under the receive windows. */
uint64_t history_trimmed_floor_ms(void) { return 0; }
void history_redact_lookup_close(struct HistoryRedactLookup *p0) { never("history_redact_lookup_close"); }
void history_view_close(struct HistoryView *p0) { never("history_view_close"); }
void presence_query_filter_close(struct PresenceQueryFilter *p0) { never("presence_query_filter_close"); }
void replay_pm_nick_map_free(struct PmNickMap *p0) { never("replay_pm_nick_map_free"); }
void replay_start_batch(struct Client *p0, const char *p1, struct HistoryMessage *p2, int p3, int p4, const char *p5, int p6, const char *p7, unsigned int p8) { never("replay_start_batch"); }
void send_isupport_update(void) { }
/* What the handler sent (sendcmdto_one): every case sends nothing unless
 * it says how much (sends_expected), checked at teardown.  The first 8
 * lines are kept. */
void sendcmdto_one(struct Client *p0, const char *p1, const char *p2, struct Client *p3, const char *p4, ...)
{
  va_list ap;

  (void)p0; (void)p1; (void)p2;
  if (nsends < 8) {
    va_start(ap, p4);
    vsnprintf(sent[nsends], sizeof(sent[0]), p4, ap);
    va_end(ap);
    sent_to[nsends] = p3;
  }
  nsends++;
}
void sendcmdto_one_ctags(struct Client *p0, const char *p1, const char *p2, struct Client *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, ...) { never("sendcmdto_one_ctags"); }
void sendcmdto_serv_butone_v3(struct Client *p0, const char *p1, const char *p2, struct Client *p3, const char *p4, ...) { never("sendcmdto_serv_butone_v3"); }
void sendrawto_one(struct Client *p0, const char *p1, ...) { never("sendrawto_one"); }
void store_job_start(struct StoreJob *p0) { never("store_job_start"); }
void timer_add(struct Timer *p0, EventCallBack p1, void *p2, enum TimerType p3, time_t p4) { }
void timer_del(struct Timer *p0) { timer_dels++; }
void timer_chg(struct Timer *p0, enum TimerType type, time_t value)
{
  assert_int_equal(type, TT_ABSOLUTE);
  timer_chgs++;
  timer_chg_to = value;
}
