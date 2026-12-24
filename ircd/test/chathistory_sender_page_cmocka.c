/*
 * chathistory_sender_page_cmocka.c - what CHATHISTORY shows the sender of
 * a private message that its recipient's SILENCE kept from being
 * delivered, and what it shows everybody else.
 *
 * Such a message is answered as if delivered (#227) and is remembered for
 * the sending connection alone, as a sender-only row on that connection's
 * in-memory ring.  The sender's history must not tell it from a delivered
 * one: every subcommand that serves a private target pages the store's
 * rows and the requester's own sender-only rows as one list -- in order,
 * each once, cut by the same selectors and limit -- and TARGETS lists a
 * conversation that holds nothing else.  Nobody but the connection that
 * sent it is shown the row: not the recipient, not a third party, not
 * another connection of the sender, and never another server, whether it
 * asks for a page, for TARGETS or is asked for a page itself.
 *
 * The real m_chathistory.c and replay.c are included, compiled with
 * -ffunction-sections and linked with --gc-sections, with the real ring
 * (../chathistory_ephemeral.o) and the real merge (../chathistory_merge.o):
 * a case types CHATHISTORY as a client (m_chathistory()) or sends CH Q as
 * a server (ms_chathistory()) and reads the lines that go out.  The store
 * is a table of rows, paged by the real hm_page_select; the network is
 * one storage server that answers when the case answers for it.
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

#include "../ircd_events.c"
#include "../replay.c"
#include "../m_chathistory.c"

/* ------------------------------------------------------------------ */
/* The ircd around CHATHISTORY                                         */
/* ------------------------------------------------------------------ */

#define T0 ((time_t)1700000100)

time_t CurrentTime = T0;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;

#define STORE_IDX 7

static struct Client store;       /**< the storage server, when linked */
static struct Connection store_con, me_con;
static struct ChathistoryAd store_ad;

/* The users.  ann is the sender; bob silences her; eve is nobody's
 * correspondent; ann2 is another connection of ann's account and session;
 * guest has no account; zed's account is not his nick (zeta), so a
 * conversation named from its rows is told from one named by its key. */
enum { ANN, BOB, EVE, ANN2, GUEST, ZED, NCLIENTS };
static struct Client cl[NCLIENTS];
static struct Connection con[NCLIENTS];
static struct User usr[NCLIENTS];
static const char *const nicks[NCLIENTS] = { "ann", "bob", "eve", "ann", "guest", "zed" };
static const char *const accounts[NCLIENTS] = { "ann", "bob", "eve", "ann", NULL, "zeta" };
static const char *const sessids[NCLIENTS] = {
  "AAAAAAAAAAAAAAAAAAAAA1", "BBBBBBBBBBBBBBBBBBBBB1", "EEEEEEEEEEEEEEEEEEEEE1",
  "AAAAAAAAAAAAAAAAAAAAA1", "GGGGGGGGGGGGGGGGGGGGG1", "ZZZZZZZZZZZZZZZZZZZZZ1"
};
static int online[NCLIENTS];      /**< found by nick (ann2 never is: a device) */

/** What the clients and the store were sent, in order. */
#define MAX_SENT 256
static struct { struct Client *to; char text[1400]; } sent[MAX_SENT];
static int nsent;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}

static int ring_bytes;
int feature_int(enum Feature feat)
{
  if (feat == FEAT_CHATHISTORY_TIMEOUT)
    return 5;
  if (feat == FEAT_REPLAY_SENDQ_THRESHOLD)
    return 0;   /* no sendQ pause */
  if (feat == FEAT_EPHEMERAL_HISTORY_BYTES)
    return ring_bytes;
  return 100;   /* CHATHISTORY_MAX and the rest */
}

int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_CAP_draft_chathistory:
  case FEAT_CHATHISTORY_FEDERATION:
  case FEAT_CHATHISTORY_PRIVATE:
  case FEAT_CHATHISTORY_STORE:
    return 1;
  default:
    return 0;
  }
}

/* A server numeric is its index in three hex digits here: only this
 * file's functions read or write one. */
const char *inttobase64(char *buf, unsigned int v, unsigned int count)
{
  sprintf(buf, "%03x", v & 0xfff);
  return buf;
}

unsigned int base64toint(const char *s)
{
  return (unsigned int)strtoul(s, NULL, 16);
}

struct Client *FindNServer(const char *numeric)
{
  if (!strcmp(numeric, "AB"))
    return &me;
  return base64toint(numeric) == STORE_IDX ? &store : NULL;
}

struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{
  return NULL;   /* no U-lines */
}

struct Client *findNUser(const char *yxx)
{
  int i;

  if (strncmp(yxx, "AB", 2))
    return NULL;
  for (i = 0; i < NCLIENTS; i++)
    if (!strcmp(yxx + 2, cli_yxx(&cl[i])))
      return &cl[i];
  return NULL;
}

struct Client *hSeekClient(const char *name, int mask)
{
  int i;

  for (i = 0; i < NCLIENTS; i++)
    if (online[i] && !ircd_strcmp(name, cli_name(&cl[i])))
      return &cl[i];
  return NULL;
}
struct Channel *hSeekChannel(const char *name) { return NULL; }

size_t client_find_by_session_id(const char *sessid, struct Client **out, size_t max)
{
  size_t n = 0;
  int i;

  for (i = 0; i < NCLIENTS; i++)
    if (online[i] && !strcmp(sessid, cli_session_id(&cl[i]))) {
      if (n < max)
        out[n] = &cl[i];
      n++;
    }
  return n;
}

/* ircd_relay.c's: the account, else the connection's session id. */
static const char *identity_of(struct Client *c)
{
  return IsAccount(c) && cli_user(c)->account[0] ? cli_user(c)->account
                                                   : cli_session_id(c);
}
void history_pm_identity(struct Client *c, char *buf, size_t buflen)
{
  ircd_strncpy(buf, identity_of(c), buflen);
}
int history_pm_identity_matches(struct Client *c, const char *half, size_t half_len)
{
  const char *id = identity_of(c);

  return strlen(id) == half_len && ircd_strncmp(id, half, half_len) == 0;
}

void update_write(struct Client *c) {}
unsigned int get_sendq(struct Client *c) { return 0; }
const char *bounce_last_hold_reason(struct Client *c) { return NULL; }

static void keep_line(struct Client *to, const char *head, const char *pattern,
                      va_list vl)
{
  int n;

  assert_true(nsent < MAX_SENT);
  sent[nsent].to = to;
  n = snprintf(sent[nsent].text, sizeof(sent[0].text), "%s", head);
  ircd_vsnprintf(0, sent[nsent].text + n, sizeof(sent[0].text) - (size_t)n,
                 pattern, vl);
  nsent++;
}

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  char head[32];
  va_list vl;

  snprintf(head, sizeof(head), "%s ", cmd);
  va_start(vl, pattern);
  keep_line(to, head, pattern, vl);
  va_end(vl);
}

void sendrawto_one(struct Client *to, const char *pattern, ...)
{
  va_list vl;

  va_start(vl, pattern);
  keep_line(to, "", pattern, vl);
  va_end(vl);
}

/* A row of a page answered to another server (send_ch_response): the
 * line's client tags are the row's; kept with the rest. */
void sendcmdto_one_ctags(struct Client *from, const char *cmd, const char *tok,
                         struct Client *to, uint64_t time_ms, const char *msgid,
                         const char *client_tags, const char *pattern, ...)
{
  char head[32];
  va_list vl;

  snprintf(head, sizeof(head), "%s ", cmd);
  va_start(vl, pattern);
  keep_line(to, head, pattern, vl);
  va_end(vl);
}

void send_fail(struct Client *to, const char *command, const char *code,
               const char *context, const char *description)
{
  assert_true(nsent < MAX_SENT);
  sent[nsent].to = to;
  snprintf(sent[nsent].text, sizeof(sent[0].text), "FAIL %s %s %s :%s", command,
           code, context ? context : "", description);
  nsent++;
}

/* ------------------------------------------------------------------ */
/* The store: a table of rows                                          */
/* ------------------------------------------------------------------ */

#define MAX_STORED 32
static struct HistoryMessage stored[MAX_STORED];
static int nstored;
static int store_reads;           /**< page walks of the store */

void history_free_messages(struct HistoryMessage *list)
{
  while (list) {
    struct HistoryMessage *n = list->next;
    if (list->dyn_content)
      MyFree(list->dyn_content);
    MyFree(list);
    list = n;
  }
}

void history_free_targets(struct HistoryTarget *t)
{
  while (t) {
    struct HistoryTarget *n = t->next;
    MyFree(t);
    t = n;
  }
}

/* "sec.mmm". */
uint64_t history_parse_ms(const char *ts)
{
  char *dot;
  uint64_t ms = strtoull(ts, &dot, 10) * 1000ULL;

  return *dot == '.' ? ms + strtoull(dot + 1, NULL, 10) : ms;
}
void history_format_ms(char *buf, size_t n, uint64_t ms)
{
  snprintf(buf, n, "%llu.%03llu", (unsigned long long)(ms / 1000),
           (unsigned long long)(ms % 1000));
}
/* "sec.mmm" <-> "Y<sec>.mmm": only each other's inverse matters here. */
int history_unix_to_iso(const char *unix_ts, char *iso, size_t n)
{
  snprintf(iso, n, "Y%s", unix_ts);
  return 0;
}
int history_iso_to_unix(const char *iso, char *unix_buf, size_t n)
{
  /* A selector typed in the spec's form is read as the page code reads it
   * (hm_targets_ref_ms, the real one), so the store and the page place it
   * alike. */
  if (strlen(iso) >= 19 && iso[10] == 'T') {
    uint64_t ms;

    if (hm_targets_ref_ms(iso, &ms) != 0)
      return -1;
    history_format_ms(unix_buf, n, ms);
    return 0;
  }
  if (iso[0] != 'Y')
    return -1;
  snprintf(unix_buf, n, "%s", iso + 1);
  return 0;
}
int history_ref_to_unix(const char *ref, char *out, size_t n)
{
  if (ref[0] == 'Y' || (strlen(ref) >= 19 && ref[10] == 'T'))
    return history_iso_to_unix(ref, out, n);
  snprintf(out, n, "%s", ref);
  return 0;
}

int history_is_available(void) { return 1; }
int history_pm_index_whole(void) { return 1; }
uint64_t history_live_floor_ms(void) { return 0; }
uint64_t history_recv_now_ms(void) { return (uint64_t)CurrentTime * 1000ULL; }
int history_recv_covers(const char *target, uint64_t lo, uint64_t hi) { return 1; }
int history_recv_peer_missing(void) { return 0; }
int history_recv_absences_put(const char *name, time_t linked, const int64_t *iv, int n) { return 0; }
uint64_t history_trimmed_floor_ms(void) { return 0; }
time_t stale_limit(void) { return 0; }
time_t history_live_incarnation(const char *target) { return 0; }
int presence_filter_messages(struct Client *sptr, const char *target,
                             struct HistoryMessage **head, int count, int ovr)
{
  return count;
}
struct PresenceQueryFilter *presence_query_filter_open(struct Client *sptr,
                                                       const char *target,
                                                       int ovr, int *rc)
{
  *rc = 0;
  return NULL;
}
struct HistoryRowFilter *presence_query_filter_hook(struct PresenceQueryFilter *pf)
{
  return NULL;
}
void presence_query_filter_close(struct PresenceQueryFilter *pf) {}

/* No row of the store is redacted. */
static int a_lookup;
struct HistoryRedactLookup *history_redact_lookup_open(void)
{
  return (struct HistoryRedactLookup *)&a_lookup;
}
int history_redact_lookup(struct HistoryRedactLookup *h, const char *target,
                          const char *msgid, int max_children) { return 0; }
void history_redact_lookup_close(struct HistoryRedactLookup *h) {}

/** A stored row: @a msgid ("m<n>": minted at T-100 + n seconds, as its id
 * says) of @a pair, from @a from to the nick @a to. */
static void store_row(const char *pair, const char *msgid, int from,
                      const char *to, int type, const char *text, const char *tags)
{
  struct HistoryMessage *m;

  assert_true(nstored < MAX_STORED);
  m = &stored[nstored++];
  memset(m, 0, sizeof(*m));
  snprintf(m->msgid, sizeof(m->msgid), "%s", msgid);
  snprintf(m->timestamp, sizeof(m->timestamp), "%lu.000",
           (unsigned long)(T0 - 100 + atoi(msgid + 1)));
  snprintf(m->target, sizeof(m->target), "%s", pair);
  snprintf(m->original_target, sizeof(m->original_target), "%s", to);
  snprintf(m->sender, sizeof(m->sender), "%s!user@host.test", nicks[from]);
  snprintf(m->account, sizeof(m->account), "%s", accounts[from] ? accounts[from] : "");
  m->type = type;
  snprintf(m->content, sizeof(m->content), "%s", text);
  snprintf(m->client_tags, sizeof(m->client_tags), "%s", tags ? tags : "");
  /* A multiline batch's lines are kept beside the row, as the store keeps
   * them (static: the table is the suite's, a row's copies own theirs). */
  if (type == HISTORY_MULTILINE) {
    static char bodies[MAX_STORED][256];

    snprintf(bodies[nstored - 1], sizeof(bodies[0]), "%s", text);
    m->dyn_content = bodies[nstored - 1];
    m->dyn_content_len = strlen(text);
    m->content[0] = '\0';
  }
}

/** A copy of stored row @a i as a walk hands it out: a body kept beside
 * the row (a multiline batch's lines) is the copy's own to free. */
static struct HistoryMessage *stored_copy(int i)
{
  struct HistoryMessage *m = (struct HistoryMessage *)MyCalloc(1, sizeof(*m));

  memcpy(m, &stored[i], sizeof(*m));
  m->next = NULL;
  if (stored[i].dyn_content) {
    m->dyn_content = (char *)MyMalloc(stored[i].dyn_content_len + 1);
    memcpy(m->dyn_content, stored[i].dyn_content, stored[i].dyn_content_len + 1);
  }
  return m;
}

/** Copies of the store's rows of @a target the type mask lets through. */
static struct HistoryMessage *store_rows_of(const char *target,
                                            struct HistoryRowFilter *filter)
{
  struct HistoryMessage *head = NULL, **tail = &head;
  int i;

  for (i = 0; i < nstored; i++) {
    struct HistoryMessage *m;

    if (ircd_strcmp(stored[i].target, target)
        || (filter && !history_type_wanted(filter->type_mask, stored[i].type)))
      continue;
    m = stored_copy(i);
    *tail = m;
    tail = &m->next;
  }
  return head;
}

/* The store's reactions to the rows of a page, hung on them as the real
 * history_attach_context hangs them: each row's children that are not on
 * the page already, after the row, in key order (time, then msgid). */
int history_attach_context(const char *target, struct HistoryMessage *rows)
{
  struct HistoryMessage *row, *m, *at, *copy;
  int added = 0, i;

  for (row = rows; row; row = row->next) {
    if (row->is_context)
      continue;
    for (;;) {
      const struct HistoryMessage *next = NULL;
      int next_i = -1;

      for (i = 0; i < nstored; i++) {
        const struct HistoryMessage *c = &stored[i];
        char parent[HISTORY_MSGID_LEN];

        if (ircd_strcmp(c->target, target) || c->type != HISTORY_TAGMSG
            || !hm_context_parent(c, parent, sizeof(parent))
            || strcmp(parent, row->msgid))
          continue;
        for (m = rows; m && strcmp(m->msgid, c->msgid); m = m->next)
          ;
        if (m)
          continue;
        if (!next || history_parse_ms(c->timestamp) < history_parse_ms(next->timestamp)
            || (history_parse_ms(c->timestamp) == history_parse_ms(next->timestamp)
                && strcmp(c->msgid, next->msgid) < 0)) {
          next = c;
          next_i = i;
        }
      }
      if (!next)
        break;
      copy = stored_copy(next_i);
      copy->is_context = 1;
      for (at = row; at->next && at->next->is_context; at = at->next)
        ;
      copy->next = at->next;
      at->next = copy;
      added++;
    }
  }
  return added;
}

/* A msgid selector: the row's own stamp when @a target holds it, else the
 * time an id of this family carries ("m<n>"); anything else is unknown. */
int history_msgid_ref_timestamp(const char *target, const char *msgid, char *ts)
{
  int i;

  for (i = 0; i < nstored; i++)
    if (!ircd_strcmp(stored[i].target, target) && !strcmp(stored[i].msgid, msgid)) {
      strcpy(ts, stored[i].timestamp);
      return 0;
    }
  if ((msgid[0] == 'm' || msgid[0] == 'r') && msgid[1] >= '0' && msgid[1] <= '9') {
    snprintf(ts, HISTORY_TIMESTAMP_LEN, "%lu.000",
             (unsigned long)(T0 - 100 + atoi(msgid + 1)));
    return 1;
  }
  return -1;
}

/** A selector's place in a target's key order; 0 none, -1 unknown. */
static int ref_pos(const char *target, enum HistoryRefType t, const char *v,
                   struct hm_pos *p)
{
  static char ts[2][HISTORY_TIMESTAMP_LEN];
  static int which;
  char unix_ts[HISTORY_TIMESTAMP_LEN];

  p->ms = 0;
  p->msgid = NULL;
  if (t == HISTORY_REF_NONE || !v)
    return 0;
  if (t == HISTORY_REF_TIMESTAMP) {
    history_ref_to_unix(v, unix_ts, sizeof(unix_ts));
    p->ms = history_parse_ms(unix_ts);
    return 1;
  }
  which = !which;
  if (history_msgid_ref_timestamp(target, v, ts[which]) < 0)
    return -1;
  p->ms = history_parse_ms(ts[which]);
  p->msgid = v;
  return 1;
}

/** One walk of the store: the page hm_page_select cuts of @a target's
 * rows, which is the rule the real walks follow. */
static int store_page(const char *target, enum hm_page_op op,
                      enum HistoryRefType t1, const char *v1,
                      enum HistoryRefType t2, const char *v2, int limit,
                      struct HistoryMessage **result,
                      struct HistoryRowFilter *filter, int *complete)
{
  struct hm_pos p1, p2;
  int r1 = ref_pos(target, t1, v1, &p1), r2 = ref_pos(target, t2, v2, &p2);
  int count = 0, done = 1;

  store_reads++;
  *result = NULL;
  if (r1 < 0 || r2 < 0)
    return 0;
  *result = hm_page_select(store_rows_of(target, filter), op, r1 ? &p1 : NULL,
                           r2 ? &p2 : NULL, limit, &count, &done);
  if (complete)
    *complete = done;
  return count;
}

int history_query_latest(const char *target, enum HistoryRefType t, const char *v,
                         int limit, struct HistoryMessage **result,
                         struct HistoryRowFilter *filter)
{
  return store_page(target, HM_PAGE_LATEST, t, v, HISTORY_REF_NONE, NULL, limit,
                    result, filter, NULL);
}
int history_query_before(const char *target, enum HistoryRefType t, const char *v,
                         int limit, struct HistoryMessage **result,
                         struct HistoryRowFilter *filter)
{
  return store_page(target, HM_PAGE_BEFORE, t, v, HISTORY_REF_NONE, NULL, limit,
                    result, filter, NULL);
}
int history_query_after(const char *target, enum HistoryRefType t, const char *v,
                        int limit, struct HistoryMessage **result,
                        struct HistoryRowFilter *filter)
{
  return store_page(target, HM_PAGE_AFTER, t, v, HISTORY_REF_NONE, NULL, limit,
                    result, filter, NULL);
}
/* history.c's history_query_around, walk for walk: the back half, the
 * reference's own row, then what the two left of the limit; and its rule
 * for the last page -- each side ran short of its own part, a side that
 * was given no part probed with a one-row walk. */
int history_query_around(const char *target, enum HistoryRefType t, const char *v,
                         int limit, struct HistoryMessage **result,
                         struct HistoryRowFilter *filter, int *exhausted)
{
  struct HistoryMessage *before = NULL, *after = NULL, *ref_msg = NULL, *probe = NULL;
  struct HistoryMessage **tail;
  enum HistoryRefType after_t = t;
  const char *after_v = v;
  char unix_ts[HISTORY_TIMESTAMP_LEN], prev_ts[HISTORY_TIMESTAMP_LEN];
  int half = limit / 2, count_before, count_after, count_ref = 0, after_limit, i;

  *result = NULL;
  if (exhausted)
    *exhausted = 0;
  if (t == HISTORY_REF_MSGID)
    for (i = 0; i < nstored; i++)
      if (!ircd_strcmp(stored[i].target, target) && !strcmp(stored[i].msgid, v)
          && (!filter || history_type_wanted(filter->type_mask, stored[i].type))) {
        ref_msg = stored_copy(i);
        count_ref = 1;
        break;
      }
  count_before = history_query_before(target, t, v, half, &before, filter);
  after_limit = limit - count_before - count_ref;
  if (t == HISTORY_REF_TIMESTAMP) {
    uint64_t ms;

    history_ref_to_unix(v, unix_ts, sizeof(unix_ts));
    ms = history_parse_ms(unix_ts);
    history_format_ms(prev_ts, sizeof(prev_ts), ms > 0 ? ms - 1 : 0);
    after_v = prev_ts;
  }
  count_after = history_query_after(target, after_t, after_v, after_limit, &after,
                                    filter);
  if (exhausted) {
    int before_done, after_done;

    if (half > 0)
      before_done = count_before < half;
    else {
      before_done = history_query_before(target, t, v, 1, &probe, filter) == 0;
      history_free_messages(probe);
      probe = NULL;
    }
    if (after_limit > 0)
      after_done = count_after < after_limit;
    else if (before_done) {
      after_done = history_query_after(target, after_t, after_v, 1, &probe, filter) == 0;
      history_free_messages(probe);
    } else
      after_done = 0;
    *exhausted = before_done && after_done;
  }
  for (tail = &before; *tail; tail = &(*tail)->next)
    ;
  *tail = ref_msg;
  if (ref_msg)
    tail = &ref_msg->next;
  *tail = after;
  *result = before;
  return count_before + count_ref + count_after;
}
int history_query_between(const char *target, enum HistoryRefType t1, const char *v1,
                          enum HistoryRefType t2, const char *v2, int limit,
                          struct HistoryMessage **result,
                          struct HistoryRowFilter *filter)
{
  return store_page(target, HM_PAGE_BETWEEN, t1, v1, t2, v2, limit, result,
                    filter, NULL);
}
int history_between_descending(const char *target, enum HistoryRefType t1,
                               const char *v1, enum HistoryRefType t2,
                               const char *v2)
{
  struct hm_pos p1, p2;

  if (ref_pos(target, t1, v1, &p1) <= 0 || ref_pos(target, t2, v2, &p2) <= 0)
    return -1;
  if (p1.ms != p2.ms)
    return p1.ms > p2.ms;
  return strcmp(p1.msgid ? p1.msgid : "", p2.msgid ? p2.msgid : "") > 0;
}

int history_has_channel(const char *target)
{
  int i;

  for (i = 0; i < nstored; i++)
    if (!ircd_strcmp(stored[i].target, target))
      return 1;
  return 0;
}

/* A stored row of @a target carrying the session's sid tag: a party with
 * no account may read the pair. */
int history_pm_target_has_sessid(const char *target, const char *sessid)
{
  char tag[64];
  int i;

  snprintf(tag, sizeof(tag), "+evilnet.github.io/sid=%s", sessid);
  for (i = 0; i < nstored; i++)
    if (!ircd_strcmp(stored[i].target, target) && strstr(stored[i].client_tags, tag))
      return 1;
  return 0;
}

int history_target_latest(const char *target, char *ts, size_t tslen)
{
  uint64_t best = 0;
  int i, found = 0;

  for (i = 0; i < nstored; i++)
    if (!ircd_strcmp(stored[i].target, target)
        && history_parse_ms(stored[i].timestamp) >= best) {
      best = history_parse_ms(stored[i].timestamp);
      snprintf(ts, tslen, "%s", stored[i].timestamp);
      found = 1;
    }
  return found ? 0 : 1;
}

/* The pair index: the stored pairs one half of which is @a identity, each
 * at its newest row, newest first. */
int history_identity_pm_targets(const char *identity, uint64_t lo_ms, uint64_t hi_ms,
                                int include_newer, int max,
                                struct HistoryTarget **out,
                                history_target_filter_fn filter, void *ctx)
{
  struct HistoryTarget *list = NULL, *t, **pp;
  size_t ilen = strlen(identity);
  int i, n = 0;

  *out = NULL;
  for (i = 0; i < nstored; i++) {
    const char *pair = stored[i].target, *colon = strchr(pair, ':');
    char ts[HISTORY_TIMESTAMP_LEN];
    uint64_t ms;

    if (!colon)
      continue;
    if (!((size_t)(colon - pair) == ilen && !ircd_strncmp(pair, identity, ilen))
        && ircd_strcmp(colon + 1, identity))
      continue;
    for (t = list; t; t = t->next)
      if (!ircd_strcmp(t->target, pair))
        break;
    if (t)
      continue;
    history_target_latest(pair, ts, sizeof(ts));
    ms = history_parse_ms(ts);
    if (ms <= lo_ms || (!include_newer && ms >= hi_ms))
      continue;
    t = (struct HistoryTarget *)MyCalloc(1, sizeof(*t));
    snprintf(t->target, sizeof(t->target), "%s", pair);
    snprintf(t->last_timestamp, sizeof(t->last_timestamp), "%s", ts);
    for (pp = &list; *pp && history_parse_ms((*pp)->last_timestamp) >= ms;
         pp = &(*pp)->next)
      ;
    t->next = *pp;
    *pp = t;
    n++;
  }
  *out = list;
  return n;
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

/** ann's message @a msgid to @a to (pair @a pair) that was not delivered:
 * remembered as the relay hands it over (ircd_relay.c
 * store_silenced_private_history). */
static void ann_was_silenced(const char *pair, const char *msgid, const char *to,
                             int type, const char *text, const char *tags)
{
  char ts[HISTORY_TIMESTAMP_LEN];

  snprintf(ts, sizeof(ts), "%lu.000", (unsigned long)(T0 - 100 + atoi(msgid + 1)));
  chathistory_sender_remember(&cl[ANN], pair, to, "ann!user@host.test", "ann",
                              type, text, tags, msgid, ts);
}

/** The conversation of ann and bob: three stored rows (m1 and m4 from
 * ann, m2 from bob) and, since bob silenced her, two of ann's that only
 * her connection holds (m3, m5). */
static void ann_and_bob_have_talked(void)
{
  store_row("ann:bob", "m1", ANN, "bob", HISTORY_PRIVMSG, "one", NULL);
  store_row("ann:bob", "m2", BOB, "ann", HISTORY_PRIVMSG, "two", NULL);
  ann_was_silenced("ann:bob", "m3", "bob", HISTORY_PRIVMSG, "three", NULL);
  store_row("ann:bob", "m4", ANN, "bob", HISTORY_PRIVMSG, "four", NULL);
  ann_was_silenced("ann:bob", "m5", "bob", HISTORY_PRIVMSG, "five", NULL);
}

/** The storage server links: pages that run short are asked of it. */
static void a_store_is_linked(void)
{
  store_ad.has_advertisement = 1;
  store_ad.is_storage_server = 1;
  store_ad.retention_days = 0;
  server_ads[STORE_IDX] = &store_ad;
}

/** Client @a who types "CHATHISTORY <line>". */
static void chathistory(int who, const char *line)
{
  static char buf[256];
  char *parv[12];
  int parc = 0;
  char *p;

  snprintf(buf, sizeof(buf), "%s", line);
  parv[parc++] = cli_name(&cl[who]);
  for (p = strtok(buf, " "); p && parc < 11; p = strtok(NULL, " "))
    parv[parc++] = p;
  parv[parc] = NULL;
  nsent = 0;
  cli_label(&cl[who])[0] = '\0';
  m_chathistory(&cl[who], &cl[who], parc, parv);
}

/** The msgids of the rows client @a who was sent since it last typed, in
 * the order sent, space separated; a context row is marked with a '+'. */
static const char *rows_sent(int who)
{
  static char buf[512];
  int j;

  buf[0] = '\0';
  for (j = 0; j < nsent; j++) {
    const char *id = strstr(sent[j].text, "msgid=");
    char one[64];
    size_t n;

    if (sent[j].to != &cl[who] || !id)
      continue;
    id += 6;
    n = strcspn(id, "; ");
    snprintf(one, sizeof(one), "%s%.*s", buf[0] ? " " : "", (int)n, id);
    strcat(buf, one);
    if (strstr(sent[j].text, "draft/chathistory-context"))
      strcat(buf, "+");
  }
  return buf;
}

/** Was @a to sent a line holding @a text since a client last typed? */
static int was_sent(struct Client *to, const char *text)
{
  int j;

  for (j = 0; j < nsent; j++)
    if (sent[j].to == to && strstr(sent[j].text, text))
      return 1;
  return 0;
}

/** Was anybody but ann's own connection sent a line holding @a text? */
static int anybody_else_was_sent(const char *text)
{
  int j;

  for (j = 0; j < nsent; j++)
    if (sent[j].to != &cl[ANN] && strstr(sent[j].text, text))
      return 1;
  return 0;
}

/** Did the page client @a who was sent carry the end tag? */
static int page_ended(int who)
{
  int j;

  for (j = 0; j < nsent; j++)
    if (sent[j].to == &cl[who] && strstr(sent[j].text, "BATCH +")
        && strstr(sent[j].text, "chathistory"))
      return strstr(sent[j].text, "draft/chathistory-end") != NULL;
  fail_msg("no page was sent");
  return 0;
}

/** The request out for client @a who, or NULL. */
static struct FedRequest *request_of(int who)
{
  char yxx[8];
  int j;

  snprintf(yxx, sizeof(yxx), "AB%s", cli_yxx(&cl[who]));
  for (j = 0; j < MAX_FED_REQUESTS; j++)
    if (fed_requests[j] && !strcmp(fed_requests[j]->client_yxx, yxx))
      return fed_requests[j];
  return NULL;
}

/** The store's own row @a msgid of @a target reaches @a req (a CH R as
 * add_fed_message takes it). */
static void store_sends(struct FedRequest *req, const char *msgid, int from,
                        const char *text)
{
  char ts[HISTORY_TIMESTAMP_LEN];

  snprintf(ts, sizeof(ts), "%lu.000", (unsigned long)(T0 - 100 + atoi(msgid + 1)));
  add_fed_message(req, &store, msgid, ts, HISTORY_PRIVMSG,
                  from == ANN ? "ann!user@host.test" : "bob!user@host.test",
                  nicks[from], text, NULL);
}

/** A reaction the store holds reaches @a req as a context child (a CH C
 * that declares it, then its row): @a msgid, to the message @a parent,
 * timed by its id as store_sends() times a row. */
static void store_sends_reaction(struct FedRequest *req, const char *msgid,
                                 int from, const char *react, const char *parent)
{
  char ts[HISTORY_TIMESTAMP_LEN], tags[128];

  snprintf(ts, sizeof(ts), "%lu.000", (unsigned long)(T0 - 100 + atoi(msgid + 1)));
  snprintf(tags, sizeof(tags), "+draft/react=%s;+reply=%s", react, parent);
  hm_leg_declare(&req->leg, parent, msgid, tags, cli_yxx(&store));
  add_fed_message(req, &store, msgid, ts, HISTORY_TAGMSG,
                  from == ANN ? "ann!user@host.test" : "bob!user@host.test",
                  nicks[from], "", tags);
}

/** The store's last line: the request ends and answers its client. */
static void store_is_done(struct FedRequest *req)
{
  req->servers_pending = 0;
  complete_fed_request(req);
}

static int setup(void **state)
{
  int i;

  memset(&store, 0, sizeof(store));
  memset(&store_con, 0, sizeof(store_con));
  memset(&store_ad, 0, sizeof(store_ad));
  memset(&me, 0, sizeof(me));
  memset(&me_con, 0, sizeof(me_con));
  cli_connect(&me) = &me_con;
  con_client(&me_con) = &me;
  cli_status(&me) = STAT_ME;
  strcpy(cli_name(&me), "a.test");
  strcpy(cli_yxx(&me), "AB");
  cli_connect(&store) = &store_con;
  con_client(&store_con) = &store;
  cli_status(&store) = STAT_SERVER;
  strcpy(cli_name(&store), "store.test");
  inttobase64(cli_yxx(&store), STORE_IDX, 2);
  GlobalClientList = NULL;
  for (i = 0; i < NCLIENTS; i++) {
    memset(&cl[i], 0, sizeof(cl[i]));
    memset(&con[i], 0, sizeof(con[i]));
    memset(&usr[i], 0, sizeof(usr[i]));
    cli_connect(&cl[i]) = &con[i];
    con_client(&con[i]) = &cl[i];
    cli_status(&cl[i]) = STAT_USER;
    cli_user(&cl[i]) = &usr[i];
    usr[i].server = &me;
    strcpy(cli_name(&cl[i]), nicks[i]);
    strcpy(usr[i].username, "user");
    strcpy(usr[i].host, "host.test");
    strcpy(cli_session_id(&cl[i]), sessids[i]);
    if (accounts[i]) {
      strcpy(usr[i].account, accounts[i]);
      SetFlag(&cl[i], FLAG_ACCOUNT);
    }
    snprintf(cli_yxx(&cl[i]), sizeof(cli_yxx(&cl[i])), "AA%c", 'C' + i);
    CapSet(cli_active(&cl[i]), CAP_DRAFT_CHATHISTORY);
    CapSet(cli_active_own(&cl[i]), CAP_DRAFT_CHATHISTORY);
    CapSet(cli_active(&cl[i]), CAP_BATCH);
    CapSet(cli_active_own(&cl[i]), CAP_BATCH);
    CapSet(cli_active(&cl[i]), CAP_MSGTAGS);
    CapSet(cli_active_own(&cl[i]), CAP_MSGTAGS);
    CapSet(cli_active(&cl[i]), CAP_SERVERTIME);
    CapSet(cli_active_own(&cl[i]), CAP_SERVERTIME);
    online[i] = i != ANN2;   /* a device is never found by nick */
    cli_next(&cl[i]) = GlobalClientList;
    GlobalClientList = &cl[i];
  }
  SetFlag(&cl[ANN2], FLAG_BOUNCER_ALIAS);
  usr[ANN2].alias_primary = &cl[ANN];
  CurrentTime = T0;
  ring_bytes = 262144;
  nstored = 0;
  store_reads = 0;
  nsent = 0;
  return 0;
}

static int teardown(void **state)
{
  int i;

  for (i = 0; i < NCLIENTS; i++) {
    replay_forget(&cl[i]);
    chathistory_ephemeral_purge(&cl[i]);
  }
  for (i = 0; i < MAX_FED_REQUESTS; i++) {
    struct FedRequest *req = fed_requests[i];

    if (req && req->timer_active) {
      req->timer_active = 0;
      timer_del(&req->timer);   /* its ET_DESTROY frees the request */
    }
    fed_requests[i] = NULL;
  }
  server_ads[STORE_IDX] = NULL;
  return 0;
}

/* ------------------------------------------------------------------ */
/* The sender's page                                                   */
/* ------------------------------------------------------------------ */

/* Reopening the conversation: the stored rows and the sender's own, in
 * order, each once; nothing is left beyond, so the page says so. */
static void latest_is_the_stored_rows_and_the_senders_own_in_order(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN, "LATEST bob * 10");

  assert_string_equal(rows_sent(ANN), "m1 m2 m3 m4 m5");
  assert_true(page_ended(ANN));
  /* as a delivered message of hers reads: to bob, from her */
  assert_true(was_sent(&cl[ANN], ":ann!user@host.test PRIVMSG bob :three"));
  assert_true(was_sent(&cl[ANN], ":ann!user@host.test PRIVMSG bob :four"));
}

/* The limit cuts the joined list, not each source: the newest rows,
 * whichever holds them, and no end tag while more is left. */
static void the_limit_cuts_the_joined_page(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN, "LATEST bob * 2");
  assert_string_equal(rows_sent(ANN), "m4 m5");
  assert_false(page_ended(ANN));

  chathistory(ANN, "LATEST bob * 3");
  assert_string_equal(rows_sent(ANN), "m3 m4 m5");
  assert_false(page_ended(ANN));

  /* exactly as many as the conversation holds: a full page, which does
   * not say it is the last (five stored rows would not either) */
  chathistory(ANN, "LATEST bob * 5");
  assert_string_equal(rows_sent(ANN), "m1 m2 m3 m4 m5");
  assert_false(page_ended(ANN));

  /* a selector: the rows after it */
  chathistory(ANN, "LATEST bob msgid=m3 10");
  assert_string_equal(rows_sent(ANN), "m4 m5");
  assert_true(page_ended(ANN));
}

/* What the review found: after the echo, AROUND the echoed id.  The
 * message is there, as a delivered one is. */
static void around_the_echoed_msgid_finds_the_message(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN, "AROUND bob msgid=m3 1");
  assert_string_equal(rows_sent(ANN), "m3");
  assert_false(page_ended(ANN));

  chathistory(ANN, "AROUND bob msgid=m3 3");
  assert_string_equal(rows_sent(ANN), "m2 m3 m4");
  assert_false(page_ended(ANN));

  /* centred on a stored row: its neighbours are whichever rows are next */
  chathistory(ANN, "AROUND bob msgid=m4 3");
  assert_string_equal(rows_sent(ANN), "m3 m4 m5");
  assert_false(page_ended(ANN));

  chathistory(ANN, "AROUND bob msgid=m3 20");
  assert_string_equal(rows_sent(ANN), "m1 m2 m3 m4 m5");
  assert_true(page_ended(ANN));
}

/* BEFORE and AFTER, by a stored row's id and by a sender-only row's. */
static void before_and_after_page_through_both(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN, "BEFORE bob msgid=m4 10");
  assert_string_equal(rows_sent(ANN), "m1 m2 m3");
  assert_true(page_ended(ANN));

  chathistory(ANN, "BEFORE bob msgid=m5 2");
  assert_string_equal(rows_sent(ANN), "m3 m4");
  assert_false(page_ended(ANN));

  chathistory(ANN, "BEFORE bob msgid=m3 10");
  assert_string_equal(rows_sent(ANN), "m1 m2");
  assert_true(page_ended(ANN));

  chathistory(ANN, "AFTER bob msgid=m2 2");
  assert_string_equal(rows_sent(ANN), "m3 m4");
  assert_false(page_ended(ANN));

  chathistory(ANN, "AFTER bob msgid=m3 10");
  assert_string_equal(rows_sent(ANN), "m4 m5");
  assert_true(page_ended(ANN));

  /* paging forwards from the start, two at a time, loses and repeats
   * nothing */
  chathistory(ANN, "AFTER bob msgid=m0 2");
  assert_string_equal(rows_sent(ANN), "m1 m2");
  chathistory(ANN, "AFTER bob msgid=m2 2");
  assert_string_equal(rows_sent(ANN), "m3 m4");
  chathistory(ANN, "AFTER bob msgid=m4 2");
  assert_string_equal(rows_sent(ANN), "m5");
  assert_true(page_ended(ANN));
}

/* BETWEEN, in both directions: both bounds exclusive, the limit counted
 * from the first. */
static void between_in_both_directions(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN, "BETWEEN bob msgid=m1 msgid=m5 10");
  assert_string_equal(rows_sent(ANN), "m2 m3 m4");
  assert_true(page_ended(ANN));

  chathistory(ANN, "BETWEEN bob msgid=m1 msgid=m5 2");
  assert_string_equal(rows_sent(ANN), "m2 m3");
  assert_false(page_ended(ANN));

  chathistory(ANN, "BETWEEN bob msgid=m5 msgid=m1 2");
  assert_string_equal(rows_sent(ANN), "m3 m4");
  assert_false(page_ended(ANN));
}

/* A reaction that was not delivered: a row of the page its time falls
 * on, and, on a page that holds only the message it reacts to, context
 * hung on that message -- where a stored reaction shows. */
static void a_silenced_reaction_shows_where_a_stored_one_does(void **state)
{
  ann_and_bob_have_talked();
  ann_was_silenced("ann:bob", "r7", "bob", HISTORY_TAGMSG, "",
                   "+draft/react=x;+reply=m2");

  chathistory(ANN, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN), "m1 m2 m3 m4 m5 r7");
  assert_true(was_sent(&cl[ANN], "+draft/react=x;+reply=m2 :ann!user@host.test TAGMSG bob"));

  chathistory(ANN, "BEFORE bob msgid=m4 10");
  assert_string_equal(rows_sent(ANN), "m1 m2 r7+ m3");
}

/* Two messages written in one segment are minted in one millisecond and
 * may say the same: they are two rows, as two stored ones are.  (The
 * merge of a federated page's lists takes such a pair for one message two
 * servers stored; the sender's own rows are joined by msgid alone.)  The
 * same for two reactions sent together, as rows of a page and as context
 * of the row they react to. */
static void two_messages_of_one_millisecond_are_two_rows(void **state)
{
  store_row("ann:bob", "m1", ANN, "bob", HISTORY_PRIVMSG, "one", NULL);
  ann_was_silenced("ann:bob", "m3", "bob", HISTORY_PRIVMSG, "same", NULL);
  ann_was_silenced("ann:bob", "m3b", "bob", HISTORY_PRIVMSG, "same", NULL);

  chathistory(ANN, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN), "m1 m3 m3b");
  chathistory(ANN, "AROUND bob msgid=m3 10");
  assert_string_equal(rows_sent(ANN), "m1 m3 m3b");
  chathistory(ANN, "AFTER bob msgid=m1 10");
  assert_string_equal(rows_sent(ANN), "m3 m3b");
  chathistory(ANN, "BETWEEN bob msgid=m1 msgid=m9 10");
  assert_string_equal(rows_sent(ANN), "m3 m3b");

  ann_was_silenced("ann:bob", "r5", "bob", HISTORY_TAGMSG, "",
                   "+draft/react=a;+reply=m1");
  ann_was_silenced("ann:bob", "r5b", "bob", HISTORY_TAGMSG, "",
                   "+draft/react=b;+reply=m1");
  chathistory(ANN, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN), "m1 m3 m3b r5 r5b");
  chathistory(ANN, "BEFORE bob msgid=m3 10");
  assert_string_equal(rows_sent(ANN), "m1 r5+ r5b+");
}

/* Nor does a row of her own on the page make one of two such stored rows:
 * the page of the store's rows alone shows both, and so does the joined
 * one. */
static void stored_rows_of_one_millisecond_stay_two_beside_her_own(void **state)
{
  store_row("ann:bob", "m1", BOB, "ann", HISTORY_PRIVMSG, "same", NULL);
  store_row("ann:bob", "m1b", BOB, "ann", HISTORY_PRIVMSG, "same", NULL);

  chathistory(ANN, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN), "m1 m1b");

  ann_was_silenced("ann:bob", "m3", "bob", HISTORY_PRIVMSG, "three", NULL);
  chathistory(ANN, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN), "m1 m1b m3");
}

/* A requester that is sent no TAGMSG: the reaction takes no place on its
 * page. */
static void a_type_the_requester_is_not_sent_takes_no_place(void **state)
{
  ann_and_bob_have_talked();
  ann_was_silenced("ann:bob", "r7", "bob", HISTORY_TAGMSG, "",
                   "+draft/react=x;+reply=m2");
  CapClr(cli_active(&cl[ANN]), CAP_MSGTAGS);
  CapClr(cli_active_own(&cl[ANN]), CAP_MSGTAGS);

  chathistory(ANN, "LATEST bob * 2");

  /* no msgid tag without message-tags: read the texts */
  assert_true(was_sent(&cl[ANN], "PRIVMSG bob :four"));
  assert_true(was_sent(&cl[ANN], "PRIVMSG bob :five"));
  assert_false(was_sent(&cl[ANN], "TAGMSG"));
  assert_false(was_sent(&cl[ANN], "PRIVMSG bob :three"));
}

/* ------------------------------------------------------------------ */
/* Everybody else                                                      */
/* ------------------------------------------------------------------ */

/* The user who silenced her reads the conversation and finds the stored
 * rows alone, on every subcommand; so does asking for the very id. */
static void the_recipient_is_not_shown_it(void **state)
{
  ann_and_bob_have_talked();

  chathistory(BOB, "LATEST ann * 10");
  assert_string_equal(rows_sent(BOB), "m1 m2 m4");
  assert_true(page_ended(BOB));
  chathistory(BOB, "AROUND ann msgid=m3 1");
  assert_string_equal(rows_sent(BOB), "m4");
  chathistory(BOB, "BEFORE ann msgid=m4 10");
  assert_string_equal(rows_sent(BOB), "m1 m2");
  chathistory(BOB, "AFTER ann msgid=m2 10");
  assert_string_equal(rows_sent(BOB), "m4");
  chathistory(BOB, "BETWEEN ann msgid=m1 msgid=m5 10");
  assert_string_equal(rows_sent(BOB), "m2 m4");
  assert_false(anybody_else_was_sent("three"));
}

/* A third party cannot name the pair, and its own conversation with
 * either of them holds none of it. */
static void a_third_party_is_not_shown_it(void **state)
{
  ann_and_bob_have_talked();

  chathistory(EVE, "LATEST ann:bob * 10");
  assert_true(was_sent(&cl[EVE], "FAIL CHATHISTORY INVALID_TARGET"));
  assert_string_equal(rows_sent(EVE), "");

  chathistory(EVE, "LATEST bob * 10");
  assert_string_equal(rows_sent(EVE), "");
  chathistory(EVE, "LATEST ann * 10");
  assert_string_equal(rows_sent(EVE), "");
  assert_false(anybody_else_was_sent("three"));
}

/* Another connection of the sender -- her account, her session -- reads
 * the stored rows alone: the row is the sending connection's. */
static void another_connection_of_the_sender_is_not_shown_it(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN2, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN2), "m1 m2 m4");
  chathistory(ANN2, "AROUND bob msgid=m3 1");
  assert_string_equal(rows_sent(ANN2), "m4");
  assert_false(anybody_else_was_sent("three"));
}

/* ------------------------------------------------------------------ */
/* A conversation of silenced messages only                            */
/* ------------------------------------------------------------------ */

/* Nothing of the pair is stored.  The sender still reads it, and TARGETS
 * still lists it, under the nick she wrote to; the other party's TARGETS
 * and page hold nothing. */
static void a_conversation_of_silenced_messages_only_is_listed_and_read(void **state)
{
  ann_was_silenced("ann:eve", "m6", "eve", HISTORY_PRIVMSG, "six",
                   "+evilnet.github.io/ssid=AAAAAAAAAAAAAAAAAAAAA1"
                   ";+evilnet.github.io/rsid=EEEEEEEEEEEEEEEEEEEEE1");

  chathistory(ANN, "LATEST eve * 10");
  assert_string_equal(rows_sent(ANN), "m6");
  assert_true(page_ended(ANN));

  chathistory(ANN, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_true(was_sent(&cl[ANN], "CHATHISTORY TARGETS eve Y1700000006.000"));

  chathistory(EVE, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_false(was_sent(&cl[EVE], "CHATHISTORY TARGETS ann"));
  chathistory(EVE, "LATEST ann * 10");
  assert_string_equal(rows_sent(EVE), "");
}

/* A conversation with stored rows too is listed once, at the later of
 * the store's newest row and the sender's own; the recipient's listing
 * stays at the store's. */
static void targets_stamps_a_conversation_at_its_newest_row_of_either(void **state)
{
  ann_and_bob_have_talked();

  chathistory(ANN, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_true(was_sent(&cl[ANN], "CHATHISTORY TARGETS bob Y1700000005.000"));
  assert_false(was_sent(&cl[ANN], "CHATHISTORY TARGETS bob Y1700000004.000"));

  chathistory(BOB, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_true(was_sent(&cl[BOB], "CHATHISTORY TARGETS ann Y1700000004.000"));
  assert_false(was_sent(&cl[BOB], "Y1700000005.000"));

  /* the window's bounds apply to the stamp shown */
  chathistory(ANN, "TARGETS timestamp=2023-11-14T22:13:24.500Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_true(was_sent(&cl[ANN], "CHATHISTORY TARGETS bob Y1700000005.000"));
  chathistory(ANN, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2023-11-14T22:13:24.500Z 10");
  assert_false(was_sent(&cl[ANN], "CHATHISTORY TARGETS bob"));
}

/* The other party has left since: the conversation is still listed under
 * the nick the sender wrote to, and that name still reads it. */
static void a_conversation_whose_other_party_left_is_still_reached(void **state)
{
  ann_was_silenced("ann:zeta", "m6", "zed", HISTORY_PRIVMSG, "six", NULL);
  online[ZED] = 0;

  chathistory(ANN, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_true(was_sent(&cl[ANN], "CHATHISTORY TARGETS zed Y1700000006.000"));

  chathistory(ANN, "LATEST zed * 10");
  assert_string_equal(rows_sent(ANN), "m6");
}

/* The nick the sender wrote to was another account's before, and that
 * older conversation is stored.  The name reads the conversation with
 * its holder now -- the one a delivered message would have been stored
 * under -- not the stored one the name once meant. */
static void a_reused_nick_reads_the_conversation_with_its_holder_now(void **state)
{
  ann_was_silenced("ann:eve", "m6", "eve", HISTORY_PRIVMSG, "six", NULL);
  store_row("ann:old", "m9", EVE, "ann", HISTORY_PRIVMSG, "nine", NULL);
  snprintf(stored[nstored - 1].account, sizeof(stored[nstored - 1].account), "old");

  chathistory(ANN, "LATEST eve * 10");
  assert_string_equal(rows_sent(ANN), "m6");
}

/* A sender with no account reads a stored pair by the session id its rows
 * carry.  With no stored row of its own -- every message was silenced --
 * its own rows admit it, as a delivered message's row would have. */
static void a_sender_without_an_account_is_admitted_by_its_own_rows(void **state)
{
  const char *pair = "bob:GGGGGGGGGGGGGGGGGGGGG1";
  char ts[HISTORY_TIMESTAMP_LEN];

  /* nothing of the pair anywhere: no access, as before */
  chathistory(GUEST, "LATEST bob * 10");
  assert_true(was_sent(&cl[GUEST], "FAIL CHATHISTORY INVALID_TARGET"));

  snprintf(ts, sizeof(ts), "%lu.000", (unsigned long)(T0 - 100 + 3));
  chathistory_sender_remember(&cl[GUEST], pair, "bob", "guest!user@host.test",
                              NULL, HISTORY_PRIVMSG, "three",
                              "+evilnet.github.io/sid=GGGGGGGGGGGGGGGGGGGGG1",
                              "m3", ts);

  chathistory(GUEST, "LATEST bob * 10");
  assert_string_equal(rows_sent(GUEST), "m3");
  assert_true(page_ended(GUEST));
  chathistory(GUEST, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  assert_true(was_sent(&cl[GUEST], "CHATHISTORY TARGETS bob Y1700000003.000"));

  /* bob reads his side: nothing */
  chathistory(BOB, "LATEST guest * 10");
  assert_string_equal(rows_sent(BOB), "");
}

/* Two parties without accounts talk: only their rings hold it.  The nick
 * was another person's before, and that conversation is stored.  The name
 * reads the live one; when nothing is held of it, the stored one. */
static void a_live_guest_conversation_is_read_before_an_older_stored_one(void **state)
{
  char ts[HISTORY_TIMESTAMP_LEN];

  ClrFlag(&cl[ZED], FLAG_ACCOUNT);
  usr[ZED].account[0] = '\0';
  store_row("GGGGGGGGGGGGGGGGGGGGG1:old", "m2", ZED, "guest", HISTORY_PRIVMSG,
            "two", "+evilnet.github.io/sid=GGGGGGGGGGGGGGGGGGGGG1");
  snprintf(stored[0].account, sizeof(stored[0].account), "old");

  chathistory(GUEST, "LATEST zed * 10");
  assert_string_equal(rows_sent(GUEST), "m2");

  snprintf(ts, sizeof(ts), "%lu.000", (unsigned long)(T0 - 100 + 7));
  chathistory_ephemeral_store_pair(&cl[ZED], &cl[GUEST], "seven",
                                   HISTORY_PRIVMSG, "m7", ts, NULL);
  chathistory(GUEST, "LATEST zed * 10");
  assert_string_equal(rows_sent(GUEST), "m7");
  assert_true(page_ended(GUEST));
}

/* ------------------------------------------------------------------ */
/* Other servers                                                       */
/* ------------------------------------------------------------------ */

/* A page that runs short is asked of the storage server.  What goes out
 * names no sender-only row; what comes back is merged with the stored
 * rows and the sender's own into one page. */
static void a_federated_page_is_merged_with_the_senders_own_rows(void **state)
{
  struct FedRequest *req;
  struct HistoryMessage *m;

  ann_and_bob_have_talked();
  a_store_is_linked();

  chathistory(ANN, "LATEST bob * 10");

  req = request_of(ANN);
  assert_non_null(req);
  assert_string_equal(rows_sent(ANN), "");          /* waits for the store */
  assert_true(was_sent(&store, "Q ann:bob L * 10"));
  assert_false(was_sent(&store, "m3"));
  assert_false(was_sent(&store, "m5"));
  assert_false(was_sent(&store, "three"));
  /* the request holds the store's rows alone while it waits: hers are
   * read again when it is answered */
  assert_int_equal(req->local_count, 3);
  for (m = req->local_msgs; m; m = m->next)
    assert_true(strcmp(m->msgid, "m3") && strcmp(m->msgid, "m5"));
  nsent = 0;

  /* the store holds a row this server lacks, and one it has */
  store_sends(req, "m0", BOB, "zero");
  store_sends(req, "m4", ANN, "four");
  store_is_done(req);

  assert_string_equal(rows_sent(ANN), "m0 m1 m2 m3 m4 m5");
  assert_true(page_ended(ANN));
  assert_false(anybody_else_was_sent("three"));
}

/* The same for a page cut on a reference and for one that keeps the
 * oldest rows: the merge's own cuts, with the sender's rows in the list. */
static void a_federated_page_is_cut_as_one_list(void **state)
{
  struct FedRequest *req;

  ann_and_bob_have_talked();
  a_store_is_linked();

  /* five rows here, six asked for: short, so the store is asked; with
   * its two the list is over the limit and is centred on the reference */
  chathistory(ANN, "AROUND bob msgid=m3 6");
  req = request_of(ANN);
  assert_non_null(req);
  nsent = 0;
  store_sends(req, "m0", BOB, "zero");
  store_sends(req, "m6", BOB, "six");
  store_is_done(req);
  assert_string_equal(rows_sent(ANN), "m0 m1 m2 m3 m4 m5");
  assert_false(page_ended(ANN));

  chathistory(ANN, "AFTER bob msgid=m0 6");
  req = request_of(ANN);
  assert_non_null(req);
  nsent = 0;
  store_sends(req, "m6", BOB, "six");
  store_sends(req, "m7", BOB, "seven");
  store_is_done(req);
  assert_string_equal(rows_sent(ANN), "m1 m2 m3 m4 m5 m6");
  assert_false(page_ended(ANN));

  /* a page the rows here fill is not asked of the store at all: five
   * stored rows would not be either */
  chathistory(ANN, "AROUND bob msgid=m3 3");
  assert_null(request_of(ANN));
  assert_string_equal(rows_sent(ANN), "m2 m3 m4");
  chathistory(ANN, "AFTER bob msgid=m0 5");
  assert_null(request_of(ANN));
  assert_string_equal(rows_sent(ANN), "m1 m2 m3 m4 m5");
  assert_false(page_ended(ANN));
}

/* The recipient's federated page, and another connection's of the
 * sender, hold the stores' rows alone. */
static void a_federated_page_for_anybody_else_holds_none_of_it(void **state)
{
  struct FedRequest *req;

  ann_and_bob_have_talked();
  a_store_is_linked();

  chathistory(BOB, "LATEST ann * 10");
  req = request_of(BOB);
  assert_non_null(req);
  nsent = 0;
  store_sends(req, "m0", BOB, "zero");
  store_is_done(req);
  assert_string_equal(rows_sent(BOB), "m0 m1 m2 m4");

  chathistory(ANN2, "LATEST bob * 10");
  req = request_of(ANN2);
  assert_non_null(req);
  nsent = 0;
  store_is_done(req);
  assert_string_equal(rows_sent(ANN2), "m1 m2 m4");
  assert_false(anybody_else_was_sent("three"));
}

/* TARGETS asked of the storage server too: what goes out names nothing
 * of the sender's own, and the answer -- given when the store's is in --
 * lists her conversations as the local one does; the recipient's does
 * not. */
static void a_federated_targets_answer_lists_it_too(void **state)
{
  struct FedRequest *req;

  ann_and_bob_have_talked();
  ann_was_silenced("ann:eve", "m6", "eve", HISTORY_PRIVMSG, "six", NULL);
  a_store_is_linked();

  chathistory(ANN, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  req = request_of(ANN);
  assert_non_null(req);
  assert_false(was_sent(&cl[ANN], "CHATHISTORY TARGETS"));   /* waits for the store */
  assert_false(was_sent(&store, "ann:eve"));
  nsent = 0;
  store_is_done(req);
  assert_true(was_sent(&cl[ANN], "CHATHISTORY TARGETS eve Y1700000006.000"));
  assert_true(was_sent(&cl[ANN], "CHATHISTORY TARGETS bob Y1700000005.000"));

  chathistory(EVE, "TARGETS timestamp=2000-01-01T00:00:00.000Z timestamp=2100-01-01T00:00:00.000Z 10");
  req = request_of(EVE);
  assert_non_null(req);
  nsent = 0;
  store_is_done(req);
  assert_false(was_sent(&cl[EVE], "CHATHISTORY TARGETS ann"));
  assert_false(anybody_else_was_sent("Y1700000006.000"));
}

/** Another server's CH Q for a page of @a pair, on behalf of the client
 * whose numeric is @a yxx. */
static void server_asks_page(const char *pair, const char *sub, const char *ref,
                             const char *yxx)
{
  static char target[64], subc[4], refb[32], reqid[16], dest[8], ref2[4], tok[16];
  static char lim[8], mask[4];
  char *parv[12];

  snprintf(target, sizeof(target), "%s", pair);
  snprintf(subc, sizeof(subc), "%s", sub);
  snprintf(refb, sizeof(refb), "%s", ref);
  strcpy(lim, "10");
  strcpy(reqid, "007q1.AB");
  strcpy(dest, "AB");
  strcpy(ref2, "*");
  snprintf(tok, sizeof(tok), "P%s", yxx);
  strcpy(mask, "0");
  parv[0] = cli_name(&store);
  parv[1] = "Q";
  parv[2] = target;
  parv[3] = subc;
  parv[4] = refb;
  parv[5] = lim;
  parv[6] = reqid;
  parv[7] = dest;
  parv[8] = ref2;
  parv[9] = tok;
  parv[10] = mask;
  parv[11] = NULL;
  nsent = 0;
  ms_chathistory(&store, &store, 11, parv);
}

/* Another server asks this one for the pair's page -- for a client of its
 * own, or naming the sender's very numeric: the answer is the stored
 * rows.  No sender-only row is ever sent to a server. */
static void a_page_answered_to_another_server_never_carries_it(void **state)
{
  ann_and_bob_have_talked();

  server_asks_page("ann:bob", "L", "*", "ABAAC");   /* ann's own numeric */
  assert_true(was_sent(&store, "m1"));
  assert_true(was_sent(&store, "m2"));
  assert_true(was_sent(&store, "m4"));
  assert_false(was_sent(&store, "m3"));
  assert_false(was_sent(&store, "m5"));
  assert_false(was_sent(&store, "three"));
  assert_false(was_sent(&store, "five"));

  server_asks_page("ann:bob", "R", "msgid=m3", "ABAAC");
  assert_false(was_sent(&store, "m3 "));
  assert_false(was_sent(&store, "three"));

  server_asks_page("ann:bob", "A", "msgid=m2", "007AAB");   /* a client of its own */
  assert_true(was_sent(&store, "m4"));
  assert_false(was_sent(&store, "three"));
  assert_false(was_sent(&store, "five"));
}

/* Nor does a TARGETS answered to another server list a conversation only
 * sender-only rows hold, or stamp one by them: asked for the sender's
 * own targets, under her numeric and account. */
static void targets_answered_to_another_server_never_lists_it(void **state)
{
  static char ref[64], lim[8], reqid[16], dest[8], ref2[4], tok[16], mask[4], idtok[16];
  char *parv[13];

  ann_and_bob_have_talked();
  ann_was_silenced("ann:eve", "m6", "eve", HISTORY_PRIVMSG, "six", NULL);

  strcpy(ref, "0.000,9999999999.000");
  strcpy(lim, "10");
  strcpy(reqid, "007q2.AB");
  strcpy(dest, "AB");
  strcpy(ref2, "*");
  strcpy(tok, "PABAAC");
  strcpy(mask, "0");
  strcpy(idtok, "Aann");
  parv[0] = cli_name(&store);
  parv[1] = "Q";
  parv[2] = "*";
  parv[3] = "T";
  parv[4] = ref;
  parv[5] = lim;
  parv[6] = reqid;
  parv[7] = dest;
  parv[8] = ref2;
  parv[9] = tok;
  parv[10] = mask;
  parv[11] = idtok;
  parv[12] = NULL;
  nsent = 0;
  ms_chathistory(&store, &store, 12, parv);

  assert_true(was_sent(&store, "ann:bob 1700000004.000"));   /* the store's stamp */
  assert_false(was_sent(&store, "1700000005.000"));
  assert_false(was_sent(&store, "ann:eve"));
  assert_false(was_sent(&store, "1700000006.000"));
}

/* ------------------------------------------------------------------ */
/* The ring switched off                                               */
/* ------------------------------------------------------------------ */

/* Sized to nothing, the ring remembers nothing, and every page is the
 * store's alone: the behaviour before there was anything to remember. */
static void a_ring_sized_to_nothing_leaves_the_stores_page(void **state)
{
  ring_bytes = 0;
  ann_and_bob_have_talked();

  chathistory(ANN, "LATEST bob * 10");
  assert_string_equal(rows_sent(ANN), "m1 m2 m4");
  assert_true(page_ended(ANN));
  chathistory(ANN, "AROUND bob msgid=m3 1");
  assert_string_equal(rows_sent(ANN), "m4");
}

/* ------------------------------------------------------------------ */
/* The same conversation, delivered and silenced                       */
/* ------------------------------------------------------------------ */

/** One message of ann's and bob's conversation.  Where bob never silenced
 * her every message is a stored row; where he did, the ones marked
 * @a silenced are rows only ann's connection holds.  The two worlds hold
 * the same rows, field for field. */
struct said {
  const char *msgid;
  int from;
  int type;
  const char *text;
  const char *tags;
  int silenced;
};

static void they_said(const struct said *v, int n, int bob_silences)
{
  int i;

  for (i = 0; i < n; i++) {
    const char *to = v[i].from == ANN ? "bob" : "ann";

    if (bob_silences && v[i].silenced)
      ann_was_silenced("ann:bob", v[i].msgid, to, v[i].type, v[i].text, v[i].tags);
    else
      store_row("ann:bob", v[i].msgid, v[i].from, to, v[i].type, v[i].text, v[i].tags);
  }
}

/** Every line @a to was sent since a client last typed, in order, a line
 * each.  A batch's reference comes from a counter that never starts over:
 * it is written as its distance from the first one here. */
static void lines_sent(struct Client *to, char *out, size_t size)
{
  unsigned long first = 0;
  size_t off = 0;
  int j;

  for (j = 0; j < nsent; j++) {
    const char *p = sent[j].text;

    if (sent[j].to != to)
      continue;
    while (*p && off + 32 < size) {
      if (!strncmp(p, "hist", 4) && p[4] >= '0' && p[4] <= '9') {
        char *end;
        unsigned long id = strtoul(p + 4, &end, 10);

        if (!first)
          first = id;
        off += (size_t)snprintf(out + off, size - off, "hist+%lu", id - first);
        p = end;
      } else
        out[off++] = *p++;
    }
    assert_true(off + 32 < size);
    out[off++] = '\n';
  }
  out[off] = '\0';
}

/** What a storage server linked for ann_reads_the_same() does. */
enum { NO_PEER, PEER_HOLDS_NOTHING, PEER_HOLDS_M0, PEER_HOLDS_REACTIONS };

/** ann types "CHATHISTORY @a line" where every message of @a v was
 * delivered and stored, and where bob silenced her: she is sent the same,
 * byte for byte -- the rows, their order, the end tag, the batch -- the
 * storage server is asked or not asked alike, and for the same. */
static void ann_reads_the_same(const struct said *v, int n, const char *line,
                               int peer)
{
  static char page[2][32768], asked[2][2048];
  int started[2], w;

  for (w = 0; w < 2; w++) {
    struct FedRequest *req;

    teardown(NULL);
    setup(NULL);
    fed_reqid_counter = 0;
    they_said(v, n, w);
    if (peer != NO_PEER)
      a_store_is_linked();
    chathistory(ANN, line);
    lines_sent(&store, asked[w], sizeof(asked[w]));
    req = request_of(ANN);
    started[w] = req != NULL;
    if (req) {
      if (peer == PEER_HOLDS_M0)
        store_sends(req, "m0", BOB, "zero");
      if (peer == PEER_HOLDS_REACTIONS) {
        /* to m1: one of bob's only the store holds, and one of ann's at
         * the second of her r2, the same but for its msgid */
        store_sends_reaction(req, "r9", BOB, "z", "m1");
        store_sends_reaction(req, "r2x", ANN, "a", "m1");
      }
      store_is_done(req);
    }
    lines_sent(&cl[ANN], page[w], sizeof(page[w]));
  }
  if (strcmp(page[0], page[1]) || started[0] != started[1]
      || strcmp(asked[0], asked[1]))
    fail_msg("CHATHISTORY %s (peer %d)\n"
             "--- every message delivered (asked the store: %d)\n%s%s"
             "--- some silenced (asked the store: %d)\n%s%s",
             line, peer, started[0], asked[0], page[0], started[1], asked[1],
             page[1]);
  assert_true(page[1][0] != '\0');
}

/** ann_reads_the_same() for every subcommand over the conversation @a v:
 * each limit from one row to more than it holds, each selector from before
 * its first message to after its last, by msgid and by time. */
static void ann_reads_every_page_the_same(const struct said *v, int n, int peer)
{
  char line[160];
  int limit, k, j;

  for (limit = 1; limit <= n + 2; limit++) {
    snprintf(line, sizeof(line), "LATEST bob * %d", limit);
    ann_reads_the_same(v, n, line, peer);
    for (k = 0; k <= 9; k++) {
      static const char *const by_ref[] = { "LATEST", "BEFORE", "AFTER", "AROUND" };
      size_t c;

      for (c = 0; c < sizeof(by_ref) / sizeof(by_ref[0]); c++) {
        snprintf(line, sizeof(line), "%s bob msgid=m%d %d", by_ref[c], k, limit);
        ann_reads_the_same(v, n, line, peer);
        snprintf(line, sizeof(line), "%s bob timestamp=2023-11-14T22:13:2%d.000Z %d",
                 by_ref[c], k, limit);
        ann_reads_the_same(v, n, line, peer);
      }
      snprintf(line, sizeof(line), "AROUND bob timestamp=2023-11-14T22:13:2%d.500Z %d",
               k, limit);
      ann_reads_the_same(v, n, line, peer);
      for (j = 0; j <= 9; j += 3) {
        if (j == k)
          continue;
        snprintf(line, sizeof(line), "BETWEEN bob msgid=m%d msgid=m%d %d", k, j, limit);
        ann_reads_the_same(v, n, line, peer);
      }
      snprintf(line, sizeof(line), "BETWEEN bob timestamp=2023-11-14T22:13:2%d.000Z "
               "timestamp=2023-11-14T22:13:29.500Z %d", k, limit);
      ann_reads_the_same(v, n, line, peer);
    }
  }
}

/** The conversation: three of ann's seven messages never reached bob. */
static const struct said talk[] = {
  { "m1", ANN, HISTORY_PRIVMSG, "one", NULL, 0 },
  { "m2", BOB, HISTORY_PRIVMSG, "two", NULL, 0 },
  { "m3", ANN, HISTORY_PRIVMSG, "three", NULL, 1 },
  { "m4", ANN, HISTORY_NOTICE, "four", "+example/tag=x", 0 },
  { "m5", ANN, HISTORY_PRIVMSG, "five", "+example/tag=y", 1 },
  { "m6", BOB, HISTORY_PRIVMSG, "six", NULL, 0 },
  { "m7", ANN, HISTORY_NOTICE, "seven", NULL, 1 },
};
#define TALK (int)(sizeof(talk) / sizeof(talk[0]))

/* Every page of the conversation, on every subcommand, is the page the
 * same conversation gives when nothing was silenced. */
static void every_page_is_the_page_of_the_delivered_conversation(void **state)
{
  ann_reads_every_page_the_same(talk, TALK, NO_PEER);
}

/* The same with a storage server linked: a page is asked of it, or not,
 * as the delivered conversation's is, and what it answers is merged the
 * same. */
static void every_federated_page_is_the_page_of_the_delivered_conversation(void **state)
{
  ann_reads_every_page_the_same(talk, TALK, PEER_HOLDS_NOTHING);
  ann_reads_every_page_the_same(talk, TALK, PEER_HOLDS_M0);
}

/* The first message to somebody, then a page of exactly one row: no end
 * tag, and no storage server asked -- as when it was delivered. */
static void a_page_the_silenced_rows_fill_exactly_is_a_full_page(void **state)
{
  static const struct said first[] = {
    { "m3", ANN, HISTORY_PRIVMSG, "hello", NULL, 1 },
  };

  ann_reads_the_same(first, 1, "LATEST bob * 1", NO_PEER);
  ann_reads_the_same(first, 1, "LATEST bob * 1", PEER_HOLDS_NOTHING);
  ann_reads_the_same(first, 1, "AFTER bob msgid=m2 1", PEER_HOLDS_NOTHING);
  ann_reads_the_same(first, 1, "AROUND bob msgid=m3 1", PEER_HOLDS_NOTHING);
  ann_reads_every_page_the_same(first, 1, NO_PEER);
  ann_reads_every_page_the_same(first, 1, PEER_HOLDS_M0);

  /* and said plainly, for the page of the review */
  teardown(NULL);
  setup(NULL);
  they_said(first, 1, 1);
  a_store_is_linked();
  chathistory(ANN, "LATEST bob * 1");
  assert_null(request_of(ANN));
  assert_string_equal(rows_sent(ANN), "m3");
  assert_false(page_ended(ANN));
  chathistory(ANN, "LATEST bob * 2");
  assert_non_null(request_of(ANN));   /* a short page is asked of the store */
}

/* Messages written in one segment share a millisecond and may say the
 * same, and two reactions sent together have no text at all: pairs of
 * stored rows, of silenced ones, and one of each.  Every page shows what
 * the delivered conversation's does, a federated one too (where the merge
 * with the peers' rows takes each pair for one message, in both). */
static void messages_of_one_millisecond_read_the_same(void **state)
{
  static const struct said twins[] = {
    { "m1", BOB, HISTORY_PRIVMSG, "one", NULL, 0 },
    { "m2", BOB, HISTORY_PRIVMSG, "same", NULL, 0 },
    { "m2b", BOB, HISTORY_PRIVMSG, "same", NULL, 0 },
    { "m3", ANN, HISTORY_PRIVMSG, "same", NULL, 1 },
    { "m3b", ANN, HISTORY_PRIVMSG, "same", NULL, 1 },
    { "m4", ANN, HISTORY_PRIVMSG, "same", NULL, 0 },
    { "m4b", ANN, HISTORY_PRIVMSG, "same", NULL, 1 },
    { "r6", ANN, HISTORY_TAGMSG, "", "+draft/react=a;+reply=m1", 1 },
    { "r6b", ANN, HISTORY_TAGMSG, "", "+draft/react=b;+reply=m1", 1 },
  };
  static const char *const by_twin[] = {
    "AFTER bob msgid=m3 2", "AFTER bob msgid=m3 1", "BEFORE bob msgid=m3b 2",
    "AROUND bob msgid=m3b 3", "AROUND bob msgid=m4b 1", "AROUND bob msgid=m4 2",
    "BETWEEN bob msgid=m2b msgid=m4b 9", "BETWEEN bob msgid=m4b msgid=m2 2",
    "BEFORE bob msgid=r6 3", "AROUND bob msgid=r6b 3", "LATEST bob msgid=m4b 9",
  };
  int n = (int)(sizeof(twins) / sizeof(twins[0]));
  size_t i;

  ann_reads_every_page_the_same(twins, n, NO_PEER);
  ann_reads_every_page_the_same(twins, n, PEER_HOLDS_M0);
  for (i = 0; i < sizeof(by_twin) / sizeof(by_twin[0]); i++) {
    ann_reads_the_same(twins, n, by_twin[i], NO_PEER);
    ann_reads_the_same(twins, n, by_twin[i], PEER_HOLDS_NOTHING);
  }
}

/* The reactions to a message read in the order they were made, hers that
 * never reached bob among his: on the page as rows, and hung on their
 * message when the page holds only it (hers went after every stored one,
 * whatever their time).  A federated page the same, where a peer's
 * reactions follow. */
static void reactions_read_in_the_order_they_were_made(void **state)
{
  static const struct said reacts[] = {
    { "m1", BOB, HISTORY_PRIVMSG, "one", NULL, 0 },
    { "r2", ANN, HISTORY_TAGMSG, "", "+draft/react=a;+reply=m1", 1 },
    { "r3", BOB, HISTORY_TAGMSG, "", "+draft/react=b;+reply=m1", 0 },
    { "r4", ANN, HISTORY_TAGMSG, "", "+draft/react=c;+reply=m1", 1 },
    { "r5", BOB, HISTORY_TAGMSG, "", "+draft/react=d;+reply=m1", 0 },
    { "r5b", ANN, HISTORY_TAGMSG, "", "+draft/react=e;+reply=m1", 1 },
    { "m6", ANN, HISTORY_PRIVMSG, "six", NULL, 1 },
    { "r7", ANN, HISTORY_TAGMSG, "", "+draft/react=f;+reply=m6", 1 },
    { "r8", BOB, HISTORY_TAGMSG, "", "+draft/react=g;+reply=m1", 0 },
  };
  static const char *const by_react[] = {
    "BEFORE bob msgid=r2 5", "AROUND bob msgid=m1 1", "BEFORE bob msgid=r3 5",
    "BEFORE bob msgid=r4 2", "BETWEEN bob msgid=r2 msgid=m6 2",
    "AFTER bob msgid=r5 2", "AROUND bob msgid=r4 3", "BEFORE bob msgid=r8 1",
  };
  int n = (int)(sizeof(reacts) / sizeof(reacts[0]));
  size_t i;

  /* the page of m1 alone: its reactions hang on it, oldest first */
  they_said(reacts, n, 1);
  chathistory(ANN, "BEFORE bob msgid=r2 5");
  assert_string_equal(rows_sent(ANN), "m1 r2+ r3+ r4+ r5+ r5b+ r8+");
  teardown(NULL);
  setup(NULL);

  ann_reads_every_page_the_same(reacts, n, NO_PEER);
  ann_reads_every_page_the_same(reacts, n, PEER_HOLDS_M0);
  for (i = 0; i < sizeof(by_react) / sizeof(by_react[0]); i++) {
    ann_reads_the_same(reacts, n, by_react[i], NO_PEER);
    ann_reads_the_same(reacts, n, by_react[i], PEER_HOLDS_NOTHING);
  }

  /* A storage server's reactions to m1 follow this server's, hers among
   * them; one of its own that is her r2 under another msgid is taken for
   * her r2, as it is for a stored one. */
  they_said(reacts, n, 1);
  a_store_is_linked();
  chathistory(ANN, "BEFORE bob msgid=r2 5");
  {
    struct FedRequest *req = request_of(ANN);

    assert_non_null(req);
    store_sends_reaction(req, "r9", BOB, "z", "m1");
    store_sends_reaction(req, "r2x", ANN, "a", "m1");
    store_is_done(req);
  }
  assert_string_equal(rows_sent(ANN), "m1 r2+ r3+ r4+ r5+ r5b+ r8+ r9+");
  ann_reads_every_page_the_same(reacts, n, PEER_HOLDS_REACTIONS);
  for (i = 0; i < sizeof(by_react) / sizeof(by_react[0]); i++)
    ann_reads_the_same(reacts, n, by_react[i], PEER_HOLDS_REACTIONS);
}

/* A message with as many client-only tags as a row holds reads back with
 * every byte of them. */
static void a_message_with_full_tags_reads_the_same(void **state)
{
  static char tags[sizeof(((struct HistoryMessage *)0)->client_tags)];
  struct said full[] = {
    { "m1", BOB, HISTORY_PRIVMSG, "one", NULL, 0 },
    { "m2", ANN, HISTORY_PRIVMSG, "two", tags, 1 },
    { "m3", ANN, HISTORY_PRIVMSG, "three", tags, 0 },
  };

  memset(tags, 'x', sizeof(tags) - 1);
  memcpy(tags, "+example/long=", 14);

  ann_reads_the_same(full, 3, "LATEST bob * 10", NO_PEER);
  ann_reads_the_same(full, 3, "AROUND bob msgid=m2 1", NO_PEER);
  ann_reads_the_same(full, 3, "LATEST bob * 10", PEER_HOLDS_NOTHING);
  /* the whole tag list was sent */
  assert_true(was_sent(&cl[ANN], "xxx :ann!user@host.test PRIVMSG bob :two"));
}

/* A multiline batch's lines are kept beside its stored row.  A page that
 * holds such a row and a silenced message shows every line, answered here
 * or with a storage server asked (which is handed the stored row whole);
 * and a silenced batch that fits a row shows its lines as a stored one. */
static void a_multiline_row_reads_the_same(void **state)
{
  static const struct said lines[] = {
    { "m1", BOB, HISTORY_MULTILINE, "bob line one\x1F" "bob line two", NULL, 0 },
    { "m2", ANN, HISTORY_PRIVMSG, "two", NULL, 1 },
    { "m3", ANN, HISTORY_MULTILINE, "ann line one\x1F" "ann line two", NULL, 1 },
    { "m4", ANN, HISTORY_MULTILINE, "ann line three\x1F" "ann line four", NULL, 0 },
  };

  ann_reads_every_page_the_same(lines, 4, NO_PEER);
  ann_reads_every_page_the_same(lines, 4, PEER_HOLDS_M0);
  ann_reads_the_same(lines, 4, "LATEST bob * 10", PEER_HOLDS_NOTHING);
  assert_true(was_sent(&cl[ANN], "PRIVMSG ann :bob line two"));
  assert_true(was_sent(&cl[ANN], "PRIVMSG bob :ann line two"));
  assert_true(was_sent(&cl[ANN], "PRIVMSG bob :ann line four"));
}

/* A conversation nothing of which was delivered, and one whose silenced
 * messages are its oldest and its newest. */
static void conversations_silenced_at_their_ends_read_the_same(void **state)
{
  static const struct said none[] = {
    { "m2", ANN, HISTORY_PRIVMSG, "two", NULL, 1 },
    { "m4", ANN, HISTORY_NOTICE, "four", NULL, 1 },
    { "m5", ANN, HISTORY_PRIVMSG, "five", NULL, 1 },
  };
  static const struct said ends[] = {
    { "m1", ANN, HISTORY_PRIVMSG, "one", NULL, 1 },
    { "m2", ANN, HISTORY_PRIVMSG, "two", NULL, 1 },
    { "m4", BOB, HISTORY_PRIVMSG, "four", NULL, 0 },
    { "m5", ANN, HISTORY_PRIVMSG, "five", NULL, 0 },
    { "m7", ANN, HISTORY_PRIVMSG, "seven", NULL, 1 },
    { "m8", ANN, HISTORY_PRIVMSG, "eight", NULL, 1 },
  };

  ann_reads_every_page_the_same(none, 3, NO_PEER);
  ann_reads_every_page_the_same(none, 3, PEER_HOLDS_M0);
  ann_reads_every_page_the_same(ends, 6, NO_PEER);
  ann_reads_every_page_the_same(ends, 6, PEER_HOLDS_NOTHING);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(latest_is_the_stored_rows_and_the_senders_own_in_order, setup, teardown),
    cmocka_unit_test_setup_teardown(the_limit_cuts_the_joined_page, setup, teardown),
    cmocka_unit_test_setup_teardown(around_the_echoed_msgid_finds_the_message, setup, teardown),
    cmocka_unit_test_setup_teardown(before_and_after_page_through_both, setup, teardown),
    cmocka_unit_test_setup_teardown(between_in_both_directions, setup, teardown),
    cmocka_unit_test_setup_teardown(a_silenced_reaction_shows_where_a_stored_one_does, setup, teardown),
    cmocka_unit_test_setup_teardown(two_messages_of_one_millisecond_are_two_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(stored_rows_of_one_millisecond_stay_two_beside_her_own, setup, teardown),
    cmocka_unit_test_setup_teardown(a_type_the_requester_is_not_sent_takes_no_place, setup, teardown),
    cmocka_unit_test_setup_teardown(the_recipient_is_not_shown_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_third_party_is_not_shown_it, setup, teardown),
    cmocka_unit_test_setup_teardown(another_connection_of_the_sender_is_not_shown_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_conversation_of_silenced_messages_only_is_listed_and_read, setup, teardown),
    cmocka_unit_test_setup_teardown(targets_stamps_a_conversation_at_its_newest_row_of_either, setup, teardown),
    cmocka_unit_test_setup_teardown(a_conversation_whose_other_party_left_is_still_reached, setup, teardown),
    cmocka_unit_test_setup_teardown(a_reused_nick_reads_the_conversation_with_its_holder_now, setup, teardown),
    cmocka_unit_test_setup_teardown(a_sender_without_an_account_is_admitted_by_its_own_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(a_live_guest_conversation_is_read_before_an_older_stored_one, setup, teardown),
    cmocka_unit_test_setup_teardown(a_federated_page_is_merged_with_the_senders_own_rows, setup, teardown),
    cmocka_unit_test_setup_teardown(a_federated_page_is_cut_as_one_list, setup, teardown),
    cmocka_unit_test_setup_teardown(a_federated_page_for_anybody_else_holds_none_of_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_federated_targets_answer_lists_it_too, setup, teardown),
    cmocka_unit_test_setup_teardown(a_page_answered_to_another_server_never_carries_it, setup, teardown),
    cmocka_unit_test_setup_teardown(targets_answered_to_another_server_never_lists_it, setup, teardown),
    cmocka_unit_test_setup_teardown(a_ring_sized_to_nothing_leaves_the_stores_page, setup, teardown),
    cmocka_unit_test_setup_teardown(every_page_is_the_page_of_the_delivered_conversation, setup, teardown),
    cmocka_unit_test_setup_teardown(every_federated_page_is_the_page_of_the_delivered_conversation, setup, teardown),
    cmocka_unit_test_setup_teardown(a_page_the_silenced_rows_fill_exactly_is_a_full_page, setup, teardown),
    cmocka_unit_test_setup_teardown(messages_of_one_millisecond_read_the_same, setup, teardown),
    cmocka_unit_test_setup_teardown(reactions_read_in_the_order_they_were_made, setup, teardown),
    cmocka_unit_test_setup_teardown(a_message_with_full_tags_reads_the_same, setup, teardown),
    cmocka_unit_test_setup_teardown(a_multiline_row_reads_the_same, setup, teardown),
    cmocka_unit_test_setup_teardown(conversations_silenced_at_their_ends_read_the_same, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* What CHATHISTORY is not meant to reach here                         */
/* ------------------------------------------------------------------ */

static void never(const char *what) __attribute__((noreturn));
static void never(const char *what)
{
  fail_msg("%s reached", what);
  abort();
}

/* A page answered to another server carries its rows' context: none here. */
int history_attach_context_max(const char *target, struct HistoryMessage *rows,
                               int per_parent, int budget) { return 0; }
unsigned int ch_e_flags(const char *p0) { return 0; }
void sendcmdto_serv_butone_v3(struct Client *p0, const char *p1, const char *p2, struct Client *p3, const char *p4, ...) { never("sendcmdto_serv_butone_v3"); }
struct Membership *find_member_link(struct Channel *p0, const struct Client *p1) { never("find_member_link"); }
int htc_owner_key(char *p0, size_t p1, const char *p2, const struct irc_in_addr *p3, const char *p4) { never("htc_owner_key"); }
void history_view_close(struct HistoryView *p0) { never("history_view_close"); }
void del_isupport(const char *p0) { never("del_isupport"); }
void add_isupport_i(const char *p0, int p1) { }
void store_job_start(struct StoreJob *p0) { never("store_job_start"); }
void send_isupport_update(void) { }
int redact_row_judge(const char *p0, const char *p1) { never("redact_row_judge"); }
int redact_apply_row(struct Client *p0, struct Channel *p1, const char *p2, const char *p3, uint64_t p4, const char *p5, const char *p6, const char *p7, int p8) { never("redact_apply_row"); }
enum rdx_wm rdx_watermark_decide(int p0, int p1, int p2, int p3, uint64_t p4, uint64_t p5, uint64_t *p6) { never("rdx_watermark_decide"); }
int rdx_retry_next_delay(int p0) { never("rdx_retry_next_delay"); }
enum rdx_retry rdx_retry_decide(enum rdx_wm p0, int p1) { never("rdx_retry_decide"); }
int rdx_reply_parse(int p0, char **p1, struct rdx_reply *p2) { never("rdx_reply_parse"); }
int presence_was_present(const char *p0, int p1, const char *p2, int64_t p3) { never("presence_was_present"); }
const char *presence_anchor_for(const struct Client *p0, int *p1) { never("presence_anchor_for"); }
struct HistoryView *history_view_open(void) { never("history_view_open"); }
int history_store_message(const char *p0, const char *p1, const char *p2, const char *p3, const char *p4, const char *p5, enum HistoryMessageType p6, const char *p7, const char *p8, const char *p9) { never("history_store_message"); }
int history_redact_watermark_set(const char *p, uint64_t p0) { never("history_redact_watermark_set"); }
uint64_t history_redact_watermark_get(const char *p0) { never("history_redact_watermark_get"); }
int history_redact_message(const char *p0, const char *p1) { never("history_redact_message"); }
int history_redact_index_scan(uint64_t p0, int p1, history_rdx_cb p2, void *p3, int *p4) { never("history_redact_index_scan"); }
void history_recv_peers_linked(int p0) { }
void history_recv_link_up(void) { never("history_recv_link_up"); }
int history_message_is_redacted_view(struct HistoryView *p0, const char *p1, const char *p2) { never("history_message_is_redacted_view"); }
int history_lookup_live_message(const char *p0, const char *p1, struct HistoryMessage **p2) { never("history_lookup_live_message"); }
int history_has_msgid(const char *p0) { never("history_has_msgid"); }
char *history_forward_split(char *p0, char **p1) { never("history_forward_split"); }
int history_deserialize_record(const void *p0, size_t p1, struct HistoryMessage *p2) { never("history_deserialize_record"); }
struct Membership *find_acting_member(struct Channel *p0, struct Client *p1) { never("find_acting_member"); }
size_t ch_ad_letters(const char *p0, char *p1, size_t p2) { never("ch_ad_letters"); }
unsigned int ch_ad_features(const char *p0) { never("ch_ad_features"); }
int send_reply(struct Client *p0, int p1, ...) { never("send_reply"); }
int history_query_latest_after(const char *p0, int p1, const char *p2, const char *p3, struct HistoryMessage **p4, struct HistoryRowFilter *p5) { never("history_query_latest_after"); }
