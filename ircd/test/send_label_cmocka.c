/*
 * send_label_cmocka.c - which line a labeled command's label goes on
 *
 * labeled-response: the server puts a command's label on the one line
 * that answers it (or on the batch holding its lines), and sends a
 * labeled ACK when nothing did.  parse.c decides the ACK from
 * cli_label_responded(), which the send that took the label sets.  Two
 * kinds of line reach the client whose command is being handled:
 *
 *  - an answer that goes out through a fan-out to many clients -- the
 *    PART, TOPIC, KICK or MODE of a channel it is on.  The fan-out tags
 *    every member's copy alike and never with a label, so a labeled PART
 *    came back unlabeled and was then ACKed (issue #216, case 1).
 *    sendcmdto_channel_butserv_respond() gives the copy to the asking
 *    connection its own tags: the command's label, or its
 *    labeled-response batch -- and a bouncer sibling's copy stays as it
 *    was;
 *  - a message the client sent itself.  Without echo-message that line is
 *    the delivered message, which must not carry the label (the spec
 *    allows it only on the echo-message copy), so the command is ACKed
 *    (case 2).  sendcmdto_one_delivery() never takes the label nor joins
 *    the labeled batch.
 *
 * This includes the real send.c, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps the functions under
 * test and what they call; the ircd around them is stubbed here.  Every
 * line a client is sent is captured at msgq_add() with its tag region.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

/* send.c's headers carry a comment with a slash-star in it, and it has
 * static helpers no caller here keeps; -Wall's reports are send.c's. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcomment"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wformat-truncation"
#include "../send.c"
/* client_dopacket(): what is armed for one line ends with it. */
#include "../packet.c"

/* channel.c's find_acting_member(), which send.c asks only about a bouncer
 * device in a line for ops, halfops or voices: none here is one. */
struct Membership *find_acting_member(struct Channel *chptr, struct Client *cptr)
{
  (void)chptr; (void)cptr;
  return NULL;
}
#pragma GCC diagnostic pop

/* ------------------------------------------------------------------ */
/* The ircd around send.c                                              */
/* ------------------------------------------------------------------ */

struct Client me;
static struct Connection me_con;

/* sendcmdto_one()'s server-to-server branch is linked with it (never
 * taken here: every recipient is a local user). */
int bounce_hold_mark_valid(char mark)
{
  (void)mark;
  return 0;
}
/* generate_msgid()'s world (sendcmdto_one_tags() mints a msgid). */
unsigned long MsgIdCounter;
struct HLC hlc_global_event(void)
{
  struct HLC h;
  memset(&h, 0, sizeof(h));
  return h;
}
const struct HLC *hlc_global(void)
{
  static struct HLC h;
  return &h;
}
const char *inttobase64_64(char *buf, uint64_t v, unsigned int count)
{
  unsigned int i;
  for (i = 0; i < count; i++)
    buf[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]"[(v >> (6 * (count - 1 - i))) & 63];
  buf[count] = '\0';
  return buf;
}
/* numnicks.c's decoder (batch_ref_make()): the numeric alphabet, '[' and
 * ']' included. */
unsigned int base64toint(const char *s)
{
  static const char alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]";
  unsigned int i = 0;

  while (*s) {
    const char *p = strchr(alpha, *s++);
    assert_non_null(p);
    i = (i << 6) + (unsigned int)(p - alpha);
  }
  return i;
}
struct Client his;
int log_inassert;
/* bump_sentalong()'s, for the common-channel walk (none are ever reset:
 * the marker never wraps here). */
int HighestFd;
struct Client *LocalClientArray[MAXCONNECTIONS];
time_t CurrentTime;
static struct ServerStatistics server_stats;
struct ServerStatistics *ServerStats = &server_stats;

/* A captured line: whose sendQ it went to, and its text. */
struct MsgBuf {
  char text[8192];
  int refs;
};

#define MAX_SENT 320
static struct {
  struct Client *to;
  char text[8192];
} sent[MAX_SENT];
static int n_sent;

static struct Client *sendq_owner(struct MsgQ *mq);

struct MsgBuf *msgq_vmake(struct Client *dest, const char *format, va_list vl)
{
  struct MsgBuf *mb = calloc(1, sizeof(*mb));

  assert_non_null(mb);
  ircd_vsnprintf(dest, mb->text, sizeof(mb->text), format, vl);
  mb->refs = 1;
  return mb;
}

struct MsgBuf *msgq_make(struct Client *dest, const char *format, ...)
{
  struct MsgBuf *mb;
  va_list vl;

  va_start(vl, format);
  mb = msgq_vmake(dest, format, vl);
  va_end(vl);
  return mb;
}

void msgq_buf_data(struct MsgBuf *mb, const char **data, unsigned int *len)
{
  *data = mb->text;
  *len = (unsigned int)strlen(mb->text);
}

/* ircd_alloc.c's, without its out-of-memory handler. */
void *DoMalloc(size_t len, const char *type, const char *file, int line)
{
  void *p = malloc(len);

  (void)type; (void)file; (void)line;
  assert_non_null(p);
  return p;
}
void *DoMallocZero(size_t len, const char *type, const char *file, int line)
{
  void *p = calloc(1, len);

  (void)type; (void)file; (void)line;
  assert_non_null(p);
  return p;
}

void msgq_clean(struct MsgBuf *mb)
{
  if (mb && --mb->refs == 0)
    free(mb);
}

void msgq_add(struct MsgQ *mq, struct MsgBuf *mb, int prio)
{
  (void)prio;
  assert_true(n_sent < MAX_SENT);
  sent[n_sent].to = sendq_owner(mq);
  snprintf(sent[n_sent].text, sizeof(sent[n_sent].text), "%s", mb->text);
  n_sent++;
}

/* The feature table: the capabilities and msgids on, the rest off. */
int feature_bool(enum Feature feat)
{
  switch (feat) {
  case FEAT_CAP_labeled_response:
  case FEAT_CAP_batch:
  case FEAT_CAP_server_time:
  case FEAT_CAP_account_tag:
  case FEAT_MSGID:
    return 1;
  default:
    return 0;
  }
}

int feature_int(enum Feature feat) { (void)feat; return 0; }
const char *feature_str(enum Feature feat) { (void)feat; return ""; }
unsigned int get_sendq(struct Client *cptr) { (void)cptr; return 1u << 30; }
void update_write(struct Client *cptr) { (void)cptr; }
void timer_add(struct Timer *timer, EventCallBack call, void *data,
               enum TimerType type, time_t value)
{ (void)timer; (void)call; (void)data; (void)type; (void)value; }
int exit_dead_client(struct Client *cptr, const char *dflt)
{ (void)cptr; (void)dflt; return 0; }
/* The member a persistence profile hides the channel from, if any. */
static struct Client *profile_hidden;

int persistence_channel_visible(struct Client *cptr, const char *chname)
{
  (void)chname;
  return cptr != profile_hidden;
}

/* Kept by the linker for send_buffer()'s other branches; never reached:
 * every line is captured at msgq_add() and the queues stay empty. */
void client_add_sendq(struct Connection *con, struct Connection **con_p)
{
  (void)con; (void)con_p;
}
void client_drop_sendq(struct Connection *con) { (void)con; }
void dbuf_delete(struct DBuf *dyn, unsigned int length) { (void)dyn; (void)length; }
unsigned int deliver_it(struct Client *cptr, struct MsgQ *buf)
{
  (void)cptr; (void)buf;
  fail();
  return 0;
}
void msgq_delete(struct MsgQ *mq, unsigned int length) { (void)mq; (void)length; }
int ws_flush_txrem(struct Client *cptr, unsigned int *wrote_out)
{
  (void)cptr; (void)wrote_out;
  fail();
  return 0;
}
/* is_from_uline()'s, behind FLUSH_ULINE_IMMEDIATE (off here): no U-lines. */
struct ConfItem *find_conf_byhost(struct SLink *lp, const char *host, int statmask)
{
  (void)lp; (void)host; (void)statmask;
  return NULL;
}
/* send.c logs through Debug(()) in a DEBUGMODE build (the testnet images
 * are built that way); nothing here reads it. */
void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
}

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

/* cap_dependents_drop()'s callees outside send.c: each notes its call in
 * the transcript (a line to its client, "<name>"), so a case sees the
 * order they run in among the BATCH - lines. */
static void note_call(struct Client *c, const char *name);
void fwd_label_drop_all(struct Client *cptr, int send_end)
{
  note_call(cptr, send_end ? "<fwd_label_drop_all 1>" : "<fwd_label_drop_all 0>");
}
void replay_batch_drop(struct Client *sptr) { note_call(sptr, "<replay_batch_drop>"); }
void multiline_cap_dropped(struct Client *cptr, int labels_stay)
{
  note_call(cptr, labels_stay ? "<multiline_cap_dropped 1>" : "<multiline_cap_dropped 0>");
  /* As m_batch.c's: a batch open stops (it writes no dead reference: the
   * slot is the metadata batch's). */
  if (cli_ml_batch_id(cptr)[0])
    cli_ml_batch_id(cptr)[0] = '\0';
}
/* m_metadata.c's open metadata batch: its reference is the test's. */
static char test_md_ref[65];
const char *metadata_batch_ref(struct Client *cptr) { (void)cptr; return test_md_ref; }
void metadata_cap_dropped(struct Client *cptr, int labels_stay)
{
  note_call(cptr, labels_stay ? "<metadata_cap_dropped 1>" : "<metadata_cap_dropped 0>");
}

/* ------------------------------------------------------------------ */
/* The clients                                                         */
/* ------------------------------------------------------------------ */

/* asker: the connection whose labeled command is being handled.
 * sibling: another device of the same user (a bouncer alias), its last
 *          command's label long answered.
 * other: an ordinary member. */
static struct Client asker, sibling, other;
static struct Connection asker_con, sibling_con, other_con;
static struct User asker_user, sibling_user, other_user;
static struct Channel *chan;
static struct Membership m_asker, m_sibling, m_other;

static struct Client *sendq_owner(struct MsgQ *mq)
{
  if (mq == &cli_sendQ(&asker)) return &asker;
  if (mq == &cli_sendQ(&sibling)) return &sibling;
  if (mq == &cli_sendQ(&other)) return &other;
  return NULL;
}

static void fixture_client(struct Client *c, struct Connection *con,
                        struct User *u, const char *nick, int fd)
{
  memset(c, 0, sizeof(*c));
  memset(con, 0, sizeof(*con));
  memset(u, 0, sizeof(*u));
  c->cli_connect = con;
  con->con_client = c;
  cli_status(c) = STAT_USER;
  cli_user(c) = u;
  ircd_strncpy(cli_name(c), nick, sizeof(cli_name(c)));
  ircd_strncpy(u->username, "u", sizeof(u->username));
  ircd_strncpy(u->host, "h.example", sizeof(u->host));
  s_fd(&con->con_socket) = fd;
  FlagSet(cli_active_own(c), CAP_LABELEDRESP);
  FlagSet(cli_active_own(c), CAP_BATCH);
  FlagSet(cli_active_own(c), CAP_MSGTAGS);
  FlagSet(cli_active_own(c), CAP_SERVERTIME);
  /* A client outside a bouncer session: its union caps are its own. */
  *cli_active(c) = *cli_active_own(c);
}

static void note_call(struct Client *c, const char *name)
{
  assert_true(n_sent < MAX_SENT);
  sent[n_sent].to = c;
  snprintf(sent[n_sent].text, sizeof(sent[n_sent].text), "%s", name);
  n_sent++;
}

/** A labeled command is being handled for @a c. */
static void label_pending(struct Client *c, const char *label)
{
  ircd_strncpy(cli_label(c), label, sizeof(cli_label(c)));
  cli_label_responded(c) = 0;
}

/** The labeled batch labeled_batch_start() opens for @a c. */
static void batch_open(struct Client *c, const char *id)
{
  struct Connection *con = cli_connect(c);
  ircd_strncpy(con->con_batch[0].id, id, sizeof(con->con_batch[0].id));
  con->con_batch[0].parent[0] = '\0';
  con->con_batch_depth = 1;
  cli_labeled_batch(c) = 1;
}

static int setup(void **state)
{
  (void)state;
  memset(&me, 0, sizeof(me));
  memset(&me_con, 0, sizeof(me_con));
  me.cli_connect = &me_con;
  me_con.con_client = &me;
  cli_status(&me) = STAT_ME;
  ircd_strncpy(cli_name(&me), "hub.test", sizeof(cli_name(&me)));

  fixture_client(&asker, &asker_con, &asker_user, "nick", 5);
  fixture_client(&sibling, &sibling_con, &sibling_user, "nick", 6);
  fixture_client(&other, &other_con, &other_user, "other", 7);
  /* The sibling's last command was labeled and answered long ago. */
  ircd_strncpy(cli_label(&sibling), "OLD", sizeof(cli_label(&sibling)));
  cli_label_responded(&sibling) = 1;

  chan = calloc(1, sizeof(*chan) + 8);
  assert_non_null(chan);
  strcpy(chan->chname, "#c");
  memset(&m_asker, 0, sizeof(m_asker));
  memset(&m_sibling, 0, sizeof(m_sibling));
  memset(&m_other, 0, sizeof(m_other));
  m_asker.user = &asker;
  m_sibling.user = &sibling;
  m_other.user = &other;
  m_asker.channel = m_sibling.channel = m_other.channel = chan;
  chan->members = &m_asker;
  m_asker.next_member = &m_sibling;
  m_sibling.next_member = &m_other;

  memset(sent, 0, sizeof(sent));
  n_sent = 0;
  profile_hidden = NULL;
  sendcmdto_set_client_msgid(NULL);
  return 0;
}

static int teardown(void **state)
{
  (void)state;
  batch_hold_free(&asker_con);
  free(chan);
  chan = NULL;
  return 0;
}

/** The line @a c was sent, or NULL; there must be at most one. */
static const char *line_to(struct Client *c)
{
  const char *found = NULL;
  int i;

  for (i = 0; i < n_sent; i++)
    if (sent[i].to == c) {
      assert_null(found);
      found = sent[i].text;
    }
  return found;
}

/** The tag region of @a line ("" when it has none), without the '@'. */
static const char *tags_of(const char *line, char *buf, size_t len)
{
  const char *sp;

  buf[0] = '\0';
  if (line[0] != '@')
    return buf;
  sp = strchr(line, ' ');
  assert_non_null(sp);
  snprintf(buf, len, "%.*s", (int)(sp - line - 1), line + 1);
  return buf;
}

/** Whether tag @a name (with "=" or alone) is in @a line's tags. */
static int has_tag(const char *line, const char *name)
{
  char tags[8192];
  char *tok, *save = NULL;
  size_t n = strlen(name);

  tags_of(line, tags, sizeof(tags));
  for (tok = strtok_r(tags, ";", &save); tok; tok = strtok_r(NULL, ";", &save))
    if (!strncmp(tok, name, n) && (tok[n] == '=' || tok[n] == '\0'))
      return 1;
  return 0;
}

/** The value of tag @a name in @a line, or "". */
static const char *tag_value(const char *line, const char *name, char *buf, size_t len)
{
  char tags[8192];
  char *tok, *save = NULL;
  size_t n = strlen(name);

  buf[0] = '\0';
  tags_of(line, tags, sizeof(tags));
  for (tok = strtok_r(tags, ";", &save); tok; tok = strtok_r(NULL, ";", &save))
    if (!strncmp(tok, name, n) && tok[n] == '=') {
      snprintf(buf, len, "%s", tok + n + 1);
      break;
    }
  return buf;
}

/** The line past its tag region. */
static const char *body_of(const char *line)
{
  if (line[0] == '@') {
    const char *sp = strchr(line, ' ');
    return sp ? sp + 1 : line;
  }
  return line;
}

/* ------------------------------------------------------------------ */
/* A channel event the asker's own command caused                      */
/* ------------------------------------------------------------------ */

/* PART #c from the asker: its copy carries the label (consumed, so no
 * ACK), nobody else's does -- not its bouncer sibling's, whose own label
 * is long answered. */
static void test_respond_fanout_labels_only_the_asker(void **state)
{
  const char *a, *s, *o;
  char v[64];

  (void)state;
  label_pending(&asker, "L20");
  sendcmdto_set_client_event("MSGID00000001", 1700000000123ULL);
  sendcmdto_channel_butserv_respond(&asker, CMD_PART, chan, &asker, 0,
                                    "%H :%s", chan, "bye");
  sendcmdto_set_client_msgid(NULL);

  a = line_to(&asker);
  s = line_to(&sibling);
  o = line_to(&other);
  assert_non_null(a);
  assert_non_null(s);
  assert_non_null(o);
  assert_string_equal(tag_value(a, "label", v, sizeof(v)), "L20");
  assert_string_equal(tag_value(a, "msgid", v, sizeof(v)), "MSGID00000001");
  assert_true(has_tag(a, "time"));
  assert_string_equal(body_of(a), ":nick!u@h.example PART #c :bye");
  assert_int_equal(cli_label_responded(&asker), 1);
  assert_false(has_tag(s, "label"));
  assert_false(has_tag(o, "label"));
  assert_string_equal(body_of(s), body_of(a));
  assert_string_equal(tag_value(s, "msgid", v, sizeof(v)), "MSGID00000001");
}

/* Inside the labeled batch its command opened (PART #a,#b, JOIN 0) the
 * asker's copy is tagged with the batch, and the label stays for the
 * batch's BATCH line alone. */
static void test_respond_fanout_joins_labeled_batch(void **state)
{
  const char *a, *o;
  char v[64];

  (void)state;
  label_pending(&asker, "L21");
  cli_label_responded(&asker) = 1;   /* the BATCH +id line took it */
  batch_open(&asker, "BID1");
  sendcmdto_channel_butserv_respond(&asker, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  a = line_to(&asker);
  o = line_to(&other);
  assert_non_null(a);
  assert_string_equal(tag_value(a, "batch", v, sizeof(v)), "BID1");
  assert_false(has_tag(a, "label"));
  assert_false(has_tag(o, "batch"));
}

/* A bouncer device's PART: the event is sourced from its session primary
 * (here the sibling, as m_part rewrites it), and the label is the
 * device's, so only the device's copy carries it. */
static void test_respond_fanout_device_of_a_session(void **state)
{
  const char *a, *s;
  char v[64];

  (void)state;
  label_pending(&asker, "D1");
  sendcmdto_channel_butserv_respond(&sibling, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  a = line_to(&asker);
  s = line_to(&sibling);
  assert_string_equal(tag_value(a, "label", v, sizeof(v)), "D1");
  assert_false(has_tag(s, "label"));
  assert_int_equal(cli_label_responded(&sibling), 1);
}

/* An asker that gets no copy (not a member here) is not answered by the
 * fan-out: its label stays pending, and parse.c sends the ACK. */
static void test_respond_fanout_asker_not_member(void **state)
{
  (void)state;
  label_pending(&asker, "L22");
  m_sibling.next_member = &m_other;
  chan->members = &m_sibling;
  sendcmdto_channel_butserv_respond(&sibling, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  assert_null(line_to(&asker));
  assert_int_equal(cli_label_responded(&asker), 0);
}

/* The plain fan-out labels no one: other callers are unchanged. */
static void test_plain_fanout_labels_no_one(void **state)
{
  (void)state;
  label_pending(&asker, "L23");
  sendcmdto_channel_butserv_butone(&asker, CMD_PART, chan, NULL, 0, ":%H", chan);
  assert_false(has_tag(line_to(&asker), "label"));
  assert_int_equal(cli_label_responded(&asker), 0);
}

/* sendcmdto_one_event() with respond: the label, once. */
static void test_one_event_respond_label_once(void **state)
{
  char v[64];

  (void)state;
  label_pending(&asker, "L24");
  sendcmdto_one_event(&asker, CMD_SETNAME, &asker, 1, ":%s", "new name");
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "L24");
  sendcmdto_one_event(&asker, CMD_SETNAME, &asker, 1, ":%s", "again");
  assert_false(has_tag(sent[1].text, "label"));
  assert_int_equal(cli_label_responded(&asker), 1);
}

/* ------------------------------------------------------------------ */
/* A message the client sent itself                                    */
/* ------------------------------------------------------------------ */

/* PRIVMSG nick :to myself without echo-message: the delivered copy has
 * the message's tags and no label; the label stays pending for the ACK. */
static void test_delivery_takes_no_label(void **state)
{
  const char *a;
  char v[64];

  (void)state;
  label_pending(&asker, "L3");
  sendcmdto_set_client_event("MSGID00000002", 1700000000456ULL);
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &asker, NULL, "%C :%s",
                         &asker, "to myself");
  sendcmdto_set_client_msgid(NULL);
  a = line_to(&asker);
  assert_non_null(a);
  assert_false(has_tag(a, "label"));
  assert_string_equal(tag_value(a, "msgid", v, sizeof(v)), "MSGID00000002");
  assert_true(has_tag(a, "time"));
  assert_string_equal(body_of(a), ":nick!u@h.example PRIVMSG nick :to myself");
  assert_int_equal(cli_label_responded(&asker), 0);
}

/* Nor does it join the labeled batch its command opened (PRIVMSG to a
 * list of targets): it is not part of the answer. */
static void test_delivery_outside_labeled_batch(void **state)
{
  const char *a;

  (void)state;
  label_pending(&asker, "L4");
  cli_label_responded(&asker) = 1;
  batch_open(&asker, "BID2");
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &asker, NULL, "%C :%s",
                         &asker, "x");
  a = line_to(&asker);
  assert_false(has_tag(a, "batch"));
  assert_false(has_tag(a, "label"));
}

/* Client-only tags lead the delivered copy for a message-tags client,
 * and are left off for one without. */
static void test_delivery_client_tags(void **state)
{
  const char *a;
  char v[64];

  (void)state;
  label_pending(&asker, "L5");
  sendcmdto_one_delivery(&asker, CMD_TAGMSG, &asker, "+typing=active",
                         "%C", &asker);
  a = line_to(&asker);
  assert_true(!strncmp(a, "@+typing=active;", 16));
  assert_string_equal(tag_value(a, "+typing", v, sizeof(v)), "active");
  assert_false(has_tag(a, "label"));

  FlagClr(cli_active_own(&other), CAP_MSGTAGS);
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &other, "+typing=active",
                         "%C :%s", &other, "y");
  assert_false(has_tag(line_to(&other), "+typing"));
}

/* A client with no tag capability gets the bare line. */
static void test_delivery_no_tags_at_all(void **state)
{
  (void)state;
  memset(cli_active_own(&other), 0, sizeof(*cli_active_own(&other)));
  label_pending(&other, "L6");
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &other, "+x=y", "%C :%s",
                         &other, "plain");
  assert_string_equal(line_to(&other), ":nick!u@h.example PRIVMSG other :plain");
}

/* The copy of a private message sent to another device of the sender's
 * bouncer session (bounce_echo_pm_to_session): the sender's client-only
 * tags and the message's msgid and time lead it, and it joins no batch
 * that device has open -- a batch on its stack that is not a labeled
 * batch (an async LIST's own is detached between its lines, send.c's
 * nesting model; this guards the entry point should one ever be left
 * there) -- nor takes the label its own command left pending
 * (sendcmdto_one_tags_with_client, used before, stamps the innermost
 * batch whatever it is). */
static void test_delivery_session_echo_outside_open_batch(void **state)
{
  struct Connection *con = cli_connect(&sibling);
  const char *s;
  char v[64];

  (void)state;
  label_pending(&sibling, "SIB1");   /* the device's own command, not this one */
  ircd_strncpy(con->con_batch[0].id, "LISTB", sizeof(con->con_batch[0].id));
  con->con_batch[0].parent[0] = '\0';
  con->con_batch_depth = 1;          /* open on the device's stack ... */
  cli_labeled_batch(&sibling) = 0;   /* ... and not a labeled batch */
  assert_string_equal(cli_batch_id(&sibling), "LISTB");
  sendcmdto_set_client_event("MSGID00000009", 1700000000789ULL);
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &sibling, "+seance/edit=MSGID00000001",
                         "%s :%s", "other", "edited");
  s = line_to(&sibling);
  assert_non_null(s);
  assert_string_equal(tag_value(s, "+seance/edit", v, sizeof(v)), "MSGID00000001");
  assert_string_equal(tag_value(s, "msgid", v, sizeof(v)), "MSGID00000009");
  assert_string_equal(tag_value(s, "time", v, sizeof(v)), "2023-11-14T22:13:20.789Z");
  assert_false(has_tag(s, "batch"));
  assert_false(has_tag(s, "label"));
  assert_int_equal(cli_label_responded(&sibling), 0);
  assert_string_equal(body_of(s), ":nick!u@h.example PRIVMSG other :edited");
  sendcmdto_set_client_msgid(NULL);
}

/* A private message's echo to its sender with client-only tags
 * (relay_private_message: sendcmdto_one_client_tags, as a channel
 * message's echo): the client tags, the line's label once, and the
 * event's tags as every other copy has them -- the armed msgid and exact
 * time, account, bot.  Inside the labeled batch the line opened (an away
 * reply or a WARN beside it), the batch instead of the label.  An async
 * LIST's batch, detached between its lines, catches neither. */
static void test_pm_echo_with_client_tags(void **state)
{
  char list[16], v[64];
  const char *s;

  (void)state;
  FlagSet(cli_active_own(&asker), CAP_ACCOUNTTAG);
  ircd_strncpy(cli_user(&asker)->account, "acct1", sizeof(cli_user(&asker)->account));
  SetAccount(&asker);
  SetBot(&asker);

  /* an earlier line's async LIST: its batch detached from the stack */
  label_pending(&asker, "LIST1");
  send_batch_start(&asker, "labeled-response");
  batch_detach(&asker, list, sizeof(list));
  assert_true(list[0] != '\0');
  n_sent = 0;
  memset(sent, 0, sizeof(sent));

  /* the PRIVMSG's bare echo: the one line that answers it */
  label_pending(&asker, "PM1");
  sendcmdto_set_client_event("MSGID00000011", 1700000000321ULL);
  sendcmdto_one_client_tags(&asker, MSG_PRIVATE, &asker, "+draft/reply=MSGID00000001",
                            "%s :%s", "other", "edited");
  s = line_to(&asker);
  assert_non_null(s);
  assert_true(!strncmp(s, "@+draft/reply=MSGID00000001;", 28));
  assert_string_equal(tag_value(s, "label", v, sizeof(v)), "PM1");
  assert_false(has_tag(s, "batch"));
  assert_string_equal(tag_value(s, "msgid", v, sizeof(v)), "MSGID00000011");
  assert_string_equal(tag_value(s, "time", v, sizeof(v)), "2023-11-14T22:13:20.321Z");
  assert_string_equal(tag_value(s, "account", v, sizeof(v)), "acct1");
  assert_true(has_tag(s, "bot"));
  assert_string_equal(body_of(s), ":nick!u@h.example PRIVMSG other :edited");
  assert_int_equal(cli_label_responded(&asker), 1);

  /* inside the labeled batch the line opened: the batch, not the label */
  n_sent = 0;
  memset(sent, 0, sizeof(sent));
  label_pending(&asker, "PM2");
  cli_label_responded(&asker) = 1;   /* the BATCH + line took it */
  batch_open(&asker, "BID9");
  sendcmdto_one_client_tags(&asker, MSG_PRIVATE, &asker, "+draft/reply=MSGID00000001",
                            "%s :%s", "other", "edited");
  s = line_to(&asker);
  assert_string_equal(tag_value(s, "batch", v, sizeof(v)), "BID9");
  assert_false(has_tag(s, "label"));
  assert_string_equal(tag_value(s, "msgid", v, sizeof(v)), "MSGID00000011");
  sendcmdto_set_client_msgid(NULL);
  cli_connect(&asker)->con_batch_depth = 0;
  cli_labeled_batch(&asker) = 0;
}

/* ------------------------------------------------------------------ */
/* The asker's copy when there is nothing to answer, and when it gets  */
/* none                                                                */
/* ------------------------------------------------------------------ */

/* An asker with no label pending -- an unlabeled command, or a client
 * whose command is not the one running -- gets byte for byte the copy
 * the plain fan-out gives a member with the same caps. */
static void test_respond_no_label_is_the_plain_copy(void **state)
{
  char plain[8192];

  (void)state;
  sendcmdto_set_client_event("MSGID00000003", 1700000000789ULL);
  sendcmdto_channel_butserv_butone(&sibling, CMD_PART, chan, NULL, 0,
                                   "%H :%s", chan, "x");
  snprintf(plain, sizeof(plain), "%s", line_to(&asker));
  n_sent = 0;
  sendcmdto_channel_butserv_respond(&sibling, CMD_PART, chan, &asker, 0,
                                    "%H :%s", chan, "x");
  sendcmdto_set_client_msgid(NULL);
  assert_string_equal(line_to(&asker), plain);
  assert_string_equal(line_to(&other), plain);
}

/* A label already answered (or left from an earlier command) is never
 * taken again; nor does it open a labeled batch. */
static void test_respond_answered_label_is_not_taken(void **state)
{
  (void)state;
  label_pending(&asker, "OLD2");
  cli_label_responded(&asker) = 1;
  sendcmdto_channel_butserv_respond(&asker, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  assert_false(has_tag(line_to(&asker), "label"));
  assert_int_equal(labeled_batch_start(&asker), 0);
  assert_int_equal(cli_labeled_batch(&asker), 0);
}

/* labeled-response is a no-op until batch is negotiated too: a label left
 * on a connection that holds labeled-response without batch (one an
 * answer that comes later put back, after the client dropped batch) is
 * taken by nothing -- no labeled copy, no labeled batch, no ACK, no
 * labeled FAIL.  The client gets what one without labeled-response gets. */
static void test_label_inert_without_batch(void **state)
{
  int i;

  (void)state;
  FlagClr(cli_active_own(&asker), CAP_BATCH);
  FlagClr(cli_active(&asker), CAP_BATCH);
  label_pending(&asker, "L40");

  sendcmdto_channel_butserv_respond(&asker, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  assert_false(has_tag(line_to(&asker), "label"));
  assert_int_equal(cli_label_responded(&asker), 0);

  n_sent = 0;
  assert_int_equal(labeled_batch_start(&asker), 0);
  assert_int_equal(labeled_batch_start_list(&asker, "#a,#b"), 0);
  assert_int_equal(cli_labeled_batch(&asker), 0);
  send_labeled_ack(&asker);
  assert_int_equal(n_sent, 0);

  send_fail(&asker, "BATCH", "UNKNOWN_TYPE", "x", "Unknown batch type");
  assert_int_equal(n_sent, 1);
  assert_false(has_tag(sent[0].text, "label"));

  /* Batch back: live again, in either order of negotiation. */
  FlagSet(cli_active_own(&asker), CAP_BATCH);
  FlagSet(cli_active(&asker), CAP_BATCH);
  n_sent = 0;
  for (i = 0; i < MAX_SENT; i++)
    sent[i].to = NULL;
  send_labeled_ack(&asker);
  assert_int_equal(n_sent, 1);
  assert_true(has_tag(sent[0].text, "label"));
}

/* The forwarded-label batch override (s_numeric.c sets it for one
 * relayed numeric) is consumed by the line it was set for, whether or not
 * that recipient could take it: sent to a client without batch, it must
 * not ride on the NEXT line formatted for another client that has batch
 * -- that client never saw the batch. */
static void test_fwd_batch_override_consumed(void **state)
{
  char v[64];

  (void)state;
  FlagClr(cli_active_own(&other), CAP_BATCH);
  FlagClr(cli_active(&other), CAP_BATCH);

  sendcmdto_set_fwd_batch("fwd9");
  sendcmdto_one_tags(&me, CMD_NOTICE, &other, "%C :to a client without batch", &other);
  assert_non_null(line_to(&other));
  assert_false(has_tag(line_to(&other), "batch"));

  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :the next line, to a client with batch", &asker);
  assert_non_null(line_to(&asker));
  assert_false(has_tag(line_to(&asker), "batch"));

  /* Used where it is set for a client with batch: there, once. */
  n_sent = 0;
  memset(sent, 0, sizeof(sent));
  sendcmdto_set_fwd_batch("fwd10");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :in the forwarded batch", &asker);
  assert_string_equal(tag_value(line_to(&asker), "batch", v, sizeof(v)), "fwd10");
  n_sent = 0;
  memset(sent, 0, sizeof(sent));
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :after it", &asker);
  assert_false(has_tag(line_to(&asker), "batch"));
}

/* ---- nested batches (send.c's nesting model) ---- */

static void reset_sent(void)
{
  n_sent = 0;
  memset(sent, 0, sizeof(sent));
}

/** The batch id a "BATCH +<id> ..." line opens. */
static const char *opened_id(const char *line, char *buf, size_t len)
{
  const char *p = strstr(line, "BATCH +");
  assert_non_null(p);
  snprintf(buf, len, "%s", p + 7);
  if (strchr(buf, ' '))
    *strchr(buf, ' ') = '\0';
  return buf;
}

/** Whether @a ref is a legal batch reference: "Reference tag MUST contain
 * only ASCII letters, numbers, and/or hyphen" (batch spec). */
static int legal_ref(const char *ref)
{
  const char *p;

  if (!ref[0])
    return 0;
  for (p = ref; *p; p++)
    if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')
          || (*p >= '0' && *p <= '9') || *p == '-'))
      return 0;
  return 1;
}

/* A numeric with '[' or ']' (the numeric alphabet's last two characters)
 * names a batch by its value: the reference is letters, digits and hyphen
 * only, fits BATCH_REF_SIZE at its longest, and two sequences give two
 * references. */
static void test_batch_ref_legal_for_any_numeric(void **state)
{
  static const char *servers[] = { "A[", "]]", "[A", "AB", "", NULL };
  static const char *clients[] = { "]]]", "A[B", "[[[", "AAA", "]", "" };
  static const unsigned int seqs[] = { 0, 7, 0xffffffffu };
  char ref[BATCH_REF_SIZE], other[BATCH_REF_SIZE], v[64];
  size_t s, c, q;

  (void)state;
  for (s = 0; s < sizeof(servers) / sizeof(servers[0]); s++)
    for (c = 0; c < sizeof(clients) / sizeof(clients[0]); c++)
      for (q = 0; q < sizeof(seqs) / sizeof(seqs[0]); q++) {
        memset(ref, 'x', sizeof(ref));
        batch_ref_make(ref, sizeof(ref), servers[s], clients[c], seqs[q]);
        assert_true(strlen(ref) < sizeof(ref));
        assert_true(legal_ref(ref));
        assert_null(strchr(ref, '['));
        assert_null(strchr(ref, ']'));
      }

  /* The value, not the characters: "A[" is 62, "]]]" is 0x3ffff. */
  assert_string_equal(batch_ref_make(ref, sizeof(ref), "A[", "]]]", 7), "fbffff-7");
  assert_string_equal(batch_ref_make(ref, sizeof(ref), "]]", "]]]", 0xffffffffu),
                      "3fffffff-ffffffff");
  batch_ref_make(other, sizeof(other), "A[", "]]]", 8);
  assert_string_not_equal(ref, other);

  /* A connection's own batch, its client numeric "]A[": the BATCH + line
   * names it legally, and the lines inside carry the same reference. */
  reset_sent();
  ircd_strncpy(cli_yxx(&asker), "]A[", sizeof(cli_yxx(&asker)));
  assert_int_equal(send_batch_start(&asker, "t"), 1);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :inside", &asker);
  send_batch_end(&asker);
  opened_id(sent[0].text, ref, sizeof(ref));
  assert_true(legal_ref(ref));
  assert_string_equal(tag_value(sent[1].text, "batch", v, sizeof(v)), ref);
  assert_non_null(strstr(sent[2].text, ref));
}

/* An inner batch's start AND end lines carry @batch=<outer>; lines sent
 * meanwhile carry the innermost; after the inner end the outer is the
 * innermost again; the outer's own lines carry no batch tag. */
static void test_batch_nesting_tags(void **state)
{
  char outer[32], inner[32], v[64];

  (void)state;
  reset_sent();
  assert_int_equal(send_batch_start(&asker, "outer-type"), 1);
  assert_int_equal(send_batch_start(&asker, "inner-type"), 1);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :inside", &asker);
  send_batch_end(&asker);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :after the inner", &asker);
  send_batch_end(&asker);
  assert_int_equal(n_sent, 6);

  opened_id(sent[0].text, outer, sizeof(outer));
  assert_false(has_tag(sent[0].text, "batch"));
  opened_id(sent[1].text, inner, sizeof(inner));
  assert_string_equal(tag_value(sent[1].text, "batch", v, sizeof(v)), outer);
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), inner);
  assert_non_null(strstr(sent[3].text, "BATCH -"));
  assert_non_null(strstr(sent[3].text, inner));
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), outer);
  assert_string_equal(tag_value(sent[4].text, "batch", v, sizeof(v)), outer);
  assert_non_null(strstr(sent[5].text, "BATCH -"));
  assert_non_null(strstr(sent[5].text, outer));
  assert_false(has_tag(sent[5].text, "batch"));
  assert_string_equal(cli_batch_id(&asker), "");
}

/* A pending label goes on the outermost BATCH + only. */
static void test_batch_label_on_outermost(void **state)
{
  char v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "LB1");
  assert_int_equal(labeled_batch_start(&asker), 1);
  send_batch_start(&asker, "metadata x");
  send_batch_end(&asker);
  labeled_batch_end(&asker);
  assert_int_equal(n_sent, 4);
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "LB1");
  assert_false(has_tag(sent[1].text, "label"));
  assert_int_equal(cli_labeled_batch(&asker), 0);
  assert_string_equal(cli_batch_id(&asker), "");
}

/* A labeled batch a forwarded label took over (con_fwd_adopted: TRACE
 * and WHOWAS open theirs before they forward) outlives its line: the
 * handler's end of it, and parse_client()'s, take it off the stack with
 * nothing on the wire -- its BATCH - comes with the forwarded reply --
 * and a batch nested in it still ends.  The next line starts clean. */
static int ends(int i, const char *id);

static void test_adopted_labeled_batch_outlives_its_line(void **state)
{
  char outer[32], inner[32];

  (void)state;
  reset_sent();
  label_pending(&asker, "TR1");
  assert_int_equal(labeled_batch_start(&asker), 1);
  opened_id(sent[0].text, outer, sizeof(outer));
  cli_fwd_adopted(&asker) = cli_labeled_batch(&asker);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :own line", &asker);
  send_batch_start(&asker, "metadata");
  opened_id(sent[2].text, inner, sizeof(inner));
  labeled_batch_end(&asker);
  assert_int_equal(n_sent, 4);
  assert_true(ends(3, inner));        /* the nested one ends ... */
  batch_end_line(&asker);
  assert_int_equal(n_sent, 4);        /* ... the adopted one does not */
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
  assert_int_equal(cli_labeled_batch(&asker), 0);
  assert_int_equal(cli_fwd_adopted(&asker), 0);
  assert_string_equal(cli_batch_id(&asker), "");

  /* a later batch at the same depth is an ordinary one */
  label_pending(&asker, "NEXT");
  assert_int_equal(labeled_batch_start(&asker), 1);
  labeled_batch_end(&asker);
  assert_int_equal(n_sent, 6);
  (void)outer;
}

/* labeled_batch_end() and batch_end_line() end what is still open inside,
 * innermost first, each end line tagged with its own parent. */
static void test_batch_end_line_closes_inner_first(void **state)
{
  char outer[32], inner[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "LB2");
  labeled_batch_start(&asker);
  send_batch_start(&asker, "draft/authtoken *");   /* never ended by its opener */
  batch_end_line(&asker);
  assert_int_equal(n_sent, 4);
  opened_id(sent[0].text, outer, sizeof(outer));
  opened_id(sent[1].text, inner, sizeof(inner));
  assert_non_null(strstr(sent[2].text, inner));
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), outer);
  assert_non_null(strstr(sent[3].text, outer));
  assert_false(has_tag(sent[3].text, "batch"));
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
}

static int labels_sent(void);   /* below, with the deferred-batch cases */

/* A metadata batch's SET pass (metadata_batch_close(), m_metadata.c),
 * unlabeled: the -set batch is top-level, cli_labeled_batch on it.  A
 * command line to the batching connection (a mode-synced key's MODE) is
 * not one of its replies: steered (con_md_cmd_steer) with no enclosing
 * frame it carries no batch tag -- sendcmdto_one() sends it untagged, as
 * with no labeled batch at all.  Another connection's lines, and this
 * one's once the marker is cleared, are tagged as before; batch_save()
 * sets the marker aside, batch_end_line() clears it. */
static void test_md_set_pass_unlabeled_command_lines(void **state)
{
  char set[32], v[64];
  struct BatchSave save;

  (void)state;
  reset_sent();
  batch_open(&other, "OTHERB");   /* another connection, its own labeled batch */
  assert_int_equal(send_batch_start(&asker, "evilnet.github.io/metadata-batch-set nick"), 1);
  opened_id(sent[0].text, set, sizeof(set));
  assert_false(has_tag(sent[0].text, "batch"));   /* top-level */
  cli_labeled_batch(&asker) = 1;
  cli_md_cmd_steer(&asker) = 1;
  cli_md_cmd_frame(&asker) = 0;

  sendcmdto_one(&asker, CMD_MODE, &asker, "%s :+i", "nick");
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1].text, ":nick!u@h.example MODE nick :+i");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :y", &asker);
  assert_false(has_tag(sent[2].text, "batch"));
  assert_true(has_tag(sent[2].text, "time"));
  sendcmdto_one(&me, CMD_NOTICE, &other, "%C :z", &other);
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), "OTHERB");

  /* Set aside with the frames, back with them. */
  batch_save(&asker, &save);
  assert_int_equal(cli_md_cmd_steer(&asker), 0);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :saved", &asker);
  assert_false(has_tag(sent[4].text, "batch"));
  batch_restore(&asker, &save);
  assert_int_equal(cli_md_cmd_steer(&asker), 1);

  /* Cleared: the innermost (the -set batch) again. */
  cli_md_cmd_steer(&asker) = 0;
  reset_sent();
  sendcmdto_one(&asker, CMD_MODE, &asker, "%s :-i", "nick");
  assert_string_equal(tag_value(sent[0].text, "batch", v, sizeof(v)), set);

  /* The end of the line clears it, whatever is left open. */
  cli_md_cmd_steer(&asker) = 1;
  batch_end_line(&asker);
  assert_int_equal(cli_md_cmd_steer(&asker), 0);
  assert_int_equal(cli_md_cmd_frame(&asker), 0);
}

/* Labeled: the labeled response is a deferred labeled batch
 * (labeled_batch_defer()), the -set batch nested in it.  The steered MODE
 * takes the labeled response's tag, not the -set batch's: it is a second
 * message of the answer, so the labeled-response batch opens, with the
 * label, around the -set batch and the MODE.  Ending the enclosing frame
 * clears the marker. */
static void test_md_set_pass_labeled_command_lines(void **state)
{
  char outer[32], set[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "LM1");
  assert_int_equal(labeled_batch_defer(&asker), 1);
  assert_int_equal(cli_labeled_batch(&asker), 1);
  send_batch_start(&asker, "evilnet.github.io/metadata-batch-set nick");
  cli_labeled_batch(&asker) = 2;
  cli_md_cmd_steer(&asker) = 1;
  cli_md_cmd_frame(&asker) = 1;
  assert_int_equal(n_sent, 0);          /* held: one message so far */
  sendcmdto_one(&asker, CMD_MODE, &asker, "%s :+i", "nick");
  assert_int_equal(n_sent, 3);          /* two: the batch opens */
  opened_id(sent[0].text, outer, sizeof(outer));
  assert_non_null(strstr(sent[0].text, "labeled-response"));
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "LM1");
  opened_id(sent[1].text, set, sizeof(set));
  assert_string_equal(tag_value(sent[1].text, "batch", v, sizeof(v)), outer);
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), outer);
  assert_false(has_tag(sent[2].text, "label"));
  assert_string_equal(body_of(sent[2].text), ":nick!u@h.example MODE nick :+i");

  send_batch_end(&asker);               /* the -set batch */
  assert_int_equal(cli_md_cmd_steer(&asker), 1);   /* its frame is the outer one */
  cli_labeled_batch(&asker) = 1;
  labeled_batch_end(&asker);
  assert_int_equal(cli_md_cmd_steer(&asker), 0);
  assert_int_equal(cli_md_cmd_frame(&asker), 0);
  assert_int_equal(n_sent, 5);
  assert_non_null(strstr(sent[3].text, set));
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), outer);
  assert_non_null(strstr(sent[4].text, outer));
  assert_int_equal(labels_sent(), 1);
}

/* Past BATCH_NEST_MAX a start opens nothing (its lines stay in the
 * innermost batch) and its end ends nothing: the pairing holds. */
static void test_batch_depth_cap(void **state)
{
  char deepest[32], v[64];
  int i, starts = 0, ends = 0;

  (void)state;
  reset_sent();
  for (i = 0; i < BATCH_NEST_MAX; i++)
    assert_int_equal(send_batch_start(&asker, "t"), 1);
  opened_id(sent[BATCH_NEST_MAX - 1].text, deepest, sizeof(deepest));
  assert_int_equal(send_batch_start(&asker, "t"), 0);       /* over the cap */
  assert_string_equal(cli_batch_id(&asker), deepest);
  for (i = 0; i <= BATCH_NEST_MAX; i++)
    send_batch_end(&asker);
  for (i = 0; i < n_sent; i++) {
    if (strstr(sent[i].text, "BATCH +")) starts++;
    if (strstr(sent[i].text, "BATCH -")) ends++;
  }
  assert_int_equal(starts, BATCH_NEST_MAX);
  assert_int_equal(ends, BATCH_NEST_MAX);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
  assert_int_equal(cli_connect(&asker)->con_batch_over, 0);
  (void)v;
}

/* A labeled batch asked for at the depth cap opens nothing: the label is
 * answered there and then, once, by a labeled ACK outside every batch, and
 * the answer's lines go out in the innermost batch unlabeled; no ACK
 * follows them, and the pairing holds. */
static void test_labeled_batch_at_cap_answers_once(void **state)
{
  char deepest[32], v[64];
  int i, labels = 0;

  (void)state;
  reset_sent();
  for (i = 0; i < BATCH_NEST_MAX; i++)
    send_batch_start(&asker, "t");
  opened_id(sent[BATCH_NEST_MAX - 1].text, deepest, sizeof(deepest));
  label_pending(&asker, "CAP1");
  assert_int_equal(labeled_batch_start(&asker), 0);
  assert_int_equal(n_sent, BATCH_NEST_MAX + 1);
  assert_string_equal(body_of(sent[BATCH_NEST_MAX].text), ":hub.test ACK");
  assert_string_equal(tag_value(sent[BATCH_NEST_MAX].text, "label", v, sizeof(v)), "CAP1");
  assert_false(has_tag(sent[BATCH_NEST_MAX].text, "batch"));
  assert_int_equal(cli_label_responded(&asker), 1);
  assert_int_equal(cli_labeled_batch(&asker), 0);

  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :a line of the answer", &asker);
  assert_string_equal(tag_value(sent[BATCH_NEST_MAX + 1].text, "batch", v, sizeof(v)),
                      deepest);
  send_labeled_ack(&asker);                  /* parse_client()'s: nothing */
  batch_end_line(&asker);
  for (i = 0; i < n_sent; i++)
    if (has_tag(sent[i].text, "label"))
      labels++;
  assert_int_equal(labels, 1);
  assert_int_equal(n_sent, BATCH_NEST_MAX + 2 + BATCH_NEST_MAX);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
  assert_int_equal(cli_connect(&asker)->con_batch_over, 0);
}

/* An asynchronous batch (LIST's) is detached from the stack when its line
 * is done: a later labeled line's batch is NOT nested in it and does not
 * disturb it; the LIST's lines, sent while it is resumed, carry its id;
 * both end, each untagged (top level). */
static void test_batch_async_and_unrelated_labeled(void **state)
{
  char list[16], lab[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "LIST1");
  send_batch_start(&asker, "labeled-response");
  batch_detach(&asker, list, sizeof(list));
  assert_true(list[0] != '\0');
  assert_string_equal(cli_batch_id(&asker), "");

  /* a later line: labeled WHOIS */
  label_pending(&asker, "WHOIS1");
  assert_int_equal(labeled_batch_start(&asker), 1);
  opened_id(sent[1].text, lab, sizeof(lab));
  assert_false(has_tag(sent[1].text, "batch"));          /* not inside LIST */
  assert_string_equal(tag_value(sent[1].text, "label", v, sizeof(v)), "WHOIS1");
  batch_end_line(&asker);
  assert_false(has_tag(sent[2].text, "batch"));

  /* the LIST goes on */
  batch_resume(&asker, list);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :a LIST line", &asker);
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), list);
  batch_suspend(&asker);
  assert_string_equal(cli_batch_id(&asker), "");
  batch_resume(&asker, list);
  send_batch_end(&asker);
  assert_non_null(strstr(sent[4].text, "BATCH -"));
  assert_non_null(strstr(sent[4].text, list));
  assert_false(has_tag(sent[4].text, "batch"));
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
}

/* A client without batch: frames with no id, nothing on the wire, the
 * pairing kept. */
static void test_batch_without_batch_cap(void **state)
{
  (void)state;
  reset_sent();
  FlagClr(cli_active_own(&other), CAP_BATCH);
  FlagClr(cli_active(&other), CAP_BATCH);
  assert_int_equal(send_batch_start(&other, "t"), 0);
  sendcmdto_one_tags(&me, CMD_NOTICE, &other, "%C :plain", &other);
  send_batch_end(&other);
  assert_int_equal(n_sent, 1);
  assert_false(has_tag(sent[0].text, "batch"));
  assert_int_equal(cli_connect(&other)->con_batch_depth, 0);
}

/* ---- a deferred labeled batch (labeled_batch_defer()) ---- */

/** Lines in sent[] carrying a label tag. */
static int labels_sent(void)
{
  int i, n = 0;

  for (i = 0; i < n_sent; i++)
    if (has_tag(sent[i].text, "label"))
      n++;
  return n;
}

/* An answer of no message: nothing goes out while the line runs; at its
 * end the lines that are not the answer (a message delivered to oneself)
 * go out as they were, then the label's ACK.  No BATCH line. */
static void test_deferred_none_is_ack(void **state)
{
  char v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "D0");
  assert_int_equal(labeled_batch_defer(&asker), 1);
  assert_int_equal(cli_label_responded(&asker), 1);
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &asker, NULL, "%C :%s", &asker, "self");
  assert_int_equal(n_sent, 0);                /* held */
  batch_end_line(&asker);
  send_labeled_ack(&asker);                   /* parse_client()'s: nothing */
  assert_int_equal(n_sent, 2);
  assert_string_equal(body_of(sent[0].text), ":nick!u@h.example PRIVMSG nick :self");
  assert_false(has_tag(sent[0].text, "label"));
  assert_false(has_tag(sent[0].text, "batch"));
  assert_string_equal(body_of(sent[1].text), ":hub.test ACK");
  assert_string_equal(tag_value(sent[1].text, "label", v, sizeof(v)), "D0");
  assert_null(con_batch_hold(&asker_con));
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
}

/* An answer of one line: it goes out bare, the label in place of the
 * batch tag; no BATCH line, no ACK. */
static void test_deferred_one_line_takes_label(void **state)
{
  char v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "D1");
  labeled_batch_defer(&asker);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :the one reply", &asker);
  assert_int_equal(n_sent, 0);
  batch_end_line(&asker);
  send_labeled_ack(&asker);
  assert_int_equal(n_sent, 1);
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "D1");
  assert_false(has_tag(sent[0].text, "batch"));
  assert_true(has_tag(sent[0].text, "time"));       /* the other tags kept */
  assert_string_equal(body_of(sent[0].text), ":hub.test NOTICE nick :the one reply");
}

/* A second message opens the batch at once: its BATCH + line with the
 * label, the held lines, then the rest as they come, and BATCH - at the
 * end; lines not in the answer keep their place, untagged. */
static void test_deferred_second_message_opens_batch(void **state)
{
  char id[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "D2");
  labeled_batch_defer(&asker);
  sendcmdto_one_delivery(&asker, CMD_PRIVATE, &asker, NULL, "%C :%s", &asker, "self");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :first", &asker);
  assert_int_equal(n_sent, 0);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :second", &asker);
  assert_int_equal(n_sent, 4);                       /* opened */
  opened_id(sent[0].text, id, sizeof(id));
  assert_true(legal_ref(id));
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "D2");
  assert_non_null(strstr(sent[0].text, "BATCH +"));
  assert_non_null(strstr(sent[0].text, " labeled-response"));
  assert_false(has_tag(sent[1].text, "batch"));       /* the delivery */
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), id);
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), id);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :third", &asker);
  assert_int_equal(n_sent, 5);                       /* no longer held */
  batch_end_line(&asker);
  send_labeled_ack(&asker);
  assert_int_equal(n_sent, 6);
  assert_non_null(strstr(sent[5].text, "BATCH -"));
  assert_non_null(strstr(sent[5].text, id));
  assert_int_equal(labels_sent(), 1);
}

/* An answer that is one typed batch (a metadata batch nested in the
 * deferred one): as if no labeled batch had been asked for -- the label on
 * the typed batch's BATCH + line, its BATCH - untagged, its lines tagged
 * with it. */
static void test_deferred_one_nested_batch(void **state)
{
  char inner[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "D3");
  labeled_batch_defer(&asker);
  send_batch_start(&asker, "metadata");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :inside", &asker);
  send_batch_end(&asker);
  assert_int_equal(n_sent, 0);
  labeled_batch_end(&asker);
  assert_int_equal(n_sent, 3);
  opened_id(sent[0].text, inner, sizeof(inner));
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "D3");
  assert_false(has_tag(sent[0].text, "batch"));
  assert_string_equal(tag_value(sent[1].text, "batch", v, sizeof(v)), inner);
  {
    char want[64];
    snprintf(want, sizeof(want), ":hub.test BATCH -%s", inner);
    assert_string_equal(sent[2].text, want);       /* untagged */
  }
  assert_int_equal(labels_sent(), 1);
  assert_int_equal(cli_labeled_batch(&asker), 0);
}

/* A typed batch AND another line (a FAIL beside the metadata batch): two
 * messages, so the labeled batch opens, the typed one nested in it. */
static void test_deferred_nested_batch_and_line(void **state)
{
  char outer[32], inner[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "D4");
  labeled_batch_defer(&asker);
  send_batch_start(&asker, "metadata");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :inside", &asker);
  send_batch_end(&asker);
  assert_int_equal(n_sent, 0);
  send_fail(&asker, "METADATA", "KEY_INVALID", "k", "Invalid key");
  assert_int_equal(n_sent, 5);
  opened_id(sent[0].text, outer, sizeof(outer));
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "D4");
  opened_id(sent[1].text, inner, sizeof(inner));
  assert_string_equal(tag_value(sent[1].text, "batch", v, sizeof(v)), outer);
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), inner);
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), outer);
  assert_string_equal(tag_value(sent[4].text, "batch", v, sizeof(v)), outer);
  assert_non_null(strstr(sent[4].text, "FAIL METADATA KEY_INVALID"));
  batch_end_line(&asker);
  assert_int_equal(n_sent, 6);
  assert_non_null(strstr(sent[5].text, outer));
  assert_int_equal(labels_sent(), 1);
}

/* The hold is bounded: past BATCH_HOLD_MAX lines the batch is opened (a
 * labeled batch around one message is legal), nothing is lost, the order
 * is kept. */
static void test_deferred_hold_bounded(void **state)
{
  int i;
  char v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "D5");
  labeled_batch_defer(&asker);
  for (i = 0; i < BATCH_HOLD_MAX - 1; i++)
    sendcmdto_one_delivery(&asker, CMD_PRIVATE, &asker, NULL, "%C :%d", &asker, i);
  assert_int_equal(n_sent, 0);                       /* all held */
  for (; i < BATCH_HOLD_MAX + 6; i++)
    sendcmdto_one_delivery(&asker, CMD_PRIVATE, &asker, NULL, "%C :%d", &asker, i);
  assert_int_equal(n_sent, 1 + BATCH_HOLD_MAX + 6);
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "D5");
  for (i = 0; i < BATCH_HOLD_MAX + 6; i++) {
    char want[64];
    snprintf(want, sizeof(want), ":nick!u@h.example PRIVMSG nick :%d", i);
    assert_string_equal(body_of(sent[1 + i].text), want);
  }
  batch_end_line(&asker);
  assert_non_null(strstr(sent[1 + BATCH_HOLD_MAX + 6].text, "BATCH -"));
}

/* A client that has not negotiated labels, or no label pending: nothing
 * deferred, nothing held. */
static void test_deferred_needs_a_label(void **state)
{
  (void)state;
  reset_sent();
  assert_int_equal(labeled_batch_defer(&asker), 0);
  label_pending(&asker, "D6");
  FlagClr(cli_active_own(&asker), CAP_LABELEDRESP);
  assert_int_equal(labeled_batch_defer(&asker), 0);
  assert_null(con_batch_hold(&asker_con));
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :x", &asker);
  assert_int_equal(n_sent, 1);
}


/* ---- the stack's other operations ---- */

/** Whether sent[i] is "BATCH -<id>". */
static int ends(int i, const char *id)
{
  char want[64];
  const char *b = body_of(sent[i].text);
  snprintf(want, sizeof(want), ":hub.test BATCH -%s", id);
  return !strcmp(b, want);
}

/* batch_save() with frames open (a labeled batch and one nested in it)
 * sets them aside: an asynchronous answer's labeled batch opens at the top
 * level (not nested in them), carries its own label, and batch_restore()
 * ends it before putting the saved ones back; the line's frames then go on
 * and end innermost first, as if nothing had happened. */
static void test_batch_save_restore_with_frames_open(void **state)
{
  struct BatchSave save;
  char outer[32], inner[32], async[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "LINE");
  labeled_batch_start(&asker);
  send_batch_start(&asker, "metadata");
  opened_id(sent[0].text, outer, sizeof(outer));
  opened_id(sent[1].text, inner, sizeof(inner));

  batch_save(&asker, &save);                       /* an async answer */
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
  assert_int_equal(cli_labeled_batch(&asker), 0);
  assert_string_equal(cli_batch_id(&asker), "");
  label_pending(&asker, "ASYNC");
  assert_int_equal(labeled_batch_start(&asker), 1);
  opened_id(sent[2].text, async, sizeof(async));
  assert_false(has_tag(sent[2].text, "batch"));    /* top level */
  assert_string_equal(tag_value(sent[2].text, "label", v, sizeof(v)), "ASYNC");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :async line", &asker);
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), async);
  batch_restore(&asker, &save);
  assert_true(ends(4, async));
  assert_false(has_tag(sent[4].text, "batch"));

  /* the line's frames are back as they were */
  assert_string_equal(cli_batch_id(&asker), inner);
  assert_int_equal(cli_labeled_batch(&asker), 1);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :line again", &asker);
  assert_string_equal(tag_value(sent[5].text, "batch", v, sizeof(v)), inner);
  batch_end_line(&asker);
  assert_true(ends(6, inner));
  assert_string_equal(tag_value(sent[6].text, "batch", v, sizeof(v)), outer);
  assert_true(ends(7, outer));
  assert_int_equal(n_sent, 8);
}

/* batch_resume() at the depth cap opens nothing (counted over the cap):
 * its lines stay in the innermost batch, batch_suspend() takes nothing
 * off, and the stack is as it was. */
static void test_batch_resume_at_cap(void **state)
{
  char deepest[32], v[64];
  int i;

  (void)state;
  reset_sent();
  for (i = 0; i < BATCH_NEST_MAX; i++)
    send_batch_start(&asker, "t");
  opened_id(sent[BATCH_NEST_MAX - 1].text, deepest, sizeof(deepest));
  batch_resume(&asker, "LISTID");
  assert_int_equal(cli_connect(&asker)->con_batch_over, 1);
  assert_string_equal(cli_batch_id(&asker), deepest);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :x", &asker);
  assert_string_equal(tag_value(sent[BATCH_NEST_MAX].text, "batch", v, sizeof(v)), deepest);
  batch_suspend(&asker);
  assert_int_equal(cli_connect(&asker)->con_batch_over, 0);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, BATCH_NEST_MAX);
  assert_int_equal(n_sent, BATCH_NEST_MAX + 1);    /* nothing on the wire */
  batch_end_line(&asker);
  assert_int_equal(n_sent, 2 * BATCH_NEST_MAX + 1);
}

/* Starts and ends over and under the cap, mixed: every start is paired
 * with one end, the over-cap ones end first and send nothing, the stack
 * ends empty with as many BATCH - lines as BATCH + lines. */
static void test_batch_mixed_over_under(void **state)
{
  int i, starts = 0, endl = 0;

  (void)state;
  reset_sent();
  for (i = 0; i < BATCH_NEST_MAX - 1; i++)
    send_batch_start(&asker, "t");
  assert_int_equal(send_batch_start(&asker, "t"), 1);     /* the last one */
  assert_int_equal(send_batch_start(&asker, "t"), 0);     /* over */
  assert_int_equal(send_batch_start(&asker, "t"), 0);     /* over */
  send_batch_end(&asker);                                 /* an over one */
  assert_int_equal(cli_connect(&asker)->con_batch_over, 1);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, BATCH_NEST_MAX);
  send_batch_end(&asker);                                 /* the other */
  send_batch_end(&asker);                                 /* a real one */
  assert_int_equal(cli_connect(&asker)->con_batch_depth, BATCH_NEST_MAX - 1);
  assert_int_equal(send_batch_start(&asker, "t"), 1);     /* room again */
  assert_int_equal(send_batch_start(&asker, "t"), 0);     /* over again */
  batch_end_line(&asker);
  for (i = 0; i < n_sent; i++) {
    if (strstr(sent[i].text, "BATCH +")) starts++;
    if (strstr(sent[i].text, "BATCH -")) endl++;
  }
  assert_int_equal(starts, BATCH_NEST_MAX + 1);
  assert_int_equal(endl, BATCH_NEST_MAX + 1);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
  assert_int_equal(cli_connect(&asker)->con_batch_over, 0);
}

/* A client gaining batch with a frame open (opened without an id): a
 * batch opened now is a top-level one on the wire (its parent sent
 * nothing), and the frame without an id ends with nothing.  A client
 * losing batch with frames open: send_batch_end() sends nothing more
 * (cap_dependents_drop() ends them on the wire before the CAP ACK). */
static void test_batch_client_gains_and_loses_batch(void **state)
{
  char id[32];

  (void)state;
  reset_sent();
  FlagClr(cli_active_own(&asker), CAP_BATCH);
  FlagClr(cli_active(&asker), CAP_BATCH);
  assert_int_equal(send_batch_start(&asker, "t"), 0);     /* no id */
  FlagSet(cli_active_own(&asker), CAP_BATCH);
  FlagSet(cli_active(&asker), CAP_BATCH);
  assert_int_equal(send_batch_start(&asker, "u"), 1);
  opened_id(sent[0].text, id, sizeof(id));
  assert_false(has_tag(sent[0].text, "batch"));          /* parent had none */
  send_batch_end(&asker);
  assert_true(ends(1, id));
  assert_false(has_tag(sent[1].text, "batch"));
  send_batch_end(&asker);                                 /* the id-less one */
  assert_int_equal(n_sent, 2);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);

  /* losing it with one open */
  assert_int_equal(send_batch_start(&asker, "t"), 1);
  FlagClr(cli_active_own(&asker), CAP_BATCH);
  FlagClr(cli_active(&asker), CAP_BATCH);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :plain", &asker);
  assert_false(has_tag(sent[3].text, "batch"));
  send_batch_end(&asker);
  assert_int_equal(n_sent, 4);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
}

/* A standard reply answering the labeled line goes in its labeled batch
 * -- not in a typed batch nested in it -- and, with no labeled batch, takes
 * the label when no line has taken it; else it goes untagged. */
static void test_standard_reply_goes_to_the_labeled_frame(void **state)
{
  char outer[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "SR1");
  labeled_batch_start(&asker);
  opened_id(sent[0].text, outer, sizeof(outer));
  send_batch_start(&asker, "metadata");
  send_fail(&asker, "METADATA", "KEY_INVALID", "k", "Invalid key");
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), outer);
  assert_false(has_tag(sent[2].text, "label"));
  batch_end_line(&asker);

  /* a typed batch took the label: a FAIL after it carries neither */
  reset_sent();
  label_pending(&asker, "SR2");
  send_batch_start(&asker, "metadata");
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "SR2");
  send_fail(&asker, "METADATA", "KEY_INVALID", "k", "Invalid key");
  assert_false(has_tag(sent[1].text, "label"));
  assert_false(has_tag(sent[1].text, "batch"));
  batch_end_line(&asker);

  /* nothing took it: the FAIL does */
  reset_sent();
  label_pending(&asker, "SR3");
  send_fail(&asker, "X", "Y", NULL, "z");
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "SR3");
  assert_int_equal(cli_label_responded(&asker), 1);
}

/* The send side of a LIST sent while an asynchronous LIST runs (m_list.c,
 * "Already listing"): the old LIST's detached batch is resumed and ended
 * (BATCH -, untagged), and a new labeled batch opens at the top level
 * after it, carrying the new line's label; the abort's 323 and the new
 * listing go in it.  (The handler itself is not linked here.) */
static void test_already_listing_sequence(void **state)
{
  char old[16], neu[32], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "LIST1");
  labeled_batch_start(&asker);
  batch_detach(&asker, old, sizeof(old));
  batch_end_line(&asker);                         /* the first line ends */
  assert_int_equal(n_sent, 1);

  label_pending(&asker, "LIST2");
  batch_resume(&asker, old);                      /* the abort */
  send_batch_end(&asker);
  assert_true(ends(1, old));
  assert_false(has_tag(sent[1].text, "batch"));
  assert_int_equal(labeled_batch_start(&asker), 1);
  opened_id(sent[2].text, neu, sizeof(neu));
  assert_false(has_tag(sent[2].text, "batch"));
  assert_string_equal(tag_value(sent[2].text, "label", v, sizeof(v)), "LIST2");
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :323 of the abort", &asker);
  assert_string_equal(tag_value(sent[3].text, "batch", v, sizeof(v)), neu);
  batch_end_line(&asker);
  assert_true(ends(4, neu));
}

/* cap_dependents_drop(): everything a dropped capability leaves is undone
 * in order, before the CAP ACK -- the line's open batches ended innermost
 * first (each tagged with its parent), then the forwarded labels, the
 * asynchronous LIST's batch, the replay's batches, the multiline
 * batch, which fails (multiline_cap_dropped()) -- under its label only
 * while labels stay in use -- and the metadata batch, a labeled one
 * answered first only while labels stay in use. */
static void test_cap_dependents_drop_order(void **state)
{
  struct CapSet before, after;
  struct ListingArgs listing;
  char outer[32], inner[32], v[64];

  (void)state;
  reset_sent();
  memset(&listing, 0, sizeof(listing));
  strcpy(listing.batch_id, "LISTB");
  cli_listing(&asker) = &listing;
  FlagSet(cli_active_own(&asker), CAP_DRAFT_MULTILINE);
  before = *cli_active_own(&asker);
  memset(&after, 0, sizeof(after));

  label_pending(&asker, "CD1");
  labeled_batch_start(&asker);
  send_batch_start(&asker, "metadata");
  opened_id(sent[0].text, outer, sizeof(outer));
  opened_id(sent[1].text, inner, sizeof(inner));
  cap_dependents_drop(&asker, &before, &after);   /* CAP CLEAR */
  assert_true(ends(2, inner));
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), outer);
  assert_true(ends(3, outer));
  assert_string_equal(sent[4].text, "<fwd_label_drop_all 1>");
  assert_true(ends(5, "LISTB"));
  assert_string_equal(listing.batch_id, "");
  assert_string_equal(sent[6].text, "<replay_batch_drop>");
  assert_string_equal(sent[7].text, "<multiline_cap_dropped 0>");   /* labels go too */
  assert_int_equal(n_sent, 8);
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);

  /* draft/multiline alone: the multiline batch fails, labeled; nothing
   * else touched */
  reset_sent();
  after = before;
  FlagClr(&after, CAP_DRAFT_MULTILINE);
  strcpy(listing.batch_id, "LISTB");
  cap_dependents_drop(&asker, &before, &after);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].text, "<multiline_cap_dropped 1>");
  assert_string_equal(listing.batch_id, "LISTB");

  /* labeled-response alone: forwarded labels and the LIST's batch */
  reset_sent();
  after = before;
  FlagClr(&after, CAP_LABELEDRESP);
  cap_dependents_drop(&asker, &before, &after);
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[0].text, "<fwd_label_drop_all 1>");
  assert_true(ends(1, "LISTB"));
  cli_listing(&asker) = NULL;

  /* evilnet.github.io/metadata-batch out of use with a metadata batch
   * open: the batch fails, labeled (labels stay in use) */
  FlagSet(cli_active_own(&asker), CAP_EVILNET_METADATA_BATCH);
  FlagSet(cli_active_own(&asker), CAP_DRAFT_METADATA2);
  before = *cli_active_own(&asker);
  strcpy(test_md_ref, "MD1");
  reset_sent();
  after = before;
  FlagClr(&after, CAP_EVILNET_METADATA_BATCH);
  cap_dependents_drop(&asker, &before, &after);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].text, "<metadata_cap_dropped 1>");

  /* the metadata capability dropped: the same */
  reset_sent();
  after = before;
  FlagClr(&after, CAP_DRAFT_METADATA2);
  cap_dependents_drop(&asker, &before, &after);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].text, "<metadata_cap_dropped 1>");

  /* labeled-response too (CAP CLEAR): the batch fails unlabeled */
  reset_sent();
  memset(&after, 0, sizeof(after));
  cap_dependents_drop(&asker, &before, &after);
  assert_string_equal(sent[n_sent - 1].text, "<metadata_cap_dropped 0>");

  /* none open: nothing */
  test_md_ref[0] = '\0';
  reset_sent();
  after = before;
  FlagClr(&after, CAP_EVILNET_METADATA_BATCH);
  cap_dependents_drop(&asker, &before, &after);
  assert_int_equal(n_sent, 0);
  FlagClr(cli_active_own(&asker), CAP_EVILNET_METADATA_BATCH);
  FlagClr(cli_active_own(&asker), CAP_DRAFT_METADATA2);
}

/* sendrawto_one_answer(): a raw line answering the line being handled --
 * bare with no label and no batch (sendrawto_one()'s bytes), the label
 * when it is pending (answered once), the innermost batch when one is
 * open, and counted in a deferred labeled batch. */
static void test_sendrawto_one_answer(void **state)
{
  char v[64], outer[32], inner[32];

  (void)state;
  reset_sent();
  sendrawto_one_answer(&asker, ":%s PERSISTENCE STATUS ON ON", cli_name(&me));
  assert_string_equal(sent[0].text, ":hub.test PERSISTENCE STATUS ON ON");

  label_pending(&asker, "RA1");
  sendrawto_one_answer(&asker, "NOTICE * :one");
  assert_string_equal(sent[1].text, "@label=RA1 NOTICE * :one");
  assert_int_equal(cli_label_responded(&asker), 1);
  sendrawto_one_answer(&asker, "NOTICE * :two");
  assert_string_equal(sent[2].text, "NOTICE * :two");       /* answered */

  reset_sent();
  label_pending(&asker, "RA2");
  labeled_batch_start(&asker);
  send_batch_start(&asker, "metadata");
  opened_id(sent[0].text, outer, sizeof(outer));
  opened_id(sent[1].text, inner, sizeof(inner));
  sendrawto_one_answer(&asker, ":%s 782 nick :x", cli_name(&me));
  assert_string_equal(tag_value(sent[2].text, "batch", v, sizeof(v)), inner);
  assert_false(has_tag(sent[2].text, "label"));
  batch_end_line(&asker);

  /* the one line of a deferred answer: labeled when it resolves */
  reset_sent();
  label_pending(&asker, "RA3");
  labeled_batch_defer(&asker);
  sendrawto_one_answer(&asker, ":%s 782 nick :y", cli_name(&me));
  assert_int_equal(n_sent, 0);
  batch_end_line(&asker);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0].text, "@label=RA3 :hub.test 782 nick :y");
  (void)outer;
}

/* The exit path (s_misc.c, exit_one_client(): batch_end_all(victim, 1)
 * before the ERROR) with a deferred batch open: its held lines go out,
 * resolved -- the one answer line labeled -- and nothing stays held. */
static void test_end_all_resolves_a_deferred_batch(void **state)
{
  char v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "EX1");
  labeled_batch_defer(&asker);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :held", &asker);
  assert_int_equal(n_sent, 0);
  batch_end_all(&asker, 1);
  assert_int_equal(n_sent, 1);
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "EX1");
  assert_null(con_batch_hold(&asker_con));
  assert_int_equal(cli_connect(&asker)->con_batch_depth, 0);
}

/* A deferred batch detached (it outlives its line: batch_detach()) is
 * opened first -- its BATCH + with the label and its held lines -- and
 * resumes and ends as any detached batch. */
static void test_detach_opens_a_deferred_batch(void **state)
{
  char id[16], v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "DT1");
  labeled_batch_defer(&asker);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :held", &asker);
  batch_detach(&asker, id, sizeof(id));
  assert_int_equal(n_sent, 2);
  assert_string_equal(tag_value(sent[0].text, "label", v, sizeof(v)), "DT1");
  assert_non_null(strstr(sent[0].text, "BATCH +"));
  assert_string_equal(tag_value(sent[1].text, "batch", v, sizeof(v)), id);
  assert_null(con_batch_hold(&asker_con));
  batch_resume(&asker, id);
  send_batch_end(&asker);
  assert_true(ends(2, id));
}

/* A deferred batch set aside for an asynchronous answer (batch_save()):
 * nothing is opened; the answer goes out at once, untagged by it; the
 * deferred batch comes back with batch_restore() and resolves at the end
 * of its line -- one held line, labeled. */
static void test_save_sets_a_deferred_batch_aside(void **state)
{
  struct BatchSave save;
  char v[64];

  (void)state;
  reset_sent();
  label_pending(&asker, "SV1");
  labeled_batch_defer(&asker);
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :the line's", &asker);
  assert_int_equal(n_sent, 0);
  batch_save(&asker, &save);
  assert_null(con_batch_hold(&asker_con));
  cli_label(&asker)[0] = '\0';
  sendcmdto_one_tags(&me, CMD_NOTICE, &asker, "%C :the async answer", &asker);
  assert_int_equal(n_sent, 1);
  assert_false(has_tag(sent[0].text, "batch"));
  assert_false(has_tag(sent[0].text, "label"));
  label_pending(&asker, "SV1");
  cli_label_responded(&asker) = 1;
  batch_restore(&asker, &save);
  assert_non_null(con_batch_hold(&asker_con));
  batch_end_line(&asker);
  assert_int_equal(n_sent, 2);
  assert_string_equal(tag_value(sent[1].text, "label", v, sizeof(v)), "SV1");
  assert_string_equal(body_of(sent[1].text), ":hub.test NOTICE nick :the line's");
}

/* The fan-out's own rules decide whether the asker gets a copy at all:
 * a zombie member, a channel its profile hides, a skip mask that rules
 * it out -- no copy, and the label stays pending for the ACK. */
static void test_respond_follows_the_fanout_rules(void **state)
{
  (void)state;
  label_pending(&asker, "L30");

  SetZombie(&m_asker);
  sendcmdto_channel_butserv_respond(&sibling, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  assert_null(line_to(&asker));
  assert_int_equal(cli_label_responded(&asker), 0);
  m_asker.status = 0;

  n_sent = 0;
  profile_hidden = &asker;
  sendcmdto_channel_butserv_respond(&sibling, CMD_PART, chan, &asker, 0,
                                    ":%H", chan);
  assert_null(line_to(&asker));
  assert_non_null(line_to(&other));
  assert_int_equal(cli_label_responded(&asker), 0);
  profile_hidden = NULL;

  /* SKIP_NONOPS: only chanops are sent the line. */
  n_sent = 0;
  sendcmdto_channel_butserv_respond(&sibling, CMD_MODE, chan, &asker,
                                    SKIP_NONOPS, "%H +m", chan);
  assert_int_equal(n_sent, 0);
  assert_int_equal(cli_label_responded(&asker), 0);
  m_asker.status = CHFL_CHANOP;
  sendcmdto_channel_butserv_respond(&sibling, CMD_MODE, chan, &asker,
                                    SKIP_NONOPS, "%H +m", chan);
  assert_int_equal(n_sent, 1);
  assert_true(has_tag(line_to(&asker), "label"));
  assert_int_equal(cli_label_responded(&asker), 1);
}

/* A list of targets opens the labeled batch only when it names two or
 * more different ones; one target's line carries the label itself, and
 * none ("PART ,") is answered by ACK. */
static void test_batch_for_two_or_more_targets(void **state)
{
  static const struct { const char *list; int batch; } cases[] = {
    { "#a", 0 }, { "#a,", 0 }, { ",#a", 0 }, { ",", 0 }, { "", 0 },
    { "#a,#a", 0 }, { "#a,#A", 0 }, { "#a,#b", 1 }, { "#a,,#b", 1 },
    { "#a,#a,#b", 1 },
  };
  size_t i;

  (void)state;
  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    n_sent = 0;
    label_pending(&asker, "L31");
    cli_labeled_batch(&asker) = 0;
    cli_connect(&asker)->con_batch_depth = 0;
    assert_int_equal(labeled_batch_start_list(&asker, cases[i].list) != 0,
                     cases[i].batch);
    assert_int_equal(n_sent, cases[i].batch);
    assert_int_equal(cli_label_responded(&asker), cases[i].batch);
    if (cases[i].batch)
      assert_true(strstr(sent[0].text, "BATCH +") != NULL
                  && has_tag(sent[0].text, "label"));
  }
}

/* ------------------------------------------------------------------ */
/* A nick change: the user's own devices are told by the device pass   */
/* ------------------------------------------------------------------ */

/* The channel walk of a nick change skips the user's own bouncer devices
 * (each gets its one NICK from set_nick_name()'s device pass, in a channel
 * or not); every other member and the user itself get theirs. */
static void test_common_channels_but_devices(void **state)
{
  char v[64];

  (void)state;
  asker_user.channel = &m_asker;
  SetBouncerAlias(&sibling);
  sibling_user.alias_primary = &asker;
  sendcmdto_set_client_event("MSGID00000009", 1700000000999ULL);
  sendcmdto_common_channels_but_devices(&asker, CMD_NICK, NULL, ":%s", "new");
  assert_non_null(line_to(&asker));
  assert_non_null(line_to(&other));
  assert_null(line_to(&sibling));
  assert_string_equal(body_of(line_to(&other)), ":nick!u@h.example NICK :new");
  assert_string_equal(tag_value(line_to(&other), "msgid", v, sizeof(v)), "MSGID00000009");

  /* The device pass: one line, the same event's msgid and time, and the
   * label only for the device whose own command it answers. */
  label_pending(&sibling, "N1");
  sendcmdto_one_event(&sibling, CMD_NICK, &sibling, 1, ":%s", "new");
  sendcmdto_set_client_msgid(NULL);
  assert_string_equal(body_of(line_to(&sibling)), ":nick!u@h.example NICK :new");
  assert_string_equal(tag_value(line_to(&sibling), "msgid", v, sizeof(v)), "MSGID00000009");
  assert_string_equal(tag_value(line_to(&sibling), "label", v, sizeof(v)), "N1");

  /* With one = the user (its labeled echo went first): not the user. */
  n_sent = 0;
  sendcmdto_common_channels_but_devices(&asker, CMD_NICK, &asker, ":%s", "new");
  assert_null(line_to(&asker));
  assert_null(line_to(&sibling));
  assert_non_null(line_to(&other));

  /* A device of ANOTHER user is a member like any other. */
  n_sent = 0;
  sibling_user.alias_primary = &other;
  sendcmdto_common_channels_but_devices(&asker, CMD_NICK, NULL, ":%s", "new");
  assert_non_null(line_to(&sibling));
}

/* packet.c's parser: ARM is a handler that arms its event and returns
 * without sending; anything else is answered as m_ping() does. */
int parse_client(struct Client *cptr, char *buffer, char *bufend)
{
  (void)bufend;
  if (!strncmp(buffer, "ARM", 3))
    sendcmdto_set_client_event("MSGID00000009", 1700000000456ULL);
  else
    sendcmdto_one_tags(&me, CMD_PONG, cptr, "%C :%s", &me, "x");
  return 0;
}

static void client_line(struct Client *c, const char *line)
{
  strcpy(cli_buffer(c), line);
  assert_int_equal(client_dopacket(c, strlen(line)), 1);
}

/* An event armed by one line of a client is not on the answer to the next. */
static void test_client_event_ends_with_its_line(void **state)
{
  const char *a;
  char v[64];

  (void)state;
  client_line(&asker, "ARM");
  assert_int_equal(n_sent, 0);
  client_line(&asker, "PING x");
  a = line_to(&asker);
  assert_non_null(a);
  assert_string_equal(body_of(a), ":hub.test PONG hub.test :x");
  assert_string_not_equal(tag_value(a, "msgid", v, sizeof(v)), "MSGID00000009");
  assert_string_not_equal(tag_value(a, "time", v, sizeof(v)),
                          "2023-11-14T22:13:20.456Z");
}

/* draft/multiline going out of use clears the connection's dead client
 * batch reference (con_dead_batch_id, the metadata batch's), with a batch
 * open or none -- as multiline_discard_batch() did here before the batch
 * meter: no dead reference outlives the capability, so a client still
 * reading batch tags for the metadata batch has no PRIVMSG swallowed for
 * it later.  Dropping something else leaves it. */
static void test_cap_dependents_drop_multiline_clears_dead_ref(void **state)
{
  struct CapSet before, after;
  struct Connection *con = cli_connect(&asker);

  (void)state;
  FlagSet(cli_active_own(&asker), CAP_DRAFT_MULTILINE);
  FlagSet(cli_active_own(&asker), CAP_BATCH);
  before = *cli_active_own(&asker);
  after = before;
  FlagClr(&after, CAP_DRAFT_MULTILINE);

  /* a batch open: the drop clears the slot */
  reset_sent();
  con_dead_batch_set(con, "MD1");
  strcpy(cli_ml_batch_id(&asker), "ML1");
  cap_dependents_drop(&asker, &before, &after);
  assert_int_equal(0, strncmp(sent[0].text, "<multiline_cap_dropped", 22));
  assert_string_equal(cli_ml_batch_id(&asker), "");   /* stopped */
  assert_string_equal(con_dead_batch_id(con), "");

  /* none open: a metadata batch's dead reference is cleared too */
  reset_sent();
  con_dead_batch_set(con, "MD2");
  cap_dependents_drop(&asker, &before, &after);
  assert_string_equal(con_dead_batch_id(con), "");

  /* labeled-response dropped alone: the slot is left as it is */
  reset_sent();
  con_dead_batch_set(con, "MD3");
  after = before;
  FlagClr(&after, CAP_LABELEDRESP);
  cap_dependents_drop(&asker, &before, &after);
  assert_string_equal(con_dead_batch_id(con), "MD3");

  con_dead_batch_clear(con);
  FlagClr(cli_active_own(&asker), CAP_DRAFT_MULTILINE);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup_teardown(test_respond_fanout_labels_only_the_asker, setup, teardown),
    cmocka_unit_test_setup_teardown(test_respond_fanout_joins_labeled_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_respond_fanout_device_of_a_session, setup, teardown),
    cmocka_unit_test_setup_teardown(test_respond_fanout_asker_not_member, setup, teardown),
    cmocka_unit_test_setup_teardown(test_plain_fanout_labels_no_one, setup, teardown),
    cmocka_unit_test_setup_teardown(test_one_event_respond_label_once, setup, teardown),
    cmocka_unit_test_setup_teardown(test_respond_no_label_is_the_plain_copy, setup, teardown),
    cmocka_unit_test_setup_teardown(test_respond_answered_label_is_not_taken, setup, teardown),
    cmocka_unit_test_setup_teardown(test_respond_follows_the_fanout_rules, setup, teardown),
    cmocka_unit_test_setup_teardown(test_label_inert_without_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_ref_legal_for_any_numeric, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_nesting_tags, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_label_on_outermost, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_end_line_closes_inner_first, setup, teardown),
    cmocka_unit_test_setup_teardown(test_md_set_pass_unlabeled_command_lines, setup, teardown),
    cmocka_unit_test_setup_teardown(test_md_set_pass_labeled_command_lines, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_depth_cap, setup, teardown),
    cmocka_unit_test_setup_teardown(test_labeled_batch_at_cap_answers_once, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_async_and_unrelated_labeled, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_without_batch_cap, setup, teardown),
    cmocka_unit_test_setup_teardown(test_fwd_batch_override_consumed, setup, teardown),
    cmocka_unit_test_setup_teardown(test_adopted_labeled_batch_outlives_its_line, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_for_two_or_more_targets, setup, teardown),
    cmocka_unit_test_setup_teardown(test_sendrawto_one_answer, setup, teardown),
    cmocka_unit_test_setup_teardown(test_end_all_resolves_a_deferred_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_detach_opens_a_deferred_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_save_sets_a_deferred_batch_aside, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_save_restore_with_frames_open, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_resume_at_cap, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_mixed_over_under, setup, teardown),
    cmocka_unit_test_setup_teardown(test_batch_client_gains_and_loses_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_standard_reply_goes_to_the_labeled_frame, setup, teardown),
    cmocka_unit_test_setup_teardown(test_already_listing_sequence, setup, teardown),
    cmocka_unit_test_setup_teardown(test_cap_dependents_drop_multiline_clears_dead_ref, setup, teardown),
    cmocka_unit_test_setup_teardown(test_cap_dependents_drop_order, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_none_is_ack, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_one_line_takes_label, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_second_message_opens_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_one_nested_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_nested_batch_and_line, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_hold_bounded, setup, teardown),
    cmocka_unit_test_setup_teardown(test_deferred_needs_a_label, setup, teardown),
    cmocka_unit_test_setup_teardown(test_delivery_takes_no_label, setup, teardown),
    cmocka_unit_test_setup_teardown(test_delivery_outside_labeled_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_delivery_client_tags, setup, teardown),
    cmocka_unit_test_setup_teardown(test_delivery_no_tags_at_all, setup, teardown),
    cmocka_unit_test_setup_teardown(test_delivery_session_echo_outside_open_batch, setup, teardown),
    cmocka_unit_test_setup_teardown(test_pm_echo_with_client_tags, setup, teardown),
    cmocka_unit_test_setup_teardown(test_client_event_ends_with_its_line, setup, teardown),
    cmocka_unit_test_setup_teardown(test_common_channels_but_devices, setup, teardown),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
