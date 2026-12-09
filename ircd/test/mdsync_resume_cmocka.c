/*
 * mdsync_resume_cmocka.c - a pull answer cut at its row cap is resumed (M1)
 *
 * An answer sends at most MDSYNC_MAX_ROWS rows of an account, the newest.
 * The answerer now names the accounts it cut in the end line, and the
 * requester asks each again, rows only, in store-key order from a resume
 * key, until an answer comes back uncut.  These cases hold the REAL
 * mdsync_answer_pull / mdsync_on_pull_cut to that:
 *
 *  - an account within the cap: a bare "MD . seq";
 *  - an account over it: its name in the end line, the other not;
 *  - the sweep asks a cut account "? <seq> R <acct> +" (from the first
 *    key), one ask at a time under its own sequence, before going on;
 *  - a resumed ask sends rows after the key in key order, up to the cap,
 *    and names the last key when more remain; the last page is uncut;
 *  - a resumed answer's mark is asked on from its key, only for the
 *    account in flight, only past the key asked, only for
 *    MDSYNC_RESUME_PAGES asks;
 *  - an attach pull's mark pages only an account held nowhere here when
 *    the pull went out; a page ending at the last row is uncut;
 *  - the cursor is a key that can be one, sent or not;
 *  - a store error in the walk is not the end of the rows;
 *  - a malformed mark or resume key asks nothing;
 *  - a new sweep does not ask what an abandoned one left.
 *
 * metadata_sync.c is included, compiled with -ffunction-sections and
 * linked with --gc-sections, so the program keeps only what these reach;
 * the store is the test's: account "big" has 300 keys k000..k299, "small"
 * has 3.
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

#include "../metadata_sync.c"

time_t CurrentTime;
int log_inassert;
struct Client me;
struct Client *GlobalClientList;

void debug(int level, const char *form, ...) { (void)level; (void)form; }
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}
int metadata_lmdb_is_available(void) { return 1; }

void db_casefold_bytes(char *out, const char *in, size_t len)
{
  memcpy(out, in, len);
}
void sendcmdto_serv_butone_v3(struct Client *from, const char *cmd,
                              const char *tok, struct Client *one,
                              const char *pattern, ...)
{
  (void)from; (void)cmd; (void)tok; (void)one; (void)pattern;
  fail();   /* a pull answer goes to the asking link alone */
}
int metadata_account_floor_in_force(const char *account)
{
  (void)account;
  return 0;
}
struct Channel *hSeekChannel(const char *name) { (void)name; return NULL; }
int metadata_readmarker_foreach(const char *account,
                                int (*cb)(const char *, const char *, void *),
                                void *arg)
{
  (void)account; (void)cb; (void)arg;
  return 0;
}

/* The store: "big" k000..k299, "small" k000..k002, stamps by index. */
static int keys_of(const char *account)
{
  if (!strcmp(account, "big"))
    return 300;
  if (!strcmp(account, "small"))
    return 3;
  if (!strcmp(account, "even"))
    return 256;
  if (!strcmp(account, "junk") || !strcmp(account, "long"))
    return 5000;
  if (!strcmp(account, "tomb"))
    return 1;
  return 0;
}

static int visit(const char *account, int from,
                 int (*cb)(const char *, const struct md_version *, void *),
                 void *arg)
{
  int i, n = keys_of(account), visited = 0;

  for (i = from; i < n; i++) {
    char key[160];
    struct md_version v;

    /* "junk": two keys, then keys no peer stores (a space in them) */
    if (!strcmp(account, "junk") && i >= 2)
      snprintf(key, sizeof(key), "k %04d", i);
    #define PAD123 "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    /* "long": two keys, then 4198 too long for a row (128 bytes) but
     * fine as a cursor, then short ones again */
    else if (!strcmp(account, "long") && i >= 2 && i < 4200)
      snprintf(key, sizeof(key), "k%04d%.123s", i, PAD123);
    else if (!strcmp(account, "long"))
      snprintf(key, sizeof(key), "k%04d", i);
    else
      snprintf(key, sizeof(key), "k%03d", i);
    memset(&v, 0, sizeof(v));
    v.st.ms = 1000 + (uint64_t)i;
    v.value = "v";
    v.vlen = 1;
    if (!strcmp(account, "tomb")) {   /* "tomb": one tombstone, no value */
      v.tombstone = 1;
      v.value = NULL;
      v.vlen = 0;
    }
    visited++;
    if (cb(key, &v, arg))
      break;
  }
  return visited;
}

int metadata_account_foreach_version(const char *account,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  return visit(account, 0, cb, arg);
}

/* "fail": the store fails after 10 keys, k000..k009 of "big" */
int metadata_account_foreach_version_after(const char *account,
                       const char *after,
                       int (*cb)(const char *, const struct md_version *, void *),
                       void *arg)
{
  int from = after[0] ? atoi(after + 1) + 1 : 0;

  if (!strcmp(account, "fail")) {
    int i;

    for (i = from; i < from + 10; i++) {
      char key[16];
      struct md_version v;

      snprintf(key, sizeof(key), "k%03d", i);
      memset(&v, 0, sizeof(v));
      v.st.ms = 1000 + (uint64_t)i;
      v.value = "v";
      v.vlen = 1;
      if (cb(key, &v, arg))
        break;
    }
    return -1;
  }
  return visit(account, from, cb, arg);
}

/** Rows sent ("=<acct> <stamp> <key> ..."): the first and last key, and
 * how many; and the other lines, in order. */
static int n_rows;
static char first_key[16], last_key[16];
#define MAX_SENT 16
static char sent[MAX_SENT][256];
static int n_sent;

void sendcmdto_one(struct Client *from, const char *cmd, const char *tok,
                   struct Client *to, const char *pattern, ...)
{
  char line[512], key[16];
  va_list ap;
  (void)from; (void)cmd; (void)tok; (void)to;
  va_start(ap, pattern);
  vsnprintf(line, sizeof(line), pattern, ap);
  va_end(ap);
  if (line[0] == '=') {
    assert_int_equal(sscanf(line, "%*s %*s %15s", key), 1);
    if (!n_rows++)
      strcpy(first_key, key);
    strcpy(last_key, key);
    return;
  }
  assert_true(n_sent < MAX_SENT);
  snprintf(sent[n_sent++], sizeof(sent[0]), "%s", line);
}

static struct Client link_;

static int setup(void **state)
{
  (void)state;
  memset(&link_, 0, sizeof(link_));
  SetIRCv3Aware(&link_);
  n_rows = n_sent = 0;
  first_key[0] = last_key[0] = '\0';
  memset(mdsync_pull_table, 0, sizeof(mdsync_pull_table));
  mdsync_pull_table_used = 0;
  return 0;
}

static void answer(char *a, char *b, const char *resume)
{
  char *accounts[2] = { a, b };

  n_rows = n_sent = 0;
  mdsync_answer_pull(&link_, 7, 'R', accounts, b ? 2 : 1, resume);
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

static void an_answer_within_the_cap_is_not_marked(void **state)
{
  (void)state;
  answer("small", NULL, NULL);
  assert_int_equal(n_rows, 3);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], ". 7");
}

static void a_cut_account_is_named_in_the_end_line(void **state)
{
  (void)state;
  answer("small", "big", NULL);
  assert_int_equal(n_rows, 3 + MDSYNC_MAX_ROWS);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], ". 7 big");
}

/* The sweep's link state: one request (seq 7) in flight, nothing left
 * in its queue. */
static struct Server serv_;
static struct MdSyncLink st_;

static void sweeping(void)
{
  memset(&serv_, 0, sizeof(serv_));
  memset(&st_, 0, sizeof(st_));
  cli_serv(&link_) = &serv_;
  serv_.mdsync = &st_;
  st_.eob_seq_next = 7;
  st_.eob_outstanding_seq = 7;
}

/** The end line "MD . <seq> [mark [+key]]", as ms_metadata_pull_end()
 * takes it: the mark first, then the end. */
static void end_line(unsigned long seq, char *mark, const char *resume)
{
  n_sent = 0;
  if (mark)
    mdsync_on_pull_cut(&link_, seq, mark, resume);
  mdsync_on_pull_end(&link_, seq);
}

/* The sweep pages its cut accounts one ask at a time, under its own
 * sequence, each from the first key and on from the key its page ends
 * at, before it goes on: one request in flight (M1 fix round). */
static void a_cut_mark_is_asked_from_the_first_key(void **state)
{
  char mark[] = "big,small", again[] = "big";
  (void)state;
  sweeping();
  end_line(7, mark, NULL);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 8 R big +");
  end_line(8, again, "k127");
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 9 R big +k127");
  end_line(9, NULL, NULL);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 10 R small +");
  end_line(10, NULL, NULL);
  assert_int_equal(n_sent, 0);                   /* the sweep is done */
  assert_int_equal(st_.eob_outstanding_seq, 0);
  end_line(3, mark, NULL);                       /* not the one awaited */
  assert_int_equal(n_sent, 0);
  assert_int_equal(st_.eob_resume_count, 0);
  cli_serv(&link_) = NULL;
}

static void resumed_answers_page_through_in_key_order(void **state)
{
  (void)state;
  answer("big", NULL, "");
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(first_key, "k000");
  assert_string_equal(last_key, "k127");
  assert_string_equal(sent[0], ". 7 big +k127");

  answer("big", NULL, "k127");
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(first_key, "k128");
  assert_string_equal(sent[0], ". 7 big +k255");

  answer("big", NULL, "k255");                   /* the rest: uncut */
  assert_int_equal(n_rows, 300 - 256);
  assert_string_equal(last_key, "k299");
  assert_string_equal(sent[0], ". 7");
}

/* The link's own state, nothing in flight. */
static void linked(void)
{
  sweeping();
  st_.eob_seq_next = 0;
  st_.eob_outstanding_seq = 0;
}

/* An attach pull's resumed mark is asked on from its key, but only for
 * an account this server is paging from the link, and only past the key
 * it asked from: a peer that names the same key, an earlier one, or an
 * account not asked ends the paging (review 349, finding 1). */
static void a_resumed_mark_is_asked_on_from_its_key(void **state)
{
  char mark[] = "big";
  (void)state;
  linked();
  CurrentTime = 20000;
  mdsync_note_pulled("big", 'R');
  mdsync_note_fresh("big");
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, mark, "k127");   /* not asked yet */
  assert_int_equal(n_sent, 0);
  mdsync_on_pull_cut(&link_, 0, mark, NULL);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 0 R big +");
  mdsync_on_pull_cut(&link_, 0, mark, "k127");
  assert_int_equal(n_sent, 2);
  assert_string_equal(sent[1], "? 0 R big +k127");
  mdsync_on_pull_cut(&link_, 0, mark, "k127");   /* the same key */
  mdsync_on_pull_cut(&link_, 0, mark, "k100");   /* an earlier one */
  mdsync_on_pull_cut(&link_, 0, mark, NULL);     /* a cut again */
  assert_int_equal(n_sent, 2);
  mdsync_on_pull_cut(&link_, 0, mark, "k255");
  assert_int_equal(n_sent, 3);
  assert_string_equal(sent[2], "? 0 R big +k255");
  cli_serv(&link_) = NULL;
}

/* An account not being paged is not asked on, whatever key is named. */
static void a_mark_for_an_account_not_asked_asks_nothing(void **state)
{
  char other[] = "other";
  (void)state;
  linked();
  CurrentTime = 21000;
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, other, "k500");
  assert_int_equal(n_sent, 0);
  cli_serv(&link_) = NULL;
}

/* One account's paging makes at most MDSYNC_RESUME_PAGES asks of a
 * link, however far its keys move. */
static void the_pages_of_one_account_are_bounded(void **state)
{
  char mark[] = "big";
  char key[16];
  int i, asks = 0;
  (void)state;
  linked();
  CurrentTime = 22000;
  mdsync_note_pulled("big", 'R');
  mdsync_note_fresh("big");
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, mark, NULL);
  asks += n_sent;
  for (i = 1; i < 2 * MDSYNC_RESUME_PAGES; i++) {
    snprintf(key, sizeof(key), "k%03d", i);
    n_sent = 0;
    mdsync_on_pull_cut(&link_, 0, mark, key);
    asks += n_sent;
  }
  assert_int_equal(asks, MDSYNC_RESUME_PAGES);
  cli_serv(&link_) = NULL;
}

/* The sweep takes a resumed answer's mark only for the account it asked
 * and only past the key it asked from; anything else is dropped and the
 * sweep goes on.  A batch's answer names no key. */
static void the_sweep_takes_a_mark_only_further_on(void **state)
{
  char mark[] = "big", same[] = "big", other[] = "small";
  (void)state;
  sweeping();
  end_line(7, mark, "k1");                       /* a key for a batch */
  assert_int_equal(n_sent, 0);
  assert_int_equal(st_.eob_resume_count, 0);

  sweeping();
  end_line(7, mark, NULL);
  assert_string_equal(sent[0], "? 8 R big +");
  end_line(8, same, "k127");
  assert_string_equal(sent[0], "? 9 R big +k127");
  end_line(9, same, "k127");                     /* the same key */
  assert_int_equal(n_sent, 0);                   /* the sweep is done */
  assert_int_equal(st_.eob_outstanding_seq, 0);

  sweeping();
  end_line(7, mark, NULL);
  end_line(8, other, "k200");                    /* another account */
  assert_int_equal(n_sent, 0);
  assert_int_equal(st_.eob_outstanding_seq, 0);
  cli_serv(&link_) = NULL;
}

/* The sweep's pages of one account are bounded too. */
static void the_sweeps_pages_are_bounded(void **state)
{
  char mark[] = "big";
  char key[16];
  int i, asks = 0;
  (void)state;
  sweeping();
  end_line(7, mark, NULL);
  asks += n_sent;
  for (i = 1; i < 2 * MDSYNC_RESUME_PAGES && st_.eob_outstanding_seq; i++) {
    char m[] = "big";

    snprintf(key, sizeof(key), "k%03d", i);
    end_line(st_.eob_outstanding_seq, m, key);
    asks += n_sent;
  }
  assert_int_equal(asks, MDSYNC_RESUME_PAGES);
  assert_int_equal(st_.eob_outstanding_seq, 0);
  cli_serv(&link_) = NULL;
}

/* A malformed mark asks nothing and queues nothing, where the same mark
 * well formed would (review 349, finding 3: the link has its state, so
 * no early return hides the checks). */
static void a_malformed_mark_asks_nothing(void **state)
{
  char two[] = "big,small", empty[] = "big,,small", spaced[] = "big";
  char good[] = "big";
  char long_name[64];
  (void)state;
  memset(long_name, 'x', sizeof(long_name) - 1);
  long_name[sizeof(long_name) - 1] = '\0';

  /* The sweep, with a resumed ask of "big" in flight under seq 7. */
  sweeping();
  st_.eob_resume_seq = 7;
  strcpy(st_.eob_resume_account, "big");
  st_.eob_resume_pages = 1;
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 7, two, "k127");    /* a key for two */
  mdsync_on_pull_cut(&link_, 7, empty, NULL);
  mdsync_on_pull_cut(&link_, 7, long_name, NULL);
  mdsync_on_pull_cut(&link_, 7, spaced, "k 1");
  assert_int_equal(st_.eob_resume_count, 0);
  mdsync_on_pull_cut(&link_, 7, good, "k127");   /* well formed: taken */
  assert_int_equal(st_.eob_resume_count, 1);
  assert_int_equal(n_sent, 0);

  /* An attach pull of "big", held nowhere here (the lists afresh: a
   * parse cuts them up). */
  linked();
  CurrentTime = 23000;
  mdsync_note_pulled("big", 'R');
  mdsync_note_fresh("big");
  strcpy(two, "big,small");
  strcpy(empty, "big,,small");
  mdsync_on_pull_cut(&link_, 0, empty, NULL);
  mdsync_on_pull_cut(&link_, 0, two, "k127");
  mdsync_on_pull_cut(&link_, 0, spaced, "k 1");
  assert_int_equal(n_sent, 0);
  ClrFlag(&link_, FLAG_IRCV3AWARE);
  mdsync_on_pull_cut(&link_, 0, good, NULL);     /* not a fork link */
  assert_int_equal(n_sent, 0);
  SetIRCv3Aware(&link_);
  mdsync_on_pull_cut(&link_, 0, good, NULL);     /* well formed: asked */
  assert_int_equal(n_sent, 1);
  cli_serv(&link_) = NULL;
}

/* A store error part way through a resumed answer is not the end of the
 * rows: the end line names the last key walked, to ask on from. */
static void a_store_error_is_not_the_end(void **state)
{
  (void)state;
  answer("fail", NULL, "");
  assert_int_equal(n_rows, 10);
  assert_string_equal(sent[0], ". 7 fail +k009");
}

/* A new sweep does not ask what an abandoned one left to page. */
static void a_new_sweep_drops_what_an_old_one_left(void **state)
{
  struct Client user;
  struct Connection con;
  struct User u;
  (void)state;
  sweeping();
  strcpy(st_.eob_resume[0].account, "stale");
  st_.eob_resume_count = 1;
  memset(&user, 0, sizeof(user));
  memset(&u, 0, sizeof(u));
  memset(&con, 0, sizeof(con));
  cli_connect(&user) = &con;                     /* not ours: 'R' */
  cli_status(&user) = STAT_USER;
  SetFlag(&user, FLAG_ACCOUNT);
  cli_user(&user) = &u;
  strcpy(u.account, "bob");
  GlobalClientList = &user;
  n_sent = 0;
  mdsync_link_eob(&link_);
  GlobalClientList = NULL;
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 8 R bob");
  MyFree(st_.eob_queue);
  cli_serv(&link_) = NULL;
}

/* An attach pull (seq 0) is cut for any account past one answer's rows;
 * only one held nowhere here when the pull went out is paged -- by the
 * time the cut arrives the answer's own rows are stored (M1 fix round). */
static void an_attach_pages_only_an_account_held_nowhere_here(void **state)
{
  char mark[] = "big,small,other", again[] = "big,small,other";
  char late[] = "big,small,other", elsewhere[] = "big,small,other";
  (void)state;
  CurrentTime = 1000;
  mdsync_note_pulled("big", 'R');                /* held: not fresh */
  mdsync_note_pulled("small", 'R');
  mdsync_note_fresh("small");
  linked();
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, mark, NULL);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 0 R small +");
  mdsync_note_pulled("small", 'R');              /* a sweep's note */
  CurrentTime += MDSYNC_PULL_INTERVAL;           /* a late close */
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, again, NULL);    /* being paged: */
  assert_int_equal(n_sent, 0);                   /* not twice */
  linked();                                      /* another link */
  mdsync_on_pull_cut(&link_, 0, elsewhere, NULL);
  assert_int_equal(n_sent, 1);
  CurrentTime += MDSYNC_FRESH_WINDOW;            /* the pull is old */
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, late, NULL);
  assert_int_equal(n_sent, 0);
  cli_serv(&link_) = NULL;
}

/* The cursor is a key that can be one: one a peer would not take back is
 * never named, and a page that walked none names none (M1 fix round). */
static void the_cursor_is_a_key_that_can_resume(void **state)
{
  (void)state;
  answer("junk", NULL, "");
  assert_int_equal(n_rows, 2);
  assert_string_equal(sent[0], ". 7 junk +k001");
  answer("junk", NULL, "k001");
  assert_int_equal(n_rows, 0);
  assert_string_equal(sent[0], ". 7");
}

/* M1 fix round 2: a run of keys not sent (too long for a row) still moves
 * the cursor on, when it can be one: the rows after it are reached. */
static void a_run_of_keys_not_sent_moves_the_cursor(void **state)
{
  char want[200];
  (void)state;
  answer("long", NULL, "");
  assert_int_equal(n_rows, 2);
  snprintf(want, sizeof(want), ". 7 long +k4095%.123s", PAD123);
  assert_string_equal(sent[0], want);
  answer("long", NULL, want + strlen(". 7 long +"));
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(first_key, "k4200");
}

/* M1 fix round 2: an account pulled back from the link pages its cut
 * answer, held here or not. */
static void a_pull_back_pages_its_answer(void **state)
{
  char mark[] = "big";
  struct Server serv;
  struct MdSyncLink st;
  (void)state;
  memset(&serv, 0, sizeof(serv));
  memset(&st, 0, sizeof(st));
  cli_serv(&link_) = &serv;
  serv.mdsync = &st;
  CurrentTime = 5000;
  n_sent = 0;
  mdsync_on_pull_cut(&link_, 0, mark, NULL);
  assert_int_equal(n_sent, 0);
  strcpy(st.pullback[0].account, "big");
  st.pullback[0].at = CurrentTime;
  mdsync_on_pull_cut(&link_, 0, mark, NULL);
  assert_int_equal(n_sent, 1);
  assert_string_equal(sent[0], "? 0 R big +");
  cli_serv(&link_) = NULL;
}

/* M1 fix round 3: an attach finds an account held here by any stored row,
 * a tombstone included, not by the keys that count toward the cap. */
static void an_account_with_only_tombstones_is_held(void **state)
{
  (void)state;
  assert_true(mdsync_holds_rows("big"));
  assert_true(mdsync_holds_rows("tomb"));
  assert_false(mdsync_holds_rows("nobody"));
}

/* M1 fix round 4: a row that reaches a server holding nothing of its
 * account (sent ahead of the login's N) notes it fresh, so the attach
 * that follows still pages; a row of an account held here does not. */
static void a_first_row_from_a_link_notes_the_account_fresh(void **state)
{
  (void)state;
  CurrentTime = 9000;
  mdsync_note_row("nobody");
  assert_true(mdsync_pulled_fresh("nobody"));
  mdsync_note_row("big");
  assert_false(mdsync_pulled_fresh("big"));
  CurrentTime += MDSYNC_FRESH_WINDOW;
  assert_false(mdsync_pulled_fresh("nobody"));
}

/* A page that ends exactly at the last row is not cut. */
static void a_page_ending_at_the_last_row_is_uncut(void **state)
{
  (void)state;
  answer("even", NULL, "k127");
  assert_int_equal(n_rows, MDSYNC_MAX_ROWS);
  assert_string_equal(last_key, "k255");
  assert_string_equal(sent[0], ". 7");
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_setup(an_answer_within_the_cap_is_not_marked, setup),
    cmocka_unit_test_setup(a_cut_account_is_named_in_the_end_line, setup),
    cmocka_unit_test_setup(a_cut_mark_is_asked_from_the_first_key, setup),
    cmocka_unit_test_setup(resumed_answers_page_through_in_key_order, setup),
    cmocka_unit_test_setup(a_resumed_mark_is_asked_on_from_its_key, setup),
    cmocka_unit_test_setup(a_mark_for_an_account_not_asked_asks_nothing, setup),
    cmocka_unit_test_setup(the_pages_of_one_account_are_bounded, setup),
    cmocka_unit_test_setup(the_sweep_takes_a_mark_only_further_on, setup),
    cmocka_unit_test_setup(the_sweeps_pages_are_bounded, setup),
    cmocka_unit_test_setup(a_malformed_mark_asks_nothing, setup),
    cmocka_unit_test_setup(a_store_error_is_not_the_end, setup),
    cmocka_unit_test_setup(a_new_sweep_drops_what_an_old_one_left, setup),
    cmocka_unit_test_setup(an_attach_pages_only_an_account_held_nowhere_here, setup),
    cmocka_unit_test_setup(a_page_ending_at_the_last_row_is_uncut, setup),
    cmocka_unit_test_setup(the_cursor_is_a_key_that_can_resume, setup),
    cmocka_unit_test_setup(a_run_of_keys_not_sent_moves_the_cursor, setup),
    cmocka_unit_test_setup(a_pull_back_pages_its_answer, setup),
    cmocka_unit_test_setup(an_account_with_only_tombstones_is_held, setup),
    cmocka_unit_test_setup(a_first_row_from_a_link_notes_the_account_fresh, setup),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
