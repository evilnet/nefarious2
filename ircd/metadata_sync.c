/*
 * IRC - Internet Relay Chat, ircd/metadata_sync.c
 *
 * Per-link state and wire emission for the W4 stamped account-metadata
 * sync protocol (MD =account / !sessid / ? / .): the per-link
 * chunk-reassembly state (accessor and destructor), the stamped-row
 * emitter, the pull-reply responder and the per-link over-limit notice.
 * The receivers themselves live in m_metadata.c (ms_metadata and its
 * per-form handlers).
 */
#include "config.h"

#include "channel.h"
#include "client.h"
#include "db_casefold.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_events.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "metadata.h"
#include "metadata_lww.h"
#include "metadata_sync.h"
#include "msg.h"
#include "send.h"
#include "struct.h"

#include <string.h>

/** Largest value slice sent on one MD =account wire line (W4 plan's
 * "chunk <=300 value bytes per line" bound). */
#define MDSYNC_CHUNK_BYTES 300

/** The last MdSyncLink.id handed out: each link's state gets the next,
 * so a link that drops and comes back is a new link to the pull table. */
static unsigned long mdsync_link_ids;

/** Lazily allocate and return cli_serv(@a link)->mdsync, or NULL if
 * @a link has no Server block.  Shared by mdsync_link_chunk() (the
 * chunk-reassembly state) and mdsync_limit_notice() (the per-link
 * over-limit notice throttle, Task 5) -- both hang their state off the
 * same per-link struct, allocated on whichever one touches it first.
 * @param[in] link The server Client whose per-link state is wanted.
 */
static struct MdSyncLink *mdsync_link_state(struct Client *link)
{
  struct Server *serv;

  if (!link)
    return NULL;
  serv = cli_serv(link);
  if (!serv)
    return NULL;

  if (!serv->mdsync) {
    serv->mdsync = (struct MdSyncLink *)MyMalloc(sizeof(struct MdSyncLink));
    if (!serv->mdsync)
      return NULL;
    memset(serv->mdsync, 0, sizeof(struct MdSyncLink));
    serv->mdsync->id = ++mdsync_link_ids;
  }

  return serv->mdsync;
}

struct md_chunk *mdsync_link_chunk(struct Client *link)
{
  struct MdSyncLink *st = mdsync_link_state(link);

  return st ? &st->chunk : NULL;
}

void metadata_burst_mark(struct Client *link, struct Channel *chptr, int lost)
{
  struct MdSyncLink *st;

  if (!link || !IsServer(link))
    return;
  if (!lost || !chptr) {
    if (cli_serv(link) && cli_serv(link)->mdsync)
      cli_serv(link)->mdsync->burst_lost = NULL;
    return;
  }
  st = mdsync_link_state(link);
  if (!st)
    return;
  st->burst_lost = chptr;
  st->burst_lost_ts = chptr->creationtime;
}

int metadata_burst_lost(struct Client *link, struct Channel *chptr)
{
  struct MdSyncLink *st;

  if (!link || !chptr || !cli_serv(link) || !(st = cli_serv(link)->mdsync))
    return 0;
  return st->burst_lost == chptr && st->burst_lost_ts == chptr->creationtime;
}

void mdsync_link_free(struct Client *server)
{
  struct Server *serv;

  if (!server)
    return;
  serv = cli_serv(server);
  if (!serv || !serv->mdsync)
    return;

  /* Task 10: the EOB re-pull queue dies with the link -- nothing left
   * to drain it once this server's Client goes away. */
  MyFree(serv->mdsync->eob_queue);
  MyFree(serv->mdsync->eob_deferred);
  MyFree(serv->mdsync);
  serv->mdsync = NULL;
}

/** Send one already-formatted stamped MD line -- @a sigil and @a target:
 * '=' and an account, or '%' and a channel's name -- to its
 * destination(s): a single client/link when @a one is non-NULL, else
 * every IRCv3-aware server except @a butone. */
static void mdsync_send_line(struct Client *src, struct Client *one,
                             struct Client *butone, char sigil,
                             const char *target, const char *stamp_text,
                             const char *key, const char *flags,
                             const char *piece)
{
  if (one) {
    /* md_emit_versioned has already refused a @a one that is not
     * IRCv3-aware; checked again here so this helper is safe alone. */
    if (!IsIRCv3Aware(one))
      return;
    if (piece)
      sendcmdto_one(src, CMD_METADATA, one, "%c%s %s %s %s :%s",
                   sigil, target, stamp_text, key, flags, piece);
    else
      sendcmdto_one(src, CMD_METADATA, one, "%c%s %s %s %s",
                   sigil, target, stamp_text, key, flags);
  } else {
    if (piece)
      sendcmdto_serv_butone_v3(src, CMD_METADATA, butone, "%c%s %s %s %s :%s",
                               sigil, target, stamp_text, key, flags, piece);
    else
      sendcmdto_serv_butone_v3(src, CMD_METADATA, butone, "%c%s %s %s %s",
                               sigil, target, stamp_text, key, flags);
  }
}

/** metadata_emit_versioned() and metadata_emit_channel_versioned(): the
 * row of @a target (an account under '=', a channel under '%'). */
static void md_emit_versioned(struct Client *src, struct Client *one,
                              struct Client *butone, char sigil,
                              const char *account, const char *key,
                              const struct md_version *v)
{
  char stamp_text[MD_STAMP_BUFSIZE];
  char piece[MDSYNC_CHUNK_BYTES + 1];
  const char *flag_base;
  size_t sent, total;

  if (!src || !account || !key || !v)
    return;

  /* A single link that is not IRCv3-aware never gets this form, which
   * an older or non-aware peer cannot parse (the wire table's "=account"
   * row).  Its callers: the pull reply to cptr (mdsync_answer_pull: a
   * pull is only accepted from a direct link, but that link need not be
   * IRCv3-aware -- a confused or hostile sender could still forge the
   * request) and the link burst (s_serv.c, which is itself gated on the
   * link being IRCv3-aware).  The broadcast form goes through
   * sendcmdto_serv_butone_v3, which skips non-aware links itself. */
  if (one && !IsIRCv3Aware(one))
    return;

  if (md_stamp_format(stamp_text, sizeof(stamp_text), &v->st) < 0)
    return;

  if (v->tombstone) {
    mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, "D", NULL);
    return;
  }

  flag_base = (v->vis == METADATA_VIS_PRIVATE) ? "P" : "*";
  total = v->vlen;

  if (total == 0) {
    /* A live row with an empty value: one line, no continuation. */
    mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, flag_base, "");
    return;
  }

  for (sent = 0; sent < total; ) {
    size_t chunklen = total - sent;
    int more;

    if (chunklen > MDSYNC_CHUNK_BYTES)
      chunklen = MDSYNC_CHUNK_BYTES;
    more = (sent + chunklen) < total;

    memcpy(piece, v->value + sent, chunklen);
    piece[chunklen] = '\0';

    if (more) {
      char flags[3];
      flags[0] = flag_base[0];
      flags[1] = '+';
      flags[2] = '\0';
      mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, flags, piece);
    } else {
      mdsync_send_line(src, one, butone, sigil, account, stamp_text, key, flag_base, piece);
    }

    sent += chunklen;
  }
}

void metadata_emit_versioned(struct Client *src, struct Client *one,
                             struct Client *butone, const char *account,
                             const char *key, const struct md_version *v)
{
  md_emit_versioned(src, one, butone, '=', account, key, v);
}

void metadata_emit_channel_versioned(struct Client *src, struct Client *one,
                                     struct Client *butone, const char *chname,
                                     const char *key, const struct md_version *v)
{
  md_emit_versioned(src, one, butone, '%', chname, key, v);
}

int metadata_account_memory_keys(const char *account, const char *key,
                                 int *held)
{
  struct Client *cptr;
  int most = 0, n;

  *held = 0;
  if (!account || !account[0])
    return 0;
  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!IsUser(cptr) || !cli_user(cptr) || !cli_user(cptr)->account[0]
        || ircd_strcmp(cli_user(cptr)->account, account) != 0)
      continue;
    if (key && metadata_get_client(cptr, key))
      *held = 1;
    n = metadata_count_client(cptr);
    if (n > most)
      most = n;
  }
  return most;
}

int metadata_account_live_vis(const char *account, const char *key, int *vis)
{
  if (!account || !account[0] || !key || !vis)
    return 0;

  if (metadata_lmdb_is_available()) {
    struct md_version old;
    char valbuf[METADATA_VALUE_LEN];

    if (metadata_account_get_version(account, key, &old, valbuf,
                                     sizeof(valbuf)) != 0 || old.tombstone)
      return 0;
    *vis = old.vis;
    return 1;
  }

  {
    struct md_version m;

    if (!metadata_account_memory_row(account, key, &m))
      return 0;
    *vis = m.vis;
    return 1;
  }
}

int metadata_account_memory_row(const char *account, const char *key,
                                struct md_version *out)
{
  struct Client *cptr;
  struct MetadataEntry *e;

  if (!account || !account[0] || !key || !out)
    return 0;
  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!IsUser(cptr) || !cli_user(cptr) || !cli_user(cptr)->account[0]
        || ircd_strcmp(cli_user(cptr)->account, account) != 0)
      continue;
    if ((e = metadata_get_client(cptr, key)) && e->value) {
      memset(out, 0, sizeof(*out));
      out->vis = e->visibility;
      out->value = e->value;
      out->vlen = strlen(e->value);
      return 1;
    }
  }
  return 0;
}

int metadata_account_memory_unchanged(const char *account, const char *key,
                                      const struct md_version *in)
{
  struct Client *cptr;
  struct MetadataEntry *e;
  struct md_version held;
  int mode_key, judged = 0;

  if (!account || !account[0] || !key || !in)
    return 0;
  mode_key = metadata_key_mode_synced(key);
  for (cptr = GlobalClientList; cptr; cptr = cli_next(cptr)) {
    if (!IsUser(cptr) || !cli_user(cptr) || !cli_user(cptr)->account[0]
        || ircd_strcmp(cli_user(cptr)->account, account) != 0)
      continue;
    /* A remote copy's entry of a mode-synced key is its server's M
     * line's, written before the row came: not what the row was. */
    if (mode_key && !MyConnect(cptr))
      continue;
    judged = 1;
    if ((e = metadata_get_client(cptr, key)) && e->value) {
      memset(&held, 0, sizeof(held));
      held.vis = e->visibility;
      held.value = e->value;
      held.vlen = strlen(e->value);
      if (!md_row_unchanged(&held, in))
        return 0;
    } else if (!md_row_unchanged(NULL, in))
      return 0;
  }
  /* Nobody to judge by: no row. */
  return judged ? 1 : md_row_unchanged(NULL, in);
}

int metadata_account_write(struct Client *src, const char *account,
                           const char *key, const char *value, int vis)
{
  struct md_stamp st;
  struct md_version v;
  int unchanged = 0;
  int nvis = vis;

  if (!src || !account || !account[0] || !key)
    return -1;

  st = metadata_stamp_now();
  v.st = st;
  v.tombstone = (value == NULL);
  v.vis = vis;
  v.value = value;
  v.vlen = value ? strlen(value) : 0;

  /* Store first, and nothing else when the store refuses the write: a
   * row peers keep under a stamp this server never stored would be
   * undone here by the next pull.  With no store at all (storage not
   * configured), memory and peers still get it, as metadata_set_client
   * plus the account-form broadcast used to. */
  if (metadata_lmdb_is_available()) {
    struct md_version old;
    char valbuf[METADATA_VALUE_LEN];
    int rc = metadata_account_get_version(account, key, &old, valbuf,
                                          sizeof(valbuf));

    /* The owner (2026-11-13): a write that leaves the row saying what it
     * said -- the same value and visibility, or a delete of a key with no
     * live value -- is silent: "nothing changed so we shouldn't act like
     * something did".  md_row_unchanged(), the rule a fork peer applies to
     * the same row.  It is still stored and sent under the new stamp (the
     * writer said "this, now": a peer's older, different value must not
     * win later), and the writer still gets its reply (761 / 766, the
     * caller's). */
    /* Stamped past the row it replaces (M5): a row taken from a peer
     * whose clock runs ahead of ours stays ahead of our HLC.  A row whose
     * value cannot be read (-1) may still have a good clock: beaten from
     * that alone (metadata_account_stamp_past), never written bare over
     * it; no stamp past the row, no write (M5 fix round). */
    if ((rc == 0 && md_stamp_beat(&st, &old.st) < 0)
        || (rc < 0 && metadata_account_stamp_past(account, key, &st) < 0)) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "metadata_account_write: no stamp past the stored %s/%s - "
                "not applied, not sent", account, key);
      return -1;
    }
    v.st = st;
    if (rc == 0 || rc == 1) {
      unchanged = md_row_unchanged(rc == 0 ? &old : NULL, &v);
      /* A delete is announced as the row it replaces was visible (an
       * unset need not say "private"): md_notify_vis(). */
      nvis = md_notify_vis(rc == 0 ? &old : NULL, &v, vis);
    }
    if (metadata_account_put_versioned(account, key, value, vis, &st) < 0) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "metadata_account_write: store refused %s/%s - not applied, "
                "not sent", account, key);
      return -1;
    }
  } else {
    struct md_stamp held;

    /* No store: the stamp table stands for the stored row's stamp.
     * Stamped past the row it notes for the key (M5), as a store's row
     * is beaten above: a row taken from a peer whose clock runs ahead of
     * ours is noted ahead of our HLC, and a write stamped below it would
     * be applied here and dropped by every peer that holds the row.  No
     * stamp past it, no write. */
    if (metadata_memory_stamp_noted(account, key, &held)
        && md_stamp_beat(&st, &held) < 0) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "metadata_account_write: no stamp past the noted %s/%s - "
                "not applied, not sent", account, key);
      return -1;
    }
    v.st = st;
    /* The write's stamp is noted in its turn, so a peer's older row of
     * the key that arrives later is dropped (metadata_memory_stamp_take). */
    (void)metadata_memory_stamp_take(account, key, &v);
    /* What the account's clients hold stands for the stored row: a write
     * that changes no client's entry is silent here too, noted and sent
     * all the same (metadata_account_memory_unchanged(), the rule a
     * peer's row is judged by).  Not a mode-synced key: the MODE that
     * writes it has changed its client's entry before this
     * (umode_md_note()), so memory holds the new value already and cannot
     * say what the row was.  It is told, as it always was. */
    if (!metadata_key_mode_synced(key))
      unchanged = metadata_account_memory_unchanged(account, key, &v);
    /* A delete is told as the memory entry it removes was visible, as the
     * stored row says it with a store (md_notify_vis()). */
    if (!value) {
      int ovis;

      if (metadata_account_live_vis(account, key, &ovis))
        nvis = ovis;
    }
  }

  /* Memory and mode flags whatever the row said before (a mode already so
   * changes nothing and is not echoed: umode_sync_apply()); a METADATA
   * line only for a change. */
  metadata_account_apply_memory_ex(account, key, value, nvis, NULL, NULL,
                                   !unchanged);

  metadata_emit_versioned(src, NULL, NULL, account, key, &v);
  return 0;
}

int metadata_session_addressable(struct Client *target)
{
  /* Every server that learned this client with message tags on took the
   * session id its N carried (the ,S compact-tag segment; make_client
   * adopts it, and every N relay re-stages it: bounce_set_n_sessid_hint).
   * With P10_MESSAGE_TAGS off no N of ours carries one
   * (format_s2s_tags_with_client returns NULL, and the send path adds no
   * tag region), so each peer minted its own and a "!sessid" would name
   * nobody there.  A client with the account flag but an empty account
   * name is skipped by the session-form receiver (it refuses IsAccount
   * matches). */
  return feature_bool(FEAT_P10_MESSAGE_TAGS) && target && cli_user(target)
         && !cli_user(target)->account[0] && !IsAccount(target)
         && cli_session_id(target)[0];
}

/** The network half of a key write for @a target with no account: by
 * session id (metadata_session_addressable()), else by nick. */
static void md_client_emit(struct Client *src, struct Client *target,
                           const char *key, const char *value, int vis)
{
  const char *vis_tok = (vis == METADATA_VIS_PRIVATE) ? "P" : "*";

  if (metadata_session_addressable(target)) {
    if (value)
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "!%s %s %s :%s",
                               cli_session_id(target), key, vis_tok, value);
    else
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "!%s %s",
                               cli_session_id(target), key);
  } else {
    if (value)
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "%s %s %s :%s",
                               cli_name(target), key, vis_tok, value);
    else
      sendcmdto_serv_butone_v3(src, CMD_METADATA, NULL, "%s %s",
                               cli_name(target), key);
  }
}

/** See include/metadata.h. */
void metadata_announce_registered(struct Client *cptr)
{
  struct MetadataEntry *md;

  if (!cptr || !MyUser(cptr) || !cli_user(cptr) || cli_user(cptr)->account[0])
    return;
  for (md = metadata_list_client(cptr); md; md = md->next)
    md_client_emit(cptr, cptr, md->key, md->value, md->visibility);
}

int metadata_client_write(struct Client *src, struct Client *target,
                          const char *key, const char *value, int vis)
{
  if (!src || !target || !key || !cli_user(target))
    return -1;

  /* A client of ours still registering (before-connect): its own memory,
   * and a note of the write with the time it was accepted -- nothing else,
   * whatever account it may already carry (a trusted WEBIRC gateway's, an
   * IAuth's: such a write used to go straight into the account's store,
   * unannounced, whether or not the client ended metadata-aware).  Nobody
   * can see it yet, no peer knows it, and what becomes of it is decided at
   * registration (metadata_registration_check()): discarded unless the
   * client ends metadata-aware; merged into its account, as a SET right
   * after logging in, when it is logged in by then (the memory a login
   * replaces is why the note is kept apart); else its own keys, announced
   * after its N (metadata_announce_registered()). */
  if (MyConnect(target) && !IsRegistered(target)) {
    struct md_stamp st = metadata_stamp_now();
    int rc = metadata_prereg_record(target, key, value, vis, &st);

    if (rc < 0)
      return rc;
    metadata_client_memory_set(target, key, value, vis);
    return 0;
  }

  if (cli_user(target)->account[0])
    return metadata_account_write(src, cli_user(target)->account, key,
                                  value, vis);

  /* No account: this client's own memory (metadata_set_client writes
   * no store row without one) and its subscribers -- told only of a
   * change (the same rule as an account's row, against its memory entry:
   * there is no stamped row; owner, 2026-11-13). */
  {
    struct MetadataEntry *old = metadata_get_client(target, key);
    struct md_version was, now;
    int unchanged;

    memset(&was, 0, sizeof(was));
    if (old) {
      was.vis = old->visibility;
      was.value = old->value;
      was.vlen = old->value ? strlen(old->value) : 0;
    }
    memset(&now, 0, sizeof(now));
    now.tombstone = (value == NULL);
    now.vis = vis;
    now.value = value;
    now.vlen = value ? strlen(value) : 0;
    unchanged = md_row_unchanged(old ? &was : NULL, &now);

    if (metadata_set_client(target, key, value, vis) < 0)
      return -1;
    if (!unchanged)
      metadata_notify_subscribers_change(cli_name(target), key, value,
                                         md_notify_vis(old ? &was : NULL, &now, vis),
                                         old ? was.vis : -1, NULL);
  }

  /* Addressed by session id (metadata_session_addressable), else the
   * nick form -- which the receiver accepts only from the target's own
   * server, the target itself, an alias of it or an oper
   * (md_sender_owns_client), so @a src must be one of those. */
  md_client_emit(src, target, key, value, vis);
  return 0;
}

/** Minimum gap between SNO_NETWORK notices for the same link's
 * over-limit MD writes (W4 plan 1.8: "at most once per link per
 * 600 s"), and likewise for its unresolved "!sessid" rows, and between
 * two log lines of one kind about the read markers an answer to its pull
 * left out (mdsync_marker_log()). */
#define MDSYNC_LIMIT_NOTICE_INTERVAL_S 600

void mdsync_session_miss_notice(struct Client *link, struct Client *sptr,
                                const char *target, const char *key,
                                size_t total, size_t qualified)
{
  struct MdSyncLink *st;

  if (!link || !sptr || !target || !key)
    return;

  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: session target %s/%s from %C (via %C) matched "
            "%zu client(s), %zu with no account - dropped, not relayed",
            target, key, sptr, link, total, qualified);

  st = mdsync_link_state(link);
  if (!st)
    return;
  if ((CurrentTime - st->sessid_notice_last) < MDSYNC_LIMIT_NOTICE_INTERVAL_S)
    return;
  st->sessid_notice_last = CurrentTime;

  if (total == 0)
    sendto_opmask_butone(0, SNO_NETWORK,
                         "METADATA from %C names a session id unknown here "
                         "(%s); every fork server must run the same "
                         "P10_MESSAGE_TAGS, and a change needs a relink",
                         link, target);
  else
    sendto_opmask_butone(0, SNO_NETWORK,
                         "METADATA from %C names a session id held here by "
                         "%zu client(s), %zu with no account (%s); dropped",
                         link, total, qualified, target);
}

void mdsync_limit_notice(struct Client *link, const char *target,
                         const char *key, const char *why)
{
  struct MdSyncLink *st;

  if (!link || !target || !key || !why)
    return;

  /* Logged on every hit, independent of the oper-notice throttle below:
   * this is the line that lets a sysadmin reconstruct exactly which
   * target/key pairs were relayed-unapplied even between two throttled
   * notices. */
  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: %s/%s from %C exceeds this server's METADATA "
            "limits (%s) - relayed, not applied", target, key, link, why);

  st = mdsync_link_state(link);
  if (!st)
    return;
  if ((CurrentTime - st->limit_notice_last) < MDSYNC_LIMIT_NOTICE_INTERVAL_S)
    return;
  st->limit_notice_last = CurrentTime;

  sendto_opmask_butone(0, SNO_NETWORK,
                       "METADATA from %C exceeds this server's METADATA "
                       "limits (%s); a METADATA_MAX_KEYS* or "
                       "METADATA_MAX_VALUE_BYTES setting differs between "
                       "servers",
                       link, why);
}

void mdsync_store_error_notice(struct Client *link, const char *target,
                               const char *key)
{
  struct MdSyncLink *st;

  if (!link || !target || !key)
    return;
  st = mdsync_link_state(link);
  if (!st)
    return;
  st->store_errors++;
  if (st->store_notice_last
      && (CurrentTime - st->store_notice_last) < MDSYNC_LIMIT_NOTICE_INTERVAL_S)
    return;
  st->store_notice_last = CurrentTime;

  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: the metadata store failed on %s/%s from %C - "
            "relayed, not applied (%lu row(s) since the last warning)",
            target, key, link, st->store_errors);
  sendto_opmask_butone(0, SNO_NETWORK,
                       "METADATA from %C: this server's metadata store is "
                       "failing; %lu row(s) relayed, not applied here",
                       link, st->store_errors);
  st->store_errors = 0;
}

/** Largest number of rows (live + tombstone) a pull reply sends for one
 * account (W4 plan bound: "MDSYNC_MAX_ROWS"). */
#define MDSYNC_MAX_ROWS 128

/** Largest number of rows (live + tombstone) a pull reply's row walk
 * VISITS for one account, before stopping outright (fix round 1
 * follow-up, security review 2026-11-02): row_select_cb's own "never
 * stop early" rule (needed to find the true newest MDSYNC_MAX_ROWS
 * regardless of raw key order) made the walk unbounded -- an account
 * can carry an unlimited number of tombstones (SET then DELETE many
 * distinct key names within METADATA_TOMBSTONE_TTL, no per-account
 * tombstone cap exists), each one a full O(rows) scan step on the main
 * loop, so a user could stall a pull of their own account arbitrarily.
 * 32x MDSYNC_MAX_ROWS: generous enough that a reply is essentially
 * never actually visit-capped in practice (an account would need to
 * carry 32x its own row-reply budget in distinct historical keys/
 * tombstones), while still bounding the walk to a fixed, small multiple
 * of the existing reply-size bound rather than the account's unbounded
 * tombstone count. */
#define MDSYNC_MAX_VISIT (32 * MDSYNC_MAX_ROWS)

/** Largest number of read markers a pull reply sends for one account --
 * the newest by timestamp (W4 plan bound: "MDSYNC_MAX_MARKERS"). */
#define MDSYNC_MAX_MARKERS 256

/** One candidate row held during a pull reply's bounded top-N-by-stamp
 * selection (fix round 1, 2026-11-02): metadata_account_foreach_version's
 * own key/value buffers are reused by the very next row before this
 * row's callback returns, so a row kept as a candidate must own a COPY
 * of its key and value, not a pointer into those buffers. Sized from
 * metadata.c's own per-row key buffer (160 bytes -- "draft/persistence/..."
 * keys run up to 127) and METADATA_VALUE_LEN for the value. */
struct mdsync_row_candidate {
  char key[160];
  struct md_stamp st;
  int tombstone;
  int vis;
  size_t vlen;
  char value[METADATA_VALUE_LEN];
};

/** metadata_account_foreach_version callback: keep the MDSYNC_MAX_ROWS
 * newest-by-stamp rows seen so far (live or tombstone), via
 * md_topn_insert -- md_topn_place's pure insertion-position decision
 * plus the shift, done on the stamps and a small index array only.
 * Mirrors mdsync_marker_cb's "ascending kept array, evict the oldest"
 * shape, generalized from a timestamp string to a struct md_stamp.
 * Unlike the old row_cb, this does not stop at MDSYNC_MAX_ROWS:
 * metadata.c's own walk is raw LMDB key order, not stamp order, so the
 * single newest row can arrive anywhere, including dead last (the
 * row-cap bug this replaces: a key that sorted after the 128th by raw
 * key order was never sent by any pull, ever, ranking-review 2026-11-02)
 * -- it DOES still stop, at the separate, much larger MDSYNC_MAX_VISIT
 * (security review 2026-11-02, same day): an account's tombstone count
 * has no cap of its own, so visiting every row unconditionally would
 * make the walk an unbounded, user-triggerable main-loop scan.
 *
 * Memory: bounded at exactly MDSYNC_MAX_ROWS candidates
 * (~1192 bytes each -- 160 + stamp + 2 ints + size_t + 1024 -- about
 * 153KB total for the full cap), never grown past that regardless of
 * how many rows the account actually has; heap-allocated by the caller
 * (mdsync_answer_pull), same reasoning as the pre-existing marker
 * struct's own heap allocation just below.  The candidates sit in a
 * pool and never move once written (push-2 final fix wave, M-4): an
 * insert shifts the 16-byte stamps and the int slot[] index, not the
 * ~1.2KB rows -- an account whose stamps ascend in key order used to
 * cost ~127 whole-row shifts per visited row, ~600MB of memmove per
 * pull at the visit cap. The walk itself is bounded separately, at
 * MDSYNC_MAX_VISIT rows visited (see mdsync_row_select_cb). */
struct mdsync_row_select {
  struct Client *link;
  const char *account;
  int count;             /**< number of candidates held, 0..MDSYNC_MAX_ROWS */
  int visited;           /**< rows visited so far this walk, 0..MDSYNC_MAX_VISIT */
  int capped;            /**< 1 once the row-cap L_WARNING has been logged
                           *   for this account's walk -- logged once. */
  int visit_capped;      /**< 1 once the visit-cap L_WARNING has been
                           *   logged -- logged once, distinct from capped. */
  struct md_stamp stamps[MDSYNC_MAX_ROWS];  /**< ascending by stamp:
                           *   the held rows' stamps, by ordered position */
  int slot[MDSYNC_MAX_ROWS];  /**< the pool slot (rows[]) of the row at
                           *   each ordered position */
  struct mdsync_row_candidate rows[MDSYNC_MAX_ROWS];  /**< the pool: a
                           *   row is written once, into the slot
                           *   md_topn_insert hands out, and never moved */
};

static int mdsync_row_select_cb(const char *key, const struct md_version *v, void *arg)
{
  struct mdsync_row_select *a = (struct mdsync_row_select *)arg;
  int ps;
  size_t vlen;

  /* Hard visit cap (fix round 1 follow-up, security review
   * 2026-11-02): checked and counted BEFORE anything else, so it
   * bounds the walk regardless of how many of the visited rows are
   * actually kept -- an unbounded number of tombstones (no per-account
   * cap exists) would otherwise make this a user-triggerable
   * unbounded main-loop scan via "never stop early" below. Stopping
   * the walk here still keeps whatever MDSYNC_MAX_ROWS newest rows
   * were found among the MDSYNC_MAX_VISIT visited -- a smaller,
   * bounded reply, not a correctness regression on top of the
   * (already bounded-reply) row cap. */
  a->visited++;
  if (a->visited > MDSYNC_MAX_VISIT) {
    if (!a->visit_capped) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "mdsync_answer_pull: visit cap (%d) reached for account %s "
                "pulled by %C - row walk stopped early",
                MDSYNC_MAX_VISIT, a->account, a->link);
      a->visit_capped = 1;
    }
    return 1;   /* stop the walk outright */
  }

  /* An internal key (last_present: this server's own observation, a TTL
   * row; a key the wire validator refuses) stays here: never sent, and
   * it takes no place among the newest MDSYNC_MAX_ROWS (push-2 final
   * fix wave, M-2). */
  if (!md_key_replicable(key))
    return 0;

  if (a->count >= MDSYNC_MAX_ROWS && !a->capped) {
    /* Reached the first time a row arrives once the cap is already
     * full, whether or not THIS particular row ends up kept -- from
     * here on the account has more rows than MDSYNC_MAX_ROWS and the
     * reply is truncated to the newest, logged once per account per
     * pull, not once per such row. */
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync_answer_pull: row cap (%d) reached for account %s "
              "pulled by %C - reply truncated to the newest",
              MDSYNC_MAX_ROWS, a->account, a->link);
    a->capped = 1;
  }

  if (strlen(key) >= sizeof(a->rows[0].key))
    return 0;   /* defensive only: metadata.c's own keybuf is smaller */

  ps = md_topn_insert(a->stamps, a->slot, &a->count, MDSYNC_MAX_ROWS, &v->st);
  if (ps < 0)
    return 0;   /* not newer than anything kept -- discard */

  vlen = v->vlen;
  if (vlen >= sizeof(a->rows[ps].value))
    vlen = sizeof(a->rows[ps].value) - 1;   /* defensive; v->vlen is
                                              * already <= METADATA_VALUE_LEN */

  ircd_strncpy(a->rows[ps].key, key, sizeof(a->rows[ps].key));
  a->rows[ps].st = v->st;
  a->rows[ps].tombstone = v->tombstone;
  a->rows[ps].vis = v->vis;
  a->rows[ps].vlen = vlen;
  if (vlen)
    memcpy(a->rows[ps].value, v->value, vlen);
  a->rows[ps].value[vlen] = '\0';

  return 0;   /* keep walking (bounded by MDSYNC_MAX_VISIT above) --
               * every visited row must be considered to find the true
               * newest MDSYNC_MAX_ROWS among them */
}

/** One kept read-marker candidate. */
struct mdsync_marker {
  char target[CHANNELLEN + 1];
  char ts[32];
};

/** Largest number of read-marker rows one pull reply's walk visits for
 * one account (M2 fix round), the rows that are no marker included
 * (mdsync_marker_cb()).  Nothing bounds how many markers an account
 * stores (MARKREAD takes any target name, and markers never expire), and
 * with every attach and every end-of-burst sweep asking scope 'A', each
 * login makes every server walk the account's markers once per direct
 * link.  The same multiple of the reply's own bound as MDSYNC_MAX_VISIT
 * is of the rows'.  The walk is in target-name order, so a capped walk
 * sends the newest MDSYNC_MAX_MARKERS among the first visited targets;
 * a marker on a target that sorts after those is not looked at, however
 * new it is.  The requester is not told (the answer ends as any other):
 * mdsync_marker_log() says it in this server's log, once per link per
 * MDSYNC_LIMIT_NOTICE_INTERVAL_S. */
#define MDSYNC_MAX_MARKER_VISIT (32 * MDSYNC_MAX_MARKERS)

/** A pull reply's marker selection.  The kept markers sit in a pool and
 * never move once written; slot[] holds their pool indexes in ascending
 * timestamp order (slot[0] is the OLDEST kept, the one a newer marker
 * evicts once the pool is full).  An insert shifts the int index, not
 * the ~230-byte markers: an account whose timestamps rise in target
 * order would otherwise move the whole kept set at every marker. */
struct mdsync_marker_arg {
  int count;    /**< markers kept, 0..MDSYNC_MAX_MARKERS: the ones sent */
  int visited;  /**< rows visited so far, 0..MDSYNC_MAX_MARKER_VISIT */
  int unsendable;  /**< of those, the rows that are no marker (the store
                    *   walk hands them over with no timestamp): counted,
                    *   never kept, never sent */
  int visit_capped;  /**< 1 once the walk was stopped at
                      *   MDSYNC_MAX_MARKER_VISIT with a row still to
                      *   come: the targets from that one on were not
                      *   looked at. */
  int failed;   /**< 1 when the store's walk ended in an error: the rows
                 *   after the last one handed over were not read */
  int slot[MDSYNC_MAX_MARKERS];
  struct mdsync_marker markers[MDSYNC_MAX_MARKERS];
};

/** metadata_readmarker_foreach callback: keep the MDSYNC_MAX_MARKERS
 * newest-by-timestamp markers seen so far, via insertion into (and, once
 * full, eviction from) the ascending slot[] order above, and stop the
 * walk after MDSYNC_MAX_MARKER_VISIT rows.  Timestamps compare
 * correctly with strcmp only because they are always the same
 * "seconds.milliseconds" decimal width -- the same assumption
 * metadata_readmarker_set already makes for its own newer-than check.
 * It logs nothing: what a walk left out is known only once it has ended
 * (mdsync_marker_log()).  A row that is no marker (@a ts NULL: a stored
 * timestamp or target too long for one) is a row read like any other
 * and counts against the bound; it is not kept. */
static int mdsync_marker_cb(const char *target, const char *ts, void *arg)
{
  struct mdsync_marker_arg *a = (struct mdsync_marker_arg *)arg;
  int i, ps;

  /* Counted before anything else, so it bounds the walk however many
   * of the visited rows are kept, or are markers at all.  The row that
   * finds the bound reached is not looked at, and is not counted as
   * visited. */
  if (a->visited >= MDSYNC_MAX_MARKER_VISIT) {
    a->visit_capped = 1;
    return 1;   /* stop the walk outright */
  }
  a->visited++;

  if (!ts) {
    a->unsendable++;
    return 0;
  }

  if (a->count < MDSYNC_MAX_MARKERS) {
    ps = a->count;
    i = a->count++;
    while (i > 0 && strcmp(a->markers[a->slot[i - 1]].ts, ts) > 0) {
      a->slot[i] = a->slot[i - 1];
      i--;
    }
  } else {
    /* Every marker from here on is either discarded or evicts the
     * current oldest kept one -- either way the account has more
     * markers than MDSYNC_MAX_MARKERS and the reply is truncated
     * (the rows visited then exceed those kept: mdsync_marker_log()). */
    if (strcmp(ts, a->markers[a->slot[0]].ts) <= 0)
      return 0;   /* not newer than the smallest kept -- discard */
    ps = a->slot[0];   /* the evicted marker's pool slot is reused */
    i = 0;
    while (i + 1 < MDSYNC_MAX_MARKERS
           && strcmp(a->markers[a->slot[i + 1]].ts, ts) < 0) {
      a->slot[i] = a->slot[i + 1];
      i++;
    }
  }
  a->slot[i] = ps;
  ircd_strncpy(a->markers[ps].target, target, sizeof(a->markers[ps].target));
  ircd_strncpy(a->markers[ps].ts, ts, sizeof(a->markers[ps].ts));
  return 0;
}

/** Whether a log line held to one per MDSYNC_LIMIT_NOTICE_INTERVAL_S may
 * be written now: the first one, one a full interval after the last, or
 * one after the clock went back past the last.  Then the time is noted,
 * @a *before gets how many were held back since the last line and the
 * count starts again; otherwise this one is counted.
 * @param[in,out] last CurrentTime of the last line written, 0 = none.
 * @param[in,out] held The lines held back since.
 * @param[out] before On 1, the lines held back since the last one.
 * @return 1 to write the line, 0 to hold it back. */
static int mdsync_marker_log_due(time_t *last, unsigned long *held,
                                 unsigned long *before)
{
  if (*last && CurrentTime >= *last
      && (CurrentTime - *last) < MDSYNC_LIMIT_NOTICE_INTERVAL_S) {
    (*held)++;
    return 0;
  }
  *before = *held;
  *held = 0;
  *last = CurrentTime;
  return 1;
}

/** Log what the answer to @a link's pull of @a account left out of the
 * account's read markers, once its walk @a a has ended: nothing when
 * every marker was sent, else one line.  The requester is told nothing on
 * the wire (the answer ends with a plain "MD . seq" either way), so this
 * line is how a marker that did not cross is explained.
 *
 *  - The walk stopped at MDSYNC_MAX_MARKER_VISIT: the rows read, the
 *    markers sent (the newest of those read), and that the walk goes in
 *    target-name order -- every target that sorts after the ones read
 *    was not looked at, however new its marker, and no later pull looks
 *    at it either while the account holds that many.
 *  - Every row was read and not every one was sent: how many were read
 *    and how many sent (the newest MDSYNC_MAX_MARKERS at most).
 *  - The store's walk failed: what it read and sent up to the error,
 *    and that the rest was not read.
 *
 * Each says how many of the rows read are no marker and could not be
 * sent (mdsync_marker_cb()): none, unless a server stored one.
 *
 * Each of the two lines is written at most once per link per
 * MDSYNC_LIMIT_NOTICE_INTERVAL_S (struct MdSyncLink says why), whichever
 * account the answer is for, and carries the count of the answers of its
 * kind to this link that went unlogged since the last.  The two keep
 * apart, so the common line (an account with more markers than an answer
 * carries) never holds back the one that says targets were not looked
 * at. */
static void mdsync_marker_log(struct Client *link, const char *account,
                              const struct mdsync_marker_arg *a)
{
  struct MdSyncLink *st;
  unsigned long held = 0;

  if (!a->visit_capped && !a->failed && a->visited <= a->count)
    return;   /* every row was read, and every row read was sent */

  /* A link with no state cannot be held back; no link a pull comes from
   * is without (it has a Server block). */
  st = mdsync_link_state(link);

  if (a->visit_capped) {
    if (st && !mdsync_marker_log_due(&st->marker_stop_logged,
                                     &st->marker_stop_held, &held))
      return;
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync_answer_pull: read-marker walk for account %s pulled "
              "by %C stopped at its bound of %d rows: %d sent (the newest "
              "of those read), %d could not be sent (a target or "
              "timestamp too long); the walk is in target-name order, so "
              "the targets sorting after those read were not looked at "
              "(%lu more such answers to this link not logged since the "
              "last such line)",
              account, link, MDSYNC_MAX_MARKER_VISIT, a->count,
              a->unsendable, held);
    return;
  }

  if (st && !mdsync_marker_log_due(&st->marker_cut_logged,
                                   &st->marker_cut_held, &held))
    return;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "mdsync_answer_pull: not every read marker of account %s was "
            "sent to %C: %d rows read%s, %d sent (the newest; an answer "
            "carries at most %d), %d could not be sent (a target or "
            "timestamp too long) (%lu more such answers to this link not "
            "logged since the last such line)",
            account, link, a->visited,
            a->failed ? " before the store's walk failed (the rest was "
                        "not read)" : "",
            a->count, MDSYNC_MAX_MARKERS, a->unsendable, held);
}

/** Minimum gap between two attach-triggered pulls for the SAME account
 * (W4 plan Bounds: "MDSYNC_PULL_INTERVAL"). */
#define MDSYNC_PULL_INTERVAL 60
/* A request passed over, and a sweep that starts to wait on a link that
 * has answered nothing, are past the window this sweep's own note of its
 * accounts opened on the link, so an attach of one may pull it from the
 * link -- unless an attach pull of the account from it noted it since:
 * nothing retries a passed-over batch by itself (M6 fix round).  This is
 * the one tie between two durations here: a waiting sweep has no
 * duration of its own. */
#if MDSYNC_PULL_DEADLINE < MDSYNC_PULL_INTERVAL
#error "a re-pull given up on must be out of the pull window (M6)"
#endif

/** Least time between two logged lines of one kind about one link
 * (struct MdSyncLink's md_log_throttle members): the ones between are
 * counted, and the count goes with the next line -- a peer cannot flood
 * the log with them. */
#define MDSYNC_NOTICE_INTERVAL 30

static void mdsync_pull_key(char *out, const char *account);
static int mdsync_send_pull(struct Client *link, unsigned long seq,
                            char scope, const char * const *accounts, int n,
                            const char *fp1);
static int mdsync_ask_one(struct Client *link, char scope,
                          const char *account, const char *fp);

/** Send @a account's newest MDSYNC_MAX_MARKERS read markers to @a link as
 * "MR account target ts" (the channel's canonical spelling when the target
 * names a live channel).  The one place a pull answer's markers come
 * from, for both forms of the request: the names form
 * (mdsync_answer_pull) and the fingerprinted one (mdsync_answer_item). */
static void mdsync_send_markers(struct Client *link, const char *account)
{
  /* Heap-allocated: ~59KB (MDSYNC_MAX_MARKERS * sizeof(struct
   * mdsync_marker)) is too much to put on the stack. */
  struct mdsync_marker_arg *ma =
    (struct mdsync_marker_arg *)MyMalloc(sizeof(struct mdsync_marker_arg));
  int j;

  if (!ma)
    return;
  ma->count = 0;
  ma->visited = 0;
  ma->unsendable = 0;
  ma->visit_capped = 0;
  ma->failed = 0;

  /* A store error is not the end of the markers: what the walk handed
   * over is sent, and the log says the rest was not read. */
  if (metadata_readmarker_foreach(account, mdsync_marker_cb, ma) < 0)
    ma->failed = 1;
  mdsync_marker_log(link, account, ma);

  for (j = 0; j < ma->count; j++) {
    const struct mdsync_marker *mk = &ma->markers[ma->slot[j]];
    struct Channel *chptr = FindChannel(mk->target);
    const char *display = chptr ? chptr->chname : mk->target;

    sendcmdto_one(&me, CMD_MARKREAD, link, "%s %s %s",
                 account, display, mk->ts);
  }
  MyFree(ma);
}

/** Review b4: may this server pull @a account back from @a link now --
 * not pulled back from it within MDSYNC_PULL_INTERVAL?  Records it when
 * so.  Per link, and not the attach-pull table (M7 fix round): an attach
 * pull that never reached this link (it was split off), one made before
 * the CLEAR raised the floor (its rows were refused then, at the key
 * ceiling, or predate the floor), or an end-of-burst entry still queued
 * behind an unanswered batch must not stand in for the pull back that
 * brings the stale rows.  Two servers that both hold a floor for the
 * account each pull back once and stop: the second pull back finds the
 * first recorded. */
static int mdsync_pullback_due(struct Client *link, const char *account)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  char key[ACCOUNTLEN + 1];
  unsigned int i;

  if (!st)
    return 0;
  mdsync_pull_key(key, account);
  for (i = 0; i < MDSYNC_PULLBACK_RING; i++)
    if (st->pullback[i].account[0] && !strcmp(st->pullback[i].account, key)) {
      if ((CurrentTime - st->pullback[i].at) < MDSYNC_PULL_INTERVAL)
        return 0;
      st->pullback[i].at = CurrentTime;
      return 1;
    }
  i = st->pullback_next++ % MDSYNC_PULLBACK_RING;
  ircd_strncpy(st->pullback[i].account, key, sizeof(st->pullback[i].account));
  st->pullback[i].at = CurrentTime;
  return 1;
}

void mdsync_answer_pull(struct Client *link, unsigned long seq, char scope,
                        char *accounts[], int n)
{
  int i;

  if (!link || !accounts || n <= 0)
    return;

  /* metadata_emit_versioned's single-target path already screens for
   * IsIRCv3Aware (see mdsync_send_line), but the MR lines and the
   * closing "MD . seq" below go straight through sendcmdto_one and
   * never pass through it -- this blanket guard is what keeps every
   * form in this reply off a link that cannot parse any of it. */
  if (!IsIRCv3Aware(link))
    return;

  for (i = 0; i < n; i++) {
    /* Heap-allocated: ~153KB (MDSYNC_MAX_ROWS * sizeof(struct
     * mdsync_row_candidate), plus the parallel stamps[] array) is
     * well past what belongs on the stack once per account in this
     * loop -- same reasoning as the marker struct just below, bigger
     * only because a row's value (up to METADATA_VALUE_LEN) dwarfs a
     * marker's fixed-width timestamp. */
    struct mdsync_row_select *rows =
      (struct mdsync_row_select *)MyMalloc(sizeof(struct mdsync_row_select));
    struct md_stamp floor;
    int j;

    if (rows) {
      rows->link = link;
      rows->account = accounts[i];
      rows->count = 0;
      rows->visited = 0;
      rows->capped = 0;
      rows->visit_capped = 0;
      metadata_account_foreach_version(accounts[i], mdsync_row_select_cb, rows);

      /* Emission order is free (each row merges independently on the
       * receiver, metadata_lww.c's md_lww_take) -- ascending by stamp
       * (oldest-of-the-selected-set first), the slot[] index's own
       * order, needs no extra sort pass. */
      for (j = 0; j < rows->count; j++) {
        const struct mdsync_row_candidate *rc = &rows->rows[rows->slot[j]];
        struct md_version ev;

        ev.st = rc->st;
        ev.tombstone = rc->tombstone;
        ev.vis = rc->vis;
        ev.value = rc->tombstone ? NULL : rc->value;
        ev.vlen = rc->vlen;
        metadata_emit_versioned(&me, link, NULL, accounts[i], rc->key, &ev);
      }
      MyFree(rows);
    }

    /* The CLEAR floor after the rows, outside their cap (M4), as a CLEAR
     * sends its floor after its deletes and a burst after the channel's
     * rows: the puller's sweep then converts only what the rows above did
     * not already settle.  Sent first, the floor would turn each stale key
     * the puller holds into a tombstone at the floor, sent on, and the
     * delete that follows in this answer would be written and sent on as
     * well.  The rows need no floor ahead of them: this server swept its
     * own when it took the floor. */
    if (metadata_account_floor_get(accounts[i], &floor))
      mdsync_floor_send(link, '=', accounts[i], &floor);

    if (scope == 'A')
      mdsync_send_markers(link, accounts[i]);
  }

  sendcmdto_one(&me, CMD_METADATA, link, ". %lu", seq);

  /* Review b4: the CLEAR floor converts only stale rows that reach this
   * server, and pulls flow one way -- a peer pulling an account we
   * cleared learns our rows, but the stale ones it holds (written before
   * the CLEAR, during a split) never come here.  For an account whose
   * floor is in force, pull it back from the asking link, rows only: its
   * stale rows arrive, are converted (ms_metadata_stamped()) and their
   * tombstones go back.  Deduplicated per link by the pull back's own
   * ring (mdsync_pullback_due), so two servers that both hold floors for
   * the account exchange at most one pull back each way per window, while
   * the ring holds them.  A peer
   * without this answers the pull as any other. */
  for (i = 0; i < n; i++) {
    if (!metadata_account_floor_in_force(accounts[i])
        || !mdsync_pullback_due(link, accounts[i]))
      continue;
    mdsync_ask_one(link, 'R', accounts[i], NULL);
  }
}


/** One page of a pull answer for one account, as its walk fills it. */
struct mdsync_page {
  struct Client *link;
  const char *account;   /**< as the asker named it; the row lines carry it */
  int sent;              /**< replicable rows sent, 0..MDSYNC_PAGE_ROWS */
  int more;              /**< a replicable row follows the last one sent */
  char last[160];        /**< key of the last row sent (the walk's own key
                          *   buffer is 160 bytes, so a key always fits) */
};

/** metadata_account_foreach_version_from callback: send each replicable row
 * (live or deletion marker) until the page is full, then stop on the next
 * replicable row without sending it -- that look-ahead row is how the page
 * knows more remain without a 129th row on the wire. */
static int mdsync_page_cb(const char *key, const struct md_version *v,
                          void *arg)
{
  struct mdsync_page *pg = (struct mdsync_page *)arg;

  /* An internal key (last_present: this server's own observation, a TTL
   * row; a key the wire validator refuses, such as the CLEAR floor) stays
   * here: never sent, and it takes no place on the page. */
  if (!md_key_replicable(key))
    return 0;
  if (pg->sent >= MDSYNC_PAGE_ROWS) {
    pg->more = 1;
    return 1;
  }
  metadata_emit_versioned(&me, pg->link, NULL, pg->account, key, v);
  ircd_strncpy(pg->last, key, sizeof(pg->last));
  pg->sent++;
  return 0;
}

/** Answer one item of a pull request: a fingerprint item gets nothing when
 * this server's fingerprint of the account equals the asker's, else the
 * account's first page; a continuation item gets the page after its key.
 * A page that did not reach the end is followed by "MD + seq acct key".
 * The account's CLEAR floor follows the rows once they are through: after
 * a page that is the last, or at once for an asker in step.  Scope 'A'
 * adds the read markers after a fingerprint item's rows (in step or not),
 * never after a continuation. */
static void mdsync_answer_item(struct Client *link, unsigned long seq,
                               char scope, const struct md_pull_item *it)
{
  struct mdsync_page pg;
  struct md_stamp floor;
  int in_step = 0;
  int more = 0;

  /* Without a store this server holds no rows: markers only, as before. */
  if (!metadata_lmdb_is_available())
    goto markers;

  if (!it->after) {
    struct md_fp ours;

    /* A capped walk leaves ours unknown, which equals nothing: pages.  A
     * store error is answered the same way (logged): sending the first
     * page costs rows, while calling the account in step on a fingerprint
     * we could not compute would leave the asker missing whatever it
     * lacks until the account's next pull. */
    if (metadata_account_fingerprint(it->account, &ours) < 0)
      log_write(LS_SYSTEM, L_WARNING, 0,
                "mdsync_answer_pull: store error fingerprinting account %s "
                "pulled by %C - answering with its first page",
                it->account, link);
    else
      in_step = md_fp_equal(&ours, &it->fp);
  }
  if (in_step)
    goto the_floor;

  memset(&pg, 0, sizeof(pg));
  pg.link = link;
  pg.account = it->account;

  /* Pages are cut by key, so a key holding both a live row and a deletion
   * marker (an anomaly; visited live half first) loses its marker half
   * when a page ends on its live half. */
  if (metadata_account_foreach_version_from(it->account, it->after,
                                            mdsync_page_cb, &pg) < 0) {
    /* A store error is not the end of the rows.  With rows sent, "MD +"
     * names the last one, so the asker asks on from there (each such page
     * moves past at least one row: no loop).  With none sent there is no
     * key to name; the asker learns nothing new and asks again on the
     * account's next pull. */
    log_write(LS_SYSTEM, L_WARNING, 0,
              "mdsync_answer_pull: store error walking account %s after %s "
              "for %C, %d row(s) sent%s",
              it->account, it->after ? it->after : "(start)", link,
              pg.sent, pg.sent ? " - asking it to continue" : "");
    if (pg.sent)
      pg.more = 1;
  }
  if (pg.more) {
    sendcmdto_one(&me, CMD_METADATA, link, "+ %lu %s %s",
                  seq, it->account, pg.last);
    more = 1;
  }

the_floor:
  /* The CLEAR floor once the account's rows are through (M4), as the
   * names form sends it after its rows (mdsync_answer_pull says why it
   * comes after them).  Not after a page that says more follows: the
   * asker would sweep its keys before the rows that settle them had
   * come; the page that ends the account carries it. */
  if (!more && metadata_account_floor_get(it->account, &floor))
    mdsync_floor_send(link, '=', it->account, &floor);

markers:
  if (scope == 'A' && !it->after)
    mdsync_send_markers(link, it->account);
}

void mdsync_answer_pull_items(struct Client *link, unsigned long seq,
                              char scope, const struct md_pull_item items[],
                              int n)
{
  int i;

  if (!link || !items || n <= 0)
    return;

  /* metadata_emit_versioned's single-target path already screens for
   * IsIRCv3Aware (see mdsync_send_line), but the MR lines, "MD +" and the
   * closing "MD . seq" below go straight through sendcmdto_one and
   * never pass through it -- this blanket guard is what keeps every
   * form in this reply off a link that cannot parse any of it. */
  if (!IsIRCv3Aware(link))
    return;

  for (i = 0; i < n; i++)
    mdsync_answer_item(link, seq, scope, &items[i]);

  sendcmdto_one(&me, CMD_METADATA, link, ". %lu", seq);

  /* Review b4: the CLEAR floor converts only stale rows that reach this
   * server, and pulls flow one way -- a peer pulling an account we
   * cleared learns our rows, but the stale ones it holds (written before
   * the CLEAR, during a split) never come here.  For an account whose
   * floor is in force, pull it back from the asking link, rows only: its
   * stale rows arrive, are converted (ms_metadata_stamped()) and their
   * tombstones go back.  Deduplicated per link by the pull back's own
   * ring (mdsync_pullback_due), so two servers that both hold floors for
   * the account exchange at most one pull back each way per window, while
   * the ring holds them.  A peer
   * without this answers the pull as any other. */
  for (i = 0; i < n; i++) {
    if (!metadata_account_floor_in_force(items[i].account)
        || !mdsync_pullback_due(link, items[i].account))
      continue;
    /* Ship 2: asked with a fingerprint, and paged
     * (mdsync_ask_one()). */
    mdsync_ask_one(link, 'R', items[i].account, NULL);
  }
}

void mdsync_refused_pull_notice(struct Client *link)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  unsigned int held = 0;

  if (st && !md_log_due(&st->refused_log, CurrentTime, MDSYNC_NOTICE_INTERVAL,
                        &held))
    return;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: malformed pull request from %C (at most 16 "
            "account names, or at most %d <account>=<fingerprint> items, "
            "or one <account>=+<key>; one form per request) - dropped (%u "
            "more not logged)", link, MD_PULL_MAX_ACCOUNTS, held);
}

/** Size of the pull dedup table (W4 plan Bounds: "a 4096-entry table; a
 * full table is cleared"), one entry per (link, account).
 * Open-addressed, no per-entry deletion: a full table (every slot holds
 * some other pair, within or outside the window, or a link now gone) is
 * wiped and the new entry starts a fresh table, rather than evicting one
 * pair to make room for another.  A wipe costs at most one more pull of
 * each pair.  Every link's pairs share it: a hub fills it sooner than a
 * leaf (one sweep of a busy link, then a few hundred attaches across ten
 * links), and a gone link's pairs hold their slots until a wipe -- the
 * window then holds only while its records survive. */
#define MDSYNC_PULL_TABLE_SIZE 4096

/** One account's most recent attach pull from one link (its
 * MdSyncLink.id), at scope 'A' (M2: every writer asks 'A'), and when.  Per
 * link, because a pull that went only to the links up at the time says
 * nothing about one that was split off then and has since come back.
 * An empty account[0] marks a free slot. */
struct mdsync_pull_record {
  unsigned long link;
  char   account[ACCOUNTLEN + 1];
  time_t at;
};

static struct mdsync_pull_record mdsync_pull_table[MDSYNC_PULL_TABLE_SIZE];
static unsigned int mdsync_pull_table_used;

/** FNV-1a over @a key's bytes, same construction as mdsync_marker_cb's
 * neighbours elsewhere in this file use for their own small hashes. */
static unsigned int mdsync_pull_hash(unsigned long link, const char *key)
{
  unsigned int h = 2166136261u;
  const unsigned char *p;

  for (p = (const unsigned char *)key; *p; p++) {
    h ^= *p;
    h *= 16777619u;
  }
  return (h ^ (unsigned int)link) * 16777619u;
}

/** Find @a key's slot (already casefolded, NUL-terminated) without
 * creating one.  Open addressing with no deletions means the first free
 * slot probed is proof no match follows it -- the walk can stop there
 * instead of scanning the whole table.
 * @return the slot, or NULL if @a key is not present.
 */
static struct mdsync_pull_record *mdsync_pull_find(unsigned long link,
                                                   const char *key)
{
  unsigned int h = mdsync_pull_hash(link, key) % MDSYNC_PULL_TABLE_SIZE;
  unsigned int i;

  for (i = 0; i < MDSYNC_PULL_TABLE_SIZE; i++) {
    struct mdsync_pull_record *r =
      &mdsync_pull_table[(h + i) % MDSYNC_PULL_TABLE_SIZE];

    if (!r->account[0])
      return NULL;
    if (r->link == link && 0 == strcmp(r->account, key))
      return r;
  }
  return NULL;   /* every slot full, none matched -- treated as absent */
}

/** Find @a key's slot, creating one (clearing the whole table first if
 * it is completely full of other pairs).
 */
static struct mdsync_pull_record *mdsync_pull_slot(unsigned long link,
                                                   const char *key)
{
  struct mdsync_pull_record *r = mdsync_pull_find(link, key);
  unsigned int h, i;

  if (r)
    return r;

  if (mdsync_pull_table_used >= MDSYNC_PULL_TABLE_SIZE) {
    memset(mdsync_pull_table, 0, sizeof(mdsync_pull_table));
    mdsync_pull_table_used = 0;
  }

  h = mdsync_pull_hash(link, key) % MDSYNC_PULL_TABLE_SIZE;
  for (i = 0; i < MDSYNC_PULL_TABLE_SIZE; i++) {
    struct mdsync_pull_record *slot =
      &mdsync_pull_table[(h + i) % MDSYNC_PULL_TABLE_SIZE];

    if (!slot->account[0]) {
      mdsync_pull_table_used++;
      return slot;
    }
  }
  return NULL;   /* unreachable: mdsync_pull_table_used < SIZE guarantees
                  * a free slot exists */
}

/** Casefold @a account (db_casefold_bytes, the same fold every store key
 * uses) into @a out, truncated to ACCOUNTLEN like every other account
 * buffer in this file.
 */
static void mdsync_pull_key(char *out, const char *account)
{
  size_t len = strlen(account);

  if (len > ACCOUNTLEN)
    len = ACCOUNTLEN;
  db_casefold_bytes(out, account, len);
  out[len] = '\0';
}

/** Record that @a account was just pulled from @a link at scope 'A'
 * (mdsync_on_attach, and Task 10's EOB re-pull, which shares the table).
 * Keyed by the link's id and @a account casefolded the way every store
 * key is; the table is cleared whole, not evicted one entry at a time,
 * when a new entry finds it full. */
static void mdsync_note_pulled(struct Client *link, const char *account)
{
  struct MdSyncLink *st = mdsync_link_state(link);
  char key[ACCOUNTLEN + 1];
  struct mdsync_pull_record *r;

  if (!st || !account || !account[0])
    return;

  mdsync_pull_key(key, account);
  r = mdsync_pull_slot(st->id, key);
  if (!r)
    return;

  if (!r->account[0]) {
    r->link = st->id;
    ircd_strncpy(r->account, key, sizeof(r->account));
  }
  r->at = CurrentTime;
}

/** Whether @a account was already pulled from @a link, at scope 'A'
 * (rows and read markers), within MDSYNC_PULL_INTERVAL.  The CLEAR pull
 * back, the one 'R' pull, keeps its own window (mdsync_pullback_due).
 */
static int mdsync_pull_recent(struct Client *link, const char *account)
{
  struct MdSyncLink *st = cli_serv(link) ? cli_serv(link)->mdsync : NULL;
  char key[ACCOUNTLEN + 1];
  struct mdsync_pull_record *r;

  if (!st)
    return 0;   /* no state yet: never pulled from this link */
  mdsync_pull_key(key, account);
  r = mdsync_pull_find(st->id, key);
  if (!r)
    return 0;
  if ((CurrentTime - r->at) >= MDSYNC_PULL_INTERVAL)
    return 0;
  return 1;
}

/** Ship 2: the text an ask carries for what this server holds of
 * @a account: its fingerprint (metadata_account_fingerprint()), or, when
 * it has none (more than MDSYNC_FP_MAX_VISIT rows, or a store error), that
 * of an empty account.  An answerer that holds rows of the account never
 * finds that in step and pages them all, as an unknown fingerprint asks;
 * one that holds none has nothing to send either way.
 * @param[out] buf At least MD_FP_BUFSIZE bytes.
 */
static void mdsync_ask_fp(char *buf, size_t len, const char *account)
{
  struct md_fp fp;

  if (metadata_account_fingerprint(account, &fp) < 0
      || md_fp_format(buf, len, &fp) < 0) {
    md_fp_init(&fp);
    md_fp_format(buf, len, &fp);
  }
}

/** Send one pull request to @a link for @a n accounts (1 to
 * MD_PULL_MAX_ACCOUNTS).  Ship 2: in the fingerprinted form,
 * "MD ? <seq> <scope> <acct>=<fp>[,<acct>=<fp>...]", each with what this
 * server holds of it (mdsync_ask_fp()), when every account can be carried
 * in that form (md_pull_account_wire_ok(): an X3 handle always can);
 * else in the form of bare names, "MD ? <seq> <scope> <acct>[,...]", which
 * every fork server still answers.  Shared by the sequence-0 asks
 * (mdsync_ask_one(): an attach pull, a pull back) and Task 10's EOB queue
 * (mdsync_eob_send_next(), its own sequence numbers).  A no-op on a link
 * that is not IRCv3-aware, matching every other new MD form's guard.
 * @param[in] link The directly-connected server to ask.
 * @param[in] seq The request's sequence number (0 = unqueued).
 * @param[in] scope 'A' (rows + markers) or 'R' (rows only).
 * @param[in] accounts Account names to ask about.
 * @param[in] n Number of entries in @a accounts.
 * @param[in] fp1 NULL, or for a request of one account its fingerprint
 *   text, already computed (mdsync_ask_fp()): an attach asks every link
 *   and walks the account once.
 * @return 1 when the request went in the fingerprinted form, 0 when in
 *   the form of bare names, -1 when nothing was sent.
 */
static int mdsync_send_pull(struct Client *link, unsigned long seq,
                            char scope, const char * const *accounts, int n,
                            const char *fp1)
{
  char joined[MD_PULL_MAX_ACCOUNTS * (ACCOUNTLEN + 1 + MD_FP_BUFSIZE)];
  size_t len = 0;
  int i, items = 1;

  if (!link || !IsIRCv3Aware(link) || !accounts || n <= 0
      || n > MD_PULL_MAX_ACCOUNTS)
    return -1;

  for (i = 0; i < n; i++)
    if (!md_pull_account_wire_ok(accounts[i]))
      items = 0;

  for (i = 0; i < n; i++) {
    char fp[MD_FP_BUFSIZE];
    size_t alen = strlen(accounts[i]);
    size_t flen = 0;

    if (items) {
      if (fp1 && n == 1)
        ircd_strncpy(fp, fp1, sizeof(fp));
      else
        mdsync_ask_fp(fp, sizeof(fp), accounts[i]);
      flen = 1 + strlen(fp);
    }
    if (len + (i > 0) + alen + flen >= sizeof(joined))
      break;   /* unreachable: at most 8 accounts of at most ACCOUNTLEN
                * bytes, each with at most MD_FP_BUFSIZE - 1 more */
    if (i > 0)
      joined[len++] = ',';
    memcpy(joined + len, accounts[i], alen);
    len += alen;
    if (items) {
      joined[len++] = '=';
      memcpy(joined + len, fp, flen - 1);
      len += flen - 1;
    }
  }
  joined[len] = '\0';

  sendcmdto_one(&me, CMD_METADATA, link, "? %lu %c %s", seq, scope, joined);
  return items;
}

/** Ship 2: ask @a link for the page of @a c's account after @a c's key,
 * "MD ? <seq> R <acct>=+<key>" (a continuation is rows only and the only
 * item of its request). */
static void mdsync_send_cont(struct Client *link, unsigned long seq,
                             const struct MdSyncCursor *c)
{
  sendcmdto_one(&me, CMD_METADATA, link, "? %lu R %s=+%s", seq,
                c->account, c->key);
}

/** Ship 2: @a st's sequence-0 paging entry for folded @a key, or NULL. */
static struct MdSyncCursor *mdsync_attach_find(struct MdSyncLink *st,
                                               const char *key, int *idx)
{
  unsigned int i;

  for (i = 0; i < MDSYNC_ATTACH_RING; i++)
    if (st->attach_ask[i].c.account[0]
        && !strcmp(st->attach_ask[i].c.account, key)) {
      *idx = (int)i;
      return &st->attach_ask[i].c;
    }
  return NULL;
}

/** Ask @a link about one account with sequence 0: an attach pull (scope
 * 'A') or a pull back (scope 'R').  Ship 2: in the fingerprinted form,
 * noted in the link's ring of sequence-0 pagings (MdSyncLink.attach_ask),
 * so the answer's "more remains" mark is taken; or, when the account's
 * last paging from this link spent its turn (deferred), a continuation
 * from where it stopped, rows only, which starts the account's next turn.
 * An account the fingerprinted form cannot carry is asked by name and
 * not noted: its answer never pages.  @a fp: NULL, or the account's
 * fingerprint text already computed (mdsync_ask_fp()).
 * @return 1 when a request went to @a link. */
static int mdsync_ask_one(struct Client *link, char scope,
                          const char *account, const char *fp)
{
  struct MdSyncLink *st;
  struct MdSyncCursor *c;
  char key[ACCOUNTLEN + 1];
  const char *one[1];
  int r = -1;

  if (!link || !IsIRCv3Aware(link) || !account || !account[0])
    return 0;
  one[0] = account;
  if (!md_pull_account_wire_ok(account) || !(st = mdsync_link_state(link)))
    return mdsync_send_pull(link, 0, scope, one, 1, fp) >= 0;

  mdsync_pull_key(key, account);
  c = mdsync_attach_find(st, key, &r);
  if (c && st->attach_ask[r].deferred) {
    st->attach_ask[r].deferred = 0;
    st->attach_ask[r].at = CurrentTime;
    c->pages = 1;
    log_write(LS_SYSTEM, L_INFO, 0,
              "metadata sync with %C: account %s goes on paging after %s",
              link, c->account, c->key);
    mdsync_send_cont(link, 0, c);
    return 1;
  }
  if (!c) {
    r = (int)st->attach_ask_next;
    st->attach_ask_next = (st->attach_ask_next + 1) % MDSYNC_ATTACH_RING;
    c = &st->attach_ask[r].c;
    ircd_strncpy(c->account, key, sizeof(c->account));
  }
  if (mdsync_send_pull(link, 0, scope, one, 1, fp) < 0)
    return 0;
  c->key[0] = '\0';
  c->pages = 1;
  st->attach_ask[r].at = CurrentTime;
  st->attach_ask[r].deferred = 0;
  return 1;
}

void mdsync_on_attach(struct Client *cptr, const char *account)
{
  struct DLink *lp;
  char fp[MD_FP_BUFSIZE];
  int have_fp = 0;

  if (!cptr || !account || !account[0])
    return;
  if (!metadata_lmdb_is_available())
    return;

  /* A remote client still mid-burst from our point of view: its own
   * server has not finished telling us about it yet, so a pull now
   * would race the burst rather than fill a real gap.  Task 10's EOB
   * queue re-pulls every account this link introduced once its burst
   * ends; this attach is simply skipped here. */
  if (!MyConnect(cptr) && cli_from(cptr) && IsBurst(cli_from(cptr)))
    return;

  /* Per link (M7): a link split off at the last pull, and back within
   * MDSYNC_PULL_INTERVAL, is asked now -- its split-era rows reach this
   * server no other way when the account is offline at the relink, so
   * no end-of-burst sweep covers it.  Noted only once a pull actually
   * went to that link. */
  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct Client *link = lp->value.cptr;

    if (!IsIRCv3Aware(link) || IsBurst(link))
      continue;
    /* Rows and read markers ('A'), for a remote attach too (M2): a
     * server with no client of the account still stores its markers and
     * relays them, and in a chain it is the only way a split-era marker
     * on the far side reaches the account's own server. */
    if (mdsync_pull_recent(link, account))
      continue;
    /* The account is walked for its fingerprint once, for the first
     * link that is asked, not once per link. */
    if (!have_fp) {
      mdsync_ask_fp(fp, sizeof(fp), account);
      have_fp = 1;
    }
    if (mdsync_ask_one(link, 'A', account, fp))
      mdsync_note_pulled(link, account);
  }
}

/* ------------------------------------------------------------------ */
/* Task 10: end-of-burst re-pull queue                                 */
/* ------------------------------------------------------------------ */

/** Transient dedup table used only while building one link's EOB
 * re-pull queue (mdsync_link_eob): the casefolded account names already
 * queued, found by a direct lookup instead of a linear search over
 * everything already appended.  Sized and probed the same way as
 * mdsync_pull_table above (same mdsync_pull_hash); on the same
 * impossibly-unlikely "every slot full of other accounts" overflow, the
 * account being inserted is simply skipped (logged at L_WARNING) rather
 * than clearing a table that is only alive for the one mdsync_link_eob()
 * call that built it. */
#define MDSYNC_EOB_DEDUP_SIZE MDSYNC_PULL_TABLE_SIZE

struct mdsync_eob_dedup {
  char account[ACCOUNTLEN + 1];
  unsigned char used;
  unsigned char local;   /**< a client of it is here: queued first */
};

/** Find @a key's slot in @a table, creating one if @a key is not
 * already present.  Open addressing, no deletions (the table lives
 * only for the duration of one mdsync_link_eob() call).
 * @return the slot, or NULL if every slot is used by some OTHER key.
 */
static struct mdsync_eob_dedup *mdsync_eob_dedup_slot(
    struct mdsync_eob_dedup *table, const char *key)
{
  unsigned int h = mdsync_pull_hash(0, key) % MDSYNC_EOB_DEDUP_SIZE;
  unsigned int i;

  for (i = 0; i < MDSYNC_EOB_DEDUP_SIZE; i++) {
    struct mdsync_eob_dedup *slot =
      &table[(h + i) % MDSYNC_EOB_DEDUP_SIZE];

    if (!slot->used || 0 == strcmp(slot->account, key))
      return slot;
  }
  return NULL;
}

static void mdsync_sweep_timer_arm(void);

/** Ship 2: forget every paging of @a st's sweep -- the one in flight,
 * those waiting their turn, the deferred -- and its page counts: at the
 * sweep's end, and when a new sweep replaces one (what an abandoned sweep
 * left to page is not the new one's to ask; it asks with fingerprints
 * again). */
static void mdsync_eob_paging_reset(struct MdSyncLink *st)
{
  memset(st->eob_asked, 0, sizeof(st->eob_asked));
  st->eob_asked_cont = 0;
  st->eob_more_count = 0;
  MyFree(st->eob_deferred);
  st->eob_deferred = NULL;
  st->eob_deferred_count = 0;
  st->eob_deferred_next = 0;
  st->eob_deferred_cap = 0;
  st->eob_pages_asked = 0;
  st->eob_deferrals = 0;
}

/** Ship 2: take the next sequence number of @a st's sweep for a request
 * about to go out, and start its deadline. */
static unsigned long mdsync_eob_next_seq(struct MdSyncLink *st)
{
  st->eob_seq_next++;
  if (st->eob_seq_next == 0)   /* wrapped past ULONG_MAX: 0 means "unqueued" */
    st->eob_seq_next = 1;
  st->eob_outstanding_seq = st->eob_seq_next;
  st->eob_requests_sent++;
  st->eob_deadline = CurrentTime + MDSYNC_PULL_DEADLINE;
  st->eob_waiting = 0;
  mdsync_sweep_timer_arm();
  return st->eob_outstanding_seq;
}

/** End @a st's sweep, its queue drained: free it, nothing outstanding.
 * Only a sweep that is complete ends; one that waits on a silent link
 * keeps its queue until the link goes (mdsync_link_free). */
static void mdsync_eob_end(struct MdSyncLink *st)
{
  MyFree(st->eob_queue);
  st->eob_queue = NULL;
  st->eob_queue_count = 0;
  st->eob_queue_next = 0;
  st->eob_outstanding_seq = 0;
  st->eob_deadline = 0;
  st->eob_waiting = 0;
  mdsync_eob_paging_reset(st);
}

/** Send @a link's next EOB request, or -- once there is none left -- log
 * the completion line and end the sweep.  In order (ship 2): first a
 * paging the last answer opened or moved on (eob_more, oldest first), as
 * a continuation; else the queue's next batch, up to MD_PULL_MAX_ACCOUNTS
 * accounts at scope 'A' with their fingerprints (an account that form
 * cannot carry goes alone, by name); else, once the queue has drained,
 * the next paging that spent its turn (eob_deferred), with a new turn.
 * Called once by mdsync_link_eob() to start a sweep, and once more by
 * mdsync_on_pull_end() for every "MD . seq" that closes the request in
 * flight, and by the deadline check for one passed over (W4 plan Task
 * 10: "one outstanding request; the next batch goes out only on MD .
 * <outstanding seq>").  Every request, a continuation too, has its own
 * sequence number and deadline.
 * @param[in] link The link being asked (unchanged across the sweep).
 * @param[in] st @a link's per-link state, already allocated by the
 *            caller (mdsync_link_state(link)).
 */
static void mdsync_eob_send_next(struct Client *link, struct MdSyncLink *st)
{
  const char *batch[MD_PULL_MAX_ACCOUNTS];
  int n = 0, items;
  unsigned int i;

  memset(st->eob_asked, 0, sizeof(st->eob_asked));
  st->eob_asked_cont = 0;

  /* A deferred paging's new turn, once every account had its first. */
  if (!st->eob_more_count && st->eob_queue_next >= st->eob_queue_count
      && st->eob_deferred_next < st->eob_deferred_count) {
    st->eob_more[0] = st->eob_deferred[st->eob_deferred_next++];
    st->eob_more[0].pages = 0;
    st->eob_more_count = 1;
    log_write(LS_SYSTEM, L_INFO, 0,
              "metadata sync with %C: account %s goes on paging after %s",
              link, st->eob_more[0].account, st->eob_more[0].key);
  }

  if (st->eob_more_count) {
    st->eob_cont = st->eob_more[0];
    st->eob_more_count--;
    memmove(&st->eob_more[0], &st->eob_more[1],
            st->eob_more_count * sizeof(st->eob_more[0]));
    st->eob_cont.pages++;
    st->eob_asked_cont = 1;
    st->eob_pages_asked++;
    mdsync_send_cont(link, mdsync_eob_next_seq(st), &st->eob_cont);
    return;
  }

  if (st->eob_queue_next >= st->eob_queue_count) {
    /* Reached only once a real sweep's queue (always built with at
     * least one entry -- mdsync_link_eob never starts one with zero)
     * has fully drained, so eob_queue_count here is never 0. */
    log_write(LS_SYSTEM, L_INFO, 0,
              "metadata sync with %C: %u accounts in %u requests, %u of "
              "them pages (%u turns deferred; %u passed over, unanswered "
              "at their deadline)", link,
              st->eob_queue_count, st->eob_requests_sent,
              st->eob_pages_asked, st->eob_deferrals, st->eob_unanswered);
    mdsync_eob_end(st);
    return;
  }

  /* One form a request: the accounts the fingerprinted form carries
   * together, one it cannot alone. */
  items = md_pull_account_wire_ok(st->eob_queue[st->eob_queue_next].account);
  for (i = st->eob_queue_next;
       i < st->eob_queue_count && n < MD_PULL_MAX_ACCOUNTS
       && (n == 0 || (items
                      && md_pull_account_wire_ok(st->eob_queue[i].account)));
       i++)
    batch[n++] = st->eob_queue[i].account;

  if (mdsync_send_pull(link, mdsync_eob_next_seq(st), 'A', batch, n, NULL)
      == 1)
    for (i = 0; i < (unsigned int)n; i++)
      ircd_strncpy(st->eob_asked[i], batch[i], sizeof(st->eob_asked[i]));
  /* Noted as its batch goes, not when it is queued (M2 fix round): an
   * account still queued behind an unanswered batch has not been asked,
   * so an attach of it asks the link itself.  At worst that is one pull
   * more than the sweep's own, within the window. */
  for (i = 0; i < (unsigned int)n; i++)
    mdsync_note_pulled(link, batch[i]);
  st->eob_queue_next += (unsigned int)n;
}

void mdsync_link_eob(struct Client *link)
{
  struct MdSyncLink *st;
  struct mdsync_eob_dedup *dedup;
  struct Client *acptr;
  unsigned int total, idx;
  int i, pass;

  if (!link || !IsIRCv3Aware(link))
    return;
  if (!metadata_lmdb_is_available())
    return;

  dedup = (struct mdsync_eob_dedup *)MyMalloc(MDSYNC_EOB_DEDUP_SIZE *
                                              sizeof(*dedup));
  if (!dedup)
    return;
  memset(dedup, 0, MDSYNC_EOB_DEDUP_SIZE * sizeof(*dedup));

  /* Every attached account on the whole network, not just the ones
   * this link introduced: a relink can follow a split during which
   * THIS link's view went stale regardless of which "side" an account
   * is nominally on (W4 plan Task 10). */
  for (acptr = GlobalClientList; acptr; acptr = cli_next(acptr)) {
    char key[ACCOUNTLEN + 1];
    struct mdsync_eob_dedup *slot;
    const char *account;

    if (!IsUser(acptr) || !IsAccount(acptr))
      continue;
    account = cli_user(acptr)->account;
    if (!account[0])
      continue;

    mdsync_pull_key(key, account);
    slot = mdsync_eob_dedup_slot(dedup, key);
    if (!slot) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "mdsync_link_eob: dedup table full building the EOB "
                "re-pull queue for %C - account %s skipped",
                link, key);
      continue;
    }
    if (!slot->used) {
      slot->used = 1;
      ircd_strncpy(slot->account, key, sizeof(slot->account));
    }
    /* A held ghost is still MyConnect (bouncer hold/revive keeps the
     * local Client around): local here too. */
    if (MyConnect(acptr))
      slot->local = 1;
  }

  total = 0;
  for (idx = 0; idx < MDSYNC_EOB_DEDUP_SIZE; idx++)
    if (dedup[idx].used)
      total++;

  if (total == 0) {
    MyFree(dedup);
    return;
  }

  st = mdsync_link_state(link);
  if (!st) {
    MyFree(dedup);
    return;
  }

  /* A fresh queue replaces anything left over from an earlier sweep:
   * one still draining, or one waiting on a link that has answered
   * nothing (it holds its queue for as long as that lasts), should this
   * same link end another burst. */
  MyFree(st->eob_queue);

  st->eob_queue =
    (struct MdSyncEobEntry *)MyMalloc(total * sizeof(struct MdSyncEobEntry));
  if (!st->eob_queue) {
    MyFree(dedup);
    return;
  }

  /* Every account at scope 'A', rows and read markers, whether or not
   * a client of it is here (M2; mdsync_on_attach says why).  The
   * accounts with a client here first (W4 plan Task 10's order): their
   * users are waiting on them now.  Two passes: open addressing gives no
   * insertion order to rely on. */
  idx = 0;
  for (pass = 1; pass >= 0; pass--)
    for (i = 0; i < (int)MDSYNC_EOB_DEDUP_SIZE; i++) {
      if (dedup[i].used && dedup[i].local == pass) {
        ircd_strncpy(st->eob_queue[idx].account, dedup[i].account,
                    sizeof(st->eob_queue[idx].account));
        idx++;
      }
    }

  MyFree(dedup);

  /* eob_seq_next is deliberately NOT reset here: it only ever counts
   * up for this link's whole lifetime, so a stray "MD ." reply left
   * over from an abandoned earlier sweep (this link bursting twice in
   * one session, however unlikely) can never alias onto THIS sweep's
   * first request -- mdsync_on_pull_end's exact-match check already
   * ignores a non-matching seq, but only a counter that never repeats
   * keeps that guarantee even across two sweeps on the same link. */
  st->eob_queue_count = total;
  st->eob_queue_next = 0;
  st->eob_requests_sent = 0;
  st->eob_unanswered = 0;
  st->eob_outstanding_seq = 0;
  mdsync_eob_paging_reset(st);

  mdsync_eob_send_next(link, st);
}

void mdsync_on_pull_end(struct Client *link, unsigned long seq)
{
  struct Server *serv;
  struct MdSyncLink *st;

  if (!link)
    return;

  serv = cli_serv(link);
  /* Read-only lookup -- never mdsync_link_state(), which would
   * allocate a struct MdSyncLink for a link that has none because it
   * never got an EOB sweep (a peer not yet past its own burst, or one
   * with nothing to ask). */
  st = serv ? serv->mdsync : NULL;

  /* Any "MD ." -- a late answer, a stale or stray sequence number, the
   * 0 that closes an attach pull -- shows the link serves pulls, so its
   * sweep passes an unanswered first request over as it would any other
   * (M6 fix round).  A sweep that was waiting for the link's first sign
   * goes on from where it stood, however long it waited: the answer to
   * its first request sends the next batch below; after any other
   * "MD ." that request, its deadline long gone, is passed over at the
   * next check.  Said once, where the wait was said: eob_waiting is set
   * only as the wait's warning and notice go out, so opers who were told
   * a sweep waits are told when it goes on, and nobody else is told
   * anything -- at most two notices a sweep.  With how long the link
   * took: the request went out one deadline before eob_deadline, which
   * a wait leaves as it was. */
  if (st) {
    st->eob_heard = 1;
    if (st->eob_waiting) {
      long waited = (long)(CurrentTime - st->eob_deadline) +
                    MDSYNC_PULL_DEADLINE;

      st->eob_waiting = 0;
      /* L_WARNING, as the wait's line: a log that shows one shows both */
      log_write(LS_SYSTEM, L_WARNING, 0,
                "metadata sync with %C: an answer came %ld s after its "
                "sweep's first request - the sweep of %u accounts goes on",
                link, waited, st->eob_queue_count);
      sendto_opmask_butone(0, SNO_NETWORK,
                           "Metadata sync with %C: an answer came %ld s "
                           "after its sweep's first request; the sweep of "
                           "%u accounts goes on",
                           link, waited, st->eob_queue_count);
    }
  }

  if (!st || !st->eob_outstanding_seq || seq != st->eob_outstanding_seq) {
    log_write(LS_SYSTEM, L_DEBUG, 0,
              "mdsync_on_pull_end: stray or stale seq %lu from %C "
              "(outstanding %lu) - ignored",
              seq, link, st ? st->eob_outstanding_seq : 0UL);
    return;
  }

  /* Ship 2: a continuation whose answer named no further key ends its
   * account's paging: said, since a paging is what an operator asks
   * about when an account's rows are missing. */
  if (st->eob_asked_cont)
    log_write(LS_SYSTEM, L_INFO, 0,
              "metadata sync with %C: account %s paged to its end (%u "
              "page(s) this turn)", link, st->eob_cont.account,
              st->eob_cont.pages);
  st->eob_outstanding_seq = 0;
  mdsync_eob_send_next(link, st);
}

/* ------------------------------------------------------------------ */
/* Ship 2: "MD +", more rows remain                                    */
/* ------------------------------------------------------------------ */

/** Log a "more remains" mark from @a link that is dropped: at most one
 * line per link per MDSYNC_NOTICE_INTERVAL, with a count of the ones
 * held back, so a peer cannot flood the log. */
static void mdsync_more_drop(struct Client *link, struct MdSyncLink *st,
                             unsigned long seq, const char *account,
                             const char *key, const char *why)
{
  unsigned int held = 0;

  if (st && !md_log_due(&st->more_drop_log, CurrentTime,
                        MDSYNC_NOTICE_INTERVAL, &held))
    return;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "metadata sync: \"MD + %lu %s %s\" from %C dropped (%s) - the "
            "rest of the account's rows waits for its next pull (%u more "
            "not logged)", seq, account, key, link, why, held);
}

/** Whether @a key moves on from @a c's: it sorts strictly after the key
 * @a c last asked from ("" sorts first), as the answerer's walk goes
 * (store key order, bytewise).  A mark that names the same key or an
 * earlier one would ask the same pages again. */
static int mdsync_more_moves(const struct MdSyncCursor *c, const char *key)
{
  return strcmp(key, c->key) > 0;
}

/** Ship 2: one more turn's page of @a c's paging, now at @a key, for the
 * sweep of @a st: waits its turn in eob_more, or, its turn's budget
 * spent, is deferred until the queue has drained. */
static void mdsync_eob_more(struct Client *link, struct MdSyncLink *st,
                            const struct MdSyncCursor *c, const char *key)
{
  struct MdSyncCursor next = *c;

  ircd_strncpy(next.key, key, sizeof(next.key));
  if (next.pages < MDSYNC_PAGE_BUDGET) {
    if (st->eob_more_count >= MD_PULL_MAX_ACCOUNTS)
      return;   /* unreachable: a batch opens at most that many, and a
                 * continuation, taken from the front, puts one back */
    st->eob_more[st->eob_more_count++] = next;
    return;
  }

  if (st->eob_deferred_count >= st->eob_deferred_cap) {
    unsigned int cap = st->eob_deferred_cap ? st->eob_deferred_cap * 2 : 8;
    struct MdSyncCursor *grown =
      (struct MdSyncCursor *)MyMalloc(cap * sizeof(*grown));

    if (!grown)
      return;
    if (st->eob_deferred_count)
      memcpy(grown, st->eob_deferred,
             st->eob_deferred_count * sizeof(*grown));
    MyFree(st->eob_deferred);
    st->eob_deferred = grown;
    st->eob_deferred_cap = cap;
  }
  st->eob_deferred[st->eob_deferred_count++] = next;
  st->eob_deferrals++;
  log_write(LS_SYSTEM, L_INFO, 0,
            "metadata sync with %C: account %s spent its turn of %d pages "
            "at %s - it goes on from there once every other account of "
            "the sweep is asked", link, next.account, MDSYNC_PAGE_BUDGET,
            next.key);
}

void mdsync_on_pull_more(struct Client *link, unsigned long seq,
                         const char *account, const char *key)
{
  struct MdSyncLink *st;
  char folded[ACCOUNTLEN + 1];

  if (!link || !account || !key || !IsIRCv3Aware(link))
    return;
  st = cli_serv(link) ? cli_serv(link)->mdsync : NULL;

  if (!md_pull_account_wire_ok(account) || !md_wire_key_valid(key)
      || strlen(key) >= MDSYNC_CURSOR_LEN) {
    mdsync_more_drop(link, st, seq, account, key, "malformed");
    return;
  }
  mdsync_pull_key(folded, account);

  /* The end-of-burst sweep: only for the request in flight, and only for
   * an account it asked -- once. */
  if (seq) {
    unsigned int i;

    if (!st || !st->eob_outstanding_seq || seq != st->eob_outstanding_seq) {
      mdsync_more_drop(link, st, seq, account, key, "not the request in "
                       "flight");
      return;
    }
    if (st->eob_asked_cont) {
      if (strcmp(folded, st->eob_cont.account)) {
        mdsync_more_drop(link, st, seq, account, key, "not the account "
                         "asked");
        return;
      }
      if (!mdsync_more_moves(&st->eob_cont, key)) {
        mdsync_more_drop(link, st, seq, account, key, "the key did not "
                         "move on");
        return;
      }
      st->eob_asked_cont = 0;
      mdsync_eob_more(link, st, &st->eob_cont, key);
      return;
    }
    for (i = 0; i < MD_PULL_MAX_ACCOUNTS; i++)
      if (st->eob_asked[i][0] && !strcmp(st->eob_asked[i], folded))
        break;
    if (i == MD_PULL_MAX_ACCOUNTS) {
      mdsync_more_drop(link, st, seq, account, key, "not an account asked, "
                       "or named twice");
      return;
    }
    {
      struct MdSyncCursor first;

      memset(&first, 0, sizeof(first));
      ircd_strncpy(first.account, folded, sizeof(first.account));
      first.pages = 1;   /* the answer to its fingerprint */
      st->eob_asked[i][0] = '\0';
      log_write(LS_SYSTEM, L_INFO, 0,
                "metadata sync with %C: account %s differs - paging it",
                link, first.account);
      mdsync_eob_more(link, st, &first, key);
    }
    return;
  }

  /* Sequence 0, an attach pull or a pull back: its answer carries no
   * request identity, so the ring of what this server asked says whether
   * the mark answers a live ask of its own. */
  {
    struct MdSyncCursor *c;
    int r = -1;

    c = st ? mdsync_attach_find(st, folded, &r) : NULL;
    if (!c || CurrentTime - st->attach_ask[r].at >= MDSYNC_PULL_DEADLINE) {
      mdsync_more_drop(link, st, seq, account, key, "not asked");
      return;
    }
    if (st->attach_ask[r].deferred) {
      mdsync_more_drop(link, st, seq, account, key, "its paging is "
                       "deferred");
      return;
    }
    if (!mdsync_more_moves(c, key)) {
      mdsync_more_drop(link, st, seq, account, key, "the key did not move "
                       "on");
      return;
    }
    if (!c->key[0])
      log_write(LS_SYSTEM, L_INFO, 0,
                "metadata sync with %C: account %s differs - paging it",
                link, c->account);
    ircd_strncpy(c->key, key, sizeof(c->key));
    if (c->pages >= MDSYNC_PAGE_BUDGET) {
      /* Deferred, not ended: the account's next sequence-0 ask of this
       * link goes on from here (mdsync_ask_one()). */
      st->attach_ask[r].deferred = 1;
      log_write(LS_SYSTEM, L_INFO, 0,
                "metadata sync with %C: account %s spent its turn of %d "
                "pages at %s - it goes on from there at its next pull",
                link, c->account, MDSYNC_PAGE_BUDGET, c->key);
      return;
    }
    c->pages++;
    st->attach_ask[r].at = CurrentTime;
    mdsync_send_cont(link, 0, c);
  }
}

/** Every end-of-burst re-pull request past its deadline (M6), run by a
 * periodic timer once any sweep has started.  A link that has sent any
 * "MD ." (eob_heard: an answer to this sweep, a late or stale one, or
 * the close of an attach pull) is sent the next batch: one pull it did
 * not answer (refused, or lost), the first included, does not stall the
 * rest.  The batch passed over is not asked again by this sweep; a late
 * answer still brings its rows, and otherwise its accounts wait for a
 * later pull (an attach, the link's next end of burst, a write).  One
 * that has sent none may not be taking part (a pre-W4 peer, which
 * answers no pull) or may only be slow, and nothing here can tell which:
 * its sweep waits, sending nothing more and keeping its queue, until an
 * "MD ." comes from it (mdsync_on_pull_end takes the sweep on from
 * where it stood) or the link goes (mdsync_link_free frees the queue,
 * at most 4096 entries of 17 bytes).  No duration ends that wait: a
 * guess at how slow a linked peer may be cost the rest of the sweep
 * when it was wrong.  The wait is said once per sweep, in the log and
 * to opers on SNO_NETWORK -- eob_waiting is that "said" mark, and a
 * link once heard from never waits again -- its end is said once the
 * same way (mdsync_on_pull_end), and each request passed over is
 * logged.  Timed by CurrentTime, the wall clock, as every ircd timer
 * is: a step of the clock moves a deadline with it. */
static void mdsync_sweep_check(void)
{
  struct DLink *lp;

  for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
    struct Client *link = lp->value.cptr;
    struct MdSyncLink *st = cli_serv(link) ? cli_serv(link)->mdsync : NULL;

    if (!st || !st->eob_deadline || CurrentTime < st->eob_deadline)
      continue;
    if (!st->eob_heard) {
      if (!st->eob_waiting) {
        st->eob_waiting = 1;
        log_write(LS_SYSTEM, L_WARNING, 0,
                  "metadata sync with %C: no answer to its first request in "
                  "%d s - the sweep of %u accounts waits for it",
                  link, MDSYNC_PULL_DEADLINE, st->eob_queue_count);
        sendto_opmask_butone(0, SNO_NETWORK,
                             "Metadata sync with %C: no answer to its first "
                             "request in %d s; the sweep of %u accounts "
                             "waits for it",
                             link, MDSYNC_PULL_DEADLINE, st->eob_queue_count);
      }
      continue;
    }
    st->eob_unanswered++;
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata sync with %C: request %u unanswered in %d s - "
              "passed over", link, st->eob_requests_sent,
              MDSYNC_PULL_DEADLINE);
    st->eob_outstanding_seq = 0;
    mdsync_eob_send_next(link, st);
  }
}

static void mdsync_sweep_timer_cb(struct Event *ev)
{
  if (ev_type(ev) == ET_EXPIRE)
    mdsync_sweep_check();
}

/** Start the deadline check's periodic timer, once: it runs for the life
 * of the process, every MDSYNC_PULL_DEADLINE / 4 seconds, and finds
 * nothing to do while no sweep is out. */
static void mdsync_sweep_timer_arm(void)
{
  static struct Timer timer;
  static int armed;

  if (armed)
    return;
  armed = 1;
  timer_add(timer_init(&timer), mdsync_sweep_timer_cb, NULL, TT_PERIODIC,
            MDSYNC_PULL_DEADLINE / 4);
}

/* ------------------------------------------------------------------ */
/* M4: a CLEAR's floor travels                                         */
/* ------------------------------------------------------------------ */

/** The targets whose last sweep failed, a ring (M4 fix round): the next
 * copy of the floor that reaches this server (a relay, a pull answer's)
 * sweeps them again, though it raises nothing.  "<sigil><target>",
 * casefolded; "" = free. */
#define MDSYNC_SWEEP_RETRY_RING 64
static char mdsync_sweep_failed[MDSYNC_SWEEP_RETRY_RING][CHANNELLEN + 2];
static unsigned int mdsync_sweep_failed_next;

/** Note (@a fail 1) that @a target's sweep failed, or ask (@a fail 0)
 * whether it did, taking it off the ring: 1 when it was on it. */
static int mdsync_sweep_retry(char sigil, const char *target, int fail)
{
  char key[CHANNELLEN + 2];
  size_t len = strlen(target);
  unsigned int i;

  if (len > CHANNELLEN)
    len = CHANNELLEN;
  key[0] = sigil;
  db_casefold_bytes(key + 1, target, len);
  key[len + 1] = '\0';
  for (i = 0; i < MDSYNC_SWEEP_RETRY_RING; i++)
    if (!strcmp(mdsync_sweep_failed[i], key)) {
      if (!fail)
        mdsync_sweep_failed[i][0] = '\0';
      return 1;
    }
  if (fail) {
    ircd_strncpy(mdsync_sweep_failed[mdsync_sweep_failed_next++
                                     % MDSYNC_SWEEP_RETRY_RING],
                 key, sizeof(key));
  }
  return 0;
}

/** The floor row: a tombstone of MD_KEY_CLEAR_FLOOR at @a st. */
static struct md_version mdsync_floor_row(const struct md_stamp *st)
{
  struct md_version t;

  memset(&t, 0, sizeof(t));
  t.st = *st;
  t.tombstone = 1;
  return t;
}

/** A floor row on the wire.  A channel's carries the creation TS of the
 * incarnation it was raised in, after the flags: a server whose channel
 * of that name has another TS drops it (mdsync_floor_receive()). */
static void mdsync_floor_emit(struct Client *src, struct Client *one,
                              struct Client *butone, char sigil,
                              const char *target, const struct md_stamp *st,
                              time_t ts)
{
  char stamp_text[MD_STAMP_BUFSIZE];
  char ts_text[24];

  if (one && !IsIRCv3Aware(one))
    return;
  if (md_stamp_format(stamp_text, sizeof(stamp_text), st) < 0)
    return;
  snprintf(ts_text, sizeof(ts_text), "%lu", (unsigned long)ts);
  mdsync_send_line(src, one, butone, sigil, target, stamp_text,
                   MD_KEY_CLEAR_FLOOR, "D", sigil == '%' ? ts_text : NULL);
}

void mdsync_floor_send(struct Client *one, char sigil, const char *target,
                       const struct md_stamp *st)
{
  struct Channel *chptr = NULL;

  if (!target || !st || !feature_bool(FEAT_METADATA_SEND_CLEAR_FLOOR))
    return;
  if (!metadata_floor_alive(st))
    return;   /* past its life here: it would only be purged again */
  if (sigil == '%' && (target[0] == '&' || !(chptr = FindChannel(target))))
    return;   /* a local channel's: its namesakes elsewhere are others */
  mdsync_floor_emit(&me, one, NULL, sigil, target, st,
                    chptr ? chptr->creationtime : 0);
}

/** Fold a floor taken from the wire into this server's clock, as a taken
 * row's stamp is (metadata_account_merge()) and by the same capped adopt
 * (metadata_clock_adopt()): every write made here after it arrived is
 * stamped past it, so the tombstones the floor makes on other servers
 * never beat it.  The receiver has already refused a floor more than one
 * forward bound ahead (md_floor_from_future()), which is all the clock
 * adopts, so a floor taken is never left ahead of the clock -- but for
 * one within a day of the top of the stamp range, which only the bound 0
 * lets in, and which a row's stamp does not move the clock to either. */
static void mdsync_floor_clock(const struct md_stamp *st)
{
  metadata_clock_adopt(st);
}

int mdsync_floor_receive(struct Client *cptr, struct Client *sptr,
                         char sigil, const char *target,
                         const struct md_stamp *st, time_t ts)
{
  struct Channel *chptr = NULL;
  struct md_stamp ours;
  int raised, have;

  if (!cptr || !sptr || !target || !st)
    return 0;
  if (sigil == '%' && target[0] == '&')
    return 0;   /* a local channel's never crosses a link: not ours */
  if (!metadata_floor_alive(st))
    return 0;   /* past its life here: neither kept nor sent on */
  /* raised: 1 raised here, 0 one as high already here, -1 not kept here
   * (no store, no such channel, the store refused it): relayed all the
   * same, and nothing swept, for nothing here was judged by it. */
  if (sigil == '=') {
    raised = metadata_lmdb_is_available()
             ? metadata_account_floor_raise(target, st) : -1;
  } else {
    chptr = FindChannel(target);
    if (chptr && chptr->creationtime != ts)
      return 0;   /* another incarnation's: it covers nothing here */
    raised = chptr ? metadata_channel_floor_raise(chptr, st) : -1;
  }
  if (!raised) {
    /* Already here: a floor at least as high, so this one was relayed --
     * unless ours is higher and was never sent (a CLEAR made here before
     * METADATA_SEND_CLEAR_FLOOR was on): ours goes on instead, to every
     * link, the sender's included, for it covers this one (M4 fix
     * round).  A channel's goes with this incarnation's TS, which the
     * one that came in carried too.  An equal one stops.  A sweep that
     * failed is tried again (mdsync_sweep_retry()). */
    have = chptr ? metadata_channel_floor_get(chptr, &ours)
                 : metadata_account_floor_get(target, &ours);
    if (have && md_stamp_cmp(&ours, st) > 0 && metadata_floor_alive(&ours))
      mdsync_floor_emit(&me, NULL, NULL, sigil, target, &ours, ts);
    if (mdsync_sweep_retry(sigil, target, 0))
      mdsync_floor_sweep(sigil, target);
    return 0;
  }
  mdsync_floor_clock(st);
  mdsync_floor_emit(sptr, NULL, cptr, sigil, target, st, ts);
  if (raised == 1)
    mdsync_floor_sweep(sigil, target);
  return 1;
}

/** A live clearable key the floor converts, collected before any of them
 * is converted (a conversion changes what is walked). */
struct mdsync_sweep_key {
  struct mdsync_sweep_key *next;
  int vis;
  char key[1];   /* allocated to fit */
};

struct mdsync_sweep_ctx {
  const char *account;
  struct Channel *chptr;
  struct mdsync_sweep_key *keys;
  int failed;   /**< a key was not collected or not converted */
};

static int mdsync_sweep_cb(const char *key, const struct md_version *v,
                           void *arg)
{
  struct mdsync_sweep_ctx *c = arg;
  struct mdsync_sweep_key *k;
  struct md_stamp floor;

  /* The live rows come first (metadata_account_foreach_version's first
   * pass); its tombstones, any number of them, convert nothing: the walk
   * stops at the first (M4 fix round). */
  if (v->tombstone)
    return 1;
  if (c->chptr ? !metadata_channel_floor_converts(c->chptr, key, v, &floor)
               : !metadata_floor_converts(c->account, key, v, &floor))
    return 0;
  k = (struct mdsync_sweep_key *)MyMalloc(sizeof(*k) + strlen(key));
  if (!k) {
    c->failed = 1;
    return 0;
  }
  strcpy(k->key, key);
  k->vis = v->vis;
  k->next = c->keys;
  c->keys = k;
  return 0;
}

void mdsync_floor_sweep(char sigil, const char *target)
{
  struct mdsync_sweep_ctx c;
  struct mdsync_sweep_key *k, *next;
  struct md_stamp floor;

  memset(&c, 0, sizeof(c));
  c.account = target;
  if (sigil == '%') {
    if (!(c.chptr = FindChannel(target)))
      return;
    metadata_channel_foreach_version(c.chptr, mdsync_sweep_cb, &c);
  } else if (metadata_account_foreach_version(target, mdsync_sweep_cb, &c) < 0)
    c.failed = 1;

  for (k = c.keys; k; k = next) {
    struct md_version t;
    int rc, old_vis = k->vis;

    next = k->next;
    if (c.chptr ? metadata_channel_floor_get(c.chptr, &floor)
                  || metadata_account_floor_get(target, &floor)
                : metadata_account_floor_get(target, &floor)) {
      t = mdsync_floor_row(&floor);
      t.vis = k->vis;
      if (c.chptr) {
        rc = metadata_channel_merge(c.chptr, k->key, &t, &old_vis);
        if (rc == 1) {
          metadata_notify_subscribers(c.chptr->chname, k->key, NULL, old_vis);
          /* To every link, the floor's too: a server on that side that
           * held no version of the key holds nothing still. */
          metadata_emit_channel_versioned(&me, NULL, NULL, target, k->key,
                                          &t);
        }
      } else {
        rc = metadata_account_merge(target, k->key, &t);
        if (rc == 1 || rc == 2)
          metadata_account_apply_memory_ex(target, k->key, NULL, k->vis,
                                           NULL, NULL, rc == 1);
        if (rc == 1)
          metadata_emit_versioned(&me, NULL, NULL, target, k->key, &t);
      }
      if (rc < 0)
        c.failed = 1;
    }
    MyFree(k);
  }
  if (c.failed) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: the CLEAR floor's sweep of %c%s did not finish; "
              "tried again when the floor next arrives", sigil, target);
    (void)mdsync_sweep_retry(sigil, target, 1);
  }
}

/* ------------------------------------------------------------------ */
/* M9: servers reached only through a stock server                     */
/* ------------------------------------------------------------------ */

/** How many servers the notice of mdsync_legacy_path_notice() names
 * (last in it, so a line cut at its length loses names, not the advice).
 * The log names every one. */
#define MDSYNC_LEGACY_NAMED 5
/** How many names are remembered as told since boot.  Past it a server
 * whose name finds no room is still told, at every end of burst that
 * brings it: louder, never silent. */
#define MDSYNC_LEGACY_TOLD_MAX 256
/** Bytes of names in one log line; a longer list goes on more lines. */
#define MDSYNC_LEGACY_LOG_CHUNK 400

/** The servers already told of since boot: each name once, with the
 * link time it was last told at.  That is the server's own link time
 * (cli_serv()->timestamp, the fourth field of its SERVER line): new each
 * time the server itself links, after a restart or not, the same for as
 * long as that link stands, and passed on unchanged by every server, a
 * stock one too.  So a server that linked again is told once more -- one
 * converted to this build in place among them, which is the case the
 * notice is for, and a legacy server that only relinked, which cannot be
 * told from it -- while the servers behind a hub that links again are
 * not.  The start time of a SERVER line cannot do this: no server keeps
 * it and each relays 0 in its place for a server behind it. */
static struct mdsync_legacy_told {
  char name[HOSTLEN + 1];
  time_t link;
} mdsync_legacy_told[MDSYNC_LEGACY_TOLD_MAX];
static unsigned int mdsync_legacy_n_told;

static struct mdsync_legacy_told *mdsync_legacy_find(const char *name)
{
  unsigned int i;

  for (i = 0; i < mdsync_legacy_n_told; i++)
    if (!ircd_strcmp(mdsync_legacy_told[i].name, name))
      return &mdsync_legacy_told[i];
  return NULL;
}

/** Whether @a s was told of at the link it has now. */
static int mdsync_legacy_was_told(struct Client *s)
{
  const struct mdsync_legacy_told *e = mdsync_legacy_find(cli_name(s));

  return e && e->link == cli_serv(s)->timestamp;
}

/** @a s is told of at the link it has now.  A name already remembered
 * keeps its entry, with or without room for new names, so the table is
 * bounded by names, not by links; a new name with no room left is not
 * remembered. */
static void mdsync_legacy_remember(struct Client *s)
{
  struct mdsync_legacy_told *e = mdsync_legacy_find(cli_name(s));

  if (!e) {
    if (mdsync_legacy_n_told >= MDSYNC_LEGACY_TOLD_MAX)
      return;
    e = &mdsync_legacy_told[mdsync_legacy_n_told++];
    ircd_strncpy(e->name, cli_name(s), sizeof(e->name));
  }
  e->link = cli_serv(s)->timestamp;
}

struct mdsync_legacy_walk {
  int logging;               /**< second pass: log and remember */
  unsigned int n;            /**< servers behind a stock one, not yet told */
  char names[MDSYNC_LEGACY_NAMED * (2 * HOSTLEN + 10)];
  char log[MDSYNC_LEGACY_LOG_CHUNK + 2 * HOSTLEN + 10];
};

static void mdsync_legacy_log_flush(struct mdsync_legacy_walk *w)
{
  if (w->log[0])
    log_write(LS_SYSTEM, L_WARNING, 0,
              "IRCv3 sync: reached only through a stock server: %s",
              w->log);
  w->log[0] = '\0';
}

/** Visit @a s and the servers behind it, @a via being the stock server
 * nearest us on the path to @a s (NULL: none so far).  The first pass
 * counts the servers behind a stock one that were not told of at the
 * link they have now and names the first few for the notice; the second
 * logs every one of them and remembers it. */
static void mdsync_legacy_walk(struct Client *s, struct Client *via,
                               struct mdsync_legacy_walk *w)
{
  struct DLink *lp;

  if (via && !IsService(s) && !mdsync_legacy_was_told(s)) {
    if (w->logging) {
      size_t len = strlen(w->log);

      if (len > MDSYNC_LEGACY_LOG_CHUNK) {
        mdsync_legacy_log_flush(w);
        len = 0;
      }
      ircd_snprintf(0, w->log + len, sizeof(w->log) - len, "%s%s (via %s)",
                    len ? ", " : "", cli_name(s), cli_name(via));
      mdsync_legacy_remember(s);
    } else {
      if (w->n < MDSYNC_LEGACY_NAMED) {
        size_t len = strlen(w->names);

        ircd_snprintf(0, w->names + len, sizeof(w->names) - len,
                      "%s%s (via %s)", len ? ", " : "", cli_name(s),
                      cli_name(via));
      }
      w->n++;
    }
  }
  if (!via && !IsIRCv3Aware(s))
    via = s;
  for (lp = cli_serv(s)->down; lp; lp = lp->next)
    mdsync_legacy_walk(lp->value.cptr, via, w);
}

void mdsync_legacy_path_notice(struct Client *sptr)
{
  struct mdsync_legacy_walk w;
  struct Client *via = NULL;
  struct Client *up;

  if (!sptr || !IsServer(sptr) || !cli_serv(sptr))
    return;
  /* A relayed end of burst: the servers it brings are behind the stock
   * server nearest us on the path to it, if there is one. */
  for (up = cli_serv(sptr)->up; up && !IsMe(up) && cli_serv(up);
       up = cli_serv(up)->up)
    if (!IsIRCv3Aware(up))
      via = up;
  memset(&w, 0, sizeof(w));
  mdsync_legacy_walk(sptr, via, &w);
  if (!w.n)
    return;
  sendto_opmask_butone(0, SNO_NETWORK,
                       "IRCv3 sync: %u server%s newly reach%s this one "
                       "only through a stock server. A stock one needs "
                       "nothing; a fork one gets no metadata, read "
                       "markers, presence or history store ads from here "
                       "until it links through fork servers: %s%s",
                       w.n, w.n == 1 ? "" : "s", w.n == 1 ? "es" : "",
                       w.names, w.n > MDSYNC_LEGACY_NAMED ? ", ..." : "");
  log_write(LS_SYSTEM, L_WARNING, 0,
            "IRCv3 sync: %u server(s) newly reach this one only through "
            "a stock server; a fork one gets no metadata, read markers, "
            "presence or history store ads from here", w.n);
  w.logging = 1;
  mdsync_legacy_walk(sptr, via, &w);
  mdsync_legacy_log_flush(&w);
}
