/*
 * IRC - Internet Relay Chat, ircd/m_batch.c
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
 *
 * See file AUTHORS in IRC package for additional names of
 * the programmers.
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
/*
 * ms_batch - server message handler for S2S BATCH coordination
 *
 * Handles BATCH commands from other servers for coordinating
 * netjoin/netsplit batches across the network.
 *
 * P10 Format:
 *   [SERVER_NUMERIC] BT +batchid type [params]   - Start batch
 *   [SERVER_NUMERIC] BT -batchid                  - End batch
 *
 * Batch Types:
 *   netjoin  - Server reconnecting, users rejoining channels
 *   netsplit - Server disconnecting, users quitting
 *
 * IRCv3 batch specification: https://ircv3.net/specs/extensions/batch
 */
#include "config.h"

#include "capab.h"
#include "channel.h"
#include "chathistory_ephemeral.h"
#include "client.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "metadata.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "s_auth.h"
#include "s_bsd.h"
#include "fakelag.h"
#include "send.h"
#include "s_misc.h"
#include "s_user.h"
#include "ircd_relay.h"
#include "ml_split.h"
#include "msgq.h"
#include "class.h"
#include "bouncer_session.h"
#include "bouncer_wire.h"
#include "m_batch.h"
#include "history.h"
#include "history_trim_codec.h"
#include "ml_content.h"
#include "ml_fallback.h"
#include "ml_route.h"
#include "paste_listener.h"
#include "persistence_profile.h"
#include "webpush.h"
#include "webpush_store.h"

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <string.h>
#include <sys/time.h>

static void format_time_tag(char *buf, size_t buflen);   /* defined below */

/** Format an epoch-millisecond time as a server-time tag value
 * (YYYY-MM-DDThh:mm:ss.sssZ) -- the batch's one event time, not "now". */
static void ms_to_time_tag(char *buf, size_t buflen, uint64_t ms)
{
  char unix_ts[32];
  history_format_ms(unix_ts, sizeof(unix_ts), ms);
  if (history_unix_to_iso(unix_ts, buf, buflen) != 0)
    format_time_tag(buf, buflen);   /* unreachable in practice: keep a valid tag */
}

/*
 * generate_paste_url - Generate a paste secret and URL for multiline fallback.
 *
 * The actual content storage happens atomically in history_store_multiline().
 * This function just generates the secret and returns the URL.
 *
 * Parameters:
 *   msgid      - base msgid for the batch
 *   secret_out - buffer to receive the generated secret
 *   secret_size - size of secret_out buffer
 *
 * Returns: paste URL string (static buffer, do not free) or NULL if unavailable
 */
static const char *generate_paste_url(const char *msgid,
                                       char *secret_out, size_t secret_size)
{
  char paste_id[PASTE_ID_MAX];

  if (!paste_listener_active())
    return NULL;

  paste_generate_secret(secret_out, secret_size);
  ircd_snprintf(0, paste_id, sizeof(paste_id), "%s-%s", msgid, secret_out);
  return paste_url(paste_id);
}

/*
 * format_batch_open_tags - Build tag prefix for multiline BATCH opener.
 *
 * Per IRCv3 multiline spec, the BATCH + opener carries server tags (time, msgid,
 * account) and client-only tags. This function builds the "@tags " prefix.
 *
 * Parameters:
 *   buf       - output buffer
 *   buflen    - size of output buffer
 *   to        - recipient client (for capability checks)
 *   from      - sender client (for account tag)
 *   timebuf   - ISO 8601 timestamp string
 *   msgid     - message ID string
 *   label     - label string (NULL or empty to skip)
 *   ctags     - client-only tags (NULL or empty to skip)
 *
 * Returns: length written, or 0 if no tags (no @ prefix needed)
 */
static int batch_open_tags(char *buf, size_t buflen,
                           struct Client *to, struct Client *from,
                           const char *timebuf, const char *msgid,
                           const char *label, const char *ctags, int nest)
{
  size_t pos = 0;
  int use_tags = CapOwnHas(to, CAP_MSGTAGS);
  int has_label = (label && *label && LabeledResponseInUse(to));
  int has_ctags = (ctags && *ctags && use_tags);
  int has_account = (use_tags && from && IsUser(from) && IsAccount(from)
                     && CapOwnHas(to, CAP_ACCOUNTTAG));
  /* A batch opened inside another open on @a to's answer (the echo inside
   * the labeled-response batch of the multiline batch's answer) is nested
   * in it: its BATCH + line carries @batch=<that batch> (send.c's
   * nesting model).  Only the sender's own connection has one open here. */
  const char *parent = (nest && MyConnect(to) && CapOwnHas(to, CAP_BATCH))
                       ? cli_batch_id(to) : "";

  if (!use_tags && !has_label && !parent[0])
    return 0;

  buf[0] = '\0';
  str_appendf(buf, buflen, &pos, "@");
  if (parent[0])
    str_appendf(buf, buflen, &pos, "batch=%s", parent);
  if (has_label) {
    if (pos > 1) str_appendf(buf, buflen, &pos, ";");
    str_appendf(buf, buflen, &pos, "label=%s", label);
  }
  if (use_tags && timebuf && *timebuf) {
    if (pos > 1) str_appendf(buf, buflen, &pos, ";");
    str_appendf(buf, buflen, &pos, "time=%s", timebuf);
  }
  if (use_tags && msgid && *msgid) {
    if (pos > 1) str_appendf(buf, buflen, &pos, ";");
    str_appendf(buf, buflen, &pos, "msgid=%s", msgid);
  }
  if (has_account) {
    if (pos > 1) str_appendf(buf, buflen, &pos, ";");
    str_appendf(buf, buflen, &pos, "account=%s", cli_user(from)->account);
  }
  if (has_ctags) {
    if (pos > 1) str_appendf(buf, buflen, &pos, ";");
    str_appendf(buf, buflen, &pos, "%s", ctags);
  }
  str_appendf(buf, buflen, &pos, " ");
  return (int)pos;
}

static int format_batch_open_tags(char *buf, size_t buflen,
                                  struct Client *to, struct Client *from,
                                  const char *timebuf, const char *msgid,
                                  const char *label, const char *ctags)
{
  return batch_open_tags(buf, buflen, to, from, timebuf, msgid, label, ctags, 1);
}

/** The BATCH + opener tags of a multiline batch DELIVERED to \a to, a
 * line that answers none of its commands (a session echo another server
 * sent as BX M, #229): time, msgid, account and the sender's client-only
 * tags on \a to's own caps, as the local echo's opener carries them, and
 * never nested in a batch \a to has open or labeled.
 * @param[in] time_ms The batch's time (epoch ms); 0 = now.
 * @return Bytes written ("@... "), or 0 for no tags. */
int format_batch_open_tags_delivered(char *buf, size_t buflen,
                                     struct Client *to, struct Client *from,
                                     uint64_t time_ms, const char *msgid,
                                     const char *ctags)
{
  char timebuf[32];

  if (time_ms)
    ms_to_time_tag(timebuf, sizeof(timebuf), time_ms);
  else
    format_time_tag(timebuf, sizeof(timebuf));
  return batch_open_tags(buf, buflen, to, from, timebuf, msgid, NULL, ctags, 0);
}

/* Forward declarations: deliver_multiline_dm_to_one calls helpers
 * defined later in the file.  send_multiline_fallback is non-static so
 * bouncer_session.c can reuse it from the BX M (multiline echo)
 * handler — exposed via include/m_batch.h. */
extern void send_multiline_fallback(struct Client *sptr, struct Client *to,
                                     struct Client *acptr, const char *msgid,
                                     struct SLink *messages, int total_lines,
                                     int is_channel, struct Channel *chptr,
                                     const char *paste_url_str,
                                     const char *client_tags, int is_notice,
                                     uint64_t time_ms);
static const char *get_displayed_host(struct Client *sptr);
static void emit_bxm_to_remote_member(struct Client *member,
                                       const char *member_numeric,
                                       struct Client *sender_primary,
                                       struct Client *acptr,
                                       struct Connection *con,
                                       int is_notice,
                                       const char *batch_base_msgid,
                                       uint64_t batch_time_ms,
                                       const char *batch_paste_url,
                                       int member_index);

/*
 * deliver_multiline_dm_to_one - Send a multiline DM batch to a single
 * local target, choosing between proper draft/multiline BATCH wrapping
 * and legacy fallback based on the target's negotiated capabilities.
 *
 * Used for the original recipient, recipient's aliases (forward), the
 * sender's session members (echo), and the sender themselves (echo).
 * The wire_target controls what appears in %C/the inner PRIVMSG target:
 *
 *   - Primary delivery / forward to recipient's alias: route_to == wire_target
 *     (the alias sees themselves as the target).
 *   - Echo to sender or sender's session members: route_to is the recipient
 *     of the echo, wire_target is the original DM recipient (so the alias's
 *     client routes the lines into the conversation window).
 *
 * Remote targets (!MyConnect) are not handled here; callers are responsible
 * for cross-server delivery via S2S relay or BX E.
 *
 * preserve_label: include the sender's @label tag on the BATCH opener.
 * Only the sender's own echo passes 1; everything else passes 0.
 *
 * Returns 1 if the legacy fallback path (preview + truncation NOTICE or
 * +M expansion) was taken, 0 if the proper BATCH wrapper was used or
 * the target was skipped (remote / NULL).  Callers use the return to
 * accumulate fallback_count for the sender's WARN notification.
 */
static int deliver_multiline_dm_to_one(struct Client *sptr,
                                        struct Client *route_to,
                                        struct Client *wire_target,
                                        const char *batch_base_msgid,
                                        const char *batch_timebuf,
                                        const char *batch_paste_url,
                                        int is_notice, const char *cmd_str,
                                        int preserve_label)
{
  struct Connection *con = cli_connect(sptr);
  struct SLink *lp;

  if (!route_to || !wire_target || !MyConnect(route_to))
    return 0;

  if (MultilineInUse(route_to)) {
    /* Proper draft/multiline BATCH wrapper preserves concat semantics. */
    char batchid[BATCH_REF_SIZE];
    /* The echo to the sender is the answer's: the label it carries is the
     * answer's own (armed from the batch's), and only when it is the one
     * line of the answer -- inside the answer's labeled-response batch it
     * carries that batch instead (format_batch_open_tags). */
    const char *label = (preserve_label && !cli_labeled_batch(route_to)
                         && cli_label(route_to)[0] && !cli_label_responded(route_to))
                        ? cli_label(route_to) : NULL;

    batch_ref_make(batchid, sizeof(batchid), cli_yxx(cli_user(sptr)->server),
                  cli_yxx(sptr), con_batch_seq(cli_connect(route_to))++);

    {
      char tagbuf[512];
      int taglen = format_batch_open_tags(tagbuf, sizeof(tagbuf), route_to, sptr,
                     batch_timebuf, batch_base_msgid,
                     (label && label[0]) ? label : NULL,
                     con_ml_client_tags(con));
      if (label && label[0])
        cli_label_responded(route_to) = 1;   /* the echo answers the label */
      /* Per IRCv3 multiline spec, the BATCH +id opener uses the user
       * as source, not the server — clients use the wrapper's source
       * to route the batch to the correct conversation window. */
      if (taglen)
        sendrawto_one(route_to, "%s:%s!%s@%s BATCH +%s draft/multiline %s",
                      tagbuf, cli_name(sptr), cli_user(sptr)->username,
                      get_displayed_host(sptr),
                      batchid, cli_name(wire_target));
      else
        sendcmdto_one(sptr, CMD_BATCH_CMD, route_to, "+%s draft/multiline %s",
                      batchid, cli_name(wire_target));
    }

    for (lp = con_ml_messages(con); lp; lp = lp->next) {
      int concat = lp->value.cp[0];
      char *text = lp->value.cp + 1;
      if (concat) {
        sendrawto_one(route_to,
                      "@batch=%s;draft/multiline-concat :%s!%s@%s %s %s :%s",
                      batchid, cli_name(sptr), cli_user(sptr)->username,
                      get_displayed_host(sptr), cmd_str,
                      cli_name(wire_target), text);
      } else {
        sendrawto_one(route_to,
                      "@batch=%s :%s!%s@%s %s %s :%s",
                      batchid, cli_name(sptr), cli_user(sptr)->username,
                      get_displayed_host(sptr), cmd_str,
                      cli_name(wire_target), text);
      }
    }

    sendcmdto_one(sptr, CMD_BATCH_CMD, route_to, "-%s", batchid);
    return 0;
  } else if (HasFlag(route_to, FLAG_MULTILINE_EXPAND)) {
    /* +M opt-in: expand without truncation. */
    for (lp = con_ml_messages(con); lp; lp = lp->next) {
      char *text = lp->value.cp + 1;
      if (is_notice)
        sendcmdto_one(sptr, CMD_NOTICE, route_to, "%C :%s", wire_target, text);
      else
        sendcmdto_one(sptr, CMD_PRIVATE, route_to, "%C :%s", wire_target, text);
    }
    return 1;
  } else {
    /* Legacy fallback: preview + truncation NOTICE.
     * send_multiline_fallback already takes route_to (delivery) and
     * acptr (wire %C target) separately. */
    send_multiline_fallback(sptr, route_to, wire_target, batch_base_msgid,
                             con_ml_messages(con), con_ml_msg_count(con),
                             0, NULL, batch_paste_url,
                             con_ml_client_tags(con), is_notice, 0);
    return 1;
  }
}

/*
 * emit_bxm_to_remote_member - Send a multiline DM batch to a remote
 * bouncer-session member as a BX M (multiline alias echo) batch.
 *
 * Wire target on the inner messages is acptr (original PM target), so
 * the receiving alias's IRC client routes the conversation into the
 * correct query window.  Routing target on every BX M line is
 * member_numeric (the receiving alias).  Receiving server's BX M
 * handler (bouncer_session.c::bounce_alias_multiline_echo) buffers
 * by (link, batch_id) and on '-' end either reconstructs a
 * draft/multiline BATCH wrapper for the alias or falls back to
 * send_multiline_fallback if the alias lacks the cap.
 *
 * Caller is responsible for verifying:
 *   - !MyConnect(member)            (remote)
 *   - IsMultiline(cli_from(member)) (alias's server speaks BX M;
 *                                    in our fork, IsMultiline implies
 *                                    BX M support)
 *   - member is a session member of sender_primary's session, not the
 *     sender themselves, and not acptr
 *
 * sender_primary is used as the BX M "from" per the bouncer-session
 * convention — session messages present canonically as primary
 * regardless of which alias actually sent them.
 *
 * member_index is the loop index of the alias within its session;
 * baked into the batch_id to keep concurrent emissions to different
 * aliases from colliding on the receiver's per-link batch table.
 *
 * The client-only tags and the batch's time ride the start line's tag
 * region toward a link that takes S2S tags (#229), whole up to 4094
 * bytes, outside the 510-byte body.  For receivers that do not read the
 * region the start line also carries them as its body "@<ctags>"
 * parameter, only when that is whole (bounce_bxm_body_ctags_sendable):
 * at most BX_M_BODY_CTAGS_MAX bytes and the line still fits, so the
 * text parameter is never cut off; otherwise such a receiver delivers
 * the batch untagged.
 */

static void emit_bxm_to_remote_member(struct Client *member,
                                       const char *member_numeric,
                                       struct Client *sender_primary,
                                       struct Client *acptr,
                                       struct Connection *con,
                                       int is_notice,
                                       const char *batch_base_msgid,
                                       uint64_t batch_time_ms,
                                       const char *batch_paste_url,
                                       int member_index)
{
  char bxm_batch_id[16];
  const char *ctags = con_ml_client_tags(con);
  const char *bx_tok = is_notice ? TOK_NOTICE : TOK_PRIVATE;
  struct SLink *lp;
  int first = 1;

  ircd_snprintf(0, bxm_batch_id, sizeof(bxm_batch_id), "%s%lu%d",
                cli_yxx(sender_primary), (unsigned long)CurrentTime,
                member_index);

  for (lp = con_ml_messages(con); lp; lp = lp->next) {
    int concat = lp->value.cp[0];
    const char *text = lp->value.cp + 1;
    if (*text == '\0')
      continue;
    if (first) {
      const char *msgid = (batch_base_msgid && *batch_base_msgid)
                          ? batch_base_msgid : "*";
      size_t clen = ctags ? strlen(ctags) : 0;
      /* Measured with the format the line is sent with (one literal, so
       * the two cannot drift): the body parameter goes out only when the
       * whole line, text included, fits untagged. */
      int body_ctags = bounce_bxm_body_ctags_sendable(clen,
             send_s2s_untagged_fits(&me, TOK_BOUNCER_TRANSFER,
                                    BXM_START_CTAGS_FMT,
                                    bxm_batch_id, member_numeric,
                                    NumNick(sender_primary), bx_tok,
                                    cli_name(acptr), msgid, ctags, text));
      if (body_ctags) {
        sendcmdto_one_region(&me, CMD_BOUNCER_TRANSFER, member,
                            batch_time_ms, msgid, ctags,
                            BXM_START_CTAGS_FMT,
                            bxm_batch_id, member_numeric,
                            NumNick(sender_primary), bx_tok,
                            cli_name(acptr), msgid, ctags, text);
      } else {
        sendcmdto_one_region(&me, CMD_BOUNCER_TRANSFER, member,
                            batch_time_ms, msgid, ctags,
                            "M +%s %s %s%s %s %s %s :%s",
                            bxm_batch_id, member_numeric,
                            NumNick(sender_primary), bx_tok,
                            cli_name(acptr), msgid, text);
      }
      first = 0;
    } else if (concat) {
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, member,
                    "M c%s %s :%s", bxm_batch_id, member_numeric, text);
    } else {
      sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, member,
                    "M %s %s :%s", bxm_batch_id, member_numeric, text);
    }
  }

  /* End of batch — paste_url empty if we don't have one. */
  sendcmdto_one(&me, CMD_BOUNCER_TRANSFER, member,
                "M -%s %s :%s", bxm_batch_id, member_numeric,
                batch_paste_url ? batch_paste_url : "");
}

/*
 * send_multiline_fallback - Send truncated multiline with paste URL
 *
 * Sends preview lines to legacy clients, with a paste URL for the full
 * message when the paste service is available.
 *
 * Uses configurable preview budget (FEAT_MULTILINE_LEGACY_MAX_LINES):
 * - ≤max_preview lines: send all, no notice
 * - >max_preview lines: send max_preview lines + paste URL notice
 *
 * Parameters:
 *   sptr          - sender client
 *   to            - routing target (delivery recipient).  For DM echo this
 *                   is sptr; for DM delivery this equals acptr.
 *   acptr         - DM wire target (used for %C in NOTICE/PRIVMSG format).
 *                   Pass NULL for channel cases.  When `to == sptr` (DM
 *                   echo) this MUST point to the actual recipient so the
 *                   wire reads ":sptr ... acptr ..." and the sender's
 *                   client routes the line to the correct query window.
 *   msgid         - base msgid for retrieval (carried only on the first
 *                   preview line per multiline spec)
 *   messages      - linked list of message lines
 *   total_lines   - total line count
 *   is_channel    - 1 if channel, 0 if DM
 *   chptr         - channel pointer (NULL for DMs)
 *   paste_url_str - pre-computed paste URL (NULL if unavailable)
 *
 * Truncation NOTICE source: &me for channels (system signal in the
 * channel buffer), sptr for DMs (so it routes to the conversation
 * window rather than status).  Truncation gets its own freshly-generated
 * msgid; sharing the batch msgid would conflate system signal with user
 * content for history/replay.
 */
void send_multiline_fallback(struct Client *sptr, struct Client *to,
                              struct Client *acptr, const char *msgid,
                              struct SLink *messages, int total_lines,
                              int is_channel, struct Channel *chptr,
                              const char *paste_url_str,
                              const char *client_tags, int is_notice,
                              uint64_t time_ms)
{
  const struct SLink *lp;
  char timebuf[40], saved[40];
  int shown, remaining, units = 0;
  const char *msg_str = is_notice ? MSG_NOTICE : MSG_PRIVATE;

  /* The preview and "[N more lines]" by the one rule (ml_fallback.h):
   * blank lines neither shown nor counted.  total_lines is not needed:
   * the count comes from the lines themselves. */
  (void)total_lines;
  ml_fallback_plan(messages, feature_int(FEAT_MULTILINE_LEGACY_MAX_LINES),
                   &shown, &remaining);

  /* Every line, and the truncation notice, carries the batch's one time
   * (as its BATCH opener would), over whatever override the caller has. */
  ircd_strncpy(saved, sendcmdto_get_client_time(), sizeof(saved));
  if (time_ms) {
    ms_to_time_tag(timebuf, sizeof(timebuf), time_ms);
    sendcmdto_set_client_time(timebuf);
  }

  /* Send preview lines with server tags (time, msgid) for IRCv3 compliance.
   * Per multiline spec, only the FIRST fallback line carries msgid to avoid
   * duplicate history entries in receiving clients.
   * Client-only tags from BATCH open are included on each fallback line. */
  int msgid_sent = 0;
  int use_ctags = (client_tags && *client_tags && CapOwnHas(to, CAP_MSGTAGS));
  for (lp = ml_fallback_next(messages, &units, shown); lp;
       lp = ml_fallback_next(lp->next, &units, shown)) {
    const char *text = lp->value.cp + 1;
    const char *line_msgid = (!msgid_sent) ? msgid : NULL;
    msgid_sent = 1;
    if (use_ctags) {
      if (line_msgid)
        sendcmdto_set_client_msgid(line_msgid);
      if (is_channel)
        sendcmdto_one_client_tags(sptr, msg_str, to, client_tags,
                                  "%H :%s", chptr, text);
      else
        sendcmdto_one_client_tags(sptr, msg_str, to, client_tags,
                                  "%C :%s", acptr, text);
      if (line_msgid)
        sendcmdto_set_client_msgid(NULL);
    } else {
      if (is_notice) {
        if (is_channel)
          sendcmdto_one_tags_ext(sptr, CMD_NOTICE, to, line_msgid, "%H :%s", chptr, text);
        else
          sendcmdto_one_tags_ext(sptr, CMD_NOTICE, to, line_msgid, "%C :%s", acptr, text);
      } else {
        if (is_channel)
          sendcmdto_one_tags_ext(sptr, CMD_PRIVATE, to, line_msgid, "%H :%s", chptr, text);
        else
          sendcmdto_one_tags_ext(sptr, CMD_PRIVATE, to, line_msgid, "%C :%s", acptr, text);
      }
    }
  }

  if (remaining <= 0)
    goto done;

  /* Truncation NOTICE: fresh msgid (system-generated, not part of user
   * content), tag-aware send so it carries msgid/time.  Source is &me
   * for channel (notice goes to channel buffer) and sptr for DM (so the
   * sender's/recipient's client routes it to the conversation window). */
  char trunc_msgid[S2S_MSGID_BUFSIZE];
  generate_msgid(trunc_msgid, sizeof(trunc_msgid));

  if (paste_url_str) {
    /* URL goes outside the bracketed count so clients that auto-linkify
     * don't grab the trailing ']' (msgids embed P10 base64 which uses
     * '[' and ']' — linkifiers can't tell URL-bracket from frame-bracket). */
    if (is_channel) {
      sendcmdto_one_tags_ext(&me, CMD_NOTICE, to, trunc_msgid,
                             "%H :[%d more lines] %s",
                             chptr, remaining, paste_url_str);
    } else {
      sendcmdto_one_tags_ext(sptr, CMD_NOTICE, to, trunc_msgid,
                             "%C :[%d more lines] %s",
                             acptr, remaining, paste_url_str);
    }
  } else {
    if (is_channel) {
      sendcmdto_one_tags_ext(&me, CMD_NOTICE, to, trunc_msgid,
                             "%H :[%d more lines]",
                             chptr, remaining);
    } else {
      sendcmdto_one_tags_ext(sptr, CMD_NOTICE, to, trunc_msgid,
                             "%C :[%d more lines]",
                             acptr, remaining);
    }
  }

done:
  sendcmdto_set_client_time(saved[0] ? saved : NULL);
}

/*
 * ms_batch - server message handler
 *
 * parv[0] = sender prefix (server numeric)
 * parv[1] = +batchid type [params] OR -batchid
 *
 * Handle BATCH from other servers (P10: BT token).
 * Format: SERVER BT +batchid netjoin server1 server2
 *         SERVER BT -batchid
 */
int ms_batch(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  char* batch_ref;
  char* batch_type = NULL;
  int is_start;
  struct Client* acptr;
  struct DLink* lp;

  assert(0 != cptr);
  assert(0 != sptr);

  /* Only servers can send S2S BATCH */
  if (!IsServer(sptr))
    return protocol_violation(sptr, "Non-server trying to send S2S BATCH");

  if (parc < 2 || EmptyString(parv[1]))
    return 0;

  batch_ref = parv[1];

  /* Determine if this is batch start (+) or end (-) */
  if (batch_ref[0] == '+') {
    is_start = 1;
    batch_ref++;  /* Skip the + prefix */
    if (parc >= 3 && !EmptyString(parv[2]))
      batch_type = parv[2];
    else
      return 0;  /* Start batch requires type */
  }
  else if (batch_ref[0] == '-') {
    is_start = 0;
    batch_ref++;  /* Skip the - prefix */
  }
  else {
    return 0;  /* Invalid format */
  }

  if (EmptyString(batch_ref))
    return 0;

  /* Store batch state for this server connection */
  if (is_start) {
    ircd_strncpy(cli_s2s_batch_id(cptr), batch_ref,
                 sizeof(con_s2s_batch_id(cli_connect(cptr))) - 1);
    cli_s2s_batch_id(cptr)[sizeof(con_s2s_batch_id(cli_connect(cptr))) - 1] = '\0';
    if (batch_type) {
      ircd_strncpy(cli_s2s_batch_type(cptr), batch_type,
                   sizeof(con_s2s_batch_type(cli_connect(cptr))) - 1);
      cli_s2s_batch_type(cptr)[sizeof(con_s2s_batch_type(cli_connect(cptr))) - 1] = '\0';
    }
  }
  else {
    /* Clear batch state on end */
    cli_s2s_batch_id(cptr)[0] = '\0';
    cli_s2s_batch_type(cptr)[0] = '\0';
  }

  /* Propagate to other servers */
  sendcmdto_serv_butone_v3(sptr, CMD_BATCH_CMD, cptr, "%s%s%s%s",
                        is_start ? "+" : "-",
                        batch_ref,
                        batch_type ? " " : "",
                        batch_type ? batch_type : "");

  /* For netjoin/netsplit batches, notify local clients with batch capability.
   * Uses send_batch_perconn to respect per-connection caps in bouncer
   * sessions — CapActive() checks the union, which would incorrectly
   * deliver BATCH to connections that never negotiated it. */
  if (batch_type && (strcmp(batch_type, "netjoin") == 0 ||
                     strcmp(batch_type, "netsplit") == 0)) {
    for (acptr = GlobalClientList; acptr; acptr = cli_next(acptr)) {
      if (!MyConnect(acptr) || !IsUser(acptr))
        continue;
      if (!CapActive(acptr, CAP_BATCH))
        continue;

      if (is_start) {
        if (parc >= 5 && !EmptyString(parv[3]) && !EmptyString(parv[4])) {
          send_batch_perconn(acptr, "+%s %s %s %s",
                             batch_ref, batch_type, parv[3], parv[4]);
        }
        else if (parc >= 4 && !EmptyString(parv[3])) {
          send_batch_perconn(acptr, "+%s %s %s",
                             batch_ref, batch_type, parv[3]);
        }
        else {
          send_batch_perconn(acptr, "+%s %s",
                             batch_ref, batch_type);
        }
      }
      else {
        send_batch_perconn(acptr, "-%s", batch_ref);
      }
    }
  }

  return 0;
}

/*
 * Helper functions for multiline batch handling
 */

/*
 * The client-batch meter (batch_meter.h): what m_batch.c feeds it.
 */

/** @a cptr's lag minimum and factor as the parser's fake-lag charge
 * resolves them (parse_client()): the class's values, 2 and 120 when unset;
 * before registration the defaults (no class is in force yet). */
static void
batch_meter_lag(struct Client *cptr, int *lagmin, int *lagfactor)
{
  *lagmin = 2;
  *lagfactor = 120;
  if (!MyConnect(cptr) || !IsUser(cptr))
    return;
  *lagmin = get_lag_min(cptr);
  *lagfactor = get_lag_factor(cptr);
  if (*lagmin < 0)
    *lagmin = 2;
  if (*lagfactor < 0)
    *lagfactor = 120;
}

const char *
batch_meter_account(struct Client *cptr)
{
  if (!cptr)
    return NULL;
  if (IsAccount(cptr) && cli_user(cptr) && cli_account(cptr)[0])
    return cli_account(cptr);
  if (IsSASLComplete(cptr) && cli_saslaccount(cptr)[0])
    return cli_saslaccount(cptr);
  return NULL;
}

int
batch_meter_window(enum BatchMeterKind kind)
{
  switch (kind) {
    case BATCH_METER_MULTILINE:
      return feature_int(FEAT_MULTILINE_METER_WINDOW);
    case BATCH_METER_METADATA:
      return feature_int(FEAT_METADATA_BATCH_METER_WINDOW);
    default:
      return 0;   /* no setting: that kind's meter is off */
  }
}

int
batch_meter_clamp_for(struct Client *cptr, enum BatchMeterKind kind)
{
  int window = batch_meter_window(kind);
  int lagmin, lagfactor;

  batch_meter_lag(cptr, &lagmin, &lagfactor);
  switch (kind) {
    case BATCH_METER_MULTILINE: {
      int max_lines = feature_int(FEAT_MULTILINE_MAX_LINES);

      return batch_meter_clamp(window, max_lines,
                               batch_meter_room_multiline(max_lines),
                               lagmin, lagfactor);
    }
    case BATCH_METER_METADATA: {
      /* One maximum metadata batch: METADATA_BATCH_MAX_LINES members at
       * their largest, its wire size as batch_meter_room_metadata() takes
       * it (max-bytes cannot tighten it). */
      int max_lines = feature_int(FEAT_METADATA_BATCH_MAX_LINES);

      return batch_meter_clamp(window, max_lines,
                               batch_meter_room_metadata(max_lines),
                               lagmin, lagfactor);
    }
    default:
      return window;
  }
}

/** Clear the multiline batch state for a connection.  What becomes of a
 * line still tagged with its reference afterwards is the parser's: a dead
 * line (multiline_dead_line()), dropped and charged by size. */
static void
clear_multiline_batch(struct Connection *con)
{
  struct SLink *lp, *next;

  /* Free all stored messages */
  for (lp = con_ml_messages(con); lp; lp = next) {
    next = lp->next;
    if (lp->value.cp)
      MyFree(lp->value.cp);
    free_link(lp);
  }

  /* Nothing is charged here: a delivered batch is charged by
   * process_multiline_batch(), every other end by ml_batch_stop() (through
   * ml_batch_stopped() before the batch's end, ml_batch_closed_unsent() at
   * its BATCH -, multiline_discard_batch() with no socket), and a freed
   * Connection's batch by nobody. */

  con_ml_batch_id(con)[0] = '\0';
  con_ml_target(con)[0] = '\0';
  con_ml_label(con)[0] = '\0';
  con_ml_client_tags(con)[0] = '\0';
  con_ml_messages(con) = NULL;
  con_ml_msg_count(con) = 0;
  con_ml_total_bytes(con) = 0;
  con_ml_cost(con) = 0;
  con_ml_dead_cost(con) = 0;
  con_ml_batch_start(con) = 0;
  con_ml_is_notice(con) = -1;
}

/*
 * Dead lines and stopped batches.
 *
 * A multiline batch that ends without being delivered -- failed part-way
 * (a member, or a line that is not part of it: multiline_foreign_line()),
 * timed out, replaced by another opening, dropped with its capability,
 * discarded at a revive, refused at its close -- ends in ml_batch_stop(),
 * the one place it is charged: everything read for it, by SIZE, through
 * batch_meter_dead() -- the connection's multiline meter clock, and its
 * clock for thrown-away input, which absorbs one window's worth -- and the
 * share of its ordinary price that clock did not absorb on the ordinary
 * fake-lag clock.  One that stops before its end (ml_batch_stopped()) begins
 * its tail: the lines the client still sends behind it are dead lines
 * (multiline_dead_line()), which the parser drops and charges the same way.
 * One that ends at its BATCH - (ml_batch_closed_unsent()) or with no socket
 * (multiline_discard_batch()) begins none.
 */

void
batch_tail_start(struct Connection *con, enum BatchMeterKind kind)
{
  if (!con)
    return;
  con_batch_tail(con) = 1 + kind;
  con_batch_tail_lines(con) = 0;
  con_batch_tail_at(con) = CurrentTime;
}

/** Start @a con's multiline tail: the dead rule holds for it, capability
 * or not, until the tail ends (con_batch_tail). */
static void
ml_tail_start(struct Connection *con)
{
  batch_tail_start(con, BATCH_METER_MULTILINE);
}

int
client_batch_timeout(void)
{
  int timeout = feature_int(FEAT_CLIENT_BATCH_TIMEOUT);

  return timeout < CLIENT_BATCH_TIMEOUT_MIN ? CLIENT_BATCH_TIMEOUT_MIN
                                            : timeout;
}

int
batch_tail_live(struct Client *cptr, enum BatchMeterKind kind)
{
  struct Connection *con;

  if (!cptr || !MyConnect(cptr))
    return 0;
  con = cli_connect(cptr);
  if (con_batch_tail(con) != 1 + kind)
    return 0;
  /* A tail ends by time like an open batch (client_batch_timeout(), never
   * "no timeout"): a client that dropped draft/multiline must not have its
   * tagged lines dropped indefinitely because it sends no BATCH - and no
   * BATCH +. */
  if (CurrentTime - con_batch_tail_at(con) >= client_batch_timeout()) {
    con_batch_tail(con) = 0;
    return 0;
  }
  return 1;
}

int
multiline_tail_live(struct Client *cptr)
{
  return batch_tail_live(cptr, BATCH_METER_MULTILINE);
}

int
metadata_tail_live(struct Client *cptr)
{
  return batch_tail_live(cptr, BATCH_METER_METADATA);
}

/** Is "BATCH -<ref>" (@a ref, @a len bytes) the end of an open client
 * batch of another kind than draft/multiline (@a end), or a PRIVMSG or
 * NOTICE tagged with @a ref one of its lines (!@a end)?  Such a line is
 * that batch's, never a dead line of multiline's.  The one place another
 * kind is added: the metadata batch (evilnet.github.io/metadata-batch,
 * m_metadata.c) -- its open batch's reference (a line tagged with it fails
 * the batch: parse_client(); its BATCH - closes it); and, for an end only,
 * any BATCH - while the metadata batch's tail is live (con_batch_tail): a
 * dead BATCH - is the tail's kind's (metadata_dead_line()), multiline's
 * only when there is no tail. */
static int
batch_end_of_other_kind(struct Client *cptr, const char *ref, size_t len,
                        int end)
{
  const char *md = metadata_batch_ref(cptr);

  if (md[0] && strlen(md) == len && 0 == strncmp(ref, md, len))
    return 1;
  return end && metadata_tail_live(cptr);
}

int
multiline_dead_line(struct Client *cptr, const char *cmd, const char *params)
{
  struct Connection *con;
  const char *open;

  if (!cptr || !cmd || !MyConnect(cptr) || !IsUser(cptr))
    return 0;
  if (!MultilineInUse(cptr) && !multiline_tail_live(cptr))
    return 0;
  con = cli_connect(cptr);
  open = con_ml_batch_id(con);

  if (0 == strcmp(cmd, MSG_PRIVATE) || 0 == strcmp(cmd, MSG_NOTICE)) {
    const char *tag = cli_msg_batch_tag(cptr);

    return tag[0] && (!open[0] || 0 != strcmp(tag, open))
        && !batch_end_of_other_kind(cptr, tag, strlen(tag), 0);
  }

  if (0 == strcmp(cmd, MSG_BATCH_CMD) && params) {
    const char *ref;
    size_t len;
    int trailing = 0;

    while (*params == ' ')
      params++;
    if (*params == ':') {          /* "BATCH :-ref": the trailing form */
      params++;
      trailing = 1;
    }
    if (*params != '-')
      return 0;
    ref = params + 1;
    len = trailing ? strlen(ref) : strcspn(ref, " ");
    if (open[0] && strlen(open) == len && 0 == strncmp(ref, open, len))
      return 0;                    /* the open batch's own end */
    return !batch_end_of_other_kind(cptr, ref, len, 1);
  }
  return 0;
}

/** Charge what was read for @a cptr's open multiline batch, which is
 * ending without being delivered, exactly once: its members' dead price
 * (con_ml_dead_cost) through batch_meter_dead() -- the connection's meter
 * clock (its own next batch waits) and its waste clock, thrown-away input
 * alone, which absorbs one window's worth -- and the share of the members'
 * ordinary price (con_ml_cost) the waste clock did NOT absorb -- cost x
 * unabsorbed / dead, rounded up -- on the ordinary fake-lag clock, through
 * the ordinary charge of the batch's command as a single dead line's is:
 * so a connection that keeps throwing batches away is lagged and flooded
 * off like any flooder, while one whose meter is full of DELIVERED batches
 * is not lagged by its refusal.  The meter off: all of it on the ordinary
 * clock.  Both figures are then zeroed: a second call charges nothing. */
static void
ml_batch_charge_dead(struct Client *cptr)
{
  struct Connection *con = cli_connect(cptr);
  int dead = con_ml_dead_cost(con);
  int cost = con_ml_cost(con);
  int unabsorbed;

  con_ml_dead_cost(con) = 0;
  con_ml_cost(con) = 0;
  unabsorbed = batch_meter_dead(&con_batch_meter(con), BATCH_METER_MULTILINE,
                                dead, batch_meter_window(BATCH_METER_MULTILINE),
                                batch_meter_clamp_for(cptr,
                                                      BATCH_METER_MULTILINE),
                                CurrentTime);
  if (unabsorbed > 0 && dead > 0 && cost > 0)
    cli_since(cptr) += fakelag_charge_client(cptr,
        con_ml_is_notice(con) == 1 ? MSG_NOTICE : MSG_PRIVATE,
        (int)(((long long)cost * unabsorbed + dead - 1) / dead));
}

/** ml_batch_stopped(), with the tail begun only when @a tail. */
static void
ml_batch_stop(struct Client *cptr, const char *ref, const char *code,
              const char *text, int tail)
{
  struct Connection *con;

  if (!cptr || !MyConnect(cptr))
    return;
  con = cli_connect(cptr);

  /* The FAIL is the batch's answer: under the batch's label (from its
   * BATCH + line), never under the label of the line being handled, which
   * is put back after, still to be answered by its own reply or ACK. */
  if (code && cli_fd(cptr) >= 0) {
    char saved[sizeof(((struct Connection *)0)->con_label)];
    unsigned char responded = cli_label_responded(cptr);

    memcpy(saved, cli_label(cptr), sizeof(saved));
    ircd_strncpy(cli_label(cptr), con_ml_label(con), sizeof(saved));
    cli_label_responded(cptr) = 0;
    send_fail(cptr, "BATCH", code, ref, text ? text : "Multiline batch ended");
    memcpy(cli_label(cptr), saved, sizeof(saved));
    cli_label_responded(cptr) = responded;
  }

  ml_batch_charge_dead(cptr);
  if (tail)
    ml_tail_start(con);
  clear_multiline_batch(con);
}

void
ml_batch_stopped(struct Client *cptr, const char *ref, const char *code,
                 const char *text)
{
  ml_batch_stop(cptr, ref, code, text, 1);
}

/** Discard @a cptr's open client multiline batch, if any, where there is
 * no socket to tell (a held ghost's, at its revive): nothing is sent and
 * nothing delivered; it is charged by size, the ghost's Connection living
 * on, and NO tail begins -- the socket that comes next on that Connection
 * sends none of the old batch's lines. */
void multiline_discard_batch(struct Client *cptr)
{
  struct Connection *con;

  if (!cptr || !MyConnect(cptr))
    return;
  if (cli_ml_batch_id(cptr)[0])
    ml_batch_stop(cptr, NULL, NULL, NULL, 0);
  con = cli_connect(cptr);
  /* Nor is a dead reference kept for the next socket, nor a tail the old
   * socket left live (either kind's): its lines went with that socket. */
  con_dead_batch_clear(con);
  con_batch_tail(con) = 0;
  con_batch_tail_lines(con) = 0;
  con_batch_tail_at(con) = 0;
}

/** Fail @a cptr's open client multiline batch: one of its lines could not
 * be read (parse_client(): a line too long, answered with
 * ERR_INPUTTOOLONG).  The client hears FAIL BATCH MULTILINE_INVALID, with
 * no context parameter (the multiline spec defines it as
 * "FAIL BATCH MULTILINE_INVALID :<description>").  The FAIL is the
 * batch's answer: it goes out under the batch's label (con_ml_label, from
 * its BATCH + line), or none -- never under the cut line's own label,
 * which its ERR_INPUTTOOLONG answered; that label is put back after.  The
 * batch then stops (ml_batch_stopped()); the cut line itself was charged
 * on the ordinary clock and is not one of its members.
 * No-op without an open batch. */
void multiline_fail_batch(struct Client *cptr)
{
  struct Connection *con;
  char saved[sizeof(((struct Connection *)0)->con_label)];
  unsigned char responded;

  if (!cptr || !MyConnect(cptr))
    return;
  con = cli_connect(cptr);
  if (!con_ml_batch_id(con)[0])
    return;
  memcpy(saved, cli_label(cptr), sizeof(saved));
  responded = cli_label_responded(cptr);
  ircd_strncpy(cli_label(cptr), con_ml_label(con), sizeof(saved));
  cli_label_responded(cptr) = 0;
  send_fail(cptr, "BATCH", "MULTILINE_INVALID", NULL,
            "A line of the multiline batch was too long");
  memcpy(cli_label(cptr), saved, sizeof(saved));
  cli_label_responded(cptr) = responded;
  ml_batch_stopped(cptr, NULL, NULL, NULL);
}

/** A line that is not part of @a cptr's open client multiline batch was
 * taken while it was open (parse_client() decides which: the client-batch
 * draft, "Once a client has opened a batch, it MUST NOT send any messages
 * that are not part of the batch, until it is closed").  The batch fails
 * there, as any batch stopped before its end: FAIL BATCH
 * MULTILINE_INVALID, no context parameter (the draft's form), its
 * reference named in the description, under its label (ml_batch_stop());
 * charged by size; its tail begun, its lines may still be arriving.  The
 * line itself is then handled by the parser as with no batch open.
 * No-op without an open batch. */
void multiline_foreign_line(struct Client *cptr)
{
  char desc[160];

  if (!cptr || !MyConnect(cptr) || !cli_ml_batch_id(cptr)[0])
    return;
  ircd_snprintf(0, desc, sizeof(desc),
                "A line that is not part of batch %s was sent while it "
                "was open", cli_ml_batch_id(cptr));
  ml_batch_stopped(cptr, NULL, "MULTILINE_INVALID", desc);
}

/** draft/multiline goes inert for @a cptr (cap_dependents_drop(), before
 * the CAP ACK) with a batch open: the batch fails, FAIL BATCH
 * MULTILINE_INVALID :<description> (no context parameter; the description
 * names the batch's reference), under its label while labeled-response
 * stays in use (@a labels_stay) -- else unlabeled, its label inert with the
 * capability -- and stops (ml_batch_stopped()); its tail keeps the lines
 * the client sends behind it from being delivered as plain messages.
 * No-op without an open batch. */
void multiline_cap_dropped(struct Client *cptr, int labels_stay)
{
  if (!cptr || !MyConnect(cptr) || !cli_ml_batch_id(cptr)[0])
    return;
  {
    char desc[160];

    if (!labels_stay)
      cli_ml_label(cptr)[0] = '\0';
    ircd_snprintf(0, desc, sizeof(desc),
                  "Batch %s ended: draft/multiline is no longer in use",
                  cli_ml_batch_id(cptr));
    ml_batch_stopped(cptr, NULL, "MULTILINE_INVALID", desc);
  }
}

/** A Connection is freed (list.c, dealloc_connection()): the lines of a
 * client multiline batch it still had open go with it.  Nothing is sent
 * (the client is gone); without this they leaked -- a client that quit, or
 * was killed, between its BATCH + and BATCH - lines. */
void multiline_free_connection(struct Connection *con)
{
  if (con && con_ml_messages(con))
    clear_multiline_batch(con);
}

static int ml_label_arm(struct Client *sptr);
static void ml_label_disarm(struct Client *sptr, int armed);

/** Check for and handle client batch timeout.
 * Called periodically from check_pings().
 * @param[in] cptr Client to check.
 * @return 1 if batch was timed out, 0 otherwise.
 */
int
check_client_batch_timeout(struct Client *cptr)
{
  struct Connection *con;

  if (!MyConnect(cptr))
    return 0;

  /* An open client metadata batch: the same period, the same FAIL BATCH
   * TIMEOUT (m_metadata.c).  One client batch per connection: when it is
   * open, no multiline batch is. */
  if (metadata_batch_check_timeout(cptr))
    return 1;

  con = cli_connect(cptr);
  if (!con_ml_batch_id(con)[0])
    return 0; /* No active batch */

  /* Never "no timeout" (client_batch_timeout()): an open batch keeps its
   * stored lines and its connection's room in the receive queue (s_bsd.c,
   * batch_room()) only so long. */
  if (CurrentTime - con_ml_batch_start(con) < client_batch_timeout())
    return 0; /* Not timed out yet */

  /* Batch has timed out: FAIL BATCH TIMEOUT <ref>, under the batch's
   * label, and it stops (ml_batch_stopped()). */
  ml_batch_stopped(cptr, con_ml_batch_id(con), "TIMEOUT", "Batch timed out");
  return 1;
}

/** Add a message to the multiline batch.
 * @param[in] sptr Client sending the batch line.
 * @param[in] target PRIVMSG/NOTICE target from this line.
 * @param[in] text Message text (may be NULL for blank lines).
 * @param[in] concat Non-zero if draft/multiline-concat tag was present.
 * @param[in] is_notice Non-zero if this is a NOTICE (vs PRIVMSG).
 * @return 0 on success, -1 on error (batch cleared).
 */
int
multiline_add_message(struct Client *sptr, const char *target,
                      const char *text, int concat, int is_notice)
{
  struct Connection *con = cli_connect(sptr);
  struct SLink *lp;
  int len;
  char *msgcopy;
  int armed;

  /* PRIVMSG/NOTICE pass NULL when the line has no text parameter; it is
   * an empty line, and it was copied with strcpy(.., NULL) below. */
  if (!text)
    text = "";

  if (!con_ml_batch_id(con)[0])
    return 0;  /* No active batch */

  /* The meter's figures, for every member given, before any check below
   * (the member that fails the batch is counted too): its price alone as
   * the parser computed it, and its dead price.  The batch is judged and
   * charged on con_ml_cost at its close. */
  {
    int lagmin, lagfactor;

    batch_meter_lag(sptr, &lagmin, &lagfactor);
    con_ml_cost(con) += cli_line_cost(sptr);
    con_ml_dead_cost(con) += batch_meter_dead_price(lagfactor,
                                                    cli_line_bytes(sptr));
  }

  /* draft/multiline: "Clients MUST NOT send tags other than
   * draft/multiline-concat and batch on messages within the batch."  Such
   * a member fails the batch (enforced, owner 2026-12-03).  Its own label,
   * if it carried one, is not answered here: the FAIL is the batch's
   * answer, and the member's label gets the parser's ACK. */
  if (cli_line_other_tags(sptr)) {
    char desc[160];

    ircd_snprintf(0, desc, sizeof(desc),
                  "A line of batch %s carried a tag other than batch and "
                  "draft/multiline-concat", con_ml_batch_id(con));
    ml_batch_stopped(sptr, NULL, "MULTILINE_INVALID", desc);
    return -1;
  }

  /* No member is longer than one can be: the two tags a member may carry,
   * "@batch=<reference>;draft/multiline-concat ", in front of the longest
   * body the parser accepts (BATCH_METER_ML_MEMBER_LINE, without the line
   * ending, as con_line_bytes counts; a PRIVMSG that long outside a batch
   * is accepted, so it is inside one too).  The tag rule above checks
   * keys only, so without this a member repeating "batch", or giving the
   * concat tag a long value, could carry kilobytes of tags past the room
   * the receive queue keeps for one batch (s_bsd.c, batch_room(): max-lines
   * such members).  It fails the batch, FAIL BATCH MULTILINE_INVALID (the
   * draft's code for a batch invalid in another way; max-bytes counts only
   * the text), no context parameter, under the batch's label.  There is
   * no other limit on a batch's size as sent. */
  if (cli_line_bytes(sptr) > BATCH_METER_ML_MEMBER_LINE) {
    char desc[160];

    ircd_snprintf(0, desc, sizeof(desc),
                  "A line of batch %s is longer than a batch line can be",
                  con_ml_batch_id(con));
    ml_batch_stopped(sptr, NULL, "MULTILINE_INVALID", desc);
    return -1;
  }

  /* A FAIL below ends the batch: it answers the batch's label (the line it
   * is sent on has none of its own) -- disarmed again when the line is
   * taken.  Each failure then stops the batch (ml_batch_stopped()), which
   * charges what was read for it, this member included. */
  armed = ml_label_arm(sptr);

  /* IRCv3 multiline spec: target must match batch target */
  if (target && con_ml_target(con)[0] &&
      ircd_strcmp(target, con_ml_target(con)) != 0) {
    send_fail_ctx(sptr, "BATCH", "MULTILINE_INVALID_TARGET",
                  "Invalid multiline target",
                  "%s %s", con_ml_target(con), *target ? target : "*");
    ml_batch_stopped(sptr, NULL, NULL, NULL);
    return -1;
  }

  /* IRCv3 multiline spec: batch must be all-PRIVMSG or all-NOTICE, not mixed.
   * Lock command type on first message, reject mismatches after. */
  if (con_ml_is_notice(con) < 0) {
    con_ml_is_notice(con) = is_notice ? 1 : 0;
  } else if ((con_ml_is_notice(con) != 0) != (is_notice != 0)) {
    /* No context: "FAIL BATCH MULTILINE_INVALID :<description>" (spec). */
    send_fail(sptr, "BATCH", "MULTILINE_INVALID", NULL,
              "Cannot mix PRIVMSG and NOTICE in multiline batch");
    ml_batch_stopped(sptr, NULL, NULL, NULL);
    return -1;
  }

  len = (text && *text) ? strlen(text) : 0;

  /* IRCv3 multiline spec: concat flag on blank line is invalid */
  if (concat && len == 0) {
    /* No context: "FAIL BATCH MULTILINE_INVALID :<description>" (spec). */
    send_fail(sptr, "BATCH", "MULTILINE_INVALID", NULL,
              "Cannot use concat tag on blank line");
    ml_batch_stopped(sptr, NULL, NULL, NULL);
    return -1;
  }

  /* Check limits — spec requires the numeric limit as the context parameter */
  {
    int max_lines = feature_int(FEAT_MULTILINE_MAX_LINES);
    if (con_ml_msg_count(con) >= max_lines) {
      send_fail_ctx(sptr, "BATCH", "MULTILINE_MAX_LINES",
                    "Too many lines in multiline batch", "%d", max_lines);
      ml_batch_stopped(sptr, NULL, NULL, NULL);
      return -1;
    }
  }

  {
    /* Spec: "Each line feed used to join line messages contributes one
     * byte towards the max-bytes limit." */
    int join_extra = (con_ml_msg_count(con) > 0 && !concat) ? 1 : 0;
    int max_bytes = feature_int(FEAT_MULTILINE_MAX_BYTES);
    if (con_ml_total_bytes(con) + len + join_extra > max_bytes) {
      send_fail_ctx(sptr, "BATCH", "MULTILINE_MAX_BYTES",
                    "Multiline batch max-bytes exceeded", "%d", max_bytes);
      ml_batch_stopped(sptr, NULL, NULL, NULL);
      return -1;
    }
  }

  /* Store the message with concat flag encoded in high bit of first char */
  msgcopy = (char *)MyMalloc(len + 2);
  msgcopy[0] = concat ? 1 : 0;  /* Flag byte */
  strcpy(msgcopy + 1, text);

  lp = make_link();
  lp->value.cp = msgcopy;
  lp->next = NULL;

  /* Append to end of list */
  if (!con_ml_messages(con)) {
    con_ml_messages(con) = lp;
  } else {
    struct SLink *tail;
    for (tail = con_ml_messages(con); tail->next; tail = tail->next)
      ;
    tail->next = lp;
  }

  con_ml_msg_count(con)++;
  con_ml_total_bytes(con) += len
      + ((con_ml_msg_count(con) > 1 && !concat) ? 1 : 0);

  ml_label_disarm(sptr, armed);
  return 0;
}

/** Helper to get user's displayed host */
static const char *
get_displayed_host(struct Client *sptr)
{
  if (IsHiddenHost(sptr))
    return cli_user(sptr)->host;
  return cli_user(sptr)->realhost;
}

/** Helper to format ISO 8601 timestamp for server-time tag */
static void
format_time_tag(char *buf, size_t buflen)
{
  struct timeval tv;
  struct tm tm;

  gettimeofday(&tv, NULL);
  gmtime_r(&tv.tv_sec, &tm);
  snprintf(buf, buflen, "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
           tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
           tm.tm_hour, tm.tm_min, tm.tm_sec,
           tv.tv_usec / 1000);
}

/** Send one S2S multiline (ML) line toward \a server (audit 0.1).
 *
 * Toward a link that gets the S2S tag region (send_s2s_tags_on), the
 * framing rides in the tags and the body is one byte longer than the
 * client's PRIVMSG, so a client line at the 510-byte maximum crosses
 * whole under the receiver's 512-byte tagged cap:
 *   @A<time><msgid>,M<flag><ref>[,C<ctags>] <num> ML <target> :<text>
 * Otherwise -- tags off, a peer that is not IRCv3-aware, or no msgid to
 * restate -- the body form, byte for byte what was sent before:
 *   [@A<time><msgid>] <num> ML +<ref> [@<ctags>] <target> :<text>  (start)
 *   <num> ML [c|-]<ref> <target> :<text>                       (others)
 * except that a start line whose client tags would push the 510-byte
 * cut into its target goes without them (send_s2s_untagged_fits).
 *
 * Every tag-framed line restates the batch's ONE msgid and time
 * (\a msgid / \a time_ms): a version-A tag region must carry one, and
 * minting a fresh id per line would break one msgid per event.  The
 * start line arms them exactly as before (sendcmdto_set_s2s_tags); the
 * other lines arm the same values again, consumed by the same send.
 *
 * @param[in] from Sender (source numeric on the wire).
 * @param[in] server Destination link.
 * @param[in] flag '+' start, 'c' concat, '-' end, '.' plain.
 * @param[in] batch_ref S2S batch reference.
 * @param[in] target Channel name or nick.
 * @param[in] ctags Client-only tags (start line only; NULL or "" for none).
 * @param[in] text Line text (end line: the paste URL or "").
 * @param[in] time_ms Batch event time (epoch ms).
 * @param[in] msgid Batch msgid, or NULL/"" when none is known.
 */
static void
ml_send_line(struct Client *from, struct Client *server, char flag,
             const char *batch_ref, const char *target, const char *ctags,
             const char *text, uint64_t time_ms, const char *msgid)
{
  int has_msgid = (msgid && *msgid);

  if (flag != '+')
    ctags = NULL;  /* only a start line carries client tags */

  if (has_msgid && send_s2s_tags_on(server)) {
    sendcmdto_set_s2s_tags(time_ms, msgid);
    sendcmdto_set_s2s_ml(flag, batch_ref);
    sendcmdto_one_tags_with_client(from, CMD_MULTILINE, server, NULL,
                                   ctags, "%s :%s", target, text);
    return;
  }

  if (flag == '+') {
    if (has_msgid)
      sendcmdto_set_s2s_tags(time_ms, msgid);
    /* This line has no tag region, so it is cut at 510 bytes, and the
     * client tags come AHEAD of the target: tags long enough to push
     * the cut past them would cut the target, and the receiver
     * (ms_multiline, which checks only that the channel exists) would
     * build the batch for whatever channel the cut names.  Never cut
     * the target: when the whole line does not fit, send it without
     * the client tags -- the message crosses, only its tags are lost. */
    if (ctags && *ctags
        && send_s2s_untagged_fits(from, TOK_MULTILINE, "+%s @%s %s :%s",
                                  batch_ref, ctags, target, text))
      sendcmdto_one(from, CMD_MULTILINE, server, "+%s @%s %s :%s",
                    batch_ref, ctags, target, text);
    else
      sendcmdto_one(from, CMD_MULTILINE, server, "+%s %s :%s",
                    batch_ref, target, text);
  } else {
    sendcmdto_one(from, CMD_MULTILINE, server, "%s%s %s :%s",
                  flag == '-' ? "-" : (flag == 'c' ? "c" : ""),
                  batch_ref, target, text);
  }
}

/** Name a batch of \a sptr's for the other servers.  The name of a NOTICE
 * batch ends in 'n', which is all that tells the servers it is one: an
 * older server passes the name on as it came, and reads a PRIVMSG.
 * It begins with a digit: a link without tags writes a line's flag, one of
 * '+', '-' and 'c', straight in front of it.
 * Digits come last too, before that 'n': a numeric can end in one.
 */
static void
ml_s2s_ref(char *buf, size_t buflen, struct Client *sptr, int is_notice)
{
  unsigned long now = (unsigned long)CurrentTime;

  ircd_snprintf(0, buf, buflen, "%lu%s%03lu%s", now / 1000, cli_yxx(sptr),
                now % 1000, is_notice ? "n" : "");
}

/** Send a multiline DM to a remote user, from its originating server, as
 * the single-line fallback: the batch's lines with text, at most
 * MULTILINE_LEGACY_MAX_LINES of them, then -- when lines with text are
 * left -- one truncation NOTICE saying how many, with the paste URL.
 *
 * Used whenever the way to the target's server does not carry ML
 * (ml_route_carries_multiline): a legacy server next to us, or further
 * along behind a server that would take the batch and then have nowhere
 * to pass it.  The lines are ordinary PRIVMSG/NOTICE lines routed toward
 * the target like any single-line DM, so every server on the way, of any
 * version, forwards them.  Sent the way relay_private_message sends a
 * DM: the client tags and, on the first line, the batch's msgid and time
 * ride in the S2S tag region toward an IRCv3-aware next hop; a legacy
 * next hop gets the bare line (sendcmdto_one_tags_with_client).  The
 * other lines and the NOTICE take their own msgids.
 *
 * Every line, the NOTICE included, also carries the fallback mark
 * ,F<msgid> toward an IRCv3-aware hop: this server stores the batch
 * whole, so a fork server the lines merely pass through does not store
 * them as single PMs (server_relay_private_message); only the target's
 * own server does, as what its client saw.
 *
 * - NOTICE stays NOTICE: \a is_notice picks the command of every line.
 * - Blank lines are not sent (the fallback skips them, as the client
 *   fallback does) and so are not counted either: neither in the preview
 *   budget nor in "[N more lines]", which counts the lines with text that
 *   were not sent.  No lines left, no NOTICE.
 * - An alias sender is sent as its primary (bouncer invariant #10: a
 *   server that does not know aliases drops a line from one), except
 *   toward the primary's own direction, where the primary's numeric would
 *   come back to the server it lives on (relay_private_message's rule).
 *
 * The caller disarms the client event time after its S2S sends
 * (sendcmdto_set_s2s_tags also arms the client @time).
 *
 * @param[in] sptr Sender (local).
 * @param[in] acptr Target (remote user).
 * @param[in] messages The batch's lines (flag byte + text).
 * @param[in] client_tags The batch's client-only tags, or NULL.
 * @param[in] is_notice Non-zero for a NOTICE batch.
 * @param[in] time_ms The batch's event time (epoch ms).
 * @param[in] msgid The batch's msgid.
 * @param[in] paste_url The batch's paste URL, or NULL.
 */
static void
ml_send_dm_fallback(struct Client *sptr, struct Client *acptr,
                    struct SLink *messages, const char *client_tags,
                    int is_notice, uint64_t time_ms, const char *msgid,
                    const char *paste_url)
{
  struct Client *from = sptr;
  const struct SLink *lp;
  int shown, left, units = 0;
  int sent = 0;

  if (IsBouncerAlias(sptr) && cli_alias_primary(sptr)) {
    from = cli_alias_primary(sptr);
    if (!MyUser(from) && cli_from(from) == cli_from(acptr))
      from = sptr;
  }

  ml_fallback_plan(messages, feature_int(FEAT_MULTILINE_LEGACY_MAX_LINES),
                   &shown, &left);
  for (lp = ml_fallback_next(messages, &units, shown); lp;
       lp = ml_fallback_next(lp->next, &units, shown)) {
    const char *text = lp->value.cp + 1;

    if (sent == 0)
      sendcmdto_set_s2s_tags(time_ms, msgid);
    sendcmdto_set_s2s_fallback(msgid);
    if (is_notice)
      sendcmdto_one_tags_with_client(from, CMD_NOTICE, acptr,
                                     sent == 0 ? msgid : NULL, client_tags,
                                     "%C :%s", acptr, text);
    else
      sendcmdto_one_tags_with_client(from, CMD_PRIVATE, acptr,
                                     sent == 0 ? msgid : NULL, client_tags,
                                     "%C :%s", acptr, text);
    sent++;
  }

  if (left > 0) {
    /* Truncation NOTICE: an event of its own (fresh msgid, its mint
     * time), sourced from the sender so it lands in the conversation. */
    char trunc_msgid[S2S_MSGID_BUFSIZE];

    generate_msgid(trunc_msgid, sizeof(trunc_msgid));
    sendcmdto_set_s2s_tags(history_event_time_ms(NULL), trunc_msgid);
    sendcmdto_set_s2s_fallback(msgid);
    if (paste_url)
      /* URL outside the bracket so linkifiers don't grab the ']'. */
      sendcmdto_one_tags_with_client(from, CMD_NOTICE, acptr, trunc_msgid,
                                     NULL, "%C :[%d more lines] %s",
                                     acptr, left, paste_url);
    else
      sendcmdto_one_tags_with_client(from, CMD_NOTICE, acptr, trunc_msgid,
                                     NULL,
                                     "%C :[%d more lines - connect to a multiline-capable server to view]",
                                     acptr, left);
  }
}

/** The number of direct server links (cli_serv(&me)->down): the most
 * distinct links ml_channel_links() can return. */
static int
ml_down_count(void)
{
  struct DLink *lp;
  int n = 0;

  for (lp = cli_serv(&me)->down; lp; lp = lp->next)
    n++;
  return n;
}

/** The server links a channel multiline line is routed toward (W5 Task 13).
 *
 * Every distinct direct server link (IsServer) with a member of \a chptr
 * behind it that is not ours (local members are delivered here), in member
 * order, \a skip_link excluded.  Multiline's own local delivery skips no
 * member, so neither does this: every server whose local delivery would
 * reach a member -- and so every server whose receive window is open -- is
 * on the list.  Deduplicated in \a links itself: the walks this replaces
 * marked links with private counters in cli_sentalong(), a field that holds
 * send.c's own sentalong_marker values, so a link a channel send had last
 * marked with the same number was skipped (F-4).
 *
 * @param[in] chptr Channel (NULL: none).
 * @param[in] skip_link Link to leave out (the one the batch came on), or NULL.
 * @param[out] links Filled with the links found.
 * @param[in] max Size of \a links: the number of direct server links
 *            (ml_down_count()).
 * @return The number of links in \a links.
 */
static int
ml_channel_links(struct Channel *chptr, struct Client *skip_link,
                 struct Client **links, int max)
{
  struct Membership *member;
  int n = 0;
  int i;

  if (!chptr || !links || max <= 0)
    return 0;
  for (member = chptr->members; member; member = member->next_member) {
    struct Client *server;

    if (MyConnect(member->user))
      continue;
    server = cli_from(member->user);
    if (!IsServer(server) || server == skip_link)
      continue;
    for (i = 0; i < n; i++)
      if (links[i] == server)
        break;
    if (i < n)
      continue;
    if (n >= max)
      break;  /* sized to every direct link: not reached */
    links[n++] = server;
  }
  return n;
}

/** Give the sender's answers to a refused batch the batch's label.
 *
 * The label of a labeled batch rides on its BATCH + line; it is kept in
 * con_ml_label for the echo, the batch's answer.  A refused batch has no
 * echo: its refusal (the numeric its lines would get as single messages)
 * is the answer, and goes out while the BATCH - line is parsed, with no
 * label of its own.  Arm the batch's label as that line's label while the
 * send checks run, so the first answer carries it -- and a refusal that
 * answers nothing (a NOTICE, SILENCE) is answered ACK by the parser.
 * When the BATCH - line has a label of its own, that label is answered
 * ACK first (it has no other answer), then the batch's is armed.
 * @return Non-zero when armed (ml_label_disarm() undoes it). */
static int
ml_label_arm(struct Client *sptr)
{
  struct Connection *con = cli_connect(sptr);

  if (!con_ml_label(con)[0])
    return 0;
  /* The line has a label of its own (a labelled BATCH -): it has no other
   * answer -- ACK it first, then the batch's label is armed for the
   * batch's answer, so neither goes unanswered. */
  if (cli_label(sptr)[0])
    send_labeled_ack(sptr);
  ircd_strncpy(cli_label(sptr), con_ml_label(con), sizeof(con->con_label));
  cli_label_responded(sptr) = 0;
  return 1;
}

/** Undo ml_label_arm() for an accepted batch: its echo carries the label. */
static void
ml_label_disarm(struct Client *sptr, int armed)
{
  if (armed) {
    cli_label(sptr)[0] = '\0';
    cli_label_responded(sptr) = 0;
  }
}

/** What the per-line checks of ml_batch_refused() need (ml_lines_check). */
struct ml_check_ctx {
  struct Client *sptr;
  struct Channel *chptr;
  int is_notice;
  int utf8;                 /**< worst relay_utf8_check() result seen */
  char buf[BUFSIZE];        /**< the sanitised copy of the current line */
};

/** UTF8ONLY for one line (relay_utf8_check), answering nothing: strict
 * mode refuses the line, warn mode hands back the sanitised copy. */
static const char *
ml_check_utf8(const char *text, void *v)
{
  struct ml_check_ctx *ctx = (struct ml_check_ctx *)v;
  int r = relay_utf8_check(text, ctx->buf, sizeof(ctx->buf));

  if (r > ctx->utf8)
    ctx->utf8 = r;
  if (r == RELAY_UTF8_REFUSED)
    return NULL;
  return r == RELAY_UTF8_SANITISED ? ctx->buf : text;
}

/** A channel's text checks for one line (relay_channel_text), answering
 * the refusal as the line's command would.  One target: the batch's (a
 * multi-target PRIVMSG is no batch). */
static const char *
ml_check_channel_text(const char *text, void *v)
{
  struct ml_check_ctx *ctx = (struct ml_check_ctx *)v;

  return relay_channel_text(ctx->sptr, ctx->chptr, text, text, 1,
                            ctx->is_notice);
}

/** The send checks of a multiline batch: exactly the checks its lines get
 * as single-line PRIVMSGs or NOTICEs from the same sender to the same
 * target, made once, here at the origin, before anything is delivered,
 * echoed, stored, pushed or relayed -- with the single-line relay's own
 * functions (ircd_relay.c), so the two cannot drift apart again.
 *
 * In the single-line relay's order:
 *  1. UTF8ONLY, line by line (relay_utf8_check): one invalid line refuses
 *     the batch in strict mode (FAIL <cmd> INVALID_UTF8, once); in warn
 *     mode each invalid line is sanitised, and the one WARN goes out when
 *     the batch is accepted (*\a utf8_warn), under the batch's label.
 *  2. Sanitised lines can grow the batch: it is held to
 *     MULTILINE_MAX_BYTES again here, before any check with a side effect.
 *  3. The target exists: ERR_NOSUCHCHANNEL / ERR_NOSUCHNICK for a PRIVMSG
 *     batch; a NOTICE batch is dropped silently, as NOTICE is.
 *  4. A channel: relay_channel_refused() (may speak there -- +n, +m,
 *     voice, bans, +M, +r, +O, +a, +Z by this connection; the target
 *     limit; +N), then relay_channel_text() line by line (+C, +c; +S
 *     strips the line, and a line +S leaves empty refuses the batch).
 *     A blank line is no message of its own and is not tested.
 *     A user: relay_private_refused() (target limit, +R, +D, +q, then
 *     SILENCE, which answers the batch as accepted), about the target
 *     user; its devices are served after.
 * One refused line refuses the whole batch: nothing of it goes anywhere.
 * The refusal is the numeric (or FAIL) the single-line path sends, once
 * for the batch, carrying the batch's label (the caller arms it,
 * ml_label_arm()); a NOTICE
 * batch is silent where NOTICE is.
 * Between 2 and 3, the meter (batch_meter_wait()): a batch whose price
 * (con_ml_cost) the account's and the connection's multiline debt cannot
 * take within MULTILINE_METER_WINDOW is refused whole with FAIL BATCH
 * MULTILINE_COOLDOWN <seconds to wait>, before any check with a side
 * effect.  A meter refusal is charged here, by size, before the wait is
 * named; an admitted batch is charged its price by the caller once it is
 * certain to be delivered, and one refused by a later check by size when
 * the caller ends it (ml_batch_closed_unsent(): no tail, its BATCH - has
 * been read).
 *
 * @param[in] sptr The local sender (an alias is checked as itself, as the
 *            single-line relay checks it).
 * @param[in] is_channel Non-zero for a channel target.
 * @param[out] chptr_p The target channel.
 * @param[out] acptr_p The target user.
 * @param[out] utf8_warn Set when a line was sanitised.
 * @param[out] silenced Set when the target user silences the sender: the
 *            batch goes on, but only to the sender (#227).
 * @return 0 when the batch may go on, -1 when it is refused (the caller
 *         clears it).
 */
static int
ml_batch_refused(struct Client *sptr, int is_channel, struct Channel **chptr_p,
                 struct Client **acptr_p, int *utf8_warn, int *silenced)
{
  struct Connection *con = cli_connect(sptr);
  int is_notice = (con_ml_is_notice(con) == 1);
  const char *cmd = is_notice ? "NOTICE" : "PRIVMSG";
  const char *target = con_ml_target(con);
  struct ml_check_ctx ctx;

  *chptr_p = NULL;
  *acptr_p = NULL;
  *utf8_warn = 0;
  ctx.sptr = sptr;
  ctx.chptr = NULL;
  ctx.is_notice = is_notice;
  ctx.utf8 = RELAY_UTF8_OK;

  /* 1. UTF8ONLY, line by line. */
  if (ml_lines_check(con_ml_messages(con), ml_check_utf8, &ctx) < 0) {
    relay_utf8_answer(sptr, cmd, RELAY_UTF8_REFUSED, NULL);
    return -1;
  }
  *utf8_warn = (ctx.utf8 == RELAY_UTF8_SANITISED);

  /* 2. The size, before anything with a side effect (the target limit,
   * SILENCE's mask sent back): only the sanitiser can grow a batch (each
   * invalid byte becomes a 3-byte U+FFFD; +S strips, which only shrinks),
   * and a batch past MULTILINE_MAX_BYTES once sanitised is refused, as at
   * acceptance.  A single line in that case is cut to fit instead; a batch
   * cannot be: past the limit, the servers it is relayed to drop its
   * lines past the network maximum (add_s2s_multiline_message), so it
   * would arrive partial.  The FAIL says why the sent size was not the
   * one held to the limit. */
  if (ctx.utf8 == RELAY_UTF8_SANITISED) {
    con_ml_total_bytes(con) = ml_lines_bytes(con_ml_messages(con));
    if (con_ml_total_bytes(con) > feature_int(FEAT_MULTILINE_MAX_BYTES)) {
      send_fail_ctx(sptr, "BATCH", "MULTILINE_MAX_BYTES",
                    "Multiline batch max-bytes exceeded once its invalid "
                    "UTF-8 was replaced", "%d",
                    feature_int(FEAT_MULTILINE_MAX_BYTES));
      return -1;
    }
  }

  /* The meter: judged once, here, on the whole batch's price.  A refusal
   * delivers nothing.  It is charged by SIZE like any batch that ends
   * without being delivered (ml_batch_charge_dead(); owner, 2026-12-03),
   * and that charge is made FIRST: the wait is then computed again, so the
   * seconds the FAIL names include it and the same batch sent that many
   * seconds later fits.  The FAIL is the batch's answer (its label, armed
   * by the caller).  The caller's ml_batch_closed_unsent() charges nothing
   * more: the figures are spent. */
  {
    int cost = con_ml_cost(con);
    int window = batch_meter_window(BATCH_METER_MULTILINE);
    int clamp = batch_meter_clamp_for(sptr, BATCH_METER_MULTILINE);
    int wait = batch_meter_wait(&cli_batch_meter(sptr),
                                batch_meter_account(sptr),
                                BATCH_METER_MULTILINE, cost, window, clamp,
                                CurrentTime);

    if (wait > 0) {
      ml_batch_charge_dead(sptr);
      wait = batch_meter_wait(&cli_batch_meter(sptr),
                              batch_meter_account(sptr),
                              BATCH_METER_MULTILINE, cost, window, clamp,
                              CurrentTime);
      if (wait < 1)
        wait = 1;
      send_fail_ctx(sptr, "BATCH", "MULTILINE_COOLDOWN",
                    "Multiline batch refused by the rate meter; retry after "
                    "the listed seconds", "%d", wait);
      return -1;
    }
  }

  /* 3. The target. */
  if (is_channel) {
    if (!(*chptr_p = FindChannel(target))) {
      if (!is_notice)
        send_reply(sptr, ERR_NOSUCHCHANNEL, target);
      return -1;
    }
  } else if (!(*acptr_p = FindUser(target))) {
    if (!is_notice)
      send_reply(sptr, ERR_NOSUCHNICK, target);
    return -1;
  }

  /* 4. The send checks. */
  if (is_channel) {
    struct Channel *chptr = *chptr_p;

    if (relay_channel_refused(sptr, chptr, is_notice))
      return -1;
    ctx.chptr = chptr;
    if (ml_lines_check(con_ml_messages(con), ml_check_channel_text, &ctx) < 0)
      return -1;
  } else {
    int refused = relay_private_refused(sptr, *acptr_p, is_notice);

    /* The target silences the sender: not refused to the sender's face
     * (#227).  The caller answers the batch as an accepted one is
     * answered -- the echo, the copies to the sender's devices -- and
     * delivers, relays, stores and pushes none of it. */
    if (refused == RELAY_PRIVATE_SILENCED)
      *silenced = 1;
    else if (refused)
      return -1;
  }

  /* +S may have shrunk lines: the count the echo uses. */
  con_ml_total_bytes(con) = ml_lines_bytes(con_ml_messages(con));
  return 0;
}

/** Process and deliver a completed multiline batch */
/** Whether the batch's echo goes to the sender: echo-message, and -- the
 * sendQ protection -- only when it fits the remaining sendQ (the echo is
 * the size of the client's own input, so it almost always does). */
static int ml_echo_wanted(struct Client *sptr)
{
  struct Connection *con = cli_connect(sptr);

  if (!feature_bool(FEAT_CAP_echo_message) || !CapActive(sptr, CAP_ECHOMSG))
    return 0;
  if (MyConnect(sptr)
      && MsgQLength(&(cli_sendQ(sptr))) + con_ml_total_bytes(con) > get_sendq(sptr))
    return 0;
  return 1;
}

/** The echo of a channel batch to its sender (ml_echo_wanted() said so):
 * one draft/multiline batch under the user's own prefix.  Inside the
 * answer's labeled-response batch it is nested in it (its BATCH + and
 * BATCH - lines tagged with it); alone it carries the label. */
static void ml_echo_channel(struct Client *sptr, struct Channel *chptr,
                            const char *cmd_str, int is_notice,
                            const char *batch_timebuf,
                            const char *batch_base_msgid,
                            const char *batch_paste_url)
{
  struct Connection *con = cli_connect(sptr);
  struct SLink *lp;

  if (MultilineInUse(sptr)) {
    char batchid[BATCH_REF_SIZE];
    const char *label = cli_labeled_batch(sptr) ? NULL
        : ((cli_label(sptr)[0] && !cli_label_responded(sptr)) ? cli_label(sptr) : NULL);

    batch_ref_make(batchid, sizeof(batchid), cli_yxx(cli_user(sptr)->server),
                  cli_yxx(sptr), con_batch_seq(con)++);
    {
      char tagbuf[512];
      int taglen = format_batch_open_tags(tagbuf, sizeof(tagbuf), sptr, sptr,
                     batch_timebuf, batch_base_msgid,
                     label, con_ml_client_tags(con));
      if (label)
        cli_label_responded(sptr) = 1;
      /* User-source BATCH opener per IRCv3 multiline spec. */
      if (taglen)
        sendrawto_one(sptr, "%s:%s!%s@%s BATCH +%s draft/multiline %s",
                      tagbuf, cli_name(sptr), cli_user(sptr)->username,
                      get_displayed_host(sptr), batchid, chptr->chname);
      else
        sendcmdto_one(sptr, CMD_BATCH_CMD, sptr, "+%s draft/multiline %s",
                      batchid, chptr->chname);
    }
    for (lp = con_ml_messages(con); lp; lp = lp->next) {
      int concat = lp->value.cp[0];
      char *text = lp->value.cp + 1;

      sendrawto_one(sptr, "@batch=%s%s :%s!%s@%s %s %s :%s",
                    batchid, concat ? ";draft/multiline-concat" : "",
                    cli_name(sptr), cli_user(sptr)->username,
                    get_displayed_host(sptr), cmd_str, chptr->chname, text);
    }
    sendcmdto_one(sptr, CMD_BATCH_CMD, sptr, "-%s", batchid);
  } else {
    /* Sender doesn't have multiline - preview + truncation fallback */
    send_multiline_fallback(sptr, sptr, NULL, batch_base_msgid,
                            con_ml_messages(con), con_ml_msg_count(con),
                            1, chptr, batch_paste_url, con_ml_client_tags(con), is_notice,
                            0);
  }
}

/** A multiline batch that ends at its BATCH - without being delivered --
 * empty, of blank lines only, refused by a send check or by the meter, over
 * max-lines once split: stopped (ml_batch_stop()), charged by size, and NO
 * tail begun: its BATCH - has been read, so no line of it can still
 * arrive.  (A tail is for a batch that stops before its end: its lines
 * may still be on their way.) */
static void
ml_batch_closed_unsent(struct Client *sptr)
{
  ml_batch_stop(sptr, NULL, NULL, NULL, 0);
}

/** The first checks at a multiline batch's close, on its lines alone.
 * An empty batch has no answer of its own: its label (from its BATCH +
 * line) is answered ACK, as is the BATCH - line's own (ml_label_arm()).
 * A batch of blank lines only is refused, FAIL BATCH MULTILINE_INVALID
 * :<description> (no context, as the multiline specification defines it),
 * under the batch's label.  Either ends the batch
 * (ml_batch_closed_unsent()).
 * @param[out] label_armed Otherwise: the batch's label armed for its
 *   answer (ml_label_arm()), as process_multiline_batch() goes on.
 * @return 1 when the batch ended here, 0 when it goes on. */
static int
ml_batch_close_empty(struct Client *sptr, int *label_armed)
{
  struct Connection *con = cli_connect(sptr);
  struct SLink *lp;

  if (!con_ml_messages(con)) {
    *label_armed = ml_label_arm(sptr);
    send_labeled_ack(sptr);
    ml_label_disarm(sptr, *label_armed);
    ml_batch_closed_unsent(sptr);
    return 1;
  }

  /* A refused batch is answered under its label (ml_label_arm). */
  *label_armed = ml_label_arm(sptr);

  /* IRCv3 multiline spec: reject batches consisting entirely of blank lines */
  for (lp = con_ml_messages(con); lp; lp = lp->next)
    if (lp->value.cp[1] != '\0')   /* past the concat flag byte */
      return 0;
  send_fail(sptr, "BATCH", "MULTILINE_INVALID", NULL,
            "Batch consists entirely of blank lines");
  ml_batch_closed_unsent(sptr);
  return 1;
}

static int
process_multiline_batch(struct Client *sptr)
{
  struct Connection *con = cli_connect(sptr);
  struct Channel *chptr = NULL;
  struct Client *acptr = NULL;
  struct Client *face;     /* who the message is from to others (an alias's primary) */
  struct SLink *lp;
  struct Membership *member;
  int is_channel;
  int first;
  char batch_base_msgid[64];  /* Base msgid for entire batch */
  int fallback_count = 0;  /* Track recipients who got truncated fallback */
  int is_notice = (con_ml_is_notice(con) == 1);
  const char *cmd_str = is_notice ? "NOTICE" : "PRIVMSG";
  int label_armed;
  int utf8_warn = 0;
  int echo_wanted = 0;      /* the echo goes out with the answer (ml_answer) */
  int away_reply = 0;       /* RPL_AWAY goes out with the answer */
  int silenced = 0;         /* the target silences the sender: answered, not delivered (#227) */

  if (!con_ml_batch_id(con)[0])
    return 0;  /* No active batch */

  /* An empty batch, or one of blank lines only: ended here. */
  if (ml_batch_close_empty(sptr, &label_armed))
    return 0;

  is_channel = IsChannelName(con_ml_target(con));

  /* The target, and every check its lines would get as single messages
   * (ml_batch_refused): before anything below delivers, echoes, stores,
   * pushes or relays any of it. */
  if (ml_batch_refused(sptr, is_channel, &chptr, &acptr, &utf8_warn, &silenced) < 0) {
    ml_batch_closed_unsent(sptr);
    return 0;
  }
  face = (IsBouncerAlias(sptr) && cli_alias_primary(sptr))
         ? cli_alias_primary(sptr) : sptr;

  /* Generate ONE base msgid for the entire multiline batch.
   * Each line will get this base msgid with a sequence suffix: base:00, base:01, etc.
   * This ensures all lines can be retrieved together via CHATHISTORY by msgid prefix.
   */
  generate_msgid(batch_base_msgid, sizeof(batch_base_msgid));

  /* Split, now the batch is accepted, every line whose relayed form
   *   ":<nick>!<user>@<host> <PRIVMSG|NOTICE> <target> :<text>"
   * passes 510 bytes into draft/multiline-concat parts (ml_split_lines),
   * so the joined message is byte-identical to the client's instead of
   * losing each long line's tail to the output cut.  The room is the
   * single-line relay's (relay_text_budget); for a DM it is also the
   * session echo's BX frame (relay_dm_text_budget), which carries the
   * lines to the sender's devices on other servers.  Done before any
   * delivery, so every path below -- multiline and fallback delivery,
   * the echo, ML / BX M to other servers, the stored record, web push --
   * walks the same lines.  Not for a service: the way to a service is
   * never multiline, so each part would reach it as a PRIVMSG of its own
   * and the tail would run as a command; its lines go as before.
   *
   * The split adds no byte to the joined message, so the byte limit is
   * unchanged (and the meter's price is the lines as received).  The line count is the split
   * result's: MULTILINE_MAX_LINES is what we advertise to other servers
   * and the most they accept from us (add_s2s_multiline_message drops
   * lines past the network maximum), so a batch that passes it only once
   * split is refused here.  The client cannot predict the split, so a
   * batch within the advertised max-lines can be refused (owner's call;
   * the alternative is to count the client's lines and give S2S a larger
   * allowance). */
  {
    size_t room = 0;
    int max_lines = feature_int(FEAT_MULTILINE_MAX_LINES);
    int lines;

    if (is_channel)
      room = relay_text_budget(sptr, cmd_str, strlen(chptr->chname), 0);
    else if (!IsServiceClient(acptr))
      room = relay_dm_text_budget(sptr, cmd_str, acptr,
                                  strlen(batch_base_msgid),
                                  strlen(con_ml_client_tags(con)), 1);
    lines = ml_split_lines(con_ml_messages(con), room);
    con_ml_msg_count(con) = lines;
    if (lines > max_lines) {
      send_fail_ctx(sptr, "BATCH", "MULTILINE_MAX_LINES",
                    "Too many lines in multiline batch once lines too long "
                    "to relay are split", "%d", max_lines);
      ml_batch_closed_unsent(sptr);
      return 0;
    }
  }

  /* Certain to be delivered: charge the meter its price (admitted by
   * ml_batch_refused() above, in this same call), to the connection's
   * clock and the account's.  Before anything below reveals, adds a
   * target or delivers: a batch refused above was not charged. */
  batch_meter_charge(&cli_batch_meter(sptr), batch_meter_account(sptr),
                     BATCH_METER_MULTILINE, con_ml_cost(con),
                     batch_meter_window(BATCH_METER_MULTILINE),
                     batch_meter_clamp_for(sptr, BATCH_METER_MULTILINE),
                     CurrentTime);

  /* Accepted.  The echo carries the label from here (not the armed one).
   * What the single-line relay does for an accepted message before it is
   * delivered, once for the batch: the sanitiser's WARN; for a channel,
   * reveal a delayed-join sender (members see its JOIN before the
   * message); for a user, RPL_AWAY (PRIVMSG) and the target's free reply
   * (relay_private_accepted). */
  /* The batch's label stays armed: the whole answer -- the WARN, RPL_AWAY,
   * the echo, the fallback WARN, or an ACK -- goes out under it, at the end
   * (ml_answer), when every line of it is known. */
  if (is_channel) {
    /* Named after the batch's msgid, minted above (it mints no id of
     * its own, so the time read below is still the batch's mint time). */
    struct Membership *member = find_member_link(chptr, sptr);
    if (member && IsDelayedJoin(member))
      RevealDelayedJoin(member, batch_base_msgid);
  } else {
    /* Silenced too (#227): RPL_AWAY as for any batch -- the target's away
     * state is public, so a missing 301 would tell the sender. */
    away_reply = !is_notice && cli_user(acptr) && cli_user(acptr)->away;
    /* Not silenced: the target never sees a silenced batch, so it gets
     * no free reply to the sender either. */
    if (MyUser(acptr) && !silenced)
      add_target(acptr, sptr);
  }

  /* ONE time for the whole batch: the msgid's own mint time, read right
   * after the mint (the truncation notices mint again later).  Row, live
   * @time, S2S @time and ml_content all use it -- this used to be four
   * different times under one msgid (audit 2026-09-06 #12). */
  char batch_timebuf[32];
  uint64_t batch_time_ms = history_event_time_ms(NULL);
  ms_to_time_tag(batch_timebuf, sizeof(batch_timebuf), batch_time_ms);

  /* Set global time override so all send.c tag formatters use the same
   * timestamp as the batch opener. Cleared at the end of this function. */
  sendcmdto_set_client_time(batch_timebuf);

  /* Pre-compute paste URL once for all fallback paths.
   * The paste secret is captured for later atomic storage in history_store_multiline.
   */
  char batch_paste_secret[12] = "";
  const char *batch_paste_url = NULL;
  static char batch_paste_url_buf[256];
  {
    /* Silenced: no URL.  Its content is stored with the history row in
     * the store, which a silenced batch does not have (its row is
     * remembered in memory, for the sending connection alone), so a URL
     * given to the sender's own legacy devices would be a dead link. */
    const char *url = silenced ? NULL
        : generate_paste_url(batch_base_msgid,
                             batch_paste_secret, sizeof(batch_paste_secret));
    if (url) {
      ircd_strncpy(batch_paste_url_buf, url, sizeof(batch_paste_url_buf) - 1);
      batch_paste_url = batch_paste_url_buf;
    }
  }

  /* Deliver to recipients */
  if (is_channel) {
    /* For each member of the channel */
    for (member = chptr->members; member; member = member->next_member) {
      struct Client *to = member->user;

      if (to == sptr)
        continue;  /* Skip sender (handle echo-message separately) */

      /* The members a single line reaches (the channel relay's filter,
       * channel_member_skipped): not a zombie, not +d, not behind a
       * bursting server, not one that SILENCEs the sender's face on
       * channel messages; and, here, not a device whose profile hides the
       * channel.  A remote member filtered out reads nothing, so it is
       * not counted for the WARN either (its server filters it again). */
      if (channel_member_skipped(face, member, SKIP_DEAF | SKIP_BURST))
        continue;

      if (!MyConnect(to)) {
        /* Delivered by the S2S relay below.  Counted for the sender's
         * WARN when the way to its server does not carry ML: it gets the
         * fallback, from us or from the last server that takes ML.  Not
         * a service client (a channel service sits in every registered
         * channel and would raise the WARN on every batch). */
        if (!IsServiceClient(to)
            && !ml_route_carries_multiline(cli_user(to)->server))
          fallback_count++;
        continue;
      }

      if (!persistence_channel_visible(to, chptr->chname))
        continue;

      /* With aliases, each connection is a separate Client with its own caps.
       * CapActive checks the client's own capabilities directly. */
      if (MultilineInUse(to)) {
        /* Send as batch to supporting client */
        char batchid[BATCH_REF_SIZE];
        int use_tags = CapActive(to, CAP_MSGTAGS);

        batch_ref_make(batchid, sizeof(batchid), cli_yxx(cli_user(sptr)->server),
                      cli_yxx(sptr), con_batch_seq(cli_connect(to))++);

        /* Per IRCv3 multiline spec, server tags (time, msgid, account) and
         * client-only tags go on the BATCH + opener, not inner messages. */
        {
          char tagbuf[512];
          int taglen = format_batch_open_tags(tagbuf, sizeof(tagbuf), to, sptr,
                         batch_timebuf, batch_base_msgid, NULL,
                         con_ml_client_tags(con));
          /* User-source BATCH opener per IRCv3 multiline spec. */
          if (taglen)
            sendrawto_one(to, "%s:%s!%s@%s BATCH +%s draft/multiline %s",
                          tagbuf, cli_name(sptr), cli_user(sptr)->username,
                          get_displayed_host(sptr), batchid, chptr->chname);
          else
            sendcmdto_one(sptr, CMD_BATCH_CMD, to, "+%s draft/multiline %s",
                          batchid, chptr->chname);
        }

        for (lp = con_ml_messages(con); lp; lp = lp->next) {
          int concat = lp->value.cp[0];
          char *text = lp->value.cp + 1;

          if (concat) {
            sendrawto_one(to, "@batch=%s;draft/multiline-concat :%s!%s@%s %s %s :%s",
                          batchid, cli_name(sptr), cli_user(sptr)->username,
                          get_displayed_host(sptr), cmd_str, chptr->chname, text);
          } else {
            sendrawto_one(to, "@batch=%s :%s!%s@%s %s %s :%s",
                          batchid, cli_name(sptr), cli_user(sptr)->username,
                          get_displayed_host(sptr), cmd_str, chptr->chname, text);
          }
        }

        sendcmdto_one(sptr, CMD_BATCH_CMD, to, "-%s", batchid);
      } else {
        /* Fallback: send as individual messages to primary.  If
         * recipient has +M (multiline expand), send full expansion;
         * otherwise use bounded preview + truncation NOTICE.
         * fallback_count ticks for the sender's WARN message either
         * way (recipient saw a fallback experience). */
        int total_lines = con_ml_msg_count(con);

        fallback_count++;  /* Count for sender WARN notification */

        if (HasFlag(to, FLAG_MULTILINE_EXPAND)) {
          /* User opted in with +M: send all lines without truncation. */
          for (lp = con_ml_messages(con); lp; lp = lp->next) {
            char *text = lp->value.cp + 1;
            if (is_notice)
              sendcmdto_one(sptr, CMD_NOTICE, to, "%H :%s", chptr, text);
            else
              sendcmdto_one(sptr, CMD_PRIVATE, to, "%H :%s", chptr, text);
          }
        } else {
          /* Preview + paste URL fallback for legacy clients */
          send_multiline_fallback(sptr, to, NULL, batch_base_msgid,
                                   con_ml_messages(con), total_lines, 1, chptr,
                                   batch_paste_url, con_ml_client_tags(con), is_notice,
                                   batch_time_ms);
        }
      }

    }

    /* The echo to the sender (echo-message) is part of the batch's
     * answer, sent with the rest of it at the end (ml_answer): every line
     * of the answer is known only then.  Aliases receive the message
     * through channel delivery above; PM echo for aliases is handled by
     * bounce_echo_pm_to_session. */
    echo_wanted = ml_echo_wanted(sptr);
  } else {
    /* Private message to user.
     *
     * Delivery model: the originating-server m_batch path is responsible
     * for delivering a multiline DM to every local recipient that needs
     * to see it.  That set is:
     *
     *   1. The primary recipient (acptr) if local.
     *   2. Each local alias of acptr's session — bouncer "forward".
     *   3. Each local member of sptr's session, except sptr — bouncer
     *      "echo" (so the sender's other connections see the outgoing
     *      DM in their conversation window).
     *   4. sptr itself if echo-message is negotiated.
     *
     * For each of those targets, deliver_multiline_dm_to_one() emits
     * either a proper draft/multiline BATCH wrapper (preserving concat
     * semantics) or, for capability-poor targets, the legacy preview
     * + truncation fallback.  Wire target controls what appears as the
     * inner PRIVMSG/NOTICE target — the alias's own nick for forward,
     * the original recipient's nick for echo so the sender's-side
     * clients route the lines into the conversation window.
     *
     * Remote recipients (acptr or its aliases on another server) and
     * remote sender-session members are NOT handled here — they are
     * delivered by the S2S relay block below (CMD_MULTILINE / fallback
     * PRIVMSGs) and, for aliases, by the cross-server bouncer transfer
     * (BX E) which is single-line today.  Cross-server multiline alias
     * mirroring is future work.
     */
    if (!silenced)
      fallback_count += deliver_multiline_dm_to_one(sptr, acptr, acptr,
                                batch_base_msgid, batch_timebuf,
                                batch_paste_url, is_notice, cmd_str,
                                0 /* no label preservation for delivery */);
    else if (MyConnect(acptr) ? !MultilineInUse(acptr)
             : (!IsServiceClient(acptr)
                && !ml_route_carries_multiline(cli_user(acptr)->server)))
      /* Silenced: the fallback WARN the target would have caused, so its
       * absence does not tell the sender (#227); its devices are counted
       * below. */
      fallback_count++;

    /* Forward to acptr's session aliases: the target's other devices.
     * Skip sptr itself: when sender and recipient are aliases of the same
     * session, primary delivery already covers acptr, and forwarding to
     * sptr would echo the sender's own message back to itself.
     *
     * This server serves every device of the target, once, each in the
     * best form its route and caps allow; no other server forwards a
     * multiline DM to aliases (deliver_s2s_multiline_batch never did, and
     * a server passing the ,F fallback lines on skips
     * bounce_forward_pm_to_aliases for them).
     *
     * - Local alias: a batch or the client fallback
     *   (deliver_multiline_dm_to_one).
     * - Remote alias, addressed by its NUMERIC (never by nick: an alias
     *   carries its primary's nick and is not in the nick hash, so a batch
     *   "to <nick>" was delivered to the primary again -- twice -- and
     *   never to the alias):
     *   - with draft/multiline + batch + echo-message (its replicated
     *     BX U caps): a BX M batch, the numeric-addressed multiline frame
     *     every fork server already delivers (its receiver serves only an
     *     echo-message connection, hence the third cap);
     *   - otherwise, or with its caps not known yet: the single-line
     *     fallback with the ,F mark, addressed to the alias's numeric
     *     (ml_send_dm_fallback), which any fork server delivers.  A
     *     multiline-capable device without echo-message gets the
     *     fallback: the ML start line names its target by nick, and a
     *     numeric there would be dropped by every server built before
     *     this change. */
    /* Silenced (#227): nothing goes to the devices, but each one counts
     * toward the fallback WARN as it would have, so the WARN's absence
     * does not tell the sender. */
    if (IsAccount(acptr) && !IsBouncerAlias(acptr)) {
      struct BouncerSession *acptr_sess = bounce_get_session(acptr);
      if (acptr_sess && acptr_sess->hs_alias_count > 0) {
        struct Client *fwd_source =
            (IsBouncerAlias(sptr) && cli_alias_primary(sptr))
            ? cli_alias_primary(sptr) : sptr;
        int i;
        for (i = 0; i < acptr_sess->hs_alias_count; i++) {
          struct Client *alias = findNUser(acptr_sess->hs_aliases[i].ba_numeric);
          unsigned int caps = acptr_sess->hs_aliases[i].ba_caps;

          if (!alias || alias == acptr || alias == sptr || !IsBouncerAlias(alias))
            continue;
          if (silenced) {
            if (MyConnect(alias) ? !MultilineInUse(alias)
                : !(acptr_sess->hs_aliases[i].ba_caps_known
                    && (caps & BX_CAP_DRAFT_MULTILINE) && (caps & BX_CAP_BATCH)
                    && (caps & BX_CAP_ECHO_MESSAGE)))
              fallback_count++;
            continue;
          }
          if (MyConnect(alias)) {
            fallback_count += deliver_multiline_dm_to_one(sptr, alias, alias,
                                        batch_base_msgid, batch_timebuf,
                                        batch_paste_url, is_notice, cmd_str,
                                        0);
          } else if (acptr_sess->hs_aliases[i].ba_caps_known
                     && (caps & BX_CAP_DRAFT_MULTILINE) && (caps & BX_CAP_BATCH)
                     && (caps & BX_CAP_ECHO_MESSAGE)) {
            /* Wire target acptr: the alias's own conversation (it carries
             * acptr's nick).  Index -(2 + i) keeps the batch ids apart
             * from the echo loop's (i, and -1 for the primary). */
            emit_bxm_to_remote_member(alias, acptr_sess->hs_aliases[i].ba_numeric,
                                      fwd_source, acptr, con, is_notice,
                                      batch_base_msgid, batch_time_ms,
                                      batch_paste_url, -(2 + i));
          } else {
            fallback_count++;
            ml_send_dm_fallback(sptr, alias, con_ml_messages(con),
                                con_ml_client_tags(con), is_notice,
                                batch_time_ms, batch_base_msgid,
                                batch_paste_url);
          }
        }
      }
    }

    /* Echo to sptr's session members (primary + other aliases),
     * skipping sptr itself and skipping any member that IS acptr (those
     * already received the message via primary delivery — echoing
     * again would duplicate).  Wire target = acptr so the alias's
     * client routes the conversation into the right window.
     *
     * Local members: proper batch via deliver_multiline_dm_to_one.
     * Remote members on multiline-capable servers: BX M batch (the
     * bouncer-aware multiline echo token, see emit_bxm_to_remote_member
     * above and bounce_alias_multiline_echo on the receive side).
     * Remote members on legacy bouncer servers: per-line BX E.  BX E/M
     * "from" is sender_primary per the bouncer-session convention —
     * session messages present canonically as primary regardless of
     * which alias actually sent them. */
    {
      struct Client *sender_primary;
      const char *bx_tok = is_notice ? TOK_NOTICE : TOK_PRIVATE;
      if (IsBouncerAlias(sptr) && cli_user(sptr)
          && cli_user(sptr)->alias_primary)
        sender_primary = cli_user(sptr)->alias_primary;
      else
        sender_primary = sptr;

      if (IsAccount(sender_primary)) {
        struct BouncerSession *sender_sess = bounce_get_session(sender_primary);
        /* Echo to primary if sender is an alias and primary != acptr
         * (avoid double-delivery on self-session DM). */
        /* Session echoes go only to connections that negotiated
         * echo-message (see bounce_echo_pm_to_session): a client without
         * it files a self-sourced PRIVMSG under its source, i.e. a query
         * with the user's own nick.  Remote members are pre-filtered by
         * the replicated BX_CAP_ECHO_MESSAGE where known and gated again
         * on the receiving server. */
        if (sender_primary != sptr && sender_primary != acptr) {
          if (MyConnect(sender_primary)) {
            if (CapActive(sender_primary, CAP_ECHOMSG))
              deliver_multiline_dm_to_one(sptr, sender_primary, acptr,
                                          batch_base_msgid, batch_timebuf,
                                          batch_paste_url, is_notice, cmd_str,
                                          0);
          } else if (IsMultiline(cli_from(sender_primary))) {
            char primary_nn[6];
            ircd_snprintf(0, primary_nn, sizeof(primary_nn), "%s%s",
                          NumNick(sender_primary));
            emit_bxm_to_remote_member(sender_primary, primary_nn,
                                      sender_primary, acptr, con,
                                      is_notice, batch_base_msgid,
                                      batch_time_ms, batch_paste_url,
                                      -1 /* sentinel: not in alias loop */);
          } else {
            char rcpt_nn[6];
            int first_line = 1;
            ircd_snprintf(0, rcpt_nn, sizeof(rcpt_nn), "%s%s",
                          NumNick(sender_primary));
            /* The first line carries the msgid, and with it the
             * client tags and time in its tag region (#229); later
             * lines carry "*" and neither. */
            for (lp = con_ml_messages(con); lp; lp = lp->next) {
              char *text = lp->value.cp + 1;
              if (*text == '\0')
                continue;
              sendcmdto_one_region(&me, CMD_BOUNCER_TRANSFER, sender_primary,
                  batch_time_ms, first_line ? batch_base_msgid : "*",
                  first_line ? con_ml_client_tags(con) : NULL,
                  "E %s %s%s %s %s %s :%s",
                  rcpt_nn, NumNick(sender_primary), bx_tok,
                  cli_name(acptr),
                  first_line ? batch_base_msgid : "*", text);
              first_line = 0;
            }
          }
        }
        /* Echo to other aliases. */
        if (sender_sess && sender_sess->hs_alias_count > 0) {
          int i;
          for (i = 0; i < sender_sess->hs_alias_count; i++) {
            struct Client *member =
              findNUser(sender_sess->hs_aliases[i].ba_numeric);
            int member_use_bxm;
            if (!member || member == sptr || member == acptr
                || !IsBouncerAlias(member))
              continue;
            if (MyConnect(member) ? !CapActive(member, CAP_ECHOMSG)
                : (sender_sess->hs_aliases[i].ba_caps_known
                   && !(sender_sess->hs_aliases[i].ba_caps & BX_CAP_ECHO_MESSAGE)))
              continue;
            /* Pick BX M when the alias's actual cap state is known
             * and includes both DRAFT_MULTILINE and BATCH.  Fall back
             * to the link-level IsMultiline proxy if the alias's home
             * server hasn't yet broadcast a BX U caps= for it (burst
             * race or older fork without per-alias cap discovery). */
            if (sender_sess->hs_aliases[i].ba_caps_known) {
              unsigned int caps = sender_sess->hs_aliases[i].ba_caps;
              member_use_bxm = (caps & BX_CAP_DRAFT_MULTILINE)
                               && (caps & BX_CAP_BATCH);
            } else {
              member_use_bxm = IsMultiline(cli_from(member));
            }
            if (MyConnect(member)) {
              deliver_multiline_dm_to_one(sptr, member, acptr,
                                          batch_base_msgid, batch_timebuf,
                                          batch_paste_url, is_notice, cmd_str,
                                          0);
            } else if (member_use_bxm) {
              emit_bxm_to_remote_member(member,
                                        sender_sess->hs_aliases[i].ba_numeric,
                                        sender_primary, acptr, con,
                                        is_notice, batch_base_msgid,
                                        batch_time_ms, batch_paste_url, i);
            } else {
              int first_line = 1;
              /* First line: msgid, client tags and time (#229). */
              for (lp = con_ml_messages(con); lp; lp = lp->next) {
                char *text = lp->value.cp + 1;
                if (*text == '\0')
                  continue;
                sendcmdto_one_region(&me, CMD_BOUNCER_TRANSFER, member,
                    batch_time_ms, first_line ? batch_base_msgid : "*",
                    first_line ? con_ml_client_tags(con) : NULL,
                    "E %s %s%s %s %s %s :%s",
                    sender_sess->hs_aliases[i].ba_numeric,
                    NumNick(sender_primary), bx_tok,
                    cli_name(acptr),
                    first_line ? batch_base_msgid : "*", text);
                first_line = 0;
              }
            }
          }
        }
      }
    }

    /* The echo to the sender (echo-message) is part of the batch's
     * answer, sent with the rest of it at the end (ml_answer). */
    echo_wanted = ml_echo_wanted(sptr);

    /* A remote target: the batch goes as ML lines only when the whole
     * way to the target's server carries ML (ml_route_carries_multiline).
     * Every server forwards ML only to a link that announced it, so a
     * batch handed to a multiline next hop with a legacy hop -- or a fork
     * server with its cap off -- further on stopped there, and the target
     * got nothing.  Otherwise this server sends the fallback itself, as
     * single-line DMs every server forwards (ml_send_dm_fallback): the
     * same code for a legacy server next to us and for one further on. */
    if (!silenced && !MyConnect(acptr)) {
      if (ml_route_carries_multiline(cli_user(acptr)->server)) {
        struct Client *target_server = cli_from(acptr);
        char s2s_batch_id[16];

        ml_s2s_ref(s2s_batch_id, sizeof(s2s_batch_id), sptr, is_notice);
        /* Send ML tokens to capable server.  Every line carries the
         * batch's msgid (unified delivery) and, toward a tag-carrying
         * link, its framing in the tag region (ml_send_line). */
        first = 1;
        for (lp = con_ml_messages(con); lp; lp = lp->next) {
          int concat = lp->value.cp[0];
          char *text = lp->value.cp + 1;

          ml_send_line(sptr, target_server,
                       first ? '+' : (concat ? 'c' : '.'),
                       s2s_batch_id, cli_name(acptr),
                       con_ml_client_tags(con), text,
                       batch_time_ms, batch_base_msgid);
          first = 0;
        }
        ml_send_line(sptr, target_server, '-', s2s_batch_id,
                     cli_name(acptr), NULL, "",
                     batch_time_ms, batch_base_msgid);
      } else {
        /* The target reads the fallback: counted for the WARN, unless it
         * is a service (as in a channel). */
        if (!IsServiceClient(acptr))
          fallback_count++;
        ml_send_dm_fallback(sptr, acptr, con_ml_messages(con),
                            con_ml_client_tags(con), is_notice,
                            batch_time_ms, batch_base_msgid,
                            batch_paste_url);
      }
    }
  }

  /* Alias source rewriting for S2S relay — match relay_channel_message pattern.
   * Use primary numeric so servers without alias support can resolve the sender.
   * CRITICAL: Must use split delivery when primary is remote — sending primary's
   * numeric toward primary's server is fake direction and gets dropped. */
  struct Client *relay_from = sptr;       /* default: alias (or non-alias sender) */
  struct Client *relay_primary = NULL;
  if (IsBouncerAlias(sptr) && cli_alias_primary(sptr)) {
    relay_primary = cli_alias_primary(sptr);
    relay_from = relay_primary;           /* primary numeric for most servers */
  }

  /* Capability-aware S2S relay for channel messages.
   * Send ML tokens to servers that support multiline, fallback PRIVMSGs to legacy.
   * This fixes N² duplication bug: previously we sent fallback per remote user,
   * now we send once per server with appropriate format.
   */
  if (is_channel && chptr) {
    char s2s_batch_id[16];
    int fb_shown, fb_left;   /* the fallback's preview (ml_fallback.h) */
    int max_links = ml_down_count();
    struct Client **links = max_links
        ? (struct Client **)MyMalloc(sizeof(*links) * max_links) : NULL;
    int nlinks = ml_channel_links(chptr, NULL, links, max_links);
    int li;

    ml_fallback_plan(con_ml_messages(con),
                     feature_int(FEAT_MULTILINE_LEGACY_MAX_LINES),
                     &fb_shown, &fb_left);

    ml_s2s_ref(s2s_batch_id, sizeof(s2s_batch_id), sptr, is_notice);

    /* Each server link with a member of the channel behind it, once
     * (ml_channel_links: local members were handled above). */
    for (li = 0; li < nlinks; li++) {
      struct Client *server = links[li];

      /* Split delivery: alias numeric toward primary's server direction
       * to avoid fake direction (primary's server would drop messages
       * appearing to come from its own local client via external link). */
      {
        struct Client *from = relay_from;
        if (relay_primary && cli_from(relay_primary) == server)
          from = sptr;  /* use alias numeric toward primary's server */

      if (IsMultiline(server)) {
        /* Send ML tokens to capable servers.  Every line carries the
         * batch's msgid, which the receiving server reuses (unified
         * delivery), and, toward a tag-carrying link, its framing in
         * the tag region (ml_send_line). */
        first = 1;
        for (lp = con_ml_messages(con); lp; lp = lp->next) {
          int concat = lp->value.cp[0];
          char *text = lp->value.cp + 1;

          ml_send_line(from, server,
                       first ? '+' : (concat ? 'c' : '.'),
                       s2s_batch_id, chptr->chname,
                       con_ml_client_tags(con), text,
                       batch_time_ms, batch_base_msgid);
          first = 0;
        }
        ml_send_line(from, server, '-', s2s_batch_id, chptr->chname, NULL,
                     batch_paste_url ? batch_paste_url : "",
                     batch_time_ms, batch_base_msgid);
      } else {
        /* Send fallback PRIVMSGs to legacy servers (once per server,
         * not per user).  Wire is BOUNDED by max_preview + 1 NOTICE: the
         * legacy peer's local users see truncated content.  The batch was
         * priced whole by the meter at its close, whatever reaches them. */
        const struct SLink *fl;
        int sent = 0, units = 0;

        for (fl = ml_fallback_next(con_ml_messages(con), &units, fb_shown); fl;
             fl = ml_fallback_next(fl->next, &units, fb_shown)) {
          const char *text = fl->value.cp + 1;
          if (sent == 0)
            sendcmdto_set_s2s_tags(batch_time_ms, batch_base_msgid);
          if (is_notice)
            sendcmdto_one(from, CMD_NOTICE, server, "%H :%s", chptr, text);
          else
            sendcmdto_one(from, CMD_PRIVATE, server, "%H :%s", chptr, text);
          sent++;
        }

        /* Channel truncation NOTICE: server source (channel system signal).
         * Fresh msgid + tag-aware send so the notice carries msgid/time. */
        if (fb_left > 0) {
          int remaining = fb_left;
          char trunc_msgid[S2S_MSGID_BUFSIZE];
          generate_msgid(trunc_msgid, sizeof(trunc_msgid));
          if (batch_paste_url) {
            /* URL outside the bracket so linkifiers don't grab the ']'. */
            sendcmdto_one_tags_ext(&me, CMD_NOTICE, server, trunc_msgid,
                "%H :[%d more lines] %s",
                chptr, remaining, batch_paste_url);
          } else {
            sendcmdto_one_tags_ext(&me, CMD_NOTICE, server, trunc_msgid,
                "%H :[%d more lines - connect to a multiline-capable server to view]",
                chptr, remaining);
          }
        }
      }
      } /* end split delivery block */
    }
    if (links)
      MyFree(links);
  }

  /* The S2S sends above stamp their lines with the batch's msgid and
   * time through sendcmdto_set_s2s_tags, which also arms the client-facing
   * event time; no send here consumes it.  Left armed, it would be the
   * @time of the next client line anything sends with only a client msgid
   * armed -- an AWAY change, minutes later.  Disarm it with the sends. */
  sendcmdto_set_client_event(NULL, 0);

  /* The sender's answer to the accepted batch, every line of it now known:
   * the sanitiser's WARN, RPL_AWAY (a PRIVMSG batch to an away user), the
   * echo (echo-message; itself one draft/multiline batch), the fallback
   * WARN (legacy recipients got a preview).  labeled-response: one line
   * or one batch -- two or more lines are one labeled-response batch, the
   * echo batch nested in it; one takes the label (the echo batch's BATCH +
   * line carries it); none is a labeled ACK.  The label is the batch's,
   * armed since the send checks (ml_label_arm). */
  {
    int fallback_warn = fallback_count > 0
        && feature_bool(FEAT_MULTILINE_FALLBACK_NOTIFY)
        && CapActive(sptr, CAP_STANDARDREPLIES);
    int lines = utf8_warn + away_reply + echo_wanted + fallback_warn;

    if (lines > 1)
      labeled_batch_start(sptr);
    if (utf8_warn)
      relay_utf8_answer(sptr, cmd_str, RELAY_UTF8_SANITISED, NULL);
    if (away_reply)
      send_reply(sptr, RPL_AWAY, cli_name(acptr),
                 away_text_for(sptr, cli_user(acptr)->away));
    if (echo_wanted) {
      if (is_channel)
        ml_echo_channel(sptr, chptr, cmd_str, is_notice, batch_timebuf,
                        batch_base_msgid, batch_paste_url);
      else
        deliver_multiline_dm_to_one(sptr, sptr, acptr,
                                    batch_base_msgid, batch_timebuf,
                                    batch_paste_url, is_notice, cmd_str,
                                    1 /* the answer's label */);
    }
    if (fallback_warn) {
      char desc[128];
      ircd_snprintf(0, desc, sizeof(desc), "Message truncated for %d legacy recipient%s",
                    fallback_count, fallback_count == 1 ? "" : "s");
      send_warn_with_label(sptr, "BATCH", "MULTILINE_FALLBACK",
                           is_channel ? chptr->chname : cli_name(acptr), desc, NULL);
    }
    if (lines == 0)
      send_labeled_ack(sptr);   /* #225: the batch was answered by nothing */
    labeled_batch_end(sptr);
    ml_label_disarm(sptr, label_armed);
  }

  /* Store multiline batch to history with the base msgid.
   * Concatenate all lines (respecting concat flags) into a single message.
   * This allows CHATHISTORY retrieval by the base msgid.
   */
  log_write(LS_SYSTEM, L_INFO, 0, "multiline: history_is_available=%d, target=%s, msgid=%s",
            history_is_available(), is_channel ? chptr->chname : cli_name(acptr),
            batch_base_msgid);
  /* A silenced batch has no row in the store: that row is the
   * conversation both sides read, and no history reader consults
   * SILENCE.  It is remembered instead for the sending connection alone
   * (chathistory_sender_remember(), below), where and as what the
   * delivered batch would have been stored -- the same gates, pair key,
   * msgid and time, the gap row of a pair that opted out -- so the
   * sender's own CHATHISTORY does not tell.  That memory has no multiline
   * storage: the row keeps all of the batch's lines when they fit one
   * entry's text, else the whole lines that do. */
  if (history_is_available()) {
    /* Compute total content size from batch messages for dynamic allocation */
    size_t total_content = 0;
    char *history_content;
    size_t content_len = 0;
    char sender_mask[256];
    char timestamp[HISTORY_TIMESTAMP_LEN];

    for (lp = con_ml_messages(con); lp; lp = lp->next)
      total_content += strlen(lp->value.cp + 1) + 1;  /* text + separator */
    history_content = (char *)MyMalloc(total_content + 1);

    /* Build sender mask nick!user@host */
    ircd_snprintf(0, sender_mask, sizeof(sender_mask), "%s!%s@%s",
                  cli_name(sptr), cli_user(sptr)->username,
                  get_displayed_host(sptr));

    /* Build concatenated content, respecting concat flags */
    for (lp = con_ml_messages(con); lp; lp = lp->next) {
      int concat = lp->value.cp[0];
      char *text = lp->value.cp + 1;
      size_t text_len = strlen(text);

      /* Add Unit Separator (\x1F) if not concat and not first line.
       * Using \x1F instead of \n avoids base64 encoding overhead in P10 federation
       * while still allowing multiline content to be stored and retrieved.
       * HistServ/chathistory converts \x1F back to newlines when displaying.
       */
      if (content_len > 0 && !concat) {
        history_content[content_len++] = '\x1F';
      }

      memcpy(history_content + content_len, text, text_len);
      content_len += text_len;
    }
    history_content[content_len] = '\0';

    /* Row time = the batch's one event time (see batch_time_ms). */
    history_format_ms(timestamp, sizeof(timestamp), batch_time_ms);

    /* Storage keying + consent.  Channels: store under the channel
     * name gated on +P / +Y.  DMs: store under the IDENTITY PAIR-KEY --
     * the only key the PM query/replay paths ever look up
     * (normalize_pm_target / is_pm_target_for_client).  The old code
     * stored DMs under the recipient NICK (unreachable by any query)
     * and bypassed the PM consent gates entirely. */
    {
      char pm_pairkey[PM_PAIRKEY_BUFSIZE];
      char owner[HTC_OWNER_MAX];
      const char *store_target = NULL;
      int dm_gap = 0;

      /* The row's trim owner: the sender whose account it carries. */
      history_owner_of(owner, sizeof(owner), sptr);

      if (is_channel) {
        /* The storage gate every channel row passes (W5 Task 13): our
         * own user's batch is ours; the CHATHISTORY_REQUIRE_AUTH rule. */
        if (!(chptr->mode.exmode & EXMODE_NOSTORAGE) && !IsNoStorage(sptr)
            && channel_store_wanted(chptr, 1))
          store_target = chptr->chname;
      } else if (IsServer(sptr) || IsServer(acptr)
                 || IsServiceClient(sptr) || IsServiceClient(acptr)) {
        /* Service traffic is not a conversation -- the same gate as the
         * single-line PM store in ircd_relay.c.  Storing it keyed rows on
         * the bot's session id and put that id in every user's TARGETS
         * (audit 2026-09-06 #15). */
        store_target = NULL;
      } else {
        char id_s[S2S_SESSID_BUFSIZE], id_a[S2S_SESSID_BUFSIZE];
        history_pm_identity(sptr, id_s, sizeof(id_s));
        history_pm_identity(acptr, id_a, sizeof(id_a));
        if (ircd_strcmp(id_s, id_a) < 0)
          ircd_snprintf(0, pm_pairkey, sizeof(pm_pairkey), "%s:%s", id_s, id_a);
        else
          ircd_snprintf(0, pm_pairkey, sizeof(pm_pairkey), "%s:%s", id_a, id_s);

        if (!feature_bool(FEAT_CHATHISTORY_PRIVATE))
          ; /* PM history disabled -- no store */
        else if (!IsAccount(sptr) && !IsAccount(acptr))
          ; /* fully-ephemeral pair: no multiline ring exists -- no store
             * (singleline goes to the ephemeral ring; multiline skipping
             * is the conservative parity choice, noted in the plan) */
        else if (
#ifdef USE_ROCKSDB
                 has_pm_optout(sptr) || has_pm_optout(acptr) ||
#endif
                 IsNoStorage(sptr))
          dm_gap = 1; /* consent refused -- keep the msgid resolvable */
        else
          store_target = pm_pairkey;
      }

      if (silenced) {
        /* Only a DM batch is ever silenced.  No paste secret: there is
         * no paste (see batch_paste_url). */
        if (dm_gap || store_target)
          chathistory_sender_remember(sptr, pm_pairkey, cli_name(acptr),
                                      sender_mask,
                                      cli_user(sptr)->account[0] ? cli_user(sptr)->account : NULL,
                                      dm_gap ? HISTORY_GAP : HISTORY_MULTILINE,
                                      dm_gap ? "" : history_content, NULL,
                                      batch_base_msgid, timestamp);
      } else if (dm_gap) {
        history_store_message(batch_base_msgid, timestamp, pm_pairkey,
                              cli_name(acptr), sender_mask,
                              cli_user(sptr)->account[0] ? cli_user(sptr)->account : NULL,
                              HISTORY_GAP, "", NULL, owner);
      } else if (store_target) {
        int store_result = history_store_multiline(batch_base_msgid, timestamp,
                            store_target,
                            is_channel ? NULL : cli_name(acptr),
                            sender_mask,
                            cli_user(sptr)->account[0] ? cli_user(sptr)->account : NULL,
                            history_content, content_len,
                            batch_paste_secret[0] ? batch_paste_secret : NULL,
                            owner);
        (void)store_result;
        log_write(LS_SYSTEM, L_INFO, 0, "multiline: history_store_multiline returned %d for msgid=%s target=%s",
                  store_result, batch_base_msgid, store_target);
      }
    }
    MyFree(history_content);
  }

  /* Web push: the batch is one message -- push its lines (one IRC message
   * per push) to unattended recipients.  Not gated on history, like the
   * single-message triggers in ircd_relay.c.  Skip the list walk and the
   * MyMalloc entirely when the feature is off. */
  if (feature_bool(FEAT_WEBPUSH_NOTIFY) && webpush_store_available() && !silenced) {
    int n = 0, i = 0;
    struct webpush_batch_line *wl;
    char ml_ts[32];

    history_format_ms(ml_ts, sizeof(ml_ts), batch_time_ms);

    for (lp = con_ml_messages(con); lp; lp = lp->next)
      n++;
    wl = (struct webpush_batch_line *)MyMalloc(sizeof(*wl) * n);
    for (lp = con_ml_messages(con); lp; lp = lp->next, i++) {
      wl[i].concat = lp->value.cp[0];
      wl[i].text = lp->value.cp + 1;
    }
    webpush_notify_multiline(sptr, is_channel ? chptr : NULL,
                             is_channel ? NULL : acptr,
                             wl, n, batch_base_msgid, ml_ts, is_notice);
    MyFree(wl);
  }

  /* Clear the time override set at the start of this function */
  sendcmdto_set_client_time(NULL);

  clear_multiline_batch(con);
  return 0;
}

/*
 * m_batch - client message handler for BATCH command
 *
 * Handles BATCH start/end for multiline messages from clients.
 *
 * parv[0] = sender prefix
 * parv[1] = +batchid type target OR -batchid
 *
 * For draft/multiline:
 *   BATCH +id draft/multiline #channel
 *   BATCH -id
 */

/** The longest client batch reference accepted (is_valid_batch_reftag():
 * BATCH_METER_REF_MAX, batch_meter.h, the one definition), and so the
 * longest one a FAIL BATCH reply echoes (batch_echo_param()). */
#define BATCH_REFTAG_MAX BATCH_METER_REF_MAX
/** The longest batch type a FAIL BATCH UNKNOWN_TYPE echoes
 * (batch_echo_param()); no existing constant bounds a batch type. */
#define BATCH_TYPE_ECHO_MAX 64

/** Validate batch reference tag per IRCv3 client-batch spec.
 * Must match [a-zA-Z0-9_:-]{1,64}, and may not start with ':': every reply
 * that names the batch (TIMEOUT, RATE_LIMIT_EXCEEDED, ...) sends its
 * reference as a middle parameter, which a client would read as the
 * trailing one.
 */
static int is_valid_batch_reftag(const char *tag)
{
  const char *p;
  int len = 0;

  if (!tag || !*tag || *tag == ':')
    return 0;

  for (p = tag; *p; p++) {
    if (!IsAlnum(*p) && *p != '_' && *p != ':' && *p != '-')
      return 0;
    if (++len > BATCH_METER_REF_MAX)
      return 0;
  }

  return 1;
}

/** An opening of @a type was refused (the limit on openings, a bad
 * reference, a missing parameter once the type is known): for a
 * draft/multiline opening the lines the client sends behind it are dead
 * lines -- its tail begins, so they stay dead even should the client drop
 * the capability meanwhile.  Another type: nothing. */
static void ml_opening_refused(struct Connection *con, const char *type)
{
  if (type && 0 == ircd_strcmp(type, "draft/multiline"))
    ml_tail_start(con);
}

/** Open @a sptr's client multiline batch: reference @a ref (without
 * its "+"), target @a target, and the opening line's label and client-only
 * tags. */
static void ml_batch_begin(struct Client *sptr, const char *ref,
                           const char *target)
{
  struct Connection *con = cli_connect(sptr);

  /* ircd_strncpy() is strlcpy(): given the buffer's size it keeps one
   * byte less than that, which is the longest value accepted -- a 64-byte
   * reference (is_valid_batch_reftag()), a CHANNELLEN-byte target.  Given
   * one less, it cut each by a byte, and no member's tag matched. */
  ircd_strncpy(con_ml_batch_id(con), ref, sizeof(con->con_ml_batch_id));
  ircd_strncpy(con_ml_target(con), target, sizeof(con->con_ml_target));

  con_ml_messages(con) = NULL;
  con_ml_msg_count(con) = 0;
  con_ml_total_bytes(con) = 0;
  con_ml_cost(con) = 0;
  con_ml_dead_cost(con) = 0;
  con_ml_batch_start(con) = CurrentTime;
  /* A new batch, whatever its reference: parse_client() tells it from the
   * one a BATCH line's handler found open by this count. */
  con_batch_opened(con)++;
  /* The batch's command is not known until its first line.  Only
   * clear_multiline_batch() set this to "not set" (-1); a new
   * Connection is zeroed, which reads as PRIVMSG, so a connection's
   * first batch could not be a NOTICE batch ("Cannot mix PRIVMSG and
   * NOTICE").  Every batch starts unset. */
  con_ml_is_notice(con) = -1;

  /* Save the label from BATCH +id for labeled-response echo.
   * Suppress generic ACK — the label will be attached to the echo batch
   * when process_multiline_batch() delivers the content. */
  if (cli_label(sptr)[0]) {
    ircd_strncpy(con_ml_label(con), cli_label(sptr),
                 sizeof(con->con_ml_label));   /* the whole label */
    cli_label_responded(sptr) = 1;  /* Suppress generic ACK */
  } else {
    con_ml_label(con)[0] = '\0';
  }

  /* Save client-only tags from BATCH open for relay to recipients */
  if (cli_client_tags(sptr)[0]) {
    ircd_strncpy(con_ml_client_tags(con), cli_client_tags(sptr),
                 sizeof(con->con_ml_client_tags));
  } else {
    con_ml_client_tags(con)[0] = '\0';
  }
}

/** What a FAIL BATCH reply echoes for client-supplied @a param (a
 * reference that has not passed is_valid_batch_reftag(), or a batch type):
 * @a param itself when it can be sent whole as a middle parameter -- not
 * empty, not starting with ':', at most @a max bytes, every byte printable
 * ASCII (0x21-0x7e: no space, no control byte, no DEL, nothing from 0x80,
 * so no UTF-8 either) -- else "*", so the reply line is neither cut short
 * nor read with other parameters than the ones sent, and carries no byte
 * the client did not need echoed. */
static const char *batch_echo_param(const char *param, size_t max)
{
  const unsigned char *p;
  size_t len = 0;

  if (EmptyString(param) || param[0] == ':')
    return "*";
  for (p = (const unsigned char *)param; *p; p++)
    if (*p < 0x21 || *p > 0x7e || ++len > max)
      return "*";
  return param;
}

/** A metadata batch may be opened by @a sptr now: it has
 * evilnet.github.io/metadata-batch in use (MetadataBatchInUse()), it has
 * batch too -- the answer is a server-initiated batch holding nested
 * batches, which only batch lets it receive (the specification,
 * "Dependencies") -- and the capability is offered now
 * (MetadataBatchOffered(): its switch on, METADATA_BATCH_MAX_LINES above
 * 0, a metadata capability offered).  A client without cap-notify keeps
 * its active bits after the capability is withdrawn; withdrawn means off.
 * batch is tested here on the connection's own set (CapOwnHas()); it is
 * also part of MetadataBatchInUse() through MetadataAware(), whose
 * CapActive() reads cli_active, the same set today
 * (bounce_recompute_session_caps()) -- this states the requirement at the
 * open whatever cli_active becomes.  A client without batch is therefore
 * not using the capability at all: its opening is refused as an unknown
 * type (m_batch()), its batch= tags are not read (parse_client()), and its
 * METADATA lines get what any METADATA from a registered client without
 * batch gets, 421 (m_metadata()) -- nothing is set. */
static int md_batch_open_allowed(struct Client *sptr)
{
  return MetadataBatchInUse(sptr) && CapOwnHas(sptr, CAP_BATCH)
      && MetadataBatchOffered();
}

/** Count the opening of a client batch (@a batch_ref, a valid reference)
 * against BATCH_RATE_LIMIT, the opens a connection may make a minute --
 * m_batch() for every type it takes, mr_batch() for a metadata batch taken
 * before registration: ONE count per connection for both kinds, whichever
 * handler took the line.  An opening counts once its type is known and its
 * reference is valid, whether or not it is refused after (its target, or
 * the meter at its close): the count bounds the batches a minute that can
 * be read and thrown away.  Over the limit the opening is refused
 * RATE_LIMIT_EXCEEDED <ref>; a metadata batch's (@a md_open) through the
 * one refusal path (metadata_batch_fail()), so the lines tagged with it are
 * dead lines (metadata_dead_line()).
 * @return 1 refused (answered), 0 counted. */
static int batch_open_rate_limited(struct Client *sptr, const char *batch_ref,
                                   int md_open)
{
  struct Connection *con = cli_connect(sptr);
  int rate_limit = feature_int(FEAT_BATCH_RATE_LIMIT);

  if (rate_limit <= 0)
    return 0;
  /* Reset counter if we're in a new minute */
  if (CurrentTime - con_batch_minute(con) >= 60) {
    con_batch_minute(con) = CurrentTime;
    con_batch_count(con) = 0;
  }
  if (con_batch_count(con) >= rate_limit) {
    if (md_open)
      metadata_batch_fail(sptr, batch_ref, "RATE_LIMIT_EXCEEDED",
                          batch_ref, "Too many batches per minute");
    else
      send_fail(sptr, "BATCH", "RATE_LIMIT_EXCEEDED", batch_ref,
                "Too many batches per minute");
    return 1;
  }
  con_batch_count(con)++;
  return 0;
}

/** Count the opening of a client batch @a batch_ref that is refused
 * anyway (opened with no target, batch_open_no_target()): counted as
 * batch_open_rate_limited() counts one when its reference is valid and the
 * limit not reached; never answered here (the refusal is the caller's). */
static void batch_open_counted(struct Client *sptr, const char *batch_ref)
{
  struct Connection *con = cli_connect(sptr);
  int rate_limit = feature_int(FEAT_BATCH_RATE_LIMIT);

  if (rate_limit <= 0 || !is_valid_batch_reftag(batch_ref))
    return;
  if (CurrentTime - con_batch_minute(con) >= 60) {
    con_batch_minute(con) = CurrentTime;
    con_batch_count(con) = 0;
  }
  if (con_batch_count(con) < rate_limit)
    con_batch_count(con)++;
}

/** An opening with no target, "BATCH +<ref> <type>" (m_batch()), counted
 * against BATCH_RATE_LIMIT when its type is a client batch's and its
 * reference is valid (batch_open_counted()), as every opening is.  A
 * metadata batch (@a md_open: one the client may open now) fails as a
 * batch (the specification, "Errors": any other error is
 * METADATA_BATCH_INVALID), so the lines tagged with it are dead lines
 * (metadata_dead_line()), not run one by one.  A draft/multiline opening
 * is answered 461, as before, and its tail begins as at every refused
 * opening (ml_opening_refused()): its members may still arrive.
 * @return What m_batch() returns. */
static int batch_open_no_target(struct Client *sptr, const char *batch_ref,
                                const char *batch_type, int md_open)
{
  if (md_open && !EmptyString(batch_ref)) {
    batch_open_counted(sptr, batch_ref);
    metadata_batch_fail(sptr, batch_ref, "METADATA_BATCH_INVALID", NULL,
                        "Invalid metadata batch");
    return 0;
  }
  if (batch_type && 0 == ircd_strcmp(batch_type, "draft/multiline")
      && !EmptyString(batch_ref))
    batch_open_counted(sptr, batch_ref);
  ml_opening_refused(cli_connect(sptr), batch_type);
  return send_reply(sptr, ERR_NEEDMOREPARAMS, "BATCH");
}

/** @a batch_ref (without its '+' or '-') is not a valid reference tag
 * (is_valid_batch_reftag()): refused FAIL BATCH INVALID_REFTAG, the
 * reference echoed when it can be (batch_echo_param()).  The opening of a
 * metadata batch (@a md_start, whether or not the client may open one now)
 * records it as the connection's dead reference (con_dead_batch_id), so a
 * PRIVMSG or NOTICE tagged with it is dropped (m_privmsg()); its METADATA
 * lines and its BATCH - are dead lines (metadata_dead_line()).  For a
 * client that may open one now (md_batch_open_allowed()) the metadata
 * tail begins too, as at every other refused metadata opening
 * (metadata_batch_fail()): the lines behind it keep the dead rule and the
 * room.  Not counted against BATCH_RATE_LIMIT (the reference is not
 * valid).
 * m_batch() for every BATCH, mr_batch() for an opening it would otherwise
 * take.
 * @return 1 refused (answered), 0 valid. */
static int batch_reftag_refused(struct Client *sptr, const char *batch_ref,
                                int md_start)
{
  if (is_valid_batch_reftag(batch_ref))
    return 0;
  send_fail(sptr, "BATCH", "INVALID_REFTAG",
            batch_echo_param(batch_ref, BATCH_REFTAG_MAX),
            "Invalid batch reference tag");
  if (md_start) {
    con_dead_batch_set(cli_connect(sptr), batch_ref);
    if (md_batch_open_allowed(sptr))
      batch_tail_start(cli_connect(sptr), BATCH_METER_METADATA);
  }
  return 1;
}

/** A metadata batch may be taken from @a sptr before registration: the
 * window of the capability's before-connect token (the specification,
 * "Sent by clients").  METADATA_BATCH_BEFORE_CONNECT on (the token is
 * advertised); the client may open a metadata batch at all
 * (md_batch_open_allowed(): the capability, a metadata capability and
 * batch in use, the capability offered); it holds a login completed by a
 * SASL exchange on this connection -- the 903: IsSASLComplete() with a
 * SASL account, and not a login made by REGISTER, which sets the same
 * flag and account (sasl_auth.c) and marks itself FLAG_REGLOGIN; and it
 * has not sent CAP END (auth_cap_end_received()).  mr_batch() takes a
 * batch here only; the receive queue's room for one batch in flight
 * before registration is given here only too (s_bsd.c, batch_room()). */
int md_batch_prereg_window(struct Client *sptr)
{
  return feature_bool(FEAT_METADATA_BATCH_BEFORE_CONNECT)
      && md_batch_open_allowed(sptr)
      && IsSASLComplete(sptr) && !HasFlag(sptr, FLAG_REGLOGIN)
      && cli_saslaccount(sptr)[0]
      && !auth_cap_end_received(sptr);
}

/*
 * mr_batch - BATCH from a connection that has not completed registration
 *
 * One client batch is taken before registration: a metadata batch
 * (evilnet.github.io/metadata-batch) of SUB and UNSUB lines on "*", inside
 * the window of the capability's before-connect token -- after the 903 of
 * a SASL login, before CAP END (md_batch_prereg_window()).  Everything
 * else stays as it was:
 *
 *  - every BATCH that is neither the opening nor the end of a metadata
 *    batch from a connection with the capability in use
 *    (MetadataBatchInUse()) is ignored, as m_ignore() would -- a
 *    draft/multiline batch among them: multiline is not taken before
 *    registration;
 *  - "BATCH -<ref>" of the open metadata batch is judged by the meter and
 *    applied and answered (metadata_batch_close(): the -sub batch, named by
 *    the nick or "*"), or refused METADATA_BATCH_COOLDOWN <seconds>.  Every
 *    other end is answered with nothing (the parser drops a dead one,
 *    metadata_dead_line());
 *  - an opening outside the window, or with no target, is refused as a
 *    batch: FAIL BATCH METADATA_BATCH_INVALID (metadata_batch_fail()), so
 *    its METADATA lines are dead lines (metadata_dead_line()) rather than
 *    run one by one as the ordinary pre-registration SET/SUB/UNSUB they
 *    would be.  Not counted against BATCH_RATE_LIMIT (no valid reference
 *    known yet);
 *  - inside the window, an opening with an empty reference is answered
 *    461 and one with an invalid reference FAIL BATCH INVALID_REFTAG, as
 *    m_batch() answers them;
 *  - the rest is counted against BATCH_RATE_LIMIT as m_batch() counts an
 *    opening (batch_open_rate_limited(): RATE_LIMIT_EXCEEDED <ref> over
 *    it); a target other than "*" then fails an open batch
 *    (metadata_batch_replaced()) and is refused METADATA_BATCH_INVALID
 *    ("Clients that have not completed connection registration MUST use *
 *    to target themselves"), and any other is opened marked subscriptions
 *    only (metadata_batch_open(), its prereg argument).  A SET in it fails
 *    it (metadata_batch_take()); one still open at CAP END is failed there
 *    (cap_end(), m_cap.c).
 *
 * The opening line is charged as any (parse_client(): no batch is open);
 * the batch's own lines and its BATCH - are not: the batch is judged and
 * charged at its close by the metadata batch meter, its members priced at
 * the default fake lag (2 and 120), against the SASL account's debt.
 */
int mr_batch(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  const char *ref;

  assert(0 != cptr);
  assert(cptr == sptr);

  if (!MyConnect(sptr) || !MetadataBatchInUse(sptr)
      || parc < 2 || EmptyString(parv[1]))
    return 0;

  if (parv[1][0] == '-') {
    ref = parv[1] + 1;
    if (metadata_batch_ref(sptr)[0] && 0 == strcmp(ref, metadata_batch_ref(sptr)))
      return metadata_batch_close(sptr);
    /* Every other end is ignored, as before (one the parser did not drop
     * as a dead line). */
    return 0;
  }

  if (parv[1][0] != '+' || parc < 3 || EmptyString(parv[2])
      || 0 != ircd_strcmp(parv[2], METADATA_BATCH_TYPE))
    return 0;
  ref = parv[1] + 1;
  /* An opening ends a live tail (con_batch_tail), as in m_batch(). */
  con_batch_tail(cli_connect(sptr)) = 0;

  /* Outside the window, or no target: refused as a batch, not counted. */
  if (!md_batch_prereg_window(sptr) || parc < 4 || EmptyString(parv[3])) {
    metadata_batch_fail(sptr, ref, "METADATA_BATCH_INVALID", NULL,
                        "Invalid metadata batch");
    return 0;
  }
  /* The reference, as m_batch() checks it. */
  if (EmptyString(ref))
    return send_reply(sptr, ERR_NEEDMOREPARAMS, "BATCH");
  if (batch_reftag_refused(sptr, ref, 1))
    return 0;
  /* Its type known and its reference valid: counted, whatever becomes of
   * it. */
  if (batch_open_rate_limited(sptr, ref, 1))
    return 0;
  /* Before registration a client names itself "*" only.  Refused for its
   * target, the opening fails an open batch first, as after registration
   * (metadata_batch_open()): one client batch per connection. */
  if (0 != strcmp(parv[3], "*")) {
    metadata_batch_replaced(sptr);
    metadata_batch_fail(sptr, ref, "METADATA_BATCH_INVALID", NULL,
                        "Invalid metadata batch");
    return 0;
  }
  metadata_batch_open(sptr, ref, "*", 1);
  return 0;
}

int m_batch(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  struct Connection *con;
  char *batch_ref;
  char *batch_type = NULL;
  char *target = NULL;
  int is_start;
  int md_open, md_end;

  assert(0 != cptr);
  assert(cptr == sptr);

  if (!IsUser(sptr))
    return 0;

  /* Any opening ends a live tail (con_batch_tail): the client has moved
   * on from the batch that stopped.  A refused multiline opening below
   * starts one again. */
  if (parc >= 2 && parv[1][0] == '+')
    con_batch_tail(cli_connect(sptr)) = 0;
  /* evilnet.github.io/metadata-batch (m_metadata.c): the opening of one
   * the client may open now (md_batch_open_allowed(): batch negotiated
   * too), or the end of its open one.  A metadata batch the client may not
   * open -- the capability withdrawn, or batch not negotiated -- is
   * answered as any unknown type is, below. */
  md_open = parc >= 3 && !EmptyString(parv[1]) && parv[1][0] == '+'
            && !EmptyString(parv[2])
            && 0 == ircd_strcmp(parv[2], METADATA_BATCH_TYPE)
            && md_batch_open_allowed(sptr);
  md_end = parc >= 2 && !EmptyString(parv[1]) && parv[1][0] == '-'
           && metadata_batch_ref(sptr)[0]
           && 0 == strcmp(parv[1] + 1, metadata_batch_ref(sptr));

  /* Require draft/multiline in use (MultilineInUse: the capability and
   * batch, which it MUST be negotiated with), or a metadata batch above.
   * A client that opens some other type without it (a
   * draft/authtoken batch, say) still deserves the answer the
   * client-batch spec asks for, FAIL BATCH UNKNOWN_TYPE <reference-tag>
   * <type>, rather than silence; batch ends and malformed starts stay
   * quiet.  Neither the reference nor the type is checked here: one that
   * cannot be echoed whole (empty -- BATCH + <type> --, starting with ':',
   * too long, a byte that is not printable ASCII) is sent as '*'
   * (batch_echo_param()). */
  if (!MultilineInUse(sptr) && !md_open && !md_end) {
    if (parc >= 3 && parv[1][0] == '+' && !EmptyString(parv[2])
        && ircd_strcmp(parv[2], "draft/multiline") != 0) {
      send_fail_ctx(sptr, "BATCH", "UNKNOWN_TYPE", "Unknown batch type",
                    "%s %s", batch_echo_param(parv[1] + 1, BATCH_REFTAG_MAX),
                    batch_echo_param(parv[2], BATCH_TYPE_ECHO_MAX));
      /* Its lines are ignored, as after any FAIL BATCH: they are read as
       * tagged only while a client batch type is in use -- here a
       * metadata batch the client may no longer open (withdrawn): its
       * METADATA lines are dead lines (metadata_dead_line()), and a
       * PRIVMSG or NOTICE tagged with its reference is dropped
       * (m_privmsg(), the dead reference).  A client without batch has no
       * client batch type in use: its tagged METADATA lines are not read
       * as tagged, and are answered 421 as any METADATA without batch
       * (m_metadata()). */
      if (0 == ircd_strcmp(parv[2], METADATA_BATCH_TYPE))
        con_dead_batch_set(cli_connect(sptr), parv[1] + 1);
    }
    return 0;
  }

  if (parc < 2 || EmptyString(parv[1]))
    return send_reply(sptr, ERR_NEEDMOREPARAMS, "BATCH");

  con = cli_connect(sptr);
  batch_ref = parv[1];

  /* Determine if this is batch start (+) or end (-) */
  if (batch_ref[0] == '+') {
    is_start = 1;
    batch_ref++;  /* Skip the + prefix */

    if (parc < 3 || EmptyString(parv[2]))
      return send_reply(sptr, ERR_NEEDMOREPARAMS, "BATCH");
    batch_type = parv[2];

    if (parc < 4 || EmptyString(parv[3]))
      return batch_open_no_target(sptr, batch_ref, batch_type, md_open);
    target = parv[3];
  }
  else if (batch_ref[0] == '-') {
    is_start = 0;
    batch_ref++;  /* Skip the - prefix */
  }
  else {
    send_fail(sptr, "BATCH", "INVALID_FORMAT", NULL,
              "Invalid batch format, expected +id or -id");
    return 0;
  }

  if (EmptyString(batch_ref)) {
    if (is_start)
      ml_opening_refused(con, batch_type);
    return send_reply(sptr, ERR_NEEDMOREPARAMS, "BATCH");
  }

  /* The end of a batch that is not open -- one that failed, ended or was
   * refused at its opening -- never gets here: the parser drops it quietly
   * as a dead line (multiline_dead_line(), metadata_dead_line()), its
   * label answered by ACK.  One that does is dropped below.
   *
   * Validate batch reference tag charset and length.  A line tagged with
   * a reference refused here is a dead line like any line tagged with a
   * reference that is not the open batch's (multiline_dead_line(),
   * metadata_dead_line()); a metadata batch's opening refused (whether or
   * not the client may open one now) also leaves it as the dead reference
   * (con_dead_batch_id) a PRIVMSG or NOTICE tagged with it is dropped by. */
  if (batch_reftag_refused(sptr, batch_ref,
                           is_start && 0 == ircd_strcmp(batch_type, METADATA_BATCH_TYPE))) {
    if (is_start)
      ml_opening_refused(con, batch_type);
    return 0;
  }

  if (is_start) {
    /* draft/multiline, and evilnet.github.io/metadata-batch (md_open) */
    if (!md_open && ircd_strcmp(batch_type, "draft/multiline") != 0) {
      /* FAIL BATCH UNKNOWN_TYPE <reference-tag> <type> (client-batch);
       * batch_ref is a valid reference here (checked above), echoed as
       * is; the type is a middle parameter (a target follows it) but
       * unbounded and may hold any byte, so it is echoed only when short
       * enough and printable ASCII. */
      send_fail_ctx(sptr, "BATCH", "UNKNOWN_TYPE", "Unknown batch type",
                    "%s %s", batch_ref,
                    batch_echo_param(batch_type, BATCH_TYPE_ECHO_MAX));
      /* A metadata batch the client may not open now (withdrawn) leaves
       * the dead reference, as on the path above for a client without
       * draft/multiline. */
      if (0 == ircd_strcmp(batch_type, METADATA_BATCH_TYPE))
        con_dead_batch_set(cli_connect(sptr), batch_ref);
      return 0;
    }

    /* The meter never refuses an opening: it judges the batch once, at
     * its BATCH - (ml_batch_refused()).  The limit on openings
     * (BATCH_RATE_LIMIT) refuses here: it bounds how many batches a minute
     * can be thrown away. */

    /* Batch rate limiting (FEAT_BATCH_RATE_LIMIT) */
    if (batch_open_rate_limited(sptr, batch_ref, md_open)) {
      ml_opening_refused(con, batch_type);
      return 0;
    }

    /* A batch still open is replaced: it fails, FAIL BATCH
     * MULTILINE_INVALID :<description> (no context parameter; the
     * description names its reference), under its own label, and stops
     * (ml_batch_stopped()); the lines still tagged with it are dead. */
    if (con_ml_batch_id(con)[0]) {
      char desc[160];

      ircd_snprintf(0, desc, sizeof(desc),
                    "Batch %s was replaced by a new BATCH +",
                    con_ml_batch_id(con));
      ml_batch_stopped(sptr, NULL, "MULTILINE_INVALID", desc);
    }

    /* One client batch per connection: a metadata batch replaces an open
     * multiline batch (above), and a multiline batch an open metadata
     * batch (below: FAIL BATCH METADATA_BATCH_INVALID, md_batch_stopped()).
     * Every opening of a metadata batch was counted against
     * BATCH_RATE_LIMIT above, whatever becomes of it; its target is judged
     * in metadata_batch_open(), the batch at its close by the meter. */
    if (md_open) {
      con_batch_tail(con) = 0;   /* this opening is the client's next step */
      metadata_batch_open(sptr, batch_ref, target, 0);
      return 0;
    }
    metadata_batch_replaced(sptr);
    con_batch_tail(con) = 0;   /* this opening is the client's next step */

    /* A fresh open clears the dead reference (con_dead_batch_id) */
    con_dead_batch_clear(con);
    ml_batch_begin(sptr, batch_ref, target);
  }
  else {
    /* End of the open metadata batch: judged by the meter, then applied
     * and answered, or refused (metadata_batch_close()). */
    if (md_end)
      return metadata_batch_close(sptr);

    /* End batch.  The end of a batch that is not open never gets here:
     * the parser drops it quietly as a dead line (multiline_dead_line()),
     * its label answered by ACK.  Should one arrive, it is dropped the
     * same way. */
    if (!con_ml_batch_id(con)[0] || strcmp(con_ml_batch_id(con), batch_ref) != 0)
      return 0;

    /* Process and deliver the batch */
    process_multiline_batch(sptr);
  }

  return 0;
}

/*
 * S2S Multiline batch relay structures and functions
 */

/** Structure to hold a pending multiline batch from S2S */
struct S2SMultilineBatch {
  char batch_id[16];            /**< Batch ID */
  char target[CHANNELLEN + 1];  /**< Target channel or nick */
  struct Client *sender;        /**< Original sender client */
  struct Client *link;          /**< S2S link the batch arrived on (for cleanup on link drop) */
  struct SLink *messages;       /**< Linked list of messages */
  int msg_count;                /**< Number of messages */
  unsigned int total_bytes;     /**< Cumulative bytes accumulated (for network_max enforcement) */
  int is_notice;                /**< 1 if NOTICE batch, 0 if PRIVMSG */
  time_t start_time;            /**< When batch started */
  char paste_url[256];          /**< Forwarded paste URL from originating server */
  char client_tags[512];        /**< Client-only tags from batch opener */
  char msgid[64];               /**< Base msgid from originating server */
  uint64_t time_ms;             /**< Timestamp (ms) from originating server */
  /** A channel batch's relay route (W5 Task 13): the multiline links its
   * start line was relayed to, fixed there so every later line of the
   * batch goes to exactly those links.  MyMalloc'd (NULL when empty),
   * freed with the batch.  Only ever compared with the live downlinks,
   * never dereferenced: a link gone mid-batch is simply not in the live
   * list, and nothing needs clearing on link exit. */
  struct Client **route;
  int route_count;              /**< Entries in route */
  int routed;                   /**< 1 for a channel batch (route is set) */
  /** 1 when this server refuses the channel batch, as it refuses a
   * single line (server_relay_channel_allowed at the start line): nothing
   * of it is relayed on, delivered, stored or pushed here. */
  int refused;
};

/** Compute the network-wide maximum multiline byte limit.
 *
 * Walks GlobalClientList collecting every multiline-capable server's
 * advertised ml_max_bytes (set from ML burst at line 1860 below) and
 * returns the maximum, clamped to FEAT_MULTILINE_BUFFER_CEILING.
 *
 * Per s2s-multiline-limits.md plan: send-side enforcement uses local
 * FEAT_MULTILINE_MAX_BYTES (admin's choice); receive-side accepts up
 * to network max so a 4096-byte-policy server can still relay/display
 * a 16384-byte multiline from another server's larger-policy users.
 *
 * Servers with ml_max_bytes == 0 are unknown/legacy — excluded from
 * the max so they can't lower the floor. Floor is local
 * FEAT_MULTILINE_MAX_BYTES (we always accept at least what we'd
 * locally produce).
 */
static unsigned int compute_network_ml_max_bytes(void)
{
  unsigned int max_bytes = (unsigned int)feature_int(FEAT_MULTILINE_MAX_BYTES);
  unsigned int ceiling = (unsigned int)feature_int(FEAT_MULTILINE_BUFFER_CEILING);
  struct Client *srv;

  for (srv = GlobalClientList; srv; srv = cli_next(srv)) {
    if (!IsServer(srv) || IsMe(srv) || !IsMultiline(srv))
      continue;
    if (cli_serv(srv)->ml_max_bytes == 0)
      continue;  /* unknown/legacy — don't lower the floor */
    if (cli_serv(srv)->ml_max_bytes > max_bytes)
      max_bytes = cli_serv(srv)->ml_max_bytes;
  }
  if (ceiling > 0 && max_bytes > ceiling)
    max_bytes = ceiling;
  return max_bytes;
}

/** Compute the network-wide maximum multiline line count. See
 *  compute_network_ml_max_bytes() for rationale. */
static unsigned int compute_network_ml_max_lines(void)
{
  unsigned int max_lines = (unsigned int)feature_int(FEAT_MULTILINE_MAX_LINES);
  unsigned int ceiling = (unsigned int)feature_int(FEAT_MULTILINE_BUFFER_LINES_CEILING);
  struct Client *srv;

  for (srv = GlobalClientList; srv; srv = cli_next(srv)) {
    if (!IsServer(srv) || IsMe(srv) || !IsMultiline(srv))
      continue;
    if (cli_serv(srv)->ml_max_lines == 0)
      continue;
    if (cli_serv(srv)->ml_max_lines > max_lines)
      max_lines = cli_serv(srv)->ml_max_lines;
  }
  if (ceiling > 0 && max_lines > ceiling)
    max_lines = ceiling;
  return max_lines;
}

/** Global array of pending S2S multiline batches (indexed by server connection) */
static struct S2SMultilineBatch *s2s_ml_batches[MAXCONNECTIONS];

/** Find an S2S multiline batch by batch ID */
static struct S2SMultilineBatch *
find_s2s_multiline_batch(const char *batch_id)
{
  int i;
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (s2s_ml_batches[i] && strcmp(s2s_ml_batches[i]->batch_id, batch_id) == 0)
      return s2s_ml_batches[i];
  }
  return NULL;
}

/* Forward declaration: create_s2s_multiline_batch's F-MB3 reap sweep
 * below calls this before its normal definition further down (which
 * s2s_multiline_cleanup_link also needs to see). */
static void free_s2s_multiline_batch(struct S2SMultilineBatch *batch);

/* F-MB3: bound the S2S multiline batch table against a peer that opens
 * batches without ever sending the terminating "-".  The per-link cap
 * is the hard DoS bound (cap * #direct-links << MAXCONNECTIONS); the
 * timeout is opportunistic hygiene, swept when a new batch is created
 * (no dedicated event timer — an idle server accumulates nothing). */
#define S2S_ML_MAX_BATCHES_PER_LINK 64
#define S2S_ML_BATCH_TIMEOUT_S      60

/** Create a new S2S multiline batch.
 * @param[in] link The directly-connected S2S link cptr the batch
 *                 arrived on.  Recorded so we can free the entry on
 *                 link drop (see s2s_multiline_cleanup_link).
 */
static struct S2SMultilineBatch *
create_s2s_multiline_batch(const char *batch_id, const char *target,
                           struct Client *sender, struct Client *link,
                           const char *client_tags,
                           const char *msgid, uint64_t time_ms)
{
  int i;
  int link_count = 0;
  struct S2SMultilineBatch *batch;

  /* F-MB3: opportunistically reap timed-out batches and count how many
   * this link already holds, so one peer can't exhaust the table. */
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (!s2s_ml_batches[i])
      continue;
    if (CurrentTime - s2s_ml_batches[i]->start_time > S2S_ML_BATCH_TIMEOUT_S) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "S2S multiline batch %s timed out (%ld s) — reaping",
                s2s_ml_batches[i]->batch_id,
                (long)(CurrentTime - s2s_ml_batches[i]->start_time));
      free_s2s_multiline_batch(s2s_ml_batches[i]);
      continue;
    }
    if (s2s_ml_batches[i]->link == link)
      link_count++;
  }
  if (link_count >= S2S_ML_MAX_BATCHES_PER_LINK) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "S2S multiline: link %s at batch cap (%d) — refusing new batch",
              link && IsServer(link) ? cli_name(link) : "?",
              S2S_ML_MAX_BATCHES_PER_LINK);
    return NULL;
  }

  /* Find an empty slot */
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (!s2s_ml_batches[i])
      break;
  }
  if (i >= MAXCONNECTIONS)
    return NULL;  /* No available slot */

  batch = (struct S2SMultilineBatch *)MyMalloc(sizeof(struct S2SMultilineBatch));
  ircd_strncpy(batch->batch_id, batch_id, sizeof(batch->batch_id));
  ircd_strncpy(batch->target, target, sizeof(batch->target));
  batch->sender = sender;
  batch->link = link;
  batch->messages = NULL;
  batch->msg_count = 0;
  batch->total_bytes = 0;
  batch->is_notice = batch_id[strlen(batch_id) - 1] == 'n';  /* ml_s2s_ref() */
  batch->start_time = CurrentTime;
  batch->paste_url[0] = '\0';
  if (client_tags && *client_tags)
    ircd_strncpy(batch->client_tags, client_tags, sizeof(batch->client_tags));
  else
    batch->client_tags[0] = '\0';
  /* Capture originating server's msgid and time for unified delivery */
  if (msgid && *msgid)
    ircd_strncpy(batch->msgid, msgid, sizeof(batch->msgid));
  else
    batch->msgid[0] = '\0';
  batch->time_ms = time_ms;
  batch->route = NULL;
  batch->route_count = 0;
  batch->routed = 0;
  batch->refused = 0;

  s2s_ml_batches[i] = batch;
  return batch;
}

/** Free any S2S multiline batches buffered against \a link.
 *
 * Called from exit_one_client when a directly-connected server exits,
 * so partially-accumulated batches whose terminating "-" token will
 * never arrive don't leak their slots in the array.
 */
void s2s_multiline_cleanup_link(struct Client *link)
{
  int i;
  if (!link)
    return;
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (s2s_ml_batches[i] && s2s_ml_batches[i]->link == link)
      free_s2s_multiline_batch(s2s_ml_batches[i]);
  }
}

/** Free any S2S multiline batches whose original sender is exiting.
 *
 * Called from exit_one_client for every exiting user (not just the
 * directly-linked server), so a batch whose sender QUITs mid-stream —
 * before its terminating "-" arrives — doesn't leave batch->sender
 * dangling for deliver_s2s_multiline_batch to read (UAF). */
void s2s_multiline_cleanup_sender(struct Client *sender)
{
  int i;
  if (!sender)
    return;
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (s2s_ml_batches[i] && s2s_ml_batches[i]->sender == sender)
      free_s2s_multiline_batch(s2s_ml_batches[i]);
  }
}

/** Free an S2S multiline batch */
static void
free_s2s_multiline_batch(struct S2SMultilineBatch *batch)
{
  struct SLink *lp, *next;
  int i;

  if (!batch)
    return;

  /* Free messages */
  for (lp = batch->messages; lp; lp = next) {
    next = lp->next;
    if (lp->value.cp)
      MyFree(lp->value.cp);
    free_link(lp);
  }

  /* Remove from array */
  for (i = 0; i < MAXCONNECTIONS; i++) {
    if (s2s_ml_batches[i] == batch) {
      s2s_ml_batches[i] = NULL;
      break;
    }
  }

  if (batch->route)
    MyFree(batch->route);
  MyFree(batch);
}

/** Add a message to an S2S multiline batch */
static void
add_s2s_multiline_message(struct S2SMultilineBatch *batch, const char *text, int concat)
{
  struct SLink *lp;
  char *msgcopy;
  int len;
  unsigned int net_max_bytes;
  unsigned int net_max_lines;

  if (!batch || !text)
    return;

  len = strlen(text);

  /* Enforce network-wide multiline limits on inbound S2S batches.
   * Per s2s-multiline-limits.md: receive-side accepts up to network
   * max so smaller-policy servers still display/relay multilines from
   * larger-policy senders. Hard ceiling protects against runaway
   * peers advertising absurd values. */
  net_max_bytes = compute_network_ml_max_bytes();
  net_max_lines = compute_network_ml_max_lines();

  if ((unsigned int)batch->msg_count >= net_max_lines) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "S2S multiline batch %s exceeded network max-lines (%u); "
              "dropping additional message",
              batch->batch_id, net_max_lines);
    return;
  }
  if (batch->total_bytes + (unsigned int)len > net_max_bytes) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "S2S multiline batch %s exceeded network max-bytes "
              "(have %u, would add %d, cap %u); dropping additional message",
              batch->batch_id, batch->total_bytes, len, net_max_bytes);
    return;
  }

  msgcopy = (char *)MyMalloc(len + 2);
  msgcopy[0] = concat ? 1 : 0;  /* Flag byte */
  strcpy(msgcopy + 1, text);

  lp = make_link();
  lp->value.cp = msgcopy;
  lp->next = NULL;

  /* Append to end of list */
  if (!batch->messages) {
    batch->messages = lp;
  } else {
    struct SLink *tail;
    for (tail = batch->messages; tail->next; tail = tail->next)
      ;
    tail->next = lp;
  }

  batch->msg_count++;
  batch->total_bytes += (unsigned int)len;
}

/** Deliver a completed S2S multiline batch to local clients */
static void
deliver_s2s_multiline_batch(struct S2SMultilineBatch *batch, struct Client *cptr)
{
  struct Channel *chptr = NULL;
  struct Client *acptr = NULL;
  struct SLink *lp;
  struct Membership *member;
  int is_channel;
  int first;
  struct Client *sptr = batch->sender;
  struct Client *face;     /* the sender as others see it: an alias's primary */
  char batch_base_msgid[64];  /* Base msgid for entire batch */
  int is_notice = batch->is_notice;
  const char *cmd_str = is_notice ? "NOTICE" : "PRIVMSG";

  if (!batch || !batch->messages || !sptr || batch->refused)
    return;
  face = (IsBouncerAlias(sptr) && cli_alias_primary(sptr))
         ? cli_alias_primary(sptr) : sptr;

  /* Reuse the originating server's msgid if available (unified delivery).
   * Only generate a new one if the origin didn't provide one (legacy server). */
  if (batch->msgid[0])
    ircd_strncpy(batch_base_msgid, batch->msgid, sizeof(batch_base_msgid));
  else
    generate_msgid(batch_base_msgid, sizeof(batch_base_msgid));

  /* Pre-compute paste URL for fallback paths.
   * Prefer forwarded URL from originating server, fall back to local generation. */
  char s2s_paste_secret[12] = "";
  const char *s2s_paste_url = NULL;
  static char s2s_paste_url_buf[256];
  if (batch->paste_url[0]) {
    s2s_paste_url = batch->paste_url;
  } else {
    const char *url = generate_paste_url(batch_base_msgid,
                                         s2s_paste_secret, sizeof(s2s_paste_secret));
    if (url) {
      ircd_strncpy(s2s_paste_url_buf, url, sizeof(s2s_paste_url_buf) - 1);
      s2s_paste_url = s2s_paste_url_buf;
    }
  }

  is_channel = IsChannelName(batch->target);

  /* Validate target */
  if (is_channel) {
    chptr = FindChannel(batch->target);
    if (!chptr)
      return;  /* Channel doesn't exist locally */
  } else {
    acptr = FindUser(batch->target);
    if (!acptr || !MyConnect(acptr))
      return;  /* User doesn't exist or isn't local */
    /* The target's SILENCE list, which this server -- the target's --
     * holds whole: the check server_relay_private_message makes for a
     * single line.  The origin checks what it knows of the list, which
     * is only what has been forwarded to it (positive masks only with
     * SILENCE_CHANMSGS, and a server learns them lazily, as below).
     * Silenced, the batch is dropped silently, as the single line is,
     * and is_silenced() sends the mask back toward the sender's server so
     * that the next message is refused at the origin. */
    if (is_silenced_private(face, acptr))
      return;
    /* The target may answer without spending a target, as for a single
     * line (server_relay_private_message). */
    if (MyUser(acptr))
      add_target(acptr, face);
  }

  /* Deliver to local recipients */
  if (is_channel) {
    for (member = chptr->members; member; member = member->next_member) {
      struct Client *to = member->user;

      if (!MyConnect(to))
        continue;  /* Only deliver to local users */

      if (to == sptr)
        continue;  /* Skip sender (they already got echo) */

      /* The members a single line from another server reaches here (the
       * channel relay's filter): not +d, not one that SILENCEs the
       * sender's face on channel messages, not a device whose profile
       * hides the channel. */
      if (channel_member_skipped(face, member, SKIP_DEAF | SKIP_BURST)
          || !persistence_channel_visible(to, chptr->chname))
        continue;

      if (MultilineInUse(to)) {
        /* Send as batch to supporting clients */
        char batchid[BATCH_REF_SIZE];
        char timebuf[32];
        int use_tags = CapActive(to, CAP_MSGTAGS);

        batch_ref_make(batchid, sizeof(batchid), cli_yxx(cli_user(sptr)->server),
                      cli_yxx(sptr), con_batch_seq(cli_connect(to))++);

        /* Per IRCv3 multiline spec, server tags (time, msgid, account) and
         * client-only tags go on the BATCH + opener. */
        {
          char tagbuf[512];
          ms_to_time_tag(timebuf, sizeof(timebuf),
                         batch->time_ms ? batch->time_ms
                                        : msgid_decode_time_ms(batch_base_msgid));
          int taglen = format_batch_open_tags(tagbuf, sizeof(tagbuf), to, sptr,
                         timebuf, batch_base_msgid, NULL,
                         batch->client_tags[0] ? batch->client_tags : NULL);
          /* User-source BATCH opener per IRCv3 multiline spec. */
          if (taglen)
            sendrawto_one(to, "%s:%s!%s@%s BATCH +%s draft/multiline %s",
                          tagbuf, cli_name(sptr), cli_user(sptr)->username,
                          get_displayed_host(sptr), batchid, chptr->chname);
          else
            sendcmdto_one(sptr, CMD_BATCH_CMD, to, "+%s draft/multiline %s",
                          batchid, chptr->chname);
        }

        for (lp = batch->messages; lp; lp = lp->next) {
          int concat = lp->value.cp[0];
          char *text = lp->value.cp + 1;

          if (concat) {
            sendrawto_one(to, "@batch=%s;draft/multiline-concat :%s!%s@%s %s %s :%s",
                          batchid, cli_name(sptr), cli_user(sptr)->username,
                          get_displayed_host(sptr), cmd_str, chptr->chname, text);
          } else {
            sendrawto_one(to, "@batch=%s :%s!%s@%s %s %s :%s",
                          batchid, cli_name(sptr), cli_user(sptr)->username,
                          get_displayed_host(sptr), cmd_str, chptr->chname, text);
          }
        }

        sendcmdto_one(sptr, CMD_BATCH_CMD, to, "-%s", batchid);
      } else {
        /* Graceful fallback for S2S channel delivery */
        send_multiline_fallback(sptr, to, NULL, batch_base_msgid,
                                 batch->messages, batch->msg_count, 1, chptr,
                                 s2s_paste_url,
                                 batch->client_tags[0] ? batch->client_tags : NULL, is_notice,
                                 batch->time_ms);
      }
    }
  } else if (acptr && MyConnect(acptr)) {
    /* Private message to local user */
    if (MultilineInUse(acptr)) {
      char batchid[BATCH_REF_SIZE];
      char timebuf[32];
      int use_tags = CapActive(acptr, CAP_MSGTAGS);

      batch_ref_make(batchid, sizeof(batchid), cli_yxx(cli_user(sptr)->server),
                    cli_yxx(sptr), con_batch_seq(cli_connect(acptr))++);

      /* Per IRCv3 multiline spec, server tags (time, msgid, account) and
       * client-only tags go on the BATCH + opener. */
      {
        char tagbuf[512];
        ms_to_time_tag(timebuf, sizeof(timebuf),
                       batch->time_ms ? batch->time_ms
                                      : msgid_decode_time_ms(batch_base_msgid));
        int taglen = format_batch_open_tags(tagbuf, sizeof(tagbuf), acptr, sptr,
                       timebuf, batch_base_msgid, NULL,
                       batch->client_tags[0] ? batch->client_tags : NULL);
        /* User-source BATCH opener per IRCv3 multiline spec. */
        if (taglen)
          sendrawto_one(acptr, "%s:%s!%s@%s BATCH +%s draft/multiline %s",
                        tagbuf, cli_name(sptr), cli_user(sptr)->username,
                        get_displayed_host(sptr), batchid, cli_name(acptr));
        else
          sendcmdto_one(sptr, CMD_BATCH_CMD, acptr, "+%s draft/multiline %s",
                        batchid, cli_name(acptr));
      }

      for (lp = batch->messages; lp; lp = lp->next) {
        int concat = lp->value.cp[0];
        char *text = lp->value.cp + 1;

        if (concat) {
          sendrawto_one(acptr, "@batch=%s;draft/multiline-concat :%s!%s@%s %s %s :%s",
                        batchid, cli_name(sptr), cli_user(sptr)->username,
                        get_displayed_host(sptr), cmd_str, cli_name(acptr), text);
        } else {
          sendrawto_one(acptr, "@batch=%s :%s!%s@%s %s %s :%s",
                        batchid, cli_name(sptr), cli_user(sptr)->username,
                        get_displayed_host(sptr), cmd_str, cli_name(acptr), text);
        }
      }

      sendcmdto_one(sptr, CMD_BATCH_CMD, acptr, "-%s", batchid);
    } else {
      /* Graceful fallback for S2S DM delivery */
      send_multiline_fallback(sptr, acptr, acptr, batch_base_msgid,
                               batch->messages, batch->msg_count, 0, NULL,
                               s2s_paste_url,
                               batch->client_tags[0] ? batch->client_tags : NULL, is_notice,
                               batch->time_ms);
    }
  }

  /* S2S fallback relay: send fallback PRIVMSGs to legacy servers that have
   * users in the channel but don't support multiline (ms_multiline only
   * propagates ML tokens to IsMultiline servers). */
  if (is_channel && chptr) {
    int fb_shown, fb_left;   /* the fallback's preview (ml_fallback.h) */
    int max_links = ml_down_count();
    struct Client **links = max_links
        ? (struct Client **)MyMalloc(sizeof(*links) * max_links) : NULL;
    int nlinks = ml_channel_links(chptr, cli_from(cptr), links, max_links);
    int li;

    ml_fallback_plan(batch->messages, feature_int(FEAT_MULTILINE_LEGACY_MAX_LINES),
                     &fb_shown, &fb_left);

    /* Each link with a member behind it, once, never back toward the
     * source (ml_channel_links). */
    for (li = 0; li < nlinks; li++) {
      struct Client *server = links[li];

      if (IsMultiline(server))
        continue;  /* Multiline-capable servers already got ML tokens */

      /* Send fallback PRIVMSGs to legacy server.
       * Set S2S tags on first line for unified msgid. */
      {
        const struct SLink *fl;
        int sent = 0, units = 0;

        for (fl = ml_fallback_next(batch->messages, &units, fb_shown); fl;
             fl = ml_fallback_next(fl->next, &units, fb_shown)) {
          const char *ftext = fl->value.cp + 1;
          if (sent == 0)
            sendcmdto_set_s2s_tags(batch->time_ms, batch_base_msgid);
          if (is_notice)
            sendcmdto_one(sptr, CMD_NOTICE, server, "%H :%s", chptr, ftext);
          else
            sendcmdto_one(sptr, CMD_PRIVATE, server, "%H :%s", chptr, ftext);
          sent++;
        }

        if (fb_left > 0) {
          int remaining = fb_left;
          char trunc_msgid[S2S_MSGID_BUFSIZE];
          generate_msgid(trunc_msgid, sizeof(trunc_msgid));
          if (s2s_paste_url) {
            /* URL outside the bracket so linkifiers don't grab the ']'.
             * Server source — truncation is a system signal.  Tag-aware
             * send so the notice carries msgid/time. */
            sendcmdto_one_tags_ext(&me, CMD_NOTICE, server, trunc_msgid,
                "%H :[%d more lines] %s",
                chptr, remaining, s2s_paste_url);
          } else {
            sendcmdto_one_tags_ext(&me, CMD_NOTICE, server, trunc_msgid,
                "%H :[%d more lines - connect to a multiline-capable server to view]",
                chptr, remaining);
          }
        }
      }
    }
    if (links)
      MyFree(links);
    /* The fallback lines above armed the batch's time through
     * sendcmdto_set_s2s_tags, which arms the client-facing event time
     * too; disarm it, as the originating server does. */
    sendcmdto_set_client_event(NULL, 0);
  }

  /* Store S2S multiline batch to history.
   * The originating server may have stored it, but we store locally
   * to ensure history is available for local clients.
   */
  if (history_is_available() && sptr) {
    /* Compute total content size from batch messages for dynamic allocation */
    size_t total_content = 0;
    char *history_content;
    size_t content_len = 0;
    char sender_mask[256];
    char timestamp[HISTORY_TIMESTAMP_LEN];

    for (lp = batch->messages; lp; lp = lp->next)
      total_content += strlen(lp->value.cp + 1) + 1;  /* text + separator */
    history_content = (char *)MyMalloc(total_content + 1);

    /* Build sender mask nick!user@host */
    ircd_snprintf(0, sender_mask, sizeof(sender_mask), "%s!%s@%s",
                  cli_name(sptr), cli_user(sptr)->username,
                  get_displayed_host(sptr));

    /* Build concatenated content, respecting concat flags */
    for (lp = batch->messages; lp; lp = lp->next) {
      int concat = lp->value.cp[0];
      char *text = lp->value.cp + 1;
      size_t text_len = strlen(text);

      /* Add Unit Separator (\x1F) if not concat and not first line */
      if (content_len > 0 && !concat) {
        history_content[content_len++] = '\x1F';
      }

      memcpy(history_content + content_len, text, text_len);
      content_len += text_len;
    }
    history_content[content_len] = '\0';

    /* Row time = the ORIGIN's batch time carried on the S2S open, so
     * every server stores this msgid at one time; the msgid's intrinsic
     * mint time is the fallback for a legacy sender. */
    history_format_ms(timestamp, sizeof(timestamp),
                      batch->time_ms ? batch->time_ms
                                     : msgid_decode_time_ms(batch_base_msgid));

    /* Storage keying + consent.  Channels: store under the channel
     * name gated on +P / +Y.  DMs: store under the IDENTITY PAIR-KEY --
     * the only key the PM query/replay paths ever look up
     * (normalize_pm_target / is_pm_target_for_client).  The old code
     * stored DMs under the recipient NICK (unreachable by any query)
     * and bypassed the PM consent gates entirely. */
    {
      char pm_pairkey[PM_PAIRKEY_BUFSIZE];
      char owner[HTC_OWNER_MAX];
      const char *store_target = NULL;
      int dm_gap = 0;

      /* The row's trim owner: the sender whose account it carries. */
      history_owner_of(owner, sizeof(owner), sptr);

      if (is_channel) {
        /* The storage gate every channel row passes (W5 Task 13): a
         * relayed batch is stored only while a member of ours is in the
         * channel; and the CHATHISTORY_REQUIRE_AUTH rule. */
        if (!(chptr->mode.exmode & EXMODE_NOSTORAGE) && !IsNoStorage(sptr)
            && channel_store_wanted(chptr, 0))
          store_target = chptr->chname;
      } else if (IsServer(sptr) || IsServer(acptr)
                 || IsServiceClient(sptr) || IsServiceClient(acptr)) {
        /* Service traffic is not a conversation -- the same gate as the
         * single-line PM store in ircd_relay.c.  Storing it keyed rows on
         * the bot's session id and put that id in every user's TARGETS
         * (audit 2026-09-06 #15). */
        store_target = NULL;
      } else {
        char id_s[S2S_SESSID_BUFSIZE], id_a[S2S_SESSID_BUFSIZE];
        history_pm_identity(sptr, id_s, sizeof(id_s));
        history_pm_identity(acptr, id_a, sizeof(id_a));
        if (ircd_strcmp(id_s, id_a) < 0)
          ircd_snprintf(0, pm_pairkey, sizeof(pm_pairkey), "%s:%s", id_s, id_a);
        else
          ircd_snprintf(0, pm_pairkey, sizeof(pm_pairkey), "%s:%s", id_a, id_s);

        if (!feature_bool(FEAT_CHATHISTORY_PRIVATE))
          ; /* PM history disabled -- no store */
        else if (!IsAccount(sptr) && !IsAccount(acptr))
          ; /* fully-ephemeral pair: no multiline ring exists -- no store
             * (singleline goes to the ephemeral ring; multiline skipping
             * is the conservative parity choice, noted in the plan) */
        else if (
#ifdef USE_ROCKSDB
                 has_pm_optout(sptr) || has_pm_optout(acptr) ||
#endif
                 IsNoStorage(sptr))
          dm_gap = 1; /* consent refused -- keep the msgid resolvable */
        else
          store_target = pm_pairkey;
      }

      if (dm_gap) {
        history_store_message(batch_base_msgid, timestamp, pm_pairkey,
                              cli_name(acptr), sender_mask,
                              cli_user(sptr)->account[0] ? cli_user(sptr)->account : NULL,
                              HISTORY_GAP, "", NULL, owner);
      } else if (store_target) {
        int store_result = history_store_multiline(batch_base_msgid, timestamp,
                            store_target,
                            is_channel ? NULL : cli_name(acptr),
                            sender_mask,
                            cli_user(sptr)->account[0] ? cli_user(sptr)->account : NULL,
                            history_content, content_len,
                            s2s_paste_secret[0] ? s2s_paste_secret : NULL,
                            owner);
        (void)store_result;
      }
    }
    MyFree(history_content);
  }

  /* Web push for the batch, as on the local path.  The push time is the
   * originating server's batch time when it sent one.  Skip the list walk
   * and the MyMalloc entirely when the feature is off. */
  if (feature_bool(FEAT_WEBPUSH_NOTIFY) && webpush_store_available()) {
    char ml_ts[32];
    uint64_t ms = batch->time_ms;
    int n = 0, i = 0;
    struct webpush_batch_line *wl;

    if (!ms) {
      struct timeval tv;
      gettimeofday(&tv, NULL);
      ms = (uint64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
    }
    history_format_ms(ml_ts, sizeof(ml_ts), ms);

    for (lp = batch->messages; lp; lp = lp->next)
      n++;
    wl = (struct webpush_batch_line *)MyMalloc(sizeof(*wl) * n);
    for (lp = batch->messages; lp; lp = lp->next, i++) {
      wl[i].concat = lp->value.cp[0];
      wl[i].text = lp->value.cp + 1;
    }
    webpush_notify_multiline(sptr, is_channel ? chptr : NULL,
                             is_channel ? NULL : acptr,
                             wl, n, batch_base_msgid, ml_ts, is_notice);
    MyFree(wl);
  }
}

/*
 * ms_multiline - server message handler for S2S multiline batch
 *
 * P10 Format, tag-framed (audit 0.1): the batch reference and its flag
 * ride in the S2S tag region as ,M<flag><batchref> (parse_server stores
 * it in cli_s2s_ml), the start line's client-only tags as ,C, and the
 * body is one byte longer than the client's PRIVMSG:
 *   @A...,M+batchid[,C<tags>] [USER_NUMERIC] ML target :first_line
 *   @A...,M.batchid [USER_NUMERIC] ML target :line   (normal continuation)
 *   @A...,Mcbatchid [USER_NUMERIC] ML target :line   (concat continuation)
 *   @A...,M-batchid [USER_NUMERIC] ML target :[url]  (end batch)
 *   parv[1] = target, parv[2] = text (may be empty for end)
 *
 * Body-framed (older senders, and any sender whose next hop gets no
 * S2S tag region):
 *   [USER_NUMERIC] ML +batchid target :first_line   (start batch + first line)
 *   [USER_NUMERIC] ML batchid target :line          (normal continuation)
 *   [USER_NUMERIC] ML cbatchid target :line         (concat continuation)
 *   [USER_NUMERIC] ML -batchid target :             (end batch)
 *   [USER_NUMERIC] ML +batchid @tags target :text   (start with client tags)
 *   parv[1] = batch_id with modifier (+, c, or -)
 *   parv[2] = target (or @client-tags on start, then target shifts to parv[3])
 *   parv[3] = text (may be empty for end)
 *
 * The ,M segment's presence decides the form, line by line.  Client tags
 * come from ,C when present, else from the body form's @ parameter.
 */
int ms_multiline(struct Client* cptr, struct Client* sptr, int parc, char* parv[])
{
  const char *batch_ref;
  char *target;
  char *text;
  const char *client_tags = NULL;
  int is_start = 0, is_end = 0, is_concat = 0;
  struct S2SMultilineBatch *batch;

  assert(0 != cptr);
  assert(0 != sptr);

  /* ML from server = capability advertisement during BURST.
   * Format: AB ML [max-bytes max-lines]
   * Legacy servers send bare ML with no params (ml_max_bytes=0).
   */
  if (IsServer(sptr)) {
    SetMultiline(sptr);
    if (parc >= 2 && !EmptyString(parv[1]))
      cli_serv(sptr)->ml_max_bytes = atoi(parv[1]);
    if (parc >= 3 && !EmptyString(parv[2]))
      cli_serv(sptr)->ml_max_lines = atoi(parv[2]);
    /* Propagate with parameters */
    sendcmdto_serv_butone_v3(sptr, CMD_MULTILINE, cptr, "%u %u",
                          cli_serv(sptr)->ml_max_bytes,
                          cli_serv(sptr)->ml_max_lines);
    return 0;
  }

  /* Sender must be a user for actual multiline messages */
  if (!IsUser(sptr))
    return protocol_violation(cptr, "Non-user sending MULTILINE");

  if (cli_s2s_ml(cptr)[0]) {
    /* Tag-framed: flag and reference from ,M; parv[1] is the target. */
    const char *ml = cli_s2s_ml(cptr);

    switch (ml[0]) {
    case '+': is_start = 1; break;
    case '-': is_end = 1; break;
    case 'c': is_concat = 1; break;
    case '.': break;
    default:
      return 0;  /* unknown flag, or a malformed ,M (see parse_server) */
    }
    batch_ref = ml + 1;

    if (parc < 2 || EmptyString(parv[1]))
      return 0;
    target = parv[1];
    text = (parc >= 3 && !EmptyString(parv[2])) ? parv[2] : "";
  } else {
    /* Body-framed: flag and reference lead parv[1]. */
    if (parc < 3)
      return 0;

    batch_ref = parv[1];

    /* Parse batch modifier */
    if (batch_ref[0] == '+') {
      is_start = 1;
      batch_ref++;
    } else if (batch_ref[0] == '-') {
      is_end = 1;
      batch_ref++;
    } else if (batch_ref[0] == 'c') {
      is_concat = 1;
      batch_ref++;
    }

    /* Check for client-only tags (@-prefixed param, only on start
     * messages).  Kept for older senders, which put them here. */
    if (is_start && parc >= 4 && parv[2][0] == '@') {
      client_tags = parv[2] + 1;  /* skip @ prefix */
      target = parv[3];
      text = (parc >= 5 && !EmptyString(parv[4])) ? parv[4] : "";
    } else {
      target = parv[2];
      text = (parc >= 4 && !EmptyString(parv[3])) ? parv[3] : "";
    }
  }

  if (EmptyString(batch_ref))
    return 0;

  /* Client-only tags in the ,C segment (audit 0.1) take precedence over
   * the body form; only a start line carries them. */
  if (is_start && cli_s2s_client_tags(cptr)[0])
    client_tags = cli_s2s_client_tags(cptr);

  /* A start line opens the batch here first (a reused reference frees
   * the old one), so a channel batch's relay route is fixed before the
   * start line goes anywhere; every later line looks the batch up. */
  if (is_start) {
    batch = find_s2s_multiline_batch(batch_ref);
    if (batch) {
      /* Batch ID collision - clear old one */
      free_s2s_multiline_batch(batch);
    }

    batch = create_s2s_multiline_batch(batch_ref, target, sptr, cptr,
                                       client_tags,
                                       cli_s2s_msgid(cptr), cli_s2s_time_ms(cptr));
    /* A channel batch's route (W5 Task 13): the multiline links with a
     * member behind them now, never the source.  A channel unknown here
     * has no member here: the route is empty and nothing is relayed. */
    if (batch && IsChannelName(target)) {
      int max_links = ml_down_count();
      struct Client **links = max_links
          ? (struct Client **)MyMalloc(sizeof(*links) * max_links) : NULL;
      int nlinks = ml_channel_links(FindChannel(target), cli_from(cptr),
                                    links, max_links);
      int i, n = 0;

      for (i = 0; i < nlinks; i++)
        if (IsMultiline(links[i]))
          links[n++] = links[i];
      if (n) {
        batch->route = links;
      } else if (links) {
        MyFree(links);
      }
      batch->route_count = n;
      batch->routed = 1;

      /* The far side's check (server_relay_channel_allowed), as for a
       * single line from another server: the sender -- an alias as its
       * primary -- may speak by this server's view of the channel.  A
       * remote member may (a delayed-join one is revealed here now); a
       * non-member, a zombie (KICKed here, its PART not back yet)
       * included, is held to +n, +m, the bans and the off-channel modes.
       * Refused, the batch goes nowhere from here -- not relayed on (the
       * route is emptied before the start line goes out), not delivered,
       * stored or pushed -- and the sender is answered as a single line's
       * is -- the device that sent it, not its primary; a NOTICE is not
       * answered.  An older origin's batch and a desync are what this
       * catches: an origin that checks refuses first. */
      {
        struct Channel *chptr = FindChannel(target);
        struct Client *face = (IsBouncerAlias(sptr) && cli_alias_primary(sptr))
                              ? cli_alias_primary(sptr) : sptr;

        if (chptr && !server_relay_channel_allowed(face, chptr,
                                                   batch->is_notice)) {
          batch->refused = 1;
          batch->route_count = 0;
          /* The client that sent the batch -- a device, back along the
           * link it came from, not its primary, which never sent it (as
           * server_relay_channel_message answers). */
          if (!batch->is_notice)
            send_reply(sptr, ERR_CANNOTSENDTOCHAN, chptr->chname);
        }
      }
    }
  } else
    batch = find_s2s_multiline_batch(batch_ref);

  /* Propagate ML tokens only to multiline-capable servers.
   * Legacy servers don't understand the ML token and silently drop it.
   * Fallback PRIVMSGs for legacy servers are sent from
   * deliver_s2s_multiline_batch() when the batch completes.
   *
   * A channel batch goes only toward links with a member behind them
   * (W5 Task 13), the WHOLE batch to the links its start line went to:
   * recomputed per line, a link that lost its last member mid-batch would
   * get a start and no end (a batch slot held there until it times out),
   * and one that gained a member would get an end with no start.  A
   * channel line of a batch this server holds no record of (the create
   * failed: the per-link cap, a full table) goes to the links with a
   * member now, as best effort.  A DM batch still goes to every
   * multiline link but the source.
   *
   * Each line carries the originating server's batch msgid and time
   * forward: the ones on this line (a start line, or a tag-framed line
   * restating them), else -- an older sender's untagged continuation --
   * the ones stored with the batch here.  With neither, ml_send_line
   * keeps the body form rather than mint an id.  Toward a tag-carrying
   * link the framing and client tags go in the tag region (audit 0.1). */
  {
    struct DLink *lp;
    const char *fwd_msgid = NULL;
    uint64_t fwd_time_ms = 0;
    char flag = is_start ? '+' : (is_end ? '-' : (is_concat ? 'c' : '.'));

    if (cli_s2s_msgid(cptr)[0]) {
      fwd_msgid = cli_s2s_msgid(cptr);
      fwd_time_ms = cli_s2s_time_ms(cptr);
    } else if (!is_start && batch && batch->msgid[0]) {
      fwd_msgid = batch->msgid;
      fwd_time_ms = batch->time_ms;
    }

    if (batch && batch->routed) {
      /* The route fixed at the start line, compared with the live
       * downlinks only. */
      for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
        struct Client *srv = lp->value.cptr;
        int i;

        for (i = 0; i < batch->route_count; i++)
          if (batch->route[i] == srv)
            break;
        if (i == batch->route_count)
          continue;
        if (srv == cli_from(cptr) || !IsMultiline(srv))
          continue;  /* never in a route; a new link at a freed address */
        ml_send_line(sptr, srv, flag, batch_ref, target, client_tags, text,
                     fwd_time_ms, fwd_msgid);
      }
    } else if (IsChannelName(target)) {
      /* No record of this batch here: the links with a member now. */
      int max_links = ml_down_count();
      struct Client **links = max_links
          ? (struct Client **)MyMalloc(sizeof(*links) * max_links) : NULL;
      int nlinks = ml_channel_links(FindChannel(target), cli_from(cptr),
                                    links, max_links);
      int i;

      for (i = 0; i < nlinks; i++) {
        if (!IsMultiline(links[i]))
          continue;  /* Legacy server — handled by fallback at batch end */
        ml_send_line(sptr, links[i], flag, batch_ref, target, client_tags,
                     text, fwd_time_ms, fwd_msgid);
      }
      if (links)
        MyFree(links);
    } else {
      for (lp = cli_serv(&me)->down; lp; lp = lp->next) {
        struct Client *srv = lp->value.cptr;
        if (srv == cli_from(cptr))
          continue;  /* Don't send back to source */
        if (!IsMultiline(srv))
          continue;  /* Legacy server — handled by fallback at batch end */
        ml_send_line(sptr, srv, flag, batch_ref, target, client_tags, text,
                     fwd_time_ms, fwd_msgid);
      }
    }
    /* ml_send_line arms the batch's time for its S2S tags, and with it
     * the client-facing event time, which no relay send consumes: left
     * armed, it stamped the next client line anything here sent with
     * only a client msgid armed (an AWAY change, much later). */
    sendcmdto_set_client_event(NULL, 0);
  }

  /* A tag-framed continuation or end line restates the batch's msgid
   * and time in its @A prefix only because version-A tags must carry
   * one; it is not an event of its own.  Once relayed, clear them so
   * the rest of this line's handling sees what an untagged continuation
   * always left: on the end line, deliver_s2s_multiline_batch's
   * fallback PRIVMSGs after the first take their tags from this link
   * and must keep minting their own msgids, not repeat the batch's. */
  if (cli_s2s_ml(cptr)[0] && !is_start) {
    cli_s2s_msgid(cptr)[0] = '\0';
    cli_s2s_time_ms(cptr) = 0;
  }

  if (is_start) {
    /* Add first line if present */
    if (batch && !EmptyString(text))
      add_s2s_multiline_message(batch, text, 0);
  }
  else if (is_end) {
    /* End batch and deliver */
    if (batch) {
      /* Capture forwarded paste URL from end token text param */
      if (!EmptyString(text))
        ircd_strncpy(batch->paste_url, text, sizeof(batch->paste_url));
      deliver_s2s_multiline_batch(batch, cptr);
      free_s2s_multiline_batch(batch);
    }
  }
  else {
    /* Continuation line */
    if (batch)
      add_s2s_multiline_message(batch, text, is_concat);
  }

  return 0;
}
