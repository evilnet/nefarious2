/*
 * IRC - Internet Relay Chat, ircd/bouncer_wire.c
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * See include/bouncer_wire.h.  Keep this file free of ircd headers:
 * it is compiled standalone for the cmocka suite.
 */
#include "bouncer_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int bounce_legacy_link_knows(int link_aware, int link_gated,
                             int face_behind_link)
{
  /* An aware link follows the session itself; a gated one has been sent
   * nothing yet; the face's own direction introduced it to us. */
  if (link_aware || link_gated || face_behind_link)
    return 0;
  return 1;
}

int bounce_burst_gate_passes(const char *tok)
{
  /* TOK_KILL, TOK_SQUIT, TOK_END_OF_BURST and TOK_END_OF_BURST_ACK
   * (msg.h; this file takes no ircd header, the cmocka suite checks the
   * spellings against msg.h). */
  if (!tok)
    return 0;
  return !strcmp(tok, "D") || !strcmp(tok, "SQ")
         || !strcmp(tok, "EB") || !strcmp(tok, "EA");
}

enum bounce_demote_bar bounce_demote_check(enum bounce_demote_stage stage,
                                           const struct bounce_demote_facts *f)
{
  if (!f)
    return BOUNCE_DEMOTE_NO_NEW_HOME;
  /* Different Keycloak users are never merged, whatever else holds. */
  if (f->kc_id_conflict)
    return BOUNCE_DEMOTE_KC_CONFLICT;
  if (!f->new_home_known)
    return BOUNCE_DEMOTE_NO_NEW_HOME;
  /* A legacy home has no sessions and never hears BX C. */
  if (!f->new_home_aware)
    return BOUNCE_DEMOTE_LEGACY_HOME;
  if (!f->face_account_user)
    return BOUNCE_DEMOTE_NOT_ACCOUNT_USER;
  /* Before the demote the face is a live primary; after it, the alias
   * the demote made. */
  if (stage == BOUNCE_DEMOTE_FINISH ? !f->face_alias : f->face_alias)
    return BOUNCE_DEMOTE_FACE_ALIAS;
  if (f->face_held)
    return BOUNCE_DEMOTE_FACE_HELD;
  /* Its own exit holds the session; an alias exit would end it. */
  if (f->face_dying)
    return BOUNCE_DEMOTE_FACE_DYING;
  if (!f->session_found)
    return BOUNCE_DEMOTE_NO_SESSION;
  if (f->session_slot != (stage == BOUNCE_DEMOTE_FINISH ? BOUNCE_SLOT_EMPTY
                                                       : BOUNCE_SLOT_FACE))
    return BOUNCE_DEMOTE_SESSION_SLOT;
  /* The finish's account rules, asked at both steps. */
  if (!f->new_account)
    return BOUNCE_DEMOTE_NEW_ACCOUNT;
  if (!f->session_account)
    return BOUNCE_DEMOTE_SESSION_ACCOUNT;
  return BOUNCE_DEMOTE_OK;
}

const char *bounce_demote_bar_name(enum bounce_demote_bar bar)
{
  switch (bar) {
  case BOUNCE_DEMOTE_OK:               return "ok";
  case BOUNCE_DEMOTE_NO_NEW_HOME:      return "no new primary";
  case BOUNCE_DEMOTE_LEGACY_HOME:      return "legacy home";
  case BOUNCE_DEMOTE_NOT_ACCOUNT_USER: return "not a logged-in user";
  case BOUNCE_DEMOTE_FACE_ALIAS:       return "alias state";
  case BOUNCE_DEMOTE_FACE_HELD:        return "held ghost";
  case BOUNCE_DEMOTE_FACE_DYING:       return "exiting";
  case BOUNCE_DEMOTE_NO_SESSION:       return "no session";
  case BOUNCE_DEMOTE_SESSION_SLOT:     return "not the session's primary";
  case BOUNCE_DEMOTE_NEW_ACCOUNT:      return "new primary's account differs";
  case BOUNCE_DEMOTE_SESSION_ACCOUNT:  return "session's account differs";
  case BOUNCE_DEMOTE_KC_CONFLICT:      return "Keycloak ids differ";
  }
  return "?";
}

enum bounce_merge_choice bounce_merge_choose(int we_lose,
                                             enum bounce_demote_bar bar)
{
  /* Both sides read the same two ids: neither merges. */
  if (bar == BOUNCE_DEMOTE_KC_CONFLICT)
    return BOUNCE_MERGE_CLASSIC;
  if (!we_lose)
    return BOUNCE_MERGE_REFUSE;
  return bar == BOUNCE_DEMOTE_OK ? BOUNCE_MERGE_SWAP : BOUNCE_MERGE_CLASSIC;
}

char bounce_hold_stamp(int held, int primary)
{
  if (held)
    return BOUNCE_HOLD_MARK_HELD;
  return primary ? BOUNCE_HOLD_MARK_PRIMARY : BOUNCE_HOLD_MARK_OUTSIDER;
}

int bounce_hold_mark_valid(char mark)
{
  return mark == BOUNCE_HOLD_MARK_HELD || mark == BOUNCE_HOLD_MARK_PRIMARY
         || mark == BOUNCE_HOLD_MARK_OUTSIDER;
}

int bounce_hold_marks_trusted_path(int hops, int hops_with_h, int reached_us,
                                   int sent_h, int tags_on)
{
  /* We send marks only while the tags are on; a peer judges ours by the
   * H our SERVER line announced, so we trust its marks only when it can
   * trust ours; and every server between its home and us must relay
   * them. */
  if (!tags_on || !reached_us || !sent_h || hops <= 0)
    return 0;
  return hops_with_h == hops;
}

enum bounce_alias_filing bounce_alias_filing(int exact, int by_primary,
                                             int by_account, int unmirrored)
{
  if (exact)
    return BOUNCE_FILE_EXACT;
  if (by_primary)
    return BOUNCE_FILE_PRIMARY;
  /* The account's session stands in for an id only while that id may
   * still become ours by a rename -- never for one BS C kept out. */
  return by_account && !unmirrored ? BOUNCE_FILE_ACCOUNT : BOUNCE_FILE_NONE;
}

enum bounce_bxc_known bounce_bxc_known_alias(int behind_link, int same_primary,
                                             int filed_as_named, int same_nick,
                                             int same_sessid)
{
  /* Only the alias's own server speaks for it, over its own link. */
  if (!behind_link)
    return BOUNCE_BXC_KNOWN_IGNORE;
  if (same_primary && filed_as_named && same_nick && same_sessid)
    return BOUNCE_BXC_KNOWN_KEEP;
  return BOUNCE_BXC_KNOWN_REFILE;
}

enum bounce_promote_session
bounce_promote_session(int exact, int by_old_primary, int ambiguous,
                       int new_on_roster)
{
  if (exact)
    return BOUNCE_PROMOTE_EXACT;
  /* Both keys: the old primary's one session, and the new primary on its
   * roster.  Narrower than an alias's filing: a promote changes who the
   * session's primary is. */
  if (by_old_primary && !ambiguous && new_on_roster)
    return BOUNCE_PROMOTE_PRIMARY;
  return BOUNCE_PROMOTE_NONE;
}

int bounce_server_at_or_behind(const void *srv, const void *departing,
                               const void *(*up)(const void *))
{
  int hops;

  if (!srv || !departing || !up)
    return 0;
  for (hops = 0; srv && hops < BOUNCE_MAX_SERVER_DEPTH; hops++) {
    const void *next;

    if (srv == departing)
      return 1;
    next = up(srv);
    if (next == srv)
      return 0;     /* the root: our own server */
    srv = next;
  }
  return 0;
}

int bounce_squit_prepares(int has_primary, int primary_local,
                          int primary_behind, int origin_behind)
{
  /* Where the primary is, when there is one; the recorded origin only
   * for a session that has none. */
  if (has_primary)
    return !primary_local && primary_behind;
  return origin_behind;
}

enum bounce_hold_expiry bounce_hold_expiry_action(int has_primary,
                                                  int primary_ours_held,
                                                  int alias_count)
{
  if (has_primary && !primary_ours_held)
    return BOUNCE_HOLD_KEEP;
  if (alias_count > 0)
    return BOUNCE_HOLD_PROMOTE;
  return has_primary ? BOUNCE_HOLD_END : BOUNCE_HOLD_DROP;
}

int bounce_alias_is_own(int has_slot, int primary_set, int primary_is_slot,
                        int primary_is_user)
{
  /* Another copy's device: it follows a user who is not our primary. */
  return !(has_slot && primary_set && !primary_is_slot && primary_is_user);
}

int bounce_same_session_yields(int ours_holding, int ours_live,
                               int theirs_active, int their_primary,
                               int kc_conflict)
{
  return ours_holding && !ours_live && theirs_active && their_primary
         && !kc_conflict;
}

int bounce_bsx_keeps(int has_primary, int primary_ours, int primary_killed)
{
  return has_primary && primary_ours && !primary_killed;
}

enum bounce_bsa_action bounce_bsa_action(int resolved, int cand_alias,
                                         int cand_on_roster, int cand_ours,
                                         int slot_ours)
{
  /* A connection the line names for its own sake (an alias's activity),
   * or one the sender cannot speak for. */
  if (resolved && (cand_alias || cand_on_roster || cand_ours))
    return BOUNCE_BSA_IGNORE;
  /* Our own client holds the slot: we decide what it is. */
  if (slot_ours)
    return BOUNCE_BSA_IGNORE;
  return resolved ? BOUNCE_BSA_INSTALL : BOUNCE_BSA_NUMERIC;
}

int bounce_bsa_keeps_seen_primary(int resolved, int in_burst, int slot_seen)
{
  return !resolved && in_burst && slot_seen;
}

int bounce_bsd_keeps_seen_primary(int resolved, int slot_seen)
{
  return !resolved && slot_seen;
}

char bounce_record_hold_mark(int record_names_client, int record_holding,
                             int live_aliases)
{
  if (!record_names_client)
    return 0;
  /* The record's primary: held as its own server reads it, else live. */
  return bounce_hold_stamp(record_holding && !live_aliases, 1);
}

int bounce_bsa_yields(int in_burst, int slot_ours_held, int cand_member,
                      int ours_holding, int kc_conflict)
{
  /* The live copy wins, as at BS C: our held ghost holds the slot, the
   * peer's member attached outside its burst. */
  return !in_burst && slot_ours_held && cand_member
         && bounce_same_session_yields(ours_holding, 0, 1, 1, kc_conflict);
}

enum bounce_bsd_action bounce_bsd_action(int kc_conflict, int slot_ours)
{
  if (kc_conflict)
    return BOUNCE_BSD_FORWARD;
  return slot_ours ? BOUNCE_BSD_NOTE : BOUNCE_BSD_APPLY;
}

int bounce_bsd_reannounces(enum bounce_bsd_action action, int slot_live,
                           int link_hold_mark)
{
  /* The sender's copy went held while ours is live: the live copy wins,
   * and a held copy yields to a BS A sent outside a burst. */
  return action == BOUNCE_BSD_NOTE && slot_live && link_hold_mark;
}

enum bounce_bxp_session_action
bounce_bxp_session_action(int slot_ours, int slot_held, int old_is_slot,
                          int new_is_slot, int ours_holding, int kc_conflict)
{
  /* A slot that is not ours follows the sender, and a swap of our own
   * face renumbers it. */
  if (!slot_ours || old_is_slot)
    return BOUNCE_BXP_APPLY;
  /* The line names our own client as the face: the record holds it
   * already (a held ghost stays held; a yield would exit it). */
  if (new_is_slot)
    return BOUNCE_BXP_KEEP;
  /* Another server's copy: our held ghost yields to its live one, as at
   * BS A; our live primary stays. */
  if (slot_held && bounce_same_session_yields(ours_holding, 0, 1, 1, kc_conflict))
    return BOUNCE_BXP_YIELD;
  return BOUNCE_BXP_KEEP;
}

enum bounce_disconnect
bounce_disconnect_action(const struct bounce_disconnect_facts *f)
{
  /* The hold's own guards stand for a promote too. */
  if (!f || f->killed || !f->logged_in || !f->bouncer_on || !f->local_user
      || !f->active_primary)
    return BOUNCE_DISCONNECT_EXIT;
  /* A live device takes over, whatever the preference: here at once,
   * elsewhere at the next tick. */
  if (f->own_aliases > 0)
    return !f->local_tried ? BOUNCE_DISCONNECT_PROMOTE_LOCAL
         : f->wants_hold ? BOUNCE_DISCONNECT_HOLD_PROMOTE
         : BOUNCE_DISCONNECT_BRIEF_PROMOTE;
  /* Nothing to promote: the preference decides. */
  return f->wants_hold ? BOUNCE_DISCONNECT_HOLD : BOUNCE_DISCONNECT_EXIT;
}


enum bounce_orphan_action
bounce_orphan_alias_action(int local, int has_primary, int filed,
                           int primary_live, int kc_conflict)
{
  /* Another server's alias is that server's; one that follows a primary
   * is no orphan. */
  if (!local || has_primary)
    return BOUNCE_ORPHAN_KEEP;
  if (filed && primary_live && !kc_conflict)
    return BOUNCE_ORPHAN_REPOINT;
  return BOUNCE_ORPHAN_EXIT;
}

int bounce_bsx_ends_device(int sender_holds, int own, int follows_sender,
                           int same_id, int kc_conflict)
{
  return sender_holds && own && follows_sender && same_id && !kc_conflict;
}

int bounce_session_end_exits(enum bounce_session_end how, int own)
{
  /* A KILL ends the whole session; a retire, only our own copy. */
  return how == BOUNCE_END_KILL || own;
}

int bounce_forced_exit_punitive(enum bounce_forced_exit why)
{
  return why == BOUNCE_FORCED_BAN || why == BOUNCE_FORCED_SERVICES;
}

enum bounce_forced_action
bounce_forced_exit_action(enum bounce_forced_exit why, int is_alias,
                          int session_primary, int primary_ours,
                          int primary_remote)
{
  if (!bounce_forced_exit_punitive(why))
    /* A fault: a primary goes through the disconnect rule; a device's
     * exit is its own. */
    return is_alias ? BOUNCE_FORCED_PLAIN : BOUNCE_FORCED_DISCONNECT;
  if (is_alias) {
    if (primary_ours)
      return BOUNCE_FORCED_END_BY_PRIMARY;
    /* A primary on another server is that server's to exit: the end goes
     * there. */
    return primary_remote ? BOUNCE_FORCED_END_BY_HOLDER : BOUNCE_FORCED_PLAIN;
  }
  return session_primary ? BOUNCE_FORCED_END_SESSION : BOUNCE_FORCED_PLAIN;
}

int bounce_kill_takes_killer(int killer_device_here, int killer_is_victim,
                             int killer_in_session, int victim_is_primary)
{
  /* Only a device of ours that the victim's session end would reach: the
   * session's primary is the victim, and the KILLer is not it. */
  return killer_device_here && !killer_is_victim && killer_in_session
         && victim_is_primary;
}

enum bounce_device_kill bounce_device_kill_action(int primary_ours,
                                                  int primary_leaving)
{
  if (!primary_ours)
    return BOUNCE_DEVICE_KILL_ELSEWHERE;
  return primary_leaving ? BOUNCE_DEVICE_KILL_UNDER_WAY
                         : BOUNCE_DEVICE_KILL_END_HERE;
}

char bounce_member_end_letter(enum bounce_member_end how)
{
  switch (how) {
  case BOUNCE_MEMBER_END_HOLD_OFF:
    return 'O';
  case BOUNCE_MEMBER_END_DETACH:
    return 'T';
  case BOUNCE_MEMBER_END_RESET:
    return 'R';
  case BOUNCE_MEMBER_END_DISCONNECT:
    break;
  }
  return 'D';
}

int bounce_member_end_parse(const char *letter)
{
  if (!letter || !letter[0] || letter[1])
    return -1;
  switch (letter[0]) {
  case 'D':
    return BOUNCE_MEMBER_END_DISCONNECT;
  case 'O':
    return BOUNCE_MEMBER_END_HOLD_OFF;
  case 'T':
    return BOUNCE_MEMBER_END_DETACH;
  case 'R':
    return BOUNCE_MEMBER_END_RESET;
  }
  return -1;
}

unsigned int bounce_end_side_effects(enum bounce_member_end how)
{
  switch (how) {
  case BOUNCE_MEMBER_END_HOLD_OFF:
    return BOUNCE_END_FX_HOLD_OFF;
  case BOUNCE_MEMBER_END_DETACH:
    return BOUNCE_END_FX_HOLD_OFF | BOUNCE_END_FX_WEBPUSH_FORGET;
  case BOUNCE_MEMBER_END_DISCONNECT:
  case BOUNCE_MEMBER_END_RESET:
    break;
  }
  return 0;
}

int bounce_end_asker_applies(enum bounce_end_route route)
{
  return route != BOUNCE_ROUTE_CARRY;
}

int bounce_member_end_resolve_admits(int alias, int on_roster, int ours,
                                     int held_ghost)
{
  return !alias && !on_roster && (!ours || held_ghost);
}

int bounce_end_refused(enum bounce_member_end how, int enforced)
{
  return how == BOUNCE_MEMBER_END_DETACH && enforced;
}

int bounce_end_takes_device(int filed, int same_id, int kc_conflict)
{
  return (filed || same_id) && !kc_conflict;
}

enum bounce_end_route bounce_end_route(int has_primary, int primary_ours,
                                       int route_reads_carry)
{
  /* We hold it, or nobody does. */
  if (!has_primary || primary_ours)
    return BOUNCE_ROUTE_HERE;
  return route_reads_carry ? BOUNCE_ROUTE_CARRY : BOUNCE_ROUTE_OWN_COPY;
}

enum bounce_bse_action bounce_bse_action(int known_kind, int found,
                                         int has_primary, int primary_ours,
                                         int toward_sender,
                                         int route_reads_carry,
                                         int active, int handed_to_primary,
                                         int link_gated)
{
  if (!known_kind || !found)
    return BOUNCE_BSE_DROP;
  if (!has_primary || primary_ours)
    return BOUNCE_BSE_END;
  /* Never toward a server that would drop it. */
  if (!route_reads_carry)
    return BOUNCE_BSE_DROP;
  if (!toward_sender)
    return BOUNCE_BSE_FORWARD;
  /* Back toward the sender only when our own promote handed the session
   * to the device there that is now its primary: that BX P is queued on
   * the link ahead of this line (not while the link is gated, whose BX P
   * may not have gone), so the sender reads that it holds the session
   * first.  Never otherwise: two records that each name the other's
   * client would pass the line back and forth. */
  return active && handed_to_primary && !link_gated ? BOUNCE_BSE_RETURN
                                                    : BOUNCE_BSE_DROP;
}

enum bounce_end_primary bounce_end_primary(enum bounce_member_end how,
                                           int primary_ours, int held,
                                           int handled)
{
  if (!primary_ours)
    return BOUNCE_END_PRIMARY_REMOTE;
  /* A held ghost leaves even when it is the handled connection: it has no
   * connection to carry on with. */
  if (held)
    return BOUNCE_END_PRIMARY_EXITS;
  if (handled)
    return BOUNCE_END_PRIMARY_ASKED;
  if (how == BOUNCE_MEMBER_END_RESET)
    return BOUNCE_END_PRIMARY_EXITS;
  return BOUNCE_END_PRIMARY_STAYS;
}

int bounce_bsx_keep_reannounces(int kept, int link_hold_mark)
{
  return kept && link_hold_mark;
}

int bounce_end_note_replaces(int noted, int incoming)
{
  /* The first end is kept, as on the success path; only a RESET-kind end
   * overrides a noted end of another kind. */
  return noted < 0
         || (incoming == BOUNCE_MEMBER_END_RESET
             && noted != BOUNCE_MEMBER_END_RESET);
}

enum bounce_crossed_action bounce_crossed_bxx_action(int handed_to_it,
                                                     int installed,
                                                     int active,
                                                     int own_devices,
                                                     int noted)
{
  if (!active)
    return BOUNCE_CROSSED_LEAVE;
  if (!handed_to_it)
    return installed ? BOUNCE_CROSSED_KEEP : BOUNCE_CROSSED_LEAVE;
  /* The end the device's server asked for just before the exit. */
  if (noted)
    return BOUNCE_CROSSED_END_NOTED;
  return own_devices > 0 ? BOUNCE_CROSSED_PROMOTE : BOUNCE_CROSSED_END;
}

enum bounce_bxp_unknown bounce_bxp_unknown_action(int old_known, int new_known,
                                                  int old_is_lines_primary,
                                                  int new_numeric_ok,
                                                  int old_is_crossed_face)
{
  if (old_known && !new_known && old_is_lines_primary && new_numeric_ok)
    return BOUNCE_BXP_HOLD_OLD;
  if (!old_known && old_is_crossed_face) {
    if (new_known)
      return BOUNCE_BXP_FOLLOW_CROSSED;
    if (new_numeric_ok)
      return BOUNCE_BXP_RENUMBER_CROSSED;
  }
  return BOUNCE_BXP_FORWARD;
}

int bounce_bx_numeric_ok(const char *numeric)
{
  int i;

  if (!numeric)
    return 0;
  for (i = 0; i < 5; i++) {
    char c = numeric[i];

    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
          || (c >= '0' && c <= '9') || c == '[' || c == ']'))
      return 0;
  }
  return numeric[5] == '\0';
}

int bounce_bxp_forwardable(const char *old_numeric, const char *new_numeric)
{
  return bounce_bx_numeric_ok(old_numeric) && bounce_bx_numeric_ok(new_numeric);
}

enum bounce_crossed_note bounce_crossed_note_state(int noted, int slot_is_kept)
{
  if (!noted)
    return BOUNCE_NOTE_NONE;
  return slot_is_kept ? BOUNCE_NOTE_KEPT : BOUNCE_NOTE_STALE;
}

enum bounce_crossed_backstop
bounce_crossed_backstop_action(int noted, int slot_is_kept, long age,
                               long wait_max)
{
  switch (bounce_crossed_note_state(noted, slot_is_kept)) {
  case BOUNCE_NOTE_NONE:
    return BOUNCE_BACKSTOP_NONE;
  case BOUNCE_NOTE_STALE:
    return BOUNCE_BACKSTOP_DROP;
  case BOUNCE_NOTE_KEPT:
    break;
  }
  return age < wait_max ? BOUNCE_BACKSTOP_WAIT : BOUNCE_BACKSTOP_END;
}

int bounce_crossed_replace_retracts(int noted, int new_is_kept)
{
  return noted && !new_is_kept;
}

enum bounce_repoint_take bounce_repoint_take(int alias, int is_new,
                                             int follows_old, int follows_none,
                                             int on_roster, int same_id,
                                             int same_account, int kc_conflict,
                                             int ours)
{
  /* Never the new primary, which follows nobody from now on, and never a
   * client of another account or Keycloak user, however it was found. */
  if (!alias || is_new || !same_account || kc_conflict)
    return BOUNCE_REPOINT_SKIP;
  /* A device of the outgoing client: one that follows it, filed anywhere,
   * or one filed in the record -- by numeric and by id -- that follows
   * nobody. */
  if (!(follows_old || (follows_none && on_roster && same_id)))
    return BOUNCE_REPOINT_SKIP;
  return ours ? BOUNCE_REPOINT_OWN : BOUNCE_REPOINT_REMOTE;
}

enum bounce_swap_member
bounce_swap_membership(const struct bounce_swap_facts *f)
{
  /* Only a swap's legacy links hold the survivor where the face was. */
  if (!f || !f->swap)
    return BOUNCE_SWAP_SKIP;
  /* A membership the face held as the session's primary, in a channel a
   * client of another server can be in, that the survivor is not in. */
  if (f->face_alias || f->zombie || f->local_channel || f->survivor_member)
    return BOUNCE_SWAP_SKIP;
  /* While the survivor's side is not complete, our channel's modes may
   * not be the ones that stand: taken now, judged when it is
   * (bounce_untold_settle()). */
  if (f->held)
    return BOUNCE_SWAP_TAKE;
  /* The channel's admission modes, as m_join reads them, for the
   * survivor; +Z for the face too, which stays in as a device. */
  if ((f->ssl_only && (f->survivor_plaintext || f->face_plaintext))
      || (f->oper_only && !f->survivor_oper)
      || (f->admin_only && !f->survivor_admin))
    return BOUNCE_SWAP_KICK;
  return BOUNCE_SWAP_TAKE;
}

enum bounce_untold_verdict
bounce_untold_settle(const struct bounce_untold_facts *f)
{
  if (!f || f->held)
    return BOUNCE_UNTOLD_WAIT;
  /* Its own server has it in the channel: never out from here alone, and
   * never a JOIN (that server holds the membership, or has just taken it
   * back itself): the status earned here, once it can be said. */
  if (f->named)
    return f->gated ? BOUNCE_UNTOLD_WAIT : BOUNCE_UNTOLD_STATUS;
  /* A lost timestamp's winning modes, else our channel's own.  A KICK
   * goes away from the client's own server: it does not wait for our
   * burst to it. */
  if (f->judged ? f->refused : f->swap_refused)
    return BOUNCE_UNTOLD_KICK;
  /* Allowed in, and nothing here to say it from: out, everywhere alike. */
  if (!f->device_here)
    return BOUNCE_UNTOLD_KICK;
  return f->gated ? BOUNCE_UNTOLD_WAIT : BOUNCE_UNTOLD_SAY;
}


/* ---------------------------------------------------------------- */
/* W3 12c-2b: the chooser and the hold-on planner                    */
/* ---------------------------------------------------------------- */

int bounce_choose_best_held(const struct bounce_choose_row *rows, int n,
                            unsigned long skip)
{
  int i, best = -1;

  if (!rows)
    return -1;
  if (n > BOUNCE_CHOOSE_MAX_ROWS)
    n = BOUNCE_CHOOSE_MAX_ROWS;
  for (i = 0; i < n; i++) {
    if (!rows[i].held || (skip & (1UL << i)))
      continue;
    if (best < 0) {
      best = i;
      continue;
    }
    /* Ours first: a local ghost avoids a cross-server transfer. */
    if (rows[i].primary_ours && !rows[best].primary_ours) {
      best = i;
      continue;
    }
    /* Then the most recent disconnect (bounce_find_best_held()'s test,
     * which reads no locality here). */
    if (rows[i].disconnect_time > rows[best].disconnect_time)
      best = i;
  }
  return best;
}

/** A held replica nothing reachable holds: no holder here, no primary,
 * no ghost numeric, no devices. */
static int choose_garbage(const struct bounce_choose_row *r)
{
  return !r->local_holder && !r->primary && !r->ghost_numeric && !r->devices;
}

/** The live-session check: the first session left in list order. */
static void choose_live(const struct bounce_choose_row *rows, int n,
                        unsigned long gone, int tls_refused,
                        enum bounce_choose_kind *kind, int *index)
{
  const struct bounce_choose_row *r;
  int i;

  *index = -1;
  for (i = 0; i < n && (gone & (1UL << i)); i++)
    ;
  if (i >= n) {
    *kind = BOUNCE_CHOOSE_NONE;
    return;
  }
  r = &rows[i];
  if (r->held) {
    *kind = BOUNCE_CHOOSE_UNREACHABLE;
    return;
  }
  *index = i;
  if (r->primary && r->primary_other)
    *kind = BOUNCE_CHOOSE_FOREIGN;
  else if (r->crossed)
    /* Its primary is kept here only until the holder decides who takes
     * over from a promote that crossed its device's exit: that primary's
     * own server has let it go.  An alias of it would follow a client
     * nobody holds (W3 final fix wave, M-2): wait, as for an announced
     * record; the holder's BX P or BS X, or the backstop, ends the wait. */
    *kind = BOUNCE_CHOOSE_WAIT;
  else if (!r->primary_ours && r->primary_server && r->primary
           && (tls_refused || !r->full))
    /* BOUNCER_REQUIRE_TLS holds wherever the primary is (#308), and
     * whether or not the session has room: a plaintext login takes no
     * device slot, so "full" is no answer to it. */
    *kind = tls_refused ? BOUNCE_CHOOSE_TLS : BOUNCE_CHOOSE_ACTIVE_REMOTE;
  else if (!r->primary)
    /* A record a peer has just announced has no primary only until that
     * peer's N and BS A arrive (fix round 3, I-1): reclaiming it would
     * make a second live primary under its id.  A plaintext login under
     * BOUNCER_REQUIRE_TLS reclaims nothing: it would be the session's
     * primary (#308). */
    *kind = r->announced ? BOUNCE_CHOOSE_WAIT
            : tls_refused ? BOUNCE_CHOOSE_TLS : BOUNCE_CHOOSE_ORPHAN;
  else if (tls_refused)
    /* Before the room is counted: kept out of the session, this login
     * registers beside it whether or not another device would fit.
     * Refusing it for room ("Account already has an active session")
     * closed a plaintext login for a limit it does not count toward,
     * where one device fewer let the same login register. */
    *kind = BOUNCE_CHOOSE_TLS;
  else if (r->full)
    *kind = BOUNCE_CHOOSE_FULL;
  else
    *kind = BOUNCE_CHOOSE_ACTIVE_ALIAS;
}

void bounce_choose(const struct bounce_choose_row *rows, int n,
                   int tls_refused, struct bounce_choice *out)
{
  unsigned long gone;
  int i;

  out->kind = BOUNCE_CHOOSE_NONE;
  out->index = -1;
  out->end_stale = 0;
  out->discard = 0;
  out->held_full = 0;
  out->active_kind = BOUNCE_CHOOSE_NONE;
  out->active_index = -1;
  out->tls_refused = tls_refused;
  if (!rows || n <= 0)
    return;
  if (n > BOUNCE_CHOOSE_MAX_ROWS)
    n = BOUNCE_CHOOSE_MAX_ROWS;

  /* 1. The Keycloak gate over every session, in order (#16). */
  for (i = 0; i < n; i++) {
    if (rows[i].kc == BKJ_END_STALE)
      out->end_stale |= 1UL << i;
    else if (rows[i].kc == BKJ_REFUSE) {
      out->kind = BOUNCE_CHOOSE_KC_REFUSE;
      out->index = i;
      return;
    }
  }
  gone = out->end_stale;

  /* 2. The best held session; garbage is dropped and the next taken. */
  for (;;) {
    const struct bounce_choose_row *r;
    int best = bounce_choose_best_held(rows, n, gone);

    if (best < 0)
      break;
    r = &rows[best];
    /* Never a revive into, or an alias of, another identity (f1b). */
    if (r->primary && r->primary_other) {
      out->kind = BOUNCE_CHOOSE_FOREIGN;
      out->index = best;
      break;
    }
    /* A plaintext login under BOUNCER_REQUIRE_TLS goes into no session,
     * held here (the revive) or on another server alike (#308). */
    if (r->primary_ours) {
      out->kind = tls_refused ? BOUNCE_CHOOSE_TLS : BOUNCE_CHOOSE_HELD_LOCAL;
      out->index = best;
      break;
    }
    if (r->primary_server && r->primary && !r->full) {
      out->kind = tls_refused ? BOUNCE_CHOOSE_TLS : BOUNCE_CHOOSE_HELD_REMOTE;
      out->index = best;
      break;
    }
    if (choose_garbage(r)) {
      out->discard |= 1UL << best;
      gone |= 1UL << best;
      continue;
    }
    /* Passed over: the live-session check decides. */
    out->held_full = r->primary && r->full;
    break;
  }

  /* 3. The live-session check (also what a failed revive falls back to). */
  choose_live(rows, n, gone, tls_refused, &out->active_kind,
              &out->active_index);
  if (out->index < 0) {
    out->kind = out->active_kind;
    out->index = out->active_index;
  }
}

/** The registration's route for one answer of the chooser. */
static enum bounce_resume_route route_of(enum bounce_choose_kind kind,
                                         int tls_refused)
{
  switch (kind) {
  case BOUNCE_CHOOSE_NONE:
    /* A plaintext login under BOUNCER_REQUIRE_TLS makes no session: it
     * registers in none (#308). */
    return tls_refused ? BOUNCE_ROUTE_PLAIN : BOUNCE_ROUTE_CREATE;
  case BOUNCE_CHOOSE_KC_REFUSE:     return BOUNCE_ROUTE_REJECT_KC;
  case BOUNCE_CHOOSE_HELD_LOCAL:    return BOUNCE_ROUTE_REVIVE;
  case BOUNCE_CHOOSE_HELD_REMOTE:   return BOUNCE_ROUTE_ALIAS_REMOTE;
  case BOUNCE_CHOOSE_ACTIVE_REMOTE: return BOUNCE_ROUTE_ALIAS_REMOTE;
  case BOUNCE_CHOOSE_ACTIVE_ALIAS:  return BOUNCE_ROUTE_ALIAS_LOCAL;
  case BOUNCE_CHOOSE_ORPHAN:        return BOUNCE_ROUTE_RECLAIM;
  case BOUNCE_CHOOSE_FULL:         return BOUNCE_ROUTE_REJECT_DUPLICATE;
  /* Kept out of the session, not refused: it registers beside it. */
  case BOUNCE_CHOOSE_TLS:           return BOUNCE_ROUTE_BESIDE;
  case BOUNCE_CHOOSE_UNREACHABLE:
  case BOUNCE_CHOOSE_FOREIGN:       /* never another identity */
    /* Sessions are left and none takes this login: it registers on its
     * own.  A plaintext login under BOUNCER_REQUIRE_TLS is beside them as
     * it is beside a session it would have gone into, and is told so the
     * same way: whatever else stands in the way, the rule keeps this
     * connection out of every session. */
    return tls_refused ? BOUNCE_ROUTE_BESIDE : BOUNCE_ROUTE_PLAIN;
  case BOUNCE_CHOOSE_WAIT:          return BOUNCE_ROUTE_DEFER;
  }
  return BOUNCE_ROUTE_PLAIN;
}

enum bounce_resume_route bounce_resume_route(const struct bounce_choice *c)
{
  return c ? route_of(c->kind, c->tls_refused) : BOUNCE_ROUTE_PLAIN;
}

enum bounce_resume_route
bounce_resume_route_fallback(const struct bounce_choice *c)
{
  return c ? route_of(c->active_kind, c->tls_refused) : BOUNCE_ROUTE_PLAIN;
}

enum bounce_hold_on_plan
bounce_hold_on_plan(const struct bounce_hold_on_facts *f)
{
  if (!f)
    return BOUNCE_HOLD_DEFER;
  /* Already some session's primary or device, of another account than its
   * own (fix round 2, N4): never a joiner, and never a second session. */
  if (f->foreign_member)
    return BOUNCE_HOLD_REFUSE_KC;
  if (f->member)
    return BOUNCE_HOLD_NOOP;
  /* R14(g): no hold or membership transition while a link is mid-burst. */
  if (f->burst)
    return BOUNCE_HOLD_DEFER;
  /* Never the end of another Keycloak user's session (W3-T12c-2b-a). */
  if (f->choice.end_stale)
    return BOUNCE_HOLD_REFUSE_KC;
  switch (f->choice.kind) {
  case BOUNCE_CHOOSE_KC_REFUSE:
    return BOUNCE_HOLD_REFUSE_KC;
  case BOUNCE_CHOOSE_NONE:
    /* A plaintext client under BOUNCER_REQUIRE_TLS makes no session, as
     * its login makes none (#308). */
    return f->tls_refused ? BOUNCE_HOLD_REFUSE_TLS : BOUNCE_HOLD_CREATE;
  case BOUNCE_CHOOSE_FULL:
    return BOUNCE_HOLD_REFUSE_FULL;
  case BOUNCE_CHOOSE_TLS:
    return BOUNCE_HOLD_REFUSE_TLS;
  case BOUNCE_CHOOSE_ORPHAN:
    return BOUNCE_HOLD_REFUSE_UNREACHABLE;
  case BOUNCE_CHOOSE_WAIT:
    /* A peer's primary on its way: a passing state (fix round 3, I-1). */
    return BOUNCE_HOLD_DEFER;
  case BOUNCE_CHOOSE_UNREACHABLE:
    return f->choice.held_full ? BOUNCE_HOLD_REFUSE_FULL
                               : BOUNCE_HOLD_REFUSE_UNREACHABLE;
  case BOUNCE_CHOOSE_FOREIGN:
    /* Another identity's primary (W3-T12c-2b-f1b); an alias in the slot
     * is no user to join at all. */
    return f->primary_user ? BOUNCE_HOLD_REFUSE_KC
                           : BOUNCE_HOLD_REFUSE_UNREACHABLE;
  case BOUNCE_CHOOSE_HELD_LOCAL:
  case BOUNCE_CHOOSE_HELD_REMOTE:
  case BOUNCE_CHOOSE_ACTIVE_REMOTE:
  case BOUNCE_CHOOSE_ACTIVE_ALIAS:
    break;
  }
  /* A session to join: its primary must be one a device can follow.  An
   * alias in the slot, or a legacy home, stays so (fix round 1, item 4: a
   * refusal that does not say "try again"); a dying primary is passing. */
  if (!f->primary_user || !f->primary_home_aware)
    return BOUNCE_HOLD_REFUSE_UNREACHABLE;
  if (f->primary_dying)
    return BOUNCE_HOLD_DEFER;
  if (f->full)
    return BOUNCE_HOLD_REFUSE_FULL;
  if (f->tls_refused)
    return BOUNCE_HOLD_REFUSE_TLS;
  return f->choice.kind == BOUNCE_CHOOSE_HELD_LOCAL ? BOUNCE_HOLD_JOIN_PROMOTE
                                                    : BOUNCE_HOLD_JOIN;
}

int bounce_hold_on_refused(enum bounce_hold_on_plan plan)
{
  return plan == BOUNCE_HOLD_REFUSE_KC || plan == BOUNCE_HOLD_REFUSE_FULL
         || plan == BOUNCE_HOLD_REFUSE_TLS || plan == BOUNCE_HOLD_DEFER
         || plan == BOUNCE_HOLD_REFUSE_UNREACHABLE;
}

int bounce_hold_on_acts(enum bounce_hold_on_plan plan)
{
  return plan == BOUNCE_HOLD_JOIN || plan == BOUNCE_HOLD_JOIN_PROMOTE
         || plan == BOUNCE_HOLD_CREATE;
}

const char *bounce_hold_on_plan_name(enum bounce_hold_on_plan plan)
{
  switch (plan) {
  case BOUNCE_HOLD_NOOP:             return "noop";
  case BOUNCE_HOLD_JOIN:             return "join";
  case BOUNCE_HOLD_JOIN_PROMOTE:     return "join+promote";
  case BOUNCE_HOLD_CREATE:           return "create";
  case BOUNCE_HOLD_REFUSE_KC:        return "refuse-keycloak";
  case BOUNCE_HOLD_REFUSE_FULL:      return "refuse-full";
  case BOUNCE_HOLD_REFUSE_TLS:       return "refuse-tls";
  case BOUNCE_HOLD_DEFER:            return "defer";
  case BOUNCE_HOLD_REFUSE_UNREACHABLE: return "refuse-unreachable";
  }
  return "unknown";
}

enum bounce_hold_tail bounce_hold_tail_step(enum bounce_hold_tail now,
                                            int on, int acts, int refused)
{
  if (on) {
    /* A refused +b is not set: what was pending stands. */
    if (refused)
      return now;
    return acts ? BOUNCE_HOLD_TAIL_ON : BOUNCE_HOLD_TAIL_NONE;
  }
  return acts ? BOUNCE_HOLD_TAIL_END : BOUNCE_HOLD_TAIL_NONE;
}

int bounce_hold_on_tells(int asker_device, int target_ours, int target_user,
                         int stands)
{
  return asker_device && !target_ours && target_user && stands;
}

int bounce_wait_entry_stays(long wait_until, long now, int waiting,
                            int *rearm_in)
{
  if (!wait_until || now >= wait_until || !waiting)
    return 0;
  if (rearm_in)
    *rearm_in = (int)(wait_until - now);
  return 1;
}

static int away_text_known(const char *text)
{
  return text && *text;
}

/* Is member @a i's event newer than member @a best's (time order, ties to
 * the lower index; untimed, 0, below every timed one)?  @a best -1: yes. */
static int away_newer(const struct bounce_away_member *members, int i, int best)
{
  if (best < 0)
    return 1;
  return members[i].ms > members[best].ms;
}

int bounce_away_aggregate(const struct bounce_away_member *members, int n,
                          const char *prev, const char *fallback,
                          const char **msg, int *winner)
{
  int present = -1, away = -1, star = -1;
  int timed_text = -1, last_text = -1, prev_held = -1;
  int i;

  for (i = 0; i < n; i++) {
    int state = members[i].state;

    if (state == BOUNCE_AWAY_STAR) {
      if (away_newer(members, i, star))
        star = i;
      continue;
    }
    if (state != BOUNCE_AWAY_AWAY) {
      /* Present, or never reported (unknown): someone is looking. */
      if (away_newer(members, i, present))
        present = i;
      continue;
    }
    if (away_newer(members, i, away))
      away = i;
    if (!away_text_known(members[i].text))
      continue;
    if (members[i].ms && away_newer(members, i, timed_text))
      timed_text = i;
    last_text = i;
    if (prev_held < 0 && away_text_known(prev)
        && 0 == strcmp(members[i].text, prev))
      prev_held = i;
  }
  if (present >= 0) {
    *msg = "";
    *winner = present;
    return BOUNCE_AWAY_PRESENT;
  }
  if (away < 0) {
    *msg = "*";
    *winner = star;
    return BOUNCE_AWAY_STAR;
  }
  if (timed_text >= 0)
    *winner = timed_text;      /* the newest explicit event's text */
  else if (prev_held >= 0)
    *winner = prev_held;       /* untimed only: the text shown stays */
  else
    *winner = last_text;       /* untimed only: the last in order */
  if (*winner >= 0)
    *msg = members[*winner].text;
  else {
    *winner = away;
    if (away_text_known(fallback) && !(fallback[0] == '*' && fallback[1] == '\0'))
      *msg = fallback;
    else
      *msg = BOUNCE_AWAY_WORD;
  }
  return BOUNCE_AWAY_AWAY;
}

int bounce_connect_is_activity(int own_away)
{
  return own_away != BOUNCE_AWAY_AWAY && own_away != BOUNCE_AWAY_STAR;
}

long bounce_bsa_last_active(int carried, long la, long now)
{
  if (!carried || la <= 0)
    return now;
  return la > now ? now : la;
}

long bounce_la_clamp(long la, long now)
{
  return la > now ? now : la;
}

long bounce_la_merge(long cur, long la, long now)
{
  if (la <= 0)
    return cur;
  la = bounce_la_clamp(la, now);
  return la > cur ? la : cur;
}

long bounce_promote_last_active(long session_la, long winner_la, long now)
{
  long t = session_la > winner_la ? session_la : winner_la;

  if (t <= 0)
    return now;               /* nothing known: a face's clock is never 0 */
  return bounce_la_clamp(t, now);
}

long bounce_install_last_active(int ours, long session_la, long device_la,
                                long now)
{
  if (ours)
    return bounce_promote_last_active(session_la, device_la, now);
  return bounce_la_merge(bounce_la_clamp(session_la, now), device_la, now);
}

long bounce_peer_device_first_active(long session_la, long now)
{
  return bounce_la_merge(0, session_la, now);
}

int bounce_attach_restates_primary(int ours, int held, int is_slot, long la)
{
  (void)held;               /* live or held alike (re-review 1, N-1) */
  return ours && is_slot && la > 0;
}

int bounce_ta_read(const char *value, unsigned long *total, long *since)
{
  char *end = NULL;
  long start;

  *total = 0;
  *since = 0;
  if (!value)
    return 0;
  *total = strtoul(value, &end, 10);
  if (!end || *end != ' ')
    return 0;
  while (*end == ' ')
    end++;
  if (!*end)
    return 0;
  start = strtol(end, NULL, 10);
  *since = start > 0 ? start : 0;
  return 1;
}

long bounce_open_stretch_shown(long own_since, long heard_since,
                               int heard_is_current, long now)
{
  long since = own_since > 0 ? own_since
               : heard_is_current ? heard_since : 0;

  return since > 0 && now > since ? now - since : 0;
}

long bounce_device_first_active(int is_activity, long session_la, long now)
{
  if (is_activity || session_la <= 0)
    return now;
  return bounce_la_clamp(session_la, now);
}

int bounce_activity_emit_due(int forced, int readers, long now,
                             long emitted, long quiet)
{
  if (forced)
    return 1;
  return readers && now - emitted >= quiet;
}

int bounce_away_first_showing(uint64_t winner_ms, uint64_t shown_ms)
{
  return winner_ms != 0 && winner_ms > shown_ms;
}

uint64_t bounce_away_report_ms(uint64_t tag_ms, int bursting, uint64_t now_ms)
{
  if (tag_ms)
    return tag_ms;
  return bursting ? 0 : now_ms;
}

int bounce_away_parse(const char *value, enum bounce_away_form form,
                      size_t maxlen, struct bounce_away_report *out)
{
  const char *text = NULL;

  out->state = BOUNCE_AWAY_UNKNOWN;
  out->text = NULL;
  out->len = 0;
  if (form == BOUNCE_AWAY_FORM_LINE) {
    if (!value || !*value)
      out->state = BOUNCE_AWAY_PRESENT;
    else if (value[0] == '*' && value[1] == '\0')
      out->state = BOUNCE_AWAY_STAR;
    else {
      out->state = BOUNCE_AWAY_AWAY;
      text = value;
    }
  } else {
    /* One digit 0-2, alone or before a space. */
    if (!value || value[0] < '0' || value[0] > '2'
        || (value[1] != '\0' && value[1] != ' '))
      return out->state;
    out->state = value[0] - '0';
    if (out->state == BOUNCE_AWAY_AWAY && value[1] == ' ')
      text = value + 2;
  }
  if (text && *text) {
    size_t len = strlen(text);

    out->text = text;
    out->len = len > maxlen ? maxlen : len;
  }
  return out->state;
}

enum bounce_away_role bounce_away_role(int primary_is_ours)
{
  return primary_is_ours ? BOUNCE_AWAY_DECIDES : BOUNCE_AWAY_REPORTS;
}

int bounce_away_barrier_token(char *buf, size_t size, unsigned long serial)
{
  int n;

  if (!buf || !size)
    return 0;
  n = snprintf(buf, size, "%s%lu", BOUNCE_AWAY_BARRIER_PREFIX, serial);
  if (n < 0 || (size_t)n >= size) {
    buf[0] = '\0';
    return 0;
  }
  return 1;
}

int bounce_away_barrier_match(int pending, const char *token,
                              const char *expected)
{
  size_t plen = sizeof(BOUNCE_AWAY_BARRIER_PREFIX) - 1;

  if (!pending || !token || !expected)
    return 0;
  /* An AsLL reply, or anything that is not a barrier token (check_pings'
   * reply carries our name): never the barrier, whatever was expected. */
  if (token[0] == '!' || 0 != strncmp(token, BOUNCE_AWAY_BARRIER_PREFIX, plen)
      || !token[plen])
    return 0;
  return 0 == strcmp(token, expected);
}

enum bounce_away_merge_event bounce_away_merge_decide_event(int from_link,
                                                            int window_open)
{
  return (from_link && window_open) ? BOUNCE_AWAY_MERGE_LINE
                                    : BOUNCE_AWAY_MERGE_LOCAL;
}

int bounce_away_merge_window(enum bounce_away_merge_event ev, int open,
                             int link_aware)
{
  switch (ev) {
  case BOUNCE_AWAY_MERGE_LINK_UP:
    return link_aware ? 1 : 0;
  case BOUNCE_AWAY_MERGE_PONG:
  case BOUNCE_AWAY_MERGE_LINK_GONE:
    return 0;
  default:
    return open ? 1 : 0;
  }
}

enum bounce_away_merge_action bounce_away_merge_step(enum bounce_away_merge_event ev,
                                                     int pending,
                                                     int pending_here)
{
  switch (ev) {
  case BOUNCE_AWAY_MERGE_LINE:
    return BOUNCE_AWAY_MERGE_DEFER;
  case BOUNCE_AWAY_MERGE_LOCAL:
    return BOUNCE_AWAY_MERGE_DECIDE_NOW;
  case BOUNCE_AWAY_MERGE_PROMOTE:
    /* A step of the pending merge itself leaves it to the PONG. */
    return (pending && !pending_here) ? BOUNCE_AWAY_MERGE_FLUSH_THEN_PROMOTE
                                      : BOUNCE_AWAY_MERGE_NOTHING;
  case BOUNCE_AWAY_MERGE_PONG:
  case BOUNCE_AWAY_MERGE_LINK_GONE:
    return (pending && pending_here) ? BOUNCE_AWAY_MERGE_DECIDE_PENDING
                                     : BOUNCE_AWAY_MERGE_NOTHING;
  case BOUNCE_AWAY_MERGE_LINK_UP:
  default:
    return BOUNCE_AWAY_MERGE_NOTHING;
  }
}

int nick_writer_route_path(int hops, int hops_ok, int reached_us)
{
  /* Every hop must carry BX W and the primary's server must write: an
   * older fork server forwards an unknown BX subcommand cut to its letter,
   * a legacy one drops it. */
  return reached_us && hops > 0 && hops_ok == hops;
}

enum nick_request_action
nick_request_action(const struct nick_request_facts *f)
{
  if (!f->found)
    return NICK_REQUEST_DROP;
  if (!f->is_return) {
    /* A request: its sender is the device's own server, on the device's
     * side.  Nobody asks us for a device of ours. */
    if (f->device_ours || !f->device_dir_is_link
        || !f->source_is_device_server)
      return NICK_REQUEST_REJECT;
    if (f->is_alias) {
      if (f->primary_ours)
        return NICK_REQUEST_WRITE_DEVICE;
      /* The primary is back the way it came: the sender thought
       * otherwise (a crossed promote).  Bouncing it back would loop. */
      return f->primary_dir_is_link ? NICK_REQUEST_DROP
                                    : NICK_REQUEST_FORWARD;
    }
    /* Promoted on the way: it is the primary now, on the side the
     * request came from, and its own server writes. */
    return NICK_REQUEST_RETURN;
  }
  /* Returned: it travels toward the device. */
  if (f->device_ours) {
    if (f->is_alias)
      return NICK_REQUEST_DROP;      /* not promoted here: crossed */
    /* Not its last request, already answered, superseded by its own
     * NICK, or too late; or no session names it its primary any more (the
     * session ended meanwhile): a race, or a guess -- applied never,
     * alarmed never. */
    if (!f->session_primary_ours || !f->asked_here)
      return NICK_REQUEST_DROP;
    /* Its real, unanswered request, back over a link it never went out
     * on: the sender forged it. */
    if (!f->return_link_ok)
      return NICK_REQUEST_REJECT;
    return NICK_REQUEST_WRITE_OWN;
  }
  if (f->device_dir_is_link)
    return NICK_REQUEST_REJECT;      /* a return goes toward the device */
  if (f->is_alias)
    return NICK_REQUEST_DROP;
  return NICK_REQUEST_FORWARD;
}

/** Pick the event of a session echo line (#229): see bouncer_wire.h.
 * A line without a msgid ("*") has no event, whatever its region. */
void bounce_bx_event_pick(int region_current, const char *region_msgid,
                          uint64_t region_time_ms, const char *region_ctags,
                          const char *line_msgid, uint64_t line_msgid_ms,
                          struct bounce_bx_event *ev)
{
  ev->time_ms = 0;
  ev->client_tags = NULL;
  if (!line_msgid || !*line_msgid || strcmp(line_msgid, "*") == 0)
    return;
  ev->time_ms = line_msgid_ms;
  if (!region_current || !region_msgid || !*region_msgid
      || strcmp(region_msgid, line_msgid) != 0)
    return;
  if (region_time_ms)
    ev->time_ms = region_time_ms;
  if (region_ctags && *region_ctags)
    ev->client_tags = region_ctags;
}

const char *bounce_bxm_start_ctags(const struct bounce_bx_event *ev,
                                   const char *body_ctags)
{
  if (ev && ev->client_tags && *ev->client_tags)
    return ev->client_tags;
  if (body_ctags && *body_ctags)
    return body_ctags;
  return NULL;
}

int bounce_bxm_body_ctags_sendable(size_t ctags_len, int line_fits)
{
  return ctags_len > 0 && ctags_len <= BX_M_BODY_CTAGS_MAX && line_fits;
}

void bounce_n_hiding_read(struct bounce_n_hiding *out, int parc,
                          char *const parv[])
{
  const char *m;
  int argi = 7;

  memset(out, 0, sizeof(*out));
  if (parc <= 7 || !parv[6] || parv[6][0] != '+')
    return;
  /* The arguments are parv[7 .. parc-4]; the IP, the numeric and the
   * realname follow them. */
  for (m = parv[6] + 1; *m; m++) {
    const char *arg = NULL;

    if (*m == 'x') {
      out->hidden = 1;
      continue;
    }
    if (*m != 'r' && *m != 'h' && *m != 'f' && *m != 'C' && *m != 'c')
      continue;
    if (argi < parc - 3)
      arg = parv[argi++];
    switch (*m) {
    case 'h': out->sethost = arg; break;
    case 'f': out->fakehost = arg; break;
    case 'C': out->cloakhost = arg; break;
    case 'c': out->cloakip = arg; break;
    default: break;                     /* r: the account, not read here */
    }
  }
}

/** The fixed parameters of an N: nick, hops, nick time, user, host, IP,
 * numeric, realname. */
#define N_FIXED_PARAMS 8

size_t bounce_bxb_text(char *buf, size_t len, const char *old_numeric,
                       const char *sessid, int held, int parc,
                       char *const parv[], int *cut)
{
  size_t at = 0, room, name_len;
  int i, n;

  if (cut)
    *cut = 0;
  if (!buf || len == 0)
    return 0;
  buf[0] = '\0';
  if (len <= BX_B_TEXT_MAX || parc < 1 + N_FIXED_PARAMS
      || !sessid || !sessid[0] || strchr(sessid, ' ')
      || !bounce_bx_numeric_ok(old_numeric)
      || !bounce_bx_numeric_ok(parv[parc - 2])
      || 0 == strcmp(old_numeric, parv[parc - 2]))
    return 0;

  if (parc > 1 + BX_B_N_PARAMS)
    return 0;

  /* The N follows as one parameter: " :" and then its own. */
  n = snprintf(buf, len, "B %s %s %c :", old_numeric, sessid,
               held ? 'H' : 'L');
  if (n < 0 || (size_t)n >= BX_B_TEXT_MAX)
    goto none;
  at = (size_t)n;
  /* Every parameter but the realname, whole. */
  for (i = 1; i < parc - 1; i++) {
    size_t plen = parv[i] ? strlen(parv[i]) : 0;

    if (plen == 0 || strchr(parv[i], ' ')
        || at + (i > 1) + plen > BX_B_TEXT_MAX)
      goto none;
    if (i > 1)
      buf[at++] = ' ';
    memcpy(buf + at, parv[i], plen);
    at += plen;
  }
  /* " :" and as much of the realname as fits. */
  if (at + 2 > BX_B_TEXT_MAX)
    goto none;
  buf[at++] = ' ';
  buf[at++] = ':';
  room = BX_B_TEXT_MAX - at;
  name_len = parv[parc - 1] ? strlen(parv[parc - 1]) : 0;
  if (name_len > room) {
    if (cut)
      *cut = (int)(name_len - room);
    name_len = room;
  }
  memcpy(buf + at, parv[parc - 1], name_len);
  at += name_len;
  buf[at] = '\0';
  return at;

none:
  buf[0] = '\0';
  return 0;
}

int bounce_bxb_read(struct bounce_bxb *out, int parc, char *const parv[])
{
  size_t len;
  char *s;
  int held, i;

  /* parv[1] "B", [2] old, [3] session, [4] state, [5] the N. */
  if (parc < 6 || !parv[2] || !parv[3] || !parv[4] || !parv[5])
    return 0;
  if (!bounce_bx_numeric_ok(parv[2]) || !parv[3][0])
    return 0;
  if (parv[4][0] == 'H' && parv[4][1] == '\0')
    held = 1;
  else if (parv[4][0] == 'L' && parv[4][1] == '\0')
    held = 0;
  else
    return 0;

  /* The N, split as the parser splits a line: blanks part parameters, a
   * parameter that begins with ':' is the rest. */
  len = strlen(parv[5]);
  if (len >= sizeof(out->n_buf))
    return 0;
  memcpy(out->n_buf, parv[5], len + 1);
  out->n_parv[0] = NULL;
  i = 0;
  s = out->n_buf;
  for (;;) {
    while (*s == ' ')
      *s++ = '\0';
    if (*s == '\0')
      break;
    if (i >= BX_B_N_PARAMS)
      return 0;
    if (*s == ':') {
      out->n_parv[++i] = s + 1;
      break;
    }
    out->n_parv[++i] = s;
    for (; *s != ' ' && *s; s++)
      ;
  }
  out->n_parv[i + 1] = NULL;
  out->n_parc = i + 1;
  if (out->n_parc < 1 + N_FIXED_PARAMS)
    return 0;
  if (!bounce_bx_numeric_ok(out->n_parv[out->n_parc - 2])
      || 0 == strcmp(parv[2], out->n_parv[out->n_parc - 2]))
    return 0;

  out->old_numeric = parv[2];
  out->new_numeric = out->n_parv[out->n_parc - 2];
  out->sessid = parv[3];
  out->held = held;
  out->n_text = parv[5];
  return 1;
}
