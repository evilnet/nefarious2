/* cmocka suite for the pure bouncer wire decisions (include/bouncer_wire.h). */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include <cmocka.h>

#include "../../include/bouncer_wire.h"
#include "../../include/msg.h"   /* TOK_*: the spellings the senders pass */

/* bounce_legacy_link_knows(link_aware, link_gated, face_behind_link) */

static void aware_link_never_knows(void **s)
{
  (void)s;
  /* An IRCv3-aware link follows the session through BX/BS (it got the
   * BX X or BX P itself); it never needs a legacy retraction. */
  assert_false(bounce_legacy_link_knows(1, 0, 0));
}

static void gated_link_knows_nothing(void **s)
{
  (void)s;
  /* No N has gone to a gated link yet; its burst at release carries the
   * final face once. */
  assert_false(bounce_legacy_link_knows(0, 1, 0));
}

static void own_direction_excluded(void **s)
{
  (void)s;
  /* The link the face lives behind introduced it to us. */
  assert_false(bounce_legacy_link_knows(0, 0, 1));
}

static void legacy_link_may_know_whatever_is_recorded(void **s)
{
  (void)s;
  /* A legacy link that is neither gated nor the face's own direction may
   * know the face, even when the session's burst records name another
   * face toward it: a relayed N records nothing, and a record can be
   * stale.  The records are not an input. */
  assert_true(bounce_legacy_link_knows(0, 0, 0));
}

static void only_a_plain_legacy_link_knows(void **s)
{
  int aware, gated, behind;
  (void)s;
  for (aware = 0; aware < 2; aware++)
    for (gated = 0; gated < 2; gated++)
      for (behind = 0; behind < 2; behind++)
        assert_int_equal(bounce_legacy_link_knows(aware, gated, behind),
                         !aware && !gated && !behind);
}

/* bounce_burst_gate_passes(tok) */

static void burst_gate_passes_kill_and_squit(void **s)
{
  (void)s;
  /* A KILL or a SQUIT acts on a client or a server the gated link already
   * has (our servers went out before the gate; its own users are its
   * own), and the burst at release never re-sends it.  A stock server
   * takes a KILL even from a prefix it does not know yet (our oper). */
  assert_int_equal(bounce_burst_gate_passes(TOK_KILL), 1);
  assert_int_equal(bounce_burst_gate_passes(TOK_SQUIT), 1);
  assert_int_equal(bounce_burst_gate_passes("D"), 1);
  assert_int_equal(bounce_burst_gate_passes("SQ"), 1);
}

static void burst_gate_passes_end_of_burst(void **s)
{
  (void)s;
  /* Another server's EB and EA, relayed: they act on a server record the
   * gated link already has (no SERVER line is ever gated), and nothing
   * re-sends them -- the burst at release carries only our own EB and
   * EA.  Held, the server stays "bursting" on the link and on everything
   * behind it (X3 skips its users' checks) until it splits; and the EB
   * of the burst that held the gate is relayed just before that gate
   * releases (ms_end_of_burst), so it was always lost. */
  assert_int_equal(bounce_burst_gate_passes(TOK_END_OF_BURST), 1);
  assert_int_equal(bounce_burst_gate_passes(TOK_END_OF_BURST_ACK), 1);
  assert_int_equal(bounce_burst_gate_passes("EB"), 1);
  assert_int_equal(bounce_burst_gate_passes("EA"), 1);
}

static void burst_gate_holds_ban_changes(void **s)
{
  (void)s;
  /* An oper's G-line, Z-line, shun or jupe carries the oper's numeric,
   * which the gated link does not know yet: a stock server drops it.
   * The ban bursts are sent again when the gate releases instead. */
  assert_int_equal(bounce_burst_gate_passes(TOK_GLINE), 0);
  assert_int_equal(bounce_burst_gate_passes(TOK_ZLINE), 0);
  assert_int_equal(bounce_burst_gate_passes(TOK_SHUN), 0);
  assert_int_equal(bounce_burst_gate_passes(TOK_JUPE), 0);
}

static void burst_gate_holds_what_the_burst_carries(void **s)
{
  static const char *const held[] = {
    TOK_NICK, TOK_PRIVATE, TOK_NOTICE, TOK_JOIN, TOK_CREATE, TOK_PART,
    TOK_MODE, TOK_BURST, TOK_KICK, TOK_QUIT, TOK_BOUNCER_TRANSFER,
    TOK_BOUNCER_SESSION, TOK_ACCOUNT
  };
  size_t i;
  (void)s;
  /* The burst at release re-sends the state these change, or the link
   * cannot attribute them yet (a client it has not been introduced to). */
  for (i = 0; i < sizeof(held) / sizeof(held[0]); i++)
    assert_int_equal(bounce_burst_gate_passes(held[i]), 0);
}

static void burst_gate_matches_whole_tokens_only(void **s)
{
  (void)s;
  assert_int_equal(bounce_burst_gate_passes(NULL), 0);
  assert_int_equal(bounce_burst_gate_passes(""), 0);
  /* Tokens are case-sensitive and whole. */
  assert_int_equal(bounce_burst_gate_passes("d"), 0);
  assert_int_equal(bounce_burst_gate_passes("sq"), 0);
  assert_int_equal(bounce_burst_gate_passes(TOK_DESTRUCT), 0);  /* DE */
  assert_int_equal(bounce_burst_gate_passes(TOK_DESYNCH), 0);   /* DS */
  assert_int_equal(bounce_burst_gate_passes(TOK_SERVER), 0);    /* S */
  assert_int_equal(bounce_burst_gate_passes("SQX"), 0);
  assert_int_equal(bounce_burst_gate_passes("D "), 0);
  assert_int_equal(bounce_burst_gate_passes(TOK_NAMES), 0);     /* E */
  assert_int_equal(bounce_burst_gate_passes("EBX"), 0);
  assert_int_equal(bounce_burst_gate_passes("eb"), 0);
  /* The senders pass tokens, never the long names. */
  assert_int_equal(bounce_burst_gate_passes(MSG_KILL), 0);
  assert_int_equal(bounce_burst_gate_passes(MSG_SQUIT), 0);
  assert_int_equal(bounce_burst_gate_passes(MSG_END_OF_BURST), 0);
  assert_int_equal(bounce_burst_gate_passes(MSG_END_OF_BURST_ACK), 0);
}

/* bounce_demote_check(stage, facts) */

/* Facts for a demote that can run, as the caller reads them before the
 * demote: our live primary, its own session, a new primary of the same
 * account homed on an IRCv3-aware server. */
static struct bounce_demote_facts plan_ok(void)
{
  struct bounce_demote_facts f;
  memset(&f, 0, sizeof f);
  f.face_account_user = 1;
  f.session_found = 1;
  f.session_account = 1;
  f.session_slot = BOUNCE_SLOT_FACE;
  f.new_home_known = 1;
  f.new_home_aware = 1;
  f.new_account = 1;
  return f;
}

/* The same demote between its two steps: the face is the alias the
 * demote made and the slot waits for the new primary. */
static struct bounce_demote_facts finish_ok(void)
{
  struct bounce_demote_facts f = plan_ok();
  f.face_alias = 1;
  f.session_slot = BOUNCE_SLOT_EMPTY;
  return f;
}

static void demote_runs_when_every_guard_holds(void **s)
{
  struct bounce_demote_facts plan = plan_ok(), fin = finish_ok();
  (void)s;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &plan), BOUNCE_DEMOTE_OK);
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &fin), BOUNCE_DEMOTE_OK);
}

static void no_facts_is_refused(void **s)
{
  (void)s;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, NULL), BOUNCE_DEMOTE_NO_NEW_HOME);
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, NULL), BOUNCE_DEMOTE_NO_NEW_HOME);
}

static void reconcile_skips_a_candidate_homed_on_legacy(void **s)
{
  /* The post-burst reconcile asks about each co-session candidate: a
   * live remote client of the account whose home is a legacy server
   * (its session id was stamped by whichever fork server relayed it).
   * The face is our live primary, the candidate is known and carries the
   * account. */
  struct bounce_demote_facts f = plan_ok();
  (void)s;
  f.new_home_aware = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_LEGACY_HOME);
}

static void demote_refuses_a_legacy_home(void **s)
{
  /* The demote itself (and the same-nick merge deciding before it) asks
   * about the new primary's HOME server, never the link it came in on:
   * a legacy home is refused at both steps. */
  struct bounce_demote_facts plan = plan_ok(), fin = finish_ok();
  (void)s;
  plan.new_home_aware = 0;
  fin.new_home_aware = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &plan), BOUNCE_DEMOTE_LEGACY_HOME);
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &fin), BOUNCE_DEMOTE_LEGACY_HOME);
}

static void demote_guards_on_the_face(void **s)
{
  struct bounce_demote_facts f;
  (void)s;

  f = plan_ok(); f.face_account_user = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_NOT_ACCOUNT_USER);
  f = plan_ok(); f.face_alias = 1;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_FACE_ALIAS);
  f = plan_ok(); f.face_held = 1;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_FACE_HELD);
  /* A dying primary is left to its own exit, which holds the session; an
   * alias exit would broadcast BX X and end it everywhere. */
  f = plan_ok(); f.face_dying = 1;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_FACE_DYING);
}

static void demote_guards_on_the_session(void **s)
{
  struct bounce_demote_facts f;
  (void)s;

  f = plan_ok(); f.session_found = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_NO_SESSION);
  /* The face must be the session's primary, not merely in the session. */
  f = plan_ok(); f.session_slot = BOUNCE_SLOT_OTHER;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_SESSION_SLOT);
  f = plan_ok(); f.session_slot = BOUNCE_SLOT_EMPTY;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_SESSION_SLOT);
  f = plan_ok(); f.new_home_known = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_NO_NEW_HOME);
}

/* Each finish guard refuses at FINISH, and the same fact already refuses
 * at PLAN, so a merge that decided "yes" never meets it half done. */
static void finish_guard(void (*apply)(struct bounce_demote_facts *),
                         enum bounce_demote_bar want)
{
  struct bounce_demote_facts plan = plan_ok(), fin = finish_ok();
  apply(&plan);
  apply(&fin);
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &fin), want);
  assert_int_not_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &plan), BOUNCE_DEMOTE_OK);
}

static void no_new_primary(struct bounce_demote_facts *f) { f->new_home_known = 0; }
static void face_without_account(struct bounce_demote_facts *f) { f->face_account_user = 0; }
static void new_primary_other_account(struct bounce_demote_facts *f) { f->new_account = 0; }
static void no_session(struct bounce_demote_facts *f) { f->session_found = 0; }
static void session_other_account(struct bounce_demote_facts *f) { f->session_account = 0; }

static void finish_needs_the_new_primary(void **s)
{
  (void)s;
  finish_guard(no_new_primary, BOUNCE_DEMOTE_NO_NEW_HOME);
}

static void finish_needs_the_face_logged_in(void **s)
{
  (void)s;
  finish_guard(face_without_account, BOUNCE_DEMOTE_NOT_ACCOUNT_USER);
}

static void finish_needs_the_new_primary_on_the_account(void **s)
{
  /* No account on the new primary, or another one, reads the same. */
  (void)s;
  finish_guard(new_primary_other_account, BOUNCE_DEMOTE_NEW_ACCOUNT);
}

static void finish_needs_the_session(void **s)
{
  (void)s;
  finish_guard(no_session, BOUNCE_DEMOTE_NO_SESSION);
}

static void finish_needs_the_session_on_the_account(void **s)
{
  (void)s;
  finish_guard(session_other_account, BOUNCE_DEMOTE_SESSION_ACCOUNT);
}

static void finish_needs_the_slot_empty(void **s)
{
  /* Between the two steps the slot is empty; a client there (the face
   * itself, or another) means the demote did not run on this session. */
  struct bounce_demote_facts f = finish_ok();
  (void)s;
  f.session_slot = BOUNCE_SLOT_OTHER;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &f), BOUNCE_DEMOTE_SESSION_SLOT);
  f.session_slot = BOUNCE_SLOT_FACE;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &f), BOUNCE_DEMOTE_SESSION_SLOT);
}

static void finish_needs_the_demoted_alias(void **s)
{
  struct bounce_demote_facts f = finish_ok();
  (void)s;
  f.face_alias = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &f), BOUNCE_DEMOTE_FACE_ALIAS);
}

static void session_of_another_keycloak_user(struct bounce_demote_facts *f) { f->kc_id_conflict = 1; }

static void finish_refuses_another_keycloak_user(void **s)
{
  (void)s;
  finish_guard(session_of_another_keycloak_user, BOUNCE_DEMOTE_KC_CONFLICT);
}

static void another_keycloak_user_is_refused_first(void **s)
{
  /* Sessions of different Keycloak users are never merged.  The bar is
   * the Keycloak one whatever else fails, so the same-nick merge vetoes
   * exactly when the ids differ, as it did before it asked the
   * predicate. */
  struct bounce_demote_facts f = plan_ok();
  (void)s;
  f.kc_id_conflict = 1;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_KC_CONFLICT);
  f.face_dying = 1;
  f.new_home_aware = 0;
  f.session_slot = BOUNCE_SLOT_OTHER;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_KC_CONFLICT);
  f.new_home_known = 0;
  assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f), BOUNCE_DEMOTE_KC_CONFLICT);
}

static void a_plan_yes_carries_through_the_finish(void **s)
{
  /* For every combination of the facts the demote itself does not
   * change, PLAN "yes" means the finish after the demote ("the face is
   * now an alias, the slot is empty") says yes too.  This is what lets
   * the same-nick merge withhold an N and swap the legacy face before
   * the demote runs. */
  unsigned int bits;
  (void)s;
  for (bits = 0; bits < (1u << 10); bits++) {
    struct bounce_demote_facts plan, fin;
    memset(&plan, 0, sizeof plan);
    plan.face_account_user = !!(bits & 1);
    plan.face_alias        = !!(bits & 2);
    plan.face_held         = !!(bits & 4);
    plan.face_dying        = !!(bits & 8);
    plan.session_found     = !!(bits & 16);
    plan.session_account   = !!(bits & 32);
    plan.new_home_known    = !!(bits & 64);
    plan.new_home_aware    = !!(bits & 128);
    plan.new_account       = !!(bits & 256);
    plan.kc_id_conflict    = !!(bits & 512);
    plan.session_slot      = BOUNCE_SLOT_FACE;
    if (bounce_demote_check(BOUNCE_DEMOTE_PLAN, &plan) != BOUNCE_DEMOTE_OK)
      continue;
    fin = plan;
    fin.face_alias = 1;
    fin.session_slot = BOUNCE_SLOT_EMPTY;
    assert_int_equal(bounce_demote_check(BOUNCE_DEMOTE_FINISH, &fin), BOUNCE_DEMOTE_OK);
  }
}

static void every_bar_has_a_name(void **s)
{
  int b;
  (void)s;
  assert_string_equal(bounce_demote_bar_name(BOUNCE_DEMOTE_OK), "ok");
  assert_string_equal(bounce_demote_bar_name(BOUNCE_DEMOTE_LEGACY_HOME), "legacy home");
  assert_string_equal(bounce_demote_bar_name(BOUNCE_DEMOTE_KC_CONFLICT), "Keycloak ids differ");
  for (b = BOUNCE_DEMOTE_OK; b <= BOUNCE_DEMOTE_KC_CONFLICT; b++)
    assert_string_not_equal(bounce_demote_bar_name((enum bounce_demote_bar)b), "?");
  assert_string_equal(bounce_demote_bar_name((enum bounce_demote_bar)99), "?");
}

/* bounce_merge_choose(we_lose, bar) */

static void merge_winner_refuses_whatever_its_own_demote_could_do(void **s)
{
  /* The winner never demotes, so its own eligibility is no input: it
   * refuses the N and the peer demotes -- except for another Keycloak
   * user, below. */
  int b;
  (void)s;
  for (b = BOUNCE_DEMOTE_OK; b <= BOUNCE_DEMOTE_KC_CONFLICT; b++) {
    if (b == BOUNCE_DEMOTE_KC_CONFLICT)
      continue;
    assert_int_equal(bounce_merge_choose(0, (enum bounce_demote_bar)b), BOUNCE_MERGE_REFUSE);
  }
}

static void merge_loser_swaps_only_when_its_demote_can_run(void **s)
{
  /* Every bar that stops the demote sends the loser to the classic
   * collision rules: its primary stays live under the nick, so the N is
   * never installed beside it and the legacy face is never swapped. */
  int b;
  (void)s;
  assert_int_equal(bounce_merge_choose(1, BOUNCE_DEMOTE_OK), BOUNCE_MERGE_SWAP);
  for (b = BOUNCE_DEMOTE_OK + 1; b <= BOUNCE_DEMOTE_KC_CONFLICT; b++)
    assert_int_equal(bounce_merge_choose(1, (enum bounce_demote_bar)b), BOUNCE_MERGE_CLASSIC);
}

static void merge_of_another_keycloak_user_is_classic_on_both_sides(void **s)
{
  /* Different Keycloak users are never merged: both sides read the same
   * two ids, so both fall to the classic rules, winner and loser alike. */
  (void)s;
  assert_int_equal(bounce_merge_choose(0, BOUNCE_DEMOTE_KC_CONFLICT), BOUNCE_MERGE_CLASSIC);
  assert_int_equal(bounce_merge_choose(1, BOUNCE_DEMOTE_KC_CONFLICT), BOUNCE_MERGE_CLASSIC);
}

static void merge_loser_with_a_dying_primary_is_classic(void **s)
{
  /* The ineligible case the bed cannot stage (a socket dying between its
   * read error and its exit): classic, never a swap. */
  struct bounce_demote_facts f = plan_ok();
  (void)s;
  f.face_dying = 1;
  assert_int_equal(bounce_merge_choose(1, bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f)),
                   BOUNCE_MERGE_CLASSIC);
  f = plan_ok();
  assert_int_equal(bounce_merge_choose(1, bounce_demote_check(BOUNCE_DEMOTE_PLAN, &f)),
                   BOUNCE_MERGE_SWAP);
}

/* bounce_hold_stamp(held, primary): the ,H mark a home server puts on its
 * own client's N.  held = bounce_nick_side_held(), primary = the client is
 * its session's hs_client: the facts the receiving side's verdict reads. */

static void hold_stamp_covers_every_input(void **s)
{
  (void)s;
  assert_int_equal(bounce_hold_stamp(0, 0), BOUNCE_HOLD_MARK_OUTSIDER);
  assert_int_equal(bounce_hold_stamp(0, 1), BOUNCE_HOLD_MARK_PRIMARY);
  assert_int_equal(bounce_hold_stamp(1, 0), BOUNCE_HOLD_MARK_HELD);
  /* A held ghost is its session's hs_client: held wins. */
  assert_int_equal(bounce_hold_stamp(1, 1), BOUNCE_HOLD_MARK_HELD);
  /* Any nonzero value is "yes". */
  assert_int_equal(bounce_hold_stamp(7, 0), BOUNCE_HOLD_MARK_HELD);
  assert_int_equal(bounce_hold_stamp(0, -1), BOUNCE_HOLD_MARK_PRIMARY);
}

static void hold_mark_letters_are_the_wire_letters(void **s)
{
  (void)s;
  /* The bytes on the wire: ,Hh ,Hp ,Hn. */
  assert_int_equal(BOUNCE_HOLD_MARK_HELD, 'h');
  assert_int_equal(BOUNCE_HOLD_MARK_PRIMARY, 'p');
  assert_int_equal(BOUNCE_HOLD_MARK_OUTSIDER, 'n');
}

static void hold_mark_valid_only_for_the_three_letters(void **s)
{
  int c;
  (void)s;
  for (c = -128; c < 128; c++) {
    int want = (c == 'h' || c == 'p' || c == 'n');
    assert_int_equal(bounce_hold_mark_valid((char)c), want);
  }
  /* Every stamp is a valid mark. */
  assert_true(bounce_hold_mark_valid(bounce_hold_stamp(0, 0)));
  assert_true(bounce_hold_mark_valid(bounce_hold_stamp(0, 1)));
  assert_true(bounce_hold_mark_valid(bounce_hold_stamp(1, 0)));
  assert_true(bounce_hold_mark_valid(bounce_hold_stamp(1, 1)));
}

/* bounce_hold_marks_trusted_path(): the trust rule the server's walk
 * from a client's home toward us feeds. */

static void trust_path_direct_link(void **s)
{
  (void)s;
  /* home = our direct link: one hop. */
  assert_int_equal(bounce_hold_marks_trusted_path(1, 1, 1, 1, 1), 1);
  /* It must announce H, and so must our SERVER line to it. */
  assert_int_equal(bounce_hold_marks_trusted_path(1, 0, 1, 1, 1), 0);
  assert_int_equal(bounce_hold_marks_trusted_path(1, 1, 1, 0, 1), 0);
  /* We send marks only while the tags are on. */
  assert_int_equal(bounce_hold_marks_trusted_path(1, 1, 1, 1, 0), 0);
  /* A walk that never reached our link (home is us, or the chain is
   * broken) trusts nothing. */
  assert_int_equal(bounce_hold_marks_trusted_path(1, 1, 0, 1, 1), 0);
  assert_int_equal(bounce_hold_marks_trusted_path(0, 0, 1, 1, 1), 0);
}

static void trust_path_multi_hop(void **s)
{
  (void)s;
  /* home - hub - our link: every hop announces H. */
  assert_int_equal(bounce_hold_marks_trusted_path(3, 3, 1, 1, 1), 1);
  /* One hop without H (an older server relays no mark) is enough to
   * leave the client's state unknown. */
  assert_int_equal(bounce_hold_marks_trusted_path(3, 2, 1, 1, 1), 0);
  assert_int_equal(bounce_hold_marks_trusted_path(3, 0, 1, 1, 1), 0);
  assert_int_equal(bounce_hold_marks_trusted_path(3, 3, 1, 0, 1), 0);
  assert_int_equal(bounce_hold_marks_trusted_path(3, 3, 1, 1, 0), 0);
}

/* Over a direct link the two ends trust each other's marks or neither
 * does, as long as each still has the tags as it had them when it sent
 * its SERVER line: X announced H iff its tags were on, and the far end
 * reads X's H from that line.  A runtime switch of the tags breaks it
 * (registered). */
static void trust_path_direct_link_is_mutual(void **s)
{
  int x_tags, y_tags, x_now, y_now;
  (void)s;
  for (x_tags = 0; x_tags < 2; x_tags++)
  for (y_tags = 0; y_tags < 2; y_tags++)
  for (x_now = 0; x_now < 2; x_now++)
  for (y_now = 0; y_now < 2; y_now++) {
    /* X's view of Y's marks: Y announced H (y_tags), X announced H
     * (x_tags), X's tags now. */
    int x_trusts = bounce_hold_marks_trusted_path(1, y_tags, 1, x_tags, x_now);
    int y_trusts = bounce_hold_marks_trusted_path(1, x_tags, 1, y_tags, y_now);
    if (x_now == x_tags && y_now == y_tags)
      assert_int_equal(x_trusts, y_trusts);
  }
  /* The residual: X switched its tags off after linking. */
  assert_int_equal(bounce_hold_marks_trusted_path(1, 1, 1, 1, 0), 0);
  assert_int_equal(bounce_hold_marks_trusted_path(1, 1, 1, 1, 1), 1);
}

/* bounce_alias_filing(): where a BX C's alias is filed. */

static void alias_filing_prefers_the_named_id(void **s)
{
  int p, a, u;
  (void)s;
  for (p = 0; p < 2; p++)
  for (a = 0; a < 2; a++)
  for (u = 0; u < 2; u++)
    assert_int_equal(bounce_alias_filing(1, p, a, u), BOUNCE_FILE_EXACT);
}

static void alias_filing_then_the_primarys_session(void **s)
{
  int a, u;
  (void)s;
  /* The primary the BX C names is the hs_client of a session here:
   * that session, whatever the account fallback or the mark say. */
  for (a = 0; a < 2; a++)
  for (u = 0; u < 2; u++)
    assert_int_equal(bounce_alias_filing(0, 1, a, u), BOUNCE_FILE_PRIMARY);
}

static void alias_filing_account_only_for_a_mirrored_id(void **s)
{
  (void)s;
  /* A BX C sent before its server took our id: the account's session. */
  assert_int_equal(bounce_alias_filing(0, 0, 1, 0), BOUNCE_FILE_ACCOUNT);
  /* An id BS C kept apart (or skipped as the loser): never ours. */
  assert_int_equal(bounce_alias_filing(0, 0, 1, 1), BOUNCE_FILE_NONE);
  /* Nothing to file into. */
  assert_int_equal(bounce_alias_filing(0, 0, 0, 0), BOUNCE_FILE_NONE);
  assert_int_equal(bounce_alias_filing(0, 0, 0, 1), BOUNCE_FILE_NONE);
}

/* bounce_promote_session(): which record a BX P updates. */

static void promote_session_prefers_the_named_id(void **s)
{
  int p, a, r;
  (void)s;
  for (p = 0; p < 2; p++)
  for (a = 0; a < 2; a++)
  for (r = 0; r < 2; r++)
    assert_int_equal(bounce_promote_session(1, p, a, r), BOUNCE_PROMOTE_EXACT);
}

static void promote_session_by_the_old_primary_needs_both_keys(void **s)
{
  (void)s;
  /* The old primary's one session, listing the new primary as its alias:
   * a record of the same session under another id. */
  assert_int_equal(bounce_promote_session(0, 1, 0, 1), BOUNCE_PROMOTE_PRIMARY);
  /* The new primary on no roster here: a face swap, not our record's
   * promote. */
  assert_int_equal(bounce_promote_session(0, 1, 0, 0), BOUNCE_PROMOTE_NONE);
  /* Two sessions claim the old primary: no one record to update. */
  assert_int_equal(bounce_promote_session(0, 1, 1, 1), BOUNCE_PROMOTE_NONE);
  assert_int_equal(bounce_promote_session(0, 1, 1, 0), BOUNCE_PROMOTE_NONE);
  /* No session has the old primary. */
  assert_int_equal(bounce_promote_session(0, 0, 0, 1), BOUNCE_PROMOTE_NONE);
  assert_int_equal(bounce_promote_session(0, 0, 0, 0), BOUNCE_PROMOTE_NONE);
}

/* bounce_server_at_or_behind(): a server tree, walked toward its root. */

struct fake_server {
  const struct fake_server *up;
};

static const void *fake_up(const void *srv)
{
  return srv ? ((const struct fake_server *)srv)->up : NULL;
}

/* me -- leaf -- leaf3            (leaf3 is behind the leaf)
 *    \- slot -- x3
 * me is its own uplink, as &me is. */
static struct fake_server me_srv, leaf_srv, leaf3_srv, slot_srv, x3_srv;

static void fake_tree(void)
{
  me_srv.up = &me_srv;
  leaf_srv.up = &me_srv;
  leaf3_srv.up = &leaf_srv;
  slot_srv.up = &me_srv;
  x3_srv.up = &slot_srv;
}

static void behind_the_departing_server_or_it(void **s)
{
  (void)s;
  fake_tree();
  assert_true(bounce_server_at_or_behind(&leaf_srv, &leaf_srv, fake_up));
  assert_true(bounce_server_at_or_behind(&leaf3_srv, &leaf_srv, fake_up));
  assert_true(bounce_server_at_or_behind(&x3_srv, &slot_srv, fake_up));
}

static void not_behind_it(void **s)
{
  (void)s;
  fake_tree();
  /* Our own server, a sibling link and a server behind the sibling stay. */
  assert_false(bounce_server_at_or_behind(&me_srv, &leaf_srv, fake_up));
  assert_false(bounce_server_at_or_behind(&slot_srv, &leaf_srv, fake_up));
  assert_false(bounce_server_at_or_behind(&x3_srv, &leaf_srv, fake_up));
  /* The departing server's uplink is not behind it. */
  assert_false(bounce_server_at_or_behind(&leaf_srv, &leaf3_srv, fake_up));
}

static void behind_walk_null_and_broken_trees(void **s)
{
  static struct fake_server loop_a, loop_b, orphan;
  (void)s;
  fake_tree();
  assert_false(bounce_server_at_or_behind(NULL, &leaf_srv, fake_up));
  assert_false(bounce_server_at_or_behind(&leaf_srv, NULL, fake_up));
  assert_false(bounce_server_at_or_behind(&leaf_srv, &leaf_srv, NULL));
  /* A server with no uplink ends the walk. */
  orphan.up = NULL;
  assert_false(bounce_server_at_or_behind(&orphan, &leaf_srv, fake_up));
  /* A cycle that never reaches the departing server ends too. */
  loop_a.up = &loop_b;
  loop_b.up = &loop_a;
  assert_false(bounce_server_at_or_behind(&loop_a, &leaf_srv, fake_up));
}

/* bounce_squit_prepares(has_primary, primary_local, primary_behind,
 *                       origin_behind) */

static void squit_readies_a_session_whose_primary_left(void **s)
{
  int o;
  (void)s;
  /* Whatever the record says of its origin. */
  for (o = 0; o < 2; o++)
    assert_true(bounce_squit_prepares(1, 0, 1, o));
}

static void squit_leaves_a_session_whose_primary_stays(void **s)
{
  int b, o;
  (void)s;
  for (o = 0; o < 2; o++) {
    /* A primary of another server that stays linked. */
    assert_false(bounce_squit_prepares(1, 0, 0, o));
    /* Our own primary, live or held, whatever the origin says. */
    for (b = 0; b < 2; b++)
      assert_false(bounce_squit_prepares(1, 1, b, o));
  }
}

static void squit_goes_by_the_origin_without_a_primary(void **s)
{
  int l, b;
  (void)s;
  for (l = 0; l < 2; l++)
    for (b = 0; b < 2; b++) {
      assert_true(bounce_squit_prepares(0, l, b, 1));
      assert_false(bounce_squit_prepares(0, l, b, 0));
    }
}

/* bounce_hold_expiry_action(has_primary, primary_ours_held, alias_count) */

static void hold_expiry_ends_only_our_held_ghost(void **s)
{
  (void)s;
  assert_int_equal(bounce_hold_expiry_action(1, 1, 0), BOUNCE_HOLD_END);
  assert_int_equal(bounce_hold_expiry_action(1, 1, 2), BOUNCE_HOLD_PROMOTE);
}

static void hold_expiry_never_acts_on_another_holders_primary(void **s)
{
  int n;
  (void)s;
  /* A client of another server, or a live one: no BS X, no promote. */
  for (n = 0; n < 3; n++)
    assert_int_equal(bounce_hold_expiry_action(1, 0, n), BOUNCE_HOLD_KEEP);
}

static void hold_expiry_without_a_primary(void **s)
{
  (void)s;
  assert_int_equal(bounce_hold_expiry_action(0, 0, 1), BOUNCE_HOLD_PROMOTE);
  assert_int_equal(bounce_hold_expiry_action(0, 0, 0), BOUNCE_HOLD_DROP);
}

/* bounce_same_session_yields(ours_holding, ours_live, theirs_active,
 *                            their_primary, kc_conflict) */

static void held_copy_yields_to_a_visible_live_copy(void **s)
{
  (void)s;
  assert_true(bounce_same_session_yields(1, 0, 1, 1, 0));
}

static void held_copy_keeps_otherwise(void **s)
{
  int h, l, a, p, k;
  (void)s;
  for (h = 0; h < 2; h++)
  for (l = 0; l < 2; l++)
  for (a = 0; a < 2; a++)
  for (p = 0; p < 2; p++)
  for (k = 0; k < 2; k++) {
    if (h && !l && a && p && !k)
      continue;
    assert_false(bounce_same_session_yields(h, l, a, p, k));
  }
}

/* bounce_bsx_keeps(has_primary, primary_ours, primary_killed) */

static void bsx_keeps_a_record_we_hold(void **s)
{
  (void)s;
  /* Our live primary, or our held ghost: we hold the session. */
  assert_true(bounce_bsx_keeps(1, 1, 0));
}

static void bsx_ends_a_record_held_elsewhere(void **s)
{
  int k;
  (void)s;
  for (k = 0; k < 2; k++) {
    /* A primary of another server, or none at all. */
    assert_false(bounce_bsx_keeps(1, 0, k));
    assert_false(bounce_bsx_keeps(0, 0, k));
    assert_false(bounce_bsx_keeps(0, 1, k));
  }
  /* Ours, but killed: its exit ends the session anyway. */
  assert_false(bounce_bsx_keeps(1, 1, 1));
}

/* bounce_bsa_action(resolved, cand_alias, cand_on_roster, cand_ours,
 *                   slot_ours) */

static void bsa_installs_the_senders_primary(void **s)
{
  (void)s;
  /* A user of the sender, in no roster, while the slot is not ours. */
  assert_int_equal(bounce_bsa_action(1, 0, 0, 0, 0), BOUNCE_BSA_INSTALL);
}

static void bsa_never_installs_an_alias_or_a_roster_member(void **s)
{
  int r, o, sl;
  (void)s;
  for (r = 0; r < 2; r++)
    for (o = 0; o < 2; o++)
      for (sl = 0; sl < 2; sl++) {
        /* A per-alias line of a burst names an alias replica. */
        assert_int_equal(bounce_bsa_action(1, 1, r, o, sl), BOUNCE_BSA_IGNORE);
        /* A client our record lists as an alias. */
        assert_int_equal(bounce_bsa_action(1, 0, 1, o, sl), BOUNCE_BSA_IGNORE);
      }
}

static void bsa_never_replaces_our_primary_or_held_ghost(void **s)
{
  (void)s;
  /* Our live primary or our held ghost holds the slot: neither a client
   * the line resolves to nor one it does not changes it, and the kept
   * numeric stays too. */
  assert_int_equal(bounce_bsa_action(1, 0, 0, 0, 1), BOUNCE_BSA_IGNORE);
  assert_int_equal(bounce_bsa_action(0, 0, 0, 0, 1), BOUNCE_BSA_IGNORE);
}

static void bsa_never_installs_a_client_of_ours(void **s)
{
  int sl;
  (void)s;
  for (sl = 0; sl < 2; sl++)
    assert_int_equal(bounce_bsa_action(1, 0, 0, 1, sl), BOUNCE_BSA_IGNORE);
}

static void bsa_keeps_the_numeric_of_a_client_not_known_here(void **s)
{
  (void)s;
  assert_int_equal(bounce_bsa_action(0, 0, 0, 0, 0), BOUNCE_BSA_NUMERIC);
}

static void bsa_every_input(void **s)
{
  int r, a, ro, o, sl;
  (void)s;
  for (r = 0; r < 2; r++)
  for (a = 0; a < 2; a++)
  for (ro = 0; ro < 2; ro++)
  for (o = 0; o < 2; o++)
  for (sl = 0; sl < 2; sl++) {
    enum bounce_bsa_action act;
    /* The candidate's facts mean nothing when it did not resolve. */
    if (!r && (a || ro || o))
      continue;
    act = bounce_bsa_action(r, a, ro, o, sl);
    if (sl || a || ro || o)
      assert_int_equal(act, BOUNCE_BSA_IGNORE);
    else
      assert_int_equal(act, r ? BOUNCE_BSA_INSTALL : BOUNCE_BSA_NUMERIC);
  }
}

/* bounce_bsa_keeps_seen_primary(resolved, in_burst, slot_seen): a burst's
 * BS A that names a client we do not have -- its N was refused here, or
 * lost to a collision -- while another server's primary we can see holds
 * the slot. */

/* bounce_bsd_keeps_seen_primary(resolved, slot_seen): a BS D that names a
 * client we do not have -- a declined client whose socket dropped before
 * its server read our N for the client we kept -- while another server's
 * primary we can see holds the slot.  In a burst or not: a hold is never
 * a connection attaching. */

static void bsd_naming_an_unknown_client_never_holds_a_primary_we_can_see(void **s)
{
  int r, v;
  (void)s;
  for (r = 0; r < 2; r++)
    for (v = 0; v < 2; v++)
      assert_int_equal(bounce_bsd_keeps_seen_primary(r, v), !r && v);
}

static void bsa_in_a_burst_never_renumbers_a_primary_we_can_see(void **s)
{
  (void)s;
  assert_true(bounce_bsa_keeps_seen_primary(0, 1, 1));
}

static void bsa_seen_primary_rule_needs_every_fact(void **s)
{
  int r, b, v;
  (void)s;
  for (r = 0; r < 2; r++)
    for (b = 0; b < 2; b++)
      for (v = 0; v < 2; v++)
        assert_int_equal(bounce_bsa_keeps_seen_primary(r, b, v),
                         !r && b && v);
  /* Outside a burst the line says a client attached there: as before.
   * With nobody in the slot the numeric is all we know of the primary. */
  assert_false(bounce_bsa_keeps_seen_primary(0, 0, 1));
  assert_false(bounce_bsa_keeps_seen_primary(0, 1, 0));
  /* A client we can resolve is bounce_bsa_action()'s. */
  assert_false(bounce_bsa_keeps_seen_primary(1, 1, 1));
}

/* bounce_record_hold_mark(record_names_client, record_holding,
 *                         live_aliases): what our record of a session
 * says of another server's client it names as its primary, as a hold
 * mark.  Never sent. */

static void record_mark_is_the_homes_own_computation(void **s)
{
  (void)s;
  /* The record's primary, live: what its home stamps. */
  assert_int_equal(bounce_record_hold_mark(1, 0, 0), BOUNCE_HOLD_MARK_PRIMARY);
  assert_int_equal(bounce_record_hold_mark(1, 0, 3), BOUNCE_HOLD_MARK_PRIMARY);
  /* Held, nobody connected anywhere. */
  assert_int_equal(bounce_record_hold_mark(1, 1, 0), BOUNCE_HOLD_MARK_HELD);
  /* A held ghost with a live device counts as live, as at its home
   * (bounce_session_held()). */
  assert_int_equal(bounce_record_hold_mark(1, 1, 1), BOUNCE_HOLD_MARK_PRIMARY);
  /* The same two answers the home's stamp gives for those facts. */
  assert_int_equal(bounce_record_hold_mark(1, 1, 0), bounce_hold_stamp(1, 1));
  assert_int_equal(bounce_record_hold_mark(1, 0, 0), bounce_hold_stamp(0, 1));
}

static void record_mark_is_none_without_a_record_that_names_the_client(void **s)
{
  int h, a;
  (void)s;
  /* Never the outsider mark: what a client outside every session is, only
   * its own server knows. */
  for (h = 0; h < 2; h++)
    for (a = 0; a < 2; a++) {
      assert_int_equal(bounce_record_hold_mark(0, h, a), 0);
      assert_int_not_equal(bounce_record_hold_mark(1, h, a),
                           BOUNCE_HOLD_MARK_OUTSIDER);
      assert_true(bounce_hold_mark_valid(bounce_record_hold_mark(1, h, a)));
    }
}

/* bounce_bsa_yields(in_burst, slot_ours_held, cand_member, ours_holding,
 *                   kc_conflict) */

static void bsa_attach_elsewhere_makes_our_held_copy_yield(void **s)
{
  (void)s;
  assert_true(bounce_bsa_yields(0, 1, 1, 1, 0));
}

static void bsa_yield_needs_every_fact(void **s)
{
  int b, h, m, o, k;
  (void)s;
  for (b = 0; b < 2; b++)
  for (h = 0; h < 2; h++)
  for (m = 0; m < 2; m++)
  for (o = 0; o < 2; o++)
  for (k = 0; k < 2; k++) {
    if (!b && h && m && o && !k)
      continue;
    /* A burst line (the peer's copy, announced), a slot that is not our
     * held ghost, a client that is not a visible member, a record not
     * held here, another Keycloak user: no yield. */
    assert_false(bounce_bsa_yields(b, h, m, o, k));
  }
}

/* bounce_bsd_action(kc_conflict, slot_ours) */

static void bsd_applies_to_a_slot_not_ours(void **s)
{
  (void)s;
  assert_int_equal(bounce_bsd_action(0, 0), BOUNCE_BSD_APPLY);
}

static void bsd_never_rewrites_a_slot_of_ours(void **s)
{
  (void)s;
  assert_int_equal(bounce_bsd_action(0, 1), BOUNCE_BSD_NOTE);
}

static void bsd_of_another_keycloak_user_only_passes_on(void **s)
{
  int sl;
  (void)s;
  for (sl = 0; sl < 2; sl++)
    assert_int_equal(bounce_bsd_action(1, sl), BOUNCE_BSD_FORWARD);
}

/* bounce_bsd_reannounces(action, slot_live, link_hold_mark): our primary
 * is announced again only over our own live primary, toward a link with
 * the hold mark. */
static void bsd_reannounces_only_over_a_live_slot(void **s)
{
  (void)s;
  assert_int_equal(bounce_bsd_reannounces(BOUNCE_BSD_NOTE, 1, 1), 1);
  /* Our held ghost holds the slot: neither copy is live. */
  assert_int_equal(bounce_bsd_reannounces(BOUNCE_BSD_NOTE, 0, 1), 0);
  /* The record followed the sender, or the line was another user's. */
  assert_int_equal(bounce_bsd_reannounces(BOUNCE_BSD_APPLY, 0, 1), 0);
  assert_int_equal(bounce_bsd_reannounces(BOUNCE_BSD_APPLY, 1, 1), 0);
  assert_int_equal(bounce_bsd_reannounces(BOUNCE_BSD_FORWARD, 0, 1), 0);
  assert_int_equal(bounce_bsd_reannounces(BOUNCE_BSD_FORWARD, 1, 1), 0);
}

static void bsd_reannounces_only_toward_a_hold_mark_link(void **s)
{
  int a, l;
  (void)s;
  for (a = BOUNCE_BSD_APPLY; a <= BOUNCE_BSD_FORWARD; a++)
    for (l = 0; l < 2; l++)
      assert_int_equal(bounce_bsd_reannounces((enum bounce_bsd_action)a, l, 0), 0);
}

/* bounce_alias_is_own(has_slot, primary_set, primary_is_slot,
 *                     primary_is_user) */
static void own_alias_follows_our_primary(void **s)
{
  (void)s;
  assert_true(bounce_alias_is_own(1, 1, 1, 1));
  assert_true(bounce_alias_is_own(1, 1, 1, 0));
}

static void another_copys_device_is_not_ours(void **s)
{
  (void)s;
  /* It follows a user that is not our primary: another copy's primary. */
  assert_false(bounce_alias_is_own(1, 1, 0, 1));
}

static void alias_of_no_known_primary_is_ours(void **s)
{
  int a, b, c;
  (void)s;
  /* A record with no primary (a promote at a split): every alias. */
  for (a = 0; a < 2; a++)
  for (b = 0; b < 2; b++)
  for (c = 0; c < 2; c++)
    assert_true(bounce_alias_is_own(0, a, b, c));
  /* No primary of its own, or one that is itself an alias. */
  assert_true(bounce_alias_is_own(1, 0, 0, 0));
  assert_true(bounce_alias_is_own(1, 1, 0, 0));
}

static void hold_expiry_counts_only_own_aliases(void **s)
{
  /* A roster of devices, each (primary_set, primary_is_slot,
   * primary_is_user), of a record whose primary is our held ghost. */
  static const int foreign_only[][3] = { { 1, 0, 1 }, { 1, 0, 1 } };
  static const int mixed[][3] = { { 1, 0, 1 }, { 1, 1, 1 } };
  int i, own;
  (void)s;
  for (own = 0, i = 0; i < 2; i++)
    own += bounce_alias_is_own(1, foreign_only[i][0], foreign_only[i][1], foreign_only[i][2]);
  /* Only another copy's devices: our copy ends (BS X), nothing promoted. */
  assert_int_equal(bounce_hold_expiry_action(1, 1, own), BOUNCE_HOLD_END);
  for (own = 0, i = 0; i < 2; i++)
    own += bounce_alias_is_own(1, mixed[i][0], mixed[i][1], mixed[i][2]);
  assert_int_equal(own, 1);
  assert_int_equal(bounce_hold_expiry_action(1, 1, own), BOUNCE_HOLD_PROMOTE);
}

/* bounce_disconnect_action(facts) */

/** Facts of a disconnect that every guard lets through. */
static struct bounce_disconnect_facts disconnect_ok(int wants_hold, int own,
                                                    int tried)
{
  struct bounce_disconnect_facts f;
  memset(&f, 0, sizeof(f));
  f.logged_in = 1;
  f.bouncer_on = 1;
  f.local_user = 1;
  f.active_primary = 1;
  f.wants_hold = wants_hold;
  f.own_aliases = own;
  f.local_tried = tried;
  return f;
}

static void disconnect_without_facts_exits(void **s)
{
  (void)s;
  assert_int_equal(bounce_disconnect_action(NULL), BOUNCE_DISCONNECT_EXIT);
}

static void disconnect_guards_keep_nothing(void **s)
{
  int g, h, own, t;
  (void)s;
  /* Each of the hold's own guards, failing alone, keeps nothing --
   * neither a promote nor a hold -- whatever the preference and the
   * devices: a KILL ends the whole session; a logged-out client, a
   * bouncer that is off, a client not ours or not its ACTIVE session's
   * primary have no session to keep. */
  for (g = 0; g < 5; g++)
    for (h = 0; h < 2; h++)
      for (own = 0; own < 3; own++)
        for (t = 0; t < 2; t++) {
          struct bounce_disconnect_facts f = disconnect_ok(h, own, t);
          switch (g) {
          case 0: f.killed = 1; break;
          case 1: f.logged_in = 0; break;
          case 2: f.bouncer_on = 0; break;
          case 3: f.local_user = 0; break;
          case 4: f.active_primary = 0; break;
          }
          assert_int_equal(bounce_disconnect_action(&f), BOUNCE_DISCONNECT_EXIT);
        }
}

static void disconnect_tries_a_device_here_first(void **s)
{
  int h, own;
  (void)s;
  /* A live device of the session's own copy: one on this server is
   * tried first, whatever the preference (a hold-off QUIT promotes as a
   * hold-on one does). */
  for (h = 0; h < 2; h++)
    for (own = 1; own < 4; own++) {
      struct bounce_disconnect_facts f = disconnect_ok(h, own, 0);
      assert_int_equal(bounce_disconnect_action(&f), BOUNCE_DISCONNECT_PROMOTE_LOCAL);
    }
}

static void disconnect_then_a_device_elsewhere(void **s)
{
  int own;
  (void)s;
  /* No device here, one elsewhere: held, and promoted at the next tick.
   * Hold on: if none is left then, the session stays held.  Hold off:
   * the hold lasts until then, and with none left the session ends. */
  for (own = 1; own < 4; own++) {
    struct bounce_disconnect_facts on = disconnect_ok(1, own, 1);
    struct bounce_disconnect_facts off = disconnect_ok(0, own, 1);
    assert_int_equal(bounce_disconnect_action(&on), BOUNCE_DISCONNECT_HOLD_PROMOTE);
    assert_int_equal(bounce_disconnect_action(&off), BOUNCE_DISCONNECT_BRIEF_PROMOTE);
  }
}

static void disconnect_with_no_device_follows_the_preference(void **s)
{
  int t;
  (void)s;
  /* No live device of the session's own copy (another copy's devices are
   * not counted): only now does the preference decide -- hold, or exit. */
  for (t = 0; t < 2; t++) {
    struct bounce_disconnect_facts on = disconnect_ok(1, 0, t);
    struct bounce_disconnect_facts off = disconnect_ok(0, 0, t);
    assert_int_equal(bounce_disconnect_action(&on), BOUNCE_DISCONNECT_HOLD);
    assert_int_equal(bounce_disconnect_action(&off), BOUNCE_DISCONNECT_EXIT);
  }
}

static void disconnect_never_leaves_a_device_behind(void **s)
{
  int h, own, t;
  (void)s;
  /* With a live device of its own copy a session is never simply held
   * (its device would be left with a held ghost for a primary) nor
   * exited (its device would be left with none). */
  for (h = 0; h < 2; h++)
    for (own = 1; own < 3; own++)
      for (t = 0; t < 2; t++) {
        struct bounce_disconnect_facts f = disconnect_ok(h, own, t);
        enum bounce_disconnect a = bounce_disconnect_action(&f);
        assert_int_not_equal(a, BOUNCE_DISCONNECT_EXIT);
        assert_int_not_equal(a, BOUNCE_DISCONNECT_HOLD);
      }
}

/* bounce_bxc_known_alias(behind_link, same_primary, filed_as_named,
 *                        same_nick, same_sessid) */
static void known_alias_of_another_direction_is_not_the_lines(void **s)
{
  int p, f, n, i;
  (void)s;
  /* A connection of ours, or one behind another link: its own server
   * speaks for it, not this line. */
  for (p = 0; p < 2; p++)
  for (f = 0; f < 2; f++)
  for (n = 0; n < 2; n++)
  for (i = 0; i < 2; i++)
    assert_int_equal(bounce_bxc_known_alias(0, p, f, n, i), BOUNCE_BXC_KNOWN_IGNORE);
}

static void known_alias_as_announced_is_kept(void **s)
{
  (void)s;
  /* Announced again as it is here (a link burst after the announcement
   * we had): nothing changes. */
  assert_int_equal(bounce_bxc_known_alias(1, 1, 1, 1, 1), BOUNCE_BXC_KNOWN_KEEP);
}

static void known_alias_follows_the_line(void **s)
{
  int p, f, n, i;
  (void)s;
  /* Another primary, another record (or one where none was), a nick or a
   * session id of before: it follows the line, whichever differs. */
  for (p = 0; p < 2; p++)
  for (f = 0; f < 2; f++)
  for (n = 0; n < 2; n++)
  for (i = 0; i < 2; i++)
    if (!(p && f && n && i))
      assert_int_equal(bounce_bxc_known_alias(1, p, f, n, i), BOUNCE_BXC_KNOWN_REFILE);
}

/* bounce_bxp_session_action(slot_ours, slot_held, old_is_slot,
 *                           new_is_slot, ours_holding, kc_conflict) */
static void bxp_applies_to_a_slot_not_ours(void **s)
{
  int h, o, oh, kc;
  (void)s;
  for (h = 0; h < 2; h++)
    for (o = 0; o < 2; o++)
      for (oh = 0; oh < 2; oh++)
        for (kc = 0; kc < 2; kc++)
          assert_int_equal(bounce_bxp_session_action(0, h, o, 0, oh, kc), BOUNCE_BXP_APPLY);
}

static void bxp_renumbers_our_own_face(void **s)
{
  int h, oh, kc;
  (void)s;
  for (h = 0; h < 2; h++)
    for (oh = 0; oh < 2; oh++)
      for (kc = 0; kc < 2; kc++)
        assert_int_equal(bounce_bxp_session_action(1, h, 1, 0, oh, kc), BOUNCE_BXP_APPLY);
}

static void bxp_never_repoints_our_live_primary(void **s)
{
  int oh, kc;
  (void)s;
  for (oh = 0; oh < 2; oh++)
    for (kc = 0; kc < 2; kc++)
      assert_int_equal(bounce_bxp_session_action(1, 0, 0, 0, oh, kc), BOUNCE_BXP_KEEP);
}

static void bxp_over_our_held_ghost_yields(void **s)
{
  (void)s;
  assert_int_equal(bounce_bxp_session_action(1, 1, 0, 0, 1, 0), BOUNCE_BXP_YIELD);
  /* Another Keycloak user, or a record not held here: nothing changes. */
  assert_int_equal(bounce_bxp_session_action(1, 1, 0, 0, 1, 1), BOUNCE_BXP_KEEP);
  assert_int_equal(bounce_bxp_session_action(1, 1, 0, 0, 0, 0), BOUNCE_BXP_KEEP);
}

static void bxp_naming_our_slot_as_new_never_yields(void **s)
{
  int h, oh, kc;
  (void)s;
  /* A swap whose new face is our own client in the slot (live or a held
   * ghost): the record holds it already.  A yield would exit the client
   * the line names. */
  for (h = 0; h < 2; h++)
    for (oh = 0; oh < 2; oh++)
      for (kc = 0; kc < 2; kc++)
        assert_int_equal(bounce_bxp_session_action(1, h, 0, 1, oh, kc), BOUNCE_BXP_KEEP);
}

static void bxp_yields_only_to_another_client(void **s)
{
  int so, h, o, n, oh, kc;
  (void)s;
  /* Every input: a yield needs our held ghost in the slot and a BX P that
   * names neither it as the old face nor it as the new one. */
  for (so = 0; so < 2; so++)
  for (h = 0; h < 2; h++)
  for (o = 0; o < 2; o++)
  for (n = 0; n < 2; n++)
  for (oh = 0; oh < 2; oh++)
  for (kc = 0; kc < 2; kc++)
    if (bounce_bxp_session_action(so, h, o, n, oh, kc) == BOUNCE_BXP_YIELD) {
      assert_true(so && h && !o && !n && oh && !kc);
    }
}

/* bounce_orphan_alias_action(local, has_primary, filed, primary_live,
 *                            kc_conflict) */

static void orphan_sweep_never_touches_a_remote_alias(void **s)
{
  int p, f, l, kc;
  (void)s;
  /* Another server's alias is that server's: exiting a remote client
   * here splits the network. */
  for (p = 0; p < 2; p++)
  for (f = 0; f < 2; f++)
  for (l = 0; l < 2; l++)
  for (kc = 0; kc < 2; kc++)
    assert_int_equal(bounce_orphan_alias_action(0, p, f, l, kc),
                     BOUNCE_ORPHAN_KEEP);
}

static void alias_following_a_primary_is_no_orphan(void **s)
{
  int f, l, kc;
  (void)s;
  /* Filed nowhere, or in a record with no primary: it still follows a
   * live primary, and is no orphan. */
  for (f = 0; f < 2; f++)
  for (l = 0; l < 2; l++)
  for (kc = 0; kc < 2; kc++)
    assert_int_equal(bounce_orphan_alias_action(1, 1, f, l, kc),
                     BOUNCE_ORPHAN_KEEP);
}

static void orphan_follows_its_records_primary(void **s)
{
  (void)s;
  assert_int_equal(bounce_orphan_alias_action(1, 0, 1, 1, 0),
                   BOUNCE_ORPHAN_REPOINT);
}

static void orphan_with_no_primary_anywhere_leaves(void **s)
{
  (void)s;
  /* No record, or one with no primary: nothing it could follow. */
  assert_int_equal(bounce_orphan_alias_action(1, 0, 0, 0, 0),
                   BOUNCE_ORPHAN_EXIT);
  assert_int_equal(bounce_orphan_alias_action(1, 0, 0, 1, 0),
                   BOUNCE_ORPHAN_EXIT);
  assert_int_equal(bounce_orphan_alias_action(1, 0, 1, 0, 0),
                   BOUNCE_ORPHAN_EXIT);
}

static void orphan_never_follows_another_keycloak_user(void **s)
{
  (void)s;
  assert_int_equal(bounce_orphan_alias_action(1, 0, 1, 1, 1),
                   BOUNCE_ORPHAN_EXIT);
}

/* bounce_bsx_ends_device(sender_holds, own, follows_sender, same_id,
 *                        kc_conflict) */

static void bsx_ends_the_holders_device(void **s)
{
  (void)s;
  assert_true(bounce_bsx_ends_device(1, 1, 1, 1, 0));
}

static void bsx_ends_a_device_only_on_every_fact(void **s)
{
  int h, o, f, id, kc;
  (void)s;
  /* Not when another server holds the record's primary, not another
   * copy's device, not one following someone else, not one of another
   * session id, not another Keycloak user's. */
  for (h = 0; h < 2; h++)
  for (o = 0; o < 2; o++)
  for (f = 0; f < 2; f++)
  for (id = 0; id < 2; id++)
  for (kc = 0; kc < 2; kc++)
    if (bounce_bsx_ends_device(h, o, f, id, kc)) {
      assert_true(h && o && f && id && !kc);
    }
}

/* bounce_session_end_exits(how, own) */

static void kill_ends_every_device(void **s)
{
  (void)s;
  assert_true(bounce_session_end_exits(BOUNCE_END_KILL, 1));
  assert_true(bounce_session_end_exits(BOUNCE_END_KILL, 0));
}

static void retire_ends_only_its_own_copy(void **s)
{
  (void)s;
  assert_true(bounce_session_end_exits(BOUNCE_END_RETIRE, 1));
  assert_false(bounce_session_end_exits(BOUNCE_END_RETIRE, 0));
}

/* bounce_forced_exit_punitive(why), bounce_forced_exit_action(why,
 * is_alias, session_primary, primary_ours) */

static void bans_and_services_are_punitive(void **s)
{
  (void)s;
  assert_true(bounce_forced_exit_punitive(BOUNCE_FORCED_BAN));
  assert_true(bounce_forced_exit_punitive(BOUNCE_FORCED_SERVICES));
}

static void connection_faults_are_not(void **s)
{
  (void)s;
  assert_false(bounce_forced_exit_punitive(BOUNCE_FORCED_FLOOD));
  assert_false(bounce_forced_exit_punitive(BOUNCE_FORCED_WEBSOCKET));
  assert_false(bounce_forced_exit_punitive(BOUNCE_FORCED_BUFFER));
}

static void a_fault_on_a_primary_goes_through_the_disconnect_rule(void **s)
{
  (void)s;
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_FLOOD, 0, 1, 0, 0),
                   BOUNCE_FORCED_DISCONNECT);
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_WEBSOCKET, 0, 1, 0, 0),
                   BOUNCE_FORCED_DISCONNECT);
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BUFFER, 0, 1, 0, 0),
                   BOUNCE_FORCED_DISCONNECT);
}

static void a_ban_on_a_primary_ends_the_session(void **s)
{
  (void)s;
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BAN, 0, 1, 0, 0),
                   BOUNCE_FORCED_END_SESSION);
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_SERVICES, 0, 1, 0, 0),
                   BOUNCE_FORCED_END_SESSION);
}

static void a_ban_on_a_device_ends_the_session_through_our_primary(void **s)
{
  (void)s;
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BAN, 1, 0, 1, 0),
                   BOUNCE_FORCED_END_BY_PRIMARY);
  /* A device of no session (no primary of any server): its own exit. */
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BAN, 1, 0, 0, 0),
                   BOUNCE_FORCED_PLAIN);
}

static void a_ban_on_a_device_of_a_remote_primary_goes_to_its_holder(void **s)
{
  (void)s;
  /* The primary is another server's to exit: the end goes there, and
   * the whole session ends (user, 2026-10-27). */
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BAN, 1, 0, 0, 1),
                   BOUNCE_FORCED_END_BY_HOLDER);
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_SERVICES, 1, 0, 0, 1),
                   BOUNCE_FORCED_END_BY_HOLDER);
  /* A fault on such a device is its own exit. */
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_FLOOD, 1, 0, 0, 1),
                   BOUNCE_FORCED_PLAIN);
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_WEBSOCKET, 1, 0, 0, 1),
                   BOUNCE_FORCED_PLAIN);
}

static void a_fault_on_a_device_is_its_own_exit(void **s)
{
  int po;
  (void)s;
  for (po = 0; po < 2; po++) {
    assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_FLOOD, 1, 0, po, 0),
                     BOUNCE_FORCED_PLAIN);
    assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BUFFER, 1, 0, po, 0),
                     BOUNCE_FORCED_PLAIN);
  }
}

static void a_forced_exit_in_no_session_is_plain(void **s)
{
  (void)s;
  /* A ban on a client in no session: nothing to end.  A fault: the
   * disconnect rule finds nothing either (it exits). */
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_BAN, 0, 0, 0, 0),
                   BOUNCE_FORCED_PLAIN);
  assert_int_equal(bounce_forced_exit_action(BOUNCE_FORCED_SERVICES, 0, 0, 0, 0),
                   BOUNCE_FORCED_PLAIN);
}

static void a_ban_never_promotes_a_fault_never_ends(void **s)
{
  int w, a, p, o, r;
  (void)s;
  for (w = BOUNCE_FORCED_FLOOD; w <= BOUNCE_FORCED_SERVICES; w++)
  for (a = 0; a < 2; a++)
  for (p = 0; p < 2; p++)
  for (o = 0; o < 2; o++)
  for (r = 0; r < 2; r++) {
    enum bounce_forced_action act =
      bounce_forced_exit_action((enum bounce_forced_exit)w, a, p, o, r);
    if (bounce_forced_exit_punitive((enum bounce_forced_exit)w))
      assert_int_not_equal(act, BOUNCE_FORCED_DISCONNECT);
    else {
      assert_int_not_equal(act, BOUNCE_FORCED_END_SESSION);
      assert_int_not_equal(act, BOUNCE_FORCED_END_BY_PRIMARY);
      assert_int_not_equal(act, BOUNCE_FORCED_END_BY_HOLDER);
    }
  }
}

/* bounce_kill_takes_killer(killer_device_here, killer_is_victim,
 * killer_in_session, victim_is_primary) -- race survey #8: an opered
 * device KILLs its own session's primary. */

static void a_device_killing_its_own_primary_goes_last(void **s)
{
  (void)s;
  /* The primary's end exits every device on the roster: the KILLer
   * leaves the roster first and exits after the victim. */
  assert_true(bounce_kill_takes_killer(1, 0, 1, 1));
}

static void a_killer_outside_the_session_is_left_alone(void **s)
{
  (void)s;
  /* Another account's oper, an alias of another session: no end of the
   * victim's session reaches it. */
  assert_false(bounce_kill_takes_killer(1, 0, 0, 1));
  assert_false(bounce_kill_takes_killer(0, 0, 0, 1));
}

static void a_primary_killing_itself_is_the_victim(void **s)
{
  (void)s;
  /* The session's primary KILLs its own nick: it is the victim, whose
   * exit already ends the KILL (CPTR_KILLED). */
  assert_false(bounce_kill_takes_killer(0, 1, 0, 1));
  assert_false(bounce_kill_takes_killer(1, 1, 1, 1));
}

static void a_kill_that_ends_no_session_takes_no_killer(void **s)
{
  (void)s;
  /* The victim is no session's primary: nothing cascades from its exit. */
  assert_false(bounce_kill_takes_killer(1, 0, 1, 0));
}

static void a_remote_killer_is_its_own_servers(void **s)
{
  (void)s;
  /* A KILL from another server's device: the connection being handled
   * is a server link, never on a roster; that device's own server spares
   * it. */
  assert_false(bounce_kill_takes_killer(0, 0, 1, 1));
}

static void the_killer_goes_last_only_on_every_fact(void **s)
{
  int d, v, m, p;
  (void)s;
  for (d = 0; d < 2; d++)
  for (v = 0; v < 2; v++)
  for (m = 0; m < 2; m++)
  for (p = 0; p < 2; p++)
    assert_int_equal(bounce_kill_takes_killer(d, v, m, p),
                     d && !v && m && p);
}

/* bounce_device_kill_action(primary_ours, primary_leaving) -- race survey
 * #8 section 3: a server KILL of a device's numeric. */

static void a_killed_device_of_our_primary_ends_the_session_here(void **s)
{
  (void)s;
  /* The KILL named the device only: the primary leaves with its QUIT
   * toward every link, never silently (FLAG_KILLED). */
  assert_int_equal(bounce_device_kill_action(1, 0), BOUNCE_DEVICE_KILL_END_HERE);
}

static void a_killed_device_of_a_remote_primary_leaves_it_to_its_server(void **s)
{
  (void)s;
  /* The relayed KILL reaches the primary's server, which ends the
   * session there; nothing of another server's is exited here (B-2). */
  assert_int_equal(bounce_device_kill_action(0, 0), BOUNCE_DEVICE_KILL_ELSEWHERE);
  assert_int_equal(bounce_device_kill_action(0, 1), BOUNCE_DEVICE_KILL_ELSEWHERE);
}

static void a_primary_already_leaving_is_not_exited_again(void **s)
{
  (void)s;
  /* KILLed itself (its own KILL on the wire), or mid-exit: its own exit
   * runs; a second one would free it twice. */
  assert_int_equal(bounce_device_kill_action(1, 1), BOUNCE_DEVICE_KILL_UNDER_WAY);
}

/* bounce_member_end_letter(how), bounce_member_end_parse(letter) */

static void member_end_letters_round_trip(void **s)
{
  int k;
  char l[2] = { 0, 0 };
  (void)s;
  assert_int_equal(bounce_member_end_letter(BOUNCE_MEMBER_END_DISCONNECT), 'D');
  assert_int_equal(bounce_member_end_letter(BOUNCE_MEMBER_END_HOLD_OFF), 'O');
  assert_int_equal(bounce_member_end_letter(BOUNCE_MEMBER_END_DETACH), 'T');
  assert_int_equal(bounce_member_end_letter(BOUNCE_MEMBER_END_RESET), 'R');
  for (k = BOUNCE_MEMBER_END_DISCONNECT; k <= BOUNCE_MEMBER_END_RESET; k++) {
    l[0] = bounce_member_end_letter((enum bounce_member_end)k);
    assert_int_equal(bounce_member_end_parse(l), k);
  }
}

static void an_unknown_member_end_letter_is_refused(void **s)
{
  (void)s;
  assert_int_equal(bounce_member_end_parse("K"), -1);
  assert_int_equal(bounce_member_end_parse("DR"), -1);
  assert_int_equal(bounce_member_end_parse("TD"), -1);
  assert_int_equal(bounce_member_end_parse("d"), -1);
  assert_int_equal(bounce_member_end_parse("o"), -1);
  assert_int_equal(bounce_member_end_parse("t"), -1);
  assert_int_equal(bounce_member_end_parse("r"), -1);
  assert_int_equal(bounce_member_end_parse("OD"), -1);
  assert_int_equal(bounce_member_end_parse(""), -1);
  assert_int_equal(bounce_member_end_parse(NULL), -1);
}

/* bounce_end_route(has_primary, primary_ours, route_reads_carry) */

static void a_member_end_goes_to_the_holder(void **s)
{
  (void)s;
  assert_int_equal(bounce_end_route(1, 0, 1), BOUNCE_ROUTE_CARRY);
}

static void the_holder_ends_it_here(void **s)
{
  int r;
  (void)s;
  for (r = 0; r < 2; r++) {
    assert_int_equal(bounce_end_route(1, 1, r), BOUNCE_ROUTE_HERE);
    /* No primary anywhere we know of: nobody holds it. */
    assert_int_equal(bounce_end_route(0, 0, r), BOUNCE_ROUTE_HERE);
  }
}

static void an_older_holder_gets_our_copys_end(void **s)
{
  (void)s;
  assert_int_equal(bounce_end_route(1, 0, 0), BOUNCE_ROUTE_OWN_COPY);
}

/* bounce_bse_action(known_kind, found, has_primary, primary_ours,
 * toward_sender, route_reads_carry, active, handed_to_primary,
 * link_gated) */

static void bse_on_the_holder_ends_it(void **s)
{
  int t, r, a, h, g;
  (void)s;
  for (t = 0; t < 2; t++)
  for (r = 0; r < 2; r++)
  for (a = 0; a < 2; a++)
  for (h = 0; h < 2; h++)
  for (g = 0; g < 2; g++) {
    assert_int_equal(bounce_bse_action(1, 1, 1, 1, t, r, a, h, g), BOUNCE_BSE_END);
    assert_int_equal(bounce_bse_action(1, 1, 0, 0, t, r, a, h, g), BOUNCE_BSE_END);
  }
}

static void bse_on_the_way_is_passed_on(void **s)
{
  int a, h, g;
  (void)s;
  for (a = 0; a < 2; a++)
  for (h = 0; h < 2; h++)
  for (g = 0; g < 2; g++)
    assert_int_equal(bounce_bse_action(1, 1, 1, 0, 0, 1, a, h, g), BOUNCE_BSE_FORWARD);
}

static void bse_never_goes_back_or_to_a_server_that_drops_it(void **s)
{
  int r, a, h, g;
  (void)s;
  /* Back toward the sender, unless our own promote just handed the
   * session to a device there (the return, below). */
  for (r = 0; r < 2; r++)
  for (a = 0; a < 2; a++)
  for (h = 0; h < 2; h++)
  for (g = 0; g < 2; g++)
    if (!(r && a && h && !g))
      assert_int_equal(bounce_bse_action(1, 1, 1, 0, 1, r, a, h, g), BOUNCE_BSE_DROP);
  /* Toward a server that would drop it, either way. */
  for (a = 0; a < 2; a++)
  for (h = 0; h < 2; h++)
  for (g = 0; g < 2; g++)
    assert_int_equal(bounce_bse_action(1, 1, 1, 0, 0, 0, a, h, g), BOUNCE_BSE_DROP);
}

static void bse_with_no_record_or_an_unknown_kind_is_dropped(void **s)
{
  int f, h, o, t, r, a, d, g;
  (void)s;
  for (h = 0; h < 2; h++)
  for (o = 0; o < 2; o++)
  for (t = 0; t < 2; t++)
  for (r = 0; r < 2; r++)
  for (a = 0; a < 2; a++)
  for (d = 0; d < 2; d++)
  for (g = 0; g < 2; g++) {
    assert_int_equal(bounce_bse_action(1, 0, h, o, t, r, a, d, g), BOUNCE_BSE_DROP);
    for (f = 0; f < 2; f++)
      assert_int_equal(bounce_bse_action(0, f, h, o, t, r, a, d, g), BOUNCE_BSE_DROP);
  }
}

/* W3 12c-4 (12b M2): the holder whose own promote handed the session to a
 * device behind the sender returns the end once, toward that device. */
static void bse_returned_to_the_device_our_promote_handed_it_to(void **s)
{
  (void)s;
  assert_int_equal(bounce_bse_action(1, 1, 1, 0, 1, 1, 1, 1, 0), BOUNCE_BSE_RETURN);
}

static void bse_return_only_on_the_full_conjunction(void **s)
{
  int k, f, h, o, t, r, a, d, g;
  (void)s;
  for (k = 0; k < 2; k++)
  for (f = 0; f < 2; f++)
  for (h = 0; h < 2; h++)
  for (o = 0; o < 2; o++)
  for (t = 0; t < 2; t++)
  for (r = 0; r < 2; r++)
  for (a = 0; a < 2; a++)
  for (d = 0; d < 2; d++)
  for (g = 0; g < 2; g++) {
    int want = k && f && h && !o && t && r && a && d && !g;
    if (want)
      assert_int_equal(bounce_bse_action(k, f, h, o, t, r, a, d, g), BOUNCE_BSE_RETURN);
    else
      assert_int_not_equal(bounce_bse_action(k, f, h, o, t, r, a, d, g), BOUNCE_BSE_RETURN);
  }
}

static void bse_never_returned_for_an_unknown_kind_no_record_our_primary_or_not_toward_the_sender(void **s)
{
  (void)s;
  /* An unknown kind, a missing record: dropped. */
  assert_int_equal(bounce_bse_action(0, 1, 1, 0, 1, 1, 1, 1, 0), BOUNCE_BSE_DROP);
  assert_int_equal(bounce_bse_action(1, 0, 1, 0, 1, 1, 1, 1, 0), BOUNCE_BSE_DROP);
  /* Our own primary: it ends here. */
  assert_int_equal(bounce_bse_action(1, 1, 1, 1, 1, 1, 1, 1, 0), BOUNCE_BSE_END);
  /* Not toward the sender: passed on as before, never returned. */
  assert_int_equal(bounce_bse_action(1, 1, 1, 0, 0, 1, 1, 1, 0), BOUNCE_BSE_FORWARD);
  /* No hand-off of ours (a server that refused the BX P, or whose device
   * is gone), a held record, a route that drops it, a gated link. */
  assert_int_equal(bounce_bse_action(1, 1, 1, 0, 1, 1, 1, 0, 0), BOUNCE_BSE_DROP);
  assert_int_equal(bounce_bse_action(1, 1, 1, 0, 1, 1, 0, 1, 0), BOUNCE_BSE_DROP);
  assert_int_equal(bounce_bse_action(1, 1, 1, 0, 1, 0, 1, 1, 0), BOUNCE_BSE_DROP);
  assert_int_equal(bounce_bse_action(1, 1, 1, 0, 1, 1, 1, 1, 1), BOUNCE_BSE_DROP);
}

/* bounce_end_note_replaces(noted, incoming) */

static void end_note_r_overrides(void **s)
{
  int k;
  (void)s;
  /* Nothing noted: any end is noted. */
  for (k = BOUNCE_MEMBER_END_DISCONNECT; k <= BOUNCE_MEMBER_END_RESET; k++)
    assert_true(bounce_end_note_replaces(-1, k));
  /* A RESET-kind end replaces any other kind, and no other kind replaces
   * it. */
  for (k = BOUNCE_MEMBER_END_DISCONNECT; k < BOUNCE_MEMBER_END_RESET; k++) {
    assert_true(bounce_end_note_replaces(k, BOUNCE_MEMBER_END_RESET));
    assert_false(bounce_end_note_replaces(BOUNCE_MEMBER_END_RESET, k));
  }
  /* Otherwise the first end is kept, as on the success path (the first
   * end to arrive ends the session; the next finds no record): two ends
   * of the other kinds, or two resets (W3 12c-4 fix 1). */
  assert_false(bounce_end_note_replaces(BOUNCE_MEMBER_END_HOLD_OFF, BOUNCE_MEMBER_END_DETACH));
  assert_false(bounce_end_note_replaces(BOUNCE_MEMBER_END_DETACH, BOUNCE_MEMBER_END_DISCONNECT));
  assert_false(bounce_end_note_replaces(BOUNCE_MEMBER_END_RESET, BOUNCE_MEMBER_END_RESET));
}

/* bounce_wait_entry_stays(wait_until, now, waiting, &rearm_in) -- W3 12c-3
 * fix 1, I-1: a queued login the chooser's WAIT deferred, met by a drain. */

static void wait_entry_stays_while_its_record_is_unnamed(void **s)
{
  int rearm = -1;
  (void)s;
  assert_true(bounce_wait_entry_stays(110, 100, 1, &rearm));
  /* A drain for its own wait's end is asked for: nothing else may come. */
  assert_int_equal(rearm, 10);
}

static void wait_entry_with_a_later_end_gets_its_own_drain(void **s)
{
  int ra = -1, rb = -1;
  (void)s;
  /* Two logins waiting on two records, ending at tA < tB: the drain at tA
   * (the wait timer's own) finds B still waiting and asks for tB. */
  assert_true(bounce_wait_entry_stays(105, 100, 1, &ra));
  assert_true(bounce_wait_entry_stays(108, 105, 1, &rb));
  assert_int_equal(ra, 5);
  assert_int_equal(rb, 3);
}

static void wait_entry_goes_when_its_wait_ends_or_its_record_is_named(void **s)
{
  int rearm = -1;
  (void)s;
  /* The wait has ended: registered (the chooser decides again). */
  assert_false(bounce_wait_entry_stays(100, 100, 1, &rearm));
  assert_false(bounce_wait_entry_stays(100, 101, 1, &rearm));
  /* The record is named, gone, or no longer announced. */
  assert_false(bounce_wait_entry_stays(110, 100, 0, &rearm));
  /* Not a WAIT deferral at all. */
  assert_false(bounce_wait_entry_stays(0, 100, 1, &rearm));
  assert_false(bounce_wait_entry_stays(0, 100, 0, &rearm));
}

/* bounce_end_primary(how, primary_ours, held, handled) */

static void a_disconnect_keeps_the_live_primary(void **s)
{
  (void)s;
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_DISCONNECT, 1, 0, 0),
                   BOUNCE_END_PRIMARY_STAYS);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_DETACH, 1, 0, 0),
                   BOUNCE_END_PRIMARY_STAYS);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_HOLD_OFF, 1, 0, 0),
                   BOUNCE_END_PRIMARY_STAYS);
}

static void a_reset_takes_the_primary(void **s)
{
  int h;
  (void)s;
  for (h = 0; h < 2; h++)
    assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_RESET, 1, h, 0),
                     BOUNCE_END_PRIMARY_EXITS);
}

static void a_held_ghost_leaves_with_any_end(void **s)
{
  (void)s;
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_DISCONNECT, 1, 1, 0),
                   BOUNCE_END_PRIMARY_EXITS);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_DETACH, 1, 1, 0),
                   BOUNCE_END_PRIMARY_EXITS);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_HOLD_OFF, 1, 1, 0),
                   BOUNCE_END_PRIMARY_EXITS);
}

static void the_asking_connection_is_never_exited_under_its_command(void **s)
{
  (void)s;
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_DISCONNECT, 1, 0, 1),
                   BOUNCE_END_PRIMARY_ASKED);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_RESET, 1, 0, 1),
                   BOUNCE_END_PRIMARY_ASKED);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_DETACH, 1, 0, 1),
                   BOUNCE_END_PRIMARY_ASKED);
  assert_int_equal(bounce_end_primary(BOUNCE_MEMBER_END_HOLD_OFF, 1, 0, 1),
                   BOUNCE_END_PRIMARY_ASKED);
}

static void a_held_ghost_leaves_even_as_the_handled_connection(void **s)
{
  int k;
  (void)s;
  /* SVSMODE -b names the ghost itself: it still has no connection to
   * carry on with (its caller runs the end after it is done with it). */
  for (k = BOUNCE_MEMBER_END_DISCONNECT; k <= BOUNCE_MEMBER_END_RESET; k++)
    assert_int_equal(bounce_end_primary((enum bounce_member_end)k, 1, 1, 1),
                     BOUNCE_END_PRIMARY_EXITS);
}

static void a_remote_primary_is_never_exited_here(void **s)
{
  int k, h, c;
  (void)s;
  for (k = BOUNCE_MEMBER_END_DISCONNECT; k <= BOUNCE_MEMBER_END_RESET; k++)
  for (h = 0; h < 2; h++)
  for (c = 0; c < 2; c++)
    assert_int_equal(bounce_end_primary((enum bounce_member_end)k, 0, h, c),
                     BOUNCE_END_PRIMARY_REMOTE);
}

/* bounce_end_refused(how, enforced) */

static void a_detach_of_an_enforced_session_is_refused(void **s)
{
  (void)s;
  assert_true(bounce_end_refused(BOUNCE_MEMBER_END_DETACH, 1));
  assert_false(bounce_end_refused(BOUNCE_MEMBER_END_DETACH, 0));
}

static void only_a_detach_is_ever_refused(void **s)
{
  int e;
  (void)s;
  for (e = 0; e < 2; e++) {
    assert_false(bounce_end_refused(BOUNCE_MEMBER_END_DISCONNECT, e));
    assert_false(bounce_end_refused(BOUNCE_MEMBER_END_HOLD_OFF, e));
    assert_false(bounce_end_refused(BOUNCE_MEMBER_END_RESET, e));
  }
}

/* bounce_end_side_effects(how) */

static void each_end_has_its_commands_side_effects(void **s)
{
  (void)s;
  assert_int_equal(bounce_end_side_effects(BOUNCE_MEMBER_END_DISCONNECT), 0);
  assert_int_equal(bounce_end_side_effects(BOUNCE_MEMBER_END_HOLD_OFF),
                   BOUNCE_END_FX_HOLD_OFF);
  assert_int_equal(bounce_end_side_effects(BOUNCE_MEMBER_END_DETACH),
                   BOUNCE_END_FX_HOLD_OFF | BOUNCE_END_FX_WEBPUSH_FORGET);
  assert_int_equal(bounce_end_side_effects(BOUNCE_MEMBER_END_RESET), 0);
}

/* bounce_end_asker_applies(route) */

static void a_carried_end_has_its_side_effects_at_the_holder(void **s)
{
  (void)s;
  assert_false(bounce_end_asker_applies(BOUNCE_ROUTE_CARRY));
  assert_true(bounce_end_asker_applies(BOUNCE_ROUTE_HERE));
  assert_true(bounce_end_asker_applies(BOUNCE_ROUTE_OWN_COPY));
}

/* bounce_member_end_resolve_admits(alias, on_roster, ours, held_ghost) */

static void a_resolved_ghost_is_admitted(void **s)
{
  (void)s;
  /* Another server's client. */
  assert_true(bounce_member_end_resolve_admits(0, 0, 0, 0));
  /* Our own held ghost of this session. */
  assert_true(bounce_member_end_resolve_admits(0, 0, 1, 1));
  /* A held ghost that is not ours: the call site cannot produce it (it
   * reads held_ghost as MyConnect && IsBouncerHold && in the session, so
   * held_ghost implies ours); the rule admits it as it admits any client
   * of another server. */
  assert_true(bounce_member_end_resolve_admits(0, 0, 0, 1));
}

static void a_resolve_never_installs_a_device_or_another_client_of_ours(void **s)
{
  int r, o, g;
  (void)s;
  for (r = 0; r < 2; r++)
  for (o = 0; o < 2; o++)
  for (g = 0; g < 2; g++)
    assert_false(bounce_member_end_resolve_admits(1, r, o, g));
  for (o = 0; o < 2; o++)
  for (g = 0; g < 2; g++)
    assert_false(bounce_member_end_resolve_admits(0, 1, o, g));
  /* A client of ours that is not this session's held ghost. */
  assert_false(bounce_member_end_resolve_admits(0, 0, 1, 0));
}

/* bounce_end_takes_device(filed, same_id, kc_conflict) */

static void an_end_takes_a_device_of_the_session(void **s)
{
  (void)s;
  assert_true(bounce_end_takes_device(1, 1, 0));
  assert_true(bounce_end_takes_device(1, 0, 0));
  assert_true(bounce_end_takes_device(0, 1, 0));
}

static void an_end_leaves_a_device_it_cannot_tie_to_the_session(void **s)
{
  int f, i;
  (void)s;
  assert_false(bounce_end_takes_device(0, 0, 0));
  for (f = 0; f < 2; f++)
  for (i = 0; i < 2; i++)
    assert_false(bounce_end_takes_device(f, i, 1));
}

/* bounce_bsx_keep_reannounces(kept, link_hold_mark) */

static void a_kept_session_is_announced_again_to_a_hold_mark_link(void **s)
{
  (void)s;
  assert_true(bounce_bsx_keep_reannounces(1, 1));
  assert_false(bounce_bsx_keep_reannounces(1, 0));
  assert_false(bounce_bsx_keep_reannounces(0, 1));
  assert_false(bounce_bsx_keep_reannounces(0, 0));
}

/* bounce_crossed_bxx_action(handed_to_it, installed, active,
 *                            own_devices, noted) */

static void crossed_promote_another_device_takes_over(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_bxx_action(1, 0, 1, 1, 0), BOUNCE_CROSSED_PROMOTE);
  assert_int_equal(bounce_crossed_bxx_action(1, 0, 1, 3, 0), BOUNCE_CROSSED_PROMOTE);
}

static void crossed_promote_with_no_device_left_ends(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_bxx_action(1, 0, 1, 0, 0), BOUNCE_CROSSED_END);
}

static void crossed_promote_is_only_the_promoters(void **s)
{
  int n;
  (void)s;
  for (n = 0; n < 2; n++) {
    assert_int_equal(bounce_crossed_bxx_action(0, 0, 1, 0, n), BOUNCE_CROSSED_LEAVE);
    assert_int_equal(bounce_crossed_bxx_action(0, 0, 1, 2, n), BOUNCE_CROSSED_LEAVE);
  }
}

static void crossed_promote_needs_an_active_record(void **s)
{
  int n;
  (void)s;
  /* A hand-off noted earlier, on a record that went held since: not the
   * promote whose BX X this is. */
  for (n = 0; n < 2; n++) {
    assert_int_equal(bounce_crossed_bxx_action(1, 0, 0, 0, n), BOUNCE_CROSSED_LEAVE);
    assert_int_equal(bounce_crossed_bxx_action(1, 0, 0, 2, n), BOUNCE_CROSSED_LEAVE);
  }
}

/* Between the promoter and the device's server: the device is kept for the
 * promoter to decide, whatever devices are left here. */
static void crossed_promote_seen_from_the_middle_keeps_the_device(void **s)
{
  int n;
  (void)s;
  for (n = 0; n < 2; n++) {
    assert_int_equal(bounce_crossed_bxx_action(0, 1, 1, 0, n), BOUNCE_CROSSED_KEEP);
    assert_int_equal(bounce_crossed_bxx_action(0, 1, 1, 2, n), BOUNCE_CROSSED_KEEP);
    /* a held record is not the promote's any more */
    assert_int_equal(bounce_crossed_bxx_action(0, 1, 0, 2, n), BOUNCE_CROSSED_LEAVE);
  }
  /* our own promote decides here, however the slot was filled before */
  assert_int_equal(bounce_crossed_bxx_action(1, 1, 1, 1, 0), BOUNCE_CROSSED_PROMOTE);
}

/* W3 12c-4: an end returned to the device the promote handed the session
 * to, noted here, ends the session whether or not devices are left. */
static void crossed_promote_noted_end_takes_precedence(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_bxx_action(1, 0, 1, 0, 1), BOUNCE_CROSSED_END_NOTED);
  assert_int_equal(bounce_crossed_bxx_action(1, 0, 1, 1, 1), BOUNCE_CROSSED_END_NOTED);
  assert_int_equal(bounce_crossed_bxx_action(1, 0, 1, 3, 1), BOUNCE_CROSSED_END_NOTED);
}

/* bounce_bxp_unknown_action(old_known, new_known, old_is_lines_primary,
 *                           new_numeric_ok, old_is_crossed_face) */

static void bxp_to_a_departed_device_keeps_the_old_face(void **s)
{
  (void)s;
  assert_int_equal(bounce_bxp_unknown_action(1, 0, 1, 1, 0), BOUNCE_BXP_HOLD_OLD);
}

static void bxp_keeps_only_the_lines_own_recorded_face(void **s)
{
  (void)s;
  /* A client of ours, an alias, one of another direction or one that is
   * no record's primary is not the face the sender replaced; a malformed
   * new numeric is never noted. */
  assert_int_equal(bounce_bxp_unknown_action(1, 0, 0, 1, 0), BOUNCE_BXP_FORWARD);
  assert_int_equal(bounce_bxp_unknown_action(1, 0, 1, 0, 0), BOUNCE_BXP_FORWARD);
  assert_int_equal(bounce_bxp_unknown_action(0, 0, 0, 1, 0), BOUNCE_BXP_FORWARD);
}

static void bxp_from_a_crossed_face_follows_the_kept_primary(void **s)
{
  (void)s;
  assert_int_equal(bounce_bxp_unknown_action(0, 1, 0, 1, 1), BOUNCE_BXP_FOLLOW_CROSSED);
  /* An old face that is no crossed face of ours: never a promote with no
   * old client to swap from. */
  assert_int_equal(bounce_bxp_unknown_action(0, 1, 0, 1, 0), BOUNCE_BXP_FORWARD);
}

static void bxp_double_cross_renumbers_the_noted_face(void **s)
{
  (void)s;
  /* The new face left too: the legacy links renumber again, the note
   * follows them. */
  assert_int_equal(bounce_bxp_unknown_action(0, 0, 0, 1, 1), BOUNCE_BXP_RENUMBER_CROSSED);
  assert_int_equal(bounce_bxp_unknown_action(0, 0, 0, 0, 1), BOUNCE_BXP_FORWARD);
}

static void bxp_with_a_short_numeric_is_never_forwarded(void **s)
{
  (void)s;
  /* Two full YYXXX numerics go on. */
  assert_int_equal(bounce_bxp_forwardable("BjAAB", "ACAAC"), 1);
  /* An older fork peer's oper RESUME: three-character numerics, which a
   * stock server reads as a server and a client (lens-1 M2). */
  assert_int_equal(bounce_bxp_forwardable("AAB", "AAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", "AAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("AAB", "ACAAC"), 0);
  /* Too long, empty, absent. */
  assert_int_equal(bounce_bxp_forwardable("BjAABx", "ACAAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", "ACAACx"), 0);
  assert_int_equal(bounce_bxp_forwardable("", "ACAAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", ""), 0);
  assert_int_equal(bounce_bxp_forwardable(NULL, "ACAAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", NULL), 0);
}

static void bxp_with_a_character_outside_the_alphabet_is_never_forwarded(void **s)
{
  (void)s;
  /* Five characters, one of them not in the numnick alphabet (A-Z a-z
   * 0-9 [ ]): findNUser() reads such a character as 'A', so "AB_AA" is
   * ABAAA to every receiver -- a stock one renumbers or exits that user. */
  assert_int_equal(bounce_bxp_forwardable("AB_AA", "ACAAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", "AB.AA"), 0);
  assert_int_equal(bounce_bxp_forwardable("AB\001AA", "ACAAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", "AB\303AA"), 0);
  assert_int_equal(bounce_bxp_forwardable("AB{AA", "ACAAC"), 0);
  assert_int_equal(bounce_bxp_forwardable("BjAAB", "ACAA}"), 0);
  /* Every character of the alphabet still goes on. */
  assert_int_equal(bounce_bxp_forwardable("Az09[", "]AzZa"), 1);
}

static void bx_numeric_is_five_characters_of_the_alphabet(void **s)
{
  (void)s;
  assert_int_equal(bounce_bx_numeric_ok("ABAAA"), 1);
  assert_int_equal(bounce_bx_numeric_ok("Az09["), 1);
  assert_int_equal(bounce_bx_numeric_ok("]]]]]"), 1);
  /* Wrong length. */
  assert_int_equal(bounce_bx_numeric_ok(NULL), 0);
  assert_int_equal(bounce_bx_numeric_ok(""), 0);
  assert_int_equal(bounce_bx_numeric_ok("AAA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("ABAA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("ABAAAA"), 0);
  /* A character outside the alphabet, anywhere. */
  assert_int_equal(bounce_bx_numeric_ok("_BAAA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB_AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB.AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("ABAA:"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB\001AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB\303AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB{AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB|AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB}AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB@AA"), 0);
  assert_int_equal(bounce_bx_numeric_ok("AB\\AA"), 0);
}

static void bxp_with_both_clients_known_is_the_usual_path(void **s)
{
  int f, n, c;
  (void)s;
  for (f = 0; f < 2; f++)
  for (n = 0; n < 2; n++)
  for (c = 0; c < 2; c++)
    assert_int_equal(bounce_bxp_unknown_action(1, 1, f, n, c), BOUNCE_BXP_FORWARD);
}

/* bounce_crossed_note_state(noted, slot_is_kept) */

static void crossed_note_absent_is_none(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_note_state(0, 0), BOUNCE_NOTE_NONE);
  assert_int_equal(bounce_crossed_note_state(0, 1), BOUNCE_NOTE_NONE);
}

static void crossed_note_on_the_kept_primary_acts(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_note_state(1, 1), BOUNCE_NOTE_KEPT);
}

static void crossed_note_on_a_replaced_slot_is_stale(void **s)
{
  (void)s;
  /* A split's promote or a relink's install put another client in the
   * slot: the note must not act on it. */
  assert_int_equal(bounce_crossed_note_state(1, 0), BOUNCE_NOTE_STALE);
}

/* bounce_crossed_backstop_action(noted, slot_is_kept, age, wait_max) */

static void backstop_without_a_note_does_nothing(void **s)
{
  long age;
  (void)s;
  for (age = 0; age < 40; age += 5) {
    assert_int_equal(bounce_crossed_backstop_action(0, 0, age, 10), BOUNCE_BACKSTOP_NONE);
    assert_int_equal(bounce_crossed_backstop_action(0, 1, age, 10), BOUNCE_BACKSTOP_NONE);
  }
}

static void backstop_waits_for_the_holder(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_backstop_action(1, 1, 0, 10), BOUNCE_BACKSTOP_WAIT);
  assert_int_equal(bounce_crossed_backstop_action(1, 1, 9, 10), BOUNCE_BACKSTOP_WAIT);
}

static void backstop_ends_the_kept_copy_after_the_wait(void **s)
{
  (void)s;
  assert_int_equal(bounce_crossed_backstop_action(1, 1, 10, 10), BOUNCE_BACKSTOP_END);
  assert_int_equal(bounce_crossed_backstop_action(1, 1, 300, 10), BOUNCE_BACKSTOP_END);
}

static void backstop_never_ends_a_replaced_slot(void **s)
{
  long age;
  (void)s;
  /* The session's live primary since a split's promote: dropped, at any
   * age, never ended. */
  for (age = 0; age < 40; age += 5)
    assert_int_equal(bounce_crossed_backstop_action(1, 0, age, 10), BOUNCE_BACKSTOP_DROP);
}

/* bounce_crossed_replace_retracts(noted, new_is_kept) */

static void install_of_another_client_retracts_the_noted_face(void **s)
{
  (void)s;
  assert_true(bounce_crossed_replace_retracts(1, 0));
}

static void install_retracts_nothing_otherwise(void **s)
{
  (void)s;
  assert_false(bounce_crossed_replace_retracts(1, 1));
  assert_false(bounce_crossed_replace_retracts(0, 0));
  assert_false(bounce_crossed_replace_retracts(0, 1));
}

/* bounce_repoint_take(alias, is_new, follows_old, follows_none, on_roster,
 *                     same_id, same_account, kc_conflict, ours) */

/* A client of the record's account and Keycloak user (the identity facts
 * a re-point takes for granted only once they are checked). */
#define RT(a, n, o, f, r, i, m) bounce_repoint_take(a, n, o, f, r, i, 1, 0, m)

static void repoint_takes_an_alias_of_the_outgoing_client(void **s)
{
  int roster, id;
  (void)s;
  /* A device of the outgoing client moves with it, filed on the record's
   * roster or not (a device filed nowhere, or in another record, is still
   * the outgoing client's). */
  for (roster = 0; roster < 2; roster++)
    for (id = 0; id < 2; id++) {
      assert_int_equal(RT(1, 0, 1, 0, roster, id, 1), BOUNCE_REPOINT_OWN);
      assert_int_equal(RT(1, 0, 1, 0, roster, id, 0), BOUNCE_REPOINT_REMOTE);
    }
}

static void repoint_takes_a_roster_alias_that_follows_nobody(void **s)
{
  (void)s;
  /* The record's own device left with no primary (its primary left, a
   * split) follows the record's new primary: filed in it by its numeric
   * and its session id. */
  assert_int_equal(RT(1, 0, 0, 1, 1, 1, 1), BOUNCE_REPOINT_OWN);
  assert_int_equal(RT(1, 0, 0, 1, 1, 1, 0), BOUNCE_REPOINT_REMOTE);
}

static void repoint_leaves_a_primaryless_alias_of_no_roster(void **s)
{
  int id;
  (void)s;
  /* An alias with no primary that the record does not list is no device of
   * this session's that the re-point can tell (the orphan sweep's). */
  for (id = 0; id < 2; id++) {
    assert_int_equal(RT(1, 0, 0, 1, 0, id, 1), BOUNCE_REPOINT_SKIP);
    assert_int_equal(RT(1, 0, 0, 1, 0, id, 0), BOUNCE_REPOINT_SKIP);
  }
}

static void repoint_leaves_a_roster_numeric_of_another_session(void **s)
{
  int ours;
  (void)s;
  /* A primaryless alias whose numeric the roster lists but which carries
   * another session's id: a stale roster entry whose numeric a client of
   * another session took.  Not filed in this record. */
  for (ours = 0; ours < 2; ours++)
    assert_int_equal(RT(1, 0, 0, 1, 1, 0, ours), BOUNCE_REPOINT_SKIP);
}

static void repoint_leaves_another_copys_device(void **s)
{
  int roster, id, ours;
  (void)s;
  /* A device that follows another client -- another copy's, filed here by
   * the session id -- follows its own copy's primary. */
  for (roster = 0; roster < 2; roster++)
    for (id = 0; id < 2; id++)
      for (ours = 0; ours < 2; ours++)
        assert_int_equal(RT(1, 0, 0, 0, roster, id, ours), BOUNCE_REPOINT_SKIP);
}

static void repoint_never_takes_another_account_or_keycloak_user(void **s)
{
  int o, f, r, i, m;
  (void)s;
  /* However the client was found -- following the outgoing client, or by
   * the roster with no primary -- a client of another account, or one
   * carrying another Keycloak id, is never taken (#16). */
  for (o = 0; o < 2; o++)
    for (f = 0; f < 2; f++)
      for (r = 0; r < 2; r++)
        for (i = 0; i < 2; i++)
          for (m = 0; m < 2; m++) {
            assert_int_equal(bounce_repoint_take(1, 0, o, f, r, i, 0, 0, m),
                             BOUNCE_REPOINT_SKIP);
            assert_int_equal(bounce_repoint_take(1, 0, o, f, r, i, 1, 1, m),
                             BOUNCE_REPOINT_SKIP);
            assert_int_equal(bounce_repoint_take(1, 0, o, f, r, i, 0, 1, m),
                             BOUNCE_REPOINT_SKIP);
          }
}

static void repoint_never_takes_a_user_or_the_new_primary(void **s)
{
  int o, f, r, i, a, k, m;
  (void)s;
  for (o = 0; o < 2; o++)
    for (f = 0; f < 2; f++)
      for (r = 0; r < 2; r++)
        for (i = 0; i < 2; i++)
          for (a = 0; a < 2; a++)
            for (k = 0; k < 2; k++)
              for (m = 0; m < 2; m++) {
                /* Not an alias: a primary, a held ghost, a user in no
                 * session. */
                assert_int_equal(bounce_repoint_take(0, 0, o, f, r, i, a, k, m),
                                 BOUNCE_REPOINT_SKIP);
                assert_int_equal(bounce_repoint_take(0, 1, o, f, r, i, a, k, m),
                                 BOUNCE_REPOINT_SKIP);
                /* The new primary: promoted from an alias of the outgoing
                 * client (a BX P naming an alias), it follows nobody from
                 * now on. */
                assert_int_equal(bounce_repoint_take(1, 1, o, f, r, i, a, k, m),
                                 BOUNCE_REPOINT_SKIP);
              }
}

static void repoint_selection_matrix(void **s)
{
  int a, n, o, f, r, i, c, k, m;
  (void)s;
  for (a = 0; a < 2; a++)
  for (n = 0; n < 2; n++)
  for (o = 0; o < 2; o++)
  for (f = 0; f < 2; f++)
  for (r = 0; r < 2; r++)
  for (i = 0; i < 2; i++)
  for (c = 0; c < 2; c++)
  for (k = 0; k < 2; k++)
  for (m = 0; m < 2; m++) {
    enum bounce_repoint_take want = BOUNCE_REPOINT_SKIP;
    if (a && !n && c && !k && (o || (f && r && i)))
      want = m ? BOUNCE_REPOINT_OWN : BOUNCE_REPOINT_REMOTE;
    assert_int_equal(bounce_repoint_take(a, n, o, f, r, i, c, k, m), want);
  }
}

/* bounce_swap_membership(facts) */

/* A swap's membership: the face held it as the primary, in a global
 * channel the survivor is not in, with no admission mode set. */
static struct bounce_swap_facts swap_member(void)
{
  struct bounce_swap_facts f;
  memset(&f, 0, sizeof f);
  f.swap = 1;
  return f;
}

static void swap_survivor_takes_the_faces_channel(void **s)
{
  struct bounce_swap_facts f = swap_member();
  (void)s;
  /* The legacy links renumbered the face to the survivor, which they now
   * hold in the face's channel: the face's server holds the same. */
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
}

static void reconcile_demote_converts_nothing(void **s)
{
  int bits;
  (void)s;
  /* A demote that is no swap (the reconcile's) retracts the face from the
   * legacy links with a Q: nobody holds the survivor in its channels, and
   * nothing is kicked either, whatever the channel's modes. */
  for (bits = 0; bits < 1024; bits++) {
    struct bounce_swap_facts f;
    memset(&f, 0, sizeof f);
    f.face_alias = bits & 1;       f.zombie = (bits >> 1) & 1;
    f.local_channel = (bits >> 2) & 1; f.survivor_member = (bits >> 3) & 1;
    f.ssl_only = (bits >> 4) & 1;  f.survivor_plaintext = (bits >> 5) & 1;
    f.oper_only = (bits >> 6) & 1; f.survivor_oper = (bits >> 7) & 1;
    f.admin_only = (bits >> 8) & 1; f.survivor_admin = (bits >> 9) & 1;
    assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  }
  assert_int_equal(bounce_swap_membership(NULL), BOUNCE_SWAP_SKIP);
}

static void swap_skips_what_no_server_holds_as_the_sessions(void **s)
{
  struct bounce_swap_facts f;
  (void)s;
  /* An alias membership of the face (a primary promoted with alias-only
   * channels), a zombie, a local channel -- even one the survivor could
   * not join: nothing holds it as the session's, nothing is kicked. */
  f = swap_member(); f.face_alias = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  f.ssl_only = 1; f.survivor_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  f = swap_member(); f.zombie = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  f = swap_member(); f.local_channel = 1; f.oper_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
}

static void swap_keeps_the_survivors_own_membership(void **s)
{
  struct bounce_swap_facts f = swap_member();
  (void)s;
  /* The survivor in the channel already keeps the membership it has (its
   * own server admitted it). */
  f.survivor_member = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  f.ssl_only = 1; f.survivor_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
}

static void swap_kicks_from_a_tls_only_channel_a_plaintext_session(void **s)
{
  struct bounce_swap_facts f = swap_member();
  (void)s;
  /* +Z, per connection (#165): a plaintext survivor may not take the
   * membership, and a plaintext face may not keep it as its device's;
   * either way the face leaves the channel.  The session's other devices
   * are no fact: a plaintext one is kept out by the mirror. */
  f.ssl_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  f.survivor_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_KICK);
  f.survivor_plaintext = 0; f.face_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_KICK);
  f.survivor_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_KICK);
  f.ssl_only = 0;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
}

static void swap_kicks_from_an_oper_or_admin_channel_a_survivor_without_it(void **s)
{
  struct bounce_swap_facts f = swap_member();
  (void)s;
  f.oper_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_KICK);
  f.survivor_oper = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  f = swap_member(); f.admin_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_KICK);
  f.survivor_admin = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  /* An oper who is no admin is still refused +a. */
  f = swap_member(); f.admin_only = 1; f.survivor_oper = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_KICK);
}

static void a_held_swap_takes_what_it_would_kick(void **s)
{
  struct bounce_swap_facts f;
  (void)s;
  /* The survivor's side is not complete yet: the channel may lose to an
   * older one of that side, whose modes are the ones that count.  The
   * membership is taken, and judged when that side is complete
   * (bounce_untold_settle()). */
  f = swap_member(); f.held = 1; f.ssl_only = 1; f.survivor_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  f = swap_member(); f.held = 1; f.ssl_only = 1; f.face_plaintext = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  f = swap_member(); f.held = 1; f.oper_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  f = swap_member(); f.held = 1; f.admin_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_TAKE);
  /* What is skipped stays skipped. */
  f = swap_member(); f.held = 1; f.survivor_member = 1; f.oper_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  f = swap_member(); f.held = 1; f.swap = 0; f.oper_only = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
  f = swap_member(); f.held = 1; f.face_alias = 1;
  assert_int_equal(bounce_swap_membership(&f), BOUNCE_SWAP_SKIP);
}

/* bounce_untold_settle(facts) */

static void an_untold_membership_waits_while_its_side_is_held(void **s)
{
  int bits;
  (void)s;
  for (bits = 0; bits < 16; bits++) {
    struct bounce_untold_facts f;
    memset(&f, 0, sizeof f);
    f.held = 1;
    f.judged = bits & 1;          f.refused = (bits >> 1) & 1;
    f.swap_refused = (bits >> 2) & 1; f.device_here = (bits >> 3) & 1;
    assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_WAIT);
  }
  assert_int_equal(bounce_untold_settle(NULL), BOUNCE_UNTOLD_WAIT);
}

static void an_untold_membership_judged_at_a_lost_timestamp_follows_the_winner(void **s)
{
  struct bounce_untold_facts f;
  (void)s;
  /* The winning modes decide; the swap's rule on the channel as it is now
   * is not asked again. */
  memset(&f, 0, sizeof f);
  f.judged = 1; f.device_here = 1; f.swap_refused = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_SAY);
  f.refused = 1; f.swap_refused = 0;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
}

static void an_untold_membership_not_judged_follows_the_swap_rule(void **s)
{
  struct bounce_untold_facts f;
  (void)s;
  /* No lost timestamp: our channel stands, and the swap's own rule
   * judges, now that the survivor's side is complete. */
  memset(&f, 0, sizeof f);
  f.device_here = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_SAY);
  f.swap_refused = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
  /* A refusal recorded without a judgment is no judgment. */
  f.swap_refused = 0; f.refused = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_SAY);
}

static void an_untold_membership_no_device_follows_into_is_dropped(void **s)
{
  struct bounce_untold_facts f;
  (void)s;
  /* Nothing here can say it to the client's own server: the client
   * leaves the channel, allowed in or not. */
  memset(&f, 0, sizeof f);
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
  f.judged = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
}

static void an_untold_membership_its_own_server_named_is_never_kicked(void **s)
{
  int bits;
  (void)s;
  /* The client's own server named it in a BURST it did not lose: the
   * client is in the channel over there, by that server's word.  A KICK
   * here would leave it in the channel on its own side alone.  What is
   * left to say is the status earned here, alone: never a JOIN, which
   * that server already holds -- or has just taken back by its own Net
   * Rider KICK, which a JOIN from here would undo with no admission
   * check. */
  for (bits = 0; bits < 8; bits++) {
    struct bounce_untold_facts f;
    memset(&f, 0, sizeof f);
    f.named = 1;
    f.refused = bits & 1; f.swap_refused = (bits >> 1) & 1;
    f.judged = (bits >> 2) & 1;
    f.device_here = 1;
    assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_STATUS);
    f.device_here = 0;
    assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_STATUS);
    /* ... it waits while our burst to that server is held back ... */
    f.gated = 1;
    assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_WAIT);
    /* ... and for its side. */
    f.gated = 0; f.held = 1;
    assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_WAIT);
  }
}

static void an_untold_membership_is_kicked_while_our_burst_is_held_back(void **s)
{
  struct bounce_untold_facts f;
  (void)s;
  /* The client's side is complete: the judgment is made now (the swap-
   * time judgment moved to this moment).  A KICK goes away from the
   * client's own server and needs nothing from it; only what is said to
   * that server waits for our burst to it. */
  memset(&f, 0, sizeof f);
  f.gated = 1;
  f.judged = 1; f.refused = 1; f.device_here = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
  f.judged = 0; f.refused = 0; f.swap_refused = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
  f.swap_refused = 0; f.device_here = 0;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_KICK);
  /* Allowed in, with a device to say it: waits. */
  f.device_here = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_WAIT);
  f.judged = 1;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_WAIT);
  f.gated = 0;
  assert_int_equal(bounce_untold_settle(&f), BOUNCE_UNTOLD_SAY);
}

static void swap_membership_matrix(void **s)
{
  int bits;
  (void)s;
  for (bits = 0; bits < 4096; bits++) {
    struct bounce_swap_facts f;
    enum bounce_swap_member want;
    int refused;
    memset(&f, 0, sizeof f);
    f.swap = bits & 1;             f.face_alias = (bits >> 1) & 1;
    f.zombie = (bits >> 2) & 1;    f.local_channel = (bits >> 3) & 1;
    f.survivor_member = (bits >> 4) & 1;
    f.ssl_only = (bits >> 5) & 1;  f.survivor_plaintext = (bits >> 6) & 1;
    f.oper_only = (bits >> 7) & 1; f.survivor_oper = (bits >> 8) & 1;
    f.admin_only = (bits >> 9) & 1; f.survivor_admin = (bits >> 10) & 1;
    f.face_plaintext = (bits >> 11) & 1;
    refused = (f.ssl_only && (f.survivor_plaintext || f.face_plaintext))
              || (f.oper_only && !f.survivor_oper)
              || (f.admin_only && !f.survivor_admin);
    if (!f.swap || f.face_alias || f.zombie || f.local_channel || f.survivor_member)
      want = BOUNCE_SWAP_SKIP;
    else
      want = refused ? BOUNCE_SWAP_KICK : BOUNCE_SWAP_TAKE;
    assert_int_equal(bounce_swap_membership(&f), want);
  }
}

#undef RT

/* ---------------------------------------------------------------- */
/* W3 12c-2b: the chooser, the hold-on planner, the tail's cancel     */
/* rules, and the parity of registration and +b                       */
/* ---------------------------------------------------------------- */

/* A live session whose primary is ours, with room. */
static struct bounce_choose_row live_ours(void)
{
  struct bounce_choose_row r;
  memset(&r, 0, sizeof r);
  r.kc = BKJ_JOIN;
  r.primary = r.primary_ours = r.primary_server = 1;
  r.ghost_numeric = r.local_holder = 1;
  return r;
}

/* A live session whose primary is on another server, with room. */
static struct bounce_choose_row live_remote(void)
{
  struct bounce_choose_row r;
  memset(&r, 0, sizeof r);
  r.kc = BKJ_JOIN;
  r.primary = r.primary_server = r.ghost_numeric = 1;
  return r;
}

/* A session held by our own ghost. */
static struct bounce_choose_row held_ours(long t)
{
  struct bounce_choose_row r = live_ours();
  r.held = 1;
  r.disconnect_time = t;
  return r;
}

/* A session held on another server, its primary found, with room. */
static struct bounce_choose_row held_remote(long t)
{
  struct bounce_choose_row r = live_remote();
  r.held = 1;
  r.disconnect_time = t;
  return r;
}

/* A held replica nothing reachable holds. */
static struct bounce_choose_row held_garbage(long t)
{
  struct bounce_choose_row r;
  memset(&r, 0, sizeof r);
  r.kc = BKJ_JOIN;
  r.held = 1;
  r.disconnect_time = t;
  return r;
}

static void choose_no_session_is_none(void **s)
{
  struct bounce_choice c;
  (void)s;
  bounce_choose(NULL, 0, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_NONE);
  assert_int_equal(c.index, -1);
  assert_int_equal(c.end_stale, 0);
  assert_int_equal(c.discard, 0);
}

static void choose_another_keycloak_user_in_use_refuses(void **s)
{
  struct bounce_choose_row r[3];
  struct bounce_choice c;
  (void)s;
  /* The previous user's leftover first, then a session of another id in
   * use, then one the login could join: the refusal wins, and the
   * leftover before it is still ended (a registration ends it). */
  r[0] = held_ours(5);
  r[0].kc = BKJ_END_STALE;
  r[1] = live_remote();
  r[1].kc = BKJ_REFUSE;
  r[2] = live_ours();
  bounce_choose(r, 3, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_KC_REFUSE);
  assert_int_equal(c.index, 1);
  assert_int_equal(c.end_stale, 1UL << 0);
}

static void choose_ends_the_leftover_then_reads_the_rest(void **s)
{
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = held_ours(9);
  r[0].kc = BKJ_END_STALE;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_NONE);
  assert_int_equal(c.end_stale, 1UL << 0);
  /* With a session of the login's own id after it, that one is joined. */
  r[1] = live_ours();
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ACTIVE_ALIAS);
  assert_int_equal(c.index, 1);
  assert_int_equal(c.end_stale, 1UL << 0);
}

static void choose_our_held_ghost(void **s)
{
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  /* Another server's held session first, ours second: ours is taken. */
  r[0] = held_remote(10);
  r[1] = held_ours(5);
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_LOCAL);
  assert_int_equal(c.index, 1);
}

static void choose_best_held_keeps_its_order(void **s)
{
  struct bounce_choose_row r[2];
  (void)s;
  /* bounce_find_best_held()'s order, which the registration has always
   * used: ours first in the list, a later remote one that dropped more
   * recently replaces it. */
  r[0] = held_ours(5);
  r[1] = held_remote(10);
  assert_int_equal(bounce_choose_best_held(r, 2, 0), 1);
  r[1].disconnect_time = 4;
  assert_int_equal(bounce_choose_best_held(r, 2, 0), 0);
  /* Skipped rows and live rows are no candidates. */
  assert_int_equal(bounce_choose_best_held(r, 2, 1UL << 0), 1);
  r[1].held = 0;
  assert_int_equal(bounce_choose_best_held(r, 2, 1UL << 0), -1);
  assert_int_equal(bounce_choose_best_held(r, 0, 0), -1);
}

static void choose_held_on_another_server(void **s)
{
  struct bounce_choose_row r[1];
  struct bounce_choice c;
  (void)s;
  r[0] = held_remote(3);
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_REMOTE);
  assert_int_equal(c.index, 0);
  /* A plaintext login under REQUIRE_TLS is kept out here too (#308). */
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
}

static void choose_require_tls_refuses_every_attach(void **s)
{
  /* BOUNCER_REQUIRE_TLS keeps a plaintext login out wherever it would go
   * into a session (#308): a session held here (the revive) or on
   * another server, a live one whose primary is here or on another
   * server, and a live one with no primary (the reclaim).  The index is
   * the session it is kept out of.  The attach is refused, the login is
   * not: it registers beside that session (BESIDE), as a login services
   * make later does. */
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = held_ours(5);
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  r[0] = held_remote(5);
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
  r[0] = live_remote();
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  r[0] = live_ours();
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  r[0] = live_remote();
  r[0].primary = r[0].primary_server = 0;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
  /* The best held session is the one it is beside, ours before a live
   * one. */
  r[0] = live_ours();
  r[1] = held_ours(4);
  bounce_choose(r, 2, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 1);

  /* No session: no create for a plaintext login either.  It registers
   * in no session, as an ordinary client, so no session of its own
   * refuses it later (#308); a TLS login makes one. */
  bounce_choose(r, 0, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_NONE);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_PLAIN);
  bounce_choose(r, 0, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_NONE);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_CREATE);

  /* A session with no room for another device is no exception: the
   * plaintext login takes no slot, so it is beside that one as beside
   * any other, where a TLS login is refused for want of room -- its
   * primary on another server or on this one. */
  r[0] = live_remote();
  r[0].full = r[0].devices = 1;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FULL);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_REJECT_DUPLICATE);
  r[0] = live_ours();
  r[0].full = r[0].devices = 1;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  assert_int_equal(c.index, 0);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FULL);

  /* What is not an attach keeps its answer: another identity's primary,
   * a primary on its way. */
  r[0] = held_remote(3);
  r[0].primary_other = 1;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);
  r[0] = live_remote();
  r[0].primary = r[0].primary_server = 0;
  r[0].announced = 1;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_WAIT);
  /* A held session passed over for want of room is not refused for TLS:
   * the live-session check decides, as for a TLS login. */
  r[0] = held_remote(3);
  r[0].full = r[0].devices = 1;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_UNREACHABLE);
  assert_true(c.held_full);

  /* A TLS login is unchanged everywhere. */
  r[0] = held_ours(5);
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_LOCAL);
  r[0] = held_remote(5);
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_REMOTE);
  r[0] = live_remote();
  r[0].primary = r[0].primary_server = 0;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ORPHAN);
}

static void choose_passes_over_a_full_held_session(void **s)
{
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = held_remote(3);
  r[0].full = r[0].devices = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_UNREACHABLE);
  assert_int_equal(c.index, -1);
  assert_true(c.held_full);
  /* The first session left is what the live-session check reads: held,
   * so nothing is found even with a live session after it. */
  r[1] = live_ours();
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_UNREACHABLE);
  /* A held session whose primary cannot be found is passed over too, and
   * not for want of room. */
  r[0] = held_remote(3);
  r[0].primary = r[0].primary_server = 0;
  r[0].devices = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_UNREACHABLE);
  assert_false(c.held_full);
}

static void choose_drops_garbage_and_looks_again(void **s)
{
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = held_garbage(10);
  r[1] = held_remote(5);
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_REMOTE);
  assert_int_equal(c.index, 1);
  assert_int_equal(c.discard, 1UL << 0);
  /* Garbage alone: nothing is left, so the account has no session. */
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_NONE);
  assert_int_equal(c.discard, 1UL << 0);
  /* Not garbage: a holder here, a ghost numeric, or devices. */
  r[0].local_holder = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_UNREACHABLE);
  assert_int_equal(c.discard, 0);
}

static void choose_live_sessions(void **s)
{
  struct bounce_choose_row r[1];
  struct bounce_choice c;
  (void)s;
  r[0] = live_remote();
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ACTIVE_REMOTE);
  r[0] = live_ours();
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ACTIVE_ALIAS);
  assert_int_equal(c.index, 0);
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  r[0].full = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FULL);
  /* The TLS rule is read before the room: a plaintext login takes no
   * device slot, so a full session keeps it out for TLS, not for room. */
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  /* A remote primary with no room is no remote attach: full -- for a
   * TLS login; a plaintext one is kept out for TLS there too. */
  r[0] = live_remote();
  r[0].full = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FULL);
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_TLS);
  /* No primary found at all. */
  r[0] = live_remote();
  r[0].primary = r[0].primary_server = 0;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ORPHAN);
  assert_int_equal(c.index, 0);
}

static void choose_waits_for_an_announced_primary(void **s)
{
  /* A live record a peer's BS C made a moment ago, with no BS A yet: its
   * primary is on its way (fix round 3, I-1).  Never an orphan to reclaim:
   * wait. */
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = live_remote();
  r[0].primary = r[0].primary_server = 0;
  r[0].announced = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_WAIT);
  assert_int_equal(c.index, 0);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_DEFER);
  /* Not announced (or no longer): an orphan, as before. */
  r[0].announced = 0;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ORPHAN);
  /* Once BS A names the primary the mark no longer matters. */
  r[0] = live_remote();
  r[0].announced = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ACTIVE_REMOTE);
  /* Our own held ghost still goes first. */
  r[0] = live_remote();
  r[0].primary = r[0].primary_server = 0;
  r[0].announced = 1;
  r[1] = held_ours(4);
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_LOCAL);
  assert_int_equal(c.index, 1);
  assert_int_equal(c.active_kind, BOUNCE_CHOOSE_WAIT);
}

static void choose_waits_for_a_crossed_promote(void **s)
{
  /* A live record whose primary is kept here for a promote that crossed
   * its device's exit (HOLD_OLD): that primary's own server let it go, and
   * the holder decides who takes over.  A login now never becomes an alias
   * of it: it waits, as for an announced record (W3 final fix wave, M-2). */
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = live_remote();
  r[0].crossed = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_WAIT);
  assert_int_equal(c.index, 0);
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_DEFER);
  /* Whatever room or TLS the row reads. */
  r[0].full = 1;
  bounce_choose(r, 1, 1, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_WAIT);
  /* A kept primary of another identity is refused at once, as before:
   * never joined either way (W3-T12c-2b-f1b). */
  r[0] = live_ours();
  r[0].crossed = 1;
  r[0].primary_other = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);
  /* Once the holder decided (the note is gone): the live rules again. */
  r[0] = live_remote();
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ACTIVE_REMOTE);
  /* Our own held ghost still goes first; the live verdict is the wait. */
  r[0] = live_remote();
  r[0].crossed = 1;
  r[1] = held_ours(4);
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_LOCAL);
  assert_int_equal(c.active_kind, BOUNCE_CHOOSE_WAIT);
  /* A hold-on in that moment is a passing state too. */
  {
    struct bounce_hold_on_facts f;
    memset(&f, 0, sizeof f);
    r[0] = live_remote();
    r[0].crossed = 1;
    bounce_choose(r, 1, 0, &f.choice);
    f.primary_user = f.primary_home_aware = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
  }
}

static void choose_keeps_the_live_verdict_for_a_failed_revive(void **s)
{
  struct bounce_choose_row r[2];
  struct bounce_choice c;
  (void)s;
  r[0] = live_ours();
  r[1] = held_ours(4);
  bounce_choose(r, 2, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_HELD_LOCAL);
  assert_int_equal(c.index, 1);
  assert_int_equal(c.active_kind, BOUNCE_CHOOSE_ACTIVE_ALIAS);
  assert_int_equal(c.active_index, 0);
}

static struct bounce_hold_on_facts join_facts(enum bounce_choose_kind kind)
{
  struct bounce_hold_on_facts f;
  memset(&f, 0, sizeof f);
  f.choice.kind = kind;
  f.choice.index = 0;
  f.choice.active_index = -1;
  f.primary_user = f.primary_home_aware = 1;
  return f;
}

static void plan_waits_for_an_announced_primary(void **s)
{
  /* A hold-on in that moment is a passing state: DEFER (TRY_AGAIN). */
  struct bounce_hold_on_facts f = join_facts(BOUNCE_CHOOSE_WAIT);
  (void)s;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
  f.primary_user = f.primary_home_aware = 0;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
}

static void plan_member_is_noop(void **s)
{
  struct bounce_hold_on_facts f = join_facts(BOUNCE_CHOOSE_KC_REFUSE);
  (void)s;
  f.member = 1;
  f.burst = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_NOOP);
}

static void plan_waits_out_a_burst(void **s)
{
  struct bounce_hold_on_facts f = join_facts(BOUNCE_CHOOSE_ACTIVE_ALIAS);
  (void)s;
  f.burst = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
  f = join_facts(BOUNCE_CHOOSE_NONE);
  f.burst = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
  assert_int_equal(bounce_hold_on_plan(NULL), BOUNCE_HOLD_DEFER);
}

static void plan_follows_the_chooser(void **s)
{
  struct bounce_hold_on_facts f;
  (void)s;
  f = join_facts(BOUNCE_CHOOSE_KC_REFUSE);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
  f = join_facts(BOUNCE_CHOOSE_NONE);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_CREATE);
  f = join_facts(BOUNCE_CHOOSE_FULL);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_FULL);
  f = join_facts(BOUNCE_CHOOSE_TLS);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_TLS);
  /* A plaintext client under REQUIRE_TLS makes no session either (#308). */
  f = join_facts(BOUNCE_CHOOSE_NONE);
  f.tls_refused = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_TLS);
  /* Persistent states: not "try again" (fix round 1, item 4). */
  f = join_facts(BOUNCE_CHOOSE_ORPHAN);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_UNREACHABLE);
  f = join_facts(BOUNCE_CHOOSE_UNREACHABLE);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_UNREACHABLE);
  f.choice.held_full = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_FULL);
  f = join_facts(BOUNCE_CHOOSE_HELD_LOCAL);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_JOIN_PROMOTE);
  f = join_facts(BOUNCE_CHOOSE_HELD_REMOTE);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_JOIN);
  f = join_facts(BOUNCE_CHOOSE_ACTIVE_REMOTE);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_JOIN);
  f = join_facts(BOUNCE_CHOOSE_ACTIVE_ALIAS);
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_JOIN);
}

static void hold_on_never_ends_another_keycloak_users_session(void **s)
{
  /* Ruling W3-T12c-2b-a: an answer that would end the previous Keycloak
   * user's leftover first is a Keycloak refusal for a hold turned on
   * after registration, whatever the chooser found after it. */
  static const enum bounce_choose_kind kinds[] = {
    BOUNCE_CHOOSE_NONE, BOUNCE_CHOOSE_HELD_LOCAL, BOUNCE_CHOOSE_HELD_REMOTE,
    BOUNCE_CHOOSE_ACTIVE_REMOTE, BOUNCE_CHOOSE_ACTIVE_ALIAS,
    BOUNCE_CHOOSE_ORPHAN, BOUNCE_CHOOSE_FULL, BOUNCE_CHOOSE_TLS,
    BOUNCE_CHOOSE_UNREACHABLE, BOUNCE_CHOOSE_FOREIGN
  };
  struct bounce_choose_row r[2];
  struct bounce_hold_on_facts f;
  unsigned int i;
  (void)s;
  for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
    f = join_facts(kinds[i]);
    f.choice.end_stale = 1UL << 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
  }
  /* And the reading a hold-on makes (no session may end: kc_join's
   * session_unused 0) gives the chooser no leftover to end -- another
   * user's held session with nothing connected is a refusal there. */
  r[0] = held_ours(5);
  r[0].kc = BKJ_REFUSE;     /* bounce_kc_join(other id, login id, 0) */
  r[1] = live_ours();
  memset(&f, 0, sizeof f);
  bounce_choose(r, 2, 0, &f.choice);
  assert_int_equal(f.choice.kind, BOUNCE_CHOOSE_KC_REFUSE);
  assert_int_equal(f.choice.end_stale, 0);
  f.primary_user = f.primary_home_aware = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
}

static void plan_checks_the_primary_it_joins(void **s)
{
  static const enum bounce_choose_kind joins[] = {
    BOUNCE_CHOOSE_HELD_LOCAL, BOUNCE_CHOOSE_HELD_REMOTE,
    BOUNCE_CHOOSE_ACTIVE_REMOTE, BOUNCE_CHOOSE_ACTIVE_ALIAS
  };
  unsigned int i;
  (void)s;
  for (i = 0; i < sizeof joins / sizeof joins[0]; i++) {
    struct bounce_hold_on_facts f = join_facts(joins[i]);
    /* A primary that is no user (an alias in the slot), or homed on a
     * legacy server: the session cannot be joined from here. */
    f.primary_user = 0;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_UNREACHABLE);
    /* A dying one: transient. */
    f = join_facts(joins[i]);
    f.primary_dying = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
    f = join_facts(joins[i]);
    f.primary_home_aware = 0;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_UNREACHABLE);
    f = join_facts(joins[i]);
    f.full = 1;
    f.tls_refused = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_FULL);
    f = join_facts(joins[i]);
    f.tls_refused = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_TLS);
  }
}

static void plan_classes_and_names(void **s)
{
  enum bounce_hold_on_plan p;
  (void)s;
  for (p = BOUNCE_HOLD_NOOP; p <= BOUNCE_HOLD_REFUSE_UNREACHABLE; p++) {
    int refused = p == BOUNCE_HOLD_REFUSE_KC || p == BOUNCE_HOLD_REFUSE_FULL
                  || p == BOUNCE_HOLD_REFUSE_TLS || p == BOUNCE_HOLD_DEFER
                  || p == BOUNCE_HOLD_REFUSE_UNREACHABLE;
    int acts = p == BOUNCE_HOLD_JOIN || p == BOUNCE_HOLD_JOIN_PROMOTE
               || p == BOUNCE_HOLD_CREATE;
    enum bounce_hold_on_plan q;
    assert_int_equal(bounce_hold_on_refused(p), refused);
    assert_int_equal(bounce_hold_on_acts(p), acts);
    assert_non_null(bounce_hold_on_plan_name(p));
    assert_string_not_equal(bounce_hold_on_plan_name(p), "?");
    for (q = BOUNCE_HOLD_NOOP; q < p; q++)
      assert_string_not_equal(bounce_hold_on_plan_name(p),
                              bounce_hold_on_plan_name(q));
  }
}

static void tail_final_letter_wins(void **s)
{
  enum bounce_hold_tail t;
  (void)s;
  /* +b with work, then -b with a session to end (none here: the +b's
   * session is not made yet) -> nothing; with one -> the end. */
  t = bounce_hold_tail_step(BOUNCE_HOLD_TAIL_NONE, 1, 1, 0);
  assert_int_equal(t, BOUNCE_HOLD_TAIL_ON);
  assert_int_equal(bounce_hold_tail_step(t, 0, 0, 0), BOUNCE_HOLD_TAIL_NONE);
  assert_int_equal(bounce_hold_tail_step(t, 0, 1, 0), BOUNCE_HOLD_TAIL_END);
  /* -b with a session, then +b: the end is cancelled; the +b runs its
   * work, or nothing (a member's +b). */
  t = bounce_hold_tail_step(BOUNCE_HOLD_TAIL_NONE, 0, 1, 0);
  assert_int_equal(t, BOUNCE_HOLD_TAIL_END);
  assert_int_equal(bounce_hold_tail_step(t, 1, 0, 0), BOUNCE_HOLD_TAIL_NONE);
  assert_int_equal(bounce_hold_tail_step(t, 1, 1, 0), BOUNCE_HOLD_TAIL_ON);
  /* A refused +b is not set: it cancels nothing. */
  assert_int_equal(bounce_hold_tail_step(t, 1, 0, 1), BOUNCE_HOLD_TAIL_END);
  assert_int_equal(bounce_hold_tail_step(BOUNCE_HOLD_TAIL_ON, 1, 0, 1),
                   BOUNCE_HOLD_TAIL_ON);
  /* +b+b is one +b. */
  t = bounce_hold_tail_step(BOUNCE_HOLD_TAIL_NONE, 1, 1, 0);
  assert_int_equal(bounce_hold_tail_step(t, 1, 1, 0), BOUNCE_HOLD_TAIL_ON);
  /* -b alone with nothing to end. */
  assert_int_equal(bounce_hold_tail_step(BOUNCE_HOLD_TAIL_NONE, 0, 0, 0),
                   BOUNCE_HOLD_TAIL_NONE);
}

static void device_tells_the_holder_when_plus_b_stands(void **s)
{
  (void)s;
  /* bounce_hold_on_tells(asker_device, target_ours, target_user, stands) */
  assert_true(bounce_hold_on_tells(1, 0, 1, 1));
  assert_false(bounce_hold_on_tells(1, 0, 1, 0));   /* +b-b: the -b stands */
  assert_false(bounce_hold_on_tells(0, 0, 1, 1));   /* not a device's */
  assert_false(bounce_hold_on_tells(1, 1, 1, 1));   /* the primary is ours */
  assert_false(bounce_hold_on_tells(1, 0, 0, 1));   /* not a user yet */
}

static void choose_never_joins_a_primary_of_another_identity(void **s)
{
  /* W3-T12c-2b-f1b: the primary of the session the login would go into
   * is not the session's identity (another account: an OAUTHBEARER
   * re-auth under the session; or another Keycloak id than the login's).
   * Whatever the row's state, the answer is FOREIGN on that row. */
  struct bounce_choose_row r[1];
  struct bounce_choice c;
  struct bounce_choose_row (*mk[])(void) = { live_ours, live_remote };
  unsigned int i;
  (void)s;
  for (i = 0; i < 2; i++) {
    r[0] = mk[i]();
    r[0].primary_other = 1;
    bounce_choose(r, 1, 0, &c);
    assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);
    assert_int_equal(c.index, 0);
    r[0].full = r[0].devices = 1;          /* not FULL either */
    bounce_choose(r, 1, 1, &c);
    assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);
  }
  r[0] = held_ours(4);
  r[0].primary_other = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);   /* never a revive */
  r[0] = held_remote(4);
  r[0].primary_other = 1;
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);
  r[0].full = r[0].devices = 1;                      /* passed over: still */
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_FOREIGN);
  /* The same identity: as before. */
  r[0] = live_ours();
  bounce_choose(r, 1, 0, &c);
  assert_int_equal(c.kind, BOUNCE_CHOOSE_ACTIVE_ALIAS);
}

static void plan_refuses_a_primary_of_another_identity(void **s)
{
  struct bounce_hold_on_facts f = join_facts(BOUNCE_CHOOSE_FOREIGN);
  (void)s;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
  /* An alias in the slot is no user: it cannot be joined from here. */
  f.primary_user = 0;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_UNREACHABLE);
  /* A member is still a member; a burst still defers. */
  f = join_facts(BOUNCE_CHOOSE_FOREIGN);
  f.member = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_NOOP);
  f = join_facts(BOUNCE_CHOOSE_FOREIGN);
  f.burst = 1;
  assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_DEFER);
}

static void plan_refuses_a_member_of_another_identitys_session(void **s)
{
  /* A client the record holds as a session's primary or device by itself,
   * of another account than its own now (fix round 2, N4: an OAUTHBEARER
   * re-auth): never a joiner, whatever the chooser read for its new
   * account -- refused as another identity's, mid-burst too (the refusal
   * is not a passing state). */
  static const enum bounce_choose_kind kinds[] = {
    BOUNCE_CHOOSE_NONE, BOUNCE_CHOOSE_KC_REFUSE, BOUNCE_CHOOSE_HELD_LOCAL,
    BOUNCE_CHOOSE_HELD_REMOTE, BOUNCE_CHOOSE_ACTIVE_REMOTE,
    BOUNCE_CHOOSE_ACTIVE_ALIAS, BOUNCE_CHOOSE_ORPHAN, BOUNCE_CHOOSE_FULL,
    BOUNCE_CHOOSE_TLS, BOUNCE_CHOOSE_UNREACHABLE, BOUNCE_CHOOSE_FOREIGN
  };
  size_t i;
  (void)s;
  for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
    struct bounce_hold_on_facts f = join_facts(kinds[i]);
    f.foreign_member = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
    f.burst = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
    f.burst = 0;
    f.primary_dying = 1;
    f.full = f.tls_refused = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_REFUSE_KC);
  }
  /* A member of its own account's session is still a member. */
  {
    struct bounce_hold_on_facts f = join_facts(BOUNCE_CHOOSE_NONE);
    f.member = 1;
    assert_int_equal(bounce_hold_on_plan(&f), BOUNCE_HOLD_NOOP);
  }
}

static void registration_routes(void **s)
{
  struct bounce_choice c;
  (void)s;
  memset(&c, 0, sizeof c);
  c.kind = BOUNCE_CHOOSE_NONE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_CREATE);
  c.kind = BOUNCE_CHOOSE_KC_REFUSE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_REJECT_KC);
  c.kind = BOUNCE_CHOOSE_HELD_LOCAL;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_REVIVE);
  c.kind = BOUNCE_CHOOSE_HELD_REMOTE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_ALIAS_REMOTE);
  c.kind = BOUNCE_CHOOSE_ACTIVE_REMOTE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_ALIAS_REMOTE);
  c.kind = BOUNCE_CHOOSE_ACTIVE_ALIAS;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_ALIAS_LOCAL);
  c.kind = BOUNCE_CHOOSE_ORPHAN;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_RECLAIM);
  c.kind = BOUNCE_CHOOSE_FULL;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_REJECT_DUPLICATE);
  c.kind = BOUNCE_CHOOSE_TLS;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  c.kind = BOUNCE_CHOOSE_UNREACHABLE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_PLAIN);
  /* Never an alias of (or a revive into) another identity (W3-T12c-2b-f1b). */
  c.kind = BOUNCE_CHOOSE_FOREIGN;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_PLAIN);
  assert_int_equal(bounce_resume_route(NULL), BOUNCE_ROUTE_PLAIN);

  /* A plaintext login under BOUNCER_REQUIRE_TLS that registers on its own
   * while its account has a session is beside that session whatever else
   * stood in the way -- a session it would have gone into, one passed
   * over, one of another identity -- so it is told once, the same way.
   * In no session with nothing to be beside: only when the account has
   * none. */
  c.tls_refused = 1;
  c.kind = BOUNCE_CHOOSE_UNREACHABLE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  c.kind = BOUNCE_CHOOSE_FOREIGN;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  c.kind = BOUNCE_CHOOSE_TLS;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_BESIDE);
  c.kind = BOUNCE_CHOOSE_NONE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_PLAIN);
  c.kind = BOUNCE_CHOOSE_KC_REFUSE;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_REJECT_KC);
  c.kind = BOUNCE_CHOOSE_WAIT;
  assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_DEFER);
}

/* One row out of a small grid: every state a session of the account can
 * be in, as the chooser reads it. */
static struct bounce_choose_row grid_row(unsigned int v)
{
  struct bounce_choose_row r;
  memset(&r, 0, sizeof r);
  switch (v % 3) {
  case 0: r.kc = BKJ_JOIN; break;
  case 1: r.kc = BKJ_END_STALE; break;
  default: r.kc = BKJ_REFUSE; break;
  }
  v /= 3;
  r.held = v & 1;
  r.primary = (v >> 1) & 1;
  r.primary_ours = r.primary && ((v >> 2) & 1);
  r.primary_server = r.primary && !((v >> 3) & 1);
  r.ghost_numeric = (v >> 4) & 1;
  r.local_holder = r.primary_ours || ((v >> 5) & 1);
  r.devices = (v >> 6) & 1;
  r.full = r.devices && ((v >> 7) & 1);
  r.primary_other = r.primary && ((v >> 8) & 1);
  r.announced = (v >> 9) & 1;
  r.crossed = (v >> 10) & 1;
  r.disconnect_time = (long)((v >> 1) % 5);
  return r;
}

/* A revive that fails goes on by the live-session check's answer, which
 * the chooser worked out beside the held one: the fallback route reads
 * that answer, by the same rule, and is never a revive again. */
static void a_failed_revive_goes_on_by_the_live_session_answer(void **s)
{
  static const struct {
    enum bounce_choose_kind live;
    enum bounce_resume_route route;
  } rows[] = {
    { BOUNCE_CHOOSE_NONE,          BOUNCE_ROUTE_CREATE },
    { BOUNCE_CHOOSE_ACTIVE_REMOTE, BOUNCE_ROUTE_ALIAS_REMOTE },
    { BOUNCE_CHOOSE_ACTIVE_ALIAS,  BOUNCE_ROUTE_ALIAS_LOCAL },
    { BOUNCE_CHOOSE_ORPHAN,        BOUNCE_ROUTE_RECLAIM },
    { BOUNCE_CHOOSE_FULL,          BOUNCE_ROUTE_REJECT_DUPLICATE },
    { BOUNCE_CHOOSE_WAIT,          BOUNCE_ROUTE_DEFER },
    { BOUNCE_CHOOSE_UNREACHABLE,   BOUNCE_ROUTE_PLAIN },
    { BOUNCE_CHOOSE_FOREIGN,       BOUNCE_ROUTE_PLAIN },
  };
  struct bounce_choice c;
  unsigned int i;
  (void)s;
  for (i = 0; i < sizeof rows / sizeof rows[0]; i++) {
    memset(&c, 0, sizeof c);
    c.kind = BOUNCE_CHOOSE_HELD_LOCAL;
    c.active_kind = rows[i].live;
    assert_int_equal(bounce_resume_route(&c), BOUNCE_ROUTE_REVIVE);
    assert_int_equal(bounce_resume_route_fallback(&c), rows[i].route);
  }
  assert_int_equal(bounce_resume_route_fallback(NULL), BOUNCE_ROUTE_PLAIN);

  /* Over the grid: the chooser never leaves a held answer, nor a
   * Keycloak refusal, as the live-session answer -- so the fallback is
   * never a revive, and never a refusal the first route did not give. */
  {
    unsigned int a, b, tls, grid = 3 * 2048;
    for (a = 0; a < grid; a++)
      for (b = 0; b < grid; b += 7)
        for (tls = 0; tls < 2; tls++) {
          struct bounce_choose_row r[2];
          enum bounce_resume_route fb;
          r[0] = grid_row(a);
          r[1] = grid_row(b);
          bounce_choose(r, 2, (int)tls, &c);
          fb = bounce_resume_route_fallback(&c);
          assert_true(fb != BOUNCE_ROUTE_REVIVE);
          assert_true(fb != BOUNCE_ROUTE_REJECT_KC);
        }
  }
}

static void registration_and_hold_on_agree(void **s)
{
  /* Every pair of sessions from the grid, both TLS answers: wherever the
   * registration would attach a login, +b joins the same session (or
   * refuses it for the TLS rule it reads more widely, or for room the
   * revive does not need); the registration's refusal of another
   * Keycloak user's session is +b's; a create is a create, and a
   * plaintext login under REQUIRE_TLS makes none on either path; and +b never
   * makes a second session where the registration would not. */
  unsigned int a, b, tls;
  unsigned int grid = 3 * 2048;
  (void)s;
  for (a = 0; a < grid; a++)
    for (b = 0; b < grid; b += 7)
      for (tls = 0; tls < 2; tls++) {
        struct bounce_choose_row r[2];
        struct bounce_hold_on_facts f;
        enum bounce_resume_route route;
        enum bounce_hold_on_plan plan;

        r[0] = grid_row(a);
        r[1] = grid_row(b);
        memset(&f, 0, sizeof f);
        bounce_choose(r, 2, (int)tls, &f.choice);
        route = bounce_resume_route(&f.choice);
        f.primary_user = f.primary_home_aware = 1;
        f.tls_refused = (int)tls;
        f.full = f.choice.index >= 0 && r[f.choice.index].full;
        plan = bounce_hold_on_plan(&f);
        switch (route) {
        case BOUNCE_ROUTE_REVIVE:
          assert_true(plan == BOUNCE_HOLD_JOIN_PROMOTE
                      || plan == BOUNCE_HOLD_REFUSE_FULL
                      || plan == BOUNCE_HOLD_REFUSE_TLS
                      || (f.choice.end_stale && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        case BOUNCE_ROUTE_ALIAS_REMOTE:
          assert_true(plan == BOUNCE_HOLD_JOIN || plan == BOUNCE_HOLD_REFUSE_TLS
                      || (f.choice.end_stale && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        case BOUNCE_ROUTE_ALIAS_LOCAL:
          assert_true(plan == BOUNCE_HOLD_JOIN
                      || (f.choice.end_stale && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        case BOUNCE_ROUTE_REJECT_KC:
          assert_int_equal(plan, BOUNCE_HOLD_REFUSE_KC);
          break;
        case BOUNCE_ROUTE_CREATE:
          /* A registration ends the previous Keycloak user's leftover and
           * makes a session; a hold-on refuses (W3-T12c-2b-a). */
          if (f.choice.end_stale)
            assert_int_equal(plan, BOUNCE_HOLD_REFUSE_KC);
          else
            assert_int_equal(plan, BOUNCE_HOLD_CREATE);
          break;
        case BOUNCE_ROUTE_REJECT_DUPLICATE:
          assert_true(plan == BOUNCE_HOLD_REFUSE_FULL
                      || (f.choice.end_stale && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        case BOUNCE_ROUTE_BESIDE:
          /* Beside the session at registration; its own request to hold
           * a session is still refused: for TLS where a TLS login would
           * go into the session (or be refused for room), and where no
           * login can go into the sessions left, for what stands in the
           * way there (as a TLS client's hold-on is). */
          assert_true(tls);
          if (f.choice.kind == BOUNCE_CHOOSE_TLS)
            assert_true(plan == BOUNCE_HOLD_REFUSE_TLS
                        || (f.choice.end_stale
                            && plan == BOUNCE_HOLD_REFUSE_KC));
          else
            assert_true(plan == BOUNCE_HOLD_REFUSE_UNREACHABLE
                        || plan == BOUNCE_HOLD_REFUSE_FULL
                        || ((f.choice.end_stale
                             || f.choice.kind == BOUNCE_CHOOSE_FOREIGN)
                            && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        case BOUNCE_ROUTE_DEFER:
          /* Both wait for an announced primary (fix round 3, I-1); a
           * hold-on that would end another Keycloak user's leftover first
           * refuses, as everywhere. */
          assert_true(plan == BOUNCE_HOLD_DEFER
                      || (f.choice.end_stale && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        case BOUNCE_ROUTE_RECLAIM:
        case BOUNCE_ROUTE_PLAIN:
          /* A plaintext login under REQUIRE_TLS with no session registers
           * in none; its +b is refused for TLS (#308).  A TLS login that
           * no session takes registers on its own. */
          assert_true(tls ? f.choice.kind == BOUNCE_CHOOSE_NONE : 1);
          assert_true(plan == BOUNCE_HOLD_REFUSE_UNREACHABLE
                      || plan == BOUNCE_HOLD_REFUSE_FULL
                      || (f.choice.kind == BOUNCE_CHOOSE_NONE && tls
                          && plan == BOUNCE_HOLD_REFUSE_TLS)
                      || ((f.choice.end_stale
                           || f.choice.kind == BOUNCE_CHOOSE_FOREIGN)
                          && plan == BOUNCE_HOLD_REFUSE_KC));
          break;
        }
        /* Never a join, a revive or an alias into a primary of another
         * identity, on either path (W3-T12c-2b-f1b). */
        if (f.choice.index >= 0 && r[f.choice.index].primary
            && r[f.choice.index].primary_other) {
          /* (The Keycloak gate may refuse that row first: a refusal on
           * both paths as well.) */
          assert_true(f.choice.kind == BOUNCE_CHOOSE_FOREIGN
                      || f.choice.kind == BOUNCE_CHOOSE_KC_REFUSE);
          assert_true(route == (tls ? BOUNCE_ROUTE_BESIDE : BOUNCE_ROUTE_PLAIN)
                      || route == BOUNCE_ROUTE_REJECT_KC);
          assert_int_equal(plan, BOUNCE_HOLD_REFUSE_KC);
        }
        /* Never another Keycloak user's session ended by a hold-on. */
        if (f.choice.end_stale)
          assert_int_equal(plan, BOUNCE_HOLD_REFUSE_KC);
        /* The same session, whenever +b joins one. */
        if (plan == BOUNCE_HOLD_JOIN || plan == BOUNCE_HOLD_JOIN_PROMOTE) {
          assert_true(route == BOUNCE_ROUTE_REVIVE
                      || route == BOUNCE_ROUTE_ALIAS_REMOTE
                      || route == BOUNCE_ROUTE_ALIAS_LOCAL);
          assert_true(f.choice.index == 0 || f.choice.index == 1);
        }
        /* A create only when no session is left after the drops (a
         * hold-on ends none). */
        if (plan == BOUNCE_HOLD_CREATE) {
          assert_int_equal(f.choice.end_stale, 0);
          assert_true((f.choice.discard & 3UL) == 3UL);
        }
      }
}

static int route_attaches(enum bounce_resume_route route)
{
  return route == BOUNCE_ROUTE_REVIVE || route == BOUNCE_ROUTE_ALIAS_REMOTE
         || route == BOUNCE_ROUTE_ALIAS_LOCAL || route == BOUNCE_ROUTE_RECLAIM;
}

static void a_plaintext_login_is_beside_never_refused_for_tls(void **s)
{
  /* BOUNCER_REQUIRE_TLS, every pair of sessions from the grid: where a
   * TLS login would go into a session (a revive, an attach, a reclaim),
   * the plaintext login registers beside that same session; where a TLS
   * login would make a session, it registers in none; where a TLS login
   * is refused because the session has no room for another device, it
   * registers beside that session too (it takes no slot); and everywhere
   * else it gets exactly what the TLS login gets (another Keycloak
   * user's session, a primary on its way, nothing to reach).  So it is
   * never attached, never makes a session, never refused for room, and
   * refused only for another Keycloak user's session, as a TLS login
   * is. */
  unsigned int a, b;
  unsigned int grid = 3 * 2048;
  (void)s;
  for (a = 0; a < grid; a++)
    for (b = 0; b < grid; b += 7) {
      struct bounce_choose_row r[2];
      struct bounce_choice tls, plain;
      enum bounce_resume_route tls_route, plain_route;

      r[0] = grid_row(a);
      r[1] = grid_row(b);
      bounce_choose(r, 2, 0, &tls);
      bounce_choose(r, 2, 1, &plain);
      tls_route = bounce_resume_route(&tls);
      plain_route = bounce_resume_route(&plain);
      assert_false(route_attaches(plain_route));
      assert_int_not_equal(plain_route, BOUNCE_ROUTE_CREATE);
      assert_int_not_equal(plain_route, BOUNCE_ROUTE_REJECT_DUPLICATE);
      if (route_attaches(tls_route)
          || tls_route == BOUNCE_ROUTE_REJECT_DUPLICATE) {
        assert_int_equal(plain_route, BOUNCE_ROUTE_BESIDE);
        assert_int_equal(plain.index, tls.index);
      } else if (tls_route == BOUNCE_ROUTE_CREATE)
        assert_int_equal(plain_route, BOUNCE_ROUTE_PLAIN);
      else if (tls_route == BOUNCE_ROUTE_PLAIN)
        /* sessions are left and none takes a login: beside them */
        assert_int_equal(plain_route, BOUNCE_ROUTE_BESIDE);
      else
        assert_int_equal(plain_route, tls_route);
      /* In no session with nothing to be beside only when the account
       * has no session left; otherwise beside, deferred, or refused for
       * another Keycloak user's session. */
      assert_true((plain_route == BOUNCE_ROUTE_PLAIN)
                  == (plain.kind == BOUNCE_CHOOSE_NONE));
      assert_true(plain_route == BOUNCE_ROUTE_PLAIN
                  || plain_route == BOUNCE_ROUTE_BESIDE
                  || plain_route == BOUNCE_ROUTE_DEFER
                  || plain_route == BOUNCE_ROUTE_REJECT_KC);
      /* what is ended or dropped first does not depend on TLS */
      assert_true(plain.end_stale == tls.end_stale);
      assert_true(plain.discard == tls.discard);
    }
}

/* bounce_away_aggregate(members, n, prev, fallback, &msg, &winner): a
 * session's away state over its members' own states (W3 Task 16, the
 * holder decides; fix round 2: the newest explicit event wins).  Member 0
 * is the primary, the rest its devices; a member of another server is
 * read from what its server replicated (BX U aw=, with its event's time),
 * and unknown when it never said. */

static struct bounce_away_member away_t(int state, const char *text,
                                        uint64_t ms)
{
  struct bounce_away_member m;
  m.state = state;
  m.text = text;
  m.ms = ms;
  return m;
}

static struct bounce_away_member away_m(int state, const char *text)
{
  return away_t(state, text, 0);
}

static void away_remote_primary_present_hides_a_star(void **s)
{
  /* P present on the hub, its device on the leaf says AWAY *: a star does
   * not count, P is looking -- present (the R13 defect showed P away). */
  struct bounce_away_member m[2];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_PRESENT, NULL, 5);
  m[1] = away_t(BOUNCE_AWAY_STAR, NULL, 9);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_PRESENT);
  assert_string_equal(msg, "");
  assert_int_equal(w, 0);
}

static void away_remote_primary_away_with_a_star_is_its_text(void **s)
{
  /* P AWAY :gone, its device AWAY * (newer): away, with P's own text --
   * a star is excluded even when it is the newest event. */
  struct bounce_away_member m[2];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 5);
  m[1] = away_t(BOUNCE_AWAY_STAR, NULL, 50);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
  assert_int_equal(w, 0);
}

/* bounce_connect_is_activity(own_away): a registering connection's connect
 * moves the session's idle clock (WHOIS/WHO idle, last_present) unless it
 * declared itself away before registration (draft/pre-away). */
static void connect_activity_unless_declared_away(void **s)
{
  (void)s;
  /* Declared nothing, or itself present: a person opening a client. */
  assert_int_equal(bounce_connect_is_activity(BOUNCE_AWAY_PRESENT), 1);
  /* A device on Away, a push worker's throwaway login: nobody looking. */
  assert_int_equal(bounce_connect_is_activity(BOUNCE_AWAY_AWAY), 0);
  assert_int_equal(bounce_connect_is_activity(BOUNCE_AWAY_STAR), 0);
  /* Never a state a Connection holds; read as looking, as the
   * aggregation reads an unknown member. */
  assert_int_equal(bounce_connect_is_activity(BOUNCE_AWAY_UNKNOWN), 1);
}

/* bounce_bsa_last_active(carried, la, now): a non-burst BS A keeps the
 * holder's own time for its primary (a declared-away connect kept the old
 * one there), never past our clock; an older peer's 3-arg line, now. */
static void bsa_keeps_the_holders_time(void **s)
{
  (void)s;
  assert_int_equal(bounce_bsa_last_active(1, 1000, 5000), 1000);   /* kept */
  assert_int_equal(bounce_bsa_last_active(1, 5000, 5000), 5000);
  assert_int_equal(bounce_bsa_last_active(1, 9000, 5000), 5000);   /* clamped */
  assert_int_equal(bounce_bsa_last_active(0, 1000, 5000), 5000);   /* none carried */
  assert_int_equal(bounce_bsa_last_active(1, 0, 5000), 5000);      /* carried 0 */
}

/* bounce_la_clamp(la, now): another server's time, stored as told but
 * never past our clock. */
static void la_clamp_never_past_our_clock(void **s)
{
  (void)s;
  assert_int_equal(bounce_la_clamp(1000, 5000), 1000);
  assert_int_equal(bounce_la_clamp(5000, 5000), 5000);
  assert_int_equal(bounce_la_clamp(9000, 5000), 5000);
  assert_int_equal(bounce_la_clamp(0, 5000), 0);     /* none known stays none */
}

/* bounce_la_merge(cur, la, now): the replicated activity clocks only grow
 * (BX U la=, the BX P install): the larger wins, the incoming value never
 * past our clock, nothing known (0 or less) changes nothing. */
static void la_merge_grows_and_clamps(void **s)
{
  (void)s;
  assert_int_equal(bounce_la_merge(1000, 2000, 5000), 2000);
  assert_int_equal(bounce_la_merge(2000, 1000, 5000), 2000);   /* never lowers */
  assert_int_equal(bounce_la_merge(1000, 9000, 5000), 5000);   /* clamped */
  assert_int_equal(bounce_la_merge(1000, 0, 5000), 1000);
  assert_int_equal(bounce_la_merge(1000, -1, 5000), 1000);
  assert_int_equal(bounce_la_merge(0, 0, 5000), 0);
  assert_int_equal(bounce_la_merge(0, 3000, 5000), 3000);
}

/* bounce_promote_last_active(session_la, winner_la, now): a promotion is
 * never activity -- the session's clock becomes the later of its own and
 * the promoted device's, never past our clock, and now only when neither
 * is known (controller's ruling D1). */
static void promote_is_never_activity(void **s)
{
  (void)s;
  /* The old primary was the more recent: no step back. */
  assert_int_equal(bounce_promote_last_active(1000, 500, 5000), 1000);
  assert_int_equal(bounce_promote_last_active(500, 1000, 5000), 1000);
  assert_int_equal(bounce_promote_last_active(1000, 9000, 5000), 5000);
  assert_int_equal(bounce_promote_last_active(9000, 1000, 5000), 5000);
  assert_int_equal(bounce_promote_last_active(1000, 0, 5000), 1000);
  assert_int_equal(bounce_promote_last_active(0, 1000, 5000), 1000);
  /* Nothing known: never 0 (the face's idle clock). */
  assert_int_equal(bounce_promote_last_active(0, 0, 5000), 5000);
  assert_int_equal(bounce_promote_last_active(-1, -1, 5000), 5000);
}

/* bounce_device_first_active(is_activity, session_la, now): the clock one
 * of our devices starts with -- now for a connect that is activity, else
 * the given clock (the session's at registration, the device's own at a
 * re-file), never past our clock, never 0.  Another server's device is
 * filed with bounce_peer_device_first_active() (below). */
static void device_starts_at_the_sessions_time(void **s)
{
  (void)s;
  assert_int_equal(bounce_device_first_active(1, 1000, 5000), 5000);
  assert_int_equal(bounce_device_first_active(0, 1000, 5000), 1000);
  assert_int_equal(bounce_device_first_active(0, 9000, 5000), 5000);
  assert_int_equal(bounce_device_first_active(0, 0, 5000), 5000);
  assert_int_equal(bounce_device_first_active(0, -1, 5000), 5000);
}

/** Split @a line (what follows a token) into @a parv as the parser
 * does, the source at parv[0].  @return parc. */
static int split_line(char *line, char *parv[], int max)
{
  int parc = 1;

  parv[0] = "AC";
  while (*line && parc < max - 1) {
    while (*line == ' ')
      line++;
    if (!*line)
      break;
    if (*line == ':') {
      parv[parc++] = line + 1;
      break;
    }
    parv[parc++] = line;
    while (*line && *line != ' ')
      line++;
    if (*line)
      *line++ = '\0';
  }
  parv[parc] = NULL;
  return parc;
}

/** Split @a line (the parameters of an N, as they follow the token) as
 * the parser does and read its host-hiding modes. */
static void n_hiding_of(struct bounce_n_hiding *out, char *line)
{
  char *parv[32];
  int parc = split_line(line, parv, 32);

  bounce_n_hiding_read(out, parc, parv);
}

/* bounce_n_hiding_read(): what an N's mode string says of the host its
 * client shows.  An N with no mode string names nothing: its sixth
 * parameter is the IP then, never read as modes. */
static void n_hiding_of_an_n_without_modes_is_nothing(void **s)
{
  struct bounce_n_hiding h;
  char line[] = "dave 1 1794500000 ~dave real.test AKHQAB ACAAB :Dave";

  (void)s;
  n_hiding_of(&h, line);
  assert_int_equal(h.hidden, 0);
  assert_null(h.sethost);
  assert_null(h.fakehost);
  assert_null(h.cloakhost);
  assert_null(h.cloakip);
}

/* +x is the hidden mark; the account's argument (+r) is skipped, not taken
 * for a host. */
static void n_hiding_reads_plus_x(void **s)
{
  struct bounce_n_hiding h;
  char hidden[] = "dave 1 1794500000 ~dave real.test +irx xavier:1794000000 AKHQAB ACAAB :Dave";
  char shown[] = "dave 1 1794500000 ~dave real.test +ir xavier:1794000000 AKHQAB ACAAB :Dave";

  (void)s;
  n_hiding_of(&h, hidden);
  assert_int_equal(h.hidden, 1);
  assert_null(h.sethost);
  assert_null(h.cloakhost);
  n_hiding_of(&h, shown);
  assert_int_equal(h.hidden, 0);
}

/* Each of h, f, C and c takes the next argument, in the order the letters
 * stand in the string, whatever that order is. */
static void n_hiding_reads_each_argument_in_the_strings_order(void **s)
{
  struct bounce_n_hiding h;
  char line[] = "dave 1 1794500000 ~dave real.test +rxhfCc xavier:1794000000"
                " staff@afternet.test fake.test cloak-1A2B.real.test"
                " 1A.2B.3C.IP AKHQAB ACAAB :Dave";
  char other[] = "dave 1 1794500000 ~dave real.test +cixC 1A.2B.3C.IP"
                 " cloak-1A2B.real.test AKHQAB ACAAB :Dave";

  (void)s;
  n_hiding_of(&h, line);
  assert_int_equal(h.hidden, 1);
  assert_string_equal(h.sethost, "staff@afternet.test");
  assert_string_equal(h.fakehost, "fake.test");
  assert_string_equal(h.cloakhost, "cloak-1A2B.real.test");
  assert_string_equal(h.cloakip, "1A.2B.3C.IP");
  n_hiding_of(&h, other);
  assert_int_equal(h.hidden, 1);
  assert_null(h.sethost);
  assert_null(h.fakehost);
  assert_string_equal(h.cloakhost, "cloak-1A2B.real.test");
  assert_string_equal(h.cloakip, "1A.2B.3C.IP");
}

/* A letter whose argument is missing names nothing: the IP, the numeric
 * and the realname are never an argument. */
static void n_hiding_never_takes_the_ip_for_an_argument(void **s)
{
  struct bounce_n_hiding h;
  char line[] = "dave 1 1794500000 ~dave real.test +rCc xavier:1794000000"
                " AKHQAB ACAAB :Dave";

  (void)s;
  n_hiding_of(&h, line);
  assert_null(h.cloakhost);
  assert_null(h.cloakip);
}

/* bounce_activity_emit_due(forced, readers, now, emitted, quiet): is a
 * connection's activity sent (BX U la=)?  Forced: always (a promotion's
 * restatement, a device's attach, a withheld connect's comeback).  Else
 * once per quiet period, and only when some other server reads it. */
static void activity_emit_due_rule(void **s)
{
  (void)s;
  /* Forced, whatever the rest. */
  assert_int_equal(bounce_activity_emit_due(1, 0, 5000, 4999, 300), 1);
  assert_int_equal(bounce_activity_emit_due(1, 1, 5000, 4999, 300), 1);
  assert_int_equal(bounce_activity_emit_due(1, 0, 5000, 0, 300), 1);
  /* Today's rule: one quiet period since the last line. */
  assert_int_equal(bounce_activity_emit_due(0, 1, 5000, 4701, 300), 0);
  assert_int_equal(bounce_activity_emit_due(0, 1, 5000, 4700, 300), 1);
  assert_int_equal(bounce_activity_emit_due(0, 1, 5000, 0, 300), 1);
  /* Nobody else reads it (a primary with no device). */
  assert_int_equal(bounce_activity_emit_due(0, 0, 5000, 0, 300), 0);
}

/* bounce_install_last_active(ours, session_la, device_la, now): the
 * session's clock on a BX P receiver.  The new holder (our connection)
 * takes the promoter's rule; any other receiver only merges, never
 * inventing "now": the promoter's la= behind the line supplies the value
 * (fix round 1, M-1 / M1). */
static void install_never_invents_now_on_a_replica(void **s)
{
  (void)s;
  /* Not ours: a plain merge. */
  assert_int_equal(bounce_install_last_active(0, 1000, 500, 5000), 1000);
  assert_int_equal(bounce_install_last_active(0, 500, 1000, 5000), 1000);
  assert_int_equal(bounce_install_last_active(0, 1000, 9000, 5000), 5000);
  assert_int_equal(bounce_install_last_active(0, 9000, 1000, 5000), 5000);
  assert_int_equal(bounce_install_last_active(0, 0, 0, 5000), 0);    /* unknown stays unknown */
  assert_int_equal(bounce_install_last_active(0, 0, 3000, 5000), 3000);
  /* Ours: the promoter's rule (never 0: it is the face's clock). */
  assert_int_equal(bounce_install_last_active(1, 1000, 500, 5000), 1000);
  assert_int_equal(bounce_install_last_active(1, 500, 1000, 5000), 1000);
  assert_int_equal(bounce_install_last_active(1, 0, 0, 5000), 5000);
}

/* bounce_attach_restates_primary(ours, held, is_slot, la): does the BX C
 * receiver restate the primary's clock (BX U <primary> :la=)?  Whenever
 * the record's primary is our connection with a known clock -- a held
 * ghost too: a promote does not always follow (it can find no eligible
 * device, or the record is not HOLDING), and the line names the ghost, so
 * the receivers raise the same clock a line earlier when one does
 * (re-review 1, N-1). */
static void attach_restates_our_primary_live_or_held(void **s)
{
  (void)s;
  assert_int_equal(bounce_attach_restates_primary(1, 0, 1, 5000), 1);
  assert_int_equal(bounce_attach_restates_primary(1, 1, 1, 5000), 1);   /* held */
  assert_int_equal(bounce_attach_restates_primary(0, 0, 1, 5000), 0);   /* not ours */
  assert_int_equal(bounce_attach_restates_primary(1, 0, 0, 5000), 0);   /* not the record's */
  assert_int_equal(bounce_attach_restates_primary(1, 0, 1, 0), 0);      /* nothing known */
}

/* bounce_ta_read(value, &total, &since): the value of BX U <primary>
 * :ta=<closed total>[ <open since>].  The first word is the session's
 * closed attached time; the second, which only the primary's own server
 * writes, is the clock time its primary's socket attached (0: no stretch
 * is open).  A server from before the second word reads the first and
 * stops; its own line has one word.  Returns 1 when the value carries the
 * second word. */
static void ta_value_is_a_total_and_an_optional_start(void **s)
{
  unsigned long total = 7;
  long since = 7;

  (void)s;
  /* One word: an older sender, or a server that is not the primary's. */
  assert_int_equal(bounce_ta_read("86400", &total, &since), 0);
  assert_int_equal(total, 86400);
  assert_int_equal(since, 0);
  /* Two words. */
  assert_int_equal(bounce_ta_read("86400 1794500000", &total, &since), 1);
  assert_int_equal(total, 86400);
  assert_int_equal(since, 1794500000);
  /* Said: no stretch is open. */
  since = 7;
  assert_int_equal(bounce_ta_read("172800 0", &total, &since), 1);
  assert_int_equal(total, 172800);
  assert_int_equal(since, 0);
  /* A second word that is no time is no stretch. */
  since = 7;
  assert_int_equal(bounce_ta_read("86400 junk", &total, &since), 1);
  assert_int_equal(since, 0);
  since = 7;
  assert_int_equal(bounce_ta_read("86400 -5", &total, &since), 1);
  assert_int_equal(since, 0);
  /* Nothing behind the space is one word. */
  since = 7;
  assert_int_equal(bounce_ta_read("86400 ", &total, &since), 0);
  assert_int_equal(since, 0);
  total = 7;
  assert_int_equal(bounce_ta_read("", &total, &since), 0);
  assert_int_equal(total, 0);
}

/* bounce_open_stretch_shown(own_since, heard_since, heard_is_current, now):
 * the seconds of the open attached stretch a server counts into the hold
 * it shows.  Its own primary's socket first; else the start the
 * primary's server stated, while that statement is about the primary the
 * record has now; a start ahead of our clock counts as now. */
static void open_stretch_shown_is_ours_or_the_one_stated(void **s)
{
  (void)s;
  assert_int_equal(bounce_open_stretch_shown(4000, 0, 0, 5000), 1000);    /* our socket */
  assert_int_equal(bounce_open_stretch_shown(4000, 1000, 1, 5000), 1000); /* ours first */
  assert_int_equal(bounce_open_stretch_shown(0, 3000, 1, 5000), 2000);    /* stated */
  assert_int_equal(bounce_open_stretch_shown(0, 3000, 0, 5000), 0);       /* for an earlier primary */
  assert_int_equal(bounce_open_stretch_shown(0, 0, 1, 5000), 0);          /* none open */
  assert_int_equal(bounce_open_stretch_shown(0, 6000, 1, 5000), 0);       /* ahead of our clock */
  assert_int_equal(bounce_open_stretch_shown(6000, 0, 0, 5000), 0);
}

/* bounce_peer_device_first_active(session_la, now): the roster clock a BX C
 * receiver files another server's device at -- the session's last
 * activity, never past our clock; unknown (0) when that is unknown, never
 * "now" (its server's la= right behind the BX C supplies it). */
static void peer_device_starts_unknown_when_the_session_is(void **s)
{
  (void)s;
  assert_int_equal(bounce_peer_device_first_active(1000, 5000), 1000);
  assert_int_equal(bounce_peer_device_first_active(9000, 5000), 5000);
  assert_int_equal(bounce_peer_device_first_active(0, 5000), 0);
  assert_int_equal(bounce_peer_device_first_active(-1, 5000), 0);
}

static void away_all_star_is_star(void **s)
{
  struct bounce_away_member m[3];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_STAR, NULL, 1);
  m[1] = away_t(BOUNCE_AWAY_STAR, NULL, 7);
  m[2] = away_t(BOUNCE_AWAY_STAR, NULL, 3);
  assert_int_equal(bounce_away_aggregate(m, 3, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_STAR);
  assert_string_equal(msg, "*");
  assert_int_equal(w, 1);      /* the newest star */
  /* One member alone, the star: the same. */
  assert_int_equal(bounce_away_aggregate(m, 1, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_STAR);
  assert_string_equal(msg, "*");
  /* No member at all (not a session the server keeps): nobody looking. */
  assert_int_equal(bounce_away_aggregate(m, 0, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_STAR);
  assert_string_equal(msg, "*");
  assert_int_equal(w, -1);
}

static void away_unknown_member_counts_present(void **s)
{
  /* A device whose server never said (an older server, or its aw= not
   * here yet) counts as looking: an error toward present, never a
   * presence the user did not give. */
  struct bounce_away_member m[2];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 9);
  m[1] = away_m(BOUNCE_AWAY_UNKNOWN, NULL);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_PRESENT);
  assert_string_equal(msg, "");
  assert_int_equal(w, 1);
  m[0] = away_m(BOUNCE_AWAY_UNKNOWN, NULL);
  m[1] = away_m(BOUNCE_AWAY_STAR, NULL);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_PRESENT);
  /* Any value outside the enum is unknown too. */
  m[0] = away_m(7, NULL);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_PRESENT);
}

static void away_without_text_is_never_back(void **s)
{
  /* Away with no text known anywhere (an older server's aw=1 carries
   * none): the configured word, never "" -- "" on the wire is "back"
   * (defect (a)). */
  struct bounce_away_member m[2];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_STAR, NULL, 1);
  m[1] = away_t(BOUNCE_AWAY_AWAY, NULL, 2);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "Away");
  assert_int_equal(w, 1);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "", 2);
  assert_int_equal(bounce_away_aggregate(m, 2, "", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "Away");
  /* No configured word either -- or "*", which counts as none: the fixed
   * word, still away -- never "*", which a fork server would take for a
   * star (fix round 1, M-3, and its nit). */
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, BOUNCE_AWAY_WORD);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, NULL, &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, BOUNCE_AWAY_WORD);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "*", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, BOUNCE_AWAY_WORD);
  assert_string_equal(BOUNCE_AWAY_WORD, "Away");
}

static void away_present_and_away_is_present(void **s)
{
  /* One member looking, one away with its own text: present -- even when
   * the away is the newest event. */
  struct bounce_away_member m[2];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_PRESENT, NULL, 1);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "brb", 100);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_PRESENT);
  assert_string_equal(msg, "");
  assert_int_equal(w, 0);
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 100);
  m[1] = away_t(BOUNCE_AWAY_PRESENT, NULL, 1);
  assert_int_equal(bounce_away_aggregate(m, 2, "gone", "Away", &msg, &w),
                   BOUNCE_AWAY_PRESENT);
  assert_string_equal(msg, "");
  assert_int_equal(w, 1);
}

static void away_newest_text_wins(void **s)
{
  /* Two away members with their own texts: the newer event's text --
   * whichever member it is, whatever the session shows now. */
  struct bounce_away_member m[2];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 5);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "brb", 10);
  assert_int_equal(bounce_away_aggregate(m, 2, "gone", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "brb");
  assert_int_equal(w, 1);
  /* P says "gone" again (a new event): its text, though the same. */
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 20);
  assert_int_equal(bounce_away_aggregate(m, 2, "brb", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
  assert_int_equal(w, 0);
  /* A member that did not change keeps its old time: no text change. */
  assert_int_equal(bounce_away_aggregate(m, 2, "gone", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
}

static void away_time_ties_go_to_the_lower_index(void **s)
{
  struct bounce_away_member m[3];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 7);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "brb", 7);
  m[2] = away_t(BOUNCE_AWAY_AWAY, "lunch", 7);
  assert_int_equal(bounce_away_aggregate(m, 3, "lunch", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
  assert_int_equal(w, 0);
  m[0] = away_t(BOUNCE_AWAY_STAR, NULL, 7);
  assert_int_equal(bounce_away_aggregate(m, 3, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "brb");
  assert_int_equal(w, 1);
}

static void away_untimed_ranks_below_timed(void **s)
{
  /* A report with no time (an older server's, while it bursts) ranks
   * below every timed one; among untimed ones the text shown stays while
   * a member still has it, else the last in order. */
  struct bounce_away_member m[3];
  const char *msg = NULL;
  int w = -2;
  (void)s;
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 0);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "brb", 3);
  assert_int_equal(bounce_away_aggregate(m, 2, "gone", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "brb");
  assert_int_equal(w, 1);
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 3);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "brb", 0);
  assert_int_equal(bounce_away_aggregate(m, 2, "brb", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
  assert_int_equal(w, 0);
  /* All untimed. */
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 0);
  m[1] = away_t(BOUNCE_AWAY_AWAY, "brb", 0);
  m[2] = away_t(BOUNCE_AWAY_STAR, NULL, 0);
  assert_int_equal(bounce_away_aggregate(m, 3, "gone", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
  assert_int_equal(w, 0);
  assert_int_equal(bounce_away_aggregate(m, 3, "lunch", "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "brb");
  assert_int_equal(w, 1);
  assert_int_equal(bounce_away_aggregate(m, 3, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "brb");
  /* The newest away member has no text: the newest one that has text. */
  m[0] = away_t(BOUNCE_AWAY_AWAY, "gone", 4);
  m[1] = away_t(BOUNCE_AWAY_AWAY, NULL, 9);
  assert_int_equal(bounce_away_aggregate(m, 2, NULL, "Away", &msg, &w),
                   BOUNCE_AWAY_AWAY);
  assert_string_equal(msg, "gone");
  assert_int_equal(w, 0);
}

static void away_first_showing_reuses_the_event(void **s)
{
  /* The decision's line carries the winner's msgid and time only the
   * first time that event is shown: newer than the session's shown-event
   * mark.  Otherwise (a leave, a merge, an older winner surfacing again,
   * a restatement) a new one is minted. */
  (void)s;
  assert_true(bounce_away_first_showing(10, 5));
  assert_true(bounce_away_first_showing(10, 0));
  assert_false(bounce_away_first_showing(5, 5));
  assert_false(bounce_away_first_showing(3, 5));
  assert_false(bounce_away_first_showing(0, 0));
}

static void away_report_time_live_or_bursting(void **s)
{
  /* A report's event time: its tag's; with none, now while its server is
   * live, nothing (0, ranks below every timed one) while it bursts. */
  (void)s;
  assert_int_equal(bounce_away_report_ms(42, 0, 100), 42);
  assert_int_equal(bounce_away_report_ms(42, 1, 100), 42);
  assert_int_equal(bounce_away_report_ms(0, 0, 100), 100);
  assert_int_equal(bounce_away_report_ms(0, 1, 100), 0);
}

/* bounce_away_parse(value, form, maxlen, &r): a report of a connection's
 * own away state -- a BX U aw= value, or an AWAY line's text. */

static void away_parse_report_states(void **s)
{
  struct bounce_away_report r;
  (void)s;
  assert_int_equal(bounce_away_parse("0", BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_PRESENT);
  assert_int_equal(r.state, BOUNCE_AWAY_PRESENT);
  assert_null(r.text);
  assert_int_equal(bounce_away_parse("1", BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_AWAY);
  assert_null(r.text);
  assert_int_equal(r.len, 0);
  assert_int_equal(bounce_away_parse("2", BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_STAR);
  assert_null(r.text);
  /* A trailing space with nothing after it: away, no text. */
  assert_int_equal(bounce_away_parse("1 ", BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_AWAY);
  assert_null(r.text);
  /* Text on a present or a star report means nothing. */
  assert_int_equal(bounce_away_parse("0 gone", BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_PRESENT);
  assert_null(r.text);
  assert_int_equal(bounce_away_parse("2 gone", BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_STAR);
  assert_null(r.text);
}

static void away_parse_report_text(void **s)
{
  /* Everything after the first space is the text, as typed: spaces, a
   * leading space, a leading colon. */
  struct bounce_away_report r;
  (void)s;
  assert_int_equal(bounce_away_parse("1 out to lunch", BOUNCE_AWAY_FORM_REPORT,
                                     250, &r), BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 12);
  assert_memory_equal(r.text, "out to lunch", 12);
  assert_int_equal(bounce_away_parse("1  lead-space", BOUNCE_AWAY_FORM_REPORT,
                                     250, &r), BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 11);
  assert_memory_equal(r.text, " lead-space", 11);
  assert_int_equal(bounce_away_parse("1 :colon", BOUNCE_AWAY_FORM_REPORT,
                                     250, &r), BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 6);
  assert_memory_equal(r.text, ":colon", 6);
}

static void away_parse_report_garbage(void **s)
{
  /* Anything but one digit 0-2, alone or before a space, is no report. */
  static const char *const bad[] = {
    "", "x", "1x", "-1", "+1", " 1", "3", "9", "12", "01", "10 text", "2x gone"
  };
  struct bounce_away_report r;
  size_t i;
  (void)s;
  for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    assert_int_equal(bounce_away_parse(bad[i], BOUNCE_AWAY_FORM_REPORT, 250, &r),
                     BOUNCE_AWAY_UNKNOWN);
    assert_int_equal(r.state, BOUNCE_AWAY_UNKNOWN);
    assert_null(r.text);
  }
  assert_int_equal(bounce_away_parse(NULL, BOUNCE_AWAY_FORM_REPORT, 250, &r),
                   BOUNCE_AWAY_UNKNOWN);
}

static void away_parse_caps_the_text(void **s)
{
  /* Over the limit (AWAYLEN): capped, never longer. */
  struct bounce_away_report r;
  (void)s;
  assert_int_equal(bounce_away_parse("1 abcdefghij", BOUNCE_AWAY_FORM_REPORT,
                                     4, &r), BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 4);
  assert_memory_equal(r.text, "abcd", 4);
  assert_int_equal(bounce_away_parse("abcdefghij", BOUNCE_AWAY_FORM_LINE,
                                     4, &r), BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 4);
  assert_memory_equal(r.text, "abcd", 4);
}

static void away_parse_line(void **s)
{
  /* An AWAY line's text: none is present, the star alone is a star,
   * anything else is away with that text. */
  struct bounce_away_report r;
  (void)s;
  assert_int_equal(bounce_away_parse(NULL, BOUNCE_AWAY_FORM_LINE, 250, &r),
                   BOUNCE_AWAY_PRESENT);
  assert_null(r.text);
  assert_int_equal(bounce_away_parse("", BOUNCE_AWAY_FORM_LINE, 250, &r),
                   BOUNCE_AWAY_PRESENT);
  assert_int_equal(bounce_away_parse("*", BOUNCE_AWAY_FORM_LINE, 250, &r),
                   BOUNCE_AWAY_STAR);
  assert_null(r.text);
  assert_int_equal(bounce_away_parse("**", BOUNCE_AWAY_FORM_LINE, 250, &r),
                   BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 2);
  assert_int_equal(bounce_away_parse("gone fishing", BOUNCE_AWAY_FORM_LINE,
                                     250, &r), BOUNCE_AWAY_AWAY);
  assert_int_equal(r.len, 12);
  assert_memory_equal(r.text, "gone fishing", 12);
  assert_int_equal(bounce_away_parse("1", BOUNCE_AWAY_FORM_LINE, 250, &r),
                   BOUNCE_AWAY_AWAY);
  assert_memory_equal(r.text, "1", 1);
}

/* bounce_away_barrier_match(pending, token, expected): the PONG that ends
 * the holder's away barrier toward a link (W3 Task 16 fix round 4).  The
 * holder PINGs a link once both bursts are through and restates its
 * decisions at the matching PONG, which the far side sends after every
 * line it made while reading our burst. */

static void barrier_token_names_the_link_serial(void **s)
{
  char t[BOUNCE_AWAY_BARRIER_TOKENLEN];

  (void)s;
  assert_int_equal(bounce_away_barrier_token(t, sizeof(t), 7), 1);
  assert_string_equal(t, "bxaway.7");
  /* Never an AsLL origin ('!') and never a server's name. */
  assert_true(t[0] != '!');
  assert_int_equal(bounce_away_barrier_token(t, sizeof(t), 4294967295UL), 1);
  assert_string_equal(t, "bxaway.4294967295");
  /* Too small a buffer: nothing usable. */
  assert_int_equal(bounce_away_barrier_token(t, 4, 7), 0);
  assert_int_equal(bounce_away_barrier_token(NULL, 0, 7), 0);
}

static void barrier_matching_pong_ends_it(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_barrier_match(1, "bxaway.7", "bxaway.7"), 1);
}

static void barrier_wrong_token_is_not_ours(void **s)
{
  /* Another establishment's token (a PONG from before a relink), or none. */
  (void)s;
  assert_int_equal(bounce_away_barrier_match(1, "bxaway.6", "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "bxaway.70", "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "bxaway.", "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "", "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, NULL, "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "bxaway.7", NULL), 0);
  assert_int_equal(bounce_away_barrier_match(1, "bxaway.7", ""), 0);
}

static void barrier_not_pending_matches_nothing(void **s)
{
  /* Restated already (the barrier is cleared at its PONG), or never armed:
   * a repeat PONG restates nothing -- exactly once per establishment. */
  (void)s;
  assert_int_equal(bounce_away_barrier_match(0, "bxaway.7", "bxaway.7"), 0);
}

static void barrier_asll_pong_is_not_ours(void **s)
{
  /* An AsLL reply's destination starts with '!' (m_pong.c's AsLL branch):
   * never the barrier's, even were it the token we expect. */
  (void)s;
  assert_int_equal(bounce_away_barrier_match(1, "!1699999999.123", "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "!bxaway.7", "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "!bxaway.7", "!bxaway.7"), 0);
}

static void barrier_our_name_is_not_ours(void **s)
{
  /* check_pings' PING carries our own name: its PONG is the link's
   * liveness, never the barrier -- even when the expected token were (by a
   * fault) a server's name, only a barrier token matches. */
  (void)s;
  assert_int_equal(bounce_away_barrier_match(1, "testnet.fractalrealities.net",
                                             "bxaway.7"), 0);
  assert_int_equal(bounce_away_barrier_match(1, "testnet.fractalrealities.net",
                                             "testnet.fractalrealities.net"), 0);
}

/* The merge window and the pending merge decision (fix round 5): a relink's
 * merge is decided once, at the link's barrier PONG. */

static void merge_window_opens_at_link_up_for_an_aware_link(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINK_UP, 0, 1), 1);
  /* A legacy link (a stock server, services) sends no merge line; one that
   * never echoes the PING would hold decisions for good. */
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINK_UP, 0, 0), 0);
}

static void merge_window_closes_at_pong_and_link_gone(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_PONG, 1, 1), 0);
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINK_GONE, 1, 1), 0);
  /* Decisions and promotes leave it as it is. */
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINE, 1, 1), 1);
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_LOCAL, 1, 1), 1);
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_PROMOTE, 1, 1), 1);
  assert_int_equal(bounce_away_merge_window(BOUNCE_AWAY_MERGE_LOCAL, 0, 1), 0);
}

static void merge_decide_from_a_window_link_is_a_merge_line(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_decide_event(1, 1), BOUNCE_AWAY_MERGE_LINE);
  /* A link out of its window (after its PONG), not registered yet, or no
   * link at all (our own client, a timer): decided at once. */
  assert_int_equal(bounce_away_merge_decide_event(1, 0), BOUNCE_AWAY_MERGE_LOCAL);
  assert_int_equal(bounce_away_merge_decide_event(0, 0), BOUNCE_AWAY_MERGE_LOCAL);
  assert_int_equal(bounce_away_merge_decide_event(0, 1), BOUNCE_AWAY_MERGE_LOCAL);
}

static void merge_line_defers(void **s)
{
  /* Pending or not, on this link or another: a merge line never decides. */
  (void)s;
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINE, 0, 0),
                   BOUNCE_AWAY_MERGE_DEFER);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINE, 1, 1),
                   BOUNCE_AWAY_MERGE_DEFER);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINE, 1, 0),
                   BOUNCE_AWAY_MERGE_DEFER);
}

static void merge_local_decides_now(void **s)
{
  /* Explicit actions show, pending or not (the mark goes with it). */
  (void)s;
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LOCAL, 0, 0),
                   BOUNCE_AWAY_MERGE_DECIDE_NOW);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LOCAL, 1, 0),
                   BOUNCE_AWAY_MERGE_DECIDE_NOW);
}

static void merge_promote_flushes_a_pending_merge(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PROMOTE, 1, 0),
                   BOUNCE_AWAY_MERGE_FLUSH_THEN_PROMOTE);
  /* Nothing pending: the promote recomputes nothing. */
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PROMOTE, 0, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
  /* A promote that is a step of the pending merge (a line from that very
   * link): the PONG decides the merged whole. */
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PROMOTE, 1, 1),
                   BOUNCE_AWAY_MERGE_NOTHING);
}

static void merge_pong_decides_its_pending_once(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PONG, 1, 1),
                   BOUNCE_AWAY_MERGE_DECIDE_PENDING);
  /* Decided and cleared: a repeat finds nothing. */
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PONG, 0, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
  /* Pending on another link: that link's PONG decides it. */
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PONG, 1, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
}

static void merge_link_gone_decides_its_pending(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINK_GONE, 1, 1),
                   BOUNCE_AWAY_MERGE_DECIDE_PENDING);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINK_GONE, 1, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINK_GONE, 0, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
}

static void merge_link_up_touches_no_record(void **s)
{
  (void)s;
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINK_UP, 0, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_LINK_UP, 1, 0),
                   BOUNCE_AWAY_MERGE_NOTHING);
}

static void merge_b5c_sequence(void **s)
{
  /* The bed's B-5c on the holder: its window opens at link up; the
   * demoted face's report and the re-filed device's BX C and report each
   * defer; the PONG decides once. */
  int window, pending = 0;

  (void)s;
  window = bounce_away_merge_window(BOUNCE_AWAY_MERGE_LINK_UP, 0, 1);
  assert_int_equal(window, 1);
  assert_int_equal(bounce_away_merge_step(bounce_away_merge_decide_event(1, window),
                                          pending, pending),
                   BOUNCE_AWAY_MERGE_DEFER);
  pending = 1;
  assert_int_equal(bounce_away_merge_step(bounce_away_merge_decide_event(1, window),
                                          pending, pending),
                   BOUNCE_AWAY_MERGE_DEFER);
  window = bounce_away_merge_window(BOUNCE_AWAY_MERGE_PONG, window, 1);
  assert_int_equal(window, 0);
  assert_int_equal(bounce_away_merge_step(BOUNCE_AWAY_MERGE_PONG, pending, 1),
                   BOUNCE_AWAY_MERGE_DECIDE_PENDING);
  pending = 0;
  /* After the PONG a line from the link decides at once. */
  assert_int_equal(bounce_away_merge_step(bounce_away_merge_decide_event(1, window),
                                          pending, 0),
                   BOUNCE_AWAY_MERGE_DECIDE_NOW);
}

static void away_role_is_the_holders(void **s)
{
  /* One writer per session: the server of its primary (a held ghost
   * counts) decides; every other server reports its own devices. */
  (void)s;
  assert_int_equal(bounce_away_role(1), BOUNCE_AWAY_DECIDES);
  assert_int_equal(bounce_away_role(0), BOUNCE_AWAY_REPORTS);
  assert_int_equal(bounce_away_role(5), BOUNCE_AWAY_DECIDES);
}

/* bounce_bx_event_pick(): the event a session echo line (BX E, BX M
 * start) delivers -- the region only when it is this line's (#229). */

#define ID_A   "AzAAEG7Hq2LmAF"   /* the line's msgid */
#define ID_B   "AzAAFG7Hq2LmAG"   /* another line's */
#define T_A    1763000000123ULL  /* what ID_A decodes to (the caller's) */

static void bx_event_region_of_this_line(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  bounce_bx_event_pick(1, ID_A, T_A, "+draft/reply=x;+e=y", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_non_null(ev.client_tags);
  assert_string_equal(ev.client_tags, "+draft/reply=x;+e=y");
}

static void bx_event_region_time_wins_over_the_decode(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  /* The two are the same instant from a sender that mints both; the
   * region is the line's own statement. */
  bounce_bx_event_pick(1, ID_A, T_A + 5, "+x", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A + 5);
}

static void bx_event_region_without_time_takes_the_decode(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  bounce_bx_event_pick(1, ID_A, 0, "+x", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_string_equal(ev.client_tags, "+x");
}

static void bx_event_region_without_tags_gives_none(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  bounce_bx_event_pick(1, ID_A, T_A, "", ID_A, T_A, &ev);
  assert_null(ev.client_tags);
  bounce_bx_event_pick(1, ID_A, T_A, NULL, ID_A, T_A, &ev);
  assert_null(ev.client_tags);
  assert_int_equal(ev.time_ms, T_A);
}

/* A region with no ,C (the session echo's sender sends one for every
 * compact msgid, tags or not): its time, no tags -- and its time, not
 * the msgid's, when the two differ (the receiving server replaced a
 * peer time too far ahead with its own clock, #163). */
static void bx_event_tagless_region_time_wins(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  bounce_bx_event_pick(1, ID_A, T_A - 600000, "", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A - 600000);
  assert_null(ev.client_tags);
  bounce_bx_event_pick(1, ID_A, T_A - 600000, NULL, ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A - 600000);
  assert_null(ev.client_tags);
}

static void bx_event_other_lines_region_is_not_used(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  /* A deferred BX E replayed while the BX C is handled: the stash is
   * current, but it is the BX C's. */
  bounce_bx_event_pick(1, ID_B, T_A + 999, "+other=1", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_null(ev.client_tags);
}

static void bx_event_stale_stash_is_not_used(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  /* Even with the same msgid: a stash that is not the current line's. */
  bounce_bx_event_pick(0, ID_A, T_A + 7, "+x", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_null(ev.client_tags);
}

static void bx_event_no_region_from_an_older_sender(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  bounce_bx_event_pick(1, "", 0, "", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_null(ev.client_tags);
  bounce_bx_event_pick(1, NULL, 0, NULL, ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_null(ev.client_tags);
}

static void bx_event_star_line_has_no_event(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  /* A per-line fallback line after the first: no msgid, no time. */
  bounce_bx_event_pick(1, ID_A, T_A, "+x", "*", 0, &ev);
  assert_int_equal(ev.time_ms, 0);
  assert_null(ev.client_tags);
  bounce_bx_event_pick(1, "*", T_A, "+x", "*", 0, &ev);
  assert_int_equal(ev.time_ms, 0);
  assert_null(ev.client_tags);
  bounce_bx_event_pick(1, ID_A, T_A, "+x", NULL, 0, &ev);
  assert_int_equal(ev.time_ms, 0);
  assert_null(ev.client_tags);
}

static void bx_event_pre_repack_id_has_no_time(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  /* An id that decodes to no time (the caller passes 0), no region. */
  bounce_bx_event_pick(0, "", 0, "", "AzAAAAAAAAAAAA", 0, &ev);
  assert_int_equal(ev.time_ms, 0);
  assert_null(ev.client_tags);
  /* ...with its own region, the region's time. */
  bounce_bx_event_pick(1, "AzAAAAAAAAAAAA", T_A, "+x", "AzAAAAAAAAAAAA", 0, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_string_equal(ev.client_tags, "+x");
}

static void bx_event_replay_uses_the_kept_copy(void **s)
{
  struct bounce_bx_event ev;
  (void)s;
  /* A deferred line's own kept copy is passed as current: same rule. */
  bounce_bx_event_pick(1, ID_A, T_A, "+kept=1", ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_string_equal(ev.client_tags, "+kept=1");
  /* Nothing kept (deferred with no region): the decode. */
  bounce_bx_event_pick(0, NULL, 0, NULL, ID_A, T_A, &ev);
  assert_int_equal(ev.time_ms, T_A);
  assert_null(ev.client_tags);
}

static void bxm_start_ctags_prefers_the_region(void **s)
{
  struct bounce_bx_event ev = { T_A, "+region=1" };
  (void)s;
  assert_string_equal(bounce_bxm_start_ctags(&ev, "+body=1"), "+region=1");
  ev.client_tags = NULL;
  assert_string_equal(bounce_bxm_start_ctags(&ev, "+body=1"), "+body=1");
  assert_null(bounce_bxm_start_ctags(&ev, ""));
  assert_null(bounce_bxm_start_ctags(&ev, NULL));
  ev.client_tags = "";
  assert_null(bounce_bxm_start_ctags(&ev, NULL));
}

static void bxm_body_ctags_only_whole(void **s)
{
  (void)s;
  assert_false(bounce_bxm_body_ctags_sendable(0, 1));
  assert_true(bounce_bxm_body_ctags_sendable(1, 1));
  assert_true(bounce_bxm_body_ctags_sendable(BX_M_BODY_CTAGS_MAX, 1));
  assert_false(bounce_bxm_body_ctags_sendable(BX_M_BODY_CTAGS_MAX + 1, 1));
  assert_false(bounce_bxm_body_ctags_sendable(4094, 1));
  assert_false(bounce_bxm_body_ctags_sendable(10, 0));
}

/* ------------------------------------------------------------------ */
/* BX B: a ghost rebind told to the fork servers                       */
/* ------------------------------------------------------------------ */

#define SESS "AaKC8lbtcGO0jaFTqYG55w"

/** Split @a s (what follows a token) as parse_server() does, the source
 * at parv[0]: at most fifteen parameters, the fifteenth taking the rest
 * of the line whatever it holds.  @return parc. */
static int split_as_the_parser(char *s, char *parv[])
{
  int i = 0;

  parv[0] = "AB";
  for (;;) {
    while (*s == ' ')
      *s++ = '\0';
    if (*s == '\0')
      break;
    if (*s == ':') {
      parv[++i] = s + 1;
      break;
    }
    parv[++i] = s;
    if (i >= 15)
      break;
    for (; *s != ' ' && *s; s++)
      ;
  }
  parv[++i] = NULL;
  return i;
}

/** The text of a BX B line for the N in @a n (as it follows the token),
 * for a ghost ABAAC of session SESS.  @return its length. */
static size_t bxb_text_of(char *buf, size_t len, int held, char *n, int *cut)
{
  char *parv[32];
  int parc = split_as_the_parser(n, parv);

  return bounce_bxb_text(buf, len, "ABAAC", SESS, held, parc, parv, cut);
}

/** Read @a line (a BX line as it follows the token) as a receiver does:
 * split by the parser, then read. */
static int bxb_read_of(struct bounce_bxb *out, char *line, char *parv[])
{
  return bounce_bxb_read(out, split_as_the_parser(line, parv), parv);
}

/* The line is the subcommand, the ghost's old numeric, the session, L or
 * H, and then the N as it arrived, as ONE trailing parameter: an N with
 * its mode arguments has up to fourteen parameters and the parser splits
 * a line into fifteen, so the four in front leave no room for them. */
static void bxb_text_is_the_rebind_and_the_n_as_it_arrived(void **s)
{
  char n[] = "dave 2 1794500000 ~dave real.test +irx xavier:1794000000 "
             "AKHQAB ACAAh :Dave of Test";
  char buf[512];
  int cut = -1;
  size_t len;

  (void)s;
  len = bxb_text_of(buf, sizeof(buf), 0, n, &cut);
  assert_int_equal(len, strlen(buf));
  assert_string_equal(buf, "B ABAAC " SESS " L :dave 2 1794500000 ~dave "
                      "real.test +irx xavier:1794000000 AKHQAB ACAAh "
                      ":Dave of Test");
  assert_int_equal(cut, 0);
}

static void bxb_text_says_h_for_a_client_held_on_its_server(void **s)
{
  char n[] = "dave 2 1794500000 ~dave real.test AKHQAB ACAAh :Dave";
  char buf[512];

  (void)s;
  assert_true(bxb_text_of(buf, sizeof(buf), 1, n, NULL) > 0);
  assert_string_equal(buf, "B ABAAC " SESS " H :dave 2 1794500000 ~dave "
                      "real.test AKHQAB ACAAh :Dave");
}

/* The line must survive the 510-byte cut whole up to its numeric: a text
 * that would pass BX_B_TEXT_MAX gives up bytes of the realname, the one
 * parameter a cut cannot turn into another, and says so. */
static void bxb_text_cuts_only_the_realname_to_fit(void **s)
{
  char n[700];
  char buf[700];
  char *parv[32];
  struct bounce_bxb b;
  int cut = 0;
  size_t len;
  char realname[200];
  char host[76];

  (void)s;
  memset(realname, 'r', sizeof(realname) - 1);
  realname[sizeof(realname) - 1] = '\0';
  memset(host, 'h', sizeof(host) - 1);
  host[sizeof(host) - 1] = '\0';
  snprintf(n, sizeof(n), "dave 2 1794500000 ~dave %s +irxhfCc "
           "xavier:1794000000 u@%s %s %s %s AKHQAB ACAAh :%s",
           host, host, host, host, host, realname);
  len = bxb_text_of(buf, sizeof(buf), 0, n, &cut);
  assert_int_equal(len, BX_B_TEXT_MAX);
  assert_int_equal(len, strlen(buf));
  assert_true(cut > 0);
  /* Whole up to the numeric, then what is left of the realname. */
  assert_int_equal(bxb_read_of(&b, buf, parv), 1);
  assert_string_equal(b.n_parv[b.n_parc - 2], "ACAAh");
  assert_string_equal(b.n_parv[b.n_parc - 3], "AKHQAB");
  assert_int_equal(strlen(b.n_parv[b.n_parc - 1]),
                   strlen(realname) - (size_t)cut);
}

/* An N that leaves no room even for an empty realname is not told at
 * all: a line cut inside its numeric names another client. */
static void bxb_text_is_not_made_when_the_n_cannot_fit(void **s)
{
  char n[900];
  char buf[900];
  char arg[120];
  int cut = 0;

  (void)s;
  memset(arg, 'h', sizeof(arg) - 1);
  arg[sizeof(arg) - 1] = '\0';
  snprintf(n, sizeof(n), "dave 2 1794500000 ~dave %s +irxhfCc "
           "xavier:1794000000 u@%s %s %s %s AKHQAB ACAAh :D",
           arg, arg, arg, arg, arg);
  buf[0] = 'x';
  assert_int_equal(bxb_text_of(buf, sizeof(buf), 0, n, &cut), 0);
  assert_string_equal(buf, "");
}

/* Nor from an N that lacks its fixed parameters, a ghost numeric or a
 * new numeric that is not a full YYXXX, a rebind onto the same numeric,
 * a missing session id, or a buffer too small for the cut.  Nor from
 * what a reader could not split back into the same N: more parameters
 * than an N has, or a blank inside one that is not the realname. */
static void bxb_text_is_not_made_from_a_broken_rebind(void **s)
{
  char whole[] = "dave 2 1794500000 ~dave real.test AKHQAB ACAAh :Dave";
  char shortn[] = "dave 2 1794500000 ~dave real.test ACAAh :Dave";
  char badnew[] = "dave 2 1794500000 ~dave real.test AKHQAB ACA_h :Dave";
  char same[] = "dave 2 1794500000 ~dave real.test AKHQAB ABAAC :Dave";
  char *parv[32];
  char buf[512];
  int parc;

  (void)s;
  assert_int_equal(bxb_text_of(buf, sizeof(buf), 0, shortn, NULL), 0);
  assert_int_equal(bxb_text_of(buf, sizeof(buf), 0, badnew, NULL), 0);
  assert_int_equal(bxb_text_of(buf, sizeof(buf), 0, same, NULL), 0);
  parc = split_as_the_parser(whole, parv);
  assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "AB_AC", SESS, 0,
                                   parc, parv, NULL), 0);
  assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", "", 0,
                                   parc, parv, NULL), 0);
  assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", NULL, 0,
                                   parc, parv, NULL), 0);
  assert_int_equal(bounce_bxb_text(buf, BX_B_TEXT_MAX, "ABAAC", SESS, 0,
                                   parc, parv, NULL), 0);
  assert_true(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                              parc, parv, NULL) > 0);
  {
    char *many[] = { "AC", "dave", "2", "1794500000", "~dave", "real.test",
                     "+irxhfCc", "a", "b", "c", "d", "e", "f", "g", "AKHQAB",
                     "ACAAh", "Dave", NULL };
    char *blank[] = { "AC", "dave", "2", "1794500000", "~dave", "real.test",
                      "+r", "xavier 1794000000", "AKHQAB", "ACAAh", "Dave",
                      NULL };

    assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                                     17, many, NULL), 0);
    assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                                     11, blank, NULL), 0);
    /* An empty parameter that is not the realname would be read as none:
     * every one behind it would be taken for the one before. */
    {
      char *empty[] = { "AC", "dave", "2", "1794500000", "", "real.test",
                        "AKHQAB", "ACAAh", "Dave", NULL };
      char *none[] = { "AC", "dave", "2", "1794500000", NULL, "real.test",
                       "AKHQAB", "ACAAh", "Dave", NULL };

      assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                                       9, empty, NULL), 0);
      assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                                       9, none, NULL), 0);
      /* An empty realname is told. */
      empty[4] = "~dave";
      empty[8] = "";
      assert_true(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                                  9, empty, NULL) > 0);
    }
    /* Fourteen parameters, the most an N has, are told. */
    many[14] = "ACAAh";
    many[15] = "Dave";
    many[13] = "AKHQAB";
    assert_true(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                                16, many, NULL) > 0);
  }
}

/* What a receiver reads back: the two numerics, the session, the state,
 * and the N shaped as a handler of N gets it (the nick first, the
 * realname last), so the functions that read an N read this one.  The
 * N's text is kept as it came, for passing the line on. */
static void bxb_read_gives_back_what_the_sender_wrote(void **s)
{
  char n[] = "dave 2 1794500000 ~dave real.test +irxf xavier:1794000000 "
             "vanity.example AKHQAB ACAAh :Dave of Test";
  char buf[512];
  char *parv[32];
  struct bounce_bxb b;
  struct bounce_n_hiding h;

  (void)s;
  assert_true(bxb_text_of(buf, sizeof(buf), 1, n, NULL) > 0);
  assert_int_equal(bxb_read_of(&b, buf, parv), 1);
  assert_string_equal(b.old_numeric, "ABAAC");
  assert_string_equal(b.new_numeric, "ACAAh");
  assert_string_equal(b.sessid, SESS);
  assert_int_equal(b.held, 1);
  assert_int_equal(b.n_parc, 12);   /* eleven parameters and slot 0 */
  assert_string_equal(b.n_parv[1], "dave");
  assert_string_equal(b.n_parv[3], "1794500000");
  assert_string_equal(b.n_parv[4], "~dave");
  assert_string_equal(b.n_parv[5], "real.test");
  assert_string_equal(b.n_parv[b.n_parc - 3], "AKHQAB");
  assert_string_equal(b.n_parv[b.n_parc - 1], "Dave of Test");
  assert_null(b.n_parv[b.n_parc]);
  bounce_n_hiding_read(&h, b.n_parc, b.n_parv);
  assert_int_equal(h.hidden, 1);
  assert_string_equal(h.fakehost, "vanity.example");
  assert_string_equal(b.n_text, "dave 2 1794500000 ~dave real.test +irxf "
                      "xavier:1794000000 vanity.example AKHQAB ACAAh "
                      ":Dave of Test");
}

/* The N of a hidden, logged-in user under a cloaking style names its
 * account, its cloaked host and its cloaked IP, and one with a sethost
 * and a fake host two more: fourteen parameters.  Split by the parser
 * behind the four of the rebind it would be cut at the fifteenth; as one
 * parameter it is read whole. */
static void bxb_read_takes_an_n_with_every_mode_argument(void **s)
{
  char n[] = "dave 2 1794500000 ~dave real.test +irxhfCc "
             "xavier:1794000000:kc0001 u@set.example vanity.example "
             "AB12.CD34.IP 9F.3E.IP AKHQAB ACAAh :Dave of Test";
  char buf[512];
  char *parv[32];
  struct bounce_bxb b;
  struct bounce_n_hiding h;

  (void)s;
  assert_true(bxb_text_of(buf, sizeof(buf), 0, n, NULL) > 0);
  assert_int_equal(bxb_read_of(&b, buf, parv), 1);
  assert_int_equal(b.n_parc, 15);   /* fourteen parameters and slot 0 */
  assert_string_equal(b.new_numeric, "ACAAh");
  assert_string_equal(b.n_parv[b.n_parc - 3], "AKHQAB");
  assert_string_equal(b.n_parv[b.n_parc - 1], "Dave of Test");
  bounce_n_hiding_read(&h, b.n_parc, b.n_parv);
  assert_int_equal(h.hidden, 1);
  assert_string_equal(h.fakehost, "vanity.example");
  assert_string_equal(h.cloakip, "9F.3E.IP");
}

static void bxb_read_takes_l_for_a_live_client(void **s)
{
  char line[] = "B ABAAC " SESS " L :dave 2 1794500000 ~dave real.test "
                "AKHQAB ACAAh :Dave";
  char *parv[32];
  struct bounce_bxb b;

  (void)s;
  assert_int_equal(bxb_read_of(&b, line, parv), 1);
  assert_int_equal(b.held, 0);
  assert_int_equal(b.n_parc, 9);
}

/* A line that is not whole changes nothing: the bare letter a server
 * without the handler passes on, a line cut short, an N that is not one
 * parameter, numerics that are not full YYXXX ones or name one client, a
 * state that is neither L nor H, an N of more parameters than an N has. */
static void bxb_read_refuses_a_line_that_is_not_whole(void **s)
{
  char bare[] = "B";
  char no_n[] = "B ABAAC " SESS " L";
  char cut_short[] = "B ABAAC " SESS " L :dave 2 1794500000 ~dave real.test "
                     "ACAAh :Dave";
  char split[] = "B ABAAC " SESS " L dave 2 1794500000 ~dave real.test "
                 "AKHQAB ACAAh :Dave";
  char bad_old[] = "B AB_AC " SESS " L :dave 2 1794500000 ~dave real.test "
                   "AKHQAB ACAAh :Dave";
  char bad_new[] = "B ABAAC " SESS " L :dave 2 1794500000 ~dave real.test "
                   "AKHQAB ACA :Dave";
  char same[] = "B ABAAC " SESS " L :dave 2 1794500000 ~dave real.test "
                "AKHQAB ABAAC :Dave";
  char state[] = "B ABAAC " SESS " X :dave 2 1794500000 ~dave real.test "
                 "AKHQAB ACAAh :Dave";
  char state2[] = "B ABAAC " SESS " LH :dave 2 1794500000 ~dave real.test "
                  "AKHQAB ACAAh :Dave";
  char too_many[] = "B ABAAC " SESS " L :dave 2 1794500000 ~dave real.test "
                    "+irxhfCc a b c d e f g AKHQAB ACAAh :Dave";
  char *parv[32];
  struct bounce_bxb b;

  (void)s;
  assert_int_equal(bxb_read_of(&b, bare, parv), 0);
  assert_int_equal(bxb_read_of(&b, no_n, parv), 0);
  assert_int_equal(bxb_read_of(&b, cut_short, parv), 0);
  assert_int_equal(bxb_read_of(&b, split, parv), 0);
  assert_int_equal(bxb_read_of(&b, bad_old, parv), 0);
  assert_int_equal(bxb_read_of(&b, bad_new, parv), 0);
  assert_int_equal(bxb_read_of(&b, same, parv), 0);
  assert_int_equal(bxb_read_of(&b, state, parv), 0);
  assert_int_equal(bxb_read_of(&b, state2, parv), 0);
  assert_int_equal(bxb_read_of(&b, too_many, parv), 0);
  {
    /* An N longer than a line can carry, handed in whole. */
    char longn[BX_B_TEXT_MAX + 80];
    char *lp[] = { "AB", "B", "ABAAC", SESS, "L", longn, NULL };
    int n = snprintf(longn, sizeof(longn),
                     "dave 2 1794500000 ~dave real.test AKHQAB ACAAh :");

    memset(longn + n, 'r', sizeof(longn) - 1 - (size_t)n);
    longn[sizeof(longn) - 1] = '\0';
    assert_int_equal(bounce_bxb_read(&b, 6, lp), 0);
    /* One that just fits is read. */
    longn[BX_B_TEXT_MAX] = '\0';
    assert_int_equal(bounce_bxb_read(&b, 6, lp), 1);
  }
}

/* A realname is the N's last parameter whatever it holds: nothing, a
 * colon first, blanks before, inside and after.  It comes back as it
 * went. */
static void bxb_read_gives_back_any_realname(void **s)
{
  static const char *const names[] = { "", ":) smile", "  two  blanks ", ":" };
  size_t i;

  (void)s;
  for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    char n[128], buf[512];
    char *parv[32];
    struct bounce_bxb b;
    int cut = -1;

    snprintf(n, sizeof(n), "dave 2 1794500000 ~dave real.test AKHQAB ACAAh "
             ":%s", names[i]);
    assert_true(bxb_text_of(buf, sizeof(buf), 0, n, &cut) > 0);
    assert_int_equal(cut, 0);
    assert_int_equal(bxb_read_of(&b, buf, parv), 1);
    assert_int_equal(b.n_parc, 9);
    assert_string_equal(b.n_parv[b.n_parc - 1], names[i]);
    assert_string_equal(b.new_numeric, "ACAAh");
  }
}

/* Blanks in front of the N and between its parameters part nothing new:
 * it is read as the parser reads a line, and its text is kept as it
 * came, for passing the line on. */
static void bxb_read_skips_blanks_as_the_parser_does(void **s)
{
  char line[] = "B ABAAC " SESS " L :  dave 2  1794500000 ~dave real.test "
                "AKHQAB  ACAAh :Dave";
  char *parv[32];
  struct bounce_bxb b;

  (void)s;
  assert_int_equal(bxb_read_of(&b, line, parv), 1);
  assert_int_equal(b.n_parc, 9);
  assert_string_equal(b.n_parv[1], "dave");
  assert_string_equal(b.n_parv[3], "1794500000");
  assert_string_equal(b.new_numeric, "ACAAh");
  assert_string_equal(b.n_text, "  dave 2  1794500000 ~dave real.test "
                      "AKHQAB  ACAAh :Dave");
}

/* Fifteen parameters, the most the parser hands the handler of an N,
 * are read. */
static void bxb_read_takes_fifteen_parameters(void **s)
{
  char line[] = "B ABAAC " SESS " L :dave 2 1794500000 ~dave real.test "
                "+irxhfCc a b c d e f AKHQAB ACAAh :Dave";
  char *parv[32];
  struct bounce_bxb b;

  (void)s;
  assert_int_equal(bxb_read_of(&b, line, parv), 1);
  assert_int_equal(b.n_parc, 16);
  assert_string_equal(b.new_numeric, "ACAAh");
  assert_string_equal(b.n_parv[15], "Dave");
  assert_null(b.n_parv[16]);
}

/* The room is counted to the byte: an N that leaves room for the " :"
 * of its realname and nothing more is told with an empty one; one byte
 * longer and it is not told. */
static void bxb_text_fits_to_the_last_byte(void **s)
{
  char n[700], buf[700], host[500];
  char *parv[32];
  struct bounce_bxb b;
  size_t fill = BX_B_TEXT_MAX
                - strlen("B ABAAC " SESS " L :dave 2 1794500000 ~dave  "
                         "AKHQAB ACAAh :");
  int cut = 0;

  (void)s;
  assert_true(fill + 2 < sizeof(host));
  memset(host, 'h', fill);
  host[fill] = '\0';
  snprintf(n, sizeof(n), "dave 2 1794500000 ~dave %s AKHQAB ACAAh :Dave",
           host);
  assert_int_equal(bxb_text_of(buf, sizeof(buf), 0, n, &cut),
                   BX_B_TEXT_MAX);
  assert_int_equal(cut, 4);
  assert_int_equal(bxb_read_of(&b, buf, parv), 1);
  assert_string_equal(b.n_parv[b.n_parc - 1], "");
  assert_string_equal(b.new_numeric, "ACAAh");

  host[fill] = 'h';
  host[fill + 1] = '\0';
  snprintf(n, sizeof(n), "dave 2 1794500000 ~dave %s AKHQAB ACAAh :Dave",
           host);
  cut = 7;
  assert_int_equal(bxb_text_of(buf, sizeof(buf), 0, n, &cut), 0);
  assert_string_equal(buf, "");
  assert_int_equal(cut, 0);
}

/* Nor is a text made into no buffer, or under a session id a reader
 * could not take for one parameter: a blank in it, or one longer than a
 * line. */
static void bxb_text_is_not_made_into_nothing_or_under_a_broken_id(void **s)
{
  char whole[] = "dave 2 1794500000 ~dave real.test AKHQAB ACAAh :Dave";
  char longid[560];
  char *parv[32];
  char buf[700];
  int parc = split_as_the_parser(whole, parv);

  (void)s;
  assert_int_equal(bounce_bxb_text(NULL, sizeof(buf), "ABAAC", SESS, 0,
                                   parc, parv, NULL), 0);
  buf[0] = 'x';
  assert_int_equal(bounce_bxb_text(buf, 0, "ABAAC", SESS, 0,
                                   parc, parv, NULL), 0);
  assert_int_equal(buf[0], 'x');
  assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", "AaKC 8lbt", 0,
                                   parc, parv, NULL), 0);
  assert_string_equal(buf, "");
  memset(longid, 'i', sizeof(longid) - 1);
  longid[sizeof(longid) - 1] = '\0';
  buf[0] = 'x';
  assert_int_equal(bounce_bxb_text(buf, sizeof(buf), "ABAAC", longid, 0,
                                   parc, parv, NULL), 0);
  assert_string_equal(buf, "");
  assert_true(bounce_bxb_text(buf, sizeof(buf), "ABAAC", SESS, 0,
                              parc, parv, NULL) > 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(bx_event_region_of_this_line),
    cmocka_unit_test(bx_event_region_time_wins_over_the_decode),
    cmocka_unit_test(bx_event_region_without_time_takes_the_decode),
    cmocka_unit_test(bx_event_region_without_tags_gives_none),
    cmocka_unit_test(bx_event_tagless_region_time_wins),
    cmocka_unit_test(bx_event_other_lines_region_is_not_used),
    cmocka_unit_test(bx_event_stale_stash_is_not_used),
    cmocka_unit_test(bx_event_no_region_from_an_older_sender),
    cmocka_unit_test(bx_event_star_line_has_no_event),
    cmocka_unit_test(bx_event_pre_repack_id_has_no_time),
    cmocka_unit_test(bx_event_replay_uses_the_kept_copy),
    cmocka_unit_test(bxm_start_ctags_prefers_the_region),
    cmocka_unit_test(bxm_body_ctags_only_whole),
    cmocka_unit_test(away_remote_primary_present_hides_a_star),
    cmocka_unit_test(away_remote_primary_away_with_a_star_is_its_text),
    cmocka_unit_test(away_all_star_is_star),
    cmocka_unit_test(connect_activity_unless_declared_away),
    cmocka_unit_test(bsa_keeps_the_holders_time),
    cmocka_unit_test(la_clamp_never_past_our_clock),
    cmocka_unit_test(la_merge_grows_and_clamps),
    cmocka_unit_test(promote_is_never_activity),
    cmocka_unit_test(device_starts_at_the_sessions_time),
    cmocka_unit_test(ta_value_is_a_total_and_an_optional_start),
    cmocka_unit_test(open_stretch_shown_is_ours_or_the_one_stated),
    cmocka_unit_test(activity_emit_due_rule),
    cmocka_unit_test(n_hiding_of_an_n_without_modes_is_nothing),
    cmocka_unit_test(n_hiding_reads_plus_x),
    cmocka_unit_test(n_hiding_reads_each_argument_in_the_strings_order),
    cmocka_unit_test(n_hiding_never_takes_the_ip_for_an_argument),
    cmocka_unit_test(bxb_text_is_the_rebind_and_the_n_as_it_arrived),
    cmocka_unit_test(bxb_text_says_h_for_a_client_held_on_its_server),
    cmocka_unit_test(bxb_text_cuts_only_the_realname_to_fit),
    cmocka_unit_test(bxb_text_is_not_made_when_the_n_cannot_fit),
    cmocka_unit_test(bxb_text_fits_to_the_last_byte),
    cmocka_unit_test(bxb_text_is_not_made_into_nothing_or_under_a_broken_id),
    cmocka_unit_test(bxb_read_gives_back_any_realname),
    cmocka_unit_test(bxb_read_skips_blanks_as_the_parser_does),
    cmocka_unit_test(bxb_read_takes_fifteen_parameters),
    cmocka_unit_test(bxb_text_is_not_made_from_a_broken_rebind),
    cmocka_unit_test(bxb_read_gives_back_what_the_sender_wrote),
    cmocka_unit_test(bxb_read_takes_an_n_with_every_mode_argument),
    cmocka_unit_test(bxb_read_takes_l_for_a_live_client),
    cmocka_unit_test(bxb_read_refuses_a_line_that_is_not_whole),
    cmocka_unit_test(install_never_invents_now_on_a_replica),
    cmocka_unit_test(peer_device_starts_unknown_when_the_session_is),
    cmocka_unit_test(attach_restates_our_primary_live_or_held),
    cmocka_unit_test(away_unknown_member_counts_present),
    cmocka_unit_test(away_without_text_is_never_back),
    cmocka_unit_test(away_newest_text_wins),
    cmocka_unit_test(away_time_ties_go_to_the_lower_index),
    cmocka_unit_test(away_untimed_ranks_below_timed),
    cmocka_unit_test(away_first_showing_reuses_the_event),
    cmocka_unit_test(away_report_time_live_or_bursting),
    cmocka_unit_test(away_role_is_the_holders),
    cmocka_unit_test(barrier_token_names_the_link_serial),
    cmocka_unit_test(barrier_matching_pong_ends_it),
    cmocka_unit_test(barrier_wrong_token_is_not_ours),
    cmocka_unit_test(barrier_not_pending_matches_nothing),
    cmocka_unit_test(barrier_asll_pong_is_not_ours),
    cmocka_unit_test(barrier_our_name_is_not_ours),
    cmocka_unit_test(merge_window_opens_at_link_up_for_an_aware_link),
    cmocka_unit_test(merge_window_closes_at_pong_and_link_gone),
    cmocka_unit_test(merge_decide_from_a_window_link_is_a_merge_line),
    cmocka_unit_test(merge_line_defers),
    cmocka_unit_test(merge_local_decides_now),
    cmocka_unit_test(merge_promote_flushes_a_pending_merge),
    cmocka_unit_test(merge_pong_decides_its_pending_once),
    cmocka_unit_test(merge_link_gone_decides_its_pending),
    cmocka_unit_test(merge_link_up_touches_no_record),
    cmocka_unit_test(merge_b5c_sequence),
    cmocka_unit_test(away_present_and_away_is_present),
    cmocka_unit_test(away_parse_report_states),
    cmocka_unit_test(away_parse_report_text),
    cmocka_unit_test(away_parse_report_garbage),
    cmocka_unit_test(away_parse_caps_the_text),
    cmocka_unit_test(away_parse_line),
    cmocka_unit_test(burst_gate_passes_kill_and_squit),
    cmocka_unit_test(burst_gate_passes_end_of_burst),
    cmocka_unit_test(burst_gate_holds_ban_changes),
    cmocka_unit_test(burst_gate_holds_what_the_burst_carries),
    cmocka_unit_test(burst_gate_matches_whole_tokens_only),
    cmocka_unit_test(choose_no_session_is_none),
    cmocka_unit_test(choose_another_keycloak_user_in_use_refuses),
    cmocka_unit_test(choose_ends_the_leftover_then_reads_the_rest),
    cmocka_unit_test(choose_our_held_ghost),
    cmocka_unit_test(choose_best_held_keeps_its_order),
    cmocka_unit_test(choose_held_on_another_server),
    cmocka_unit_test(choose_require_tls_refuses_every_attach),
    cmocka_unit_test(choose_passes_over_a_full_held_session),
    cmocka_unit_test(choose_drops_garbage_and_looks_again),
    cmocka_unit_test(choose_live_sessions),
    cmocka_unit_test(choose_keeps_the_live_verdict_for_a_failed_revive),
    cmocka_unit_test(choose_waits_for_an_announced_primary),
    cmocka_unit_test(choose_waits_for_a_crossed_promote),
    cmocka_unit_test(plan_waits_for_an_announced_primary),
    cmocka_unit_test(plan_member_is_noop),
    cmocka_unit_test(plan_waits_out_a_burst),
    cmocka_unit_test(plan_follows_the_chooser),
    cmocka_unit_test(plan_checks_the_primary_it_joins),
    cmocka_unit_test(hold_on_never_ends_another_keycloak_users_session),
    cmocka_unit_test(plan_classes_and_names),
    cmocka_unit_test(tail_final_letter_wins),
    cmocka_unit_test(device_tells_the_holder_when_plus_b_stands),
    cmocka_unit_test(registration_routes),
    cmocka_unit_test(choose_never_joins_a_primary_of_another_identity),
    cmocka_unit_test(plan_refuses_a_primary_of_another_identity),
    cmocka_unit_test(plan_refuses_a_member_of_another_identitys_session),
    cmocka_unit_test(registration_and_hold_on_agree),
    cmocka_unit_test(a_failed_revive_goes_on_by_the_live_session_answer),
    cmocka_unit_test(a_plaintext_login_is_beside_never_refused_for_tls),
    cmocka_unit_test(swap_survivor_takes_the_faces_channel),
    cmocka_unit_test(reconcile_demote_converts_nothing),
    cmocka_unit_test(swap_skips_what_no_server_holds_as_the_sessions),
    cmocka_unit_test(swap_keeps_the_survivors_own_membership),
    cmocka_unit_test(swap_kicks_from_a_tls_only_channel_a_plaintext_session),
    cmocka_unit_test(swap_kicks_from_an_oper_or_admin_channel_a_survivor_without_it),
    cmocka_unit_test(a_held_swap_takes_what_it_would_kick),
    cmocka_unit_test(an_untold_membership_waits_while_its_side_is_held),
    cmocka_unit_test(an_untold_membership_judged_at_a_lost_timestamp_follows_the_winner),
    cmocka_unit_test(an_untold_membership_not_judged_follows_the_swap_rule),
    cmocka_unit_test(an_untold_membership_no_device_follows_into_is_dropped),
    cmocka_unit_test(an_untold_membership_its_own_server_named_is_never_kicked),
    cmocka_unit_test(an_untold_membership_is_kicked_while_our_burst_is_held_back),
    cmocka_unit_test(swap_membership_matrix),
    cmocka_unit_test(repoint_takes_an_alias_of_the_outgoing_client),
    cmocka_unit_test(repoint_takes_a_roster_alias_that_follows_nobody),
    cmocka_unit_test(repoint_leaves_a_primaryless_alias_of_no_roster),
    cmocka_unit_test(repoint_leaves_a_roster_numeric_of_another_session),
    cmocka_unit_test(repoint_leaves_another_copys_device),
    cmocka_unit_test(repoint_never_takes_another_account_or_keycloak_user),
    cmocka_unit_test(repoint_never_takes_a_user_or_the_new_primary),
    cmocka_unit_test(repoint_selection_matrix),
    cmocka_unit_test(orphan_sweep_never_touches_a_remote_alias),
    cmocka_unit_test(alias_following_a_primary_is_no_orphan),
    cmocka_unit_test(orphan_follows_its_records_primary),
    cmocka_unit_test(orphan_with_no_primary_anywhere_leaves),
    cmocka_unit_test(orphan_never_follows_another_keycloak_user),
    cmocka_unit_test(bsx_ends_the_holders_device),
    cmocka_unit_test(bsx_ends_a_device_only_on_every_fact),
    cmocka_unit_test(kill_ends_every_device),
    cmocka_unit_test(retire_ends_only_its_own_copy),
    cmocka_unit_test(bans_and_services_are_punitive),
    cmocka_unit_test(connection_faults_are_not),
    cmocka_unit_test(a_fault_on_a_primary_goes_through_the_disconnect_rule),
    cmocka_unit_test(a_ban_on_a_primary_ends_the_session),
    cmocka_unit_test(a_ban_on_a_device_ends_the_session_through_our_primary),
    cmocka_unit_test(a_fault_on_a_device_is_its_own_exit),
    cmocka_unit_test(a_forced_exit_in_no_session_is_plain),
    cmocka_unit_test(a_ban_on_a_device_of_a_remote_primary_goes_to_its_holder),
    cmocka_unit_test(a_device_killing_its_own_primary_goes_last),
    cmocka_unit_test(a_killer_outside_the_session_is_left_alone),
    cmocka_unit_test(a_primary_killing_itself_is_the_victim),
    cmocka_unit_test(a_kill_that_ends_no_session_takes_no_killer),
    cmocka_unit_test(a_remote_killer_is_its_own_servers),
    cmocka_unit_test(the_killer_goes_last_only_on_every_fact),
    cmocka_unit_test(a_killed_device_of_our_primary_ends_the_session_here),
    cmocka_unit_test(a_killed_device_of_a_remote_primary_leaves_it_to_its_server),
    cmocka_unit_test(a_primary_already_leaving_is_not_exited_again),
    cmocka_unit_test(member_end_letters_round_trip),
    cmocka_unit_test(an_unknown_member_end_letter_is_refused),
    cmocka_unit_test(a_member_end_goes_to_the_holder),
    cmocka_unit_test(the_holder_ends_it_here),
    cmocka_unit_test(an_older_holder_gets_our_copys_end),
    cmocka_unit_test(bse_on_the_holder_ends_it),
    cmocka_unit_test(bse_on_the_way_is_passed_on),
    cmocka_unit_test(bse_never_goes_back_or_to_a_server_that_drops_it),
    cmocka_unit_test(bse_with_no_record_or_an_unknown_kind_is_dropped),
    cmocka_unit_test(bse_returned_to_the_device_our_promote_handed_it_to),
    cmocka_unit_test(bse_return_only_on_the_full_conjunction),
    cmocka_unit_test(bse_never_returned_for_an_unknown_kind_no_record_our_primary_or_not_toward_the_sender),
    cmocka_unit_test(end_note_r_overrides),
    cmocka_unit_test(wait_entry_stays_while_its_record_is_unnamed),
    cmocka_unit_test(wait_entry_with_a_later_end_gets_its_own_drain),
    cmocka_unit_test(wait_entry_goes_when_its_wait_ends_or_its_record_is_named),
    cmocka_unit_test(a_disconnect_keeps_the_live_primary),
    cmocka_unit_test(a_reset_takes_the_primary),
    cmocka_unit_test(a_held_ghost_leaves_with_any_end),
    cmocka_unit_test(the_asking_connection_is_never_exited_under_its_command),
    cmocka_unit_test(a_held_ghost_leaves_even_as_the_handled_connection),
    cmocka_unit_test(a_remote_primary_is_never_exited_here),
    cmocka_unit_test(a_detach_of_an_enforced_session_is_refused),
    cmocka_unit_test(only_a_detach_is_ever_refused),
    cmocka_unit_test(each_end_has_its_commands_side_effects),
    cmocka_unit_test(a_carried_end_has_its_side_effects_at_the_holder),
    cmocka_unit_test(a_resolved_ghost_is_admitted),
    cmocka_unit_test(a_resolve_never_installs_a_device_or_another_client_of_ours),
    cmocka_unit_test(an_end_takes_a_device_of_the_session),
    cmocka_unit_test(an_end_leaves_a_device_it_cannot_tie_to_the_session),
    cmocka_unit_test(a_kept_session_is_announced_again_to_a_hold_mark_link),
    cmocka_unit_test(a_ban_never_promotes_a_fault_never_ends),
    cmocka_unit_test(crossed_promote_another_device_takes_over),
    cmocka_unit_test(crossed_promote_with_no_device_left_ends),
    cmocka_unit_test(crossed_promote_is_only_the_promoters),
    cmocka_unit_test(crossed_promote_needs_an_active_record),
    cmocka_unit_test(crossed_promote_seen_from_the_middle_keeps_the_device),
    cmocka_unit_test(crossed_promote_noted_end_takes_precedence),
    cmocka_unit_test(bxp_to_a_departed_device_keeps_the_old_face),
    cmocka_unit_test(bxp_keeps_only_the_lines_own_recorded_face),
    cmocka_unit_test(bxp_from_a_crossed_face_follows_the_kept_primary),
    cmocka_unit_test(bxp_double_cross_renumbers_the_noted_face),
    cmocka_unit_test(bxp_with_a_short_numeric_is_never_forwarded),
    cmocka_unit_test(bxp_with_a_character_outside_the_alphabet_is_never_forwarded),
    cmocka_unit_test(bx_numeric_is_five_characters_of_the_alphabet),
    cmocka_unit_test(bxp_with_both_clients_known_is_the_usual_path),
    cmocka_unit_test(crossed_note_absent_is_none),
    cmocka_unit_test(crossed_note_on_the_kept_primary_acts),
    cmocka_unit_test(crossed_note_on_a_replaced_slot_is_stale),
    cmocka_unit_test(backstop_without_a_note_does_nothing),
    cmocka_unit_test(backstop_waits_for_the_holder),
    cmocka_unit_test(backstop_ends_the_kept_copy_after_the_wait),
    cmocka_unit_test(backstop_never_ends_a_replaced_slot),
    cmocka_unit_test(install_of_another_client_retracts_the_noted_face),
    cmocka_unit_test(install_retracts_nothing_otherwise),
    cmocka_unit_test(behind_the_departing_server_or_it),
    cmocka_unit_test(not_behind_it),
    cmocka_unit_test(behind_walk_null_and_broken_trees),
    cmocka_unit_test(squit_readies_a_session_whose_primary_left),
    cmocka_unit_test(squit_leaves_a_session_whose_primary_stays),
    cmocka_unit_test(squit_goes_by_the_origin_without_a_primary),
    cmocka_unit_test(hold_expiry_ends_only_our_held_ghost),
    cmocka_unit_test(hold_expiry_never_acts_on_another_holders_primary),
    cmocka_unit_test(hold_expiry_without_a_primary),
    cmocka_unit_test(held_copy_yields_to_a_visible_live_copy),
    cmocka_unit_test(held_copy_keeps_otherwise),
    cmocka_unit_test(bsx_keeps_a_record_we_hold),
    cmocka_unit_test(bsx_ends_a_record_held_elsewhere),
    cmocka_unit_test(bsa_installs_the_senders_primary),
    cmocka_unit_test(bsa_never_installs_an_alias_or_a_roster_member),
    cmocka_unit_test(bsa_never_replaces_our_primary_or_held_ghost),
    cmocka_unit_test(bsa_never_installs_a_client_of_ours),
    cmocka_unit_test(bsa_keeps_the_numeric_of_a_client_not_known_here),
    cmocka_unit_test(bsa_every_input),
    cmocka_unit_test(bsd_naming_an_unknown_client_never_holds_a_primary_we_can_see),
    cmocka_unit_test(bsa_in_a_burst_never_renumbers_a_primary_we_can_see),
    cmocka_unit_test(bsa_seen_primary_rule_needs_every_fact),
    cmocka_unit_test(record_mark_is_the_homes_own_computation),
    cmocka_unit_test(record_mark_is_none_without_a_record_that_names_the_client),
    cmocka_unit_test(bsa_attach_elsewhere_makes_our_held_copy_yield),
    cmocka_unit_test(bsa_yield_needs_every_fact),
    cmocka_unit_test(bsd_applies_to_a_slot_not_ours),
    cmocka_unit_test(bsd_never_rewrites_a_slot_of_ours),
    cmocka_unit_test(bsd_of_another_keycloak_user_only_passes_on),
    cmocka_unit_test(bsd_reannounces_only_over_a_live_slot),
    cmocka_unit_test(bsd_reannounces_only_toward_a_hold_mark_link),
    cmocka_unit_test(bxp_applies_to_a_slot_not_ours),
    cmocka_unit_test(bxp_renumbers_our_own_face),
    cmocka_unit_test(bxp_never_repoints_our_live_primary),
    cmocka_unit_test(bxp_over_our_held_ghost_yields),
    cmocka_unit_test(bxp_naming_our_slot_as_new_never_yields),
    cmocka_unit_test(known_alias_of_another_direction_is_not_the_lines),
    cmocka_unit_test(own_alias_follows_our_primary),
    cmocka_unit_test(another_copys_device_is_not_ours),
    cmocka_unit_test(alias_of_no_known_primary_is_ours),
    cmocka_unit_test(hold_expiry_counts_only_own_aliases),
    cmocka_unit_test(disconnect_without_facts_exits),
    cmocka_unit_test(disconnect_guards_keep_nothing),
    cmocka_unit_test(disconnect_tries_a_device_here_first),
    cmocka_unit_test(disconnect_then_a_device_elsewhere),
    cmocka_unit_test(disconnect_with_no_device_follows_the_preference),
    cmocka_unit_test(disconnect_never_leaves_a_device_behind),
    cmocka_unit_test(known_alias_as_announced_is_kept),
    cmocka_unit_test(known_alias_follows_the_line),
    cmocka_unit_test(bxp_yields_only_to_another_client),
    cmocka_unit_test(hold_stamp_covers_every_input),
    cmocka_unit_test(hold_mark_letters_are_the_wire_letters),
    cmocka_unit_test(hold_mark_valid_only_for_the_three_letters),
    cmocka_unit_test(trust_path_direct_link),
    cmocka_unit_test(trust_path_multi_hop),
    cmocka_unit_test(trust_path_direct_link_is_mutual),
    cmocka_unit_test(alias_filing_prefers_the_named_id),
    cmocka_unit_test(alias_filing_then_the_primarys_session),
    cmocka_unit_test(alias_filing_account_only_for_a_mirrored_id),
    cmocka_unit_test(promote_session_prefers_the_named_id),
    cmocka_unit_test(promote_session_by_the_old_primary_needs_both_keys),
    cmocka_unit_test(aware_link_never_knows),
    cmocka_unit_test(gated_link_knows_nothing),
    cmocka_unit_test(own_direction_excluded),
    cmocka_unit_test(legacy_link_may_know_whatever_is_recorded),
    cmocka_unit_test(only_a_plain_legacy_link_knows),
    cmocka_unit_test(demote_runs_when_every_guard_holds),
    cmocka_unit_test(no_facts_is_refused),
    cmocka_unit_test(reconcile_skips_a_candidate_homed_on_legacy),
    cmocka_unit_test(demote_refuses_a_legacy_home),
    cmocka_unit_test(demote_guards_on_the_face),
    cmocka_unit_test(demote_guards_on_the_session),
    cmocka_unit_test(finish_needs_the_new_primary),
    cmocka_unit_test(finish_needs_the_face_logged_in),
    cmocka_unit_test(finish_needs_the_new_primary_on_the_account),
    cmocka_unit_test(finish_needs_the_session),
    cmocka_unit_test(finish_needs_the_session_on_the_account),
    cmocka_unit_test(finish_needs_the_slot_empty),
    cmocka_unit_test(finish_needs_the_demoted_alias),
    cmocka_unit_test(finish_refuses_another_keycloak_user),
    cmocka_unit_test(another_keycloak_user_is_refused_first),
    cmocka_unit_test(a_plan_yes_carries_through_the_finish),
    cmocka_unit_test(every_bar_has_a_name),
    cmocka_unit_test(merge_winner_refuses_whatever_its_own_demote_could_do),
    cmocka_unit_test(merge_loser_swaps_only_when_its_demote_can_run),
    cmocka_unit_test(merge_of_another_keycloak_user_is_classic_on_both_sides),
    cmocka_unit_test(merge_loser_with_a_dying_primary_is_classic),
  };
  return cmocka_run_group_tests(tests, NULL, NULL);
}
