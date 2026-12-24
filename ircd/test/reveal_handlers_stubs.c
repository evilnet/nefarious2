/*
 * reveal_handlers_stubs.c - what reveal_handlers_cmocka links against and
 * never reaches.  s_user.c's NICK code (set_nick_name_device) also
 * introduces a client a server names (register_user(), set_user_mode())
 * and takes a connection's first NICK; the suite only renames users that
 * exist, so everything those branches reach is here: kept apart from the
 * test, out of reach of the headers that declare it, each failing the
 * case if called.  With them: the bouncer and session lookups a NICK or
 * a departure makes only for a user with an account or a session id (the
 * suite's users have neither), and the channel hash's add (no case
 * creates a channel by name).
 * One case does call register_user(), for a login the bouncer puts
 * beside its account's session, up to the 433 that answers the session's
 * nick: the seven lookups on that way are the test's own (they fail any
 * other case); everything past the nick check is still here.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

/* Data the unreached code names: never read here; room enough for it. */
char creation[64], version[64];
char current_load[256];
int max_client_count, max_connection_count;

#define NEVER(name) \
  int name(void) { fail_msg(#name " called"); return 0; }
NEVER(account_id_valid)
NEVER(add_client_to_list)
NEVER(auth_set_nick)
NEVER(authtoken_send_servicelist)
NEVER(away_apply)
NEVER(away_notify_channel)
NEVER(bounce_alias_untrack)
NEVER(bounce_away_merge_link_gone)
NEVER(bounce_broadcast)
NEVER(bounce_clear_legacy_faces_for_peer)
NEVER(bounce_defer_registration)
NEVER(bounce_destroy)
NEVER(bounce_device_killed)
NEVER(bounce_emit_alias_update)
NEVER(bounce_end_asker_applies)
NEVER(bounce_end_replaced_session)
NEVER(bounce_execute_squit_promotions)
NEVER(bounce_find_by_account)
NEVER(bounce_free_temp_client)
NEVER(bounce_hold_on)
NEVER(bounce_hold_on_acts)
NEVER(bounce_hold_on_fail)
NEVER(bounce_hold_on_plan_for)
NEVER(bounce_hold_on_refused)
NEVER(bounce_hold_tail_step)
NEVER(bounce_is_draining_registration)
NEVER(bounce_is_pending_registration)
NEVER(bounce_kill_session)
NEVER(bounce_member_end)
NEVER(bounce_member_end_route)
NEVER(bounce_peer_sessid_clear_for_server)
NEVER(bounce_prepare_squit_promotions)
NEVER(bounce_promote_alias)
NEVER(bounce_rebind_kc_conflict)
NEVER(bounce_relay_ask_after_squit)
NEVER(bounce_relay_ask_leaving)
NEVER(bounce_revive)
NEVER(bounce_schedule_registration_drain)
NEVER(bounce_send_channel_state)
NEVER(bounce_session_clear_legacy_face)
NEVER(bounce_session_has_live_alias)
NEVER(bounce_session_kc_id)
NEVER(bounce_session_listed)
NEVER(bounce_session_persist_now)
NEVER(bounce_session_primary_is_identity)
NEVER(bounce_set_n_sessid_hint)
NEVER(bounce_setup_local_alias)
NEVER(bounce_sync_session_snomask)
NEVER(bounce_sync_session_umodes)
NEVER(bounce_tls_login_beside)
NEVER(bounce_tls_login_note)
NEVER(bounce_tls_refused)
NEVER(bounce_unmirrored_clear_for_server)
NEVER(cap_sasl_registered)
NEVER(chathistory_fed_cleanup_link)
NEVER(clear_privs)
NEVER(clear_server_ad)
NEVER(client_get_hidehostcomponents)
NEVER(client_set_privs)
NEVER(count_unknowns_underflow)
NEVER(det_confs_butmask)
NEVER(fakelag_grant)
NEVER(find_except_conf)
NEVER(find_shost_conf)
NEVER(fwd_label_server_gone)
NEVER(get_client_class)
NEVER(get_client_conf)
NEVER(hAddChannel)
NEVER(hidehost_ipv4)
NEVER(hidehost_ipv6)
NEVER(hidehost_normalhost)
NEVER(IPcheck_connect_succeeded)
NEVER(IPcheck_disconnect)
NEVER(IPcheck_login_refund)
NEVER(m_join)
NEVER(m_lusers)
NEVER(make_client)
NEVER(metadata_account_get_version)
NEVER(metadata_account_write)
NEVER(metadata_announce_registered)
NEVER(metadata_burst_self_to_client)
NEVER(metadata_client_memory_set)
NEVER(metadata_load_account)
NEVER(metadata_mode_sync_restore)
NEVER(metadata_prereg_move)
NEVER(motd_signon)
NEVER(msgq_vmake)
NEVER(pending_bx_cleanup_link)
NEVER(pending_rename_server_exit)
NEVER(persistence_replay_enabled_for)
NEVER(persistence_send_status)
NEVER(presence_anchor_transfer)
NEVER(presence_burst_sync_link_gone)
NEVER(readmarker_ephemeral_purge)
NEVER(remove_dlink)
NEVER(replay_cancel)
NEVER(replay_start_catchup)
NEVER(s2s_bxm_cleanup_link)
NEVER(s2s_multiline_cleanup_link)
NEVER(save_tunefile)
NEVER(shun_lookup)
NEVER(ssl_get_cipher)
NEVER(ssl_get_verify_result)
NEVER(timer_del)
NEVER(uping_cancel)
NEVER(webpush_note_key_seen)
NEVER(websocket_set_close)

/* What the exit of a user of ours calls, and no case looks at. */
#define QUIET(name) void *name(void) { return NULL; }
QUIET(abort_sasl)
QUIET(bounce_get_session)
QUIET(bounce_null_alias_primary_pointing_at)
QUIET(bounce_null_hs_client_pointing_at)
QUIET(bounce_relay_kept_left)
QUIET(chathistory_forget_client)
QUIET(close_connection)
QUIET(del_list_watch)
QUIET(del_marks)
QUIET(ephemeral_purge_session)
QUIET(fwd_label_cleanup)
QUIET(pending_rename_client_exit)
QUIET(remove_client_from_list)
QUIET(replay_forget)
QUIET(s2s_multiline_cleanup_sender)
QUIET(sasl_session_free)
QUIET(update_load)
void *GlobalClientList;
