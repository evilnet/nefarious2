/*
 * session_identity_stubs.c - what session_identity_cmocka links against
 * and does not look at.  The suite keeps the parts of bouncer_session.c
 * its cases call (--gc-sections); those name code no case runs -- the
 * channel and away code of an attach, the oper privileges of a restore --
 * and everything that code would call is here: kept apart from the test,
 * out of reach of the headers that declare it, each failing the case if
 * called (NEVER).  What an attach or a revive does call and no case
 * reads -- the welcome, the socket that changes hands -- does nothing
 * (QUIET).
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

/* Data that code names (the load figures, the build's date and version
 * of a welcome): nothing a case reads; room enough for it. */
char current_load[256];
char creation[64];
char version[64];

/* The random bytes of a session token: any will do, as long as two
 * tokens differ. */
int RAND_bytes(unsigned char *buf, int num)
{
  static unsigned char next = 17;
  int i;

  for (i = 0; i < num; i++)
    buf[i] = next += 37;
  return 1;
}

#define NEVER(name) \
  int name(void) { fail_msg(#name " called"); return 0; }
NEVER(add_client_to_list)
NEVER(add_user_to_channel)
NEVER(away_notify_common)
NEVER(away_send_to_servers)
NEVER(batch_ref_make)
NEVER(channel_authusers_add)
NEVER(channel_recv_member_changed)
NEVER(check_status_watch)
NEVER(clear_privs)
NEVER(client_set_privs)
NEVER(close_connection)
NEVER(del_list_watch)
NEVER(do_nick_name)
NEVER(find_member_link)
NEVER(format_batch_open_tags_delivered)
NEVER(free_link)
NEVER(generate_msgid)
NEVER(hAddClient)
NEVER(history_event_time_ms)
NEVER(hSeekChannel)
NEVER(hSeekClient)
NEVER(IPcheck_disconnect)
NEVER(m_nick)
NEVER(make_client)
NEVER(make_link)
NEVER(make_user)
NEVER(member_ban_cache_clear)
NEVER(metadata_account_write)
NEVER(metadata_clear_client_memory)
NEVER(nick_device_request)
NEVER(protocol_violation)
NEVER(remove_client_from_list)
NEVER(remove_user_from_all_channels)
NEVER(remove_user_from_channel)
NEVER(save_tunefile)
NEVER(send_multiline_fallback)
NEVER(send_umode)
NEVER(sendcmdto_common_channels_but_session)
NEVER(sendcmdto_common_channels_capab_butone)
NEVER(sendcmdto_one_delivery)
NEVER(sendcmdto_one_region)
NEVER(sendcmdto_one_tags)
NEVER(sendcmdto_set_client_event)
NEVER(sendcmdto_set_client_msgid)
NEVER(sendcmdto_set_s2s_tags)
NEVER(sendcmdto_stash_is_current)
NEVER(sendcmdto_want_s2s_tags)
NEVER(server_release_burst_gate)
NEVER(set_snomask)
NEVER(user_apply_umode_str)
NEVER(user_set_away)
NEVER(userstats_count_clear)
NEVER(webpush_b64url_encode)
NEVER(webpush_forget_account)
NEVER(websocket_set_close)
NEVER(chathistory_auto_replay_fed)
NEVER(do_names)
NEVER(history_find_last_join)
NEVER(history_is_available)
NEVER(persistence_channel_visible)
NEVER(persistence_replay_enabled_for)
NEVER(replay_start_catchup)
NEVER(send_batch_end)
NEVER(send_batch_start)
NEVER(sendcmdto_one_tags_ext)
NEVER(sendcmdto_set_client_time)
NEVER(send_markread_on_join)
NEVER(client_sock_callback)
NEVER(release_listener)
NEVER(sendcmdto_legacy_serv_butone)
NEVER(SSL_free)

/* What an attach and a revive call that no case here reads: each does
 * nothing and answers 0. */
#define QUIET(name) \
  int name(void) { return 0; }

/* A device's welcome (the 005 block, LUSERS, the MOTD, its modes, its
 * labelled batch, the lines to its own socket) and its bookkeeping (the
 * connection count, the nick table, the hidden host). */
QUIET(labeled_batch_start)
QUIET(labeled_batch_end)
QUIET(IPcheck_connect_succeeded)
QUIET(IPcheck_login_refund)
QUIET(user_setcloaked)
QUIET(hide_hostmask)
QUIET(send_supported)
QUIET(authtoken_send_servicelist)
QUIET(ssl_get_cipher)
QUIET(m_lusers)
QUIET(persistence_send_status)
QUIET(metadata_burst_self_to_client)
QUIET(motd_signon)
QUIET(send_umode_signon)
QUIET(cap_sasl_registered)
QUIET(fakelag_grant)
QUIET(hRemClient)
QUIET(client_input_wake)
QUIET(send_reply)
QUIET(sendrawto_one)

/* A revive: the socket and the queues that move from the new connection
 * to the ghost, and what the new connection leaves behind. */
QUIET(replay_forget)
QUIET(chathistory_forget_client)
QUIET(fwd_label_cleanup)
QUIET(multiline_discard_batch)
QUIET(metadata_batch_discard)
QUIET(batch_end_all)
QUIET(socket_del_keepfd)
QUIET(socket_events)
QUIET(geoip_apply)
QUIET(det_confs_butmask)
QUIET(msgq_delete)
QUIET(msgq_init)
QUIET(client_drop_sendq)
QUIET(client_reconcile_sendq)
QUIET(dbuf_delete)
QUIET(recv_classify_reset)
QUIET(metadata_sub_move)
QUIET(metadata_batch_state_move)
QUIET(webpush_idle_window)
QUIET(exit_reason_is_clobbered_info)

/* The device's modes as a word, and the name of its open labelled batch:
 * none of either. */
const char *umode_str(void)
{
  return "";
}

const char *batch_current_id(void)
{
  return "";
}

/* A revive registers the ghost's socket with the event engine: done. */
int bounce_transplant_register(void)
{
  return 1;
}

/* A hold and a revive drop what the connection remembered of its own
 * private messages: no case keeps any. */
struct Client;
void chathistory_ephemeral_purge(struct Client *cli)
{
  (void)cli;
}

/* A device that attaches leaves the +Z channels it may not be in (a
 * plaintext one): no case files a device into a +Z channel. */
void sslonly_drop_device_memberships(struct Client *device)
{
  (void)device;
}
