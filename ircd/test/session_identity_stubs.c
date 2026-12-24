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
NEVER(away_notify_common)
NEVER(away_send_to_servers)
NEVER(batch_ref_make)
NEVER(channel_recv_member_changed)
NEVER(check_status_watch)
NEVER(do_nick_name)
NEVER(format_batch_open_tags_delivered)
NEVER(free_link)
NEVER(generate_msgid)
NEVER(history_event_time_ms)
NEVER(hSeekChannel)
NEVER(hSeekClient)
NEVER(IPcheck_disconnect)
NEVER(m_nick)
NEVER(make_link)
NEVER(metadata_account_write)
NEVER(metadata_clear_client_memory)
NEVER(nick_device_request)
NEVER(protocol_violation)
NEVER(remove_user_from_channel)
NEVER(send_multiline_fallback)
NEVER(sendcmdto_common_channels_but_session)
NEVER(sendcmdto_one_delivery)
NEVER(sendcmdto_one_region)
NEVER(sendcmdto_one_tags)
NEVER(sendcmdto_set_client_event)
NEVER(sendcmdto_set_client_msgid)
NEVER(sendcmdto_set_s2s_tags)
NEVER(sendcmdto_stash_is_current)
NEVER(sendcmdto_want_s2s_tags)
NEVER(server_release_burst_gate)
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

/* What a demote names for a face that has channels, another nick or
 * another session id than its new primary (the swap's KICK, the face's
 * departure, the channels handed over): the demote case's face has
 * none of those. */
NEVER(channel_modes)
NEVER(channel_show_netrider_kick)
NEVER(channel_store_kick)
NEVER(channel_store_wanted)
NEVER(presence_event_time)
NEVER(presence_set_event_time)
NEVER(readmarker_ephemeral_purge)
NEVER(sendcmdto_set_inbound_link)

/* What a relay ask's answer reaches from a promotion (the settle of the
 * channels a swap held back): no case here has an ask, so the settle
 * returns before any channel (relay_ask_renumbered()). */
void *GlobalChannelList;
NEVER(sslonly_drop_plaintext_devices)

/* What a hold, a promotion and a yield call beyond an attach (the socket
 * that closes, the user counts' tune file, the channels and the away of
 * a face that leaves): nothing, for a case that says it drives one
 * (session_stubs_allow, set by the case, cleared for each); a failure
 * for every other case, as above. */
int session_stubs_allow;
#define ALLOWED(name) \
  int name(void) \
  { \
    if (!session_stubs_allow) \
      fail_msg(#name " called"); \
    return 0; \
  }
ALLOWED(close_connection)

/* The channels a same-link successor is handed, and the old primary's
 * membership a promotion reads: nobody is found in one (find_member_link)
 * but the one membership a case names (stub_member_found, for the client
 * stub_member_of), and each membership given is counted
 * (stub_channels_given). */
void *stub_member_of;
void *stub_member_found;
void *find_member_link(void *chptr, void *who)
{
  (void)chptr;
  if (!session_stubs_allow)
    fail_msg("find_member_link called");
  return who && who == stub_member_of ? stub_member_found : 0;
}
/* A promoted device's membership counted as a member's (the +H/+P count):
 * nothing a case reads. */
ALLOWED(channel_authusers_add)
int stub_channels_given;
int add_user_to_channel(void)
{
  if (!session_stubs_allow)
    fail_msg("add_user_to_channel called");
  stub_channels_given++;
  return 0;
}
ALLOWED(save_tunefile)
ALLOWED(del_list_watch)
/* What a client's end drops: whose, for the case that reads it. */
void *stub_history_forgot, *stub_batches_dropped;
void chathistory_forget_client(void *who) { stub_history_forgot = who; }
void s2s_multiline_cleanup_sender(void *who) { stub_batches_dropped = who; }
ALLOWED(user_set_away)
ALLOWED(hAddClient)
ALLOWED(client_set_privs)
ALLOWED(clear_privs)
ALLOWED(send_umode)
ALLOWED(remove_user_from_all_channels)
ALLOWED(member_ban_cache_clear)
ALLOWED(free_connection)
ALLOWED(remove_client_from_list)
ALLOWED(userstats_count_clear)
ALLOWED(user_apply_umode_str)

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

struct Client;
/* The away text a restatement at a link's barrier PONG would send: the
 * text as it is (no case restates an away). */
const char *away_text_for(struct Client *viewer, const char *away)
{
  (void)viewer;
  return away;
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
