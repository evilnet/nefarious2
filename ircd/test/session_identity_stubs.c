/*
 * session_identity_stubs.c - what session_identity_cmocka links against
 * and never reaches.  The suite keeps the parts of bouncer_session.c its
 * cases call (--gc-sections); those name code no case runs -- the channel
 * and away code of an attach, the oper privileges of a restore, the
 * welcome block -- and everything that code would call is here: kept
 * apart from the test, out of reach of the headers that declare it, each
 * failing the case if called.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

/* Data the unreached code names: never read here; room enough for it. */
char current_load[256];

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
NEVER(add_user_to_channel)
NEVER(away_notify_common)
NEVER(away_send_to_servers)
NEVER(channel_authusers_add)
NEVER(channel_recv_member_changed)
NEVER(clear_privs)
NEVER(client_input_wake)
NEVER(client_set_privs)
NEVER(find_member_link)
NEVER(generate_msgid)
NEVER(hAddClient)
NEVER(history_event_time_ms)
NEVER(member_ban_cache_clear)
NEVER(metadata_account_write)
NEVER(remove_user_from_all_channels)
NEVER(save_tunefile)
NEVER(sendcmdto_common_channels_capab_butone)
NEVER(sendcmdto_set_client_event)
NEVER(sendcmdto_set_client_msgid)
NEVER(sendcmdto_set_s2s_tags)
NEVER(sendcmdto_want_s2s_tags)
NEVER(sendrawto_one)
NEVER(send_reply)
NEVER(send_umode)
NEVER(server_release_burst_gate)
NEVER(set_snomask)
NEVER(umode_str)
NEVER(user_set_away)
NEVER(webpush_b64url_encode)
NEVER(webpush_forget_account)
