/*
 * swap_kick_stubs.c - what swap_kick_cmocka links against and never
 * reaches.  The suite keeps bounce_auto_resume() (the session a
 * registration goes into), which names everything a registration can do
 * with a session: make one, attach to one, revive it, end it, store it.
 * The cases here stop at the decision, so all of that is here: kept apart
 * from the test, out of reach of the headers that declare it, each
 * failing the case if called.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <string.h>
#include <cmocka.h>

/* Debug(()) lines on the way: said to nobody. */
void debug(int level, const char *form, ...) {}

#define NEVER(name) \
  int name(void) { fail_msg(#name " called"); return 0; }
NEVER(away_notify_common)
NEVER(away_send_to_servers)
NEVER(base64toint)
NEVER(bounce_record_stamp)
NEVER(client_find_by_session_id)
NEVER(client_set_session_id)
NEVER(db_exists)
NEVER(db_strerror)
NEVER(db_writebatch_commit)
NEVER(db_writebatch_del)
NEVER(db_writebatch_destroy)
NEVER(db_writebatch_new)
NEVER(db_writebatch_put)
NEVER(DoMallocZero)
NEVER(exit_client)
NEVER(feature_str)
NEVER(FindNServer)
NEVER(hAddClient)
/* The nick hash, as far as one client's nick goes. */
char stub_hashed_as[64];
int hChangeClient(void *cptr, const char *nick)
{
  (void)cptr;
  strcpy(stub_hashed_as, nick);
  return 0;
}
void *hSeekClient(void) { return 0; }
NEVER(hRemClient)
NEVER(ircrandom)
NEVER(metadata_get_bouncer_cf)
NEVER(metadata_get_env)
NEVER(metadata_lmdb_is_available)
NEVER(presence_purge_session)
NEVER(RAND_bytes)
NEVER(register_user)
NEVER(sendcmdto_common_channels_capab_butone)
NEVER(sendrawto_one)
NEVER(server_release_burst_gate)
NEVER(ssl_pending)
NEVER(timer_add)
NEVER(timer_chg)
NEVER(timer_del)
NEVER(timer_init)
NEVER(user_set_away)
NEVER(webpush_b64url_encode)
