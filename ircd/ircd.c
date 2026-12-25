/*
 * IRC - Internet Relay Chat, ircd/ircd.c
 * Copyright (C) 1990 Jarkko Oikarinen and
 *                    University of Oulu, Computing Center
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
/** @file
 * @brief Entry point and other initialization functions for the daemon.
 * @version $Id: ircd.c 1912 2009-07-04 22:44:19Z entrope $
 */
#include "config.h"

#include "ircd.h"
#include "chathistory.h"
#include "IPcheck.h"
#include "child_spawn.h"
#include "class.h"
#include "client.h"
#include "conf_precheck.h"
#ifdef USE_LIBGIT2
#include "gitsync_child.h"
#endif
#include "handlers.h"
#include "crdt_hlc.h"
#include "crule.h"
#include "destruct_event.h"
#include "hash.h"
#include "bouncer_session.h"
#include "chathistory_presence.h"
#include "history.h"
#include "ircd_alloc.h"
#include "ircd_compress.h"
#include "ircd_events.h"
#include "forwarded_label.h"
#include "ircd_features.h"
#include "ircd_geoip.h"
#include "ircd_log.h"
#include "ircd_log_async.h"
#include "ircd_reply.h"
#include "ircd_signal.h"
#include "ircd_string.h"
#include "ircd_crypt.h"
#include "capab.h"
#include "thread_pool.h"
#include "jupe.h"
#include "list.h"
#include "match.h"
#include "motd.h"
#include "msg.h"
#include "numeric.h"
#include "numnicks.h"
#include "opercmds.h"
#include "parse.h"
#include "querycmds.h"
#include "res.h"
#include "s_auth.h"
#include "dnsbl.h"
#include "gitsync.h"
#include "s_bsd.h"
#include "s_conf.h"
#include "s_debug.h"
#include "s_misc.h"
#include "s_stats.h"
#include "s_user.h"
#include "send.h"
#include "ssl.h"
#include "sys.h"
#include "uping.h"
#include "userload.h"
#include "version.h"
#include "whowas.h"
#include "metadata.h"
#include "webpush.h"
#include "webpush_store.h"
#include "listener.h"
#include "paste_listener.h"
#include "sasl_auth.h"
#include "sasl_conf.h"
#include "sasl_webhook.h"
#ifdef USE_LIBKC
#include "ircd_kc_adapter.h"
#include <kc/kc.h>
#include <kc/kc_keycloak.h>
#endif

/* #include <assert.h> -- Now using assert in ircd_log.h */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#ifdef HAVE_SYS_RESOURCE_H
#include <sys/resource.h>
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef USE_ROCKSDB
#include <pthread.h>
#endif



/*----------------------------------------------------------------------------
 * External stuff
 *--------------------------------------------------------------------------*/
extern void init_counters(void);
extern void mem_dbg_initialise(void);

#ifdef USE_ROCKSDB
struct db_init_arg { const char *path; int rc; };
static void *history_init_worker(void *arg) {
  struct db_init_arg *a = arg;
  a->rc = history_init(a->path);
  return NULL;
}
static void *metadata_init_worker(void *arg) {
  struct db_init_arg *a = arg;
  a->rc = metadata_lmdb_init(a->path);
  return NULL;
}
static void *webpush_init_worker(void *arg) {
  struct db_init_arg *a = arg;
  a->rc = webpush_store_init(a->path);
  return NULL;
}
#endif

/*----------------------------------------------------------------------------
 * Constants / Enums
 *--------------------------------------------------------------------------*/
enum {
  BOOT_DEBUG = 1,  /**< Enable debug output. */
  BOOT_TTY   = 2,  /**< Stay connected to TTY. */
  BOOT_CHKCONF = 4 /**< Exit after reading configuration file. */
};


/*----------------------------------------------------------------------------
 * Global data (YUCK!)
 *--------------------------------------------------------------------------*/
struct Client  me;                      /**< That's me */
struct Connection me_con;		/**< That's me too */
struct Client *GlobalClientList  = &me; /**< Pointer to beginning of
					   Client list */
time_t         TSoffset          = 0;   /**< Offset of timestamps to system clock */
int            GlobalRehashFlag  = 0;   /**< do a rehash if set */
int            GlobalRestartFlag = 0;   /**< do a restart if set */
time_t         CurrentTime;             /**< Updated every time we leave select() */

char          *configfile        = CPATH; /**< Server configuration file */
int            debuglevel        = -1;    /**< Server debug level  */
char          *debugmode         = "";    /**< Server debug level */
static char   *dpath             = DPATH; /**< Working directory for daemon */
static char   *dbg_client;                /**< Client specifier for chkconf */

static struct Timer connect_timer; /**< timer structure for try_connections() */
static struct Timer ping_timer; /**< timer structure for check_pings() */
static struct Timer destruct_event_timer; /**< timer structure for exec_expired_destruct_events() */
static struct Timer history_purge_timer; /**< timer structure for history_purge_callback() */
static struct Timer presence_alive_timer; /**< minute heartbeat for the presence crash-recovery stamp */
static struct Timer metadata_purge_timer; /**< timer structure for metadata_purge_callback() */
static struct Timer bouncer_gate_timer;
static struct Timer fwd_label_timer;

/** Periodic forwarded-label expiry (see forwarded_label.c). */
static void fwd_label_timer_callback(struct Event *ev)
{
  (void)ev;
  fwd_label_expire_all();
} /**< timer structure for bounce_legacy_burst_gate_tick() */

/* Forward declarations so the *_restart_timer helpers below can refer to
 * the callbacks before their definitions. */
static void history_purge_callback(struct Event* ev);
static void presence_alive_callback(struct Event* ev);
static void metadata_purge_callback(struct Event* ev);

/** Daemon information. */
static struct Daemon thisServer  = { 0, 0, 0, 0, 0, 0, -1 };

/** Non-zero until we want to exit. */
int running = 1;

/** Set non-zero after all subsystem init completes (just before
 * event_loop() entry).  accept_connection() in listener.c gates on
 * this so client connections are not pulled out of the kernel listen
 * backlog while stores (RocksDB history/metadata/webpush, bouncer
 * persistence) are still being opened.  Without the gate, clients
 * connecting during startup complete TCP handshake but receive no
 * IRC welcome until the event loop runs, and several seconds of
 * "connected but unresponsive" surface as client-side timeouts. */
int server_boot_complete = 0;

/** Counter for generating unique message IDs. */
unsigned long MsgIdCounter = 0;

/* The stored SASL mechanism list (set_sasl_mechanisms(),
 * get_sasl_mechanisms()) lives in sasl_mechs.c. */

/** VAPID public key received from services. Empty means webpush unavailable. */
char VapidPublicKey[VAPID_KEY_LEN] = "";

/** 1 once libkc's HTTP transport initialised (webpush delivery, local
 * SASL, webhooks).  Stays 0 on a build without libkc or when kc_init()
 * failed at boot; STATS webpush reports it. */
int kc_transport_ready = 0;

/** Set the VAPID public key (called when services announces it).
 * Sends CAP NEW when webpush becomes available, CAP DEL when removed.
 * @param[in] key Base64url-encoded VAPID public key.
 */
void set_vapid_pubkey(const char *key)
{
  int was_available = (VapidPublicKey[0] != '\0');

  if (key && *key) {
    ircd_strncpy(VapidPublicKey, key, VAPID_KEY_LEN - 1);
    VapidPublicKey[VAPID_KEY_LEN - 1] = '\0';

    /* Send CAP NEW if webpush just became available */
    if (!was_available)
      send_cap_notify("draft/webpush", 1, NULL);
  } else {
    /* Send CAP DEL if webpush was available and is now removed */
    if (was_available)
      send_cap_notify("draft/webpush", 0, NULL);

    VapidPublicKey[0] = '\0';
  }
}

/** Get the VAPID public key for ISUPPORT/CAP.
 * @return VAPID public key, or NULL if none set.
 */
const char* get_vapid_pubkey(void)
{
  return VapidPublicKey[0] ? VapidPublicKey : NULL;
}

/** Check if a client-only tag is denied by CLIENTTAGDENY config.
 * Thin wrapper over the pure ircd_clienttagdeny_match() (ircd_string.c):
 * this just supplies the operator's FEAT_CLIENTTAGDENY value.  See that
 * function's doc comment for the full matching semantics (deny-all "*",
 * "+"/spec-form equivalence, "name/*" prefix wildcards, negation
 * exemptions winning over denials).
 * @param[in] tag The tag name to check (including + prefix).
 * @param[in] tag_len Length of the tag name (up to = or end).
 * @return 1 if tag is denied, 0 if allowed.
 */
/** Check whether a client-only tag squats a server-reserved vendor
 * tag.  Thin wrapper over the pure ircd_reserved_vendor_tag()
 * (ircd_string.c) -- see that function's doc comment for exactly
 * which names qualify.
 *
 * `+afternet.org/` is reserved WHOLE (legacy; pre-2026-08-29
 * PM-history records carry their sid marker under it).
 * `+evilnet.github.io/` reserves only the specific NAMES the server
 * itself writes and trusts there -- `sid` (the PM-history auth
 * marker chathistory's ephemeral-participant check,
 * history_pm_target_has_sessid, matches against), `ssid`, `rsid`,
 * and `chathistory-gap` -- not the whole namespace: Seance, itself
 * an evilnet project, may use the rest of it for ordinary
 * client-only tags (user decision 2026-11-09).  A client-supplied
 * tag matching one of those reserved names is dropped at capture
 * (parse.c); anything else under `+evilnet.github.io/` passes
 * through as an ordinary client-only tag, still subject to
 * CLIENTTAGDENY.
 * @param[in] tag The tag name to check (including + prefix).
 * @param[in] tag_len Length of the tag (name, optionally =value).
 * @return 1 if the tag is reserved to the server, 0 otherwise. */
int is_reserved_vendor_tag(const char *tag, size_t tag_len)
{
  return ircd_reserved_vendor_tag(tag, tag_len);
}

int is_client_tag_denied(const char *tag, size_t tag_len)
{
  return ircd_clienttagdeny_match(feature_str(FEAT_CLIENTTAGDENY), tag, tag_len);
}

/*----------------------------------------------------------------------------
 * Shutdown: everything that owns a descriptor lets go before
 * close_connections() closes them by number.
 *--------------------------------------------------------------------------*/
/** Close every store.
 *
 * close_connections() closes 3..MAXCONNECTIONS without asking who owns a
 * number.  A RocksDB env still open there keeps its WAL, MANIFEST, info LOG,
 * LOCK and SST descriptors in its own records, and its background threads
 * (flush, compaction, the stats dump) keep using them: a flush or
 * compaction running past the close loop writes to a number that is free,
 * or -- after any open() in the process -- someone else's file, the
 * corruption class of the TLS close_notify (4b658482).  The history and
 * webpush stores were never closed here (history_shutdown() had no caller):
 * the close loop took their descriptors, and their threads lived on until
 * exit() or execv().
 *
 * rocksdb_close() cancels its env's background work and waits for what is
 * running -- a compaction stops at its next key, a running flush finishes,
 * bounded by the write buffer -- and closes its own files.  The shared
 * pool threads then sit idle until exit or exec and hold no descriptor.
 */
static void shutdown_stores(void)
{
  stop_listeners();          /* refuse new connections before the slow part */
  paste_listener_shutdown(); /* in-flight paste connections: TLS close_notify
                              * and socket_del() while their numbers are
                              * still theirs */
  bounce_db_shutdown();      /* persist bouncer sessions (metadata env) */
  /* Absences a write failed for (H1), before history_shutdown's last
   * heartbeat, which stays put while one is still not stored. */
  history_recv_alive_hold(chathistory_absences_flush() > 0);
  history_shutdown();        /* history, multiline content, presence state:
                              * the presence CF lives on the metadata env,
                              * so this goes first.  It first waits for the
                              * SEARCH scans the thread pool's workers are
                              * in and cancels the queued ones
                              * (store_jobs_quiesce): the pool itself is
                              * stopped only in shutdown_writers() */
  webpush_store_shutdown();
  metadata_shutdown();       /* metadata, read markers, bouncer sessions,
                              * presence records */
}

/** The thread pool's signal pipe, as the event engine sees it.  A worker
 * that finishes a task writes a byte to the pipe; with its read end in the
 * engine the engine's wait returns at once, and the engine loop calls
 * thread_pool_poll() after the events of that pass.  The pipe was never
 * registered: a finished task -- an OPER's password check, and now a
 * SEARCH scan another server waits for under CHATHISTORY_TIMEOUT -- was
 * delivered only when a timer or a packet next woke the loop, a second or
 * more later on a quiet server. */
static struct Socket thread_pool_wake;
static int thread_pool_wake_on;

/** The pipe is readable (or the socket is going away): nothing to do
 * here.  thread_pool_poll() empties the pipe and delivers the tasks, and
 * the engine loop calls it once this pass's events are done. */
static void thread_pool_wake_event(struct Event *ev)
{
  (void)ev;
}

/** Stop the threads that write to log and pipe descriptors, then close the
 * logs for good.  Producers before the consumer: the pool's workers (which
 * signal the main loop through a pipe; their callbacks log) are joined
 * and their tasks delivered first, then the
 * async log writer drains its queue and exits -- a worker logging after
 * the writer stopped would lock its destroyed mutex.  The pool's store
 * jobs (store_job.h) are answered here too, the stores already closed:
 * history_shutdown() saw the last of them out of the store, and their
 * done() touches memory and the link only.  log_shutdown() keeps
 * the logs shut through close_connections() and whatever the dying event
 * batch still runs after server_die() returns: a log line there would
 * reopen its file on a number just closed (0, 1, 2, or one a client still
 * holds). */
static void shutdown_writers(void)
{
  /* Out of the event engine before the pool closes the descriptor. */
  if (thread_pool_wake_on) {
    thread_pool_wake_on = 0;
    socket_del(&thread_pool_wake);
  }
  thread_pool_shutdown();
  log_async_shutdown();
  log_shutdown();
}

/*----------------------------------------------------------------------------
 * API: server_die
 *--------------------------------------------------------------------------*/
/** Terminate the server with a message.
 * @param[in] message Message to log and send to operators.
 */
void server_die(const char *message)
{
  /* log_write will send out message to both log file and as server notice */
  log_write(LS_SYSTEM, L_CRIT, 0, "Server terminating: %s", message);
#ifdef USE_LIBGIT2
  gitsync_shutdown();   /* a sync's process never outlives the server */
#endif
  shutdown_stores();
  flush_connections(0);
  shutdown_writers();
  close_connections(1);
  running = 0;
}

/*----------------------------------------------------------------------------
 * API: server_panic
 *--------------------------------------------------------------------------*/
/** Immediately terminate the server with a message.
 * @param[in] message Message to log, but not send to operators.
 */
void server_panic(const char *message)
{
  /* inhibit sending server notice--we may be panicking due to low memory */
  log_write(LS_SYSTEM, L_CRIT, LOG_NOSNOTICE, "Server panic: %s", message);
  flush_connections(0);
  log_close();
  /* No close_connections() and no exit(): the stores cannot be closed here
   * (a store close allocates, and we are out of memory), and closing their
   * descriptors by number under their live background threads -- or
   * running exit()'s static destructors, which tear RocksDB down -- would
   * hand a WAL or SST number to the next open.  _exit() leaves every
   * descriptor to the kernel, which closes them only once the last thread
   * is gone: nothing can reuse a number.  Every committed write is already
   * in the WAL. */
  _exit(1);
}

/*----------------------------------------------------------------------------
 * API: server_restart
 *--------------------------------------------------------------------------*/
/** Restart the server with a message.
 * @param[in] message Message to log and send to operators.
 */
void server_restart(const char *message)
{
  static int restarting = 0;

  /* inhibit sending any server notices; we may be in a loop */
  log_write(LS_SYSTEM, L_WARNING, LOG_NOSNOTICE, "Restarting Server: %s",
	    message);
  if (restarting++) /* increment restarting to prevent looping */
    return;

  sendto_opmask_butone(0, SNO_OLDSNO, "Restarting server: %s", message);
  Debug((DEBUG_NOTICE, "Restarting server..."));
#ifdef USE_LIBGIT2
  /* Before the exec: the process stays, so PR_SET_PDEATHSIG never fires,
   * and the new server's sync must not write the checkout beside it. */
  gitsync_shutdown();
#endif
  shutdown_stores();
  flush_connections(0);
  shutdown_writers();

  close_connections(!(thisServer.bootopt & (BOOT_TTY | BOOT_DEBUG | BOOT_CHKCONF)));

  reap_children();

  execv(SPATH, thisServer.argv);

  /* Have to reopen since it has been closed above (keeping execv's errno
   * for the %m below) */
  {
    int err = errno;

    log_resume();
    errno = err;
  }

  log_write(LS_SYSTEM, L_CRIT, 0, "execv(%s,%s) failed: %m", SPATH,
	    *thisServer.argv);

  Debug((DEBUG_FATAL, "Couldn't restart server \"%s\": %s",
         SPATH, (strerror(errno)) ? strerror(errno) : ""));
  exit(8);
}


/*----------------------------------------------------------------------------
 * outofmemory:  Handler for out of memory conditions...
 *--------------------------------------------------------------------------*/
/** Handle out-of-memory condition: restart.  The main thread only: an
 * allocation that fails on any other thread never gets here
 * (ircd_alloc.c, alloc_failed). */
static void outofmemory(void) {
  Debug((DEBUG_FATAL, "Out of memory: restarting server..."));
  server_restart("Out of Memory");
}

/** An allocation failed on another thread, and the process exits when
 * this returns: say so where that thread can (it cannot log). */
static void outofmemory_elsewhere(void) {
  log_dying_line("out of memory off the main thread, exiting");
}


/*----------------------------------------------------------------------------
 * write_pidfile
 *--------------------------------------------------------------------------*/
/** Write process ID to PID file. */
static void write_pidfile(void) {
  char buff[20];

  if (thisServer.pid_fd >= 0) {
    memset(buff, 0, sizeof(buff));
    sprintf(buff, "%5d\n", (int)getpid());
    if (write(thisServer.pid_fd, buff, strlen(buff)) == -1)
      Debug((DEBUG_NOTICE, "Error writing to pid file %s: %m",
	     feature_str(FEAT_PPATH)));
    return;
  }
  Debug((DEBUG_NOTICE, "Error opening pid file %s: %m",
	 feature_str(FEAT_PPATH)));
}

/** Try to create the PID file.
 * @return Zero on success; non-zero on any error.
 */
static int check_pid(void)
{
  struct flock lock;

  lock.l_type = F_WRLCK;
  lock.l_start = 0;
  lock.l_whence = SEEK_SET;
  lock.l_len = 0;

  if ((thisServer.pid_fd = open(feature_str(FEAT_PPATH), O_CREAT | O_RDWR,
				0600)) >= 0)
    return fcntl(thisServer.pid_fd, F_SETLK, &lock) == -1;

  return 1;
}


/** Look for any connections that we should try to initiate.
 * Reschedules itself to run again at the appropriate time.
 * @param[in] ev Timer event (ignored).
 */
static void try_connections(struct Event* ev) {
  struct ConfItem*  aconf;
  struct ConfItem** pconf;
  time_t            next;
  struct Jupe*      ajupe;
  int               hold;
  int               done;

  assert(ET_EXPIRE == ev_type(ev));
  assert(0 != ev_timer(ev));

  Debug((DEBUG_NOTICE, "Connection check at   : %s", myctime(CurrentTime)));
  next = CurrentTime + feature_int(FEAT_CONNECTFREQUENCY);
  done = 0;

  for (aconf = GlobalConfList; aconf; aconf = aconf->next) {
    /* Only consider server items with non-zero port and non-zero
     * connect times that are not actively juped.
     */
    if (!(aconf->status & CONF_SERVER)
        || aconf->address.port == 0
        || !(aconf->flags & CONF_AUTOCONNECT)
        || ((ajupe = jupe_find(aconf->name)) && JupeIsActive(ajupe)))
      continue;

    /* Do we need to postpone this connection further? */
    hold = aconf->hold > CurrentTime;

    /* Update next possible connection check time. */
    if (hold && next > aconf->hold)
        next = aconf->hold;

    /* Do not try to connect if its use is still on hold until future,
     * we have already initiated a connection this try_connections(),
     * too many links in its connection class, it is already linked,
     * or if connect rules forbid a link now.
     */
    if (hold || done
        || (ConfLinks(aconf) > ConfMaxLinks(aconf))
        || FindServer(aconf->name)
        || conf_eval_crule(aconf->name, CRULE_MASK))
      continue;

    /* Ensure it is at the end of the list for future checks. */
    if (aconf->next) {
      /* Find aconf's location in the list and splice it out. */
      for (pconf = &GlobalConfList; *pconf; pconf = &(*pconf)->next)
        if (*pconf == aconf)
          *pconf = aconf->next;
      /* Reinsert it at the end of the list (where pconf is now). */
      *pconf = aconf;
      aconf->next = 0;
    }

    /* Activate the connection itself. */
    if (connect_server(aconf, 0))
      sendto_opmask_butone(0, SNO_OLDSNO, "Connection to %s activated.",
			   aconf->name);

    /* And stop looking for further candidates. */
    done = 1;
  }

  Debug((DEBUG_NOTICE, "Next connection check : %s", myctime(next)));
  timer_add(&connect_timer, try_connections, 0, TT_ABSOLUTE, next);
}


/** Look for connections to initiate at \a when, if that is sooner than the
 * next look is due: a link that closed may be tried again then. */
void try_connections_by(time_t when)
{
  if (when < t_expire(&connect_timer))
    timer_chg(&connect_timer, TT_ABSOLUTE, when);
}

/** Check for clients that have not sent a ping response recently.
 * Reschedules itself to run again at the appropriate time.
 * @param[in] ev Timer event (ignored).
 */
static void check_pings(struct Event* ev) {
  int expire     = 0;
  int next_check = CurrentTime;
  int max_ping   = 0;
  int i;

  assert(ET_EXPIRE == ev_type(ev));
  assert(0 != ev_timer(ev));

  next_check += feature_int(FEAT_PINGFREQUENCY);
  
  /* Scan through the client table */
  for (i=0; i <= HighestFd; i++) {
    struct Client *cptr = LocalClientArray[i];
   
    if (!cptr)
      continue;
     
    assert(&me != cptr);  /* I should never be in the local client array! */
   

    /* Remove dead clients. */
    if (IsDead(cptr)) {
      exit_dead_client(cptr, "Dead socket");   /* or holds it */
      continue;
    }

    /* Check for client batch timeout (draft/multiline) */
    check_client_batch_timeout(cptr);

    /* Metadata TTL expiration is handled by metadata_account_purge_expired() */

    Debug((DEBUG_DEBUG, "check_pings(%s)=status:%s current: %d",
	   cli_name(cptr),
	   IsPingSent(cptr) ? "[Ping Sent]" : "[]", 
	   (int)(CurrentTime - cli_lasttime(cptr))));

    /* Unregistered clients pingout after max_ping seconds, they don't
     * get given a second chance - if they were then people could not quite
     * finish registration and hold resources without being subject to k/g
     * lines
     */
    if (!IsRegistered(cptr)) {
      assert(!IsServer(cptr));
      max_ping = feature_int(FEAT_CONNECTTIMEOUT);
      /* If client authorization time has expired, ask auth whether they
       * should be checked again later. */
      if ((CurrentTime-cli_firsttime(cptr) >= max_ping)
          && auth_ping_timeout(cptr))
        continue;
      if (!IsRegistered(cptr)) {
       /* OK, they still have enough time left, so we'll just skip to the
        * next client.  Set the next check to be when their time is up, if
        * that's before the currently scheduled next check -- hikari */
       expire = cli_firsttime(cptr) + max_ping;
       if (expire < next_check)
         next_check = expire;
       continue;
      }
    }

    max_ping = client_get_ping(cptr);

    /* Aliases have their own Client ping management — no
     * separate alias ping check needed. */

    /* If it's a server and we have not sent an AsLL lately, do so. */
    if (IsServer(cptr)) {
      if (CurrentTime - cli_serv(cptr)->asll_last >= max_ping) {
        char *asll_ts;

        SetPingSent(cptr);
        cli_serv(cptr)->asll_last = CurrentTime;
        expire = cli_serv(cptr)->asll_last + max_ping;
        asll_ts = militime_float(NULL);
        sendcmdto_prio_one(&me, CMD_PING, cptr, "!%s %s %s", asll_ts,
                           cli_name(cptr), asll_ts);
      }

      expire = cli_serv(cptr)->asll_last + max_ping;
      if (expire < next_check)
        next_check = expire;
    }

    /* Ok, the thing that will happen most frequently, is that someone will
     * have sent something recently.  Cover this first for speed.
     * -- 
     * If it's an unregistered client and hasn't managed to register within
     * max_ping then it's obviously having problems (broken client) or it's
     * just up to no good, so we won't skip it, even if its been sending
     * data to us. 
     * -- hikari
     */
    if ((CurrentTime-cli_lasttime(cptr) < max_ping) && IsRegistered(cptr)) {
      expire = cli_lasttime(cptr) + max_ping;
      if (expire < next_check) 
	next_check = expire;
      continue;
    }

    /* Quit the client after max_ping*2 - they should have answered by now */
    if (CurrentTime-cli_lasttime(cptr) >= (max_ping*2) )
    {
      /* If it was a server, then tell ops about it. */
      if (IsServer(cptr) || IsConnecting(cptr) || IsHandshake(cptr))
        sendto_opmask_butone(0, SNO_OLDSNO,
                             "No response from %s, closing link",
                             cli_name(cptr));

      /* A session primary that pinged out goes through the disconnect
       * rule a QUIT and a dead socket do (bounce_promote_or_hold): a live
       * device of its own copy takes over (one here at once, one on
       * another server at the next tick), else the session holds or,
       * with hold off, ends.  An alias exits plainly.  After a promote
       * here the old primary's channels are already left, so the exit
       * below shows no QUIT in them. */
      if (IsUser(cptr) && !IsBouncerAlias(cptr)
          && bounce_promote_or_hold(cptr, "Ping timeout") == 0)
        continue; /* held */

      exit_client_msg(cptr, cptr, &me, "Ping timeout");
      continue;
    }
    
    if (!IsPingSent(cptr))
    {
      /* If we haven't PINGed the connection and we haven't heard from it in a
       * while, PING it to make sure it is still alive.
       */
      SetPingSent(cptr);

      /* If we're late in noticing don't hold it against them :) */
      cli_lasttime(cptr) = CurrentTime - max_ping;
      
      if (IsUser(cptr))
        sendrawto_one(cptr, MSG_PING " :%s", cli_name(&me));
      else
        sendcmdto_prio_one(&me, CMD_PING, cptr, ":%s", cli_name(&me));
    }
    
    expire = cli_lasttime(cptr) + max_ping * 2;
    if (expire < next_check)
      next_check=expire;
  }
  
  assert(next_check >= CurrentTime);
  
  Debug((DEBUG_DEBUG, "[%i] check_pings() again in %is",
	 CurrentTime, next_check-CurrentTime));

  timer_add(&ping_timer, check_pings, 0, TT_ABSOLUTE, next_check);
}

/** The chathistory maintenance tick (CHATHISTORY_MAINTENANCE_INTERVAL,
 * floor 60 s): starts a trim pass -- retention age-out runs from there in
 * budgeted slices on the trimmer's own 1 s timer (history_trim_tick) --
 * and prunes expired presence intervals.
 * @param[in] ev Timer event: only its expiry runs a tick (the ET_DESTROY
 * of a timer_del, e.g. history_purge_restart_timer's, is not a tick).
 */
static void history_purge_callback(struct Event* ev)
{
  if (ev_type(ev) != ET_EXPIRE)
    return;

  /* Only run if chathistory storage is enabled */
  if (!feature_bool(FEAT_CHATHISTORY_STORE))
    return;

  if (!history_is_available())
    return;

  /* A trim pass starts on every maintenance tick, retention or not:
   * age-out simply has no work at retention 0 (the slice timer carries
   * any backlog on at 1 s). */
  history_trim_tick(1);

  if (feature_int(FEAT_CHATHISTORY_RETENTION) <= 0)
    return; /* Retention disabled */

  /* Strict-presence chathistory: prune intervals fully older than the
   * retention horizon.  Cheap (in-memory walk + a single CF scan of a
   * small CF) and bounded — happens once per maintenance tick, as the
   * trim pass starts. */
  presence_retention_sweep();
}

/** Minute heartbeat: the presence store's last-alive stamp (crash
 * recovery bound; see presence_init's boot-close). */
static void presence_alive_callback(struct Event* ev)
{
  (void)ev;
  presence_alive_tick();
  /* Absences a write failed for (H1) first: while one is still not stored
   * the heartbeat stays put, so a restart opens it no later than it was. */
  history_recv_alive_hold(chathistory_absences_flush() > 0);
  history_recv_alive_tick();   /* the receive windows' own (W5 Task 9) */
}

/** Compute the effective interval for the history_purge_timer.
 * Honours FEAT_CHATHISTORY_MAINTENANCE_INTERVAL with a one-minute floor. */
static int history_purge_interval(void)
{
  int v = feature_int(FEAT_CHATHISTORY_MAINTENANCE_INTERVAL);
  if (v < 60)
    v = 60;
  return v;
}

/** Restart the history_purge_timer with the current FEAT_CHATHISTORY_MAINTENANCE_INTERVAL.
 * No-op if the timer is not currently armed — the boot path arms it once
 * the IRCd is past init_conf(). */
void history_purge_restart_timer(void)
{
  if (!t_active(&history_purge_timer))
    return;
  timer_del(&history_purge_timer);
  timer_add(timer_init(&history_purge_timer), history_purge_callback, 0,
            TT_PERIODIC, history_purge_interval());
}

/** Restart the metadata_purge_timer with the current FEAT_METADATA_PURGE_FREQUENCY.
 * No-op if the timer is not currently armed. */
void metadata_purge_restart_timer(void)
{
  int interval;
  if (!t_active(&metadata_purge_timer))
    return;
  interval = feature_int(FEAT_METADATA_PURGE_FREQUENCY);
  if (interval < 60)
    interval = 60;
  timer_del(&metadata_purge_timer);
  timer_add(timer_init(&metadata_purge_timer), metadata_purge_callback, 0,
            TT_PERIODIC, interval);
}

/** Periodic callback to purge expired metadata.
 * Runs at METADATA_PURGE_FREQUENCY to enforce METADATA_CACHE_TTL on
 * cache rows and METADATA_TOMBSTONE_TTL (never less than STALE_AFTER) on
 * tombstones (the CLEAR floor included).  Each purge checks its own setting inside
 * metadata_account_purge_expired(): a cache TTL of 0 must not keep the
 * tombstones forever.
 * Era-2 note: the cache-row half reclaims only pre-era-2 legacy TTL rows
 * — no live writer mints new ones (see metadata_account_purge_expired's
 * header).
 * @param[in] ev Timer event (ignored).
 */
static void metadata_purge_callback(struct Event* ev)
{
  (void)ev; /* unused */

  if (!metadata_lmdb_is_available())
    return;

  metadata_account_purge_expired();
}


/** Parse command line arguments.
 * Global variables are updated to reflect the arguments.
 * As a side effect, makes sure the process's effective user id is the
 * same as the real user id.
 * @param[in] argc Number of arguments on command line.
 * @param[in,out] argv Command-lne arguments.
 */
static void parse_command_line(int argc, char** argv) {
  const char *options = "d:f:h:nktvx:c:";
  int opt;

  if (thisServer.euid != thisServer.uid)
    (void)!setuid(thisServer.uid);

  /* Do we really need to sanity check the non-NULLness of optarg?  That's
   * getopt()'s job...  Removing those... -zs
   */
  while ((opt = getopt(argc, argv, options)) != EOF)
    switch (opt) {
    case 'k':  thisServer.bootopt |= BOOT_CHKCONF | BOOT_TTY; break;
    case 'c':  dbg_client = optarg;                    break;
    case 'n':
    case 't':  thisServer.bootopt |= BOOT_TTY;         break;
    case 'd':  dpath      = optarg;                    break;
    case 'f':  configfile = optarg;                    break;
    case 'h':  ircd_strncpy(cli_name(&me), optarg, HOSTLEN + 1); break;
    case 'v':
      printf("ircd %s+[%s]\n", version, cvs_version);
      printf("Event engines: ");
#ifdef USE_KQUEUE
      printf("kqueue() ");
#endif
#ifdef USE_DEVPOLL
      printf("/dev/poll ");
#endif
#ifdef USE_EPOLL
      printf("epoll_*() ");
#endif
#ifdef USE_POLL
      printf("poll()");
#else
      printf("select()");
#endif
      printf("\nCompiled for a maximum of %d connections.\n", MAXCONNECTIONS);


      exit(0);
      break;

    case 'x':
      debuglevel = atoi(optarg);
      if (debuglevel < 0)
	debuglevel = 0;
      debugmode = optarg;
      thisServer.bootopt |= BOOT_DEBUG;
#ifndef DEBUGMODE
      printf("WARNING: DEBUGMODE disabled; -x has no effect.\n");
#endif
      break;

    default:
      printf("Usage: ircd [-f config] [-h servername] [-x loglevel] [-ntv] [-k [-c clispec]]\n"
             "\n -f config\t specify explicit configuration file"
             "\n -d directory\t specify explicit working directory"
             "\n -x loglevel\t set debug logging verbosity"
             "\n -n or -t\t don't detach"
             "\n -v\t\t display version"
             "\n -k\t\t exit after checking config"
             "\n -c clispec\t search for client/kill blocks matching client"
             "\n\t\t clispec is comma-separated list of user@host,"
             "\n\t\t user@ip, $Rrealname, and port number"
             "\n\nServer not started.\n");
      exit(1);
    }
}


/** Become a daemon.
 * @param[in] no_fork If non-zero, do not fork into the background.
 */
static void daemon_init(int no_fork) {
  if (no_fork)
    return;

  if (fork())
    exit(0);

#ifdef TIOCNOTTY
  {
    int fd;
    if ((fd = open("/dev/tty", O_RDWR)) > -1) {
      ioctl(fd, TIOCNOTTY, 0);
      close(fd);
    }
  }
#endif

  setsid();
}

/** Check that we have access to a particular file.
 * If we do not have access to the file, complain on stderr.
 * @param[in] path File name to check for access.
 * @param[in] which Configuration character associated with file.
 * @param[in] mode Bitwise combination of R_OK, W_OK, X_OK and/or F_OK.
 * @return Non-zero if we have the necessary access, zero if not.
 */
static char check_file_access(const char *path, char which, int mode) {
  if (!access(path, mode))
    return 1;

  fprintf(stderr, 
	  "Check on %cPATH (%s) failed: %s\n"
	  "Please create this file and/or rerun `configure' "
	  "using --with-%cpath and recompile to correct this.\n",
	  which, path, strerror(errno), which);

  return 0;
}


/*----------------------------------------------------------------------------
 * set_core_limit
 *--------------------------------------------------------------------------*/
#if defined(HAVE_SETRLIMIT) && defined(RLIMIT_CORE)
/** Set the core size soft limit to the same as the hard limit. */
static void set_core_limit(void) {
  struct rlimit corelim;

  if (getrlimit(RLIMIT_CORE, &corelim)) {
    fprintf(stderr, "Read of rlimit core size failed: %s\n", strerror(errno));
    corelim.rlim_max = RLIM_INFINITY;   /* Try to recover */
  }

  corelim.rlim_cur = corelim.rlim_max;
  if (setrlimit(RLIMIT_CORE, &corelim))
    fprintf(stderr, "Setting rlimit core size failed: %s\n", strerror(errno));
}
#endif



/** Complain to stderr if any user or group ID belongs to the superuser.
 * @return Non-zero if all IDs are okay, zero if some are 0.
 */
static int set_userid_if_needed(void) {
  if (getuid() == 0 || geteuid() == 0 ||
      getgid() == 0 || getegid() == 0) {
    fprintf(stderr, "ERROR:  This server will not run as superuser.\n");
    return 0;
  }

  return 1;
}


/*----------------------------------------------------------------------------
 * main - entrypoint
 *
 * TODO:  This should set the basic environment up and start the main loop.
 *        we're doing waaaaaaaaay too much server initialization here.  I hate
 *        long and ugly control paths...  -smd
 *--------------------------------------------------------------------------*/
/** Run the daemon.
 * @param[in] argc Number of arguments in \a argv.
 * @param[in] argv Arguments to program execution.
 */
int main(int argc, char **argv) {
#ifdef USE_LIBGIT2
  /* GitSync's sync process (gitsync_spawn.c starts it): a fresh ircd that
   * does nothing a server does, so it comes before everything. */
  if (argc == 2 && 0 == strcmp(argv[1], GITSYNC_CHILD_ARG))
    return gitsync_child_main();
#endif
  CurrentTime = time(NULL);

  thisServer.argc = argc;
  thisServer.argv = argv;
  thisServer.uid  = getuid();
  thisServer.euid = geteuid();

#ifdef MDEBUG
  mem_dbg_initialise();
#endif

#if defined(HAVE_SETRLIMIT) && defined(RLIMIT_CORE)
  set_core_limit();
#endif

  umask(077);                   /* better safe than sorry --SRB */
  memset(&me, 0, sizeof(me));
  memset(&me_con, 0, sizeof(me_con));
  cli_connect(&me) = &me_con;
  cli_fd(&me) = -1;

  parse_command_line(argc, argv);

  /* A configuration check the server started (conf_precheck.c) does its
   * own setup first (child_spawn.h): known only once the command line is
   * read, and after set_core_limit(), whose limit it replaces with 0.
   * Nothing changes when "ircd -k" is run by hand. */
  if (thisServer.bootopt & BOOT_CHKCONF)
    child_after_exec();

  /* Before the chdir(): argv[0] may be relative to where we started. */
  conf_precheck_started(argv[0]);

  if (chdir(dpath)) {
    fprintf(stderr, "Fail: Cannot chdir(%s): %s, check DPATH\n", dpath, strerror(errno));
    return 2;
  }

  if (!set_userid_if_needed())
    return 3;

  /* Only a daemon run needs SPATH for restarts. */
  if (!(thisServer.bootopt & BOOT_CHKCONF)) {
    if (!check_file_access(SPATH, 'S', X_OK))
      return 4;
    conf_precheck_init();
  }
  if (!check_file_access(configfile, 'C', R_OK))
    return 4;

  if (!init_connection_limits())
    return 9;

  close_connections(!(thisServer.bootopt & (BOOT_DEBUG | BOOT_TTY | BOOT_CHKCONF)));

  /* daemon_init() must be before event_init() because kqueue() FDs
   * are, perversely, not inherited across fork().
   */
  daemon_init(thisServer.bootopt & BOOT_TTY);

#ifdef DEBUGMODE
  /* Must reserve fd 2... */
  if (debuglevel >= 0 && !(thisServer.bootopt & BOOT_TTY)) {
    int fd;
    if ((fd = open("/dev/null", O_WRONLY)) < 0) {
      fprintf(stderr, "Unable to open /dev/null (to reserve fd 2): %s\n",
	      strerror(errno));
      return 8;
    }
    if (fd != 2 && dup2(fd, 2) < 0) {
      fprintf(stderr, "Unable to reserve fd 2; dup2 said: %s\n",
	      strerror(errno));
      return 8;
    }
  }
#endif
  /* Descriptor 2 is stderr, or the debug log's (reserved just above),
   * exactly when it was not closed: what log_dying_line() may write to.
   * A daemon without -x has closed it, and the number is reused. */
  log_stderr_is_ours((thisServer.bootopt
                      & (BOOT_DEBUG | BOOT_TTY | BOOT_CHKCONF)) != 0);

  event_init(MAXCONNECTIONS);

  setup_signals();
  feature_init(); /* initialize features... */

  init_isupport(); /* initialize RPL_ISUPPORT... */
  /* A configuration check (a REHASH runs one in a process of its own)
   * says what it found on stderr, and nothing in the server's log files
   * or syslog: a check of a file with errors is not the server failing. */
  if (thisServer.bootopt & BOOT_CHKCONF)
    log_shutdown();
  log_init(*argv);
  set_nomem_handlers(outofmemory, outofmemory_elsewhere);

  initload();
  init_list();
  init_hash();
  init_class();
  initwhowas();
  initmsgtree();
  initstats();

  /* we need this for now, when we're modular this 
     should be removed -- hikari */
  ircd_crypt_init();

  motd_init();

  /* A configuration check reads the IAuth{} block but runs no program,
   * writes no file (GitSync's placeholder), and opens no listener. */
  if (thisServer.bootopt & BOOT_CHKCONF) {
    auth_conf_check_only();
    conf_set_check_only();
  }

  if (!init_conf()) {
    log_write(LS_SYSTEM, L_CRIT, 0, "Failed to read configuration file %s",
	      configfile);
    return 7;
  }

  /* Rebuild ISUPPORT after config is loaded.  init_isupport() ran before
   * init_conf(), so feature-dependent tokens (CHATHISTORY, NETWORK_ICON,
   * etc.) were built with defaults.  Re-running picks up config values. */
  init_isupport();

  if (thisServer.bootopt & BOOT_CHKCONF) {
    if (dbg_client)
      conf_debug_iline(dbg_client);
    fprintf(stderr, "Configuration file %s checked okay.\n", configfile);
    return 0;
  }

  debug_init(thisServer.bootopt & BOOT_TTY);
  if (check_pid()) {
    Debug((DEBUG_FATAL, "Failed to acquire PID file lock after fork"));
    exit(2);
  }

  /* The thread pool (async password checks) and async logging start
   * after init_conf(), so THREAD_POOL_SIZE and ASYNC_LOGGING from
   * ircd.conf are in force, and only once this process is the server:
   * a configuration check (-k) or a second copy refused the PID file
   * starts no thread.  Both are read here only: a change takes effect
   * at the next restart. */
  if (thread_pool_init(feature_int(FEAT_THREAD_POOL_SIZE)) < 0) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "Thread pool init failed; password verification will be synchronous");
  }
  if (feature_bool(FEAT_ASYNC_LOGGING)) {
    if (log_async_init(0) < 0) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "Async logging init failed; logging will be synchronous");
    } else {
      log_write(LS_SYSTEM, L_INFO, 0,
                "Async logging on: a crash loses the lines still queued");
    }
  }

  init_server_identity();

#ifdef USE_SSL
  if (ssl_init()) {
    Debug((DEBUG_FATAL, "Failed to initialize SSL contexts"));
    shutdown_writers();         /* what ssl_init() logged is written */
    exit(1);
  }
#endif

  uping_init();

  stats_init();

  dnsbl_init();

#ifdef USE_LIBGIT2
  gitsync_init();
#endif

  IPcheck_init();
  timer_add(timer_init(&connect_timer), try_connections, 0, TT_RELATIVE, 1);
  timer_add(timer_init(&ping_timer), check_pings, 0, TT_RELATIVE, 1);
  websocket_ping_timer_init();
  timer_add(timer_init(&destruct_event_timer), exec_expired_destruct_events, 0, TT_PERIODIC, 60);
  timer_add(timer_init(&history_purge_timer), history_purge_callback, 0,
            TT_PERIODIC, history_purge_interval());
  timer_add(timer_init(&metadata_purge_timer), metadata_purge_callback, 0, TT_PERIODIC,
            feature_int(FEAT_METADATA_PURGE_FREQUENCY)); /* Default: hourly */
  /* 1-second tick to release expired legacy-peer burst gates per
   * design intent #135 + #254 (one face per session toward legacy). */
  timer_add(timer_init(&bouncer_gate_timer),
            bounce_legacy_burst_gate_callback, 0, TT_PERIODIC, 1);
  /* Forwarded-label expiry: closes DRAINING batches and reaps stranded
   * PENDING/ACTIVE entries for idle clients (the lazy checks only run
   * on client activity). */
  timer_add(timer_init(&fwd_label_timer), fwd_label_timer_callback, 0,
            TT_PERIODIC, 2);
  CurrentTime = time(NULL);

  SetMe(&me);
  cli_magic(&me) = CLIENT_MAGIC;
  cli_from(&me) = &me;
  make_server(&me);

  cli_serv(&me)->timestamp = TStime();  /* Abuse own link timestamp as start TS */
  cli_serv(&me)->prot      = atoi(MAJOR_PROTOCOL);
  cli_serv(&me)->up        = &me;
  cli_serv(&me)->down      = NULL;
  cli_handler(&me)         = SERVER_HANDLER;

  SetYXXCapacity(&me, MAXCLIENTS);

  cli_lasttime(&me) = cli_since(&me) = cli_firsttime(&me) = CurrentTime;

  hlc_init((uint16_t)base64toint(cli_yxx(&me)));

  /* Seed MsgIdCounter from epoch milliseconds to ensure uniqueness across
   * restarts.  9 base64 chars holds ~1.8e16; epoch ms is ~1.7e12, leaving
   * ~10^4 years of headroom before the counter space wraps. */
  MsgIdCounter = (unsigned long)hlc_wall_clock_ms();

  hAddClient(&me);
  SetIPv6(&me);
  /* IRCv3-aware S2S framework: advertise that this server speaks
   * IRCv3 message-tag wire extensions. Peers that understand the 'v'
   * flag will set FLAG_IRCV3AWARE on us and gate fork-only emissions
   * accordingly. Legacy peers ignore the unknown flag char. */
  SetIRCv3Aware(&me);
  /* Deliberately do NOT SetRenameCapable(&me): 'r' (FLAG_RENAME_CAPABLE)
   * exists so this fork can recognize and propagate rename-capable
   * non-v3 peers (X3, which advertises 'r'), not to advertise it on our
   * own SERVER line. Fork servers apply/relay RENAME via the 'v'
   * (IsIRCv3Aware) path, so &me stays r-less; the emit sites in
   * s_serv.c/m_server.c only carry 'r' for the *described* server, and
   * IsServer(&me) is false (cli_status(&me) == STAT_ME, not
   * STAT_SERVER) so rename_legacy_blocker()'s GlobalClientList walk
   * never even considers &me. */

  write_pidfile();
  init_counters();
  load_tunefile();
  geoip_init();

#ifdef USE_ROCKSDB
  /* Open the three RocksDB stores (history, metadata, webpush) in
   * parallel.  Each DB::Open is independent — separate paths, separate
   * env structs, separate background thread pools — so there is no
   * shared mutable state between them.  Sequentially they take ~30s
   * under valgrind (10s each, dominated by SST property-block reads
   * during column-family open); in parallel the wall-clock time
   * collapses to roughly the slowest single open.
   *
   * Workers only call the init function and store a return code;
   * post-init bookkeeping (chathistory_init_callbacks(), warning
   * logging on failure) runs serially on the main thread after join,
   * which avoids any concern about log_write or callback-registration
   * thread-safety. */
  {
    struct db_init_arg hist_arg = { NULL, 0 };
    struct db_init_arg meta_arg = { NULL, 0 };
    struct db_init_arg web_arg  = { NULL, 0 };
    pthread_t hist_th, meta_th, web_th;
    int hist_started = 0, meta_started = 0, web_started = 0;
    uint64_t newest_row_ms = 0;   /* 0 = no history store */

    if (feature_bool(FEAT_CHATHISTORY_STORE)) {
      /* zstd compression must be configured before history_init() runs
       * (HISTORY_MAP_SIZE_MB is the trimmer's logical cap, read live). */
#ifdef USE_ZSTD
      compress_init((size_t)feature_int(FEAT_COMPRESS_THRESHOLD),
                    feature_int(FEAT_COMPRESS_LEVEL));
#endif
      hist_arg.path = feature_str(FEAT_CHATHISTORY_DB);
      if (pthread_create(&hist_th, NULL, history_init_worker, &hist_arg) == 0)
        hist_started = 1;
      else
        hist_arg.rc = history_init(hist_arg.path);
    }

    if (feature_bool(FEAT_CAP_draft_metadata_2)) {
      meta_arg.path = feature_str(FEAT_METADATA_DB);
      if (pthread_create(&meta_th, NULL, metadata_init_worker, &meta_arg) == 0)
        meta_started = 1;
      else
        meta_arg.rc = metadata_lmdb_init(meta_arg.path);
    }

    if (feature_bool(FEAT_CAP_draft_webpush)) {
      web_arg.path = feature_str(FEAT_WEBPUSH_DB);
      if (pthread_create(&web_th, NULL, webpush_init_worker, &web_arg) == 0)
        web_started = 1;
      else
        web_arg.rc = webpush_store_init(web_arg.path);
    }

    if (hist_started) pthread_join(hist_th, NULL);
    if (meta_started) pthread_join(meta_th, NULL);
    if (web_started)  pthread_join(web_th, NULL);

    if (feature_bool(FEAT_CHATHISTORY_STORE)) {
      if (hist_arg.rc != 0)
        log_write(LS_SYSTEM, L_WARNING, 0,
                  "Failed to initialize chathistory database, feature disabled");
      else {
        chathistory_init_callbacks();
        /* One walk of the targets CF serves the trimmer's start (its
         * index-gap check) and the presence boot-close below (the newest
         * stored row). */
        newest_row_ms = history_trim_start();
      }
    }
    if (feature_bool(FEAT_CAP_draft_metadata_2) && meta_arg.rc != 0)
      log_write(LS_SYSTEM, L_WARNING, 0,
                "Failed to initialize metadata database");
    else if (feature_bool(FEAT_CAP_draft_metadata_2))
      /* The clock (hlc_init above) past every stamp the store holds,
       * before the first write can be stamped. */
      metadata_clock_seed();
    if (feature_bool(FEAT_CAP_draft_webpush) && web_arg.rc != 0)
      log_write(LS_SYSTEM, L_WARNING, 0,
                "Failed to initialize webpush database");

    /* Strict-presence: account records live on the METADATA env (#6
     * metadata-layer replication) -- init after metadata_lmdb_init
     * completes.  Also runs the boot-close sweep for stale open
     * intervals.  Non-fatal: without the env, session-anchored
     * presence remains usable in-memory. */
    presence_set_boot_alive_hint(newest_row_ms);
    if (presence_init() != 0 && feature_bool(FEAT_CHATHISTORY_STRICT_PRESENCE)) {
      /* Strict presence with no account store hides every authenticated
       * user's history behind a zero record.  Fail loud and fail open. */
      static const char *const off[] = { "CHATHISTORY_STRICT_PRESENCE", "FALSE" };
      log_write(LS_CONFIG, L_ERROR, 0,
                "CHATHISTORY_STRICT_PRESENCE disabled: it needs the metadata "
                "database (CAP_draft_metadata_2) for account presence records");
      feature_set(NULL, off, 2);
    }
    timer_add(timer_init(&presence_alive_timer), presence_alive_callback, 0,
              TT_PERIODIC, 60);

    /* Receive windows (W5 Task 9): close every window the last run left
     * open -- a crash, or a clean DIE/RESTART (the stores close before
     * clients leave) -- at the windows' own heartbeat, the last time a
     * build that keeps them was running.  Nothing opens again until the
     * first storage peer's burst has ended. */
    history_recv_boot();
    chathistory_boot_absences();
  }
#endif

  /* Paste HTTP listeners are configured via Port { paste = yes; ssl = yes; }
   * blocks in ircd.conf and started by add_listener() during init_conf().
   * Paste content is stored in ml_content via history's MDBX. */

  /* Initialize bouncer session registry.
   * Always init even when FEAT_BOUNCER_ENABLE is off — connection classes
   * with CRFLAG_BOUNCER can create sessions independently of the global flag.
   * The init is cheap (zeroes hash tables). */
  bounce_init();

  /* The PERSISTENCE extras' CAP 302 value, on their own vendor cap
   * (N027): draft/persistence is the spec's, which defines no value.  A
   * static token inventory (clients MUST tolerate unknown tokens);
   * attach-cursor = ATTACH accepts the optional last-seen-msgid catch-up
   * anchor. */
  cap_set_value(CAP_EVILNET_PERSISTENCE, PERSISTENCE_EXTRAS_VALUE);
  /* draft/metadata-2's limits, from the settings (the compiled-in value
   * is the defaults'); their feature hooks keep it in step after. */
  feature_notify_metadata_capvalue();
  feature_notify_metadata_batch_capvalue();
  /* While PERSISTENCE_DRAFT_EXTRAS keeps the old names working,
   * draft/persistence keeps the value too: clients written against them
   * read attach-cursor there (feature_notify_persistence_draft_extras()). */
  if (feature_bool(FEAT_PERSISTENCE_DRAFT_EXTRAS))
    cap_set_value(CAP_DRAFT_PERSISTENCE, PERSISTENCE_EXTRAS_VALUE);

  /* Restore persisted bouncer sessions (ghosts + channels) from MDBX.
   * Must run after bounce_init() and metadata_lmdb_init(), before event_loop().
   */
  {
    int restored = bounce_db_restore();
    if (restored > 0)
      log_write(LS_SYSTEM, L_NOTICE, 0, "Bouncer: restored %d sessions from MDBX", restored);
  }

#ifdef USE_LIBKC
  {
    /* Initialize libkc transport — needed by webpush, local SASL, and webhooks.
     * The Keycloak{} and Webhook{} blocks are the source of truth (with the
     * deprecated FEAT_KEYCLOAK_x / FEAT_WEBHOOK_x features as fallback); the
     * parser has already stashed the parsed values in sasl_conf, and we apply
     * them right after kc_init() lands. */
    int kc_needed = feature_bool(FEAT_CAP_draft_webpush)
                 || feature_bool(FEAT_SASL_LOCAL)
                 || feature_int(FEAT_WEBHOOK_PORT) > 0;

    if (kc_needed) {
      ircd_kc_adapter_init();
      if (kc_init(ircd_kc_get_event_ops(), ircd_kc_get_log_ops()) != 0) {
        log_write(LS_SYSTEM, L_ERROR, 0,
                  "Failed to initialize libkc HTTP transport "
                  "(webpush delivery, local SASL and webhooks are down)");
      } else {
        kc_transport_ready = 1;
        /* Apply parsed Keycloak{} + Webhook{} blocks (or fall back to features).
         * Re-initialises libkc's Keycloak REST API + arms local SASL on first
         * arrival, and starts the webhook listener if configured. */
        sasl_conf_boot_apply();
      }
    }
  }
#endif

  /* draft/webpush promises delivery.  Without the libkc HTTP transport --
   * a build without --enable-keycloak (the configure default is OFF), or
   * kc_init() failing -- no push can ever be sent, so advertising the cap
   * only collects registrations nobody can serve.  Refuse loudly, at a
   * log level every deployment keeps.  (Prod 2026-09-03: the whole block
   * above was compiled out, nothing logged, and the cap stayed on with no
   * VAPID key for months.) */
  if (feature_bool(FEAT_CAP_draft_webpush) && !kc_transport_ready) {
    static const char *const off[] = { "CAP_draft_webpush", "FALSE" };
#ifdef USE_LIBKC
    log_write(LS_CONFIG, L_ERROR, 0,
              "CAP_draft_webpush is on but the libkc HTTP transport failed to "
              "initialise: draft/webpush disabled (pushes could never be sent)");
#else
    log_write(LS_CONFIG, L_ERROR, 0,
              "CAP_draft_webpush is on but this build has no libkc: rebuild with "
              "./configure --enable-keycloak (needs libcurl and libjansson); "
              "draft/webpush disabled");
#endif
    feature_set(NULL, off, 2);
  }

  /* Webpush key setup is independent of the transport's health once it
   * exists: the VAPID key and its ISUPPORT token are what clients register
   * against.  STATS webpush reports both. */
  if (feature_bool(FEAT_CAP_draft_webpush))
    webpush_setup();

#ifdef USE_LIBGIT2
  /* Start GitSync after config is loaded (if the feature notify has not
   * already): its first sync runs a second from now, from the event loop */
  gitsync_start_timer();
#endif

  Debug((DEBUG_NOTICE, "Server ready..."));
  log_write(LS_SYSTEM, L_NOTICE, 0, "Server Ready");

  /* Open the gate: listener sockets were created+bound during init_conf()
   * but listen(2) was deferred so the kernel rejects (RST) any client
   * that tries to connect during the slow tail of init (rocksdb
   * DB::Open, bouncer restore, libkc/JWKS).  Now that all stored data
   * is loaded and we're about to enter event_loop(), it's safe to
   * start accepting. */
  /* The thread pool's signal pipe joins the event engine here, apart
   * from where the pool is started, so the two can move independently.
   * A task finished before this point is delivered at the loop's first
   * thread_pool_poll(). */
  if (thread_pool_is_running()) {
    if (socket_add(&thread_pool_wake, thread_pool_wake_event, 0,
                   SS_NOTSOCK, SOCK_EVENT_READABLE,
                   thread_pool_get_signal_fd()))
      thread_pool_wake_on = 1;
    else
      log_write(LS_SYSTEM, L_WARNING, 0,
                "Thread pool: cannot register its signal pipe with the event "
                "engine; finished tasks wait for the next timer or packet");
  }

  /* What CAP LS says of sasl from here is what cap-notify clients start
   * from: later changes are told as the difference (sasl_mechs.c). */
  sasl_told_set_now();

  server_boot_complete = 1;
  start_all_listeners();

  event_loop();

  return 0;
}


