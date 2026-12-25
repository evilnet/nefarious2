/** @file s_user.h
 * @brief Miscellaneous user-related helper functions.
 * @version $Id: s_user.h 1818 2007-07-14 02:40:01Z isomer $
 */
#ifndef INCLUDED_s_user_h
#define INCLUDED_s_user_h
#include <stdint.h>
#ifndef INCLUDED_sys_types_h
#include <sys/types.h>
#define INCLUDED_sys_types_h
#endif

struct Client;
struct User;
struct Channel;
struct MsgBuf;
struct Flags;
struct ConfItem;

/*
 * Macros
 */

/**
 * Nick flood limit.
 * Minimum time between nick changes.
 * (The first two changes are allowed quickly after another however).
 */
#define NICK_DELAY 30

/**
 * Target flood time.
 * Minimum time between target changes.
 * (MAXTARGETS are allowed simultaneously however).
 * Its set to a power of 2 because we devide through it quite a lot.
 */
#define TARGET_DELAY 128

/* return values for hunt_server() */

#define HUNTED_NOSUCH   (-1)    /**< if the hunted server is not found */
#define HUNTED_ISME     0       /**< if this server should execute the command */
#define HUNTED_PASS     1       /**< if message passed onwards successfully */

/* send sets for send_umode() */
#define ALL_UMODES 0  /**< both local and global user modes */
#define SEND_UMODES 1  /**< global user modes only */
#define SEND_UMODES_BUT_OPER 2  /**< global user modes except for FLAG_OPER */

/* used when sending to #mask or $mask */

#define MATCH_SERVER  1 /**< flag for relay_masked_message (etc) to indicate the mask matches a server name */
#define MATCH_HOST    2 /**< flag for relay_masked_message (etc) to indicate the mask matches host name */

/* used for parsing user modes */
#define ALLOWMODES_ANY	0 /**< Allow any user mode */
#define ALLOWMODES_DEFAULT  1 /**< Only allow the subset of modes that are legit defaults */
#define ALLOWMODES_SVSMODE 2 /**< Allow any user mode to be changed ignoring restrictions */
#define ALLOWMODES_ALIAS_SYNC 4 /**< Alias->primary mode sync: force +o propagation */

/* flags for do_oper() */
#define OPER_FLAG_SILENT 1 /**< Suppress oper announcement, OPERMOTD, and log */

/** Formatter function for send_user_info().
 * @param who Client being displayed.
 * @param sptr Client requesting information.
 * @param buf Message buffer that should receive the response text.
 */
typedef void (*InfoFormatter)(struct Client* who, struct Client *sptr, struct MsgBuf* buf);

/*
 * Prototypes
 */
extern struct User* make_user(struct Client *cptr);
extern void         free_user(struct User *user);
extern void         free_user_lists(struct Client *cptr);
extern int          register_user(struct Client* cptr, struct Client *sptr);

extern void         user_count_memory(size_t* count_out, size_t* bytes_out);

extern int set_nick_name(struct Client* cptr, struct Client* sptr,
                         const char* nick, int parc, char* parv[],
                         int svsnick);
/* The msgid and time (epoch ms) the next set_nick_name() gives its NICK
 * event, instead of minting or reading the link's tags: SVSNICK, which
 * every server applies itself, so the first one's msgid travels on the
 * relayed SVSNICK (N067).  Consumed by that call; NULL disarms. */
extern void set_nick_name_event(const char *msgid, uint64_t time_ms);
/* set_nick_name() for a nick change another server's bouncer device asked
 * its session user, our client, for: the refusal numerics also go to
 * @a device, and the user's resulting nick goes back toward @a cptr. */
extern int set_nick_name_device(struct Client* cptr, struct Client* sptr,
                                struct Client* device, const char* nick,
                                int parc, char* parv[], int svsnick);
/* Refuse that request before set_nick_name()'s checks (@a reply: 433 for a
 * nick held or juped here, 432 for one invalid here): the user and the
 * device told, the user's nick back toward @a cptr when it is a link. */
extern int set_nick_name_refused(struct Client *cptr, struct Client *sptr,
                                 struct Client *device, int reply,
                                 const char *nick);
/* A device's rename request for our session user @a sptr, judged here,
 * the primary's server: from BX W (@a from_bxw, nothing renamed yet: an
 * accepted rename goes to every link), or from an alias-numeric N of a
 * device's server that renamed already (@a link answered). */
extern int nick_device_request(struct Client *link, struct Client *sptr,
                               struct Client *device, const char *asked,
                               const char *ts, int from_bxw);
/* One-shot: the next register_user() of a remote client relays its N to
 * IRCv3-aware links only (legacy links learn that user some other way,
 * e.g. a BX P renumbering a face they already hold).  Every
 * register_user() call clears it, whatever client it registers; arm it
 * immediately before the set_nick_name() that introduces the client and
 * clear it again when that call returns. */
extern void set_nick_relay_withhold_legacy(void);
extern void clear_nick_relay_withhold_legacy(void);
/** Apply one mode-synced flag (metadata_mode_sync[]) that an account row
 * changed to one of OUR connections of the account, the way a self MODE
 * looks: the flag, the user counts, the client told (MODE <nick> +x, not
 * for a held ghost), an M line to every server, and the session's local
 * devices through the session mode mirror.  A no-op for a remote copy, a
 * device (alias) and a connection whose flag already matches.
 * @param[in] cptr The connection.
 * @param[in] flag The mode flag (enum Flag).
 * @param[in] on Nonzero to set it, zero to clear it.
 */
extern void umode_sync_apply(struct Client *cptr, int flag, int on);
/** Does the default user mode of @a cptr's connection class (the umode a
 * Client block gives at registration) set @a flag?  The value of a
 * mode-synced flag for a connection whose account has no row for it, as
 * for a connection that registered without an account.
 * @param[in] cptr Our connection.
 * @param[in] flag The mode flag (enum Flag).
 * @return Nonzero when the class default sets it. */
extern int umode_class_default(struct Client *cptr, int flag);
/** umode_sync_apply(), except that @a untold -- @a cptr itself or a device
 * of its session, still in its registration burst -- is not told: its flag
 * changes silently and its sign-on mode line (send_umode_signon()) says
 * it, once.  NULL: as umode_sync_apply(). */
extern void umode_sync_apply_butone(struct Client *cptr, int flag, int on,
                                    struct Client *untold);
extern void send_umode_out(struct Client* cptr, struct Client* sptr,
                          struct Flags* old, int prop);
extern void send_umode_out_device_toward_primary(struct Client *device,
                                                 struct Client *primary,
                                                 struct Flags *device_old);
extern void send_umode_out_device_oper(struct Client *device,
                                       struct Client *primary,
                                       struct Flags *primary_old);
extern int whisper(struct Client* source, const char* nick,
                   const char* channel, const char* text, int is_notice);
extern void send_user_info(struct Client* to, char* names, int rpl,
                           InfoFormatter fmt);

extern int hidden_host_now(struct Client *cptr, char *newhost,
                           char *newuser);
extern int hide_hostmask(struct Client *cptr);
extern int unhide_hostmask(struct Client *cptr);
extern int set_user_mode(struct Client *cptr, struct Client *sptr,
                         int parc, char *parv[], int allow_modes);
extern void do_oper(struct Client* cptr, struct Client* sptr,
                    struct ConfItem* aconf, int flags);
extern int user_set_away(struct User *user, char *message);
extern int away_apply(struct Client *cptr, struct Client *sptr,
                      char *away_message, int interactive);
/* draft/pre-away: a user whose every connection said AWAY * is stored and
 * relayed as away "*"; only a client that did not negotiate draft/pre-away
 * is shown FEAT_AWAY_STAR_MSG instead, at the moment we write to it. */
extern const char *away_text_for(struct Client *viewer, const char *away);
/* Sends CMD_AWAY to other servers, for local away changes and relays
 * alike: substitutes FEAT_AWAY_STAR_MSG for legacy peers when away is
 * the pre-away star.  Not the only CMD_AWAY sender: ms_away relays a
 * legacy sender's literal "*" verbatim itself, judged by the link it
 * arrived on.  NULL/"" away is "no longer away"; see ircd/m_away.c for
 * the full contract (including the never-arm-s2s_alias_source rule). */
extern void away_send_to_servers(struct Client *from, struct Client *one,
                                 const char *away);
extern void away_notify_common(struct Client *sptr, struct Client *one,
                               const char *text);
extern void away_notify_channel(struct Client *sptr, struct Channel *chptr,
                                const char *text);
extern int is_silenced(struct Client *sptr, struct Client *acptr, int ischanmsg);
/** Whether a private message from @a sptr to @a acptr is refused by
 * @a acptr's SILENCE list.  One user never silences itself: a message to
 * oneself, or between a bouncer session's own connections (its primary
 * and its devices, by either one's face), is never judged, whatever mask
 * the list holds (*!*@*, or the user's own host), and no list is read.
 * Anything else is is_silenced()'s to judge, with the client handed in:
 * a device that sends is matched as its session's primary there, so the
 * sender's server and the target's judge one face.  On the receiving
 * server the PRIVMSG, NOTICE, multiline and TAGMSG handlers hand in the
 * primary for another server's device (a mask is then sent back toward
 * the primary); ms_invite() hands in the line's source as it came, with
 * the same verdict (a mask goes back toward the device's server, naming
 * the device).  The sender's server hands in the device, and nothing is
 * sent back for it.  Every private-message path asks this, on the
 * sender's server and on the target's: PRIVMSG and NOTICE
 * (relay_private_refused(), the user@server forms, the receiving relay),
 * a multiline batch, TAGMSG, INVITE and CPRIVMSG/CNOTICE.  Channel
 * messages and web push ask is_silenced().
 * @param[in] sptr The sender.
 * @param[in] acptr The target user.
 * @return Non-zero when the message is silenced. */
extern int is_silenced_private(struct Client *sptr, struct Client *acptr);
/** Whether @a cptr's SILENCE list holds a positive (non-~) mask: channel
 * messages from a matching sender skip it (FEAT_SILENCE_CHANMSGS, applied
 * on the sender's server), so the receive windows never count it. */
extern int has_positive_silence(const struct Client *cptr);
extern int hunt_server_cmd(struct Client *from, const char *cmd,
			   const char *tok, struct Client *one,
			   int MustBeOper, const char *pattern, int server,
			   int parc, char *parv[]);
extern int hunt_server_prio_cmd(struct Client *from, const char *cmd,
				const char *tok, struct Client *one,
				int MustBeOper, const char *pattern,
				int server, int parc, char *parv[]);
extern struct Client* next_client(struct Client* next, const char* ch);
extern char *umode_str(struct Client *cptr);
extern void user_apply_umode_str(struct Client *cptr, const char *modes);
extern void send_umode(struct Client *cptr, struct Client *sptr,
                       struct Flags *old, int sendset);
extern void send_umode_signon(struct Client *sptr);
extern void set_snomask(struct Client *, unsigned int, int);
extern int is_snomask(char *);
extern int check_target_limit_for(struct Client *asker, struct Client *sptr,
                                  void *target, const char *name, int created);
extern int check_target_limit(struct Client *sptr, void *target, const char *name,
    int created);
extern void add_target(struct Client *sptr, void *target);
extern unsigned int umode_make_snomask(unsigned int oldmask, char *arg,
                                       int what);
extern int send_supported(struct Client *cptr);
extern int send_supported_batched(struct Client *cptr);
extern struct SLink *get_isupport_lines(void);
extern int do_nick_name(char* nick);

extern void user_setcloaked(struct Client *cptr);

extern void init_isupport(void);
extern void del_isupport(const char *name);
extern void add_isupport(const char *name);
extern void add_isupport_s(const char *name, const char *value);
extern void add_isupport_i(const char *name, int value);
extern void send_isupport_update(void);

#define NAMES_ALL 1 /**< List all users in channel */
#define NAMES_VIS 2 /**< List only visible users in non-secret channels */
#define NAMES_EON 4 /**< Add an 'End Of Names' reply to the end */
#define NAMES_DEL 8 /**< Show delayed joined users only */

void do_names(struct Client* sptr, struct Channel* chptr, int filter);

/* abort_sasl()'s second argument: the reply the client gets. */
#define SASL_ABORT_REPLY_ABORTED 0  /**< 906 ERR_SASLABORTED */
#define SASL_ABORT_REPLY_TIMEOUT 1  /**< 904 ERR_SASLFAIL ":request timed out" */
#define SASL_ABORT_REPLY_NONE    2  /**< none: the caller sent the failure (905) */

extern int abort_sasl(struct Client* cptr, int timeout);

#endif /* INCLUDED_s_user_h */
