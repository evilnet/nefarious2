/*
 * ml_s2s_stubs.h - a small network around ms_multiline() (m_batch.c)
 *
 * We are "me".  "peer" is the fork link a batch arrives on, "legacy" a link
 * without multiline and "fork" one with it.  Channel #c has a member behind
 * each of "legacy" and "fork", and a local member with no multiline.  Every
 * line sent is kept in sent[] as "<to> <numeric or name> <command> <text>".
 */
#ifndef INCLUDED_ml_s2s_stubs_h
#define INCLUDED_ml_s2s_stubs_h

struct Channel;
struct Client;

extern struct Client peer, legacy, fork_link;
extern struct Client sender, device, local;
extern struct Channel *chan;
/* server_relay_channel_allowed(): the is_notice it was given (-1: not asked),
 * and whether it refuses. */
extern int relay_notice, relay_refuses;

extern char sent[64][600];
extern int n_sent;

extern void net_setup(void);
/* The one line sent to `to' that contains `what', or NULL. */
extern const char *sent_to(const char *to, const char *what);

#endif
