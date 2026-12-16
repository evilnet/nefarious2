#ifndef INCLUDED_chathistory_ephemeral_h
#define INCLUDED_chathistory_ephemeral_h
/*
 * IRC - Internet Relay Chat, include/chathistory_ephemeral.h
 * Copyright (C) 2026 Nefarious Development Team
 *
 * In-memory PM ring, one per local Client.  It holds two kinds of row:
 *
 *  - The conversation of two parties without an account.  Such a pair has
 *    no durable anchor, so the history store is skipped and each message
 *    is appended to the ring of both ends (chathistory_ephemeral_store_
 *    pair).  CHATHISTORY pages it from the requester's own ring.
 *
 *  - A sender-only row: a private message its recipient's SILENCE kept
 *    from being delivered, of a pair whose delivered messages are in the
 *    history store (at least one party has an account).  The sender is
 *    answered as if it had been delivered, so its own history must show
 *    it too, and nobody else's may: the row is kept for the sender's
 *    connection alone (chathistory_sender_remember), under the pair key,
 *    msgid and time a stored row would have, and CHATHISTORY shows it to
 *    that connection merged into the store's rows (chathistory_sender_
 *    rows, chathistory_sender_targets).  It never reaches the store, the
 *    recipient, another connection of the sender or another server.
 *
 * Both kinds share one byte cap per client (EPHEMERAL_HISTORY_BYTES,
 * oldest evicted first) and go when the connection does: at exit, and
 * when a bouncer session's primary is held (the Client stays as a ghost
 * and may get another socket; chathistory_ephemeral_purge).  An entry
 * takes of the cap the bytes allocated for it, which are its strings'
 * lengths and a small fixed head: an ordinary message is a few hundred
 * bytes, so the default cap holds a couple of hundred of them.
 */

#ifndef INCLUDED_history_h
#include "history.h"      /* enum HistoryMessageType, struct HistoryMessage */
#endif

/* PM_PAIRKEY_BUFSIZE bounds an entry's pair key (chathistory_ephemeral.c).
 * This header is included before client.h in several translation units
 * (ircd_relay.c, m_chathistory.c, bouncer_session.c, this file's own
 * .c), so it must pull client.h itself rather than rely on include
 * order for the macro's visibility. */
#ifndef INCLUDED_client_h
#include "client.h"       /* PM_PAIRKEY_BUFSIZE */
#endif

#ifndef INCLUDED_chathistory_merge_h
#include "chathistory_merge.h"   /* enum hm_page_op, struct hm_pos */
#endif

struct Client;

/** The strings of a ring entry -- the ones a HistoryMessage is given at
 * query time -- in the order they are packed in it. */
enum EphemeralPmField {
  EPM_MSGID,
  EPM_TIMESTAMP,
  EPM_TARGET,                          /**< Canonical identity pair-key */
  EPM_ORIGINAL_TARGET,                 /**< Receiver nick at send time */
  EPM_SENDER,                          /**< nick!user@host */
  EPM_ACCOUNT,                         /**< Sender's account ("" for none) */
  EPM_CONTENT,
  EPM_TAGS,                            /**< Client tags, as stored */
  EPM_FIELDS
};

/** Single ring entry, allocated to the length of what it holds: the head
 * below and then its strings, each with its NUL, one after another.  A
 * string is kept no longer than a HistoryMessage holds of it (the pair
 * key: PM_PAIRKEY_BUFSIZE), so a row reads back as long as the store
 * would give it and one entry is a few kilobytes at the very most.
 * There is no multiline storage here: a conversation of two parties
 * without an account keeps no multiline batch at all, and a sender-only
 * multiline row keeps as many whole lines of its body as fit the text of
 * one row (chathistory_sender_remember). */
struct EphemeralPmEntry {
  struct EphemeralPmEntry *next;       /**< Singly-linked, oldest-first */
  enum HistoryMessageType type;
  /** What the entry takes of the ring's cap: the bytes allocated for it,
   * offsetof(text) and the strings with their NULs. */
  unsigned short bytes;
  unsigned short at[EPM_FIELDS];       /**< Where each string starts in text */
  /** A sender-only row: it stands in, for this connection alone, for the
   * store row a delivered message of the pair would have.  0: a row of a
   * conversation the ring itself holds (two parties without an account). */
  unsigned char sender_only;
  char text[];                         /**< The strings (EphemeralPmField order) */
};

/** Per-Client ring.  Allocated lazily on first insert. */
struct EphemeralPmRing {
  struct EphemeralPmEntry *head;       /**< Oldest entry */
  struct EphemeralPmEntry *tail;       /**< Newest entry */
  size_t total_bytes;                  /**< Sum of all entries' .bytes: never
                                            above the cap a row was last added
                                            under */
  unsigned int count;                  /**< Entry count (debug/stats) */
};

/** Record a PM that traveled between two ephemeral parties.  Inserts
 * on BOTH @a sender and @a recipient's rings (each side carries its
 * own copy so a disconnect only loses one side's view).  Called from
 * store_private_history when neither party is authed. */
extern void chathistory_ephemeral_store_pair(struct Client *sender,
                                              struct Client *recipient,
                                              const char *text,
                                              enum HistoryMessageType type,
                                              const char *msgid,
                                              const char *timestamp,
                                              const char *client_tags);

/** chathistory_ephemeral_store_pair() for a message the recipient's
 * SILENCE kept from being delivered: the conversation's row goes on the
 * @a sender's ring alone (a local sender), never on the recipient's. */
extern void chathistory_ephemeral_store_silenced(struct Client *sender,
                                                 struct Client *recipient,
                                                 const char *text,
                                                 enum HistoryMessageType type,
                                                 const char *msgid,
                                                 const char *timestamp,
                                                 const char *client_tags);

/* ------------------------------------------------------------------ */
/* Sender-only rows.  The three functions below are the only way in    */
/* and out: whoever stores such rows elsewhere later (a table for a    */
/* sender with an account) changes these and nothing that calls them.  */
/* ------------------------------------------------------------------ */

/** Remember, for @a sender's connection alone, a private message that was
 * not delivered because its recipient silences @a sender.  The row is
 * what the history store would have been given for the delivered message
 * (ircd_relay.c store_silenced_private_history builds it): @a pair the
 * conversation's pair key, @a original_target the recipient's nick,
 * @a sender_mask nick!user@host, @a account the sender's ("" or NULL for
 * none), @a client_tags as stored (the server's own session tags
 * included; stripped on playback), @a msgid and @a timestamp the ones the
 * sender's echo carried.  A HISTORY_GAP row has no content.  A
 * HISTORY_MULTILINE row's @a content is its lines joined by \x1F; when
 * that is longer than the text of one row (HISTORY_CONTENT_LEN - 1
 * bytes), the whole lines that fit are kept (the ring has no multiline
 * storage).  Nothing is kept for a client that is not ours, or when the
 * entry alone does not fit EPHEMERAL_HISTORY_BYTES. */
extern void chathistory_sender_remember(struct Client *sender,
                                        const char *pair,
                                        const char *original_target,
                                        const char *sender_mask,
                                        const char *account,
                                        enum HistoryMessageType type,
                                        const char *content,
                                        const char *client_tags,
                                        const char *msgid,
                                        const char *timestamp);

/** @a cli's own sender-only rows of the conversation @a pair, cut as one
 * CHATHISTORY page by the store's rules (hm_page_select: @a op, its
 * selectors @a p1 and @a p2 -- NULL for none --, @a limit), after the
 * rows of a type outside @a type_mask (0: every type) are left out, as
 * inside a store walk.  Only @a cli's own connection is read: never
 * another client's rows, whatever its account or session.
 * @param[out] out The page, ascending (history_free_messages); NULL when
 *   empty.
 * @param[out] complete 1 when nothing lies beyond the page in its
 *   direction (for AROUND: on either side).
 * @return The number of rows in *@a out. */
extern int chathistory_sender_rows(struct Client *cli, const char *pair,
                                   unsigned int type_mask,
                                   enum hm_page_op op,
                                   const struct hm_pos *p1,
                                   const struct hm_pos *p2, int limit,
                                   struct HistoryMessage **out,
                                   int *complete);

/** The conversations @a cli has sender-only rows of, for CHATHISTORY
 * TARGETS: one HistoryTarget per pair key whose newest such row is later
 * than @a lo_ms (epoch ms), stamped with that row's time.  *@a out is a
 * new list the caller frees with history_free_targets.
 * @return The number of targets. */
extern int chathistory_sender_targets(struct Client *cli, uint64_t lo_ms,
                                      struct HistoryTarget **out);

/* ------------------------------------------------------------------ */
/* The conversation of two parties without an account (never a         */
/* sender-only row: the readers below skip those).                     */
/* ------------------------------------------------------------------ */

/** Append a copy of EVERY entry of @a cli's ring whose target matches
 * @a canonical_target to *@a result_head, in ring (delivery) order;
 * returns how many.  The caller cuts the page (hm_page_select: the
 * subcommand, its selectors, the limit, the end tag -- as the store's
 * walks do) and frees with history_free_messages.  The ring is bounded
 * by a per-client byte cap, so "every entry" is bounded too: a few
 * hundred rows under the default cap. */
extern int chathistory_ephemeral_rows(struct Client *cli,
                                      const char *canonical_target,
                                      struct HistoryMessage **result_head);

/** Returns non-zero iff @a cli's ring has any entry whose target
 * matches @a canonical_target.  Used by check_history_access to gate
 * PM-history queries for ephemeral senders when LMDB has no record. */
extern int chathistory_ephemeral_has_target(struct Client *cli,
                                             const char *canonical_target);

/** The conversations in @a cli's ring, for CHATHISTORY TARGETS: one
 * HistoryTarget per pair key whose newest entry is later than @a lo_ms
 * (epoch ms), stamped with that entry's time.  *@a out is a new list the
 * caller frees with history_free_targets.
 * @return The number of targets. */
extern int chathistory_ephemeral_targets(struct Client *cli, uint64_t lo_ms,
                                         struct HistoryTarget **out);

/** Free @a cli's ring, both kinds of row, and detach it from the Client.
 * Idempotent. */
extern void chathistory_ephemeral_purge(struct Client *cli);

#endif /* INCLUDED_chathistory_ephemeral_h */
