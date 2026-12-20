/** @file server_flags.h
 * @brief The flag letters this server announces in its own SERVER line.
 *
 * A link's handshake sends our SERVER line from two places: server_estab()
 * (s_serv.c) for a link we accepted, completed_connection() (s_bsd.c) for
 * one we made.  Both must announce the same letters, so both ask here.
 * Pure: the caller reads the features (cmocka: server_flags_cmocka).  The
 * reader of another server's letters is set_server_flags() (m_server.c).
 */
#ifndef INCLUDED_server_flags_h
#define INCLUDED_server_flags_h

#include <stddef.h>

/** Room for the '+', every letter server_own_flags() can write and the
 * NUL. */
#define SERVER_OWN_FLAGS_LEN 16

/** Write the flag string of our own SERVER line ("+" and the letters).
 *
 *   h  hub (the HUB feature)
 *   6  IPv6 addresses understood (always)
 *   o  oplevels (the OPLEVELS feature)
 *   v  IRCv3-aware server-to-server extensions (always)
 *   F  the BX F (reconcile-end) handshake is supported (always): the mark
 *      of a server that reads the bouncer lines' fork forms
 *   H  the bouncer hold mark (,H) is stamped and relayed -- only while
 *      P10_MESSAGE_TAGS is on: the mark rides the compact tags
 *   N  the one writer of its session users' nicks (BX W); always: both
 *      ends of a route must agree
 *   S  status messages are relayed as PRIVMSG/NOTICE marked ,P<status>
 *      (always)
 *   K  the relay rules for two same-nick clients of one bouncer session
 *      met across a server that hosts neither are followed -- only while
 *      P10_MESSAGE_TAGS is on.  A relayed N is followed by the session
 *      id it carries (,S), which rides the compact tags too.  A server
 *      with the tags off still reads a region it is sent, and follows
 *      that N itself; but it sends none, so the N it relays on carries no
 *      id and every server behind it answers with the classic rules.  A
 *      server between declines an N only while every 'F' server it knows
 *      of announces 'K' (bounce_relay_meets()), so a server that cannot
 *      pass the id on must not announce it (stricter than needed for one
 *      with no server behind it).
 *   Y  the yield rule across a server between (ship 2b) -- only while
 *      P10_MESSAGE_TAGS is on, as K.  A per-link letter: a server acts
 *      on it over a link only when it announced it there itself and read
 *      it from the far end (IsRelayYieldLink()), and passes on nobody's.
 *      Over such a link the server between declines the linking server's
 *      N of a session member at one nick time whatever the two numerics
 *      and states, and the linking server's live session primary yields
 *      to a relayed N with no trusted hold mark, then asks the kept
 *      client's server (a PING) before it says what the swap handed over
 *      toward that link (bounce_relay_keeps(), bounce_nick_verdict()).
 *
 * A stock server ignores the letters it does not know
 * (set_server_flags() has no default in its switch).  The letters are
 * read once, at the link: after a runtime change of P10_MESSAGE_TAGS the
 * link has to be made again for 'H', 'K' and 'Y' to follow it.  'Y' and
 * 'K' go when no build before them is left; the rules then hold
 * unconditionally.
 *
 * @param[out] buf          Where to write; always NUL-terminated.
 * @param[in]  size         Room at @a buf (SERVER_OWN_FLAGS_LEN holds all).
 * @param[in]  hub          The HUB feature.
 * @param[in]  oplevels     The OPLEVELS feature.
 * @param[in]  message_tags The P10_MESSAGE_TAGS feature.
 * @return @a buf.
 */
extern const char *server_own_flags(char *buf, size_t size, int hub,
                                    int oplevels, int message_tags);

#endif /* INCLUDED_server_flags_h */
