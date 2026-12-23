---
name: p10-protocol
description: P10 server-to-server protocol reference for Nefarious and X3 — message and numeric format, command tokens, IP encoding, the SASL flow, and IRCv3 S2S extensions (MD metadata — MDQ retired on crdt-mesh era-2, prod fork retains until cherry-pick — MR read markers, TG tagmsg). Use when parsing or emitting P10, debugging BURST/SQUIT, or adding S2S commands.
---

# P10 Protocol Skill

This skill provides expertise on the P10 server-to-server protocol used between Nefarious IRCd and X3 Services.

## Protocol Overview

P10 is the server-to-server protocol used by Undernet-derived IRC servers (including Nefarious). Messages use numeric identifiers for servers and users rather than names.

## Message Format

```
[SOURCE_NUMERIC] [TOKEN] [PARAMETERS...]
```

- **Source Numeric**: 2-char server numeric or 5-char user numeric (server + 3-char client)
- **Token**: 1-2 character command abbreviation (defined in `msg.h`)
- **Parameters**: Space-separated, last param can be prefixed with `:` for spaces

### S2S compact tag region (fork links only)

Toward an IRCv3-aware link (SERVER flag `v`) with `P10_MESSAGE_TAGS` on, a line may start with one compact tag region (`format_s2s_tags_with_client`, send.c; parsed in `parse_server`, parse.c):

```
@A<time_7><msgid_14>[,S<sessid>[,H<mark>]][,M<flag><batchref>][,F<msgid>][,P[<status>]][,C<client-tags>] <line>
```

| Segment | Meaning |
|---|---|
| `A` | version; the event's time (7 base64) and msgid (14) |
| `,S` / `,H` | bouncer session id of the line's client / its hold mark (beside `,S` only) |
| `,M` | multiline framing on `ML` lines: flag (`+` `c` `-` `.`) + batch reference |
| `,F` | multiline fallback mark on a `P`/`O` line: one of the single-line fallback lines (preview lines and the `[N more lines]` NOTICE) an originating server sent for multiline message `<msgid>`, which it stored whole. A server the line passes through does not store it (`store_relayed_pm`, ircd_relay.c) and re-arms `,F` toward its next fork hop; the target's own server stores it as usual. Server-to-server only. |
| `,P` | status-message PRIVMSG mark on a `WC`/`WH`/`WV` line (#226), no data: the line is a `PRIVMSG @#chan` (`%#chan`, `+#chan`). The line is the one a `NOTICE @#chan` sends, lead `@ `/`% `/`+ ` included, so legacy servers (no tag region) and fork servers that do not know `,P` show today's `NOTICE @#chan :@ <text>`. A server that reads it (`server_relay_channel_statusmsg`, ircd_relay.c) gives its own members `PRIVMSG @#chan :<text>` -- exactly the token's two-byte lead stripped (`ircd_statusmsg_unlead`); a missing lead means the NOTICE form -- relays the line unchanged and re-arms `,P` (`sendcmdto_set_statusmsg_privmsg`, send.c). Never stored. Sent only toward a link without `S`; an `S` link gets the `,P<status>` form. Server-to-server only. |
| `,P<status>` | status message (#226), one byte `@`/`%`/`+`: the line, a `P` or `O` to `#chan` (no status in the target), is a `PRIVMSG`/`NOTICE` to `<status>#chan`. Sent only to a link that announced `S` in its SERVER flags (`FLAG_STATUSMSG_AWARE`); every other link gets the wall line (`WC`/`WH`/`WV`, lead included, bare `,P` for a PRIVMSG toward a `v` link), so a server that would deliver a `P #chan` to the whole channel never sees one. The receiver (`server_relay_tagged_statusmsg` → `server_relay_statusmsg_core`, ircd_relay.c) delivers `PRIVMSG|NOTICE <status>#chan :<text>` to members with that status or higher and relays it per link the same way; it is never stored. Any other data is ignored. Server-to-server only. |
| `,C` | client-only tags, **always last** (its value may contain commas, it runs to the end of the region) |

A receiver skips a segment letter it does not know (parse.c `default:`), and does not relay it: a new segment rolls out without breaking older fork servers, which simply do not act on it. Legacy links never get the region.

## Numeric Format

| Type | Format | Example | Description |
|------|--------|---------|-------------|
| Server | 2 chars | `AB` | Base64-encoded server ID |
| User | 5 chars | `ABAAA` | Server (2) + client suffix (3) |

The numeric is derived from the server's position in the network and uses a base64-like encoding (A-Z, a-z, 0-9, [, ]).

## Complete P10 Token Reference

### Core Commands
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `N` | NICK | Introduce user / nick change |
| `Q` | QUIT | User disconnect |
| `S` | SERVER | Server introduction |
| `SQ` | SQUIT | Server quit |
| `P` | PRIVMSG | Private message |
| `O` | NOTICE | Notice message |
| `G` | PING | Ping request |
| `Z` | PONG | Ping response |

### Channel Commands
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `J` | JOIN | Channel join |
| `L` | PART | Channel part |
| `K` | KICK | Channel kick |
| `I` | INVITE | Channel invite |
| `M` | MODE | Mode change |
| `T` | TOPIC | Topic change |
| `C` | CREATE | Channel creation |
| `B` | BURST | Netburst channel state |

### Services Commands
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `AC` | ACCOUNT | Set/update user account |
| `FA` | FAKE/FAKEHOST | Set virtual host |
| `SASL` | SASL | SASL authentication relay |
| `MK` | MARK | Mark user with metadata |
| `SW` | SWHOIS | Set WHOIS extra info |
| `SM` | SVSMODE | Services mode change |
| `SN` | SVSNICK | Force nick change |
| `SJ` | SVSJOIN | Force channel join |
| `SP` | SVSPART | Force channel part |
| `SX` | SVSQUIT | Force quit |
| `SR` | SETNAME | Change user realname (GECOS) |
| `SE` | SETTIME | Set network time |

### Administrative
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `D` | KILL | Kill user |
| `GL` | GLINE | G-line (global ban) |
| `SU` | SHUN | Shun user |
| `ZL` | ZLINE | Z-line (IP ban) |
| `OM` | OPMODE | Oper mode change |
| `CM` | CLEARMODE | Clear channel modes |

### Netburst
| Token | Full Command | Purpose |
|-------|--------------|---------|
| `EB` | END_OF_BURST | End of netburst |
| `EA` | EOB_ACK | End of burst acknowledgment |

**A BURST that wins on its timestamp takes the key, Upass and Apass whole** (2026-12-19).  `ms_burst()`'s wipe-out clears ours before the BURST's mode string is parsed, so the winner's are set whatever they sort (the sort rule, `ircd_strcmp() <= 0` keeps ours, is for two channels of the SAME timestamp) and are relayed whole.  One the BURST does not carry is settled after the relay (`burst_settle_lost()`): a BURST from the server that made it (`cptr == sptr`) carries that server's whole channel, so ours stays cleared, our members are told, and every other server is told by a server `MODE #c -kUA * * * <new ts>` after the relayed BURST (it names none of ours: a forced server MODE removes whatever key or password it names, on fork, stock and X3 alike); a BURST passed on by another server may have lost the key on the way (a server without this keeps its own where it sorts first or is the same, and relays no `k`), so our KEY is put back, and the server on the way that cleared it tells us by that MODE; a key the BURST names and the parse refused (not clean) is put back too (kept, a key leaves the channel closed; cleared, it would leave it open while the winner is keyed).  An Apass or Upass is NEVER put back (2026-12-19, after the push): a JOIN with either gives ops (the Apass, manager too) past `+k`, `+i`, `+l` and bans, so one kept from the losing channel lets its holder take ops in the winning one.  Ours stay cleared also for a BURST passed on (our members are told; the other servers only by the first server to get the BURST, so no server is told once per server in front of it), for a password the parse refused, and while we do not announce op-levels (`FEAT_OPLEVELS`: `channel_modes()` leaves them out of a BURST to a link without `FLAG_OPLEVELS`, so their absence says nothing).  Cost: where the winner has one and the BURST we got does not carry it, this server has none until it is set again, so a JOIN with it is refused here.  A BURST with no mode string goes the same way.  Mixed builds: a server without this keeps the defect for its copy and, when it is the first to get the BURST, for the servers behind it; an older or stock server behind one with it is told a key we cleared, and gets the winner's key in the relay, but keeps its own where that sorts first (so it can then disagree with the fixed server in front of it, where before both kept the loser's).  A server applying the MODE shows a HACK(3) when OPLEVELS is off.  Not covered: a BURST passed on by a server that had no key, from a keyless winner (ours is put back); a limit or redirect a BURST with no mode string leaves in force.  Tests: cmocka `reveal_handlers_cmocka` (`burst_ts_loss_*`, `a_burst_passed_on_*`, `a_burst_with_no_modes_*`, `a_key_the_burst_names_*`, `a_password_the_burst_names_*`, `with_oplevels_off_*`); testnet `tests/src/ircv3/channel-key-ts-loss.test.ts`.

## Bouncer nick requests: `BX W` and SERVER flag `N`

- **SERVER flag `N`** (`FLAG_NICKWRITER`): the server is the one writer of its session users' nicks and handles `BX W`.  Announced unconditionally in our own SERVER line (`+...vF[H]N`) and repeated when relaying another server's SERVER line; a legacy server never repeats it, so every server behind a legacy or older fork hop is seen without it.  `nick_writer_route(home)` = every server from `home` up to our link is IRCv3-aware and has `N`.
- **SERVER flag `K`** (`FLAG_RELAY_RULES`): the server follows the relay rules for two same-nick clients of one bouncer session met across a server that hosts neither (it follows the N a yielding server relays with no hold mark at one nick time; a server that cannot answers it with the classic rules, a KILL).  Announced in our own SERVER line only while `P10_MESSAGE_TAGS` is on, as `H` is: a relayed N is followed by the session id on it (`,S`), and a server with the tags off sends none -- it still reads a region it is sent and follows that N itself, but the N it relays on carries no id and the servers behind it answer with the classic rules (so the gate is stricter than needed for a tags-off server with nothing behind it).  **One writer for our own letters:** `server_own_flags()` (`server_flags.c`, cmocka `server_flags_cmocka`), asked by both ends of a handshake (`server_estab()`, `completed_connection()`): `+[h]6[o]vF[H]NS[K]`; a new letter goes there.  Repeated when relaying another server's SERVER line; an older fork server never repeats it, so every server behind such a hop is seen with `F` and without `K`; a legacy server repeats neither letter, so a fork server behind one is seen as a legacy server and is not counted.  Read in one place: a server between declines an N (`bounce_relay_meets()`) only while every server it knows of that announces `F` announces `K` too (`relay_rules_everywhere()`, a walk of the server tree as it is at that N: a server whose SERVER line has not been read yet is not in it).  No line changes with it.  After a runtime change of `P10_MESSAGE_TAGS` the link must be made again for the letter to follow, as for `H` (`feature_notify_p10_message_tags()` warns for both).  Sunset: when no fork build before it is left, the check goes first and the letter one release later.
- **SERVER flag `Y`** (`FLAG_RELAY_YIELD`, ship 2b, 2026-12-20): the linking side's yield rule across a server between (bouncer-architecture skill).  Announced exactly when `H` and `K` are, while `P10_MESSAGE_TAGS` is on, last in our own letters (`+[h]6[o]vF[H]NS[K][Y]`, `server_own_flags()`).  A per-link letter, never relayed: read from the far end of a link (`FLAG_RELAY_YIELD`), our own SERVER line to that link recorded (`FLAG_RELAY_YIELD_SENT`), acted on over that link only when both ends announced it (`IsRelayYieldLink()`).  With it, the linking server asks the kept client's server across the server between with an ordinary `PING <our name> :<its name>`, which the server between passes on by name (`ms_ping()`) and whose `PONG <its numeric> :<our name>` comes back by our name (`ms_pong()`): no new token.  Sunset: goes with `K`.
- **`<DS> BX W <device YYXXX> <nick> <ts>`** — a bouncer device on DS asks its primary's server for a rename; sent only on an all-`N` route, toward `cli_from(primary)`, by `sendcmdto_one`.  The primary's server answers an accepted rename with an ordinary `<P> N <nick> <ts>` to EVERY link (the request's included), a refusal with the numeric (432/433/437/438) addressed to the device's numeric.  Never sent to a legacy server.
- **`<S> BX W <device> <nick> <ts> R`** — a returned request: the device was promoted on the request's side while it was in flight; sourced by the server returning it (a line under DS's own prefix coming back to DS is a fake direction).
- Receivers accept a request only from the device's own server over the device's direction and never for a client of their own; a forged line is a protocol violation (DESYNCH wallops).  Older fork servers forward an unknown BX subcommand cut to its letter (`BX W` alone), which is why the route needs `N` on every hop.

## Bouncer session echo: `BX E` and `BX M` (#229)

A DM one device of a session sends is copied to the session's devices on other servers (`bounce_echo_pm_to_session`, m_batch.c's multiline DM loop).  Both lines are addressed to the device's numeric, sourced from the sender's server, and only ever routed toward fork servers (an alias is known only through BX C).  `BX M` also delivers a multiline DM to the *recipient's* devices on other servers (m_batch.c); there the `<primary>` field is the sender.

```
[@A<time><msgid>,C<client-tags> ]<S> BX E <dest YYXXX> <primary YYXXX> <P|O> <target-nick> <msgid|*> :<text>
[@A<time><msgid>,C<client-tags> ]<S> BX M +<bid> <dest> <primary> <P|O> <target-nick> <msgid|*> [@<client-tags>] :<line>
<S> BX M <bid> <dest> :<line>        (c<bid>: a draft/multiline-concat line)
<S> BX M -<bid> <dest> :<paste-url>
```

- **Tag region** (fork senders since #229): the message's time and the sender's client-only tags ride the compact tag region of `BX E` and of the BX M start line (`sendcmdto_one_region`), only toward a link where `send_s2s_tags_on()` holds (IRCv3-aware, `P10_MESSAGE_TAGS`) and only with a 14-char msgid; otherwise the bare line.  Since #163 the region goes with or without client tags (`@A<time><msgid>` alone when there are none): the receiver must read the copy's time from the region, where a peer clock too far ahead has already been replaced by its own (parse_server), and not from the msgid, which still carries the origin's clock.  Whole up to 4094 bytes, outside the 510-byte body, so the text budget is unchanged.
- **Receiver** (`bounce_alias_echo`, `bounce_alias_multiline_echo`): the region is used only when it is the current line's stash AND its msgid equals the line's msgid parameter (`bounce_bx_event_pick`, bouncer_wire.c; a deferred line keeps its own copy for its replay, which runs during the BX C).  Otherwise the time is the one the msgid carries (`msgid_decode_time_ms`) and there are no tags.  Delivered through `sendcmdto_one_delivery` with that event armed: the recipient's msgid and time, the client tags only to a device with message-tags (decided on the device's own server), never its label or open batch.  A BX M batch keeps its tags on the heap (region ahead of the body parameter) and its opener carries time, msgid, account and tags like the local echo's.  Only connections with echo-message get either (bouncer-architecture #11).
- **BX M body `@<client-tags>`**: what older servers read.  A new sender adds it only when whole -- at most `BX_M_BODY_CTAGS_MAX` (511, an older receiver's buffer) and the untagged line, first line's text included, still fits 510 bytes (`bounce_bxm_body_ctags_sendable`, measured with the send's own format `BXM_START_CTAGS_FMT`); otherwise an older receiver delivers the batch untagged.  (An older sender sends it regardless; with long tags its line is cut at 510, the text parameter is lost and its receiver takes the tag string as the first line.)
- **Middle fork hop**: re-sends BX E and a BX M start line (with or without the body parameter) through `sendcmdto_one_ctags`, keeping the region under the same guard; an older middle hop strips the region (the far receiver then decodes the time, no tags) and drops a start line that has the body parameter.
- **Skew**: new→new tags + exact time; old sender or old middle → exact time from the msgid, no tags; old receiver → as before.  A copy that arrives without a region (an older sender or middle hop, tags off on a link) takes the msgid's time unchecked: with the origin's clock too far ahead it shows that clock's time while every other line of the message shows ours.  `*` lines (per-line `BX E` fallback lines after the first) have neither msgid nor time.

## Bouncer rebind told: `BX B`

A server that holds a session's ghost reuses it for the client another server's N introduces in that session (a rebind), and relays that N to nobody.  It tells the other fork servers:

```
<R> BX B <old YYXXX> <sessid> <L|H> :<nick> <hops> <ts> <user> <host> [+<modes> [<args>]] <ip> <new YYXXX> :<realname>
```

- `<R>` is the rebinding server and `<old>` its ghost's numeric; `L`: the client is live on its server, `H`: held there.
- **The N is ONE trailing parameter**: the N as it arrived, from its nick on, split by the receiver as the parser splits a line.  `parse.c` gives a server line `MAXPARA` (15) parameters and an N has up to 14, so the four in front would cut it.  The text from the subcommand letter on is at most `BX_B_TEXT_MAX` (504) bytes: a longer one gives up bytes of the realname, never of another parameter and never part of a character (the sender moves the cut back to a UTF-8 boundary), and an N that does not fit with an empty realname is not told (the rebind happens all the same; WARNING).
- **Sent** by `rebind_announce()` in `rebind_ghost()`: to every IRCv3-aware link but the one the N came over (that side never had the ghost) and but a burst-gated one (`sendcmdto_serv_butone_v3()` skips it: it has no N of `<R>`'s to renumber and gets the client under `<new>` in the held burst), while the ghost still carries its old numeric and before any other line names the new one.  Legacy links get `BX P <old> <new>`, as before.
- **Receiver** (`bounce_rebind_told()`): its legacy links get `BX P <old> <new>`; its copy is renumbered in place and takes what the N says (`rebound_identity()`, the function `<R>` applied, from the one reader `rebind_n_read()`); the record whose primary the copy is goes live (`L`) or held by the new server (`H`) -- a record that disagrees with the line (another session id, another primary, none) is logged and not repaired; the line goes on to its other fork links as it came, under `<R>`; its own devices that follow the client are announced again (BX C, caps).
- **Refusals** (`rebind_told_refused()`): a line that fails a check changes nothing on the receiver.  It **stops there** (WARNING, not forwarded) when it is not what `<R>` says: the source is not a server; `<old>` is not a numeric of the source's own (`FindNServer(<old>)`, whether or not the receiver has a client under it); `<new>`'s server is unknown, is the receiver, is not behind the link the line came over, or is the source itself; the N's IP does not decode.  One true line stops as well, and ends the receiver's copy: `<new>`'s server is not known to the receiver -- it left there (a SQUIT from its side of `<R>`) while the line was on its way, and the client is gone there and behind it either way.  `<R>` gave `<old>` up and nothing it sends would end the copy, so a user under `<old>` (never a device) leaves the receiver as a user of a split server does: `exit_client(<link>, <copy>, <R>, "*.net *.split")` -- a `Q`, never a KILL, to every link but the one the line came over, under one msgid and time on all of them (the line's, or minted once); the line is not forwarded.  The receiver drops its own record of that session first, with no `BS X` and no `BX P` (the session lives on at `<R>`); a device of the receiver's own on it leaves before the copy (`BX X`, to every link).  A stock legacy server's `BX P` reader has the same gap and keeps `<old>` (not fixed here).  It is **passed on** (INFO) when only the receiver's copy lacks something: no such client there, a device, `<new>` in use there.  A line that is not whole (the bare letter, a missing parameter, a state other than `L`/`H`, numerics that are not full or are equal, an N of fewer than 8 or more than 15 parameters) is dropped, with nothing above a debug line.
- **Skew**: a fork server without the handler changes nothing and forwards the bare letter (an unknown BX subcommand is cut to it), which the next server drops: it and the servers behind it keep the ghost under its old numeric, as before this line existed.  No flag and no deployment order.

## SASL P10 Protocol

### Message Format
```
SASL <target> <source>!<fd>.<cookie> <subcmd> <data> [ext]
```

- **target**: Server numeric to route to (or `*` for broadcast)
- **source**: Server numeric that originated the request
- **fd**: File descriptor of the client connection
- **cookie**: Random session identifier for correlation
- **subcmd**: Single-character operation code
- **data**: Base64-encoded payload or mechanism name
- **ext**: Optional extension data (e.g., SSL client fingerprint)

### SASL Subcmd Codes

| Code | Direction | Meaning | Nef Handler | X3 Handler |
|------|-----------|---------|-------------|------------|
| `S` | Nef→X3 | Start (mechanism name) | Outbound only | `handle_sasl_input()` |
| `H` | Nef→X3 | Host info (`user@host:ip`) | Outbound only | `handle_sasl_input()` |
| `C` | Both | Continue (base64 auth data) | `m_sasl.c:240` | `handle_sasl_input()` |
| `D` | Both | Done (`S`=success, `F`=fail, `A`=abort) | `m_sasl.c:248` | `handle_sasl_input()` |
| `L` | X3→Nef | Login (account name, timestamp) | `m_sasl.c:243` | Outbound only |
| `M` | X3→Nef | Per-session: mechanisms list for one client's exchange (for 908 numeric) | `m_sasl.c:273` | Outbound only |
| `M` | services→all | Network-wide: `SASL * * M :<list>`, the mechanisms services offer; fork servers store it (`sasl_mechanisms_announced()`, for the `sasl=` cap value; clients get CAP NEW/DEL only when what CAP LS says changes; cleared when a server matching `SASL_SERVER` leaves) and every server relays it unchanged | `ms_sasl`, `*` branch | Outbound only |

**Important**: X3 may send `I` (Impersonation) but Nefarious does NOT handle it - silently ignored.

### SASL Flow - Pre-Registration

```
Client              Nefarious                    X3
  |                     |                         |
  |--CAP REQ :sasl----->|                         |
  |<--CAP ACK :sasl-----|                         |
  |--AUTHENTICATE PLAIN-|                         |
  |                     |--SASL tgt src S PLAIN-->|
  |                     |--SASL tgt src H user@host:ip
  |                     |                         |
  |                     |<--SASL src tgt C +------|  (request creds)
  |<--AUTHENTICATE +----|                         |
  |                     |                         |
  |--AUTHENTICATE <b64>-|                         |
  |                     |--SASL tgt src C <b64>-->|
  |                     |                         |
  |                     |<--SASL src tgt L acct---|  (login info)
  |                     |<--SASL src tgt D S------|  (done, success)
  |<--900 LOGGEDIN------|                         |
  |<--903 SASLSUCCESS---|                         |
  |--CAP END----------->|                         |
  |                     |                         |
```

### SASL Flow - Post-Registration (REAUTHENTICATE)

Re-authentication after the user is already registered (introduced via `N`). Only a client that sent `CAP LS 302` (SASL 3.2) gets here; any other registered client's AUTHENTICATE is answered 462 by the ircd and nothing goes to services. What it may prove is `SASL_REAUTH`'s (sasl-keycloak skill): under `refresh`/`same` an `L` naming another account than the client's is refused at once (907, the exchange ends, the `D S` after it reaches nobody); under `any` (the default) the `D S` changes the account and the ircd announces `AC <user> M <account> <ts>` (X3's ts from the `L`) -- except for a bouncer session's connection (907). A client that had no account may log in for the first time (`AC R`). An `M` reply (908) ends the exchange at once with 904.

`AC <user> M` has two senders: X3's RENAME (`irc_rename()`, from X3's server, no ts) and the user's own server after a SASL account change (ts slot always present, "0" when unknown). Relays keep the source, so a receiver tells them apart by it (rename: the strict-presence window carries over; switch: it does not).

```
Client              Nefarious                    X3
  |                     |                         |
  |--AUTHENTICATE OAUTH-|                         |
  |                     |--SASL tgt src S OAUTH-->|  (reuse S subcmd)
  |                     |--SASL tgt src H user@host:ip
  |                     |                         |
  |                     |<--SASL src tgt C +------|
  |<--AUTHENTICATE +----|                         |
  |                     |                         |
  |--AUTHENTICATE <jwt>-|                         |
  |                     |--SASL tgt src C <jwt>-->|
  |                     |                         |
  |                     |<--SASL src tgt L acct---|  (must be the client's own)
  |                     |<--SASL src tgt D S------|
  |<--900 LOGGEDIN------|                         |
  |<--903 SASLSUCCESS---|                         |
  |                     |                         |
  |                     |==AC usrnum R acct ts===>|  (first login after registration only)
```

**Key**: A first login after registration sends `AC R` network-wide (the user was already introduced via `N`). A refresh of the same account sends no `AC`; a login naming another account is refused, so SASL never produces `AC M`.

## ACCOUNT (AC) Command

The AC command has two formats depending on the `FEAT_EXTENDED_ACCOUNTS` setting.

### Non-Extended Format (FEAT_EXTENDED_ACCOUNTS = FALSE)
```
[SERVER] AC [USER_NUMERIC] [ACCOUNT_NAME] [TIMESTAMP]
```

Example:
```
AB AC ABAAB accountname 1703345678
```

### Extended Format (FEAT_EXTENDED_ACCOUNTS = TRUE)
```
[SERVER] AC [USER_NUMERIC] [SUBTYPE] [ACCOUNT_NAME] [TIMESTAMP]
```

#### Subtypes
| Code | Meaning |
|------|---------|
| `R` | Register (new account login) |
| `U` | Unregister (logout) |
| `M` | Modify (account change) |

Example:
```
AB AC ABAAB R accountname 1703345678
AB AC ABAAB R accountname 0 ZP-D7eraToi4r24EgSYing   (fork: SASL login, no ircd timestamp, Keycloak id 5th)
```
`[TIMESTAMP]` is X3's registration date, stamped by X3 when it authenticates a user itself and refused by X3 when a later announcement's stamp differs (its delete detector). The fork sends `0` on local Keycloak logins (2026-09-24); the Keycloak id (22-char base64url) follows as the fifth field and is the identity X3 binds to.

### When to Send AC
- After successful SASL for a **registered** user (already introduced via `N`)
- When user logs in via NickServ IDENTIFY
- When user's account changes for any reason

**Important**: Always check `feature_bool(FEAT_EXTENDED_ACCOUNTS)` to determine which format to use.

## CACHEINVAL (CI) Command

Fork-only (`sendcmdto_serv_butone_v3`: IRCv3-aware peers only; X3 and legacy peers never see it). Handled by `ms_cacheinval` in `ircd/sasl_webhook.c`.

```
CI <username>                                   purge by name
CI <username|*> <kc_id>                         purge by name and compact Keycloak id (plan 2)
CI <names|*> <kc_id|*> <event_id> <kind>        one relay per Keycloak event (plan 4, 2026-09-24)
CI <names|*> <kc_id|*> <event_id> <kind> B      a catch-up line at end of burst (plan 4)
```

- `names`: the account names the sender resolved, comma-joined (payload name, names its id purge dropped, the account of every client carrying the id), so a peer owning an id-less session can match by name. Every receiver splits the slot on commas, so a sender puts only whole account names in it: a payload name with a comma, a colon, a byte at or below space or DEL is never sent (`webhook_username_usable()`), nor is a credential event's name longer than ACCOUNTLEN, and the list a sender builds from the names it resolved itself (`names_join()` -> `webhook_relay_names()` in `webhook_eventlog.c`) leaves out an account name holding any of those bytes (`webhook_name_is_listable()`), whether the login cache or a logged-in client gave it. The line then carries the other names, or `*`, and the id: the sender still acts on the account it left off the list, and receivers find it by the id. `kind`: `D` delete, `X` disable, `R` reset, `C` credential removed, `E` enable, `P` purge only. `event_id`: 1-39 chars of `[A-Za-z0-9._:-]`, the network-wide dedupe key (`webhook_eventlog.c`, 1024 entries).
- Receiver: parse (`webhook_relay_parse`; junk purges what it names and goes no further), dedupe by the id (already applied: drop, do not forward), purge every name and the id, resolve more names globally, deauth the sessions THIS server owns for `D`/`X`, forward the plain form. Every server receives every event directly from the SPI too, so the relay covers misses; the `B` line is the catch-up a server sends a newly linked peer (`sasl_webhook_link_catchup`, `m_endburst.c`), stripped on forward.

## Account metadata pull between fork servers (`MD ?`, `MD +`, `MD .`)

Fork-only and hop-local: sent only to an IRCv3-aware direct link, taken only from a direct link (`ms_metadata_pull` and `ms_metadata_pull_end` in `m_metadata.c` drop a line whose source is not the link itself), never relayed. The rows of an answer are ordinary stamped account rows, `MD =<acct> <stamp> <key> <flags> [:<piece>]` (flags `*` public, `P` private, `D` deletion marker; a `+` after `*`/`P` on a piece that continues).

| Line | Meaning |
|---|---|
| `MD ? <seq> <A\|R> <acct>[,<acct>…]` | old form (names): ask, at most 16 bare account names |
| `MD ? <seq> <A\|R> <acct>=<fp>[,<acct>=<fp>…]` | new form: ask with a fingerprint, at most 8 accounts; `<fp>` = `<rows>.<16 hex>` |
| `MD ? <seq> R <acct>=+<key>` | new form: next page, rows after `<key>`; exactly one account |
| `MD + <seq> <acct> <key>` | in an answer to the new form: more rows remain after `<key>` |
| `MD . <seq>` | end of the answer |

**Rollout: three ships, receiver first.** Fork servers are upgraded one at a time and may differ by one ship; no feature flag, no capability letter.
1. **Ship 1:** answers both forms, each in kind; still asks in the old form (attach pull, end-of-burst sweep, pull-back) and still bursts every key. Toward a server without ship 1 nothing on the wire differs.
2. **Ship 2 (this build), when every fork server runs ship 1:** asks with fingerprints and follows `MD +` pages; still bursts every key; still answers the old form. A fork server without ship 1 refuses every request it sends (malformed, no answer).
3. **Ship 3, when every fork server runs ship 2:** the burst leaves the keys that count against the cap to the end-of-burst pull; the old form is removed.

- **Which form** (`md_pull_form(scope, list)`, `metadata_lww.c`; it writes nothing to the list). The first item is the list up to the first `,` or the end. No `=` in it: old form. `=` in it and longer than 15 bytes: new form (no name the old parser takes is over 15 bytes; a fingerprint item is at least 20, `a=0.` and 16 hex). `=` in it, 15 bytes or shorter, scope exactly `R`, `+` right after the first `=`, everything after `=+` to the end passes `md_wire_key_valid`, and the bytes before the `=` pass `md_pull_account_wire_ok` (checked on a copy): new form (a continuation). So a short first item is the new form only if `md_pull_parse_items` then takes the request (CMocka `test_pull_form_short_agrees`). Anything else: old form, parsed by `md_pull_parse` and answered as before ship 1.
  - **The one request read otherwise than by `b51f53a8`:** a scope-`R` request for a single account whose name looks like `x=+key` (15 bytes or fewer, a valid ordinary key after `=+`) is read as a continuation for account `x`. The answer: `x`'s rows after `key` (none without a store), `MD + <seq> x <last key>` when more remain, `MD .`, then a pull of `x` back if `x`'s CLEAR floor is in force. A `b51f53a8` asker takes `x`'s rows like any, drops the `MD +` silently (nick form; the key, a sequence number, starts with a digit), and its pull ends at the `MD .`; the account it named gets no rows. X3 handles are valid nicks and cannot have this shape.
  - **A request is held to its form:** the new-form parser (`md_pull_parse_items`) refuses a bare name among its items; a fingerprint item among bare names is over 15 bytes, which `md_pull_parse` refuses. A short later item holding `=` in an old-form request is a name, as before ship 1.
- **Old-form syntax** (`md_pull_parse`): `<seq>` decimal; scope exactly `A` (rows and read markers) or `R` (rows only); 1-16 non-empty names of at most 15 bytes. More than 16 names: no answer, L_WARNING `ms_metadata: pull request from <server> names <n> accounts, over the 16-account cap - dropped`.
- **New-form syntax** (`md_pull_parse_items`): `<seq>` and scope as above; at most 8 items; an account is 1-15 bytes with no `=`, `,`, space, CR or LF and no leading `:` (`md_pull_account_wire_ok`); a continuation needs scope `R`, must be the only item, and its key runs to the end of the field (commas included: a `draft/persistence/` key may hold one) and must pass `md_wire_key_valid`.
- **Refused request**, either form (a mixed one included): no answer, not even `MD .`; L_WARNING naming the link, at most once per link per 30 s with a count: `ms_metadata: malformed pull request from <server> (at most 16 account names, or at most 8 <account>=<fingerprint> items, or one <account>=+<key>; one form per request) - dropped (<n> more not logged)` (`mdsync_refused_pull_notice`).
- **Old-form answer** (`mdsync_answer_pull`, `metadata_sync.c`), as before ship 1: per account, the newest 128 rows by stamp (`MDSYNC_MAX_ROWS`; live rows and deletion markers, replicable keys only) among at most 4096 rows visited (`MDSYNC_MAX_VISIT`), by `metadata_account_foreach_version()` (every live row in key order, then every deletion marker: the visit cap and stamp ties make the selection depend on that order), sent oldest first; with scope `A`, then up to 256 of the account's newest read markers as `MR <acct> <target> <ts>`. Never an `MD +`. One `MD . <seq>` closes the request.
- **New-form answer** (`mdsync_answer_pull_items`), item by item: a fingerprint equal to the answerer's own gets no rows. Any other fingerprint, and a continuation, gets one page: up to 128 rows (`MDSYNC_PAGE_ROWS`) in store key order (`metadata_account_foreach_version_from()`), live rows and deletion markers paged alike, followed by `MD + <seq> <acct> <last key sent>` when more remain. With scope `A`, a fingerprint item (in step or not) is followed by up to 256 read markers as above; a continuation never is. One `MD . <seq>` closes the whole request. A store error is never reported as the end: a fingerprint the answerer cannot compute is answered with the first page; a walk that fails after sending rows names the last one in `MD +`; one that fails before any row sends nothing for the account (both logged at L_WARNING). An answerer without a store sends no rows and no markers, only `MD .` (as for the old form).
- **Fingerprint** (`md_fp_add`, `md_fp_format`; `metadata_account_fingerprint` in `metadata.c`): per row, FNV-1a 64 over the key, a 0 byte, the stamp text (`<ms>.<logical>.<node>`), a 0 byte, one letter (`*` public, `P` private, `D` deletion marker), a 0 byte, then the value bytes (none for a marker). The row hashes are summed modulo 2^64; the text is `<rows>.<sum as 16 lowercase hex digits>`. It covers the account's live rows and deletion markers of replicable keys (`md_key_replicable`: wire-valid, not `last_present`), each key as the store folds it. A walk that visits more than 4096 rows (`MDSYNC_FP_MAX_VISIT`, internal rows counted) or meets a store error has no fingerprint: such an account is never in step, and every new-form pull of it pages all its rows.
- **Pull-back** (both forms): after `MD .`, an account whose CLEAR floor is in force is pulled back from the asking link, scope `R`, with a fingerprint since ship 2 (`mdsync_ask_one`; a ship-1 server asked in the old form), at most once a minute per account per link.
- **Asking, ship 2** (`mdsync_send_pull`, `mdsync_ask_one`, `mdsync_on_pull_more`): every `MD ?` carries `<acct>=<fp>` (the asker's `metadata_account_fingerprint()`; an unknown one, past 4096 rows or a store error, goes as an empty account's, `0.0000000000000000`, so the answerer pages all it holds); an account `md_pull_account_wire_ok` refuses (no X3 handle) is asked by name, alone. The attach pull (`mdsync_on_attach`, sequence 0, scope `A`, at most once a minute per account per link), the pull back (sequence 0, `R`) and the end-of-burst sweep (`mdsync_link_eob`: batches of up to 8, scope `A`, its own nonzero sequence numbers, one request in flight).
  - **`MD + <seq> <acct> <key>` taken only when it answers an ask of ours** (`ms_metadata_pull_more`, direct link only, then `mdsync_on_pull_more`): sweep -- `seq` is the request in flight and the account one its batch asked (once), or for a continuation its account with a key strictly after the one asked from (`strcmp`, store key order); sequence 0 -- an account in the link's ring of 64 sequence-0 asks (`MdSyncLink.attach_ask`), asked within `MDSYNC_PULL_DEADLINE` (60 s), not deferred, key strictly after its last. Account must pass `md_pull_account_wire_ok`, key `md_wire_key_valid` and be under 160 bytes. Anything else: dropped, L_WARNING `metadata sync: "MD + <seq> <acct> <key>" from <server> dropped (<why>) - ...`, at most once per link per 30 s with a count.
  - **A taken mark asks `MD ? <seq> R <acct>=+<key>`**: sequence 0 at once; the sweep queues it (`eob_more`, FIFO) and asks the queued pages one at a time, each under its own sequence number and deadline, before its next batch.
  - **Budget, a deferral not a cap:** `MDSYNC_PAGE_BUDGET` = 64 pages per turn (the fingerprint's answer counts as page 1). A paging that spends it keeps its key: the sweep puts it in `eob_deferred` and gives it a new turn once its queue has drained; a sequence-0 paging is marked deferred, and the account's next sequence-0 ask of that link asks `=+<key>` (rows only, no markers) instead of a fingerprint. A ring slot reused before then loses the deferral (the next ask starts with a fingerprint again).
  - Logs (L_INFO): `account <a> differs - paging it`, `spent its turn of 64 pages at <key>`, `goes on paging after <key>`, `paged to its end` (sweep), and the sweep's last line counts its pages and deferred turns. A new sweep and the sweep's end forget every paging (`mdsync_eob_paging_reset`).
- **Same `METADATA_MAX_KEYS` everywhere before any server raises it:** a receiver whose ceiling (four times its cap, never under 80) is below a writer's cap refuses the rows past it, so the two servers never hold the same rows, their fingerprints never match, and from ship 2 on every pull of such an account pages the whole account again. Until every fork server runs ship 2, catch-up still carries only the newest 128 rows of an account.
- **From ship 2 on**, use the same `METADATA_TOMBSTONE_TTL` and the same `STALE_AFTER` on every fork server: the fingerprint counts deletion markers, a marker past its lifetime is counted and paged until the periodic purge (`METADATA_PURGE_FREQUENCY`) removes it, and a server that purged it takes it back from one that still holds it. Different settings mean extra catch-up traffic for as long as they differ; no value comes out wrong.

## FAKEHOST (FA) Command

### Format
```
[SERVER] FA [USER_NUMERIC] [HOSTNAME]
```

Used for virtual hosts/cloaking. Fully implemented in both Nefarious (`TOK_FAKE`) and X3 (`irc_fakehost()`).

### Example
```
AB FA ABAAB user.vhost.network
```

## Key Implementation Files

### Nefarious
| File | Purpose |
|------|---------|
| `include/msg.h` | Token definitions (`MSG_*`, `TOK_*`, `CMD_*`) |
| `ircd/parse.c` | P10 message parsing and routing |
| `ircd/m_sasl.c` | SASL P10 message handler (inbound from X3) |
| `ircd/m_authenticate.c` | Client AUTHENTICATE → SASL P10 outbound |
| `ircd/send.c` | `sendcmdto_*` functions for P10 output |

### X3
| File | Purpose |
|------|---------|
| `src/proto-p10.c` | P10 protocol implementation, all `irc_*()` functions |
| `src/nickserv.c` | SASL handling (`sasl_packet()`, `handle_sasl_input()`) |
| `src/nickserv.c` | `struct SASLSession` definition (~`nickserv.c:5736`) |

## X3 SASL Session Structure

```c
struct SASLSession {
    struct SASLSession* next;
    struct SASLSession* prev;
    struct server* source;      // Originating server
    char* buf, *p;              // Message buffer
    int buflen;
    char uid[128];              // Client identifier (server!fd.cookie)
    char mech[10];              // Mechanism (PLAIN, EXTERNAL, OAUTHBEARER)
    char* sslclifp;             // SSL client fingerprint
    char* hostmask;             // user@host:ip from H subcmd
    int flags;                  // SDFLAG_STALE etc.
};
```

## SETNAME (SR) P10 Command

The SETNAME command allows users to change their realname (GECOS field) mid-session. Its P10 token is `SR` (`TOK_SETNAME`); do not confuse it with `SE`, which is SETTIME.

### P10 Message Format
```
[USER_NUMERIC] SR :[NEW_REALNAME]
```

### Example
```
ABAAB SR :This is my new realname
```

### Direction
- **Client→Server**: User sends `SETNAME :newname` command
- **Server→Server**: Propagated via P10 `SR` token (`m_setname.c`, IRCv3-aware peers only via `sendcmdto_serv_butone_v3`)
- **Server→Client**: Sent to channel members with `setname` capability

### Client Protocol (IRCv3)
```
Client: SETNAME :New Real Name
Server: :nick!user@host SETNAME :New Real Name
```

The client-facing SETNAME is only sent to users who have negotiated the `setname` capability.

### Implementation Notes
1. Realname is truncated to REALLEN (50 characters) if too long
2. Message is only propagated if realname actually changed
3. Local clients receive notification via `sendcmdto_common_channels_capab_butone()`
4. Feature flag: `FEAT_CAP_setname` (default: TRUE)

### Services (X3) Handling
X3 does not currently need to handle SETNAME for channel services purposes, but should parse and ignore unknown commands gracefully. The realname change is informational only.

---

## Validation Rules for P10 Changes

When reviewing P10 protocol changes:

1. **Backward Compatibility**: New subcmds should be additive; old servers should ignore unknown codes
2. **Numeric Format**: Server numerics are 2 chars, user numerics are 5 chars (server + 3-char suffix)
3. **Token Consistency**: Use existing tokens where applicable before creating new ones
4. **Direction Matters**: Verify which direction (Nef→X3 or X3→Nef) the message flows
5. **Handler Existence**: Check if Nefarious actually handles the subcmd (see table above)
6. **Cookie Preservation**: SASL sessions use `fd.cookie` for correlation - must be preserved across the session
7. **Account Propagation**: After successful auth for registered users, `AC` must be sent network-wide
8. **Token Definitions**: New commands need entries in `msg.h` (`MSG_*`, `TOK_*`, `CMD_*`)

## Common Mistakes to Avoid

1. **Assuming all X3 subcmds are handled by Nefarious** - e.g., `I` (Impersonation) is ignored
2. **Creating new P10 commands when existing ones suffice** - e.g., reuse `S` for reauth instead of new subcmd
3. **Forgetting to send `AC` after successful post-registration SASL**
4. **Incorrect numeric format** - must match server/user context
5. **Missing the `H` (host info) message after `S` in SASL flow**
6. **Not checking `IsSASLComplete()` state correctly** - this blocks re-auth in current code
7. **Forgetting that SASL data >400 bytes is chunked** - multiple `C` messages are concatenated

## Testing P10 Changes

1. **Packet Capture**: Use `tcpdump` or similar to capture S2S traffic
2. **Debug Logging**: Both Nefarious and X3 have debug log levels for SASL
3. **Single Server Test**: Test with one Nefarious + one X3 first
4. **Multi-Server Test**: Verify `AC` propagation across multiple servers
5. **Error Cases**: Test auth failure, timeout, abort scenarios

---

## Feature Flags Affecting P10 Protocol

Many Nefarious feature flags change P10 message formats or behavior. When writing P10-related code, always check for these feature flags.

### FEAT_EXTENDED_ACCOUNTS

**Default**: TRUE

Affects the ACCOUNT (AC) command format.

| Setting | Format | Example |
|---------|--------|---------|
| FALSE | `AC <user> <account> [timestamp]` | `AB AC ABAAB myaccount 1703345678` |
| TRUE | `AC <user> <subtype> <account> [timestamp]` | `AB AC ABAAB R myaccount 1703345678` |

**Subtypes for extended format**:
- `R` - Register (first login)
- `M` - Modify (account change)
- `U` - Unregister (logout)
- `C` - LOC request
- `H` - LOC request with host info
- `S` - LOC request with host + SSL fingerprint
- `A` - LOC accepted
- `D` - LOC denied

**Code pattern**:
```c
if (feature_bool(FEAT_EXTENDED_ACCOUNTS)) {
    sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %c %s %Tu",
                          acptr, type, account, timestamp);
} else {
    sendcmdto_serv_butone(&me, CMD_ACCOUNT, NULL, "%C %s %Tu",
                          acptr, account, timestamp);
}
```

### FEAT_SASL_SENDHOST

**Default**: TRUE

When enabled, Nefarious sends the `H` (host info) subcmd after `S` in SASL flow.

```
SASL target source!fd.cookie H :user@host:ip
```

**Code pattern**:
```c
if (feature_bool(FEAT_SASL_SENDHOST))
    sendcmdto_one(&me, CMD_SASL, acptr, "%C %C!%u.%u H :%s@%s:%s",
                  acptr, &me, cli_fd(cptr), cli_saslcookie(cptr),
                  cli_username(cptr), realhost, cli_sock_ip(cptr));
```

### FEAT_LOC_SENDHOST / FEAT_LOC_SENDSSLFP

**Defaults**: FALSE / FALSE

Controls Login-On-Connect (LOC) message format.

| LOC_SENDHOST | LOC_SENDSSLFP | AC Subcmd | Format |
|--------------|---------------|-----------|--------|
| FALSE | - | `C` | `AC target C .fd.cookie account :password` |
| TRUE | FALSE | `H` | `AC target H .fd.cookie user@host:ip account :password` |
| TRUE | TRUE | `S` | `AC target S .fd.cookie user@host:ip sslfingerprint account :password` |

### FEAT_OPLEVELS

**Default**: FALSE

Enables channel operator levels (+A/+U passwords, numeric op levels).

Affects BURST message user list format:
```
# Without oplevels:
B #chan 1234567890 +nt ABAAB,ABAAC:o,ABAAD:v

# With oplevels (op level number after mode chars):
B #chan 1234567890 +nt ABAAB,ABAAC:o999,ABAAD:v
```

**Server flag**: Servers with oplevels support include `o` in their SERVER flags.

**Server flag `S`** (`FLAG_STATUSMSG_AWARE`, #226): the server relays a status message (`PRIVMSG`/`NOTICE` to `@#chan`, `%#chan`, `+#chan`) as the `P`/`O` it is, marked `,P<status>`. Always announced. A status message is never stored in history.

### FEAT_HALFOPS

**Default**: FALSE

Enables half-operator mode (+h).

Affects:
- MODE messages: `+h` / `-h` user modes
- BURST user list: `:h` membership mode

```
# BURST with halfops:
B #chan 1234567890 +nt ABAAB:h,ABAAC:o,ABAAD:oh
```

**Note**: Server accepts halfops from other servers even if disabled locally (prevents desync).

### FEAT_EXCEPTS

**Default**: FALSE

Enables ban exceptions (+e mode).

Affects BURST message format - exception list follows bans, prefixed with `~`:
```
# BURST with exceptions:
B #chan 1234567890 +nt ABAAB :%*!*@banned.host ~ *!*@excepted.host
```

**Warning**: Breaks services that don't parse the extended BURST format.

### FEAT_EXTBANS

**Default**: FALSE

Enables extended ban syntax (e.g., `~a:account`, `~c:#channel`).

Only controls client ability to set extended bans; server still accepts them from network.

### FEAT_HOST_HIDING_STYLE

**Default**: 1

Affects hidden host format in NICK messages and FAKEHOST.

| Value | Format | Example |
|-------|--------|---------|
| 1 | `account.network.tld` | `myaccount.users.afternet.org` |
| 2 | `Prefix-HASH.host.tld` | `Nefarious-554F4C88D.isp.com` |
| 3 | Hybrid (both styles) | Either format |

Affects umode `+x` behavior and `FA` (FAKEHOST) command generation.

### FEAT_SASL_AUTOHIDEHOST

**Default**: TRUE

Automatically sets `+x` (hidden host) on successful SASL authentication.

Requires `HOST_HIDING_STYLE` = 1 or 3.

```c
if (((feature_int(FEAT_HOST_HIDING_STYLE) == 1) ||
     (feature_int(FEAT_HOST_HIDING_STYLE) == 3)) &&
    feature_bool(FEAT_SASL_AUTOHIDEHOST)) {
  SetHiddenHost(acptr);
}
```

### FEAT_SASL_SERVER

**Default**: "*"

Specifies SASL provider server.

| Value | Behavior |
|-------|----------|
| `*` | Broadcast SASL to all servers, first responder wins |
| `services.*` | Send directly to matching server |

### FEAT_SASL_TIMEOUT

**Default**: 10 (seconds)

SASL authentication timeout. After expiry, sends `D A` (abort) to services.

### FEAT_LOC_TIMEOUT

**Default**: 3 (seconds)

Login-On-Connect timeout.

---

## NICK Message Mode Parameters

The NICK (N) message for user introduction includes optional mode parameters. These modes have parameters that MUST appear in a specific order for backward compatibility:

```
N <nick> <hops> <TS> <user> <host> [+modes [mode_params...]] <IP> <numeric> :<realname>
```

### Mode Parameter Order (CRITICAL)

When modes have parameters, they must appear in this exact sequence:

1. `+r` - Account name (if logged in)
2. `+h` - Virtual user@host (sethost)
3. `+f` - Fake host
4. `+C` - Cloaked host
5. `+c` - Cloaked IP

**Example**:
```
AB N TestUser 1 1703345678 user host.com +rxf accountname user@vhost.net AAAAAB ABAAB :Real Name
```

**Warning**: Many services break parsing if this order isn't followed, especially when `+h` is present but they don't support it.

---

## Multiline Batch Protocol (ML)

The ML (MULTILINE) command enables S2S relay of multiline batched messages from clients using the IRCv3 `draft/multiline` capability.

### P10 Message Format

```
[USER_NUMERIC] ML +batchid target :first_line     # Start batch with first line
[USER_NUMERIC] ML batchid target :line            # Normal continuation
[USER_NUMERIC] ML cbatchid target :line           # Concat continuation
[USER_NUMERIC] ML -batchid target :               # End batch
```

### Parameters
- **batchid**: Unique identifier for the batch (typically `servernum+timestamp`)
- **target**: Channel name or user nick
- **prefix**: `+` (start), none or `c` (continuation), `-` (end)

### Example S2S Flow

```
ABAAB ML +Bj1703345678 #channel :Line one
ABAAB ML Bj1703345678 #channel :Line two
ABAAB ML cBj1703345678 #channel :continued...
ABAAB ML -Bj1703345678 #channel :
```

### Token Definition

```c
// In msg.h
#define MSG_MULTILINE   "MULTILINE"
#define TOK_MULTILINE   "ML"
#define CMD_MULTILINE   MSG_MULTILINE, TOK_MULTILINE
```

### Client-Facing Multiline Messages

When delivering multiline batches to clients with the `message-tags` capability, messages MUST include `msgid` and `time` tags:

```
@batch=<batchid>;time=<iso8601>;msgid=<msgid> :sender!user@host PRIVMSG target :text
```

**Important**: The `msgid` tag is required by the IRCv3 message-ids specification for all PRIVMSGs and NOTICEs sent to clients that have negotiated `message-tags`. This includes messages inside batches.

### Client Capability Requirements

For proper multiline batch delivery:

| Client Caps | Delivery Format |
|-------------|-----------------|
| `draft/multiline` + `batch` | BATCH with individual PRIVMSGs |
| `draft/multiline` + `batch` + `message-tags` | BATCH with PRIVMSGs including `msgid`/`time` |
| Neither | Fallback to individual PRIVMSGs |

### Implementation Notes

1. **msgid generation**: Each message in the batch gets a unique msgid, generated via `generate_msgid()` in `send.c`
2. **time tag**: ISO 8601 timestamp with millisecond precision (e.g., `2025-12-30T12:58:45.101Z`)
3. **concat flag**: Messages with `draft/multiline-concat` tag should be concatenated with the previous line by the receiver
4. **S2S relay**: The `ML` P10 command propagates multiline batches between servers; receiving servers regenerate client-facing batches with fresh msgids

### Files

| File | Purpose |
|------|---------|
| `ircd/m_batch.c` | Client BATCH handler, multiline processing, S2S relay |
| `ircd/send.c` | `generate_msgid()` and tag formatting functions |
| `include/send.h` | Public API including `generate_msgid()` declaration |

---

## IRCv3 Message Tags in Batched Messages

All IRC messages sent to clients supporting `message-tags` capability MUST include server-generated tags according to the IRCv3 specifications.

### Required Tags for PRIVMSG/NOTICE

| Tag | Required When | Format | Example |
|-----|---------------|--------|---------|
| `msgid` | Client has `message-tags` | `msgid=<unique-id>` | `msgid=ABAAAAAAAAAAAB` |
| `time` | Client has `server-time` | `time=<ISO8601>` | `time=2025-12-30T12:58:45.101Z` |
| `batch` | Inside a batch | `batch=<batchid>` | `batch=Bj127598488` |

### msgid Format

`generate_msgid()` (send.c) produces a contiguous 14-char HLC-seeded token — no separators, no startup timestamp:
```
<server_numeric:2><hlc_logical_b64:3><hlc_time_ms_b64:7><counter_b64:2>
```

Example: `ABAAAaHr8hyhOd` (2-char `cli_yxx(&me)` + 3-char base64 HLC logical + 7-char base64 HLC physical time in ms + 2-char base64 `++MsgIdCounter & 0xFFF`). `msgid_decode_time_ms()` (ircd_string.c) reads the mint time back out of any such id.

**Derived msgid: a delayed-join reveal's JOIN (N067).** Every server shows a hidden (+D) member itself, on the event that reveals it (a message, a TOPIC, a MODE giving status, `-D`), and that JOIN is not relayed. Its msgid is not minted: `msgid_derive_join()` makes it from the event's msgid, the channel's name (lower case) and the member's numeric, so every server that has the event's msgid has the same JOIN msgid, with nothing extra on the wire:
```
<h bits 26-15:2><logical:3><event_time_ms - 1:7><h bits 38-27:2>
h = 64-bit FNV-1a of event msgid, NUL, server numeric, NUL, client numeric, NUL, channel, NUL; then h ^= h >> 33, h *= 0xff51afd7ed558ccd, h ^= h >> 33
logical = 0x8000 | (h & 0x7FFF)
```
It decodes like a minted id, 1 ms before the event (the JOIN sorts before the event it precedes). Logical bit 15 keeps it apart from minted ids: `hlc_step()` carries into the physical time at `HLC_LOGICAL_MAX` (0x7FFF), so a minted logical never has it. The hash has 39 bits: two reveals of the same millisecond that differ in event, channel or member share an id with probability 2^-39. The event's msgid is the one the line arrived with (`cli_s2s_msgid` of the inbound link), or, when the event starts here or came untagged and mints after the reveal, the id that mint will return (`generate_msgid_ahead()`, send.c). A server that does not derive (an older build) mints its own JOIN msgid; servers on either side of it still agree with each other.

### Implementation in m_batch.c

When sending batched messages, the code checks for `CAP_MSGTAGS`:

```c
int use_tags = CapActive(to, CAP_MSGTAGS);

if (use_tags) {
    format_time_tag(timebuf, sizeof(timebuf));
    generate_msgid(msgidbuf, sizeof(msgidbuf));
    sendrawto_one(to, "@batch=%s;time=%s;msgid=%s :%s!%s@%s PRIVMSG %s :%s",
                  batchid, timebuf, msgidbuf, ...);
} else {
    sendrawto_one(to, "@batch=%s :%s!%s@%s PRIVMSG %s :%s",
                  batchid, ...);
}
```

### Code Paths Requiring msgid

All these code paths MUST include msgid/time when the recipient supports message-tags:

1. **Channel delivery** (`process_multiline_batch`)
   - Sending to channel members with multiline+batch

2. **Echo-message** (`process_multiline_batch`)
   - Echo back to sender with echo-message enabled

3. **Private messages** (`process_multiline_batch`)
   - Direct messages to users with multiline+batch

4. **S2S relay delivery** (`deliver_s2s_multiline_batch`)
   - When receiving ML from another server and delivering to local clients
