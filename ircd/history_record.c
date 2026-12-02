/*
 * IRC - Internet Relay Chat, ircd/history_record.c
 * Copyright (C) 2024 Nefarious Development Team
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
 * @brief Chathistory record codec: the stored value format and its
 * sentinel escaping, plus the CH W forward payload that shares it.
 *
 * Split out of history.c so ircd/test links the real codec instead of
 * a copy.  No database, client or channel dependencies.
 */
#include "config.h"

#include "history.h"
#include "history_record.h"
#include "ircd_alloc.h"
#include "ircd_chattr.h"
#include "ircd_compress.h"
#include "ircd_snprintf.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef USE_ZSTD
#include <zstd.h>
#endif

/** Serialize a message to a buffer.
 * Format: type|sender|account|content (sender and account escaped by
 * history_escape_header, so a '|' in either cannot shift the fields)
 * @param[out] buf Output buffer.
 * @param[in] bufsize Size of output buffer.
 * @param[in] type Message type.
 * @param[in] sender Sender mask.
 * @param[in] account Account name (may be NULL).
 * @param[in] content Message content (may be NULL).
 * @return Length of serialized data.
 */
/* In-band record sentinels (\x05 original_target, \x06 client_tags) are
 * structural in the serialized value.  A client can put those bytes in
 * its own message body, and the deserializer would lift the span into
 * client_tags/original_target -- tag/target injection into chathistory
 * replay (evilnet/nefarious2#103, reproduced on a stock build).  Nothing
 * upstream guarantees the bytes are absent (check_utf8_text is a no-op
 * unless FEAT_UTF8ONLY).  So escape them in every VALUE field on write
 * and reverse on read; the structural brackets serialize_message adds
 * stay raw.  Escape introducer \x04 (EOT); escaped byte = \x04,(b^0x40)
 * -- 0x04->0x44 'D', 0x05->0x45 'E', 0x06->0x46 'F', none of which are
 * themselves sentinels.  Legacy records (no \x04 escapes) unescape to
 * themselves, so the format stays backward compatible; already-poisoned
 * legacy records can't be retroactively cleaned, but no NEW injection
 * lands.  NB: the multiline markers \x1E/\x1F are deliberately NOT in
 * this escape set: record-layer escaping is a transparent round-trip, so
 * it cannot distinguish server-written markers from client bytes -- both
 * would unescape identically.  Their fix is semantic instead: multiline
 * placeholders carry HISTORY_MULTILINE (out-of-band record type, also on
 * the CH R/Z/B fed wire), ml_content_resolve keys on that type, and the
 * \x1F replay split is gated on it -- client-injected \x1E/\x1F bytes
 * render as literals. */
#define HIST_ESC 0x04
static int history_field_needs_escape(unsigned char c)
{
  return c == HIST_ESC || c == 0x05 || c == 0x06 || c == 0x07;
}

/* The header fields (sender, account) are '|'-delimited, and '|' is a
 * legal nick character (table_gen.c makes {|}~ lowercase letters).
 * Unescaped, nick "a|admin|b" shifted the fields: replay read sender "a"
 * and account=admin, with the real header glued onto the text (parsers
 * fuzz F14).  So the header fields escape '|' too, through the same \x04
 * scheme ('|' ^ 0x40 = '<').  No format marker is needed: nick, user,
 * host and account names carry no control bytes, so a legacy header
 * field holds no \x04 and unescapes to itself.  Value fields leave '|'
 * raw: content is the last field, and the CH W forward payload stays
 * byte-identical across mixed-version links. */
static int history_header_needs_escape(unsigned char c)
{
  return c == '|' || history_field_needs_escape(c);
}

/** Escape the bytes of \a src that \a needs_escape selects.  Writes at
 * most \a dstsize-1 bytes + NUL; returns dst.  A field that would
 * overflow the escaped buffer is truncated at a whole escape-sequence
 * boundary (never a dangling \x04). */
static char *history_escape_bytes(char *dst, size_t dstsize, const char *src,
                                  int (*needs_escape)(unsigned char))
{
  size_t o = 0;
  const unsigned char *p;

  if (dstsize == 0)
    return dst;
  for (p = (const unsigned char *)(src ? src : ""); *p; ++p) {
    if (needs_escape(*p)) {
      if (o + 2 >= dstsize)
        break;
      dst[o++] = HIST_ESC;
      dst[o++] = (char)(*p ^ 0x40);
    } else {
      if (o + 1 >= dstsize)
        break;
      dst[o++] = (char)*p;
    }
  }
  dst[o] = '\0';
  return dst;
}

/** Escape VALUE-field bytes that would otherwise read as structural
 * sentinels.  Writes at most \a dstsize-1 bytes + NUL; returns dst. */
char *history_escape_field(char *dst, size_t dstsize, const char *src)
{
  return history_escape_bytes(dst, dstsize, src, history_field_needs_escape);
}

/** Escape a header field (sender, account): the value-field set plus
 * the '|' delimiter.  Writes at most \a dstsize-1 bytes + NUL. */
static char *history_escape_header(char *dst, size_t dstsize, const char *src)
{
  return history_escape_bytes(dst, dstsize, src, history_header_needs_escape);
}

/** Copy the stored header field \a src[0..len) into \a dst, unescaping
 * it.  Legacy fields (no \x04) copy through unchanged.
 * @return Unescaped length, or -1 if it does not fit in \a dstsize. */
int history_unescape_header(char *dst, size_t dstsize,
                            const char *src, size_t len)
{
  size_t i = 0, o = 0;

  if (dstsize == 0)
    return -1;
  while (i < len) {
    if (o + 1 >= dstsize)
      return -1;
    if (src[i] == HIST_ESC && i + 1 < len) {
      dst[o++] = (char)((unsigned char)src[i + 1] ^ 0x40);
      i += 2;
    } else {
      dst[o++] = src[i++];
    }
  }
  dst[o] = '\0';
  return (int)o;
}

/** Reverse history_escape_field in place. */
void history_unescape_field(char *s)
{
  char *r = s, *w = s;

  while (*r) {
    if (*r == HIST_ESC && r[1]) {
      *w++ = (char)((unsigned char)r[1] ^ 0x40);
      r += 2;
    } else {
      *w++ = *r++;
    }
  }
  *w = '\0';
}

/** Compose the CH W federation-forward payload: client tags ride in-band
 * as [\x06<tags>\x06]<text>, with BOTH halves sentinel-escaped first so
 * a raw \x06 in the wire payload can only ever be the composer's own
 * bracket.  (#103 follow-up: the pre-escape encoding relied on
 * deserialize_message lifting raw sentinels back out of stored content,
 * which the #103 escape closed -- and it was itself an injection vector:
 * client text with a leading \x06, forwarded raw in the no-tags branch,
 * was lifted as tags on the storage server.)  Benign payloads contain no
 * 0x04-0x06 bytes, so the escape is an identity map for them and the
 * wire format is unchanged across mixed-version links.
 * @param[out] dst Output buffer.
 * @param[in] dstsize Size of dst.
 * @param[in] client_tags Client-only tag list (NULL/empty = no bracket).
 * @param[in] text Message text (may be NULL).
 * @return dst. */
char *history_forward_encode(char *dst, size_t dstsize,
                             const char *client_tags, const char *text)
{
  size_t used = 0;

  if (dstsize == 0)
    return dst;
  dst[0] = '\0';
  if (client_tags && client_tags[0]) {
    if (dstsize < 3)
      return dst;
    dst[used++] = '\x06';
    history_escape_field(dst + used, dstsize - used - 1, client_tags);
    used += strlen(dst + used);
    dst[used++] = '\x06';
    dst[used] = '\0';
  }
  history_escape_field(dst + used, dstsize - used, text ? text : "");
  return dst;
}


/** Reverse history_forward_encode in place on a received CH W payload.
 * If a leading raw \x06 bracket is present, terminates the tag span,
 * unescapes it, and points *tags_out at it; unescapes the remaining
 * text either way.  On a current sender a raw bracket can only be
 * composer-written (client bytes are escaped); on a pre-escape sender
 * this matches the old deserializer lift, no worse.
 * @param[in,out] content Received payload (modified in place).
 * @param[out] tags_out Set to the tag span within \a content, or NULL.
 * @return Pointer to the text portion within \a content. */
char *history_forward_split(char *content, char **tags_out)
{
  char *text = content;

  *tags_out = NULL;
  if (content[0] == '\x06') {
    char *close = strchr(content + 1, '\x06');
    if (close) {
      *close = '\0';
      *tags_out = content + 1;
      history_unescape_field(*tags_out);
      text = close + 1;
    }
  }
  history_unescape_field(text);
  return text;
}

int history_serialize_record(char *buf, int bufsize,
                             enum HistoryMessageType type,
                             const char *sender, const char *account,
                             const char *content, const char *client_tags,
                             const char *original_target, time_t incarnation)
{
  /* The content field can carry up to two stacked sentinel sections,
   * always in this order at the very start of the field:
   *
   *   [\x05<original_target>\x05][\x06<client_tags>\x06]<actual_content>
   *
   * Sentinels are bytes \x05 (ENQ) and \x06 (ACK), neither of which
   * occur in normal IRC payloads or in channel/nick names.  Old data
   * predates these sentinels and deserializes with the corresponding
   * fields empty, so the format is fully backward compatible.
   *
   * original_target is only persisted for PM-pair-keyed messages where
   * the storage key (`nick1:nick2`) does not identify the actual
   * recipient.  Channel messages omit it.
   */
  const char *ot_open = "";
  const char *ot_close = "";
  const char *ct_open = "";
  const char *ct_close = "";
  /* Third sentinel section: [\x07<creationtime>\x07], the channel
   * incarnation (2026-09-08).  Digits only, never escaped. */
  char inc_sec[32];
  /* Escaped copies (worst case 2x + NUL): sentinel bytes inside the
   * value fields are neutralized so they can't forge structure. */
  char ot_esc[(CHANNELLEN + 1) * 2 + 1];
  char ct_esc[512 * 2 + 1];
  char content_esc[HISTORY_CONTENT_LEN * 2 + 1];
  char sender_esc[HISTORY_SENDER_LEN * 2 + 1];
  char account_esc[(ACCOUNTLEN + 1) * 2 + 1];

  history_escape_header(sender_esc, sizeof(sender_esc), sender);
  history_escape_header(account_esc, sizeof(account_esc), account);
  history_escape_field(content_esc, sizeof(content_esc), content ? content : "");
  if (original_target && original_target[0]) {
    ot_open = "\x05";
    ot_close = "\x05";
    history_escape_field(ot_esc, sizeof(ot_esc), original_target);
  } else {
    ot_esc[0] = '\0';
  }
  if (client_tags && client_tags[0]) {
    ct_open = "\x06";
    ct_close = "\x06";
    history_escape_field(ct_esc, sizeof(ct_esc), client_tags);
  } else {
    ct_esc[0] = '\0';
  }

  if (incarnation > 0)
    ircd_snprintf(0, inc_sec, sizeof(inc_sec), "\x07%lu\x07", (unsigned long)incarnation);
  else
    inc_sec[0] = '\0';

  return ircd_snprintf(0, buf, bufsize, "%d|%s|%s|%s%s%s%s%s%s%s%s",
                       (int)type,
                       sender_esc,
                       account_esc,
                       ot_open, ot_esc, ot_close,
                       ct_open, ct_esc, ct_close,
                       inc_sec,
                       content_esc);
}

/* Legacy rows a '|' shifted (read-side repair).
 *
 * Rows written before the header escape store the sender and account
 * raw, so a '|' in the sender moved every later field: nick a|admin|b
 * stored "1|a|admin|b!u@h||spoof?", which splits as sender "a",
 * account "admin" -- an account spoof in every replay.  The stored
 * bytes stay as they are; the reader repairs what it can.
 *
 * Every store path writes the sender as nick!user@host (users,
 * services, the multiline batch, the CH W forward and the REDACT
 * catch-up, both of which carry a sender some server built that way)
 * or as a server name (a server's MODE, KICK, TOPIC or message; the
 * fallback when the source has no user struct).  A row whose naive
 * sender is neither form was shifted: a nick fragment ("a", or ""
 * for a nick that starts with '|') has no '!', and a username with
 * '|' (IsUserChar takes {|}~ too) leaves "nick!user-fragment" with no
 * '@'.  Such a row is re-split where the true sender must end.  Nick
 * and user characters (NTL_IRCNK, NTL_IRCUI in table_gen.c) include
 * neither '!' nor '@', so the first '!' closes the nick and the first
 * '@' after it closes the user, whatever '|' either holds; the first
 * '|' after that '@' closes the host.  The re-split stands only when it
 * reads as a real nick!user@host -- the nick and user in their own
 * character sets, a '|' in one of them (the byte that shifted the row),
 * a host with none -- with an account field after it.  Otherwise the
 * row keeps its naive split.
 *
 * Either way a shifted row returns NO account.  The re-split trusts that
 * the host holds no '|', but IsHostChar takes {|}~, so a resolved,
 * WEBIRC, SETHOST or services-assigned host can carry one: nick a|b with
 * host x|admin would put "admin" in the re-split account slot.  So the
 * re-split restores the sender and the content and never reads the
 * account field, and the naive split's account is a piece of the
 * sender.  An old row from a legitimate '|' nick replays without its
 * account tag: missing, never spoofed (review ruling, 2026-11-04).  A
 * '|' in the host of a row that also needed the re-split can then only
 * cut the host short and show the rest as text.
 *
 * Out of reach: a '|' in the HOST of a row whose nick and username
 * hold none.  Its naive sender nick!user@host-fragment is
 * indistinguishable from a real one, so it reads as before.
 *
 * Only rows with no escape in their header are legacy: the escaping
 * writer never leaves a raw '|' in a header field, so its rows split
 * exactly.  An escaping row with no '|' in its header is byte-identical
 * to a legacy one and splits exactly either way. */

/** Is \a s[0..n) a user sender, nick!user@host with all three parts
 * present? */
static int hist_is_user_mask(const char *s, size_t n)
{
  const char *bang = memchr(s, '!', n);
  const char *at;

  if (!bang || bang == s)
    return 0;
  at = memchr(bang + 1, '@', n - (bang + 1 - s));
  return at && at > bang + 1 && at + 1 < s + n;
}

/** Is \a s[0..n) a server name (a '.', no '!' or '@')? */
static int hist_is_server_name(const char *s, size_t n)
{
  return n > 0 && memchr(s, '.', n) && !memchr(s, '!', n)
      && !memchr(s, '@', n);
}

/** Re-split a shifted legacy header.  On success sets *s_end to the
 * '|' that closes the true sender and *a_end to the '|' that closes the
 * account field, and returns 1; returns 0 when the re-split is not a
 * safe nick!user@host followed by an account field.  The account
 * field's bytes are never read: the caller returns no account. */
static int hist_resplit_legacy(const char *hdr, const char *end,
                               const char **s_end, const char **a_end)
{
  const char *bang, *at, *bar, *bar2, *p;
  int has_bar = 0;

  /* The nick: closed by the first '!' (no nick character is '!');
   * nick characters, no leading digit or '-'. */
  bang = memchr(hdr, '!', end - hdr);
  if (!bang || bang == hdr || bang - hdr > NICKLEN)
    return 0;
  if (IsDigit(hdr[0]) || hdr[0] == '-')
    return 0;
  for (p = hdr; p < bang; ++p) {
    if (!IsNickChar(*p))
      return 0;
    if (*p == '|')
      has_bar = 1;
  }

  /* The user: closed by the first '@' after the '!' (no user character
   * is '@'); user characters, '|' among them. */
  at = memchr(bang + 1, '@', end - (bang + 1));
  if (!at || at == bang + 1 || at - (bang + 1) > USERLEN)
    return 0;
  for (p = bang + 1; p < at; ++p) {
    if (!IsUserChar(*p))
      return 0;
    if (*p == '|')
      has_bar = 1;
  }

  /* No '|' in the nick or the user: not a row a '|' shifted. */
  if (!has_bar)
    return 0;

  /* The host: closed by the first '|' after the '@'; host characters or
   * ':' (an IPv6 address). */
  bar = memchr(at + 1, '|', end - (at + 1));
  if (!bar || bar == at + 1 || bar - (at + 1) > HOSTLEN)
    return 0;
  for (p = at + 1; p < bar; ++p)
    if (!IsHostChar(*p) && *p != ':')
      return 0;

  /* The account field closes at the next '|'; the content follows. */
  bar2 = memchr(bar + 1, '|', end - (bar + 1));
  if (!bar2)
    return 0;

  *s_end = bar;
  *a_end = bar2;
  return 1;
}

/** Split the header fields of a stored record: \a hdr points just past
 * the type field's '|', \a len bytes to the end of the value.  Writes
 * the sender and account, unescaped and bounded by their buffers, and
 * repairs a legacy row a '|' shifted (see above: sender and content
 * restored, account always empty).
 * @param[out] shifted If not NULL, set to 1 when the row was found
 * shifted (re-split, or kept as read without its account), else 0.
 * @return Offset of the content field within \a hdr, or -1 when the
 * fields are missing or do not fit. */
int history_split_header(const char *hdr, size_t len,
                         char *sender, size_t sender_size,
                         char *account, size_t account_size,
                         int *shifted)
{
  const char *end = hdr + len;
  const char *s_end, *a_end;
  size_t s_len, a_len;

  if (shifted)
    *shifted = 0;

  s_end = memchr(hdr, '|', len);
  if (!s_end)
    return -1;
  a_end = memchr(s_end + 1, '|', end - (s_end + 1));
  if (!a_end)
    return -1;
  s_len = s_end - hdr;
  a_len = a_end - (s_end + 1);

  /* A legacy header (no escape in either field) whose sender is no
   * legitimate form was shifted. */
  if (!memchr(hdr, HIST_ESC, s_len) && !memchr(s_end + 1, HIST_ESC, a_len)
      && !hist_is_user_mask(hdr, s_len) && !hist_is_server_name(hdr, s_len)) {
    const char *rs_end, *ra_end;

    if (account_size == 0)
      return -1;
    account[0] = '\0';   /* a shifted row never yields an account */
    if (shifted)
      *shifted = 1;
    if (hist_resplit_legacy(hdr, end, &rs_end, &ra_end)) {
      if (history_unescape_header(sender, sender_size, hdr, rs_end - hdr) < 0)
        return -1;
      return (int)(ra_end + 1 - hdr);
    }
    /* Not safely re-splittable: keep the naive split. */
    if (history_unescape_header(sender, sender_size, hdr, s_len) < 0)
      return -1;
    return (int)(a_end + 1 - hdr);
  }

  if (history_unescape_header(sender, sender_size, hdr, s_len) < 0
      || history_unescape_header(account, account_size, s_end + 1, a_len) < 0)
    return -1;
  return (int)(a_end + 1 - hdr);
}

/** Deserialize a message from a buffer.
 * @param[in] data Serialized data (possibly compressed).
 * @param[in] datalen Length of data.
 * @param[out] msg Message structure to fill.
 * @return 0 on success, -1 on error.
 */
static int deserialize_message(const char *data, int datalen,
                               struct HistoryMessage *msg)
{
  const char *p, *end;
  char *field;
  int type;
  int ret = -1;
#ifdef USE_ZSTD
  char decomp_stack[HISTORY_VALUE_BUFSIZE];
  char *decompressed = NULL;
  int decomp_dynamic = 0;
  size_t decompressed_len;

  /* Check if data is compressed and decompress if needed */
  if (is_compressed((const unsigned char *)data, datalen)) {
    /* Determine decompressed size for buffer allocation */
    unsigned long long frame_size = ZSTD_getFrameContentSize(
        (const unsigned char *)data + 1, datalen - 1);
    size_t out_size;

    if (frame_size != ZSTD_CONTENTSIZE_ERROR
        && frame_size != ZSTD_CONTENTSIZE_UNKNOWN
        && frame_size > sizeof(decomp_stack)) {
      if (frame_size > COMPRESS_MAX_UNCOMPRESSED)
        goto deser_cleanup;
      decompressed = (char *)MyMalloc(frame_size + 1);
      decomp_dynamic = 1;
      out_size = frame_size + 1;
    } else {
      decompressed = decomp_stack;
      out_size = sizeof(decomp_stack);
    }

    if (decompress_data((const unsigned char *)data, datalen,
                        (unsigned char *)decompressed, out_size,
                        &decompressed_len) < 0) {
      goto deser_cleanup;
    }
    data = decompressed;
    datalen = decompressed_len;
  }
#endif

  p = data;
  end = data + datalen;

  /* Parse type */
  field = memchr(p, '|', end - p);
  if (!field || field >= end) goto deser_cleanup;
  type = atoi(p);
  if (type < 0 || type > HISTORY_MULTILINE) goto deser_cleanup;
  msg->type = (enum HistoryMessageType)type;
  p = field + 1;

  /* Parse sender and account (escaped: a stored field may be longer
   * than the value it decodes to, so the bounds apply after unescaping) */
  {
    int off = history_split_header(p, end - p,
                                   msg->sender, sizeof(msg->sender),
                                   msg->account, sizeof(msg->account),
                                   &msg->header_repaired);
    if (off < 0) goto deser_cleanup;
    p += off;
  }

  /* Parse content (rest of string), extracting optional sentinel-bracketed
   * fields that may appear in this order at the very start of the field:
   *   [\x05original_target\x05][\x06client_tags\x06]content
   * Both are optional and absent in legacy entries (which deserialize with
   * the corresponding msg fields empty).
   */
  {
    size_t content_len = end - p;
    msg->original_target[0] = '\0';
    msg->client_tags[0] = '\0';

    /* Optional original_target sentinel (\x05<value>\x05) */
    if (content_len > 2 && p[0] == '\x05') {
      const char *ot_end = memchr(p + 1, '\x05', content_len - 1);
      if (ot_end) {
        size_t ot_len = ot_end - (p + 1);
        if (ot_len >= sizeof(msg->original_target))
          ot_len = sizeof(msg->original_target) - 1;
        memcpy(msg->original_target, p + 1, ot_len);
        msg->original_target[ot_len] = '\0';
        history_unescape_field(msg->original_target);
        p = ot_end + 1;
        content_len = end - p;
      }
    }

    /* Optional client_tags sentinel (\x06<value>\x06) */
    if (content_len > 2 && p[0] == '\x06') {
      const char *tag_end = memchr(p + 1, '\x06', content_len - 1);
      if (tag_end) {
        size_t tags_len = tag_end - (p + 1);
        if (tags_len >= sizeof(msg->client_tags))
          tags_len = sizeof(msg->client_tags) - 1;
        memcpy(msg->client_tags, p + 1, tags_len);
        msg->client_tags[tags_len] = '\0';
        history_unescape_field(msg->client_tags);
        p = tag_end + 1;
        content_len = end - p;
      }
    }

    /* Optional incarnation sentinel (\x07<creationtime>\x07) */
    msg->incarnation = 0;
    if (content_len > 2 && p[0] == '\x07') {
      const char *inc_end = memchr(p + 1, '\x07', content_len - 1);
      if (inc_end) {
        msg->incarnation = (time_t)strtoul(p + 1, NULL, 10);
        p = inc_end + 1;
        content_len = end - p;
      }
    }

    if (content_len >= sizeof(msg->content))
      content_len = sizeof(msg->content) - 1;
    memcpy(msg->content, p, content_len);
    msg->content[content_len] = '\0';
    history_unescape_field(msg->content);
  }

  ret = 0;

deser_cleanup:
#ifdef USE_ZSTD
  if (decomp_dynamic && decompressed)
    MyFree(decompressed);
#endif
  return ret;
}

/** Re-stamp a stored value with another channel incarnation.
 *
 * A server MODE that re-dates a channel (an older timestamp: the same
 * channel, no wipe) moves the channel's rows of the previous incarnation
 * to the new one (history_restamp_incarnation()).  The incarnation section
 * \x07<digits>\x07 is found exactly as deserialize_message() finds it --
 * past the type, the header fields (a legacy row a '|' shifted re-split
 * by history_split_header()), and the optional \x05 and \x06 sections --
 * so a look-alike in the content (escaped since #103, and behind the
 * section in any case) is never taken for it.  Only those digits change;
 * every other byte of the record is copied.
 * @param[in] val Stored value (possibly zstd-compressed).
 * @param[in] vallen Length of \a val.
 * @param[in] from The incarnation to replace (> 0).
 * @param[in] to The incarnation to write (> 0).
 * @param[out] out Buffer for the new value: compressed if and only if
 *   \a val was.  Not NUL-terminated.
 * @param[in] outsize Size of \a out; nothing is written past it.
 * @return Length written to \a out; 0 when the record is unstamped or
 *   stamped other than \a from (nothing written); -1 when it cannot be
 *   parsed, \a from or \a to is not positive, or \a out is too small. */
int history_record_restamp(const void *val, size_t vallen, time_t from,
                           time_t to, char *out, size_t outsize)
{
  const char *data = (const char *)val;
  const char *p, *end, *field, *sec, *sec_end;
  size_t datalen = vallen, content_len, head_len, tail_len, newlen;
  char sender[HISTORY_SENDER_LEN], account[ACCOUNTLEN + 1];
  char stamp[32];
  int stamp_len, off, type, ret = -1;
  int compressed = 0;
#ifdef USE_ZSTD
  char decomp_stack[HISTORY_VALUE_BUFSIZE];
  char *decompressed = NULL;
  int decomp_dynamic = 0;
  size_t decompressed_len;
  char plain_stack[HISTORY_VALUE_BUFSIZE + 32];
  char *plain = NULL;
  int plain_dynamic = 0;
#endif

  if (!val || !out || from <= 0 || to <= 0)
    return -1;

#ifdef USE_ZSTD
  /* Decompressed as deserialize_message() does. */
  if (is_compressed((const unsigned char *)data, datalen)) {
    unsigned long long frame_size = ZSTD_getFrameContentSize(
        (const unsigned char *)data + 1, datalen - 1);
    size_t out_size;

    compressed = 1;
    if (frame_size != ZSTD_CONTENTSIZE_ERROR
        && frame_size != ZSTD_CONTENTSIZE_UNKNOWN
        && frame_size > sizeof(decomp_stack)) {
      if (frame_size > COMPRESS_MAX_UNCOMPRESSED)
        goto restamp_cleanup;
      decompressed = (char *)MyMalloc(frame_size + 1);
      decomp_dynamic = 1;
      out_size = frame_size + 1;
    } else {
      decompressed = decomp_stack;
      out_size = sizeof(decomp_stack);
    }
    if (decompress_data((const unsigned char *)data, datalen,
                        (unsigned char *)decompressed, out_size,
                        &decompressed_len) < 0)
      goto restamp_cleanup;
    data = decompressed;
    datalen = decompressed_len;
  }
#endif

  p = data;
  end = data + datalen;

  /* The type */
  field = memchr(p, '|', end - p);
  if (!field)
    goto restamp_cleanup;
  type = atoi(p);
  if (type < 0 || type > HISTORY_MULTILINE)
    goto restamp_cleanup;
  p = field + 1;

  /* The header fields */
  off = history_split_header(p, end - p, sender, sizeof(sender),
                             account, sizeof(account), NULL);
  if (off < 0)
    goto restamp_cleanup;
  p += off;

  /* The optional \x05 and \x06 sections, then the incarnation's. */
  content_len = end - p;
  if (content_len > 2 && p[0] == '\x05') {
    const char *ot_end = memchr(p + 1, '\x05', content_len - 1);
    if (ot_end) {
      p = ot_end + 1;
      content_len = end - p;
    }
  }
  if (content_len > 2 && p[0] == '\x06') {
    const char *tag_end = memchr(p + 1, '\x06', content_len - 1);
    if (tag_end) {
      p = tag_end + 1;
      content_len = end - p;
    }
  }
  ret = 0;
  if (!(content_len > 2 && p[0] == '\x07'))
    goto restamp_cleanup;                   /* unstamped */
  sec = p;
  sec_end = memchr(p + 1, '\x07', content_len - 1);
  if (!sec_end)
    goto restamp_cleanup;                   /* unstamped, as the reader sees it */
  if ((time_t)strtoul(sec + 1, NULL, 10) != from)
    goto restamp_cleanup;                   /* another incarnation */

  /* head | \x07<to>\x07 | tail */
  stamp_len = ircd_snprintf(0, stamp, sizeof(stamp), "\x07%lu\x07",
                            (unsigned long)to);
  head_len = sec - data;
  tail_len = end - (sec_end + 1);
  newlen = head_len + (size_t)stamp_len + tail_len;
  ret = -1;

  if (!compressed) {
    if (newlen > outsize)
      goto restamp_cleanup;
    memcpy(out, data, head_len);
    memcpy(out + head_len, stamp, (size_t)stamp_len);
    memcpy(out + head_len + stamp_len, sec_end + 1, tail_len);
    ret = (int)newlen;
    goto restamp_cleanup;
  }

#ifdef USE_ZSTD
  {
    size_t zlen;

    if (newlen > sizeof(plain_stack)) {
      plain = (char *)MyMalloc(newlen);
      plain_dynamic = 1;
    } else
      plain = plain_stack;
    memcpy(plain, data, head_len);
    memcpy(plain + head_len, stamp, (size_t)stamp_len);
    memcpy(plain + head_len + stamp_len, sec_end + 1, tail_len);
    if (outsize < 2)
      goto restamp_cleanup;
    /* Compressed whatever it saves: the value keeps its form. */
    zlen = ZSTD_compress(out + 1, outsize - 1, plain, newlen,
                         compress_get_level());
    if (ZSTD_isError(zlen))
      goto restamp_cleanup;
    out[0] = COMPRESS_MAGIC;
    ret = (int)(zlen + 1);
  }
#endif

restamp_cleanup:
#ifdef USE_ZSTD
  if (plain_dynamic && plain)
    MyFree(plain);
  if (decomp_dynamic && decompressed)
    MyFree(decompressed);
#endif
  return ret;
}

/** Parse a stored history record value (as read from the DB, possibly
 * zstd-compressed) into \a msg.  Public wrapper for consumers that
 * receive raw record values off the wire -- notably the CH Z federation
 * passthrough, whose payload is the sender's stored record.  Caller
 * zeroes \a msg first.
 * @param[in] data Record value bytes.
 * @param[in] datalen Length of data.
 * @param[out] msg Parsed message.
 * @return 0 on success, -1 on error. */
int history_deserialize_record(const void *data, size_t datalen,
                               struct HistoryMessage *msg)
{
  return deserialize_message((const char *)data, (int)datalen, msg);
}

/* The timestamp converters a TIMESTAMP reference goes through, here
 * so ircd/test links them. */

/** Read \a n decimal digits at \a p, nothing else (no sign, no space).
 * @return The value, or -1 when any of the \a n characters is no digit. */
static int iso_digits(const char *p, int n)
{
  int v = 0;

  while (n-- > 0) {
    if (*p < '0' || *p > '9')
      return -1;
    v = v * 10 + (*p++ - '0');
  }
  return v;
}

/** Convert an ISO 8601 UTC time to the store's "sec.mmm" form.
 * \a strict takes only the form chathistory and read-marker require of
 * a client: "MUST have the format timestamp=YYYY-MM-DDThh:mm:ss.sssZ,
 * as in the server-time extension" -- exactly three fractional digits,
 * uppercase T and Z, nothing after the Z.  Otherwise (an ISO time
 * another server passed on, history_ref_to_unix()) the fraction may be
 * missing or of any length (a decimal fraction: ".5" is 500 ms,
 * ".123456" is 123 ms) and the Z may be missing: those are still
 * unambiguous UTC, and an origin on an older build forwarded them.
 * Either way an offset ("+00:00"), a lowercase t or z, a sign or a
 * space in a field, anything after the Z, a date that does not exist,
 * and a time before 1970 (no store key; it used to print as a huge
 * unsigned value) are refused.  Seconds run to 60: the server-time
 * spec's own example is a leap second, read as the next second.
 * @return 0 and \a unix_buf filled, or -1. */
static int iso_to_unix(const char *iso_ts, int strict, char *unix_buf,
                       size_t unix_buflen)
{
  struct tm tm, check;
  time_t t;
  const char *p;
  int year, mon, mday, hour, min, sec, millis;

  if (!iso_ts || !unix_buf || unix_buflen < 15)
    return -1;

  /* YYYY-MM-DDThh:mm:ss, then (strict) .sssZ and the end. */
  if (strlen(iso_ts) < 19
      || iso_ts[4] != '-' || iso_ts[7] != '-' || iso_ts[10] != 'T'
      || iso_ts[13] != ':' || iso_ts[16] != ':')
    return -1;
  if (strict && (strlen(iso_ts) != 24 || iso_ts[19] != '.'
                 || iso_ts[23] != 'Z'))
    return -1;
  year = iso_digits(iso_ts, 4);
  mon = iso_digits(iso_ts + 5, 2);
  mday = iso_digits(iso_ts + 8, 2);
  hour = iso_digits(iso_ts + 11, 2);
  min = iso_digits(iso_ts + 14, 2);
  sec = iso_digits(iso_ts + 17, 2);
  if (year < 0 || mon < 1 || mon > 12 || mday < 1 || mday > 31
      || hour < 0 || hour > 23 || min < 0 || min > 59
      || sec < 0 || sec > 60)
    return -1;

  /* [.fraction][Z], then the end (strict: checked above to be .sssZ) */
  millis = 0;
  p = iso_ts + 19;
  if (*p == '.') {
    int scale = 100;

    if (*++p < '0' || *p > '9')
      return -1;
    for (; *p >= '0' && *p <= '9'; p++) {
      millis += (*p - '0') * scale;
      scale /= 10;
    }
  }
  if (*p == 'Z')
    p++;
  if (*p != '\0')
    return -1;

  memset(&tm, 0, sizeof(tm));
  tm.tm_year = year - 1900;
  tm.tm_mon = mon - 1;
  tm.tm_mday = mday;
  tm.tm_hour = hour;
  tm.tm_min = min;
  t = timegm(&tm);             /* the minute; seconds added below */
  if (t == (time_t)-1 || !gmtime_r(&t, &check)
      || check.tm_mday != mday || check.tm_mon != mon - 1)
    return -1;                 /* no such day (31 November, 29 February 2026) */
  t += sec;
  if (t < 0)
    return -1;                 /* before 1970 */

  ircd_snprintf(0, unix_buf, unix_buflen, "%lu.%03u",
                (unsigned long)t, (unsigned int)millis);
  return 0;
}

/** A client's timestamp: the spec's form only (iso_to_unix()). */
int history_iso_to_unix(const char *iso_ts, char *unix_buf, size_t unix_buflen)
{
  return iso_to_unix(iso_ts, 1, unix_buf, unix_buflen);
}

/* A TIMESTAMP reference as a store key: an ISO 8601 UTC time that
 * converts (leniently, iso_to_unix(): a CH Q from an origin on an older
 * build carries the client's ISO text as that build's parser took it),
 * or a value already in the store's "sec.mmm" form (an S2S reference,
 * a stored row's time).  Client entry points check the strict form
 * first (history_iso_to_unix()), so this leniency never reaches a
 * client.  Anything else is refused.  The walks used to
 * take any ISO text that did not convert as if it were unix time, so an
 * offset ("+00:00") a tip requester passed through on CH Q keyed the
 * walk from the ISO text itself and returned the wrong page. */
int history_ref_to_unix(const char *ref, char *unix_buf, size_t unix_buflen)
{
  const char *p;
  size_t len;

  if (!ref || !unix_buf)
    return -1;
  if (iso_to_unix(ref, 0, unix_buf, unix_buflen) == 0)
    return 0;
  for (p = ref; *p >= '0' && *p <= '9'; p++)
    ;
  if (p == ref)
    return -1;
  if (*p == '.') {
    const char *d = ++p;
    for (; *p >= '0' && *p <= '9'; p++)
      ;
    if (p == d)
      return -1;
  }
  if (*p != '\0')
    return -1;
  len = p - ref;
  if (len >= unix_buflen)
    return -1;
  memcpy(unix_buf, ref, len + 1);
  return 0;
}

