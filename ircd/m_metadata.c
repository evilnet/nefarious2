/*
 * IRC - Internet Relay Chat, ircd/m_metadata.c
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
 * @brief Handler for METADATA command (IRCv3 draft/metadata-2).
 *
 * Specification: https://ircv3.net/specs/extensions/metadata
 *
 * Subcommands:
 *   GET <target> <key> [<key>...]
 *   SET <target> <key> [<value>]
 *   LIST <target>
 *   CLEAR <target>
 *   SUB <key> [<key>...]
 *   UNSUB <key> [<key>...]
 *   SUBS
 *   SYNC [<target>]
 */
#include "config.h"

#include "capab.h"
#include "channel.h"
#include "class.h"
#include "client.h"
#include "crdt_hlc.h"
#include "db_casefold.h"
#include "fakelag.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_alloc.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "ircd_snprintf.h"
#include "ircd_string.h"
#include "list.h"
#include "m_batch.h"
#include "metadata.h"
#include "metadata_batch.h"
#include "metadata_lww.h"
#include "metadata_sync.h"
#include "msg.h"
#include "numeric.h"
#include "reply_tag.h"
#include "s_bsd.h"
#include "s_misc.h"
#include "s_user.h"
#include "send.h"

#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <limits.h>

/* Forward declarations */
static int metadata_cmd_get(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_set(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_list(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_clear(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_sub(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_unsub(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_subs(struct Client *sptr, int parc, char *parv[]);
static int metadata_cmd_sync(struct Client *sptr, int parc, char *parv[]);

/** Check if key is valid per IRCv3 spec (letters, digits, hyphens, underscores, dots, forward slashes)
 * and doesn't start with a digit.
 */
static int is_valid_key(const char *key)
{
  const char *p;

  if (!key || !*key)
    return 0;

  /* Cannot start with a digit */
  if (isdigit((unsigned char)key[0]))
    return 0;

  /* Check all characters — spec allows a-z 0-9 _ . / - */
  for (p = key; *p; p++) {
    if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.' && *p != '/')
      return 0;
  }

  /* key buffers are char[METADATA_KEY_LEN]; the last byte is the NUL */
  if (strlen(key) >= METADATA_KEY_LEN)
    return 0;

  return 1;
}

/** Whether @a sptr may name @a chptr as a metadata target: the channel is
 * one it may see (ShowChannel(): not +s or +p, or it is a member), or it
 * is an oper.  The target half of metadata_channel_key_viewable(). */
static int md_channel_target_visible(struct Client *sptr, struct Channel *chptr)
{
  return ShowChannel(sptr, chptr) || IsOper(sptr);
}

/** See include/metadata.h. */
int metadata_channel_key_viewable(struct Client *viewer, struct Channel *chptr,
                                  int visibility)
{
  return viewer && chptr && md_channel_target_visible(viewer, chptr)
         && metadata_entry_viewable(viewer, NULL, chptr, visibility);
}

/** Check if client can see metadata on target.
 * @param[in] sptr Client requesting.
 * @param[in] target Target client or channel name.
 * @param[out] is_channel Set to 1 if target is channel.
 * @param[out] target_client Set to target client if user target.
 * @param[out] target_channel Set to target channel if channel target.
 * @return 1 if can view, 0 if not.
 */
static int can_see_target(struct Client *sptr, const char *target, int *is_channel,
                          struct Client **target_client, struct Channel **target_channel)
{
  *is_channel = 0;
  *target_client = NULL;
  *target_channel = NULL;

  if (IsChannelName(target)) {
    *is_channel = 1;
    *target_channel = FindChannel(target);
    if (!*target_channel)
      return 0;
    /* Anyone can view channel metadata if channel is visible to them */
    if (!md_channel_target_visible(sptr, *target_channel))
      return 0;
    return 1;
  } else if (*target == '*') {
    /* Self reference: the exact target "*" only.  "*<name>" is no target
     * here (the oper form METADATA *<account> SET is handled before this
     * check); it used to resolve to the requester, so a non-oper's
     * METADATA *bob CLEAR cleared the requester's own keys. */
    if (target[1])
      return 0;
    *target_client = sptr;
    return 1;
  } else {
    *target_client = FindUser(target);
    if (!*target_client)
      return 0;
    /* Can always see metadata of visible users */
    return 1;
  }
}

/** Check if client can modify metadata on target.
 * @param[in] sptr Client modifying.
 * @param[in] target Target (client or channel).
 * @param[in] is_channel 1 if channel target.
 * @param[in] target_client Target client if user.
 * @param[in] target_channel Target channel if channel.
 * @return 1 if can modify, 0 if not.
 */
static int can_modify_target(struct Client *sptr, const char *target, int is_channel,
                             struct Client *target_client, struct Channel *target_channel)
{
  if (is_channel) {
    /* A member who is chanop or halfop, or an oper member; a private key
     * is checked again by the caller (metadata_channel_writable()). */
    return metadata_channel_writable(sptr, target_channel, 0);
  } else {
    /* Can only modify own metadata */
    if (target_client != sptr && !IsOper(sptr))
      return 0;
    return 1;
  }
}

/** Check if two clients share at least one common channel. */
static int shares_channel(struct Client *a, struct Client *b)
{
  struct Membership *chan;
  for (chan = cli_user(a)->channel; chan; chan = chan->next_channel) {
    if (find_member_link(chan->channel, b))
      return 1;
  }
  return 0;
}

/** Whether @a sptr may apply/relay a write that identifies its target by
 * Client (nick form, session form): true when @a target_client is
 * actually BEHIND @a sptr (its own user, or @a sptr is this server
 * relaying for its own locally-connected user), or the write is
 * @a target_client applying to itself, or @a sptr is an acting oper (who
 * may legitimately act on behalf of any user).  Otherwise a server could
 * claim to set metadata on a user it does not own.  Shared by every
 * ms_metadata branch that addresses a specific Client by identity, so
 * the rule reads identically everywhere it applies (originally the
 * nick-form-only guard in ms_metadata; Task 4 reuses it for the session
 * form instead of writing a second version).
 *
 * A bouncer device (alias) of @a target_client also qualifies: an alias
 * carries its primary's nick, another server's alias is not in the nick
 * hash, so a nick-addressed write from a device resolves to its primary
 * here, and send.c keeps the device's own numeric toward the primary's
 * server (its alias->primary rewrite skips that direction).  The test is
 * the alias pointer, which only BX C sets (never the nick), so a nick
 * collision cannot pass it; and the parser has already checked that
 * @a sptr is behind the link the line came in on (its fake-direction
 * check), exactly as it has for @a target_client == @a sptr, so a server
 * cannot speak for a device it does not host.
 */
static int md_sender_owns_client(struct Client *sptr, struct Client *target_client)
{
  return (cli_user(target_client) && cli_user(target_client)->server == sptr)
         || target_client == sptr
         || (IsUser(sptr) && IsBouncerAlias(sptr)
             && cli_alias_primary(sptr) == target_client)
         || (IsUser(sptr) && IsOper(sptr));
}

/** Notify all clients subscribed to a metadata key about a change.
 * PUBLIC: subscribed viewers sharing a channel with / being the target user
 * (or any member, for a channel target).  PRIVATE: only the target's own
 * subscribed sessions (same account, covering bouncer aliases), or for a
 * channel its subscribed members who may view it — see metadata.h for the
 * full contract.
 * @param[in] target Target name (nick or channel).
 * @param[in] key Metadata key that changed.
 * @param[in] value New value (NULL if deleted).
 * @param[in] visibility METADATA_VIS_PUBLIC or METADATA_VIS_PRIVATE.
 */
void metadata_notify_subscribers(const char *target, const char *key,
                                 const char *value, int visibility)
{
  metadata_notify_subscribers_butone(target, key, value, visibility, NULL);
}

void metadata_notify_subscribers_butone(const char *target, const char *key,
                                        const char *value, int visibility,
                                        struct Client *butone)
{
  metadata_notify_subscribers_change(target, key, value, visibility, -1,
                                     butone);
}

/** The unsets owed to @a acptr, a subscriber that may not view a key made
 * private from public (controller ruling, 2026-12-02; the caller checks
 * that it may not: one that may -- an oper, who is not notified of a
 * user's private key, or an oper who is a zombie member -- is sent
 * nothing): told the key under
 * its old visibility, it is sent its unset as a public key's delete sends
 * it, once per target it was told the key of -- the channel @a chptr when
 * it is a member, else each of the user's nicks @a owners it is or shares
 * a channel with (a user's public key is told per nick). */
static void md_unset_former_public(struct Client *acptr, struct Channel *chptr,
                                   struct Client **owners, int nowners,
                                   const char *target, const char *key)
{
  int i;

  if (chptr) {
    if (find_member_link(chptr, acptr))
      sendrawto_one(acptr, ":%s METADATA %s %s *", cli_name(&me), target, key);
    return;
  }
  for (i = 0; i < nowners; i++)
    if (acptr == owners[i] || shares_channel(acptr, owners[i]))
      sendrawto_one(acptr, ":%s METADATA %s %s *", cli_name(&me),
                    cli_name(owners[i]), key);
}

void metadata_notify_subscribers_change(const char *target, const char *key,
                                        const char *value, int visibility,
                                        int old_visibility,
                                        struct Client *butone)
{
  struct Client *acptr;
  struct Client *target_cli = NULL;
  struct Channel *target_chptr = NULL;
  const char *target_account = NULL;
  struct Client *owners[64];
  int nowners = 0;
  /* A value made private from public: who was told it and may not view it
   * now is sent its unset (md_unset_former_public()). */
  int unset_old = value && *value && visibility == METADATA_VIS_PRIVATE
                  && old_visibility == METADATA_VIS_PUBLIC;
  int fd;

  /* Resolve target for visibility checks */
  if (IsChannelPrefix(*target))
    target_chptr = FindChannel(target);
  else
    target_cli = FindUser(target);

  if (visibility == METADATA_VIS_PRIVATE) {
    /* Private: a user's goes ONLY to the target's own (subscribed)
     * sessions — no channel-share fan-out.  A channel's goes to its
     * members who may view it (the loop below; owner, 2026-12-02). */
    if (!target_cli && !target_chptr)
      return;
    /* Match by account only for a NON-EMPTY account.  WEBIRC TRUSTACCOUNT
     * (m_webirc.c) sets IsAccount() from a caller-supplied account string
     * that CAN be empty (no non-empty guard there, unlike the bouncer alias
     * path) — without the [0] check two empty-account clients would
     * ircd_strcmp("","")==0 and an unrelated client would pass the owner
     * filter and receive the private value.  An empty-account target falls
     * through to the pointer-identity branch below (exact Client* only),
     * which is correct — nobody but that literal client is "the owner". */
    if (target_cli && IsAccount(target_cli) && cli_account(target_cli)[0])
      target_account = cli_account(target_cli);
    /* The nicks the old public value was told under: each non-device
     * client of the account (metadata_account_apply_memory_ex() tells a
     * public key per nick), or the client itself. */
    if (unset_old && target_account) {
      struct Client *c;

      for (c = GlobalClientList; c && nowners < (int)(sizeof(owners) / sizeof(owners[0]));
           c = cli_next(c))
        if (IsUser(c) && cli_user(c) && !IsBouncerAlias(c) && IsAccount(c)
            && ircd_strcmp(cli_account(c), target_account) == 0)
          owners[nowners++] = c;
    } else if (unset_old && target_cli)
      owners[nowners++] = target_cli;
  }

  /* Iterate over all local clients */
  for (fd = HighestFd; fd >= 0; --fd) {
    if (!(acptr = LocalClientArray[fd]))
      continue;
    if (acptr == butone || !IsUser(acptr))
      continue;
    if (!MetadataAware(acptr))
      continue;

    /* A user's private key goes to its owner's connections only: that cheap
     * test comes first, so only those are asked whether they are subscribed
     * -- unless the key was made private from public, when a subscriber
     * turned away may be owed the unset (md_unset_former_public()). */
    if (visibility == METADATA_VIS_PRIVATE && target_cli) {
      /* Self-sessions only.  Account-anchored targets match by cli_account
       * so every bouncer alias / other concurrent login under the SAME
       * account is reached — aliases are removed from the nick hash, so a
       * plain acptr==target_cli check would see only the primary and
       * undercount.  target_account is guaranteed non-empty here (set above
       * only when cli_account[0]), so a recipient that is IsAccount but has
       * an EMPTY account fails ircd_strcmp(nonempty,"")!=0 and is correctly
       * skipped — the WEBIRC empty-account cross-delivery hole is closed on
       * both the target and recipient sides.  Empty-account / unauthenticated
       * targets have no multi-session concept: exact identity is the whole
       * story (the else-if pointer check). */
      if (target_account) {
        if (!IsAccount(acptr) || ircd_strcmp(cli_account(acptr), target_account) != 0) {
          if (unset_old && metadata_sub_check(acptr, key)
              && !metadata_entry_viewable(acptr, target_cli, NULL, METADATA_VIS_PRIVATE))
            md_unset_former_public(acptr, NULL, owners, nowners, target, key);
          continue;
        }
      } else if (acptr != target_cli) {
        if (unset_old && metadata_sub_check(acptr, key)
            && !metadata_entry_viewable(acptr, target_cli, NULL, METADATA_VIS_PRIVATE))
          md_unset_former_public(acptr, NULL, owners, nowners, target, key);
        continue;
      }
    }

    /* Check if subscribed to this key */
    if (!metadata_sub_check(acptr, key))
      continue;

    if (visibility == METADATA_VIS_PRIVATE && !target_cli) {
      /* A channel's private entry: its members who may view it -- chanops,
       * halfops, an oper who is a member (metadata_entry_viewable(), the
       * one rule); a member, not a zombie; not an oper who is not one. */
      if (!find_channel_member(acptr, target_chptr)
          || !metadata_entry_viewable(acptr, NULL, target_chptr, METADATA_VIS_PRIVATE)) {
        if (unset_old && !metadata_entry_viewable(acptr, NULL, target_chptr, METADATA_VIS_PRIVATE))
          md_unset_former_public(acptr, target_chptr, NULL, 0, target, key);
        continue;
      }
    } else if (visibility == METADATA_VIS_PRIVATE) {
      /* Owner already checked above. */
    } else if (target_cli) {
      /* Visibility: for user metadata, only notify if they share a channel
       * or are the target themselves. */
      if (acptr != target_cli && !shares_channel(acptr, target_cli))
        continue;
    } else if (target_chptr) {
      /* For channel metadata, only if member. */
      if (!find_member_link(target_chptr, acptr))
        continue;
    }

    /* Send notification: METADATA <target> <key> <visibility> [:<value>].
     * The spec's Visibility: "an asterisk (*) for keys visible to
     * everyone, or an implementation-defined value which describes the
     * key's visibility status" -- "private" here, as RPL_KEYVALUE and the
     * registration burst say it (get_visibility_str()). */
    if (value && *value) {
      sendrawto_one(acptr, ":%s METADATA %s %s %s :%s",
                    cli_name(&me), target, key,
                    visibility == METADATA_VIS_PRIVATE ? "private" : "*",
                    value);
    } else {
      /* Unset: no value parameter */
      sendrawto_one(acptr, ":%s METADATA %s %s %s",
                    cli_name(&me), target, key,
                    visibility == METADATA_VIS_PRIVATE ? "private" : "*");
    }
  }
}

/** Send metadata subscription notifications to a client joining a channel.
 * For each channel member's metadata keys that the joiner is subscribed to,
 * send a METADATA notification. Also send for channel metadata.
 * @param[in] joiner Client that just joined.
 * @param[in] chptr Channel being joined.
 */
void metadata_send_join_notifications(struct Client *joiner, struct Channel *chptr)
{
  struct Membership *member;
  struct MetadataEntry *entry;

  if (!MyUser(joiner) || !MetadataAware(joiner))
    return;

  /* Send subscribed user metadata for each existing channel member */
  for (member = chptr->members; member; member = member->next_member) {
    struct Client *target = member->user;
    if (target == joiner)
      continue;

    entry = metadata_list_client(target);
    while (entry) {
      if (entry->visibility != METADATA_VIS_PRIVATE
          && metadata_sub_check(joiner, entry->key)) {
        if (entry->value && *entry->value)
          sendrawto_one(joiner, ":%s METADATA %s %s * :%s",
                        cli_name(&me), cli_name(target), entry->key, entry->value);
        else
          sendrawto_one(joiner, ":%s METADATA %s %s * :",
                        cli_name(&me), cli_name(target), entry->key);
      }
      entry = entry->next;
    }
  }

  /* Send subscribed channel metadata */
  entry = metadata_list_channel(chptr);
  while (entry) {
    if (entry->visibility != METADATA_VIS_PRIVATE
        && metadata_sub_check(joiner, entry->key)) {
      if (entry->value && *entry->value)
        sendrawto_one(joiner, ":%s METADATA %s %s * :%s",
                      cli_name(&me), chptr->chname, entry->key, entry->value);
      else
        sendrawto_one(joiner, ":%s METADATA %s %s * :",
                      cli_name(&me), chptr->chname, entry->key);
    }
    entry = entry->next;
  }
}

/** See include/metadata.h. */
const char *metadata_list_avatar(struct Client *to, struct Channel *chptr)
{
  struct ListAvatarFor who;
  struct MetadataEntry *entry;

  if (!to || !chptr)
    return NULL;

  /* Who: the operator's setting, then what the JOIN path asks
   * (metadata_send_join_notifications(): a local user, MetadataAware(),
   * subscribed to the key), and message-tags on this connection for the
   * tag itself. */
  who.setting = feature_bool(FEAT_LIST_AVATAR_TAG);
  who.local_user = MyUser(to);
  who.takes_tags = feature_bool(FEAT_CAP_message_tags)
                   && CapOwnHas(to, CAP_MSGTAGS);
  who.metadata_aware = MetadataCapOffered() && MetadataAware(to);
  who.subscribed = metadata_sub_check(to, LIST_AVATAR_KEY);
  if (!list_avatar_wanted(&who))
    return NULL;

  /* What: the channel's memory only (no store read), and only what
   * METADATA <channel> GET avatar would give this client. */
  entry = metadata_get_channel(chptr, LIST_AVATAR_KEY);
  if (!entry)
    return NULL;
  return list_avatar_value(
      metadata_channel_key_viewable(to, chptr, entry->visibility),
      entry->visibility == METADATA_VIS_PUBLIC, entry->value);
}

/** See include/metadata.h. */
void metadata_list_avatar_unsent(struct Client *to, struct Channel *chptr,
                                 const char *value)
{
  /* L_DEBUG: below the default level of a build without --enable-debug,
   * where log_write() returns before formatting anything.  No server
   * notice in any build: a LIST of many such channels would otherwise
   * send opers watching the debug snomask a notice per row. */
  log_write(LS_DEBUG, L_DEBUG, LOG_NOSNOTICE,
            "LIST: %s's avatar (%u bytes) left off %C's row: it does not "
            "fit the row's tags", chptr ? chptr->chname : "?",
            value ? (unsigned int)strlen(value) : 0u, to);
}

/** Check if a client can see a specific metadata entry.
 * @param[in] viewer Client requesting to view.
 * @param[in] owner Client that owns the metadata (NULL for channels).
 * @param[in] entry Metadata entry to check.
 * @return 1 if visible, 0 if not.
 */
int can_view_metadata(struct Client *viewer, struct Client *owner,
                      struct MetadataEntry *entry)
{
  /* The one rule: metadata_entry_viewable(). */
  return entry && metadata_entry_viewable(viewer, owner, NULL, entry->visibility);
}

/** can_view_metadata() for an entry of channel @a chptr: public to all,
 * private to opers and the channel's chanops and halfops. */
int can_view_channel_metadata(struct Client *viewer, struct Channel *chptr,
                              struct MetadataEntry *entry)
{
  return entry && metadata_entry_viewable(viewer, NULL, chptr, entry->visibility);
}

/** Get visibility string for metadata entry.
 * @param[in] entry Metadata entry.
 * @return "*" for public, "private" for private.
 */
const char *get_visibility_str(struct MetadataEntry *entry)
{
  if (entry && entry->visibility == METADATA_VIS_PRIVATE)
    return "private";
  return "*";
}

/** Send a KEYVALUE reply.
 * Format: :<server> 761 <client> <target> <key> <visibility> :<value>
 * Per draft/metadata-2 spec, "*" target is expanded to the client's nick.
 */
static void send_keyvalue(struct Client *to, const char *target, const char *key,
                          const char *value, const char *visibility)
{
  /* Expand "*" to the client's own nick (only if registered and nick is set) */
  const char *display_target = (target && *target == '*' && !target[1]
                                && IsUser(to) && cli_name(to)[0])
                                ? cli_name(to) : target;
  if (value && *value)
    send_reply(to, RPL_KEYVALUE, display_target, key, visibility ? visibility : "*", value);
  else
    send_reply(to, RPL_KEYNOTSET, display_target, key);
}

/** Handle GET subcommand.
 * METADATA GET <target> <key> [<key>...]
 *
 * Flow:
 * 1. If target is online user/channel, get from memory
 * 2. If not found in memory, check the local metadata store
 * 3. If still not found, reply RPL_KEYNOTSET (766)
 * A key that EXISTS but is private-denied to this viewer ALSO answers 766
 * (era-2 deliberate: denied is indistinguishable from absent, so key
 * existence never leaks — see the can_view branches below).
 */
static int metadata_cmd_get(struct Client *sptr, int parc, char *parv[])
{
  const char *target;
  int is_channel = 0;
  struct Client *target_client = NULL;
  struct Channel *target_channel = NULL;
  int i;
  int target_found;

  if (parc < 4) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "GET requires target and at least one key");
    return 0;
  }

  target = parv[1];

  /* Check if target exists online */
  target_found = can_see_target(sptr, target, &is_channel, &target_client, &target_channel);

  /* Validate target existence before processing keys.
   * Per IRCv3 metadata spec, non-existent targets get TARGET_INVALID. */
  if (!target_found) {
    if (is_channel) {
      /* Channels must exist in memory to be valid metadata targets */
      send_fail(sptr, "METADATA", "INVALID_TARGET", target,
                "No such channel");
      return 0;
    }
    /* For offline users, check if the account has metadata in the store
     * that the requester may view: a row metadata_account_list() would
     * return, private ones only for the account's own connections and
     * opers -- else a stranger would learn that an account holding only
     * private rows exists (owner, 2026-12-02). */
    if (!metadata_lmdb_is_available() || !metadata_account_has_rows(sptr, target)) {
      send_fail(sptr, "METADATA", "INVALID_TARGET", target,
                "No such target");
      return 0;
    }
  }

  /* Wrap responses in a metadata batch */
  send_batch_start(sptr, "metadata");

  /* Process each key */
  for (i = 3; i < parc; i++) {
    const char *key = parv[i];
    struct MetadataEntry *entry = NULL;
    int found = 0;

    if (!is_valid_key(key)) {
      send_fail(sptr, "METADATA", "KEY_INVALID", key,
                "Invalid key name");
      continue;
    }

    if (target_found) {
      /* Target is online - get from memory */
      if (is_channel) {
        entry = metadata_get_channel(target_channel, key);
      } else {
        entry = metadata_get_client(target_client, key);
      }

      if (entry) {
        /* Check visibility (a channel's key: the check LIST's avatar
         * tag applies too, metadata_channel_key_viewable()) */
        if (is_channel ? metadata_channel_key_viewable(sptr, target_channel,
                                                       entry->visibility)
                       : can_view_metadata(sptr, target_client, entry)) {
          send_keyvalue(sptr, target, key, entry->value, get_visibility_str(entry));
          found = 1;
        }
      }
    }

    /* For registered users/channels, if not in memory, check LMDB cache */
    if (!found && !is_channel) {
      /* Get account name for cache lookup */
      const char *account = NULL;
      char value_buf[METADATA_VALUE_LEN + 1];

      if (target_client && IsAccount(target_client)) {
        /* Online registered user - use their account name for cache lookup */
        account = cli_account(target_client);
      } else if (!target_found && !IsChannelName(target)) {
        /* Offline user - target is the account name */
        account = target;
      }

      if (account && metadata_lmdb_is_available()) {
        int vis = METADATA_VIS_PUBLIC;
        /* Fetch the decoded visibility via the out-param instead of locally
         * parsing "P:" — metadata_account_get_vis() returns the value
         * already stripped, so a local parse would never match. */
        if (metadata_account_get_vis(account, key, value_buf, sizeof(value_buf), &vis) == 0) {
          /* Found in LMDB cache */
          const char *vis_str = (vis == METADATA_VIS_PRIVATE) ? "private" : "*";
          const char *val = value_buf;

          /* Check visibility for private metadata from LMDB */
          if (vis_str[0] == 'p') {
            /* Private metadata: the account's own connections and opers
             * (the one rule, metadata_account_viewable()) */
            if (!metadata_account_viewable(sptr, account)) {
              /* Existence-leak fix (spec "Known deferrals" #3): reply
               * exactly as the absent case does (display-expansion
               * pattern below, matching :578) instead of silently
               * skipping, so a denied private key is indistinguishable
               * from a key that doesn't exist at all.  VALUE is still
               * never sent here — this only closes the exists-vs-absent
               * side channel (the A2 VALUE-hiding guarantee is untouched). */
              send_reply(sptr, RPL_KEYNOTSET,
                         (target[0] == '*' && !target[1]
                          && IsUser(sptr) && cli_name(sptr)[0])
                         ? cli_name(sptr) : target,
                         key);
              continue;  /* Skip to next key, don't reveal private data */
            }
          }

          if (*val) {
            send_keyvalue(sptr, target, key, val, vis_str);
            found = 1;

            /* For online users, also cache into memory for faster subsequent
             * access — memory-only: this is a read, it must not re-persist
             * to the store or re-mint a doc op (metadata_memory_put, not
             * metadata_set_client). */
            if (target_client) {
              metadata_memory_put(target_client, key, val, vis);
            }
          }
        }
      }

      /* Nefarious is authoritative - no X3 query, just report not set */
    }

    /* For channels, check LMDB cache for registered channel metadata --
     * only while the channel IS registered: a channel's rows are stored
     * under its name and stay when it empties, so without +R a row found
     * here is an earlier incarnation's, not this channel's. */
    if (!found && is_channel && target_channel
        && (target_channel->mode.mode & MODE_REGISTERED)) {
      char value_buf[METADATA_VALUE_LEN + 1];

      /* First check LMDB cache (works for both existing and non-existent channels) */
      if (metadata_lmdb_is_available()) {
        int vis = METADATA_VIS_PUBLIC;
        /* Rows are keyed by the channel's canonical spelling (every
         * writer passes chptr->chname) and the key builder never folds
         * case, so look up by the resolved channel, not the client's
         * spelling (case-fold audit 2026-09-02). */
        const char *chan_key = target_channel ? target_channel->chname : target;
        /* Decoded visibility comes from the out-param — see the matching
         * comment in the user GET fallback above. */
        if (metadata_account_get_vis(chan_key, key, value_buf, sizeof(value_buf), &vis) == 0) {
          /* Found in LMDB cache - load into channel memory */
          const char *vis_str = (vis == METADATA_VIS_PRIVATE) ? "private" : "*";
          const char *val = value_buf;

          /* Check visibility for private channel metadata from LMDB */
          if (vis_str[0] == 'p') {
            /* The one rule (metadata_channel_key_viewable()) */
            if (!metadata_channel_key_viewable(sptr, target_channel, vis)) {
              /* Existence-leak fix, same as the user-branch fix above:
               * reply 766 instead of silently skipping so denied == absent. */
              send_reply(sptr, RPL_KEYNOTSET,
                         (target[0] == '*' && !target[1]
                          && IsUser(sptr) && cli_name(sptr)[0])
                         ? cli_name(sptr) : target,
                         key);
              continue;  /* Skip, don't reveal private channel data */
            }
          }

          if (*val) {
            send_keyvalue(sptr, target, key, val, vis_str);
            found = 1;
            /* Answered from the store only: nothing goes into the
             * channel's memory.  A +R channel's memory already holds its
             * stored rows (metadata_channel_load() at +R), so a row found
             * here is one the live channel does not hold (from before it
             * last emptied and came back unregistered); copied into
             * memory without its stamp, the next burst would have sent it
             * as the channel's own (metadata audit 2026-11-23 item 1). */
          }
        }
      }

      /* Nefarious is authoritative - no X3 query */
    }

    if (!found) {
      /* Expand "*" to client's nick for RPL_KEYNOTSET */
      const char *display = (target[0] == '*' && !target[1]
                             && IsUser(sptr) && cli_name(sptr)[0])
                             ? cli_name(sptr) : target;
      send_reply(sptr, RPL_KEYNOTSET, display, key);
    }
  }

  send_batch_end(sptr);

  return 0;
}

/** See include/capab.h.  max-keys is "the maximum number of keys a client
 * is allowed to set on its own nickname": the cap and the keys outside it
 * a client may set on itself (metadata_max_keys_total()).  Channels have
 * no advertised limit.  Both figures are a logged-in user's: the value is
 * one for every connection, and the limits of a connection not logged in
 * (METADATA_MAX_KEYS_UNAUTH, METADATA_MAX_SUBS_UNAUTH) are not told. */
void feature_notify_metadata_capvalue(void)
{
  char val[128];
  int bytes = feature_int(FEAT_METADATA_MAX_VALUE_BYTES);

  ircd_snprintf(0, val, sizeof(val),
                "before-connect,max-subs=%d,max-keys=%d,max-value-bytes=%d",
                metadata_sub_cap(1), metadata_max_keys_total(),
                bytes < 0 ? 0 : bytes);
  cap_set_value(CAP_DRAFT_METADATA2, val);
  if (feature_bool(FEAT_CAP_draft_metadata_2))
    send_cap_notify("draft/metadata-2", 1, val);
}

/* Result codes for metadata_check_limits(). */
enum {
  METADATA_LIMIT_OK    = 0,
  METADATA_LIMIT_UTF8  = -1,   /* value is not valid UTF-8 */
  METADATA_LIMIT_VALUE = -2,   /* value longer than FEAT_METADATA_MAX_VALUE_BYTES */
  METADATA_LIMIT_KEYS  = -3,   /* new key would exceed the holder's cap (metadata_key_cap) */
  METADATA_CEILING_VALUE = -4, /* received value over what a row can hold */
  METADATA_CEILING_KEYS  = -5  /* received new key past the key ceiling */
};

/** Whose key cap a target meets: a channel's; a user's by whether it is
 * logged in (metadata_holder_of()); with neither, a stored account's rows
 * written with no client of it at hand (the oper "*account" form, a
 * peer's "=account" row). */
static enum md_holder metadata_target_holder(struct Client *target_client,
                                             int is_channel)
{
  if (is_channel)
    return MD_HOLDER_CHANNEL;
  if (target_client)
    return metadata_holder_of(target_client);
  return MD_HOLDER_ACCOUNT;
}


/* Validate a metadata write against the configured limits.  Returns
 * METADATA_LIMIT_OK if allowed, else the code of the failed check.
 * Deletes (value == NULL) are always allowed.  Server-managed keys
 * (draft/persistence/...) are exempt: they are server-written state
 * with their own lifecycle, are already excluded from
 * metadata_count_client()'s budget, and gating them here would let a
 * user's vanity-key count block bouncer/persistence S2S sync.
 * Negative feature values are clamped to 0 (fail closed) rather than
 * sign-converting into "unlimited" in the size_t comparison (the key cap
 * is the target holder's, metadata_key_cap(), which reads a negative
 * setting as 0). */
static int metadata_check_limits(struct Client *target_client,
                                 struct Channel *target_channel,
                                 int is_channel,
                                 const char *key, const char *value)
{
  int max_keys = metadata_key_cap(metadata_target_holder(target_client,
                                                         is_channel));
  int max_value_bytes = feature_int(FEAT_METADATA_MAX_VALUE_BYTES);

  if (!value)
    return METADATA_LIMIT_OK;
  if (metadata_key_is_server_managed(key))
    return METADATA_LIMIT_OK;
  if (max_value_bytes < 0)
    max_value_bytes = 0;

  if (!string_is_valid_utf8(value))
    return METADATA_LIMIT_UTF8;
  if (strlen(value) > (size_t)max_value_bytes)
    return METADATA_LIMIT_VALUE;

  /* Mode-synced, registry and server-managed keys stand outside the cap
   * (metadata_key_counts()). */
  if (!metadata_key_counts(key, is_channel))
    return METADATA_LIMIT_OK;
  if (is_channel) {
    if (target_channel && !metadata_get_channel(target_channel, key)
        && metadata_count_channel(target_channel) >= max_keys)
      return METADATA_LIMIT_KEYS;
  } else if (target_client) {
    if (!metadata_get_client(target_client, key)
        && metadata_count_client(target_client) >= max_keys)
      return METADATA_LIMIT_KEYS;
  }
  return METADATA_LIMIT_OK;
}

/** The check for a row a peer sends: the writing server applied its own
 * limits (metadata_key_ceiling() says why this server does not apply its
 * own again).  Left: a value must be UTF-8 and fit our value buffer
 * (METADATA_VALUE_LEN, 1023 bytes: our buffer size, not a spec limit; a
 * compliant writer never comes near it, its 761 line-fit rule holding a
 * value to a few hundred bytes), and a new key
 * that counts toward the cap must leave the target under the ceiling.
 * One of @a target_client, @a target_channel (with @a is_channel) or
 * @a account_name (a stored account's rows) names the target. */
static int metadata_check_received(struct Client *target_client,
                                   struct Channel *target_channel,
                                   int is_channel, const char *account_name,
                                   const char *key, const char *value)
{
  int ceiling = metadata_key_ceiling(metadata_target_holder(target_client,
                                                            is_channel));

  if (!value || metadata_key_is_server_managed(key))
    return METADATA_LIMIT_OK;
  if (!string_is_valid_utf8(value))
    return METADATA_LIMIT_UTF8;
  if (strlen(value) >= METADATA_VALUE_LEN)
    return METADATA_CEILING_VALUE;
  if (!metadata_key_counts(key, is_channel))
    return METADATA_LIMIT_OK;

  if (is_channel) {
    if (target_channel && !metadata_get_channel(target_channel, key)
        && metadata_count_channel(target_channel) >= ceiling)
      return METADATA_CEILING_KEYS;
  } else if (target_client) {
    if (!metadata_get_client(target_client, key)
        && metadata_count_client(target_client) >= ceiling)
      return METADATA_CEILING_KEYS;
  } else if (account_name && !metadata_lmdb_is_available()) {
    /* No store (M8 fix round): the account's keys are what memory holds
     * of it here, and so is the ceiling's count; a key held already is an
     * update. */
    int held;

    if (metadata_account_memory_keys(account_name, key, &held) >= ceiling
        && !held)
      return METADATA_CEILING_KEYS;
  } else if (account_name) {
    char scratch[METADATA_VALUE_LEN];

    if (metadata_account_get(account_name, key, scratch) != 0
        && metadata_account_count_keys(account_name, ceiling) >= ceiling)
      return METADATA_CEILING_KEYS;
  }
  return METADATA_LIMIT_OK;
}

/** Check metadata_check_limits() (UTF-8 + length) plus @a account_name's
 * persisted key count against an account's cap (metadata_key_cap()
 * MD_HOLDER_ACCOUNT), for a write that
 * has no live local Client to check the key budget against directly --
 * the offline-account oper write (this file's "*account" SET branch).
 * A peer's row is checked by metadata_check_received() instead.  Updates to an existing key are always allowed at cap,
 * same as the live-Client path metadata_check_limits() already
 * implements via metadata_count_client(). */
static int metadata_check_account_limits(const char *account_name,
                                         const char *key, const char *value)
{
  int limit_rc = metadata_check_limits(NULL, NULL, 0, key, value);

  if (limit_rc == METADATA_LIMIT_OK && metadata_key_counts(key, 0)) {
    char scratch[METADATA_VALUE_LEN];
    int max_keys = metadata_key_cap(MD_HOLDER_ACCOUNT);

    if (metadata_account_get(account_name, key, scratch) != 0
        && metadata_account_count_keys(account_name, max_keys) >= max_keys)
      limit_rc = METADATA_LIMIT_KEYS;
  }
  return limit_rc;
}

/** The setting that holds @a who's key cap (metadata_key_cap()). */
static const char *metadata_key_cap_setting(enum md_holder who)
{
  switch (who) {
  case MD_HOLDER_CHANNEL:
    return "METADATA_MAX_KEYS_CHANNEL";
  case MD_HOLDER_UNAUTH:
    return "METADATA_MAX_KEYS_UNAUTH";
  default:
    return "METADATA_MAX_KEYS";
  }
}

/** Render a metadata_check_limits()/metadata_check_account_limits()/
 * metadata_check_received() failure code as the oper-facing reason
 * mdsync_limit_notice() logs and notices, with the live figures.
 * @a who is the holder of the target the check was made for
 * (metadata_target_holder()): a key count names that holder's setting
 * and its figure here (a setting of -1 shows the figure it follows), and
 * a ceiling shows how it follows from that setting. */
static const char *metadata_limit_why(int limit_rc, enum md_holder who)
{
  static char buf[128];

  switch (limit_rc) {
  case METADATA_LIMIT_UTF8:
    return "value is not UTF-8";
  case METADATA_LIMIT_VALUE:
    ircd_snprintf(0, buf, sizeof(buf), "value over METADATA_MAX_VALUE_BYTES %d",
                  feature_int(FEAT_METADATA_MAX_VALUE_BYTES));
    return buf;
  case METADATA_LIMIT_KEYS:
    ircd_snprintf(0, buf, sizeof(buf), "key count at %s %d",
                  metadata_key_cap_setting(who), metadata_key_cap(who));
    return buf;
  case METADATA_CEILING_VALUE:
    ircd_snprintf(0, buf, sizeof(buf), "value over %d bytes",
                  METADATA_VALUE_LEN - 1);
    return buf;
  case METADATA_CEILING_KEYS:
    ircd_snprintf(0, buf, sizeof(buf),
                  "key count at the ceiling %d (4 x %s %d, never under 80)",
                  metadata_key_ceiling(who), metadata_key_cap_setting(who),
                  metadata_key_cap(who));
    return buf;
  default:
    return "over this server's METADATA limits";
  }
}

/** Does a value fit every line that will carry it to a client?  A value
 * is shown, now and on every later GET, LIST, SYNC or subscription, as
 *   ":" <server> " 761 " <viewer> " " <target> " " <key> " " <vis> " :" <value>
 * (RPL_KEYVALUE; the METADATA notification ":" <server> " METADATA "
 * <target> " " <key> " * :" <value> is shorter), and everything after
 * the tags must fit 510 bytes -- or the msgq backstop cuts the value, a
 * structured one included, for whoever reads it.  The server, the
 * viewer and a user target's nick are not known when the value is set
 * (another server answers its own clients from its copy; anyone may
 * GET it; the nick can change), so they are taken at their longest:
 * HOSTLEN, NICKLEN and NICKLEN.  A channel's name and the key are
 * known.  So FEAT_METADATA_MAX_VALUE_BYTES' 300 holds for a user's key
 * of up to 63 bytes set public, and a private one or a channel with a
 * long name gets less: 300 is true by construction only where it fits.
 * @return 1 if the value fits, 0 if it is to be refused (VALUE_INVALID). */
static int metadata_value_fits_line(int is_channel, const char *target,
                                    const char *key, const char *value,
                                    int visibility)
{
  size_t tlen = strlen(target);
  size_t vis = (visibility == METADATA_VIS_PRIVATE) ? strlen("private") : 1;
  size_t line;

  if (!value)
    return 1;  /* a delete carries no value */
  if (!is_channel && tlen < NICKLEN)
    tlen = NICKLEN;
  line = ircd_keyvalue_line_len(HOSTLEN, NICKLEN, tlen, strlen(key), vis,
                                strlen(value));
  return line <= BUFSIZE - 2;
}

/** Handle SET subcommand.
 * METADATA SET <target> <key> [<visibility>] [<value>]
 * If no value, deletes the key.
 * Visibility is "*" for public (default) or "private" for private.
 *
 * Target may be:
 *   <nick>          - online user (own or any if oper)
 *   *               - self
 *   *<accountname>  - account in LMDB (oper only, works offline)
 *   #channel        - channel
 */
static int metadata_cmd_set(struct Client *sptr, int parc, char *parv[])
{
  const char *target;
  const char *key;
  const char *value = NULL;
  int visibility = METADATA_VIS_PUBLIC;
  int is_channel = 0;
  struct Client *target_client = NULL;
  struct Channel *target_channel = NULL;
  int rc;
  struct md_version written;   /* a channel write's row, for the wire */
  int old_vis = -1;            /* the visibility of the entry a channel write replaces */

  if (parc < 4) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "SET requires target and key");
    return 0;
  }

  target = parv[1];
  key = parv[3];

  /* Parse optional visibility and value.
   * Format options:
   * SET target key                    -> delete
   * SET target key :value             -> set public (value starts with :)
   * SET target key * :value           -> set public
   * SET target key private :value     -> set private
   */
  if (parc >= 5) {
    /* Check if parv[4] is visibility or value */
    if (parv[4][0] == '*' && parv[4][1] == '\0') {
      /* Explicit public visibility */
      visibility = METADATA_VIS_PUBLIC;
      if (parc >= 6)
        value = parv[5];
    } else if (ircd_strcmp(parv[4], "private") == 0) {
      /* Private visibility */
      visibility = METADATA_VIS_PRIVATE;
      if (parc >= 6)
        value = parv[5];
    } else {
      /* No explicit visibility, parv[4] is the value */
      value = parv[4];
    }
  }

  if (!is_valid_key(key)) {
    send_fail(sptr, "METADATA", "KEY_INVALID", key,
              "Invalid key name");
    return 0;
  }

  /* Account target: *accountname — oper-only, writes directly to LMDB.
   * Works for offline accounts (e.g., clearing bouncer metadata during cleanup).
   * Bare "*" is self-reference and falls through to normal path. */
  if (target[0] == '*' && target[1] != '\0') {
    const char *account_name = target + 1;

    if (!IsOper(sptr)) {
      send_fail_ctx(sptr, "METADATA", "KEY_NO_PERMISSION",
                    "Account targets require oper privileges",
                    "%s %s", target, key);
      return 0;
    }

    if (!metadata_lmdb_is_available()) {
      send_fail(sptr, "METADATA", "INTERNAL_ERROR", key,
                "Metadata storage not available");
      return 0;
    }

    /* W4: one stamped account write (metadata_account_write): the row
     * (or tombstone) and its clock row in one batch, applied to EVERY
     * client of the account (local and remote), and sent to every fork
     * peer as the stamped "MD =account" row, which they merge by the
     * stamp.  This closes the era-2 §A4 NODE-LOCAL limitation, whose live
     * consequence was a peer retaining a stale draft/persistence/hold
     * row after pool cleanup ran through an oper on one server only
     * (Gap B, bouncer-promotion scope).  Task 8 moved this from the
     * unstamped "*account" form (which each receiver stamped itself) to
     * "=account": a fork peer must run W4 push 1 to take it -- an older
     * one drops it (RECEIVER-FIRST). */
    {
      struct Client *acptr;
      struct Client *first_online = NULL;
      int fd;

      for (fd = HighestFd; fd >= 0; --fd) {
        if (!(acptr = LocalClientArray[fd]))
          continue;
        if (!IsAccount(acptr))
          continue;
        if (ircd_strcmp(cli_account(acptr), account_name) == 0) {
          first_online = acptr;
          break;
        }
      }

      /* Enforce the same limits every other write path obeys.  For an
       * online account, check against the live client; for an offline
       * account, check value constraints plus the persisted-row count. */
      if (value) {
        int limit_rc = first_online
          ? metadata_check_limits(first_online, NULL, 0, key, value)
          : metadata_check_account_limits(account_name, key, value);

        switch (limit_rc) {
        case METADATA_LIMIT_UTF8:
          send_fail(sptr, "METADATA", "VALUE_INVALID", NULL, "value is not valid UTF-8");
          return 0;
        case METADATA_LIMIT_VALUE:
          send_fail(sptr, "METADATA", "VALUE_INVALID", NULL, "value is too long");
          return 0;
        case METADATA_LIMIT_KEYS:
          send_fail(sptr, "METADATA", "LIMIT_REACHED", key, "Maximum number of metadata keys reached");
          return 0;
        }
        if (!metadata_value_fits_line(0, target, key, value, visibility)) {
          send_fail(sptr, "METADATA", "VALUE_INVALID", NULL, "value is too long");
          return 0;
        }
      }

      if (metadata_account_write(sptr, account_name, key, value, visibility) < 0) {
        send_fail(sptr, "METADATA", "INTERNAL_ERROR", key,
                  "Failed to set account metadata");
        return 0;
      }
    }

    send_keyvalue(sptr, target, key, value,
                  visibility == METADATA_VIS_PRIVATE ? "private" : "*");
    return 0;
  }

  /* Refuse direct SET on server-managed keys (draft/persistence/...).
   * These keys are written exclusively by server-side logic — e.g.
   * the bouncer session/persistence-preference machinery.
   * The "*account" oper branch above is left intact so cleanup tooling
   * can still wipe stale entries on offline accounts. */
  if (metadata_key_is_server_managed(key)) {
    send_fail_ctx(sptr, "METADATA", "KEY_NO_PERMISSION",
                  "Key is server-managed and cannot be set directly",
                  "%s %s", target, key);
    return 0;
  }

  if (!can_see_target(sptr, target, &is_channel, &target_client, &target_channel)) {
    send_fail(sptr, "METADATA", "INVALID_TARGET", target,
              "Invalid target");
    return 0;
  }

  if (!can_modify_target(sptr, target, is_channel, target_client, target_channel)) {
    const char *err_target = (target[0] == '*' && !target[1])
                              ? cli_name(sptr) : target;
    send_fail_ctx(sptr, "METADATA", "KEY_NO_PERMISSION",
                  "You don't have permission to set metadata on this target",
                  "%s %s", err_target, key);
    return 0;
  }

  /* A channel's private keys are its chanops' to write (owner,
   * 2026-11-30): a new private key, any write of a key that is private,
   * a public key made private.  A halfop, who may view them, is refused. */
  if (is_channel) {
    struct MetadataEntry *cur = metadata_get_channel(target_channel, key);

    if (!metadata_channel_writable(sptr, target_channel,
                                   (value && visibility == METADATA_VIS_PRIVATE)
                                   || (cur && cur->visibility == METADATA_VIS_PRIVATE))) {
      send_fail_ctx(sptr, "METADATA", "KEY_NO_PERMISSION",
                    "You don't have permission to set metadata on this target",
                    "%s %s", target, key);
      return 0;
    }
  }

  /* Check limits */
  switch (metadata_check_limits(target_client, target_channel, is_channel, key, value)) {
  case METADATA_LIMIT_UTF8:
    send_fail(sptr, "METADATA", "VALUE_INVALID", NULL, "value is not valid UTF-8");
    return 0;
  case METADATA_LIMIT_VALUE:
    send_fail(sptr, "METADATA", "VALUE_INVALID", NULL, "value is too long");
    return 0;
  case METADATA_LIMIT_KEYS:
    send_fail(sptr, "METADATA", "LIMIT_REACHED", key, "Maximum number of metadata keys reached");
    return 0;
  }
  if (!metadata_value_fits_line(is_channel,
                                is_channel ? target_channel->chname : target,
                                key, value, visibility)) {
    send_fail(sptr, "METADATA", "VALUE_INVALID", NULL, "value is too long");
    return 0;
  }

  /* A user's key: one write addressed by its account, else its session
   * (metadata_client_write: memory, store, subscribers and every fork
   * peer -- for an account, every client of it, here and there).  W4
   * Task 8: never by nick unless no session id crosses (tags off). */
  if (!is_channel) {
    rc = metadata_client_write(sptr, target_client, key, value, visibility);
    if (rc == -2) {
      /* Before registration: more sets or deletes noted than the account
       * could hold keys for (metadata_prereg_record()). */
      send_fail(sptr, "METADATA", "LIMIT_REACHED", key,
                "Maximum number of metadata keys reached");
      return 0;
    }
    if (rc < 0) {
      send_fail(sptr, "METADATA", "INTERNAL_ERROR", key,
                "Failed to set metadata");
      return 0;
    }
    send_keyvalue(sptr, target, key, value,
                  visibility == METADATA_VIS_PRIVATE ? "private" : "*");
    return 0;
  }

  /* A delete is told as the row it replaces was visible (the account
   * rule, md_notify_vis(); review 2026-11-24): a client's delete carries
   * no visibility of its own. */
  if (!value) {
    struct md_version cur;
    char curbuf[METADATA_VALUE_LEN];

    if (metadata_channel_get_version(target_channel, key, &cur, curbuf,
                                     sizeof(curbuf)) == 0 && !cur.tombstone)
      visibility = cur.vis;
  }
  /* The entry a value replaces, as its subscribers were told it (memory):
   * made private from public, it is unset for those who may no longer
   * view it (metadata_notify_subscribers_change()). */
  if (value) {
    struct MetadataEntry *was = metadata_get_channel(target_channel, key);

    if (was)
      old_vis = was->visibility;
  }

  /* Perform the set/delete: stamped here, now (metadata_channel_write). */
  rc = metadata_channel_write(target_channel, key, value, visibility, &written);

  if (rc < 0) {
    send_fail(sptr, "METADATA", "INTERNAL_ERROR", key,
              "Failed to set metadata");
    return 0;
  }

  /* Send confirmation with visibility */
  send_keyvalue(sptr, target, key, value,
                visibility == METADATA_VIS_PRIVATE ? "private" : "*");

  /* Channel target from here on (a user's key returned above).  Notify
   * local subscribers.  Vis-aware (Task 5, §A6): public reaches
   * subscribed members; private the subscribed members who may view it
   * -- see metadata_notify_subscribers. */
  metadata_notify_subscribers_change(target, key, value, visibility, old_vis,
                                     NULL);

  /* Propagate to other servers: the stamped row (a delete is its
   * tombstone), under the channel's own name. */
  metadata_emit_channel_versioned(sptr, NULL, NULL, target_channel->chname,
                                  key, &written);

  return 0;
}

/** Handle LIST subcommand.
 * METADATA LIST <target>
 */
static int metadata_cmd_list(struct Client *sptr, int parc, char *parv[])
{
  const char *target;
  int is_channel = 0;
  struct Client *target_client = NULL;
  struct Channel *target_channel = NULL;
  struct MetadataEntry *entry;

  if (parc < 3) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "LIST requires a target");
    return 0;
  }

  target = parv[1];

  if (!can_see_target(sptr, target, &is_channel, &target_client, &target_channel)) {
    send_fail(sptr, "METADATA", "INVALID_TARGET", target,
              "Invalid target");
    return 0;
  }

  /* Wrap responses in a metadata batch */
  send_batch_start(sptr, "metadata");

  /* List all keys for target */
  if (is_channel) {
    entry = metadata_list_channel(target_channel);
  } else {
    entry = metadata_list_client(target_client);
  }

  while (entry) {
    /* Check visibility using helper function */
    if (is_channel ? can_view_channel_metadata(sptr, target_channel, entry)
                   : can_view_metadata(sptr, target_client, entry)) {
      send_keyvalue(sptr, target, entry->key, entry->value, get_visibility_str(entry));
    }
    entry = entry->next;
  }

  send_batch_end(sptr);
  return 0;
}

/** One key a user CLEAR deletes (its name and visibility, copied out of
 * the list or the store walk before the deletes change either). */
struct md_clear_key {
  struct md_clear_key *next;
  int vis;
  char key[1];   /* allocated to fit */
};

static void md_clear_key_push(struct md_clear_key **head, const char *key, int vis)
{
  size_t len = strlen(key);
  struct md_clear_key *k = (struct md_clear_key *)MyMalloc(sizeof(*k) + len);

  if (!k)
    return;
  memcpy(k->key, key, len + 1);
  k->vis = vis;
  k->next = *head;
  *head = k;
}

static void md_clear_key_free(struct md_clear_key *head)
{
  while (head) {
    struct md_clear_key *next = head->next;
    MyFree(head);
    head = next;
  }
}

/** metadata_account_clear_keys() callback for a user CLEAR's store
 * residue: delete the row, stamped, everywhere (metadata_account_write). */
struct md_clear_residue { struct Client *sptr; const char *account; };

static void md_clear_residue_one(void *arg, const char *key, int vis)
{
  struct md_clear_residue *r = arg;

  metadata_account_write(r->sptr, r->account, key, NULL, vis);
}

/** METADATA CLEAR on a user: delete each of its keys the way SET deletes
 * one (metadata_client_write: by account, else by session id), so every
 * server and -- for an account -- every client of it loses the key, and
 * subscribers are told.  draft/persistence/ keys are not the user's to
 * clear (SET refuses them too): the hold and replay preferences and the
 * profiles stay, here and on every other server (user-accepted fix,
 * 2026-11-01; this used to wipe them through metadata_clear_client's
 * whole-account store wipe).  For an account, the store's rows that no
 * client here holds in memory (an offline SET, a key this client never
 * loaded) are deleted too, as stamped tombstones every peer merges.
 * The requester gets a `metadata` batch with one RPL_KEYNOTSET per key
 * it held in memory (#605), before the deletes.
 */
static void metadata_clear_user(struct Client *sptr, const char *display_target,
                                struct Client *target_client)
{
  struct md_clear_key *keys = NULL, *k;
  struct MetadataEntry *entry;
  struct md_stamp tc;
  int floor_up = 0;

  /* Copied out first: every delete below edits this list.  For an
   * account, not an internal key: last_present sits in the list
   * (metadata_load_account loads every live row) but is this server's
   * own observation, and a delete of it would go out as a tombstone
   * every peer merges (push-2 final fix wave, M-2 / Task 8 M1). */
  for (entry = metadata_list_client(target_client); entry; entry = entry->next)
    if (!metadata_key_is_server_managed(entry->key)
        && (!cli_user(target_client)->account[0]
            || md_key_replicable(entry->key)))
      md_clear_key_push(&keys, entry->key, entry->visibility);

  /* A key of an account no stamp can beat (its row at the last stamp)
   * is not deleted (metadata_account_write() refuses it): not named
   * either (M5 fix round 2).  Probed with the zero stamp, which mints
   * nothing: each delete below mints its own. */
  if (cli_user(target_client)->account[0] && metadata_lmdb_is_available()
      && (!MyConnect(target_client) || IsRegistered(target_client))) {
    struct md_clear_key **kp = &keys;

    while ((k = *kp)) {
      struct md_stamp probe = { 0, 0, 0 };

      if (metadata_account_stamp_past(cli_user(target_client)->account,
                                      k->key, &probe) < 0) {
        *kp = k->next;
        MyFree(k);
      } else
        kp = &k->next;
    }
  }

  send_batch_start(sptr, "metadata");
  for (k = keys; k; k = k->next)
    send_reply(sptr, RPL_KEYNOTSET, display_target, k->key);
  send_batch_end(sptr);

  /* Before registration (owner, 2026-11-13: a CLEAR before registration
   * clears it all, as the spec says CLEAR does).  The answer above names
   * the keys the client has in memory -- all it may be told of: the keys
   * it set, and for a client that already carries an account, what LIST
   * would show it now; never the account's other keys, for which it may
   * not be authenticated yet.  They leave its memory; the CLEAR itself is
   * noted, stamped now (metadata_prereg_record_clear()), and voids every
   * earlier note.  When registration ends logged in and metadata-aware,
   * it deletes every live user key of the account, as a CLEAR right after
   * login would, before the notes made after it apply; without a login,
   * the client's own keys were all it meant. */
  if (MyConnect(target_client) && !IsRegistered(target_client)) {
    struct md_stamp st = metadata_stamp_now();

    for (k = keys; k; k = k->next)
      metadata_client_memory_set(target_client, k->key, NULL, k->vis);
    md_clear_key_free(keys);
    if (metadata_prereg_record_clear(target_client, &st) < 0)
      send_fail(sptr, "METADATA", "INTERNAL_ERROR", display_target,
                "Failed to clear metadata");
    return;
  }

  /* The account's CLEAR floor, stamped before the deletes below (owner,
   * 2026-11-13): a value written before this CLEAR that reaches this server
   * later -- a pull answer, a burst, a relay from a server the deletes did
   * not reach -- is taken as a tombstone at it (ms_metadata_stamped()).
   * From the wall clock, not the HLC (metadata_floor_now()), and never
   * below the floor already in force (the raise only goes up).
   * Sent after them (M4): a peer's sweep then finds only what the deletes
   * did not reach.  A server with no store keeps no floor, and one whose
   * store refuses the raise keeps none either, but its CLEAR still has
   * one to send: a stamp is all a floor is.  Only a CLEAR that raised
   * nothing sends none: a floor as high is in force already. */
  if (cli_user(target_client)->account[0]) {
    tc = metadata_floor_now();
    floor_up = !metadata_lmdb_is_available()
               || metadata_account_floor_raise(cli_user(target_client)->account,
                                               &tc) != 0;
  }

  for (k = keys; k; k = k->next)
    metadata_client_write(sptr, target_client, k->key, NULL, k->vis);
  md_clear_key_free(keys);

  /* The account's other rows: every live user key in the store that no
   * client here held in memory (metadata_account_clear_keys(), the set a
   * before-connect CLEAR deletes at the merge too). */
  if (cli_user(target_client)->account[0] && metadata_lmdb_is_available()) {
    struct md_clear_residue r;

    r.sptr = sptr;
    r.account = cli_user(target_client)->account;
    metadata_account_clear_keys(r.account, md_clear_residue_one, &r);
  }
  if (floor_up)
    mdsync_floor_send(NULL, '=', cli_user(target_client)->account, &tc);
}

/** Handle CLEAR subcommand.
 * METADATA CLEAR <target>
 */
static int metadata_cmd_clear(struct Client *sptr, int parc, char *parv[])
{
  const char *target;
  int is_channel = 0;
  struct Client *target_client = NULL;
  struct Channel *target_channel = NULL;

  if (parc < 3) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "CLEAR requires a target");
    return 0;
  }

  target = parv[1];

  if (!can_see_target(sptr, target, &is_channel, &target_client, &target_channel)) {
    send_fail(sptr, "METADATA", "INVALID_TARGET", target,
              "Invalid target");
    return 0;
  }

  if (!can_modify_target(sptr, target, is_channel, target_client, target_channel)) {
    const char *err_target = (target[0] == '*' && !target[1])
                              ? cli_name(sptr) : target;
    send_fail_ctx(sptr, "METADATA", "KEY_NO_PERMISSION",
                  "You don't have permission to clear metadata on this target",
                  "%s *", err_target);
    return 0;
  }

  if (!is_channel) {
    /* "*" is the client's nick once it has one; before registration it
     * stays "*" (an empty parameter would break every line it is in). */
    metadata_clear_user(sptr, (target[0] == '*' && !target[1]
                               && cli_name(target_client)[0])
                              ? cli_name(target_client) : target,
                        target_client);
    return 0;
  }

  /* Channel target from here on (a user's CLEAR returned above).  One
   * stamp for the whole CLEAR's deletes (metadata audit 2026-11-23 item
   * 1): each key the channel holds becomes a tombstone at it, or past the
   * key's own row -- in memory, in a +R channel's store under that
   * stamp, and on the wire, so every server converges on the deletes and
   * a stale copy elsewhere cannot come back.  And the channel's CLEAR
   * floor rises, so a key set elsewhere before the CLEAR goes when it
   * reaches this server (metadata_channel_floor_converts()): to the wall
   * clock, read before the deletes are stamped, not to their stamp
   * (metadata_floor_now(); never below the floor already in force).  The
   * requester gets a `metadata` batch with one RPL_KEYNOTSET per cleared
   * key (#605). */
  {
    struct MetadataEntry *entry;
    struct md_stamp floor = metadata_floor_now();
    struct md_stamp now = metadata_stamp_now();
    struct clear_key {
      char key[METADATA_KEY_LEN];
      int vis;
      struct md_stamp st;
    } *keys;
    int n = 0, i, k;

    /* Only the keys the requester may write (metadata_channel_writable(),
     * owner 2026-11-30): a halfop's CLEAR leaves the private ones, and --
     * not clearing the whole channel -- raises no floor, which would turn
     * a kept private key into a tombstone when an older copy of it reaches
     * this server. */
    int whole = metadata_channel_writable(sptr, target_channel, 1);

    for (entry = metadata_list_channel(target_channel); entry; entry = entry->next)
      n++;
    keys = n ? (struct clear_key *)MyMalloc(sizeof(*keys) * n) : NULL;
    n = 0;
    if (keys)
      for (entry = metadata_list_channel(target_channel); entry; entry = entry->next) {
        if (!metadata_channel_writable(sptr, target_channel,
                                       entry->visibility == METADATA_VIS_PRIVATE))
          continue;
        ircd_strncpy(keys[n].key, entry->key, sizeof(keys[n].key));
        keys[n].vis = entry->visibility;
        /* Each delete its own stamp, past that key's row (M5 fix round):
         * one key's far-ahead row must not lend its time to the others'
         * tombstones, which would then beat writes made elsewhere after
         * the CLEAR.  A key nothing sorts after is left.  From the HLC,
         * not the floor's wall clock: a tombstone is not judged by the
         * floor, and must beat the rows this server stamped while its
         * HLC ran ahead. */
        keys[n].st = now;
        if (md_stamp_beat(&keys[n].st, &entry->st) < 0)
          continue;
        n++;
      }

    /* The deletes first, then the reply: a key whose delete was not taken
     * (a store error) is not told as cleared. */
    for (i = k = 0; i < n; i++) {
      struct md_version t;
      int old_vis;

      memset(&t, 0, sizeof(t));
      t.st = keys[i].st;
      t.tombstone = 1;
      if (metadata_channel_merge(target_channel, keys[i].key, &t, &old_vis) < 1)
        continue;
      metadata_notify_subscribers(target_channel->chname, keys[i].key, NULL,
                                  keys[i].vis);
      metadata_emit_channel_versioned(sptr, NULL, NULL, target_channel->chname,
                                      keys[i].key, &t);
      keys[k++] = keys[i];
    }

    send_batch_start(sptr, "metadata");
    for (i = 0; i < k; i++)
      send_reply(sptr, RPL_KEYNOTSET, target, keys[i].key);
    send_batch_end(sptr);

    if (whole && metadata_channel_floor_raise(target_channel, &floor))
      mdsync_floor_send(NULL, '%', target_channel->chname, &floor);
    if (keys)
      MyFree(keys);
  }

  return 0;
}

/** Handle SUB subcommand.
 * METADATA SUB <key> [<key>...]
 */
static int metadata_cmd_sub(struct Client *sptr, int parc, char *parv[])
{
  int i;
  int max_subs;

  if (parc < 4) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "SUB requires at least one key");
    return 0;
  }

  /* The connection's own limit: METADATA_MAX_SUBS_UNAUTH while it is not
   * logged in (before registration: until SASL has succeeded). */
  max_subs = metadata_sub_cap(metadata_holder_of(sptr) == MD_HOLDER_ACCOUNT);

  for (i = 3; i < parc; i++) {
    const char *key = parv[i];

    if (!is_valid_key(key)) {
      send_fail(sptr, "METADATA", "KEY_INVALID", key,
                "Invalid key name");
      continue;
    }

    /* A key already held is confirmed again and takes no room: a
     * client at its limit may repeat one (a revived session keeps the
     * previous connection's subscriptions, and its client subscribes
     * again) without losing the rest of the line. */
    if (metadata_sub_check(sptr, key)) {
      send_reply(sptr, RPL_METADATASUBOK, key);
      continue;
    }

    if (metadata_sub_count(sptr) >= max_subs) {
      send_fail(sptr, "METADATA", "TOO_MANY_SUBS", key,
                "Maximum number of subscriptions reached");
      break;
    }

    if (metadata_sub_add(sptr, key) == 0) {
      send_reply(sptr, RPL_METADATASUBOK, key);
    }
  }

  return 0;
}

/** Handle UNSUB subcommand.
 * METADATA UNSUB <key> [<key>...]
 */
static int metadata_cmd_unsub(struct Client *sptr, int parc, char *parv[])
{
  int i;

  if (parc < 4) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "UNSUB requires at least one key");
    return 0;
  }

  for (i = 3; i < parc; i++) {
    const char *key = parv[i];

    if (!is_valid_key(key)) {
      send_fail(sptr, "METADATA", "KEY_INVALID", key,
                "Invalid key name");
      continue;
    }

    /* draft/metadata-2: a key the client was not subscribed to MUST
     * appear in a RPL_METADATAUNSUBOK too, so the result of the delete
     * does not decide the reply. */
    metadata_sub_del(sptr, key);
    send_reply(sptr, RPL_METADATAUNSUBOK, key);
  }

  return 0;
}

/** Handle SUBS subcommand.
 * METADATA SUBS
 * Lists all current subscriptions.
 */
static int metadata_cmd_subs(struct Client *sptr, int parc, char *parv[])
{
  struct MetadataSub *sub;

  send_batch_start(sptr, "metadata-subs");

  sub = metadata_sub_list(sptr);
  while (sub) {
    send_reply(sptr, RPL_METADATASUBS, sub->key);
    sub = sub->next;
  }

  send_batch_end(sptr);

  return 0;
}

/** Send subscribed metadata for a target to client within a batch.
 * @param[in] sptr Client requesting sync.
 * @param[in] target Target name (nick or channel).
 * @param[in] target_client Client if user target.
 * @param[in] target_channel Channel if channel target.
 * @param[in] is_channel 1 if channel, 0 if user.
 * @return Number of metadata items sent.
 */
static int sync_target_metadata(struct Client *sptr, const char *target,
                                struct Client *target_client,
                                struct Channel *target_channel,
                                int is_channel)
{
  struct MetadataEntry *entry;
  struct MetadataSub *sub;
  int count = 0;

  /* Get metadata list for target */
  if (is_channel) {
    entry = metadata_list_channel(target_channel);
  } else {
    entry = metadata_list_client(target_client);
  }

  /* Send each metadata item if client is subscribed to that key and may
   * view it, with its own visibility (as LIST does) */
  while (entry) {
    /* Check if client is subscribed to this key */
    if (metadata_sub_check(sptr, entry->key)
        && (is_channel ? can_view_channel_metadata(sptr, target_channel, entry)
                       : can_view_metadata(sptr, target_client, entry))) {
      /* Send metadata notification */
      if (entry->value && *entry->value) {
        sendrawto_one(sptr, "@batch=%s :%s METADATA %s %s %s :%s",
                      cli_batch_id(sptr), cli_name(&me), target,
                      entry->key, get_visibility_str(entry), entry->value);
      } else {
        sendrawto_one(sptr, "@batch=%s :%s METADATA %s %s %s :",
                      cli_batch_id(sptr), cli_name(&me), target,
                      entry->key, get_visibility_str(entry));
      }
      count++;
    }
    entry = entry->next;
  }

  return count;
}

/** Handle SYNC subcommand.
 * METADATA SYNC <target>
 * Requests all subscribed metadata for target.
 * For channels, includes metadata for all users in the channel.
 */
static int metadata_cmd_sync(struct Client *sptr, int parc, char *parv[])
{
  const char *target;
  int is_channel = 0;
  struct Client *target_client = NULL;
  struct Channel *target_channel = NULL;
  struct Membership *member;
  int count = 0;
  int is_member;

  if (parc < 3) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "SYNC requires a target");
    return 0;
  }

  target = parv[1];

  if (!can_see_target(sptr, target, &is_channel, &target_client, &target_channel)) {
    send_fail(sptr, "METADATA", "INVALID_TARGET", target,
              "Invalid target");
    return 0;
  }

  /* Check if client has any subscriptions */
  if (metadata_sub_count(sptr) == 0) {
    /* No subscriptions - nothing to sync */
    return 0;
  }

  /* The reply is a metadata batch (its METADATA lines carry @batch=),
   * decided on the client's batch capability, never on whatever
   * cli_batch_id holds (an id left by an earlier unclosed batch would tag
   * the lines and never be closed).  m_metadata() admits only a client
   * that is metadata-aware, batch included (MetadataAware()), so this
   * holds unless the batch feature is turned off. */
  if (!feature_bool(FEAT_CAP_batch) || !CapActive(sptr, CAP_BATCH)) {
    send_reply(sptr, RPL_METADATASYNCLATER, target);
    return 0;
  }

  /* Start metadata batch */
  send_batch_start(sptr, "metadata");

  if (is_channel) {
    /* Sync channel metadata */
    count += sync_target_metadata(sptr, target, NULL, target_channel, 1);

    /* Sync metadata for the users in the channel NAMES would show the
     * requester (do_names()): a non-member is not told of an invisible
     * (+i) member, nobody of a zombie but itself, and a bouncer device's
     * (alias) membership is passed over -- it carries its primary's nick,
     * whose own membership says it once. */
    is_member = cli_user(sptr) && find_member_link(target_channel, sptr) != NULL;
    for (member = target_channel->members; member; member = member->next_member) {
      struct Client *member_client = member->user;
      if (IsMemberAlias(member))
        continue;
      if (member_client && IsUser(member_client)
          && (member_client == sptr
              || ((is_member || !IsInvisible(member_client)) && !IsZombie(member)))) {
        count += sync_target_metadata(sptr, cli_name(member_client),
                                       member_client, NULL, 0);
      }
    }
  } else {
    /* Sync user metadata */
    count += sync_target_metadata(sptr, target, target_client, NULL, 0);
  }

  /* End metadata batch */
  send_batch_end(sptr);

  return 0;
}

/** Check and update rate limiting for metadata commands.
 * Uses a token bucket style limiter: allows burst up to limit per second,
 * then rejects until the next second.
 * @param[in] sptr Client sending the command.
 * @return 1 if rate limited (reject), 0 if ok to proceed.
 */
static int check_metadata_rate_limit(struct Client *sptr)
{
  int rate_limit = feature_int(FEAT_METADATA_RATE_LIMIT);

  /* Rate limit of 0 disables limiting */
  if (rate_limit <= 0)
    return 0;

  /* Opers bypass rate limiting */
  if (IsOper(sptr))
    return 0;

  /* Reset counter if we're in a new second */
  if (cli_metadata_lastcmd(sptr) != CurrentTime) {
    cli_metadata_lastcmd(sptr) = CurrentTime;
    cli_metadata_cmdcnt(sptr) = 1;
    return 0;
  }

  /* Increment and check */
  cli_metadata_cmdcnt(sptr)++;
  if (cli_metadata_cmdcnt(sptr) > rate_limit) {
    return 1;  /* Rate limited */
  }

  return 0;
}

/** m_metadata - Handle METADATA command from local client.
 *
 * parv[0] = sender prefix
 * parv[1] = subcommand (GET, SET, LIST, CLEAR, SUB, UNSUB, SUBS, SYNC)
 * parv[2...] = subcommand arguments
 *
 * @param[in] cptr Client that sent us the message.
 * @param[in] sptr Original source of message.
 * @param[in] parc Number of arguments.
 * @param[in] parv Argument vector.
 */
int m_metadata(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  const char *subcmd;

  /* A connection on a server port (before it authenticates) has no User:
   * every channel test below would dereference it.  Turned away as NICK
   * and USER turn it away (m_nick(), m_user()). */
  if (IsServerPort(cptr) || !cli_user(sptr))
    return exit_client(cptr, cptr, &me, "Use a different port");

  /* A metadata-aware client (the cap and batch, MetadataAware()), or one
   * still registering with the metadata capability: negotiation is not
   * over, and batch is judged when it ends (MetadataAware()'s note).  Such
   * a client may SET, SUB and UNSUB -- their replies (761, 770, 771) are
   * not batches; GET, LIST, CLEAR, SUBS and SYNC answer with a batch,
   * which does not exist before batch is negotiated, so they get what a
   * client without the capability gets (421), as does everything once
   * registered without batch. */
  if (!MetadataAware(sptr)
      && (IsRegistered(sptr) || !MetadataCapActive(sptr) || parc < 3
          || EmptyString(parv[2])
          || (ircd_strcmp(parv[2], "SET") && ircd_strcmp(parv[2], "SUB")
              && ircd_strcmp(parv[2], "UNSUB")))) {
    return send_reply(sptr, ERR_UNKNOWNCOMMAND, "METADATA");
  }

  /* A line of the client's open metadata batch (evilnet.github.io/
   * metadata-batch): held, and applied when the batch closes
   * (metadata_batch_close()), or the batch fails with it.  Before the rate
   * limit: the batch is the unit, and its lines are applied below it.  A
   * line tagged with any other reference never gets here, before
   * registration or after: the parser drops it as a dead line
   * (metadata_dead_line(): "MUST ignore all past and future commands
   * tagged with that batch's reference"), charged by size. */
  if (cli_msg_batch_tag(sptr)[0] && metadata_batch_take(sptr, parc, parv))
    return 0;

  /* Check rate limiting */
  if (check_metadata_rate_limit(sptr)) {
    send_fail(sptr, "METADATA", "RATE_LIMITED", NULL,
              "Too many metadata commands, slow down");
    return 0;
  }

  /* draft/metadata-2 format: METADATA <target> <subcommand> [args...]
   * parv[1] = target, parv[2] = subcommand */
  if (parc < 3 || EmptyString(parv[2])) {
    send_fail(sptr, "METADATA", "INVALID_PARAMS", NULL,
              "Usage: METADATA <target> <subcommand>");
    return 0;
  }

  subcmd = parv[2];

  /* labeled-response: one labeled answer, whatever the subcommand sends
   * -- a typed metadata batch alone keeps the label on its BATCH + line;
   * a batch and a FAIL (GET with an invalid key), or several lines (SUB,
   * UNSUB with several keys), are one labeled batch; nothing is ACKed.
   * The count is made as the lines go out (labeled_batch_defer()). */
  labeled_batch_defer(sptr);

  if (ircd_strcmp(subcmd, "GET") == 0) {
    return metadata_cmd_get(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "SET") == 0) {
    return metadata_cmd_set(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "LIST") == 0) {
    return metadata_cmd_list(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "CLEAR") == 0) {
    return metadata_cmd_clear(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "SUB") == 0) {
    return metadata_cmd_sub(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "UNSUB") == 0) {
    return metadata_cmd_unsub(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "SUBS") == 0) {
    return metadata_cmd_subs(sptr, parc, parv);
  } else if (ircd_strcmp(subcmd, "SYNC") == 0) {
    return metadata_cmd_sync(sptr, parc, parv);
  } else {
    send_fail(sptr, "METADATA", "SUBCOMMAND_INVALID", subcmd,
              "Unknown subcommand");
    return 0;
  }
}

/* ---------------------------------------------------------------------- */
/* Client metadata batches (evilnet.github.io/metadata-batch)              */
/* ---------------------------------------------------------------------- */
/*
 * docs/specs/metadata-batch.md.  BATCH +<ref> evilnet.github.io/metadata-batch
 * <target> opens one (m_batch()) on the client itself -- "*", or its own
 * nick once it has one; anything else is refused at the opening.  The
 * METADATA lines tagged @batch=<ref> are held here, copies of their
 * parameters, and nothing of them is done.  A batch holds the client's own
 * metadata only and one kind of command, fixed by its first member: SETs,
 * or subscriptions (SUB and UNSUB); a member naming anything but the
 * client, or of the other kind, fails it (md_batch_classify()).  BATCH
 * -<ref> applies them in the order sent, each through the subcommand
 * function an untagged line reaches (metadata_cmd_set, metadata_cmd_sub,
 * metadata_cmd_unsub), so each is answered and has the effect it would
 * have alone at that point -- the notifications included -- and their
 * replies go out in one batch of the kind, -set or -sub
 * (metadata_batch_close()).  The server sends no batch of the client's
 * type.
 */

/** One held line: a copy of a METADATA line's parameters, as m_metadata()
 * received them. */
struct MdBatchLine {
  struct MdBatchLine *next;
  enum md_batch_line kind;    /**< MD_BL_SET, MD_BL_SUB or MD_BL_UNSUB */
  int parc;                   /**< As m_metadata() received it */
  char **parv;                /**< parv[0] "", parv[1..parc-1] copies, parv[parc] NULL */
};

struct MdBatch {
  char ref[sizeof(((struct Connection *)0)->con_ml_batch_id)]; /**< Its reference */
  char *target;               /**< Its target as the client gave it: the client itself, "*" or its nick then */
  enum md_batch_line kind;    /**< The kind its first member fixed (MD_BL_SET; MD_BL_SUB or MD_BL_UNSUB: subscriptions); MD_BL_INVALID while it holds none */
  char label[sizeof(((struct Connection *)0)->con_label)]; /**< The label of its BATCH + line, "" none */
  struct MdBatchLine *lines;  /**< The held lines, in the order sent */
  struct MdBatchLine **tail;  /**< Where the next line goes */
  int line_count;             /**< Lines held */
  size_t bytes;               /**< Their size, md_batch_line_bytes() summed */
  int cost;                   /**< Its price for the client-batch meter: each member's price alone (con_line_cost) summed, as metadata_batch_take() is given it -- the member that fails the batch included; judged and charged at the close */
  int dead_cost;              /**< Its members' dead price (batch_meter_dead_price() of each con_line_bytes) summed: what a batch that is not run is charged */
  time_t start;               /**< When it opened */
  int max_lines;              /**< METADATA_BATCH_MAX_LINES when it opened: the batch keeps the limits it was opened under */
  int max_bytes;              /**< METADATA_BATCH_MAX_BYTES when it opened */
  int prereg;                 /**< Taken before registration (mr_batch()): it holds SUB and UNSUB only, a SET fails it */
};

/** @a t names @a sptr itself: "*", or its nick now (ircd_strcmp, as
 * m_metadata.c's lookups compare; both resolve to the client).  A metadata
 * batch's opening must name the client itself. */
static int md_target_is_self(struct Client *sptr, const char *t)
{
  return (t[0] == '*' && !t[1])
         || (cli_name(sptr)[0] && 0 == ircd_strcmp(t, cli_name(sptr)));
}

/** A member's target @a t names the client of batch @a b: "*", its nick
 * now (md_target_is_self()), or the spelling the batch was opened on --
 * also once the client has changed nick since, so a rename landing in the
 * middle of a pipelined batch does not fail it.  The member is held as
 * "*" either way (metadata_batch_take()).  Anything else -- another
 * client, a channel, a former nick the batch was not opened on -- is not. */
static int md_batch_member_is_self(struct Client *sptr,
                                   const struct MdBatch *b, const char *t)
{
  return md_target_is_self(sptr, t) || 0 == ircd_strcmp(b->target, t);
}

static void md_batch_free(struct MdBatch *b)
{
  struct MdBatchLine *l, *next;

  if (!b)
    return;
  for (l = b->lines; l; l = next) {
    next = l->next;
    MyFree(l);              /* the line, its parv and its strings: one block */
  }
  MyFree(b->target);
  MyFree(b);
}

/*
 * A metadata batch that ends without being run -- failed part-way (a
 * member, or a line that is not part of it: parse_client()), timed
 * out, still open at CAP END, replaced by an opening of either kind,
 * dropped with its capability, refused by the meter at its close,
 * discarded at a hold or a revive -- ends in md_batch_stop(), the one
 * place it is charged: everything read for it, by SIZE, through
 * batch_meter_dead() -- the connection's metadata meter clock, and its
 * clock for thrown-away input, which absorbs one window's worth -- and the
 * share of its ordinary price that clock did not absorb on the ordinary
 * fake-lag clock (ml_batch_charge_dead(), m_batch.c, the model).  The
 * lines the client still sends behind it are dead lines
 * (metadata_dead_line()), which the parser drops and charges the same way.
 */

/** The lag factor a metadata batch's member is priced with: the class's,
 * as the fake-lag charge resolves it (120 when unset), and before
 * registration the default 120 (no class is in force yet). */
static int md_batch_lag_factor(struct Client *cptr)
{
  int lagfactor;

  if (!MyConnect(cptr) || !IsUser(cptr))
    return 120;
  lagfactor = get_lag_factor(cptr);
  return lagfactor < 0 ? 120 : lagfactor;
}

/** Charge what was read for @a b, which ends without being run, exactly
 * once: its dead price through batch_meter_dead(), and the share of its
 * ordinary price the waste clock did not absorb -- cost x unabsorbed /
 * dead, rounded up -- on the ordinary fake-lag clock, through the ordinary
 * charge of a METADATA line, for a registered client (before registration
 * the dead price alone, as for a dead line there).  The meter off: all of
 * it on the ordinary clock.  Both figures are then zeroed: a second call
 * charges nothing. */
static void md_batch_charge_dead(struct Client *cptr, struct MdBatch *b)
{
  int dead = b->dead_cost;
  int cost = b->cost;
  int unabsorbed;

  b->dead_cost = 0;
  b->cost = 0;
  unabsorbed = batch_meter_dead(&cli_batch_meter(cptr), BATCH_METER_METADATA,
                                dead, batch_meter_window(BATCH_METER_METADATA),
                                batch_meter_clamp_for(cptr,
                                                      BATCH_METER_METADATA),
                                CurrentTime);
  /* Before registration nothing goes on the ordinary clock: no line is
   * fake-lagged there, and a dead line puts nothing on it either
   * (parse_client()). */
  if (unabsorbed > 0 && dead > 0 && cost > 0 && IsUser(cptr))
    cli_since(cptr) += fakelag_charge_client(cptr, MSG_METADATA,
        (int)(((long long)cost * unabsorbed + dead - 1) / dead));
}

/** Stop @a cptr's open metadata batch, if any: detached first (nothing
 * below can reach it), its FAIL BATCH @a code [@a context] :@a text sent
 * when @a code and there is a socket -- under the label of the batch's
 * BATCH + line, or none, never under the label of the line being handled
 * (a member, a BATCH + replacing it, a CAP line, none at all: the
 * timeout), which is put back after, still to be answered by its own reply
 * or ACK; what was read for it charged (md_batch_charge_dead()); its tail
 * begun when @a tail and there is a socket; its reference left as the dead
 * one (con_dead_batch_id) for a PRIVMSG or NOTICE tagged with it; freed,
 * nothing of it applied. */
static void md_batch_stop(struct Client *cptr, const char *context,
                          const char *code, const char *text, int tail)
{
  struct Connection *con;
  struct MdBatch *b;

  if (!cptr || !MyConnect(cptr) || !(b = cli_md_batch(cptr)))
    return;
  con = cli_connect(cptr);
  con_md_batch(con) = NULL;

  if (code && cli_fd(cptr) >= 0) {
    char saved[sizeof(((struct Connection *)0)->con_label)];
    unsigned char responded = cli_label_responded(cptr);

    memcpy(saved, cli_label(cptr), sizeof(saved));
    ircd_strncpy(cli_label(cptr), b->label, sizeof(saved));
    cli_label_responded(cptr) = 0;
    send_fail(cptr, "BATCH", code, context,
              text ? text : "Metadata batch ended");
    memcpy(cli_label(cptr), saved, sizeof(saved));
    cli_label_responded(cptr) = responded;
  }

  md_batch_charge_dead(cptr, b);
  if (tail && cli_fd(cptr) >= 0)
    batch_tail_start(con, BATCH_METER_METADATA);
  con_dead_batch_set(con, b->ref);
  md_batch_free(b);
}

void md_batch_stopped(struct Client *cptr, const char *context,
                      const char *code, const char *text)
{
  md_batch_stop(cptr, context, code, text, 1);
}

void metadata_batch_fail(struct Client *sptr, const char *ref,
                         const char *code, const char *context,
                         const char *description)
{
  if (!sptr || !MyConnect(sptr) || EmptyString(code))
    return;

  if (!ref) {
    /* The open batch fails (the specification, "Errors"). */
    md_batch_stopped(sptr, context, code, description);
    return;
  }
  /* An opening refused: nothing is held, and the FAIL answers the BATCH +
   * line being handled, under its own label.  "MUST ignore all past and
   * future commands tagged with that batch's reference": its METADATA
   * lines and its BATCH - are dead lines (metadata_dead_line()), its tail
   * keeps them so should the capability be dropped meanwhile, and a
   * PRIVMSG or NOTICE tagged with it is dropped (con_dead_batch_id). */
  send_fail(sptr, "BATCH", code, context, description);
  if (cli_fd(sptr) >= 0)
    batch_tail_start(cli_connect(sptr), BATCH_METER_METADATA);
  con_dead_batch_set(cli_connect(sptr), ref);
}

int metadata_dead_line(struct Client *cptr, const char *cmd,
                       const char *params)
{
  const char *open;

  if (!cptr || !cmd || !MyConnect(cptr))
    return 0;
  if (!MetadataBatchInUse(cptr) && !metadata_tail_live(cptr))
    return 0;
  open = metadata_batch_ref(cptr);

  /* (a) A METADATA line tagged with a reference that is not the open
   * metadata batch's. */
  if (0 == strcmp(cmd, MSG_METADATA)) {
    const char *tag = cli_msg_batch_tag(cptr);

    return tag[0] && (!open[0] || 0 != strcmp(tag, open));
  }

  /* (b) A BATCH - that names neither open batch -- the metadata batch's
   * while its tail is live, or while multiline's rule does not hold for
   * the client (no draft/multiline in use, no multiline tail): a dead
   * BATCH - is the tail's kind's, multiline's when there is no tail. */
  if (0 == strcmp(cmd, MSG_BATCH_CMD) && params) {
    const char *ref, *ml;
    size_t len;
    int trailing = 0;

    if (!metadata_tail_live(cptr)
        && (MultilineInUse(cptr) || multiline_tail_live(cptr)))
      return 0;
    while (*params == ' ')
      params++;
    if (*params == ':') {          /* "BATCH :-ref": the trailing form */
      params++;
      trailing = 1;
    }
    if (*params != '-')
      return 0;
    ref = params + 1;
    len = trailing ? strlen(ref) : strcspn(ref, " ");
    if (open[0] && strlen(open) == len && 0 == strncmp(ref, open, len))
      return 0;                    /* the open batch's own end */
    ml = cli_ml_batch_id(cptr);
    if (ml[0] && strlen(ml) == len && 0 == strncmp(ref, ml, len))
      return 0;                    /* the open multiline batch's */
    return 1;
  }
  return 0;
}

int metadata_batch_open(struct Client *sptr, const char *ref,
                        const char *target, int prereg)
{
  struct Connection *con;
  struct MdBatch *b;

  if (!sptr || !MyConnect(sptr) || EmptyString(ref) || EmptyString(target))
    return 0;
  con = cli_connect(sptr);
  /* A client that opens another while one is open: the open one is
   * replaced -- it fails, nothing of it applied (md_batch_stopped()). */
  metadata_batch_replaced(sptr);

  /* The meter never refuses an opening: it judges the batch once, at its
   * close (metadata_batch_close()).  The target must be the client itself
   * ("*" or its own nick): a batch holds the client's own metadata only,
   * so a channel or anyone else is refused, the opening's lines dead. */
  if (!md_target_is_self(sptr, target)) {
    metadata_batch_fail(sptr, ref, "METADATA_BATCH_INVALID", NULL,
                        "A metadata batch targets the client itself only");
    return 0;
  }

  b = (struct MdBatch *)MyCalloc(1, sizeof(*b));
  ircd_strncpy(b->ref, ref, sizeof(b->ref));
  DupString(b->target, target);
  b->kind = MD_BL_INVALID;    /* fixed by its first member */
  b->tail = &b->lines;
  b->start = CurrentTime;
  /* The limits in effect now hold for the whole batch: a change of
   * METADATA_BATCH_MAX_LINES / MAX_BYTES while it is open (a CAP NEW
   * announces the new value) applies from the next batch. */
  b->max_lines = feature_int(FEAT_METADATA_BATCH_MAX_LINES);
  b->max_bytes = feature_int(FEAT_METADATA_BATCH_MAX_BYTES);
  /* Before registration (mr_batch()): subscriptions only -- a SET is a
   * line the batch may not hold (metadata_batch_take()). */
  b->prereg = prereg ? 1 : 0;
  /* labeled-response: the label is the batch's answer's, the labeled
   * response made when the batch closes (metadata_batch_close()); this
   * line answers nothing now, not even by ACK (multiline's con_ml_label,
   * the model). */
  if (cli_label(sptr)[0]) {
    ircd_strncpy(b->label, cli_label(sptr), sizeof(b->label));
    cli_label_responded(sptr) = 1;
  }
  cli_md_batch(sptr) = b;
  /* A new batch, whatever its reference: parse_client() tells it from the
   * one a BATCH line's handler found open by this count. */
  con_batch_opened(con)++;
  /* A fresh open clears the dead reference of an earlier failure, as a
   * multiline open does, and ends a tail (the replacement above may have
   * begun one): this opening is the client's next step. */
  con_dead_batch_clear(con);
  con_batch_tail(con) = 0;
  return 1;
}

int metadata_batch_take(struct Client *sptr, int parc, char *parv[])
{
  struct MdBatch *b;
  struct MdBatchLine *l;
  enum md_batch_line kind;
  size_t need, bytes;
  char *p;
  int i, limit;

  if (!sptr || !MyConnect(sptr) || !(b = cli_md_batch(sptr)))
    return 0;
  if (strcmp(cli_msg_batch_tag(sptr), b->ref) != 0)
    return 0;

  /* The meter's figures, for every member given, before any check below
   * (the member that fails the batch is counted too): its price alone as
   * the parser computed it (con_line_cost: at the default fake lag before
   * registration), and its dead price.  The batch is judged and charged on
   * b->cost at its close. */
  b->cost += cli_line_cost(sptr);
  b->dead_cost += batch_meter_dead_price(md_batch_lag_factor(sptr),
                                         cli_line_bytes(sptr));

  /* The specification: "Clients MUST NOT send tags other than batch" on
   * the lines of a batch.  Such a member -- a label, a client-only +tag,
   * any other tag, draft/multiline-concat too (which the parser's flag
   * leaves out for multiline's sake) -- fails the batch at that member
   * (enforced, owner 2026-12-03).  Its own label, if it carried one, is
   * not answered here: the FAIL is the batch's answer, and the member's
   * label gets the parser's ACK. */
  if (cli_line_other_tags(sptr) || cli_line_concat_tag(sptr)) {
    char desc[160];

    ircd_snprintf(0, desc, sizeof(desc),
                  "A line of batch %s carried a tag other than batch",
                  b->ref);
    md_batch_stopped(sptr, NULL, "METADATA_BATCH_INVALID", desc);
    return 1;
  }

  /* No member is longer than one can be: the one tag a member may carry,
   * "@batch=<reference> ", in front of the longest body the parser accepts
   * (BATCH_METER_MD_MEMBER_LINE, without the line ending, as
   * con_line_bytes counts).  The tag rule above checks keys only, so
   * without this a member repeating "batch" could carry kilobytes of tags
   * past the room the receive queue keeps for one batch (s_bsd.c,
   * batch_room(): max-lines such members).  It fails the batch at that
   * member, METADATA_BATCH_INVALID (max-bytes does not count tags, so
   * METADATA_BATCH_MAX_BYTES is not the code), no context parameter,
   * under the batch's label.  There is no other limit on a batch's size
   * as sent. */
  if (cli_line_bytes(sptr) > BATCH_METER_MD_MEMBER_LINE) {
    char desc[160];

    ircd_snprintf(0, desc, sizeof(desc),
                  "A line of batch %s is longer than a batch line can be",
                  b->ref);
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_INVALID", NULL, desc);
    return 1;
  }

  /* From here the line is the batch's: held, or the batch fails with it
   * (the specification, "Errors"), and it is never run as an ordinary
   * command -- no member runs before the close, so a batch that fails
   * here has applied nothing.  A member must name the client itself ("*",
   * its nick now, or the spelling the batch was opened on:
   * md_batch_member_is_self()) and be of the kind the batch's first
   * member fixed (SETs, or SUB and UNSUB); a batch taken before
   * registration holds SUB and UNSUB only: a SET in it fails it
   * METADATA_BATCH_INVALID, as any line the batch may not hold. */
  kind = md_batch_classify(parc, parv,
                           parc >= 2 && parv[1]
                           && md_batch_member_is_self(sptr, b, parv[1]),
                           b->kind, b->prereg);
  if (kind == MD_BL_BAD_TARGET) {
    char ctx[BUFSIZE];

    ircd_snprintf(0, ctx, sizeof(ctx), "%s %s", b->target, parv[1]);
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_INVALID_TARGET", ctx,
                        "Invalid metadata batch target");
    return 1;
  }
  if (kind == MD_BL_OTHER_KIND) {
    char desc[160];

    ircd_snprintf(0, desc, sizeof(desc),
                  "Batch %s holds %s only: a metadata batch holds one kind "
                  "of command", b->ref,
                  b->kind == MD_BL_SET ? "SET lines" : "SUB and UNSUB lines");
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_INVALID", NULL, desc);
    return 1;
  }
  if (kind != MD_BL_SET && kind != MD_BL_SUB && kind != MD_BL_UNSUB) {
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_INVALID", NULL,
                        "Invalid metadata batch");
    return 1;
  }

  /* The limits, before anything of the line is copied: a batch never
   * holds more than max-lines lines or max-bytes bytes -- those in effect
   * when it was opened (metadata_batch_open()). */
  limit = b->max_lines;
  if (b->line_count >= limit) {
    char ctx[16];

    ircd_snprintf(0, ctx, sizeof(ctx), "%d", limit);
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_MAX_LINES", ctx,
                        "Metadata batch max-lines exceeded");
    return 1;
  }
  bytes = md_batch_line_bytes(parc, parv);
  limit = b->max_bytes;
  if (limit < 0 || b->bytes + bytes > (size_t)limit) {
    char ctx[16];

    ircd_snprintf(0, ctx, sizeof(ctx), "%d", limit);
    metadata_batch_fail(sptr, NULL, "METADATA_BATCH_MAX_BYTES", ctx,
                        "Metadata batch max-bytes exceeded");
    return 1;
  }

  /* The parameters point into the read buffer: copy them, the parv array
   * and the strings in one block after the line.  Every line is held with
   * "*" as its target, whether it was written "*", with the client's nick
   * or with the nick the batch was opened on (md_batch_member_is_self()):
   * it names the connection, so a nick change before the close cannot
   * turn the replay onto whoever holds the old nickname then --
   * metadata_cmd_set() resolves "*" to the sender.  SUB and UNSUB never
   * read the target. */
  need = sizeof(*l) + (size_t)(parc + 1) * sizeof(char *) + 1;
  for (i = 1; i < parc; i++) {
    const char *v = i == 1 ? "*" : parv[i];

    need += (v ? strlen(v) : 0) + 1;
  }
  l = (struct MdBatchLine *)MyMalloc(need);
  l->next = NULL;
  l->kind = kind;
  l->parc = parc;
  l->parv = (char **)(l + 1);
  p = (char *)(l->parv + parc + 1);
  *p = '\0';
  l->parv[0] = p++;
  for (i = 1; i < parc; i++) {
    const char *v = i == 1 ? "*" : parv[i];
    size_t n = v ? strlen(v) : 0;

    memcpy(p, v ? v : "", n);
    p[n] = '\0';
    l->parv[i] = p;
    p += n + 1;
  }
  l->parv[parc] = NULL;

  *b->tail = l;
  b->tail = &l->next;
  b->line_count++;
  b->bytes += bytes;
  if (b->kind == MD_BL_INVALID)
    b->kind = kind;           /* the first member fixes the batch's kind */
  /* Held: it answers nothing now (its replies go in the batch of its kind
   * at the close).  It carries no label (one would have failed the batch
   * above), so there is none to answer. */
  return 1;
}

const char *metadata_batch_ref(struct Client *cptr)
{
  struct MdBatch *b;

  if (!cptr || !MyConnect(cptr) || !(b = cli_md_batch(cptr)))
    return "";
  return b->ref;
}

int metadata_batch_check_timeout(struct Client *cptr)
{
  struct MdBatch *b;

  if (!cptr || !MyConnect(cptr) || !(b = cli_md_batch(cptr)))
    return 0;
  /* The period and the reply of a client multiline batch
   * (check_client_batch_timeout()): client_batch_timeout(), never "no
   * timeout" -- a setting below 1 acts as 1. */
  if (CurrentTime - b->start < client_batch_timeout())
    return 0;
  md_batch_stopped(cptr, b->ref, "TIMEOUT", "Batch timed out");
  return 1;
}

/** The one parameter of the batch holding a metadata batch's replies:
 * the client's nickname now -- as the replies inside name the client
 * (%C): its nick once NICK has set it, registered or not, "*" before (and
 * while a NICK is deferred against a held session, which sets no name).
 * Every line of the batch is held as "*" (metadata_batch_take()). */
static const char *md_batch_reply_target(struct Client *sptr)
{
  return cli_name(sptr)[0] ? cli_name(sptr) : "*";
}

/** The replay of metadata_batch_close(): the held lines -- all of one
 * kind, SETs or SUBs and UNSUBs (metadata_batch_take()) -- each as if
 * sent alone, now, in the order sent, their replies in one batch of the
 * kind (METADATA_BATCH_SET_TYPE / METADATA_BATCH_SUB_TYPE, with the
 * client as its parameter: md_batch_reply_target()).  No line: no batch,
 * nothing sent.  A line that fails does not stop the next.
 * @param[in] outer The frame enclosing the batch: the labeled response's
 *   (labeled_batch_defer()) for a labeled metadata batch, else 0; where
 *   cli_labeled_batch points while the batch is not open.
 * @return CPTR_KILLED when a line exited @a sptr (nothing of it is touched
 *   after: the batch is left as it is, and the connection goes with the
 *   client), else 0. */
static int md_batch_replay(struct Client *sptr, struct MdBatch *b,
                           unsigned char outer)
{
  struct MdBatchLine *l;
  char type[sizeof(METADATA_BATCH_SET_TYPE) + 1 + NICKLEN + 1];
  int sets = b->kind == MD_BL_SET;
  int rc = 0;

  if (!b->lines)
    return 0;

  ircd_snprintf(0, type, sizeof(type), "%s %s",
                sets ? METADATA_BATCH_SET_TYPE : METADATA_BATCH_SUB_TYPE,
                md_batch_reply_target(sptr));
  /* On the enclosing frame first.  So if this batch opens nothing (the
   * nesting limit) its lines' numerics and standard replies still land
   * together -- in the labeled response, the innermost frame then, or
   * untagged. */
  cli_labeled_batch(sptr) = outer;
  if (send_batch_start(sptr, type))
    /* The batch is the replies': the standard replies (send_fail()) join
     * it as the numerics do (cli_labeled_batch's second use,
     * include/client.h). */
    cli_labeled_batch(sptr) = con_batch_depth(cli_connect(sptr));
  /* The -set batch holds the SETs' replies and nothing else.  A line a
   * SET causes that is not a reply -- the MODE of a key kept in step with
   * a user mode (metadata_account_write() -> umode_sync_apply_butone() ->
   * send_umode() -> sendcmdto_one()) -- is a command line, and command
   * lines take the enclosing frame while the -set batch is open
   * (cmd_line_steered(), send.c): for a labeled batch the labeled
   * response, where the labeled-response machinery puts every line that
   * answers a labeled command; for an unlabeled one no batch tag, as for
   * the SET alone without a label. */
  if (sets) {
    cli_md_cmd_steer(sptr) = 1;
    cli_md_cmd_frame(sptr) = outer;
  }

  for (l = b->lines; l; l = l->next) {
    switch (l->kind) {
    case MD_BL_SET:
      rc = metadata_cmd_set(sptr, l->parc, l->parv);
      break;
    case MD_BL_SUB:
      rc = metadata_cmd_sub(sptr, l->parc, l->parv);
      break;
    case MD_BL_UNSUB:
      rc = metadata_cmd_unsub(sptr, l->parc, l->parv);
      break;
    default:
      continue;
    }
    if (rc == CPTR_KILLED)
      return CPTR_KILLED;   /* sptr is gone: touch nothing of it */
    if (IsDead(sptr))
      break;                /* exiting: nothing more to apply or tell */
  }
  /* The replay is over, its lines exiting or not: nothing after it is
   * steered (batch_end_line() would clear it at the end of the line). */
  cli_md_cmd_steer(sptr) = 0;
  cli_md_cmd_frame(sptr) = 0;
  /* Paired with the start whatever it returned (send_batch_start(): a
   * batch that opened nothing ends nothing on the wire); then back on the
   * enclosing frame. */
  send_batch_end(sptr);
  cli_labeled_batch(sptr) = outer;
  return 0;
}

/** The metadata batch meter (batch_meter.h) on @a sptr's open batch @a b,
 * at its close, before it is detached and before any member runs: its
 * whole price (b->cost: each member what it costs alone), judged against
 * the larger of the account's metadata debt (cli_account, or before
 * registration the SASL account: batch_meter_account()) and the
 * connection's.  A batch that does not fit within
 * METADATA_BATCH_METER_WINDOW is refused whole: none of its members runs.
 * It is charged by SIZE like any batch that is not run (owner,
 * 2026-12-03), and that charge is made FIRST: the wait is then computed
 * again, so the seconds the FAIL names include it and the same batch sent
 * that many seconds later fits.  The FAIL BATCH METADATA_BATCH_COOLDOWN
 * <seconds> goes under the BATCH + label (md_batch_stop(), no tail); the
 * closing line's own label is the parser's to answer (ACK).  An admitted batch is
 * charged its price, to the connection's clock and the account's.
 * @return 0 admitted (still open), else the seconds named in the refusal
 *   (the batch stopped and freed). */
static int md_batch_admit(struct Client *sptr, struct MdBatch *b)
{
  int cost = b->cost;
  int window = batch_meter_window(BATCH_METER_METADATA);
  int clamp = batch_meter_clamp_for(sptr, BATCH_METER_METADATA);
  int wait = batch_meter_wait(&cli_batch_meter(sptr),
                              batch_meter_account(sptr),
                              BATCH_METER_METADATA, cost, window, clamp,
                              CurrentTime);

  if (wait > 0) {
    char secs[16];

    md_batch_charge_dead(sptr, b);
    wait = batch_meter_wait(&cli_batch_meter(sptr),
                            batch_meter_account(sptr),
                            BATCH_METER_METADATA, cost, window, clamp,
                            CurrentTime);
    if (wait < 1)
      wait = 1;
    ircd_snprintf(0, secs, sizeof(secs), "%d", wait);
    /* No tail: the batch's BATCH - has been read, no line of it can still
     * arrive. */
    md_batch_stop(sptr, secs, "METADATA_BATCH_COOLDOWN",
                  "Metadata batch refused by the rate meter; retry after "
                  "the listed seconds", 0);
    return wait;
  }
  batch_meter_charge(&cli_batch_meter(sptr), batch_meter_account(sptr),
                     BATCH_METER_METADATA, cost, window, clamp, CurrentTime);
  return 0;
}

int metadata_batch_close(struct Client *sptr)
{
  struct Connection *con;
  struct MdBatch *b;
  unsigned char outer;
  char own_label[sizeof(((struct Connection *)0)->con_label)];
  unsigned char own_responded;
  int rc = 0;

  if (!sptr || !MyConnect(sptr) || !(b = cli_md_batch(sptr)))
    return 0;
  con = cli_connect(sptr);

  /* The meter first, before the batch is detached and before any member
   * runs (md_batch_admit()): a batch it refuses is stopped there. */
  if (md_batch_admit(sptr, b))
    return 0;

  /* Detached before anything is applied: nothing a line does can reach
   * the batch, free it or add to it. */
  con_md_batch(con) = NULL;
  /* Ended: a PRIVMSG or NOTICE tagged with its reference is dropped
   * (con_dead_batch_id); its METADATA lines are dead lines
   * (metadata_dead_line()). */
  con_dead_batch_set(con, b->ref);

  /* The batch counts as one command against METADATA_RATE_LIMIT (its
   * lines are replayed below that limit, never refused by it).  No flat
   * charge: the meter above is the batch's price.  An empty batch costs
   * nothing and is admitted (it is processed, and answered with nothing
   * unless labeled). */
  (void)check_metadata_rate_limit(sptr);

  /* The answer is the batch's: the labeled response to its BATCH + line
   * when that line was labeled (the specification, "Labeled response").
   * This BATCH - line's own label is kept aside and put back after: it is
   * answered by the parser's ACK (no path swallows a label; owner,
   * 2026-12-03).  The server's labeled-response machinery makes the
   * batch's answer, as for any labeled command whose answer cannot be
   * counted before it is sent (labeled_batch_defer(), as m_metadata()
   * opens for a labeled METADATA line): the -set or -sub batch nested in
   * a labeled-response batch when there are two messages or more (a
   * mode-synced key's MODE beside the -set batch), the label on the
   * batch's BATCH + when it is the only one, an ACK when nothing is
   * sent.  No label: the batch goes out at the top level. */
  memcpy(own_label, cli_label(sptr), sizeof(own_label));
  own_responded = cli_label_responded(sptr);
  ircd_strncpy(cli_label(sptr), b->label, sizeof(con->con_label));
  cli_label_responded(sptr) = 0;
  if (cli_label(sptr)[0])
    labeled_batch_defer(sptr);
  outer = cli_labeled_batch(sptr);

  /* One replay, below the rate limit (m_metadata(): the batch is the
   * unit): its lines -- one kind, SETs or subscriptions -- in the order
   * sent, their replies in the one batch of the kind (exactly one per
   * SET; for SUB and UNSUB what each line alone is answered,
   * metadata_cmd_sub() / metadata_cmd_unsub()). */
  rc = md_batch_replay(sptr, b, outer);

  if (rc != CPTR_KILLED) {
    /* Synchronization after subscribing (the specification's section of
     * that name): draft/metadata-2 leaves it optional and nothing is sent
     * after a 770 today.  When draft/metadata-3's mandatory one is
     * implemented, it goes here -- once for the whole batch, covering
     * every key the batch newly subscribed, after its -sub batch, sent as
     * that capability sends the synchronization of a SUB (so, for a
     * labeled batch, inside the labeled response) -- never in the
     * per-line replay above.  Then the labeled response ends
     * (batch_hold_resolve(): the wrapper, the label on a lone batch, or
     * the ACK); an exiting client (IsDead) still has it ended, a killed
     * one is touched no more. */
    if (outer)
      labeled_batch_end(sptr);
    /* A label the machinery could not take (no frame opened) is answered
     * as parse_client() answers a line that sent nothing. */
    send_labeled_ack(sptr);
    /* This BATCH - line's own label, back: the parser answers it. */
    memcpy(cli_label(sptr), own_label, sizeof(own_label));
    cli_label_responded(sptr) = own_responded;
  }
  md_batch_free(b);
  return rc == CPTR_KILLED ? CPTR_KILLED : 0;
}

void metadata_batch_discard(struct Client *cptr)
{
  if (!cptr || !MyConnect(cptr))
    return;
  /* Where there is no socket to tell (a hold, a ghost's revive): nothing
   * sent, nothing applied, charged by size (the Connection lives on) and
   * no tail begun -- the socket that comes next on that Connection sends
   * none of the old batch's lines (multiline_discard_batch(), the
   * model). */
  md_batch_stop(cptr, NULL, NULL, NULL, 0);
  /* No dead reference is kept for the next socket either, nor a tail the
   * old socket left live (either kind's) -- cleared even when no metadata
   * batch is open: the hold and the revive rely on it. */
  con_dead_batch_clear(cli_connect(cptr));
  con_batch_tail(cli_connect(cptr)) = 0;
  con_batch_tail_lines(cli_connect(cptr)) = 0;
  con_batch_tail_at(cli_connect(cptr)) = 0;
}

void metadata_batch_replaced(struct Client *cptr)
{
  char desc[160];

  if (!cptr || !MyConnect(cptr) || !cli_md_batch(cptr))
    return;
  ircd_snprintf(0, desc, sizeof(desc),
                "Batch %s was replaced by a new BATCH +",
                cli_md_batch(cptr)->ref);
  md_batch_stopped(cptr, NULL, "METADATA_BATCH_INVALID", desc);
}

void metadata_cap_dropped(struct Client *cptr, int labels_stay)
{
  char desc[200];

  if (!cptr || !MyConnect(cptr) || !cli_md_batch(cptr))
    return;
  if (!labels_stay)
    cli_md_batch(cptr)->label[0] = '\0';
  ircd_snprintf(0, desc, sizeof(desc),
                "Batch %s ended: evilnet.github.io/metadata-batch is no "
                "longer in use", cli_md_batch(cptr)->ref);
  md_batch_stopped(cptr, NULL, "METADATA_BATCH_INVALID", desc);
}

void metadata_batch_state_move(struct Client *to, struct Client *from)
{
  struct Connection *tcon;
  struct Connection *fcon;

  /* Both ours (bouncer invariant #13): another server's client's
   * Connection is its link's, shared by every client behind it. */
  if (!to || !from || to == from || !MyConnect(to) || !MyConnect(from))
    return;
  tcon = cli_connect(to);
  fcon = cli_connect(from);
  if (!tcon || !fcon || tcon == fcon)
    return;
  /* The dead reference (con_dead_batch_id), through the slot's one
   * writer. */
  con_dead_batch_set(tcon, con_dead_batch_id(fcon));
  /* The opens count is ONE count for multiline and metadata openings
   * (batch_open_rate_limited(), m_batch.c): per device, so multiline's
   * BATCH_RATE_LIMIT window is the reviving connection's too.  The meter's
   * clocks do not move: the account's debt is the account's, wherever it
   * connects (batch_meter.h). */
  con_batch_minute(tcon) = con_batch_minute(fcon);
  con_batch_count(tcon) = con_batch_count(fcon);
  /* The tail likewise: the device's (a refused opening or a stopped batch
   * of the reviving connection's, its lines still on their way). */
  con_batch_tail(tcon) = con_batch_tail(fcon);
  con_batch_tail_lines(tcon) = con_batch_tail_lines(fcon);
  con_batch_tail_at(tcon) = con_batch_tail_at(fcon);
}

void metadata_batch_free_connection(struct Connection *con)
{
  struct MdBatch *b;

  if (!con || !(b = con_md_batch(con)))
    return;
  con_md_batch(con) = NULL;
  md_batch_free(b);
}

/** ms_metadata - Handle METADATA command from server.
 *
 * Used for propagating metadata changes across the network.
 *
 * parv[0] = sender prefix
 * parv[1] = target
 * parv[2] = key
 * parv[3] = visibility ("*" or "P") (optional for backwards compat)
 * parv[4] = value (optional)
 *
 * For backwards compatibility, if parv[3] is present but not a visibility
 * token, treat it as the value.
 *
 * @param[in] cptr Client that sent us the message.
 * @param[in] sptr Original source of message.
 * @param[in] parc Number of arguments.
 * @param[in] parv Argument vector.
 */
/** MD !sessid: an unauthenticated local client's ephemeral key, addressed
 * by session id since there is no account to address it by (W4 wire
 * table). A session id can legitimately or transiently name more than
 * one client (bouncer primary + aliases, kept-apart sessions, a
 * hard-mode double restore -- see client_find_by_session_id); apply
 * only when it currently names EXACTLY ONE IsUser client with no
 * account. An authenticated match is never written from a session
 * target -- that is what the account (`=`/`*`) forms are for.
 * @param[in] cptr The direct link this line arrived on (relay "butone").
 * @param[in] sptr Attributed origin of the write (relay "src").
 * @param[in] target parv[1], already known to classify as "!sessid".
 */
static int ms_metadata_session(struct Client *cptr, struct Client *sptr,
                               int parc, char *parv[], const char *target)
{
  const char *sessid = target + 1;
  const char *key;
  const char *value = NULL;
  int visibility = METADATA_VIS_PUBLIC;
  /* Realistic fan-out for one session id is small (a bouncer primary
   * plus its aliases, a kept-apart pair, at most a handful more -- see
   * list.c's client_find_by_session_id comment); this scan cap is
   * generous against that, independent of that function's own
   * (likewise generous) internal scratch cap. */
  enum { MD_SESSION_SCAN_MAX = 32 };
  struct Client *matches[MD_SESSION_SCAN_MAX];
  struct Client *only = NULL;
  size_t total, filled, i, qualified;

  if (parc < 3)
    return 0;

  key = parv[2];

  /* Same visibility/value parse as the nick/channel form below. */
  if (parc >= 4) {
    if ((parv[3][0] == '*' && parv[3][1] == '\0') ||
        (parv[3][0] == 'P' && parv[3][1] == '\0')) {
      visibility = (parv[3][0] == 'P') ? METADATA_VIS_PRIVATE : METADATA_VIS_PUBLIC;
      if (parc >= 5)
        value = parv[4];
    } else {
      value = parv[3];
    }
  }

  if (!is_valid_key(key))
    return 0;

  total = client_find_by_session_id(sessid, matches, MD_SESSION_SCAN_MAX);
  filled = (total < (size_t)MD_SESSION_SCAN_MAX) ? total : (size_t)MD_SESSION_SCAN_MAX;
  qualified = 0;
  for (i = 0; i < filled; i++) {
    if (IsAccount(matches[i]))
      continue;
    qualified++;
    only = matches[i];
  }
  /* total > filled means more raw IsUser matches exist than this scan
   * inspected -- already >= 2 matches, so this can never be "exactly
   * one" no matter how the unscanned remainder would have filtered. */
  if (total > (size_t)MD_SESSION_SCAN_MAX || qualified != 1) {
    /* Nobody here: most often an id this server never learned (a server
     * with P10_MESSAGE_TAGS FALSE between the client and here, or the
     * setting changed without a relink -- every fork server must run the
     * same value: doc/readme.features).  Several: clients sharing one id
     * with no account.  Logged; opers told once per link per 600 s. */
    mdsync_session_miss_notice(cptr, sptr, target, key, total, qualified);
    return 0;
  }

  /* Session-target origin guard (md_sender_owns_client, same rule the
   * nick form uses): without this, any linked server could set an
   * unauthenticated local user's metadata just by naming its session
   * id -- there is no account to anchor the write, so identity-by-Client
   * is the whole guard.  L_WARNING, not L_DEBUG (fix round 2): this is
   * the same class of event -- a spoofed-ownership write -- as the
   * nick-form guard a few blocks below, which logs at L_WARNING; a
   * downgrade here would make the exact attack this guard exists to
   * stop invisible at production log levels while its nick-form twin
   * stays visible. */
  if (!md_sender_owns_client(sptr, only)) {
    log_write(LS_SYSTEM, L_WARNING, 0,
              "ms_metadata: session target !%s/%s from %C is not %s's "
              "server - dropped, not relayed",
              sessid, key, sptr, cli_name(only));
    return 0;
  }

  /* The writing server applied its limits; here only the receive check
   * (metadata_check_received(): UTF-8, a row's size, the key ceiling).
   * On a violation, skip apply/notify and tell opers once per link
   * (mdsync_limit_notice), but still relay unchanged -- the same rule
   * every MD form follows.  Only the origin guard above still drops
   * without relaying; a limit check never does. */
  {
    int limit_rc = METADATA_LIMIT_OK;

    if (value)
      limit_rc = metadata_check_received(only, NULL, 0, NULL, key, value);

    if (limit_rc != METADATA_LIMIT_OK) {
      mdsync_limit_notice(cptr, target, key,
                          metadata_limit_why(limit_rc,
                                             metadata_target_holder(only, 0)));
    } else {
      /* A delete line carries no visibility: told as the entry it
       * removes was visible, and to nobody when there was none. */
      struct MetadataEntry *was = value ? NULL : metadata_get_client(only, key);
      int nvis = was ? was->visibility : visibility;
      /* The entry a value replaces (metadata_notify_subscribers_change()). */
      struct MetadataEntry *cur = value ? metadata_get_client(only, key) : NULL;
      int ovis = cur ? cur->visibility : -1;

      /* metadata_set_client is memory-only here: `only` carries no
       * account, so its own IsAccount guard never takes the
       * LMDB-persist branch. */
      metadata_set_client(only, key, value, visibility);
      if (value || was)
        metadata_notify_subscribers_change(cli_name(only), key, value, nvis,
                                           ovis, NULL);
    }
  }

  /* Relay the line verbatim -- still "!sessid", never rewritten to a
   * nick -- to every other IRCv3-aware server, whether or not this
   * server applied it locally. */
  if (value)
    sendcmdto_serv_butone_v3(sptr, CMD_METADATA, cptr, "%s %s %s :%s",
                             target, key,
                             visibility == METADATA_VIS_PRIVATE ? "P" : "*",
                             value);
  else
    sendcmdto_serv_butone_v3(sptr, CMD_METADATA, cptr, "%s %s",
                             target, key);

  return 0;
}

/** MD ?: a hop-local pull request, never relayed. Accepted only from a
 * direct server link -- the wire table's other new forms could in
 * theory arrive relayed by an intermediate (still-)IRCv3-aware hop that
 * merely forwards what it does not understand, but a pull reply is
 * meaningful only to the asking link itself, so this guards against a
 * confused or hostile indirect sender forging the request.
 * @param[in] cptr The link asking (must equal @a sptr).
 */
static int ms_metadata_pull(struct Client *cptr, struct Client *sptr,
                            int parc, char *parv[])
{
  unsigned long seq;
  char scope;
  char *accounts[16];
  int n;

  if (!MyConnect(cptr) || sptr != cptr || !IsServer(sptr))
    return 0;

  /* Ship 1: a request in the fingerprinted form ("<acct>=<fp>" items, or
   * one "<acct>=+<key>") is answered in kind, a page at a time; one of
   * bare names is answered below as it always was.  md_pull_form() tells
   * the two apart by the scope and the first item (its comment gives the
   * rule, and the one request it reads otherwise than a server without
   * this).  A refused request (also a bad seq, scope, account
   * name, fingerprint or continuation key) gets no answer, not even
   * "MD .": logged, naming the link, at most once per link per 30 s with
   * a count. */
  if (parc >= 5 && md_pull_form(parv[3], parv[4]) == MD_PULL_ITEMS) {
    struct md_pull_item items[MD_PULL_MAX_ACCOUNTS];

    n = md_pull_parse_items(parc, parv, &seq, &scope, items,
                            (int)(sizeof(items) / sizeof(items[0])));
    if (n < 0) {
      mdsync_refused_pull_notice(sptr);
      return 0;
    }
    mdsync_answer_pull_items(cptr, seq, scope, items, n);
    return 0;
  }

  /* The 16-accounts-per-request cap (the wire table's "MD ? ... <acct>
   * [,<acct>...]", <=16) is also a plan-mandated bound to log on a hit.
   * md_pull_parse folds "more than 16 names" into the same generic -1 as
   * every other malformed field (bad seq, bad scope, a too-long name),
   * so it alone can't tell us which one happened; count commas here --
   * cheaply, without re-validating anything md_pull_parse already owns
   * -- so only this specific, named cap gets its own L_WARNING instead
   * of every malformed pull doing so. */
  if (parc >= 5 && parv[4]) {
    const char *p = parv[4];
    int names = 1;

    for (; *p; p++) {
      if (*p == ',')
        names++;
    }
    if (names > 16) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "ms_metadata: pull request from %C names %d accounts, "
                "over the 16-account cap - dropped",
                sptr, names);
      return 0;
    }
  }

  n = md_pull_parse(parc, parv, &seq, &scope, accounts,
                    (int)(sizeof(accounts) / sizeof(accounts[0])));
  if (n < 0) {
    /* Ship 1: logged, as a refused request of the fingerprinted form
     * is. */
    mdsync_refused_pull_notice(sptr);
    return 0;
  }

  mdsync_answer_pull(cptr, seq, scope, accounts, n);
  return 0;
}

/** MD .: the hop-local end marker closing a pull reply
 * (mdsync_answer_pull's own closing line), consumed by Task 10's EOB
 * queue to release its next batch.  Accepted only from a direct server
 * link, same rule and reasoning as "MD ?" (ms_metadata_pull): a reply
 * this close is meaningful only to the link whose request it closes,
 * never to some indirect hop merely forwarding it on.
 *
 * The sequence number is parsed here, by hand, rather than through
 * md_pull_parse (which expects the very different "? seq scope
 * accounts" layout): a malformed or out-of-range field is dropped at
 * L_DEBUG, not L_WARNING -- mdsync_on_pull_end treats a seq that
 * simply does not match this link's one outstanding request exactly
 * the same way, so a bad field here is no more a sign of real trouble
 * than that case is.
 * @param[in] cptr The link whose reply this closes (must equal @a sptr).
 */
static int ms_metadata_pull_end(struct Client *cptr, struct Client *sptr,
                                int parc, char *parv[])
{
  const char *p;
  unsigned long seq = 0;

  if (!MyConnect(cptr) || sptr != cptr || !IsServer(sptr))
    return 0;

  if (parc < 3 || !parv[2] || !parv[2][0]) {
    log_write(LS_SYSTEM, L_DEBUG, 0,
              "ms_metadata: pull-end from %C with no sequence number - "
              "ignored", sptr);
    return 0;
  }

  for (p = parv[2]; *p; p++) {
    unsigned long d;

    if (*p < '0' || *p > '9') {
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "ms_metadata: pull-end from %C has a malformed sequence "
                "number '%s' - ignored", sptr, parv[2]);
      return 0;
    }
    d = (unsigned long)(*p - '0');
    if (seq > (ULONG_MAX - d) / 10) {
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "ms_metadata: pull-end from %C has an out-of-range "
                "sequence number '%s' - ignored", sptr, parv[2]);
      return 0;
    }
    seq = seq * 10 + d;
  }

  mdsync_on_pull_end(cptr, seq);
  return 0;
}

/** MD +: ship 2, in an answer to a pull in the fingerprinted form, "more
 * rows of this account remain after this key": "MD + <seq> <acct> <key>".
 * Hop-local like "MD ?" and "MD ." (ms_metadata_pull), so taken only from
 * a direct server link.  The sequence number is parsed as
 * ms_metadata_pull_end parses its own; a line short of a field, or with a
 * bad number, is dropped at L_DEBUG.  mdsync_on_pull_more() checks the
 * rest and asks for the next page.  A server before ship 2 read this line
 * as one of the nick form and dropped it.
 * @param[in] cptr The link whose answer this is (must equal @a sptr).
 */
static int ms_metadata_pull_more(struct Client *cptr, struct Client *sptr,
                                 int parc, char *parv[])
{
  const char *p;
  unsigned long seq = 0;

  if (!MyConnect(cptr) || sptr != cptr || !IsServer(sptr))
    return 0;

  if (parc < 5 || !parv[2] || !parv[2][0] || !parv[3] || !parv[4]) {
    log_write(LS_SYSTEM, L_DEBUG, 0,
              "ms_metadata: more-remains mark from %C short of a field - "
              "ignored", sptr);
    return 0;
  }

  for (p = parv[2]; *p; p++) {
    unsigned long d;

    if (*p < '0' || *p > '9') {
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "ms_metadata: more-remains mark from %C has a malformed "
                "sequence number '%s' - ignored", sptr, parv[2]);
      return 0;
    }
    d = (unsigned long)(*p - '0');
    if (seq > (ULONG_MAX - d) / 10) {
      log_write(LS_SYSTEM, L_DEBUG, 0,
                "ms_metadata: more-remains mark from %C has an "
                "out-of-range sequence number '%s' - ignored", sptr,
                parv[2]);
      return 0;
    }
    seq = seq * 10 + d;
  }

  mdsync_on_pull_more(cptr, seq, parv[3], parv[4]);
  return 0;
}

/* With no store, the stamp of the last row taken or written of each
 * account key (metadata_memory_stamp_take): per account (folded, a chained
 * hash), its keys (folded) in a list, deletes included (a delete must
 * beat an older row of the key, held here or not).  Both halves fold
 * with db_casefold_bytes, as the store's keys do (build_lmdb_key): "Avatar"
 * and "avatar" are one row.  Each entry keeps whether the row was a
 * delete and its value's length and first MD_MEM_HEAD bytes, so an equal
 * stamp is settled by md_lww_take's tie rules as a store settles it.
 * Bounded: an account keeps at most MD_MEM_BY_N keys, a new one past them
 * taking the place of its own oldest-stamped; past MD_MEM_STAMPS_MAX keys
 * in all a new key takes the place of the oldest-stamped key of the
 * account holding the most (logged once), so a new key is always judged,
 * and no crowd of accounts or keys pushes out a small account's entries
 * before its own.  The accounts are listed by how many keys they hold
 * (md_mem_by_n), each list in the order they came to hold that many: of
 * several holding the most, the one there longest loses a key first. */
#define MD_MEM_STAMPS_BUCKETS 1024
#define MD_MEM_STAMPS_MAX     65536
#define MD_MEM_BY_N           1024   /* also the most one account keeps */
#define MD_MEM_HEAD           32     /* value bytes kept for a tie */
struct md_mem_key {
  struct md_mem_key *next;
  struct md_stamp st;
  size_t vlen;                   /* the row's value length; 0: a delete */
  int tombstone;                 /* the row was a delete */
  char key[METADATA_KEY_LEN];    /* folded */
  char head[MD_MEM_HEAD];        /* its value's first bytes */
};
struct md_mem_acct {
  struct md_mem_acct *next;      /* its hash chain */
  struct md_mem_acct *nnext, *nprev;   /* its md_mem_by_n list */
  struct md_mem_key *keys;
  unsigned int n;
  char name[ACCOUNTLEN + 1];     /* folded */
};
static struct md_mem_acct *md_mem_stamps[MD_MEM_STAMPS_BUCKETS];
static struct md_mem_acct *md_mem_by_n[MD_MEM_BY_N + 1];   /* [n]: holding n */
static struct md_mem_acct *md_mem_by_n_tail[MD_MEM_BY_N + 1];
static unsigned int md_mem_by_n_top;   /* no list above it is non-empty */
static unsigned int md_mem_stamps_n;   /* keys, all accounts */

static unsigned int md_mem_chain(const char *name)
{
  unsigned int h = 2166136261u;

  for (; *name; name++)
    h = (h ^ (unsigned char)*name) * 16777619u;
  return h % MD_MEM_STAMPS_BUCKETS;
}

/** Take @a a out of its md_mem_by_n list (one holding no key is in none). */
static void md_mem_by_n_out(struct md_mem_acct *a)
{
  unsigned int i = a->n;

  if (!a->n)
    return;
  if (a->nprev)
    a->nprev->nnext = a->nnext;
  else
    md_mem_by_n[i] = a->nnext;
  if (a->nnext)
    a->nnext->nprev = a->nprev;
  else
    md_mem_by_n_tail[i] = a->nprev;
  a->nnext = a->nprev = NULL;
}

/** Put @a a at the tail of its md_mem_by_n list: the head has held that
 * many longest. */
static void md_mem_by_n_in(struct md_mem_acct *a)
{
  unsigned int i = a->n;

  if (!a->n)
    return;
  a->nnext = NULL;
  a->nprev = md_mem_by_n_tail[i];
  if (a->nprev)
    a->nprev->nnext = a;
  else
    md_mem_by_n[i] = a;
  md_mem_by_n_tail[i] = a;
  if (i > md_mem_by_n_top)
    md_mem_by_n_top = i;
}

/** Note row @a v in entry @a k. */
static void md_mem_key_note(struct md_mem_key *k, const struct md_version *v)
{
  size_t n;

  k->st = v->st;
  k->tombstone = v->tombstone ? 1 : 0;
  k->vlen = (v->tombstone || !v->value) ? 0 : v->vlen;
  n = k->vlen < sizeof(k->head) ? k->vlen : sizeof(k->head);
  if (n)
    memcpy(k->head, v->value, n);
}

/** Does @a in, stamped as @a k's row, replace it?  md_lww_take's tie
 * rules: two deletes keep, a live row beats a delete, of two live rows
 * the larger value wins.  Only the first MD_MEM_HEAD bytes of the noted
 * value are kept: when the noted value is longer and @a in agrees with
 * them as far as both go, the noted row is kept, as an identical row
 * would be (a longer row that agrees past them is not told apart). */
static int md_mem_tie_take(const struct md_mem_key *k,
                           const struct md_version *in)
{
  struct md_version local;
  size_t n;
  int c;

  local.st = k->st;
  local.tombstone = k->tombstone;
  local.vis = 0;
  local.value = k->head;
  local.vlen = k->vlen;
  if (k->tombstone || in->tombstone || k->vlen <= sizeof(k->head))
    return md_lww_take(&local, in);
  n = in->vlen < sizeof(k->head) ? in->vlen : sizeof(k->head);
  c = n ? memcmp(in->value, k->head, n) : 0;
  return c > 0;
}

/** @a a's count says it holds keys and its list holds none.  The list is
 * what a row is judged by, so the count follows it: @a a holds no key,
 * and the table that many fewer.  Nothing is known to bring this about;
 * it is here so that a slip in the table's bookkeeping costs an account
 * its notes and not the server its life (logged once). */
static void md_mem_acct_emptied(struct md_mem_acct *a)
{
  static int told;

  if (!told) {
    told = 1;
    log_write(LS_SYSTEM, L_ERROR, 0,
              "metadata: no store, and the stamp table counted %u keys for "
              "account %s where it lists none: the count is put right",
              a->n, a->name);
  }
  md_mem_by_n_out(a);
  md_mem_stamps_n -= a->n < md_mem_stamps_n ? a->n : md_mem_stamps_n;
  a->n = 0;
}

/** The table is full: drop the oldest-stamped key of the account holding
 * the most (of several, the one holding that many longest), and that
 * account if it holds no more (not @a keep, the account about to take a
 * key). */
static void md_mem_evict(struct md_mem_acct *keep)
{
  struct md_mem_acct *v, **ap;
  struct md_mem_key **kp, **oldp;
  static int told;

  while (md_mem_by_n_top > 0 && !md_mem_by_n[md_mem_by_n_top])
    md_mem_by_n_top--;
  v = md_mem_by_n[md_mem_by_n_top];
  if (!v)
    return;
  if (!told) {
    told = 1;
    log_write(LS_SYSTEM, L_WARNING, 0,
              "metadata: no store, and the stamp table is full (%d keys): "
              "the account holding the most loses its oldest", MD_MEM_STAMPS_MAX);
  }
  for (oldp = kp = &v->keys; *kp; kp = &(*kp)->next)
    if (md_stamp_cmp(&(*kp)->st, &(*oldp)->st) < 0)
      oldp = kp;
  if (*oldp) {
    struct md_mem_key *k = *oldp;

    *oldp = k->next;
    MyFree(k);
    md_mem_by_n_out(v);
    v->n--;
    md_mem_stamps_n--;
    md_mem_by_n_in(v);
  } else
    /* No key to drop, whatever its count says: the count goes instead,
     * which makes the room. */
    md_mem_acct_emptied(v);
  if (!v->n && v != keep) {
    for (ap = &md_mem_stamps[md_mem_chain(v->name)]; *ap != v; ap = &(*ap)->next)
      ;
    *ap = v->next;
    MyFree(v);
  }
}

int metadata_memory_stamp_take(const char *account, const char *key,
                               const struct md_version *v)
{
  struct md_mem_acct *a;
  struct md_mem_key *k, *old;
  char name[ACCOUNTLEN + 1];
  char fkey[METADATA_KEY_LEN];
  size_t al, kl;
  unsigned int h;
  int cmp;

  if (!account || !key || !v)
    return 1;
  al = strlen(account);
  kl = strlen(key);
  if (al > ACCOUNTLEN || kl >= METADATA_KEY_LEN)
    return 1;
  /* Both halves as the store folds them (build_lmdb_key). */
  db_casefold_bytes(name, account, al);
  name[al] = '\0';
  db_casefold_bytes(fkey, key, kl);
  fkey[kl] = '\0';
  h = md_mem_chain(name);
  for (a = md_mem_stamps[h]; a; a = a->next)
    if (!strcmp(a->name, name))
      break;
  if (a)
    for (k = a->keys; k; k = k->next)
      if (!strcmp(k->key, fkey)) {
        cmp = md_stamp_cmp(&v->st, &k->st);
        if (cmp < 0 || (cmp == 0 && !md_mem_tie_take(k, v)))
          return 0;
        md_mem_key_note(k, v);
        return 1;
      }
  if (a && a->n >= MD_MEM_BY_N) {
    /* Its own oldest goes: one account's list stays short. */
    for (old = k = a->keys; k; k = k->next)
      if (md_stamp_cmp(&k->st, &old->st) < 0)
        old = k;
    if (old) {
      memcpy(old->key, fkey, kl + 1);
      md_mem_key_note(old, v);
      return 1;
    }
    /* Full by its count, and no key in its list to give up: the count is
     * put right, and the row is noted below as the account's first. */
    md_mem_acct_emptied(a);
  }
  if (!a) {
    a = (struct md_mem_acct *)MyCalloc(1, sizeof(*a));
    memcpy(a->name, name, al + 1);
    a->next = md_mem_stamps[h];
    md_mem_stamps[h] = a;
  }
  if (md_mem_stamps_n >= MD_MEM_STAMPS_MAX)
    md_mem_evict(a);
  k = (struct md_mem_key *)MyCalloc(1, sizeof(*k));
  memcpy(k->key, fkey, kl + 1);
  md_mem_key_note(k, v);
  k->next = a->keys;
  a->keys = k;
  md_mem_by_n_out(a);
  a->n++;
  md_mem_by_n_in(a);
  md_mem_stamps_n++;
  return 1;
}

int metadata_memory_stamp_noted(const char *account, const char *key,
                                struct md_stamp *st)
{
  const struct md_mem_acct *a;
  const struct md_mem_key *k;
  char name[ACCOUNTLEN + 1];
  char fkey[METADATA_KEY_LEN];
  size_t al, kl;

  if (!account || !key || !st)
    return 0;
  al = strlen(account);
  kl = strlen(key);
  if (al > ACCOUNTLEN || kl >= METADATA_KEY_LEN)
    return 0;   /* no such name is noted (metadata_memory_stamp_take) */
  db_casefold_bytes(name, account, al);
  name[al] = '\0';
  db_casefold_bytes(fkey, key, kl);
  fkey[kl] = '\0';
  for (a = md_mem_stamps[md_mem_chain(name)]; a; a = a->next)
    if (!strcmp(a->name, name))
      break;
  if (!a)
    return 0;
  for (k = a->keys; k; k = k->next)
    if (!strcmp(k->key, fkey)) {
      *st = k->st;
      return 1;
    }
  return 0;
}

/** With no store, an unstamped write of @a account's @a key (NULL @a value:
 * a delete) taken here is noted under a stamp of now, as a store stamps
 * it at receipt (metadata_account_put_versioned, metadata_set_client): an
 * older stamped row of the key that arrives later does not undo it. */
static void md_mem_note_now(const char *account, const char *key,
                            const char *value, int vis)
{
  struct md_version w;

  if (metadata_lmdb_is_available() || !account || !account[0])
    return;
  w.st = metadata_stamp_now();
  w.tombstone = !value;
  w.vis = vis;
  w.value = value;
  w.vlen = value ? strlen(value) : 0;
  (void)metadata_memory_stamp_take(account, key, &w);
}

/** Whether a peer's stamp reads too far ahead of our clock to take:
 * logged, and the caller drops the line without relaying.  The one clock
 * check of the stamped receivers and the CLEAR floor, against one
 * reading of the wall clock.  A key's row (@a floor 0) is taken up to
 * twice the forward bound ahead, a CLEAR floor (@a floor 1) up to once:
 * md_row_from_future() and md_floor_from_future() say why. */
static int md_row_too_far(const struct md_stamp *st, int floor,
                          struct Client *sptr, const char *target,
                          const char *key)
{
  uint64_t wall = hlc_wall_clock_ms();
  uint64_t bound = hlc_max_forward_ms();

  if (!(floor ? md_floor_from_future(st, wall, bound)
              : md_row_from_future(st, wall, bound)))
    return 0;
  log_write(LS_SYSTEM, L_WARNING, 0,
            "ms_metadata: stamped row for %s/%s from %C reads %llu ms "
            "ahead of our clock — dropped, not relayed", target, key, sptr,
            (unsigned long long)(st->ms > wall ? st->ms - wall : 0));
  return 1;
}

/** A CLEAR floor row (M4): "=<acct> <stamp> $cleared D", or
 * "%<#chan> <stamp> $cleared D :<creation TS>" for a channel's.
 * Raised and relayed by mdsync_floor_receive(), never merged as a key.
 * @return 1 when @a wire_key names the floor (the line is done with),
 * 0 for any other key. */
static int md_floor_line(struct Client *cptr, struct Client *sptr,
                         char sigil, const char *target,
                         const char *stamp_text, const char *wire_key,
                         const char *flags_tok, const char *ts_tok)
{
  struct md_stamp st;
  unsigned long ts = 0;
  char *end;

  if (strcmp(wire_key, MD_KEY_CLEAR_FLOOR) != 0)
    return 0;
  if (!flags_tok || strcmp(flags_tok, "D") != 0
      || md_stamp_parse(stamp_text, &st) < 0)
    return 1;   /* a floor is a tombstone, nothing else */
  /* A channel's name is not an account's: its floor comes as '%' only,
   * with the incarnation it was raised in. */
  if (sigil == '=' && IsChannelName(target))
    return 1;
  if (sigil == '%') {
    if (!ts_tok || !IsDigit(*ts_tok))
      return 1;
    ts = strtoul(ts_tok, &end, 10);
    if (*end)
      return 1;
  }
  if (md_row_too_far(&st, 1, sptr, target, wire_key))
    return 1;
  /* A channel's floor in the burst of a channel that lost on TS goes
   * with its rows (metadata_burst_lost()). */
  if (sigil == '%') {
    struct Channel *chptr = FindChannel(target);

    if (chptr && metadata_burst_lost(cptr, chptr))
      return 1;
  }
  mdsync_floor_receive(cptr, sptr, sigil, target, &st, (time_t)ts);
  return 1;
}

/** MD =account: the W4 stamped account-metadata row (classify,
 * md_wire_key_valid, md_stamp_parse, the forward-clock-skew refusal,
 * chunk reassembly on the LINK's state, the limits rule every other
 * MD form obeys, then metadata_account_merge).  On take: apply memory
 * to every client of the account, then relay onward (unless this is
 * the last of several chunk pieces still pending).
 * @param[in] cptr The direct link this line arrived on (chunk identity
 *            and relay "butone" are both scoped to it).
 * @param[in] sptr Attributed origin of the row (relay "src").
 * @param[in] target parv[1], already known to classify as "=account".
 */
static int ms_metadata_stamped(struct Client *cptr, struct Client *sptr,
                               int parc, char *parv[], const char *target)
{
  const char *account_name = target + 1;
  const char *stamp_text;
  const char *wire_key;
  const char *flags_tok;
  const char *piece;
  struct md_stamp st;
  int vis = METADATA_VIS_PUBLIC;
  int tombstone = 0;
  int more = 0;
  struct md_chunk *chunk;
  int chunk_rc;
  struct md_version in;
  int merge_rc;

  /* Without a key nothing names a row: there is no chunk state to
   * touch.  A line that names one but has no flags token is refused
   * below, after the identity checks, through md_chunk_abandon (W4
   * push-1 fix-wave N3(c)): returning here left a refused head's tail to
   * be merged as the whole value. */
  if (parc < 4)
    return 0;

  stamp_text = parv[2];
  wire_key = parv[3];
  flags_tok = (parc >= 5) ? parv[4] : NULL;
  piece = (parc >= 6) ? parv[5] : "";

  /* Every refusal before md_chunk_feed must be the same for every piece
   * of one row, or a refused head would leave the rest to be merged as
   * the whole value (final review M1).  The account name, stamp text and
   * key are identical on every piece of a row (they are its identity),
   * so these checks are; the flags token is not (`*+` vs `*`), so its
   * refusal discards the rest of the row (md_chunk_abandon below); and
   * the clock-skew refusal, which reads a moving clock, waits until the
   * row is whole. */

  /* An account name never exceeds ACCOUNTLEN: refuse a longer one rather
   * than let the chunk identity (or a store row) carry a cut name that
   * is not an account (final review M2). */
  if (!account_name[0] || strlen(account_name) > ACCOUNTLEN)
    return 0;

  if (md_floor_line(cptr, sptr, '=', account_name, stamp_text, wire_key,
                    flags_tok, NULL))
    return 0;

  if (!md_wire_key_valid(wire_key))
    return 0;

  /* md_stamp_parse also refuses a stamp text too long for
   * MD_STAMP_BUFSIZE (M2). */
  if (md_stamp_parse(stamp_text, &st) < 0)
    return 0;

  chunk = mdsync_link_chunk(cptr);
  if (!chunk)
    return 0;

  if (!flags_tok || md_flags_parse(flags_tok, &vis, &tombstone, &more) < 0) {
    /* Whether pieces of the row follow this refused one.  Only a
     * one-character token that is not `+` says plainly that none do (a
     * flag with no continuation mark): then this was the row's last
     * piece, nothing follows to discard, and a poison would swallow the
     * row's next delivery instead (N3(b)).  Anything else may be a head
     * whose tail follows, and is treated as one so the tail is never
     * merged as the whole value: no flags token at all (N3(c)), an empty
     * one, or a longer one -- which may carry the `+`, or be the value
     * sitting where a missing flags token belongs ("=a s k :head"). */
    int follows = !flags_tok || !flags_tok[0] || flags_tok[1]
                  || flags_tok[0] == '+';

    md_chunk_abandon(chunk, account_name, stamp_text, wire_key, follows);
    return 0;
  }

  chunk_rc = md_chunk_feed(chunk, account_name, stamp_text, wire_key, vis, more, piece);
  if (chunk_rc != MD_CHUNK_DONE)
    return 0;   /* PENDING (wait for more pieces) or ERROR: nothing to merge */

  /* Checked once, on the whole row, against one reading of the clock. */
  if (md_row_too_far(&st, 0, sptr, account_name, wire_key))
    return 0;

  in.st = st;
  in.tombstone = tombstone;
  in.vis = vis;
  in.value = tombstone ? NULL : chunk->value;
  in.vlen = tombstone ? 0 : chunk->len;

  /* The account's CLEAR floor (owner, 2026-11-13): a live row of a key a
   * CLEAR deletes, older than the account's latest CLEAR, was written
   * before it -- a value a server held that the CLEAR's deletes did not
   * reach (a split, a pull answer or burst arriving after the CLEAR).  It
   * is taken as a tombstone at the floor's stamp instead, and that
   * tombstone goes to every link, the sender included; the live row is
   * not relayed.  A tombstone is never converted, a row written after
   * the CLEAR stands.  Nobody here is told unless this server held the
   * key live (metadata_account_merge() 1). */
  {
    struct md_stamp floor;

    if (metadata_floor_converts(account_name, wire_key, &in, &floor)) {
      struct md_version t, old;
      char oldbuf[METADATA_VALUE_LEN];
      int old_rc = metadata_account_get_version(account_name, wire_key, &old,
                                                oldbuf, sizeof(oldbuf));
      int nvis;

      t.st = floor;
      t.tombstone = 1;
      t.vis = vis;
      t.value = NULL;
      t.vlen = 0;
      /* Announced as the row it replaces was visible (md_notify_vis()). */
      nvis = md_notify_vis(old_rc == 0 ? &old : NULL, &t, vis);
      merge_rc = metadata_account_merge(account_name, wire_key, &t);
      if (merge_rc == 1 || merge_rc == 2) {
        metadata_account_apply_memory_ex(account_name, wire_key, NULL, nvis,
                                         NULL, NULL, merge_rc == 1);
        metadata_emit_versioned(&me, NULL, NULL, account_name, wire_key, &t);
      } else if (merge_rc == 0) {
        /* This server already holds the key under a stamp no older than
         * the floor (the CLEAR's own delete, or a later write): that row
         * beats the sender's, so the sender gets it. */
        struct md_version cur;
        char valbuf[METADATA_VALUE_LEN];

        if (metadata_account_get_version(account_name, wire_key, &cur, valbuf,
                                         sizeof(valbuf)) == 0)
          metadata_emit_versioned(&me, cptr, NULL, account_name, wire_key, &cur);
      } else {
        /* The store failed on the delete (the merge's -1; the floor was
         * read, so the row is known to be older than the CLEAR).  Every
         * link still needs the delete, the sender above all -- it holds
         * the value the CLEAR did not reach -- and each judges it by its
         * own store.  Sent as above, not applied here, and the failure
         * told once per link per interval, as for a row the store failed
         * on below. */
        mdsync_store_error_notice(cptr, target, wire_key);
        metadata_emit_versioned(&me, NULL, NULL, account_name, wire_key, &t);
      }
      return 0;
    }
  }

  /* Not this server's limits: the writing server's cap stands (owner,
   * 2026-11-24; metadata_key_ceiling() says why), so only the receive
   * check (UTF-8, a row's size, the key ceiling).  On a violation, skip
   * merge/apply/store and tell opers once per link (mdsync_limit_notice),
   * but still relay the incoming version onward through
   * metadata_emit_versioned unchanged -- a limit check must never
   * suppress the relay. */
  if (!tombstone) {
    int limit_rc = metadata_check_received(NULL, NULL, 0, account_name,
                                           wire_key, chunk->value);

    if (limit_rc != METADATA_LIMIT_OK) {
      mdsync_limit_notice(cptr, target, wire_key,
                          metadata_limit_why(limit_rc, MD_HOLDER_ACCOUNT));
      metadata_emit_versioned(sptr, NULL, cptr, account_name, wire_key, &in);
      return 0;
    }
  }

  /* A tombstone carries no visibility ("D": md_flags_parse() leaves it
   * public): its delete is announced as the row it replaces was visible --
   * a private key's only to the account's own sessions (md_notify_vis()). */
  if (tombstone) {
    struct md_version old;
    char oldbuf[METADATA_VALUE_LEN];

    if (metadata_account_get_version(account_name, wire_key, &old, oldbuf,
                                     sizeof(oldbuf)) == 0)
      vis = md_notify_vis(&old, &in, vis);
  }

  /* No store here (M8): the servers behind this one still need the row,
   * so it is taken -- applied to memory and relayed unchanged, as the
   * unstamped form does: a hub whose store did not open must not cut
   * account metadata off for everything behind it.  It is judged against
   * the last row of the key taken or written here, by the LWW rule
   * (metadata_memory_stamp_take): one that would not replace it is
   * dropped, as a merge drops it -- a side relinking after missing a
   * later write sends its older row, and taking that would undo the
   * write here, and with a mode key flip the user's live mode
   * network-wide.  The receive ceiling counts memory
   * (metadata_check_received).  What memory holds of the key stands for
   * the stored row, client by client -- without a store the clients of
   * one account can differ (metadata_account_memory_unchanged): a row
   * that changes no client's entry is relayed and told to nobody, as a
   * merge's 2 is; one that changes any client's is told.  A delete is
   * told as the entry it removes was visible
   * (metadata_account_memory_row), and to nobody when no client here
   * held one. */
  if (!metadata_lmdb_is_available()) {
    struct md_version held;

    if (!metadata_memory_stamp_take(account_name, wire_key, &in))
      return 0;   /* does not replace what is held here: kept, no relay */
    merge_rc = metadata_account_memory_unchanged(account_name, wire_key, &in)
               ? 2 : 1;
    if (tombstone
        && metadata_account_memory_row(account_name, wire_key, &held))
      vis = held.vis;
    /* Its stamp is seen, as a merge sees it (M8 fix round): a write made
     * here after this row, by a client that saw it, must not get an
     * earlier stamp from a clock behind the writer's. */
    metadata_stamp_seen(&in.st);
  } else {
    merge_rc = metadata_account_merge(account_name, wire_key, &in);
    if (merge_rc < 0) {
      /* The store opened and now fails (a clock read or a write): this
       * server cannot take the row, but the servers behind it can, and
       * judge it by their own stores.  Relayed unchanged, not applied
       * here, and told once per link per interval -- as a row past this
       * server's limits is (mdsync_limit_notice), and as ms_markread
       * relays a marker its store refused. */
      mdsync_store_error_notice(cptr, target, wire_key);
      metadata_emit_versioned(sptr, NULL, cptr, account_name, wire_key, &in);
      return 0;
    }
  }
  if (merge_rc != 1 && merge_rc != 2)
    return 0;   /* kept the local version (0): no relay */

  /* Taken.  A row that changes nothing a subscriber has seen (2: the same
   * value and visibility, tombstone over tombstone -- a SET of an
   * unchanged value elsewhere, a pull answer or burst row that only moves
   * the stamp -- or a tombstone where there was no row: nobody here ever
   * saw a value to lose) is stored and relayed, memory and mode flags
   * applied as always, but no METADATA line goes to a subscriber or a
   * connection of the account (owner, 2026-11-13: fork peers skip the
   * announcement).  A mode-synced key's flag is not part of that: a
   * tombstone over no row turns a default mode off, and that change is
   * applied and echoed as a MODE (metadata_account_apply_memory_ex ->
   * umode_sync_apply_butone, whatever tell says). */
  metadata_account_apply_memory_ex(account_name, wire_key,
                                   tombstone ? NULL : chunk->value, vis,
                                   NULL, NULL, merge_rc == 1);
  metadata_emit_versioned(sptr, NULL, cptr, account_name, wire_key, &in);
  return 0;
}

/** "MD %<channel> <stamp> <key> <flags> [:piece]": a channel's row,
 * LWW-stamped (metadata audit 2026-11-23 item 1; owner's rulings
 * 2026-11-24).  The stamped account form's grammar and checks
 * (ms_metadata_stamped()), merged into the channel
 * (metadata_channel_merge()): a row a subscriber here has not seen is
 * told, a taken row is relayed, a kept one is not. */
static int ms_metadata_channel_stamped(struct Client *cptr, struct Client *sptr,
                                       int parc, char *parv[], const char *target)
{
  const char *chname = target + 1;
  const char *stamp_text, *wire_key, *flags_tok, *piece;
  struct md_stamp st;
  int vis = METADATA_VIS_PUBLIC;
  int tombstone = 0;
  int more = 0;
  struct md_chunk *chunk;
  struct Channel *chptr;
  struct md_version in;
  struct md_stamp floor;
  int merge_rc, old_vis;

  if (parc < 4)
    return 0;
  stamp_text = parv[2];
  wire_key = parv[3];
  flags_tok = (parc >= 5) ? parv[4] : NULL;
  piece = (parc >= 6) ? parv[5] : "";

  /* The identity checks, the same for every piece of a row (see
   * ms_metadata_stamped()).  A channel's key is held in memory, so it
   * must fit METADATA_KEY_LEN. */
  if (strlen(chname) > CHANNELLEN)
    return 0;
  if (md_floor_line(cptr, sptr, '%', chname, stamp_text, wire_key, flags_tok,
                    (parc >= 6) ? parv[5] : NULL))
    return 0;
  if (!md_wire_key_valid(wire_key) || strlen(wire_key) >= METADATA_KEY_LEN)
    return 0;
  if (md_stamp_parse(stamp_text, &st) < 0)
    return 0;

  chunk = mdsync_link_chunk(cptr);
  if (!chunk)
    return 0;
  if (!flags_tok || md_flags_parse(flags_tok, &vis, &tombstone, &more) < 0) {
    int follows = !flags_tok || !flags_tok[0] || flags_tok[1]
                  || flags_tok[0] == '+';

    md_chunk_abandon(chunk, chname, stamp_text, wire_key, follows);
    return 0;
  }
  if (md_chunk_feed(chunk, chname, stamp_text, wire_key, vis, more, piece)
      != MD_CHUNK_DONE)
    return 0;

  if (md_row_too_far(&st, 0, sptr, chname, wire_key))
    return 0;

  /* Every server holds every channel that has members; one this server
   * does not have is gone here, and the row with it. */
  chptr = FindChannel(chname);
  if (!chptr)
    return 0;
  /* The burst of a channel that lost on TS to ours: its rows go with it
   * (owner, 2026-11-24). */
  if (metadata_burst_lost(cptr, chptr))
    return 0;

  in.st = st;
  in.tombstone = tombstone;
  in.vis = vis;
  in.value = tombstone ? NULL : chunk->value;
  in.vlen = tombstone ? 0 : chunk->len;

  /* The channel's CLEAR floor, as an account's (ms_metadata_stamped()):
   * a live row written before the CLEAR becomes a tombstone at the
   * floor's stamp, sent to every link, the sender included. */
  if (metadata_channel_floor_converts(chptr, wire_key, &in, &floor)) {
    struct md_version t;

    memset(&t, 0, sizeof(t));
    t.st = floor;
    t.tombstone = 1;
    merge_rc = metadata_channel_merge(chptr, wire_key, &t, &old_vis);
    if (merge_rc == 1 || merge_rc == 2) {
      if (merge_rc == 1)
        metadata_notify_subscribers(chptr->chname, wire_key, NULL, old_vis);
      metadata_emit_channel_versioned(&me, NULL, NULL, chptr->chname, wire_key, &t);
    } else if (merge_rc == 0) {
      struct md_version cur;
      char valbuf[METADATA_VALUE_LEN];

      if (metadata_channel_get_version(chptr, wire_key, &cur, valbuf,
                                       sizeof(valbuf)) == 0)
        metadata_emit_channel_versioned(&me, cptr, NULL, chptr->chname,
                                        wire_key, &cur);
    }
    return 0;
  }

  /* The receive check only (metadata_check_received()); a refusal is
   * told to opers and still relayed. */
  if (!tombstone) {
    int limit_rc = metadata_check_received(NULL, chptr, 1, NULL, wire_key,
                                           chunk->value);

    if (limit_rc != METADATA_LIMIT_OK) {
      mdsync_limit_notice(cptr, target, wire_key,
                          metadata_limit_why(limit_rc, MD_HOLDER_CHANNEL));
      metadata_emit_channel_versioned(sptr, NULL, cptr, chptr->chname,
                                      wire_key, &in);
      return 0;
    }
  }

  merge_rc = metadata_channel_merge(chptr, wire_key, &in, &old_vis);
  if (merge_rc != 1 && merge_rc != 2)
    return 0;   /* kept the local version (0), or an error (-1): no relay */
  /* 2: nothing a subscriber has seen changes (the account rule). */
  if (merge_rc == 1)
    metadata_notify_subscribers_change(chptr->chname, wire_key,
                                       tombstone ? NULL : chunk->value,
                                       tombstone ? old_vis : vis, old_vis,
                                       NULL);
  metadata_emit_channel_versioned(sptr, NULL, cptr, chptr->chname, wire_key, &in);
  return 0;
}

int ms_metadata(struct Client *cptr, struct Client *sptr, int parc, char *parv[])
{
  const char *target;
  const char *key;
  const char *value = NULL;
  int visibility = METADATA_VIS_PUBLIC;
  int is_channel = 0;
  struct Client *target_client = NULL;
  struct Channel *target_channel = NULL;
  enum md_target_kind kind;

  if (parc < 2)
    return 0;

  target = parv[1];
  kind = md_target_classify(target);

  /* "=account": an entirely different parv layout (stamp, key, flags,
   * piece) from every other MD form below -- handled start to finish
   * before any of the legacy target/key/value parsing runs. */
  if (kind == MD_T_ACCOUNT_STAMPED)
    return ms_metadata_stamped(cptr, sptr, parc, parv, target);

  /* "%#channel": the stamped channel form, same layout as "=account". */
  if (kind == MD_T_CHANNEL_STAMPED)
    return ms_metadata_channel_stamped(cptr, sptr, parc, parv, target);

  if (kind == MD_T_SESSION)
    return ms_metadata_session(cptr, sptr, parc, parv, target);

  if (kind == MD_T_PULL)
    return ms_metadata_pull(cptr, sptr, parc, parv);

  if (kind == MD_T_PULL_END)
    return ms_metadata_pull_end(cptr, sptr, parc, parv);

  if (kind == MD_T_PULL_MORE)
    return ms_metadata_pull_more(cptr, sptr, parc, parv);

  /* An unclassifiable target (bare sigil, empty, trailing garbage
   * after "?"/".") is simply dropped. */
  if (kind == MD_T_INVALID)
    return 0;

  if (parc < 3)
    return 0;

  key = parv[2];

  /* Parse visibility and value.
   * Normal format: target key [visibility] [:value]
   * Old format: target key [:value]
   */
  if (parc >= 4) {
    /* Check if parv[3] is a visibility token */
    if ((parv[3][0] == '*' && parv[3][1] == '\0') ||
        (parv[3][0] == 'P' && parv[3][1] == '\0')) {
      visibility = (parv[3][0] == 'P') ? METADATA_VIS_PRIVATE : METADATA_VIS_PUBLIC;

      if (parc >= 5)
        value = parv[4];
    } else {
      /* Old format or no visibility - parv[3] is value */
      value = parv[3];
    }
  }

  if (!is_valid_key(key))
    return 0;

  /* Account-target form ("*account"): an oper's account write relayed from
   * mo_metadata's account branch (or a fork peer's own relay of one).
   * There is no FindUser-resolvable target.  W4: stamp the write and
   * apply it to every client of the account (local and remote, via
   * metadata_account_apply_memory) instead of only this server's
   * online ones, then relay the form onward unchanged.  Bare "*"
   * never appears S2S (mo_metadata expands it to a nick before emit), so
   * target[1] != '\0' is unambiguous. */
  if (target[0] == '*' && target[1] != '\0') {
    const char *account_name = target + 1;
    struct md_stamp st;
    int rc;
    int limit_rc = METADATA_LIMIT_OK;

    /* The receive check, as for every form (metadata_check_received()):
     * the oper's server applied the limits.  On a violation, skip
     * apply/store and tell
     * opers once per link (mdsync_limit_notice), but still relay
     * unchanged below -- an over-limit check must never suppress the
     * relay. */
    if (value)
      limit_rc = metadata_check_received(NULL, NULL, 0, account_name, key,
                                         value);

    if (limit_rc != METADATA_LIMIT_OK) {
      mdsync_limit_notice(cptr, target, key,
                          metadata_limit_why(limit_rc, MD_HOLDER_ACCOUNT));
    } else {
      /* A delete line carries no visibility: told as the entry it
       * removes (the stored row) was visible, and to nobody when there
       * was none -- read before the write below removes it. */
      int nvis = visibility;
      int tell = value || metadata_account_live_vis(account_name, key, &nvis);

      /* Apply to memory regardless of storage availability (mirrors
       * metadata_set_client's own local-client resilience); the store
       * write itself is a no-op (metadata_write_versioned's own guard)
       * when storage isn't available. */
      rc = 0;
      if (metadata_lmdb_is_available()) {
        /* Store first, and not applied when the store does not take it
         * (M5 fix round 2): memory and the clients would show a value
         * the store, and so the next pull, does not hold. */
        st = metadata_stamp_now();
        if (metadata_account_stamp_past(account_name, key, &st) < 0) {
          log_write(LS_SYSTEM, L_WARNING, 0,
                    "ms_metadata: no stamp past the stored %s/%s - not applied",
                    account_name, key);
          rc = -1;
        } else
          rc = metadata_account_put_versioned(account_name, key, value,
                                              visibility, &st);
      } else
        md_mem_note_now(account_name, key, value, visibility);
      if (rc == 0)
        metadata_account_apply_memory_ex(account_name, key, value, nvis,
                                         NULL, NULL, tell);
    }

    if (value)
      sendcmdto_serv_butone_v3(sptr, CMD_METADATA, cptr, "%s %s %s :%s",
                               target, key,
                               visibility == METADATA_VIS_PRIVATE ? "P" : "*",
                               value);
    else
      sendcmdto_serv_butone_v3(sptr, CMD_METADATA, cptr, "%s %s",
                               target, key);
    return 0;
  }

  /* Find target */
  if (IsChannelName(target)) {
    struct md_version in;
    int merge_rc, old_vis;

    is_channel = 1;
    target_channel = FindChannel(target);
    if (!target_channel)
      return 0;
    if (metadata_burst_lost(cptr, target_channel))
      return 0;
    /* The unstamped channel form: a row with no stamp is 0.0.0 (owner,
     * 2026-11-24), so it loses to any stamped one (metadata audit item
     * 1).  Taken, it is told and relayed as the stamped form. */
    if (value) {
      int limit_rc = metadata_check_received(NULL, target_channel, 1, NULL,
                                             key, value);

      /* Not relayed: a stamp-0 row this server cannot hold is of no use
       * to anyone (the stamped forms relay a refused row). */
      if (limit_rc != METADATA_LIMIT_OK) {
        mdsync_limit_notice(cptr, target, key,
                            metadata_limit_why(limit_rc, MD_HOLDER_CHANNEL));
        return 0;
      }
    }
    if (strlen(key) >= METADATA_KEY_LEN)
      return 0;
    memset(&in, 0, sizeof(in));
    in.tombstone = (value == NULL);
    in.vis = visibility;
    in.value = value;
    in.vlen = value ? strlen(value) : 0;
    /* The CLEAR floor holds for it as for a stamped row (review,
     * 2026-11-24): at 0.0.0 it is older than any floor, so a key the
     * CLEAR never saw becomes a tombstone at the floor, sent to every
     * link. */
    {
      struct md_stamp floor;

      if (metadata_channel_floor_converts(target_channel, key, &in, &floor)) {
        struct md_version t;

        memset(&t, 0, sizeof(t));
        t.st = floor;
        t.tombstone = 1;
        merge_rc = metadata_channel_merge(target_channel, key, &t, &old_vis);
        if (merge_rc == 1)
          metadata_notify_subscribers(target_channel->chname, key, NULL, old_vis);
        if (merge_rc == 1 || merge_rc == 2)
          metadata_emit_channel_versioned(&me, NULL, NULL, target_channel->chname,
                                          key, &t);
        return 0;
      }
    }
    merge_rc = metadata_channel_merge(target_channel, key, &in, &old_vis);
    if (merge_rc != 1 && merge_rc != 2)
      return 0;
    if (merge_rc == 1)
      metadata_notify_subscribers_change(target_channel->chname, key, value,
                                         value ? visibility : old_vis, old_vis,
                                         NULL);
    metadata_emit_channel_versioned(sptr, NULL, cptr, target_channel->chname,
                                    key, &in);
    return 0;
  } else {
    target_client = FindUser(target);
    if (!target_client)
      return 0;

    /* Nick-target origin guard (md_sender_owns_client): a server may only
     * apply/relay a write to a nick-addressed target that is actually
     * BEHIND it (its own user, or this server relaying for its own
     * locally-connected user), or the write is the target applying to
     * itself, or the acting principal is an oper (who may legitimately
     * act on behalf of any user).  Otherwise a server could claim to set
     * metadata on a user it does not own -- drop and do not relay. */
    if (!md_sender_owns_client(sptr, target_client)) {
      log_write(LS_SYSTEM, L_WARNING, 0,
                "ms_metadata: %s/%s from %C is not %s's server - dropped",
                target, key, sptr, cli_name(target_client));
      return 0;
    }
  }

  /* The receive check only (metadata_check_received()): caps are the
   * writing server's, so a compliant origin's write applies here even
   * when this server's own limits are stricter -- refusing it would
   * leave this server's view apart from the rest of the network for
   * good.  On a violation (not UTF-8, too big for a row, past the key
   * ceiling), skip apply/cache/notify and tell opers once per link
   * (mdsync_limit_notice), but still relay unchanged. */
  {
    int limit_rc = METADATA_LIMIT_OK;

    if (value)
      limit_rc = metadata_check_received(target_client, target_channel,
                                         is_channel, NULL, key, value);

    if (limit_rc != METADATA_LIMIT_OK) {
      mdsync_limit_notice(cptr, target, key,
                          metadata_limit_why(limit_rc,
                                             metadata_target_holder(target_client,
                                                                    is_channel)));
    } else {
      /* A delete line carries no visibility: told as the entry it
       * removes was visible, and to nobody when there was none. */
      struct MetadataEntry *was = (value || !target_client)
                                  ? NULL : metadata_get_client(target_client, key);
      int nvis = was ? was->visibility : visibility;
      /* The entry a value replaces (metadata_notify_subscribers_change()). */
      struct MetadataEntry *cur = (value && target_client)
                                  ? metadata_get_client(target_client, key) : NULL;
      int ovis = cur ? cur->visibility : -1;

      /* Apply the change with visibility (a user target: a channel's
       * row returned above).  metadata_set_client() persists
       * PERMANENTLY for authed users (metadata_account_set_permanent),
       * and applies nothing when the store refuses it. */
      int applied = !target_client
                    || metadata_set_client(target_client, key, value,
                                           visibility) == 0;

      /* Logged in, with no store: noted as the store would stamp it. */
      if (applied && target_client && cli_user(target_client))
        md_mem_note_now(cli_user(target_client)->account, key, value,
                        visibility);

      /* Notify local subscribers (vis-aware -- see
       * metadata_notify_subscribers), of a change applied here. */
      if (applied && (value || was))
        metadata_notify_subscribers_change(target, key, value, nvis, ovis,
                                           NULL);
    }
  }

  /* Propagate to other servers regardless of whether this server
   * applied the change locally (see the comment above). */
  if (value) {
    sendcmdto_serv_butone_v3(sptr, CMD_METADATA, cptr, "%s %s %s :%s",
                          target, key,
                          visibility == METADATA_VIS_PRIVATE ? "P" : "*",
                          value);
  } else {
    sendcmdto_serv_butone_v3(sptr, CMD_METADATA, cptr, "%s %s",
                          target, key);
  }

  return 0;
}
