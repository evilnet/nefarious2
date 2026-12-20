/*
 * IRC - Internet Relay Chat, ircd/server_flags.c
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
 * @brief The flag letters this server announces in its own SERVER line.
 */
#include "config.h"

#include "server_flags.h"

/** Append @a c to @a buf, which holds @a *len characters of @a size. */
static void put(char *buf, size_t size, size_t *len, char c)
{
  if (*len + 1 < size)
    buf[(*len)++] = c;
}

/** See include/server_flags.h. */
const char *server_own_flags(char *buf, size_t size, int hub, int oplevels,
                             int message_tags)
{
  size_t len = 0;

  if (!buf || !size)
    return buf;
  put(buf, size, &len, '+');
  if (hub)
    put(buf, size, &len, 'h');
  put(buf, size, &len, '6');
  if (oplevels)
    put(buf, size, &len, 'o');
  put(buf, size, &len, 'v');
  put(buf, size, &len, 'F');
  if (message_tags)
    put(buf, size, &len, 'H');
  put(buf, size, &len, 'N');
  put(buf, size, &len, 'S');
  /* The servers behind us follow a relayed N by the session id on it,
   * and we send that only with the compact tags, as the hold mark. */
  if (message_tags)
    put(buf, size, &len, 'K');
  /* The linking side's yield rule: it yields to a relayed N, which the
   * servers behind it follow by the same tags (K), and its PING after the
   * swap asks across the server between. */
  if (message_tags)
    put(buf, size, &len, 'Y');
  buf[len] = '\0';
  return buf;
}
