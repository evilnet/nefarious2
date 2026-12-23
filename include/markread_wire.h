/*
 * IRC - Internet Relay Chat, include/markread_wire.h
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 1, or (at your option)
 * any later version.
 */
/** @file
 * @brief The MARKREAD parameter forms of draft/read-marker (pure; used by
 * m_markread.c, tested by markread_wire_cmocka).
 *
 * The spec's timestamp parameter "MUST be a literal `*`, or have the
 * format `timestamp=YYYY-MM-DDThh:mm:ss.sssZ`".  A client's set command
 * "MUST NOT be a literal `*`", and a server sends the literal `*` when
 * "there is no known last message read timestamp".
 *
 * Between servers (MR) and in the store a timestamp is Unix time,
 * "seconds.milliseconds" (markread_ts_parse()).
 */
#ifndef INCLUDED_markread_wire_h
#define INCLUDED_markread_wire_h

#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/** What a client's MARKREAD asks for, from its parameters. */
enum MarkreadArg {
  MARKREAD_ARG_GET,      /**< no timestamp: the client get command */
  MARKREAD_ARG_SET,      /**< "timestamp=...": the client set command
                          *   (the timestamp itself is checked after) */
  MARKREAD_ARG_INVALID   /**< anything else, the literal `*` included:
                          *   FAIL MARKREAD INVALID_PARAMS */
};

/** Classify a client MARKREAD from \a parc and its second parameter
 * \a arg (parv[2]).  An empty second parameter counts as none. */
static inline enum MarkreadArg markread_arg_kind(int parc, const char *arg)
{
  if (parc < 3 || !arg || !*arg)
    return MARKREAD_ARG_GET;
  if (strncasecmp(arg, "timestamp=", 10) == 0)
    return MARKREAD_ARG_SET;
  return MARKREAD_ARG_INVALID;
}

/** Whether the server's MARKREAD carries no known timestamp, and so is
 * sent as the literal `*`: \a ts (Unix seconds.millis) is NULL, empty
 * or "*". */
static inline int markread_ts_unknown(const char *ts)
{
  return !ts || !*ts || *ts == '*';
}

/** How far (seconds) past this server's clock another server's marker may
 * be: two servers' clocks differ by a little.  A client's is never past
 * the clock (parse_timestamp_param() in m_markread.c lowers it). */
#define MARKREAD_FUTURE_SKEW 120

/** Most digits in a marker's seconds: year 9999, the last one a client's
 * "YYYY-..." can name, has 12. */
#define MARKREAD_SEC_DIGITS 12

/** Read a marker's timestamp in the form servers send and store: 1 to
 * MARKREAD_SEC_DIGITS digits, a '.', three digits, and nothing else.
 * Markers compare by this number, never as text: "9.000" is older than
 * "1700000000.000".
 * @param[in] ts The timestamp; NULL is not one.
 * @param[out] ms The time in Unix milliseconds, set on 1 only.
 * @return 1 if \a ts has the form, 0 if not. */
static inline int markread_ts_parse(const char *ts, int64_t *ms)
{
  int64_t v = 0;
  int i;

  if (!ts)
    return 0;
  for (i = 0; ts[i] >= '0' && ts[i] <= '9'; i++) {
    if (i >= MARKREAD_SEC_DIGITS)
      return 0;
    v = v * 10 + (ts[i] - '0');
  }
  if (i == 0 || ts[i] != '.')
    return 0;
  ts += i + 1;
  for (i = 0; i < 3; i++) {
    if (ts[i] < '0' || ts[i] > '9')
      return 0;
    v = v * 10 + (ts[i] - '0');
  }
  if (ts[3] != '\0')
    return 0;
  *ms = v;
  return 1;
}

/** Whether \a ts can be a read marker at \a now: markread_ts_parse()
 * reads it, and it is at most MARKREAD_FUTURE_SKEW seconds past \a now.
 * Markers only move forward, so one from far ahead would stay until the
 * clock got there.
 * @param[out] ms As markread_ts_parse(), set on 1 only.
 * @return 1 if it can, 0 if not. */
static inline int markread_ts_usable(const char *ts, time_t now, int64_t *ms)
{
  int64_t v;

  if (!markread_ts_parse(ts, &v)
      || v / 1000 > (int64_t)now + MARKREAD_FUTURE_SKEW)
    return 0;
  *ms = v;
  return 1;
}

/** The context parameter of FAIL MARKREAD INVALID_PARAMS for the client's
 * parameter \a arg: \a arg itself when it can stand as a middle
 * parameter, else "*".  One with a space, or that is empty or starts with
 * ':', would split into two parameters or swallow the description. */
static inline const char *markread_fail_context(const char *arg)
{
  if (!arg || !*arg || *arg == ':' || strchr(arg, ' '))
    return "*";
  return arg;
}

#endif /* INCLUDED_markread_wire_h */
