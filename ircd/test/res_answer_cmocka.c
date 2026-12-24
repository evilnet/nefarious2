/*
 * res_answer_cmocka.c - proc_answer(): the addresses of a DNS answer count
 * whatever the length of the name asked for (a DNSBL query for an IPv6
 * address is 64 characters before the list's own name).
 *
 * Drives the REAL ircd_res.c (included) and ircd_reslib.c.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cmocka.h>

#include "../ircd_res.c"

int log_inassert;
void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...) {}
void debug(int level, const char *form, ...) {}   /* ircd_alloc.o, --enable-debug */

static unsigned char packet[1024];
static size_t used;

/** Append a name of \a labels labels of nine characters each. */
static void put_name(int labels)
{
  while (labels-- > 0) {
    packet[used++] = 9;
    memcpy(packet + used, "abcdefghi", 9);
    used += 9;
  }
  packet[used++] = 0;
}

/** Append the fixed part of a question (type A, class IN). */
static void put_type(void)
{
  static const unsigned char a_in[] = { 0, 1, 0, 1 };

  memcpy(packet + used, a_in, sizeof(a_in));
  used += sizeof(a_in);
}

/** Read the answer 127.0.0.2 to an A query for a name of \a labels labels.
 * The answer's own name is \a ptr as a compression pointer or, when that is
 * 0, written out in full; the last \a cut bytes are missing. */
static int answer_for(int labels, int ptr, int cut, struct reslist *request)
{
  static const unsigned char rest[] = { 0, 0, 0, 60, 0, 4, 127, 0, 0, 2 };
  HEADER header;

  memset(packet, 0, sizeof(packet));
  memset(&header, 0, sizeof(header));
  request->type = T_A;
  request->want_all = 1;
  header.qdcount = 1;
  header.ancount = 1;
  used = sizeof(HEADER);
  put_name(labels);
  put_type();
  if (ptr) {
    packet[used++] = 0xc0 | (ptr >> 8);
    packet[used++] = ptr & 0xff;
  } else
    put_name(labels);
  put_type();
  memcpy(packet + used, rest, sizeof(rest));
  used += sizeof(rest);
  return proc_answer(request, &header, (char *)packet,
                     (char *)packet + used - cut);
}

static void an_answer_counts_whatever_the_length_of_its_name(void **state)
{
  struct reslist request;
  int labels;

  memset(&request, 0, sizeof(request));
  for (labels = 1; labels <= 25; labels++) {    /* 25: 250 characters */
    assert_int_equal(answer_for(labels, 0, 0, &request), 1);
    assert_int_equal(request.naddrs, 1);
    assert_int_equal(ntohs(request.addrs[0].in6_16[6]), 0x7f00);
    assert_int_equal(ntohs(request.addrs[0].in6_16[7]), 2);
  }
}

/** A name that points at itself or outside the message, and an address the
 * message ends in the middle of, are no answer. */
static void a_malformed_answer_is_refused(void **state)
{
  struct reslist request;
  int self = sizeof(HEADER) + 11 + 4;           /* where the answer starts */

  memset(&request, 0, sizeof(request));
  assert_int_equal(answer_for(1, sizeof(HEADER), 0, &request), 1);
  assert_int_equal(answer_for(1, self, 0, &request), 0);
  assert_int_equal(request.naddrs, 0);
  assert_int_equal(answer_for(1, 0x3fff, 0, &request), 0);
  assert_int_equal(request.naddrs, 0);
  assert_int_equal(answer_for(1, sizeof(HEADER), 1, &request), 0);
  assert_int_equal(request.naddrs, 0);
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(an_answer_counts_whatever_the_length_of_its_name),
    cmocka_unit_test(a_malformed_answer_is_refused),
  };

  return cmocka_run_group_tests(tests, NULL, NULL);
}
