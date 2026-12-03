/*
 * IRC - Internet Relay Chat, ircd/test/ssl_cert_check_cmocka.c
 * Copyright (C) 2026 Nefarious Development
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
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
 * @brief ssl_check_cert_pair(): a certificate and key are loaded the way
 * ssl_init() loads SSL_CERTFILE and SSL_KEYFILE, into a context of their
 * own, before anything replaces the files the server boots from.  A pair
 * that would not load (no key, a key of another certificate, not PEM, no
 * file) is refused with OpenSSL's reason; a pair that would is accepted,
 * whichever order its PEM blocks come in.
 *
 * Links the real ssl.o; the certificates are made here with OpenSSL.
 */
#include "config.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cmocka.h>

#include "client.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "listener.h"
#include "msgq.h"
#include "s_conf.h"
#include "ssl.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

/* ------------------------------------------------------------------ */
/* The ircd around ssl.o                                               */
/* ------------------------------------------------------------------ */

int log_inassert;
struct SSLCertConf *sslCertConfList;

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
  (void)subsys; (void)severity; (void)flags; (void)fmt;
}

void debug(int level, const char *form, ...)
{
  (void)level; (void)form;
}

int feature_bool(enum Feature feat) { (void)feat; return 0; }
const char *feature_str(enum Feature feat) { (void)feat; return ""; }

void sendto_opmask_butone(struct Client *one, unsigned int mask,
                          const char *pattern, ...)
{
  (void)one; (void)mask; (void)pattern;
}

void sendrawto_one(struct Client *to, const char *pattern, ...)
{
  (void)to; (void)pattern;
}

void send_queued(struct Client *to) { (void)to; }

int msgq_mapiov(const struct MsgQ *mq, struct iovec *iov, int count,
                unsigned int *len)
{
  (void)mq; (void)iov; (void)count; (void)len;
  return 0;
}

void add_connection(struct Listener *listener, int fd, void *ssl)
{
  (void)listener; (void)fd; (void)ssl;
}

/* ------------------------------------------------------------------ */
/* Two certificates with their keys, as PEM files                      */
/* ------------------------------------------------------------------ */

static char dir[256];

/** The name of file \a name in the test directory (a static buffer: one
 * per call site is enough, each test uses at most two at once). */
static const char *at(const char *name, char *buf, size_t size)
{
  snprintf(buf, size, "%s/%s", dir, name);
  return buf;
}

static EVP_PKEY *new_key(void)
{
  EVP_PKEY *key = EVP_EC_gen("P-256");

  assert_non_null(key);
  return key;
}

static X509 *new_cert(EVP_PKEY *key, const char *cn)
{
  X509 *cert = X509_new();
  X509_NAME *name;

  assert_non_null(cert);
  name = X509_get_subject_name(cert);
  assert_true(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
              && X509_gmtime_adj(X509_getm_notBefore(cert), 0)
              && X509_gmtime_adj(X509_getm_notAfter(cert), 3600)
              && X509_set_pubkey(cert, key)
              && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                            (const unsigned char *)cn,
                                            -1, -1, 0)
              && X509_set_issuer_name(cert, name)
              && X509_sign(cert, key, EVP_sha256()));
  return cert;
}

/** Write a PEM file of the parts given, in that order: 'c' a certificate,
 * 'k' a key. */
static void write_pem(const char *name, const char *order, X509 *cert,
                      EVP_PKEY *key)
{
  char path[512];
  FILE *fp = fopen(at(name, path, sizeof(path)), "w");

  assert_non_null(fp);
  for (; *order; order++) {
    if (*order == 'c')
      assert_true(PEM_write_X509(fp, cert));
    else
      assert_true(PEM_write_PrivateKey(fp, key, NULL, NULL, 0, NULL, NULL));
  }
  assert_int_equal(0, fclose(fp));
}

static void write_text(const char *name, const char *text)
{
  char path[512];
  FILE *fp = fopen(at(name, path, sizeof(path)), "w");

  assert_non_null(fp);
  fputs(text, fp);
  assert_int_equal(0, fclose(fp));
}

static int group_setup(void **state)
{
  EVP_PKEY *ka, *kb;
  X509 *ca, *cb;

  (void)state;
  strcpy(dir, "ssl_cert_check_test.XXXXXX");
  if (!mkdtemp(dir))
    return -1;
  ka = new_key();
  kb = new_key();
  ca = new_cert(ka, "a.test");
  cb = new_cert(kb, "b.test");
  write_pem("a.pem", "ck", ca, ka);           /* the usual ircd.pem */
  write_pem("a-keyfirst.pem", "kc", ca, ka);  /* as the bed's cert tag */
  write_pem("a-cert.pem", "c", ca, ka);
  write_pem("a-key.pem", "k", ca, ka);
  write_pem("b-key.pem", "k", cb, kb);
  write_text("garbage.pem",
             "-----BEGIN CERTIFICATE-----\n"
             "this is not base64 at all, and not a certificate either\n"
             "-----END CERTIFICATE-----\n");
  X509_free(ca);
  X509_free(cb);
  EVP_PKEY_free(ka);
  EVP_PKEY_free(kb);
  return 0;
}

static int group_teardown(void **state)
{
  static const char *const files[] = { "a.pem", "a-keyfirst.pem",
    "a-cert.pem", "a-key.pem", "b-key.pem", "garbage.pem", NULL };
  char path[512];
  int i;

  (void)state;
  for (i = 0; files[i]; i++)
    unlink(at(files[i], path, sizeof(path)));
  rmdir(dir);
  return 0;
}

/** Check \a cert (and \a key, or NULL) from the test directory. */
static int check(const char *cert, const char *key, char *why, size_t len)
{
  char c[512], k[512];

  why[0] = '\0';
  return ssl_check_cert_pair(at(cert, c, sizeof(c)),
                             key ? at(key, k, sizeof(k)) : NULL, why, len);
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

/** One file with the certificate and its key, as both SSL_CERTFILE and
 * SSL_KEYFILE (the default, ircd.pem): accepted. */
static void combined_file_accepted(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(0, check("a.pem", "a.pem", why, sizeof(why)));
}

/** The key before the certificate in the one file: accepted too. */
static void key_first_accepted(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(0, check("a-keyfirst.pem", "a-keyfirst.pem", why,
                            sizeof(why)));
}

/** The certificate and its key in files of their own: accepted. */
static void separate_files_accepted(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(0, check("a-cert.pem", "a-key.pem", why, sizeof(why)));
}

/** A certificate without its key where the key is read from: the server
 * could not boot on it.  Refused, with a reason. */
static void certificate_without_key_refused(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(-1, check("a-cert.pem", "a-cert.pem", why, sizeof(why)));
  assert_true(why[0] != '\0');
}

/** A certificate with another certificate's key: refused. */
static void mismatched_key_refused(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(-1, check("a-cert.pem", "b-key.pem", why, sizeof(why)));
  assert_true(why[0] != '\0');
}

/** PEM markers around something that is no certificate: refused. */
static void garbage_refused(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(-1, check("garbage.pem", "a-key.pem", why, sizeof(why)));
  assert_true(why[0] != '\0');
}

/** A file that does not exist: refused. */
static void missing_file_refused(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(-1, check("nothing-here.pem", "a-key.pem", why,
                             sizeof(why)));
  assert_true(why[0] != '\0');
  assert_int_equal(-1, check("a-cert.pem", "nothing-here.pem", why,
                             sizeof(why)));
  assert_true(why[0] != '\0');
}

/** No key file (a certificate file the server context does not boot
 * from): the chain alone must load. */
static void chain_only_check(void **state)
{
  char why[256];

  (void)state;
  assert_int_equal(0, check("a-cert.pem", NULL, why, sizeof(why)));
  assert_int_equal(-1, check("garbage.pem", NULL, why, sizeof(why)));
  assert_true(why[0] != '\0');
}

/** A refusal leaves nothing behind in OpenSSL's error queue for the next
 * caller to misreport, and a short reason buffer is not overrun. */
static void refusal_leaves_no_error_queue(void **state)
{
  char why[8];

  (void)state;
  assert_int_equal(-1, check("a-cert.pem", "b-key.pem", why, sizeof(why)));
  assert_true(strlen(why) < sizeof(why));
  assert_int_equal(0, ERR_peek_error());
}

int main(void)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test(combined_file_accepted),
    cmocka_unit_test(key_first_accepted),
    cmocka_unit_test(separate_files_accepted),
    cmocka_unit_test(certificate_without_key_refused),
    cmocka_unit_test(mismatched_key_refused),
    cmocka_unit_test(garbage_refused),
    cmocka_unit_test(missing_file_refused),
    cmocka_unit_test(chain_only_check),
    cmocka_unit_test(refusal_leaves_no_error_queue),
  };

  return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
