/*
 * webpush_list.c - helpers for WEBPUSH LIST and for UNREGISTER by id.
 *
 * See webpush_list.h.  Kept free of ircd dependencies (libcrypto only)
 * so ircd/test can link it directly.
 */
#include <string.h>

#include <openssl/evp.h>

#include "webpush_list.h"

int webpush_sub_id(const char *endpoint, char *out)
{
  static const char hex[] = "0123456789abcdef";
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned int hash_len = 0;
  EVP_MD_CTX *mdctx;
  int i, ok;

  if (!out)
    return -1;
  out[0] = '\0';
  if (!endpoint)
    return -1;

  mdctx = EVP_MD_CTX_new();
  if (!mdctx)
    return -1;
  ok = EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) == 1
       && EVP_DigestUpdate(mdctx, endpoint, strlen(endpoint)) == 1
       && EVP_DigestFinal_ex(mdctx, hash, &hash_len) == 1
       && hash_len * 2 >= WEBPUSH_SUB_ID_LEN;
  EVP_MD_CTX_free(mdctx);
  if (!ok)
    return -1;

  for (i = 0; i < WEBPUSH_SUB_ID_LEN / 2; i++) {
    out[i * 2] = hex[hash[i] >> 4];
    out[i * 2 + 1] = hex[hash[i] & 0x0f];
  }
  out[WEBPUSH_SUB_ID_LEN] = '\0';
  return 0;
}

static int hexval(char c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

int webpush_sub_id_syntax(const char *s)
{
  int i;

  if (!s)
    return 0;
  for (i = 0; i < WEBPUSH_SUB_ID_LEN; i++)
    if (hexval(s[i]) < 0)
      return 0;
  return s[WEBPUSH_SUB_ID_LEN] == '\0';
}

int webpush_record_field_ok(const char *s)
{
  const unsigned char *p;

  if (!s || !*s || *s == ':')
    return 0;
  for (p = (const unsigned char *)s; *p; p++)
    if (*p <= 0x20 || *p == '|')
      return 0;
  return 1;
}

int webpush_record_endpoint(const char *stored, char *out, size_t outsz)
{
  size_t len;

  if (!out || outsz == 0)
    return -1;
  out[0] = '\0';
  if (!stored)
    return -1;
  len = strcspn(stored, "|");
  if (len == 0 || len >= outsz)
    return -1;
  memcpy(out, stored, len);
  out[len] = '\0';
  return 0;
}
