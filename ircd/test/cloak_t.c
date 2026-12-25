/*
 * cloak_t.c - what a client's cloaked host is made from.
 *
 * s_user.c is included, compiled with -ffunction-sections and linked with
 * --gc-sections, so only user_setcloaked() and what it calls are kept.
 */
#include "../s_user.c"

#include <stdio.h>

int feature_int(enum Feature feat)
{
  return feat == FEAT_HOST_HIDING_STYLE ? 2 : 0;
}

/* A cloak says which of the makers it came from. */
char *hidehost_ipv4(struct irc_in_addr *ip) { return "cloak.of.ipv4"; }
char *hidehost_ipv6(struct irc_in_addr *ip) { return "cloak:of:ipv6"; }
char *hidehost_normalhost(char *host, int components) { return "cloak.of.a.name"; }
int client_get_hidehostcomponents(const struct Client *cptr) { return 1; }

int ircd_snprintf(struct Client *dest, char *buf, size_t buf_len,
                  const char *format, ...)
{
  va_list vl;
  int n;

  va_start(vl, format);
  n = vsnprintf(buf, buf_len, format, vl);
  va_end(vl);
  return n;
}

/* The cloak of a client with this address and real host, whose connection
 * (its server's link, for another server's client) is from elsewhere. */
static int cloaked(const char *ip, const char *realhost, const char *cloak)
{
  static struct Client cli;
  static struct Connection con;
  static struct User user;
  int ok;

  memset(&cli, 0, sizeof(cli));
  memset(&con, 0, sizeof(con));
  memset(&user, 0, sizeof(user));
  cli_magic(&cli) = CLIENT_MAGIC;
  con_magic(&con) = CONNECTION_MAGIC;
  cli_connect(&cli) = &con;
  cli_user(&cli) = &user;
  strcpy(cli_sock_ip(&cli), "192.0.2.1");
  ircd_aton(&cli_ip(&cli), ip);
  strcpy(user.realhost, realhost);
  strcpy(user.host, "fake.host.test");
  user_setcloaked(&cli);
  ok = !strcmp(user.cloakhost, cloak);
  printf("%s: %s at %s is cloaked as %s\n", ok ? "PASS" : "FAIL", realhost,
         ip, user.cloakhost);
  return !ok;
}

int main(void)
{
  return cloaked("198.51.100.7", "198.51.100.7", "cloak.of.ipv4")
         + cloaked("2001:db8::7", "2001:db8::7", "cloak:of:ipv6")
         /* IAuth gave it another address, and no host */
         + cloaked("198.51.100.7", "203.0.113.9", "cloak.of.ipv4")
         /* its server gave no address for it */
         + cloaked("::", "203.0.113.9", "cloak.of.ipv4")
         + cloaked("198.51.100.7", "host.isp.test", "cloak.of.a.name");
}
