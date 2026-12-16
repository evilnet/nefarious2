/*
 * clearmode_t.c - which modes a CLEARMODE takes, what the channel is told
 * and what the other servers are.
 *
 * CLEARMODE #x <letters> removes the modes its letters name.  The channel
 * is told in one MODE and the other servers get the line again, with the
 * letters of what was removed.  Each server that gets it reads the letters
 * by its own table, so a letter that stands for another mode's flag, or a
 * relayed line that names a letter nobody asked for, makes the servers
 * (and services, which read the line too) differ on the channel's modes.
 *
 * m_clearmode.o is linked as the server builds it.  What it calls is
 * stubbed below: the modebuf keeps the plain modes and the extended modes
 * it is handed apart, as the real one does, and the relayed line's letters
 * are kept.
 */
#include "config.h"

#include "channel.h"
#include "client.h"
#include "handlers.h"
#include "hash.h"
#include "ircd.h"
#include "ircd_features.h"
#include "ircd_log.h"
#include "ircd_reply.h"
#include "msg.h"
#include "s_conf.h"
#include "s_debug.h"
#include "send.h"
#include "struct.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct Client me;
int log_inassert;

/* ---------- what the handler did ---------- */

static struct Channel *chan;      /**< the one channel there is */
static unsigned int told_plain;   /**< plain modes the modebuf was handed */
static unsigned int told_ex;      /**< extended modes the modebuf was handed */
static int nflushes;
static char relayed[64];          /**< letters of the line sent on */
static int nrelayed;
static int nreplies;

/* ---------- what m_clearmode.o calls ---------- */

void log_write(enum LogSys subsys, enum LogLevel severity, unsigned int flags,
               const char *fmt, ...)
{
}

void debug(int level, const char *form, ...)
{
}

int feature_bool(enum Feature feat)
{
  return 1;
}

const char *find_quarantine(const char *chname)
{
  return NULL;
}

struct Channel *hSeekChannel(const char *name)
{
  return chan && !strcmp(name, chan->chname) ? chan : NULL;
}

void free_ban(struct Ban *ban)
{
}

void mode_invite_clear(struct Channel *c)
{
}

int need_more_params(struct Client *cptr, const char *cmd)
{
  nreplies++;
  return 0;
}

int protocol_violation(struct Client *cptr, const char *pattern, ...)
{
  nreplies++;
  return 0;
}

int send_reply(struct Client *to, int reply, ...)
{
  nreplies++;
  return 0;
}

void modebuf_init(struct ModeBuf *mbuf, struct Client *source,
                  struct Client *connect, struct Channel *c,
                  unsigned int dest)
{
  memset(mbuf, 0, sizeof(*mbuf));
}

void modebuf_mode(struct ModeBuf *mbuf, unsigned int mode)
{
  told_plain |= mode & ~(MODE_ADD | MODE_DEL);
}

void modebuf_exmode(struct ModeBuf *mbuf, unsigned int mode)
{
  told_ex |= mode & ~(MODE_ADD | MODE_DEL);
}

void modebuf_mode_client(struct ModeBuf *mbuf, unsigned int mode,
                         struct Client *client, int oplevel)
{
}

void modebuf_mode_string(struct ModeBuf *mbuf, unsigned int mode,
                         char *string, int free)
{
}

void modebuf_mode_uint(struct ModeBuf *mbuf, unsigned int mode,
                       unsigned int uint)
{
}

int modebuf_flush(struct ModeBuf *mbuf)
{
  nflushes++;
  return 0;
}

/* do_clearmode() sends "%H %s": the channel, then the letters. */
void sendcmdto_serv_butone(struct Client *from, const char *cmd,
                           const char *tok, struct Client *one,
                           const char *pattern, ...)
{
  va_list vl;

  nrelayed++;
  relayed[0] = '\0';
  if (strcmp(tok, TOK_CLEARMODE) || strcmp(pattern, "%H %s"))
    return;
  va_start(vl, pattern);
  (void)va_arg(vl, struct Channel *);
  snprintf(relayed, sizeof(relayed), "%s", va_arg(vl, const char *));
  va_end(vl);
}

/* ---------- checks ---------- */

static int checks;              /**< checks evaluated */
static int failures;            /**< checks that did not hold */

static void check(int ok, int line, const char *what, const char *about)
{
  checks++;
  if (!ok) {
    failures++;
    printf("FAILED line %d: %s%s%s\n", line, what, about ? " for " : "",
           about ? about : "");
  }
}

#define CHECK(cond) check((cond), __LINE__, #cond, NULL)
#define CHECK_FOR(cond, about) check((cond), __LINE__, #cond, (about))

/* ---------- the world ---------- */

static struct Client peer;      /**< the server the CLEARMODE comes from */
static struct Connection peer_con;

/* The extended modes CLEARMODE has a letter for (channel.h). */
static const struct { unsigned int flag; char letter; } exletters[] = {
  { EXMODE_ADMINONLY, 'a' }, { EXMODE_OPERONLY, 'O' },
  { EXMODE_REGMODERATED, 'M' }, { EXMODE_NONOTICES, 'N' },
  { EXMODE_SSLONLY, 'Z' }, { EXMODE_NOQUITPARTS, 'Q' },
  { EXMODE_NOCTCPS, 'C' }, { EXMODE_NOMULTITARG, 'T' },
  { EXMODE_NOCOLOR, 'c' }, { EXMODE_STRIPCOLOR, 'S' },
};
#define NEXLETTERS (sizeof(exletters) / sizeof(exletters[0]))

/** A fresh #x with plain modes @a mode and extended modes @a exmode. */
static struct Channel *world(unsigned int mode, unsigned int exmode)
{
  free(chan);
  chan = calloc(1, sizeof(*chan) + 2);
  strcpy(chan->chname, "#x");
  chan->creationtime = 1000;
  chan->mode.mode = mode;
  chan->mode.exmode = exmode;
  told_plain = told_ex = 0;
  nflushes = nrelayed = nreplies = 0;
  relayed[0] = '\0';
  return chan;
}

/** CLEARMODE #x @a letters, from the server @a peer. */
static void clearmode(const char *letters)
{
  char name[] = "#x", control[32];
  char *parv[] = { "", name, control, NULL };

  snprintf(control, sizeof(control), "%s", letters);
  ms_clearmode(&peer, &peer, 3, parv);
}

int main(void)
{
  struct Channel *ch;
  unsigned int all = 0;
  size_t i;

  setvbuf(stdout, NULL, _IONBF, 0);

  cli_status(&me) = STAT_ME;
  cli_connect(&peer) = &peer_con;
  con_client(&peer_con) = &peer;
  cli_status(&peer) = STAT_SERVER;
  for (i = 0; i < NEXLETTERS; i++)
    all |= exletters[i].flag;

  /* Every extended letter takes its own mode and no other, the channel
   * is told that mode as an extended one, and the line sent on names
   * that letter alone. */
  for (i = 0; i < NEXLETTERS; i++) {
    char letter[2] = { exletters[i].letter, '\0' };

    ch = world(MODE_TOPICLIMIT | MODE_NOPRIVMSGS, all);
    clearmode(letter);
    CHECK_FOR(ch->mode.exmode == (all & ~exletters[i].flag), letter);
    CHECK_FOR(ch->mode.mode == (MODE_TOPICLIMIT | MODE_NOPRIVMSGS), letter);
    CHECK_FOR(told_ex == exletters[i].flag, letter);
    CHECK_FOR(told_plain == 0, letter);
    CHECK_FOR(nflushes == 1, letter);
    CHECK_FOR(nrelayed == 1 && !strcmp(relayed, letter), letter);
    CHECK_FOR(nreplies == 0, letter);
  }

  /* +Q and +N are two modes: either goes without the other. */
  ch = world(MODE_TOPICLIMIT, EXMODE_NONOTICES | EXMODE_NOQUITPARTS);
  clearmode("Q");
  CHECK(ch->mode.exmode == EXMODE_NONOTICES);
  CHECK(told_ex == EXMODE_NOQUITPARTS);
  CHECK(!strcmp(relayed, "Q"));

  ch = world(MODE_TOPICLIMIT, EXMODE_NONOTICES | EXMODE_NOQUITPARTS);
  clearmode("N");
  CHECK(ch->mode.exmode == EXMODE_NOQUITPARTS);
  CHECK(told_ex == EXMODE_NONOTICES);
  CHECK(!strcmp(relayed, "N"));

  ch = world(MODE_TOPICLIMIT, EXMODE_NONOTICES | EXMODE_NOQUITPARTS);
  clearmode("NQ");
  CHECK(ch->mode.exmode == 0);
  CHECK(told_ex == (EXMODE_NONOTICES | EXMODE_NOQUITPARTS));
  CHECK(!strcmp(relayed, "NQ"));

  /* An extended mode whose bit a plain mode has too (+Z and +t are both
   * 0x20): the plain mode stays and is not named. */
  ch = world(MODE_TOPICLIMIT, EXMODE_SSLONLY);
  clearmode("Z");
  CHECK(ch->mode.exmode == 0);
  CHECK(ch->mode.mode == MODE_TOPICLIMIT);
  CHECK(told_ex == EXMODE_SSLONLY);
  CHECK(told_plain == 0);

  /* A plain mode: the extended ones stay and are not named. */
  ch = world(MODE_TOPICLIMIT | MODE_NOPRIVMSGS, all);
  clearmode("t");
  CHECK(ch->mode.mode == MODE_NOPRIVMSGS);
  CHECK(ch->mode.exmode == all);
  CHECK(told_plain == MODE_TOPICLIMIT);
  CHECK(told_ex == 0);
  CHECK(!strcmp(relayed, "t"));

  /* A mode the channel does not have is not named to the channel; the
   * line sent on still carries the letter, for a server that has it. */
  ch = world(MODE_TOPICLIMIT, EXMODE_NONOTICES);
  clearmode("Q");
  CHECK(ch->mode.exmode == EXMODE_NONOTICES);
  CHECK(told_ex == 0);
  CHECK(!strcmp(relayed, "Q"));

  /* Letters no mode has: nothing happens and nothing is sent on. */
  ch = world(MODE_TOPICLIMIT, all);
  clearmode("?");
  CHECK(ch->mode.exmode == all);
  CHECK(nflushes == 0);
  CHECK(nrelayed == 0);

  printf("%d checks, %d failed\n", checks, failures);
  return failures ? 1 : 0;
}
