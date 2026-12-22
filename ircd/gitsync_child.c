/*
 * IRC - Internet Relay Chat, ircd/gitsync_child.c
 *
 * GitSync's sync process (include/gitsync_child.h).  No ircd header: the
 * process is a fresh ircd that has set up nothing but this.
 */
#include "config.h"

#ifdef USE_LIBGIT2

#include "child_spawn.h"
#include "gitsync_child.h"
#include "gitsync_git.h"
#include "gitsync_proto.h"

#include <errno.h>
#include <git2.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/** The least the deadline is taken as, and the most, in seconds, so the
 * alarm() backstop always arms and never waits for hours. */
#define DEADLINE_MIN 30
#define DEADLINE_MAX 3600
/** How long after the deadline the alarm fires: the server's own deadline
 * kills first when it can. */
#define ALARM_GRACE 10

static void hook_phase(void *ctx, const char *phase, const char *where)
{
  (void)ctx;
  gitsync_proto_put_phase(1, phase, where);
}

static void hook_note(void *ctx, enum gitsync_note_level level, int tell,
                      const char *text)
{
  (void)ctx;
  gitsync_proto_put_note(1, level, tell, text);
}

/** Read the request from stdin to EOF.
 * @return its length, -1 on a read error or a request over
 * GITSYNC_REQ_MAX */
static ssize_t read_request(char *buf)
{
  size_t used = 0;

  for (;;) {
    ssize_t n = read(0, buf + used, GITSYNC_REQ_MAX + 1 - used);

    if (n < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (n == 0)
      return (ssize_t)used;
    used += (size_t)n;
    if (used > GITSYNC_REQ_MAX)
      return -1;
  }
}

int gitsync_child_main(void)
{
  static const char by_hand[] = "This mode is the GitSync sync process, "
      "started by the ircd; it is not run by hand.\n";
  static char buf[GITSYNC_REQ_MAX + 1];
  static const struct gitsync_hooks hooks = { hook_phase, hook_note, NULL };
  struct gitsync_req req;
  struct gitsync_res res;
  ssize_t len;
  int their_proto = 0, r, deadline;

  /* The setup a child of the server's does itself, first (child_spawn.h):
   * nothing changes when it is run by hand. */
  child_after_exec();
  if (isatty(0)) {
    if (write(2, by_hand, sizeof(by_hand) - 1) < 0)
      ;                         /* nothing to say it to */
    return 64;
  }
  if ((len = read_request(buf)) < 0)
    return 66;
  r = gitsync_proto_req_decode(buf, (size_t)len, &req, &their_proto);
  if (r == -2) {
    gitsync_proto_put_proto(1, GITSYNC_PROTO);
    return 65;
  }
  if (r < 0)
    return 66;

  /* The backstop: the server kills at its deadline, and this when it
   * cannot (it was busy, or is gone and PDEATHSIG is not here). */
  deadline = req.deadline_s;
  if (deadline < DEADLINE_MIN)
    deadline = DEADLINE_MIN;
  if (deadline > DEADLINE_MAX)
    deadline = DEADLINE_MAX;
  alarm((unsigned)(deadline + ALARM_GRACE));

  /* gitsync_git_sync() sets the network timeouts and the CA file from the
   * request itself. */
  git_libgit2_init();
  memset(&res, 0, sizeof(res));
  gitsync_git_sync(&req, &hooks, &res);
  gitsync_proto_put_result(1, &res);
  gitsync_git_res_free(&res);
  return 0;
}

#endif /* USE_LIBGIT2 */
