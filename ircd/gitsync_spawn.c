/*
 * IRC - Internet Relay Chat, ircd/gitsync_spawn.c
 *
 * Starting GitSync's sync process (include/gitsync_spawn.h).  Standalone:
 * no ircd header.
 */
#include "config.h"

#ifdef USE_LIBGIT2

#include "gitsync_spawn.h"
#include "gitsync_child.h"
#include "child_spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

static int set_server_end(int fd)
{
  int fl = fcntl(fd, F_GETFL);

  if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
    return -1;
  fl = fcntl(fd, F_GETFD);
  if (fl < 0 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0)
    return -1;
  return 0;
}

int gitsync_spawn(const char *exe, struct gitsync_proc *proc)
{
  char *argv[3];
  int req[2], rec[2], nul = -1, r, err;
  pid_t pid;

  if (pipe(req) < 0)
    return -1;
  if (pipe(rec) < 0) {
    err = errno;
    close(req[0]);
    close(req[1]);
    errno = err;
    return -1;
  }
  if (set_server_end(req[1]) < 0 || set_server_end(rec[0]) < 0
      || (nul = open("/dev/null", O_WRONLY)) < 0) {
    err = errno;
    close(req[0]);
    close(req[1]);
    close(rec[0]);
    close(rec[1]);
    errno = err;
    return -1;
  }
  argv[0] = (char *)exe;
  argv[1] = (char *)GITSYNC_CHILD_ARG;
  argv[2] = NULL;
  /* Every signal at its default and none blocked, a process group of its
   * own, and nothing of the server's but these three (child_spawn.h). */
  r = child_spawn(&pid, exe, argv, req[0], rec[1], nul);
  err = errno;
  /* Here as well as in the spawn: the group must exist before a kill can
   * name it, also where posix_spawn() returns before the child made it.
   * Once the child has run its exec this fails (EACCES): the spawn made
   * the group by then. */
  if (r == 0)
    setpgid(pid, pid);
  /* The child's ends are closed here, and the server's never reach the
   * child (close-on-exec): EOF arrives when the other side goes. */
  close(nul);
  close(req[0]);
  close(rec[1]);
  if (r < 0) {
    close(req[1]);
    close(rec[0]);
    errno = err;
    return -1;
  }
  proc->pid = pid;
  proc->req_fd = req[1];
  proc->rec_fd = rec[0];
  return 0;
}

int gitsync_kill_pid_ok(pid_t pid)
{
  return pid > 0;
}

void gitsync_kill(const struct gitsync_proc *proc)
{
  /* A pid of 0 is the caller's own group and -1 every process it may
   * signal: an idle struct (zeroed, or -1 for no child) kills nothing. */
  if (!gitsync_kill_pid_ok(proc->pid))
    return;
  kill(-proc->pid, SIGKILL);
  kill(proc->pid, SIGKILL);
}

#endif /* USE_LIBGIT2 */
