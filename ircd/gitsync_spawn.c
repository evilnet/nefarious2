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
#include "child_exec.h"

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

/* In the child, between fork() and exec: async-signal-safe calls only.
 * Every signal is blocked on entry (gitsync_spawn()). */
static void run_child(const char *exe, int req_r, int rec_w)
{
  char *argv[3];
  int fd;

  if ((fd = open("/dev/null", O_RDWR)) < 0
      || dup2(req_r, 0) < 0 || dup2(rec_w, 1) < 0 || dup2(fd, 2) < 0)
    _exit(127);
  child_exec_prepare(2);
  argv[0] = (char *)exe;
  argv[1] = (char *)GITSYNC_CHILD_ARG;
  argv[2] = NULL;
  execv(exe, argv);
  _exit(127);
}

int gitsync_spawn(const char *exe, struct gitsync_proc *proc)
{
  int req[2], rec[2], err;
  sigset_t all, old;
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
  if (set_server_end(req[1]) < 0 || set_server_end(rec[0]) < 0) {
    err = errno;
    close(req[0]);
    close(req[1]);
    close(rec[0]);
    close(rec[1]);
    errno = err;
    return -1;
  }
  /* No signal handler of the server's may run in the child before it
   * resets them (child_exec_prepare()). */
  sigfillset(&all);
  sigprocmask(SIG_BLOCK, &all, &old);
  pid = fork();
  if (pid == 0)
    run_child(exe, req[0], rec[1]);
  err = errno;
  /* Here as well as in the child: the group must exist before a kill can
   * name it, whichever of the two runs first. */
  if (pid > 0)
    setpgid(pid, pid);
  sigprocmask(SIG_SETMASK, &old, NULL);
  /* The child's ends are closed here, the server's in the child (it
   * closes everything above 2): EOF arrives when the other side goes. */
  close(req[0]);
  close(rec[1]);
  if (pid < 0) {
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
