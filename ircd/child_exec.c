/*
 * IRC - Internet Relay Chat, ircd/child_exec.c
 *
 * The setup of a child between fork() and exec (include/child_exec.h),
 * lifted from conf_precheck.c.  Standalone: no ircd header.
 */
#include "config.h"

#include "child_exec.h"

#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#ifndef NSIG
#define NSIG 65
#endif

/* Close every descriptor from \a from up.  One close() per number up to
 * the hard limit costs the server a blocked loop in proportion to it (300
 * ms and more at 524288); closefrom() or Linux's close_range() is one
 * call.  The BSDs and Solaris are named here as well as tested for: a
 * configure that was not regenerated does not define HAVE_CLOSEFROM. */
static void close_from(int from)
{
#if defined(HAVE_CLOSEFROM) || defined(__FreeBSD__) || defined(__OpenBSD__) \
    || defined(__NetBSD__) || defined(__DragonFly__) || defined(__sun)
  closefrom(from);
#else
  int fd, max;

#if defined(__linux__) && defined(SYS_close_range)
  if (syscall(SYS_close_range, (unsigned)from, ~0U, 0U) == 0)
    return;
#endif
  max = (int)sysconf(_SC_OPEN_MAX);
  if (max < 0 || max > 1048576)
    max = 1048576;
  for (fd = from; fd < max; fd++)
    close(fd);
#endif
}

void child_exec_prepare(int keep_upto_fd)
{
  static const struct rlimit no_core = { 0, 0 };
  struct sigaction dfl;
  sigset_t none;
  int sig;

  /* The server's handlers write to its signal pipe: none of them may run
   * here.  Then a process group of its own, so a timeout kills whatever
   * the child leaves behind, and a group signal for the server does not
   * reach it. */
  memset(&dfl, 0, sizeof(dfl));
  dfl.sa_handler = SIG_DFL;
  for (sig = 1; sig < NSIG; sig++)
    sigaction(sig, &dfl, NULL);
  setpgid(0, 0);
  sigemptyset(&none);
  sigprocmask(SIG_SETMASK, &none, NULL);
#ifdef __linux__
  /* The server gone, the child goes: nothing is left to read its
   * records or to kill it at its deadline. */
  prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif
  /* Every descriptor of the server's goes. */
  close_from(keep_upto_fd + 1);
  /* A child that crashes leaves no core file: the server's limit
   * (set_core_limit()) is inherited, and a file that crashes the parser
   * would leave one at every try. */
  setrlimit(RLIMIT_CORE, &no_core);
}
