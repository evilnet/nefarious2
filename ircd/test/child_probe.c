/*
 * child_probe.c - a child of the server's for child_spawn_cmocka
 *
 * Calls child_after_exec() as each of the server's child modes does
 * first, then writes one line per fact on stdout:
 *
 *   fds_at_start <n> ...  descriptors open before child_after_exec()
 *   fds <n> ...           and after it
 *   pgid_is_pid 0|1
 *   sigpipe dfl|ign|handler
 *   ignored <n> ...       every signal whose disposition is SIG_IGN
 *   sigmask <n> ...       every signal blocked
 *   core_soft <n>|inf, core_hard <n>|inf
 *   pdeathsig <n>         (Linux)
 *   child_of <value>|unset
 *   end
 *
 * A list with nothing in it is the key alone.  With a first argument
 * "sleep" it then sleeps 60 s; with "started" it writes a line "started"
 * first, before child_after_exec(), so a case tells a probe that ran
 * from one that never did; any other argument (the REHASH check's -k -d
 * <dir> -f <file>) is ignored.  A test program: never installed.
 */
#include "config.h"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

#include "child_spawn.h"

#ifndef NSIG
#define NSIG 65
#endif

static int cmp_int(const void *a, const void *b)
{
  int x = *(const int *)a, y = *(const int *)b;

  return x < y ? -1 : x > y;
}

/** The open descriptors, ascending and space-separated, into \a buf. */
static void list_fds(char *buf, size_t len)
{
  int fds[256], n = 0, i;
  size_t used = 0;
#ifdef __linux__
  DIR *d = opendir("/proc/self/fd");

  if (d) {
    struct dirent *de;

    while ((de = readdir(d)) && n < 256) {
      int fd;

      if (de->d_name[0] == '.')
        continue;
      fd = atoi(de->d_name);
      if (fd != dirfd(d))
        fds[n++] = fd;
    }
    closedir(d);
  } else
#endif
  {
    long max = sysconf(_SC_OPEN_MAX);
    int fd;

    if (max < 0 || max > 65536)
      max = 65536;
    for (fd = 0; fd < max && n < 256; fd++)
      if (fcntl(fd, F_GETFD) >= 0)
        fds[n++] = fd;
  }
  qsort(fds, (size_t)n, sizeof(fds[0]), cmp_int);
  buf[0] = '\0';
  for (i = 0; i < n && used < len; i++)
    used += (size_t)snprintf(buf + used, len - used, " %d", fds[i]);
}

static void print_rlim(const char *key, rlim_t v)
{
  if (v == RLIM_INFINITY)
    printf("%s inf\n", key);
  else
    printf("%s %llu\n", key, (unsigned long long)v);
}

int main(int argc, char **argv)
{
  char at_start[2048], now[2048];
  struct sigaction sa;
  struct rlimit rl;
  sigset_t mask;
  const char *v;
  int sig;

  if (argc > 1 && 0 == strcmp(argv[1], "started")
      && write(1, "started\n", 8) != 8)
    return 1;
  /* Before anything opens a descriptor of its own. */
  list_fds(at_start, sizeof(at_start));
  child_after_exec();
  list_fds(now, sizeof(now));

  printf("fds_at_start%s\n", at_start);
  printf("fds%s\n", now);
  printf("pgid_is_pid %d\n", getpgrp() == getpid());
  if (sigaction(SIGPIPE, NULL, &sa) < 0)
    printf("sigpipe ?\n");
  else
    printf("sigpipe %s\n", sa.sa_handler == SIG_DFL ? "dfl"
           : sa.sa_handler == SIG_IGN ? "ign" : "handler");
  printf("ignored");
  for (sig = 1; sig < NSIG; sig++)
    if (sigaction(sig, NULL, &sa) == 0 && sa.sa_handler == SIG_IGN)
      printf(" %d", sig);
  printf("\n");
  sigprocmask(SIG_BLOCK, NULL, &mask);
  printf("sigmask");
  for (sig = 1; sig < NSIG; sig++)
    if (sigismember(&mask, sig) == 1)
      printf(" %d", sig);
  printf("\n");
  if (getrlimit(RLIMIT_CORE, &rl) == 0) {
    print_rlim("core_soft", rl.rlim_cur);
    print_rlim("core_hard", rl.rlim_max);
  }
#ifdef __linux__
  {
    int pdeath = -1;

    prctl(PR_GET_PDEATHSIG, &pdeath, 0, 0, 0);
    printf("pdeathsig %d\n", pdeath);
  }
#endif
  v = getenv(CHILD_SPAWN_ENV);
  printf("child_of %s\n", v ? v : "unset");
  printf("end\n");
  fflush(stdout);
  if (argc > 1 && 0 == strcmp(argv[1], "sleep"))
    sleep(60);
  return 0;
}
