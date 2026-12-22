/*
 * IRC - Internet Relay Chat, ircd/test/conf_precheck_cmocka.c
 *
 * The REHASH precheck: a fresh "ircd -k" run on the configuration, before
 * the running one is discarded (conf_precheck_run()).  The binary is a
 * shell script here, which stands in for each way the check can end, or
 * child_probe (child_probe.c, built beside this suite: the suite fails,
 * not skips, when it is missing), which reports what the check's process
 * holds once its first statement (child_after_exec()) has run.
 */
#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cmocka.h>

#include "child_spawn.h"
#include "conf_precheck.h"

static char script[64];
static char probe_dir[1024];    /* where the suite and child_probe are */
static char probe[1100];        /* child_probe, resolved */

/** The value of the probe's line @a key ("" for a key alone on its line),
 * or "<missing>".  Each call has a buffer of its own among 4. */
static const char *field(const char *report, const char *key)
{
  static char vals[4][512];
  static int next;
  size_t klen = strlen(key);
  const char *p = report;
  char *out = vals[next++ % 4];

  while (p && *p) {
    if (0 == strncmp(p, key, klen) && (p[klen] == ' ' || p[klen] == '\n')) {
      const char *v = p + klen + (p[klen] == ' ');
      size_t n = strcspn(v, "\n");

      if (n >= sizeof(vals[0]))
        n = sizeof(vals[0]) - 1;
      memcpy(out, v, n);
      out[n] = '\0';
      return out;
    }
    p = strchr(p, '\n');
    if (p)
      p++;
  }
  return "<missing>";
}

/** The descriptors this process holds. */
static int count_fds(void)
{
  long max = sysconf(_SC_OPEN_MAX);
  int fd, n = 0;

  if (max < 0 || max > 65536)
    max = 65536;
  for (fd = 0; fd < max; fd++)
    if (fcntl(fd, F_GETFD) >= 0)
      n++;
  return n;
}

/** Whether posix_spawn() here reports a binary that cannot be run as its
 * own error, as child_spawn() then does (glibc: ENOENT), rather than as
 * a child's exit status 127. */
static int exec_failure_is_reported(const char *exe)
{
  char *argv[2];
  int nul, r, st;
  pid_t pid;

  argv[0] = (char *)exe;
  argv[1] = NULL;
  nul = open("/dev/null", O_RDWR);
  assert_true(nul >= 0);
  r = child_spawn(&pid, exe, argv, nul, nul, nul);
  close(nul);
  if (r < 0)
    return 1;
  assert_int_equal(waitpid(pid, &st, 0), pid);
  return 0;
}

/* Write @a body as an executable /bin/sh script. */
static void make_script(const char *body)
{
  FILE *f;

  snprintf(script, sizeof(script), "/tmp/conf_precheck_%ld.sh", (long)getpid());
  f = fopen(script, "w");
  assert_non_null(f);
  fprintf(f, "#!/bin/sh\n%s\n", body);
  fclose(f);
  assert_int_equal(chmod(script, 0700), 0);
}

static int teardown(void **state)
{
  (void)state;
  unlink(script);
  return 0;
}

static long now_ms(void)
{
  struct timeval tv;

  gettimeofday(&tv, NULL);
  return tv.tv_sec * 1000L + tv.tv_usec / 1000;
}

/* "ircd -k" with errors exits 7 (init_conf() failed): the errors are what
 * it printed. */
static void errors_are_reported(void **state)
{
  char out[512];

  (void)state;
  make_script("echo 'Config parse error in file ircd.conf on line 3: syntax error' >&2\n"
              "exit 7");
  assert_int_equal(conf_precheck_run(script, "/tmp", "ircd.conf", 5000,
                                     out, sizeof(out)),
                   CONF_PRECHECK_ERRORS);
  assert_non_null(strstr(out, "on line 3: syntax error"));
}

static void a_clean_file_passes(void **state)
{
  char out[512];

  (void)state;
  make_script("echo 'Configuration file ircd.conf checked okay.' >&2\nexit 0");
  assert_int_equal(conf_precheck_run(script, "/tmp", "ircd.conf", 5000,
                                     out, sizeof(out)),
                   CONF_PRECHECK_OK);
}

/* The binary is run as "<exe> -k -d <dpath> -f <conf>". */
static void the_arguments(void **state)
{
  char out[512];

  (void)state;
  make_script("echo \"$#:$1:$2:$3:$4:$5\"");
  assert_int_equal(conf_precheck_run(script, "/some/dir", "x.conf", 5000,
                                     out, sizeof(out)),
                   CONF_PRECHECK_OK);
  assert_string_equal(out, "5:-k:-d:/some/dir:-f:x.conf\n");
}

/* Any other end is a failure (the rehash is abandoned), and a last line
 * says how it ended. */
static void other_ends_fail(void **state)
{
  char out[512];

  (void)state;
  make_script("exit 4");          /* The check could not read its config file. */
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_non_null(strstr(out, "it exited with status 4"));
  make_script("kill -KILL $$");   /* the OOM killer, or an operator */
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_non_null(strstr(out, "it died of signal 9"));
}

/* A binary that cannot be run is one failure: the check could not be
 * started, and the text names posix_spawn() and its error where the C
 * library reports it so (glibc), else says how the child ended (exit
 * status 127).  No child is left, and no descriptor. */
static void precheck_missing_binary_says_posix_spawn(void **state)
{
  char out[512], want[160];
  int n0, st;

  (void)state;
  n0 = count_fds();
  assert_int_equal(conf_precheck_run("/nonexistent/ircd", "/tmp", "c", 5000,
                                     out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_int_equal(count_fds(), n0);
  assert_int_equal(waitpid(-1, &st, WNOHANG), -1);   /* nothing left */
  if (exec_failure_is_reported("/nonexistent/ircd")) {
    snprintf(want, sizeof(want), "it could not be started: posix_spawn(): "
             "%s\n", strerror(ENOENT));
    assert_string_equal(out, want);
  } else {
    print_message("    the C library reports it as an exit status\n");
    assert_non_null(strstr(out, "it could not be run (/nonexistent/ircd: "
                                "exit status 127)"));
  }
}

/* A process limit: the spawn fails, and the reason is given. */
static void a_failed_spawn_says_why(void **state)
{
  char out[512];
  struct rlimit old, none = { 0, 0 };

  (void)state;
  if (getuid() == 0)
    skip();                     /* root is not held to RLIMIT_NPROC */
  make_script("exit 0");
  assert_int_equal(getrlimit(RLIMIT_NPROC, &old), 0);
  none.rlim_max = old.rlim_max;
  assert_int_equal(setrlimit(RLIMIT_NPROC, &none), 0);
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out,
                                     sizeof(out)),
                   CONF_PRECHECK_FAILED);
  setrlimit(RLIMIT_NPROC, &old);
  assert_non_null(strstr(out, "it could not be started: posix_spawn(): "));
}

/* Closing the server's descriptors does not cost one close() per number
 * up to a large hard limit. */
static void a_large_descriptor_limit_is_quick(void **state)
{
  char out[512];
  struct rlimit old, big;
  long t0;

  (void)state;
  assert_int_equal(getrlimit(RLIMIT_NOFILE, &old), 0);
  /* 524288, as on the review's server, where it can be raised to (as
   * root); else as high as the hard limit goes. */
  big.rlim_cur = big.rlim_max = 524288;
  if (setrlimit(RLIMIT_NOFILE, &big) != 0) {
    big = old;
    big.rlim_cur = old.rlim_max;
    if (big.rlim_cur == RLIM_INFINITY || big.rlim_cur > 1048576)
      big.rlim_cur = 1048576;
    if (big.rlim_cur < 65536 || setrlimit(RLIMIT_NOFILE, &big) != 0)
      skip();
  }
  make_script("exit 0");
  t0 = now_ms();
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out,
                                     sizeof(out)),
                   CONF_PRECHECK_OK);
  t0 = now_ms() - t0;
  setrlimit(RLIMIT_NOFILE, &old);
  assert_true(t0 < 150);
}

/* A check that dies of a signal fails.  Its output is kept, and a last
 * line says how it ended. */
static void a_crash_fails(void **state)
{
  char out[512], small[24];

  (void)state;
  /* No core file: the script sets the limit the real check sets as its
   * first statement (child_after_exec()). */
  make_script("ulimit -c 0; echo 'reading ircd.conf'; kill -SEGV $$");
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_non_null(strstr(out, "reading ircd.conf\nit died of signal 11"));
  make_script("ulimit -c 0; kill -ABRT $$");   /* an assert() */
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  /* No room: the note goes over the tail of the output. */
  make_script("echo 0123456789012345678901234567890123456789; exit 4");
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, small,
                                     sizeof(small)),
                   CONF_PRECHECK_FAILED);
  assert_int_equal(strlen(small), sizeof(small) - 1);
  assert_non_null(strstr(small, "status 4"));
  /* Room for the note: it starts a line of its own over the tail. */
  make_script("echo 01234567890123456789012345678901234567890123456789; exit 4");
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, 40),
                   CONF_PRECHECK_FAILED);
  assert_int_equal(strlen(out), 39);
  assert_non_null(strstr(out, "\nit exited with status 4\n"));
  make_script("kill -TERM $$");   /* a stop */
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_non_null(strstr(out, "it died of signal 15"));
}

/* SIGCHLD ignored (the kqueue engine): the check is still waited for,
 * and the disposition is restored. */
static void sigchld_ignored_is_still_waited_for(void **state)
{
  char out[512];
  struct sigaction ign, now;

  (void)state;
  memset(&ign, 0, sizeof(ign));
  ign.sa_handler = SIG_IGN;
  sigemptyset(&ign.sa_mask);
  assert_int_equal(sigaction(SIGCHLD, &ign, NULL), 0);
  make_script("echo 'on line 3: syntax error'; exit 7");
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_ERRORS);
  assert_int_equal(sigaction(SIGCHLD, NULL, &now), 0);
  assert_true(now.sa_handler == SIG_IGN);
  ign.sa_handler = SIG_DFL;
  sigaction(SIGCHLD, &ign, NULL);
}

/* A check that does not end in time is killed and reaped, and fails. */
static void a_hung_check_is_killed(void **state)
{
  char out[512];
  long t0;
  int st;

  (void)state;
  make_script("exec sleep 30");
  t0 = now_ms();
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 300, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_true(now_ms() - t0 < 3000);
  assert_non_null(strstr(out, "it did not finish in 300 ms"));
  assert_int_equal(waitpid(-1, &st, WNOHANG), -1);   /* nothing left */
  /* Closing its output does not end the wait early either. */
  make_script("exec >&- 2>&-; exec sleep 30");
  t0 = now_ms();
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 300, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_true(now_ms() - t0 < 3000);
  assert_int_equal(waitpid(-1, &st, WNOHANG), -1);
}

/** A check that keeps writing is still killed at the deadline. */
static void continuous_output_times_out(void **state)
{
  char out[512];
  long t0;
  int st;

  (void)state;
  make_script("yes flooding &\nwriter=$!\nsleep 4\nkill \"$writer\"");
  t0 = now_ms();
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 500, out, sizeof(out)),
                   CONF_PRECHECK_FAILED);
  assert_true(now_ms() - t0 < 3000);
  assert_non_null(strstr(out, "flooding\n"));
  assert_non_null(strstr(out, "it did not finish in 500 ms"));
  assert_int_equal(waitpid(-1, &st, WNOHANG), -1);
}

/* A process the check left behind holding its output does not hold the
 * server: the check's own status is what counts, and what it left is
 * killed with it (its process group). */
static void a_leftover_process_does_not_hold_the_wait(void **state)
{
  char out[512];
  long t0;

  (void)state;
  make_script("echo 'Config parse error in file c on line 2: x' >&2\n"
              "sleep 30 &\nexit 7");
  t0 = now_ms();
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 5000, out, sizeof(out)),
                   CONF_PRECHECK_ERRORS);
  assert_true(now_ms() - t0 < 2000);
  assert_non_null(strstr(out, "on line 2"));
}

/* More output than the buffer holds is read to the end (the check never
 * blocks on a full pipe) and cut. */
static void long_output_is_cut(void **state)
{
  char out[64];

  (void)state;
  make_script("i=0; while [ $i -lt 4000 ]; do echo 'Config parse error in file a on line 1: x' >&2; i=$((i+1)); done; exit 7");
  assert_int_equal(conf_precheck_run(script, "/tmp", "c", 10000, out, sizeof(out)),
                   CONF_PRECHECK_ERRORS);
  assert_int_equal(strlen(out), sizeof(out) - 1);
}

/** The check gets none of the server's descriptors. */
static void descriptors_are_not_inherited(void **state)
{
  char out[512], conf[16];
  int p[2];

  (void)state;
  assert_int_equal(pipe(p), 0);
  snprintf(conf, sizeof(conf), "%d", p[1]);
  make_script("if [ -e /proc/self/fd/1 ]; then dir=/proc/self/fd\n"
              "elif [ -e /dev/fd/1 ]; then dir=/dev/fd\n"
              "else echo unavailable; exit 0; fi\n"
              "if [ -e \"$dir/$5\" ]; then echo open; else echo closed; fi");
  assert_int_equal(conf_precheck_run(script, "/tmp", conf, 5000, out, sizeof(out)),
                   CONF_PRECHECK_OK);
  close(p[0]);
  close(p[1]);
  if (!strcmp(out, "unavailable\n"))
    skip();
  assert_string_equal(out, "closed\n");
}

/* The check's process holds 0, 1 and 2 only (/dev/null, and the output
 * pipe twice), none of the server's: a decoy stands for them, open
 * without close-on-exec as most of the server's are.  Where the spawn
 * closes descriptors they are gone before the check's first statement. */
static void precheck_child_holds_only_its_fds(void **state)
{
  enum conf_precheck_result res;
  char out[4096];
  int decoy;

  (void)state;
  decoy = open("/dev/null", O_RDONLY);
  assert_true(decoy > 2);
  res = conf_precheck_run(probe, "/tmp", "c", 5000, out, sizeof(out));
  close(decoy);
  assert_int_equal(res, CONF_PRECHECK_OK);
  assert_string_equal(field(out, "end"), "");
  if (child_spawn_closes_fds)
    assert_string_equal(field(out, "fds_at_start"), "0 1 2");
  assert_string_equal(field(out, "fds"), "0 1 2");
}

/* A check that crashes leaves no core file, whatever the server's own
 * limit: the check's first statement sets both of its limits to 0. */
static void a_check_leaves_no_core(void **state)
{
  enum conf_precheck_result res;
  struct rlimit old, rl;
  char out[4096];

  (void)state;
  assert_int_equal(getrlimit(RLIMIT_CORE, &old), 0);
  if (old.rlim_max == 0)
    skip();                     /* 0 kept cannot be told from 0 set */
  rl = old;
  rl.rlim_cur = rl.rlim_max;    /* as set_core_limit() does */
  assert_int_equal(setrlimit(RLIMIT_CORE, &rl), 0);
  res = conf_precheck_run(probe, "/tmp", "c", 5000, out, sizeof(out));
  setrlimit(RLIMIT_CORE, &old);
  assert_int_equal(res, CONF_PRECHECK_OK);
  assert_string_equal(field(out, "core_soft"), "0");
  assert_string_equal(field(out, "core_hard"), "0");
}

/* ---- Which binary the check runs (conf_precheck_started(),
 * conf_precheck_binary()).  Files in a directory of their own stand in
 * for /proc/self/exe, the file the server was started as, and SPATH. ---- */

static char bdir[64], b_image[96], b_self[96], b_other[96], b_spath[96];

static void put_file(const char *path, int mode)
{
  FILE *f = fopen(path, "w");

  assert_non_null(f);
  fprintf(f, "#!/bin/sh\nexit 0\n");
  fclose(f);
  assert_int_equal(chmod(path, mode), 0);
}

/* image: the server's binary.  self: another name of the same file, as
 * /proc/self/exe is.  other: another program (what /proc/self/exe names
 * under valgrind).  spath: a third program. */
static int binary_setup(void **state)
{
  char made[64], real[PATH_MAX];

  snprintf(made, sizeof(made), "/tmp/conf_precheck_bin_XXXXXX");
  assert_non_null(mkdtemp(made));
  assert_non_null(realpath(made, real));        /* /tmp may be a link */
  assert_true(strlen(real) < sizeof(bdir));
  strcpy(bdir, real);
  (void)state;
  snprintf(b_image, sizeof(b_image), "%s/image", bdir);
  snprintf(b_self, sizeof(b_self), "%s/self", bdir);
  snprintf(b_other, sizeof(b_other), "%s/other", bdir);
  snprintf(b_spath, sizeof(b_spath), "%s/spath", bdir);
  put_file(b_image, 0700);
  put_file(b_other, 0700);
  put_file(b_spath, 0700);
  assert_int_equal(link(b_image, b_self), 0);
  conf_precheck_started(NULL);
  return 0;
}

static int binary_teardown(void **state)
{
  (void)state;
  unlink(b_image);
  unlink(b_self);
  unlink(b_other);
  unlink(b_spath);
  rmdir(bdir);
  conf_precheck_started(NULL);
  return 0;
}

/* Started from a file that is not SPATH (a copy, the build tree, a
 * versioned name): the server's own image does the check. */
static void started_as_its_own_image_uses_self(void **state)
{
  (void)state;
  conf_precheck_started(b_image);
  assert_ptr_equal(conf_precheck_binary(b_self, b_spath), b_self);
}

/* Started by a name that cannot be found again, from SPATH (a restart
 * execs SPATH with the first argv[0]): its own image. */
static void spath_is_its_image_uses_self(void **state)
{
  (void)state;
  conf_precheck_started("ircd");        /* no directory: not looked up */
  assert_ptr_equal(conf_precheck_binary(b_self, b_image), b_self);
  conf_precheck_started(NULL);
  assert_ptr_equal(conf_precheck_binary(b_self, b_image), b_self);
}

/* Under valgrind /proc/self/exe is valgrind's tool: the file the server
 * was started as does the check, whatever is at SPATH. */
static void self_is_another_program_uses_the_started_file(void **state)
{
  (void)state;
  conf_precheck_started(b_image);
  assert_string_equal(conf_precheck_binary(b_other, b_spath), b_image);
}

/* Nothing says which file the server is: SPATH. */
static void nothing_known_uses_spath(void **state)
{
  (void)state;
  conf_precheck_started("ircd");
  assert_ptr_equal(conf_precheck_binary(b_other, b_spath), b_spath);
  conf_precheck_started(NULL);
  assert_ptr_equal(conf_precheck_binary(b_other, b_spath), b_spath);
  /* started as a file that is gone, or that cannot be executed */
  conf_precheck_started("/tmp/conf_precheck_no_such_file");
  assert_ptr_equal(conf_precheck_binary(b_other, b_spath), b_spath);
  assert_int_equal(chmod(b_image, 0600), 0);
  conf_precheck_started(b_image);
  assert_ptr_equal(conf_precheck_binary(b_other, b_spath), b_spath);
}

/* No /proc: the file the server was started as, else SPATH. */
static void without_self_uses_the_started_file(void **state)
{
  (void)state;
  conf_precheck_started(b_image);
  assert_string_equal(conf_precheck_binary("/tmp/conf_precheck_no_proc/exe",
                                           b_spath), b_image);
  conf_precheck_started(NULL);
  assert_ptr_equal(conf_precheck_binary("/tmp/conf_precheck_no_proc/exe",
                                        b_spath), b_spath);
}

/* argv[0] relative to where the server was started is kept as the file
 * it named then: main() changes directory afterwards. */
static void a_relative_start_is_resolved_at_once(void **state)
{
  char cwd[256];

  (void)state;
  assert_non_null(getcwd(cwd, sizeof(cwd)));
  assert_int_equal(chdir(bdir), 0);
  conf_precheck_started("./image");
  assert_int_equal(chdir("/"), 0);
  assert_ptr_equal(conf_precheck_binary(b_self, b_spath), b_self);
  assert_string_equal(conf_precheck_binary(b_other, b_spath), b_image);
  assert_int_equal(chdir(cwd), 0);
}

static int group_setup(void **state)
{
  char path[1100];

  (void)state;
  snprintf(path, sizeof(path), "%s/child_probe", probe_dir);
  if (!realpath(path, probe) || access(probe, X_OK) != 0) {
    print_error("%s is missing: build it first (make conf_precheck_cmocka "
                "in ircd/test builds it); this suite does not skip without "
                "it.\n", path);
    return -1;
  }
  return 0;
}

int main(int argc, char **argv)
{
  const struct CMUnitTest tests[] = {
    cmocka_unit_test_teardown(errors_are_reported, teardown),
    cmocka_unit_test_teardown(a_clean_file_passes, teardown),
    cmocka_unit_test_teardown(the_arguments, teardown),
    cmocka_unit_test_teardown(other_ends_fail, teardown),
    cmocka_unit_test_teardown(precheck_missing_binary_says_posix_spawn, teardown),
    cmocka_unit_test_teardown(a_failed_spawn_says_why, teardown),
    cmocka_unit_test_teardown(a_large_descriptor_limit_is_quick, teardown),
    cmocka_unit_test_teardown(a_crash_fails, teardown),
    cmocka_unit_test_teardown(sigchld_ignored_is_still_waited_for, teardown),
    cmocka_unit_test_teardown(a_hung_check_is_killed, teardown),
    cmocka_unit_test_teardown(continuous_output_times_out, teardown),
    cmocka_unit_test_teardown(a_leftover_process_does_not_hold_the_wait, teardown),
    cmocka_unit_test_teardown(long_output_is_cut, teardown),
    cmocka_unit_test_teardown(descriptors_are_not_inherited, teardown),
    cmocka_unit_test_teardown(precheck_child_holds_only_its_fds, teardown),
    cmocka_unit_test_teardown(a_check_leaves_no_core, teardown),
    cmocka_unit_test_setup_teardown(started_as_its_own_image_uses_self, binary_setup, binary_teardown),
    cmocka_unit_test_setup_teardown(spath_is_its_image_uses_self, binary_setup, binary_teardown),
    cmocka_unit_test_setup_teardown(self_is_another_program_uses_the_started_file, binary_setup, binary_teardown),
    cmocka_unit_test_setup_teardown(nothing_known_uses_spath, binary_setup, binary_teardown),
    cmocka_unit_test_setup_teardown(without_self_uses_the_started_file, binary_setup, binary_teardown),
    cmocka_unit_test_setup_teardown(a_relative_start_is_resolved_at_once, binary_setup, binary_teardown),
  };
  const char *slash = argc > 0 ? strrchr(argv[0], '/') : NULL;

  /* child_probe is beside the suite, wherever it is run from. */
  if (slash)
    snprintf(probe_dir, sizeof(probe_dir), "%.*s", (int)(slash - argv[0]), argv[0]);
  else
    snprintf(probe_dir, sizeof(probe_dir), ".");
  return cmocka_run_group_tests(tests, group_setup, NULL);
}
