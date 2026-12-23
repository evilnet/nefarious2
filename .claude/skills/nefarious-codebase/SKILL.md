---
name: nefarious-codebase
description: General Nefarious IRCd C codebase reference — Client vs Connection accessor patterns, ircd_strncpy strlcpy semantics and the truncation audit rule, the libkc/curl_multi event adapter and the ircd/kc boundary, persistent-store key folding, ircd.conf block-ordering and syntax gotchas, and the autotools / testnet Docker build and test workflow. Use when editing IRCd C code, chasing accessor or buffer-truncation bugs, or touching config parsing.
---

# Nefarious Codebase Skill

General reference for working in the Nefarious IRCd C codebase: client/connection accessor patterns, the libkc/curl_multi event adapter, config-file parsing rules, and build/test workflow. For the bouncer subsystem see the `bouncer-architecture` skill; for P10 see the `p10-protocol` skill.

## Client / Connection Accessor Patterns

Some state lives on the `Client` struct, some on its `Connection`. Getting the indirection wrong compiles but reads garbage.

- `cli_sock_ip(cli)` → `con_sock_ip(cli_connect(cli))` — on the Connection struct
- `cli_ip(cli)` → `cli->cli_ip` — on the Client struct directly
- `cli_listener(cli)` → `con_listener(cli_connect(cli))` — on the Connection struct
- Confs are SLink lists on the Connection; must be detached properly (ref-counted ConfItems). `det_confs_butmask(client, 0)` detaches all confs (declared in `s_conf.h`).
- `release_listener()` decrements the listener ref count (declared in `listener.h`).
- `HasFlag(cli, FLAG_KILLED)` — there is **no** `IsKilled` macro. `IsDead(cli)` checks `FLAG_DEADSOCKET`.

### String copies — `ircd_strncpy` semantics (since cf09cec)

`ircd_strncpy(dest, src, n)` has **BSD strlcpy semantics** (commit `cf09cec`): `n` is the FULL buffer size, it copies at most `n-1` chars, and always null-terminates. So `ircd_strncpy(buf, src, 5)` copies only 4 chars. Use `sizeof(buf)` or `LEN + 1` (for a `buf[LEN+1]` declaration), never a bare `LEN`.

Audit rule: a bare `LEN` constant where the buffer is `LEN+1`, or a non-NUL-terminated source whose byte-length is passed as `n`, truncates by one char. Scan with a **paren-balanced parse** of each call — single-line grep misses calls whose size arg wraps to the next line. The change left two real stragglers: the `m_account.c` LOC account-accept copy (bare `ACCOUNTLEN`, its size arg wrapped to the next line, so 15-char accounts lost their last char on prod) and the `ircd_geoip.c` MMDB copy (non-NUL-terminated source). Testnet memory: `project_geoip_strncpy_truncation.md`.

## libkc / curl_multi Event Adapter

`ircd_kc_adapter.c` bridges libkc's curl_multi socket API with Nefarious's `ircd_events.h`.

- **FD recycling**: curl closes the DNS socket and opens the TCP socket with the same fd. Use `socket_reattach()` (ircd_events.c) to re-register with epoll — it preserves `gh_ref`/`gh_flags` and is safe during callbacks.
- **`socket_del` during callbacks is UNSAFE**: Nefarious's `event_add` == `event_execute` (synchronous, non-threaded). Calling `socket_del` mid-dispatch tears the socket down while `engine_loop` still holds a `gen_ref`, corrupting the synchronous ET_DESTROY chain. (`socket_del` sets `GEN_DESTROY`; `GEN_ACTIVE` is cleared in `event_execute` (ircd_events.c) on the ET_DESTROY event, and the `gh_flags & GEN_ACTIVE` assertion lives there too.)
- **Simple removal**: defer to a 0-second timer (`TT_RELATIVE, 0`). `timer_run()` executes after `engine_loop`'s event dispatch, once all `gen_ref`s are released.
- **Never `memset` a Socket struct that has pending gen_refs** — it zeroes `gh_ref` and corrupts the synchronous ET_DESTROY event chain.

## The ircd/kc boundary

`ircd/kc/*.c` + `include/kc/*.h` are vendored libkc (formerly the `evilnet/libkc` submodule + GHCR image, merged in-tree 2026-07) and stay **verbatim** — no `#ifdef USE_LIBKC` inside them. They reach the ircd **only** through `kc_event_ops` / `kc_log_ops`; `ircd_kc_adapter.c` is the sole translation layer. Including an ircd header from `kc/` is a build error, enforced by `make check-kc-boundary` (first prerequisite of `ircd/Makefile`'s `build:`, so a plain `make` runs it). If kc code needs something from the ircd, add it to the adapter interface in `include/kc/kc_event.h` — do not reach across.

The webhook listener is **not** part of the vendored client: `ircd/webhook_listener.c` and `ircd/webhook_sig.c` (headers `include/webhook_listener.h`, `include/webhook_sig.h`; they were `kc/kc_webhook*` until 2026-12-16, and the `kc_webhook_*` / `kc_replay_*` names are unchanged) are the ircd's own code on top of `kc_event_ops`. They are edited like any ircd file, may include ircd headers and are outside the guard. They carry no `#ifdef USE_LIBKC` either and stay in `KC_SRC`, so they are built exactly when the client is.

The guard is an **allow-list**, not a deny-list — `<client.h>` and `<stdlib.h>` are structurally identical, so only an explicit permit-set can work. kc code may include, angle-form only: `<kc/…>`, `<curl/…>`, `<openssl/…>`, `<jansson.h>`, `<sys/…> <arpa/…> <netinet/…> <net/…>`, and the C-standard / top-level POSIX headers in `KC_ALLOWED_STD_HDRS` (`ircd/Makefile.in`). Everything else fails — every quoted include, and every angle include naming an ircd header. It covers **both** directories (sources and headers). A new C-library header goes into `KC_ALLOWED_STD_HDRS`; an ircd header never does.

Because the files carry no `#ifdef`, configure gates them at the *source-list* level: `configure.in` substitutes `@KC_SRC@` into `IRCD_SRC` and `@KC_CMOCKA_TESTPROGS@` into the test `CMOCKA_TESTPROGS`, both empty when libkc is not built. Since 2026-09-03 the default is **auto**: libkc builds whenever libcurl and libjansson are found (`--enable-keycloak` = required, `--disable-keycloak` = out). The old OFF default let a plain `./configure` ship an ircd that advertised `draft/webpush` with no transport and no log line (that happened on prod); the ircd now turns the cap off at boot with a CONFIG error when the transport is missing, and `STATS webpush` shows a Delivery line. Adding a `kc/*.c` file or a kc cmocka suite means editing `configure.in`, not the Makefiles.

## Persistent store keys fold names

Channel, nick and account names are case-insensitive under the casemapping, but RocksDB compares bytes. **Every key builder folds the name components it embeds** with `db_casefold_bytes()` (`include/db_casefold.h`, shipped `80c93e2`): `history.c` `build_key` / reply index / msgid-index tail / targets index / quota keys / seek prefixes, `metadata.c` `build_lmdb_key` (target **and** key name) and `build_readmarker_key`, the presence CF's channel half. Msgids, timestamps and session ids are case-sensitive data and stay as written.

- **Never hand-build a key or a seek prefix** with `memcpy` / `ircd_snprintf("%s%c")`; call the builder (`build_key(buf, size, target, NULL, NULL)` yields the `target\0` prefix). A verbatim prefix silently scans an empty range — the 2026-09-02 prod field report (`#linux` vs `#Linux`) was exactly that.
- Names read back from keys are folded. Show clients a live object's spelling (TARGETS uses `FindChannel(...)->chname`); compare stored names with `ircd_strcmp`, never `strcmp`.
- A PM conversation is named from its rows: the nick the other party's newest row carries, else the nick the caller addressed, as long as it is still theirs; when it is not, only the SAME SESSION under its current nick stands in (`replay.c` `pm_other_nick_from_messages` / `replay_pm_display_nick`, 2026-09-24). Every PM row stores both parties' session ids beside the sender's account (`+evilnet.github.io/ssid=` / `rsid=`, server-internal, stripped on playback), and "same session" = same account + same session id (a bouncer primary and its aliases share it). NEVER take a same-account connection outside the session (an alt on a legacy server): an account's connections are not interchangeable (user, 2026-09-24). That lookup is how `Rubin` was listed as `Rub[1]n` on prod.
- `ToLower(c)` indexes its table from `CHAR_MIN`: pass a plain `char`. `ToLower((unsigned char)c)` reads past the table for bytes above 127 (four such sites were fixed in `80c93e2`).
- Existing stores are rewritten once at open by `db_casefold_migrate()` (marker `schema/casefold` in the env's default CF; idempotent without it, so an interrupted run resumes next start). A new name-keyed CF must be added to the `cfs[]` list in `history_init` / `metadata_lmdb_init` with its component mask, plus a case in `ircd/test/db_casefold_cmocka.c` (in-memory fake store, no RocksDB needed).
- Left unfolded on purpose: `bouncer_sessions` (opaque ids), webpush (canonical accounts only), multiline content (msgid keys).
- `by_time` / `by_owner` (the chathistory trim engine's time and owner indexes, 2026-11) fold the target name they embed too — `htc_bt_key`/`htc_owner_key` (`history_trim_codec.c`) call `db_casefold_bytes()` themselves — but **neither is in `history_init`'s `cfs[]` migration list**: both keys start with binary (a big-endian ms timestamp, an owner key), not a plain name prefix, so there is no unfolded legacy spelling to rewrite — every row in them has been folded from birth.

## Account metadata pull between fork servers (code map)

Wire, rules, log lines and the three-ship rollout: the `p10-protocol` skill, "Account metadata pull between fork servers". Ship 2 (this build) answers both forms of `MD ?`, asks in the fingerprinted form and follows `MD +` pages.

- `ircd/metadata_lww.c` (pure, no store; CMocka `ircd/test/metadata_lww_cmocka.c`): the form decision (`md_pull_form(scope, list)`: by the first item and the scope; its comment gives the rule and the one request it reads otherwise than an older server), the old-form parser (`md_pull_parse`, bare names, the tip's text unchanged), the new-form parser (`md_pull_parse_items`) and its account-name rule (`md_pull_account_wire_ok`), the account fingerprint (`md_fp_*`), the newest-N selection the old-form answer uses (`md_topn_place` / `md_topn_insert`) and the one-line-per-interval log throttle (`md_log_due`, a `struct md_log_throttle` per kind of line).
- `ircd/metadata.c`: two account walks, on purpose. `metadata_account_foreach_version()` visits every live row in key order, then every deletion marker; the old-form answer's selection depends on that order (its 4096-visit cap and stamp ties), and `clear_key_cb`, `chan_hydrate_cb` and `collect_profile_row` use it too. `metadata_account_foreach_version_from()` merges the two into one store key order, strictly after a key, and returns -1 on a store error mid-walk, never a short count; the fingerprint (`metadata_account_fingerprint()`, unknown past `MDSYNC_FP_MAX_VISIT` = 4096 rows) and the pages use it. Ship 3 can fold the first into the second once the old form is gone (re-check those three callers then).
- `ircd/metadata_sync.c`: `ms_metadata_pull` (`m_metadata.c`) sends an old-form request to `mdsync_answer_pull` (newest 128 by stamp: `mdsync_row_select_cb`, `MDSYNC_MAX_ROWS`, `MDSYNC_MAX_VISIT`) and a new-form one to `mdsync_answer_pull_items` (`mdsync_answer_item`, `mdsync_page_cb`: nothing for an equal fingerprint, else pages of `MDSYNC_PAGE_ROWS` = 128 rows with `MD +` between them). Both pull back in the old form (`mdsync_send_pull`). A refused request of either form goes to `mdsync_refused_pull_notice` (`struct MdSyncLink.refused_log`, one line per link per `MDSYNC_NOTICE_INTERVAL` = 30 s). The asking side, ship 2: `mdsync_send_pull` (fingerprinted items, `mdsync_ask_fp`; by name only for an account `md_pull_account_wire_ok` refuses), `mdsync_ask_one` (every sequence-0 ask: `mdsync_on_attach`, both pull backs; notes it in `MdSyncLink.attach_ask`, or asks a deferred paging on), `mdsync_link_eob` / `mdsync_eob_send_next` (pages in `eob_more` before the next batch of 8, deferred ones in `eob_deferred` after the last) / `mdsync_on_pull_end`, and `mdsync_on_pull_more` (`MD +`, `ms_metadata_pull_more` in `m_metadata.c`, `MD_T_PULL_MORE`): the requester's checks and the per-turn budget `MDSYNC_PAGE_BUDGET`. CMocka `ircd/test/mdsync_page_cmocka.c`. The burst (`server_finish_burst`, `s_serv.c`) is as before ship 1: ship 3 changes it.
- Account rows need the store on the receiver: without one `metadata_account_merge()` fails, and `ms_metadata_stamped()` neither applies nor relays the row (only a row that fails the receive check, `metadata_check_received()`, is relayed unchanged, as on every server).

## GitSync: the sync runs in a second process

Every sync runs in `ircd --gitsync-sync` (started like the REHASH check's `ircd -k`: same binary, new image, own process group); the server kills it at `GITSYNC_DEADLINE` and applies the result itself. Modules:

- `ircd/gitsync_git.c` (`include/gitsync_git.h`): the git work, request in, result out, no server header. **Only the child calls libgit2; the parent never does.**
- `ircd/gitsync_proto.c`: the request and the line records on stdout; `GITSYNC_PROTO` (1) is bumped when they change.
- `ircd/gitsync_child.c`: the child mode, dispatched by the first statement of `main()`. It reads no config and writes no log. Exit codes: 0 ran, 64 run by hand, 65 another protocol, 66 malformed request, 127 exec failed.
- `ircd/gitsync_spawn.c`: spawn and kill. `ircd/child_spawn.c` (`include/child_spawn.h`): `child_spawn()` starts a child with posix_spawn (default signals, own process group, only descriptors 0-2, `IRCD_CHILD_OF=<server pid>` added to a copy of the environment) and `child_after_exec()` is the first statement of each child mode (no core file, every descriptor above 2 closed, die with the server on Linux, exit 67 if the parent is gone); shared with `conf_precheck.c`. On glibc the spawn adds its closefrom action only where `/proc/self/fd` opens and the server's dumpability was read as 0 or 1 and then set to 0 (both at each spawn): with /proc the action is sure to run, by `close_range()` or else by listing `/proc/self/fd`, while without both glibc fails the whole spawn. The server never calls `close_range()` itself (a seccomp policy that kills at it would kill the server), so without /proc the action is left out, also where `close_range()` would work, and the child's own close after its exec is the only one. Never glibc's `closefrom()` in a child: it aborts when both fail. On Linux the server is not dumpable (`PR_SET_DUMPABLE` 0) from the top of `child_spawn()` (before the attributes, file actions and environment copy are built) until `posix_spawn()` has returned, microseconds in the main thread, never the child's life, and gets its value back at `out:` on every way out, so that a child killed before its exec ends alone on every kernel: glibc's spawn child shares the server's memory until the exec, and before 5.16 its core dump killed the server too. A value of 2 (set-user-ID or file capabilities with `fs.suid_dumpable` 2) cannot be set back by `prctl()`, so then, when it cannot be read, and when the set to 0 fails, dumpability is left alone and the closefrom action is left out (the child closes after its exec). The successful set is the decision: `spawn_not_dumpable()` reads and sets once per spawn and returns the value to put back or -1, and the action (`spawn_closes()`) and the restore (`spawn_dumpable_again()`) both go by it, so they cannot disagree. `child_spawn_closes_fds()` answers from a read of its own and cannot know of a set that will fail. The server calls `prctl()` at each spawn on Linux: a policy that kills at `prctl()` kills the server. `IRCD_CHILD_OF` is internal.
- `ircd/gitsync_sched.c`: the pure scheduler (IDLE, RUNNING, APPLYING; the queue-one force, the changed-settings check).
- `ircd/gitsync.c` keeps everything that changes the running server: reading, validating and writing the include file, the rehash, the certificate install, TOFU, notices, statistics.
- Each module has a CMocka suite that links it alone (`ircd/test/gitsync_*_cmocka`).

Reaper rule: the child is reaped by the event loop. Register it with `register_child()`, and call no other `waitpid()` on it (one would steal or lose the exit status other reapers expect), with one exception: `gitsync_try_reap()` (`ircd/gitsync.c`), at the end of the record pipe and while polling after it, runs a `WNOHANG` `waitpid()` of its own child's pid (a SIGCHLD can be lost while the REHASH check waits inline) and, once that reaps it or finds it gone, calls `unregister_child()` at once, so the loop never reports it again. Keep it the only one.

The kqueue engine (BSDs, macOS) sets SIGCHLD to `SIG_IGN`, so the kernel reaps every child: `register_child()` never reports the sync process, every end takes the lost-status path (`ECHILD` in `gitsync_try_reap()`), and the exit-status diagnoses (127, 66, a signal, any other status) read as "the sync process ended without a result". A complete result still applies: the child writes `end` only after the whole result. Never turn a lost status into a child error.

Repair rule (`gss.repair_next`, decided in `gitsync_sched.c` when a sync is over): the next sync repairs unless the last one's records held a complete result (`end` arrived) with status OK and the server did not kill it; the exit status is no input. `gitsync_git_repair()` removes by descriptor only (`openat()` with `O_NOFOLLOW`, the device and inode checked against the `fstatat()` that chose the entry, `unlinkat()`), follows no link at any depth, and takes only `<checkout>.clone-*` directories the server's effective user owns and `*.lock` regular files or links under `.git`. Only the lock half decides: a `*.lock` it cannot remove, one whose `fstatat()` fails other than with `ENOENT`, or a directory under `.git` it cannot read fails the sync before the fetch (told to the operators), so the next one repairs again. The clone-directory half never fails it: one that stays, or a checkout parent it cannot open or list, is a log-only WARNING with the path and the error (`mkdtemp()` picks a fresh name, and the note can repeat at every repair). Its notes say what was found and done ("the repair removed the lock file <path>"), never a cause: the repair also runs at a process's first sync and after a failed one.

## Config File Parsing

### Block ordering (CRITICAL)

- `make_conf()` **prepends** to `GlobalConfList` (s_conf.c).
- `attach_iline()` returns the **first** match while walking the list.
- Therefore the **last** Client block in the file is checked **first** at runtime.
- **Catch-all blocks must come FIRST in the config file** (so they end up last in the list, checked last).
- Port-specific / more-specific blocks must come **after** the catch-all (so they're checked first).

### Syntax gotchas

- `include "file";` requires the trailing semicolon — `include "file"` without `;` causes cascading parse errors.
- A new parser token needs BOTH `TOKEN(FOO)` in the lexer AND `%token FOO` in the parser — missing either silently breaks parsing via error recovery.
- Testnet: editing host files that are bind-mounted into containers with atomic-rename editors (Claude Edit/Write, vim, VSCode) breaks the bind mount (container sees the old inode). Symptom: config changes "don't take effect" after REHASH. Fix: restart the container.

## Build / Test Workflow

### In-tree (autotools)

- Build with autotools: `./configure --enable-debug --with-maxcon=4096 && make`. `make install` installs to `$HOME/bin`, `$HOME/lib` by default; `--prefix=PATH` to relocate.
- `./configure --help` lists options; common ones: `--enable-debug`, `--with-maxcon=N`, `--with-zstd` (S2S compression).
- C unit tests live in `ircd/test/` (CMocka): build with `make cmocka` and run with `make test-cmocka` (or `make test-all`) from `ircd/test/`. Note `ircd/test/run-tests.sh` is a *separate* functional harness — it boots a real ircd and runs `.cmd` scripts via `test-driver.pl`; it does NOT run the CMocka unit tests.
- Config-check without starting the daemon: `ircd -k` runs the conf parser and exits (note: feature-notify callbacks fire during init before `make_server(&me)`, so a notify that dereferences `cli_serv(&me)` will SIGSEGV under `-k` — guard with `if (!cli_serv(&me)) return;`).

### Testnet (Docker)

- The Docker image is the build gate: the `Dockerfile` runs `make test`, then `make cmocka && make test-cmocka` in `ircd/test/` (both must pass), and the image is what the bed runs. `.dockerignore` keeps in-tree build output (`*.o`, `*.a`, `.deps/`, the generated Makefiles, `config.h`, `config.status`) out of the Docker COPY, so a host build does not leak into the image — but a host build is not a substitute for the image.
- Build with `scripts/dc.sh -l up -d --build ...` (the wrapper sources `.env` + `.env.local`). The "NEVER build" rule applies only to **raw** `docker compose build` / `up --build`, which bypass `.env.local`. Building via the wrapper is allowed.
- 2-server rebuild: `scripts/dc.sh -l up -d --build nefarious nefarious2`.
- Submodule commits go in the submodule dir (`nefarious/`); the parent repo tracks the submodule pointer.

### Stalls and hangs

- For stalls/hangs ("why isn't X firing"), attach `gdb`/`strace` to the running PID before theorizing or rebuilding. In the testnet, use a **sidecar** (no rebuild): `docker run --pid=container:X --cap-add SYS_PTRACE debian:13`.

## Trap: header includes live in their own `#ifndef INCLUDED_x_h` block

ircu headers wrap every include as `#ifndef INCLUDED_ircd_defs_h / #include "ircd_defs.h" / #endif`. An include added *inside* another header's block is skipped whenever that header was already included, and the symbol is "undeclared" only in some translation units. Add a new include as its own guarded block (`#ifndef INCLUDED_account_id_h ... #endif`).

## Trap: iauth's disconnect line comes from `close_connection()`

iauth (iauthd-ts / iauthd.pl) keys its entries by fd from `C` to `D`, and exits on a duplicate `C`.  The `<fd> D` is sent from `close_connection()` (s_bsd.c), before the fd is touched, for every user socket with fd >= 0 -- a bouncer hold close and a BX X local-alias close included (2026-11-06).  Never send it from `exit_client()` (a held ghost there has fd -1 and would send "-1 D"); a revive moves the fd onto the ghost and owes nothing until that socket closes.

## Trap: a STATS entry with no gating feature must be `STAT_FLAG_OPERONLY`

`m_stats.c` evaluates `feature_bool(sd->sd_control)` for a non-privileged client whenever an entry (table in `s_stats.c`) carries `STAT_FLAG_OPERFEAT`. Eight fork entries (chathistoryads, chathistory, metadata, webpush, webhook, authtoken, dnsbl, gitsync) used `STAT_FLAG_OPERFEAT` with `FEAT_LAST_F` as the control, meaning "no such feature": `feature_bool` then asserts the sentinel row's type (`(flags & FEAT_MASK) == FEAT_BOOL`, flags are 0) and, with asserts on in the shipped image (`--disable-asserts` is not passed), aborts the server. Any non-oper could crash prod with `STATS webpush`. Fixed 2026-09-23 (webhook plan 3 review): those entries are `STAT_FLAG_OPERONLY` (481 for a non-oper). Use `STAT_FLAG_OPERFEAT` only with a real `FEAT_HIS_STATS_x` boolean; every bed test drives STATS from an oper, so this path never ran under test until the transport suite's non-oper case.
