# Changelog

## [Unreleased]

### Dependency pinning - 2026-12-14
- **Gate tooling moves to `uv` `0.13.15`, `ruff` `0.17.7` and `ty` `1.4.0`, and `setup-uv` to `v10.4.2` (`pyproject.toml`, `uv.lock`, `.github/actions/setup-gate-tooling/action.yml`, `CONTRIBUTING.md`, `scripts/sbom.py`).** `sbom.cdx.json` is regenerated. Contributors run `uv self update 0.13.15` and `uv sync --frozen`.

## [0.31.0] - 2026-12-12

### Release note - 2026-12-12
- **`v0.30.0` has no published GitHub release or binaries.** Its tag exists, but its release workflow failed before building (`checkout-zig` local action loaded before checkout, fixed below); `v0.31.0` carries every `[0.30.0]` change plus these CI fixes. No daemon changes since `v0.30.0`.

### Fixed - 2026-12-12
- **CI and release jobs check out before loading the local Zig action (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/actions/zig-toolchain/action.yml`, `scripts/test_static_recipe.sh`).** The composite `checkout-zig` ran `actions/checkout` itself, but the runner loads a local `uses: ./...` action from the workspace, so every job using it failed with `Can't find 'action.yml'` (every `ci.yml` run and the `v0.26.0`--`v0.30.0` release runs). Each job now runs the pinned `actions/checkout` (`persist-credentials: false`, `fetch-tags: true`) first; the composite, renamed `zig-toolchain`, only installs the pinned Zig. `test_static_recipe.sh` fails any job that uses a local action before `actions/checkout` and any composite that checks out. No daemon changes.
- **Gate `uv` pin moves to `0.13.6` (`pyproject.toml`, `.github/actions/setup-gate-tooling/action.yml`, `CONTRIBUTING.md`, `scripts/sbom.py`).** `uv` `0.12.13` ships managed CPython only up to `3.12.14`, so `setup-uv` could not create the venv for the exact `.python-version` pin `3.12.16` and both CI `check` jobs failed (`No interpreter found for Python 3.12.16`). `0.13.6` is the first `uv` release shipping `3.12.16`; `uv.lock` is unchanged and `sbom.cdx.json` is regenerated. Contributors run `uv self update 0.13.6`.
- **CI check jobs install pinned `shellcheck` 0.11.0 (`.github/actions/setup-gate-tooling/action.yml`, `scripts/test_static_recipe.sh`).** Runner apt ships `0.9.0`, which `check.sh` preflight refuses (`>=0.11.0,<0.12.0`); the composite now downloads the upstream x86_64/aarch64 tarball, verifies its pinned SHA-256, and installs it to `/usr/local/bin`. `test_static_recipe.sh` pins the step.

## [0.30.0] - 2026-12-12

### Dependency pinning - 2026-12-11
- **Exact-pin contributor `uv` to the CI version (`pyproject.toml`, `scripts/check.sh`, `AGENTS.md`, `CONTRIBUTING.md`).** `[tool.uv] required-version` was `>=0.12.13`, letting any newer local `uv` resolve the gate venv unreviewed while CI pinned `0.12.13` (`uv_version` in `scripts/sbom.py`); it is now `==0.12.13` with an equality gate against `setup-gate-tooling`, and the unpinned `uvx ty` fallback in `AGENTS.md` is removed (pinned `.venv/bin/ty` only). No daemon changes.
- **Inline CI test steps and the test binary pin the same reproducible hardening as shipped builds (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `build.zig`).** The static-test `zig build test` steps sourced `lib.sh` but ran without `pin_zig_caches`/`pin_source_date_epoch`/`LC_ALL=C TZ=UTC`, floating on runner wall clock, locale, and `~/.cache/zig`; they now pin all three (pinned by `scripts/test_static_recipe.sh`). The `modelfs-test` Compile step carried exe module flags but no link-level PIE/full-RELRO/`BIND_NOW`/no-`DT_RPATH`/`build_id=none`, leaving those to Zig defaults; it now mirrors `exe`. No daemon/wire changes.
- **Test-only hardening: vacuous seed-host and race-thread probes tightened (`numericIpv4Host`/`exoticNumericHost`/`isLeaseDialableHost` in `src/sys.zig`, `haveFromHead` in `src/peer.zig`, `reconcile` race test in `src/store.zig`).** `resolveIpv4` null probes passed on hosts where `getaddrinfo` also fails hex/leading-zero seeds even if the numeric/exotic guard were deleted, so the glibc/musl divergence had no failing test; predicates and the string lease-dialable path are now pinned directly (incl. `0X7F`, digit-led DNS names staying on DNS, metadata IP). `/have` reply parsing gains u32-overflow (`4294967296` fails `BadPieceSize`, `4294967295` admitted) and malformed `Content-Length` (`BadContentLength`) pins beside the existing bound test. The `reconcile` concurrent-conflict test no longer swallows the racing thread error (captured and returned after join). No daemon, wire, or on-disk changes.
- **Offsite monthlies require the `modelfs-dr` hold; pool-restore rerun matches by ZFS `guid`, not name (`scripts/check_offsite.sh`, `scripts/dr_pool_restore.sh`).** `check_offsite.sh` blessed an offsite copy whose monthlies were unheld, so the receiving root could `zfs destroy -r` the site-loss copy in one command (the replica already requires the hold); it now fails any unheld `*_monthly`. `dr_pool_restore.sh --local-from` skipped `zfs recv -F` on a same-named `DEST@<snap>` and logged `ok` over a different snapshot from another stream; the skip now requires matching `guid` (mismatch or unreadable guid re-receives). Stub-zfs tests pin both.
- **ShellCheck floor and VM-harness SBOM inventory (`scripts/sbom.py`, `scripts/check.sh`).** README Requirements now name `shellcheck >=0.11.0,<0.12.0` (was stale `>= 0.10`, below the gated floor); `check.sh` gates that spelling. SBOM now inventories the VM harness cloud image and pinned guest apt packages (`make_vm`, `nfs-kernel-server`/`fuse3`/`nfs-common`/`curl`/`xz-utils`/`libfuse3-*`) as excluded components.
- **Portability floors and arch-spelling normalization (`serve` in `src/fuse_fs.zig`, `scripts/ci.sh`, `scripts/run_vm_cluster_e2e.sh`).** README/architecture now declare the dynamic libfuse3 floor (`>= 3.2`: `fuse_session_loop_mt_31` is called unconditionally and carries the `FUSE_3.2` version node; older distro libfuse failed at link unnamed). `uname -m` spellings (`amd64`, `arm64`) normalize once in `ci.sh` and the VM harness so skip/gate messages cannot disagree with case labels; the harness `aarch64` guest branch stays gated by the normalized x86_64 check. No daemon/wire changes for valid hosts.

### Refactored - machine-noise cleanup (`trailerOk` in `src/piece.zig`, `armTimeout` in `src/peer.zig`, `src/sys.zig`)
- Deleted unused `isLeaseDialableIp` (production gates on `isLeaseDialableHost`; no caller remained). Collapsed the v1/v2 trailer-length triple (`total == body [+24] [+40]`) repeated in `Bitfield.decode` and the fuzz oracle into `trailerOk`. Collapsed `armRcvTimeout`/`armSndTimeout` siblings into `armTimeout(recv: bool)`. No wire, on-disk, or CLI behavior changes.

### Fixed - 2026-12-11
- **Duplicate `pin_source_date_epoch` in `scripts/lib.sh` removed (`scripts/lib.sh`, `scripts/test_static_recipe.sh`, `scripts/test_scripts_help.sh`).** Two identical definitions shadowed the first, failing the gate on ShellCheck SC2329 (function never invoked); one definition remains and `test_static_recipe.sh` pins exactly one. The gate-timing clamp case in `test_scripts_help.sh` now re-pins a future `GATE_STEP_START` before `gate_fail` so its exactly-0 assertion cannot flake on a whole-second boundary. No daemon, CLI, or wire changes.
- **AGENTS.md gate/constraint wording aligned again with `scripts/check.sh` and `build.zig` (`AGENTS.md`).** Shellcheck CI-step flags now name `--external-sources --source-path="${ROOT_DIR}" -s bash` with SC2154 on via guards (was `-e SC2154`, which `test_static_recipe.sh` rejects); `-Dsanitize-c` scoped to tests only (`exe_mod.sanitize_c = .off`); dated changelog notes nest as `###`; MF_ registry named by `lib.sh`'s `# Environment namespaces` block; FUSE `ensureRange` mark-snapshot heap fallback past 256 pieces recorded. No daemon, CLI, or wire changes.
- **Static-analysis gate tightened with no daemon changes (`.shellcheckrc`, `scripts/check.sh`, `scripts/test_static_recipe.sh`, `scripts/run_vm_cluster_e2e.sh`, `scripts/run_cluster_e2e_9nodes.sh`, `scripts/run_benchmarks_and_plots.py`, `pyproject.toml`).** ShellCheck now enables every optional check at the pinned version (adding `require-double-brackets` and `require-variable-braces`; `check.sh` fails if `--list-optional` names an optional with no `enable=` line, so a dropped or newly added upstream optional cannot silently weaken the gate; the 31 style sites are fixed in place). CI `run:`-step shellcheck keeps SC2154 on: `TAG`/`GITHUB_OUTPUT` are declared with `: "${VAR:=}"` guards and `--external-sources` follows `lib.sh`, replacing blanket `-e SC2154` in both gate linters (`test_static_recipe.sh` pins the absence and the guards). Ruff `repeated-append` is no longer per-file-ignored for the benchmarks harness: its five append sites now use `extend` (implicit concatenations parenthesized per `implicit-string-concatenation-in-collection-literal`). No daemon, wire, or on-disk behavior changes.
- **`SOURCE_DATE_EPOCH` pinned in `require_zig` (`pin_source_date_epoch` in `scripts/lib.sh`).** Shipped recipes also pin it via `require_epoch` in `scripts/lib.sh` (`scripts/build_static.sh`/`scripts/cross_aarch64.sh`); bare `zig build` via `run_e2e_tests.sh`/`test_fault_tolerance.sh`/`run_cluster_e2e_9nodes.sh`/`test_hot_reload.sh`/`check.sh`, the in-VM build in `scripts/run_vm_cluster_e2e.sh`, and the license tarball in `release.yml` publish floated on wall clock. All now pin default `1704067200` (overridable; malformed refused), pinned by `scripts/test_static_recipe.sh`/`scripts/test_scripts_help.sh`. No daemon changes.

### Upgrade from 0.29.0 - 2026-12-11
- **Breaking: `modelfs update` version-comparison lines move to stdout in text mode (`cmdUpdate` in `src/main.zig`).** Were stderr (`std.debug.print`); JSON mode unchanged. Scripts capturing stderr for the `already at vX`/`new release vX` lines must capture stdout instead.
- **Breaking: `modelfs dupes <paths>` JSON errors collapse to one object (`emitDupesFailures` in `src/main.zig`).** JSON mode now emits one joined `{"error":...}` (`; `-joined) as the last stderr line instead of one object per missing/corrupt manifest. Text mode emits one prose line per path. Exit codes unchanged (0 ok, 1 failed).
- **Breaking: `modelfs help <cmd> <cmd>` exits 2 (`classifyMeta`/`cli`/`metaUnknownTopic` in `src/main.zig`).** Second topics print `help takes at most one command` instead of usage (exit 0 in `v0.29.0`); a single unknown topic prints `unknown help topic "<topic>"` with a closest-command suggestion instead of `help takes no arguments` (exit 2 in both).
- **Breaking: lease-learned dials refuse link-local/metadata/non-unicast ranges (`isLeaseDialableHost` in `src/sys.zig`, `pushPath` in `src/discover.zig`).** `169.254.*`, multicast, reserved, CGNAT `100.64.0.0/10`, documentation/benchmark ranges learned from origin leases are dropped before any PSK dial; explicit `--seed`/`--advertise` keep `isDialableHost` (loopback/link-local allowed) and bootstrap unchanged. Clusters relying on origin-learned link-local/CGNAT addresses must pin `--seed`/`--advertise` instead.
- **Breaking: origin IO refuses intermediate symlink components (`originIntermediatesOk` in `src/store.zig`).** `originPread`/`originPwrite`/`originFsync`/`statOrigin` now `lstat` each non-final component and fail `ELOOP` on symlinks; origins reached through a symlinked intermediate directory must be rooted at the real path.
- **Breaking: origin mutations refuse intermediate symlink components (`intermediatesOk` in `src/sys.zig`, `originIntermediatesOk` in `src/store.zig`).** `unlinkOrigin`/`renameOrigin`/`mkdirOrigin`/`rmdirOrigin`/`originStatfs`, FUSE create/truncate/chmod/readdir, and `modelfs pull` staging now fail `ELOOP` on a symlinked intermediate component (previously followed); `pull` treats a missing parent as create-pending. Restoring the tree without the planted link is the migration.
- **Breaking: unresolvable `--seed` hosts exit 2 (`cmdMount`/`buildSeeds` in `src/main.zig`).** Were exit 1 (`kind: "usage"` diagnostic with a `failed` code); message unchanged, `kind` still `usage`.
- **Breaking: `fchmod`/`mkdirAll` failures fail closed (`writeFileFull` in `src/sys.zig`).** Sidecar/pin/lease/status writes and cache-layout tightening previously succeeded silently over a looser pre-existing mode (`0644` kept instead of `0600`); they now return the errno. Hosts with an untightenable cache root must fix its mode/ownership before upgrade.
- **Breaking: `config` refuses invalid inline PSKs (`parseArgs`/`cmdConfig` in `src/main.zig`).** `config` reported `psk_value = set` for empty/short/oversized/line-break `MODELFS_PSK_VALUE`s that `mount` refuses at `loadPsk`; `mount`/`config` now validate the secret shape at parse time (non-mount commands still ignore it).
- **Breaking: path segments ending in dot/space are refused (`segOk`/`relOk` in `src/proto.zig`); `--seed` rejects hex address forms (`exoticNumericHost` in `src/sys.zig`).** `a.bin.`/`dir /a.bin` and `0x7f.0.0.1` spellings previously accepted on glibc now fail identically on every platform; rename such model paths, use dotted-quad seeds.
- **Breaking: unreadable `SSL_CERT_FILE` fails closed (`seedCaBundleFromEnv` in `src/httpfetch.zig`).** A set-but-unreadable absolute `SSL_CERT_FILE` fails `pull`/`update` with a named hint instead of silently using the system trust store.

### Documentation - 2026-12-11
- **AGENTS.md instruction wording aligned with `build.zig`, `scripts/check.sh`, and `src/main.zig` (`AGENTS.md`).** Layout row names the single `modelfs-test` binary `build.zig` builds (no peer fixtures); `src/c.h`/`src/c_musl.h` row states the standalone musl entry point with `#include "c.h"` after its `timespec` shim; Gates row scopes the shellcheck flag exception (`-s bash -e SC2154`, CI `run:` steps only) and complete-coverage digest check to `.deps/libfuse3-3.16.2/`; PSK constraint scopes `MODELFS_PSK_VALUE` refusal to `mount`/`config` (`mountScope`); suites table drops the unsupported CI attribution for `test_dr_restore_drill.sh`. No daemon, CLI, or wire changes.
- Threat model (`docs/threat-model.md`) and `SECURITY.md` now record the `[Unreleased]` security controls above (lease dialable-range refusal, origin intermediate-symlink refusal, pull rerun hash verification, fail-closed mode enforcement, `update --reload` req retention) and correct stale claims: `scripts/nas/syncoid-models.service` already requires `StrictHostKeyChecking=yes`, and `modelfs-drill.service` no longer sets `PrivateTmp=`.

### Fixed - 2026-12-11
- **Pool-loss restore pins `sync=standard`; backup-config flags unset replica/offsite knobs (`scripts/dr_pool_restore.sh`, `scripts/backup_config.sh`, `docs/operations.md`, `docs/recovery.md`).** `dr_pool_restore.sh` `zfs set` omitted `sync`, so a restored NAS inherited the replica dataset's sync policy (possibly `disabled`) despite the `sync` NFS export; creation in operations.md now also names `sync=standard`. `modelfs-backup-config` now prints `<unset> PLACEHOLDER` for `MF_DRILL_REPLICA` on `modelfs-snap-age.service` and `MF_OFFSITE_DATASET` on `modelfs-offsite-age.service` when unset (they ship commented out, so absence previously captured as healthy); recovery.md/installer mark the replica age alarm required, not optional. Stub-zfs tests pin both.
- **Release build leg smoke-runs its static binary natively before upload (`.github/workflows/release.yml`, `scripts/test_static_recipe.sh`).** Tag pushes do not trigger `ci.yml`, and the publish job smoke-runs only the x86_64 binary, so an aarch64 binary that failed at startup passed the release build unchecked; the leg now runs `modelfs-<target> version` on its native runner like `ci.yml`'s static-linux leg, pinned by the static-recipe test. No daemon changes.
- **FUSE write replay converges (`applyWriteThrough` in `src/store.zig`).** A replayed `mf_write` with identical bytes/size/identity and unchanged generations is now a no-op recording the applied span digest, matching the existing create/truncate replay guards; previously each replay bumped `write_seq` (and `writes` on the sub-piece path), so twice diverged from once. Distinct or stale writes still bump/detach as before. No wire/on-disk format changes.
- **Mount seed-resolution failures exit 2 (`cmdMount`/`buildSeeds` in `src/main.zig`), and peer harness probes reject non-ASCII ports/hosts (`_parse_port`/`_valid_host` in `scripts/peer_auth_probe.py`, `_strict_int`/`_read_psk_token` in `scripts/cluster_verify.py`).** Unresolvable or undialable `--seed` hosts were diagnosed via `diagUsage` (kind `usage`) but exited 1, breaking the schema pairing (usage = 2, failed = 1); `cmdMount` now returns 2 with the message unchanged. `peer_auth_probe` crashed with a traceback on Unicode-digit ports (`isdigit` accepts `²`, which `int()` rejects) and on hosts with spaces (`InvalidURL`); ports are ASCII-digits only and hosts must be single tokens (bracketed IPv6 or bare name/IP). `cluster_verify` accepted `int()`-lax forms (`+18080`, `1_8080`, Unicode digits) and crashed on a missing PSK file; it now parses strict ASCII decimals and reports an unreadable PSK cleanly (exit 1). No wire/on-disk format changes.
- **Text truncation and padding respect UTF-8 sequence and display-width boundaries (`utf8Prefix`/`utf8DisplayWidth`/`printPaddedCell`/`cmdUpdate` in `src/main.zig`, `_parse_port` in `scripts/peer_auth_probe.py`, `_strict_int` in `scripts/cluster_verify.py`).** An 80-byte cut of `--repo` split a multibyte character, emitting invalid UTF-8 in text mode and degrading JSON mode to a generic encode failure; the echoed prefix now drops a straddled sequence whole. Status-table padding counted code points, so wide CJK keys got too much pad and NFD combining keys too little; padding now counts terminal columns (wide = 2, combining = 0). Python harnesses accepted non-ASCII digits Python's `int()`/`isdigit()` permit (crash on superscript two, silent acceptance of Arabic-Indic digits the daemon refuses); port/count parsing is now ASCII-only like `parseStrictUint`. No wire/on-disk changes.
- **CLI error kinds are one closed set, not two parallel enums (`DiagKind` alias of `ErrorKind` in `src/clispec.zig`, `exitCode` in `src/clispec.zig`).** `DiagKind` in `src/main.zig` duplicated `ErrorKind` tag-for-tag; a new kind added to one side alone compiled while the other side silently missed it, so the JSON wire name and the `schema` document could drift. `DiagKind` now aliases `clispec.ErrorKind`, `schema` derives `exit_code` from `ErrorKind.exitCode`, and the schema test switches exhaustively over the set. Serialized `schema` JSON and error `kind` strings unchanged. Also de-flaked the peer worker-pool test (`src/peer.zig`): `spawned > 1` moved to a deterministic blocked-worker test, since a fast drain on one worker is legitimate.
- **Shipped build recipes validate `SOURCE_DATE_EPOCH` instead of exporting a malformed value (`pin_source_date_epoch` in `scripts/lib.sh`, `scripts/build_static.sh`, `scripts/cross_aarch64.sh`, `scripts/repro_check.sh`, `scripts/run_vm_cluster_e2e.sh`).** Zig 0.17 ignores a non-numeric epoch and falls back to wall clock, so `SOURCE_DATE_EPOCH=abc` shipped silently (verified: byte-identical to the pinned build only because stripped ReleaseFast bytes embed no timestamp on this toolchain); the recipes now refuse naming the knob, matching `package_release.sh`'s tar refusal. `repro_check.sh` build 1 now pins `SOURCE_DATE_EPOCH=0` explicitly (was ambient) against build 2's `1234567890`, and the VM guest build pins `1704067200` through ssh. No daemon changes; valid epochs unchanged.
- **`stdoutIsTty` probes `isatty(1)` instead of guessing from `/proc/self/fd/1` (`stdoutIsTty` in `src/clispec.zig`).** The path-prefix heuristic missed terminals outside `/dev/pts|/dev/tty|/dev/console` (e.g. devpts mounted elsewhere, serial aliases), aliased the pty master `/dev/pts/ptmx` as a terminal, and fell back to JSON whenever `/proc` was unavailable; auto output now follows the platform capability on every Linux libc/arch. Piped/file output unchanged.
- **VM harness Zig download derives arch/digest from the gated host arch (`scripts/run_vm_cluster_e2e.sh`, `scripts/test_static_recipe.sh`).** The in-guest download hardcoded `zig-x86_64-linux-*` with only the x86_64 digest; arch and `ZIG_TARBALL_SHA256`/`ZIG_AARCH64_TARBALL_SHA256` selection now both derive from `HOST_ARCH`, pinned by the static-recipe test. x86_64 guests unchanged.
- **`assetFetchTimeout` caps at 7 days; zero-length `punchHole` is a no-op success (`assetFetchTimeout` in `src/update.zig`, `punchHole` in `src/sys.zig`).** `assetFetchTimeout` lacked the cap `hf.downloadTimeout` carries, so an absurd `max_bytes` saturated to `i64` max instead of the 7-day ceiling; it now caps MiB count before multiplying (`max_fetch_timeout_ms`), matching `downloadTimeout`. `punchHole` with `len == 0` forwarded to `fallocate`, which returns `EINVAL` on Linux; it now returns success without syscall. Ordinary timeouts and nonzero punches unchanged.
- **`config`/`mount` refuse inline PSKs `mount` would reject, and `config` withholds control bytes (`parseArgs`/`cmdConfig` in `src/main.zig`).** `config` reported `psk_value = set` for empty, short, oversized, or line-break `MODELFS_PSK_VALUE`s that `loadPsk` refuses at mount, so a green config dump did not mean a mountable configuration; mount/config now validate the secret's shape (never its value) at parse time, and `config` prints paths through `proto.displayName` so embedded CR/LF/ESC cannot forge dump lines or ANSI escapes. Non-mount commands keep ignoring the value. `SOURCE_DATE_EPOCH` in the shipped build recipes now fails fast via `require_epoch` in `scripts/lib.sh` instead of being silently dropped by zig into a wall-clock (non-reproducible) build. No wire/on-disk changes for valid configurations.
- **Gate preflight names missing libfuse3 headers up front (`scripts/check.sh`, `README.md`).** Fresh clones without `libfuse3-dev` ran the gate for minutes before translate-c failed; `check.sh` now fails immediately naming `/usr/include/fuse3/fuse.h`, the distro install (`./scripts/install_libfuse3_dev.sh` / `fuse3-devel`), and `-Dfuse-include=`. README Requirements now lists the contributor-only `uv` + `shellcheck >= 0.10` + `uv sync --frozen` steps `check.sh` needs. No daemon changes.
- **CLI command and schema kinds are closed enums, not strings (`Command`/`parseCommand`/`cli`/`DiagKind` in `src/main.zig`, `Effects`/`OutputKind`/`ErrorKind`/`ValueType` in `src/clispec.zig`).** Dispatch, flag scope, and path refusals switch on `Command`; `schema` effects/output kinds/cardinality and error kinds are typed, so adding a command or kind without dispatch/schema arms fails compilation instead of falling through `unreachable`. `version`/`help` remain suggestion-only topics. Serialized `schema` JSON and error `kind` strings unchanged.
- **Peer reply sends and FUSE truncate close failures are no longer silently lost (`reply`/`replyStatus` in `src/peer.zig`, `truncateWithClose`/`installHandoverSignal` in `src/fuse_fs.zig`).** Plain `reply`/`replyStatus` discarded `writeAll` errors, so failed 401/404/500 sends left no `http_send_err` or warning; they now count and warn once per send. `truncateWithClose` leaked its origin fd when `applyTruncate` failed (close only ran on the `ftruncate`-failure path); it now always closes, surfacing the cache errno. `installHandoverSignal` discarded `sigaction` failure and published `live_*` anyway; it now installs first and logs on failure so a dangling handler cannot point at freed state. No wire/on-disk format changes.
- **HTTPS trust honors `SSL_CERT_FILE`; path segments reject trailing dot/space; `--seed` rejects hex address forms; static `fusermount3` lookup starts at `/bin` (`seedCaBundleFromEnv` in `src/httpfetch.zig`, `cmdPull`/`cmdUpdate` in `src/main.zig`, `fetchUrl` in `src/update.zig`, `segOk` in `src/proto.zig`, `exoticNumericHost`/`resolveIpv4` in `src/sys.zig`, `fuse_static_cflags` in `build.zig`).** `std` hardcoded CA search covers Debian/RHEL/Alpine store paths but ignores the conventional `SSL_CERT_FILE` override, so hosts with a custom store path failed TLS verification; a set-but-unreadable absolute path now fails closed with a named hint instead of silently using the system store. Trailing dot/space path segments (stripped by off-Linux tooling, aliasing distinct model names) are refused by `relOk`. Hex `inet_aton` seed spellings resolved under glibc but not musl; they are now rejected identically on every claimed platform. Vendored libfuse3 `FUSERMOUNT_DIR` moves `/usr/bin` to `/bin` (present on every claimed distro via the `/bin` merge); `PATH` fallback unchanged.
- **FUSE write path drops its post-write path stat; span hydration probes bits under one lock (`originPwriteStat`/`rangeBits` in `src/store.zig`, `mf_write`/`ensureRange` in `src/fuse_fs.zig`).** `mf_write` re-stat'd the origin by path after `originPwrite` (with a retry on transient failure), adding a second NFS lookup per write and a TOCTOU window between pwrite and stat; it now reads size/identity from an `fstat` on the write fd itself (`originPwriteStat`). `ensureRange` locked `file.mu` once per piece via `bitSet` on multi-piece spans; it now snapshots the covered marks under one `file.mu` acquisition (`rangeBits`, stack buffer with heap fallback past 256 pieces) while `hydratePiece` still rechecks under `xfer`. No wire/on-disk format changes; a failed `fstat` now fails the write instead of distrusting marks via the path-retry fallback.
- **Origin mutations refuse planted intermediate symlinks (`intermediatesOk` in `src/sys.zig`, `originIntermediatesOk` in `src/store.zig`, `mf_create`/`truncateWithClose`/`mf_chmod`/`ll_readdir` in `src/fuse_fs.zig`, `fetchOne`/`pull` in `src/hf.zig`).** `originPread`/`originPwrite`/`originFsync`/`statOrigin` already refused intermediate symlink components, but `unlinkOrigin`/`renameOrigin`/`mkdirOrigin`/`rmdirOrigin`/`originStatfs`, FUSE create/truncate/chmod, and `modelfs pull` (`mkdirAll` + `.part` rename) followed them, so a symlink planted on the shared origin could delete, move, or create files outside the origin. All origin mutation paths now share `intermediatesOk` (`-ELOOP` on a symlink component); `pull` treats a missing parent as create-pending, not a refusal. Handover ack/token checks hardened in the same pass: `cmdReload` (`src/main.zig`) now requires the `update.ack` owner to pass `reqOwnerOk` (`src/handover.zig`) and compares tokens via SHA-256 digests (`bearerDigest` in `src/proto.zig`), and `_handover` adoption applies `reqOwnerOk` before trusting `update.req`. No wire/on-disk format changes.
- **Dependency inventory closed: ShellCheck window inventoried, uv.lock registry pinned, uv floor/CI parity gated (`shellcheck_range`/`parse_lock` in `scripts/sbom.py`, `version_ge` window in `scripts/check.sh`).** Gate-required `shellcheck` was absent from `sbom.cdx.json` despite `docs/architecture.md` claiming it inventoried; it now emits as `>=0.11.0,<0.12.0` (GPL-3.0-only) with a matching `check.sh` ceiling so unvetted major drift fails closed. `parse_lock` accepted any registry URL in `uv.lock` (dependency-confusion exposure); only `https://pypi.org/simple` now passes. `check.sh` also refuses a `[tool.uv]` floor raised past the `setup-gate-tooling` CI pin. Regenerated `sbom.cdx.json`. No daemon changes.
- **`modelfs pull` rerun verifies listed LFS SHA-256 before skipping (`presentMatchesListed` in `src/hf.zig`).** A same-size regular file with wrong bytes (copy error, truncation rewrite, foreign file) was skipped by size alone and never repaired; reruns now hash the on-disk file against `lfs.oid` when listed and refetch on mismatch. Size-only skip unchanged when no digest is listed.
- **`hydratePiece` releases its fill claim on a broken length invariant in release builds (`hydratePiece` in `src/fuse_fs.zig`).** ReleaseFast strips `std.debug.assert`, so a zero or oversized `piece_len` would slice past `scratch` or strand the `beginFill` claim; both now `abortFill` and return `-EIO`. Test waits in `src/peer.zig` and `src/store.zig` are deadline-bounded so a wedged helper fails fast instead of hanging the suite. Timeout MiB math now names floor division (`@divFloor` in `bodyDeadlineFor`, `downloadTimeout`, `assetFetchTimeout`).
- **Silent `fchmod`/`mkdirAll` failures no longer leave documented modes unenforced (`writeFileFull` in `src/sys.zig`, `Store.ensureLayout`/`tightenCacheDir`/`openCacheUnlocked`/`setPin`/`writeFileMakingParent`/`publishManifest` in `src/store.zig`, `Catalog.publish` in `src/discover.zig`, `replaceVerifiedPath` in `src/update.zig`).** `writeFileFull` discarded `fchmod` on every sidecar/pin/status/lease write, so a failed tighten silently kept a looser pre-existing mode (e.g. `0644` instead of documented `0600`); it now closes the fd and returns `-errno`, mirroring `hf.fetchOne`'s staged-file gate. `tightenCacheDir` returned `void` and `ensureLayout` reported success over an untightened legacy `0755` cache root; both now fail closed. `openCacheUnlocked` similarly discarded its `0600` `fchmod`. Retry-path `mkdirAll` errnos in `setPin`, `writeFileMakingParent`, manifest/lease publish, and `openCacheUnlocked` were masked behind retry `ENOENT`s; they now surface directly. `replaceVerifiedPath` staged-binary `fchmod` failures unlink and refuse. Also logged the `disk_ops` OOM skip in `punchDiskUnclaimed` (matching `punchDiskCulled`). No wire/on-disk format changes; tightening failures that previously succeeded silently now report errors.
- **Lease `mbps` prior clamped to the 1 TB/s goodput ceiling (`pushPath` in `src/discover.zig`).** Unclamped `mbps` of u32 max converted to 5.37e14 B/s, above every `rangeBps` sample (capped at 1e12), so a peer-declared prior would outrank all measurements indefinitely. Priors now clamp at 1e12 B/s; ordinary values unchanged.
- **Benchmark sweep means divide by the actual sweep count; degenerate passes rate 0 (`_mean_best_rate_mibs`/`_pass_rate_mibs`/`_rate_range_mibs`/`_summarize_sweep_rates` in `scripts/run_benchmarks_and_plots.py`).** Hardcoded `0.5 *` divisor misreported any sweep count other than two, empty pass lists crashed `min()`, and zero/negative/NaN durations invented rates via the 0.1 ms floor. Self-test `_self_test` pins all cases. No daemon changes.
- **Harness port and epoch knobs validate before any work starts (`MF_HOTRELOAD_PORT`/`MF_TEST_PORT` in `scripts/test_hot_reload.sh`/`scripts/test_fault_tolerance.sh`, `peer_auth_probe.py`, `SOURCE_DATE_EPOCH` in `scripts/package_release.sh`).** Non-numeric or out-of-range ports previously reached the daemon as an opaque failure, or urllib as a traceback; a malformed `SOURCE_DATE_EPOCH` made GNU tar silently substitute its own date, breaking release reproducibility. All refuse at startup naming the knob. No daemon behavior change.

### Refactored - 2026-12-11
- **Single C door and consolidated module surfaces (`src/c.zig`, `src/sys.zig`, `src/peer.zig`, `src/proto.zig`, `src/main.zig`).** Raw libfuse3/libc bindings import via `c.zig` only (`sys.c` re-export removed; syscall wrappers stay in `sys.zig`); `main.zig` joins its split import blocks; `peer.zig` calls `proto.Testing.digitsU64`/`proto.Testing.httpStatusIs` directly instead of local aliases. Test-only oracles no longer sit on `proto`'s production surface (`Testing` namespace); `utf8FormatControlAt` and `isLeaseDialableIp` are module-private (`src/proto.zig`, `src/sys.zig`). No runtime, wire, or on-disk changes.

### Added - 2026-12-11
- **Crisp SVG logos and program icons (`docs/logo-light.svg`, `docs/logo-dark.svg`, `docs/icon.svg`, `docs/icon.png`, `docs/icon.ico`, `docs/icon.icns`, `README.md`).** README header logos and shipped icon set; no runtime changes.

### Documentation - 2026-12-11
- **Fresh-clone shellcheck dead end and `--watch` docs fixed (`CONTRIBUTING.md`, `scripts/check.sh`, `scripts/install_libfuse3_dev.sh`).** Ubuntu 24.04 apt ships only shellcheck 0.9.0, which the gate refuses (`>= 0.11.0`); setup docs and the gate failure now name the remedy (install a newer binary ahead of the apt copy) instead of implying `apt install shellcheck` suffices. `install_libfuse3_dev.sh` probes `sudo -n true` first and fails fast naming the manual `sudo apt-get install libfuse3-dev=<pin>` remedy instead of burning three retries on a permanent password failure (pinned in `scripts/test_static_recipe.sh`). Corrected the false "`--watch` exits non-zero on first failure" claim in `CONTRIBUTING.md` and `check.sh --help` (watch stays running across failures; Ctrl-C stops it, verified by running it) and documented the single-file Python/shell lint loop. No daemon, wire, or gate-rule changes.
- **README shellcheck floor and `hf.zig` skip rationale aligned with the gate and code (`README.md`, `src/hf.zig`).** README listed `shellcheck >= 0.10` while `scripts/check.sh` (`version_ge`) requires `>= 0.11.0`; the `presentMatchesListed` comment used an unexplained `ponytail:` marker for the full-rehash trade-off now stated as the function's rationale. No behavior changes.
- **Threat model and security policy reconciled with `v0.28.0` code (`docs/threat-model.md`, `SECURITY.md`).** Corrected cache-root 0700 tightening (`Store.ensureLayout`/`tightenCacheDir` in `src/store.zig`, B4), self-update `O_EXCL` staging (`replaceVerifiedPath` in `src/update.zig`, B7), added `modelfs pull` LFS SHA-256 verify (`listedSha256`/`fetchOne` in `src/hf.zig`, B6) and https downgrade refusal (`fetchNoRedirectLeak` in `src/httpfetch.zig`), and bumped Last reviewed to 2026-12-11. No runtime changes.
- **Corrected dependency graph and stale former-behavior comments (`docs/architecture.md`, `src/httpfetch.zig`, `src/determinism.zig`, `src/peer.zig`, `src/fuse_fs.zig`, `docs/benchmarks.md`, `docs/recovery.md`).** Graph now lists direct `discover` imports in `peer`/`fuse_fs` and `fuse_fs` -> `store`; `httpfetch` imports only `std`; removed references to former `undialablePeerIp`, double-`httpStatusIs` path, and old 64 MiB cap; normalized section references to sentence case. No runtime or wire changes.
- **AGENTS.md gate and constraint wording aligned with check.sh and code (`AGENTS.md`).** Gates list now names sanitize leg scope, complete file coverage for vendored digests, changelog/tag parity, `pyproject.toml`/`uv.lock` pin checks, and trap-EXIT timing; Python `scripts/*.py` MF_* exclusion clarified; `claimReadBuf` lazy slot allocation noted; `httpfetch` leaf ownership clarified. No daemon, CLI, or wire changes.
- **Review prompts in `docs/review-guides/` gain `Summary:` lines and corrected scope/fill names (`net-send-review.md` item 5).** Every `*-review.md` now opens with the loader-visible `Summary:` bundled prompts carry (`gauntlet --list` showed `(no description)` before); `agentrules-review.md` and `scripts-review.md` name the five `src/` guides instead of counting ambiguously; `net-send-review.md` names `completeFillMarked` as the peer admission terminus (`completeFill` is its `marked_out=null` wrapper in `src/store.zig`). No runtime changes.
- **Review prompts gain dispatch tool guidance and corrected stale symbols (`gauntlet --list`/`--show-prompt` in all nine guides, `handleConn`/`claimHydrateBuf`/`touchPath` in `zig-src-review.md`, layer map and `fuzzcorpus`/`commandList` in `zig-best-practices-review.md`, `claimReadBuf`/`commandList` in `zig-idiomatic-review.md`).** Every guide now tells the agent to verify dispatch with `gauntlet --list`/`--show-prompt`/`--help` and judge the composed prompt; `zig-src-review.md` drops the `bearerOk`-in-`handleConn` allowance and the nonexistent `utimensat` wrapper name for `sys.touchPath`/`sys.touchPathNs`; `zig-best-practices-review.md` lists the direct `fuse_fs -> peer/discover/handover` and `peer -> discover` edges and scopes `fuzzcorpus` imports to test-only uses; both Zig-shape guides stop citing `knownCommand` as an `inline for` precedent. No runtime changes.
- **Review prompts corrected for remaining stale symbols (`parseCommand`/`FuseInHeader`/`healPieceIfGen` in `zig-idiomatic-review.md`/`zig-best-practices-review.md`, `pool_queue` in `net-send-review.md`, five-guide count in `agentrules-review.md`).** `parseCommand` (`inline for` over `Command`) replaces nonexistent `knownCommand`/`dispatched_commands`; `FuseInHeader` replaces `FuseInitMsg`; `pool_queue` replaces prose `inline-ring`/`pool queue`. No runtime changes.
- **Review prompts corrected for counter and checkout scoping (`fill_err_*`/`probeOrderLess` in `net-send-review.md`, `checkout-zig` in `build-ci-review.md`, `.gauntlet.lock` in `docs-drift-review.md`).** `net-send` names the four per-tier fill counters and the `probeOrderLess`/`addrTieLess` probe-order leg; `build-ci` scopes `persist-credentials: false` to `checkout-zig` (release publish keeps its own narrow-permissions checkout); `docs-drift` bars `.gauntlet.lock` edits matching sibling guides. No runtime changes.

### Fixed - 2026-12-11
- **Overflowed identity stamps, lease goodput priors, and benchmark rates clamp instead of aliasing or inventing (`normalizeStamp` in `src/store.zig`, `clampEwma`/`pushPath`/`updateGoodput`/`finishFetch` in `src/discover.zig`, `_rate_range_mibs`/`_summarize_sweep_rates` in `scripts/run_benchmarks_and_plots.py`).** A trailer carry past `i64` bounds now pins to `(max, 999_999_999)` / `(min, 0)` instead of collapsing onto `(bound, rem)` beside exact bound stamps; lease `mbps` priors and EWMA samples cap at the 1 TB/s `rangeBps` ceiling; benchmark throughputs drop non-positive passes instead of dividing by a 0.1 ms floor.
- **Gate requires ShellCheck `>= 0.11.0` (`version_ge` in `scripts/check.sh`).** Distro `shellcheck` silently ignores unknown `.shellcheckrc` `enable=` names, weakening the gate on old installs; the floor plus the existing `--list-optional` name check now fail closed naming the PATH version. `CONTRIBUTING.md` and `.shellcheckrc` updated to the floor. No daemon changes.
- **JSON error hint and non-UTF-8 path encoding keep string types and valid UTF-8 verbatim (`writeErrorJson`/`jsonStringBytes`/`printPaddedCell` in `src/main.zig`).** `writeErrorJson` now validates `hint` as UTF-8 too, so an invalid-UTF-8 hint falls back to the fixed error string instead of `std.json` emitting it as a byte array. `jsonStringBytes` copies valid multibyte sequences verbatim and escapes only stray bytes as `\u00XX`, so mixed names like `café\xff` decode as `caféÿ` instead of mojibake `cafÃ©ÿ`. `status` text table pads keys by code points (`utf8CodePointCount`), not bytes, so wide keys align the value column. No wire/on-disk changes.
- **Restore-drill unit no longer namespaces its scratch dir (`scripts/nas/modelfs-drill.service`, `scripts/test_nas_unit_policy.sh`).** `PrivateTmp=yes` also privates `/var/tmp` (not only `/tmp`), so `MF_DRILL_SCRATCH=/var/tmp/modelfs-drill` was host-hidden and deleted at unit stop, contrary to the shipped comment; the directive is dropped and the NAS unit policy test pins both the absence and the scratch path. No daemon, CLI, or wire changes.
- **`update --reload` timeout no longer deletes `update.req` (`cmdReload` in `src/main.zig`).** On signal failure or ack timeout the CLI unlinked `update.req`, so a slow-but-alive daemon reaching `execHandover` found no request and dropped the mount unserved. The CLI now leaves `update.req` for its consumers (`execHandover`, startup adopt) to unlink and discards only the stale `update.ack`; a leftover request cannot replay because every `SIGUSR2` is preceded by a fresh atomic publish. `update_wait_ms`/`update_poll_ms` are now test-tunable `var`s; the timeout path is pinned by a test with a never-acking child.
- **CLI help-topic, meta-value, and attached `-o` refusals name the token (`metaUnknownTopic`/`metaValueFlag`/`classifyMeta`/`peelOutput`/`parseArgs`/`reportUnknownCommand` in `src/main.zig`).** `help <unknown>` now exits 2 naming the topic with a closest-command suggestion (was `help takes at most one command` for a single unknown token); `--help=foo`, `--version=foo`, `-h=foo`, and `-V=foo` report `<flag> does not take a value` at every position (top level previously said `unknown flag`); `-ojson`/`-otext` attached forms work before and after the command like `-o=json`. Exit codes unchanged (0 ok, 1 failed, 2 usage).
- **CLI result/error stream and exit-code contract tightened (`cmdUpdate`/`cmdDupes`/`classifyMeta`/`cli` in `src/main.zig`).** `update` version-comparison lines print on stdout in text mode (were stderr via `std.debug.print`; JSON unchanged). `dupes <paths>` collects per-path failures and emits prose per path in text mode or one joined `{"error":...}` object as the last stderr line in JSON mode (was one object per missing/corrupt manifest). `help <cmd> <cmd>` and other second topics now exit 2 (`help takes at most one command`) instead of printing usage; `help <unknown>` names the same refusal instead of `help takes no arguments`. Exit codes unchanged otherwise (0 ok, 1 failed, 2 usage).
- **VM harness derives guest apt snapshot from installer and requires cloud-init `done` (`GUEST_SNAPSHOT_DATE` in `scripts/run_vm_cluster_e2e.sh`, `scripts/test_static_recipe.sh`).** Guest `Acquire::SnapshotDate` now derives from `scripts/install_libfuse3_dev.sh` default (single source; `test_static_recipe.sh` pins derivation, not literal parity). After `cloud-init status --wait`, harness also requires `"status": "done"`, since `--wait` exits 0 on cloud-init error. No runtime changes.
- **Lease-learned peer dials refuse link-local/metadata and non-unicast ranges; origin pread/pwrite/stat refuse intermediate symlink components (`isLeaseDialableHost`/`isLeaseDialableIp` in `src/sys.zig`, `pushPath` in `src/discover.zig`, `originIntermediatesOk` in `src/store.zig`).** See **Upgrade from 0.29.0**. Operator `--seed` bootstrap keeps `isDialableHost` (`pushPath` `operator_seed` in `src/discover.zig`, pinned by `refresh bootstraps loopback and link-local seeds` test); lease-learned dials pass `isLeaseDialableHost`.
- **`assert_static_elf` decodes little-endian ELF fields host-independently (`elf_le_uint` in `scripts/lib.sh`, `scripts/test_extract_fuse3_arm64.sh`).** `od -t u8/u2` decodes in host byte order, so a big-endian host misread `e_phoff`/`e_phentsize`/`e_phnum`, `PT_DYNAMIC.p_offset`, and dynamic tags/values and rejected valid static-PIE releases. Fields now assemble from `od -t x1` bytes; regression pin shims `od` to big-endian answers. LE hosts unchanged.
- **Gate now probes GNU `od` capabilities instead of presence (`require_gnu_od` in `scripts/lib.sh`).** Verifies `od -An -t x1|u2|u8 -j -N` (used by `assert_aarch64_elf`/`assert_static_elf`) before ELF checks run; `require_gnu_tools`, `check.sh`, `cross_aarch64.sh`, and `build_static.sh` call it, so BusyBox/musl-userland hosts fail early naming GNU coreutils rather than mid-ELF-check. Pinned in `scripts/test_extract_fuse3_arm64.sh`; prerequisites in `CONTRIBUTING.md` now state the glibc/GNU-host requirement matching the README claim.
- **`test_hot_reload.sh` keeps its per-run PSK in a 0700 `mktemp -d` dir (`scripts/test_hot_reload.sh`).** The fixed `SCRATCH_DIR/hot-reload` path recreated the PSK in a world-traversable leftover dir (644 window under umask 022); now per-run 0700 temp dir removed on exit trap, matching sibling harnesses. No daemon, wire, or test-behavior changes.
- **Ty runs all rules at error; CI shellcheck drops blanket SC2312 (`pyproject.toml`, `scripts/check.sh`, `scripts/sbom.py`, `.github/workflows/release.yml`, `scripts/test_static_recipe.sh`).** Replaced mypy-strict downgrade with `[tool.ty.rules] all = "error"`, `strict-generic-narrowing = true`, `python-platform = "linux"` (pinned by `check.sh`); narrowed `Match.group`/`findall`/`tomllib.loads` Any leaks in `sbom.py` via `_group1`/`_group2` helpers. CI `run:` shellcheck now excludes only SC2154 (YAML env vars); release version check assigns before `test`. No runtime behavior changes.
- **Symlinked checkout paths work end to end (`mkdirAll` in `src/sys.zig`, `ROOT_DIR` in `scripts/lib.sh`, pool test in `src/peer.zig`).** `mkdirAll` now link-checks only the final component (ancestor symlinks pass, final symlink still `-ELOOP`, final non-dir still `-ENOTDIR`), so cache/origin paths under a symlinked worktree (e.g. `/workspace -> /agent/...`) no longer fail with `errno 40`; `lib.sh` resolves `ROOT_DIR` with `pwd -P`. The worker-pool test no longer seeds 31 connections at once (above the `max_inflight` admission cap, where excess is refused and counted in `http_dropped`); batches cap at `max_inflight`. CONTRIBUTING and `check.sh --help` document the file-qualified single-file test loop (`-Dtest-filter=peer.test`).
- **Syncoid SSH host-key verification + NAS policy ExecStartPost scan (`scripts/nas/syncoid-models.service`, `scripts/dr_pool_restore.sh`, `scripts/check.sh`).** Replica syncoid now passes `StrictHostKeyChecking=yes` (pinned `known_hosts` required; unverified or changed NAS host keys are refused instead of auto-accepted), matching the VM harness. NAS unit scan also flags secrets and `/tmp` payloads on `ExecStartPost`/`ExecStartPre`, whose argv is equally `/proc`-visible. No runtime changes.
- **VM cluster harness NFS export and host-key failure path (`scripts/run_vm_cluster_e2e.sh`).** Guest `/export/ai` now uses `root_squash` (matching production `sharenfs`) instead of `no_root_squash`; `ssh-keyscan` failure (30 s, no host key) now aborts with a named guest instead of `|| true` proceeding to opaque SSH failures against an empty `known_hosts`. No runtime changes.
- **SBOM generator drops unused `typing-extensions` SPDX entry and fails on stale `_SPDX` entries (`scripts/sbom.py`).** Entry named a package absent from `uv.lock` and never emitted; self-test now rejects any `_SPDX` key no BOM component uses, so a future lock package cannot inherit a guessed license. No new/removed packages; `sbom.cdx.json` unchanged.

### Performance - 2026-12-11
- **FUSE write stats the open origin fd once, not a by-path re-stat (`originPwriteStat` in `src/store.zig`, `mf_write` in `src/fuse_fs.zig`).** `mf_write` paid two `originIntermediatesOk` walks (an `lstat` per directory segment) plus open/close twice per write — one in `originPwrite`, again in the follow-up `statOrigin` size/identity sample. `originPwriteStat` serves pwrite and sample from one walk/open (`fstat` on the same `O_NOFOLLOW` fd, like `truncateWithClose`); delayed NFS write errors still surface at `closeWrite`. No behavior, wire, or on-disk changes.
- **`modelfs pull` hashes LFS bytes inline during download; FUSE `truncate` stats the open fd (`fetchOne` in `src/hf.zig`, `truncateWithClose` in `src/fuse_fs.zig`).** `fetchOne` now wraps the file writer in `std.Io.Writer.Hashed` so SHA-256 verification costs no second full read of the landed file from origin storage. `truncateWithClose` reads size/identity via `sys.fstat(fd)` on the `O_NOFOLLOW` fd it just truncated instead of a second `lstat` by path, removing a redundant origin lookup and a swap-window. No behavior, wire, or on-disk changes.

### Refactored - 2026-12-11
- **Dead wrapper and repeated comments removed (`diagFailed`/`printErr`, `writeErrorJson`/`emitStderr` in `src/main.zig`, `preadAll`/`pwriteAll`/`writeAll`/`readOnce` in `src/sys.zig`, `Bitfield.filled`/`lastSet` in `src/piece.zig`, `phase`/`ordered`/`freePercent` tests in `src/cull.zig`, clock tests in `src/determinism.zig`).** `printErr` (identical to `diagFailed`) deleted; its fifty-plus call sites use `diagFailed`. The duplicated fallback emission in `writeErrorJson` collapses to `error_json_fallback` plus `emitStderr`. Repeated `Raw syscall returns` lines and test comments that restated the following assertion are deleted; the single contract notes on `linuxRead`/`linuxWrite` remain. No behavior, wire, or on-disk changes.

### Tests - 2026-12-11
- **Bounded thread-sync spins and tightened loose assertions (`handleConn`/`noteCompleted` in `src/peer.zig`, `statusAgeSecs` in `src/main.zig`, `hostname`/`validId` in `src/discover.zig`, `kernelReleaseOk` in `src/sys.zig`, `parseHostPort` in `src/proto.zig`, `completeFill` race test in `src/store.zig`).** Peer/store tests that spun unboundedly on thread flags now poll with a deadline and fail instead of hanging the suite; `/have` and `/data` tests poll `http_completed` before asserting `http_nanos > 0`, closing a race with the deferred charge in `noteCompleted`; the `boot_s` age test pins the 5s gap instead of the 120s staleness bound; `hostname` must pass `validId`; `kernelReleaseOk` pins numeric compare at 10.x/4.0/2.x; `parseHostPort` pins empty/space ports and the 65535 boundary. No runtime changes.

### CI - 2026-12-11
- **Gate preflight timed; `ci.sh` failing jobs name themselves (`gate_step`/`gate_fail` in `scripts/check.sh`, `ci_failed` in `scripts/ci.sh`, pinned by `scripts/test_scripts_help.sh`).** Preflight (venv/python/toolchain pins) now runs as timed step `gate preflight`, so its failure leaves a `failed` row in `gate-timings.txt` instead of an empty file CI uploads clean; `gate_step`/`gate_fail`/`ci_done`/`ci_failed` clamp negative elapsed (unreadable `/proc/uptime` fallback in `mono_now_s`) to 0. `ci.sh` EXIT trap prints the failing job, elapsed seconds, and completed/passed/skipped jobs instead of exiting under `set -e` with no timing line. No check added, removed, or reordered past preflight.
- **Gate skips announce themselves; CI fetches tags; venv cache keys on `pyproject.toml` (`gate_skipped`/`GATE_SKIPPED` in `scripts/check.sh`, `fetch-tags` in `.github/actions/checkout-zig/action.yml`, `cache-dependency-glob` in `.github/actions/setup-gate-tooling/action.yml`, pinned by `scripts/test_scripts_help.sh`).** Changelog/tag parity in tagless checkouts now prints `SKIP:` at once and a `SKIPPED (not passed):` line in the pass summary, instead of a mid-gate note under an unqualified pass; CI's shallow checkout fetched no tags, so parity now runs there instead of skipping everywhere. The venv cache key adds `pyproject.toml` (its `[dependency-groups]` pins the ruff/ty versions `uv.lock` resolves), so a pin bump no longer restores a stale venv. No runtime changes.

### Removed - 2026-12-11
- **Deleted dead `uriSchemeIs` (`src/httpfetch.zig`) and pass-through `writeStateFd` (`src/handover.zig`, callers use `sys.memfdSealed` in `src/sys.zig`).** `uriSchemeIs` had no production caller (redirect downgrade check compares schemes inline in `fetchNoRedirectLeak`); `writeStateFd` only forwarded to `memfdSealed`. No runtime, wire, or on-disk changes.
- **Deleted unreachable `fetchWithTimeout` `.none` bypass and payload/method branches (`fetchWithTimeout`/`fetchNoRedirectLeak` in `src/httpfetch.zig`).** All three production callers (`hf.pull` listing/download, `update.fetchUrl`) pass a concrete deadline and GET with no payload; `.none` and bodied/method variants were reachable only from tests. Tests now pass a 5 s deadline and still pin direct-connection and redirect behavior. No runtime, wire, or on-disk changes.

### Build - 2026-12-11
- **Explicit Zig toolchain pin in CI, tree-local Zig caches, and `SOURCE_DATE_EPOCH` on shipped recipes (`.github/actions/checkout-zig/action.yml`, `pin_zig_caches`/`require_zig` in `scripts/lib.sh`, `scripts/build_static.sh`, `scripts/cross_aarch64.sh`).** `checkout-zig` now reads `minimum_zig_version` from `build.zig.zon` and passes it explicitly to `setup-zig` instead of relying on its empty-version `.zon` read (which falls back to `latest` on failure). `require_zig` pins `ZIG_LOCAL_CACHE_DIR`/`ZIG_GLOBAL_CACHE_DIR` under the tree so shipped builds never read or write `~/.cache/zig`. `build_static.sh` and `cross_aarch64.sh` export `SOURCE_DATE_EPOCH` (default `1704067200`, overridable) because Zig 0.17 embeds a wall-clock build timestamp otherwise. No runtime or wire changes.

## [0.29.0] - 2026-12-09

### Documentation - 2026-12-09
- **Condensed documentation, docstrings, comments, and changelog entries across `src/`, `scripts/`, `docs/`, `.github/`, and root markdown files.** Removed redundant phrasing while preserving technical precision, invariants, symbol references, and gate behavior; updated `sbom.cdx.json` for `scripts/lib.sh` digest parity. No runtime or wire changes.

## [0.28.0] - 2026-12-08

### Fixed - 2026-12-08
- **`mf_create` omits `O_TRUNC` on empty files; harness scripts pass shellcheck 0.12 (`mf_create` in `src/fuse_fs.zig`, `scripts/ci.sh`, `scripts/run_cluster_e2e_9nodes.sh`, `scripts/run_vm_cluster_e2e.sh`, `scripts/test_static_recipe.sh`).** Opening an already-empty file with `O_TRUNC` bumps `mtime`/`ctime` on btrfs, breaking `createReplayApplied` on FUSE `create` replay; `mf_create` now opens without `O_TRUNC` when `!excl` and calls `sys.ftruncate(fd, 0)` only if `st_size != 0`. `ci.sh`, `run_cluster_e2e_9nodes.sh`, and `run_vm_cluster_e2e.sh` enable `inherit_errexit`; `test_static_recipe.sh` avoids piped `grep -Fq` under `pipefail`.

### Documentation - 2026-12-08
- **Aligned `AGENTS.md` gate list and token chains with `scripts/check.sh` and `loadToken`.** Added missing Gates items (`-Dsanitize-c=full`, `libfuse3-dev` pin parity, static test recipe, NAS unit policy), moved `--help` handlers before suites, added `$XDG_CACHE_HOME/huggingface/token` to HF token lookup (`loadToken` in `src/hf.zig`), fixed `Store.claimHydrateBuf` location (`src/store.zig`), and noted `uv` bumps in dependabot. No runtime changes.

### Tests - 2026-12-08
- **Strengthened tests to assert exact behavior (`appendExt`/`isListening`/`statfsPath` in `src/sys.zig`, `freePercentChecked` in `src/store.zig`, `setInitRequest` in `src/fuse_fs.zig`, `thisAssetName` in `src/update.zig`, `shownOr` in `src/proto.zig`, `digestOrder` in `src/piece.zig`, `fetchWithTimeout` in `src/httpfetch.zig`, `checkRangeReply` in `src/peer.zig`).** Added missing coverage for sidecar suffix policy, handover `SO_ACCEPTCONN`, and null free-percent handling; pinned live kernel floor, all five clock doors, and wall clock; pinned exact widest tick-line length/refusal, `rebuilds_max`/`raced_attempts_max` values, embedded-version round-trip, `fetchWithTimeout` deadline arm, and full-`u64` range neighbours. No runtime changes.

### Performance - 2026-12-08
- **Shared origin fd across span hydration; failed probes suppress re-dials for one TTL (`originOpenRead`/`originPreadFd` in `src/store.zig`, `ensureRange` in `src/fuse_fs.zig`, `hydrateRange`/`probeSlots` in `src/peer.zig`, `probeBackoffActive`/`noteProbeDown`/`noteProbeMismatch` in `src/discover.zig`).** Cold span reads and `/data` hydration now reuse one origin fd per range instead of opening/closing per 8 MiB piece. Failed probes suppress re-dials to that peer for the 2 s have-cache TTL; grid mismatches still log once without suppressing. No wire/on-disk/retry-budget changes.

### Fixed - 2026-12-08
- **Monotonic elapsed timings, full-instant lease sweep, UTC recovery snapshots (`gate_step`/`gate_fail` in `scripts/check.sh`, `ci_done` in `scripts/ci.sh`, `sweepDir`/`sweepCutoff` in `src/discover.zig`, `touchPathNs` in `src/sys.zig`, `docs/recovery.md`).** Gate/CI step durations now read `mono_now_s` (`/proc/uptime`) instead of wall-clock `SECONDS`. Lease sweep compares full `(sec, nsec)` instants instead of truncating to whole seconds (preventing <300 s premature unlinks). Documented pre-cleanup snapshot now uses second-resolution UTC. No wire/on-disk/CLI changes.
- **Refused relpaths exit 2; `dupes --all` names unreadable manifests; `schema` ignores env; `help <cmd>` prints help (`refuseCliRel`/`cmdPin`/`cmdVerify`/`cmdDupes`/`cmdDupesAll`/`parseArgs`/`classifyMeta` in `src/main.zig`).** Escaping or `.cluster` paths in `pin`/`unpin`/`verify`/`dupes` now exit 2 (`kind: "usage"`). `dupes --all` ends stderr with a `failed` diagnostic when a manifest is unreadable even under `--log err`. `schema` skips env validation (explicit flags still validate). `help status`/`--help status` print help instead of exiting 2. No daemon/wire/on-disk changes.
- **Saturated or refused counter tops (`downloadTimeout`/`Report.addPulled`/`addSkipped` in `src/hf.zig`, `internPath`/`rememberOpenForIno` in `src/fuse_fs.zig`, `checkKnobs` in `src/handover.zig`).** Capped pull download timeout budget at 7 days (preventing `i64` saturation on huge declared sizes). At `maxInt(u64)`, `next_ino` refuses minting, `next_fh` returns no-record handle 0, `nlookup` saturates, and `decode` refuses counter-top handover blobs. No change for reachable counts.
- **`modelfs verify` exits 1 on unreadable cached piece bytes (`cmdVerify` in `src/main.zig`).** Missing/short `cache/data/<rel>` reads now count separately, report the cache read failure instead of the no-hashes suffix, and exit 1 while keeping marks intact. Clean verifies and genuine mismatches unchanged.
- **VM-cluster harness pins apt snapshot via `write_files` on every guest (`make_vm` in `scripts/run_vm_cluster_e2e.sh`, `scripts/test_static_recipe.sh`).** Moved `20260101T000000Z` `Acquire::SnapshotDate` config from NFS guest `runcmd` (post-package phase) to `write_files` on all four guests before apt runs; `test_static_recipe.sh` pins the mechanism, parity with `install_libfuse3_dev.sh`, and absence from `runcmd`. No runtime changes.
- **No-FUSE e2e suite and DR pin capture pass `-o text` explicitly (`scripts/run_e2e_tests.sh`, `docs/recovery.md`).** Avoids piped auto-JSON mismatch on `modelfs pins`. No runtime changes.
- **ShellCheck 0.10 floor named in diagnostics and setup (`scripts/check.sh`, `CONTRIBUTING.md`).** Optional-check failure now reports PATH version and the 0.10 minimum. No rule/CI changes.
- **Wall-clock status fallback ages future stamps symmetrically; cluster poll deadlines use monotonic clock (`statusAgeSecs` in `src/main.zig`, `mono_now_s`/`mono_deadline_s`/`mono_deadline_passed` in `scripts/lib.sh`).** Legacy `now_s`-only `status.json` now takes symmetric gap instead of saturating future stamps to 0. 9-node and VM cluster poll loops now read `/proc/uptime` instead of wall-clock `SECONDS`. No wire/on-disk changes.
- **Finite `TimeoutStartSec` on all shipped NAS oneshots (`scripts/nas/modelfs-snap-age.service`, `modelfs-drill-log.service`, `modelfs-offsite-age.service`, `notify-admin@.service`, `scripts/test_nas_unit_policy.sh`).** Bounded read-only alarms at 5 min and notifier at 1 min (drop-in overridable) so hung pools trigger `OnFailure=`; `test_nas_unit_policy.sh` requires finite bounds on all `nas/*.service`. No schedule/retention changes.
- **DR inventory and procedure A specify off-spark pin capture (`docs/recovery.md`).** Names `modelfs pins --cache`, requires copying pins off the spark after changes, and updates section 3 hardening text for all six bounded oneshots. No runtime changes.

### Documentation - 2026-12-08
- **Aligned identity-trailer and advertise-port docs with v2 codec and `bindAll` (`manifestLen`/`Manifest` in `src/piece.zig`, `fuzzOriginIdOne` in `src/store.zig`, `docs/architecture.md`).** Updated trailer comments to cover both 24-byte v1 and 40-byte v2 (`ctime`) forms; credited `bindAll` (`src/peer.zig`) for unique advertised ports and `isDialableHost` (`src/sys.zig`) for `--advertise`. No runtime changes.

### CI - 2026-12-08
- **Missing gate-timings upload now errors; `require_python` venv test fails loudly without `.venv` (`.github/workflows/ci.yml`, `scripts/test_static_recipe.sh`, `scripts/test_scripts_help.sh`).** Changed `if-no-files-found` from `ignore` to `error` on both `check` jobs (pinned by `test_static_recipe.sh`); removed silent skip when `.venv/bin/python3` is missing in `test_scripts_help.sh`. No runtime changes.

### Upgrade from 0.27.0 - 2026-12-08
- **`modelfs update` refuses non-hardened ELF assets (`replaceVerifiedPath` in `src/update.zig`, `verifyHardenedElf` in `src/elf_check.zig`).** Assets lacking PIE, full RELRO/`BIND_NOW`, RW `GNU_STACK`, or no `RPATH`/`RUNPATH` fail with `error.UnverifiedElf` before rename. Shipped glibc and musl builds pass; self-hosted assets must meet this bar. `[Unreleased]` only (not in `v0.27.0`).
- **Handover refuses short PSKs, zero piece/listen, or newly overlapping origin/cache/mount paths (`decode`/`encode` in `src/handover.zig`, `refused_overlap_names` in `src/main.zig`).** Valid `v0.27.0` blobs still decode; rejected blobs leave the old daemon serving and log the knob on stderr. Fix symlink overlaps or remount before updating.
- **Writers now emit 40-byte v2 identity trailers (`OriginId.write`/`appendTo` in `src/store.zig`); pre-v2 binaries refuse them.** New readers accept 24-byte v1 (mtime-only) and no trailer for safe rolling upgrades. Older binaries (`v0.27.0` and earlier) treat v2 sidecars as `BadBitfield` (refill) and v2 manifests as `BadManifest` (origin-only, never wrong bytes). Discard `meta/*.pieces` and `.cluster/manifests/` before rolling back. `[Unreleased]` only (not in `v0.27.0`).
- **`modelfs schema` bumps clispec to `0.4` (`Doc.clispec` in `src/clispec.zig`).** Adds `pins` and `--psk` declarations; removes `config`'s refused `dir` positional. Consumers pinning exact `0.3` fail closed; `0.x`-compatible consumers keep working.
- **New exit-2 refusals:** `modelfs update --check --reload` (`parseArgs`), `modelfs config` combining `MODELFS_PSK_VALUE` with `--psk`/`MODELFS_PSK` (`mountScope`/`ConflictingPsk`), and whitespace-only `--origin`/`--cache`/`--psk` (`refuseEmpty` in `src/main.zig`).

### Changed - 2026-12-08
- **Moved lease-address and dial-gate helpers to owning modules (`discover.leaseAddrs` in `src/discover.zig`, `sys.isDialablePeerIp` in `src/sys.zig`, `proto.AdvertiseAddr` in `src/proto.zig`).** Unified `Opts.advertise` onto `proto.AdvertiseAddr`. No runtime changes.

### Security - 2026-12-08
- **Cache root tightened to 0700; `modelfs pull` verifies LFS sha256 before rename (`Store.ensureLayout` in `src/store.zig`, `parseTree`/`fetchOne` in `src/hf.zig`).** `ensureLayout` now `fchmod`s the cache root to `0700` via `O_DIRECTORY|O_NOFOLLOW` to block local symlink races on `status.json`/`update.req`. When a tree listing includes a 64-hex `lfs.oid`, `fetchOne` hashes downloaded bytes and refuses rename on mismatch (leaving `.part` for rerun); non-LFS files keep size checks.
- **HTTPS fetches refuse cleartext downgrades; self-update staging uses exclusive creation (`fetchNoRedirectLeak` in `src/httpfetch.zig`, `replaceVerifiedPath` in `src/update.zig`).** Redirects from `https://` to `http://` fail as invalid redirect locations (http-first unchanged). Staged `<dest>.tmp.<pid>` now opens `O_EXCL|O_NOFOLLOW`, fsyncs, and verifies before rename, failing closed on pre-planted names.

### Documentation - 2026-12-08
- **Threat model and security policy updated for hardened-ELF self-update gate and hop-1-only bearer fetch (`docs/threat-model.md`, `SECURITY.md`).** Documented `verifyHardenedElf` (`src/elf_check.zig`, narrows but does not close R11) and replaced `std.http.Client` redirect-strip claims with `fetchNoRedirectLeak` (`src/httpfetch.zig`, drops bearer on all redirects); noted `v0.27.0` predates both in `SECURITY.md`. No runtime changes.

### CI - 2026-12-08
- **Gate-timing uploads are rerun-safe and retention-bounded (`.github/workflows/ci.yml`, `.github/workflows/release.yml`).** Added `overwrite: true` on `gate-timings-*`, set `retention-days` to 7 (timings) and 1 (release intermediates), and pinned both in `scripts/test_static_recipe.sh`. No recipe changes.

### Fixed - 2026-12-08
- **Concurrent `dr_point_restore.sh --execute` fails on run lock (`scripts/dr_point_restore.sh`).** Holds `flock` on `.modelfs-point-restore.lock` beside the clone mountpoint so overlapping runs abort before snapshotting/cloning (inert lock left behind; dry runs unlocked; pinned by `test_dr_restore_drill.sh`). No runtime changes.

### Changed - 2026-12-08
- **`modelfs schema` bumps to clispec `0.4` (`Doc.clispec`/`schemaJson` in `src/clispec.zig`).** Reflects added `pins` command, `--psk` on `status`/`peers`/`pin`/`unpin`/`verify`/`dupes`/`pull`/`update`/`schema`, and removal of `config`'s refused `dir` positional. Updated tests (`src/main.zig`) and docs (`README.md`, `docs/architecture.md`, `docs/threat-model.md`). No wire/on-disk changes.
- **Corrected `0.26.0` release note:** clarified it is a version-only re-tag of `0.25.0` with no `src/` changes (Zig 0.17.1, cache-concurrency fixes, and Ruff 0.17.6 shipped in `0.25.0`).

### Fixed - 2026-12-08
- **Closed build-recipe drift (`build_static_flags`/`static_test_flags` in `scripts/lib.sh`, SBOM check in `.github/workflows/release.yml`, missing-file check in `scripts/repro_check.sh`, `.off` sanitize on shipped exe in `build.zig`).** Shared musl static flags between build and test (pinned by `test_static_recipe.sh`), re-verified `sbom.cdx.json` before release publish, failed `repro_check.sh` on deleted tracked files, and scoped `-Dsanitize-c` to tests only. No runtime changes.

### Fixed - 2026-12-08
- **Apt `libfuse3-dev` SBOM component uses package version instead of snapshot timestamp (`fuse_dev_version`/`_deb_components` in `scripts/sbom.py`).** Uses `FUSE_DEV_VERSION` (`3.14.0-5build1`) for `version`/purl, moves snapshot date to `ubuntu:snapshot-date` property, hashes `install_libfuse3_dev.sh`, pins all three in self-test, and regenerates `sbom.cdx.json`. No runtime changes.

### Fixed - 2026-12-08
- **Handover blocks short PSKs and newly overlapping paths (`decode`/`encode` in `src/handover.zig`, `refused_overlap_names`/`cmdHandover` in `src/main.zig`).** Both encode and decode enforce `proto.min_psk_bytes` (`error.PskTooShort`/`error.BadPsk`); replacement image re-validates mount/origin/cache realpaths. `scripts/run_benchmarks_and_plots.py` now uses `secrets.token_hex(32)` PSK. No format changes for valid blobs.

### Fixed - 2026-12-08
- **Corrected factual drift in three review guides (`docs/review-guides/zig-idiomatic-review.md`, `net-send-review.md`, `build-ci-review.md`).** Replaced hardcoded Zig 0.17 with `minimum_zig_version`; clarified `haveFromHead` (`src/peer.zig`) absent `X-Piece-Size` (`0` = unknown) vs advertised `0` (`error.BadPieceSize`) and grid mismatch `probe_err` in `probeWorker`; assigned workflow-to-script flag parity to `build-ci-review.md` item 4. No runtime changes.

### Fixed - 2026-12-08
- **`modelfs pins -o json` keeps non-UTF-8 paths as strings; threat model updated for post-`v0.27.0` controls (`cmdPins` in `src/main.zig`, `docs/threat-model.md`, `SECURITY.md`).** Routed `cmdPins` JSON through `writeJsonParts` (with planted-name test); documented `pins` (`Store.listPins`/`walkPins`), measured drill-record validation (`scripts/check_drill_log.sh`), 12 h/24 h NAS `TimeoutStartSec` bounds, and named handover token-copy errors (`adoptUpdateToken`/`cmdHandover`). No wire/on-disk changes.
- **VM-cluster harness pins noble packages and fails on missing tracked files (`make_vm`, `scripts/run_vm_cluster_e2e.sh`).** Pinned `libfuse3-dev` (`3.14.0-5build1`), `fuse3`, `nfs-kernel-server`, `curl`, and `xz-utils` to snapshot `20260101T000000Z`; dropped `--ignore-failed-read` from source tar. No runtime changes.
- **JSON output keeps non-UTF-8 paths as strings (`jsonStringBytes`/`writeJsonParts` in `src/main.zig`).** `pin`, `pull`, `peers`, and `dupes` now emit path/id fields through `jsonStringBytes` (escaping invalid bytes, preserving valid UTF-8) instead of `std.json` byte arrays. No wire/on-disk changes.
- **Restored `pull`/`update` bearer auth on hop 1 only (`fetchWithTimeout`/`fetchNoRedirectLeak` in `src/httpfetch.zig`).** Zig 0.17.1 `std.http.Client.sendHead` omitted `privileged_headers`; shared fetch now drives `client.request` directly, sending `HF_TOKEN`/`GITHUB_TOKEN` on hop 1 and stripping it on every redirect (still capped at 3 hops). Anonymous requests unchanged.

### Fixed - 2026-12-08
- **Replayed `RENAME_EXCHANGE` no longer swaps back (`Store.renameOrigin` in `src/store.zig`).** Tracks completed file exchanges in a 16-slot ring of post-swap `OriginId` pairs and purge epochs; matching retries converge as no-ops while intervening mutations or directory pairs still swap. No wire/on-disk changes.

### Documentation - 2026-12-08
- **Recorded post-`v0.27.0` drift in `docs/threat-model.md`/`SECURITY.md`; deflaked hydrate-discard test (`src/fuse_fs.zig`).** Documented `main`-only controls (`checkKnobs`/`error.BadKnob`, `mountScope`/`ConflictingPsk`, `update --check --reload`, `printStatusCell`/`cmdPeers` gates, widened `assert_static_elf`, `-Dsanitize-c=full`) distinct from `v0.27.0`. Replaced bare yield with 1 ms sleep in `hydratePiece fails closed` test. No runtime changes.

### CI - 2026-12-08
- **Fixed empty apt-snapshot override, VM harness `sudo -n`/retries, NAS oneshot timeouts, and weekly CI schedule (`scripts/install_libfuse3_dev.sh`, `scripts/run_vm_cluster_e2e.sh`, `scripts/nas/syncoid-models.service`, `scripts/nas/modelfs-drill.service`, `.github/workflows/ci.yml`).** Switched snapshot default to unset-only so empty reads live archive; enforced `sudo -n` and curl retries in VM harness; set 24 h / 12 h `TimeoutStartSec` on syncoid/drill; added weekly CI schedule (pinned by `test_static_recipe.sh`/`test_nas_unit_policy.sh`). No runtime changes.

### Refactor - 2026-12-08
- **Unified trailer constant, trailer-append helper, and socket timeout setter (`manifest_identity_len` in `src/piece.zig`, `OriginId.appendTo` in `src/store.zig`, `setSockOptTimeout` in `src/sys.zig`).** Removed duplicate `manifest_identity_legacy_len`, routed four trailer writes through `OriginId.appendTo`, shared `setSockOptTimeout` across receive/send/both timeout helpers, and named unused FUSE `fi`/`conn` params `_`. No runtime changes.

### Fixed - 2026-12-08
- **Handover update-token OOM now logs cause (`adoptUpdateToken`/`cmdHandover` in `src/main.zig`).** Replaces silent `catch null` so failed `State.update_token` copy prints why no ack will be written. No wire/on-disk changes.

### Fixed - 2026-12-08
- **Drill-log alarm requires full drill record; backup config matches exact placeholder (`scripts/check_drill_log.sh`, `scripts/backup_config.sh`).** Alarm now validates full `dr_restore_drill.sh` fields (`snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`, pinned by `test_dr_restore_drill.sh`); `backup_config.sh` matches whole `MF_*` values instead of suffixes (allowing e.g. `tank/ai-backup`). No schedule/dataset changes.

### Added - 2026-12-08
- **`modelfs pins` exports sorted cache pins for DR (`cmdPins` in `src/main.zig`, `Store.listPins` in `src/store.zig`).** Lists pin markers as lines or JSON without `--origin` or creating cache layout, skipping `.cluster`, symlinks, and non-regular entries; replay via `modelfs pin <relpath> --origin ...`. No on-disk format changes.

### Refactor - 2026-12-08
- **Named retry bound and bitfield pack math (`Store.raced_attempts_max` in `src/store.zig`, `bitInByte` in `src/piece.zig`).** Replaced literal `4` in 5 guarded re-stat loops (`mf_open`/`fileForRead`, `serveHave`/`serveData`) with `Store.raced_attempts_max`; added `piece.bitInByte`, named `full_bytes`/`rem_bits_count`, and used `@divCeil`/`Bitfield.bytesLen` in decode fuzz oracle. No runtime changes.
- **Extracted shared `fetchWithTimeout` from `src/update.zig` to leaf module `src/httpfetch.zig`.** Decoupled `src/hf.zig` from self-update; pinned in `src/determinism.zig` and added to `docs/architecture.md`. No runtime changes.

### Fixed - 2026-12-08
- **Closed three config validation gaps (`refuseEmpty`/`parseArgs` in `src/main.zig`, `decode`/`checkKnobs` in `src/handover.zig`).** Refused whitespace-only `--origin`/`--cache`/`--psk` flags; aligned `modelfs config` with mount's `MODELFS_PSK_VALUE` + `--psk`/`MODELFS_PSK` conflict refusal; rejected zero piece/listen, invalid id, or undialable advertise/seed at handover `decode` with `BadKnob`. No format changes.

### Fixed - 2026-12-08
- **Replayed FUSE `create` preserves its warmed cache entry (`mf_create` in `src/fuse_fs.zig`, `Store.createReplayApplied`/`Store.warmupCreated` in `src/store.zig`).** `warmupCreated` records origin identity and generations; non-`O_EXCL` replay matching an unchanged empty file converges without re-detaching or bumping purge epoch. Intervening writes still truncate and distrust. No wire/on-disk changes.

### Fixed - 2026-12-08
- **Cross-libc hostname buffer and `XDG_CACHE_HOME` HF token lookup (`hostname`/`copyHostnameId` in `src/discover.zig`, `loadToken` in `src/hf.zig`).** Sized hostname scratch for 255-byte kernel names across glibc/musl with loud fallback to `node` on truncation. Added absolute `$XDG_CACHE_HOME/huggingface/token` between `$HF_HOME/token` and `$HOME/.cache/huggingface/token` (relative ignored). No wire/on-disk changes.

### Fixed - 2026-12-08
- **`modelfs update` enforces hardened ELF bar before rename (`replaceVerifiedPath` in `src/update.zig`, `verifyHardenedElf` in `src/elf_check.zig`).** Requires PIE, full RELRO/`BIND_NOW`, RW `GNU_STACK`, and no `RPATH`/`RUNPATH`; refuses and unlinks non-conforming files as `error.UnverifiedElf`. Both shipped builds pass.
- **Closed two Python type-gate holes (`pyproject.toml`, `scripts/sbom.py`).** Explicitly enabled `strict_equality` and `disallow_redefinition`; removed sole `# type: ignore[arg-type]` in `scripts/sbom.py` via `_array` narrowing. No script behavior changes.
- **Fixed non-finite EWMA prior and `-minInt(i32)` inflight delta (`Catalog.updateGoodput`/`finishFetch`/`inflight` in `src/discover.zig`).** Reset EWMA unless prior is finite and `> 1`; compute `inflight` magnitude in `i64`. No wire/on-disk changes.

### Refactor - 2026-12-08
- **Inlined single-use aliases and simplified `digestOrder` (`src/clispec.zig`, `src/discover.zig`, `src/fuse_fs.zig`, `src/piece.zig`).** Removed `output_enum`/`log_enum`, `Catalog.probe_down_cap`/`fetch_down_cap`, and `fill_discard_retries_max`; delegated `digestOrder` to `std.mem.order`. No runtime changes.

### Performance - 2026-12-08
- **`/data` streaming samples recency once per range instead of per chunk (`streamRange` in `src/peer.zig`).** Shares one `sys.monoSec` call across sendfile/fallback loops; per-chunk `armSndTimeout` deadline checks and piece-sized chunking remain unchanged. No wire/on-disk changes.

### Fixed - 2026-12-08

- `pull` failure in JSON mode emits one stderr error object with actionable `hint` (`HF_TOKEN`, rate limit, timeout) and no stray bare log line; text mode folds hint into the single failure line.
- `update --check --reload` exits 2 (`usage`) instead of silently reloading; schema notes the conflict.
- `schema` declares `--psk` on `status`, `peers`, `pin`, `unpin`, `verify`, `dupes`, `pull`, `update`, and `schema`, matching `parseArgs` (only `mount` reads the file).
- **`modelfs peers` filters out undialable leases (`cmdPeers` in `src/main.zig`).** Skips rows whose id fails `validId` and drops addresses failing dotted-quad/dialable/port-zero checks, matching `Catalog.refresh`/`pushPath`. Valid leases unchanged.

### Fixed - 2026-12-08
- **Aligned `clispec`, meta commands, and echoed text with documented contracts (`commands`/`config_args` in `src/clispec.zig`, `classifyMeta`/`metaBadOutput`/`cmdUpdate`/`printStatusCell` in `src/main.zig`).** Removed `config`'s refused `dir` positional from `schema`; accepted trailing `-o`/`--output` on `help`/`version`; routed bad `update --repo` through `diagUsage` + `displayName`; gated `status` text-table keys/strings through `displayName`. JSON passthroughs unchanged.

### Fixed - 2026-12-08
- **E2E harnesses prefer pinned `.venv` over stale PATH `python3` (`require_python` in `scripts/lib.sh`).** Prepends `.venv/bin` when present; pinned via shim test in `scripts/test_scripts_help.sh`.

### Fixed - 2026-12-08
- **Logged cull and open-handle failures; re-checked probe claim after every wake (`Store.cullOneOnDisk`/`cullDiskBatch`/`punchDiskBatch` in `src/store.zig`, `rememberOpenForIno` in `src/fuse_fs.zig`, `Catalog.probeWait` in `src/discover.zig`).** Warn on `PATH_MAX` overflow in disk cull, failed `disk_ops` claim in `punchDiskBatch`, and `rememberOpenForIno` OOM fallback; `probeWait` now loops against remaining `probe_wait_max_ms` deadline on spurious wakes. No wire/on-disk changes.

### Documentation - 2026-12-08
- **Corrected factual drift in four review guides (`docs/review-guides/build-ci-review.md`, `docs-drift-review.md`, `agentrules-review.md`, `zig-best-practices-review.md`).** Noted local `./` actions are unpinned, composites run side-by-side, and external pins may be 40- or 64-hex; added `MODELFS_PSK` to PSK source lists; added `hf -> update` edge and clarified `main` position in layer map. No runtime changes.

### Fixed - 2026-12-08
- **Strengthened static ELF verifier and added `-Dsanitize-c=full` test leg (`scripts/lib.sh`, `build.zig`, `scripts/check.sh`).** `assert_static_elf` now also verifies eager binding (`DT_BIND_NOW`/`DF_BIND_NOW`/`DF_1_NOW`) and `DF_1_PIE` (fixtures in `test_extract_fuse3_arm64.sh`). Added `-Dsanitize-c` (off by default) and `zig build test -Doptimize=safe -Dsanitize-c=full` to `check.sh`. Measured and omitted `-ffile-prefix-map` (Zig already uses relative `./.deps/...` paths and stripped releases drop DWARF). No runtime changes.

### CI - 2026-12-08
- **Timed every gate step and uploaded timings in CI (`scripts/check.sh`, `scripts/test_scripts_help.sh`, `scripts/ci.sh`, `.github/workflows/ci.yml`).** Converted remaining two bare `===` banners to `gate_step` (pinned by `test_scripts_help.sh`), printed per-job seconds in `ci.sh`, and uploaded `.scratch/gate-timings.txt` as `gate-timings-<arch>` (`if: always()`). No runtime changes.

### Fixed - 2026-12-08
- **SBOM inventories pinned `uv` and Python toolchains (`scripts/sbom.py`).** Reads exact `setup-uv` `version` from `.github/actions/setup-gate-tooling` (`uv` 0.12.13) and `.python-version` (`python` 3.12.16) as excluded-scope `application` components (with parser self-tests), moves `.deps/fuse3-arm64/README.md` URLs to `https://`, and regenerates `sbom.cdx.json`. No runtime changes.

### Fixed - 2026-12-08
- **Same-size rewrites with preserved mtime now invalidate cache (`OriginId` in `src/store.zig`).** Added 40-byte v2 identity trailer carrying `st_ctim` alongside `st_mtim` on `meta/*.pieces` and `.cluster/manifests/`: any `ctime` move wipes marks (including chmod-only bumps) and distinguishes rewrites from NFS mtime lag. Writers emit v2; readers accept v2, 24-byte v1, and no trailer (pre-v2 binaries reject v2 as `BadBitfield`/`BadManifest`; see `### Upgrade from 0.27.0`). `walkData` now orders disk-cull victims by `ctime` (nsec tie-break).

### Fixed - 2026-12-08
- **Pre-6.6 musl `chmod` fallback, target-width LP64 gate, and aarch64 Zig digest (`chmod`/`chmodFallbackErrno` in `src/sys.zig`, `build.zig`, `scripts/lib.sh`, `scripts/sbom.py`, `CONTRIBUTING.md`, `scripts/check.sh`).** Added `EOPNOTSUPP` alongside `EINVAL`/`ENOSYS` for `/proc/self/fd` chmod fallback; checked target pointer width in `build.zig` to refuse x32 cross-builds; added `ZIG_AARCH64_TARBALL_SHA256` to `lib.sh`, `sbom.cdx.json`, `CONTRIBUTING.md`, and `check.sh`. No behavior changes on supported hosts.

## [0.27.0] - 2026-12-07

### Refactor - 2026-12-07
- **Removed dead helpers (`src/store.zig`, `src/update.zig`, `src/elf_check.zig`).** Deleted unused `Store.growAndCopyIntoCache`, `Store.noteOriginId`, `Store.healPiece` (superseded by `healPieceIfGen`), `update.fetch_timeout`, and `elf_check.VerifyError`. No runtime changes.

### Fixed - 2026-12-07
- **Restore drill refuses concurrent runs (`scripts/dr_restore_drill.sh`).** Full drills hold `flock -n` on `${SCRATCH_DIR}/drill.lock` before cloning; duplicates fail naming the lock (`--age-only` stays unlocked). Pinned by `scripts/test_dr_restore_drill.sh`; documented in `docs/recovery.md` §6.
- **Replayed FUSE `truncate` no longer re-wipes cache (`Store.applyTruncate` in `src/store.zig`, `truncateWithClose` in `src/fuse_fs.zig`).** Records applied origin identity, size, and generations so identical replays converge as no-ops while intervening mutations still wipe; `truncateWithClose` no longer fails on origin close error after truncate lands. No wire/on-disk changes.
- **Pinned floating Python/apt inputs and provenance digests (`.python-version`, `scripts/check.sh`, `scripts/sbom.py`).** Exact-pinned `.python-version` to `3.12.16` (enforced by `check.sh`); inventoried `libfuse3-dev (apt noble, snapshot)` and arm64 `NOTICE`/`copyright`/`README.md` digests in `sbom.cdx.json`; rejected empty `APT_SNAPSHOT_DATE` default and missing `ZIG_TARBALL_SHA256` reference in `CONTRIBUTING.md`. No runtime changes.

### Performance - 2026-12-07
- **Linearized probe grouping and catalog scans (`groupPathsByPeerId` in `src/peer.zig`, `Catalog.peerCount`/`collectCachedCands`/`snapshot` in `src/discover.zig`).** Amortized append + single sort replaces quadratic realloc/insertion sort; one-pass scans leverage `pathListLess` order; pre-reserved snapshot/probe lists. Probe order and membership unchanged.

### Documentation - 2026-12-07
- **Documented unpinned setup prerequisites and scoped `ci.sh` claims (`CONTRIBUTING.md`, `zig build ci`, `scripts/ci.sh --help`, `scripts/check.sh --help`).** Listed `shellcheck`, `coreutils`, and `uv` installs; switched manual `scripts/*.py` commands to `.venv/bin/python3`; clarified `ci.sh` runs host-runnable legs only (skipping native aarch64). No runtime changes.

### Refactor - 2026-12-07
- **Moved shared validators to owning modules (`relOk` in `src/proto.zig`, `parseV4`/`isDialableHost` in `src/sys.zig`).** Decoupled `src/hf.zig` from `store` and `src/main.zig` from `discover` for address parsing; pinned homes in `src/determinism.zig`. No runtime changes.

### Fixed - 2026-12-07
- **Per-run random harness PSKs and pinned VM SSH host keys (`scripts/run_e2e_tests.sh`, `run_cluster_e2e_9nodes.sh`, `run_vm_cluster_e2e.sh`, `test_fault_tolerance.sh`, `test_hot_reload.sh`).** Generated 64-char `secrets.token_hex(32)` 0600 PSKs per run (clearing 32-byte `min_psk_bytes`); pinned VM host keys via `ssh-keyscan` into per-run `known_hosts` across all 28 ssh/scp calls. No runtime changes.
- **Structured JSON error objects for scriptable CLI failures (`src/main.zig`).** Routed `resolveOriginDir`, `ensureDirReal`, `loadPsk`, `buildSeeds`, `validateCachePieceSize`, `pin`/`unpin`/`verify`/`dupes`/`peers` gates, bare invocation, and bad leading `-o`/`--output` through `diagFailed`/`diagUsage`; stopped emitting `kind: "failed"` on up-to-date `update --check`. Daemon logs unchanged.
- **Refused non-Default_Ignorable invisible format signs; guaranteed UTF-8 JSON errors (`relOk`/`containsControl` in `src/proto.zig`, `writeErrorJson`/`reportUnknownCommand` in `src/main.zig`, `max_rel_bytes` in `src/peer.zig`).** Blocked Arabic Cf (`U+0600..U+0605`, `U+06DD`, `U+070F`, `U+0890`/`U+0891`, `U+08E2`), Kaithi (`U+110BD`, `U+110CD`), and Egyptian joiners (`U+13430..U+1343F`); fell back to fixed JSON error on invalid UTF-8 messages; gated unknown commands via `proto.displayName`; named `max_rel_bytes` (4096). No wire/on-disk changes.
- **Added CLI HTTPS timeouts and logged discarded daemon errors (`fetchWithTimeout` in `src/update.zig`, `list`/`fetchOne` in `src/hf.zig`, `writeAck`/`logStatsTick` in `src/fuse_fs.zig`, `src/store.zig`, `src/peer.zig`).** Bounded listings/release metadata at 30 s and downloads at 1 MiB/s (`ListingTimeout`/`DownloadTimeout`/`FetchTimeout`); logged handover ack, stats tick, manifest reserve, and probe group failures; removed dead `cachedFor`.
- **Saturated non-finite path scores and HF pulled-byte totals (`pathScore` in `src/discover.zig`, `Report.addBytes` in `src/hf.zig`).** Floored non-finite EWMA goodputs explicitly at 1 B/s; saturated `Report.bytes` at `maxInt(u64)`. Normal values unchanged.

### Fixed - 2026-12-07
- **Enforced portability floors (`sys.fsCount`/`requireKernelFloor` in `src/sys.zig`, `mf_statfs` in `src/fuse_fs.zig`, `validateCachePieceSize` in `src/main.zig`, `build.zig`, `require_gnu_tools`/`require_gnu_dd` in `scripts/lib.sh`).** Read statfs counters via `sys.fsCount` against signed glibc `__fsword_t`; rejected targets outside x86_64/aarch64 LP64 little-endian in `build.zig`; checked kernel >= 3.17 at mount/handover startup (`memfd_create`/`F_ADD_SEALS`); probed GNU `gzip -n`, `sha256sum`, `cmp`, `od`, `dd status=none` by capability. Documented in `README.md`/`docs/architecture.md`.
- **Failed early on non-GNU `tar` (`require_gnu_tar` in `scripts/lib.sh`, `CONTRIBUTING.md`).** Capability-probed GNU tar flags before deb extract, license tarball, and repro tree copy. No recipe output changes.
- **`modelfs update` disables core dumps and wipes bearer buffer when `GITHUB_TOKEN` is set (`cmdUpdate` in `src/main.zig`).** Refuses fetch if `disableCoreDumps` fails; unset/empty token unchanged. Documented in `docs/architecture.md`/`docs/threat-model.md`.
- **`modelfs pull --dest ""` exits 2 instead of writing to origin root (`cmdPull` in `src/main.zig`).** Routes empty `--dest` through `relOk` refusal like `--revision ""`.
- **`run_cluster_e2e_9nodes.sh` validates `MF_CLUSTER_BASE_PORT` (1..65526, base-10 via `10#`) before spawning.** Exits 1 by name on invalid values.
- **Blocked symlinks in Procedure B copy-back and empty-restore logging in Procedure C (`scripts/dr_point_restore.sh`, `scripts/dr_pool_restore.sh`).** `dr_point_restore.sh` rejects any symlink component in snapshot or live paths; `dr_pool_restore.sh` verifies DEST is mounted with >=1 non-`.cluster`/`.zfs` file before holds/RTO log; added SC1091 disables on workflow `lib.sh` sources.

### Fixed - 2026-12-07
- **Added mount defaults and tag-derived `--log`/`--output` enums to `modelfs schema` (`src/clispec.zig`, `src/main.zig`).** Documented defaults (`--listen` 18080, `--piece` 8388608, `--psk` `/etc/modelfs.psk`, `--brun`/`--bcull`/`--bstop` 10/7/3, `--direct-io`/`--kernel-cache`, `--allow-other`, `--detach`/`--foreground` with later-flag-wins notes) and derived enum lists from `std.log.Level`/`Output` tags. No runtime changes.
- **Enforced 32-byte minimum cluster PSK length (`loadPsk` in `src/main.zig`, `proto.min_psk_bytes` in `src/proto.zig`).** Both file and `MODELFS_PSK_VALUE` refuse trimmed secrets `< 32` bytes (`error.PskTooShort` with regeneration hint; `openssl rand -hex 32` = 64 chars passes). Rotate short secrets across all nodes together.

### Documentation - 2026-12-07
- **Corrected `armChunkTimeout` comments and ShellCheck floor notes (`src/peer.zig`, `.shellcheckrc`, `scripts/check.sh`, `CONTRIBUTING.md`).** Updated references to `armRcvTimeout`/`armSndTimeout`, noted `refDigitsU64`/`refHttpStatusIs` alias `src/proto.zig`, and documented ShellCheck >= 0.10 for `check-set-e-suppressed`. No runtime changes.

### Tests - 2026-12-07
- **Added every-job-once concurrency tests for peer worker pool and probe fan-out (`src/peer.zig`).** Tested batches of 1, 7, 15, 16, 31 jobs (`dispatchConn`/`poolWorker`) and 6 probe groups (5 holders + 1 dead peer) asserting exact execution counts and >1 worker spawned. No production changes.

### Documentation - 2026-12-07
- **Fixed status heartbeat clock order and R11 attestation note in `docs/threat-model.md`.** Clarified `statusAgeSecs` prefers `boot_s` over `mono_s` then `now_s`, and noted optional SLSA attestation verification while updater enforces SHA-256 only. No code changes.

### Refactor - 2026-12-07
- **Deduplicated internal helpers (`unlinkArtifacts` in `src/store.zig`, `pollFuseOrWakeup` in `src/fuse_fs.zig`, `refDigitsU64`/`refHttpStatusIs` aliases in `src/peer.zig`, `sweepWriteLease`/`sweepExists` in `src/discover.zig`, `_cleanup_sweep_mount` in `scripts/run_benchmarks_and_plots.py`).** Also fixed misattached doc comment on `unlinkDataAndMeta`. No runtime changes.

### CI - 2026-12-07
- **Added signed build provenance attestations to releases (`.github/workflows/release.yml`, `scripts/sbom.py`).** Publish job runs SHA-pinned `actions/attest` (v4.2.2, `id-token: write`, `attestations: write`) over binaries, `modelfs-licenses.tar.gz`, `sbom.cdx.json`, and `SHA256SUMS`; verify with `gh attestation verify <asset> --repo maci0/modelfs --signer-workflow maci0/modelfs/.github/workflows/release.yml`. `modelfs update` still checks `SHA256SUMS` only (R11 unchanged). Regenerated `sbom.cdx.json`.

### Documentation - 2026-12-07
- **Updated `docs/threat-model.md` (R10, B6, mitigations, date 2026-12-07) to reflect 0600 `modelfs pull` weight mode (`stagePartial` in `src/hf.zig`).** Documented residuals: 0755 destination dirs, skipped existing files keep mode, operator-copied files unchanged. No code changes.

### Fixed - 2026-12-07
- **Normalized nanosecond field in `OriginId.read` (`src/store.zig`).** Floor-carries out-of-range nsec into sec (saturating at `i64` bounds) so planted trailers with `nsec >= 1e9` cannot spoof total instant order; kernel trailers unchanged.
- **Bounded `Store.getIdentifiedInner` rebuild loop at `rebuilds_max` (`src/store.zig`).** Fails fast with `error.Contended` under sustained mutation races; unified `detachInner`'s four artifact sweeps into `detachArtifacts`.
- **Made release re-runs converge (`.github/workflows/release.yml`).** Overwrites same-name artifact uploads and reconciles leftover drafts with current assets and notes before publishing.
- **`modelfs dupes` exits 1 (`failed`) when a named path has no manifest (`cmdDupes` in `src/main.zig`).** Prints partial report (or `no manifests to compare` in text mode) then exits 1, matching clispec and `docs/architecture.md`.
- **`modelfs schema <prefix>` matches by plain name prefix (`schemaJson` in `src/clispec.zig`).** E.g. `st` matches `status`; `s` matches `status` and `schema`.
- **`check_drill_log.sh` ages the greatest UTC stamp rather than file-last line.** Handles clock steps back during append while still alarming on any future stamp.
- **Recorded gate step timings and failed closed on empty policy scans (`scripts/check.sh`, `scripts/ci.sh`).** Writes `.scratch/gate-timings.txt` (`STEP<TAB>SECONDS<TAB>ok|failed` with EXIT trap); fails on grep/awk errors or empty `scripts/*.py`/`scripts/nas/` globs; `ci.sh` prints `SKIP:` and passed/skipped counts.

### Build - 2026-12-07
- **Single-sourced musl static test flags in `scripts/lib.sh` (`static_test_flags`).** Consumed by CI `static-linux`, `release.yml`, `scripts/ci.sh`, and `CONTRIBUTING.md`; verified by `scripts/test_static_recipe.sh` (run in `check.sh`). Shipped binary bytes unchanged.
- **Pinned apt snapshot (`Acquire::SnapshotDate`, `MF_APT_SNAPSHOT_DATE`, default `20260101T000000Z`, empty = live archive) and `LC_ALL=C`/`TZ=UTC` in `scripts/install_libfuse3_dev.sh`.** `scripts/check.sh` enforces `FUSE_DEV_VERSION` parity with `.deps/fuse3-arm64/libfuse3-dev_*.deb`.

## [0.26.0] - 2026-12-04

### Release - 2026-12-04
- Version-only re-tag of `v0.25.0`: changes only version declarations (`build.zig.zon`, `README.md`, `SECURITY.md`, `docs/threat-model.md`, `sbom.cdx.json`, changelog heading) with no `src/` or `build.zig` changes. Zig 0.17.1, cache-concurrency fixes, and Ruff 0.17.6 shipped in `0.25.0`.

## [0.25.0] - 2026-12-03

### Release - 2026-12-03
- **No `v0.25.0` tag or GitHub release exists.** Commit `c1241d5` bumped version declarations to `0.25.0`, but no tag was pushed and no `v0.25.0` assets were published (footer link is unpublished). Changes shipped in `c1241d5` and reached release assets in `v0.26.0` (version-only re-tag).

### CI - 2026-12-03
- **Bumped ruff pin to 0.17.6** in `pyproject.toml`, `uv.lock`, and `sbom.cdx.json`. Dev tooling only.

### Build - 2026-12-03
- **Upgraded toolchain pin to Zig 0.17.1 and adopted 0.17 idioms (`build.zig.zon`, `scripts/lib.sh`, `sbom.cdx.json`, `build.zig`, `src/`).** Migrated `build.zig` to 0.17 APIs (`b.root`, `b.fmt`, `b.pathList`, `b.graph.cwdRelativePath`, `std.lang.Optimize` `.debug`/`.fast`, comptime `@import("build.zig.zon").version`, `dependOnFileContents`/`dependOnDirectoryMetadata`) and replaced `CheckObject` with host-native `src/elf_check.zig` (PIE, full RELRO, `BIND_NOW`, RW `PT_GNU_STACK`, no `DT_RPATH`/`DT_RUNPATH`). Updated scripts/workflows to `-Doptimize=fast`. Migrated `src/` to `@splat`, `@backingInt`/`@fromBackingInt`, `@divCeil`, `field_names`/`field_types`, `std.mem.print`/`printSentinel`/`Allocator.print`/`dupeSentinel`, `std.mem.find*`, `std.Io.Dir.path`, `utf8Decode2`/`3`/`4`, and `builtin.target.*`. No runtime changes.

### Fixed - 2026-12-03
- **Fixed test UAF in `src/store.zig` (`readServed`/`beginFill` tests).** Evicted via `st.forget(...)` instead of setting `f.dead = true` while leaving entries in `st.files` (caught by Zig 0.17 `SafeAllocator`).
- **Stopped `truncateWithClose` (`src/fuse_fs.zig`) from reallocating `file.bits` while `file.xferBusy()`.** Clears buffer in place and defers resize, matching `Store.reconcile`/`growToLocked`.
- **Blocked `Store.openCacheUnlocked` and `Store.saveBits` on `file.dead` under `file.mu` (`src/store.zig`).** Prevents detached entries from touching recreated files at the same path.
- **Tightened atomics, refcounting, manifest serialization, and teardown (`src/store.zig`, `src/fuse_fs.zig`, `src/peer.zig`, `src/main.zig`).** `Store.files` owns a ref (`refs = 2` on insert; `.acq_rel` drop on `releaseFile`); `Cached.manifest_mu` serializes `publishManifest` (snapshotting state in one `file.mu` window and preserving `manifest_dirty`); `Cached.xfer` uses release/acquire/seq_cst; cold-miss probes lock `file.mu` via `Store.bitSet`; `onUsr2`/`removeHandoverSignal` use `.seq_cst` Dekker pair, restore `SIGUSR2` before clearing globals, and mark `fuse_session_exit` before `wakeup_w`; `State.deinit`/`handleConn` pair `http_inflight` and guard `State.leaked` in `teardownMount`.
- **Fixed post-hydration recency, early-uptime warn gates, and `u64` range overflow (`src/fuse_fs.zig`, `src/peer.zig`).** `mf_read` stamps recency after `ensureRange`; `Server.last_{auth,method,drop}_warn_ms` init to `-auth_warn_min_gap_ms`; `checkRangeReply` uses `std.math.add` to reject `[0, maxInt(u64)]`.
- **Hardened benchmark harness and aligned unit labels (`scripts/run_benchmarks_and_plots.py`, `docs/benchmarks.md`, `docs/figures/fig{2,3,4,5}_*.svg`, `README.md`).** Checked `p.poll()` after `wait_for_ping`, failed on missing Benchmark 2 mount file, verified exact bytes in `_drain_read`, defaulted to `-Dcpu=baseline` (`--cpu native` opt-in), fixed Benchmark 2 to 256 MiB with warmup/`sync`, standardized `MiB/s` and `4 MiB` labels, and recorded commit/toolchain/host provenance.
- **Enforced strict ASCII-digit CLI parsing (`proto.parseStrictUint` in `src/proto.zig`, `src/main.zig`, `src/handover.zig`).** Rejected `+`/`_` in `--listen`, `--seed`, `--advertise`, watermarks, and `--state-fd`.
- **Epoch-guarded `statOrigin` -> `getIdentified` (`Store.getIdentifiedGuarded`, 256 `purge_epochs` shards in `src/store.zig`, `src/fuse_fs.zig`, `src/peer.zig`).** Bounded re-stat retries on `mf_open`, `fileForRead`, `serveHave`, `serveData` (direct `originPread` fallback in `mf_read` on sustained races); refused mtime rollback on same inode (`OriginId.strictlyOlderSameIno`); persisted adopted `OriginId` for legacy marked sidecars.
- **Guarded `mf_truncate`/`mf_create`, made `cmdVerify` read-only, bypassed cache past `trackedEnd` (`src/fuse_fs.zig`, `src/store.zig`, `src/main.zig`, `src/peer.zig`).** `truncateWithClose` routes through `Store.applyTruncate` (clears marks even on same-size truncate); `mf_create` uses `detachAndDistrust` + `warmupCreated`; `cmdVerify` uses `getIdentifiedReadOnly`; ranges straddling `piece.trackedEnd` stream from `originPread` via `piece.rangeTracked`.
- **Isolated detached cache inodes, sequenced write-throughs, guarded `cmdVerify`, rejected unmarkable fills early (`src/store.zig`, `src/fuse_fs.zig`, `src/main.zig`, `src/piece.zig`).** `detachAndDistrust` unlinks `cache/data/<rel>` and `meta/<rel>.pieces` (preserving `pin/`); `Cached.write_seq` + `applyWriteThrough` guard concurrent writers/shrinks/inode swaps/races; `beginFill`/`completeFillMarked`/`pieceReady`/`touchRangeMatches` reject `invalPending()`/`idx >= nbits` early; `cmdVerify` uses `openCacheReadOnly` and unlinks stale sidecars when daemon is live or sidecar changed; `fuzzBitfieldPersistOne` uses `-|`; fixed `throughput-vs-piece.{drawio,png}` §4 label (64 MiB on 256 MiB).
- **Wait-free two-epoch `Cached.xfer` draining, write/unlink race guards, `readServed` TOCTOU fix (`src/store.zig`, `src/fuse_fs.zig`, `src/peer.zig`, `scripts/run_benchmarks_and_plots.py`).** Packed two 14-bit transfer epochs + drain bits + `active_epoch` in `Cached.xfer` to prevent sticky `invalPending()` starvation; tied `mf_write` to `snapshotWriteBase`/`applyWriteThrough`; claimed `beginXferEpoch` before `file.mu` in `readServed`; randomized benchmark PSK (`token_hex(16)`), scrubbed `MODELFS_*`, passed `--log err`; qualified 2026-09-11 Benchmark 2 docs/figures as verified `/data` (BLAKE3 + `sendfile`).
- **Blocked post-invalidation `cache_fd` overwrites under active `xfer`, guarded `tryLoadManifest`, added benchmark spread (`src/store.zig`, `src/fuse_fs.zig`, `scripts/run_benchmarks_and_plots.py`, `docs/benchmarks.md`).** Deferred cache writes via `xfer_inval_bit` until transfer quiescence; snapshotted `size0`/`gen0` in `verifyExpect`/`expectedHash` and short-circuited on `file.dead`; ran 6 symmetric Benchmark 1 rounds with min-max spread across Benchmarks 1-4.
- **Closed `healPieceIfGen` ABA, stale `tryLoadManifest` resets, `ll_open`/`ll_rename` path TOCTOU, `serveHave` OOM lock hold, and seeder manifest re-reads (`src/store.zig`, `src/peer.zig`, `src/fuse_fs.zig`).** Added `Cached.heal_gen` check in `verifyRange`; dropped stale `tryLoadManifest` outcomes; checked `file.hashes`/`classifyVerifyLocked` before NFS manifest reads; resolved `st.nodes.get(ino)` under `nodes_mu` in `rememberOpenForIno`; released `file.mu` before sending `serveHave` 500.
- **Generation-checked `verifyExpect`/`healPieceIfGen`, `ioRead` C-ABI `EINTR`, contiguous `RangeScratch` freshness, run-deduped `countManifestPairs` (`src/store.zig`, `src/peer.zig`, `src/fuse_fs.zig`, `src/main.zig`, `scripts/run_benchmarks_and_plots.py`).** Paired digests with `file.writes` in `verifyRange`; set `errno = EINTR` and returned `-1` on handover exit in `ioRead`; tracked contiguous hydrated runs past 64 pieces in `RangeScratch`; hoisted `struct_stat` and checked buffer bounds in `LlDirFiller.run`; deduped sorted ID runs in `countManifestPairs`; averaged asc/desc best-of-3 benchmark passes with write warmup.
- **Re-checked `rangeFilled` in `readServedClaimed`, geometry in `hydrateRange`/`verifyRange`, deferred resize/truncate healing in `reconcile` (`src/store.zig`, `src/peer.zig`, `scripts/run_benchmarks_and_plots.py`, `docs/architecture.md`).** Fell back to `originPread` if marks cleared under `xfer`; verified exact piece length in `touchRangeMatches`/`pieceReady` (500 without false `serve_verify_fail`); healed deferred resize/`truncate_deferred` once `xfer == 0`; isolated bench bins per `-Dcpu`, cleaned `origin/.cluster`, warmed passes; fixed `8 MiB / 1 ns` rate (`~8.4e15 B/s`) and 2026-09-11 figure caveat.
- **Clamped `readServedLocked` to `fsize`, rejected shrink-raced fills in `hydrateRange`, tracked `Cached.manifest_gen` (`src/store.zig`, `src/peer.zig`, `scripts/run_benchmarks_and_plots.py`).** Prevented post-EOF reads on deferred shrink; replied 500 + `abortFill` on shrink-raced hydration; verified `manifest_gen` in `publishManifest`; verified `_copy_through` byte counts and clarified Benchmark 3 `>= 2M` write path.
- **Re-validated `Store.reconcile` identity adoption under `sidecar_mu -> file.mu`; guarded leaked shutdown exits with `std.c._exit` (`src/store.zig`, `src/main.zig`).** Prevented UAF/zeroing of borrowed slices while detached peer workers remain alive.
- **Serialized `Store.distrust` against `copyIntoCacheLocked`; released `probe_inflight` before peer transfer (`src/store.zig`, `src/peer.zig`).** `distrust` takes `content_mu -> sidecar_mu -> file.mu` outside `Store.mu` and `copyIntoCacheLocked` checks `writes == pre_writes`; `fillFromPeers` releases `probeRelease` right after `probeCandidates`.
- **Guarded `Store.reapIdle` fd close and moved `punchDiskBatch` epoch sample before `open` (`src/store.zig`).** Required `!f.dead`, `f.refs == 2`, `!f.content_active` before closing `cache_fd`; sampled `purge_epoch` under `Store.mu` before opening `cache/data/<rel>`.
- **Made custom-io `/dev/fuse` `ioRead` nonblocking (`src/fuse_fs.zig`).** Sets `O_NONBLOCK` on `st.fuse_fd` (restored before `execHandover`), reading directly and calling `poll` only on `EAGAIN`/`EWOULDBLOCK` to avoid multi-worker handover deadlock and extra `poll` syscalls.
- **Captured `t0 = sys.monoNs(self.io)` before `defer noteCompleted` in `handleConn` (`src/peer.zig`).** Fixed near-zero `http_nanos` recordings on `/have` and `/data`.
- **Hardened `proto.zig` PMU instruction-count test against multiplexing and LICM.** Discards multiplexed `TOTAL_TIME_ENABLED`/`TOTAL_TIME_RUNNING` windows, fails on `ioctl` error, and runs `head` through `doNotOptimizeAway`.

### Performance - 2026-12-03
- **Added `Bitfield.nextSet`, batched `cmdVerify` sidecar writes, and short-circuited `ensureRange` (`src/piece.zig`, `src/main.zig`, `src/fuse_fs.zig`).** `@ctz` word-skipping in `nextSet`; single sidecar write after verify loop; early return before `HydrateBuf` claim when `dead`/`invalPending()`.
- **Added `Cached.cull_empty` negative cache, 64 KiB streaming `cmdVerify`, and `< 16`-byte SIMD guard (`src/store.zig`, `src/main.zig`, `src/proto.zig`).** Skipped empty cull entries, checked `Store.files` before `pinExists` in `walkData`, stream-hashed `cmdVerify` with 64 KiB stack buffer bounded by `lastSet()`, guarded `containsControl` 16-byte SIMD with `if (s.len >= 16)`.
- **Cut hot-path sidecar writes, allocations, re-parses, and copies (`src/store.zig`, `src/piece.zig`, `src/proto.zig`, `src/peer.zig`, `src/discover.zig`, `src/fuse_fs.zig`).** Skipped all-zero sidecar writes, unchanged-byte `Bitfield.resize` reallocs, and 64-bit `@divCeil` in `trackedEnd`; folded aligned count into `manifestOverlapPrepared`; trimmed only matched headers in `headerGet2`/`3`; stack-snapshotted `serveHave` bitmaps <= 16 KiB; shared `finishBodyLen`; reused `havePut` buffers; rejected bad `cullOne` candidates before refcounting; shifted live path prefix in `considerVictim`; computed `rd_sec` once per `mf_read`.
- **Avoided redundant manifest rewrites on peer fills and dead NVMe writes on unmarked sub-piece ingests (`src/store.zig`, `scripts/run_benchmarks_and_plots.py`).** Set `manifest_dirty` only on new/changed digests; skipped cache open/`pwriteAll`/`fadviseDontneed` when writes neither cover a full piece nor overlap marked pieces; raised Benchmark 2 payload to 256 MiB.
- **Group-commit sidecar persistence and bounded peer worker pool (`src/store.zig`, `src/peer.zig`).** Moved `persistSidecar` outside `file.mu` under `Cached.sidecar_mu` with `bits_gen`/`saved_bits_gen` coalescing; replaced per-connection thread spawn/detach with lazy `max_inflight` (16) worker pool + ring buffer (`dispatchConn`/`poolWorker`/`Server.isBusy`).
- **Shared `RwLock` on `Cached.content_mu`, 64 MiB `claimHydrateBuf` pool, paginated `cullMemBatch`, condition-based `probeWait`, single-direction socket timeouts (`src/store.zig`, `src/fuse_fs.zig`, `src/peer.zig`, `src/discover.zig`, `src/sys.zig`).** Parallel disjoint fills via shared `content_mu`; atomic-bitmask buffer pool; `(at, rel)` cull pagination past 32 entries; `Catalog.probe_cond` waits; atomic empty-list fast-paths; `readFileAllocNoFollowStat`; cached `cfd` on `RangeScratch`; `setSockRcvTimeout`/`setSockSndTimeout`; benchmark `finally:` cleanup and `-dirty` provenance; re-rendered `throughput-vs-piece.png` with `MiB/s`.
- **Condition-variable wakeups (`Cached.fill_cond`, `Store.disk_ops_cond`), out-of-lock `forget`/`distrust`, and hot-path trims (`src/store.zig`, `src/peer.zig`).** Replaced sleep polling in `beginFill`/`waitDiskOpLocked`; ran `forget`/`distrust` unlinks outside `Store.mu` under `disk_ops`; skipped redundant `noteOriginIo` RMWs and duplicate `setSockTimeout`; anchored `RangeScratch.markFresh` at first hydrated piece; stopped `cullMemBatch`/`cullDiskBatch` on short batches.
- **Streaming at-rest verification, batched culling, portable SIMD scans, lock-free warm `beginXfer`, out-of-lock disk culling, $O(N \log N)$ `dupes --all` (`src/peer.zig`, `src/proto.zig`, `src/store.zig`, `src/piece.zig`, `src/fuse_fs.zig`, `src/main.zig`).** 64 KiB streaming BLAKE3 + `RangeScratch.fresh_mask` in `verifyRange`; `@Vector(16, u8)` in `containsControl`/`relOk` and `@Vector(32, u8)` in `digestEql`; lock-free Dekker `beginXfer`; 16-piece batched fsync + coalesced `fallocate(PUNCH_HOLE)` in `cullBatch`; cached PSK SHA-256 (`proto.bearerOkDigest`); in-place NUL-terminated FUSE paths, single `fuse_add_direntry`, 64-chunk `ll_forget_multi`; inverted-index `cmdDupesAll`.

## [0.24.0] - 2026-11-13

### CI - 2026-11-13
- **Bumped ruff pin to 0.17.4** in `pyproject.toml`, `uv.lock`, and `sbom.cdx.json`. Dev tooling only.

### CI - 2026-11-12
- **Enabled `avoid-negated-conditions` and `useless-use-of-cat` in `.shellcheckrc`.** Style-only brace/double-bracket checks stay off. No script changes.

### Changed - 2026-11-12
- **Moved `parseHostPort` from `src/main.zig` to `src/proto.zig` beside `LeaseAddr` and `default_port`.** Contract unchanged (missing port = `default_port`, empty host = `BadHostPort`, port 0 = `ZeroPort`, >u16 = `Overflow`); `--listen` keeps its parser.

### CI - 2026-11-12
- **Consolidated checkout (`persist-credentials: false`) + `mlugg/setup-zig` into `.github/actions/checkout-zig`** across all 7 build jobs in `ci.yml` and `release.yml` (publish job keeps its `contents: write` checkout). Pins/`sbom.cdx.json` unchanged.

### Performance - 2026-11-12
- **Eliminated extra lock/xfer trips on warm FUSE reads (`Store.readServedHeld` in `src/store.zig`, `mf_read` in `src/fuse_fs.zig`).** Resolves `cache_fd` under the existing `file.mu` window and drops the lock before `pread`; unheld callers unchanged.

### Documentation - 2026-11-12
- **Documented JSON error object channel in `docs/threat-model.md`.** Listed `-o json`/piped `auto` `{"error":{"kind","message","hint"}}` format (`diagKind`/`writeErrorJson`), text-only commands (`verify`, `config`, `update`, `mount`, `version`, `schema`), 512-byte cap, and secret-free fallbacks. No code changes.
- **Reconciled `GITHUB_TOKEN` refusal (`TokenTooLarge` in `githubBearer`) and disclosure contact email in `docs/threat-model.md`** with [SECURITY.md](SECURITY.md) (date 2026-11-12). No code changes.
- **Documented `pin`/`unpin` missing-origin refusal (`cmdPin` exit 2) in `docs/threat-model.md`** (while noting direct `pin/` file planting needs no origin). No code changes.

### Fixed - 2026-11-12
- **`modelfs pull` writes weights with mode 0600 (`stagePartial` in `src/hf.zig`).** Creates and `fchmod`s `.part` to 0600 (kept on rename); directories stay 0755.
- **Drill-log alarm ignores backup-config prose (`scripts/check_drill_log.sh`, `scripts/install_nas_backup.sh`, `docs/recovery.md`).** Matches newest UTC-stamped ` ok ` drill line; redirects `modelfs-backup-config` capture to `/var/log/modelfs-backup-config.log`.
- **`assert_static_elf` rejects missing or `PF_X` `PT_GNU_STACK` (`scripts/lib.sh`, `scripts/test_extract_fuse3_arm64.sh`).**
- **`dr_pool_restore.sh --local-from` skips redundant `zfs recv -F`** when `DEST@<snap>` already exists (still sets properties and holds).
- **`dr_pool_restore.sh` deduplicates RTO log entries by `(destination, source)` pair** instead of matching each independently.
- **Usage refusals in JSON mode emit structured stderr error objects (`diagUsage`/`diagFailed` in `src/main.zig`).** Covers all flag/value/unknown-env refusals, `verify` non-regular files, and missing `dupes` manifests. Text mode unchanged.
- **Widened `meanPerOp` (`src/fuse_fs.zig`) to `u128` (`total / (count * unit)`).** Avoids truncating sub-unit averages to zero without overflowing `count * unit`.
- **`freePercentChecked` (`src/store.zig`) reads `statfs` counters via `sys.fsCount`.** Prevents glibc signed `__fsword_t` wrap past 8 EiB.
- **Raw syscalls for `preadAll`, `pwriteAll`, `writeAll`, and `readOnce` (`src/sys.zig`).** Reads `-errno` directly from syscall return instead of thread-local errno (`sendfileAll` stays on libc).
- **`Bitfield.decode` (`src/piece.zig`) validates blob length against both blob and caller geometry.** Rejects exact-blob-length mismatches that shifted a trailing byte into the identity trailer (`BadBitfield`).
- **Replayed `RENAME_NOREPLACE` returns `ENOENT` instead of false success (`Store.renameOrigin` in `src/store.zig`).**

## [0.23.0] - 2026-11-05

### Fixed - 2026-11-04
- **`require_zig` (`scripts/lib.sh`) names `minimum_zig_version` and `CONTRIBUTING.md` on missing or mismatched Zig.** Added ziglang.org exact-version note to `CONTRIBUTING.md`. No gate changes.
- **`widestDigits` (`src/fuse_fs.zig`) rejects 128-bit ints at comptime** to avoid `u128` shift overflow; existing 32/64-bit counters unaffected.
- **`formatLease` (`src/proto.zig`) rejects invalid UTF-8 and DEL** in lease strings, matching `validId` (valid non-ASCII UTF-8 stays clean here; ASCII restriction remains in `validId`).

### Documentation - 2026-11-04
- **Updated `docs/threat-model.md` (date 2026-11-04) for 0.21.0/0.22.0 surface:** moved `relIsCluster` ref to `src/proto.zig`, added `modelfs schema` and `-o`/`--output`, noted `_FORTIFY_SOURCE=2` and shipped `sbom.cdx.json` in B5. No code changes.

### CI
- **Switched Dependabot Python ecosystem from `pip` to `uv`** (`.github/dependabot.yml`) so `pyproject.toml` and `uv.lock` update together.
- **Bumped gate Python pins to mypy 2.4.1 and ruff 0.17.3** (`pyproject.toml`, `uv.lock`, `sbom.cdx.json`) and updated `actions/upload-artifact` (v7.0.2) / `actions/download-artifact` (v8.0.2) SHA pins in `release.yml`. Dev tooling only.
- **Pinned `LC_ALL=C` and `TZ=UTC` across harnesses and VM build (`run_e2e_tests.sh`, `run_cluster_e2e_9nodes.sh`, `test_fault_tolerance.sh`, `test_extract_fuse3_arm64.sh`, `run_vm_cluster_e2e.sh`); enforced `.python-version` parity against `pyproject.toml` in `scripts/check.sh`.** No runtime changes.

## [0.22.0] - 2026-11-04

### Release - 2026-11-04
- **No `v0.22.0` tag or GitHub release exists.** Commit `99059ee` bumped version declarations to `0.22.0`, but no tag was pushed and no `v0.22.0` assets were published (footer link is unpublished). Changes reached release assets in `v0.23.0`.

### Build - 2026-11-04
- **Enabled `-D_FORTIFY_SOURCE=2` in `fuse_static_cflags` (`build.zig`)** for vendored libfuse3 in static builds (active in ReleaseFast, no-op in Debug).

### CI - 2026-11-04
- **Attached `sbom.cdx.json` to GitHub releases and added Dependabot Python monitoring (`scripts/package_release.sh`, `.github/workflows/release.yml`, `scripts/test_package_release.sh`, `.github/dependabot.yml`).** Verified byte-identity and `SHA256SUMS` coverage in `test_package_release.sh`.

### Fixed - 2026-11-04
- **Moved `relIsCluster` from `src/discover.zig` to `src/proto.zig`** alongside `cluster_dir`/`manifests_dir`; decoupled `hf` from `discover`; added `clispec.zig` and updated `relIsCluster` location in `docs/architecture.md`. No behavior changes.
- **`dr_point_restore.sh` appends PID to pre-restore snapshot names** to prevent same-second collisions.

### Performance - 2026-11-04
- **FUSE warm reads derive `last_access` seconds from existing read start timer**, avoiding a redundant `clock_gettime` syscall.

## [0.21.0] - 2026-10-15

### Changed - 2026-10-15
- **Breaking: `modelfs status` prints a table on a TTY** (piped/`-o json` still prints `status.json`; `-o text` forces table). Added `modelfs schema` (clispec `0.3`, reads no config/token/network) and global `-o`/`--output` (`auto`, `text`, `json`, before or after command).
- **Breaking: `modelfs peers` streams one JSON object per lease on a pipe** (TTY/`-o text` prints table; empty cluster prints nothing, exit 0; unpaged).
- **`pin`, `unpin`, and `pull` include `changed` boolean in JSON** (no-op repeats exit 0 with `changed: false`; HF token remains env/file only).
- **`dupes --all` emits one aggregate JSON object** (unpaged, digest-keyed); path-list JSON streams one record per file and per pair. Text mode unchanged.

### Changed - 2026-10-15
- **Renamed single cluster AI origin to `tank/ai` at `/export/ai`** across NAS backup/restore/replica defaults and fixtures (retaining metadata, files, snapshots). Sparks keep existing client paths; desktop mounts `/ai`; ZFS `sharenfs` enforces `sync,root_squash` and documented mounts use `hard`.

### Fixed - 2026-09-30
- **Classified `modelfs pull` HTTP errors consistently across listings and downloads (`listingError`/`downloadError` in `src/hf.zig`, `pullFetchHint` in `src/main.zig`).** Maps 404 to `RepoNotFound` (listing only; per-file 404 stays `DownloadFailed`), 401/403 to `ListingDenied`/`DownloadDenied`, and 429 to `ListingRateLimited`/`DownloadRateLimited`, each with an actionable hint. Exit status and resume behavior unchanged.

### Documentation - 2026-09-30
- **Modeled NAS backup/DR plane as boundary B8 in `docs/threat-model.md` and `SECURITY.md`.** Added STRIDE table, existing controls (`--execute`, dash-operand refusal, `MF_OFFSITE_DATASET` fail-closed, unit sandboxing, held monthlies, UTC cadences, unit-policy scan), abuse cases, and gaps R13 (unauthenticated replica sender) and R14 (unverified local drill/alarm logs). Corrected "No scheduled jobs"/"describes `src/`" claims. No code changes.

### Fixed - 2026-09-30
- **`modelfs update` refuses downgrading a newer running build (`runningIsNewer`/`Verdict.ahead` in `src/update.zig`, `src/main.zig`).** Compares semver precedence before asset resolution/download; `--check` still prints release URL; unparseable tags keep prior behavior.

### CI - 2026-09-30
- **Extended NAS unit policy scan to `scripts/nas/drop-ins/**/*.conf` (`scripts/check.sh`, `scripts/test_nas_unit_policy.sh`).** Extracts and tests `check.sh`'s own marked scan block against `MODELFS_` exports, `ExecStart` secrets, `/tmp` payloads (allowing `/var/tmp`). No shipped unit changes.

### Fixed - 2026-09-30
- **Saturated `md_us` sum in `formatStatsTick` (`src/fuse_fs.zig`)** to prevent `u64` overflow/panic; added max-width tick-line buffer test.
- **Counted FUSE open and create-warmup failures (`opens_err`, `create_warmup_err` in `src/fuse_fs.zig`)** in `status.json` and the `tick:` line.

### Fixed - 2026-09-30
- **Pinned `sanoid.service` to `TZ=UTC` via `scripts/nas/drop-ins/sanoid.service.d/tz.conf` (`scripts/install_nas_backup.sh`).** Prevents DST spring-forward 2 h gaps and fall-back overwrites (mode 0644 asserted in drill suite; `sanoid-prune.service` unchanged).

### Fixed - 2026-09-30
- **`ftruncate` growth updates `file.size` under active `xfer` (`truncateWithClose` in `src/fuse_fs.zig`).** Fixes premature EOF after growing a file during active reads, attempts `Bitfield.resize` (leaving field untouched on OOM), and adds regression test.
- **`install_nas_backup.sh --install` creates unit directories with `install -d -m 0755`** instead of `mkdir -p` under operator umask. Installed file modes unchanged.
- **Sandboxed `syncoid-models.service` (`ProtectSystem=strict`, `PrivateTmp=yes`, `NoNewPrivileges=yes`; `ProtectHome` off for `/root/.ssh`) and added `PrivateTmp=yes` to `modelfs-drill.service`.**
- **`pin`/`unpin` exit 2 when `--origin`/`MODELFS_ORIGIN` is unset (`cmdPin` in `src/main.zig`, `docs/architecture.md`)** instead of writing markers into default cache.

### CI - 2026-09-30
- **Migrated Python dev pins from `requirements-dev*.txt` to `pyproject.toml` `[dependency-groups] dev` + `uv.lock`** (`CONTRIBUTING.md`, `setup-gate-tooling`, `scripts/check.sh`, `scripts/sbom.py`). Versions unchanged; `sbom.py` reads `uv.lock` via `tomllib` requiring registry sources and sha256 digests.

## [0.20.0] - 2026-09-29

Breaking/operator changes: `modelfs update` requires `update.req` owned by daemon uid or root, `pin`/`unpin`/`verify`/`dupes` refuse bare `/models`, and `modelfs verify` validates sidecar piece grids against filesystem block size. See **Upgrade from 0.19.0**.

### Upgrade from 0.19.0 - 2026-09-29
- **`modelfs update` refuses `update.req` not owned by daemon uid or root (`handover.reqOwnerOk` via fd `fstat`).** Refusal writes no ack (CLI times out after 30 s; daemon logs uid mismatch). Run `modelfs update` as daemon uid (or `sudo` for root daemons) and tighten cache root to `0700`.
- **`pin`, `unpin`, `verify`, and `dupes` refuse bare `/models` (nonzero exit, empty-path refusal).** Pass `/models/<name>` or a relative path (`models` relative path unaffected).
- **`modelfs verify` requires sidecar header piece size to be a positive multiple of cache filesystem block size (`validateCachePieceSize`).** Rejects bit-rotted or foreign-block-size sidecars naming the artifact; remount with an aligned `--piece` to refill.

### CI - 2026-09-29
- **`scripts/ci.sh` runs host-arch `static-linux` leg** (ReleaseFast `-Dfuse-static` tests, `build_static.sh` ELF checks, `modelfs-<target> version` under `.scratch/static`; reports `SKIP` on unsupported archs).
- **Pinned Zig tarball digest (`ZIG_TARBALL_SHA256` in `scripts/lib.sh`)**, consumed by `run_vm_cluster_e2e.sh` and inventoried in `sbom.cdx.json` via `scripts/sbom.py` (requires 64 lowercase hex, tested in `--self-test`).
- **Extracted release notes into `scripts/release_notes.sh VERSION`** (used by `.github/workflows/release.yml`, tested in `test_scripts_help.sh` against real `CHANGELOG.md`).
- **Enabled mypy `disallow_any_expr`** (`pyproject.toml`) with typed `argparse.Namespace` subclasses and explicit types in `sbom.py`, `run_benchmarks_and_plots.py`, and `peer_auth_probe.py`. No output changes.
- **Hardened `src/determinism.zig`:** added `update.zig`, exempted `determinism.zig`, enforced 1:1 parity with `root.zig` imports, and verified `sys.zig` uses only injected `std.Io.Clock.now`/`sleep` plus documented `nowSecRaw`. No runtime changes.

### Added - 2026-09-29
- **`install_nas_backup.sh --install` now installs `dr_point_restore.sh` as `modelfs-point-restore` (0755).** Verified in drill suite.

### Fixed - 2026-09-29
- **Fixed stale code comments (`src/fuse_fs.zig`, `src/store.zig`, `src/determinism.zig`, `src/piece.zig`, `src/main.zig`).** Updated refs to `ll_init`/`ll_readdir`, `loadBits`, `update.zig`, file-size `u32` overflow, and `config`.
- **Corrected `docs/architecture.md` goodput sample docs:** monotonic clock (not wall), 1 TB/s cap in `rangeBps`, non-positive/non-finite check in `Catalog.updateGoodput`.
- **Clarified `docs/recovery.md` `--install` drop-in behavior:** overwrites `sanoid.service.d/fail.conf` and `sanoid-prune.service.d/fail.conf`; placeholder flagging applies to `syncoid-models.service` only (`MF_DRILL_REPLICA`/`MF_OFFSITE_DATASET` ship commented out).
- **Listed all `handover.Knobs` fields in `docs/operations.md`** (adding mount path, `direct_io`, `allow_other`, log level).

### Added - 2026-09-29
- **`scripts/backup_config.sh` (`modelfs-backup-config`) prints effective NAS backup config** (unit + drop-in `Environment=` precedence, flagged placeholders, timer enablement, retention policy; read-only). Covered in drill suite.

### The release archive is checked, not trusted - 2026-09-29
- **`scripts/test_package_release.sh` verifies archive metadata and cross-locale reproducibility.** Asserts 0644 mode, uid/gid 0, mtime `1970-01-01 00:00:00`, zero gzip MTIME, non-empty listing, `SOURCE_DATE_EPOCH`, and byte-identical repack under `TZ=Asia/Tokyo`, `LC_ALL=C.UTF-8`, `umask 077`. Updated `--sort=name` comment in `package_release.sh`.
- **`scripts/extract_fuse3_arm64.sh` exports `LC_ALL=C` and `TZ=UTC`** for deterministic `libfuse3.so.3.*` glob order.

### Fixed - 2026-09-29
- **Fixed `cmdDupesAll` manifest leak on append OOM (`src/main.zig`);** simplified `Acc.visit` `Row` cleanup to one `defer`; named 4 MiB chunk constant `send_chunk_bytes` in `src/peer.zig`. No output changes.

### Documentation - 2026-09-29
- **Documented `v0.19.0` self-update surface in `docs/threat-model.md`:** GitHub Releases boundary (B7), `GITHUB_TOKEN`, controls (`validRepo`, `trustedGithubUrl`, byte caps, `O_NOFOLLOW` rename), gaps R11/R12, and rollback gap. No code changes.
- **Added `docs/review-guides/build-ci-review.md`** covering `build.zig`, `build.zig.zon`, `.github/`, and `sbom.cdx.json` invariants with applicability gate; indexed in `docs/README.md`.

### Fixed - 2026-09-29
- **Enforced `.env.example` <-> `src/main.zig` `env_knobs` bidirectional parity in `scripts/check.sh`** and documented `MODELFS_ID` scope (`mount` + `config`). No runtime changes.

### Fixed - 2026-09-29
- **Classified `modelfs update` GitHub HTTP errors and validated `GITHUB_TOKEN` (`statusError`/`githubBearer` in `src/update.zig`, `updateFetchHint` in `src/main.zig`).** Maps 401/403 (`HttpDenied`), 404 (`HttpNotFound`), 429 (`HttpRateLimited`) with actionable hints; rejects `GITHUB_TOKEN` > 4096 bytes or with CR/LF; documented `GITHUB_TOKEN` in `README.md`, `docs/architecture.md`, `docs/threat-model.md`.
- **Enforced `update.req` owner check (`handover.reqOwnerOk`, daemon uid or root via open fd).** Prevents local privilege/PSK hijack on writable cache roots.
- **Cleaned up `update.req.tmp.<pid>` on all failed `cmdReload` write/rename paths (`publishReqStaged`).** Added regression test.
- **Saturated MiB count in `bodyDeadlineFor` (`src/peer.zig`) before `@intCast(i64)`** to prevent > 8 EiB sparse-file overflow. Added `maxInt(u64)` test.
- **Used `std.math.add` in `joinRel` (`src/hf.zig`)** for overflow-safe buffer-bound checks.
- **`run_cluster_e2e_9nodes.sh` pre-checks port range (`MF_CLUSTER_BASE_PORT`, default 19081-19089)** before spawning daemons.
- **Installed `dr_point_restore.sh` as `/usr/local/sbin/modelfs-point-restore` (0755) via `install_nas_backup.sh`.**
- **Made release publish job converge on leftover drafts (`.github/workflows/release.yml`):** publishes existing drafts after host-arch smoke test while still refusing already-published releases.
- **Changed `[tool.uv] required-version` to `>=0.12.13` (`pyproject.toml`)** and pinned exact uv version on `setup-uv` in `.github/actions/setup-gate-tooling`.

## [0.19.0] - 2026-09-28

### Added - 2026-09-28
- **`modelfs update` self-updates from GitHub Releases (`maci0/modelfs` or `--repo`) and hot-reloads live mounts.** Downloads arch-matched binary (`modelfs-x86_64-linux-musl`, `modelfs-aarch64-linux-gnu`, `modelfs-aarch64-linux-musl`), verifies SHA-256 against `SHA256SUMS`, atomically replaces `/proc/self/exe` (0755), and triggers handover if a daemon is running. `--check` reports status only; `--reload` triggers local handover without querying GitHub.

## [0.18.0] - 2026-09-28

### Added - 2026-09-28
- **`modelfs config` prints effective mount configuration (`key = value (source)`) with `KnobSet` (`from_flag`/`from_env`/`(default)`) without touching daemon or origin (`src/main.zig`).** Shares `mountScope` (including `MODELFS_ID`) and never prints inline `MODELFS_PSK_VALUE`.

### Fixed - 2026-09-28
- **Aligned `liveDaemon` `status.json` read cap with writer's `status_doc_max_bytes` (`src/fuse_fs.zig`, `src/main.zig`)** and distinguished oversized documents from missing files.
- **Enabled `ignore_unknown_fields` on `update.req` parsing (`src/handover.zig`)** for forward-compatible hot-reloads from newer binaries.

### Architecture - 2026-09-28
- **Centralized `.cluster` namespace constants (`cluster_dir`, `manifests_dir_leaf`, `manifests_dir`) in `src/proto.zig`**, decoupling `discover` from `store` (now siblings). No runtime changes.

### Test coverage - 2026-09-28
- **Asserted non-selected files stay untouched in `dr_point_restore.sh` stub test (`scripts/test_dr_restore_drill.sh`).**
- **Added full field-by-field `mf_statfs` unit tests (`src/fuse_fs.zig`)** covering `f_favail`, `f_namemax`, `f_fsid`, missing path, `ELOOP`, `/.cluster`, and null buffer.
- **Added `adoptListenFd` refusal tests (`NotListening`, `ReusePort`)** asserting fd is not adopted or closed.

### Fixed - 2026-09-28
- **Bounded `fillFromPeers` probe wait (`probe_wait_poll_max_ms` backoff, `probe_wait_max_ms` cap)** with fallback to unclaimed probe; added held-claim regression test.
- **Percent-encoded slashed `--revision` values in `modelfs pull` (`treeUrl`/`fileUrl` in `src/hf.zig`, e.g. `refs%2Fpr%2F3`).**
- **Unified `update.req` read cap on `handover.req_max_bytes` (64 KiB)** and logged non-ENOENT read/decode errors in replacement image.
- **Serialized write-through grows via `Store.growToLocked` + `lockContentAndState` (`content_mu -> file.mu`).**

### Review guides - 2026-09-28
- **Standardized runner trust-boundary footer across all review guides;** pointed `abstractions-review.md` layer check to `zig-best-practices-review.md` item B and `docs-drift-review.md` gate check to `./scripts/check.sh`.

### CI - 2026-09-28
- **Executed built musl binaries (`modelfs-<target> version`) in `static-linux` matrix legs** (and `CONTRIBUTING.md` manual recipe) to catch load/init faults on PRs.

### Fixed - 2026-09-28
- **Closed handover state memfd on all `execHandover` error paths (`setCloexec`/`execve` failures)** so later forks cannot inherit the PSK.
- **Validated sidecar piece size in `modelfs verify` via `validateCachePieceSize`** (positive multiple of cache filesystem block size, naming artifact on refusal).
- **Fixed `scripts/check_release_tag.sh [TAG]` operand handling** (dropped `usage_no_args` so `release.yml`'s positional tag works; added operand tests).
- **Refused bare `/models` in `mountRel` for `pin`/`unpin`/`verify`/`dupes`** (relative `models` unaffected).
- **`scripts/check_offsite.sh` checks ZFS `mounted` property** before scanning mountpoint; added imported-but-unmounted stub test.
- **Added `boot_s` (`CLOCK_BOOTTIME`) to `status.json` and `uptime_s`** so heartbeat aging survives host suspend (`boot_s` > `mono_s` > `now_s`; future monotonic stamps stay stale).

### Harness policy - 2026-09-28
- **Gated Python `tempfile` calls (`mkdtemp`/`mkstemp`/`TemporaryDirectory`/`NamedTemporaryFile`) in `scripts/*.py` to require `dir=` (`scripts/check.sh`).**
- **Widened `mktemp` policy scan to match all `mktemp` calls (including bare `mktemp -d`),** preserving documented exemptions (`SCRATCH_DIR`, `dest_path`, `/var/lib/libvirt/images`).
- **Matched arbitrary `mktemp` flag orders and bare `$MF_NAME` references in `scripts/check.sh`.**
- **Enforced applicability gate presence on all `docs/review-guides/*.md` files in `scripts/check.sh`.**
- **Updated `AGENTS.md` to match existing code/gate rules** (`MODELFS_PSK`, `$HF_HOME/token`, `mktemp` exemptions, `test_package_release.sh`, and out-of-gate scripts).

### Portability - 2026-09-28
- **Added comptime LP64 little-endian guard on `fuse_file_info` offset accessors (`src/fuse_fs.zig`).** Shipped targets unchanged.
- **Documented Linux 3.17 kernel floor in `README.md`** (`memfd_create`/`F_ADD_SEALS`, `renameat2`).

### Hardening - 2026-09-28
- **Added `OriginId` trailer fuzz harness (`src/store.zig`)** testing `read`/`write`, `eql`, `contentChanged`, and `newerThanMtime` against an independent `std.math.order` oracle.

### Observability - 2026-09-28
- **Logged cull phase transitions (`cache culling started`, `cache hard culling`, `cache culling stopped`)** naming free % and watermarks (with `line truncated` fallback).
- **Rate-limited `http_dropped` warnings (`last_drop_warn_ms`, `auth_warn_min_gap_ms`)** naming peer address, inflight count, and cap.
- **Logged edge-triggered origin write refusals (`Store.originRefused`: `ENOSPC`/`EDQUOT`/`EROFS`/`EACCES`/`EPERM`) and `origin refusals recovered`** without toggling `origin_down`, including `create`/`truncate`.
- **Added `cache_free_pct` and `inflight` gauges to the `tick:` line.**
- **Logged hot-reload handover from both outgoing and replacement images** (binary path via `proto.displayName`, mount config, restored inodes/handles).

### Status document hardening - 2026-09-28
- **Computed `status.json` buffer size at comptime (`writeStatusDoc` in `src/fuse_fs.zig`)** from field list and widest values; added max-width round-trip test. Output bytes unchanged.

### Disaster recovery - 2026-09-28
- **`scripts/check_offsite.sh` verifies offsite dataset is mounted and holds >= 1 file outside `.cluster`/`.zfs`.**
- **Added `scripts/dr_point_restore.sh` for Procedure B copy-back** (dry-run default, `--execute`, pre-restore snapshot, rejects foreign snapshots/escaping paths/collisions, leaves clone mounted; tested via stub `zfs` in `test_dr_restore_drill.sh`).

### Fixed - 2026-09-28
- **Staged `update.req` via `update.req.tmp.<pid>` + atomic rename** so concurrent updates cannot truncate a request being read.
- **Made `scripts/package_release.sh` idempotent on reruns (`mv_dist`)**, verified by double-run `SHA256SUMS` equality in `scripts/test_package_release.sh`.
- **Prevented freeing `Cached.bits` under active `xfer` (`Cached.xferBusy`)** across `reconcile`, `cacheFillIdentified`, `mf_write`, and `mf_truncate` (in-place clear + deferred resize); added regression test.
- **Fixed `Catalog.isStagingName` hex prefix filter** (allowing digits `0-9` alongside `a-f`, rejecting uppercase) so `.cluster/manifests/<hex>.tmp.<pid>.<seq>` sweeps actually remove abandoned temps; updated tests to 64-hex digests.
- **Extended `TestServer.stop` handler drain to 30 s monotonic deadline** (leaking rather than UAF-freeing wedged handlers, matching `State.deinit`).
- **Replaced 1M-iteration spin loop in `hydratePiece` concurrency test with 30 s monotonic deadline.**
- **Fixed manifest/sorted-copy allocation-failure leaks in `cmdDupes` and `cmdDupesAll`.**

### Ownership contracts are stated where the code returns heap - 2026-09-28
- **Documented heap ownership on `proto.HaveBits`, `peer.fetchHave`, `finishBodyAlloc`, all `src/handover.zig` public functions, and `snapNodes`/`snapOpens` in `src/fuse_fs.zig`.**
- **Documented best-effort `ensureTotalCapacity` in manifest load** and simplified null check with `orelse`.

### Gate hardening - 2026-09-28
- **Enabled ruff `noqa-comments` rule** and converted all 5 suppressions in `scripts/peer_ping.py` and `scripts/run_benchmarks_and_plots.py` to `# ruff: ignore[<rule name>] -- reason`.
- **Enabled mypy `truthy-function` and `typeddict-unknown-key`** in `pyproject.toml`.
- **Linted CI `run:` steps via `scripts/ci_run_steps.awk` + `shellcheck` in `scripts/check.sh`** (verifies 1:1 `run:` extraction count; `SC2154`/`SC2312` disabled for YAML env/with pass).
- **Added `scripts/check_release_tag.sh` to `check.sh`'s `no_lib_sh` exemption list.**
- **Added `dr_point_restore.sh` to `no_lib_sh` and its 4 knobs (`MF_POINT_DATASET`, `MF_POINT_LIVE`, `MF_POINT_CLONE`, `MF_POINT_CLONE_MP`) to `scripts/lib.sh`.**
- **Enforced harness policies in `scripts/check.sh`:** `lib.sh` sourcing/exemptions, `SCRATCH_DIR` `mktemp` rule, no `MODELFS_` exports in NAS units, and `MF_` member-list parity.

### CI pipeline wiring - 2026-09-28
- **Extracted shared build/gate steps into `.github/actions/checkout-zig` and `.github/actions/setup-gate-tooling`.**
- **Extended `scripts/sbom.py` `load_actions` to scan `.github/actions`** alongside `.github/workflows` (with self-test).
- **Extracted release tag validation into `scripts/check_release_tag.sh` + `zon_version` in `scripts/lib.sh`** (tested in `test_scripts_help.sh`).
- **Added `.github/dependabot.yml` for GitHub Actions SHA-pin bumps** (gated by `sbom.py --check`).

### Dependency inventory - 2026-09-28
- **Inventoried `.deps/libfuse3-3.16.2/` in `sbom.cdx.json` via `scripts/sbom.py`** (upstream purl, SPDX id, full `SHA256SUMS` coverage check, self-tests).

### Cluster lease expiry tolerates cross-machine clock skew - 2026-09-28
- **Added 15 s clock-skew margin (half of 30 s TTL) in shared `discover.leaseLive`** (used by both discovery and `modelfs peers`). Lease format/TTL unchanged.

### Security documentation - 2026-09-28
- **Updated `SECURITY.md` supported-version policy:** fixes ship as the next tag from `main` (no backports to `0.12.x`).

### Performance - 2026-09-28
- **Shared one lazily allocated piece buffer across hydration and at-rest verification per `/data` response** (zero allocations when all pieces are cached).

### Fixed - 2026-09-28
- **Singleflighted concurrent origin manifest loads in `Store.expectedHash`** (winner loads up to 64 MiB; waiters fall through to origin fill; claim released on all exit paths).
- **Fixed `Catalog.sweepLeases` manifest temp filter** to match `<hex>.tmp` and `<hex>.tmp.<digits/dots>` (naming artifact kind in unlink warnings; published manifests untouched).
- **Named manifest staging temps `<hex>.tmp.<pid>.<seq>`** instead of `<hex>.tmp.<tid>` for cross-node/cross-close uniqueness.
- **Ran `probeSlots` fan-out via injected `std.Io` group** instead of raw `std.Thread` spawns so simulated clocks drive probe order.
- **Improved unknown command/flag UX (`src/main.zig`):** suggests closest command (`did you mean ...?`), reports `unknown flag --...` for mistyped leading flags, and reports missing command on `--` (all exit 2 on stderr).

### Gate hardening - 2026-09-28
- **`scripts/check.sh` verifies every `enable=` in `.shellcheckrc` exists in `shellcheck --list-optional`.**

### Build reproducibility and release packaging - 2026-09-28
- **Added `aarch64-linux-gnu` spark build to `scripts/repro_check.sh`** using shared `cross_aarch64_flags` in `scripts/lib.sh`.
- **Moved release packaging out of YAML into `scripts/package_release.sh`** (flattens `rel-<target>/`, normalized license tar honoring `SOURCE_DATE_EPOCH` default 0, `LC_ALL=C` `SHA256SUMS`).

### Security - 2026-09-28
- **`scripts/dr_restore_drill.sh` skips origin filenames containing newlines when picking log sample** (still counted/diffed; tabs allowed).
- **`scripts/dr_pool_restore.sh` rejects dash-leading `DEST`/`FROM`/`LOCAL_FROM`** from `MF_RESTORE_*` env as well as CLI args.
- **`scripts/extract_fuse3_arm64.sh` passes `--no-same-owner --no-same-permissions`** on the `ar`+`zstd` fallback to match `dpkg-deb -x`.

### Documentation - 2026-09-28
- **Updated stale doc/comment symbols:** `Store.reconcile`, `Store.cacheFillIdentified`, `candTieLess`, `connectIn`, stats tick abbreviations, `proto.default_port` comment, and `MODELFS_ID` mount-only scope in `README.md`.
- **Fixed `0.15.0` upgrade note:** replaced nonexistent `MODELFS_PIECE` with `--piece`.

### Portable release and NAS install scripts - 2026-09-28
- **Removed GNU-only `stat`/`cp` flags from `scripts/build_static.sh`** (uses `wc -c` and `rm -f` + `cp`).
- **`scripts/install_nas_backup.sh` preflights GNU `mv -T` and `install --owner/--group`** before modifying the system.

## [0.17.0] - 2026-09-28

Minor bump with no behavior changes since 0.16.0.

## [0.16.0] - 2026-09-28

Minor bump with no behavior changes since 0.15.1.

## [0.15.1] - 2026-09-18

Peer HTTP request heads parse Authorization, Range, and Content-Length in one pass. Protocol and cache format unchanged.

### Hot-path header scans - 2026-09-18
- **`proto.headerGet3` scans Authorization, Range, and Content-Length in one pass** (`handleConn` and classifiers); `drainDeclaredBody` reuses parsed `Content-Length`.

## [0.15.0] - 2026-09-18

Token lookup, cache piece-size alignment, cluster ID bounds, and peer request validation change; peer HTTP response and on-disk cache formats unchanged.

### Upgrade from 0.14.1 - 2026-09-17
- **Mount and handover exit 1 if `--piece` is not a positive multiple of cache `data/` `statfs.f_bsize`.** Default `8M` aligns to 4 KiB and 64 KiB; verify custom grids before `modelfs update` (rejection terminates mount after exec; remount to change grid; match fleet-wide for peer sharing/verification).
- **`modelfs pull` trims surrounding spaces/tabs/CR/LF from `HF_HOME` and `HOME`** (whitespace-only `HF_HOME` falls back to `HOME`; use `HF_TOKEN` if whitespace in dir name is intentional).
- **`modelfs pull` exits 1 on unreadable, >4096-byte, or overlong-path token files** (and allocation errors) instead of falling back to anonymous; leave token file absent/empty for anonymous pulls.
- **`lease_err` now counts ticks with either a publish or refresh failure** (incremented once per tick).
- **`http_us` now divides by new `http_completed` counter** (exposed in `tick:` and `status.json`; compute `http_nanos / http_completed / 1000` guarding zero; `/ping` and pre-handler rejections excluded).
- **`reads_warm` no longer counts origin fallbacks as cache hits** (`reads_warm / reads_ok` may drop on cache-error workloads).
- **`fill_err_peer` now includes local peer-candidate setup failures** (`probe_err` remains `/have` probe failures only).
- **Peer `/have` and `/data` reject incomplete percent escapes (`%`, `%2`) with HTTP 400** (encode literal `%` as `%25`; existing modelfs clients already comply).

### Upgrade from 0.14.1 - 2026-09-18
- **Cluster IDs (`--id`/`MODELFS_ID` and incoming leases) capped at 246 bytes** (keeping `<id>.json.tmp` within 255-byte Linux filename limit).
- **Authenticated peer GETs (including `/ping`) require valid HTTP/1.0 or HTTP/1.1 request line (no extra tokens) and unsigned-decimal `u64` `Content-Length` if present** (else HTTP 400; auth/method checks still run first).
- **`reads_ok` now includes successful reads at/past EOF** (adds 0 bytes/warm hits; updates `reads_warm / reads_ok` denominator).
- **`probe_err` now counts `/have` piece-grid mismatches** (logged; node tries next path).
- **`httpbad`/`http_malformed` now includes HTTP 400 replies** alongside dropped incomplete heads.
- **Added `http_send_err` to `tick:` and `status.json`** counting interrupted `/have`/`/data` header/body sends (can overlap `httpok`; distinct from `http5xx`).

### Security - 2026-09-17
- **`modelfs pull` exits 1 on tokens containing embedded CR/LF** (`HF_TOKEN` or file; surrounding whitespace still trimmed).
- **Wiped temporary PSK and HF token buffers before release** (decoded handover PSK, pull auth buffer).
- **Rejected CR/LF in handover PSKs** and escaped JSON token bytes in `update.ack`.
- **Used symlink metadata (`O_NOFOLLOW`/lstat) for lease cleanup and pin checks**; suppressed control bytes in invalid log-level diagnostics.

### Fixed - 2026-09-17
- **`scripts/test_dr_restore_drill.sh` isolates per-test `MF_*` knobs** and refuses clone paths outside its fixture tree.
- **`scripts/test_hot_reload.sh` reaps held reader on failure and preflights stale mounts/ports.**
- **Explicit `--log` overrides an invalid `MODELFS_LOG`** (invalid env still fails when `--log` is absent).
- **`modelfs update` preserves daemon effective log level across handovers** (first upgrade from `0.14.1` defaults to `info`).
- **`scripts/dr_restore_drill.sh` preserves trailing tabs in sampled filenames.**
- **`Store.beginFill` returns `.raced` on dead entries** so callers retry or use origin.
- **`modelfs update` removes `update.ack` after success or timeout;** mount startup logs resolved seed addresses.
- **`modelfs update` preserves non-UTF-8 paths** (valid UTF-8 as JSON strings, other bytes as arrays; restart `0.14.1` daemons if non-UTF-8 paths block initial handover).
- **`modelfs pull --revision` encodes slash-containing refs (e.g. `refs/pr/3`) as one URL segment.**
- **`modelfs dupes` requires full coverage on matching grid for byte-identical classification;** shifted overlap counts distinct non-aligned shared digests only. Re-run `modelfs verify` to publish complete manifests.
- **Disk-only eviction preserves sidecar origin identity** across restarts.
- **Write-through with unchanged middle pieces still invalidates changed boundary digests** and clears stale bits when cache write is blocked.
- **Peer range reads reject numeric `Content-Range` total `<=` inclusive end (`*` still accepted);** partial `sendfile` progress is preserved before fallback.
- **`sys.chmod` falls back via `/proc/self/fd` on older kernels without `fchmodat2`.**
- **`scripts/install_nas_backup.sh --install` preserves existing `sanoid.conf`** and avoids truncating installed files on failed copies.
- **`scripts/dr_restore_drill.sh` destroys clone before logging success** and exits nonzero if `zfs destroy` fails.

### Fixed - 2026-09-18
- **`scripts/dr_restore_drill.sh` creates clones with `readonly=on`, `sharenfs=off`, `sharesmb=off`** (pinned in stub suite).
- **Release pre-publication smoke test matches `modelfs <version>` output.**
- **Opening an existing regular file with `O_TRUNC` truncates origin and invalidates cache.**
- **Truncation invalidates cached bytes even if origin `close` fails;** bitfield shrink OOM clears cached marks/hashes.
- **Malformed `MFS1` piece sidecars (truncated body/trailer, extra bytes, zero piece size) are discarded and refilled.** Valid sidecars with/without 24-byte trailer unchanged.
- **Peer `Range`/`Content-Range` `bytes=` units are case-insensitive** (keep lowercase for `0.14.1` peers).
- **Discovery expires leases at `until`** (not `until + 1 s`).

### Performance - 2026-09-17
- **Trimmed redundant scans and hash lookups** in read-buffer claiming, trusted-hash lookups, and peer candidate checks.

### Release notices archive - 2026-09-17
- **Releases attach `modelfs-licenses.tar.gz` (covered by `SHA256SUMS`)** bundling project `LICENSE` plus vendored libfuse3 3.16.2 (`LICENSE`, `LGPL2.txt`, `GPL2.txt`, provenance `README`) and arm64 deb (`NOTICE`, `copyright`, `README`) texts.

## [0.14.1] - 2026-09-17

Musl static release builds restore SIGUSR2 without `c.SIG_DFL` (avoids musl translate-c macro `@compileError`).

### Build
- **`removeHandoverSignal` uses a null handler** (same bits as `SIG_DFL`), fixing `scripts/build_static.sh` / `release.yml`.

## [0.14.0] - 2026-09-17

Reduced hot-path lock/header work, removed dead helpers, added SIGUSR2 teardown, and fixed CI Python step-id collisions.

### Hot-path header and miss-span scans - 2026-09-17
- **`proto.headerGet2` scans one head for two names** across `handleConn`, `haveFromHeadDeadline`, `checkRangeReply`, and peer tests.
- **`Store.touchRangeFilled` cuts miss-path lock churn:** under `xfer`, `ensureRange` and `hydrateRange` stamp once and walk `file.bits` unlocked (`punchPiece` refuses nonzero `xfer`).
- **`proto.httpStatusCode` parses status once** (`haveFromHeadDeadline`, `finishBodyAlloc`, `httpStatusIs`).
- **`hydrateRange`/`hydratePiece` recheck via `file.bits.get`** under `xfer` instead of locked `hasPiece`.

### Drop dead helpers and one-line wrappers - 2026-09-17
- **Deleted unused `manifestsIdentical`, `manifestsShareAny`, and `cacheFill`** (callers use `manifestOverlapPrepared` and `cacheFillIdentified`).
- **Inlined `pieceBit`/`pathTieLess`** to `file.bits.get`/`addrTieLess`; gated `displayName`/`modelfs peers` on `proto.containsControl` (`printable` kept for tests).

### Temporal teardown for SIGUSR2 - 2026-09-17
- **`removeHandoverSignal` restores `SIGUSR2` to `SIG_DFL` and clears `live_*`.**
- **`ll_destroy` clears `tls_state`** (inverse of `ll_init`/`llEnter`).
- **Renamed duplicate CI Python pin step ids to `py-x86` / `py-arm`.**

## [0.13.0] - 2026-09-13

Removed `/stage` and unused RDMA seam; mixed fleets with `0.12.0` peers keep filling via `/have` and `/data` (`/stage` probes receive 404).

### Drop the staged/RDMA data plane - 2026-09-13
- **Removed `GET /stage`, `src/rdma.zig`, `X-Stage`, `Catalog.stage_down`/`haveStage`, and staged fetch ladder.** Peer HTTP is `/ping`, `/have`, `/data`.
- **`http_5xx` now counts every 5xx** (no 501 exclusion).

### Shrink wrappers and historical docs - 2026-09-13
- **Serialized handover knobs JSON via `std.json.Stringify`** (still refuses non-UTF-8 with `NonUtf8Knob`; raw PSK trailer unchanged).
- **Removed `Bitfield.encode`** (all sidecars use `encodeTo`).
- **Deleted `docs/design.md`, `docs/audits.md`, and simd/Zig 0.16 review guides** (`docs/architecture.md` is canonical).

## [0.12.0] - 2026-09-12

Added DR child-dataset coverage, HF/handover fuzz suites, and Zig 0.16 `std.mem.find` cleanup. Wire/on-disk/CLI unchanged (compatible with `0.11.0`).

### Child dataset coverage in disaster recovery checks - 2026-09-12
- **`scripts/check_offsite.sh` recursively checks child dataset snapshots** against `MF_OFFSITE_MAX_AGE`.
- **`scripts/dr_restore_drill.sh` validates recursive replica child datasets** within `MAX_REPLICA_AGE`.

### Fuzz testing and internal hardening - 2026-09-12
- **Added `src/hf.zig` fuzz tests** for `parseTree` (malformed JSON/escapes) and `repoOk`/`revisionOk` (URL injection).
- **Added `src/handover.zig` state JSON decoder fuzz test.**
- **Reused `proto.LeaseAddr` in `src/handover.zig` and `src/fuse_fs.zig`**, removing redundant `Addr` struct/allocation.

### Security policy and threat model documentation - 2026-09-12
- **Updated [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md) supported line to `0.11.x`.**
- **Documented external model hub boundary B6** for `modelfs pull` in [docs/threat-model.md](docs/threat-model.md).

### Zig 0.16 mem.find and cache-fd close - 2026-09-12
- **Switched remaining `std.mem.indexOf` sites to `find`** (`build.zig`, `hf`, `peer` tests); `Cached.deinit` skips closing negative fds; removed stray `--` from `repro_check.sh`.

## [0.11.0] - 2026-09-12

Changed default `--piece` to 8 MiB (2.2 GB/s loopback sendfile peak), fixed live `modelfs update` handover exit under vendored libfuse3, and fixed the `0.10.0` `scrubPskEnv` panic/hang. Remount the fleet together (16 MiB sidecars rehydrate empty; mixed-piece peers do not share `/have`). No wire change.

### Default piece size 8 MiB - 2026-09-12
- **Default `--piece` changed to 8 MiB (`piece.default_size`).** Old 16 MiB sidecars rehydrate empty; mixed-piece peers do not share `/have` bits.

### Hot-reload: SIGUSR2 actually leaves the FUSE loop - 2026-09-12
- **`scripts/test_hot_reload.sh` builds with `-Dfuse-static`** (distro libfuse3 returns `-ENOTSUP` for `fuse_session_custom_io`).
- **Fixed `SIGUSR2` FUSE loop exit** using a wakeup pipe + `poll` in custom-io read, req-file gate in handler, and 8-byte-aligned `FUSE_INIT` replay.

### scrubPskEnv keeps the '=' - 2026-09-12
- **`scrubPskEnv` now X-fills value bytes only (preserving `=`)**, preventing `Environ.scan` `start > end` panic in safe builds and daemon hang in release builds.

### Release recipes in the gate - 2026-09-12
- **`scripts/repro_check.sh` verifies all three shipped recipes** (host glibc + both musl static targets); added `static-linux` matrix CI job exercising `scripts/build_static.sh` on every push/PR.

### Docs - 2026-09-12
- **Replaced mermaid read-path diagram and throughput chart with draw.io PNGs** (`docs/figures/read-path.drawio`, `throughput-vs-piece.drawio`).
- **Regenerated [docs/benchmarks.md](docs/benchmarks.md):** 2.2 GB/s peak `sendfile` at 8 MiB; 1.4 ms `/ping` across 9 instances.

## [0.10.0] - 2026-09-04

Post-0.9.0 hardening: closed a fill-length/grow corruption window, fixed handover memory wipe order, added native aarch64 CI gate, and attached `aarch64-linux-gnu.2.39` release binary. Compatible with `0.9.0`.

### Fill length gate at the mark - 2026-09-04
- **Prevented stale short-geometry fills from marking widened pieces (`finishPiece`, `completeFill`).** Re-derives piece length from current size at mark time and skips stale pwrite/mark; pinned by interleave and direct mark tests.

### Fresh-review fixes - 2026-09-04
- **Swapped `readStateFd` LIFO defers** so `secureZero` runs before `free` (fixing PSK leak and post-free write).
- **Rejected non-UTF-8 handover knobs at encode** with a named error (valid multi-byte UTF-8 pinned by test).
- **Restored steady-state socket timeout after peer body drain** and discounted head-read body bytes.
- **Mapped mid-request pull drops back to `ListingFailed`** (not `ListingTooLarge`); token-checked `update.req` cleanup; logged actual `formatLease` error.
- **Hardened benchmarks and VM e2e:** fresh create per write pass, exact best-of-2/3 reporting, stale-port refusal, opaque fig4 legend plate, and hard failure if VM e2e ssh dies.

### aarch64 CI/CD and native-ABI finish - 2026-09-04
- **Added native `check-aarch64` (`ubuntu-24.04-arm`) CI gate** and attached `aarch64-linux-gnu.2.39` (`scripts/cross_aarch64.sh`) to releases under `SHA256SUMS`.
- **Standardized fd (`c_int`) and socklen (`c_uint`) types**; migrated last two `utimensat` test calls to `sys.touchPath`.

## [0.9.0] - 2026-09-03

Full tree review (fixing a write-through cache-grow corruption bug plus leak/conformance/robustness issues), static single-file musl release builds with vendored libfuse3 3.16.2, tag-triggered release workflow, expanded engine-shaped benchmarks, and workflow diagrams. Compatible with `0.8.0`.

### Native Zig abstractions over raw libc calls - 2026-09-03
- **Replaced libc calls with native `std.Io` APIs where supported:** `selfExe` (`Io.Dir.readLinkAbsolute`), `sys.touchPath` (`Io.File.setTimestamps`), `sys.realpathAlloc` (`Io.Dir.realPathFileAlloc`), centralized `sys.pidSelf`, and documented remaining required low-level syscalls in `src/sys.zig`.

### Static single-file release builds - 2026-09-03
- **Added `zig build -Dfuse-static` compiling vendored `.deps/libfuse3-3.16.2/` (16 C files + `fuse_config.h`) into static-PIE musl binaries** (`x86_64-linux-musl`, `aarch64-linux-musl`; RELRO, NX stack, ~2.5 MiB).
- **Fixed four musl portability issues:** `src/c_musl.h` (`timespec` LP64 LE) + `src/c-musl-shim/sys/statvfs.h` for translate-c bitfields, musl `__sa_handler` sigaction union, and raw `renameat2` syscall (`sys.renameAt2`).
- **Built FUSE `mf_statfs` from `statfs(2)` instead of `statvfs(2)`** for glibc/musl portability (`f_favail` from `f_ffree`, 8-byte `f_fsid`).
- **`scrubPskEnv` overwrites inline PSK bytes in place instead of calling `unsetenv`**, preventing musl static startup segfaults/deadlocks and wiping the secret.

### Release pipeline - 2026-09-03
- **Added `.github/workflows/release.yml` (triggered on `v*`):** builds both static targets via `scripts/build_static.sh` + `assert_static_elf` (static-PIE, no `PT_INTERP`/`DT_NEEDED`, `PT_GNU_RELRO`), checks tag against `build.zig.zon`, and publishes binaries + `SHA256SUMS` with SHA-pinned actions in `sbom.cdx.json`.

### Benchmarks: more chunk sizes, and the paths engines actually exercise - 2026-09-03
- **Extended piece sweep to 128M/256M and added fixed 256 MiB engine I/O benchmark** (warm read, write-through ~1.2 GB/s, 64 MiB HTTP range, best-of-N) regenerating `docs/benchmarks.md` and `docs/figures/` (`fig4`, `fig5`).

### Documentation: workflow diagrams and naming consistency - 2026-09-03
- **Added four mermaid diagrams** (write-through/marks, cull/reap, `modelfs update` handover, `modelfs pull` flow).
- **Renamed `docs/THREAT_MODEL.md` to `docs/threat-model.md`** and updated live references (changelog history keeps original paths).

### Cache growth no longer widens a short tail piece's mark - 2026-09-03
- **Added `Store.dropWideningPieceMark` on non-aligned write-through grows** (`cacheFillIdentified`, `mf_write`) to clear the old short tail piece's mark/digest before size growth so gaps cannot be read as hole zeros; pinned by regression test.

### Reads and transfers of dying entries serve origin, not holes - 2026-09-03
- **`readServed` bypasses dead entries to `originPread`** instead of reading sparse cache holes.
- **`reapIdle` Phase 2 honors `xfer`** so idle reaping never closes a cache fd mid-transfer.
- **Chunked `/have` body sends with whole-body deadlines** (`armChunkTimeout`/`bodyDeadlineFor`) like `streamRange`.
- **Bounded request-body draining (`drainDeclaredBody`, 64 KiB / 10 s)** before replies so 401/405 aren't lost to TCP RST.
- **`ll_setattr` validates unsupported attributes (`ENOSYS`) before applying `mf_chmod`/`mf_truncate`.**
- **`mf_create` forwards `O_EXCL` to origin open** via `fiFlags` accessor.

### Handover and `modelfs pull` hardening - 2026-09-03
- **Closed handover `state_fd` immediately after read in `cmdHandover`** and `secureZero`d state blob in `readStateFd`.
- **Escaped C0 control bytes in `jsonStr`/`encodeReq`.**
- **Unlinked `update.req` on `modelfs update` kill-failure and timeout exits.**
- **`hf.pull` skip check uses `lstat` (regular file only)** so planted symlinks are replaced instead of looping `ELOOP`.
- **Enforced 8 MiB `max_listing_bytes` while streaming** (`ListingTooLarge` mid-stream).
- **Verified downloaded byte count against listed size in `fetchOne`** before renaming `.part`.
- **Capped `HF_TOKEN` at `max_token_bytes`** and propagated `loadToken` OOM instead of falling back to anonymous.

### Conformance and platform fixes - 2026-09-03
- **`sys.chmod` falls back via `/proc/self/fd`** when `fchmodat(AT_EMPTY_PATH)` returns `EINVAL`/`ENOSYS`.
- **`ioRead` retries `EINTR`.**
- **Staged manifest publishes under per-thread `.tmp.<tid>`.**
- **Held `Catalog.pushPath` to `isDialableHost`** (rejecting `0.0.0.0`/`255.255.255.255`) and enforced `leaseJsonClean` inside `formatLease`.
- **Clamped libfuse exit codes to `u8`** in `fuse_fs.run`/`attach`.

### Harness and docs drift - 2026-09-03
- **Added missing `MF_HOTRELOAD_PORT`, `MF_SYNCOID_SRC`, `MF_SYNCOID_DEST`, `MF_DRILL_DATASET` to `scripts/lib.sh`.**
- **Added `|| die` on DR `zfs list` captures** and guarded VM e2e guest `du` capture.
- **Recorded `modelfs pull` shipping in `0.7.0` in `docs/design.md` G7.**

## [0.8.0] - 2026-09-03

Zero-allocation FUSE read buffer pool, fail-loud `getrandom` for `modelfs update`, low-level FUSE inode/handle unit tests, and migration off deprecated `std.mem.indexOf*`. Compatible with `0.7.0`.

### FUSE reads no longer allocate - 2026-09-03
- **Pooled FUSE reply buffers (`claimReadBuf`, 16 x 1 MiB atomic-bitmask slots, lazy fill, allocator fallback on overflow).** Keeps `FUSE_INIT` replay untouched; counts `ENOMEM` in `reads_err`.

### Migrated off the deprecated `std.mem` index names - 2026-09-03
- **Migrated all 111 `std.mem.indexOf*`/`lastIndexOfScalar` call sites to `find*`/`findScalarLast`.** Pure rename.

### Review-pass fixes - 2026-09-02
- **`modelfs update` fails loudly (exit 1) if `sys.randomBytes` (`getrandom` with EINTR/short-read retry) fails** instead of falling back to a pid-derived token.
- **Added unit tests for the 9 low-level FUSE inode/handle functions.**
- **Named `hf.max_token_bytes` and `handover.max_state_bytes` constants.**

## [0.7.0] - 2026-09-02

Added live binary hot-reload (`modelfs update`) on libfuse's low-level API, resumable Hugging Face downloads (`modelfs pull`), restructured docs, and retargeted review guides. Wire/on-disk unchanged (compatible with `0.6.0`); see **Upgrade from 0.6.0**.

### Documentation restructure - 2026-09-02
- **Deduplicated docs to single homes:** scripts/setup in [CONTRIBUTING.md](CONTRIBUTING.md), modules/config in [docs/architecture.md](docs/architecture.md), index in [docs/README.md](docs/README.md), concise cheat-sheet in `README.md`.
- **Reformatted `docs/architecture.md` and `docs/THREAT_MODEL.md`** into structured sections (max line 2028 -> 537 and 2318 -> 660) without dropping facts.
- **Retargeted six review guides** (`zig-idiomatic`, `zig-best-practices`, `zig-0.16-changelog`, `abstractions`, `simd`, `net-send`) to this tree and indexed verdicts in `docs/README.md`.

### Hugging Face pulls via `modelfs pull` - 2026-09-02
- **Added `modelfs pull <owner/repo> --origin PATH` (`src/hf.zig`):** resumable `.part`-staged downloads onto origin, `--revision` (default `main`), `--dest` (default repo id), token via `HF_TOKEN` / `$HF_HOME/token` / `~/.cache/huggingface/token` (never argv, core dumps disabled when set), and validated repo/ref/paths.

### Binary hot-reload via `modelfs update` - 2026-09-02
- **Added `modelfs update` live process-image replacement:** locates daemon via `status.json` (pid + 120 s heartbeat), inherits FUSE/listen fds and sealed-memfd config/PSK, preserves open fds across swap; tested locally by `scripts/test_hot_reload.sh`.
- **Migrated daemon to libfuse low-level API** with modelfs-owned ino/fh tables snapshotted across handover, verbatim `FUSE_INIT` capture/replay, and removal of high-level `-o max_idle_threads=8`.
- **Unlinking an open file now removes it immediately** (no `.fuse_hiddenNNNN` orphans on NFS); reads on unlinked fds return `ENOENT`.

### Upgrade from 0.6.0 - 2026-09-02
- **Unlinking an open file removes it immediately** instead of renaming to `.fuse_hiddenNNNN`; reads through its fd return `ENOENT`.
- **Dropped `-o max_idle_threads=8`** (high-level session option); libfuse default applies.

## [0.6.0] - 2026-09-02

Correctness release: FUSE `fsync` COMMITs origin files, origin I/O preserves libc errno, FIFOs error instead of hanging, peer `/stage`/`/have` gate bounds early, concurrent fills share one `/have` probe, CLI errors stay off stdout, and NAS drop-ins/timers/recursive pulls are hardened. Compatible with `v0.5.0`; see **Upgrade from v0.5.0**.

### Concurrent fills of one file share one /have probe - 2026-09-02
- **Singleflighted `/have` cluster probes (`Catalog.probeTryClaim`)** so concurrent piece fills wait on one probe owner (falling through to probe on cap overflow).

### Sidecar piece-size header and /have bit tests are fuzzed - 2026-09-02
- **Fuzzed `sidecarPieceSize` against an 8-byte oracle** (truncation, foreign/zero sizes, trailing bytes, round-trip).
- **Pinned `HaveBits.hasPiece` and exact `X-Stage: 1` parsing** in `/have` tests.

### Pin and verify run on the injected Io - 2026-09-02
- **Passed CLI's `std.Io` into `cmdPin` and `cmdVerify`** (matching `cmdDupes`) instead of constructing a second `std.Io.Threaded`.

### Idle reap aborts on allocation failure - 2026-09-02
- **`reapIdle` aborts on candidate-append OOM** rather than unlinking an unsorted HashMap prefix (retried next tick).

### Manifest overlap lives with the piece-hash codec - 2026-09-02
- **Moved manifest overlap comparison to `piece.manifestOverlapPrepared`** (returning error on OOM).

### CLI I/O errors stay off stdout - 2026-09-02
- **`modelfs peers` prints unreadable `.cluster` errors to stderr** (exit 1; missing `.cluster` stays empty stdout, exit 0).
- **`modelfs dupes --all` exits 1 on unreadable `origin/.cluster/manifests`** (`EIO`/`ENOTDIR`/`EACCES`; missing dir stays empty scan, exit 0); documented 0/1/2 exit split in `modelfs help`.

### FUSE fsync reaches the origin - 2026-09-02
- **Wired FUSE `fsync`/`fdatasync` (`Store.originFsync`, `O_NOFOLLOW|O_NONBLOCK`)** to COMMIT origin files (symlink -> `ELOOP`, FIFO -> `EINVAL`).

### FUSE unlink retry of a gone file is success - 2026-09-02
- **`Store.unlinkOrigin` treats `ENOENT` as success** for idempotent FUSE retries (dir stays `EISDIR`; cache identity still drops).

### Replica pull follows child datasets - 2026-09-02
- **Enabled recursive replication and holds:** `--recursive` on `syncoid-models.service` and `dr_pool_restore.sh --from`, `-r` on `hold_monthlies.sh`, post-recv holds on DEST, SSH `BatchMode=yes`/`ConnectTimeout=30`, `Requires=zfs-import.target` on `modelfs-offsite-age.service`, and child-dataset age checks in restore drill.

### NAS backup drop-ins survive a reinstall - 2026-09-02
- **Parameterized `syncoid-models.service` with `MF_SYNCOID_SRC`/`MF_SYNCOID_DEST`** so `systemctl edit` drop-ins survive `--install`; sandboxed the three age-alarm units.

### NAS backup timers keep cadence across DST - 2026-09-02
- **Switched age-alarm timers (`modelfs-snap-age`, `modelfs-drill-log`, `modelfs-offsite-age`) to `OnBootSec`/`OnUnitActiveSec`** and set `syncoid-models.timer` (`daily UTC`) and `modelfs-drill.timer` (`monthly UTC`).

### Cache writes wait out in-flight cache-fd transfers - 2026-09-02
- **`copyIntoCache` respects `Cached.xfer`** (no-op on identical retry; unmarks overlapping ranges so readers refill from origin).
- **FUSE reads hold `xfer` from bit sample through `pread`**; `/data` and `/stage` claim under content lock.

### Socket options and listen use std.c like bind/accept - 2026-09-02
- **Routed `listen`, `setsockopt`, `getsockopt`, `poll`, and `fcntl` through `std.c`** (`sys.listen`, `sys.setReuseAddr`); read `d_name[0]` in `dirName` for musl compatibility.

### Cache-refusal /data 500 case runs as root - 2026-09-02
- **Replaced 0444 chmod with a directory (`EISDIR`) in `/data` 500 test** so it runs as root; asserted `http_ok`/`http_nanos` on 206; pinned `fuzzcorpus.entry` prefix.

### Peer goodput samples ignore sub-resolution clock ticks - 2026-09-02
- **Ignored `rangeBps` samples > 1 TB/s** (e.g. 1 ns ticks) so EWMA keeps its prior.

### FUSE listings and lease ids refuse the same control set as open - 2026-09-02
- **FUSE `readdir` omits names failing `relOk`** (NFC/NFD and non-UTF-8 still list).
- **Discovery skips lease JSON whose `id` fails `validId`** (`modelfs peers` still lists it).

### Upgrade from v0.5.0 - 2026-09-02

CLI, peer-HTTP, FUSE, and monitor changes (compatible with `v0.5.0` peers; on-disk format unchanged):

- **`modelfs verify` and `modelfs dupes` exit 1 on a file or unreachable `--origin`.**
- **All `MODELFS_*` values trim surrounding whitespace** (whitespace-only = unset, except `MODELFS_PSK_VALUE` which is refused as empty).
- **`modelfs dupes` counts each shared digest once** per pair.
- **`/stage` missing/malformed/over-wide `piece` returns 400** before origin/cache access.
- **`/have` bitmaps exceeding 16 MiB return 500** without opening a cache entry.
- **`/stage` 501 no longer increments `http_5xx`** (500 and 502 still do).
- **Origin I/O failures propagate real libc errno** instead of `EPERM`.
- **FIFOs at model paths fail `ESPIPE` (read) / `ENXIO` (write)** instead of hanging.
- **Paths with `U+180F` or `U+1BCA0..U+1BCA3` are refused.**
- **FUSE `readdir` omits names failing `relOk`** (NFC/NFD and non-UTF-8 still list).
- **Discovery skips lease JSON with `id` failing `validId`** (`modelfs peers` still lists it).
- **`modelfs peers` and `modelfs dupes --all` exit 1 with stderr error** on unreadable `.cluster` / `.cluster/manifests` (missing dir still exits 0).
- **FUSE `fsync`/`fdatasync` COMMITs origin files** (errors visible to caller).

### Idle origin outages and metadata failures reach the tick line - 2026-09-02
- **Lease publish and `.cluster` walk failures feed `Store.noteOriginIo`** (`origin_down`, edge-triggered `lease publish recovered`/`cluster leases recovered`).
- **Added `lease_err` and `meta_err` to `status.json` and `tick:`.**
- **Excluded `/ping` from `http_nanos` timing.**
- **Updated three `expectedHash` tests to pass `now_ms`.**

### /stage backoff TTL starts at the failure, not the attempt - 2026-09-02
- **Stamped `Catalog.noteStageDown` after `fetchPieceStaged` returns** so 2 s backoff starts after timeout expiry.

### Warm FUSE reads skip origin getattr; cull samples a bounded LRU set - 2026-09-02
- **`fileForRead` reuses live cached entries without origin `getattr`** (external rewrites visible on next open, NFS close-to-open).
- **`cullOne` keeps a 32-oldest sample** instead of sorting all idle entries; word-at-a-time `Bitfield.allSet`; 8-byte ASCII prefix skip in `containsControl`; single hash-map reserve on manifest load.

### Same-size rewrite ignores a stale piece-hash manifest - 2026-09-02
- **Added optional 24-byte origin identity trailer (mtime/ino) to manifests.** Mismatched manifests are ignored and retried; older trailer-less manifests retain prior behavior until republished.

### CLI help and harness stderr - 2026-09-02
- **Listed `dupes --all` on its own usage line** and marked `--advertise` repeatable; argument-parse OOM exits 1 (usage stays 2).
- **Sent harness `Error:` lines to stderr** (`run_e2e_tests.sh`, `run_cluster_e2e_9nodes.sh`, `run_vm_cluster_e2e.sh`, `test_fault_tolerance.sh`).

### Replica pull fails closed on SSH and a failed ZFS import - 2026-09-02
- **Added `BatchMode=yes`, `ConnectTimeout=30`, and `Requires=zfs-import.target`** on syncoid/drill/snap-age units; sandboxed `notify-admin@.service`; set `UMask=0077` on drill log and `RandomizedDelaySec` on drill-log timer.
- **Pinned 4-VM e2e image URL to dated `20260826` Ubuntu 24.04 release**, mode 0600 local PSK, and non-overlapping libvirt DHCP range (`.10-.13` static).

### /stage window and origin manifest fuzz seeds reach the decode path - 2026-09-02
- **Framed `/stage` window and `MFSM` fuzz corpora with `fuzzcorpus.entry`** (u32 length prefix) and added corrupt/round-trip seeds.

### Peer HTTP dispatch test counts both 405s - 2026-09-02
- **Updated peer HTTP dispatch test to assert `http_405 == 2`** before unauthenticated checks.

### check.sh refuses an empty venv and a forgotten src/root.zig import - 2026-09-02
- **`scripts/check.sh` requires `ruff`/`mypy`/`python3` inside `.venv/bin`** matching `.python-version`, and requires every `src/*.zig` (except `c.zig`) to be imported in `src/root.zig`; harnesses check Python version against `.python-version`.

### IPv4 bind/accept/connect use std.c instead of glibc sockaddr unions - 2026-09-02
- **Migrated `bind`, `connect`, `accept4`, and `getsockname` to `std.c`** (`sys.bind`, `sys.getsockname`) for musl/glibc ABI portability.

### CLI verify and dupes name cache and origin artifacts through Store - 2026-09-02
- **Routed `cmdVerify` sidecar header reads through `Store.sidecarPieceSize`** and `cmdDupes` paths through `Store.manifestPath`/`manifestsDirPath` with shared `mountRel` gate.

### Pool-loss restore is a command, and offsite age is an alarm - 2026-09-02
- **Added `scripts/dr_pool_restore.sh` (`modelfs-pool-restore`)** for Procedure C (`--from` syncoid or `--local-from` `zfs send -R | zfs recv -Fs`, dry-run default, `--execute`, refuses mounted DEST without `--force`, logs `recv_s` to `/var/log/modelfs-pool-restore.log`, prints cache-wipe steps).
- **Added `scripts/check_offsite.sh` (`modelfs-check-offsite`, `modelfs-offsite-age.timer`)** alarming past `MF_OFFSITE_MAX_AGE` (default 8 days; no default dataset).
- **`hold_monthlies.sh` fails on an empty snapshot list** (hourlies-only still succeeds).

### Extract linker symlinks follow the unpacked libfuse3 soname - 2026-09-02
- **`scripts/extract_fuse3_arm64.sh` symlinks `libfuse3.so.3` to the actual unpacked shared object**; `test_extract_fuse3_arm64.sh` asserts targets resolve (`-e`).

### VM e2e dump keeps the PSK off curl argv - 2026-09-02
- **Passed curl auth via 0600 `-H @file` instead of argv** in `run_vm_cluster_e2e.sh`, chmod 0600 local PSK before scp, and installed `curl` on client VMs.

### Stale same-size manifests cannot resurrect wiped hashes - 2026-09-02
- **`Store.tryLoadManifest` samples `writes` before origin read and rejects manifests older than `Cached.origin_id`.**

### Ship ELF pins PIC, no RPATH, and a frozen build-id; VM e2e matches ReleaseFast - 2026-09-02
- **Pinned PIC, `--build-id=none`, and no `DT_RPATH`/`DT_RUNPATH` in `checkHardenedElf`;** pinned `LC_ALL=C`/`TZ=UTC` in `check.sh`/`cross_aarch64.sh`; enforced `minimum_zig_version` in `require_zig`.
- **4-VM e2e packs `git ls-files`, fetches pinned Zig version, and builds `-Doptimize=ReleaseFast`.**

### /have refuses bitmaps larger than the fetch body bound - 2026-09-02
- **`/have` replies 500 before opening cache entry if bitmap exceeds 16 MiB (`max_have_body_bytes`).**

### Origin and cache joins refuse a traversal rel - 2026-09-02
- **`Store.originPath` and cache-subdir joins enforce `relOk`** (empty rel still allowed for root).

### Env whitespace trim and origin directory gate on verify/dupes - 2026-09-02
- **Trimmed surrounding whitespace on all `MODELFS_*` values** (empty/whitespace = unset except `MODELFS_PSK_VALUE` refused as empty) and `--seed` items.
- **`modelfs verify`/`dupes` use shared `resolveOriginDir`** to refuse non-directory or unreachable `--origin`.

### FUSE rmdir retry of a gone directory is success - 2026-09-02
- **`Store.rmdirOrigin` treats `ENOENT` as success** (`ENOTDIR`/`ENOTEMPTY` unchanged, mount root returns `EBUSY`); wired into `mf_rmdir`.
- **Updated peer dispatch test to expect `http_405 == 2`** (POST + CR/LF method).

### The Python gate pins ruff and mypy to the lockfile versions - 2026-09-02
- **Exact-pinned ruff (0.16.4) and mypy (2.3.1)** in `requirements-dev.txt` and `pyproject.toml`; enforced lock/bounds/venv parity in `scripts/sbom.py` and `scripts/check.sh`.

### Same-size origin rewrites drop cache marks - 2026-09-02
- **Newer origin mtime or inode change wipes piece marks and hashes** (older same-inode mtime treated as NFS lag); persisted as optional 24-byte `meta/*.pieces` trailer.
- **Manifest load preserves locally recorded origin-fill/write-through hashes**, filling gaps only.

### Manifest retry and down-list overflow run on injected instants - 2026-09-02
- **`Store.expectedHash`/`tryLoadManifest` accept caller monotonic-ms instant** for deterministic retry tests without sleep.
- **Deterministic down-list overflow eviction:** `noteStageDown` evicts expired by `(expiry, ip, port)`; `noteProbeDown`/`noteFetchDown` evict `(ip, port)`-least; `fetchFromCands` reuses walk clock sample.

### Mongolian FVS4 and shorthand format controls no longer pass the path and echo gates - 2026-09-02
- **Blocked `U+180F` and `U+1BCA0..U+1BCA3`** in `relOk` and `discover.printable` (visible neighbours `U+1810`, `U+1BC9F` stay legal).

### `modelfs dupes` counts each shared digest once - 2026-09-02
- **Deduplicated shared-digest counts per file pair** (aligned overlap and byte-identical unchanged).

### Peer 405 and dupes logs withhold control bytes - 2026-09-02
- **Gated 405 method logs and `dupes --all` skip-warns through `discover.displayName`.**

### Staged-piece pool reuses consumed slots - 2026-09-02
- **Reused tombstoned slots in in-memory `/stage` pool** (bounded by concurrent `fake_cap` = 16; length-mismatch `read` also consumes slot).

### Python and shell gates cover the config file and nested scripts - 2026-09-02
- **Dropped obsolete ruff `write-whole-file` ignore**, switched ignores to rule names, ran `ruff` across whole repo (including `pyproject.toml`), and added mypy `redundant-cast`.
- **Walked `scripts/**/*.sh` in shellcheck.**

### Origin I/O failures keep their errno; FIFOs cannot hang a worker - 2026-09-02
- **`preadAll`, `pwriteAll`, and `writeAll` return `-errno`** (pinned by `EBADF` test).
- **Added `O_NONBLOCK` to origin data-plane and nofollow read/write opens** (FIFOs fail `ESPIPE`/`ENXIO` instead of hanging).
- **Logged previously silent failures:** overlong manifest path, disk-punch fstat/size, header send failures, first staged-fetch failure, `getifaddrs` failure; freed slot on length-mismatch staged read.
- **`connectInWithIo` restores socket flags on all exit paths.**

### Peer /stage matches /have and /data - 2026-09-02
- **Validated `/stage` `piece=N` (HTTP 400) before origin/cache access** (past-EOF stays 400 after stat).
- **Excluded `/stage` 501 from `http_5xx`.**
- **Documented `piece` 400 rule and routed `/stage` in fuzz oracles.**

## [0.5.0] - 2026-08-31

Observability release: added FUSE metadata and `/ping` latency counters, counted/logged non-GET peer requests, moved dial timeouts to injected `std.Io`, reverted breaking `_FORTIFY_SOURCE` on `translate-c`, and added GNU-tool probes to DR scripts. `status.json` adds `getattr_nanos`, `open_nanos`, `statfs_nanos`, `http_405`; `tick:` adds `http405`, `md_us` (update positional parsers). No wire/on-disk changes.

### Metadata handlers report their latency - 2026-08-31
- **Added `getattr_nanos`, `open_nanos`, and `statfs_nanos`** in `mf_getattr`, `mf_open`, and `mf_statfs`, published in `status.json` (`Stats.Snap`).
- **Added interval-total `md_us` to `tick:`.**

### Non-GET peer requests are counted and named - 2026-08-31
- **Added `http_405` counter** with rate-limited (`auth_warn_min_gap_ms`) journal warning naming method and source IP.
- **Included `/ping` handler time in `http_nanos`** (`http_ok` stays data-plane only).

### Dial timeout runs on the injected clock - 2026-08-31
- **Added `sys.connectInWithIo`** measuring dial budget via `sys.monoMs` on injected `std.Io` (used by `peer.dial`; `connectIn` kept as wrapper).

### Release builds compile again; host-tool probes - 2026-08-31
- **Removed `_FORTIFY_SOURCE=2` from `translate-c` in `build.zig`**, fixing `-Doptimize=Release*` compile errors on glibc `diagnose_if`.
- **Probed GNU tools upfront in `dr_restore_drill.sh` and `check_drill_log.sh`** (`find -printf`, `sort -z`, `stat -c`, `date -u -d` `%s`).
- **Removed bash 4 `${var,,}` from `scripts/lib.sh`** (`assert_aarch64_elf`).

### Python gate takes preview ruff rules and leftover mypy extras - 2026-08-30
- **Enabled ruff preview rules** (formatter preview off; named ignores `DOC`, `RUF105`, `FURB103`/`FURB113`, `PLR0914`, `PLC1901`, `S404`); migrated benchmark driver to `pathlib`.
- **Configured mypy `platform = "linux"`** and strict untyped-import/incomplete-stub checks.

## [0.4.0] - 2026-08-30

Added 4-VM libvirt cluster e2e harness, named failing peers on `/have` probe errors, aligned `dupes <relpath>...` empty output with `--all`, fixed aarch64 cross-compile, and updated DR/env docs. No wire/on-disk changes.

### CLI help derives the default peer port from the shared constant - 2026-08-30
- **`modelfs help` formats default `--listen` port from `proto.default_port`** instead of hardcoding `18080`.

### Env docs: MODELFS_ID mount-only scope, log-ceiling coverage - 2026-08-30
- **Marked `MODELFS_ID` mount-only in `modelfs help`** and added `verify`/`dupes` to `MODELFS_LOG`/`--log` command list in `docs/architecture.md`.

### aarch64 cross-build compiles again - 2026-08-30
- **Scoped `stack_check` in `build.zig` to x86 targets** (Zig 0.16 x86-only), fixing `-Dtarget=aarch64-linux-gnu.2.39` while keeping stack canaries everywhere.

### DR docs: async-export window and offsite freshness - 2026-08-30
- **Documented NAS `async`-export durability window (txg interval)** in `docs/recovery.md`, added offsite `zfs list -t snapshot` freshness procedure (§3), and noted missing offsite age timer (§8).

### `modelfs dupes` empty report rides stdout like `--all` - 2026-08-30
- **Printed `no manifests to compare` to stdout** when no listed path has a manifest (per-path diagnostics remain on stderr).

### Peer probe failures log the failing peer - 2026-08-30
- **Added edge-triggered `/have` probe-down/recovery logs in `Catalog`** naming `peer <ip>:<port>` and error class (repeats ride `probe_err`).

### 4-VM cluster e2e and a manifest-load retry fix - 2026-08-29
- **Added `scripts/run_vm_cluster_e2e.sh`:** 1 NFS server + 3 modelfs client VMs on libvirt/KVM building against Ubuntu 24.04 libfuse3 and verifying leases, discovery, origin/peer fills, manifests, `verify`, `dupes --all`, zero integrity errors, and cache bounds.
- **Retried transient manifest misses after `manifest_retry_ms` (3 s)** in `Store` instead of disabling peer fills permanently.

### `modelfs dupes --all`, verify reporting, doc dates - 2026-08-29
- **Added `modelfs dupes --all --origin PATH`** scanning `.cluster/manifests` (`blake3(rel)` keys) for aggregate duplicate telemetry (missing dir = empty scan; `--all` refused on other commands).
- **`modelfs verify` appends `(no trusted hashes: no manifest or nothing cached)`** when nothing is available to verify against.

## [0.3.1] - 2026-08-29

Patch release: at-rest verification failures self-heal instead of persistently failing serves, failed staged data-plane peers back off instead of re-probing per piece, and `docs/operations.md` gains an integrity runbook. No wire, on-disk, or CLI changes.

## [0.3.0] - 2026-08-29

Added BLAKE3 piece integrity (closing R2: verify-before-admit, verify-before-serve, origin piece-hash manifests, `modelfs verify`), negotiated `/stage` RDMA seam (`X-Stage`), and `modelfs dupes` telemetry. See **Upgrade from v0.2.0**.

### Upgrade from v0.2.0 - 2026-08-28
- **Manifest-less files fill from origin only** until a node writes or fully reads them and publishes a manifest on close.
- **Peer wire is additive (`v0.2.0` interoperates):** `/stage` returns 404 and fetchers fall back to `/data`.
- **`status.json` adds `fill_err_verify` and `serve_verify_fail`.**
- **Serving nodes rehash cached pieces with BLAKE3 before every `/data` reply.**
- **Added `modelfs verify <rel> --origin PATH` and `modelfs dupes <rel>... --origin PATH`.** Sidecar format unchanged.

### Piece integrity: blake3 verify-before-admit and -serve, origin piece-hash manifests, `modelfs verify` - 2026-08-28
- **Verified peer fills against trusted BLAKE3 digests before cache admission (`Store.Cached.hashes`, `hydratePiece`, `fill_err_verify`)** with lazy origin manifest loading (`expectedHash`) and publication on close (`mf_release` + `Store.publishManifest` under `.cluster/manifests/<blake3(rel)>`) via fuzzed codec.
- **Re-verified cached bytes before `/data` serve (`verifyRange` in `src/peer.zig`, HTTP 500 + `serve_verify_fail`)** and added daemon-less `modelfs verify <rel> --origin PATH`.
- **Exposed `fill_err_verify`/`serve_verify_fail` in `tick:`/`status.json`** and cleared hashes on size change, distrust, and forget (`Store.clearHashes`).

### Staged (RDMA) peer data plane: transport seam and /stage protocol - 2026-08-28
- **Added negotiated `/stage` seam (`src/rdma.zig`, `X-Stage: 1` on `/have`, `GET /stage?path=..&piece=N`, 52-byte window, `Catalog.haveStage`)** with per-piece `/data` fallback.
- **Shipped null production backend + in-memory fake test backend** (`rdma.Backend.stage/read/release`; design/ceilings in `design.md §15`).
- **Added `modelfs dupes <rel>... --origin PATH`** reporting aligned overlap, shared digests, shifted overlap, and byte-identical pairs; marked Level 2 CAS **shelved** and Level 3 CDC **dormant** (`design.md §14`).

## [0.2.0] - 2026-08-27

Added fail-closed DR alarms (hourly snapshot age, held monthlies, daily drill-log check), FUSE origin fallback when cache cannot write, `O_NOFOLLOW` symlink-race defenses, and CLI `--log` + named usage errors. See **Upgrade from v0.1.0**.

### Hydrate-discard test raced its own hydrator - 2026-08-27
- **Fixed flaky `hydratePiece fails closed` test** by waiting on claim generation under `content_mu` and asserting after thread join.

### Hourly snapshot-age alarm and replica hold fail-closed - 2026-08-27
- **Added `modelfs-restore-drill --age-only` + `modelfs-snap-age.timer`** (25 h RPO bound, no clone/log; pinned in `test_dr_restore_drill.sh`).
- **Replaced `zfs hold || true` with `scripts/hold_monthlies.sh`** (fails unit on hold errors), set `TimeoutStartSec=infinity` on syncoid/drill units, and enabled `recursive = yes` in `sanoid.conf`.

### Upgrade notes match the tagged status.json - 2026-08-27
- **Corrected `v0.1.0` upgrade notes:** `now_s`, `mono_s`, `origin_down` are new (`v0.1.0` parsed via pid check); `mkdir` existing dir succeeds; failed `close` on write errors.
- **Added changelog/tag-link gate to `scripts/check.sh`** and release steps/0.y.z bump rule to `CONTRIBUTING.md`.

### Origin symlink races - 2026-08-27
- **Opened origin `chmod` (`O_PATH`+`fchmodat`), `statvfs` (`sys.statvfsNoFollow`), and directory walks (`sys.opendirNoFollow`) with `O_NOFOLLOW`** returning `ELOOP` on raced symlinks.

### CLI usage errors and stdout writes - 2026-08-27
- **No-args prints one named line on stderr (exit 2).**
- **Failed stdout writes (`WriteFailed`) exit 1** instead of 0.
- **Documented `--log` on commands that parse it** (`mount`/`status`/`peers`/`pin`/`unpin`).
- **`scripts/peer_ping.py` handles `--help` and exits 2 on unknown args.**
- **Standardized `Usage:` across Python/shell scripts** and verified `--help`/`-h`/exit-2 in `scripts/test_scripts_help.sh`.

### FUSE origin fallback and cluster piece-exchange - 2026-08-27
- **Degraded FUSE open warmup and cache-write miss failures to origin** instead of returning `EIO` on full/broken cache disks.
- **Verified real piece exchange and peer-tier fills in `run_cluster_e2e_9nodes.sh` and `cluster_verify.py`.**

### CLI log flag and helper usage - 2026-08-27
- **Added `--log err|warn|info|debug` (`--log=VALUE`) overriding `MODELFS_LOG`.**
- **Parsed `--help` before preflights in `run_benchmarks_and_plots.py` and `dr_restore_drill.sh`**, standardized `Usage:`, and added coverage to `test_scripts_help.sh`.

### NAS backup units and drill-log alarm - 2026-08-27
- **Fixed Procedure C in `docs/recovery.md`** to pull via `syncoid --force-delete` or `zfs send -R | zfs recv -Fs`.
- **Shipped NAS units/configs under `scripts/nas/` and `scripts/install_nas_backup.sh`** (dry-run default, `--install`, `MF_NAS_DEST`, pull-based replica, `OnFailure=` service drop-ins, `notify-admin@.service`, monthly `zfs hold`).
- **Added `scripts/check_drill_log.sh` + `modelfs-drill-log.timer`** (35-day alarm, `MF_DRILL_MAX_REPLICA_AGE` default 36 h, `/var/tmp/modelfs-drill` fallback).
- **Required recovery timers in `docs/operations.md` NAS setup.**

### Upgrade from v0.1.0 - 2026-08-27

Breaking/behavioral changes from `v0.1.0` (`v0.1.0` peers remain compatible; `v0.1.0` `status.json` parses via pid check):

- **`modelfs status` exits 1** on exited pid or > 120 s stale `status.json`.
- **Unauthenticated peer requests (including POST) return 401** before 405.
- **Overlong origin paths return 400** (was 502).
- **`Content-Length` and `X-Piece-Size` require unsigned decimal digits**; `/data` requires matching `Content-Range`.
- **Origin, cache, `status.json`, and `.cluster` lease opens use `O_NOFOLLOW`** (regular files only; use `hf download --local-dir`).
- **Tightened modes:** cache data/sidecars/pins/`status.json` 0600, `data/`/`meta/`/`pin/` 0700 (existing tightened on next open/layout/publish).
- **Peer `/have`/`/data` and `modelfs pin` refuse `.cluster` paths.**
- **`--kernel-cache` enables kernel page cache.**
- **Mount refuses** port 0, non-unicast `--advertise`/`--seed` (`0.0.0.0`/`255.255.255.255`), overlapping origin/cache, `MODELFS_PSK_VALUE` + `--psk`/`MODELFS_PSK`, empty `--origin`/`--cache`/`--psk`/mount, regular file at dir args, and whitespace-only `MODELFS_PSK_VALUE` (trimmed).
- **Usage errors print one named line**; harness/drill knobs renamed to `MF_TEST_*`/`MF_DRILL_*`.
- **Blocked Unicode invisible/format controls in paths:** `U+2028`/`U+2029`, bidi controls, zero-width controls, BOM, variation selectors (`VS1-256`), soft hyphen, CGJ, Hangul fillers, tags.
- **Refused world-readable PSK files** (group-readable still warns) and mount start if `RLIMIT_CORE` cannot be disabled.
- **`mkdir` existing dir succeeds** (non-dir stays `EEXIST`); **write `close` failures return error** (NFS delayed write).

### Changes

- **Moved daemon teardown onto `State.deinit` and libfuse entry to `fuse_fs.run`**; moved `disableCoreDumps`/`scrubPskEnv` into `cmdMount`.
- **Aligned operator docs** (SECURITY.md intake, single PSK generation, `sys.zig` scope, `MODELFS_ID` mount-only, `pin`/`unpin` `.cluster` refusal, `status` `EACCES`).
- **Bounded `hydratePiece` write-generation discard retries** (1 origin retry, then `EIO`).
- **Skipped zero-duration / non-finite `rangeBps` samples** in `Catalog.updateGoodput`.
- **Forced base-10 arithmetic (`<= 10` digits) on drill age knobs** (`MF_DRILL_LOG_MAX_AGE`, `MF_DRILL_MAX_SNAP_AGE`, `MF_DRILL_MAX_REPLICA_AGE`).
- **Tightened existing `data/`/`meta/`/`pin/` dirs to 0700** (`O_DIRECTORY|O_NOFOLLOW`) and sidecars/pins to 0600 (`writeFileOwnerOnly`/`Durable`).
- **Expanded `scripts/sbom.py`:** whole-identifier `.version` match, SPDX + SHA hashes for GitHub Actions, Zig pin (`pkg:github/ziglang/zig`), strict `SHA256SUMS` checks, and `--self-test` in `check.sh`.
- **Serialized cache size changes under `content_mu -> file.mu`** (`mf_truncate`, `reconcileSize`, `cacheFill`), bumped `writes` on shrink, and used `truncateCacheFd` on OOM.
- **Updated `docs/design.md`** to reflect shipped FUSE `direct_io`, transport, auth, and Kubernetes decisions.
- **Blocked BMP/non-BMP invisible format controls in `relOk`/`discover.printable`** (`U+200C`/`200D`, `U+2060..2064`, `U+206A..206F`, `U+FE00..FE0F`, `U+FEFF`, `U+00AD`, `U+034F`, `U+115F`/`1160`/`3164`/`FFA0`, `U+180B..180E`, `U+1D173..1D17A`, `U+E0000..E0FFF`).
- **Fuzzed `httpStatusIs` (3-digit oracle) and leftover `status.json`/`statusAgeSecs`.**
- **Eliminated enumeration-order nondeterminism** across `Catalog.refresh`, `groupPathsByPeerId`, `leaseAddrs`, `localIpv4`, have-cache eviction, `reapIdle`, `sweepLeases`, `modelfs peers`, and unknown `MODELFS_*` reporting.
- **Enabled ruff `ALL`, mypy `local_partial_types`/`PreciseTupleTypes`/`InlineTypedDict`, and `.shellcheckrc` optionals.**
- **Made FUSE write-through retries skip generation bump/sidecar rewrite when already covered**, converged `mkdirOrigin` on existing dirs, and required dir on `sys.mkdirAll` `EEXIST`.
- **Fixed `zig build` (`std.log.err` args), ELF `e_machine` check in `cross_aarch64.sh`, non-Linux target error, `.gitattributes` binary `.deb`s, and `std.c._errno`.**
- **Tightened `status.json` to 0600 (`writeFileOwnerOnly`)** and blocked `.cluster` on `/have`, `/data`, and `pin` (`relIsCluster`).
- **Propagated `close` errors on origin/staging writes** (treating Linux `EINTR` as closed).
- **Added `--help` handlers to all contributor scripts** and pinned them in `scripts/test_scripts_help.sh`.
- **Dropped overlapping piece marks on failed `copyIntoCache`** and serialized `punchPiece` on `content_mu`.
- **Linked shipped exe + ELF hardening check (`CheckObject`, PIE/full RELRO/`BIND_NOW`/NX stack, `stack_check`) into `zig build test`.**
- **Clarified `SECURITY.md` intake** (GitHub PVR off) and documented local-user surface in `docs/THREAT_MODEL.md`.
- **Fed `statOrigin`/`originPread`/`originPwrite` errors into `noteOriginIo` (`origin_down`).**
- **Distinguished `ConnectTimeout` from `Connect`** in peer fetch warnings; ensured `distrust` wipes live marks even on overlong sidecar paths; logged `disableCoreDumps` and punch-open failures.
- **Trimmed `MODELFS_PSK_VALUE`**, rejected regular files in `ensureDirReal`, rejected `0.0.0.0`/`255.255.255.255` in `--advertise`/`--seed` (`isDialableHost`), and refused empty mount dir.
- **Cached healthy `/have` 404s for 2 s TTL (`Catalog.collectCachedCands`)**; unlocked `reapIdle` across pin stats and used `lastSet`.
- **Pinned Python/uv in CI and deduplicated apt retry into `scripts/install_libfuse3_dev.sh`.**
- **Rejected negative `st_size` (> `off_t`) and returned `EFBIG` on overflowing offsets**; divided tick averages by time unit first to avoid `u64` overflow.
- **Blocked bidi controls (`U+200E`/`200F`, `U+202A..202E`, `U+2066..2069`, `U+061C`)**, refused world-readable PSK files (fstat), and exited mount if `RLIMIT_CORE` fails.
- **Visited dot-prefixed cache files in `walkData`**, created nested `pin/`/`meta/` dirs 0700, published `origin_down` + `http_us` + `cluster peers N -> M` + `accept recovered` logs.
- **Walked one best-first address list per peer in `probeCandidates`** with deterministic `(ip, port)` tie-breaks; updated `check.sh` docs; enforced 3-digit HTTP status, non-zero advertised `X-Piece-Size`, and 206 `Content-Length` == `Content-Range`.
- **Checked peer auth (401) before method (405)**; enforced decimal-only `Content-Length`/`X-Piece-Size`; disabled core dumps + scrubbed `MODELFS_PSK_VALUE` + `secureZero`d PSK; tightened cache data to 0600 and dirs to 0700; enabled ruff S/FA/PYI and shellcheck `useless-use-of-cat`.
- **Preserved `HeadTimeout`/`HeadTooBig`**, replied 500 on header format failure, logged cull/sidecar/open failures, and cleared pre-truncate marks on bitfield OOM.
- **Replaced matplotlib with stdlib SVG**, consolidated arm64 `.deb` digests in `.deps/fuse3-arm64/SHA256SUMS`, added `scripts/sbom.py` (`sbom.cdx.json`), fixed duplicate fuzz seed name (`seed_req_c1_csi_path`).
- **Refused port 0, overlapping origin/cache, conflicting PSK sources, empty flags, and oversized `MODELFS_PSK_VALUE` at parse/load**; clarified `--advertise`/`--seed` docs; blocked `U+2028`/`U+2029`.
- **Fixed `--kernel-cache` to enable page cache**; retired stale/dead `status.json` (> 120 s, exit 1) with `mono_s` absolute-gap aging + `http_dropped`; aged `sweepLeases` on origin clock; rejected future ZFS snapshots and switched drill log to UTC + `/proc/uptime`.
- **Applied `O_NOFOLLOW` to origin, cache, `status.json`, and lease opens (`ELOOP`)**; returned 400 on `ENAMETOOLONG`; fixed test compile; made arm64 extract hermetic under `.scratch/fuse3-arm64/`; persisted cold sidecar wipes on size mismatch; serialized local writes vs peer fills; required matching `Content-Range` on 206; centralized `scripts/cross_aarch64.sh`; restricted NAS firewall rich rules; pinned CI to `ubuntu-24.04` with apt retries; added `SOCK_CLOEXEC`/`O_CLOEXEC` and staging `.tmp` cleanup.
- **Added serving metrics (`http_ok`, `bytes_to_peer`/`serve_mib`, peer origin-hydration counters), `wr_us`, `reads_warm`, and edge-triggered FUSE origin-outage logs.**
- **Supported `--name=VALUE`**, rejected `--bool=val`, handled `-h`/`--help` on `help`/`version`, printed one-line usage errors, dropped `AI_ADDRCONFIG` from `--seed` DNS lookup, switched `fsync` EINTR retry to libc, used libc constants for interface/hole-punch flags, added `zstd` fallback in arm64 extract.
- **Enforced `.venv` and `minimum_zig_version` in `check.sh`**, added `./scripts/ci.sh` / `zig build fmt`, fixed `-Dtest-filter=` docs, added 9-node FUSE preflight, added zero-copy `Catalog.haveHas`, stack-encoded sidecars (`Bitfield.encodeTo`), and `Store.rangeFilled` warm-read lock trim.

### Restore drill clones off the live export - 2026-08-27
- **Mounted drill clones at a distinct sibling mountpoint (`MF_DRILL_CLONE_MP`)**, failing on live-tree collision; fixed Procedure B in `docs/recovery.md`.
- **Skipped `.cluster` and `.zfs` in drill counts/samples/diffs** (picking largest sample first).
- **Added CI-runnable `scripts/test_dr_restore_drill.sh` (stub `zfs`) and optional `MF_DRILL_REPLICA` gate.**

### Config pass - 2026-08-26
- **Renamed harness/drill env knobs from `MODELFS_*` to `MF_TEST_*`/`MF_DRILL_*`** so they don't trigger unknown-`MODELFS_*` exits.
- **Added runtime `MODELFS_LOG` (`err`, `warn`, `info`, `debug`)** across all commands.

### Restore drill staleness alarm - 2026-08-26
- **Failed drill if newest snapshot exceeds `MF_DRILL_MAX_SNAP_AGE` (default 25 h)** and logged measured `snap_age_s`.

### Build review pass 2 - 2026-08-26
- **Removed accidentally committed 4 MB `vgcore.3049480`** and ignored `vgcore.*`/`core`/`core.*` in `.gitignore`.
- **Added `scripts/repro_check.sh` and blocking `reproducibility` CI job** comparing two cold ReleaseFast builds across dirs, `TZ=Asia/Tokyo`, `LC_ALL=C.UTF-8`, and `SOURCE_DATE_EPOCH`.

### CLI review pass 3 - 2026-08-26
- **Refused regular files at `--origin` in `mount` and `peers` (exit 1)** before creating cache/mount dirs.

## [0.1.0] - 2026-08-26

First tagged release: FUSE mount at `/models` backed by local NVMe piece cache, peer-to-peer HTTP `sendfile` fallback, NFS write-through origin, lease-file membership, shared PSK auth, and watermark culling (tested on two DGX Spark nodes against a ZFS/NFS NAS).

Changes made for the tag itself:

- **Removed `--psk-value`** (avoiding `/proc/<pid>/cmdline` leaks); `--psk FILE` (default `/etc/modelfs.psk`) and `MODELFS_PSK_VALUE` remain.
- **Fixed `src/peer.zig` test compile (`fuzzcorpus.entry`);** 173 tests pass.
- **Fixed three masked exit statuses in `scripts/dr_restore_drill.sh`** to pass `shellcheck`.
- **Added `scripts/lib.sh`** locating repo root by walking up for `build.zig.zon`.
- **Moved harness/benchmark scratch artifacts from `/tmp` to gitignored `.scratch/`.**
- **Replaced 139 drifted line-number refs in `docs/THREAT_MODEL.md` with symbol refs.**
- **Removed host-uptime dependency from punch test** (avoiding failures on hosts up < 11 h).
- **Added `AGENTS.md`** documenting layout, gates, and constraints.

### Recovery review pass 2 - 2026-08-26
- **Replaced inline recovery drill prose with `scripts/dr_restore_drill.sh`** (newest snapshot by creation time, timed clone, live diff counting in-RPO drift, sha256 sample check, EXIT-trap cleanup, log record; tested against stub `zfs`).
- **Fixed example sanoid snapshot name** in `docs/recovery.md` (`autosnap_2026-08-25_00:00:02_hourly`).

### DX review pass 2 - 2026-08-26
- **Wrote benchmark outputs to `.scratch/benchmarks/` by default**, updating tracked `docs/` only with `--update-docs`.

### Infra review pass - 2026-08-26
- **Single-sourced vendored arm64 libfuse3 extraction in `scripts/extract_fuse3_arm64.sh`** (idempotent symlinks, `ar` + zstd `tar` fallback, used by CI and docs).

### CLI review pass 2 - 2026-08-26
- **Fixed `Store.copyIntoCache` 4-arg call in test** so `zig build test` compiles.
- **Added `'modelfs help'` pointer to missing-flag-value errors (exit 2).**
- **Listed all 5 `MODELFS_*` env vars (adding `MODELFS_PSK_VALUE`)** across `README.md`, `docs/architecture.md`, and `docs/THREAT_MODEL.md`.

### Build review pass - 2026-08-26
- **Stripped non-Debug builds (`build.zig`)** for byte-identical reproducible binaries across dirs/`TZ`/`LC_ALL`/`SOURCE_DATE_EPOCH`.
- **Enabled `exe.pie = true` and `stack_protector = true`** in all optimize modes (keeping full RELRO, `BIND_NOW`, NX stack).
- **Changed `cross-aarch64` CI job to `-Doptimize=ReleaseFast`.**

### Release process review pass - 2026-08-26
- **Documented 4-step release procedure and CI Zig 0.16.0 pin in `CONTRIBUTING.md`** and aligned changelog guidance with dated sections.
- **Retitled `CHANGELOG.md` to `# Changelog`** (shipped in `build.zig.zon` `.paths`).

### DX review pass - 2026-08-26
- **Fixed stale 4-arg `copyIntoCache` test calls.**
- **Added `-Dtest-filter=<substring>` to `build.zig`** and early `libfuse3` header preflight error naming `libfuse3-dev`/`-Dfuse-include=`.
- **Prepended `.venv/bin` in `scripts/check.sh`** and added `CONTRIBUTING.md`.

### CLI review pass - 2026-08-26
- **`peers` checks `--origin` reachability first (exit 1)** instead of printing empty cluster on typo.
- **Scoped `MODELFS_ID` to `mount` only** like `--id`; documented `-f` and `-V`/`--version` in help; refused extra args on `help`/`version` (exit 2).
- **Validated `--listen` port at parse time (exit 2)** and rejected unknown commands before `-h`/`-V` handling.

### Release review pass - 2026-08-26
- **Added `[Unreleased]` changelog anchor**, verified compatibility surfaces (`MFS1`, `X-Piece-Size`, lease unknown fields, `modelfs version`), added `SECURITY.md`, and included `LICENSE`/`CHANGELOG.md` in `build.zig.zon` `.paths`.

### Resource review pass - 2026-08-26
- **Capped `/have` fetch `Content-Length` at 16 MiB (`BodyTooLarge`)** instead of 512 MiB generic body cap.
- **Completed lifecycle audit** (sockets, threads, memory/reap/sweep bounds, leases): sound, no leaks.

### Functional review pass - 2026-08-25
- **Peer `/data` returns 404 on non-regular files** (matching `/have`) before cache work.
- **Refused mount-only flags and extra positionals on `status`/`peers`/`pin`/`unpin` (exit 2)** and aligned help text.

### API review pass - 2026-08-25
- **Dispatched peer routes before path-param decoding** (consistent 404 on unknown paths), added `Allow: GET` on 405, typed `/data` (`application/octet-stream`) and `/ping` (`text/plain`), and documented status/framing table in `docs/architecture.md`.

### Observability review pass - 2026-08-25
- **Added `read_nanos`/`fill_peer_nanos`/`fill_origin_nanos` (`rd_us`, `fill_ms peer/nfs`), `probe_err` (excluding healthy 404 `PeerMiss`), `cache_free_pct`, and `http_malformed`**; counted service-side `mf_read` failures in `reads_err` and logged spawn failures.

### Design review pass - 2026-08-25
- **Added `X-Piece-Size` header to `/have`** and excluded mismatched-grid peers (absent = unknown/assumed aligned); unified `/have`/`/data` response parsing (`finishBodyAlloc`/`haveFromHead`).

### Portability review pass - 2026-08-25
- **Added `cross-aarch64` CI job** unpacking digest-verified `.deps/fuse3-arm64/` and cross-compiling `-Dtarget=aarch64-linux-gnu.2.39` with ELF machine check.

### Recovery review pass - 2026-08-25
- **Added `docs/recovery.md`** (state inventory, sanoid/syncoid schedule, restore procedures with wipe-all-caches ordering, RPO/RTO, monthly drill) and scheduled monthly `zpool scrub` + `smartd` in `docs/operations.md`; documented `async`/`soft` ack-before-stable window.

### Design review pass - 2026-08-24
- **Required dotted-quad IPs for `--advertise`** at parse time.
- **Accepted open-ended HTTP ranges (`bytes=N-`) on `/data`** (suffix ranges `bytes=-N` stay rejected).

### Functional review pass - 2026-08-24
- **Resolved hostname `--seed HOST[:PORT]` once at mount (`buildSeeds`/`sys.resolveIpv4`)** failing loudly if unresolvable; added 30 s HTTP timeout to `peer_auth_probe.py`.

### Quality pass - 2026-08-23
- **Allocated peer `/data` scratch before `claimPiece`**, checked buffer len before empty early-return in `readFlexBodyAlloc`, restored socket timeout after `readHeadFullDeadline`, rejected trailing garbage in `--piece`, and unified `mf_open` errno, `Bitfield` pad masking, and `writeFile*`.

### Performance pass - 2026-08-23
- **Added 2 s `/have` bitmap cache in `Catalog`**, deferred piece scratch allocation until a miss occurs, and reused `mf_read`'s locked `file.size` sample in `ensureRange`.

### Fresh Autoresearch Session - 2026-08-22
- **64 MB piece transfer benchmark:** unchunked `sendfile` reached **3.43 to 3.94 GB/s** zero-copy throughput; preserved read-ahead bytes in `readHeadFull`; optimal loopback socket buffers at 2 MB (`SO_RCVBUF`/`SO_SNDBUF`). All 31 unit tests and 3 E2E suites passed with 0 memory leaks.

[Unreleased]: https://github.com/maci0/modelfs/compare/v0.31.0...HEAD
[0.31.0]: https://github.com/maci0/modelfs/releases/tag/v0.31.0
[0.30.0]: https://github.com/maci0/modelfs/releases/tag/v0.30.0
[0.29.0]: https://github.com/maci0/modelfs/releases/tag/v0.29.0
[0.28.0]: https://github.com/maci0/modelfs/releases/tag/v0.28.0
[0.27.0]: https://github.com/maci0/modelfs/releases/tag/v0.27.0
[0.26.0]: https://github.com/maci0/modelfs/releases/tag/v0.26.0
[0.25.0]: https://github.com/maci0/modelfs/releases/tag/v0.25.0
[0.24.0]: https://github.com/maci0/modelfs/releases/tag/v0.24.0
[0.23.0]: https://github.com/maci0/modelfs/releases/tag/v0.23.0
[0.22.0]: https://github.com/maci0/modelfs/releases/tag/v0.22.0
[0.21.0]: https://github.com/maci0/modelfs/releases/tag/v0.21.0
[0.20.0]: https://github.com/maci0/modelfs/releases/tag/v0.20.0
[0.19.0]: https://github.com/maci0/modelfs/releases/tag/v0.19.0
[0.18.0]: https://github.com/maci0/modelfs/releases/tag/v0.18.0
[0.17.0]: https://github.com/maci0/modelfs/releases/tag/v0.17.0
[0.16.0]: https://github.com/maci0/modelfs/releases/tag/v0.16.0
[0.15.1]: https://github.com/maci0/modelfs/releases/tag/v0.15.1
[0.15.0]: https://github.com/maci0/modelfs/releases/tag/v0.15.0
[0.14.1]: https://github.com/maci0/modelfs/releases/tag/v0.14.1
[0.14.0]: https://github.com/maci0/modelfs/releases/tag/v0.14.0
[0.13.0]: https://github.com/maci0/modelfs/releases/tag/v0.13.0
[0.12.0]: https://github.com/maci0/modelfs/releases/tag/v0.12.0
[0.11.0]: https://github.com/maci0/modelfs/releases/tag/v0.11.0
[0.10.0]: https://github.com/maci0/modelfs/releases/tag/v0.10.0
[0.9.0]: https://github.com/maci0/modelfs/releases/tag/v0.9.0
[0.8.0]: https://github.com/maci0/modelfs/releases/tag/v0.8.0
[0.7.0]: https://github.com/maci0/modelfs/releases/tag/v0.7.0
[0.6.0]: https://github.com/maci0/modelfs/releases/tag/v0.6.0
[0.5.0]: https://github.com/maci0/modelfs/releases/tag/v0.5.0
[0.4.0]: https://github.com/maci0/modelfs/releases/tag/v0.4.0
[0.3.1]: https://github.com/maci0/modelfs/releases/tag/v0.3.1
[0.3.0]: https://github.com/maci0/modelfs/releases/tag/v0.3.0
[0.2.0]: https://github.com/maci0/modelfs/releases/tag/v0.2.0
[0.1.0]: https://github.com/maci0/modelfs/releases/tag/v0.1.0
