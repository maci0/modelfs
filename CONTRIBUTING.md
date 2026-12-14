# Contributing

Runnable path from a fresh clone. CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the same gate plus architecture and release checks below.

## Setup, once per clone

Every tool below is pinned in a file CI also reads:

| Tool | Requirement | Pinned in |
|---|---|---|
| Zig | exact `0.17.1` | `minimum_zig_version` in [build.zig.zon](build.zig.zon) (`setup-zig` reads it; build rejects others) |
| Python | exact `3.12.16` | [.python-version](.python-version) (`setup-uv` reads it; `check.sh` pins venv patch) |
| uv | exact `0.13.15` | `[tool.uv] required-version` in [pyproject.toml](pyproject.toml); CI installs `0.13.15` via `setup-uv`'s `version` input |
| ruff, ty | exact | `[dependency-groups] dev` in [pyproject.toml](pyproject.toml), hash-locked in [uv.lock](uv.lock) |
| shellcheck | `>=0.11.0,<0.12.0` | `check.sh` (`version_ge` window); [.shellcheckrc](.shellcheckrc) `enable=` names verified both directions against `shellcheck --list-optional` (every optional enabled) |

CI installs digest-pinned upstream `shellcheck` 0.11.0 (`setup-gate-tooling`), since runner apt ships 0.9.0. `check.sh` requires `>=0.11.0,<0.12.0` and verifies every `.shellcheckrc` `enable=` name against `shellcheck --list-optional`, so an older `shellcheck` that silently ignores unknown optional names (notably `check-set-e-suppressed`) fails closed. Ubuntu 24.04 apt ships only 0.9.0, which the gate refuses by name; install a newer binary instead (https://github.com/koalaman/shellcheck/releases, https://www.shellcheck.net/wiki/Install) onto `PATH` ahead of the apt copy, e.g. into `~/.local/bin`.

Install host prerequisites before the first gate run: the gate needs **GNU coreutils on a glibc host** (CI runs `ubuntu-24.04`; the static musl binaries are outputs, not build hosts. BusyBox/musl-userland builds fail on `od -j`/`-t u8`, GNU `tar`, `dd status=none`, and ELF checks, named by `require_gnu_od`/`require_gnu_tar`/`require_gnu_dd`/`require_gnu_tools` in `scripts/lib.sh`; Debian/Ubuntu names):
* `shellcheck` (`>= 0.11.0`; Ubuntu 24.04 apt's 0.9.0 is refused by name; install a newer binary per the table note above), `coreutils` (`timeout`, `sha256sum`, `dd`, `cmp`, `od`; `check.sh` names any missing and probes GNU `od` capabilities via `require_gnu_od`), and `uv` (install per https://docs.astral.sh/uv/getting-started/installation/ onto `PATH`).
* `libfuse3` headers (`libfuse3-dev` / `fuse3-devel`). On Debian/Ubuntu, `./scripts/install_libfuse3_dev.sh` runs CI's apt install (requires passwordless `sudo -n`; without it the script fails fast naming the manual `sudo apt-get install libfuse3-dev=<pin>` remedy); or pass `-Dfuse-include=<dir>` if `zig build` reports `"libfuse3 headers not found"`.
* Arm64 `.deb` extraction tools (used by the gate on every host): `dpkg-deb` (`dpkg`), or `binutils` (`ar`) + GNU `tar` + `zstd` (GNU `tar --zstd` requires the `zstd` binary; BusyBox `tar` is rejected upfront by `require_gnu_tar` in `scripts/lib.sh`).
* Zig `0.17.1` (`minimum_zig_version` in [build.zig.zon](build.zig.zon)) from https://ziglang.org/download/ on `PATH` (`require_zig` in [scripts/lib.sh](scripts/lib.sh) rejects other versions by name). Verify the tarball for your host against `ZIG_TARBALL_SHA256` (x86_64) or `ZIG_AARCH64_TARBALL_SHA256` (aarch64) in `scripts/lib.sh` before extracting (`run_vm_cluster_e2e.sh` checks the same x86_64 digest).

Create the pinned Python venv:

```bash
uv sync --frozen
```

`uv sync` always installs into this clone's `.venv` (warns and ignores any active `VIRTUAL_ENV`). If `uv` lacks the interpreter, run `uv python install 3.12.16` first. Run manual `scripts/*.py` invocations (`sbom.py`, benchmark harness) with `.venv/bin/python3`, not bare `python3` (Python 3.11 lacks `tomllib`; newer versions drift from CI). `scripts/check.sh` prepends `.venv/bin` to `PATH` automatically and refuses non-locked `python3`, `ruff`, or `ty` (bare `uv venv` or OS copies fail).

E2E extras: `/dev/fuse` and `fusermount3` (`fuse3` / `fuse`) for FUSE suites; libvirt + KVM + sudo for the 4-VM suite (NFS server + 3 clients). `./scripts/check.sh --help` lists all contributor commands, `zig build --help` lists `check`/`ci`/`fmt`/`test`, and every script accepts `--help` without running work.

## The one command that matters

```bash
./scripts/check.sh
```

Exact match for the CI `check` job: `zig fmt`, CHANGELOG headings/tag links vs `build.zig.zon`, unit tests, restore-drill stub suite, vendored libfuse3 digests/extract, contributor-script `--help` handlers, `shellcheck` (`scripts/**/*.sh` and CI workflow/composite-action `run:` steps), harness policy (`lib.sh` sourcing, `mktemp` scratch scope, NAS unit/drop-in `Environment=`/`ExecStart`, `MF_` knob docs), `ruff check`, `ruff format --check`, `ty`, and CycloneDX SBOM.

CI also runs native `check-aarch64`, `cross-aarch64`, both `static-linux` musl smoke builds, and `reproducibility`. Run the host-runnable CI jobs locally in one command (gate, aarch64 cross-compile, this host's static leg, reproducibility rebuild):

```bash
./scripts/ci.sh
```

## Edit-test loop

```bash
zig build test --summary all           # full unit suite
zig build test -Dtest-filter=relOk     # only tests whose names contain this substring
zig build test -Dtest-filter=peer.test # only tests declared in src/peer.zig (file substring)
zig build test --watch                 # rebuild and re-run on change (stays running; Ctrl-C to stop)
zig build fmt                          # apply zig fmt (check.sh only --checks)
.venv/bin/ruff format                  # apply pinned ruff format (check.sh only --checks)
.venv/bin/ruff check scripts/sbom.py   # single-file Python lint (gate runs the whole tree)
.venv/bin/ty check scripts/sbom.py     # single-file Python type check
shellcheck -x scripts/check.sh         # single-file shell lint (gate runs every script; -x follows lib.sh)
```

Unit tests live beside code in `src/*.zig`; a new file runs only after importing it in [src/root.zig](src/root.zig). `-Dtest-filter=` matches test *names* across the import graph (`-Dtest-filter=relOk` matches `relOk` tests). Test names are file-qualified (`peer.test.…`, `sys.test.…`), so `-Dtest-filter=peer.test` runs only the tests declared in `src/peer.zig`: the fast loop for one edited file; a bare module name (`peer`) also matches, but pulls in tests mentioning it by name. `zig build test` also links `modelfs` and enforces PIE, full RELRO, `BIND_NOW`, non-executable stack, and no `DT_RPATH`/`DT_RUNPATH`. `--watch` stays running across failures (prints them, keeps watching); Ctrl-C stops it.

## End-to-end suites

Outside the gate (FUSE suites need hardware CI lacks; fault-tolerance needs a live peer; CLI/protocol needs neither). Every script answers `--help`.

```bash
./scripts/run_e2e_tests.sh             # CLI and peer protocol; no FUSE mount needed
./scripts/run_cluster_e2e_9nodes.sh    # mounts 9 FUSE filesystems: needs /dev/fuse and fusermount3 (fuse3 / fuse)
./scripts/test_hot_reload.sh           # `modelfs update` on a live mount: same FUSE requirement
./scripts/run_vm_cluster_e2e.sh        # 4 VMs (NFS server + 3 clients) on libvirt/KVM: needs sudo, /dev/kvm, cloud-image-utils
./scripts/test_fault_tolerance.sh      # peer loss and lease expiry; some checks skip loudly without a live peer
```

## Build and release checks

`./scripts/ci.sh` runs `static-linux` test, ELF, and smoke checks for this host's arch (skipped on other arches). Manual x86_64 commands:

```bash
source ./scripts/lib.sh && static_test_flags x86_64-linux-musl && zig build test "${STATIC_TEST_FLAGS[@]}"
./scripts/build_static.sh x86_64-linux-musl --prefix .scratch/static
.scratch/static/modelfs-x86_64-linux-musl version
```

On aarch64 Linux, use `aarch64-linux-musl` in all three. Tests execute the binary, so match host arch (`build_static.sh` alone cross-compiles without running tests); running `version` catches binaries that pass ELF header assertions but fail to start (CI runs each `static-linux` leg on a matching-arch runner). `--prefix .scratch/static` preserves `zig-out/`. Static builds compile vendored libfuse3 and need no distro headers.

Other build and benchmark commands:

```bash
./scripts/cross_aarch64.sh             # aarch64 ReleaseFast against the vendored libfuse3
./scripts/repro_check.sh               # two ReleaseFast builds from different paths, byte-compared
./scripts/package_release.sh --dist D # flatten, bundle licenses, checksum the release assets
./scripts/install_libfuse3_dev.sh      # the apt install CI does (needs passwordless sudo -n)
.venv/bin/python3 scripts/run_benchmarks_and_plots.py  # live benchmarks into .scratch/benchmarks/
```

The benchmark script writes to gitignored `.scratch/benchmarks/`; `--update-docs` regenerates [docs/benchmarks.md](docs/benchmarks.md) and its figures (run only on representative hardware).

## NAS backup and restore scripts

Run on the NAS or replica host, not in a clone; runbook: [docs/recovery.md](docs/recovery.md).

```bash
./scripts/install_nas_backup.sh        # copy snapshot/replica/drill units (dry-run; --install writes)
./scripts/dr_restore_drill.sh          # monthly restore drill
./scripts/dr_restore_drill.sh --age-only  # fail if newest snapshot is older than 25 h
./scripts/check_drill_log.sh           # fail if the monthly drill log is missing or stale
./scripts/check_offsite.sh             # fail if the site-loss copy is missing or older than 8 days
./scripts/dr_pool_restore.sh           # pool-loss recv (dry-run; --execute pulls from the replica)
./scripts/dr_point_restore.sh          # point-in-time copy-back from a named snapshot (dry-run; --execute copies)
./scripts/hold_monthlies.sh            # hold monthly snapshots on the replica (syncoid ExecStartPost)
./scripts/test_dr_restore_drill.sh     # all of the above against a stub zfs; also run by check.sh
```

## PR expectations

Sole blocking requirement: green CI (`./scripts/check.sh`, `check-aarch64`, `cross-aarch64`, both `static-linux` musl builds, `reproducibility`). No sign-off gate. `./scripts/ci.sh` runs the host-local equivalents (native `check-aarch64` requires an aarch64 host).

**Behavior changes belong in [CHANGELOG.md](CHANGELOG.md)** as dated `###` sections under `## [Unreleased]`. Gated shape: `## [Unreleased]` first, strictly descending dated semver headings (one matching `build.zig.zon`), `[name]:` footer links for each, and `v<version>` named in `README.md`, `SECURITY.md`, and `docs/threat-model.md`. `##` is reserved for those two forms; shipped history nests as `###` so it is not read as a release.

**Dependency changes require SBOM updates.** `.venv/bin/python3 scripts/sbom.py --check` enforces [sbom.cdx.json](sbom.cdx.json):
* `[dependency-groups] dev` edits in [pyproject.toml](pyproject.toml): run `uv lock`, then `.venv/bin/python3 scripts/sbom.py --write`. New packages also require an SPDX entry in `_SPDX` (`scripts/sbom.py`) from the wheel's `License-Expression`.
* GitHub Actions in `.github/workflows` must pin a 40- or 64-char commit SHA (moving tags refused) and appear in `_SPDX` matching the LICENSE at that commit.
* `minimum_zig_version` bumps or vendored arm64 libfuse3 `.deb` refreshes (also regenerating `.deps/fuse3-arm64/SHA256SUMS`) require `--write`. Bump both `ZIG_TARBALL_SHA256` (`zig-x86_64-linux`) and `ZIG_AARCH64_TARBALL_SHA256` (`zig-aarch64-linux`) in `scripts/lib.sh` (64 lowercase hex chars required) with `minimum_zig_version`.
* Vendored static libfuse3 source under `.deps/libfuse3-<version>/` is required; any file unlisted in its `SHA256SUMS` fails generation.

## Cutting a release

`.version` in [build.zig.zon](build.zig.zon) is the single source (`build.zig` -> `build_options` -> `modelfs version`; `"embedded version parses as semver"` unit test rejects malformed values). `README.md`, `SECURITY.md`, `docs/threat-model.md`, CHANGELOG headings/footer links, and the `v<version>` tag must match it (`scripts/check.sh` enforces this).

SemVer for `0.y.z`: breaking change (CLI, peer HTTP, on-disk sidecar, or operator-relied default) or compatible feature -> minor (`0.1.0` -> `0.2.0`); bugfix -> patch; never ship a breaking change in a patch tag.

Release steps (keep in sync):

1. Bump `.version` in [build.zig.zon](build.zig.zon).
2. Regroup [CHANGELOG.md](CHANGELOG.md): move covered `###` sections from `## [Unreleased]` under `## [x.y.z] - YYYY-MM-DD`, leaving `[Unreleased]` empty at top; update the `[Unreleased]` compare link to `v<x.y.z>` and add a `[x.y.z]` tag link.
3. Update current-tag sentences in [README.md](README.md), [SECURITY.md](SECURITY.md), and [docs/threat-model.md](docs/threat-model.md) to `v<version>`.
4. Tag `v<version>` matching `.version` (`v0.1.0` for `"0.1.0"`).
5. Verify the built binary reports the declared version before announcing:

   ```bash
   zig build -Doptimize=fast && ./zig-out/bin/modelfs version
   ```

**Reproducibility:** non-Debug builds strip debug info containing absolute paths, and `require_zig` (`scripts/lib.sh`, via `pin_source_date_epoch`) pins `SOURCE_DATE_EPOCH` (default `1704067200`, overridable, malformed refused — whole-number validated, since Zig 0.17 ignores a malformed value and falls back to wall clock) for every script-driven `zig build` and shipped recipes (`scripts/build_static.sh`, `scripts/cross_aarch64.sh`, also via `require_epoch`/`pin_source_date_epoch` in `scripts/lib.sh`) so Zig 0.17's embedded build timestamp stays fixed — set it explicitly for byte-identical rebuilds of bare `zig build`. `require_zig` also pins Zig caches under the tree (`ZIG_LOCAL_CACHE_DIR`/`ZIG_GLOBAL_CACHE_DIR`), never `~/.cache/zig`. The in-VM build (`scripts/run_vm_cluster_e2e.sh`) and release publish job (`.github/workflows/release.yml`) pin the same epoch. Enforced by CI's `reproducibility` job and locally via:

```bash
./scripts/repro_check.sh    # builds twice (path/TZ/locale varied), diffs the bytes
```

Covers all four shipped recipes: host glibc, both musl static targets, and `aarch64-linux-gnu` spark (`cross_aarch64_flags` in `scripts/lib.sh` keeps it locked to `scripts/cross_aarch64.sh`). Manual single-recipe check: build twice from two paths and compare `sha256sum zig-out/bin/modelfs`.

**Publishing:** pushing `v<version>` triggers `.github/workflows/release.yml`, which asserts tag parity with `build.zig.zon` (`scripts/check_release_tag.sh`), extracts CHANGELOG notes (`scripts/release_notes.sh`, exits 1 if missing/empty), builds `x86_64-linux-musl` and `aarch64-linux-musl` static binaries (`scripts/build_static.sh`: vendored libfuse3, no interpreter, no shared libs) plus `aarch64-linux-gnu` (`scripts/cross_aarch64.sh`), and uses `scripts/package_release.sh` to assemble those binaries, reproducible `modelfs-licenses.tar.gz` (project + both vendored libfuse licenses/provenance; normalized entry order, mtimes, ownership), and `SHA256SUMS` covering all four assets on the GitHub release. The workflow runs on tag creation (re-tagging buys nothing; mismatched tags fail). The repository remains source of truth for Zig package tarballs (`.paths`) and source builds.
