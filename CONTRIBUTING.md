# Contributing

Everything here is the runnable path from a fresh clone. CI
([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs the same gate,
plus the architecture and release checks listed below.

## Setup, once per clone

Every version below is pinned in a file CI also reads, so a bump updates
both at once:

| Tool | Floor | Pinned in |
|---|---|---|
| Zig | exactly 0.17.1 | `minimum_zig_version` in [build.zig.zon](build.zig.zon) (setup-zig reads it; the build rejects other versions) |
| Python | exactly 3.12.16 | [.python-version](.python-version) (setup-uv reads it; check.sh pins the venv to this patch) |
| uv | 0.12.13 or newer | `[tool.uv] required-version` in [pyproject.toml](pyproject.toml); CI installs 0.12.13 itself through setup-uv's `version` input |
| ruff, mypy | exact | `[dependency-groups] dev` in [pyproject.toml](pyproject.toml), hash-locked in [uv.lock](uv.lock) |
| shellcheck | 0.10 or newer (the floor the `enable=` names in [.shellcheckrc](.shellcheckrc) imply) | [.shellcheckrc](.shellcheckrc): `check.sh` compares those names against `shellcheck --list-optional` and fails naming the PATH version on one it does not know |

shellcheck has no version pin because it is a distribution package and CI
reads whatever the runner image ships. The name check covers the same gap
from the other side: an older shellcheck that never defined an optional
check ignores the name in `.shellcheckrc` without a warning, so the gate
would otherwise pass having run fewer rules than CI does. In particular
`check-set-e-suppressed` needs ShellCheck 0.10 or newer; older versions
fail the name check here rather than silently running a weaker gate.

Install the unpinned tools from your package manager before the first
gate run (Debian/Ubuntu names shown): `shellcheck`, `coreutils` (for
`timeout`, `sha256sum`, `dd`, `cmp`, `od` — `check.sh` names whichever
one is missing), and `uv` itself (no distro package is assumed: follow
https://docs.astral.sh/uv/getting-started/installation/ and put the
binary on `PATH` before `uv sync --frozen` below).

Also needed from the package manager: libfuse3 headers (`libfuse3-dev` /
`fuse3-devel`). The gate also extracts the vendored arm64
packages on every host: install `dpkg-deb` (the `dpkg` package), or `binutils`
(for `ar`), GNU `tar`, and `zstd`. GNU tar's `--zstd` flag still requires the
`zstd` executable. BusyBox `tar` is not enough: `require_gnu_tar`
(`scripts/lib.sh`) probes the GNU options the extract, release-packaging,
and repro recipes need and names the missing dialect up front.

Zig itself is not packaged here: install exactly `minimum_zig_version` from
[build.zig.zon](build.zig.zon) (0.17.1) from https://ziglang.org/download/ and
put it on `PATH`; `require_zig` in [scripts/lib.sh](scripts/lib.sh) rejects any
other version by name. Verify the tarball for your host against
`ZIG_TARBALL_SHA256` (x86_64) or `ZIG_AARCH64_TARBALL_SHA256` (aarch64)
in `scripts/lib.sh` before extracting it — a version names a download, not
the bytes behind it; `run_vm_cluster_e2e.sh` checks the same x86_64 digest.
Then:

```bash
uv sync --frozen
```

`uv sync` installs into this clone's `.venv` even when another virtual
environment is active: it warns and ignores `VIRTUAL_ENV`.

If uv cannot find an interpreter, run `uv python install 3.12.16` first
(the version `.python-version` names). Use `.venv/bin/python3` — not a
bare `python3` — for every manual `scripts/*.py` command below
(`sbom.py`, the benchmark harness): a system python3.11 dies on the
3.12-only `tomllib` import and a newer one silently runs a different
interpreter than the gate pins.
`scripts/check.sh` puts `.venv/bin` on PATH itself, so you never activate it,
but it refuses anything other than that lock's `python3`, `ruff`, and `mypy`:
a bare `uv venv` or the OS copies disagree with CI and fail either here or
only after push.

If `zig build` stops with "libfuse3 headers not found", install the package it
names, or point `-Dfuse-include=<dir>` at a non-default location. On
Debian/Ubuntu `./scripts/install_libfuse3_dev.sh` runs that apt install exactly
as CI does (needs passwordless `sudo -n`).

The end-to-end suites want more: `/dev/fuse` and `fusermount3` (`fuse3` /
`fuse`) for the FUSE ones, and libvirt + KVM + sudo for the 4-VM suite, which
boots an NFS server and three clients to exercise a real origin and real
network piece exchange.

`./scripts/check.sh --help` lists every contributor command and `zig build --help`
the `check`/`ci`/`fmt`/`test` steps; each script answers `--help` instead of
starting work.

## The one command that matters

```bash
./scripts/check.sh
```

Formatting, CHANGELOG headings and tag links versus `build.zig.zon`, unit tests, the
restore-drill stub suite, vendored libfuse3 digest and extract checks,
contributor-script `--help` handlers, shellcheck (every `scripts/**/*.sh`
plus the `run:` steps the workflows and composite actions execute), the
harness policy checks
(lib.sh sourcing, `mktemp` scratch scope, NAS unit and drop-in
`Environment=`/`ExecStart`, `MF_` knob documentation), `ruff check`,
`ruff format --check`, mypy, and the CycloneDX inventory: exactly what
the `check` CI job runs. CI also runs the native aarch64 gate, the aarch64
cross-compile, both static musl smoke builds, and the reproducibility rebuild.
Run the host gate, cross-compile, and reproducibility rebuild as one local step:

```bash
./scripts/ci.sh
```

## Edit-test loop

```bash
zig build test --summary all           # full unit suite
zig build test -Dtest-filter=relOk     # only tests whose names contain this substring
zig build test --watch                 # rebuild and re-run on change
zig build fmt                          # apply zig fmt (check.sh only --checks)
.venv/bin/ruff format                  # apply pinned ruff format (check.sh only --checks)
```

Unit tests live next to the code they cover in `src/*.zig`. A new module's
tests only run once that file is imported from [src/root.zig](src/root.zig).
The filter matches test *names*, not file names: Zig collects tests from the
whole import graph, so a filter only catches tests whose names contain it
(`-Dtest-filter=relOk` catches the `relOk` tests; a module name alone would
miss most of that module's tests). `zig build test` also links the shipped
`modelfs` ELF and fails unless it is
a PIE with full RELRO, BIND_NOW, a non-executable stack, and no
DT_RPATH/DT_RUNPATH. `--watch` exits non-zero on the first failure.

## End-to-end suites

Not in the gate. The FUSE suites need hardware CI does not have, and fault-tolerance
checks need a live peer; the CLI/protocol suite needs neither. Every one
answers `--help` without starting work.

```bash
./scripts/run_e2e_tests.sh             # CLI and peer protocol; no FUSE mount needed
./scripts/run_cluster_e2e_9nodes.sh    # mounts 9 FUSE filesystems: needs /dev/fuse and fusermount3 (fuse3 / fuse)
./scripts/test_hot_reload.sh           # `modelfs update` on a live mount: same FUSE requirement
./scripts/run_vm_cluster_e2e.sh        # 4 VMs (NFS server + 3 clients) on libvirt/KVM: needs sudo, /dev/kvm, cloud-image-utils
./scripts/test_fault_tolerance.sh      # peer loss and lease expiry; some checks skip loudly without a live peer
```

## Build and release checks

`./scripts/ci.sh` runs the `static-linux` job's test, ELF, and smoke checks
for this host's architecture, and skips it on any other machine. To run that
job's checks by hand on an x86_64 Linux host:

```bash
source ./scripts/lib.sh && static_test_flags x86_64-linux-musl && zig build test "${STATIC_TEST_FLAGS[@]}"
./scripts/build_static.sh x86_64-linux-musl --prefix .scratch/static
.scratch/static/modelfs-x86_64-linux-musl version
```

On an aarch64 Linux host, use `aarch64-linux-musl` in all three commands.
The tests execute the target binary, so use the host's architecture;
`build_static.sh` alone can cross-compile but does not run the unit tests.
The last command is the one the CI job adds: the ELF checks read program and
dynamic headers, so a binary that links and then cannot start passes them.
Each `static-linux` leg runs on a runner of its own target's architecture,
which is what lets the job execute what it built.
The separate prefix preserves the native development binary in `zig-out/`.
These builds compile the vendored libfuse3 and do not need distro headers.

Other build checks:

```bash
./scripts/cross_aarch64.sh             # aarch64 ReleaseFast against the vendored libfuse3
./scripts/repro_check.sh               # two ReleaseFast builds from different paths, byte-compared
./scripts/package_release.sh --dist D # flatten, bundle licenses, checksum the release assets
./scripts/install_libfuse3_dev.sh      # the apt install CI does (needs passwordless sudo -n)
.venv/bin/python3 scripts/run_benchmarks_and_plots.py  # live benchmarks into .scratch/benchmarks/
```

The benchmark script measures the machine it runs on and writes to gitignored
`.scratch/benchmarks/`; `--update-docs` is what regenerates
[docs/benchmarks.md](docs/benchmarks.md) and its figures, and should only be run
on representative hardware.

## NAS backup and restore scripts

These run on the NAS or the replica host, not in a clone. [docs/recovery.md](docs/recovery.md)
is the runbook they belong to.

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

The only blocking requirement is green CI: `./scripts/check.sh`, the
native `check-aarch64` gate, the `cross-aarch64` compile job, the two
`static-linux` musl builds (test recipe above), and the `reproducibility` job.
`./scripts/ci.sh` runs the gate, the cross-compile, and the reproducibility
rebuild locally. Run the static checks separately as shown above; the native
aarch64 gate requires an aarch64 host. There is no sign-off gate.

**Behavior changes belong in [CHANGELOG.md](CHANGELOG.md)**, as a dated `###`
section under `[Unreleased]`. Adding one is not itself gated, but the file's
shape is: `## [Unreleased]` first, then dated semver versions in strictly
descending order with one matching `build.zig.zon`, each with a `[name]:`
footer link, and `v<version>` named in README.md, SECURITY.md, and
docs/threat-model.md. `##` is reserved for those two forms, so history that
shipped in a version nests as `###` under it: a sibling `## [Name] - date`
reads as a release.

**Dependency changes carry inventory work.** [sbom.cdx.json](sbom.cdx.json) is
the CycloneDX record and `.venv/bin/python3 scripts/sbom.py --check` holds the tree to it:

* A `[dependency-groups] dev` edit in [pyproject.toml](pyproject.toml) must be
  reflected in [uv.lock](uv.lock) (`uv lock`) and in the SBOM
  (`.venv/bin/python3 scripts/sbom.py --write`). A new package also needs its SPDX id
  in `_SPDX` in `scripts/sbom.py`, taken from the wheel's
  `License-Expression`.
* GitHub Actions in `.github/workflows` must be pinned to a 40- or 64-character
  commit SHA and listed in `_SPDX` with the LICENSE at that commit. The
  inventory records the digest as a hash and refuses a moving tag.
* Zig's `minimum_zig_version` and a refresh of the vendored arm64 libfuse3
  `.deb`s (which also regenerates `.deps/fuse3-arm64/SHA256SUMS`) go through
  the same `--write`. The version names a download, so
  `ZIG_TARBALL_SHA256` and `ZIG_AARCH64_TARBALL_SHA256` in `scripts/lib.sh`
  record the sha256 of the `zig-x86_64-linux` and `zig-aarch64-linux`
  tarballs for that version and are the `zig` component's hashes; bump both
  with `minimum_zig_version`. The inventory refuses a constant that is not
  64 lowercase hex characters.
* The vendored static libfuse3 source under `.deps/libfuse3-<version>/` is a
  required component: the release binaries compile it in, so its
  `SHA256SUMS` digests are in the record and a file the sums do not list
  fails generation.

## Cutting a release

`.version` in [build.zig.zon](build.zig.zon) is the single source the binary
prints: `build.zig` extracts it into `build_options`, `modelfs version`
prints it, and the "embedded version parses as semver" unit test rejects a
malformed value. README.md, SECURITY.md, docs/threat-model.md, CHANGELOG
headings, and the `v<version>` tag must name that same value;
`scripts/check.sh` pins the headings, the compare/tag footer links, and
that those three docs mention `v<version>`.

Choose the next version with SemVer against the last tag. This tree is still
`0.y.z`: a change that breaks the CLI, peer HTTP, on-disk sidecar, or a
default operators already rely on is a minor bump (`0.1.0` → `0.2.0`); a
compatible feature is also a minor; a bugfix is a patch. Do not ship a
break in a patch tag.

A release is these steps, kept in sync:

1. Bump `.version` in [build.zig.zon](build.zig.zon).
2. Regroup [CHANGELOG.md](CHANGELOG.md): every entry under `[Unreleased]` is
   unreleased work (dated `###` sections sit there so they are not read as
   versions); move the sections this release covers under a heading named
   after the new version and today's date, leaving `[Unreleased]` empty at
   the top of the file. Point the `[Unreleased]` compare link at the new
   tag and add a `[x.y.z]` tag link beside it.
3. Update the current-tag sentences in [README.md](README.md),
   [SECURITY.md](SECURITY.md), and [docs/threat-model.md](docs/threat-model.md)
   so they name the new `v<version>`.
4. Tag `v<version>`, exactly matching the manifest (`v0.1.0` for
   `.version = "0.1.0"`), so a checkout can be matched to a version.
5. Confirm the built binary answers with the declared version before
   announcing:

   ```bash
   zig build -Doptimize=fast && ./zig-out/bin/modelfs version
   ```

Release artifacts are reproducible: non-Debug builds are stripped of the debug
info that records absolute build paths, so building the same tree from a
different directory, host, locale, or timezone produces identical bytes. CI
enforces this on every PR with the `reproducibility` job; verify a release
candidate locally the same way CI does:

```bash
./scripts/repro_check.sh    # builds twice (path/TZ/locale varied), diffs the bytes
```

That covers all four recipes a release ships: the host glibc build, both musl
static targets, and the `aarch64-linux-gnu` spark binary, whose flags come from
`cross_aarch64_flags` in `scripts/lib.sh` so the proof cannot drift onto a
near-miss of what `scripts/cross_aarch64.sh` builds. To check one recipe by
hand, build it twice from two different paths and compare
`sha256sum zig-out/bin/modelfs` output.

Publishing is the tag itself: pushing `v<version>` runs the `release`
workflow (`.github/workflows/release.yml`), which builds the static
single-file binaries for `x86_64-linux-musl` and `aarch64-linux-musl`
(`scripts/build_static.sh`: vendored libfuse3 compiled in, no interpreter,
no shared libraries), refuses a tag that does not name `build.zig.zon`'s
version (`scripts/check_release_tag.sh`), takes the published release notes from the
CHANGELOG.md section that tag names (`scripts/release_notes.sh`, which exits 1 when
that section is missing or empty), and attaches the two musl static binaries, the
`aarch64-linux-gnu` spark build (from `scripts/cross_aarch64.sh`), and
`modelfs-licenses.tar.gz` containing the project license and both vendored
libfuse variants' license texts and provenance. The asset arrangement, the
license bundle, and the digest list are produced by
`scripts/package_release.sh`, which normalizes the tar's entry order, mtimes,
and ownership so the archive is byte-identical across runs. `SHA256SUMS`
covers all four assets on the GitHub release named after the tag. Re-tagging buys nothing: the workflow fires on
tag creation, and a mismatched tag fails the build. The repository itself
stays the source of truth for package consumers (the Zig package tarball is
whatever `.paths` lists) and for anyone building from the tagged commit.
