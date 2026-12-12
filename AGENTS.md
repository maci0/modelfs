# modelfs

Single Linux-only Zig binary: FUSE mount at `/models` backed by a local NVMe piece cache, peer-to-peer HTTP piece transfers with one shared PSK, and an NFS origin as write authority. A change is complete when `./scripts/check.sh` passes with: a test beside the code for every `src/` behavior change, a `###` entry under `## [Unreleased]` in `CHANGELOG.md` for behavior changes, and matching updates to `docs/architecture.md` when shipped behavior moves.

## Layout

| Path | Contents |
|---|---|
| `src/*.zig` | Daemon and tests beside code. New files need an import in `src/root.zig` to run under `zig build test` (`c.zig` is a build module, not imported there). `-Dtest-filter=` matches test names, not files. `zig build test` runs only the test binaries `build.zig` builds (currently the single `modelfs-test` from `src/root.zig`); `src/` test blocks in other binaries need explicit wiring there. |
| `src/c.h`, `src/c.zig` | Sole C-header door (libfuse3 + libc). `build.zig` translates `src/c.h`, or `src/c_musl.h` for musl (standalone entry point; pulls in `src/c.h` via `#include "c.h"` after its `timespec` shim). Edit maintained headers or `build.zig`, never generated bindings; `src/c.zig` is a maintained re-export. Import via `c.zig`, never `@cImport`. |
| `scripts/` | Gates and harnesses. `lib.sh` defines `ROOT_DIR`/`SCRATCH_DIR`/`SCRIPTS_DIR`; source it before reading them, or list non-readers in `check.sh`'s `no_lib_sh`. Keep `SCRIPTS_DIR` spelling unchanged. Python in `scripts/*.py` does not source `lib.sh` and must not read `MF_*` knobs (shell-only scan; `MF_APT_SNAPSHOT_DATE` example in `sbom.py` comments only). |
| `docs/` | Indexed by `docs/README.md`. `architecture.md` documents shipped behavior; `review-guides/` holds per-subject review prompts, each with an applicability gate. |
| `.github/` | Workflows, composite actions in `.github/actions/`, and `dependabot.yml` (action pins and `uv` ruff/ty bumps). `scripts/sbom.py` reads SHA pins from both directories: unpinned `uses:` fails generation; bumped pins fail `--check` until regenerated via `scripts/sbom.py --write`. Never hand-edit `sbom.cdx.json`. |
| `.deps/fuse3-arm64/` | Vendored arm64 libfuse3 `.deb`s, `SHA256SUMS`, `NOTICE`, `copyright`. Digests verified by `build.zig`, `scripts/extract_fuse3_arm64.sh`, and `check.sh`; extracts to `.scratch/fuse3-arm64/`. Pinned input: never patch here (fix in `build.zig`, `src/c.h`, or bump version). |
| `.deps/libfuse3-3.16.2/` | Vendored libfuse3 3.16.2 source for static musl releases (`-Dfuse-static`, `scripts/build_static.sh`, `.github/workflows/release.yml`). `build.zig` and `check.sh` verify `SHA256SUMS` (including complete file coverage). Pinned input: never patch here. |

## Gates

`./scripts/check.sh` is the blocking gate. **Never loosen a gate to pass it.** If prerequisites (e.g., `.venv/bin`) or session restrictions block running it, stop and report the blocker; never claim a pass or bypass restrictions.

It checks:
- contributor-script `--help` handlers (`test_scripts_help.sh`), before any suite
- `zig fmt --check`, and `zig build test` (default, then `-Doptimize=safe -Dsanitize-c=full`; `-Dsanitize-c` applies to tests only — `exe_mod.sanitize_c = .off` in `build.zig`)
- every `src/*.zig` except `root.zig` and `c.zig` imported from `src/root.zig`
- `CHANGELOG.md` `##` headings (`[Unreleased]` first, dated semver matching `build.zig.zon`, `[name]:` footer links, dated notes nest as `###`) and current-tag sentences in `README.md`, `SECURITY.md`, and `docs/threat-model.md`
- `shellcheck` (no flags on `scripts/**/*.sh`; `--external-sources --source-path="${ROOT_DIR}" -s bash` only for extracted CI `run:` steps extracted by `scripts/ci_run_steps.awk` from `.github/workflows/` and `.github/actions/` (SC2154 stays on via `TAG`/`GITHUB_OUTPUT`/`GITHUB_ENV` guards); `.shellcheckrc` optional names verified against `shellcheck --list-optional`)
- vendored libfuse3 digests (both dirs; complete file coverage only for `.deps/libfuse3-3.16.2/`), `libfuse3-dev` pin parity against the vendored `.deb` and pinned apt snapshot, and arm64 extract (`test_extract_fuse3_arm64.sh`)
- `test_dr_restore_drill.sh`, `test_package_release.sh` (rerunnable release packaging), `test_static_recipe.sh`, and `test_nas_unit_policy.sh` (flags invalid unit and drop-in)
- changelog/tag parity (headings `>=` `build.zig.zon` `.version` need matching `v*` tags unless the section records ``No `vX.Y.Z` tag``; skipped in tagless checkouts), `pyproject.toml` `ty`/`ruff` versions vs `.python-version`/`uv.lock`, and trap-EXIT gate timing (`GATE_STEPS_OK`)
- harness policy: every `mktemp` names `SCRATCH_DIR` except the two exemptions below (`dest_path` in `install_nas_backup.sh`, `/var/lib/libvirt/images` in `run_vm_cluster_e2e.sh`); every Python `tempfile` sets `dir=`; every `scripts/**/*.sh` reading `ROOT_DIR`/`SCRATCH_DIR`/`SCRIPTS_DIR` sources `lib.sh` and non-readers are in `no_lib_sh`; `scripts/nas/*.service` and `scripts/nas/drop-ins/*/*.conf` export no `MODELFS_` knob, no secret on `ExecStart`, and no `/tmp` path; every `MF_` knob read under `scripts/` is in `lib.sh`'s `# Environment namespaces` block; `.env.example` matches `main.zig`'s `env_knobs` in both directions
- every guide under `docs/review-guides/` names its applicability gate
- `ruff check`, `ruff format --check`, `ty`, `scripts/sbom.py --self-test`, and `scripts/sbom.py --check`

Python tools must come from `.venv/bin` matching `.python-version`, with `ruff` and `ty` pinned per `uv.lock` (`uv sync --frozen`). CI adds aarch64 glibc cross-compile, native aarch64 gate, static musl smoke build (`scripts/build_static.sh`), and reproducibility rebuild; `./scripts/ci.sh` runs the local x86_64 equivalents (native aarch64 runs only on GitHub).

Suites outside the gate (`run_e2e_tests.sh` and `repro_check.sh` need no extra hardware):

| Script | Needs | Covers |
|---|---|---|
| `run_cluster_e2e_9nodes.sh` | `/dev/fuse`, `fusermount3` | 9 mounts exchanging pieces |
| `test_hot_reload.sh` | same | `modelfs update`: open fd across two image swaps, pid, peer port, bytes, clean unmount |
| `run_vm_cluster_e2e.sh` | libvirt/KVM, x86_64 host | 4-VM real-NFS cluster |
| `run_e2e_tests.sh` | nothing | CLI and protocol without FUSE |
| `test_fault_tolerance.sh` | live peer | peer loss and lease expiry; skips loudly without one |
| `dr_restore_drill.sh` | NAS | monthly restore drill (`test_dr_restore_drill.sh` stubs `zfs`; runs in `check.sh`) |
| `dr_pool_restore.sh`, `dr_point_restore.sh` | NAS | recovery procedures C and B (dry-run without `--execute`) |
| `check_drill_log.sh`, `check_offsite.sh` | drill log, mounted offsite copy | alarms when missing or stale |
| `repro_check.sh` | nothing | every shipped recipe: two ReleaseFast builds, byte-identical or fail |
| `cross_aarch64.sh` | vendored `.deb` | aarch64 ReleaseFast (`ci.sh` passes `--prefix .scratch/cross-aarch64`) |

## Constraints

- **No secret reaches argv** (`/proc/<pid>/cmdline` is world-readable). PSK comes from `--psk FILE` (default `/etc/modelfs.psk`), `MODELFS_PSK` (file path only), or `MODELFS_PSK_VALUE` (sole inline secret carrier, refused alongside either file source on `mount`/`config` — `mountScope` in `src/main.zig`; non-mount commands ignore it). HF token: `HF_TOKEN`, else `$HF_HOME/token`, else absolute `$XDG_CACHE_HOME/huggingface/token`, else `$HOME/.cache/huggingface/token` (`loadToken` in `src/hf.zig`). GitHub token: `GITHUB_TOKEN` env only (`token_env` in `src/update.zig`). Handover passes knobs and PSK on a sealed memfd (`src/handover.zig`); `execArgvZ` writes only the memfd fd number and mountpoint.
- **External network calls only from `src/hf.zig` and `src/update.zig`** (shared `fetchWithTimeout` in `src/httpfetch.zig` carries no URL and is called only by those two), invoked solely by `cmdPull`/`cmdUpdate` in `src/main.zig` (CLI only, never the mount). Leaf `httpfetch.zig` carries no URL; hf pull runs under `cmdPull` via `modelfs pull`, which constructs the `std.http.Client` for `hf.pull`; `update.fetchUrl` constructs its own.
- **Run artifacts go to `.scratch/`, never `/tmp`** (tmpfs charges piece caches to RAM). Shell `mktemp` uses `SCRATCH_DIR` from `scripts/lib.sh` (`check.sh` exempts only lines naming `dest_path` in `install_nas_backup.sh` for same-fs atomic rename, and `/var/lib/libvirt/images` in `run_vm_cluster_e2e.sh`). Python under `scripts/` sets `dir=` to `.scratch/`. `dr_restore_drill.sh` resolves scratch as `MF_DRILL_SCRATCH`, else sibling `lib.sh`'s `.scratch/`, else `/var/tmp/modelfs-drill` on the NAS.
- **Harness knobs use `MF_`, never `MODELFS_`.** The daemon refuses unknown `MODELFS_*` names.
- **Every external path is untrusted.** Request heads, lease JSON, and encoded paths have fuzzed parsers. FUSE handlers use `resolveRel`; create, mkdir, and chmod filter modes through `clientCreateMode` (`src/fuse_fs.zig`, drops setuid/setgid/sticky). Peer and CLI model paths require `proto.relOk` (`src/proto.zig`) true and `proto.relIsCluster` false before origin/cache access; peer `/have` and `/data` pass `decodePath` (`src/peer.zig`) first.
- **No hot-path allocation beyond reusable buffers** on FUSE read/hydrate (`src/fuse_fs.zig`) or peer `handleConn` (`src/peer.zig`). Hydration (`hydrateRange` in `src/peer.zig`, `Store.claimHydrateBuf` in `src/store.zig`) and peer parsing use stack buffers, one reusable piece buffer (`RangeScratch`/`Store.claimHydrateBuf`, claimed once per response), or a claimed read slot (`claimReadBuf` in `src/fuse_fs.zig`, lazy heap slot allocation, heap fallback on slot overflow or oversized `want`). FUSE `ensureRange` mark snapshot uses stack `marked_buf[256]bool`, heap past 256 pieces. Request parsing never allocates; allocating functions elsewhere take explicit `gpa`.
- **`zig fmt` owns formatting; `minimum_zig_version` owns the toolchain.** `require_zig` (`scripts/lib.sh`) and `build.zig` enforce exact match against `minimum_zig_version` in `build.zig.zon`; `require_zig` also pins `SOURCE_DATE_EPOCH` via `pin_source_date_epoch` (default `1704067200`, malformed refused) and tree-local Zig caches.
- **Docs point at symbols, not line numbers.** Name the function and file.
- **Docs and comments maximize information density.** Minimize wording while preserving exact meaning, technical precision, and intent; eliminate redundancy, filler, and verbose phrasing; consolidate overlapping rules without changing scope or precedence; preserve all constraints, invariants, prohibitions, exceptions, paths, commands, symbols, references, statuses, decisions, and machine-readable directives verbatim; never alter functional code or weaken requirements. Re-evaluate any touched documentation against these rules.
- **Pin dependency artifacts, not just versions.** `ZIG_TARBALL_SHA256` in `scripts/lib.sh` pins the Zig tarball digest for `minimum_zig_version`, `scripts/sbom.py` emits it, and `run_vm_cluster_e2e.sh` verifies downloads with it.
- **One rule file.** `CLAUDE.md` stays a symlink to `AGENTS.md`; edit here, never replace the symlink.

## Python type checking

Use pinned `.venv/bin/ty` from repo root: `uv sync --frozen` first, then `.venv/bin/ty check`. Never `uvx ty` unpinned.
