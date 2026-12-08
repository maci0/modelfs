# modelfs

Single Zig binary: a FUSE mount at `/models` backed by a local NVMe piece
cache, peer-to-peer piece transfers over plaintext HTTP with one shared PSK,
and an NFS origin as the write authority. Linux only. A correct change
respects this tree's layout, gates, and constraints, and is finished when
`./scripts/check.sh` passes with the change in it: a test beside the code
for every `src/` behavior added or changed, a `###` entry under
`## [Unreleased]` in `CHANGELOG.md` for a behavior change, and the same
edit to `docs/architecture.md` when shipped behavior moves.

## Layout

| Path | Contents |
|---|---|
| `src/*.zig` | The daemon. Tests live beside the code they cover; a new file is invisible to `zig build test` until `root.zig` imports it (`c.zig` is wired as a build module, not imported there). `-Dtest-filter=` matches test names, not files |
| `src/c.h`, `src/c.zig` | Sole C-header door (libfuse3 + libc types). `build.zig` translates `src/c.h` once, or `src/c_musl.h` for musl (which includes `src/c.h` after its guard define). Change the maintained headers or `build.zig`, never the generated bindings; `src/c.zig` is a maintained re-export. Import via `c.zig` / `sys.zig`, never `@cImport` |
| `scripts/` | Gates and harnesses. `lib.sh` defines `ROOT_DIR`/`SCRATCH_DIR`/`SCRIPTS_DIR`; shell scripts source it before using those variables; a script reading none of the three is exempt only when `check.sh` names it in `no_lib_sh`. `SCRIPTS_DIR` is the on-disk name; leave the spelling alone: every suite that sources `lib.sh` reads it |
| `docs/` | `README.md` indexes them. `architecture.md` is shipped behavior. `review-guides/` holds the per-subject review prompts, each with its own applicability gate |
| `.github/` | Workflows plus the composite action in `.github/actions/` (the gate toolchain both check jobs share) and `dependabot.yml`, which proposes action-pin bumps and, via the `uv` ecosystem, ruff/ty bumps in PRs. `scripts/sbom.py` reads the SHA pins out of both directories: an unpinned `uses:` fails generation, a bumped pin fails `--check` until the generated `sbom.cdx.json` (repo root) is regenerated with `scripts/sbom.py --write`; never hand-edit `sbom.cdx.json` |
| `.deps/fuse3-arm64/` | Vendored arm64 libfuse3 `.deb` files, `SHA256SUMS`, NOTICE, and copyright. `build.zig`, `scripts/extract_fuse3_arm64.sh`, and `check.sh` verify the digests; extract writes under `.scratch/fuse3-arm64/`. Pinned input, not a place to patch: a fix goes in `build.zig`, `src/c.h`, or a version bump, and an edit here fails the digest checks |
| `.deps/libfuse3-3.16.2/` | Vendored libfuse3 3.16.2 source for the static single-file release builds (`-Dfuse-static` compiles it in; `scripts/build_static.sh` drives it, `.github/workflows/release.yml` publishes the artifacts). `build.zig` and `check.sh` verify its `SHA256SUMS` too, including that the sums list every file present. Pinned input, not a place to patch: same rule as `.deps/fuse3-arm64/` |

## Gates

`./scripts/check.sh` is the blocking gate. **Never loosen a gate to pass it.**
If prerequisites such as `.venv/bin` are unavailable, or session restrictions
prevent running the gate, stop verification and state the blocker; do not claim
it passed or bypass those restrictions to install tools or run commands.
It runs:

- contributor-script `--help` handlers (`test_scripts_help.sh`), before any suite
- `zig fmt --check`, and `zig build test` (ordinary, then again with `-Doptimize=safe -Dsanitize-c=full`)
- every `src/*.zig` other than `root.zig` and `c.zig` imported from `src/root.zig`
- CHANGELOG `##` headings: `[Unreleased]` first, dated semver matching
  `build.zig.zon`, `[name]:` footer links, and current-tag sentences in
  README.md, SECURITY.md, and docs/threat-model.md. Dated notes are `###`
- shellcheck (`.shellcheckrc` on every `scripts/**/*.sh`, whose optional
  check names `check.sh` verifies against `shellcheck --list-optional`, and
  on the `run:` steps `scripts/ci_run_steps.awk` extracts from
  `.github/workflows/` and `.github/actions/`) with no flags
- vendored libfuse3 digest checks (both vendored dirs), libfuse3-dev pin parity against the vendored `.deb` and its pinned apt snapshot, and arm64 extract check
  (`test_extract_fuse3_arm64.sh`)
- `test_dr_restore_drill.sh`
- release packaging rerun (`test_package_release.sh`), because the release job
  is re-runnable
- static test recipe (`test_static_recipe.sh`)
- NAS unit policy suite (`test_nas_unit_policy.sh`), run against a unit and a drop-in that must be flagged
- harness policy checks no linter can see: every `mktemp` line names
  `SCRATCH_DIR` except the two exempt sites named in the `.scratch/`
  constraint below (the NAS staging line naming `dest_path`, and the
  `run_vm_cluster_e2e.sh` call under `/var/lib/libvirt/images`); a Python
  `tempfile` call without `dir=`; a `scripts/**/*.sh` that reads `ROOT_DIR`,
  `SCRATCH_DIR`, or `SCRIPTS_DIR` sources `lib.sh`, and one that reads none of
  the three is on `check.sh`'s `no_lib_sh` exemption list; a
  `scripts/nas/*.service` or a `scripts/nas/drop-ins/*/*.conf` exports
  no `MODELFS_` knob, no secret on `ExecStart`, and no `/tmp` path; and every
  `MF_` knob read under `scripts/` is listed in `lib.sh`'s member block; and
  `.env.example` names exactly the `MODELFS_*` knobs in `main.zig`'s
  `env_knobs` table, in both directions
- one check per review guide under `docs/review-guides/`: each names its own
  applicability gate, so a prompt for another tree skips instead of reviewing
  code it does not own
- `ruff check`, `ruff format --check`, `ty`, `scripts/sbom.py --self-test`,
  and `scripts/sbom.py --check`

The Python tools must come from `.venv/bin` with an interpreter matching
`.python-version`, and `ruff` and `ty` must be the versions
`uv.lock` pins (`uv sync --frozen`); an empty or unpinned venv is not enough.
CI runs that gate plus the aarch64 glibc cross-compile, a native aarch64
runner running the same gate, the static
single-file musl smoke build (`scripts/build_static.sh`), and the reproducibility rebuild;
`./scripts/ci.sh` runs the x86_64 gate, the cross-compile, and the rebuild locally -- the
native aarch64 gate runs only on GitHub's runner.

Suites outside the gate (most need hardware CI lacks; `run_e2e_tests.sh`
and `repro_check.sh` need nothing):

| Script | Needs | Covers |
|---|---|---|
| `run_cluster_e2e_9nodes.sh` | `/dev/fuse`, `fusermount3` | 9 mounts exchanging pieces |
| `test_hot_reload.sh` | same | `modelfs update`: mounts, holds an fd open across two image swaps, then checks the pid, the peer port, the held fd's bytes, and the unmount on exit |
| `run_vm_cluster_e2e.sh` | libvirt/KVM, an x86_64 host | the real-NFS cluster, 4 VMs |
| `run_e2e_tests.sh` | nothing | CLI and protocol only, no FUSE |
| `test_fault_tolerance.sh` | a live peer | peer loss and lease expiry; skips loudly without one |
| `dr_restore_drill.sh` | the NAS | the monthly restore drill. `test_dr_restore_drill.sh` is the CI stand-in against a stub `zfs` |
| `dr_pool_restore.sh`, `dr_point_restore.sh` | the NAS | recovery procedures C and B: replay a pool-loss copy, copy named paths back from a known-good snapshot. Both print the plan and write nothing without `--execute` |
| `check_drill_log.sh`, `check_offsite.sh` | a drill log, a mounted offsite copy | alarm when the monthly drill log or the site-loss copy is missing or stale |
| `repro_check.sh` | nothing | every shipped build recipe, two ReleaseFast builds, byte-identical or fail |
| `cross_aarch64.sh` | nothing beyond the vendored `.deb` | aarch64 ReleaseFast; `ci.sh` gives it a `--prefix` under `.scratch/cross-aarch64` so a native `zig-out/` survives |

## Constraints

- **No secret reaches argv.** The PSK comes from `--psk FILE` (default
  `/etc/modelfs.psk`), from the file path in `MODELFS_PSK` (a path only, like
  `--psk FILE`, never the secret), or from the
  secret in `MODELFS_PSK_VALUE` (the only inline secret source), which the mount refuses to combine with
  either file source; the Hugging Face token from `HF_TOKEN`, else
  `$HF_HOME/token`, else `$XDG_CACHE_HOME/huggingface/token` (absolute
  only), else `$HOME/.cache/huggingface/token` (`loadToken` in
  `src/hf.zig`); the GitHub token
  from `GITHUB_TOKEN` (`token_env` in `src/update.zig`), environment only,
  never a flag. argv is world-readable through `/proc/<pid>/cmdline`.
  A handover passes both knobs and PSK on a sealed memfd for the same
  reason (`src/handover.zig`); the memfd fd number and mountpoint are
  the only argv `execArgvZ` writes, so neither adds a secret-bearing flag.
- **Only `src/hf.zig` and `src/update.zig` may contact hosts outside the
  cluster (the shared timed fetch `fetchWithTimeout` in `src/httpfetch.zig` carries no URL of
  its own and is called only from those two), and only
  `cmdPull`/`cmdUpdate` in `src/main.zig` may call them.**
  `cmdPull` constructs the `std.http.Client` it hands to `hf.pull`;
  `update.fetchUrl` constructs its own. The daemon
  talks to peers and the origin; `modelfs pull` and `modelfs update` are the two paths that contact
  a host outside the cluster, from the CLI, never from the mount.
- **Run artifacts go to the repo's `.scratch/`**, never `/tmp`: it is tmpfs here,
  and a piece cache written there is charged to RAM. Shell `mktemp` templates
  use `SCRATCH_DIR` from `scripts/lib.sh`; `check.sh`'s mktemp scan skips two
  sites by what the line names, not by script name: the `install_nas_backup.sh`
  call whose template names `dest_path`, because an atomic rename needs the
  same filesystem, and the `run_vm_cluster_e2e.sh` calls under
  `/var/lib/libvirt/images`. Python under `scripts/` that writes temporary
  caches, mounts, origins, and logs sets `dir=` to the repo's `.scratch/`, not
  the system default.
  `dr_restore_drill.sh` resolves its scratch in that order: `MF_DRILL_SCRATCH`
  when set, else the repo `.scratch/` sourced via the sibling `lib.sh`, else
  `/var/tmp/modelfs-drill` for the copy `install_nas_backup.sh` plants on
  the NAS, which has no checkout above it.
- **Harness knobs use `MF_`, never `MODELFS_`.** The daemon refuses unknown
  `MODELFS_*` as typo'd knobs.
- **Every external path is untrusted.** Request heads, lease JSON, and encoded
  paths have fuzzed parsers. FUSE handlers go through `resolveRel`, and create,
  mkdir, and chmod pass their mode through `clientCreateMode`
  (`src/fuse_fs.zig`), which keeps the permission bits and drops setuid,
  setgid, and sticky; peer and CLI model paths require `proto.relOk`
  (`src/proto.zig`) to return true and `proto.relIsCluster` to return false
  before origin or cache access.
  Peer `/have` and `/data` paths first pass `decodePath` in `src/peer.zig`,
  then that same `relOk`/`relIsCluster` pair.
- **No hot-path allocation beyond the reusable hydration buffer, on the
  FUSE read/hydrate path (`src/fuse_fs.zig`) or the peer `handleConn` serve
  path (`src/peer.zig`).** Piece hydration (`hydrateRange` in `src/peer.zig`,
  FUSE hydrate via `Store.claimHydrateBuf` in `src/store.zig`, called
  from `src/fuse_fs.zig`) and peer
  request parsing use stack buffers, one reusable piece-sized buffer
  (`RangeScratch`/`Store.claimHydrateBuf`, claimed once per response, not
  per piece), or a claimed read slot (`claimReadBuf` in `src/fuse_fs.zig`,
  whose overflow past the last slot is its documented heap fallback);
  request parsing must not allocate. Allocating functions elsewhere take an
  explicit `gpa`.
- **`zig fmt` decides formatting, and `minimum_zig_version` decides the
  toolchain.** `zig fmt` itself consults no pin: `require_zig`
  (`scripts/lib.sh`, called from `check.sh` and the build suites) compares
  `zig version` against `minimum_zig_version` in `build.zig.zon`, the single
  source of truth including in CI, and `build.zig` rejects a mismatch too.
- **Docs point at symbols, not line numbers.** Line references rot within a
  commit or two; name the function and the file.
- **A dependency's artifact is pinned, not just its version.**
  `ZIG_TARBALL_SHA256` in `scripts/lib.sh` carries the digest of the Zig
  tarball `minimum_zig_version` names, `scripts/sbom.py` emits it as the
  `zig` component's hash, and `run_vm_cluster_e2e.sh` verifies its download
  with it. A version bump without a digest bump fails the inventory, not
  the suite that happens to notice first.
- **One rule file.** `CLAUDE.md` stays a symlink pointer to this file rather
  than a copy; edit rules here, never by replacing the pointer.

## Python type checking

Use `ty` for local Python type checking. Run `uvx ty check` on the relevant paths from the project root, or `uv run ty check` if the project already pins `ty`.
