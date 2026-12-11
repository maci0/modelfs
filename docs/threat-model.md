# Threat model

| Field | Value |
|---|---|
| Status | Living document; describes `src/` and shipped NAS units/wrappers as of Last reviewed |
| Last reviewed | 2026-12-11 |
| Covers | modelfs daemon (`mount`) and CLI as of `v0.29.0` plus `[Unreleased]` security fixes below, peer HTTP protocol, lease discovery, FUSE surface, handover IPC, Hugging Face pull, GitHub release self-update, and shipped NAS snapshot/replica/drill/offsite plane (`scripts/nas/`, restore and alarm wrappers) |
| Security owner | Unassigned |
| Review cadence | Unassigned; re-verify against `src/` after any protocol, auth, or listener change |

ModelFS is a single-binary FUSE cache for LLM weights with a plaintext peer-to-peer HTTP tier bound to all interfaces and guarded by one static cluster PSK. This document enumerates external attack surfaces, costs, and controls; every claim cites a file and symbol (re-verify when code moves). Fixes belong to sec-review passes. Boundaries B1-B7 cover the daemon and CLI; B8 covers the shipped recovery plane (`scripts/nas/` and restore/alarm wrappers) on the origin host.

**Post-`v0.27.0` controls (shipped in `v0.28.0`).** Recorded below and in the sections that follow, keeping the `v0.27.0` baseline distinct:
- `config` joins `mount` in PSK-source exclusivity: `MODELFS_PSK_VALUE` + `--psk`/`MODELFS_PSK` is refused (`mountScope`, `ConflictingPsk` in `parseArgs`, `src/main.zig`), preventing `config` from printing a resolved `psk_file` beside an inline value.
- Handover state blobs must satisfy the mount-knob subset at decode (`checkKnobs`, `src/handover.zig`): nonzero piece/listen port, `discover.validId` id, dialable dotted-quad advertise/seed with nonzero ports (`error.BadKnob`), failing at memfd read before layout (B4).
- `modelfs update --check` + `--reload` is refused as a usage error (`cmdUpdate`, `src/main.zig`).
- `status` text table gates string keys/values through `proto.displayName` (`printStatusCell`, `src/main.zig`); JSON passthrough is unchanged.
- `modelfs peers` skips leases failing `discover.validId` and drops non-dotted-quad, zero-port, or undialable addresses (`cmdPeers`, `src/main.zig`).
- Shared timed fetch lives in a URL-less leaf (`fetchWithTimeout`, `src/httpfetch.zig`; called only by `src/hf.zig` and `src/update.zig`, opened only by `cmdPull`/`cmdUpdate`, `src/main.zig`); unified HF token lookup (`loadToken`, `src/hf.zig`: `HF_TOKEN` -> `$HF_HOME/token` -> absolute `$XDG_CACHE_HOME/huggingface/token` -> `~/.cache/huggingface/token`); shared hostname buffer (`discover.hostname`/`copyHostnameId`, `src/discover.zig`).
- Widened build/gate verification: `assert_static_elf` (`scripts/lib.sh`) also requires `PT_GNU_RELRO`, eager binding, no `DT_NEEDED`, and `DF_1_PIE` on static releases; gate adds `-Dsanitize-c=full` test leg (`scripts/check.sh`, `build.zig` `sanitize_c`); replayed FUSE create keeps its cache entry (`Store.createReplayApplied`/`Store.warmupCreated`, `src/store.zig`, `src/fuse_fs.zig`); guarded re-stat loops share `Store.raced_attempts_max` (`src/store.zig`); poisoned EWMA prior resets instead of blending forever (`Catalog.updateGoodput`/`Catalog.finishFetch`, `src/discover.zig`).
- `modelfs pins` (`cmdPins` `src/main.zig`, `Store.listPins`/`walkPins` `src/store.zig`): read-only, origin-free, creates no layout, skips planted `.cluster`, symlinks, non-regular, and non-`relOk` entries so DR captures replay operator pins only (entry points, B1). Non-UTF-8 pin/peer/pull/dupes path fields emit as JSON strings via `jsonStringBytes`/`writeJsonParts` (`src/main.zig`) instead of byte arrays (`pins` included after `c93d264` missed it).
- `modelfs update` installs only hardened ELFs: staged bytes must pass `verifyHardenedElf` (`src/elf_check.zig`: PIE, full RELRO/BIND_NOW, RW GNU_STACK, no RPATH/RUNPATH) in `replaceVerifiedPath` (`src/update.zig`) before rename; non-ELF/scripts fail as `error.UnverifiedElf` and are unlinked (B7, R11/R12). A compromised publisher's hardened malicious binary with matching `SHA256SUMS` still installs.
- Pull/update bearer tokens ride hop 1 only: `fetchNoRedirectLeak` in `fetchWithTimeout` (`src/httpfetch.zig`) drives `client.request` directly, sends privileged headers on hop 1, and drops them on every redirect regardless of host (replaces Zig 0.17.1 stdlib `sendHead`, which never emitted `privileged_headers` and kept headers on same-parent-domain redirects; bodied requests keep stdlib path and are unreachable from hf/update today; B6/B7).
- Drill-log alarm requires the full measured record (`scripts/check_drill_log.sh`): UTC stamp, snapshot (`@`), `ok`, `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`; bare stamp+`ok` no longer silences it, though a full-shaped forged line still does (B8, R14). Drill and syncoid units set finite `TimeoutStartSec` (12 h / 24 h, drop-in overridable) instead of `infinity`, pinned by `scripts/test_nas_unit_policy.sh` (B8/D).
- `modelfs pull` verifies LFS `oid` SHA-256 before rename when listing carries 64-hex `lfs.oid` (`listedSha256`/`Entry.sha256`/`fetchOne` `src/hf.zig`; non-LFS keep size check only, B6/T); HTTPS fetches refuse cleartext downgrade (`fetchNoRedirectLeak` `src/httpfetch.zig`: non-`http` -> `http` redirect fails `HttpRedirectLocationInvalid`, B6/B7); cache root tightens to 0700 at layout (`Store.ensureLayout`/`tightenCacheDir` `src/store.zig`, B4); self-update staging opens `O_EXCL|O_NOFOLLOW`, fsyncs, verifies hardened ELF before rename (`replaceVerifiedPath` `src/update.zig`, B7). Span hydration shares one origin fd (`Store.originOpenRead` `src/store.zig`) and failed peer probes suppress re-dials one TTL (`Catalog.probeBackoffActive` `src/discover.zig`).
- **`[Unreleased]` controls (2026-12-11, not in `v0.29.0`).** Lease-learned dials refuse link-local/metadata and non-unicast ranges (`isLeaseDialableHost`/`isLeaseDialableIp` in `src/sys.zig`, enforced in `pushPath` in `src/discover.zig` before any probe/fetch dial with the PSK); operator `--seed`/`--advertise` keep `isDialableHost`. Origin `pread`/`pwrite`/`fsync`/`stat` refuse intermediate symlink components (`originIntermediatesOk` in `src/store.zig`, `ELOOP`; residual TOCTOU on swap needs `openat2(RESOLVE_BENEATH)`). `modelfs pull` rerun verifies listed LFS SHA-256 before skipping (`presentMatchesListed` in `src/hf.zig`; size-only skip when no digest listed, still without re-moding). Silent `fchmod`/`mkdirAll` failures fail closed (`writeFileFull` in `src/sys.zig`; `Store.ensureLayout`/`tightenCacheDir`/`openCacheUnlocked`/`setPin`/`writeFileMakingParent`/`publishManifest` in `src/store.zig`, `Catalog.publish` in `src/discover.zig`, `replaceVerifiedPath` in `src/update.zig`): documented `0600`/`0700` modes are enforced or the write errors, never silently looser. Lease `mbps` priors and EWMA samples clamp to the 1 TB/s ceiling (`clampEwma`/`pushPath` in `src/discover.zig`); overflowed identity stamps pin at bounds (`normalizeStamp` in `src/store.zig`). `modelfs update --reload` timeout leaves `update.req` for daemon consumers, discarding only `update.ack` (`cmdReload` in `src/main.zig`); `modelfs-drill.service` drops `PrivateTmp=` (host `/var/tmp` scratch would be namespaced/deleted; pinned by `scripts/test_nas_unit_policy.sh`). See `### Upgrade from 0.29.0` in `CHANGELOG.md`.

---

## Risk-ranked summary

| # | Risk | Boundary | State |
|---|---|---|---|
| [R1](#r1-plaintext-transport-with-inline-credentials) | Plaintext peer transport: PSK rides every request and weights move in cleartext | network to peer server | **No mitigation** |
| [R2](#r2-peer-served-piece-integrity-mitigated) | Hostile peer serving crafted pieces to poison fleet caches | peer to peer | Mitigated: blake3 verify before admit and serve |
| [R3](#r3-static-shared-psk-no-rotation-or-revocation) | One static cluster PSK: no identity, rotation, or revocation; 32-byte floor (`proto.min_psk_bytes` `src/proto.zig`) blocks guessable secrets but adds no identity/rotation | secrets to code | Operational only |
| [R4](#r4-trivial-peer-service-saturation) | 16 global handler slots held pre-auth: 16 slow sockets stall all peer fills | network to peer server | Partially bounded |
| [R5](#r5-lease-poisoning-enables-psk-capture) | Lease poisoning (or hijacked `--seed HOST`) redirects fetches and captures PSK | node to origin / DNS at mount | Partially mitigated (`[Unreleased]`): lease dials refuse link-local/metadata/non-unicast; unicast lease + DNS capture remains |
| [R6](#r6-authenticated-amplification-and-cache-littering) | Any PSK holder drives arbitrary NFS reads and NVMe writes on any node | peer to peer | Bounded only by cull watermarks |
| [R7](#r7-cache-artifacts-trusted-without-verification) | Cache bitfields trusted at load; tampered sidecar serves hole zeros as data | local user to cache | **Not prevented** |
| [R8](#r8-crash-time-psk-spill-mitigated) | Crash core dump spilling in-memory PSK | secrets to code | Mitigated: `RLIMIT_CORE` zeroed at mount |
| [R9](#r9-rejected-request-anonymity-mitigated) | Rejected peer requests leaving no attributable trace | network to peer server | Mitigated: source-attributed 401/405 logging |
| [R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated) | `modelfs pull` writes weights 0600 on shared origin, matching cache | local uid / NFS export reader to origin | Mitigated for newly pulled files: `stagePartial` fchmods 0600; pre-existing/operator-copied files keep mode, dirs stay 0755 |
| [R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes) | `modelfs update` checks digest against same-release sidecar; no publisher identity | CLI to GitHub Releases | **Not mitigated in updater**: SHA-256 only, no signature/pinned digest; operators can separately verify release workflow's signed SLSA attestation |
| [R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover) | Self-update overwrites on-disk binary and triggers live daemon handover | CLI to local fs / B4 handover | **No mitigation**: write access to binary's directory is sole gate |
| [R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream) | Daily replica pull uses one root SSH key and unverified `zfs send` | replica host to NAS (B8) | Partially mitigated: `BatchMode`, `StrictHostKeyChecking=yes`, `ConnectTimeout`, unit sandbox, monthlies held |
| [R14](#r14-recovery-alarms-trust-local-files-nothing-checks) | Drill log and age alarms are plain local files; writable uid silences backup evidence | local uid to NAS alarm plane (B8) | **Not prevented**; root-owned by convention only |

`#` is a stable ID (append-only, never renumbered) so citations stay valid across passes.

---

## Assets

| Asset | Location | Impact if compromised |
|---|---|---|
| LLM weights | Origin tree (authoritative), per-node piece caches (`data/`) | Exfiltration of licensed/valuable models; silent corruption poisons training/serving. `modelfs pull` creates new weights 0600 (`stagePartial` `src/hf.zig`); pre-existing origin files keep published mode (R10) |
| Cluster PSK | `/etc/modelfs.psk` or `MODELFS_PSK_VALUE`, process memory, every peer request `Authorization` header (`src/main.zig`, `src/peer.zig`) | Full node impersonation: read all weights, serve poisoned pieces |
| Read-path availability | `/models` mount, peer port, NFS origin | Reads block until piece fills; stalled peers degrade cluster to origin throughput |
| Cache integrity | `data/` sparse files, `meta/*.pieces` bitfields, per-piece blake3 digests in memory and origin manifest (`Store.hashes`/`expectedHash` `src/store.zig`) | Punched holes read as zeros. Peer fills verified before admit, serves before streaming, `modelfs verify` rehashes vs manifest; sidecars still trusted at load (R7) |
| Origin write authority | NFS export | Out of modelfs' control: origin writers rewrite weights and leases directly |
| Operational state (`status.json`) | Cache root, 0600 (`writeFileOwnerOnly` `src/sys.zig`) | Daemon uid/root read pid, peer count, cache fill, `origin_down`; no weights or PSK |
| Cluster topology | `<origin>/.cluster/<id>.json` (`.cluster` 0755, leases 0644; `Catalog.publish` `src/discover.zig`, `sys.writeFileNoFollow` `src/sys.zig`) | Node ids, IPv4s, ports readable by any local uid and NFS-admitted host without PSK; aids targeting (R5) and locating plaintext peer port |
| Hugging Face Hub token | `HF_TOKEN`, `$HF_HOME/token`, `$XDG_CACHE_HOME/huggingface/token`, or `~/.cache/huggingface/token`; CLI memory during `modelfs pull` (`src/hf.zig`, `src/main.zig`) | Unauthorized read/write to private/gated repos on huggingface.co |
| Installed binary | `/proc/self/exe`, overwritten in place by `modelfs update` (`update.replaceVerifiedPath` `src/update.zig`) | Controls next daemon start and, via handover, live FUSE session, peer sockets, and PSK (R12) |
| GitHub API token | `GITHUB_TOKEN`, read into `Authorization` by `update.githubBearer` (`src/update.zig`), sent only to `trustedGithubUrl` hosts | Whatever read/write scope the token holds on `api.github.com` (private metadata, releases, publish) (R11) |
| Backup chain credentials & logs | Replica SSH key under `/root/.ssh` (`scripts/nas/syncoid-models.service`), `MF_SYNCOID_SRC`/`MF_DRILL_REPLICA`/`MF_OFFSITE_DATASET` drop-ins (`scripts/backup_config.sh`), `/var/log/modelfs-drill.log`, `/var/log/modelfs-pool-restore.log` (`scripts/dr_restore_drill.sh`, `scripts/dr_pool_restore.sh`) | Key permitted to `zfs send` the origin is root-equivalent on trusting hosts (R13); logs are sole drill/restore evidence so stale/forged entries produce green alarms (R14) |

The daemon holds only the cluster PSK. Only CLI commands read outbound tokens (`modelfs pull` -> HF token; `modelfs update` -> `GITHUB_TOKEN`), never the mount.

---

## Entry points

### Peer HTTP server

Binds `0.0.0.0` (IPv4 `sockaddr_in`) on every unique advertised port, default 18080 (`bindAll`/`bindOne` `src/peer.zig`). `--listen [IP:]PORT` uses only the port (`listenPort` `src/main.zig`); no loopback-only or interface-scoped bind exists. Accepts `GET /ping`, `GET /have?path=`, `GET /data?path=` with `Range` and `Authorization` (`handleConn` `src/peer.zig`); post-auth non-GET returns `405 Allow: GET` (`http_405`).

### FUSE operations on the mountpoint

Ops table `llOps()` (`fuse.fuse_lowlevel_ops`) and path gate `resolveRel` (`src/fuse_fs.zig`). Accepts paths, write buffers, modes, and statfs from local processes reaching the mount. `default_permissions` is always on; `--allow-other` is opt-in (`src/main.zig`). No `symlink`, `mknod`, `link`, or `xattr` handlers (libfuse answers ENOSYS).

### Lease files written by other nodes

`<origin>/.cluster/<id>.json`, read by `Catalog.refresh` and `sweepLeases`, written by `Catalog.publish`, listed by `modelfs peers` via `walkLeases` (`src/discover.zig`); JSON (ids, expiry, address lists) parsed in `src/proto.zig`.

### Origin file tree

`statOrigin` (`src/store.zig`), hydration (`src/peer.zig`): accepts file bytes and sizes on the NFS export.

### CLI subcommands and flags

Dispatch and `parseArgs` (`src/main.zig`): paths, addresses, sizes, watermarks, id, `--log`, and PSK **file path** only (`--psk-value` removed).
- `modelfs schema` (`src/clispec.zig`, `cmdSchema` `src/main.zig`): prints static clispec 0.4 document, reads no config/token/network; rejects unknown command path (`UnknownCommand`).
- Global `-o`/`--output` (`peelOutput` `src/main.zig`: `auto`/`text`/`json`) changes rendering only; paths still pass `relOk`/`relIsCluster`. Non-UTF-8 pin/peer/pull/dupes fields emit via `jsonStringBytes`/`writeJsonParts` (`src/main.zig`, valid UTF-8 verbatim, stray bytes `\u00XX`-escaped strings).
- `modelfs pins` (`cmdPins` `src/main.zig`, `Store.listPins`/`walkPins` `src/store.zig`): read-only, origin-free, no layout creation; sorted `cache/pin/` markers (text one relpath/line, JSON one object/pin); `walkPins` mirrors `walkData` (`O_NOFOLLOW`, lstat, regular files only) and skips `.cluster`, symlinks, and non-`relOk` entries.
- JSON error channel: when `clispec.errors_as_json` is set (`-o json`, or `auto` off-TTY), `diagKind` (`src/main.zig`) writes one `{"error":{"kind","message","hint"}}` via `writeErrorJson` as the last stderr line (`diagUsage` -> `usage`, exit 2; `diagFailed` -> `failed`, exit 1 for non-regular `verify` target and missing `dupes` manifest). `verify`, `config`, `update`, `mount`, `version`, and `schema` keep their own output regardless of `-o`. Message truncates to a 512-byte stack buffer (overflow -> fixed `modelfs: error`; stringify failure or non-UTF-8 kind/message/hint -> fixed `failed to encode error`), carrying no path, token, or PSK.
- `--seed HOST[:PORT]` resolves DNS once at mount (`buildSeeds` `src/main.zig`).
- `modelfs update --reload` (and post-update handover) locates daemon via `status.json` (same pid/age gates as `status`) and requests exec with PSK on a sealed memfd (`cmdReload` `src/main.zig`, `src/handover.zig`). `--check` + `--reload` is refused (`cmdUpdate` `src/main.zig`, post-`v0.27.0`). Internal `_handover --state-fd <fd>` (`cmdHandover` `src/main.zig`) decodes state (`handover.decode`, capped at `max_state_bytes`, plus `checkKnobs` post-`v0.27.0` `src/handover.zig`), inherits FUSE session and listen fds, replays `FUSE_INIT`, writes `update.ack`, unlinks `update.req`.
- `modelfs pull` validates `owner/repo` and ref to URL-safe charset without `.`/`..` segments (`repoOk`/`revisionOk` `src/hf.zig`).

### GitHub release API and release assets (`modelfs update`)

Added `v0.19.0`; `cmdUpdate` (`src/main.zig`) and `src/update.zig` accept untrusted bytes that become the installed binary:
- **Request**: `https://api.github.com/repos/{repo}/releases/latest` (`releaseApiUrl`). `--repo` (default `maci0/modelfs`) held to `owner/name`, <=100 B/side, no `://`, second slash, or `.`/`..` (`validRepo`/`repoPartOk`). Response capped at `max_json_bytes` (1 MiB), parsed by `parseRelease` ignoring unknown fields.
- **Assets**: names taken from JSON (`thisAssetName`, e.g. `modelfs-x86_64-linux-musl`, and `SHA256SUMS`); both `browser_download_url`s must pass `trustedGithubUrl` (`https`, no userinfo/whitespace, host `github.com`, `*.github.com`, or `*.githubusercontent.com`). Caps: `max_sums_bytes` 64 KiB, `max_asset_bytes` 100 MiB (`WriteFailed` -> `BodyTooLarge`).
- **Outbound credential**: `GITHUB_TOKEN` (`githubBearer`) trimmed (empty/whitespace = unset/anonymous); interior CR/LF (`TokenNotHeaderSafe`) or >`max_token_bytes` (`TokenTooLarge`) refused; sent on hop 1 only, dropped on all redirects (`fetchNoRedirectLeak` `src/httpfetch.zig`).
- **Decision**: pure `decide` checks in order: `unsupported_target`, missing asset/sidecar, untrusted asset/sums URL, missing matching sidecar line (`parseChecksum`: 64 hex + `sha256sum`'s `  ` or ` *`), digest mismatch; only `.replaced` writes disk.
- **Proof limit**: SHA-256 proves asset and same-host sidecar agree across transit, not publisher identity ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes)).

### Hugging Face API responses (`modelfs pull`)

`parseTree` and `fetchOne` (`src/hf.zig`): parses JSON file tree from `huggingface.co` and downloads bodies via signed CDN redirects. Every listed path must pass `relOk` bare and joined with `--dest`, plus `relIsCluster`; names are percent-encoded. Bodies stream to `<name>.part` opened `O_NOFOLLOW` and `fchmod`ed 0600 (`stagePartial`), hash-verified against listed LFS `oid` SHA-256 when present (`listedSha256`/`fetchOne` `src/hf.zig`), size-checked, then renamed atomically; destination dirs remain 0755; a same-size regular file is skipped without re-moding only when no digest is listed or `presentMatchesListed` (`src/hf.zig`) hashes it to the listed LFS `oid` (`[Unreleased]`; wrong bytes refetch) ([R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)). HTTPS uses platform trust store; `HF_TOKEN` rides hop 1 only (`fetchNoRedirectLeak` `src/httpfetch.zig`).

### `modelfs dupes` manifest telemetry

`cmdDupes`/`cmdDupesAll` (`src/main.zig`): gates mount-relative paths with `relOk` + `relIsCluster`; walks `<origin>/.cluster/manifests/` read-only via `sys.opendirNoFollow`, never touching model bytes. Parses manifests via fuzz-covered `manifestDecode` (`src/piece.zig`), bounded by `Store.max_manifest_bytes` (64 MiB `src/store.zig`, ~14 TiB files at 8 MiB grid). Skip-warn names pass `proto.displayName(name)` (`src/main.zig`) against log/terminal injection. Origin-write precondition, CLI-triggered (B3).

### Secrets read from the environment or disk

| Source | Code | Rules |
|---|---|---|
| PSK file (`--psk`/`MODELFS_PSK`, default `/etc/modelfs.psk`) or `MODELFS_PSK_VALUE` | `loadPsk` `src/main.zig` | Trimmed 32..4096 B (`proto.min_psk_bytes` `error.PskTooShort`, `proto.max_psk_bytes` `src/proto.zig`; floor blocks line-rate online brute force); raw file <=4098 B (allows trailing LF/CRLF); whitespace-only or interior CR/LF refused |
| HF token (`HF_TOKEN` -> `$HF_HOME/token` -> `$XDG_CACHE_HOME/huggingface/token` -> `~/.cache/huggingface/token`) | `loadToken` `src/hf.zig` | `HF_TOKEN` <=4096 B trimmed; files <=4096 raw B; whitespace-only = unset; no CLI flag; `cmdPull` disables core dumps when loaded |
| `MODELFS_ORIGIN/CACHE/PSK/PSK_VALUE/ID/LOG` | `src/main.zig` | Flags override env; whitespace-trimmed (`envValue`), empty = unset except whitespace-only `MODELFS_PSK_VALUE` (refused as empty); unknown `MODELFS_*` refused (`checkKnownEnv` over `env_knobs`) |
| `GITHUB_TOKEN` (outbound, `modelfs update` only) | `githubBearer` `src/update.zig` | Trimmed, empty = unset; interior CR/LF (`TokenNotHeaderSafe`) and >4096 B (`max_token_bytes`, `TokenTooLarge`) error rather than falling back to anonymous; no flag/file; `--reload` ignores it; `updateFetchHint` reports 401/403 |

`modelfs config` prints resolved values/sources except inline PSK (reported as set, never printed); file PSK prints path only.

### Cache-dir artifacts read back at runtime

`meta/*.pieces`, `pin/`, `status.json`, `update.req`/`update.ack` (`src/store.zig`, `src/main.zig`, `src/handover.zig`): structurally trusted, not cryptographically verified. `modelfs pin`/`unpin` runs without daemon/PSK but exits 2 before creating cache dirs if both `--origin` and `MODELFS_ORIGIN` are absent (`cmdPin`). `modelfs pins` reads markers without origin or layout creation (`cmdPins`, `Store.listPins` `src/store.zig`), skipping `.cluster`/symlinks/non-regular entries; hand-planted regular files in `pin/` still shield from cull (R7, abuse case 6). `modelfs verify` rehashes cache vs origin manifest (`cmdVerify`). `.cluster` refused on pin/verify/dupes (`relIsCluster`) and skipped by `pins` (`Store.walkPins`). `status` text table gates strings via `proto.displayName` (`printStatusCell` `src/main.zig`, post-`v0.27.0`; JSON passthrough unchanged). `update.req` holds binary path + handshake token (0600, `O_NOFOLLOW`), writable by daemon uid.

### NAS backup, replica, and restore plane (shipped systemd units and root wrappers)

Installed on the origin host outside the daemon:
- **Scheduled jobs**: five timers under `scripts/nas/` (`syncoid-models.timer` -> `syncoid-models.service`, `modelfs-drill.timer`, `modelfs-snap-age.timer`, `modelfs-drill-log.timer`, `modelfs-offsite-age.timer`), `sanoid.conf`, and `OnFailure=notify-admin@%n.service` (one `logger` line). All run as root (no `User=`). `install_nas_backup.sh` (`copy_one`) installs units 0644, wrappers 0755.
- **Root wrappers**: `modelfs-restore-drill` (`scripts/dr_restore_drill.sh`), `modelfs-pool-restore` (`scripts/dr_pool_restore.sh`), `modelfs-point-restore` (`scripts/dr_point_restore.sh`), `modelfs-hold-monthlies` (`scripts/hold_monthlies.sh`), `modelfs-check-drill-log` (`scripts/check_drill_log.sh`), `modelfs-check-offsite` (`scripts/check_offsite.sh`), `modelfs-backup-config` (`scripts/backup_config.sh`). Configured via `MF_*` (`scripts/lib.sh` member block) from `systemctl edit` drop-ins (`install_nas_backup.sh --install` preserves drop-ins, overwrites `--full` edits). Restore scripts require `--execute` for `zfs recv -F`, `zfs destroy`, or `cp -a`.
- **Stream**: `syncoid` opens SSH to NAS and pipes `zfs send | zfs recv` (`ExecStart` in `scripts/nas/syncoid-models.service`).
- **Alarms**: `check_drill_log.sh` parses newest measured record in `/var/log/modelfs-drill.log` (UTC stamp, `@` snapshot, `ok`, `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`; skips non-records); `check_offsite.sh` and `dr_restore_drill.sh --age-only` read `zfs list` and that log; none checks owner, mode, or signature.

### Not present

No network RPC/IPC sockets (UDS/named pipes; handover uses `update.req`/`SIGUSR2`/sealed memfd), message consumers, webhooks, or debug/admin services. Links only libfuse3, libc, pthread (`build.zig.zon` has zero deps); static releases compile vendored `.deps/libfuse3-3.16.2/` with zero dynamic links.

---

## Trust boundaries and data flow

```
local engines/processes ⇄ [FUSE/kernel] ⇄ modelfs daemon ⇄ [TCP :18080, plaintext] ⇄ peer daemons
                                   ⇅                            ⇅
                          [origin dir, NFS] ⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄ origin holds .cluster leases too
                                   ⇅                            ⇡ (writes model files)
                          [cache dir on NVMe] (bitfields, pins, status.json)
                                   ⇅ [update.req / SIGUSR2 / sealed memfd]
                       modelfs update / _handover (CLI)
                                                                ⇣ (HTTPS)
                       modelfs pull (CLI) ⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄ Hugging Face API & CDNs
                       modelfs update (CLI) ⇄⇄⇄⇄⇄⇄⇄⇄⇄⇄ GitHub release API & assets
                            ⇣ (writes /proc/self/exe, then may drive the handover above)

[origin dataset on the NAS] ⇄ [SSH + zfs send stream] ⇄ replica host (nas/syncoid-models.service)
          ⇓ snapshot/clone/drill          ⇓ ─────────────────────────────────────────────────
   /var/log/modelfs-drill.log, age alarms ← any local uid that can write them
```

### B1: local processes to daemon (FUSE)

Includes local co-tenants; mount requests become daemon-uid I/O on origin and cache. Kernel enforces permissions via `default_permissions` (always on); `allow_other` is opt-in (`src/main.zig`). `resolveRel` (`src/fuse_fs.zig`) hides `.cluster` (ENOENT lookup, EPERM mutation) and blocks traversal/absolute paths via `relOk` (EPERM). No multi-tenant cluster boundary (single shared PSK, R3); per-node local isolation relies on origin and cache modes.

### B2: network to peer server

Internet-facing boundary; treat any routable host as hostile. Every request (including `/ping` and non-GET) requires bearer PSK before method gate and routing (`src/peer.zig`), compared via timing-safe SHA-256 equality (`src/proto.zig`). Missing/wrong token returns `401 WWW-Authenticate: Bearer` on all methods (confirms live listener, hides GET-only); post-auth non-GET returns `405 Allow: GET`. Paths URL-decode into a fixed buffer and pass `relOk` before origin/cache access. Always binds `0.0.0.0` (`bindAll`); `--listen 127.0.0.1:18080` does not restrict to loopback. No per-node identity beyond PSK.

### B3: daemon to origin (shared directory)

Semi-trusted storage carrying peer control data: lease JSON, `.cluster` filenames, `.cluster/manifests/` piece-hash manifests (`manifestDecode` `src/piece.zig`), and model bytes. Controls: expired/corrupt/self leases skipped (`src/discover.zig`); lease IPs checked by `parseV4` (`src/sys.zig`) and `inet_pton` (`src/peer.zig`), and lease-learned dial targets by `isLeaseDialableHost` (`src/sys.zig`, `[Unreleased]`: refuses link-local incl. `169.254.169.254`, multicast/reserved, CGNAT, documentation/benchmark ranges; operator `--seed` keeps `isDialableHost`); origin intermediates refuse symlinks (`originIntermediatesOk` `src/store.zig`, `[Unreleased]`); `O_NOFOLLOW` on staged writes (leases `src/discover.zig`, cache `src/store.zig`, pins/`status.json` `src/sys.zig`, status rename `src/fuse_fs.zig`); control-byte filtering (`containsControl`/`displayName` `src/proto.zig`) on `peers` (`src/main.zig`) and refresh/sweep logs (`src/discover.zig`). Sibling control-plane input: `--seed HOST` resolves once at mount (`buildSeeds` `src/main.zig` via `sys.resolveIpv4`) and dials with Bearer PSK (DNS/`/etc/hosts` precondition).

### B4: local process to daemon update (handover IPC)

`modelfs update --reload` (and post-update `modelfs update` with live mount) triggers live exec without unmount (`cmdReload` `src/main.zig`, `src/handover.zig`):
- **Trigger**: CLI writes `<cache>/update.req.tmp.<pid>` (0600 durable `writeFileOwnerOnlyDurable` `src/sys.zig`, `O_NOFOLLOW`) with absolute binary path + random 16-byte hex token, renames onto `<cache>/update.req`, signals `SIGUSR2`.
- **Verification**: `onUsr2` (`src/fuse_fs.zig`) ignores signal if `st.init_len == 0` or `update.req` cannot open `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`; wakes event loop via non-blocking pipe (`wakeup_w`). `execHandover` (`src/fuse_fs.zig`) verifies fd owner is daemon uid or root (`handover.reqOwnerOk` `src/handover.zig`, via fd not path-stat); `_handover` adoption (`src/main.zig`) and `cmdReload` ack polling apply the same owner gate, and ack tokens compare via SHA-256 digests (`bearerDigest` in `src/proto.zig`).
- **Transition**: verifies `bin[0] == '/'`, encodes live state into sealed memfd (`handover.encode` `src/handover.zig`), clears `CLOEXEC` on memfd, FUSE fd, and listen fds, calls `execve(replacement_bin, ["modelfs", "_handover", "--state-fd", N], environ)`.
- **Blast radius**: daemon uid or root can plant `update.req` + `SIGUSR2` and inherit FUSE session, listen sockets, and PSK.

### B5: build to runtime

Single Zig binary, zero Zig package deps, no plugins; only compiled-in third-party code is libfuse3. CLI breaks this boundary on B6/B7 (`modelfs update` replaces the installed binary, [R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover)). Static builds vendor `.deps/libfuse3-3.16.2/` (`-Dfuse-static`, compiled with `_FORTIFY_SOURCE=2`, `fuse_static_cflags` in `build.zig`); arm64 cross-builds vendor `.deps/fuse3-arm64/` `.deb`s. Both `SHA256SUMS` are verified by `build.zig` (and `scripts/extract_fuse3_arm64.sh` before unpack). Host dynamic builds link system libfuse3 (operator provenance).

Releases ship `sbom.cdx.json` (CycloneDX inventory of `uv.lock`, vendored libfuse3, SHA-pinned actions, Zig tarball digest, uv/CPython pins) covered by release `SHA256SUMS` (`scripts/package_release.sh`, `.github/workflows/release.yml`; inventory only, not a signature, R11; gated by `scripts/sbom.py --check`). Release publish job separately mints signed SLSA provenance (`actions/attest` with job-scoped `id-token: write`/`attestations: write`, verifiable via `gh attestation verify <asset> --repo maci0/modelfs --signer-workflow maci0/modelfs/.github/workflows/release.yml`; unchecked by `modelfs update`, R11).

Build hardening: PIE (`exe.pie`), PIC (`exe_mod.pic`), stack canaries (`stack_protector`), stack probes (`stack_check`), full RELRO, BIND_NOW, NX `PT_GNU_STACK`, no `DT_RPATH`/`DT_RUNPATH`, verified post-link by `checkHardenedElf` (`build.zig`) and on static releases by `assert_static_elf` (`scripts/lib.sh`, called by `scripts/build_static.sh`; widened post-`v0.27.0` from `PT_GNU_STACK` NX-only to full RELRO, eager binding, no `DT_NEEDED`, `DF_1_PIE`). Gate runs `-Dsanitize-c=full` (`scripts/check.sh`, `build.zig` `sanitize_c`). `each_lib_rpath = false` (so `-Dfuse-lib` cannot leak into RPATH), `build_id = none`, non-Debug strips DWARF (`DW_AT_comp_dir`).

### B6: CLI to external model hub (Hugging Face API & CDN)

`modelfs pull` (`src/hf.zig`, `src/main.zig`) fetches model trees and weights over HTTPS into the shared origin.
- **Untrusted inputs**: JSON listings (capped `max_listing_bytes` 8 MiB), `/resolve/` CDN redirects, streamed binary weights.
- **Credentials**: HF token (`HF_TOKEN`, `$HF_HOME/token`, `$XDG_CACHE_HOME/huggingface/token`, or `~/.cache/huggingface/token`).
- **Controls**: platform TLS (`std.http.Client`); `repoOk` (`owner/name`, unreserved chars, single slash, <=200 B) and `revisionOk` (no `.`/`..`, <=200 B); fixed 8 MiB listing writer; `parseTree` enforces `relOk` + `relIsCluster` bare and joined with `--dest`; staged `<name>.part` (`O_NOFOLLOW`, `stagePartial` `fchmod` 0600 via `openPartial`, atomic rename only at exact listed size and, when 64-hex `lfs.oid` present, matching SHA-256 (`listedSha256`/`fetchOne` `src/hf.zig`); 0755 dirs, same-size files skipped without re-moding only on absent digest or `presentMatchesListed` LFS-hash match (`src/hf.zig`, `[Unreleased]`), [R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)); `HF_TOKEN` hop-1 only (`fetchNoRedirectLeak` `src/httpfetch.zig`, <=4096 B `max_token_bytes`, `disableCoreDumps` `src/main.zig`, `std.crypto.secureZero` on exit); deadlines via `fetchWithTimeout` (`src/httpfetch.zig`: 30 s `listing_timeout`, `downloadTimeout` 30 s + 1 MiB/s capped at 7 d `max_download_timeout_ms`, surfacing `ListingTimeout`/`DownloadTimeout` via `pullFetchHint`); status mapping (`listingError`/`downloadError`: 404->`RepoNotFound`, 401/403->`ListingDenied`/`DownloadDenied`, 429->`ListingRateLimited`/`DownloadRateLimited`, else reachability failure, matching B7 `statusError`).

### B7: CLI to GitHub Releases (self-update)

`modelfs update` (`cmdUpdate` `src/main.zig`, `src/update.zig`) queries `api.github.com` latest release, downloads architecture binary + `SHA256SUMS`, overwrites `/proc/self/exe`, and triggers B4 handover if a daemon is live (`--check` prints release page and stops; `--reload` skips network). No confirmation, no `--no-handover`, no rollback ([recovery.md](recovery.md) covers PSK/cache wipes, not binary rollback; recovery requires manual reinstall and mount restart).
- **Untrusted inputs**: release JSON, asset bodies, `--check` page URL; outbound credential `GITHUB_TOKEN`.
- **Controls**: `validRepo`, `trustedGithubUrl` (assets + page URL), byte caps, SHA-256 sidecar match, staged `<exe>.tmp.<pid>` (`O_EXCL|O_NOFOLLOW|O_NONBLOCK` 0755 + fsync in `replaceVerifiedPath` `src/update.zig`), `verifyHardenedElf` (`src/elf_check.zig`, post-`v0.27.0`) before atomic rename (staged file unlinked on failure).
- **Not verified**: publisher identity ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes)) and pre-existing running binary integrity.

### B8: replica host to NAS, and local uid to the NAS alarm plane

Shipped recovery plane carrying all weights off the origin:
- **Pull**: `syncoid-models.service` runs `syncoid --recursive --no-privilege-elevation --sshoption=BatchMode=yes --sshoption=StrictHostKeyChecking=yes --sshoption=ConnectTimeout=30 ${MF_SYNCOID_SRC} ${MF_SYNCOID_DEST}` as root using `/root/.ssh`. ZFS checks stream framing, not dataset subset or post-recv contents; a compromised NAS holding the pinned host key can plant datasets on replica (R13). Deliberately pull (not push) so NAS root cannot destroy the pool-loss copy with `tank/ai`'s credential; shipped `MF_SYNCOID_SRC` is placeholder `nas:tank/ai` until operator overrides with a dedicated replica user's key (host action, R13 holds until done).
- **Snapshots**: `/etc/sanoid/sanoid.conf` edited per host; shipped `scripts/nas/drop-ins/` add only `OnFailure=` and `TZ=UTC`.
- **Drill**: `modelfs-drill.service` (`dr_restore_drill.sh`) clones newest snapshot (`readonly=on`, `sharenfs=off`, `sharesmb=off`), diffs vs live excluding `.cluster`/`.zfs`, hashes one size-stable file in both, appends UTC line to `/var/log/modelfs-drill.log`, destroys clone. Full drill takes `flock -n ${SCRATCH_DIR}/drill.lock` (overlap alarms cleanly; `--age-only` stays unlocked). Runs root with `UMask=0077`, no `PrivateTmp=` (`[Unreleased]`: it namespaces `/var/tmp` too, hiding/deleting host `MF_DRILL_SCRATCH=/var/tmp/modelfs-drill`; pinned by `scripts/test_nas_unit_policy.sh`), no `ProtectSystem`/`NoNewPrivileges` because `zfs clone`/`destroy` need `CAP_SYS_ADMIN`.
- **Restore**: `dr_pool_restore.sh --execute` runs `zfs recv -Fs` or `syncoid --force-delete` and sets export properties (`sharenfs` default `rw=192.168.0.77:192.168.0.211:192.168.0.212,sync,root_squash,no_subtree_check`; `--local-from` rerun skips `zfs recv -F` if snapshot exists; refuses `-`-leading operands and mounted target without `--force`). `dr_point_restore.sh --execute` clones snapshot and copies `--copy` paths (requires >=1 `--copy`, refuses absolute/`..` paths and existing clone/mountpoint). Both dry-run without `--execute`.
- **Alarms**: `check_drill_log.sh`, `check_offsite.sh`, `dr_restore_drill.sh --age-only` run under `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, reading log, `zfs list`, and clock; `notify-admin@.service` emits one `logger` line. `MF_SYNCOID_SRC`/`MF_DRILL_REPLICA`/`MF_OFFSITE_DATASET`/`MF_DRILL_DATASET` come from drop-ins (`backup_config.sh` flags placeholders; `check_offsite.sh` refuses unset dataset).

### Secrets flow

- **Cluster PSK**: loaded via file (world-readable refused, group-readable warned) or `MODELFS_PSK_VALUE` (`loadPsk` `src/main.zig`); exclusive on `mount` and (post-`v0.27.0`) `config` (`mountScope`). No CLI flag (`--psk-value` removed to stay off `/proc/<pid>/cmdline`); mount log omits secret (`cmdMount`). Trimmed, empty/whitespace-only, interior CR/LF (`dupeHeaderSafePsk`), and <32 B (`proto.min_psk_bytes`, `error.PskTooShort`; 64-char `openssl rand -hex 32` clears it) refused before binding. After load, mount zeros `RLIMIT_CORE` (`disableCoreDumps`, `setrlimit` failure aborts startup), X-fills `MODELFS_PSK_VALUE` value bytes in place (`scrubPskEnv`, preserving `MODELFS_PSK_VALUE=` so stdlib `Environ.scan` never crashes) to keep secrets from children/`auto_unmount`, and `secureZero`s memory on teardown. Crosses wire in plaintext `Authorization` on every peer request (`src/peer.zig`). Across handover, `handover.decode` re-checks `proto.min_psk_bytes` (`src/handover.zig`) and re-applies mount overlap checks (`refused_overlap_names`, `src/main.zig`). Rotation requires simultaneous manual redeploy across all nodes (no versioning/overlap/revocation).
- **HF token**: `HF_TOKEN` / token files (`loadToken` `src/hf.zig`, <=4096 B `max_token_bytes`), `disableCoreDumps` (`src/main.zig`), `secureZero` on exit; HTTPS hop-1 only to `huggingface.co` (`fetchNoRedirectLeak` `src/httpfetch.zig`).
- **`GITHUB_TOKEN`**: env-only (`githubBearer` `src/update.zig`, never mount), stack buffer, `disableCoreDumps` (abort on failure) + `secureZero` in `cmdUpdate` (`src/main.zig`); HTTPS hop-1 only to `trustedGithubUrl` hosts (`fetchNoRedirectLeak`).
- **Accepted residuals**: plaintext wire PSK, `MODELFS_PSK_VALUE` in env until mount scrubs it (owner/root readable), ptrace/`/proc/<pid>/mem` against live daemon, single-secret trust model.

---

## Threats per boundary

STRIDE per boundary; unmitigated items appear in [Gaps](#gaps).

### B1: local processes to daemon (FUSE)

| Threat | State |
|---|---|
| **S** spoofing local user | Kernel `default_permissions`; root bypasses by definition |
| **T** weight tampering via writes | By design: 1:1 write-through to origin, last-writer-wins, no locking (`docs/architecture.md`, Writes and races) |
| **R** repudiation | None beyond aggregate counters |
| **I** cross-user disclosure | Mitigated: cache files 0600 (leftover 0644 tightened on open, `cache_data_mode` `src/store.zig`), `data/`/`meta/`/`pin/` and parents 0700 (leftover 0755 tightened on `ensureLayout`/`tightenCacheDir`), sidecars/pins/`status.json` 0600 (`writeFileOwnerOnly` `src/sys.zig`). Origin create/mkdir/chmod masked (`clientCreateMode` `src/fuse_fs.zig`). `.cluster` hidden from FUSE, peer `/have`/`/data`, CLI `pin`/`unpin`/`pins`/`verify`/`dupes` (`relIsCluster`, `walkPins`) |
| **D** resource exhaustion | Bounded by cull watermarks (`src/cull.zig`) and pins; disk cull samples all `relOk` names under `data/` including leading-dot (`walkData` `src/store.zig`, skipping only `.`/`..`); `--kernel-cache` RAM is operator-chosen |
| **E** privilege elevation | Mitigated: `resolveRel`/`relOk`; `O_NOFOLLOW` on staged writes (`src/sys.zig`), chmod/statfs/readdir (`sys.chmod`, `sys.statfsNoFollow`, `sys.opendirNoFollow`); `statOrigin` lstat + `mf_open` ELOOP on `S_IFLNK`; origin `pread`/`pwrite`/`fsync`/`stat` refuse intermediate symlinks (`originIntermediatesOk` `src/store.zig`, `[Unreleased]`, residual swap TOCTOU); `clientCreateMode` strips setuid/setgid/sticky at `mf_create`/`mf_mkdir`/`mf_chmod`; no FUSE `symlink`/`mknod`/`link` (origin links are B3); `walkData` uses lstat + `O_NOFOLLOW` and skips non-regular files |

### B2: network to peer server

| Threat | State |
|---|---|
| **S** spoofing node | PSK possession is total and crosses wire in cleartext (R1, R3) |
| **T** tampering with bytes | Mitigated: peer fills verified against trusted blake3 digest from origin manifest/origin fill/write-through (`expectedHash` `src/store.zig`, `hydratePiece` `src/fuse_fs.zig`) before admit; cached bytes verified before every `/data` serve (`verifyRange` `src/peer.zig`); mismatched `X-Piece-Size` discarded. Residuals: origin tampering (B3), legacy manifest-less entries ([R2](#r2-peer-served-piece-integrity-mitigated)) |
| **R** repudiation | Rejections attributed and rate-limited to 1/s per `auth_warn_min_gap_ms` naming source IP on 401/405 (`claimAuthWarn`/`claimMethodWarn` `src/peer.zig`), exact totals in `http_unauthorized`/`http_405`; malformed heads counted (`http_malformed`) without per-event logs. Successful requests carry no per-source audit |
| **I** information disclosure | Weights and PSK readable on path (R1). Error bodies empty, no internals; logged rels pass `relOk`. Unauth gets `401 WWW-Authenticate: Bearer` (confirms listener); `405 Allow: GET` is post-auth only |
| **D** denial of service | Partially bounded (R4, R6): 16-slot global cap (claim-then-check), 10 s head deadline, length-scaled body deadline, pre-auth declared body drain (64 KiB / 10 s, `drainDeclaredBody` `src/peer.zig`), 1/s log caps on 401/405/drops (`claimDropWarn`, exact total `http_dropped`), clamped ranges + 1 reusable piece buffer, client caps 16 MiB `/have` (`max_have_body_bytes`) and 512 MiB other (`max_alloc_body_bytes`). Residual: 16 slots saturable by reconnect loops; auth'd requests drive origin reads + NVMe writes |
| **E** path tricks | `..`, absolute, control-byte, NUL -> 400 (`relOk` `src/peer.zig`); `.cluster` -> 404; ENAMETOOLONG -> 400 (`replyOriginStat`, keeps 5xx gauge clean); unknown routes -> 404 before params; non-GET -> 405 |

### B3: daemon to origin (.cluster control plane)

| Threat | State |
|---|---|
| **S** forging membership | Origin writer can publish lease with attacker IP + high `mbps`; victims dial and send PSK in plaintext Bearer (`sendRequest` `src/peer.zig`). Same via poisoned DNS/`/etc/hosts` for `--seed HOST` ([R5](#r5-lease-poisoning-enables-psk-capture)) |
| **T** lease tampering | Mtime-based sweep skips only self id; origin writer touching mtimes can evict live nodes |
| **R** repudiation | Unsigned leases; sweeps delete history |
| **I** disclosure | Leases omit PSK; `.cluster` 0755 / `<id>.json` 0644 (`Catalog.publish` `src/discover.zig`, `sys.writeFileNoFollow` `src/sys.zig`) intentionally expose topology to any local uid and NFS-admitted host without PSK |
| **D** discovery poisoning | Corrupt/expired leases skipped; garbage lease flood adds unbounded readdir+parse per tick (origin-write precondition) |
| **E** elevation | N/A: lease content only supplies dial targets |

### B4: local process to daemon update (handover IPC)

| Threat | State |
|---|---|
| **S** spoofing update request | Requires daemon-uid cache-root write (`ensureDirReal` `src/main.zig` creates 0755 minus umask; `Store.ensureLayout` tightens cache root and `data/`/`meta/`/`pin/` to 0700 via `tightenCacheDir` `src/store.zig`), request owned by daemon uid or root (`handover.reqOwnerOk`, `execHandover` `src/fuse_fs.zig`, opened `O_NOFOLLOW \| O_NONBLOCK`), and `SIGUSR2` permission. CLI writes `<cache>/update.req.tmp.<pid>` 0600 (`writeFileOwnerOnlyDurable` `src/sys.zig`) and renames. Daemon uid can still plant arbitrary binary |
| **T** state tampering | Mitigated across exec via sealed memfd (`sys.memfdSealed` `src/sys.zig`: `F_SEAL_SEAL \| F_SEAL_SHRINK \| F_SEAL_GROW \| F_SEAL_WRITE`). JSON validates structure only; random 16-byte hex token (`randomToken`/`decodeReq` `src/handover.zig`) correlates ack, does not authenticate same-uid requests |
| **R** repudiation | Logs `updated pid {d}` and named handover/no-ack failures (`adoptUpdateToken` in `cmdHandover` `src/main.zig`); no binary signing/crypto audit; `update.req` unlinked only on consume (`execHandover`/startup adopt in `src/main.zig`); CLI timeout leaves it, discards only `update.ack` (`cmdReload` `[Unreleased]`) |
| **I** secret disclosure | Mitigated: PSK travels only in sealed memfd (`cmdReload`, `src/handover.zig`), `readStateFd` `secureZero`s before free, state fd closed immediately (`sys.close`), `cmdHandover` runs `disableCoreDumps` and `scrubPskEnv` |
| **D** DoS via signal/corrupt state | Pre-init `SIGUSR2` (`st.init_len == 0`) logged and ignored; unopenable `update.req` silently ignored (`onUsr2`). `handover.decode` enforces `max_state_bytes` (1 MiB), `init_max` (4096), `cull.ordered`, and (post-`v0.27.0`) `checkKnobs` (`error.BadKnob`). Once FUSE loop stops, any `execHandover` failure (bad JSON, failed `execve`) or replacement-image reject exits daemon leaving mount unserved (`serve` `src/fuse_fs.zig`, `cmdHandover`), requiring manual restart |
| **E** elevation | Same UID/GID; daemon-uid process can plant arbitrary binary and inherit FUSE fd, peer sockets, and PSK from memfd without ptrace |

### B5: build to runtime

| Threat | State |
|---|---|
| **S** spoofing dependencies | Mitigated: zero Zig package deps (`build.zig.zon`); vendored libfuse3 source (`.deps/libfuse3-3.16.2/`) and arm64 `.deb`s (`.deps/fuse3-arm64/`) verified against `SHA256SUMS` before build/unpack (`build.zig`, `scripts/extract_fuse3_arm64.sh`). Host dynamic builds link system libfuse3 (operator provenance) |
| **T** compiler output tampering | Mitigated: PIE, PIC, `stack_protector`, `stack_check` (x86/x86_64), full RELRO (`link_z_relro`), BIND_NOW, NX `GNU_STACK RW`, no `DT_RPATH`/`DT_RUNPATH`, verified by `checkHardenedElf` (`build.zig`) and `assert_static_elf` (`scripts/lib.sh`; NX-stack-only on `v0.27.0`, full set post-`v0.27.0`) |
| **R** build repudiation | Reproducible: `scripts/repro_check.sh` verifies host glibc, both static musl targets, and `aarch64-linux-gnu` (`cross_aarch64_flags` shared with `scripts/cross_aarch64.sh`) byte-identical across trees; `scripts/package_release.sh` normalizes archive order/mtimes/ownership and digest order; `build_id = none` |
| **I** host path disclosure | Mitigated: non-Debug `strip = true` drops DWARF (`DW_AT_comp_dir`); `each_lib_rpath = false` keeps host paths out of `DT_RPATH` |
| **D** build exhaustion | Bounded: minimal graph, zero remote deps |
| **E** binary exploitation | Mitigated: PIE/ASLR, stack canaries/probes, NX stack, full RELRO + BIND_NOW, no RPATH/RUNPATH |

### B6: CLI to external model hub (Hugging Face API & CDN)

| Threat | State |
|---|---|
| **S** spoofing hub/CDN | Mitigated: HTTPS with platform TLS trust store |
| **T** malicious listing/redirect | Mitigated: `repoOk`/`revisionOk` gate URLs; `parseTree` gates every path with `relOk` + `relIsCluster` bare and joined with `--dest`; `fetchOne` streams to `O_NOFOLLOW` `.part` and renames atomically only at exact listed size and, when listed, LFS SHA-256 (`listedSha256`/`fetchOne` `src/hf.zig`) |
| **R** repudiation | Logs pulled/skipped counts to stdout; no commit signature check beyond TLS |
| **I** token / weight disclosure | Token hop-1 only to `huggingface.co` (`fetchNoRedirectLeak` `src/httpfetch.zig`), `disableCoreDumps` when loaded, `secureZero` on exit (`src/hf.zig`, `src/main.zig`). Pulled `.part` and weights land 0600 (`stagePartial`); 0755 dirs still list names and skipped pre-existing files keep mode ([R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)) |
| **D** huge listing or stall | Mitigated: 8 MiB listing cap (`max_listing_bytes`), `fetchWithTimeout` (`src/httpfetch.zig`: 30 s `listing_timeout`, `downloadTimeout` 30 s + 1 MiB/s capped at 7 d, `ListingTimeout`/`DownloadTimeout`), 1 MiB streaming buffer (`body_buffer_bytes` `src/hf.zig`), aborted pulls leave `.part` without corrupting live files |
| **E** origin fs elevation | Mitigated: no `--dest` escape or `.cluster` write (`relOk`, `relIsCluster`); files land 0600 without setuid/setgid |

### B7: CLI to GitHub Releases (self-update)

| Threat | State |
|---|---|
| **S** spoofing publisher | Not mitigated: TLS + `trustedGithubUrl` + SHA-256 prove same-release consistency, not publisher identity or offline digest ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes)) |
| **T** image tampering | Mitigated vs transit/truncation/weakened ELF: exact sidecar SHA-256 match, over/short bodies rejected (`BodyTooLarge`), staged `verifyHardenedElf` (`src/elf_check.zig`, refuses `UnverifiedElf`), atomic rename. Hardened malicious publisher binary still passes (R11) |
| **R** repudiation | Partial: prints `Installed {tag} to {path}` and `updated pid {d}` on stdout; no installed digest recorded |
| **I** `GITHUB_TOKEN` disclosure | Mitigated: hop-1 privileged header only to `trustedGithubUrl` (`fetchNoRedirectLeak` `src/httpfetch.zig`); `cmdUpdate` (`src/main.zig`) runs `disableCoreDumps` (abort on fail) and `secureZero` on exit |
| **D** hostile release | Bounded: 1 MiB JSON, 64 KiB sidecar, 100 MiB asset, pure `decide`, `fetchWithTimeout` (`assetFetchTimeout`: 30 s + 1 MiB/s -> `FetchTimeout`, `updateFetchHint`), `.current`/`.ahead` short-circuit before download |
| **E** elevation via replacement | Not mitigated beyond fs perms and hardened-ELF bar: lands 0755 over `/proc/self/exe` and drives B4 handover ([R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover)) |

### B8: replica host to NAS, and local uid to the NAS alarm plane

| Threat | State |
|---|---|
| **S** spoofing NAS at replica | `StrictHostKeyChecking=yes` (pinned `known_hosts` required; unverified/changed keys refused, `scripts/nas/syncoid-models.service`) + replica key only; no `MF_SYNCOID_SRC` host/dataset-subset constraint ([R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream)) |
| **T** replica stream tampering | Partly mitigated by ZFS stream checksums and `BatchMode=yes`; compromised NAS can still send arbitrary datasets stored as authoritative |
| **R** backup/drill repudiation | Local-only logs (`/var/log/modelfs-drill.log`, receiving pool); no off-host proof ([R14](#r14-recovery-alarms-trust-local-files-nothing-checks)) |
| **I** whole-origin disclosure | One SSH key copies entire dataset recursively (`--recursive`, operator-set `MF_SYNCOID_SRC`) |
| **D** denial of read | Origin unaffected by pull failures; `syncoid-models.service` (24 h) and `modelfs-drill.service` (12 h) have finite drop-in-overridable `TimeoutStartSec`; `check_drill_log.sh` alarms past 35 d |
| **E** elevation via restore scripts | `--execute` runs destructive ZFS/`cp -a` as root by design; mitigated vs accidents (dry-run default, `-`-operand refusal, `--force` on mounted target, explicit `sharenfs`), not vs root caller |

---

## Mitigations in place

### Authentication and the secret

| Control | Location | Covers |
|---|---|---|
| Bearer PSK required on all requests incl. `/ping` and non-GET (401 pre-auth; 405 `Allow: GET` post-auth) | `handleConn` `src/peer.zig` | B2 entry bar; hides GET-only from unauth |
| Timing-safe token compare (SHA-256 + constant-time eql) | `src/proto.zig` | Auth timing oracle |
| Empty, <32 B (`proto.min_psk_bytes`, `error.PskTooShort`), and CR/LF PSK refusal on both sources | `loadPsk` / header-safety gate `src/main.zig` | Unauth service, online brute force, header corruption |
| PSK file mode gate (world-readable refused, group-readable warned) | `loadPsk` `src/main.zig` | Local PSK theft |
| Mount zeros `RLIMIT_CORE` (fail-closed), X-fills `MODELFS_PSK_VALUE` in place, `secureZero`s on teardown | `disableCoreDumps` / `scrubPskEnv` `src/main.zig` (`cmdMount`) | Closes [R8](#r8-crash-time-psk-spill-mitigated) (residual: live process memory) |
| Listeners use `SO_REUSEADDR` only, never `SO_REUSEPORT` | `src/peer.zig` (+ regression test) | B2/S: co-tenant daemon silently splitting connections |
| Sealed memfd PSK handover, zeroed on decode, state fd closed immediately, core dumps disabled & env scrubbed in new image | `sys.memfdSealed` `src/sys.zig`, `readStateFd` `src/handover.zig`, `cmdHandover` `src/main.zig` | B4/I: PSK off argv, disk, and `/proc/<pid>/fd` |
| `HF_TOKEN` env/file only, <=4096 B, core dumps off during pull, `secureZero` on exit, hop-1 only | `loadToken` `src/hf.zig`, `cmdPull` `src/main.zig`, `fetchNoRedirectLeak`/`fetchWithTimeout` `src/httpfetch.zig` | B6/I: argv, core dump, post-exit, and CDN redirect leaks |

### Attribution

| Control | Location | Covers |
|---|---|---|
| Source-attributed 401/405 logging capped at 1/`auth_warn_min_gap_ms` (1 s); exact `http_unauthorized`/`http_405`/`http_malformed` totals (incl. CRLF-less/method-less heads) | `handleConn` `src/peer.zig` | Closes [R9](#r9-rejected-request-anonymity-mitigated) (residual: <=1 source/window under flood) |
| Failure-only event logs + tick counters (`http_ok`, `http_unauthorized`, `http_5xx`, `http_malformed`, `http_dropped`, `http_405`, `probe_err`, `lease_err`, `meta_err`, `bytes_to_peer`, `http_us`, `md_us`) | `src/peer.zig`, `logStatsTick` `src/fuse_fs.zig` | Auth/probe/malformed/saturation/origin/EIO/serving visibility |
| Two-axis `status.json` retirement: dead pid or live pid stale >120 s; `statusAgeSecs` prefers `boot_s` (`CLOCK_BOOTTIME`), then `mono_s`, then `now_s` (future monotonic = stale) | `statusJson` `src/fuse_fs.zig`; `pidAlive` `src/sys.zig`; `max_status_age_secs`, `statusAgeSecs`, `liveDaemon` `src/main.zig` | Crash leftovers, post-reboot pid reuse, hung daemons |

### Path containment

| Control | Location | Covers |
|---|---|---|
| `relOk` on every external path (FUSE ops & readdir, peer HTTP, CLI pin/pins/unpin/verify/dupes) | `src/proto.zig`; `src/peer.zig`, `src/fuse_fs.zig`, `src/main.zig` | B1/B2/E traversal + log/terminal/display spoofing via `containsControl` (C0, DEL, UTF-8 C1, Default_Ignorable incl. U+2028/U+2029, bidi/zero-width, variation selectors, BOM, soft hyphen, Mongolian FVS4, shorthand controls, tags, VS17-256); FUSE `readdir` omits same names |
| Centralized `.cluster` hide on FUSE, peer HTTP, CLI pin/pins/unpin/verify/dupes | `relIsCluster` `src/proto.zig`; `resolveRel` `src/fuse_fs.zig`; `handleConn` `src/peer.zig`; `cmdPin`/`cmdPins`/`cmdVerify`/`cmdDupes` `src/main.zig`; `Store.walkPins` `src/store.zig` | Lease exposure/mutation, lease hydration, control-plane pin/verify/dupes |
| Printable gate on echoed lease names/ids and `status` text table (post-`v0.27.0`); `cmdPeers` filters undialable/bad-id leases | `proto.displayName`/`proto.shownOr` `src/proto.zig`; `printStatusCell`/`cmdPeers` `src/main.zig`; `src/discover.zig` | Log/terminal injection; undialable peers in listings |

### Local filesystem hardening

| Control | Location | Covers |
|---|---|---|
| FUSE create/mkdir/chmod modes masked to perm bits (strips setuid/setgid/sticky) | `clientCreateMode` `src/fuse_fs.zig` (`mf_create`, `mf_mkdir`, `mf_chmod`) | B1/E special-bit executables |
| `O_NOFOLLOW` on origin/cache data opens, `status.json`, lease reads, staged writes; origin intermediates lstat-refused (`originIntermediatesOk` `src/store.zig`, `[Unreleased]`) | `src/sys.zig`, `src/discover.zig`, `src/store.zig`, `src/fuse_fs.zig`, `src/main.zig` | Symlink redirection fails closed |
| `O_NOFOLLOW` on FUSE chmod, readdir, statfs (no lstat-then-follow; `statOrigin` lstat + `mf_open` rejects `S_IFLNK`); `fchmodat(AT_EMPTY_PATH)` fallback on `EOPNOTSUPP` (musl)/`ENOSYS`/`EINVAL` (`chmodFallbackErrno`) | `sys.chmod`/`sys.opendirNoFollow`/`sys.statfsNoFollow`; `mf_chmod`/`mf_readdir` `src/fuse_fs.zig`; `originStatfs` `src/store.zig` | B1/E symlink chmod/list/df-leak; musl pre-6.6 compatibility |
| Owner-only modes: cache data 0600, cache root and `data/`/`meta/`/`pin/` dirs 0700, sidecars/pins/`status.json` 0600, pulled weights 0600 (`.part` fchmoded on fd), leftover looser modes tightened; `fchmod`/`mkdirAll` failures fail closed (`[Unreleased]`: `writeFileFull` `src/sys.zig`, `tightenCacheDir`/`openCacheUnlocked`/`setPin` `src/store.zig`, `replaceVerifiedPath` `src/update.zig`) | `cache_data_mode`/`cache_dir_mode`/`openCache`/`ensureLayout`/`tightenCacheDir`/`setPin` `src/store.zig`; `writeFileOwnerOnly` `src/sys.zig`; `pull_file_mode`/`stagePartial` `src/hf.zig` | B1/I cache privacy; B6/I pulled weights (R10; pull dirs 0755, skipped pre-existing files unchanged) |
| Disk-cull walk uses lstat, skips non-regular files, caps depth, samples leading-dot `relOk` names | `walkData` `src/store.zig` | B1/E symlink punch escape; B1/D hidden-file watermark bypass |
| Cull punch requires recency-idle and `xfer == 0` (`xfer` held across peer `/data` hydrate/send and FUSE `readCache`) | `punchPiece`/`xfer` `src/store.zig` | Punch-vs-in-flight-read zero-hole race |
| Cache identity dropped on origin unlink/rename even on ENOENT FUSE retries | `Store.unlinkOrigin`/`Store.renameOrigin` `src/store.zig` | Deleted-file bytes surviving same-size recreate |
| Handover req 0600 durable (`O_NOFOLLOW \| O_NONBLOCK`), ack 0600, req unlinked only on consume; CLI timeout leaves req, discards ack (`cmdReload` `[Unreleased]`) | `writeFileOwnerOnlyDurable`/`writeFileOwnerOnly` `src/sys.zig`; `onUsr2`/`execHandover` `src/fuse_fs.zig`; `cmdReload`/`cmdHandover` `src/main.zig` | B4/T, B4/E symlink/tamper defense |

### Piece integrity

Per-piece blake3 closes [R2](#r2-peer-served-piece-integrity-mitigated) (subject to its residuals):
- Digests recorded on admit for origin fills, verified peer fills, and write-throughs (`piece.digest` `src/piece.zig`, `Store.hashes` `src/store.zig`).
- Peer fills require a trusted digest and verify before admit (`expectedHash` `src/store.zig`, `hydratePiece` `src/fuse_fs.zig`).
- Cached bytes verified before every `/data` serve with generation-guarded self-heal (`verifyRange` `src/peer.zig` via `Store.verifyExpect`/`Store.healPieceIfGen` `src/store.zig`: clears mark only if `(writes, heal_gen)` and geometry still match).
- Manifests published to origin on close (`Store.publishManifest`), audited on demand via `modelfs verify <rel>` (`cmdVerify` `src/main.zig`), tracked by `fill_err_verify` and `serve_verify_fail`.

### Input parsing and resource bounds

- **Bounded parsing**: overflow-safe size/range parsers, suffix ranges rejected, bounds-checked URL decode (`src/proto.zig`); fixed head buffers (16.5 KiB server for triple-encoded `PATH_MAX` + full bearer + framing; 8 KiB client); 10 s head + length-scaled body deadlines (`readHeadFullDeadline`, `haveFromHeadDeadline`, shared body reader `src/peer.zig`); 16 MiB `/have` cap enforced on both `serveHave` (before `get()`) and client (`havePut` pins 32 entries), 512 MiB generic cap; exact 3-digit HTTP status (`httpStatusIs` `src/proto.zig`, rejects `2000`/`4040`); 206 `Content-Length == Content-Range` (`checkRangeReply`); `X-Piece-Size: 0` refused.
- **Fuzz harnesses**: cover request heads/replies (auth/path/range, 206 binding, `HaveBits.hasPiece`), lease JSON, URL codec pair, FUSE path gate, `relOk`, `parseV4` diffed vs libc `inet_pton`, sidecar header, manifest codec, handover state/req/ack, CLI flags, `status.json` liveness (`src/{peer,proto,discover,fuse_fs,store,piece,handover,main}.zig`), sharing one seed framing helper (`src/fuzzcorpus.zig`, so `Smith.slice` feeds codec bytes).
- **Lease validation**: expired/corrupt/self/invalid-`validId` skipped (`Catalog.refresh` `src/discover.zig`), hostname fallback at publish, `--advertise` dotted-quad only, `--seed` resolved once at mount (`buildSeeds` `src/main.zig`); lease-learned dials additionally pass `isLeaseDialableHost` (`src/sys.zig`, `pushPath` `src/discover.zig`, `[Unreleased]`).

| Control | Location | Covers |
|---|---|---|
| 16 inbound handlers (atomic claim-then-check) + <=16 outbound probe workers/fill (`@min(todo, Server.max_inflight)` in `fillFromPeers`) over 32-entry path dedupe registry (`Catalog.probe_inflight_cap`/`probeTryClaim`; `.overflow` probes unclaimed on any non-`.busy` result, not a wire cap) | `Server.max_inflight` `src/peer.zig`; `Catalog.probe_inflight_cap` `src/discover.zig` | Per-fill thread/connection cap |
| Socket timeouts: 30 s steady-state, 15 s dial, 10 s head, length-scaled body | `src/peer.zig` | Stalled-peer slot retention |
| Range clamped to file size; single reusable piece hydration buffer | `serveData`, `hydrateRange` `src/peer.zig` | Attacker-driven range allocation |
| Regular-file gate on `/have` and `/data` (non-regular -> 404, not 502) | `originRegular` `src/peer.zig` | Non-regular paths driving cache writes / wrong 502s |

### CLI gates

Refuse rather than silently ignore (`parseArgs` and command entry points, `src/main.zig`):
- **Scope**: mount-only flags refused outside mount/config (`rejectOutsideMount` sharing `mountScope` with `MODELFS_ID`); `--all` dupes-only, `--revision`/`--dest` pull-only (`rejectOutsideCommand`).
- **Shape**: positional arity (exit 2), percentages 0..100 (`parsePercent`), watermark order (`cull.ordered`).
- **Error channel**: JSON mode emits one bounded (512 B + fixed fallbacks, secret-free) `{"error":...}` on last stderr line via `diagKind` (`usage` exit 2, `failed` exit 1).
- **Paths**: `--origin` must be existing dir for mount/peers/verify/dupes/pull (`resolveOriginDir`); regular file at cache/mountpoint refused (`ensureDirReal`); origin/cache overlap refused at mount (`pathsOverlap`).
- **Addresses**: port 0 refused on `--listen`/`--advertise`/`--seed`; `0.0.0.0`/`255.255.255.255` refused on `--advertise`/`--seed` (`isDialableHost`).
- **Secrets/env**: `MODELFS_PSK_VALUE` exclusive with `--psk`/`MODELFS_PSK` on mount and (post-`v0.27.0`) config (`ConflictingPsk`); inline PSK <=`proto.max_psk_bytes`; empty path/mount flags refused (`refuseEmpty`); `MODELFS_*` whitespace-trimmed (whitespace-only `MODELFS_PSK_VALUE` refused); unknown `MODELFS_*` refused (`checkKnownEnv`).

### Build hardening

| Control | Location | Covers |
|---|---|---|
| PIE, PIC, stack canaries/probes, full RELRO, BIND_NOW, NX stack, no RPATH/RUNPATH, stripped DWARF (non-Debug), `build_id = none`, gate `-Dsanitize-c=full` leg (post-`v0.27.0`) | `exe.pie`, `exe_mod.pic`, `stack_protector`, `stack_check`, `link_z_relro`, `each_lib_rpath`, `build_id`, `strip`, `checkHardenedElf`, `sanitize_c` (`build.zig`); `assert_static_elf` (`scripts/lib.sh`); `scripts/check.sh` | B5: fixed address, unguarded stack, lazy binding, exec stack, leaked `-L`/`DW_AT_comp_dir`, random build-id |

### Release and binary replacement

| Control | Location | Covers |
|---|---|---|
| `--repo` held to `owner/name` (<=100 B/side, no `://`, second `/`, `.`/`..`) | `validRepo`/`repoPartOk`/`releaseApiUrl` `src/update.zig` | B7 endpoint/path/query injection |
| All remote URLs (`browser_download_url`, `--check` page) must be `https`, no userinfo/whitespace, host `github.com`/`*.github.com`/`*.githubusercontent.com` | `trustedGithubUrl`/`hostTrusted` `src/update.zig` (`decide`, `cmdUpdate`) | B7/S rejects `github.com.evil.com`, `evil@github.com`, `http://api.github.com`, redirect hijacks |
| Asset SHA-256 == exact asset sidecar line (`  ` or ` *` separator) | `parseChecksum`/`checksumMatches`/`decide` `src/update.zig` | B7/T transit/truncation/file swap (not R11) |
| Byte caps (`BodyTooLarge`), fetch deadlines (`fetchWithTimeout` `src/httpfetch.zig`, `assetFetchTimeout` 30 s + 1 MiB/s -> `FetchTimeout`), `.current`/`.ahead` short-circuit | `max_json_bytes`/`max_sums_bytes`/`max_asset_bytes` (`fetchUrl`), `decide` `src/update.zig` | B7/D memory/hang/unnecessary download |
| Staged 0755 `O_EXCL|O_NOFOLLOW|O_NONBLOCK` + fsync write + `verifyHardenedElf` (post-`v0.27.0`) before atomic rename onto `/proc/self/exe`; unlink on failure | `replaceVerifiedPath` `src/update.zig`, `verifyHardenedElf` `src/elf_check.zig` (no `writeFileExec` on this path) | B7/T atomic install, symlink block, rejects non-ELF/unhardened (`UnverifiedElf`; hardened malicious publisher binary still passes, R11) |
| `GITHUB_TOKEN` env-only, trimmed, CR/LF & >`max_token_bytes` refused, hop-1 privileged header only, `disableCoreDumps` + `secureZero` | `githubBearer` `src/update.zig`, `fetchNoRedirectLeak` `src/httpfetch.zig`, `cmdUpdate` `src/main.zig` | B7/I argv, redirect, core-dump, and memory leaks |
| Handover ownership & `SIGUSR2` gate unchanged post-update | `handover.reqOwnerOk` `src/handover.zig`, `onUsr2`/`execHandover` `src/fuse_fs.zig` | B4 cross-uid exec blocked |

### Recovery plane (NAS units and root wrappers)

| Control | Location | Covers |
|---|---|---|
| Destructive restore gated on `--execute` (default prints plan, exits 0) | `dr_pool_restore.sh`, `dr_point_restore.sh` (`modelfs-pool-restore`, `modelfs-point-restore`) | B8/E accidental data loss |
| `-`-leading operands refused; mounted target requires `--force`; point restore requires >=1 `--copy`, refuses abs/`..` paths and existing clone/mountpoint | `dr_pool_restore.sh`, `COPY_PATHS`/clone checks in `dr_point_restore.sh` | B8/E option injection, live-export overwrite, stale clone reuse |
| Unset `MF_OFFSITE_DATASET` fails closed; placeholders flagged | `check_offsite.sh`, `PLACEHOLDERS` `scripts/backup_config.sh` | B8/R blessing production as offsite |
| Pull/alarm fail-loud: `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ConnectTimeout=30`, finite `TimeoutStartSec`, `Requires=zfs-import.target`, `OnFailure=notify-admin@%n.service` | `scripts/nas/syncoid-models.service`, 5 timers, `notify-admin@.service` | B8/D silent hang/stop |
| Sandboxed alarm/notifier units (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`); `syncoid-models.service` drops `ProtectHome` for `/root/.ssh`; `modelfs-drill.service` has no `PrivateTmp=` (`[Unreleased]`, see B8 drill note) + `UMask=0077` for `CAP_SYS_ADMIN` | `scripts/nas/*.service` | B8/E least privilege where ZFS/SSH allow |
| Monthly snapshots `zfs hold`-tagged after every pull (missing hold fails unit) | `scripts/hold_monthlies.sh`, `ExecStartPost` in `syncoid-models.service` | B8/D accidental `destroy -r` of pool-loss copy |
| UTC-pinned snapshot cadence (`TZ=UTC`, `OnCalendar=... UTC`) | `scripts/nas/drop-ins/sanoid.service.d/tz.conf`, timer `OnCalendar` | B8/D DST gaps/doubles |
| Gate blocks `MODELFS_` knobs, `ExecStart` secrets, and `/tmp` payloads in NAS units and drop-ins | Scan markers in `scripts/check.sh`, tested by `scripts/test_nas_unit_policy.sh` | B8/S, B8/I |
| Installed units 0644, `usr/local/sbin` wrappers 0755; `sanoid.conf` installed via `mv -nT`, drop-ins preserved | `copy_one` `scripts/install_nas_backup.sh` | B8/T tampering and config clobber |

### Single points of failure, named honestly

- **PSK on B2**: sole auth/membership/read barrier; loss requires manual cluster-wide redeployment.
- **`relOk` + `relIsCluster`**: sole external path containment across FUSE (`resolveRel`), peer (`handleConn`), CLI (`cmdPin`/`cmdVerify`/`cmdDupes`); any new entry point omitting them breaks containment.
- **GitHub release publisher on B7**: digest, sidecar, and asset all come from one publisher account; compromise or mistake is indistinguishable to `modelfs update`.
- **SSH key / local log on B8**: `StrictHostKeyChecking=yes` pins the NAS host key (`scripts/nas/syncoid-models.service`), but one SSH key still copies the whole origin without dataset-subset limits or post-recv verification ([R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream)); one local log file is the sole drill evidence ([R14](#r14-recovery-alarms-trust-local-files-nothing-checks)).

---

## Gaps

Ranked by exploitability x impact.

### R1: plaintext transport with inline credentials

**Unmitigated.** Every peer request sends `Authorization: Bearer <psk>` in cleartext (`src/peer.zig`) and streams pieces unencrypted (`streamRange` `src/peer.zig`). Any on-path host (same L2, router, ARP spoofer) reads weights and captures the PSK.

### R2: peer-served piece integrity (mitigated)

Per-piece blake3 ships across admit, serve, and audit:
- Admitted pieces (origin fill, verified peer fill, write-through) record blake3 (`finishPiece`/`completeFill` `src/store.zig`). Writers and full readers publish manifests under `.cluster/manifests/` (`Store.publishManifest`); readers load them as trust references (`expectedHash`).
- Peer fills without a trusted digest fall back to origin; mismatched peer bytes are discarded unmarked and refilled from origin (`hydratePiece` `src/fuse_fs.zig`, `fill_err_verify`).
- `/data` serves re-verify cached bytes (`verifyRange` `src/peer.zig`, `serve_verify_fail`) and self-heal on mismatch via generation-checked `Store.healPieceIfGen` (`src/store.zig`); `modelfs verify <rel>` (`cmdVerify` `src/main.zig`) audits and heals on demand.
- **Residuals**: (1) local FUSE reads do not re-verify per read (wait for `verify` or peer serve); (2) manifest-less files (external writes / legacy pre-upgrade cache) fill origin-only and serve cached pieces unverified until a full origin read publishes a manifest (transient NFS negative-cache load failures retry after `manifest_retry_ms` in `expectedHash` `src/store.zig`); (3) origin tampering (B3) can forge manifests; (4) local sidecar tampering remains [R7](#r7-cache-artifacts-trusted-without-verification).

### R3: static shared PSK, no rotation or revocation

**Operational only.** One permanent cluster credential (`loadPsk` `src/main.zig`), no expiry or node identity. The 32-byte floor (`proto.min_psk_bytes` `src/proto.zig`) prevents guessable secrets, but node compromise = cluster compromise and departure requires manual cluster-wide rotation.

### R4: trivial peer-service saturation

**Partially bounded.** The 16-slot global cap (`src/peer.zig`) is not per-source and slots are claimed pre-auth. Sixteen cycling connections holding the 10 s head deadline plus up to 10 s pre-auth body drain (`drainDeclaredBody`: 64 KiB / 10 s) starve all cluster peer fills, degrading every node to origin speed.

### R5: lease poisoning enables PSK capture

**Partially mitigated (`[Unreleased]`).** Origin write access (gated only by NFS ACLs) lets an attacker publish `<origin>/.cluster/<id>.json` with their IP and high `mbps`; victims dial and send the plaintext Bearer PSK (`src/discover.zig`, `src/peer.zig`), converting origin write into cluster PSK compromise. `isLeaseDialableHost` (`src/sys.zig`, in `pushPath` `src/discover.zig`) now refuses lease-learned link-local (incl. `169.254.169.254` metadata), multicast/reserved, CGNAT, and documentation/benchmark ranges before any dial, and `clampEwma` caps the planted `mbps` prior at 1 TB/s — but a planted unicast LAN IP still captures the PSK. Same handoff via poisoned DNS/`/etc/hosts` for `--seed HOST` at mount (`buildSeeds` `src/main.zig`, operator `isDialableHost` only).

### R6: authenticated amplification and cache littering

**Bounded only by cull watermarks.** Any PSK holder can request arbitrary ranges of arbitrary origin files: `/data` forces origin stats + full-piece origin pread + NVMe write (`hydrateRange` `src/peer.zig`); `/have` forces origin stat + cache-entry load (unless bitmap >16 MiB -> 500 without opening entry). Culling evicts litter eventually, but cannot stop continuous churn and NFS amplification.

### R7: cache artifacts trusted without verification

**Not prevented.** `meta/*.pieces` bitfields control which holes read as zeros vs hydrate (`src/store.zig`). A local writer or daemon-uid malware can flip bits to feed zeroed weights or plant `pin/` markers to block culling; daemon performs no cryptographic check on its own cache metadata.

Closed crash windows (not part of remaining gap): size-change and same-size rewrite wipes (mtime/ctime/ino, with `st_ctim` in v2 `OriginId` trailer `src/store.zig`, catching `cp -a`/`rsync -t` since `utimensat` cannot rewind ctime; overflowed stamps pin at bounds via `normalizeStamp` `src/store.zig` `[Unreleased]`) persist to sidecars; unlink/rename drop cache identity even on ENOENT FUSE retries (`Store.unlinkOrigin`/`Store.renameOrigin`); replayed FUSE `truncate` converges as a no-op (`Store.applyTruncate` `src/store.zig`, `truncateWithClose` `src/fuse_fs.zig`).

### R8: crash-time PSK spill (mitigated)

Mount zeros `RLIMIT_CORE` (`disableCoreDumps` `src/main.zig`, aborts on failure), X-fills `MODELFS_PSK_VALUE` in place (`scrubPskEnv`), and `secureZero`s memory on teardown. Residual: live process memory.

### R9: rejected-request anonymity (mitigated)

401 and 405 log source address at <=1/s (`claimAuthWarn`/`claimMethodWarn` `src/peer.zig`); scanner noise counts in `http_malformed`/`http_405`. Residuals: no per-source audit of successful requests; multi-source flood logs <=1 source/window.

### R10: pulled origin artifacts land owner-only (mitigated)

**Mitigated for newly pulled files.** `stagePartial` (`src/hf.zig`, via `openPartial` in `fetchOne`) opens `<name>.part` `O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_NONBLOCK` at `pull_file_mode` 0600 and `fchmod`s the fd to 0600 before streaming; atomic `rename` keeps 0600, matching cache (`cache_data_mode`/`cache_dir_mode` `src/store.zig`, `writeFileOwnerOnly` `src/sys.zig`).
- **Residuals**: destination dirs remain 0755 (`sys.mkdirAll`, names listable); same-size pre-existing files are skipped without re-moding (`pull` `src/hf.zig`) — since `[Unreleased]` an LFS-listed file is skipped only when `presentMatchesListed` (`src/hf.zig`) hashes on-disk bytes to the listed `oid` (wrong bytes refetch), while non-LFS files keep the size-only skip; NFS export rules still grant owner/root hosts access; operator-copied origin files keep their mode. Path containment holds via `relOk` + `relIsCluster` in `parseTree` and `cmdPull`.

### R11: self-update trusts the publisher, not just the bytes

**Not mitigated.** `decide` (`src/update.zig`) verifies asset SHA-256 against `SHA256SUMS` from the same GitHub release on the same host (proves transit consistency, not publisher identity). Compromised maintainer account, leaked upload token, edited release, or GitHub-side compromise installs cleanly with no detached signature, offline pinned digest, transparency log, or confirmation, handing the replacement binary the live FUSE session, listen sockets, and PSK (B7, B4). Existing bars (platform TLS, `trustedGithubUrl`, SHA-256, `verifyHardenedElf` `src/elf_check.zig` post-`v0.27.0` rejecting non-ELF/unhardened bytes as `UnverifiedElf`, and opting out of `modelfs update`) still allow a hardened malicious binary from a compromised publisher; closing R11 requires signature or pinned-digest verification.

### R12: self-update replaces the installed binary and triggers handover

**No mitigation beyond filesystem perms and hardened-ELF bar.** `replaceExecutable` (`src/update.zig`) resolves `/proc/self/exe`, verifies `verifyHardenedElf` (`src/elf_check.zig`, post-`v0.27.0`) in `replaceVerifiedPath`, and renames at 0755; `cmdUpdate` then drives `cmdReload` (`liveDaemon` on `status.json`) handing the new image the FUSE session, peer sockets, and PSK. Requires operator run and write access to the binary's directory, but directory-writable installs (`~/bin`, world-writable `/usr/local/bin`) let any local uid hijack it; neither pre-replace binary hash nor post-install digest is recorded ([B7/R](#b7-cli-to-github-releases-self-update)).

### R13: replica pull authenticates with one key and verifies nothing in the stream

**Partially mitigated.** `syncoid-models.service` pulls the entire origin over root SSH (`/root/.ssh`, `MF_SYNCOID_SRC`/`MF_SYNCOID_DEST`, `--recursive`). ZFS checks stream framing, not sender identity beyond SSH pinned-host-key auth (`StrictHostKeyChecking=yes`), dataset subset, or post-recv contents; compromised NAS with valid host key, poisoned `known_hosts` accepted by an operator, or rewritten drop-in plants datasets restored by later `modelfs-pool-restore --execute`. Existing controls ([Recovery plane](#recovery-plane-nas-units-and-root-wrappers)): `BatchMode=yes`, `StrictHostKeyChecking=yes` (pinned `known_hosts`), `ConnectTimeout=30`, unit sandbox, pull direction, held monthlies. Intended host hardening (dedicated replica user key overriding `MF_SYNCOID_SRC` placeholder via drop-in) is operator-applied.

### R14: recovery alarms trust local files nothing checks

**Not prevented.** `check_drill_log.sh` parses the newest measured record in `/var/log/modelfs-drill.log` (UTC stamp, `@` snapshot, `ok`, `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`; bare stamp+`ok` and trailing non-records are skipped); `check_offsite.sh` and `dr_restore_drill.sh --age-only` read `zfs list` and that log without checking owner or mode. A writable local uid appending a full-shaped forged record silences backup alarms (removing the file triggers the alarm, so appending is cheaper). Same local-only trust applies to `dr_pool_restore.sh`'s restore log.

### Closed: `status.json` world-readable at the cache root

Created 0600 (`writeFileOwnerOnly` `src/sys.zig`), leftover 0644 tightened on next publish; other uids fail `modelfs status` with EACCES (residual: daemon uid can ptrace live secret).

---

## Abuse cases

Preconditions: 1-5 require PSK (curious/compromised node or R1 wire capture); 6 requires cache-dir write; 7 requires daemon uid (cache write + signal); 8 requires local uid on pull node or NFS export read; 9 is a compromised/hostile GitHub publisher; 10 requires write access to the binary's install directory; 11 requires NAS/replica `known_hosts`/drop-in control; 12 requires append access to `/var/log/modelfs-drill.log`.

1. **Bulk weight exfiltration**: probe paths (`replyOriginStat` `src/peer.zig`: 404 absent vs 400 over-long vs 502 origin-broken), then `GET /data?path=<rel>` with successive `Range` headers via sendfile (`streamRange` `src/peer.zig`) at line rate with no quota, rate limit, or audit trail.
2. **Silent model poisoning (closed)**: hostile `/data` bytes fail digest verification (`hydratePiece`, `fill_err_verify`) and refill from origin. Pre-upgrade legacy poison serves until a manifest appears (`modelfs verify` clears it); at-rest corruption caught at serve time is refused and self-healed.
3. **Route hijack for interception**: publish lease with attacker unicast IP + high `mbps` (`src/discover.zig`; lease-learned link-local/metadata/non-unicast ranges refused by `isLeaseDialableHost` `src/sys.zig` `[Unreleased]`, planted priors clamped by `clampEwma` `src/discover.zig`) or poison DNS/`/etc/hosts` for `--seed HOST` (`buildSeeds` `src/main.zig`); victims dial and transmit PSK, exposing and allowing selective alteration of traffic.
4. **Cluster slowdown**: hold 16 handler slots with idle connections (R4) or issue uncached wide-range `/data` requests to amplify NFS origin load (R6), degrading mount reads without auth errors.
5. **Cache-disk exhaustion**: fetch distinct large ranges continuously to churn NVMe and evict useful pieces; `cullLoop` (`src/fuse_fs.zig`) fights back, while pinned files and active transfers stay exempt (`cullOne`, `punchPiece` `xfer` guard, `src/store.zig`).
6. **Pin junk against cull, locally**: `modelfs pin <rel> --origin <dir>` (`cmdPin` `src/main.zig`) writes `cache/pin/` with `relOk` + `relIsCluster` and no daemon/PSK (exits 2 before creating cache dirs if `--origin` and `MODELFS_ORIGIN` are both absent). Any uid able to write cache dir + name an origin (or plant files directly in `pin/`) makes chosen paths uncullable, compounding case 5 (`.cluster` refused).
7. **Local process replacement & PSK extraction via handover**: daemon-uid (or root) process writes `<cache>/update.req` naming an arbitrary executable (`handover.reqOwnerOk` `src/handover.zig` blocks other uids) and sends `SIGUSR2` (`cmdReload` `src/main.zig`, `onUsr2` `src/fuse_fs.zig`). `execHandover` clears `CLOEXEC` and `execve`s replacement binary with sealed memfd, letting it read PSK (`readStateFd` `src/handover.zig`) and inherit FUSE fd + peer sockets even with `kernel.yama.ptrace_scope` restricted.
8. **Reading pull directory listings & pre-existing origin files locally**: newly pulled weights are 0600 (`stagePartial` `src/hf.zig`, [R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)), but another uid (or NFS-admitted host) without PSK/mount access can list 0755 destination dirs (`sys.mkdirAll` in `fetchOne`) and read pre-existing/operator-copied looser-mode origin files skipped without re-moding (`pull` `src/hf.zig`; `[Unreleased]` LFS-listed same-size files hash-verify via `presentMatchesListed` before skip, non-LFS keep size-only skip).
9. **Shipping malicious code via trusted release**: compromised GitHub publisher uploads an attacker-built hardened binary + matching `SHA256SUMS`; `trustedGithubUrl`, `decide` (`.replaced`), and `verifyHardenedElf` (`src/elf_check.zig`, post-`v0.27.0`) pass, overwriting `/proc/self/exe` at 0755 (`replaceVerifiedPath` `src/update.zig`) and triggering handover with live FUSE session, peer sockets, and PSK; no installed digest is recorded ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes), [R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover)).
10. **Owning a directory-writable install**: local uid able to write the binary's directory overwrites `modelfs`, writes `update.req` (passes `handover.reqOwnerOk` as same uid), and takes over live FUSE fd, listen sockets, and memfd PSK without ptrace. Non-writable installs restrict this chain to case 9.
11. **Poisoning replica, then restore**: compromised NAS or tampered replica `/root/.ssh/known_hosts` / `MF_SYNCOID_SRC` drop-in feeds attacker datasets to `syncoid-models.service` (`--recursive`, `ExecStart`), stored as authoritative ([R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream)) and promoted to origin on `modelfs-pool-restore --execute`.
12. **Silencing backup alarms**: local NAS uid appending one full-shaped forged record (stamp, `@` snapshot, `ok`, `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`) to `/var/log/modelfs-drill.log` keeps `check_drill_log.sh` green for 35 days without running drills/offsite checks ([R14](#r14-recovery-alarms-trust-local-files-nothing-checks)); `notify-admin@.service` never fires.

**Closed:** cross-uid `status.json` read (0600); cross-uid cache read/listing (0600 files, 0700 dirs tightened on `ensureLayout`); cross-uid read of freshly pulled origin weights (0600 `stagePartial`, R10; dirs stay 0755 and pre-existing files keep mode).

**Client-side enforcement trust: none.** Server validates path, method, range, and auth independently. Clients use peer bitmaps solely for routing (`Catalog.havePut` `src/discover.zig`, 2 s TTL on hits and healthy 404s; stale hits fall back, stale misses expire in 2 s, connection failures never cached); bad peer data is caught by digest verification (R2), and `X-Piece-Size` mismatch discards the answer.

---

## Response readiness

- **Audit trail**: per-node journald logs failure-only events -- source-attributed 401/405 (<=1/s), failed fetches (`ip:port`), origin errors (per-request on peer HTTP; edge-triggered via `Store.noteOriginIo` for FUSE origin I/O and discovery ticks), pin/unpin changes, handover events (`updated pid {d}`, exec/restore errors, pre-init signals; unopenable requests silent), membership changes (`cluster peers N -> M`). Tick counters add `http_ok`, `bytes_to_peer`, `http_405`, `http_us`, `md_us`, `lease_err`, `meta_err`, `http_dropped`; `status.json` exposes lifetime aggregates, `origin_down`, `now_s`, `mono_s`, `boot_s` (`logStatsTick` and status write, `src/fuse_fs.zig`). Missing: persistent centralized audit and per-client logging of successful requests. Recovery plane logs one local line per drill/restore (`/var/log/modelfs-drill.log`, `/var/log/modelfs-pool-restore.log`) and one local `logger` line on `OnFailure=` -- no remote copy or per-run identity.
- **Vulnerability handling**: [SECURITY.md](../SECURITY.md) names `v0.29.0` as current (fixes land on `main` and ship as next tag, no backports) and specifies private email intake (no public issues; GitHub private vulnerability reporting is not enabled, nothing tracks email receipt).
- **Compromise recovery**: [recovery.md](recovery.md) covers PSK regeneration and cache wipes before remount after rollback; `modelfs verify <rel>` detects and clears post-upgrade poison once manifests exist.
- **Undocumented bad-self-update incident**: `modelfs update` overwrites `/proc/self/exe` and hands over a live mount, but nothing documents identifying running image bytes (`modelfs version` prints version, not digest), rolling back, or revoking a bad release; belongs with R11/R12.

This document intentionally omits gap redesigns; sec-review passes guided by the risk ranking own fixes.
