# Threat model

| Field | Value |
|---|---|
| Status | Living document; describes `src/` and the shipped NAS units and wrappers as of the date below |
| Last reviewed | 2026-12-08 |
| Covers | modelfs daemon (`mount`) and CLI as of `v0.27.0` plus the post-tag `main` drift recorded below, peer HTTP protocol, lease discovery, FUSE surface, handover IPC, Hugging Face pull, GitHub release self-update, and the shipped NAS snapshot/replica/drill/offsite plane (`scripts/nas/`, the restore and alarm wrappers) |
| Security owner | Unassigned |
| Review cadence | Unassigned; re-verify against `src/` after any protocol, auth, or listener change |

ModelFS is a single-binary FUSE cache for LLM weights with a plaintext peer-to-peer HTTP tier,
bound to all interfaces, guarded by one static pre-shared key per cluster. This document names
what can be attacked from outside the node, what it costs, and which controls exist. Findings
point at code; fixes belong to sec-review passes, not here.

Every claim below cites a file and symbol. When code moves, re-verify the citation before
trusting the row. Boundaries B1 to B7 are the daemon and CLI; B8 is the shipped recovery plane
(`scripts/nas/` and the restore and alarm wrappers), which runs on the origin host rather than
inside the binary.

**Post-`v0.27.0` drift on `main` (reviewed 2026-12-08, not yet a tagged release).** The
controls below shipped after the `v0.27.0` tag this model last fully covered; each is recorded
where it lands in the tables and text that follow, with the tag baseline kept distinct so a
`v0.27.0` deployment is not credited with a control it does not have:

- `config` joins `mount` in the PSK-source exclusivity refusal: `MODELFS_PSK_VALUE` combined
  with `--psk`/`MODELFS_PSK` is refused on `config` as well as `mount` (`mountScope`,
  `ConflictingPsk` in `parseArgs`, src/main.zig), so `config` cannot print a resolved
  `psk_file` beside an inline value `mount` would never start with.
- Handover state blobs must satisfy the mount-knob subset at decode (`checkKnobs`,
  src/handover.zig): nonzero piece/listen port, id within `discover.validId`, and
  dialable dotted-quad advertise/seed addresses with nonzero ports (`error.BadKnob`),
  so a tampered blob fails at the memfd read instead of after layout (B4).
- `modelfs update --check` combined with `--reload` is refused as a usage error
  (`cmdUpdate`, src/main.zig) instead of silently taking the reload branch.
- The `status` text table gates string keys/values through `proto.displayName`
  (`printStatusCell`, src/main.zig), matching the peers listing, so a forged
  `status.json` cannot inject a second field line; the JSON passthrough is unchanged.
- `modelfs peers` skips leases whose id fails `discover.validId` and drops
  non-dotted-quad, zero-port, or undialable addresses (`cmdPeers`, src/main.zig), so the
  listing shows only peers the daemon would dial.
- The timed fetch moved to a shared leaf with no URL of its own
  (`fetchWithTimeout`, src/httpfetch.zig; called only from `src/hf.zig` and
  `src/update.zig`, opened only from `cmdPull`/`cmdUpdate`, src/main.zig); the HF token
  file lookup is unified (`loadToken`, src/hf.zig: `HF_TOKEN`, else `$HF_HOME/token`,
  else an absolute `$XDG_CACHE_HOME/huggingface/token`, else `~/.cache/huggingface/token`)
  and the hostname buffer is shared (`discover.hostname`/`copyHostnameId`,
  src/discover.zig).
- Build verification widened: `assert_static_elf` (scripts/lib.sh) now also requires
  `PT_GNU_RELRO`, eager binding, no `DT_NEEDED`, and `DF_1_PIE` on the static release
  binaries, and the gate runs a `-Dsanitize-c=full` leg over the test suite
  (`scripts/check.sh`, `build.zig` `sanitize_c` option); a replayed FUSE create keeps its
  cache entry (`Store.createReplayApplied`/`Store.warmupCreated`, src/store.zig,
  src/fuse_fs.zig), guarded re-stat loops share `Store.raced_attempts_max`
  (src/store.zig), and a poisoned EWMA prior is reset rather than blended forever
  (`Catalog.updateGoodput`/`Catalog.finishFetch`, src/discover.zig).
- `modelfs pins` joins `pin`/`unpin` as a cache-dir entry point (`cmdPins` src/main.zig,
  `Store.listPins`/`walkPins` src/store.zig): read-only, origin-free, creates no layout;
  planted `.cluster`, symlink, non-regular, and non-`relOk` entries are skipped, so the DR
  capture replays only operator pins through `pin` (entry points, B1). Non-UTF-8 pin/peer/
  pull/dupes path fields emit as JSON strings via `jsonStringBytes`/`writeJsonParts`
  (src/main.zig) instead of std.json's byte-array form; `pins` was included after c93d264
  missed it.
- `modelfs update` installs only a hardened ELF: the staged file must pass
  `verifyHardenedElf` (src/elf_check.zig: PIE, full RELRO/BIND_NOW, RW GNU_STACK,
  no RPATH/RUNPATH) inside `replaceVerifiedPath` (src/update.zig) before the
  rename; non-ELF and script bytes are refused as `error.UnverifiedElf` and
  unlinked (B7, R11/R12). A matching SHA256SUMS pair from a compromised release
  account therefore still installs only if the bytes carry the hardening bar.
- Pull/update bearer tokens are sent on the first request only: the shared
  fetch (`fetchNoRedirectLeak` in `fetchWithTimeout`, src/httpfetch.zig) drives
  `client.request` itself, rides the privileged set as an ordinary header on
  hop one, and drops it from every redirect hop whatever host it names. This
  replaces the stdlib behavior the earlier rows credited: Zig 0.17.1's
  `sendHead` never emitted `privileged_headers` (private repos answered
  anonymous) and its strip kept the header on same-parent-domain redirects;
  a bodied request keeps the stdlib path and is unreachable from hf/update
  today (B6/B7).
- The drill-log alarm now requires the measured record, not a bare note
  (`scripts/check_drill_log.sh`): stamp, snapshot (`@`), `ok`, and
  `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`; a forged bare stamp-plus-`ok` line
  no longer silences it, but a full-shaped forged line still does (B8, R14). The drill and
  syncoid units carry finite `TimeoutStartSec` (12 h / 24 h, drop-in overridable) instead of
  `infinity`, pinned by `scripts/test_nas_unit_policy.sh` (B8/D).

---

## Risk-ranked summary

| # | Risk | Boundary | State |
|---|---|---|---|
| [R1](#r1-plaintext-transport-with-inline-credentials) | Plaintext peer transport: the PSK rides every request and weights ride in the clear | network to peer server | **No mitigation** |
| [R2](#r2-peer-served-piece-integrity-mitigated) | A hostile peer's crafted pieces poisoning every cache in the fleet | peer to peer | Mitigated: blake3 verify before admit and before serve |
| [R3](#r3-static-shared-psk-no-rotation-or-revocation) | One static PSK for the whole cluster, no identity, rotation, or revocation; a 32-byte floor (`proto.min_psk_bytes` src/proto.zig) refuses guessable secrets at load but does not add identity or rotation | secrets to code | Operational only |
| [R4](#r4-trivial-peer-service-saturation) | 16 handler slots, held from before auth: 16 slow sockets stall all peer fills | network to peer server | Partially bounded |
| [R5](#r5-lease-poisoning-enables-psk-capture) | Lease poisoning (or a hijacked `--seed HOST`) redirects fetches and captures the PSK | node to origin / DNS at mount | **No mitigation** |
| [R6](#r6-authenticated-amplification-and-cache-littering) | Authenticated amplification: any PSK holder drives NFS reads and NVMe writes on any node | peer to peer | Bounded only by cull watermarks |
| [R7](#r7-cache-artifacts-trusted-without-verification) | Cache bitfields trusted at load, so a tampered sidecar serves hole zeros as data | local user to cache | **Not prevented** |
| [R8](#r8-crash-time-psk-spill-mitigated) | A crash dumping process memory that holds the secret | secrets to code | Mitigated: `RLIMIT_CORE` zeroed at mount |
| [R9](#r9-rejected-request-anonymity-mitigated) | Rejected peer requests leaving no attributable trace | network to peer server | Mitigated: source-attributed 401/405 logging |
| [R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated) | `modelfs pull` now writes weights 0600 on the shared origin, matching the cache | local uid / NFS export reader to origin | Mitigated for newly pulled files: `stagePartial` fchmods 0600; pre-existing and operator-copied origin files keep their mode, directories stay 0755 |
| [R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes) | `modelfs update` checks the digest against a sidecar fetched from the same release, so publisher identity is never established | CLI to GitHub Releases | **Not mitigated in the updater**: SHA-256 only, no signature enforcement or pinned digest; operators can separately verify the signed SLSA attestation the release workflow mints |
| [R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover) | The same command rewrites the on-disk binary and then drives the live daemon's image replacement | CLI to local filesystem / B4 handover | **No mitigation**: write access to the binary's directory is the only gate |
| [R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream) | The daily replica pull authenticates with one root SSH key and `zfs send` | replica host to NAS (B8) | Partially mitigated: `BatchMode`, `ConnectTimeout`, unit sandbox, monthlies held |
| [R14](#r14-recovery-alarms-trust-local-files-nothing-checks) | The drill log and the age alarms are plain local files, so a uid that can write them silences the only evidence the backups work | local uid to NAS alarm plane (B8) | **Not prevented**; root-owned by convention only |

`#` is a stable identifier, not a position: rows are appended as the model grows rather than
renumbered, so a citation stays valid across passes.

---

## Assets

| Asset | Where it lives | Impact if lost |
|---|---|---|
| LLM weights | origin tree (authoritative copy), per-node piece caches (`data/`) | Exfiltration of valuable or licensed models; silent corruption poisons training and serving runs. The origin copy's mode is whatever published it; `modelfs pull` now creates new weights 0600 (`stagePartial` src/hf.zig), but files already on the origin keep their published mode (R10) |
| Cluster PSK | `/etc/modelfs.psk` or `MODELFS_PSK_VALUE`, process memory, and every request's `Authorization` header (src/main.zig, src/peer.zig) | Full impersonation of any node: read every weight, serve poisoned pieces |
| Availability of the read path | `/models` mount, peer port, NFS origin | Reads block until a piece fills; stalled peers degrade the cluster to origin-tier throughput |
| Cache integrity | `data/` sparse files, `meta/*.pieces` bitfields, and per-piece blake3 digests in memory and in the origin manifest (`Store.hashes`/`expectedHash` src/store.zig) | Punched holes read as zeros. Peer fills are verified against a trusted digest before admit and serves before streaming, and `modelfs verify` rehashes against the manifest; the sidecars themselves are still trusted at load (R7) |
| Origin write authority | The NFS export itself | Out of modelfs' control: anyone with origin write access rewrites weights and leases directly |
| Operational state (`status.json`) | cache root, created 0600 (`writeFileOwnerOnly` src/sys.zig) | The daemon's uid and root can read pid, peer count, cache fill, and `origin_down`; not weights, not the PSK |
| Cluster topology | `<origin>/.cluster/<id>.json`, `.cluster` created 0755 and lease documents written 0644 (`Catalog.publish` src/discover.zig, `sys.writeFileNoFollow` src/sys.zig) | Node ids, IPv4 addresses, and advertised ports are readable by any local uid and any host the NFS export admits, with no PSK. Useful for targeting (R5) and for finding the plaintext peer port, not a credential |
| Hugging Face Hub token | `HF_TOKEN`, `$HF_HOME/token`, `$XDG_CACHE_HOME/huggingface/token`, or `~/.cache/huggingface/token`, CLI memory during `modelfs pull` (src/hf.zig, src/main.zig) | Unauthorized read/write access to user's private models and gated repositories on huggingface.co |
| The installed binary | `/proc/self/exe`, rewritten in place by `modelfs update` (`update.replaceVerifiedPath` src/update.zig) | Whoever replaces it owns the daemon's next start and, through the handover, the running mount's FUSE session, peer sockets, and PSK (R12) |
| GitHub API token | `GITHUB_TOKEN`, read into the `Authorization` header by `update.githubBearer` src/update.zig, sent only to hosts passing `trustedGithubUrl` | Whatever read or write access that token carries on `api.github.com`: private repo metadata, release contents, or the ability to publish a release (R11) |
| The backup chain's credentials and artifacts | The replica host's SSH key under `/root/.ssh` (`scripts/nas/syncoid-models.service`), the `MF_SYNCOID_SRC` / `MF_DRILL_REPLICA` / `MF_OFFSITE_DATASET` drop-in values (`scripts/backup_config.sh`), and the drill and restore logs `/var/log/modelfs-drill.log`, `/var/log/modelfs-pool-restore.log` (`scripts/dr_restore_drill.sh`, `scripts/dr_pool_restore.sh`) | The key that may `zfs send` the whole origin is root-equivalent write on every host that trusts it (R13). The logs are the only record a drill or restore ran, so a stale or forged one is a green alarm (R14) |

The daemon handles no credential but the cluster PSK. Two CLI commands read an outbound token
from the environment: `modelfs pull` reads the Hugging Face token (environment or token file)
and `modelfs update` reads `GITHUB_TOKEN`. Neither token is ever used by the mount.

---

## Entry points

Everything below accepts input from outside the process. Each is where validation must happen.

### Peer HTTP server

Bound `0.0.0.0` (IPv4 only, `sockaddr_in`) on every unique advertised port, default 18080
(`bindAll`/`bindOne` src/peer.zig). `--listen [IP:]PORT` consumes only the port (`listenPort`
src/main.zig): there is no loopback-only or interface-scoped bind.

Accepts `GET /ping`, `GET /have?path=`, and `GET /data?path=` with a
`Range` header, plus the `Authorization` header (`handleConn` src/peer.zig). Non-GET after a
valid bearer answers `405 Allow: GET` and counts in `http_405`.

### FUSE operations on the mountpoint

Ops table constructor `llOps()` (returning `fuse.fuse_lowlevel_ops`) and path policy
`resolveRel`, both src/fuse_fs.zig. Accepts paths, write buffers, modes, and statfs from every
local process that can reach the mount.

`default_permissions` is always on, and `--allow-other` is the only way a uid other than the
mounter reaches the mount (src/main.zig). There are no `symlink`, `mknod`, `link`, or `xattr`
handlers: libfuse answers those with ENOSYS.

### Lease files written by other nodes

`<origin>/.cluster/<id>.json`, read by `Catalog.refresh` and `sweepLeases`, written by
`Catalog.publish`, and listed by `modelfs peers` through `walkLeases` (all src/discover.zig).
Accepts JSON documents: ids, expiry timestamps, and address lists, parsed in src/proto.zig.

### Origin file tree

`statOrigin` src/store.zig, hydration src/peer.zig. Accepts file bytes and sizes as they are on
the NFS export.

### CLI subcommands and flags

Dispatch and `parseArgs`, src/main.zig. Accepts paths, addresses, sizes, watermarks, id, the log
ceiling (`--log`), and the PSK **file path**, never the secret: `--psk-value` is gone.

`modelfs schema` (src/clispec.zig, `cmdSchema` src/main.zig) prints the static clispec 0.4
document and reads no config, token, or network; its optional command-path argument is matched
against the command table and refused (`UnknownCommand`) when unknown. The global `-o` /
`--output` flag (`peelOutput` src/main.zig) is accepted before or after the command and takes
only `auto`, `text`, or `json`. It changes rendering, not authority: every output mode still
passes the same `relOk`/`relIsCluster` gates on paths it prints. Path/id fields that
`relOk` admits byte-exact but JSON cannot carry raw (non-UTF-8 pin, peer id/ip, pull
repo/revision/dest, dupes rel fields) emit through `jsonStringBytes`/`writeJsonParts`
(src/main.zig), escaping invalid bytes as `\u00XX` so the value stays a string.
`modelfs pins` (`cmdPins` src/main.zig, `Store.listPins` src/store.zig) lists every
`cache/pin/` marker sorted -- text one relpath per line, JSON one object per pin --
read-only and origin-free, creating no layout; `walkPins` mirrors `walkData`'s gates
(O_NOFOLLOW, lstat, regular files only) and skips `.cluster`, symlink, and non-`relOk`
planted entries, so the capture a cache-loss rebuild replays through `pin` carries
operator state only. It takes no positional argument and needs no `--origin`.

JSON mode is also an output channel of its own. When `clispec.errors_as_json` is set (explicit
`-o json`, or `auto` with stdout off a terminal), `diagKind` (src/main.zig) writes one
`{"error":{"kind","message","hint"}}` object through `writeErrorJson`, and that object is the
last line on stderr. `diagUsage` sets `kind` `usage` and exit 2; a non-regular `verify` target
and a missing `dupes` manifest go through `diagFailed` (`kind` `failed`, exit 1). `verify`,
`config`, `update`, `mount`, `version`, and `schema` keep their own text (the JSON document, for
`schema`) whichever way `-o` is set, so a consumer that branches on the error object must not
expect one from those commands. The message is the human line, cut to the 512-byte stack buffer
`diagKind` formats into; a line that does not fit becomes the fixed `modelfs: error`, and a
stringify failure becomes the fixed `failed to encode error` object. The object carries no path,
no token, and no PSK: the refusal lands before the command body runs.

`--seed HOST[:PORT]` hostnames are DNS-resolved once at mount (`buildSeeds` src/main.zig).
`modelfs update --reload` (and the automatic handover after a self-update) locates the daemon via
`status.json` (same pid and age gates as `status`) and
asks that process to replace its image; the PSK travels on a sealed memfd, not argv (`cmdReload`
src/main.zig, src/handover.zig). `--check` combined with `--reload` is refused (post-`v0.27.0`
`main`, `cmdUpdate` src/main.zig) rather than silently reloading. The replacement image enters via internal subcommand
`_handover --state-fd <fd>` (`cmdHandover` src/main.zig), which decodes the state blob from the
sealed memfd (`handover.decode`, capped at `max_state_bytes`; post-`v0.27.0` `main` also the
`checkKnobs` mount-knob subset, src/handover.zig), inherits the FUSE session and
peer listen descriptors, replays `FUSE_INIT`, writes `update.ack`, and unlinks `update.req`.
`modelfs pull` takes a Hugging Face `owner/repo` and a ref,
both held to a URL-safe charset with no `.`/`..` segments before being spliced into an endpoint
URL (`repoOk`/`revisionOk` src/hf.zig).

### GitHub release API and release assets (`modelfs update`)

Added with `v0.19.0`. `cmdUpdate` src/main.zig is the only command besides `pull` that opens a
socket to a host outside the cluster, and it accepts the most consequential untrusted input in the
tree: bytes that become the installed executable.

* **Request.** `https://api.github.com/repos/{repo}/releases/latest` (`releaseApiUrl`
  src/update.zig). `--repo` overrides the default `maci0/modelfs` and is held to `owner/name`
  with a per-side 100-byte limit and no `://`, no second slash, and no `.`/`..` side
  (`validRepo`/`repoPartOk`), so a URL pasted into the flag fails rather than being fetched.
  The response is read into a 1 MiB fixed buffer (`max_json_bytes`) and parsed by `parseRelease`
  with unknown fields ignored, yielding the tag, the release page URL, and the asset list.
* **Assets.** Two asset names are taken from that JSON, never constructed locally: the
  architecture's binary (`thisAssetName`, e.g. `modelfs-x86_64-linux-musl`) and `SHA256SUMS`.
  Both `browser_download_url` values must pass `trustedGithubUrl` before either is fetched: the
  scheme must be `https`, the URL may carry no userinfo or whitespace, and the host must be
  `github.com`, `*.github.com`, or `*.githubusercontent.com`, so `github.com.evil.com` and
  `evil@github.com` are refused. Bodies are capped per request (`max_sums_bytes` 64 KiB,
  `max_asset_bytes` 100 MiB) with `WriteFailed` past the cap reported as `BodyTooLarge`.
* **Outbound credential.** `GITHUB_TOKEN` (`githubBearer` src/update.zig) is trimmed; empty or
  whitespace-only counts as unset and no bearer is sent, so anonymous use stays the default.
  Interior CR or LF and a value past `max_token_bytes` are refused (`TokenNotHeaderSafe`,
  `TokenTooLarge`) rather than sent or silently dropped. It is sent as a privileged header
  on the first request only, so no redirect hop carries it whatever host it names
  (`fetchNoRedirectLeak` src/httpfetch.zig; see the post-`v0.27.0` drift list). The token is only needed for private
  repositories or for rate limits on api.github.com.
* **Decision.** `decide` src/update.zig is pure and refuses, in order: a target with no release
  asset (`unsupported_target`), a missing asset or checksum sidecar, an untrusted asset or sums
  URL, a sidecar with no line for the asset name (`parseChecksum` requires 64 hex characters and
  the `  ` or ` *` separator that `sha256sum` writes), and a digest mismatch. Only
  `.replaced` reaches the filesystem.
* **What the digest proves.** The asset and the sidecar come from the same release document on the
  same host, so SHA-256 establishes that the two downloads agree and that nothing changed in
  transit. It does not establish who published them ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes)).

### Hugging Face API responses (`modelfs pull`)

Listing parse `parseTree`, download `fetchOne`, both src/hf.zig. Accepts JSON from
`huggingface.co` naming every file of a revision, and the file bodies themselves, served through
a redirect to a signed CDN host.

Every listed path is refused unless it passes `relOk` and, joined onto `--dest`, `relOk` again
plus `relIsCluster`, so a listing cannot write outside the destination or plant a lease file.
Names are percent-encoded into the download URL. Bodies stream to `<name>.part` opened
`O_NOFOLLOW` and `fchmod`ed to 0600 by `stagePartial` (src/hf.zig) before any body lands,
and are renamed only when complete, so neither the staging file nor the weight it becomes
is readable by another local uid, matching the 0600 cache path. Destination directories
are still requested 0755 and a file already present at the listed size is skipped without
being re-moded, so origin files published by other means keep their mode
([R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)). Transport is HTTPS with the platform
trust store, and the `HF_TOKEN` bearer rides the first request only as a privileged header
and is dropped from every redirect hop (`fetchNoRedirectLeak` src/httpfetch.zig).

### `modelfs dupes` manifest telemetry

`cmdDupes`/`cmdDupesAll` src/main.zig. Accepts paths relative to the mount (gated by `relOk`
plus `relIsCluster`) and every piece-hash manifest under `<origin>/.cluster/manifests/`. The
walk is read-only and never touches model bytes, is O_NOFOLLOW via `sys.opendirNoFollow`, and
manifests are parsed by the fuzz-covered `manifestDecode` src/piece.zig, bounded by
`Store.max_manifest_bytes` (64 MiB in src/store.zig, capping allocations for up to ~14 TiB
files at the default 8 MiB grid) to guard against unbounded allocation from untrusted artifacts.

Skip-warn paths filter manifest file names through `proto.displayName(name)` (src/main.zig),
matching the printable gate on lease names so crafted manifest names cannot forge journal lines
or inject terminal escapes. Origin-write precondition, CLI-triggered (B3).

### Secrets read from the environment or disk

| Source | Code | Accepted |
|---|---|---|
| PSK file (`--psk`/`MODELFS_PSK`, default `/etc/modelfs.psk`) or `MODELFS_PSK_VALUE` | `loadPsk` src/main.zig | Up to 4096 bytes after surrounding-whitespace trim (`proto.max_psk_bytes` src/proto.zig) and at least 32 bytes (`proto.min_psk_bytes` src/proto.zig, `error.PskTooShort`): the peer port answers bearer guesses at line rate with no lockout, so a shorter secret is refused as guessable. Files may contain at most 4098 raw bytes, allowing a maximum-length secret with LF or CRLF. A whitespace-only value is empty and refused; interior CR/LF is refused |
| Hugging Face token: `HF_TOKEN`, else `$HF_HOME/token`, else `$XDG_CACHE_HOME/huggingface/token`, else `~/.cache/huggingface/token` | `loadToken` src/hf.zig | Up to 4096 bytes after trimming for `HF_TOKEN`; files are capped at 4096 raw bytes, including whitespace. Whitespace-only counts as unset. No flag carries it, and `cmdPull` disables core dumps for the run when one is loaded |
| `MODELFS_ORIGIN/CACHE/PSK/PSK_VALUE/ID/LOG` | src/main.zig | Same values as their flags; an explicit flag wins. Whitespace-trimmed (`envValue`), empty counts as unset, except a whitespace-only `MODELFS_PSK_VALUE` which is refused as empty. Any other `MODELFS_*` name is refused as a typo (`checkKnownEnv` over the `env_knobs` table) |
| `GITHUB_TOKEN` (outbound, `modelfs update` only) | `githubBearer` src/update.zig | Trimmed of surrounding whitespace; empty counts as unset and no bearer is sent. Interior CR or LF is refused (`TokenNotHeaderSafe`) and a value over 4096 bytes (`max_token_bytes`) is refused (`TokenTooLarge`), both as errors rather than as no token: an oversized token used to fall through to the anonymous rate limit, which `updateFetchHint` then described as the endpoint being unreachable. No flag or file carries it, and `--reload` reads nothing because it makes no request. `updateFetchHint` names the 401/403 an API answers a bad or rate-limited token with |

`modelfs config` prints the resolved value and source of every knob except the inline PSK,
which it reports as set and never renders; a file PSK is printed by path only, since the path
is configuration and the contents are the secret.

### Cache-dir artifacts read back at runtime

`meta/*.pieces` bitfields, `pin/` markers, `status.json`, and `update.req`/`update.ack`. Read by
the store walk and load paths (src/store.zig), the status read (src/main.zig), and the handover
request (src/handover.zig).

This is on-disk state written by this same process, trusted structurally but not
cryptographically. `modelfs pin`/`unpin` writes `pin/` with no daemon and no PSK check, but
refuses before creating any cache directory when `--origin` and `MODELFS_ORIGIN` are both absent
(`cmdPin`, exit 2): the relpath is relative to a mount, and a pin with no origin used to land
under the default cache while the live mount kept culling the file. `modelfs pins` reads the
same markers back with no origin and no layout creation (`cmdPins`, `Store.listPins`
src/store.zig), skipping planted `.cluster`/symlink/non-regular entries; a capture taken
from `pins` therefore cannot plant a lease-shaped pin, but a hand-planted regular file
under `pin/` still counts for cull shielding exactly as before (R7, abuse case 6).
`modelfs verify` rehashes
cache bytes against the origin manifest (`cmdVerify`);
`.cluster` names are refused on pin, verify, and dupes (`relIsCluster`) and skipped by
`pins` (`Store.walkPins` src/store.zig). The `status` text
table gates string keys/values through `proto.displayName` (`printStatusCell`,
src/main.zig; post-`v0.27.0` `main`), so a forged `status.json` cannot print a second
fake field line; the JSON passthrough is unchanged. `update.req` names the
replacement binary path and a handshake token (0600, O_NOFOLLOW), and anything running as the
daemon's uid can plant one.

### NAS backup, replica, and restore plane (shipped systemd units and root wrappers)

Not part of the daemon, but shipped by this repository and installed on the host that holds the
authoritative origin, so it is part of a deployment's attack surface.

* **Scheduled jobs.** Five timers under `scripts/nas/` and the units they drive: the daily
  replica pull (`syncoid-models.timer` into `syncoid-models.service`), the monthly restore drill
  (`modelfs-drill.timer`), the hourly snapshot-age alarm (`modelfs-snap-age.timer`), the daily
  drill-log alarm (`modelfs-drill-log.timer`), and the weekly offsite-age alarm
  (`modelfs-offsite-age.timer`). Snapshot creation and pruning are sanoid's, configured by the
  `sanoid.conf` this repository installs; every unit also carries
  `OnFailure=notify-admin@%n.service`, the `notify-admin@.service` template that records a failure
  as one `logger` line. None carries `User=`, so each runs as root on the ZFS host.
  `install_nas_backup.sh` installs them (`copy_one` list in `scripts/install_nas_backup.sh`) at
  0644, with wrappers at 0755.
* **Root wrappers taking operator input.** `modelfs-restore-drill` (`scripts/dr_restore_drill.sh`),
  `modelfs-pool-restore` (`scripts/dr_pool_restore.sh`), `modelfs-point-restore`
  (`scripts/dr_point_restore.sh`), `modelfs-hold-monthlies` (`scripts/hold_monthlies.sh`),
  `modelfs-check-drill-log` (`scripts/check_drill_log.sh`), `modelfs-check-offsite`
  (`scripts/check_offsite.sh`), `modelfs-backup-config` (`scripts/backup_config.sh`). Each takes
  dataset names, paths, and thresholds from `MF_*` environment variables (the member block in
  `scripts/lib.sh`), and the two restore scripts take `--execute` to turn a printed plan into a
  destructive `zfs recv -F`, `zfs destroy`, or `cp -a` against live weights. The `MF_*` values
  that choose datasets come from `systemctl edit` drop-ins, which `install_nas_backup.sh
  --install` does not overwrite (it replaces a unit written with `systemctl edit --full`).
* **The stream itself.** `syncoid` on the replica host opens SSH to the NAS and pipes a `zfs send`
  stream into `zfs recv` (`ExecStart` in `scripts/nas/syncoid-models.service`), with the dataset
  names and the SSH source interpolated into that command line.
* **Alarms read local files.** `check_drill_log.sh` parses the newest drill record of
  `/var/log/modelfs-drill.log` (UTC stamp, snapshot name containing `@`, `ok`, and the
  measured fields `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=` the drill stamps
  beside it; a bare stamp-plus-`ok` note is not a record, other lines are skipped);
  `check_offsite.sh` and `dr_restore_drill.sh --age-only` read
  `zfs list` output and that log. None checks an owner, a mode, or a signature.

### Not present

No network-based RPC or IPC sockets in the binary (Unix domain sockets / named pipes; local
daemon replacement uses file-and-signal handover via `update.req`/`SIGUSR2` and an inherited
sealed memfd), message consumers, webhooks, or debug/admin services. The binary links only
libfuse3, libc, and pthread; `build.zig.zon` declares no dependencies. The static release
binaries go one further: the vendored libfuse3 (`.deps/libfuse3-3.16.2/`) is compiled in, and
nothing is dynamically linked at all.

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

Includes tenant-to-tenant on the same node. The authority transition: anything crossing the
mount becomes daemon-uid I/O against the origin and the cache.

Enforcement is delegated to the kernel through `default_permissions`, which is always mounted;
`allow_other` is opt-in (src/main.zig) and is the only way a uid other than the mounter reaches
the mount. Path policy is centralized in `resolveRel` (src/fuse_fs.zig): `.cluster` is invisible
(ENOENT on lookup, EPERM on mutation), and traversal and absolute paths get EPERM via `relOk`.

There is no multi-tenant boundary: every node in a cluster shares one PSK (R3). Local-user
isolation on one spark is origin modes plus cache file and directory modes.

### B2: network to peer server

The internet-facing boundary of this system. Treat any routable host as the adversary.

Every request, including `/ping` and non-GET, requires the bearer PSK, checked before the method
gate and route dispatch (src/peer.zig); comparison is timing-safe SHA-256 equality
(src/proto.zig). A missing or wrong token is `401 WWW-Authenticate: Bearer` on every method, so
an unauthenticated POST cannot learn that GET is the only verb, though the 401 itself still
confirms a live listener. After auth, non-GET answers `405 Allow: GET`.

The request path is URL-decoded into a fixed buffer and gated by `relOk` before touching origin
or cache roots (src/peer.zig).

There is no per-node identity: possessing the PSK is membership. Binding is always `0.0.0.0` on
each unique advertised port (`bindAll`), so `--listen 127.0.0.1:18080` does not confine the
listener to loopback.

### B3: daemon to origin (shared directory)

The origin is semi-trusted storage that also carries control data from other nodes. The
untrusted inputs are lease JSON (ids, addrs), file names under `.cluster`, piece-hash manifests
under `.cluster/manifests/` (the trust reference for peer fills, parsed by `manifestDecode`
src/piece.zig), and the model bytes themselves.

Controls:

* Expired, corrupt, and self leases are skipped (src/discover.zig).
* Lease ip fields are validated by a hand parser before socket use (`parseV4` src/sys.zig),
  and again by `inet_pton` at dial (src/peer.zig).
* O_NOFOLLOW on every staged write into shared or locally-writable directories: lease staging
  (src/discover.zig), cache data (src/store.zig), pin markers and status.json (src/sys.zig), and
  the status staging rename (src/fuse_fs.zig).
* Control-byte filtering before any untrusted name or id is echoed to logs or terminals
  (`containsControl`/`displayName` src/proto.zig), applied in `peers` output (src/main.zig) and
  refresh/sweep logging (src/discover.zig).

`--seed HOST` is a sibling control-plane input. The hostname is resolved once at mount
(`buildSeeds` src/main.zig via `sys.resolveIpv4`) and the resulting IPv4 becomes a dial target
that then receives the PSK in a Bearer header: the same handoff as a forged lease, with DNS or
`/etc/hosts` as the precondition instead of origin write.

### B4: local process to daemon update (handover IPC)

Local authority transition and IPC entry point: `modelfs update --reload`, and any
`modelfs update` that replaced the binary on a host with a live mount, asks the running daemon to
replace its process image without unmounting (`cmdReload` src/main.zig, src/handover.zig).

* **Trigger**: The CLI writes `<cache>/update.req.tmp.<pid>` (mode 0600 durable via
  `writeFileOwnerOnlyDurable` src/sys.zig, opened `O_NOFOLLOW`) containing an absolute binary path
  and a random 16-byte hex handshake token, renames it onto `<cache>/update.req`, then sends
  `SIGUSR2` to the daemon PID. The rename publishes the request whole, so a second `modelfs update`
  against the same cache cannot truncate the request the replacement image is reading.
* **Daemon verification**: In `onUsr2` (src/fuse_fs.zig), the signal is ignored if no `FUSE_INIT`
  was captured (`st.init_len == 0`) or if `update.req` cannot be opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`.
  In `execHandover` (src/fuse_fs.zig) the request must additionally be owned by the daemon's uid or
  by root (`handover.reqOwnerOk` src/handover.zig, uid taken from the fd that was read, not a
  path-stat), so a co-tenant that can create the name in a group- or world-writable cache root
  cannot drive the exec. The event loop is awakened via a non-blocking internal pipe (`wakeup_w`).
* **Authority transition**: In `serve()` and `execHandover` (src/fuse_fs.zig), the daemon verifies
  the replacement path is absolute (`bin[0] == '/'`), encodes live daemon state into a sealed memfd
  (`handover.encode` src/handover.zig), unsets `CLOEXEC` on the memfd, the FUSE session fd, and the
  peer listen fds, and executes `execve(replacement_bin, ["modelfs", "_handover", "--state-fd", N], environ)`.
* **Trust & blast radius**: Any process running as the daemon's uid or root can plant `update.req`
  and signal `SIGUSR2`. The replacement binary inherits the active FUSE session fd, the peer HTTP
  listen sockets, and the cluster PSK in the sealed memfd.

### B5: build to runtime

A single Zig binary: no Zig package dependencies, no plugins, and no config fetched at runtime
by the daemon beyond the PSK file and the environment variables above. The one compiled-in
third-party surface is libfuse3. The CLI does fetch at runtime, from the two hosts named in B6
and B7, and `modelfs update` writes what it fetches over the installed binary, so the
build-to-runtime boundary is not closed for that command: the running image and the bytes that
replace it can differ by a whole release ([R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover)).

The static release builds vendor static libfuse3 C source in `.deps/libfuse3-3.16.2/`, and the
cross-aarch64 build vendors two libfuse3 `.deb`s in `.deps/fuse3-arm64/`. Both directory
`SHA256SUMS` digests are verified by `build.zig` before compiling (and verified by
`scripts/extract_fuse3_arm64.sh` before unpack for arm64). Static release binaries compile the
vendored libfuse3 directly (`-Dfuse-static`), producing a fully static binary with no external
dynamic dependencies. The vendored C is compiled with `_FORTIFY_SOURCE=2`
(`fuse_static_cflags` in build.zig), so a buffer overflow in libfuse3 aborts at the call site
rather than corrupting silently. The host build links whatever libfuse3 dev package is installed system-wide,
so host provenance is an operator concern.

Releases ship `sbom.cdx.json` (the CycloneDX inventory of every pinned input: uv.lock
artifacts, vendored libfuse3, SHA-pinned actions, the Zig tarball digest, and the
exact uv and CPython pins the gate ran under) alongside the
binaries, covered by the release `SHA256SUMS` (`scripts/package_release.sh`,
`.github/workflows/release.yml`). It is inventory, not a signature: it records what a build
was made against and establishes nothing about who published the release (R11). `scripts/sbom.py
--check` fails the gate when a pin moves without regenerating it.
Separately, the release publish job mints a signed SLSA build-provenance attestation over the
packaged assets (`actions/attest` in `.github/workflows/release.yml`, `id-token: write`/
`attestations: write` on that job only): `gh attestation verify <asset> --repo maci0/modelfs
--signer-workflow maci0/modelfs/.github/workflows/release.yml` binds a download to that workflow
and tag. `modelfs update` does not check it (R11 stands); the attestation is for operators and
scanners.

The long-lived networked image is hardened at build time: a PIE (`exe.pie`) compiled PIC
(`exe_mod.pic`) with stack canaries and stack probes in every optimize mode (`stack_protector`,
`stack_check`, on both the executable and test modules). RELRO, BIND_NOW, a non-executable
stack, and the absence of DT_RPATH/DT_RUNPATH are pinned and checked on the linked ELF
(`checkHardenedElf` in build.zig, run from `zig build` and `zig build test`). The static
release binaries are checked by `assert_static_elf` (`scripts/lib.sh`, called from
`scripts/build_static.sh`), which refuses one whose `PT_GNU_STACK` flags carry PF_X or
one that is missing, and (post-`v0.27.0` `main`) also requires `PT_GNU_RELRO`, eager
binding, no `DT_NEEDED`, and `DF_1_PIE`. The gate also runs a `-Dsanitize-c=full` leg
(`scripts/check.sh`, `build.zig` `sanitize_c` option) over the test suite. `each_lib_rpath`
is off so `-Dfuse-lib` cannot become a runtime search path, build-ids stay `none` so a uuid
stamp cannot make two builds disagree, and non-Debug builds strip DWARF so `DW_AT_comp_dir`
cannot leak the build path into a shipped binary.

### B6: CLI to external model hub (Hugging Face API & CDN)

`modelfs pull` connects to the public internet (`huggingface.co` and redirect CDN endpoints)
over HTTPS to fetch model file trees and weights into the origin directory (`src/hf.zig`, `src/main.zig`).

* **Untrusted data**: JSON model tree listings (capped at `max_listing_bytes` = 8 MiB in `src/hf.zig`),
  HTTP redirect URLs from `/resolve/` endpoints to CDN hosts, and binary model payloads streamed from CDNs.
* **Outbound credentials**: Hugging Face user access token (`HF_TOKEN`, `$HF_HOME/token`, `$XDG_CACHE_HOME/huggingface/token`, or `~/.cache/huggingface/token`).
* **Authority transition**: Fetched files land on the shared origin directory under the destination prefix,
  becoming authoritative models served to all cluster nodes.
* **Validation & controls**:
  - Outbound TLS with platform trust store (`std.http.Client`).
  - Strict input gating on CLI inputs before URL interpolation: `repoOk` (must be `owner/name`,
    strictly unreserved characters, single slash, bounded to 200 bytes) and `revisionOk` (branch,
    tag, or commit sha, no `.` or `..` segments, bounded to 200 bytes) (`src/hf.zig`).
  - Fixed-size 8 MiB writer for tree listings (`max_listing_bytes`) preventing unbounded allocation from a hostile endpoint.
  - JSON tree parsing (`parseTree` `src/hf.zig`) validates every listed path against `relOk` and `relIsCluster`,
    both bare and joined with `--dest`, preventing path escape or planting files inside `.cluster/`.
  - Staged download: streams to `<name>.part` opened `O_NOFOLLOW`, `fchmod`ed to 0600 on
    the fd by `stagePartial` (`fetchOne` via `openPartial` src/hf.zig), and atomically renamed
    to the real name only upon complete download, so the `.part` and the renamed weight are
    owner-only regardless of the caller's umask or a leftover looser-mode `.part`. Destination
    directories are still requested 0755, and an already-present file at the listed size is
    skipped without re-moding ([R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)).
  - Credential containment: `HF_TOKEN` travels only on the first request to the primary host
    (`huggingface.co`), as a privileged header `fetchNoRedirectLeak` (src/httpfetch.zig) sends
    itself and drops from every redirect hop to a CDN, whatever host it names. The stdlib
    `sendHead` never emitted the privileged set in 0.17.1 and its strip kept same-parent-domain
    redirects, so this loop is the control, not `std.http.Client`. The token is bounded to
    4096 bytes (`max_token_bytes`), core dumps are disabled during execution (`disableCoreDumps` `src/main.zig`),
    and memory is zeroed on exit (`std.crypto.secureZero`).
  - Fetch deadlines: listing and download run through `fetchWithTimeout` (`src/httpfetch.zig`, shared with
    `modelfs update`) raced against a sleep on the injected clock: 30 s for the listing
    (`listing_timeout` src/hf.zig), then 30 s + 1 MiB/s of the listed size per file capped at 7 days
    (`downloadTimeout`/`max_download_timeout_ms` src/hf.zig), so an absurd declared size cannot
    inflate the budget to i64 range. A stall surfaces as `ListingTimeout`/`DownloadTimeout` (`pullFetchHint` src/main.zig)
    instead of hanging the CLI indefinitely.
  - Answer classification: every non-200 from the tree listing and from each file download is
    mapped to a named error before it is reported -- 404 to `RepoNotFound`, 401/403 to
    `ListingDenied`/`DownloadDenied`, 429 to `ListingRateLimited`/`DownloadRateLimited`, and
    everything else to the one reachability failure (`listingError`/`downloadError`
    `src/hf.zig`, `pullFetchHint` `src/main.zig`). The split matches `statusError` in B7, so a
    rate limit a fleet hits is named rather than reported as an unreachable host.

### B7: CLI to GitHub Releases (self-update)

`modelfs update` (src/main.zig `cmdUpdate`, src/update.zig) asks api.github.com for the latest
release, downloads the architecture's binary and the release's `SHA256SUMS`, and, on a digest
match, overwrites the file `/proc/self/exe` resolves to and, if a daemon is live, drives the B4
handover so the running mount adopts the new image without unmounting. `--check` stops after the
version comparison and prints the release page. `--reload` skips the network entirely and is the
B4 path.

* **Untrusted data**: the release JSON, the two asset bodies, and the release page URL echoed by
  `--check`. All are attacker-controlled if the repository, the release, or the account publishing
  it is.
* **Outbound credentials**: `GITHUB_TOKEN`, when the operator has one in the environment.
* **Authority transition**: the strongest one outside the origin. The downloaded bytes become the
  executable the daemon (and the operator's next `modelfs` invocation) runs, and the same command
  then asks a live daemon to `execve` them while it holds the FUSE session, the peer listen
  sockets, and the PSK. There is no separate confirmation and no `--no-handover` flag, and there
  is no rollback: the rename unlinks the previous image, and [recovery.md](recovery.md) covers PSK
  regeneration and cache wipes, not restoring a replaced binary. Getting back means reinstalling a
  known-good release artifact by hand and, if the handover already ran, restarting the mount.
* **Controls**: `validRepo` on the repo name, `trustedGithubUrl` on both asset URLs and the page
  URL, per-request byte caps, and SHA-256 equality against the sidecar line for the exact asset
  name before any write. The verified bytes are written to `<exe>.tmp.<pid>` with
  `sys.writeFileExec` (`O_NOFOLLOW | O_NONBLOCK`, mode 0755), must pass `verifyHardenedElf`
  (src/elf_check.zig; post-`v0.27.0` `main`) on the staged file, and are then renamed onto the
  destination, so a failed write or an unhardened asset leaves the installed binary intact and
  a staged file is dropped on failure.
* **Not verified**: who published the release. The digest and the sidecar come from the same
  release on the same host, so a publisher account, a release edit, or a GitHub-side compromise
  that serves both consistently passes ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes)).
  Nor is the running binary checked before it is replaced, so an already-modified `modelfs` is
  silently upgraded over.

### B8: replica host to NAS, and local uid to the NAS alarm plane

The shipped recovery plane: outside the daemon, inside a deployment's blast radius. It carries
every weight off the origin, and it is the only thing between a site loss and a total loss of the
data this project exists to serve.

* **Pull.** `syncoid-models.service` on the replica host runs
  `syncoid --recursive --no-privilege-elevation --sshoption=BatchMode=yes --sshoption=ConnectTimeout=30 ${MF_SYNCOID_SRC} ${MF_SYNCOID_DEST}` as root, authenticating to the NAS with an SSH identity under `/root/.ssh`. The pull is `zfs send | zfs recv`: ZFS verifies its own stream framing, and every dataset on the origin lands on the replica with the sender's ownership, so a compromised NAS can plant datasets the replica then holds and can later be asked to restore (R13).
* **Snapshot policy.** `sanoid.conf` is installed at `/etc/sanoid/sanoid.conf` and edited on the host; the repository ships retention settings, not the site's dataset name. Snapshot creation and pruning are root on the NAS, and the shipped drop-ins under `scripts/nas/drop-ins/` only add `OnFailure=` and `TZ=UTC`.
* **Drill.** `modelfs-drill.service` clones the newest snapshot `readonly=on`, `sharenfs=off`, `sharesmb=off`, diffs it against the live tree excluding `.cluster` and `.zfs`, hashes one size-stable file in both, appends a UTC line to `/var/log/modelfs-drill.log`, and destroys the clone on exit (`dr_restore_drill.sh`). A full drill holds `flock -n ${SCRATCH_DIR}/drill.lock` (`dr_restore_drill.sh`) so a timer-plus-manual overlap cannot race the fixed clone dataset/mountpoint; a duplicate run is a clean alarm naming the lock, while `--age-only` (read-only) stays unlocked. It runs as root and is deliberately the least sandboxed unit (`UMask=0077`, `PrivateTmp=yes`, no `ProtectSystem` or `NoNewPrivileges`, because `zfs clone` and `zfs destroy` need `CAP_SYS_ADMIN`).
* **Restore.** `dr_pool_restore.sh --execute` runs `zfs recv -Fs` or a `syncoid --force-delete` pull onto the destination and then sets export properties, with `sharenfs` defaulting to `rw=192.168.0.77:192.168.0.211:192.168.0.212,sync,root_squash,no_subtree_check`. A second `--local-from` skips `zfs recv -F` when that snapshot name is already on the destination, so a rerun cannot roll back snapshots taken after the first recv; `dr_point_restore.sh --execute` clones one snapshot and copies the named `--copy` paths back into the live export. Both refuse to write anything without `--execute`, and `dr_pool_restore.sh` refuses an operand beginning with `-` before it reaches `zfs` or syncoid's option parser and a mounted destination without `--force`; `dr_point_restore.sh` requires at least one `--copy`, refuses an absolute or `..`-escaping path, and refuses a clone dataset or mountpoint that already exists.
* **Alarms.** The three age checks (`check_drill_log.sh`, `check_offsite.sh`, `dr_restore_drill.sh --age-only`) run under `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, and read only a log file, `zfs list` output, and the host clock. `notify-admin@.service` records a failure as one `logger` line.

The `MF_*` knobs that choose the datasets (`MF_SYNCOID_SRC`, `MF_DRILL_REPLICA`,
`MF_OFFSITE_DATASET`, `MF_DRILL_DATASET`) are set through `systemctl edit` drop-ins. The shipped
values are placeholders that `backup_config.sh` reports as such, and `check_offsite.sh` refuses to
run with its dataset unset rather than bless production as the offsite copy.

`syncoid-models.service` is deliberately a pull and not a push, so NAS root cannot destroy the
pool-loss copy with the credential that can destroy `tank/ai`, and the unit tells the
installer to override `MF_SYNCOID_SRC` with a dedicated replica user's key. The shipped value is
still the `nas:tank/ai` placeholder, so that hardening is a host action this repository asks
for and cannot enforce, and R13 holds until it is taken.

### Secrets flow

The PSK enters through a file read at startup (world-readable refused, group-readable warned) or
`MODELFS_PSK_VALUE`, both in `loadPsk` (src/main.zig). On mount (and, post-`v0.27.0` `main`,
`config`) the two sources are exclusive: both set is refused rather than silently preferring
the env value (`mountScope`, src/main.zig). No flag carries the secret
(`--psk-value` was removed), because argv would publish it to every local user through
`/proc/<pid>/cmdline`, while the environment block is readable only by the process owner and
root. The mount log line names origin, cache, id, piece, port, and watermarks, never the secret
(`cmdMount`).

It then lives for the process lifetime in memory, and leaves the host on every outbound peer
request in a plaintext header (src/peer.zig), and implicitly to any passive listener on inbound
connections.

After `loadPsk` succeeds, mount zeros `RLIMIT_CORE` (`disableCoreDumps`) so a crash cannot dump
the secret, overwrites `MODELFS_PSK_VALUE` in the environment in place (`scrubPskEnv`: preserves
`MODELFS_PSK_VALUE=` while X-filling only the secret value bytes to prevent standard library
environment scanners like std's `Environ.scan` from crashing on a keyless entry) so child processes
and the `auto_unmount` helper cannot inherit it, and `secureZero`s the in-memory copy on teardown. A
`setrlimit` failure refuses to start rather than running with a dumpable secret.

Empty PSKs are refused before binding (both sources trim surrounding whitespace first, so a
whitespace-only `MODELFS_PSK_VALUE` is empty rather than a token that 401s every peer), as are
secrets shorter than 32 bytes (`proto.min_psk_bytes` src/proto.zig; both sources in `loadPsk`
src/main.zig refuse with `error.PskTooShort`): the peer port answers bearer guesses at line
rate with no lockout, so a short secret was online-brute-forceable. The documented
`openssl rand -hex 32` secret (64 chars) clears the floor. Interior CR/LF is also refused,
which would corrupt the request head (`dupeHeaderSafePsk`). The floor is inherited across
handover, not re-asked: the replacement image takes the running daemon's already-gated secret,
and `handover.decode` re-checks `proto.min_psk_bytes` (`error.PskTooShort`, `src/handover.zig`)
so a tampered blob carrying a shorter secret is refused at the memfd read. The replacement also
re-applies the mount overlap gate on current realpaths (`refused_overlap_names`, `src/main.zig`)
before serving.

Rotation means regenerating the file on every node simultaneously. There is no versioning,
overlap window, or revocation.

Hugging Face tokens enter via `HF_TOKEN` in the environment, `$HF_HOME/token`, `$XDG_CACHE_HOME/huggingface/token`, or
`~/.cache/huggingface/token` when `modelfs pull` runs (`loadToken` src/hf.zig). The token is
capped at 4096 bytes (`max_token_bytes`), core dumps are disabled during execution (`disableCoreDumps`
src/main.zig), and the memory buffer is wiped with `secureZero` on exit. The token leaves the host
over HTTPS only to `huggingface.co`, on the first request only, and dropped from every
redirect hop to a CDN host (`fetchNoRedirectLeak` src/httpfetch.zig, via `pull` src/hf.zig).

`GITHUB_TOKEN` enters the same way for `modelfs update` (`githubBearer` src/update.zig): the
environment only, no flag, no file fallback, and it is never read by the mount. It travels as a
privileged `Authorization` header on the first request only to api.github.com and to the
release asset URLs, which must pass `trustedGithubUrl`, so a redirect hop or a JSON entry
naming another host cannot receive it (`fetchNoRedirectLeak` src/httpfetch.zig). The
buffer lives only for the request and is stack memory in the CLI process; `cmdUpdate` wipes it
with `secureZero` on exit and, when a token is in play, disables core dumps (`disableCoreDumps`
`src/main.zig`) and refuses to fetch if that fails, matching `cmdPull` and `cmdMount`.

Accepted residual exposures: plaintext wire transmission of the PSK, `MODELFS_PSK_VALUE` in the process
environment until mount scrubs it (readable by the owner and root), ptrace or
`/proc/<pid>/mem` against a live daemon, and the single-secret trust model.

---

## Threats per boundary

STRIDE per boundary, tied to real entry points. Rows marked mitigated cite the control;
everything else appears in [Gaps](#gaps).

### B1: local processes to daemon (FUSE)

| Threat | State |
|---|---|
| **S** spoofing another local user | Delegated to kernel permission checks (`default_permissions`). Root bypasses everything by definition |
| **T** tampering with weights via writes | By design: writes go through 1:1 to the origin, last-writer-wins, no locking. Two-node staleness is a known consistency hazard, not mitigated in code (architecture.md, Writes and races) |
| **R** repudiation | None. Writes are not attributed or audited beyond aggregate counters |
| **I** disclosure across users | Mitigated by cache modes, below |
| **D** resource exhaustion | Bounded by cull watermarks and pin exclusions, below |
| **E** elevation of privilege | Mitigated by path gates and O_NOFOLLOW, below |

**Disclosure controls.** Cache data files are created 0600, with leftover 0644 tightened on the
next open (`cache_data_mode` src/store.zig). `data/`, `meta/`, `pin/`, and nested parents are
created 0700 (`cache_dir_mode`), and leftover 0755 roots are tightened on `ensureLayout`
(`tightenCacheDir`), so a uid blocked by origin modes cannot list which weights are cached or
pinned. Sidecars, pin markers, and `status.json` are 0600 (`writeFileOwnerOnly` src/sys.zig).
Origin create/mkdir/chmod modes arrive from the client but are masked to permission bits
(`clientCreateMode` src/fuse_fs.zig). `.cluster` is hidden from FUSE, from peer
`/have`/`/data`, and from `modelfs pin`/`unpin`/`pins`/`verify`/`dupes` (`relIsCluster`
and `walkPins`' skip); its
secrecy is irrelevant anyway, since leases hold no PSK.

**Exhaustion controls.** A local reader forcing misses drives origin reads and cache fills,
bounded by cull watermarks (src/cull.zig) and pin exclusions. Disk-only culling samples every
`relOk` name under `data/`, including leading-dot components (`walkData` src/store.zig; only `.`
and `..` are skipped), so hidden cache files cannot fill the filesystem past the watermarks
after a restart. `--kernel-cache` RAM use is operator-chosen.

**Elevation controls.** Path escape is blocked at `resolveRel`/`relOk`. Symlink redirection of
staged writes is blocked by O_NOFOLLOW (src/sys.zig). chmod, statfs, and directory opens use
O_NOFOLLOW (`sys.chmod`, `sys.statfsNoFollow`, `sys.opendirNoFollow`) rather than
lstat-then-follow, so a racer swapping a name to a link cannot chmod the target, list it through
the mount, or report the host root's size and free space via `df`. `statOrigin` is lstat, and
`mf_open` answers ELOOP on `S_IFLNK`. Client-supplied create/mkdir/chmod modes are stripped of
setuid, setgid, and sticky (`clientCreateMode`, applied at `mf_create`, `mf_mkdir`, `mf_chmod`).
There are no FUSE `symlink`/`mknod`/`link` handlers, so a mount user cannot plant origin links
through FUSE; origin write on the NFS export is B3. The disk-cull walk samples with lstat, opens
directories with O_NOFOLLOW, and skips non-regular entries, so planted links can neither be
punched through nor descended into (`walkData`).

### B2: network to peer server

| Threat | State |
|---|---|
| **S** spoofing a legitimate node | Possession of the PSK is total, and the PSK crosses the network in cleartext on every request, so a passive observer becomes a member (R1, R3) |
| **T** tampering with served or fetched bytes | Mitigated by blake3 verification, below |
| **R** repudiation of actions | Rejections are attributed and sampled; successful requests are not, below |
| **I** information disclosure | Weights and PSK are readable on path (R1). Error replies carry empty bodies and no internals; log lines include rel paths only after `relOk` strips control bytes. An unauthenticated request gets `401 WWW-Authenticate: Bearer`, confirming a live listener; `405 Allow: GET` only reaches an authenticated client |
| **D** denial of service | Partially bounded, below (R4, R6) |
| **E** elevation via path tricks | `..`, absolute, control-byte, and NUL paths are refused with 400 (`relOk` gate src/peer.zig). `.cluster` control paths answer 404, so lease JSON cannot be hydrated as a piece. Over-long paths that can never name an origin file also answer 400 rather than polluting the 5xx health gauge (the ENAMETOOLONG branch of `replyOriginStat`). Unknown routes are 404 before parameter parsing, and non-GET is 405 |

**Tampering controls.** Peer fills are verified before admit against a trusted blake3 digest,
which comes from the origin piece-hash manifest, an origin fill, or a local write-through
(`expectedHash` src/store.zig, verified in `hydratePiece` src/fuse_fs.zig). Cached bytes are
verified before every `/data` serve (`verifyRange` src/peer.zig). So a hostile peer's crafted
bytes never enter the cache, and a corrupt cached piece is never re-served. Routing-level
confusion is handled separately: mismatched `X-Piece-Size` answers are discarded. The residuals
are origin tampering (B3) and legacy cache entries with no manifest ([R2](#r2-peer-served-piece-integrity-mitigated)).

**Attribution.** Requests are anonymous beyond PSK possession. Rejections are attributed and
sampled: a 401 (wrong bearer) or 405 (authenticated non-GET) journal line names the accepted
source address, at most one of each per `auth_warn_min_gap_ms` (1 s) via
`claimAuthWarn`/`claimMethodWarn` (src/peer.zig), while `http_unauthorized` and `http_405` keep
the exact totals. Malformed-head scanner noise is counted (`http_malformed`) rather than logged
per event, to deny scanners a log-flooding lever. Successful requests carry no per-source audit
trail.

**Denial-of-service controls.** The handler cap is 16 with claim-then-check accounting. The head
read deadline is 10 s, defeating dribble-holds; body deadlines scale with Content-Length; a
declared request body is drained pre-auth under a second bounded hold (64 KiB / 10 s,
`drainDeclaredBody` src/peer.zig) so a close after the reply cannot RST it away.
Oversized and malformed heads are counted, not logged per event. 401 and 405 journal lines are
capped to one per second, so a serial scanner cannot fill the journal. Connections refused at
the cap are counted (`http_dropped`), so saturation is visible from status.json without
per-drop logging, and their journal line is capped to one per second on its own slot
(`claimDropWarn`), the same bound as the 401 and 405 lines. Server-side allocation is range-bounded: ranges clamp to file size, and
hydration uses one reusable piece-sized buffer. Client-side `/have` bodies are refused above 16 MiB before
allocation (`max_have_body_bytes`); other allocated bodies honor a 512 MiB cap
(`max_alloc_body_bytes`). Remaining exposure: 16 slots is small enough to occupy with reconnect
loops, and authenticated requests force per-piece origin reads plus NVMe writes
([R4](#r4-trivial-peer-service-saturation), [R6](#r6-authenticated-amplification-and-cache-littering)).

### B3: daemon to origin (.cluster control plane)

| Threat | State |
|---|---|
| **S** forging membership | Anyone with origin write access can publish a lease naming arbitrary ips and ports, and victims will dial them. The forged peer still needs the PSK to answer `/data`, but the connection attempt itself hands the victim's PSK to the forged address in a Bearer header (`sendRequest` src/peer.zig). A lease `mbps` even lets the forged address win routing outright. The same handoff happens if `--seed HOST` resolves to an attacker IP at mount ([R5](#r5-lease-poisoning-enables-psk-capture)) |
| **T** tampering with other nodes' leases | Sweeping is mtime-based and skips only the sweeper's own id, so a co-tenant who can touch mtimes can evict live nodes from discovery. Requires origin write access, the same precondition as above |
| **R** repudiation | Leases carry no signature or provenance, and sweeps delete history |
| **I** disclosure | Lease documents deliberately exclude the PSK; contents are topology only. That topology is not confidential to the origin's readers: `Catalog.publish` creates `.cluster` 0755 and writes `<id>.json` through `sys.writeFileNoFollow` at 0644 (src/discover.zig, src/sys.zig), so any local uid and any host the NFS export admits can list every node's id, IP, and advertised port without the PSK. Reading them is the intended discovery path (`Catalog.refresh`), so the mode is a deliberate exposure, not an oversight |
| **D** discovery poisoning | Corrupt and expired leases are skipped rather than fatal. A flood of garbage lease files costs readdir plus parse per tick, unbounded by count. Minor, with an origin-write precondition |
| **E** elevation | Not applicable: no authority executes from lease content beyond dial targets |

### B4: local process to daemon update (handover IPC)

| Threat | State |
|---|---|
| **S** spoofing an update request | Gated by filesystem write access, the request's owner, and signal permission: the CLI writes `<cache>/update.req.tmp.<pid>` mode 0600 and renames it onto `<cache>/update.req` (`writeFileOwnerOnlyDurable` src/sys.zig); the daemon opens it `O_NOFOLLOW \| O_NONBLOCK` and refuses a request the daemon's uid or root does not own (`handover.reqOwnerOk`, `execHandover` src/fuse_fs.zig), so a co-tenant that can write a group- or world-writable cache root is refused. The cache root is operator-controlled, not forced to 0700, and a process running with the daemon's uid can still plant a request naming an arbitrary binary |
| **T** tampering with handover state | Tampering in transit across exec is mitigated: the live state blob is encoded into a sealed memfd (`sys.memfdSealed` src/sys.zig, setting `F_SEAL_SEAL \| F_SEAL_SHRINK \| F_SEAL_GROW \| F_SEAL_WRITE`) before `execve`. JSON parsing validates request structure, not authenticity. The random token correlates the CLI request with its acknowledgement; it does not authenticate a request to the daemon (`decodeReq` / `randomToken` src/handover.zig, `cmdReload` src/main.zig) |
| **R** repudiation of updates | Handover completion logs to stdout (`updated pid {d}`) and daemon logs record handover steps and errors, including the replacement image's named no-ack failures (update-token copy, request decode/read) in `cmdHandover` src/main.zig (`adoptUpdateToken`), but no cryptographic audit trail or signing of the replacement binary exists. `update.req` is unlinked after consumption or timeout |
| **I** disclosure of secrets across handover | Mitigated: the cluster PSK travels exclusively on the sealed memfd descriptor, never on argv or disk (`cmdReload` src/main.zig, src/handover.zig). `readStateFd` zeroes the buffer with `secureZero` before free. The state fd is closed immediately (`sys.close` src/main.zig) so it does not sit in `/proc/<pid>/fd`. Core dumps are disabled (`disableCoreDumps`) and environment is scrubbed (`scrubPskEnv`) in `cmdHandover` |
| **D** denial of service via signal or corrupt state | Unsolicited `SIGUSR2` before `FUSE_INIT` is ignored (`st.init_len == 0` src/fuse_fs.zig). A missing or unopenable `update.req` ignores the signal without leaving the FUSE loop (`onUsr2`). State decode enforces bounds (`max_state_bytes` 1 MiB cap, `init_max` 4096 cap, fuzz-covered `decode` in src/handover.zig), validates watermark ordering via `cull.ordered`, and (post-`v0.27.0` `main`) the mount-knob subset via `checkKnobs` src/handover.zig (nonzero piece/listen, `discover.validId` id, dialable dotted-quad advertise/seed with nonzero ports, `error.BadKnob`) to reject corrupted or disordered eviction thresholds. After the FUSE loop stops, any `execHandover` failure (including malformed request JSON or failed exec) exits the daemon, leaving the mount unserved |
| **E** elevation of privilege | Handover does not elevate OS privileges (the replacement binary executes with the same UID/GID as the daemon). However, a process with the daemon's UID can plant an arbitrary executable path, taking over the live FUSE mount session fd, peer HTTP listen sockets, and acquiring the cluster PSK from the sealed memfd without ptrace |

**Authentication and gating.** Handover requests require write access to the cache root, ownership of the request by the daemon's uid or root, and the ability to send `SIGUSR2` to the daemon PID. The cache root's permissions are operator-controlled: `ensureDirReal` (src/main.zig) creates it with mode 0755, subject to umask; `Store.ensureLayout` (src/store.zig) tightens only `data/`, `meta/`, and `pin/` to 0700. The request is read via `O_NOFOLLOW | O_NONBLOCK` and parsed by `decodeReq` (src/handover.zig). A random 16-byte hex token (`randomToken`) lets `cmdReload` match `update.ack` to its request. Unlinking `update.req` upon consumption or timeout removes accidental leftovers, but there is no daemon-side nonce history or authentication of a request planted by a process with the same uid.

**Integrity and confidentiality.** Live daemon knobs and the cluster PSK are serialized into a sealed memfd (`handover.encode`, `sys.memfdSealed`). File descriptor passing keeps the PSK off argv and /proc command lines. The receiving process (`cmdHandover` src/main.zig) verifies the mountpoint matches argv, disables core dumps, scrubs `MODELFS_PSK_VALUE` from the environment, wipes the raw PSK slice in memory with `secureZero` after decode, and closes the state descriptor immediately.

**Denial-of-service and failure handling.** Before initialization, `onUsr2` (src/fuse_fs.zig) refuses the signal and writes a diagnostic; an unopenable request is ignored silently. Once an openable request stops the FUSE loop, `execHandover` failures, including malformed request JSON or a failed `execve`, exit the daemon and leave the mount unserved (`serve` in src/fuse_fs.zig). Invalid state is rejected by the replacement image (`cmdHandover` in src/main.zig); the old image is already gone. These failures require a manual restart of the mount.

### B5: build to runtime

| Threat | State |
|---|---|
| **S** spoofing dependencies | Mitigated: `build.zig.zon` declares zero external package dependencies (`dependencies = .{}`). The only compiled-in external C library is libfuse3. Static release builds vendor static libfuse3 source in `.deps/libfuse3-3.16.2/` and arm64 packages in `.deps/fuse3-arm64/`, both verified against hardcoded `SHA256SUMS` at build time. Host dynamic builds link system libfuse3 (operator provenance concern) |
| **T** tampering with compiler output | Mitigated by build hardening: PIE (`exe.pie`), PIC (`exe_mod.pic`), stack canaries (`stack_protector`), stack probes on x86/x86_64 (`stack_check`), full RELRO (`link_z_relro`), BIND_NOW, a non-executable stack (`GNU_STACK RW`), and the absence of DT_RPATH/DT_RUNPATH are pinned and checked on the linked ELF (`checkHardenedElf` in build.zig). The static release binaries get the same full set from `assert_static_elf` (`scripts/lib.sh`; on the `v0.27.0` tag that verifier checked only the stack, widened on post-tag `main`) |
| **R** repudiation of build artifacts | Proven reproducible: `scripts/repro_check.sh` proves every shipped recipe (host glibc, both musl static targets, the `aarch64-linux-gnu` spark binary) byte-identical across differently named trees, taking the spark flags from the same `cross_aarch64_flags` helper `scripts/cross_aarch64.sh` builds with. `scripts/package_release.sh` normalizes the license archive's entry order, mtimes, and ownership, and writes the digest list in a fixed order. Build-id is frozen at `none` to prevent UUID divergence |
| **I** disclosure of build host paths | Mitigated: non-Debug builds strip DWARF (`strip = true`), suppressing host build paths (`DW_AT_comp_dir`). `each_lib_rpath = false` prevents host search paths from leaking into DT_RPATH |
| **D** build-time resource exhaustion | Bounded: minimal build graph and zero remote dependencies |
| **E** binary exploitation (ROP, memory safety) | Mitigated: ASLR/PIE, stack canaries, non-executable stack, BIND_NOW preventing GOT overwrites, and no runtime search path hijacking (no RPATH/RUNPATH) |

**Provenance and dependency isolation.** Shipped binaries eliminate supply chain risk by declaring no external Zig package dependencies in `build.zig.zon`. The single required C dependency (libfuse3) is vendored and cryptographically verified against pinned SHA-256 sums prior to compilation (`build.zig`, `scripts/extract_fuse3_arm64.sh`).

**Binary hardening and runtime exploit mitigations.** The executable is compiled with position-independent execution (`pie`), stack protector canaries, and stack probing (on supported x86/x86_64 architectures). The linker enforces full RELRO, immediate binding (`BIND_NOW`), non-executable stack permissions, and strips search paths (RPATH/RUNPATH). `checkHardenedElf` asserts those properties post-link, and `assert_static_elf` asserts the same set (on the `v0.27.0` tag only the non-executable stack; widened on post-tag `main`) on the static release binaries, which that step never links.

### B6: CLI to external model hub (Hugging Face API & CDN)

| Threat | State |
|---|---|
| **S** spoofing the model hub or CDN | Mitigated by HTTPS and TLS certificate verification using the platform system trust store |
| **T** tampering with origin tree via malicious listing or redirect | Mitigated: listing paths must pass `relOk` and `relIsCluster` both individually and joined under `--dest`, blocking path traversal and `.cluster` overwrites; downloads stream to `.part` files opened `O_NOFOLLOW` and atomically rename on complete (`parseTree`/`fetchOne` src/hf.zig) |
| **R** repudiation of downloaded files | The CLI logs pulled and skipped file counts to stdout; no cryptographic commit signature verification is performed beyond TLS transport integrity |
| **I** disclosure of Hugging Face access token | Mitigated: token rides the first request only to `huggingface.co` as a privileged header and is dropped from every redirect hop (`fetchNoRedirectLeak` src/httpfetch.zig); core dumps disabled during pull when token is present; token buffer wiped with `secureZero` on exit (src/hf.zig, src/main.zig). The weights the pull writes are owner-only: `.part` and finished weights land 0600 via `stagePartial`, though 0755 destination directories still list their names and pre-existing origin files keep their published mode ([R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)) |
| **D** denial of service via huge listing or stall | Mitigated: JSON listing is capped at 8 MiB (`max_listing_bytes`) via fixed-size writer; every fetch runs under `fetchWithTimeout` src/httpfetch.zig (used here) with a 30 s listing budget (`listing_timeout` src/hf.zig) and a per-file budget sized from the listed size (`downloadTimeout` src/hf.zig: 30 s + 1 MiB/s), surfacing as `ListingTimeout`/`DownloadTimeout`; aborted/stalled downloads leave `.part` files without corrupting existing destination files; streaming uses 1 MiB buffers (`body_buffer_bytes` src/hf.zig) |
| **E** elevation of privilege on origin filesystem | Mitigated: paths cannot escape `--dest` or write into `.cluster` (`relOk`, `relIsCluster`); created files land 0600 (`stagePartial` fchmod) and cannot carry setuid/setgid bits |

**Input containment and validation.** Model IDs and revisions are validated against strict character sets and bounded lengths before URL construction (`repoOk`, `revisionOk` src/hf.zig). Repository tree listings are parsed by `parseTree` (src/hf.zig), which refuses any entry that violates `relOk` or names `.cluster`, ensuring upstream JSON cannot escape destination directories or plant discovery leases.

**Transport and credential protection.** Network communication uses platform TLS. Bearer tokens travel exclusively on the first request to `huggingface.co` and are dropped from every redirect hop to download CDNs (`fetchNoRedirectLeak` src/httpfetch.zig). Core dumps are disabled while tokens reside in memory (`disableCoreDumps` src/main.zig), and token allocations are zeroed with `secureZero` upon deinitialization.

**Staged downloads.** Downloads stream into temporary `.part` files created with `O_NOFOLLOW` and fchmoded to 0600 on the fd (`stagePartial` src/hf.zig), and are atomically renamed into place only after the body lands at exactly the listed size, preventing interrupted downloads from leaving partial models that could be mistaken for valid weights. The rename preserves that mode, so the finished weight is 0600 on the shared origin as well; destination directories stay 0755 and skipped pre-existing files are not re-moded. See [R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated).

### B7: CLI to GitHub Releases (self-update)

| Threat | State |
|---|---|
| **S** spoofing the release publisher | Not mitigated. TLS proves the host, `trustedGithubUrl` confines it to GitHub, and SHA-256 proves the two downloads agree; nothing binds them to the project or to an offline-known digest ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes)) |
| **T** tampering with the installed image | Mitigated against transport and truncation: the digest must match the sidecar line for that exact asset name, a short or oversized body is `BodyTooLarge` rather than a partial install, the staged bytes must pass `verifyHardenedElf` (src/elf_check.zig) before the rename, and the file is renamed atomically. Weakened or non-ELF publisher bytes are refused as `UnverifiedElf`; a hardened malicious publisher binary still passes (R11) |
| **R** repudiation of what was installed | Partial. The command prints `Installed {tag} to {path}` and the handover prints `updated pid {d}`, both on the operator's stdout. Nothing records the installed digest, so there is no way afterwards to prove which bytes a node runs |
| **I** disclosure of `GITHUB_TOKEN` | Mitigated for transmission: privileged header sent on the first request only and dropped from every redirect hop (`fetchNoRedirectLeak` src/httpfetch.zig), and only ever sent to a `trustedGithubUrl` host. Mitigated for local memory: `cmdUpdate` (`src/main.zig`) disables core dumps when a token is in play (refusing to fetch if that fails) and wipes the bearer buffer with `secureZero` on exit, matching `cmdMount` and `cmdPull` |
| **D** denial of service via a hostile release | Bounded: 1 MiB JSON, 64 KiB sidecar, 100 MiB asset, and a pure `decide` that returns before any write. Every fetch runs under `fetchWithTimeout` src/httpfetch.zig with a budget sized from its cap (`assetFetchTimeout` src/update.zig: 30 s + 1 MiB/s), surfacing as `FetchTimeout` (`updateFetchHint` src/main.zig), so a stalled host cannot hang the CLI forever. A truncated or lying release yields an error, not a broken install. `decide` returns `.current` on equal versions and `.ahead` on a running build the tag does not exceed, and in both cases nothing is downloaded |
| **E** elevation through the replacement | Not mitigated beyond the filesystem and the hardened-ELF bar. The bytes land at mode 0755 over whatever `/proc/self/exe` names, and the same run then drives the B4 handover, so a replaced binary executes inside the live daemon ([R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover)) |

### B8: replica host to NAS, and local uid to the NAS alarm plane

| Threat | State |
|---|---|
| **S** spoofing the NAS at the replica | Only SSH's host-key check and the replica's key. Nothing in this repository pins a host key or constrains `MF_SYNCOID_SRC` to a named host: a poisoned `known_hosts`, a rewritten drop-in, or a NAS that is itself compromised produces a stream this plane accepts ([R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream)) |
| **T** tampering with what the replica receives | Partly mitigated by ZFS's own stream checksums and `BatchMode=yes` (a missing or changed host key fails rather than hangs). Not mitigated against a malicious sender: a compromised NAS can hand over datasets with any content, and the replica stores them as authoritative |
| **R** repudiation of a backup or a drill | No record outside the host. The drill appends one line to `/var/log/modelfs-drill.log` and no other artifact; the pull leaves only the receiving pool. A repo outside these hosts cannot show a backup existed ([R14](#r14-recovery-alarms-trust-local-files-nothing-checks)) |
| **I** disclosure of the whole origin | The pull is an SSH-encrypted stream of the entire dataset, so one key pair copies every weight. Nothing in the plane limits which datasets a destination receives beyond `--recursive`, and `MF_SYNCOID_SRC` is operator-set |
| **D** denial of read | Bounded for the origin: sanitoids run on the NAS and the pull runs under a finite 24 h `TimeoutStartSec` (drop-in overridable), so a failed pull cannot kill the mount and a wedged pull still alarms. Bounded for the drill's run time: `modelfs-drill.service` runs under a finite 12 h `TimeoutStartSec` (drop-in overridable) while it clones and `diff -rq`s the newest snapshot as root on the NAS once a month, and `check_drill_log.sh` fails (so `OnFailure` fires) if the log is more than 35 days stale |
| **E** elevation via the restore scripts | The `--execute` scripts run as root and destroy live data by design (`zfs recv -F`, `zfs destroy`, `cp -a`). Mitigated against accident: nothing runs without `--execute`, operands beginning with `-` are refused, a mounted destination needs `--force`, and `sharenfs` is an explicit knob. Not mitigated against a caller who already has root, who is the intended caller |


---

## Mitigations in place

Controls that exist in code, grouped by what they defend.

### Authentication and the secret

| Control | Location | Covers |
|---|---|---|
| Bearer PSK required on every request including `/ping` and non-GET: 401 without a valid token, 405 with `Allow: GET` only after auth | `handleConn` src/peer.zig | Raises the B2 entry bar to PSK possession. A 401 still shows a listener is present, but not that GET is the only verb |
| Timing-safe token comparison (SHA-256 then constant-time eql) | src/proto.zig | Timing oracle on the auth check |
| Empty-PSK refusal at startup, the 32-byte floor (`proto.min_psk_bytes` src/proto.zig, `error.PskTooShort` in `loadPsk` src/main.zig, both sources), plus refusal of secrets containing CR/LF that would corrupt the request head | `loadPsk` and the header-safety gate, src/main.zig | Accidental unauthenticated service; online brute force of a short shared secret at line rate with no lockout; self-inflicted auth drift where every fetch 401s |
| PSK file mode gate: world-readable refuses to start, group bits warn | `loadPsk` src/main.zig | Local PSK theft by any uid. Group-readable is detection only |
| Mount zeros `RLIMIT_CORE`, X-fills `MODELFS_PSK_VALUE` in the environment in place so the `auto_unmount` helper cannot inherit it, and `secureZero`s the in-memory copy on teardown | `disableCoreDumps` / `scrubPskEnv` src/main.zig, called from `cmdMount` | Closes [R8](#r8-crash-time-psk-spill-mitigated). A `setrlimit` failure refuses to start. Residual: the secret still lives in process memory for the mount's lifetime |
| Duplicate-bind refusal: listeners use SO_REUSEADDR only, never SO_REUSEPORT | src/peer.zig, with a regression test | B2/S: a co-tenant daemon (usually with a different PSK) silently splitting connections with the real one |
| Handover PSK transport via sealed memfd, zeroed on decode, state fd closed immediately, core dumps disabled and env scrubbed in replacement image | `sys.memfdSealed` src/sys.zig, `readStateFd` src/handover.zig, `cmdHandover` src/main.zig | B4/I: secret leakage across live process-image replacement; keeps the PSK off argv, disk, or /proc/<pid>/fd |
| `HF_TOKEN` loaded exclusively from environment or token file (no CLI flag), capped at 4096 bytes, core dumps disabled during pull when token is present, in-memory buffer wiped with `secureZero` on exit, and sent on the first request only (dropped from every redirect hop) | `loadToken` src/hf.zig, `cmdPull` src/main.zig, `fetchNoRedirectLeak`/`fetchWithTimeout` src/httpfetch.zig | B6/I: Hugging Face bearer token leakage via argv (`/proc/<pid>/cmdline`), memory dumps, post-exit memory retention, or redirect to third-party CDNs |

### Attribution

| Control | Location | Covers |
|---|---|---|
| Source-attributed rejection logging: the accepted peer address is captured per connection and named on 401 and 405 lines, both capped to one line per `auth_warn_min_gap_ms` (1 s), with `http_unauthorized` and `http_405` keeping exact counts. Malformed-head noise counts under `http_malformed` instead of logging per event, including a completed read whose request line has no CRLF or no method | `handleConn` src/peer.zig | Closes [R9](#r9-rejected-request-anonymity-mitigated). Residual: a well-formed flood is one journal line per second, so a multi-source campaign names at most one source per window |
| Failure-only per-event logs plus tick summary counters (`http_ok`, `http_unauthorized`, `http_5xx`, `http_malformed`, `http_dropped`, `http_405`, `probe_err`, `lease_err`, `meta_err`, `bytes_to_peer`, `http_us`, `md_us`) | src/peer.zig, `logStatsTick` src/fuse_fs.zig | Detecting auth failures, wrong-method probes, malformed-request storms, saturation at the handler cap, silent cluster degradation, idle origin outages, metadata EIO storms, and a serving node that would otherwise look idle |
| Status.json retirement on two axes: an exited pid reads as not running, and a live pid whose artifact stopped ticking past 120 s reads as not serving. `statusAgeSecs` prefers `boot_s` (CLOCK_BOOTTIME, suspend-inclusive), then `mono_s` on artifacts that predate it, then wall-clock `now_s`; a monotonic stamp ahead of now is stale, so pid reuse after reboot cannot serve a leftover | `statusJson` src/fuse_fs.zig; `pidAlive` src/sys.zig; `max_status_age_secs`, `statusAgeSecs`, and the age gate in `liveDaemon` src/main.zig | Monitoring deception by crash leftovers and by hung-but-alive daemons |

### Path containment

| Control | Location | Covers |
|---|---|---|
| `relOk` applied at every external path boundary: FUSE handlers and readdir components, peer HTTP, and CLI pin/pins/unpin/verify/dupes | src/proto.zig; call sites in src/peer.zig, src/fuse_fs.zig, src/main.zig | B1/B2/E traversal out of the origin and cache roots, plus log and terminal injection and display-identity spoofing via control bytes (C0, DEL, UTF-8 C1, Default_Ignorable including U+2028/U+2029, bidi and zero-width format controls, variation selectors, BOM, soft hyphen, Mongolian FVS4, shorthand format controls, tags, VS17-256, via `containsControl` src/proto.zig). FUSE `readdir` omits the same names so a planted `a\nERROR.bin` cannot split `ls` |
| Centralized `.cluster` hide on FUSE, peer HTTP, and CLI pin/pins/unpin/verify/dupes | `relIsCluster` src/proto.zig; `resolveRel` src/fuse_fs.zig; `handleConn` src/peer.zig; `cmdPin`/`cmdPins`/`cmdVerify`/`cmdDupes` src/main.zig; `Store.walkPins` src/store.zig | Lease-file exposure and mutation through the mount, piece-protocol hydration of lease JSON, and pin/verify/dupes of control-plane names |
| Untrusted-name hygiene: printable gates before echoing lease names and ids to logs or terminal output; the `status` text table gates keys/values the same way (post-`v0.27.0` `main`), and `cmdPeers` skips leases the daemon would never dial (id failing `validId`, or non-dotted-quad / zero-port / undialable address) | `proto.displayName`/`proto.shownOr` src/proto.zig; `printStatusCell`/`cmdPeers` src/main.zig; src/discover.zig | Log forgery and terminal escape injection from crafted lease names, and a peers listing that names a live node the daemon will never dial |

### Local filesystem hardening

| Control | Location | Covers |
|---|---|---|
| Client-supplied FUSE create/mkdir/chmod modes masked to permission bits, stripping setuid, setgid, and sticky before any origin create or attribute change | `clientCreateMode` src/fuse_fs.zig, applied at `mf_create`, `mf_mkdir`, `mf_chmod` | B1/E: planting daemon-owned special-bit executables through the mount, or granting special bits to existing daemon-owned files post-create |
| O_NOFOLLOW on origin and cache data-plane opens, status.json, lease reads, and staged writes | src/sys.zig, src/discover.zig, src/store.zig, src/fuse_fs.zig, src/main.zig | Local attackers redirecting privileged reads or writes: a planted `status.json` or `.cluster` lease name fails closed instead of serving its target |
| O_NOFOLLOW on FUSE chmod, readdir, and statfs, with no lstat-then-follow window (`statOrigin` is still lstat; `mf_open` rejects `S_IFLNK`); the `fchmodat(AT_EMPTY_PATH)` fallback is taken on `EOPNOTSUPP` (musl) as well as `ENOSYS`/`EINVAL` (`chmodFallbackErrno` src/sys.zig), so chmod works pre-6.6 on both libcs instead of failing on musl | `sys.chmod` / `sys.opendirNoFollow` / `sys.statfsNoFollow`; `mf_chmod`/`mf_readdir` src/fuse_fs.zig; `originStatfs` src/store.zig | B1/E: a planted origin symlink steering the daemon's chmod (setuid included), listing a client-local directory through the mount, or leaking the host root's size and free space via `df` |
| Cache data 0600, cache dirs 0700, sidecars and pins 0600, `status.json` 0600, pulled origin weights 0600 (`.part` opened 0600 and fchmoded on the fd, so umask and a leftover 0644 part cannot widen it), with leftover looser modes tightened on the next open or publish | `cache_data_mode` / `cache_dir_mode` / `openCache` / `ensureLayout` / `tightenCacheDir` / `setPin` src/store.zig; `writeFileOwnerOnly` src/sys.zig; `pull_file_mode` / `stagePartial` src/hf.zig (via `openPartial` in `fetchOne`) | B1/I: a local uid blocked by origin modes and FUSE `default_permissions` cannot read cached weights, list which nested paths are cached or pinned, read piece bitfields or pin markers, or read operational state. B6/I: another local uid reading a pull in flight or a finished pulled weight (R10); pull destination dirs stay 0755 and pre-existing origin files are skipped without re-moding |
| Disk-cull walk samples cache entries with lstat and skips non-regular files, with a depth cap on nesting; leading-dot `relOk` names are sampled | `walkData` src/store.zig | B1/E: planted symlinks in a writable cache tree steering fallocate punches outside `data/`. B1/D: hidden cache files filling the filesystem past the watermarks after a restart |
| Cull punch refuses to hole a piece with bytes in flight: the `xfer` counter is held across peer `/data` hydration and send and across FUSE warm cache reads, and entries are punchable only when recency-idle and transfer-free | `punchPiece` / `xfer` src/store.zig (`readCache` holds `xfer` for the warm-read path) | B1/D and the R2/R7 residual: closes the punch-versus-in-flight-read race that would serve hole zeros behind set bits |
| Cache-identity drop on origin unlink and rename, including FUSE retries that see ENOENT | `Store.unlinkOrigin` / `Store.renameOrigin` src/store.zig | B1/T and the R7 crash window: a lost FUSE reply after origin unlink or rename used to leave `meta/*.pieces` behind, so a same-size recreate served the deleted file's bytes |
| Handover request opened O_NOFOLLOW \| O_NONBLOCK and written 0600 durable; ack written 0600; unlinked on consumption or timeout | `writeFileOwnerOnlyDurable` / `writeFileOwnerOnly` src/sys.zig, `onUsr2` / `execHandover` src/fuse_fs.zig, `cmdReload` / `cmdHandover` src/main.zig | B4/T, B4/E: symlink redirection or tampering of handover control files |

### Piece integrity

Per-piece blake3, covering B2/T: peer-injected and at-rest corruption is no longer served or
propagated, and a detected at-rest mismatch self-heals. This closes
[R2](#r2-peer-served-piece-integrity-mitigated), subject to its residuals.

* Digests are recorded at admit for origin fills, verified peer fills, and write-throughs
  (`piece.digest` src/piece.zig, `Store.hashes` src/store.zig).
* Peer fills are verified before admit and refused outright without a trusted reference
  (`expectedHash` src/store.zig, `hydratePiece` src/fuse_fs.zig).
* Cached bytes are verified before every `/data` serve, with self-heal on mismatch
  (`verifyRange` src/peer.zig via `Store.verifyExpect`/`Store.healPieceIfGen` src/store.zig: the
  heal clears the mark only when the entry is still at the verified `(writes, heal_gen)`
  generation and geometry, so a concurrent same-size rewrite + refill is never falsely evicted).
* Manifests are published on the origin at close and loaded lazily as the trust reference
  (`Store.publishManifest`).
* `modelfs verify <rel>` audits at rest (`cmdVerify` src/main.zig).
* `fill_err_verify` and `serve_verify_fail` ride the tick line and status.json.

### Input parsing and resource bounds

**Bounded parsing everywhere**, against memory exhaustion and slow-loris holds on B2:

* Overflow-safe size and range parsers, suffix ranges rejected, bounds-checked URL decode
  (src/proto.zig).
* Fixed-size head buffers: server request heads are sized for anything `sendRequest` can emit,
  which is a triple-encoded PATH_MAX rel plus a full-size bearer token plus framing, 16.5 KiB;
  client response heads are 8 KiB.
* A 10 s head deadline and body deadlines scaled to length (`readHeadFullDeadline`,
  `haveFromHeadDeadline`, and the shared body reader, src/peer.zig).
* A 16 MiB `/have` body cap and a 512 MiB generic allocated-body cap. A truthful bitmap is
  KiB-scale, and `havePut` would otherwise pin copies of a 512 MiB answer in the 32-entry probe
  cache, so `serveHave` refuses the same bound before `get()`: that is hostile-peer `/have`
  amplification closed on both ends.
* 3-digit HTTP status codes (`httpStatusIs` src/proto.zig), so a prefix-matched `2000` is not
  200 and `4040` is not a healthy miss.
* 206 `Content-Length` equal to the Content-Range window (`checkRangeReply`), so a short body
  under a matching window is refused.
* An advertised `X-Piece-Size: 0` refused.

**Fuzz harnesses over every untrusted-input parser**, for regression resistance on the B1/B2/B3/B4
parsers and against drift between the ingestion and dial gates: request heads and peer replies
(the auth/path/range pipeline, Content-Range binding on 206 bodies, `HaveBits.hasPiece` against
packed bits and grid mismatch), lease JSON, the URL
codec pair across the trust boundary, the FUSE path gate, `relOk`, `parseV4` diffed against libc
`inet_pton` across the whole input space, the sidecar piece-size
header, the piece-hash manifest codec, handover state and req/ack decoding, CLI flag value
parsing, and status.json liveness parsing (src/peer.zig, src/proto.zig, src/discover.zig,
src/fuse_fs.zig, src/store.zig, src/piece.zig, src/handover.zig, src/main.zig).
Seed corpora share one framing helper (src/fuzzcorpus.zig) so `Smith.slice` feeds codec bytes
rather than a length prefix taken from the payload.

**Lease validation**, against discovery self-partitioning and malformed documents on B3: expired
filtered, corrupt skipped, self skipped, id charset enforced at publish with a hostname
fallback, and incoming JSON checked (`Catalog.refresh` skips an `id` that fails `validId`, so a
planted `"id":"spark1\u200b"` is not a peer). Advertised addresses must be dotted quads:
`--advertise` refuses names at parse, and `--seed` hostnames resolve exactly once at mount or
fail loudly (`validId` and lease filtering src/discover.zig; `buildSeeds` src/main.zig).

| Control | Location | Covers |
|---|---|---|
| Two independent concurrency caps: 16 inbound handlers with atomic claim-then-check, and at most 16 outbound probe workers per fill (`@min(todo, Server.max_inflight)` in `fillFromPeers` src/peer.zig), over a 32-entry registry of distinct rel paths being probed (`Catalog.probe_inflight_cap` and `probeTryClaim` src/discover.zig). That registry is a dedupe of overlapping fills, not a wire cap: a `probeTryClaim` overflow returns `.overflow`, and `fillFromPeers` src/peer.zig probes on anything that is not `.busy`, so a burst of more than 32 distinct paths probes every path, bounded only by the 16 workers each fill spawns | `Server.max_inflight` src/peer.zig; `Catalog.probe_inflight_cap` src/discover.zig | Unbounded thread and connection growth, per fill |
| Socket timeouts: 30 s steady-state, 15 s dial, 10 s head, length-scaled body budget | src/peer.zig | Stalled-peer slot retention |
| Range clamping to file size; one reusable piece-sized hydration buffer | `serveData` and `hydrateRange` src/peer.zig | Server-side allocation driven by attacker-chosen ranges |
| Regular-file gate before any cache work on `/have` and `/data`: directories and other non-regular origin objects answer 404 instead of reaching hydration's pread on a directory fd, which surfaced as a misattributed 502 | `originRegular` src/peer.zig | B2 validation: non-regular paths driving cache writes and wrong-status replies |

### CLI gates

Silent no-op runs are the failure to avoid: an accepted-and-ignored flag leaves an operator
believing an option took effect. `parseArgs` and the command entry points (src/main.zig) refuse
rather than ignore.

* **Scope.** Mount-only options are refused on status/peers/pin/pins/unpin/verify/dupes/pull/update
  (`rejectOutsideMount`, which shares the `mountScope` predicate with the `MODELFS_ID` read);
  `config` accepts them because it reports mount's own knobs. `--all` is refused outside dupes
  and `--revision`/`--dest` outside pull (`rejectOutsideCommand`).
* **Shape.** Positional arity is enforced at parse (exit 2), percentages clamp to 0..100
  (`parsePercent`), and watermark ordering is validated cross-field (`cull.ordered`).
* **Error channel.** JSON mode makes the refusal the contract rather than a side channel:
  `diagKind` (src/main.zig) emits exactly one `{"error":...}` object as the last stderr line
  (`kind` `usage` at exit 2, `kind` `failed` at exit 1), so a parser reading that line gets the
  refusal instead of human prose. Text mode is unchanged. The object is bounded to a 512-byte
  message plus two fixed fallback strings, and it holds no secret; the CLI entry point above
  names which commands emit it.
* **Paths.** `--origin` must be an existing directory for mount, peers, verify, dupes, and
  pull (`resolveOriginDir`): a regular file realpaths fine but can never hold leases or serve
  joined reads, and `dupes --all` would otherwise exit 0 as an empty scan. Cache and mountpoint
  paths that exist as a regular file are refused as "not a directory" (`ensureDirReal`). An
  origin overlapping the cache is refused at mount (`pathsOverlap`), since piece files would
  land on the shared store.
* **Addresses.** Port 0 is refused on `--listen`/`--advertise`/`--seed` (an ephemeral bind whose
  lease would still advertise 0), and `--advertise`/`--seed` refuse `0.0.0.0` and
  `255.255.255.255` (`isDialableHost`).
* **Secrets and environment.** `MODELFS_PSK_VALUE` is exclusive of `--psk`/`MODELFS_PSK` on
  mount and config (`mountScope`, `ConflictingPsk` in `parseArgs`, src/main.zig; post-`v0.27.0`
  `main` -- on the tag the refusal was mount-only); the inline PSK is capped at
  `proto.max_psk_bytes` like the file form; empty origin/cache/psk flags and an empty mount
  (`refuseEmpty`); every `MODELFS_*` value is whitespace-trimmed with empty counting as unset,
  except a whitespace-only `MODELFS_PSK_VALUE` which is refused as empty; and any `MODELFS_*`
  name outside the documented set is refused as a typo (`checkKnownEnv`), so harness knobs
  cannot squat on the daemon's env namespace.

### Build hardening

| Control | Location | Covers |
|---|---|---|
| PIE, PIC, stack canaries, stack probes, full RELRO, BIND_NOW, a non-executable stack, and no DT_RPATH/DT_RUNPATH on the shipped image; DWARF stripped from every non-Debug build; build-id frozen at none; gate `-Dsanitize-c=full` leg (post-`v0.27.0` `main`) | `exe.pie`, `exe_mod.pic`, `stack_protector`, `stack_check`, `link_z_relro`, `each_lib_rpath`, `build_id`, `strip`, and `checkHardenedElf` in build.zig; `assert_static_elf` in scripts/lib.sh for the static release binaries; `sanitize_c` in build.zig via `scripts/check.sh` | B5: a fixed-address networked daemon, an uninstrumented ReleaseFast stack, lazy binding, an executable stack, a build-host `-L` baked into the spark image, a random build-id, and a `DW_AT_comp_dir` build-path leak in release binaries |

### Release and binary replacement

| Control | Location | Covers |
|---|---|---|
| `--repo` held to `owner/name` (no `://`, no second slash, no `.`/`..` side, 100 bytes per side) before the API URL is built | `validRepo` / `repoPartOk` / `releaseApiUrl` src/update.zig | B7: a URL pasted into the flag is refused rather than fetched, and the repo cannot inject path or query syntax into the endpoint |
| Every remote URL, including both `browser_download_url` values taken from the release JSON and the page URL printed by `--check`, must be `https` with no userinfo or whitespace and a host in `github.com`, `*.github.com`, `*.githubusercontent.com` | `trustedGithubUrl` / `hostTrusted` src/update.zig, applied in `decide` and before each `fetchUrl` in `cmdUpdate` | B7/S: `github.com.evil.com`, `evil@github.com`, `http://api.github.com`, and a release document redirecting assets to an attacker's host are all refused before a byte is fetched |
| SHA-256 of the asset must equal the sidecar line naming that exact asset, with the `  ` or ` *` separator `sha256sum` writes; a sidecar with no such line is refused | `parseChecksum` / `checksumMatches` / `decide` src/update.zig | B7/T: transport corruption, truncation, and an asset swapped for a different file from the same release. Not publisher identity (R11) |
| Per-request byte caps with `WriteFailed` past the cap reported as `BodyTooLarge`, fetch deadlines (`fetchWithTimeout` src/httpfetch.zig/`assetFetchTimeout` src/update.zig: 30 s base + 1 MiB/s of cap, `FetchTimeout` on expiry), and `.current`/`.ahead` short-circuit before any download | `max_json_bytes`, `max_sums_bytes`, `max_asset_bytes` in `fetchUrl`; `decide` src/update.zig | B7/D: a hostile or broken release cannot drive unbounded allocation, hang the CLI on a stalled host, or force a 100 MiB download to compare versions |
| Staged write beside the destination with `O_NOFOLLOW | O_NONBLOCK` at mode 0755, renamed onto `/proc/self/exe`'s target, staging file unlinked on both failure arms; the staged bytes must first pass the build-time hardening bar (post-`v0.27.0` `main`) | `replaceVerifiedPath` src/update.zig, `verifyHardenedElf` src/elf_check.zig, `sys.writeFileExec` src/sys.zig | B7/T: a failed write leaves the installed binary intact, a planted symlink at the staging name fails closed instead of receiving the bytes, and non-ELF or hardening-weakened bytes from a compromised release are refused as `UnverifiedElf` before the rename. Not publisher identity (R11): a hardened malicious binary passes |
| `GITHUB_TOKEN` is environment-only and trimmed; empty counts as unset, interior CR/LF and a value past `max_token_bytes` are refused, and it is sent as a privileged header on the first request only to trusted hosts | `githubBearer` src/update.zig, `fetchUrl` `privileged_headers`, `fetchNoRedirectLeak` src/httpfetch.zig, `cmdUpdate` `src/main.zig` | B7/I: the token stays off argv and out of a redirected third-party request; core dumps are disabled while it is in memory and the bearer buffer is wiped on exit |
| The handover gate is unchanged by a self-update: a live daemon still refuses a request it does not own and still requires `SIGUSR2` | `handover.reqOwnerOk` src/handover.zig, `onUsr2` / `execHandover` src/fuse_fs.zig | B4: replacing the on-disk binary does not let a different local uid drive the exec; the run that replaced it is the one that asks |

### Recovery plane (NAS units and root wrappers)

| Control | Location | Covers |
|---|---|---|
| Nothing destructive runs without an explicit `--execute`; the default path prints the plan and exits 0 | `dr_pool_restore.sh`, `dr_point_restore.sh` (installed as `modelfs-pool-restore`, `modelfs-point-restore`) | B8/E: an operator reading a recovery step, or a script running one, cannot destroy live data by accident |
| Dataset operands starting with `-` are refused before reaching `zfs` or syncoid's option parser, and a mounted destination is refused without `--force`; a point restore demands at least one `--copy`, refuses an absolute or `..`-escaping path, and refuses to reuse an existing clone dataset or mountpoint | the dash-leading gate and the `mounted` check in `dr_pool_restore.sh`; the `COPY_PATHS` and clone checks in `dr_point_restore.sh` | B8/E: an `MF_RESTORE_*` value cannot turn into a remote, destructive option, a `zfs recv -F` cannot silently replace a live export, and a leftover clone cannot silently become the restore source |
| `MF_OFFSITE_DATASET` unset fails closed rather than defaulting, and `backup_config.sh` reports a shipped placeholder as a placeholder | `check_offsite.sh`, `PLACEHOLDERS` in `scripts/backup_config.sh` | B8/R: production snapshots cannot be blessed as the offsite copy by a default |
| Pull units fail loudly instead of hanging: `BatchMode=yes`, `ConnectTimeout=30`, a finite `TimeoutStartSec`, `Requires=zfs-import.target`, and `OnFailure=notify-admin@%n.service` on every unit | `scripts/nas/syncoid-models.service`, the five timers, `scripts/nas/notify-admin@.service` | B8/D: a stopped pull or a missing host key raises an alarm rather than sitting silent |
| The alarm and notifier units are sandboxed (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`); `syncoid-models.service` carries the same set minus `ProtectHome=yes`, whose absence the unit explains (the SSH identity lives under `/root/.ssh`); `modelfs-drill.service` carries only `PrivateTmp=yes` and `UMask=0077`, because `zfs clone` and `zfs destroy` need `CAP_SYS_ADMIN` | `scripts/nas/*.service` | B8/E: an alarm or restore wrapper that reads a log cannot write the filesystem or gain privilege. The two exceptions are root with a narrower rationale, not an oversight |
| Monthlies are `zfs hold` tagged after every pull, so a recursive destroy needs an explicit release; a missing hold fails the unit | `scripts/hold_monthlies.sh`, `ExecStartPost` in `syncoid-models.service` | B8/D: a `destroy -r` on the replica cannot silently take the pool-loss copy with it |
| Snapshot cadence is pinned to UTC (`TZ=UTC` drop-in, `OnCalendar=... UTC`) rather than host wall clock | `scripts/nas/drop-ins/sanoid.service.d/tz.conf`, the timer `OnCalendar` lines | B8/D: a DST transition cannot skip or double an hourly snapshot and quietly widen the RPO |
| The gate refuses a shipped unit or drop-in that exports a `MODELFS_` knob, carries a secret on `ExecStart`, or points at a `/tmp` payload | the scan in `scripts/check.sh` between its marker comments, exercised by `scripts/test_nas_unit_policy.sh` | B8/S and B8/I: the units the NAS runs cannot carry the cluster PSK, name a daemon knob the daemon refuses, or leave run artifacts on tmpfs |
| Installed units are 0644 and the `usr/local/sbin` wrappers 0755, owned by the installing uid; the site's `sanoid.conf` is installed with `mv -nT`, so a later `--install` never overwrites it, and site drop-ins survive | the mode block and the `mv -nT` branch in `copy_one`, `scripts/install_nas_backup.sh` | B8/T: no local uid can change what the timers run, and a re-install cannot silently reset retention or the dataset names an operator edited on the host |

### Single points of failure, named honestly

* **The PSK is the only control on B2.** It carries authentication, membership, and, through the
  threat of forgery, the only barrier on read access to every weight in the cluster. Its loss is
  unrecoverable without manual redeployment to every node.
* **`relOk` plus `relIsCluster` are the path-safety controls** for every externally supplied
  path (FUSE `resolveRel`, peer `handleConn`, CLI `cmdPin`/`cmdVerify`/`cmdDupes`). Both are
  well tested and centrally defined, which is the right shape, but any new entry point that
  forgets them loses path containment.
* **The GitHub release publisher is the only control on B7.** Everything `modelfs update` verifies
  is fetched from the account that published the release, so that account is the whole trust
  base: the digest, the sidecar, and the asset are one publisher's three statements about itself.
  Compromise or mistake there is indistinguishable, to this code, from a legitimate release.
* **SSH's host-key check is the only control on B8.** One key pair is the only credential that
  copies the entire origin, and nothing here pins the key, restricts the pull to a subset, or
  checks what arrived ([R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream)). The alarm plane is weaker still: a plain log file is the only evidence a drill ran ([R14](#r14-recovery-alarms-trust-local-files-nothing-checks)).

---

## Gaps

Ranked by exploitability times impact. Fixes belong to sec-review passes; they are recorded here
with locations.

### R1: plaintext transport with inline credentials

**Unmitigated.** Every request carries `Authorization: Bearer <psk>` in cleartext
(src/peer.zig), and every piece moves unencrypted (`streamRange` src/peer.zig). Any host on path
(same L2, any router between racks, anyone doing ARP spoofing) reads weights and captures the
PSK. Auth is token-only over plain TCP.

### R2: peer-served piece integrity (mitigated)

blake3 on every chunk, never serve unverified bytes, now ships in
per-piece form.

Every admitted piece (origin fill, verified peer fill, write-through) records a blake3 digest
(`finishPiece`/`completeFill` src/store.zig). A node that wrote or fully read a file publishes
those digests as a piece-hash manifest on the origin under `.cluster/manifests/`
(`Store.publishManifest`), and readers load it as the trust reference for peer fills
(`expectedHash`).

A peer fill with no trusted digest is not attempted; the piece hydrates from the origin instead.
Fetched bytes that fail verification are discarded unmarked and refilled from the origin
(`hydratePiece` src/fuse_fs.zig, `fill_err_verify`). Cached bytes are re-verified before every
`/data` serve (`verifyRange` src/peer.zig, `serve_verify_fail`), and a
mismatch both refuses the serve **and** heals the piece (`Store.healPieceIfGen` src/store.zig
clears the mark only at the verified generation, so the next fill re-hydrates from the origin
instead of failing forever). `modelfs verify <rel>`
rehashes a whole file's cached pieces against the manifest and clears mismatched marks the same
way (`cmdVerify` src/main.zig).

At-rest corruption (hole zeros, bit rot) is therefore detected and self-healed at serve time,
and auditable on demand, instead of reading as valid data.

Residuals:

* Local FUSE reads are not re-verified per read, only peer serves are, so a piece that is
  corrupt but never served to a peer waits for `modelfs verify` or a peer request.
* A file with no manifest (written outside modelfs, or a legacy pre-upgrade cache) has no trust
  reference, so its fills stay origin-only and its already-cached pieces serve unverified until
  a manifest appears. The first node that fully origin-reads it publishes one on close, and a
  transient manifest-load failure (an NFS negative-cache absence) is retried after
  `manifest_retry_ms` rather than remembered for the entry's lifetime, so a just-published
  manifest is picked up on a later miss (`expectedHash` src/store.zig).
* Origin tampering (B3) can forge a manifest, which is the same trust the file bytes themselves
  already place in the origin.
* Local tampering of sidecars is still [R7](#r7-cache-artifacts-trusted-without-verification).

### R3: static shared PSK, no rotation or revocation

**Operational only.** One credential authenticates every node forever (`loadPsk` src/main.zig):
no expiry, no identity. The 32-byte floor (`proto.min_psk_bytes` src/proto.zig) stops a
guessable secret from being the weak point, but does not change the sharing: node compromise
equals cluster compromise, and the departure of a node requires cluster-wide key regeneration
by hand.

### R4: trivial peer-service saturation

**Partially bounded.** The 16-slot cap (src/peer.zig) is global, not per-source, and slots are
occupied before and during auth. Sixteen cycling connections, each held to the 10 s head
deadline plus up to another 10 s of bounded body drain when the head declares a
Content-Length (`drainDeclaredBody`: 64 KiB / 10 s cap, before auth), deny all peer fills
cluster-wide while the node itself stays up, degrading every other node's miss path to origin
speed.

### R5: lease poisoning enables PSK capture

**Unmitigated.** With origin write access, and the NFS export's own ACLs are the only gate, an
attacker publishes `<origin>/.cluster/<id>.json` pointing at their IP with a high `mbps`.
Victims dial it and transmit the PSK in a Bearer header over plaintext (src/discover.zig,
src/peer.zig). Origin write access therefore converts into full cluster credential compromise,
not just redirect denial of service.

The same handoff is available at mount through `--seed HOST` if DNS or `/etc/hosts` on that node
maps HOST to the attacker (`buildSeeds` src/main.zig): the seed is resolved once and then dialed
like any other path.

### R6: authenticated amplification and cache littering

**Bounded only by cull watermarks.** Any PSK holder can request arbitrary ranges of arbitrary
origin files from any node. Each miss forces an origin pread plus an NVMe write on the victim
(`hydrateRange` src/peer.zig), letting one host fill every node's cache disk with chosen data
and multiply NFS load.

Per endpoint: `/data` forces origin stats plus full-piece hydration per request. `/have` is an
origin stat plus a cache-entry load, unless the bitmap would exceed 16 MiB, in which case it is
a 500 with no entry opened.

Culling eventually evicts the litter; nothing prevents the cycle.

### R7: cache artifacts trusted without verification

**Not prevented.** Bitfield metadata loaded from `meta/*.pieces` determines which holes read as
zeros and which hydrate (store walk and load paths, sidecar load, src/store.zig). A local writer,
or malware running as the daemon uid, can flip bits to feed engines zero-filled weight regions,
or plant pin markers to make junk uncullable. The precondition is local, but the daemon performs
no integrity check of its own state.

Closed crash windows, which are not part of the remaining gap: size-change and same-size rewrite
(mtime/ctime/ino, with `st_ctim` in the v2 `OriginId` trailer src/store.zig:
a preserved-mtime rewrite via `cp -a`/`rsync -t` moves ctime, which
`utimensat` cannot set back, so the marks wipe) wipes now persist to the
sidecar (reconcile and the shrink branch save the reset
bitfield plus an optional origin-identity trailer), and unlink and rename drop cache identity
even when the origin name is already gone (`Store.unlinkOrigin`/`Store.renameOrigin`), so a FUSE
retry after a lost reply cannot resurrect a deleted file's bits over a same-size recreate.
A replayed FUSE `truncate` likewise converges as a no-op instead of re-wiping
(`Store.applyTruncate` src/store.zig records the applied `OriginId`/size/generations;
`truncateWithClose` src/fuse_fs.zig no longer reports a close failure after the truncate landed).

### R8: crash-time PSK spill (mitigated)

Mount zeros `RLIMIT_CORE` after loading the secret (`disableCoreDumps` src/main.zig), X-fills
`MODELFS_PSK_VALUE` in the environment in place (`scrubPskEnv`: the entry stays, the bytes go),
and `secureZero`s the in-memory copy on teardown. A `setrlimit` failure refuses to start (`cmdMount`).

Residual: the secret still lives in process memory for the mount's lifetime.

### R9: rejected-request anonymity (mitigated)

401 and 405 rejections log the source address, rate-limited to one journal line per second
(`claimAuthWarn`/`claimMethodWarn` src/peer.zig), and scanner noise counts under
`http_malformed`/`http_405`.

Residuals: successful requests still carry no per-source audit trail, and a multi-source flood
names at most one source per window.

### R10: pulled origin artifacts land owner-only (mitigated)

**Mitigated for files `modelfs pull` creates.** `stagePartial` (src/hf.zig, via `openPartial`
in `fetchOne`) opens `<name>.part` with
`O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_NONBLOCK` at `pull_file_mode` 0600 and
`fchmod`s the fd to 0600 before any body streams, so the caller's umask and a leftover
0644 `.part` both end at 0600; the completing `rename` keeps that mode, so neither the
in-progress `.part` nor the finished weight is readable by another local uid on the pull
node. This matches the cache path, which holds weights 0600 in 0700 directories
(`cache_data_mode` / `cache_dir_mode` src/store.zig), and `status.json`, sidecars, and pin
markers at 0600 (`writeFileOwnerOnly` src/sys.zig).

Residuals, named plainly: destination directories are still requested 0755 (`sys.mkdirAll`
in `fetchOne`), so pulled paths and their existence remain listable by other uids even
though file contents are owner-only; a file already present at the listed size is skipped
(`pull` src/hf.zig) without re-moding, so a pre-0600 or operator-copied origin file keeps
its published mode; and over NFS the 0600 still yields to the export's own access
discipline, so any host the export admits as the owner or root reads the file regardless.
Weights already published to the origin by an operator's own copy step carry whatever mode
that step chose.

The blast radius is the origin tree's own mode discipline, not a traversal: paths are gated by
`relOk` and `relIsCluster` in both `parseTree` and `cmdPull`, so a hostile listing cannot place
these files.

### R11: self-update trusts the publisher, not just the bytes

**Not mitigated.** `decide` (src/update.zig) compares the asset's SHA-256 against the line
`parseChecksum` finds in a `SHA256SUMS` the same release document pointed at, fetched from the
same host moments earlier. That proves the two downloads agree and were not altered in transit.
It does not prove who published either.

So the trust base for `modelfs update` is one GitHub account and whatever secures it: an
compromised maintainer account, a leaked upload token, a release edited after the fact, or a
GitHub-side compromise all produce a self-consistent pair and install. There is no detached
signature, no pinned digest an operator can compare offline, no transparency log, and no
confirmation step between "verified" and "installed".

Reach is what makes it worth naming: the installed bytes are the daemon, so a single accepted
release is code execution on every node an operator updates, and the same run hands the new image
a live FUSE session, the peer listen sockets, and the cluster PSK (B7, B4).

Countermeasures that exist and are worth saying plainly: TLS with the platform trust store,
`trustedGithubUrl` on every URL including the ones the release document itself supplies, the
digest check, the hardened-ELF bar on the staged file (`verifyHardenedElf` src/elf_check.zig;
post-`v0.27.0` `main`: PIE, full RELRO/BIND_NOW, RW GNU_STACK, no RPATH/RUNPATH, refusal as
`UnverifiedElf`), and a mode where an operator who does not run `modelfs update` is never
exposed to this path at all. The ELF bar blocks non-ELF and hardening-weakened payloads; a
hardened malicious binary from the same compromised account still passes, so R11 stands. The
gap is the publisher binding, and closing it means a signature or a pinned
digest, which is a design change for a later pass, not a bug here.

### R12: self-update replaces the installed binary and triggers handover

**No mitigation beyond the filesystem and the hardened-ELF bar.** `replaceExecutable` (src/update.zig) resolves
`/proc/self/exe` and renames the verified bytes over it at mode 0755; on post-`v0.27.0` `main`
the staged file must first pass `verifyHardenedElf` (src/elf_check.zig) inside
`replaceVerifiedPath`. Write access to that path's
directory is therefore full control of the next `modelfs` invocation, of the next daemon start on
a node that runs the mount from a unit or an operator script, and, once a daemon is live, of the
running mount itself: `cmdUpdate` falls through to `cmdReload` (`liveDaemon` gate on
`status.json`), and the B4 handover gives the new image the FUSE session, the peer sockets, and
the PSK.

Two things make this narrower than a remote exploit and worth stating rather than leaving
implied. The command needs the operator to run it, and a local uid that cannot write the binary's
directory cannot trigger it. But a directory-writable install (a user-local `~/bin` or a
world-writable `/usr/local/bin` image) turns any local uid into one, and nothing in the command
distinguishes "the operator asked for a newer release" from "someone else wrote those bytes
first": the running binary is never hashed before it is replaced, and the installed digest is
never recorded afterwards, so post-hoc attribution rests on the operator's terminal scrollback
and the GitHub release record ([B7/R](#b7-cli-to-github-releases-self-update)).

### R13: replica pull authenticates with one key and verifies nothing in the stream

**Partially mitigated.** `syncoid-models.service` pulls the entire origin to the replica host
over one SSH session as root, with the identity in `/root/.ssh` and the destination named by
`MF_SYNCOID_SRC` / `MF_SYNCOID_DEST`. ZFS verifies its own stream framing and `--recursive`
brings every child dataset, but nothing in this repository pins a host key, restricts the pull to
a dataset subset, or checks what arrived after the recv. A compromised NAS, a poisoned
`known_hosts`, or a rewritten drop-in therefore produces a replica holding attacker-chosen
datasets, and a later `modelfs-pool-restore --execute` from that replica restores them. The
controls that do exist are named under
[Recovery plane](#recovery-plane-nas-units-and-root-wrappers): `BatchMode=yes`,
`ConnectTimeout=30`, the unit sandbox, the pull direction (a push would let NAS root destroy the
copy with the same credential that destroys `tank/ai`), and monthlies held against a
recursive destroy. The intended fix is named in the unit itself: a dedicated replica user's key,
overriding the shipped `MF_SYNCOID_SRC` placeholder through a drop-in. It is a host action, so
until an operator takes it the pull authenticates as whoever root can become on the replica host.

### R14: recovery alarms trust local files nothing checks

**Not prevented.** `check_drill_log.sh` decides whether the monthly restore drill succeeded by
parsing the newest drill record of `/var/log/modelfs-drill.log` (UTC stamp, snapshot name with
`@`, `ok`, and every measured field `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=`;
a bare stamp-plus-`ok` note matches none of those checks and cannot silence the alarm, and a
trailing non-record, such as a leftover backup-config capture, is skipped and cannot be the
record a fresh stamp would be); `check_offsite.sh` and
`dr_restore_drill.sh --age-only` decide the same way from `zfs list` output and that log. Neither
checks the file's owner or mode, and nothing keeps the log off a filesystem any local uid can
write. A uid that can append a full-shaped forged record silences the only evidence a drill ran;
the measured-fields gate raised the forgery from one bare line to copying the drill's own field
shape, not to a credential. A uid that can
remove it makes the daily timer fail, which pages rather than hides, so the write is the
cheaper attack. The same is true of the restore log `dr_pool_restore.sh` appends to: it is the
only record a pool restore happened, and it lives only on the machine that performed it.

### Closed: `status.json` world-readable at the cache root

The file is created 0600 (`writeFileOwnerOnly` src/sys.zig) and leftover 0644 files are tightened
on the next publish. Residual: the daemon's own uid can already ptrace the live secret (see
Secrets flow); `modelfs status` as another uid now fails with EACCES rather than printing the
document.

---

## Abuse cases

What a hostile actor can do, with the enabling path named. Cases 1 to 5 need the PSK: a
legitimate but curious node, a compromised spark, or anyone who captured it off the wire per R1.
Case 6 needs write access to the cache directory; Case 7 needs daemon uid access (cache directory
write plus signal permission); Case 8 needs only a local uid on a node that pulls, or read access
to the export. Case 9 is the publisher, not a network attacker: the hostile party holds a
legitimate GitHub account and publishes normally. Case 10 needs write access to the directory
holding the installed binary.

1. **Bulk weight exfiltration.** Enumerate paths (any `relOk`-clean string; `replyOriginStat`
   src/peer.zig distinguishes 404 absent from 400 over-long from 502 origin-broken), then
   `GET /data?path=<rel>` with successive `Range` headers to pull entire files from any node, at
   line rate via sendfile (`streamRange` src/peer.zig). No quota, rate limit, or audit trail
   distinguishes this from normal fills.
2. **Silent model poisoning (closed).** A hostile peer answering a `/data` fetch with crafted
   bytes gets them discarded: the victim verifies against the trusted digest before admit
   (`hydratePiece`, `fill_err_verify`) and refills from the origin. Pre-upgrade poison already
   sitting in a cache serves until that file's manifest appears, because a legacy piece has no
   reference to prove it wrong; `modelfs verify` then finds and clears it. At-rest corruption
   found at serve time is refused and self-healed.
3. **Route hijack for interception.** Publish a lease advertising the attacker's IP with a high
   `mbps` (prior conversion src/discover.zig); victims preferentially connect and present the
   PSK, and the attacker now sees and can selectively alter fetch traffic. Equivalently, poison
   DNS or `/etc/hosts` for a `--seed HOST` at the victim's mount (`buildSeeds` src/main.zig).
4. **Cluster slowdown.** Hold all 16 handler slots with idle connections (R4), or issue
   wide-range `/data` requests for uncached origin files to convert peer traffic into NFS load
   on the origin (R6). Either degrades every engine read behind the mount without violating a
   single auth check.
5. **Cache-disk exhaustion on a victim.** Continuously fetch distinct large ranges so the
   victim's cache filesystem fills with attacker-chosen pieces. Culling (`cullLoop`
   src/fuse_fs.zig) fights back, but pinned files and active transfers are exempt (`cullOne`
   skip conditions and `punchPiece`'s xfer guard, src/store.zig), so steady pressure raises IO
   load and evicts useful pieces.
6. **Pin junk against cull, locally.** `modelfs pin <rel> --origin <dir>` writes a marker under
   `cache/pin/` with a `relOk` plus `relIsCluster` check, no PSK and no running daemon (`cmdPin`
   src/main.zig). It refuses, exit 2, before any cache directory is created when neither
   `--origin` nor `MODELFS_ORIGIN` is set, so a pin can no longer land under the default cache
   for a file the live mount still culls. Any local uid that can write the cache dir and name an
   origin can still make attacker-chosen model paths uncullable, compounding case 5, and planting
   files directly in `pin/` needs no origin at all. `.cluster` names are refused.
7. **Local process image replacement and PSK extraction via Handover.** A compromised local
   process running as the daemon's uid (or as root) writes `<cache>/update.req` naming an
   arbitrary executable path; a different local uid is refused by the request-owner check
   (`handover.reqOwnerOk` src/handover.zig), so write access to a group- or world-writable cache
   root alone is no longer enough. It then signals `SIGUSR2` (`cmdReload` src/main.zig, `onUsr2`
   src/fuse_fs.zig). The running daemon
   encodes its state, unsets `CLOEXEC` on the sealed memfd and descriptors, and executes
   `execve(replacement_bin, ["modelfs", "_handover", "--state-fd", N], environ)` (`execHandover`
   src/fuse_fs.zig). The replacement binary extracts the cluster PSK from the memfd (`readStateFd`
   src/handover.zig) and inherits the FUSE session and peer HTTP listen sockets. This enables
   credential extraction and execution persistence even on systems with `ptrace` restricted
   (`kernel.yama.ptrace_scope`).
8. **Reading a pull's listing, and any pre-existing origin file, locally.** A weight freshly
   pulled by `modelfs pull` is no longer readable this way: `stagePartial` (src/hf.zig)
   fchmods the `.part` fd to 0600 and the rename keeps it
   ([R10](#r10-pulled-origin-artifacts-land-owner-only-mitigated)). What another uid on the pull
   node can still do, with no PSK and no mount access, is list the 0755 destination
   directories (`sys.mkdirAll` in `fetchOne`) and read any weight already on the origin at a
   looser mode: an operator-copied file, or one a rerun skips at the listed size without
   re-moding (`pull` src/hf.zig). Over NFS the same listing and those looser-mode files are
   reachable by every host the export admits, so a broadly-shared export still publishes the
   origin's layout, and any non-0600 weights on it, to all of its readers.
9. **Shipping code through a release an operator trusts.** A publisher holding the GitHub account
   publishes an ordinary release whose asset is built from an attacker-controlled source tree, with
   a matching `SHA256SUMS` line, because both files come from that same account. `trustedGithubUrl`
   passes, `decide` returns `.replaced`, the staged file passes `verifyHardenedElf`
   (src/elf_check.zig, post-`v0.27.0` `main`) if the payload keeps the hardening bar, and the bytes
   land over `/proc/self/exe` at 0755 (`replaceVerifiedPath` src/update.zig). Every operator who then runs `modelfs update` on a node
   with a live mount also hands that image the FUSE session, the peer listen sockets, and the
   cluster PSK, because `cmdUpdate` falls through to the handover. Nothing in the path records the
   installed digest, so the surviving evidence is the release record and the operator's terminal
   ([R11](#r11-self-update-trusts-the-publisher-not-just-the-bytes), [R12](#r12-self-update-replaces-the-installed-binary-and-triggers-handover)).
10. **Owning a directory-writable install.** Where `modelfs` is installed in a directory any local
    uid can write, that uid can rename its own bytes over the binary and then ask the live daemon
    to run them: it writes `update.req` naming the path it just installed, and
    `handover.reqOwnerOk` (src/handover.zig) is satisfied because the request is owned by the
    uid that wrote it, so the B4 check that stops a *different* local uid does not apply. The
    replacement image inherits the FUSE session, the peer listen sockets, and the PSK from the
    sealed memfd, with no ptrace and no `SIGUSR2` from anyone else. On an install that is not
    directory-writable, the same chain is reachable only through the publisher path (case 9).
11. **Poisoning the replica, then the restore.** An attacker who is the NAS, or who can write the
    replica host's `/root/.ssh/known_hosts` or the `MF_SYNCOID_SRC` drop-in, feeds the daily
    `syncoid-models.service` pull a stream that `--recursive` lands whole on the replica. ZFS
    verifies the stream framing, not the sender, and the replica stores what arrived as
    authoritative ([R13](#r13-replica-pull-authenticates-with-one-key-and-verifies-nothing-in-the-stream)).
    The enabling path is the `ExecStart` in `scripts/nas/syncoid-models.service`; the payoff comes
    later, when an operator runs `modelfs-pool-restore --execute` after a real pool loss and the
    attacker's datasets become the origin.
12. **Silencing the only evidence the backups work.** A local uid on the NAS that can append to
    `/var/log/modelfs-drill.log` writes one full-shaped forged record (stamp, snapshot, `ok`,
    and the measured `snap_age_s=`/`clone_s=`/`drift=`/`sample=`/`replica=` fields -- a bare
    stamp-plus-`ok` note no longer counts) and keeps `check_drill_log.sh`
    green for 35 days while no drill, snapshot restore, or offsite check ever runs
    ([R14](#r14-recovery-alarms-trust-local-files-nothing-checks)). The alarm scripts parse that
    line and never look at the file's owner; `notify-admin@.service` fires only when the script
    exits nonzero, and a fresh stamp is what keeps it from doing so.

**Closed:** reading `status.json` as another uid. The artifact is 0600. Cross-uid theft from the
per-node cache stays closed by 0600 files and 0700 dirs; leftover 0755 `data/`/`meta/`/`pin/`,
which listed cached and pinned names, are tightened on `ensureLayout`. Origin copies
`modelfs pull` creates land 0600 like the cache (`stagePartial`, R10); origin files published
by other means keep whatever mode that step chose, and destination directories stay 0755, so
pulled names remain listable even where their contents are owner-only.

**Trust placed in client-side enforcement: none found.** The server validates path, method,
range, and auth independently. Clients trust peer-supplied bitmaps only for routing
(`Catalog.havePut` src/discover.zig): hits and healthy 404 misses are cached for 2 s, a stale hit
routes to a peer that no longer has the piece and falls through to the next path or the origin,
a stale miss delays noticing that peer for one TTL, and connection failures are never cached.
Wrong data from a peer is caught by digest verification at the fetching node (R2), not by
client-enforcement holes. An `X-Piece-Size` mismatch discards the answer.

---

## Response readiness

**Audit trail.** Per-node journald logs carry failure-only events: 401 and 405 with source
address at most once per second, failed fetches with `ip:port`, origin errors (per-request for
peer HTTP; edge-triggered at `Store.noteOriginIo` for FUSE origin I/O and discovery-tick lease
publish and refresh), pin and unpin state changes, handover execution events (`updated pid {d}` on success;
handover exec/restore errors and pre-init signals logged; unopenable requests ignored silently), and membership changes (`cluster peers N -> M`).
The tick counters add serving volume (`http_ok`, `bytes_to_peer`), wrong-method probes
(`http_405`), handler time (`http_us`), FUSE metadata time (`md_us`), `lease_err`/`meta_err`, and
saturation (`http_dropped`). status.json exposes lifetime aggregates, `origin_down`, a wall-clock
`now_s`, a same-machine monotonic `mono_s`, and a suspend-inclusive `boot_s` that the wedge gate
prefers (`logStatsTick` and the status write, src/fuse_fs.zig). Still missing: a persistent, centralized record, and
per-client attribution of successful requests.

The recovery plane has the same gap in a smaller form. A successful backup, drill, or restore
leaves one line in a log on the host that performed it (`/var/log/modelfs-drill.log`,
`/var/log/modelfs-pool-restore.log`) and nothing else: no remote copy, no per-run identity, and
nothing that survives the host. A replica that has silently stopped pulling is visible only as
`syncoid-models.service` failing, which the `OnFailure=` notifier records as one `logger` line on
the replica itself.

**Vulnerability handling.** [SECURITY.md](../SECURITY.md) names the supported version (`v0.27.0`
is current, and fixes land on `main` and ship as the next tag, with no backport line) and the
route from report to shipped fix: email the maintainer at the address that policy names, and
do not open a public issue. GitHub private vulnerability reporting is not enabled on the
repository, so the email is the only intake; nothing here tracks whether mail sent to it is
read.

**Compromise recovery that exists today.** PSK regeneration guidance is in
[recovery.md](recovery.md), which also documents wiping caches before remounting after a
rollback. Post-upgrade poison can instead be found per file with `modelfs verify <rel>` once its
manifest exists.

**A bad self-update is the one incident with no documented path.** `modelfs update` overwrites
`/proc/self/exe` and, with a live mount, hands the new image the FUSE session and the PSK, but
nothing in the repository says how to tell which image a node is running, how to put the previous
one back, or how to decide that a release should not have been installed: the command records the
tag on the operator's stdout and nothing else. `modelfs version` prints the declared version, not
a digest. This is a gap in the documents, not a claim a later pass has to reconcile, and it belongs
with R11 and R12.

This document intentionally does not propose designs for the gaps; sec-review passes aimed by
the ranking above own those fixes.
