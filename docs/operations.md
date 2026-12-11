# Operations: ZFS, NFS, and FS-Cache layers

| Field | Value |
|---|---|
| Status | Ops runbook for this cluster; pairs with [architecture.md](architecture.md) |
| Date | 2026-08-27 |

The Rocky/RHEL NAS exports `tank/ai` at `/export/ai`, containing ordinary directories `hf/`, `gguf/`, `lora/`, and `.cluster/`. Share ownership is uid/gid **1000**; ModelFS nodes require write access for leases and manifests even when only reading weights.

| Host | Export mount | Cache layer |
|---|---|---|
| Desktop (Arch/Cachy) | `/ai` | `cachefilesd`, `fsc` on |
| Sparks (Ubuntu/DGX) | `/net/192.168.0.100/models` | **no** `fsc`; `modelfs` FUSE owns `/models` |

```mermaid
flowchart LR
  NAS["Rocky NAS :2049"] --> spark["Ubuntu/DGX sparks"]
  NAS --> desk["Arch/Cachy desktop"]
```

---

## 1. NAS (Rocky)

```bash
dnf install -y nfs-utils
systemctl enable --now nfs-server rpcbind

zfs create -o mountpoint=/export/ai -o compression=lz4 \
  -o recordsize=1M -o atime=off -o xattr=sa -o relatime=off -o sync=standard tank/ai

# Colon-separated sharenfs hosts are supported by OpenZFS on Linux.
zfs set sharenfs="rw=192.168.0.77:192.168.0.211:192.168.0.212,sync,root_squash,no_subtree_check" tank/ai
exportfs -v
showmount -e localhost

# Do not --add-service=nfs: it opens the default zone to all sources and
# makes later rich rules no-ops. Restrict NFS and NFSv3 helpers to the LAN.
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/24 service name=nfs accept'
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/24 service name=rpc-bind accept'
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/24 service name=mountd accept'
firewall-cmd --reload
```

Required maintenance timers:

```bash
systemctl enable --now zfs-scrub-monthly@tank.timer   # OpenZFS >= 2.1.3; detects silent bit rot on cold weights
systemctl enable --now smartd                         # early disk failure alerts
```

Scrub and `smartd` do not replace backups. Snapshots, replication, the hourly snapshot-age alarm, and the restore drill are required per [recovery.md](recovery.md) section 3 (`scripts/nas/` via `scripts/install_nas_backup.sh`); without them, deleted or overwritten weights are lost.

Notes:
* `sharenfs` restricts access to the desktop and two Sparks; keep firewall rules as a second layer. Never add entries to `/etc/exports` or edit OpenZFS-generated `/etc/exports.d/zfs.exports` (inspect only).
* `sync` preserves acknowledged writes across crashes; `root_squash` blocks client root from server root. Match uid/gid 1000 on clients and run ModelFS as that user.
* Confirm listener on the client-facing NIC with `ss -lntp | grep 2049`; fix SELinux `EACCES` with `setsebool -P nfs_export_all_rw 1`; keep `dedup=off`; copy LoRA bases with `cp --reflink=auto`.

---

## 2. Clients

### Desktop (Arch/Cachy): NFS at `/ai` + cachefilesd

```bash
pacman -S nfs-utils
paru -S cachefilesd
modprobe cachefiles
systemctl enable --now nfs-client.target cachefilesd
```

```
# /etc/fstab
192.168.0.100:/export/ai  /ai  nfs  vers=4.2,nconnect=8,rsize=1048576,wsize=1048576,hard,noatime,nosharecache,fsc,_netdev,nofail,x-systemd.automount,x-systemd.mount-timeout=15  0  0
```

### Sparks (Ubuntu/DGX): NFS origin, no fsc

`modelfs` replaces `cachefilesd`; origin must not set `fsc`.

```bash
apt-get install -y nfs-common fuse3
```

```
# /etc/fstab
192.168.0.100:/export/ai  /net/192.168.0.100/models  nfs4  vers=4.2,nconnect=8,rsize=1048576,wsize=1048576,hard,noatime,nosharecache,_netdev,nofail,x-systemd.automount,x-systemd.mount-timeout=15  0  0
```

```bash
sudo mkdir -p /net/192.168.0.100/models /models /var/cache/modelfs
sudo chown 1000:1000 /net/192.168.0.100/models /models /var/cache/modelfs
```

Start the daemon per [README.md](../README.md) Quickstart. No `autofs` package is used (`/net/...` is an ordinary path). `nofail` + automount keep NFS out of boot; `hard` retries interrupted I/O rather than returning partial ops (apps block while the NAS is unreachable).

### Hot update

`modelfs update` execs the new binary in place, transferring the FUSE connection, open handles, and mount knobs (origin, cache, id, mount path, piece size, watermarks, listen port, advertise, seeds, PSK, `--direct-io`/`--allow-other`, log level) over a sealed memfd without remounting or dropping cache.

Operational constraints:
* **Post-exec validation:** Knobs are validated **after** exec. An inherited value the new binary rejects (e.g., `--piece` misaligned to cache fs block size as of `0.15.0`) terminates the mount and names the rejected value on stderr instead of keeping the old image. Verify custom piece grids beforehand and keep a manual remount path; `update` cannot change the grid.
* **Upgrades vs rollbacks:** The state blob holds only fields the running image wrote; omitted fields default in newer images (absent log level = `info`), so one-step forward upgrades work. An unparseable blob, invalid knob (PSK `< 32`-byte floor, zero piece or listen port), or mismatched mountpoint aborts handover with a named stderr line and leaves the old image serving. `modelfs update` refuses releases `<=` running version; rolling back requires stopping the daemon, discarding v2 identity-trailer artifacts (`meta/*.pieces` sidecars and `.cluster/manifests/` entries, which pre-v2 binaries treat as corrupt, losing marks and peer-fill trust references until republish), and remounting manually.
* **Request ownership:** `<cache>/update.req` must be owned by the daemon's uid or root (the handover carries live session, peer sockets, and PSK). Run `modelfs update` as the daemon user (or `sudo` for a root daemon) and keep the cache root `0700`. A refused request writes no ack: CLI hits a 30 s timeout and the daemon logs `handover: <cache>/update.req is owned by uid ...`.

Check [CHANGELOG.md](../CHANGELOG.md) under `### Upgrade from <version>` for breaking changes before updating.

### Origin directory layout

On the mounted origin (desktop `/ai`, spark `/net/.../models`):

```bash
chown 1000:1000 /net/192.168.0.100/models   # or /ai on desktop
chmod 755 /net/192.168.0.100/models
mkdir -p /net/192.168.0.100/models/hf/{hub,datasets,xet} \
         /net/192.168.0.100/models/gguf /net/192.168.0.100/models/lora
chown -R 1000:1000 /net/192.168.0.100/models/hf \
                   /net/192.168.0.100/models/gguf \
                   /net/192.168.0.100/models/lora
```

Download as uid 1000, never `sudo`. If files appear as `nobody:nobody`, disable NFSv4 idmapping: `echo Y > /sys/module/nfs/parameters/nfs4_disable_idmapping` (module parameter, not sysctl; persist with `options nfs nfs4_disable_idmapping=Y` in `/etc/modprobe.d/nfs.conf`).

### Checks

| Question | Command |
|---|---|
| Is cachefilesd running (desktop)? | `pgrep -a cachefilesd` must show a process |
| Is FS-Cache actually attached (desktop)? | `findmnt /ai \| grep fsc` |
| Is the NFS port reachable, or is it the firewall? | `timeout 5 bash -c "echo >/dev/tcp/192.168.0.100/2049"`, then `timeout 10 showmount -e 192.168.0.100` |
| What configuration would a mount use here, and from where? | `modelfs config`; the inline PSK is reported as set, never printed |
| Do two nodes agree? | `diff <(ssh spark-a modelfs config) <(ssh spark-b modelfs config)` |
| Mount wedged? | `umount -l` the mountpoint |

`modelfs config` needs no daemon or origin and runs `mount` validation (exits 2 with the named error before printing). Desktop FS-Cache defaults to `dir /var/cache/fscache` and LRU-culls around 7% free; `iflag=direct` bypasses it to benchmark the NAS.

---

## 3. Hugging Face

```
/models/hf/hub         HF_HUB_CACHE
/models/hf/datasets    HF_DATASETS_CACHE
/models/hf/xet         HF_XET_CACHE
/models/gguf/          llama.cpp
/models/lora/          adapters
```

Sparks use FUSE `/models` (NVMe -> peers -> NFS); desktop substitutes `/ai` on direct NFS (Strata desktop data dir: `/ai/strata`).

**Weights on Sparks must be regular files.** Hub cache snapshot trees symlink into `blobs/`, and FUSE refuses symlinks (`O_NOFOLLOW` in `originPread`/`originPwrite`, `src/store.zig`). Open files written by `modelfs pull`, `hf download --local-dir`, or `LLAMA_CACHE`, never `HF_HUB_CACHE` snapshot paths. Desktop NFS follows kernel symlinks.

Keep HF tokens in `$HOME` and Triton/inductor/CUDA/vLLM compile caches local. On desktop, Ansible `desktop-storage.yaml` sets `/ai` equivalents in `~/.config/environment.d/60-ai-storage.conf` (sourced by login shells; `HF_HOME` and token paths stay local).

`/etc/profile.d/models-hf.sh` on Sparks (systemd units need the same `Environment=`):

```bash
export HF_HUB_CACHE=/models/hf/hub
export HF_DATASETS_CACHE=/models/hf/datasets
export HF_XET_CACHE=/models/hf/xet
export HF_HUB_ENABLE_HF_TRANSFER=1
export LLAMA_CACHE=/models/gguf
export TRITON_CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/triton"
export TORCHINDUCTOR_CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/torchinductor"
```

Never set `XDG_CACHE_HOME=/models` (puts pip and browsers on NFS). `llama.cpp -hf` uses `LLAMA_CACHE` (default `~/.cache/llama.cpp`), not `HF_HUB_CACHE`.

`modelfs pull` writes regular files directly onto origin from any node (no HF client or mount required):

```bash
# straight onto the origin, as regular files, no symlink farm
modelfs pull bartowski/Llama-3.2-3B-Instruct-GGUF --origin /net/192.168.0.100/models
modelfs pull meta-llama/Meta-Llama-3-70B-Instruct --origin /net/192.168.0.100/models \
  --dest hf/Meta-Llama-3-70B-Instruct
```

Or via Hugging Face tooling:

```bash
source /etc/profile.d/models-hf.sh

# llama.cpp: download into LLAMA_CACHE then run
llama-cli -hf bartowski/Llama-3.2-3B-Instruct-GGUF:Q8_0
llama-server -hf bartowski/Llama-3.2-3B-Instruct-GGUF:Q8_0
llama-server --cache-list    # what is already in LLAMA_CACHE

# or a normal file (also via hf)
hf download bartowski/Llama-3.2-3B-Instruct-GGUF --include '*Q8_0*.gguf' --local-dir /models/gguf/llama-3.2-3b
llama-server -m /models/gguf/llama-3.2-3b/*.Q8_0.gguf

# spark FUSE will not follow hub-cache snapshot symlinks; --local-dir writes regular files
hf download meta-llama/Meta-Llama-3-70B-Instruct --local-dir /models/hf/Meta-Llama-3-70B-Instruct
vllm serve /models/hf/Meta-Llama-3-70B-Instruct
```

Download one repo from one node at a time. Docker/enroot: pass those `-e` vars and bind `/models`.

---

## 4. Failures

| Symptom | Cause |
|---|---|
| boot hang | missing `nofail`/`automount`, or `hard` |
| `active (exited)` cachefilesd | Ubuntu `RUN=no` |
| every read hits NAS | no `fsc` or daemon dead |
| cannot write | not uid 1000, or sudo-created files |
| `nobody:nobody` | idmap; disable nfs4 idmapping |
| NAS down | `soft` -> `EIO`; automount waits <=15s |
| `serve_verify_fail` climbing | cached pieces failing blake3 digest (bit rot, hole zeros, local tamper); see Integrity runbook |
| `fill_err_verify` climbing | peer fills rejected by digest check (hostile/corrupt peer, or stale manifest after same-size rewrite) |

Deleted/corrupted models, dead pool, or dead NAS: [recovery.md](recovery.md).

### Integrity runbook

Pieces are verified twice:
* **At admit:** peer fills must match the trusted digest (origin manifest, origin fill, or local write); mismatches are discarded, refilled from origin, and counted in `fill_err_verify`.
* **Before `/data` serve:** cached bytes are rehashed; mismatches return 500, increment `serve_verify_fail`, and clear (**heal**) the piece mark so the next fill re-hydrates from origin.

When `serve_verify_fail` climbs on the tick line:
1. Fetching peers fell back to another peer or origin, so this is a visibility event, not an outage.
2. Marked pieces were already healed on the serving node. If the count keeps climbing, corruption is ongoing (failing disk or hostile local writer): run `modelfs verify <rel> --origin <origin>` per affected file to clear all mismatched marks in one pass (`verify` audits one file's marked pieces; `modelfs dupes --all --origin <origin>` sweeps the whole manifest store).
3. Local reads are not verified per-read (only peer serves are), so unserved corrupt pieces are not auto-detected: cron `modelfs verify` on critical files or after disk events.

`fill_err_verify` indicates a hostile/broken peer or a stale manifest after a same-size rewrite (converged by origin fills); it is a counter (no log flood) -- investigate when climbing.

Measure dedup before optimizing: `modelfs dupes <rel>... --origin <origin>` reports aligned/shared/shifted overlap across piece-hash manifests, and `modelfs dupes --all --origin <origin>` scans the whole manifest store for byte-identical and digest-sharing pairs. `piece.manifestOverlapPrepared` (`src/piece.zig`) counts aligned positions separately from distinct shared digests; shifted counts shared digests with no same-index match on the same piece grid (repeated aligned pieces do not reduce it).

### Durability

NFS `sync` + ZFS `sync=standard` ensure acknowledged writes reach stable storage. `hard` client mounts wait through NAS outages rather than failing after a short retransmit window. Snapshots and independent backups still protect against deletion and pool loss ([recovery.md](recovery.md) section 2).
