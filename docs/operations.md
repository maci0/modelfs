# Operations: the ZFS, NFS, and FS-Cache layers under the mount

| Field | Value |
|---|---|
| Status | Ops runbook for this cluster; pairs with [architecture.md](architecture.md) |
| Date | 2026-08-27 |

The NAS (Rocky/RHEL) exports the single `tank/ai` dataset at `/export/ai`.
`hf/`, `gguf/`, `lora/`, and `.cluster/` remain ordinary directories in that
share. Sparks retain their paths; the desktop now mounts at `/ai`. Share ownership is uid/gid
**1000**; ModelFS nodes need writes for leases and manifests even when they
only read model weights.

| Host | Mounts the export at | With |
|---|---|---|
| Desktop (Arch/Cachy) | `/ai` | `cachefilesd`, `fsc` on |
| Sparks (Ubuntu/DGX) | `/net/192.168.0.100/models` | **no** `fsc`; `modelfs` FUSE owns `/models` instead |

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
  -o recordsize=1M -o atime=off -o xattr=sa -o relatime=off tank/ai

# Colon-separated sharenfs hosts are supported by OpenZFS on Linux.
zfs set sharenfs="rw=192.168.0.77:192.168.0.211:192.168.0.212,sync,root_squash,no_subtree_check" tank/ai
exportfs -v
showmount -e localhost

# Do not --add-service=nfs: that opens the default zone to every source
# and makes a later rich rule a no-op. Restrict NFS (and the rpcbind/
# mountd NFSv3 helpers) to the LAN.
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/24 service name=nfs accept'
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/24 service name=rpc-bind accept'
firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.0.0/24 service name=mountd accept'
firewall-cmd --reload
```

Maintenance nothing else schedules:

```bash
systemctl enable --now zfs-scrub-monthly@tank.timer   # ships with OpenZFS >= 2.1.3
systemctl enable --now smartd                         # disks complain before they die
```

Reads of cold weight files never surface silent bit rot; scrubs do.

Snapshots, the replica, the hourly snapshot-age alarm, and the restore
drill are not optional extras of this scrub: they are [recovery.md](recovery.md)
section 3, installed from `scripts/nas/` via `scripts/install_nas_backup.sh`.
Until those timers are enabled, a deleted or overwritten weight is gone.
Scrub and smartd do not replace them.

The `sharenfs` host list limits this share to the desktop and two Sparks.
Do not add entries to `/etc/exports` or another `.exports` file. OpenZFS
generates `/etc/exports.d/zfs.exports`; inspect it, but never edit it.
`sync` preserves acknowledged writes across a crash, and `root_squash`
keeps client root from acting as server root. Match uid/gid 1000 on clients
and run ModelFS as that user. Keep firewall restrictions as a second layer.

Odds and ends: confirm the listener with `ss -lntp | grep 2049` on the client-facing NIC; an
SELinux `EACCES` wants `setsebool -P nfs_export_all_rw 1`; keep `dedup=off`; and since LoRAs
share one base, copy with `cp --reflink=auto`.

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

`modelfs` replaces cachefilesd. Origin must not use `fsc`.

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

Then start the daemon per the [README](../README.md) quickstart. There is no autofs package
involved: `/net/...` is just a directory name.

`nofail` and automount keep the share out of the boot-critical path. Once
mounted, `hard` retries interrupted I/O instead of returning a partial
operation to ModelFS; applications can wait while the NAS is unavailable.

### Hot update

`modelfs update` replaces a running daemon in place: the new binary is exec'd over it,
so the FUSE connection, the open handles, and the mount knobs (origin, cache, id, mount
path, piece size, water marks, listen port, advertise, seeds, the PSK, `--direct-io` /
`--allow-other`, and the log level) carry over on a sealed
memfd. Nothing is remounted and no cache is dropped.

Three consequences to plan for before running it on a fleet:

* The knobs are validated **after** the exec, not before. An inherited value the new
  binary refuses, a `--piece` that no longer aligns to the cache filesystem's block size
  as of `0.15.0`, terminates the mount rather than leaving the old image running. The
  line naming the rejected value is on stderr. Check a custom piece grid before
  updating, and keep a way to remount by hand. `update` cannot change the grid.
* The state blob carries only fields the running image wrote, and a field an older image
  did not write takes its default (an absent log level is `info`). A hot update from an
  older image into a newer binary is therefore supported in one step; a blob the new
  binary cannot parse, one carrying a knob no mount would write (a PSK under the
  32-byte floor, a zero piece or listen port), or one naming a different mountpoint,
  aborts the handover with a named line on stderr and leaves the old image serving.
  The reverse move is not a hot update: `modelfs update` refuses a release at or behind
  the running version, so rolling back means stopping the daemon, discarding any
  v2 identity-trailer artifacts it wrote (the local `meta/*.pieces` sidecars and the
  published `.cluster/manifests/` entries; a pre-v2 binary reads them as corrupt and
  loses the marks and the peer-fill trust reference until republish), and remounting
  by hand.
* `<cache>/update.req` must be owned by the uid that runs the daemon, or by root. The
  request is what tells the daemon to exec a binary, and it carries the live session,
  the peer sockets, and the PSK, so any other local uid that can write the cache root
  is refused. Run `modelfs update` as the daemon's user, or with `sudo` against a
  root-started daemon, and keep the cache root at `0700`. A refused request writes no
  ack, so the CLI reports a 30 s timeout and the reason is the one
  `handover: <cache>/update.req is owned by uid ...` line in the daemon's log.

Per-release breaking changes and the knob each one moved are in
[CHANGELOG.md](../CHANGELOG.md) under `### Upgrade from <version>`; read those for the
version you are leaving before you update a node.

### Origin directory layout

On the **origin** (desktop `/ai`, spark `/net/.../models`), after it is mounted:

```bash
chown 1000:1000 /net/192.168.0.100/models   # or /ai on desktop
chmod 755 /net/192.168.0.100/models
mkdir -p /net/192.168.0.100/models/hf/{hub,datasets,xet} \
         /net/192.168.0.100/models/gguf /net/192.168.0.100/models/lora
chown -R 1000:1000 /net/192.168.0.100/models/hf \
                   /net/192.168.0.100/models/gguf \
                   /net/192.168.0.100/models/lora
```

Download as uid 1000, never with sudo. If files show up as `nobody:nobody`, that is NFSv4
idmapping: `echo Y > /sys/module/nfs/parameters/nfs4_disable_idmapping`. It is a kernel module
parameter, not a sysctl, so persist it with `options nfs nfs4_disable_idmapping=Y` in
`/etc/modprobe.d/nfs.conf`.

### Checks

| Question | Command |
|---|---|
| Is cachefilesd running (desktop)? | `pgrep -a cachefilesd` must show a process |
| Is FS-Cache actually attached (desktop)? | `findmnt /ai \| grep fsc` |
| Is the NFS port reachable, or is it the firewall? | `timeout 5 bash -c "echo >/dev/tcp/192.168.0.100/2049"`, then `timeout 10 showmount -e 192.168.0.100` |
| What configuration would a mount use here, and from where? | `modelfs config`; the inline PSK is reported as set, never printed |
| Do two nodes agree? | `diff <(ssh spark-a modelfs config) <(ssh spark-b modelfs config)` |
| Mount wedged? | `umount -l` the mountpoint |

`modelfs config` needs no daemon and no origin, so it answers on a node whose mount is down,
and it runs the same validation `mount` does: a knob it would refuse exits 2 with the named
line, before anything is printed.

The desktop FS-Cache defaults to `dir /var/cache/fscache` and culls LRU at about 7% free.
`iflag=direct` skips it entirely, which is how to measure the NAS rather than the cache.

---

## 3. Hugging Face

```
/models/hf/hub         HF_HUB_CACHE
/models/hf/datasets    HF_DATASETS_CACHE
/models/hf/xet         HF_XET_CACHE
/models/gguf/          llama.cpp
/models/lora/          adapters
```

On Sparks those paths are the FUSE `/models`, with bytes from NVMe, peers,
or NFS. On the desktop substitute `/ai` for `/models`: its direct NFS
mount contains the same directories. Strata's desktop data directory is
`/ai/strata`.

**Weights on a spark must be regular files.** Hub cache snapshot trees are symlink farms into
`blobs/`, and the mount does not follow a symlink at a model path (`O_NOFOLLOW` on
`originPread`/`originPwrite` in src/store.zig). So engines on a spark open what `modelfs pull`,
`hf download --local-dir`, or llama.cpp's `LLAMA_CACHE` wrote, never a snapshot path under
`HF_HUB_CACHE`. Desktop NFS still follows links in the kernel.

The Hugging Face token stays in `$HOME`, and Triton, inductor, CUDA, and vLLM compile caches
stay local.

The following environment block is for Sparks. On the desktop, Ansible's
`desktop-storage.yaml` sets the equivalent `/ai` paths in
`~/.config/environment.d/60-ai-storage.conf` and loads that same file from
login shells; `HF_HOME` and token paths remain local.

`/etc/profile.d/models-hf.sh` on Sparks (systemd needs the same `Environment=`):

```bash
export HF_HUB_CACHE=/models/hf/hub
export HF_DATASETS_CACHE=/models/hf/datasets
export HF_XET_CACHE=/models/hf/xet
export HF_HUB_ENABLE_HF_TRANSFER=1
export LLAMA_CACHE=/models/gguf
export TRITON_CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/triton"
export TORCHINDUCTOR_CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/torchinductor"
```

Do **not** set `XDG_CACHE_HOME=/models`; that dumps pip and browsers onto NFS. llama.cpp `-hf` uses **`LLAMA_CACHE`**, not `HF_HUB_CACHE` (default is `~/.cache/llama.cpp`).

`modelfs pull` is the option that needs no HF client and no mount: it writes the origin
directly, from any node, and every mount then serves what landed.

```bash
# straight onto the origin, as regular files, no symlink farm
modelfs pull bartowski/Llama-3.2-3B-Instruct-GGUF --origin /net/192.168.0.100/models
modelfs pull meta-llama/Meta-Llama-3-70B-Instruct --origin /net/192.168.0.100/models \
  --dest hf/Meta-Llama-3-70B-Instruct
```

Or use the Hugging Face tooling:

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

One node downloads a repo at a time. Docker/enroot: `-e` those vars, bind `/models`.

---

## 4. Failures

| Symptom | Cause |
|---|---|
| boot hang | missing `nofail`/`automount`, or `hard` |
| `active (exited)` cachefilesd | Ubuntu `RUN=no` |
| every read hits NAS | no `fsc` or daemon dead |
| cannot write | not uid 1000, or sudo-created files |
| `nobody:nobody` | idmap; disable nfs4 idmapping |
| NAS down | `soft` → `EIO`; automount waits ≤15s |
| `serve_verify_fail` climbing | cached pieces failing their blake3 digest (bit rot, hole zeros, local tamper); see Integrity runbook below |
| `fill_err_verify` climbing | peer fills rejected by digest verification (a hostile or corrupt peer, or a stale manifest after a same-size rewrite) |

Deleted or corrupted models, a dead pool, a dead NAS: [recovery.md](recovery.md) owns backups and restores.

### Integrity runbook

`modelfs` verifies pieces twice: **at admit** (a peer fill must match the
trusted digest from the origin manifest, an origin fill, or this node's own
write -- mismatches are discarded and refilled from origin, counted in
`fill_err_verify`) and **before every `/data` serve** (cached)
bytes are rehashed; a mismatch is refused with 500, counted in
`serve_verify_fail`, and the piece's mark is **healed** -- cleared so the
next fill re-hydrates from origin instead of failing forever).

When `serve_verify_fail` moves on the tick line:

1. Expect the refusal: the fetching peer(s) fell through to another path or
   the origin, so a serve failure is a visibility event, not a fleet outage.
2. The serving node already healed the marked pieces (a subsequent serve of
   the same piece re-hydrates and re-verifies from origin). If the counter
   keeps climbing, the corruption is ongoing (failing disk, or a hostile
   local writer): run `modelfs verify <rel> --origin <origin>` on each
   affected file to clear every mismatched mark on it in one pass.
   `verify` takes one path and audits that file's marked pieces;
   `modelfs dupes --all --origin <origin>` is the whole-cache sweep.
3. Local reads are not verified per-read (only peer serves are), so a piece
   that is corrupt but never served to a peer is not auto-detected: cron
   `modelfs verify` for the files that matter, or after any disk event.

`fill_err_verify` is the fleet's view of a hostile or broken peer (or a
stale manifest after a same-size rewrite, which origin fills converge).
It is a count, not a log flood; investigate when it climbs.

Dedup decisions are measured, not guessed: `modelfs dupes <rel>... --origin
<origin>` compares piece-hash manifests and reports aligned/shared/shifted
overlap, and `modelfs dupes --all --origin <origin>` scans the whole
manifest store for byte-identical and digest-sharing pairs. Run either
before deciding whether duplicate models cost disk worth engineering for.
`piece.manifestOverlapPrepared` in `src/piece.zig` counts aligned positions
separately from distinct shared digests. Shifted counts shared digests with
no same-index match on the same piece grid; repeated aligned pieces do not
reduce that count.

### Durability

The share uses `sync` and ZFS retains `sync=standard`; acknowledged NFS
writes reach stable storage. Clients use `hard` mounts, so I/O waits while
the NAS is unavailable instead of failing after a short retransmit window.
Snapshots and independent backups still protect against deletion and pool
loss; see [recovery.md](recovery.md) section 2.
