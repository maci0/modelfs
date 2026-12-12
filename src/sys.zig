//! Syscall/libc wrappers: EINTR-retrying fd I/O, CLOEXEC fds, clocks, path helpers,
//! nofollow/owner-only writes, and IPv4 text (`parseV4`, `dottedQuad`, `isDialableHost`).
//! Core-dump disable and PSK env scrub live in `main.zig` (`disableCoreDumps`/`scrubPskEnv`).
//!
//! Policy: prefer Zig std (`std.Io.Clock`, `std.Io.sleep`, `Io.File.setTimestamps`,
//! `Io.Dir.readLinkAbsolute`) and use `c.*`/`std.os.linux` only where std lacks coverage
//! (libfuse3, `sendfile`, `fallocate(PUNCH_HOLE)`, `statfs`, `O_NOFOLLOW`/`O_PATH`,
//! sealed memfds, `SO_SNDTIMEO`/`poll`, `fcntl` CLOEXEC, `environ`, `errno`, `getpid`/`geteuid`).
const std = @import("std");
const fuzzcorpus = @import("fuzzcorpus.zig");
const c = @import("c.zig").c;

pub fn errno() i32 {
    // `std.c._errno` works across glibc/musl/Android; translate-c only exports glibc's symbol.
    return std.c._errno().*;
}

/// Borrowed `readdir` entry name (valid until next `readdir` on `DIR`); takes `&d_name[0]`
/// for the first byte of `char d_name[256]` on both glibc and musl.
pub fn dirName(ent: *c.struct_dirent) []const u8 {
    return std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&ent.d_name[0])), 0);
}

pub fn negErrno() i32 {
    const e = errno();
    return if (e == 0) -1 else -e;
}

pub fn setSignalHandler(signal: c_int, handler: ?*const fn (c_int) callconv(.c) void, flags: @FieldType(c.struct_sigaction, "sa_flags")) c_int {
    var sa = std.mem.zeroes(c.struct_sigaction);
    if (comptime @import("builtin").target.abi == .musl) {
        sa.__sa_handler.sa_handler = handler;
    } else {
        sa.__sigaction_handler.sa_handler = handler;
    }
    _ = c.sigemptyset(&sa.sa_mask);
    sa.sa_flags = flags;
    return c.sigaction(signal, &sa, null);
}

/// Wall-clock epoch seconds (`CLOCK_REALTIME` via `io`) for cross-host timestamps
/// (cluster lease expiry); never for elapsed-time math (use `monoSec`).
pub fn nowSec(io: std.Io) i64 {
    return std.Io.Clock.now(.real, io).toSeconds();
}

/// Monotonic seconds (`CLOCK_MONOTONIC` via `io` `.awake`) for single-host
/// elapsed-time checks (recency, reap, fill stamps, `status.json` `mono_s`).
pub fn monoSec(io: std.Io) i64 {
    return std.Io.Clock.now(.awake, io).toSeconds();
}

/// Suspend-inclusive monotonic seconds (`CLOCK_BOOTTIME` via `io` `.boot`), used
/// for status heartbeat/uptime so host suspend cannot make stale artifacts look fresh.
pub fn bootSec(io: std.Io) i64 {
    return std.Io.Clock.now(.boot, io).toSeconds();
}

/// Monotonic milliseconds (`io` `.awake`) for sub-second TTLs and peer transfer budgets.
pub fn monoMs(io: std.Io) i64 {
    return std.Io.Clock.now(.awake, io).toMilliseconds();
}

/// Monotonic nanoseconds (`io` `.awake`) for short-interval throughput samples.
pub fn monoNs(io: std.Io) i128 {
    return @intCast(std.Io.Clock.now(.awake, io).toNanoseconds());
}

/// Relative sleep (`io` `.awake`); ignores cancelation (shutdown slices / fill yields).
pub fn sleepMs(io: std.Io, ms: u32) void {
    std.Io.sleep(io, .fromMilliseconds(ms), .awake) catch {};
}

/// Raw `CLOCK_REALTIME` seconds for unique test scratch names only (not simulated).
fn nowSecRaw() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    return ts.sec;
}

/// Joins `root` and `rel` (stripping leading `/` on `rel`) into NUL-terminated `buf`.
pub fn joinZ(buf: []u8, root: []const u8, rel: []const u8) ![*:0]u8 {
    const rel_body = if (rel.len > 0 and rel[0] == '/') rel[1..] else rel;
    const separator = rel_body.len > 0 and (root.len == 0 or root[root.len - 1] != '/');
    const root_len = if (rel_body.len == 0 and root.len > 1 and root[root.len - 1] == '/') root.len - 1 else root.len;
    const rel_len = if (rel_body.len > 0 and rel_body[rel_body.len - 1] == '/') rel_body.len - 1 else rel_body.len;
    const prefix_len = std.math.add(usize, root_len, @intFromBool(separator)) catch return error.NameTooLong;
    const n = std.math.add(usize, prefix_len, rel_len) catch return error.NameTooLong;
    if (n >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..root_len], root[0..root_len]);
    if (separator) buf[root_len] = '/';
    @memcpy(buf[prefix_len..n], rel_body[0..rel_len]);
    buf[n] = 0;
    return buf[0..n :0];
}

/// Daemon PID (single `std.os.linux.getpid` call site).
pub fn pidSelf() i32 {
    return std.os.linux.getpid();
}

/// Daemon effective UID for control-plane ownership checks (single `geteuid` site).
pub fn euidSelf() u32 {
    return @intCast(std.os.linux.geteuid());
}

/// Minimum Linux kernel version (3.17 for `memfd_create`/`F_ADD_SEALS`; `renameat2` is 3.15).
/// Enforced at mount by `requireKernelFloor` via `kernelReleaseOk`.
pub const kernel_floor = .{ .major = 3, .minor = 17 };

pub fn kernelReleaseOk(release: []const u8) bool {
    var it = std.mem.splitScalar(u8, release, '.');
    const major_s = it.next() orelse return false;
    const minor_s = it.next() orelse return false;
    var minor_end: usize = 0;
    while (minor_end < minor_s.len and std.ascii.isDigit(minor_s[minor_end])) : (minor_end += 1) {}
    if (minor_end == 0) return false;
    const major = std.fmt.parseUnsigned(usize, major_s, 10) catch return false;
    const minor = std.fmt.parseUnsigned(usize, minor_s[0..minor_end], 10) catch return false;
    if (major != kernel_floor.major) return major > kernel_floor.major;
    return minor >= kernel_floor.minor;
}

pub fn requireKernelFloor() !void {
    var uts: std.os.linux.utsname = undefined;
    _ = std.os.linux.uname(&uts);
    const rel = std.mem.sliceTo(&uts.release, 0);
    if (!kernelReleaseOk(rel)) {
        std.log.err("kernel {s} is older than the required 3.17 (memfd_create/F_ADD_SEALS floor); refusing to mount", .{rel});
        return error.KernelTooOld;
    }
}

/// True if `pid` exists (`kill(pid, 0)` succeeds or returns `EPERM`); rejects `<= 0` or `> i32` max.
pub fn pidAlive(pid: i64) bool {
    if (pid <= 0 or pid > std.math.maxInt(i32)) return false;
    std.posix.kill(@intCast(pid), @fromBackingInt(0)) catch |err| return err == error.PermissionDenied;
    return true;
}

/// Sets atime/mtime to `sec` (follows final symlink via `Io.File.setTimestamps`, returns `-EIO` on error).
pub fn touchPath(io: std.Io, path: []const u8, sec: i64) i32 {
    return touchPathNs(io, path, sec, 0);
}

/// Sets atime/mtime to `(sec, nsec)` for sub-second lease-sweep cutoff tests.
pub fn touchPathNs(io: std.Io, path: []const u8, sec: i64, nsec: i64) i32 {
    const f = std.Io.Dir.cwd().openFile(io, path, .{}) catch return -c.EIO;
    defer f.close(io);
    const ts: std.Io.Timestamp = .{ .nanoseconds = @as(i96, sec) * std.time.ns_per_s + @as(i96, nsec) };
    const set: std.Io.File.SetTimestampsOptions = .{
        .access_timestamp = .{ .new = ts },
        .modify_timestamp = .{ .new = ts },
    };
    f.setTimestamps(io, set) catch return -c.EIO;
    return 0;
}

pub fn realpathAlloc(io: std.Io, gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    const z = try std.Io.Dir.realPathFileAlloc(.cwd(), io, path, gpa);
    // Re-dupe without sentinel so callers free as plain `[]u8` cleanly.
    defer gpa.free(z);
    return gpa.dupe(u8, z);
}

pub fn toZ(buf: []u8, s: []const u8) ![*:0]u8 {
    if (s.len + 1 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

/// Writes `src + ext + NUL` into non-aliasing `buf` (for `.pieces`, `.json`, `.tmp`).
pub fn appendExt(buf: []u8, src: [*:0]const u8, ext: []const u8) ![*:0]u8 {
    const base = std.mem.span(src);
    if (base.len + ext.len + 1 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..base.len], base);
    @memcpy(buf[base.len..][0..ext.len], ext);
    buf[base.len + ext.len] = 0;
    return buf[0 .. base.len + ext.len :0];
}

/// Refuses symlink (or non-dir) intermediate components of `root/rel`
/// (`lstat` per prefix up to the parent). `O_NOFOLLOW` covers only the final
/// component, so this is the steady-state guard for by-path ops
/// (create/unlink/rename/mkdir/chmod, `hf.pull` staging) where the kernel
/// would otherwise follow a planted intermediate symlink out of `root`.
/// TOCTOU swap after the check still needs `openat2(RESOLVE_BENEATH)`;
/// ancestors above `root` (cloned worktrees, symlinked mounts) pass.
pub fn intermediatesOk(root: []const u8, rel: []const u8) i32 {
    if (std.mem.indexOfScalar(u8, rel, '/') == null) return 0;
    var buf: [c.PATH_MAX]u8 = undefined;
    var prefix_len: usize = 0;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |seg| {
        if (it.peek() == null) break;
        const cur_rel = if (prefix_len == 0) seg else rel[0 .. prefix_len + 1 + seg.len];
        const cur = joinZ(&buf, root, cur_rel) catch return -c.ENAMETOOLONG;
        var lst: c.struct_stat = undefined;
        const rc = lstatPath(cur, &lst);
        if (rc != 0) return rc;
        if ((lst.st_mode & c.S_IFMT) == c.S_IFLNK) return -c.ELOOP;
        if ((lst.st_mode & c.S_IFMT) != c.S_IFDIR) return -c.ENOTDIR;
        prefix_len += seg.len + 1;
    }
    return 0;
}

/// `mkdir -p`: existing dirs succeed; planted final symlinks/non-dirs fail
/// `-ELOOP`/`-ENOTDIR`. Ancestor symlinks pass (kernel resolves them on
/// `mkdir`); only the final component is link-checked, so cloned/symlinked
/// worktrees and `/workspace -> /agent/...`-style mounts work.
pub fn mkdirAll(path: []const u8, mode: c.mode_t) i32 {
    var tmp: [c.PATH_MAX]u8 = undefined;
    if (path.len == 0 or path.len >= tmp.len) return -c.ENAMETOOLONG;
    @memcpy(tmp[0..path.len], path);
    tmp[path.len] = 0;
    var i: usize = if (path[0] == '/') 1 else 0;
    while (i <= path.len) : (i += 1) {
        if (i != path.len and path[i] != '/') continue;
        const save = tmp[i];
        tmp[i] = 0;
        const rc = c.mkdir(&tmp, mode);
        if (rc != 0) {
            const e = errno();
            if (e != c.EEXIST) {
                tmp[i] = save;
                return -e;
            }
            if (i == path.len) {
                var st: c.struct_stat = undefined;
                const lst = lstatPath(tmp[0..i :0], &st);
                if (lst != 0) {
                    tmp[i] = save;
                    return lst;
                }
                const kind = st.st_mode & c.S_IFMT;
                if (kind == c.S_IFLNK) {
                    tmp[i] = save;
                    return -c.ELOOP;
                }
                if (kind != c.S_IFDIR) {
                    tmp[i] = save;
                    return -c.ENOTDIR;
                }
            }
        }
        tmp[i] = save;
    }
    return 0;
}

pub fn parentOf(path: []const u8) []const u8 {
    if (path.len == 0) return ".";
    var end = path.len;
    while (end > 0 and path[end - 1] == '/') end -= 1;
    if (end == 0) return "/";
    const slash = std.mem.findScalarLast(u8, path[0..end], '/') orelse return ".";
    if (slash == 0) return "/";
    return path[0..slash];
}

/// `open(2)` with `O_CLOEXEC` so libfuse's `auto_unmount` helper cannot inherit fds.
pub fn open(path: [*:0]const u8, flags: c_int, mode: c.mode_t) c_int {
    return c.open(path, flags | c.O_CLOEXEC, mode);
}

/// `socket(2)` with `SOCK_CLOEXEC` so libfuse's `auto_unmount` helper cannot inherit listen fds.
pub fn socket(domain: c_int, type_: c_int, protocol: c_int) c_int {
    return c.socket(domain, type_ | c.SOCK_CLOEXEC, protocol);
}

/// `listen(2)` via `std.c` (portable across glibc and musl).
pub fn listen(fd: c_int, backlog: c_uint) c_int {
    return std.c.listen(fd, backlog);
}

/// SO_REUSEADDR on a listen socket so a restart is not blocked by TIME_WAIT.
pub fn setReuseAddr(fd: c_int) void {
    var yes: c_int = 1;
    setsockoptMem(fd, c.SOL_SOCKET, c.SO_REUSEADDR, &yes);
}

/// `accept4(2)` with `SOCK_CLOEXEC` via `std.c` (portable across glibc/musl; avoids glibc `__SOCKADDR_ARG`).
pub fn accept(listen_fd: c_int, peer: *c.struct_sockaddr_in) c_int {
    var peer_len: c_uint = @intCast(@sizeOf(c.struct_sockaddr_in));
    return std.c.accept4(listen_fd, @ptrCast(peer), &peer_len, @intCast(c.SOCK_CLOEXEC));
}

/// bind(2) for an IPv4 address. Same std.c `*sockaddr` door as accept.
pub fn bind(fd: c_int, addr: *const c.struct_sockaddr_in) c_int {
    return std.c.bind(fd, @ptrCast(addr), @intCast(@sizeOf(c.struct_sockaddr_in)));
}

/// getsockname(2) into an IPv4 address. Same std.c `*sockaddr` door as accept.
pub fn getsockname(fd: c_int, addr: *c.struct_sockaddr_in) c_int {
    var len: c_uint = @intCast(@sizeOf(c.struct_sockaddr_in));
    return std.c.getsockname(fd, @ptrCast(addr), &len);
}

pub fn close(fd: c_int) void {
    if (fd >= 0) _ = c.close(fd);
}

pub fn fdIsCloexec(fd: c_int) bool {
    const flags = std.c.fcntl(fd, c.F_GETFD);
    return flags >= 0 and (flags & c.FD_CLOEXEC) != 0;
}

/// Toggles `FD_CLOEXEC` (handover clears on FUSE/listen fds across exec, then restores).
pub fn setCloexec(fd: c_int, on: bool) i32 {
    const flags = std.c.fcntl(fd, c.F_GETFD);
    if (flags < 0) return negErrno();
    const next: c_int = if (on)
        flags | c.FD_CLOEXEC
    else
        flags & ~@as(c_int, c.FD_CLOEXEC);
    if (std.c.fcntl(fd, c.F_SETFD, next) < 0) return negErrno();
    return 0;
}

/// Toggles `O_NONBLOCK` (set at open to avoid FIFO hangs, cleared after confirming `S_IFREG`).
pub fn setNonblocking(fd: c_int, on: bool) i32 {
    const flags = std.c.fcntl(fd, c.F_GETFL);
    if (flags < 0) return negErrno();
    const next: c_int = if (on)
        flags | c.O_NONBLOCK
    else
        flags & ~@as(c_int, c.O_NONBLOCK);
    if (std.c.fcntl(fd, c.F_SETFL, next) < 0) return negErrno();
    return 0;
}

/// True if `SO_REUSEPORT` is enabled (listeners must keep it off so duplicate binds fail).
pub fn reuseportIsOn(fd: c_int) bool {
    var val: c_int = 0;
    var len: c_uint = @intCast(@sizeOf(c_int));
    if (std.c.getsockopt(fd, c.SOL_SOCKET, @intCast(c.SO_REUSEPORT), &val, &len) != 0) return false;
    return val != 0;
}

/// True when the socket has listening enabled (SO_ACCEPTCONN).
pub fn isListening(fd: c_int) !bool {
    var val: c_int = 0;
    var len: c_uint = @intCast(@sizeOf(c_int));
    if (std.c.getsockopt(fd, c.SOL_SOCKET, @intCast(c.SO_ACCEPTCONN), &val, &len) != 0)
        return error.BadFd;
    return val != 0;
}

const mfd_cloexec: u32 = 1;
const mfd_allow_sealing: u32 = 2;
const f_add_seals: i32 = c.F_ADD_SEALS;
const f_seal_seal: u32 = @intCast(c.F_SEAL_SEAL);
const f_seal_shrink: u32 = @intCast(c.F_SEAL_SHRINK);
const f_seal_grow: u32 = @intCast(c.F_SEAL_GROW);
const f_seal_write: u32 = @intCast(c.F_SEAL_WRITE);

/// Creates a write-sealed CLOEXEC memfd holding `blob` (handover clears CLOEXEC before exec).
pub fn memfdSealed(blob: []const u8) !c_int {
    const fd = std.posix.memfd_create("modelfs-handover", mfd_cloexec | mfd_allow_sealing) catch return error.Memfd;
    errdefer close(fd);
    if (writeAll(fd, blob) != @as(isize, @intCast(blob.len))) return error.WriteFailed;
    _ = std.os.linux.lseek(fd, 0, std.os.linux.SEEK.SET);
    const seals = f_seal_seal | f_seal_shrink | f_seal_grow | f_seal_write;
    if (std.c.fcntl(fd, f_add_seals, seals) < 0) return error.SealFailed;
    return fd;
}

pub fn readAllFdAlloc(gpa: std.mem.Allocator, fd: c_int, max: usize) ![]u8 {
    var st: c.struct_stat = undefined;
    if (fstat(fd, &st) != 0) return error.StatFailed;
    const n64 = sizeFromStat(st.st_size) orelse return error.StatFailed;
    const size = std.math.cast(usize, n64) orelse return error.FileTooBig;
    if (size > max) return error.FileTooBig;
    const buf = try gpa.alloc(u8, size);
    errdefer gpa.free(buf);
    const n = preadAll(fd, buf, 0);
    if (n < 0 or @as(usize, @intCast(n)) != size) return error.ReadFailed;
    return buf;
}

/// libc `fsync` with EINTR retry, returning `-errno` (raw `linux.fsync` returns usize).
pub fn fsync(fd: c_int) i32 {
    return syncFd(fd, false);
}

/// libc fdatasync with the same EINTR / -errno contract as `fsync`.
pub fn fdatasync(fd: c_int) i32 {
    return syncFd(fd, true);
}

fn syncFd(fd: c_int, data_only: bool) i32 {
    while (true) {
        const rc = if (data_only) c.fdatasync(fd) else c.fsync(fd);
        if (rc == 0) return 0;
        const e = errno();
        if (e != c.EINTR) return if (e == 0) -1 else -e;
    }
}

/// Closes a write fd and returns `-errno` (surfaces delayed NFS write errors).
/// `EINTR` returns 0 because Linux still closes the fd (retrying would close another).
pub fn closeWrite(fd: c_int) i32 {
    if (fd < 0) return 0;
    if (c.close(fd) == 0) return 0;
    const e = errno();
    if (e == c.EINTR) return 0;
    return if (e == 0) -1 else -e;
}

/// Strict `off_t -> u64` conversion: returns null on negative `st_size` (e.g. NFS fattr >= 2^63).
pub fn sizeFromStat(st_size: c.off_t) ?u64 {
    if (st_size < 0) return null;
    return @intCast(st_size);
}

/// Saturating `off_t -> u64` for probe callers (e.g. `hf.zig` skip check): negative maps to 0.
pub fn sizeFromStatSaturating(st_size: c.off_t) u64 {
    return sizeFromStat(st_size) orelse 0;
}

/// Reinterprets a 64-bit `statfs` block/inode counter as `u64` (glibc `__fsword_t` is signed
/// `i64`, musl is unsigned; bitcasting preserves values >= 2^63 and `i64(-1)` -> `u64` max).
pub fn fsCount(v: anytype) u64 {
    const T = @TypeOf(v);
    const info = switch (@typeInfo(T)) {
        .int => |i| i,
        else => @compileError("fsCount expects an integer statfs counter"),
    };
    // Both glibc `__fsword_t` and musl counters are 64-bit under `_FILE_OFFSET_BITS=64` on LP64.
    if (info.bits != 64) @compileError("fsCount expects a 64-bit statfs counter");
    return switch (info.signedness) {
        .unsigned => v,
        .signed => @as(u64, @bitCast(v)),
    };
}

/// Checked `u64 -> off_t` so oversized offsets fail instead of wrapping negative.
fn offT(n: u64) ?c.off_t {
    return std.math.cast(c.off_t, n);
}

/// Raw `read(2)`/`pread(2)` returning byte count or `-errno` directly (avoids TLS errno clobber). `off == null` selects `read`.
fn linuxRead(fd: c_int, buf: []u8, off: ?c.off_t) isize {
    const rc: usize = if (off) |o|
        std.os.linux.pread(fd, buf.ptr, buf.len, o)
    else
        std.os.linux.read(fd, buf.ptr, buf.len);
    return @bitCast(rc);
}

/// write(2) or pwrite(2), same contract as linuxRead. `off` null selects
/// write(2).
fn linuxWrite(fd: c_int, buf: []const u8, off: ?c.off_t) isize {
    const rc: usize = if (off) |o|
        std.os.linux.pwrite(fd, buf.ptr, buf.len, o)
    else
        std.os.linux.write(fd, buf.ptr, buf.len);
    return @bitCast(rc);
}

pub fn preadAll(fd: c_int, buf: []u8, off: u64) isize {
    var got: usize = 0;
    while (got < buf.len) {
        const pos = offT(off +| got) orelse return -c.EFBIG;
        const rc = linuxRead(fd, buf[got..], pos);
        if (rc < 0) {
            if (rc == -c.EINTR) continue;
            return rc;
        }
        if (rc == 0) break;
        got += @intCast(rc);
    }
    return @intCast(got);
}

pub fn fadviseDontneed(fd: c_int, off: u64, len: u64) void {
    const o = offT(off) orelse return;
    const n = offT(len) orelse return;
    _ = c.posix_fadvise(fd, o, n, c.POSIX_FADV_DONTNEED);
}

pub fn punchHole(fd: c_int, off: u64, len: u64) i32 {
    // A zero-length punch is `EINVAL` on Linux; treat it as a no-op success.
    if (len == 0) return 0;
    const o = offT(off) orelse return -c.EFBIG;
    const n = offT(len) orelse return -c.EFBIG;
    const rc = c.fallocate(fd, c.FALLOC_FL_PUNCH_HOLE | c.FALLOC_FL_KEEP_SIZE, o, n);
    if (rc != 0) return negErrno();
    return 0;
}

pub fn pwriteAll(fd: c_int, buf: []const u8, off: u64) isize {
    var put: usize = 0;
    while (put < buf.len) {
        const pos = offT(off +| put) orelse return -c.EFBIG;
        const rc = linuxWrite(fd, buf[put..], pos);
        if (rc < 0) {
            if (rc == -c.EINTR) continue;
            return rc;
        }
        if (rc == 0) return -c.EIO;
        put += @intCast(rc);
    }
    return @intCast(put);
}

pub fn sendfileAll(out_fd: c_int, in_fd: c_int, off: u64, count: usize) isize {
    var offset = offT(off) orelse return -c.EFBIG;
    var sent: usize = 0;
    while (sent < count) {
        const rc = std.c.sendfile(out_fd, in_fd, &offset, count - sent);
        if (rc < 0) {
            const e = errno();
            // Retry EINTR only; surface EAGAIN (`SO_SNDTIMEO` expiry) instead of re-arming forever.
            if (e == c.EINTR) continue;
            return if (sent > 0) @intCast(sent) else -e;
        }
        if (rc == 0) break;
        sent += @intCast(rc);
    }
    return @intCast(sent);
}

pub fn fstat(fd: c_int, st: *c.struct_stat) i32 {
    if (c.fstat(fd, st) != 0) return negErrno();
    return 0;
}

pub fn statPath(path: [*:0]const u8, st: *c.struct_stat) i32 {
    if (c.stat(path, st) != 0) return negErrno();
    return 0;
}

/// `fstatat(AT_SYMLINK_NOFOLLOW)`: inspects the entry itself without following a final symlink.
pub fn lstatPath(path: [*:0]const u8, st: *c.struct_stat) i32 {
    if (c.fstatat(c.AT_FDCWD, path, st, c.AT_SYMLINK_NOFOLLOW) != 0) return negErrno();
    return 0;
}

pub fn statfsPath(path: [*:0]const u8, vs: *c.struct_statfs) i32 {
    if (c.statfs(path, vs) != 0) return negErrno();
    return 0;
}

fn fstatfs(fd: c_int, vs: *c.struct_statfs) i32 {
    if (c.fstatfs(fd, vs) != 0) return negErrno();
    return 0;
}

/// Rejects `S_IFLNK` on an `O_PATH | O_NOFOLLOW` fd (which opens symlinks instead of `ELOOP`).
fn fstatNotLink(fd: c_int) i32 {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return negErrno();
    if ((st.st_mode & c.S_IFMT) == c.S_IFLNK) return -c.ELOOP;
    return 0;
}

/// `statfs(2)` without following a final symlink (`O_PATH | O_NOFOLLOW` + `fstatNotLink`
/// blocks symlink escapes and still stats mode-000 files).
pub fn statfsNoFollow(path: [*:0]const u8, vs: *c.struct_statfs) i32 {
    const fd = open(path, c.O_PATH | c.O_NOFOLLOW, 0);
    if (fd < 0) return negErrno();
    defer close(fd);
    const lk = fstatNotLink(fd);
    if (lk != 0) return lk;
    return fstatfs(fd, vs);
}

pub fn mkdir(path: [*:0]const u8, mode: c.mode_t) i32 {
    if (c.mkdir(path, mode) != 0) return negErrno();
    return 0;
}

pub fn rmdir(path: [*:0]const u8) i32 {
    if (c.rmdir(path) != 0) return negErrno();
    return 0;
}

/// `unlink(2)` returning `-errno` (callers decide whether `-ENOENT` is benign).
pub fn unlink(path: [*:0]const u8) i32 {
    if (c.unlink(path) != 0) return negErrno();
    return 0;
}

/// Symlink-safe `chmod(2)`: opens `O_PATH | O_NOFOLLOW`, rejects `S_IFLNK`, then uses
/// `fchmodat(AT_EMPTY_PATH)` (works on mode-000 files), falling back to `/proc/self/fd/<fd>`
/// on pre-6.6 kernels/libcs returning `EOPNOTSUPP`/`ENOSYS`/`EINVAL`.
pub fn chmod(path: [*:0]const u8, mode: c.mode_t) i32 {
    const fd = open(path, c.O_PATH | c.O_NOFOLLOW, 0);
    if (fd < 0) return negErrno();
    defer close(fd);
    const lk = fstatNotLink(fd);
    if (lk != 0) return lk;
    const rc = c.fchmodat(fd, "", mode, c.AT_EMPTY_PATH);
    if (rc != 0) {
        const e0: i32 = negErrno();
        if (!chmodFallbackErrno(e0)) return e0;
        return chmodViaProc(fd, mode);
    }
    return 0;
}

/// Errnos indicating unsupported `fchmodat(AT_EMPTY_PATH)` (musl: `EOPNOTSUPP`, glibc: `ENOSYS`/`EINVAL`);
/// real errors (`EACCES`/`EPERM`/`EROFS`) must not fall back.
fn chmodFallbackErrno(e: i32) bool {
    return e == -c.EINVAL or e == -c.ENOSYS or e == -c.EOPNOTSUPP;
}

fn chmodViaProc(fd: c_int, mode: c.mode_t) i32 {
    var pbuf: [32]u8 = undefined;
    const p = std.mem.printSentinel(&pbuf, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
    if (c.chmod(p, mode) != 0) return negErrno();
    return 0;
}

test "chmod proc fallback restores permissions without read access" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-chmod-proc");
    defer deleteTree(std.testing.io, scratch);

    var pbuf: [192]u8 = undefined;
    const path = try std.mem.printSentinel(&pbuf, "{s}/file", .{scratch}, 0);
    try std.testing.expectEqual(@as(i32, 0), writeFile(path, "contents"));
    const fd = open(path, c.O_PATH | c.O_NOFOLLOW, 0);
    try std.testing.expect(fd >= 0);
    defer close(fd);

    try std.testing.expectEqual(@as(i32, 0), chmodViaProc(fd, 0o000));
    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), fstat(fd, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o000), st.st_mode & 0o777);
    try std.testing.expectEqual(@as(i32, 0), chmodViaProc(fd, 0o640));
    try std.testing.expectEqual(@as(i32, 0), fstat(fd, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o640), st.st_mode & 0o777);
    var bytes: [16]u8 = undefined;
    try std.testing.expectEqualStrings("contents", try readFileBuf(&bytes, path));
}

test "chmod fallback covers every libc spelling of no AT_EMPTY_PATH fchmodat" {
    // Pre-6.6 kernels/libcs report unsupported `fchmodat(AT_EMPTY_PATH)` as EOPNOTSUPP (musl),
    // ENOSYS (glibc <2.39), or EINVAL; real errors must not trigger fallback.
    try std.testing.expect(chmodFallbackErrno(-c.EOPNOTSUPP));
    try std.testing.expect(chmodFallbackErrno(-c.ENOSYS));
    try std.testing.expect(chmodFallbackErrno(-c.EINVAL));
    try std.testing.expect(!chmodFallbackErrno(-c.EACCES));
    try std.testing.expect(!chmodFallbackErrno(-c.EPERM));
    try std.testing.expect(!chmodFallbackErrno(-c.EROFS));
    try std.testing.expect(!chmodFallbackErrno(-c.ENOENT));
    try std.testing.expect(!chmodFallbackErrno(0));
}

/// Symlink-safe `opendir(3)` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verified `S_IFDIR`,
/// passed to `fdopendir`). Avoids symlink/FIFO traps; preserves `errno` on failure.
pub fn opendirNoFollow(path: [*:0]const u8) ?*c.DIR {
    const fd = open(path, c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK, 0);
    if (fd < 0) return null;
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) {
        const e = errno();
        close(fd);
        std.c._errno().* = e;
        return null;
    }
    if ((st.st_mode & c.S_IFMT) != c.S_IFDIR) {
        close(fd);
        std.c._errno().* = c.ENOTDIR;
        return null;
    }
    const dir = c.fdopendir(fd);
    if (dir == null) {
        const e = errno();
        close(fd);
        std.c._errno().* = e;
        return null;
    }
    return dir;
}

pub fn closedir(dir: *c.DIR) void {
    _ = c.closedir(dir);
}

pub fn readdir(dir: *c.DIR) ?*c.struct_dirent {
    return c.readdir(dir);
}

pub fn rename(old_path: [*:0]const u8, new_path: [*:0]const u8) i32 {
    if (c.rename(old_path, new_path) != 0) return negErrno();
    return 0;
}

/// Raw `renameat2(2)` returning `-errno` (Zig's musl `libc.a` lacks a wrapper; does not set TLS errno).
pub fn renameAt2(olddirfd: c_int, oldpath: [*:0]const u8, newdirfd: c_int, newpath: [*:0]const u8, flags: c_uint) i32 {
    const rc = std.os.linux.syscall5(
        .renameat2,
        @bitCast(@as(isize, olddirfd)),
        @intFromPtr(oldpath),
        @bitCast(@as(isize, newdirfd)),
        @intFromPtr(newpath),
        flags,
    );
    const signed: isize = @bitCast(rc);
    if (signed < 0) return @intCast(signed);
    return 0;
}

pub fn ftruncate(fd: c_int, size: u64) i32 {
    const off = offT(size) orelse return -c.EFBIG;
    if (c.ftruncate(fd, off) != 0) return negErrno();
    return 0;
}

pub fn writeAll(fd: c_int, buf: []const u8) isize {
    var put: usize = 0;
    while (put < buf.len) {
        const rc = linuxWrite(fd, buf[put..], null);
        if (rc < 0) {
            if (rc == -c.EINTR) continue;
            return rc;
        }
        if (rc == 0) return -c.EIO;
        put += @intCast(rc);
    }
    return @intCast(put);
}

/// Single `read(2)` retrying `EINTR`; other errors (including `SO_RCVTIMEO` `EAGAIN`) return `error.Read`.
pub fn readOnce(fd: c_int, buf: []u8) !usize {
    while (true) {
        const rc = linuxRead(fd, buf, null);
        if (rc >= 0) return @intCast(rc);
        if (rc != -c.EINTR) return error.Read;
    }
}

/// Writes `data` at `path`, enforcing `mode` via `fchmod` (overrides umask/pre-existing
/// mode) and `fsync`ing before `closeWrite` when `durable` is true. A failed `fchmod`
/// fails closed with `-errno` and closes the fd: callers document `mode` as enforced
/// (e.g. `0600` sidecars/pins), so silently keeping a looser pre-existing mode loses
/// the guarantee. Mirrors `hf.fetchOne`'s staged-file `fchmod` gate.
fn writeFileFull(path: [*:0]const u8, data: []const u8, extra_flags: c_int, durable: bool, mode: c.mode_t) i32 {
    const fd = open(path, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | extra_flags, mode);
    if (fd < 0) return negErrno();
    if (c.fchmod(fd, mode) != 0) {
        const e = negErrno();
        _ = closeWrite(fd);
        return e;
    }
    const n = writeAll(fd, data);
    if (n < 0) {
        _ = closeWrite(fd);
        return @intCast(n);
    }
    if (durable) {
        const sc = fsync(fd);
        if (sc != 0) {
            _ = closeWrite(fd);
            return sc;
        }
    }
    return closeWrite(fd);
}

pub fn writeFile(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, 0, false, 0o644);
}

/// `writeFile` (`0644`, `O_NOFOLLOW | O_NONBLOCK`) for cluster-readable artifacts
/// (e.g. `origin/.cluster` leases), blocking symlink redirects and FIFO hangs.
pub fn writeFileNoFollow(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, false, 0o644);
}

/// `writeFileNoFollow` at `0600` (tightens pre-existing files via `fchmod`) for
/// `status.json`, `meta/*.pieces`, and `pin/` markers.
pub fn writeFileOwnerOnly(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, false, 0o600);
}

/// `writeFileOwnerOnly` + `fsync` before close (orders bitfield clears ahead of hole punch).
pub fn writeFileOwnerOnlyDurable(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, true, 0o600);
}

/// `writeFileNoFollow` at `0755` + `fsync` for staged self-update binaries.
pub fn writeFileExec(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, true, 0o755);
}

/// Resolves /proc/self/exe into buf; returns error.NoExe when unresolvable or truncated.
pub fn selfExe(io: std.Io, buf: *[c.PATH_MAX]u8) ![]const u8 {
    const n = try std.Io.Dir.readLinkAbsolute(io, "/proc/self/exe", buf);
    if (n == 0 or n >= buf.len) return error.NoExe;
    return buf[0..n];
}

pub fn readFileAlloc(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize) ![]u8 {
    return readFileAllocOpenErrno(gpa, path, max, null, null);
}

/// `readFileAlloc` following a final symlink (for operator paths like PSK files in
/// secrets volumes); optionally outputs open `errno` and opened fd `st_mode` (no TOCTOU).
pub fn readFileAllocOpenErrno(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize, open_errno_out: ?*i32, mode_out: ?*c.mode_t) ![]u8 {
    return readFileAllocFlags(gpa, path, max, 0, open_errno_out, mode_out, null, null);
}

/// `readFileAlloc` with `O_NOFOLLOW | O_NONBLOCK` for daemon artifacts (sidecars,
/// `status.json`, manifests); optionally outputs open `errno` and fd `st_uid` (no TOCTOU).
pub fn readFileAllocNoFollowOpenErrno(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize, open_errno_out: ?*i32, owner_out: ?*u32) ![]u8 {
    return readFileAllocFlags(gpa, path, max, c.O_NOFOLLOW | c.O_NONBLOCK, open_errno_out, null, owner_out, null);
}

/// Like `readFileAllocNoFollowOpenErrno`, also outputting fd `fstat` into `stat_out` (no TOCTOU).
pub fn readFileAllocNoFollowStat(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize, open_errno_out: ?*i32, stat_out: ?*c.struct_stat) ![]u8 {
    return readFileAllocFlags(gpa, path, max, c.O_NOFOLLOW | c.O_NONBLOCK, open_errno_out, null, null, stat_out);
}

fn readFileAllocFlags(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize, extra_flags: c_int, open_errno_out: ?*i32, mode_out: ?*c.mode_t, owner_out: ?*u32, stat_out: ?*c.struct_stat) ![]u8 {
    const fd = open(path, c.O_RDONLY | extra_flags, 0);
    if (fd < 0) {
        if (open_errno_out) |out| out.* = errno();
        return error.OpenFailed;
    }
    defer close(fd);
    var st: c.struct_stat = undefined;
    if (fstat(fd, &st) != 0) return error.StatFailed;
    if (mode_out) |out| out.* = st.st_mode;
    if (owner_out) |out| out.* = @intCast(st.st_uid);
    if (stat_out) |out| out.* = st;
    const n64 = sizeFromStat(st.st_size) orelse return error.StatFailed;
    const size = std.math.cast(usize, n64) orelse return error.FileTooBig;
    if (size > max) return error.FileTooBig;
    const buf = try gpa.alloc(u8, size);
    errdefer gpa.free(buf);
    const n = preadAll(fd, buf, 0);
    if (n < 0) return error.ReadFailed;
    const got: usize = @intCast(n);
    if (got == size) return buf;
    // Shrink on short read (concurrent truncate/NFS) so slice len matches allocation.
    return try gpa.realloc(buf, got);
}

pub fn readFileBuf(buf: []u8, path: [*:0]const u8) ![]u8 {
    return readFileBufFlags(buf, path, 0, null);
}

/// `readFileBuf` with `O_NOFOLLOW | O_NONBLOCK` for shared NFS lease files (blocks
/// symlink redirects and FIFO hangs; `preadAll` returns `ESPIPE` on FIFOs); optionally
/// writes open `errno` to `open_errno_out`.
pub fn readFileBufNoFollowOpenErrno(buf: []u8, path: [*:0]const u8, open_errno_out: ?*i32) ![]u8 {
    return readFileBufFlags(buf, path, c.O_NOFOLLOW | c.O_NONBLOCK, open_errno_out);
}

fn readFileBufFlags(buf: []u8, path: [*:0]const u8, extra_flags: c_int, open_errno_out: ?*i32) ![]u8 {
    const fd = open(path, c.O_RDONLY | extra_flags, 0);
    if (fd < 0) {
        if (open_errno_out) |out| out.* = errno();
        return error.OpenFailed;
    }
    defer close(fd);
    const n = preadAll(fd, buf, 0);
    if (n < 0) return error.ReadFailed;
    return buf[0..@intCast(n)];
}

fn setsockoptMem(fd: c_int, level: c_int, optname: c_int, val: anytype) void {
    _ = std.c.setsockopt(
        fd,
        level,
        @intCast(optname),
        @ptrCast(val),
        @intCast(@sizeOf(@TypeOf(val.*))),
    );
}

fn timeoutTimeval(ms: u32) c.timeval {
    return .{
        .tv_sec = @intCast(@divFloor(ms, 1000)),
        .tv_usec = @intCast((ms % 1000) * 1000),
    };
}

fn setSockOptTimeout(fd: c_int, optname: c_int, ms: u32) void {
    var tv = timeoutTimeval(ms);
    setsockoptMem(fd, c.SOL_SOCKET, optname, &tv);
}

pub fn setSockRcvTimeout(fd: c_int, ms: u32) void {
    setSockOptTimeout(fd, c.SO_RCVTIMEO, ms);
}

pub fn setSockSndTimeout(fd: c_int, ms: u32) void {
    setSockOptTimeout(fd, c.SO_SNDTIMEO, ms);
}

pub fn setSockTimeout(fd: c_int, ms: u32) void {
    setSockRcvTimeout(fd, ms);
    setSockSndTimeout(fd, ms);
}

/// Bounded non-blocking `connect(2)` using `io` (`monoMs`) and `poll(POLLOUT)`
/// (`SO_RCVTIMEO`/`SO_SNDTIMEO` do not bound connect). Restores `O_NONBLOCK` on all
/// paths; returns 0 or `-errno` (`-ETIMEDOUT` on expiry).
pub fn connectIn(io: std.Io, fd: c_int, addr: *const c.struct_sockaddr_in, ms: u32) i32 {
    const fl = std.c.fcntl(fd, c.F_GETFL);
    if (fl < 0) return negErrno();
    if (std.c.fcntl(fd, c.F_SETFL, fl | c.O_NONBLOCK) < 0) return negErrno();
    // Restore caller flags on all exits so later blocking I/O honors `SO_RCVTIMEO`.
    defer _ = std.c.fcntl(fd, c.F_SETFL, fl);
    const rc = std.c.connect(fd, @ptrCast(addr), @intCast(@sizeOf(c.struct_sockaddr_in)));
    if (rc == 0) return 0;
    const e0 = errno();
    if (e0 != c.EINPROGRESS) return -e0;
    // Retry EINTR in `poll` against the saturating deadline.
    const deadline_ms = monoMs(io) +| @as(i64, ms);
    while (true) {
        var pfd = std.c.pollfd{ .fd = fd, .events = @intCast(c.POLLOUT), .revents = 0 };
        const remain_ms: i64 = deadline_ms -| monoMs(io);
        if (remain_ms <= 0) return -c.ETIMEDOUT;
        const wait: c_int = @intCast(@min(remain_ms, @as(i128, std.math.maxInt(c_int))));
        const prc = std.c.poll(@ptrCast(&pfd), 1, wait);
        if (prc < 0) {
            if (errno() == c.EINTR) continue;
            return negErrno();
        }
        if (prc == 0) return -c.ETIMEDOUT;
        break;
    }
    var soerr: c_int = 0;
    var slen: c_uint = @intCast(@sizeOf(c_int));
    if (std.c.getsockopt(fd, c.SOL_SOCKET, @intCast(c.SO_ERROR), &soerr, &slen) != 0) return negErrno();
    if (soerr != 0) return -soerr;
    return 0;
}

pub fn setSockBuffers(fd: c_int, size_bytes: c_int) void {
    var n = size_bytes;
    setsockoptMem(fd, c.SOL_SOCKET, c.SO_RCVBUF, &n);
    setsockoptMem(fd, c.SOL_SOCKET, c.SO_SNDBUF, &n);
}

/// Parses an IPv4 dotted quad matching libc `inet_pton` exactly (4 decimal octets
/// 0..255, no leading zeros except `"0"`), pinned by the fuzz harness below.
pub fn parseV4(s: []const u8, out: *[4]u8) bool {
    var part: u8 = 0;
    var acc: u32 = 0;
    var saw = false;
    for (s) |ch| {
        if (ch == '.') {
            if (!saw or part >= 3 or acc > 255) return false;
            out[part] = @intCast(acc);
            part += 1;
            acc = 0;
            saw = false;
            continue;
        }
        if (ch < '0' or ch > '9') return false;
        // Bail before `acc * 10` can overflow u32 on long untrusted digit runs.
        if (acc > 255) return false;
        // Reject leading zeros ("01", "0255") to match libc `inet_pton`.
        if (saw and acc == 0) return false;
        acc = acc * 10 + (ch - '0');
        saw = true;
    }
    if (!saw or part != 3 or acc > 255) return false;
    out[3] = @intCast(acc);
    return true;
}

pub fn dottedQuad(out_ip: []u8, s_addr_be: u32) ?[]const u8 {
    const raw = std.mem.bigToNative(u32, s_addr_be);
    return std.mem.print(out_ip, "{d}.{d}.{d}.{d}", .{
        @as(u8, @truncate(raw >> 24)),
        @as(u8, @truncate(raw >> 16)),
        @as(u8, @truncate(raw >> 8)),
        @as(u8, @truncate(raw)),
    }) catch null;
}

/// True for dialable unicast IPv4 octets (rejects `0.0.0.0` and `255.255.255.255`;
/// keeps loopback/link-local for `--advertise 127.0.0.1`; auto-detect filters in `shouldAdvertise`).
pub fn isDialableHost(oct: *const [4]u8) bool {
    if (oct[0] == 0 and oct[1] == 0 and oct[2] == 0 and oct[3] == 0) return false;
    if (oct[0] == 255 and oct[1] == 255 and oct[2] == 255 and oct[3] == 255) return false;
    return true;
}

/// True when `oct` is safe to dial from a lease-learned address. Lease IPs come
/// from the shared origin (R10: any writer can plant one), so link-local
/// (incl. cloud metadata `169.254.169.254`), multicast, reserved, and
/// documentation ranges are refused; loopback/private unicast stay dialable
/// for same-host and LAN clusters. Operator `--seed`/`--advertise` keep
/// `isDialableHost` (explicit config, may name loopback/link-local).
pub fn isLeaseDialableHost(oct: *const [4]u8) bool {
    if (!isDialableHost(oct)) return false;
    if (oct[0] >= 224) return false; // multicast + reserved (224.0.0.0/4, 240.0.0.0/4)
    if (oct[0] == 169 and oct[1] == 254) return false; // link-local incl. 169.254.169.254 metadata
    if (oct[0] == 100 and oct[1] >= 64 and oct[1] <= 127) return false; // CGNAT 100.64.0.0/10
    if (oct[0] == 192 and oct[1] == 0 and oct[2] == 0) return false; // 192.0.0.0/24 IETF special
    if (oct[0] == 192 and oct[1] == 0 and oct[2] == 2) return false; // TEST-NET-1
    if (oct[0] == 198 and oct[1] == 51 and oct[2] == 100) return false; // TEST-NET-2
    if (oct[0] == 203 and oct[1] == 0 and oct[2] == 113) return false; // TEST-NET-3
    if (oct[0] == 198 and (oct[1] == 18 or oct[1] == 19)) return false; // benchmarking 198.18.0.0/15
    return true;
}

/// True when `ip` is a dialable dotted quad (`parseV4` + `isDialableHost`; rejects hostnames).
pub fn isDialablePeerIp(ip: []const u8) bool {
    var quad: [4]u8 = undefined;
    if (!parseV4(ip, &quad)) return false;
    return isDialableHost(&quad);
}

fn numericIpv4Host(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| {
        if (ch != '.' and (ch < '0' or ch > '9')) return false;
    }
    return true;
}

/// True for hex `inet_aton` spellings (`0x7f.0.0.1`, `0x7f000001`):
/// glibc `getaddrinfo` resolves them, musl rejects them, so `--seed` hosts
/// would resolve on a spark (glibc) but not the static musl binary. Every
/// dot-label must be hex-ish for rejection, keeping digit-led hostnames
/// (`1cafe.example`) on the DNS path.
fn exoticNumericHost(s: []const u8) bool {
    if (s.len == 0 or s[0] < '0' or s[0] > '9') return false;
    var label_start: usize = 0;
    var labels: usize = 0;
    var i: usize = 0;
    while (i <= s.len) : (i += 1) {
        if (i == s.len or s[i] == '.') {
            const label = s[label_start..i];
            if (label.len == 0) return false;
            for (label) |ch| {
                const hex = (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F') or ch == 'x' or ch == 'X';
                if (!hex) return false;
            }
            labels += 1;
            label_start = i + 1;
        }
    }
    return labels > 0;
}

/// Resolves a hostname or dotted quad to an IPv4 dotted quad in `out_ip`, or null.
/// Numeric quads use `inet_pton` (no DNS); hostnames use `getaddrinfo(AF_INET)` without `AI_ADDRCONFIG`.
pub fn resolveIpv4(host: []const u8, out_ip: []u8) ?[]const u8 {
    var hz: [256]u8 = undefined;
    const h = toZ(&hz, host) catch return null;
    var addr: c.struct_in_addr = undefined;
    if (c.inet_pton(c.AF_INET, h, &addr) == 1) {
        return dottedQuad(out_ip, addr.s_addr);
    }
    // Reject invalid numeric strings (e.g. leading zeros, 256, hex forms) instead of falling through to `getaddrinfo`.
    if (numericIpv4Host(host) or exoticNumericHost(host)) return null;

    var hints: c.struct_addrinfo = std.mem.zeroes(c.struct_addrinfo);
    hints.ai_family = c.AF_INET;
    hints.ai_socktype = c.SOCK_STREAM;
    // Omit `AI_ADDRCONFIG` so loopback-only/IPv6-first hosts still resolve IPv4 `--seed` hosts.
    var res: [*c]c.struct_addrinfo = null;
    if (c.getaddrinfo(h, null, &hints, &res) != 0) return null;
    defer c.freeaddrinfo(res);
    var it: [*c]c.struct_addrinfo = res;
    while (it != null) : (it = it.*.ai_next) {
        if (it.*.ai_family != c.AF_INET) continue;
        if (it.*.ai_addrlen < @sizeOf(c.struct_sockaddr_in)) continue;
        const sin: *const c.struct_sockaddr_in = @ptrCast(@alignCast(it.*.ai_addr));
        return dottedQuad(out_ip, sin.sin_addr.s_addr);
    }
    return null;
}

pub fn setTcpNoDelay(fd: c_int) void {
    var flag: c_int = 1;
    setsockoptMem(fd, c.IPPROTO_TCP, c.TCP_NODELAY, &flag);
}

/// Best-effort recursive delete for test scratch trees under `.zig-cache/tmp` (ignores errors).
pub fn deleteTree(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteTree(io, path) catch {};
}

/// Creates a unique test fixture dir `.zig-cache/tmp/<name>-<sec>-<pid>-<seq>`
/// (`pid` isolates concurrent processes; atomic `seq` isolates same-second calls;
/// relative path so symlinked checkout ancestors never enter `mkdirAll`).
/// Remove with `deleteTree`.
var scratch_seq: std.atomic.Value(u64) = .init(0);
pub fn scratchDir(buf: []u8, name: []const u8) ![]const u8 {
    const seq = scratch_seq.fetchAdd(1, .monotonic);
    const p = try std.mem.print(buf, ".zig-cache/tmp/{s}-{d}-{d}-{d}", .{ name, nowSecRaw(), pidSelf(), seq });
    if (mkdirAll(p, 0o755) != 0) return error.MkdirFailed;
    return p;
}

test "readFileAlloc frees a short-read buffer once when shrinking fails" {
    const ShrinkFailure = struct {
        fd: c_int,
        buffer: [8]u8 = undefined,
        allocations: usize = 0,
        frees: usize = 0,

        fn alloc(ctx: *anyopaque, len: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.allocations += 1;
            if (self.allocations != 1 or len != self.buffer.len) return null;
            if (ftruncate(self.fd, 1) != 0) return null;
            return &self.buffer;
        }

        fn free(ctx: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.frees += 1;
        }
    };
    var dir_buf: [128]u8 = undefined;
    const scratch = try scratchDir(&dir_buf, "modelfs-short-read-oom");
    defer deleteTree(std.testing.io, scratch);
    var path_buf: [192]u8 = undefined;
    const path = try joinZ(&path_buf, scratch, "data");
    try std.testing.expectEqual(@as(i32, 0), writeFile(path, "12345678"));
    const fd = open(path, c.O_RDWR, 0);
    try std.testing.expect(fd >= 0);
    defer close(fd);
    var state: ShrinkFailure = .{ .fd = fd };
    const allocator: std.mem.Allocator = .{ .ptr = &state, .vtable = &.{
        .alloc = ShrinkFailure.alloc,
        .resize = std.mem.Allocator.noResize,
        .remap = std.mem.Allocator.noRemap,
        .free = ShrinkFailure.free,
    } };
    try std.testing.expectError(error.OutOfMemory, readFileAlloc(allocator, path, 8));
    try std.testing.expectEqual(@as(usize, 2), state.allocations);
    try std.testing.expectEqual(@as(usize, 1), state.frees);
}

test "mkdirAll twice converges and refuses a file or symlink at the name" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-mkdirall");
    defer deleteTree(std.testing.io, scratch);

    var zb: [192]u8 = undefined;
    const dir = try std.mem.print(&zb, "{s}/a/b", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), mkdirAll(dir, 0o755));
    try std.testing.expectEqual(@as(i32, 0), mkdirAll(dir, 0o755));

    var fb: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const file = try std.mem.print(&fb, "{s}/a/b/file", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), writeFile(try toZ(&fz, file), "x"));
    try std.testing.expectEqual(@as(i32, -c.ENOTDIR), mkdirAll(file, 0o755));

    var lb: [192]u8 = undefined;
    var lz: [192]u8 = undefined;
    const link = try std.mem.print(&lb, "{s}/planted", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), c.symlink("a", try toZ(&lz, link)));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), mkdirAll(link, 0o755));

    // Ancestor symlink passes (kernel resolves it); only the final
    // component is link-checked. Symlinked worktrees (e.g. /workspace ->
    // /agent/...) carry cache/origin paths through a linked ancestor.
    var vb: [256]u8 = undefined;
    var vz: [256]u8 = undefined;
    const via_link = try std.mem.print(&vb, "{s}/planted/via/b", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), mkdirAll(via_link, 0o755));
    var vst: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), statPath(try toZ(&vz, via_link), &vst));
    try std.testing.expectEqual(@as(c.mode_t, c.S_IFDIR), vst.st_mode & c.S_IFMT);
}

test "intermediatesOk refuses planted symlink and non-dir prefixes, admits missing parents" {
    var db: [128]u8 = undefined;
    var ob: [128]u8 = undefined;
    const root = try scratchDir(&db, "modelfs-intok-root");
    defer deleteTree(std.testing.io, root);
    const outside = try scratchDir(&ob, "modelfs-intok-outside");
    defer deleteTree(std.testing.io, outside);

    // Top-level rel: no intermediates to check.
    try std.testing.expectEqual(@as(i32, 0), intermediatesOk(root, "file.bin"));
    // Missing parent surfaces ENOENT (callers decide fall-through).
    try std.testing.expectEqual(@as(i32, -c.ENOENT), intermediatesOk(root, "gone/file.bin"));

    var zb: [192]u8 = undefined;
    const real = try std.mem.print(&zb, "{s}/real", .{root});
    try std.testing.expectEqual(@as(i32, 0), mkdirAll(real, 0o755));
    try std.testing.expectEqual(@as(i32, 0), intermediatesOk(root, "real/file.bin"));

    var fb: [192]u8 = undefined;
    var fz: [192]u8 = undefined;
    const afile = try std.mem.print(&fb, "{s}/afile", .{root});
    try std.testing.expectEqual(@as(i32, 0), writeFile(try toZ(&fz, afile), "x"));
    try std.testing.expectEqual(@as(i32, -c.ENOTDIR), intermediatesOk(root, "afile/file.bin"));

    var lb: [c.PATH_MAX]u8 = undefined;
    var lz: [c.PATH_MAX]u8 = undefined;
    const link = try joinZ(&lb, root, "sub");
    const outside_z = try toZ(&lz, outside);
    try std.testing.expectEqual(@as(i32, 0), c.symlink(outside_z, link));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), intermediatesOk(root, "sub/file.bin"));

    var pb: [192]u8 = undefined;
    var pz: [192]u8 = undefined;
    const link2 = try std.mem.print(&pb, "{s}/planted", .{root});
    try std.testing.expectEqual(@as(i32, 0), c.symlink("real", try toZ(&pz, link2)));
    try std.testing.expectEqual(@as(i32, -c.ELOOP), intermediatesOk(root, "planted/file.bin"));
}

test "errno follows a failed libc call" {
    try std.testing.expectEqual(@as(c_int, -1), c.close(-1));
    try std.testing.expectEqual(@as(i32, c.EBADF), errno());
}

test "preadAll pwriteAll writeAll surface the libc errno" {
    // Negative returns must carry `-errno`, never raw `-1` (`EPERM`).
    var buf: [1]u8 = .{0};
    try std.testing.expectEqual(@as(isize, -c.EBADF), preadAll(0x4000_0000, &buf, 0));
    try std.testing.expectEqual(@as(isize, -c.EBADF), pwriteAll(0x4000_0000, &buf, 0));
    try std.testing.expectEqual(@as(isize, -c.EBADF), writeAll(0x4000_0000, &buf));
}

test "fsync and fdatasync report a bad fd and succeed after a write" {
    try std.testing.expectEqual(@as(i32, -c.EBADF), fsync(0x4000_0000));
    try std.testing.expectEqual(@as(i32, -c.EBADF), fdatasync(0x4000_0000));

    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/fs-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    const fd = open(z, c.O_WRONLY | c.O_CREAT | c.O_TRUNC, 0o644);
    try std.testing.expect(fd >= 0);
    defer _ = c.unlink(z);
    try std.testing.expect(writeAll(fd, "ok") >= 0);
    try std.testing.expectEqual(@as(i32, 0), fsync(fd));
    try std.testing.expectEqual(@as(i32, 0), fdatasync(fd));
    try std.testing.expectEqual(@as(i32, 0), closeWrite(fd));
}

test "closeWrite reports a bad fd and succeeds after a write" {
    try std.testing.expectEqual(@as(i32, -c.EBADF), closeWrite(0x4000_0000));

    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/cw-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    const fd = open(z, c.O_WRONLY | c.O_CREAT | c.O_TRUNC, 0o644);
    try std.testing.expect(fd >= 0);
    defer _ = c.unlink(z);
    const n = writeAll(fd, "ok");
    const cr = closeWrite(fd);
    try std.testing.expect(n >= 0);
    try std.testing.expectEqual(@as(i32, 0), cr);
}

test "sizeFromStat rejects a signed overflow" {
    try std.testing.expectEqual(@as(?u64, 0), sizeFromStat(0));
    try std.testing.expectEqual(@as(?u64, 1), sizeFromStat(1));
    try std.testing.expectEqual(@as(?u64, @intCast(std.math.maxInt(c.off_t))), sizeFromStat(std.math.maxInt(c.off_t)));
    // Negative `off_t` (e.g. NFS fattr `2^64-1` -> `-1`) must be rejected, not cast to huge `u64`.
    try std.testing.expect(sizeFromStat(-1) == null);
    try std.testing.expect(sizeFromStat(std.math.minInt(c.off_t)) == null);
    try std.testing.expectEqual(@as(u64, 0), sizeFromStatSaturating(-1));
    try std.testing.expectEqual(@as(u64, 7), sizeFromStatSaturating(7));
}

test "I/O wrappers refuse offsets that do not fit off_t" {
    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/off-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    try std.testing.expectEqual(@as(i32, 0), writeFile(z, "x"));
    defer _ = c.unlink(z);
    const fd = open(z, c.O_RDWR, 0);
    try std.testing.expect(fd >= 0);
    defer close(fd);

    const too_big: u64 = @as(u64, std.math.maxInt(c.off_t)) + 1;
    var buf: [1]u8 = .{0};
    try std.testing.expectEqual(@as(isize, -c.EFBIG), preadAll(fd, &buf, too_big));
    try std.testing.expectEqual(@as(isize, -c.EFBIG), pwriteAll(fd, &buf, too_big));
    try std.testing.expectEqual(@as(i32, -c.EFBIG), ftruncate(fd, too_big));
    try std.testing.expectEqual(@as(i32, -c.EFBIG), punchHole(fd, too_big, 1));
    // Zero-length punch is a no-op success, not the kernel's EINVAL.
    try std.testing.expectEqual(@as(i32, 0), punchHole(fd, 0, 0));
    try std.testing.expectEqual(@as(isize, -c.EFBIG), sendfileAll(fd, fd, too_big, 1));
    // void path: must not panic on the same too-big offset.
    fadviseDontneed(fd, too_big, 1);
}

test "kernelReleaseOk enforces the documented 3.17 floor" {
    try std.testing.expect(kernelReleaseOk("3.17"));
    try std.testing.expect(kernelReleaseOk("3.17.0"));
    try std.testing.expect(kernelReleaseOk("4.14.0-1"));
    try std.testing.expect(kernelReleaseOk("6.8.0-31-generic"));
    try std.testing.expect(kernelReleaseOk("7.3.7-2-cachyos"));
    try std.testing.expect(kernelReleaseOk("5.15.0"));
    // Numeric, not lexicographic, compare: kernel 10.x sorts before "3.17" as
    // text, and any major above the floor passes regardless of minor.
    try std.testing.expect(kernelReleaseOk("10.0.0"));
    try std.testing.expect(kernelReleaseOk("4.0"));
    try std.testing.expect(!kernelReleaseOk("2.99.0"));
    try std.testing.expect(!kernelReleaseOk("3.16.9"));
    try std.testing.expect(!kernelReleaseOk("3.16"));
    try std.testing.expect(!kernelReleaseOk("2.6.32"));
    try std.testing.expect(!kernelReleaseOk(""));
    try std.testing.expect(!kernelReleaseOk("linux"));
    try std.testing.expect(!kernelReleaseOk("3"));
    try std.testing.expect(!kernelReleaseOk("3.x"));
    try std.testing.expect(!kernelReleaseOk(".17"));
}

test "appendExt appends suffixes and refuses truncation" {
    var buf: [64]u8 = @splat(0xaa);
    const sidecar = try appendExt(&buf, "model.gguf", ".pieces");
    try std.testing.expectEqualStrings("model.gguf.pieces", std.mem.span(sidecar));
    var exact: [10]u8 = @splat(0xaa);
    const fit = try appendExt(&exact, "ab", ".pieces");
    try std.testing.expectEqualStrings("ab.pieces", std.mem.span(fit));
    try std.testing.expectEqual(@as(u8, 0), exact[9]);
    var short: [9]u8 = @splat(0xaa);
    try std.testing.expectError(error.NameTooLong, appendExt(&short, "ab", ".pieces"));
    for (short) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
    var tiny: [8]u8 = @splat(0xaa);
    const empty = try appendExt(&tiny, "", "");
    try std.testing.expectEqualStrings("", std.mem.span(empty));
    try std.testing.expectEqual(@as(u8, 0), tiny[0]);
    const only_ext = try appendExt(&tiny, "", ".json");
    try std.testing.expectEqualStrings(".json", std.mem.span(only_ext));
    var trunc: [11]u8 = @splat(0xaa);
    try std.testing.expectError(error.NameTooLong, appendExt(&trunc, "model.gguf", ".pieces"));
    for (trunc) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
}

test "isListening distinguishes a listener, a fresh socket, and a bad fd" {
    const lfd = socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (lfd < 0) return error.SkipZigTest;
    defer close(lfd);
    try std.testing.expectEqual(false, try isListening(lfd));
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x7F000001);
    if (bind(lfd, &addr) != 0) return error.SkipZigTest;
    if (listen(lfd, 1) != 0) return error.SkipZigTest;
    try std.testing.expectEqual(true, try isListening(lfd));
    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/islistening-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    const file_fd = open(z, c.O_WRONLY | c.O_CREAT | c.O_TRUNC, 0o644);
    try std.testing.expect(file_fd >= 0);
    defer close(file_fd);
    defer _ = c.unlink(z);
    try std.testing.expectError(error.BadFd, isListening(file_fd));
    try std.testing.expectError(error.BadFd, isListening(-1));
}

test "statfsPath reports a real filesystem and refuses a missing path" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-statfs");
    defer deleteTree(std.testing.io, scratch);
    var zb: [256]u8 = undefined;
    var vs: c.struct_statfs = undefined;
    try std.testing.expectEqual(@as(i32, 0), statfsPath(try toZ(&zb, scratch), &vs));
    try std.testing.expect(fsCount(vs.f_blocks) > 0);
    try std.testing.expect(fsCount(vs.f_bavail) <= fsCount(vs.f_blocks));
    var mb: [512]u8 = undefined;
    const missing = try std.mem.print(&mb, "{s}/no-such-dir", .{scratch});
    var mz: [512]u8 = undefined;
    const rc = statfsPath(try toZ(&mz, missing), &vs);
    try std.testing.expect(rc != 0);
    try std.testing.expectEqual(@as(i32, -c.ENOENT), rc);
}

test "requireKernelFloor passes on a current kernel" {
    // Pin live kernel >= 3.17 and negative arm so a degraded gate cannot pass silently.
    var uts: std.os.linux.utsname = undefined;
    _ = std.os.linux.uname(&uts);
    const rel = std.mem.sliceTo(&uts.release, 0);
    try std.testing.expect(kernelReleaseOk(rel));
    try std.testing.expect(!kernelReleaseOk("3.16.0"));
    try requireKernelFloor();
}

test "joinZ" {
    var buf: [64]u8 = undefined;
    const a = try joinZ(&buf, "/mnt/nas/models", "gguf/foo.gguf");
    try std.testing.expectEqualStrings("/mnt/nas/models/gguf/foo.gguf", std.mem.span(a));
    const b = try joinZ(&buf, "/mnt/nas/models", "");
    try std.testing.expectEqualStrings("/mnt/nas/models", std.mem.span(b));
    const d = try joinZ(&buf, "/mnt/nas/models", "/gguf/foo.gguf");
    try std.testing.expectEqualStrings("/mnt/nas/models/gguf/foo.gguf", std.mem.span(d));
    // Refuse overflow rather than silently truncating artifact paths.
    try std.testing.expectError(error.NameTooLong, joinZ(buf[0..16], "/mnt/nas/models", "gguf/foo.gguf"));
    try std.testing.expectError(error.NameTooLong, joinZ(buf[0..29], "/mnt/nas/models", "gguf/foo.gguf"));
}

test "joinZ uses the exact byte capacity for non-ASCII paths" {
    const cases = [_]struct { root: []const u8, rel: []const u8, want: []const u8 }{
        .{ .root = "/", .rel = "é", .want = "/é" },
        .{ .root = "/模型/", .rel = "/cafe\u{301}", .want = "/模型/cafe\u{301}" },
        .{ .root = "/模型", .rel = "😀/", .want = "/模型/😀" },
        .{ .root = "/模型/", .rel = "", .want = "/模型" },
        .{ .root = "/", .rel = "", .want = "/" },
        .{ .root = "", .rel = "", .want = "" },
        .{ .root = "", .rel = "//", .want = "/" },
        .{ .root = "/nas/", .rel = "\xff\xfe", .want = "/nas/\xff\xfe" },
    };
    for (cases) |case| {
        var buf: [64]u8 = @splat(0xaa);
        const got = try joinZ(buf[0 .. case.want.len + 1], case.root, case.rel);
        try std.testing.expectEqualStrings(case.want, std.mem.span(got));
        try std.testing.expectEqual(@as(u8, 0xaa), buf[case.want.len + 1]);
        @memset(&buf, 0xaa);
        try std.testing.expectError(error.NameTooLong, joinZ(buf[0..case.want.len], case.root, case.rel));
        for (buf) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
    }
}

test "monoSec never goes backwards" {
    const io = std.testing.io;
    // Verify monotonicity and sane bounds across a 5ms sleep.
    const m0 = monoSec(io);
    const b0 = bootSec(io);
    const ms0 = monoMs(io);
    const ns0 = monoNs(io);
    sleepMs(io, 5);
    const m1 = monoSec(io);
    const b1 = bootSec(io);
    const ms1 = monoMs(io);
    const ns1 = monoNs(io);
    try std.testing.expect(m0 > 0);
    try std.testing.expect(m1 >= m0);
    try std.testing.expect(m1 < m0 + 60);
    // Verify `bootSec`/`monoMs`/`monoNs` agree in unit and clock with `monoSec`.
    try std.testing.expect(b0 > 0);
    try std.testing.expect(b1 >= b0);
    try std.testing.expect(@abs(b1 - m1) <= 1);
    try std.testing.expect(@abs(ms1 - m1 * 1000) < 2000);
    try std.testing.expect(ns1 >= ns0);
    try std.testing.expect(@abs(ns1 - ns0 - (ms1 - ms0) * std.time.ns_per_ms) < 500 * std.time.ns_per_ms);
    const now0 = nowSec(io);
    try std.testing.expect(now0 > 1_600_000_000);
    try std.testing.expect(@abs(now0 - nowSecRaw()) < 120);
}

test "parentOf" {
    try std.testing.expectEqualStrings("/a/b", parentOf("/a/b/c"));
    try std.testing.expectEqualStrings("/", parentOf("/a"));
    try std.testing.expectEqualStrings(".", parentOf("c"));
    // Strip trailing slashes before finding parent.
    try std.testing.expectEqualStrings("/a/b", parentOf("/a/b/c/"));
    try std.testing.expectEqualStrings("/", parentOf("/a/"));
    // The root is its own parent; so is any all-slash path.
    try std.testing.expectEqualStrings("/", parentOf("/"));
    try std.testing.expectEqualStrings("/", parentOf("///"));
}

test "open, socket, and accept are close-on-exec" {
    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/cloexec-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    const file_fd = open(z, c.O_WRONLY | c.O_CREAT | c.O_TRUNC, 0o644);
    try std.testing.expect(file_fd >= 0);
    defer close(file_fd);
    defer _ = c.unlink(z);
    try std.testing.expect(fdIsCloexec(file_fd));

    const lfd = socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (lfd < 0) return error.SkipZigTest;
    defer close(lfd);
    try std.testing.expect(fdIsCloexec(lfd));
    setReuseAddr(lfd);
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x7F000001); // 127.0.0.1
    if (bind(lfd, &addr) != 0) return error.SkipZigTest;
    if (listen(lfd, 1) != 0) return error.SkipZigTest;
    var got = std.mem.zeroes(c.struct_sockaddr_in);
    if (getsockname(lfd, &got) != 0) return error.SkipZigTest;

    const cfd = socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(cfd >= 0);
    defer close(cfd);
    try std.testing.expect(fdIsCloexec(cfd));
    try std.testing.expectEqual(@as(i32, 0), connectIn(std.testing.io, cfd, &got, 5000));

    var peer = std.mem.zeroes(c.struct_sockaddr_in);
    const afd = accept(lfd, &peer);
    try std.testing.expect(afd >= 0);
    defer close(afd);
    try std.testing.expect(fdIsCloexec(afd));
    try std.testing.expect(!reuseportIsOn(lfd));
    try std.testing.expectEqual(@as(i32, 0), setCloexec(lfd, false));
    try std.testing.expect(!fdIsCloexec(lfd));
    try std.testing.expectEqual(@as(i32, 0), setCloexec(lfd, true));
    try std.testing.expect(fdIsCloexec(lfd));
}

test "setNonblocking clears the flag an origin file was opened with" {
    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/nonblock-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    // Mirror `hf.stagePartial`: open `O_NONBLOCK` against FIFOs, then restore blocking.
    const fd = open(z, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | c.O_NOFOLLOW | c.O_NONBLOCK, 0o644);
    try std.testing.expect(fd >= 0);
    defer close(fd);
    defer _ = c.unlink(z);
    try std.testing.expect((std.c.fcntl(fd, c.F_GETFL) & c.O_NONBLOCK) != 0);
    try std.testing.expectEqual(@as(i32, 0), setNonblocking(fd, false));
    try std.testing.expect((std.c.fcntl(fd, c.F_GETFL) & c.O_NONBLOCK) == 0);
    try std.testing.expectEqual(@as(i32, 0), setNonblocking(fd, true));
    try std.testing.expect((std.c.fcntl(fd, c.F_GETFL) & c.O_NONBLOCK) != 0);
}

test "memfdSealed holds bytes and is close-on-exec" {
    const gpa = std.testing.allocator;
    const fd = try memfdSealed("handover-blob");
    defer close(fd);
    try std.testing.expect(fdIsCloexec(fd));
    const got = try readAllFdAlloc(gpa, fd, 64);
    defer gpa.free(got);
    try std.testing.expectEqualStrings("handover-blob", got);
}

test "connectIn succeeds against a local listener" {
    const lfd = socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (lfd < 0) return error.SkipZigTest;
    defer close(lfd);
    setReuseAddr(lfd);
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x7F000001); // 127.0.0.1
    if (bind(lfd, &addr) != 0) return error.SkipZigTest;
    if (listen(lfd, 1) != 0) return error.SkipZigTest;
    // Port 0 lets the kernel pick; read the assigned port back before dial.
    var got = std.mem.zeroes(c.struct_sockaddr_in);
    if (getsockname(lfd, &got) != 0) return error.SkipZigTest;
    const cfd = socket(c.AF_INET, c.SOCK_STREAM, 0);
    try std.testing.expect(cfd >= 0);
    defer close(cfd);
    try std.testing.expectEqual(@as(i32, 0), connectIn(std.testing.io, cfd, &got, 5000));
    const fl = std.c.fcntl(cfd, c.F_GETFL);
    try std.testing.expect(fl >= 0);
    try std.testing.expectEqual(@as(c_int, 0), fl & c.O_NONBLOCK);
}

test "pidAlive answers for live and exited processes" {
    try std.testing.expect(pidAlive(@intCast(pidSelf())));
    // Nonpositive and out-of-range ids name no process.
    try std.testing.expect(!pidAlive(0));
    try std.testing.expect(!pidAlive(-5));
    try std.testing.expect(!pidAlive(@as(i64, std.math.maxInt(i32)) + 1));
    // Waited child is deterministically dead.
    var child = try std.process.spawn(std.testing.io, .{
        .argv = &.{"true"},
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    const dead_pid: i64 = @intCast(child.id.?);
    const term = try child.wait(std.testing.io);
    try std.testing.expect(term == .exited);
    try std.testing.expect(!pidAlive(dead_pid));
}

test "connectIn bounds a dead dial" {
    const fd = socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (fd < 0) return error.SkipZigTest;
    defer close(fd);
    var addr = std.mem.zeroes(c.struct_sockaddr_in);
    addr.sin_family = c.AF_INET;
    addr.sin_port = std.mem.nativeToBig(u16, 19999);
    // Unroutable RFC1918 sink: bounded timeout or fast refusal both satisfy `rc != 0`.
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x0AFFFFFF); // 10.255.255.255
    const t0 = monoSec(std.testing.io);
    const rc = connectIn(std.testing.io, fd, &addr, 250);
    try std.testing.expect(rc != 0);
    try std.testing.expect(monoSec(std.testing.io) - t0 <= 5);
    // `O_NONBLOCK` must be cleared on failure too.
    const fl = std.c.fcntl(fd, c.F_GETFL);
    try std.testing.expect(fl >= 0);
    try std.testing.expectEqual(@as(c_int, 0), fl & c.O_NONBLOCK);
}

test "dottedQuad formats network-order addresses within the supplied buffer" {
    const cases = .{
        .{ @as(u32, 0), "0.0.0.0" },
        .{ @as(u32, 0x01020304), "1.2.3.4" },
        .{ @as(u32, 0xC0A80064), "192.168.0.100" },
        .{ @as(u32, 0xFFFFFFFF), "255.255.255.255" },
    };
    var out: [c.INET_ADDRSTRLEN]u8 = undefined;
    inline for (cases) |case| {
        const addr = std.mem.nativeToBig(u32, case[0]);
        const expected = case[1];
        const rendered = dottedQuad(out[0..expected.len], addr).?;
        try std.testing.expectEqualStrings(expected, rendered);
        try std.testing.expect(rendered.ptr == out[0..].ptr);
        try std.testing.expect(dottedQuad(out[0 .. expected.len - 1], addr) == null);
        try std.testing.expect(dottedQuad(out[0..0], addr) == null);
    }
}

test "isDialableHost refuses unspecified and limited broadcast" {
    try std.testing.expect(isDialableHost(&.{ 10, 0, 0, 1 }));
    try std.testing.expect(isDialableHost(&.{ 127, 0, 0, 1 }));
    try std.testing.expect(isDialableHost(&.{ 169, 254, 1, 1 }));
    try std.testing.expect(!isDialableHost(&.{ 0, 0, 0, 0 }));
    try std.testing.expect(!isDialableHost(&.{ 255, 255, 255, 255 }));
}

test "isLeaseDialableHost refuses link-local metadata and non-unicast ranges" {
    try std.testing.expect(isLeaseDialableHost(&.{ 10, 0, 0, 1 }));
    try std.testing.expect(isLeaseDialableHost(&.{ 127, 0, 0, 1 }));
    try std.testing.expect(isLeaseDialableHost(&.{ 192, 168, 1, 1 }));
    try std.testing.expect(isLeaseDialableHost(&.{ 203, 0, 114, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 169, 254, 169, 254 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 169, 254, 1, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 224, 0, 0, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 240, 0, 0, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 255, 255, 255, 255 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 0, 0, 0, 0 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 100, 64, 0, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 100, 127, 255, 255 }));
    try std.testing.expect(isLeaseDialableHost(&.{ 100, 128, 0, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 192, 0, 2, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 198, 51, 100, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 203, 0, 113, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 198, 18, 0, 1 }));
    try std.testing.expect(isLeaseDialableHost(&.{ 10, 0, 0, 1 }));
    try std.testing.expect(!isLeaseDialableHost(&.{ 169, 254, 169, 254 }));
}

test "isDialablePeerIp gates dotted quads by unicast" {
    try std.testing.expect(isDialablePeerIp("10.0.0.1"));
    try std.testing.expect(isDialablePeerIp("127.0.0.1"));
    try std.testing.expect(!isDialablePeerIp("0.0.0.0"));
    try std.testing.expect(!isDialablePeerIp("255.255.255.255"));
    try std.testing.expect(!isDialablePeerIp("spark9.example"));
    try std.testing.expect(!isDialablePeerIp("256.0.0.1"));
}

test "parseV4 validation" {
    var out: [4]u8 = undefined;
    try std.testing.expect(parseV4("10.0.0.1", &out));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 10, 0, 0, 1 }, &out);
    try std.testing.expect(!parseV4("256.0.0.1", &out));
    try std.testing.expect(!parseV4("10.0.0", &out));
    try std.testing.expect(!parseV4("10.0.0.1.2", &out));
    try std.testing.expect(!parseV4("abc", &out));
    // long digit runs must fail validation, not overflow the accumulator
    try std.testing.expect(!parseV4("99999999999.1.1.1", &out));
    try std.testing.expect(!parseV4("1.1.1.99999999999", &out));
    // Reject leading zeros (matches `inet_pton`); lone `0` stays valid.
    try std.testing.expect(!parseV4("0255.0.0.1", &out));
    try std.testing.expect(!parseV4("010.1.1.1", &out));
    try std.testing.expect(!parseV4("1.1.1.01", &out));
    try std.testing.expect(parseV4("0.0.0.0", &out));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, &out);
    try std.testing.expect(parseV4("10.0.0.100", &out));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 10, 0, 0, 100 }, &out);
}

// Differential fuzz corpus pinning `parseV4` to libc `inet_pton` (used by `peer.zig`).

const seed_quad_ok = fuzzcorpus.entry("192.168.100.10");
const seed_quad_zero = fuzzcorpus.entry("0.0.0.0");
const seed_quad_max = fuzzcorpus.entry("255.255.255.255");
const seed_quad_leading_zero = fuzzcorpus.entry("0255.0.0.1");
const seed_quad_leading_zero_last = fuzzcorpus.entry("1.2.3.040");
const seed_quad_overflow_octet = fuzzcorpus.entry("256.1.1.1");
const seed_quad_long_run = fuzzcorpus.entry("99999999999999999999.1.1.1");
const seed_quad_empty_part = fuzzcorpus.entry("1..2.3");
const seed_quad_trailing_dot = fuzzcorpus.entry("1.2.3.");
const seed_quad_five_parts = fuzzcorpus.entry("10.0.0.1.2");
const seed_quad_hostname = fuzzcorpus.entry("spark9.example");
const seed_quad_log_forge = fuzzcorpus.entry("10.0.0.1\r2026-08-26 ERROR forged");
const seed_quad_trailing_space = fuzzcorpus.entry("10.0.0.1 ");
const seed_quad_empty = fuzzcorpus.entry("");

const fuzz_quad_corpus = [_][]const u8{
    &seed_quad_ok,
    &seed_quad_zero,
    &seed_quad_max,
    &seed_quad_leading_zero,
    &seed_quad_leading_zero_last,
    &seed_quad_overflow_octet,
    &seed_quad_long_run,
    &seed_quad_empty_part,
    &seed_quad_trailing_dot,
    &seed_quad_five_parts,
    &seed_quad_hostname,
    &seed_quad_log_forge,
    &seed_quad_trailing_space,
    &seed_quad_empty,
};

/// Differential oracle: `parseV4` matches `inet_pton` on acceptance and octets, and
/// `inet_ntop` canonical output round-trips back identically.
fn fuzzParseV4One(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [48]u8 = undefined;
    const s = buf[0..smith.slice(&buf)];
    // `inet_pton` takes a C string; skip inputs containing embedded NUL.
    if (std.mem.findScalar(u8, s, 0) != null) return;

    var quad: [4]u8 = undefined;
    const ours = parseV4(s, &quad);

    var zbuf: [buf.len + 1]u8 = undefined;
    const z = std.mem.printSentinel(&zbuf, "{s}", .{s}, 0) catch unreachable;
    var ref: c.struct_in_addr = undefined;
    const rc = c.inet_pton(c.AF_INET, z.ptr, &ref);
    try std.testing.expectEqual(ours, rc == 1);

    if (!ours) return;
    // Network-order octets must match `in_addr`.
    try std.testing.expectEqualSlices(u8, &quad, std.mem.asBytes(&ref));

    // Canonical `inet_ntop` output must reparse identically.
    var nbuf: [c.INET_ADDRSTRLEN]u8 = undefined;
    const canon = c.inet_ntop(c.AF_INET, &ref, &nbuf, nbuf.len) orelse return error.NtopFailed;
    var back: [4]u8 = undefined;
    try std.testing.expect(parseV4(std.mem.span(canon), &back));
    try std.testing.expectEqualSlices(u8, &quad, &back);
}

test "fuzz lease ip parsing matches the dialer's inet_pton exactly" {
    try std.testing.fuzz({}, fuzzParseV4One, .{ .corpus = &fuzz_quad_corpus });
}

test "resolveIpv4 passes numeric quads and resolves localhost" {
    var out: [64]u8 = undefined;
    // Numeric form: what every existing seed uses; must not change.
    try std.testing.expectEqualStrings("127.0.0.1", resolveIpv4("127.0.0.1", &out).?);
    try std.testing.expectEqualStrings("192.168.0.100", resolveIpv4("192.168.0.100", &out).?);
    // Invalid numeric forms fail instead of falling through to `getaddrinfo`.
    try std.testing.expect(resolveIpv4("192.168.000.001", &out) == null);
    try std.testing.expect(resolveIpv4("127.0.0.256", &out) == null);
    // Hex inet_aton spellings resolve under glibc but not musl; reject identically.
    try std.testing.expect(resolveIpv4("0x7f.0.0.1", &out) == null);
    try std.testing.expect(resolveIpv4("0x7f000001", &out) == null);
    // Hostname lookup via `/etc/hosts` (no network required).
    const resolved = resolveIpv4("localhost", &out).?;
    try std.testing.expectEqualStrings("127.0.0.1", resolved);
    // Oversized host fails instead of truncating.
    var big: [300]u8 = undefined;
    @memset(&big, 'a');
    try std.testing.expect(resolveIpv4(&big, &out) == null);
}

test "exoticNumericHost and numericIpv4Host gate resolveIpv4 fallthrough" {
    // `resolveIpv4` probes above pass even if the numeric|exotic guard is
    // deleted on hosts where `getaddrinfo` also fails these inputs.
    // Pin the predicates directly so the glibc/musl divergence stays covered.
    try std.testing.expect(numericIpv4Host("192.168.000.001"));
    try std.testing.expect(numericIpv4Host("127.0.0.256"));
    try std.testing.expect(numericIpv4Host("1.2.3"));
    try std.testing.expect(!numericIpv4Host("0x7f.0.0.1"));
    try std.testing.expect(!numericIpv4Host("localhost"));
    try std.testing.expect(!numericIpv4Host(""));
    try std.testing.expect(exoticNumericHost("0x7f.0.0.1"));
    try std.testing.expect(exoticNumericHost("0x7f000001"));
    try std.testing.expect(exoticNumericHost("0X7F.0.0.1"));
    // Digit-led DNS names stay on the `getaddrinfo` path (documented intent):
    // `example` has non-hex letters, so the whole host is not exotic-numeric.
    try std.testing.expect(!exoticNumericHost("1cafe.example"));
    try std.testing.expect(!exoticNumericHost("spark9.example"));
    try std.testing.expect(!exoticNumericHost("localhost"));
    try std.testing.expect(!exoticNumericHost(""));
    try std.testing.expect(!exoticNumericHost("0x7f..0.1"));
    // String path (`parseV4` + `isLeaseDialableHost`, as in `pushPath`) must
    // reject the same ranges, incl. metadata IP.
    {
        var quad: [4]u8 = undefined;
        try std.testing.expect(parseV4("10.0.0.1", &quad) and isLeaseDialableHost(&quad));
        try std.testing.expect(!parseV4("169.254.169.254", &quad) or !isLeaseDialableHost(&quad));
        try std.testing.expect(!parseV4("192.168.000.001", &quad));
        try std.testing.expect(!parseV4("spark9.example", &quad));
        try std.testing.expect(!parseV4("224.0.0.1", &quad) or !isLeaseDialableHost(&quad));
    }
}

test "sendfileAll zero copy" {
    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    // PID suffix prevents same-second collisions across test processes.
    const p = try std.mem.print(&path_buf, ".zig-cache/tmp/sf-{d}-{d}.tmp", .{ nowSecRaw(), pidSelf() });
    const z = try toZ(&z_buf, p);
    const data = "hello zero-copy sendfile world!";
    try std.testing.expectEqual(@as(i32, 0), writeFile(z, data));
    defer _ = c.unlink(z);

    const in_fd = open(z, c.O_RDONLY, 0);
    try std.testing.expect(in_fd >= 0);
    defer close(in_fd);

    var fds: [2]c_int = undefined;
    if (c.pipe(&fds) != 0) return error.Pipe;
    defer close(fds[0]);
    defer close(fds[1]);

    const n = sendfileAll(fds[1], in_fd, 0, data.len);
    try std.testing.expectEqual(@as(isize, @intCast(data.len)), n);

    var buf: [64]u8 = undefined;
    const read_n = c.read(fds[0], &buf, buf.len);
    try std.testing.expectEqual(@as(isize, @intCast(data.len)), read_n);
    try std.testing.expectEqualStrings(data, buf[0..@intCast(read_n)]);
}

test "sendfileAll preserves partial progress before a send error" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-sendfile-partial");
    defer deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const path = try std.mem.printSentinel(&pb, "{s}/data", .{scratch}, 0);

    var fds: [2]c_int = undefined;
    if (c.pipe(&fds) != 0) return error.Pipe;
    defer close(fds[0]);
    defer close(fds[1]);
    try std.testing.expectEqual(@as(i32, 0), setNonblocking(fds[1], true));
    const capacity = std.c.fcntl(fds[1], c.F_GETPIPE_SZ);
    try std.testing.expect(capacity > 0);
    const data = try std.testing.allocator.alloc(u8, @as(usize, @intCast(capacity)) + 1);
    defer std.testing.allocator.free(data);
    for (data, 0..) |*byte, i| byte.* = @truncate(i);
    try std.testing.expectEqual(@as(i32, 0), writeFile(path, data));
    const in_fd = open(path, c.O_RDONLY, 0);
    try std.testing.expect(in_fd >= 0);
    defer close(in_fd);

    const sent = sendfileAll(fds[1], in_fd, 0, data.len);
    try std.testing.expectEqual(@as(isize, capacity), sent);
    try std.testing.expectEqual(@as(isize, -c.EAGAIN), sendfileAll(fds[1], in_fd, @intCast(sent), 1));
    const received = try std.testing.allocator.alloc(u8, @intCast(sent));
    defer std.testing.allocator.free(received);
    try std.testing.expectEqual(@as(usize, @intCast(sent)), try readOnce(fds[0], received));
    try std.testing.expectEqualSlices(u8, data[0..@intCast(sent)], received);
}

test "readFile NoFollow refuses a planted symlink that the following form would ingest" {
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-read-nofollow");
    defer deleteTree(std.testing.io, scratch);

    var zb: [192]u8 = undefined;
    var tb: [192]u8 = undefined;
    var lb: [192]u8 = undefined;
    const target = try std.mem.print(&tb, "{s}/secret.txt", .{scratch});
    const link = try std.mem.print(&lb, "{s}/planted.txt", .{scratch});
    const target_z = try toZ(&zb, target);
    try std.testing.expectEqual(@as(i32, 0), writeFile(target_z, "s3cret"));
    var lz: [192]u8 = undefined;
    // Basename target resolves inside `scratch`.
    try std.testing.expectEqual(@as(i32, 0), c.symlink("secret.txt", try toZ(&lz, link)));

    // Following form (for operator PSK symlinks) reaches target.
    const followed = try readFileAlloc(gpa, try toZ(&lz, link), 64);
    defer gpa.free(followed);
    try std.testing.expectEqualStrings("s3cret", followed);

    // Artifact forms fail closed with `ELOOP`.
    var open_errno: i32 = 0;
    try std.testing.expectError(error.OpenFailed, readFileAllocNoFollowOpenErrno(gpa, try toZ(&lz, link), 64, &open_errno, null));
    try std.testing.expectEqual(@as(i32, c.ELOOP), open_errno);

    var rbuf: [16]u8 = undefined;
    var buf_errno: i32 = 0;
    try std.testing.expectError(error.OpenFailed, readFileBufNoFollowOpenErrno(&rbuf, try toZ(&lz, link), &buf_errno));
    try std.testing.expectEqual(@as(i32, c.ELOOP), buf_errno);
    // The planted target keeps its bytes.
    try std.testing.expectEqualStrings("s3cret", try readFileBuf(&rbuf, target_z));
}

test "fsCount reads a signed statfs counter past 2^63 as unsigned" {
    // Signed glibc `__fsword_t` >= 2^63 bitcasts to unsigned without corruption.
    const signed: i64 = -9223372036854775807;
    try std.testing.expectEqual(@as(u64, 9223372036854775809), fsCount(signed));
    try std.testing.expectEqual(@as(u64, 7), fsCount(@as(i64, 7)));
    try std.testing.expectEqual(@as(u64, 0), fsCount(@as(i64, 0)));
    // musl types the same fields unsigned; the cast must not change them.
    try std.testing.expectEqual(@as(u64, 9223372036854775809), fsCount(@as(u64, 9223372036854775809)));
    // `i64(-1)` bitcasts to `u64` max (clamped to 100% by `freePercent`).
    try std.testing.expectEqual(std.math.maxInt(u64), fsCount(@as(i64, -1)));
}

test "chmod statfs and opendir NoFollow refuse a planted symlink" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-path-nofollow");
    defer deleteTree(std.testing.io, scratch);

    var tz: [192]u8 = undefined;
    var tb: [192]u8 = undefined;
    var lb: [192]u8 = undefined;
    const target = try std.mem.print(&tb, "{s}/secret.txt", .{scratch});
    const link = try std.mem.print(&lb, "{s}/planted.txt", .{scratch});
    const target_z = try toZ(&tz, target);
    try std.testing.expectEqual(@as(i32, 0), writeFile(target_z, "s3cret"));
    var lz: [192]u8 = undefined;
    try std.testing.expectEqual(@as(i32, 0), c.symlink("secret.txt", try toZ(&lz, link)));

    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), statPath(target_z, &st));
    const orig_mode = st.st_mode;

    try std.testing.expectEqual(@as(i32, -c.ELOOP), chmod(try toZ(&lz, link), 0o777));
    try std.testing.expectEqual(@as(i32, 0), statPath(target_z, &st));
    try std.testing.expectEqual(orig_mode, st.st_mode);

    var vs: c.struct_statfs = undefined;
    try std.testing.expectEqual(@as(i32, -c.ELOOP), statfsNoFollow(try toZ(&lz, link), &vs));
    try std.testing.expectEqual(@as(i32, 0), statfsNoFollow(target_z, &vs));
    try std.testing.expect(vs.f_blocks > 0);

    try std.testing.expect(opendirNoFollow(try toZ(&lz, link)) == null);
    try std.testing.expectEqual(@as(i32, c.ELOOP), errno());

    var db2: [192]u8 = undefined;
    var dlbuf: [192]u8 = undefined;
    var dz: [192]u8 = undefined;
    const other_dir = try std.mem.print(&db2, "{s}/otherdir", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), mkdirAll(other_dir, 0o755));
    const dirlink = try std.mem.print(&dlbuf, "{s}/dirlink", .{scratch});
    try std.testing.expectEqual(@as(i32, 0), c.symlink("otherdir", try toZ(&dz, dirlink)));
    try std.testing.expect(opendirNoFollow(try toZ(&dz, dirlink)) == null);
    try std.testing.expectEqual(@as(i32, c.ELOOP), errno());

    var sz: [192]u8 = undefined;
    const dir = opendirNoFollow(try toZ(&sz, scratch)) orelse return error.OpendirFailed;
    defer closedir(dir);
    var saw_secret = false;
    while (readdir(dir)) |ent| {
        if (std.mem.eql(u8, dirName(ent), "secret.txt")) saw_secret = true;
    }
    try std.testing.expect(saw_secret);

    // `chmod` on mode-000 files must succeed (`O_PATH`, not `O_RDONLY`).
    try std.testing.expectEqual(@as(i32, 0), chmod(target_z, 0o000));
    try std.testing.expectEqual(@as(i32, 0), lstatPath(target_z, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o000), st.st_mode & 0o777);
    try std.testing.expectEqual(@as(i32, 0), chmod(target_z, 0o644));
    try std.testing.expectEqual(@as(i32, 0), lstatPath(target_z, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o644), st.st_mode & 0o777);
    var rbuf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("s3cret", try readFileBuf(&rbuf, target_z));
}

test "readFileAllocNoFollowOpenErrno reports the owner of the fd it read" {
    const gpa = std.testing.allocator;
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-test-owner");
    defer deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const path = try std.mem.printSentinel(&pb, "{s}/update.req", .{scratch}, 0);
    try std.testing.expectEqual(@as(i32, 0), writeFileOwnerOnly(path, "{}\n"));

    var open_errno: i32 = 0;
    var owner: u32 = 0;
    const blob = try readFileAllocNoFollowOpenErrno(gpa, path, 64, &open_errno, &owner);
    defer gpa.free(blob);
    // UID comes from opened fd (`fstat`), closing rename-race TOCTOU.
    try std.testing.expectEqual(euidSelf(), owner);
    try std.testing.expectEqualStrings("{}\n", blob);
}

test "writeFileExec sets 0755 permissions and selfExe resolves" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-test-exec");
    defer deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const path = try std.mem.printSentinel(&pb, "{s}/test_bin", .{scratch}, 0);

    try std.testing.expectEqual(@as(i32, 0), writeFileExec(path, "#!/bin/sh\nexit 0\n"));
    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), statPath(path, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o755), st.st_mode & 0o777);

    var exe_buf: [c.PATH_MAX]u8 = undefined;
    const exe = try selfExe(std.testing.io, &exe_buf);
    try std.testing.expect(exe[0] == '/');
    try std.testing.expect(std.mem.findScalar(u8, exe, 0) == null);
    try std.testing.expect(exe.ptr == exe_buf[0..].ptr);
    var exe_buf2: [c.PATH_MAX]u8 = undefined;
    try std.testing.expectEqualStrings(exe, try selfExe(std.testing.io, &exe_buf2));
}

test "writeFileOwnerOnly tightens a pre-existing world-readable file to 0600" {
    var db: [128]u8 = undefined;
    const scratch = try scratchDir(&db, "modelfs-test-owneronly-tighten");
    defer deleteTree(std.testing.io, scratch);
    var pb: [192]u8 = undefined;
    const path = try std.mem.printSentinel(&pb, "{s}/meta.pieces", .{scratch}, 0);

    try std.testing.expectEqual(@as(i32, 0), writeFile(path, "old"));
    try std.testing.expectEqual(@as(i32, 0), chmod(path, 0o644));
    var st: c.struct_stat = undefined;
    try std.testing.expectEqual(@as(i32, 0), statPath(path, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o644), st.st_mode & 0o777);

    // `fchmod` in `writeFileFull` must override the pre-existing mode; a silent
    // failure there would leave the documented 0600 guarantee unenforced.
    try std.testing.expectEqual(@as(i32, 0), writeFileOwnerOnly(path, "new\n"));
    try std.testing.expectEqual(@as(i32, 0), statPath(path, &st));
    try std.testing.expectEqual(@as(c.mode_t, 0o600), st.st_mode & 0o777);
    var rb: [16]u8 = undefined;
    try std.testing.expectEqualStrings("new\n", try readFileBuf(&rb, path));
}
