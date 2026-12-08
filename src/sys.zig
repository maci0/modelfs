//! Syscall and libc wrappers: fd I/O with EINTR retry, CLOEXEC fds, clocks,
//! path helpers, nofollow/owner-only writes, IPv4 text (`parseV4`,
//! `dottedQuad`, `isDialableHost`). Mount-time core-dump disable
//! and PSK env scrub live in main.zig (`disableCoreDumps` / `scrubPskEnv`).
//!
//! House policy for this layer: prefer Zig's own abstractions and reach for
//! the C door (`c.*` / raw `std.os.linux`) only where no abstraction exists.
//! Clocks and sleeps go through `std.Io.Clock`/`std.Io.sleep` (injectable for
//! simulation), pids through `pidSelf`, test mtime aging through `touchPath`
//! (`Io.File.setTimestamps`), and /proc/self/exe through
//! `Io.Dir.readLinkAbsolute` (`selfExe`). What must stay low-level, and why:
//! the libfuse3 session and reply calls are C by design; `sendfile`,
//! `fallocate(PUNCH_HOLE)`, `statfs`, `O_NOFOLLOW`/`O_PATH` opens, sealed
//! memfds, socket options (`SO_SNDTIMEO` drives every deadline here), and
//! `poll` have no `std` coverage; `fcntl` CLOEXEC toggling, libc `environ`
//! mutation, and `errno` have no native equivalent either.
const std = @import("std");
const fuzzcorpus = @import("fuzzcorpus.zig");
pub const c = @import("c.zig").c;

pub fn errno() i32 {
    // std.c._errno is the libc thread-local errno pointer on every Linux
    // ABI Zig ships (glibc __errno_location, musl the same name, Android
    // __errno). translate-c of errno.h only exports the glibc spelling.
    return std.c._errno().*;
}

/// Borrowed name of a readdir entry; valid until the next readdir on its DIR.
/// Indexes `d_name[0]` so the pointer is the first byte rather than the
/// address of the array; on a pointer-typed field it would be the address of
/// the pointer instead. Both libcs spell the field `char d_name[256]`.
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

/// Wall-clock epoch seconds: for instants shared across processes and
/// machines (cluster lease expiry). Never for elapsed-time math; that is
/// monoSec's job. Sampled through `io` so a simulator substitutes a virtual
/// clock; production Threaded Io reads CLOCK_REALTIME.
pub fn nowSec(io: std.Io) i64 {
    return std.Io.Clock.now(.real, io).toSeconds();
}

/// Monotonic seconds: elapsed-time comparisons on this machine
/// (CLOCK_MONOTONIC is comparable across processes, not across reboots or
/// hosts). Sampled through `io` (CLOCK_MONOTONIC via Clock.awake) so recency,
/// reap, fill stamps, and status.json's `mono_s` stay a function of the
/// injected clock.
pub fn monoSec(io: std.Io) i64 {
    return std.Io.Clock.now(.awake, io).toSeconds();
}

/// Monotonic seconds that include time the system spent suspended
/// (CLOCK_BOOTTIME on Linux). The awake clock stops during suspend, so a
/// host that suspends for an hour advances monoSec by nothing: elapsed-time
/// checks whose subject is "how long since this artifact was written" then
/// read the artifact as fresh after the resume. That is the shape of a
/// missed alarm, so the status heartbeat gate and uptime_s use this clock.
/// Still meaningless across reboots or hosts, like monoSec.
pub fn bootSec(io: std.Io) i64 {
    return std.Io.Clock.now(.boot, io).toSeconds();
}

/// Monotonic milliseconds: elapsed-time comparisons within this process
/// where second resolution is too coarse (short-lived cache TTLs, peer
/// transfer budgets). Same injected clock as monoSec.
pub fn monoMs(io: std.Io) i64 {
    return std.Io.Clock.now(.awake, io).toMilliseconds();
}

/// Monotonic nanoseconds: same clock as monoSec at sub-second precision,
/// for throughput samples over short intervals.
pub fn monoNs(io: std.Io) i128 {
    return @intCast(std.Io.Clock.now(.awake, io).toNanoseconds());
}

/// Relative sleep on the injected clock. A simulator's Io can elide the
/// wait; production Threaded Io blocks for `ms` of CLOCK_MONOTONIC time.
/// Cancelation is ignored: these sleeps are shutdown-sliced waits and
/// fill-claim yields, not cancelable tasks.
pub fn sleepMs(io: std.Io, ms: u32) void {
    std.Io.sleep(io, .fromMilliseconds(ms), .awake) catch {};
}

/// Kernel CLOCK_REALTIME seconds for test-scratch uniqueness (pid-colliding
/// names). Not a policy instant: scratch dirs are not simulated.
fn nowSecRaw() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    return ts.sec;
}

/// Joins `root` and `rel` into a NUL-terminated path in `buf`. A leading
/// slash on `rel` is stripped so an origin-relative name can sit on either
/// a trailing-slash or a bare root.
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

/// The daemon's own pid, the one syscall that has no higher Zig
/// abstraction. Centralized here so the raw std.os.linux call appears once
/// instead of at every journal and scratch-name site.
pub fn pidSelf() i32 {
    return std.os.linux.getpid();
}

/// The daemon's own effective uid, the owner a control-plane file it acts on
/// must have. Same reasoning as `pidSelf`: no Zig abstraction, one call site
/// in this layer.
pub fn euidSelf() u32 {
    return @intCast(std.os.linux.geteuid());
}

/// Newest syscall the daemon issues with no fallback: `memfd_create`
/// plus `F_ADD_SEALS` (kernel 3.17) seal the PSK handover blob, and
/// `renameat2` (3.15) carries origin renames. README names 3.17 as the
/// floor; `kernelReleaseOk` parses `uname` release field and
/// `requireKernelFloor` refuses to mount below it instead of failing
/// obscurely at the first rename or update.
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

/// True when the process named by pid still exists. kill(pid, 0) signals
/// nothing; EPERM means the process exists but belongs to another user.
/// Nonpositive or out-of-range ids name no process.
pub fn pidAlive(pid: i64) bool {
    if (pid <= 0 or pid > std.math.maxInt(i32)) return false;
    std.posix.kill(@intCast(pid), @fromBackingInt(0)) catch |err| return err == error.PermissionDenied;
    return true;
}

/// Sets a file's atime and mtime to `sec` (errno-style, -EIO on any
/// failure). The sweep tests age lease artifacts past their cutoff with
/// this instead of a raw utimensat: `Io.File.setTimestamps` is the same
/// syscall through the Io abstraction and follows a final symlink exactly
/// like utimensat's flags = 0 did. Caller owns a write-eligible file;
/// anything else surfaces as -EACCES-flavored -EIO.
pub fn touchPath(io: std.Io, path: []const u8, sec: i64) i32 {
    return touchPathNs(io, path, sec, 0);
}

/// Sets atime/mtime to (`sec`, `nsec`). The sub-second field lets the
/// lease-sweep tests place a stamp inside the cutoff second itself,
/// where a whole-second stamp cannot tell "at the cutoff" from "past
/// it"; production sweep comparisons use the full (sec, nsec) pair.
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
    // Re-dupe without the sentinel: callers free the result as a plain
    // []u8, and a sentinel slice freed through the coerced type reports a
    // size mismatch against the testing allocator.
    defer gpa.free(z);
    return gpa.dupe(u8, z);
}

pub fn toZ(buf: []u8, s: []const u8) ![*:0]u8 {
    if (s.len + 1 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

/// Appends ext to the NUL-terminated path src, writing base+ext+NUL into
/// buf. One policy for sidecar suffixes (.pieces, .json, .tmp); buf must
/// not alias src.
pub fn appendExt(buf: []u8, src: [*:0]const u8, ext: []const u8) ![*:0]u8 {
    const base = std.mem.span(src);
    if (base.len + ext.len + 1 > buf.len) return error.NameTooLong;
    @memcpy(buf[0..base.len], base);
    @memcpy(buf[base.len..][0..ext.len], ext);
    buf[base.len + ext.len] = 0;
    return buf[0 .. base.len + ext.len :0];
}

/// mkdir -p: create every component, treating an existing directory as
/// success so a second run converges. EEXIST is not enough: a planted file
/// or symlink at a component used to make this return 0 while callers
/// believed the tree was in place. A file is ENOTDIR; a symlink is ELOOP
/// (same fail-closed as the O_NOFOLLOW artifact opens).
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

/// Every daemon-owned file is close-on-exec. libfuse's auto_unmount helper
/// is spawned from fuse_main after bindAll, and without O_CLOEXEC it would
/// inherit cache and origin fds for the life of the mount.
pub fn open(path: [*:0]const u8, flags: c_int, mode: c.mode_t) c_int {
    return c.open(path, flags | c.O_CLOEXEC, mode);
}

/// Peer-protocol TCP sockets (listen and dial). SOCK_CLOEXEC is set here so
/// the auto_unmount fusermount helper cannot inherit the listen fd bindAll
/// opens before fuse_main: a helper holding that fd keeps the port bound
/// after Server.stop, and the next start fails Bind.
pub fn socket(domain: c_int, type_: c_int, protocol: c_int) c_int {
    return c.socket(domain, type_ | c.SOCK_CLOEXEC, protocol);
}

/// listen(2). Same std.c door as bind/accept: one ABI for every Linux
/// libc Zig ships, rather than translate-c of glibc headers.
pub fn listen(fd: c_int, backlog: c_uint) c_int {
    return std.c.listen(fd, backlog);
}

/// SO_REUSEADDR on a listen socket so a restart is not blocked by TIME_WAIT.
pub fn setReuseAddr(fd: c_int) void {
    var yes: c_int = 1;
    setsockoptMem(fd, c.SOL_SOCKET, c.SO_REUSEADDR, &yes);
}

/// Accept with SOCK_CLOEXEC (accept4). Same inherit contract as socket.
/// std.c.accept4 takes `*sockaddr` on every Linux ABI Zig ships; translate-c
/// of glibc's `__SOCKADDR_ARG` union (`.__sockaddr__`) is glibc-only.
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

/// Set or clear FD_CLOEXEC. Handover clears it on the FUSE fd and listen
/// fds so they survive exec; after attach they go back on so a later
/// auto_unmount helper cannot inherit the peer port.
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

/// Set or clear O_NONBLOCK. Origin files are opened non-blocking so a FIFO
/// planted at the name cannot hang the open; the flag is cleared once the
/// fd is known to be a regular file and is about to be handed to a writer
/// that expects blocking semantics.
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

/// True when SO_REUSEPORT is set. Listeners must not carry it: a second
/// daemon would share the port instead of failing Bind.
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

/// memfd holding `blob`, write-sealed so the replacement cannot change the
/// knobs or PSK after we hand the fd over. Starts CLOEXEC; handover clears
/// that bit on the fd it will inherit.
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

/// libc fsync with EINTR retry. A raw `linux.fsync` return is a usize with
/// -errno in the high bits, which does not fit i32 (the retry would panic
/// in safe builds and skip in ReleaseFast).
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

/// Close a write fd and return whether deallocation succeeded. NFS reports
/// delayed write errors here; ignoring them would turn a failed ingest into
/// a successful FUSE write over missing bytes. Linux still closes the
/// descriptor when close reports EINTR, so that result is success (retrying
/// would close a different fd).
pub fn closeWrite(fd: c_int) i32 {
    if (fd < 0) return 0;
    if (c.close(fd) == 0) return 0;
    const e = errno();
    if (e == c.EINTR) return 0;
    return if (e == 0) -1 else -e;
}

/// `stat.st_size` is signed off_t. NFS fattr is u64, so a size of 2^63 or
/// more shows up negative here; `@intCast` into piece/cache math panics in
/// safe builds and wraps to a multi-exabyte length in ReleaseFast. A size
/// that large cannot be addressable by any caller in this tree, so the
/// saturating form is the default: callers that probe before deciding
/// (hf.zig's skip check) read a truncated-at-zero file as absent instead of
/// an unusable size, while `sizeFromStat` stays strict for callers that
/// must fail loudly on an absurd origin size.
pub fn sizeFromStat(st_size: c.off_t) ?u64 {
    if (st_size < 0) return null;
    return @intCast(st_size);
}

/// Saturating name for the probe callers: a negative st_size is a file
/// this daemon cannot address, so it reads as size 0 (absent) rather than
/// an error. Every other caller keeps the strict form so an absurd origin
/// size fails instead of silently serving nothing.
pub fn sizeFromStatSaturating(st_size: c.off_t) u64 {
    return sizeFromStat(st_size) orelse 0;
}

/// One `statfs` block or inode counter as an unsigned count. glibc types
/// `f_blocks`/`f_bavail`/`f_files` as signed `__fsword_t` (`__FSWORD_T_TYPE`
/// is `__SWORD_TYPE` on x86_64), so `@as(u64, vs.f_bavail)` reinterprets a
/// count past 2^63 as a huge unsigned value. A 9 EiB filesystem with one
/// free block then reads as ~100% free and culling never starts. The bits
/// are reinterpreted, not clamped: i64 -1 is a full u64, which freePercent
/// already clamps to 100. musl types the same fields unsigned, where the
/// conversion is a no-op.
pub fn fsCount(v: anytype) u64 {
    const T = @TypeOf(v);
    const info = switch (@typeInfo(T)) {
        .int => |i| i,
        else => @compileError("fsCount expects an integer statfs counter"),
    };
    // 64 bits is the width glibc's __fsword_t and musl's unsigned counters
    // both have under _FILE_OFFSET_BITS=64 on LP64. A narrower signed type
    // would need its own bit width here: widening it first sign-extends.
    if (info.bits != 64) @compileError("fsCount expects a 64-bit statfs counter");
    return switch (info.signedness) {
        .unsigned => v,
        // A negative value is the two's-complement reading of a counter past
        // 2^63, not a count below zero. @as(u64, v) sign-extends that into a
        // near-full u64; the bits are the count.
        .signed => @as(u64, @bitCast(v)),
    };
}

/// Kernel file offsets are signed. A u64 that does not fit must not become
/// a truncated (often negative) off_t: that would pread/pwrite/ftruncate
/// at the wrong address instead of failing the op.
fn offT(n: u64) ?c.off_t {
    return std.math.cast(c.off_t, n);
}

/// read(2) or pread(2) as one raw syscall. The return is the byte count, or
/// -errno in the register: a libc wrapper would return -1 and leave the code
/// in thread-local errno, which any libc call between the failure and the
/// read of errno replaces. `off` null selects read(2).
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
        // The raw syscall returns the byte count or -errno in the
        // register, so the retry decision cannot observe an errno a later
        // libc call replaced. libc pread returns -1 and stashes the code
        // in TLS, which is exactly the window this used to have.
        const rc = linuxRead(fd, buf[got..], pos);
        if (rc < 0) {
            // Signal interrupts are retried like readOnce/sendfileAll: a
            // stray signal must not end a multi-chunk transfer midway.
            // Callers treat a negative as -errno (FUSE, noteOriginIo), so
            // a raw -1 would surface as EPERM and hide EIO/ESTALE/ETIMEDOUT.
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
        // Raw syscall, like preadAll: -errno comes back in the register
        // instead of through the thread-local errno libc would clobber.
        const rc = linuxWrite(fd, buf[put..], pos);
        if (rc < 0) {
            // Signal interrupts are retried like readOnce/sendfileAll; a
            // partial write must never be mistaken for a completed one.
            // Same -errno contract as preadAll: a raw -1 is EPERM to every
            // caller that logs or returns the negative as an errno.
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
            // Only EINTR is retried. On a blocking out-socket EAGAIN is
            // the SO_SNDTIMEO expiry: retrying would just re-arm another
            // full timeout window and loop forever against a stalled
            // receiver, so surface it like readOnce does.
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

/// stat(2) without following a final symlink. Walks over attacker-writable
/// trees (the cache data dir) must sample what the NAME names, not what a
/// planted symlink points at; intermediate components still resolve, which
/// is why walkers combine this with their own depth cap and treat S_IFLNK
/// entries as skippable.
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

/// fstat of an O_PATH|O_NOFOLLOW fd: that flag pair opens a final symlink
/// instead of ELOOP (open(2)), so callers must reject S_IFLNK on the fd
/// they hold rather than trusting the open errno.
fn fstatNotLink(fd: c_int) i32 {
    var st: c.struct_stat = undefined;
    if (c.fstat(fd, &st) != 0) return negErrno();
    if ((st.st_mode & c.S_IFMT) == c.S_IFLNK) return -c.ELOOP;
    return 0;
}

/// statfs(2) without following a final symlink. Open O_PATH|O_NOFOLLOW so a
/// co-tenant racing the name to a link cannot make df report the target's
/// filesystem (a link to `/` would leak the host root's size/free), and so a
/// mode-000 file still stats: O_RDONLY would EACCES after chmod 000.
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

/// unlink(2). ENOENT is left for the caller: pin-clear and sweep races treat
/// it as already-gone success, while forget/publish warn on any other errno.
pub fn unlink(path: [*:0]const u8) i32 {
    if (c.unlink(path) != 0) return negErrno();
    return 0;
}

/// chmod(2) without following a final symlink. Linux has no lchmod, and
/// fchmodat(AT_SYMLINK_NOFOLLOW) is a 6.6+ syscall that older kernels reject
/// with EOPNOTSUPP on every call, including regular files. Open O_PATH|
/// O_NOFOLLOW, refuse S_IFLNK on that fd (O_PATH opens the link itself),
/// then fchmodat(AT_EMPTY_PATH): a co-tenant racing the name to a symlink
/// cannot chmod the link's target, and a mode-000 file still chmods
/// (O_RDONLY would EACCES; chmod(2) as owner does not). What older
/// kernels/libcs return for the unsupported flag pair is libc-shaped:
/// the kernel answers EOPNOTSUPP (musl passes it through), glibc's
/// wrapper may answer ENOSYS or EINVAL -- all three mean "no
/// AT_EMPTY_PATH fchmodat here", so all three take the /proc/self/fd
/// fallback, which names the already-open fd and cannot race either.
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

/// Errnos meaning "this libc/kernel has no AT_EMPTY_PATH fchmodat": the
/// kernel's EOPNOTSUPP passes through musl unchanged, while glibc's
/// wrapper answers ENOSYS/EINVAL for the same unsupported pair. Anything
/// else (EACCES, EPERM, EROFS...) is a real failure and must not fall
/// back -- the /proc chmod would fail the same way and mask the errno.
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
    // A pre-6.6 kernel rejects fchmodat(AT_EMPTY_PATH) in one libc-shaped
    // way or another: musl passes the kernel's EOPNOTSUPP through, glibc
    // pre-2.39 answers ENOSYS, and a kernel without AT_EMPTY_PATH support
    // in fchmodat answers EINVAL. Missing EOPNOTSUPP left every FUSE
    // chmod failing on musl hosts older than 6.6 while glibc hosts worked.
    try std.testing.expect(chmodFallbackErrno(-c.EOPNOTSUPP));
    try std.testing.expect(chmodFallbackErrno(-c.ENOSYS));
    try std.testing.expect(chmodFallbackErrno(-c.EINVAL));
    try std.testing.expect(!chmodFallbackErrno(-c.EACCES));
    try std.testing.expect(!chmodFallbackErrno(-c.EPERM));
    try std.testing.expect(!chmodFallbackErrno(-c.EROFS));
    try std.testing.expect(!chmodFallbackErrno(-c.ENOENT));
    try std.testing.expect(!chmodFallbackErrno(0));
}

/// opendir(3) without following a final symlink. O_NOFOLLOW (not O_PATH: that
/// pair opens the link itself) so a co-tenant racing a directory name to a
/// link cannot have the daemon list the target (FUSE readdir into the mount,
/// lease walks of `.cluster`). O_NONBLOCK so a FIFO at the name cannot hang
/// a FUSE handler. fdopendir owns the fd on success; failures close it and
/// restore errno for negErrno callers.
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

/// renameat2(2) via the raw syscall, returning -errno: glibc ships a
/// renameat2 wrapper but the zig toolchain's musl libc.a does not, so the
/// syscall is the one call site that serves both libcs. A raw syscall does
/// not touch TLS errno, which is why this returns the code instead of
/// letting callers read errno().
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
        // Raw syscall, like preadAll: the error code travels in the return
        // value, so nothing between the write and the branch can replace it.
        const rc = linuxWrite(fd, buf[put..], null);
        if (rc < 0) {
            // Signal interrupts are retried like readOnce/sendfileAll: a
            // stray signal must not truncate a response or file write midway.
            // Same -errno contract as preadAll/pwriteAll and sendfileAll.
            if (rc == -c.EINTR) continue;
            return rc;
        }
        if (rc == 0) return -c.EIO;
        put += @intCast(rc);
    }
    return @intCast(put);
}

/// One read with EINTR retried and every other failure (SO_RCVTIMEO expiry
/// surfaces as EAGAIN) returned as an error. Socket reads treat any error as
/// connection death.
pub fn readOnce(fd: c_int, buf: []u8) !usize {
    while (true) {
        // Raw syscall, like preadAll: -errno is the return value, so the
        // retry test cannot see an errno a later call stored over the
        // read's. An EINTR misread as anything else would end the transfer.
        const rc = linuxRead(fd, buf, null);
        if (rc >= 0) return @intCast(rc);
        if (rc != -c.EINTR) return error.Read;
    }
}

/// Writes data at path; when `durable` is set, fsyncs before close so a
/// later destructive step keyed to the same name cannot be reordered ahead
/// of these bytes by delayed allocation across a power loss. `mode` is the
/// create mode and is fchmod'd onto the fd: O_CREAT ignores mode when the
/// name already exists, and umask would otherwise strip bits from a new file.
fn writeFileFull(path: [*:0]const u8, data: []const u8, extra_flags: c_int, durable: bool, mode: c.mode_t) i32 {
    const fd = open(path, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | extra_flags, mode);
    if (fd < 0) return negErrno();
    _ = c.fchmod(fd, mode);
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

/// writeFile for daemon-owned artifacts that other cluster members must
/// read (lease staging under origin/.cluster). O_NOFOLLOW: a local writer
/// who can plant a symlink at one of those names must not redirect a
/// truncate-and-write onto an arbitrary file as the daemon user. O_NONBLOCK:
/// a FIFO at the name must not hang the discovery thread or a FUSE worker
/// (same contract as readFileAllocNoFollowOpenErrno). Cache data/meta/pin
/// and `status.json` use the owner-only helpers.
pub fn writeFileNoFollow(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, false, 0o644);
}

/// writeFileNoFollow at 0600. For cache-root artifacts that sit next to a
/// world-searchable directory (`status.json`) and for cache-tree files
/// (`meta/*.pieces`, `pin/` markers): a local uid that can search the
/// cache root or a leftover 0755 `meta/`/`pin/` must not read them.
/// Leftover 0644 files are tightened on the fd that was written, the same
/// leftover-open as cache data.
pub fn writeFileOwnerOnly(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, false, 0o600);
}

/// writeFileOwnerOnly plus fsync-before-close: for owner-only writes whose
/// durability orders them against a later destructive step on the same key
/// (the bitfield cleared ahead of a hole punch).
pub fn writeFileOwnerOnlyDurable(path: [*:0]const u8, data: []const u8) i32 {
    return writeFileFull(path, data, c.O_NOFOLLOW | c.O_NONBLOCK, true, 0o600);
}

/// writeFileExec plus fsync-before-close at 0755: for self-update binary
/// replacements so the staged file is executable and durable before rename.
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

/// readFileAlloc plus the failing open's errno written through open_errno_out
/// (when non-null), so callers can separate ENOENT from EACCES-style
/// conditions instead of reporting one generic cause for every open failure.
/// Follows a final symlink: for operator-specified paths (the PSK file) that
/// are commonly a link into a secrets volume. Daemon-owned artifacts in
/// trees someone else can plant names in use the NoFollow form.
/// `mode_out`, when set, is the fstat mode of the fd that was read, so a
/// permission check cannot race a path-stat of a different inode.
pub fn readFileAllocOpenErrno(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize, open_errno_out: ?*i32, mode_out: ?*c.mode_t) ![]u8 {
    return readFileAllocFlags(gpa, path, max, 0, open_errno_out, mode_out, null, null);
}

/// readFileAllocOpenErrno for daemon-owned artifacts (cache sidecars,
/// status.json, origin manifests). O_NOFOLLOW: a planted symlink must not turn
/// the read into an arbitrary file as the daemon user, or load a crafted
/// sidecar from outside the tree. O_NONBLOCK: a FIFO at the name must not
/// hang a FUSE worker or the discovery thread (same contract as lease
/// reads and opendirNoFollow); the flag is ignored on regular files.
/// `owner_out`, when set, is the fstat uid of the fd that was read, so an
/// ownership check cannot race a path-stat of a different inode.
pub fn readFileAllocNoFollowOpenErrno(gpa: std.mem.Allocator, path: [*:0]const u8, max: usize, open_errno_out: ?*i32, owner_out: ?*u32) ![]u8 {
    return readFileAllocFlags(gpa, path, max, c.O_NOFOLLOW | c.O_NONBLOCK, open_errno_out, null, owner_out, null);
}

/// Like `readFileAllocNoFollowOpenErrno`, also copying the `fstat` metadata
/// of the opened fd into `stat_out` so callers that inspect `st_mtim` avoid a
/// second path-stat syscall (and its TOCTOU window).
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
    // Short read (concurrent truncate, flaky NFS): shrink so callers free a
    // slice whose length matches its allocation.
    return try gpa.realloc(buf, got);
}

pub fn readFileBuf(buf: []u8, path: [*:0]const u8) ![]u8 {
    return readFileBufFlags(buf, path, 0, null);
}

/// readFileBuf with O_NOFOLLOW: origin lease files live on shared NFS where
/// a co-tenant can plant a symlink at a .json name. The failing open's
/// errno is written through open_errno_out (when non-null) so callers can
/// stay silent for the expected ENOENT race while naming every other open
/// failure, like readFileAllocOpenErrno does. O_NONBLOCK, like the lease
/// walk's opendirNoFollow: a FIFO planted at a .json name must not block
/// open(2) forever and wedge the discovery thread -- the flag is ignored on
/// regular files, and the preadAll below fails with ESPIPE on the FIFO, so
/// the walk skips the entry as an unreadable lease.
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

/// connect(2) with a bounded wait. A blocking connect can sit for minutes on
/// a blackholed peer address; SO_RCVTIMEO/SO_SNDTIMEO do not cover it. The
/// socket is flipped non-blocking for the dial and restored afterwards.
/// Returns 0 on success or a negative errno (-ETIMEDOUT when ms elapses).
/// The deadline is sampled through `io` (monoMs), so there is no io-less
/// spelling of this call: a form that defaulted to std.testing.io would put
/// the peer dial's budget on a test clock that production wiring never
/// supplies.
pub fn connectIn(io: std.Io, fd: c_int, addr: *const c.struct_sockaddr_in, ms: u32) i32 {
    const fl = std.c.fcntl(fd, c.F_GETFL);
    if (fl < 0) return negErrno();
    if (std.c.fcntl(fd, c.F_SETFL, fl | c.O_NONBLOCK) < 0) return negErrno();
    // Restore the caller's flags on every path, including connect/poll
    // errors: leaving O_NONBLOCK set would make a later blocking read on
    // this fd return EAGAIN instead of honoring SO_RCVTIMEO.
    defer _ = std.c.fcntl(fd, c.F_SETFL, fl);
    const rc = std.c.connect(fd, @ptrCast(addr), @intCast(@sizeOf(c.struct_sockaddr_in)));
    if (rc == 0) return 0;
    const e0 = errno();
    if (e0 != c.EINPROGRESS) return -e0;
    // EINTR during poll must not fail the dial: retry against the original
    // deadline, like the read/write loops retry their syscalls. Saturating
    // add matches every other elapsed-time budget in this tree: wrapping
    // would make remain_ms 0 (or a huge wait) instead of "as long as we can".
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

/// Parses a dotted quad into `out` (one byte per octet, in order). The accept
/// set is exactly the dialer's inet_pton: digits and dots, four parts, octets
/// capped at 255, and no leading zeros ("0255" is refused, "0" alone is
/// kept). Every admitted string is therefore dialable verbatim by peer.zig's
/// inet_pton gate; the fuzz harness below pins this against libc itself.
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
        // Octets cap at 255: bail before acc*10 can overflow u32 on long
        // digit runs from untrusted input (peer lease ip fields).
        if (acc > 255) return false;
        // A second digit after a leading zero ("01", "0255") must fail: libc
        // inet_pton refuses those spellings, so admitting them here would put
        // undialable addresses into the path list.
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

/// True when `oct` is a unicast host address a peer can dial. parseV4
/// admits 0.0.0.0 and 255.255.255.255 (they match inet_pton) but neither
/// is a destination: the unspecified address and limited broadcast.
/// Loopback and link-local stay dialable so `--advertise 127.0.0.1` still
/// works; auto-detect filters those separately in shouldAdvertise.
pub fn isDialableHost(oct: *const [4]u8) bool {
    if (oct[0] == 0 and oct[1] == 0 and oct[2] == 0 and oct[3] == 0) return false;
    if (oct[0] == 255 and oct[1] == 255 and oct[2] == 255 and oct[3] == 255) return false;
    return true;
}

/// True when `ip` is a dotted quad a peer can dial: parseV4 admits
/// 0.0.0.0 and 255.255.255.255 but neither is unicast, so they are refused.
/// Non-quads (host names) return false here; callers resolve names first.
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

/// Resolves a host name to its first IPv4 address, writing the dotted quad
/// into out_ip. Numeric dotted quads go through inet_pton (no DNS, no
/// AI_ADDRCONFIG). Null when resolution fails or yields no IPv4 address;
/// the peer dial path only accepts dotted quads (inet_pton), so callers
/// that accept host names must convert here or the address dies silently
/// later.
pub fn resolveIpv4(host: []const u8, out_ip: []u8) ?[]const u8 {
    var hz: [256]u8 = undefined;
    const h = toZ(&hz, host) catch return null;
    var addr: c.struct_in_addr = undefined;
    if (c.inet_pton(c.AF_INET, h, &addr) == 1) {
        return dottedQuad(out_ip, addr.s_addr);
    }
    // Digits-and-dots that inet_pton refused (leading zeros, 256, ...)
    // must not fall through to getaddrinfo: glibc may accept spellings
    // the dialer's inet_pton later rejects.
    if (numericIpv4Host(host)) return null;

    var hints: c.struct_addrinfo = std.mem.zeroes(c.struct_addrinfo);
    hints.ai_family = c.AF_INET;
    hints.ai_socktype = c.SOCK_STREAM;
    // No AI_ADDRCONFIG: that flag skips IPv4 when the only configured
    // address is loopback, so --seed HOST would fail on a loopback-only
    // or IPv6-first host. AF_INET already restricts the family.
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

/// Best-effort recursive delete for test scratch trees under .zig-cache/tmp.
/// Failures are ignored: a leftover scratch dir pollutes the developer's
/// cache dir across runs but is never a test outcome.
pub fn deleteTree(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteTree(io, path) catch {};
}

/// Creates a unique throwaway directory for test fixtures:
/// ".zig-cache/tmp/<name>-<unix sec>-<pid>-<counter>". The pid suffix keeps
/// two test processes starting in the same second from sharing a tree
/// (second-resolution stamps collide otherwise); the per-process counter
/// keeps two calls with the same name in the same second of one process
/// from colliding — the old sec+pid name returned the same path twice
/// within one run, so a second fixture silently reused the first's tree.
/// Returns the path in buf; remove it with deleteTree.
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
}

test "errno follows a failed libc call" {
    try std.testing.expectEqual(@as(c_int, -1), c.close(-1));
    try std.testing.expectEqual(@as(i32, c.EBADF), errno());
}

test "preadAll pwriteAll writeAll surface the libc errno" {
    // libc returns -1 and sets errno; callers treat a negative as -errno
    // (FUSE replies, noteOriginIo, journal lines). A raw -1 is EPERM and
    // would hide EIO/ESTALE/ETIMEDOUT as a permission error.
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
    // Concrete miss: NFS fattr 2^64-1 stored in off_t is -1. @intCast to
    // u64 panics in safe builds and becomes maxInt(u64) in ReleaseFast,
    // so piece.count would clamp to a 512 MiB bitfield for one file.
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
    // A bare `try` passed even if the gate degraded to "always ok": pin the
    // precondition the gate reads, so a kernelReleaseOk regression that
    // accepts 3.16 (below the memfd/F_ADD_SEALS floor) cannot hide behind
    // this test passing. The negative arm is kernelReleaseOk's own test;
    // here the live kernel must satisfy the floor it enforces.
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
    // The join that does not fit must be refused before any byte lands:
    // these results name artifact paths, and a silent truncation would
    // point sidecars and data files at the wrong keys.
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
    // A real sleep: the wall-clock floor is loose (scheduling may add
    // time, never remove it), so only monotonicity and a sane ceiling
    // are pinned — an m1 near 0 would mean monoSec read CLOCK_REALTIME
    // with a reset epoch or never advanced at all.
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
    // The sibling clock doors share the injected clock but name different
    // clocks: monoMs/monoNs must agree with monoSec to the second, and
    // bootSec (suspend-inclusive) must not lag the awake clock by more
    // than a second. A swap of .awake/.boot or a seconds/ms mix-up in any
    // one door previously passed because only monoSec was sampled.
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
    // Trailing slashes name the directory itself: the parent of "/a/b/" is
    // "/a", never "" or "/a/b/".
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
    // The open flags stagePartial (src/hf.zig) uses: non-blocking so a FIFO
    // planted at the name cannot hang the open, then cleared before the fd
    // reaches a writer that expects blocking semantics.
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
    // A child that has been spawned AND waited on is deterministically dead:
    // the liveness probe must answer for the process itself, not guess from
    // the id's plausibility.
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
    // Unroutable RFC1918 sink: without the bound this dial blocks for the
    // kernel's full TCP timeout. A fast refusal (ENETUNREACH/ECONNREFUSED)
    // also satisfies rc != 0, so sandboxed environments pass either way.
    addr.sin_addr.s_addr = std.mem.nativeToBig(u32, 0x0AFFFFFF); // 10.255.255.255
    const t0 = monoSec(std.testing.io);
    const rc = connectIn(std.testing.io, fd, &addr, 250);
    try std.testing.expect(rc != 0);
    try std.testing.expect(monoSec(std.testing.io) - t0 <= 5);
    // Failure must still restore the caller's flags: leaving O_NONBLOCK
    // would make a later blocking read return EAGAIN instead of honoring
    // SO_RCVTIMEO. socket() is blocking by default.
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
    // leading zeros are refused exactly like the dialer's inet_pton, so an
    // admitted quad is always dialable as written; a lone 0 stays valid
    try std.testing.expect(!parseV4("0255.0.0.1", &out));
    try std.testing.expect(!parseV4("010.1.1.1", &out));
    try std.testing.expect(!parseV4("1.1.1.01", &out));
    try std.testing.expect(parseV4("0.0.0.0", &out));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, &out);
    try std.testing.expect(parseV4("10.0.0.100", &out));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 10, 0, 0, 100 }, &out);
}

// Lease ip fields are untrusted twice over: published by other nodes' JSON
// off shared NFS storage, then consumed by dialers that gate through libc
// inet_pton (peer.zig). parseV4 sits between the two, so its accept set must
// equal inet_pton's exactly -- a spelling one side refuses and the other
// admits either strands a live-looking path on every fetch or drops an
// address the peer would have answered. Unit tests pin known spellings; this
// harness diffs the pair across the whole input space so any future drift in
// either parser surfaces as a fuzz failure instead of dead cluster routes.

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

/// Asserts the cross-implementation contract: parseV4 accepts exactly what
/// the dialer's inet_pton accepts, hands back the same four octets, and
/// every accepted address survives a canonical inet_ntop reparse -- so the
/// ingestion gate and the dial gate can never disagree about a lease ip.
fn fuzzParseV4One(_: void, smith: *std.testing.Smith) anyerror!void {
    var buf: [48]u8 = undefined;
    const s = buf[0..smith.slice(&buf)];
    // inet_pton reads a C string and stops at the first NUL, so inputs
    // carrying one have no reference answer to differ against.
    if (std.mem.findScalar(u8, s, 0) != null) return;

    var quad: [4]u8 = undefined;
    const ours = parseV4(s, &quad);

    var zbuf: [buf.len + 1]u8 = undefined;
    const z = std.mem.printSentinel(&zbuf, "{s}", .{s}, 0) catch unreachable;
    var ref: c.struct_in_addr = undefined;
    const rc = c.inet_pton(c.AF_INET, z.ptr, &ref);
    try std.testing.expectEqual(ours, rc == 1);

    if (!ours) return;
    // Same bytes the dialer binds: struct in_addr stores the octets in
    // network order.
    try std.testing.expectEqualSlices(u8, &quad, std.mem.asBytes(&ref));

    // The canonical spelling reparses to the identical address on both
    // sides, so publishers echoing inet_ntop output stay reachable.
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
    // Leading zeros are a numeric miss, not a getaddrinfo-accepted spelling
    // the dialer would later refuse.
    try std.testing.expect(resolveIpv4("192.168.000.001", &out) == null);
    try std.testing.expect(resolveIpv4("127.0.0.256", &out) == null);
    // Name form: documented "--seed HOST[:PORT]" (here via /etc/hosts, so
    // the assertion holds without network access).
    const resolved = resolveIpv4("localhost", &out).?;
    try std.testing.expectEqualStrings("127.0.0.1", resolved);
    // A host that cannot fit the NUL-terminated staging buffer is a miss,
    // not a truncation.
    var big: [300]u8 = undefined;
    @memset(&big, 'a');
    try std.testing.expect(resolveIpv4(&big, &out) == null);
}

test "sendfileAll zero copy" {
    var path_buf: [128]u8 = undefined;
    var z_buf: [128]u8 = undefined;
    // pid suffix: two test processes starting in the same second must not
    // share the scratch file (second-resolution stamps collide otherwise)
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
    // Basename target: both names sit in scratch, and a cwd-relative
    // target would not resolve from the link's directory.
    try std.testing.expectEqual(@as(i32, 0), c.symlink("secret.txt", try toZ(&lz, link)));

    // The following form is for operator-specified paths (PSK): it must
    // still reach the target, so a secrets-volume symlink keeps working.
    const followed = try readFileAlloc(gpa, try toZ(&lz, link), 64);
    defer gpa.free(followed);
    try std.testing.expectEqualStrings("s3cret", followed);

    // The artifact form must fail closed: ELOOP, never the target's bytes.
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
    // glibc's __fsword_t is signed: a block count of 2^63 + 1 arrives
    // negative, and @as(u64, v) would publish 2^64 - (2^63 - 1). One free
    // block on that filesystem must stay 1, not a near-full u64.
    const signed: i64 = -9223372036854775807;
    try std.testing.expectEqual(@as(u64, 9223372036854775809), fsCount(signed));
    try std.testing.expectEqual(@as(u64, 7), fsCount(@as(i64, 7)));
    try std.testing.expectEqual(@as(u64, 0), fsCount(@as(i64, 0)));
    // musl types the same fields unsigned; the cast must not change them.
    try std.testing.expectEqual(@as(u64, 9223372036854775809), fsCount(@as(u64, 9223372036854775809)));
    // i64 -1 is the bit pattern of u64 max: a counter of every block
    // available, which freePercent clamps to 100. Zeroing it would report
    // a full filesystem as empty and cull it.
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

    // chmod of a mode-000 file must still succeed: chmod(2) as owner does
    // not need the file readable, and FUSE chmod 000 then 644 is a legal
    // pair. O_RDONLY|fchmod would EACCES here.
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
    // The uid has to come from the fd, or a co-tenant that renames its own
    // file onto the name between open and check passes as the operator.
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
